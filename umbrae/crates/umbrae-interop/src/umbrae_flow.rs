//! The hidden-post flow, end to end against the reference PDS, using the
//! `umbrae` and `umbrae-lexicons` crates as a client and an app would.
//!
//! Alice creates a group with the Umbrae policy, names it and adds Bob. She
//! posts; Bob replies and likes in the same space. Carol is outside. An app
//! syncs the space through a member's delegation, rebuilds the member list
//! from what the PDS published, validates every record and decides who sees
//! what. Then Alice removes Bob and the app's view follows.

use crate::{credential_headers, expect_refusal, lexjson, with_mac, Account, Pds, Report, Resp};
use base64::Engine as _;
use p256::ecdsa::SigningKey;
use rand_core::OsRng;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use umbrae::access::{
    can_view_record, can_view_repost, can_view_space, can_write, visible_members,
};
use umbrae::placement::{leaks_hidden, like_space, quote_space, reply_space, repost_space};
use umbrae::space::{
    check_list_policy, check_policy, followers_space, group_policy, group_space, list_policy,
    list_space, subscriber,
};
use umbrae::{SpaceState, Tri, ViewContext, SPACE_TYPE};
use umbrae_core::cid::Cid;
use umbrae_core::drisl::{self, Value as D};
use umbrae_core::mac::{self, MacProfile};
use umbrae_core::policy::{MemberAccess, Policy};
use umbrae_core::repo_archive::{read_repo_archive, ArchivedRecord};
use umbrae_core::uri::{SpaceRecordUri, SpaceRef};
use umbrae_core::{didkey, kem};
use umbrae_lexicons::{
    validate_list_record, validate_record, ListRecord, Record, ReplyRule, Target, GROUP,
    GROUP_RKEY, LIKE, LIST, LISTITEM, LIST_SPACE_TYPE, POST, POSTGATE, PROFILE, REPOST,
    RULE_DISABLE, RULE_FOLLOWER, SELF_RKEY, THREADGATE,
};

const SKEY: &str = "3mbbbbbbbbbb2";
const CREATED: &str = "2026-11-13T10:00:00.000Z";

/// Everyone active, and only the listed blocks.
struct Ctx(BTreeSet<(String, String)>);

impl ViewContext for Ctx {
    fn is_active(&self, _: &str) -> Tri {
        Tri::Yes
    }

    fn blocked(&self, a: &str, b: &str) -> Tri {
        let hit = self
            .0
            .iter()
            .any(|(x, y)| (x == a && y == b) || (x == b && y == a));
        if hit {
            Tri::Yes
        } else {
            Tri::No
        }
    }
}

pub(crate) fn map(v: &Value) -> Result<BTreeMap<String, D>, String> {
    match lexjson::to_drisl(v)? {
        D::Map(m) => Ok(m),
        _ => Err("not an object".into()),
    }
}

fn cid_of(v: &Value) -> Result<String, String> {
    drisl::encode(&lexjson::to_drisl(v)?)
        .map(|b| Cid::for_drisl(&b).to_string())
        .map_err(|e| e.to_string())
}

pub(crate) fn delegation(pds: &Pds, space: &str, who: &Account) -> Result<String, String> {
    Ok(pds
        .get(
            "com.atproto.space.getDelegationToken",
            &[("space", space)],
            &who.auth(),
        )?
        .ok("getDelegationToken")?
        .json()["token"]
        .as_str()
        .unwrap_or_default()
        .to_owned())
}

/// An app's view of the space: a credential, the writer set and every
/// writer's repo, each MAC-checked and verified against its commit.
pub(crate) struct Synced {
    pub(crate) writers: Vec<String>,
    pub(crate) repos: BTreeMap<String, Vec<ArchivedRecord>>,
    /// The space credential and the key it's bound to, for further reads.
    pub(crate) credential: String,
    pub(crate) key: SigningKey,
}

/// Sync through `via`'s delegation, presenting `attestation` when the
/// space restricts apps.
pub(crate) fn sync(
    pds: &Pds,
    dir: &crate::plc::Directory,
    space: &SpaceRef,
    via: &Account,
    attestation: Option<&str>,
) -> Result<Synced, String> {
    let space_str = space.to_string();
    let key = SigningKey::random(&mut OsRng);
    let kid = didkey::format_p256(&key.verifying_key().into());
    let token = delegation(pds, &space_str, via)?;
    let mut body = json!({ "space": space_str, "credentialKey": kid, "delegationToken": token });
    if let Some(a) = attestation {
        body["clientAttestation"] = json!(a);
    }
    let credential = pds
        .post("com.atproto.space.authorizeSpaceSync", &body, &vec![])?
        .ok("authorizeSpaceSync")?
        .json()["credential"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    read_space(pds, dir, space, credential, key, None)
}

/// Read a space with a credential bound to `key`: the writer set, and the
/// repo of every writer, or only of `only` when given.
pub(crate) fn read_space(
    pds: &Pds,
    dir: &crate::plc::Directory,
    space: &SpaceRef,
    credential: String,
    key: SigningKey,
    only: Option<&str>,
) -> Result<Synced, String> {
    let space_str = space.to_string();
    let authority = space.authority();
    let w = pds
        .get(
            "com.atproto.space.listWriters",
            &[("space", &space_str)],
            &credential_headers(&credential, authority, &key),
        )?
        .ok("listWriters")?
        .json();
    let mut writers: Vec<String> = w["repos"]
        .as_array()
        .map(|a| {
            // Removed repos are listed too, as repoRemoved: they aren't writers.
            a.iter()
                .filter(|r| r["$type"] == "com.atproto.space.defs#repoWrite")
                .filter_map(|r| r["repo"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    writers.sort();
    let mut repos = BTreeMap::new();
    for did in writers
        .iter()
        .filter(|d| only.is_none_or(|o| o == d.as_str()))
    {
        let author_kem = dir
            .key(did, "atproto_kem")
            .ok_or_else(|| format!("no #atproto_kem for {did}"))?;
        let enc = kem::encapsulate(&author_kem).map_err(|e| e.to_string())?;
        let r: Resp = pds
            .get(
                "com.atproto.space.getRepo",
                &[("space", &space_str), ("repo", did)],
                &with_mac(
                    credential_headers(&credential, did, &key),
                    MacProfile::Commit,
                    &enc,
                ),
            )?
            .ok("getRepo")?;
        let (commit, records) = read_repo_archive(&r.body).map_err(|e| format!("{did}: {e}"))?;
        mac::verify_commit_mac(&commit, &enc, &r.mac_fields(MacProfile::Commit))
            .map_err(|e| format!("{did} MAC: {e}"))?;
        commit
            .check_for(did, space)
            .map_err(|e| format!("{did}: {e}"))?;
        repos.insert(did.clone(), records);
    }
    Ok(Synced {
        writers,
        repos,
        credential,
        key,
    })
}

pub(crate) fn state_of(space: &SpaceRef, s: &Synced) -> SpaceState {
    let empty = Vec::new();
    let records = s.repos.get(space.authority()).unwrap_or(&empty);
    SpaceState::from_authority_records(
        space.clone(),
        records
            .iter()
            .map(|r| (r.collection.as_str(), r.rkey.as_str(), &r.value)),
    )
}

pub(crate) fn umbrae_records(
    space: &SpaceRef,
    s: &Synced,
) -> Vec<(SpaceRecordUri, Result<Option<Record>, String>)> {
    let mut out = Vec::new();
    for (did, records) in &s.repos {
        for r in records {
            let Ok(uri) = space.record(did, &r.collection, &r.rkey) else {
                continue;
            };
            let v = validate_record(&uri, &r.value).map_err(|e| e.to_string());
            if !matches!(v, Ok(None)) {
                out.push((uri, v));
            }
        }
    }
    out
}

pub(crate) fn run(
    pds: &Pds,
    dir: &crate::plc::Directory,
    report: &mut Report,
    alice: &Account,
    bob: &Account,
    carol: &Account,
) -> Result<(), String> {
    let space = group_space(&alice.did, SKEY).map_err(|e| e.to_string())?;
    let space_str = space.to_string();
    let wanted = group_policy(None);

    // The group, created with Umbrae's policy, as the PDS stores it.
    let mut policy_json = json!({ "$type": "com.atproto.memberspace.policy" });
    for (k, v) in wanted.to_map() {
        if let D::Bool(b) = v {
            policy_json[k] = json!(b);
        }
    }
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": SPACE_TYPE, "skey": SKEY, "policy": policy_json }),
        &alice.auth(),
    )?
    .ok("createSpace umbrae")?;
    let got = pds
        .get(
            "com.atproto.space.getSpace",
            &[("space", &space_str)],
            &alice.auth(),
        )?
        .ok("getSpace")?
        .json();
    let stored = map(&got["policy"]).and_then(|m| Policy::from_map(&m).map_err(|e| e.to_string()));
    report.check(
        "umbrae: the PDS stores the group policy exactly, and it passes check_policy",
        match stored {
            Ok(p) if p == wanted && check_policy(&space, &p).is_ok() => Ok(space_str.clone()),
            Ok(p) => Err(format!("{p:?}")),
            Err(e) => Err(e),
        },
    );

    // Name the group, add Bob.
    let write = |who: &Account,
                 collection: &str,
                 rkey: &str,
                 record: &Value|
     -> Result<Resp, String> {
        pds.post(
            "com.atproto.space.createRecord",
            &json!({ "space": space_str, "repo": who.did, "collection": collection, "rkey": rkey, "record": record }),
            &who.auth(),
        )
    };
    let group = json!({ "$type": GROUP, "name": "close friends", "createdAt": CREATED });
    write(alice, GROUP, GROUP_RKEY, &group)?.ok("group record")?;
    pds.post(
        "com.atproto.memberspace.putMembers",
        &json!({ "space": space_str, "members": [{ "did": bob.did, "read": true, "write": true }] }),
        &alice.auth(),
    )?
    .ok("putMembers umbrae")?;

    // Alice posts; Bob replies and likes, into the parent's space.
    let post_rkey = "3mbaaaaaaaab2";
    let post = json!({ "$type": POST, "text": "only for you", "createdAt": CREATED });
    let post_uri = space
        .record(&alice.did, POST, post_rkey)
        .map_err(|e| e.to_string())?;
    let post_cid = write(alice, POST, post_rkey, &post)?.ok("post")?.json()["cid"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let parent = json!({ "uri": post_uri.to_string(), "cid": post_cid });
    let reply_into =
        reply_space(&bob.did, &Target::Hidden(post_uri.clone())).map_err(|e| e.to_string())?;
    let like_into = like_space(&bob.did, &post_uri).map_err(|e| e.to_string())?;
    report.check(
        "umbrae: a reply and a like go into the parent's space",
        if reply_into.as_ref() == Some(&space) && like_into == space {
            Ok("same space".into())
        } else {
            Err(format!("{reply_into:?} {like_into}"))
        },
    );
    let reply = json!({ "$type": POST, "text": "thanks", "createdAt": CREATED,
        "reply": { "root": parent, "parent": parent } });
    let like = json!({ "$type": LIKE, "subject": parent, "createdAt": CREATED });
    let reply_uri = space
        .record(&bob.did, POST, "3mbaaaaaaaab3")
        .map_err(|e| e.to_string())?;
    let r = write(bob, POST, "3mbaaaaaaaab3", &reply)?.ok("reply")?;
    let reply_cid_ok = r.json()["cid"] == json!(cid_of(&reply)?);
    write(bob, LIKE, "3mbaaaaaaaab4", &like)?.ok("like")?;
    // A repost and a same-group quote, written wherever the helpers say.
    // The URIs checked later are the group's, so a helper that answered
    // any other space fails the sync and visibility checks below too.
    let write_in = |into: &SpaceRef,
                    who: &Account,
                    collection: &str,
                    rkey: &str,
                    record: &Value|
     -> Result<Resp, String> {
        pds.post(
            "com.atproto.space.createRecord",
            &json!({ "space": into.to_string(), "repo": who.did, "collection": collection, "rkey": rkey, "record": record }),
            &who.auth(),
        )
    };
    let repost_into = repost_space(&bob.did, &post_uri).map_err(|e| e.to_string())?;
    let quote_into = quote_space(&bob.did, &Target::Hidden(post_uri.clone()))
        .map_err(|e| e.to_string())?
        .ok_or("quote_space gave no space for a hidden quote")?;
    let repost = json!({ "$type": REPOST, "subject": parent, "createdAt": CREATED });
    let quote = json!({ "$type": POST, "text": "this", "createdAt": CREATED,
        "embed": { "$type": "app.bsky.embed.record", "record": parent } });
    let repost_uri = space
        .record(&bob.did, REPOST, "3mbaaaaaaaab6")
        .map_err(|e| e.to_string())?;
    let quote_uri = space
        .record(&bob.did, POST, "3mbaaaaaaaab7")
        .map_err(|e| e.to_string())?;
    let rp = write_in(&repost_into, bob, REPOST, "3mbaaaaaaaab6", &repost)?;
    let qt = write_in(&quote_into, bob, POST, "3mbaaaaaaaab7", &quote)?;
    report.check(
        "umbrae: a repost and a quote go into the post's space, and the PDS takes both",
        if repost_into == space && quote_into == space && rp.status == 200 && qt.status == 200 {
            Ok("same space".into())
        } else {
            Err(format!(
                "{repost_into} {quote_into} repost HTTP {} {}, quote HTTP {} {}",
                rp.status,
                rp.error_name(),
                qt.status,
                qt.error_name()
            ))
        },
    );
    report.check(
        "umbrae: leaks_hidden refuses a public quote of the hidden post; the reply's CID matches the PDS",
        {
            let quote = json!({ "$type": "app.bsky.feed.post", "text": "look",
                "embed": { "$type": "app.bsky.embed.record", "record": parent } });
            if leaks_hidden(&lexjson::to_drisl(&quote)?) && reply_cid_ok {
                Ok("leaks_hidden".into())
            } else {
                Err(format!(
                    "leak check failed or reply CID differs ({reply_cid_ok})"
                ))
            }
        },
    );

    // Carol, outside, writes into her own repo for the space.
    let carol_post = json!({ "$type": POST, "text": "let me in", "createdAt": CREATED });
    let carol_write = write(carol, POST, "3mbaaaaaaaab5", &carol_post)?;

    // An app syncs through Bob's delegation.
    let synced = sync(pds, dir, &space, bob, None)?;
    let expect: BTreeSet<_> = [alice.did.clone(), bob.did.clone()].into();
    let got: BTreeSet<_> = synced.writers.iter().cloned().collect();
    report.check(
        "umbrae: the writer set is Alice and Bob; Carol's write isn't tracked",
        // Carol's PDS accepts the write into her own repo; only then does
        // leaving her out of the writer set prove anything.
        if carol_write.status != 200 {
            Err(format!(
                "carol's write was refused (HTTP {} {}), so the writer set proves nothing",
                carol_write.status,
                carol_write.error_name()
            ))
        } else if got == expect {
            Ok(format!("carol's write: HTTP {}", carol_write.status))
        } else {
            Err(format!("{got:?}"))
        },
    );
    let state = state_of(&space, &synced);
    report.check(
        "umbrae: policy and member list rebuilt from what the PDS published",
        if state.policy.as_ref() == Some(&wanted)
            && state.members.len() == 1
            && state.members.get(&bob.did)
                == Some(MemberAccess {
                    read: true,
                    write: true,
                })
        {
            Ok("bob read+write".into())
        } else {
            Err(format!("{state:?}"))
        },
    );
    let records = umbrae_records(&space, &synced);
    let bad: Vec<_> = records
        .iter()
        .filter(|(_, v)| v.is_err())
        .map(|(u, v)| format!("{} {v:?}", u.rkey()))
        .collect();
    let kinds: Vec<_> = records
        .iter()
        .map(|(_, v)| match v {
            Ok(Some(Record::Post(p))) if p.reply.is_some() => "reply",
            Ok(Some(Record::Post(p)))
                if p.quote.as_ref().and_then(|q| q.target.hidden()) == Some(&post_uri) =>
            {
                "quote"
            }
            Ok(Some(Record::Repost(r))) if r.subject.target.hidden() == Some(&post_uri) => "repost",
            Ok(Some(Record::Post(_))) => "post",
            Ok(Some(Record::Like(_))) => "like",
            Ok(Some(Record::Group(_))) => "group",
            _ => "?",
        })
        .collect();
    report.check(
        "umbrae: every synced record validates (group, post, reply, like, repost, quote)",
        if bad.is_empty()
            && records.len() == 6
            && ["group", "post", "reply", "like", "repost", "quote"]
                .iter()
                .all(|k| kinds.contains(k))
        {
            Ok(kinds.join(", "))
        } else {
            Err(format!("{kinds:?} {bad:?}"))
        },
    );

    let ctx = Ctx(BTreeSet::new());
    let a = Some(alice.did.as_str());
    let b = Some(bob.did.as_str());
    let c = Some(carol.did.as_str());
    let carol_uri = space
        .record(&carol.did, POST, "3mbaaaaaaaab5")
        .map_err(|e| e.to_string())?;
    let views = [
        can_view_space(a, &state, &ctx),
        can_view_space(b, &state, &ctx),
        !can_view_space(c, &state, &ctx),
        !can_view_space(None, &state, &ctx),
        can_view_record(a, &reply_uri, &state, &ctx),
        can_view_record(b, &post_uri, &state, &ctx),
        !can_view_record(c, &post_uri, &state, &ctx),
        !can_view_record(a, &carol_uri, &state, &ctx),
        can_write(&bob.did, &state, &ctx),
        !can_write(&carol.did, &state, &ctx),
        can_view_repost(a, &repost_uri, &state, &post_uri, &state, &ctx),
        !can_view_repost(c, &repost_uri, &state, &post_uri, &state, &ctx),
        can_view_record(a, &quote_uri, &state, &ctx),
    ];
    report.check(
        "umbrae: Alice and Bob see the posts; Carol and signed-out viewers don't",
        if views.iter().all(|v| *v) {
            Ok(format!("{} decisions", views.len()))
        } else {
            Err(format!("{views:?}"))
        },
    );
    report.check(
        "umbrae: members see the member list; outsiders don't",
        match (
            visible_members(b, &state, &ctx),
            visible_members(c, &state, &ctx),
        ) {
            (Some(m), None) if m.get(&bob.did).is_some() => Ok(format!("{} member(s)", m.len())),
            other => Err(format!("{other:?}")),
        },
    );
    let blocked = Ctx(BTreeSet::from([(bob.did.clone(), alice.did.clone())]));
    report.check(
        "umbrae: a block between Bob and Alice hides the group from Bob",
        if !can_view_space(b, &state, &blocked) && can_view_space(a, &state, &blocked) {
            Ok("hidden".into())
        } else {
            Err("still visible".into())
        },
    );

    // Carol can't sync the group at all.
    let token = delegation(pds, &space_str, carol)?;
    let key = SigningKey::random(&mut OsRng);
    let r = pds.post(
        "com.atproto.space.authorizeSpaceSync",
        &json!({ "space": space_str, "credentialKey": didkey::format_p256(&key.verifying_key().into()), "delegationToken": token }),
        &vec![],
    )?;
    report.check(
        "umbrae: an outsider gets no credential for the group",
        expect_refusal(&r, Some("SpaceNotFound")),
    );

    // Alice removes Bob; a fresh sync (through Alice) follows.
    pds.post(
        "com.atproto.memberspace.removeMembers",
        &json!({ "space": space_str, "dids": [bob.did] }),
        &alice.auth(),
    )?
    .ok("removeMembers")?;
    let after = sync(pds, dir, &space, alice, None)?;
    let state = state_of(&space, &after);
    report.check(
        "umbrae: after removal Bob's member record is gone, and so are his view and his reply",
        if state.members.get(&bob.did).is_none()
            && !can_view_space(b, &state, &ctx)
            && !can_view_record(a, &reply_uri, &state, &ctx)
            && !can_view_repost(a, &repost_uri, &state, &post_uri, &state, &ctx)
            && !can_view_record(a, &quote_uri, &state, &ctx)
            && can_view_record(a, &post_uri, &state, &ctx)
        {
            Ok(format!("{} member(s) left", state.members.len()))
        } else {
            Err(format!("{state:?}"))
        },
    );
    Ok(())
}

/// A shared list: Alice owns it, Bob subscribes read-only, Carol is out.
pub(crate) fn lists(
    pds: &Pds,
    dir: &crate::plc::Directory,
    report: &mut Report,
    alice: &Account,
    bob: &Account,
    carol: &Account,
) -> Result<(), String> {
    const LIST_SKEY: &str = "3mbbbbbbbbbc2";
    let space = list_space(&alice.did, LIST_SKEY).map_err(|e| e.to_string())?;
    let space_str = space.to_string();
    let wanted = list_policy(None);
    let mut policy_json = json!({ "$type": "com.atproto.memberspace.policy" });
    for (k, v) in wanted.to_map() {
        if let D::Bool(b) = v {
            policy_json[k] = json!(b);
        }
    }
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": LIST_SPACE_TYPE, "skey": LIST_SKEY, "policy": policy_json }),
        &alice.auth(),
    )?
    .ok("createSpace list")?;
    let got = pds
        .get(
            "com.atproto.space.getSpace",
            &[("space", &space_str)],
            &alice.auth(),
        )?
        .ok("getSpace list")?
        .json();
    let stored = map(&got["policy"]).and_then(|m| Policy::from_map(&m).map_err(|e| e.to_string()));
    report.check(
        "lists: the PDS stores the shared-list policy (members unpublished), and it passes check_list_policy",
        match stored {
            Ok(p) if p == wanted && check_list_policy(&space, &p).is_ok() => Ok(space_str.clone()),
            Ok(p) => Err(format!("{p:?}")),
            Err(e) => Err(e),
        },
    );
    let write = |who: &Account, collection: &str, rkey: &str, record: &Value| {
        pds.post(
            "com.atproto.space.createRecord",
            &json!({ "space": space_str, "repo": who.did, "collection": collection, "rkey": rkey, "record": record }),
            &who.auth(),
        )
    };
    let list = json!({ "$type": LIST, "purpose": "mute", "name": "noisy", "createdAt": CREATED });
    write(alice, LIST, SELF_RKEY, &list)?.ok("list record")?;
    let entry = json!({ "$type": LISTITEM, "subject": carol.did, "createdAt": CREATED });
    write(alice, LISTITEM, "3mbaaaaaaaac2", &entry)?.ok("list item")?;
    let s = subscriber();
    pds.post(
        "com.atproto.memberspace.putMembers",
        &json!({ "space": space_str, "members": [{ "did": bob.did, "read": s.read, "write": s.write }] }),
        &alice.auth(),
    )?
    .ok("putMembers list")?;
    // A subscriber's own PDS takes a write into their repo; the list's
    // owner never counts it.
    let bob_entry = json!({ "$type": LISTITEM, "subject": alice.did, "createdAt": CREATED });
    let bob_write = write(bob, LISTITEM, "3mbaaaaaaaac3", &bob_entry)?;
    // Bob reads it: only Alice writes, her records validate, and no member
    // records are published.
    let synced = sync(pds, dir, &space, bob, None)?;
    let empty = Vec::new();
    let records = synced.repos.get(&alice.did).unwrap_or(&empty);
    let mut kinds = Vec::new();
    let mut bad = Vec::new();
    let mut members = 0;
    for r in records {
        if r.collection == "com.atproto.memberspace.member" {
            members += 1;
            continue;
        }
        let uri = space
            .record(&alice.did, &r.collection, &r.rkey)
            .map_err(|e| e.to_string())?;
        match validate_list_record(&uri, &r.value) {
            Ok(Some(ListRecord::List(l))) if l.name == "noisy" => kinds.push("list"),
            Ok(Some(ListRecord::Item(i))) if i.subject == carol.did => kinds.push("item"),
            Ok(None) => {}
            other => bad.push(format!("{} {other:?}", r.rkey)),
        }
    }
    kinds.sort();
    report.check(
        "lists: a subscriber reads the list and its entry; their own write isn't tracked, and no member list is published",
        if bob_write.status != 200 {
            Err(format!(
                "bob's write was refused (HTTP {} {}), so the writer set proves nothing",
                bob_write.status,
                bob_write.error_name()
            ))
        } else if synced.writers == [alice.did.clone()]
            && kinds == ["item", "list"]
            && bad.is_empty()
            && members == 0
        {
            Ok("1 list, 1 item, 0 member records".into())
        } else {
            Err(format!(
                "writers {:?} kinds {kinds:?} bad {bad:?} members {members}",
                synced.writers
            ))
        },
    );
    // Carol, not subscribed, gets nothing.
    let token = delegation(pds, &space_str, carol)?;
    let key = SigningKey::random(&mut OsRng);
    let r = pds.post(
        "com.atproto.space.authorizeSpaceSync",
        &json!({ "space": space_str, "credentialKey": didkey::format_p256(&key.verifying_key().into()), "delegationToken": token }),
        &vec![],
    )?;
    report.check(
        "lists: a non-subscriber gets no credential for the list",
        expect_refusal(&r, Some("SpaceNotFound")),
    );
    Ok(())
}

/// A 1×1 PNG, for the hidden profile's avatar.
const PNG_1X1: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";

/// A private account: Alice's followers space holds her hidden profile,
/// whose avatar is a blob, and a gated post. Bob is an approved follower;
/// Carol isn't.
pub(crate) fn followers(
    pds: &Pds,
    dir: &crate::plc::Directory,
    report: &mut Report,
    alice: &Account,
    bob: &Account,
    carol: &Account,
) -> Result<(), String> {
    let space = followers_space(&alice.did).map_err(|e| e.to_string())?;
    let space_str = space.to_string();
    let wanted = group_policy(None);
    let mut policy_json = json!({ "$type": "com.atproto.memberspace.policy" });
    for (k, v) in wanted.to_map() {
        if let D::Bool(b) = v {
            policy_json[k] = json!(b);
        }
    }
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": SPACE_TYPE, "skey": space.skey(), "policy": policy_json }),
        &alice.auth(),
    )?
    .ok("createSpace followers")?;
    let got = pds
        .get(
            "com.atproto.space.getSpace",
            &[("space", &space_str)],
            &alice.auth(),
        )?
        .ok("getSpace followers")?
        .json();
    let stored = map(&got["policy"]).and_then(|m| Policy::from_map(&m).map_err(|e| e.to_string()));
    report.check(
        "followers: the PDS takes skey followers with the group policy, and it passes check_policy",
        match stored {
            Ok(p) if p == wanted && check_policy(&space, &p).is_ok() => Ok(space_str.clone()),
            Ok(p) => Err(format!("{p:?}")),
            Err(e) => Err(e),
        },
    );

    // The avatar: a PNG uploaded to Alice's PDS and referenced only here.
    let png = base64::engine::general_purpose::STANDARD
        .decode(PNG_1X1)
        .map_err(|e| e.to_string())?;
    let avatar_cid = Cid::for_raw(&png);
    let blob = pds
        .post_bytes(
            "com.atproto.repo.uploadBlob",
            "image/png",
            &png,
            &alice.auth(),
        )?
        .ok("uploadBlob")?
        .json()["blob"]
        .clone();
    let write = |who: &Account, collection: &str, rkey: &str, record: &Value| {
        pds.post(
            "com.atproto.space.createRecord",
            &json!({ "space": space_str, "repo": who.did, "collection": collection, "rkey": rkey, "record": record }),
            &who.auth(),
        )
    };
    let profile = json!({ "$type": PROFILE, "displayName": "Alice",
        "website": "https://alice.example", "avatar": blob, "createdAt": CREATED });
    write(alice, PROFILE, SELF_RKEY, &profile)?.ok("profile")?;
    let post_rkey = "3mbaaaaaaaae2";
    let post_uri = space
        .record(&alice.did, POST, post_rkey)
        .map_err(|e| e.to_string())?;
    let post = json!({ "$type": POST, "text": "followers only", "createdAt": CREATED });
    let post_cid = write(alice, POST, post_rkey, &post)?
        .ok("followers post")?
        .json()["cid"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    pds.post(
        "com.atproto.memberspace.putMembers",
        &json!({ "space": space_str, "members": [{ "did": bob.did, "read": true, "write": true }] }),
        &alice.auth(),
    )?
    .ok("putMembers followers")?;
    let parent = json!({ "uri": post_uri.to_string(), "cid": post_cid });
    let reply_rkey = "3mbaaaaaaaae3";
    let reply_uri = space
        .record(&bob.did, POST, reply_rkey)
        .map_err(|e| e.to_string())?;
    let reply = json!({ "$type": POST, "text": "hello", "createdAt": CREATED,
        "reply": { "root": parent, "parent": parent } });
    write(bob, POST, reply_rkey, &reply)?.ok("follower reply")?;
    let threadgate = json!({ "$type": THREADGATE, "post": post_uri.to_string(),
        "allow": [{ "$type": RULE_FOLLOWER }], "hiddenReplies": [reply_uri.to_string()],
        "createdAt": CREATED });
    write(alice, THREADGATE, post_rkey, &threadgate)?.ok("threadgate")?;
    let postgate = json!({ "$type": POSTGATE, "post": post_uri.to_string(),
        "embeddingRules": [{ "$type": RULE_DISABLE }], "createdAt": CREATED });
    write(alice, POSTGATE, post_rkey, &postgate)?.ok("postgate")?;

    // Bob syncs, and every record validates.
    let synced = sync(pds, dir, &space, bob, None)?;
    let mut kinds = Vec::new();
    let mut bad = Vec::new();
    for (u, v) in umbrae_records(&space, &synced) {
        match v {
            Ok(Some(Record::Profile(p)))
                if p.avatar.as_ref().map(|a| a.cid) == Some(avatar_cid) =>
            {
                kinds.push("profile")
            }
            Ok(Some(Record::Post(p))) if p.reply.is_some() => kinds.push("reply"),
            Ok(Some(Record::Post(_))) => kinds.push("post"),
            Ok(Some(Record::Threadgate(g)))
                if g.post == post_uri
                    && g.allow == Some(vec![ReplyRule::Follower])
                    && g.hidden_replies == [reply_uri.clone()] =>
            {
                kinds.push("threadgate")
            }
            Ok(Some(Record::Postgate(g))) if g.post == post_uri && g.disable_quotes => {
                kinds.push("postgate")
            }
            other => bad.push(format!("{} {} {other:?}", u.collection(), u.rkey())),
        }
    }
    kinds.sort();
    report.check(
        "followers: a follower's sync validates the profile (avatar intact), the post, a reply and both gates",
        if bad.is_empty() && kinds == ["post", "postgate", "profile", "reply", "threadgate"] {
            Ok(kinds.join(", "))
        } else {
            Err(format!("{kinds:?} {bad:?}"))
        },
    );
    let state = state_of(&space, &synced);
    let profile_uri = space
        .record(&alice.did, PROFILE, SELF_RKEY)
        .map_err(|e| e.to_string())?;
    let ctx = Ctx(BTreeSet::new());
    report.check(
        "followers: the approved follower sees the profile; Carol and signed-out viewers don't",
        if can_view_record(Some(&bob.did), &profile_uri, &state, &ctx)
            && !can_view_record(Some(&carol.did), &profile_uri, &state, &ctx)
            && !can_view_record(None, &profile_uri, &state, &ctx)
            && can_write(&bob.did, &state, &ctx)
        {
            Ok("bob only".into())
        } else {
            Err(format!("{state:?}"))
        },
    );

    // The avatar isn't public, but the follower can fetch it. The space
    // fetch proves the blob is there, so the public refusal means something.
    let avatar = avatar_cid.to_string();
    let public = pds.get(
        "com.atproto.sync.getBlob",
        &[("did", &alice.did), ("cid", &avatar)],
        &vec![],
    )?;
    let listed = pds
        .get(
            "com.atproto.sync.listBlobs",
            &[("did", &alice.did)],
            &vec![],
        )?
        .ok("listBlobs")?
        .json();
    let in_listing = listed["cids"]
        .as_array()
        .is_some_and(|a| a.iter().any(|c| c == &json!(avatar)));
    let via_space = pds.get(
        "com.atproto.space.getBlob",
        &[
            ("space", &space_str),
            ("repo", &alice.did),
            ("cid", &avatar),
        ],
        &credential_headers(&synced.credential, &alice.did, &synced.key),
    )?;
    report.check(
        "followers: the avatar isn't served or listed publicly; the follower gets it through space getBlob, and it hashes to its CID",
        match (expect_refusal(&public, Some("BlobNotFound")), in_listing) {
            (Ok(refused), false)
                if via_space.status == 200 && Cid::for_raw(&via_space.body) == avatar_cid =>
            {
                Ok(format!(
                    "public {refused}; space getBlob {} bytes",
                    via_space.body.len()
                ))
            }
            (public, listed) => Err(format!(
                "public {public:?}, listed {listed}, space getBlob HTTP {} {}",
                via_space.status,
                via_space.error_name()
            )),
        },
    );
    Ok(())
}

/// What the stand-in serving app holds for a profile's audiences.
struct Held(Vec<SpaceState>);

impl umbrae::profile::AudienceSource for Held {
    fn state(&self, space: &SpaceRef) -> Option<&SpaceState> {
        self.0.iter().find(|s| s.space == *space)
    }
    fn admits(&self, _: &str) -> bool {
        false
    }
}

/// The one profile: Alice keeps it in her profile space, which has no
/// members. An app reads it on her delegation and shows it to her
/// followers; Bob can't read the space himself.
pub(crate) fn profile(
    pds: &Pds,
    dir: &crate::plc::Directory,
    report: &mut Report,
    alice: &Account,
    bob: &Account,
    carol: &Account,
) -> Result<(), String> {
    use umbrae::profile::{can_view_profile, can_view_profile_blob};
    use umbrae::space::profile_space;
    use umbrae_lexicons::AUDIENCE_FOLLOWERS;

    let space = profile_space(&alice.did).map_err(|e| e.to_string())?;
    let space_str = space.to_string();
    let wanted = group_policy(None);
    let mut policy_json = json!({ "$type": "com.atproto.memberspace.policy" });
    for (k, v) in wanted.to_map() {
        if let D::Bool(b) = v {
            policy_json[k] = json!(b);
        }
    }
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": SPACE_TYPE, "skey": space.skey(), "policy": policy_json }),
        &alice.auth(),
    )?
    .ok("createSpace profile")?;

    let png = base64::engine::general_purpose::STANDARD
        .decode(PNG_1X1)
        .map_err(|e| e.to_string())?;
    let avatar_cid = Cid::for_raw(&png);
    let blob = pds
        .post_bytes(
            "com.atproto.repo.uploadBlob",
            "image/png",
            &png,
            &alice.auth(),
        )?
        .ok("uploadBlob")?
        .json()["blob"]
        .clone();
    let record = json!({ "$type": PROFILE, "displayName": "Alice", "avatar": blob,
        "audiences": [{ "$type": AUDIENCE_FOLLOWERS }], "createdAt": CREATED });
    pds.post(
        "com.atproto.space.putRecord",
        &json!({ "space": space_str, "repo": alice.did, "collection": PROFILE,
            "rkey": SELF_RKEY, "record": record }),
        &alice.auth(),
    )?
    .ok("putRecord profile")?;

    // The app syncs on Alice's delegation; Bob's own is refused.
    let synced = sync(pds, dir, &space, alice, None)?;
    let state = state_of(&space, &synced);
    let bob_token = delegation(pds, &space_str, bob)?;
    let bob_direct = expect_refusal(
        &authorize_with(pds, &space_str, Some(&bob_token))?,
        Some("SpaceNotFound"),
    );
    let uri = space
        .record(&alice.did, PROFILE, SELF_RKEY)
        .map_err(|e| e.to_string())?;
    let found = umbrae_records(&space, &synced)
        .into_iter()
        .find(|(u, _)| *u == uri)
        .map(|(_, v)| v);
    let profile = match found {
        Some(Ok(Some(Record::Profile(p)))) => *p,
        other => return Err(format!("profile space record: {other:?}")),
    };
    report.check(
        "profile: the one profile validates with its audiences, its space passes check_policy with no members, and a non-owner's delegation is refused as SpaceNotFound",
        match (&state.policy, &bob_direct) {
            (Some(p), Ok(refused))
                if check_policy(&space, p).is_ok()
                    && state.members.is_empty()
                    && profile.audiences.as_ref().is_some_and(|a| a.len() == 1) =>
            {
                Ok(format!("members none; bob {refused}"))
            }
            (p, b) => Err(format!(
                "policy {p:?}, members {}, bob {b:?}",
                state.members.len()
            )),
        },
    );

    // The app's view: Bob is an approved follower (from the followers
    // space), Carol isn't.
    let followers = followers_space(&alice.did).map_err(|e| e.to_string())?;
    let held = Held(vec![state_of(
        &followers,
        &sync(pds, dir, &followers, alice, None)?,
    )]);
    let ctx = Ctx(BTreeSet::new());
    let via_space = pds.get(
        "com.atproto.space.getBlob",
        &[
            ("space", &space_str),
            ("repo", &alice.did),
            ("cid", &avatar_cid.to_string()),
        ],
        &credential_headers(&synced.credential, &alice.did, &synced.key),
    )?;
    report.check(
        "profile: a follower sees it and its avatar, which the app fetches through the profile space; Carol sees neither",
        if can_view_profile(Some(&bob.did), &uri, &profile, &state, &held, &ctx)
            && can_view_profile_blob(Some(&bob.did), &avatar_cid, &uri, &profile, &state, &held, &ctx)
            && !can_view_profile(Some(&carol.did), &uri, &profile, &state, &held, &ctx)
            && via_space.status == 200
            && Cid::for_raw(&via_space.body) == avatar_cid
        {
            Ok(format!("avatar {} bytes", via_space.body.len()))
        } else {
            Err(format!(
                "space getBlob HTTP {} {}",
                via_space.status,
                via_space.error_name()
            ))
        },
    );

    // Migration: Alice deletes the legacy followers copy, which shares the
    // avatar. The profile space still serves it; the public side never does.
    let del = pds
        .post(
            "com.atproto.space.deleteRecord",
            &json!({ "space": followers.to_string(), "repo": alice.did,
                "collection": PROFILE, "rkey": SELF_RKEY }),
            &alice.auth(),
        )?
        .status;
    let fresh = sync(pds, dir, &space, alice, None)?;
    let after = pds.get(
        "com.atproto.space.getBlob",
        &[
            ("space", &space_str),
            ("repo", &alice.did),
            ("cid", &avatar_cid.to_string()),
        ],
        &credential_headers(&fresh.credential, &alice.did, &fresh.key),
    )?;
    let public = pds.get(
        "com.atproto.sync.getBlob",
        &[("did", &alice.did), ("cid", &avatar_cid.to_string())],
        &vec![],
    )?;
    report.check(
        "profile: after the legacy copy is deleted, the shared avatar still comes from the profile space and never publicly",
        match (del, after.status, expect_refusal(&public, Some("BlobNotFound"))) {
            (200, 200, Ok(p)) if Cid::for_raw(&after.body) == avatar_cid => {
                Ok(format!("space getBlob 200; public {p}"))
            }
            (d, a, p) => Err(format!("delete {d}, space getBlob {a}, public {p:?}")),
        },
    );

    // Misconfigured profile spaces show to nobody: Carol's has an unpublished
    // member list with Bob in it (he reads the record directly), Bob's is
    // public read (anyone gets a credential without a delegation).
    let admit_all = AdmitAll;
    let (cspace, cstate, cprof) = misconfigured_profile(pds, dir, carol, false, false, Some(bob))?;
    let curi = cspace
        .record(&carol.did, PROFILE, SELF_RKEY)
        .map_err(|e| e.to_string())?;
    let bob_reads = sync(pds, dir, &cspace, bob, None).map(|b| {
        b.repos
            .get(&carol.did)
            .is_some_and(|rs| rs.iter().any(|r| r.collection == PROFILE))
    });
    let cshown = [&carol.did, &alice.did]
        .iter()
        .any(|v| can_view_profile(Some(v), &curi, &cprof, &cstate, &admit_all, &ctx));
    report.check(
        "profile: a profile space with an unpublished member list shows to nobody, though its hidden member reads the record",
        match &bob_reads {
            Ok(true) if cstate.members.is_empty() && !cshown => {
                Ok("members seen 0; bob reads it; shown to nobody".into())
            }
            b => Err(format!("bob {b:?}, members {}, shown {cshown}", cstate.members.len())),
        },
    );
    let (bspace, bstate, bprof) = misconfigured_profile(pds, dir, bob, true, true, None)?;
    let anon = authorize_with(pds, &bspace.to_string(), None)?;
    let buri = bspace
        .record(&bob.did, PROFILE, SELF_RKEY)
        .map_err(|e| e.to_string())?;
    let bshown = [&bob.did, &carol.did]
        .iter()
        .any(|v| can_view_profile(Some(v), &buri, &bprof, &bstate, &admit_all, &ctx));
    report.check(
        "profile: a public-read profile space shows to nobody, though anyone gets a credential for it",
        if anon.status == 200 && !bshown {
            Ok("anonymous credential; shown to nobody".into())
        } else {
            Err(format!("anon HTTP {}, shown {bshown}", anon.status))
        },
    );
    Ok(())
}

/// A serving app that admits everyone and holds no audience spaces.
struct AdmitAll;

impl umbrae::profile::AudienceSource for AdmitAll {
    fn state(&self, _: &SpaceRef) -> Option<&SpaceState> {
        None
    }
    fn admits(&self, _: &str) -> bool {
        true
    }
}

/// `authorizeSpaceSync` with an optional delegation, for checking refusals.
fn authorize_with(pds: &Pds, space: &str, token: Option<&str>) -> Result<Resp, String> {
    let key = SigningKey::random(&mut OsRng);
    let kid = didkey::format_p256(&key.verifying_key().into());
    let mut body = json!({ "space": space, "credentialKey": kid });
    if let Some(t) = token {
        body["delegationToken"] = json!(t);
    }
    pds.post("com.atproto.space.authorizeSpaceSync", &body, &vec![])
}

/// A profile space with the given policy flags and optionally a member,
/// holding a profile shown to everyone; synced on the owner's delegation.
fn misconfigured_profile(
    pds: &Pds,
    dir: &crate::plc::Directory,
    owner: &Account,
    public_read: bool,
    publish_members: bool,
    member: Option<&Account>,
) -> Result<(SpaceRef, SpaceState, umbrae_lexicons::Profile), String> {
    let space = umbrae::space::profile_space(&owner.did).map_err(|e| e.to_string())?;
    let s = space.to_string();
    let policy = json!({ "$type": "com.atproto.memberspace.policy", "publicRead": public_read,
        "publicWrite": false, "publishPolicy": true, "publishMembers": publish_members });
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": SPACE_TYPE, "skey": space.skey(), "policy": policy }),
        &owner.auth(),
    )?
    .ok("createSpace misconfigured profile")?;
    if let Some(m) = member {
        pds.post(
            "com.atproto.memberspace.putMembers",
            &json!({ "space": s, "members": [{ "did": m.did, "read": true, "write": false }] }),
            &owner.auth(),
        )?
        .ok("putMembers misconfigured profile")?;
    }
    let record = json!({ "$type": PROFILE, "displayName": "Secret",
        "audiences": [{ "$type": umbrae_lexicons::AUDIENCE_EVERYONE }], "createdAt": CREATED });
    pds.post(
        "com.atproto.space.putRecord",
        &json!({ "space": s, "repo": owner.did, "collection": PROFILE,
            "rkey": SELF_RKEY, "record": record }),
        &owner.auth(),
    )?
    .ok("putRecord misconfigured profile")?;
    let synced = sync(pds, dir, &space, owner, None)?;
    let state = state_of(&space, &synced);
    let uri = space
        .record(&owner.did, PROFILE, SELF_RKEY)
        .map_err(|e| e.to_string())?;
    let profile = umbrae_records(&space, &synced)
        .into_iter()
        .find_map(|(u, v)| match v {
            Ok(Some(Record::Profile(p))) if u == uri => Some(*p),
            _ => None,
        })
        .ok_or("no misconfigured profile")?;
    Ok((space, state, profile))
}

/// A 1x1 PNG with `tag` after its end: a distinct blob that still sniffs as
/// PNG, so each space's picture has its own CID.
fn tagged_png(tag: &str) -> Result<Vec<u8>, String> {
    let mut png = base64::engine::general_purpose::STANDARD
        .decode(PNG_1X1)
        .map_err(|e| e.to_string())?;
    png.extend_from_slice(tag.as_bytes());
    Ok(png)
}

/// Upload `bytes` as a PNG for `who`: the blob ref and its CID.
pub(crate) fn upload_png(pds: &Pds, who: &Account, tag: &str) -> Result<(Value, Cid), String> {
    let png = tagged_png(tag)?;
    let blob = pds
        .post_bytes(
            "com.atproto.repo.uploadBlob",
            "image/png",
            &png,
            &who.auth(),
        )?
        .ok("uploadBlob")?
        .json()["blob"]
        .clone();
    Ok((blob, Cid::for_raw(&png)))
}

/// Space `getBlob` with a credential from `synced`.
pub(crate) fn space_blob(
    pds: &Pds,
    space: &SpaceRef,
    repo: &str,
    cid: &Cid,
    synced: &Synced,
) -> Result<Resp, String> {
    pds.get(
        "com.atproto.space.getBlob",
        &[
            ("space", &space.to_string()),
            ("repo", repo),
            ("cid", &cid.to_string()),
        ],
        &credential_headers(&synced.credential, repo, &synced.key),
    )
}

/// Mod lists with pictures: Alice's personal list in only-me, which she
/// applies through her own subscription, and her shared list, which Bob
/// subscribes to with his own action. Fresh accounts: the sync flow makes
/// the shared accounts' only-me spaces later.
pub(crate) fn list_pictures(
    pds: &Pds,
    dir: &crate::plc::Directory,
    report: &mut Report,
) -> Result<(), String> {
    use umbrae::community::can_view_list_subscription;
    use umbrae::list::{list_action, ListAction};
    use umbrae::space::{only_me_policy, only_me_space};
    use umbrae_lexicons::{List, ListSubscription, Purpose, LIST_SUBSCRIPTION};

    let alice = crate::create_account(pds, "lpalice")?;
    let bob = crate::create_account(pds, "lpbob")?;
    let carol = crate::create_account(pds, "lpcarol")?;
    let personal_only = |who: &Account| -> Result<SpaceRef, String> {
        let me = only_me_space(&who.did).map_err(|e| e.to_string())?;
        pds.post(
            "com.atproto.space.createSpace",
            &json!({ "spaceType": SPACE_TYPE, "skey": SELF_RKEY,
                "policy": { "$type": "com.atproto.personalspace.policy" } }),
            &who.auth(),
        )?
        .ok("createSpace only-me")?;
        Ok(me)
    };
    let create = |space: &SpaceRef, who: &Account, collection: &str, rkey: &str, record: Value| {
        pds.post(
            "com.atproto.space.createRecord",
            &json!({ "space": space.to_string(), "repo": who.did, "collection": collection,
                "rkey": rkey, "record": record }),
            &who.auth(),
        )
    };
    let cid_of_write = |r: Resp, what: &str| -> Result<String, String> {
        Ok(r.ok(what)?.json()["cid"]
            .as_str()
            .unwrap_or_default()
            .to_owned())
    };
    let subscription = |list: &SpaceRecordUri, cid: &str, action: &str| {
        json!({ "$type": LIST_SUBSCRIPTION, "list": { "uri": list.to_string(), "cid": cid },
            "action": action, "createdAt": CREATED })
    };

    // Alice's personal mod list, with a picture, and her own subscription
    // to it with block.
    let me = personal_only(&alice)?;
    let (blob_a, cid_a) = upload_png(pds, &alice, "only-me")?;
    let list_rkey = "3mbaaaaaaaf22";
    let list_uri = me
        .record(&alice.did, LIST, list_rkey)
        .map_err(|e| e.to_string())?;
    let list_cid = cid_of_write(
        create(
            &me,
            &alice,
            LIST,
            list_rkey,
            json!({ "$type": LIST, "purpose": "mod", "name": "spam", "avatar": blob_a, "createdAt": CREATED }),
        )?,
        "only-me list",
    )?;
    create(
        &me,
        &alice,
        LIST_SUBSCRIPTION,
        "3mbaaaaaaaf23",
        subscription(&list_uri, &list_cid, "block"),
    )?
    .ok("alice's own subscription")?;
    let synced = sync(pds, dir, &me, &alice, None)?;
    let mut list: Option<List> = None;
    let mut subs: Vec<ListSubscription> = Vec::new();
    let mut bad = Vec::new();
    for (u, v) in umbrae_records(&me, &synced) {
        match v {
            Ok(Some(Record::List(l))) if u == list_uri => list = Some(l),
            Ok(Some(Record::ListSubscription(s))) => subs.push(s),
            other => bad.push(format!("{u}: {other:?}")),
        }
    }
    let state = SpaceState::new(me.clone(), Some(only_me_policy()));
    let own = space_blob(pds, &me, &alice.did, &cid_a, &synced)?;
    let public = pds.get(
        "com.atproto.sync.getBlob",
        &[("did", &alice.did), ("cid", &cid_a.to_string())],
        &vec![],
    )?;
    let ctx = Ctx(BTreeSet::new());
    let sub_uri = me
        .record(&alice.did, LIST_SUBSCRIPTION, "3mbaaaaaaaf23")
        .map_err(|e| e.to_string())?;
    report.check(
        "list pictures: Alice's mod list in only-me validates with its picture; her own subscription applies it as block; space getBlob serves her the bytes, public getBlob refuses",
        match (&list, subs.as_slice(), expect_refusal(&public, Some("BlobNotFound"))) {
            (Some(l), [s], Ok(refused))
                if bad.is_empty()
                    && l.purpose == Purpose::Mod
                    && l.avatar.as_ref().map(|a| a.cid) == Some(cid_a)
                    && s.action == Some(ListAction::Block)
                    && list_action(&alice.did, &list_uri, l, [s], false) == Some(ListAction::Block)
                    && list_action(&alice.did, &list_uri, l, [], false).is_none()
                    && can_view_list_subscription(
                        Some(&alice.did),
                        &sub_uri,
                        s,
                        &state,
                        Some(&state),
                        &ctx,
                    )
                    && own.status == 200
                    && Cid::for_raw(&own.body) == cid_a =>
            {
                Ok(format!("block; space getBlob {} bytes; public {refused}", own.body.len()))
            }
            (l, s, p) => Err(format!(
                "list {l:?}, subs {s:?}, public {p:?}, space getBlob HTTP {} {}, bad {bad:?}",
                own.status,
                own.error_name()
            )),
        },
    );

    // Alice's shared list, with its own picture; Bob, a subscriber, mutes
    // with it through his own subscription to its self record.
    const LSKEY: &str = "3mbbbbbbbbbf2";
    let ls = list_space(&alice.did, LSKEY).map_err(|e| e.to_string())?;
    let wanted = list_policy(None);
    let mut policy_json = json!({ "$type": "com.atproto.memberspace.policy" });
    for (k, v) in wanted.to_map() {
        if let D::Bool(b) = v {
            policy_json[k] = json!(b);
        }
    }
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": LIST_SPACE_TYPE, "skey": LSKEY, "policy": policy_json }),
        &alice.auth(),
    )?
    .ok("createSpace list")?;
    let (blob_b, cid_b) = upload_png(pds, &alice, "list-space")?;
    let self_uri = ls
        .record(&alice.did, LIST, SELF_RKEY)
        .map_err(|e| e.to_string())?;
    let self_cid = cid_of_write(
        create(
            &ls,
            &alice,
            LIST,
            SELF_RKEY,
            json!({ "$type": LIST, "purpose": "mod", "name": "shared", "avatar": blob_b, "createdAt": CREATED }),
        )?,
        "shared list",
    )?;
    let s = subscriber();
    pds.post(
        "com.atproto.memberspace.putMembers",
        &json!({ "space": ls.to_string(), "members": [{ "did": bob.did, "read": s.read, "write": s.write }] }),
        &alice.auth(),
    )?
    .ok("putMembers list")?;
    let bme = personal_only(&bob)?;
    let bsub_rkey = "3mbaaaaaaaf24";
    create(
        &bme,
        &bob,
        LIST_SUBSCRIPTION,
        bsub_rkey,
        subscription(&self_uri, &self_cid, "mute"),
    )?
    .ok("bob's subscription")?;
    let bob_ls = sync(pds, dir, &ls, &bob, None)?;
    let shared_list = bob_ls
        .repos
        .get(&alice.did)
        .into_iter()
        .flatten()
        .find(|r| r.collection == LIST && r.rkey == SELF_RKEY)
        .map(|r| validate_list_record(&self_uri, &r.value));
    let bob_me = sync(pds, dir, &bme, &bob, None)?;
    let bob_sub = umbrae_records(&bme, &bob_me)
        .into_iter()
        .find_map(|(_, v)| match v {
            Ok(Some(Record::ListSubscription(s))) => Some(s),
            _ => None,
        });
    let got = space_blob(pds, &ls, &alice.did, &cid_b, &bob_ls)?;
    let cross = space_blob(pds, &ls, &alice.did, &cid_a, &bob_ls)?;
    let public_b = pds.get(
        "com.atproto.sync.getBlob",
        &[("did", &alice.did), ("cid", &cid_b.to_string())],
        &vec![],
    )?;
    let carol_token = delegation(pds, &ls.to_string(), &carol)?;
    let key = SigningKey::random(&mut OsRng);
    let carol_try = pds.post(
        "com.atproto.space.authorizeSpaceSync",
        &json!({ "space": ls.to_string(), "credentialKey": didkey::format_p256(&key.verifying_key().into()), "delegationToken": carol_token }),
        &vec![],
    )?;
    report.check(
        "list pictures: Bob subscribes to Alice's shared mod list's self with mute; it validates and applies as mute for him, its picture comes through his credential, never publicly, and Carol gets no credential",
        match (
            &shared_list,
            &bob_sub,
            expect_refusal(&public_b, Some("BlobNotFound")),
            expect_refusal(&carol_try, Some("SpaceNotFound")),
        ) {
            (Some(Ok(Some(ListRecord::List(l)))), Some(sub), Ok(p), Ok(c))
                if l.avatar.as_ref().map(|a| a.cid) == Some(cid_b)
                    && sub.action == Some(ListAction::Mute)
                    && list_action(&bob.did, &self_uri, l, [sub], true) == Some(ListAction::Mute)
                    && list_action(&bob.did, &self_uri, l, [], true).is_none()
                    && got.status == 200
                    && Cid::for_raw(&got.body) == cid_b =>
            {
                Ok(format!("mute; getBlob {} bytes; public {p}; carol {c}", got.body.len()))
            }
            (l, s, p, c) => Err(format!(
                "list {l:?}, sub {s:?}, public {p:?}, carol {c:?}, getBlob HTTP {} {}",
                got.status,
                got.error_name()
            )),
        },
    );
    // The PDS scopes space getBlob to the space: the only-me picture, the
    // same owner's, isn't served through the list space.
    report.check(
        "list pictures: space getBlob is scoped to the space: Bob's list-space credential can't fetch the only-me list's picture",
        match expect_refusal(&cross, None) {
            Ok(r) if own.status == 200 => Ok(format!("{r}; the owner's own fetch of it was HTTP 200")),
            Ok(r) => Err(format!("{r}, but the owner's fetch failed too: HTTP {}", own.status)),
            Err(e) => Err(format!("{e}: {} bytes", cross.body.len())),
        },
    );
    Ok(())
}

/// Upstream fields on hidden records: a gallery post and a quote whose media
/// is a gallery, then likes and a repost with `via`, in a group of Alice's
/// with Bob in it. The PDS takes every write; Bob's app sync validates the
/// gallery posts and the in-space `via`s, and refuses the like whose `via`
/// names a repost in another group (Bob's in the first group, from `run`).
pub(crate) fn media(
    pds: &Pds,
    dir: &crate::plc::Directory,
    report: &mut Report,
    alice: &Account,
    bob: &Account,
) -> Result<(), String> {
    let space = group_space(&alice.did, "3mbbbbbbbbbg2").map_err(|e| e.to_string())?;
    let space_str = space.to_string();
    let mut policy_json = json!({ "$type": "com.atproto.memberspace.policy" });
    for (k, v) in group_policy(None).to_map() {
        if let D::Bool(b) = v {
            policy_json[k] = json!(b);
        }
    }
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": SPACE_TYPE, "skey": space.skey(), "policy": policy_json }),
        &alice.auth(),
    )?
    .ok("createSpace media")?;
    pds.post(
        "com.atproto.memberspace.putMembers",
        &json!({ "space": space_str, "members": [{ "did": bob.did, "read": true, "write": true }] }),
        &alice.auth(),
    )?
    .ok("putMembers media")?;
    let png = base64::engine::general_purpose::STANDARD
        .decode(PNG_1X1)
        .map_err(|e| e.to_string())?;
    // Each author's gallery uses a blob in their own repo.
    let gallery_of = |who: &Account| -> Result<Value, String> {
        let blob = pds
            .post_bytes(
                "com.atproto.repo.uploadBlob",
                "image/png",
                &png,
                &who.auth(),
            )?
            .ok("uploadBlob media")?
            .json()["blob"]
            .clone();
        let item = json!({ "$type": "app.bsky.embed.gallery#image", "image": blob,
            "alt": "a dot", "aspectRatio": { "width": 1, "height": 1 } });
        Ok(json!({ "$type": "app.bsky.embed.gallery", "items": [item, item] }))
    };
    let write = |who: &Account, collection: &str, rkey: &str, record: &Value| {
        pds.post(
            "com.atproto.space.createRecord",
            &json!({ "space": space_str, "repo": who.did, "collection": collection, "rkey": rkey, "record": record }),
            &who.auth(),
        )
    };
    let cid_of_write = |r: Resp| r.json()["cid"].as_str().unwrap_or_default().to_owned();
    let (g_k, q_k, r_k, l_k, rr_k, bad_k) = (
        "3mbaaaaaaag22",
        "3mbaaaaaaag23",
        "3mbaaaaaaag24",
        "3mbaaaaaaag25",
        "3mbaaaaaaag26",
        "3mbaaaaaaag27",
    );
    let g_uri = space
        .record(&alice.did, POST, g_k)
        .map_err(|e| e.to_string())?;
    let g = json!({ "$type": POST, "text": "two pictures", "createdAt": CREATED,
        "embed": gallery_of(alice)? });
    let g_cid = cid_of_write(write(alice, POST, g_k, &g)?.ok("gallery post")?);
    let g_ref = json!({ "uri": g_uri.to_string(), "cid": g_cid });
    let q = json!({ "$type": POST, "text": "and again", "createdAt": CREATED,
        "embed": { "$type": "app.bsky.embed.recordWithMedia",
            "record": { "$type": "app.bsky.embed.record", "record": g_ref },
            "media": gallery_of(bob)? } });
    write(bob, POST, q_k, &q)?.ok("gallery quote")?;
    // Bob reposts; Alice likes and reposts through his repost.
    let r_uri = space
        .record(&bob.did, REPOST, r_k)
        .map_err(|e| e.to_string())?;
    let r = json!({ "$type": REPOST, "subject": g_ref, "createdAt": CREATED });
    let r_cid = cid_of_write(write(bob, REPOST, r_k, &r)?.ok("repost")?);
    let via = json!({ "uri": r_uri.to_string(), "cid": r_cid });
    let l = json!({ "$type": LIKE, "subject": g_ref, "createdAt": CREATED, "via": via });
    write(alice, LIKE, l_k, &l)?.ok("like via")?;
    let rr = json!({ "$type": REPOST, "subject": g_ref, "createdAt": CREATED, "via": via });
    write(alice, REPOST, rr_k, &rr)?.ok("repost via")?;
    // A via naming Bob's repost in the first group, where Bob no longer is:
    // the PDS can't tell, so the app must.
    let elsewhere = group_space(&alice.did, SKEY)
        .map_err(|e| e.to_string())?
        .record(&bob.did, REPOST, "3mbaaaaaaaab6")
        .map_err(|e| e.to_string())?;
    let bad = json!({ "$type": LIKE, "subject": g_ref, "createdAt": CREATED,
        "via": { "uri": elsewhere.to_string(), "cid": r_cid } });
    let bad_w = write(bob, LIKE, bad_k, &bad)?;

    let synced = sync(pds, dir, &space, bob, None)?;
    let mut kinds = Vec::new();
    let mut refused = Vec::new();
    for (u, v) in umbrae_records(&space, &synced) {
        match (u.collection(), u.rkey(), v) {
            (_, k, Ok(Some(Record::Post(p)))) if k == g_k && p.has_embed && p.quote.is_none() => {
                kinds.push("gallery")
            }
            (_, k, Ok(Some(Record::Post(p))))
                if k == q_k && p.quote.as_ref().and_then(|q| q.target.hidden()) == Some(&g_uri) =>
            {
                kinds.push("quote with gallery")
            }
            (_, k, Ok(Some(Record::Repost(_)))) if k == r_k => kinds.push("repost"),
            (_, k, Ok(Some(Record::Like(x))))
                if k == l_k && x.subject.target.hidden() == Some(&g_uri) =>
            {
                kinds.push("like via")
            }
            (_, k, Ok(Some(Record::Repost(_)))) if k == rr_k => kinds.push("repost via"),
            (_, k, Err(e)) if k == bad_k => refused.push(e),
            (c, k, other) => refused.push(format!("unexpected {c} {k} {other:?}")),
        }
    }
    report.check(
        "media: the PDS takes a gallery post, a quote with gallery media, and likes and reposts with via; Bob's sync validates every one, and refuses only the like whose via names a repost in another group",
        if kinds.len() == 5
            && bad_w.status == 200
            && refused == ["invalid record: a hidden via must be a repost in the same space"]
        {
            Ok(kinds.join(", "))
        } else {
            Err(format!(
                "{kinds:?}; refused {refused:?}; bad via write HTTP {} {}",
                bad_w.status,
                bad_w.error_name()
            ))
        },
    );
    Ok(())
}
