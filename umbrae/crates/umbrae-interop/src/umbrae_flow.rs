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
const CREATED: &str = "2025-01-13T10:00:00.000Z";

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
            // Aurora-Locus types the entries listWriters#repoWrite; the
            // check "listWriters types its entries ..." fails on that, and
            // this read goes on, so the rest of the run still says something.
            a.iter()
                .filter(|r| {
                    r["$type"] == "com.atproto.space.defs#repoWrite"
                        || (crate::locus_pds()
                            && r["$type"] == "com.atproto.space.listWriters#repoWrite")
                })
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

/// The JSON of `group_policy(None)`, as `createSpace` takes it.
pub(crate) fn group_policy_json() -> Value {
    let mut policy = json!({ "$type": "com.atproto.memberspace.policy" });
    for (k, v) in group_policy(None).to_map() {
        if let D::Bool(b) = v {
            policy[k] = json!(b);
        }
    }
    policy
}

/// Create a space, `Err` naming `what` on failure.
pub(crate) fn create_space(
    pds: &Pds,
    who: &Account,
    space: &SpaceRef,
    policy: Value,
    what: &str,
) -> Result<(), String> {
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": space.space_type(), "skey": space.skey(), "policy": policy }),
        &who.auth(),
    )?
    .ok(what)
    .map(|_| ())
}

/// `putRecord` into a space; the CID of the written record.
pub(crate) fn space_put(
    pds: &Pds,
    who: &Account,
    space: &SpaceRef,
    collection: &str,
    rkey: &str,
    record: &Value,
) -> Result<String, String> {
    Ok(pds
        .post(
            "com.atproto.space.putRecord",
            &json!({ "space": space.to_string(), "repo": who.did, "collection": collection,
                "rkey": rkey, "record": record }),
            &who.auth(),
        )?
        .ok(&format!("putRecord {collection}"))?
        .json()["cid"]
        .as_str()
        .unwrap_or_default()
        .to_owned())
}

/// A serving app holding audience spaces, and admitting some accounts as
/// everyone.
struct Audiences(Vec<SpaceState>, Vec<String>);

impl umbrae::profile::AudienceSource for Audiences {
    fn state(&self, space: &SpaceRef) -> Option<&SpaceState> {
        self.0.iter().find(|s| s.space == *space)
    }
    fn admits(&self, viewer: &str) -> bool {
        self.1.iter().any(|v| v == viewer)
    }
}

/// Upstream fields on existing records, against a real PDS: a hidden post with self-labels
/// and tags, a member's post with too many tags, a list with
/// `descriptionFacets` and `labels`, the profile's `pinnedPost` and
/// `labels`, and a subscription to a public mod list. Each record is
/// written to the PDS, synced back by an app on a member's or the owner's
/// delegation, and validated; then the visibility rules run on what came
/// back.
pub(crate) fn fields(
    pds: &Pds,
    dir: &crate::plc::Directory,
    report: &mut Report,
) -> Result<(), String> {
    use umbrae::list::{public_list_action, PUBLIC_MODLIST};
    use umbrae::profile::{can_view_pinned_post, can_view_profile, PinnedState};
    use umbrae::space::{only_me_space, profile_space};
    use umbrae_lexicons::{AUDIENCE_EVERYONE, AUDIENCE_GROUP, LIST_SUBSCRIPTION};

    let alice = crate::create_account(pds, "fdalice")?;
    let bob = crate::create_account(pds, "fdbob")?;
    let carol = crate::create_account(pds, "fdcarol")?;
    let labels =
        |v: &str| json!({ "$type": "com.atproto.label.defs#selfLabels", "values": [{ "val": v }] });

    // A group with Bob in it. Alice posts with labels and tags; Bob writes
    // a post with nine tags, which the PDS can't refuse.
    let group = group_space(&alice.did, "3mbbbbbbbbbh2").map_err(|e| e.to_string())?;
    create_space(
        pds,
        &alice,
        &group,
        group_policy_json(),
        "createSpace fields group",
    )?;
    pds.post(
        "com.atproto.memberspace.putMembers",
        &json!({ "space": group.to_string(), "members": [{ "did": bob.did, "read": true, "write": true }] }),
        &alice.auth(),
    )?
    .ok("putMembers fields")?;
    let (pk, bad_k) = ("3mbaaaaaaah22", "3mbaaaaaaah23");
    let p_uri = group
        .record(&alice.did, POST, pk)
        .map_err(|e| e.to_string())?;
    let p_cid = space_put(
        pds,
        &alice,
        &group,
        POST,
        pk,
        &json!({ "$type": POST, "text": "content warning", "createdAt": CREATED,
            "labels": labels("graphic-media"), "tags": ["art", "wip"] }),
    )?;
    space_put(
        pds,
        &bob,
        &group,
        POST,
        bad_k,
        &json!({ "$type": POST, "text": "too many", "createdAt": CREATED,
            "tags": ["a", "b", "c", "d", "e", "f", "g", "h", "i"] }),
    )?;
    let g_sync = sync(pds, dir, &group, &bob, None)?;
    let g_state = state_of(&group, &g_sync);
    let mut post_ok = false;
    let mut refused = Vec::new();
    for (u, v) in umbrae_records(&group, &g_sync) {
        match (u.rkey(), v) {
            (k, Ok(Some(Record::Post(p)))) if k == pk => {
                post_ok = p.labels == ["graphic-media"] && p.tags == ["art", "wip"]
            }
            (k, Err(e)) if k == bad_k => refused.push(e),
            (_, other) => refused.push(format!("unexpected {other:?}")),
        }
    }
    report.check(
        "fields: a hidden post's self-labels and tags come back from Bob's sync and validate; a member's post with nine tags, which the PDS took, is refused",
        if post_ok && refused == ["invalid record: tags must be an array of at most 8"] {
            Ok("labels [graphic-media], tags [art, wip]".into())
        } else {
            Err(format!("post {post_ok}; refused {refused:?}"))
        },
    );

    // The profile pins the group post; it shows to the group and to
    // everyone the app admits.
    let prof = profile_space(&alice.did).map_err(|e| e.to_string())?;
    create_space(
        pds,
        &alice,
        &prof,
        group_policy_json(),
        "createSpace fields profile",
    )?;
    space_put(
        pds,
        &alice,
        &prof,
        PROFILE,
        SELF_RKEY,
        &json!({ "$type": PROFILE, "displayName": "Alice", "createdAt": CREATED,
            "labels": labels("!no-unauthenticated"),
            "pinnedPost": { "uri": p_uri.to_string(), "cid": p_cid },
            "audiences": [{ "$type": AUDIENCE_GROUP, "space": group.to_string() }, { "$type": AUDIENCE_EVERYONE }] }),
    )?;
    let p_sync = sync(pds, dir, &prof, &alice, None)?;
    let p_state = state_of(&prof, &p_sync);
    let prof_uri = prof
        .record(&alice.did, PROFILE, SELF_RKEY)
        .map_err(|e| e.to_string())?;
    let profile = umbrae_records(&prof, &p_sync)
        .into_iter()
        .find_map(|(u, v)| match v {
            Ok(Some(Record::Profile(p))) if u == prof_uri => Some(*p),
            _ => None,
        })
        .ok_or("the profile didn't validate")?;
    let app = Audiences(vec![g_state.clone()], vec![carol.did.clone()]);
    let ctx = Ctx(BTreeSet::new());
    let pin = profile.pinned_post.clone().ok_or("no pinned post")?;
    let sees_profile =
        |v: &str| can_view_profile(Some(v), &prof_uri, &profile, &p_state, &app, &ctx);
    let sees_pin = |v: &str| {
        can_view_pinned_post(
            Some(v),
            &alice.did,
            &pin,
            PinnedState::Hidden(Some(&g_state)),
            &ctx,
        )
    };
    report.check(
        "fields: the profile's pinnedPost and labels sync back from the profile space; Bob (in the group) sees the profile and the pinned group post; Carol (admitted as everyone) sees the profile but not the pin",
        if pin.target.hidden() == Some(&p_uri)
            && profile.labels == ["!no-unauthenticated"]
            && sees_profile(&bob.did)
            && sees_pin(&bob.did)
            && sees_profile(&carol.did)
            && !sees_pin(&carol.did)
        {
            Ok(format!("pinned {p_uri}"))
        } else {
            Err(format!(
                "pin {:?}; labels {:?}; bob {}/{}; carol {}/{}",
                pin.target,
                profile.labels,
                sees_profile(&bob.did),
                sees_pin(&bob.did),
                sees_profile(&carol.did),
                sees_pin(&carol.did)
            ))
        },
    );

    // Carol publishes a public mod list; Alice subscribes with block from
    // only-me, where she also keeps a list with facets and labels.
    let pl = pds
        .post(
            "com.atproto.repo.createRecord",
            &json!({ "repo": carol.did, "collection": "app.bsky.graph.list", "rkey": "3mbaaaaaaah24",
                "record": { "$type": "app.bsky.graph.list", "purpose": PUBLIC_MODLIST,
                    "name": "spam", "createdAt": CREATED } }),
            &carol.auth(),
        )?
        .ok("createRecord public list")?
        .json();
    let pl_uri = pl["uri"].as_str().unwrap_or_default().to_owned();
    let me = only_me_space(&alice.did).map_err(|e| e.to_string())?;
    create_space(
        pds,
        &alice,
        &me,
        json!({ "$type": "com.atproto.personalspace.policy" }),
        "createSpace fields only-me",
    )?;
    let (lk, sk) = ("3mbaaaaaaah25", "3mbaaaaaaah26");
    space_put(
        pds,
        &alice,
        &me,
        LIST,
        lk,
        &json!({ "$type": LIST, "purpose": "curate", "name": "artists", "createdAt": CREATED,
            "description": "#art people", "labels": labels("art"),
            "descriptionFacets": [{ "index": { "byteStart": 0, "byteEnd": 4 },
                "features": [{ "$type": "app.bsky.richtext.facet#tag", "tag": "art" }] }] }),
    )?;
    space_put(
        pds,
        &alice,
        &me,
        LIST_SUBSCRIPTION,
        sk,
        &json!({ "$type": LIST_SUBSCRIPTION, "action": "block", "createdAt": CREATED,
            "list": { "uri": pl_uri, "cid": pl["cid"] } }),
    )?;
    let m_sync = sync(pds, dir, &me, &alice, None)?;
    let mut list_ok = false;
    let mut subs = Vec::new();
    for (u, v) in umbrae_records(&me, &m_sync) {
        match v {
            Ok(Some(Record::List(_))) if u.rkey() == lk => list_ok = true,
            Ok(Some(Record::ListSubscription(s))) if u.rkey() == sk => subs.push(s),
            _ => {}
        }
    }
    // The client reads the public list's purpose itself.
    let fetched = pds
        .get(
            "com.atproto.repo.getRecord",
            &[
                ("repo", carol.did.as_str()),
                ("collection", "app.bsky.graph.list"),
                ("rkey", "3mbaaaaaaah24"),
            ],
            &vec![],
        )?
        .ok("getRecord public list")?
        .json();
    let purpose = fetched["value"]["purpose"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let list_uri = umbrae_lexicons::PublicUri::parse(&pl_uri).ok_or("bad public list URI")?;
    let action = public_list_action(&alice.did, &list_uri, &purpose, subs.iter());
    report.check(
        "fields: a list with descriptionFacets and labels, and a block subscription to Carol's public mod list, sync back from only-me and validate; with the purpose read off the public list, public_list_action gives block",
        if list_ok
            && subs.len() == 1
            && matches!(&subs[0].list.target, Target::Public(p) if *p == list_uri)
            && action == Some(umbrae_lexicons::ListAction::Block)
        {
            Ok(format!("{pl_uri} {purpose}: {action:?}"))
        } else {
            Err(format!("list {list_ok}; subs {subs:?}; purpose {purpose}; action {action:?}"))
        },
    );
    Ok(())
}

/// `putRecord` with an optional `validate`, returning the response.
fn put_raw(
    pds: &Pds,
    who: &Account,
    space: &SpaceRef,
    coll: &str,
    rkey: &str,
    record: &Value,
    validate: Option<bool>,
) -> Result<Resp, String> {
    let mut body = json!({ "space": space.to_string(), "repo": who.did, "collection": coll,
        "rkey": rkey, "record": record });
    if let Some(v) = validate {
        body["validate"] = json!(v);
    }
    pds.post("com.atproto.space.putRecord", &body, &who.auth())
}

fn show_resp(r: &Resp) -> String {
    format!("HTTP {} {}", r.status, r.error_name())
}

/// The hidden block and the hidden status, against a real PDS:
/// the block space and its native validation, an app's sync of it on the
/// owner's delegation and `hidden_blocks`; the status's key rule and open
/// embed union at the PDS, and Umbrae's embed rule on what syncs back;
/// only-me read by an app on the owner's delegation; and a blocked group
/// member removed by the owner's client, after which it gets no credential.
pub(crate) fn blocks(
    pds: &Pds,
    dir: &crate::plc::Directory,
    report: &mut Report,
) -> Result<(), String> {
    use umbrae::access::hidden_blocks;
    use umbrae::profile::{can_view_profile, can_view_status};
    use umbrae::space::{blocks_space, only_me_policy, only_me_space, profile_space};
    use umbrae_lexicons::{AUDIENCE_EVERYONE, BSKY_BLOCK, BSKY_STATUS, FOLLOW, STATUS_LIVE};

    let client_dir = std::env::var("CLIENT_DIR").unwrap_or_else(|_| "/client".into());
    let app = crate::labeler_flow::Client::publish(&client_dir, "blocks-app")?;
    let alice = crate::create_account(pds, "bkalice")?;
    let bob = crate::create_account(pds, "bkbob")?;
    let carol = crate::create_account(pds, "bkcarol")?;
    let refused_sync = |space: &SpaceRef, via: &Account| -> Result<Resp, String> {
        let token = delegation(pds, &space.to_string(), via)?;
        authorize_with(pds, &space.to_string(), Some(&token))
    };
    let records_of = |space: &SpaceRef, s: &Synced| -> Vec<(SpaceRecordUri, BTreeMap<String, D>)> {
        s.repos
            .iter()
            .flat_map(|(did, rs)| {
                rs.iter().filter_map(move |r| {
                    space
                        .record(did, &r.collection, &r.rkey)
                        .ok()
                        .map(|u| (u, r.value.clone()))
                })
            })
            .collect()
    };

    // The block space: a personalspace at skey blocks.
    let blocks = blocks_space(&alice.did).map_err(|e| e.to_string())?;
    let personal = json!({ "$type": "com.atproto.personalspace.policy" });
    let c = pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": SPACE_TYPE, "skey": blocks.skey(), "policy": personal }),
        &alice.auth(),
    )?;
    let got = pds
        .get(
            "com.atproto.space.getSpace",
            &[("space", &blocks.to_string())],
            &alice.auth(),
        )?
        .json();
    let stored = map(&got["policy"]).and_then(|m| Policy::from_map(&m).map_err(|e| e.to_string()));
    report.check(
        "blocks: the block space (skey blocks) is created with the personalspace policy, and the stored policy passes check_policy",
        match &stored {
            Ok(p) if c.status == 200 && *p == only_me_policy() && check_policy(&blocks, p).is_ok() => {
                Ok(blocks.to_string())
            }
            other => Err(format!("{} {other:?}", show_resp(&c))),
        },
    );

    // Native validation at the PDS, and Umbrae's on what syncs back.
    let good = json!({ "$type": BSKY_BLOCK, "subject": bob.did, "createdAt": CREATED });
    let bad = json!({ "$type": BSKY_BLOCK, "subject": "not-a-did", "createdAt": CREATED });
    let w_ok = put_raw(
        pds,
        &alice,
        &blocks,
        BSKY_BLOCK,
        "3mbaaaaaaak22",
        &good,
        None,
    )?;
    let w_bad = put_raw(
        pds,
        &alice,
        &blocks,
        BSKY_BLOCK,
        "3mbaaaaaaak23",
        &bad,
        None,
    )?;
    let no_created = json!({ "$type": BSKY_BLOCK, "subject": bob.did });
    let w_nc = put_raw(
        pds,
        &alice,
        &blocks,
        BSKY_BLOCK,
        "3mbaaaaaaak24",
        &no_created,
        None,
    )?;
    let w_off = put_raw(
        pds,
        &alice,
        &blocks,
        BSKY_BLOCK,
        "3mbaaaaaaak25",
        &bad,
        Some(false),
    )?;
    let own = json!({ "$type": BSKY_BLOCK, "subject": alice.did, "createdAt": CREATED });
    let w_own = put_raw(
        pds,
        &alice,
        &blocks,
        BSKY_BLOCK,
        "3mbaaaaaaak26",
        &own,
        None,
    )?;
    let synced = sync(pds, dir, &blocks, &alice, Some(&app.attest(&alice.did)))?;
    let recs = records_of(&blocks, &synced);
    let mut verdicts: Vec<(String, bool)> = recs
        .iter()
        .map(|(u, v)| {
            (
                u.rkey().to_owned(),
                matches!(validate_record(u, v), Ok(Some(Record::Block(_)))),
            )
        })
        .collect();
    verdicts.sort();
    report.check(
        "blocks: the PDS's native validation takes a good block and refuses a non-DID subject and a missing createdAt; validate:false and the owner as subject get through, and Umbrae's validation refuses both on sync",
        if w_ok.status == 200
            && w_bad.status != 200
            && w_nc.status != 200
            && w_off.status == 200
            && w_own.status == 200
            && verdicts
                == [
                    ("3mbaaaaaaak22".to_owned(), true),
                    ("3mbaaaaaaak25".to_owned(), false),
                    ("3mbaaaaaaak26".to_owned(), false),
                ]
        {
            Ok(format!("bad {}; no createdAt {}", show_resp(&w_bad), show_resp(&w_nc)))
        } else {
            Err(format!(
                "ok {}; bad {}; nc {}; off {}; own {}; synced {verdicts:?}",
                show_resp(&w_ok),
                show_resp(&w_bad),
                show_resp(&w_nc),
                show_resp(&w_off),
                show_resp(&w_own)
            ))
        },
    );
    let hidden = hidden_blocks(&blocks, recs.iter().map(|(u, v)| (u, v)));
    let bob_try = refused_sync(&blocks, &bob)?;
    report.check(
        "blocks: an app holding Alice's delegation, with its own attestation, syncs the block space and hidden_blocks gives Bob alone; Bob's own delegation is refused as SpaceNotFound",
        match expect_refusal(&bob_try, Some("SpaceNotFound")) {
            Ok(r) if hidden == BTreeSet::from([bob.did.clone()]) => Ok(format!("bob {r}")),
            other => Err(format!("hidden {hidden:?}; bob {other:?}")),
        },
    );

    // The status, in the profile space beside the profile.
    let prof = profile_space(&alice.did).map_err(|e| e.to_string())?;
    create_space(
        pds,
        &alice,
        &prof,
        group_policy_json(),
        "createSpace blocks profile",
    )?;
    space_put(
        pds,
        &alice,
        &prof,
        PROFILE,
        SELF_RKEY,
        &json!({ "$type": PROFILE, "displayName": "Alice", "createdAt": CREATED,
            "audiences": [{ "$type": AUDIENCE_EVERYONE }] }),
    )?;
    let external = json!({ "$type": "app.bsky.embed.external",
        "external": { "uri": "https://example.com/live", "title": "live", "description": "" } });
    let st = json!({ "$type": BSKY_STATUS, "status": STATUS_LIVE, "embed": external,
        "durationMinutes": 60, "createdAt": CREATED });
    let mut st_img = st.clone();
    st_img["embed"] = json!({ "$type": "app.bsky.embed.images", "images": [] });
    let s_img = put_raw(pds, &alice, &prof, BSKY_STATUS, SELF_RKEY, &st_img, None)?;
    let img_synced = sync(pds, dir, &prof, &alice, Some(&app.attest(&alice.did)))?;
    let status_uri = prof
        .record(&alice.did, BSKY_STATUS, SELF_RKEY)
        .map_err(|e| e.to_string())?;
    let img_verdict = records_of(&prof, &img_synced)
        .iter()
        .find(|(u, _)| *u == status_uri)
        .map(|(u, v)| validate_record(u, v).map(|_| ()).map_err(|e| e.to_string()));
    let s_tid = put_raw(pds, &alice, &prof, BSKY_STATUS, "3mbaaaaaaak27", &st, None)?;
    let s_ok = put_raw(pds, &alice, &prof, BSKY_STATUS, SELF_RKEY, &st, None)?;
    let p_sync = sync(pds, dir, &prof, &alice, Some(&app.attest(&alice.did)))?;
    let p_state = state_of(&prof, &p_sync);
    let p_recs = records_of(&prof, &p_sync);
    let prof_uri = prof
        .record(&alice.did, PROFILE, SELF_RKEY)
        .map_err(|e| e.to_string())?;
    let profile = p_recs
        .iter()
        .find_map(|(u, v)| match validate_record(u, v) {
            Ok(Some(Record::Profile(p))) if *u == prof_uri => Some(*p),
            _ => None,
        });
    let status = p_recs
        .iter()
        .find_map(|(u, v)| match validate_record(u, v) {
            Ok(Some(Record::Status(s))) if *u == status_uri => Some(*s),
            _ => None,
        });
    let everyone = Audiences(vec![], vec![carol.did.clone()]);
    let ctx = Ctx(BTreeSet::new());
    let shows = |v: &str, now: &str| match (&profile, &status) {
        (Some(p), Some(s)) => can_view_status(
            Some(v),
            &status_uri,
            s,
            &prof_uri,
            p,
            &p_state,
            &everyone,
            &ctx,
            now,
            240,
        ),
        _ => false,
    };
    report.check(
        "blocks: a status in the profile space: the PDS takes an images embed (the union is open) and refuses a TID key; Umbrae refuses the images embed on sync; the external one at self validates and shows to an admitted viewer during its hour, and not after",
        if s_img.status == 200
            && matches!(&img_verdict, Some(Err(e)) if e.contains("external only"))
            && s_tid.status != 200
            && s_ok.status == 200
            && profile.as_ref().is_some_and(|p| can_view_profile(Some(&carol.did), &prof_uri, p, &p_state, &everyone, &ctx))
            && shows(&carol.did, "2025-01-13T10:30:00Z")
            && !shows(&carol.did, "2025-01-13T11:00:00Z")
            && !shows(&bob.did, "2025-01-13T10:30:00Z")
        {
            Ok(format!("TID key {}", show_resp(&s_tid)))
        } else {
            Err(format!(
                "images {} -> {img_verdict:?}; tid {}; ok {}; status {status:?}",
                show_resp(&s_img),
                show_resp(&s_tid),
                show_resp(&s_ok)
            ))
        },
    );

    // Only-me, read by an app on the owner's delegation.
    let me = only_me_space(&alice.did).map_err(|e| e.to_string())?;
    create_space(
        pds,
        &alice,
        &me,
        json!({ "$type": "com.atproto.personalspace.policy" }),
        "createSpace blocks only-me",
    )?;
    let f = json!({ "$type": FOLLOW, "subject": bob.did, "createdAt": CREATED });
    space_put(pds, &alice, &me, FOLLOW, "3mbaaaaaaak28", &f)?;
    let m_sync = sync(pds, dir, &me, &alice, Some(&app.attest(&alice.did)))?;
    let held = m_sync.repos.get(&alice.did).is_some_and(|rs| {
        rs.iter()
            .any(|r| r.collection == FOLLOW && r.rkey == "3mbaaaaaaak28")
    });
    let bob_me = refused_sync(&me, &bob)?;
    report.check(
        "blocks: an app holding Alice's only-me delegation, with its attestation, reads her only-me; Bob's own delegation is refused",
        match expect_refusal(&bob_me, Some("SpaceNotFound")) {
            Ok(r) if held => Ok(format!("held; bob {r}")),
            other => Err(format!("held {held}; bob {other:?}")),
        },
    );

    // A blocked group member: the owner's client removes Bob, who can then
    // get no credential for the group.
    let group = group_space(&alice.did, "3mbbbbbbbbbk2").map_err(|e| e.to_string())?;
    create_space(
        pds,
        &alice,
        &group,
        group_policy_json(),
        "createSpace blocks group",
    )?;
    pds.post(
        "com.atproto.memberspace.putMembers",
        &json!({ "space": group.to_string(), "members": [{ "did": bob.did, "read": true, "write": true }] }),
        &alice.auth(),
    )?
    .ok("putMembers blocks group")?;
    let before = refused_sync(&group, &bob)?;
    for blocked in &hidden {
        pds.post(
            "com.atproto.memberspace.removeMembers",
            &json!({ "space": group.to_string(), "dids": [blocked] }),
            &alice.auth(),
        )?
        .ok("removeMembers blocked")?;
    }
    let after = refused_sync(&group, &bob)?;
    let g_state = state_of(&group, &sync(pds, dir, &group, &alice, None)?);
    report.check(
        "blocks: Bob gets a credential for Alice's group; once her client removes the accounts she blocks, his delegation is refused and he's off the published member list",
        match expect_refusal(&after, Some("SpaceNotFound")) {
            Ok(r) if before.status == 200 && g_state.members.get(&bob.did).is_none() => {
                Ok(format!("before HTTP 200; after {r}"))
            }
            other => Err(format!("before {}; after {other:?}; members {:?}", show_resp(&before), g_state.members)),
        },
    );
    Ok(())
}

/// Hidden verification: the native record in a group, by its
/// authority, checked by the PDS's native validation on write, and synced
/// back and validated for a member; a member's own verification in the
/// group, which the PDS takes, refused by Umbrae.
pub(crate) fn vouches(
    pds: &Pds,
    dir: &crate::plc::Directory,
    report: &mut Report,
) -> Result<(), String> {
    use umbrae_lexicons::BSKY_VERIFICATION;
    let alice = crate::create_account(pds, "vfalice")?;
    let bob = crate::create_account(pds, "vfbob")?;
    let carol = crate::create_account(pds, "vfcarol")?;
    let group = group_space(&alice.did, "3mbbbbbbbbbv2").map_err(|e| e.to_string())?;
    create_space(
        pds,
        &alice,
        &group,
        group_policy_json(),
        "createSpace vouches group",
    )?;
    pds.post(
        "com.atproto.memberspace.putMembers",
        &json!({ "space": group.to_string(), "members": [{ "did": bob.did, "read": true, "write": true }] }),
        &alice.auth(),
    )?
    .ok("putMembers vouches")?;
    let v = |subject: &str, handle: &str| {
        json!({ "$type": BSKY_VERIFICATION, "subject": subject, "handle": handle,
            "displayName": "Carol", "createdAt": CREATED })
    };
    let (ak, bad_k, bk) = ("3mbaaaaaaav22", "3mbaaaaaaav23", "3mbaaaaaaav24");
    let w_ok = put_raw(
        pds,
        &alice,
        &group,
        BSKY_VERIFICATION,
        ak,
        &v(&carol.did, "vfcarol.test"),
        None,
    )?;
    let w_bad = put_raw(
        pds,
        &alice,
        &group,
        BSKY_VERIFICATION,
        bad_k,
        &v(&carol.did, "not a handle"),
        None,
    )?;
    let w_bob = put_raw(
        pds,
        &bob,
        &group,
        BSKY_VERIFICATION,
        bk,
        &v(&carol.did, "vfcarol.test"),
        None,
    )?;
    let synced = sync(pds, dir, &group, &bob, None)?;
    let state = state_of(&group, &synced);
    let ctx = Ctx(BTreeSet::new());
    let a_uri = group
        .record(&alice.did, BSKY_VERIFICATION, ak)
        .map_err(|e| e.to_string())?;
    let mut alices = None;
    let mut refused = Vec::new();
    for (u, r) in umbrae_records(&group, &synced) {
        match r {
            Ok(Some(Record::Verification(x))) if u == a_uri => alices = Some(*x),
            Err(e) if u.author() == bob.did => refused.push(e),
            other => refused.push(format!("unexpected {u}: {other:?}")),
        }
    }
    report.check(
        "vouches: Alice's native verification of Carol in her group passes the PDS's validation and syncs back valid for Bob, who may see it while Carol, outside, may not; a bad handle is refused by the PDS; Bob's own verification in the group, which the PDS takes, is refused by Umbrae",
        match &alices {
            Some(x)
                if w_ok.status == 200
                    && w_bad.status != 200
                    && w_bob.status == 200
                    && x.subject == carol.did
                    && x.handle == "vfcarol.test"
                    && can_view_record(Some(&bob.did), &a_uri, &state, &ctx)
                    && !can_view_record(Some(&carol.did), &a_uri, &state, &ctx)
                    && refused.len() == 1
                    && refused[0].contains("by the authority") =>
            {
                Ok(format!("bad handle {}", show_resp(&w_bad)))
            }
            other => Err(format!(
                "{other:?}; ok {}; bad {}; bob {}; refused {refused:?}",
                show_resp(&w_ok),
                show_resp(&w_bad),
                show_resp(&w_bob)
            )),
        },
    );
    Ok(())
}

/// Starter packs, reference lists, opt-outs and `via` on follow:
/// Alice's pack in her group names a reference list of Bob and Dave and a
/// generator; Bob opts out; Dave's sync validates every record, and the
/// pack shows Dave alone. Bob follows Dave from the pack in hidden mode,
/// with `via` naming it; a public follow carrying that `via` is one the
/// leak check refuses.
pub(crate) fn packs(
    pds: &Pds,
    dir: &crate::plc::Directory,
    report: &mut Report,
) -> Result<(), String> {
    use umbrae::list::starterpack_accounts;
    use umbrae::space::only_me_space;
    use umbrae_lexicons::{FEED_GENERATOR, FOLLOW, LIST_OPT_OUT, STARTERPACK};
    let alice = crate::create_account(pds, "spalice")?;
    let bob = crate::create_account(pds, "spbob")?;
    let dave = crate::create_account(pds, "spdave")?;
    let group = group_space(&alice.did, "3mbbbbbbbbbp2").map_err(|e| e.to_string())?;
    create_space(
        pds,
        &alice,
        &group,
        group_policy_json(),
        "createSpace packs group",
    )?;
    pds.post(
        "com.atproto.memberspace.putMembers",
        &json!({ "space": group.to_string(), "members": [
            { "did": bob.did, "read": true, "write": true },
            { "did": dave.did, "read": true, "write": true }] }),
        &alice.auth(),
    )?
    .ok("putMembers packs")?;
    let (lk, gk, pk, ok_k) = (
        "3mbaaaaaaap22",
        "3mbaaaaaaap23",
        "3mbaaaaaaap24",
        "3mbaaaaaaap25",
    );
    let l_cid = space_put(
        pds,
        &alice,
        &group,
        LIST,
        lk,
        &json!({ "$type": LIST, "purpose": "reference", "name": "artists", "createdAt": CREATED }),
    )?;
    for (k, who) in [("3mbaaaaaaap26", &bob), ("3mbaaaaaaap27", &dave)] {
        space_put(
            pds,
            &alice,
            &group,
            LISTITEM,
            k,
            &json!({ "$type": LISTITEM, "subject": who.did, "list": lk, "createdAt": CREATED }),
        )?;
    }
    let g_uri = group
        .record(&alice.did, FEED_GENERATOR, gk)
        .map_err(|e| e.to_string())?;
    let g_cid = space_put(
        pds,
        &alice,
        &group,
        FEED_GENERATOR,
        gk,
        &json!({ "$type": FEED_GENERATOR, "service": "did:web:feeds.example#umbrae_feed",
            "displayName": "Art", "createdAt": CREATED }),
    )?;
    let p_uri = group
        .record(&alice.did, STARTERPACK, pk)
        .map_err(|e| e.to_string())?;
    let p_cid = space_put(
        pds,
        &alice,
        &group,
        STARTERPACK,
        pk,
        &json!({ "$type": STARTERPACK, "name": "Artists", "list": lk, "createdAt": CREATED,
            "feeds": [{ "uri": g_uri.to_string(), "cid": g_cid }] }),
    )?;
    let l_uri = group
        .record(&alice.did, LIST, lk)
        .map_err(|e| e.to_string())?;
    space_put(
        pds,
        &bob,
        &group,
        LIST_OPT_OUT,
        ok_k,
        &json!({ "$type": LIST_OPT_OUT, "subject": { "uri": l_uri.to_string(), "cid": l_cid }, "createdAt": CREATED }),
    )?;

    let synced = sync(pds, dir, &group, &dave, None)?;
    let state = state_of(&group, &synced);
    let ctx = Ctx(BTreeSet::new());
    let (mut list, mut pack, mut items, mut opts, mut bad) =
        (None, None, Vec::new(), Vec::new(), Vec::new());
    for (u, r) in umbrae_records(&group, &synced) {
        match r {
            Ok(Some(Record::List(l))) if u == l_uri => list = Some(l),
            Ok(Some(Record::Starterpack(p))) if u == p_uri => pack = Some(*p),
            Ok(Some(Record::ListItem(i))) => items.push(i),
            Ok(Some(Record::ListOptOut(o))) => opts.push((u, o)),
            Ok(Some(Record::FeedGenerator(_))) => {}
            other => bad.push(format!("{u}: {other:?}")),
        }
    }
    let shown = match (&list, &pack) {
        (Some(l), Some(p)) => starterpack_accounts(
            Some(&dave.did),
            &p_uri,
            p,
            &l_uri,
            l,
            items.iter(),
            opts.iter().map(|(u, o)| (u, o)),
            |v: &str| can_view_record(Some(v), &l_uri, &state, &ctx),
        ),
        _ => None,
    };
    report.check(
        "packs: Alice's starter pack, reference list, items and generator, and Bob's opt-out, written to her group, sync back valid for Dave; the pack shows Dave and leaves out Bob, who opted out",
        if bad.is_empty() && shown.as_deref() == Some(&[dave.did.clone()][..]) {
            Ok(format!("{} items, {} opt-out", items.len(), opts.len()))
        } else {
            Err(format!("shown {shown:?}; unexpected {bad:?}"))
        },
    );

    // Bob follows Dave from the pack, in hidden mode.
    let me = only_me_space(&bob.did).map_err(|e| e.to_string())?;
    create_space(
        pds,
        &bob,
        &me,
        json!({ "$type": "com.atproto.personalspace.policy" }),
        "createSpace packs only-me",
    )?;
    let via = json!({ "uri": p_uri.to_string(), "cid": p_cid });
    space_put(
        pds,
        &bob,
        &me,
        FOLLOW,
        "3mbaaaaaaap2a",
        &json!({ "$type": FOLLOW, "subject": dave.did, "via": via, "createdAt": CREATED }),
    )?;
    let m_sync = sync(pds, dir, &me, &bob, None)?;
    let verdicts: Vec<String> = umbrae_records(&me, &m_sync)
        .iter()
        .map(|(u, r)| format!("{} {}: {r:?}", u.collection(), u.rkey()))
        .collect();
    let follow_ok = umbrae_records(&me, &m_sync).iter().any(|(u, r)| {
        u.rkey() == "3mbaaaaaaap2a"
            && matches!(r, Ok(Some(Record::Follow(f))) if f.subject == dave.did)
    });
    let public = json!({ "$type": "app.bsky.graph.follow", "subject": dave.did, "via": via, "createdAt": CREATED });
    let leaks = leaks_hidden(&lexjson::to_drisl(&public)?);
    let clean =
        json!({ "$type": "app.bsky.graph.follow", "subject": dave.did, "createdAt": CREATED });
    report.check(
        "packs: Bob's hidden follow of Dave with via naming the pack syncs back valid from his only-me; a public follow carrying the same via fails the leak check, and one without it passes",
        if follow_ok && leaks && !leaks_hidden(&lexjson::to_drisl(&clean)?) {
            Ok("hidden follow with via; public via refused".into())
        } else {
            Err(format!("follow {follow_ok}; leaks {leaks}; synced {verdicts:?}"))
        },
    );
    Ok(())
}

/// A group served through an app (`tools.umbrae.space.*`), and the 0.11.0
/// ban on hidden replies to public posts, against the PDS.
///
/// Alice hands the stand-in app her group; Bob, a member who never
/// delegated, is served from that copy, Carol isn't. Bob writes, straight
/// to the PDS, a hidden reply to Carol's public post and a hidden quote of
/// it: the PDS accepts both (it doesn't run Umbrae validation), and the app
/// drops the reply at sync while it serves the quote. Carol, not a member,
/// isn't notified of the quote, nor of Alice's mention, until she's added;
/// Bob, once removed, loses the copy and his mention.
pub(crate) fn served_groups(
    pds: &Pds,
    dir: &crate::plc::Directory,
    report: &mut Report,
    alice: &Account,
    bob: &Account,
    carol: &Account,
) -> Result<(), String> {
    use umbrae::app::{is_fresh, serves_space};
    use umbrae::notification::{record_notification_shown, space_notify_targets};
    use umbrae::private::NotifyReason;
    use umbrae_core::tokens::{self, TokenKind};

    let space = group_space(&alice.did, "3mbbbbbbbbd22").map_err(|e| e.to_string())?;
    create_space(
        pds,
        alice,
        &space,
        group_policy_json(),
        "createSpace served group",
    )?;
    pds.post(
        "com.atproto.memberspace.putMembers",
        &json!({ "space": space.to_string(), "members": [{ "did": bob.did, "read": true, "write": true }] }),
        &alice.auth(),
    )?
    .ok("putMembers served group")?;
    let public = format!("at://{}/app.bsky.feed.post/3mbaaaaaaabz2", carol.did);
    let public_ref =
        json!({ "uri": public, "cid": Cid::for_drisl(b"carol's public post").to_string() });
    let mention = |did: &str| {
        json!({ "index": { "byteStart": 0, "byteEnd": 2 },
            "features": [{ "$type": "app.bsky.richtext.facet#mention", "did": did }] })
    };
    space_put(
        pds,
        alice,
        &space,
        POST,
        "3mbaaaaaaabz3",
        &json!({ "$type": POST, "text": "hi all", "createdAt": CREATED,
            "facets": [mention(&bob.did), mention(&carol.did)] }),
    )?;
    let reply = pds.post(
        "com.atproto.space.putRecord",
        &json!({ "space": space.to_string(), "repo": bob.did, "collection": POST, "rkey": "3mbaaaaaaabz4",
            "record": { "$type": POST, "text": "replying to Carol", "createdAt": CREATED,
                "reply": { "root": public_ref, "parent": public_ref } } }),
        &bob.auth(),
    )?;
    space_put(
        pds,
        bob,
        &space,
        POST,
        "3mbaaaaaaabz5",
        &json!({ "$type": POST, "text": "quoting Carol", "createdAt": CREATED,
            "embed": { "$type": "app.bsky.embed.record", "record": public_ref } }),
    )?;
    let at = |who: &Account, rkey: &str| {
        space
            .record(&who.did, POST, rkey)
            .map_err(|e| e.to_string())
    };
    let (post_uri, reply_uri, quote_uri) = (
        at(alice, "3mbaaaaaaabz3")?,
        at(bob, "3mbaaaaaaabz4")?,
        at(bob, "3mbaaaaaaabz5")?,
    );

    // The app syncs on Alice's delegation (her handoff).
    let s = sync(pds, dir, &space, alice, None)?;
    let state = state_of(&space, &s);
    let records = umbrae_records(&space, &s);
    let verdict = |u: &SpaceRecordUri| records.iter().find(|(x, _)| x == u).map(|(_, v)| v.clone());
    let exp = tokens::parse(TokenKind::Credential, &s.credential)
        .map(|p| p.claims.exp)
        .unwrap_or(0);
    let now = crate::now();
    let fresh = is_fresh(Some(exp), true, now);
    let ctx = Ctx(BTreeSet::new());
    let served = |who: &Account, st: &SpaceState, fresh: bool| {
        serves_space(&who.did, st, fresh, false, &ctx)
    };
    report.check(
        "space reading: an app holding Alice's group by her handoff serves it to Bob, a member who never delegated, and to Alice; Carol gets nothing; once the credential lapses, nobody is served",
        if fresh
            && served(alice, &state, fresh)
            && served(bob, &state, fresh)
            && !served(carol, &state, fresh)
            && !is_fresh(Some(exp), true, exp + 1)
            && !served(alice, &state, is_fresh(Some(exp), true, exp + 1))
        {
            Ok(format!("credential good for {} s", exp - now))
        } else {
            Err(format!("fresh {fresh}; exp {exp}; now {now}"))
        },
    );

    let reply_dropped =
        matches!(&verdict(&reply_uri), Some(Err(e)) if e.contains("can't reply to a public one"));
    let quote_ok =
        matches!(&verdict(&quote_uri), Some(Ok(Some(Record::Post(p)))) if p.quote.is_some());
    let value_of = |u: &SpaceRecordUri| {
        s.repos
            .get(u.author())
            .and_then(|rs| {
                rs.iter()
                    .find(|r| r.collection == u.collection() && r.rkey == u.rkey())
            })
            .map(|r| r.value.clone())
    };
    let reply_targets = value_of(&reply_uri)
        .map(|v| space_notify_targets(&reply_uri, &v, None))
        .unwrap_or_default();
    let quote_targets = value_of(&quote_uri)
        .map(|v| space_notify_targets(&quote_uri, &v, None))
        .unwrap_or_default();
    let quote_to_carol = quote_targets
        .iter()
        .any(|t| t.recipient == carol.did && t.reason == NotifyReason::Quote);
    report.check(
        "the ban: Bob's hidden reply to Carol's public post, written straight to the PDS, is accepted there and dropped at the app's sync, notifying nobody; its twin, a hidden quote of the same post, validates and targets Carol",
        if reply.status == 200 && reply_dropped && reply_targets.is_empty() && quote_ok && quote_to_carol {
            Ok("reply dropped; quote served".into())
        } else {
            Err(format!(
                "write HTTP {}; reply {:?}; quote {:?}; targets {reply_targets:?} / {quote_targets:?}",
                reply.status,
                verdict(&reply_uri),
                verdict(&quote_uri)
            ))
        },
    );

    // Carol isn't a member: neither the quote nor Alice's mention reaches
    // her. Bob gets the mention. Then Carol is added, and both reach her.
    let shown = |who: &Account, u: &SpaceRecordUri, st: &SpaceState| {
        record_notification_shown(&who.did, u, st, &ctx, true)
    };
    let before = (
        shown(carol, &quote_uri, &state),
        shown(carol, &post_uri, &state),
        shown(bob, &post_uri, &state),
    );
    pds.post(
        "com.atproto.memberspace.putMembers",
        &json!({ "space": space.to_string(), "members": [
            { "did": bob.did, "read": true, "write": true },
            { "did": carol.did, "read": true, "write": false }] }),
        &alice.auth(),
    )?
    .ok("putMembers carol")?;
    let with_carol = state_of(&space, &sync(pds, dir, &space, alice, None)?);
    let after = (
        shown(carol, &quote_uri, &with_carol),
        shown(carol, &post_uri, &with_carol),
    );
    report.check(
        "notifications in a group: a hidden quote of Carol's public post, and a mention of her, reach her only once she's a member; Bob, a member, gets his mention",
        match (before, after) {
            ((false, false, true), (true, true)) => Ok("nothing, then both".into()),
            other => Err(format!("{other:?}")),
        },
    );

    // Bob is removed: at the next sync the app serves him nothing, and his
    // mention is gone.
    pds.post(
        "com.atproto.memberspace.removeMembers",
        &json!({ "space": space.to_string(), "dids": [bob.did] }),
        &alice.auth(),
    )?
    .ok("removeMembers served group")?;
    let s2 = sync(pds, dir, &space, alice, None)?;
    let without_bob = state_of(&space, &s2);
    report.check(
        "space reading: after Bob's removal and the next sync, the app serves him nothing (SpaceNotFound) and his mention no longer shows; Carol, still a member, is served",
        if !served(bob, &without_bob, true)
            && !shown(bob, &post_uri, &without_bob)
            && served(carol, &without_bob, true)
        {
            Ok("unserved".into())
        } else {
            Err("still served".into())
        },
    );
    Ok(())
}
