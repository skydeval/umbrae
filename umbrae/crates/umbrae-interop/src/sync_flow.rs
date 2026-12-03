//! `umbrae-sync` end to end against the reference PDS, as an app would run
//! it: authorize with a notification registration (confirmed over TLS),
//! sync a group in full, persist the cursor and credential, get a real
//! `notifySpaceUpdate` when a member posts, sync incrementally from the
//! restored cursor, and see a removed member leave the writer set. Then an
//! only-me space with a bookmark, readable by its owner alone, and the
//! owner's notification choice there. Then a group deleted while we're
//! registered for it: the host's `spaceDeleted` notice parses as such, and
//! authorizing again answers `SpaceDeleted`. Last, a group whose owner is
//! taken down at the host and restored.
//!
//! The other host notice, `registrationExpired`, isn't checked: the
//! reference PDS sends it on the first update after a registration lapses,
//! and a registration lapses with its credential, ten minutes after
//! authorizing, a wait the run can't afford.

use crate::umbrae_flow::delegation;
use crate::{Account, Pds, Report};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::io::Read;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use umbrae::notify::NewPosts;
use umbrae::space::{group_policy, group_space, only_me_space, ONLY_ME_SKEY};
use umbrae::SPACE_TYPE;
use umbrae_core::drisl::Value as D;
use umbrae_core::Cid;
use umbrae_lexicons::{Record, BOOKMARK, GROUP, GROUP_RKEY, NOTIFICATION_PREFS, POST, SELF_RKEY};
use umbrae_sync::notify::{self, Notification, Update};
use umbrae_sync::{
    authorize, sync_space, Authorize, Checked, Credential, Identity, Method, Notify, RepoChange,
    Request, ResolveError, Response, SpaceCursor, Transport, TransportError,
};

const SKEY: &str = "3mbbbbbbbbbb5";
const CREATED: &str = "2025-01-14T10:00:00.000Z";
const NOTIFY_BIND: &str = "0.0.0.0:2583";

/// Run a future whose I/O is all blocking, so it's ready on first poll.
pub(crate) fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::yield_now();
    }
}

pub(crate) struct Blocking<'a>(pub &'a ureq::Agent);

impl Transport for Blocking<'_> {
    async fn send(&self, req: Request) -> Result<Response, TransportError> {
        let url = req.url();
        let mut r = match req.method {
            Method::Get => self.0.get(&url),
            Method::Post => self.0.post(&url),
        };
        for (k, v) in &req.query {
            r = r.query(k, v);
        }
        for (k, v) in &req.headers {
            r = r.set(k, v);
        }
        let res = match &req.body {
            Some(b) => r.send_json(b.clone()),
            None => r.call(),
        };
        let res = match res {
            Ok(r) | Err(ureq::Error::Status(_, r)) => r,
            Err(_) => return Err(TransportError::Unreachable),
        };
        let status = res.status();
        let headers = res
            .headers_names()
            .into_iter()
            .filter_map(|n| res.header(&n).map(|v| (n.clone(), v.to_owned())))
            .collect();
        let mut body = Vec::new();
        res.into_reader()
            .take(32 * 1024 * 1024)
            .read_to_end(&mut body)
            .map_err(|_| TransportError::Other)?;
        Ok(Response {
            status,
            headers,
            body,
        })
    }
}

/// Every account lives on the one PDS; keys come from the mock PLC.
pub(crate) struct Plc<'a> {
    pub dir: &'a crate::plc::Directory,
    pub pds: &'a str,
}

impl umbrae_sync::Directory for Plc<'_> {
    async fn resolve(&self, did: &str, _refresh: bool) -> Result<Identity, ResolveError> {
        if self.dir.op(did).is_none() {
            return Err(ResolveError::NotFound);
        }
        Ok(Identity {
            pds: self.pds.to_owned(),
            signing_key: self.dir.key(did, "atproto"),
            kem_key: self.dir.key(did, "atproto_kem"),
            label_key: None,
        })
    }
}

#[derive(Default)]
struct Inbox {
    token: Option<String>,
    confirmed: usize,
    refused: usize,
    notifications: Vec<Notification>,
    /// Each recorded notification's space and update `$type`, as sent.
    types: Vec<(String, String)>,
}

/// The notification endpoint: confirms registrations carrying our token,
/// and records notifications that do.
fn serve_notifications(inbox: Arc<Mutex<Inbox>>) {
    let server =
        tiny_http::Server::http(NOTIFY_BIND).unwrap_or_else(|e| panic!("bind {NOTIFY_BIND}: {e}"));
    std::thread::spawn(move || {
        for mut req in server.incoming_requests() {
            let mut body = Vec::new();
            let _ = req.as_reader().take(64 * 1024).read_to_end(&mut body);
            let path = req.url().split('?').next().unwrap_or("").to_owned();
            let authorization = req
                .headers()
                .iter()
                .find(|h| h.field.equiv("Authorization"))
                .map(|h| h.value.as_str().to_owned());
            let managed =
                crate::community_flow::handle(req.url(), &path, &body, authorization.as_deref())
                    .or_else(|| {
                        crate::private_flow::handle(
                            req.url(),
                            &path,
                            &body,
                            authorization.as_deref(),
                        )
                    })
                    .or_else(|| {
                        crate::label_space_flow::handle(req.url(), authorization.as_deref())
                    });
            let mut ib = inbox.lock().unwrap();
            let expected = ib.token.clone().unwrap_or_default();
            let (status, reply) = if let Some(answer) = managed {
                answer
            } else if path == format!("/xrpc/{}", notify::CONFIRM_NSID) {
                match notify::parse_confirmation(&body) {
                    Ok(c) if notify::token_matches(&expected, &c.token) => {
                        ib.confirmed += 1;
                        (200, c.reply())
                    }
                    _ => {
                        ib.refused += 1;
                        (400, json!({ "error": "InvalidToken" }))
                    }
                }
            } else if path == format!("/xrpc/{}", notify::NOTIFY_NSID) {
                match notify::parse_notification(&body) {
                    Ok(n) if notify::token_matches(&expected, &n.token) => {
                        let sent = serde_json::from_slice::<Value>(&body)
                            .ok()
                            .and_then(|v| v["update"]["$type"].as_str().map(str::to_owned))
                            .unwrap_or_default();
                        ib.types.push((n.space.to_string(), sent));
                        ib.notifications.push(n);
                        (200, json!({}))
                    }
                    _ => {
                        ib.refused += 1;
                        (400, json!({ "error": "InvalidToken" }))
                    }
                }
            } else {
                (404, json!({ "error": "NotFound" }))
            };
            drop(ib);
            let header =
                tiny_http::Header::from_bytes(&b"content-type"[..], &b"application/json"[..])
                    .unwrap();
            let _ = req.respond(
                tiny_http::Response::from_string(reply.to_string())
                    .with_status_code(status)
                    .with_header(header),
            );
        }
    });
}

fn wait_for(
    inbox: &Arc<Mutex<Inbox>>,
    mut found: impl FnMut(&Notification) -> bool,
) -> Option<Notification> {
    for _ in 0..60 {
        if let Some(n) = inbox
            .lock()
            .unwrap()
            .notifications
            .iter()
            .find(|n| found(n))
            .cloned()
        {
            return Some(n);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    None
}

/// The app's copy of the space, by record: the CID it holds.
pub(crate) type Store = BTreeMap<(String, String, String), Cid>;

pub(crate) fn apply(store: &mut Store, changes: &[RepoChange]) {
    for c in changes {
        match c {
            RepoChange::Replaced { repo, records } => {
                store.retain(|k, _| &k.0 != repo);
                for r in records {
                    let k = (
                        repo.clone(),
                        r.uri.collection().to_owned(),
                        r.uri.rkey().to_owned(),
                    );
                    store.insert(k, r.cid);
                }
            }
            RepoChange::Ops { repo, ops } => {
                for op in ops {
                    let k = (repo.clone(), op.collection.clone(), op.rkey.clone());
                    match op.cid {
                        Some(cid) => store.insert(k, cid),
                        None => store.remove(&k),
                    };
                }
            }
            RepoChange::Removed { repo } => store.retain(|k, _| &k.0 != repo),
            RepoChange::Failed { .. } => {}
            RepoChange::TakenDown { repo, listed } => store.retain(|k, cid| {
                &k.0 != repo || listed.contains(&(k.1.clone(), k.2.clone(), *cid))
            }),
            other => panic!("unhandled repo change {other:?}"),
        }
    }
}

pub(crate) fn lookup(store: &Store) -> impl Fn(&str, &str, &str) -> Option<Cid> + Sync + '_ {
    |repo: &str, collection: &str, rkey: &str| {
        store
            .get(&(repo.to_owned(), collection.to_owned(), rkey.to_owned()))
            .copied()
    }
}

fn kinds(records: &[umbrae_sync::SyncedRecord]) -> Vec<&'static str> {
    let mut k: Vec<_> = records
        .iter()
        .map(|r| match &r.checked {
            Checked::Hidden(Record::Post(_)) => "post",
            Checked::Hidden(Record::Group(_)) => "group",
            Checked::Hidden(Record::Like(_)) => "like",
            Checked::Other => "pds",
            Checked::Invalid(_) => "invalid",
            _ => "?",
        })
        .collect();
    k.sort();
    k
}

pub(crate) fn run(
    pds: &Pds,
    dir: &crate::plc::Directory,
    report: &mut Report,
    alice: &Account,
    bob: &Account,
) -> Result<(), String> {
    let inbox = Arc::new(Mutex::new(Inbox::default()));
    serve_notifications(inbox.clone());
    let transport = Blocking(&pds.agent);
    let directory = Plc { dir, pds: &pds.url };
    let now = crate::now;

    // A fresh group: Alice names it, adds Bob, posts; Bob replies.
    let space = group_space(&alice.did, SKEY).map_err(|e| e.to_string())?;
    let space_str = space.to_string();
    let mut policy = json!({ "$type": "com.atproto.memberspace.policy" });
    for (k, v) in group_policy(None).to_map() {
        if let D::Bool(b) = v {
            policy[k] = json!(b);
        }
    }
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": SPACE_TYPE, "skey": SKEY, "policy": policy }),
        &alice.auth(),
    )?
    .ok("createSpace sync")?;
    let write = |who: &Account, collection: &str, rkey: &str, record: Value| {
        pds.post(
            "com.atproto.space.createRecord",
            &json!({ "space": space_str, "repo": who.did, "collection": collection, "rkey": rkey, "record": record }),
            &who.auth(),
        )?
        .ok("createRecord sync")
    };
    write(
        alice,
        GROUP,
        GROUP_RKEY,
        json!({ "$type": GROUP, "name": "sync test", "createdAt": CREATED }),
    )?;
    pds.post(
        "com.atproto.memberspace.putMembers",
        &json!({ "space": space_str, "members": [{ "did": bob.did, "read": true, "write": true }] }),
        &alice.auth(),
    )?
    .ok("putMembers sync")?;
    let first_cid = write(
        alice,
        POST,
        "3mbaaaaaaad22",
        json!({ "$type": POST, "text": "first", "createdAt": CREATED }),
    )?
    .json()["cid"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    write(
        bob,
        POST,
        "3mbaaaaaaad23",
        json!({ "$type": POST, "text": "hi", "createdAt": CREATED }),
    )?;

    // Authorize through Bob's delegation, registering our endpoint.
    let token = notify::new_token();
    inbox.lock().unwrap().token = Some(token.clone());
    let reg = Notify {
        endpoint: crate::client_url(),
        token: token.clone(),
    };
    let d = delegation(pds, &space_str, bob)?;
    let cred = block_on(authorize(
        &transport,
        &directory,
        &space,
        Authorize {
            delegation: &d,
            attestation: None,
            notify: Some(&reg),
        },
        now(),
    ));
    let confirmed = inbox.lock().unwrap().confirmed;
    report.check(
        "sync: authorize verifies the credential, and the PDS confirmed our endpoint over TLS",
        match &cred {
            Ok(c) if confirmed >= 1 && c.space() == &space => {
                Ok(format!("{confirmed} confirmation(s)"))
            }
            Ok(_) => Err(format!("{confirmed} confirmations")),
            Err(e) => Err(e.to_string()),
        },
    );
    let cred = cred.map_err(|e| e.to_string())?;

    // Full sync from nothing.
    let mut store = Store::new();
    let (cursor, changes) = block_on(sync_space(
        &transport,
        &directory,
        &cred,
        &SpaceCursor::default(),
        &lookup(&store),
        now(),
    ))
    .map_err(|e| e.to_string())?;
    apply(&mut store, &changes);
    let mut seen = Vec::new();
    for c in &changes {
        match c {
            RepoChange::Replaced { repo, records } if repo == &alice.did => {
                seen.push(format!("alice {:?}", kinds(records)))
            }
            RepoChange::Replaced { repo, records } if repo == &bob.did => {
                seen.push(format!("bob {:?}", kinds(records)))
            }
            other => seen.push(format!("{other:?}")),
        }
    }
    seen.sort();
    report.check(
        "sync: a full sync replaces both repos with checked records",
        if seen
            == [
                "alice [\"group\", \"pds\", \"pds\", \"post\"]".to_owned(),
                "bob [\"post\"]".to_owned(),
            ]
        {
            Ok(seen.join("; "))
        } else {
            Err(seen.join("; "))
        },
    );

    // Persist both, as an app would across a restart.
    let saved_cursor = serde_json::to_string(&cursor).map_err(|e| e.to_string())?;
    let saved_cred = serde_json::to_string(&cred).map_err(|e| e.to_string())?;
    let cursor: SpaceCursor = serde_json::from_str(&saved_cursor).map_err(|e| e.to_string())?;
    let cred: Credential = serde_json::from_str(&saved_cred).map_err(|e| e.to_string())?;
    report.check(
        "sync: cursor and credential survive serialization",
        Ok(format!(
            "{} repos, {} bytes of cursor",
            cursor.repos.len(),
            saved_cursor.len()
        )),
    );

    // Alice posts again: the PDS notifies us.
    write(
        alice,
        POST,
        "3mbaaaaaaad24",
        json!({ "$type": POST, "text": "second", "createdAt": CREATED }),
    )?;
    let note = wait_for(
        &inbox,
        |n| matches!(&n.update, Update::RepoWrite { repo, .. } if repo == &alice.did),
    );
    report.check(
        "sync: a notifySpaceUpdate repoWrite arrives for Alice's post, with our token",
        match &note {
            Some(n) if n.space == space => Ok("repoWrite".into()),
            other => Err(format!(
                "{} notification(s), refused {}; got {other:?}",
                inbox.lock().unwrap().notifications.len(),
                inbox.lock().unwrap().refused
            )),
        },
    );

    // Incremental sync from the restored cursor.
    let (cursor, changes) = block_on(sync_space(
        &transport,
        &directory,
        &cred,
        &cursor,
        &lookup(&store),
        now(),
    ))
    .map_err(|e| e.to_string())?;
    apply(&mut store, &changes);
    report.check(
        "sync: an incremental sync replays only Alice's new post from the op log",
        match changes.as_slice() {
            [RepoChange::Ops { repo, ops }] if repo == &alice.did && ops.len() == 1 => {
                match &ops[0].record {
                    Some(r)
                        if matches!(r.checked, Checked::Hidden(Record::Post(_)))
                            && ops[0].rkey == "3mbaaaaaaad24" =>
                    {
                        Ok("1 op, a checked post".into())
                    }
                    other => Err(format!("{other:?}")),
                }
            }
            other => Err(format!("{} change(s): {other:?}", other.len())),
        },
    );

    // Alice removes Bob: he leaves the writer set, and we're told.
    pds.post(
        "com.atproto.memberspace.removeMembers",
        &json!({ "space": space_str, "dids": [bob.did] }),
        &alice.auth(),
    )?
    .ok("removeMembers sync")?;
    let removed = wait_for(
        &inbox,
        |n| matches!(&n.update, Update::RepoRemoved { repo, .. } if repo == &bob.did),
    );
    let d = delegation(pds, &space_str, alice)?;
    let cred = block_on(authorize(
        &transport,
        &directory,
        &space,
        Authorize {
            delegation: &d,
            attestation: None,
            notify: Some(&reg),
        },
        now(),
    ))
    .map_err(|e| e.to_string())?;
    let (_, changes) = block_on(sync_space(
        &transport,
        &directory,
        &cred,
        &cursor,
        &lookup(&store),
        now(),
    ))
    .map_err(|e| e.to_string())?;
    apply(&mut store, &changes);
    let bob_removed = changes
        .iter()
        .any(|c| matches!(c, RepoChange::Removed { repo } if repo == &bob.did));
    let bob_left = store.keys().filter(|k| k.0 == bob.did).count();
    report.check(
        "sync: after Bob's removal a repoRemoved arrives, and the next sync drops his repo",
        if removed.is_some() && bob_removed && bob_left == 0 {
            Ok(format!("{} change(s)", changes.len()))
        } else {
            Err(format!(
                "notified {} dropped {bob_removed}, {bob_left} of his records left: {changes:?}",
                removed.is_some()
            ))
        },
    );
    let refused_before = inbox.lock().unwrap().refused;
    report.check(
        "sync: every call the PDS made to our endpoint carried our token",
        match refused_before {
            0 => Ok("0 refused".into()),
            n => Err(format!("{n} refused")),
        },
    );
    // A notification with another token, as anyone could send: refused.
    let forged = ureq::post(&format!(
        "http://127.0.0.1:2583/xrpc/{}",
        notify::NOTIFY_NSID
    ))
    .send_json(json!({
        "space": space_str,
        "token": notify::new_token(),
        "update": { "$type": "com.atproto.space.notifySpaceUpdate#spaceDeleted" },
    }));
    let (refused, kept) = {
        let ib = inbox.lock().unwrap();
        let kept = ib
            .notifications
            .iter()
            .any(|n| n.update == Update::SpaceDeleted);
        (ib.refused, kept)
    };
    report.check(
        "sync: a notification with the wrong token is refused and not recorded",
        match forged {
            Err(ureq::Error::Status(400, _)) if refused == refused_before + 1 && !kept => {
                Ok("400".into())
            }
            other => Err(format!(
                "{:?}, {refused} refused, recorded {kept}",
                other.map(|r| r.status())
            )),
        },
    );

    // Only-me, with a bookmark of the group's first post.
    let me = only_me_space(&alice.did).map_err(|e| e.to_string())?;
    let me_str = me.to_string();
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": SPACE_TYPE, "skey": ONLY_ME_SKEY,
            "policy": { "$type": "com.atproto.personalspace.policy" } }),
        &alice.auth(),
    )?
    .ok("createSpace only-me")?;
    let subject = space
        .record(&alice.did, POST, "3mbaaaaaaad22")
        .map_err(|e| e.to_string())?;
    pds.post(
        "com.atproto.space.createRecord",
        &json!({ "space": me_str, "repo": alice.did, "collection": BOOKMARK, "rkey": "3mbaaaaaaad3a",
            "record": { "$type": BOOKMARK, "subject": { "uri": subject.to_string(), "cid": first_cid },
                "createdAt": CREATED } }),
        &alice.auth(),
    )?
    .ok("bookmark")?;
    let d = delegation(pds, &me_str, alice)?;
    let cred = block_on(authorize(
        &transport,
        &directory,
        &me,
        Authorize {
            delegation: &d,
            attestation: None,
            notify: None,
        },
        now(),
    ))
    .map_err(|e| e.to_string())?;
    let mut me_store = Store::new();
    let (_, changes) = block_on(sync_space(
        &transport,
        &directory,
        &cred,
        &SpaceCursor::default(),
        &lookup(&me_store),
        now(),
    ))
    .map_err(|e| e.to_string())?;
    apply(&mut me_store, &changes);
    let marks: Vec<_> = changes
        .iter()
        .flat_map(|c| match c {
            RepoChange::Replaced { records, .. } => records.iter().collect::<Vec<_>>(),
            _ => Vec::new(),
        })
        .filter(|r| matches!(&r.checked, Checked::Hidden(Record::Bookmark(b)) if b.subject.target.hidden() == Some(&subject)))
        .collect();
    let bob_try = {
        let d = delegation(pds, &me_str, bob)?;
        block_on(authorize(
            &transport,
            &directory,
            &me,
            Authorize {
                delegation: &d,
                attestation: None,
                notify: None,
            },
            now(),
        ))
    };
    report.check(
        "sync: a bookmark in Alice's only-me space syncs and validates; Bob can't read the space",
        match (marks.len(), &bob_try) {
            (1, Err(e)) if e.is_space_not_found() => Ok("1 bookmark; bob SpaceNotFound".into()),
            (n, other) => Err(format!(
                "{n} bookmark(s), bob {other:?}; changes {:?}",
                changes
                    .iter()
                    .map(|c| match c {
                        RepoChange::Replaced { records, .. } => format!(
                            "replaced {:?}",
                            records
                                .iter()
                                .map(|r| format!("{:?}", r.checked))
                                .collect::<Vec<_>>()
                        ),
                        other => format!("{other:?}"),
                    })
                    .collect::<Vec<_>>()
            )),
        },
    );

    // The PDS never publishes a personalspace policy, so a reader builds
    // the space's state from no policy record at all. The key implies the
    // personal policy: the owner sees the space, nobody else does.
    let held: Vec<_> = changes
        .iter()
        .flat_map(|c| match c {
            RepoChange::Replaced { records, .. } => records.iter().collect::<Vec<_>>(),
            _ => Vec::new(),
        })
        .filter(|r| r.uri.author() == alice.did)
        .collect();
    let policy_records = held
        .iter()
        .filter(|r| r.uri.collection() == umbrae_core::policy::POLICY_RECORD)
        .count();
    let state = umbrae::SpaceState::from_authority_records(
        me.clone(),
        held.iter()
            .map(|r| (r.uri.collection(), r.uri.rkey(), &r.value)),
    );
    let ctx = umbrae_flow_ctx();
    report.check(
        "sync: only-me has no published policy record, and its state still reads as personal: the owner sees it, Bob doesn't",
        if policy_records == 0
            && state.policy == Some(umbrae_core::policy::Policy::Personal)
            && umbrae::access::can_view_space(Some(&alice.did), &state, &ctx)
            && !umbrae::access::can_view_space(Some(&bob.did), &state, &ctx)
        {
            Ok(format!("{} record(s) held, 0 policy records", held.len()))
        } else {
            Err(format!(
                "{policy_records} policy record(s); policy {:?}",
                state.policy
            ))
        },
    );

    notification_prefs(pds, report, &transport, &directory, alice, bob, &me, &space)?;
    space_deleted(pds, report, &transport, &directory, &inbox, &reg, alice)?;
    authority_takedown(pds, report, &transport, &directory, &inbox, &reg)
}

/// A group deleted while we're registered for it: the host sends
/// `notifySpaceUpdate#spaceDeleted`, which `umbrae-sync` must parse as
/// [`Update::SpaceDeleted`], not [`Update::Unknown`]; authorizing again, as
/// an app confirms a deletion, answers `SpaceDeleted`.
fn space_deleted(
    pds: &Pds,
    report: &mut Report,
    transport: &Blocking<'_>,
    directory: &Plc<'_>,
    inbox: &Arc<Mutex<Inbox>>,
    reg: &Notify,
    alice: &Account,
) -> Result<(), String> {
    let skey = "3mbbbbbbbbbd2";
    let space = group_space(&alice.did, skey).map_err(|e| e.to_string())?;
    let space_str = space.to_string();
    let mut policy = json!({ "$type": "com.atproto.memberspace.policy" });
    for (k, v) in group_policy(None).to_map() {
        if let D::Bool(b) = v {
            policy[k] = json!(b);
        }
    }
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": SPACE_TYPE, "skey": skey, "policy": policy }),
        &alice.auth(),
    )?
    .ok("createSpace deleted")?;
    let d = delegation(pds, &space_str, alice)?;
    block_on(authorize(
        transport,
        directory,
        &space,
        Authorize {
            delegation: &d,
            attestation: None,
            notify: Some(reg),
        },
        crate::now(),
    ))
    .map_err(|e| e.to_string())?;
    // Taken now, so the space is still there to delegate.
    let later = delegation(pds, &space_str, alice)?;
    pds.post(
        "com.atproto.space.deleteSpace",
        &json!({ "space": space_str }),
        &alice.auth(),
    )?
    .ok("deleteSpace")?;
    // Any notice for the space other than a repo's update.
    let note = wait_for(inbox, |n| {
        n.space == space
            && !matches!(
                n.update,
                Update::RepoWrite { .. } | Update::RepoRemoved { .. }
            )
    });
    let sent: Vec<String> = inbox
        .lock()
        .unwrap()
        .types
        .iter()
        .filter(|(s, _)| s == &space_str)
        .map(|(_, t)| t.clone())
        .collect();
    report.check(
        "sync: deleting a space we're registered for sends a notifySpaceUpdate that umbrae-sync parses as spaceDeleted, not as an unknown kind",
        match &note {
            Some(n) if n.update == Update::SpaceDeleted => Ok(format!("{sent:?}")),
            Some(n) => Err(format!("parsed {:?} from {sent:?}", n.update)),
            None => Err(format!(
                "no notification for the space; refused {}",
                inbox.lock().unwrap().refused
            )),
        },
    );
    let again = block_on(authorize(
        transport,
        directory,
        &space,
        Authorize {
            delegation: &later,
            attestation: None,
            notify: Some(reg),
        },
        crate::now(),
    ));
    report.check(
        "sync: after the deletion, authorizing again (as an app confirms a spaceDeleted notice) answers SpaceDeleted",
        match &again {
            Err(e) if e.to_string().ends_with(" SpaceDeleted") => Ok(e.to_string()),
            Err(e) => Err(e.to_string()),
            Ok(_) => Err("a credential".into()),
        },
    );
    Ok(())
}

/// A host takedown of a space's authority: the reference PDS suspends the
/// space's notifications while it lasts, and the first one after names the
/// missed update as its previous revision, so the gap is seen and a sync
/// from the cursor catches up. atproto-pds sends them throughout
/// ([`crate::DIFFERENCES`]).
fn authority_takedown(
    pds: &Pds,
    report: &mut Report,
    transport: &Blocking<'_>,
    directory: &Plc<'_>,
    inbox: &Arc<Mutex<Inbox>>,
    reg: &Notify,
) -> Result<(), String> {
    let pw = std::env::var("ADMIN_PW").map_err(|_| "ADMIN_PW is not set".to_owned())?;
    let basic = format!("Basic {}", STANDARD.encode(format!("admin:{pw}")));
    let owner = crate::create_account(pds, "tdowner")?;
    let writer = crate::create_account(pds, "tdwriter")?;
    let skey = "3mbbbbbbbbbt2";
    let space = group_space(&owner.did, skey).map_err(|e| e.to_string())?;
    let space_str = space.to_string();
    let mut policy = json!({ "$type": "com.atproto.memberspace.policy" });
    for (k, v) in group_policy(None).to_map() {
        if let D::Bool(b) = v {
            policy[k] = json!(b);
        }
    }
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": SPACE_TYPE, "skey": skey, "policy": policy }),
        &owner.auth(),
    )?
    .ok("createSpace takedown")?;
    pds.post(
        "com.atproto.memberspace.putMembers",
        &json!({ "space": space_str, "members": [{ "did": writer.did, "read": true, "write": true }] }),
        &owner.auth(),
    )?
    .ok("putMembers takedown")?;
    let post_by = |rkey: &str, text: &str| {
        pds.post(
            "com.atproto.space.createRecord",
            &json!({ "space": space_str, "repo": writer.did, "collection": POST, "rkey": rkey,
                "record": { "$type": POST, "text": text, "createdAt": CREATED } }),
            &writer.auth(),
        )
    };
    post_by("3mbaaaaaaat22", "before")?.ok("createRecord takedown")?;

    // Registered and synced while the owner is active.
    let d = delegation(pds, &space_str, &writer)?;
    let cred = block_on(authorize(
        transport,
        directory,
        &space,
        Authorize {
            delegation: &d,
            attestation: None,
            notify: Some(reg),
        },
        crate::now(),
    ))
    .map_err(|e| e.to_string())?;
    let mut store = Store::new();
    let (cursor, changes) = block_on(sync_space(
        transport,
        directory,
        &cred,
        &SpaceCursor::default(),
        &lookup(&store),
        crate::now(),
    ))
    .map_err(|e| e.to_string())?;
    apply(&mut store, &changes);
    let ours = |n: &Notification| {
        n.space == space
            && matches!(&n.update, Update::RepoWrite { repo, .. } if repo == &writer.did)
    };
    let ours_at = |i: usize| -> Option<Notification> {
        inbox
            .lock()
            .unwrap()
            .notifications
            .iter()
            .filter(|n| ours(n))
            .nth(i)
            .cloned()
    };
    let count = || {
        inbox
            .lock()
            .unwrap()
            .notifications
            .iter()
            .filter(|n| ours(n))
            .count()
    };
    // The notification after the first `i`, if one arrives within 15 s.
    let next_after = |i: usize| -> Option<Notification> {
        for _ in 0..60 {
            if let Some(n) = ours_at(i) {
                return Some(n);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        None
    };

    // A write while the owner is active is notified: the baseline.
    let before = count();
    post_by("3mbaaaaaaat23", "active")?.ok("createRecord active")?;
    let baseline = next_after(before).and_then(|n| match n.update {
        Update::RepoWrite { space_rev, .. } => Some(space_rev),
        _ => None,
    });
    let Some(last_seen) = baseline else {
        report.check(
            "sync: a writer's post in an active owner's group is notified",
            Err(format!("{} notification(s) for the space", count())),
        );
        return Ok(());
    };

    // Taken down: the writer's post is accepted, and the reference PDS
    // sends nothing.
    let status = |applied: bool| {
        pds.post(
            "com.atproto.admin.updateSubjectStatus",
            &json!({
                "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": owner.did },
                "takedown": { "applied": applied, "ref": "interop" },
            }),
            &vec![("Authorization", basic.clone())],
        )
    };
    status(true)?.ok("takedown owner")?;
    let during = post_by("3mbaaaaaaat24", "taken down")?.status;
    let quiet_from = count();
    // Waits up to 15 s for a notification that shouldn't come.
    let _ = next_after(quiet_from);
    let sent_during = count() - quiet_from;
    status(false)?.ok("restore owner")?;

    // Restored: the next post is notified.
    let resumed_from = count();
    post_by("3mbaaaaaaat25", "restored")?.ok("createRecord restored")?;
    let resumed = next_after(resumed_from);
    let (_, changes) = block_on(sync_space(
        transport,
        directory,
        &cred,
        &cursor,
        &lookup(&store),
        crate::now(),
    ))
    .map_err(|e| e.to_string())?;
    apply(&mut store, &changes);
    let held =
        |rkey: &str| store.contains_key(&(writer.did.clone(), POST.to_owned(), rkey.to_owned()));
    let caught_up = held("3mbaaaaaaat24") && held("3mbaaaaaaat25");
    // The last update seen before the restore: the baseline, or the post
    // made while taken down if that was notified.
    let seen_before_restore = match ours_at(quiet_from).map(|n| n.update) {
        Some(Update::RepoWrite { space_rev, .. }) => space_rev,
        _ => last_seen.clone(),
    };
    let follows_gap = resumed
        .as_ref()
        .is_some_and(|n| n.update.follows_gap(Some(&seen_before_restore)));
    let got = match sent_during {
        0 => "suppressed",
        1 => "sent",
        _ => "sent more than once",
    };
    let want = crate::answer_for(crate::TAKEDOWN_NOTIFY);
    // Suppressed, the next notification follows a gap; sent, it doesn't.
    let gap_ok = resumed.is_some() && follows_gap == (got == "suppressed");
    report.check(
        "sync: while a group's owner is taken down at the host, a writer's post is accepted and, on the reference PDS, not notified (an expected difference); after the restore the next notification follows a gap exactly when one was missed, and a sync from the cursor catches up",
        if during == 200 && got == want && gap_ok && caught_up {
            Ok(format!(
                "{got} while taken down; resumed after {seen_before_restore}, gap {follows_gap}"
            ))
        } else {
            Err(format!(
                "post {during}, {got} while taken down (wanted {want}), resumed {resumed:?}, gap {follows_gap}, caught up {caught_up}"
            ))
        },
    );
    Ok(())
}

/// The notification choices: Alice's record at `self` in only-me, synced
/// on her delegation, validated and read as `groups`. Bob's write into her
/// only-me, her copy in her group and one at a TID in only-me are each
/// refused at the PDS or synced as invalid, never read as a choice.
#[allow(clippy::too_many_arguments)]
fn notification_prefs(
    pds: &Pds,
    report: &mut Report,
    transport: &Blocking<'_>,
    directory: &Plc<'_>,
    alice: &Account,
    bob: &Account,
    me: &umbrae_core::uri::SpaceRef,
    group: &umbrae_core::uri::SpaceRef,
) -> Result<(), String> {
    const AT_TID: &str = "3mbaaaaaaad3b";
    let record = json!({ "$type": NOTIFICATION_PREFS, "newPosts": "groups", "createdAt": CREATED });
    let put = |who: &Account, space: &umbrae_core::uri::SpaceRef, rkey: &str| {
        pds.post(
            "com.atproto.space.createRecord",
            &json!({ "space": space.to_string(), "repo": who.did, "collection": NOTIFICATION_PREFS,
                "rkey": rkey, "record": record }),
            &who.auth(),
        )
    };
    // Every record of a full sync on Alice's delegation.
    let full_sync = |space: &umbrae_core::uri::SpaceRef| -> Result<Vec<_>, String> {
        let d = delegation(pds, &space.to_string(), alice)?;
        let cred = block_on(authorize(
            transport,
            directory,
            space,
            Authorize {
                delegation: &d,
                attestation: None,
                notify: None,
            },
            crate::now(),
        ))
        .map_err(|e| e.to_string())?;
        let store = Store::new();
        let (_, changes) = block_on(sync_space(
            transport,
            directory,
            &cred,
            &SpaceCursor::default(),
            &lookup(&store),
            crate::now(),
        ))
        .map_err(|e| e.to_string())?;
        Ok(changes
            .into_iter()
            .flat_map(|c| match c {
                RepoChange::Replaced { records, .. } => records,
                _ => Vec::new(),
            })
            .filter(|r| r.uri.collection() == NOTIFICATION_PREFS)
            .collect())
    };

    put(alice, me, SELF_RKEY)?.ok("notificationPrefs in only-me")?;
    let held = full_sync(me)?;
    let read: Vec<_> = held
        .iter()
        .filter_map(|r| match &r.checked {
            Checked::Hidden(Record::NotificationPrefs(p)) if r.uri.rkey() == SELF_RKEY => {
                Some(NewPosts::from_prefs(Some(p)))
            }
            _ => None,
        })
        .collect();
    report.check(
        "sync: Alice's notification choice at self in only-me syncs on her delegation, validates and reads as groups",
        match read.as_slice() {
            [NewPosts::Groups] => Ok("1 record, groups".into()),
            other => Err(format!(
                "read {other:?} from {:?}",
                held.iter()
                    .map(|r| format!("{} {:?}", r.uri, r.checked))
                    .collect::<Vec<_>>()
            )),
        },
    );

    // The misplaced ones: each refused at the PDS, or stored and invalid.
    let bobs = put(bob, me, SELF_RKEY)?;
    let in_group = put(alice, group, SELF_RKEY)?;
    let at_tid = put(alice, me, AT_TID)?;
    let me_after = full_sync(me)?;
    let group_after = full_sync(group)?;
    let outcome = |status: u16, held: &[umbrae_sync::SyncedRecord], author: &str, rkey: &str| {
        let found: Vec<_> = held
            .iter()
            .filter(|r| r.uri.author() == author && r.uri.rkey() == rkey)
            .collect();
        match (status, found.as_slice()) {
            (200, [r]) if matches!(r.checked, Checked::Invalid(_)) => {
                Ok("stored, invalid".to_owned())
            }
            (200, []) => Ok("stored, never synced".to_owned()),
            (200, other) => Err(format!(
                "stored and synced as {:?}",
                other.iter().map(|r| &r.checked).collect::<Vec<_>>()
            )),
            (s, []) => Ok(format!("refused {s}")),
            (s, other) => Err(format!("refused {s} yet synced {} record(s)", other.len())),
        }
    };
    let results = [
        (
            "bob in alice's only-me",
            outcome(bobs.status, &me_after, &bob.did, SELF_RKEY),
        ),
        (
            "alice's group",
            outcome(in_group.status, &group_after, &alice.did, SELF_RKEY),
        ),
        (
            "only-me at a TID",
            outcome(at_tid.status, &me_after, &alice.did, AT_TID),
        ),
    ];
    let still_one = me_after
        .iter()
        .filter(|r| matches!(r.checked, Checked::Hidden(Record::NotificationPrefs(_))))
        .count();
    let detail = results
        .iter()
        .map(|(what, r)| match r {
            Ok(s) | Err(s) => format!("{what}: {s}"),
        })
        .collect::<Vec<_>>()
        .join("; ");
    report.check(
        "sync: a notification choice by a non-authority, in a group or at a TID is never read as a choice",
        if still_one == 1 && results.iter().all(|(_, r)| r.is_ok()) {
            Ok(detail)
        } else {
            Err(format!("{detail}; {still_one} valid in only-me"))
        },
    );
    Ok(())
}

/// Everyone active, no blocks.
pub(crate) fn umbrae_flow_ctx() -> impl umbrae::ViewContext {
    struct Open;
    impl umbrae::ViewContext for Open {
        fn is_active(&self, _: &str) -> umbrae::Tri {
            umbrae::Tri::Yes
        }
        fn blocked(&self, _: &str, _: &str) -> umbrae::Tri {
            umbrae::Tri::No
        }
    }
    Open
}
