//! Two PDSes sharing the mock PLC and the CA: PDS1 (`PDS_IMPL`) and PDS2
//! (`PDS2_IMPL`), each behind the TLS front end, so they reach each other
//! over HTTPS as hosts do. The app is built on `umbrae-sync` and resolves
//! each account's host from its DID document ([`Hosts`]), caching it until
//! it's told the account moved.
//!
//! - **A group across hosts:** its authority on PDS1, a writer on PDS2. The
//!   writer's post is announced by PDS1, the only host the app registered
//!   with, and its repo is fetched from PDS2 with PDS1's credential.
//! - **A private account across hosts:** the owner on PDS1, an approved
//!   follower and a stranger on PDS2, against `private_flow`'s stand-in
//!   serving app. The follower's reply lives in his own repo on PDS2.
//! - **Moving to another PDS:** an account with a group (a member on PDS1,
//!   a post with an image, a list with a webp avatar) and its only-me moves
//!   from PDS1 to PDS2 as `docs/design/accounts.md` "Moving to another PDS"
//!   and `docs/design/clients-and-apps.md` say, and the app follows it.
//!   Then the blobs, at both hosts.

use crate::labeler_flow::Client;
use crate::private_flow;
use crate::sync_flow::{apply, block_on, lookup, Blocking, Store};
use crate::umbrae_flow::{create_space, delegation, group_policy_json, Synced};
use crate::{
    create_account, credential_headers, plc, with_mac, Account, Headers, Pds, Report, Resp,
};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::Generate as _;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use umbrae::access::can_view_space;
use umbrae::placement::reply_space;
use umbrae::space::{group_space, only_me_space, private_space, ONLY_ME_SKEY};
use umbrae::{SpaceState, PRIVATE_SPACE_TYPE, SPACE_TYPE};
use umbrae_core::cid::Cid;
use umbrae_core::didkey;
use umbrae_core::kem;
use umbrae_core::mac::{self, MacProfile};
use umbrae_core::policy::{did_to_record_key, MEMBER_RECORD, POLICY_RECORD};
use umbrae_core::repo_archive::read_repo_archive;
use umbrae_core::uri::SpaceRef;
use umbrae_lexicons::{
    PrivateRecord, Record, Target, BOOKMARK, BSKY_POST, GROUP, GROUP_RKEY, LIST, POST,
    PRIVATE_APPROVAL, PRIVATE_RULES, PRIVATE_RULE_APPROVED_FOLLOWERS, SELF_RKEY,
};
use umbrae_sync::notify::{self, Notification, Update};
use umbrae_sync::{
    authorize, host_changed, missing_space, sync_space, Authorize, Checked, Credential, Identity,
    MissingSpace, Notify, RepoChange, ResolveError, SpaceCursor, SyncError, SyncedRecord,
    MISSING_AFTER_MOVE,
};

const CREATED: &str = "2025-02-03T12:00:00.000Z";
const NOTIFY_BIND: &str = "0.0.0.0:2583";
const PNG_1X1: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";
/// A 1x1 lossless WebP.
const WEBP_1X1: &str = "UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA==";

/// The host of a URL: `https://pds.interop.test` and
/// `http://pds.interop.test:3000` are both `pds.interop.test`.
fn host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let rest = rest.split('/').next().unwrap_or(rest);
    rest.split(':').next().unwrap_or(rest)
}

/// DID resolution as an app does it: each account's `#atproto_pds` and keys
/// from the (mock) PLC, cached until [`Hosts::forget`] (an `#identity`
/// event) or a `refresh`.
pub(crate) struct Hosts<'a> {
    dir: &'a plc::Directory,
    pds1: &'a Pds,
    pds2: &'a Pds,
    impl1: String,
    impl2: String,
    cache: Mutex<BTreeMap<String, Identity>>,
}

impl<'a> Hosts<'a> {
    fn endpoint(&self, did: &str) -> Option<String> {
        self.dir
            .op(did)?
            .get("services")?
            .get("atproto_pds")?
            .get("endpoint")?
            .as_str()
            .map(str::to_owned)
    }

    /// Which PDS the DID document names now: 1 or 2.
    fn which(&self, did: &str) -> Result<u8, String> {
        let e = self
            .endpoint(did)
            .ok_or_else(|| format!("no #atproto_pds for {did}"))?;
        if host(&e) == host(&self.pds1.url) {
            Ok(1)
        } else if host(&e) == host(&self.pds2.url) {
            Ok(2)
        } else {
            Err(format!("{did} names an unknown host {e}"))
        }
    }

    fn pds(&self, did: &str) -> Result<&'a Pds, String> {
        Ok(if self.which(did)? == 1 {
            self.pds1
        } else {
            self.pds2
        })
    }

    fn impl_of(&self, did: &str) -> Result<&str, String> {
        Ok(if self.which(did)? == 1 {
            &self.impl1
        } else {
            &self.impl2
        })
    }

    /// Drop what the app cached for an account, as on an `#identity` event.
    fn forget(&self, did: &str) {
        self.cache.lock().unwrap().remove(did);
    }
}

impl umbrae_sync::Directory for Hosts<'_> {
    async fn resolve(&self, did: &str, refresh: bool) -> Result<Identity, ResolveError> {
        if !refresh {
            let cached = self.cache.lock().unwrap().get(did).cloned();
            if let Some(id) = cached {
                return Ok(id);
            }
        }
        if self.dir.op(did).is_none() {
            return Err(ResolveError::NotFound);
        }
        let pds = self.pds(did).map_err(|_| ResolveError::Invalid)?;
        let id = Identity {
            pds: pds.url.clone(),
            signing_key: self.dir.key(did, "atproto"),
            kem_key: self.dir.key(did, "atproto_kem"),
            label_key: None,
        };
        self.cache
            .lock()
            .unwrap()
            .insert(did.to_owned(), id.clone());
        Ok(id)
    }
}

/// The app's notification endpoint: registrations under any of `tokens`.
#[derive(Default)]
struct Inbox {
    tokens: Vec<String>,
    /// The token of each confirmed registration.
    confirmed: Vec<String>,
    refused: usize,
    notes: Vec<Notification>,
}

type Shared = Arc<Mutex<Inbox>>;

/// Serve the client host's `/xrpc/`: `private_flow`'s stand-in app first
/// (its `checkAccess` and its own registration), then ours.
fn serve(inbox: Shared) {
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
            let managed = private_flow::handle(req.url(), &path, &body, authorization.as_deref());
            let (status, reply) = if let Some(answer) = managed {
                answer
            } else {
                let mut ib = inbox.lock().unwrap();
                let tokens = ib.tokens.clone();
                let ours = |t: &str| tokens.iter().any(|e| notify::token_matches(e, t));
                if path == format!("/xrpc/{}", notify::CONFIRM_NSID) {
                    match notify::parse_confirmation(&body) {
                        Ok(c) if ours(&c.token) => {
                            ib.confirmed.push(c.token.clone());
                            (200, c.reply())
                        }
                        _ => {
                            ib.refused += 1;
                            (400, json!({ "error": "InvalidToken" }))
                        }
                    }
                } else if path == format!("/xrpc/{}", notify::NOTIFY_NSID) {
                    match notify::parse_notification(&body) {
                        Ok(n) if ours(&n.token) => {
                            ib.notes.push(n);
                            (200, json!({}))
                        }
                        _ => {
                            ib.refused += 1;
                            (400, json!({ "error": "InvalidToken" }))
                        }
                    }
                } else {
                    (404, json!({ "error": "NotFound" }))
                }
            };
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

/// How many notifications have arrived so far.
fn noted(inbox: &Shared) -> usize {
    inbox.lock().unwrap().notes.len()
}

/// The first notification after the first `from` that `found` accepts,
/// waiting up to `secs`.
fn wait_for(
    inbox: &Shared,
    from: usize,
    secs: u64,
    found: impl Fn(&Notification) -> bool,
) -> Option<Notification> {
    for _ in 0..secs * 4 {
        if let Some(n) = inbox.lock().unwrap().notes[from..]
            .iter()
            .find(|n| found(n))
        {
            return Some(n.clone());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    None
}

/// A new registration token the inbox accepts.
fn register(inbox: &Shared) -> Notify {
    let token = notify::new_token();
    inbox.lock().unwrap().tokens.push(token.clone());
    Notify {
        endpoint: crate::client_url(),
        token,
    }
}

fn confirmations(inbox: &Shared, reg: &Notify) -> usize {
    inbox
        .lock()
        .unwrap()
        .confirmed
        .iter()
        .filter(|t| **t == reg.token)
        .count()
}

struct App<'a> {
    h: Hosts<'a>,
    transport: Blocking<'a>,
    inbox: Shared,
}

impl App<'_> {
    fn authorize(
        &self,
        space: &SpaceRef,
        delegation: &str,
        notify: Option<&Notify>,
    ) -> Result<Credential, SyncError> {
        block_on(authorize(
            &self.transport,
            &self.h,
            space,
            Authorize {
                delegation,
                attestation: None,
                notify,
            },
            crate::now(),
        ))
    }

    fn sync(
        &self,
        cred: &Credential,
        cursor: &SpaceCursor,
        store: &Store,
    ) -> Result<(SpaceCursor, Vec<RepoChange>), SyncError> {
        block_on(sync_space(
            &self.transport,
            &self.h,
            cred,
            cursor,
            &lookup(store),
            crate::now(),
        ))
    }

    /// A short name for an account, for check details.
    fn name<'n>(&self, names: &'n [(&'n str, &'n Account)], did: &str) -> &'n str {
        names
            .iter()
            .find(|(_, a)| a.did == did)
            .map_or("someone", |(n, _)| n)
    }
}

/// The records of `repo` that a sync replaced, if it did.
fn replaced<'c>(changes: &'c [RepoChange], repo: &str) -> Option<&'c [SyncedRecord]> {
    changes.iter().find_map(|c| match c {
        RepoChange::Replaced { repo: r, records } if r == repo => Some(records.as_slice()),
        _ => None,
    })
}

/// What a sync did, by account name.
fn summary(app: &App<'_>, names: &[(&str, &Account)], changes: &[RepoChange]) -> String {
    changes
        .iter()
        .map(|c| match c {
            RepoChange::Replaced { repo, records } => {
                format!("{} replaced ({})", app.name(names, repo), records.len())
            }
            RepoChange::Ops { repo, ops } => {
                format!("{} ops ({})", app.name(names, repo), ops.len())
            }
            RepoChange::Removed { repo } => format!("{} removed", app.name(names, repo)),
            RepoChange::Failed { repo, error } => {
                format!("{} failed: {error}", app.name(names, repo))
            }
            RepoChange::TakenDown { repo, .. } => format!("{} taken down", app.name(names, repo)),
            _ => "another change".into(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn has_rkey(records: &[SyncedRecord], collection: &str, rkey: &str) -> bool {
    records
        .iter()
        .any(|r| r.uri.collection() == collection && r.uri.rkey() == rkey)
}

fn state_from(space: &SpaceRef, records: &[SyncedRecord]) -> SpaceState {
    SpaceState::from_authority_records(
        space.clone(),
        records
            .iter()
            .map(|r| (r.uri.collection(), r.uri.rkey(), &r.value)),
    )
}

fn post(text: &str) -> Value {
    json!({ "$type": POST, "text": text, "createdAt": CREATED })
}

fn create(
    pds: &Pds,
    who: &Account,
    space: &SpaceRef,
    collection: &str,
    rkey: &str,
    record: Value,
) -> Result<Resp, String> {
    pds.post(
        "com.atproto.space.createRecord",
        &json!({ "space": space.to_string(), "repo": who.did, "collection": collection,
            "rkey": rkey, "record": record }),
        &who.auth(),
    )
}

fn named(r: &Resp) -> String {
    format!("HTTP {} {}", r.status, r.error_name())
}

fn sync_err<T>(r: &Result<T, SyncError>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => e.to_string(),
    }
}

/// A distinct blob of `base` (base64) with `tag` after its end; it still
/// sniffs as its type.
fn tagged(base: &str, tag: &str) -> Result<Vec<u8>, String> {
    let mut b = STANDARD.decode(base).map_err(|e| e.to_string())?;
    b.extend_from_slice(tag.as_bytes());
    Ok(b)
}

/// Upload `bytes`: the blob ref the PDS returned.
fn upload(pds: &Pds, who: &Account, mime: &str, bytes: &[u8]) -> Result<Value, String> {
    Ok(pds
        .post_bytes("com.atproto.repo.uploadBlob", mime, bytes, &who.auth())?
        .ok("uploadBlob")?
        .json()["blob"]
        .clone())
}

fn blob_cid(blob: &Value) -> &str {
    blob["ref"]["$link"].as_str().unwrap_or_default()
}

/// A procedure with no input.
fn post_empty(pds: &Pds, nsid: &str, headers: &Headers) -> Result<Resp, String> {
    let mut r = pds.agent.post(&format!("{}/xrpc/{nsid}", pds.url));
    for (k, v) in headers {
        r = r.set(k, v);
    }
    crate::finish(r.call())
}

/// Space `getBlob` presenting `headers`.
fn space_blob(
    pds: &Pds,
    space: &SpaceRef,
    repo: &str,
    cid: &str,
    headers: &Headers,
) -> Result<Resp, String> {
    pds.get(
        "com.atproto.space.getBlob",
        &[("space", &space.to_string()), ("repo", repo), ("cid", cid)],
        headers,
    )
}

/// Space `listBlobs` of `who`'s own repo, with its session.
fn space_blobs(pds: &Pds, space: &SpaceRef, who: &Account) -> Result<BTreeSet<String>, String> {
    let r = pds
        .get(
            "com.atproto.space.listBlobs",
            &[("space", &space.to_string()), ("repo", &who.did)],
            &who.auth(),
        )?
        .ok("space listBlobs")?;
    Ok(r.json()["cids"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|c| c.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default())
}

/// A space read the way `umbrae_flow::read_space` does it, with the writer
/// set from the authority's host and each repo from its own account's.
fn read_routed(
    h: &Hosts<'_>,
    space: &SpaceRef,
    credential: String,
    key: SigningKey,
) -> Result<Synced, String> {
    let space_str = space.to_string();
    let authority = space.authority();
    let w = h
        .pds(authority)?
        .get(
            "com.atproto.space.listWriters",
            &[("space", &space_str)],
            &credential_headers(&credential, authority, &key),
        )?
        .ok("listWriters")?
        .json();
    // Aurora-Locus types the entries listWriters#repoWrite (see
    // `umbrae_flow::read_space`).
    let locus = h.impl_of(authority)? == "locus";
    let mut writers: Vec<String> = w["repos"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|r| {
                    r["$type"] == "com.atproto.space.defs#repoWrite"
                        || (locus && r["$type"] == "com.atproto.space.listWriters#repoWrite")
                })
                .filter_map(|r| r["repo"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    writers.sort();
    let mut repos = BTreeMap::new();
    for did in &writers {
        let kem_key = h
            .dir
            .key(did, "atproto_kem")
            .ok_or_else(|| format!("no #atproto_kem for {did}"))?;
        let enc = kem::encapsulate(&kem_key).map_err(|e| e.to_string())?;
        let r = h
            .pds(did)?
            .get(
                "com.atproto.space.getRepo",
                &[("space", &space_str), ("repo", did)],
                &with_mac(
                    credential_headers(&credential, did, &key),
                    MacProfile::Commit,
                    &enc,
                ),
            )?
            .ok(&format!("getRepo {did}"))?;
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

/// The stand-in serving app's sync: its attestation, no delegation, at the
/// authority's host; `register` adds its notification registration.
fn stand_in_sync(
    h: &Hosts<'_>,
    space: &SpaceRef,
    client: &Client,
    register: bool,
) -> Result<Synced, String> {
    let key = SigningKey::generate();
    let mut body = json!({ "space": space.to_string(),
        "credentialKey": didkey::format_p256(&key.verifying_key().into()),
        "clientAttestation": client.attest(space.authority()) });
    if register {
        body["notify"] = json!({ "endpoint": crate::client_url(), "token": private_flow::TOKEN });
    }
    let credential = h
        .pds(space.authority())?
        .post("com.atproto.space.authorizeSpaceSync", &body, &vec![])?
        .ok("the app's authorizeSpaceSync")?
        .json()["credential"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    read_routed(h, space, credential, key)
}

pub(crate) fn run(
    pds1: &Pds,
    pds2: &Pds,
    dir: &plc::Directory,
    report: &mut Report,
) -> Result<(), String> {
    crate::wait_ready(pds1)?;
    crate::wait_ready(pds2)?;
    let impl1 = std::env::var("PDS_IMPL").unwrap_or_else(|_| "reference".into());
    let impl2 = std::env::var("PDS2_IMPL").unwrap_or_else(|_| impl1.clone());
    let did_of = |p: &Pds| -> Result<String, String> {
        Ok(p.get("com.atproto.server.describeServer", &[], &vec![])?
            .ok("describeServer")?
            .json()["did"]
            .as_str()
            .unwrap_or_default()
            .to_owned())
    };
    report.check(
        "two: both PDSes ready",
        Ok(format!(
            "PDS1 {} ({impl1}, {}); PDS2 {} ({impl2}, {})",
            pds1.url,
            did_of(pds1)?,
            pds2.url,
            did_of(pds2)?
        )),
    );
    let inbox: Shared = Arc::new(Mutex::new(Inbox::default()));
    serve(inbox.clone());
    let app = App {
        h: Hosts {
            dir,
            pds1,
            pds2,
            impl1,
            impl2,
            cache: Mutex::new(BTreeMap::new()),
        },
        transport: Blocking(&pds1.agent),
        inbox,
    };
    // Each flow's own failures are checks; one that can't go on is one more.
    if let Err(e) = cross_group(&app, report) {
        report.check("two: the cross-host group flow ran to its end", Err(e));
    }
    if let Err(e) = cross_private(&app, report) {
        report.check("two: the cross-host private flow ran to its end", Err(e));
    }
    if let Err(e) = migrate(&app, report) {
        report.check("two: the migration flow ran to its end", Err(e));
    }
    let refused = app.inbox.lock().unwrap().refused;
    report.check(
        "two: every call either PDS made to the app's endpoint carried a registered token",
        match refused {
            0 => Ok("0 refused".into()),
            n => Err(format!("{n} refused")),
        },
    );
    Ok(())
}

/// A group whose authority is on PDS1, with a writer on PDS2.
fn cross_group(app: &App<'_>, report: &mut Report) -> Result<(), String> {
    let (p1, p2) = (app.h.pds1, app.h.pds2);
    let owner = create_account(p1, "cgowner")?;
    let writer = create_account(p2, "cgwriter")?;
    let outsider = create_account(p2, "cgoutsider")?;
    let names = [
        ("owner", &owner),
        ("writer", &writer),
        ("outsider", &outsider),
    ];
    let hosts = (
        app.h.which(&owner.did),
        app.h.which(&writer.did),
        app.h.which(&outsider.did),
    );
    report.check(
        "cross group: accounts on each host; the mock PLC names each one's own PDS",
        if hosts == (Ok(1), Ok(2), Ok(2)) {
            Ok(format!(
                "owner {} on PDS1; writer {} and outsider {} on PDS2",
                owner.did, writer.did, outsider.did
            ))
        } else {
            Err(format!("hosts {hosts:?}"))
        },
    );

    let space = group_space(&owner.did, "3mbbbbbbbbbx2").map_err(|e| e.to_string())?;
    let space_str = space.to_string();
    create_space(p1, &owner, &space, group_policy_json(), "createSpace cross")?;
    create(
        p1,
        &owner,
        &space,
        GROUP,
        GROUP_RKEY,
        json!({ "$type": GROUP, "name": "across hosts", "createdAt": CREATED }),
    )?
    .ok("group record cross")?;
    p1.post(
        "com.atproto.memberspace.putMembers",
        &json!({ "space": space_str, "members": [{ "did": writer.did, "read": true, "write": true }] }),
        &owner.auth(),
    )?
    .ok("putMembers cross")?;
    create(p1, &owner, &space, POST, "3mbaaaaaaax22", post("from PDS1"))?.ok("owner post cross")?;

    // The app registers at the authority's host only.
    let reg = register(&app.inbox);
    let d = delegation(p1, &space_str, &owner)?;
    let cred = app.authorize(&space, &d, Some(&reg));
    let confirmed = confirmations(&app.inbox, &reg);
    report.check(
        "cross group: the app authorizes through the owner's delegation at PDS1, which confirms the app's endpoint",
        match &cred {
            Ok(_) if confirmed >= 1 => Ok(format!("{confirmed} confirmation(s)")),
            other => Err(format!("{}; {confirmed} confirmation(s)", sync_err(other))),
        },
    );
    let cred = cred.map_err(|e| format!("authorize cross: {e}"))?;

    // The writer posts at its own host.
    let from = noted(&app.inbox);
    let w = create(
        p2,
        &writer,
        &space,
        POST,
        "3mbaaaaaaax23",
        post("from PDS2"),
    )?;
    let announced = wait_for(&app.inbox, from, 20, |n| {
        n.token == reg.token
            && n.space == space
            && matches!(&n.update, Update::RepoWrite { repo, .. } if repo == &writer.did)
    });
    report.check(
        "cross group: the PDS2 writer's post into the PDS1 group is taken at PDS2, and notifySpaceUpdate fan-out crosses hosts: PDS1, the only host the app registered with, announces it",
        if w.status == 200 && announced.is_some() {
            Ok(format!("createRecord at PDS2 {}; repoWrite from PDS1", w.status))
        } else {
            Err(format!(
                "createRecord at PDS2 {}; {} notification(s) for the space, none for the writer",
                crate::private_flow::show(&w),
                app.inbox.lock().unwrap().notes.iter().filter(|n| n.space == space).count()
            ))
        },
    );

    // A full sync: the writer's repo comes from PDS2.
    let mut store = Store::new();
    let (cursor, changes) = app
        .sync(&cred, &SpaceCursor::default(), &store)
        .map_err(|e| format!("sync cross: {e}"))?;
    apply(&mut store, &changes);
    let wrecs = replaced(&changes, &writer.did).unwrap_or_default();
    let orecs = replaced(&changes, &owner.did).unwrap_or_default();
    let post_ok = wrecs.iter().any(|r| {
        r.uri.rkey() == "3mbaaaaaaax23" && matches!(r.checked, Checked::Hidden(Record::Post(_)))
    });
    let state = state_from(&space, orecs);
    let ctx = crate::sync_flow::umbrae_flow_ctx();
    report.check(
        "cross group: listWriters at PDS1 names the PDS2 writer; umbrae-sync fetches its repo from PDS2 with PDS1's credential (MAC under the writer's KEM key, commit verified) and the post validates; the published member list admits the writer and not the PDS2 outsider",
        if post_ok
            && has_rkey(orecs, POST, "3mbaaaaaaax22")
            && can_view_space(Some(&writer.did), &state, &ctx)
            && !can_view_space(Some(&outsider.did), &state, &ctx)
        {
            Ok(summary(app, &names, &changes))
        } else {
            Err(summary(app, &names, &changes))
        },
    );

    // The writer's and the outsider's own delegations, minted by PDS2.
    let wd = delegation(p2, &space_str, &writer)?;
    let wc = app.authorize(&space, &wd, None);
    let od = delegation(p2, &space_str, &outsider)?;
    let oc = app.authorize(&space, &od, None);
    report.check(
        "cross group: a delegation minted by PDS2 works at PDS1: the writer's gets a credential; the PDS2 outsider's is refused as SpaceNotFound",
        match (&wc, &oc) {
            (Ok(_), Err(e)) if e.is_space_not_found() => Ok(format!("writer ok; outsider {e}")),
            _ => Err(format!("writer {}; outsider {}", sync_err(&wc), sync_err(&oc))),
        },
    );

    // An incremental sync replays the writer's next post from PDS2's log.
    let from = noted(&app.inbox);
    let w2 = create(
        p2,
        &writer,
        &space,
        POST,
        "3mbaaaaaaax24",
        post("again from PDS2"),
    )?;
    let announced = wait_for(&app.inbox, from, 20, |n| {
        n.token == reg.token
            && matches!(&n.update, Update::RepoWrite { repo, .. } if repo == &writer.did)
    });
    let (cursor, changes) = app
        .sync(&cred, &cursor, &store)
        .map_err(|e| format!("incremental sync cross: {e}"))?;
    apply(&mut store, &changes);
    let replayed = changes.iter().any(|c| {
        matches!(c, RepoChange::Ops { repo, ops } if repo == &writer.did
            && ops.len() == 1 && ops[0].rkey == "3mbaaaaaaax24" && ops[0].record.is_some())
    });
    report.check(
        "cross group: the writer's next post is announced again, and an incremental sync replays it from PDS2's op log",
        if w2.status == 200 && announced.is_some() && replayed {
            Ok(summary(app, &names, &changes))
        } else {
            Err(format!(
                "createRecord {}; announced {}; {}",
                w2.status,
                announced.is_some(),
                summary(app, &names, &changes)
            ))
        },
    );

    // The owner removes the writer.
    let from = noted(&app.inbox);
    p1.post(
        "com.atproto.memberspace.removeMembers",
        &json!({ "space": space_str, "dids": [writer.did] }),
        &owner.auth(),
    )?
    .ok("removeMembers cross")?;
    let removed_note = wait_for(&app.inbox, from, 20, |n| {
        n.token == reg.token
            && matches!(&n.update, Update::RepoRemoved { repo, .. } if repo == &writer.did)
    });
    let (_, changes) = app
        .sync(&cred, &cursor, &store)
        .map_err(|e| format!("sync after removal cross: {e}"))?;
    apply(&mut store, &changes);
    let dropped = changes
        .iter()
        .any(|c| matches!(c, RepoChange::Removed { repo } if repo == &writer.did));
    let left = store.keys().filter(|k| k.0 == writer.did).count();
    report.check(
        "cross group: the owner removes the PDS2 writer at PDS1; a repoRemoved arrives and the next sync drops its repo",
        if removed_note.is_some() && dropped && left == 0 {
            Ok(summary(app, &names, &changes))
        } else {
            Err(format!(
                "repoRemoved {}; {}; {left} of its records held",
                removed_note.is_some(),
                summary(app, &names, &changes)
            ))
        },
    );
    Ok(())
}

/// A private account on PDS1, with an approved follower and a stranger on
/// PDS2, against `private_flow`'s stand-in serving app.
fn cross_private(app: &App<'_>, report: &mut Report) -> Result<(), String> {
    use private_flow::{calls_since, ncalls, screate, space_writes};
    let (p1, p2) = (app.h.pds1, app.h.pds2);
    let client_dir = std::env::var("CLIENT_DIR").unwrap_or_else(|_| "/client".into());
    let client = Client::publish(&client_dir, "private-app")?;
    *private_flow::APP_CLIENT.lock().unwrap() = client.id.clone();
    app.h.dir.put(
        private_flow::APP_DID,
        json!({ "type": "plc_operation", "verificationMethods": {}, "rotationKeys": [],
            "alsoKnownAs": [], "prev": null,
            "services": { private_flow::APP_SERVICE: { "type": "UmbraeManagingApp", "endpoint": crate::client_url() } } }),
    );
    let owner = create_account(p1, "xpowner")?;
    let follower = create_account(p2, "xpfollower")?;
    let stranger = create_account(p2, "xpstranger")?;
    let space = private_space(&owner.did).map_err(|e| e.to_string())?;
    let space_str = space.to_string();

    let cs = p1.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": PRIVATE_SPACE_TYPE, "skey": SELF_RKEY,
            "policy": { "$type": "com.atproto.managedspace.policy", "managingApp": private_flow::app(), "publishPolicy": true } }),
        &owner.auth(),
    )?;
    let rules = json!({ "$type": PRIVATE_RULES,
        "allow": [{ "$type": PRIVATE_RULE_APPROVED_FOLLOWERS }], "createdAt": CREATED });
    let rw = space_writes(
        p1,
        &owner,
        &space,
        vec![screate(PRIVATE_RULES, SELF_RKEY, &rules)],
        None,
    )?;
    let post_k = "3mbxaaaaaaa22";
    let pw = space_writes(
        p1,
        &owner,
        &space,
        vec![screate(
            BSKY_POST,
            post_k,
            &json!({ "$type": BSKY_POST, "text": "inside", "createdAt": CREATED }),
        )],
        None,
    )?;
    let post_cid = pw.json()["results"][0]["cid"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let aw = space_writes(
        p1,
        &owner,
        &space,
        vec![screate(
            PRIVATE_APPROVAL,
            "3mbxaaaaaaa23",
            &private_flow::approval(&follower.did),
        )],
        None,
    )?;
    let s = stand_in_sync(&app.h, &space, &client, true)?;
    private_flow::learn_rules(&space, &s);
    let approved = private_flow::learn_approvals(&space, &s);
    let has_rules = private_flow::RULES.lock().unwrap().is_some();
    report.check(
        "cross private: the owner on PDS1 makes her private space, its rules (approved followers) and an approval of the PDS2 follower; the stand-in app syncs it with its attestation, and the follower is approved",
        if cs.status == 200
            && rw.status == 200
            && pw.status == 200
            && aw.status == 200
            && has_rules
            && approved == BTreeSet::from([follower.did.clone()])
        {
            Ok(format!(
                "{space}; approved the follower {}; the stranger {}",
                follower.did, stranger.did
            ))
        } else {
            Err(format!(
                "{} / {} / {} / {}; rules {has_rules}; approved {approved:?}",
                named(&cs),
                named(&rw),
                named(&pw),
                named(&aw)
            ))
        },
    );

    // The follower and the stranger reply at PDS2.
    let post_uri = space
        .record(&owner.did, BSKY_POST, post_k)
        .map_err(|e| e.to_string())?;
    let placed =
        reply_space(&follower.did, &Target::Hidden(post_uri.clone())).map_err(|e| e.to_string())?;
    let pref = json!({ "uri": post_uri.to_string(), "cid": post_cid });
    let reply = |text: &str| {
        json!({ "$type": BSKY_POST, "text": text, "createdAt": CREATED,
            "reply": { "root": pref, "parent": pref } })
    };
    let (fk, gk) = ("3mbxaaaaaaa24", "3mbxaaaaaaa25");
    let n = ncalls();
    let fr = space_writes(
        p2,
        &follower,
        &space,
        vec![screate(BSKY_POST, fk, &reply("from PDS2"))],
        None,
    )?;
    let gr = space_writes(
        p2,
        &stranger,
        &space,
        vec![screate(BSKY_POST, gk, &reply("uninvited"))],
        None,
    )?;
    // PDS1 asks the app once PDS2 has told it of each write.
    let asked = |did: &str| {
        calls_since(n)
            .iter()
            .any(|c| c.repo.as_deref() == Some(did))
    };
    for _ in 0..80 {
        if asked(&follower.did) && asked(&stranger.did) {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let c = calls_since(n);
    let of = |did: &str| -> Vec<&private_flow::Call> {
        c.iter()
            .filter(|x| x.repo.as_deref() == Some(did))
            .collect()
    };
    let (fc, gc) = (of(&follower.did), of(&stranger.did));
    report.check(
        "cross private: the PDS2 follower's reply and a PDS2 stranger's are written at PDS2 into the owner's space; PDS1 asks the app write for each, as the owner (iss), and the app says yes to the follower only",
        if placed.as_ref() == Some(&space)
            && fr.status == 200
            && gr.status == 200
            && !fc.is_empty()
            && fc.iter().all(|x| x.answer == (false, true))
            && !gc.is_empty()
            && gc.iter().all(|x| x.answer == (false, false))
            && c.iter().all(|x| x.iss == owner.did)
        {
            Ok(format!("{} call(s) for the follower, {} for the stranger", fc.len(), gc.len()))
        } else {
            Err(format!(
                "placed {placed:?}; {} / {}; calls {c:?}",
                named(&fr),
                named(&gr)
            ))
        },
    );

    // The app syncs both repos and serves the follower's reply.
    let s2 = stand_in_sync(&app.h, &space, &client, false)?;
    let fol_uri = space
        .record(&follower.did, BSKY_POST, fk)
        .map_err(|e| e.to_string())?;
    let shown = private_flow::shown(&space, &s2);
    let fol_checked = private_flow::checked(&space, &s2)
        .into_iter()
        .find(|(u, _)| u == &fol_uri)
        .map(|(_, c)| c);
    let stranger_shown = shown.iter().any(|u| u.author() == stranger.did);
    report.check(
        "cross private: the app's next sync lists the follower as a writer at PDS1 and fetches his repo from PDS2 with PDS1's credential; his reply validates as a private record and is served; the stranger isn't a writer and nothing of his is served",
        if s2.writers.contains(&follower.did)
            && !s2.writers.contains(&stranger.did)
            && matches!(&fol_checked, Some(Checked::Private(r)) if matches!(**r, PrivateRecord::Post(_)))
            && shown.contains(&fol_uri)
            && !stranger_shown
        {
            Ok(format!("{} writer(s); {} record(s) served", s2.writers.len(), shown.len()))
        } else {
            Err(format!(
                "writers {:?}; follower's reply {fol_checked:?}; served {}; stranger served {stranger_shown}",
                s2.writers,
                shown.len()
            ))
        },
    );

    // Delegations minted by PDS2 get no credential at PDS1.
    let own = |who: &Account| -> Result<Resp, String> {
        let token = delegation(p2, &space_str, who)?;
        let key = SigningKey::generate();
        p1.post(
            "com.atproto.space.authorizeSpaceSync",
            &json!({ "space": space_str,
                "credentialKey": didkey::format_p256(&key.verifying_key().into()),
                "delegationToken": token }),
            &vec![],
        )
    };
    let n = ncalls();
    let g_del = own(&stranger)?;
    let f_del = own(&follower)?;
    let c = calls_since(n);
    report.check(
        "cross private: delegations minted by PDS2 get no credential at PDS1: the stranger's and the approved follower's are both refused as SpaceNotFound, the app saying no to read for each",
        if g_del.error_name() == "SpaceNotFound"
            && f_del.error_name() == "SpaceNotFound"
            && c.len() == 2
            && c.iter().all(|x| !x.answer.0)
        {
            Ok(format!("stranger {}; follower {}", named(&g_del), named(&f_del)))
        } else {
            Err(format!(
                "stranger {}; follower {}; calls {c:?}",
                named(&g_del),
                named(&f_del)
            ))
        },
    );
    Ok(())
}

/// Space `getBlob` with a `umbrae-sync` credential, read from `repo`.
fn cred_blob(pds: &Pds, cred: &Credential, repo: &str, cid: &str) -> Result<Resp, String> {
    space_blob(pds, cred.space(), repo, cid, &cred.headers(repo))
}

/// What moving one space did.
struct SpaceMove {
    ok: bool,
    detail: String,
}

/// One space, as the owner's client moves it: exportSpaceMeta at the old
/// host into importSpaceMeta at the new one, then the owner's own repo
/// (getRepo into importRepo), then the blobs its records name.
fn move_space(
    p1: &Pds,
    p2: &Pds,
    old: &Account,
    new: &Account,
    space: &SpaceRef,
) -> Result<SpaceMove, String> {
    let s = space.to_string();
    let star = "application/vnd.dasl.star";
    let em = p1.get(
        "com.atproto.space.exportSpaceMeta",
        &[("space", &s)],
        &old.auth(),
    )?;
    let im = if em.status == 200 {
        Some(p2.post_bytes(
            "com.atproto.space.importSpaceMeta",
            star,
            &em.body,
            &new.auth(),
        )?)
    } else {
        None
    };
    let gr = p1.get(
        "com.atproto.space.getRepo",
        &[("space", &s), ("repo", &old.did)],
        &old.auth(),
    )?;
    let ir = if gr.status == 200 {
        Some(p2.post_bytes("com.atproto.space.importRepo", star, &gr.body, &new.auth())?)
    } else {
        None
    };
    let cids = space_blobs(p1, space, old)?;
    let mut copied = Vec::new();
    for cid in &cids {
        let b = space_blob(p1, space, &old.did, cid, &old.auth())?;
        let mime = b
            .header("content-type")
            .unwrap_or("application/octet-stream")
            .split(';')
            .next()
            .unwrap_or_default()
            .to_owned();
        let up = p2.post_bytes("com.atproto.repo.uploadBlob", &mime, &b.body, &new.auth())?;
        let ok = b.status == 200 && up.status == 200 && blob_cid(&up.json()["blob"]) == cid;
        copied.push((cid.clone(), mime, ok, b.status, up.status));
    }
    let shown = |r: &Option<Resp>| r.as_ref().map_or("not sent".to_owned(), named);
    let detail = format!(
        "exportSpaceMeta {} ({} bytes); importSpaceMeta {}; getRepo {} ({} bytes); importRepo {}; blobs {:?}",
        named(&em),
        em.body.len(),
        shown(&im),
        named(&gr),
        gr.body.len(),
        shown(&ir),
        copied
            .iter()
            .map(|(c, m, ok, g, u)| format!("{c} {m} getBlob {g} uploadBlob {u} {}", if *ok { "ok" } else { "FAILED" }))
            .collect::<Vec<_>>()
    );
    let ok = em.status == 200
        && im.as_ref().is_some_and(|r| r.status == 200)
        && gr.status == 200
        && ir.as_ref().is_some_and(|r| r.status == 200)
        && copied.iter().all(|c| c.2);
    Ok(SpaceMove { ok, detail })
}

/// The cids `com.atproto.repo.listMissingBlobs` names.
fn missing_blobs(pds: &Pds, who: &Account) -> Result<Vec<String>, String> {
    let r = pds
        .get("com.atproto.repo.listMissingBlobs", &[], &who.auth())?
        .ok("listMissingBlobs")?;
    Ok(r.json()["blobs"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|b| b["cid"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default())
}

/// An account with spaces moves from PDS1 to PDS2, and the app follows.
fn migrate(app: &App<'_>, report: &mut Report) -> Result<(), String> {
    let (p1, p2) = (app.h.pds1, app.h.pds2);
    let dir = app.h.dir;
    let owner = create_account(p1, "mvowner")?;
    let member = create_account(p1, "mvmember")?;
    let outsider = create_account(p1, "mvoutsider")?;
    let names = [
        ("owner", &owner),
        ("member", &member),
        ("outsider", &outsider),
    ];
    let ctx = crate::sync_flow::umbrae_flow_ctx();

    // ---- Before the move. A public post with an image.
    let pub_png = tagged(PNG_1X1, "public before the move")?;
    let pub_blob = upload(p1, &owner, "image/png", &pub_png)?;
    let pub_cid = Cid::for_raw(&pub_png).to_string();
    p1.post(
        "com.atproto.repo.createRecord",
        &json!({ "repo": owner.did, "collection": BSKY_POST, "rkey": "3mbaaaaaaav2z",
            "record": { "$type": BSKY_POST, "text": "public", "createdAt": CREATED,
                "embed": { "$type": "app.bsky.embed.images", "images": [{ "image": pub_blob, "alt": "" }] } } }),
        &owner.auth(),
    )?
    .ok("public post move")?;

    // The group: a post, a post with an image, a list with a webp avatar,
    // and the member's post.
    let space = group_space(&owner.did, "3mbbbbbbbbbv2").map_err(|e| e.to_string())?;
    let space_str = space.to_string();
    let (k_text, k_img, k_list, k_mem, k_mem2) = (
        "3mbaaaaaaav22",
        "3mbaaaaaaav23",
        "3mbaaaaaaav24",
        "3mbaaaaaaav25",
        "3mbaaaaaaav26",
    );
    create_space(p1, &owner, &space, group_policy_json(), "createSpace move")?;
    create(
        p1,
        &owner,
        &space,
        GROUP,
        GROUP_RKEY,
        json!({ "$type": GROUP, "name": "moving", "createdAt": CREATED }),
    )?
    .ok("group record move")?;
    p1.post(
        "com.atproto.memberspace.putMembers",
        &json!({ "space": space_str, "members": [{ "did": member.did, "read": true, "write": true }] }),
        &owner.auth(),
    )?
    .ok("putMembers move")?;
    let text_cid = create(p1, &owner, &space, POST, k_text, post("before the move"))?
        .ok("post move")?
        .json()["cid"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let png = tagged(PNG_1X1, "a hidden image that moves")?;
    let img_blob = upload(p1, &owner, "image/png", &png)?;
    let img_cid = Cid::for_raw(&png).to_string();
    create(
        p1,
        &owner,
        &space,
        POST,
        k_img,
        json!({ "$type": POST, "text": "a picture", "createdAt": CREATED,
            "embed": { "$type": "app.bsky.embed.images", "images": [{ "image": img_blob, "alt": "a dot" }] } }),
    )?
    .ok("image post move")?;
    let webp = tagged(WEBP_1X1, "a list avatar that moves")?;
    let av_blob = upload(p1, &owner, "image/webp", &webp)?;
    let av_cid = Cid::for_raw(&webp).to_string();
    create(
        p1,
        &owner,
        &space,
        LIST,
        k_list,
        json!({ "$type": LIST, "purpose": "mod", "name": "moving list", "avatar": av_blob, "createdAt": CREATED }),
    )?
    .ok("list move")?;
    create(p1, &member, &space, POST, k_mem, post("member, before"))?.ok("member post move")?;

    // Only-me, with a bookmark of the group's first post.
    let me = only_me_space(&owner.did).map_err(|e| e.to_string())?;
    let me_str = me.to_string();
    p1.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": SPACE_TYPE, "skey": ONLY_ME_SKEY,
            "policy": { "$type": "com.atproto.personalspace.policy" } }),
        &owner.auth(),
    )?
    .ok("createSpace only-me move")?;
    let subject = space
        .record(&owner.did, POST, k_text)
        .map_err(|e| e.to_string())?;
    create(
        p1,
        &owner,
        &me,
        BOOKMARK,
        "3mbaaaaaaav27",
        json!({ "$type": BOOKMARK, "subject": { "uri": subject.to_string(), "cid": text_cid }, "createdAt": CREATED }),
    )?
    .ok("bookmark move")?;

    // A group deleted before the move.
    let gone = group_space(&owner.did, "3mbbbbbbbbbv3").map_err(|e| e.to_string())?;
    create_space(p1, &owner, &gone, group_policy_json(), "createSpace gone")?;
    p1.post(
        "com.atproto.space.deleteSpace",
        &json!({ "space": gone.to_string() }),
        &owner.auth(),
    )?
    .ok("deleteSpace gone")?;

    // The app, through the member's delegation, registered at PDS1.
    let reg1 = register(&app.inbox);
    let d = delegation(p1, &space_str, &member)?;
    let cred1 = app
        .authorize(&space, &d, Some(&reg1))
        .map_err(|e| format!("authorize before the move: {e}"))?;
    let mut store = Store::new();
    let (cursor1, changes) = app
        .sync(&cred1, &SpaceCursor::default(), &store)
        .map_err(|e| format!("sync before the move: {e}"))?;
    apply(&mut store, &changes);
    let orecs = replaced(&changes, &owner.did).unwrap_or_default();
    let mrecs = replaced(&changes, &member.did).unwrap_or_default();
    let img_before = cred_blob(p1, &cred1, &owner.did, &img_cid)?;
    let av_before = cred_blob(p1, &cred1, &owner.did, &av_cid)?;
    let gone_before = app.authorize(&gone, &delegation(p1, &gone.to_string(), &owner)?, None);
    let listed_before = space_blobs(p1, &space, &owner)?;
    let kem_before = dir.key(&owner.did, "atproto_kem");
    let av_mime = av_blob["mimeType"].as_str().unwrap_or_default().to_owned();
    report.check(
        "move, before: the app syncs the group at PDS1 through the member's delegation (the owner's posts, image post, list and the member's post); space getBlob serves it the image and the webp list avatar; the deleted group answers SpaceDeleted",
        if has_rkey(orecs, POST, k_text)
            && has_rkey(orecs, POST, k_img)
            && has_rkey(orecs, LIST, k_list)
            && has_rkey(mrecs, POST, k_mem)
            && img_before.status == 200
            && img_before.body == png
            && av_before.status == 200
            && av_before.body == webp
            && av_mime == "image/webp"
            && matches!(&gone_before, Err(e) if e.is_space_deleted())
            && listed_before.contains(&img_cid)
            && listed_before.contains(&av_cid)
        {
            Ok(format!(
                "owner {}, member {}, outsider {}; {}; blobs {} and {} bytes ({av_mime}); listBlobs {}",
                owner.did,
                member.did,
                outsider.did,
                summary(app, &names, &changes),
                img_before.body.len(),
                av_before.body.len(),
                listed_before.len()
            ))
        } else {
            Err(format!(
                "{}; image {}; avatar {} ({av_mime}); gone {}; listed {listed_before:?}",
                summary(app, &names, &changes),
                named(&img_before),
                named(&av_before),
                sync_err(&gone_before)
            ))
        },
    );

    // ---- 1. The account at PDS2, with the existing DID.
    let did2 = p2
        .get("com.atproto.server.describeServer", &[], &vec![])?
        .json()["did"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let sa = p1.get(
        "com.atproto.server.getServiceAuth",
        &[("aud", &did2), ("lxm", "com.atproto.server.createAccount")],
        &owner.auth(),
    )?;
    let sa_token = sa.json()["token"].as_str().unwrap_or_default().to_owned();
    let ca = p2.post(
        "com.atproto.server.createAccount",
        &json!({ "did": owner.did, "handle": "mvowner.test", "email": "mvowner@example.com",
            "password": "mvowner-interop-password" }),
        &vec![("Authorization", format!("Bearer {sa_token}"))],
    )?;
    let cj = ca.json();
    let owner2 = Account {
        did: cj["did"].as_str().unwrap_or_default().to_owned(),
        access: cj["accessJwt"].as_str().unwrap_or_default().to_owned(),
    };
    let st = p2.get("com.atproto.server.checkAccountStatus", &[], &owner2.auth())?;
    report.check(
        "move 1: getServiceAuth at PDS1 (aud PDS2's DID, lxm createAccount); createAccount at PDS2 with the existing DID and that token; the account starts deactivated there",
        if sa.status == 200
            && ca.status == 200
            && owner2.did == owner.did
            && owner2.access.len() > 20
            && st.json()["activated"] == json!(false)
        {
            Ok(format!("aud {did2}; accessJwt len {}; activated false", owner2.access.len()))
        } else {
            Err(format!(
                "getServiceAuth {}; createAccount {}; checkAccountStatus {}",
                named(&sa),
                crate::private_flow::show(&ca),
                crate::private_flow::show(&st)
            ))
        },
    );
    if ca.status != 200 {
        return Err(format!(
            "the account couldn't be created at PDS2: {}",
            crate::private_flow::show(&ca)
        ));
    }

    // ---- 2. The public repo and its blobs.
    let car = p1.get("com.atproto.sync.getRepo", &[("did", &owner.did)], &vec![])?;
    let ir = p2.post_bytes(
        "com.atproto.repo.importRepo",
        "application/vnd.ipld.car",
        &car.body,
        &owner2.auth(),
    )?;
    let missing = missing_blobs(p2, &owner2)?;
    let mut moved = Vec::new();
    for cid in &missing {
        let b = p1.get(
            "com.atproto.sync.getBlob",
            &[("did", &owner.did), ("cid", cid)],
            &vec![],
        )?;
        let mime = b
            .header("content-type")
            .unwrap_or("application/octet-stream")
            .to_owned();
        let up = p2.post_bytes(
            "com.atproto.repo.uploadBlob",
            &mime,
            &b.body,
            &owner2.auth(),
        )?;
        moved.push(format!(
            "{cid}: getBlob {} uploadBlob {}",
            b.status, up.status
        ));
    }
    let still = missing_blobs(p2, &owner2)?;
    report.check(
        "move 2: sync.getRepo at PDS1 into repo.importRepo at PDS2; listMissingBlobs names the public image, copied with sync.getBlob and uploadBlob, and then nothing is missing",
        if car.status == 200
            && ir.status == 200
            && missing.contains(&pub_cid)
            && still.is_empty()
        {
            Ok(format!("CAR {} bytes; moved {moved:?}", car.body.len()))
        } else {
            Err(format!(
                "getRepo {} ({} bytes); importRepo {}; missing {missing:?}; moved {moved:?}; still {still:?}",
                named(&car),
                car.body.len(),
                crate::private_flow::show(&ir)
            ))
        },
    );

    // ---- 3. The spaces.
    let ls = p1.get(
        "com.atproto.space.listSpaces",
        &[("spaceDid", &owner.did)],
        &owner.auth(),
    )?;
    let listed: Vec<String> = ls.json()["spaces"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s["space"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    report.check(
        "move 3: listSpaces at PDS1 (spaceDid the owner) lists the group and only-me",
        if ls.status == 200 && listed.contains(&space_str) && listed.contains(&me_str) {
            Ok(format!(
                "{} space(s); the deleted group {}",
                listed.len(),
                if listed.contains(&gone.to_string()) {
                    "listed too, and not moved"
                } else {
                    "not listed"
                }
            ))
        } else {
            Err(format!(
                "{}; listed {listed:?}",
                crate::private_flow::show(&ls)
            ))
        },
    );
    for (kind, s) in [("group", &space), ("only-me", &me)] {
        let m = move_space(p1, p2, &owner, &owner2, s)?;
        report.check(
            &format!("move 3, {kind}: exportSpaceMeta at PDS1 into importSpaceMeta at PDS2; the owner's getRepo at PDS1 into space importRepo at PDS2; each blob its records name by space listBlobs and getBlob at PDS1 into uploadBlob at PDS2"),
            if m.ok { Ok(m.detail) } else { Err(m.detail) },
        );
    }

    // ---- 4. The DID document names PDS2.
    let rec = p2.get(
        "com.atproto.identity.getRecommendedDidCredentials",
        &[],
        &owner2.auth(),
    )?;
    let rj = rec.json();
    // The old host signs the operation only with a token it emails
    // (requestPlcOperationSignature); the harness has no mailbox.
    let sign_try = p1.post(
        "com.atproto.identity.signPlcOperation",
        &json!({ "rotationKeys": rj["rotationKeys"], "alsoKnownAs": rj["alsoKnownAs"],
            "verificationMethods": rj["verificationMethods"], "services": rj["services"] }),
        &owner.auth(),
    )?;
    let prev = Cid::for_drisl(
        dir.op(&owner.did)
            .map(|o| o.to_string())
            .unwrap_or_default()
            .as_bytes(),
    )
    .to_string();
    let op = json!({ "type": "plc_operation", "rotationKeys": rj["rotationKeys"],
        "verificationMethods": rj["verificationMethods"], "alsoKnownAs": rj["alsoKnownAs"],
        "services": rj["services"], "prev": prev, "sig": URL_SAFE_NO_PAD.encode([0u8; 64]) });
    let sub = p2.post(
        "com.atproto.identity.submitPlcOperation",
        &json!({ "operation": op }),
        &owner2.auth(),
    )?;
    if sub.status != 200 {
        // So the rest of the move can run; the check below fails.
        dir.put(&owner.did, op.clone());
    }
    let rec_kem = rj["verificationMethods"]["atproto_kem"]
        .as_str()
        .map(str::to_owned);
    let rec_sig = rj["verificationMethods"]["atproto"]
        .as_str()
        .map(str::to_owned);
    let now_kem = dir.key(&owner.did, "atproto_kem");
    report.check(
        "move 4: getRecommendedDidCredentials at PDS2 names its own #atproto and #atproto_kem keys and its endpoint; submitPlcOperation at PDS2 sends the operation to the (mock) PLC, which now names PDS2 and the new keys. The old host's signature (signPlcOperation, gated on an emailed token) is a placeholder the mock PLC doesn't check",
        if rec.status == 200
            && sub.status == 200
            && rec_kem.is_some()
            && now_kem == rec_kem
            && now_kem != kem_before
            && dir.key(&owner.did, "atproto") == rec_sig
            && app.h.which(&owner.did) == Ok(2)
        {
            Ok(format!(
                "endpoint {}; signPlcOperation without the emailed token: {}",
                rj["services"]["atproto_pds"]["endpoint"],
                named(&sign_try)
            ))
        } else {
            Err(format!(
                "getRecommendedDidCredentials {} {rj}; submitPlcOperation {}{}; signPlcOperation without the emailed token: {}",
                named(&rec),
                crate::private_flow::show(&sub),
                if sub.status != 200 {
                    " (the operation was written to the mock PLC directly, so the rest of the move runs)"
                } else {
                    ""
                },
                named(&sign_try)
            ))
        },
    );

    // ---- 5. Switch hosts.
    let act = post_empty(p2, "com.atproto.server.activateAccount", &owner2.auth())?;
    let deact = p1.post(
        "com.atproto.server.deactivateAccount",
        &json!({}),
        &owner.auth(),
    )?;
    let st = p2
        .get("com.atproto.server.checkAccountStatus", &[], &owner2.auth())?
        .json();
    let pub_at_2 = p2.get(
        "com.atproto.sync.getBlob",
        &[("did", &owner.did), ("cid", &pub_cid)],
        &vec![],
    )?;
    report.check(
        "move 5: activateAccount at PDS2 and deactivateAccount at PDS1; checkAccountStatus at PDS2 says activated with every expected blob imported (space blobs count as imported, not expected); the public image is served at PDS2",
        if act.status == 200
            && deact.status == 200
            && st["activated"] == json!(true)
            && st["importedBlobs"].as_u64() >= st["expectedBlobs"].as_u64()
            && st["expectedBlobs"].as_u64().is_some()
            && pub_at_2.status == 200
            && pub_at_2.body == pub_png
        {
            Ok(format!("{st}"))
        } else {
            Err(format!(
                "activate {}; deactivate {}; status {st}; public blob at PDS2 {}",
                crate::private_flow::show(&act),
                crate::private_flow::show(&deact),
                named(&pub_at_2)
            ))
        },
    );

    // ---- After the move. The old host refuses.
    let lc = p1.get(
        "com.atproto.sync.getLatestCommit",
        &[("did", &owner.did)],
        &vec![],
    )?;
    let old_repo = match &kem_before {
        Some(k) => {
            let enc = kem::encapsulate(k).map_err(|e| e.to_string())?;
            Some(p1.get(
                "com.atproto.space.getRepo",
                &[("space", &space_str), ("repo", &owner.did)],
                &with_mac(cred1.headers(&owner.did), MacProfile::Commit, &enc),
            )?)
        }
        None => None,
    };
    // The app's next sync, before it hears of the move: its cache still
    // names PDS1 for the owner.
    let stale = app.sync(&cred1, &cursor1, &store);
    let stale_detail = match &stale {
        Ok((_, ch)) => format!("sync ok: {}", summary(app, &names, ch)),
        Err(e) => format!("sync refused: {e}"),
    };
    let stale_ok = match &stale {
        Err(e) => e.is_repo_deactivated(),
        // Served by the old host, the owner's repo must not come through.
        Ok((_, ch)) => ch.iter().all(|c| match c {
            RepoChange::Replaced { repo, .. } | RepoChange::Ops { repo, .. } => repo != &owner.did,
            _ => true,
        }),
    };
    report.check(
        "move 6: the old host refuses with RepoDeactivated: sync.getLatestCommit, and space getRepo with the app's old credential; the app's next sync, from its cached DID document, gets nothing of the owner's from PDS1",
        if lc.error_name() == "RepoDeactivated"
            && old_repo.as_ref().is_some_and(|r| r.error_name() == "RepoDeactivated")
            && stale_ok
        {
            Ok(format!("getLatestCommit {}; space getRepo {}; {stale_detail}", named(&lc), old_repo.as_ref().map_or("not sent".into(), named)))
        } else {
            Err(format!(
                "getLatestCommit {}; space getRepo {}; {stale_detail}",
                named(&lc),
                old_repo.as_ref().map_or("not sent".into(), named)
            ))
        },
    );

    // ---- The app hears of the move (an #identity event).
    let mut cursor2 = cursor1.clone();
    let authority_moved = host_changed(&mut cursor2, &space, &owner.did);
    app.h.forget(&owner.did);
    let reg2 = register(&app.inbox);
    let d2 = delegation(p1, &space_str, &member)?;
    let cred2 = app.authorize(&space, &d2, Some(&reg2));
    let confirmed = confirmations(&app.inbox, &reg2);
    report.check(
        "move 7: on the #identity event the app calls host_changed (true: the authority moved), drops its cached DID document and authorizes again through the PDS1 member's delegation; PDS2 issues the credential, signed with the owner's new key, and confirms the app's endpoint",
        match &cred2 {
            Ok(_) if authority_moved && confirmed >= 1 && !cursor2.repos.contains_key(&owner.did) => {
                Ok(format!("{confirmed} confirmation(s) at PDS2"))
            }
            other => Err(format!(
                "host_changed {authority_moved}; {}; {confirmed} confirmation(s)",
                sync_err(other)
            )),
        },
    );
    let cred2 = cred2.map_err(|e| format!("authorize after the move: {e}"))?;

    // ---- The cursor recovers.
    let (cursor3, changes) = app
        .sync(&cred2, &cursor2, &store)
        .map_err(|e| format!("sync after the move: {e}"))?;
    apply(&mut store, &changes);
    let orecs = replaced(&changes, &owner.did).unwrap_or_default().to_vec();
    let member_bad = changes.iter().any(|c| {
        matches!(c, RepoChange::Failed { repo, .. } | RepoChange::Removed { repo } if repo == &member.did)
    });
    let owner_failed = changes
        .iter()
        .any(|c| matches!(c, RepoChange::Failed { repo, .. } if repo == &owner.did));
    // What PDS2's writer set says of the owner's repo, against the commit
    // the app just fetched: a detail, not asserted.
    let listed_owner = block_on(umbrae_sync::list_writers(
        &app.transport,
        &app.h,
        &cred2,
        crate::now(),
    ))
    .map(|w| {
        w.active
            .iter()
            .find(|x| x.repo == owner.did)
            .map_or("not listed".to_owned(), |x| x.repo_rev.clone())
    })
    .unwrap_or_else(|e| format!("listWriters failed: {e}"));
    let fetched_owner = cursor3
        .repos
        .get(&owner.did)
        .map_or("?".to_owned(), |c| c.rev.clone());
    let writer_set = format!(
        "PDS2's listWriters has the owner at {listed_owner}, its commit is at {fetched_owner}"
    );
    report.check(
        "move 8: the app's sync cursor recovers: from the cursor host_changed left, the owner's repo is fetched whole from PDS2 (MAC under its new KEM key, commit verified) with every record; the PDS1 member's repo is kept",
        if has_rkey(&orecs, POST, k_text)
            && has_rkey(&orecs, POST, k_img)
            && has_rkey(&orecs, LIST, k_list)
            && has_rkey(&orecs, GROUP, GROUP_RKEY)
            && !owner_failed
            && !member_bad
            && store.contains_key(&(member.did.clone(), POST.to_owned(), k_mem.to_owned()))
        {
            Ok(format!("{}; {writer_set}", summary(app, &names, &changes)))
        } else {
            Err(format!("{}; {writer_set}", summary(app, &names, &changes)))
        },
    );

    // ---- Policy and member records, published from the configuration.
    let state = state_from(&space, &orecs);
    let has_policy = has_rkey(&orecs, POLICY_RECORD, "self");
    let has_member = has_rkey(&orecs, MEMBER_RECORD, &did_to_record_key(&member.did));
    let members = orecs
        .iter()
        .filter(|r| r.uri.collection() == MEMBER_RECORD)
        .count();
    let revs = format!(
        "owner rev {} at PDS1, {} at PDS2",
        cursor1
            .repos
            .get(&owner.did)
            .map_or("?", |c| c.rev.as_str()),
        cursor3
            .repos
            .get(&owner.did)
            .map_or("?", |c| c.rev.as_str())
    );
    report.check(
        "move 9: the policy and member records in the owner's repo at PDS2 come from the space's configuration: the policy and one member record, the PDS1 member's; the member reads the group, the outsider doesn't",
        if has_policy
            && has_member
            && members == 1
            && can_view_space(Some(&member.did), &state, &ctx)
            && !can_view_space(Some(&outsider.did), &state, &ctx)
        {
            Ok(revs)
        } else {
            Err(format!(
                "policy {has_policy}; member {has_member}; {members} member record(s); {revs}"
            ))
        },
    );

    // ---- The member writes after the move.
    let from = noted(&app.inbox);
    let mw = create(
        p1,
        &member,
        &space,
        POST,
        k_mem2,
        post("member, after the move"),
    )?;
    let announced = wait_for(&app.inbox, from, 20, |n| {
        n.token == reg2.token
            && n.space == space
            && matches!(&n.update, Update::RepoWrite { repo, .. } if repo == &member.did)
    });
    let via_old = app.inbox.lock().unwrap().notes[from..]
        .iter()
        .filter(|n| {
            n.token == reg1.token
                && matches!(&n.update, Update::RepoWrite { repo, .. } if repo == &member.did)
        })
        .count();
    let (cursor4, changes) = app
        .sync(&cred2, &cursor3, &store)
        .map_err(|e| format!("sync after the member's write: {e}"))?;
    apply(&mut store, &changes);
    let took = |changes: &[RepoChange], rkey: &str| {
        changes.iter().any(|c| match c {
            RepoChange::Ops { repo, ops } => {
                repo == &member.did && ops.iter().any(|o| o.rkey == rkey && o.record.is_some())
            }
            RepoChange::Replaced { repo, records } => {
                repo == &member.did && has_rkey(records, POST, rkey)
            }
            _ => false,
        })
    };
    let replayed = took(&changes, k_mem2);
    // Where the member's repo is: its own host's head, and what the
    // authority's new host lists for it.
    let member_head = p1
        .get(
            "com.atproto.space.getLatestCommit",
            &[("space", &space_str), ("repo", &member.did)],
            &member.auth(),
        )?
        .json();
    let member_rev = crate::lexjson::commit(&member_head["commit"])
        .map(|c| c.rev().to_owned())
        .unwrap_or_else(|e| format!("unreadable ({e})"));
    let listed_rev = block_on(umbrae_sync::list_writers(
        &app.transport,
        &app.h,
        &cred2,
        crate::now(),
    ))
    .map(|w| {
        w.active
            .iter()
            .find(|x| x.repo == member.did)
            .map_or("not listed".to_owned(), |x| x.repo_rev.clone())
    })
    .unwrap_or_else(|e| format!("listWriters failed: {e}"));
    report.check(
        "move 10: the PDS1 member posts after the move; PDS1 tells the authority's new host, PDS2 announces it to the app's new registration, and the app's next sync takes the post from the member's repo at PDS1",
        if mw.status == 200 && announced.is_some() && replayed {
            Ok(format!(
                "{}; {via_old} notification(s) on the old PDS1 registration",
                summary(app, &names, &changes)
            ))
        } else {
            Err(format!(
                "createRecord {}; announced at PDS2 {}; {via_old} on the old PDS1 registration; the member's head at PDS1 is rev {member_rev}, PDS2's listWriters has it at {listed_rev}; sync: {}",
                named(&mw),
                announced.is_some(),
                summary(app, &names, &changes)
            ))
        },
    );
    // The daily full fetch reads every repo from its own host, whatever the
    // writer set says.
    let mut daily = cursor4.clone();
    daily.repos.clear();
    let (cursor5, changes) = app
        .sync(&cred2, &daily, &store)
        .map_err(|e| format!("daily full fetch after the move: {e}"))?;
    apply(&mut store, &changes);
    report.check(
        "move 10b: the app's daily full fetch (every cursor dropped) takes the member's post from its repo at PDS1, whether or not the move left PDS2's writer set behind",
        if took(&changes, k_mem2) {
            Ok(summary(app, &names, &changes))
        } else {
            Err(summary(app, &names, &changes))
        },
    );

    // ---- Only-me moved.
    let dme = delegation(p2, &me_str, &owner2)?;
    let cme = app.authorize(&me, &dme, None);
    let bookmark = match &cme {
        Ok(c) => app
            .sync(c, &SpaceCursor::default(), &Store::new())
            .map(|(_, ch)| {
                replaced(&ch, &owner.did).is_some_and(|rs| {
                    rs.iter().any(|r| {
                        r.uri.rkey() == "3mbaaaaaaav27"
                            && matches!(r.checked, Checked::Hidden(Record::Bookmark(_)))
                    })
                })
            })
            .map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    let mme = app.authorize(&me, &delegation(p1, &me_str, &member)?, None);
    report.check(
        "move 11: only-me moved: the owner's own delegation, now minted by PDS2, authorizes there and the sync has the bookmark; the PDS1 member is refused as SpaceNotFound",
        match (&bookmark, &mme) {
            (Ok(true), Err(e)) if e.is_space_not_found() => Ok(format!("bookmark synced; member {e}")),
            _ => Err(format!("owner {} bookmark {bookmark:?}; member {}", sync_err(&cme), sync_err(&mme))),
        },
    );

    // ---- The group deleted before the move.
    let gone_after = app.authorize(&gone, &delegation(p2, &gone.to_string(), &owner2)?, None);
    let now = crate::now();
    let decisions = match (&gone_before, &gone_after) {
        (Err(b), Err(a)) => Some((
            missing_space(b, false, now, now),
            missing_space(a, true, now, now),
            missing_space(a, true, now, now + MISSING_AFTER_MOVE),
            missing_space(a, false, now, now),
        )),
        _ => None,
    };
    report.check(
        "move 12: a group deleted before the move answered SpaceDeleted at PDS1 (missing_space: drop) and answers SpaceNotFound at PDS2, its tombstone left behind; after the host change missing_space says unserved at once and drop after 72 hours, and without one, keep",
        if matches!(&gone_after, Err(e) if e.is_space_not_found())
            && decisions
                == Some((
                    MissingSpace::Drop,
                    MissingSpace::Unserved,
                    MissingSpace::Drop,
                    MissingSpace::Keep,
                ))
        {
            Ok(format!("before {}; after {}", sync_err(&gone_before), sync_err(&gone_after)))
        } else {
            Err(format!(
                "before {}; after {}; decisions {decisions:?}",
                sync_err(&gone_before),
                sync_err(&gone_after)
            ))
        },
    );

    // ---- Blobs across the move.
    let img_after = cred_blob(p2, &cred2, &owner.did, &img_cid)?;
    let av_after = cred_blob(p2, &cred2, &owner.did, &av_cid)?;
    let blob_ok = |r: &Resp, bytes: &[u8], before: &Resp, cid: &str| {
        r.status == 200
            && r.body == bytes
            && r.body == before.body
            && Cid::for_raw(&r.body).to_string() == cid
    };
    report.check(
        "blobs 1: after the move, space getBlob at PDS2 serves the PDS1 member (through the app's credential on the member's delegation) the post image and the webp list avatar; the bytes are those uploaded and served at PDS1, and hash to the CIDs the records name",
        if blob_ok(&img_after, &png, &img_before, &img_cid)
            && blob_ok(&av_after, &webp, &av_before, &av_cid)
            && blob_cid(&img_blob) == img_cid
            && blob_cid(&av_blob) == av_cid
        {
            Ok(format!(
                "image {} bytes ({}); avatar {} bytes ({})",
                img_after.body.len(),
                img_after.header("content-type").unwrap_or("?"),
                av_after.body.len(),
                av_after.header("content-type").unwrap_or("?")
            ))
        } else {
            Err(format!(
                "image {} {} bytes; avatar {} {} bytes",
                named(&img_after),
                img_after.body.len(),
                named(&av_after),
                av_after.body.len()
            ))
        },
    );
    let oc = app.authorize(&space, &delegation(p1, &space_str, &outsider)?, None);
    let anon = space_blob(p2, &space, &owner.did, &img_cid, &vec![])?;
    let scoped = match &cme {
        Ok(c) => Some(space_blob(
            p2,
            &space,
            &owner.did,
            &av_cid,
            &c.headers(&owner.did),
        )?),
        Err(_) => None,
    };
    report.check(
        "blobs 2: outsiders get neither: the PDS1 outsider's delegation is refused at PDS2 as SpaceNotFound, space getBlob at PDS2 without a credential is refused, and the owner's only-me credential can't fetch the group's avatar",
        if matches!(&oc, Err(e) if e.is_space_not_found())
            && anon.status != 200
            && scoped.as_ref().is_some_and(|r| r.status != 200)
        {
            Ok(format!(
                "outsider {}; no credential {}; only-me credential {}",
                sync_err(&oc),
                named(&anon),
                scoped.as_ref().map_or("not sent".into(), named)
            ))
        } else {
            Err(format!(
                "outsider {}; no credential {}; only-me credential {}",
                sync_err(&oc),
                named(&anon),
                scoped.as_ref().map_or("not sent".into(), named)
            ))
        },
    );
    let mut public = Vec::new();
    for (host_name, p) in [("PDS1", p1), ("PDS2", p2)] {
        for (what, cid) in [("image", &img_cid), ("avatar", &av_cid)] {
            let r = p.get(
                "com.atproto.sync.getBlob",
                &[("did", &owner.did), ("cid", cid)],
                &vec![],
            )?;
            public.push((format!("{host_name} {what} {}", named(&r)), r.status != 200));
        }
    }
    report.check(
        "blobs 3: public sync.getBlob refuses both blobs at both hosts",
        if public.iter().all(|(_, refused)| *refused) {
            Ok(public
                .iter()
                .map(|(d, _)| d.clone())
                .collect::<Vec<_>>()
                .join("; "))
        } else {
            Err(public
                .iter()
                .map(|(d, _)| d.clone())
                .collect::<Vec<_>>()
                .join("; "))
        },
    );
    let listed_after = space_blobs(p2, &space, &owner2)?;
    report.check(
        "blobs 4: space listBlobs at PDS2 lists the CIDs PDS1 listed before the move",
        if listed_after == listed_before {
            Ok(format!("{listed_after:?}"))
        } else {
            Err(format!("PDS1 {listed_before:?}; PDS2 {listed_after:?}"))
        },
    );

    // ---- The old host deletes the old account (its operator, here).
    let pw = std::env::var("ADMIN_PW").map_err(|_| "ADMIN_PW is not set".to_owned())?;
    let basic = format!("Basic {}", STANDARD.encode(format!("admin:{pw}")));
    let del = p1.post(
        "com.atproto.admin.deleteAccount",
        &json!({ "did": owner.did }),
        &vec![("Authorization", basic)],
    )?;
    let k_mem3 = "3mbaaaaaaav2b";
    let from = noted(&app.inbox);
    let mw3 = create(
        p1,
        &member,
        &space,
        POST,
        k_mem3,
        post("member, after the deletion"),
    )?;
    let announced = wait_for(&app.inbox, from, 20, |n| {
        n.token == reg2.token
            && matches!(&n.update, Update::RepoWrite { repo, .. } if repo == &member.did)
    });
    let (_, changes) = app
        .sync(&cred2, &cursor5, &store)
        .map_err(|e| format!("sync after the deletion: {e}"))?;
    apply(&mut store, &changes);
    let held = store.contains_key(&(member.did.clone(), POST.to_owned(), k_mem3.to_owned()));
    report.check(
        "move 13: once the old host deletes the old account (admin deleteAccount), the PDS1 member's next post is sent to PDS2, which announces it, and the app's next sync takes it",
        if del.status == 200 && mw3.status == 200 && announced.is_some() && held {
            Ok(summary(app, &names, &changes))
        } else {
            Err(format!(
                "deleteAccount {}; createRecord {}; announced at PDS2 {}; held {held}; {}",
                named(&del),
                named(&mw3),
                announced.is_some(),
                summary(app, &names, &changes)
            ))
        },
    );
    Ok(())
}
