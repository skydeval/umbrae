//! A private account on the reference PDS, against a stand-in serving app.
//!
//! The harness stands in for Alice's serving app, behind the TLS front end,
//! under a DID in the mock PLC. It answers `checkAccess` for her private
//! space (`tools.umbrae.private` at `self`) as
//! `docs/design/private-accounts.md` says: nothing
//! unless the service auth names the space's authority, the app and
//! `checkAccess`; with `repo` absent, `read` for its own attested client
//! only; with `repo` set, never `read`, and `write` while that account
//! passes Alice's rules (`can_view_private`). Her rules admit approved
//! followers: Bob, from Alice's approval until she deletes it. Carol is
//! outside. The app knows the approvals only from its own syncs of the
//! private space, made with its attestation and no delegation, and
//! `approved_followers_since`, with the unfollows it recorded and its first
//! sighting of each record; notifications tell it when to sync. Erin
//! follows, unfollows, and follows again; Dave, hidden-blocked, unfollows.
//!
//! Alice's public history moves in as a client's mover moves it, looking up
//! each space copy first. Bob and Carol interact, Bob loses access, and
//! Alice goes public again, keeping inside what must stay. Each step is
//! checked by its side effects on both sides.

use crate::labeler_flow::Client;
use crate::umbrae_flow::{read_space, state_of, sync, Synced};
use crate::{
    create_account, credential_headers, expect_refusal, lexjson, Account, Pds, Report, Resp,
};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::Generate as _;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use umbrae::access::{hidden_blocks, hidden_relationship};
use umbrae::placement::{leaks_hidden, like_space, reply_space};
use umbrae::private::{
    advance_seen, approved_followers, approved_followers_since, can_view_private, current_subject,
    datetime_ms, departed_approvals, feeds, follow_approved_shown, follow_request_shown,
    going_public_value, interaction_counts, is_read, notification_shown, notify_targets,
    parse_datetime_ms, private_following, private_read, sort_at, stays_private, NotifyReason,
    PrivateInputs, PrivateRead, Unfollowed,
};
use umbrae::space::{blocks_space, check_private_policy, private_space, private_uri, public_uri};
use umbrae::{Tri, ViewContext, PRIVATE_SPACE_TYPE};
use umbrae_core::cid::Cid;
use umbrae_core::didkey;
use umbrae_core::uri::{SpaceRecordUri, SpaceRef};
use umbrae_lexicons::{
    validate_private_record, PrivateRecord, PublicUri, Rule, Rules, Target, BSKY_BLOCK, BSKY_LIKE,
    BSKY_POST, BSKY_REPOST, BSKY_THREADGATE, PRIVATE_APPROVAL, PRIVATE_RULES,
    PRIVATE_RULE_APPROVED_FOLLOWERS, PRIVATE_RULE_FOLLOWING, SELF_RKEY,
};
use umbrae_sync::{check, Checked};

/// The serving app, registered in the mock PLC.
pub(crate) const APP_DID: &str = "did:plc:privateappaaaaaaaaaaaaaa";
pub(crate) const APP_SERVICE: &str = "umbrae_app";
const CHECK: &str = "com.atproto.managedspace.checkAccess";
pub(crate) const TOKEN: &str = "private-notify-token-0123456789abcdef";
const CREATED: &str = "2025-01-27T12:00:00.000Z";
/// A public follow, as the app's public-graph index reads it.
const BSKY_FOLLOW: &str = "app.bsky.graph.follow";
const PNG_1X1: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";

#[derive(Debug, Clone)]
pub(crate) struct Call {
    space: String,
    pub(crate) repo: Option<String>,
    client_id: Option<String>,
    pub(crate) iss: String,
    pub(crate) answer: (bool, bool),
}

/// Alice's approved followers, as the app derived them from its last sync
/// ([`learn_approvals`]). Never set by hand.
static ALLOWED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
/// Alice's rules, as the app read them from her space.
pub(crate) static RULES: Mutex<Option<Rules>> = Mutex::new(None);
static CALLS: Mutex<Vec<Call>> = Mutex::new(Vec::new());
pub(crate) static APP_CLIENT: Mutex<String> = Mutex::new(String::new());
static NOTES: Mutex<Vec<Value>> = Mutex::new(Vec::new());
/// When set, the app doesn't answer.
static DOWN: AtomicBool = AtomicBool::new(false);

pub(crate) fn app() -> String {
    format!("{APP_DID}#{APP_SERVICE}")
}

/// The app's index of the public graph, `(author, subject)`, read from the
/// PDS's public repos ([`index_public`]). Never set by hand.
static PUBLIC_FOLLOWS: Mutex<BTreeSet<(String, String)>> = Mutex::new(BTreeSet::new());
static PUBLIC_BLOCKS: Mutex<BTreeSet<(String, String)>> = Mutex::new(BTreeSet::new());
/// The app's wall clock (Unix ms) at its first sighting of each record, by
/// URI: `firstSeen` for `sortAt`, apart from the order of events.
static FIRST_SEEN_MS: Mutex<BTreeMap<String, i64>> = Mutex::new(BTreeMap::new());
/// The CID of each record of the app's last sync, by URI.
static HELD_CIDS: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());
/// The follow rows for notifications, one per account, by wall clock (Unix
/// ms): when the app took each pending request, and when it dropped a
/// request because an approval of its account counted.
static REQUEST_AT: Mutex<BTreeMap<String, i64>> = Mutex::new(BTreeMap::new());
static APPROVED_AT: Mutex<BTreeMap<String, i64>> = Mutex::new(BTreeMap::new());
/// Each caller's `seenAt` (Unix ms), from `updateSeen`.
static SEEN_AT: Mutex<BTreeMap<String, i64>> = Mutex::new(BTreeMap::new());

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// The app's inputs for the rules: its followers table, the public follows
/// it indexed, and no lists or list blocks.
struct AppInputs;
impl PrivateInputs for AppInputs {
    fn approved_follower(&self, _: &str, viewer: &str) -> Tri {
        if ALLOWED.lock().unwrap().contains(viewer) {
            Tri::Yes
        } else {
            Tri::No
        }
    }
    fn follows(&self, a: &str, b: &str) -> Tri {
        if PUBLIC_FOLLOWS
            .lock()
            .unwrap()
            .contains(&(a.to_owned(), b.to_owned()))
        {
            Tri::Yes
        } else {
            Tri::No
        }
    }
    fn on_list(&self, _: &PublicUri, _: &str) -> Tri {
        Tri::No
    }
    fn list_blocked(&self, _: &str, _: &str) -> Tri {
        Tri::No
    }
}

struct Everyone;
impl ViewContext for Everyone {
    fn is_active(&self, _: &str) -> Tri {
        Tri::Yes
    }
    fn blocked(&self, _: &str, _: &str) -> Tri {
        Tri::No
    }
}

/// The owner's hidden blocks, as the app read them from its block space
/// (`hidden_blocks`), and the follow requests waiting. Never set by hand.
static HIDDEN: Mutex<Option<(String, BTreeSet<String>)>> = Mutex::new(None);
static REQUESTS: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
/// The unfollows the app recorded, by (owner, account).
static UNFOLLOWS: Mutex<BTreeMap<(String, String), Unfollowed>> = Mutex::new(BTreeMap::new());
/// The app's first sighting of each record, by URI, in its own order.
static SEEN: Mutex<BTreeMap<String, u64>> = Mutex::new(BTreeMap::new());
/// The records of the app's last sync, with their sightings.
static HELD: Mutex<Vec<(SpaceRecordUri, DMap, Option<u64>)>> = Mutex::new(Vec::new());
static ORDER: AtomicU64 = AtomicU64::new(0);

type DMap = BTreeMap<String, umbrae_core::drisl::Value>;

/// The app's view context: everyone active, with the owner's hidden blocks
/// and the public blocks it indexed folded into `blocked`, both ways.
struct AppCtx;
impl ViewContext for AppCtx {
    fn is_active(&self, _: &str) -> Tri {
        Tri::Yes
    }
    fn blocked(&self, a: &str, b: &str) -> Tri {
        let h = HIDDEN.lock().unwrap();
        let p = PUBLIC_BLOCKS.lock().unwrap();
        let hit = |x: &str, y: &str| {
            h.as_ref()
                .is_some_and(|(owner, set)| owner == x && set.contains(y))
                || p.contains(&(x.to_owned(), y.to_owned()))
        };
        if hit(a, b) || hit(b, a) {
            Tri::Yes
        } else {
            Tri::No
        }
    }
}

/// Whether `owner` hidden-blocks `caller`, from the block space the app
/// synced.
fn hidden_blocked(owner: &str, caller: &str) -> bool {
    HIDDEN
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|(o, set)| o == owner && set.contains(caller))
}

/// The stand-in's `getAccess {actor}` for `viewer`: a hidden-blocked
/// account gets `blocked`, as it's told of a public block, ahead of any
/// request; `requested` only for a real pending request.
fn get_access(owner: &str, viewer: &str) -> &'static str {
    let rules = RULES.lock().unwrap().clone();
    if viewer == owner {
        "owner"
    } else if hidden_blocked(owner, viewer) {
        "blocked"
    } else if can_view_private(Some(viewer), owner, rules.as_ref(), &AppInputs, &AppCtx) {
        "allowed"
    } else if REQUESTS.lock().unwrap().contains(viewer) {
        "requested"
    } else {
        "none"
    }
}

fn claims(token: &str) -> Value {
    token
        .split('.')
        .nth(1)
        .and_then(|p| URL_SAFE_NO_PAD.decode(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null)
}

/// Answer a checkAccess call to the serving app, or take a notification
/// carrying its token.
pub(crate) fn handle(
    url: &str,
    path: &str,
    body: &[u8],
    authorization: Option<&str>,
) -> Option<(u16, Value)> {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        if v["token"].as_str() == Some(TOKEN) {
            return match path {
                "/xrpc/com.atproto.space.confirmRegistration" => {
                    Some((200, json!({ "challenge": v["challenge"] })))
                }
                "/xrpc/com.atproto.space.notifySpaceUpdate" => {
                    NOTES.lock().unwrap().push(v);
                    Some((200, json!({})))
                }
                _ => None,
            };
        }
    }
    let (p, query) = url.split_once('?').unwrap_or((url, ""));
    if p != format!("/xrpc/{CHECK}") {
        return None;
    }
    let param = |k: &str| {
        query.split('&').find_map(|kv| {
            let (a, b) = kv.split_once('=')?;
            (a == k)
                .then(|| crate::plc::percent_decode(b))
                .filter(|v| !v.is_empty())
        })
    };
    let c = authorization
        .and_then(|a| a.strip_prefix("Bearer "))
        .map(claims)
        .unwrap_or(Value::Null);
    if c["aud"].as_str() != Some(app().as_str()) {
        return None;
    }
    let mut call = Call {
        space: param("space").unwrap_or_default(),
        repo: param("repo"),
        client_id: param("clientId"),
        iss: c["iss"].as_str().unwrap_or_default().to_owned(),
        answer: (false, false),
    };
    if DOWN.load(Ordering::SeqCst) {
        CALLS.lock().unwrap().push(call);
        return Some((500, json!({ "error": "InternalServerError" })));
    }
    let space = SpaceRef::parse(&call.space).ok().filter(|s| {
        s.space_type() == PRIVATE_SPACE_TYPE
            && s.skey() == SELF_RKEY
            && call.iss == s.authority()
            && c["lxm"].as_str() == Some(CHECK)
    });
    if let Some(s) = space {
        call.answer = match &call.repo {
            Some(r) => {
                let rules = RULES.lock().unwrap().clone();
                let write =
                    can_view_private(Some(r), s.authority(), rules.as_ref(), &AppInputs, &AppCtx);
                (false, write)
            }
            None => (
                call.client_id.as_deref() == Some(APP_CLIENT.lock().unwrap().as_str()),
                false,
            ),
        };
    }
    let (read, write) = call.answer;
    CALLS.lock().unwrap().push(call);
    Some((200, json!({ "read": read, "write": write })))
}

pub(crate) fn ncalls() -> usize {
    CALLS.lock().unwrap().len()
}

pub(crate) fn calls_since(n: usize) -> Vec<Call> {
    CALLS.lock().unwrap()[n..].to_vec()
}

fn settle() {
    std::thread::sleep(Duration::from_millis(2500));
}

pub(crate) fn show(r: &Resp) -> String {
    format!("HTTP {} {}", r.status, String::from_utf8_lossy(&r.body))
}

fn pub_get(pds: &Pds, did: &str, coll: &str, rkey: &str) -> Result<Resp, String> {
    pds.get(
        "com.atproto.repo.getRecord",
        &[("repo", did), ("collection", coll), ("rkey", rkey)],
        &vec![],
    )
}

/// A record in `who`'s own repo in the space, read with its own session.
fn space_get(
    pds: &Pds,
    who: &Account,
    space: &SpaceRef,
    coll: &str,
    rkey: &str,
) -> Result<Resp, String> {
    pds.get(
        "com.atproto.space.getRecord",
        &[
            ("space", &space.to_string()),
            ("repo", &who.did),
            ("collection", coll),
            ("rkey", rkey),
        ],
        &who.auth(),
    )
}

fn pub_create(
    pds: &Pds,
    who: &Account,
    coll: &str,
    rkey: &str,
    rec: &Value,
) -> Result<Value, String> {
    Ok(pds
        .post(
            "com.atproto.repo.createRecord",
            &json!({ "repo": who.did, "collection": coll, "rkey": rkey, "record": rec }),
            &who.auth(),
        )?
        .ok(&format!("public create {coll}/{rkey}"))?
        .json())
}

pub(crate) fn space_writes(
    pds: &Pds,
    who: &Account,
    space: &SpaceRef,
    writes: Vec<Value>,
    validate: Option<bool>,
) -> Result<Resp, String> {
    let mut body = json!({ "space": space.to_string(), "repo": who.did, "writes": writes });
    if let Some(v) = validate {
        body["validate"] = json!(v);
    }
    pds.post("com.atproto.space.applyWrites", &body, &who.auth())
}

pub(crate) fn screate(coll: &str, rkey: &str, value: &Value) -> Value {
    json!({ "$type": "com.atproto.space.applyWrites#create", "collection": coll, "rkey": rkey, "value": value })
}

fn supdate(coll: &str, rkey: &str, value: &Value) -> Value {
    json!({ "$type": "com.atproto.space.applyWrites#update", "collection": coll, "rkey": rkey, "value": value })
}

fn sdelete(coll: &str, rkey: &str) -> Value {
    json!({ "$type": "com.atproto.space.applyWrites#delete", "collection": coll, "rkey": rkey })
}

fn pdelete(coll: &str, rkey: &str) -> Value {
    json!({ "$type": "com.atproto.repo.applyWrites#delete", "collection": coll, "rkey": rkey })
}

fn pcreate(coll: &str, rkey: &str, value: &Value) -> Value {
    json!({ "$type": "com.atproto.repo.applyWrites#create", "collection": coll, "rkey": rkey, "value": value })
}

/// One batch of the move in, as a client's mover does it: look each
/// record's space copy up first (none: create; the same CID: no write; a
/// different CID: update), write with `validate: false`, and only once the
/// space write succeeded, delete the public copies.
struct Moved {
    /// What was sent: `create coll/rkey` or `update coll/rkey`.
    sent: Vec<String>,
    /// The public CIDs, by item.
    public_cids: Vec<String>,
    /// The space batch's result, if anything was sent.
    write: Option<Resp>,
    delete: Resp,
}

fn move_in(
    pds: &Pds,
    who: &Account,
    space: &SpaceRef,
    items: &[(&str, &str)],
) -> Result<Moved, String> {
    let mut writes = Vec::new();
    let mut sent = Vec::new();
    let mut public_cids = Vec::new();
    for (c, k) in items {
        let j = pub_get(pds, &who.did, c, k)?
            .ok(&format!("public getRecord {c}/{k}"))?
            .json();
        let cid = j["cid"].as_str().unwrap_or_default().to_owned();
        let there = space_get(pds, who, space, c, k)?;
        if there.status != 200 {
            writes.push(screate(c, k, &j["value"]));
            sent.push(format!("create {c}/{k}"));
        } else if there.json()["cid"].as_str() != Some(cid.as_str()) {
            writes.push(supdate(c, k, &j["value"]));
            sent.push(format!("update {c}/{k}"));
        }
        public_cids.push(cid);
    }
    let write = if writes.is_empty() {
        None
    } else {
        Some(space_writes(pds, who, space, writes, Some(false))?.ok("the space batch")?)
    };
    let dels: Vec<Value> = items.iter().map(|(c, k)| pdelete(c, k)).collect();
    let delete = pds.post(
        "com.atproto.repo.applyWrites",
        &json!({ "repo": who.did, "writes": dels }),
        &who.auth(),
    )?;
    Ok(Moved {
        sent,
        public_cids,
        write,
        delete,
    })
}

/// The space copies' CIDs, by item, read back with the owner's session.
fn space_cids(
    pds: &Pds,
    who: &Account,
    space: &SpaceRef,
    items: &[(&str, &str)],
) -> Result<Vec<String>, String> {
    items
        .iter()
        .map(|(c, k)| {
            Ok(space_get(pds, who, space, c, k)?.json()["cid"]
                .as_str()
                .unwrap_or_default()
                .to_owned())
        })
        .collect()
}

/// Whether every item is gone from the public repo.
fn all_gone(pds: &Pds, did: &str, items: &[(&str, &str)]) -> Result<bool, String> {
    for (c, k) in items {
        if pub_get(pds, did, c, k)?.status == 200 {
            return Ok(false);
        }
    }
    Ok(true)
}

fn app_sync(
    pds: &Pds,
    dir: &crate::plc::Directory,
    space: &SpaceRef,
    client: &Client,
    register: bool,
) -> Result<Synced, String> {
    let key = SigningKey::generate();
    let mut body = json!({ "space": space.to_string(),
        "credentialKey": didkey::format_p256(&key.verifying_key().into()),
        "clientAttestation": client.attest(space.authority()) });
    if register {
        body["notify"] = json!({ "endpoint": crate::client_url(), "token": TOKEN });
    }
    let r = pds.post("com.atproto.space.authorizeSpaceSync", &body, &vec![])?;
    let credential = r.ok("the app's authorizeSpaceSync")?.json()["credential"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    read_space(pds, dir, space, credential, key, None)
}

fn own_delegation_sync(pds: &Pds, space: &SpaceRef, who: &Account) -> Result<Resp, String> {
    let token = crate::umbrae_flow::delegation(pds, &space.to_string(), who)?;
    let key = SigningKey::generate();
    pds.post(
        "com.atproto.space.authorizeSpaceSync",
        &json!({ "space": space.to_string(),
            "credentialKey": didkey::format_p256(&key.verifying_key().into()),
            "delegationToken": token }),
        &vec![],
    )
}

pub(crate) fn has(s: &Synced, did: &str, coll: &str, rkey: &str) -> Option<Cid> {
    s.repos
        .get(did)
        .and_then(|rs| rs.iter().find(|r| r.collection == coll && r.rkey == rkey))
        .map(|r| r.cid)
}

/// Every synced record with its URI and what `umbrae-sync` makes of it.
pub(crate) fn checked(space: &SpaceRef, s: &Synced) -> Vec<(SpaceRecordUri, Checked)> {
    let mut out = Vec::new();
    for (did, records) in &s.repos {
        for r in records {
            if let Ok(uri) = space.record(did, &r.collection, &r.rkey) {
                let c = check(&uri, &r.value);
                out.push((uri, c));
            }
        }
    }
    out
}

/// The records the app shows now: valid, counting under the rules, and
/// never the rules or approvals, which are for the owner and the app.
pub(crate) fn shown(space: &SpaceRef, s: &Synced) -> BTreeSet<SpaceRecordUri> {
    let rules = RULES.lock().unwrap().clone();
    checked(space, s)
        .into_iter()
        .filter(|(u, c)| {
            matches!(c, Checked::Private(r)
                if !matches!(**r, PrivateRecord::Rules(_) | PrivateRecord::Approval(_)))
                && interaction_counts(u, rules.as_ref(), &AppInputs, &Everyone)
        })
        .map(|(u, _)| u)
        .collect()
}

/// The app's table of approved followers, from one of its syncs: the
/// owner's approvals with the app's first sighting of each, through
/// `approved_followers_since` and the unfollows it recorded. A record gone
/// from the sync loses its sighting, so one that comes back is seen afresh.
/// The app drops a request once its account is approved.
pub(crate) fn learn_approvals(space: &SpaceRef, s: &Synced) -> BTreeSet<String> {
    let records: Vec<(SpaceRecordUri, DMap)> = s
        .repos
        .iter()
        .flat_map(|(did, rs)| {
            rs.iter().filter_map(|r| {
                space
                    .record(did, &r.collection, &r.rkey)
                    .ok()
                    .map(|u| (u, r.value.clone()))
            })
        })
        .collect();
    let now = tick();
    let mut seen = SEEN.lock().unwrap();
    seen.retain(|u, _| records.iter().any(|(r, _)| r.to_string() == *u));
    let held: Vec<(SpaceRecordUri, DMap, Option<u64>)> = records
        .into_iter()
        .map(|(u, v)| {
            let at = *seen.entry(u.to_string()).or_insert(now);
            (u, v, Some(at))
        })
        .collect();
    drop(seen);
    let wall = now_ms();
    let mut first = FIRST_SEEN_MS.lock().unwrap();
    first.retain(|u, _| held.iter().any(|(r, _, _)| r.to_string() == *u));
    for (u, _, _) in &held {
        first.entry(u.to_string()).or_insert(wall);
    }
    drop(first);
    let set = approved_followers_since(
        space,
        held.iter().map(|(u, v, s)| (u, v, *s)),
        &UNFOLLOWS.lock().unwrap(),
    );
    *HELD_CIDS.lock().unwrap() = s
        .repos
        .iter()
        .flat_map(|(did, rs)| {
            rs.iter().filter_map(|r| {
                space
                    .record(did, &r.collection, &r.rkey)
                    .ok()
                    .map(|u| (u.to_string(), r.cid.to_string()))
            })
        })
        .collect();
    *ALLOWED.lock().unwrap() = set.clone();
    *HELD.lock().unwrap() = held;
    // A request dropped because its account's approval now counts is a
    // follow-approved row, replacing any older one.
    let mut requests = REQUESTS.lock().unwrap();
    for d in requests.iter().filter(|d| set.contains(*d)) {
        APPROVED_AT.lock().unwrap().insert(d.clone(), wall);
        REQUEST_AT.lock().unwrap().remove(d);
    }
    requests.retain(|d| !set.contains(d));
    drop(requests);
    set
}

/// The app's order of events: one counter for requests and sightings.
fn tick() -> u64 {
    ORDER.fetch_add(1, Ordering::SeqCst) + 1
}

/// Whether `viewer` follows `owner`: allowed, and passing
/// `#approvedFollowers` in the owner's rules (or there are none).
fn following(owner: &str, viewer: &str) -> bool {
    let rules = RULES.lock().unwrap().clone();
    let has_rule = rules
        .as_ref()
        .is_none_or(|r| r.allow.contains(&Rule::ApprovedFollowers));
    get_access(owner, viewer) == "allowed" && has_rule && ALLOWED.lock().unwrap().contains(viewer)
}

/// The stand-in's `requestFollow {actor}` by `caller`: taken from any
/// account that isn't following, whatever other rules admit it. After an
/// unfollow, the account has asked again from now on. A hidden-blocked
/// caller is refused with `BlockedByActor`, and nothing is stored.
fn request_follow(owner: &str, caller: &str) -> Result<(&'static str, bool), &'static str> {
    if hidden_blocked(owner, caller) {
        return Err("BlockedByActor");
    }
    if !following(owner, caller) {
        // A new request is a new follow-request row; asking again while
        // pending keeps its time.
        if REQUESTS.lock().unwrap().insert(caller.to_owned()) {
            REQUEST_AT
                .lock()
                .unwrap()
                .insert(caller.to_owned(), now_ms());
        }
        let key = (owner.to_owned(), caller.to_owned());
        let mut u = UNFOLLOWS.lock().unwrap();
        if u.contains_key(&key) {
            u.insert(key, Unfollowed::Requested(tick()));
        }
    }
    let state = match get_access(owner, caller) {
        "allowed" => "allowed",
        _ => "requested",
    };
    Ok((state, following(owner, caller)))
}

/// The stand-in's `unfollow {actor}` by `caller`: accepted from anyone,
/// recorded as standing, the pending request dropped, answered with the
/// caller's new state. Approved followers are recomputed from the app's
/// last sync at once.
fn unfollow(space: &SpaceRef, caller: &str) -> (&'static str, bool) {
    let owner = space.authority();
    if caller != owner {
        UNFOLLOWS
            .lock()
            .unwrap()
            .insert((owner.to_owned(), caller.to_owned()), Unfollowed::Standing);
        REQUESTS.lock().unwrap().remove(caller);
        recompute(space);
    }
    (get_access(owner, caller), following(owner, caller))
}

/// The stand-in's `getRelationships {actors}` for `viewer`: from the block
/// space it holds, one `(did, blockedBy, blocking)` per actor, in order;
/// `InvalidRequest` outside 1 to 25 actors.
fn get_relationships(
    viewer: &str,
    actors: &[&str],
) -> Result<Vec<(String, bool, bool)>, &'static str> {
    if actors.is_empty() || actors.len() > 25 {
        return Err("InvalidRequest");
    }
    let held: BTreeMap<String, BTreeSet<String>> =
        HIDDEN.lock().unwrap().clone().into_iter().collect();
    Ok(actors
        .iter()
        .map(|a| {
            let r = hidden_relationship(viewer, a, &held);
            ((*a).to_owned(), r.blocked_by, r.blocking)
        })
        .collect())
}

/// The stand-in's `withdrawRequest {actor}`: a pending request goes, and an
/// account that had unfollowed is standing again.
fn withdraw_request(space: &SpaceRef, caller: &str) {
    if REQUESTS.lock().unwrap().remove(caller) {
        REQUEST_AT.lock().unwrap().remove(caller);
        let key = (space.authority().to_owned(), caller.to_owned());
        let mut u = UNFOLLOWS.lock().unwrap();
        if u.contains_key(&key) {
            u.insert(key, Unfollowed::Standing);
        }
        drop(u);
        recompute(space);
    }
}

/// Approved followers again from the records of the app's last sync.
fn recompute(space: &SpaceRef) {
    let held = HELD.lock().unwrap().clone();
    let set = approved_followers_since(
        space,
        held.iter().map(|(u, v, s)| (u, v, *s)),
        &UNFOLLOWS.lock().unwrap(),
    );
    *ALLOWED.lock().unwrap() = set;
}

/// The stand-in's `listRequests` for the owner: the requests waiting, and
/// the departures from the app's last sync, by approval key. A
/// hidden-blocked account's request is never listed; its departure is.
fn list_requests(space: &SpaceRef) -> (BTreeSet<String>, BTreeMap<String, Vec<String>>) {
    let held = HELD.lock().unwrap().clone();
    let departures = departed_approvals(
        space,
        held.iter().map(|(u, v, s)| (u, v, *s)),
        &UNFOLLOWS.lock().unwrap(),
    );
    let requests = REQUESTS.lock().unwrap().clone();
    let requests = requests
        .into_iter()
        .filter(|d| AppCtx.blocked(space.authority(), d) != Tri::Yes)
        .collect();
    (requests, departures)
}

/// The app's public-graph index: every follow and block in the public repos
/// of `dids`, read from the PDS.
fn index_public(pds: &Pds, dids: &[&str]) -> Result<(), String> {
    let mut follows = BTreeSet::new();
    let mut blocks = BTreeSet::new();
    for did in dids {
        for (coll, out) in [(BSKY_FOLLOW, &mut follows), (BSKY_BLOCK, &mut blocks)] {
            let r = pds
                .get(
                    "com.atproto.repo.listRecords",
                    &[("repo", *did), ("collection", coll), ("limit", "100")],
                    &vec![],
                )?
                .ok(&format!("public listRecords {coll}"))?
                .json();
            for rec in r["records"].as_array().into_iter().flatten() {
                if let Some(s) = rec["value"]["subject"].as_str() {
                    out.insert(((*did).to_owned(), s.to_owned()));
                }
            }
        }
    }
    *PUBLIC_FOLLOWS.lock().unwrap() = follows;
    *PUBLIC_BLOCKS.lock().unwrap() = blocks;
    Ok(())
}

/// The rules again, from one of the app's syncs of the space. A record that
/// fails validation shows the account to the owner alone.
pub(crate) fn learn_rules(space: &SpaceRef, s: &Synced) {
    let rules = s
        .repos
        .get(space.authority())
        .and_then(|rs| {
            rs.iter()
                .find(|r| r.collection == PRIVATE_RULES && r.rkey == SELF_RKEY)
        })
        .map(|r| {
            let uri = space.record(space.authority(), PRIVATE_RULES, SELF_RKEY);
            match uri.map(|u| validate_private_record(&u, &r.value)) {
                Ok(Ok(Some(PrivateRecord::Rules(rules)))) => rules,
                _ => Rules::default(),
            }
        });
    *RULES.lock().unwrap() = rules;
}

/// The stand-in's `getAdmitting {actors}` for `caller`: the actors private
/// here (the space's owner, the only one it serves) for which `getAccess`
/// answers `owner` or `allowed`, in the order asked, without duplicates;
/// `InvalidRequest` outside 1 to 100 actors.
fn get_admitting(
    space: &SpaceRef,
    caller: &str,
    actors: &[&str],
) -> Result<Vec<String>, &'static str> {
    if actors.is_empty() || actors.len() > 100 {
        return Err("InvalidRequest");
    }
    let mut out: Vec<String> = Vec::new();
    for a in actors {
        if *a == space.authority()
            && matches!(get_access(a, caller), "owner" | "allowed")
            && !out.iter().any(|x| x == a)
        {
            out.push((*a).to_owned());
        }
    }
    Ok(out)
}

/// A repost's subject, for `getTimeline`: in the served space (an owner's
/// alias mapped there first), held, a post, and shown to the caller; public,
/// with no block the app knows of between the caller and its author;
/// anything else, left out.
fn subject_ok(
    space: &SpaceRef,
    held: &[(SpaceRecordUri, DMap, Option<u64>)],
    target: &Target,
    read: &dyn Fn(&SpaceRecordUri) -> PrivateRead,
    caller: &str,
) -> bool {
    let is_held = |u: &SpaceRecordUri| held.iter().any(|(h, _, _)| h == u);
    let inside = match target {
        Target::Hidden(u) => Some(u.clone()),
        Target::Public(p) if p.did == space.authority() => space
            .record(&p.did, &p.collection, &p.rkey)
            .ok()
            .filter(is_held),
        Target::Public(_) => None,
    };
    match (inside, target) {
        (Some(u), _) => {
            u.space() == space
                && u.collection() == BSKY_POST
                && is_held(&u)
                && read(&u) == PrivateRead::Shown
        }
        (None, Target::Public(p)) => {
            AppCtx.blocked(caller, &p.did) == Tri::No
                && AppInputs.list_blocked(caller, &p.did) == Tri::No
        }
        (None, _) => false,
    }
}

fn encode_cursor(at: i64, uri: &str) -> String {
    URL_SAFE_NO_PAD.encode(format!("{at}|{uri}"))
}

fn decode_cursor(c: &str) -> Option<(i64, String)> {
    let raw = String::from_utf8(URL_SAFE_NO_PAD.decode(c).ok()?).ok()?;
    let (at, uri) = raw.split_once('|')?;
    Some((at.parse().ok()?, uri.to_owned()))
}

type Page = (Vec<(String, String)>, Option<String>);

/// The stand-in's `getTimeline {limit?, cursor?}` for `caller`, from the
/// records of its last sync: the posts and reposts by accounts that feed the
/// caller (`feeds`), each shown to it by `private_read` and, for a repost,
/// with its subject checked; ordered by `(sortAt, uri)` descending, with
/// `sortAt` from the app's first sightings. Items are `(uri, sortAt)`. The
/// cursor is the last returned item's position, present exactly on a full
/// page, and everything is checked again on every page.
fn get_timeline(
    space: &SpaceRef,
    caller: &str,
    limit: Option<i64>,
    cursor: Option<&str>,
) -> Result<Page, &'static str> {
    let limit = limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err("InvalidRequest");
    }
    let after = match cursor {
        Some(c) => Some(decode_cursor(c).ok_or("InvalidRequest")?),
        None => None,
    };
    let rules = RULES.lock().unwrap().clone();
    let held = HELD.lock().unwrap().clone();
    let first = FIRST_SEEN_MS.lock().unwrap().clone();
    let owner = space.authority();
    let read =
        |u: &SpaceRecordUri| private_read(Some(caller), u, rules.as_ref(), &AppInputs, &AppCtx);
    // The space's owner is the only private account the app serves.
    let feeding = |author: &str| {
        author == owner && feeds(Some(caller), owner, rules.as_ref(), &AppInputs, &AppCtx)
    };
    let mut items: Vec<(i64, String)> = Vec::new();
    for (u, v, _) in &held {
        if u.space() != space || !feeding(u.author()) || AppCtx.is_active(u.author()) != Tri::Yes {
            continue;
        }
        let kind_ok = match validate_private_record(u, v) {
            Ok(Some(PrivateRecord::Post(_))) => true,
            Ok(Some(PrivateRecord::Repost(s))) => {
                subject_ok(space, &held, &s.target, &read, caller)
            }
            _ => false,
        };
        if !kind_ok || read(u) != PrivateRead::Shown {
            continue;
        }
        let created = match v.get("createdAt") {
            Some(umbrae_core::drisl::Value::Text(t)) => t.as_str(),
            _ => "",
        };
        let seen = first.get(&u.to_string()).copied().unwrap_or_else(now_ms);
        items.push((sort_at(created, seen), u.to_string()));
    }
    items.sort_by(|a, b| b.cmp(a));
    let page: Vec<(i64, String)> = items
        .into_iter()
        .filter(|it| after.as_ref().is_none_or(|c| it < c))
        .take(limit as usize)
        .collect();
    let next = page
        .last()
        .filter(|_| page.len() == limit as usize)
        .map(|(at, u)| encode_cursor(*at, u));
    Ok((
        page.into_iter()
            .map(|(at, u)| (u, datetime_ms(at)))
            .collect(),
        next,
    ))
}

/// One of a caller's notifications at the stand-in, before paging:
/// `(indexedAt ms, key, reason, the #notification object)`.
type Notif = (i64, String, &'static str, Value);

fn target_string(t: &Target) -> String {
    match t {
        Target::Hidden(u) => u.to_string(),
        Target::Public(p) => p.to_string(),
    }
}

/// Every notification of `caller` at the stand-in, from the records of its
/// last sync and its follow rows, each checked live: record-based ones by
/// `notify_targets`, `notification_shown` and the subject where it lives
/// now (`current_subject`); the owner's follow requests by
/// `follow_request_shown`; the follower's approval by
/// `follow_approved_shown`. Read or not by `is_read`, against the caller's
/// `seenAt`. Ordered by `(indexedAt, key)`, descending.
fn notifications(space: &SpaceRef, caller: &str) -> Vec<Notif> {
    let rules = RULES.lock().unwrap().clone();
    let held = HELD.lock().unwrap().clone();
    let cids = HELD_CIDS.lock().unwrap().clone();
    let first = FIRST_SEEN_MS.lock().unwrap().clone();
    let seen = SEEN_AT.lock().unwrap().get(caller).copied();
    let owner = space.authority();
    let is_held = |u: &SpaceRecordUri| held.iter().any(|(h, _, _)| h == u);
    let mut out: Vec<Notif> = Vec::new();
    for (u, v, _) in &held {
        if u.space() != space {
            continue;
        }
        for t in notify_targets(u, v) {
            if t.recipient != caller
                || !notification_shown(caller, u, rules.as_ref(), &AppInputs, &AppCtx)
            {
                continue;
            }
            let subject = match &t.reason_subject {
                None => None,
                Some(s) => match current_subject(space, s, is_held) {
                    Some(Target::Hidden(h)) => {
                        if private_read(Some(caller), &h, rules.as_ref(), &AppInputs, &AppCtx)
                            != PrivateRead::Shown
                        {
                            continue;
                        }
                        Some(Target::Hidden(h))
                    }
                    Some(p) => Some(p),
                    None => continue,
                },
            };
            let created = match v.get("createdAt") {
                Some(umbrae_core::drisl::Value::Text(c)) => c.as_str(),
                _ => "",
            };
            let seen_first = first.get(&u.to_string()).copied().unwrap_or_else(now_ms);
            let at = sort_at(created, seen_first);
            let read = is_read(parse_datetime_ms(created), seen_first, seen);
            let mut n = json!({
                "uri": u.to_string(),
                "cid": cids.get(&u.to_string()).cloned().unwrap_or_default(),
                "author": { "did": u.author() },
                "reason": t.reason.as_str(),
                "record": lexjson::to_json(&umbrae_core::drisl::Value::Map(v.clone())),
                "isRead": read,
                "indexedAt": datetime_ms(at),
            });
            if let Some(s) = &subject {
                n["reasonSubject"] = json!(target_string(s));
            }
            out.push((at, u.to_string(), t.reason.as_str(), n));
        }
    }
    let follow = |reason: NotifyReason, author: &str, at: i64| -> Notif {
        (
            at,
            format!("{}:{author}", reason.as_str()),
            reason.as_str(),
            json!({
                "author": { "did": author },
                "reason": reason.as_str(),
                "isRead": is_read(Some(at), at, seen),
                "indexedAt": datetime_ms(at),
            }),
        )
    };
    if caller == owner {
        let requests = REQUESTS.lock().unwrap().clone();
        let times = REQUEST_AT.lock().unwrap().clone();
        for r in requests {
            if follow_request_shown(owner, &r, &AppInputs, &AppCtx) {
                let at = times.get(&r).copied().unwrap_or_else(now_ms);
                out.push(follow(NotifyReason::FollowRequest, &r, at));
            }
        }
    }
    let approved = APPROVED_AT.lock().unwrap().get(caller).copied();
    if let Some(at) = approved {
        if follow_approved_shown(caller, owner, rules.as_ref(), &AppInputs, &AppCtx) {
            out.push(follow(NotifyReason::FollowApproved, owner, at));
        }
    }
    out.sort_by(|a, b| (b.0, &b.1).cmp(&(a.0, &a.1)));
    out
}

/// `(notifications, cursor, seenAt)`, as `listNotifications` answers.
type NotifPage = (Vec<Value>, Option<String>, Option<String>);

/// The stand-in's `listNotifications {limit?, cursor?, reasons?}` for
/// `caller`: a page of [`notifications`], filtered to `reasons` when given
/// (an unknown one matches nothing); the cursor is the last returned
/// item's position, present exactly on a full page; `InvalidRequest` for a
/// malformed cursor or a limit outside 1 to 100.
fn list_notifications(
    space: &SpaceRef,
    caller: &str,
    limit: Option<i64>,
    cursor: Option<&str>,
    reasons: Option<&[&str]>,
) -> Result<NotifPage, &'static str> {
    let limit = limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err("InvalidRequest");
    }
    let after = match cursor {
        Some(c) => Some(decode_cursor(c).ok_or("InvalidRequest")?),
        None => None,
    };
    let page: Vec<Notif> = notifications(space, caller)
        .into_iter()
        .filter(|(_, _, r, _)| reasons.is_none_or(|rs| rs.contains(r)))
        .filter(|(at, k, _, _)| after.as_ref().is_none_or(|(ca, ck)| (*at, k) < (*ca, ck)))
        .take(limit as usize)
        .collect();
    let next = page
        .last()
        .filter(|_| page.len() == limit as usize)
        .map(|(at, k, _, _)| encode_cursor(*at, k));
    let seen = SEEN_AT
        .lock()
        .unwrap()
        .get(caller)
        .map(|ms| datetime_ms(*ms));
    Ok((page.into_iter().map(|n| n.3).collect(), next, seen))
}

/// The stand-in's `getUnreadCount` for `caller`.
fn get_unread_count(space: &SpaceRef, caller: &str) -> usize {
    notifications(space, caller)
        .iter()
        .filter(|n| n.3["isRead"] == false)
        .count()
}

/// The stand-in's `updateSeen {seenAt}` for `caller`: forward only, never
/// past the app's clock; `InvalidRequest` for a value that isn't a
/// datetime.
fn update_seen(caller: &str, seen_at: &str) -> Result<(), &'static str> {
    let asked = parse_datetime_ms(seen_at).ok_or("InvalidRequest")?;
    let mut seen = SEEN_AT.lock().unwrap();
    let stored = seen.get(caller).copied();
    seen.insert(caller.to_owned(), advance_seen(stored, asked, now_ms()));
    Ok(())
}

/// The notifications since `n` reporting a write to `repo`'s repo, waiting
/// up to 15 s for the first: atproto-pds sends them from a worker that runs
/// every 5 s.
fn writes_noted(n: usize, repo: &str) -> usize {
    let count = || {
        NOTES.lock().unwrap()[n..]
            .iter()
            .filter(|v| {
                v["update"]["$type"] == "com.atproto.space.defs#repoWrite"
                    && v["update"]["repo"] == repo
            })
            .count()
    };
    for _ in 0..60 {
        if count() > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    count()
}

pub(crate) fn approval(subject: &str) -> Value {
    json!({ "$type": PRIVATE_APPROVAL, "subject": subject, "createdAt": CREATED })
}

pub(crate) fn run(
    pds: &Pds,
    dir: &crate::plc::Directory,
    report: &mut Report,
) -> Result<(), String> {
    let client_dir = std::env::var("CLIENT_DIR").unwrap_or_else(|_| "/client".into());
    let app_client = Client::publish(&client_dir, "private-app")?;
    *APP_CLIENT.lock().unwrap() = app_client.id.clone();
    dir.put(
        APP_DID,
        json!({ "type": "plc_operation", "verificationMethods": {}, "rotationKeys": [],
            "alsoKnownAs": [], "prev": null,
            "services": { APP_SERVICE: { "type": "UmbraeManagingApp", "endpoint": crate::client_url() } } }),
    );
    let alice = create_account(pds, "pvalice")?;
    let bob = create_account(pds, "pvbob")?;
    let carol = create_account(pds, "pvcarol")?;

    // ---- Alice's public history, and others' public interactions.
    let png = STANDARD.decode(PNG_1X1).map_err(|e| e.to_string())?;
    let blob_cid = Cid::for_raw(&png);
    let blob_s = blob_cid.to_string();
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
    let img = |text: &str| {
        json!({ "$type": BSKY_POST, "text": text, "createdAt": CREATED,
            "embed": { "$type": "app.bsky.embed.images", "images": [{ "image": blob, "alt": "" }] } })
    };
    let (p1, p3, r1) = ("3mbpaaaaaaa22", "3mbpaaaaaaa23", "3mbpaaaaaaa24");
    let p1w = pub_create(pds, &alice, BSKY_POST, p1, &img("public with an image"))?;
    let p1_uri = p1w["uri"].as_str().unwrap_or_default().to_owned();
    let p1_cid = p1w["cid"].as_str().unwrap_or_default().to_owned();
    pub_create(pds, &alice, BSKY_POST, p3, &img("same image again"))?;
    let p1ref = json!({ "uri": p1_uri, "cid": p1_cid });
    let r1w = pub_create(
        pds,
        &alice,
        BSKY_POST,
        r1,
        &json!({ "$type": BSKY_POST, "text": "self reply", "createdAt": CREATED,
            "reply": { "root": p1ref, "parent": p1ref } }),
    )?;
    let r1_cid = r1w["cid"].as_str().unwrap_or_default().to_owned();
    pub_create(
        pds,
        &alice,
        BSKY_THREADGATE,
        p1,
        &json!({ "$type": BSKY_THREADGATE, "post": p1_uri,
            "allow": [{ "$type": "app.bsky.feed.threadgate#mentionRule" }], "createdAt": CREATED }),
    )?;
    let cpw = pub_create(
        pds,
        &carol,
        BSKY_POST,
        "3mbpaaaaaaa25",
        &json!({ "$type": BSKY_POST, "text": "carol public", "createdAt": CREATED }),
    )?;
    let cpref = json!({ "uri": cpw["uri"], "cid": cpw["cid"] });
    let (lk, rp) = ("3mbpaaaaaaa26", "3mbpaaaaaaa27");
    pub_create(
        pds,
        &alice,
        BSKY_LIKE,
        lk,
        &json!({ "$type": BSKY_LIKE, "subject": cpref, "createdAt": CREATED }),
    )?;
    pub_create(
        pds,
        &alice,
        BSKY_REPOST,
        rp,
        &json!({ "$type": BSKY_REPOST, "subject": cpref, "createdAt": CREATED }),
    )?;
    report.check(
        "private: accounts and public history",
        Ok(format!(
            "alice {} ({}), bob {} ({}), carol {} ({}); p1 {p1_uri}",
            alice.did,
            alice.access.len(),
            bob.did,
            bob.access.len(),
            carol.did,
            carol.access.len()
        )),
    );

    // ---- The private space, its policy and the rules. The owner's writes
    // ask the app nothing, from here to the app's first sync.
    let n_owner = ncalls();
    let space = private_space(&alice.did).map_err(|e| e.to_string())?;
    let cs = pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": PRIVATE_SPACE_TYPE, "skey": SELF_RKEY,
            "policy": { "$type": "com.atproto.managedspace.policy", "managingApp": app(), "publishPolicy": true } }),
        &alice.auth(),
    )?;
    let rules_json = json!({ "$type": PRIVATE_RULES,
        "allow": [{ "$type": PRIVATE_RULE_APPROVED_FOLLOWERS }], "createdAt": CREATED });
    let rw = space_writes(
        pds,
        &alice,
        &space,
        vec![screate(PRIVATE_RULES, SELF_RKEY, &rules_json)],
        None,
    )?;
    let back = space_get(pds, &alice, &space, PRIVATE_RULES, SELF_RKEY)?;
    let rules_uri = space
        .record(&alice.did, PRIVATE_RULES, SELF_RKEY)
        .map_err(|e| e.to_string())?;
    let parsed = crate::umbrae_flow::map(&back.json()["value"])
        .ok()
        .and_then(|m| validate_private_record(&rules_uri, &m).ok().flatten());
    let rules_ok =
        matches!(&parsed, Some(PrivateRecord::Rules(r)) if r.allow == [Rule::ApprovedFollowers]);
    if let Some(PrivateRecord::Rules(r)) = parsed {
        *RULES.lock().unwrap() = Some(r);
    }
    report.check(
        "private: createSpace for tools.umbrae.private at self with a managed policy naming the app; the rules record reads back and validates as approved followers",
        if cs.status == 200 && rw.status == 200 && back.status == 200 && rules_ok {
            Ok(format!("{space}; rules validationStatus {}", rw.json()["results"][0]["validationStatus"]))
        } else {
            Err(format!("{} / {} / {}", show(&cs), show(&rw), show(&back)))
        },
    );

    // ---- The move: posts with their gates, then reposts, then likes.
    let items = [
        (BSKY_POST, p1),
        (BSKY_THREADGATE, p1),
        (BSKY_POST, r1),
        (BSKY_REPOST, rp),
        (BSKY_LIKE, lk),
    ];
    let mv = move_in(pds, &alice, &space, &items)?;
    let in_space = space_cids(pds, &alice, &space, &items)?;
    let all_created =
        mv.sent.iter().all(|s| s.starts_with("create ")) && mv.sent.len() == items.len();
    report.check(
        "private: one space batch moves a post with an image, its threadgate, a self-reply, a repost and a like at the same rkeys; every space CID equals the public one",
        if all_created && in_space == mv.public_cids && mv.write.is_some() {
            Ok(format!("sent {}", mv.sent.join(", ")))
        } else {
            Err(format!("sent {:?}; space {in_space:?} public {:?}", mv.sent, mv.public_cids))
        },
    );
    let gone = all_gone(pds, &alice.did, &items)?;
    let p1_gone = pub_get(pds, &alice.did, BSKY_POST, p1)?;
    let pub_blob = pds.get(
        "com.atproto.sync.getBlob",
        &[("did", &alice.did), ("cid", &blob_s)],
        &vec![],
    )?;
    report.check(
        "private: after the space write, the public deletes; public getRecord refuses every moved record; the blob stays public while an unmoved post uses it",
        if mv.delete.status == 200 && gone && pub_blob.status == 200 {
            Ok(format!("getRecord {}; sync.getBlob {}", p1_gone.error_name(), pub_blob.status))
        } else {
            Err(format!("{} / gone {gone} / blob {}", show(&mv.delete), pub_blob.status))
        },
    );

    // ---- Legacy blob refs, while the blob is still public.
    let bad = json!({ "$type": BSKY_POST, "text": "no createdAt" });
    let v_def = space_writes(
        pds,
        &alice,
        &space,
        vec![screate(BSKY_POST, "3mbpaaaaaaa2b", &bad)],
        None,
    )?;
    let v_off = space_writes(
        pds,
        &alice,
        &space,
        vec![screate(BSKY_POST, "3mbpaaaaaaa2c", &bad)],
        Some(false),
    )?;
    let legacy = |image: Value| {
        json!({ "$type": BSKY_POST, "text": "legacy", "createdAt": CREATED,
            "embed": { "$type": "app.bsky.embed.images", "images": [{ "alt": "", "image": image }] } })
    };
    let v_leg = space_writes(
        pds,
        &alice,
        &space,
        vec![screate(
            BSKY_POST,
            "3mbpaaaaaaa2d",
            &legacy(json!({ "cid": blob_s, "mimeType": "image/png" })),
        )],
        Some(false),
    )?;
    // Expected difference: atproto-pds takes the legacy ref; start over.
    let leg = if v_leg.status == 200 {
        "accepted"
    } else {
        "refused"
    };
    if v_leg.status == 200 {
        space_writes(
            pds,
            &alice,
            &space,
            vec![sdelete(BSKY_POST, "3mbpaaaaaaa2d")],
            None,
        )?
        .ok("deleting the legacy-ref post")?;
    }
    let size: i64 = pub_blob
        .header("content-length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(-1);
    let rewritten = legacy(
        json!({ "$type": "blob", "ref": { "$link": blob_s }, "mimeType": "image/png", "size": size }),
    );
    let v_new = space_writes(
        pds,
        &alice,
        &space,
        vec![screate(BSKY_POST, "3mbpaaaaaaa2d", &rewritten)],
        Some(false),
    )?;
    let stored = space_get(pds, &alice, &space, BSKY_POST, "3mbpaaaaaaa2d")?.json();
    let image = &stored["value"]["embed"]["images"][0]["image"];
    // The record written with validation off was only a test: remove it.
    let cleanup = space_writes(
        pds,
        &alice,
        &space,
        vec![sdelete(BSKY_POST, "3mbpaaaaaaa2c")],
        None,
    )?;
    report.check(
        "private: the space validates native schemas by default and skips them with validate:false; a legacy blob ref is refused even then (an expected difference), and once rewritten to $type blob with the size from sync.getBlob it's accepted",
        if v_def.status != 200
            && v_off.status == 200
            && crate::same_answer("refused", leg)
            && v_new.status == 200
            && size == png.len() as i64
            && image["$type"] == "blob"
            && image["size"] == json!(size)
            && cleanup.status == 200
        {
            Ok(format!("default {}; legacy {}; rewritten size {size}", v_def.error_name(), String::from_utf8_lossy(&v_leg.body)))
        } else {
            Err(format!("{} / {} / {} / {} / size {size} / {image}", show(&v_def), show(&v_off), show(&v_leg), show(&v_new)))
        },
    );

    // ---- A native gallery post, written with the PDS's schema validation
    // on, reads back and validates as a private post. Removed after, so the
    // rest of the flow counts as before.
    let gk = "3mbpaaaaaaa2s";
    let item = json!({ "$type": "app.bsky.embed.gallery#image", "image": blob,
        "alt": "a dot", "aspectRatio": { "width": 1, "height": 1 } });
    let gallery = json!({ "$type": BSKY_POST, "text": "a gallery", "createdAt": CREATED,
        "embed": { "$type": "app.bsky.embed.gallery", "items": [item] } });
    let gw = space_writes(
        pds,
        &alice,
        &space,
        vec![screate(BSKY_POST, gk, &gallery)],
        None,
    )?;
    let g_back = space_get(pds, &alice, &space, BSKY_POST, gk)?;
    let g_uri = space
        .record(&alice.did, BSKY_POST, gk)
        .map_err(|e| e.to_string())?;
    let g_valid = crate::umbrae_flow::map(&g_back.json()["value"])
        .map(|m| validate_private_record(&g_uri, &m));
    let gd = space_writes(pds, &alice, &space, vec![sdelete(BSKY_POST, gk)], None)?;
    report.check(
        "private: a native post with an app.bsky.embed.gallery embed is written with validation on, reads back with its blob, and validates as a private post",
        match &g_valid {
            Ok(Ok(Some(PrivateRecord::Post(_))))
                if gw.status == 200
                    && g_back.json()["value"]["embed"]["items"][0]["image"]["$type"] == "blob"
                    && gd.status == 200 =>
            {
                Ok(format!("validationStatus {}", gw.json()["results"][0]["validationStatus"]))
            }
            other => Err(format!("{} / {} / {other:?} / {}", show(&gw), show(&g_back), show(&gd))),
        },
    );

    // ---- The last public use moves.
    let m3 = move_in(pds, &alice, &space, &[(BSKY_POST, p3)])?;
    let pub_blob = pds.get(
        "com.atproto.sync.getBlob",
        &[("did", &alice.did), ("cid", &blob_s)],
        &vec![],
    )?;
    let listed = pds
        .get(
            "com.atproto.sync.listBlobs",
            &[("did", &alice.did)],
            &vec![],
        )?
        .json();
    let in_list = listed["cids"]
        .as_array()
        .is_some_and(|a| a.iter().any(|c| c == &json!(blob_s)));
    let own_blob = pds.get(
        "com.atproto.space.getBlob",
        &[
            ("space", &space.to_string()),
            ("repo", &alice.did),
            ("cid", &blob_s),
        ],
        &alice.auth(),
    )?;
    let asked = calls_since(n_owner);
    report.check(
        "private: once the last public use moves, sync.getBlob refuses and listBlobs leaves the blob out; space getBlob serves the owner the right bytes; no owner write asked the app",
        if m3.delete.status == 200
            && pub_blob.status != 200
            && !in_list
            && own_blob.status == 200
            && Cid::for_raw(&own_blob.body) == blob_cid
            && asked.is_empty()
        {
            Ok(format!("public {}; app calls 0", pub_blob.error_name()))
        } else {
            Err(format!("delete {} public {} listed {in_list} own {} calls {asked:?}", m3.delete.status, show(&pub_blob), own_blob.status))
        },
    );

    // ---- Resuming: a stopped move left one space copy as it was and
    // another out of date. The lookup sends only what's needed.
    let (f1, f2, f3) = ("3mbpaaaaaaa2l", "3mbpaaaaaaa2m", "3mbpaaaaaaa2n");
    let fv = |text: &str| json!({ "$type": BSKY_POST, "text": text, "createdAt": CREATED });
    for f in [f1, f2, f3] {
        pub_create(pds, &alice, BSKY_POST, f, &fv(f))?;
    }
    space_writes(
        pds,
        &alice,
        &space,
        vec![
            screate(BSKY_POST, f1, &fv(f1)),
            screate(BSKY_POST, f2, &fv("before an edit")),
        ],
        None,
    )?
    .ok("the stopped move's space copies")?;
    let fitems = [(BSKY_POST, f1), (BSKY_POST, f2), (BSKY_POST, f3)];
    let resumed = move_in(pds, &alice, &space, &fitems)?;
    let fcids = space_cids(pds, &alice, &space, &fitems)?;
    let fgone = all_gone(pds, &alice.did, &fitems)?;
    let expected = [
        format!("update {BSKY_POST}/{f2}"),
        format!("create {BSKY_POST}/{f3}"),
    ];
    report.check(
        "private: resuming looks each space copy up first: the same CID sends nothing, a different one an update, a missing one a create; then every space CID equals the public one and the public copies are gone",
        if resumed.sent == expected && fcids == resumed.public_cids && fgone && resumed.delete.status == 200 {
            Ok(format!("sent {}", resumed.sent.join(", ")))
        } else {
            Err(format!("sent {:?}; space {fcids:?} public {:?}; gone {fgone}", resumed.sent, resumed.public_cids))
        },
    );
    // What the lookup avoids: a repeated create sinks the whole batch.
    let again = space_writes(
        pds,
        &alice,
        &space,
        vec![screate(BSKY_POST, f1, &fv(f1))],
        Some(false),
    )?;
    let fresh = "3mbpaaaaaaa2a";
    let mixed = space_writes(
        pds,
        &alice,
        &space,
        vec![
            screate(BSKY_POST, fresh, &fv("new")),
            screate(BSKY_POST, f1, &fv(f1)),
        ],
        Some(false),
    )?;
    let fresh_there = space_get(pds, &alice, &space, BSKY_POST, fresh)?;
    report.check(
        "private: without the lookup, re-creating a moved record refuses the whole batch (RecordAlreadyExists) and nothing in it lands",
        if again.error_name() == "RecordAlreadyExists"
            && mixed.error_name() == "RecordAlreadyExists"
            && fresh_there.status != 200
        {
            Ok(format!("{} / {}; fresh getRecord {}", again.error_name(), mixed.error_name(), fresh_there.status))
        } else {
            Err(format!("{} / {} / {}", show(&again), show(&mixed), fresh_there.status))
        },
    );

    // ---- The app's sync, with its attestation and no delegation.
    let n = ncalls();
    let s = app_sync(pds, dir, &space, &app_client, true)?;
    let c = calls_since(n);
    let policy = state_of(&space, &s).policy;
    let policy_ok = policy
        .as_ref()
        .is_some_and(|p| check_private_policy(&space, &app(), p).is_ok());
    let lookalike = policy.as_ref().is_some_and(|p| {
        check_private_policy(&space, "did:plc:lookalikeappaaaaaaaaaaaa#umbrae_app", p).is_err()
    });
    let alices: Vec<_> = checked(&space, &s)
        .into_iter()
        .filter(|(u, _)| u.author() == alice.did)
        .collect();
    let invalid: Vec<_> = alices
        .iter()
        .filter(|(_, c)| matches!(c, Checked::Invalid(_)))
        .collect();
    let private_n = alices
        .iter()
        .filter(|(_, c)| matches!(c, Checked::Private(_)))
        .count();
    let app_blob = pds.get(
        "com.atproto.space.getBlob",
        &[
            ("space", &space.to_string()),
            ("repo", &alice.did),
            ("cid", &blob_s),
        ],
        &credential_headers(&s.credential, &alice.did, &s.key),
    )?;
    report.check(
        "private: the app syncs with its attestation (one call, repo absent, read); the published policy passes check_private_policy for this app and fails for another; every moved record validates as a private record; the app reads the post and blob",
        if has(&s, &alice.did, BSKY_POST, p1).map(|c| c.to_string()) == Some(p1_cid.clone())
            && app_blob.status == 200
            && Cid::for_raw(&app_blob.body) == blob_cid
            && c.len() == 1
            && c[0].repo.is_none()
            && c[0].answer == (true, false)
            && policy_ok
            && lookalike
            && invalid.is_empty()
            && private_n >= 10
        {
            Ok(format!("{private_n} private record(s) of alice"))
        } else {
            Err(format!("blob {} calls {c:?} policy {policy:?} invalid {invalid:?} private {private_n}", app_blob.status))
        },
    );

    // ---- Alice approves Bob: an approval record in her private space,
    // written like the rules. The app learns it from a notification and its
    // own sync, with no delegation and nothing from Alice.
    let before = learn_approvals(&space, &s);
    let n = ncalls();
    let n_notes = NOTES.lock().unwrap().len();
    let ak = "3mbpaaaaaaa2p";
    let aw = space_writes(
        pds,
        &alice,
        &space,
        vec![screate(PRIVATE_APPROVAL, ak, &approval(&bob.did))],
        None,
    )?;
    settle();
    let noted = writes_noted(n_notes, &alice.did);
    let asked = calls_since(n);
    let n = ncalls();
    let sa = app_sync(pds, dir, &space, &app_client, false)?;
    let c = calls_since(n);
    let approved = learn_approvals(&space, &sa);
    let bob_passes = can_view_private(
        Some(&bob.did),
        &alice.did,
        RULES.lock().unwrap().as_ref(),
        &AppInputs,
        &Everyone,
    );
    let hidden = !shown(&space, &sa)
        .iter()
        .any(|u| u.collection() == PRIVATE_APPROVAL || u.collection() == PRIVATE_RULES);
    report.check(
        "private: Alice's approval of Bob is written with validate unset and asks the app nothing; a repoWrite for Alice reaches the app, whose own attestation sync (no delegation) reads it; approved_followers gives Bob alone, so he passes the rules; neither the approval nor the rules are shown",
        if aw.status == 200
            && before.is_empty()
            && asked.is_empty()
            && noted >= 1
            && c.len() == 1
            && c[0].repo.is_none()
            && c[0].answer == (true, false)
            && approved == BTreeSet::from([bob.did.clone()])
            && bob_passes
            && hidden
        {
            Ok(format!(
                "validationStatus {}; {noted} notification(s); approved {approved:?}",
                aw.json()["results"][0]["validationStatus"]
            ))
        } else {
            Err(format!("{}; before {before:?}; asked {asked:?}; noted {noted}; calls {c:?}; approved {approved:?}; hidden {hidden}", show(&aw)))
        },
    );

    // ---- Interactions inside the owner's space.
    let priv_p1 = space
        .record(&alice.did, BSKY_POST, p1)
        .map_err(|e| e.to_string())?;
    let alias = PublicUri::parse(&p1_uri).ok_or("p1's URI")?;
    let placed_reply =
        reply_space(&bob.did, &Target::Hidden(priv_p1.clone())).map_err(|e| e.to_string())?;
    let placed_like = like_space(&bob.did, &private_uri(&alias).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let pref = json!({ "uri": priv_p1.to_string(), "cid": p1_cid });
    let (b_reply_k, b_like_k, c_reply_k) = ("3mbpaaaaaaa2e", "3mbpaaaaaaa2f", "3mbpaaaaaaa2g");
    let n = ncalls();
    let b_reply = space_writes(
        pds,
        &bob,
        &placed_reply.clone().ok_or("no reply space")?,
        vec![screate(
            BSKY_POST,
            b_reply_k,
            &json!({ "$type": BSKY_POST, "text": "inside", "createdAt": CREATED, "reply": { "root": pref, "parent": pref } }),
        )],
        None,
    )?;
    let b_like = space_writes(
        pds,
        &bob,
        &placed_like,
        vec![screate(
            BSKY_LIKE,
            b_like_k,
            &json!({ "$type": BSKY_LIKE, "subject": p1ref, "createdAt": CREATED }),
        )],
        None,
    )?;
    let c_reply = space_writes(
        pds,
        &carol,
        &space,
        vec![screate(
            BSKY_POST,
            c_reply_k,
            &json!({ "$type": BSKY_POST, "text": "carol inside", "createdAt": CREATED, "reply": { "root": pref, "parent": pref } }),
        )],
        None,
    )?;
    // Alice answers Bob inside: her reply names his in-boundary record.
    let b_reply_cid = b_reply.json()["results"][0]["cid"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let bob_uri = space
        .record(&bob.did, BSKY_POST, b_reply_k)
        .map_err(|e| e.to_string())?;
    let a1 = "3mbpaaaaaaa2o";
    space_writes(
        pds,
        &alice,
        &space,
        vec![screate(BSKY_POST, a1, &json!({ "$type": BSKY_POST, "text": "answering bob", "createdAt": CREATED,
            "reply": { "root": pref, "parent": { "uri": bob_uri.to_string(), "cid": b_reply_cid } } }))],
        None,
    )?
    .ok("alice's reply to bob")?;
    settle();
    let c = calls_since(n);
    let bob_w: Vec<_> = c
        .iter()
        .filter(|x| x.repo.as_deref() == Some(bob.did.as_str()))
        .collect();
    let carol_w: Vec<_> = c
        .iter()
        .filter(|x| x.repo.as_deref() == Some(carol.did.as_str()))
        .collect();
    let s2 = app_sync(pds, dir, &space, &app_client, true)?;
    let bobs: Vec<_> = checked(&space, &s2)
        .into_iter()
        .filter(|(u, _)| u.author() == bob.did)
        .collect();
    let bobs_valid = bobs.len() == 2 && bobs.iter().all(|(_, c)| matches!(c, Checked::Private(_)));
    let visible = shown(&space, &s2);
    report.check(
        "private: Bob (allowed) replies by the at:space URI and likes by the public alias, both placed in Alice's space; Carol (not allowed) replies too. The app answers write per account by the rules: Bob is tracked, Carol isn't; Bob's records validate and show",
        if placed_reply.as_ref() == Some(&space)
            && placed_like == space
            && b_reply.status == 200
            && b_like.status == 200
            && c_reply.status == 200
            && !bob_w.is_empty()
            && bob_w.iter().all(|x| x.answer == (false, true))
            && !carol_w.is_empty()
            && carol_w.iter().all(|x| x.answer == (false, false))
            && c.iter().all(|x| x.client_id.is_none() && x.repo.is_some())
            && s2.writers.contains(&bob.did)
            && !s2.writers.contains(&carol.did)
            && bobs_valid
            && visible.contains(&bob_uri)
        {
            Ok(format!("calls {}; writers {:?}; {} shown", c.len(), s2.writers, visible.len()))
        } else {
            Err(format!("{} / {} / {}; calls {c:?}; writers {:?}; bob's {bobs:?}", show(&b_reply), show(&b_like), show(&c_reply), s2.writers))
        },
    );

    // ---- Approvals by anyone but Alice grant nothing. Carol's (she
    // doesn't pass) isn't tracked; Bob's (he does) is, and the app sees it,
    // so approved_followers has to ignore it.
    let (ck, bk) = ("3mbpaaaaaaa2q", "3mbpaaaaaaa2r");
    let cw = space_writes(
        pds,
        &carol,
        &space,
        vec![screate(PRIVATE_APPROVAL, ck, &approval(&carol.did))],
        None,
    )?;
    let bw = space_writes(
        pds,
        &bob,
        &space,
        vec![screate(PRIVATE_APPROVAL, bk, &approval(&carol.did))],
        None,
    )?;
    settle();
    let sx = app_sync(pds, dir, &space, &app_client, false)?;
    let approved = learn_approvals(&space, &sx);
    let bobs_approval = has(&sx, &bob.did, PRIVATE_APPROVAL, bk).is_some();
    let carol_passes = can_view_private(
        Some(&carol.did),
        &alice.did,
        RULES.lock().unwrap().as_ref(),
        &AppInputs,
        &Everyone,
    );
    // Bob takes his back, so the rest of the flow counts his records as
    // before.
    let bd = space_writes(pds, &bob, &space, vec![sdelete(PRIVATE_APPROVAL, bk)], None)?;
    report.check(
        "private: approvals by others grant nothing: Carol's isn't tracked; Bob's is, and the app's sync holds it, yet approved_followers still gives Bob alone and Carol doesn't pass",
        if cw.status == 200
            && bw.status == 200
            && !sx.writers.contains(&carol.did)
            && bobs_approval
            && approved == BTreeSet::from([bob.did.clone()])
            && !carol_passes
            && bd.status == 200
        {
            Ok(format!("writers {:?}; approved {approved:?}", sx.writers))
        } else {
            Err(format!("{} / {} / {}; writers {:?}; bob's held {bobs_approval}; approved {approved:?}", show(&cw), show(&bw), show(&bd), sx.writers))
        },
    );

    // ---- Accounts never get credentials; the owner does.
    let n = ncalls();
    let b_del = own_delegation_sync(pds, &space, &bob)?;
    let c_del = own_delegation_sync(pds, &space, &carol)?;
    let a_del = own_delegation_sync(pds, &space, &alice)?;
    let c = calls_since(n);
    report.check(
        "private: Bob's (allowed) and Carol's own delegations are refused as SpaceNotFound; the app is asked read for each and says no; the owner's own delegation works",
        match (expect_refusal(&b_del, Some("SpaceNotFound")), expect_refusal(&c_del, Some("SpaceNotFound"))) {
            (Ok(_), Ok(_)) if a_del.status == 200 && c.len() == 2 && c.iter().all(|x| !x.answer.0) => {
                Ok(format!("answers {:?}", c.iter().map(|x| x.answer).collect::<Vec<_>>()))
            }
            (x, y) => Err(format!("{x:?} {y:?} owner {} calls {c:?}", a_del.status)),
        },
    );

    // ---- Alice removes Bob by deleting her approval. A notification
    // reaches the app, and its next sync drops him.
    let n_notes = NOTES.lock().unwrap().len();
    let rd = space_writes(
        pds,
        &alice,
        &space,
        vec![sdelete(PRIVATE_APPROVAL, ak)],
        None,
    )?;
    settle();
    let noted = writes_noted(n_notes, &alice.did);
    let sr = app_sync(pds, dir, &space, &app_client, false)?;
    let approved = learn_approvals(&space, &sr);
    let bob_passes = can_view_private(
        Some(&bob.did),
        &alice.did,
        RULES.lock().unwrap().as_ref(),
        &AppInputs,
        &Everyone,
    );
    report.check(
        "private: Alice deletes her approval of Bob; a repoWrite for Alice reaches the app, and its next attestation sync has no approvals left, so Bob no longer passes",
        if rd.status == 200
            && noted >= 1
            && has(&sr, &alice.did, PRIVATE_APPROVAL, ak).is_none()
            && approved.is_empty()
            && !bob_passes
        {
            Ok(format!("{noted} notification(s)"))
        } else {
            Err(format!("{}; noted {noted}; approved {approved:?}; bob passes {bob_passes}", show(&rd)))
        },
    );

    // ---- Bob has lost access; he stays a writer at the PDS, and the app
    // filters.
    let n = ncalls();
    let b2_k = "3mbpaaaaaaa2h";
    let b2 = space_writes(
        pds,
        &bob,
        &space,
        vec![screate(
            BSKY_POST,
            b2_k,
            &json!({ "$type": BSKY_POST, "text": "after losing access", "createdAt": CREATED, "reply": { "root": pref, "parent": pref } }),
        )],
        None,
    )?;
    settle();
    let c = calls_since(n);
    let s3 = app_sync(pds, dir, &space, &app_client, false)?;
    let visible = shown(&space, &s3);
    let bob_held = s3.repos.get(&bob.did).map_or(0, |r| r.len());
    let bob_shown = visible.iter().filter(|u| u.author() == bob.did).count();
    let alice_shown = visible.iter().filter(|u| u.author() == alice.did).count();
    report.check(
        "private: after Bob loses access his next write is asked and refused, yet he stays a writer and the app's credential still reads all his records; the app shows none of them, and still shows Alice's",
        if b2.status == 200
            && c.iter().any(|x| x.repo.as_deref() == Some(bob.did.as_str()) && x.answer == (false, false))
            && s3.writers.contains(&bob.did)
            && has(&s3, &bob.did, BSKY_POST, b2_k).is_some()
            && bob_held == 3
            && bob_shown == 0
            && alice_shown > 0
        {
            Ok(format!("bob: {bob_held} held, {bob_shown} shown; alice: {alice_shown} shown"))
        } else {
            Err(format!("{} calls {c:?} writers {:?} bob held {bob_held} shown {bob_shown}", show(&b2), s3.writers))
        },
    );

    // ---- A hidden block. Dave is approved and passes; Alice then blocks
    // him in hidden mode. The app reads her block space on her delegation,
    // folds it into its blocks, and from then on answers no write for him,
    // so his reply never enters the writer set; his follow request is
    // refused with BlockedByActor and stores nothing, and getAccess says
    // "blocked", as he'd be told of a public block.
    let dave = create_account(pds, "pvdave")?;
    let dk = "3mbpaaaaaaa2s";
    space_writes(
        pds,
        &alice,
        &space,
        vec![screate(PRIVATE_APPROVAL, dk, &approval(&dave.did))],
        None,
    )?
    .ok("approve dave")?;
    settle();
    learn_approvals(&space, &app_sync(pds, dir, &space, &app_client, false)?);
    let before = get_access(&alice.did, &dave.did);
    let blocks = blocks_space(&alice.did).map_err(|e| e.to_string())?;
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": blocks.space_type(), "skey": blocks.skey(),
            "policy": { "$type": "com.atproto.personalspace.policy" } }),
        &alice.auth(),
    )?
    .ok("createSpace blocks")?;
    let bw = pds.post(
        "com.atproto.space.putRecord",
        &json!({ "space": blocks.to_string(), "repo": alice.did, "collection": BSKY_BLOCK,
            "rkey": "3mbpaaaaaaa2t", "record": { "$type": BSKY_BLOCK, "subject": dave.did, "createdAt": CREATED } }),
        &alice.auth(),
    )?;
    let held = sync(
        pds,
        dir,
        &blocks,
        &alice,
        Some(&app_client.attest(&alice.did)),
    )?;
    let recs: Vec<(SpaceRecordUri, _)> = held
        .repos
        .iter()
        .flat_map(|(did, rs)| {
            rs.iter().filter_map(|r| {
                blocks
                    .record(did, &r.collection, &r.rkey)
                    .ok()
                    .map(|u| (u, r.value.clone()))
            })
        })
        .collect();
    let set = hidden_blocks(&blocks, recs.iter().map(|(u, v)| (u, v)));
    *HIDDEN.lock().unwrap() = Some((alice.did.clone(), set.clone()));
    let reqs_pre = REQUESTS.lock().unwrap().clone();
    let unf_pre = UNFOLLOWS.lock().unwrap().clone();
    let dave_req = request_follow(&alice.did, &dave.did);
    let stored_nothing =
        *REQUESTS.lock().unwrap() == reqs_pre && *UNFOLLOWS.lock().unwrap() == unf_pre;
    let n = ncalls();
    let dr = space_writes(
        pds,
        &dave,
        &space,
        vec![screate(
            BSKY_POST,
            "3mbpaaaaaaa2u",
            &json!({ "$type": BSKY_POST, "text": "dave inside", "createdAt": CREATED, "reply": { "root": pref, "parent": pref } }),
        )],
        None,
    )?;
    settle();
    let c = calls_since(n);
    let dave_calls: Vec<_> = c
        .iter()
        .filter(|x| x.repo.as_deref() == Some(dave.did.as_str()))
        .collect();
    let s_hb = app_sync(pds, dir, &space, &app_client, false)?;
    let rules = RULES.lock().unwrap().clone();
    let passes_rules = can_view_private(
        Some(&dave.did),
        &alice.did,
        rules.as_ref(),
        &AppInputs,
        &Everyone,
    );
    let after = get_access(&alice.did, &dave.did);
    report.check(
        "private: a hidden block: Dave, approved, passes the rules; Alice blocks him in her block space, which the app syncs on her delegation; his follow request is refused with BlockedByActor and stores nothing; his next write is asked and answered no write, so he isn't tracked; getAccess says blocked",
        if before == "allowed"
            && bw.status == 200
            && set == BTreeSet::from([dave.did.clone()])
            && passes_rules
            && dr.status == 200
            && !dave_calls.is_empty()
            && dave_calls.iter().all(|x| x.answer == (false, false))
            && !s_hb.writers.contains(&dave.did)
            && after == "blocked"
            && dave_req == Err("BlockedByActor")
            && stored_nothing
            && !REQUESTS.lock().unwrap().contains(&dave.did)
        {
            Ok(format!("before {before}; {} call(s) for dave, all no; after {after}", dave_calls.len()))
        } else {
            Err(format!("before {before}; block {}; set {set:?}; dave {}; calls {dave_calls:?}; writers {:?}; after {after}; request {dave_req:?}; stored nothing {stored_nothing}", show(&bw), show(&dr), s_hb.writers))
        },
    );

    // ---- getRelationships, from the block space the app holds: Dave
    // learns Alice blocks him, Alice that she blocks Dave, and Carol, a
    // third party, nothing about either; 0 or 26 actors are refused.
    // The read surface, on a post of Alice's from the app's last sync: the
    // notice for Dave, whom only the block keeps out; not found for Carol,
    // outside the rules; the post for Alice.
    let alice_post = HELD
        .lock()
        .unwrap()
        .iter()
        .find(|(u, _, _)| u.author() == alice.did && u.collection() == BSKY_POST)
        .map(|(u, _, _)| u.clone());
    let reads = alice_post.as_ref().map(|u| {
        let rules = RULES.lock().unwrap().clone();
        let read = |v: &Account| private_read(Some(&v.did), u, rules.as_ref(), &AppInputs, &AppCtx);
        (read(&dave), read(&carol), read(&alice))
    });
    report.check(
        "private: the read surface for a hidden-blocked viewer: Alice's synced post is the block notice for Dave, not found for Carol (outside the rules) and shown to Alice",
        if reads == Some((PrivateRead::Blocked, PrivateRead::NotFound, PrivateRead::Shown)) {
            Ok(format!("{reads:?}"))
        } else {
            Err(format!("post {alice_post:?}; reads {reads:?}"))
        },
    );

    let dave_sees = get_relationships(&dave.did, &[alice.did.as_str(), carol.did.as_str()]);
    let alice_sees = get_relationships(&alice.did, &[dave.did.as_str(), bob.did.as_str()]);
    let carol_sees = get_relationships(&carol.did, &[alice.did.as_str(), dave.did.as_str()]);
    let none = get_relationships(&dave.did, &[]);
    let many = vec![alice.did.as_str(); 26];
    let too_many = get_relationships(&dave.did, &many);
    let rel = |d: &Account, by: bool, ing: bool| (d.did.clone(), by, ing);
    report.check(
        "private: getRelationships from the synced block space, both ways: Dave gets blockedBy from Alice, Alice gets blocking for Dave, nothing else for anyone, Carol (a third party) nothing about either; 0 and 26 actors refused with InvalidRequest",
        if dave_sees == Ok(vec![rel(&alice, true, false), rel(&carol, false, false)])
            && alice_sees == Ok(vec![rel(&dave, false, true), rel(&bob, false, false)])
            && carol_sees == Ok(vec![rel(&alice, false, false), rel(&dave, false, false)])
            && none == Err("InvalidRequest")
            && too_many == Err("InvalidRequest")
        {
            Ok(format!("dave {dave_sees:?}; alice {alice_sees:?}"))
        } else {
            Err(format!("dave {dave_sees:?}; alice {alice_sees:?}; carol {carol_sees:?}; none {none:?}; many {too_many:?}"))
        },
    );

    // ---- Dave, hidden-blocked, unfollows. It's accepted and recorded like
    // anyone's, he's answered blocked, and his approval, still held, is
    // listed to Alice as a departure. He never had a request stored.
    let (reqs_before, _) = list_requests(&space);
    let dave_held = HELD
        .lock()
        .unwrap()
        .iter()
        .any(|(u, _, _)| u.collection() == PRIVATE_APPROVAL && u.rkey() == dk);
    let dave_un = unfollow(&space, &dave.did);
    let (reqs_after, deps) = list_requests(&space);
    let recorded = UNFOLLOWS
        .lock()
        .unwrap()
        .get(&(alice.did.clone(), dave.did.clone()))
        .copied();
    let pending = REQUESTS.lock().unwrap().contains(&dave.did);
    report.check(
        "private: a hidden-blocked account unfollows: accepted and answered blocked, not following; recorded as standing, with no request stored before or after; none listed to Alice, but his still-held approval is, as a departure by its key",
        if dave_held
            && !reqs_before.contains(&dave.did)
            && dave_un == ("blocked", false)
            && recorded == Some(Unfollowed::Standing)
            && !pending
            && !reqs_after.contains(&dave.did)
            && deps.get(&dave.did) == Some(&vec![dk.to_owned()])
            && get_access(&alice.did, &dave.did) == "blocked"
        {
            Ok(format!("answer {dave_un:?}; departures {deps:?}"))
        } else {
            Err(format!("held {dave_held}; requests {reqs_before:?} then {reqs_after:?}; answer {dave_un:?}; recorded {recorded:?}; pending {pending}; departures {deps:?}"))
        },
    );
    // Dave's approval goes, and the app forgets the block, so the rest of
    // the flow runs as before.
    space_writes(
        pds,
        &alice,
        &space,
        vec![sdelete(PRIVATE_APPROVAL, dk)],
        None,
    )?
    .ok("unapprove dave")?;
    settle();
    learn_approvals(&space, &app_sync(pds, dir, &space, &app_client, false)?);
    *HIDDEN.lock().unwrap() = None;
    REQUESTS.lock().unwrap().clear();

    // ---- Erin unfollows. Approved, she passes; she unfollows, and though
    // Alice's approval is still there, it no longer counts. Alice can't
    // approve her back in unasked. Erin asks again; only the approval Alice
    // writes after that counts, and Alice's client deletes exactly the
    // departures' keys, which leaves the new one.
    let erin = create_account(pds, "pverin")?;
    let (e1, e2, e3) = ("3mbpaaaaaaa3a", "3mbpaaaaaaa3b", "3mbpaaaaaaa3c");
    let (w1, w2, w3) = ("3mbpaaaaaaa3d", "3mbpaaaaaaa3e", "3mbpaaaaaaa3f");
    // A reply by Erin in Alice's space, and the app's answers for her.
    let erin_writes = |rkey: &str, text: &str| -> Result<(Resp, Vec<Call>), String> {
        let n = ncalls();
        let r = space_writes(
            pds,
            &erin,
            &space,
            vec![screate(
                BSKY_POST,
                rkey,
                &json!({ "$type": BSKY_POST, "text": text, "createdAt": CREATED, "reply": { "root": pref, "parent": pref } }),
            )],
            None,
        )?;
        settle();
        let c = calls_since(n)
            .into_iter()
            .filter(|x| x.repo.as_deref() == Some(erin.did.as_str()))
            .collect();
        Ok((r, c))
    };
    let approve_erin = |rkey: &str| -> Result<(), String> {
        space_writes(
            pds,
            &alice,
            &space,
            vec![screate(PRIVATE_APPROVAL, rkey, &approval(&erin.did))],
            None,
        )?
        .ok("approve erin")?;
        settle();
        Ok(())
    };
    let learn = || -> Result<(Synced, BTreeSet<String>), String> {
        let s = app_sync(pds, dir, &space, &app_client, false)?;
        let set = learn_approvals(&space, &s);
        Ok((s, set))
    };
    let state = || {
        (
            get_access(&alice.did, &erin.did),
            following(&alice.did, &erin.did),
        )
    };
    let erin_w1 = space
        .record(&erin.did, BSKY_POST, w1)
        .map_err(|e| e.to_string())?;

    approve_erin(e1)?;
    learn()?;
    let in1 = state();
    let (r1w, c1) = erin_writes(w1, "erin inside")?;
    let (s1, _) = learn()?;
    report.check(
        "private unfollow: Alice approves Erin; Erin is allowed and following; her reply is asked and answered write, she's tracked, and it shows",
        if in1 == ("allowed", true)
            && r1w.status == 200
            && !c1.is_empty()
            && c1.iter().all(|x| x.answer == (false, true))
            && s1.writers.contains(&erin.did)
            && shown(&space, &s1).contains(&erin_w1)
        {
            Ok(format!("{in1:?}; {} call(s)", c1.len()))
        } else {
            Err(format!("{in1:?}; {}; calls {c1:?}; writers {:?}", show(&r1w), s1.writers))
        },
    );

    let un = unfollow(&space, &erin.did);
    let (s2, since) = learn()?;
    let plain = {
        let held = HELD.lock().unwrap();
        approved_followers(&space, held.iter().map(|(u, v, _)| (u, v)))
    };
    let e1_held = has(&s2, &alice.did, PRIVATE_APPROVAL, e1).is_some();
    let w1_shown = shown(&space, &s2).contains(&erin_w1);
    let (r2w, c2) = erin_writes(w2, "after unfollowing")?;
    report.check(
        "private unfollow: Erin unfollows and is answered none, not following; Alice's approval is still in the app's sync and approved_followers still names her, but approved_followers_since doesn't; her reply hides, and her next write is asked and refused",
        if un == ("none", false)
            && e1_held
            && plain.contains(&erin.did)
            && !since.contains(&erin.did)
            && state() == ("none", false)
            && !w1_shown
            && r2w.status == 200
            && !c2.is_empty()
            && c2.iter().all(|x| x.answer == (false, false))
        {
            Ok(format!("{un:?}; approval held; {} refused call(s)", c2.len()))
        } else {
            Err(format!("{un:?}; held {e1_held}; plain {plain:?}; since {since:?}; shown {w1_shown}; {}; calls {c2:?}", show(&r2w)))
        },
    );

    let n_notes = NOTES.lock().unwrap().len();
    approve_erin(e2)?;
    let noted = writes_noted(n_notes, &alice.did);
    let (s3, set3) = learn()?;
    let (_, deps3) = list_requests(&space);
    let both = vec![e1.to_owned(), e2.to_owned()];
    report.check(
        "private unfollow: Alice approves Erin again, unasked; the approval reaches the app and is synced, yet nothing counts while the unfollow stands, and departures name both keys",
        if noted >= 1
            && has(&s3, &alice.did, PRIVATE_APPROVAL, e2).is_some()
            && !set3.contains(&erin.did)
            && state() == ("none", false)
            && deps3.get(&erin.did) == Some(&both)
        {
            Ok(format!("{noted} notification(s); departures {deps3:?}"))
        } else {
            Err(format!("noted {noted}; approved {set3:?}; departures {deps3:?}"))
        },
    );

    let key = (alice.did.clone(), erin.did.clone());
    let asked1 = request_follow(&alice.did, &erin.did);
    let after_ask = UNFOLLOWS.lock().unwrap().get(&key).copied();
    withdraw_request(&space, &erin.did);
    let after_withdraw = UNFOLLOWS.lock().unwrap().get(&key).copied();
    let pending_after_withdraw = REQUESTS.lock().unwrap().contains(&erin.did);
    let asked = request_follow(&alice.did, &erin.did);
    let (_, set4) = learn()?;
    let (reqs4, deps4) = list_requests(&space);
    report.check(
        "private unfollow: Erin asks again (and withdraws, standing again, and asks once more); she's requested, not following; neither earlier approval counts, she's listed as a request, and departures still name both keys",
        if asked1 == Ok(("requested", false))
            && matches!(after_ask, Some(Unfollowed::Requested(_)))
            && after_withdraw == Some(Unfollowed::Standing)
            && !pending_after_withdraw
            && asked == Ok(("requested", false))
            && matches!(UNFOLLOWS.lock().unwrap().get(&key), Some(Unfollowed::Requested(_)))
            && !set4.contains(&erin.did)
            && state() == ("requested", false)
            && reqs4.contains(&erin.did)
            && deps4.get(&erin.did) == Some(&both)
        {
            Ok(format!("{after_ask:?} / {after_withdraw:?}; requests {reqs4:?}"))
        } else {
            Err(format!("{asked1:?} {after_ask:?} {after_withdraw:?} {asked:?}; approved {set4:?}; requests {reqs4:?}; departures {deps4:?}"))
        },
    );

    approve_erin(e3)?;
    let (s5, set5) = learn()?;
    let (reqs5, deps5) = list_requests(&space);
    report.check(
        "private unfollow: Alice approves Erin anew; that approval counts, Erin is allowed and following again, her request is dropped, and departures still name only the two old keys",
        if has(&s5, &alice.did, PRIVATE_APPROVAL, e3).is_some()
            && set5.contains(&erin.did)
            && state() == ("allowed", true)
            && !reqs5.contains(&erin.did)
            && deps5.get(&erin.did) == Some(&both)
        {
            Ok(format!("departures {deps5:?}"))
        } else {
            Err(format!("approved {set5:?}; requests {reqs5:?}; departures {deps5:?}"))
        },
    );

    let listed = deps5.get(&erin.did).cloned().unwrap_or_default();
    let del = space_writes(
        pds,
        &alice,
        &space,
        listed
            .iter()
            .map(|k| sdelete(PRIVATE_APPROVAL, k))
            .collect(),
        None,
    )?;
    settle();
    let (s6, set6) = learn()?;
    let (_, deps6) = list_requests(&space);
    let (r6w, c6) = erin_writes(w3, "back again")?;
    report.check(
        "private unfollow: Alice's client deletes exactly the departures' keys; both old approvals are gone from the app's sync, the new one survives, Erin still follows, departures are empty, and her next write is asked and answered write",
        if del.status == 200
            && listed == both
            && has(&s6, &alice.did, PRIVATE_APPROVAL, e1).is_none()
            && has(&s6, &alice.did, PRIVATE_APPROVAL, e2).is_none()
            && has(&s6, &alice.did, PRIVATE_APPROVAL, e3).is_some()
            && set6.contains(&erin.did)
            && state() == ("allowed", true)
            && deps6.is_empty()
            && r6w.status == 200
            && !c6.is_empty()
            && c6.iter().all(|x| x.answer == (false, true))
        {
            Ok(format!("deleted {listed:?}; {} call(s) answered write", c6.len()))
        } else {
            Err(format!("{}; approved {set6:?}; departures {deps6:?}; {}; calls {c6:?}", show(&del), show(&r6w)))
        },
    );

    timeline_checks(
        pds,
        dir,
        &space,
        &app_client,
        report,
        [&alice, &bob, &carol, &erin],
        (a1, &bob_uri, &b_reply_cid, rp, p1),
    )?;

    notification_checks(
        pds,
        dir,
        &space,
        &app_client,
        report,
        [&alice, &bob, &carol, &erin],
        (a1, w3, &pref),
    )?;

    // ---- A public record naming the private URI: the reference PDS can't
    // stop it, and a client's leak check refuses to write one. Aurora-Locus
    // refuses it at the PDS (`LOCUS_DIFFERENCES`).
    let public_reply = json!({ "$type": BSKY_POST, "text": "public reply to a private post", "createdAt": CREATED, "reply": { "root": pref, "parent": pref } });
    let pr = pds.post(
        "com.atproto.repo.createRecord",
        &json!({ "repo": carol.did, "collection": BSKY_POST, "rkey": "3mbpaaaaaaa2i", "record": public_reply }),
        &carol.auth(),
    )?;
    let leaks = crate::umbrae_flow::map(&public_reply)
        .map(|m| leaks_hidden(&umbrae_core::drisl::Value::Map(m)))
        .unwrap_or(false);
    let host_ok = match crate::answer_for(crate::PUBLIC_AT_SPACE) {
        "refused" => pr.status == 400 && pr.error_name() == "InvalidRequest",
        _ => pr.status == 200,
    };
    report.check(
        "private: a public reply naming an at:space URI is accepted by the public repo (refused by Aurora-Locus), and leaks_hidden flags it",
        if host_ok && leaks {
            Ok(format!("{}; flagged", crate::answer_for(crate::PUBLIC_AT_SPACE)))
        } else {
            Err(format!("{} leaks {leaks}", show(&pr)))
        },
    );

    // ---- Going public: what stays, worked out before anything moves;
    // the rest goes back with the owner's own references rewritten.
    let owner_view = sync(pds, dir, &space, &alice, None)?;
    let records: Vec<(SpaceRecordUri, _)> = owner_view
        .repos
        .iter()
        .flat_map(|(did, rs)| {
            rs.iter().filter_map(|r| {
                space
                    .record(did, &r.collection, &r.rkey)
                    .ok()
                    .map(|u| (u, r.value.clone()))
            })
        })
        .collect();
    let stay = stays_private(&space, records.iter().map(|(u, v)| (u, v)));
    let a1_uri = space
        .record(&alice.did, BSKY_POST, a1)
        .map_err(|e| e.to_string())?;
    let mut back = Vec::new();
    let mut back_keys = Vec::new();
    let mut refused = Vec::new();
    for (u, v) in &records {
        if stay.contains(u) {
            continue;
        }
        match going_public_value(&space, v) {
            Some(out) => {
                back.push(pcreate(
                    u.collection(),
                    u.rkey(),
                    &lexjson::to_json(&umbrae_core::drisl::Value::Map(out)),
                ));
                back_keys.push((u.collection().to_owned(), u.rkey().to_owned()));
            }
            None => refused.push(u.to_string()),
        }
    }
    let pc = pds.post(
        "com.atproto.repo.applyWrites",
        &json!({ "repo": alice.did, "validate": false, "writes": back }),
        &alice.auth(),
    )?;
    if pc.status != 200 {
        return Err(format!("the public batch: {}", show(&pc)));
    }
    let sd = space_writes(
        pds,
        &alice,
        &space,
        back_keys.iter().map(|(c, k)| sdelete(c, k)).collect(),
        None,
    )?;
    let pub_blob = pds.get(
        "com.atproto.sync.getBlob",
        &[("did", &alice.did), ("cid", &blob_s)],
        &vec![],
    )?;
    let p1_back = pub_get(pds, &alice.did, BSKY_POST, p1)?.json();
    let r1_back = pub_get(pds, &alice.did, BSKY_POST, r1)?.json();
    let tg_back = pub_get(pds, &alice.did, BSKY_THREADGATE, p1)?;
    let a1_public = pub_get(pds, &alice.did, BSKY_POST, a1)?;
    let a1_inside = space_get(pds, &alice, &space, BSKY_POST, a1)?;
    let rules_inside = space_get(pds, &alice, &space, PRIVATE_RULES, SELF_RKEY)?;
    let p1_inside = space_get(pds, &alice, &space, BSKY_POST, p1)?;
    let bob_stays = stay.iter().filter(|u| u.author() == bob.did).count();
    let s4 = app_sync(pds, dir, &space, &app_client, false)?;
    report.check(
        "private: going public keeps the rules, Bob's records and Alice's reply to Bob inside; everything else goes back at the same rkeys with the same CIDs (the blob served again); the space and the app's sync stay",
        if sd.status == 200
            && refused.is_empty()
            && stay.contains(&a1_uri)
            && bob_stays == 3
            && back_keys.len() >= 10
            && pub_blob.status == 200
            && p1_back["cid"].as_str() == Some(p1_cid.as_str())
            && r1_back["cid"].as_str() == Some(r1_cid.as_str())
            && tg_back.status == 200
            && a1_public.status != 200
            && a1_inside.status == 200
            && rules_inside.status == 200
            && p1_inside.status != 200
            && s4.repos.get(&bob.did).map_or(0, |r| r.len()) == 3
            && has(&s4, &alice.did, BSKY_POST, a1).is_some()
            && public_uri(&priv_p1).map(|u| u.to_string()) == Some(p1_uri.clone())
        {
            Ok(format!("{} back, {} stay", back_keys.len(), stay.len()))
        } else {
            Err(format!("{} / {}; refused {refused:?}; stay {stay:?}; p1 {p1_back}; blob {}", show(&pc), show(&sd), pub_blob.status))
        },
    );

    // ---- After going public, the app still serves in-boundary activity.
    // Erin, still approved, replies inside to Alice's post by its old
    // at:space address, which the app no longer holds: Alice is notified,
    // with the post where it lives now, its public form.
    let gp_k = "3mbpaaaaaaa5f";
    let gp = space_writes(
        pds,
        &erin,
        &space,
        vec![screate(
            BSKY_POST,
            gp_k,
            &json!({ "$type": BSKY_POST, "text": "after going public", "createdAt": CREATED, "reply": { "root": pref, "parent": pref } }),
        )],
        None,
    )?;
    settle();
    learn_approvals(&space, &app_sync(pds, dir, &space, &app_client, false)?);
    let gp_uri = space
        .record(&erin.did, BSKY_POST, gp_k)
        .map_err(|e| e.to_string())?
        .to_string();
    let p1_held = HELD.lock().unwrap().iter().any(|(u, _, _)| *u == priv_p1);
    let alice_gp = list_notifications(&space, &alice.did, Some(100), None, None);
    let hit = alice_gp.as_ref().ok().and_then(|(ns, _, _)| {
        ns.iter()
            .find(|n| n["uri"].as_str() == Some(gp_uri.as_str()))
            .cloned()
    });
    report.check(
        "private notifications: after Alice goes public, Erin's in-space reply naming her post's old at:space address (no longer held) still notifies Alice, as a reply whose reasonSubject is the post's public form",
        match &hit {
            Some(n)
                if gp.status == 200
                    && !p1_held
                    && n["reason"] == "reply"
                    && n["author"]["did"] == erin.did.as_str()
                    && n["reasonSubject"].as_str() == Some(p1_uri.as_str())
                    && n["isRead"] == false =>
            {
                Ok(format!("reasonSubject {}", n["reasonSubject"]))
            }
            _ => Err(format!("{}; p1 held {p1_held}; {alice_gp:?}", show(&gp))),
        },
    );

    // ---- The app is down: the PDS fails closed for the app's sync.
    DOWN.store(true, Ordering::SeqCst);
    let down = app_sync(pds, dir, &space, &app_client, false);
    DOWN.store(false, Ordering::SeqCst);
    let up = app_sync(pds, dir, &space, &app_client, false);
    report.check(
        "private: with the app down, the app's sync fails closed; back up, it works again",
        match (down, up) {
            (Err(e), Ok(_)) => Ok(e.chars().take(120).collect()),
            (Ok(_), _) => Err("got a credential with the app down".into()),
            (Err(_), Err(e)) => Err(format!("still failing once up: {e}")),
        },
    );

    // ---- Deleting the space, a separate act, orphans others' records.
    let del = pds.post(
        "com.atproto.space.deleteSpace",
        &json!({ "space": space.to_string() }),
        &alice.auth(),
    )?;
    let after = app_sync(pds, dir, &space, &app_client, false);
    let bob_own = pds.get(
        "com.atproto.space.listRecords",
        &[("space", &space.to_string()), ("repo", &bob.did)],
        &bob.auth(),
    )?;
    let n_bob = bob_own.json()["records"].as_array().map_or(0, |a| a.len());
    report.check(
        "private: deleting the space: the app can no longer sync it; Bob's records stay in his own repo, readable only by him",
        if del.status == 200 && after.is_err() && bob_own.status == 200 && n_bob == 3 {
            Ok(format!("app sync {}; bob's own listRecords {n_bob} record(s)", after.err().unwrap_or_default().chars().take(80).collect::<String>()))
        } else {
            Err(format!("{} / {:?} / {}", show(&del), after.map(|s| s.writers), show(&bob_own)))
        },
    );

    // Every call carried iss = the authority.
    let all = CALLS.lock().unwrap().clone();
    let bad: Vec<_> = all.iter().filter(|c| c.iss != alice.did).collect();
    report.check(
        "private: every checkAccess call carried iss = the owner",
        if bad.is_empty() && !all.is_empty() {
            Ok(format!(
                "{} call(s); {} notification(s)",
                all.len(),
                NOTES.lock().unwrap().len()
            ))
        } else {
            Err(format!("{bad:?}"))
        },
    );
    Ok(())
}

/// The private timeline and `getAdmitting`, at the stand-in app, from its
/// own syncs of Alice's space and the public graph it indexes from the PDS.
/// Erin is an approved follower here; Bob and Carol are outside. Everything
/// written is removed at the end, so the flow after runs as before.
fn timeline_checks(
    pds: &Pds,
    dir: &crate::plc::Directory,
    space: &SpaceRef,
    app_client: &Client,
    report: &mut Report,
    [alice, bob, carol, erin]: [&Account; 4],
    (a1, bob_uri, b_reply_cid, rp, p1): (&str, &SpaceRecordUri, &str, &str, &str),
) -> Result<(), String> {
    let dids = [
        alice.did.as_str(),
        bob.did.as_str(),
        carol.did.as_str(),
        erin.did.as_str(),
    ];
    let learn = || -> Result<(), String> {
        let s = app_sync(pds, dir, space, app_client, false)?;
        learn_approvals(space, &s);
        learn_rules(space, &s);
        index_public(pds, &dids)
    };
    let at = |coll: &str, k: &str| {
        space
            .record(&alice.did, coll, k)
            .map(|u| u.to_string())
            .unwrap_or_default()
    };
    let tl = |who: &Account| get_timeline(space, &who.did, Some(100), None);
    let pos = |items: &[(String, String)], uri: &str| items.iter().position(|(u, _)| u == uri);
    let post_at =
        |text: &str, when: &str| json!({ "$type": BSKY_POST, "text": text, "createdAt": when });
    const DAY: i64 = 86_400_000;

    // A future-dated post, first seen now; a second later, a post and two
    // reposts dated now: of Alice's reply to Bob, and of Bob's reply, whose
    // author no longer passes. Then an old public post, moved in.
    let (fut_k, new_k, ra_k, rb_k, old_k) = (
        "3mbpaaaaaaa4a",
        "3mbpaaaaaaa4b",
        "3mbpaaaaaaa4c",
        "3mbpaaaaaaa4d",
        "3mbpaaaaaaa4e",
    );
    let fut_at = datetime_ms(now_ms() + 365 * DAY);
    space_writes(
        pds,
        alice,
        space,
        vec![screate(
            BSKY_POST,
            fut_k,
            &post_at("from the future", &fut_at),
        )],
        None,
    )?
    .ok("the future-dated post")?;
    learn()?;
    std::thread::sleep(Duration::from_millis(1100));
    let new_at = datetime_ms(now_ms());
    let a1_cid = space_get(pds, alice, space, BSKY_POST, a1)?.json()["cid"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let repost_of = |uri: &str, cid: &str| json!({ "$type": BSKY_REPOST, "subject": { "uri": uri, "cid": cid }, "createdAt": new_at });
    space_writes(
        pds,
        alice,
        space,
        vec![
            screate(BSKY_POST, new_k, &post_at("just now", &new_at)),
            screate(BSKY_REPOST, ra_k, &repost_of(&at(BSKY_POST, a1), &a1_cid)),
            screate(
                BSKY_REPOST,
                rb_k,
                &repost_of(&bob_uri.to_string(), b_reply_cid),
            ),
        ],
        None,
    )?
    .ok("the new post and reposts")?;
    let old_at = datetime_ms(now_ms() - 30 * DAY);
    pub_create(
        pds,
        alice,
        BSKY_POST,
        old_k,
        &post_at("an old public post", &old_at),
    )?;
    let moved = move_in(pds, alice, space, &[(BSKY_POST, old_k)])?;
    learn()?;

    let (fut, new, ra, rb, old, rp_u, p1_u) = (
        at(BSKY_POST, fut_k),
        at(BSKY_POST, new_k),
        at(BSKY_REPOST, ra_k),
        at(BSKY_REPOST, rb_k),
        at(BSKY_POST, old_k),
        at(BSKY_REPOST, rp),
        at(BSKY_POST, p1),
    );
    let erin_tl = tl(erin);
    let alice_tl = tl(alice);
    let (items, cursor) = erin_tl.clone().map_err(|e| e.to_string())?;
    let sort = |u: &str| items.iter().find(|(x, _)| x == u).map(|(_, s)| s.clone());
    let fut_seen = FIRST_SEEN_MS
        .lock()
        .unwrap()
        .get(&fut)
        .map(|ms| datetime_ms(*ms));
    let ordered = items
        .windows(2)
        .all(|w| (&w[0].1, &w[0].0) > (&w[1].1, &w[1].0));
    let only_alices = items.iter().all(|(u, _)| {
        SpaceRecordUri::parse(u).is_ok_and(|x| {
            x.author() == alice.did
                && (x.collection() == BSKY_POST || x.collection() == BSKY_REPOST)
        })
    });
    let order_ok = matches!(
        (pos(&items, &new), pos(&items, &ra), pos(&items, &fut), pos(&items, &old)),
        (Some(n), Some(r), Some(f), Some(o)) if n < f && r < f && f < o
    );
    // The left-out repost is a valid record of Alice's, held by the app;
    // only its subject, Bob's reply, isn't shown to Erin.
    let rb_valid = HELD.lock().unwrap().iter().any(|(u, v, _)| {
        u.to_string() == rb
            && matches!(
                validate_private_record(u, v),
                Ok(Some(PrivateRecord::Repost(_)))
            )
    });
    let rb_subject = private_read(
        Some(&erin.did),
        bob_uri,
        RULES.lock().unwrap().as_ref(),
        &AppInputs,
        &AppCtx,
    );
    let erin_follows = private_following(
        Some(&erin.did),
        &alice.did,
        RULES.lock().unwrap().as_ref(),
        &AppInputs,
        &AppCtx,
    );
    report.check(
        "private timeline: Erin, an approved follower, gets Alice's posts and reposts newest first by (sortAt, uri): a post dated now above a future-dated one seen a second earlier (its sortAt its first sighting), and a moved old post at its own createdAt; the repost of Bob's reply (he no longer passes) is left out, the repost of Carol's public post kept; nobody else's records, no likes or gates; Alice's own timeline is the same",
        if moved.delete.status == 200
            && erin_follows
            && following(&alice.did, &erin.did)
            && ordered
            && only_alices
            && order_ok
            && pos(&items, &rb).is_none()
            && rb_valid
            && rb_subject == PrivateRead::NotFound
            && pos(&items, &rp_u).is_some()
            && pos(&items, &p1_u).is_some()
            && sort(&new) == Some(new_at.clone())
            && sort(&old) == Some(old_at.clone())
            && sort(&fut) == fut_seen
            && sort(&fut) != Some(fut_at.clone())
            && cursor.is_none()
            && alice_tl == erin_tl
        {
            Ok(format!("{} item(s); future-dated at {:?}", items.len(), sort(&fut)))
        } else {
            Err(format!("erin {erin_tl:?}; alice {alice_tl:?}; follows {erin_follows}; ordered {ordered}; only alice's {only_alices}; order {order_ok}; fut seen {fut_seen:?}; rb valid {rb_valid} subject {rb_subject:?}"))
        },
    );

    // Pages of 3 join to the whole, with a cursor exactly on full pages,
    // each the last item's position.
    let mut joined = Vec::new();
    let mut c: Option<String> = None;
    let mut pages_ok = true;
    for _ in 0..50 {
        let (page, next) =
            get_timeline(space, &erin.did, Some(3), c.as_deref()).map_err(|e| e.to_string())?;
        let last = page.last().cloned();
        pages_ok &= next.is_some() == (page.len() == 3);
        if let (Some(n), Some((u, s))) = (&next, &last) {
            pages_ok &= decode_cursor(n).map(|(ms, x)| (datetime_ms(ms), x))
                == Some((s.clone(), u.clone()));
        }
        joined.extend(page);
        c = next;
        if c.is_none() {
            break;
        }
    }
    let bad_cursor = get_timeline(space, &erin.did, Some(3), Some("not a cursor"));
    let limits = (
        get_timeline(space, &erin.did, Some(0), None),
        get_timeline(space, &erin.did, Some(101), None),
    );
    report.check(
        "private timeline: pages of 3 join to exactly the whole timeline; a cursor comes back exactly on a full page and is that page's last item's position; a malformed cursor and limits 0 and 101 are InvalidRequest",
        if pages_ok
            && c.is_none()
            && joined == items
            && bad_cursor == Err("InvalidRequest")
            && limits == (Err("InvalidRequest"), Err("InvalidRequest"))
        {
            Ok(format!("{} item(s) joined", joined.len()))
        } else {
            Err(format!("pages ok {pages_ok}; joined {joined:?}; bad {bad_cursor:?}; limits {limits:?}"))
        },
    );

    // Carol is outside the rules: nothing. Alice's rules then admit those
    // she follows, and she follows Carol publicly: Carol is admitted, but
    // not fed until she follows Alice publicly too.
    let empty: Page = (vec![], None);
    let carol_out = (
        get_admitting(space, &carol.did, &[&alice.did, &bob.did, &carol.did]),
        tl(carol),
    );
    let two_rules = json!({ "$type": PRIVATE_RULES, "allow": [
        { "$type": PRIVATE_RULE_APPROVED_FOLLOWERS }, { "$type": PRIVATE_RULE_FOLLOWING } ],
        "createdAt": CREATED });
    space_writes(
        pds,
        alice,
        space,
        vec![supdate(PRIVATE_RULES, SELF_RKEY, &two_rules)],
        None,
    )?
    .ok("rules with #following")?;
    let (af_k, cf_k) = ("3mbpaaaaaaa4f", "3mbpaaaaaaa4g");
    let follow =
        |subject: &str| json!({ "$type": BSKY_FOLLOW, "subject": subject, "createdAt": CREATED });
    pub_create(pds, alice, BSKY_FOLLOW, af_k, &follow(&carol.did))?;
    learn()?;
    let rules_now = RULES.lock().unwrap().clone().map(|r| r.allow);
    let carol_admitted = (
        get_admitting(space, &carol.did, &[&alice.did]),
        get_access(&alice.did, &carol.did),
        following(&alice.did, &carol.did),
        tl(carol),
    );
    pub_create(pds, carol, BSKY_FOLLOW, cf_k, &follow(&alice.did))?;
    learn()?;
    let carol_fed = tl(carol);
    let indexed = PUBLIC_FOLLOWS.lock().unwrap().clone();
    report.check(
        "private timeline: Carol, outside the rules, gets nothing from getAdmitting or getTimeline; once Alice's rules admit those she follows and she follows Carol publicly, Carol is allowed and admitted, not following, and her timeline is still empty; once Carol follows Alice publicly, she gets Alice's timeline",
        if carol_out == (Ok(vec![]), Ok(empty.clone()))
            && rules_now == Some(vec![Rule::ApprovedFollowers, Rule::Following])
            && indexed.contains(&(alice.did.clone(), carol.did.clone()))
            && indexed.contains(&(carol.did.clone(), alice.did.clone()))
            && carol_admitted
                == (Ok(vec![alice.did.clone()]), "allowed", false, Ok(empty.clone()))
            && carol_fed.as_ref().map(|(i, _)| i) == Ok(&items)
        {
            Ok(format!("carol fed {} item(s)", items.len()))
        } else {
            Err(format!("out {carol_out:?}; rules {rules_now:?}; indexed {indexed:?}; admitted {carol_admitted:?}; fed {carol_fed:?}"))
        },
    );

    // Blocks: Erin blocks Carol publicly, and the repost of Carol's post
    // drops out; Erin blocks Alice, and everything does; Alice hidden-blocks
    // Erin, and everything does too. Each lifted, the timeline is back.
    let (bc_k, ba_k) = ("3mbpaaaaaaa4h", "3mbpaaaaaaa4i");
    let block =
        |subject: &str| json!({ "$type": BSKY_BLOCK, "subject": subject, "createdAt": CREATED });
    let unblock = |who: &Account, k: &str| -> Result<(), String> {
        pds.post(
            "com.atproto.repo.deleteRecord",
            &json!({ "repo": who.did, "collection": BSKY_BLOCK, "rkey": k }),
            &who.auth(),
        )?
        .ok("deleting a block")?;
        Ok(())
    };
    pub_create(pds, erin, BSKY_BLOCK, bc_k, &block(&carol.did))?;
    learn()?;
    let without_rp: Vec<_> = items.iter().filter(|(u, _)| *u != rp_u).cloned().collect();
    let blocks_carol = tl(erin);
    unblock(erin, bc_k)?;
    pub_create(pds, erin, BSKY_BLOCK, ba_k, &block(&alice.did))?;
    learn()?;
    let blocks_alice = (get_admitting(space, &erin.did, &[&alice.did]), tl(erin));
    unblock(erin, ba_k)?;
    learn()?;
    let lifted = tl(erin);
    let blocks = blocks_space(&alice.did).map_err(|e| e.to_string())?;
    let hb_k = "3mbpaaaaaaa4j";
    pds.post(
        "com.atproto.space.putRecord",
        &json!({ "space": blocks.to_string(), "repo": alice.did, "collection": BSKY_BLOCK,
            "rkey": hb_k, "record": block(&erin.did) }),
        &alice.auth(),
    )?
    .ok("Alice's hidden block of Erin")?;
    let hidden_now = |who: &Account| -> Result<BTreeSet<String>, String> {
        let held = sync(pds, dir, &blocks, who, Some(&app_client.attest(&who.did)))?;
        let recs: Vec<(SpaceRecordUri, _)> = held
            .repos
            .iter()
            .flat_map(|(did, rs)| {
                rs.iter().filter_map(|r| {
                    blocks
                        .record(did, &r.collection, &r.rkey)
                        .ok()
                        .map(|u| (u, r.value.clone()))
                })
            })
            .collect();
        Ok(hidden_blocks(&blocks, recs.iter().map(|(u, v)| (u, v))))
    };
    let set = hidden_now(alice)?;
    *HIDDEN.lock().unwrap() = Some((alice.did.clone(), set.clone()));
    let hidden = (get_admitting(space, &erin.did, &[&alice.did]), tl(erin));
    let alice_still = tl(alice);
    pds.post(
        "com.atproto.space.deleteRecord",
        &json!({ "space": blocks.to_string(), "repo": alice.did, "collection": BSKY_BLOCK, "rkey": hb_k }),
        &alice.auth(),
    )?
    .ok("lifting the hidden block")?;
    let after_set = hidden_now(alice)?;
    *HIDDEN.lock().unwrap() = None;
    let after_hidden = tl(erin);
    report.check(
        "private timeline: Erin's public block of Carol drops only the repost of Carol's post; her public block of Alice empties getAdmitting and the timeline; Alice's hidden block of Erin, synced from her block space, does too while Alice's own timeline stays; each lifted, Erin's timeline is whole again",
        if blocks_carol.as_ref().map(|(i, _)| i) == Ok(&without_rp)
            && blocks_alice == (Ok(vec![]), Ok(empty.clone()))
            && lifted.as_ref().map(|(i, _)| i) == Ok(&items)
            && set.contains(&erin.did)
            && hidden == (Ok(vec![]), Ok(empty.clone()))
            && alice_still.as_ref().map(|(i, _)| i) == Ok(&items)
            && !after_set.contains(&erin.did)
            && after_hidden.as_ref().map(|(i, _)| i) == Ok(&items)
        {
            Ok(format!("{} item(s) without the repost", without_rp.len()))
        } else {
            Err(format!("carol {blocks_carol:?}; alice {blocks_alice:?}; lifted {lifted:?}; hidden {set:?} {hidden:?}; alice {alice_still:?}; after {after_set:?} {after_hidden:?}"))
        },
    );

    // getAdmitting: the order asked, no duplicates, only accounts private
    // here, the caller itself included; 0 and 101 actors refused.
    let many = vec![alice.did.as_str(); 101];
    let adm = (
        get_admitting(
            space,
            &erin.did,
            &[&bob.did, &alice.did, &erin.did, &alice.did, &carol.did],
        ),
        get_admitting(space, &alice.did, &[&erin.did, &alice.did]),
        get_admitting(space, &erin.did, &[]),
        get_admitting(space, &erin.did, &many),
    );
    let want = (
        Ok(vec![alice.did.clone()]),
        Ok(vec![alice.did.clone()]),
        Err("InvalidRequest"),
        Err("InvalidRequest"),
    );
    report.check(
        "private timeline: getAdmitting answers Erin with Alice once (no duplicates, no public accounts, Erin not private here) and Alice with herself; 0 and 101 actors are InvalidRequest",
        if adm == want {
            Ok(format!("{:?}", adm.0))
        } else {
            Err(format!("{adm:?}"))
        },
    );

    // Back as it was: the rules, the follows and the records go.
    space_writes(
        pds,
        alice,
        space,
        vec![
            supdate(
                PRIVATE_RULES,
                SELF_RKEY,
                &json!({ "$type": PRIVATE_RULES,
                    "allow": [{ "$type": PRIVATE_RULE_APPROVED_FOLLOWERS }], "createdAt": CREATED }),
            ),
            sdelete(BSKY_POST, fut_k),
            sdelete(BSKY_POST, new_k),
            sdelete(BSKY_REPOST, ra_k),
            sdelete(BSKY_REPOST, rb_k),
            sdelete(BSKY_POST, old_k),
        ],
        None,
    )?
    .ok("removing the timeline's records")?;
    for (who, k) in [(alice, af_k), (carol, cf_k)] {
        pds.post(
            "com.atproto.repo.deleteRecord",
            &json!({ "repo": who.did, "collection": BSKY_FOLLOW, "rkey": k }),
            &who.auth(),
        )?
        .ok("deleting a follow")?;
    }
    learn()?;
    let back = tl(erin);
    let restored = RULES.lock().unwrap().clone().map(|r| r.allow);
    let graph_empty =
        PUBLIC_FOLLOWS.lock().unwrap().is_empty() && PUBLIC_BLOCKS.lock().unwrap().is_empty();
    report.check(
        "private timeline: cleaned up: the rules are approved followers again, the public graph the app indexes is empty, and Erin's timeline has none of the added records and still follows",
        match &back {
            Ok((i, _))
                if restored == Some(vec![Rule::ApprovedFollowers])
                    && graph_empty
                    && [&fut, &new, &ra, &old].iter().all(|u| pos(i, u.as_str()).is_none())
                    && following(&alice.did, &erin.did) =>
            {
                Ok(format!("{} item(s)", i.len()))
            }
            other => Err(format!("{other:?}; rules {restored:?}; graph empty {graph_empty}")),
        },
    );
    Ok(())
}

/// Private notifications at the stand-in app, from its own syncs of
/// Alice's space, its follow rows and the public graph it indexes. Erin is
/// an approved follower who asked (so she holds a follow-approved row);
/// Bob lost access; Carol is outside. Everything written is removed at the
/// end, so the flow after runs as before.
fn notification_checks(
    pds: &Pds,
    dir: &crate::plc::Directory,
    space: &SpaceRef,
    app_client: &Client,
    report: &mut Report,
    [alice, bob, carol, erin]: [&Account; 4],
    (a1, w3, pref): (&str, &str, &Value),
) -> Result<(), String> {
    let dids = [
        alice.did.as_str(),
        bob.did.as_str(),
        carol.did.as_str(),
        erin.did.as_str(),
    ];
    let learn = || -> Result<(), String> {
        let s = app_sync(pds, dir, space, app_client, false)?;
        learn_approvals(space, &s);
        learn_rules(space, &s);
        index_public(pds, &dids)
    };
    let all = |who: &Account| -> Result<NotifPage, String> {
        list_notifications(space, &who.did, Some(100), None, None).map_err(str::to_owned)
    };
    let of = |page: &NotifPage, reason: &str| -> Vec<Value> {
        page.0
            .iter()
            .filter(|n| n["reason"] == reason)
            .cloned()
            .collect()
    };
    let ms = |n: &Value| parse_datetime_ms(n["indexedAt"].as_str().unwrap_or_default());
    let record_less =
        |n: &Value| n.get("uri").is_none() && n.get("cid").is_none() && n.get("record").is_none();
    learn()?;
    SEEN_AT.lock().unwrap().clear();

    // Erin asked and Alice approved her: one follow-approved, from Alice,
    // with no uri, cid or record, unread with no seenAt; Bob, approved
    // unasked earlier, has no row.
    let erin0 = all(erin)?;
    let fa = of(&erin0, "follow-approved");
    let row = APPROVED_AT.lock().unwrap().get(&erin.did).copied();
    let bob_row = APPROVED_AT.lock().unwrap().contains_key(&bob.did);
    report.check(
        "private notifications: Erin, approved after asking, has exactly one follow-approved, authored by Alice, with no uri, cid or record, unread (no seenAt stored, none returned), at the time the app saw the approval; the unread count is 1; Bob, approved without asking, has no follow-approved row",
        if erin0.0.len() == 1
            && fa.len() == 1
            && fa[0]["author"]["did"] == alice.did.as_str()
            && record_less(&fa[0])
            && fa[0]["isRead"] == false
            && row.is_some()
            && ms(&fa[0]) == row
            && erin0.2.is_none()
            && get_unread_count(space, &erin.did) == 1
            && following(&alice.did, &erin.did)
            && !bob_row
        {
            Ok(format!("{}", fa[0]))
        } else {
            Err(format!("{erin0:?}; row {row:?}; bob row {bob_row}"))
        },
    );

    // updateSeen: a value that isn't a datetime is refused; now is stored;
    // an older one doesn't move it back. Everything reads as read.
    let seen_ms = now_ms();
    let seen_at = datetime_ms(seen_ms);
    let bad = update_seen(&erin.did, "not a datetime");
    let set = update_seen(&erin.did, &seen_at);
    let older = update_seen(&erin.did, &datetime_ms(seen_ms - 3_600_000));
    let erin1 = all(erin)?;
    report.check(
        "private notifications: updateSeen refuses a value that isn't a datetime, stores now, and an older seenAt leaves it; listNotifications returns that seenAt with every item read, and the unread count is 0",
        if bad == Err("InvalidRequest")
            && set.is_ok()
            && older.is_ok()
            && erin1.2.as_deref() == Some(seen_at.as_str())
            && !erin1.0.is_empty()
            && erin1.0.iter().all(|n| n["isRead"] == true)
            && get_unread_count(space, &erin.did) == 0
        {
            Ok(format!("seenAt {seen_at}"))
        } else {
            Err(format!("{bad:?} {set:?} {older:?}; {erin1:?}"))
        },
    );

    // Alice writes, a moment later: a post dated five minutes before
    // Erin's seenAt (it reaches the app only now) mentioning Erin, who's
    // admitted, and Carol, who isn't; a reply to Erin's reply; a like of it.
    std::thread::sleep(Duration::from_millis(20));
    let at = |who: &Account, coll: &str, k: &str| {
        space
            .record(&who.did, coll, k)
            .map(|u| u.to_string())
            .unwrap_or_default()
    };
    let w3_uri = at(erin, BSKY_POST, w3);
    let w3_cid = HELD_CIDS
        .lock()
        .unwrap()
        .get(&w3_uri)
        .cloned()
        .ok_or("Erin's reply isn't held")?;
    let w3_ref = json!({ "uri": w3_uri, "cid": w3_cid });
    let (mk, rk, lk) = ("3mbpaaaaaaa5a", "3mbpaaaaaaa5b", "3mbpaaaaaaa5c");
    let late_at = datetime_ms(seen_ms - 5 * 60_000);
    let mention = |did: &str, start: i64| {
        json!({ "index": { "byteStart": start, "byteEnd": start + 2 },
            "features": [{ "$type": "app.bsky.richtext.facet#mention", "did": did }] })
    };
    let mention_post = json!({ "$type": BSKY_POST, "text": "hi @e @c", "createdAt": late_at,
        "facets": [mention(&erin.did, 3), mention(&carol.did, 6)] });
    let now_at = datetime_ms(now_ms());
    space_writes(
        pds,
        alice,
        space,
        vec![
            screate(BSKY_POST, mk, &mention_post),
            screate(
                BSKY_POST,
                rk,
                &json!({ "$type": BSKY_POST, "text": "answering erin", "createdAt": now_at,
                    "reply": { "root": pref, "parent": w3_ref } }),
            ),
            screate(
                BSKY_LIKE,
                lk,
                &json!({ "$type": BSKY_LIKE, "subject": w3_ref, "createdAt": now_at }),
            ),
        ],
        None,
    )?
    .ok("Alice's mention, reply and like")?;
    learn()?;
    let (m_uri, r_uri, l_uri) = (
        at(alice, BSKY_POST, mk),
        at(alice, BSKY_POST, rk),
        at(alice, BSKY_LIKE, lk),
    );
    let erin2 = all(erin)?;
    let one = |reason: &str| {
        let v = of(&erin2, reason);
        (v.len() == 1).then(|| v[0].clone())
    };
    let cids = HELD_CIDS.lock().unwrap().clone();
    let full = |n: &Value, uri: &str| {
        n["uri"] == uri
            && n["author"]["did"] == alice.did.as_str()
            && n["cid"]
                .as_str()
                .is_some_and(|c| !c.is_empty() && cids.get(uri).map(String::as_str) == Some(c))
            && n["record"]["$type"].is_string()
            && n["isRead"] == false
    };
    let (m, r, l) = (one("mention"), one("reply"), one("like"));
    let parts_ok = match (&m, &r, &l) {
        (Some(m), Some(r), Some(l)) => {
            full(m, &m_uri)
                && m.get("reasonSubject").is_none()
                && m["record"]["text"] == "hi @e @c"
                && ms(m) == parse_datetime_ms(&late_at)
                && ms(m) < Some(seen_ms)
                && full(r, &r_uri)
                && r["reasonSubject"] == w3_uri.as_str()
                && r["record"]["text"] == "answering erin"
                && full(l, &l_uri)
                && l["reasonSubject"] == w3_uri.as_str()
        }
        _ => false,
    };
    let ordered = erin2.0.windows(2).all(|w| ms(&w[0]) >= ms(&w[1]));
    let unread = get_unread_count(space, &erin.did);
    // The held post names Carol, and Alice's reply to Bob names him: the
    // app holds both, and only the live check keeps them out.
    let held = HELD.lock().unwrap().clone();
    let targets_of = |uri: &str| {
        held.iter()
            .find(|(u, _, _)| u.to_string() == uri)
            .map(|(u, v, _)| {
                notify_targets(u, v)
                    .into_iter()
                    .map(|t| t.recipient)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };
    let names_carol = targets_of(&m_uri).contains(&carol.did);
    let names_bob = targets_of(&at(alice, BSKY_POST, a1)).contains(&bob.did);
    let carol2 = all(carol)?;
    let bob2 = all(bob)?;
    report.check(
        "private notifications: Alice's post mentioning Erin (admitted) and Carol (not) notifies Erin alone; her reply to Erin's reply and her like of it notify Erin with reasonSubject Erin's reply; each carries the uri, the synced cid and the raw record; the mention, dated before Erin's seenAt but first seen after it, sits at its createdAt yet is unread; the unread count is 3, and the order is newest first. Carol gets nothing though the held post names her, and Bob, who lost access, nothing for Alice's held reply to him",
        if parts_ok
            && erin2.0.len() == 4
            && ordered
            && unread == 3
            && names_carol
            && names_bob
            && carol2.0.is_empty()
            && get_unread_count(space, &carol.did) == 0
            && bob2.0.is_empty()
            && get_unread_count(space, &bob.did) == 0
        {
            Ok(format!("{} notification(s), {unread} unread", erin2.0.len()))
        } else {
            Err(format!("parts {parts_ok}; ordered {ordered}; unread {unread}; names carol {names_carol} bob {names_bob}; erin {erin2:?}; carol {carol2:?}; bob {bob2:?}"))
        },
    );

    // Pages of 1 join to the whole, with a cursor exactly on full pages;
    // reasons filter; a malformed cursor and limits 0 and 101 are refused.
    let mut joined = Vec::new();
    let mut c: Option<String> = None;
    let mut pages_ok = true;
    for _ in 0..20 {
        let (page, next, _) = list_notifications(space, &erin.did, Some(1), c.as_deref(), None)
            .map_err(str::to_owned)?;
        pages_ok &= next.is_some() == (page.len() == 1);
        joined.extend(page);
        c = next;
        if c.is_none() {
            break;
        }
    }
    let only = |rs: &[&str]| {
        list_notifications(space, &erin.did, None, None, Some(rs)).map(|p| {
            p.0.iter()
                .map(|n| n["reason"].as_str().unwrap_or_default().to_owned())
                .collect::<Vec<_>>()
        })
    };
    let filtered = (
        only(&["mention"]),
        only(&["like", "reply"]),
        only(&["nope"]),
    );
    let refused = (
        list_notifications(space, &erin.did, None, Some("not a cursor"), None).map(|p| p.0.len()),
        list_notifications(space, &erin.did, Some(0), None, None).map(|p| p.0.len()),
        list_notifications(space, &erin.did, Some(101), None, None).map(|p| p.0.len()),
    );
    let mut lr = filtered.1.clone().unwrap_or_default();
    lr.sort();
    report.check(
        "private notifications: pages of 1 join to exactly the whole list, with a cursor exactly on full pages; reasons [mention] gives the mention alone, [like, reply] those two, an unknown reason nothing; a malformed cursor and limits 0 and 101 are InvalidRequest",
        if pages_ok
            && c.is_none()
            && joined == erin2.0
            && filtered.0 == Ok(vec!["mention".to_owned()])
            && lr == vec!["like".to_owned(), "reply".to_owned()]
            && filtered.2 == Ok(vec![])
            && refused == (Err("InvalidRequest"), Err("InvalidRequest"), Err("InvalidRequest"))
        {
            Ok(format!("{} joined", joined.len()))
        } else {
            Err(format!("pages {pages_ok}; joined {joined:?}; filtered {filtered:?}; refused {refused:?}"))
        },
    );

    // Carol asks to follow: Alice, the owner, gets a follow-request authored
    // by Carol, unread, with no uri, cid or record; Erin doesn't. Alice
    // approves: the request and its notification go, and Carol gets one
    // follow-approved from Alice, and now the mention too, admitted later.
    // The approval removed, Carol has lost access: both go.
    let asked = request_follow(&alice.did, &carol.did);
    let alice_req = all(alice)?;
    let fr = of(&alice_req, "follow-request");
    let erin_req = of(&all(erin)?, "follow-request");
    let ck = "3mbpaaaaaaa5d";
    space_writes(
        pds,
        alice,
        space,
        vec![screate(PRIVATE_APPROVAL, ck, &approval(&carol.did))],
        None,
    )?
    .ok("approve carol")?;
    learn()?;
    let alice_after = of(&all(alice)?, "follow-request");
    let carol_in = all(carol)?;
    let carol_fa = of(&carol_in, "follow-approved");
    let carol_m = of(&carol_in, "mention");
    let carol_following = following(&alice.did, &carol.did);
    space_writes(pds, alice, space, vec![sdelete(PRIVATE_APPROVAL, ck)], None)?
        .ok("unapprove carol")?;
    learn()?;
    let carol_out = all(carol)?;
    let row_kept = APPROVED_AT.lock().unwrap().contains_key(&carol.did);
    report.check(
        "private notifications: Carol's request gives Alice (the owner) one follow-request authored by Carol, unread, with no uri, cid or record, and Erin none; once Alice approves, the request's notification goes and Carol gets one follow-approved authored by Alice, plus the earlier mention, now that she's admitted; the approval removed, Carol's list and count are empty, the follow-approved row hidden, not deleted",
        if asked == Ok(("requested", false))
            && fr.len() == 1
            && fr[0]["author"]["did"] == carol.did.as_str()
            && record_less(&fr[0])
            && fr[0]["isRead"] == false
            && erin_req.is_empty()
            && alice_after.is_empty()
            && carol_following
            && carol_fa.len() == 1
            && carol_fa[0]["author"]["did"] == alice.did.as_str()
            && record_less(&carol_fa[0])
            && carol_m.len() == 1
            && carol_m[0]["uri"] == m_uri.as_str()
            && carol_out.0.is_empty()
            && get_unread_count(space, &carol.did) == 0
            && row_kept
        {
            Ok(format!("request {}; approved {}", fr[0], carol_fa[0]))
        } else {
            Err(format!("{asked:?}; alice {alice_req:?}; erin {erin_req:?}; after {alice_after:?}; carol in {carol_in:?}; out {carol_out:?}; row {row_kept}"))
        },
    );

    // A block: Erin blocks Alice publicly, and her notifications and count
    // are empty; lifted, they're back as they were.
    let bk = "3mbpaaaaaaa5e";
    pub_create(
        pds,
        erin,
        BSKY_BLOCK,
        bk,
        &json!({ "$type": BSKY_BLOCK, "subject": alice.did, "createdAt": CREATED }),
    )?;
    learn()?;
    let blocked = (all(erin)?, get_unread_count(space, &erin.did));
    pds.post(
        "com.atproto.repo.deleteRecord",
        &json!({ "repo": erin.did, "collection": BSKY_BLOCK, "rkey": bk }),
        &erin.auth(),
    )?
    .ok("deleting the block")?;
    learn()?;
    let lifted = all(erin)?;
    report.check(
        "private notifications: Erin's public block of Alice empties her notifications and unread count; lifted, the same notifications are back",
        if blocked.0 .0.is_empty() && blocked.1 == 0 && lifted.0 == erin2.0 {
            Ok(format!("{} back", lifted.0.len()))
        } else {
            Err(format!("blocked {blocked:?}; lifted {lifted:?}"))
        },
    );

    // Back as it was: Alice's records go, and seenAt is forgotten.
    space_writes(
        pds,
        alice,
        space,
        vec![
            sdelete(BSKY_POST, mk),
            sdelete(BSKY_POST, rk),
            sdelete(BSKY_LIKE, lk),
        ],
        None,
    )?
    .ok("removing the notifications' records")?;
    learn()?;
    SEEN_AT.lock().unwrap().clear();
    let back = all(erin)?;
    report.check(
        "private notifications: cleaned up: Erin has only her follow-approved again, still follows, and the public graph the app indexes is empty",
        if back.0.len() == 1
            && back.0[0]["reason"] == "follow-approved"
            && following(&alice.did, &erin.did)
            && PUBLIC_BLOCKS.lock().unwrap().is_empty()
        {
            Ok("clean".into())
        } else {
            Err(format!("{back:?}"))
        },
    );
    Ok(())
}
