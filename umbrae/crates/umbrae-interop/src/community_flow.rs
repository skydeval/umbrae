//! A community on the reference PDS: per-author community spaces, read only
//! by the community's app.
//!
//! The harness stands in for the managing app (a serving app, or a PDS
//! managing its own communities), behind the TLS front end, under a DID in
//! the mock PLC. It answers `com.atproto.managedspace.checkAccess` as
//! `docs/design/communities.md` says:
//! nothing unless the service auth names the space's authority, the app and
//! `checkAccess`; nothing for a space it doesn't map, or whose authority
//! isn't a writer; nothing, ever, for an account; and with no account,
//! read only for its own attested client. It also receives the PDS's
//! update notifications. A second stand-in app, which says yes to
//! everything, backs a lookalike space.
//!
//! Alice and Bob are writers, Dan a reader, Carol outside. Eve, a writer,
//! makes the lookalike.
//!
//! The same stand-in also answers the delegation handoff,
//! `tools.umbrae.space.putDelegations`, with the `umbrae::handoff` rules,
//! against the PDS's `authorizeSpaceSync` ([`handoff`]).

use crate::labeler_flow::Client;
use crate::umbrae_flow::{
    create_space, delegation, group_policy_json, read_space, state_of, sync, umbrae_records, Synced,
};
use crate::{create_account, expect_refusal, Account, Pds, Report, Resp};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::Generate as _;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use umbrae::access::{can_view_record, can_view_repost, hidden_blocks, is_writer};
use umbrae::community::{
    can_view_feed_post, can_view_list_subscription, generator_service_ok, referenced_post,
    ReferencedPost, Role,
};
use umbrae::handoff::{
    check_entry, community_app_takes, delegation_kind, fold_entries, may_delegate, wanted,
    DelegationKind, DelegationStatus, Entry, Handoff, Held as HeldSpace,
};
use umbrae::list::{list_action, ListAction};
use umbrae::placement::{like_space, quote_space, reply_space, repost_space};
use umbrae::profile::{can_view_profile, AudienceSource};
use umbrae::space::{
    blocks_space, check_community_policy, check_policy, community_space, group_space,
    managed_policy, only_me_policy, only_me_space, profile_space,
};
use umbrae::{SpaceState, Tri, ViewContext, SPACE_TYPE};
use umbrae_core::didkey;
use umbrae_core::policy::{MemberAccess, Policy};
use umbrae_core::tokens::{self, TokenKind};
use umbrae_core::uri::{SpaceRecordUri, SpaceRef};
use umbrae_lexicons::{
    community_skey, CommunityRef, Profile, Record, Target, AUDIENCE_COMMUNITY, BSKY_BLOCK, FEED,
    FEED_GENERATOR, LIKE, LIST, LISTITEM, LIST_SUBSCRIPTION, POST, PROFILE, REPOST, SELF_RKEY,
};
use umbrae_sync::{
    authorize_attested, handoff_status, missing_space, sync_space, MissingSpace, RepoChange,
    SpaceCursor, SyncError, XrpcName,
};

/// The community's app, registered in the mock PLC.
const APP_DID: &str = "did:plc:managerappaaaaaaaaaaaaaa";
/// The lookalike's app, which says yes to everything.
const OTHER_DID: &str = "did:plc:lookalikeappaaaaaaaaaaaa";
const APP_SERVICE: &str = "umbrae_app";
const CHECK: &str = "com.atproto.managedspace.checkAccess";
const KEY: &str = "art";
const TOKEN: &str = "community-notify-token-0123456789abcdef";
const CREATED: &str = "2025-01-27T12:00:00.000Z";

#[derive(Debug, Clone)]
struct Call {
    space: String,
    repo: Option<String>,
    client_id: Option<String>,
    iss: String,
    aud: String,
    lxm: String,
    answer: (bool, bool),
}

/// The app's membership table for the community.
static ROLES: Mutex<BTreeMap<String, Role>> = Mutex::new(BTreeMap::new());
/// When set, the app doesn't answer.
static DOWN: AtomicBool = AtomicBool::new(false);
static CALLS: Mutex<Vec<Call>> = Mutex::new(Vec::new());
static APP_CLIENT: Mutex<String> = Mutex::new(String::new());
/// Notifications the PDS sent with the app's registration token.
static NOTES: Mutex<Vec<Value>> = Mutex::new(Vec::new());

fn app() -> String {
    format!("{APP_DID}#{APP_SERVICE}")
}

fn other_app() -> String {
    format!("{OTHER_DID}#{APP_SERVICE}")
}

fn art() -> CommunityRef {
    CommunityRef::new(&app(), KEY).expect("a valid community ref")
}

fn role(did: &str) -> Option<Role> {
    ROLES.lock().unwrap().get(did).copied()
}

fn jwt_claims(token: &str) -> Value {
    token
        .split('.')
        .nth(1)
        .and_then(|p| URL_SAFE_NO_PAD.decode(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null)
}

/// Answer a checkAccess call to either stand-in app, or take a
/// notification carrying the app's token.
pub(crate) fn handle(
    url: &str,
    path: &str,
    body: &[u8],
    authorization: Option<&str>,
) -> Option<(u16, Value)> {
    if let Some(answer) = notification(path, body) {
        return Some(answer);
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
        .map(jwt_claims)
        .unwrap_or(Value::Null);
    let text = |k: &str| c[k].as_str().unwrap_or_default().to_owned();
    let mut call = Call {
        space: param("space").unwrap_or_default(),
        repo: param("repo"),
        client_id: param("clientId"),
        iss: text("iss"),
        aud: text("aud"),
        lxm: text("lxm"),
        answer: (false, false),
    };
    if call.aud == other_app() {
        call.answer = (true, true);
    } else if call.aud == app() {
        if DOWN.load(Ordering::SeqCst) {
            CALLS.lock().unwrap().push(call);
            return Some((500, json!({ "error": "InternalServerError" })));
        }
        call.answer = answer(&call);
    } else {
        return None;
    }
    let (read, write) = call.answer;
    CALLS.lock().unwrap().push(call);
    Some((200, json!({ "read": read, "write": write })))
}

/// The community app's answer.
fn answer(call: &Call) -> (bool, bool) {
    let Ok(space) = SpaceRef::parse(&call.space) else {
        return (false, false);
    };
    let ours = space.space_type() == SPACE_TYPE && space.skey() == community_skey(&art());
    let signed = call.iss == space.authority() && call.lxm == CHECK;
    if !ours || !signed || role(space.authority()) != Some(Role::Writer) {
        return (false, false);
    }
    match &call.repo {
        // Never for an account.
        Some(_) => (false, false),
        None => {
            let own = call.client_id.as_deref() == Some(APP_CLIENT.lock().unwrap().as_str());
            (own, false)
        }
    }
}

fn notification(path: &str, body: &[u8]) -> Option<(u16, Value)> {
    let v: Value = serde_json::from_slice(body).ok()?;
    if v["token"].as_str() != Some(TOKEN) {
        return None;
    }
    match path {
        "/xrpc/com.atproto.space.confirmRegistration" => {
            Some((200, json!({ "challenge": v["challenge"] })))
        }
        "/xrpc/com.atproto.space.notifySpaceUpdate" => {
            NOTES.lock().unwrap().push(v);
            Some((200, json!({})))
        }
        _ => None,
    }
}

fn ncalls() -> usize {
    CALLS.lock().unwrap().len()
}

fn calls_since(n: usize) -> Vec<Call> {
    CALLS.lock().unwrap()[n..].to_vec()
}

fn notes_for(space: &SpaceRef) -> usize {
    let s = space.to_string();
    NOTES
        .lock()
        .unwrap()
        .iter()
        .filter(|n| n["space"].as_str() == Some(s.as_str()))
        .count()
}

/// Wait up to 15 s for more than `seen` notifications for `space`.
fn wait_notes(space: &SpaceRef, seen: usize) -> usize {
    for _ in 0..60 {
        if notes_for(space) > seen {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    notes_for(space)
}

fn settle() {
    std::thread::sleep(Duration::from_millis(2500));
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

/// The app's audiences: only the community it keeps.
struct AppAudiences;
impl AudienceSource for AppAudiences {
    fn state(&self, _: &SpaceRef) -> Option<&SpaceState> {
        None
    }
    fn admits(&self, _: &str) -> bool {
        false
    }
    fn community_member(&self, community: &CommunityRef, did: &str) -> Option<Role> {
        if *community == art() {
            role(did)
        } else {
            None
        }
    }
}

/// The app's own authorization: no delegation, optionally its client
/// attestation and a notification registration.
fn app_authorize(
    pds: &Pds,
    space: &SpaceRef,
    attestation: Option<&str>,
    register: bool,
) -> Result<(Resp, SigningKey), String> {
    let key = SigningKey::generate();
    let mut body = json!({ "space": space.to_string(),
        "credentialKey": didkey::format_p256(&key.verifying_key().into()) });
    if let Some(a) = attestation {
        body["clientAttestation"] = json!(a);
    }
    if register {
        body["notify"] = json!({ "endpoint": crate::client_url(), "token": TOKEN });
    }
    let r = pds.post("com.atproto.space.authorizeSpaceSync", &body, &vec![])?;
    Ok((r, key))
}

/// The app syncs a member's space with its attested client: the writer
/// set, and the authority's repo, the only one that counts.
fn app_sync(
    pds: &Pds,
    dir: &crate::plc::Directory,
    space: &SpaceRef,
    client: &Client,
    register: bool,
) -> Result<Synced, String> {
    let (r, key) = app_authorize(
        pds,
        space,
        Some(&client.attest(space.authority())),
        register,
    )?;
    let credential = r.ok("the app's authorizeSpaceSync")?.json()["credential"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    read_space(pds, dir, space, credential, key, Some(space.authority()))
}

/// The same sync through `umbrae-sync`: `authorize_attested` sends the
/// app's attestation and no delegation, and verifies the credential the
/// host issues on the app's word; `sync_space` reads the authority's repo
/// with it.
fn attested_sync(
    pds: &Pds,
    dir: &crate::plc::Directory,
    report: &mut Report,
    space: &SpaceRef,
    client: &Client,
    authority: &str,
) {
    let transport = crate::sync_flow::Blocking(&pds.agent);
    let directory = crate::sync_flow::Plc { dir, pds: &pds.url };
    let n = ncalls();
    let cred = crate::sync_flow::block_on(authorize_attested(
        &transport,
        &directory,
        space,
        &client.attest(authority),
        None,
        crate::now,
    ));
    let c = calls_since(n);
    let asked = matches!(c.as_slice(), [x] if x.repo.is_none()
        && x.client_id.as_deref() == Some(client.id.as_str())
        && x.answer == (true, false));
    let store = crate::sync_flow::Store::new();
    let synced = cred.as_ref().map_err(|e| e.to_string()).and_then(|cred| {
        crate::sync_flow::block_on(sync_space(
            &transport,
            &directory,
            cred,
            &SpaceCursor::default(),
            &crate::sync_flow::lookup(&store),
            crate::now(),
        ))
        .map_err(|e| e.to_string())
    });
    let held = synced.as_ref().ok().and_then(|(_, changes)| {
        changes.iter().find_map(|ch| match ch {
            RepoChange::Replaced { repo, records } if repo == authority => Some(records.len()),
            _ => None,
        })
    });
    report.check(
        "community: umbrae-sync's authorize_attested gets the app a verified credential on its attestation alone (no delegation), and sync_space reads the authority's repo with it",
        match (&cred, held) {
            (Ok(cr), Some(k)) if asked && cr.space() == space && k > 0 => {
                Ok(format!("{k} record(s) in the authority's repo"))
            }
            _ => Err(format!(
                "credential {:?}, sync {:?}, calls {c:?}",
                cred.as_ref().map(|c| c.space().to_string()),
                synced.as_ref().map(|(_, ch)| ch.len())
            )),
        },
    );
}

/// The app's state for a space it holds: the published policy, the ref it
/// maps the key to, and roles from its own table.
fn app_state(space: &SpaceRef, s: &Synced) -> SpaceState {
    let mut st = state_of(space, s);
    if space.skey() == community_skey(&art()) {
        st.community = Some(art());
    }
    for (did, r) in ROLES.lock().unwrap().iter() {
        st.members.insert(
            did,
            MemberAccess {
                read: true,
                write: *r == Role::Writer,
            },
        );
    }
    st
}

fn record(space: &SpaceRef, s: &Synced, uri: &SpaceRecordUri) -> Option<Record> {
    umbrae_records(space, s)
        .into_iter()
        .find_map(|(u, r)| match r {
            Ok(Some(r)) if &u == uri => Some(r),
            _ => None,
        })
}

fn write(
    pds: &Pds,
    space: &SpaceRef,
    who: &Account,
    collection: &str,
    rkey: &str,
    record: Value,
) -> Result<Resp, String> {
    pds.post(
        "com.atproto.space.createRecord",
        &json!({ "space": space.to_string(), "repo": who.did, "collection": collection, "rkey": rkey, "record": record }),
        &who.auth(),
    )
}

fn created(r: Result<Resp, String>, what: &str) -> Result<String, String> {
    Ok(r?.ok(what)?.json()["cid"]
        .as_str()
        .unwrap_or_default()
        .to_owned())
}

fn post(text: &str) -> Value {
    json!({ "$type": POST, "text": text, "createdAt": CREATED })
}

fn refused_as(r: Result<Synced, String>, name: &str) -> Result<String, String> {
    match r {
        Err(e) if e.contains(name) => Ok(name.to_owned()),
        Err(e) => Err(e),
        Ok(_) => Err("got a credential".into()),
    }
}

/// The profiles the app holds, by owner: the profile space's state, the
/// record's URI and the profile.
type Held = BTreeMap<String, (SpaceState, SpaceRecordUri, Profile)>;

/// The block lists the app holds, by owner.
type BlockLists = BTreeMap<String, BTreeSet<String>>;

/// The app's context: everyone active, with each held block list folded
/// into `blocked`, both ways.
struct Folded<'a>(&'a BlockLists);
impl ViewContext for Folded<'_> {
    fn is_active(&self, _: &str) -> Tri {
        Tri::Yes
    }
    fn blocked(&self, a: &str, b: &str) -> Tri {
        let hit = |x: &str, y: &str| self.0.get(x).is_some_and(|s| s.contains(y));
        if hit(a, b) || hit(b, a) {
            Tri::Yes
        } else {
            Tri::No
        }
    }
}

/// What the stand-in app holds from `tools.umbrae.space.putDelegations`:
/// block lists and profiles by owner, and each space it holds a copy of,
/// with its credential's expiry.
#[derive(Default)]
struct Handed {
    lists: BlockLists,
    profiles: Held,
    held: BTreeMap<String, i64>,
}

impl Handed {
    /// The display name of the profile held for `did`.
    fn profile_name(&self, did: &str) -> Option<String> {
        self.profiles
            .get(did)
            .map(|(_, _, p)| p.display_name.clone().unwrap_or_default())
    }
}

impl Handed {
    fn drop_space(&mut self, space: &SpaceRef) {
        self.held.remove(&space.to_string());
        match delegation_kind(space) {
            DelegationKind::Blocks => {
                self.lists.remove(space.authority());
            }
            DelegationKind::Profile => {
                self.profiles.remove(space.authority());
            }
            _ => {}
        }
    }
}

/// The app's margin for renewing a credential: longer than a credential
/// lives, so every space it holds is due and `wanted` lists it.
const RENEW_MARGIN: i64 = 2 * 3600;

/// `putDelegations` at the stand-in app, by the `umbrae::handoff` rules: as
/// a community app it takes profile and blocks from members; as a serving
/// app (`serving`), every kind read by delegation. The results, and
/// `wanted` for the caller.
fn put_delegations(
    pds: &Pds,
    dir: &crate::plc::Directory,
    client: &Client,
    st: &mut Handed,
    caller: &Account,
    entries: &[Entry],
    serving: bool,
) -> (Vec<DelegationStatus>, Vec<String>) {
    let member = role(&caller.did).is_some();
    let takes =
        |k: DelegationKind| (serving && k.by_delegation()) || community_app_takes(k, member);
    let mut results = Vec::new();
    for e in fold_entries(entries) {
        let status = match check_entry(&caller.did, e, takes, |_| true) {
            Err(s) => s,
            Ok(Handoff::Withdraw { space }) => {
                st.drop_space(&space);
                DelegationStatus::Withdrawn
            }
            Ok(Handoff::Authorize { space, token }) => {
                authorize_handed(pds, dir, client, st, &space, &token)
            }
        };
        results.push(status);
    }
    let spaces: Vec<SpaceRef> = st
        .held
        .keys()
        .filter_map(|s| SpaceRef::parse(s).ok())
        .collect();
    let candidates = spaces.iter().map(|s| HeldSpace {
        space: s,
        caller_may_delegate: may_delegate(delegation_kind(s), &caller.did, s, false),
        // The stand-in knows only that the owner reads its own spaces.
        caller_may_read: caller.did == s.authority(),
        credential_expires_at: st.held.get(&s.to_string()).copied(),
        in_flight: false,
    });
    let w = wanted(candidates, crate::now(), RENEW_MARGIN);
    (results, w)
}

/// One entry's `authorizeSpaceSync` at the space's host, with the app's
/// attestation; a profile or block space is synced before the answer. A
/// failure leaves what's held, except `SpaceDeleted`.
fn authorize_handed(
    pds: &Pds,
    dir: &crate::plc::Directory,
    client: &Client,
    st: &mut Handed,
    space: &SpaceRef,
    token: &str,
) -> DelegationStatus {
    let key = SigningKey::generate();
    let body = json!({ "space": space.to_string(),
        "credentialKey": didkey::format_p256(&key.verifying_key().into()),
        "delegationToken": token, "clientAttestation": client.attest(space.authority()) });
    let r = match pds.post("com.atproto.space.authorizeSpaceSync", &body, &vec![]) {
        Ok(r) => r,
        Err(_) => return DelegationStatus::Unavailable,
    };
    if r.status != 200 {
        let err = SyncError::Xrpc {
            status: r.status,
            error: XrpcName::new(&r.error_name()),
        };
        if missing_space(&err, false, 0, 0) == MissingSpace::Drop {
            st.drop_space(space);
        }
        return handoff_status(&err);
    }
    let credential = r.json()["credential"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let exp = tokens::parse(TokenKind::Credential, &credential)
        .map(|p| p.claims.exp)
        .unwrap_or(0);
    let kind = delegation_kind(space);
    if kind.syncs_before_ok() {
        let Ok(s) = read_space(pds, dir, space, credential, key, Some(space.authority())) else {
            return DelegationStatus::Unavailable;
        };
        let owner = space.authority().to_owned();
        if kind == DelegationKind::Blocks {
            let recs: Vec<(SpaceRecordUri, _)> = s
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
            let set = hidden_blocks(space, recs.iter().map(|(u, v)| (u, v)));
            st.lists.insert(owner, set);
        } else {
            let held = space.record(&owner, PROFILE, SELF_RKEY).ok().and_then(|u| {
                match record(space, &s, &u) {
                    Some(Record::Profile(p)) => Some((state_of(space, &s), u, *p)),
                    _ => None,
                }
            });
            match held {
                Some(h) => st.profiles.insert(owner, h),
                None => st.profiles.remove(&owner),
            };
        }
    }
    st.held.insert(space.to_string(), exp);
    DelegationStatus::Ok
}

fn hand(space: &SpaceRef, token: &str) -> Entry {
    Entry {
        space: space.to_string(),
        token: Some(token.to_owned()),
        withdraw: None,
    }
}

fn withdraw(space: &SpaceRef) -> Entry {
    Entry {
        space: space.to_string(),
        token: None,
        withdraw: Some(true),
    }
}

/// The app drops a profile when its owner belongs to none of its
/// communities.
fn removed(st: &mut Handed, did: &str) {
    ROLES.lock().unwrap().remove(did);
    if role(did).is_none() {
        st.profiles.remove(did);
    }
}

/// The owner's client mints a fresh delegation for one of its spaces and
/// hands it to the community app with `putDelegations`: the one entry's
/// status.
fn hand_over(
    pds: &Pds,
    dir: &crate::plc::Directory,
    client: &Client,
    st: &mut Handed,
    owner: &Account,
    space: &SpaceRef,
) -> Result<DelegationStatus, String> {
    let token = delegation(pds, &space.to_string(), owner)?;
    let (r, _) = put_delegations(pds, dir, client, st, owner, &[hand(space, &token)], false);
    r.first().copied().ok_or_else(|| "no result".into())
}

pub(crate) fn run(
    pds: &Pds,
    dir: &crate::plc::Directory,
    report: &mut Report,
) -> Result<(), String> {
    let client_dir = std::env::var("CLIENT_DIR").unwrap_or_else(|_| "/client".into());
    let app_client = Client::publish(&client_dir, "community-app")?;
    let other_client = Client::publish(&client_dir, "community-other")?;
    let serving = Client::publish(&client_dir, "community-serving")?;
    *APP_CLIENT.lock().unwrap() = app_client.id.clone();
    for did in [APP_DID, OTHER_DID] {
        dir.put(
            did,
            json!({
                "type": "plc_operation",
                "verificationMethods": {},
                "rotationKeys": [],
                "alsoKnownAs": [],
                "services": { APP_SERVICE: { "type": "UmbraeManagingApp", "endpoint": crate::client_url() } },
                "prev": null,
            }),
        );
    }
    let alice = create_account(pds, "cmalice")?;
    let bob = create_account(pds, "cmbob")?;
    let dan = create_account(pds, "cmdan")?;
    let carol = create_account(pds, "cmcarol")?;
    let eve = create_account(pds, "cmeve")?;
    {
        let mut r = ROLES.lock().unwrap();
        r.insert(alice.did.clone(), Role::Writer);
        r.insert(bob.did.clone(), Role::Writer);
        r.insert(eve.did.clone(), Role::Writer);
        r.insert(dan.did.clone(), Role::Reader);
    }
    let space_of = |a: &Account| community_space(&a.did, &art()).map_err(|e| e.to_string());
    let (a_space, b_space, d_space) = (space_of(&alice)?, space_of(&bob)?, space_of(&dan)?);
    report.check(
        "community: setup",
        Ok(format!(
            "skey {}; alice {} bob {} (writers), dan {} (reader), carol {} (outside), eve {}",
            a_space.skey(),
            alice.did,
            bob.did,
            dan.did,
            carol.did,
            eve.did
        )),
    );

    // Each author creates their own community space.
    let n = ncalls();
    let policy = json!({ "$type": "com.atproto.managedspace.policy", "managingApp": app(), "publishPolicy": true });
    for (who, space) in [(&alice, &a_space), (&bob, &b_space), (&dan, &d_space)] {
        pds.post(
            "com.atproto.space.createSpace",
            &json!({ "spaceType": SPACE_TYPE, "skey": space.skey(), "policy": policy }),
            &who.auth(),
        )?
        .ok("createSpace community")?;
    }
    let got = pds
        .get(
            "com.atproto.space.getSpace",
            &[("space", &a_space.to_string())],
            &alice.auth(),
        )?
        .ok("getSpace community")?
        .json();
    let stored = crate::umbrae_flow::map(&got["policy"])
        .and_then(|m| Policy::from_map(&m).map_err(|e| e.to_string()));
    report.check(
        "community: the PDS stores each author's managed policy, and it passes check_community_policy",
        match stored {
            Ok(p) if p == managed_policy(&app())
                && check_community_policy(&a_space, &art(), &p).is_ok()
                && check_policy(&a_space, &p).is_ok() =>
            {
                Ok(a_space.to_string())
            }
            Ok(p) => Err(format!("{p:?}")),
            Err(e) => Err(e),
        },
    );

    // Alice posts and makes a feed in her space; Bob replies, likes,
    // reposts, quotes and posts to her feed, each in his own space, where
    // the placement helpers send him.
    let a_post = a_space
        .record(&alice.did, POST, "3mbaaaaaaac22")
        .map_err(|e| e.to_string())?;
    let a_cid = created(
        write(
            pds,
            &a_space,
            &alice,
            POST,
            "3mbaaaaaaac22",
            post("hello art"),
        ),
        "alice's post",
    )?;
    let feed_uri = a_space
        .record(&alice.did, FEED, "3mbaaaaaaac2a")
        .map_err(|e| e.to_string())?;
    let feed_cid = created(
        write(
            pds,
            &a_space,
            &alice,
            FEED,
            "3mbaaaaaaac2a",
            json!({ "$type": FEED, "name": "Art", "authors": [bob.did], "createdAt": CREATED }),
        ),
        "alice's feed",
    )?;
    let parent = json!({ "uri": a_post.to_string(), "cid": a_cid });
    let target = Target::Hidden(a_post.clone());
    let uri_err = |e: umbrae_core::uri::UriError| e.to_string();
    let into = [
        reply_space(&bob.did, &target).map_err(uri_err)?,
        Some(like_space(&bob.did, &a_post).map_err(uri_err)?),
        Some(repost_space(&bob.did, &a_post).map_err(uri_err)?),
        quote_space(&bob.did, &target).map_err(uri_err)?,
    ];
    let placed = into.iter().all(|s| s.as_ref() == Some(&b_space));
    let at_b = |collection: &str, rkey: &str| {
        b_space
            .record(&bob.did, collection, rkey)
            .map_err(|e| e.to_string())
    };
    let (reply_uri, like_uri, repost_uri, quote_uri, feed_post_uri) = (
        at_b(POST, "3mbaaaaaaac23")?,
        at_b(LIKE, "3mbaaaaaaac24")?,
        at_b(REPOST, "3mbaaaaaaac25")?,
        at_b(POST, "3mbaaaaaaac26")?,
        at_b(POST, "3mbaaaaaaac27")?,
    );
    let bobs = [
        (
            &reply_uri,
            json!({ "$type": POST, "text": "lovely", "createdAt": CREATED,
                "reply": { "root": parent, "parent": parent } }),
        ),
        (
            &like_uri,
            json!({ "$type": LIKE, "subject": parent, "createdAt": CREATED }),
        ),
        (
            &repost_uri,
            json!({ "$type": REPOST, "subject": parent, "createdAt": CREATED }),
        ),
        (
            &quote_uri,
            json!({ "$type": POST, "text": "see this", "createdAt": CREATED,
                "embed": { "$type": "app.bsky.embed.record", "record": parent } }),
        ),
        (
            &feed_post_uri,
            json!({ "$type": POST, "text": "for the feed", "createdAt": CREATED,
                "feeds": [{ "uri": feed_uri.to_string(), "cid": feed_cid }] }),
        ),
    ];
    let mut statuses = Vec::new();
    for (uri, rec) in &bobs {
        let r = write(
            pds,
            &b_space,
            &bob,
            uri.collection(),
            uri.rkey(),
            rec.clone(),
        )?;
        statuses.push(r.status);
    }
    // The authors read their own spaces with their own sessions.
    let own_a = pds.get(
        "com.atproto.space.listRecords",
        &[("space", &a_space.to_string()), ("repo", &alice.did)],
        &alice.auth(),
    )?;
    let own_b = pds.get(
        "com.atproto.space.getRecord",
        &[
            ("space", &b_space.to_string()),
            ("repo", &bob.did),
            ("collection", POST),
            ("rkey", reply_uri.rkey()),
        ],
        &bob.auth(),
    )?;
    settle();
    let asked = calls_since(n);
    report.check(
        "community: replies, likes, reposts and quotes of Alice's post go into Bob's own space; the PDS takes them",
        if placed && statuses.iter().all(|s| *s == 200) {
            Ok(format!("{} write(s) in {}", statuses.len(), b_space))
        } else {
            Err(format!("placement {into:?}, statuses {statuses:?}"))
        },
    );
    report.check(
        "community: creating spaces, every write and the authors' own reads ask the app nothing",
        if asked.is_empty() && own_a.status == 200 && own_b.status == 200 {
            Ok("0 checkAccess calls".into())
        } else {
            Err(format!(
                "listRecords {} getRecord {}; calls {asked:?}",
                own_a.status, own_b.status
            ))
        },
    );

    // The app syncs both writers' spaces with no delegation, registering
    // for notifications.
    let n = ncalls();
    let a_sync = app_sync(pds, dir, &a_space, &app_client, true)?;
    let b_sync = app_sync(pds, dir, &b_space, &app_client, true)?;
    let c = calls_since(n);
    let own_client = c.len() == 2
        && c.iter().all(|c| {
            c.repo.is_none()
                && c.client_id.as_deref() == Some(app_client.id.as_str())
                && c.answer == (true, false)
        });
    let bad: Vec<_> = [(&a_space, &a_sync), (&b_space, &b_sync)]
        .into_iter()
        .flat_map(|(s, y)| umbrae_records(s, y))
        .filter_map(|(u, r)| r.err().map(|e| format!("{u}: {e}")))
        .collect();
    let held = umbrae_records(&a_space, &a_sync).len() + umbrae_records(&b_space, &b_sync).len();
    report.check(
        "community: the app syncs both spaces with its attested client and no delegation; every record validates",
        if own_client && bad.is_empty() && held == 7 {
            Ok(format!("{held} record(s); calls {:?}", c.iter().map(|c| c.answer).collect::<Vec<_>>()))
        } else {
            Err(format!("{held} record(s), bad {bad:?}, calls {c:?}"))
        },
    );
    attested_sync(pds, dir, report, &a_space, &app_client, &alice.did);
    let (na, nb) = (notes_for(&a_space), notes_for(&b_space));
    created(
        write(
            pds,
            &a_space,
            &alice,
            POST,
            "3mbaaaaaaac28",
            post("more art"),
        ),
        "alice again",
    )?;
    created(
        write(
            pds,
            &b_space,
            &bob,
            POST,
            "3mbaaaaaaac29",
            post("bob again"),
        ),
        "bob again",
    )?;
    let (na2, nb2) = (wait_notes(&a_space, na), wait_notes(&b_space, nb));
    report.check(
        "community: each author's own write notifies the app's registration",
        if na2 > na && nb2 > nb {
            Ok(format!("alice {na} -> {na2}, bob {nb} -> {nb2}"))
        } else {
            Err(format!("alice {na} -> {na2}, bob {nb} -> {nb2}"))
        },
    );

    // Refusals: no attestation, another client's, a forged one, a replay.
    let n = ncalls();
    let (none, _) = app_authorize(pds, &a_space, None, false)?;
    let (other, _) = app_authorize(pds, &a_space, Some(&other_client.attest(&alice.did)), false)?;
    let c = calls_since(n);
    report.check(
        "community: without an attestation, or with another client's, the app answers nothing",
        match (
            expect_refusal(&none, Some("SpaceNotFound")),
            expect_refusal(&other, Some("SpaceNotFound")),
            c.as_slice(),
        ) {
            (Ok(_), Ok(_), [x, y])
                if x.client_id.is_none()
                    && y.client_id.as_deref() == Some(other_client.id.as_str())
                    && x.answer == (false, false)
                    && y.answer == (false, false) =>
            {
                Ok("SpaceNotFound twice".into())
            }
            (x, y, _) => Err(format!("{x:?} {y:?} {c:?}")),
        },
    );
    let n = ncalls();
    let forged = umbrae_core::tokens::create_client_attestation(
        &app_client.id,
        &alice.did,
        Some(crate::labeler_flow::KID),
        &other_client.signer,
        crate::now(),
    );
    let (f, _) = app_authorize(pds, &a_space, Some(&forged), false)?;
    let att = app_client.attest(&alice.did);
    let (first, _) = app_authorize(pds, &a_space, Some(&att), false)?;
    let before_replay = ncalls();
    let (replay, _) = app_authorize(pds, &a_space, Some(&att), false)?;
    let replay_calls = ncalls() - before_replay;
    let forged_calls = calls_since(n).len();
    report.check(
        "community: a forged attestation and a replayed one are refused before the app is asked",
        match (
            expect_refusal(&f, Some("InvalidClientAttestation")),
            expect_refusal(&replay, Some("InvalidClientAttestation")),
        ) {
            (Ok(_), Ok(_)) if first.status == 200 && replay_calls == 0 && forged_calls == 1 => {
                Ok("InvalidClientAttestation twice; the first use got a credential".into())
            }
            (x, y) => Err(format!(
                "{x:?} {y:?}; first use HTTP {}; calls {forged_calls} {replay_calls}",
                first.status
            )),
        },
    );

    // Rule 4: no member, reader or outsider gets a credential for Alice's
    // space with their own delegation.
    let mut rows = Vec::new();
    for (name, who) in [("bob", &bob), ("dan", &dan), ("carol", &carol)] {
        let n = ncalls();
        let s = refused_as(sync(pds, dir, &a_space, who, None), "SpaceNotFound");
        let c = calls_since(n);
        let asked = c.len() == 1
            && c[0].repo.as_deref() == Some(who.did.as_str())
            && c[0].answer == (false, false);
        rows.push((name, s.is_ok() && asked, format!("{s:?} {c:?}")));
    }
    report.check(
        "community: Bob (writer), Dan (reader) and Carol (outside) get no credential for Alice's space; the app was asked for each and said nothing",
        if rows.iter().all(|r| r.1) {
            Ok("SpaceNotFound for all three".into())
        } else {
            Err(format!("{rows:?}"))
        },
    );

    // Rule 3: a reader's space is never synced.
    let n = ncalls();
    let (r, _) = app_authorize(pds, &d_space, Some(&app_client.attest(&dan.did)), false)?;
    let c = calls_since(n);
    report.check(
        "community: the app can't sync Dan's space: a reader isn't a writer",
        match (expect_refusal(&r, Some("SpaceNotFound")), c.as_slice()) {
            (Ok(s), [x])
                if x.client_id.as_deref() == Some(app_client.id.as_str())
                    && x.answer == (false, false) =>
            {
                Ok(s)
            }
            (e, _) => Err(format!("{e:?} {c:?}")),
        },
    );

    // The app's view.
    let a_state = app_state(&a_space, &a_sync);
    let b_state = app_state(&b_space, &b_sync);
    let d = Some(dan.did.as_str());
    let cl = Some(carol.did.as_str());
    let feed_rec = record(&a_space, &a_sync, &feed_uri);
    let feed_post = record(&b_space, &b_sync, &feed_post_uri);
    let in_feed = match (&feed_rec, &feed_post) {
        (Some(Record::Feed(f)), Some(Record::Post(p))) => {
            can_view_feed_post(
                d,
                &feed_post_uri,
                p,
                &b_state,
                &feed_uri,
                f,
                &a_state,
                &Everyone,
            ) && !can_view_feed_post(
                cl,
                &feed_post_uri,
                p,
                &b_state,
                &feed_uri,
                f,
                &a_state,
                &Everyone,
            )
        }
        _ => false,
    };
    let views = [
        can_view_record(d, &a_post, &a_state, &Everyone),
        !can_view_record(cl, &a_post, &a_state, &Everyone),
        can_view_record(d, &reply_uri, &b_state, &Everyone),
        can_view_record(d, &like_uri, &b_state, &Everyone),
        can_view_record(d, &quote_uri, &b_state, &Everyone),
        referenced_post(d, &a_post, Some(&a_state), &Everyone) == ReferencedPost::Visible,
        can_view_repost(d, &repost_uri, &b_state, &a_post, &a_state, &Everyone),
        !can_view_repost(cl, &repost_uri, &b_state, &a_post, &a_state, &Everyone),
        in_feed,
    ];
    report.check(
        "community: the app shows the thread, the repost and the feed across both spaces to Dan, not to Carol",
        if views.iter().all(|v| *v) {
            Ok(format!("{} decisions", views.len()))
        } else {
            Err(format!("{views:?}"))
        },
    );

    // Bob writes into Alice's space: his PDS may take it, but it never
    // counts.
    let n = ncalls();
    let stray = write(
        pds,
        &a_space,
        &bob,
        POST,
        "3mbaaaaaaac2b",
        post("in alice's space"),
    )?;
    settle();
    let c = calls_since(n);
    let again = app_sync(pds, dir, &a_space, &app_client, true)?;
    let stray_uri = a_space
        .record(&bob.did, POST, "3mbaaaaaaac2b")
        .map_err(|e| e.to_string())?;
    let st = app_state(&a_space, &again);
    report.check(
        "community: Bob writing into Alice's space: the app answers nothing for him, he isn't a writer there, and it never counts",
        if again.writers == [alice.did.clone()]
            && c.iter().any(|c| c.repo.as_deref() == Some(bob.did.as_str()))
            && c.iter().all(|c| c.answer == (false, false))
            && !is_writer(&bob.did, &st)
            && !can_view_record(Some(&alice.did), &stray_uri, &st, &Everyone)
        {
            Ok(format!("write HTTP {}; {} call(s); writers {:?}", stray.status, c.len(), again.writers))
        } else {
            Err(format!("write {}; calls {c:?}; writers {:?}", stray.status, again.writers))
        },
    );

    // Alice shares a mod list with the community: the list, an entry and
    // a picture in her own space. The app syncs them with its attestation
    // and serves the picture; Dan subscribes from his only-me with mute.
    let n = ncalls();
    let (blob, pic) = crate::umbrae_flow::upload_png(pds, &alice, "community")?;
    let list_rkey = "3mbaaaaaaac2g";
    let list_uri = a_space
        .record(&alice.did, LIST, list_rkey)
        .map_err(|e| e.to_string())?;
    let list_cid = created(
        write(
            pds,
            &a_space,
            &alice,
            LIST,
            list_rkey,
            json!({ "$type": LIST, "purpose": "mod", "name": "art spam", "avatar": blob, "createdAt": CREATED }),
        ),
        "alice's list",
    )?;
    created(
        write(
            pds,
            &a_space,
            &alice,
            LISTITEM,
            "3mbaaaaaaac2h",
            json!({ "$type": LISTITEM, "subject": carol.did, "list": list_rkey, "createdAt": CREATED }),
        ),
        "alice's list entry",
    )?;
    let asked = calls_since(n).len();
    let l_sync = app_sync(pds, dir, &a_space, &app_client, false)?;
    let l_state = app_state(&a_space, &l_sync);
    let shared = match record(&a_space, &l_sync, &list_uri) {
        Some(Record::List(l)) => Some(l),
        _ => None,
    };
    let entry = umbrae_records(&a_space, &l_sync).into_iter().any(|(u, r)| {
        matches!(r, Ok(Some(Record::ListItem(i)))
            if u.collection() == LISTITEM && i.subject == carol.did && i.list.as_deref() == Some(list_rkey))
    });
    let pic_get = crate::umbrae_flow::space_blob(pds, &a_space, &alice.did, &pic, &l_sync)?;
    let public = pds.get(
        "com.atproto.sync.getBlob",
        &[("did", &alice.did), ("cid", &pic.to_string())],
        &vec![],
    )?;
    let d_me = only_me_space(&dan.did).map_err(|e| e.to_string())?;
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": SPACE_TYPE, "skey": SELF_RKEY,
            "policy": { "$type": "com.atproto.personalspace.policy" } }),
        &dan.auth(),
    )?
    .ok("createSpace dan's only-me")?;
    let sub_rkey = "3mbaaaaaaac2i";
    created(
        write(
            pds,
            &d_me,
            &dan,
            LIST_SUBSCRIPTION,
            sub_rkey,
            json!({ "$type": LIST_SUBSCRIPTION, "list": { "uri": list_uri.to_string(), "cid": list_cid },
                "action": "mute", "createdAt": CREATED }),
        ),
        "dan's subscription",
    )?;
    let sub_uri = d_me
        .record(&dan.did, LIST_SUBSCRIPTION, sub_rkey)
        .map_err(|e| e.to_string())?;
    let d_me_sync = sync(pds, dir, &d_me, &dan, None)?;
    let sub = match record(&d_me, &d_me_sync, &sub_uri) {
        Some(Record::ListSubscription(s)) => Some(s),
        _ => None,
    };
    let d_me_state = SpaceState::new(d_me.clone(), Some(only_me_policy()));
    report.check(
        "community lists: Alice's mod list, its entry and picture in her space ask the app nothing; the app syncs them, serves the picture (never public), and Dan's subscription applies it as mute",
        match (&shared, &sub, expect_refusal(&public, Some("BlobNotFound"))) {
            (Some(l), Some(s), Ok(p))
                if asked == 0
                    && entry
                    && l.avatar.as_ref().map(|a| a.cid) == Some(pic)
                    && pic_get.status == 200
                    && umbrae_core::cid::Cid::for_raw(&pic_get.body) == pic
                    && can_view_list_subscription(Some(&dan.did), &sub_uri, s, &d_me_state, Some(&l_state), &Everyone)
                    && !can_view_record(Some(&carol.did), &list_uri, &l_state, &Everyone)
                    && list_action(&dan.did, &list_uri, l, [s], false) == Some(ListAction::Mute) =>
            {
                Ok(format!("mute; picture {} bytes; public {p}", pic_get.body.len()))
            }
            (l, s, p) => Err(format!(
                "asked {asked}, entry {entry}, list {l:?}, sub {s:?}, public {p:?}, getBlob HTTP {} {}",
                pic_get.status,
                pic_get.error_name()
            )),
        },
    );

    // Dan, a reader, can't share a list: his PDS takes the write, but the
    // app never syncs his space.
    let dw = write(
        pds,
        &d_space,
        &dan,
        LIST,
        "3mbaaaaaaac2j",
        json!({ "$type": LIST, "purpose": "curate", "name": "dan's", "createdAt": CREATED }),
    )?;
    let n = ncalls();
    let (r, _) = app_authorize(pds, &d_space, Some(&app_client.attest(&dan.did)), false)?;
    let c = calls_since(n);
    report.check(
        "community lists: a reader's list in his own space is never served: the PDS takes it, the app refuses to sync",
        match (expect_refusal(&r, Some("SpaceNotFound")), c.as_slice()) {
            (Ok(s), [x]) if dw.status == 200 && x.answer == (false, false) => {
                Ok(format!("write HTTP 200; {s}"))
            }
            (e, _) => Err(format!("write HTTP {}; {e:?}; calls {c:?}", dw.status)),
        },
    );
    settle();

    // Alice is removed.
    let mut held = Handed::default();
    removed(&mut held, &alice.did);
    let n = ncalls();
    let (r, _) = app_authorize(pds, &a_space, Some(&app_client.attest(&alice.did)), true)?;
    let c = calls_since(n);
    let (na, nb) = (notes_for(&a_space), notes_for(&b_space));
    created(
        write(
            pds,
            &a_space,
            &alice,
            POST,
            "3mbaaaaaaac2c",
            post("after removal"),
        ),
        "alice after removal",
    )?;
    created(
        write(
            pds,
            &b_space,
            &bob,
            POST,
            "3mbaaaaaaac2d",
            post("bob after"),
        ),
        "bob after alice's removal",
    )?;
    let nb2 = wait_notes(&b_space, nb);
    settle();
    let na2 = notes_for(&a_space);
    report.check(
        "community: after Alice's removal the app's reauthorization is refused and its registration withdrawn; Bob's still notifies",
        match expect_refusal(&r, Some("SpaceNotFound")) {
            Ok(s) if c.len() == 1 && c[0].answer == (false, false) && na2 == na && nb2 > nb => {
                Ok(format!("{s}; alice notifications {na} -> {na2}, bob {nb} -> {nb2}"))
            }
            e => Err(format!("{e:?}; calls {c:?}; alice {na} -> {na2}, bob {nb} -> {nb2}")),
        },
    );
    let own = pds
        .get(
            "com.atproto.space.listRecords",
            &[("space", &a_space.to_string()), ("repo", &alice.did)],
            &alice.auth(),
        )?
        .ok("alice's own listRecords")?
        .json();
    let kept = own["records"]
        .as_array()
        .is_some_and(|a| a.iter().any(|r| r["rkey"] == a_post.rkey()));
    // The app's cached copy of Alice's space, with her role as it is now.
    let cached = app_state(&a_space, &a_sync);
    let b_now = app_sync(pds, dir, &b_space, &app_client, false)?;
    let b_state = app_state(&b_space, &b_now);
    let views = [
        !can_view_record(d, &a_post, &cached, &Everyone),
        can_view_record(d, &reply_uri, &b_state, &Everyone),
        referenced_post(d, &a_post, Some(&cached), &Everyone) == ReferencedPost::Unavailable,
        referenced_post(d, &a_post, None, &Everyone) == ReferencedPost::Unavailable,
        !can_view_repost(d, &repost_uri, &b_state, &a_post, &cached, &Everyone),
        can_view_record(d, &repost_uri, &b_state, &Everyone),
    ];
    report.check(
        "community: the app's view drops Alice's post and keeps Bob's reply, under a placeholder; her records stay in her repo",
        if kept && views.iter().all(|v| *v) {
            Ok(format!("{} decisions", views.len()))
        } else {
            Err(format!("kept {kept}, {views:?}"))
        },
    );
    // Her shared list goes with her: Dan's subscription names a list
    // nobody can see, and grants nothing.
    let list_now = app_state(&a_space, &l_sync);
    report.check(
        "community lists: after Alice's removal her list isn't served, and Dan's subscription to it grants nothing",
        match &sub {
            Some(s)
                if !can_view_record(d, &list_uri, &list_now, &Everyone)
                    && !can_view_list_subscription(Some(&dan.did), &sub_uri, s, &d_me_state, Some(&list_now), &Everyone)
                    && can_view_list_subscription(Some(&dan.did), &sub_uri, s, &d_me_state, Some(&l_state), &Everyone) =>
            {
                Ok("not visible; the subscription grants nothing".into())
            }
            other => Err(format!("{other:?}")),
        },
    );

    // Every call to the community's app: iss the authority, for checkAccess.
    let all: Vec<_> = CALLS
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.aud == app())
        .cloned()
        .collect();
    let bad: Vec<_> = all
        .iter()
        .filter(|c| {
            SpaceRef::parse(&c.space)
                .map(|s| s.authority().to_owned())
                .ok()
                != Some(c.iss.clone())
                || c.lxm != CHECK
        })
        .collect();
    let granted = all
        .iter()
        .filter(|c| c.repo.is_some() && c.answer != (false, false))
        .count();
    report.check(
        "community: every checkAccess call carries iss = the space's authority and lxm = checkAccess; none with an account was granted anything",
        if !all.is_empty() && bad.is_empty() && granted == 0 {
            Ok(format!("{} call(s)", all.len()))
        } else {
            Err(format!("bad {bad:?}, granted {granted}"))
        },
    );

    // A lookalike: Eve's space under the community's key, naming the other
    // app, which says yes to everything. Bob replies to her post there, in
    // his own space.
    let e_space = space_of(&eve)?;
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": SPACE_TYPE, "skey": e_space.skey(),
            "policy": { "$type": "com.atproto.managedspace.policy", "managingApp": other_app(), "publishPolicy": true } }),
        &eve.auth(),
    )?
    .ok("createSpace lookalike")?;
    let e_post = e_space
        .record(&eve.did, POST, "3mbaaaaaaac2e")
        .map_err(|e| e.to_string())?;
    let e_cid = created(
        write(
            pds,
            &e_space,
            &eve,
            POST,
            "3mbaaaaaaac2e",
            post("in the lookalike"),
        ),
        "eve's post",
    )?;
    let e_ref = json!({ "uri": e_post.to_string(), "cid": e_cid });
    let into = reply_space(&bob.did, &Target::Hidden(e_post.clone())).map_err(uri_err)?;
    let lr_uri = at_b(POST, "3mbaaaaaaac2f")?;
    created(
        write(
            pds,
            &b_space,
            &bob,
            POST,
            "3mbaaaaaaac2f",
            json!({ "$type": POST, "text": "replying to eve", "createdAt": CREATED,
                "reply": { "root": e_ref, "parent": e_ref } }),
        ),
        "bob's reply to the lookalike",
    )?;
    let n = ncalls();
    let e_sync = app_sync(pds, dir, &e_space, &app_client, false)?;
    let c = calls_since(n);
    let e_state = app_state(&e_space, &e_sync);
    let b_now = app_sync(pds, dir, &b_space, &app_client, false)?;
    let b_state = app_state(&b_space, &b_now);
    let read_it = matches!(record(&e_space, &e_sync, &e_post), Some(Record::Post(_)));
    let reply_ok = matches!(record(&b_space, &b_now, &lr_uri), Some(Record::Post(_)));
    let mut fixed = e_state.clone();
    fixed.policy = Some(managed_policy(&app()));
    let shown = referenced_post(d, &e_post, Some(&e_state), &Everyone);
    report.check(
        "community: a lookalike under the same key, naming another app that says yes: the app reads it, but its policy check fails and Bob's reply to it shows the parent as unavailable",
        if into.as_ref() == Some(&b_space)
            && read_it
            && reply_ok
            && c.iter().all(|c| c.aud == other_app() && c.answer == (true, true))
            && !c.is_empty()
            && check_community_policy(&e_space, &art(), e_state.policy.as_ref().ok_or("no policy")?).is_err()
            && !can_view_record(d, &e_post, &e_state, &Everyone)
            && shown == ReferencedPost::Unavailable
            && can_view_record(d, &lr_uri, &b_state, &Everyone)
            // With the community's own policy, the same copy would show:
            // the policy is what decides.
            && referenced_post(d, &e_post, Some(&fixed), &Everyone) == ReferencedPost::Visible
        {
            Ok(format!("{} call(s), all to the other app; parent {shown:?}", c.len()))
        } else {
            Err(format!(
                "read {read_it} reply {reply_ok} parent {shown:?} policy {:?} calls {c:?}",
                e_state.policy
            ))
        },
    );

    // Dan's profile, limited by allowedApps, for the community audience.
    let p_space = profile_space(&dan.did).map_err(|e| e.to_string())?;
    let member_policy = |apps: Vec<&str>| {
        json!({ "$type": "com.atproto.memberspace.policy", "publicRead": false, "publicWrite": false,
            "allowedApps": apps, "publishPolicy": true, "publishMembers": true })
    };
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": SPACE_TYPE, "skey": p_space.skey(), "policy": member_policy(vec![&serving.id]) }),
        &dan.auth(),
    )?
    .ok("createSpace profile")?;
    let put_profile = |name: &str| {
        pds.post(
            "com.atproto.space.putRecord",
            &json!({ "space": p_space.to_string(), "repo": dan.did, "collection": PROFILE, "rkey": SELF_RKEY,
                "record": { "$type": PROFILE, "displayName": name, "createdAt": CREATED, "audiences": [
                    { "$type": AUDIENCE_COMMUNITY, "community": { "app": app(), "key": KEY } } ] } }),
            &dan.auth(),
        )?
        .ok("putRecord profile")
    };
    put_profile("Dan")?;
    let refused = hand_over(pds, dir, &app_client, &mut held, &dan, &p_space);
    let refused_none = !held.profiles.contains_key(&dan.did);
    let up = pds
        .post(
            "com.atproto.space.updateSpace",
            &json!({ "space": p_space.to_string(), "policy": member_policy(vec![&serving.id, &app_client.id]) }),
            &dan.auth(),
        )?
        .ok("updateSpace allowedApps")
        .map(|r| r.status);
    let accepted = hand_over(pds, dir, &app_client, &mut held, &dan, &p_space);
    let sees = |st: &Handed, v: &str| {
        st.profiles.get(&dan.did).is_some_and(|(state, uri, p)| {
            can_view_profile(Some(v), uri, p, state, &AppAudiences, &Everyone)
        })
    };
    report.check(
        "community: a profile space limited by allowedApps refuses the community app until Dan adds its client ID; then his putDelegations entry is ok and the app holds the profile",
        match (&refused, &up, &accepted) {
            (Ok(DelegationStatus::Refused), Ok(_), Ok(DelegationStatus::Ok))
                if refused_none
                    && held.profile_name(&dan.did).as_deref() == Some("Dan")
                    && sees(&held, &bob.did)
                    && !sees(&held, &carol.did) =>
            {
                Ok("refused, then ok and held; Bob sees it, Carol doesn't".into())
            }
            other => Err(format!("{other:?}; held none after refusal {refused_none}")),
        },
    );

    // Dan is removed: the app drops his profile and won't take it back
    // until he rejoins.
    removed(&mut held, &dan.did);
    let dropped = !held.profiles.contains_key(&dan.did);
    put_profile("Dan again")?;
    let while_out = hand_over(pds, dir, &app_client, &mut held, &dan, &p_space);
    let out_none = !held.profiles.contains_key(&dan.did);
    ROLES.lock().unwrap().insert(dan.did.clone(), Role::Reader);
    let rejoined = hand_over(pds, dir, &app_client, &mut held, &dan, &p_space);
    report.check(
        "community: after Dan's removal the app holds no copy of his profile and his entry is notWanted; after he rejoins and hands it over again, it holds the current one",
        match (&while_out, &rejoined) {
            (Ok(DelegationStatus::NotWanted), Ok(DelegationStatus::Ok))
                if dropped
                    && out_none
                    && held.profile_name(&dan.did).as_deref() == Some("Dan again")
                    && sees(&held, &bob.did) =>
            {
                Ok("dropped; notWanted while out; then \"Dan again\"".into())
            }
            other => Err(format!("dropped {dropped} out {out_none} {other:?}")),
        },
    );

    // Bob, a writer, makes two feed generators in his space: one naming the
    // community's app, one naming another service. The app syncs them with
    // its own attestation; both validate, and only the first may answer.
    let n = ncalls();
    let (g_ok, g_other) = ("3mbaaaaaaac2m", "3mbaaaaaaac2n");
    for (k, service) in [(g_ok, app()), (g_other, other_app())] {
        created(
            write(
                pds,
                &b_space,
                &bob,
                FEED_GENERATOR,
                k,
                json!({ "$type": FEED_GENERATOR, "service": service, "displayName": "Bob's picks", "createdAt": CREATED }),
            ),
            "bob's generator",
        )?;
    }
    let asked = calls_since(n).len();
    let g_sync = app_sync(pds, dir, &b_space, &app_client, false)?;
    let g_state = app_state(&b_space, &g_sync);
    let gen_at = |k: &str| {
        b_space
            .record(&bob.did, FEED_GENERATOR, k)
            .ok()
            .and_then(|u| record(&b_space, &g_sync, &u))
    };
    let verdict = |k: &str| match gen_at(k) {
        Some(Record::FeedGenerator(g)) => Some(generator_service_ok(&g, &g_state)),
        _ => None,
    };
    report.check(
        "community: two feed generators in Bob's space, written without asking the app; the app syncs both with its attestation and both validate; generator_service_ok takes the one naming the community's app and refuses the one naming another service",
        match (verdict(g_ok), verdict(g_other)) {
            (Some(true), Some(false)) if asked == 0 => Ok("app: yes; other: no".into()),
            other => Err(format!("{other:?}; checkAccess asked {asked}")),
        },
    );

    // Bob blocks Dan in hidden mode and hands the app his block space with
    // putDelegations; Carol, outside, can't. The app folds the list into
    // its blocks, so Dan stops seeing Bob's reply; once Bob deletes his
    // block space and withdraws it, the app drops the list, and Dan sees
    // it again.
    let bl_space = blocks_space(&bob.did).map_err(|e| e.to_string())?;
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": SPACE_TYPE, "skey": bl_space.skey(),
            "policy": { "$type": "com.atproto.personalspace.policy" } }),
        &bob.auth(),
    )?
    .ok("createSpace bob's blocks")?;
    pds.post(
        "com.atproto.space.putRecord",
        &json!({ "space": bl_space.to_string(), "repo": bob.did, "collection": BSKY_BLOCK,
            "rkey": "3mbaaaaaaac2k", "record": { "$type": BSKY_BLOCK, "subject": dan.did, "createdAt": CREATED } }),
        &bob.auth(),
    )?
    .ok("putRecord bob's block")?;
    let mut handed = Handed::default();
    let n = ncalls();
    let bob_reg = hand_over(pds, dir, &app_client, &mut handed, &bob, &bl_space);
    let c = calls_since(n);
    let carol_bl = blocks_space(&carol.did).map_err(|e| e.to_string())?;
    let (carol_reg, _) = put_delegations(
        pds,
        dir,
        &app_client,
        &mut handed,
        &carol,
        &[hand(&carol_bl, "unused")],
        false,
    );
    let b_now = app_state(&b_space, &app_sync(pds, dir, &b_space, &app_client, false)?);
    let dan_sees = |lists: &BlockLists| can_view_record(d, &lr_uri, &b_now, &Folded(lists));
    let blocked_out = !dan_sees(&handed.lists);
    let eve_sees = can_view_record(Some(&eve.did), &lr_uri, &b_now, &Folded(&handed.lists));
    // Referred to, Bob's reply is the block notice for Dan, as a public
    // block's would be, the block counting both ways; Eve sees the post.
    let shown_as = |v: &str, lists: &BlockLists| {
        referenced_post(Some(v), &lr_uri, Some(&b_now), &Folded(lists))
    };
    let dan_notice = shown_as(&dan.did, &handed.lists);
    let eve_ref = shown_as(&eve.did, &handed.lists);
    let both_ways = Folded(&handed.lists).blocked(&dan.did, &bob.did) == Tri::Yes;
    let n_blocks = handed.lists.get(&bob.did).map(|s| s.len());
    pds.post(
        "com.atproto.space.deleteSpace",
        &json!({ "space": bl_space.to_string() }),
        &bob.auth(),
    )?
    .ok("deleteSpace bob's blocks")?;
    let (gone, _) = put_delegations(
        pds,
        dir,
        &app_client,
        &mut handed,
        &bob,
        &[withdraw(&bl_space)],
        false,
    );
    let lists = &handed.lists;
    report.check(
        "community: putDelegations with Bob's block space: the app syncs it with his token and its attestation, asking checkAccess nothing; Dan, hidden-blocked, no longer sees Bob's reply while Eve does, and where it's referred to Dan gets the block notice and Eve the post; Carol, not a member, gets notWanted; after Bob deletes the space and withdraws it, the app drops the list, and Dan sees it again",
        match (&bob_reg, carol_reg.as_slice(), gone.as_slice()) {
            (Ok(DelegationStatus::Ok), [DelegationStatus::NotWanted], [DelegationStatus::Withdrawn])
                if n_blocks == Some(1)
                    && c.is_empty()
                    && blocked_out
                    && eve_sees
                    && dan_notice == ReferencedPost::Blocked
                    && eve_ref == ReferencedPost::Visible
                    && both_ways
                    && !lists.contains_key(&bob.did)
                    && dan_sees(lists)
                    && shown_as(&dan.did, lists) == ReferencedPost::Visible =>
            {
                Ok("1 block held, then dropped".into())
            }
            other => Err(format!("{other:?}; blocks {n_blocks:?}; calls {c:?}; blocked out {blocked_out}; eve {eve_sees}; dan notice {dan_notice:?}; eve ref {eve_ref:?}; lists {lists:?}")),
        },
    );

    // The app is down: no credential, rather than one by default.
    DOWN.store(true, Ordering::SeqCst);
    let n = ncalls();
    let down = app_authorize(pds, &b_space, Some(&app_client.attest(&bob.did)), false);
    let c = calls_since(n);
    DOWN.store(false, Ordering::SeqCst);
    report.check(
        "community: with the app down, the PDS fails closed",
        match down {
            Ok((r, _)) if r.status != 200 && !c.is_empty() => Ok(format!(
                "HTTP {} {}; the app was asked {} time(s)",
                r.status,
                r.error_name(),
                c.len()
            )),
            Ok((r, _)) => Err(format!("HTTP {}; calls {c:?}", r.status)),
            Err(e) => Err(e),
        },
    );

    // The ban in a community: Bob writes, straight to the PDS, a hidden
    // reply to Carol's public post into his community space. The PDS takes
    // it; the app's sync drops it, so nothing serves or counts it, and it
    // notifies nobody. Its twin, a quote of the same post, validates.
    let public = format!("at://{}/app.bsky.feed.post/3mbaaaaaaacxz", carol.did);
    let public_ref = json!({ "uri": public, "cid": umbrae_core::cid::Cid::for_drisl(b"carol's public post").to_string() });
    let banned = write(
        pds,
        &b_space,
        &bob,
        POST,
        "3mbaaaaaaacxa",
        json!({ "$type": POST, "text": "to Carol", "createdAt": CREATED,
            "reply": { "root": public_ref, "parent": public_ref } }),
    )?;
    let twin = write(
        pds,
        &b_space,
        &bob,
        POST,
        "3mbaaaaaaacxb",
        json!({ "$type": POST, "text": "quoting Carol", "createdAt": CREATED,
            "embed": { "$type": "app.bsky.embed.record", "record": public_ref } }),
    )?;
    let ban_sync = app_sync(pds, dir, &b_space, &app_client, false)?;
    let ban_records = umbrae_records(&b_space, &ban_sync);
    let verdict_of = |rkey: &str| {
        b_space.record(&bob.did, POST, rkey).ok().and_then(|u| {
            ban_records
                .iter()
                .find(|(x, _)| *x == u)
                .map(|(_, v)| v.clone())
        })
    };
    let (dropped, quoted) = (verdict_of("3mbaaaaaaacxa"), verdict_of("3mbaaaaaaacxb"));
    let banned_targets = b_space
        .record(&bob.did, POST, "3mbaaaaaaacxa")
        .ok()
        .and_then(|u| {
            ban_sync.repos.get(&bob.did).and_then(|rs| {
                rs.iter()
                    .find(|r| r.collection == POST && r.rkey == "3mbaaaaaaacxa")
                    .map(|r| umbrae::notification::space_notify_targets(&u, &r.value, None))
            })
        })
        .unwrap_or_default();
    report.check(
        "the ban in a community: Bob's hidden reply to a public post, written straight to the PDS, is accepted there and dropped at the community app's sync, notifying nobody; its twin quote validates",
        match (&dropped, &quoted) {
            (Some(Err(e)), Some(Ok(Some(Record::Post(p)))))
                if banned.status == 200
                    && twin.status == 200
                    && e.contains("can't reply to a public one")
                    && p.quote.is_some()
                    && banned_targets.is_empty() =>
            {
                Ok("reply dropped; quote kept".into())
            }
            other => Err(format!("write HTTP {} / {}; {other:?}", banned.status, twin.status)),
        },
    );

    handoff(
        pds,
        dir,
        report,
        &app_client,
        [&alice, &bob, &dan, &carol],
        &a_space,
        &a_post,
        &p_space,
    )
}

/// The delegation handoff, `tools.umbrae.space.putDelegations`, at the
/// stand-in app against the PDS: Alice hands over her block space (Dan in
/// it), Dan his profile, and Bob a group of Alice's as a member.
#[allow(clippy::too_many_arguments)]
fn handoff(
    pds: &Pds,
    dir: &crate::plc::Directory,
    report: &mut Report,
    app_client: &Client,
    [alice, bob, dan, carol]: [&Account; 4],
    a_space: &SpaceRef,
    a_post: &SpaceRecordUri,
    p_space: &SpaceRef,
) -> Result<(), String> {
    // Alice, removed earlier, is a writer again: her post shows again.
    ROLES
        .lock()
        .unwrap()
        .insert(alice.did.clone(), Role::Writer);
    let bl = blocks_space(&alice.did).map_err(|e| e.to_string())?;
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": SPACE_TYPE, "skey": bl.skey(),
            "policy": { "$type": "com.atproto.personalspace.policy" } }),
        &alice.auth(),
    )?
    .ok("createSpace alice's blocks")?;
    pds.post(
        "com.atproto.space.putRecord",
        &json!({ "space": bl.to_string(), "repo": alice.did, "collection": BSKY_BLOCK,
            "rkey": "3mbaaaaaaac3k", "record": { "$type": BSKY_BLOCK, "subject": dan.did, "createdAt": CREATED } }),
        &alice.auth(),
    )?
    .ok("putRecord alice's block")?;
    let a_state = app_state(a_space, &app_sync(pds, dir, a_space, app_client, false)?);
    let dan_sees =
        |st: &Handed| can_view_record(Some(&dan.did), a_post, &a_state, &Folded(&st.lists));
    let mut st = Handed::default();
    let mint = |space: &SpaceRef, who: &Account| delegation(pds, &space.to_string(), who);

    // Alice: her block space, the same entry twice, and her community
    // space, which the app reads with its own attestation. Carol, not a
    // member, can't hand over hers.
    let t1 = mint(&bl, alice)?;
    let (r1, _) = put_delegations(
        pds,
        dir,
        app_client,
        &mut st,
        alice,
        &[hand(&bl, &t1), withdraw(&bl), hand(a_space, "unused")],
        false,
    );
    let blocked_now = !dan_sees(&st);
    let carol_bl = blocks_space(&carol.did).map_err(|e| e.to_string())?;
    let (rc, _) = put_delegations(
        pds,
        dir,
        app_client,
        &mut st,
        carol,
        &[hand(&carol_bl, "unused")],
        false,
    );
    report.check(
        "handoff: Alice hands the community app her block space: ok, synced before the answer, so Dan, hidden-blocked, no longer sees her post; a second entry for the space folds; her community space is notWanted; Carol, not a member, gets notWanted",
        match (r1.as_slice(), rc.as_slice()) {
            ([DelegationStatus::Ok, DelegationStatus::NotWanted], [DelegationStatus::NotWanted])
                if blocked_now && st.lists.get(&alice.did).is_some_and(|s| s.contains(&dan.did)) =>
            {
                Ok("ok, notWanted; notWanted".into())
            }
            other => Err(format!("{other:?}; blocked {blocked_now}; lists {:?}", st.lists)),
        },
    );

    // Dan, a reader, hands over his profile.
    let tp = mint(p_space, dan)?;
    let (rd, dan_wanted) = put_delegations(
        pds,
        dir,
        app_client,
        &mut st,
        dan,
        &[hand(p_space, &tp)],
        false,
    );
    report.check(
        "handoff: Dan, a reader, hands over his profile, limited by allowedApps to the app's client: ok, synced before the answer",
        match (rd.as_slice(), st.profile_name(&dan.did)) {
            ([DelegationStatus::Ok], Some(name)) if name == "Dan again" => Ok(format!("{name:?}")),
            other => Err(format!("{other:?}")),
        },
    );

    // The same token again: the host refuses it, and the app keeps the list.
    let (r2, alice_wanted) = put_delegations(
        pds,
        dir,
        app_client,
        &mut st,
        alice,
        &[hand(&bl, &t1)],
        false,
    );
    report.check(
        "handoff: Alice's spent token again is refused, and the block list the app holds is untouched: Dan stays blocked",
        match r2.as_slice() {
            [DelegationStatus::Refused] if !dan_sees(&st) && st.held.contains_key(&bl.to_string()) => {
                Ok("refused; still held".into())
            }
            other => Err(format!("{other:?}; held {:?}", st.held.keys().collect::<Vec<_>>())),
        },
    );
    let a_profile = profile_space(&alice.did).map_err(|e| e.to_string())?;
    report.check(
        "handoff: wanted names the caller's own held spaces that are due, and nothing else: Alice's block space to her, Dan's profile to him; never Alice's profile space, which she never created",
        if alice_wanted == [bl.to_string()]
            && dan_wanted == [p_space.to_string()]
            && !alice_wanted.contains(&a_profile.to_string())
        {
            Ok(format!("alice {alice_wanted:?}; dan {dan_wanted:?}"))
        } else {
            Err(format!("alice {alice_wanted:?}; dan {dan_wanted:?}"))
        },
    );

    // Withdraws: Dan can't withdraw Alice's space; Alice can, and Dan sees
    // her post again. A second withdraw, with nothing held, is still done.
    let (rw_dan, _) = put_delegations(pds, dir, app_client, &mut st, dan, &[withdraw(&bl)], false);
    let still = !dan_sees(&st);
    let (rw, _) = put_delegations(
        pds,
        dir,
        app_client,
        &mut st,
        alice,
        &[withdraw(&bl)],
        false,
    );
    let (rw2, after) = put_delegations(
        pds,
        dir,
        app_client,
        &mut st,
        alice,
        &[withdraw(&bl)],
        false,
    );
    report.check(
        "handoff: Dan's withdraw of Alice's block space is invalid and changes nothing; Alice's is withdrawn and drops the list, so Dan sees her post again; withdrawing again is still withdrawn, and wanted no longer names it",
        match (rw_dan.as_slice(), rw.as_slice(), rw2.as_slice()) {
            ([DelegationStatus::Invalid], [DelegationStatus::Withdrawn], [DelegationStatus::Withdrawn])
                if still && dan_sees(&st) && !st.lists.contains_key(&alice.did) && after.is_empty() =>
            {
                Ok("invalid; withdrawn; withdrawn".into())
            }
            other => Err(format!("{other:?}; still {still}; sees {}; wanted {after:?}", dan_sees(&st))),
        },
    );

    // A group of Alice's with Bob as a member. As a serving app the stand-in
    // takes Bob's token for it; Carol, not a member, gets nothing held; a
    // community app doesn't take groups at all.
    let group = group_space(&alice.did, "3mbbbbbbbbc32").map_err(|e| e.to_string())?;
    create_space(
        pds,
        alice,
        &group,
        group_policy_json(),
        "createSpace handoff group",
    )?;
    pds.post(
        "com.atproto.memberspace.putMembers",
        &json!({ "space": group.to_string(), "members": [{ "did": bob.did, "read": true, "write": true }] }),
        &alice.auth(),
    )?
    .ok("putMembers handoff group")?;
    let tb = mint(&group, bob)?;
    let (rcomm, _) = put_delegations(
        pds,
        dir,
        app_client,
        &mut st,
        bob,
        &[hand(&group, &tb)],
        false,
    );
    let (rb, _) = put_delegations(
        pds,
        dir,
        app_client,
        &mut st,
        bob,
        &[hand(&group, &tb)],
        true,
    );
    let held_by_bob = st.held.contains_key(&group.to_string());
    let mut sg = Handed::default();
    let carol_token = mint(&group, carol);
    let minted = carol_token.is_ok();
    let tc = carol_token.unwrap_or_else(|_| "not-a-token".into());
    let (rcar, _) = put_delegations(
        pds,
        dir,
        app_client,
        &mut sg,
        carol,
        &[hand(&group, &tc)],
        true,
    );
    report.check(
        "handoff: Bob's token for Alice's group, as a member: a community app answers notWanted, a serving app ok; Carol, not a member, is invalid or refused and nothing is held for her",
        match (rcomm.as_slice(), rb.as_slice(), rcar.as_slice()) {
            ([DelegationStatus::NotWanted], [DelegationStatus::Ok], [c])
                if held_by_bob
                    && matches!(c, DelegationStatus::Invalid | DelegationStatus::Refused)
                    && sg.held.is_empty() =>
            {
                Ok(format!("notWanted; ok; carol {c} (token minted: {minted})"))
            }
            other => Err(format!("{other:?}; held {held_by_bob}; carol minted {minted}")),
        },
    );
    Ok(())
}
