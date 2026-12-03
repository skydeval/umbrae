//! The app mode (`APP_IMPL=locus`): the PDS under test is also the Umbrae
//! app, at `APP_REF` (`did:web:pds.interop.test#umbrae_app`), and the
//! harness is a real client calling it over XRPC: through each account's
//! own PDS session with `atproto-proxy` set to the app, and with service
//! auth minted by `com.atproto.server.getServiceAuth` where a check needs
//! one. Every check asserts the lexicon's answer, so a failure says what to
//! fix: the method, the inputs, what the lexicon wants and what came back.
//!
//! The scenarios are `community_flow`'s and `private_flow`'s, read through
//! the app instead of an in-process stand-in: membership (open, request,
//! invite, leave, remove, cancelInvitation), `registerSpace`, the reading
//! methods, `tools.umbrae.space.putDelegations` for profiles and blocks,
//! the 0.11.0 reply ban, notifications, `checkAccess` rules 1-5 and 4a,
//! and a private account from `register` to `unregister`.
//!
//! The harness also serves the AppView stub the app reads the public graph
//! from: `app.bsky.graph.getRelationships`, answered from a relationship
//! table each scenario sets ([`FOLLOWS`], [`BLOCKS`]), under
//! `did:web:CLIENT_HOST` at `https://CLIENT_HOST`. Communities and members
//! are set up with the node's admin CLI, through request files the run's
//! script executes ([`admin`]).

use crate::labeler_flow::Client;
use crate::umbrae_flow::{create_space, delegation, space_put, sync};
use crate::{create_account, Account, Headers, Pds, Report, Resp};
use base64::Engine as _;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use umbrae::private::{datetime_ms, parse_datetime_ms};
use umbrae::space::{blocks_space, community_space, private_space, profile_space};
use umbrae::PRIVATE_SPACE_TYPE;
use umbrae_core::uri::SpaceRef;
use umbrae_lexicons::{
    CommunityRef, AUDIENCE_COMMUNITY, BSKY_BLOCK, BSKY_POST, FEED, LIKE, POST, PRIVATE_APPROVAL,
    PRIVATE_DECLARATION, PRIVATE_RULES, PRIVATE_RULE_APPROVED_FOLLOWERS, PRIVATE_RULE_FOLLOWING,
    PRIVATE_RULE_LIST, PRIVATE_RULE_MUTUALS, PROFILE, REPOST, SELF_RKEY, SPACE_LABEL,
};

const CREATED: &str = "2025-01-27T12:00:00.000Z";
const CHECK: &str = "com.atproto.managedspace.checkAccess";
const STUB_BIND: &str = "0.0.0.0:2583";
const POST_VIEW: &str = "tools.umbrae.community.defs#postView";
const EMBEDDED: &str = "tools.umbrae.community.defs#embeddedPost";
const BLOCKED: &str = "tools.umbrae.community.defs#blockedPost";
const RECORD: &str = "tools.umbrae.private.getRecords#record";
const NOT_FOUND: &str = "tools.umbrae.private.getRecords#notFound";

/// Public follows, `(follower, followee)`, as the AppView stub answers them.
static FOLLOWS: Mutex<BTreeSet<(String, String)>> = Mutex::new(BTreeSet::new());
/// Public blocks, `(blocker, blocked)`.
static BLOCKS: Mutex<BTreeSet<(String, String)>> = Mutex::new(BTreeSet::new());
static STUB_CALLS: AtomicUsize = AtomicUsize::new(0);
/// Anything else the app asked the stub for.
static STUB_OTHER: Mutex<Vec<String>> = Mutex::new(Vec::new());
static ADMIN_N: AtomicUsize = AtomicUsize::new(0);
static RK: AtomicU32 = AtomicU32::new(1024);

// ---------------------------------------------------------------- plumbing

/// A fresh TID-shaped record key.
fn rk() -> String {
    const C: &[u8] = b"234567abcdefghijklmnopqrstuvwxyz";
    let mut n = RK.fetch_add(1, Ordering::SeqCst);
    let mut tail = [0u8; 4];
    for t in tail.iter_mut().rev() {
        *t = C[(n % 32) as usize];
        n /= 32;
    }
    format!("3mbaaaaaa{}", String::from_utf8_lossy(&tail))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn info(what: &str) {
    println!("[INFO] {what}");
}

/// Run `aurora-locus ARGS` in the PDS container, through the request
/// directory the run's script watches; its output, or an error with the
/// exit status.
fn admin(args: &[&str]) -> Result<String, String> {
    let dir = std::env::var("ADMIN_DIR").map_err(|_| "ADMIN_DIR is not set".to_owned())?;
    let n = ADMIN_N.fetch_add(1, Ordering::SeqCst);
    let mut body = String::new();
    for a in args {
        body.push_str(a);
        body.push('\n');
    }
    let tmp = format!("{dir}/{n}.tmp");
    std::fs::write(&tmp, body).map_err(|e| format!("admin request: {e}"))?;
    std::fs::rename(&tmp, format!("{dir}/{n}.req")).map_err(|e| format!("admin request: {e}"))?;
    for _ in 0..1200 {
        if let Ok(st) = std::fs::read_to_string(format!("{dir}/{n}.status")) {
            let out = std::fs::read_to_string(format!("{dir}/{n}.out")).unwrap_or_default();
            return if st.trim() == "0" {
                Ok(out)
            } else {
                Err(format!(
                    "aurora-locus {}: exit {}: {}",
                    args.join(" "),
                    st.trim(),
                    out.trim()
                ))
            };
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(format!(
        "aurora-locus {}: no answer in 120 s (is the run's admin loop up?)",
        args.join(" ")
    ))
}

fn client_host() -> String {
    std::env::var("CLIENT_HOST").unwrap_or_else(|_| "client.interop.test".into())
}

/// The lookalike's managing app, at the client host: it says yes to every
/// `checkAccess`, as `community_flow`'s does.
fn lookalike_app() -> String {
    format!("did:web:{}#umbrae_app", client_host())
}

static LOOKALIKE_CALLS: AtomicUsize = AtomicUsize::new(0);

/// The AppView stub's answer to one request, or the lookalike app's.
fn stub_answer(url: &str) -> (u16, Value) {
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    if path == format!("/xrpc/{CHECK}") {
        LOOKALIKE_CALLS.fetch_add(1, Ordering::SeqCst);
        return (200, json!({ "read": true, "write": true }));
    }
    if path != "/xrpc/app.bsky.graph.getRelationships" {
        STUB_OTHER.lock().unwrap().push(url.to_owned());
        return (
            501,
            json!({ "error": "MethodNotImplemented", "message": "the interop AppView stub answers getRelationships only" }),
        );
    }
    STUB_CALLS.fetch_add(1, Ordering::SeqCst);
    let mut actor = None;
    let mut others: Vec<String> = Vec::new();
    for kv in query.split('&') {
        let Some((k, v)) = kv.split_once('=') else {
            continue;
        };
        let v = crate::plc::percent_decode(v);
        match k {
            "actor" => actor = Some(v),
            "others" | "others%5B%5D" | "others[]" => {
                others.extend(v.split(',').filter(|s| !s.is_empty()).map(str::to_owned))
            }
            _ => {}
        }
    }
    let Some(actor) = actor else {
        return (
            400,
            json!({ "error": "InvalidRequest", "message": "actor is required" }),
        );
    };
    let follows = FOLLOWS.lock().unwrap();
    let blocks = BLOCKS.lock().unwrap();
    let pair = |a: &str, b: &str| (a.to_owned(), b.to_owned());
    let rels: Vec<Value> = others
        .iter()
        .map(|y| {
            let mut r = json!({ "$type": "app.bsky.graph.defs#relationship", "did": y });
            if follows.contains(&pair(&actor, y)) {
                r["following"] = json!(format!("at://{actor}/app.bsky.graph.follow/3mbstubfollw2"));
            }
            if follows.contains(&pair(y, &actor)) {
                r["followedBy"] = json!(format!("at://{y}/app.bsky.graph.follow/3mbstubfollw2"));
            }
            if blocks.contains(&pair(&actor, y)) {
                r["blocking"] = json!(format!("at://{actor}/app.bsky.graph.block/3mbstubblock2"));
            }
            if blocks.contains(&pair(y, &actor)) {
                r["blockedBy"] = json!(format!("at://{y}/app.bsky.graph.block/3mbstubblock2"));
            }
            r
        })
        .collect();
    (200, json!({ "actor": actor, "relationships": rels }))
}

fn serve_stub() {
    let server =
        tiny_http::Server::http(STUB_BIND).unwrap_or_else(|e| panic!("bind {STUB_BIND}: {e}"));
    std::thread::spawn(move || {
        for req in server.incoming_requests() {
            let (status, body) = stub_answer(req.url());
            let header =
                tiny_http::Header::from_bytes(&b"content-type"[..], &b"application/json"[..])
                    .unwrap();
            let _ = req.respond(
                tiny_http::Response::from_string(body.to_string())
                    .with_status_code(status)
                    .with_header(header),
            );
        }
    });
}

/// The stub's did:web document, served by the client host's static server:
/// the AppView stub and the lookalike app.
fn publish_stub_did() -> Result<String, String> {
    let host = client_host();
    let client_dir = std::env::var("CLIENT_DIR").unwrap_or_else(|_| "/client".into());
    let did = format!("did:web:{host}");
    let doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "service": [
            { "id": "#bsky_appview", "type": "BskyAppView", "serviceEndpoint": format!("https://{host}") },
            { "id": "#umbrae_app", "type": "UmbraeApp", "serviceEndpoint": format!("https://{host}") },
        ],
    });
    std::fs::create_dir_all(format!("{client_dir}/.well-known"))
        .map_err(|e| format!("stub did document: {e}"))?;
    std::fs::write(
        format!("{client_dir}/.well-known/did.json"),
        doc.to_string(),
    )
    .map_err(|e| format!("stub did document: {e}"))?;
    Ok(did)
}

/// A client's calls to the app.
struct Cx<'a> {
    pds: &'a Pds,
    /// The app's service ref, `did#umbrae_app`.
    app: String,
}

impl Cx<'_> {
    fn did(&self) -> &str {
        self.app.split('#').next().unwrap_or_default()
    }

    fn proxied(&self, who: &Account) -> Headers {
        let mut h = who.auth();
        h.push(("atproto-proxy", self.app.clone()));
        h
    }

    /// A query through `who`'s PDS session.
    fn q(&self, who: &Account, nsid: &str, params: &[(&str, &str)]) -> Result<Resp, String> {
        self.pds.get(nsid, params, &self.proxied(who))
    }

    /// A procedure through `who`'s PDS session.
    fn p(&self, who: &Account, nsid: &str, body: Value) -> Result<Resp, String> {
        self.pds.post(nsid, &body, &self.proxied(who))
    }

    fn cref(&self, key: &str) -> Result<CommunityRef, String> {
        CommunityRef::new(&self.app, key)
            .ok()
            .ok_or_else(|| format!("community ref {} {key}", self.app))
    }

    /// A service-auth token minted by `who`'s PDS.
    fn service_auth(&self, who: &Account, aud: &str, lxm: &str) -> Result<String, String> {
        let r = self.pds.get(
            "com.atproto.server.getServiceAuth",
            &[("aud", aud), ("lxm", lxm)],
            &who.auth(),
        )?;
        if r.status != 200 {
            return Err(format!("getServiceAuth aud {aud} lxm {lxm}: {}", show(&r)));
        }
        Ok(s(&r.json()["token"]).to_owned())
    }

    /// A query to the app directly, with a service-auth token.
    fn direct(&self, token: &str, nsid: &str, params: &[(&str, &str)]) -> Result<Resp, String> {
        self.pds.get(
            nsid,
            params,
            &vec![("Authorization", format!("Bearer {token}"))],
        )
    }

    fn notes(&self, who: &Account, reasons: &[&str]) -> Result<Resp, String> {
        let params: Vec<(&str, &str)> = reasons.iter().map(|r| ("reasons", *r)).collect();
        self.q(who, "tools.umbrae.notification.listNotifications", &params)
    }

    fn get_records(&self, who: &Account, nsid: &str, uris: &[&str]) -> Result<Resp, String> {
        let params: Vec<(&str, &str)> = uris.iter().map(|u| ("uris", *u)).collect();
        self.q(who, nsid, &params)
    }

    fn put_delegations(&self, who: &Account, entries: Vec<Value>) -> Result<Resp, String> {
        self.p(
            who,
            "tools.umbrae.space.putDelegations",
            json!({ "delegations": entries }),
        )
    }
}

fn show(r: &Resp) -> String {
    let body: String = String::from_utf8_lossy(&r.body).chars().take(700).collect();
    format!("HTTP {} {body}", r.status)
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn arr(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}

/// `Ok(want)` when `cond`, else `Err("want; got: got")`.
fn want(cond: bool, want: &str, got: String) -> Result<String, String> {
    if cond {
        Ok(want.to_owned())
    } else {
        Err(format!("wanted {want}; got {got}"))
    }
}

/// The error `name`, never a 200.
fn err_is(r: &Resp, name: &str) -> Result<String, String> {
    want(
        r.status != 200 && r.error_name() == name,
        &format!("error {name}"),
        show(r),
    )
}

/// [`err_is`], naming whose call it was.
fn err_for(who: &str, r: &Resp, name: &str) -> Result<String, String> {
    want(
        r.status != 200 && r.error_name() == name,
        &format!("{who}: error {name}"),
        show(r),
    )
}

/// Every part's verdict: `Ok` only if all are.
fn all(parts: Vec<Result<String, String>>) -> Result<String, String> {
    let (oks, errs): (Vec<_>, Vec<_>) = parts.into_iter().partition(|p| p.is_ok());
    if errs.is_empty() {
        Ok(oks
            .into_iter()
            .map(|p| p.unwrap_or_default())
            .collect::<Vec<_>>()
            .join("; "))
    } else {
        Err(errs
            .into_iter()
            .map(|p| p.err().unwrap_or_default())
            .collect::<Vec<_>>()
            .join(" | "))
    }
}

/// Ask until `ok` holds, for up to 20 s: the last answer.
fn until(
    mut get: impl FnMut() -> Result<Resp, String>,
    ok: impl Fn(&Resp) -> bool,
) -> Result<Resp, String> {
    let mut r = get()?;
    for _ in 0..40 {
        if ok(&r) {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
        r = get()?;
    }
    Ok(r)
}

/// The keys of a timeline: a post's URI, or `repost URI` for a repost.
fn keys(v: &Value) -> Vec<String> {
    arr(&v["items"])
        .iter()
        .map(|i| match i.get("reason").filter(|r| !r.is_null()) {
            Some(r) => format!("repost {}", s(&r["record"]["uri"])),
            None => s(&i["post"]["record"]["uri"]).to_owned(),
        })
        .collect()
}

/// The URIs in a list of records, views or notifications: the item's own
/// `uri`, or its `record.uri` for a postView.
fn rec_uris(v: &Value) -> Vec<String> {
    arr(v)
        .iter()
        .map(|r| match r["uri"].as_str() {
            Some(u) => u.to_owned(),
            None => s(&r["record"]["uri"]).to_owned(),
        })
        .collect()
}

fn types(v: &Value) -> Vec<String> {
    arr(v).iter().map(|r| s(&r["$type"]).to_owned()).collect()
}

/// Whether the items' `sortAt` never rises.
fn descending(v: &Value) -> bool {
    let at: Vec<i64> = arr(&v["items"])
        .iter()
        .map(|i| parse_datetime_ms(s(&i["sortAt"])).unwrap_or(i64::MIN))
        .collect();
    at.windows(2).all(|w| w[0] >= w[1]) && !at.contains(&i64::MIN)
}

fn item_for<'v>(v: &'v Value, uri: &str) -> Option<&'v Value> {
    v["items"].as_array().and_then(|a| {
        a.iter().find(|i| {
            i.get("reason").is_none_or(Value::is_null) && i["post"]["record"]["uri"] == uri
        })
    })
}

/// Write a record into `space`, in `who`'s repo: its URI and strong ref.
fn put(
    pds: &Pds,
    space: &SpaceRef,
    who: &Account,
    collection: &str,
    record: Value,
) -> Result<(String, Value), String> {
    let rkey = rk();
    let r = pds
        .post(
            "com.atproto.space.createRecord",
            &json!({ "space": space.to_string(), "repo": who.did, "collection": collection,
                "rkey": rkey, "record": record }),
            &who.auth(),
        )?
        .ok(&format!("createRecord {collection} in {space}"))?;
    let uri = space
        .record(&who.did, collection, &rkey)
        .map_err(|e| e.to_string())?
        .to_string();
    let cid = s(&r.json()["cid"]).to_owned();
    Ok((uri.clone(), json!({ "uri": uri, "cid": cid })))
}

/// The same write, its answer kept: for writes that may be refused.
fn try_put(
    pds: &Pds,
    space: &SpaceRef,
    who: &Account,
    collection: &str,
    record: Value,
) -> Result<(String, Resp), String> {
    let rkey = rk();
    let r = pds.post(
        "com.atproto.space.createRecord",
        &json!({ "space": space.to_string(), "repo": who.did, "collection": collection,
            "rkey": rkey, "record": record }),
        &who.auth(),
    )?;
    let uri = space
        .record(&who.did, collection, &rkey)
        .map_err(|e| e.to_string())?
        .to_string();
    Ok((uri, r))
}

fn post_at(text: &str, ms: i64) -> Value {
    json!({ "$type": POST, "text": text, "createdAt": datetime_ms(ms) })
}

fn managed(app: &str) -> Value {
    json!({ "$type": "com.atproto.managedspace.policy", "managingApp": app, "publishPolicy": true })
}

fn token_entry(space: &SpaceRef, token: &str) -> Value {
    json!({ "space": space.to_string(), "token": token })
}

fn withdraw_entry(space: &SpaceRef) -> Value {
    json!({ "space": space.to_string(), "withdraw": true })
}

fn statuses(r: &Resp) -> Vec<String> {
    arr(&r.json()["results"])
        .iter()
        .map(|x| s(&x["status"]).to_owned())
        .collect()
}

/// A viewer's state in a community, as `getCommunity` gives it.
fn viewer(cx: &Cx, who: &Account, key: &str) -> Result<(Resp, String), String> {
    let r = cx.q(who, "tools.umbrae.community.getCommunity", &[("key", key)])?;
    let st = s(&r.json()["viewer"]["state"]).to_owned();
    Ok((r, st))
}

pub(crate) fn run(
    pds: &Pds,
    dir: &crate::plc::Directory,
    report: &mut Report,
) -> Result<(), String> {
    crate::wait_ready(pds)?;
    serve_stub();
    let stub_did = publish_stub_did()?;
    let app =
        std::env::var("APP_REF").unwrap_or_else(|_| "did:web:pds.interop.test#umbrae_app".into());
    report.check(
        "app: PDS ready",
        Ok(format!(
            "{} (Aurora-Locus), app {app}, AppView stub {stub_did}",
            pds.url
        )),
    );
    let cx = Cx { pds, app };

    // The app's DID document.
    let doc = crate::finish(
        pds.agent
            .get(&format!("{}/.well-known/did.json", pds.url))
            .call(),
    )?;
    let svc = arr(&doc.json()["service"]).into_iter().find(|x| {
        let id = s(&x["id"]);
        id == "#umbrae_app" || id == cx.app
    });
    report.check(
        "app: GET /.well-known/did.json lists #umbrae_app, type UmbraeApp, endpoint https://pds.interop.test",
        match &svc {
            Some(x) => want(
                x["type"] == "UmbraeApp" && x["serviceEndpoint"] == "https://pds.interop.test",
                "the service entry",
                x.to_string(),
            ),
            None => Err(format!("no #umbrae_app service: {}", show(&doc))),
        },
    );

    communities(&cx, dir, report)?;
    private(&cx, report)?;
    info(&format!(
        "the AppView stub answered {} getRelationships call(s); other requests: {:?}",
        STUB_CALLS.load(Ordering::SeqCst),
        STUB_OTHER.lock().unwrap()
    ));
    Ok(())
}

// ---------------------------------------------------------------- communities

fn communities(cx: &Cx, dir: &crate::plc::Directory, report: &mut Report) -> Result<(), String> {
    let pds = cx.pds;
    let names = [
        "calice", "cbob", "cdan", "ccarol", "ceve", "clou", "clab", "cfrank", "cgina", "chank",
        "civy", "cjack", "ckim", "czed", "cmay",
    ];
    let mut accounts = Vec::new();
    for n in names {
        accounts.push(create_account(pds, n)?);
    }
    let [alice, bob, dan, carol, eve, lou, lab, frank, gina, hank, ivy, jack, kim, zed, may] =
        &accounts[..]
    else {
        return Err("accounts".into());
    };

    // Communities and members, with the node's admin CLI.
    admin(&[
        "umbrae",
        "community",
        "put",
        "art",
        "--name",
        "Art",
        "--description",
        "Art community",
        "--join",
        "open",
        "--role",
        "writer",
        "--listed",
        "true",
        "--labeler",
        &lab.did,
    ])?;
    for (key, name, join, role, listed) in [
        ("club", "Club", "request", "reader", "true"),
        ("guild", "Guild", "invite", "writer", "true"),
        ("hidden", "Hidden", "invite", "writer", "false"),
    ] {
        admin(&[
            "umbrae",
            "community",
            "put",
            key,
            "--name",
            name,
            "--join",
            join,
            "--role",
            role,
            "--listed",
            listed,
        ])?;
    }
    for (key, who, role, moderator) in [
        ("art", alice, "writer", true),
        ("art", bob, "writer", false),
        ("art", dan, "reader", false),
        ("art", eve, "writer", false),
        ("art", lou, "writer", false),
        ("art", may, "writer", false),
        ("art", zed, "writer", false),
        ("club", alice, "writer", true),
        ("guild", alice, "writer", true),
        ("hidden", alice, "writer", true),
    ] {
        let mut args = vec!["umbrae", "community", "member", key, who.did.as_str(), role];
        if moderator {
            args.push("--moderator");
        }
        admin(&args)?;
    }
    let listing = admin(&["umbrae", "community", "list"])?;
    report.check(
        "app community: setup with `aurora-locus umbrae community put|member|list`",
        Ok(format!(
            "art (open, writer, listed, labeler clab), club (request, reader), guild (invite, writer), hidden (invite, unlisted); alice {} moderator; list {} bytes",
            alice.did,
            listing.len()
        )),
    );

    // ---- getCommunity, and the two ways of calling.
    let (r, _) = viewer(cx, alice, "art")?;
    let j = r.json();
    let app_client_id = s(&j["appClientId"]).to_owned();
    report.check(
        "app community: getCommunity {key: art} by alice (writer, moderator), through her PDS with atproto-proxy: the ref, name, description, joinMode open, listed, labeler, appClientId and viewer {member, writer, moderator}",
        if r.status != 200 {
            Err(format!("wanted HTTP 200; got {}", show(&r)))
        } else {
            all(vec![
                want(
                    j["community"] == json!({ "app": cx.app, "key": "art" }),
                    "community {app, key: art}",
                    j["community"].to_string(),
                ),
                want(
                    j["name"] == "Art" && j["description"] == "Art community",
                    "name Art, description",
                    format!("{} {}", j["name"], j["description"]),
                ),
                want(
                    j["joinMode"] == "open" && j["listed"] == true,
                    "joinMode open, listed true",
                    format!("{} {}", j["joinMode"], j["listed"]),
                ),
                want(
                    j["labeler"] == json!(lab.did),
                    "labeler clab",
                    j["labeler"].to_string(),
                ),
                want(
                    app_client_id.starts_with("https://"),
                    "appClientId a URL",
                    j["appClientId"].to_string(),
                ),
                want(
                    j["viewer"] == json!({ "state": "member", "role": "writer", "moderator": true }),
                    "viewer {state member, role writer, moderator true}",
                    j["viewer"].to_string(),
                ),
            ])
        },
    );
    let (rb, _) = viewer(cx, bob, "art")?;
    let (rd, _) = viewer(cx, dan, "art")?;
    let (rc, _) = viewer(cx, carol, "art")?;
    report.check(
        "app community: getCommunity {key: art}: bob viewer {member, writer, moderator false}; dan {member, reader}; carol (outside, listed community) {state none}",
        all(vec![
            want(
                rb.json()["viewer"] == json!({ "state": "member", "role": "writer", "moderator": false }),
                "bob member writer",
                show(&rb),
            ),
            want(
                rd.json()["viewer"] == json!({ "state": "member", "role": "reader", "moderator": false }),
                "dan member reader",
                show(&rd),
            ),
            want(
                rc.status == 200
                    && rc.json()["viewer"]["state"] == "none"
                    && rc.json()["viewer"]["moderator"] == false,
                "carol state none",
                show(&rc),
            ),
        ]),
    );
    let (hidden_alice, _) = viewer(cx, alice, "hidden")?;
    let (hidden_carol, _) = viewer(cx, carol, "hidden")?;
    let (nope, _) = viewer(cx, alice, "nope")?;
    report.check(
        "app community: getCommunity: an unlisted community is CommunityNotFound to carol (not a member) and served to alice (member); an unknown key is CommunityNotFound",
        all(vec![
            err_is(&hidden_carol, "CommunityNotFound"),
            want(
                hidden_alice.status == 200 && hidden_alice.json()["listed"] == false,
                "alice HTTP 200, listed false",
                show(&hidden_alice),
            ),
            err_is(&nope, "CommunityNotFound"),
        ]),
    );
    let mine = cx.q(alice, "tools.umbrae.community.listMyCommunities", &[])?;
    let art_row = arr(&mine.json()["communities"])
        .into_iter()
        .find(|c| c["community"]["key"] == "art");
    report.check(
        "app community: listMyCommunities by alice: her four communities, art as {community, name Art, role writer, moderator true}",
        want(
            mine.status == 200
                && arr(&mine.json()["communities"]).len() == 4
                && art_row.as_ref().is_some_and(|c| {
                    c["community"] == json!({ "app": cx.app, "key": "art" })
                        && c["name"] == "Art"
                        && c["role"] == "writer"
                        && c["moderator"] == true
                }),
            "4 communities, art as described",
            show(&mine),
        ),
    );

    // Service auth straight to the app, as a client on another PDS calls.
    let direct = |who: &Account, aud: &str, lxm: &str| -> Result<Resp, String> {
        let t = cx.service_auth(who, aud, lxm)?;
        cx.direct(&t, "tools.umbrae.community.getCommunity", &[("key", "art")])
    };
    let bare = direct(bob, cx.did(), "tools.umbrae.community.getCommunity");
    let fragment = direct(bob, &cx.app, "tools.umbrae.community.getCommunity");
    let wrong_lxm = direct(bob, cx.did(), "tools.umbrae.community.join");
    let ok_view = |r: &Result<Resp, String>| matches!(r, Ok(x) if x.status == 200 && x.json()["viewer"]["state"] == "member");
    let shown = |r: &Result<Resp, String>| match r {
        Ok(x) => show(x),
        Err(e) => e.clone(),
    };
    report.check(
        "app community: getCommunity called straight at https://pds.interop.test with service auth (iss bob, aud did:web:pds.interop.test, lxm getCommunity), no proxy: bob's member view",
        want(ok_view(&bare), "HTTP 200, viewer member", shown(&bare)),
    );
    match &fragment {
        Err(e) if e.contains("getServiceAuth") => {
            info(&format!("the PDS doesn't mint service auth with aud did:web:pds.interop.test#umbrae_app: {e}"))
        }
        _ => report.check(
            "app community: the same with aud did:web:pds.interop.test#umbrae_app: bob's member view",
            want(ok_view(&fragment), "HTTP 200, viewer member", shown(&fragment)),
        ),
    }
    report.check(
        "app community: getCommunity with service auth whose lxm is tools.umbrae.community.join: refused",
        want(
            matches!(&wrong_lxm, Ok(x) if x.status != 200),
            "a refusal",
            shown(&wrong_lxm),
        ),
    );

    // ---- Community spaces and registerSpace.
    let art = cx.cref("art")?;
    let space_of =
        |who: &Account, c: &CommunityRef| community_space(&who.did, c).map_err(|e| e.to_string());
    let (a_space, b_space, d_space) = (
        space_of(alice, &art)?,
        space_of(bob, &art)?,
        space_of(dan, &art)?,
    );
    for (who, sp) in [(alice, &a_space), (bob, &b_space), (dan, &d_space)] {
        create_space(pds, who, sp, managed(&cx.app), "createSpace art")?;
    }
    create_space(
        pds,
        carol,
        &space_of(carol, &art)?,
        managed(&cx.app),
        "createSpace carol art",
    )?;
    // Lookalikes under art's key: lou's names an app that says yes to
    // everything; may's a service its DID document doesn't list.
    let lou_space = space_of(lou, &art)?;
    create_space(
        pds,
        lou,
        &lou_space,
        managed(&lookalike_app()),
        "createSpace lookalike",
    )?;
    create_space(
        pds,
        may,
        &space_of(may, &art)?,
        managed(&format!("did:web:{}#missing_app", client_host())),
        "createSpace unresolvable lookalike",
    )?;
    let reg = |who: &Account, key: &str| {
        cx.p(
            who,
            "tools.umbrae.community.registerSpace",
            json!({ "key": key }),
        )
    };
    let (ra, rbob) = (reg(alice, "art")?, reg(bob, "art")?);
    report.check(
        "app community: registerSpace {key: art} by alice and bob (writers whose community spaces have a published managed policy naming the app): {}",
        all(vec![
            want(ra.status == 200, "alice HTTP 200", show(&ra)),
            want(rbob.status == 200, "bob HTTP 200", show(&rbob)),
        ]),
    );
    let (rdan, rcarol, reve, rnope) = (
        reg(dan, "art")?,
        reg(carol, "art")?,
        reg(eve, "art")?,
        reg(alice, "nope")?,
    );
    report.check(
        "app community: registerSpace refusals: dan (reader) NotAllowed; carol (not a member, space created) NotAllowed; eve (writer, no space) SpaceNotFound; key nope CommunityNotFound",
        all(vec![
            err_for("dan", &rdan, "NotAllowed"),
            err_for("carol", &rcarol, "NotAllowed"),
            err_for("eve (no space)", &reve, "SpaceNotFound"),
            err_for("key nope", &rnope, "CommunityNotFound"),
        ]),
    );
    let n_look = LOOKALIKE_CALLS.load(Ordering::SeqCst);
    let rlou = reg(lou, "art")?;
    let (lou_post, _) = put(
        pds,
        &lou_space,
        lou,
        POST,
        post_at("in the lookalike", now_ms()),
    )?;
    let rmay = reg(may, "art")?;
    std::thread::sleep(Duration::from_millis(3000));
    let lou_rec = cx.get_records(dan, "tools.umbrae.community.getRecords", &[&lou_post])?;
    report.check(
        "app community: registerSpace by lou, a writer whose space at art's key has a published managed policy naming another app (did:web:client.interop.test#umbrae_app, which resolves and says yes to every checkAccess): SpaceNotFound, and his post there is never served (getRecords by dan notFound)",
        all(vec![
            err_for("lou", &rlou, "SpaceNotFound"),
            want(
                types(&lou_rec.json()["records"]) == [NOT_FOUND],
                "lou's post notFound",
                format!(
                    "{} (the lookalike app was asked checkAccess {} time(s))",
                    show(&lou_rec),
                    LOOKALIKE_CALLS.load(Ordering::SeqCst) - n_look
                ),
            ),
        ]),
    );
    report.check(
        "app community: registerSpace by may, a writer whose space at art's key names a managing app its DID document doesn't list (did:web:client.interop.test#missing_app): SpaceNotFound",
        err_for("may", &rmay, "SpaceNotFound"),
    );

    // ---- Posts. A writer's post read through the app, with sortAt order:
    // a future-dated createdAt sits at the app's first sighting.
    let t0 = now_ms();
    let (a1, a1r) = put(pds, &a_space, alice, POST, post_at("A1", t0 - 600_000))?;
    let (b1, _) = put(
        pds,
        &b_space,
        bob,
        POST,
        json!({ "$type": POST, "text": "B1 reply", "createdAt": datetime_ms(t0 - 300_000),
            "reply": { "root": a1r, "parent": a1r } }),
    )?;
    let (lk, _) = put(
        pds,
        &b_space,
        bob,
        LIKE,
        json!({ "$type": LIKE, "subject": a1r, "createdAt": datetime_ms(t0 - 240_000) }),
    )?;
    let (rp, _) = put(
        pds,
        &b_space,
        bob,
        REPOST,
        json!({ "$type": REPOST, "subject": a1r, "createdAt": datetime_ms(t0 - 200_000) }),
    )?;
    let (q1, _) = put(
        pds,
        &b_space,
        bob,
        POST,
        json!({ "$type": POST, "text": "Q1 quote", "createdAt": datetime_ms(t0 - 180_000),
            "embed": { "$type": "app.bsky.embed.record", "record": a1r } }),
    )?;
    let (b2, _) = put(
        pds,
        &b_space,
        bob,
        POST,
        json!({ "$type": POST, "text": "B2 future-dated", "createdAt": "2099-01-01T00:00:00.000Z" }),
    )?;
    let timeline = |who: &Account, params: &[(&str, &str)]| {
        cx.q(who, "tools.umbrae.community.getTimeline", params)
    };
    // B2's first sighting is when the app sees it, which may lag the write:
    // wait until it's served, then write A2 later than that.
    let b2_seen = until(
        || timeline(dan, &[("key", "art")]),
        |r| keys(&r.json()).contains(&b2),
    )?;
    let b2_served = keys(&b2_seen.json()).contains(&b2);
    std::thread::sleep(Duration::from_millis(1500));
    let (a2, a2r) = put(pds, &a_space, alice, POST, post_at("A2", now_ms()))?;
    let (feed, _) = put(
        pds,
        &a_space,
        alice,
        FEED,
        json!({ "$type": FEED, "name": "Picks", "authors": [bob.did], "createdAt": datetime_ms(now_ms()) }),
    )?;
    let expected: Vec<String> = vec![
        a2.clone(),
        b2.clone(),
        q1.clone(),
        format!("repost {rp}"),
        b1.clone(),
        a1.clone(),
    ];
    let tl = until(
        || timeline(dan, &[("key", "art")]),
        |r| keys(&r.json()) == expected,
    )?;
    let tj = tl.json();
    report.check(
        "app community: getTimeline {key: art} by dan (reader): A2 (written 1.5 s after the app first served B2), B2 (createdAt 2099, so at its first sighting), Q1, bob's repost of A1, B1, A1, newest first by sortAt",
        want(
            b2_served && tl.status == 200 && keys(&tj) == expected && descending(&tj),
            &format!("items {expected:?}, sortAt descending"),
            format!("{:?}; {}", keys(&tj), show(&tl)),
        ),
    );
    let b2_at = item_for(&tj, &b2)
        .map(|i| s(&i["sortAt"]).to_owned())
        .unwrap_or_default();
    let a2_at = item_for(&tj, &a2)
        .map(|i| s(&i["sortAt"]).to_owned())
        .unwrap_or_default();
    report.check(
        "app community: B2's sortAt is the app's first sighting, not its 2099 createdAt, and below A2's (written 1.5 s after B2 was first served)",
        want(
            parse_datetime_ms(&b2_at).is_some_and(|b| b < now_ms() + 60_000)
                && parse_datetime_ms(&b2_at) <= parse_datetime_ms(&a2_at),
            "B2 sortAt <= A2 sortAt, and not in 2099",
            format!("B2 {b2_at:?}, A2 {a2_at:?}"),
        ),
    );
    let a1v = item_for(&tj, &a1)
        .map(|i| i["post"].clone())
        .unwrap_or(Value::Null);
    let b1v = item_for(&tj, &b1)
        .map(|i| i["post"].clone())
        .unwrap_or(Value::Null);
    let q1v = item_for(&tj, &q1)
        .map(|i| i["post"].clone())
        .unwrap_or(Value::Null);
    let rpi = arr(&tj["items"])
        .into_iter()
        .find(|i| i["reason"]["record"]["uri"] == rp.as_str());
    report.check(
        "app community: the timeline's postViews: community {app, key: art} on each; A1 counts reply 1, like 1, repost 1, quote 1; B1's reply.parent and Q1's quote an embeddedPost of A1; the repost item's post is A1 with reason.record the repost",
        all(vec![
            want(
                arr(&tj["items"])
                    .iter()
                    .all(|i| i["post"]["community"] == json!({ "app": cx.app, "key": "art" })),
                "community on every postView",
                tj.to_string().chars().take(300).collect(),
            ),
            want(
                a1v["replyCount"] == 1
                    && a1v["likeCount"] == 1
                    && a1v["repostCount"] == 1
                    && a1v["quoteCount"] == 1,
                "A1 counts 1/1/1/1",
                format!(
                    "reply {} like {} repost {} quote {}",
                    a1v["replyCount"], a1v["likeCount"], a1v["repostCount"], a1v["quoteCount"]
                ),
            ),
            want(
                b1v["reply"]["parent"]["$type"] == EMBEDDED
                    && b1v["reply"]["parent"]["record"]["uri"] == a1.as_str()
                    && b1v["reply"]["root"]["record"]["uri"] == a1.as_str(),
                "B1 reply {root, parent} embeddedPost A1",
                b1v["reply"].to_string(),
            ),
            want(
                q1v["quote"]["$type"] == EMBEDDED && q1v["quote"]["record"]["uri"] == a1.as_str(),
                "Q1 quote embeddedPost A1",
                q1v["quote"].to_string(),
            ),
            want(
                rpi.as_ref().is_some_and(|i| i["post"]["record"]["uri"] == a1.as_str()),
                "repost item {post A1, reason}",
                format!("{rpi:?}"),
            ),
        ]),
    );
    let gb = cx.get_records(bob, "tools.umbrae.community.getRecords", &[&a1])?;
    let gd = cx.get_records(dan, "tools.umbrae.community.getRecords", &[&a1])?;
    let bv = &gb.json()["records"][0]["viewer"];
    report.check(
        "app community: viewer state on A1: bob's viewer {like, repost} name his records; dan (reader) has replyDisabled true",
        all(vec![
            want(
                bv["like"] == lk.as_str() && bv["repost"] == rp.as_str(),
                "bob viewer like and repost",
                show(&gb),
            ),
            want(
                gd.json()["records"][0]["viewer"]["replyDisabled"] == true,
                "dan replyDisabled",
                show(&gd),
            ),
        ]),
    );
    let only_bob = timeline(dan, &[("key", "art"), ("actor", &bob.did)])?;
    let merged = timeline(dan, &[])?;
    report.check(
        "app community: getTimeline {key: art, actor: bob} gives only bob's posts and repost; getTimeline with no key (every community dan is in) gives the same six as art",
        all(vec![
            want(
                keys(&only_bob.json()) == expected[1..5].to_vec(),
                "B2, Q1, repost, B1",
                format!("{:?} {}", keys(&only_bob.json()), only_bob.status),
            ),
            want(
                keys(&merged.json()) == expected,
                "the six",
                format!("{:?} {}", keys(&merged.json()), merged.status),
            ),
        ]),
    );
    // Paging.
    let p1 = timeline(dan, &[("key", "art"), ("limit", "2")])?;
    let c1 = s(&p1.json()["cursor"]).to_owned();
    let p2 = timeline(dan, &[("key", "art"), ("limit", "2"), ("cursor", &c1)])?;
    let c2 = s(&p2.json()["cursor"]).to_owned();
    let p3 = timeline(dan, &[("key", "art"), ("limit", "2"), ("cursor", &c2)])?;
    let c3 = s(&p3.json()["cursor"]).to_owned();
    let p4 = timeline(dan, &[("key", "art"), ("limit", "2"), ("cursor", &c3)])?;
    report.check(
        "app community: getTimeline {key: art, limit: 2} pages through the six in order, a cursor on each full page, then an empty page with no cursor",
        all(vec![
            want(
                keys(&p1.json()) == expected[0..2].to_vec() && !c1.is_empty(),
                "page 1",
                show(&p1),
            ),
            want(
                keys(&p2.json()) == expected[2..4].to_vec() && !c2.is_empty(),
                "page 2",
                show(&p2),
            ),
            want(
                keys(&p3.json()) == expected[4..6].to_vec() && !c3.is_empty(),
                "page 3",
                show(&p3),
            ),
            want(
                p4.status == 200
                    && keys(&p4.json()).is_empty()
                    && p4.json().get("cursor").is_none_or(Value::is_null),
                "page 4 empty, no cursor",
                show(&p4),
            ),
        ]),
    );
    let l0 = timeline(dan, &[("key", "art"), ("limit", "0")])?;
    let l101 = timeline(dan, &[("key", "art"), ("limit", "101")])?;
    let bad = timeline(dan, &[("key", "art"), ("cursor", "not-a-cursor")])?;
    report.check(
        "app community: getTimeline limit 0, limit 101 and a malformed cursor are each InvalidRequest (never clamped)",
        all(vec![
            err_is(&l0, "InvalidRequest"),
            err_is(&l101, "InvalidRequest"),
            err_is(&bad, "InvalidRequest"),
        ]),
    );
    let tc = timeline(carol, &[("key", "art")])?;
    let th = timeline(carol, &[("key", "hidden")])?;
    report.check(
        "app community: getTimeline by carol (not a member): art (listed) NotAllowed, hidden (unlisted) CommunityNotFound",
        all(vec![err_is(&tc, "NotAllowed"), err_is(&th, "CommunityNotFound")]),
    );
    // Threads, interactions, records.
    let th = cx.q(dan, "tools.umbrae.community.getPostThread", &[("uri", &a1)])?;
    let tj2 = th.json();
    let reply_uris: Vec<String> = arr(&tj2["thread"]["replies"])
        .iter()
        .map(|n| s(&n["post"]["record"]["uri"]).to_owned())
        .collect();
    let thc = cx.q(
        carol,
        "tools.umbrae.community.getPostThread",
        &[("uri", &a1)],
    )?;
    report.check(
        "app community: getPostThread {uri: A1} by dan: thread.post the postView of A1, replies [B1]; by carol (not a member) RecordNotFound",
        all(vec![
            want(
                tj2["thread"]["post"]["$type"] == POST_VIEW
                    && tj2["thread"]["post"]["record"]["uri"] == a1.as_str()
                    && reply_uris == [b1.clone()],
                "A1 with replies [B1]",
                show(&th),
            ),
            err_is(&thc, "RecordNotFound"),
        ]),
    );
    let li = cx.q(
        dan,
        "tools.umbrae.community.listInteractions",
        &[("subject", &a1)],
    )?;
    let lj = li.json();
    let li_like = cx.q(
        dan,
        "tools.umbrae.community.listInteractions",
        &[("subject", &a1), ("collection", LIKE)],
    )?;
    let lic = cx.q(
        carol,
        "tools.umbrae.community.listInteractions",
        &[("subject", &a1)],
    )?;
    report.check(
        "app community: listInteractions {subject: A1} by dan: Q1 (postView), the repost and the like (records), B1 (postView), newest first; with collection tools.umbrae.like only the like; carol RecordNotFound",
        all(vec![
            want(
                rec_uris(&lj["records"]) == [q1.clone(), rp.clone(), lk.clone(), b1.clone()]
                    && types(&lj["records"]) == [POST_VIEW, RECORD, RECORD, POST_VIEW],
                "[Q1, repost, like, B1] typed postView, record, record, postView",
                show(&li),
            ),
            want(
                rec_uris(&li_like.json()["records"]) == [lk.clone()],
                "[like]",
                show(&li_like),
            ),
            err_is(&lic, "RecordNotFound"),
        ]),
    );
    let missing = a_space
        .record(&alice.did, POST, "3mbzzzzzzzzz2")
        .map_err(|e| e.to_string())?
        .to_string();
    let gr = cx.get_records(
        dan,
        "tools.umbrae.community.getRecords",
        &[&a1, &b1, &lk, &feed, "not-a-uri", &missing],
    )?;
    let grj = gr.json();
    let grc = cx.get_records(carol, "tools.umbrae.community.getRecords", &[&a1, &feed])?;
    report.check(
        "app community: getRecords [A1, B1, like, feed, \"not-a-uri\", a missing post] by dan: postView, postView, record, record, notFound (echoed), notFound; by carol every URI notFound",
        all(vec![
            want(
                types(&grj["records"]) == [POST_VIEW, POST_VIEW, RECORD, RECORD, NOT_FOUND, NOT_FOUND]
                    && grj["records"][4]["uri"] == "not-a-uri"
                    && grj["records"][5]["uri"] == missing.as_str(),
                "the six, in order",
                show(&gr),
            ),
            want(
                types(&grc.json()["records"]) == [NOT_FOUND, NOT_FOUND],
                "carol notFound twice",
                show(&grc),
            ),
        ]),
    );
    let lr = |who: &Account, key: &str, coll: &str| {
        cx.q(
            who,
            "tools.umbrae.community.listRecords",
            &[("key", key), ("collection", coll)],
        )
    };
    let (lf, lp, lc, lh) = (
        lr(dan, "art", FEED)?,
        lr(dan, "art", POST)?,
        lr(carol, "art", FEED)?,
        lr(carol, "hidden", FEED)?,
    );
    report.check(
        "app community: listRecords {key: art, collection: tools.umbrae.feed} by dan: [alice's feed]; tools.umbrae.post: empty; carol: NotAllowed (art), CommunityNotFound (hidden)",
        all(vec![
            want(
                rec_uris(&lf.json()["records"]) == [feed.clone()],
                "[feed]",
                show(&lf),
            ),
            want(
                lp.status == 200 && arr(&lp.json()["records"]).is_empty(),
                "empty",
                show(&lp),
            ),
            err_is(&lc, "NotAllowed"),
            err_is(&lh, "CommunityNotFound"),
        ]),
    );

    // A reader's post and a write into another writer's space never show.
    let (d1, dw) = try_put(pds, &d_space, dan, POST, post_at("reader's post", now_ms()))?;
    let (stray, sw) = try_put(
        pds,
        &a_space,
        bob,
        POST,
        post_at("bob in alice's space", now_ms()),
    )?;
    std::thread::sleep(Duration::from_millis(3000));
    let gs = cx.get_records(alice, "tools.umbrae.community.getRecords", &[&d1, &stray])?;
    let ta = timeline(alice, &[("key", "art")])?;
    report.check(
        "app community: dan's (reader) post in his own space and bob's post written into alice's space are never served: getRecords by alice notFound for both, and alice's timeline is unchanged",
        all(vec![
            want(
                types(&gs.json()["records"]) == [NOT_FOUND, NOT_FOUND],
                "notFound twice",
                format!("{} (writes: dan HTTP {}, bob HTTP {})", show(&gs), dw.status, sw.status),
            ),
            want(keys(&ta.json()) == expected, "the six", format!("{:?}", keys(&ta.json()))),
        ]),
    );
    // Demoted, bob's posts go; promoted again, they come back.
    admin(&["umbrae", "community", "member", "art", &bob.did, "reader"])?;
    let gone = until(
        || timeline(dan, &[("key", "art")]),
        |r| keys(&r.json()) == [a2.clone(), a1.clone()],
    )?;
    admin(&["umbrae", "community", "member", "art", &bob.did, "writer"])?;
    let back = until(
        || timeline(dan, &[("key", "art")]),
        |r| keys(&r.json()) == expected,
    )?;
    report.check(
        "app community: bob demoted to reader (admin CLI): his posts and repost leave dan's timeline; made a writer again: they come back",
        all(vec![
            want(
                keys(&gone.json()) == [a2.clone(), a1.clone()],
                "[A2, A1] while bob is a reader",
                format!("{:?}", keys(&gone.json())),
            ),
            want(
                keys(&back.json()) == expected,
                "the six again",
                format!("{:?}", keys(&back.json())),
            ),
        ]),
    );

    // ---- The 0.11.0 reply ban: bob replies to alice's public post in his
    // community space (not served, no notification); its quote twin is.
    let ap = pds
        .post(
            "com.atproto.repo.createRecord",
            &json!({ "repo": alice.did, "collection": BSKY_POST,
                "record": { "$type": BSKY_POST, "text": "alice in public", "createdAt": datetime_ms(now_ms()) } }),
            &alice.auth(),
        )?
        .ok("alice's public post")?
        .json();
    let apr = json!({ "uri": ap["uri"], "cid": ap["cid"] });
    let ap_uri = s(&ap["uri"]).to_owned();
    let (banned, bw) = try_put(
        pds,
        &b_space,
        bob,
        POST,
        json!({ "$type": POST, "text": "a hidden reply to a public post", "createdAt": datetime_ms(now_ms()),
            "reply": { "root": apr, "parent": apr } }),
    )?;
    let (twin, _) = put(
        pds,
        &b_space,
        bob,
        POST,
        json!({ "$type": POST, "text": "quoting it instead", "createdAt": datetime_ms(now_ms()),
            "embed": { "$type": "app.bsky.embed.record", "record": apr } }),
    )?;
    let gt = until(
        || cx.get_records(dan, "tools.umbrae.community.getRecords", &[&banned, &twin]),
        |r| types(&r.json()["records"]).get(1).map(String::as_str) == Some(POST_VIEW),
    )?;
    let tb = timeline(dan, &[("key", "art"), ("actor", &bob.did)])?;
    let tbk = keys(&tb.json());
    report.check(
        "app community: the reply ban: bob's community reply to alice's public post is not served (getRecords notFound, not in the timeline); its quote twin is (postView, in the timeline)",
        all(vec![
            want(
                types(&gt.json()["records"]) == [NOT_FOUND, POST_VIEW],
                "[notFound, postView]",
                format!("{} (the reply's write HTTP {})", show(&gt), bw.status),
            ),
            want(
                tbk.contains(&twin) && !tbk.contains(&banned),
                "twin in, reply out",
                format!("{tbk:?}"),
            ),
        ]),
    );

    // ---- Notifications for alice: reply, like, repost, two quotes; none
    // for the banned reply.
    let n_all = until(
        || cx.notes(alice, &[]),
        |r| arr(&r.json()["notifications"]).len() >= 5,
    )?;
    let nj = n_all.json();
    let got: BTreeSet<(String, String, String)> = arr(&nj["notifications"])
        .iter()
        .map(|n| {
            (
                s(&n["reason"]).to_owned(),
                s(&n["uri"]).to_owned(),
                s(&n["reasonSubject"]).to_owned(),
            )
        })
        .collect();
    let exp: BTreeSet<(String, String, String)> = [
        ("reply", &b1, &a1),
        ("like", &lk, &a1),
        ("repost", &rp, &a1),
        ("quote", &q1, &a1),
        ("quote", &twin, &ap_uri),
    ]
    .iter()
    .map(|(r, u, sub)| (r.to_string(), u.to_string(), sub.to_string()))
    .collect();
    let notes = arr(&nj["notifications"]);
    let indexed: Vec<i64> = notes
        .iter()
        .map(|n| parse_datetime_ms(s(&n["indexedAt"])).unwrap_or(i64::MIN))
        .collect();
    report.check(
        "app notification: listNotifications by alice: exactly reply (B1, reasonSubject A1), like, repost, quote (Q1) of A1 and quote (twin, reasonSubject her public post); nothing for the banned reply; each by bob, in community art, unread, newest first by indexedAt; no seenAt yet",
        all(vec![
            want(got == exp, "the five", format!("{got:?}")),
            want(
                notes.iter().all(|n| {
                    n["author"]["did"] == bob.did.as_str()
                        && n["community"] == json!({ "app": cx.app, "key": "art" })
                        && n["isRead"] == false
                        && !s(&n["cid"]).is_empty()
                        && n["record"].is_object()
                }),
                "author bob, community art, isRead false, cid and record",
                nj.to_string().chars().take(600).collect(),
            ),
            want(
                indexed.windows(2).all(|w| w[0] >= w[1]) && nj.get("seenAt").is_none_or(Value::is_null),
                "indexedAt descending, no seenAt",
                format!("{indexed:?} seenAt {}", nj["seenAt"]),
            ),
        ]),
    );
    let unread = cx.q(alice, "tools.umbrae.notification.getUnreadCount", &[])?;
    let page = cx.q(
        alice,
        "tools.umbrae.notification.listNotifications",
        &[("limit", "2")],
    )?;
    let likes = cx.notes(alice, &["like"])?;
    report.check(
        "app notification: getUnreadCount by alice {count: 5}; listNotifications {limit: 2} two and a cursor; {reasons: [like]} only the like",
        all(vec![
            want(unread.json()["count"] == 5, "count 5", show(&unread)),
            want(
                arr(&page.json()["notifications"]).len() == 2 && !s(&page.json()["cursor"]).is_empty(),
                "2 and a cursor",
                show(&page),
            ),
            want(
                rec_uris(&likes.json()["notifications"]) == [lk.clone()],
                "[like]",
                show(&likes),
            ),
        ]),
    );
    let seen = datetime_ms(now_ms());
    let us = cx.p(
        alice,
        "tools.umbrae.notification.updateSeen",
        json!({ "seenAt": seen }),
    )?;
    let after = cx.notes(alice, &[])?;
    let zero = cx.q(alice, "tools.umbrae.notification.getUnreadCount", &[])?;
    let back_seen = cx.p(
        alice,
        "tools.umbrae.notification.updateSeen",
        json!({ "seenAt": datetime_ms(now_ms() - 3_600_000) }),
    )?;
    let after2 = cx.notes(alice, &[])?;
    report.check(
        "app notification: updateSeen {seenAt: now} by alice: then seenAt is served, every notification isRead, getUnreadCount 0; an earlier seenAt leaves it where it was",
        all(vec![
            want(us.status == 200, "updateSeen HTTP 200", show(&us)),
            want(
                parse_datetime_ms(s(&after.json()["seenAt"])) == parse_datetime_ms(&seen)
                    && arr(&after.json()["notifications"]).iter().all(|n| n["isRead"] == true),
                "seenAt and all read",
                show(&after),
            ),
            want(zero.json()["count"] == 0, "count 0", show(&zero)),
            want(
                back_seen.status == 200
                    && parse_datetime_ms(s(&after2.json()["seenAt"])) == parse_datetime_ms(&seen),
                "seenAt unchanged",
                format!("{} / {}", show(&back_seen), after2.json()["seenAt"]),
            ),
        ]),
    );
    let (lk2, _) = put(
        pds,
        &b_space,
        bob,
        LIKE,
        json!({ "$type": LIKE, "subject": a2r, "createdAt": datetime_ms(now_ms()) }),
    )?;
    let one = until(
        || cx.q(alice, "tools.umbrae.notification.getUnreadCount", &[]),
        |r| r.json()["count"] == 1,
    )?;
    let nl = cx.notes(alice, &["like"])?;
    let nlj = nl.json();
    report.check(
        "app notification: bob likes A2 after alice's seenAt: getUnreadCount 1, and the new like is the newest like notification, unread",
        all(vec![
            want(one.json()["count"] == 1, "count 1", show(&one)),
            want(
                nlj["notifications"][0]["uri"] == lk2.as_str()
                    && nlj["notifications"][0]["isRead"] == false,
                "new like first, unread",
                show(&nl),
            ),
        ]),
    );

    // ---- putDelegations: a profile and a block space.
    let other_client = Client::publish(
        &std::env::var("CLIENT_DIR").unwrap_or_else(|_| "/client".into()),
        "app-mode-other",
    )?;
    let p_space = profile_space(&dan.did).map_err(|e| e.to_string())?;
    let profile_policy = |apps: Vec<&str>| {
        json!({ "$type": "com.atproto.memberspace.policy", "publicRead": false, "publicWrite": false,
            "allowedApps": apps, "publishPolicy": true, "publishMembers": true })
    };
    create_space(
        pds,
        dan,
        &p_space,
        profile_policy(vec![other_client.id.as_str()]),
        "createSpace dan's profile",
    )?;
    space_put(
        pds,
        dan,
        &p_space,
        PROFILE,
        SELF_RKEY,
        &json!({ "$type": PROFILE, "displayName": "Dan", "createdAt": CREATED,
            "audiences": [{ "$type": AUDIENCE_COMMUNITY, "community": { "app": cx.app, "key": "art" } }] }),
    )?;
    let t = delegation(pds, &p_space.to_string(), dan)?;
    let refused = cx.put_delegations(dan, vec![token_entry(&p_space, &t)])?;
    pds.post(
        "com.atproto.space.updateSpace",
        &json!({ "space": p_space.to_string(), "policy": profile_policy(vec![other_client.id.as_str(), app_client_id.as_str()]) }),
        &dan.auth(),
    )?
    .ok("updateSpace allowedApps")?;
    let t = delegation(pds, &p_space.to_string(), dan)?;
    let okp = cx.put_delegations(dan, vec![token_entry(&p_space, &t)])?;
    let oj = okp.json();
    report.check(
        "app space.putDelegations: dan's profile space, limited by allowedApps to another client: [refused]; after he adds the app's appClientId: [ok], with results[0].space echoed, wanted an array, callAgainBy a datetime, appClientId (if given) getCommunity's",
        all(vec![
            want(statuses(&refused) == ["refused"], "[refused]", show(&refused)),
            want(statuses(&okp) == ["ok"], "[ok]", show(&okp)),
            want(
                oj["results"][0]["space"] == p_space.to_string().as_str()
                    && oj["wanted"].is_array()
                    && parse_datetime_ms(s(&oj["callAgainBy"])).is_some()
                    && (oj.get("appClientId").is_none_or(Value::is_null)
                        || oj["appClientId"] == app_client_id.as_str()),
                "the output shape",
                oj.to_string(),
            ),
        ]),
    );
    let gp = cx.q(bob, "tools.umbrae.actor.getProfile", &[("actor", &dan.did)])?;
    if gp.status == 501 || gp.error_name() == "MethodNotImplemented" {
        info(&format!(
            "tools.umbrae.actor.getProfile isn't served by the app ({}); the profile handoff is checked by its status only",
            show(&gp)
        ));
    } else {
        let gpc = cx.q(
            carol,
            "tools.umbrae.actor.getProfile",
            &[("actor", &dan.did)],
        )?;
        report.check(
            "app actor.getProfile {actor: dan}: bob (in the art audience) gets displayName Dan without audiences; carol ProfileNotFound",
            all(vec![
                want(
                    gp.status == 200
                        && gp.json()["profile"]["displayName"] == "Dan"
                        && gp.json()["profile"].get("audiences").is_none(),
                    "Dan, no audiences",
                    show(&gp),
                ),
                err_is(&gpc, "ProfileNotFound"),
            ]),
        );
    }

    // Bob hides a block of dan and hands the app his block space.
    let bl = blocks_space(&bob.did).map_err(|e| e.to_string())?;
    create_space(
        pds,
        bob,
        &bl,
        json!({ "$type": "com.atproto.personalspace.policy" }),
        "createSpace bob's blocks",
    )?;
    space_put(
        pds,
        bob,
        &bl,
        BSKY_BLOCK,
        &rk(),
        &json!({ "$type": BSKY_BLOCK, "subject": dan.did, "createdAt": CREATED }),
    )?;
    let t = delegation(pds, &bl.to_string(), bob)?;
    let hb = cx.put_delegations(bob, vec![token_entry(&bl, &t)])?;
    let carol_bl = blocks_space(&carol.did).map_err(|e| e.to_string())?;
    create_space(
        pds,
        carol,
        &carol_bl,
        json!({ "$type": "com.atproto.personalspace.policy" }),
        "createSpace carol's blocks",
    )?;
    let tcar = delegation(pds, &carol_bl.to_string(), carol)?;
    let hc = cx.put_delegations(carol, vec![token_entry(&carol_bl, &tcar)])?;
    let tcomm = delegation(pds, &b_space.to_string(), bob)?;
    let hcomm = cx.put_delegations(bob, vec![token_entry(&b_space, &tcomm)])?;
    let hdan = cx.put_delegations(dan, vec![withdraw_entry(&bl)])?;
    let poll = cx.put_delegations(bob, vec![])?;
    report.check(
        "app space.putDelegations: bob's block space (bob a member): [ok]; carol's block space (not a member): [notWanted]; bob's community space: [notWanted]; dan withdrawing bob's block space: [invalid]; an empty list: results []",
        all(vec![
            want(statuses(&hb) == ["ok"], "bob [ok]", show(&hb)),
            want(statuses(&hc) == ["notWanted"], "carol [notWanted]", show(&hc)),
            want(statuses(&hcomm) == ["notWanted"], "community space [notWanted]", show(&hcomm)),
            want(statuses(&hdan) == ["invalid"], "dan's withdraw [invalid]", show(&hdan)),
            want(
                poll.status == 200 && arr(&poll.json()["results"]).is_empty(),
                "poll: results []",
                show(&poll),
            ),
        ]),
    );
    let bob_keys: Vec<String> = expected[1..5].to_vec();
    let dtl = until(
        || timeline(dan, &[("key", "art")]),
        |r| keys(&r.json()).iter().all(|k| !bob_keys.contains(k)),
    )?;
    let dtk = keys(&dtl.json());
    let dg = cx.get_records(dan, "tools.umbrae.community.getRecords", &[&b1])?;
    let dgj = dg.json();
    let ag = cx.get_records(alice, "tools.umbrae.community.getRecords", &[&b1])?;
    let dli = cx.q(
        dan,
        "tools.umbrae.community.listInteractions",
        &[("subject", &a1)],
    )?;
    let dlj = dli.json();
    let dth = cx.q(dan, "tools.umbrae.community.getPostThread", &[("uri", &b1)])?;
    report.check(
        "app community: with bob's hidden block of dan handed over: dan's timeline drops bob's items; getRecords [B1] is a blockedPost {uri, blocked, author bob} for dan and a postView for alice; listInteractions on A1 leaves bob's records out for dan and gives B1 and Q1 in blocked; getPostThread {uri: B1} is a blockedPost anchor",
        all(vec![
            want(
                !dtk.is_empty() && dtk.iter().all(|k| !bob_keys.contains(k)),
                "no bob items",
                format!("{dtk:?}"),
            ),
            want(
                dgj["records"][0]["$type"] == BLOCKED
                    && dgj["records"][0]["uri"] == b1.as_str()
                    && dgj["records"][0]["blocked"] == true
                    && dgj["records"][0]["author"]["did"] == bob.did.as_str(),
                "blockedPost for dan",
                show(&dg),
            ),
            want(
                ag.json()["records"][0]["$type"] == POST_VIEW,
                "postView for alice",
                show(&ag),
            ),
            want(
                dli.status == 200
                    && arr(&dlj["records"]).is_empty()
                    && rec_uris(&dlj["blocked"]).iter().cloned().collect::<BTreeSet<_>>()
                        == BTreeSet::from([b1.clone(), q1.clone()]),
                "records [], blocked [B1, Q1]",
                show(&dli),
            ),
            want(
                dth.json()["thread"]["post"]["$type"] == BLOCKED,
                "blockedPost anchor",
                show(&dth),
            ),
        ]),
    );
    let wd = cx.put_delegations(bob, vec![withdraw_entry(&bl)])?;
    let dback = until(
        || timeline(dan, &[("key", "art")]),
        |r| keys(&r.json()).contains(&b1),
    )?;
    report.check(
        "app space.putDelegations: bob withdraws his block space: [withdrawn], and dan sees bob's posts again",
        all(vec![
            want(statuses(&wd) == ["withdrawn"], "[withdrawn]", show(&wd)),
            want(
                keys(&dback.json()).contains(&b1),
                "B1 back in dan's timeline",
                format!("{:?}", keys(&dback.json())),
            ),
        ]),
    );

    // ---- checkAccess at the host, through the app.
    let not_found = |r: Result<crate::umbrae_flow::Synced, String>| match r {
        Err(e) if e.contains("SpaceNotFound") => Ok("SpaceNotFound".to_owned()),
        Err(e) => Err(format!("wanted SpaceNotFound; got {e}")),
        Ok(_) => Err("wanted SpaceNotFound; got a credential".into()),
    };
    report.check(
        "app checkAccess rule 4 (repo names an account: nothing), at the host: bob (writer), dan (reader) and carol (outside) each get SpaceNotFound for alice's community space with their own delegation",
        all(vec![
            not_found(sync(pds, dir, &a_space, bob, None)),
            not_found(sync(pds, dir, &a_space, dan, None)),
            not_found(sync(pds, dir, &a_space, carol, None)),
        ]),
    );
    let auth_sync = |att: Option<String>| {
        use p256::elliptic_curve::Generate as _;
        let key = p256::ecdsa::SigningKey::generate();
        let mut body = json!({ "space": a_space.to_string(),
            "credentialKey": umbrae_core::didkey::format_p256(&key.verifying_key().into()) });
        if let Some(a) = att {
            body["clientAttestation"] = json!(a);
        }
        pds.post("com.atproto.space.authorizeSpaceSync", &body, &vec![])
    };
    let none = auth_sync(None)?;
    let other = auth_sync(Some(other_client.attest(&alice.did)))?;
    report.check(
        "app checkAccess rule 5 (repo absent: read only for the app's own client), at the host: authorizeSpaceSync for alice's community space with no delegation and no attestation, or with another client's attestation, is SpaceNotFound",
        all(vec![err_is(&none, "SpaceNotFound"), err_is(&other, "SpaceNotFound")]),
    );
    // Rule 4a: the community's labeler writes a label into alice's space;
    // bob's label there doesn't count.
    let (_, lw) = try_put(
        pds,
        &a_space,
        lab,
        SPACE_LABEL,
        json!({ "$type": SPACE_LABEL, "uri": a1, "val": "interop-labeler", "cts": datetime_ms(now_ms()) }),
    )?;
    let (_, bw2) = try_put(
        pds,
        &a_space,
        bob,
        SPACE_LABEL,
        json!({ "$type": SPACE_LABEL, "uri": a1, "val": "interop-bob", "cts": datetime_ms(now_ms()) }),
    )?;
    let labelled = until(
        || cx.get_records(dan, "tools.umbrae.community.getRecords", &[&a1]),
        |r| {
            arr(&r.json()["records"][0]["labels"])
                .iter()
                .any(|l| l["val"] == "interop-labeler")
        },
    )?;
    let labels = arr(&labelled.json()["records"][0]["labels"]);
    report.check(
        "app checkAccess rule 4a, at the host: the named labeler's com.atproto.label.record on A1, written into alice's community space, is served on A1's postView to dan {src clab, val interop-labeler}; bob's label written there is not",
        all(vec![
            want(
                labels
                    .iter()
                    .any(|l| l["val"] == "interop-labeler" && l["src"] == lab.did.as_str()),
                "the labeler's label",
                format!("{} (write HTTP {})", show(&labelled), lw.status),
            ),
            want(
                !labels.iter().any(|l| l["val"] == "interop-bob"),
                "no label from bob",
                format!("{labels:?} (bob's write HTTP {})", bw2.status),
            ),
        ]),
    );
    report.check(
        "app checkAccess rule 4a, at the host: the labeler's own delegation for alice's space gets no credential (read is false): SpaceNotFound",
        not_found(sync(pds, dir, &a_space, lab, None)),
    );
    // The rules asked of the app directly, with service auth as the PDS
    // signs it: iss the authority, aud the app's ref, lxm checkAccess.
    match cx.service_auth(alice, &cx.app, CHECK) {
        Err(e) => info(&format!(
            "checkAccess can't be called straight at the app: {e}; rules 1-5 are checked at the host only"
        )),
        Ok(_) => {
            let ask = |who: &Account,
                       lxm: &str,
                       space: &SpaceRef,
                       repo: Option<&str>,
                       client: Option<&str>|
             -> Result<Resp, String> {
                let t = cx.service_auth(who, &cx.app, lxm)?;
                let sp = space.to_string();
                let mut params = vec![("space", sp.as_str())];
                if let Some(r) = repo {
                    params.push(("repo", r));
                }
                if let Some(c) = client {
                    params.push(("clientId", c));
                }
                cx.direct(&t, CHECK, &params)
            };
            let answer = |r: &Resp, read: bool, write: bool| {
                want(
                    r.status == 200 && r.json()["read"] == read && r.json()["write"] == write,
                    &format!("{{read: {read}, write: {write}}}"),
                    show(r),
                )
            };
            let nothing_or_refused = |r: &Resp| {
                want(
                    r.status != 200 || (r.json()["read"] == false && r.json()["write"] == false),
                    "nothing, or an auth refusal",
                    show(r),
                )
            };
            let app_id = app_client_id.as_str();
            let unmapped = community_space(&alice.did, &cx.cref("nokey")?).map_err(|e| e.to_string())?;
            let rows = vec![
                (
                    "rule 5: no repo, clientId the app's own: {read: true, write: false}",
                    answer(&ask(alice, CHECK, &a_space, None, Some(app_id))?, true, false),
                ),
                (
                    "rule 5: no repo, another clientId: nothing",
                    answer(&ask(alice, CHECK, &a_space, None, Some(other_client.id.as_str()))?, false, false),
                ),
                (
                    "rule 5: no repo, no clientId: nothing",
                    answer(&ask(alice, CHECK, &a_space, None, None)?, false, false),
                ),
                (
                    "rule 4: repo bob (a writer): nothing",
                    answer(&ask(alice, CHECK, &a_space, Some(bob.did.as_str()), None)?, false, false),
                ),
                (
                    "rule 4a: repo the named labeler, no clientId: {read: false, write: true}",
                    answer(&ask(alice, CHECK, &a_space, Some(lab.did.as_str()), None)?, false, true),
                ),
                (
                    "rule 4a: repo the labeler with a clientId: nothing",
                    answer(&ask(alice, CHECK, &a_space, Some(lab.did.as_str()), Some(app_id))?, false, false),
                ),
                (
                    "rule 3: dan's (reader) own space, clientId the app's: nothing",
                    answer(&ask(dan, CHECK, &d_space, None, Some(app_id))?, false, false),
                ),
                (
                    "rule 2: alice's space under an unmapped key (community nokey): nothing",
                    answer(&ask(alice, CHECK, &unmapped, None, Some(app_id))?, false, false),
                ),
                (
                    "rule 1: iss bob, not the space's authority: nothing (or refused)",
                    nothing_or_refused(&ask(bob, CHECK, &a_space, None, Some(app_id))?),
                ),
            ];
            let wrong = cx.service_auth(alice, &cx.app, "tools.umbrae.community.getCommunity")?;
            let sp = a_space.to_string();
            let r1b = cx.direct(&wrong, CHECK, &[("space", sp.as_str()), ("clientId", app_id)])?;
            for (what, verdict) in rows {
                report.check(
                    &format!("app checkAccess {what} (GET com.atproto.managedspace.checkAccess at the app, service auth iss the authority, lxm checkAccess, for alice's art space)"),
                    verdict,
                );
            }
            report.check(
                "app checkAccess rule 1: lxm getCommunity instead of checkAccess, for alice's art space with the app's clientId: nothing (or refused)",
                nothing_or_refused(&r1b),
            );
        }
    }

    // ---- Membership: open join, leave, rejoin, remove.
    let join =
        |who: &Account, key: &str| cx.p(who, "tools.umbrae.community.join", json!({ "key": key }));
    let leave =
        |who: &Account, key: &str| cx.p(who, "tools.umbrae.community.leave", json!({ "key": key }));
    let j1 = join(frank, "art")?;
    let (fv, _) = viewer(cx, frank, "art")?;
    let f_space = space_of(frank, &art)?;
    create_space(pds, frank, &f_space, managed(&cx.app), "createSpace frank")?;
    let fr = reg(frank, "art")?;
    let (fp, _) = put(
        pds,
        &f_space,
        frank,
        POST,
        post_at("frank's post", now_ms()),
    )?;
    let seen_f = until(
        || timeline(dan, &[("key", "art")]),
        |r| keys(&r.json()).contains(&fp),
    )?;
    report.check(
        "app community: join {key: art} (open) by frank: {state: member}; getCommunity viewer {member, writer (the default role)}; his registerSpace and post reach dan's timeline",
        all(vec![
            want(j1.json() == json!({ "state": "member" }), "{state: member}", show(&j1)),
            want(
                fv.json()["viewer"] == json!({ "state": "member", "role": "writer", "moderator": false }),
                "viewer member writer",
                show(&fv),
            ),
            want(fr.status == 200, "registerSpace HTTP 200", show(&fr)),
            want(keys(&seen_f.json()).contains(&fp), "frank's post served", format!("{:?}", keys(&seen_f.json()))),
        ]),
    );
    let l1 = leave(frank, "art")?;
    let (_, fs) = viewer(cx, frank, "art")?;
    let left = until(
        || timeline(dan, &[("key", "art")]),
        |r| !keys(&r.json()).contains(&fp),
    )?;
    report.check(
        "app community: leave {key: art} by frank: HTTP 200 {}; his state is none and his post leaves the timeline",
        all(vec![
            want(l1.status == 200, "HTTP 200", show(&l1)),
            want(fs == "none", "state none", fs.clone()),
            want(!keys(&left.json()).contains(&fp), "post gone", format!("{:?}", keys(&left.json()))),
        ]),
    );
    let j2 = join(frank, "art")?;
    let rejoined = until(
        || timeline(dan, &[("key", "art")]),
        |r| keys(&r.json()).contains(&fp),
    )?;
    report.check(
        "app community: frank joins art again: {state: member}, and his post shows again (visibility follows the current role)",
        all(vec![
            want(j2.json() == json!({ "state": "member" }), "{state: member}", show(&j2)),
            want(keys(&rejoined.json()).contains(&fp), "post back", format!("{:?}", keys(&rejoined.json()))),
        ]),
    );
    let rm_bob = cx.p(
        bob,
        "tools.umbrae.community.remove",
        json!({ "key": "art", "did": frank.did }),
    )?;
    let rm = cx.p(
        alice,
        "tools.umbrae.community.remove",
        json!({ "key": "art", "did": frank.did }),
    )?;
    let (_, fs) = viewer(cx, frank, "art")?;
    let removed_tl = until(
        || timeline(dan, &[("key", "art")]),
        |r| !keys(&r.json()).contains(&fp),
    )?;
    let fj = join(frank, "art")?;
    let lm = cx.q(
        alice,
        "tools.umbrae.community.listMembers",
        &[("key", "art"), ("state", "removed")],
    )?;
    let lm_bob = cx.q(bob, "tools.umbrae.community.listMembers", &[("key", "art")])?;
    report.check(
        "app community: remove {key: art, did: frank}: by bob (not a moderator) NotAllowed; by alice HTTP 200; frank's state is removed, his post leaves the timeline, join answers Removed, and listMembers {state: removed} by alice lists him; listMembers by bob NotAllowed",
        all(vec![
            err_is(&rm_bob, "NotAllowed"),
            want(rm.status == 200, "alice HTTP 200", show(&rm)),
            want(fs == "removed", "state removed", fs.clone()),
            want(!keys(&removed_tl.json()).contains(&fp), "post gone", format!("{:?}", keys(&removed_tl.json()))),
            err_is(&fj, "Removed"),
            want(
                arr(&lm.json()["members"])
                    .iter()
                    .any(|m| m["did"] == frank.did.as_str() && m["state"] == "removed"),
                "frank listed as removed",
                show(&lm),
            ),
            err_is(&lm_bob, "NotAllowed"),
        ]),
    );

    // Request mode, with decide.
    let decide = |by: &Account, did: &str, accept: bool| {
        cx.p(
            by,
            "tools.umbrae.community.decide",
            json!({ "key": "club", "did": did, "accept": accept }),
        )
    };
    let gj = join(gina, "club")?;
    let (_, gs) = viewer(cx, gina, "club")?;
    let lreq = cx.q(
        alice,
        "tools.umbrae.community.listMembers",
        &[("key", "club"), ("state", "requested")],
    )?;
    let jr = until(
        || cx.notes(alice, &["join-request"]),
        |r| !arr(&r.json()["notifications"]).is_empty(),
    )?;
    let jrn = jr.json()["notifications"][0].clone();
    report.check(
        "app community: join {key: club} (request mode) by gina: {state: requested}; getCommunity viewer requested; listMembers {state: requested} by alice lists her; alice (moderator) gets a join-request notification {author gina, community club, communityName Club}",
        all(vec![
            want(gj.json() == json!({ "state": "requested" }), "{state: requested}", show(&gj)),
            want(gs == "requested", "viewer requested", gs.clone()),
            want(
                arr(&lreq.json()["members"]).iter().any(|m| m["did"] == gina.did.as_str() && m["state"] == "requested"),
                "gina requested",
                show(&lreq),
            ),
            want(
                jrn["author"]["did"] == gina.did.as_str()
                    && jrn["community"] == json!({ "app": cx.app, "key": "club" })
                    && jrn["communityName"] == "Club",
                "the join-request row",
                show(&jr),
            ),
        ]),
    );
    let d_bob = decide(bob, &gina.did, true)?;
    let d_ok = decide(alice, &gina.did, true)?;
    let (gv, _) = viewer(cx, gina, "club")?;
    let ja = until(
        || cx.notes(gina, &["join-approved"]),
        |r| !arr(&r.json()["notifications"]).is_empty(),
    )?;
    let jan = ja.json()["notifications"][0].clone();
    let jr_after = cx.notes(alice, &["join-request"])?;
    report.check(
        "app community: decide {key: club, did: gina, accept: true}: by bob NotAllowed; by alice {state: member}; gina's viewer {member, reader}; gina gets join-approved {community club, communityName Club} with no author; alice's join-request row goes",
        all(vec![
            err_is(&d_bob, "NotAllowed"),
            want(d_ok.json() == json!({ "state": "member" }), "{state: member}", show(&d_ok)),
            want(
                gv.json()["viewer"]["state"] == "member" && gv.json()["viewer"]["role"] == "reader",
                "member reader",
                show(&gv),
            ),
            want(
                jan["community"] == json!({ "app": cx.app, "key": "club" })
                    && jan["communityName"] == "Club"
                    && jan.get("author").is_none_or(Value::is_null),
                "join-approved, no author",
                show(&ja),
            ),
            want(
                arr(&jr_after.json()["notifications"]).is_empty(),
                "no join-request left",
                show(&jr_after),
            ),
        ]),
    );
    let no_req = decide(alice, &hank.did, true)?;
    let hj = join(hank, "club")?;
    let refuse = decide(alice, &hank.did, false)?;
    let (_, hs) = viewer(cx, hank, "club")?;
    let hj2 = join(hank, "club")?;
    let inv_req = cx.p(
        alice,
        "tools.umbrae.community.invite",
        json!({ "key": "club", "did": hank.did }),
    )?;
    let (_, hs2) = viewer(cx, hank, "club")?;
    report.check(
        "app community: decide for hank, who never asked: NoRequest; hank asks, alice refuses: {state: none}, viewer none; hank asks again and alice invites him: {state: member} (an account that already asked becomes a member)",
        all(vec![
            err_is(&no_req, "NoRequest"),
            want(hj.json() == json!({ "state": "requested" }), "requested", show(&hj)),
            want(refuse.json() == json!({ "state": "none" }), "{state: none}", show(&refuse)),
            want(hs == "none", "viewer none", hs.clone()),
            want(hj2.json() == json!({ "state": "requested" }), "requested again", show(&hj2)),
            want(inv_req.json() == json!({ "state": "member" }), "invite: {state: member}", show(&inv_req)),
            want(hs2 == "member", "viewer member", hs2.clone()),
        ]),
    );

    // Invite mode.
    let invite = |who: &Account, body: Value| cx.p(who, "tools.umbrae.community.invite", body);
    let invite_row = |who: &Account| -> Result<Value, String> {
        let r = until(
            || cx.notes(who, &["invite"]),
            |r| !arr(&r.json()["notifications"]).is_empty(),
        )?;
        Ok(r.json()["notifications"][0].clone())
    };
    let pending = |n: &Value| {
        (n.get("inviteState").is_none_or(Value::is_null) || n["inviteState"] == "pending")
            && n.get("updatedAt").is_none_or(Value::is_null)
    };
    let iv = invite(
        alice,
        json!({ "key": "guild", "did": ivy.did, "role": "reader", "nameInviter": true }),
    )?;
    let (_, ivs) = viewer(cx, ivy, "guild")?;
    let n_ivy = invite_row(ivy)?;
    report.check(
        "app community: invite {key: guild, did: ivy, role: reader, nameInviter: true} by alice: {state: invited}; ivy's viewer invited; her invite notification has author alice, community guild, communityName Guild, role reader, inviteState pending (or absent), no updatedAt",
        all(vec![
            want(iv.json() == json!({ "state": "invited" }), "{state: invited}", show(&iv)),
            want(ivs == "invited", "viewer invited", ivs.clone()),
            want(
                n_ivy["author"]["did"] == alice.did.as_str()
                    && n_ivy["community"] == json!({ "app": cx.app, "key": "guild" })
                    && n_ivy["communityName"] == "Guild"
                    && n_ivy["role"] == "reader"
                    && pending(&n_ivy),
                "the invite row, author named",
                n_ivy.to_string(),
            ),
        ]),
    );
    let ij = join(ivy, "guild")?;
    let (ivv, _) = viewer(cx, ivy, "guild")?;
    let n_ivy2 = until(
        || cx.notes(ivy, &["invite"]),
        |r| r.json()["notifications"][0]["inviteState"] == "joined",
    )?
    .json()["notifications"][0]
        .clone();
    report.check(
        "app community: ivy joins guild: {state: member}, viewer {member, reader}; her invite notification now inviteState joined, with updatedAt",
        all(vec![
            want(ij.json() == json!({ "state": "member" }), "{state: member}", show(&ij)),
            want(
                ivv.json()["viewer"]["state"] == "member" && ivv.json()["viewer"]["role"] == "reader",
                "member reader",
                show(&ivv),
            ),
            want(
                n_ivy2["inviteState"] == "joined" && parse_datetime_ms(s(&n_ivy2["updatedAt"])).is_some(),
                "joined, updatedAt",
                n_ivy2.to_string(),
            ),
        ]),
    );
    let jv = invite(alice, json!({ "key": "guild", "did": jack.did }))?;
    let n_jack = invite_row(jack)?;
    let jl = leave(jack, "guild")?;
    let (_, jacks) = viewer(cx, jack, "guild")?;
    let n_jack2 = until(
        || cx.notes(jack, &["invite"]),
        |r| r.json()["notifications"][0]["inviteState"] == "declined",
    )?
    .json()["notifications"][0]
        .clone();
    report.check(
        "app community: invite {key: guild, did: jack} (nameInviter off): {state: invited}; jack's invite notification has no author, role writer (the default), pending; jack leaves (declines): HTTP 200, viewer none, inviteState declined with updatedAt",
        all(vec![
            want(jv.json() == json!({ "state": "invited" }), "{state: invited}", show(&jv)),
            want(
                n_jack.get("author").is_none_or(Value::is_null) && n_jack["role"] == "writer" && pending(&n_jack),
                "no author, writer, pending",
                n_jack.to_string(),
            ),
            want(jl.status == 200, "leave HTTP 200", show(&jl)),
            want(jacks == "none", "viewer none", jacks.clone()),
            want(
                n_jack2["inviteState"] == "declined" && parse_datetime_ms(s(&n_jack2["updatedAt"])).is_some(),
                "declined, updatedAt",
                n_jack2.to_string(),
            ),
        ]),
    );
    let kv = invite(
        alice,
        json!({ "key": "guild", "did": kim.did, "nameInviter": false }),
    )?;
    let n_kim = invite_row(kim)?;
    let cancel = |by: &Account, did: &str| {
        cx.p(
            by,
            "tools.umbrae.community.cancelInvitation",
            json!({ "key": "guild", "did": did }),
        )
    };
    let kc = cancel(alice, &kim.did)?;
    let (_, kims) = viewer(cx, kim, "guild")?;
    let n_kim2 = until(
        || cx.notes(kim, &["invite"]),
        |r| r.json()["notifications"][0]["inviteState"] == "withdrawn",
    )?
    .json()["notifications"][0]
        .clone();
    let kc2 = cancel(alice, &kim.did)?;
    let kc_ivy = cancel(alice, &ivy.did)?;
    let kj = join(kim, "guild")?;
    report.check(
        "app community: invite kim (nameInviter false): invited, no author on her notification; cancelInvitation {key: guild, did: kim} by alice: HTTP 200, kim's viewer none, inviteState withdrawn with updatedAt; again: InvitationNotPending; for ivy (a member): InvitationNotPending; kim's join: JoinClosed",
        all(vec![
            want(kv.json() == json!({ "state": "invited" }), "{state: invited}", show(&kv)),
            want(n_kim.get("author").is_none_or(Value::is_null), "no author", n_kim.to_string()),
            want(kc.status == 200, "cancel HTTP 200", show(&kc)),
            want(kims == "none", "viewer none", kims.clone()),
            want(
                n_kim2["inviteState"] == "withdrawn" && parse_datetime_ms(s(&n_kim2["updatedAt"])).is_some(),
                "withdrawn, updatedAt",
                n_kim2.to_string(),
            ),
            err_is(&kc2, "InvitationNotPending"),
            err_is(&kc_ivy, "InvitationNotPending"),
            err_is(&kj, "JoinClosed"),
        ]),
    );
    let cj = join(carol, "guild")?;
    let bi = invite(bob, json!({ "key": "guild", "did": carol.did }))?;
    let jn = join(carol, "nope")?;
    report.check(
        "app community: carol joins guild (invite-only, no invitation): JoinClosed; bob (not a moderator of guild) invites: NotAllowed; join {key: nope}: CommunityNotFound",
        all(vec![
            err_is(&cj, "JoinClosed"),
            err_is(&bi, "NotAllowed"),
            err_is(&jn, "CommunityNotFound"),
        ]),
    );

    // A taken-down author: czed, a writer, posts; the host takes him down;
    // an inactive author's posts show to nobody. His earlier service-auth
    // token is then tried, for NotAdmitted.
    let z_space = space_of(zed, &art)?;
    create_space(pds, zed, &z_space, managed(&cx.app), "createSpace czed")?;
    let zreg = reg(zed, "art")?;
    let (z1, _) = put(pds, &z_space, zed, POST, post_at("czed's post", now_ms()))?;
    let z_seen = until(
        || timeline(dan, &[("key", "art")]),
        |r| keys(&r.json()).contains(&z1),
    )?;
    let tz = cx.service_auth(zed, cx.did(), "tools.umbrae.community.getCommunity")?;
    let admin_pw = std::env::var("ADMIN_PW").unwrap_or_default();
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("admin:{admin_pw}"))
    );
    let td = pds.post(
        "com.atproto.admin.updateSubjectStatus",
        &json!({ "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": zed.did },
            "takedown": { "applied": true, "ref": "interop" } }),
        &vec![("Authorization", basic)],
    )?;
    if td.status != 200 {
        info(&format!(
            "a taken-down account not driven: the takedown of czed was refused: {}",
            show(&td)
        ));
    } else {
        let z_gone = until(
            || timeline(dan, &[("key", "art")]),
            |r| !keys(&r.json()).contains(&z1),
        )?;
        let z_rec = cx.get_records(dan, "tools.umbrae.community.getRecords", &[&z1])?;
        report.check(
            "app community: an inactive author: czed (art writer) registers and posts, and dan sees it; czed is taken down at the host (com.atproto.admin.updateSubjectStatus): his post leaves dan's timeline and getRecords [it] is notFound",
            all(vec![
                want(zreg.status == 200, "registerSpace HTTP 200", show(&zreg)),
                want(
                    keys(&z_seen.json()).contains(&z1),
                    "seen before the takedown",
                    format!("{:?}", keys(&z_seen.json())),
                ),
                want(
                    !keys(&z_gone.json()).contains(&z1),
                    "gone after it",
                    format!("{:?}", keys(&z_gone.json())),
                ),
                want(
                    types(&z_rec.json()["records"]) == [NOT_FOUND],
                    "notFound",
                    show(&z_rec),
                ),
            ]),
        );
        let zr = cx.direct(
            &tz,
            "tools.umbrae.community.getCommunity",
            &[("key", "art")],
        )?;
        let zs = pds.get("com.atproto.server.getSession", &[], &zed.auth())?;
        info(&format!(
            "NotAdmitted: czed's service-auth token, minted before his takedown, used after it (his session at the host now answers {}): getCommunity {{key: art}} answered {}; the lexicons let an app answer NotAdmitted to a banned account but don't require it",
            show(&zs),
            show(&zr)
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------- private accounts

fn private(cx: &Cx, report: &mut Report) -> Result<(), String> {
    let pds = cx.pds;
    let mut accounts = Vec::new();
    for n in ["palice", "pbob", "pcarol", "pdave", "perin", "pfay"] {
        accounts.push(create_account(pds, n)?);
    }
    let [alice, bob, carol, dave, erin, fay] = &accounts[..] else {
        return Err("accounts".into());
    };
    let access = |who: &Account| {
        cx.q(
            who,
            "tools.umbrae.private.getAccess",
            &[("actor", &alice.did)],
        )
    };
    let state_of = |r: &Resp| s(&r.json()["state"]).to_owned();
    let follow = |who: &Account, nsid: &str| cx.p(who, nsid, json!({ "actor": alice.did }));
    let records =
        |who: &Account, uris: &[&str]| cx.get_records(who, "tools.umbrae.private.getRecords", uris);
    let list_posts = |who: &Account| {
        cx.q(
            who,
            "tools.umbrae.private.listRecords",
            &[("actor", &alice.did), ("collection", BSKY_POST)],
        )
    };
    let timeline = |who: &Account| cx.q(who, "tools.umbrae.private.getTimeline", &[]);
    let tl_uris = |r: &Resp| -> Vec<String> {
        arr(&r.json()["items"])
            .iter()
            .map(|i| s(&i["record"]["uri"]).to_owned())
            .collect()
    };
    let space = private_space(&alice.did).map_err(|e| e.to_string())?;

    let early = access(bob)?;
    let no_space = cx.p(carol, "tools.umbrae.private.register", json!({}))?;
    report.check(
        "app private: before alice registers, getAccess {actor: palice} by bob: AccountNotFound; register by carol (no private space): SpaceNotFound",
        all(vec![err_is(&early, "AccountNotFound"), err_is(&no_space, "SpaceNotFound")]),
    );

    // Alice's private space, rules, two posts and her declaration.
    pds.post(
        "com.atproto.space.createSpace",
        &json!({ "spaceType": PRIVATE_SPACE_TYPE, "skey": SELF_RKEY, "policy": managed(&cx.app) }),
        &alice.auth(),
    )?
    .ok("createSpace private")?;
    let rules = |allow: Value| {
        space_put(
            pds,
            alice,
            &space,
            PRIVATE_RULES,
            SELF_RKEY,
            &json!({ "$type": PRIVATE_RULES, "allow": allow, "createdAt": CREATED,
                "updatedAt": datetime_ms(now_ms()), "approvalsInSpace": true }),
        )
    };
    let approved = json!([{ "$type": PRIVATE_RULE_APPROVED_FOLLOWERS }]);
    rules(approved.clone())?;
    let t0 = now_ms();
    let mut held = Vec::new();
    for (text, at) in [("PP1", t0 - 600_000), ("PP2", t0 - 300_000)] {
        let k = rk();
        let cid = space_put(
            pds,
            alice,
            &space,
            BSKY_POST,
            &k,
            &json!({ "$type": BSKY_POST, "text": text, "createdAt": datetime_ms(at) }),
        )?;
        let uri = space
            .record(&alice.did, BSKY_POST, &k)
            .map_err(|e| e.to_string())?
            .to_string();
        held.push((uri, cid));
    }
    let (pp1, pp1_cid) = held[0].clone();
    let (pp2, _) = held[1].clone();
    let pp1r = json!({ "uri": pp1, "cid": pp1_cid });
    pds.post(
        "com.atproto.repo.putRecord",
        &json!({ "repo": alice.did, "collection": PRIVATE_DECLARATION, "rkey": SELF_RKEY,
            "record": { "$type": PRIVATE_DECLARATION, "servingApp": cx.app, "createdAt": CREATED } }),
        &alice.auth(),
    )?
    .ok("putRecord declaration")?;
    let reg = cx.p(alice, "tools.umbrae.private.register", json!({}))?;
    let owner = until(|| access(alice), |r| r.status == 200)?;
    let own_adm = cx.q(
        alice,
        "tools.umbrae.private.getAdmitting",
        &[("actors", &alice.did)],
    )?;
    report.check(
        "app private: register by palice (private space with a managed policy naming the app, rules approvedFollowers, two posts, declaration): HTTP 200; her getAccess on herself {state: owner}; getAdmitting [palice] by her: [palice]",
        all(vec![
            want(reg.status == 200, "HTTP 200", show(&reg)),
            want(state_of(&owner) == "owner", "owner", show(&owner)),
            want(
                own_adm.json()["admitting"] == json!([alice.did]),
                "[palice]",
                show(&own_adm),
            ),
        ]),
    );
    let none = until(|| access(bob), |r| r.status == 200)?;
    let lr = list_posts(bob)?;
    let gr = records(bob, &[&pp1])?;
    let tl = timeline(bob)?;
    let adm = cx.q(
        bob,
        "tools.umbrae.private.getAdmitting",
        &[("actors", &alice.did), ("actors", &carol.did)],
    )?;
    report.check(
        "app private: pbob, not yet following: getAccess {state: none}; listRecords {actor: palice, collection: app.bsky.feed.post} empty; getRecords [PP1] notFound; getTimeline without PP1; getAdmitting [palice, pcarol] []",
        all(vec![
            want(state_of(&none) == "none", "none", show(&none)),
            want(lr.status == 200 && arr(&lr.json()["records"]).is_empty(), "empty", show(&lr)),
            want(types(&gr.json()["records"]) == [NOT_FOUND], "[notFound]", show(&gr)),
            want(tl.status == 200 && !tl_uris(&tl).contains(&pp1), "no PP1", show(&tl)),
            want(adm.json()["admitting"] == json!([]), "[]", show(&adm)),
        ]),
    );

    // Follow request, then approval.
    let rq = follow(bob, "tools.umbrae.private.requestFollow")?;
    let rs = access(bob)?;
    let lreq = cx.q(alice, "tools.umbrae.private.listRequests", &[])?;
    let fr = until(
        || cx.notes(alice, &["follow-request"]),
        |r| !arr(&r.json()["notifications"]).is_empty(),
    )?;
    report.check(
        "app private: requestFollow {actor: palice} by pbob: {state: requested}; getAccess requested; listRequests by palice lists pbob; palice gets a follow-request notification with author pbob",
        all(vec![
            want(s(&rq.json()["state"]) == "requested", "{state: requested}", show(&rq)),
            want(state_of(&rs) == "requested", "requested", show(&rs)),
            want(
                arr(&lreq.json()["requests"]).iter().any(|x| x["did"] == bob.did.as_str()),
                "pbob requested",
                show(&lreq),
            ),
            want(
                fr.json()["notifications"][0]["author"]["did"] == bob.did.as_str(),
                "follow-request by pbob",
                show(&fr),
            ),
        ]),
    );
    let ab = rk();
    let approve = |who: &Account, k: &str| {
        space_put(
            pds,
            alice,
            &space,
            PRIVATE_APPROVAL,
            k,
            &json!({ "$type": PRIVATE_APPROVAL, "subject": who.did, "createdAt": datetime_ms(now_ms()) }),
        )
    };
    approve(bob, &ab)?;
    let allowed = until(|| access(bob), |r| state_of(r) == "allowed")?;
    let lreq2 = cx.q(alice, "tools.umbrae.private.listRequests", &[])?;
    let fa = until(
        || cx.notes(bob, &["follow-approved"]),
        |r| !arr(&r.json()["notifications"]).is_empty(),
    )?;
    report.check(
        "app private: palice writes a tools.umbrae.private.approval of pbob in her private space (#approvedFollowers): pbob's getAccess {state: allowed, following: true}; the request leaves listRequests; pbob gets follow-approved with author palice",
        all(vec![
            want(
                state_of(&allowed) == "allowed" && allowed.json()["following"] == true,
                "allowed, following",
                show(&allowed),
            ),
            want(
                !arr(&lreq2.json()["requests"]).iter().any(|x| x["did"] == bob.did.as_str()),
                "no pbob request",
                show(&lreq2),
            ),
            want(
                fa.json()["notifications"][0]["author"]["did"] == alice.did.as_str(),
                "follow-approved by palice",
                show(&fa),
            ),
        ]),
    );

    // The read surface, for an approved follower.
    let gr = records(bob, &[&pp1])?;
    let grj = gr.json();
    let lr = list_posts(bob)?;
    let th = cx.q(bob, "tools.umbrae.private.getPostThread", &[("uri", &pp1)])?;
    let tl = until(|| timeline(bob), |r| tl_uris(r).contains(&pp1))?;
    let adm = cx.q(
        bob,
        "tools.umbrae.private.getAdmitting",
        &[("actors", &alice.did), ("actors", &carol.did)],
    )?;
    report.check(
        "app private: pbob, approved: getRecords [PP1] a record {uri, cid, author palice, value}; listRecords [PP2, PP1]; getPostThread {uri: PP1} a threadPost; getTimeline has PP2 then PP1; getAdmitting [palice, pcarol] [palice]",
        all(vec![
            want(
                grj["records"][0]["$type"] == RECORD
                    && grj["records"][0]["uri"] == pp1.as_str()
                    && grj["records"][0]["cid"] == pp1_cid.as_str()
                    && grj["records"][0]["author"] == alice.did.as_str()
                    && grj["records"][0]["value"]["text"] == "PP1",
                "the record",
                show(&gr),
            ),
            want(
                rec_uris(&lr.json()["records"]) == [pp2.clone(), pp1.clone()],
                "[PP2, PP1]",
                show(&lr),
            ),
            want(
                th.json()["thread"]["post"]["record"]["uri"] == pp1.as_str(),
                "threadPost PP1",
                show(&th),
            ),
            want(
                {
                    let u = tl_uris(&tl);
                    let (i2, i1) = (
                        u.iter().position(|x| *x == pp2),
                        u.iter().position(|x| *x == pp1),
                    );
                    matches!((i2, i1), (Some(a), Some(b)) if a < b)
                },
                "PP2 before PP1",
                show(&tl),
            ),
            want(adm.json()["admitting"] == json!([alice.did]), "[palice]", show(&adm)),
        ]),
    );
    // pbob replies inside. pcarol's reply there may be taken by the PDS
    // (the app answers no write for her, so she never enters the writer
    // set), but it's never served or notified.
    let reply_rec = |text: &str| {
        json!({ "$type": BSKY_POST, "text": text, "createdAt": datetime_ms(now_ms()),
            "reply": { "root": pp1r, "parent": pp1r } })
    };
    let (pb1, pbw) = try_put(pds, &space, bob, BSKY_POST, reply_rec("pbob inside"))?;
    let (pc1, pcw) = try_put(pds, &space, carol, BSKY_POST, reply_rec("pcarol inside"))?;
    let rn = until(
        || cx.notes(alice, &["reply"]),
        |r| rec_uris(&r.json()["notifications"]).contains(&pb1),
    )?;
    let rnn = arr(&rn.json()["notifications"])
        .into_iter()
        .find(|n| n["uri"] == pb1.as_str())
        .unwrap_or(Value::Null);
    let li = cx.q(
        alice,
        "tools.umbrae.private.listInteractions",
        &[("subject", &pp1)],
    )?;
    let liu = rec_uris(&li.json()["records"]);
    let pc_note = rec_uris(&rn.json()["notifications"]).contains(&pc1);
    let pc_rec = records(alice, &[&pc1])?;
    report.check(
        "app private: pbob writes a reply to PP1 into palice's private space: accepted; palice gets a reply notification {author pbob, reasonSubject PP1}; listInteractions {subject: PP1} lists it; pcarol's reply written there (not admitted) is never listed, notified or served",
        all(vec![
            want(pbw.status == 200, "pbob's write HTTP 200", show(&pbw)),
            want(
                rnn["author"]["did"] == bob.did.as_str() && rnn["reasonSubject"] == pp1.as_str(),
                "the reply row",
                show(&rn),
            ),
            want(
                liu.contains(&pb1) && !liu.contains(&pc1),
                "pbob's listed, pcarol's not",
                format!("{} (pcarol's write {})", show(&li), show(&pcw)),
            ),
            want(!pc_note, "no notification for pcarol's", show(&rn)),
            want(
                types(&pc_rec.json()["records"]) == [NOT_FOUND],
                "getRecords [pcarol's] by palice notFound",
                show(&pc_rec),
            ),
        ]),
    );
    let uc = cx.q(alice, "tools.umbrae.notification.getUnreadCount", &[])?;
    let us = cx.p(
        alice,
        "tools.umbrae.notification.updateSeen",
        json!({ "seenAt": datetime_ms(now_ms()) }),
    )?;
    let uc0 = cx.q(alice, "tools.umbrae.notification.getUnreadCount", &[])?;
    let nl = cx.notes(alice, &[])?;
    report.check(
        "app private: palice's getUnreadCount with pbob's reply unread is at least 1; after updateSeen {seenAt: now} it's 0 and listNotifications serves seenAt",
        all(vec![
            want(
                uc.json()["count"].as_u64().is_some_and(|c| c >= 1),
                "count >= 1",
                show(&uc),
            ),
            want(us.status == 200, "updateSeen HTTP 200", show(&us)),
            want(uc0.json()["count"] == 0, "count 0", show(&uc0)),
            want(!s(&nl.json()["seenAt"]).is_empty(), "seenAt", show(&nl)),
        ]),
    );

    // Withdrawing a request.
    let crq = follow(carol, "tools.umbrae.private.requestFollow")?;
    let cw = follow(carol, "tools.umbrae.private.withdrawRequest")?;
    let cs = access(carol)?;
    let lreq3 = cx.q(alice, "tools.umbrae.private.listRequests", &[])?;
    report.check(
        "app private: pcarol requests, then withdrawRequest {actor: palice}: requested, HTTP 200, then getAccess none and listRequests without her",
        all(vec![
            want(s(&crq.json()["state"]) == "requested", "requested", show(&crq)),
            want(cw.status == 200, "HTTP 200", show(&cw)),
            want(state_of(&cs) == "none", "none", show(&cs)),
            want(
                !arr(&lreq3.json()["requests"]).iter().any(|x| x["did"] == carol.did.as_str()),
                "no pcarol request",
                show(&lreq3),
            ),
        ]),
    );

    // #following and #mutuals, from the AppView stub.
    let set_follow = |a: &Account, b: &Account, on: bool| {
        let mut f = FOLLOWS.lock().unwrap();
        let k = (a.did.clone(), b.did.clone());
        if on {
            f.insert(k);
        } else {
            f.remove(&k);
        }
    };
    rules(
        json!([{ "$type": PRIVATE_RULE_APPROVED_FOLLOWERS }, { "$type": PRIVATE_RULE_FOLLOWING }]),
    )?;
    let before = until(|| access(erin), |r| r.status == 200)?;
    set_follow(alice, erin, true);
    let ea = until(|| access(erin), |r| state_of(r) == "allowed")?;
    let eg = records(erin, &[&pp1])?;
    let etl = timeline(erin)?;
    set_follow(erin, alice, true);
    let etl2 = until(|| timeline(erin), |r| tl_uris(r).contains(&pp1))?;
    report.check(
        "app private: rules [#approvedFollowers, #following]: perin is none while the stub has no follow; once palice follows perin (stub `following`): getAccess {state: allowed} without following true, getRecords [PP1] a record, but PP1 not in perin's getTimeline (she doesn't follow palice); once perin follows palice too, PP1 is in her timeline",
        all(vec![
            want(state_of(&before) == "none", "none before", show(&before)),
            want(
                state_of(&ea) == "allowed" && ea.json()["following"] != true,
                "allowed, not following",
                show(&ea),
            ),
            want(eg.json()["records"][0]["$type"] == RECORD, "record", show(&eg)),
            want(!tl_uris(&etl).contains(&pp1), "PP1 not in the timeline", show(&etl)),
            want(tl_uris(&etl2).contains(&pp1), "PP1 in the timeline", show(&etl2)),
        ]),
    );
    rules(
        json!([{ "$type": PRIVATE_RULE_APPROVED_FOLLOWERS }, { "$type": PRIVATE_RULE_MUTUALS }]),
    )?;
    set_follow(erin, alice, false);
    let one_way = until(|| access(erin), |r| state_of(r) == "none")?;
    set_follow(erin, alice, true);
    let mutual = until(|| access(erin), |r| state_of(r) == "allowed")?;
    set_follow(alice, erin, false);
    set_follow(erin, alice, false);
    let gone = until(|| access(erin), |r| state_of(r) == "none")?;
    report.check(
        "app private: rules [#approvedFollowers, #mutuals]: perin with only palice following her: none; with both follows: allowed; with neither: none",
        all(vec![
            want(state_of(&one_way) == "none", "one way: none", show(&one_way)),
            want(state_of(&mutual) == "allowed", "mutual: allowed", show(&mutual)),
            want(state_of(&gone) == "none", "neither: none", show(&gone)),
        ]),
    );
    rules(json!([{ "$type": PRIVATE_RULE_APPROVED_FOLLOWERS },
        { "$type": PRIVATE_RULE_LIST, "list": format!("at://{}/app.bsky.graph.list/3mbaaaaaalst2", alice.did) }]))?;
    std::thread::sleep(Duration::from_millis(2000));
    let el = access(erin)?;
    info(&format!(
        "known limit: rules with a #list rule admit nobody at Aurora-Locus; perin's getAccess under [#approvedFollowers, #list]: {}",
        show(&el)
    ));
    rules(approved.clone())?;

    // A hidden block: pdave, approved, is hidden-blocked by palice.
    approve(dave, &rk())?;
    let dok = until(|| access(dave), |r| state_of(r) == "allowed")?;
    let bl = blocks_space(&alice.did).map_err(|e| e.to_string())?;
    create_space(
        pds,
        alice,
        &bl,
        json!({ "$type": "com.atproto.personalspace.policy" }),
        "createSpace palice's blocks",
    )?;
    space_put(
        pds,
        alice,
        &bl,
        BSKY_BLOCK,
        &rk(),
        &json!({ "$type": BSKY_BLOCK, "subject": dave.did, "createdAt": CREATED }),
    )?;
    let t = delegation(pds, &bl.to_string(), alice)?;
    let hb = cx.put_delegations(alice, vec![token_entry(&bl, &t)])?;
    let blocked = until(|| access(dave), |r| state_of(r) == "blocked")?;
    let drq = follow(dave, "tools.umbrae.private.requestFollow")?;
    let dlr = list_posts(dave)?;
    let dgr = records(dave, &[&pp1])?;
    let dgj = dgr.json();
    let dtl = timeline(dave)?;
    let cgr = records(carol, &[&pp1])?;
    let duf = follow(dave, "tools.umbrae.private.unfollow")?;
    report.check(
        "app private: pdave approved (allowed), then palice hands the app her block space hiding pdave: putDelegations [ok]; pdave's getAccess {state: blocked}; requestFollow BlockedByActor; listRecords BlockedByActor; getRecords [PP1] a blockedPost {uri PP1, blocked, author palice}; getTimeline without PP1; pcarol's getRecords [PP1] notFound (no notice for a third party); pdave's unfollow answers {state: blocked}",
        all(vec![
            want(state_of(&dok) == "allowed", "allowed first", show(&dok)),
            want(statuses(&hb) == ["ok"], "[ok]", show(&hb)),
            want(state_of(&blocked) == "blocked", "blocked", show(&blocked)),
            err_is(&drq, "BlockedByActor"),
            err_is(&dlr, "BlockedByActor"),
            want(
                dgj["records"][0]["$type"] == BLOCKED
                    && dgj["records"][0]["uri"] == pp1.as_str()
                    && dgj["records"][0]["author"]["did"] == alice.did.as_str(),
                "blockedPost",
                show(&dgr),
            ),
            want(dtl.status == 200 && !tl_uris(&dtl).contains(&pp1), "no PP1", show(&dtl)),
            want(types(&cgr.json()["records"]) == [NOT_FOUND], "pcarol notFound", show(&cgr)),
            want(s(&duf.json()["state"]) == "blocked", "unfollow: blocked", show(&duf)),
        ]),
    );

    // A public block, from the stub: pfay, approved, blocks palice.
    approve(fay, &rk())?;
    let fok = until(|| access(fay), |r| state_of(r) == "allowed")?;
    BLOCKS
        .lock()
        .unwrap()
        .insert((fay.did.clone(), alice.did.clone()));
    let fs = until(|| access(fay), |r| state_of(r) != "allowed")?;
    let frq = follow(fay, "tools.umbrae.private.requestFollow")?;
    let flr = list_posts(fay)?;
    let fgr = records(fay, &[&pp1])?;
    BLOCKS.lock().unwrap().clear();
    report.check(
        "app private: pfay approved, then (stub) pfay publicly blocks palice: getAccess {state: none}; requestFollow NotAllowed; listRecords BlockedActor; getRecords [PP1] a blockedPost",
        all(vec![
            want(state_of(&fok) == "allowed", "allowed first", show(&fok)),
            want(state_of(&fs) == "none", "none", show(&fs)),
            err_is(&frq, "NotAllowed"),
            err_is(&flr, "BlockedActor"),
            want(fgr.json()["records"][0]["$type"] == BLOCKED, "blockedPost", show(&fgr)),
        ]),
    );

    // Unfollow.
    let uf = follow(bob, "tools.umbrae.private.unfollow")?;
    let bgr = records(bob, &[&pp1])?;
    let lreq4 = cx.q(alice, "tools.umbrae.private.listRequests", &[])?;
    let dep = arr(&lreq4.json()["departures"])
        .into_iter()
        .find(|d| d["did"] == bob.did.as_str());
    report.check(
        "app private: unfollow {actor: palice} by pbob: {state: none, following false or absent}; getRecords [PP1] notFound; palice's listRequests lists the departure {did pbob, approvals [his approval's key]}",
        all(vec![
            want(
                s(&uf.json()["state"]) == "none" && uf.json()["following"] != true,
                "none",
                show(&uf),
            ),
            want(types(&bgr.json()["records"]) == [NOT_FOUND], "notFound", show(&bgr)),
            want(
                dep.as_ref().is_some_and(|d| d["approvals"] == json!([ab])),
                "the departure",
                show(&lreq4),
            ),
        ]),
    );

    // private.move on the owner's PDS.
    let pm = pds
        .post(
            "com.atproto.repo.createRecord",
            &json!({ "repo": alice.did, "collection": BSKY_POST,
                "record": { "$type": BSKY_POST, "text": "public, then moved", "createdAt": datetime_ms(now_ms()) } }),
            &alice.auth(),
        )?
        .ok("palice's public post")?
        .json();
    let pm_rkey = s(&pm["uri"])
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_owned();
    let mv = |dir: &str| -> Result<(Vec<Resp>, bool), String> {
        let mut out = Vec::new();
        for _ in 0..20 {
            let r = pds.post(
                "tools.umbrae.private.move",
                &json!({ "direction": dir }),
                &alice.auth(),
            )?;
            let done = r.status != 200 || r.json()["done"] == true;
            out.push(r);
            if done {
                break;
            }
        }
        let ok = out
            .last()
            .is_some_and(|r| r.status == 200 && r.json()["done"] == true);
        Ok((out, ok))
    };
    let (calls, done) = mv("private")?;
    let first = &calls[0];
    if first.status == 501 || first.error_name() == "MethodNotImplemented" {
        info(&format!(
            "tools.umbrae.private.move isn't served by the PDS: {}",
            show(first)
        ));
    } else {
        let pub_get = |rkey: &str| {
            pds.get(
                "com.atproto.repo.getRecord",
                &[
                    ("repo", &alice.did),
                    ("collection", BSKY_POST),
                    ("rkey", rkey),
                ],
                &vec![],
            )
        };
        let gone = pub_get(&pm_rkey)?;
        let inside = pds.get(
            "com.atproto.space.getRecord",
            &[
                ("space", &space.to_string()),
                ("repo", &alice.did),
                ("collection", BSKY_POST),
                ("rkey", &pm_rkey),
            ],
            &alice.auth(),
        )?;
        let (back_calls, back_done) = mv("public")?;
        let back = pub_get(&pm_rkey)?;
        report.check(
            "app private: tools.umbrae.private.move {direction: private} on palice's PDS, repeated until done: her public post leaves the public repo and is in her private space at the same key; {direction: public} until done brings it back",
            all(vec![
                want(done, "done: true", calls.iter().map(show).collect::<Vec<_>>().join(" / ")),
                want(gone.status != 200, "public getRecord refused", show(&gone)),
                want(inside.status == 200, "in the space", show(&inside)),
                want(
                    back_done,
                    "back: done: true",
                    back_calls.iter().map(show).collect::<Vec<_>>().join(" / "),
                ),
                want(back.status == 200, "public again", show(&back)),
            ]),
        );
    }

    // Unregister.
    let ur = cx.p(alice, "tools.umbrae.private.unregister", json!({}))?;
    let after = until(|| access(bob), |r| r.error_name() == "AccountNotFound")?;
    report.check(
        "app private: unregister by palice: HTTP 200; pbob's getAccess {actor: palice} then AccountNotFound",
        all(vec![
            want(ur.status == 200, "HTTP 200", show(&ur)),
            err_is(&after, "AccountNotFound"),
        ]),
    );
    Ok(())
}
