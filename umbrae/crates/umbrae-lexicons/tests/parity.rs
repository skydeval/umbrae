//! Lexicon parity: every upstream record type has an Umbrae equivalent, is
//! a gap, or is not applicable with a reason, and nothing upstream
//! changed since it was last reviewed.
//!
//! `parity.json` maps each record type of the snapshot in `upstream/`
//! (refreshed by `scripts/refresh-upstream-lexicons.sh`, never fetched
//! here). The check fails when:
//! 1. a record type in the snapshot has no entry in `records` or
//!    `outOfScope`;
//! 2. an entry names a record type the snapshot doesn't have (unless it's
//!    marked `"removedUpstream": true`);
//! 3. a record type's closure hash differs from its `reviewed`;
//! 4. the snapshot is incomplete: a reference along a closure resolves to
//!    nothing, or a closure file `SOURCES.json` lists isn't there;
//! 5. an entry is malformed: `n/a` without a `reason`, `gap` without a
//!    `plan`, `covered` without `umbrae`, another `status`, or no
//!    `reviewed`;
//! 6. an equivalent isn't real: a `tools.umbrae.*` NSID that isn't a
//!    record lexicon, or a native one its `spaceType` doesn't declare
//!    (infrastructure records, written by the PDS, aren't declared);
//! 7. a space type declares a collection outside `tools.umbrae.*` that the
//!    map doesn't list as native there, or declares both a native NSID and
//!    its `tools.umbrae.*` twin.
//!
//! The fixture tests build small snapshots and show each failure fires, and
//! that line endings, indentation and key order don't.

#[path = "canonical.rs"]
mod canonical;

use canonical::{closure_hash, normalize_lf, Snapshot};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// One failure: its rule and what it's about.
type Failure = (u8, String);

fn lexicon_main(lexicons: &[(&str, &str)], nsid: &str) -> Option<Value> {
    let (_, doc) = lexicons.iter().find(|(n, _)| *n == nsid)?;
    let v: Value = serde_json::from_str(doc).ok()?;
    Some(v["defs"]["main"].clone())
}

/// The space types among `lexicons`, with their declared collections.
fn space_types(lexicons: &[(&str, &str)]) -> BTreeMap<String, BTreeSet<String>> {
    lexicons
        .iter()
        .filter_map(|(n, _)| {
            let main = lexicon_main(lexicons, n)?;
            (main["type"] == "space").then(|| {
                let cols = main["collections"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                (n.to_string(), cols)
            })
        })
        .collect()
}

fn check(snap: &Snapshot, map: &Value, lexicons: &[(&str, &str)]) -> Vec<Failure> {
    let mut out = Vec::new();
    let empty = serde_json::Map::new();
    let records = map["records"].as_object().unwrap_or(&empty);
    let out_of_scope = map["outOfScope"].as_object().unwrap_or(&empty);
    let upstream = snap.record_types();

    // 4: every closure resolves, mapped or not; and records/ holds records.
    for id in &snap.records {
        if !canonical::is_record(&snap.docs[id]) {
            out.push((4, format!("records/{id}.json isn't a record type")));
        }
    }
    let mut hashes = BTreeMap::new();
    for nsid in &upstream {
        match snap.hash(nsid) {
            Ok(h) => {
                hashes.insert(nsid.clone(), h);
            }
            Err(e) => out.push((4, e)),
        }
    }
    // 1: unmapped upstream record types.
    for nsid in &upstream {
        if !records.contains_key(nsid) && !out_of_scope.contains_key(nsid) {
            out.push((1, format!("{nsid} is unmapped")));
        }
    }
    // 2: stale entries.
    for (nsid, e) in records.iter().chain(out_of_scope.iter()) {
        if !upstream.contains(nsid) && e["removedUpstream"] != true {
            out.push((2, format!("{nsid} isn't upstream any more")));
        }
    }
    let spaces = space_types(lexicons);
    for (nsid, e) in records {
        // 5: the entry's shape.
        let text = |k: &str| e[k].as_str().is_some_and(|s| !s.is_empty());
        match e["status"].as_str() {
            Some("n/a") if !text("reason") => out.push((5, format!("{nsid}: n/a needs a reason"))),
            Some("gap") if !text("plan") => out.push((5, format!("{nsid}: gap needs a plan"))),
            Some("covered") if e["umbrae"].as_array().is_none_or(Vec::is_empty) => {
                out.push((5, format!("{nsid}: covered needs umbrae")))
            }
            Some("n/a" | "gap" | "covered") => {}
            other => out.push((5, format!("{nsid}: status {other:?}"))),
        }
        // 3: the upstream record changed since its review.
        match (e["reviewed"].as_str(), hashes.get(nsid)) {
            (None, _) => out.push((5, format!("{nsid}: no reviewed hash"))),
            (Some(r), Some(h)) if r != h => {
                let members = snap
                    .members(nsid)
                    .map(|m| m.into_iter().map(|(n, _)| n).collect::<Vec<_>>().join(", "))
                    .unwrap_or_default();
                out.push((
                    3,
                    format!("{nsid} changed upstream: {h} (closure: {members})"),
                ));
            }
            _ => {}
        }
        // 6: the equivalents are real.
        for u in e["umbrae"].as_array().into_iter().flatten() {
            let Some(n) = u["nsid"].as_str() else {
                out.push((6, format!("{nsid}: an equivalent without nsid")));
                continue;
            };
            if n.starts_with("tools.umbrae.") {
                let ok = lexicon_main(lexicons, n).is_some_and(|m| m["type"] == "record");
                if !ok {
                    out.push((6, format!("{nsid}: {n} isn't an Umbrae record lexicon")));
                }
            }
            if u["native"] == true && u["infrastructure"] != true {
                let st = u["spaceType"].as_str().unwrap_or_default();
                if !spaces.get(st).is_some_and(|c| c.contains(n)) {
                    out.push((6, format!("{nsid}: {st} doesn't declare native {n}")));
                }
            }
        }
    }
    // 7: one concept per space type.
    let native_in = |st: &str, n: &str| {
        records.values().any(|e| {
            e["umbrae"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|u| u["native"] == true && u["nsid"] == n && u["spaceType"] == st)
        })
    };
    for (st, cols) in &spaces {
        for c in cols.iter().filter(|c| !c.starts_with("tools.umbrae.")) {
            if !native_in(st, c) {
                out.push((
                    7,
                    format!("{st} declares {c}, which the map doesn't list as native there"),
                ));
            }
        }
    }
    for (nsid, e) in records {
        for (st, cols) in &spaces {
            let here: Vec<&Value> = e["umbrae"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|u| u["spaceType"] == st.as_str())
                .filter(|u| u["nsid"].as_str().is_some_and(|n| cols.contains(n)))
                .collect();
            let native = here.iter().any(|u| u["native"] == true);
            let twin = here.iter().any(|u| {
                u["nsid"]
                    .as_str()
                    .is_some_and(|n| n.starts_with("tools.umbrae."))
            });
            if native && twin {
                out.push((
                    7,
                    format!("{st} declares both the native {nsid} and a tools.umbrae twin"),
                ));
            }
        }
    }
    out
}

fn manifest(p: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(p)
}

#[test]
fn the_map_covers_the_snapshot() {
    let snap = Snapshot::load(&manifest("upstream")).expect("the snapshot loads");
    let map: Value =
        serde_json::from_str(&std::fs::read_to_string(manifest("parity.json")).unwrap()).unwrap();
    let failures = check(&snap, &map, umbrae_lexicons::LEXICONS);
    assert!(
        failures.is_empty(),
        "parity failures:\n{}",
        failures
            .iter()
            .map(|(r, m)| format!("  rule {r}: {m}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    // Not vacuous: the snapshot has both sources, and every entry was
    // hashed and matched.
    assert!(snap.records.len() >= 20 && !snap.r_records.is_empty());
    assert_eq!(
        map["records"].as_object().unwrap().len() + map["outOfScope"].as_object().unwrap().len(),
        snap.record_types().len()
    );
}

// ---- Fixtures.

static N: AtomicUsize = AtomicUsize::new(0);

/// A fixture snapshot on disk, removed on drop.
struct Fixture {
    dir: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn record_doc(id: &str, props: Value) -> Value {
    json!({ "lexicon": 1, "id": id, "defs": { "main": { "type": "record", "key": "tid",
        "record": { "type": "object", "properties": props } } } })
}

/// The pristine fixture: three JSON records (`a` reaches `x` in a defs
/// document, which reaches a second one; `b` reaches `y` there and a local
/// def; `c` reaches nothing), and two reference-image records, one of
/// which imports a second file.
fn docs() -> BTreeMap<String, Value> {
    let mut b = record_doc(
        "app.example.b",
        json!({ "u": { "type": "union", "refs": ["app.example.defs#y", "#local"] } }),
    );
    b["defs"]["local"] = json!({ "type": "object", "properties": {} });
    BTreeMap::from([
        (
            "records/app.example.a".to_owned(),
            record_doc(
                "app.example.a",
                json!({ "x": { "type": "ref", "ref": "app.example.defs#x" }, "n": { "type": "integer" } }),
            ),
        ),
        ("records/app.example.b".to_owned(), b),
        (
            "records/app.example.c".to_owned(),
            record_doc("app.example.c", json!({ "s": { "type": "string" } })),
        ),
        (
            "defs/app.example.defs".to_owned(),
            json!({ "lexicon": 1, "id": "app.example.defs", "defs": {
                "x": { "type": "object", "properties": { "r": { "type": "ref", "ref": "com.example.strong" } } },
                "y": { "type": "object", "properties": { "s": { "type": "string" } } } } }),
        ),
        (
            "defs/com.example.strong".to_owned(),
            json!({ "lexicon": 1, "id": "com.example.strong", "defs": { "main": {
                "type": "object", "properties": { "uri": { "type": "string" } } } } }),
        ),
    ])
}

fn js() -> BTreeMap<String, String> {
    BTreeMap::from([
        (
            "com/example/thing.defs.js".to_owned(),
            "import * as Dep from \"./dep.defs.js\";\nconst $nsid = \"com.example.thing\";\nconst main = l.record(\"any\", $nsid, l.object({}));\n".to_owned(),
        ),
        (
            "com/example/dep.defs.js".to_owned(),
            "const $nsid = \"com.example.dep\";\nconst main = l.object({ a: l.string() });\n".to_owned(),
        ),
        (
            "org/other/rec.defs.js".to_owned(),
            "const $nsid = \"org.other.rec\";\nconst main = l.record(\"any\", $nsid, l.object({}));\n".to_owned(),
        ),
    ])
}

fn sources() -> Value {
    json!({ "referenceImage": { "records": {
        "com.example.thing": ["com/example/thing.defs.js", "com/example/dep.defs.js"],
        "org.other.rec": ["org/other/rec.defs.js"] } } })
}

fn write_fixture(
    docs: &BTreeMap<String, Value>,
    js: &BTreeMap<String, String>,
    sources: &Value,
    style: fn(&Value) -> String,
    crlf: bool,
) -> Fixture {
    let n = N.fetch_add(1, Ordering::SeqCst);
    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("parity-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let put = |rel: &str, text: &str| {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let text = if crlf {
            text.replace('\n', "\r\n")
        } else {
            text.to_owned()
        };
        std::fs::write(p, text).unwrap();
    };
    for (k, v) in docs {
        put(&format!("{k}.json"), &style(v));
    }
    for (k, v) in js {
        put(&format!("reference-image/{k}"), v);
    }
    put("SOURCES.json", &style(sources));
    Fixture { dir }
}

fn two_space(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap() + "\n"
}

/// Four-space indent, with every object's keys reversed.
fn four_space_reversed(v: &Value) -> String {
    fn rev(v: &Value, depth: usize, out: &mut String) {
        let pad = |d: usize| "    ".repeat(d);
        match v {
            Value::Object(m) => {
                out.push_str("{\n");
                let keys: Vec<_> = m.keys().rev().collect();
                for (i, k) in keys.iter().enumerate() {
                    out.push_str(&pad(depth + 1));
                    out.push_str(&serde_json::to_string(k).unwrap());
                    out.push_str(": ");
                    rev(&m[*k], depth + 1, out);
                    if i + 1 < keys.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&pad(depth));
                out.push('}');
            }
            Value::Array(a) => {
                out.push('[');
                for (i, x) in a.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    rev(x, depth, out);
                }
                out.push(']');
            }
            leaf => out.push_str(&serde_json::to_string(leaf).unwrap()),
        }
    }
    let mut s = String::new();
    rev(v, 0, &mut s);
    s
}

const FX_LEXICONS: &[(&str, &str)] = &[
    (
        "tools.umbrae.fx",
        r#"{"lexicon":1,"id":"tools.umbrae.fx","defs":{"main":{"type":"record","key":"tid","record":{"type":"object","properties":{}}}}}"#,
    ),
    (
        "tools.umbrae.fxquery",
        r#"{"lexicon":1,"id":"tools.umbrae.fxquery","defs":{"main":{"type":"query"}}}"#,
    ),
    (
        "tools.umbrae.fxspace",
        r#"{"lexicon":1,"id":"tools.umbrae.fxspace","defs":{"main":{"type":"space","key":"any","collections":["tools.umbrae.fx","app.example.c"]}}}"#,
    ),
    (
        "tools.umbrae.fxother",
        r#"{"lexicon":1,"id":"tools.umbrae.fxother","defs":{"main":{"type":"space","key":"any","collections":["tools.umbrae.fx"]}}}"#,
    ),
];

/// The pristine map, with each `reviewed` computed from the pristine
/// fixture.
fn fixture_map() -> Value {
    let f = write_fixture(&docs(), &js(), &sources(), two_space, false);
    let snap = Snapshot::load(&f.dir).unwrap();
    let h = |n: &str| snap.hash(n).unwrap();
    json!({
        "records": {
            "app.example.a": { "status": "covered", "reviewed": h("app.example.a"),
                "umbrae": [{ "nsid": "tools.umbrae.fx", "spaceType": "tools.umbrae.fxspace" }] },
            "app.example.b": { "status": "gap", "plan": "later", "reviewed": h("app.example.b") },
            "app.example.c": { "status": "covered", "reviewed": h("app.example.c"),
                "umbrae": [{ "nsid": "app.example.c", "native": true, "spaceType": "tools.umbrae.fxspace" }] },
            "com.example.thing": { "status": "n/a", "reason": "because", "reviewed": h("com.example.thing") }
        },
        "outOfScope": { "org.other.rec": "third party" }
    })
}

/// Run the check on a variant of the fixture.
fn run_with(
    docs: BTreeMap<String, Value>,
    js: BTreeMap<String, String>,
    map: &Value,
    lexicons: &[(&str, &str)],
) -> Vec<Failure> {
    let f = write_fixture(&docs, &js, &sources(), two_space, false);
    let snap = Snapshot::load(&f.dir).unwrap();
    check(&snap, map, lexicons)
}

fn rules(f: &[Failure]) -> BTreeSet<(u8, String)> {
    f.iter()
        .map(|(r, m)| {
            (
                *r,
                m.split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_end_matches(':')
                    .to_owned(),
            )
        })
        .collect()
}

fn one(rule: u8, about: &str) -> BTreeSet<(u8, String)> {
    BTreeSet::from([(rule, about.to_owned())])
}

#[test]
fn the_pristine_fixture_passes() {
    assert_eq!(run_with(docs(), js(), &fixture_map(), FX_LEXICONS), vec![]);
}

#[test]
fn line_endings_indentation_and_key_order_pass() {
    let map = fixture_map();
    let f = write_fixture(&docs(), &js(), &sources(), four_space_reversed, true);
    // The files on disk really are different.
    let raw = std::fs::read_to_string(f.dir.join("records/app.example.a.json")).unwrap();
    assert!(raw.contains("{\r\n    \""), "{raw}");
    assert_ne!(raw, two_space(&docs()["records/app.example.a"]));
    assert!(
        std::fs::read_to_string(f.dir.join("reference-image/com/example/thing.defs.js"))
            .unwrap()
            .contains("\r\n")
    );
    let snap = Snapshot::load(&f.dir).unwrap();
    assert_eq!(check(&snap, &map, FX_LEXICONS), vec![]);
    // And LF normalization is what makes the JS pass.
    assert_eq!(normalize_lf("a\r\nb\rc\n"), "a\nb\nc\n");
}

#[test]
fn an_extra_upstream_record_fails() {
    let mut d = docs();
    d.insert(
        "records/app.example.d".into(),
        record_doc("app.example.d", json!({})),
    );
    assert_eq!(
        rules(&run_with(d, js(), &fixture_map(), FX_LEXICONS)),
        one(1, "app.example.d")
    );
    // A new record in the image, too.
    let mut j = js();
    j.insert(
        "org/new/rec.defs.js".into(),
        "const $nsid = \"org.new.rec\";\n".into(),
    );
    let mut s = sources();
    s["referenceImage"]["records"]["org.new.rec"] = json!(["org/new/rec.defs.js"]);
    let f = write_fixture(&docs(), &j, &s, two_space, false);
    let snap = Snapshot::load(&f.dir).unwrap();
    assert_eq!(
        rules(&check(&snap, &fixture_map(), FX_LEXICONS)),
        one(1, "org.new.rec")
    );
}

#[test]
fn a_deleted_entry_fails() {
    let mut map = fixture_map();
    map["records"]
        .as_object_mut()
        .unwrap()
        .remove("app.example.b");
    assert_eq!(
        rules(&run_with(docs(), js(), &map, FX_LEXICONS)),
        one(1, "app.example.b")
    );
    let mut map = fixture_map();
    map["outOfScope"]
        .as_object_mut()
        .unwrap()
        .remove("org.other.rec");
    assert_eq!(
        rules(&run_with(docs(), js(), &map, FX_LEXICONS)),
        one(1, "org.other.rec")
    );
}

#[test]
fn a_stale_entry_fails_unless_marked_removed() {
    let mut map = fixture_map();
    map["records"]["app.example.gone"] =
        json!({ "status": "gap", "plan": "x", "reviewed": "sha256:00" });
    assert_eq!(
        rules(&run_with(docs(), js(), &map, FX_LEXICONS)),
        one(2, "app.example.gone")
    );
    map["records"]["app.example.gone"]["removedUpstream"] = json!(true);
    assert_eq!(run_with(docs(), js(), &map, FX_LEXICONS), vec![]);
}

#[test]
fn a_changed_record_document_fails() {
    let mut d = docs();
    d.get_mut("records/app.example.a").unwrap()["defs"]["main"]["record"]["properties"]["n"]
        ["maximum"] = json!(10);
    let f = run_with(d, js(), &fixture_map(), FX_LEXICONS);
    assert_eq!(rules(&f), one(3, "app.example.a"));
    // The message lists the closure.
    assert!(
        f[0].1
            .contains("app.example.a, app.example.defs, com.example.strong"),
        "{}",
        f[0].1
    );
}

#[test]
fn a_changed_definition_trips_every_record_that_reaches_it_and_no_other() {
    // app.example.defs: reached by a (through x) and by b (through y).
    let mut d = docs();
    d.get_mut("defs/app.example.defs").unwrap()["defs"]["y"]["description"] = json!("new");
    assert_eq!(
        rules(&run_with(d, js(), &fixture_map(), FX_LEXICONS)),
        BTreeSet::from([(3, "app.example.a".into()), (3, "app.example.b".into())])
    );
    // com.example.strong: reached only by a, through x.
    let mut d = docs();
    d.get_mut("defs/com.example.strong").unwrap()["defs"]["main"]["properties"]["cid"] =
        json!({ "type": "string" });
    assert_eq!(
        rules(&run_with(d, js(), &fixture_map(), FX_LEXICONS)),
        one(3, "app.example.a")
    );
}

#[test]
fn a_changed_import_in_the_image_fails() {
    let mut j = js();
    j.insert(
        "com/example/dep.defs.js".into(),
        "const $nsid = \"com.example.dep\";\nconst main = l.object({ a: l.integer() });\n".into(),
    );
    assert_eq!(
        rules(&run_with(docs(), j, &fixture_map(), FX_LEXICONS)),
        one(3, "com.example.thing")
    );
}

#[test]
fn an_incomplete_snapshot_fails() {
    // A dangling reference.
    let mut d = docs();
    d.get_mut("records/app.example.b").unwrap()["defs"]["main"]["record"]["properties"]["u"]
        ["refs"][0] = json!("app.example.defs#nope");
    let f = run_with(d, js(), &fixture_map(), FX_LEXICONS);
    assert_eq!(rules(&f), one(4, "app.example.b"));
    assert!(f[0].1.contains("app.example.defs#nope"), "{}", f[0].1);
    // A document nothing provides.
    let mut d = docs();
    d.remove("defs/com.example.strong");
    assert_eq!(
        rules(&run_with(d, js(), &fixture_map(), FX_LEXICONS)),
        one(4, "app.example.defs")
    );
    // A closure file of the image missing.
    let mut j = js();
    j.remove("com/example/dep.defs.js");
    assert_eq!(
        rules(&run_with(docs(), j, &fixture_map(), FX_LEXICONS)),
        one(4, "com.example.thing")
    );
}

#[test]
fn malformed_entries_fail() {
    for (nsid, key, value) in [
        ("app.example.a", "status", json!("maybe")),
        ("com.example.thing", "reason", json!("")),
        ("app.example.b", "plan", Value::Null),
        ("app.example.a", "umbrae", json!([])),
        ("app.example.c", "reviewed", Value::Null),
    ] {
        let mut map = fixture_map();
        if value.is_null() {
            map["records"][nsid].as_object_mut().unwrap().remove(key);
        } else {
            map["records"][nsid][key] = value;
        }
        assert_eq!(
            rules(&run_with(docs(), js(), &map, FX_LEXICONS)),
            one(5, nsid),
            "{nsid} {key}"
        );
    }
}

#[test]
fn an_equivalent_that_isnt_real_fails() {
    // A tools.umbrae name with no lexicon, and one that isn't a record.
    for fake in ["tools.umbrae.nope", "tools.umbrae.fxquery"] {
        let mut map = fixture_map();
        map["records"]["app.example.a"]["umbrae"][0]["nsid"] = json!(fake);
        assert_eq!(
            rules(&run_with(docs(), js(), &map, FX_LEXICONS)),
            one(6, "app.example.a"),
            "{fake}"
        );
    }
    // A native equivalent its space type doesn't declare. (The type that
    // does declare it now has a collection nothing maps: rule 7.)
    let mut map = fixture_map();
    map["records"]["app.example.c"]["umbrae"][0]["spaceType"] = json!("tools.umbrae.fxother");
    assert_eq!(
        rules(&run_with(docs(), js(), &map, FX_LEXICONS)),
        BTreeSet::from([
            (6, "app.example.c".into()),
            (7, "tools.umbrae.fxspace".into())
        ])
    );
    // Infrastructure records aren't declared, and that's fine.
    let mut map = fixture_map();
    let reviewed = map["records"]["com.example.thing"]["reviewed"].clone();
    map["records"]["com.example.thing"] = json!({ "status": "covered", "reviewed": reviewed,
        "umbrae": [{ "nsid": "com.example.thing", "native": true, "infrastructure": true }] });
    assert_eq!(run_with(docs(), js(), &map, FX_LEXICONS), vec![]);
}

#[test]
fn one_concept_per_space_type() {
    // A declared native collection the map doesn't list.
    let lex: Vec<(&str, &str)> = FX_LEXICONS
        .iter()
        .map(|(n, d)| {
            if *n == "tools.umbrae.fxother" {
                (*n, r#"{"lexicon":1,"id":"tools.umbrae.fxother","defs":{"main":{"type":"space","key":"any","collections":["tools.umbrae.fx","app.example.zzz"]}}}"#)
            } else {
                (*n, *d)
            }
        })
        .collect();
    assert_eq!(
        rules(&run_with(docs(), js(), &fixture_map(), &lex)),
        one(7, "tools.umbrae.fxother")
    );
    // A native record and its tools.umbrae twin in one space type.
    let mut map = fixture_map();
    map["records"]["app.example.c"]["umbrae"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "nsid": "tools.umbrae.fx", "spaceType": "tools.umbrae.fxspace" }));
    assert_eq!(
        rules(&run_with(docs(), js(), &map, FX_LEXICONS)),
        one(7, "tools.umbrae.fxspace")
    );
}

#[test]
fn the_closure_hash_separates_members() {
    // Moving bytes across a member boundary changes the hash.
    let a = closure_hash([("x", "ab"), ("y", "c")]);
    let b = closure_hash([("x", "a"), ("y", "bc")]);
    assert_ne!(a, b);
    assert!(a.starts_with("sha256:") && a.len() == "sha256:".len() + 64);
}
