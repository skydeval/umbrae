//! Refresh the upstream lexicon snapshot (`umbrae-lexicons/upstream/`).
//!
//! ```text
//! cargo run -p umbrae-lexicons --example refresh_upstream -- <A> <B> <R> <out>
//! ```
//!
//! - `<A>`, `<B>`: the `lexicons/` directories of bluesky-social/atproto
//!   and bluesky-social/bsky. Every JSON document is read; a record type is
//!   one whose `defs.main.type` is `record`. Each record's reference
//!   closure is resolved across both; a reference that resolves to nothing
//!   fails the refresh, naming it.
//! - `<R>`: `@atproto/pds/dist/lexicons/` copied out of the reference
//!   image. Each `.defs.js` whose `const main` is built with `l.record(`,
//!   and whose `$nsid` is on neither `A` nor `B`, is a record type; its
//!   relative `import … from "….defs.js"` lines are followed to their
//!   closure.
//! - `<out>`: the snapshot directory. `records/`, `defs/` and
//!   `reference-image/` are rewritten whole, so files nothing reaches any more
//!   are gone, and `SOURCES.json` is written from these environment
//!   variables: `ATPROTO_COMMIT`, `BSKY_COMMIT`, `IMAGE`, `IMAGE_REVISION`,
//!   `IMAGE_DIGEST` and `REFRESHED`.
//!
//! It prints the record types added, removed and changed since the old
//! snapshot. Changed means the closure hash differs, so formatting alone
//! never counts.

#[path = "../tests/canonical.rs"]
mod canonical;

use canonical::{canonical_json, closure_hash, is_record, json_closure, normalize_lf, Snapshot};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

fn read(p: &Path) -> Result<String, String> {
    std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn walk(dir: &Path, suffix: &str, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for e in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let p = e.map_err(|e| e.to_string())?.path();
        if p.is_dir() {
            walk(&p, suffix, out)?;
        } else if p.to_string_lossy().ends_with(suffix) {
            out.push(p);
        }
    }
    Ok(())
}

/// Every JSON document under `dir`, by id.
fn documents(dir: &Path, source: &str) -> Result<BTreeMap<String, (Value, String)>, String> {
    let mut files = Vec::new();
    walk(dir, ".json", &mut files)?;
    let mut out = BTreeMap::new();
    for p in files {
        let v: Value =
            serde_json::from_str(&read(&p)?).map_err(|e| format!("{}: {e}", p.display()))?;
        let Some(id) = v["id"].as_str().map(str::to_owned) else {
            continue;
        };
        if out.insert(id.clone(), (v, source.to_owned())).is_some() {
            return Err(format!("{id} appears twice in {source}"));
        }
    }
    Ok(out)
}

/// A generated file's `$nsid`, and whether its `main` is a record.
fn r_record(text: &str) -> Option<(String, bool)> {
    let nsid = text.lines().find_map(|l| {
        l.trim()
            .strip_prefix("const $nsid = \"")
            .and_then(|r| r.strip_suffix("\";"))
            .map(str::to_owned)
    })?;
    let record = text
        .lines()
        .any(|l| l.trim_start().starts_with("const main = ") && l.contains("l.record("));
    Some((nsid, record))
}

/// The relative `.defs.js` imports of the file at `path` (relative to the
/// root), resolved to root-relative paths.
fn r_imports(path: &str, text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for l in text.lines() {
        let l = l.trim();
        if !l.starts_with("import ") {
            continue;
        }
        let Some(spec) = l.split('"').nth(1) else {
            continue;
        };
        if !spec.starts_with('.') || !spec.ends_with(".defs.js") {
            continue;
        }
        let mut parts: Vec<String> = path.split('/').map(str::to_owned).collect();
        parts.pop();
        for c in Path::new(spec).components() {
            match c {
                Component::CurDir => {}
                Component::ParentDir => {
                    parts
                        .pop()
                        .ok_or_else(|| format!("{path}: {spec} leaves the tree"))?;
                }
                Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
                _ => return Err(format!("{path}: odd import {spec}")),
            }
        }
        out.push(parts.join("/"));
    }
    Ok(out)
}

fn write(p: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    std::fs::write(p, text).map_err(|e| format!("{}: {e}", p.display()))
}

/// Sorted keys, two-space indent and a trailing newline.
fn pretty(v: &Value) -> String {
    let sorted: Value = serde_json::from_str(&canonical_json(v)).expect("canonical JSON parses");
    let mut s = serde_json::to_string_pretty(&sorted).expect("serializes");
    s.push('\n');
    s
}

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [a, b, r, out] = args.as_slice() else {
        return Err(
            "usage: refresh_upstream <A lexicons> <B lexicons> <R dist/lexicons> <out>".into(),
        );
    };
    let (r, out) = (Path::new(r), Path::new(out));
    let old: BTreeMap<String, String> = match Snapshot::load(out) {
        Ok(s) => s
            .record_types()
            .into_iter()
            .filter_map(|n| s.hash(&n).ok().map(|h| (n, h)))
            .collect(),
        Err(_) => BTreeMap::new(),
    };

    // A and B: every document, then each record type's closure.
    let mut all = documents(Path::new(a), "atproto")?;
    for (id, d) in documents(Path::new(b), "bsky")? {
        if all.insert(id.clone(), d).is_some() {
            return Err(format!("{id} is in both atproto and bsky"));
        }
    }
    let pool: BTreeMap<String, Value> = all
        .iter()
        .map(|(k, (v, _))| (k.clone(), v.clone()))
        .collect();
    let records: BTreeSet<String> = pool
        .iter()
        .filter(|(_, v)| is_record(v))
        .map(|(k, _)| k.clone())
        .collect();
    let mut reached = BTreeSet::new();
    let mut new_hashes = BTreeMap::new();
    for nsid in &records {
        let members =
            json_closure(&pool, nsid).map_err(|e| format!("unresolvable reference: {e}"))?;
        let texts: Vec<(String, String)> = members
            .iter()
            .map(|m| (m.clone(), canonical_json(&pool[m])))
            .collect();
        new_hashes.insert(
            nsid.clone(),
            closure_hash(texts.iter().map(|(n, c)| (n.as_str(), c.as_str()))),
        );
        reached.extend(members);
    }

    // R: record types on neither main, and their import closures.
    let mut js = Vec::new();
    walk(r, ".defs.js", &mut js)?;
    let mut r_text = BTreeMap::new();
    for p in &js {
        let rel = p
            .strip_prefix(r)
            .map_err(|e| e.to_string())?
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        r_text.insert(rel, normalize_lf(&read(p)?));
    }
    let mut r_records: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (path, text) in &r_text {
        let Some((nsid, true)) = r_record(text) else {
            continue;
        };
        if pool.contains_key(&nsid) {
            continue;
        }
        let mut seen = BTreeSet::new();
        let mut todo = vec![path.clone()];
        while let Some(p) = todo.pop() {
            if !seen.insert(p.clone()) {
                continue;
            }
            let t = r_text
                .get(&p)
                .ok_or_else(|| format!("unresolvable import: {nsid} reaches {p}"))?;
            todo.extend(r_imports(&p, t)?);
        }
        let mut files = vec![path.clone()];
        files.extend(seen.into_iter().filter(|p| p != path));
        let h = closure_hash(files.iter().map(|f| (f.as_str(), r_text[f].as_str())));
        if r_records.insert(nsid.clone(), files).is_some() {
            return Err(format!("{nsid} is generated twice in the image"));
        }
        new_hashes.insert(nsid, h);
    }

    // Write the snapshot whole.
    for d in ["records", "defs", "reference-image"] {
        let p = out.join(d);
        if p.exists() {
            std::fs::remove_dir_all(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        }
    }
    let mut files = BTreeMap::new();
    for id in &reached {
        let (v, source) = &all[id];
        let dir = if records.contains(id) {
            "records"
        } else {
            "defs"
        };
        let rel = format!("{dir}/{id}.json");
        write(&out.join(&rel), &pretty(v))?;
        files.insert(rel, json!(source));
    }
    let r_files: BTreeSet<&String> = r_records.values().flatten().collect();
    for f in r_files {
        let rel = format!("reference-image/{f}");
        write(&out.join(&rel), &r_text[f])?;
        files.insert(rel, json!("referenceImage"));
    }
    let sources = json!({
        "refreshed": env("REFRESHED"),
        "atproto": { "repo": "https://github.com/bluesky-social/atproto", "path": "lexicons", "commit": env("ATPROTO_COMMIT") },
        "bsky": { "repo": "https://github.com/bluesky-social/bsky", "path": "lexicons", "commit": env("BSKY_COMMIT") },
        "referenceImage": {
            "image": env("IMAGE"),
            "revision": env("IMAGE_REVISION"),
            "digest": env("IMAGE_DIGEST"),
            "path": "@atproto/pds/dist/lexicons",
            "records": r_records,
        },
        "files": files,
    });
    write(&out.join("SOURCES.json"), &pretty(&sources))?;

    // The diff against the old snapshot.
    let mut any = false;
    for (n, h) in &new_hashes {
        match old.get(n) {
            None => println!("added   {n} {h}"),
            Some(o) if o != h => println!("changed {n} {h}"),
            Some(_) => continue,
        }
        any = true;
    }
    for n in old.keys().filter(|n| !new_hashes.contains_key(*n)) {
        println!("removed {n}");
        any = true;
    }
    if !any {
        println!("no record type added, removed or changed");
    }
    println!(
        "{} record types: {} from atproto and bsky, {} from the reference image",
        new_hashes.len(),
        records.len(),
        r_records.len()
    );
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("refresh_upstream: {e}");
        std::process::exit(1);
    }
}
