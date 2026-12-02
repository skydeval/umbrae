//! The upstream snapshot's shared rules: canonical forms, reference
//! closures and the closure hash. Used by `tests/parity.rs` and by the
//! `refresh_upstream` example (both `#[path]`-include this file), so the
//! hash the refresh prints is the hash the test checks.
//!
//! - **The reference closure** of a JSON record type is its document plus
//!   every document holding a definition reached from it by `ref` or
//!   `union` (`nsid`, `nsid#def` or a local `#def`), followed to the end.
//!   The walk starts from every definition of the record's own document;
//!   in other documents it follows only the definitions reached.
//! - **The closure hash** is `sha256:` and the hex SHA-256 over the
//!   members in order: the record first, then the rest sorted by name
//!   (NSID, or path for the reference image's files). Each member is its
//!   name, a newline, its length in bytes, a newline and its content: a
//!   JSON document in canonical compact form (keys sorted at every level,
//!   no whitespace), or a `.defs.js` file with line endings normalized to
//!   LF. Line endings, indentation and key order never change the hash;
//!   any change of content does.
#![allow(dead_code)]

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

/// A JSON document's canonical compact form.
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("a string serializes"));
                out.push(':');
                write_canonical(&m[k], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out);
            }
            out.push(']');
        }
        leaf => out.push_str(&serde_json::to_string(leaf).expect("a leaf serializes")),
    }
}

/// A text file with CRLF (and lone CR) line endings normalized to LF.
pub fn normalize_lf(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

/// The closure hash over `(name, content)` members, in the order given.
pub fn closure_hash<'a>(members: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let mut h = Sha256::new();
    for (name, content) in members {
        h.update(name.as_bytes());
        h.update(b"\n");
        h.update(content.len().to_string().as_bytes());
        h.update(b"\n");
        h.update(content.as_bytes());
    }
    let digest = h.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    format!("sha256:{hex}")
}

/// Whether a lexicon document is a record type: `defs.main.type` is
/// `record`.
pub fn is_record(doc: &Value) -> bool {
    doc["defs"]["main"]["type"] == "record"
}

/// Every reference a definition makes: the `ref` of each `ref` and the
/// `refs` of each `union`, anywhere inside it.
pub fn refs_in(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            match m.get("type").and_then(Value::as_str) {
                Some("ref") => {
                    if let Some(r) = m.get("ref").and_then(Value::as_str) {
                        out.push(r.to_owned());
                    }
                }
                Some("union") => {
                    if let Some(rs) = m.get("refs").and_then(Value::as_array) {
                        out.extend(rs.iter().filter_map(Value::as_str).map(str::to_owned));
                    }
                }
                _ => {}
            }
            for x in m.values() {
                refs_in(x, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| refs_in(x, out)),
        _ => {}
    }
}

/// `(document, definition)` that `r`, found in document `here`, names.
pub fn resolve(here: &str, r: &str) -> (String, String) {
    match r.split_once('#') {
        Some(("", def)) => (here.to_owned(), def.to_owned()),
        Some((doc, def)) => (doc.to_owned(), def.to_owned()),
        None => (r.to_owned(), "main".to_owned()),
    }
}

/// The documents in `nsid`'s reference closure within `pool` (documents by
/// id): the record first, then the rest sorted. `Err` names the first
/// reference that resolves to nothing, as `doc: ref`.
pub fn json_closure(pool: &BTreeMap<String, Value>, nsid: &str) -> Result<Vec<String>, String> {
    let root = pool
        .get(nsid)
        .ok_or_else(|| format!("{nsid}: no such document"))?;
    let mut seen_docs = BTreeSet::from([nsid.to_owned()]);
    let mut seen_defs = BTreeSet::new();
    let mut queue: VecDeque<(String, String)> = root["defs"]
        .as_object()
        .map(|d| d.keys().map(|k| (nsid.to_owned(), k.clone())).collect())
        .unwrap_or_default();
    while let Some((doc, def)) = queue.pop_front() {
        if !seen_defs.insert((doc.clone(), def.clone())) {
            continue;
        }
        let body = &pool[&doc]["defs"][&def];
        let mut refs = Vec::new();
        refs_in(body, &mut refs);
        for r in refs {
            let (d, name) = resolve(&doc, &r);
            match pool.get(&d) {
                Some(target) if target["defs"][&name].is_object() => {
                    seen_docs.insert(d.clone());
                    queue.push_back((d, name));
                }
                _ => return Err(format!("{doc}: {r}")),
            }
        }
    }
    let mut out = vec![nsid.to_owned()];
    out.extend(seen_docs.into_iter().filter(|d| d != nsid));
    Ok(out)
}

/// The upstream snapshot under `umbrae-lexicons/upstream/`, as read from
/// disk.
pub struct Snapshot {
    /// `records/` and `defs/` documents, by id.
    pub docs: BTreeMap<String, Value>,
    /// The ids of `records/` documents, which must all be record types.
    pub records: BTreeSet<String>,
    /// `reference-image/` files by path, LF-normalized.
    pub r_files: BTreeMap<String, String>,
    /// The reference image's record types and their closure files, from
    /// `SOURCES.json`, the record's own file first.
    pub r_records: BTreeMap<String, Vec<String>>,
    pub sources: Value,
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn json_files(dir: &Path) -> Result<Vec<(String, Value)>, String> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(out);
    };
    for e in entries {
        let p = e.map_err(|e| e.to_string())?.path();
        if p.extension().is_some_and(|x| x == "json") {
            let v: Value =
                serde_json::from_str(&read(&p)?).map_err(|e| format!("{}: {e}", p.display()))?;
            let id = v["id"]
                .as_str()
                .ok_or_else(|| format!("{}: no id", p.display()))?
                .to_owned();
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
            if stem != id {
                return Err(format!("{}: holds {id}", p.display()));
            }
            out.push((id, v));
        }
    }
    Ok(out)
}

fn js_files(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) -> Result<(), String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    for e in entries {
        let p = e.map_err(|e| e.to_string())?.path();
        if p.is_dir() {
            js_files(root, &p, out)?;
        } else if p.to_string_lossy().ends_with(".defs.js") {
            let rel = p
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.insert(rel, normalize_lf(&read(&p)?));
        }
    }
    Ok(())
}

impl Snapshot {
    pub fn load(dir: &Path) -> Result<Self, String> {
        let sources: Value = serde_json::from_str(&read(&dir.join("SOURCES.json"))?)
            .map_err(|e| format!("SOURCES.json: {e}"))?;
        let mut docs = BTreeMap::new();
        let mut records = BTreeSet::new();
        for (id, v) in json_files(&dir.join("records"))? {
            records.insert(id.clone());
            docs.insert(id, v);
        }
        for (id, v) in json_files(&dir.join("defs"))? {
            if docs.insert(id.clone(), v).is_some() {
                return Err(format!("{id} is in both records/ and defs/"));
            }
        }
        let mut r_files = BTreeMap::new();
        let r_root = dir.join("reference-image");
        js_files(&r_root, &r_root, &mut r_files)?;
        let mut r_records = BTreeMap::new();
        if let Some(m) = sources["referenceImage"]["records"].as_object() {
            for (nsid, files) in m {
                let files = files
                    .as_array()
                    .ok_or_else(|| format!("SOURCES.json: {nsid} needs a file list"))?
                    .iter()
                    .map(|f| f.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| format!("SOURCES.json: {nsid}'s files are paths"))?;
                r_records.insert(nsid.clone(), files);
            }
        }
        Ok(Self {
            docs,
            records,
            r_files,
            r_records,
            sources,
        })
    }

    /// Every upstream record type in the snapshot: the `records/`
    /// documents and the reference image's.
    pub fn record_types(&self) -> BTreeSet<String> {
        self.records
            .iter()
            .chain(self.r_records.keys())
            .cloned()
            .collect()
    }

    /// The closure members of a record type, as `(name, content)`.
    pub fn members(&self, nsid: &str) -> Result<Vec<(String, String)>, String> {
        if let Some(files) = self.r_records.get(nsid) {
            return files
                .iter()
                .map(|f| match self.r_files.get(f) {
                    Some(text) => Ok((f.clone(), text.clone())),
                    None => Err(format!("{nsid}: {f} is missing")),
                })
                .collect();
        }
        json_closure(&self.docs, nsid)?
            .into_iter()
            .map(|d| {
                let c = canonical_json(&self.docs[&d]);
                Ok((d, c))
            })
            .collect()
    }

    /// The closure hash of a record type.
    pub fn hash(&self, nsid: &str) -> Result<String, String> {
        let m = self.members(nsid)?;
        Ok(closure_hash(
            m.iter().map(|(n, c)| (n.as_str(), c.as_str())),
        ))
    }
}
