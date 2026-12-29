//! REG-13. Declarative, versioned sets of hive search queries. A set is a
//! JSON file the examiner edits; DiFiro only reads it. Every field has a
//! fixed type and meaning, unknown fields are refused, and nothing in a set
//! is run: there are no plugins, scripts, commands or expressions, only
//! name and path patterns of REG-12 (`*` and `?`).
//!
//! A set must name its schema and its own version (MAJOR.MINOR.PATCH). A
//! set without a version, with a version of a wrong type or form, with a
//! field of a wrong type, a duplicate field or query id, or an unknown
//! target is refused whole; no query of it is run. The set used is kept in
//! the result byte for byte (its text, size and SHA-256), so the examination
//! can be repeated with exactly the same set.
//!
//! Set file, schema `difiro.hive-queries/1`:
//! ```json
//! {"schema": "difiro.hive-queries/1", "id": "autostart", "version": "1.0.0",
//!  "title": "Autostart in the profile",
//!  "queries": [{"id": "run", "target": "key", "name": "Run*",
//!               "path": "Software\\Microsoft\\Windows\\CurrentVersion\\*"}]}
//! ```
use super::search::{self, Query, Search, Target};
pub use crate::rule_metadata::{MAX_ID, MAX_VERSION};
use crate::rule_metadata::{id_ok, version_ok};
use crate::{Error, Result, steady::Steady};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Read;
use std::path::Path;

/// Schema of a set file.
pub const SET_SCHEMA: &str = "difiro.hive-queries/1";
/// Schema of the result of running a set.
pub const SCHEMA: &str = "difiro.hive-query/1";
/// Schema of the result of checking a set without running it.
pub const CHECK_SCHEMA: &str = "difiro.hive-query-check/1";
/// Largest set file, in bytes.
pub const MAX_SET: u64 = 256 * 1024;
/// Most queries in one set.
pub const MAX_QUERIES: usize = 64;
/// Longest title, in characters.
pub const MAX_TITLE: usize = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSet {
    #[allow(dead_code)]
    schema: String,
    id: String,
    version: String,
    #[serde(default)]
    title: Option<String>,
    queries: Vec<RawQuery>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawQuery {
    id: String,
    #[serde(default)]
    title: Option<String>,
    target: String,
    name: String,
    #[serde(default)]
    path: Option<String>,
}

/// One query of a set, with its id.
#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct SetQuery {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(flatten)]
    pub query: Query,
}

/// A set as read and accepted.
#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Set {
    /// The set file as given.
    pub file: String,
    /// SHA-256 of exactly the bytes read, BOM included.
    pub sha256: String,
    pub size: u64,
    /// The file began with a UTF-8 byte order mark (allowed, kept in the
    /// hash and in `text`).
    pub bom: bool,
    pub schema: &'static str,
    pub id: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub queries: Vec<SetQuery>,
    /// The whole set file as text, without the BOM: the set used in the
    /// examination, kept with its result.
    pub text: String,
}

/// Result of one query of the set.
#[derive(Serialize, PartialEq, Debug)]
pub struct Outcome {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub search: Search,
}

/// A set run over copies of hives.
#[derive(Serialize, PartialEq, Debug)]
pub struct Run {
    pub schema: &'static str,
    pub set: Set,
    /// complete when every query read every copy whole; else incomplete.
    pub state: &'static str,
    pub hits_total: u64,
    pub results: Vec<Outcome>,
}

/// Result of checking a set.
#[derive(Serialize, PartialEq, Debug)]
pub struct Check {
    pub schema: &'static str,
    pub set: Set,
}

fn bad(text: String) -> Error {
    Error::Invalid(format!("Query set rejected: {text}"))
}

fn kind(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "text",
        serde_json::Value::Array(_) => "list",
        serde_json::Value::Object(_) => "object",
    }
}

fn title_ok(what: &str, t: &Option<String>) -> Result<()> {
    let Some(t) = t else { return Ok(()) };
    if t.chars().count() > MAX_TITLE || t.chars().any(char::is_control) {
        return Err(bad(format!(
            "{what} title has more than {MAX_TITLE} characters or a control character"
        )));
    }
    Ok(())
}

/// Checks a set given as bytes. `file` only names it in the result.
pub fn parse(bytes: &[u8], file: &str) -> Result<Set> {
    if bytes.len() as u64 > MAX_SET {
        return Err(bad(format!(
            "file has {} B, maximum {MAX_SET} B",
            bytes.len()
        )));
    }
    let sha256 = format!("{:x}", Sha256::digest(bytes));
    let bom = bytes.starts_with(b"\xEF\xBB\xBF");
    let body = if bom { &bytes[3..] } else { bytes };
    let text = std::str::from_utf8(body).map_err(|e| {
        bad(format!(
            "this is not valid UTF-8 text (byte {})",
            e.valid_up_to() + usize::from(bom) * 3
        ))
    })?;
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| bad(format!("this is not valid JSON ({e})")))?;
    let Some(obj) = value.as_object() else {
        return Err(bad(format!("expected a JSON object, got {}", kind(&value))));
    };
    match obj.get("schema") {
        None => {
            return Err(bad(format!(
                "schema field is missing (expected {SET_SCHEMA})"
            )));
        }
        Some(serde_json::Value::String(s)) if s == SET_SCHEMA => {}
        Some(serde_json::Value::String(s)) => {
            return Err(bad(format!(
                "unsupported schema \"{}\"; the supported one is {SET_SCHEMA}",
                s.escape_debug()
            )));
        }
        Some(v) => {
            return Err(bad(format!("schema field must be text, got {}", kind(v))));
        }
    }
    match obj.get("version") {
        None => {
            return Err(bad(
                "set version is missing (version field, e.g. \"1.0.0\")".into(),
            ));
        }
        Some(serde_json::Value::String(v)) if version_ok(v) => {}
        Some(serde_json::Value::String(v)) => {
            return Err(bad(format!(
                "version \"{}\" is not in MAJOR.MINOR.PATCH form (e.g. \"1.0.0\")",
                v.escape_debug()
            )));
        }
        Some(v) => {
            return Err(bad(format!(
                "set version must be MAJOR.MINOR.PATCH text, got {}",
                kind(v)
            )));
        }
    }
    // Strict reading: wrong types, unknown and duplicate fields refused.
    let raw: RawSet = serde_json::from_str(text).map_err(|e| bad(e.to_string()))?;
    if !id_ok(&raw.id) {
        return Err(bad(format!(
            "set id \"{}\": ASCII letters and digits, '.', '_', '-' allowed, at most {MAX_ID} characters, starting with a letter or digit",
            raw.id.escape_debug()
        )));
    }
    title_ok("set", &raw.title)?;
    if raw.queries.is_empty() || raw.queries.len() > MAX_QUERIES {
        return Err(bad(format!(
            "the set has {} queries; 1 to {MAX_QUERIES} allowed",
            raw.queries.len()
        )));
    }
    let mut ids = HashSet::new();
    let mut queries = Vec::with_capacity(raw.queries.len());
    for (i, q) in raw.queries.into_iter().enumerate() {
        if !id_ok(&q.id) {
            return Err(bad(format!(
                "query {i}: id \"{}\" not allowed (ASCII letters and digits, '.', '_', '-')",
                q.id.escape_debug()
            )));
        }
        if !ids.insert(q.id.to_ascii_lowercase()) {
            return Err(bad(format!("query id \"{}\" repeated", q.id)));
        }
        title_ok(&format!("query {}", q.id), &q.title)?;
        let target = match q.target.as_str() {
            "any" => Target::Any,
            "key" => Target::Key,
            "value" => Target::Value,
            t => {
                return Err(bad(format!(
                    "query {}: unknown target \"{}\"; allowed: any, key, value",
                    q.id,
                    t.escape_debug()
                )));
            }
        };
        let query = Query {
            target,
            name: q.name,
            path: q.path,
        };
        query
            .check()
            .map_err(|e| bad(format!("query {}: {e}", q.id)))?;
        queries.push(SetQuery {
            id: q.id,
            title: q.title,
            query,
        });
    }
    Ok(Set {
        file: file.into(),
        sha256,
        size: bytes.len() as u64,
        bom,
        schema: SET_SCHEMA,
        id: raw.id,
        version: raw.version,
        title: raw.title,
        queries,
        text: text.into(),
    })
}

/// Reads a set file, only for reading, and checks it.
pub fn load(path: &Path) -> Result<Set> {
    let mut f = Steady::open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(bad("this is not a regular file".into()));
    }
    if meta.len() > MAX_SET {
        return Err(bad(format!(
            "file has {} B, maximum {MAX_SET} B",
            meta.len()
        )));
    }
    let mut bytes = Vec::new();
    f.by_ref().take(MAX_SET + 1).read_to_end(&mut bytes)?;
    f.confirm("Query set", bytes.len() as u64, &crate::hash(&bytes))?;
    parse(&bytes, &path.to_string_lossy())
}

/// Checks a set without searching anything.
pub fn check(path: &Path) -> Result<Check> {
    Ok(Check {
        schema: CHECK_SCHEMA,
        set: load(path)?,
    })
}

/// Runs every query of the set over the copies; each copy is read once.
/// The result of each query equals `hive-search` with that query alone.
pub fn run(set: Set, paths: &[&Path]) -> Result<Run> {
    let qs: Vec<Query> = set.queries.iter().map(|q| q.query.clone()).collect();
    let all = search::search_all(&qs, paths)?;
    let complete = all.iter().all(|s| s.state == "complete");
    let hits_total = all.iter().map(|s| s.hits_total).sum();
    let results = set
        .queries
        .iter()
        .zip(all)
        .map(|(q, s)| Outcome {
            id: q.id.clone(),
            title: q.title.clone(),
            search: s,
        })
        .collect();
    Ok(Run {
        schema: SCHEMA,
        set,
        state: if complete { "complete" } else { "incomplete" },
        hits_total,
        results,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::search::tests::two;

    const GOOD: &str = r#"{"schema": "difiro.hive-queries/1", "id": "lab.zestaw-1",
        "version": "1.0.0", "title": "Sample",
        "queries": [
            {"id": "all", "target": "any", "name": "*"},
            {"id": "k", "title": "Keys k?", "target": "key", "name": "k?"},
            {"id": "ex", "target": "value", "name": "E*", "path": "K1"},
            {"id": "dw", "target": "any", "name": "dw"}
        ]}"#;

    fn refused(text: &str) -> String {
        match parse(text.as_bytes(), "z.json") {
            Err(Error::Invalid(e)) => e,
            Err(e) => panic!("other error {e}"),
            Ok(_) => panic!("accepted: {text}"),
        }
    }

    #[test]
    fn good_set_is_read_and_kept() {
        let s = parse(GOOD.as_bytes(), "z.json").unwrap();
        assert_eq!(
            (s.id.as_str(), s.version.as_str()),
            ("lab.zestaw-1", "1.0.0")
        );
        assert_eq!(s.queries.len(), 4);
        assert_eq!(s.queries[2].query.path.as_deref(), Some("K1"));
        assert_eq!(s.queries[1].query.target, Target::Key);
        assert_eq!(s.text, GOOD);
        assert_eq!(s.sha256, format!("{:x}", Sha256::digest(GOOD.as_bytes())));
        assert!(!s.bom);
        let mut with_bom = b"\xEF\xBB\xBF".to_vec();
        with_bom.extend_from_slice(GOOD.as_bytes());
        let b = parse(&with_bom, "z.json").unwrap();
        assert!(b.bom);
        assert_eq!(b.text, GOOD);
        assert_ne!(b.sha256, s.sha256, "hash covers the bytes read");
        assert_eq!(b.size, s.size + 3);
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["queries"][2]["target"], "value");
        assert_eq!(json["queries"][2]["id"], "ex");
    }

    #[test]
    fn missing_or_wrong_version_is_refused() {
        let no_version = GOOD.replace("\"version\": \"1.0.0\",", "");
        assert!(refused(&no_version).contains("set version is missing"));
        for (v, part) in [
            ("1", "number"),
            ("1.0", "text"),
            ("null", "null"),
            ("[1,0,0]", "list"),
            ("{\"major\": 1}", "object"),
            ("true", "boolean"),
        ] {
            let t = GOOD.replace("\"1.0.0\"", v);
            assert!(refused(&t).contains(part), "{v}");
        }
        for v in [
            "\"1.0\"",
            "\"1.0.0.0\"",
            "\"01.0.0\"",
            "\"1.0.x\"",
            "\"\"",
            "\"v1.0.0\"",
            "\"1.0.0-rc1\"",
            "\" 1.0.0\"",
        ] {
            let t = GOOD.replace("\"1.0.0\"", v);
            assert!(refused(&t).contains("MAJOR.MINOR.PATCH"), "{v}");
        }
        assert!(parse(GOOD.replace("1.0.0", "0.10.200").as_bytes(), "z").is_ok());
    }

    #[test]
    fn wrong_types_and_plugins_are_refused() {
        let cases = [
            // Wrong types.
            (GOOD.replace("\"target\": \"any\"", "\"target\": 1"), "invalid type"),
            (GOOD.replace("\"name\": \"dw\"", "\"name\": [\"dw\"]"), "invalid type"),
            (GOOD.replace("\"title\": \"Sample\"", "\"title\": 5"), "invalid type"),
            (GOOD.replace("\"id\": \"lab.zestaw-1\"", "\"id\": 7"), "invalid type"),
            (GOOD.replace("\"queries\": [", "\"queries\": {\"a\": [").replace("]}", "]}}"), "invalid type"),
            // Unknown target, no regular expressions.
            (GOOD.replace("\"target\": \"any\"", "\"target\": \"regex\""), "unknown target"),
            // Nothing is run: fields for plugins or commands do not exist.
            (GOOD.replace("\"title\": \"Sample\"", "\"plugin\": \"x.dll\""), "unknown field `plugin`"),
            (GOOD.replace("\"name\": \"dw\"", "\"name\": \"dw\", \"command\": \"cmd /c calc\""), "unknown field `command`"),
            (GOOD.replace("\"name\": \"dw\"", "\"name\": \"dw\", \"script\": \"x.ps1\""), "unknown field `script`"),
            // Schema.
            (GOOD.replace("difiro.hive-queries/1", "difiro.hive-queries/2"), "unsupported schema"),
            (GOOD.replace("\"schema\": \"difiro.hive-queries/1\",", ""), "schema field is missing"),
            (GOOD.replace("\"difiro.hive-queries/1\"", "1"), "schema field must be text"),
            // Duplicates and shape.
            (GOOD.replace("\"id\": \"dw\"", "\"id\": \"K\""), "repeated"),
            (GOOD.replace("\"version\": \"1.0.0\",", "\"version\": \"1.0.0\", \"version\": \"1.0.0\","), "duplicate field `version`"),
            (GOOD.replace("\"id\": \"dw\"", "\"id\": \"dw zz\""), "not allowed"),
            (GOOD.replace("\"id\": \"lab.zestaw-1\"", "\"id\": \"-x\""), "set id"),
            (r#"{"schema": "difiro.hive-queries/1", "id": "a", "version": "1.0.0", "queries": []}"#.into(), "1 to 64 allowed"),
            ("[1, 2]".into(), "JSON object"),
            ("{\"schema\": ".into(), "valid JSON"),
            (format!("{GOOD} x"), "valid JSON"),
            // Patterns as in hive-search.
            (GOOD.replace("\"name\": \"dw\"", "\"name\": \"d\\u0007w\""), "control character"),
        ];
        for (t, part) in &cases {
            let e = refused(t);
            assert!(e.contains(part), "{part}: {e}");
            assert!(e.starts_with("Query set rejected"), "{e}");
        }
        let mut bytes = GOOD.as_bytes().to_vec();
        bytes[60] = 0xFF;
        assert!(refused_bytes(&bytes).contains("UTF-8"));
        let big = GOOD.replace("Sample", &"x".repeat(MAX_SET as usize));
        assert!(refused(&big).contains("maximum"));
        let many: Vec<String> = (0..=MAX_QUERIES)
            .map(|i| format!("{{\"id\": \"q{i}\", \"target\": \"any\", \"name\": \"*\"}}"))
            .collect();
        let t = format!(
            "{{\"schema\": \"difiro.hive-queries/1\", \"id\": \"a\", \"version\": \"1.0.0\", \"queries\": [{}]}}",
            many.join(",")
        );
        assert!(refused(&t).contains("1 to 64 allowed"));
    }

    fn refused_bytes(b: &[u8]) -> String {
        match parse(b, "z.json") {
            Err(Error::Invalid(e)) => e,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn run_equals_single_searches_and_keeps_the_set() {
        let dir = std::env::temp_dir().join(format!("difiro-queries-{}", std::process::id()));
        let (pa, pb) = two(&dir);
        let set_file = dir.join("zestaw.json");
        std::fs::write(&set_file, GOOD).unwrap();
        let paths = [pa.as_path(), pb.as_path()];
        let set = load(&set_file).unwrap();
        let r = run(set.clone(), &paths).unwrap();
        let again = run(load(&set_file).unwrap(), &paths).unwrap();
        let alone: Vec<_> = set
            .queries
            .iter()
            .map(|q| search::search(&q.query, &paths).unwrap())
            .collect();
        let c = check(&set_file).unwrap();
        let missing = load(&dir.join("brak.json"));
        let folder = load(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(r.state, "complete");
        assert_eq!(r, again);
        assert_eq!(r.set, set);
        assert_eq!(c.set, set);
        assert_eq!(c.schema, CHECK_SCHEMA);
        let ids: Vec<_> = r.results.iter().map(|o| o.id.as_str()).collect();
        assert_eq!(ids, ["all", "k", "ex", "dw"]);
        for (o, s) in r.results.iter().zip(&alone) {
            assert_eq!(&o.search, s);
        }
        assert_eq!(
            r.hits_total,
            alone.iter().map(|s| s.hits_total).sum::<u64>()
        );
        assert!(matches!(missing, Err(Error::Io(_))));
        assert!(folder.is_err());
    }
}
