//! REG-12. Search of several hive copies (for example NTUSER.DAT of two
//! profiles) by names of keys and values, over the active tree only. Every
//! hit names its source: the copy as given and the SHA-256 of the bytes
//! read. A path found in two copies gives two hits and one group with two
//! sources; nothing is merged, deduplicated or taken from free cells.
//!
//! Names are compared without regard to case, as Windows compares registry
//! names: each character is mapped to its upper case when that is one
//! character (the upcase table of a live system is not read, so a few
//! characters whose upper case is longer compare as they are). Patterns
//! use `*` (any run of characters, also none) and `?` (one character);
//! there are no other special characters. A name pattern is matched against
//! the name as decoded (a name that cannot be decoded, against its shown
//! form `<hex>`); a path pattern against the path in its shown form, names
//! escaped as in `Name::shown` and joined by a backslash. The name of the
//! root key is not part of any path and is not searched.
use super::cells::{Finding, MAX_FINDINGS};
use super::header::{self, Filetime};
use super::names::Name;
use super::{cells, keys, values};
use crate::{Error, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

pub const SCHEMA: &str = "difiro.hive-search/1";
/// Most copies searched in one run.
pub const MAX_SOURCES: usize = 64;
/// Most hits kept in the list; all hits are counted and hashed.
pub const MAX_HITS: usize = 10_000;
/// Longest pattern, in characters.
pub const MAX_PATTERN: usize = 1024;
/// Characters of decoded data shown with a value hit.
pub const PREVIEW: usize = 256;

/// What a query looks for.
#[derive(Serialize, PartialEq, Debug, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    /// Names of keys and of values.
    Any,
    Key,
    Value,
}
impl Target {
    pub fn name(self) -> &'static str {
        match self {
            Target::Any => "any",
            Target::Key => "key",
            Target::Value => "value",
        }
    }
}

/// One query: a name pattern, optionally limited to key paths matching a
/// path pattern (for a value, the path of its key).
#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Query {
    pub target: Target,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}
impl Query {
    /// Refuses a pattern that is too long or has a control character.
    pub fn check(&self) -> Result<()> {
        for (what, p) in [("name", Some(&self.name)), ("path", self.path.as_ref())] {
            let Some(p) = p else { continue };
            if p.chars().count() > MAX_PATTERN {
                return Err(Error::Invalid(format!(
                    "{what} pattern has more than {MAX_PATTERN} characters"
                )));
            }
            if p.chars().any(char::is_control) {
                return Err(Error::Invalid(format!(
                    "{what} pattern contains a control character"
                )));
            }
        }
        Ok(())
    }
}

/// The name as decoded, or its shown form when it cannot be decoded.
fn plain(n: &Name) -> String {
    n.text.clone().unwrap_or_else(|| n.shown())
}

pub(super) fn upper(s: &str) -> Vec<char> {
    s.chars()
        .map(|c| {
            let mut u = c.to_uppercase();
            match (u.next(), u.next()) {
                (Some(one), None) => one,
                _ => c,
            }
        })
        .collect()
}

/// Glob with `*` and `?`, compared in upper case, linear time.
pub fn glob(pattern: &str, text: &str) -> bool {
    let p = upper(pattern);
    let t = upper(text);
    let (mut i, mut j) = (0, 0);
    let mut back: Option<(usize, usize)> = None;
    while j < t.len() {
        if i < p.len() && (p[i] == '?' || (p[i] != '*' && p[i] == t[j])) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == '*' {
            back = Some((i, j));
            i += 1;
        } else if let Some((bi, bj)) = back {
            i = bi + 1;
            j = bj + 1;
            back = Some((bi, bj + 1));
        } else {
            return false;
        }
    }
    p[i..].iter().all(|c| *c == '*')
}

/// One copy searched.
#[derive(Serialize, PartialEq, Debug)]
pub struct Source {
    /// Position in the order given, from 0.
    pub index: usize,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// complete, incomplete (the tree or the values stopped early),
    /// rejected (not a hive) or io_error.
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keys_state: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values_state: Option<&'static str>,
    pub keys: u64,
    pub values: u64,
    pub key_hits: u64,
    pub value_hits: u64,
}

/// One hit in one copy.
#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Hit {
    /// Index of the source in `sources`.
    pub source: usize,
    /// key or value.
    pub kind: &'static str,
    /// Path of the key below the root, names joined by a backslash; for a
    /// key hit it ends with the key itself.
    pub path: String,
    /// Name of the key or of the value.
    pub name: Name,
    pub key_offset: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_offset: Option<u32>,
    /// Last written time of the key (of the value's key).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_written: Option<Filetime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_sha256: Option<String>,
    /// Decoded data, cut to PREVIEW characters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
}
impl Hit {
    /// One line of the canonical list hashed into `hits_sha256`.
    fn line(&self, sha: &str) -> String {
        format!(
            "{sha}\t{}\t{}\t{}\t{}\t{}\n",
            self.kind,
            self.key_offset,
            self.value_offset.map_or("-".into(), |v| v.to_string()),
            self.path,
            self.name.shown()
        )
    }
    /// The same path and name in any case.
    fn group_key(&self) -> String {
        let mut k: String = upper(&self.path).into_iter().collect();
        k.push('\0');
        k.push_str(self.kind);
        k.push('\0');
        k.extend(upper(&self.name.shown()));
        k
    }
}

/// Hits of the same kind, path and name, with every source they come from.
#[derive(Serialize, PartialEq, Debug)]
pub struct Group {
    pub kind: &'static str,
    /// Path and name as in the first hit.
    pub path: String,
    pub name: String,
    pub sources: Vec<usize>,
    pub hits: u64,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Search {
    pub schema: &'static str,
    pub query: Query,
    /// complete when every copy was read whole; else incomplete.
    pub state: &'static str,
    pub sources: Vec<Source>,
    pub hits_total: u64,
    pub key_hits: u64,
    pub value_hits: u64,
    /// The hit list stops at MAX_HITS; counts and the hash cover all.
    pub hits_cut: bool,
    pub hits_sha256: String,
    pub hits: Vec<Hit>,
    pub groups: Vec<Group>,
    /// Groups found in two or more sources.
    pub multi_source_groups: u64,
    pub groups_cut: bool,
    pub findings: Vec<Finding>,
}

fn preview(v: &values::Value) -> Option<String> {
    let d = &v.decoded;
    let text = d
        .text
        .clone()
        .or_else(|| d.strings.as_ref().map(|s| s.join(" | ")))
        .or_else(|| d.number.clone())?;
    let cut: String = text.chars().take(PREVIEW).collect();
    Some(cut.escape_debug().to_string())
}

/// Searches one copy in memory for every query at once: the tree and the
/// values are read once. Hits are passed with the index of their query, in
/// tree order; one `Source` per query is returned.
fn one(
    index: usize,
    bytes: &[u8],
    source: &str,
    sha256: &str,
    qs: &[Query],
    hits: &mut dyn FnMut(usize, Hit),
) -> Result<Vec<Source>> {
    let h = header::parse(bytes, bytes.len() as u64, source, sha256)?;
    let w = cells::walk(bytes);
    let k = keys::tree(bytes, h.state, &w, source, sha256, true);
    let list = k.key_list.as_deref().unwrap_or_default();
    let mut paths: HashMap<u32, String> = HashMap::new();
    let mut times: HashMap<u32, Filetime> = HashMap::new();
    let mut out: Vec<Source> = qs
        .iter()
        .map(|_| Source {
            index,
            source: source.into(),
            sha256: Some(sha256.into()),
            state: "complete",
            error: None,
            keys_state: Some(k.state),
            values_state: None,
            keys: k.keys,
            values: 0,
            key_hits: 0,
            value_hits: 0,
        })
        .collect();
    for key in list {
        let path = match key.parent.and_then(|p| paths.get(&p)) {
            None if key.parent.is_none() => String::new(),
            None => key.name.shown(),
            Some(p) if p.is_empty() => key.name.shown(),
            Some(p) => format!("{p}\\{}", key.name.shown()),
        };
        let time = keys::key_node(bytes, &w, key.offset)
            .ok()
            .map(|d| Filetime::new(u64::from_le_bytes(d[4..12].try_into().expect("8 bytes"))));
        if let Some(t) = &time {
            times.insert(key.offset, t.clone());
        }
        if key.parent.is_some() {
            let name = plain(&key.name);
            for (qi, q) in qs.iter().enumerate() {
                let wanted = q.target != Target::Value
                    && glob(&q.name, &name)
                    && q.path.as_deref().is_none_or(|p| glob(p, &path));
                if wanted {
                    out[qi].key_hits += 1;
                    hits(
                        qi,
                        Hit {
                            source: index,
                            kind: "key",
                            path: path.clone(),
                            name: key.name.clone(),
                            key_offset: key.offset,
                            value_offset: None,
                            last_written: time.clone(),
                            type_name: None,
                            size: None,
                            data_sha256: None,
                            preview: None,
                        },
                    );
                }
            }
        }
        paths.insert(key.offset, path);
    }
    if qs.iter().any(|q| q.target != Target::Key) {
        let v = values::inspect(bytes, source, sha256, true)?;
        for (q, s) in qs.iter().zip(out.iter_mut()) {
            if q.target != Target::Key {
                s.values_state = Some(v.state);
                s.values = v.counts.values;
            }
        }
        for v in v.value_list.unwrap_or_default() {
            let name = plain(&v.name);
            for (qi, q) in qs.iter().enumerate() {
                let wanted = q.target != Target::Key
                    && glob(&q.name, &name)
                    && q.path.as_deref().is_none_or(|p| glob(p, &v.path));
                if wanted {
                    out[qi].value_hits += 1;
                    hits(
                        qi,
                        Hit {
                            source: index,
                            kind: "value",
                            last_written: times.get(&v.key).cloned(),
                            type_name: Some(v.type_name),
                            size: Some(v.size),
                            preview: preview(&v),
                            data_sha256: Some(v.data_sha256.clone()),
                            path: v.path.clone(),
                            name: v.name.clone(),
                            key_offset: v.key,
                            value_offset: Some(v.offset),
                        },
                    );
                }
            }
        }
    }
    for s in &mut out {
        let whole = k.state == "complete" && s.values_state.is_none_or(|v| v == "complete");
        if !whole {
            s.state = "incomplete";
        }
    }
    Ok(out)
}

/// The result of one query being built, source by source.
struct Acc {
    sources: Vec<Source>,
    list: Vec<Hit>,
    total: u64,
    kinds: (u64, u64),
    sha: Sha256,
    groups: BTreeMap<String, Group>,
    order: Vec<String>,
    groups_cut: bool,
    findings: Vec<Finding>,
    seen: HashMap<String, usize>,
}
impl Acc {
    fn new() -> Self {
        Acc {
            sources: Vec::new(),
            list: Vec::new(),
            total: 0,
            kinds: (0, 0),
            sha: Sha256::new(),
            groups: BTreeMap::new(),
            order: Vec::new(),
            groups_cut: false,
            findings: Vec::new(),
            seen: HashMap::new(),
        }
    }

    fn add(&mut self, hit: Hit, file_sha: &str) {
        self.total += 1;
        if hit.kind == "key" {
            self.kinds.0 += 1;
        } else {
            self.kinds.1 += 1;
        }
        self.sha.update(hit.line(file_sha));
        let gk = hit.group_key();
        let room = self.groups.len() < MAX_HITS;
        match self.groups.get_mut(&gk) {
            Some(g) => {
                g.hits += 1;
                if g.sources.last() != Some(&hit.source) {
                    g.sources.push(hit.source);
                }
            }
            None if room => {
                self.order.push(gk.clone());
                self.groups.insert(
                    gk,
                    Group {
                        kind: hit.kind,
                        path: hit.path.clone(),
                        name: hit.name.shown(),
                        sources: vec![hit.source],
                        hits: 1,
                    },
                );
            }
            None => self.groups_cut = true,
        }
        if self.list.len() < MAX_HITS {
            self.list.push(hit);
        }
    }

    fn source(&mut self, s: Source) {
        let index = s.index;
        let name = s.source.clone();
        if s.state != "complete" && self.findings.len() < MAX_FINDINGS {
            self.findings.push(Finding {
                kind: "anomaly",
                code: if s.sha256.is_some() {
                    "source_incomplete"
                } else {
                    "source_unread"
                },
                offset: None,
                text: format!(
                    "Source {index} ({name}): {}",
                    s.error.clone().unwrap_or_else(|| format!(
                        "tree {}, values {}; partial result for this source",
                        s.keys_state.unwrap_or("-"),
                        s.values_state.unwrap_or("-")
                    ))
                ),
            });
        }
        if let Some(h) = &s.sha256 {
            if let Some(first) = self.seen.get(h) {
                if self.findings.len() < MAX_FINDINGS {
                    self.findings.push(Finding {
                        kind: "info",
                        code: "same_content",
                        offset: None,
                        text: format!(
                            "Sources {first} and {index} have the same content (SHA-256 {h}); their hits are not independent of each other"
                        ),
                    });
                }
            } else {
                self.seen.insert(h.clone(), index);
            }
        }
        self.sources.push(s);
    }

    fn finish(mut self, q: &Query) -> Search {
        let groups: Vec<Group> = self
            .order
            .iter()
            .map(|k| self.groups.remove(k).expect("group in order"))
            .collect();
        let multi = groups.iter().filter(|g| g.sources.len() > 1).count() as u64;
        let complete = self.sources.iter().all(|s| s.state == "complete");
        Search {
            schema: SCHEMA,
            query: q.clone(),
            state: if complete { "complete" } else { "incomplete" },
            sources: self.sources,
            hits_total: self.total,
            key_hits: self.kinds.0,
            value_hits: self.kinds.1,
            hits_cut: self.total > MAX_HITS as u64,
            hits_sha256: format!("{:x}", self.sha.finalize()),
            hits: self.list,
            groups,
            multi_source_groups: multi,
            groups_cut: self.groups_cut,
            findings: self.findings,
        }
    }
}

/// A copy that could not be read or is not a hive.
fn unread(index: usize, name: &str, e: &Error) -> Source {
    Source {
        index,
        source: name.into(),
        sha256: None,
        state: if matches!(e, Error::Io(_)) {
            "io_error"
        } else {
            "rejected"
        },
        error: Some(e.to_string()),
        keys_state: None,
        values_state: None,
        keys: 0,
        values: 0,
        key_hits: 0,
        value_hits: 0,
    }
}

/// Searches the copies in the order given; each is opened only for
/// reading, read once and released before the next. A copy that cannot be
/// read is reported and the others are still searched.
pub fn search(q: &Query, paths: &[&Path]) -> Result<Search> {
    let mut all = search_all(std::slice::from_ref(q), paths)?;
    Ok(all.remove(0))
}

/// Several queries over the same copies (REG-13): each copy is read once
/// and its tree and values walked once for all queries. The result of each
/// query is the same as `search` with that query alone.
pub fn search_all(qs: &[Query], paths: &[&Path]) -> Result<Vec<Search>> {
    for q in qs {
        q.check()?;
    }
    if qs.is_empty() {
        return Err(Error::Invalid("No queries".into()));
    }
    if paths.is_empty() {
        return Err(Error::Invalid("No hive copy to search".into()));
    }
    if paths.len() > MAX_SOURCES {
        return Err(Error::Invalid(format!(
            "Copies provided: {}, maximum {MAX_SOURCES}",
            paths.len()
        )));
    }
    for (i, p) in paths.iter().enumerate() {
        if paths[..i].contains(p) {
            return Err(Error::Invalid(format!(
                "Copy {} provided twice; give each source once",
                p.display()
            )));
        }
    }
    let mut accs: Vec<Acc> = qs.iter().map(|_| Acc::new()).collect();
    for (index, path) in paths.iter().enumerate() {
        let name = path.to_string_lossy().into_owned();
        let r = super::load(path).and_then(|l| {
            let file_sha = l.sha256.clone();
            let mut add = |qi: usize, hit: Hit| accs[qi].add(hit, &file_sha);
            one(index, &l.bytes, &name, &l.sha256, qs, &mut add)
        });
        match r {
            Ok(list) => {
                for (acc, s) in accs.iter_mut().zip(list) {
                    acc.source(s);
                }
            }
            Err(e) => {
                for acc in &mut accs {
                    acc.source(unread(index, &name, &e));
                }
            }
        }
    }
    Ok(accs.into_iter().zip(qs).map(|(a, q)| a.finish(q)).collect())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::hive::values::tests::sample;

    fn q(target: Target, name: &str, path: Option<&str>) -> Query {
        Query {
            target,
            name: name.into(),
            path: path.map(Into::into),
        }
    }

    /// Two profiles: the sample and a copy whose DWORD "Dw" differs.
    pub(crate) fn two(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
        std::fs::create_dir_all(dir).unwrap();
        let a = sample();
        let mut b = a.clone();
        let at = b
            .windows(4)
            .position(|w| w == 0x1234_5678u32.to_le_bytes())
            .unwrap();
        b[at..at + 4].copy_from_slice(&7u32.to_le_bytes());
        let pa = dir.join("NTUSER-a.DAT");
        let pb = dir.join("NTUSER-b.DAT");
        std::fs::write(&pa, a).unwrap();
        std::fs::write(&pb, b).unwrap();
        (pa, pb)
    }

    #[test]
    fn glob_rules() {
        for (p, t, want) in [
            ("*", "", true),
            ("", "", true),
            ("", "a", false),
            ("run", "Run", true),
            ("R?n", "rUN", true),
            ("R?n", "Rn", false),
            ("*Run*", "CurrentVersion\\RunOnce", true),
            ("a*b*c", "aXXbYYc", true),
            ("a*b*c", "aXXbYY", false),
            ("**", "x", true),
            ("ŻÓŁW", "żółw", true),
            ("straße", "STRASSE", false),
        ] {
            assert_eq!(glob(p, t), want, "{p} vs {t}");
        }
    }

    #[test]
    fn same_path_in_two_profiles_gives_two_sources() {
        let dir = std::env::temp_dir().join(format!("difiro-search-{}", std::process::id()));
        let (pa, pb) = two(&dir);
        let r = search(&q(Target::Any, "dw", None), &[pa.as_path(), pb.as_path()]).unwrap();
        let ex = search(&q(Target::Value, "E*", Some("K1")), &[pa.as_path()]).unwrap();
        let key = search(&q(Target::Key, "k?", None), &[pa.as_path(), pb.as_path()]).unwrap();
        let root = search(&q(Target::Key, "k0", None), &[pa.as_path()]).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(r.state, "complete");
        assert_eq!((r.hits_total, r.key_hits, r.value_hits), (2, 0, 2));
        let src: Vec<_> = r.hits.iter().map(|h| h.source).collect();
        assert_eq!(src, [0, 1]);
        assert_ne!(r.sources[0].sha256, r.sources[1].sha256);
        assert_eq!(r.groups.len(), 1);
        assert_eq!(r.groups[0].sources, [0, 1]);
        assert_eq!(r.multi_source_groups, 1);
        let p: Vec<_> = r.hits.iter().map(|h| h.preview.clone().unwrap()).collect();
        assert_eq!(p, ["305419896".to_string(), "7".into()]);
        assert!(r.findings.is_empty());
        // Path filter, value names Ex only (no "Be", "Bad"...).
        let names: Vec<_> = ex.hits.iter().map(|h| h.name.shown()).collect();
        assert_eq!(names, ["Ex"]);
        assert_eq!(ex.hits[0].path, "k1");
        assert_eq!(ex.hits[0].type_name, Some("REG_EXPAND_SZ"));
        // The root is not searched by name; k1 in both copies.
        assert_eq!(key.key_hits, 2);
        assert_eq!(key.groups[0].sources, [0, 1]);
        assert_eq!(key.hits[0].path, "k1");
        assert!(key.hits[0].last_written.is_some());
        assert_eq!(root.hits_total, 0);
    }

    #[test]
    fn hashes_order_and_failures() {
        let dir = std::env::temp_dir().join(format!("difiro-search2-{}", std::process::id()));
        let (pa, pb) = two(&dir);
        let bad = dir.join("x.bin");
        std::fs::write(&bad, vec![0u8; 8192]).unwrap();
        let missing = dir.join("none");
        let qq = q(Target::Any, "*", None);
        let ab = search(&qq, &[pa.as_path(), pb.as_path()]).unwrap();
        let ab2 = search(&qq, &[pa.as_path(), pb.as_path()]).unwrap();
        let ba = search(&qq, &[pb.as_path(), pa.as_path()]).unwrap();
        let mixed = search(&qq, &[pa.as_path(), bad.as_path(), missing.as_path()]).unwrap();
        let twice = search(&qq, &[pa.as_path(), pa.as_path()]);
        let copy = dir.join("kopia.DAT");
        std::fs::copy(&pa, &copy).unwrap();
        let same = search(&qq, &[pa.as_path(), copy.as_path()]).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(ab.hits_sha256, ab2.hits_sha256);
        assert_ne!(ab.hits_sha256, ba.hits_sha256, "order of sources is kept");
        assert_eq!(ab.hits_total, ba.hits_total);
        // k1 key and 10 values per copy.
        assert_eq!((ab.key_hits, ab.value_hits), (2, 20));
        assert_eq!(ab.multi_source_groups, 11);
        assert_eq!(mixed.state, "incomplete");
        let st: Vec<_> = mixed.sources.iter().map(|s| s.state).collect();
        assert_eq!(st, ["complete", "rejected", "io_error"]);
        assert_eq!(mixed.hits_total, 11);
        let codes: Vec<_> = mixed.findings.iter().map(|f| f.code).collect();
        assert_eq!(codes, ["source_unread", "source_unread"]);
        assert!(twice.is_err());
        assert_eq!(same.findings[0].code, "same_content");
        assert_eq!(same.multi_source_groups, 11);
    }

    #[test]
    fn bad_queries_are_refused() {
        let p = Path::new("nieistotne");
        let long = "a".repeat(MAX_PATTERN + 1);
        for qq in [
            q(Target::Any, &long, None),
            q(Target::Any, "a\nb", None),
            q(Target::Any, "a", Some("x\u{7}")),
        ] {
            assert!(search(&qq, &[p]).is_err());
        }
        assert!(search(&q(Target::Any, "a", None), &[]).is_err());
        let many: Vec<&Path> = vec![p; MAX_SOURCES + 1];
        assert!(search(&q(Target::Any, "a", None), &many).is_err());
        assert!(search_all(&[], &[p]).is_err());
    }

    #[test]
    fn many_queries_equal_single_searches() {
        let dir = std::env::temp_dir().join(format!("difiro-search3-{}", std::process::id()));
        let (pa, pb) = two(&dir);
        let bad = dir.join("x.bin");
        std::fs::write(&bad, vec![0u8; 8192]).unwrap();
        let paths = [pa.as_path(), bad.as_path(), pb.as_path()];
        let qs = [
            q(Target::Any, "*", None),
            q(Target::Key, "k?", None),
            q(Target::Value, "E*", Some("K1")),
            q(Target::Any, "dw", None),
            q(Target::Any, "nic-takiego", None),
        ];
        let all = search_all(&qs, &paths).unwrap();
        let one_by_one: Vec<_> = qs.iter().map(|x| search(x, &paths).unwrap()).collect();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(all, one_by_one);
        // A key-only query reads no values, as alone.
        assert_eq!(all[1].sources[0].values_state, None);
        assert!(all[0].sources[0].values_state.is_some());
    }
}
