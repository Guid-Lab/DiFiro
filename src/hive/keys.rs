//! REG-05. Subkey indexes expanded from the root key node. Index leaves
//! (li, lf, lh) and index roots (ri) are followed with the checks of the
//! format: an index root may only point to leaves, a list may not claim more
//! elements than its cell holds, and the elements found must match the
//! number of subkeys in the key node. Every key node and every list cell is
//! expanded at most once, so a cycle, a repeated address or a list shared by
//! two keys is reported and never followed again: the work is bounded by the
//! size of the copy. Key names are decoded by `names` (REG-06) and checked
//! for what a path cannot hold: an empty name below the root, a backslash
//! and NUL.
//!
//! Format source: as in `hive` (M. Suhanov, regf, commit 88e878d), sections
//! "Index leaf", "Fast leaf", "Hash leaf", "Index root" and "Key node".
use super::cells::{self, Finding, MAX_FINDINGS, NONE, Walk};
use super::header;
use super::names::Name;
use crate::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const SCHEMA: &str = "difiro.hive-keys/2";
/// Windows keeps registry trees at most 512 levels deep ("Registry element
/// size limits"); a deeper key is reported and not expanded.
pub const MAX_DEPTH: u32 = 512;
/// Fixed part of a key node before the name.
pub(crate) const NK_FIXED: usize = 76;
/// KEY_COMP_NAME: the name is extended ASCII, else UTF-16LE.
pub(crate) const KEY_COMP_NAME: u16 = 0x0020;

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().expect("4 bytes"))
}

#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Key {
    pub offset: u32,
    /// Key that led to this one in the walk; none for the root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<u32>,
    pub depth: u32,
    /// Number of subkeys written in the key node.
    pub declared: u32,
    /// Elements found in its subkey lists.
    pub found: u32,
    /// none, li, lf, lh or ri.
    pub list: &'static str,
    pub flags: String,
    pub name: Name,
}
impl Key {
    /// One line of the canonical list hashed into `keys_sha256`.
    pub fn line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            self.offset,
            self.parent.map_or("-".into(), |p| p.to_string()),
            self.depth,
            self.declared,
            self.found,
            self.list
        )
    }
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Keys {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    /// "complete" when the cell walk and every list passed, else "incomplete".
    pub state: &'static str,
    /// State of the base block (REG-03).
    pub header_state: &'static str,
    /// State of the cell walk (REG-04): complete or stopped.
    pub cells_state: &'static str,
    pub cells_findings: u64,
    pub root: u32,
    /// Key nodes reached from the root, the root included.
    pub keys: u64,
    pub max_depth: u32,
    /// List cells expanded, by signature.
    pub lists: BTreeMap<&'static str, u64>,
    /// Elements read from all leaves.
    pub elements: u64,
    /// Allocated nk cells that no list leads to.
    pub nk_unreached: u64,
    /// SHA-256 of the key lines in walk order (depth first, list order):
    /// "offset TAB parent|- TAB depth TAB declared TAB found TAB list LF".
    pub keys_sha256: String,
    /// Name of the root key, escaped for reading; none when undecodable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_name: Option<String>,
    pub names: NameCounts,
    /// SHA-256 of the name lines in walk order:
    /// "offset TAB latin1|utf16 TAB raw hex TAB error|- LF".
    pub names_sha256: String,
    pub findings: Vec<Finding>,
    pub findings_dropped: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_list: Option<Vec<Key>>,
}

/// Key names in the tree, by encoding and by what was found in them.
#[derive(Serialize, PartialEq, Debug, Default)]
pub struct NameCounts {
    pub latin1: u64,
    pub utf16: u64,
    /// Names that could not be decoded (raw bytes kept).
    pub errors: u64,
    /// Names below the root with no characters.
    pub empty: u64,
    pub with_nul: u64,
    pub with_separator: u64,
}

#[derive(Default)]
struct Notes {
    list: Vec<Finding>,
    dropped: u64,
    /// Anomalies among the dropped findings. Dropped notes of kind "info"
    /// (unknown value types, tombstones) do not make a read incomplete.
    anomalies_dropped: u64,
}
impl Notes {
    fn add(&mut self, kind: &'static str, code: &'static str, offset: u32, text: String) {
        if self.list.len() < MAX_FINDINGS {
            self.list.push(Finding {
                kind,
                code,
                offset: Some(offset),
                text,
            });
        } else {
            self.dropped += 1;
            if kind == "anomaly" {
                self.anomalies_dropped += 1;
            }
        }
    }
    fn anomalies(&self) -> bool {
        self.anomalies_dropped > 0 || self.list.iter().any(|f| f.kind == "anomaly")
    }
}

/// A key node cell with its fixed part present.
pub(crate) fn key_node<'a>(
    bytes: &'a [u8],
    w: &Walk,
    offset: u32,
) -> std::result::Result<&'a [u8], String> {
    let c = w.resolve(offset).map_err(|e| e.text().to_string())?;
    if c.signature != "nk" {
        return Err(format!("cell {} instead of nk", c.signature));
    }
    let d = Walk::data(bytes, c);
    if d.len() < NK_FIXED {
        return Err(format!("nk cell has {} B, less than {NK_FIXED} B", d.len()));
    }
    Ok(d)
}

struct Lists<'a> {
    bytes: &'a [u8],
    w: &'a Walk,
    seen: HashSet<u32>,
    counts: BTreeMap<&'static str, u64>,
    elements: u64,
}

impl<'a> Lists<'a> {
    /// Elements of one list cell whose header claims `n` items of `size` B.
    fn items(at: u32, d: &[u8], size: usize, notes: &mut Notes) -> Vec<u32> {
        let n = usize::from(u16_at(d, 2));
        let room = (d.len() - 4) / size;
        if n > room {
            notes.add(
                "anomaly",
                "list_count",
                at,
                format!(
                    "List at {at} declares {n} elements, but its cell holds {room}: reading {room}"
                ),
            );
        }
        (0..n.min(room)).map(|i| u32_at(d, 4 + i * size)).collect()
    }

    /// Resolves a list cell once. A second use is reported and refused.
    fn cell(&mut self, at: u32, key: u32, notes: &mut Notes) -> Option<(&'static str, &'a [u8])> {
        let w = self.w;
        let c = match w.resolve(at) {
            Ok(c) => c,
            Err(e) => {
                notes.add(
                    "anomaly",
                    "list_reference",
                    at,
                    format!("Subkey list of key {key} at {at} is {}", e.text()),
                );
                return None;
            }
        };
        let d = Walk::data(self.bytes, c);
        if d.len() < 4 {
            notes.add(
                "anomaly",
                "list_signature",
                at,
                format!("List cell at {at} has {} B of data", d.len()),
            );
            return None;
        }
        if !self.seen.insert(at) {
            notes.add(
                "anomaly",
                "list_repeated",
                at,
                format!("List at {at} used a second time (key {key}): not expanded again"),
            );
            return None;
        }
        Some((c.signature, d))
    }

    fn leaf(&mut self, sig: &'static str, at: u32, d: &[u8], notes: &mut Notes) -> Vec<u32> {
        *self.counts.entry(sig).or_insert(0) += 1;
        let v = Self::items(at, d, if sig == "li" { 4 } else { 8 }, notes);
        self.elements += v.len() as u64;
        v
    }

    /// All subkey offsets of one key, with the kind of its top list.
    fn expand(&mut self, key: u32, list: u32, notes: &mut Notes) -> (&'static str, Vec<u32>) {
        let Some((sig, d)) = self.cell(list, key, notes) else {
            return ("none", Vec::new());
        };
        match sig {
            "li" | "lf" | "lh" => (sig, self.leaf(sig, list, d, notes)),
            "ri" => {
                *self.counts.entry("ri").or_insert(0) += 1;
                let leaves = Self::items(list, d, 4, notes);
                let mut out = Vec::new();
                for at in leaves {
                    let Some((s, d)) = self.cell(at, key, notes) else {
                        continue;
                    };
                    match s {
                        "li" | "lf" | "lh" => out.extend(self.leaf(s, at, d, notes)),
                        "ri" => notes.add(
                            "anomaly",
                            "ri_nested",
                            at,
                            format!(
                                "ri index at {list} points to another ri index at {at}: not expanded"
                            ),
                        ),
                        other => notes.add(
                            "anomaly",
                            "list_signature",
                            at,
                            format!("ri index at {list} points to cell {other} at {at}"),
                        ),
                    }
                }
                ("ri", out)
            }
            other => {
                notes.add(
                    "anomaly",
                    "list_signature",
                    list,
                    format!("Subkey list of key {key} at {list} is cell {other}"),
                );
                ("none", Vec::new())
            }
        }
    }
}

/// Counts one key name and notes what is wrong with it. A name that cannot
/// be decoded, an empty name below the root and a backslash (the path
/// separator, refused by Windows in a key name) are anomalies; NUL is legal
/// for the kernel, hides a key from most tools and is only reported.
fn check_name(name: &Name, at: u32, depth: u32, c: &mut NameCounts, notes: &mut Notes) {
    match name.encoding {
        "latin1" => c.latin1 += 1,
        _ => c.utf16 += 1,
    }
    if let Some(code) = name.error {
        c.errors += 1;
        let why = match code {
            super::names::NAME_LENGTH => {
                format!("declares {} B, but the cell holds less", name.length)
            }
            super::names::NAME_ODD => format!("UTF-16 has an odd length of {} B", name.length),
            _ => "UTF-16 has an unpaired surrogate".to_string(),
        };
        notes.add(
            "anomaly",
            code,
            at,
            format!("Key name at {at} {why}: kept raw {}", name.shown()),
        );
        return;
    }
    if depth > 0 && name.length == 0 {
        c.empty += 1;
        notes.add(
            "anomaly",
            "name_empty",
            at,
            format!("Key at {at} at depth {depth} has no name"),
        );
    }
    if name.has_separator() {
        c.with_separator += 1;
        notes.add(
            "anomaly",
            "name_separator",
            at,
            format!(
                "Key name at {at} contains a backslash: \"{}\"",
                name.shown()
            ),
        );
    }
    if name.has_nul() {
        c.with_nul += 1;
        notes.add(
            "info",
            "name_nul",
            at,
            format!(
                "Key name at {at} contains a NUL character: \"{}\"",
                name.shown()
            ),
        );
    }
}

/// Expands the key tree of one copy already in memory.
pub fn inspect(bytes: &[u8], source: &str, sha256: &str, lists: bool) -> Result<Keys> {
    let h = header::parse(bytes, bytes.len() as u64, source, sha256)?;
    let w = cells::walk(bytes);
    Ok(tree(bytes, h.state, &w, source, sha256, lists))
}

/// Expands the key tree over a cell walk already done, so that later readers
/// (REG-07 and on) use the same walk and the same tree.
pub(crate) fn tree(
    bytes: &[u8],
    header_state: &'static str,
    w: &Walk,
    source: &str,
    sha256: &str,
    lists: bool,
) -> Keys {
    let cells_bad = w.anomalies_dropped > 0 || w.findings.iter().any(|f| f.kind == "anomaly");
    let root = u32_at(bytes, 36);
    let mut notes = Notes::default();
    let mut l = Lists {
        bytes,
        w,
        seen: HashSet::new(),
        counts: BTreeMap::new(),
        elements: 0,
    };
    let mut out: Vec<Key> = Vec::new();
    // Tree parent of every key accepted so far, for the cycle test.
    let mut tree: HashMap<u32, Option<u32>> = HashMap::new();
    let mut stack: Vec<(u32, Option<u32>, u32)> = Vec::new();
    let mut counts = NameCounts::default();
    let mut names_sha = Sha256::new();
    match key_node(bytes, w, root) {
        Ok(_) => {
            tree.insert(root, None);
            stack.push((root, None, 0));
        }
        Err(why) => notes.add(
            "anomaly",
            "root",
            root,
            format!("Root at {root}: {why}; the key tree cannot be expanded"),
        ),
    }
    while let Some((at, parent, depth)) = stack.pop() {
        let d = key_node(bytes, w, at).expect("checked before push");
        let flags = u16_at(d, 2);
        let avail = &d[NK_FIXED..];
        let name = Name::decode(avail, u16_at(d, 72), flags & KEY_COMP_NAME != 0);
        check_name(&name, at, depth, &mut counts, &mut notes);
        names_sha.update(name.line(at, avail));
        let declared = u32_at(d, 20);
        let list = u32_at(d, 28);
        let (kind, children) = if declared == 0 {
            if list != NONE {
                notes.add(
                    "info",
                    "list_ignored",
                    at,
                    format!(
                        "Key at {at} has 0 subkeys and points to a list at {list}: list not expanded"
                    ),
                );
            }
            ("none", Vec::new())
        } else if list == NONE {
            ("none", Vec::new())
        } else {
            l.expand(at, list, &mut notes)
        };
        let found = children.len() as u32;
        if found != declared {
            notes.add(
                "anomaly",
                "count_mismatch",
                at,
                format!("Key at {at} declares {declared} subkeys, the lists give {found}"),
            );
        }
        out.push(Key {
            offset: at,
            parent,
            depth,
            declared,
            found,
            list: kind,
            flags: format!("{flags:04x}"),
            name,
        });
        let mut next = Vec::new();
        for child in children {
            if tree.contains_key(&child) {
                let mut up = Some(at);
                let mut cycle = false;
                while let Some(k) = up {
                    if k == child {
                        cycle = true;
                        break;
                    }
                    up = tree.get(&k).copied().flatten();
                }
                let (code, text) = if cycle {
                    (
                        "cycle",
                        format!("List of key {at} leads to its ancestor {child}: cycle broken"),
                    )
                } else {
                    (
                        "repeated_key",
                        format!(
                            "Key {child} referenced a second time (from key {at}): not expanded again"
                        ),
                    )
                };
                notes.add("anomaly", code, child, text);
                continue;
            }
            let cd = match key_node(bytes, w, child) {
                Ok(cd) => cd,
                Err(why) => {
                    notes.add(
                        "anomaly",
                        "subkey_reference",
                        child,
                        format!("Subkey of key {at} at {child}: {why}"),
                    );
                    continue;
                }
            };
            if depth + 1 > MAX_DEPTH {
                notes.add(
                    "anomaly",
                    "too_deep",
                    child,
                    format!("Key at {child} is deeper than {MAX_DEPTH} levels: not expanded"),
                );
                continue;
            }
            let stated = u32_at(cd, 16);
            if stated != at {
                notes.add(
                    "anomaly",
                    "parent_mismatch",
                    child,
                    format!(
                        "Key at {child} declares parent {stated}, but it is referenced by the list of key {at}"
                    ),
                );
            }
            tree.insert(child, Some(at));
            next.push((child, Some(at), depth + 1));
        }
        // Reverse, so that the walk takes children in list order.
        stack.extend(next.into_iter().rev());
    }
    let nk_unreached = w
        .cells
        .iter()
        .filter(|c| c.allocated && c.signature == "nk" && !tree.contains_key(&c.offset))
        .count() as u64;
    if nk_unreached > 0 {
        notes.add(
            "info",
            "nk_unreached",
            root,
            format!("{nk_unreached} allocated nk cells outside the tree from the root"),
        );
    }
    let mut sha = Sha256::new();
    for k in &out {
        sha.update(k.line());
    }
    let complete = !cells_bad && !notes.anomalies();
    Keys {
        schema: SCHEMA,
        source: source.into(),
        sha256: sha256.into(),
        state: if complete { "complete" } else { "incomplete" },
        header_state,
        cells_state: if cells_bad { "stopped" } else { "complete" },
        cells_findings: w.findings.len() as u64 + w.findings_dropped,
        root,
        keys: out.len() as u64,
        max_depth: out.iter().map(|k| k.depth).max().unwrap_or(0),
        lists: l.counts,
        elements: l.elements,
        nk_unreached,
        keys_sha256: format!("{:x}", sha.finalize()),
        root_name: out
            .first()
            .and_then(|k| k.name.text.as_ref())
            .map(|t| t.escape_debug().to_string()),
        names: counts,
        names_sha256: format!("{:x}", names_sha.finalize()),
        findings: notes.list,
        findings_dropped: notes.dropped,
        key_list: lists.then_some(out),
    }
}

/// Reads one copy and expands its key tree. Only opens the file for reading.
pub fn read(path: &std::path::Path, lists: bool) -> Result<Keys> {
    let l = super::load(path)?;
    inspect(&l.bytes, &path.to_string_lossy(), &l.sha256, lists)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::hive::cells::tests::bin;
    use crate::hive::header::{BASE, tests::hive, tests::seal};

    /// A hive of one bin; cells are added one after another.
    pub(crate) struct Build {
        pub b: Vec<u8>,
        next: u32,
        end: u32,
        named: u32,
    }
    impl Build {
        pub(crate) fn new(pages: u32) -> Self {
            let mut b = hive(4096 * pages);
            bin(&mut b, 0, 4096 * pages);
            Build {
                b,
                next: 32,
                end: 4096 * pages,
                named: 0,
            }
        }
        /// Allocated cell with `data`, size rounded up to 8.
        pub(crate) fn cell(&mut self, data: &[u8]) -> u32 {
            let at = self.next;
            let len = (data.len() as u32 + 4).div_ceil(8) * 8;
            let a = BASE + at as usize;
            self.b[a..a + 4].copy_from_slice(&(-(len as i32)).to_le_bytes());
            self.b[a + 4..a + 4 + data.len()].copy_from_slice(data);
            self.next += len;
            at
        }
        /// Key node with a compressed name "k0", "k1"...; flags 0x2c for
        /// the first one.
        pub(crate) fn nk(&mut self, parent: u32, count: u32, list: u32) -> u32 {
            let name = format!("k{}", self.named);
            self.nk_named(parent, count, list, name.as_bytes(), true)
        }
        /// Key node with the given raw name bytes.
        pub(crate) fn nk_named(
            &mut self,
            parent: u32,
            count: u32,
            list: u32,
            name: &[u8],
            compressed: bool,
        ) -> u32 {
            self.named += 1;
            let mut d = vec![0u8; NK_FIXED];
            d[..2].copy_from_slice(b"nk");
            let mut flags: u16 = if self.next == 32 { 0x0c } else { 0 };
            if compressed {
                flags |= KEY_COMP_NAME;
            }
            d[2..4].copy_from_slice(&flags.to_le_bytes());
            d[72..74].copy_from_slice(&(name.len() as u16).to_le_bytes());
            d.extend_from_slice(name);
            d[16..20].copy_from_slice(&parent.to_le_bytes());
            d[20..24].copy_from_slice(&count.to_le_bytes());
            d[28..32].copy_from_slice(&list.to_le_bytes());
            d[32..36].copy_from_slice(&NONE.to_le_bytes());
            self.cell(&d)
        }
        /// A list cell; lf and lh elements get a zero hint.
        pub(crate) fn list(&mut self, sig: &[u8; 2], items: &[u32]) -> u32 {
            let mut d = sig.to_vec();
            d.extend((items.len() as u16).to_le_bytes());
            for i in items {
                d.extend(i.to_le_bytes());
                if sig != b"li" && sig != b"ri" {
                    d.extend([0; 4]);
                }
            }
            self.cell(&d)
        }
        /// Writes a u32 into the data of the cell at `at`.
        pub(crate) fn set(&mut self, at: u32, field: usize, v: u32) {
            let a = BASE + at as usize + 4 + field;
            self.b[a..a + 4].copy_from_slice(&v.to_le_bytes());
        }
        pub(crate) fn done(mut self) -> Vec<u8> {
            if self.next < self.end {
                let a = BASE + self.next as usize;
                let free = (self.end - self.next) as i32;
                self.b[a..a + 4].copy_from_slice(&free.to_le_bytes());
            }
            seal(&mut self.b);
            self.b
        }
    }

    /// Root with lf [A, B], A with li [C], B with ri [lh [D], lh [E]].
    pub(crate) fn tree() -> (Vec<u8>, [u32; 6]) {
        let mut t = Build::new(1);
        let root = t.nk(NONE, 2, NONE);
        let a = t.nk(root, 1, NONE);
        let b = t.nk(root, 2, NONE);
        let c = t.nk(a, 0, NONE);
        let d = t.nk(b, 0, NONE);
        let e = t.nk(b, 0, NONE);
        let l_root = t.list(b"lf", &[a, b]);
        let l_a = t.list(b"li", &[c]);
        let h1 = t.list(b"lh", &[d]);
        let h2 = t.list(b"lh", &[e]);
        let r = t.list(b"ri", &[h1, h2]);
        t.set(root, 28, l_root);
        t.set(a, 28, l_a);
        t.set(b, 28, r);
        (t.done(), [root, a, b, c, d, e])
    }
    fn check(b: &[u8]) -> Keys {
        inspect(b, "t", "00", true).unwrap()
    }
    fn codes(k: &Keys) -> Vec<&'static str> {
        k.findings.iter().map(|f| f.code).collect()
    }
    fn order(k: &Keys) -> Vec<u32> {
        k.key_list
            .as_ref()
            .unwrap()
            .iter()
            .map(|k| k.offset)
            .collect()
    }

    #[test]
    fn whole_tree_in_list_order() {
        let (b, [root, a, bb, c, d, e]) = tree();
        let k = check(&b);
        assert_eq!(k.state, "complete", "{:?}", k.findings);
        assert_eq!((k.header_state, k.cells_state), ("clean", "complete"));
        assert_eq!((k.keys, k.max_depth, k.elements), (6, 2, 5));
        assert_eq!(order(&k), [root, a, c, bb, d, e]);
        let l: Vec<_> = k.lists.iter().map(|(s, n)| (*s, *n)).collect();
        assert_eq!(l, [("lf", 1), ("lh", 2), ("li", 1), ("ri", 1)]);
        assert_eq!(k.nk_unreached, 0);
        let keys = k.key_list.as_ref().unwrap();
        assert_eq!(keys[0].line(), format!("{root}\t-\t0\t2\t2\tlf\n"));
        assert_eq!(keys[3].list, "ri");
        assert_eq!(keys[0].flags, "002c");
        let lines: String = keys.iter().map(Key::line).collect();
        assert_eq!(k.keys_sha256, crate::hash(lines.as_bytes()));
        assert!(inspect(&b, "t", "00", false).unwrap().key_list.is_none());
    }

    #[test]
    fn shared_list_is_refused() {
        // C declares one subkey and points to the root list [A, B].
        let (mut b, [root, _, _, c, _, _]) = tree();
        let lf_root = b[BASE + root as usize + 32..][..4].to_vec();
        let at = BASE + c as usize + 4;
        b[at + 20..at + 24].copy_from_slice(&1u32.to_le_bytes());
        b[at + 28..at + 32].copy_from_slice(&lf_root);
        seal(&mut b);
        let k = check(&b);
        assert_eq!(k.state, "incomplete");
        assert_eq!(codes(&k), ["list_repeated", "count_mismatch"]);
        assert_eq!(k.findings[1].offset, Some(c));
        assert_eq!(k.keys, 6);
    }

    #[test]
    fn self_and_ancestor_references_are_cycles() {
        let mut t = Build::new(1);
        let root = t.nk(NONE, 1, NONE);
        let a = t.nk(root, 2, NONE);
        let l_root = t.list(b"li", &[a]);
        let l_a = t.list(b"li", &[a, root]);
        t.set(root, 28, l_root);
        t.set(a, 28, l_a);
        let k = check(&t.done());
        assert_eq!(codes(&k), ["cycle", "cycle"]);
        assert_eq!(k.findings[0].offset, Some(a));
        assert_eq!(k.findings[1].offset, Some(root));
        assert_eq!(k.keys, 2);
    }

    #[test]
    fn repeated_key_is_listed_once() {
        let mut t = Build::new(1);
        let root = t.nk(NONE, 2, NONE);
        let a = t.nk(root, 1, NONE);
        let c = t.nk(a, 0, NONE);
        let l_root = t.list(b"lf", &[a, c]);
        let l_a = t.list(b"li", &[c]);
        t.set(root, 28, l_root);
        t.set(a, 28, l_a);
        let k = check(&t.done());
        // C is reached from the root first and then again from A.
        assert_eq!(codes(&k), ["parent_mismatch", "repeated_key"]);
        assert_eq!(order(&k), [root, a, c]);
        assert_eq!(k.key_list.as_ref().unwrap()[2].depth, 1);
    }

    #[test]
    fn wrong_counts_are_found() {
        // Declared 3, the list holds 2.
        let (mut b, [root, ..]) = tree();
        let at = BASE + root as usize + 4 + 20;
        b[at..at + 4].copy_from_slice(&3u32.to_le_bytes());
        seal(&mut b);
        let k = check(&b);
        assert_eq!(codes(&k), ["count_mismatch"]);
        assert_eq!(k.key_list.as_ref().unwrap()[0].found, 2);
        // The list claims more elements than its cell holds.
        let (mut b, [root, ..]) = tree();
        let lf = u32::from_le_bytes(b[BASE + root as usize + 32..][..4].try_into().unwrap());
        let at = BASE + lf as usize + 6;
        b[at..at + 2].copy_from_slice(&5000u16.to_le_bytes());
        seal(&mut b);
        let k = check(&b);
        assert_eq!(codes(&k), ["list_count"]);
        assert!(k.findings[0].text.contains("holds 2"));
        assert_eq!(k.keys, 6);
        // Subkeys declared without a list.
        let (mut b, [_, a, ..]) = tree();
        let at = BASE + a as usize + 4;
        b[at + 28..at + 32].copy_from_slice(&NONE.to_le_bytes());
        seal(&mut b);
        let k = check(&b);
        assert_eq!(codes(&k), ["count_mismatch", "nk_unreached"]);
        assert_eq!((k.keys, k.nk_unreached), (5, 1));
        // A list with 0 subkeys declared is not followed.
        let (mut b, [root, ..]) = tree();
        let at = BASE + root as usize + 4;
        b[at + 20..at + 24].copy_from_slice(&0u32.to_le_bytes());
        seal(&mut b);
        let k = check(&b);
        assert_eq!(codes(&k), ["list_ignored", "nk_unreached"]);
        assert_eq!(k.findings[0].kind, "info");
        assert_eq!(k.state, "complete");
        assert_eq!((k.keys, k.nk_unreached), (1, 5));
    }

    #[test]
    fn index_root_rules() {
        // ri pointing to ri, and ri pointing to a key node.
        let mut t = Build::new(1);
        let root = t.nk(NONE, 1, NONE);
        let a = t.nk(root, 0, NONE);
        let leaf = t.list(b"li", &[a]);
        let inner = t.list(b"ri", &[leaf]);
        let outer = t.list(b"ri", &[inner, a]);
        t.set(root, 28, outer);
        let k = check(&t.done());
        assert_eq!(
            codes(&k),
            [
                "ri_nested",
                "list_signature",
                "count_mismatch",
                "nk_unreached"
            ]
        );
        assert_eq!(k.keys, 1);
        // The same leaf twice in one ri.
        let mut t = Build::new(1);
        let root = t.nk(NONE, 2, NONE);
        let a = t.nk(root, 0, NONE);
        let leaf = t.list(b"lh", &[a]);
        let r = t.list(b"ri", &[leaf, leaf]);
        t.set(root, 28, r);
        let k = check(&t.done());
        assert_eq!(codes(&k), ["list_repeated", "count_mismatch"]);
        assert_eq!(k.keys, 2);
    }

    #[test]
    fn bad_references_are_reasoned() {
        let mut t = Build::new(1);
        let root = t.nk(NONE, 3, NONE);
        let v = t.cell(b"vk\0\0");
        let l = t.list(b"li", &[v, 40, 3 * 4096]);
        t.set(root, 28, l);
        let k = check(&t.done());
        assert_eq!(
            codes(&k),
            ["subkey_reference", "subkey_reference", "subkey_reference"]
        );
        assert!(k.findings[0].text.contains("vk instead of nk"));
        assert!(k.findings[1].text.contains("not at the start of a cell"));
        assert!(k.findings[2].text.contains("outside the "));
        // A list that is not a list, and one outside the data.
        let mut t = Build::new(1);
        let root = t.nk(NONE, 1, NONE);
        let v = t.cell(b"vk\0\0");
        t.set(root, 28, v);
        assert_eq!(
            codes(&check(&t.done())),
            ["list_signature", "count_mismatch"]
        );
        let mut t = Build::new(1);
        let root = t.nk(NONE, 1, NONE);
        t.set(root, 28, 9000);
        assert_eq!(
            codes(&check(&t.done())),
            ["list_reference", "count_mismatch"]
        );
    }

    #[test]
    fn broken_root_gives_no_tree() {
        let (mut b, _) = tree();
        b[36..40].copy_from_slice(&40u32.to_le_bytes());
        seal(&mut b);
        let k = check(&b);
        assert_eq!(codes(&k)[0], "root");
        assert_eq!((k.keys, k.state), (0, "incomplete"));
    }

    #[test]
    fn depth_is_limited_without_recursion() {
        let n = MAX_DEPTH + 3;
        let mut t = Build::new(32);
        let mut prev = NONE;
        let mut keys = Vec::new();
        for _ in 0..n {
            let k = t.nk(prev, 1, NONE);
            keys.push(k);
            prev = k;
        }
        for w in keys.windows(2) {
            let l = t.list(b"li", &[w[1]]);
            t.set(w[0], 28, l);
        }
        t.set(*keys.last().unwrap(), 20, 0);
        let k = check(&t.done());
        assert_eq!(codes(&k), ["too_deep", "nk_unreached"]);
        assert_eq!((k.keys, k.max_depth), (u64::from(MAX_DEPTH) + 1, MAX_DEPTH));
        assert_eq!(k.nk_unreached, 2);
    }

    #[test]
    fn cell_walk_finding_marks_the_result() {
        let (mut b, _) = tree();
        b[BASE + 4..BASE + 8].copy_from_slice(&999u32.to_le_bytes());
        let k = check(&b);
        assert_eq!((k.keys, k.cells_state, k.cells_findings), (6, "stopped", 1));
        assert!(k.findings.is_empty());
        assert_eq!(k.state, "incomplete");
    }

    #[test]
    fn read_matches_inspect() {
        let dir = std::env::temp_dir().join(format!("difiro-keys-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("gałąź.dat");
        let (b, _) = tree();
        std::fs::write(&path, &b).unwrap();
        let r = read(&path, false);
        std::fs::remove_dir_all(&dir).unwrap();
        let r = r.unwrap();
        assert_eq!(r.sha256, crate::hash(&b));
        assert_eq!(r.keys_sha256, check(&b).keys_sha256);
        assert_eq!(r.names_sha256, check(&b).names_sha256);
    }

    #[test]
    fn names_of_the_tree_are_decoded() {
        let (b, [root, ..]) = tree();
        let k = check(&b);
        let keys = k.key_list.as_ref().unwrap();
        let names: Vec<_> = keys.iter().map(|k| k.name.text.clone().unwrap()).collect();
        assert_eq!(names, ["k0", "k1", "k3", "k2", "k4", "k5"]);
        assert_eq!(k.root_name.as_deref(), Some("k0"));
        let c = &k.names;
        assert_eq!((c.latin1, c.utf16, c.errors, c.empty), (6, 0, 0, 0));
        let lines: String = keys
            .iter()
            .map(|k| {
                let h: String = k
                    .name
                    .text
                    .as_ref()
                    .unwrap()
                    .bytes()
                    .map(|x| format!("{x:02x}"))
                    .collect();
                format!("{}\tlatin1\t{h}\t-\n", k.offset)
            })
            .collect();
        assert_eq!(k.names_sha256, crate::hash(lines.as_bytes()));
        assert!(lines.starts_with(&format!("{root}\tlatin1\t6b30\t-\n")));
        // The name hash does not enter the key line hash of REG-05.
        assert_eq!(keys[0].line(), format!("{root}\t-\t0\t2\t2\tlf\n"));
    }

    /// Root with four subkeys named by the caller.
    fn named(names: &[(&[u8], bool)]) -> Keys {
        let mut t = Build::new(2);
        let root = t.nk_named(NONE, names.len() as u32, NONE, b"ROOT", true);
        let kids: Vec<u32> = names
            .iter()
            .map(|(n, c)| t.nk_named(root, 0, NONE, n, *c))
            .collect();
        let l = t.list(b"li", &kids);
        t.set(root, 28, l);
        check(&t.done())
    }

    #[test]
    fn utf16_and_extended_ascii_names() {
        let wide: Vec<u8> = "Zażółć 🦊"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let k = named(&[(&wide, false), (b"Caf\xe9", true), (b"Software", false)]);
        assert_eq!(k.state, "complete", "{:?}", k.findings);
        let t: Vec<_> = k.key_list.as_ref().unwrap()[1..]
            .iter()
            .map(|k| (k.name.encoding, k.name.text.clone().unwrap()))
            .collect();
        assert_eq!(
            t,
            [
                ("utf16", "Zażółć 🦊".to_string()),
                ("latin1", "Café".to_string()),
                // A compressed name read as UTF-16: other text, no error.
                ("utf16", "\u{6f53}\u{7466}\u{6177}\u{6572}".to_string())
            ]
        );
        assert_eq!((k.names.latin1, k.names.utf16), (2, 2));
        assert_eq!(k.root_name.as_deref(), Some("ROOT"));
    }

    #[test]
    fn bad_names_are_kept_raw_with_findings() {
        let k = named(&[
            (b"abc", false),
            (&[0x00, 0xd8, b'a', 0], false),
            (b"a\\b", true),
            (b"Run\0", true),
            (b"", true),
        ]);
        assert_eq!(
            codes(&k),
            [
                "name_odd",
                "name_surrogate",
                "name_separator",
                "name_nul",
                "name_empty"
            ]
        );
        assert_eq!(k.findings[3].kind, "info");
        assert_eq!(k.state, "incomplete");
        assert_eq!(k.keys, 6, "bad names do not cut the tree");
        let c = &k.names;
        assert_eq!(
            (c.errors, c.empty, c.with_nul, c.with_separator),
            (2, 1, 1, 1)
        );
        let list = k.key_list.as_ref().unwrap();
        assert_eq!(list[1].name.raw_hex.as_deref(), Some("616263"));
        assert_eq!(list[1].name.text, None);
        assert_eq!(list[2].name.raw_hex.as_deref(), Some("00d86100"));
        assert!(
            k.findings[1].text.contains("<00d86100>"),
            "{}",
            k.findings[1].text
        );
        assert_eq!(list[4].name.text.as_deref(), Some("Run\0"));
        assert!(k.findings[3].text.contains("Run\\0"));
        // Only the NUL: information, the tree stays complete.
        let k = named(&[(b"Run\0", true)]);
        assert_eq!((codes(&k), k.state), (vec!["name_nul"], "complete"));
    }

    #[test]
    fn name_longer_than_its_cell() {
        let (mut b, [_, a, ..]) = tree();
        let at = BASE + a as usize + 4 + 72;
        b[at..at + 2].copy_from_slice(&0xffffu16.to_le_bytes());
        seal(&mut b);
        let k = check(&b);
        assert_eq!(codes(&k), ["name_length"]);
        let n = &k.key_list.as_ref().unwrap()[1].name;
        assert_eq!(
            (n.length, n.error, n.text.as_ref()),
            (0xffff, Some("name_length"), None)
        );
        // The cell of "k1" has 84 B of data: 76 fixed, the name, padding.
        assert_eq!(n.raw_hex.as_deref(), Some("6b31000000000000"));
        assert_eq!(k.keys, 6);
    }
}
