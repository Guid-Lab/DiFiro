//! REG-11. Remnants of deleted keys and values, kept apart from the active
//! tree. Only free cells are searched: at every 8-byte step a stale size
//! field may stand, followed by a key node (nk) or key value (vk) signature.
//! A remnant is bounded by its stale size when that size fits in the free
//! cell (Windows merges neighbouring free cells, so the first record keeps
//! only the merged size), else by the end of the free cell. A remnant whose
//! fixed part is cut, or whose fields cannot belong to a record (key name
//! length 0, unknown value flags), is only listed as a fragment.
//!
//! Nothing recovered enters the active key list: the tree is expanded from
//! the root exactly as `hive-keys` does it, its SHA-256 is printed next to
//! the recovery, and every remnant is checked to lie in a free cell outside
//! that tree. Parent pointers and data offsets of remnants are stale: a
//! parent may name a cell reused by another key, and data of a value is read
//! only from a free cell, never from a cell allocated again.
//!
//! Not searched: slack after the record inside allocated cells, and data of
//! deleted big data values (db), which are reported but not joined.
//!
//! Format source: as in `hive` (M. Suhanov, regf, commit 88e878d), sections
//! "Cell", "Key node", "Key value" and "Deleted data" (remarks on free cells
//! and their merging).
use super::cells::{self, Cell, Finding, MAX_FINDINGS, NONE, Walk};
use super::header::{self, BASE, Filetime};
use super::keys::{self, KEY_COMP_NAME, NK_FIXED};
use super::names::{NAME_LENGTH, Name};
use super::values::{self, BIG_LIMIT, Decoded, HEX_LIMIT, INLINE, VALUE_COMP_NAME, VK_FIXED};
use crate::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

pub const SCHEMA: &str = "difiro.hive-deleted/1";
/// A key name holds at most 255 characters ("Registry element size limits").
const MAX_KEY_NAME: u16 = 510;
/// Value flags known to the format: VALUE_COMP_NAME and IS_TOMBSTONE.
const KNOWN_VALUE_FLAGS: u16 = 0x0003;
/// Longest parent chain followed for the path of a deleted key.
const MAX_UP: usize = 512;

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().expect("4 bytes"))
}

/// The cell that holds the relative offset `off`, allocated or free.
fn containing(w: &Walk, off: u32) -> Option<&Cell> {
    let i = w.cells.partition_point(|c| c.offset <= off);
    let c = w.cells.get(i.checked_sub(1)?)?;
    (u64::from(off) < u64::from(c.offset) + u64::from(c.size)).then_some(c)
}

/// One recovered key node or key value.
#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Record {
    /// nk or vk.
    pub kind: &'static str,
    /// Offset of the stale size field before the signature.
    pub offset: u32,
    /// Offset of the free cell holding the remnant.
    pub free_cell: u32,
    /// Bytes the remnant may use, its size field included.
    pub extent: u32,
    /// complete (fixed part and name whole) or partial (name cut).
    pub state: &'static str,
    pub flags: String,
    pub name: Name,
    /// Key: path through active and deleted parents; "?" where the chain
    /// ends at an unknown cell.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_complete: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_written: Option<Filetime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<u32>,
    /// active (a key of the tree), deleted (another remnant), unreached (an
    /// allocated nk outside the tree), other (any other cell) or unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_state: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subkeys: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values_list: Option<u32>,
    /// Value: the deleted key whose freed values list names it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_type: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_size: Option<u32>,
    /// inline, empty, free (read from a free cell), free_cut, allocated
    /// (the data cell is in use again: not read), big_data (not joined),
    /// misaligned or out_of_bounds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_state: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_read: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded: Option<Decoded>,
}

/// A signature in a free cell that cannot be read as a record.
#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Fragment {
    pub kind: &'static str,
    pub offset: u32,
    pub free_cell: u32,
    pub available: u32,
    pub reason: &'static str,
}

/// An allocated key node that the tree from the root does not reach.
#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Orphan {
    pub offset: u32,
    pub parent: u32,
    pub name: Name,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Deleted {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    /// complete: every free cell was searched and the active tree read
    /// whole; incomplete otherwise.
    pub state: &'static str,
    pub header_state: &'static str,
    pub cells_state: &'static str,
    pub keys_state: &'static str,
    /// Active keys, as `hive-keys` counts them.
    pub keys: u64,
    pub keys_sha256: String,
    pub free_cells: u64,
    pub free_bytes: u64,
    pub deleted_keys: u64,
    pub deleted_values: u64,
    /// Records with a cut name.
    pub partial: u64,
    pub fragments: u64,
    pub keys_with_active_parent: u64,
    pub values_with_owner: u64,
    pub values_with_data: u64,
    pub orphan_keys: u64,
    /// No remnant lies in an allocated cell or in the active tree.
    pub separated: bool,
    pub records_sha256: String,
    pub findings: Vec<Finding>,
    pub findings_dropped: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_list: Option<Vec<Record>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fragment_list: Option<Vec<Fragment>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orphan_list: Option<Vec<Orphan>>,
}

#[derive(Default)]
struct Notes {
    list: Vec<Finding>,
    dropped: u64,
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
        }
    }
}

/// Bytes of a record up to the end of its name, for the next search step.
type Parsed = (Record, usize);

fn record(kind: &'static str, offset: u32, free_cell: u32, extent: u32, name: Name) -> Record {
    Record {
        kind,
        offset,
        free_cell,
        extent,
        state: if name.error == Some(NAME_LENGTH) {
            "partial"
        } else {
            "complete"
        },
        flags: String::new(),
        name,
        path: None,
        path_complete: None,
        last_written: None,
        parent: None,
        parent_state: None,
        subkeys: None,
        values: None,
        values_list: None,
        owner: None,
        value_type: None,
        type_name: None,
        data_size: None,
        data_state: None,
        data_read: None,
        data_sha256: None,
        data_hex: None,
        decoded: None,
    }
}

fn key(d: &[u8], at: u32, cell: u32, extent: u32) -> std::result::Result<Parsed, &'static str> {
    if d.len() < NK_FIXED {
        return Err("fixed_part_cut");
    }
    let length = u16_at(d, 72);
    if length == 0 || length > MAX_KEY_NAME {
        return Err("name_length");
    }
    let parent = u32_at(d, 16);
    if parent != NONE && !parent.is_multiple_of(8) {
        return Err("parent_misaligned");
    }
    let flags = u16_at(d, 2);
    let avail = &d[NK_FIXED..];
    let used = NK_FIXED + usize::from(length).min(avail.len());
    let mut r = record(
        "nk",
        at,
        cell,
        extent,
        Name::decode(avail, length, flags & KEY_COMP_NAME != 0),
    );
    r.flags = format!("{flags:04x}");
    r.last_written = Some(Filetime::new(u64::from_le_bytes(
        d[4..12].try_into().expect("8 bytes"),
    )));
    r.parent = Some(parent);
    r.subkeys = Some(u32_at(d, 20));
    r.values = Some(u32_at(d, 36));
    r.values_list = Some(u32_at(d, 40));
    Ok((r, used))
}

fn value(d: &[u8], at: u32, cell: u32, extent: u32) -> std::result::Result<Parsed, &'static str> {
    if d.len() < VK_FIXED {
        return Err("fixed_part_cut");
    }
    let flags = u16_at(d, 16);
    if flags & !KNOWN_VALUE_FLAGS != 0 {
        return Err("value_flags");
    }
    let length = u16_at(d, 2);
    let avail = &d[VK_FIXED..];
    let used = VK_FIXED + usize::from(length).min(avail.len());
    let mut r = record(
        "vk",
        at,
        cell,
        extent,
        Name::decode(avail, length, flags & VALUE_COMP_NAME != 0),
    );
    r.flags = format!("{flags:04x}");
    let ty = u32_at(d, 12);
    r.value_type = Some(ty);
    r.type_name = Some(values::type_name(ty));
    r.data_size = Some(u32_at(d, 4));
    // The data offset is kept in values_list until the data is read.
    r.values_list = Some(u32_at(d, 8));
    Ok((r, used))
}

struct Search<'a> {
    bytes: &'a [u8],
    w: &'a Walk,
    minor: u32,
    notes: Notes,
}

impl Search<'_> {
    /// Reads the data of a recovered value, only from free cells.
    fn data(&mut self, r: &mut Record) {
        let size = r.data_size.unwrap_or(0);
        let field = r.values_list.take().unwrap_or(NONE);
        let (state, data): (&'static str, Option<Vec<u8>>) = if size & INLINE != 0 {
            let n = (size & !INLINE) as usize;
            let f = field.to_le_bytes();
            if n > 4 {
                ("inline_cut", Some(f.to_vec()))
            } else {
                ("inline", Some(f[..n].to_vec()))
            }
        } else if size == 0 {
            ("empty", Some(Vec::new()))
        } else if self.minor >= 4 && size > BIG_LIMIT {
            self.notes.add(
                "info",
                "big_data",
                r.offset,
                format!(
                    "Deleted value at {} has big data ({size} B, db at {field}): segments are not assembled",
                    r.offset
                ),
            );
            ("big_data", None)
        } else if !field.is_multiple_of(8) {
            ("misaligned", None)
        } else {
            match containing(self.w, field) {
                None => ("out_of_bounds", None),
                Some(c) if c.allocated => {
                    self.notes.add(
                        "info",
                        "data_allocated",
                        r.offset,
                        format!(
                            "Data of the deleted value at {} points to an allocated cell {}: the cell was reused, data not attributed",
                            r.offset, c.offset
                        ),
                    );
                    ("allocated", None)
                }
                Some(c) => {
                    let start = u64::from(field) + 4;
                    let end = u64::from(c.offset) + u64::from(c.size);
                    let n = end.saturating_sub(start).min(u64::from(size));
                    let a = BASE + start as usize;
                    let got = self.bytes[a..a + n as usize].to_vec();
                    if n == u64::from(size) {
                        ("free", Some(got))
                    } else {
                        ("free_cut", Some(got))
                    }
                }
            }
        };
        r.data_state = Some(state);
        if let Some(d) = data {
            r.data_read = Some(d.len() as u32);
            r.data_sha256 = Some(crate::hash(&d));
            r.data_hex = Some(values::hex(&d[..d.len().min(HEX_LIMIT)]));
            if state != "free_cut" && state != "inline_cut" {
                r.decoded = Some(values::decode(r.value_type.unwrap_or(0), &d));
            }
        }
    }

    /// Every remnant in one free cell, in offset order.
    fn cell(&mut self, c: &Cell, out: &mut Vec<Record>, frags: &mut Vec<Fragment>) {
        let end = u64::from(c.offset) + u64::from(c.size);
        if BASE as u64 + end > self.bytes.len() as u64 {
            return;
        }
        let mut p = u64::from(c.offset);
        while p + 6 <= end {
            let a = BASE + p as usize;
            let kind = match &self.bytes[a + 4..a + 6] {
                b"nk" => "nk",
                b"vk" => "vk",
                _ => {
                    p += 8;
                    continue;
                }
            };
            let stale = u64::from(
                i32::from_le_bytes(self.bytes[a..a + 4].try_into().expect("4 bytes"))
                    .unsigned_abs(),
            );
            let extent = if stale >= 8 && stale % 8 == 0 && p + stale <= end {
                stale
            } else {
                end - p
            };
            let d = &self.bytes[a + 4..a + extent as usize];
            let parsed = if kind == "nk" {
                key(d, p as u32, c.offset, extent as u32)
            } else {
                value(d, p as u32, c.offset, extent as u32)
            };
            match parsed {
                Ok((mut r, used)) => {
                    if kind == "vk" {
                        self.data(&mut r);
                    }
                    out.push(r);
                    p += (4 + used as u64).div_ceil(8) * 8;
                }
                Err(reason) => {
                    frags.push(Fragment {
                        kind,
                        offset: p as u32,
                        free_cell: c.offset,
                        available: extent as u32,
                        reason,
                    });
                    p += 8;
                }
            }
        }
    }
}

/// Searches the free cells of one copy already in memory.
pub fn inspect(bytes: &[u8], source: &str, sha256: &str, lists: bool) -> Result<Deleted> {
    let h = header::parse(bytes, bytes.len() as u64, source, sha256)?;
    let w = cells::walk(bytes);
    let k = keys::tree(bytes, h.state, &w, source, sha256, true);
    // Paths of the active keys, written as `hive-values` writes them.
    let mut active: HashMap<u32, String> = HashMap::new();
    for key in k.key_list.as_deref().unwrap_or_default() {
        let path = match key.parent.and_then(|p| active.get(&p)) {
            None if key.parent.is_none() => String::new(),
            None => key.name.shown(),
            Some(p) if p.is_empty() => key.name.shown(),
            Some(p) => format!("{p}\\{}", key.name.shown()),
        };
        active.insert(key.offset, path);
    }
    let mut s = Search {
        bytes,
        w: &w,
        minor: u32_at(bytes, 24),
        notes: Notes::default(),
    };
    let (mut free_cells, mut free_bytes) = (0u64, 0u64);
    let mut out: Vec<Record> = Vec::new();
    let mut frags: Vec<Fragment> = Vec::new();
    for c in w.cells.iter().filter(|c| !c.allocated) {
        free_cells += 1;
        free_bytes += u64::from(c.size);
        s.cell(c, &mut out, &mut frags);
    }
    // Values named by the freed values list of a recovered key.
    let at: HashMap<u32, usize> = out.iter().enumerate().map(|(i, r)| (r.offset, i)).collect();
    let mut owners: Vec<(usize, u32)> = Vec::new();
    for r in out.iter().filter(|r| r.kind == "nk") {
        let (n, list) = (r.values.unwrap_or(0), r.values_list.unwrap_or(NONE));
        if n == 0 || list == NONE || list % 8 != 0 {
            continue;
        }
        let Some(c) = containing(&w, list).filter(|c| !c.allocated) else {
            continue;
        };
        let end = u64::from(c.offset) + u64::from(c.size);
        let room = (end.saturating_sub(u64::from(list) + 4) / 4).min(u64::from(n));
        for i in 0..room as usize {
            let v = u32_at(bytes, BASE + list as usize + 4 + 4 * i);
            if let Some(&j) = at.get(&v)
                && out[j].kind == "vk"
            {
                owners.push((j, r.offset));
            }
        }
    }
    for (j, owner) in owners {
        out[j].owner.get_or_insert(owner);
    }
    // Parents and paths of recovered keys.
    let names: HashMap<u32, (String, Option<u32>)> = out
        .iter()
        .filter(|r| r.kind == "nk")
        .map(|r| (r.offset, (r.name.shown(), r.parent)))
        .collect();
    for r in out.iter_mut().filter(|r| r.kind == "nk") {
        let parent = r.parent.unwrap_or(NONE);
        r.parent_state = Some(if active.contains_key(&parent) {
            "active"
        } else if names.contains_key(&parent) {
            "deleted"
        } else {
            match containing(&w, parent) {
                Some(c) if c.allocated && c.signature == "nk" && c.offset == parent => "unreached",
                Some(_) => "other",
                None => "unknown",
            }
        });
        let mut parts = vec![r.name.shown()];
        let mut seen = HashSet::from([r.offset]);
        let mut up = r.parent;
        let complete = loop {
            match up {
                Some(p) if active.contains_key(&p) => {
                    if !active[&p].is_empty() {
                        parts.push(active[&p].clone());
                    }
                    break true;
                }
                Some(p) if parts.len() < MAX_UP && seen.insert(p) && names.contains_key(&p) => {
                    let (n, next) = &names[&p];
                    parts.push(n.clone());
                    up = *next;
                }
                _ => {
                    parts.push("?".into());
                    break false;
                }
            }
        };
        parts.reverse();
        r.path = Some(parts.join("\\"));
        r.path_complete = Some(complete);
    }
    // Allocated key nodes outside the tree: not deleted, not active either.
    let mut orphans: Vec<Orphan> = Vec::new();
    for c in w
        .cells
        .iter()
        .filter(|c| c.allocated && c.signature == "nk")
    {
        if active.contains_key(&c.offset) {
            continue;
        }
        if let Ok(d) = keys::key_node(bytes, &w, c.offset) {
            orphans.push(Orphan {
                offset: c.offset,
                parent: u32_at(d, 16),
                name: Name::decode(
                    &d[NK_FIXED..],
                    u16_at(d, 72),
                    u16_at(d, 2) & KEY_COMP_NAME != 0,
                ),
            });
        }
    }
    let separated = out.iter().all(|r| {
        !active.contains_key(&r.offset)
            && containing(&w, r.offset).is_some_and(|c| !c.allocated && c.offset == r.free_cell)
    });
    if !separated {
        s.notes.add(
            "anomaly",
            "not_separated",
            k.root,
            "Recovered record lies in an allocated cell or in the active tree".into(),
        );
    }
    let cells_bad = k.cells_state != "complete";
    if cells_bad {
        s.notes.add(
            "anomaly",
            "cells_stopped",
            k.root,
            "Cell walk stopped: part of the free cells was not searched".into(),
        );
    }
    if k.state != "complete" {
        s.notes.add(
            "info",
            "keys_incomplete",
            k.root,
            "The active key tree is incomplete: some paths and parents may be marked as unknown"
                .into(),
        );
    }
    let mut sha = Sha256::new();
    for r in &out {
        sha.update(format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            r.kind,
            r.offset,
            r.extent,
            r.state,
            r.name.encoding,
            r.name.text.as_deref().unwrap_or("-").escape_debug(),
            r.parent.map_or("-".into(), |p| p.to_string()),
            r.data_sha256.as_deref().unwrap_or("-"),
        ));
    }
    let count = |f: &dyn Fn(&Record) -> bool| out.iter().filter(|r| f(r)).count() as u64;
    let complete = !cells_bad && k.state == "complete" && separated;
    Ok(Deleted {
        schema: SCHEMA,
        source: source.into(),
        sha256: sha256.into(),
        state: if complete { "complete" } else { "incomplete" },
        header_state: k.header_state,
        cells_state: k.cells_state,
        keys_state: k.state,
        keys: k.keys,
        keys_sha256: k.keys_sha256,
        free_cells,
        free_bytes,
        deleted_keys: count(&|r| r.kind == "nk"),
        deleted_values: count(&|r| r.kind == "vk"),
        partial: count(&|r| r.state == "partial"),
        fragments: frags.len() as u64,
        keys_with_active_parent: count(&|r| r.parent_state == Some("active")),
        values_with_owner: count(&|r| r.owner.is_some()),
        values_with_data: count(&|r| r.data_sha256.is_some()),
        orphan_keys: orphans.len() as u64,
        separated,
        records_sha256: format!("{:x}", sha.finalize()),
        findings: s.notes.list,
        findings_dropped: s.notes.dropped,
        record_list: lists.then_some(out),
        fragment_list: lists.then_some(frags),
        orphan_list: lists.then_some(orphans),
    })
}

/// Reads one copy and searches its free cells. Only opens it for reading.
pub fn read(path: &std::path::Path, lists: bool) -> Result<Deleted> {
    let l = super::load(path)?;
    inspect(&l.bytes, &path.to_string_lossy(), &l.sha256, lists)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::hive::keys::tests::Build;

    fn size(t: &Build, at: u32) -> i32 {
        let a = BASE + at as usize;
        i32::from_le_bytes(t.b[a..a + 4].try_into().unwrap())
    }
    /// Marks an allocated cell free, as Windows does on delete.
    fn free(t: &mut Build, at: u32) {
        let s = size(t, at).unsigned_abs() as i32;
        let a = BASE + at as usize;
        t.b[a..a + 4].copy_from_slice(&s.to_le_bytes());
    }
    /// Merges the free cell `b` into the free cell `a` before it.
    fn merge(t: &mut Build, a: u32, b: u32) {
        let s = size(t, a) + size(t, b);
        let x = BASE + a as usize;
        t.b[x..x + 4].copy_from_slice(&s.to_le_bytes());
    }
    fn vk(t: &mut Build, name: &str, size: u32, field: u32, ty: u32) -> u32 {
        let mut d = vec![0u8; VK_FIXED];
        d[..2].copy_from_slice(b"vk");
        d[2..4].copy_from_slice(&(name.len() as u16).to_le_bytes());
        d[4..8].copy_from_slice(&size.to_le_bytes());
        d[8..12].copy_from_slice(&field.to_le_bytes());
        d[12..16].copy_from_slice(&ty.to_le_bytes());
        d[16..18].copy_from_slice(&VALUE_COMP_NAME.to_le_bytes());
        d.extend_from_slice(name.as_bytes());
        t.cell(&d)
    }
    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
    fn check(b: &[u8]) -> Deleted {
        inspect(b, "t", "00", true).unwrap()
    }
    fn rec<'a>(d: &'a Deleted, name: &str) -> &'a Record {
        d.record_list
            .as_ref()
            .unwrap()
            .iter()
            .find(|r| r.name.text.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("no record {name}"))
    }

    /// Root k0 with an active child k1; a deleted key "Usuniêty" (Latin-1
    /// name) under the root with one value "Haslo" (REG_SZ in a freed data
    /// cell) and one inline REG_DWORD; every cell of the deleted key is free
    /// again.
    pub(crate) fn sample() -> (Vec<u8>, u32, u32) {
        let mut t = Build::new(2);
        let root = t.nk(NONE, 1, NONE);
        let k1 = t.nk(root, 0, NONE);
        let l = t.list(b"lf", &[k1]);
        t.set(root, 28, l);
        let gone = t.nk_named(root, 0, NONE, b"Usuni\xeaty", true);
        t.set(gone, 4, 0x01d9_0000);
        t.set(gone, 8, 0x01db_0000);
        let data = t.cell(&utf16("tajne\0"));
        let v1 = vk(&mut t, "Haslo", 12, data, 1);
        let v2 = vk(&mut t, "Licznik", 4 | INLINE, 7, 4);
        let vl = t.cell(&[v1.to_le_bytes(), v2.to_le_bytes()].concat());
        t.set(gone, 36, 2);
        t.set(gone, 40, vl);
        for c in [gone, data, v1, v2, vl] {
            free(&mut t, c);
        }
        (t.done(), gone, root)
    }

    #[test]
    fn deleted_key_and_values_stay_apart_from_tree() {
        let (b, gone, _) = sample();
        let d = check(&b);
        let k = keys::inspect(&b, "t", "00", true).unwrap();
        assert_eq!(d.state, "complete", "{:?}", d.findings);
        assert_eq!((d.keys, &d.keys_sha256), (k.keys, &k.keys_sha256));
        assert!(
            k.key_list
                .unwrap()
                .iter()
                .all(|x| x.name.text.as_deref() != Some("Usuni\u{ea}ty"))
        );
        assert_eq!((d.deleted_keys, d.deleted_values), (1, 2));
        assert!(d.separated);
        let key = rec(&d, "Usuni\u{ea}ty");
        assert_eq!(key.offset, gone);
        assert_eq!(key.parent_state, Some("active"));
        assert_eq!(key.path.as_deref(), Some("Usuni\u{ea}ty"));
        assert_eq!(key.path_complete, Some(true));
        assert_eq!(
            key.last_written.as_ref().unwrap().raw,
            0x01db_0000_01d9_0000u64.to_string()
        );
        let v = rec(&d, "Haslo");
        assert_eq!(v.owner, Some(gone));
        assert_eq!(v.data_state, Some("free"));
        assert_eq!(v.decoded.as_ref().unwrap().text.as_deref(), Some("tajne"));
        assert_eq!(
            v.data_sha256.as_deref(),
            Some(crate::hash(&utf16("tajne\0")).as_str())
        );
        let n = rec(&d, "Licznik");
        assert_eq!(n.data_state, Some("inline"));
        assert_eq!(n.decoded.as_ref().unwrap().number.as_deref(), Some("7"));
        assert_eq!(d.values_with_owner, 2);
        assert_eq!(d.orphan_keys, 0);
        // Without --records only the counts and hashes.
        let short = inspect(&b, "t", "00", false).unwrap();
        assert!(short.record_list.is_none() && short.orphan_list.is_none());
        assert_eq!(short.records_sha256, d.records_sha256);
    }

    #[test]
    fn merged_free_cells_keep_every_record() {
        let mut t = Build::new(1);
        let root = t.nk(NONE, 0, NONE);
        let a = t.nk_named(root, 0, NONE, b"pierwszy", true);
        let b = t.nk_named(a, 0, NONE, b"drugi", true);
        free(&mut t, a);
        free(&mut t, b);
        merge(&mut t, a, b);
        let d = check(&t.done());
        assert_eq!(d.deleted_keys, 2);
        let first = rec(&d, "pierwszy");
        let second = rec(&d, "drugi");
        assert_eq!((first.free_cell, second.free_cell), (a, a));
        assert_eq!(second.extent as i32, -size_of_nk(b"drugi"));
        assert_eq!(second.parent_state, Some("deleted"));
        assert_eq!(second.path.as_deref(), Some("pierwszy\\drugi"));
        assert_eq!(second.path_complete, Some(true));
    }
    fn size_of_nk(name: &[u8]) -> i32 {
        -(((NK_FIXED + name.len() + 4).div_ceil(8) * 8) as i32)
    }

    #[test]
    fn unknown_parent_and_cut_name() {
        let mut t = Build::new(1);
        t.nk(NONE, 0, NONE);
        let lost = t.nk_named(2048, 0, NONE, b"zgubiony", true);
        let cut = t.nk_named(NONE, 0, NONE, b"ab", true);
        // The record states 40 bytes of name; its cell holds 2 (and padding).
        t.set(cut, 72, 40);
        free(&mut t, lost);
        free(&mut t, cut);
        let d = check(&t.done());
        let l = rec(&d, "zgubiony");
        assert_eq!(l.parent_state, Some("other"));
        assert_eq!(l.path.as_deref(), Some("?\\zgubiony"));
        assert_eq!(l.path_complete, Some(false));
        let c = d
            .record_list
            .as_ref()
            .unwrap()
            .iter()
            .find(|r| r.offset == cut)
            .unwrap();
        assert_eq!(c.state, "partial");
        assert_eq!(c.name.error, Some(NAME_LENGTH));
        assert_eq!(d.partial, 1);
    }

    #[test]
    fn noise_and_cut_records_are_fragments() {
        let mut t = Build::new(1);
        t.nk(NONE, 0, NONE);
        // nk signature with no room for the fixed part.
        let short = t.cell(&[b'n', b'k', 0, 0, 0, 0, 0, 0]);
        // nk with a zero name length.
        let empty = t.nk_named(NONE, 0, NONE, b"", true);
        // vk with flags the format does not know.
        let odd = vk(&mut t, "x", 4 | INLINE, 1, 4);
        t.b[BASE + odd as usize + 4 + 16] = 0x80;
        for c in [short, empty, odd] {
            free(&mut t, c);
        }
        let d = check(&t.done());
        assert_eq!((d.deleted_keys, d.deleted_values), (0, 0));
        let reasons: Vec<_> = d
            .fragment_list
            .as_ref()
            .unwrap()
            .iter()
            .map(|f| (f.offset, f.reason))
            .collect();
        assert_eq!(
            reasons,
            [
                (short, "fixed_part_cut"),
                (empty, "name_length"),
                (odd, "value_flags")
            ]
        );
    }

    #[test]
    fn reused_data_cell_is_not_read() {
        let mut t = Build::new(1);
        t.nk(NONE, 0, NONE);
        let data = t.cell(b"nowe dane!!!");
        let v = vk(&mut t, "stara", 12, data, 3);
        let far = vk(&mut t, "daleko", 12, 1 << 20, 3);
        let big = vk(&mut t, "duza", BIG_LIMIT + 8, data, 3);
        let odd = vk(&mut t, "krzywa", 12, data + 4, 3);
        for c in [v, far, big, odd] {
            free(&mut t, c);
        }
        let d = check(&t.done());
        let states: Vec<_> = ["stara", "daleko", "duza", "krzywa"]
            .iter()
            .map(|n| rec(&d, n).data_state.unwrap())
            .collect();
        assert_eq!(
            states,
            ["allocated", "out_of_bounds", "big_data", "misaligned"]
        );
        assert!(rec(&d, "stara").data_sha256.is_none());
        let codes: Vec<_> = d.findings.iter().map(|f| f.code).collect();
        assert_eq!(codes, ["data_allocated", "big_data"]);
        assert_eq!(d.values_with_data, 0);
    }

    #[test]
    fn cut_data_in_free_cell() {
        let mut t = Build::new(1);
        t.nk(NONE, 0, NONE);
        let data = t.cell(&[0xab; 12]);
        // Declares 40 bytes; the freed data cell holds 12 (+ padding).
        let v = vk(&mut t, "uciete", 40, data, 3);
        let keep = t.cell(b"zajete");
        free(&mut t, data);
        free(&mut t, v);
        let d = check(&t.done());
        let r = rec(&d, "uciete");
        assert_eq!(r.data_state, Some("free_cut"));
        assert_eq!(r.data_read, Some(12));
        assert!(r.decoded.is_none());
        assert!(keep > 0);
    }

    #[test]
    fn unreached_allocated_key_is_an_orphan() {
        let mut t = Build::new(1);
        let root = t.nk(NONE, 0, NONE);
        let orphan = t.nk_named(root, 0, NONE, b"sierota", true);
        let child = t.nk_named(orphan, 0, NONE, b"dziecko", true);
        free(&mut t, child);
        let d = check(&t.done());
        assert_eq!(d.orphan_keys, 1);
        let o = &d.orphan_list.as_ref().unwrap()[0];
        assert_eq!((o.offset, o.parent), (orphan, root));
        assert_eq!(d.deleted_keys, 1);
        let c = rec(&d, "dziecko");
        assert_eq!(c.parent_state, Some("unreached"));
        assert_eq!(c.path_complete, Some(false));
        assert!(d.separated);
    }

    #[test]
    fn stopped_walk_is_incomplete() {
        let (mut b, _, _) = sample();
        // The size of k1 (at 120, after the 88-byte root) is not a
        // multiple of 8: the walk stops there.
        b[BASE + 120..BASE + 124].copy_from_slice(&(-12i32).to_le_bytes());
        crate::hive::header::tests::seal(&mut b);
        let d = check(&b);
        assert_eq!(d.state, "incomplete");
        assert!(d.findings.iter().any(|f| f.code == "cells_stopped"));
    }
}
