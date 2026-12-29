//! REG-07. Values of every key in the tree from the root: the key values
//! list, each key value record (vk) and its data, read inline or from a data
//! cell. Strings (REG_SZ, REG_EXPAND_SZ, REG_LINK), string lists
//! (REG_MULTI_SZ) and numbers (REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_QWORD)
//! are decoded; every other type is kept as raw bytes. The raw data is always
//! kept as read (SHA-256 of all of it, hex of its beginning), so a decoded
//! form never replaces the evidence.
//!
//! REG-08. Data larger than one cell (big data, "db", hives 1.4 and later)
//! is put together from its segments. Every segment keeps its location (its
//! index, cell offset, bytes read and their SHA-256) and its state. A cut,
//! missing or repeated segment ends the joined data: later segments are still
//! read and hashed one by one, never glued after a gap, and the value stays
//! incomplete.
//!
//! Format source: as in `hive` (M. Suhanov, regf, commit 88e878d), sections
//! "Key node" (offsets 36 and 40), "Key values list", "Key value", "Data
//! size", "Big data" and "Data segment"; value types after Microsoft
//! "Registry value types" (Win32 docs).
use super::cells::{self, Finding, MAX_FINDINGS, NONE, Walk};
use super::header;
use super::keys::{self, Keys};
use super::names::Name;
use crate::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const SCHEMA: &str = "difiro.hive-values/2";
/// Fixed part of a key value before the name.
pub(crate) const VK_FIXED: usize = 20;
/// VALUE_COMP_NAME: the name is extended ASCII, else UTF-16LE.
pub(crate) const VALUE_COMP_NAME: u16 = 0x0001;
/// IS_TOMBSTONE: a deleted value of a layered key (Windows 10 and later).
pub(crate) const VALUE_TOMBSTONE: u16 = 0x0002;
/// Highest bit of the data size: the data sits in the data offset field.
pub(crate) const INLINE: u32 = 0x8000_0000;
/// Largest data kept in one cell in hives of version 1.4 and later, and the
/// size of every big data segment but the last.
pub const BIG_LIMIT: u32 = 16344;
/// Fixed part of a big data record: signature, segment count, list offset.
const DB_FIXED: usize = 8;
/// Bytes of raw data shown as hex in the value list.
pub const HEX_LIMIT: usize = 1024;

pub fn type_name(t: u32) -> &'static str {
    match t {
        0 => "REG_NONE",
        1 => "REG_SZ",
        2 => "REG_EXPAND_SZ",
        3 => "REG_BINARY",
        4 => "REG_DWORD",
        5 => "REG_DWORD_BIG_ENDIAN",
        6 => "REG_LINK",
        7 => "REG_MULTI_SZ",
        8 => "REG_RESOURCE_LIST",
        9 => "REG_FULL_RESOURCE_DESCRIPTOR",
        10 => "REG_RESOURCE_REQUIREMENTS_LIST",
        11 => "REG_QWORD",
        _ => "unknown",
    }
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().expect("4 bytes"))
}
pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The data of one value in the form Windows tools show it.
#[derive(Serialize, PartialEq, Debug, Clone, Default)]
pub struct Decoded {
    /// REG_SZ, REG_EXPAND_SZ, REG_LINK: text up to the first NUL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// REG_MULTI_SZ: strings up to the first empty one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strings: Option<Vec<String>>,
    /// REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_QWORD in decimal, as text so
    /// that a 64-bit number survives every JSON reader.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub number: Option<String>,
    /// Strings: the terminating NUL (double NUL for a list) was found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminated: Option<bool>,
    /// Strings: bytes after the terminator, or the odd last byte. They are
    /// in the raw data and its SHA-256, not in the decoded text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trailing: Option<u32>,
    /// data_utf16 (unpaired surrogate) or data_size (a number of the wrong
    /// size); the value is then only raw bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'static str>,
}

pub const DATA_UTF16: &str = "data_utf16";
pub const DATA_SIZE: &str = "data_size";

fn units(d: &[u8]) -> Vec<u16> {
    d.as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect()
}

/// Decodes the data of a value of type `t`. Nothing is guessed: a string
/// with an unpaired surrogate and a number of the wrong size stay raw.
pub fn decode(t: u32, d: &[u8]) -> Decoded {
    let odd = (d.len() % 2) as u32;
    match t {
        1 | 2 | 6 => {
            let u = units(d);
            let end = u.iter().position(|&c| c == 0);
            let used = end.unwrap_or(u.len());
            let trailing = match end {
                Some(i) => (d.len() - (i + 1) * 2) as u32,
                None => odd,
            };
            match String::from_utf16(&u[..used]) {
                Ok(s) => Decoded {
                    text: Some(s),
                    terminated: Some(end.is_some()),
                    trailing: Some(trailing),
                    ..Decoded::default()
                },
                Err(_) => Decoded {
                    error: Some(DATA_UTF16),
                    ..Decoded::default()
                },
            }
        }
        7 => {
            let u = units(d);
            let mut out = Vec::new();
            let mut start = 0;
            let mut done = None;
            for (i, &c) in u.iter().enumerate() {
                if c != 0 {
                    continue;
                }
                if i == start {
                    done = Some(i);
                    break;
                }
                match String::from_utf16(&u[start..i]) {
                    Ok(s) => out.push(s),
                    Err(_) => {
                        return Decoded {
                            error: Some(DATA_UTF16),
                            ..Decoded::default()
                        };
                    }
                }
                start = i + 1;
            }
            let trailing = match done {
                Some(i) => (d.len() - (i + 1) * 2) as u32,
                None => {
                    if start < u.len() {
                        match String::from_utf16(&u[start..]) {
                            Ok(s) => out.push(s),
                            Err(_) => {
                                return Decoded {
                                    error: Some(DATA_UTF16),
                                    ..Decoded::default()
                                };
                            }
                        }
                    }
                    odd
                }
            };
            Decoded {
                strings: Some(out),
                terminated: Some(done.is_some()),
                trailing: Some(trailing),
                ..Decoded::default()
            }
        }
        4 | 5 | 11 => {
            let want = if t == 11 { 8 } else { 4 };
            if d.len() != want {
                return Decoded {
                    error: Some(DATA_SIZE),
                    ..Decoded::default()
                };
            }
            let n = match t {
                4 => u64::from(u32_at(d, 0)),
                5 => u64::from(u32::from_be_bytes(d.try_into().expect("4 bytes"))),
                _ => u64::from_le_bytes(d.try_into().expect("8 bytes")),
            };
            Decoded {
                number: Some(n.to_string()),
                ..Decoded::default()
            }
        }
        _ => Decoded::default(),
    }
}

/// One segment of big data, where it was found and what was read from it.
#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Segment {
    /// Position in the list of segments, from 0.
    pub index: u32,
    /// Cell offset from the list; absent when the list cell ends before it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// Bytes this segment should give (16344, the rest for the last one).
    pub want: u32,
    /// Bytes read from it.
    pub read: u32,
    /// SHA-256 of the bytes read.
    pub sha256: String,
    /// ok; cut (the cell is shorter than `want`); reference (no allocated
    /// cell there); repeated (the cell was already used); missing (beyond the
    /// list cell); after_gap (read and hashed, not joined, an earlier
    /// segment failed).
    pub state: &'static str,
}

#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Value {
    /// Key node holding the value.
    pub key: u32,
    /// Key value record.
    pub offset: u32,
    /// Key path below the root, names joined by a backslash, escaped as in
    /// `Name::shown`.
    pub path: String,
    pub name: Name,
    /// Type as written in the record, with its name.
    pub data_type: u32,
    pub type_name: &'static str,
    /// Data size as written, highest bit removed.
    pub size: u32,
    /// none (size 0), inline, cell or big (segments of a db record).
    pub storage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_offset: Option<u32>,
    /// Bytes of data read; less than `size` when the cell is shorter.
    pub read: u32,
    /// SHA-256 of the bytes read.
    pub data_sha256: String,
    /// Hex of the first `HEX_LIMIT` bytes read.
    pub data_hex: String,
    pub hex_cut: bool,
    pub flags: String,
    pub decoded: Decoded,
    /// Big data: the segments in list order.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segments: Option<Vec<Segment>>,
}

impl Value {
    /// One line of the canonical list hashed into `values_sha256`.
    pub fn line(&self, name_raw: &str) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            self.key,
            self.offset,
            name_raw,
            self.data_type,
            self.size,
            self.storage,
            self.read,
            self.data_sha256
        )
    }
}

#[derive(Serialize, PartialEq, Debug, Default)]
pub struct ValueCounts {
    pub values: u64,
    pub keys_with_values: u64,
    /// Values with an empty name (the default value of a key).
    pub default_values: u64,
    pub inline: u64,
    pub cell: u64,
    pub empty: u64,
    /// Values with big data (db record).
    pub big: u64,
    /// Big data values not joined whole.
    pub big_incomplete: u64,
    /// Values whose data could not be decoded (kept raw).
    pub decode_errors: u64,
    /// Values with data cut short (fewer bytes than declared), big data
    /// included.
    pub cut: u64,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Values {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    /// "complete" when the key tree and every value were read whole.
    pub state: &'static str,
    pub header_state: &'static str,
    pub cells_state: &'static str,
    /// State of the key tree (REG-05, REG-06).
    pub keys_state: &'static str,
    pub keys: u64,
    pub keys_sha256: String,
    pub counts: ValueCounts,
    /// Values by type name.
    pub types: BTreeMap<&'static str, u64>,
    /// SHA-256 of the value lines in walk order:
    /// "key TAB offset TAB name raw hex TAB type TAB size TAB storage TAB
    /// read TAB data SHA-256 LF".
    pub values_sha256: String,
    pub findings: Vec<Finding>,
    pub findings_dropped: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_list: Option<Vec<Value>>,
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

struct Reader<'a> {
    bytes: &'a [u8],
    w: &'a Walk,
    minor: u32,
    lists_seen: HashSet<u32>,
    values_seen: HashSet<u32>,
    notes: Notes,
    counts: ValueCounts,
    types: BTreeMap<&'static str, u64>,
    sha: Sha256,
    keep: bool,
    out: Vec<Value>,
}

impl Reader<'_> {
    /// Offsets in the values list of one key.
    fn list(&mut self, key: u32, n: u32, at: u32) -> Vec<u32> {
        let c = match self.w.resolve(at) {
            Ok(c) => c,
            Err(e) => {
                self.notes.add(
                    "anomaly",
                    "value_list_reference",
                    at,
                    format!("Value list of key {key} at {at} is {}", e.text()),
                );
                return Vec::new();
            }
        };
        if !self.lists_seen.insert(at) {
            self.notes.add(
                "anomaly",
                "value_list_repeated",
                at,
                format!("Value list at {at} used a second time (key {key}): not read"),
            );
            return Vec::new();
        }
        let d = Walk::data(self.bytes, c);
        let room = d.len() / 4;
        let n = n as usize;
        if n > room {
            self.notes.add(
                "anomaly",
                "value_list_count",
                at,
                format!(
                    "Key {key} declares {n} values, but the list at {at} holds {room}: reading {room}"
                ),
            );
        }
        (0..n.min(room)).map(|i| u32_at(d, i * 4)).collect()
    }

    /// Joins the segments of big data of `size` bytes from the db record in
    /// `rec` (cell `field`). Returns the joined bytes and every segment.
    fn big(&mut self, at: u32, field: u32, rec: &[u8], size: u32) -> (Vec<u8>, Vec<Segment>) {
        let mut data = Vec::new();
        let mut segs = Vec::new();
        if rec.len() < DB_FIXED {
            self.notes.add(
                "anomaly",
                "big_header",
                at,
                format!(
                    "db record of the value at {at} (cell {field}) has {} B, less than {DB_FIXED} B",
                    rec.len()
                ),
            );
            return (data, segs);
        }
        let count = u32::from(u16_at(rec, 2));
        let list_at = u32_at(rec, 4);
        let need = size.div_ceil(BIG_LIMIT);
        if count != need {
            self.notes.add(
                "anomaly",
                "big_segment_count",
                at,
                format!(
                    "db record at {field} declares {count} segments, but {size} B requires {need}"
                ),
            );
        }
        let list: &[u8] = match self.w.resolve(list_at) {
            Ok(c) => Walk::data(self.bytes, c),
            Err(e) => {
                self.notes.add(
                    "anomaly",
                    "big_list_reference",
                    at,
                    format!(
                        "Segment list of the value at {at} (db record {field}) at {list_at} is {}",
                        e.text()
                    ),
                );
                &[]
            }
        };
        let room = (list.len() / 4) as u32;
        let mut seen: HashSet<u32> = HashSet::new();
        let mut gap = false;
        let mut left = size;
        // Segments past `need` would carry no data of the value: they are
        // reported by big_segment_count and not read.
        for index in 0..count.min(need) {
            let want = left.min(BIG_LIMIT);
            left -= want;
            if index >= room {
                if !gap {
                    self.notes.add(
                        "anomaly",
                        "big_segment_missing",
                        at,
                        format!(
                            "Segment list at {list_at} holds {room} items, segment {index} and further ones of the value at {at} are missing"
                        ),
                    );
                }
                gap = true;
                segs.push(Segment {
                    index,
                    offset: None,
                    want,
                    read: 0,
                    sha256: crate::hash(&[]),
                    state: "missing",
                });
                continue;
            }
            let off = u32_at(list, index as usize * 4);
            let (bytes, state): (&[u8], &'static str) = if !seen.insert(off) {
                self.notes.add(
                    "anomaly",
                    "big_segment_repeated",
                    at,
                    format!(
                        "Segment {index} of the value at {at} points to cell {off} a second time"
                    ),
                );
                (&[], "repeated")
            } else {
                match self.w.resolve(off) {
                    Err(e) => {
                        self.notes.add(
                            "anomaly",
                            "big_segment_reference",
                            at,
                            format!(
                                "Segment {index} of the value at {at} at {off} is {}",
                                e.text()
                            ),
                        );
                        (&[], "reference")
                    }
                    Ok(c) => {
                        let d = Walk::data(self.bytes, c);
                        let n = (want as usize).min(d.len());
                        if n < want as usize {
                            self.notes.add(
                                "anomaly",
                                "big_segment_cut",
                                at,
                                format!(
                                    "Segment {index} of the value at {at} in cell {off} has {n} B of {want} B: keeping {n} B with location"
                                ),
                            );
                            (&d[..n], "cut")
                        } else {
                            (&d[..n], "ok")
                        }
                    }
                }
            };
            let state = if gap && state == "ok" {
                "after_gap"
            } else {
                state
            };
            if !gap {
                data.extend_from_slice(bytes);
            }
            if state != "ok" {
                gap = true;
            }
            segs.push(Segment {
                index,
                offset: Some(off),
                want,
                read: bytes.len() as u32,
                sha256: crate::hash(bytes),
                state,
            });
        }
        (data, segs)
    }

    /// Reads one key value record and its data.
    fn value(&mut self, key: u32, path: &str, at: u32) {
        let c = match self.w.resolve(at) {
            Ok(c) => c,
            Err(e) => {
                self.notes.add(
                    "anomaly",
                    "value_reference",
                    at,
                    format!("Value of key {key} at {at} is {}", e.text()),
                );
                return;
            }
        };
        if c.signature != "vk" {
            self.notes.add(
                "anomaly",
                "value_signature",
                at,
                format!(
                    "Value of key {key} at {at} is cell {} instead of vk",
                    c.signature
                ),
            );
            return;
        }
        let d = Walk::data(self.bytes, c);
        if d.len() < VK_FIXED {
            self.notes.add(
                "anomaly",
                "value_short",
                at,
                format!("vk cell at {at} has {} B, less than {VK_FIXED} B", d.len()),
            );
            return;
        }
        if !self.values_seen.insert(at) {
            self.notes.add(
                "anomaly",
                "value_repeated",
                at,
                format!("Value at {at} referenced a second time (key {key}): skipped"),
            );
            return;
        }
        let flags = u16_at(d, 16);
        let avail = &d[VK_FIXED..];
        let name = Name::decode(avail, u16_at(d, 2), flags & VALUE_COMP_NAME != 0);
        if let Some(code) = name.error {
            self.notes.add(
                "anomaly",
                code,
                at,
                format!(
                    "Value name at {at} (key {key}) is unreadable, kept raw {}",
                    name.shown()
                ),
            );
        } else if name.has_nul() {
            self.notes.add(
                "info",
                "name_nul",
                at,
                format!(
                    "Value name at {at} contains a NUL character: \"{}\"",
                    name.shown()
                ),
            );
        }
        if name.length == 0 {
            self.counts.default_values += 1;
        }
        if flags & VALUE_TOMBSTONE != 0 {
            self.notes.add(
                "info",
                "tombstone",
                at,
                format!("Value at {at} has a layer deletion marker (IS_TOMBSTONE)"),
            );
        }
        let raw_size = u32_at(d, 4);
        let field = u32_at(d, 8);
        let data_type = u32_at(d, 12);
        let size = raw_size & !INLINE;
        let tname = type_name(data_type);
        if tname == "unknown" {
            self.notes.add(
                "info",
                "type_unknown",
                at,
                format!("Value at {at} has a type not on the Windows list: {data_type:#x}"),
            );
        }
        let field_bytes = field.to_le_bytes();
        let joined: Vec<u8>;
        let mut segments = None;
        let (storage, data_offset, data): (&'static str, Option<u32>, &[u8]) = if size == 0 {
            ("none", None, &[])
        } else if raw_size & INLINE != 0 {
            if size > 4 {
                self.notes.add(
                    "anomaly",
                    "data_inline_size",
                    at,
                    format!(
                        "Value at {at} has its data in the offset field but declares {size} B: reading 4 B"
                    ),
                );
            }
            ("inline", None, &field_bytes[..(size as usize).min(4)])
        } else {
            match self.w.resolve(field) {
                Err(e) => {
                    self.notes.add(
                        "anomaly",
                        "data_reference",
                        at,
                        format!("Value data at {at} ({size} B) at {field} is {}", e.text()),
                    );
                    ("cell", Some(field), &[])
                }
                Ok(dc) if dc.signature == "db" && size > BIG_LIMIT && self.minor >= 4 => {
                    let (d, s) = self.big(at, field, Walk::data(self.bytes, dc), size);
                    joined = d;
                    segments = Some(s);
                    ("big", Some(field), joined.as_slice())
                }
                Ok(dc) => {
                    let cd = Walk::data(self.bytes, dc);
                    let n = (size as usize).min(cd.len());
                    ("cell", Some(field), &cd[..n])
                }
            }
        };
        let read = data.len() as u32;
        match storage {
            "none" => self.counts.empty += 1,
            "inline" => self.counts.inline += 1,
            "big" => {
                self.counts.big += 1;
                if read < size {
                    self.counts.big_incomplete += 1;
                    self.counts.cut += 1;
                }
            }
            _ => self.counts.cell += 1,
        }
        // A data cell that resolved but holds fewer bytes than declared.
        if storage == "cell" && read < size && self.w.resolve(field).is_ok() {
            self.counts.cut += 1;
            self.notes.add(
                "anomaly",
                "data_length",
                at,
                format!(
                    "Value at {at} declares {size} B, but the data cell at {field} holds {read} B: keeping {read} B"
                ),
            );
        }
        let decoded = if read < size {
            Decoded::default()
        } else {
            decode(data_type, data)
        };
        if let Some(code) = decoded.error {
            self.counts.decode_errors += 1;
            let why = match code {
                DATA_SIZE => format!("{tname} number has {read} B"),
                _ => "UTF-16 text has an unpaired surrogate".to_string(),
            };
            self.notes.add(
                "info",
                code,
                at,
                format!("Value at {at}: {why}; kept as raw bytes"),
            );
        }
        *self.types.entry(tname).or_insert(0) += 1;
        self.counts.values += 1;
        let v = Value {
            key,
            offset: at,
            path: path.to_string(),
            data_type,
            type_name: tname,
            size,
            storage,
            data_offset,
            read,
            data_sha256: crate::hash(data),
            data_hex: hex(&data[..data.len().min(HEX_LIMIT)]),
            hex_cut: data.len() > HEX_LIMIT,
            flags: format!("{flags:04x}"),
            decoded,
            name,
            segments,
        };
        let raw = &avail[..usize::from(v.name.length).min(avail.len())];
        self.sha.update(v.line(&hex(raw)));
        if self.keep {
            self.out.push(v);
        }
    }
}

/// Reads the values of every key of one copy already in memory.
pub fn inspect(bytes: &[u8], source: &str, sha256: &str, lists: bool) -> Result<Values> {
    let h = header::parse(bytes, bytes.len() as u64, source, sha256)?;
    let w = cells::walk(bytes);
    let k: Keys = keys::tree(bytes, h.state, &w, source, sha256, true);
    let mut r = Reader {
        bytes,
        w: &w,
        minor: u32_at(bytes, 24),
        lists_seen: HashSet::new(),
        values_seen: HashSet::new(),
        notes: Notes::default(),
        counts: ValueCounts::default(),
        types: BTreeMap::new(),
        sha: Sha256::new(),
        keep: lists,
        out: Vec::new(),
    };
    let mut paths: HashMap<u32, String> = HashMap::new();
    for key in k.key_list.as_deref().unwrap_or_default() {
        let path = match key.parent.and_then(|p| paths.get(&p)) {
            None if key.parent.is_none() => String::new(),
            None => key.name.shown(),
            Some(p) if p.is_empty() => key.name.shown(),
            Some(p) => format!("{p}\\{}", key.name.shown()),
        };
        let d = keys::key_node(bytes, &w, key.offset).expect("key in the tree");
        let n = u32_at(d, 36);
        let list = u32_at(d, 40);
        if n > 0 && list != NONE {
            r.counts.keys_with_values += 1;
            for at in r.list(key.offset, n, list) {
                r.value(key.offset, &path, at);
            }
        } else if n > 0 {
            r.notes.add(
                "anomaly",
                "value_list_reference",
                key.offset,
                format!("Key at {} declares {n} values without a list", key.offset),
            );
        }
        paths.insert(key.offset, path);
    }
    let complete = k.state == "complete" && !r.notes.anomalies() && r.counts.big_incomplete == 0;
    Ok(Values {
        schema: SCHEMA,
        source: source.into(),
        sha256: sha256.into(),
        state: if complete { "complete" } else { "incomplete" },
        header_state: k.header_state,
        cells_state: k.cells_state,
        keys_state: k.state,
        keys: k.keys,
        keys_sha256: k.keys_sha256,
        counts: r.counts,
        types: r.types,
        values_sha256: format!("{:x}", r.sha.finalize()),
        findings: r.notes.list,
        findings_dropped: r.notes.dropped,
        value_list: lists.then_some(r.out),
    })
}

/// Reads one copy and the values of its keys. Only opens it for reading.
pub fn read(path: &std::path::Path, lists: bool) -> Result<Values> {
    let l = super::load(path)?;
    inspect(&l.bytes, &path.to_string_lossy(), &l.sha256, lists)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::hive::header::BASE;
    use crate::hive::keys::tests::Build;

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
    /// Value with its data in a cell of its own.
    pub(crate) fn vk_cell(t: &mut Build, name: &str, ty: u32, data: &[u8]) -> u32 {
        let c = t.cell(data);
        vk(t, name, data.len() as u32, c, ty)
    }
    pub(crate) fn inline(t: &mut Build, name: &str, ty: u32, data: &[u8]) -> u32 {
        let mut f = [0u8; 4];
        f[..data.len()].copy_from_slice(data);
        vk(
            t,
            name,
            data.len() as u32 | INLINE,
            u32::from_le_bytes(f),
            ty,
        )
    }
    pub(crate) fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
    /// Gives `key` the values `v` in a new list cell.
    pub(crate) fn attach(t: &mut Build, key: u32, v: &[u32]) {
        let d: Vec<u8> = v.iter().flat_map(|x| x.to_le_bytes()).collect();
        let l = t.cell(&d);
        t.set(key, 36, v.len() as u32);
        t.set(key, 40, l);
    }
    fn codes(v: &Values) -> Vec<&'static str> {
        v.findings.iter().map(|f| f.code).collect()
    }
    fn by_name<'a>(v: &'a Values, n: &str) -> &'a Value {
        v.value_list
            .as_ref()
            .unwrap()
            .iter()
            .find(|x| x.name.text.as_deref() == Some(n))
            .unwrap_or_else(|| panic!("no value {n}"))
    }

    /// Root k0 with two values, child k1 with every decoded type.
    pub(crate) fn sample() -> Vec<u8> {
        let mut t = Build::new(2);
        let root = t.nk(NONE, 1, NONE);
        let child = t.nk(root, 0, NONE);
        let l = t.list(b"lf", &[child]);
        t.set(root, 28, l);
        let mut sz = utf16("Hello\0");
        sz.extend(b"xx");
        let a = vk_cell(&mut t, "", 1, &sz);
        let b = inline(&mut t, "Dw", 4, &0x1234_5678u32.to_le_bytes());
        attach(&mut t, root, &[a, b]);
        let v = [
            vk_cell(&mut t, "Ex", 2, &utf16("%SystemRoot%\\x\0")),
            vk_cell(&mut t, "Ms", 7, &utf16("a\0bc\0\0")),
            vk_cell(&mut t, "Qw", 11, &0x0102_0304_0506_0708u64.to_le_bytes()),
            inline(&mut t, "Be", 5, &[0, 0, 1, 0]),
            inline(&mut t, "Bad", 4, &[1, 2, 3]),
            vk_cell(&mut t, "Su", 1, &[0x00, 0xd8, 0x41, 0x00, 0, 0]),
            vk(&mut t, "Nic", 0, NONE, 0),
            vk_cell(&mut t, "Bin", 3, &[9; 1500]),
        ];
        attach(&mut t, child, &v);
        t.done()
    }

    #[test]
    fn decodes_every_type_and_keeps_raw_data() {
        let v = inspect(&sample(), "t", "00", true).unwrap();
        assert_eq!(v.state, "complete", "{:?}", v.findings);
        assert_eq!((v.keys_state, v.keys), ("complete", 2));
        assert_eq!(codes(&v), ["data_size", "data_utf16"]);
        assert!(v.findings.iter().all(|f| f.kind == "info"));
        let c = &v.counts;
        assert_eq!((c.values, c.keys_with_values, c.default_values), (10, 2, 1));
        assert_eq!((c.inline, c.cell, c.empty), (3, 6, 1));
        assert_eq!((c.big, c.decode_errors, c.cut), (0, 2, 0));
        assert_eq!(v.types["REG_SZ"], 2);
        assert_eq!(v.types["REG_DWORD"], 2);

        let d = by_name(&v, "");
        assert_eq!(d.path, "");
        assert_eq!(d.decoded.text.as_deref(), Some("Hello"));
        assert_eq!(
            (d.decoded.terminated, d.decoded.trailing),
            (Some(true), Some(2))
        );
        assert_eq!((d.size, d.read, d.storage), (14, 14, "cell"));
        let mut raw = utf16("Hello\0");
        raw.extend(b"xx");
        assert_eq!(d.data_sha256, crate::hash(&raw));
        assert_eq!(d.data_hex, hex(&raw));
        assert_eq!(
            by_name(&v, "Dw").decoded.number.as_deref(),
            Some("305419896")
        );
        assert_eq!(by_name(&v, "Dw").storage, "inline");
        assert_eq!(by_name(&v, "Dw").data_offset, None);

        let e = by_name(&v, "Ex");
        assert_eq!(e.path, "k1");
        assert_eq!(e.decoded.text.as_deref(), Some("%SystemRoot%\\x"));
        let m = by_name(&v, "Ms");
        assert_eq!(m.decoded.strings, Some(vec!["a".into(), "bc".into()]));
        assert_eq!(
            (m.decoded.terminated, m.decoded.trailing),
            (Some(true), Some(0))
        );
        let q = by_name(&v, "Qw");
        assert_eq!(q.decoded.number.as_deref(), Some("72623859790382856"));
        assert_eq!(by_name(&v, "Be").decoded.number.as_deref(), Some("256"));
        let bad = by_name(&v, "Bad");
        assert_eq!((bad.decoded.error, bad.read), (Some(DATA_SIZE), 3));
        assert_eq!(bad.data_hex, "010203");
        assert_eq!(by_name(&v, "Su").decoded.error, Some(DATA_UTF16));
        let n = by_name(&v, "Nic");
        assert_eq!((n.storage, n.read, n.type_name), ("none", 0, "REG_NONE"));
        assert_eq!(n.data_sha256, crate::hash(&[]));
        let bin = by_name(&v, "Bin");
        assert_eq!((bin.read, bin.hex_cut), (1500, true));
        assert_eq!(bin.data_hex.len(), HEX_LIMIT * 2);
        assert_eq!(bin.decoded, Decoded::default());
    }

    #[test]
    fn digest_does_not_depend_on_the_list() {
        let b = sample();
        let with = inspect(&b, "t", "00", true).unwrap();
        let without = inspect(&b, "t", "00", false).unwrap();
        assert_eq!(without.value_list, None);
        assert_eq!(with.values_sha256, without.values_sha256);
        assert_eq!(with.counts, without.counts);
        let lines: String = with
            .value_list
            .as_ref()
            .unwrap()
            .iter()
            .map(|x| x.line(&hex(x.name.text.as_deref().unwrap().as_bytes())))
            .collect();
        assert_eq!(with.values_sha256, crate::hash(lines.as_bytes()));
    }

    #[test]
    fn decode_edges() {
        let s = decode(1, &[0x41, 0, 0x42]);
        assert_eq!(s.text.as_deref(), Some("A"));
        assert_eq!((s.terminated, s.trailing), (Some(false), Some(1)));
        let e = decode(1, &[]);
        assert_eq!((e.text.as_deref(), e.terminated), (Some(""), Some(false)));
        let m = decode(7, &utf16("a\0b"));
        assert_eq!(m.strings, Some(vec!["a".into(), "b".into()]));
        assert_eq!(m.terminated, Some(false));
        let z = decode(7, &utf16("\0"));
        assert_eq!((z.strings, z.terminated), (Some(vec![]), Some(true)));
        let after = decode(7, &utf16("a\0\0zz"));
        assert_eq!(
            (after.strings, after.trailing),
            (Some(vec!["a".into()]), Some(4))
        );
        assert_eq!(decode(7, &[0x00, 0xdc, 0, 0]).error, Some(DATA_UTF16));
        assert_eq!(decode(11, &[1; 4]).error, Some(DATA_SIZE));
        assert_eq!(decode(5, &[1, 2, 3, 4]).number.as_deref(), Some("16909060"));
        assert_eq!(decode(3, &[1, 2]), Decoded::default());
        assert_eq!(decode(0x99, &[1, 2]), Decoded::default());
    }

    #[test]
    fn broken_records_are_reported_and_skipped() {
        let mut t = Build::new(2);
        let root = t.nk(NONE, 0, NONE);
        let good = inline(&mut t, "Ok", 4, &[1, 0, 0, 0]);
        let cut_data = t.cell(&[7; 8]);
        let cut = vk(&mut t, "Cut", 64, cut_data, 3);
        let lost = vk(&mut t, "Lost", 64, 0x7000, 3);
        let wide = vk(&mut t, "Wide", 8 | INLINE, 0x0102_0304, 3);
        let odd = vk(&mut t, "Type", 4 | INLINE, 0, 0x99);
        let d: Vec<u8> = [good, cut, lost, wide, odd, good, root, 0x6000]
            .iter()
            .flat_map(|x| x.to_le_bytes())
            .collect();
        let l = t.cell(&d);
        t.set(root, 36, 40);
        t.set(root, 40, l);
        let v = inspect(&t.done(), "t", "00", true).unwrap();
        assert_eq!(v.state, "incomplete");
        assert_eq!(
            codes(&v),
            [
                "value_list_count",
                "data_length",
                "data_reference",
                "data_inline_size",
                "type_unknown",
                "value_repeated",
                "value_signature",
                "value_reference",
                // the padding of the list cell reads as offset 0
                "value_reference"
            ]
        );
        assert_eq!((v.counts.values, v.counts.cut), (5, 1));
        let c = by_name(&v, "Cut");
        assert_eq!((c.size, c.read), (64, 12));
        assert_eq!(c.decoded, Decoded::default());
        assert_eq!(by_name(&v, "Lost").read, 0);
        let w = by_name(&v, "Wide");
        assert_eq!((w.size, w.read, w.data_hex.as_str()), (8, 4, "04030201"));
        assert_eq!(by_name(&v, "Type").type_name, "unknown");
    }

    #[test]
    fn repeated_list_and_missing_list() {
        let mut t = Build::new(1);
        let root = t.nk(NONE, 2, NONE);
        let a = t.nk(root, 0, NONE);
        let b = t.nk(root, 0, NONE);
        let l = t.list(b"lf", &[a, b]);
        t.set(root, 28, l);
        let x = inline(&mut t, "X", 4, &[1, 0, 0, 0]);
        attach(&mut t, a, &[x]);
        let a_list = {
            let at = BASE + a as usize + 4 + 40;
            let bytes = t.b[at..at + 4].try_into().unwrap();
            u32::from_le_bytes(bytes)
        };
        t.set(b, 36, 1);
        t.set(b, 40, a_list);
        t.set(root, 36, 3);
        t.set(root, 40, NONE);
        let v = inspect(&t.done(), "t", "00", true).unwrap();
        assert_eq!(v.state, "incomplete");
        assert_eq!(codes(&v), ["value_list_reference", "value_list_repeated"]);
        assert_eq!(v.counts.values, 1);
        assert_eq!(by_name(&v, "X").path, "k1");
    }

    /// Cells for the segments of `data`, 16344 bytes each but the last.
    fn segments(t: &mut Build, data: &[u8]) -> Vec<u32> {
        data.chunks(BIG_LIMIT as usize).map(|c| t.cell(c)).collect()
    }
    /// A db record with `count` segments in a new list cell of `segs`.
    fn db(t: &mut Build, count: u16, segs: &[u32]) -> u32 {
        let d: Vec<u8> = segs.iter().flat_map(|x| x.to_le_bytes()).collect();
        let l = t.cell(&d);
        let mut r = b"db".to_vec();
        r.extend(count.to_le_bytes());
        r.extend(l.to_le_bytes());
        t.cell(&r)
    }
    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }
    fn states(v: &Value) -> Vec<&'static str> {
        v.segments
            .as_ref()
            .unwrap()
            .iter()
            .map(|s| s.state)
            .collect()
    }

    #[test]
    fn big_data_is_joined_from_segments() {
        let mut t = Build::new(24);
        let root = t.nk(NONE, 0, NONE);
        let bin = pattern(40000);
        let s = segments(&mut t, &bin);
        let r = db(&mut t, 3, &s);
        let a = vk(&mut t, "Bin", 40000, r, 3);
        let text = "Zażółć ".repeat(1300) + "\0";
        let sz = utf16(&text);
        let s2 = segments(&mut t, &sz);
        let r2 = db(&mut t, 2, &s2);
        let b = vk(&mut t, "Sz", sz.len() as u32, r2, 1);
        attach(&mut t, root, &[a, b]);
        let v = inspect(&t.done(), "t", "00", true).unwrap();
        assert_eq!(v.state, "complete", "{:?}", v.findings);
        assert!(v.findings.is_empty());
        let c = &v.counts;
        assert_eq!((c.big, c.big_incomplete, c.cut), (2, 0, 0));
        let x = by_name(&v, "Bin");
        assert_eq!((x.storage, x.size, x.read), ("big", 40000, 40000));
        assert_eq!(x.data_offset, Some(r));
        assert_eq!(x.data_sha256, crate::hash(&bin));
        assert_eq!(x.data_hex, hex(&bin[..HEX_LIMIT]));
        let sg = x.segments.as_ref().unwrap();
        assert_eq!(states(x), ["ok", "ok", "ok"]);
        let wants: Vec<u32> = sg.iter().map(|s| s.want).collect();
        assert_eq!(wants, [16344, 16344, 7312]);
        assert_eq!(sg[2].offset, Some(s[2]));
        assert_eq!(sg[1].sha256, crate::hash(&bin[16344..32688]));
        let y = by_name(&v, "Sz");
        assert_eq!(y.read as usize, sz.len());
        assert_eq!(y.decoded.text.as_deref(), Some(&text[..text.len() - 1]));
        assert_eq!(y.decoded.terminated, Some(true));
        // values in one cell keep no segment list
        let plain = inspect(&sample(), "t", "00", true).unwrap();
        assert!(
            plain
                .value_list
                .unwrap()
                .iter()
                .all(|x| x.segments.is_none())
        );
    }

    #[test]
    fn cut_segment_keeps_location_and_incomplete_state() {
        let mut t = Build::new(24);
        let root = t.nk(NONE, 0, NONE);
        let bin = pattern(40000);
        let s0 = t.cell(&bin[..16344]);
        let s1 = t.cell(&bin[16344..24344]);
        let s2 = t.cell(&bin[32688..]);
        let r = db(&mut t, 3, &[s0, s1, s2]);
        let a = vk(&mut t, "Cut", 40000, r, 3);
        attach(&mut t, root, &[a]);
        let v = inspect(&t.done(), "t", "00", true).unwrap();
        assert_eq!(v.state, "incomplete");
        assert_eq!(codes(&v), ["big_segment_cut"]);
        assert_eq!(v.findings[0].offset, Some(a));
        assert!(v.findings[0].text.contains(&s1.to_string()));
        let c = &v.counts;
        assert_eq!((c.big, c.big_incomplete, c.cut), (1, 1, 1));
        let x = by_name(&v, "Cut");
        // 8000 B written, the cell is rounded up to 8 B (8008 with its size
        // field), so the cut segment gives 8004 B, its slack kept as read.
        assert_eq!((x.read, x.decoded.clone()), (24348, Decoded::default()));
        let mut kept = bin[..24344].to_vec();
        kept.extend([0; 4]);
        assert_eq!(x.data_sha256, crate::hash(&kept));
        assert_eq!(states(x), ["ok", "cut", "after_gap"]);
        let sg = x.segments.as_ref().unwrap();
        assert_eq!(
            (sg[1].offset, sg[1].want, sg[1].read),
            (Some(s1), 16344, 8004)
        );
        assert_eq!(
            (sg[2].read, sg[2].sha256.clone()),
            (7312, crate::hash(&bin[32688..]))
        );
    }

    #[test]
    fn broken_big_records_are_reported() {
        let mut t = Build::new(40);
        let root = t.nk(NONE, 0, NONE);
        let bin = pattern(20000);
        let s = segments(&mut t, &bin);
        // the list holds only the first segment
        let r_room = db(&mut t, 2, &s[..1]);
        let a = vk(&mut t, "Room", 20000, r_room, 3);
        // the second segment points to free space beyond the data
        let r_ref = db(&mut t, 2, &[s[0], 0x7_0000]);
        let b = vk(&mut t, "Ref", 20000, r_ref, 3);
        // the same cell twice
        let r_rep = db(&mut t, 2, &[s[0], s[0]]);
        let c = vk(&mut t, "Rep", 20000, r_rep, 3);
        // one segment declared, two needed
        let r_cnt = db(&mut t, 1, &s);
        let d = vk(&mut t, "Count", 20000, r_cnt, 3);
        // a db record too short to hold its fields
        let short = t.cell(b"db\x02\x00");
        let e = vk(&mut t, "Short", 20000, short, 3);
        // a list offset that resolves to nothing
        let mut rec = b"db\x02\x00".to_vec();
        rec.extend(0x7_0000u32.to_le_bytes());
        let lost = t.cell(&rec);
        let f = vk(&mut t, "List", 20000, lost, 3);
        // more segments than needed: the data is whole, the record is not
        let r_more = db(&mut t, 3, &[s[0], s[1], s[1]]);
        let g = vk(&mut t, "More", 20000, r_more, 3);
        attach(&mut t, root, &[a, b, c, d, e, f, g]);
        let v = inspect(&t.done(), "t", "00", true).unwrap();
        assert_eq!(v.state, "incomplete");
        assert_eq!(
            codes(&v),
            [
                "big_segment_missing",
                "big_segment_reference",
                "big_segment_repeated",
                "big_segment_count",
                "big_header",
                "big_list_reference",
                "big_segment_missing",
                "big_segment_count",
            ]
        );
        assert_eq!(states(by_name(&v, "Room")), ["ok", "missing"]);
        assert_eq!(
            by_name(&v, "Room").segments.as_ref().unwrap()[1].offset,
            None
        );
        assert_eq!(by_name(&v, "Room").read, 16344);
        assert_eq!(states(by_name(&v, "Ref")), ["ok", "reference"]);
        assert_eq!(states(by_name(&v, "Rep")), ["ok", "repeated"]);
        assert_eq!(by_name(&v, "Rep").read, 16344);
        assert_eq!(states(by_name(&v, "Count")), ["ok"]);
        assert_eq!(by_name(&v, "Short").segments, Some(vec![]));
        assert_eq!(by_name(&v, "Short").read, 0);
        assert_eq!(states(by_name(&v, "List")), ["missing", "missing"]);
        let more = by_name(&v, "More");
        assert_eq!((more.read, states(more)), (20000, vec!["ok", "ok"]));
        assert_eq!(more.data_sha256, crate::hash(&bin));
        let n = &v.counts;
        assert_eq!((n.big, n.big_incomplete, n.cut), (7, 6, 6));
    }

    #[test]
    fn db_in_an_old_hive_is_one_cell() {
        let mut b = {
            let mut t = Build::new(1);
            let root = t.nk(NONE, 0, NONE);
            let r = db(&mut t, 2, &[]);
            let big = vk(&mut t, "Old", 20000, r, 3);
            attach(&mut t, root, &[big]);
            t.done()
        };
        b[24..28].copy_from_slice(&3u32.to_le_bytes());
        let sum = crate::hive::header::checksum(&b);
        b[508..512].copy_from_slice(&sum.to_le_bytes());
        let v = inspect(&b, "t", "00", true).unwrap();
        let x = by_name(&v, "Old");
        assert_eq!((x.storage, x.segments.is_none()), ("cell", true));
        assert_eq!(codes(&v), ["data_length"]);
    }

    /// SR-09: a real SYSTEM copy holds thousands of device properties of
    /// types outside the Windows list (0xFFFF00xx). Those info findings
    /// beyond the limit are counted, not listed, and must not make the
    /// copy incomplete. A dropped anomaly still does.
    #[test]
    fn dropped_info_findings_keep_the_copy_complete() {
        let build = |bad_last: bool| {
            let mut t = Build::new(16);
            let root = t.nk(NONE, 0, NONE);
            let n = MAX_FINDINGS + 5;
            let mut v: Vec<u32> = (0..n)
                .map(|i| inline(&mut t, &format!("P{i}"), 0xFFFF_0012, &[1, 0, 0, 0]))
                .collect();
            if bad_last {
                // inline data longer than 4 bytes: an anomaly past the limit
                v.push(vk(&mut t, "Zle", 8 | INLINE, 0, 3));
            }
            attach(&mut t, root, &v);
            t.done()
        };
        let v = inspect(&build(false), "t", "00", true).unwrap();
        assert_eq!(v.state, "complete", "{:?}", &v.findings[..1]);
        assert_eq!(v.findings.len(), MAX_FINDINGS);
        assert_eq!(v.findings_dropped, 5);
        assert_eq!(v.counts.values, MAX_FINDINGS as u64 + 5);
        let v = inspect(&build(true), "t", "00", true).unwrap();
        assert_eq!(v.state, "incomplete");
        assert_eq!(v.findings_dropped, 6);
    }

    #[test]
    fn bad_header_is_refused() {
        let mut b = sample();
        b[..4].copy_from_slice(b"xxxx");
        assert!(inspect(&b, "t", "00", false).is_err());
    }
}
