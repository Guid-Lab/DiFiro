//! JL-05, JL-06 and JL-08. The shortcuts kept inside a Jump List and where
//! each one came from.
//!
//! JL-05 (Automatic Destinations): every DestList entry names its stream by
//! the entry number written in lowercase hexadecimal; the stream holds a
//! Shell Link (MS-SHLLINK). An entry and a stream are paired only by that
//! name. An entry without a stream and a stream without an entry stay two
//! separate records: nothing is merged by path, time or order.
//!
//! JL-06 (Custom Destinations): after libyal dtformats, "Jump lists format"
//! (GNU FDL 1.3, read on 19 December 2026), section "Custom destinations":
//! a 12-byte header (version 2, number of categories, unknown), then each
//! category: type 0 (custom: name length in characters, UTF-16LE name,
//! number of entries, entries), type 1 (known: KDC_FREQUENT 1 or KDC_RECENT
//! 2, no entries) or type 2 (user tasks: number of entries, entries), and the
//! footer signature 0xBABFFBAB. An entry is a 16-byte class identifier and
//! the object; for 00021401-0000-0000-C000-000000000046 a Shell Link. The
//! document notes that the size inside the shortcut is not reliable, so the
//! end of each shortcut is found by reading it up to its TerminalBlock
//! (MS-SHLLINK 2.5). A shortcut cut by the end of the file is kept as an
//! incomplete record and reading stops there.
//!
//! JL-08: every record gets a reference `jl1:<container SHA-256>:<scope>:
//! <offset>:<length>:<shortcut SHA-256>`, where scope is `file` (offset in
//! the copy) or `stream/<directory entry>/<stream name>` (offset in that
//! stream). `resolve` follows a reference back to the bytes and refuses a
//! reference to another copy, a missing stream, a range outside it or bytes
//! with another hash.
use super::{cfb, destlist, kind};
use crate::lnk::header::{self, Finding, LinkFile};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

pub const SCHEMA: &str = "difiro.jl-links/1";
pub const RESOLVE_SCHEMA: &str = "difiro.jl-ref/1";
/// Prefix of a reference (JL-08).
pub const REF_PREFIX: &str = "jl1";
const CUSTOM_HEADER: usize = 12;
const CUSTOM_FOOTER: u32 = 0xBABF_FBAB;
/// Most categories and entries read from one Custom file; Windows keeps a
/// few dozen at most.
const MAX_CUSTOM_ITEMS: u32 = 4096;

/// Where the bytes of one shortcut lie (JL-08).
#[derive(Serialize, PartialEq, Debug)]
pub struct Location {
    /// "stream" (Automatic) or "file" (Custom).
    pub scope: &'static str,
    /// Directory entry of the stream.
    pub stream_id: Option<u32>,
    pub stream_name: Option<String>,
    /// "fat" or "mini": where the stream sectors lie.
    pub storage: Option<&'static str>,
    /// File offset of the first sector of the stream; later sectors need
    /// not follow it.
    pub stream_first_offset: Option<u64>,
    /// Offset of the shortcut in the stream or in the copy.
    pub offset: u64,
    pub length: u64,
}

/// One category of a Custom Destinations file.
#[derive(Serialize, PartialEq, Debug)]
pub struct Category {
    pub index: u32,
    pub offset: u64,
    pub type_raw: u32,
    /// "custom", "known", "tasks" or "unknown".
    pub kind: &'static str,
    pub name: Option<String>,
    pub known_raw: Option<u32>,
    /// "frequent", "recent" or "unknown".
    pub known: Option<&'static str>,
    pub entries_declared: Option<u32>,
    pub entries_read: u32,
    /// The footer after the category: "ok", "other" (value differs) or
    /// "missing" (not reached).
    pub footer: &'static str,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Record {
    pub index: u32,
    /// "destlist_and_stream", "entry_without_stream", "stream_without_entry"
    /// (Automatic) or "custom_entry" (Custom).
    pub pairing: &'static str,
    /// Position of the DestList entry (JL-03), when there is one.
    pub destlist_index: Option<u32>,
    pub entry_number: Option<u32>,
    /// Stream name the entry points to.
    pub expected_stream: Option<String>,
    pub destlist_path: Option<String>,
    /// Custom category index.
    pub category: Option<u32>,
    /// Class identifier before a Custom entry.
    pub class_id: Option<String>,
    /// Absent for an entry without stream.
    pub location: Option<Location>,
    /// "complete", "incomplete" (shortcut cut or partly read), "not_lnk",
    /// "stream_broken" or "absent".
    pub lnk_state: &'static str,
    pub lnk_sha256: Option<String>,
    pub lnk: Option<header::Info>,
    pub lnk_error: Option<String>,
    /// DestList path against the shortcut target: "agree", "case_only",
    /// "differ", "no_lnk_path" or None when one side is missing.
    pub path_check: Option<&'static str>,
    /// JL-08 reference; None when there are no shortcut bytes.
    pub reference: Option<String>,
    pub findings: Vec<Finding>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Links {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub size: u64,
    /// Kind from the bytes (JL-01).
    pub kind: &'static str,
    /// State of the DestList reading (JL-03), Automatic only.
    pub destlist_state: Option<&'static str>,
    /// Custom header: declared number of categories.
    pub categories_declared: Option<u32>,
    pub categories: Vec<Category>,
    pub records: Vec<Record>,
    pub paired: u32,
    pub entries_without_stream: u32,
    pub streams_without_entry: u32,
    pub lnk_complete: u32,
    /// "complete", "empty", "inconsistent", "incomplete" or "not_applicable".
    pub state: &'static str,
    pub findings: Vec<Finding>,
}

fn note(f: &mut Vec<Finding>, kind: &'static str, code: &'static str, text: String) {
    f.push(Finding { kind, code, text });
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(o..o.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(o..o.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn hash(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}

/// The reference text of JL-08.
pub fn reference(container: &str, l: &Location, lnk_sha256: &str) -> String {
    let scope = match (l.scope, l.stream_id, &l.stream_name) {
        ("stream", Some(id), Some(n)) => format!("stream/{id}/{n}"),
        _ => "file".into(),
    };
    format!(
        "{REF_PREFIX}:{container}:{scope}:{}:{}:{lnk_sha256}",
        l.offset, l.length
    )
}

/// Compares the DestList path with the target paths of the shortcut.
fn path_check(dest: &str, info: &header::Info) -> &'static str {
    let paths: Vec<&str> = info
        .target_paths
        .variants
        .iter()
        .map(|v| v.path.as_str())
        .collect();
    if paths.is_empty() {
        "no_lnk_path"
    } else if paths.contains(&dest) {
        "agree"
    } else if paths
        .iter()
        .any(|p| p.to_lowercase() == dest.to_lowercase())
    {
        "case_only"
    } else {
        "differ"
    }
}

fn empty(src: &str, sha: &str, size: u64, kind: &'static str) -> Links {
    Links {
        schema: SCHEMA,
        source: src.into(),
        sha256: sha.into(),
        size,
        kind,
        destlist_state: None,
        categories_declared: None,
        categories: Vec::new(),
        records: Vec::new(),
        paired: 0,
        entries_without_stream: 0,
        streams_without_entry: 0,
        lnk_complete: 0,
        state: "complete",
        findings: Vec::new(),
    }
}

fn record(index: u32, pairing: &'static str) -> Record {
    Record {
        index,
        pairing,
        destlist_index: None,
        entry_number: None,
        expected_stream: None,
        destlist_path: None,
        category: None,
        class_id: None,
        location: None,
        lnk_state: "absent",
        lnk_sha256: None,
        lnk: None,
        lnk_error: None,
        path_check: None,
        reference: None,
        findings: Vec::new(),
    }
}

/// Reads the shortcuts of a copy given as bytes; `name` is only the file
/// name for the comparison with the extension.
pub fn from_bytes(data: &[u8], name: &str, source: String, sha256: String) -> crate::Result<Links> {
    let k = kind::classify(data, name, source.clone(), sha256.clone());
    let mut out = empty(&source, &sha256, data.len() as u64, k.kind);
    out.findings = k.findings;
    match k.kind {
        "automatic" => automatic(data, name, &mut out)?,
        "custom" => read_custom(data, &mut out),
        // A Custom copy cut short loses its closing footer, so its bytes are
        // no longer recognised; with the extension and the header it is
        // still read, and the cut shows in the records.
        "unknown"
            if k.by_extension == Some("custom")
                && data.len() >= CUSTOM_HEADER
                && u32_at(data, 0) == Some(2) =>
        {
            note(
                &mut out.findings,
                "anomaly",
                "custom_footer_missing",
                "Custom extension and version 2 header, but no 0xBABFFBAB footer at the end; read up to the damaged point".into(),
            );
            read_custom(data, &mut out);
        }
        other => {
            return Err(cfb::reject(
                "not_jump_list",
                &format!(
                    "the bytes indicate {other}; shortcuts occur only in Automatic and Custom"
                ),
            ));
        }
    }
    out.lnk_complete = out
        .records
        .iter()
        .filter(|r| r.lnk_state == "complete")
        .count() as u32;
    let cut = out.findings.iter().any(|f| f.code == "custom_truncated")
        || matches!(
            out.destlist_state,
            Some("incomplete" | "stream_broken" | "unsupported_version")
        )
        || out
            .records
            .iter()
            .any(|r| matches!(r.lnk_state, "incomplete" | "stream_broken"));
    let odd = out.entries_without_stream > 0
        || out.streams_without_entry > 0
        || out.records.iter().any(|r| r.lnk_state == "not_lnk")
        || out
            .findings
            .iter()
            .any(|f| f.kind == "anomaly" && f.code != "extension_other");
    out.state = if cut {
        "incomplete"
    } else if odd {
        "inconsistent"
    } else if out.records.is_empty() {
        "empty"
    } else {
        "complete"
    };
    Ok(out)
}

/// Reads one shortcut held in `bytes`; returns its state, Info and error.
fn read_lnk(bytes: &[u8], source: String, r: &mut Record) {
    let sha = hash(bytes);
    match header::parse(bytes, source, sha.clone(), LinkFile::unknown()) {
        Ok(i) => {
            r.lnk_state = if i.state == "complete" {
                "complete"
            } else {
                "incomplete"
            };
            r.lnk = Some(i);
        }
        Err(e) => {
            r.lnk_state = "not_lnk";
            r.lnk_error = Some(e.to_string());
            note(
                &mut r.findings,
                "anomaly",
                "not_lnk",
                "the bytes are not a recognized Shell Link shortcut; their checksum was kept"
                    .into(),
            );
        }
    }
    r.lnk_sha256 = Some(sha);
}

fn automatic(data: &[u8], name: &str, out: &mut Links) -> crate::Result<()> {
    let d = destlist::from_bytes(data, name, out.source.clone(), out.sha256.clone())?;
    out.destlist_state = Some(d.state);
    if !matches!(d.state, "complete" | "empty") {
        note(
            &mut out.findings,
            if d.state == "inconsistent" {
                "info"
            } else {
                "anomaly"
            },
            "destlist_not_complete",
            format!(
                "DestList status {}; details in jl-destlist, streams read independently",
                d.state
            ),
        );
    }
    let p = cfb::parse(data, out.source.clone(), out.sha256.clone())?;
    // Top-level streams with hexadecimal names, by lowercase name.
    let mut streams: BTreeMap<String, Vec<&cfb::Entry>> = BTreeMap::new();
    for e in &p.container.entries {
        let top = e.path.as_deref().is_some_and(|x| !x.contains('/'));
        if e.object_type != "stream" || !top || e.name.eq_ignore_ascii_case("DestList") {
            continue;
        }
        if !e.name.is_empty() && e.name.chars().all(|c| c.is_ascii_hexdigit()) {
            streams.entry(e.name.to_lowercase()).or_default().push(e);
        } else {
            note(
                &mut out.findings,
                "info",
                "other_stream",
                format!(
                    "stream “{}” (directory entry {}) does not have a hexadecimal name; skipped",
                    e.name, e.id
                ),
            );
        }
    }
    for (n, list) in &streams {
        if list.len() > 1 {
            note(
                &mut out.findings,
                "anomaly",
                "stream_name_repeated",
                format!(
                    "{} streams named {n} (differing in letter case); each listed separately",
                    list.len()
                ),
            );
        }
        if !kind::is_entry_name(n) {
            note(
                &mut out.findings,
                "anomaly",
                "stream_name_leading_zero",
                format!(
                    "stream {n} has a leading zero; DestList records the number without it, so it will not be paired"
                ),
            );
        }
    }
    let mut used: BTreeMap<u32, bool> = BTreeMap::new();
    let mut idx = 0u32;
    let stream_record = |e: &cfb::Entry, r: &mut Record, out: &Links| {
        let chain = e.chain.as_ref();
        match p.stream(data, e.id) {
            Some(bytes) => {
                read_lnk(&bytes, format!("{}#{}", out.source, e.name), r);
                let l = Location {
                    scope: "stream",
                    stream_id: Some(e.id),
                    stream_name: Some(e.name.clone()),
                    storage: chain.map(|c| c.storage),
                    stream_first_offset: chain.and_then(|c| c.first_offset),
                    offset: 0,
                    length: bytes.len() as u64,
                };
                r.reference = r
                    .lnk_sha256
                    .as_deref()
                    .map(|s| reference(&out.sha256, &l, s));
                r.location = Some(l);
            }
            None => {
                r.lnk_state = "stream_broken";
                r.location = Some(Location {
                    scope: "stream",
                    stream_id: Some(e.id),
                    stream_name: Some(e.name.clone()),
                    storage: chain.map(|c| c.storage),
                    stream_first_offset: chain.and_then(|c| c.first_offset),
                    offset: 0,
                    length: e.size,
                });
                note(
                    &mut r.findings,
                    "anomaly",
                    "stream_broken",
                    format!(
                        "chain of stream {} damaged ({}); shortcut not read",
                        e.name,
                        chain.and_then(|c| c.reason).unwrap_or("chain missing")
                    ),
                );
            }
        }
    };
    for e in &d.entries {
        let mut r = record(idx, "entry_without_stream");
        idx += 1;
        r.destlist_index = Some(e.index);
        r.entry_number = Some(e.entry_number);
        r.expected_stream = Some(e.stream_name.clone());
        r.destlist_path = Some(e.path.clone());
        match streams.get(&e.stream_name).and_then(|l| l.first()) {
            Some(s) => {
                r.pairing = "destlist_and_stream";
                if used.insert(s.id, true).is_some() {
                    note(
                        &mut r.findings,
                        "anomaly",
                        "stream_shared",
                        format!(
                            "stream {} is referenced by more than one DestList entry (number {})",
                            s.name, e.entry_number
                        ),
                    );
                }
                stream_record(s, &mut r, out);
                if let Some(i) = &r.lnk {
                    let c = path_check(&e.path, i);
                    if c == "differ" {
                        note(
                            &mut r.findings,
                            "info",
                            "path_differs",
                            "the DestList path differs from the shortcut target; both records kept"
                                .into(),
                        );
                    }
                    r.path_check = Some(c);
                }
                out.paired += 1;
            }
            None => {
                note(
                    &mut r.findings,
                    "anomaly",
                    "entry_without_stream",
                    format!(
                        "DestList entry {} points to stream {}, which is not in the container",
                        e.entry_number, e.stream_name
                    ),
                );
                out.entries_without_stream += 1;
            }
        }
        out.records.push(r);
    }
    for list in streams.values() {
        for s in list {
            if used.contains_key(&s.id) {
                continue;
            }
            let mut r = record(idx, "stream_without_entry");
            idx += 1;
            note(
                &mut r.findings,
                "anomaly",
                "stream_without_entry",
                format!(
                    "stream {} (directory entry {}) has no DestList entry",
                    s.name, s.id
                ),
            );
            stream_record(s, &mut r, out);
            out.streams_without_entry += 1;
            out.records.push(r);
        }
    }
    Ok(())
}

fn read_custom(data: &[u8], out: &mut Links) {
    let declared = u32_at(data, 4).unwrap_or(0);
    out.categories_declared = Some(declared);
    let mut f = Vec::new();
    let mut pos = CUSTOM_HEADER;
    let mut idx = 0u32;
    let truncated = |f: &mut Vec<Finding>, at: usize, what: &str| {
        note(
            f,
            "anomaly",
            "custom_truncated",
            format!(
                "the file ends at 0x{:X}, before the end of the field from 0x{at:X}: {what}",
                data.len()
            ),
        );
    };
    'categories: for c in 0..declared.min(MAX_CUSTOM_ITEMS) {
        let Some(t) = u32_at(data, pos) else {
            truncated(&mut f, pos, "category type");
            break;
        };
        let mut cat = Category {
            index: c,
            offset: pos as u64,
            type_raw: t,
            kind: match t {
                0 => "custom",
                1 => "known",
                2 => "tasks",
                _ => "unknown",
            },
            name: None,
            known_raw: None,
            known: None,
            entries_declared: None,
            entries_read: 0,
            footer: "missing",
        };
        pos += 4;
        let count = match t {
            0 => {
                let Some(chars) = u16_at(data, pos) else {
                    truncated(&mut f, pos, "category name length");
                    out.categories.push(cat);
                    break;
                };
                let end = pos + 2 + 2 * chars as usize;
                let Some(raw) = data.get(pos + 2..end) else {
                    truncated(&mut f, pos, "category name");
                    out.categories.push(cat);
                    break;
                };
                let units: Vec<u16> = raw
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|b| u16::from_le_bytes(*b))
                    .collect();
                cat.name = Some(String::from_utf16_lossy(&units));
                pos = end;
                u32_at(data, pos)
            }
            1 => {
                let Some(id) = u32_at(data, pos) else {
                    truncated(&mut f, pos, "known category identifier");
                    out.categories.push(cat);
                    break;
                };
                cat.known_raw = Some(id);
                cat.known = Some(match id {
                    1 => "frequent",
                    2 => "recent",
                    _ => "unknown",
                });
                pos += 4;
                Some(0)
            }
            2 => u32_at(data, pos),
            _ => {
                note(
                    &mut f,
                    "anomaly",
                    "custom_category_unknown",
                    format!(
                        "category {c} at 0x{:X} has unknown type {t}; further bytes not interpreted",
                        cat.offset
                    ),
                );
                out.categories.push(cat);
                break;
            }
        };
        let Some(count) = count else {
            truncated(&mut f, pos, "category entry count");
            out.categories.push(cat);
            break;
        };
        if t != 1 {
            cat.entries_declared = Some(count);
            pos += 4;
        }
        for _ in 0..count.min(MAX_CUSTOM_ITEMS) {
            let mut r = record(idx, "custom_entry");
            idx += 1;
            r.category = Some(c);
            let Some(clsid) = data.get(pos..pos + 16) else {
                truncated(&mut f, pos, "entry class identifier");
                out.categories.push(cat);
                break 'categories;
            };
            r.class_id = Some(header::guid(clsid));
            if clsid != header::LINK_CLSID {
                note(
                    &mut r.findings,
                    "anomaly",
                    "custom_object_unknown",
                    format!(
                        "the entry at 0x{pos:X} has class {}, not a Shell Link shortcut; its length cannot be determined, read stopped",
                        header::guid(clsid)
                    ),
                );
                note(
                    &mut f,
                    "anomaly",
                    "custom_truncated",
                    "category read stopped at an entry of unknown class".into(),
                );
                out.records.push(r);
                out.categories.push(cat);
                break 'categories;
            }
            let start = pos + 16;
            let rest = &data[start..];
            let src = |len: usize| format!("{}@0x{start:X}+{len}", out.source);
            let end = header::parse(rest, String::new(), String::new(), LinkFile::unknown())
                .ok()
                .and_then(|i| i.extra_data.and_then(|e| e.terminal_offset))
                .map(|t| t as usize + 4);
            let len = end.unwrap_or(rest.len());
            let bytes = &rest[..len];
            read_lnk(bytes, src(len), &mut r);
            if end.is_none() && r.lnk_state != "not_lnk" {
                r.lnk_state = "incomplete";
                note(
                    &mut r.findings,
                    "anomaly",
                    "lnk_cut",
                    format!(
                        "the shortcut from 0x{start:X} has no TerminalBlock before the end of the file; {len} B kept"
                    ),
                );
            }
            let l = Location {
                scope: "file",
                stream_id: None,
                stream_name: None,
                storage: None,
                stream_first_offset: None,
                offset: start as u64,
                length: len as u64,
            };
            r.reference = r
                .lnk_sha256
                .as_deref()
                .map(|s| reference(&out.sha256, &l, s));
            r.location = Some(l);
            let stop = end.is_none() || r.lnk_state == "not_lnk";
            out.records.push(r);
            cat.entries_read += 1;
            pos = start + len;
            if stop {
                note(
                    &mut f,
                    "anomaly",
                    "custom_truncated",
                    format!(
                        "read stopped at the shortcut at 0x{start:X}, which has no complete end"
                    ),
                );
                out.categories.push(cat);
                break 'categories;
            }
        }
        match u32_at(data, pos) {
            Some(CUSTOM_FOOTER) => {
                cat.footer = "ok";
                pos += 4;
            }
            Some(v) => {
                cat.footer = "other";
                note(
                    &mut f,
                    "anomaly",
                    "custom_footer_other",
                    format!(
                        "after category {c} at 0x{pos:X} there is 0x{v:08X} instead of the 0xBABFFBAB footer; not interpreted further"
                    ),
                );
                out.categories.push(cat);
                break;
            }
            None => {
                truncated(&mut f, pos, "category footer");
                out.categories.push(cat);
                break;
            }
        }
        out.categories.push(cat);
    }
    if declared > MAX_CUSTOM_ITEMS {
        note(
            &mut f,
            "anomaly",
            "custom_categories_over_limit",
            format!("the header declares {declared} categories; at most {MAX_CUSTOM_ITEMS} read"),
        );
    }
    let read_all =
        out.categories.len() as u32 == declared && out.categories.iter().all(|c| c.footer == "ok");
    if read_all && pos < data.len() {
        note(
            &mut f,
            "anomaly",
            "custom_trailing",
            format!(
                "{} B left after the last category from 0x{pos:X}; not interpreted",
                data.len() - pos
            ),
        );
    }
    out.findings.extend(f);
}

/// Reads the copy at `path`.
pub fn read(path: &Path) -> crate::Result<Links> {
    let l = super::load(path)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    from_bytes(&l.bytes, &name, path.display().to_string(), l.sha256)
}

/// A reference followed back to the bytes (JL-08).
#[derive(Serialize, PartialEq, Debug)]
pub struct Resolved {
    pub schema: &'static str,
    pub reference: String,
    pub source: String,
    pub sha256: String,
    pub location: Location,
    pub lnk_sha256: String,
    /// The shortcut read again from the located bytes.
    pub lnk: Option<header::Info>,
    pub lnk_error: Option<String>,
}

/// Parsed fields of a reference: container hash, scope, offset, length, hash.
struct Parts<'a> {
    container: &'a str,
    stream: Option<(u32, &'a str)>,
    offset: u64,
    length: u64,
    lnk: &'a str,
}

fn split(reference: &str) -> Option<Parts<'_>> {
    let f: Vec<&str> = reference.split(':').collect();
    let [prefix, container, scope, offset, length, lnk] = f[..] else {
        return None;
    };
    let hex64 = |s: &str| s.len() == 64 && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'));
    if prefix != REF_PREFIX || !hex64(container) || !hex64(lnk) {
        return None;
    }
    let stream = match scope {
        "file" => None,
        s => {
            let mut p = s.splitn(3, '/');
            let (Some("stream"), Some(id), Some(name)) = (p.next(), p.next(), p.next()) else {
                return None;
            };
            Some((id.parse().ok()?, name))
        }
    };
    Some(Parts {
        container,
        stream,
        offset: offset.parse().ok()?,
        length: length.parse().ok()?,
        lnk,
    })
}

/// Follows a reference in the copy given as bytes.
pub fn resolve_bytes(
    data: &[u8],
    source: String,
    sha256: String,
    reference: &str,
) -> crate::Result<Resolved> {
    let Some(p) = split(reference) else {
        return Err(cfb::reject(
            "ref_syntax",
            "the reference does not have the form jl1:<copy SHA-256>:<file|stream/N/name>:<offset>:<length>:<shortcut SHA-256>",
        ));
    };
    if p.container != sha256 {
        return Err(cfb::reject(
            "ref_container_mismatch",
            "the reference is for a different copy (container SHA-256 does not match)",
        ));
    }
    let (scope_bytes, location) = match p.stream {
        None => (
            data.to_vec(),
            Location {
                scope: "file",
                stream_id: None,
                stream_name: None,
                storage: None,
                stream_first_offset: None,
                offset: p.offset,
                length: p.length,
            },
        ),
        Some((id, name)) => {
            let c = cfb::parse(data, source.clone(), sha256.clone())?;
            let Some(e) = c.container.entries.get(id as usize).filter(|e| {
                e.object_type == "stream" && e.name == name && e.path.as_deref() == Some(name)
            }) else {
                return Err(cfb::reject(
                    "ref_stream_missing",
                    &format!("the copy has no stream {name} in directory entry {id}"),
                ));
            };
            let Some(b) = c.stream(data, id) else {
                return Err(cfb::reject(
                    "ref_stream_broken",
                    &format!("chain of stream {name} is damaged"),
                ));
            };
            let chain = e.chain.as_ref();
            (
                b,
                Location {
                    scope: "stream",
                    stream_id: Some(id),
                    stream_name: Some(name.into()),
                    storage: chain.map(|c| c.storage),
                    stream_first_offset: chain.and_then(|c| c.first_offset),
                    offset: p.offset,
                    length: p.length,
                },
            )
        }
    };
    let range = usize::try_from(p.offset)
        .ok()
        .zip(usize::try_from(p.length).ok())
        .and_then(|(o, l)| scope_bytes.get(o..o.checked_add(l)?));
    let Some(bytes) = range else {
        return Err(cfb::reject(
            "ref_out_of_range",
            &format!(
                "range {}+{} extends beyond {} B",
                p.offset,
                p.length,
                scope_bytes.len()
            ),
        ));
    };
    let got = hash(bytes);
    if got != p.lnk {
        return Err(cfb::reject(
            "ref_hash_mismatch",
            &format!(
                "the bytes at the reference have SHA-256 {got}, the reference states {}",
                p.lnk
            ),
        ));
    }
    let (lnk, lnk_error) = match header::parse(
        bytes,
        format!("{source}#{reference}"),
        got.clone(),
        LinkFile::unknown(),
    ) {
        Ok(i) => (Some(i), None),
        Err(e) => (None, Some(e.to_string())),
    };
    Ok(Resolved {
        schema: RESOLVE_SCHEMA,
        reference: reference.into(),
        source,
        sha256,
        location,
        lnk_sha256: got,
        lnk,
        lnk_error,
    })
}

/// Follows a reference in the copy at `path`.
pub fn resolve(path: &Path, reference: &str) -> crate::Result<Resolved> {
    let l = super::load(path)?;
    resolve_bytes(&l.bytes, path.display().to_string(), l.sha256, reference)
}

/// Synthetic shortcuts and Custom files for tests, also of difiro-gui.exe;
/// not called by the program.
#[doc(hidden)]
pub mod build {
    use super::*;

    /// A shortcut with a local path in LinkInfo (ANSI) and a TerminalBlock.
    pub fn lnk(path: &str) -> Vec<u8> {
        let mut b = vec![0u8; header::HEADER_SIZE];
        b[0..4].copy_from_slice(&0x4cu32.to_le_bytes());
        b[4..20].copy_from_slice(&header::LINK_CLSID);
        // HasLinkInfo | IsUnicode.
        b[0x14..0x18].copy_from_slice(&0x82u32.to_le_bytes());
        b[0x3c..0x40].copy_from_slice(&1u32.to_le_bytes());
        let hs = 0x1cu32;
        let mut vol = vec![0u8; 0x10];
        vol[4..8].copy_from_slice(&3u32.to_le_bytes());
        vol[8..12].copy_from_slice(&0x1234_ABCDu32.to_le_bytes());
        vol[12..16].copy_from_slice(&0x10u32.to_le_bytes());
        vol.push(0);
        let vsize = vol.len() as u32;
        vol[0..4].copy_from_slice(&vsize.to_le_bytes());
        let mut body = vol;
        let base_off = hs + body.len() as u32;
        body.extend_from_slice(path.as_bytes());
        body.push(0);
        let suffix_off = hs + body.len() as u32;
        body.push(0);
        let size = hs + body.len() as u32;
        for v in [size, hs, 1, hs, base_off, 0, suffix_off] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend(body);
        b.extend([0u8; 4]);
        b
    }

    /// Category of a Custom file: (type, name or known id, shortcuts).
    pub enum Cat<'a> {
        Custom(&'a str, Vec<Vec<u8>>),
        Known(u32),
        Tasks(Vec<Vec<u8>>),
    }

    /// One Custom entry: the Shell Link class identifier and the bytes.
    pub fn entry(object: &[u8]) -> Vec<u8> {
        let mut b = header::LINK_CLSID.to_vec();
        b.extend_from_slice(object);
        b
    }

    pub fn custom(cats: &[Cat]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(2u32.to_le_bytes());
        b.extend((cats.len() as u32).to_le_bytes());
        b.extend(0u32.to_le_bytes());
        for c in cats {
            match c {
                Cat::Custom(name, items) => {
                    b.extend(0u32.to_le_bytes());
                    let u: Vec<u16> = name.encode_utf16().collect();
                    b.extend((u.len() as u16).to_le_bytes());
                    for x in u {
                        b.extend(x.to_le_bytes());
                    }
                    b.extend((items.len() as u32).to_le_bytes());
                    for i in items {
                        b.extend(entry(i));
                    }
                }
                Cat::Known(id) => {
                    b.extend(1u32.to_le_bytes());
                    b.extend(id.to_le_bytes());
                }
                Cat::Tasks(items) => {
                    b.extend(2u32.to_le_bytes());
                    b.extend((items.len() as u32).to_le_bytes());
                    for i in items {
                        b.extend(entry(i));
                    }
                }
            }
            b.extend(CUSTOM_FOOTER.to_le_bytes());
        }
        b
    }
}

#[cfg(test)]
mod tests {
    use super::super::cfb::build::{Stream, file};
    use super::super::destlist::build::{E, stream};
    use super::build::*;
    use super::*;

    fn e<'a>(number: u32, path: &'a str) -> E<'a> {
        E {
            number,
            time: 133_000_000_000_000_000,
            pin: -1,
            count: 1,
            host: b"lab",
            path,
        }
    }

    fn codes(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|x| x.code).collect()
    }

    fn sha(b: &[u8]) -> String {
        hash(b)
    }

    fn auto(streams: &[Stream]) -> (Vec<u8>, Links) {
        let b = file(3, streams);
        let l = from_bytes(&b, "a.automaticDestinations-ms", "a".into(), sha(&b)).unwrap();
        (b, l)
    }

    #[test]
    fn lnk_builder_reads_whole() {
        let b = lnk("C:\\Lab\\a.txt");
        let i = header::parse(&b, "x".into(), sha(&b), LinkFile::unknown()).unwrap();
        assert_eq!(i.state, "complete", "{:?}", i.findings);
        assert_eq!(i.target_paths.variants[0].path, "C:\\Lab\\a.txt");
        assert_eq!(
            i.extra_data.unwrap().terminal_offset,
            Some(b.len() as u64 - 4)
        );
    }

    #[test]
    fn automatic_pairs_by_stream_name_only() {
        let dl = stream(
            4,
            &[
                e(1, "C:\\Lab\\a.txt"),
                e(0x1a, "C:\\Lab\\b.txt"),
                e(3, "C:\\Lab\\c.txt"),
            ],
            None,
        );
        let (b, l) = auto(&[
            Stream {
                name: "DestList",
                data: dl,
            },
            Stream {
                name: "1",
                data: lnk("C:\\LAB\\A.TXT"),
            },
            Stream {
                name: "1A",
                data: lnk("C:\\Lab\\b.txt"),
            },
            // Same path as entry 3, but no entry points to stream 7.
            Stream {
                name: "7",
                data: lnk("C:\\Lab\\c.txt"),
            },
        ]);
        assert_eq!(l.state, "inconsistent");
        assert_eq!(
            (l.paired, l.entries_without_stream, l.streams_without_entry),
            (2, 1, 1)
        );
        let p: Vec<(&str, Option<u32>)> = l
            .records
            .iter()
            .map(|r| (r.pairing, r.entry_number))
            .collect();
        assert_eq!(
            p,
            [
                ("destlist_and_stream", Some(1)),
                ("destlist_and_stream", Some(0x1a)),
                ("entry_without_stream", Some(3)),
                ("stream_without_entry", None),
            ]
        );
        assert_eq!(l.records[0].path_check, Some("case_only"));
        assert_eq!(l.records[1].path_check, Some("agree"));
        assert!(l.records[2].location.is_none() && l.records[2].reference.is_none());
        assert_eq!(l.records[2].lnk_state, "absent");
        let s = &l.records[3];
        assert_eq!(
            s.location.as_ref().unwrap().stream_name.as_deref(),
            Some("7")
        );
        assert_eq!(s.lnk_state, "complete");
        assert_eq!(codes(&s.findings), ["stream_without_entry"]);
        // JL-08: every reference resolves to the same bytes.
        for r in l.records.iter().filter(|r| r.reference.is_some()) {
            let x = resolve_bytes(&b, "a".into(), sha(&b), r.reference.as_ref().unwrap()).unwrap();
            assert_eq!(Some(&x.lnk_sha256), r.lnk_sha256.as_ref());
            assert_eq!(x.location, *r.location.as_ref().unwrap());
            assert_eq!(x.lnk.unwrap().state, "complete");
        }
    }

    #[test]
    fn automatic_complete_empty_and_odd_streams() {
        let dl = stream(3, &[e(1, "C:\\Lab\\a.txt")], None);
        let (_, l) = auto(&[
            Stream {
                name: "DestList",
                data: dl,
            },
            Stream {
                name: "1",
                data: lnk("C:\\Lab\\a.txt"),
            },
        ]);
        assert_eq!(l.state, "complete");
        assert_eq!(l.lnk_complete, 1);
        let (_, l) = auto(&[Stream {
            name: "DestList",
            data: stream(3, &[], None),
        }]);
        assert_eq!(l.state, "empty");
        // Leading zero, not a shortcut and another stream.
        let (_, l) = auto(&[
            Stream {
                name: "DestList",
                data: stream(3, &[e(1, "x")], None),
            },
            Stream {
                name: "01",
                data: lnk("x"),
            },
            Stream {
                name: "2",
                data: vec![0x4C; 80],
            },
            Stream {
                name: "Inny",
                data: vec![1; 8],
            },
        ]);
        assert_eq!(l.state, "inconsistent");
        assert_eq!(
            (l.paired, l.entries_without_stream, l.streams_without_entry),
            (0, 1, 2)
        );
        assert!(codes(&l.findings).contains(&"stream_name_leading_zero"));
        assert!(codes(&l.findings).contains(&"other_stream"));
        let not = l.records.iter().find(|r| r.lnk_state == "not_lnk").unwrap();
        assert!(not.lnk_error.as_deref().unwrap().starts_with("LNK ["));
        assert!(not.reference.is_some());
    }

    #[test]
    fn automatic_without_destlist_and_broken_chain() {
        let (_, l) = auto(&[Stream {
            name: "1",
            data: lnk("x"),
        }]);
        assert_eq!(l.destlist_state, Some("missing"));
        assert_eq!(l.state, "inconsistent");
        assert_eq!(l.streams_without_entry, 1);
        // A broken FAT entry of the stream (big stream, FAT storage).
        let big = {
            let mut x = lnk("C:\\Lab\\big.txt");
            x.resize(5000, 0);
            x
        };
        let mut b = file(
            3,
            &[
                Stream {
                    name: "DestList",
                    data: stream(3, &[e(1, "C:\\Lab\\big.txt")], None),
                },
                Stream {
                    name: "1",
                    data: big,
                },
            ],
        );
        let p = cfb::parse(&b, "x".into(), "s".into()).unwrap();
        let off = p
            .container
            .entries
            .iter()
            .find(|e| e.name == "1")
            .unwrap()
            .chain
            .as_ref()
            .unwrap()
            .first_offset
            .unwrap();
        let first = (off / 512 - 1) as u32;
        let o = cfb::build::fat_entry_offset(&b, first);
        b[o..o + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let l = from_bytes(&b, "a.automaticDestinations-ms", "a".into(), sha(&b)).unwrap();
        assert_eq!(l.state, "incomplete");
        assert_eq!(l.records[0].lnk_state, "stream_broken");
        assert!(l.records[0].reference.is_none());
    }

    fn two() -> Vec<u8> {
        custom(&[
            Cat::Known(2),
            Cat::Custom(
                "Ulubione",
                vec![lnk("C:\\Lab\\a.txt"), lnk("C:\\Lab\\b.txt")],
            ),
            Cat::Tasks(vec![lnk("C:\\Windows\\notepad.exe")]),
        ])
    }

    #[test]
    fn custom_two_records_have_exact_bounds() {
        let b = two();
        let l = from_bytes(&b, "x.customDestinations-ms", "c".into(), sha(&b)).unwrap();
        assert_eq!(l.state, "complete", "{:?}", l.findings);
        assert_eq!(l.categories_declared, Some(3));
        let k: Vec<(&str, Option<&str>, u32, &str)> = l
            .categories
            .iter()
            .map(|c| {
                (
                    c.kind,
                    c.known.or(c.name.as_deref()),
                    c.entries_read,
                    c.footer,
                )
            })
            .collect();
        assert_eq!(
            k,
            [
                ("known", Some("recent"), 0, "ok"),
                ("custom", Some("Ulubione"), 2, "ok"),
                ("tasks", None, 1, "ok"),
            ]
        );
        assert_eq!(l.records.len(), 3);
        let one = lnk("C:\\Lab\\a.txt").len() as u64;
        let l0 = l.records[0].location.as_ref().unwrap();
        let l1 = l.records[1].location.as_ref().unwrap();
        // Header 12, known category 4+4+4, custom: 4 type, 2+16 name, 4 count, 16 class.
        assert_eq!(l0.offset, 12 + 12 + 4 + 2 + 16 + 4 + 16);
        assert_eq!(l0.length, one);
        assert_eq!(l1.offset, l0.offset + one + 16);
        for r in &l.records {
            let loc = r.location.as_ref().unwrap();
            let s = &b[loc.offset as usize..(loc.offset + loc.length) as usize];
            assert_eq!(r.lnk_sha256.as_deref(), Some(sha(s).as_str()));
            assert_eq!(r.lnk.as_ref().unwrap().size, loc.length);
            assert_eq!(r.lnk_state, "complete");
            let x = resolve_bytes(&b, "c".into(), sha(&b), r.reference.as_ref().unwrap()).unwrap();
            assert_eq!(x.location, *loc);
        }
    }

    #[test]
    fn custom_cut_tail_keeps_first_and_marks_second() {
        let full = custom(&[Cat::Custom(
            "U",
            vec![lnk("C:\\Lab\\a.txt"), lnk("C:\\Lab\\b.txt")],
        )]);
        // Cut inside the second shortcut, past its LinkInfo.
        let cut = &full[..full.len() - 4 - 3];
        let l = from_bytes(cut, "x.customDestinations-ms", "c".into(), sha(cut)).unwrap();
        assert_eq!(l.state, "incomplete");
        assert!(codes(&l.findings).contains(&"custom_footer_missing"));
        assert!(codes(&l.findings).contains(&"custom_truncated"));
        assert_eq!(l.records.len(), 2);
        assert_eq!(l.records[0].lnk_state, "complete");
        assert_eq!(l.records[1].lnk_state, "incomplete");
        let loc = l.records[1].location.as_ref().unwrap();
        assert_eq!(loc.offset + loc.length, cut.len() as u64);
        assert_eq!(l.categories[0].footer, "missing");
        // Cut inside the class identifier of the second entry.
        let one = lnk("C:\\Lab\\a.txt").len();
        let at = 12 + 4 + 2 + 2 + 4 + 16 + one + 8;
        let l = from_bytes(
            &full[..at],
            "x.customDestinations-ms",
            "c".into(),
            "s".into(),
        )
        .unwrap();
        assert_eq!(l.state, "incomplete");
        assert_eq!(l.records.len(), 1);
        assert_eq!(l.records[0].lnk_state, "complete");
        // Without the extension a cut file is not a Jump List.
        let err = from_bytes(cut, "x.bin", "c".into(), "s".into()).unwrap_err();
        assert!(err.to_string().contains("JL [not_jump_list]"));
    }

    #[test]
    fn custom_unknown_class_footer_and_trailing() {
        let mut b = custom(&[Cat::Tasks(vec![lnk("x")])]);
        b[12 + 8] ^= 0xFF;
        let l = from_bytes(&b, "x.customDestinations-ms", "c".into(), sha(&b)).unwrap();
        assert_eq!(l.state, "incomplete");
        assert_eq!(codes(&l.records[0].findings), ["custom_object_unknown"]);
        assert!(l.records[0].reference.is_none());
        let mut b = custom(&[Cat::Known(1), Cat::Known(9)]);
        b.extend([0xAB, 0xFB, 0xBF, 0xBA]);
        let l = from_bytes(&b, "x.customDestinations-ms", "c".into(), sha(&b)).unwrap();
        assert_eq!(l.state, "inconsistent");
        assert!(codes(&l.findings).contains(&"custom_trailing"));
        assert_eq!(l.categories[1].known, Some("unknown"));
        let mut b = custom(&[Cat::Known(1)]);
        let n = b.len();
        b[n - 4..].copy_from_slice(&[1, 2, 3, 4]);
        b.extend(CUSTOM_FOOTER.to_le_bytes());
        let l = from_bytes(&b, "x.customDestinations-ms", "c".into(), sha(&b)).unwrap();
        assert!(codes(&l.findings).contains(&"custom_footer_other"));
        assert_eq!(l.state, "inconsistent");
        let e = custom(&[]);
        let l = from_bytes(&e, "x.customDestinations-ms", "c".into(), sha(&e)).unwrap();
        assert_eq!(l.state, "empty");
    }

    #[test]
    fn forged_references_are_refused() {
        let b = two();
        let l = from_bytes(&b, "x.customDestinations-ms", "c".into(), sha(&b)).unwrap();
        let good = l.records[1].reference.clone().unwrap();
        let s = sha(&b);
        let run = |r: &str| {
            resolve_bytes(&b, "c".into(), s.clone(), r)
                .unwrap_err()
                .to_string()
        };
        let f: Vec<&str> = good.split(':').collect();
        let other = "0".repeat(64);
        let with = |i: usize, v: &str| {
            let mut g = f.clone();
            g[i] = v;
            g.join(":")
        };
        assert!(run(&with(1, &other)).contains("ref_container_mismatch"));
        let shifted = (f[3].parse::<u64>().unwrap() + 1).to_string();
        assert!(run(&with(3, &shifted)).contains("ref_hash_mismatch"));
        assert!(run(&with(4, "999999")).contains("ref_out_of_range"));
        assert!(run(&with(5, &other)).contains("ref_hash_mismatch"));
        assert!(run(&with(2, "stream/1/1")).contains("JL ["));
        assert!(run("jl1:x").contains("ref_syntax"));
        assert!(run(&with(0, "jl2")).contains("ref_syntax"));
        // A stream reference to a missing stream.
        let dl = stream(3, &[e(1, "x")], None);
        let (a, al) = auto(&[
            Stream {
                name: "DestList",
                data: dl,
            },
            Stream {
                name: "1",
                data: lnk("x"),
            },
        ]);
        let r = al.records[0].reference.clone().unwrap();
        let sa = sha(&a);
        let bad = r.replace("/1:", "/2:");
        let err = resolve_bytes(&a, "a".into(), sa.clone(), &bad).unwrap_err();
        assert!(err.to_string().contains("ref_stream_missing"), "{err}");
        assert!(resolve_bytes(&a, "a".into(), sa, &r).is_ok());
    }
}
