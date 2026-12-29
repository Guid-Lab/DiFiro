//! JL-03 and JL-04. The DestList stream of an Automatic Destinations file:
//! its header with the format version, and every entry with its time,
//! interaction count and pin.
//!
//! Layout after libyal dtformats, "Jump lists format" (GNU FDL 1.3, read on
//! 19 December 2026), sections "DestList header" and "DestList entry":
//! - header 32 bytes: format version, number of entries, number of pinned
//!   entries, four bytes of unknown meaning, last entry number (meaning
//!   unconfirmed), four empty bytes, last revision number (unconfirmed),
//!   four empty bytes;
//! - entry of version 1 (Windows 7): 114 fixed bytes, then the path;
//! - entry of version 2 or later (Windows 10 and 11 write 3 and 4): 130
//!   fixed bytes with the access count at offset 116, then the path and four
//!   bytes after it.
//!
//! JL-03: the numbers the header declares stay next to the numbers actually
//! read; a disagreement is an anomaly and never corrects either side. An
//! unknown version is reported and its entries are not interpreted.
//! JL-04: a missing value is never shown as zero. A zero time is "absent",
//! version 1 has no interaction count at all ("absent", not 0), and pin
//! value 0 is the first pinned position, not "unpinned" (that is -1).
use super::{cfb, kind};
use crate::lnk::extradata::{Droid, droid};
use crate::lnk::header::{Finding, Time};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

pub const SCHEMA: &str = "difiro.jl-destlist/1";
pub const HEADER_SIZE: usize = 32;
const V1_FIXED: usize = 114;
const V2_FIXED: usize = 130;
const V2_TAIL: usize = 4;

#[derive(Serialize, PartialEq, Debug)]
pub struct Header {
    pub version: u32,
    /// "v1" (version 1), "v2+" (versions 2, 3 and 4) or None for a version
    /// whose entries are not known.
    pub layout: Option<&'static str>,
    pub entries_declared: u32,
    pub pinned_declared: u32,
    /// Bytes 12..16; libyal: perhaps a 32-bit float.
    pub unknown_12_hex: String,
    /// Meaning unconfirmed (libyal: "last entry number?").
    pub last_entry_number: u32,
    pub unknown_20: u32,
    /// Meaning unconfirmed (libyal: "last revision number?").
    pub last_revision: u32,
    pub unknown_28: u32,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Pin {
    pub raw: i32,
    /// "unpinned" (-1), "pinned" (0 or more; 0 is the first position) or
    /// "invalid" (another negative value).
    pub state: &'static str,
    pub position: Option<u32>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Count {
    /// "set" when the version has the field (the value may be 0), "absent"
    /// when it has not (version 1).
    pub state: &'static str,
    pub value: Option<u32>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Entry {
    pub index: u32,
    /// Offset of the entry inside the DestList stream.
    pub offset: u64,
    pub length: u64,
    pub sha256: String,
    /// Bytes 0..8 (unknown; JLECmd shows them as a checksum).
    pub unknown_0_hex: String,
    pub droid_volume: Droid,
    pub droid_file: Droid,
    pub birth_droid_volume: Droid,
    pub birth_droid_file: Droid,
    /// ASCII up to the first zero byte; None when the field is empty.
    pub hostname: Option<String>,
    pub hostname_hex: String,
    pub entry_number: u32,
    /// Name of the stream that should hold this entry's shortcut (lower
    /// case hexadecimal). Whether it exists is checked in JL-05.
    pub stream_name: String,
    pub unknown_92: u32,
    /// Bytes 96..100; libyal: perhaps a 32-bit float.
    pub unknown_96_hex: String,
    pub last_modified: Time,
    pub pin: Pin,
    pub interaction_count: Count,
    /// Bytes 112..116 of version 2 or later (libyal: "status?").
    pub unknown_112: Option<u32>,
    pub unknown_120_hex: Option<String>,
    pub path_chars: u16,
    /// UTF-16LE; an unpaired surrogate is written as \u{d800} and counted.
    pub path: String,
    pub path_unpaired_surrogates: u32,
    /// The four bytes after the path (version 2 or later).
    pub tail_hex: Option<String>,
}

/// Where the DestList stream lies in the copy.
#[derive(Serialize, PartialEq, Debug)]
pub struct StreamRef {
    pub id: u32,
    pub size: u64,
    pub storage: &'static str,
    pub chain_state: &'static str,
    pub first_offset: Option<u64>,
    /// Only for a stream read whole.
    pub sha256: Option<String>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct DestList {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub size: u64,
    /// From the bytes (JL-01).
    pub kind: &'static str,
    pub container_state: Option<&'static str>,
    pub stream: Option<StreamRef>,
    /// complete: read whole and the header numbers agree; inconsistent: read
    /// whole, but a header number disagrees with what was read; incomplete:
    /// the stream ends inside the header or an entry; empty: a stream of 0
    /// bytes; missing: no DestList stream; stream_broken: its sector chain
    /// is damaged; unsupported_version: the entries of this version are not
    /// known; not_applicable: a Custom Destinations file, which has none.
    pub state: &'static str,
    pub header: Option<Header>,
    pub entries_read: u32,
    pub pinned_read: u32,
    pub entries: Vec<Entry>,
    pub findings: Vec<Finding>,
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().expect("4 bytes"))
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().expect("8 bytes"))
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn note(f: &mut Vec<Finding>, kind: &'static str, code: &'static str, text: String) {
    f.push(Finding { kind, code, text });
}

/// UTF-16LE that may hold unpaired surrogates.
fn utf16(b: &[u8]) -> (String, u32) {
    let units = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c));
    let mut s = String::new();
    let mut bad = 0;
    for r in char::decode_utf16(units) {
        match r {
            Ok(c) => s.push(c),
            Err(e) => {
                bad += 1;
                s.push_str(&format!("\\u{{{:04x}}}", e.unpaired_surrogate()));
            }
        }
    }
    (s, bad)
}

fn hostname(b: &[u8], at: u64, f: &mut Vec<Finding>) -> Option<String> {
    let end = b.iter().position(|&x| x == 0).unwrap_or(b.len());
    if b[end..].iter().any(|&x| x != 0) {
        note(
            f,
            "info",
            "hostname_trailing_bytes",
            format!("entry @{at}: more bytes follow the zero in the host name (see hostname_hex)"),
        );
    }
    let name = &b[..end];
    if name.is_empty() {
        return None;
    }
    if !name.is_ascii() {
        note(
            f,
            "anomaly",
            "hostname_not_ascii",
            format!("entry @{at}: host name contains non-ASCII bytes"),
        );
    }
    Some(
        name.iter()
            .map(|&c| std::ascii::escape_default(c).to_string())
            .collect(),
    )
}

/// Reads the DestList header.
pub fn header(b: &[u8]) -> Option<Header> {
    if b.len() < HEADER_SIZE {
        return None;
    }
    let version = u32_at(b, 0);
    Some(Header {
        version,
        layout: match version {
            1 => Some("v1"),
            2..=4 => Some("v2+"),
            _ => None,
        },
        entries_declared: u32_at(b, 4),
        pinned_declared: u32_at(b, 8),
        unknown_12_hex: hex(&b[12..16]),
        last_entry_number: u32_at(b, 16),
        unknown_20: u32_at(b, 20),
        last_revision: u32_at(b, 24),
        unknown_28: u32_at(b, 28),
    })
}

/// The parts of one DestList stream: header, entries and the state.
pub struct Parts {
    pub header: Option<Header>,
    pub entries: Vec<Entry>,
    pub state: &'static str,
}

/// Interprets the bytes of a DestList stream.
pub fn parse_stream(b: &[u8], f: &mut Vec<Finding>) -> Parts {
    if b.is_empty() {
        note(
            f,
            "info",
            "destlist_empty",
            "the DestList stream is 0 B (list without entries)".into(),
        );
        return Parts {
            header: None,
            entries: Vec::new(),
            state: "empty",
        };
    }
    let Some(h) = header(b) else {
        note(
            f,
            "anomaly",
            "header_truncated",
            format!(
                "the DestList stream is {} B, less than the header ({HEADER_SIZE} B)",
                b.len()
            ),
        );
        return Parts {
            header: None,
            entries: Vec::new(),
            state: "incomplete",
        };
    };
    let Some(layout) = h.layout else {
        note(
            f,
            "anomaly",
            "unsupported_version",
            format!(
                "unknown DestList version {}; entries not interpreted, header kept",
                h.version
            ),
        );
        return Parts {
            header: Some(h),
            entries: Vec::new(),
            state: "unsupported_version",
        };
    };
    let v2 = layout == "v2+";
    let fixed = if v2 { V2_FIXED } else { V1_FIXED };
    let mut entries = Vec::new();
    let mut off = HEADER_SIZE;
    let mut cut = false;
    while off < b.len() {
        let rest = &b[off..];
        let at = off as u64;
        if rest.len() < fixed {
            note(
                f,
                "anomaly",
                "entry_truncated",
                format!(
                    "entry @{at}: {} B left, the fixed part of an entry is {fixed} B",
                    rest.len()
                ),
            );
            cut = true;
            break;
        }
        let chars = u16_at(rest, fixed - 2);
        let path_end = fixed + 2 * usize::from(chars);
        if rest.len() < path_end {
            note(
                f,
                "anomaly",
                "path_truncated",
                format!(
                    "entry @{at}: path is {chars} characters ({} B), {} B left",
                    2 * usize::from(chars),
                    rest.len() - fixed
                ),
            );
            cut = true;
            break;
        }
        let mut len = path_end;
        let tail_hex = if v2 {
            if rest.len() < path_end + V2_TAIL {
                note(
                    f,
                    "anomaly",
                    "tail_missing",
                    format!("entry @{at}: 4 B after the path missing (end of stream)"),
                );
                cut = true;
                None
            } else {
                len += V2_TAIL;
                Some(hex(&rest[path_end..len]))
            }
        } else {
            None
        };
        let e = &rest[..len];
        let pin_raw = u32_at(e, 108) as i32;
        let pin = match pin_raw {
            -1 => Pin {
                raw: -1,
                state: "unpinned",
                position: None,
            },
            p if p >= 0 => Pin {
                raw: p,
                state: "pinned",
                position: Some(p as u32),
            },
            p => {
                note(
                    f,
                    "anomaly",
                    "pin_invalid",
                    format!("entry @{at}: pin {p} (allowed -1, or 0 and above)"),
                );
                Pin {
                    raw: p,
                    state: "invalid",
                    position: None,
                }
            }
        };
        let last_modified = Time::new(u64_at(e, 100));
        if last_modified.state == "invalid" {
            note(
                f,
                "anomaly",
                "time_invalid",
                format!("entry @{at}: time {} out of range", last_modified.raw),
            );
        }
        let (path, bad) = utf16(&e[fixed..path_end]);
        if bad > 0 {
            note(
                f,
                "info",
                "path_unpaired_surrogate",
                format!("entry @{at}: path has {bad} unpaired UTF-16 surrogates"),
            );
        }
        let entry_number = u32_at(e, 88);
        entries.push(Entry {
            index: entries.len() as u32,
            offset: at,
            length: len as u64,
            sha256: format!("{:x}", Sha256::digest(e)),
            unknown_0_hex: hex(&e[0..8]),
            droid_volume: droid(&e[8..24]),
            droid_file: droid(&e[24..40]),
            birth_droid_volume: droid(&e[40..56]),
            birth_droid_file: droid(&e[56..72]),
            hostname: hostname(&e[72..88], at, f),
            hostname_hex: hex(&e[72..88]),
            entry_number,
            stream_name: format!("{entry_number:x}"),
            unknown_92: u32_at(e, 92),
            unknown_96_hex: hex(&e[96..100]),
            last_modified,
            pin,
            interaction_count: if v2 {
                Count {
                    state: "set",
                    value: Some(u32_at(e, 116)),
                }
            } else {
                Count {
                    state: "absent",
                    value: None,
                }
            },
            unknown_112: v2.then(|| u32_at(e, 112)),
            unknown_120_hex: v2.then(|| hex(&e[120..128])),
            path_chars: chars,
            path,
            path_unpaired_surrogates: bad,
            tail_hex,
        });
        off += len;
        if cut {
            break;
        }
    }
    let read = entries.len() as u32;
    let pinned = entries.iter().filter(|e| e.pin.state == "pinned").count() as u32;
    let mut agree = true;
    if read != h.entries_declared {
        agree = false;
        note(
            f,
            "anomaly",
            "entry_count_mismatch",
            format!(
                "the header declares {} entries, read {read}; both numbers kept",
                h.entries_declared
            ),
        );
    }
    if pinned != h.pinned_declared {
        agree = false;
        note(
            f,
            "anomaly",
            "pinned_count_mismatch",
            format!(
                "the header declares {} pinned, read {pinned}; both numbers kept",
                h.pinned_declared
            ),
        );
    }
    let mut numbers: BTreeMap<u32, u32> = BTreeMap::new();
    for e in &entries {
        *numbers.entry(e.entry_number).or_default() += 1;
    }
    for (n, c) in numbers.iter().filter(|(_, c)| **c > 1) {
        note(
            f,
            "anomaly",
            "entry_number_repeated",
            format!("entry number {n} occurs {c} times"),
        );
    }
    if let Some(max) = numbers.keys().next_back()
        && *max != h.last_entry_number
    {
        note(
            f,
            "info",
            "last_entry_number_differs",
            format!(
                "header field 16..20 is {}, highest entry number {max}; meaning of the field unconfirmed",
                h.last_entry_number
            ),
        );
    }
    let state = if cut {
        "incomplete"
    } else if agree {
        "complete"
    } else {
        "inconsistent"
    };
    Parts {
        header: Some(h),
        entries,
        state,
    }
}

/// Reads the DestList of a copy given as bytes; `name` is the file name,
/// only for the comparison with the extension (JL-01).
pub fn from_bytes(
    data: &[u8],
    name: &str,
    source: String,
    sha256: String,
) -> crate::Result<DestList> {
    let k = kind::classify(data, name, source.clone(), sha256.clone());
    let mut out = DestList {
        schema: SCHEMA,
        source: source.clone(),
        sha256: sha256.clone(),
        size: data.len() as u64,
        kind: k.kind,
        container_state: k.container_state,
        stream: None,
        state: "missing",
        header: None,
        entries_read: 0,
        pinned_read: 0,
        entries: Vec::new(),
        findings: k.findings,
    };
    match k.kind {
        "automatic" => {}
        "custom" => {
            note(
                &mut out.findings,
                "info",
                "custom_has_no_destlist",
                "a Custom Destinations file has no DestList stream; this is not an error".into(),
            );
            out.state = "not_applicable";
            return Ok(out);
        }
        other => {
            return Err(cfb::reject(
                "not_automatic",
                &format!("the bytes indicate {other}; DestList occurs only in Automatic"),
            ));
        }
    }
    let p = cfb::parse(data, source, sha256)?;
    let found: Vec<&cfb::Entry> = p
        .container
        .entries
        .iter()
        .filter(|e| {
            e.object_type == "stream"
                && e.path
                    .as_deref()
                    .is_some_and(|x| x.eq_ignore_ascii_case("DestList"))
        })
        .collect();
    let Some(e) = found.first() else {
        note(
            &mut out.findings,
            "anomaly",
            "destlist_missing",
            "no DestList stream in the root folder of the container".into(),
        );
        return Ok(out);
    };
    if found.len() > 1 {
        note(
            &mut out.findings,
            "anomaly",
            "destlist_repeated",
            format!(
                "{} DestList streams; the first was read (directory entry {})",
                found.len(),
                e.id
            ),
        );
    }
    let chain = e.chain.as_ref();
    let bytes = p.stream(data, e.id);
    out.stream = Some(StreamRef {
        id: e.id,
        size: e.size,
        storage: chain.map_or("-", |c| c.storage),
        chain_state: chain.map_or("broken", |c| c.state),
        first_offset: chain.and_then(|c| c.first_offset),
        sha256: bytes.as_ref().map(|b| format!("{:x}", Sha256::digest(b))),
    });
    let Some(bytes) = bytes else {
        note(
            &mut out.findings,
            "anomaly",
            "destlist_stream_broken",
            format!(
                "DestList stream chain damaged ({}); entries not read",
                chain.and_then(|c| c.reason).unwrap_or("chain missing")
            ),
        );
        out.state = "stream_broken";
        return Ok(out);
    };
    let parts = parse_stream(&bytes, &mut out.findings);
    out.entries_read = parts.entries.len() as u32;
    out.pinned_read = parts
        .entries
        .iter()
        .filter(|e| e.pin.state == "pinned")
        .count() as u32;
    out.header = parts.header;
    out.entries = parts.entries;
    out.state = parts.state;
    Ok(out)
}

/// Reads the copy at `path`.
pub fn read(path: &Path) -> crate::Result<DestList> {
    let l = super::load(path)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    from_bytes(&l.bytes, &name, path.display().to_string(), l.sha256)
}

/// Synthetic DestList streams for tests, also of difiro-gui.exe; not called by the program.
#[doc(hidden)]
pub mod build {
    use super::*;

    pub struct E<'a> {
        pub number: u32,
        pub time: u64,
        pub pin: i32,
        pub count: u32,
        pub host: &'a [u8],
        pub path: &'a str,
    }

    pub fn entry(version: u32, e: &E) -> Vec<u8> {
        let v2 = version >= 2;
        let fixed = if v2 { V2_FIXED } else { V1_FIXED };
        let units: Vec<u16> = e.path.encode_utf16().collect();
        let mut b = vec![0u8; fixed];
        b[0..8].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        // Droid file: a version 1 GUID (time and node), the rest version 4.
        b[8..24].copy_from_slice(&[
            0x40, 0x78, 0xc7, 0x94, 0x47, 0xfa, 0xc7, 0x46, 0xb3, 0x56, 0x5c, 0x2d, 0xc6, 0xb6,
            0xd1, 0x15,
        ]);
        b[24..40].copy_from_slice(&[
            0xec, 0x46, 0xcd, 0x7b, 0x22, 0x7f, 0xdd, 0x11, 0x94, 0x99, 0x00, 0x13, 0x72, 0x16,
            0x87, 0x4a,
        ]);
        let (a, c) = b.split_at_mut(40);
        c[..32].copy_from_slice(&a[8..40]);
        b[72..72 + e.host.len()].copy_from_slice(e.host);
        b[88..92].copy_from_slice(&e.number.to_le_bytes());
        b[100..108].copy_from_slice(&e.time.to_le_bytes());
        b[108..112].copy_from_slice(&e.pin.to_le_bytes());
        if v2 {
            b[112..116].copy_from_slice(&1u32.to_le_bytes());
            b[116..120].copy_from_slice(&e.count.to_le_bytes());
        }
        b[fixed - 2..fixed].copy_from_slice(&(units.len() as u16).to_le_bytes());
        for u in units {
            b.extend(u.to_le_bytes());
        }
        if v2 {
            b.extend([0u8; 4]);
        }
        b
    }

    /// A stream with a header whose counts are taken from `entries` unless
    /// `declared` overrides them.
    pub fn stream(version: u32, entries: &[E], declared: Option<(u32, u32)>) -> Vec<u8> {
        let pinned = entries.iter().filter(|e| e.pin >= 0).count() as u32;
        let (n, p) = declared.unwrap_or((entries.len() as u32, pinned));
        let mut b = vec![0u8; HEADER_SIZE];
        b[0..4].copy_from_slice(&version.to_le_bytes());
        b[4..8].copy_from_slice(&n.to_le_bytes());
        b[8..12].copy_from_slice(&p.to_le_bytes());
        let last = entries.iter().map(|e| e.number).max().unwrap_or(0);
        b[16..20].copy_from_slice(&last.to_le_bytes());
        b[24..28].copy_from_slice(&7u32.to_le_bytes());
        for e in entries {
            b.extend(entry(version, e));
        }
        b
    }
}

#[cfg(test)]
mod tests {
    use super::super::cfb::build::{Stream, file};
    use super::build::{E, stream};
    use super::*;

    // 2026-12-19T10:00:00Z as FILETIME.
    const T: u64 = 134_421_480_000_000_000;

    fn two() -> [E<'static>; 2] {
        [
            E {
                number: 1,
                time: T,
                pin: 0,
                count: 0,
                host: b"LAB-PC",
                path: "C:\\Dane\\raport.txt",
            },
            E {
                number: 0x1a,
                time: 0,
                pin: -1,
                count: 7,
                host: b"",
                path: "\\\\serwer\\udział\\źdźbło.docx",
            },
        ]
    }

    fn codes(f: &[Finding]) -> Vec<&'static str> {
        f.iter().map(|x| x.code).collect()
    }

    #[test]
    fn versions_and_layouts() {
        for (v, layout, len0) in [(1, "v1", 114 + 36), (3, "v2+", 134 + 36), (4, "v2+", 170)] {
            let mut f = Vec::new();
            let p = parse_stream(&stream(v, &two(), None), &mut f);
            let h = p.header.unwrap();
            assert_eq!((h.version, h.layout), (v, Some(layout)));
            assert_eq!(p.state, "complete", "{v} {f:?}");
            assert_eq!(p.entries.len(), 2);
            assert_eq!(p.entries[0].length, len0);
            assert_eq!(p.entries[1].offset, 32 + len0);
            assert_eq!(p.entries[1].path, "\\\\serwer\\udział\\źdźbło.docx");
            assert_eq!(p.entries[1].stream_name, "1a");
            assert!(f.is_empty(), "{f:?}");
        }
        let mut f = Vec::new();
        let p = parse_stream(&stream(9, &two(), None), &mut f);
        assert_eq!(p.state, "unsupported_version");
        assert_eq!(p.header.unwrap().version, 9);
        assert!(p.entries.is_empty());
        assert_eq!(codes(&f), ["unsupported_version"]);
    }

    #[test]
    fn declared_counts_kept_next_to_read_ones() {
        let mut f = Vec::new();
        let p = parse_stream(&stream(4, &two(), Some((5, 0))), &mut f);
        assert_eq!(p.state, "inconsistent");
        let h = p.header.unwrap();
        assert_eq!((h.entries_declared, h.pinned_declared), (5, 0));
        assert_eq!(p.entries.len(), 2);
        assert_eq!(codes(&f), ["entry_count_mismatch", "pinned_count_mismatch"]);
        assert!(f[0].text.contains("5") && f[0].text.contains("2"));
    }

    #[test]
    fn missing_marks_differ_from_zero() {
        // Version 4: count 0 is a value; time 0 is absent; pin 0 is pinned.
        let mut f = Vec::new();
        let p = parse_stream(&stream(4, &two(), None), &mut f);
        let (a, b) = (&p.entries[0], &p.entries[1]);
        assert_eq!(
            a.interaction_count,
            Count {
                state: "set",
                value: Some(0)
            }
        );
        assert_eq!(b.interaction_count.value, Some(7));
        assert_eq!(a.last_modified.state, "set");
        assert_eq!(
            a.last_modified.utc.as_deref(),
            Some("2026-12-19T10:00:00.0000000Z")
        );
        assert_eq!(
            (b.last_modified.state, b.last_modified.utc.clone()),
            ("absent", None)
        );
        assert_eq!((a.pin.state, a.pin.position), ("pinned", Some(0)));
        assert_eq!(
            (b.pin.state, b.pin.raw, b.pin.position),
            ("unpinned", -1, None)
        );
        assert_eq!(a.hostname.as_deref(), Some("LAB-PC"));
        assert_eq!(b.hostname, None);
        assert_eq!(a.droid_file.version, 1);
        assert_eq!(a.droid_file.node.as_deref(), Some("00:13:72:16:87:4a"));
        assert_eq!(a.birth_droid_file, a.droid_file);
        // Version 1 has no count field: absent, never 0.
        let p1 = parse_stream(&stream(1, &two(), None), &mut f);
        assert_eq!(
            p1.entries[1].interaction_count,
            Count {
                state: "absent",
                value: None
            }
        );
        assert_eq!(p1.entries[0].unknown_112, None);
        assert_eq!(p1.entries[0].tail_hex, None);
    }

    #[test]
    fn invalid_pin_and_time() {
        let mut e = two();
        e[0].pin = -5;
        e[1].time = u64::MAX;
        let mut f = Vec::new();
        let p = parse_stream(&stream(4, &e, Some((2, 0))), &mut f);
        assert_eq!(p.state, "complete");
        assert_eq!(p.entries[0].pin.state, "invalid");
        assert_eq!(p.entries[1].last_modified.state, "invalid");
        assert_eq!(codes(&f), ["pin_invalid", "time_invalid"]);
    }

    #[test]
    fn truncation_never_complete() {
        let whole = stream(4, &two(), None);
        let first = 32 + 170;
        // Cut in the header, in the fixed part, in the path and in the tail.
        for (cut, code, kept) in [
            (20, "header_truncated", 0),
            (first + 50, "entry_truncated", 1),
            (whole.len() - 10, "path_truncated", 1),
            (whole.len() - 2, "tail_missing", 2),
        ] {
            let mut f = Vec::new();
            let p = parse_stream(&whole[..cut], &mut f);
            assert_eq!(p.state, "incomplete", "{cut}");
            assert_eq!(p.entries.len(), kept, "{cut}");
            assert!(codes(&f).contains(&code), "{cut} {f:?}");
        }
        let mut f = Vec::new();
        assert_eq!(parse_stream(&[], &mut f).state, "empty");
    }

    #[test]
    fn repeated_numbers_and_surrogates() {
        let mut e = two();
        e[1].number = 1;
        let mut s = stream(4, &e, None);
        // Replace the first path unit with an unpaired high surrogate.
        let at = 32 + 130;
        s[at..at + 2].copy_from_slice(&0xd800u16.to_le_bytes());
        let mut f = Vec::new();
        let p = parse_stream(&s, &mut f);
        assert!(p.entries[0].path.starts_with("\\u{d800}"));
        assert_eq!(p.entries[0].path_unpaired_surrogates, 1);
        assert_eq!(
            codes(&f),
            ["path_unpaired_surrogate", "entry_number_repeated"]
        );
    }

    #[test]
    fn whole_copy_states() {
        let lnk = vec![0x4cu8; 80];
        let ok = file(
            4,
            &[
                Stream {
                    name: "1",
                    data: lnk.clone(),
                },
                Stream {
                    name: "DestList",
                    data: stream(4, &two(), None),
                },
            ],
        );
        let d = from_bytes(&ok, "x.automaticDestinations-ms", "s".into(), "h".into()).unwrap();
        assert_eq!(
            (d.kind, d.state, d.entries_read, d.pinned_read),
            ("automatic", "complete", 2, 1)
        );
        let s = d.stream.unwrap();
        assert_eq!((s.storage, s.chain_state), ("mini", "complete"));
        assert!(s.sha256.is_some());

        let empty = file(
            4,
            &[
                Stream {
                    name: "DestList",
                    data: vec![],
                },
                Stream {
                    name: "1",
                    data: lnk.clone(),
                },
            ],
        );
        let d = from_bytes(&empty, "x", "s".into(), "h".into()).unwrap();
        assert_eq!(d.state, "empty");

        let none = file(
            3,
            &[Stream {
                name: "1",
                data: lnk.clone(),
            }],
        );
        let d = from_bytes(&none, "x", "s".into(), "h".into()).unwrap();
        assert_eq!(d.state, "missing");
        assert!(codes(&d.findings).contains(&"destlist_missing"));

        // A broken chain of a large DestList: no entries, no hash.
        let big: Vec<E> = (1..40)
            .map(|n| E {
                number: n,
                time: T,
                pin: -1,
                count: n,
                host: b"H",
                path: "C:\\a",
            })
            .collect();
        let mut broken = file(
            3,
            &[Stream {
                name: "DestList",
                data: stream(4, &big, None),
            }],
        );
        let at = super::super::cfb::build::fat_entry_offset(&broken, 0);
        broken[at..at + 4].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        let d = from_bytes(&broken, "x", "s".into(), "h".into()).unwrap();
        assert_eq!(d.state, "stream_broken");
        assert!(d.entries.is_empty());
        assert_eq!(d.stream.unwrap().sha256, None);

        let custom = [2u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let d = from_bytes(
            &custom,
            "a.automaticDestinations-ms",
            "s".into(),
            "h".into(),
        )
        .unwrap();
        assert_eq!((d.kind, d.state), ("custom", "not_applicable"));
        assert!(codes(&d.findings).contains(&"extension_mismatch"));

        let e = from_bytes(b"nie jump list", "x", "s".into(), "h".into()).unwrap_err();
        assert!(e.to_string().contains("not_automatic"));
    }
}
