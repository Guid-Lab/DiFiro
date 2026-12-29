//! DI-006bk. Variable records with the full value name and data returned by RegEnumValueW.
//! Nothing is narrowed or dropped in source.bin. The manifest keeps a bounded preview with
//! unsafe characters marked, and the record offset of the full original bytes.
use super::*;

pub(super) const RECORD: usize = 24;
/// Registry element size limits. A value name has at most 16 383 characters.
pub(super) const MAX_NAME: usize = 16_383;
/// DiFiro limit per value. A longer value is not read and the query is a gap.
pub(super) const MAX_DATA: usize = 1 << 20;
pub(super) const MAX_ROWS: usize = 24;
/// The manifest keeps a preview. The whole value stays in source.bin at the record offset.
pub(super) const NAME_PREVIEW: usize = 64;
pub(super) const DATA_PREVIEW: usize = 128;
pub(crate) const MAX_FRAME: usize = 16 << 20;
/// The probe stopped at a DiFiro row or frame limit. Not a Win32 code.
pub const LIMIT: u32 = 0xDF1F_0001;
pub(super) const NOTE: &str = " Entry +0 scope, +4 key, +8 view, +12 type, +16 name characters, +20 data bytes, +24 UTF-16LE name, then data. Control characters and invalid UTF-16 are marked as \\u{…}, an odd byte as \\x{…}. Preview of up to 64 name characters and 128 data characters, full value in source.bin, SHA-256 of the whole entry in the manifest.";

fn bidi(c: char) -> bool {
    matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Display pieces: one per character, or one marker per unsafe character or unpaired surrogate.
pub(super) fn pieces(units: &[u16]) -> Vec<(String, bool)> {
    char::decode_utf16(units.iter().copied())
        .map(|r| match r {
            Ok(c) if !c.is_control() && !bidi(c) => (c.to_string(), false),
            Ok(c) => (format!("\\u{{{:04X}}}", c as u32), true),
            Err(e) => (format!("\\u{{{:04X}}}", e.unpaired_surrogate()), true),
        })
        .collect()
}

/// Shown text. A preview of at most `limit` pieces. Marked is about the whole value.
pub(super) struct Shown {
    pub(super) text: String,
    pub(super) marked: bool,
    pub(super) shortened: bool,
    pub(super) blank: bool,
    pub(super) empty: bool,
}
pub(super) fn show(all: &[(String, bool)], limit: usize) -> Shown {
    Shown {
        text: all.iter().take(limit).map(|p| p.0.as_str()).collect(),
        marked: all.iter().any(|p| p.1),
        shortened: all.len() > limit,
        blank: all
            .iter()
            .all(|p| !p.1 && p.0.chars().all(char::is_whitespace)),
        empty: all.is_empty(),
    }
}

pub(super) fn type_name(code: u32) -> String {
    match code {
        0 => "REG_NONE".into(),
        1 => "REG_SZ".into(),
        2 => "REG_EXPAND_SZ".into(),
        3 => "REG_BINARY".into(),
        4 => "REG_DWORD".into(),
        5 => "REG_DWORD_BIG_ENDIAN".into(),
        6 => "REG_LINK".into(),
        7 => "REG_MULTI_SZ".into(),
        8 => "REG_RESOURCE_LIST".into(),
        9 => "REG_FULL_RESOURCE_DESCRIPTOR".into(),
        10 => "REG_RESOURCE_REQUIREMENTS_LIST".into(),
        11 => "REG_QWORD".into(),
        n => format!("type {n}"),
    }
}

pub(super) fn word(raw: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(raw[i..i + 4].try_into().expect("DWORD"))
}

/// One record at `at`, bound to the query that produced it. Returns the entry and the next offset.
pub(super) fn record(
    raw: &[u8],
    at: usize,
    query: (u32, u32, u32),
    names: &mut std::collections::BTreeSet<Vec<u16>>,
) -> Result<(Entry, usize)> {
    ensure(
        raw.len() >= RECORD && at <= raw.len() - RECORD,
        "Truncated Autostart entry",
    )?;
    ensure(
        (word(raw, at), word(raw, at + 4), word(raw, at + 8)) == query,
        "Entry not from the Autostart query",
    )?;
    let code = word(raw, at + 12);
    let units = word(raw, at + 16) as usize;
    let size = word(raw, at + 20) as usize;
    ensure(
        units <= MAX_NAME && size <= MAX_DATA,
        "Autostart name or data over the limit",
    )?;
    let data_at = at + RECORD + 2 * units;
    let next = data_at + size;
    ensure(next <= raw.len(), "Truncated Autostart name or data")?;
    let wide = |b: &[u8]| -> Vec<u16> {
        b.as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect()
    };
    let name_units = wide(&raw[at + RECORD..data_at]);
    let name = show(&pieces(&name_units), NAME_PREVIEW);
    let (mut escaped, mut shortened) = (name.marked, name.shortened);
    ensure(
        names.insert(name_units),
        "Repeated value name in the same query",
    )?;
    let field = &raw[data_at..next];
    let (data, status) = if matches!(code, 1 | 2) {
        let mut text = wide(field);
        if text.last() == Some(&0) {
            text.pop();
        }
        let mut all = pieces(&text);
        if field.len() % 2 == 1 {
            all.push((format!("\\x{{{:02X}}}", field[field.len() - 1]), true));
        }
        let shown = show(&all, DATA_PREVIEW);
        escaped |= shown.marked;
        shortened |= shown.shortened;
        let status = if shown.empty {
            "empty"
        } else if shown.blank {
            "blank"
        } else {
            "text"
        };
        (Some(shown.text), status)
    } else {
        (None, "other_type")
    };
    let hive = if query.0 == 1 { "HKLM" } else { "HKU" };
    Ok((
        Entry {
            offset: at,
            hive: hive.into(),
            sid: None,
            key: Some(if query.1 == 1 { "Run" } else { "RunOnce" }.into()),
            view_bits: Some(query.2),
            name: name.text,
            value_type: type_name(code),
            data_bytes: size,
            data,
            status: status.into(),
            name_units: Some(units),
            type_code: Some(code),
            escaped: Some(escaped),
            shortened: Some(shortened),
            // Binds every byte of the full record, also beyond the preview.
            record_sha256: Some(crate::hash(&raw[at..next])),
        },
        next,
    ))
}

/// Shared result of one Run or RunOnce query in the full formats. The flag marks a gap.
pub(super) fn query_status(open: u32, end: u32, count: usize) -> Result<(String, bool)> {
    Ok(match (open, end, count) {
        (2, 0, 0) => ("Key missing".into(), false),
        (5, 0, 0) => ("Access denied · gap".into(), true),
        (0, 259, 0) => ("Empty key".into(), false),
        (0, 259, _) => ("Values read".into(), false),
        (0, 5, _) => ("Access denied during the read · gap".into(), true),
        (0, 234, _) => ("Buffer exceeded · gap".into(), true),
        (0, LIMIT, _) => ("DiFiro limit · gap".into(), true),
        (0, e, _) if e != 0 => (format!("Enumeration interrupted · code {e} · gap"), true),
        (o, 0, 0) if o != 0 => (format!("Open error · code {o} · gap"), true),
        _ => {
            return Err(Error::Invalid("Inconsistent Autostart query result".into()));
        }
    })
}

#[test]
fn marks_unsafe_characters_and_bounds() {
    let shown = |u: &[u16], n| {
        let s = show(&pieces(u), n);
        (s.text, s.marked, s.shortened)
    };
    assert_eq!(
        shown(&[0x41, 0x0a, 0x202e], 8),
        ("A\\u{000A}\\u{202E}".into(), true, false)
    );
    assert_eq!(shown(&[0xd800, 0x42], 1), ("\\u{D800}".into(), true, true));
    let lodz: Vec<u16> = "Łódź".encode_utf16().collect();
    assert_eq!(shown(&lodz, 4), ("Łódź".into(), false, false));
    assert!(show(&pieces(&[0x20, 0x3000]), 1).blank);
    assert!(!show(&pieces(&[0x20, 0x09]), 2).blank);
    let mut raw = vec![0u8; RECORD];
    for (i, v) in [1u32, 1, 64, 1, 1, 3].into_iter().enumerate() {
        raw[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    raw.extend([0x41, 0, 0x42, 0, 0x43]);
    let mut names = Default::default();
    let (e, next) = record(&raw, 0, (1, 1, 64), &mut names).unwrap();
    assert_eq!(
        (next, e.name.as_str(), e.data.as_deref()),
        (29, "A", Some("B\\x{43}"))
    );
    assert_eq!((e.escaped, e.shortened), (Some(true), Some(false)));
    assert!(record(&raw, 0, (1, 1, 64), &mut names).is_err());
    assert!(record(&raw, 0, (1, 2, 64), &mut Default::default()).is_err());
    for end in 0..raw.len() {
        assert!(record(&raw[..end], 0, (1, 1, 64), &mut Default::default()).is_err());
    }
    assert!(query_status(0, 0, 0).is_err());
    assert!(query_status(2, 0, 1).is_err());
    assert!(query_status(0, 259, 0).is_ok_and(|s| !s.1));
}
