//! StringData ([MS-SHLLINK] 2.4), LNK-06: NAME_STRING, RELATIVE_PATH,
//! WORKING_DIR, COMMAND_LINE_ARGUMENTS and ICON_LOCATION, each present
//! only when its flag C–G is set, always in that order. Each string is
//! CountCharacters (u16) followed by that many characters, without an
//! end-of-string character: UTF-16LE when IsUnicode is set, else bytes in
//! the code page of the system that saved the shortcut.
//!
//! The bytes are always kept. ANSI bytes outside ASCII get text only in a
//! code page the examiner names (`codepage`); nothing is guessed.
//! Arguments and paths are text: nothing is run, opened or expanded.
//! Source: [MS-SHLLINK] 2.4, read on learn.microsoft.com on 19 December
//! 2026.
use super::header::{Finding, HAS_LINK_INFO, IS_UNICODE, u16_at};
use super::idlist::{anomaly, hex, info};
use serde::Serialize;

/// (LinkFlags bit, flag name, StringData field) in the order of 2.4.
pub const FIELDS: [(u32, &str, &str); 5] = [
    (1 << 2, "HasName", "NAME_STRING"),
    (1 << 3, "HasRelativePath", "RELATIVE_PATH"),
    (1 << 4, "HasWorkingDir", "WORKING_DIR"),
    (1 << 5, "HasArguments", "COMMAND_LINE_ARGUMENTS"),
    (1 << 6, "HasIconLocation", "ICON_LOCATION"),
];

/// Flags C–G together.
pub const DECLARES_STRINGS: u32 = 0x7c;

#[derive(Serialize, PartialEq, Debug)]
pub struct Item {
    pub field: &'static str,
    pub flag: &'static str,
    /// Offset of CountCharacters in the file.
    pub offset: u64,
    pub count_characters: u16,
    /// Bytes declared for the string, CountCharacters field included.
    pub size: u64,
    /// False when the file ends before the declared characters.
    pub complete: bool,
    /// "utf16", "ascii" or "ansi".
    pub encoding: &'static str,
    /// Bytes of the string as stored (only those present in the file).
    pub raw_hex: String,
    /// None for ANSI bytes outside ASCII and for invalid UTF-16.
    pub text: Option<String>,
    /// Code page chosen by the examiner, set only for "ansi".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codepage: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codepage_text: Option<String>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct StringData {
    pub offset: u64,
    /// Which declared size put StringData here.
    pub start_origin: &'static str,
    pub unicode: bool,
    pub items: Vec<Item>,
    /// First byte after the last string read, where ExtraData starts.
    pub next_offset: u64,
    /// "complete" or "incomplete".
    pub state: &'static str,
    pub findings: Vec<Finding>,
}

/// Where StringData starts and why, from what was read before it. None
/// when a declared size before it is missing or unusable.
pub fn start(
    flags: u32,
    id_list_end: Option<u64>,
    had_id_list: bool,
    link_info: Option<&super::linkinfo::LinkInfo>,
) -> Option<(u64, &'static str)> {
    if flags & HAS_LINK_INFO != 0 {
        let l = link_info?;
        return l
            .size
            .is_some_and(|s| s >= super::linkinfo::HEADER_MIN)
            .then_some((l.next_offset, "after LinkInfo (LinkInfoSize)"));
    }
    let at = id_list_end?;
    Some((
        at,
        if had_id_list {
            "after LinkTargetIDList (IDListSize)"
        } else {
            "after the header (76 B)"
        },
    ))
}

/// Reads the strings declared in `flags` from `start`.
pub fn parse(bytes: &[u8], start: u64, start_origin: &'static str, flags: u32) -> StringData {
    let n = bytes.len() as u64;
    let unicode = flags & IS_UNICODE != 0;
    let mut s = StringData {
        offset: start,
        start_origin,
        unicode,
        items: Vec::new(),
        next_offset: start,
        state: "incomplete",
        findings: Vec::new(),
    };
    if start > n {
        s.findings.push(anomaly(
            "string_data_outside",
            format!(
                "StringData {start_origin} falls at 0x{start:X}, past the end of the file ({n} B)"
            ),
        ));
        return s;
    }
    let mut at = start as usize;
    for (bit, flag, field) in FIELDS {
        if flags & bit == 0 {
            continue;
        }
        if bytes.len() - at < 2 {
            s.findings.push(anomaly(
                "string_truncated",
                format!(
                    "{field} ({flag}): the file ends at {n} B, before the CountCharacters field at 0x{at:X}"
                ),
            ));
            s.next_offset = n;
            return s;
        }
        let count = u16_at(bytes, at);
        let unit = if unicode { 2 } else { 1 };
        let need = usize::from(count) * unit;
        let left = bytes.len() - at - 2;
        let avail = need.min(left) / unit * unit;
        let raw = &bytes[at + 2..at + 2 + avail];
        let (encoding, text) = if unicode {
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            ("utf16", String::from_utf16(&units).ok())
        } else if raw.is_ascii() {
            ("ascii", Some(String::from_utf8_lossy(raw).into_owned()))
        } else {
            ("ansi", None)
        };
        match (encoding, &text) {
            ("utf16", None) => s.findings.push(anomaly(
                "string_utf16_invalid",
                format!("{field}: UTF-16 with an unpaired surrogate, bytes kept"),
            )),
            ("ansi", None) => s.findings.push(info(
                "string_ansi",
                format!(
                    "{field}: non-ASCII bytes in the code page of the writing system; without a specified page kept only as bytes"
                ),
            )),
            _ => {}
        }
        let complete = avail == need;
        s.items.push(Item {
            field,
            flag,
            offset: at as u64,
            count_characters: count,
            size: 2 + need as u64,
            complete,
            encoding,
            raw_hex: hex(raw),
            text,
            codepage: None,
            codepage_text: None,
        });
        if !complete {
            s.findings.push(anomaly(
                "string_truncated",
                format!(
                    "{field} ({flag}) at 0x{at:X}: CountCharacters {count} announces {need} B, {left} B remain in the file; available bytes kept"
                ),
            ));
            s.next_offset = n;
            return s;
        }
        at += 2 + need;
    }
    s.next_offset = at as u64;
    s.state = "complete";
    s
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// One StringData string: CountCharacters and the characters.
    pub fn string(text: &str, unicode: bool) -> Vec<u8> {
        let mut b = Vec::new();
        if unicode {
            let u: Vec<u16> = text.encode_utf16().collect();
            b.extend_from_slice(&(u.len() as u16).to_le_bytes());
            for x in u {
                b.extend_from_slice(&x.to_le_bytes());
            }
        } else {
            b.extend_from_slice(&(text.len() as u16).to_le_bytes());
            b.extend_from_slice(text.as_bytes());
        }
        b
    }

    /// ANSI string from raw bytes.
    pub fn ansi(raw: &[u8]) -> Vec<u8> {
        let mut b = (raw.len() as u16).to_le_bytes().to_vec();
        b.extend_from_slice(raw);
        b
    }

    fn fields(s: &StringData) -> Vec<&str> {
        s.items.iter().map(|i| i.field).collect()
    }

    fn codes(s: &StringData) -> Vec<&str> {
        s.findings.iter().map(|f| f.code).collect()
    }

    #[test]
    fn unicode_strings_in_flag_order() {
        let mut b = vec![0xAA; 3];
        for t in [
            "Report",
            "..\\a\\b.txt",
            "C:\\Praca",
            "/c calc & \"x\"",
            "%SystemRoot%\\x.dll",
        ] {
            b.extend(string(t, true));
        }
        b.extend([0, 0, 0, 0]);
        let s = parse(&b, 3, "test", IS_UNICODE | DECLARES_STRINGS);
        assert_eq!(
            fields(&s),
            [
                "NAME_STRING",
                "RELATIVE_PATH",
                "WORKING_DIR",
                "COMMAND_LINE_ARGUMENTS",
                "ICON_LOCATION"
            ]
        );
        assert_eq!(s.state, "complete");
        assert!(s.findings.is_empty(), "{:?}", s.findings);
        assert_eq!(s.items[3].text.as_deref(), Some("/c calc & \"x\""));
        assert_eq!(s.items[3].flag, "HasArguments");
        assert_eq!(s.items[0].offset, 3);
        assert_eq!(s.items[0].count_characters, 6);
        assert_eq!(s.items[0].size, 14);
        assert_eq!(s.items[1].offset, 17);
        assert_eq!(s.next_offset, b.len() as u64 - 4);
        // Only the declared fields, still in order.
        let mut b = string("C:\\x", true);
        b.extend(string("ikona.ico", true));
        let s = parse(&b, 0, "test", IS_UNICODE | 0x10 | 0x40);
        assert_eq!(fields(&s), ["WORKING_DIR", "ICON_LOCATION"]);
        assert_eq!(s.items[1].text.as_deref(), Some("ikona.ico"));
        assert_eq!(s.next_offset, b.len() as u64);
    }

    #[test]
    fn polish_letters_keep_bytes() {
        // UTF-16: text and bytes kept.
        let s = parse(
            &string("Zażółć gęślą jaźń", true),
            0,
            "test",
            IS_UNICODE | 0x4,
        );
        assert_eq!(s.items[0].text.as_deref(), Some("Zażółć gęślą jaźń"));
        assert_eq!(s.items[0].encoding, "utf16");
        assert!(s.items[0].raw_hex.starts_with("5A0061007C01"));
        // ANSI (Windows-1250 bytes): no text without a chosen page.
        let raw = b"Za\xbf\xf3\xb3\xe6 g\xea\x9cl\xb9 ja\x9f\xf1";
        let s = parse(&ansi(raw), 0, "test", 0x4);
        let it = &s.items[0];
        assert_eq!(it.encoding, "ansi");
        assert_eq!(it.text, None);
        assert_eq!(it.raw_hex, "5A61BFF3B3E62067EA9C6CB9206A619FF1");
        assert_eq!(it.count_characters, 17);
        assert_eq!(codes(&s), ["string_ansi"]);
        assert_eq!(s.state, "complete");
        // ASCII without IsUnicode is text.
        let s = parse(&ansi(b"notatki.txt"), 0, "test", 0x8);
        assert_eq!(s.items[0].encoding, "ascii");
        assert_eq!(s.items[0].text.as_deref(), Some("notatki.txt"));
    }

    #[test]
    fn truncation_keeps_what_is_there() {
        let mut b = string("Report", true);
        b.extend(string("Arguments", true));
        // Cut inside the second string, then before its count, then at odd byte.
        let cut = b.len() - 5;
        let s = parse(&b[..cut], 0, "test", IS_UNICODE | 0x4 | 0x20);
        assert_eq!(s.state, "incomplete");
        assert_eq!(codes(&s), ["string_truncated"]);
        assert!(!s.items[1].complete);
        assert_eq!(s.items[1].count_characters, 9);
        assert_eq!(s.items[1].text.as_deref(), Some("Argume"));
        assert_eq!(s.next_offset, cut as u64);
        let s = parse(&b[..15], 0, "test", IS_UNICODE | 0x4 | 0x20);
        assert_eq!(fields(&s), ["NAME_STRING"]);
        assert!(
            s.findings[0]
                .text
                .contains("before the CountCharacters field at 0xE")
        );
        let s = parse(&b, 1000, "test", IS_UNICODE | 0x4);
        assert_eq!(codes(&s), ["string_data_outside"]);
        assert_eq!(s.state, "incomplete");
    }

    #[test]
    fn invalid_utf16_and_empty() {
        let b = [1, 0, 0x00, 0xD8, 0, 0];
        let s = parse(&b, 0, "test", IS_UNICODE | 0x4 | 0x8);
        assert_eq!(codes(&s), ["string_utf16_invalid"]);
        assert_eq!(s.items[0].raw_hex, "00D8");
        assert_eq!(s.items[1].count_characters, 0);
        assert_eq!(s.items[1].text.as_deref(), Some(""));
        assert_eq!(s.state, "complete");
    }
}
