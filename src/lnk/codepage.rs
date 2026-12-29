//! ANSI code pages for strings written without IsUnicode (LNK-06).
//!
//! A shortcut does not record which code page its ANSI strings use; it is
//! the code page of the system that saved it. DiFiro never guesses it: the
//! bytes are always kept, and text in a code page is given only when the
//! examiner names one, marked with that page and its origin.
//!
//! Tables: unicode.org Public/MAPPINGS/VENDORS/MICSFT/WINDOWS/CP1250.TXT
//! and CP1252.TXT (table version 2.01, 04/15/98), fetched on 19 December
//! 2026, SHA-256 e6535e3c…c19a and f607ae32…8fad; bytes 0x00–0x7F map to
//! the same code point. Cross-checked byte by byte with the cp1250 and
//! cp1252 codecs of Python 3. Bytes without a mapping in the file are 0.
use super::header::Info;
use super::idlist::Name;
use serde::Serialize;

/// Code pages that can be chosen.
pub const SUPPORTED: [u16; 2] = [1250, 1252];

/// The code page chosen for one reading, recorded in the result.
#[derive(Serialize, PartialEq, Debug)]
pub struct CodePage {
    pub number: u16,
    pub name: &'static str,
    /// Who chose it; DiFiro never infers it from the bytes.
    pub origin: &'static str,
    pub table: &'static str,
    /// ANSI strings decoded and those with a byte the page leaves undefined.
    pub decoded: usize,
    pub undefined: usize,
}

pub fn name(cp: u16) -> Option<&'static str> {
    match cp {
        1250 => Some("Windows-1250 (Central European, including Polish)"),
        1252 => Some("Windows-1252 (Western European)"),
        _ => None,
    }
}

fn table(cp: u16) -> Option<&'static [u16; 128]> {
    match cp {
        1250 => Some(&CP1250_HIGH),
        1252 => Some(&CP1252_HIGH),
        _ => None,
    }
}

/// Decodes `b` in code page `cp`. Err holds the position of the first byte
/// the page leaves undefined, or None for a page that is not supported.
pub fn decode(b: &[u8], cp: u16) -> Result<String, Option<usize>> {
    let t = table(cp).ok_or(None)?;
    let mut s = String::with_capacity(b.len());
    for (i, &x) in b.iter().enumerate() {
        let c = match x {
            0..=0x7f => char::from(x),
            _ => match t[usize::from(x - 0x80)] {
                0 => return Err(Some(i)),
                u => char::from_u32(u32::from(u)).ok_or(Some(i))?,
            },
        };
        s.push(c);
    }
    Ok(s)
}

pub(super) fn unhex(h: &str) -> Vec<u8> {
    h.as_bytes()
        .chunks(2)
        .filter_map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok())
        .collect()
}

/// Adds text in the chosen page to one ANSI string; ASCII and UTF-16
/// strings are left as they are. Returns None when nothing was to decode,
/// else whether the page defined every byte.
pub(super) fn decode_name(n: &mut Name, cp: u16) -> Option<bool> {
    if n.encoding != "ansi" {
        return None;
    }
    n.codepage = Some(cp);
    n.codepage_text = decode(&unhex(&n.raw_hex), cp).ok();
    Some(n.codepage_text.is_some())
}

/// Applies the examiner's code page to every ANSI string of a reading:
/// shell item names, LinkInfo strings, network names and StringData.
/// Bytes and the fields read without a code page stay unchanged. Refuses
/// a page outside `SUPPORTED`.
pub fn apply(info: &mut Info, cp: u16) -> Result<(), String> {
    let page = name(cp).ok_or_else(|| {
        format!(
            "code page {cp} unsupported; available: {}",
            SUPPORTED.map(|c| c.to_string()).join(", ")
        )
    })?;
    let mut results = Vec::new();
    let mut undefined_at = Vec::new();
    let mut each = |what: String, n: &mut Option<Name>| {
        if let Some(n) = n
            && let Some(ok) = decode_name(n, cp)
        {
            results.push(ok);
            if !ok {
                undefined_at.push(what);
            }
        }
    };
    if let Some(l) = &mut info.target_id_list {
        for it in &mut l.items {
            each(
                format!("IDList [{}] volume name", it.index),
                &mut it.volume_name,
            );
            each(format!("IDList [{}] name", it.index), &mut it.primary_name);
        }
    }
    if let Some(l) = &mut info.link_info {
        if let Some(v) = &mut l.volume {
            each("VolumeLabel".into(), &mut v.label);
        }
        each("LocalBasePath".into(), &mut l.local_base_path);
        each("CommonPathSuffix".into(), &mut l.common_path_suffix);
        if let Some(n) = &mut l.network {
            each("NetName".into(), &mut n.net_name);
            each("DeviceName".into(), &mut n.device_name);
        }
    }
    if let Some(e) = &mut info.extra_data {
        for (what, n) in super::extradata::ansi_names(e) {
            let mut slot = Some(std::mem::replace(n, super::idlist::name(&[], false)));
            each(what, &mut slot);
            *n = slot.expect("name kept");
        }
    }
    if let Some(s) = &mut info.string_data {
        for it in &mut s.items {
            if it.encoding != "ansi" {
                continue;
            }
            it.codepage = Some(cp);
            it.codepage_text = decode(&unhex(&it.raw_hex), cp).ok();
            results.push(it.codepage_text.is_some());
            if it.codepage_text.is_none() {
                undefined_at.push(format!("StringData {}", it.field));
            }
        }
    }
    for what in &undefined_at {
        info.findings.push(super::idlist::info(
            "codepage_undefined_byte",
            format!(
                "{what}: byte with no character in code page {cp}; text not given, bytes kept (the page may not be that of the writing system)"
            ),
        ));
    }
    info.codepage = Some(CodePage {
        number: cp,
        name: page,
        origin: "chosen by the examiner (--codepage), not determined from the file",
        table: match cp {
            1250 => "unicode.org MICSFT/WINDOWS/CP1250.TXT 2.01",
            _ => "unicode.org MICSFT/WINDOWS/CP1252.TXT 2.01",
        },
        decoded: results.iter().filter(|&&ok| ok).count(),
        undefined: undefined_at.len(),
    });
    info.target_paths = super::paths::build(info);
    Ok(())
}

/// Bytes 0x80–0xFF of code page 1250.
const CP1250_HIGH: [u16; 128] = [
    0x20ac, 0x0000, 0x201a, 0x0000, 0x201e, 0x2026, 0x2020, 0x2021, 0x0000, 0x2030, 0x0160, 0x2039,
    0x015a, 0x0164, 0x017d, 0x0179, 0x0000, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
    0x0000, 0x2122, 0x0161, 0x203a, 0x015b, 0x0165, 0x017e, 0x017a, 0x00a0, 0x02c7, 0x02d8, 0x0141,
    0x00a4, 0x0104, 0x00a6, 0x00a7, 0x00a8, 0x00a9, 0x015e, 0x00ab, 0x00ac, 0x00ad, 0x00ae, 0x017b,
    0x00b0, 0x00b1, 0x02db, 0x0142, 0x00b4, 0x00b5, 0x00b6, 0x00b7, 0x00b8, 0x0105, 0x015f, 0x00bb,
    0x013d, 0x02dd, 0x013e, 0x017c, 0x0154, 0x00c1, 0x00c2, 0x0102, 0x00c4, 0x0139, 0x0106, 0x00c7,
    0x010c, 0x00c9, 0x0118, 0x00cb, 0x011a, 0x00cd, 0x00ce, 0x010e, 0x0110, 0x0143, 0x0147, 0x00d3,
    0x00d4, 0x0150, 0x00d6, 0x00d7, 0x0158, 0x016e, 0x00da, 0x0170, 0x00dc, 0x00dd, 0x0162, 0x00df,
    0x0155, 0x00e1, 0x00e2, 0x0103, 0x00e4, 0x013a, 0x0107, 0x00e7, 0x010d, 0x00e9, 0x0119, 0x00eb,
    0x011b, 0x00ed, 0x00ee, 0x010f, 0x0111, 0x0144, 0x0148, 0x00f3, 0x00f4, 0x0151, 0x00f6, 0x00f7,
    0x0159, 0x016f, 0x00fa, 0x0171, 0x00fc, 0x00fd, 0x0163, 0x02d9,
];

/// Bytes 0x80–0xFF of code page 1252.
const CP1252_HIGH: [u16; 128] = [
    0x20ac, 0x0000, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021, 0x02c6, 0x2030, 0x0160, 0x2039,
    0x0152, 0x0000, 0x017d, 0x0000, 0x0000, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
    0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0x0000, 0x017e, 0x0178, 0x00a0, 0x00a1, 0x00a2, 0x00a3,
    0x00a4, 0x00a5, 0x00a6, 0x00a7, 0x00a8, 0x00a9, 0x00aa, 0x00ab, 0x00ac, 0x00ad, 0x00ae, 0x00af,
    0x00b0, 0x00b1, 0x00b2, 0x00b3, 0x00b4, 0x00b5, 0x00b6, 0x00b7, 0x00b8, 0x00b9, 0x00ba, 0x00bb,
    0x00bc, 0x00bd, 0x00be, 0x00bf, 0x00c0, 0x00c1, 0x00c2, 0x00c3, 0x00c4, 0x00c5, 0x00c6, 0x00c7,
    0x00c8, 0x00c9, 0x00ca, 0x00cb, 0x00cc, 0x00cd, 0x00ce, 0x00cf, 0x00d0, 0x00d1, 0x00d2, 0x00d3,
    0x00d4, 0x00d5, 0x00d6, 0x00d7, 0x00d8, 0x00d9, 0x00da, 0x00db, 0x00dc, 0x00dd, 0x00de, 0x00df,
    0x00e0, 0x00e1, 0x00e2, 0x00e3, 0x00e4, 0x00e5, 0x00e6, 0x00e7, 0x00e8, 0x00e9, 0x00ea, 0x00eb,
    0x00ec, 0x00ed, 0x00ee, 0x00ef, 0x00f0, 0x00f1, 0x00f2, 0x00f3, 0x00f4, 0x00f5, 0x00f6, 0x00f7,
    0x00f8, 0x00f9, 0x00fa, 0x00fb, 0x00fc, 0x00fd, 0x00fe, 0x00ff,
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lnk::header::{HAS_LINK_INFO, IS_UNICODE, LinkFile, parse, tests::header};
    use crate::lnk::linkinfo::tests::local;
    use crate::lnk::strings::tests::{ansi, string};

    /// "Zażółć gęślą jaźń" as Windows-1250 bytes.
    const PL_1250: &[u8] = b"Za\xbf\xf3\xb3\xe6 g\xea\x9cl\xb9 ja\x9f\xf1";

    fn run(b: &[u8]) -> Info {
        parse(b, "t.lnk".into(), "00".into(), LinkFile::unknown()).unwrap()
    }

    #[test]
    fn tables_match_the_mapping_files() {
        for cp in SUPPORTED {
            let all: Vec<u8> = (0..=0x7f).collect();
            assert_eq!(decode(&all, cp).unwrap().as_bytes(), &all[..]);
            let undefined: Vec<u8> = (0x80..=0xff)
                .filter(|&b| decode(&[b], cp).is_err())
                .collect();
            let expected: &[u8] = match cp {
                1250 => &[0x81, 0x83, 0x88, 0x90, 0x98],
                _ => &[0x81, 0x8d, 0x8f, 0x90, 0x9d],
            };
            assert_eq!(undefined, expected, "{cp}");
        }
        assert_eq!(decode(b"\xa5\xb9\x8c\x9c\xa3\xb3", 1250).unwrap(), "ĄąŚśŁł");
        assert_eq!(decode(b"\x80\xe9\xdf\x9e", 1252).unwrap(), "€éßž");
        assert_eq!(decode(b"a\x81", 1250), Err(Some(1)));
        assert_eq!(decode(b"a", 1251), Err(None));
    }

    #[test]
    fn polish_ansi_string_data_keeps_bytes_and_page() {
        let mut tail = ansi(PL_1250);
        tail.extend([0, 0, 0, 0]);
        let b = header(0x4, &tail);
        let mut i = run(&b);
        assert_eq!(i.string_data.as_ref().unwrap().items[0].text, None);
        assert_eq!(i.codepage, None);
        apply(&mut i, 1250).unwrap();
        let it = &i.string_data.as_ref().unwrap().items[0];
        assert_eq!(it.codepage_text.as_deref(), Some("Zażółć gęślą jaźń"));
        assert_eq!(it.codepage, Some(1250));
        assert_eq!(it.text, None, "text bez strony zostaje pusty");
        assert_eq!(it.raw_hex, "5A61BFF3B3E62067EA9C6CB9206A619FF1");
        let cp = i.codepage.as_ref().unwrap();
        assert_eq!((cp.number, cp.decoded, cp.undefined), (1250, 1, 0));
        assert!(cp.origin.contains("chosen by the examiner"));
        // The same bytes in 1252 give other text, marked with that page.
        let mut j = run(&b);
        apply(&mut j, 1252).unwrap();
        let it = &j.string_data.as_ref().unwrap().items[0];
        assert_eq!(it.codepage_text.as_deref(), Some("Za¿ó³æ gêœl¹ jaŸñ"));
        assert_eq!(it.codepage, Some(1252));
        // Unicode and ASCII strings are not touched.
        let mut u = run(&header(IS_UNICODE | 0x4, &string("Zażółć", true)));
        apply(&mut u, 1250).unwrap();
        let it = &u.string_data.as_ref().unwrap().items[0];
        assert_eq!((it.codepage, it.codepage_text.as_deref()), (None, None));
        assert_eq!(it.text.as_deref(), Some("Zażółć"));
        assert_eq!(u.codepage.as_ref().unwrap().decoded, 0);
    }

    #[test]
    fn undefined_byte_and_unsupported_page() {
        // 0x98 has no character in 1250 (it is a tilde in 1252).
        let b = header(0x4, &ansi(b"x\x98y"));
        let mut i = run(&b);
        apply(&mut i, 1250).unwrap();
        let it = &i.string_data.as_ref().unwrap().items[0];
        assert_eq!(
            (it.codepage, it.codepage_text.as_deref()),
            (Some(1250), None)
        );
        assert!(
            i.findings
                .iter()
                .any(|f| f.code == "codepage_undefined_byte"
                    && f.text.contains("StringData NAME_STRING"))
        );
        assert_eq!(i.codepage.as_ref().unwrap().undefined, 1);
        let mut j = run(&b);
        apply(&mut j, 1252).unwrap();
        assert_eq!(
            j.string_data.as_ref().unwrap().items[0]
                .codepage_text
                .as_deref(),
            Some("x˜y")
        );
        let e = apply(&mut run(&b), 866).unwrap_err();
        assert!(e.contains("866 unsupported; available: 1250, 1252"), "{e}");
    }

    #[test]
    fn link_info_names_get_the_page() {
        let mut li = local("C:\\Zaz\\", "x.txt", None, "Dysk");
        let at = li.windows(3).position(|w| w == b"Zaz").unwrap();
        li[at + 2] = 0xbf;
        li.extend([0, 0, 0, 0]);
        let mut i = run(&header(HAS_LINK_INFO, &li));
        let l = i.link_info.as_ref().unwrap();
        assert_eq!(l.local_base_path.as_ref().unwrap().text, None);
        apply(&mut i, 1250).unwrap();
        let n = i
            .link_info
            .as_ref()
            .unwrap()
            .local_base_path
            .as_ref()
            .unwrap();
        assert_eq!(n.codepage_text.as_deref(), Some("C:\\Zaż\\"));
        assert_eq!(n.raw_hex, "433A5C5A61BF5C");
        assert_eq!(i.codepage.as_ref().unwrap().decoded, 1);
    }
}
