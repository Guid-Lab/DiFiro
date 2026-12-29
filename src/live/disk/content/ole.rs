//! Facts of a compound file: the property sets, macros and encryption.
//! [MS-OLEPS] 2.21, [MS-CFB].
use super::facts::{Facts, bytes};
use super::read::{eight, u16, u32, u64, wide};
use crate::jumplist::cfb;

const DOCUMENT: &str = "Document";
const CONTENT: &str = "Content";
const MACROS: &str = "Macros";

const SUMMARY: [u8; 16] = [
    0xe0, 0x85, 0x9f, 0xf2, 0xf9, 0x4f, 0x68, 0x10, 0xab, 0x91, 0x08, 0x00, 0x2b, 0x27, 0xb3, 0xd9,
];
const DETAILS: [u8; 16] = [
    0x02, 0xd5, 0xcd, 0xd5, 0x9c, 0x2e, 0x1b, 0x10, 0x93, 0x97, 0x08, 0x00, 0x2b, 0x2c, 0xf9, 0xae,
];
const OWN: [u8; 16] = [
    0x05, 0xd5, 0xcd, 0xd5, 0x9c, 0x2e, 0x1b, 0x10, 0x93, 0x97, 0x08, 0x00, 0x2b, 0x2c, 0xf9, 0xae,
];

fn summary(id: u32) -> Option<&'static str> {
    Some(match id {
        2 => "Title",
        3 => "Subject",
        4 => "Author",
        5 => "Keywords",
        6 => "Comments",
        7 => "Template",
        8 => "Last saved by",
        9 => "Revision",
        10 => "Editing time",
        11 => "Printed",
        12 => "Created",
        13 => "Modified",
        14 => "Pages",
        15 => "Words",
        16 => "Characters",
        18 => "Application",
        19 => "Security",
        _ => return None,
    })
}

fn details(id: u32) -> Option<&'static str> {
    Some(match id {
        2 => "Category",
        3 => "Presentation format",
        5 => "Lines",
        6 => "Paragraphs",
        7 => "Slides",
        8 => "Notes",
        9 => "Hidden slides",
        14 => "Manager",
        15 => "Company",
        23 => "Application version",
        26 => "Content type",
        27 => "Content status",
        28 => "Language",
        29 => "Document version",
        _ => return None,
    })
}

/// "1 h 05 min".
fn duration(ticks: u64) -> String {
    let minutes = ticks / 600_000_000;
    match minutes / 60 {
        0 => format!("{minutes} min"),
        h => format!("{h} h {:02} min", minutes % 60),
    }
}

fn value(b: &[u8], page: u16, name: &str) -> Option<String> {
    let len = |unit: usize| {
        let n = (u32(b, 4)? as usize).checked_mul(unit)?;
        b.get(8..8usize.checked_add(n)?)
    };
    Some(match u32(b, 0)? & 0xffff {
        2 => (u16(b, 4)? as i16).to_string(),
        3 | 22 => (u32(b, 4)? as i32).to_string(),
        19 | 23 => u32(b, 4)?.to_string(),
        5 => f64::from_bits(u64(b, 4)?).to_string(),
        11 => if u16(b, 4)? == 0 { "No" } else { "Yes" }.into(),
        30 if page == 1200 => wide(len(1)?),
        30 => {
            let text = len(1)?;
            let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
            eight(&text[..end], page)
        }
        31 => wide(len(2)?),
        64 => match u64(b, 4)? {
            0 => return None,
            t if name == "Editing time" => duration(t),
            t => crate::original::utc(t),
        },
        _ => return None,
    })
}

/// All sets of one stream. None when the stream is not well formed.
pub fn properties(b: &[u8], f: &mut Facts) -> Option<()> {
    if u16(b, 0)? != 0xfffe {
        return None;
    }
    for n in 0..(u32(b, 24)? as usize).min(8) {
        let format: [u8; 16] = b.get(28 + n * 20..44 + n * 20)?.try_into().ok()?;
        let set = b.get(u32(b, 44 + n * 20)? as usize..)?;
        let count = (u32(set, 4)? as usize).min(1_000);
        let list: Vec<(u32, &[u8])> = (0..count)
            .filter_map(|i| {
                let at = u32(set, 12 + i * 8)? as usize;
                Some((u32(set, 8 + i * 8)?, set.get(at..)?))
            })
            .collect();
        let page = list
            .iter()
            .find(|p| p.0 == 1)
            .and_then(|p| u16(p.1, 4))
            .unwrap_or(1252);
        let names = match list.iter().find(|p| p.0 == 0) {
            Some((_, data)) if format == OWN => dictionary(data, page).unwrap_or_default(),
            _ => Vec::new(),
        };
        for (id, data) in &list {
            let name = match format {
                SUMMARY => summary(*id).map(str::to_owned),
                DETAILS => details(*id).map(str::to_owned),
                OWN => names.iter().find(|n| n.0 == *id).map(|n| n.1.clone()),
                _ => None,
            };
            let Some(name) = name else { continue };
            let mut text = value(data, page, &name);
            if name == "Application version" {
                let version = text.as_ref().and_then(|t| t.parse::<u32>().ok());
                text = version.map(|v| format!("{}.{}", v >> 16, v & 0xffff));
            }
            let group = if format == OWN {
                "Own properties"
            } else {
                DOCUMENT
            };
            f.some(group, &name, text);
        }
    }
    Some(())
}

fn dictionary(b: &[u8], page: u16) -> Option<Vec<(u32, String)>> {
    let mut out = Vec::new();
    let mut at = 4;
    for _ in 0..u32(b, 0)?.min(1_000) {
        let (id, len) = (u32(b, at)?, u32(b, at + 4)? as usize);
        at += 8;
        let size = if page == 1200 {
            len.checked_mul(2)?
        } else {
            len
        };
        let raw = b.get(at..at.checked_add(size)?)?;
        let name = if page == 1200 {
            wide(raw)
        } else {
            eight(raw, page)
        };
        out.push((id, name.trim_end_matches('\0').to_owned()));
        at += if page == 1200 {
            size.next_multiple_of(4)
        } else {
            size
        };
    }
    Some(out)
}

pub fn read(data: &[u8], f: &mut Facts) {
    let parsed = match cfb::parse(data, String::new(), String::new()) {
        Ok(p) => p,
        Err(e) => return f.fail(CONTENT, e),
    };
    let entries = &parsed.container.entries;
    let used = || entries.iter().filter(|e| e.path.is_some());
    let has = |name: &str| used().any(|e| e.name.eq_ignore_ascii_case(name));
    let kind = [
        ("WordDocument", "Word document"),
        ("Workbook", "Excel workbook"),
        ("Book", "Excel workbook, 5.0 or 95"),
        ("PowerPoint Document", "PowerPoint presentation"),
        ("__properties_version1.0", "Outlook message"),
        ("VisioDocument", "Visio drawing"),
        (
            "EncryptedPackage",
            "Office document, encrypted with a password",
        ),
        ("DestList", "Jump list"),
        ("Quill", "Publisher document"),
    ];
    let name = kind.iter().find(|(s, _)| has(s)).map(|(_, n)| *n);
    f.some(CONTENT, "Kind", name);
    if let Some(root) = entries.first() {
        f.some(CONTENT, "Created (container)", root.created.utc.as_ref());
        f.some(CONTENT, "Modified (container)", root.modified.utc.as_ref());
    }
    let mut streams = 0;
    for e in used().filter(|e| e.object_type == "stream") {
        streams += 1;
        if e.name.ends_with("SummaryInformation") && e.name.starts_with('\u{5}') {
            let done = parsed.stream(data, e.id).and_then(|s| properties(&s, f));
            if done.is_none() {
                f.fail(DOCUMENT, "the properties are damaged");
            }
        }
    }
    f.add(CONTENT, "Streams", streams.to_string());
    let path = |e: &cfb::Entry| e.path.clone().unwrap_or_default();
    // The project of the macros always has the storage "VBA" with "dir".
    let macros = |p: &str| {
        p.rsplit('/')
            .nth(1)
            .is_some_and(|s| s.eq_ignore_ascii_case("VBA"))
    };
    for e in used().filter(|e| e.object_type == "stream" && macros(&path(e))) {
        let own = ["dir", "_VBA_PROJECT"]
            .iter()
            .any(|n| e.name.eq_ignore_ascii_case(n));
        if !own && !e.name.starts_with("__SRP_") {
            f.add(MACROS, "Module", format!("{}, {}", path(e), bytes(e.size)));
        }
    }
    for e in used() {
        let name = e.name.trim_start_matches('\u{1}');
        if ["Ole10Native", "Package"].contains(&name) {
            f.add(
                CONTENT,
                "Embedded object",
                format!("{}, {}", path(e), bytes(e.size)),
            );
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub fn set(format: [u8; 16], values: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let d = |v: usize| (v as u32).to_le_bytes();
        let mut b = vec![0xfe, 0xff, 0, 0, 0, 0, 0, 0];
        b.extend([0; 16]);
        b.extend(d(1));
        b.extend(format);
        b.extend(d(48));
        let mut data = Vec::new();
        let mut list = Vec::new();
        for (id, v) in values {
            list.extend(d(*id as usize));
            list.extend(d(8 + values.len() * 8 + data.len()));
            data.extend(v);
            data.resize(data.len().next_multiple_of(4), 0);
        }
        b.extend(d(8 + list.len() + data.len()));
        b.extend(d(values.len()));
        b.extend(list);
        b.extend(data);
        b
    }
    fn typed(kind: u32, data: &[u8]) -> Vec<u8> {
        [&kind.to_le_bytes()[..], data].concat()
    }
    fn string(text: &[u8]) -> Vec<u8> {
        typed(30, &[&(text.len() as u32).to_le_bytes()[..], text].concat())
    }

    pub fn sample() -> Vec<u8> {
        let time = 133_000_000_000_000_000u64.to_le_bytes();
        let info = set(
            SUMMARY,
            &[
                (1, typed(2, &1250u16.to_le_bytes())),
                (4, string(b"Za\xbf\xf3\xb3\xe6\0")),
                (8, string(b"Lab\0")),
                (10, typed(64, &(65 * 600_000_000u64).to_le_bytes())),
                (12, typed(64, &time)),
            ],
        );
        let stream = |name, data| cfb::build::Stream { name, data };
        cfb::build::file(
            3,
            &[
                stream("WordDocument", vec![1; 5000]),
                stream("\u{5}SummaryInformation", info),
            ],
        )
    }

    #[test]
    fn a_document_gives_its_properties_in_its_code_page() {
        let mut f = Facts::default();
        read(&sample(), &mut f);
        assert!(f.failed.is_empty(), "{:?}", f.failed);
        assert_eq!(f.get(&["Kind"]), Some("Word document"));
        assert_eq!(f.get(&["Author"]), Some("Zażółć"));
        assert_eq!(f.get(&["Last saved by"]), Some("Lab"));
        assert_eq!(f.get(&["Editing time"]), Some("1 h 05 min"));
        assert!(f.get(&["Created"]).unwrap().starts_with("2022-06-18 "));
    }

    #[test]
    fn own_properties_use_the_dictionary() {
        let mut names = 1u32.to_le_bytes().to_vec();
        names.extend([2, 0, 0, 0, 5, 0, 0, 0]);
        names.extend(b"Case\0");
        let b = set(
            OWN,
            &[(0, names), (1, typed(2, &[0xe4, 4])), (2, string(b"42\0"))],
        );
        let mut f = Facts::default();
        properties(&b, &mut f).unwrap();
        assert_eq!(f.get(&["Case"]), Some("42"));
        for at in 0..b.len() {
            let mut bad = b.clone();
            bad[at] = 0xff;
            properties(&bad, &mut Facts::default());
            properties(&b[..at], &mut Facts::default());
        }
    }
}
