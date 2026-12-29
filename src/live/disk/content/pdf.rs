//! Facts of a PDF document: its information, active content and links.
use super::facts::Facts;
use super::read::{eight, find};
use super::xml;
use crate::live::inflate::unzlib;
use std::collections::{BTreeMap, BTreeSet};

const DOCUMENT: &str = "Document";
const ACTIVE: &str = "Active content";

const UNPACKED: usize = 16 << 20;
const TOTAL: usize = 256 << 20;
const MAX_LINKS: usize = 1_000;

const NAMES: [(&str, &str); 11] = [
    ("JavaScript", "JavaScript"),
    ("JS", "Script code"),
    ("OpenAction", "Action when opened"),
    ("AA", "Automatic actions"),
    ("Launch", "Starts a program"),
    ("EmbeddedFile", "Embedded files"),
    ("RichMedia", "Rich media"),
    ("SubmitForm", "Sends a form"),
    ("GoToR", "Opens another document"),
    ("AcroForm", "Form"),
    ("XFA", "XFA form"),
];

fn delimiter(c: u8) -> bool {
    c.is_ascii_whitespace() || c == 0 || b"()<>[]{}/%".contains(&c)
}

/// The name at `at`, after its slash, and where it ends. "#4a" is a letter.
fn name(b: &[u8], at: usize) -> (String, usize) {
    let end = b[at..]
        .iter()
        .position(|&c| delimiter(c))
        .map_or(b.len(), |n| at + n);
    let (mut out, mut i) = (Vec::new(), at);
    while i < end {
        let code = (b[i] == b'#')
            .then(|| std::str::from_utf8(b.get(i + 1..i + 3)?).ok())
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(code.unwrap_or(b[i]));
        i += if code.is_some() { 3 } else { 1 };
    }
    (String::from_utf8_lossy(&out).into_owned(), end)
}

fn skip(b: &[u8], mut at: usize) -> usize {
    while b
        .get(at)
        .is_some_and(|c| c.is_ascii_whitespace() || *c == 0)
    {
        at += 1;
    }
    at
}

fn number(b: &[u8], at: usize) -> Option<(u32, usize)> {
    let at = skip(b, at);
    let end = at + b[at..].iter().take_while(|c| c.is_ascii_digit()).count();
    let v = std::str::from_utf8(&b[at..end]).ok()?.parse().ok()?;
    Some((v, end))
}

/// A string in parentheses or in hexadecimal digits, and where it ends.
fn string(b: &[u8], at: usize) -> Option<(String, usize)> {
    let mut out = Vec::new();
    let mut i = at + 1;
    match b.get(at)? {
        b'(' => {
            let mut depth = 1;
            loop {
                let c = *b.get(i)?;
                i += 1;
                match c {
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    b'\\' => {
                        let e = *b.get(i)?;
                        i += 1;
                        match e {
                            b'n' => out.push(b'\n'),
                            b'r' => out.push(b'\r'),
                            b't' => out.push(b'\t'),
                            b'b' | b'f' => {}
                            b'\r' if b.get(i) == Some(&b'\n') => i += 1,
                            b'\r' | b'\n' => {}
                            b'0'..=b'7' => {
                                let mut v = u32::from(e - b'0');
                                for _ in 0..2 {
                                    let Some(d @ b'0'..=b'7') = b.get(i) else {
                                        break;
                                    };
                                    v = v * 8 + u32::from(d - b'0');
                                    i += 1;
                                }
                                out.push(v as u8);
                            }
                            e => out.push(e),
                        }
                        continue;
                    }
                    _ => {}
                }
                out.push(c);
            }
        }
        b'<' if b.get(i) != Some(&b'<') => {
            let mut digits = Vec::new();
            loop {
                let c = *b.get(i)?;
                i += 1;
                if c == b'>' {
                    break;
                }
                digits.extend(char::from(c).to_digit(16));
            }
            if digits.len() % 2 == 1 {
                digits.push(0);
            }
            out.extend(digits.chunks(2).map(|d| (d[0] * 16 + d[1]) as u8));
        }
        _ => return None,
    }
    let text = match out.as_slice() {
        [0xfe, 0xff, rest @ ..] => {
            let units: Vec<u16> = rest
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        [0xff, 0xfe, rest @ ..] => super::read::wide(rest),
        [0xef, 0xbb, 0xbf, rest @ ..] => eight(rest, 1252),
        rest => eight(rest, 1252),
    };
    Some((text, i))
}

/// "D:20260102030405+01'00'" as "2026-01-02 03:04:05 +01:00".
fn date(text: &str) -> Option<String> {
    let t = text.strip_prefix("D:").unwrap_or(text);
    let digits = t.bytes().take_while(u8::is_ascii_digit).count();
    if digits < 8 {
        return None;
    }
    let mut out = format!("{}-{}-{}", &t[..4], &t[4..6], &t[6..8]);
    if digits >= 14 {
        out += &format!(" {}:{}:{}", &t[8..10], &t[10..12], &t[12..14]);
        let zone = t[digits.min(14)..].replace('\'', "");
        match (zone.as_bytes().first(), zone.len()) {
            (Some(b'Z'), _) => out += " UTC",
            (Some(b'+' | b'-'), 5) if zone.is_ascii() => {
                out += &format!(" {}:{}", &zone[..3], &zone[3..]);
            }
            _ => {}
        }
    }
    Some(out)
}

/// The dictionary parts of the file, without the data of the streams.
struct Parts {
    outside: Vec<u8>,
    /// Objects of the object streams, by their number.
    packed: BTreeMap<u32, Vec<u8>>,
    metadata: Option<Vec<u8>>,
    failed: usize,
}

fn after(b: &[u8], key: &[u8]) -> Option<(u32, usize)> {
    number(b, find(b, key)? + key.len())
}

fn parts(data: &[u8]) -> Parts {
    let mut p = Parts {
        outside: Vec::new(),
        packed: BTreeMap::new(),
        metadata: None,
        failed: 0,
    };
    let (mut at, mut left) = (0, TOTAL);
    while let Some(n) = find(&data[at..], b"stream") {
        let word = at + n;
        let body = word + 6;
        p.outside.extend(&data[at..word]);
        p.outside.push(b' ');
        let dictionary = data[at..word].trim_ascii_end();
        at = body;
        if !dictionary.ends_with(b">>") {
            continue;
        }
        let start = dictionary
            .windows(4)
            .rposition(|w| w == b" obj")
            .unwrap_or(0);
        let dictionary = &dictionary[start..];
        let from = match data.get(body..body + 2) {
            Some(b"\r\n") => body + 2,
            _ => (body + 1).min(data.len()),
        };
        let Some(len) = find(&data[from..], b"endstream") else {
            break;
        };
        let raw = &data[from..from + len];
        at = from + len + 9;
        let holds = |key: &[u8]| find(dictionary, key).is_some();
        let objects = holds(b"/ObjStm");
        let xmp = holds(b"/Metadata") && holds(b"/XML");
        if !objects && !xmp {
            continue;
        }
        let limit = left.min(UNPACKED);
        let plain = if holds(b"/FlateDecode") {
            unzlib(raw, limit)
        } else if holds(b"/Filter") {
            None
        } else {
            Some(raw.to_vec())
        };
        let Some(plain) = plain else {
            p.failed += 1;
            continue;
        };
        left -= plain.len().min(left);
        if xmp {
            p.metadata = Some(plain);
            continue;
        }
        let (Some((count, _)), Some((first, _))) =
            (after(dictionary, b"/N "), after(dictionary, b"/First"))
        else {
            p.failed += 1;
            continue;
        };
        let mut list = Vec::new();
        let mut i = 0;
        for _ in 0..count.min(100_000) {
            let Some((id, next)) = number(&plain, i) else {
                break;
            };
            let Some((offset, next)) = number(&plain, next) else {
                break;
            };
            list.push((id, first as usize + offset as usize));
            i = next;
        }
        for (n, (id, from)) in list.iter().enumerate() {
            let to = list.get(n + 1).map_or(plain.len(), |e| e.1);
            if let Some(object) = plain.get(*from..to) {
                p.packed.insert(*id, object.to_vec());
            }
        }
    }
    p.outside.extend(&data[at.min(data.len())..]);
    p
}

/// The newest object with this number.
fn object(p: &Parts, id: u32) -> Option<&[u8]> {
    let head = format!("{id} ");
    let b = &p.outside;
    let mut end = b.len();
    while let Some(at) = b[..end]
        .windows(head.len())
        .rposition(|w| w == head.as_bytes())
    {
        end = at + head.len() - 1;
        let whole = at == 0 || !b[at - 1].is_ascii_digit();
        if whole
            && let Some((_, next)) = number(b, at + head.len())
            && let next = skip(b, next)
            && b[next..].starts_with(b"obj")
        {
            let rest = &b[next + 3..];
            let len = find(rest, b"endobj").unwrap_or(rest.len());
            return Some(&rest[..len]);
        }
    }
    p.packed.get(&id).map(Vec::as_slice)
}

fn information(b: &[u8], f: &mut Facts) {
    let mut at = 0;
    while let Some(n) = b[at..].iter().position(|&c| c == b'/') {
        let (key, end) = name(b, at + n + 1);
        at = skip(b, end);
        let Some((text, end)) = string(b, at) else {
            continue;
        };
        at = end;
        let title = match key.as_str() {
            "CreationDate" => "Created",
            "ModDate" => "Modified",
            "Creator" => "Application",
            "Producer" => "PDF made by",
            k => k,
        };
        let time = key.ends_with("Date").then(|| date(&text)).flatten();
        f.add(DOCUMENT, title, time.unwrap_or(text));
    }
}

pub fn read(data: &[u8], f: &mut Facts) {
    if let Some(at) = find(&data[..data.len().min(1024)], b"%PDF-") {
        let version = data[at + 5..]
            .iter()
            .take(8)
            .take_while(|c| !delimiter(**c));
        f.add(
            DOCUMENT,
            "PDF version",
            version.map(|c| char::from(*c)).collect::<String>(),
        );
        if at > 0 {
            f.add(
                DOCUMENT,
                "Data before the document",
                super::facts::bytes(at as u64),
            );
        }
    }
    let p = parts(data);
    let ends = p.outside.windows(5).filter(|w| w == b"%%EOF").count();
    f.add(DOCUMENT, "Saved versions", ends.to_string());
    if p.failed > 0 {
        f.fail(
            ACTIVE,
            format!("{} packed parts could not be read", p.failed),
        );
    }

    let (mut encrypted, mut info) = (false, None);
    let mut counts = [0u32; NAMES.len()];
    let mut links = BTreeSet::new();
    for b in std::iter::once(&p.outside).chain(p.packed.values()) {
        let mut at = 0;
        while let Some(n) = b[at..].iter().position(|&c| c == b'/') {
            let (key, end) = name(b, at + n + 1);
            at = end;
            if let Some(i) = NAMES.iter().position(|(n, _)| *n == key) {
                counts[i] += 1;
            }
            match key.as_str() {
                "Encrypt" => encrypted = true,
                "Info" => info = number(b, end).map(|n| n.0).or(info),
                "URI" => {
                    if let Some((text, end)) = string(b, skip(b, end)) {
                        at = end;
                        links.insert(text);
                    }
                }
                _ => {}
            }
        }
    }
    if encrypted {
        f.add(
            DOCUMENT,
            "Encrypted",
            "Yes, the document information and the links are not readable",
        );
    } else {
        if let Some(b) = info.and_then(|id| object(&p, id)) {
            information(b, f);
        }
        if let Some(xmp) = &p.metadata {
            packet(xmp, f);
        }
    }
    for (count, (_, title)) in counts.iter().zip(NAMES) {
        if *count > 0 {
            f.add(ACTIVE, title, count.to_string());
        }
    }
    if !encrypted {
        for link in links.iter().take(MAX_LINKS) {
            f.add("Links", "Address", link);
        }
        f.left += links.len().saturating_sub(MAX_LINKS);
    }
}

/// An XMP packet, the same in documents and in pictures.
pub fn packet(xmp: &[u8], f: &mut Facts) {
    let end = xmp.iter().rposition(|&c| c == b'>').map_or(0, |n| n + 1);
    let done = xml::read(&xmp[..end], |i| match i.attribute {
        Some(a) if a.starts_with("xml") || a.starts_with("rdf:") || a.starts_with("x:") => {}
        Some(a) => f.add("XMP", a.rsplit(':').next().unwrap_or(a), i.value),
        None => f.add("XMP", i.element, i.value),
    });
    if let Err(e) = done {
        f.fail("XMP", e);
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub fn sample() -> Vec<u8> {
        let mut b = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction << /S /J#61vaScript /JS (app.alert\\(1\\)) >> >>\nendobj\n".to_vec();
        b.extend(b"2 0 obj << /Author (Old) >> endobj\n12 0 obj << /Author (Not this) >> endobj\n");
        b.extend(b"3 0 obj << /Length 9 >>\nstream\n/Launch x\nendstream endobj\n");
        b.extend(b"4 0 obj << /Type /ObjStm /N 1 /First 4 >>\nstream\n9 0 << /S /URI /URI (http://example.test/a) >>\nendstream endobj\n");
        b.extend(b"2 0 obj << /Author <FEFF004C0061006201420020> /Creator (Lab \\(x\\) \\101) /CreationDate (D:20260102030405+01'00') >> endobj\n");
        b.extend(b"5 0 obj << /Type /Metadata /Subtype /XML >>\nstream\r\n<x:xmpmeta xmlns:x='a'><rdf:Description xmp:CreatorTool='Tool'/></x:xmpmeta><?xpacket end='w'?>\nendstream endobj\n");
        b.extend(b"trailer << /Info 2 0 R >>\n%%EOF\n");
        b
    }

    #[test]
    fn a_document_gives_its_newest_information_and_active_content() {
        let mut f = Facts::default();
        read(&sample(), &mut f);
        assert!(f.failed.is_empty(), "{:?}", f.failed);
        for (name, value) in [
            ("PDF version", "1.7"),
            ("Saved versions", "1"),
            ("Author", "Labł"),
            ("Application", "Lab (x) A"),
            ("Created", "2026-01-02 03:04:05 +01:00"),
            ("JavaScript", "1"),
            ("Script code", "1"),
            ("Action when opened", "1"),
            ("Address", "http://example.test/a"),
            ("CreatorTool", "Tool"),
        ] {
            assert_eq!(f.get(&[name]), Some(value), "{name}");
        }
        assert_eq!(
            f.get(&["Starts a program"]),
            None,
            "names in data do not count"
        );
    }

    #[test]
    fn an_encrypted_and_a_damaged_document() {
        let mut b = sample();
        b.extend(b"trailer << /Info 2 0 R /Encrypt 7 0 R >>");
        let mut f = Facts::default();
        read(&b, &mut f);
        assert!(f.get(&["Encrypted"]).is_some());
        assert_eq!(f.get(&["Author"]), None);
        let good = sample();
        for at in 0..good.len() {
            for v in [0, 0xff, b'(', b'<', b'9'] {
                let mut bad = good.clone();
                bad[at] = v;
                read(&bad, &mut Facts::default());
            }
            read(&good[..at], &mut Facts::default());
        }
    }
}
