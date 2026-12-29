//! Search for text or bytes in the content of files.
use super::source::{Source, secret};
use super::{ascii, facts, failures, name, offset, pairs};
use crate::grid::spec::{self, Spec};
use crate::live::file;
use crate::live::page::{Tab, tab};
use crate::live::reading::{MAX_ROWS, Reading};
use crate::{Error, Result};
use serde_json::{Value, json};
use std::path::Path;
use std::time::{Duration, Instant};

const PART: usize = 4 << 20;
pub const LONGEST_PATTERN: usize = 512;
pub const BEFORE: usize = 32;
pub const AFTER: usize = 64;

pub const SEARCH: &[Tab] = &[tab(Spec {
    id: "contentsearch",
    title: "Content Search",
    rows: "/tables/contentsearch",
    key: &["/path", "/offset", "/encoding"],
    fields: &[
        spec::text("Name", 220, "/name"),
        spec::text("Offset", 110, "/offset"),
        spec::text("Match", 100, "/encoding"),
        spec::text("Text", 460, "/text"),
        spec::size("Size", 90, "/size"),
        spec::utc("Modified", "/modified"),
        spec::text("Hex", 300, "/hex").hidden(),
        spec::text("Path", 420, "/path"),
    ],
    sort: None,
})];

struct Limits {
    in_file: usize,
    rows: usize,
    bytes: u64,
    time: Duration,
}

const LIMITS: Limits = Limits {
    in_file: 1_000,
    rows: MAX_ROWS,
    bytes: 8 << 30,
    time: Duration::from_secs(300),
};

/// The bytes to find in one encoding, each with the bits that must agree.
#[derive(Debug, PartialEq)]
pub struct Form {
    pub name: &'static str,
    pub bytes: Vec<(u8, u8)>,
    /// The byte that is looked for first.
    anchor: usize,
}

impl Form {
    fn new(name: &'static str, bytes: Vec<(u8, u8)>) -> Self {
        let common = |v: u8| matches!(v, 0 | b' ' | 0xff);
        let rank = |&(v, mask): &(u8, u8)| match mask {
            0xff if !common(v) => 0,
            0xdf => 1,
            0xff => 2,
            _ => 3,
        };
        let each = bytes.iter().enumerate();
        let anchor = each.min_by_key(|(_, b)| rank(b)).map_or(0, |(i, _)| i);
        Self {
            name,
            bytes,
            anchor,
        }
    }

    /// Places in `b` where the form begins, before `end`.
    pub fn find(&self, b: &[u8], end: usize, mut each: impl FnMut(usize) -> bool) {
        let (value, mask) = self.bytes[self.anchor];
        let mut at = self.anchor;
        while at < b.len() {
            let Some(n) = b[at..].iter().position(|c| c & mask == value) else {
                return;
            };
            at += n;
            let from = at - self.anchor;
            if from >= end {
                return;
            }
            let here = b.get(from..from + self.bytes.len());
            let same = |h: &[u8]| h.iter().zip(&self.bytes).all(|(c, (v, m))| c & m == *v);
            if here.is_some_and(same) && !each(from) {
                return;
            }
            at += 1;
        }
    }
}

/// ASCII letters in either case, other bytes as they are.
fn either(bytes: &[u8]) -> Vec<(u8, u8)> {
    let one = |&c: &u8| {
        if c.is_ascii_alphabetic() {
            (c & 0xdf, 0xdf)
        } else {
            (c, 0xff)
        }
    };
    bytes.iter().map(one).collect()
}

fn text(query: &str) -> std::result::Result<Vec<Form>, String> {
    if query.trim().is_empty() {
        return Err("no text to search for".into());
    }
    let mut out: Vec<Form> = Vec::new();
    // The case of accented letters is not one bit, so each spelling is a form.
    for spelling in [query.to_owned(), query.to_lowercase(), query.to_uppercase()] {
        let wide = |s: &str| -> Vec<(u8, u8)> {
            let units = s.encode_utf16().map(|u| match u8::try_from(u) {
                Ok(c) if c.is_ascii() => [either(&[c])[0], (0, 0xff)],
                _ => u.to_le_bytes().map(|c| (c, 0xff)),
            });
            units.flatten().collect()
        };
        let mut forms = vec![
            Form::new("UTF-16LE", wide(&spelling)),
            Form::new(
                if query.is_ascii() { "ASCII" } else { "UTF-8" },
                either(spelling.as_bytes()),
            ),
        ];
        if !query.is_ascii() {
            for (name, page) in [("CP1250", 1250), ("CP1252", 1252)] {
                forms.extend(narrow(&spelling, page).map(|b| Form::new(name, either(&b))));
            }
        }
        for form in forms {
            if !out.iter().any(|o| o.bytes == form.bytes) {
                out.push(form);
            }
        }
    }
    Ok(out)
}

/// Text in an 8-bit code page, when the page has all its characters.
fn narrow(s: &str, page: u16) -> Option<Vec<u8>> {
    let high: Vec<_> = (0x80..=0xffu8)
        .map(|b| (crate::lnk::codepage::decode(&[b], page).ok(), b))
        .collect();
    let one = |c: char| match u8::try_from(c) {
        Ok(b) if b.is_ascii() => Some(b),
        _ => {
            let found = high
                .iter()
                .find(|(t, _)| t.as_deref().is_some_and(|t| t.chars().eq([c])));
            found.map(|&(_, b)| b)
        }
    };
    s.chars().map(one).collect()
}

/// "4D 5A ?? 0?" with a question mark for a digit that may be anything.
fn bytes(query: &str) -> std::result::Result<Vec<Form>, String> {
    let digits: Vec<char> = query.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return Err("bytes are written as pairs of digits, such as 4D 5A ?? 00".into());
    }
    let digit = |c: char| match c {
        '?' => Ok((0, 0)),
        c => match c.to_digit(16) {
            Some(d) => Ok((d as u8, 15)),
            None => Err(format!(
                "\"{c}\" is not a hexadecimal digit or a question mark"
            )),
        },
    };
    let mut out = Vec::new();
    for pair in digits.chunks(2) {
        let ((a, am), (b, bm)) = (digit(pair[0])?, digit(pair[1])?);
        out.push((a << 4 | b, am << 4 | bm));
    }
    if out.iter().filter(|b| b.1 == 0xff).count() < 2 {
        return Err("at least two whole bytes are needed".into());
    }
    Ok(vec![Form::new("Bytes", out)])
}

/// "text QUERY|FOLDER" or "hex QUERY|FOLDER".
fn request(scope: &str) -> std::result::Result<(Vec<Form>, &Path, &str), String> {
    let (query, folder) = scope
        .rsplit_once('|')
        .filter(|(_, folder)| !folder.trim().is_empty())
        .ok_or("a search is written as \"text WORDS|FOLDER\" or \"hex 4D 5A ?? 00|FOLDER\"")?;
    let (forms, words) = wanted(query)?;
    Ok((forms, Path::new(folder.trim()), words))
}

/// "text WORDS" or "hex BYTES", and the words alone.
pub fn wanted(query: &str) -> std::result::Result<(Vec<Form>, &str), String> {
    let (kind, words) = query.split_once(' ').unwrap_or((query, ""));
    let forms = match kind {
        "text" => text(words)?,
        "hex" => bytes(words)?,
        _ => return Err("a search begins with \"text\" or \"hex\"".into()),
    };
    if forms.iter().any(|f| f.bytes.len() > LONGEST_PATTERN) {
        return Err(format!("longer than {LONGEST_PATTERN} bytes"));
    }
    Ok((forms, words))
}

/// The scope of a search for text or for bytes, one of which is empty.
pub fn question(folder: &str, text: &str, bytes: &str) -> std::result::Result<String, String> {
    let scope = match (folder, text, bytes) {
        ("", ..) => return Err("Type a folder or a file.".into()),
        (_, "", "") => return Err("Type the text or the bytes to find.".into()),
        (_, text, "") => format!("text {text}|{folder}"),
        (_, "", bytes) => format!("hex {bytes}|{folder}"),
        _ => return Err("Search for text or for bytes, not both.".into()),
    };
    request(&scope)?;
    Ok(scope)
}

pub struct Hit {
    pub at: u64,
    pub form: &'static str,
    pub before: Vec<u8>,
    pub rest: Vec<u8>,
}

/// All places in one file, up to `limit`, and whether there are more.
fn scan(
    source: &mut Source,
    forms: &[Form],
    limit: usize,
    go: &mut dyn FnMut(usize) -> bool,
) -> std::result::Result<(Vec<Hit>, bool), String> {
    let (mut hits, mut more): (Vec<Hit>, _) = (Vec::new(), false);
    // Every part begins with the end of the one before, for the text around
    // a match, and ends with enough of the next one.
    let ahead = LONGEST_PATTERN + AFTER;
    let mut at = 0u64;
    while at < source.size && !more {
        let back = at.min(BEFORE as u64) as usize;
        let data = source.at(at - back as u64, back + PART + ahead)?;
        if data.len() <= back || !go(data.len().min(PART)) {
            break;
        }
        let end = data.len().min(back + PART);
        let first = hits.len();
        for form in forms {
            form.find(&data, end, |from| {
                if from >= back {
                    if hits.len() - first > limit {
                        return false;
                    }
                    let stop = (from + form.bytes.len().max(AFTER)).min(data.len());
                    hits.push(Hit {
                        at: at - back as u64 + from as u64,
                        form: form.name,
                        before: data[from.saturating_sub(BEFORE)..from].to_vec(),
                        rest: data[from..stop].to_vec(),
                    });
                }
                true
            });
        }
        hits[first..].sort_by_key(|h| h.at);
        if hits.len() > limit {
            hits.truncate(limit);
            more = true;
        }
        at += PART as u64;
    }
    Ok((hits, more))
}

/// Text around a match, with UTF-16 brought back to one character each.
pub fn around(hit: &Hit) -> String {
    let show = |b: &[u8]| {
        if hit.form == "UTF-16LE" {
            let units = b
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_le_bytes([p[0], p[1]]));
            let text = char::decode_utf16(units).map(|c| c.unwrap_or('.'));
            text.map(|c| {
                if c.is_control() || c > '\u{24f}' {
                    '.'
                } else {
                    c
                }
            })
            .collect()
        } else {
            match std::str::from_utf8(b) {
                Ok(t) => t
                    .chars()
                    .map(|c| if c.is_control() { '.' } else { c })
                    .collect(),
                Err(_) => ascii(b),
            }
        }
    };
    let odd = hit.before.len() % 2;
    show(&hit.before[odd..]) + &show(&hit.rest)
}

pub fn search(scope: &str) -> Result<Value> {
    find(scope, &LIMITS)
}

fn find(scope: &str, limits: &Limits) -> Result<Value> {
    let table = "contentsearch";
    let mut r = Reading::new("contentsearch");
    if scope.is_empty() {
        r.note(
            table,
            "Choose Scan, \"Find in files…\" to search a folder for text or bytes.",
        );
        r.table(table, Vec::new());
        return r.finish();
    }
    let (forms, top, words) = request(scope).map_err(Error::Invalid)?;
    let started = Instant::now();
    let (mut rows, mut failed) = (Vec::new(), Vec::new());
    let (mut unread, mut cut) = (Vec::new(), Vec::new());
    let (mut files, mut withheld, mut done) = (0u64, 0u64, 0u64);
    let mut stop: Option<String> = None;
    super::scan_files(top, &mut failed, &mut |path, m| {
        crate::live::scan::update(files as usize, rows.len());
        if secret(path) {
            withheld += 1;
            return true;
        }
        let shown = path.to_string_lossy().into_owned();
        let mut go = |n: usize| {
            done += n as u64;
            if crate::live::scan::stopped() {
                stop = Some("Stopped by the operator".into());
            } else if started.elapsed() > limits.time {
                stop = Some(format!("Stopped after {} seconds", limits.time.as_secs()));
            } else if done > limits.bytes {
                stop = Some(format!("Stopped after {}", facts::bytes(limits.bytes)));
            }
            stop.is_none()
        };
        match Source::open(path).and_then(|mut s| scan(&mut s, &forms, limits.in_file, &mut go)) {
            Ok((hits, more)) => {
                if more {
                    cut.push(shown.clone());
                }
                let facts = file::facts(m);
                rows.extend(hits.iter().map(|h| {
                    json!({
                        "path": shown, "name": name(path), "offset": offset(h.at),
                        "encoding": h.form, "text": around(h), "hex": pairs(&h.rest),
                        "size": facts["size"], "modified": facts["modified"],
                    })
                }));
            }
            Err(why) => unread.push((shown, why)),
        }
        files += 1;
        if stop.is_none() && rows.len() >= limits.rows {
            rows.truncate(limits.rows);
            stop = Some(format!("Stopped after {} matches", limits.rows));
        }
        stop.is_none()
    });
    failed.append(&mut unread);
    if let Some(why) = stop {
        r.row_limit(
            table,
            format!("{why}. Choose a smaller folder for the rest."),
        );
    }
    for path in cut {
        r.row_limit(
            table,
            format!("The first {} matches of {path} are shown.", limits.in_file),
        );
    }
    r.note(
        table,
        format!(
            "Searched for \"{words}\" in {} below {}, {}.",
            facts::many(files, "file"),
            top.display(),
            facts::bytes(done)
        ),
    );
    r.note(table, "Compressed content, such as in ZIP, DOCX and PDF files, is searched as it is stored. Links and online-only files are left out.");
    if withheld > 0 {
        r.note(
            table,
            format!(
                "{} with credentials not searched.",
                facts::many(withheld, "file")
            ),
        );
    }
    r.table(table, rows);
    failures(&mut r, table, failed);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(data: &[u8], forms: &[Form]) -> Vec<(u64, &'static str)> {
        let mut source = Source::bytes(data.to_vec());
        let (hits, more) = scan(&mut source, forms, 10_000, &mut |_| true).unwrap();
        assert!(!more);
        hits.iter().map(|h| (h.at, h.form)).collect()
    }

    #[test]
    fn text_is_found_in_every_encoding_and_case() {
        let mut data = b"..Lab-Marker..".to_vec();
        data.extend("LAB-MARKER".encode_utf16().flat_map(u16::to_le_bytes));
        let forms = text("lab-marker").unwrap();
        assert_eq!(all(&data, &forms), [(2, "ASCII"), (14, "UTF-16LE")]);
        // "`" and "@" differ by the same bit as letters of both cases.
        assert_eq!(all(b"a`b a@b", &text("a@b").unwrap()), [(4, "ASCII")]);

        let mut data = "x żółw ŻÓŁW Żółw ".as_bytes().to_vec();
        let page = data.len() as u64;
        data.extend(b"\xbf\xf3\xb3w");
        let found = all(&data, &text("Żółw").unwrap());
        assert_eq!(found.len(), 4, "{found:?}");
        assert_eq!(found[3], (page, "CP1250"));
    }

    #[test]
    fn a_match_across_two_parts_is_found_once() {
        for at in [
            0,
            1,
            PART - 9,
            PART - 1,
            PART,
            PART + 1,
            2 * PART - 3,
            2 * PART + 40,
        ] {
            let mut data = vec![0u8; 2 * PART + 50];
            data[at..at + 10].copy_from_slice(b"lab-marker");
            assert_eq!(
                all(&data, &text("lab-marker").unwrap()),
                [(at as u64, "ASCII")]
            );
        }
    }

    #[test]
    fn bytes_can_have_open_digits() {
        let forms = bytes("4d5A ?? 0?").unwrap();
        assert_eq!(all(b"xMZ\x99\x07MZ\0\x10MZ\0", &forms), [(1, "Bytes")]);
        for wrong in ["", "4", "4D 5", "GG 11", "?? ??", "4D ??"] {
            assert!(bytes(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_search_names_its_folder_and_its_limits() {
        let folder = std::env::temp_dir().join(format!("difiro-search-{}", std::process::id()));
        std::fs::create_dir_all(folder.join("below")).unwrap();
        std::fs::write(
            folder.join("a|b.txt".replace('|', "_")),
            "one lab-marker, two Lab-Marker",
        )
        .unwrap();
        std::fs::write(folder.join("below/c.bin"), b"\0\0lab-marker").unwrap();
        std::fs::write(folder.join("below/Login Data"), "lab-marker").unwrap();
        let scope = format!("text lab-marker|{}", folder.display());
        let report = search(&scope).unwrap();
        assert_eq!(report["state"], "ok", "{report:#}");
        let rows = report["tables"]["contentsearch"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[2]["offset"], "0x00000002");
        assert_eq!(rows[2]["text"], "..lab-marker");
        let notes = report["notes"].to_string();
        assert!(
            notes.contains("in 2 files") && notes.contains("1 file with credentials not searched."),
            "{notes}"
        );

        let few = Limits {
            in_file: 1,
            ..LIMITS
        };
        let report = find(&scope, &few).unwrap();
        assert_eq!(
            report["tables"]["contentsearch"].as_array().unwrap().len(),
            2
        );
        assert!(report["unread"].to_string().contains("first 1 matches"));
        let few = Limits { bytes: 1, ..LIMITS };
        assert!(
            find(&scope, &few).unwrap()["unread"]
                .to_string()
                .contains("Stopped after 1 byte")
        );
        std::fs::remove_dir_all(&folder).unwrap();

        for wrong in [
            "text a",
            "text |C:\\",
            "word a|C:\\",
            "hex 4D|C:\\",
            "text a| ",
        ] {
            assert!(search(wrong).is_err(), "{wrong}");
        }
        assert!(
            search("text a|/no/such/folder").unwrap()["unread"]
                .to_string()
                .contains("not found")
        );
    }
}
