//! Internet messages: one file, or many in an MBOX file, as rows of the tables.
use super::{Rows, said};
use crate::live::net::{label, unread};
use crate::live::reading::io;
use crate::mail::live;
use serde_json::{Value, json};
use std::borrow::Cow;
use std::io::{BufRead, Read};

pub const MESSAGE: usize = 64 << 20;
const LINE: u64 = 64 << 10;
/// The parser wants printable ASCII in the header.
const EIGHT_BIT: &str = "Header text outside ASCII";

/// The message with CRLF line ends and an ASCII header, and where a CR was added.
fn strict(data: &[u8]) -> (Cow<'_, [u8]>, Vec<usize>) {
    let bare = |i: usize| data[i] == b'\n' && (i == 0 || data[i - 1] != b'\r');
    let mut header = data.len();
    let mut line = 0;
    let mut high = false;
    let mut added = 0;
    for (i, &b) in data.iter().enumerate() {
        if b == b'\n' {
            added += usize::from(bare(i));
            if header == data.len() && (i == line || (i == line + 1 && data[line] == b'\r')) {
                header = i;
            }
            line = i + 1;
        }
        high |= b >= 0x80 && i < header;
    }
    if added == 0 && !high {
        return (Cow::Borrowed(data), Vec::new());
    }
    let mut out = Vec::with_capacity(data.len() + added);
    let mut places = Vec::with_capacity(added);
    for (i, &b) in data.iter().enumerate() {
        if bare(i) {
            places.push(out.len());
            out.push(b'\r');
        }
        out.push(if b >= 0x80 && i < header { b'?' } else { b });
    }
    (Cow::Owned(out), places)
}

/// Text of a header that was written as UTF-8 and not encoded.
fn eight_bit(raw: &[u8]) -> Option<Value> {
    if raw.is_ascii() {
        return None;
    }
    let value = &raw[raw.iter().position(|&b| b == b':')? + 1..];
    let line: Vec<u8> = value
        .iter()
        .copied()
        .filter(|b| !matches!(b, b'\r' | b'\n'))
        .collect();
    Some(live::plain(&line))
}

fn marks(data: &[u8]) -> Vec<&'static str> {
    let head = &data[..data.len().min(8 << 10)];
    let line = head
        .split(|&b| b == b'\n')
        .take_while(|l| !l.trim_ascii().is_empty())
        .find_map(|l| l.strip_prefix(b"X-Mozilla-Status: "));
    let bits = line
        .and_then(|l| std::str::from_utf8(l.trim_ascii()).ok())
        .and_then(|t| u32::from_str_radix(t, 16).ok())
        .unwrap_or(0);
    [(1, "Read"), (8, "Deleted, still in the file")]
        .into_iter()
        .filter(|(bit, _)| bits & bit != 0)
        .map(|(_, name)| name)
        .collect()
}

/// `size` is the whole message, `data` its beginning when it is too large.
pub fn letter(out: &mut Rows, container: &str, key: &str, at: u64, data: &[u8], size: u64) {
    let whole = size == data.len() as u64;
    let (ready, added) = strict(data);
    let r = live::message(&ready);
    let place = |v: &Value| -> usize {
        let v = v.as_u64().unwrap_or(0) as usize;
        v - added.partition_point(|&a| a < v)
    };
    let (mut date, mut subject, mut from) = (Value::Null, Value::Null, Value::Null);
    let mut issues: Vec<String> = Vec::new();
    let mut add = |text: String| {
        if !issues.contains(&text) {
            issues.push(text);
        }
    };
    for i in r["issues"].as_array().into_iter().flatten() {
        add(label(i["reason"].as_str().unwrap_or("unknown")));
    }
    let fields = r["fields"].as_array().map_or(&[][..], Vec::as_slice);
    let mut headers = Vec::new();
    for f in fields {
        let (start, end) = (place(&f["start"]), place(&f["end"]));
        let raw = data.get(start..end).unwrap_or_default();
        let own = eight_bit(raw);
        if own.is_some() {
            add(EIGHT_BIT.into());
        }
        let first = f["occurrence"] == 1;
        match f["name"].as_str().unwrap_or_default() {
            "Date" if first => {
                date = match &f["date"] {
                    Value::Null => json!({"utc": unread("date"), "zone": unread("date")}),
                    d => json!({"utc": d["utc"], "zone": d["zone"], "local": d["local"]}),
                }
            }
            "Subject" if first => subject = said(&own.unwrap_or_else(|| f["declared"].clone())),
            "From" if first => from = said(&own.unwrap_or_else(|| f["declared"].clone())),
            _ => {}
        }
        headers.push(json!({
            "name": label(f["name"].as_str().unwrap_or("other")),
            "nr": f["occurrence"],
            "offset": start,
            "length": f["unfolded_bytes"],
            "sha256": crate::hash(raw),
        }));
    }
    let parts = r["parts"].as_array().map_or(&[][..], Vec::as_slice);
    let mut files = Vec::new();
    let own = (!r["attachment"].is_null()).then_some((&r["id"], &r["attachment"]));
    let inner = parts.iter().map(|p| (&p["id"], &p["attachment"]));
    for (id, a) in inner.filter(|(_, a)| !a.is_null()).chain(own) {
        files.push(json!({
            "name": said(&a["name"]),
            "part": id.as_u64().unwrap_or(0),
            "offset": place(&a["body_start"]),
            "encoding": a["decoded"]["encoding"],
            "size": a["decoded"]["bytes"],
            "sha256": a["decoded"]["sha256"],
        }));
    }
    let cut = || unread("larger than 64 MB");
    let count = |n: usize| if whole { json!(n) } else { cut() };
    if !whole {
        add("Larger than 64 MB, only the beginning is read".into());
        files.clear();
    }
    let row = json!({
        "container": container,
        "key": key,
        "date": date["utc"],
        "zone": date["zone"],
        "local": date["local"],
        "subject": subject,
        "from": from,
        "size": size,
        "parts": count(parts.len()),
        "attachments": count(files.len()),
        "issues": issues.len(),
        "issue": issues,
        "sha256": if whole { json!(crate::hash(data)) } else { cut() },
        "offset": at,
        "node": {"state": "not_applicable"},
        "body": if r["body_start"].is_null() { Value::Null } else { json!(place(&r["body_start"])) },
        "folder": {"state": "not_applicable"},
        "delivered": {"state": "not_applicable"},
        "marks": marks(data),
    });
    out.push(row, headers, files);
}

/// The line in front of a message. Thunderbird writes "From - " with a date, and
/// since version 128 the bare word.
fn envelope(line: &[u8]) -> bool {
    const DAYS: [&[u8]; 7] = [b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat", b"Sun"];
    let Some(rest) = line.strip_prefix(b"From") else {
        return false;
    };
    let rest = rest.trim_ascii_end();
    rest.is_empty()
        || rest.starts_with(b" ")
            && rest
                .split(|&b| b == b' ')
                .any(|w| DAYS.contains(&w.strip_suffix(b",").unwrap_or(w)))
}

/// Every message with the place of its first byte, until `each` says no.
pub fn split(
    mut input: impl BufRead,
    mut each: impl FnMut(u64, &[u8], u64) -> bool,
) -> Result<(), String> {
    let mut line = Vec::new();
    let mut message = Vec::new();
    // Start and size of the open message.
    let mut open: Option<(u64, u64)> = None;
    let (mut at, mut fresh, mut blank) = (0u64, true, true);
    let mut last_blank = 0u64;
    loop {
        line.clear();
        (&mut input)
            .take(LINE)
            .read_until(b'\n', &mut line)
            .map_err(|e| io(&e))?;
        let end = line.is_empty();
        if end || fresh && blank && envelope(&line) {
            if let Some((start, size)) = open {
                // The empty line in front of the next "From" belongs to the format.
                let size = size - last_blank;
                message.truncate(usize::try_from(size).unwrap_or(usize::MAX));
                if !each(start, &message, size) {
                    return Ok(());
                }
            }
            if end {
                return Ok(());
            }
            message.clear();
            at += line.len() as u64;
            open = Some((at, 0));
            (fresh, blank, last_blank) = (true, false, 0);
            continue;
        }
        let Some((_, size)) = &mut open else {
            if at == 0 && !line.trim_ascii().is_empty() {
                return Err("not a mail folder in the MBOX format".into());
            }
            at += line.len() as u64;
            continue;
        };
        *size += line.len() as u64;
        at += line.len() as u64;
        if message.len() + line.len() <= MESSAGE {
            message.extend_from_slice(&line);
        }
        blank = fresh && matches!(line.as_slice(), b"\n" | b"\r\n");
        last_blank = if blank { line.len() as u64 } else { 0 };
        fresh = line.ends_with(b"\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LETTER: &str = "Date: Tue, 22 Dec 2026 15:24:28 +0100\r\nFrom: Jan <jan@example.com>\r\n\
        Subject: =?utf-8?B?T2ZlcnRh?=\r\nMIME-Version: 1.0\r\n\
        Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
        --b\r\nContent-Type: text/plain\r\n\r\nsecret body\r\n\
        --b\r\nContent-Disposition: attachment; filename=\"offer.pdf\"\r\n\
        Content-Transfer-Encoding: base64\r\n\r\nYWJj\r\n--b--\r\n";

    fn rows(data: &[u8]) -> Rows {
        let mut out = Rows::default();
        letter(&mut out, "a.eml", "0", 0, data, data.len() as u64);
        out
    }

    #[test]
    fn a_message_gives_its_header_and_attachments_without_the_body() {
        let out = rows(LETTER.as_bytes());
        let m = &out.messages[0];
        assert_eq!(m["date"], "2026-12-22T14:24:28Z");
        assert_eq!(
            (&m["subject"], &m["zone"]),
            (&json!("Oferta"), &json!("+0100"))
        );
        assert_eq!((&m["attachments"], &m["issues"]), (&json!(1), &json!(0)));
        assert_eq!(out.files[0]["name"], "offer.pdf");
        assert_eq!(out.files[0]["sha256"], crate::hash(b"abc"));
        assert_eq!(out.headers[2]["name"], "Subject");
        let all = format!("{:?}{:?}{:?}", out.messages, out.headers, out.files);
        assert!(!all.contains("secret") && !all.contains("YWJj"));
    }

    #[test]
    fn lines_that_end_with_lf_and_utf8_headers_keep_the_places_of_the_file() {
        let text = LETTER
            .replace("\r\n", "\n")
            .replace("=?utf-8?B?T2ZlcnRh?=", "Zażółć");
        let out = rows(text.as_bytes());
        let m = &out.messages[0];
        assert_eq!(
            (&m["subject"], &m["attachments"]),
            (&json!("Zażółć"), &json!(1))
        );
        assert_eq!(m["issue"], json!([EIGHT_BIT]));
        assert_eq!(m["sha256"], crate::hash(text.as_bytes()));
        assert_eq!(m["body"], text.find("\n\n").unwrap() + 2);
        assert_eq!(out.headers[1]["offset"], text.find("From:").unwrap());
        assert_eq!(out.files[0]["offset"], text.find("YWJj").unwrap());
    }

    #[test]
    fn a_damaged_message_stays_in_the_table() {
        let out = rows(b"\x00\x01\x02");
        assert_eq!(out.messages[0]["date"], Value::Null);
        assert_ne!(out.messages[0]["issues"], 0);
    }

    #[test]
    fn a_folder_is_cut_at_its_from_lines_only() {
        let folder = "From - Tue Dec 22 15:24:28 2026\r\nX-Mozilla-Status: 0009\r\nSubject: a\r\n\r\n\
            text\r\nFrom Monday on\r\n\r\nFrom here on\r\n\r\nFrom \r\nSubject: b\r\n\r\nend\r\n";
        let mut got = Vec::new();
        split(folder.as_bytes(), |at, data, size| {
            assert!(folder.as_bytes()[at as usize..].starts_with(data));
            assert_eq!(size, data.len() as u64);
            got.push(String::from_utf8(data.to_vec()).unwrap());
            true
        })
        .unwrap();
        assert_eq!(got.len(), 2);
        assert!(got[0].ends_with("From here on\r\n"));
        assert_eq!(got[1], "Subject: b\r\n\r\nend\r\n");
        assert_eq!(
            marks(got[0].as_bytes()),
            ["Read", "Deleted, still in the file"]
        );
        assert!(split(&b"# prefs\n"[..], |_, _, _| true).is_err());
        assert!(split(&b""[..], |_, _, _| panic!()).is_ok());
    }
}
