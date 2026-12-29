//! MAIL-03. RFC 2045 §5 and RFC 2046 §5.1. Byte ranges only.
//! Resolve outer delimiters first, so an unterminated child cannot swallow a sibling.
pub(super) mod attachment;
use super::{Field, Issue, Report, Serialize, Write, hash, headers};

const DEPTH: usize = 8;
const PARTS: usize = 1024;

#[derive(Debug, Serialize)]
pub(super) struct Part {
    pub(super) id: usize,
    parent: usize,
    depth: usize,
    start: usize,
    body_start: usize,
    end: usize,
    multipart: bool,
    pub(super) body_sha256: String,
    pub(super) attachment: Option<attachment::Attachment>,
}

pub(super) fn describe(parts: &[Part], s: &mut String) {
    for p in parts {
        let kind = if p.multipart { "container" } else { "data" };
        let _ = writeln!(
            s,
            "MIME #{} · {} · parent #{} · level {} · [{}..{}) · content from {} B · content SHA-256 {}",
            p.id, kind, p.parent, p.depth, p.start, p.end, p.body_start, p.body_sha256
        );
        if let Some(a) = &p.attachment {
            a.describe(p.id, s);
        }
    }
}

pub(super) fn token(input: &mut &[u8]) -> Option<Vec<u8>> {
    let v = input.trim_ascii_start();
    let n = v
        .iter()
        .take_while(|&&b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b))
        .count();
    *input = v[n..].trim_ascii_start();
    (n > 0).then(|| v[..n].to_vec())
}

pub(super) fn value(input: &mut &[u8]) -> Option<Vec<u8>> {
    let Some(mut tail) = input.trim_ascii_start().strip_prefix(b"\"") else {
        return token(input);
    };
    let mut out = vec![];
    while let Some((&ch, rest)) = tail.split_first() {
        tail = rest;
        match ch {
            b'"' => {
                *input = tail.trim_ascii_start();
                return Some(out);
            }
            b'\\' => {
                let (&escaped, next) = tail.split_first()?;
                out.push(escaped);
                tail = next;
            }
            _ => out.push(ch),
        }
    }
    None
}

// None means malformed or ambiguous. An empty vector denotes an opaque leaf.
fn media(mut input: &[u8]) -> Option<Vec<u8>> {
    let multipart = token(&mut input)?.eq_ignore_ascii_case(b"multipart");
    input = input.strip_prefix(b"/")?;
    token(&mut input)?;
    let mut boundary = None;
    while !input.is_empty() {
        input = input.strip_prefix(b";")?;
        let key = token(&mut input)?.to_ascii_lowercase();
        input = input.strip_prefix(b"=")?;
        let val = value(&mut input)?;
        if key.starts_with(b"boundary*") {
            return None;
        }
        if key == b"boundary" {
            if boundary.is_some()
                || !(1..=70).contains(&val.len())
                || val.ends_with(b" ")
                || !val
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(b))
            {
                return None;
            }
            boundary = Some(val);
        }
    }
    if multipart {
        boundary
    } else {
        Some(Vec::new())
    }
}

fn boundary(fields: &[Field], data: &[u8], base: usize) -> Result<Vec<u8>, Issue> {
    let field = |name| {
        let mut it = fields.iter().filter(|f| f.name == name);
        let first = it.next();
        if let Some(extra) = it.next() {
            return Err(Issue {
                offset: base + extra.start,
                reason: "duplicate_mime_field",
            });
        }
        Ok(first)
    };
    let encoding = field("Content-Transfer-Encoding")?;
    let Some(ct) = field("Content-Type")? else {
        return Ok(vec![]);
    };
    let b = media(&ct.unfolded(data)).ok_or(Issue {
        offset: base + ct.start,
        reason: "invalid_content_type",
    })?;
    if !b.is_empty()
        && let Some(enc) = encoding
    {
        let v = enc.unfolded(data).to_ascii_lowercase();
        if !matches!(v.trim_ascii(), b"7bit" | b"8bit" | b"binary") {
            return Err(Issue {
                offset: base + enc.start,
                reason: "encoded_multipart",
            });
        }
    }
    Ok(b)
}

pub(super) fn read(r: &mut Report, data: &[u8]) {
    let Some(start) = r.body_start else {
        return;
    };
    let result = boundary(&r.fields, data, 0);
    if let Ok(b) = &result {
        r.attachment = attachment::read(&r.fields, data, 0, start, !b.is_empty(), &mut r.issues);
    }
    match result {
        Ok(b) if !b.is_empty() => {
            let mut scan = Scan {
                data,
                report: r,
                remaining: PARTS,
            };
            scan.container(start, data.len(), &b, 0, 0);
        }
        Err(e) => r.issues.push(e),
        _ => (),
    }
}

struct Scan<'a> {
    data: &'a [u8],
    report: &'a mut Report,
    remaining: usize,
}

impl Scan<'_> {
    fn issue(&mut self, offset: usize, reason: &'static str) {
        self.report.issues.push(Issue { offset, reason });
    }

    fn container(&mut self, start: usize, end: usize, b: &[u8], parent: usize, depth: usize) {
        if depth == DEPTH {
            self.issue(start, "mime_depth_limit");
            return;
        }
        let mut open = None;
        let mut pos = start;
        for line in self.data[start..end].split_inclusive(|&c| c == b'\n') {
            let at = pos;
            pos += line.len();
            let Some(rest) = line.strip_prefix(b"--").and_then(|v| v.strip_prefix(b)) else {
                continue;
            };
            let suffix = rest.strip_suffix(b"\r\n").unwrap_or(rest);
            let close = suffix.starts_with(b"--");
            let padding = suffix.strip_prefix(b"--").unwrap_or(suffix);
            if (at != start && !self.data[..at].ends_with(b"\r\n"))
                || (!close && !line.ends_with(b"\r\n"))
                || !padding.iter().all(|c| matches!(c, b' ' | b'\t'))
            {
                self.issue(at, "invalid_mime_delimiter");
                return;
            }
            if let Some(from) = open {
                // The CRLF before a delimiter belongs to that delimiter.
                if from > at - 2 {
                    self.issue(from, "missing_part_headers");
                } else {
                    self.part(from, at - 2, parent, depth + 1);
                }
            } else if close {
                self.issue(at, "missing_mime_open");
                return;
            }
            if close {
                return;
            }
            if self.remaining == 0 {
                self.issue(at, "mime_part_limit");
                return;
            }
            self.remaining -= 1;
            open = Some(pos);
        }
        self.issue(
            end,
            if open.is_some() {
                "missing_mime_close"
            } else {
                "missing_mime_open"
            },
        );
    }

    fn part(&mut self, start: usize, end: usize, parent: usize, depth: usize) {
        let data = &self.data[start..end];
        let mut fields = vec![];
        let mut errors = vec![];
        let (_, body) = headers(data, &mut fields, &mut errors);
        if let Some(e) = errors.first() {
            self.issue(start + e.offset, e.reason);
            return;
        }
        let Some(body) = body else {
            self.issue(start, "missing_part_headers");
            return;
        };
        let b = match boundary(&fields, data, start) {
            Ok(b) => b,
            Err(e) => {
                self.report.issues.push(e);
                return;
            }
        };
        let id = self.report.parts.len() + 1;
        let body_start = start + body;
        self.report.parts.push(Part {
            id,
            parent,
            depth,
            start,
            body_start,
            end,
            multipart: !b.is_empty(),
            body_sha256: hash(&data[body..]),
            attachment: attachment::read(
                &fields,
                data,
                start,
                body,
                !b.is_empty(),
                &mut self.report.issues,
            ),
        });
        if !b.is_empty() {
            self.container(body_start, end, &b, id, depth);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail::parse;

    const HEAD: &str = "From: lab@example.invalid\r\nDate: 1 Jan 2024 00:01 +0000\r\n";
    const CT: &str = "Content-Type: multipart/mixed; boundary=Z\r\n\r\n";
    fn read(body: &str) -> Report {
        parse(String::new(), format!("{HEAD}{CT}{body}").as_bytes())
    }

    #[test]
    fn nested_offsets_exclude_delimiter_and_hide_content() {
        let header = "cONTENT-tYPE: MULTIPART/alternative; x=\";boundary=fake\";\r\n BOUNDARY=\"Ab: 9\"\r\n\r\n";
        let inner = "preamble\r\n--Ab: 9 \t\r\n\r\nHIDDEN --Ab: 9\r\n--ab: 9\r\n\r\n--Ab: 9--\t";
        let input = format!(
            "{HEAD}{CT}--Z\r\n{header}{inner}\r\n--Z\r\nX: HIDDEN\r\n\r\n\r\n--Z--\r\nepilogue\r\n--Z\r\n"
        );
        let bytes = input.as_bytes();
        let r = parse(String::new(), bytes);
        assert_eq!(r.state, "ok", "{:?}", r.issues);
        assert_eq!(r.parts.len(), 3);
        for (i, (parent, depth, payload)) in [
            (0, 1, inner),
            (1, 2, "HIDDEN --Ab: 9\r\n--ab: 9\r\n"),
            (0, 1, ""),
        ]
        .iter()
        .enumerate()
        {
            let p = &r.parts[i];
            assert_eq!(
                (p.id, p.parent, p.depth, p.multipart),
                (i + 1, *parent, *depth, i == 0)
            );
            assert_eq!(&bytes[p.body_start..p.end], payload.as_bytes());
            assert_eq!(p.body_sha256, hash(payload.as_bytes()));
        }
        assert_eq!(
            &bytes[r.parts[0].start..r.parts[0].body_start],
            header.as_bytes()
        );
        for text in [r.summary(), serde_json::to_string(&r).unwrap()] {
            for marker in ["HIDDEN", "Ab: 9", "preamble", "epilogue"] {
                assert!(!text.contains(marker));
            }
        }
    }

    #[test]
    fn damaged_child_does_not_consume_outer_sibling() {
        let r = read(
            "--Z\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\ncut\r\n--Z\r\n\r\nintact\r\n--Z--",
        );
        assert_eq!(r.state, "incomplete");
        assert_eq!(r.issues[0].reason, "missing_mime_close");
        assert_eq!(r.issues[0].offset, r.parts[0].end);
        assert_eq!(r.parts.len(), 2);
        assert_eq!(r.parts[1].parent, 0);
        assert_eq!(r.parts[1].body_sha256, hash(b"intact"));
        let r = read("--Z\r\nbad\r\n\r\nx\r\n--Z\r\n\r\nintact\r\n--Z--");
        assert_eq!(r.state, "incomplete");
        assert_eq!(r.issues[0].offset, HEAD.len() + CT.len() + 5);
        assert_eq!(r.parts.len(), 1);
    }

    #[test]
    fn truncated_or_ambiguous_never_complete() {
        let body = "--Z\r\n\r\nok\r\n--Z--";
        for n in 0..body.len() {
            assert_eq!(read(&body[..n]).state, "incomplete", "{n}");
        }
        assert_eq!(read(body).state, "ok");
        for bad in [
            "--Z--",
            "--Z\r\n--Z--",
            "--Z\r\n\r\nx\n--Z--",
            "--Z\r\n\r\nx\r\n--Z--suffix",
            "--Z\r\n\r\nx\r\n--Z--\n",
        ] {
            assert_eq!(read(bad).state, "incomplete", "{bad}");
        }
        for field in [
            "Content-Type: text/plain",
            "Content-Transfer-Encoding: base64",
        ] {
            let r = parse(
                String::new(),
                format!("{HEAD}{field}\r\n{CT}{body}").as_bytes(),
            );
            assert_eq!(r.state, "incomplete");
            assert!(r.parts.is_empty());
        }
        for param in [
            "",
            "; boundary=",
            "; boundary=\"\"",
            "; boundary=\"x \"",
            "; boundary=z; BOUNDARY=x",
            "; boundary=\"oops",
            "; boundary=x:y",
            "; boundary*=x",
            "; boundary=\"x@\"",
        ] {
            assert!(media(format!("multipart/mixed{param}").as_bytes()).is_none());
        }
        let parameter = |n| media(format!("multipart/any; boundary={}", "a".repeat(n)).as_bytes());
        assert_eq!(parameter(70).unwrap().len(), 70);
        assert!(parameter(71).is_none());
    }

    #[test]
    fn exact_nesting_and_part_limits() {
        let nested = |n| {
            let mut s = "\r\npayload".to_string();
            for i in 0..n {
                s = format!(
                    "Content-Type: multipart/mixed; boundary=b{i}\r\n\r\n--b{i}\r\n{s}\r\n--b{i}--"
                );
            }
            parse(String::new(), format!("{HEAD}{s}").as_bytes())
        };
        let r = nested(DEPTH);
        assert_eq!(r.state, "ok");
        assert_eq!(r.parts.len(), DEPTH);
        let r = nested(DEPTH + 1);
        assert_eq!(r.state, "incomplete");
        assert_eq!(r.issues[0].reason, "mime_depth_limit");
        assert_eq!(r.parts.len(), DEPTH);
        let many = |n| read(&("--Z\r\n\r\nx\r\n".repeat(n) + "--Z--"));
        assert_eq!(many(PARTS).state, "ok");
        let r = many(PARTS + 1);
        assert_eq!(r.state, "incomplete");
        assert_eq!(r.parts.len(), PARTS);
        assert_eq!(r.issues[0].reason, "mime_part_limit");
    }
}
