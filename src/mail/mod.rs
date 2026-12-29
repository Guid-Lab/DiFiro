//! MAIL-01–14 · structural index of an explicit local EML copy (RFC 5322 §§2–3).
//! Keep byte positions. Show only the declared subject, sender and attachment name.
//! Never render a message or export any other header text.
mod addons;
mod bat;
pub(crate) mod comparison;
mod container;
mod export;
pub(crate) mod live;
mod maildir;
mod metadata;
mod mime;
pub(crate) mod store;
mod stored;
mod unified;
mod words;
use crate::{Result, VERSION, ensure, hash, report::escape, storage};
use serde::Serialize;
use std::{collections::BTreeMap, fmt::Write, path::Path};

const MAX_FILE: usize = 64 * 1024 * 1024;
const MAX_HEADER: usize = 1024 * 1024;
const MAX_LINES: usize = 8192;
const KNOWN: &[&str] = &[
    "Date",
    "From",
    "To",
    "Cc",
    "Bcc",
    "Reply-To",
    "Sender",
    "Subject",
    "Message-ID",
    "In-Reply-To",
    "References",
    "Received",
    "Return-Path",
    "MIME-Version",
    "Content-Type",
    "Content-Disposition",
    "Content-Transfer-Encoding",
    "Content-ID",
];

#[derive(Serialize, Debug)]
pub struct Report {
    pub schema: &'static str,
    version: &'static str,
    pub state: &'static str,
    source: String,
    bytes: usize,
    sha256: String,
    body_start: Option<usize>,
    fields: Vec<Field>,
    parts: Vec<mime::Part>,
    attachment: Option<mime::attachment::Attachment>,
    issues: Vec<Issue>,
}

#[derive(Serialize, Debug)]
struct Issue {
    offset: usize,
    reason: &'static str,
}

#[derive(Serialize, Debug)]
struct Field {
    name: &'static str,
    // Same number for the same case-insensitive field name, even if withheld.
    first_index: usize,
    occurrence: usize,
    start: usize,
    end: usize,
    value_start: usize,
    line_starts: Vec<usize>,
    raw_sha256: String,
    unfolded_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    date: Option<metadata::Date>,
    #[serde(skip_serializing_if = "Option::is_none")]
    declared: Option<words::Text>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    identifiers: Vec<metadata::Identifier>,
}

impl Field {
    // Drop only the CRLFs. Leading whitespace is part of the unfolded value.
    fn unfolded(&self, data: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut pos = self.value_start;
        for &end in self.line_starts.iter().skip(1).chain([&self.end]) {
            bytes.extend_from_slice(&data[pos..end - 2]);
            pos = end;
        }
        bytes
    }
}

#[derive(Serialize, Debug)]
#[serde(untagged)]
pub enum Inspection {
    Bat(Box<bat::Index>),
    Unified(Box<unified::Index>),
    Timeline(Box<addons::timeline::Report>),
    ProfileAddons(Box<addons::Index>),
    Mailto(Box<crate::hive::mailto::Index>),
    Addins(Box<crate::hive::outlook::Index>),
    Message(Box<Report>),
    Maildir(Box<maildir::Index>),
    Export(Box<export::Comparison>),
    Container(Box<container::Container>),
}

pub(crate) fn compare_profile(
    allow_eml: bool,
    dir: &Path,
    anchor: &str,
    record: &Path,
    sum: &str,
) -> Result<Inspection> {
    let package = crate::verify(dir, anchor)?;
    if allow_eml
        && Path::new(&package.plan.source_name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("eml"))
    {
        export::compare(dir, package, record, sum)
    } else {
        container::outlook::compare(dir, package, record, sum)
    }
}

pub(crate) fn inspect(path: &Path) -> Result<Inspection> {
    if path
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("maildir"))
    {
        return maildir::inspect(path)
            .map(Box::new)
            .map(Inspection::Maildir);
    }
    if !path
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("eml"))
    {
        return container::inspect(path)
            .map(Box::new)
            .map(Inspection::Container);
    }
    let input = storage::input(path, MAX_FILE)?;
    let source = input.canonical_path()?.display().to_string();
    let data = input.read()?;
    Ok(Inspection::Message(Box::new(parse(source, &data))))
}

fn physical_line(
    data: &[u8],
    pos: usize,
    count: usize,
) -> std::result::Result<&[u8], &'static str> {
    if pos == data.len() {
        return Err("missing_separator");
    }
    if pos >= MAX_HEADER {
        return Err("header_limit");
    }
    if count >= MAX_LINES {
        return Err("line_limit");
    }
    let tail = &data[pos..data.len().min(pos + 1000).min(MAX_HEADER)];
    let Some(n) = tail.iter().position(|&b| b == b'\n') else {
        return Err(if tail.len() == 1000 {
            "line_too_long"
        } else if data.len() > MAX_HEADER {
            "header_limit"
        } else {
            "unterminated_line"
        });
    };
    let line = tail[..n].strip_suffix(b"\r").ok_or("bare_lf")?;
    if line.iter().any(|&b| !matches!(b, b'\t' | 32..=126)) {
        return Err("invalid_octet");
    }
    Ok(line)
}

// Part headers follow the same physical format, without message-level requirements.
fn headers(
    data: &[u8],
    fields: &mut Vec<Field>,
    issues: &mut Vec<Issue>,
) -> (usize, Option<usize>) {
    let mut names = BTreeMap::new();
    let mut pos = 0;
    let mut count = 0;
    // Stop at the first uncertain boundary. Never resynchronise in the body.
    let reason = loop {
        let line = match physical_line(data, pos, count) {
            Ok(line) => line,
            Err(e) => break e,
        };
        let end = pos + line.len() + 2;
        if line.is_empty() {
            return (pos, Some(end));
        }
        if matches!(line[0], b' ' | b'\t') {
            let Some(field) = fields.last_mut() else {
                break "orphan_fold";
            };
            if line.iter().all(u8::is_ascii_whitespace) {
                issues.push(Issue {
                    offset: pos,
                    reason: "empty_fold",
                });
            }
            field.line_starts.push(pos);
            field.end = end;
        } else {
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                break "missing_colon";
            };
            if colon == 0 || !line[..colon].iter().all(u8::is_ascii_graphic) {
                break "invalid_name";
            }
            let key = line[..colon].to_ascii_lowercase();
            let name = KNOWN
                .iter()
                .copied()
                .find(|s| key.eq_ignore_ascii_case(s.as_bytes()))
                .unwrap_or("other");
            let (first_index, occurrence) = names.entry(key).or_insert((fields.len(), 0));
            *occurrence += 1;
            fields.push(Field {
                name,
                first_index: *first_index,
                occurrence: *occurrence,
                start: pos,
                end,
                value_start: pos + colon + 1,
                line_starts: vec![pos],
                raw_sha256: String::new(),
                unfolded_bytes: 0,
                date: None,
                declared: None,
                identifiers: vec![],
            });
        }
        pos = end;
        count += 1;
    };
    issues.push(Issue {
        offset: pos,
        reason,
    });
    (pos, None)
}

fn parse(source: String, data: &[u8]) -> Report {
    let mut r = Report {
        schema: "difiro.mail-headers/4",
        version: VERSION,
        state: "ok",
        source,
        bytes: data.len(),
        sha256: hash(data),
        body_start: None,
        fields: vec![],
        parts: vec![],
        attachment: None,
        issues: vec![],
    };
    let (pos, body) = headers(data, &mut r.fields, &mut r.issues);
    r.body_start = body;
    for field in &mut r.fields {
        field.raw_sha256 = hash(&data[field.start..field.end]);
        field.unfolded_bytes = field.unfolded(data).len();
    }
    for (name, missing, duplicate) in [
        ("From", "missing_from", "duplicate_from"),
        ("Date", "missing_date", "duplicate_date"),
    ] {
        let mut fields = r.fields.iter().filter(|f| f.name == name);
        if let Some(first) = fields.next() {
            if first.unfolded(data).iter().all(u8::is_ascii_whitespace) {
                r.issues.push(Issue {
                    offset: first.start,
                    reason: "empty_required",
                });
            }
            for extra in fields {
                r.issues.push(Issue {
                    offset: extra.start,
                    reason: duplicate,
                });
            }
        } else {
            r.issues.push(Issue {
                offset: pos,
                reason: missing,
            });
        }
    }
    metadata::read(&mut r, data);
    mime::read(&mut r, data);
    if !r.issues.is_empty() {
        r.state = "incomplete";
    }
    r
}

impl Report {
    pub fn summary(&self) -> String {
        let mut s = format!(
            "{} · {} B · SHA-256 {}\nFields · {}   Content start · {}   Notes · {}\nByte ranges are zero-based and exclude the end position. The date declared in the header does not confirm the sender or delivery time.\n",
            self.source,
            self.bytes,
            self.sha256,
            self.fields.len(),
            self.body_start
                .map_or_else(|| "not determined".into(), |v| v.to_string()),
            self.issues.len()
        );
        for i in &self.issues {
            let _ = writeln!(s, "{} B · {}", i.offset, i.reason);
        }
        for f in &self.fields {
            let _ = writeln!(
                s,
                "{} #{} · [{}..{}) · lines {:?} · {} B after expansion",
                f.name, f.occurrence, f.start, f.end, f.line_starts, f.unfolded_bytes
            );
            metadata::describe(f, &mut s);
        }
        if let Some(a) = &self.attachment {
            a.describe(0, &mut s);
        }
        mime::describe(&self.parts, &mut s);
        s
    }
}

impl Inspection {
    pub fn summary(&self) -> String {
        match self {
            Self::Bat(r) => r.summary(),
            Self::Unified(r) => r.summary(),
            Self::Timeline(r) => r.summary(),
            Self::ProfileAddons(r) => r.summary(),
            Self::Mailto(r) => r.summary(),
            Self::Addins(r) => r.summary(),
            Self::Export(r) => r.summary(),
            Self::Message(r) => r.summary(),
            Self::Maildir(r) => r.summary(),
            Self::Container(c) => c.summary(),
        }
    }

    pub(crate) fn state(&self) -> &'static str {
        match self {
            Self::Bat(r) => r.state,
            Self::Unified(r) => r.state,
            Self::Timeline(_) => "incomplete",
            Self::ProfileAddons(r) => r.state,
            Self::Mailto(r) => r.state,
            Self::Addins(r) => r.state,
            Self::Export(r) => r.state,
            Self::Message(r) => r.state,
            Self::Maildir(r) => r.state,
            Self::Container(c) => c.state,
        }
    }

    pub(crate) fn report(
        &self,
        path: &Path,
        anchor: Option<&str>,
        package: Option<&Path>,
    ) -> Result<(String, String)> {
        ensure(
            path.extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("html")),
            "An .html file is required",
        )?;
        let package = match self {
            Self::Timeline(r) => Some(r.root.as_path()),
            Self::Maildir(r) => Some(r.root.as_path()),
            _ => package,
        };
        #[cfg(windows)]
        let guards = if let Some(dir) = package {
            let held = storage::Tree::hold(dir)?;
            let location = storage::Tree::parent(path)?;
            location.require_outside(&held)?;
            Some((held, location))
        } else {
            None
        };
        if let Some(dir) = package {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            ensure(
                !storage::canonical(parent)?.starts_with(storage::canonical(dir)?),
                "Save the report outside the mail package",
            )?;
        }
        let (mut page, mut digest) = self.render_report(VERSION)?;
        let mut sum = hash(page.as_bytes());
        if let Some(expected) = anchor {
            if !sum.eq_ignore_ascii_case(expected)
                && let Self::Bat(index) = self
            {
                for polish in [false, true] {
                    if let Some(old) = index.previous_report(polish) {
                        (page, digest) = Self::Bat(Box::new(old)).render_report(bat::PREVIOUS)?;
                        sum = hash(page.as_bytes());
                        if sum.eq_ignore_ascii_case(expected) {
                            break;
                        }
                    }
                }
            }
            ensure(
                sum.eq_ignore_ascii_case(expected),
                "Checksum of the rebuilt mail report does not match",
            )?;
            ensure(
                storage::read(path, page.len())? == page.as_bytes(),
                "Changed mail report",
            )?;
        } else {
            storage::write_new(path, page.as_bytes())?;
        }
        #[cfg(windows)]
        if let Some((held, location)) = guards {
            location.check()?;
            held.check()?;
        }
        Ok((sum, digest))
    }

    fn render_report(&self, version: &str) -> Result<(String, String)> {
        let json = serde_json::to_string(self)?;
        let digest = hash(json.as_bytes());
        let title = match self {
            Self::Bat(_) => "The Bat! · hint from extension and file version",
            Self::Unified(r) => r.title(),
            Self::Timeline(_) => "Mail and browser add-on changes",
            Self::ProfileAddons(r) => r.title(),
            Self::Mailto(r) => r.title(),
            Self::Addins(_) => "Classic Outlook · user add-in registration",
            Self::Export(r) if r.is_reference() => {
                "Comparison of a local EML copy with the profile observation"
            }
            Self::Export(_) => "Comparison of an EML export with the profile observation",
            Self::Message(_) => "EML headers",
            Self::Maildir(_) => "Maildir folder copy",
            Self::Container(_) => "Local mail container",
        };
        let state = if self.state() == "ok" {
            "Header structure recognized"
        } else {
            "Incomplete read"
        };
        let page = format!(
            r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>DiFiro | {title}</title>
<style>body{{margin:3em auto;max-width:65rem;padding:0 1em;color:#173345;font:16px system-ui}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.55}}summary{{cursor:pointer}}</style>
<h1>{title}</h1><p>DiFiro {version} · {state}</p><pre>{}</pre>
<details><summary>Manifest · SHA-256 {digest}</summary><pre id="manifest">{}</pre></details></html>"#,
            escape(&self.summary()),
            escape(&json)
        );
        Ok((page, digest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{evtx::sample::dir, interface::mail_headers};
    use std::fs;

    const HEAD: &[u8] = b"From: a@example.invalid\r\nDate: Fri, 21 Nov 1997 09:55:06 -0600\r\n";
    fn read(b: &[u8]) -> Report {
        parse(String::new(), b)
    }

    #[test]
    fn folds_keep_offsets_repeats_and_only_declared_text() {
        let raw = b"Received: one\r\n\tmore\r\n two\r\n";
        let data = [
            &raw[..],
            b"rECEIVED: 2\r\n",
            HEAD,
            b"X-HIDDEN: A\r\nx-hidden: B\r\nSubject: Re:\r\n =?utf-8?Q?=C5=81?=\r\n\r\nFrom: HIDDEN\r\n\xff",
        ]
        .concat();
        let r = read(&data);
        assert_eq!(r.state, "ok");
        assert_eq!(r.fields.len(), 7);
        let f = &r.fields[0];
        assert_eq!(f.line_starts, [0, 15, 22]);
        assert_eq!(f.raw_sha256, hash(raw));
        assert_eq!(f.unfolded(&data), b" one\tmore two");
        assert_eq!(f.end, r.fields[1].start);
        for i in [1, 5] {
            assert_eq!(r.fields[i].first_index, i - 1);
            assert_eq!(r.fields[i].occurrence, 2);
        }
        assert_eq!(&data[r.body_start.unwrap()..], b"From: HIDDEN\r\n\xff");
        assert!(
            !serde_json::to_string(&r)
                .unwrap()
                .to_uppercase()
                .contains("HIDDEN")
        );
        assert!(!r.summary().contains("HIDDEN"));
        let shown = |i: usize| r.fields[i].declared.as_ref()?.text.as_deref();
        assert_eq!(shown(2), Some("a@example.invalid"));
        assert_eq!(shown(6), Some("Re: Ł"));
        assert_eq!(shown(0), None);
        assert!(r.summary().contains("  Subject: Re: Ł\n"));
    }

    #[test]
    fn damaged_prefix_never_resyncs_or_certifies() {
        for (bad, reason) in [
            (&b"\tbad\r\n"[..], "orphan_fold"),
            (b"\n", "bare_lf"),
            (b"X:\r1\r\n", "invalid_octet"),
            (b"A B: 1\r\n", "invalid_name"),
            (b": A\r\n", "invalid_name"),
            (b"broken\r\n", "missing_colon"),
            (b"X: \0\r\n", "invalid_octet"),
            (b"X: \x80\r\n", "invalid_octet"),
        ] {
            let r = read(&[bad, HEAD, b"\r\n"].concat());
            assert_eq!(r.state, "incomplete");
            assert_eq!(r.issues[0].reason, reason);
            assert!(r.fields.is_empty() && r.body_start.is_none());
        }
        for (tail, reason) in [
            (&b""[..], "missing_separator"),
            (b"X: 1", "unterminated_line"),
            (b"From: b\r\n\r\n", "duplicate_from"),
            (b"Date: 2\r\n\r\n", "duplicate_date"),
            (b" \t\r\n\r\n", "empty_fold"),
        ] {
            let r = read(&[HEAD, tail].concat());
            assert_eq!(r.state, "incomplete");
            assert_eq!(r.issues[0].reason, reason);
            assert_eq!(r.issues[0].offset, HEAD.len());
        }
        assert_eq!(read(b"\r\n").state, "incomplete");
        assert_eq!(
            read(b"From:\r\nDate: d\r\n\r\n").issues[0].reason,
            "empty_required"
        );
    }

    #[test]
    fn bounds_at_998_and_work_limits() {
        let r = |n| read(&[HEAD, b"X:", &vec![b'a'; n], b"\r\n\r\n"].concat());
        assert_eq!(r(996).state, "ok");
        assert_eq!(r(997).issues[0].reason, "line_too_long");
        assert_eq!(
            read(&b"X:\r\n".repeat(MAX_LINES + 1)).issues[0].reason,
            "line_limit"
        );
        let line = [&b"X:"[..], &[b'a'; 996], b"\r\n"].concat();
        assert_eq!(read(&line.repeat(1050)).issues[0].reason, "header_limit");
    }

    #[test]
    fn command_binds_page_and_original_even_after_body_change() {
        let root = dir("mail-01");
        let p = root.0.join("A&B.EML");
        let out = root.0.join("index.html");
        let data = [HEAD, b"To: HIDDEN\r\nSubject: <b>x</b>\r\n\r\nbody"].concat();
        fs::write(&p, &data).unwrap();
        let mut a = vec![
            "mail-headers".into(),
            p.display().to_string(),
            "--html".into(),
            out.display().to_string(),
        ];
        let r = mail_headers(&a);
        assert_eq!(r.code, 0, "{:?}", r.error);
        assert_eq!(
            r.report_manifest_sha256.unwrap(),
            hash(&serde_json::to_vec(&r.result.unwrap()).unwrap())
        );
        let page = fs::read_to_string(&out).unwrap();
        assert!(page.contains("A&amp;B") && !page.contains("HIDDEN"));
        assert!(page.contains("&lt;b&gt;x&lt;/b&gt;") && !page.contains("<b>x"));
        assert_eq!(mail_headers(&a).code, 4);
        a[2] = "--check".into();
        assert_eq!(mail_headers(&a).code, 64);
        a.push("0".repeat(64));
        assert_eq!(mail_headers(&a).code, 4);
        a[4] = r.report_sha256.unwrap();
        assert_eq!(mail_headers(&a).code, 0);
        fs::write(&out, page.replace("A&amp;B", "C&amp;D")).unwrap();
        assert_eq!(mail_headers(&a).code, 4);
        fs::write(&out, page).unwrap();
        assert_eq!(fs::read(&p).unwrap(), data);
        fs::write(
            &p,
            [HEAD, b"To: HIDDEN\r\nSubject: <b>x</b>\r\n\r\nBody"].concat(),
        )
        .unwrap();
        assert_eq!(mail_headers(&a).code, 4);
        fs::write(&p, HEAD).unwrap();
        assert_eq!(mail_headers(&a[..2]).code, 6);
        a[1] = a[3].clone();
        assert_eq!(mail_headers(&a[..2]).code, 4);
    }
}
