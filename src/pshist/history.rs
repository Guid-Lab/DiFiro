//! PS-01, PS-02. A PSReadLine history file read as acquired: its encoding,
//! every line with its byte range, and the commands put together the way
//! PSReadLine reads them back.
//!
//! Facts from PowerShell/PSReadLine, tag v2.3.6 (commit
//! d2e770f93b7a53d8660a6402eb29d1ae1c35e767), file `PSReadLine/History.cs`,
//! BSD-2-Clause; facts only, no code copied:
//! - The file is written with `File.CreateText`/`File.AppendText` (UTF-8
//!   without a byte order mark), one `WriteLine` per command. A line break
//!   inside a command is written as a backtick followed by the line break.
//!   Commands PSReadLine marks as sensitive are not written at all.
//! - When read back, a line that ends with a backtick continues on the next
//!   line: the backtick is dropped and a line feed kept. The first line that
//!   does not end with a backtick closes the command.
//! - The file holds no time stamps. Lines follow the order of writes, which
//!   is not a date.

use crate::evtx::Finding;
use crate::{Error, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

pub const SCHEMA: &str = "difiro.ps-history/1";
/// Larger files are refused: PSReadLine keeps 4096 commands by default,
/// so a history file of this size is not a plain history.
pub const MAX_SIZE: u64 = 64 * 1024 * 1024;
/// Findings about single bad sequences kept in the reply; the counters stay
/// complete.
const MAX_SEQUENCE_FINDINGS: usize = 100;

#[derive(Debug, Serialize)]
pub struct Source {
    pub what: &'static str,
    pub file: &'static str,
    pub revision: &'static str,
    pub license: &'static str,
}

pub const SOURCES: &[Source] = &[Source {
    what: "Writing and reading PSReadLine history (encoding, continuation with the ` character, skipping sensitive commands)",
    file: "PowerShell/PSReadLine PSReadLine/History.cs",
    revision: "v2.3.6 d2e770f93b7a53d8660a6402eb29d1ae1c35e767",
    license: "BSD-2-Clause, facts only, no code",
}];

pub const LIMITATIONS: &[&str] = &[
    "The history file contains no time. Line order is the order of writes, not proof of date.",
    "Commands marked by PSReadLine as sensitive are not written to the file; their absence does not mean they were not run.",
    "A line ending with the ` character is joined with the next one as PSReadLine does, even if the command author intended otherwise.",
    "The file may have been changed or shortened outside PSReadLine; the report describes the state of the copy, not the course of the session.",
    "Command contents are not executed; they are shown as text.",
];

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Encoding {
    Utf8,
    Utf8Bom,
    Utf16le,
    Utf16be,
    Utf32le,
    Utf32be,
}

#[derive(Debug, Default, Serialize)]
pub struct Endings {
    pub crlf: usize,
    pub lf: usize,
    pub cr: usize,
    /// The last line, when the file does not end with a line break.
    pub none: usize,
}

#[derive(Debug, Serialize)]
pub struct Line {
    /// From 1.
    pub number: usize,
    /// Offset of the first byte in the file.
    pub byte_start: usize,
    /// Offset just past the line break (past the last byte without one).
    pub byte_end: usize,
    /// "crlf", "lf", "cr" or "none".
    pub terminator: &'static str,
    /// Decoded text; a bad sequence becomes U+FFFD.
    pub text: String,
    pub bad_sequences: usize,
    pub nul: bool,
    /// The bytes of the line as acquired, given when it holds a bad
    /// sequence or NUL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_hex: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Command {
    /// From 1, in the order of the file.
    pub index: usize,
    pub first_line: usize,
    pub last_line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    pub line_count: usize,
    /// Lines joined with LF, continuation backticks removed.
    pub text: String,
    /// SHA-256 of `text` as UTF-8.
    pub sha256: String,
    /// False when the file ends inside a continuation.
    pub complete: bool,
    /// A line of the command holds a bad sequence or NUL.
    pub damaged: bool,
}

#[derive(Debug, Serialize)]
pub struct HistoryReport {
    pub schema: &'static str,
    /// "ok" or "anomalies".
    pub state: &'static str,
    pub source: String,
    pub file_name: String,
    /// `<Host>` from `<Host>_history.txt`.
    pub host_name: Option<String>,
    pub size: u64,
    /// SHA-256 of the file exactly as read.
    pub sha256: String,
    pub encoding: Encoding,
    pub bom: bool,
    /// UTF-16 recognised from NUL bytes, without a byte order mark.
    pub encoding_guessed: bool,
    /// Offset of the first byte after the byte order mark.
    pub body_offset: usize,
    /// "none": the format keeps no time.
    pub time_basis: &'static str,
    pub line_count: usize,
    pub endings: Endings,
    /// Empty lines outside a continuation; not commands.
    pub blank_lines: usize,
    pub bad_sequences: usize,
    pub command_count: usize,
    pub multiline_commands: usize,
    pub incomplete_commands: usize,
    pub commands: Vec<Command>,
    /// Every line, only when asked for.
    pub lines: Vec<Line>,
    pub findings: Vec<Finding>,
    pub sources: &'static [Source],
    pub limitations: &'static [&'static str],
}

/// One decoded character with its place in the file.
struct Ch {
    c: char,
    at: usize,
    len: usize,
    /// Code of the bad sequence this character stands for.
    bad: Option<&'static str>,
}

fn detect(b: &[u8]) -> (Encoding, usize, bool) {
    match b {
        [0xFF, 0xFE, 0, 0, ..] => (Encoding::Utf32le, 4, false),
        [0, 0, 0xFE, 0xFF, ..] => (Encoding::Utf32be, 4, false),
        [0xEF, 0xBB, 0xBF, ..] => (Encoding::Utf8Bom, 3, false),
        [0xFF, 0xFE, ..] => (Encoding::Utf16le, 2, false),
        [0xFE, 0xFF, ..] => (Encoding::Utf16be, 2, false),
        _ => {
            // Without a mark: ASCII text in UTF-16 has NUL in every other byte.
            let pairs: Vec<&[u8; 2]> = b.as_chunks::<2>().0.iter().take(256).collect();
            let n = pairs.len();
            let le = pairs.iter().filter(|p| p[0] != 0 && p[1] == 0).count();
            let be = pairs.iter().filter(|p| p[0] == 0 && p[1] != 0).count();
            if n >= 2 && le * 4 >= n * 3 {
                (Encoding::Utf16le, 0, true)
            } else if n >= 2 && be * 4 >= n * 3 {
                (Encoding::Utf16be, 0, true)
            } else {
                (Encoding::Utf8, 0, false)
            }
        }
    }
}

fn each_utf8(b: &[u8], base: usize, f: &mut dyn FnMut(Ch)) {
    let mut pos = 0;
    for chunk in b.utf8_chunks() {
        for (i, c) in chunk.valid().char_indices() {
            f(Ch {
                c,
                at: base + pos + i,
                len: c.len_utf8(),
                bad: None,
            });
        }
        pos += chunk.valid().len();
        let bad = chunk.invalid();
        if !bad.is_empty() {
            f(Ch {
                c: '\u{FFFD}',
                at: base + pos,
                len: bad.len(),
                bad: Some("bad_utf8"),
            });
            pos += bad.len();
        }
    }
}

fn each_utf16(b: &[u8], base: usize, le: bool, f: &mut dyn FnMut(Ch)) {
    let unit = |i: usize| {
        let p = [b[i], b[i + 1]];
        if le {
            u16::from_le_bytes(p)
        } else {
            u16::from_be_bytes(p)
        }
    };
    let even = b.len() & !1;
    let mut i = 0;
    while i < even {
        let u = unit(i);
        let (c, len, bad) = match u {
            0xD800..=0xDBFF if i + 4 <= even && (0xDC00..=0xDFFF).contains(&unit(i + 2)) => {
                let v = 0x10000 + (((u as u32) - 0xD800) << 10) + ((unit(i + 2) as u32) - 0xDC00);
                (char::from_u32(v).unwrap_or('\u{FFFD}'), 4, None)
            }
            0xD800..=0xDFFF => ('\u{FFFD}', 2, Some("bad_utf16")),
            _ => (char::from_u32(u as u32).unwrap_or('\u{FFFD}'), 2, None),
        };
        f(Ch {
            c,
            at: base + i,
            len,
            bad,
        });
        i += len;
    }
    if b.len() > even {
        f(Ch {
            c: '\u{FFFD}',
            at: base + even,
            len: 1,
            bad: Some("odd_length"),
        });
    }
}

struct Lines<'a> {
    file: &'a [u8],
    lines: Vec<Line>,
    text: String,
    start: usize,
    bad: usize,
    nul: bool,
    cr: Option<(usize, usize)>,
    seq: Vec<(&'static str, usize, usize, usize)>,
}

impl Lines<'_> {
    fn finish(&mut self, end: usize, terminator: &'static str) {
        let raw = (self.bad > 0 || self.nul).then(|| crate::evtx::hex(&self.file[self.start..end]));
        self.lines.push(Line {
            number: self.lines.len() + 1,
            byte_start: self.start,
            byte_end: end,
            terminator,
            text: std::mem::take(&mut self.text),
            bad_sequences: self.bad,
            nul: self.nul,
            raw_hex: raw,
        });
        self.start = end;
        self.bad = 0;
        self.nul = false;
    }

    fn push(&mut self, ch: Ch) {
        if let Some((at, len)) = self.cr.take() {
            if ch.c == '\n' && ch.bad.is_none() {
                self.finish(ch.at + ch.len, "crlf");
                return;
            }
            self.finish(at + len, "cr");
        }
        if let Some(code) = ch.bad {
            self.bad += 1;
            self.seq.push((code, ch.at, ch.len, self.lines.len() + 1));
            self.text.push(ch.c);
            return;
        }
        match ch.c {
            '\r' => self.cr = Some((ch.at, ch.len)),
            '\n' => self.finish(ch.at + ch.len, "lf"),
            c => {
                if c == '\0' {
                    self.nul = true;
                }
                self.text.push(c);
            }
        }
    }

    fn end(&mut self) {
        if let Some((at, len)) = self.cr.take() {
            self.finish(at + len, "cr");
        }
        if self.start < self.file.len() {
            self.finish(self.file.len(), "none");
        }
    }
}

fn sha(s: &str) -> String {
    format!("{:x}", Sha256::digest(s.as_bytes()))
}

/// PSReadLine's reading rule over the lines; returns the commands and the
/// number of blank lines outside a continuation.
fn commands(lines: &[Line]) -> (Vec<Command>, usize) {
    let mut out = Vec::new();
    let mut blank = 0;
    let mut open: Option<(usize, String, bool)> = None;
    let close =
        |out: &mut Vec<Command>, first: usize, last: usize, text: String, damaged, complete| {
            let (a, b): (&Line, &Line) = (&lines[first], &lines[last]);
            out.push(Command {
                index: out.len() + 1,
                first_line: a.number,
                last_line: b.number,
                byte_start: a.byte_start,
                byte_end: b.byte_end,
                line_count: last - first + 1,
                sha256: sha(&text),
                text,
                complete,
                damaged,
            });
        };
    for (i, l) in lines.iter().enumerate() {
        let damaged = l.bad_sequences > 0 || l.nul;
        if let Some(body) = l.text.strip_suffix('`') {
            let (first, mut text, d) = open.take().unwrap_or((i, String::new(), false));
            text.push_str(body);
            text.push('\n');
            open = Some((first, text, d || damaged));
        } else if let Some((first, mut text, d)) = open.take() {
            text.push_str(&l.text);
            close(&mut out, first, i, text, d || damaged, true);
        } else if l.text.is_empty() {
            blank += 1;
        } else {
            close(&mut out, i, i, l.text.clone(), damaged, true);
        }
    }
    if let Some((first, text, d)) = open {
        close(&mut out, first, lines.len() - 1, text, d, false);
    }
    (out, blank)
}

fn read_file(path: &Path) -> Result<Vec<u8>> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(Error::Invalid(format!(
            "Not a regular file: {}",
            path.display()
        )));
    }
    if meta.len() > MAX_SIZE {
        return Err(Error::Invalid(format!(
            "File is {} B, more than the {} B allowed for PowerShell history",
            meta.len(),
            MAX_SIZE
        )));
    }
    let b = crate::steady::read(path, MAX_SIZE, "PSReadLine")?;
    if b.len() as u64 > MAX_SIZE {
        return Err(Error::Invalid(
            "File grew past the limit during the read".into(),
        ));
    }
    Ok(b)
}

fn seq_text(code: &str) -> &'static str {
    match code {
        "bad_utf8" => "malformed UTF-8 sequence",
        "bad_utf16" => "unpaired UTF-16 surrogate",
        _ => "odd number of UTF-16 bytes, last byte unpaired",
    }
}

/// Reads one history file. `all` keeps every line in the reply.
pub fn history(path: &Path, all: bool) -> Result<HistoryReport> {
    let b = read_file(path)?;
    Ok(describe(path, &b, all))
}

pub fn describe(path: &Path, b: &[u8], all: bool) -> HistoryReport {
    let mut findings = Vec::new();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let host_name = file_name
        .len()
        .checked_sub("_history.txt".len())
        .filter(|&n| n > 0 && file_name.is_char_boundary(n))
        .filter(|&n| file_name[n..].eq_ignore_ascii_case("_history.txt"))
        .map(|n| file_name[..n].to_string());
    if host_name.is_none() {
        findings.push(Finding::info(
            "name_not_psreadline",
            format!(
                "Name “{file_name}” is not in the <Host>_history.txt form; host name not determined"
            ),
        ));
    }
    let (encoding, body_offset, guessed) = detect(b);
    let mut lines = Lines {
        file: b,
        lines: Vec::new(),
        text: String::new(),
        start: body_offset,
        bad: 0,
        nul: false,
        cr: None,
        seq: Vec::new(),
    };
    let body = &b[body_offset..];
    match encoding {
        Encoding::Utf8 | Encoding::Utf8Bom => each_utf8(body, body_offset, &mut |c| lines.push(c)),
        Encoding::Utf16le => each_utf16(body, body_offset, true, &mut |c| lines.push(c)),
        Encoding::Utf16be => each_utf16(body, body_offset, false, &mut |c| lines.push(c)),
        Encoding::Utf32le | Encoding::Utf32be => findings.push(Finding::anomaly(
            "encoding_unsupported",
            "UTF-32 byte order mark: PSReadLine does not write this, content not read".into(),
        )),
    }
    if !matches!(encoding, Encoding::Utf32le | Encoding::Utf32be) {
        lines.end();
    }
    match encoding {
        Encoding::Utf8Bom => findings.push(Finding::info(
            "bom_utf8",
            "UTF-8 mark at the start: PSReadLine 2.3.6 writes without it, another program may have saved the file".into(),
        )),
        Encoding::Utf16le | Encoding::Utf16be if guessed => findings.push(Finding::anomaly(
            "utf16_without_bom",
            "UTF-16 recognized by NUL bytes, without a mark: PSReadLine would read this file as UTF-8".into(),
        )),
        Encoding::Utf16le | Encoding::Utf16be => findings.push(Finding::info(
            "encoding_utf16",
            "UTF-16 file with a mark: PSReadLine 2.3.6 writes UTF-8, another program may have saved the file".into(),
        )),
        _ => {}
    }
    let seq_total = lines.seq.len();
    for &(code, at, len, line) in lines.seq.iter().take(MAX_SEQUENCE_FINDINGS) {
        findings.push(Finding::anomaly(
            code,
            format!(
                "{}: offset {at}, length {len} B, line {line}, bytes {}",
                seq_text(code),
                crate::evtx::hex(&b[at..at + len])
            ),
        ));
    }
    if seq_total > MAX_SEQUENCE_FINDINGS {
        findings.push(Finding::info(
            "sequences_truncated",
            format!(
                "Showing {MAX_SEQUENCE_FINDINGS} of {seq_total} malformed sequences; the count is in the bad_sequences field"
            ),
        ));
    }
    let lines = lines.lines;
    let mut endings = Endings::default();
    for l in &lines {
        match l.terminator {
            "crlf" => endings.crlf += 1,
            "lf" => endings.lf += 1,
            "cr" => endings.cr += 1,
            _ => endings.none += 1,
        }
        if l.nul {
            findings.push(Finding::anomaly(
                "nul_in_line",
                format!(
                    "Line {} (offset {}) contains a NUL byte; PSReadLine does not write it in a command",
                    l.number, l.byte_start
                ),
            ));
        }
    }
    let kinds = [endings.crlf, endings.lf, endings.cr]
        .iter()
        .filter(|&&n| n > 0)
        .count();
    if kinds > 1 {
        findings.push(Finding::info(
            "line_endings_mixed",
            format!(
                "Mixed line endings: CRLF {}, LF {}, CR {}; the file may have been merged or edited",
                endings.crlf, endings.lf, endings.cr
            ),
        ));
    }
    if let Some(l) = lines.last().filter(|l| l.terminator == "none") {
        findings.push(Finding::anomaly(
            "last_line_unterminated",
            format!(
                "The last line ({}) does not end with a line ending; PSReadLine ends every command this way, so the file may have been truncated",
                l.number
            ),
        ));
    }
    let (commands, blank_lines) = commands(&lines);
    for c in commands.iter().filter(|c| !c.complete) {
        findings.push(Finding::anomaly(
            "unterminated_continuation",
            format!(
                "Command {} (lines {}–{}) ends with the ` character at the end of the file; the rest is missing",
                c.index, c.first_line, c.last_line
            ),
        ));
    }
    if b.is_empty() {
        findings.push(Finding::info("empty_file", "File is empty".into()));
    }
    let state = if findings.iter().any(|f| f.kind == "anomaly") {
        "anomalies"
    } else {
        "ok"
    };
    HistoryReport {
        schema: SCHEMA,
        state,
        source: path.display().to_string(),
        file_name,
        host_name,
        size: b.len() as u64,
        sha256: crate::hash(b),
        encoding,
        bom: body_offset > 0,
        encoding_guessed: guessed,
        body_offset,
        time_basis: "none",
        line_count: lines.len(),
        endings,
        blank_lines,
        bad_sequences: seq_total,
        command_count: commands.len(),
        multiline_commands: commands.iter().filter(|c| c.line_count > 1).count(),
        incomplete_commands: commands.iter().filter(|c| !c.complete).count(),
        commands,
        lines: if all { lines } else { Vec::new() },
        findings,
        sources: SOURCES,
        limitations: LIMITATIONS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(name: &str, b: &[u8]) -> HistoryReport {
        describe(Path::new(name), b, true)
    }
    fn codes(r: &HistoryReport) -> Vec<&'static str> {
        r.findings.iter().map(|f| f.code).collect()
    }
    fn utf16(s: &str, le: bool, bom: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if bom {
            out.extend(if le { [0xFF, 0xFE] } else { [0xFE, 0xFF] });
        }
        for u in s.encode_utf16() {
            out.extend(if le { u.to_le_bytes() } else { u.to_be_bytes() });
        }
        out
    }

    const SAMPLE: &str = "Get-Date\r\nGet-ChildItem `\r\n  -Path C:\\Lab `\r\n  -Recurse\r\nWrite-Output \"zażółć\"\r\n";

    #[test]
    fn utf8_without_bom_like_psreadline() {
        let r = d("ConsoleHost_history.txt", SAMPLE.as_bytes());
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert_eq!(r.schema, "difiro.ps-history/1");
        assert_eq!(r.encoding, Encoding::Utf8);
        assert!(!r.bom && !r.encoding_guessed);
        assert_eq!(r.host_name.as_deref(), Some("ConsoleHost"));
        assert_eq!(r.time_basis, "none");
        assert_eq!(r.line_count, 5);
        assert_eq!(r.endings.crlf, 5);
        assert_eq!(r.command_count, 3);
        assert_eq!(r.multiline_commands, 1);
        let c = &r.commands[1];
        assert_eq!(c.text, "Get-ChildItem \n  -Path C:\\Lab \n  -Recurse");
        assert_eq!((c.first_line, c.last_line, c.line_count), (2, 4, 3));
        assert_eq!(c.byte_start, 10);
        assert_eq!(
            &SAMPLE.as_bytes()[c.byte_start..c.byte_end],
            "Get-ChildItem `\r\n  -Path C:\\Lab `\r\n  -Recurse\r\n".as_bytes()
        );
        assert_eq!(
            c.sha256,
            sha("Get-ChildItem \n  -Path C:\\Lab \n  -Recurse")
        );
        assert_eq!(r.commands[2].text, "Write-Output \"zażółć\"");
        assert_eq!(r.sha256, crate::hash(SAMPLE.as_bytes()));
        // Line ranges cover the file without gaps.
        let mut at = 0;
        for l in &r.lines {
            assert_eq!(l.byte_start, at);
            at = l.byte_end;
        }
        assert_eq!(at, SAMPLE.len());
    }

    #[test]
    fn byte_order_marks() {
        let mut b = vec![0xEF, 0xBB, 0xBF];
        b.extend(SAMPLE.as_bytes());
        let r = d("ConsoleHost_history.txt", &b);
        assert_eq!(r.encoding, Encoding::Utf8Bom);
        assert_eq!((r.bom, r.body_offset), (true, 3));
        assert_eq!(r.lines[0].byte_start, 3);
        assert_eq!(codes(&r), ["bom_utf8"]);
        assert_eq!(r.state, "ok");
        assert_eq!(r.commands[1].byte_start, 13);
        for (le, enc) in [(true, Encoding::Utf16le), (false, Encoding::Utf16be)] {
            let b = utf16(SAMPLE, le, true);
            let r = d("ConsoleHost_history.txt", &b);
            assert_eq!(r.encoding, enc);
            assert_eq!(codes(&r), ["encoding_utf16"]);
            assert_eq!(r.command_count, 3);
            assert_eq!(r.commands[2].text, "Write-Output \"zażółć\"");
            assert_eq!(r.commands[1].byte_start, 2 + 10 * 2);
            assert_eq!(r.lines.last().unwrap().byte_end, b.len());
        }
        let r = d("x_history.txt", &[0xFF, 0xFE, 0, 0, b'a', 0, 0, 0]);
        assert_eq!(r.encoding, Encoding::Utf32le);
        assert_eq!(codes(&r), ["encoding_unsupported"]);
        assert_eq!((r.line_count, r.command_count), (0, 0));
        assert_eq!(r.state, "anomalies");
        let r = d("x_history.txt", &[0, 0, 0xFE, 0xFF, 0, 0, 0, b'a']);
        assert_eq!(r.encoding, Encoding::Utf32be);
    }

    #[test]
    fn utf16_without_mark_is_flagged() {
        for (le, enc) in [(true, Encoding::Utf16le), (false, Encoding::Utf16be)] {
            let r = d(
                "ConsoleHost_history.txt",
                &utf16("Get-Process\r\nGet-Service\r\n", le, false),
            );
            assert_eq!(r.encoding, enc);
            assert!(r.encoding_guessed && !r.bom);
            assert_eq!(codes(&r), ["utf16_without_bom"]);
            assert_eq!(r.state, "anomalies");
            assert_eq!(r.commands[1].text, "Get-Service");
        }
    }

    #[test]
    fn bad_utf8_is_marked_with_place() {
        let b = b"Get-Date\r\nWrite-Output \xC3\x28 ok\r\nexit\r\n";
        let r = d("ConsoleHost_history.txt", b);
        assert_eq!(r.state, "anomalies");
        assert_eq!(r.bad_sequences, 1);
        let f = &r.findings[0];
        assert_eq!(f.code, "bad_utf8");
        assert!(
            f.text.contains("offset 23")
                && f.text.contains("line 2")
                && f.text.contains("bytes c3"),
            "{}",
            f.text
        );
        let l = &r.lines[1];
        assert_eq!(l.text, "Write-Output \u{FFFD}( ok");
        assert_eq!(l.bad_sequences, 1);
        assert_eq!(
            l.raw_hex.as_deref(),
            Some(crate::evtx::hex(&b[10..30]).as_str())
        );
        assert!(r.lines[0].raw_hex.is_none());
        assert!(r.commands[1].damaged && !r.commands[0].damaged);
        assert_eq!(r.command_count, 3);
        // A truncated sequence at the very end.
        let r = d("ConsoleHost_history.txt", b"dir\r\n\xE2\x82");
        assert_eq!(codes(&r), ["bad_utf8", "last_line_unterminated"]);
        assert!(r.findings[0].text.contains("length 2 B"));
    }

    #[test]
    fn bad_utf16_is_marked() {
        let mut b = utf16("ab", true, true);
        b.extend(0xD800u16.to_le_bytes());
        b.extend(utf16("c\r\n", true, false));
        b.push(0x41);
        let r = d("ConsoleHost_history.txt", &b);
        assert_eq!(
            codes(&r),
            [
                "encoding_utf16",
                "bad_utf16",
                "odd_length",
                "last_line_unterminated"
            ]
        );
        assert_eq!(r.lines[0].text, "ab\u{FFFD}c");
        assert_eq!(r.lines[1].text, "\u{FFFD}");
        assert_eq!(
            (r.lines[1].byte_start, r.lines[1].byte_end),
            (b.len() - 1, b.len())
        );
        // A valid surrogate pair is one character.
        let r = d("ConsoleHost_history.txt", &utf16("echo 😀\r\n", true, true));
        assert_eq!(r.state, "ok");
        assert_eq!(r.commands[0].text, "echo 😀");
    }

    #[test]
    fn line_endings_and_nul() {
        let r = d("ConsoleHost_history.txt", b"a\r\nb\nc\rd\r\n");
        assert_eq!((r.endings.crlf, r.endings.lf, r.endings.cr), (2, 1, 1));
        assert_eq!(codes(&r), ["line_endings_mixed"]);
        assert_eq!(r.command_count, 4);
        assert_eq!(r.lines[2].terminator, "cr");
        assert_eq!((r.lines[2].byte_start, r.lines[2].byte_end), (5, 7));
        let r = d("ConsoleHost_history.txt", b"a\0b\r\n");
        assert_eq!(codes(&r), ["nul_in_line"]);
        assert_eq!(r.lines[0].raw_hex.as_deref(), Some("6100620d0a"));
        // CR at the end of the file closes the line.
        let r = d("ConsoleHost_history.txt", b"a\r");
        assert_eq!((r.line_count, r.endings.cr), (1, 1));
    }

    #[test]
    fn continuation_rules() {
        // Backtick-only line and blank lines inside and outside.
        let s = "\r\nfirst `\r\n`\r\n\r\nend\r\n\r\nsolo\r\n";
        let r = d("ConsoleHost_history.txt", s.as_bytes());
        assert_eq!(r.state, "ok");
        assert_eq!(r.blank_lines, 2);
        assert_eq!(r.command_count, 3);
        // The empty line closes the continuation, as in PSReadLine.
        assert_eq!(r.commands[0].text, "first \n\n");
        assert_eq!((r.commands[0].first_line, r.commands[0].last_line), (2, 4));
        assert_eq!(r.commands[1].text, "end");
        assert_eq!(r.commands[2].first_line, 7);
        // Two identical commands stay two entries.
        let r = d("ConsoleHost_history.txt", b"whoami\r\nwhoami\r\n");
        assert_eq!(r.command_count, 2);
        assert_eq!(r.commands[0].sha256, r.commands[1].sha256);
        assert_ne!(r.commands[0].first_line, r.commands[1].first_line);
        // A file ending inside a continuation.
        let r = d(
            "ConsoleHost_history.txt",
            b"ok\r\nGet-Item `\r\n  -Path a `\r\n",
        );
        assert_eq!(codes(&r), ["unterminated_continuation"]);
        let c = &r.commands[1];
        assert!(!c.complete);
        assert_eq!(c.text, "Get-Item \n  -Path a \n");
        assert_eq!((c.first_line, c.last_line), (2, 3));
        assert_eq!(r.incomplete_commands, 1);
    }

    #[test]
    fn names_and_empty_file() {
        let r = d("Visual Studio Code Host_history.txt", b"");
        assert_eq!(r.host_name.as_deref(), Some("Visual Studio Code Host"));
        assert_eq!(codes(&r), ["empty_file"]);
        assert_eq!((r.line_count, r.command_count, r.state), (0, 0, "ok"));
        let r = d("history.txt", b"a\r\n");
        assert_eq!(r.host_name, None);
        assert_eq!(codes(&r), ["name_not_psreadline"]);
        assert_eq!(r.state, "ok");
        let r = d("_history.txt", b"a\r\n");
        assert_eq!(r.host_name, None);
    }

    #[test]
    fn many_bad_sequences_are_counted() {
        let b: Vec<u8> = std::iter::repeat_n([0xFFu8, b'\n'], 150)
            .flatten()
            .collect();
        let r = d("ConsoleHost_history.txt", &b);
        assert_eq!(r.bad_sequences, 150);
        assert_eq!(
            r.findings.iter().filter(|f| f.code == "bad_utf8").count(),
            100
        );
        assert!(codes(&r).contains(&"sequences_truncated"));
        assert_eq!(r.line_count, 150);
    }

    #[test]
    fn files_on_disk() {
        let dir = crate::evtx::sample::dir("pshist");
        let p = crate::evtx::sample::write(&dir, "ConsoleHost_history.txt", SAMPLE.as_bytes());
        let r = history(&p, false).unwrap();
        assert!(r.lines.is_empty());
        assert_eq!(r.line_count, 5);
        assert_eq!(r.size, SAMPLE.len() as u64);
        assert!(matches!(history(&dir.0, false), Err(Error::Invalid(_))));
        assert!(matches!(
            history(&dir.0.join("none"), false),
            Err(Error::Io(_))
        ));
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["encoding"], "utf8");
        assert_eq!(json["commands"][1]["line_count"], 3);
        assert!(json["lines"].as_array().unwrap().is_empty());
    }
}
