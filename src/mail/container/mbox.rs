//! MAIL-08. Strict subset of the comm-central MBOX writer (15e349b3).
//! This indexes possible records, never attributes a client or certifies a count.
use crate::mail::{Report, Serialize, Write, hash, metadata, parse, stored};

/// Thunderbird and Betterbird quote every `>*From ` line, so one sign is removed.
pub(in crate::mail) const QUOTED: &str = "mboxrd-crlf-subset/1";
/// SeaMonkey quotes only `From `, so a stored `>From ` line is ambiguous and stays as it is.
pub(in crate::mail) const STORED: &str = "mboxo-crlf-stored/1";

pub(in crate::mail) const LIMIT: usize = 8 * 1024 * 1024;
const RECORDS: usize = 256;
const ITEMS: usize = 8192;

#[derive(Debug, Serialize)]
pub(in crate::mail) struct Index {
    pub(in crate::mail) variant: &'static str,
    entries: Vec<Entry>,
}

#[derive(Debug, Serialize)]
pub(in crate::mail) struct Entry {
    start: usize,
    end: usize,
    record_sha256: String,
    payload_start: usize,
    payload_end: usize,
    payload_sha256: String,
    removed_quotes: usize,
    ambiguous_quotes: usize,
    pub(in crate::mail) client_fields: Option<stored::ClientFields>,
    pub(in crate::mail) message: Report,
}

fn envelope(line: &[u8]) -> bool {
    if line.len() > 1024 || !line.is_ascii() {
        return false;
    }
    let Ok(s) = std::str::from_utf8(line) else {
        return false;
    };
    let mut fields = s.split(' ');
    let (
        Some("From"),
        Some(sender),
        Some(weekday),
        Some(month),
        Some(day),
        Some(time),
        Some(year),
        None,
    ) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    )
    else {
        return false;
    };
    !sender.is_empty()
        && sender.bytes().all(|b| b.is_ascii_graphic())
        && weekday.len() == 3
        && month.len() == 3
        && day.len() == 2
        && time.len() == 8
        && year.len() == 4
        && metadata::valid_envelope_date(&format!("{weekday}, {day} {month} {year} {time} +0000"))
}

pub(in crate::mail) fn inspect(data: &[u8], variant: &'static str) -> Result<Index, &'static str> {
    let unquote = variant == QUOTED;
    let mut ranges = Vec::new();
    let mut pos = 0;
    for line in data.split_inclusive(|&c| c == b'\n') {
        let body = line.strip_suffix(b"\r\n").ok_or("mbox_line_end")?;
        if body.contains(&b'\r') {
            return Err("mbox_line_end");
        }
        if body.starts_with(b"From ") {
            if !envelope(body) || (pos != 0 && !data[..pos].ends_with(b"\r\n\r\n")) {
                return Err("mbox_ambiguous_envelope");
            }
            if ranges.len() == RECORDS {
                return Err("mbox_record_limit");
            }
            ranges.push((pos, pos + line.len()));
        }
        pos += line.len();
    }
    if !matches!(ranges.first(), Some((0, _))) || !data.ends_with(b"\r\n\r\n") {
        return Err("mbox_framing");
    }
    ranges.push((data.len(), data.len()));
    let mut entries = Vec::new();
    let mut budget = ITEMS;
    for pair in ranges.windows(2) {
        let (start, payload_start) = pair[0];
        let end = pair[1].0;
        let payload_end = end - 2;
        let payload = data.get(payload_start..payload_end).ok_or("mbox_framing")?;
        let client_fields = stored::client_fields(payload, payload_start);
        let eml_start = client_fields.as_ref().map_or(payload_start, |f| f.end);
        let copy = &data[eml_start..payload_end];
        let mut eml = Vec::with_capacity(copy.len());
        let mut ambiguous_quotes = 0;
        for line in copy.split_inclusive(|&c| c == b'\n') {
            let quotes = line.iter().take_while(|&&c| c == b'>').count();
            let quoted = quotes > 0 && line[quotes..].starts_with(b"From ");
            let remove = quoted && unquote;
            ambiguous_quotes += usize::from(quoted && !unquote && quotes == 1);
            eml.extend_from_slice(&line[usize::from(remove)..]);
        }
        let message = parse(
            format!(
                "MBOX [{eml_start}..{payload_end}) · {}",
                if unquote {
                    "after unquoting"
                } else {
                    "as stored"
                }
            ),
            &eml,
        );
        // No recovery at a later plausible separator after damaged MIME or headers.
        if message.state != "ok" {
            return Err("mbox_incomplete_message");
        }
        let cost = message.parts.len()
            + message
                .fields
                .iter()
                .map(|f| f.line_starts.len() + f.identifiers.len())
                .sum::<usize>();
        budget = budget.checked_sub(cost).ok_or("mbox_index_limit")?;
        entries.push(Entry {
            start,
            end,
            record_sha256: hash(&data[start..end]),
            payload_start,
            payload_end,
            payload_sha256: hash(payload),
            removed_quotes: copy.len() - eml.len(),
            ambiguous_quotes,
            client_fields,
            message,
        });
    }
    Ok(Index { variant, entries })
}

impl Index {
    /// A file of the SeaMonkey folder holds one framed record and nothing else.
    pub(in crate::mail) fn single(mut self) -> Option<Entry> {
        let entry = self.entries.pop()?;
        self.entries.is_empty().then_some(entry)
    }

    pub(super) fn messages(&self) -> impl Iterator<Item = &Report> {
        self.entries.iter().map(|e| &e.message)
    }

    pub(super) fn summary(&self) -> String {
        let mut s = format!(
            "MBOX · possible entries · {}. Client and version not determined. Field and part positions refer to the derived EML.\n",
            self.entries.len()
        );
        for e in &self.entries {
            e.framing(&mut s);
            s.push_str(&e.message.summary());
        }
        s
    }
}

impl Entry {
    pub(in crate::mail) fn framing(&self, s: &mut String) {
        let _ = writeln!(
            s,
            "Entry [{}..{}) · SHA-256 {} · quote characters removed · {}",
            self.start, self.end, self.record_sha256, self.removed_quotes
        );
        if self.removed_quotes > 0 {
            s.push_str("Unquoting assumes mboxrd format (Thunderbird, Betterbird). SeaMonkey writes differently and requires an observation with its own variant.\n");
        }
        if self.ambiguous_quotes > 0 {
            let _ = writeln!(
                s,
                "Lines “>From ” left unchanged · {}. The stored form does not show whether the > character was in the original.",
                self.ambiguous_quotes
            );
        }
        if let Some(fields) = &self.client_fields {
            s.push_str(&fields.summary());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{evtx::sample::dir, mail::Inspection};
    use std::fs;

    const SEP: &str = "From - Mon Jan 01 00:01:00 2024\r\n";
    const HEAD: &str = "From: lab@example.invalid\r\nTo: HIDDEN@example.invalid\r\nDate: 1 Jan 2024 00:01 +0000\r\n";
    const MIME: &str = "Content-Type: multipart/mixed; boundary=Z\r\n\r\n--Z\r\nContent-Disposition: attachment\r\nContent-Transfer-Encoding: base64\r\n\r\nAQI=\r\n--Z--\r\n";
    #[test]
    fn quoted_body_and_mime_keep_distinct_ranges() {
        let raw = format!("{HEAD}\r\n>{SEP}>>From example\r\n>Fromage\r\n");
        let first = format!("{SEP}{raw}\r\n");
        let second = format!("{SEP}{HEAD}{MIME}\r\n");
        let data = format!("{first}{second}");
        let index = inspect(data.as_bytes(), QUOTED).unwrap();
        let [a, b] = &index.entries[..] else { panic!() };
        assert_eq!(
            (a.start, a.end, b.start, b.end),
            (0, first.len(), first.len(), data.len())
        );
        assert_eq!(a.record_sha256, hash(first.as_bytes()));
        assert_eq!(a.payload_sha256, hash(raw.as_bytes()));
        assert_eq!(a.removed_quotes, 2);
        assert_eq!(
            a.message.sha256,
            hash(format!("{HEAD}\r\n{SEP}>From example\r\n>Fromage\r\n").as_bytes())
        );
        assert_eq!(b.message.parts.len(), 1);
        assert_eq!(
            b.message.parts[0]
                .attachment
                .as_ref()
                .unwrap()
                .decoded_sum(),
            Some(hash(&[1, 2]).as_str())
        );
        assert!(!serde_json::to_string(&index).unwrap().contains("HIDDEN"));
        assert!(!index.summary().contains("HIDDEN"));
    }
    #[test]
    fn reject_ambiguous_boundaries_and_partial_index() {
        let valid = format!("{SEP}{HEAD}\r\nbody\r\n\r\n");
        for bad in [
            valid.replace("body", "From text"),
            valid.replace("Mon", "Tue"),
            valid.replace("body", SEP),
            valid.replace("\r\n", "\n"),
            valid.replace("body", "x\ry"),
            valid.replace(HEAD, ""),
            valid.replace("body", "\r\nFrom - Mon Jan 01 00:01:00 2024\r\nnot headers"),
            format!("{valid}{SEP}{HEAD}{}", MIME.replace("--Z--", "--X--")),
        ] {
            assert!(inspect(bad.as_bytes(), QUOTED).is_err());
        }
        for n in 0..valid.len() {
            assert!(inspect(&valid.as_bytes()[..n], QUOTED).is_err());
        }
        assert_eq!(
            inspect(valid.repeat(RECORDS + 1).as_bytes(), QUOTED).unwrap_err(),
            "mbox_record_limit"
        );
        let large = format!("{SEP}{HEAD}{}\r\nbody\r\n\r\n", "X: y\r\n".repeat(4095));
        assert_eq!(
            inspect(large.repeat(2).as_bytes(), QUOTED).unwrap_err(),
            "mbox_index_limit"
        );
    }
    #[test]
    fn report_checks_envelope_and_size_limit() {
        let root = dir("mail-08-mbox");
        let file = root.0.join("archive.MBOX");
        let page = root.0.join("report.html");
        let data = format!("{SEP}{HEAD}{MIME}\r\n");
        fs::write(&file, &data).unwrap();
        let read = || crate::mail::inspect(&file).unwrap();
        let first = read();
        let (sum, _) = first.report(&page, None, None).unwrap();
        read().report(&page, Some(&sum), None).unwrap();
        fs::write(&file, data.replace("From -", "From x")).unwrap();
        assert!(read().report(&page, Some(&sum), None).is_err());
        fs::OpenOptions::new()
            .write(true)
            .open(&file)
            .unwrap()
            .set_len((LIMIT + 1) as u64)
            .unwrap();
        let Inspection::Container(c) = read() else {
            panic!()
        };
        assert_eq!(c.limitation, "mbox_size_limit");
        assert!(c.mbox.is_none() && c.message_count.is_none());
        assert_eq!(c.sha256, hash(&fs::read(&file).unwrap()));
    }
    #[test]
    fn client_lines_and_seamonkey_quoting() {
        let fields =
            "X-Mozilla-Status: 0001\r\nX-Mozilla-Status2: 00000000\r\nX-Mozilla-Keys:   \r\n";
        let source = format!("{HEAD}\r\n{SEP}>From x\r\n>>From y\r\n");
        let rd = source
            .replace(">From", ">>From")
            .replace(SEP, &format!(">{SEP}"));
        let data = format!("{SEP}{fields}{rd}\r\n").repeat(2);
        let index = inspect(data.as_bytes(), QUOTED).unwrap();
        let [a, b] = &index.entries[..] else { panic!() };
        assert_eq!(a.message.sha256, hash(source.as_bytes()));
        assert_eq!(b.message.sha256, a.message.sha256);
        assert_eq!((a.removed_quotes, a.ambiguous_quotes), (3, 0));
        assert_eq!(b.start, data.len() / 2);
        let end = b.client_fields.as_ref().unwrap().end;
        assert_eq!(end, b.payload_start + fields.len());
        assert!(index.summary().contains("assumes mboxrd format"));
        // SeaMonkey leaves `>From x` alone, so the stored bytes are the only certain copy.
        let kept = source.replace(SEP, &format!(">{SEP}"));
        let data = format!("{SEP}{fields}{kept}\r\n");
        let index = inspect(data.as_bytes(), STORED).unwrap();
        assert_eq!(index.variant, STORED);
        assert!(index.summary().contains("left unchanged · 2"));
        let entry = index.single().unwrap();
        assert_eq!(entry.message.sha256, hash(kept.as_bytes()));
        assert_eq!((entry.removed_quotes, entry.ambiguous_quotes), (0, 2));
        let twice = inspect(data.repeat(2).as_bytes(), STORED).unwrap();
        assert!(twice.single().is_none());
        // Damaged client lines stay in the message instead of being guessed.
        let odd = data.replace("Status2: 0", "Status2: x");
        let index = inspect(odd.as_bytes(), STORED).unwrap();
        assert!(index.entries[0].client_fields.is_none());
    }
}
