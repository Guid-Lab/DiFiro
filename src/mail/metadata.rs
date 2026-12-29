//! MAIL-02. RFC 5322 §§3.3, 3.6.1 and 3.6.4, modern numeric zones and
//! dot-atom identifiers only. No local clock, default time zone or ID text.
use super::{Field, Issue, Report, words};
use crate::{clock, evtx::window::parse_instant, hash};
use serde::Serialize;
use std::fmt::Write;

const MAX_IDS: usize = 4096;
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

#[derive(Debug, Serialize)]
pub(super) struct Date {
    local: String,
    zone: String,
    offset_minutes: Option<i32>,
    utc: String,
    precision: &'static str,
}

#[derive(Debug, Serialize)]
pub(super) struct Identifier {
    start: usize,
    end: usize,
    pub(super) sha256: String,
}

type Parsed<T> = Result<T, &'static str>;

pub(super) fn valid_envelope_date(value: &str) -> bool {
    date(value.as_bytes()).is_ok()
}

fn date(value: &[u8]) -> Parsed<Date> {
    let bad = "unsupported_date";
    let text = std::str::from_utf8(value).map_err(|_| bad)?;
    let (weekday, rest) = match text.split_once(',') {
        Some((day, rest)) => (Some(day.trim_start()), rest),
        None => (None, text),
    };
    let mut parts = rest.split_ascii_whitespace();
    let day = parts.next().ok_or(bad)?;
    let month = parts.next().ok_or(bad)?;
    let year = parts.next().ok_or(bad)?;
    let time = parts.next().ok_or(bad)?;
    let zone = parts.next().ok_or("missing_zone")?;
    if parts.next().is_some()
        || !text.is_ascii()
        || day.len() > 2
        || !day.bytes().all(|b| b.is_ascii_digit())
        || year.len() != 4
        || !year.bytes().all(|b| b.is_ascii_digit())
        || year < "1900"
    {
        return Err(bad);
    }
    let month = MONTHS
        .iter()
        .position(|m| m.eq_ignore_ascii_case(month))
        .ok_or(bad)?
        + 1;
    let (seconds, precision) = match time.len() {
        5 => (":00", "minute"),
        8 => ("", "second"),
        _ => return Err(bad),
    };
    if zone.len() != 5
        || !matches!(zone.as_bytes()[0], b'+' | b'-')
        || !zone[1..].bytes().all(|b| b.is_ascii_digit())
        || &zone[1..3] > "23"
        || &zone[3..] > "59"
    {
        return Err("unsupported_zone");
    }
    // RFC 5322 -0000 denotes UT but says nothing about the writer's local zone.
    let unknown = zone == "-0000";
    let suffix = if unknown {
        "Z".to_owned()
    } else {
        format!("{}:{}", &zone[..3], &zone[3..])
    };
    let local = format!("{year}-{month:02}-{day:0>2}T{time}");
    let (ticks, offset) = parse_instant(&format!("{local}{seconds}{suffix}")).map_err(|_| bad)?;
    // 1601-01-01 was a Monday. Check the date as written, before conversion.
    let local_seconds = (ticks / 10_000_000) as i64 + i64::from(offset) * 60;
    let expected = DAYS[(local_seconds / 86400 % 7) as usize];
    if weekday.is_some_and(|s| !expected.eq_ignore_ascii_case(s)) {
        return Err("weekday_mismatch");
    }
    let full = clock::utc(ticks).map_err(|_| bad)?;
    let utc = format!("{}Z", &full[..local.len()]);
    Ok(Date {
        local,
        zone: zone.to_owned(),
        offset_minutes: (!unknown).then_some(offset),
        utc,
        precision,
    })
}

fn atom_list(bytes: &[u8]) -> bool {
    bytes.split(|&b| b == b'.').all(|part| {
        !part.is_empty()
            && part
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(b))
    })
}

fn identifiers(f: &Field, data: &[u8], budget: &mut usize) -> Parsed<Vec<Identifier>> {
    let bad = "unsupported_message_id";
    let mut ids = Vec::new();
    let mut pos = f.value_start;
    // A fold can only occur between tokens. Read original positions, including
    // both brackets in each range, excluding them from the identifier hash.
    let end = f.end - 2;
    while pos < end {
        if data[pos].is_ascii_whitespace() {
            pos += 1;
            continue;
        }
        if data[pos] != b'<' {
            return Err(bad);
        }
        let start = pos;
        pos += 1;
        let size = data[pos..end].iter().position(|&b| b == b'>').ok_or(bad)?;
        let inner = &data[pos..pos + size];
        let at = inner.iter().position(|&b| b == b'@').ok_or(bad)?;
        if !atom_list(&inner[..at]) || !atom_list(&inner[at + 1..]) {
            return Err(bad);
        }
        if f.name == "Message-ID" && !ids.is_empty() {
            return Err("multiple_message_ids");
        }
        *budget = budget.checked_sub(1).ok_or("identifier_limit")?;
        pos += size + 1;
        ids.push(Identifier {
            start,
            end: pos,
            sha256: hash(inner),
        });
    }
    if ids.is_empty() {
        return Err(bad);
    }
    Ok(ids)
}

pub(super) fn read(report: &mut Report, data: &[u8]) {
    let mut budget = MAX_IDS;
    for f in &mut report.fields {
        let offset = f.start;
        let result = match f.name {
            "Date" => date(&f.unfolded(data)).map(|d| f.date = Some(d)),
            "Message-ID" | "References" | "In-Reply-To" => {
                if f.occurrence > 1 {
                    report.issues.push(Issue {
                        offset,
                        reason: "duplicate_id_field",
                    });
                }
                identifiers(f, data, &mut budget).map(|ids| f.identifiers = ids)
            }
            "Subject" | "From" | "Sender" => {
                f.declared = Some(words::header(&f.unfolded(data)));
                continue;
            }
            _ => continue,
        };
        if let Err(reason) = result {
            report.issues.push(Issue { offset, reason });
        }
    }
}

pub(super) fn describe(f: &Field, out: &mut String) {
    if let Some(text) = &f.declared {
        text.describe(&format!("  {}", f.name), out);
    }
    if let Some(d) = &f.date {
        let note = if d.offset_minutes.is_none() {
            " · author time zone unknown"
        } else {
            ""
        };
        let _ = writeln!(out, "  {} {} · UTC {}{}", d.local, d.zone, d.utc, note);
    }
    for id in &f.identifiers {
        let _ = writeln!(
            out,
            "  ID [{}..{}) · SHA-256 {}",
            id.start, id.end, id.sha256
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail::parse;

    fn sample(fields: &str) -> Vec<u8> {
        format!("From: lab@example.invalid\r\nDate: Fri, 21 Nov 1997 09:55:06 -0600\r\n{fields}\r\nMessage-ID: <HIDDEN@body>\r\n").into_bytes()
    }

    #[test]
    fn declared_day_and_precision_survive_rollover() {
        for (text, utc, offset) in [
            (
                "Fri, 21 Nov 1997 09:55:06 -0600",
                "1997-11-21T15:55:06Z",
                Some(-360),
            ),
            (
                "mon, 1 JAN 2024 00:01 +0545",
                "2023-12-31T18:16Z",
                Some(345),
            ),
            (
                "29 Feb 2000 23:59:59 -0330",
                "2000-03-01T03:29:59Z",
                Some(-210),
            ),
            ("1 jan 1900 00:00 -0000", "1900-01-01T00:00Z", None),
            ("1 jan 1900 00:00 +0000", "1900-01-01T00:00Z", Some(0)),
        ] {
            let d = date(text.as_bytes()).unwrap();
            assert_eq!(d.utc, utc);
            assert_eq!(d.offset_minutes, offset);
        }
        let r = parse(
            String::new(),
            b"From: a\r\nDate: Mon, 1 Jan 2024\r\n 00:01 +0545\r\n\r\n",
        );
        assert_eq!(r.state, "ok");
        assert!(r.summary().contains("2023-12-31T18:16Z"));
    }

    #[test]
    fn bad_time_never_defaults_to_host() {
        for text in [
            "1 Jan 2024 00:00 +0060",
            "1 Jan 2024 00:00 -2400",
            "1 Jan 2024 00:00 0000",
            "1 Jan 2024 00:00 +1",
            "1 Jan 2024 00:00 GMT",
            "1 Jan 2024 00:00",
            "Tue, 1 Jan 2024 00:00 +0000",
            "29 Feb 1900 00:00 +0000",
            "31 Dec 9999 23:59 -0200",
            "1 Jan 2024 23:59:60 +0000",
            "1 Jan 2024 12:00 +0000 HIDDEN",
            "1 Jan 2024 24:00 +0000",
        ] {
            let r = parse(
                String::new(),
                format!("From: a\r\nDate: {text}\r\n\r\n").as_bytes(),
            );
            assert_eq!(r.state, "incomplete", "{text}");
            assert!(r.fields[1].date.is_none());
            assert!(!r.summary().contains("UTC "));
        }
    }

    #[test]
    fn folded_thread_preserves_order_case_and_spans() {
        let data = sample(
            "message-id: <HIDDEN.1@ex>\r\nReferences: <a@x>\r\n\t<HIDDEN.1@ex><A@x>\r\nIn-Reply-To: <a@x>\r\n",
        );
        let r = parse(String::new(), &data);
        assert_eq!(r.state, "ok");
        let ids = &r.fields[3].identifiers;
        assert_eq!(ids.len(), 3);
        assert_eq!(ids[1].sha256, r.fields[2].identifiers[0].sha256);
        assert_eq!(ids[0].sha256, r.fields[4].identifiers[0].sha256);
        assert_ne!(ids[0].sha256, ids[2].sha256);
        assert_eq!(&data[ids[1].start..ids[1].end], b"<HIDDEN.1@ex>");
        assert_eq!(ids[1].sha256, hash(b"HIDDEN.1@ex"));
        assert!(!serde_json::to_string(&r).unwrap().contains("HIDDEN"));
        assert!(!r.summary().contains("HIDDEN"));
    }

    #[test]
    fn malformed_or_ambiguous_ids_are_incomplete() {
        for field in [
            "Message-ID: <a@x><b@y>",
            "References: <a@x> junk",
            "References: <a@x> <b@x",
            "Message-ID: <a@@x>",
            "Message-ID: <a..b@x>",
            "Message-ID: <a@>",
            "Message-ID: <a@\r\n x>",
            "In-Reply-To: ",
        ] {
            let r = parse(String::new(), &sample(&format!("{field}\r\n")));
            assert_eq!(r.state, "incomplete", "{field}");
            assert!(r.fields[2].identifiers.is_empty());
        }
        let r = parse(
            String::new(),
            &sample("Message-ID: <a@x>\r\nmessage-id: <b@y>\r\n"),
        );
        assert_eq!(r.issues[0].reason, "duplicate_id_field");
        let long = format!("References: {}\r\n", "<a@x>\r\n ".repeat(MAX_IDS) + "<b@y>");
        let r = parse(String::new(), &sample(&long));
        assert_eq!(r.issues[0].reason, "identifier_limit");
        assert!(r.fields[2].identifiers.is_empty());
    }
}
