//! EV-10: events of one log copy counted in a time window.
//!
//! The window is given as two instants in RFC 3339 form (ISO 8601 profile):
//! `YYYY-MM-DDTHH:MM:SS[.fffffff](Z|±HH:MM)`. The zone is required: a time
//! without `Z` or an offset is refused, as is `-00:00`, which RFC 3339
//! (section 4.3) reserves for "offset unknown". Up to seven fractional
//! digits are kept, the 100 ns step of FILETIME; more would be cut off
//! silently, so they are refused. Named zones (Europe/Warsaw) are not
//! accepted: their offset depends on rules the copy does not carry.
//!
//! Closure: the start belongs to the window, the end does not
//! (`start <= t < end`). Two windows that share a boundary never count one
//! event twice, and an event exactly at the end falls into the next one.
//!
//! Time of an event: System/TimeCreated/@SystemTime (EV-07), a FILETIME
//! written by Windows in UTC. Every record lands in exactly one of four
//! counts: before, in, after, or without a usable time (undecoded record,
//! no TimeCreated, a time that does not parse). The four always add up to
//! the number of records read; the report carries that check.
use super::binxml;
use super::report::{FINDINGS_SHOWN, decode_record};
use super::system::SystemFields;
use super::{Finding, Keep, scan_with};
use crate::{Error, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::Path;

pub const WINDOW_SCHEMA: &str = "difiro.ev-window/1";
/// Closure rule, written into every report.
pub const CLOSURE: &str = "start_inclusive_end_exclusive";
pub const TIME_FIELD: &str = "Event/System/TimeCreated/@SystemTime";
/// Events listed without `--records`.
pub const EVENTS_SHOWN: usize = 1000;
const TICKS: i128 = 10_000_000;
/// Days from 1601-01-01 to 1970-01-01.
const DAYS_1601_1970: i64 = 134_774;
/// First tick of year 10000: FILETIME text ends at 9999 (clock::utc).
const TICK_LIMIT: i128 = 2_650_467_744_000_000_000;

/// One boundary of the window as given and as FILETIME.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Bound {
    pub given: String,
    /// Offset of the given text from UTC in minutes (east positive).
    pub offset_minutes: i32,
    pub utc: String,
    /// FILETIME as decimal text: JSON readers keep all 64 bits.
    pub filetime: String,
    #[serde(skip)]
    pub ticks: u64,
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant,
/// "chrono-Compatible Low-Level Date Algorithms", days_from_civil).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn month_days(y: i64, m: i64) -> i64 {
    match m {
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn digits(s: &str, at: usize, n: usize) -> Option<i64> {
    let t = s.get(at..at + n)?;
    t.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| t.parse().ok())
        .flatten()
}

/// FILETIME ticks and the offset in minutes of one RFC 3339 instant, or the
/// code of what is wrong with it.
pub fn parse_instant(s: &str) -> std::result::Result<(u64, i32), &'static str> {
    let b = s.as_bytes();
    if b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err("window_time_format");
    }
    let (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(se)) = (
        digits(s, 0, 4),
        digits(s, 5, 2),
        digits(s, 8, 2),
        digits(s, 11, 2),
        digits(s, 14, 2),
        digits(s, 17, 2),
    ) else {
        return Err("window_time_format");
    };
    let mut pos = 19;
    let mut frac: i128 = 0;
    if b.get(pos) == Some(&b'.') {
        let n = b[pos + 1..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count();
        if n == 0 {
            return Err("window_time_format");
        }
        if n > 7 {
            return Err("window_time_precision");
        }
        let f: i128 = s[pos + 1..pos + 1 + n].parse().unwrap_or(0);
        frac = f * 10i128.pow(7 - n as u32);
        pos += 1 + n;
    }
    let offset: i32 = match &s[pos..] {
        "" => return Err("window_zone_missing"),
        "Z" | "z" => 0,
        "-00:00" => return Err("window_zone_unknown"),
        z if z.len() == 6 && matches!(z.as_bytes()[0], b'+' | b'-') && z.as_bytes()[3] == b':' => {
            let (Some(oh), Some(om)) = (digits(z, 1, 2), digits(z, 4, 2)) else {
                return Err("window_time_format");
            };
            if oh > 23 || om > 59 {
                return Err("window_time_format");
            }
            let v = (oh * 60 + om) as i32;
            if z.starts_with('-') { -v } else { v }
        }
        _ if s[pos..].bytes().any(|c| c.is_ascii_alphabetic()) => {
            return Err("window_zone_named");
        }
        _ => return Err("window_time_format"),
    };
    if !(1..=12).contains(&mo) || d < 1 || d > month_days(y, mo) {
        return Err("window_time_range");
    }
    // FILETIME has no leap seconds; 23:59:60 cannot be stored.
    if h > 23 || mi > 59 || se > 59 {
        return Err("window_time_range");
    }
    let days = i128::from(days_from_civil(y, mo, d) + DAYS_1601_1970);
    let secs = days * 86_400 + i128::from(h * 3600 + mi * 60 + se) - i128::from(offset) * 60;
    let ticks = secs * TICKS + frac;
    if !(0..TICK_LIMIT).contains(&ticks) {
        return Err("window_time_range");
    }
    Ok((ticks as u64, offset))
}

pub fn code_text(code: &str) -> &'static str {
    match code {
        "window_time_format" => "time is not in the form YYYY-MM-DDTHH:MM:SS[.fraction](Z|±HH:MM)",
        "window_time_precision" => "more than 7 fraction digits; FILETIME has a 100 ns step",
        "window_zone_missing" => "no time zone: add Z or a ±HH:MM offset",
        "window_zone_unknown" => "offset -00:00 means an unknown time zone (RFC 3339)",
        "window_zone_named" => {
            "named time zones are unsupported: provide the ±HH:MM offset in effect at that moment"
        }
        "window_time_range" => "date or time out of range (1601–9999, no second 60)",
        "window_reversed" => "window start is later than its end",
        "window_empty" => {
            "window start and end are equal; with [from, to) bounds the window is empty"
        }
        "window_records_undecoded" => {
            "records without a read event; it is unknown whether they are in the window"
        }
        "window_time_missing" => {
            "event without TimeCreated; it is unknown whether it is in the window"
        }
        "window_time_unparsed" => {
            "event time in an unknown form; it is unknown whether it is in the window"
        }
        "window_header_time_differs" => {
            "write time in the record header places the event in a different interval than TimeCreated"
        }
        "window_starts_before_log" => {
            "window starts before the oldest event in the file; earlier events may have been overwritten"
        }
        "window_outside_log" => "window does not overlap the time of any event in the file",
        "window_no_events" => "no events in the window",
        _ => "other note",
    }
}

fn bound(given: &str) -> Result<Bound> {
    let (ticks, offset) = parse_instant(given).map_err(|c| {
        Error::Invalid(format!(
            "EV [{c}]: {}: {}",
            given.chars().take(64).collect::<String>(),
            code_text(c)
        ))
    })?;
    Ok(Bound {
        given: given.to_string(),
        offset_minutes: offset,
        utc: crate::original::utc(ticks),
        filetime: ticks.to_string(),
        ticks,
    })
}

/// Both boundaries, checked before any file is opened.
pub fn window(start: &str, end: &str) -> Result<(Bound, Bound)> {
    let (s, e) = (bound(start)?, bound(end)?);
    let code = match s.ticks.cmp(&e.ticks) {
        std::cmp::Ordering::Greater => Some("window_reversed"),
        std::cmp::Ordering::Equal => Some("window_empty"),
        std::cmp::Ordering::Less => None,
    };
    if let Some(c) = code {
        return Err(Error::Invalid(format!(
            "EV [{c}]: {} – {}: {}",
            s.utc,
            e.utc,
            code_text(c)
        )));
    }
    Ok((s, e))
}

#[derive(Serialize, Debug, Clone)]
pub struct WindowEvent {
    pub record_id: u64,
    /// EventRecordID from the System element, the number Event Viewer shows;
    /// `wevtutil epl` renumbers record headers but keeps this one.
    pub event_record_id: Option<u64>,
    pub chunk: u64,
    pub offset: u64,
    pub time_created: String,
    pub provider: String,
    pub event_id: Option<u16>,
    pub channel: Option<String>,
    pub computer: Option<String>,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct KindCount {
    pub provider: String,
    pub event_id: Option<u16>,
    pub count: usize,
}

#[derive(Serialize, Debug)]
pub struct WindowReport {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub size: u64,
    pub header_state: &'static str,
    pub chunks_read: bool,
    pub closure: &'static str,
    pub time_field: &'static str,
    pub start: Bound,
    pub end: Bound,
    pub record_count: usize,
    pub before: usize,
    pub in_window: usize,
    pub after: usize,
    /// Records that cannot be placed: undecoded, no time, unknown time.
    pub without_time: usize,
    pub undecoded_records: usize,
    /// before + in_window + after + without_time == record_count.
    pub sum_matches: bool,
    /// Earliest and latest TimeCreated of the whole file.
    pub log_first_time: Option<String>,
    pub log_last_time: Option<String>,
    pub first_in_window: Option<String>,
    pub last_in_window: Option<String>,
    /// Events in the window per channel and per provider with event id.
    pub per_channel: BTreeMap<String, usize>,
    pub per_kind: Vec<KindCount>,
    /// Records whose header write time falls on the other side of a
    /// boundary than their TimeCreated.
    pub header_time_differs: usize,
    pub events_total: usize,
    pub events: Vec<WindowEvent>,
    pub findings_total: usize,
    pub findings: Vec<Finding>,
    pub state: &'static str,
}

#[derive(PartialEq, Clone, Copy)]
enum Side {
    Before,
    In,
    After,
}

fn side(t: u64, s: &Bound, e: &Bound) -> Side {
    if t < s.ticks {
        Side::Before
    } else if t < e.ticks {
        Side::In
    } else {
        Side::After
    }
}

/// EV-10 over one log copy. The window is checked first; a wrong window
/// opens no file. `all` lists every event and finding.
pub fn count(path: &Path, start: &str, end: &str, all: bool) -> Result<WindowReport> {
    let (s, e) = window(start, end)?;
    let (mut total, mut undecoded, mut before, mut after, mut differs) = (0, 0, 0, 0, 0);
    let mut first: Option<u64> = None;
    let mut last: Option<u64> = None;
    let mut findings: Vec<Finding> = Vec::new();
    let mut events: Vec<(u64, WindowEvent)> = Vec::new();
    let mut per_channel: BTreeMap<String, usize> = BTreeMap::new();
    let mut kinds: BTreeMap<(String, Option<u16>), usize> = BTreeMap::new();
    let (mut missing, mut unparsed) = (0usize, 0usize);
    let scan = scan_with(path, Keep::None, &mut |c, chunk, recs| {
        for r in recs {
            total += 1;
            let d = decode_record(c, chunk, r);
            let Some((f, _)) = d
                .nodes
                .as_deref()
                .and_then(binxml::root_element)
                .and_then(SystemFields::read)
            else {
                undecoded += 1;
                continue;
            };
            let place = |code: &'static str| {
                Finding::anomaly(
                    code,
                    format!("Record {} (offset {}): {}", r.id, r.offset, code_text(code)),
                )
            };
            let Some(text) = f.time_created.clone() else {
                missing += 1;
                findings.push(place("window_time_missing"));
                continue;
            };
            let Ok((t, _)) = parse_instant(&text) else {
                unparsed += 1;
                findings.push(place("window_time_unparsed"));
                continue;
            };
            first = Some(first.map_or(t, |x| x.min(t)));
            last = Some(last.map_or(t, |x| x.max(t)));
            let at = side(t, &s, &e);
            if let Ok(h) = r.written.raw.parse::<u64>()
                && side(h, &s, &e) != at
            {
                differs += 1;
            }
            match at {
                Side::Before => before += 1,
                Side::After => after += 1,
                Side::In => {
                    let provider = f.provider_label();
                    *per_channel
                        .entry(f.channel.clone().unwrap_or_else(|| "-".into()))
                        .or_default() += 1;
                    *kinds.entry((provider.clone(), f.event_id)).or_default() += 1;
                    events.push((
                        t,
                        WindowEvent {
                            record_id: r.id,
                            event_record_id: f.record_id,
                            chunk: r.chunk,
                            offset: r.offset,
                            time_created: text,
                            provider,
                            event_id: f.event_id,
                            channel: f.channel.clone(),
                            computer: f.computer.clone(),
                        },
                    ));
                }
            }
        }
    })?;
    events.sort_by_key(|(t, x)| (*t, x.record_id));
    let in_window = events.len();
    let without_time = undecoded + missing + unparsed;
    let sum_matches = before + in_window + after + without_time == total;
    let mut head = Vec::new();
    if undecoded > 0 {
        head.push(Finding::anomaly(
            "window_records_undecoded",
            format!(
                "{undecoded} of {total}: {}",
                code_text("window_records_undecoded")
            ),
        ));
    }
    if differs > 0 {
        head.push(Finding::info(
            "window_header_time_differs",
            format!(
                "{differs} of {total}: {}",
                code_text("window_header_time_differs")
            ),
        ));
    }
    match (first, last) {
        (Some(f), Some(l)) if e.ticks <= f || s.ticks > l => head.push(Finding::info(
            "window_outside_log",
            format!(
                "Events in the file: {} – {}; {}",
                crate::original::utc(f),
                crate::original::utc(l),
                code_text("window_outside_log")
            ),
        )),
        (Some(f), _) if s.ticks < f => head.push(Finding::info(
            "window_starts_before_log",
            format!(
                "Oldest event: {}; {}",
                crate::original::utc(f),
                code_text("window_starts_before_log")
            ),
        )),
        _ => {}
    }
    if in_window == 0 {
        head.push(Finding::info(
            "window_no_events",
            code_text("window_no_events").to_string(),
        ));
    }
    head.append(&mut findings);
    let mut findings = head;
    let anomalous = findings.iter().any(|f| f.kind == "anomaly") || !sum_matches;
    let findings_total = findings.len();
    if !all {
        findings.truncate(FINDINGS_SHOWN);
    }
    let mut per_kind: Vec<KindCount> = kinds
        .into_iter()
        .map(|((provider, event_id), count)| KindCount {
            provider,
            event_id,
            count,
        })
        .collect();
    per_kind.sort_by_key(|k| std::cmp::Reverse(k.count));
    let mut events: Vec<WindowEvent> = events.into_iter().map(|(_, x)| x).collect();
    let first_in_window = events.first().map(|x| x.time_created.clone());
    let last_in_window = events.last().map(|x| x.time_created.clone());
    if !all {
        events.truncate(EVENTS_SHOWN);
    }
    let record_state = scan.record_state();
    let state = if record_state == "rejected" {
        "rejected"
    } else if record_state == "anomalies" || anomalous {
        "anomalies"
    } else {
        "ok"
    };
    Ok(WindowReport {
        schema: WINDOW_SCHEMA,
        source: scan.source,
        sha256: scan.sha256,
        size: scan.size,
        header_state: scan.header.state,
        chunks_read: scan.chunks_read,
        closure: CLOSURE,
        time_field: TIME_FIELD,
        start: s,
        end: e,
        record_count: total,
        before,
        in_window,
        after,
        without_time,
        undecoded_records: undecoded,
        sum_matches,
        log_first_time: first.map(crate::original::utc),
        log_last_time: last.map(crate::original::utc),
        first_in_window,
        last_in_window,
        per_channel,
        per_kind,
        header_time_differs: differs,
        events_total: in_window,
        events,
        findings_total,
        findings,
        state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::binxml::build::{Ev, ev, records_of};
    use crate::evtx::sample;

    /// 2026-12-18T08:00:00Z, the time of the synthetic events.
    const T0: u64 = 134_420_544_000_000_000;
    const MIN: u64 = 60 * 10_000_000;

    #[test]
    fn instants_with_zone_and_fraction() {
        let p = |s: &str| parse_instant(s);
        assert_eq!(p("2026-12-18T08:00:00Z"), Ok((T0, 0)));
        assert_eq!(p("2026-12-18t08:00:00z"), Ok((T0, 0)));
        assert_eq!(p("2026-12-18T09:00:00+01:00"), Ok((T0, 60)));
        assert_eq!(p("2026-12-18T02:30:00-05:30"), Ok((T0, -330)));
        // Offset that moves the date: 2026-12-19 07:00 at +23:00.
        assert_eq!(p("2026-12-19T07:00:00+23:00"), Ok((T0, 1380)));
        assert_eq!(p("2026-12-18T08:00:00.0000001Z"), Ok((T0 + 1, 0)));
        assert_eq!(p("2026-12-18T08:00:00.5Z"), Ok((T0 + 5_000_000, 0)));
        assert_eq!(p("2026-12-18T07:59:59.9999999Z"), Ok((T0 - 1, 0)));
        assert_eq!(p("1601-01-01T00:00:00Z"), Ok((0, 0)));
        assert_eq!(p("1970-01-01T00:00:00Z"), Ok((116_444_736_000_000_000, 0)));
        assert_eq!(p("2028-02-29T00:00:00Z").map(|x| x.1), Ok(0));
        for (bad, code) in [
            ("2026-12-18T08:00:00", "window_zone_missing"),
            ("2026-12-18T08:00:00.123", "window_zone_missing"),
            ("2026-12-18T08:00:00-00:00", "window_zone_unknown"),
            ("2026-12-18T08:00:00 Europe/Warsaw", "window_zone_named"),
            ("2026-12-18T08:00:00CET", "window_zone_named"),
            ("2026-12-18T08:00:00.12345678Z", "window_time_precision"),
            ("2026-12-18T08:00:00.Z", "window_time_format"),
            ("2026-12-18 08:00:00Z", "window_time_format"),
            ("2026-12-18T8:00:00Z", "window_time_format"),
            ("2026-12-18T08:00:00+0100", "window_time_format"),
            ("2026-12-18T08:00:00+24:00", "window_time_format"),
            ("", "window_time_format"),
            ("2026-02-29T00:00:00Z", "window_time_range"),
            ("2026-13-01T00:00:00Z", "window_time_range"),
            ("2026-12-18T24:00:00Z", "window_time_range"),
            ("2026-12-31T23:59:60Z", "window_time_range"),
            ("1601-01-01T00:00:00+00:01", "window_time_range"),
            ("1600-12-31T23:59:59Z", "window_time_range"),
            ("9999-12-31T23:59:59-00:01", "window_time_range"),
        ] {
            assert_eq!(p(bad), Err(code), "{bad}");
        }
        // Agrees with the FILETIME text of the rest of the program.
        for t in [
            0,
            1,
            T0,
            T0 - 1,
            TICK_LIMIT as u64 - 1,
            119_600_064_000_000_000,
        ] {
            let s = crate::clock::utc(t).unwrap();
            assert_eq!(p(&s), Ok((t, 0)), "{s}");
        }
    }

    #[test]
    fn window_refused_before_the_file_is_read() {
        let miss = Path::new("brak-pliku.evtx");
        for (s, e, code) in [
            (
                "2026-12-18T09:00:00Z",
                "2026-12-18T08:00:00Z",
                "window_reversed",
            ),
            (
                "2026-12-18T09:00:00+01:00",
                "2026-12-18T08:00:00Z",
                "window_empty",
            ),
            (
                "2026-12-18T08:00:00",
                "2026-12-18T09:00:00Z",
                "window_zone_missing",
            ),
            (
                "2026-12-18T08:00:00Z",
                "2026-12-18T09:00:00-00:00",
                "window_zone_unknown",
            ),
        ] {
            let err = count(miss, s, e, false).err().unwrap();
            assert!(matches!(err, Error::Invalid(_)), "{err}");
            assert!(err.to_string().contains(code), "{err}");
        }
    }

    fn at(record: u64, ticks: u64) -> (u64, Ev<'static>) {
        let mut e = ev(record);
        e.time = ticks;
        (record, e)
    }

    fn file(evs: &[(u64, Ev)], broken: Option<u64>) -> Vec<u8> {
        let last = evs.iter().map(|x| x.0).max().unwrap();
        let mut f = sample::file_header(1, last + 1, 0);
        f.extend(sample::chunk_of(&records_of(evs, broken)));
        f
    }

    #[test]
    fn boundaries_one_tick_apart() {
        let d = sample::dir("win-bounds");
        let (s, e) = (T0 + 10 * MIN, T0 + 20 * MIN);
        let evs = vec![
            at(1, s - 1),
            at(2, s),
            at(3, s + 1),
            at(4, e - 1),
            at(5, e),
            at(6, e + 1),
            at(7, T0),
        ];
        let p = sample::write(&d, "Application.evtx", &file(&evs, None));
        let r = count(&p, "2026-12-18T08:10:00Z", "2026-12-18T08:20:00Z", false).unwrap();
        assert_eq!(r.schema, WINDOW_SCHEMA);
        assert_eq!(r.closure, CLOSURE);
        assert_eq!(
            (r.before, r.in_window, r.after, r.without_time),
            (2, 3, 2, 0)
        );
        assert!(r.sum_matches);
        let ids: Vec<u64> = r.events.iter().map(|x| x.record_id).collect();
        assert_eq!(ids, vec![2, 3, 4]);
        assert_eq!(
            r.first_in_window.as_deref(),
            Some("2026-12-18T08:10:00.0000000Z")
        );
        assert_eq!(
            r.last_in_window.as_deref(),
            Some("2026-12-18T08:19:59.9999999Z")
        );
        assert_eq!(
            r.log_first_time.as_deref(),
            Some("2026-12-18T08:00:00.0000000Z")
        );
        assert_eq!(r.per_channel["Application"], 3);
        assert_eq!(
            r.per_kind,
            vec![KindCount {
                provider: "DiFiro-Lab".into(),
                event_id: Some(4624),
                count: 3
            }]
        );
        assert_eq!(
            (r.start.filetime.as_str(), r.start.offset_minutes),
            ("134420550000000000", 0)
        );
        // Record headers all say 08:00, before the window: the 3 events in
        // it and the 2 after it differ.
        assert_eq!(r.header_time_differs, 5);
        let codes: Vec<&str> = r.findings.iter().map(|f| f.code).collect();
        assert_eq!(codes, vec!["window_header_time_differs"]);
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        // Adjacent window: the event at the shared boundary counted once.
        let n = count(&p, "2026-12-18T08:20:00Z", "2026-12-18T08:30:00Z", false).unwrap();
        assert_eq!(
            n.events.iter().map(|x| x.record_id).collect::<Vec<_>>(),
            vec![5, 6]
        );
        assert_eq!(r.in_window + n.in_window, 5);
    }

    #[test]
    fn same_window_in_other_zones_gives_same_counts() {
        let d = sample::dir("win-zones");
        let evs: Vec<_> = (0..12).map(|i| at(i + 1, T0 + i * 5 * MIN)).collect();
        let p = sample::write(&d, "a.evtx", &file(&evs, None));
        let z = count(&p, "2026-12-18T08:15:00Z", "2026-12-18T08:40:00Z", true).unwrap();
        let w = count(
            &p,
            "2026-12-18T09:15:00+01:00",
            "2026-12-18T09:40:00+01:00",
            true,
        )
        .unwrap();
        let n = count(
            &p,
            "2026-12-18T03:15:00-05:00",
            "2026-12-18T03:40:00-05:00",
            true,
        )
        .unwrap();
        assert_eq!(z.in_window, 5);
        for x in [&w, &n] {
            assert_eq!(
                (x.before, x.in_window, x.after),
                (z.before, z.in_window, z.after)
            );
            assert_eq!(x.start.utc, z.start.utc);
            assert_eq!(x.end.filetime, z.end.filetime);
        }
        assert_eq!(w.start.given, "2026-12-18T09:15:00+01:00");
        assert_eq!(w.start.offset_minutes, 60);
        assert_eq!(n.start.offset_minutes, -300);
    }

    #[test]
    fn unreadable_records_are_counted_apart_and_coverage_noted() {
        let d = sample::dir("win-undecoded");
        let evs = vec![at(1, T0), at(2, T0 + MIN), at(3, T0 + 2 * MIN)];
        let p = sample::write(&d, "a.evtx", &file(&evs, Some(2)));
        let r = count(&p, "2026-12-18T07:00:00Z", "2026-12-18T09:00:00Z", false).unwrap();
        assert_eq!(
            (r.before, r.in_window, r.after, r.without_time),
            (0, 2, 0, 1)
        );
        assert_eq!(r.undecoded_records, 1);
        assert!(r.sum_matches);
        assert_eq!(r.state, "anomalies");
        let codes: Vec<&str> = r.findings.iter().map(|f| f.code).collect();
        assert!(codes.contains(&"window_records_undecoded"), "{codes:?}");
        assert!(codes.contains(&"window_starts_before_log"), "{codes:?}");
        // Window after the log: no events, noted, not an error.
        let q = count(&p, "2026-12-19T00:00:00Z", "2026-12-20T00:00:00Z", false).unwrap();
        assert_eq!((q.in_window, q.before), (0, 2));
        let codes: Vec<&str> = q.findings.iter().map(|f| f.code).collect();
        assert!(codes.contains(&"window_outside_log"), "{codes:?}");
        assert!(codes.contains(&"window_no_events"), "{codes:?}");
    }

    #[test]
    fn kinds_keyed_by_provider() {
        let d = sample::dir("win-kinds");
        let mut a = at(1, T0);
        a.1.provider = "Inny-Dostawca";
        a.1.channel = "System";
        let evs = vec![a, at(2, T0), at(3, T0 + MIN)];
        let p = sample::write(&d, "a.evtx", &file(&evs, None));
        let r = count(&p, "2026-12-18T08:00:00Z", "2026-12-18T08:05:00Z", false).unwrap();
        assert_eq!(r.per_kind.len(), 2);
        assert_eq!(r.per_kind[0].provider, "DiFiro-Lab");
        assert_eq!(r.per_kind[0].count, 2);
        assert_eq!(
            (r.per_channel["System"], r.per_channel["Application"]),
            (1, 2)
        );
    }
}
