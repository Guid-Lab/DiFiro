//! PF-07. The run times stored in one Prefetch copy, read from the
//! `last_run` field (versions 17 and 23, one time) or the `last_runs`
//! field (26, 30, 31: eight times, newest first) of the chosen pattern.
//!
//! Each stored time is a slot. A slot is `empty` (0), `invalid` (not a
//! date between 1601 and 9999) or `set`. A set slot counts as a run event
//! only when its position is below the run counter (PF-06): the counter
//! says how many runs Windows counted, so no more events are reported
//! than it allows. Times past the counter stay visible with `event:
//! false` and an anomaly; runs the counter holds without a stored time
//! are given as a number (`without_time`), never as invented times.
//! Stored order is kept; newer after older, equal times and an empty slot
//! before a set one are reported, not repaired.
use super::container::{Finding, SCCA_HEADER};
use super::info::LayoutDef;
use super::runs::RunCount;
use serde::Serialize;

pub const READ: &str = "read";
pub const ABSENT: &str = "absent";
pub const SET: &str = "set";
pub const EMPTY: &str = "empty";
pub const INVALID: &str = "invalid";

#[derive(Serialize, PartialEq, Debug)]
pub struct Slot {
    /// Position in the field, 0 = newest.
    pub index: usize,
    /// Offset in the SCCA data (header included); 8 bytes.
    pub file_offset: usize,
    /// FILETIME as decimal text, so JSON readers keep all 64 bits.
    pub raw: String,
    pub hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utc: Option<String>,
    /// "set", "empty" or "invalid".
    pub state: &'static str,
    /// Counted as a run: set and below the run counter.
    pub event: bool,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct RunTimes {
    /// "read" or "absent".
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<&'static str>,
    /// Number of time slots of the pattern (1 or 8; 0 when absent).
    pub slots_total: usize,
    pub slots: Vec<Slot>,
    /// Set slots.
    pub available: usize,
    /// Set slots counted as runs.
    pub events: usize,
    /// Set slots at or past the counter, shown but not counted.
    pub beyond_count: usize,
    /// Runs the counter holds with no stored time; None when the counter
    /// was not read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub without_time: Option<u64>,
    pub text: String,
}

fn absent(text: &str) -> RunTimes {
    RunTimes {
        state: ABSENT,
        field: None,
        slots_total: 0,
        slots: Vec::new(),
        available: 0,
        events: 0,
        beyond_count: 0,
        without_time: None,
        text: text.into(),
    }
}

fn anomaly(code: &'static str, text: String) -> Finding {
    Finding {
        kind: "anomaly",
        code,
        text,
    }
}

/// The run times of a copy whose file information was read with `layout`
/// (None when it was not read), bounded by `count`.
pub fn times(
    layout: Option<&'static LayoutDef>,
    scca: &[u8],
    count: &RunCount,
) -> (RunTimes, Vec<Finding>) {
    let mut findings = Vec::new();
    let Some(l) = layout else {
        return (
            absent("none: file information not read, run times not read"),
            findings,
        );
    };
    let Some(def) = l
        .fields
        .iter()
        .find(|f| f.name == "last_runs" || f.name == "last_run")
    else {
        return (absent("none: reference without a time field"), findings);
    };
    let start = SCCA_HEADER + def.offset;
    let Some(bytes) = scca.get(start..start + def.size) else {
        return (
            absent("none: file information truncated, run times not read"),
            findings,
        );
    };
    // The counter bounds the events; when it was not read, nothing counts.
    let limit = count.value;
    let mut slots: Vec<Slot> = bytes
        .as_chunks::<8>()
        .0
        .iter()
        .enumerate()
        .map(|(index, b)| {
            let raw = u64::from_le_bytes(*b);
            let utc = (raw != 0).then(|| crate::clock::utc(raw).ok()).flatten();
            let state = match (raw, &utc) {
                (0, _) => EMPTY,
                (_, Some(_)) => SET,
                (_, None) => INVALID,
            };
            Slot {
                index,
                file_offset: start + index * 8,
                raw: raw.to_string(),
                hex: b.iter().map(|x| format!("{x:02x}")).collect(),
                utc,
                state,
                event: false,
            }
        })
        .collect();
    for s in &mut slots {
        s.event = s.state == SET && limit.is_some_and(|n| (s.index as u64) < n);
    }
    let set: Vec<&Slot> = slots.iter().filter(|s| s.state == SET).collect();
    let available = set.len();
    let events = slots.iter().filter(|s| s.event).count();
    let beyond_count = available - events;
    let without_time = limit.map(|n| n.saturating_sub(events as u64));

    for s in slots.iter().filter(|s| s.state == INVALID) {
        findings.push(anomaly(
            "run_time_invalid",
            format!(
                "time {} (field {}+8) = {} is not a date in years 1601–9999; given without conversion",
                s.index + 1,
                s.file_offset,
                s.raw
            ),
        ));
    }
    if beyond_count > 0 {
        findings.push(anomaly(
            "run_times_beyond_count",
            match limit {
                Some(n) => format!(
                    "{available} run times recorded, counter shows {n}; {beyond_count} times beyond the counter are shown without counting them as runs"
                ),
                None => format!(
                    "{available} run times recorded, counter not read; none counted as runs"
                ),
            },
        ));
    }
    if let Some(gap) = slots
        .windows(2)
        .find(|w| w[0].state == EMPTY && w[1].state != EMPTY)
    {
        findings.push(anomaly(
            "run_times_gap",
            format!(
                "time {} is empty but time {} is not; Windows records times from newest without gaps",
                gap[0].index + 1,
                gap[1].index + 1
            ),
        ));
    }
    let raw = |s: &Slot| s.raw.parse::<u64>().unwrap_or(0);
    if let Some(w) = set.windows(2).find(|w| raw(w[1]) > raw(w[0])) {
        findings.push(anomaly(
            "run_times_unordered",
            format!(
                "time {} is newer than time {}; order as stored in the file is kept",
                w[1].index + 1,
                w[0].index + 1
            ),
        ));
    }
    if let Some(w) = set.windows(2).find(|w| raw(w[1]) == raw(w[0])) {
        findings.push(Finding {
            kind: "info",
            code: "run_times_duplicate",
            text: format!(
                "times {} and {} are equal ({}); both given",
                w[0].index + 1,
                w[1].index + 1,
                w[0].utc.as_deref().unwrap_or("")
            ),
        });
    }
    let slots_total = slots.len();
    if let Some(n) = limit {
        let expected = n.min(slots_total as u64);
        if (events as u64) < expected {
            findings.push(anomaly(
                "run_times_missing",
                format!(
                    "counter {n} with {slots_total} time slots expects {expected} times, {events} read; missing ones were not filled in"
                ),
            ));
        }
    }
    let text = match (limit, without_time) {
        (Some(n), Some(w)) if w > 0 => format!(
            "{events} of {n} runs have a recorded time ({slots_total} slots), {w} without a time"
        ),
        (Some(n), _) => {
            format!("{events} of {n} runs have a recorded time ({slots_total} slots)")
        }
        (None, _) => {
            format!("{available} recorded times, counter not read, none counted")
        }
    };
    (
        RunTimes {
            state: READ,
            field: Some(def.name),
            slots_total,
            slots,
            available,
            events,
            beyond_count,
            without_time,
            text,
        },
        findings,
    )
}

#[cfg(test)]
mod tests {
    use crate::prefetch::MAX_DECOMPRESSED;
    use crate::prefetch::container::{self, SCCA_HEADER, tests::mam};
    use crate::prefetch::info::{Info, describe, layout, tests::file};

    /// 2026-12-18 07:00:00 UTC as FILETIME.
    const T0: u64 = 134_420_508_000_000_000;
    const HOUR: u64 = 36_000_000_000;

    fn info(bytes: &[u8]) -> Info {
        describe(container::parse(bytes, "x.pf".into(), "h".into(), MAX_DECOMPRESSED).unwrap())
    }
    fn codes(i: &Info) -> Vec<&'static str> {
        i.findings.iter().map(|f| f.code).collect()
    }
    /// A file of pattern `id` with `runs` in the counter and `times` in
    /// the time field, slot by slot.
    fn with_times(id: &str, runs: u32, times: &[u64]) -> Vec<u8> {
        let mut b = file(id, "T.EXE", runs);
        let d = layout(id)
            .unwrap()
            .fields
            .iter()
            .find(|f| f.name.starts_with("last_run"))
            .unwrap();
        let at = SCCA_HEADER + d.offset;
        b[at..at + d.size].fill(0);
        for (i, t) in times.iter().enumerate() {
            b[at + i * 8..at + i * 8 + 8].copy_from_slice(&t.to_le_bytes());
        }
        b
    }
    fn newest_first(n: u64) -> Vec<u64> {
        (0..n).map(|i| T0 - i * HOUR).collect()
    }

    #[test]
    fn events_never_exceed_the_counter() {
        // Eight stored times, counter 3: three events, five shown only.
        let i = info(&with_times("v31", 3, &newest_first(8)));
        let t = &i.run_times;
        assert_eq!(
            (t.slots_total, t.available, t.events, t.beyond_count),
            (8, 8, 3, 5)
        );
        assert_eq!(t.without_time, Some(0));
        let ev: Vec<bool> = t.slots.iter().map(|s| s.event).collect();
        assert_eq!(ev, [true, true, true, false, false, false, false, false]);
        assert_eq!(codes(&i), ["run_times_beyond_count"]);
        assert_eq!(i.state, "anomalies");
        assert_eq!(
            t.slots[0].utc.as_deref().map(|u| &u[..19]),
            Some("2026-12-18T07:00:00")
        );

        // Counter 0 with a stored time: no event at all.
        let i = info(&with_times("v30_v2", 0, &newest_first(1)));
        assert_eq!((i.run_times.events, i.run_times.beyond_count), (0, 1));
        assert_eq!(codes(&i), ["run_count_zero", "run_times_beyond_count"]);

        // Counter 20, eight times: eight events, twelve runs without time,
        // no invented time and no anomaly.
        let i = info(&with_times("v30_v1", 20, &newest_first(8)));
        let t = &i.run_times;
        assert_eq!((t.events, t.without_time), (8, Some(12)));
        assert_eq!(t.slots.len(), 8);
        assert!(codes(&i).is_empty(), "{:?}", codes(&i));
        assert!(t.text.contains("12 without a time"), "{}", t.text);

        // Exactly as many times as runs: clean.
        let i = info(&with_times("v26", 5, &newest_first(5)));
        assert_eq!((i.run_times.events, i.run_times.without_time), (5, Some(0)));
        assert!(codes(&i).is_empty(), "{:?}", codes(&i));
    }

    #[test]
    fn one_slot_versions() {
        for id in ["v17", "v23"] {
            let i = info(&with_times(id, 4, &[T0]));
            let t = &i.run_times;
            assert_eq!(t.field, Some("last_run"));
            assert_eq!((t.slots_total, t.events, t.without_time), (1, 1, Some(3)));
            let at = SCCA_HEADER + if id == "v17" { 36 } else { 44 };
            assert_eq!(t.slots[0].file_offset, at, "{id}");
            assert!(codes(&i).is_empty(), "{id} {:?}", codes(&i));
        }
        // Counter set but the only time empty.
        let i = info(&with_times("v23", 2, &[]));
        assert_eq!(i.run_times.events, 0);
        assert_eq!(codes(&i), ["run_times_missing"]);
    }

    #[test]
    fn departures_are_reported_not_repaired() {
        // Gap: slot 2 empty, slot 3 set.
        let i = info(&with_times("v31", 8, &[T0, T0 - HOUR, 0, T0 - 3 * HOUR]));
        assert_eq!(i.run_times.slots[2].state, "empty");
        assert!(codes(&i).contains(&"run_times_gap"), "{:?}", codes(&i));
        assert!(codes(&i).contains(&"run_times_missing"));
        // Newer after older: order kept as stored.
        let i = info(&with_times("v31", 2, &[T0 - HOUR, T0]));
        assert_eq!(codes(&i), ["run_times_unordered"]);
        assert_eq!(i.run_times.slots[1].raw, T0.to_string());
        // Equal times: both kept, noted.
        let i = info(&with_times("v31", 2, &[T0, T0]));
        assert_eq!(codes(&i), ["run_times_duplicate"]);
        assert_eq!(i.run_times.events, 2);
        // A value past year 9999: kept raw, not a date, not an event.
        let i = info(&with_times("v31", 1, &[u64::MAX]));
        let s = &i.run_times.slots[0];
        assert_eq!(
            (s.state, s.event, s.utc.is_none()),
            ("invalid", false, true)
        );
        assert_eq!(s.raw, u64::MAX.to_string());
        assert_eq!(codes(&i), ["run_time_invalid", "run_times_missing"]);
    }

    #[test]
    fn absent_when_the_information_is_not_read() {
        let mut cut = with_times("v31", 3, &newest_first(3));
        cut.truncate(200);
        cut[12..16].copy_from_slice(&200u32.to_le_bytes());
        let i = info(&cut);
        assert_eq!(i.run_times.state, "absent");
        assert!(i.run_times.slots.is_empty());
        assert!(i.run_times.without_time.is_none());
        assert!(!codes(&i).iter().any(|c| c.starts_with("run_time")));
        // Compressed and plain give the same times.
        let plain = with_times("v30_v2", 2, &newest_first(2));
        assert_eq!(info(&plain).run_times, info(&mam(&plain, None)).run_times);
    }
}
