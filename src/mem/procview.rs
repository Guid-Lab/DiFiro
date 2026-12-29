//! MEM-04, MEM-06. Processes found by scanning the present pages of a
//! physical image for the record described by a compatible profile. Every
//! PID stays tied to the physical range, the file offset and the SHA-256
//! of the record it was read from.
//!
//! A record is read inside one physical page only: the next physical page
//! need not be the next page of the record, so the rest of a record that
//! crosses the page is reported as missing instead of being read from an
//! unrelated page.
//!
//! Times: `created` and `exited` come from the record, `observed` is the
//! capture time of the image. A missing creation time is never replaced
//! by the capture time.
use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;

use super::PAGE;
use super::image::{Image, Source};
use super::layout::Record;
use super::profile::{self, Info, Profile};
use crate::evtx::Finding;
use crate::original::utc;
use crate::{Result, hash};

pub const SCHEMA: &str = "difiro.mem-processes/1";
pub const TIMES_SCHEMA: &str = "difiro.mem-times/1";
/// Records kept from one scan.
pub const MAX_RECORDS: usize = 4096;
const NOTE: &str = "Records were found by searching the present pages of the image. A record in memory does not prove that the process was running when the image was taken. A missing record does not prove that the process did not exist: its page may not be in the image.";
const TIMES_NOTE: &str = "Creation and exit come from the process record. Observed is the time the image was taken, from its description, common to all records. DiFiro does not replace a missing creation time with the observation time.";

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Found {
    #[serde(flatten)]
    pub record: Record,
    pub pa: u64,
    pub length: u64,
    /// Offset of the record in the data file.
    pub file_offset: u64,
    /// Bytes of the record that lie in the page it starts in.
    pub bytes_in_page: u64,
    /// None when a part of the record was not read.
    pub record_sha256: Option<String>,
    /// "valid", "partial" (fields missing) or "rejected" (the tag is
    /// there, the fields are not those of a process).
    pub state: &'static str,
    pub reason: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ProcessReport {
    pub schema: &'static str,
    pub source: Source,
    pub profile: Info,
    /// "ok", "partial" or "anomalies".
    pub state: &'static str,
    pub counts: BTreeMap<&'static str, u64>,
    pub records: Vec<Found>,
    /// More records than `MAX_RECORDS`: the list ends early.
    pub limited: bool,
    pub findings: Vec<Finding>,
    pub note: &'static str,
}

/// Every tagged record in the present pages, in physical order.
pub fn scan(i: &Image, p: &Profile) -> (Vec<Found>, bool) {
    let l = &p.process;
    let (tag, tag_at) = (l.tag.as_bytes(), l.offset("tag"));
    let size = u64::from(l.size);
    let mut out = Vec::new();
    for page in i.pages() {
        let Some(bytes) = i.read(page, PAGE) else {
            continue;
        };
        let at = |start: u64, off: u64, len: u64| {
            let s = (start + off) as usize;
            bytes.get(s..s + len as usize).map(<[u8]>::to_vec)
        };
        for start in (0..PAGE).step_by(l.alignment as usize) {
            if bytes.get((start + tag_at) as usize..(start + tag_at + 4) as usize) != Some(tag) {
                continue;
            }
            if out.len() == MAX_RECORDS {
                return (out, true);
            }
            let record = l.decode(|off, len| at(start, off, len));
            let whole = at(start, 0, size);
            let (state, reason) = if !record.faults.is_empty() {
                ("rejected", Some("fields are not process fields"))
            } else if whole.is_none() {
                (
                    "partial",
                    Some("record continues onto the next physical page"),
                )
            } else {
                ("valid", None)
            };
            out.push(Found {
                record,
                pa: page + start,
                length: size,
                file_offset: i
                    .pieces(page + start, 1)
                    .first()
                    .and_then(|s| s.offset)
                    .unwrap_or_default(),
                bytes_in_page: size.min(PAGE - start),
                record_sha256: whole.map(|b| hash(&b)),
                state,
                reason,
            });
        }
    }
    (out, false)
}

pub fn processes(image: &Path, profile: &Path) -> Result<ProcessReport> {
    let (i, p) = profile::open_checked(image, profile)?;
    Ok(processes_of(&i, &p))
}

pub fn processes_of(i: &Image, p: &Profile) -> ProcessReport {
    let (records, limited) = scan(i, p);
    let mut counts = BTreeMap::from([("records", records.len() as u64)]);
    for s in ["valid", "partial", "rejected"] {
        counts.insert(s, records.iter().filter(|r| r.state == s).count() as u64);
    }
    let mut findings = Vec::new();
    let mut by_pid: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for r in records.iter().filter(|r| r.state != "rejected") {
        if let Some(pid) = r.record.pid {
            by_pid.entry(pid).or_default().push(r.pa);
        }
    }
    for (pid, at) in by_pid.iter().filter(|(_, v)| v.len() > 1) {
        let at: Vec<String> = at.iter().take(16).map(|a| format!("{a:#x}")).collect();
        findings.push(Finding::anomaly(
            "mem_pid_repeated",
            format!("PID {pid} in several records: {}", at.join(", ")),
        ));
    }
    for r in records.iter().filter(|r| r.state != "valid") {
        findings.push(Finding::info(
            if r.state == "partial" {
                "mem_record_partial"
            } else {
                "mem_record_rejected"
            },
            format!(
                "record at {:#x}: {}; fields: {}",
                r.pa,
                r.reason.unwrap_or_default(),
                if r.state == "partial" {
                    r.record.missing.join(", ")
                } else {
                    r.record.faults.join(", ")
                }
            ),
        ));
    }
    if limited {
        findings.push(Finding::anomaly(
            "mem_records_limit",
            format!("more than {MAX_RECORDS} records, the list ends early"),
        ));
    }
    let missing = i.segments.iter().filter(|s| !s.readable()).count();
    if missing > 0 {
        findings.push(Finding::info(
            "mem_scan_holes",
            format!("parts of the image without reliable bytes not searched: {missing}"),
        ));
    }
    let state = if findings.iter().any(|f| f.kind == "anomaly") {
        "anomalies"
    } else if counts["partial"] > 0 || missing > 0 {
        "partial"
    } else {
        "ok"
    };
    ProcessReport {
        schema: SCHEMA,
        source: Source::of(i),
        profile: p.info.clone(),
        state,
        counts,
        records,
        limited,
        findings,
        note: NOTE,
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Event {
    /// "created", "exited" or "observed".
    pub kind: &'static str,
    pub ticks: Option<u64>,
    pub utc: Option<String>,
    /// Where the time comes from.
    pub origin: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ProcessTimes {
    pub pid: Option<u64>,
    pub name: Option<String>,
    pub pa: u64,
    pub events: Vec<Event>,
    /// "read", "missing" (no bytes) or "not_set" (the field is 0).
    pub created_state: &'static str,
    /// The same, plus "running" for an exit time of 0.
    pub exited_state: &'static str,
    /// Time from creation to observation; None without both.
    pub age_ticks: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TimesReport {
    pub schema: &'static str,
    pub source: Source,
    pub profile: Info,
    pub state: &'static str,
    pub observed: Option<u64>,
    pub counts: BTreeMap<&'static str, u64>,
    pub processes: Vec<ProcessTimes>,
    pub findings: Vec<Finding>,
    pub note: &'static str,
}

pub fn times(image: &Path, profile: &Path) -> Result<TimesReport> {
    let (i, p) = profile::open_checked(image, profile)?;
    Ok(times_of(&i, &p))
}

pub fn times_of(i: &Image, p: &Profile) -> TimesReport {
    let (records, limited) = scan(i, p);
    let mut findings = Vec::new();
    if i.captured.is_none() {
        findings.push(Finding::info(
            "mem_observed_missing",
            "image description gives no capture time; observation time unknown".into(),
        ));
    }
    if limited {
        findings.push(Finding::anomaly(
            "mem_records_limit",
            format!("more than {MAX_RECORDS} records, the list ends early"),
        ));
    }
    let mut out = Vec::new();
    for r in records.iter().filter(|r| r.state != "rejected") {
        let who = format!(
            "PID {} at {:#x}",
            r.record.pid.map_or("?".into(), |p| p.to_string()),
            r.pa
        );
        let mut events = Vec::new();
        for (kind, field, v) in [
            ("created", "created", r.record.created),
            ("exited", "exited", r.record.exited),
        ] {
            if let Some(t) = v.filter(|t| *t > 0) {
                events.push(Event {
                    kind,
                    ticks: Some(t),
                    utc: Some(utc(t)),
                    origin: format!(
                        "process record, field {field} at {:#x}",
                        r.pa + p.process.offset(field)
                    ),
                });
            }
        }
        events.push(Event {
            kind: "observed",
            ticks: i.captured,
            utc: i.captured.map(utc),
            origin: "image description, capture time".into(),
        });
        let created = r.record.created.filter(|t| *t > 0);
        let exited = r.record.exited.filter(|t| *t > 0);
        if let (Some(c), Some(o)) = (created, i.captured)
            && c > o
        {
            findings.push(Finding::anomaly(
                "mem_created_after_observed",
                format!("{who}: created after the image was taken"),
            ));
        }
        if let (Some(e), Some(o)) = (exited, i.captured)
            && e > o
        {
            findings.push(Finding::anomaly(
                "mem_exited_after_observed",
                format!("{who}: exited after the image was taken"),
            ));
        }
        if let (Some(c), Some(e)) = (created, exited)
            && e < c
        {
            findings.push(Finding::anomaly(
                "mem_exited_before_created",
                format!("{who}: exit earlier than creation"),
            ));
        }
        let state = |v: Option<u64>, zero| match v {
            None => "missing",
            Some(0) => zero,
            _ => "read",
        };
        out.push(ProcessTimes {
            pid: r.record.pid,
            name: r.record.name.clone(),
            pa: r.pa,
            events,
            created_state: state(r.record.created, "not_set"),
            exited_state: state(r.record.exited, "running"),
            age_ticks: created.zip(i.captured).and_then(|(c, o)| o.checked_sub(c)),
        });
    }
    let n = |f: fn(&ProcessTimes) -> bool| out.iter().filter(|p| f(p)).count() as u64;
    let counts = BTreeMap::from([
        ("processes", out.len() as u64),
        ("created", n(|p| p.created_state == "read")),
        ("created_missing", n(|p| p.created_state != "read")),
        ("exited", n(|p| p.exited_state == "read")),
        ("running", n(|p| p.exited_state == "running")),
        ("exited_missing", n(|p| p.exited_state == "missing")),
    ]);
    let state = if findings.iter().any(|f| f.kind == "anomaly") {
        "anomalies"
    } else if i.captured.is_none() || counts["created_missing"] + counts["exited_missing"] > 0 {
        "partial"
    } else {
        "ok"
    };
    TimesReport {
        schema: TIMES_SCHEMA,
        source: Source::of(i),
        profile: p.info.clone(),
        state,
        observed: i.captured,
        counts,
        processes: out,
        findings,
        note: TIMES_NOTE,
    }
}
