//! VOL-06. Two independent readings of one image compared: the record
//! scan with a memory profile (MEM-04) and the process list with a symbol
//! set (VOL-04). They share the bytes and nothing else: one finds records
//! by their tag in physical pages, the other follows links through the
//! page tables. Every difference names the physical range and the file
//! offset it concerns and either a cause that the image itself shows or
//! the state "unexplained". A difference is not a detection.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;

use super::image::{Image, Source};
use super::layout::{Layout, Record};
use super::proclist::{self, ListReport, Listed};
use super::procview::{self, Found};
use super::profile::{self, Info};
use super::symbols::{self, Symbols};
use crate::Result;
use crate::evtx::Finding;

pub const SCHEMA: &str = "difiro.vol-compare/1";
const NOTE: &str = "A difference between reads is not a detection. A cause shown as explained follows from the image itself or the descriptions; the other differences are unexplained.";

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct FieldDifference {
    pub field: &'static str,
    pub scan: Option<String>,
    pub list: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Item {
    /// "both", "different", "scan_only" or "list_only".
    pub result: &'static str,
    pub pid: Option<u64>,
    pub name: Option<String>,
    pub va: Option<u64>,
    pub pa: Option<u64>,
    pub length: u64,
    pub file_offset: Option<u64>,
    pub fields: Vec<FieldDifference>,
    /// None for "both"; else whether the cause is known.
    pub explained: Option<bool>,
    pub cause: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct InterpReport {
    pub schema: &'static str,
    pub source: Source,
    pub profile: Info,
    pub symbols: Info,
    /// "ok" (no difference), "partial" (every difference explained) or
    /// "anomalies" (one is not).
    pub state: &'static str,
    pub list_complete: bool,
    pub scan_limited: bool,
    pub counts: BTreeMap<&'static str, u64>,
    pub items: Vec<Item>,
    pub findings: Vec<Finding>,
    pub note: &'static str,
}

pub fn compare(image: &Path, profile: &Path, symbols: &Path) -> Result<InterpReport> {
    let (i, p) = profile::open_checked(image, profile)?;
    let s = Symbols::open(symbols)?;
    symbols::require(&i, &s)?;
    Ok(compare_of(&i, &p, &s))
}

fn differences(a: &Record, b: &Record) -> Vec<FieldDifference> {
    let n = |v: Option<u64>| v.map(|v| v.to_string());
    [
        ("pid", n(a.pid), n(b.pid)),
        ("ppid", n(a.ppid), n(b.ppid)),
        ("name", a.name.clone(), b.name.clone()),
        ("created", n(a.created), n(b.created)),
        ("exited", n(a.exited), n(b.exited)),
        ("dtb", n(a.dtb), n(b.dtb)),
    ]
    .into_iter()
    .filter(|(_, x, y)| x != y)
    .map(|(field, scan, list)| FieldDifference { field, scan, list })
    .collect()
}

/// Cause of fields that differ in one record, when the descriptions or
/// the scan itself show it.
fn field_cause(d: &[FieldDifference], f: &Found, a: &Layout, b: &Layout) -> (bool, String) {
    let mut causes = Vec::new();
    let mut explained = true;
    for x in d {
        let (p, s) = (a.fields.get(x.field), b.fields.get(x.field));
        causes.push(if p != s {
            let at = |v: Option<&super::layout::Field>| {
                v.map_or("–".into(), |v| format!("+{:#x} {}", v.offset, v.kind))
            };
            format!(
                "field {} described differently: profile {}, symbols {}",
                x.field,
                at(p),
                at(s)
            )
        } else if f.record.missing.contains(&x.field) {
            format!(
                "field {} lies on the next page, which the scan does not join to the record",
                x.field
            )
        } else {
            explained = false;
            format!("field {}: unexplained", x.field)
        });
    }
    (explained, causes.join("; "))
}

fn scan_only(f: &Found, list: &ListReport) -> (bool, String) {
    if f.record.exited.is_some_and(|t| t > 0) {
        return (
            true,
            "record has an exit time: process ended and removed from the active list".into(),
        );
    }
    if !list.complete {
        let w = list.walks.first();
        return (
            true,
            match w {
                Some(w) => format!(
                    "list incomplete: walk stopped after {} processes at {:#x}",
                    w.processes,
                    w.stopped_at.unwrap_or_default()
                ),
                None => "list not run: no translation base".into(),
            },
        );
    }
    (
        false,
        "unexplained: a process that is running according to its record is not in the complete list".into(),
    )
}

fn list_only(x: &Listed, found: &[Found], limited: bool, alignment: u64) -> (bool, String) {
    if let Some(f) = found.iter().find(|f| Some(f.pa) == x.pa) {
        return (
            true,
            format!(
                "scan rejected the record, fields: {}",
                f.record.faults.join(", ")
            ),
        );
    }
    if x.pa.is_some_and(|p| p % alignment != 0) {
        return (
            true,
            format!("record is off the {alignment} B alignment that the profile searches with"),
        );
    }
    if limited {
        return (true, "scan ended at the record limit".into());
    }
    (
        false,
        "unexplained: scan did not find a record that is on the list".into(),
    )
}

pub fn compare_of(i: &Image, p: &super::profile::Profile, s: &Symbols) -> InterpReport {
    let (found, limited) = procview::scan(i, p);
    let list = proclist::list_of(i, s, &[]);
    let by_pa: BTreeMap<u64, &Listed> = list
        .processes
        .iter()
        .filter_map(|x| Some((x.pa?, x)))
        .collect();
    let length = u64::from(p.process.size);
    let mut items = Vec::new();
    let mut used = BTreeSet::new();
    for f in found.iter().filter(|f| f.state != "rejected") {
        let x = by_pa.get(&f.pa);
        let mut item = Item {
            result: "both",
            pid: f.record.pid,
            name: f.record.name.clone(),
            va: x.map(|x| x.va),
            pa: Some(f.pa),
            length,
            file_offset: Some(f.file_offset),
            fields: Vec::new(),
            explained: None,
            cause: None,
        };
        let why = if let Some(x) = x {
            used.insert(x.va);
            item.fields = differences(&f.record, &x.record);
            if item.fields.is_empty() {
                None
            } else {
                item.result = "different";
                Some(field_cause(&item.fields, f, &p.process, &s.process))
            }
        } else {
            item.result = "scan_only";
            Some(scan_only(f, &list))
        };
        if let Some((known, cause)) = why {
            item.explained = Some(known);
            item.cause = Some(cause);
        }
        items.push(item);
    }
    for x in list.processes.iter().filter(|x| !used.contains(&x.va)) {
        let (known, cause) = list_only(x, &found, limited, p.process.alignment.into());
        items.push(Item {
            result: "list_only",
            pid: x.record.pid,
            name: x.record.name.clone(),
            va: Some(x.va),
            pa: x.pa,
            length: s.process.size.into(),
            file_offset: x.file_offset,
            fields: Vec::new(),
            explained: Some(known),
            cause: Some(cause),
        });
    }
    let n = |f: &dyn Fn(&Item) -> bool| items.iter().filter(|x| f(x)).count() as u64;
    let counts = BTreeMap::from([
        ("both", n(&|x| x.result == "both")),
        ("different", n(&|x| x.result == "different")),
        ("scan_only", n(&|x| x.result == "scan_only")),
        ("list_only", n(&|x| x.result == "list_only")),
        ("explained", n(&|x| x.explained == Some(true))),
        ("unexplained", n(&|x| x.explained == Some(false))),
        ("scan_records", found.len() as u64),
        (
            "scan_rejected",
            found.iter().filter(|f| f.state == "rejected").count() as u64,
        ),
        ("list_processes", list.processes.len() as u64),
    ]);
    let mut findings: Vec<Finding> = items
        .iter()
        .filter(|x| x.explained == Some(false))
        .map(|x| {
            Finding::anomaly(
                "vol_compare_unexplained",
                format!(
                    "PID {} at {}: {}",
                    x.pid.map_or("?".into(), |v| v.to_string()),
                    x.pa.map_or("?".into(), |v| format!("{v:#x} +{:#x}", x.length)),
                    x.cause.as_deref().unwrap_or_default()
                ),
            )
        })
        .collect();
    findings.extend(list.findings.iter().cloned());
    InterpReport {
        schema: SCHEMA,
        source: Source::of(i),
        profile: p.info.clone(),
        symbols: s.info.clone(),
        state: if counts["unexplained"] > 0 {
            "anomalies"
        } else if counts["explained"] > 0 || !list.complete || limited {
            "partial"
        } else {
            "ok"
        },
        list_complete: list.complete,
        scan_limited: limited,
        counts,
        items,
        findings,
        note: NOTE,
    }
}
