//! VOL-04, VOL-05. Process list of a physical image, walked through the
//! doubly linked list that starts at `PsActiveProcessHead`, with the
//! symbol set confirmed by VOL-01 and addresses translated by VOL-03.
//!
//! A broken link, a cycle that does not pass the head and a list longer
//! than the limit each end the walk with what was read so far and the
//! place where it stopped. When the forward walk is not complete the list
//! is also walked backwards, and each process says which walk found it.
//!
//! A PID filter only chooses the rows. The image, the walk, the number of
//! processes left out and the parents and children of the chosen ones
//! stay in the result.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;

use super::image::{Image, Source};
use super::layout::Record;
use super::profile::Info;
use super::symbols::{self, LIST_HEAD, Symbols};
use super::{MAX_PROCESSES, xlate};
use crate::Result;
use crate::evtx::Finding;

pub const SCHEMA: &str = "difiro.vol-processes/1";
const NOTE: &str = "The list comes from the chain of active processes in the image. A process removed from the chain will not appear on it. When the walk is not complete, a process missing from the list proves nothing.";

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Walk {
    /// "forward" or "backward".
    pub direction: &'static str,
    /// "complete", "broken", "cycle" or "limit".
    pub state: &'static str,
    pub processes: usize,
    /// Link where the walk stopped; None when it came back to the head.
    pub stopped_at: Option<u64>,
    pub reason: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Listed {
    #[serde(flatten)]
    pub record: Record,
    pub va: u64,
    pub pa: Option<u64>,
    pub file_offset: Option<u64>,
    /// Walks that reached the process.
    pub found_by: Vec<&'static str>,
    /// "present", "missing", "unknown" (the list is not complete),
    /// "reused" (the process with that PID is younger than its child)
    /// or "none" (the parent PID is 0).
    pub parent: &'static str,
    pub parent_name: Option<String>,
    pub children: Vec<u64>,
}

/// A process named only as context of a filtered one.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Related {
    pub pid: Option<u64>,
    pub name: Option<String>,
    pub va: u64,
    /// "ancestor" or "child".
    pub relation: &'static str,
    /// The filtered PID it belongs to.
    pub of: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Context {
    pub filter: Vec<u64>,
    pub processes_total: usize,
    pub processes_shown: usize,
    pub processes_left_out: usize,
    pub pids_not_found: Vec<u64>,
    pub related: Vec<Related>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ListReport {
    pub schema: &'static str,
    pub source: Source,
    pub symbols: Info,
    /// "ok", "partial" or "anomalies".
    pub state: &'static str,
    /// "ok", "lack" or "damaged", as in VOL-02.
    pub basis: &'static str,
    pub dtb: Option<u64>,
    pub kernel_base: Option<u64>,
    pub head: Option<u64>,
    /// The list is whole: the forward walk came back to the head.
    pub complete: bool,
    pub walks: Vec<Walk>,
    pub context: Context,
    pub processes: Vec<Listed>,
    pub findings: Vec<Finding>,
    pub note: &'static str,
}

struct Reader<'a> {
    i: &'a Image,
    dtb: u64,
    s: &'a Symbols,
}

impl Reader<'_> {
    fn u64(&self, va: u64) -> std::result::Result<u64, &'static str> {
        let b = xlate::read(self.i, self.dtb, va, 8)?;
        Ok(b.iter().rev().fold(0, |a, x| a << 8 | u64::from(*x)))
    }

    fn record(&self, va: u64) -> Record {
        self.s
            .process
            .decode(|off, len| xlate::read(self.i, self.dtb, va.checked_add(off)?, len).ok())
    }

    /// Links in the order of the walk, each with the state it ended in.
    fn walk(&self, head: u64, forward: bool) -> (Walk, Vec<u64>) {
        let side = if forward { 0 } else { 8 };
        let links = self.s.process.offset("links");
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        let mut from = head;
        let (state, stopped_at, reason) = loop {
            let at = match self.u64(from.wrapping_add(side)) {
                Ok(v) => v,
                Err(e) => break ("broken", Some(from), Some(xlate::state_text(e))),
            };
            if at == head {
                break ("complete", None, None);
            }
            if seen.contains(&at) {
                break (
                    "cycle",
                    Some(at),
                    Some("chain returns to a process already on the list"),
                );
            }
            if out.len() == MAX_PROCESSES {
                break ("limit", Some(at), Some("more than 4096 processes"));
            }
            let Some(va) = at.checked_sub(links) else {
                break (
                    "broken",
                    Some(at),
                    Some("link points outside the process record"),
                );
            };
            if let Err(e) = self.u64(at) {
                break ("broken", Some(at), Some(xlate::state_text(e)));
            }
            if !self.record(va).tagged {
                break (
                    "broken",
                    Some(at),
                    Some("link does not lead to a process record"),
                );
            }
            seen.insert(at);
            out.push(va);
            from = at;
        };
        (
            Walk {
                direction: if forward { "forward" } else { "backward" },
                state,
                processes: out.len(),
                stopped_at,
                reason,
            },
            out,
        )
    }
}

pub fn list(image: &Path, symbols: &Path, pids: &[u64]) -> Result<ListReport> {
    let i = Image::open(image)?;
    let s = Symbols::open(symbols)?;
    symbols::require(&i, &s)?;
    Ok(list_of(&i, &s, pids))
}

pub fn list_of(i: &Image, s: &Symbols, pids: &[u64]) -> ListReport {
    let (basis, ..) = xlate::basis(i, i.dtb);
    let mut findings = Vec::new();
    let mut walks = Vec::new();
    let mut all: Vec<Listed> = Vec::new();
    let head = i
        .kernel_base
        .and_then(|b| b.checked_add(*s.symbols.get(LIST_HEAD)?));
    if let (Some(dtb), Some(head), "ok") = (i.dtb, head, basis) {
        let r = Reader { i, dtb, s };
        let (forward, found) = r.walk(head, true);
        let mut order: Vec<(u64, Vec<&'static str>)> =
            found.into_iter().map(|va| (va, vec!["forward"])).collect();
        let whole = forward.state == "complete";
        walks.push(forward);
        if !whole {
            let (back, found) = r.walk(head, false);
            let at: BTreeMap<u64, usize> =
                order.iter().enumerate().map(|(n, x)| (x.0, n)).collect();
            for va in found.into_iter().rev() {
                match at.get(&va) {
                    Some(&n) => order[n].1.push("backward"),
                    None => order.push((va, vec!["backward"])),
                }
            }
            walks.push(back);
        }
        for (va, found_by) in order {
            let t = xlate::translate(i, dtb, va);
            all.push(Listed {
                record: r.record(va),
                va,
                pa: t.pa,
                file_offset: t.file_offset,
                found_by,
                parent: "unknown",
                parent_name: None,
                children: Vec::new(),
            });
        }
        if whole {
            // Each link must name its neighbours in both directions.
            let links = s.process.offset("links");
            let mut before = head;
            for p in &all {
                if p.record.blink.is_some_and(|b| b != before) {
                    findings.push(Finding::anomaly(
                        "vol_list_back_link",
                        format!(
                            "PID {}: back link does not point to the predecessor",
                            p.record.pid.map_or("?".into(), |v| v.to_string())
                        ),
                    ));
                }
                before = p.va + links;
            }
        }
        for w in &walks {
            if w.state != "complete" {
                findings.push(Finding::anomaly(
                    match w.state {
                        "cycle" => "vol_list_cycle",
                        "limit" => "vol_list_limit",
                        _ => "vol_list_broken",
                    },
                    format!(
                        "{} walk stopped after {} processes at {:#x}: {}",
                        if w.direction == "forward" {
                            "forward"
                        } else {
                            "backward"
                        },
                        w.processes,
                        w.stopped_at.unwrap_or_default(),
                        w.reason.unwrap_or_default()
                    ),
                ));
            }
        }
    } else {
        findings.push(Finding::info(
            "vol_list_no_basis",
            if head.is_none() {
                "image description gives no kernel address; process list not run".into()
            } else {
                format!("no translation base ({basis}); process list not run")
            },
        ));
    }
    let complete = walks.first().is_some_and(|w| w.state == "complete");
    relate(&mut all, complete);
    let missing = all.iter().filter(|p| !p.record.missing.is_empty()).count();
    let faults = all.iter().filter(|p| !p.record.faults.is_empty()).count();
    if missing > 0 {
        findings.push(Finding::info(
            "vol_fields_missing",
            format!("processes with fields that have no bytes in the image: {missing}"),
        ));
    }
    if faults > 0 {
        findings.push(Finding::anomaly(
            "vol_fields_invalid",
            format!("processes with fields that are not process fields: {faults}"),
        ));
    }
    for p in all.iter().filter(|p| p.parent == "reused") {
        findings.push(Finding::info(
            "vol_parent_reused",
            format!(
                "PID {}: process with parent number {} was created later, the number was reused",
                p.record.pid.unwrap_or_default(),
                p.record.ppid.unwrap_or_default()
            ),
        ));
    }
    let context = context(&all, pids);
    if !context.pids_not_found.is_empty() {
        let n: Vec<String> = context.pids_not_found.iter().map(u64::to_string).collect();
        findings.push(Finding::info(
            "vol_filter_not_found",
            format!(
                "PID from the filter has no process on the {} list: {}",
                if complete { "complete" } else { "incomplete" },
                n.join(", ")
            ),
        ));
    }
    let state = if findings.iter().any(|f| f.kind == "anomaly") {
        "anomalies"
    } else if !complete || missing > 0 || !context.pids_not_found.is_empty() {
        "partial"
    } else {
        "ok"
    };
    if !pids.is_empty() {
        all.retain(|p| p.record.pid.is_some_and(|v| pids.contains(&v)));
    }
    ListReport {
        schema: SCHEMA,
        source: Source::of(i),
        symbols: s.info.clone(),
        state,
        basis,
        dtb: i.dtb,
        kernel_base: i.kernel_base,
        head,
        complete,
        walks,
        context,
        processes: all,
        findings,
        note: NOTE,
    }
}

fn relate(all: &mut [Listed], complete: bool) {
    let mut by_pid: BTreeMap<u64, usize> = BTreeMap::new();
    for (n, p) in all.iter().enumerate() {
        if let Some(pid) = p.record.pid {
            by_pid.entry(pid).or_insert(n);
        }
    }
    for n in 0..all.len() {
        let r = &all[n].record;
        let (parent, name) = match (r.ppid, r.ppid.and_then(|p| by_pid.get(&p))) {
            (None, _) => ("unknown", None),
            (Some(0), _) => ("none", None),
            (_, None) if complete => ("missing", None),
            (_, None) => ("unknown", None),
            (_, Some(&m)) => {
                let q = &all[m].record;
                let younger = q.created.zip(r.created).is_some_and(|(a, b)| a > b);
                if younger || m == n {
                    ("reused", None)
                } else {
                    ("present", Some((m, q.name.clone())))
                }
            }
        };
        all[n].parent = parent;
        if let Some((m, name)) = name {
            all[n].parent_name = name;
            if let Some(pid) = all[n].record.pid {
                all[m].children.push(pid);
            }
        }
    }
}

fn context(all: &[Listed], pids: &[u64]) -> Context {
    let find = |pid: u64| all.iter().find(|p| p.record.pid == Some(pid));
    let mut related = Vec::new();
    let mut not_found = Vec::new();
    let mut filter: Vec<u64> = pids.to_vec();
    filter.sort_unstable();
    filter.dedup();
    for &pid in &filter {
        let Some(p) = find(pid) else {
            not_found.push(pid);
            continue;
        };
        let mut add = |q: &Listed, relation| {
            related.push(Related {
                pid: q.record.pid,
                name: q.record.name.clone(),
                va: q.va,
                relation,
                of: pid,
            })
        };
        let mut seen = BTreeSet::from([p.va]);
        let mut at = p;
        while at.parent == "present"
            && let Some(q) = at.record.ppid.and_then(find)
            && seen.insert(q.va)
        {
            add(q, "ancestor");
            at = q;
        }
        for c in p.children.iter().filter_map(|c| find(*c)) {
            add(c, "child");
        }
    }
    let shown = if filter.is_empty() {
        all.len()
    } else {
        all.iter()
            .filter(|p| p.record.pid.is_some_and(|v| filter.contains(&v)))
            .count()
    };
    Context {
        filter,
        processes_total: all.len(),
        processes_shown: shown,
        processes_left_out: all.len() - shown,
        pids_not_found: not_found,
        related,
    }
}
