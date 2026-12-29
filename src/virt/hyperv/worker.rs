//! VIRT-08/10. Copies of the Hyper-V-Worker-Admin channel.
//! Event identifiers and field layout: measured on Windows 11 against the
//! order of Hyper-V commands. The channel has no checkpoint event, so none is
//! derived. Owner SID, computer name and event text never reach the report.
use super::*;
use crate::evtx::binxml::Element;
use std::collections::BTreeMap;

pub(in crate::virt) const SCOPE: &str = "difiro.virt-worker-scope/1";
#[cfg(test)]
use log::NS;
const DATA_NS: &str = "http://www.microsoft.com/Windows/Virtualization/Events";
const PROVIDER: &str = "Microsoft-Windows-Hyper-V-Worker";
const GUID: &str = "{51ddfa29-d5c8-4803-be4b-2ecb715570fe}";
const CHANNEL: &str = "Microsoft-Windows-Hyper-V-Worker-Admin";
const ACTIONS: [(u16, &str); 10] = [
    (18500, "start"),
    (18596, "restore"),
    (18516, "pause"),
    (18518, "resume"),
    (18510, "save"),
    (18502, "stop"),
    (18508, "guest_stop"),
    (18515, "guest_restart"),
    (18512, "reset"),
    (18514, "guest_reset"),
];
/// Records after which the same machine no longer runs. A reset keeps it running.
const ENDS: [&str; 4] = ["save", "stop", "guest_stop", "guest_restart"];

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    /// What the host wrote down, never what ran inside the guest.
    vm_execution: &'static str,
    checkpoints: &'static str,
    scope: Source,
    scope_version: u32,
    inputs: Vec<Input>,
    pub(super) rows: Vec<Row>,
    pub(super) machines: Vec<Machine>,
}

#[derive(Debug, Serialize)]
struct Input {
    path: String,
    sha256: String,
    header_dirty: bool,
    records: usize,
    first_record_id: Option<u64>,
    last_record_id: Option<u64>,
    /// Records whose header number differs from EventRecordID. Windows gives
    /// new header numbers when it exports a channel; the event keeps its own.
    renumbered: usize,
    skipped: BTreeMap<&'static str, usize>,
    other_worker_events: BTreeMap<u16, usize>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct Row {
    input: usize,
    offset: u64,
    header_record_id: u64,
    record_id: u64,
    time_utc: String,
    event_id: u16,
    pub(super) action: &'static str,
    pub(super) vm_id: String,
    vm_name: String,
    pub(super) computer_sha256: String,
    pub(super) rotation: &'static str,
    clock: &'static str,
}

#[derive(Debug, Serialize)]
pub(super) struct Machine {
    pub(super) vm_id: String,
    pub(super) computer_sha256: String,
    names: Vec<String>,
    /// Compute service machines (Windows Sandbox among them) repeat the
    /// identifier as the name. The channel does not name the product.
    name_is_id: bool,
    pub(super) runs_state: &'static str,
    runs: Vec<Run>,
}

#[derive(Debug, Serialize)]
struct Run {
    begin: Option<usize>,
    end: Option<usize>,
    boundaries: &'static str,
    record_gap: bool,
}

/// A machine named by its own identifier and the rows that record its start.
#[derive(Debug, Serialize)]
pub(in crate::virt) struct Start {
    pub(in crate::virt) vm_id: String,
    pub(in crate::virt) computer_sha256: String,
    pub(in crate::virt) rows: Vec<usize>,
}

struct Seen {
    stamp: log::Stamp,
    event_id: u16,
    action: &'static str,
    vm_id: String,
    vm_name: String,
}

const LOG: log::Channel = log::Channel {
    name: CHANNEL,
    provider: PROVIDER,
    guid: GUID,
};

fn classify(
    root: &Element,
    written: Option<&str>,
    selected: &BTreeSet<&str>,
) -> std::result::Result<Seen, log::Skip> {
    let header = LOG.header(root)?;
    let event = header.event;
    let Some((_, action)) = ACTIONS.iter().find(|a| a.0 == event) else {
        return Err(("other_event", Some(event)));
    };
    let stamp = header.stamp(written)?;
    let data = log::unique(root, "UserData")
        .filter(|e| e.attributes.is_empty() && e.children.len() == 1)
        .and_then(|e| log::unique(e, "VmlEventLog"))
        .filter(|e| e.attributes.len() == 1 && e.attribute("xmlns") == Some(DATA_NS))
        .ok_or(log::GAP)?;
    // Exactly two fields: anything else is a layout nobody measured.
    if data.children.len() != 2 {
        return Err(log::GAP);
    }
    let field = |name| {
        log::unique(data, name)
            .and_then(log::scalar)
            .ok_or(log::GAP)
    };
    let (vm_name, vm_id) = (field("VmName")?, field("VmId")?);
    if !profile::guid(vm_id) || vm_name.chars().count() > 256 {
        return Err(("machine_id_invalid", None));
    }
    if !selected.contains(action) {
        return Err(("outside_scope", None));
    }
    Ok(Seen {
        stamp,
        event_id: event,
        action,
        vm_id: vm_id.to_ascii_uppercase(),
        vm_name: vm_name.to_owned(),
    })
}

fn same(a: &Row, b: &Row) -> bool {
    a.time_utc == b.time_utc
        && a.event_id == b.event_id
        && a.vm_id == b.vm_id
        && a.vm_name == b.vm_name
}

pub(in crate::virt) fn read(files: &[(&str, &str)], scope: Source) -> Result<Report> {
    let names = ACTIONS.map(|a| a.1);
    let (scope_version, selected) = lab::scope(&scope, SCOPE, &names)?;
    let whole = ["start", "restore"]
        .iter()
        .chain(&ENDS)
        .all(|a| selected.contains(a));
    ensure(
        (1..=4).contains(&files.len()),
        "1 to 4 EVTX copies of the Worker log are required",
    )?;
    let mut inputs = Vec::<Input>::new();
    let mut rows = Vec::<Row>::new();
    // Every record identifier read, also of events left out of the rows.
    let mut present = BTreeSet::<(String, u64)>::new();
    for (index, (path, pin)) in files.iter().enumerate() {
        let mut computers = BTreeSet::new();
        let copy = log::copy(
            (path, pin),
            rows.len(),
            |root, written| classify(root, written, &selected),
            |offset, header_record_id, s| {
                computers.insert(s.stamp.computer_sha256.clone());
                rows.push(Row {
                    input: index + 1,
                    offset,
                    header_record_id,
                    record_id: s.stamp.record_id,
                    time_utc: s.stamp.time_utc,
                    event_id: s.event_id,
                    action: s.action,
                    vm_id: s.vm_id,
                    vm_name: s.vm_name,
                    computer_sha256: s.stamp.computer_sha256,
                    rotation: "single",
                    clock: "no_earlier",
                });
            },
        )?;
        ensure(
            !inputs.iter().any(|i| i.sha256 == copy.sha256),
            "The same EVTX copy given twice",
        )?;
        for computer in computers {
            present.extend(copy.ids.iter().map(|id| (computer.clone(), *id)));
        }
        inputs.push(Input {
            path: copy.path,
            sha256: copy.sha256,
            header_dirty: copy.header_dirty,
            records: copy.records,
            first_record_id: copy.ids.first().copied(),
            last_record_id: copy.ids.last().copied(),
            renumbered: copy.renumbered,
            skipped: copy.skipped,
            other_worker_events: copy.other,
        });
    }
    let states = log::rotation(
        rows.iter()
            .map(|r| (r.computer_sha256.clone(), r.record_id)),
        |a, b| same(&rows[a], &rows[b]),
    );
    for (row, state) in rows.iter_mut().zip(states) {
        row.rotation = state;
    }
    // Record order is the order of writing; a step back is a clock change.
    let mut order = (0..rows.len()).collect::<Vec<_>>();
    order.sort_by(|a, b| {
        let key = |i: usize| (&rows[i].computer_sha256, rows[i].record_id);
        key(*a).cmp(&key(*b))
    });
    for pair in order.windows(2) {
        let (a, b) = (&rows[pair[0]], &rows[pair[1]]);
        if a.computer_sha256 == b.computer_sha256
            && a.record_id < b.record_id
            && b.time_utc < a.time_utc
        {
            rows[pair[1]].clock = "earlier_than_previous_record";
        }
    }
    let machines = machines(&rows, &present, whole);
    Ok(Report {
        schema: "difiro.virt-worker/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: if rows
            .iter()
            .any(|r| r.rotation != "record_conflict" && matches!(r.action, "start" | "restore"))
        {
            "host_start_recorded"
        } else {
            "not_established"
        },
        checkpoints: "not_recorded_in_channel",
        scope,
        scope_version,
        inputs,
        rows,
        machines,
    })
}

fn machines(rows: &[Row], present: &BTreeSet<(String, u64)>, whole: bool) -> Vec<Machine> {
    let mut groups = BTreeMap::<(&str, &str), Vec<usize>>::new();
    for (i, r) in rows.iter().enumerate() {
        groups
            .entry((&r.computer_sha256, &r.vm_id))
            .or_default()
            .push(i);
    }
    groups
        .into_iter()
        .map(|((computer, id), all)| {
            let names = all
                .iter()
                .map(|i| rows[*i].vm_name.clone())
                .collect::<BTreeSet<_>>();
            let conflict = all.iter().any(|i| rows[*i].rotation == "record_conflict");
            let mut order = all
                .into_iter()
                .filter(|i| matches!(rows[*i].rotation, "single" | "retained"))
                .collect::<Vec<_>>();
            order.sort_by_key(|i| rows[*i].record_id);
            let (runs_state, runs) = if conflict {
                ("record_conflict", vec![])
            } else if !whole {
                ("boundaries_outside_scope", vec![])
            } else {
                ("read", runs(rows, &order, computer, present))
            };
            Machine {
                vm_id: id.to_owned(),
                computer_sha256: computer.to_owned(),
                name_is_id: names.iter().all(|n| n.eq_ignore_ascii_case(id)),
                names: names.into_iter().collect(),
                runs_state,
                runs,
            }
        })
        .collect()
}

fn runs(
    rows: &[Row],
    order: &[usize],
    computer: &str,
    present: &BTreeSet<(String, u64)>,
) -> Vec<Run> {
    let mut pairs = Vec::<(Option<usize>, Option<usize>)>::new();
    let mut open = None;
    for i in order.iter().copied() {
        match rows[i].action {
            "start" | "restore" => {
                if open.is_some() {
                    pairs.push((open, None));
                }
                open = Some(i);
            }
            end if ENDS.contains(&end) => pairs.push((open.take(), Some(i))),
            _ => {}
        }
    }
    if open.is_some() {
        pairs.push((open, None));
    }
    pairs
        .into_iter()
        .map(|(begin, end)| Run {
            begin: begin.map(|i| i + 1),
            end: end.map(|i| i + 1),
            boundaries: match (begin, end) {
                (Some(a), Some(b)) if rows[b].time_utc < rows[a].time_utc => "reversed",
                (Some(_), Some(_)) => "both_in_copy",
                (Some(_), None) => "missing_end",
                _ => "missing_begin",
            },
            record_gap: begin.zip(end).is_some_and(|(a, b)| {
                let (a, b) = (rows[a].record_id, rows[b].record_id);
                let key = |id| (computer.to_owned(), id);
                present.range(key(a)..=key(b)).count() as u64 != b - a + 1
            }),
        })
        .collect()
}

/// An event of the running computer: number of the record, time, event,
/// name and identifier of the machine.
pub(crate) type Told = (u64, String, u32, String, String);

/// Runs of every machine in the channel. `present` has the number of each
/// record that was read, also of the events that are not listed here.
pub(crate) fn view(told: Vec<Told>, present: &BTreeSet<u64>) -> Vec<serde_json::Value> {
    let row = |(record, time_utc, event, vm_name, vm_id): Told| {
        let (event_id, action) = *ACTIONS.iter().find(|a| u32::from(a.0) == event)?;
        profile::guid(vm_id.trim_matches(['{', '}'])).then(|| Row {
            input: 0,
            offset: 0,
            header_record_id: record,
            record_id: record,
            time_utc,
            event_id,
            action,
            vm_id: vm_id.trim_matches(['{', '}']).to_ascii_uppercase(),
            vm_name,
            computer_sha256: String::new(),
            rotation: "single",
            clock: "no_earlier",
        })
    };
    let rows = told.into_iter().filter_map(row).collect::<Vec<_>>();
    let present = present.iter().map(|id| (String::new(), *id)).collect();
    let time = |i: Option<usize>| i.map(|i| rows[i - 1].time_utc.as_str());
    machines(&rows, &present, true)
        .iter()
        .map(|m| {
            let runs = m.runs.iter().map(|r| {
                serde_json::json!({
                    "start": time(r.begin),
                    "end": time(r.end),
                    "bounds": r.boundaries,
                    "gap": r.record_gap,
                })
            });
            serde_json::json!({
                "vm_id": m.vm_id,
                "names": m.names,
                "name_is_id": m.name_is_id,
                "runs": runs.collect::<Vec<_>>(),
            })
        })
        .collect()
}

impl Report {
    pub(in crate::virt) fn starts_in_scope(&self) -> bool {
        ["start", "restore"]
            .iter()
            .all(|a| self.scope.tsv.lines().any(|line| line == *a))
    }

    pub(in crate::virt) fn compute_starts(&self) -> Vec<Start> {
        self.machines
            .iter()
            .filter(|m| m.name_is_id)
            .filter_map(|m| {
                let rows = (1..)
                    .zip(&self.rows)
                    .filter(|(_, r)| {
                        r.vm_id == m.vm_id
                            && r.computer_sha256 == m.computer_sha256
                            && r.rotation != "record_conflict"
                            && matches!(r.action, "start" | "restore")
                    })
                    .map(|(i, _)| i)
                    .collect::<Vec<_>>();
                (!rows.is_empty()).then(|| Start {
                    vm_id: m.vm_id.clone(),
                    computer_sha256: m.computer_sha256.clone(),
                    rows,
                })
            })
            .collect()
    }

    pub(in crate::virt) fn summary(&self) -> String {
        let mut s = String::from(
            "Hyper-V Worker-Admin | host records about machines. They do not describe activity inside a machine.\nCheckpoints: this log does not record them. No entry does not mean no checkpoint.\n",
        );
        for (i, f) in self.inputs.iter().enumerate() {
            s.push_str(&format!(
                "Copy {} | records {} | numbers {}–{} | header {}\n",
                i + 1,
                f.records,
                f.first_record_id.unwrap_or(0),
                f.last_record_id.unwrap_or(0),
                if f.header_dirty {
                    "marked as open"
                } else {
                    "closed"
                }
            ));
            if f.renumbered > 0 {
                s.push_str(&format!(
                    "  numbers assigned on export: {} records, numbers from the events below\n",
                    f.renumbered
                ));
            }
            for (reason, n) in &f.skipped {
                s.push_str(&format!("  skipped {reason}: {n}\n"));
            }
            for (event, n) in &f.other_worker_events {
                s.push_str(&format!("  other Worker event {event}: {n}\n"));
            }
        }
        for (i, r) in self.rows.iter().enumerate() {
            s.push_str(&format!(
                "{} | copy {} | record {} | {} | {} {} | {} | {} | {}{}\n",
                i + 1,
                r.input,
                r.record_id,
                r.time_utc,
                r.event_id,
                r.action,
                r.vm_id,
                r.vm_name,
                r.rotation,
                if r.clock == "no_earlier" {
                    ""
                } else {
                    " | clock moved back"
                }
            ));
        }
        for m in &self.machines {
            s.push_str(&format!(
                "Machine {} | {}{} | {}\n",
                m.vm_id,
                m.names.join(", "),
                if m.name_is_id {
                    " | name equals ID: Windows Sandbox, among others, is recorded this way, the log does not name the product"
                } else {
                    ""
                },
                m.runs_state
            ));
            for r in &m.runs {
                let side = |v: Option<usize>| v.map_or("none".to_owned(), |n| n.to_string());
                s.push_str(&format!(
                    "  run: start {} | end {} | {}{}\n",
                    side(r.begin),
                    side(r.end),
                    r.boundaries,
                    if r.record_gap {
                        " | gap in record numbers"
                    } else {
                        ""
                    }
                ));
            }
        }
        if self.rows.is_empty() {
            s.push_str("No events in scope.\n");
        }
        s
    }
}

#[cfg(test)]
pub(in crate::virt) mod tests;
