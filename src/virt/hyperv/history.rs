//! VIRT-10. Machine files beside the Worker journal of the same machine.
//! The join is the exact machine identifier, never the name. The journal has
//! no checkpoint record, so the time of a checkpoint is only the creation time
//! of its file: another clock and another source. The two are shown side by
//! side and never merged into one order of events.
use super::*;

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    /// Measured: taking, applying or removing a checkpoint leaves no record.
    checkpoint_records: &'static str,
    checkpoint_order: &'static str,
    machines: Vec<Machine>,
    /// Checkpoint files that no given machine lists.
    unplaced_checkpoints: Vec<usize>,
    journal_only: Vec<Journal>,
    files: vmcx::Report,
    journal: worker::Report,
}

#[derive(Debug, Serialize)]
struct Machine {
    vm_id: String,
    config: usize,
    state: &'static str,
    journal: Vec<Journal>,
    checkpoints: Vec<Checkpoint>,
}

/// One computer's records of a machine; all numbers count from one.
#[derive(Debug, Serialize)]
struct Journal {
    machine: usize,
    vm_id: String,
    computer_sha256: String,
    runs_state: &'static str,
    rows: Vec<usize>,
}

#[derive(Debug, Serialize)]
struct Checkpoint {
    id: String,
    /// Absent when the machine lists a checkpoint whose file was not given.
    config: Option<usize>,
    parent_id: Option<String>,
    file_created_utc: Option<String>,
    time_source: &'static str,
}

fn journal(log: &worker::Report) -> Vec<Journal> {
    let rows = |m: &worker::Machine| {
        (1..)
            .zip(&log.rows)
            .filter(|(_, r)| r.vm_id == m.vm_id && r.computer_sha256 == m.computer_sha256)
            .map(|(i, _)| i)
            .collect()
    };
    (1..)
        .zip(&log.machines)
        .map(|(machine, m)| Journal {
            machine,
            vm_id: m.vm_id.clone(),
            computer_sha256: m.computer_sha256.clone(),
            runs_state: m.runs_state,
            rows: rows(m),
        })
        .collect()
}

fn checkpoint(files: &vmcx::Report, id: &str) -> Checkpoint {
    let found = files
        .configs
        .iter()
        .position(|c| c.kind == "checkpoint" && c.id == id);
    let file = found.map(|i| &files.configs[i]);
    let time = file.and_then(|c| c.file_created.as_ref()?.utc.clone());
    Checkpoint {
        id: id.to_owned(),
        config: found.map(|i| i + 1),
        parent_id: file.and_then(|c| c.parent_id.clone()),
        time_source: match time {
            Some(_) => "file_creation_time_of_the_copy",
            None => "not_available",
        },
        file_created_utc: time,
    }
}

pub(in crate::virt) fn read(
    sources: &[(&str, &str)],
    file_scope: Source,
    log_scope: Source,
) -> Result<Report> {
    let (_, values) = lab::scope(&file_scope, vmcx::SCOPE, &["vm", "checkpoint", "disk"])?;
    ensure(
        values.contains("checkpoint"),
        "Machine history requires a checkpoint item in the VMCX scope",
    )?;
    let (logs, machines) = log::split(sources)?;
    let files = vmcx::compare(&machines, file_scope)?;
    let log = worker::read(&logs, log_scope)?;
    let mut journal_only = journal(&log);
    let mut joined = Vec::new();
    for (i, c) in files.configs.iter().enumerate() {
        if c.kind != "vm" {
            continue;
        }
        let (own, rest): (Vec<_>, Vec<_>) = journal_only.into_iter().partition(|j| j.vm_id == c.id);
        journal_only = rest;
        let conflict = own
            .iter()
            .flat_map(|j| &j.rows)
            .any(|&r| log.rows[r - 1].rotation == "record_conflict");
        joined.push(Machine {
            vm_id: c.id.clone(),
            config: i + 1,
            state: match (own.len(), conflict) {
                (0, _) => "no_event_in_copies",
                (_, true) => "record_conflict",
                (1, _) => "events_recorded",
                // The files do not name their computer.
                _ => "events_on_several_computers",
            },
            journal: own,
            checkpoints: c
                .checkpoints
                .iter()
                .map(|p| checkpoint(&files, p))
                .collect(),
        });
    }
    let listed = |id: &str| {
        files
            .configs
            .iter()
            .any(|c| c.checkpoints.iter().any(|p| p == id))
    };
    let unplaced_checkpoints = (1..)
        .zip(&files.configs)
        .filter(|(_, c)| c.kind == "checkpoint" && !listed(&c.id))
        .map(|(i, _)| i)
        .collect();
    Ok(Report {
        schema: "difiro.virt-vm-history/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        checkpoint_records: "not_recorded_in_channel",
        checkpoint_order: "not_derived",
        machines: joined,
        unplaced_checkpoints,
        journal_only,
        files,
        journal: log,
    })
}

fn list(rows: &[usize]) -> String {
    let all = rows.iter().map(usize::to_string).collect::<Vec<_>>();
    all.join(", ")
}

fn describe(state: &str) -> &'static str {
    match state {
        "events_recorded" => "Events of the same machine in the log",
        "no_event_in_copies" => "No events of this machine in these log copies",
        "events_on_several_computers" => {
            "Events from several computers, the files do not identify the right one"
        }
        _ => "Conflicting record copies, not assessed",
    }
}

impl Report {
    pub(in crate::virt) fn summary(&self) -> String {
        let mut s = String::from(
            "Hyper-V · machine and checkpoint files next to the log of the same machine.\nLinked by machine identifier only. The log does not record checkpoints.\nCheckpoint time is the creation time of its file, a different source from the events. Order not determined.\n",
        );
        for m in &self.machines {
            s.push_str(&format!(
                "Machine {} | file {} | {}\n",
                m.vm_id,
                m.config,
                describe(m.state)
            ));
            for j in &m.journal {
                s.push_str(&format!(
                    "  Log | machine {} | rows {} | computer SHA-256 {}\n",
                    j.machine,
                    list(&j.rows),
                    j.computer_sha256
                ));
            }
            for c in &m.checkpoints {
                s.push_str(&format!(
                    "  Checkpoint {} | file {} | predecessor {} | {}\n",
                    c.id,
                    c.config.map_or("none".to_owned(), |i| i.to_string()),
                    c.parent_id.as_deref().unwrap_or("none"),
                    match &c.file_created_utc {
                        Some(t) => format!("copy file created {t}"),
                        None => "time unavailable".to_owned(),
                    }
                ));
            }
        }
        if !self.unplaced_checkpoints.is_empty() {
            s.push_str(&format!(
                "Checkpoints not in the lists of the given machines: files {}\n",
                list(&self.unplaced_checkpoints)
            ));
        }
        for j in &self.journal_only {
            s.push_str(&format!(
                "Machine only in the log: {} | rows {}\n",
                j.vm_id,
                list(&j.rows)
            ));
        }
        s.push('\n');
        s.push_str(&self.files.summary());
        s.push('\n');
        s.push_str(&self.journal.summary());
        s
    }
}

#[cfg(test)]
mod tests;
