//! PROC-04. Replay synthetic First/Next responses, without querying the host.
use super::{Entry, MAX_ROWS, Record, Snapshot, WIDTH, image_name, parent_status};
use crate::modules::{Descriptor, Inspection, Module};
use crate::{Error, Plan, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(crate) const SNAPSHOT: &str = "process-snapshot-sample-v1";
pub(super) const LOCATION: &str = "DFPS0001 · source.bin · zero-based bytes, PID at the start of the record, 4 B response code before the PID";
const STEP: usize = 4 + WIDTH;
const NO_MORE_FILES: u32 = 18;
const OPERATION_ABORTED: u32 = 995;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Enumeration {
    state: State,
    retained: usize,
    terminal_offset: usize,
    win32: u32,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    NoEntries,
    Exhausted,
    Incomplete,
    Interrupted,
}

impl Enumeration {
    pub(super) fn label(&self) -> String {
        let status = match self.state {
            State::NoEntries => "No entries in the sample",
            State::Exhausted => "End of list in the sample",
            State::Incomplete => "Incomplete read",
            State::Interrupted => "Read interrupted",
        };
        let call = if self.retained == 0 { "First" } else { "Next" };
        format!(
            "{status} · {} kept · {call} · Win32 {} · byte {}",
            self.retained, self.win32, self.terminal_offset
        )
    }
}

pub(crate) struct SnapshotSample;

impl Module for SnapshotSample {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: SNAPSHOT,
            name: "Processes · read sequence of a synthetic snapshot",
            format: "DFPS0001",
            structure: "process_snapshot_v1",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }

    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name)
                && valid_size(p.size),
            "Wrong plan for the process snapshot sample",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.ok_or_else(|| Error::Invalid("No snapshot sample".into()))?;
        ensure(raw.len() == p.size, "Snapshot size does not match")?;
        parse(raw).map(Inspection::Processes)
    }
}

fn valid_size(size: usize) -> bool {
    (12..=12 + MAX_ROWS * STEP).contains(&size) && (size - 12).is_multiple_of(STEP)
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().unwrap())
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        valid_size(raw.len()) && raw.starts_with(b"DFPS0001"),
        "Invalid snapshot frame",
    )?;
    let mut offset = 8;
    let mut parents = BTreeMap::new();
    let mut records = Vec::new();
    // Exactly one terminal response is required. A failed call carries no stale row.
    let win32 = loop {
        let code = word(&raw[offset..]);
        if code != 0 {
            ensure(
                offset + 4 == raw.len(),
                "Data after the end of the snapshot",
            )?;
            break code;
        }
        let row = raw
            .get(offset + 4..offset + STEP)
            .ok_or_else(|| Error::Invalid("No snapshot end".into()))?;
        let pid = word(row);
        let parent_pid = word(&row[4..]);
        ensure(
            parents.insert(pid, parent_pid).is_none(),
            "Repeated PID in the snapshot",
        )?;
        records.push(Record(Entry {
            offset: offset + 4,
            pid,
            parent_pid,
            image: image_name(&row[8..])?,
            parent_status: String::new(),
            timing: None,
        }));
        offset += STEP;
    };
    for Record(row) in &mut records {
        row.parent_status = parent_status(row.pid, &parents).into();
    }
    let state = match win32 {
        NO_MORE_FILES if records.is_empty() => State::NoEntries,
        NO_MORE_FILES => State::Exhausted,
        OPERATION_ABORTED => State::Interrupted,
        _ => State::Incomplete,
    };
    Ok(Snapshot {
        schema: "difiro.process_snapshot/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        enumeration: Some(Enumeration {
            state,
            retained: records.len(),
            terminal_offset: offset,
            win32,
        }),
        records,
    })
}

#[test]
fn three_then_failure_never_looks_like_end_of_list() {
    let mut raw = b"DFPS0001".to_vec();
    for pid in [88, 4, 90] {
        let mut step = [0; STEP];
        step[4] = pid;
        step[12] = b'A';
        raw.extend(step);
    }
    raw.extend(5u32.to_le_bytes());
    for end in 0..raw.len() {
        assert!(parse(&raw[..end]).is_err());
    }
    let snap = parse(&raw).unwrap();
    assert_eq!(
        snap.records.iter().map(|r| r.0.pid).collect::<Vec<_>>(),
        [88, 4, 90]
    );
    assert!(
        snap.summary()
            .contains("Incomplete read · 3 kept · Next · Win32 5 · byte 428")
    );
    assert_eq!(snap.enumeration.unwrap().state, State::Incomplete);
}
