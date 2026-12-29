//! PROC-09. Two synthetic sets of per-process counts, never a live probe.
use super::{Field, Stamp};
use crate::{
    Plan, Result, ensure,
    modules::{Descriptor, Inspection, Module, object},
};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "process-counts-sample-v1";
const SIZE: usize = 84;
pub(crate) struct Counts;

impl Module for Counts {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Process · threads and handles at two moments",
            format: "DFPC0001",
            structure: "process_counts_v1",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }
    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.size == SIZE
                && p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name),
            "A DFPC0001 sample (84 B) with name and SHA-256, without REGF fields, is required",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse(bytes.unwrap_or_default())
            .map(Box::new)
            .map(Inspection::Counts)
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    pid: u32,
    #[serde(deserialize_with = "object")]
    first: Reading,
    #[serde(deserialize_with = "object")]
    second: Reading,
    identity: Identity,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    threads_delta: Option<i64>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    handles_delta: Option<i64>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reading {
    offset: usize,
    observed: Stamp,
    creation: Field<Stamp>,
    threads: Field<u32>,
    handles: Field<u32>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Identity {
    EqualTime,
    PossibleReuse,
    MissingTime,
}

impl Reading {
    fn decode(raw: &[u8], offset: usize) -> Result<Self> {
        let ticks = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap());
        let count = |b: &[u8]| Ok(u32::from_le_bytes(b.try_into().unwrap()));
        let observed = ticks(&raw[0..8]);
        Ok(Self {
            offset,
            observed: Stamp::new(observed)?,
            creation: Field::decode(Some(&raw[8..20]), |b| {
                ensure(
                    ticks(b) <= observed,
                    "Creation after the DFPC0001 measurement",
                )?;
                Stamp::new(ticks(b))
            })?,
            threads: Field::decode(Some(&raw[20..28]), count)?,
            handles: Field::decode(Some(&raw[28..36]), count)?,
        })
    }

    fn line(&self, label: &str) -> String {
        format!(
            "{label} · byte {} · {} · FILETIME {}\nCreated · {}\nThreads · {} · Handles · {}",
            self.offset,
            self.observed.utc,
            self.observed.filetime,
            self.creation
                .label(|t| format!("{} · FILETIME {}", t.utc, t.filetime)),
            self.threads.label(u32::to_string),
            self.handles.label(u32::to_string)
        )
    }
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        raw.len() == SIZE && raw.starts_with(b"DFPC0001"),
        "Invalid DFPC0001 frame",
    )?;
    let pid = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    let first = Reading::decode(&raw[12..48], 12)?;
    let second = Reading::decode(&raw[48..], 48)?;
    ensure(
        u64::from_le_bytes(raw[12..20].try_into().unwrap())
            < u64::from_le_bytes(raw[48..56].try_into().unwrap()),
        "Two increasing DFPC0001 moments are required",
    )?;
    let identity = match (&first.creation, &second.creation) {
        (Field::Read { value: a }, Field::Read { value: b }) if a == b => Identity::EqualTime,
        (Field::Read { .. }, Field::Read { .. }) => Identity::PossibleReuse,
        _ => Identity::MissingTime,
    };
    let delta = |a: &Field<u32>, b: &Field<u32>| match (&identity, a, b) {
        (Identity::EqualTime, Field::Read { value: x }, Field::Read { value: y }) => {
            Some(i64::from(*y) - i64::from(*x))
        }
        _ => None,
    };
    Ok(Snapshot {
        schema: "difiro.process_counts/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        pid,
        threads_delta: delta(&first.threads, &second.threads),
        handles_delta: delta(&first.handles, &second.handles),
        first,
        second,
        identity,
    })
}

impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        let reason = match self.identity {
            Identity::EqualTime => "Matching creation times · continuity unconfirmed",
            Identity::PossibleReuse => "Different creation times · possible PID reuse",
            Identity::MissingTime => "No creation time · identity not determined",
        };
        let change = |d: Option<i64>| match d {
            Some(0) => "0 (no change)".into(),
            Some(v) => format!("{v:+}"),
            None => "no comparison".into(),
        };
        format!(
            "Process counters · PID {} · unconfirmed sample\n{}\n{}\n{reason}\nDifference B − A · threads {} · handles {}",
            self.pid,
            self.first.line("A"),
            self.second.line("B"),
            change(self.threads_delta),
            change(self.handles_delta)
        )
    }

    pub(crate) fn html(&self) -> String {
        format!(
            "<strong>{}</strong><p>DFPC0001 · source.bin · PID at byte 8. From the start of each measurement: time +0, creation +8, threads +20, handles +28. Each field after the time starts with a Win32 code (4 B). Nominal moments, with no guarantee of simultaneity and no clock confirmation.</p>",
            crate::report::escape(&self.summary()).replace('\n', "<br>")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_frame_only() {
        let mut raw = [0; SIZE + 1];
        raw[..8].copy_from_slice(b"DFPC0001");
        raw[48] = 1;
        for n in 0..=raw.len() {
            assert_eq!(parse(&raw[..n]).is_ok(), n == SIZE);
        }
    }
}
