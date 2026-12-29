//! NET-21. Offline comparison within one sealed, synthetic input only.
use super::{ProcessSample, Record};
use crate::{
    Error, Plan, Result, ensure, hash,
    ip_live::SIZE,
    ip_pair,
    modules::{Descriptor, Inspection, Module, object},
};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

pub const PROFILE: &str = "ip-owner-sample-v1";
pub(crate) struct Owner;

impl Module for Owner {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Network and processes · PID and time comparison on a sample",
            format: "IP_HELPER_FRAME_DFPL0003",
            structure: "ip_owner_v1",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }
    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.size
                .checked_sub(SIZE)
                .is_some_and(|n| ProcessSample::Creation.valid_size(n))
                && p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name),
            "An IP frame and a DFPL0003 list with name and SHA-256, without REGF fields, are required",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.unwrap_or_default();
        ensure(
            raw.len() == p.size,
            "IP and process sample size does not match",
        )?;
        correlate(raw).map(Box::new).map(Inspection::Owner)
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    table: String,
    #[serde(deserialize_with = "object")]
    network: ip_pair::Frame,
    processes_sha256: String,
    #[serde(deserialize_with = "object")]
    processes: super::Snapshot,
    comparisons: Vec<Row>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Row(#[serde(deserialize_with = "object")] Comparison);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Comparison {
    #[serde(deserialize_with = "object")]
    entry: ip_pair::Entry,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    process_offset: Option<usize>,
    outcome: Outcome,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    NoPid,
    NoProcess,
    MissingTime,
    TimeConflict,
    Overlap,
    Candidate,
}

impl Outcome {
    fn label(&self) -> &'static str {
        match self {
            Self::NoPid => "No PID in the table",
            Self::NoProcess => "Process not in the sample",
            Self::MissingTime => "No time · link not determined",
            Self::TimeConflict => {
                "Time conflict · process created after the network measurement. Possible PID reuse"
            }
            Self::Overlap => "Creation within the measurement interval · order not determined",
            Self::Candidate => "Candidate · process created before the measurement",
        }
    }
}

fn correlate(raw: &[u8]) -> Result<Snapshot> {
    let (ip, processes) = raw
        .split_at_checked(SIZE)
        .ok_or_else(|| Error::Invalid("Incomplete IP frame".into()))?;
    let (table, name) = ip_pair::identify(ip)?;
    let (network, entries) = ip_pair::read(table, ip, 0)?;
    let processes_sha256 = hash(processes);
    let mut processes = super::parse(processes, ProcessSample::Creation)?;
    for Record(p) in &mut processes.records {
        p.offset += SIZE;
    }
    let ticks = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap());
    let start = ticks(&ip[SIZE - 16..SIZE - 8]);
    let end = ticks(&ip[SIZE - 8..]);
    let mut comparisons = Vec::with_capacity(entries.len());
    for entry in entries {
        let process = processes
            .records
            .iter()
            .find(|Record(p)| Some(p.pid) == entry.pid);
        let created = process
            .and_then(|Record(p)| p.timing.as_ref())
            .and_then(|t| t.creation_filetime.as_deref())
            .map(str::parse::<u64>)
            .transpose()
            .map_err(|_| Error::Invalid("Invalid process time".into()))?;
        let outcome = match (entry.pid, process, created) {
            (None, _, _) => Outcome::NoPid,
            (_, None, _) => Outcome::NoProcess,
            (_, _, None) => Outcome::MissingTime,
            (_, _, Some(t)) if t > end => Outcome::TimeConflict,
            (_, _, Some(t)) if t < start => Outcome::Candidate,
            _ => Outcome::Overlap,
        };
        comparisons.push(Row(Comparison {
            entry,
            process_offset: process.map(|Record(p)| p.offset),
            outcome,
        }));
    }
    Ok(Snapshot {
        schema: "difiro.ip_owner/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        table: name.into(),
        network,
        processes_sha256,
        processes,
        comparisons,
    })
}

impl Snapshot {
    pub(crate) fn swap_scopes(&mut self) {
        for Row(c) in &mut self.comparisons {
            c.entry.swap_scopes();
        }
    }
    pub(crate) fn summary(&self) -> String {
        let mut s = format!(
            "{} · network entries {} · processes {}\n{}\nA PID match does not confirm process identity. A shared host and clock are assumed in the sample.",
            self.table,
            self.comparisons.len(),
            self.processes.records.len(),
            self.network.interval.summary()
        );
        for Row(c) in &self.comparisons {
            write!(s, "\n{} · {}", c.entry.label(), c.outcome.label()).unwrap();
            if let Some(Record(p)) = self
                .processes
                .records
                .iter()
                .find(|Record(p)| Some(p.offset) == c.process_offset)
            {
                write!(
                    s,
                    " · PID record at byte {} · {} · {}",
                    p.offset,
                    p.image,
                    p.timing.as_ref().unwrap().creation()
                )
                .unwrap();
            }
        }
        s
    }
    pub(crate) fn html(&self) -> String {
        format!(
            "<p>source.bin · IP frame from byte 0, time from 4152. DFPL0003 from 4168. Positions from the start of the file. The # sign marks an IPv6 range.</p><pre>{}</pre><p>IP frame SHA-256 <code>{}</code><br>Process list SHA-256 <code>{}</code></p>{}",
            crate::report::escape(&self.summary()),
            self.network.sha256,
            self.processes_sha256,
            self.processes.html()
        )
    }
}

#[test]
fn rejects_partial_inputs_and_extra_bytes() {
    let mut raw = vec![0; SIZE];
    raw[..8].copy_from_slice(b"DFT4L001");
    for (chunk, n) in raw[8..32]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([0u32, 122, 4, 4, 0, 4])
    {
        chunk.copy_from_slice(&n.to_le_bytes());
    }
    raw.extend(b"DFPL0003");
    raw.extend(1u32.to_le_bytes());
    raw.extend(7u32.to_le_bytes());
    raw.extend(0u32.to_le_bytes());
    raw.push(b'X');
    raw.extend([0; 143]);
    assert!(correlate(&raw).unwrap().comparisons.is_empty());
    for i in 0..raw.len() {
        assert!(correlate(&raw[..i]).is_err());
    }
    raw.push(0);
    assert!(correlate(&raw).is_err());
}
