//! SVC-08. Join only within one synthetic packet. Never resolve a PID on the host.
use super::{Record, ServiceSample, Snapshot, number, pages};
use crate::{Error, Result, clock, ensure, hash, modules::object, process_list};
use serde::{Deserialize, Serialize};

const FOOTER: usize = 20;
const LIMIT: usize = 8;
const PROCESS_HEADER: usize = 12;
const PROCESS_WIDTH: usize = 152;
pub(super) const LOCATION: &str = "DFSL0004 + DFPL0003 · source.bin · bytes from zero. Service state +4, PID +12, name +24. The last 20 bytes are the start and end of the service measurement and the service list length. The same host and clock are assumed. A PID may be reused.";

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pair {
    services_sha256: String,
    processes_sha256: String,
    processes_offset: usize,
    start_filetime: String,
    end_filetime: String,
    start_utc: String,
    end_utc: String,
    #[serde(deserialize_with = "object")]
    processes: process_list::Snapshot,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Comparison {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    process_offset: Option<usize>,
    outcome: Outcome,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Excluded,
    Absent,
    UnknownTime,
    Later,
    Overlap,
    Candidate,
}

fn valid_services(size: usize) -> bool {
    pages::valid_size(size, ServiceSample::State.width(), LIMIT)
}

pub(super) fn valid_size(size: usize) -> bool {
    (1..=LIMIT).any(|n| {
        size.checked_sub(FOOTER + PROCESS_HEADER + n * PROCESS_WIDTH)
            .is_some_and(valid_services)
    })
}

pub(super) fn parse_pair(raw: &[u8]) -> Result<Snapshot> {
    let (body, footer) = raw.split_at(
        raw.len()
            .checked_sub(FOOTER)
            .ok_or_else(|| Error::Invalid("Service footer missing".into()))?,
    );
    let start = u64::from_le_bytes(footer[..8].try_into().unwrap());
    let end = u64::from_le_bytes(footer[8..16].try_into().unwrap());
    ensure(start <= end, "Reversed service measurement interval")?;
    let base = number(&footer[16..]) as usize;
    let (services, proc) = body
        .split_at_checked(base)
        .ok_or_else(|| Error::Invalid("Service list outside the sample".into()))?;
    ensure(
        valid_services(base) && proc.len() <= PROCESS_HEADER + PROCESS_WIDTH * LIMIT,
        "List sizes outside the SVC-08 profile",
    )?;
    let mut snapshot = super::parse(services, &ServiceSample::State)?;
    ensure(
        snapshot.records.len() <= LIMIT,
        "Too many services in the pair",
    )?;
    let processes = process_list::embedded_creation(proc, base)?;
    for Record(e) in &mut snapshot.records {
        let mut process_offset = None;
        let outcome = match e.pid {
            Some(pid) if matches!(e.pid_status.as_str(), "reported" | "shared") => {
                match processes.creation_by_pid(pid)? {
                    None => Outcome::Absent,
                    Some((offset, ticks)) => {
                        process_offset = Some(offset);
                        match ticks {
                            None => Outcome::UnknownTime,
                            Some(t) if t < start => Outcome::Candidate,
                            Some(t) if t > end => Outcome::Later,
                            _ => Outcome::Overlap,
                        }
                    }
                }
            }
            _ => Outcome::Excluded,
        };
        e.process = Some(Comparison {
            process_offset,
            outcome,
        });
    }
    snapshot.schema = "difiro.service_list/8".into();
    snapshot.pair = Some(Box::new(Pair {
        services_sha256: hash(services),
        processes_sha256: hash(proc),
        processes_offset: base,
        start_filetime: start.to_string(),
        end_filetime: end.to_string(),
        start_utc: clock::utc(start)?,
        end_utc: clock::utc(end)?,
        processes,
    }));
    Ok(snapshot)
}

impl Pair {
    pub(super) fn describe(&self, c: &Comparison) -> String {
        let label = match c.outcome {
            Outcome::Excluded => "PID excluded from comparison",
            Outcome::Absent => "Process not in the sample",
            Outcome::UnknownTime => "Creation time not determined",
            Outcome::Later => "Time conflict · process was created after the measurement",
            Outcome::Overlap => "Process was created during the measurement · order not determined",
            Outcome::Candidate => "Candidate · process older than the measurement",
        };
        if let Some(offset) = c.process_offset
            && let Some(detail) = self.processes.creation_at(offset)
        {
            return format!("{label} · process from byte {offset} · {detail}");
        }
        label.into()
    }
    pub(super) fn label(&self) -> String {
        format!(
            "Service measurement · {} to {} · processes from byte {} · a matching PID does not confirm identity",
            self.start_utc, self.end_utc, self.processes_offset
        )
    }
    pub(super) fn html(&self) -> String {
        format!(
            "<p>{}</p><p>Services SHA-256 <code>{}</code><br>Processes SHA-256 <code>{}</code></p>{}",
            crate::report::escape(&self.label()),
            self.services_sha256,
            self.processes_sha256,
            self.processes.html()
        )
    }
}

#[test]
fn rejects_partial_pair_and_trailing_data() {
    let mut raw = b"DFSL0004".to_vec();
    for n in [1u32, 0, 0, 0, 1, 32, 4, 1, 88, 0, 0] {
        raw.extend(n.to_le_bytes());
    }
    raw.push(b'A');
    raw.extend([0; 127]);
    let len = raw.len() as u32;
    raw.extend(b"DFPL0003");
    for n in [1u32, 88, 0] {
        raw.extend(n.to_le_bytes());
    }
    raw.push(b'B');
    raw.extend([0; 143]);
    raw.extend([0; 16]);
    raw.extend(len.to_le_bytes());
    let pair = parse_pair(&raw).unwrap();
    assert!(pair.summary().contains("order not determined"));
    for n in 0..raw.len() {
        assert!(parse_pair(&raw[..n]).is_err());
    }
    raw.push(0);
    assert!(parse_pair(&raw).is_err());
}
