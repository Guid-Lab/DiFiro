//! PROC-12. Reconcile two controlled child lifetimes with two filtered Windows lists.
use super::Stamp;
use crate::{
    Plan, Result, ensure,
    modules::{Descriptor, Inspection, Module},
};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "process-reference-sample-v1";
const HEADER: usize = 68;
const MAX: usize = 4096;
pub(crate) struct Reference;

impl Module for Reference {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Lab processes · comparison with tasklist",
            format: "DFPX0001",
            structure: "process_reference_v1",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }
    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            (HEADER + 2..=HEADER + 2 * MAX).contains(&p.size)
                && p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name),
            "A DFPX0001 sample with name and SHA-256, without REGF fields, is required",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.unwrap_or_default();
        ensure(raw.len() == p.size, "Wrong length of the lists")?;
        parse(raw).map(Box::new).map(Inspection::Reference)
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    stable_pid: u32,
    exiting_pid: u32,
    exit_code: u32,
    #[serde(deserialize_with = "crate::modules::object")]
    before: List,
    exit_observed: Stamp,
    #[serde(deserialize_with = "crate::modules::object")]
    after: List,
    consistent: bool,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct List {
    start: Stamp,
    end: Stamp,
    offset: usize,
    size: usize,
    sha256: String,
    pids: Vec<u32>,
}

// Only the five quoted fields produced in the lab. Session and memory
// may contain OEM bytes and commas. Never turn those into PID separators.
fn list(csv: &[u8], offset: usize, start: u64, end: u64) -> Result<List> {
    let bad = || crate::Error::Invalid("Invalid tasklist listing in DFPX0001".into());
    let mut pids = Vec::new();
    let rows = csv.strip_suffix(b"\n").ok_or_else(bad)?;
    for line in rows.split(|&v| v == b'\n') {
        let line = line.strip_suffix(b"\r").ok_or_else(bad)?;
        let mut fields = line.split(|&v| v == b'"');
        let mut next = || fields.next().ok_or_else(bad);
        ensure(
            next()?.is_empty() && next()? == b"dflab69.exe",
            "Unknown process image",
        )?;
        let mut pid = 0;
        for i in 1..5 {
            ensure(next()? == b",", "Invalid tasklist separator")?;
            let data = next()?;
            ensure(
                !data.iter().any(u8::is_ascii_control),
                "Control character in a field",
            )?;
            if i == 1 {
                pid = std::str::from_utf8(data)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .ok_or_else(bad)?;
                ensure(
                    pid != 0 && pid.to_string().as_bytes() == data && !pids.contains(&pid),
                    "Inconsistent tasklist PID",
                )?;
            } else if i == 3 {
                ensure(
                    !data.is_empty() && data.iter().all(u8::is_ascii_digit),
                    "Invalid session number",
                )?;
            } else if i == 4 {
                ensure(!data.is_empty(), "Empty last field")?;
            }
        }
        ensure(
            next()?.is_empty() && fields.next().is_none() && pids.len() < 16,
            "Excess tasklist data",
        )?;
        pids.push(pid);
    }
    Ok(List {
        start: Stamp::new(start)?,
        end: Stamp::new(end)?,
        offset,
        size: csv.len(),
        sha256: crate::hash(csv),
        pids,
    })
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        raw.len() >= HEADER && raw.starts_with(b"DFPX0001"),
        "Invalid DFPX0001 header",
    )?;
    let word = |i: usize| u32::from_le_bytes(raw[i..i + 4].try_into().unwrap());
    let tick = |i: usize| u64::from_le_bytes(raw[i..i + 8].try_into().unwrap());
    let (stable_pid, exiting_pid, exit_code) = (word(8), word(12), word(16));
    ensure(
        stable_pid != 0 && exiting_pid != 0 && stable_pid != exiting_pid,
        "Two different PIDs are required",
    )?;
    let times = [tick(20), tick(28), tick(36), tick(44), tick(52)];
    ensure(
        times.is_sorted() && times[0] > 0 && times[1] < times[2] && times[2] < times[3],
        "Inconsistent test chronology",
    )?;
    let (a, b) = (word(60) as usize, word(64) as usize);
    ensure(
        (1..=MAX).contains(&a) && (1..=MAX).contains(&b) && raw.len() == HEADER + a + b,
        "Invalid list sizes",
    )?;
    let before = list(&raw[HEADER..HEADER + a], HEADER, times[0], times[1])?;
    let after = list(&raw[HEADER + a..], HEADER + a, times[3], times[4])?;
    let consistent = exit_code == 0
        && before.pids.len() == 2
        && before.pids.contains(&stable_pid)
        && before.pids.contains(&exiting_pid)
        && after.pids == [stable_pid];
    Ok(Snapshot {
        schema: "difiro.process_reference/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        stable_pid,
        exiting_pid,
        exit_code,
        before,
        after,
        exit_observed: Stamp::new(times[2])?,
        consistent,
    })
}

impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        format!(
            "List comparison · dflab69.exe · {}\nPersistent PID {} · exiting PID {} · code {} · {}\ntasklist A {:?} · B {:?}\nOnly two control processes. Clock and origin unconfirmed.",
            if self.consistent {
                "consistent with the test"
            } else {
                "discrepancy"
            },
            self.stable_pid,
            self.exiting_pid,
            self.exit_code,
            self.exit_observed.utc,
            self.before.pids,
            self.after.pids
        )
    }
    pub(crate) fn html(&self) -> String {
        let mut s = format!(
            "<pre>{}</pre><p>DFPX0001 · source.bin · PIDs from bytes 8 and 12, exit code 16, five FILETIME times from 20, lengths from 60. Exit based on a wait on the handle, observed at {} FILETIME. Absence from B alone does not mean the process exited.</p>",
            crate::report::escape(&self.summary()),
            self.exit_observed.filetime
        );
        for (name, row) in [("A", &self.before), ("B", &self.after)] {
            s.push_str(&format!(
                "<p>{name} · {} to {} · byte {} · {} B · SHA-256 <code>{}</code></p>",
                row.start.utc, row.end.utc, row.offset, row.size, row.sha256
            ));
        }
        s
    }
}
