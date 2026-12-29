//! PROC-10. One synthetic process timing result. Durations are not dates.
use super::Stamp;
use crate::{
    Plan, Result, ensure,
    modules::{Descriptor, Inspection, Module, object},
};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "process-cpu-sample-v1";
const SIZE: usize = 48;
pub(crate) struct Cpu;

impl Module for Cpu {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Process · user and kernel CPU time",
            format: "DFPT0001",
            structure: "process_cpu_v1",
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
            "A DFPT0001 sample (48 B) with name and SHA-256, without REGF fields, is required",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse(bytes.unwrap_or_default())
            .map(Box::new)
            .map(Inspection::Cpu)
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    pid: u32,
    observed: Stamp,
    times: Times,
}

// A single call either returned all three values or none.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Times {
    Error {
        win32: u32,
    },
    Read {
        creation: Stamp,
        #[serde(deserialize_with = "object")]
        kernel: Duration,
        #[serde(deserialize_with = "object")]
        user: Duration,
    },
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Duration {
    ticks_100ns: String,
    seconds: String,
}

impl Duration {
    fn new(ticks: u64) -> Self {
        const SECOND: u64 = 10_000_000;
        Self {
            ticks_100ns: ticks.to_string(),
            seconds: format!("{}.{:07}", ticks / SECOND, ticks % SECOND),
        }
    }

    fn label(&self) -> String {
        format!("{} s ({} × 100 ns)", self.seconds, self.ticks_100ns)
    }
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        raw.len() == SIZE && raw.starts_with(b"DFPT0001"),
        "Invalid DFPT0001 frame",
    )?;
    let word = |i: usize| u32::from_le_bytes(raw[i..i + 4].try_into().unwrap());
    let ticks = |i: usize| u64::from_le_bytes(raw[i..i + 8].try_into().unwrap());
    let observed = Stamp::new(ticks(12))?;
    let times = match word(20) {
        0 => {
            ensure(
                ticks(24) <= ticks(12),
                "Creation after the DFPT0001 measurement",
            )?;
            Times::Read {
                creation: Stamp::new(ticks(24))?,
                kernel: Duration::new(ticks(32)),
                user: Duration::new(ticks(40)),
            }
        }
        win32 => {
            ensure(
                raw[24..].iter().all(|&b| b == 0),
                "Data despite a DFPT0001 error",
            )?;
            Times::Error { win32 }
        }
    };
    Ok(Snapshot {
        schema: "difiro.process_cpu/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        pid: word(8),
        observed,
        times,
    })
}

impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        let detail = match &self.times {
            Times::Error { win32 } => {
                format!("Win32 error {win32} · no creation time or CPU times")
            }
            Times::Read {
                creation,
                kernel,
                user,
            } => format!(
                "Created · {} · FILETIME {}\nUser · {}\nKernel · {}",
                creation.utc,
                creation.filetime,
                user.label(),
                kernel.label()
            ),
        };
        format!(
            "Process CPU times · PID {} · unconfirmed sample\nMeasurement · {} · FILETIME {}\n{detail}",
            self.pid, self.observed.utc, self.observed.filetime
        )
    }

    pub(crate) fn html(&self) -> String {
        format!(
            "<strong>{}</strong><p>DFPT0001 · source.bin · zero-based byte positions. PID 8, measurement 12, Win32 code 20, creation 24, kernel 32, user 40. Each CPU time covers all threads in the given mode. It may exceed the time since the process started. Clock unconfirmed.</p>",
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
        raw[..8].copy_from_slice(b"DFPT0001");
        for n in 0..=raw.len() {
            assert_eq!(parse(&raw[..n]).is_ok(), n == SIZE);
        }
    }
}
