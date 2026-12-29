//! PROC-11. Independent memory counters in bytes from a synthetic observation.
use super::Stamp;
use crate::{
    Plan, Result, ensure,
    modules::{Descriptor, Inspection, Module},
};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "process-memory-sample-v1";
const SIZE: usize = 44;
pub(crate) struct Memory;

impl Module for Memory {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Process · working memory and virtual space",
            format: "DFPM0001",
            structure: "process_memory_v1",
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
            "A DFPM0001 sample (44 B) with name and SHA-256, without REGF fields, is required",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse(bytes.unwrap_or_default())
            .map(Box::new)
            .map(Inspection::Memory)
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    pid: u32,
    observed: Stamp,
    working_set: Counter,
    virtual_size: Counter,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Counter {
    Read { bytes: String },
    Error { win32: u32 },
}

impl Counter {
    fn decode(win32: u32, bytes: u64) -> Result<Self> {
        if win32 == 0 {
            Ok(Self::Read {
                bytes: bytes.to_string(),
            })
        } else {
            ensure(bytes == 0, "Nonzero byte count despite a DFPM0001 error")?;
            Ok(Self::Error { win32 })
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Read { bytes } => format!("{bytes} B"),
            Self::Error { win32 } => format!("Win32 error {win32} · no read"),
        }
    }
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        raw.len() == SIZE && raw.starts_with(b"DFPM0001"),
        "Invalid DFPM0001 frame",
    )?;
    let word = |i: usize| u32::from_le_bytes(raw[i..i + 4].try_into().unwrap());
    let wide = |i: usize| u64::from_le_bytes(raw[i..i + 8].try_into().unwrap());
    Ok(Snapshot {
        schema: "difiro.process_memory/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        pid: word(8),
        observed: Stamp::new(wide(12))?,
        working_set: Counter::decode(word(20), wide(24))?,
        virtual_size: Counter::decode(word(32), wide(36))?,
    })
}

impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        format!(
            "Process memory · PID {} · unconfirmed sample\nMeasurement · {} · FILETIME {}\nWorking set · {}\nVirtual space · {}",
            self.pid,
            self.observed.utc,
            self.observed.filetime,
            self.working_set.label(),
            self.virtual_size.label()
        )
    }

    pub(crate) fn html(&self) -> String {
        format!(
            "<strong>{}</strong><p>The working set covers pages present in RAM. The size of used address space does not indicate RAM or disk use. These values are not added together. Clock unconfirmed.</p><p>DFPM0001 · source.bin · zero-based byte positions. PID 8, measurement 12, working set code and size 20 and 24, virtual space code and size 32 and 36.</p>",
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
        raw[..8].copy_from_slice(b"DFPM0001");
        for n in 0..=raw.len() {
            assert_eq!(parse(&raw[..n]).is_ok(), n == SIZE);
        }
    }
}
