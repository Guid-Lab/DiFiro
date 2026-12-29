//! PROC-03. A sealed synthetic observation, including the prefix saved on stop.
pub mod counts;
pub mod cpu;
pub mod memory;
pub mod reference;
use crate::modules::{Descriptor, Inspection, Module};
use crate::{Error, Plan, Result, ensure};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "process-observation-sample-v1";
const LENGTHS: [usize; 3] = [40, 172, 184];

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    source: String,
    ordinal: u32,
    pid: u32,
    started: Stamp,
    ended: Stamp,
    attempted: u32,
    bytes_read: usize,
    interrupted: bool,
    image: Field<String>,
    creation: Field<Stamp>,
}

#[derive(Debug, Serialize, PartialEq)]
struct Stamp {
    filetime: String,
    utc: String,
}

impl<'de> Deserialize<'de> for Stamp {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Named {
            filetime: String,
            utc: String,
        }
        let Named { filetime, utc } = crate::modules::object(d)?;
        Ok(Self { filetime, utc })
    }
}

impl Stamp {
    fn new(raw: u64) -> Result<Self> {
        Ok(Self {
            filetime: raw.to_string(),
            utc: crate::clock::utc(raw)?,
        })
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Field<T> {
    NotAttempted {},
    Error { win32: u32 },
    Read { value: T },
}

impl<T> Field<T> {
    fn decode(slot: Option<&[u8]>, parse: impl FnOnce(&[u8]) -> Result<T>) -> Result<Self> {
        let Some(slot) = slot else {
            return Ok(Self::NotAttempted {});
        };
        let (code, data) = slot.split_at(4);
        let win32 = u32::from_le_bytes(code.try_into().unwrap());
        if win32 == 0 {
            Ok(Self::Read {
                value: parse(data)?,
            })
        } else {
            ensure(
                data.iter().all(|&b| b == 0),
                "Value in a field with a read error",
            )?;
            Ok(Self::Error { win32 })
        }
    }

    fn label(&self, render: impl FnOnce(&T) -> String) -> String {
        match self {
            Self::NotAttempted {} => "read not attempted".into(),
            Self::Error { win32 } => format!("Win32 error {win32}"),
            Self::Read { value } => render(value),
        }
    }
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        LENGTHS.contains(&raw.len()) && raw.starts_with(b"DFPO0001"),
        "Invalid DFPO0001 frame",
    )?;
    let word = |i: usize| u32::from_le_bytes(raw[i..i + 4].try_into().unwrap());
    let ticks = |i: usize| u64::from_le_bytes(raw[i..i + 8].try_into().unwrap());
    let (ordinal, pid, start, end, attempted, stop) =
        (word(8), word(12), ticks(16), ticks(24), word(32), word(36));
    ensure(
        ordinal > 0 && start <= end,
        "Invalid observation number or interval",
    )?;
    ensure(
        (1..=3).contains(&attempted)
            && LENGTHS[attempted as usize - 1] == raw.len()
            && (stop == 1 || (stop == 0 && attempted == 3)),
        "Inconsistent scope or interruption marker",
    )?;
    Ok(Snapshot {
        schema: "difiro.process_observation/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        source: "DFPO0001".into(),
        ordinal,
        pid,
        started: Stamp::new(start)?,
        ended: Stamp::new(end)?,
        attempted,
        bytes_read: raw.len(),
        interrupted: stop == 1,
        image: Field::decode(raw.get(40..172), crate::process_list::image_name)?,
        creation: Field::decode(raw.get(172..184), |data| {
            Stamp::new(u64::from_le_bytes(data.try_into().unwrap()))
        })?,
    })
}

pub(crate) struct ProcessObservation;
impl Module for ProcessObservation {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Process · scope of a local observation on a sample",
            format: "DFPO0001",
            structure: "process_observation_v1",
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
                && LENGTHS.contains(&p.size),
            "A 40, 172 or 184 B process sample with name and SHA-256, without REGF fields, is required",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.ok_or_else(|| Error::Invalid("No process observation".into()))?;
        ensure(
            raw.len() == p.size,
            "Observation size differs from the plan",
        )?;
        parse(raw).map(Inspection::ProcessObservation)
    }
}

impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        let status = if self.interrupted {
            "Interrupted"
        } else {
            "Finished"
        };
        format!(
            "Process observation · unconfirmed sample\n{} · record {} · PID {}\n{status} · field attempts {}/3 · {} B\nFrom {} to {}\nName · {}\nCreated · {}",
            self.source,
            self.ordinal,
            self.pid,
            self.attempted,
            self.bytes_read,
            self.started.utc,
            self.ended.utc,
            self.image.label(Clone::clone),
            self.creation
                .label(|t| format!("{} · FILETIME {}", t.utc, t.filetime))
        )
    }
    pub(crate) fn html(&self) -> String {
        let mut positions = String::from(
            "source.bin · zero-based bytes · number +8, PID +12, start +16, end +24, scope +32, stop +36",
        );
        if self.attempted >= 2 {
            positions.push_str(", name code +40, name +44");
        }
        if self.attempted == 3 {
            positions.push_str(", time code +172, creation +176");
        }
        format!(
            "<strong>{}</strong><p>{positions}.</p><p>Observation FILETIME {} to {}. Uncertainty unknown. A PID does not confirm process identity or list completeness.</p>",
            crate::report::escape(&self.summary()).replace('\n', "<br>"),
            self.started.filetime,
            self.ended.filetime
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_sealed_prefixes_survive_stop() {
        let mut raw = [0u8; 184];
        raw[..8].copy_from_slice(b"DFPO0001");
        raw[8] = 1;
        raw[12] = 88;
        raw[40] = 5;
        raw[36] = 1;
        for (i, len) in LENGTHS.into_iter().enumerate() {
            raw[32] = (i + 1) as u8;
            for n in 0..=184 {
                assert_eq!(parse(&raw[..n]).is_ok(), n == len);
            }
            let saved = parse(&raw[..len]).unwrap();
            assert!(saved.interrupted);
            assert_eq!(saved.pid, 88);
            assert_eq!(matches!(saved.image, Field::Error { win32: 5 }), i >= 1);
            assert_eq!(matches!(saved.creation, Field::Read { .. }), i == 2);
            assert!(parse(&[raw.as_slice(), raw.as_slice()].concat()).is_err());
        }
    }
}
