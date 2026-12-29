//! CLK-06. A supplied pair of simultaneous readings, never a clock adjustment.
use crate::modules::{Descriptor, Inspection, Module};
use crate::{Error, Plan, Result, ensure};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "offset-sample-v1";
const MAGIC: &[u8; 8] = b"DFOF0001";
const SIZE: usize = 32;

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    station_filetime: String,
    station_utc: String,
    uncertainty: String,
    reference: Reference,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Reference {
    Missing {},
    Supplied {
        id: u32,
        filetime: String,
        utc: String,
        offset_100ns: String,
        offset_seconds: String,
    },
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        raw.len() == SIZE && raw.starts_with(MAGIC),
        "One 32 B DFOF0001 frame is required",
    )?;
    let station = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let standard = u64::from_le_bytes(raw[16..24].try_into().unwrap());
    let id = u32::from_le_bytes(raw[24..28].try_into().unwrap());
    let flag = u32::from_le_bytes(raw[28..32].try_into().unwrap());
    let reference = match flag {
        0 if standard == 0 && id == 0 => Reference::Missing {},
        1 if id != 0 => {
            let ticks = i128::from(station) - i128::from(standard);
            let magnitude = ticks.unsigned_abs();
            let sign = match ticks.signum() {
                -1 => "-",
                0 => "",
                _ => "+",
            };
            Reference::Supplied {
                id,
                filetime: standard.to_string(),
                utc: crate::clock::utc(standard)?,
                offset_100ns: ticks.to_string(),
                offset_seconds: format!(
                    "{sign}{}.{:07}",
                    magnitude / 10_000_000,
                    magnitude % 10_000_000
                ),
            }
        }
        _ => {
            return Err(Error::Invalid(
                "Inconsistent reference flag, ID or time".into(),
            ));
        }
    };
    Ok(Snapshot {
        schema: "difiro.offset/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        station_filetime: station.to_string(),
        station_utc: crate::clock::utc(station)?,
        uncertainty: "unknown".into(),
        reference,
    })
}
pub(crate) struct Offset;
impl Module for Offset {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Windows · clock comparison with a laboratory reference",
            format: "DFOF0001",
            structure: "offset_v1",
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
                && p.size == SIZE,
            "A 32 B clock comparison sample with name and SHA-256, without REGF fields, is required",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse(bytes.ok_or_else(|| Error::Invalid("No clock comparison sample".into()))?)
            .map(Inspection::Offset)
    }
}

impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        let comparison = match &self.reference {
            Reference::Missing {} => "No reference · difference not determined".into(),
            Reference::Supplied {
                id,
                utc,
                offset_seconds,
                ..
            } => {
                format!("Reference no. {id} · {utc}\nComputer minus reference · {offset_seconds} s")
            }
        };
        format!(
            "Computer clock · {}\n{comparison}\nUncertainty not determined · unconfirmed sample",
            self.station_utc
        )
    }

    pub(crate) fn html(&self) -> String {
        let standard = match &self.reference {
            Reference::Missing {} => String::new(),
            Reference::Supplied {
                filetime,
                offset_100ns,
                ..
            } => format!(
                " · reference (byte 16) {filetime} · difference in 100 ns units {offset_100ns}"
            ),
        };
        format!(
            "<strong>{}</strong><p>DFOF0001 · source.bin · computer FILETIME (byte 8) {}{}. Reference ID and presence flag from bytes 24 and 28.</p><p>The synthetic sample assumes simultaneous readings. A positive difference means the computer clock is ahead of the reference. One measurement does not determine the rate of change. No correction of the clock or timestamps.</p>",
            crate::report::escape(&self.summary()).replace('\n', "<br>"),
            crate::report::escape(&self.station_filetime),
            crate::report::escape(&standard)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_is_explicit_and_never_inferred_from_truncation() {
        let mut frame = [0; SIZE];
        frame[..8].copy_from_slice(MAGIC);
        for n in 0..SIZE {
            assert!(parse(&frame[..n]).is_err());
        }
        assert!(parse(&frame.repeat(2)).is_err());
        let snapshot = parse(&frame).unwrap();
        assert!(matches!(snapshot.reference, Reference::Missing {}));
        assert!(snapshot.summary().contains("No reference"));
        assert!(!snapshot.html().contains("0.0000000 s"));
        let mut obj = serde_json::to_value(snapshot).unwrap();
        obj["reference"]["offset_seconds"] = "0.0000000".into();
        assert!(serde_json::from_value::<Snapshot>(obj).is_err());
    }
}
