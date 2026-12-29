//! SYS-05. Two independent declarations. The build never selects either value.
use crate::modules::{Descriptor, Inspection, Module};
use crate::{Error, Plan, Result, ensure};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "edition-sample-v1";
const SIZE: usize = 148;

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    build: u32,
    // Both keys are mandatory in the manifest, including explicit nulls.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    edition_id: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    installation_type: Option<String>,
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().unwrap())
}

// Exactly 68 bytes per slot, checked at the frame boundary.
fn field(slot: &[u8], name: &str) -> Result<Option<String>> {
    let invalid = || Error::Invalid(format!("Invalid field {name} in DFED0001"));
    let data = &slot[4..];
    match word(slot) {
        0 if data.iter().all(|&b| b == 0) => Ok(None),
        1 => {
            let units: Vec<_> = data
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .collect();
            let end = units.iter().position(|&n| n == 0).ok_or_else(invalid)?;
            let value = String::from_utf16(&units[..end]).map_err(|_| invalid())?;
            if value.is_empty()
                || value.trim() != value
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_'))
                || units[end..].iter().any(|&n| n != 0)
            {
                return Err(invalid());
            }
            Ok(Some(value))
        }
        _ => Err(invalid()),
    }
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        raw.len() == SIZE && raw.starts_with(b"DFED0001"),
        "Invalid DFED0001 frame",
    )?;
    let build = word(&raw[8..]);
    ensure(build != 0 && build != u32::MAX, "Invalid build number")?;
    Ok(Snapshot {
        schema: "difiro.edition/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        build,
        edition_id: field(&raw[12..80], "EditionID")?,
        installation_type: field(&raw[80..], "InstallationType")?,
    })
}

pub(crate) struct EditionSample;
impl Module for EditionSample {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Windows · edition and installation type from a sample",
            format: "DFED0001",
            structure: "edition_v1",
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
            "A DFED0001 sample of 148 B with name and SHA-256, without REGF fields, is required",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse(bytes.ok_or_else(|| Error::Invalid("No DFED0001 sample".into()))?)
            .map(Inspection::Edition)
    }
}

impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        let show = |s: &Option<String>| {
            s.as_ref()
                .map_or_else(|| "field missing".to_owned(), |v| format!("“{v}”"))
        };
        format!(
            "Edition · {} · Installation type · {} · Build · {}",
            show(&self.edition_id),
            show(&self.installation_type),
            self.build
        )
    }
    pub(crate) fn html(&self) -> String {
        format!(
            "<strong>{}</strong><p>DFED0001 · source.bin · Build from byte 8, EditionID from 12, InstallationType from 80. Unconfirmed synthetic declarations. The build number does not determine the edition or installation type.</p>",
            crate::report::escape(&self.summary())
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_full_frame_can_declare_two_absences() {
        let mut bytes = [0; SIZE + 1];
        bytes[..8].copy_from_slice(b"DFED0001");
        bytes[8..12].copy_from_slice(&26100u32.to_le_bytes());
        for len in 0..=SIZE + 1 {
            assert_eq!(parse(&bytes[..len]).is_ok(), len == SIZE);
        }
        let s = parse(&bytes[..SIZE]).unwrap();
        assert_eq!((s.edition_id, s.installation_type), (None, None));
    }
}
