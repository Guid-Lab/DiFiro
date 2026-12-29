//! SYS-08. Synthetic results for volume GUID paths in source order.
use crate::modules::{Descriptor, Inspection, Module, object};
use crate::{Error, Plan, Result, ensure};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

pub const PROFILE: &str = "volumes-sample-v1";
const MAGIC: &[u8; 8] = b"DFVL0001";
const HEADER: usize = 12;
const ROW: usize = 44;
const MAX_ROWS: usize = 32;

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    errors: usize,
    entries: Vec<Record>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct Record(#[serde(deserialize_with = "object")] Entry);

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Entry {
    Measured {
        guid: String,
        offset: usize,
        caller_free: String,
        caller_total: String,
        volume_free: String,
    },
    Unavailable {
        guid: String,
        offset: usize,
        win32_error: u32,
    },
}

fn valid_size(size: usize) -> bool {
    (HEADER + ROW..=HEADER + MAX_ROWS * ROW).contains(&size) && (size - HEADER).is_multiple_of(ROW)
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        valid_size(raw.len()) && raw.starts_with(MAGIC),
        "Invalid DFVL0001 frame",
    )?;
    let count = u32::from_le_bytes(raw[8..HEADER].try_into().unwrap()) as usize;
    ensure(
        count == (raw.len() - HEADER) / ROW,
        "Volume entry count does not match",
    )?;
    let mut entries = Vec::with_capacity(count);
    let mut errors = 0;
    let mut ids = std::collections::BTreeSet::new();
    for (i, row) in raw[HEADER..].as_chunks::<ROW>().0.iter().enumerate() {
        let offset = HEADER + i * ROW;
        let id = u128::from_be_bytes(row[..16].try_into().unwrap());
        ensure(id != 0 && ids.insert(id), "Empty or repeated volume GUID")?;
        let hex = format!("{id:032x}");
        let guid = format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        );
        let win32_error = u32::from_le_bytes(row[16..20].try_into().unwrap());
        let entry = if win32_error != 0 {
            ensure(
                row[20..].iter().all(|&b| b == 0),
                "Read failure with space data",
            )?;
            errors += 1;
            Entry::Unavailable {
                guid,
                offset,
                win32_error,
            }
        } else {
            let word = |pos: usize| u64::from_le_bytes(row[pos..pos + 8].try_into().unwrap());
            let (available, total, free) = (word(20), word(28), word(36));
            // Quotas can make total space for the caller smaller than volume free space.
            ensure(
                available <= free && available <= total,
                "Inconsistent space readings on the volume",
            )?;
            Entry::Measured {
                guid,
                offset,
                caller_free: available.to_string(),
                caller_total: total.to_string(),
                volume_free: free.to_string(),
            }
        };
        entries.push(Record(entry));
    }
    Ok(Snapshot {
        schema: "difiro.volumes/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        errors,
        entries,
    })
}

pub(crate) struct Volumes;
impl Module for Volumes {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Windows · volumes and space from a sample",
            format: "DFVL0001",
            structure: "volumes_v1",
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
            "A sample of 1–32 volume entries with name and SHA-256, without REGF fields, is required",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse(bytes.ok_or_else(|| Error::Invalid("No volume sample".into()))?)
            .map(Inspection::Volumes)
    }
}

impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        let mut out = format!(
            "Volume entries · {} · Read failures · {}",
            self.entries.len(),
            self.errors
        );
        for Record(entry) in &self.entries {
            match entry {
                Entry::Measured{guid,offset,caller_free,caller_total,volume_free} =>
                    write!(out,"\nGUID {guid} · byte {offset} · Available to the user {caller_free} B of {caller_total} B · Free on the volume {volume_free} B"),
                Entry::Unavailable{guid,offset,win32_error} => {
                    let reason=if *win32_error==5 {"Access denied"} else {"No measurement"};
                    write!(out,"\nGUID {guid} · byte {offset} · {reason} · Win32 {win32_error}")
                }
            }.unwrap();
        }
        out
    }

    pub(crate) fn html(&self) -> String {
        format!(
            "<p>DFVL0001 · source.bin · Unconfirmed synthetic sample. An error means no measurement. User quotas may limit available space. Different identifiers may refer to the same volume.</p><p>{}</p>",
            crate::report::escape(&self.summary()).replace('\n', "<br>")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_length_and_count() {
        let mut frame = vec![0; HEADER + 2 * ROW];
        frame[..8].copy_from_slice(MAGIC);
        frame[8] = 2;
        frame[HEADER] = 1;
        frame[HEADER + ROW] = 2;
        for len in 0..frame.len() {
            assert!(parse(&frame[..len]).is_err());
        }
        assert_eq!(parse(&frame).unwrap().entries.len(), 2);
        frame.extend([0; ROW]);
        assert!(parse(&frame).is_err());
    }
}
