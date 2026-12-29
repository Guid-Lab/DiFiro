//! SYS-09. Preserve every occurrence, even identical rows from one source.
use crate::modules::{Descriptor, Inspection, Module, object};
use crate::{Error, Plan, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Write;

pub const PROFILE: &str = "hotfixes-sample-v1";
const MAGIC: &[u8; 8] = b"DFHF0001";
const HEADER: usize = 12;
const FIELD: usize = 16;
const ROW: usize = 2 * FIELD;
const MAX_ROWS: usize = 32;

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    history_completeness: String,
    distinct_ids: usize,
    entries: Vec<Record>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct Record(#[serde(deserialize_with = "object")] Entry);

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Entry {
    source: String,
    hotfix_id: String,
    offset: usize,
}

fn valid_size(size: usize) -> bool {
    (HEADER + ROW..=HEADER + MAX_ROWS * ROW).contains(&size) && (size - HEADER).is_multiple_of(ROW)
}

fn field(bytes: &[u8]) -> Result<&str> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    ensure(
        end > 0 && bytes[end..].iter().all(|&b| b == 0),
        "Empty field or data past the end of a DFHF0001 field",
    )?;
    std::str::from_utf8(&bytes[..end])
        .map_err(|_| Error::Invalid("Invalid DFHF0001 encoding".into()))
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        valid_size(raw.len()) && raw.starts_with(MAGIC),
        "Invalid DFHF0001 frame",
    )?;
    let count = u32::from_le_bytes(raw[8..HEADER].try_into().unwrap()) as usize;
    ensure(
        count == (raw.len() - HEADER) / ROW,
        "Hotfix entry count does not match",
    )?;
    let mut entries = Vec::with_capacity(count);
    let mut ids = BTreeSet::new();
    for (i, row) in raw[HEADER..].as_chunks::<ROW>().0.iter().enumerate() {
        let source = field(&row[..FIELD])?;
        ensure(
            source.as_bytes()[0].is_ascii_alphanumeric()
                && source
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "Invalid hotfix source label",
        )?;
        let hotfix_id = field(&row[FIELD..])?;
        ensure(
            hotfix_id.strip_prefix("KB").is_some_and(|s| {
                !s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit())
            }),
            "Invalid KB identifier",
        )?;
        ids.insert(hotfix_id);
        entries.push(Record(Entry {
            source: source.into(),
            hotfix_id: hotfix_id.into(),
            offset: HEADER + ROW * i,
        }));
    }
    Ok(Snapshot {
        schema: "difiro.hotfixes/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        history_completeness: "unknown".into(),
        distinct_ids: ids.len(),
        entries,
    })
}

pub(crate) struct Hotfixes;
impl Module for Hotfixes {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Windows · hotfixes from a sample",
            format: "DFHF0001",
            structure: "hotfixes_v1",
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
            "A sample of 1–32 hotfix entries with name and SHA-256, without REGF fields, is required",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse(bytes.ok_or_else(|| Error::Invalid("No hotfix sample".into()))?)
            .map(Inspection::Hotfixes)
    }
}

impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        let mut out = format!(
            "Hotfix entries · {} · Distinct KB identifiers · {} · History completeness not determined.",
            self.entries.len(),
            self.distinct_ids
        );
        for Record(entry) in &self.entries {
            write!(
                out,
                "\n{} · source {} · byte {}",
                entry.hotfix_id, entry.source, entry.offset
            )
            .unwrap();
        }
        out
    }

    pub(crate) fn html(&self) -> String {
        format!(
            "<p>DFHF0001 · source.bin · Synthetic sample, unconfirmed. A repeated entry is not evidence of reinstallation. A missing entry does not establish that the hotfix is missing.</p><p>{}</p>",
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
        for start in [HEADER, HEADER + ROW] {
            frame[start] = b'A';
            frame[start + FIELD..start + FIELD + 3].copy_from_slice(b"KB1");
        }
        for len in 0..frame.len() {
            assert!(parse(&frame[..len]).is_err());
        }
        let snapshot = parse(&frame).unwrap();
        assert_eq!((snapshot.entries.len(), snapshot.distinct_ids), (2, 1));
        frame.extend([0; ROW]);
        assert!(parse(&frame).is_err());
    }
}
