//! SYS-06: one synthetic x64 RelationGroup buffer, never a sum across samples.
use crate::modules::{Descriptor, Inspection, Module, object};
use crate::{Error, Plan, Result, ensure};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

pub const PROFILE: &str = "cpu-groups-sample-v1";
const HEADER: usize = 32;
const ROW: usize = 48;
const LIMIT: usize = 64; // lab profile, not a limit inferred for Windows
const RELATION_GROUP: u32 = 4;

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    maximum_groups: u16,
    active_groups: u16,
    total_active: u32,
    groups: Vec<Record>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct Record(#[serde(deserialize_with = "object")] Group);

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Group {
    number: usize,
    offset: usize,
    maximum: u8,
    active: u8,
    mask: String,
}

fn valid_size(size: usize) -> bool {
    (HEADER + ROW..=HEADER + LIMIT * ROW).contains(&size) && (size - HEADER).is_multiple_of(ROW)
}

fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        valid_size(raw.len()),
        "Incomplete or oversized x64 group buffer",
    )?;
    ensure(
        u32::from_le_bytes(raw[..4].try_into().unwrap()) == RELATION_GROUP
            && u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize == raw.len(),
        "One RelationGroup record of matching size required",
    )?;
    let maximum_groups = u16::from_le_bytes([raw[8], raw[9]]);
    let active_groups = u16::from_le_bytes([raw[10], raw[11]]);
    ensure(
        usize::from(active_groups) == (raw.len() - HEADER) / ROW
            && active_groups <= maximum_groups
            && usize::from(maximum_groups) <= LIMIT
            && raw[12..HEADER].iter().all(|&b| b == 0),
        "Group count does not match or reserved header bytes are set",
    )?;
    let mut groups = Vec::with_capacity(active_groups.into());
    let mut total_active = 0;
    for (number, row) in raw[HEADER..].as_chunks::<ROW>().0.iter().enumerate() {
        let maximum = row[0];
        let active = row[1];
        let mask = u64::from_le_bytes(row[40..].try_into().unwrap());
        // Each (group index, set bit) denotes one logical processor.
        if !(1..=64).contains(&maximum)
            || active == 0
            || active > maximum
            || mask.count_ones() != u32::from(active)
            || (maximum < 64 && mask >> maximum != 0)
            || row[2..40].iter().any(|&b| b != 0)
        {
            return Err(Error::Invalid(format!(
                "Group {number} · inconsistent count, mask or reserved bytes"
            )));
        }
        total_active += mask.count_ones();
        groups.push(Record(Group {
            number,
            offset: HEADER + number * ROW,
            maximum,
            active,
            mask: format!("0x{mask:016X}"),
        }));
    }
    Ok(Snapshot {
        schema: "difiro.cpu_groups/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        maximum_groups,
        active_groups,
        total_active,
        groups,
    })
}

pub(crate) struct CpuGroups;
impl Module for CpuGroups {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Windows · processor groups from an x64 sample",
            format: "RelationGroup x64",
            structure: "cpu_groups_v1",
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
            "An x64 group sample with name and SHA-256, 32 B and 1–64 entries of 48 B each, without REGF fields, is required",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        parse(bytes.ok_or_else(|| Error::Invalid("No x64 group sample".into()))?)
            .map(Inspection::CpuGroups)
    }
}

impl Snapshot {
    fn title(&self) -> String {
        format!(
            "Active groups · {} of {} · Active logical processors · {}",
            self.active_groups, self.maximum_groups, self.total_active
        )
    }
    pub(crate) fn summary(&self) -> String {
        let mut text = self.title();
        for Record(g) in &self.groups {
            write!(
                text,
                "\nGroup {} · {} of {} · mask {}",
                g.number, g.active, g.maximum, g.mask
            )
            .unwrap();
        }
        text
    }
    pub(crate) fn html(&self) -> String {
        let mut html = format!(
            "<strong>{}</strong><p>RelationGroup x64 · source.bin · Unconfirmed synthetic sample. The checksum covers only this sample. Bit positions are counted separately in each group.</p><table><thead><tr><th>Group</th><th>Active</th><th>Maximum</th><th>Mask</th><th>Entry byte</th><th>Mask byte</th></tr></thead><tbody>",
            self.title()
        );
        for Record(g) in &self.groups {
            write!(html,"<tr><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",g.number,g.active,g.maximum,crate::report::escape(&g.mask),g.offset,g.offset+40).unwrap();
        }
        html.push_str("</tbody></table>");
        html
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_complete_group_record_only() {
        let mut b = [0; 128];
        b[..12].copy_from_slice(&[4, 0, 0, 0, 128, 0, 0, 0, 2, 0, 2, 0]);
        b[32..34].copy_from_slice(&[64, 2]);
        b[72] = 3;
        b[80..82].copy_from_slice(&[64, 3]);
        b[120] = 5;
        b[127] = 128;
        for n in 0..b.len() {
            assert!(parse(&b[..n]).is_err());
        }
        assert_eq!(parse(&b).unwrap().total_active, 5);
        assert!(parse(&b.repeat(2)).is_err());
    }
}
