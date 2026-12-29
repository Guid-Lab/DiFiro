//! MFT-07. Reconcile one unnamed DATA attribute with the RAW lab map.
//! Only fully initialized values. Never count the MFT record as private clusters.
use super::{Compressed, SIZE, Stream, quad, resident_value, word};
use crate::{Result, ensure, hash};
use serde::Serialize;
use std::ops::Range;

const MISMATCH: &str = "MFT [sizes] Data length does not match the RAW map";

#[derive(Debug, Serialize)]
pub struct Sizes {
    pub logical_bytes: usize,
    pub allocated_cluster_bytes: usize,
    pub inline_bytes: usize,
    pub stored_bytes: usize,
    pub cluster_padding_bytes: usize,
    pub logical_zero_bytes: usize,
    #[serde(flatten)]
    pub layout: Layout,
}

#[derive(Debug, Serialize)]
#[serde(tag = "storage", rename_all = "snake_case")]
pub enum Layout {
    Resident {
        attribute_offset_in_record: usize,
        attribute_bytes: usize,
        instance: u16,
        value_offset_in_attribute: usize,
        value_sha256: String,
    },
    Runs {
        stream: Stream,
    },
    Lznt1 {
        compressed: Compressed,
    },
}

impl Sizes {
    // The FILE reader has already validated the attribute envelope and fixups.
    pub(super) fn read(
        a: &[u8],
        offset: usize,
        volume: &[u8],
        table: Range<usize>,
    ) -> Result<Self> {
        if a[8] == 0 {
            let value = resident_value(a)?;
            return Ok(Self {
                logical_bytes: value.len(),
                allocated_cluster_bytes: 0,
                inline_bytes: value.len(),
                stored_bytes: value.len(),
                cluster_padding_bytes: 0,
                logical_zero_bytes: 0,
                layout: Layout::Resident {
                    attribute_offset_in_record: offset,
                    attribute_bytes: a.len(),
                    instance: word(a, 14),
                    value_offset_in_attribute: usize::from(word(a, 20)),
                    value_sha256: hash(value),
                },
            });
        }
        let (layout, logical, allocated, stored, zeros) = if word(a, 12) == 1 {
            let unit = Compressed::read(a, offset, volume, table)?;
            // The unmapped end of a compression unit is not a logical hole.
            let physical = usize::from(a[73]) * SIZE;
            ensure(physical == unit.allocated_bytes, MISMATCH)?;
            let logical = unit.value_bytes;
            let stored = unit.encoded_bytes;
            (
                Layout::Lznt1 { compressed: unit },
                logical,
                physical,
                stored,
                0,
            )
        } else {
            let stream = Stream::read(a, offset, volume, table)?;
            let (mut allocated, mut stored, mut zeros) = (0, 0, 0);
            // RAW bounds every run by the lab volume or the logical size limit.
            for run in &stream.runs {
                if run.lcn.is_some() {
                    allocated += run.clusters * SIZE;
                    stored += run.value_bytes;
                } else {
                    zeros += run.value_bytes;
                }
            }
            ensure(
                allocated == stream.allocated_bytes && zeros == stream.hole_bytes.unwrap_or(0),
                MISMATCH,
            )?;
            (
                Layout::Runs { stream },
                stored + zeros,
                allocated,
                stored,
                zeros,
            )
        };
        let physical_field = if word(a, 12) == 0 { 40 } else { 64 };
        ensure(
            quad(a, 48) == logical as u64
                && quad(a, physical_field) == allocated as u64
                && stored <= allocated,
            MISMATCH,
        )?;
        Ok(Self {
            logical_bytes: logical,
            allocated_cluster_bytes: allocated,
            inline_bytes: 0,
            stored_bytes: stored,
            cluster_padding_bytes: allocated - stored,
            logical_zero_bytes: zeros,
            layout,
        })
    }

    pub(super) fn text(&self) -> String {
        let detail = match &self.layout {
            Layout::Resident {
                instance,
                value_sha256,
                ..
            } => format!(
                "\r\nUnnamed $DATA no. {instance} in the MFT record · data SHA-256 {value_sha256}\r\nNo separate data clusters. Size does not include the MFT record."
            ),
            Layout::Runs { stream } => format!("\r\n{}", stream.text()),
            Layout::Lznt1 { compressed } => compressed.text(),
        };
        format!(
            "\r\nLogical length {} B · occupied data clusters {} B\r\nStored without padding {} B · of which in the record {} B\r\nCluster padding {} B · zeros from holes {} B{}",
            self.logical_bytes,
            self.allocated_cluster_bytes,
            self.stored_bytes,
            self.inline_bytes,
            self.cluster_padding_bytes,
            self.logical_zero_bytes,
            detail
        )
    }
}
