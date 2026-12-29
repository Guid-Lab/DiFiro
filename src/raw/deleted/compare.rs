//! DEL-04. Offsets of both inputs are relative to the selected DFREF001
//! range. Fragment offsets remain relative to its embedded DEL-03 image.
use super::{Content, Fragment, LENGTH, SECTOR};
use crate::{Result, ensure, hash};
use serde::Serialize;

const HEADER: usize = 19;
const IMAGE: usize = HEADER + LENGTH;

#[derive(Debug, Serialize)]
pub struct RecoveryComparison {
    pub reference_offset_bytes: usize,
    pub reference_record: u32,
    pub reference_sequence: u16,
    pub reference_sha256: String,
    pub embedded_offset_bytes: usize,
    pub embedded_sha256: String,
    pub fragment: Fragment,
    pub identity_matches: bool,
    pub complete: bool,
    pub compared_bytes: usize,
    pub differing_bytes: usize,
    pub first_difference: Option<usize>,
    pub available_bytes_match: Option<bool>,
}

impl RecoveryComparison {
    pub(in crate::raw) fn read(data: &[u8]) -> Result<Self> {
        ensure(
            data.len() == IMAGE + 13 * SECTOR
                && data.starts_with(b"DFREF001")
                && data[15..19] == (LENGTH as u32).to_le_bytes(),
            "DEL [reference] Expected DFREF001 with a 1536 B original and a 6656 B image",
        )?;
        let reference_record = u32::from_le_bytes(data[9..13].try_into().unwrap());
        let reference_sequence = u16::from_le_bytes(data[13..15].try_into().unwrap());
        let (reference, image) = data[HEADER..].split_at(LENGTH);
        let fragment = Fragment::read(image, 0, image.len() as u64, data[8].into())?;
        let identity_matches = fragment
            .file
            .header
            .as_ref()
            .is_some_and(|h| (h.record, h.sequence) == (reference_record, reference_sequence));
        let mut compared_bytes = 0;
        let mut differing_bytes = 0;
        let mut first_difference = None;
        for sector in &fragment.sectors {
            if let Content::Recovered { .. } = sector.content {
                let start = sector.file_offset_bytes;
                let pos = sector.image_offset_bytes;
                for (i, byte) in image[pos..pos + sector.length_bytes].iter().enumerate() {
                    if *byte != reference[start + i] {
                        differing_bytes += 1;
                        first_difference.get_or_insert(start + i);
                    }
                }
                compared_bytes += sector.length_bytes;
            }
        }
        ensure(
            compared_bytes == fragment.recovered_bytes
                && compared_bytes + fragment.missing_bytes == reference.len(),
            "DEL [coverage] Inconsistent coverage of the original",
        )?;
        Ok(Self {
            reference_offset_bytes: HEADER,
            reference_record,
            reference_sequence,
            reference_sha256: hash(reference),
            embedded_offset_bytes: IMAGE,
            embedded_sha256: hash(image),
            fragment,
            identity_matches,
            complete: compared_bytes == reference.len(),
            compared_bytes,
            differing_bytes,
            first_difference,
            available_bytes_match: (compared_bytes > 0).then_some(differing_bytes == 0),
        })
    }

    pub(crate) fn matches(&self) -> bool {
        self.identity_matches && self.complete && self.available_bytes_match == Some(true)
    }

    pub(in crate::raw) fn text(&self) -> String {
        let identity = if self.identity_matches {
            "matches"
        } else {
            "different"
        };
        let coverage = if self.complete { "full" } else { "incomplete" };
        let agreement = match self.available_bytes_match {
            Some(true) => "match",
            Some(false) => "differ",
            None => "no data to compare",
        };
        let first = self
            .first_difference
            .map(|i| format!(" First difference at offset {i} B."))
            .unwrap_or_default();
        format!(
            "\r\nDEL-04 · DFREF001 mock · original FILE {}/{} · SHA-256 {}\r\nIdentity in the mock {identity}. Recovery {coverage}. Available bytes {agreement}.\r\nCompared {} B. Differences in {} B.{first} Gaps are outside the comparison.\r\nDEL-03 image from {} B in the range · SHA-256 {}{}",
            self.reference_record,
            self.reference_sequence,
            self.reference_sha256,
            self.compared_bytes,
            self.differing_bytes,
            self.embedded_offset_bytes,
            self.embedded_sha256,
            self.fragment.text()
        )
    }
}
