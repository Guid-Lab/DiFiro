//! DEL-03. Only the known three-sector stream in the DFIMG001 laboratory fixture.
//! The operator supplies the generator's overwrite mask. Neither the free FILE
//! flag nor any byte pattern alone establishes that data survived deletion.
use super::{FileSegment, ImageLayout, RegionKind, image::SECTOR};
use crate::{Result, ensure, hash};
use serde::Serialize;

mod compare;
pub use compare::RecoveryComparison;

const RECORD: usize = 4 * SECTOR;
const STREAM: usize = RECORD + 3 * SECTOR;
const LENGTH: usize = 3 * SECTOR;

#[derive(Debug, Serialize)]
pub struct Fragment {
    pub profile: &'static str,
    pub record_offset_bytes: usize,
    pub record_sha256: String,
    pub file: FileSegment,
    pub overwrite_mask: u64,
    pub length_bytes: usize,
    pub recovered_bytes: usize,
    pub missing_bytes: usize,
    pub sectors: Vec<Sector>,
}

#[derive(Debug, Serialize)]
pub struct Sector {
    pub image_offset_bytes: usize,
    pub file_offset_bytes: usize,
    pub length_bytes: usize,
    #[serde(flatten)]
    pub content: Content,
}

#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Content {
    Recovered { bytes_hex: String, sha256: String },
    Overwritten,
}

// Single nonresident, unnamed DATA run. Match the complete attribute and
// terminator, including all three sizes. No offsets from untrusted input.
fn known_data() -> [u8; 80] {
    let mut a = [0; 80];
    a[0] = 0x80;
    a[4] = 72;
    a[8] = 1;
    a[24] = 2;
    a[32] = 64;
    for start in [40, 48, 56] {
        a[start..start + 8].copy_from_slice(&(LENGTH as u64).to_le_bytes());
    }
    a[64..68].copy_from_slice(&[0x11, 3, 3, 0]);
    a[72..76].fill(0xff);
    a
}

impl Fragment {
    pub(super) fn read(image: &[u8], offset: u64, length: u64, mask: u64) -> Result<Self> {
        ensure(mask < 8, "DEL [mask] Enter a generator mask from 0 to 7")?;
        let layout = ImageLayout::read(image, offset, length)?;
        ensure(
            image.len() == 13 * SECTOR
                && layout.regions.iter().any(|r| {
                    matches!(r.kind, RegionKind::Partition { slot: 4, .. })
                        && r.offset_bytes == RECORD
                        && r.end_exclusive == image.len()
                }),
            "DEL [partition] Expected partition 4 of the DEL-03 mock",
        )?;
        let raw = &image[RECORD..RECORD + 1024];
        let file = FileSegment::check(raw)?;
        ensure(
            file.issue.is_none()
                && file.header.as_ref().is_some_and(|h| {
                    h.record == 18
                        && h.sequence == 20
                        && h.flags == 0
                        && h.first_attribute == 56
                        && h.used_bytes == 136
                })
                && raw[32..40] == [0; 8]
                && raw[56..136] == known_data(),
            "DEL [file] Free FILE record 18/20 or data map does not match",
        )?;
        let mut sectors = Vec::with_capacity(3);
        for (i, block) in image[STREAM..STREAM + LENGTH]
            .as_chunks::<SECTOR>()
            .0
            .iter()
            .enumerate()
        {
            let missing = mask & (1 << i) != 0;
            // Reject a wrong declaration in either direction. Never synthesize
            // output from the known pattern, even for an all-zero first sector.
            let expected = if missing { 0xa5 } else { [0, 8, 9][i] };
            ensure(
                block.iter().all(|&b| b == expected),
                "DEL [fixture] Mask or data does not match the DEL-03 generator",
            )?;
            let content = if missing {
                Content::Overwritten
            } else {
                Content::Recovered {
                    bytes_hex: block.iter().map(|b| format!("{b:02x}")).collect(),
                    sha256: hash(block),
                }
            };
            sectors.push(Sector {
                image_offset_bytes: STREAM + i * SECTOR,
                file_offset_bytes: i * SECTOR,
                length_bytes: SECTOR,
                content,
            });
        }
        let missing_bytes = mask.count_ones() as usize * SECTOR;
        Ok(Self {
            profile: "DFIMG001/DEL-03",
            record_offset_bytes: RECORD,
            record_sha256: hash(raw),
            file,
            overwrite_mask: mask,
            length_bytes: LENGTH,
            recovered_bytes: LENGTH - missing_bytes,
            missing_bytes,
            sectors,
        })
    }

    pub(super) fn text(&self) -> String {
        let mut out = format!(
            "\r\nDEL-03 · DFIMG001 mock · free FILE 18/20 from {} B · generator mask {}.\r\nRecovered {} of {} B. Missing {} B. No padding. Data is in the manifest.",
            self.record_offset_bytes,
            self.overwrite_mask,
            self.recovered_bytes,
            self.length_bytes,
            self.missing_bytes
        );
        for s in &self.sectors {
            let start = s.file_offset_bytes;
            let end = start + s.length_bytes;
            let state = match &s.content {
                Content::Recovered { sha256, .. } => format!("read · SHA-256 {sha256}"),
                Content::Overwritten => "gap · overwritten".into(),
            };
            out.push_str(&format!(
                "\r\nFile [{start}..{end}) · image from {} B · {state}",
                s.image_offset_bytes
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(mask: u64) -> Vec<u8> {
        let mut b = vec![0; 6656];
        b[..8].copy_from_slice(b"DFIMG001");
        b[510..512].copy_from_slice(&[85, 170]);
        for slot in 1..=4 {
            let p = 446 + (slot - 1) * 16;
            b[p + 4] = 7;
            b[p + 8] = slot as u8;
            b[p + 12] = if slot == 4 { 9 } else { 1 };
        }
        let r = &mut b[2048..3072];
        r[..4].copy_from_slice(b"FILE");
        for (at, value) in [
            (4, 48),
            (6, 3),
            (16, 20),
            (20, 56),
            (24, 136),
            (29, 4),
            (44, 18),
            (48, 123),
            (510, 123),
            (1022, 123),
            (56, 128),
            (60, 72),
            (64, 1),
            (80, 2),
            (88, 64),
            (97, 6),
            (105, 6),
            (113, 6),
        ] {
            r[at] = value;
        }
        r[120..124].copy_from_slice(&[17, 3, 3, 0]);
        r[128..132].fill(255);
        for (i, value) in [0, 8, 9].into_iter().enumerate() {
            b[3584 + 512 * i..4096 + 512 * i].fill(if mask & (1 << i) == 0 { value } else { 165 });
        }
        b
    }
    #[test]
    fn all_masks_preserve_offsets_and_never_fill_holes() {
        for mask in 0..8 {
            let b = fixture(mask);
            let f = Fragment::read(&b, 0, 6656, mask).unwrap();
            assert_eq!(f.missing_bytes, mask.count_ones() as usize * 512);
            assert_eq!(f.recovered_bytes + f.missing_bytes, 1536);
            assert_eq!(f.sectors.len(), 3);
            for (i, s) in f.sectors.iter().enumerate() {
                assert_eq!(
                    (s.file_offset_bytes, s.image_offset_bytes),
                    (512 * i, 3584 + 512 * i)
                );
                let j = serde_json::to_value(s).unwrap();
                if mask & (1 << i) != 0 {
                    assert_eq!(j["state"], "overwritten");
                    assert!(j.get("sha256").is_none() && j.get("bytes_hex").is_none());
                } else {
                    assert_eq!(j["bytes_hex"], ["00", "08", "09"][i].repeat(512));
                    assert_eq!(j["sha256"], hash(&b[3584 + 512 * i..4096 + 512 * i]));
                }
            }
            assert_eq!(f.text().matches("gap").count(), mask.count_ones() as usize);
        }
    }
    #[test]
    fn wrong_mask_is_never_an_alternate_result() {
        for mask in 0..8 {
            let b = fixture(mask);
            for other in (0..=8).chain([u64::MAX]) {
                assert_eq!(Fragment::read(&b, 0, 6656, other).is_ok(), mask == other);
            }
        }
    }
    #[test]
    fn invalid_source_or_run_yields_no_fragment() {
        let b = fixture(2);
        for p in [
            0, 502, 506, 2048, 2064, 2070, 2080, 2092, 2104, 2112, 2152, 2170, 2176, 2558, 3070,
            3584, 4096, 5119,
        ] {
            let mut bad = b.clone();
            bad[p] ^= 1;
            assert!(Fragment::read(&bad, 0, 6656, 2).is_err(), "{p}");
        }
        assert!(Fragment::read(&b, 512, 6144, 2).is_err());
        assert!(Fragment::read(&b[..5120], 0, 5120, 2).is_err());
    }

    fn wrapped(mask: u8) -> Vec<u8> {
        let mut b = b"DFREF001".to_vec();
        b.extend([mask, 18, 0, 0, 0, 20, 0, 0, 6, 0, 0]);
        b.extend_from_slice(&fixture(0)[3584..5120]);
        b.extend(fixture(mask.into()));
        b
    }

    #[test]
    fn coverage_does_not_decide_identity_or_agreement() {
        for mask in 0u8..8 {
            for id in [None, Some(9), Some(13)] {
                let mut b = wrapped(mask);
                if let Some(p) = id {
                    b[p] += 1;
                }
                let c = RecoveryComparison::read(&b).unwrap();
                assert_eq!(c.matches(), mask == 0 && id.is_none());
                assert_eq!(c.identity_matches, id.is_none());
                assert_eq!(c.complete, mask == 0);
                assert_eq!(c.compared_bytes, 1536 - 512 * mask.count_ones() as usize);
                assert_eq!(c.available_bytes_match, (mask != 7).then_some(true));
                assert_eq!(c.first_difference, None);
            }
        }
    }

    #[test]
    fn compare_every_surviving_boundary_without_compacting() {
        for mask in 0u8..8 {
            let mut b = wrapped(mask);
            for p in [0, 511, 512, 1023, 1024, 1535] {
                b[19 + p] ^= 1;
            }
            let c = RecoveryComparison::read(&b).unwrap();
            assert!(!c.matches());
            assert_eq!(c.differing_bytes, 2 * (3 - mask.count_ones() as usize));
            assert_eq!(
                c.first_difference,
                (0..3).find(|i| mask & (1 << i) == 0).map(|i| i * 512)
            );
            assert_eq!(c.available_bytes_match, (mask != 7).then_some(false));
        }
    }

    #[test]
    fn comparison_checks_envelope_and_embedded_image() {
        let b = wrapped(0);
        for n in 0..b.len() {
            assert!(RecoveryComparison::read(&b[..n]).is_err());
        }
        for i in [0, 8, 15, 18, 1555, 1555 + 2064, 1555 + 3584] {
            let mut bad = b.clone();
            bad[i] ^= 1;
            assert!(RecoveryComparison::read(&bad).is_err());
        }
        let mut long = b;
        long.push(0);
        assert!(RecoveryComparison::read(&long).is_err());
    }

    #[test]
    fn hidden_difference_changes_provenance_only() {
        let mut b = wrapped(2);
        let a = RecoveryComparison::read(&b).unwrap();
        b[19 + 512] ^= 1;
        let c = RecoveryComparison::read(&b).unwrap();
        assert_ne!(a.reference_sha256, c.reference_sha256);
        assert_eq!(a.embedded_sha256, c.embedded_sha256);
        assert_eq!(c.differing_bytes, 0);
        assert_eq!(c.available_bytes_match, Some(true));
        assert!(!c.matches());
        let mut m =
            super::super::Manifest::inspect("t.img", "id".into(), &b, 0, b.len() as u64, None)
                .unwrap();
        m.recovery = Some(c);
        let page = m.page().unwrap().0;
        assert!(
            page.contains("DEL-04")
                && page.contains("Compared 1024 B")
                && page.contains("Recovery incomplete")
        );
    }
}
