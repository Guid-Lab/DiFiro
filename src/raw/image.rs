//! IMG-01. Synthetic DFIMG001 only. Legacy MBR offsets follow UEFI 2.10 §5.2.1.
//! Slot numbers are one-based. LBA 0 is metadata, never a gap.
use crate::{Result, ensure, hash};
use serde::Serialize;

pub(super) const SECTOR: usize = 512;

#[derive(Debug, Serialize)]
pub struct ImageLayout {
    pub profile: &'static str,
    pub sector_bytes: usize,
    pub regions: Vec<Region>,
}

#[derive(Debug, Serialize)]
pub struct Region {
    #[serde(flatten)]
    pub kind: RegionKind,
    pub offset_bytes: usize,
    pub end_exclusive: usize,
    pub sha256: String,
}

#[derive(Debug, Serialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RegionKind {
    Mbr,
    Partition { slot: usize, type_code: u8 },
    Gap,
}

impl ImageLayout {
    pub(super) fn read(image: &[u8], offset: u64, length: u64) -> Result<Self> {
        ensure(
            offset == 0 && length == image.len() as u64,
            "IMG [extent] Specify the whole image from byte 0",
        )?;
        ensure(
            image.len() >= SECTOR && image.len().is_multiple_of(SECTOR),
            "IMG [sector] Incomplete 512 B sector",
        )?;
        ensure(
            &image[..8] == b"DFIMG001" && image[510..512] == [0x55, 0xaa],
            "IMG [signature] Mock marker or MBR signature missing",
        )?;
        let mut entries = Vec::new();
        for (index, record) in image[446..510].as_chunks::<16>().0.iter().enumerate() {
            if record == &[0; 16] {
                continue;
            }
            // Only primary type 07 entries, no CHS or boot flags in this fixture.
            ensure(
                record[..8] == [0, 0, 0, 0, 7, 0, 0, 0],
                "IMG [entry] Entry outside the mock MBR profile",
            )?;
            let first = u32::from_le_bytes(record[8..12].try_into().unwrap()) as u64;
            let count = u32::from_le_bytes(record[12..16].try_into().unwrap()) as u64;
            let end = first + count;
            ensure(
                first > 0 && count > 0 && end <= (image.len() / SECTOR) as u64,
                "IMG [bounds] Empty partition or boundaries outside the data area",
            )?;
            entries.push((first as usize * SECTOR, end as usize * SECTOR, index + 1));
        }
        ensure(!entries.is_empty(), "IMG [empty] Empty partition table")?;
        entries.sort_unstable();
        let mut regions = Vec::new();
        let mut add = |kind, start, end| {
            regions.push(Region {
                kind,
                offset_bytes: start,
                end_exclusive: end,
                sha256: hash(&image[start..end]),
            })
        };
        add(RegionKind::Mbr, 0, SECTOR);
        let mut cursor = SECTOR;
        for (start, end, slot) in entries {
            ensure(start >= cursor, "IMG [overlap] Overlapping partitions")?;
            if cursor < start {
                add(RegionKind::Gap, cursor, start);
            }
            add(RegionKind::Partition { slot, type_code: 7 }, start, end);
            cursor = end;
        }
        if cursor < image.len() {
            add(RegionKind::Gap, cursor, image.len());
        }
        Ok(Self {
            profile: "DFIMG001",
            sector_bytes: SECTOR,
            regions,
        })
    }

    pub(super) fn text(&self) -> String {
        let mut out = String::from(
            "\r\nDFIMG001 mock · 512 B sector · boundaries in bytes, end exclusive.\r\nA gap contains the bytes read outside partitions.",
        );
        for region in &self.regions {
            let label = match region.kind {
                RegionKind::Mbr => "MBR".into(),
                RegionKind::Gap => "Gap".into(),
                RegionKind::Partition { slot, .. } => format!("Partition {slot} (07)"),
            };
            out.push_str(&format!(
                "\r\n{label} [{}..{}) · SHA-256 {}",
                region.offset_bytes, region.end_exclusive, region.sha256
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn disk(entries: &[(usize, u32, u32)]) -> Vec<u8> {
        let mut b = vec![0; 13 * 512];
        b[..8].copy_from_slice(b"DFIMG001");
        b[510..512].copy_from_slice(&[85, 170]);
        for &(slot, start, len) in entries {
            let i = 446 + 16 * (slot - 1);
            b[i + 4] = 7;
            b[i + 8..i + 12].copy_from_slice(&start.to_le_bytes());
            b[i + 12..i + 16].copy_from_slice(&len.to_le_bytes());
        }
        for (i, sector) in b.as_chunks_mut::<512>().0.iter_mut().enumerate().skip(1) {
            sector.fill(i as u8);
        }
        b
    }
    fn parse(b: &[u8]) -> Result<ImageLayout> {
        ImageLayout::read(b, 0, b.len() as u64)
    }

    #[test]
    fn unsorted_table_covers_each_byte_once_including_nonempty_gaps() {
        let b = disk(&[(1, 7, 2), (3, 2, 3), (4, 9, 1)]);
        let layout = parse(&b).unwrap();
        let mut cursor = 0;
        assert_eq!(layout.regions.len(), 7);
        for (r, (slot, end)) in
            layout
                .regions
                .iter()
                .zip([(0, 1), (0, 2), (3, 5), (0, 7), (1, 9), (4, 10), (0, 13)])
        {
            assert_eq!(r.offset_bytes, cursor);
            assert_eq!(r.end_exclusive, end * 512);
            assert_eq!(r.sha256, hash(&b[cursor..end * 512]));
            assert_eq!(
                r.kind,
                if cursor == 0 {
                    RegionKind::Mbr
                } else if slot == 0 {
                    RegionKind::Gap
                } else {
                    RegionKind::Partition { slot, type_code: 7 }
                }
            );
            cursor = r.end_exclusive;
        }
        assert_eq!(cursor, b.len());
        let json = serde_json::to_value(&layout).unwrap();
        assert_eq!(json["regions"][2]["kind"], "partition");
        assert_eq!(json["regions"][2]["slot"], 3);
        assert_eq!(json["regions"][3]["kind"], "gap");
        assert!(layout.text().contains("Partition 3 (07) [1024..2560)"));
    }
    #[test]
    fn four_adjacent_slots_need_no_gaps() {
        let b = disk(&[(1, 1, 1), (2, 2, 1), (3, 3, 1), (4, 4, 9)]);
        assert_eq!(parse(&b).unwrap().regions.len(), 5);
    }
    #[test]
    fn reject_empty_overlapping_and_out_of_bounds() {
        assert!(parse(&disk(&[])).is_err());
        for (start, count) in [
            (0, 1),
            (1, 0),
            (2, 3),
            (3, 1),
            (4, 1),
            (12, 2),
            (u32::MAX, 2),
            (1, u32::MAX),
        ] {
            assert!(parse(&disk(&[(1, 3, 2), (4, start, count)])).is_err());
        }
    }
    #[test]
    fn reject_partial_images_and_other_table_formats() {
        let b = disk(&[(1, 1, 12)]);
        for n in [0, 511, 512, b.len() - 1] {
            assert!(parse(&b[..n]).is_err());
        }
        for (i, x) in [
            (0, 0),
            (510, 0),
            (511, 0),
            (450, 0xee),
            (450, 5),
            (450, 0),
            (446, 1),
            (463, 1),
        ] {
            let mut bad = b.clone();
            bad[i] = x;
            assert!(parse(&bad).is_err());
        }
        assert!(ImageLayout::read(&b, 512, 6144).is_err());
        assert!(ImageLayout::read(&b, 0, 6144).is_err());
    }
}
