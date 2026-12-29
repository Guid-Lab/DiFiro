//! IMG-02. Logical bytes only. No target is probed, allocated or written.
use super::{MAX_IMAGE, image::SECTOR};
use crate::{Error, Result, ensure};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct SegmentPlan {
    pub segment_bytes: u64,
    pub reserve_bytes: u64,
    pub declared_available_bytes: u64,
    pub required_bytes: u64,
    pub shortfall_bytes: u64,
    pub surplus_bytes: u64,
    pub parts: Vec<PlannedPart>,
}

#[derive(Debug, Serialize)]
pub struct PlannedPart {
    pub number: u64,
    pub offset_bytes: u64,
    pub end_exclusive: u64,
    pub length_bytes: u64,
}

impl SegmentPlan {
    pub(super) fn new(length: u64, segment: u64, reserve: u64, available: u64) -> Result<Self> {
        let aligned = |n: u64| n > 0 && n <= MAX_IMAGE as u64 && n.is_multiple_of(SECTOR as u64);
        ensure(
            aligned(length) && aligned(segment),
            "IMG [segment] Image and segment must have 1 to 131072 full 512 B sectors",
        )?;
        ensure(
            reserve > 0,
            "IMG [reserve] Enter a positive space reserve in bytes",
        )?;
        let required = length.checked_add(reserve).ok_or_else(|| {
            Error::Invalid("IMG [overflow] Image and reserve exceed the counter range".into())
        })?;
        // At most MAX_IMAGE / SECTOR entries. The last part has no padding.
        let parts = (0..length.div_ceil(segment))
            .map(|index| {
                let start = index * segment;
                let end = (start + segment).min(length);
                PlannedPart {
                    number: index + 1,
                    offset_bytes: start,
                    end_exclusive: end,
                    length_bytes: end - start,
                }
            })
            .collect();
        Ok(Self {
            segment_bytes: segment,
            reserve_bytes: reserve,
            declared_available_bytes: available,
            required_bytes: required,
            shortfall_bytes: required.saturating_sub(available),
            surplus_bytes: available.saturating_sub(required),
            parts,
        })
    }

    pub(super) fn text(&self, stored: bool) -> String {
        let mut out = format!(
            "\r\nIMG plan · {} segments of up to {} B without padding. {}\r\nReserve {} B · required {} B · provided {} B · short by {} B · surplus {} B.\r\nLogical sizes. Free space and file system overhead were not measured.",
            self.parts.len(),
            self.segment_bytes,
            if stored {
                "Written parts were compared with the image byte by byte."
            } else {
                "No segments were written."
            },
            self.reserve_bytes,
            self.required_bytes,
            self.declared_available_bytes,
            self.shortfall_bytes,
            self.surplus_bytes
        );
        // Keep the native edit control bounded. The manifest always has every range.
        for (i, part) in self.parts.iter().enumerate() {
            if self.parts.len() > 100 && i == 3 {
                out.push_str("\r\n… Full list in the report manifest.");
            }
            if self.parts.len() <= 100 || i < 3 || i + 1 == self.parts.len() {
                out.push_str(&format!(
                    "\r\nSegment {} [{}..{}) · {} B",
                    part.number, part.offset_bytes, part.end_exclusive, part.length_bytes
                ));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn coverage_matches_actual_chunks_for_every_tail() {
        let data = [0u8; 33 * 512];
        for sectors in 1..=33 {
            for size in 1..=34 {
                let bytes = &data[..sectors * 512];
                let limit = size * 512;
                let plan = SegmentPlan::new(bytes.len() as u64, limit as u64, 1, 20000).unwrap();
                let chunks = bytes.chunks(limit);
                assert_eq!(plan.parts.len(), chunks.len());
                let mut cursor = 0;
                for (i, (p, chunk)) in plan.parts.iter().zip(chunks).enumerate() {
                    assert_eq!(p.number, i as u64 + 1);
                    assert_eq!(p.offset_bytes, cursor);
                    assert_eq!(p.length_bytes, chunk.len() as u64);
                    cursor += p.length_bytes;
                    assert_eq!(p.end_exclusive, cursor);
                }
                assert_eq!(cursor, bytes.len() as u64);
            }
        }
    }

    #[test]
    fn exact_budget_counts_only_real_bytes_and_requested_margin() {
        for (available, missing, surplus) in
            [(0, 7680, 0), (7679, 1, 0), (7680, 0, 0), (7800, 0, 120)]
        {
            let p = SegmentPlan::new(6656, 2048, 1024, available).unwrap();
            assert_eq!(p.required_bytes, 7680);
            assert_eq!((p.shortfall_bytes, p.surplus_bytes), (missing, surplus));
            assert!(p.text(false).contains("Segment 4 [6144..6656) · 512 B"));
        }
    }

    #[test]
    fn reject_invalid_dimensions_and_overflow() {
        for n in [0, 1, 511, 513, MAX_IMAGE as u64 + 512, u64::MAX] {
            assert!(SegmentPlan::new(6656, n, 1, 9000).is_err());
            assert!(SegmentPlan::new(n, 512, 1, 9000).is_err());
        }
        assert!(SegmentPlan::new(6656, 512, 0, 9000).is_err());
        assert!(SegmentPlan::new(6656, 512, u64::MAX - 6655, u64::MAX).is_err());
        let p = SegmentPlan::new(6656, 512, u64::MAX - 6656, u64::MAX).unwrap();
        assert_eq!(p.required_bytes, u64::MAX);
    }

    #[test]
    fn largest_plan_keeps_all_ranges_and_bounds_the_preview() {
        let p = SegmentPlan::new(MAX_IMAGE as u64, 512, 1, u64::MAX).unwrap();
        assert_eq!(p.parts.len(), 131072);
        let text = p.text(false);
        assert!(text.len() < 1024 && text.contains("Full list"));
        assert!(text.ends_with("Segment 131072 [67108352..67108864) · 512 B"));
    }
}
