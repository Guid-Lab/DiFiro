//! HIB-01..04. DiFiro fixtures contain descriptors only, never memory pages.
//! The .img suffix is a RAW input restriction, not a type discriminator.
use crate::{Error, Result, ensure, hash};
use serde::Serialize;
use std::fmt::Write;

const HEADER: usize = 16;
const ROW: usize = 8;
const LIMIT: u32 = 256;

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContainerKind {
    Hibernation,
    Paging,
}

/// Capabilities of a fixture type, never evidence of a particular power transition.
/// Names follow Microsoft Learn, System power states (docs/plan/zrodla.tsv, hib).
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct HibernationScope {
    pub file_type: &'static str,
    pub supported_uses: &'static [&'static str],
    pub user_session_confirmed: bool,
    #[serde(skip)]
    description: &'static str,
}

impl HibernationScope {
    const FULL: Self = Self {
        file_type: "full",
        description: "\r\nThe full variant allows hibernation, hybrid sleep, and fast startup.",
        supported_uses: &["hibernate", "hybrid_sleep", "fast_startup"],
        user_session_confirmed: false,
    };
    const REDUCED: Self = Self {
        file_type: "reduced",
        description: "\r\nThe reduced variant allows only fast startup. The system saves the kernel state after users sign out.",
        supported_uses: &["fast_startup"],
        user_session_confirmed: false,
    };
}

/// DFSWP001 records a logical slot, no page size or owner. Both offsets
/// locate the eight-byte descriptor, never the contents of a memory page.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PagingBlock {
    pub slot: u32,
    pub descriptor_offset_bytes: usize,
    pub image_offset_bytes: u64,
    pub descriptor_length_bytes: usize,
    pub descriptor_sha256: String,
    pub assignment: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Container {
    pub kind: ContainerKind,
    pub variant_code: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hibernation_scope: Option<HibernationScope>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paging_blocks: Vec<PagingBlock>,
    pub descriptor_count: u32,
    pub header_sha256: String,
    pub descriptors_sha256: String,
}

// Half-open intervals refer to the selected fixture and the whole image.
// Missing bytes are expected positions only. Never read beyond the selection.
fn issue(base: u64, start: u64, end: u64, reason: &str) -> Error {
    let (Some(left), Some(right)) = (base.checked_add(start), base.checked_add(end)) else {
        return Error::Invalid("HIB [offset] Position overflow in the image".into());
    };
    Error::Invalid(format!(
        "HIB {reason}. Bytes from zero, end exclusive. Mock [{start},{end}), image [{left},{right})"
    ))
}

pub(super) fn check_extent(size: u64, offset: u64, length: u64) -> Result<()> {
    let available = size.saturating_sub(offset);
    if length > available {
        return Err(issue(
            offset,
            available,
            length,
            "[outside_image] Part of the selected range is missing from the image",
        ));
    }
    Ok(())
}

impl Container {
    pub(super) fn read(bytes: &[u8], image_offset: u64) -> Result<Self> {
        let size = bytes.len() as u64;
        ensure(
            image_offset.checked_add(size).is_some(),
            "HIB [offset] Range end is outside the image",
        )?;
        let problem = |start, end, reason: &str| issue(image_offset, start, end, reason);
        let header = bytes
            .get(..HEADER)
            .ok_or_else(|| problem(size, HEADER as u64, "[header] End of header missing"))?;
        let (kind, marker) = match &header[..8] {
            b"DFHIB001" => (ContainerKind::Hibernation, b"HBLK"),
            b"DFSWP001" => (ContainerKind::Paging, b"SBLK"),
            _ => {
                return Err(problem(0, 8, "[signature] Unknown mock or version"));
            }
        };
        let variant_code = u32::from_le_bytes(header[8..12].try_into().unwrap());
        // Codes belong to DFHIB001 / DFSWP001 only, not Windows file formats.
        let hibernation_scope = match (&kind, variant_code) {
            (ContainerKind::Hibernation, 1) => Some(HibernationScope::FULL),
            (ContainerKind::Hibernation, 2) => Some(HibernationScope::REDUCED),
            (ContainerKind::Paging, 0) => None,
            _ => {
                let allowed = match kind {
                    ContainerKind::Hibernation => "DFHIB001 allows 1 (full) or 2 (reduced)",
                    ContainerKind::Paging => "DFSWP001 allows only 0",
                };
                return Err(problem(
                    8,
                    12,
                    &format!(
                        "[variant] Unsupported code {variant_code}. {allowed}. Range not determined"
                    ),
                ));
            }
        };
        let descriptor_count = u32::from_le_bytes(header[12..].try_into().unwrap());
        if !(1..=LIMIT).contains(&descriptor_count) {
            return Err(problem(
                12,
                16,
                "[count] Number of block descriptors outside the 1–256 range",
            ));
        }
        let expected = (HEADER + ROW * descriptor_count as usize) as u64;
        if size < expected {
            return Err(problem(
                size,
                expected,
                "[length] Bytes missing according to the descriptor count",
            ));
        }
        if size > expected {
            return Err(problem(
                expected,
                size,
                "[length] Extra bytes according to the descriptor count",
            ));
        }
        let mut paging_blocks = Vec::new();
        let mut previous = None;
        for (index, row) in bytes[HEADER..].as_chunks::<ROW>().0.iter().enumerate() {
            let relative = HEADER + index * ROW;
            let pos = relative as u64;
            if &row[..4] != marker {
                return Err(problem(
                    pos,
                    pos + 4,
                    "[marker] Block descriptor does not match the header",
                ));
            }
            let slot = u32::from_le_bytes(row[4..].try_into().unwrap());
            if previous.is_some_and(|last| last >= slot) {
                // Both adjacent slot values participate in this inconsistency.
                return Err(problem(
                    pos - 4,
                    pos + 8,
                    "[order] Numbers of adjacent blocks must increase",
                ));
            }
            previous = Some(slot);
            if kind == ContainerKind::Paging {
                paging_blocks.push(PagingBlock {
                    slot,
                    descriptor_offset_bytes: relative,
                    image_offset_bytes: image_offset + relative as u64,
                    descriptor_length_bytes: ROW,
                    descriptor_sha256: hash(row),
                    assignment: "unassigned",
                });
            }
        }
        Ok(Self {
            kind,
            variant_code,
            hibernation_scope,
            paging_blocks,
            descriptor_count,
            header_sha256: hash(header),
            descriptors_sha256: hash(&bytes[HEADER..]),
        })
    }

    pub(super) fn text(&self) -> String {
        let name = match self.kind {
            ContainerKind::Hibernation => "hibernation",
            ContainerKind::Paging => "page file",
        };
        let scope = self
            .hibernation_scope
            .as_ref()
            .map_or("", |s| s.description);
        let mut text = format!(
            "\r\nHIB · lab model · {name}\r\nVariant code {} · block descriptor count {}\r\nHeader SHA-256 {}\r\nBlock descriptors SHA-256 {}{scope}\r\nMock without memory pages. It does not confirm a full user session or a RAM image.",
            self.variant_code, self.descriptor_count, self.header_sha256, self.descriptors_sha256
        );
        if !self.paging_blocks.is_empty() {
            text.push_str("\r\nDescriptor offsets from the start of the image and of the mock, counted from zero. No data on block owners.");
            for block in &self.paging_blocks {
                write!(
                    text,
                    "\r\nBlock {} · image {} B · mock {} B · descriptor {} B · unassigned",
                    block.slot,
                    block.image_offset_bytes,
                    block.descriptor_offset_bytes,
                    block.descriptor_length_bytes
                )
                .expect("writing to a String");
            }
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(count: u32) -> Vec<u8> {
        let mut bytes = b"DFHIB001".to_vec();
        bytes.extend(1u32.to_le_bytes());
        bytes.extend(count.to_le_bytes());
        for slot in 0..count {
            bytes.extend(b"HBLK");
            bytes.extend(slot.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn distinguishes_descriptors_without_a_path() {
        let mut bytes = fixture(1);
        for variant in [1, 2] {
            bytes[8] = variant;
            let h = Container::read(&bytes, 0).unwrap();
            assert_eq!(h.kind, ContainerKind::Hibernation);
            assert_eq!(h.header_sha256, hash(&bytes[..16]));
            assert!(h.text().contains("hibernation"));
        }
        bytes[..8].copy_from_slice(b"DFSWP001");
        assert!(Container::read(&bytes, 0).is_err());
        bytes[8] = 0;
        assert!(Container::read(&bytes, 0).is_err());
        bytes[16] = b'S';
        let p = Container::read(&bytes, 0).unwrap();
        assert_eq!(p.kind, ContainerKind::Paging);
        assert!(p.text().contains("page file"));
        assert!(!p.text().contains("Wariant"));
        assert!(
            serde_json::to_value(&p)
                .unwrap()
                .get("hibernation_scope")
                .is_none()
        );
    }

    #[test]
    fn scope_describes_capabilities_only_even_with_identical_descriptors() {
        for (code, name, uses, label) in [
            (
                1,
                "full",
                "hibernate,hybrid_sleep,fast_startup",
                "The full variant",
            ),
            (2, "reduced", "fast_startup", "The reduced variant"),
        ] {
            for count in [1, LIMIT] {
                let mut bytes = fixture(count);
                bytes[8] = code;
                let h = Container::read(&bytes, 0).unwrap();
                let json = serde_json::to_value(&h).unwrap();
                assert!(json.get("paging_blocks").is_none());
                let scope = &json["hibernation_scope"];
                assert_eq!(scope["file_type"], name);
                assert_eq!(
                    scope["supported_uses"],
                    serde_json::json!(uses.split(',').collect::<Vec<_>>())
                );
                assert_eq!(scope["user_session_confirmed"], false);
                assert!(h.text().contains(label));
                assert!(h.text().contains("does not confirm a full user session"));
            }
        }
    }

    #[test]
    fn unsupported_codes_never_default_to_a_known_scope() {
        for code in [0u32, 3, 257, 65538, u32::MAX] {
            let mut bytes = fixture(1);
            bytes[8..12].copy_from_slice(&code.to_le_bytes());
            let err = Container::read(&bytes, 0).unwrap_err().to_string();
            assert!(err.contains(&format!("code {code}.")));
            assert!(err.contains("DFHIB001"));
        }
    }

    fn paging(slots: &[u32]) -> Vec<u8> {
        let mut bytes = b"DFSWP001".to_vec();
        bytes.extend(0u32.to_le_bytes());
        bytes.extend((slots.len() as u32).to_le_bytes());
        for slot in slots {
            bytes.extend(b"SBLK");
            bytes.extend(slot.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn sparse_slots_do_not_imply_byte_positions_or_owners() {
        let slots = [0, 4, 1099, u32::MAX];
        let bytes = paging(&slots);
        let map = Container::read(&bytes, 3).unwrap();
        assert_eq!(map.paging_blocks.len(), 4);
        for (index, slot) in slots.into_iter().enumerate() {
            let item = &map.paging_blocks[index];
            let pos = 16 + 8 * index;
            assert_eq!(item.slot, slot);
            assert_eq!(item.descriptor_offset_bytes, pos);
            assert_eq!(item.image_offset_bytes, 3 + pos as u64);
            assert_eq!(item.descriptor_length_bytes, 8);
            assert_eq!(item.descriptor_sha256, hash(&bytes[pos..pos + 8]));
            assert_eq!(item.assignment, "unassigned");
        }
        assert!(
            map.text().contains(
                "Block 4294967295 · image 43 B · mock 40 B · descriptor 8 B · unassigned"
            )
        );
    }

    #[test]
    fn paging_map_covers_the_last_descriptor_at_the_limit() {
        let bytes = paging(&(0..LIMIT).collect::<Vec<_>>());
        let map = Container::read(&bytes, 0).unwrap();
        assert_eq!(map.paging_blocks.len(), 256);
        assert_eq!(map.text().matches("unassigned").count(), 256);
        let last = map.paging_blocks.last().unwrap();
        assert_eq!(last.image_offset_bytes, 2056);
        assert_eq!(last.descriptor_sha256, hash(&bytes[2056..]));
        assert!(Container::read(&bytes, u64::MAX - 2063).is_err());
    }

    #[test]
    fn invalid_last_descriptor_rejects_the_entire_paging_map() {
        for slots in [[0, 5, 5], [0, 5, 4]] {
            let err = Container::read(&paging(&slots), 1).unwrap_err();
            assert!(err.to_string().contains("[order]"));
        }
        let mut bytes = paging(&[0, 5, 6]);
        bytes[32] = b'H';
        assert!(
            Container::read(&bytes, 1)
                .unwrap_err()
                .to_string()
                .contains("[marker]")
        );
    }

    #[test]
    fn exact_missing_span_for_every_cut_and_for_a_short_image() {
        for bytes in [fixture(LIMIT), paging(&(0..LIMIT).collect::<Vec<_>>())] {
            for cut in 0..bytes.len() {
                let end = if cut < HEADER { HEADER } else { bytes.len() };
                let err = Container::read(&bytes[..cut], 17).unwrap_err();
                assert!(err.to_string().ends_with(&format!(
                    "Mock [{cut},{end}), image [{},{})",
                    17 + cut,
                    17 + end
                )));
            }
        }
        assert!(check_extent(17, 3, 14).is_ok());
        for (size, first) in [(0, 0), (3, 0), (34, 31)] {
            let err = check_extent(size, 3, 32).unwrap_err();
            assert!(
                err.to_string()
                    .ends_with(&format!("Mock [{first},32), image [{},35)", first + 3))
            );
        }
        assert!(
            check_extent(3, u64::MAX, 1)
                .unwrap_err()
                .to_string()
                .contains("[offset]")
        );
    }

    #[test]
    fn issue_identifies_the_field_or_conflicting_pair() {
        for (pos, value, span) in [
            (7, 0, "[0,8)"),
            (8, 1, "[8,12)"),
            (12, 0, "[12,16)"),
            (12, 1, "[24,32)"),
            (24, 0, "[24,28)"),
            (28, 1, "[20,32)"),
        ] {
            let mut bytes = paging(&[1, 2]);
            bytes[pos] = value;
            let err = Container::read(&bytes, 3).unwrap_err();
            assert!(err.to_string().contains(&format!("Mock {span},")));
        }
    }

    #[test]
    fn repeated_maps_match_and_the_table_hash_is_independent_of_location() {
        let bytes = paging(&[1, 2, 9]);
        let first = Container::read(&bytes, 3).unwrap();
        let again = Container::read(&bytes, 3).unwrap();
        assert_eq!(
            serde_json::to_vec(&first).unwrap(),
            serde_json::to_vec(&again).unwrap()
        );
        assert_eq!(first.text(), again.text());
        let moved = Container::read(&bytes, 7).unwrap();
        assert_ne!(first.paging_blocks, moved.paging_blocks);
        assert_eq!(first.descriptors_sha256, moved.descriptors_sha256);
        assert_eq!(first.descriptors_sha256, hash(&bytes[16..]));
        assert_ne!(
            first.descriptors_sha256,
            Container::read(&paging(&[1, 3, 9]), 3)
                .unwrap()
                .descriptors_sha256
        );
    }

    #[test]
    fn no_partial_recognition_or_trailing_bytes() {
        let mut bytes = fixture(LIMIT);
        assert_eq!(Container::read(&bytes, 0).unwrap().descriptor_count, LIMIT);
        for end in 0..bytes.len() {
            assert!(Container::read(&bytes[..end], 0).is_err());
        }
        bytes.push(0);
        assert!(Container::read(&bytes, 0).is_err());
        assert!(Container::read(&fixture(0), 0).is_err());
        assert!(Container::read(&fixture(LIMIT + 1), 0).is_err());
    }

    #[test]
    fn rejects_wrong_version_mixed_rows_and_bad_order() {
        for (pos, value) in [
            (0, 0),
            (7, b'2'),
            (8, 3),
            (15, 255),
            (24, b'S'),
            (28, 0),
            (20, 2),
        ] {
            let mut bytes = fixture(2);
            bytes[pos] = value;
            assert!(Container::read(&bytes, 0).is_err(), "byte {pos}");
        }
    }
}
