//! MFT-10 and MFT-11. A bounded sequence beginning at a USN_RECORD_COMMON_HEADER.
//! No leading cursor, sparse journal holes, or search for a plausible next header.
use crate::{hash, hive::header::Filetime};
use serde::Serialize;

const LIMIT: usize = 128;

#[derive(Debug, Serialize)]
pub struct Journal {
    pub records: Vec<UsnRecord>,
    pub remainder: Option<UsnRemainder>,
}

#[derive(Debug, Serialize)]
pub struct UsnRecord {
    pub offset_in_range: usize,
    pub length_bytes: usize,
    pub major: u16,
    pub minor: u16,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change: Option<UsnChange>,
    pub issue: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct UsnRemainder {
    pub offset_in_range: usize,
    pub length_bytes: usize,
    pub sha256: String,
    pub issue: &'static str,
}

// Microsoft Learn, USN_RECORD_V2/V3/V4, Reason. Preserve every other bit.
const REASONS: &[(u32, &str)] = &[
    (0x00000001, "DATA_OVERWRITE"),
    (0x00000002, "DATA_EXTEND"),
    (0x00000004, "DATA_TRUNCATION"),
    (0x00000010, "NAMED_DATA_OVERWRITE"),
    (0x00000020, "NAMED_DATA_EXTEND"),
    (0x00000040, "NAMED_DATA_TRUNCATION"),
    (0x00000100, "FILE_CREATE"),
    (0x00000200, "FILE_DELETE"),
    (0x00000400, "EA_CHANGE"),
    (0x00000800, "SECURITY_CHANGE"),
    (0x00001000, "RENAME_OLD_NAME"),
    (0x00002000, "RENAME_NEW_NAME"),
    (0x00004000, "INDEXABLE_CHANGE"),
    (0x00008000, "BASIC_INFO_CHANGE"),
    (0x00010000, "HARD_LINK_CHANGE"),
    (0x00020000, "COMPRESSION_CHANGE"),
    (0x00040000, "ENCRYPTION_CHANGE"),
    (0x00080000, "OBJECT_ID_CHANGE"),
    (0x00100000, "REPARSE_POINT_CHANGE"),
    (0x00200000, "STREAM_CHANGE"),
    (0x00400000, "TRANSACTED_CHANGE"),
    (0x00800000, "INTEGRITY_CHANGE"),
    (0x80000000, "CLOSE"),
];

#[derive(Debug, Serialize)]
pub struct UsnChange {
    pub reason_mask: u32,
    pub reasons: Vec<&'static str>,
    pub unknown_mask: u32,
    pub timestamp: Option<Filetime>,
}

impl UsnChange {
    // layout() has already checked the complete fixed and variable parts.
    pub(crate) fn decode(bytes: &[u8], major: u16) -> Self {
        let at = match major {
            2 => 40,
            3 => 56,
            4 => 48,
            _ => unreachable!("checked USN version"),
        };
        let timestamp = (major != 4)
            .then(|| Filetime::new(u64::from_le_bytes(bytes[at - 8..at].try_into().unwrap())));
        let reason_mask = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let mut unknown_mask = reason_mask;
        let mut reasons = Vec::new();
        for &(bit, name) in REASONS {
            if reason_mask & bit != 0 {
                reasons.push(name);
                unknown_mask &= !bit;
            }
        }
        Self {
            reason_mask,
            reasons,
            unknown_mask,
            timestamp,
        }
    }

    fn complete(&self) -> bool {
        self.reason_mask != 0
            && self.unknown_mask == 0
            && self.timestamp.as_ref().is_some_and(|t| t.utc.is_some())
    }

    fn describe(&self, text: &mut String) {
        use std::fmt::Write;
        write!(
            text,
            "\r\nMask 0x{:08X} · {}",
            self.reason_mask,
            self.reasons.join(", ")
        )
        .unwrap();
        if self.reason_mask == 0 {
            text.push_str("no reason indicated");
        }
        if self.unknown_mask != 0 {
            write!(text, " · unrecognized bits 0x{:08X}", self.unknown_mask).unwrap();
        }
        if let Some(t) = &self.timestamp {
            write!(
                text,
                " · FILETIME {} · {}",
                t.raw,
                t.utc.as_deref().unwrap_or("time not determined")
            )
            .unwrap();
        } else {
            text.push_str(" · version 4 contains no time");
        }
    }
}

fn word(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

// Check the variable part inside the declared record, never in the next record.
pub(crate) fn layout(bytes: &[u8], major: u16, minor: u16) -> Option<&'static str> {
    match (major, minor) {
        (2 | 3, 0) => {
            let fixed = if major == 2 { 60 } else { 76 };
            if bytes.len() < fixed {
                return Some("short_record");
            }
            let length = usize::from(word(bytes, fixed - 4));
            let offset = usize::from(word(bytes, fixed - 2));
            if offset < fixed
                || !offset.is_multiple_of(2)
                || length == 0
                || !length.is_multiple_of(2)
                || offset + length > bytes.len()
                || bytes.len() - (offset + length) >= 8
            {
                return Some("name_bounds");
            }
            None
        }
        (4, 0) => {
            if bytes.len() < 64 {
                return Some("short_record");
            }
            let count = usize::from(word(bytes, 60));
            let size = usize::from(word(bytes, 62));
            (count == 0 || size != 16 || 64 + count * size != bytes.len())
                .then_some("extent_bounds")
        }
        _ => Some("unsupported_version"),
    }
}

pub(crate) fn frame(bytes: &[u8]) -> Result<&[u8], &'static str> {
    let Some(header) = bytes.first_chunk::<8>() else {
        return Err("short_header");
    };
    let length = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
    if length < 8 || !length.is_multiple_of(8) {
        return Err("invalid_length");
    }
    bytes.get(..length).ok_or("truncated_record")
}

impl Journal {
    pub(super) fn read(bytes: &[u8]) -> Self {
        let mut records = Vec::new();
        let mut offset = 0;
        while offset < bytes.len() {
            let rest = &bytes[offset..];
            let next = if records.len() == LIMIT {
                Err("record_limit")
            } else {
                frame(rest)
            };
            let record = match next {
                Ok(r) => r,
                Err(issue) => {
                    return Self {
                        records,
                        remainder: Some(UsnRemainder {
                            offset_in_range: offset,
                            length_bytes: rest.len(),
                            sha256: hash(rest),
                            issue,
                        }),
                    };
                }
            };
            let major = word(record, 4);
            let minor = word(record, 6);
            records.push(UsnRecord {
                offset_in_range: offset,
                length_bytes: record.len(),
                major,
                minor,
                sha256: hash(record),
                change: None,
                issue: layout(record, major, minor),
            });
            offset += record.len();
        }
        Self {
            records,
            remainder: None,
        }
    }

    pub(crate) fn complete(&self) -> bool {
        !self.records.is_empty()
            && self.remainder.is_none()
            && self.records.iter().all(|r| r.issue.is_none())
    }

    pub(super) fn changes(bytes: &[u8]) -> Self {
        let mut journal = Self::read(bytes);
        for r in &mut journal.records {
            if r.issue.is_none() {
                let start = r.offset_in_range;
                r.change = Some(UsnChange::decode(
                    &bytes[start..start + r.length_bytes],
                    r.major,
                ));
            }
        }
        journal
    }

    pub(crate) fn changes_complete(&self) -> bool {
        self.complete()
            && self
                .records
                .iter()
                .all(|r| r.change.as_ref().is_some_and(UsnChange::complete))
    }

    pub(super) fn text(&self, changes: bool) -> String {
        let mut text = String::from("\r\nUSN · offsets in bytes from the start of the range.");
        if changes {
            text.push_str(" Flags of one entry can accumulate. Their count does not give the number of operations. The time refers to the entry.");
            if !self.changes_complete() {
                text.push_str("\r\nIncomplete read of USN changes.");
            }
        } else {
            text.push_str(" Only the record layout was checked.");
        }
        if !self.complete() {
            text.push_str(
                "\r\nIncomplete USN read. Further boundaries depend on the declared lengths.",
            );
        }
        for r in &self.records {
            text.push_str(&format!(
                "\r\n+{} B · {} B · USN {}.{} · {} · SHA-256 {}",
                r.offset_in_range,
                r.length_bytes,
                r.major,
                r.minor,
                r.issue.unwrap_or("layout matches"),
                r.sha256
            ));
            if let Some(change) = &r.change {
                change.describe(&mut text);
            }
        }
        if let Some(tail) = &self.remainder {
            text.push_str(&format!(
                "\r\n+{} B · {} B · unrecognized remainder · {} · SHA-256 {}",
                tail.offset_in_range, tail.length_bytes, tail.issue, tail.sha256
            ));
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(major: u8) -> Vec<u8> {
        let mut r = vec![0; if major == 2 { 64 } else { 80 }];
        r[0] = r.len() as u8;
        r[4] = major;
        if major == 4 {
            r[60] = 1;
            r[62] = 16;
            r[72] = 1;
        } else {
            let base = r.len() - 4;
            r[base - 4] = 2;
            r[base - 2] = base as u8;
            r[base] = b'A';
        }
        r
    }

    #[test]
    fn recognized_layouts_and_shifted_name() {
        let mut v3 = sample(3);
        v3[74] = 78;
        v3.swap(76, 78);
        let j = Journal::read(&[sample(2), sample(4), v3].concat());
        assert!(j.complete());
        assert_eq!(j.records[2].offset_in_range, 144);
        assert!(j.text(false).contains("USN 4.0"));
    }

    #[test]
    fn unknown_version_skips_exactly_one_declared_span() {
        for (major, minor) in [(7, 0), (2, 1)] {
            let mut opaque = vec![0; 72];
            opaque[0] = 72;
            opaque[4] = major;
            opaque[6] = minor;
            opaque[8..].copy_from_slice(&sample(2));
            let j = Journal::read(&[sample(3), opaque.clone(), sample(2)].concat());
            assert!(!j.complete());
            assert_eq!(j.records.len(), 3);
            assert_eq!(j.records[1].issue, Some("unsupported_version"));
            assert_eq!(j.records[1].sha256, hash(&opaque));
            assert_eq!(j.records[2].offset_in_range, 152);
            assert_eq!(j.records[2].issue, None);
        }
    }

    #[test]
    fn invalid_length_preserves_entire_tail_without_resync() {
        for len in [0u32, 1, 7, 9, 80, u32::MAX - 7] {
            let mut tail = vec![0; 8];
            tail[..4].copy_from_slice(&len.to_le_bytes());
            tail.extend(sample(2));
            let j = Journal::read(&[sample(4), tail.clone()].concat());
            assert!(!j.complete());
            assert_eq!(j.records.len(), 1);
            let rem = j.remainder.unwrap();
            assert_eq!((rem.offset_in_range, rem.length_bytes), (80, 72));
            assert_eq!(rem.sha256, hash(&tail));
        }
    }

    #[test]
    fn every_cut_and_variable_part_is_bounded() {
        for major in [2, 3, 4] {
            let data = sample(major);
            for end in 0..data.len() {
                let j = Journal::read(&data[..end]);
                assert!(!j.complete());
                if end > 0 {
                    assert_eq!(j.remainder.unwrap().length_bytes, end);
                }
            }
            for at in if major == 4 {
                60..64
            } else {
                data.len() - 8..data.len() - 4
            } {
                let mut bad = data.clone();
                bad[at] = 255;
                let j = Journal::read(&[bad, sample(2)].concat());
                assert!(!j.complete());
                assert!(j.records[0].issue.is_some());
                assert_eq!(j.records[1].issue, None);
            }
            let j = Journal::read(&[8, 0, 0, 0, major, 0, 0, 0]);
            assert_eq!(j.records[0].issue, Some("short_record"));
        }
    }

    #[test]
    fn limit_never_discards_unprocessed_bytes() {
        assert!(Journal::read(&sample(2).repeat(LIMIT)).complete());
        let j = Journal::read(&sample(2).repeat(LIMIT + 1));
        assert!(!j.complete());
        let rem = j.remainder.unwrap();
        assert_eq!(rem.issue, "record_limit");
        assert_eq!(rem.sha256, hash(&sample(2)));
    }

    fn event(major: u8, mask: u32, ticks: u64) -> Vec<u8> {
        let mut r = sample(major);
        let at = if major == 2 { 32 } else { 48 };
        if major == 4 {
            r[40..48].copy_from_slice(&ticks.to_le_bytes()); // USN, never time
            r[48..52].copy_from_slice(&mask.to_le_bytes());
        } else {
            r[at..at + 8].copy_from_slice(&ticks.to_le_bytes());
            r[at + 8..at + 12].copy_from_slice(&mask.to_le_bytes());
        }
        r
    }

    #[test]
    fn accumulated_reasons_share_exactly_one_time_and_one_record() {
        let bytes = event(2, 0x80000100, 116444736012345678);
        let j = Journal::changes(&bytes);
        assert!(j.changes_complete());
        assert_eq!(j.records.len(), 1);
        let c = j.records[0].change.as_ref().unwrap();
        assert_eq!(c.reasons, ["FILE_CREATE", "CLOSE"]);
        assert_eq!(
            c.timestamp.as_ref().unwrap().utc.as_deref(),
            Some("1970-01-01T00:00:01.2345678Z")
        );
        assert_eq!(j.text(true).matches("Mask ").count(), 1);
        let legacy = Journal::read(&bytes);
        assert!(!serde_json::to_string(&legacy).unwrap().contains("change"));
    }

    #[test]
    fn reasons_partition_all_bits_including_unsigned_close() {
        for bit in 0..32 {
            let mask = 1u32 << bit;
            let known = mask & 0x80ff_ff77 != 0;
            let j = Journal::changes(&event(3, mask, 1));
            let c = j.records[0].change.as_ref().unwrap();
            assert_eq!(j.changes_complete(), known);
            assert_eq!(c.reasons.len(), usize::from(known));
            assert_eq!(c.unknown_mask, if known { 0 } else { mask });
        }
        let j = Journal::changes(&event(3, 0x40001000, 1));
        let c = j.records[0].change.as_ref().unwrap();
        assert_eq!(c.reasons, ["RENAME_OLD_NAME"]);
        assert_eq!(c.unknown_mask, 0x40000000);
        assert!(!j.changes_complete());
        assert!(!Journal::changes(&event(2, 0, 1)).changes_complete());
    }

    #[test]
    fn v4_never_inherits_a_time_from_usn_or_a_neighbour() {
        let j = Journal::changes(&[event(4, 2, 1), event(3, 0x2000, 1)].concat());
        assert!(j.complete());
        assert!(!j.changes_complete());
        let c = j.records[0].change.as_ref().unwrap();
        assert_eq!(c.reasons, ["DATA_EXTEND"]);
        assert!(c.timestamp.is_none());
        assert!(j.records[1].change.as_ref().unwrap().complete());
    }

    #[test]
    fn unusable_time_keeps_every_input_bit() {
        for ticks in [0, u64::MAX, 2650467744000000000] {
            let j = Journal::changes(&event(3, 1, ticks));
            assert!(!j.changes_complete());
            let t = j.records[0]
                .change
                .as_ref()
                .unwrap()
                .timestamp
                .as_ref()
                .unwrap();
            assert_eq!(t.raw, ticks.to_string());
            assert!(t.utc.is_none());
        }
    }

    #[test]
    fn bad_layout_never_yields_change_fields() {
        for index in [4, 6, 56, 58] {
            let mut r = event(2, 256, 1);
            r[index] = 255;
            let j = Journal::changes(&[r, event(3, 2, 1)].concat());
            assert!(!j.changes_complete());
            assert!(j.records[0].change.is_none());
            assert_eq!(
                j.records[1].change.as_ref().unwrap().reasons,
                ["DATA_EXTEND"]
            );
        }
    }
}
