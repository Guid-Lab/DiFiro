//! MFT-15. Preserve physical order, including damaged slots and a short tail.
//! A record number from the header is never a key into this export.
use super::{FileSegment, Header};
use crate::{Result, ensure, hash};
use serde::Serialize;
use std::fmt::Write;

const MAX_ROWS: usize = 128;

#[derive(Debug, Serialize)]
pub struct FileExport {
    pub record_bytes: usize,
    pub active: usize,
    pub free: usize,
    pub unreadable: usize,
    pub rows: Vec<ExportRow>,
}

#[derive(Debug, Serialize)]
pub struct ExportRow {
    pub offset_in_range: usize,
    pub length_bytes: usize,
    pub raw_sha256: String,
    pub restored_sha256: Option<String>,
    pub issue: Option<&'static str>,
    pub header: Option<Header>,
}

impl FileExport {
    pub(crate) fn read(bytes: &[u8], size: usize) -> Result<Self> {
        ensure(
            matches!(size, 1024 | 4096),
            "MFT [size] A 1024 or 4096 B record is required",
        )?;
        ensure(
            !bytes.is_empty() && bytes.len() <= size * MAX_ROWS,
            "MFT [export_limit] Specify 1 to 128 records, including a partial trailing one",
        )?;
        let mut export = Self {
            record_bytes: size,
            active: 0,
            free: 0,
            unreadable: 0,
            rows: Vec::new(),
        };
        for (i, raw) in bytes.chunks(size).enumerate() {
            let mut row = ExportRow {
                offset_in_range: i * size,
                length_bytes: raw.len(),
                raw_sha256: hash(raw),
                restored_sha256: None,
                issue: None,
                header: None,
            };
            if raw.len() != size {
                row.issue = Some("short_record");
            } else if !raw.starts_with(b"FILE") {
                row.issue = Some("signature");
            } else if let Ok(segment) = FileSegment::check(raw) {
                row.issue = segment.issue;
                row.header = segment.header;
                row.restored_sha256 = segment.restored_sha256;
            } else {
                row.issue = Some("outside_profile");
            }
            match &row.header {
                Some(h) if h.in_use => export.active += 1,
                Some(_) => export.free += 1,
                None => export.unreadable += 1,
            }
            export.rows.push(row);
        }
        Ok(export)
    }

    pub(crate) fn text(&self) -> String {
        let mut s = format!(
            "\r\nFILE header export · record {} B · active {} · free {} · unreadable {}\r\nOffsets from the start of the range. The number comes from the header. A free record does not confirm that a file was deleted.",
            self.record_bytes, self.active, self.free, self.unreadable
        );
        if self.unreadable != 0 {
            s.push_str("\r\nIncomplete read of FILE headers.");
        }
        for r in &self.rows {
            let _ = write!(s, "\r\n+{} B · {} B · ", r.offset_in_range, r.length_bytes);
            if let Some(h) = &r.header {
                let _ = write!(
                    s,
                    "{} · number {} · sequence {} · flags 0x{:04X}",
                    if h.in_use { "active" } else { "free" },
                    h.record,
                    h.sequence,
                    h.flags
                );
            } else {
                let _ = write!(s, "unreadable ({})", r.issue.unwrap_or("unknown"));
            }
            let _ = write!(s, " · source SHA-256 {}", r.raw_sha256);
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::fixture;
    use super::*;

    #[test]
    fn repeated_header_numbers_and_corrupt_slots_preserve_order_and_bytes() {
        for size in [1024, 4096] {
            let active = fixture(size);
            let mut free = active.clone();
            free[22] = 2;
            let mut damaged = free.clone();
            damaged[size - 1] ^= 1;
            let bytes = [
                active.clone(),
                damaged.clone(),
                free.clone(),
                active[..17].to_vec(),
            ]
            .concat();
            let e = FileExport::read(&bytes, size).unwrap();
            assert_eq!((e.active, e.free, e.unreadable), (1, 1, 2));
            assert_eq!(e.rows.len(), 4);
            for (i, (r, b)) in e.rows.iter().zip(bytes.chunks(size)).enumerate() {
                assert_eq!((r.offset_in_range, r.length_bytes), (i * size, b.len()));
                assert_eq!(r.raw_sha256, hash(b));
                assert_eq!(r.header.is_some(), i % 2 == 0);
                assert_eq!(r.restored_sha256.is_some(), i % 2 == 0);
            }
            assert_eq!(e.rows[1].issue, Some("torn_record"));
            assert_eq!(e.rows[3].issue, Some("short_record"));
            assert_eq!(e.rows[2].header.as_ref().unwrap().flags, 2);
            assert!(e.text().contains("Incomplete read"));
        }
    }

    #[test]
    fn no_header_for_invalid_signature_array_or_active_zero_sequence() {
        for (p, reason) in [
            (0, "signature"),
            (4, "outside_profile"),
            (16, "active_zero_sequence"),
        ] {
            let mut b = fixture(1024);
            b[p] = 0;
            let e = FileExport::read(&b, 1024).unwrap();
            assert_eq!(e.rows[0].issue, Some(reason));
            assert_eq!(e.unreadable, 1);
            assert!(e.rows[0].header.is_none() && e.rows[0].restored_sha256.is_none());
        }
    }

    #[test]
    fn export_limit_includes_partial_rows_and_never_truncates() {
        let mut b = fixture(1024).repeat(MAX_ROWS);
        assert_eq!(FileExport::read(&b, 1024).unwrap().active, MAX_ROWS);
        b.push(0);
        assert!(FileExport::read(&b, 1024).is_err());
        assert!(FileExport::read(&[], 1024).is_err());
        for size in [0, 512, 2048, usize::MAX] {
            assert!(FileExport::read(&b, size).is_err());
        }
        // A 1024-byte prefix of a 4096-byte slot is not a standalone record.
        assert_eq!(FileExport::read(&b[..1024], 4096).unwrap().unreadable, 1);
    }
}
