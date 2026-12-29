//! EV-03: the file header in the first 4096 bytes. A damaged signature
//! and an unknown version are different results: the first rejects the
//! file, the second keeps the header but does not read the chunks.
use super::{Finding, HEADER_BLOCK, crc32, hex, u16_at, u32_at, u64_at};
use serde::Serialize;

/// Bytes the header fields and checksum occupy.
pub const USED: usize = 128;
pub const SIGNATURE: &[u8; 8] = b"ElfFile\0";
/// Bytes covered by the header checksum.
const CHECKED: usize = 120;
pub const FLAG_DIRTY: u32 = 0x1;
pub const FLAG_FULL: u32 = 0x2;

#[derive(Serialize, Debug, Clone, Default)]
pub struct FileHeader {
    /// "ok", "damaged" (most signature bytes match) or "absent".
    pub signature: &'static str,
    pub signature_hex: String,
    pub first_chunk: u64,
    pub last_chunk: u64,
    pub next_record_id: u64,
    pub header_size: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub block_size: u16,
    pub chunk_count: u16,
    /// Bytes 44..46: zero in every described file. Some descriptions read
    /// the count as 32 bits, so a non-zero value makes the count unsure.
    pub chunk_count_high: u16,
    pub flags: u32,
    pub dirty: bool,
    pub full: bool,
    pub checksum_stored: String,
    pub checksum_computed: String,
    pub checksum_ok: bool,
    /// Bytes of the header block present in the file (4096 when whole).
    pub block_read: usize,
    pub findings: Vec<Finding>,
    /// "ok", "anomalies" or "rejected".
    pub state: &'static str,
}

/// Reads the header from the bytes of the first block (may be shorter).
pub fn parse(b: &[u8]) -> FileHeader {
    let mut h = FileHeader {
        block_read: b.len(),
        ..FileHeader::default()
    };
    let sig = &b[..b.len().min(8)];
    h.signature_hex = hex(sig);
    let same = sig.iter().zip(SIGNATURE).filter(|(a, b)| a == b).count();
    h.signature = match same {
        8 => "ok",
        5..=7 => "damaged",
        _ => "absent",
    };
    match h.signature {
        "absent" => h.findings.push(Finding::anomaly(
            "not_evtx",
            format!(
                "No ElfFile signature (first bytes {}); this is not an EVTX file",
                h.signature_hex
            ),
        )),
        "damaged" => h.findings.push(Finding::anomaly(
            "signature_damaged",
            format!(
                "Damaged signature: {} instead of 456c6646696c6500 ({same} of 8 bytes match)",
                h.signature_hex
            ),
        )),
        _ => {}
    }
    if b.len() < USED {
        h.findings.push(Finding::anomaly(
            "header_truncated",
            format!("Header has {} B, at least {USED} B are required", b.len()),
        ));
        h.state = "rejected";
        return h;
    }
    h.first_chunk = u64_at(b, 8);
    h.last_chunk = u64_at(b, 16);
    h.next_record_id = u64_at(b, 24);
    h.header_size = u32_at(b, 32);
    h.minor_version = u16_at(b, 36);
    h.major_version = u16_at(b, 38);
    h.block_size = u16_at(b, 40);
    h.chunk_count = u16_at(b, 42);
    h.chunk_count_high = u16_at(b, 44);
    h.flags = u32_at(b, 120);
    h.dirty = h.flags & FLAG_DIRTY != 0;
    h.full = h.flags & FLAG_FULL != 0;
    let stored = u32_at(b, 124);
    let computed = crc32(&[&b[..CHECKED]]);
    h.checksum_stored = format!("{stored:08x}");
    h.checksum_computed = format!("{computed:08x}");
    h.checksum_ok = stored == computed;
    let f = &mut h.findings;
    if h.major_version != 3 {
        f.push(Finding::anomaly(
            "version_unsupported",
            format!(
                "Version {}.{}; only versions 3.1 and 3.2 are documented",
                h.major_version, h.minor_version
            ),
        ));
    } else if !matches!(h.minor_version, 1 | 2) {
        f.push(Finding::anomaly(
            "version_minor_unknown",
            format!(
                "Version 3.{}; only 3.1 and 3.2 are documented, the layout may differ",
                h.minor_version
            ),
        ));
    }
    if !h.checksum_ok {
        f.push(Finding::anomaly(
            "header_checksum",
            format!(
                "Header CRC32 {} differs from the stored {}",
                h.checksum_computed, h.checksum_stored
            ),
        ));
    }
    if h.header_size != USED as u32 {
        f.push(Finding::anomaly(
            "header_size",
            format!("Header size {} instead of {USED}", h.header_size),
        ));
    }
    if h.block_size as usize != HEADER_BLOCK {
        f.push(Finding::anomaly(
            "block_size",
            format!(
                "Header block size {} instead of {HEADER_BLOCK}",
                h.block_size
            ),
        ));
    }
    if h.chunk_count_high != 0 {
        f.push(Finding::anomaly(
            "chunk_count_high",
            format!(
                "Bytes 44–45 have the value {}; chunk count {} is uncertain",
                h.chunk_count_high, h.chunk_count
            ),
        ));
    }
    if h.chunk_count > 0
        && (h.first_chunk >= h.chunk_count as u64 || h.last_chunk >= h.chunk_count as u64)
    {
        f.push(Finding::anomaly(
            "chunk_numbers",
            format!(
                "Chunk numbers {}–{} exceed the chunk count {}",
                h.first_chunk, h.last_chunk, h.chunk_count
            ),
        ));
    }
    if h.dirty {
        f.push(Finding::info(
            "dirty",
            "File marked as not closed (dirty): the header may lag behind the chunks".into(),
        ));
    }
    if h.full {
        f.push(Finding::info("full", "File marked as full".into()));
    }
    if h.flags & !(FLAG_DIRTY | FLAG_FULL) != 0 {
        f.push(Finding::anomaly(
            "flags_unknown",
            format!("Undocumented flag bits: 0x{:08x}", h.flags),
        ));
    }
    if b[46..CHECKED].iter().any(|x| *x != 0) {
        f.push(Finding::info(
            "reserved_nonzero",
            "Undocumented header bytes 46–119 are not zero".into(),
        ));
    }
    if b.len() < HEADER_BLOCK {
        f.push(Finding::anomaly(
            "header_block_truncated",
            format!("Header block has {} B instead of {HEADER_BLOCK} B", b.len()),
        ));
    } else if b[USED..].iter().any(|x| *x != 0) {
        f.push(Finding::info(
            "tail_nonzero",
            "Bytes 128–4095 of the header block are not zero".into(),
        ));
    }
    h.state = if h.signature != "ok" {
        "rejected"
    } else if h.findings.iter().any(|x| x.kind == "anomaly") {
        "anomalies"
    } else {
        "ok"
    };
    h
}

#[cfg(test)]
mod tests {
    use super::super::sample;
    use super::*;

    fn codes(h: &FileHeader) -> Vec<&str> {
        h.findings.iter().map(|f| f.code).collect()
    }

    #[test]
    fn clean_header() {
        let h = parse(&sample::file_header(2, 7, 0));
        assert_eq!(h.state, "ok", "{:?}", h.findings);
        assert_eq!((h.major_version, h.minor_version), (3, 2));
        assert_eq!((h.chunk_count, h.next_record_id), (2, 7));
        assert!(h.checksum_ok);
    }

    #[test]
    fn damaged_signature_differs_from_wrong_version() {
        let mut b = sample::file_header(1, 2, 0);
        b[3] = b'X';
        sample::seal_header(&mut b);
        let h = parse(&b);
        assert_eq!((h.signature, h.state), ("damaged", "rejected"));
        assert_eq!(codes(&h), ["signature_damaged"]);

        let mut b = sample::file_header(1, 2, 0);
        b[38] = 4;
        sample::seal_header(&mut b);
        let h = parse(&b);
        assert_eq!((h.signature, h.state), ("ok", "anomalies"));
        assert_eq!(codes(&h), ["version_unsupported"]);

        let mut b = sample::file_header(1, 2, 0);
        b[36] = 9;
        sample::seal_header(&mut b);
        assert_eq!(codes(&parse(&b)), ["version_minor_unknown"]);
    }

    #[test]
    fn other_file_is_not_evtx() {
        let h = parse(b"MZ\x90\0\x03\0\0\0\x04\0\0\0\xff\xff");
        assert_eq!((h.signature, h.state), ("absent", "rejected"));
        assert_eq!(codes(&h), ["not_evtx", "header_truncated"]);
    }

    #[test]
    fn checksum_and_fields() {
        let mut b = sample::file_header(2, 7, 0);
        b[24] = 9; // next record id changed without a new checksum
        let h = parse(&b);
        assert_eq!(codes(&h), ["header_checksum"]);

        let mut b = sample::file_header(2, 7, FLAG_DIRTY | FLAG_FULL | 0x10);
        b[32] = 64;
        b[41] = 2;
        b[44] = 1;
        b[16] = 5;
        b[60] = 1;
        b[2000] = 1;
        sample::seal_header(&mut b);
        let h = parse(&b);
        assert_eq!(
            codes(&h),
            [
                "header_size",
                "block_size",
                "chunk_count_high",
                "chunk_numbers",
                "dirty",
                "full",
                "flags_unknown",
                "reserved_nonzero",
                "tail_nonzero"
            ]
        );
    }

    #[test]
    fn short_block() {
        let b = sample::file_header(1, 2, 0);
        let h = parse(&b[..1000]);
        assert_eq!(h.state, "anomalies");
        assert_eq!(codes(&h), ["header_block_truncated"]);
        assert_eq!(parse(&b[..100]).state, "rejected");
    }
}
