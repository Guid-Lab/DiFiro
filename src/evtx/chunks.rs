//! EV-04: 64 KiB chunks and their checksums. Each chunk is checked on its
//! own, so damage in one chunk never removes another chunk or its records,
//! and never gives a full success.
use super::{
    CHUNK_HEADER, CHUNK_SIZE, Finding, HEADER_BLOCK, crc32, header::FileHeader, hex, records,
    u32_at, u64_at,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

pub const SIGNATURE: &[u8; 8] = b"ElfChnk\0";

#[derive(Serialize, Debug, Clone, Default)]
pub struct Chunk {
    pub index: u64,
    /// Offset of the chunk in the file.
    pub offset: u64,
    /// Bytes present (65536 unless the file ends early).
    pub size: usize,
    /// "ok", "empty" (all zero), "damaged" or "truncated".
    pub state: &'static str,
    /// The chunk lies past the count in the file header.
    pub beyond_count: bool,
    pub sha256: String,
    pub signature_hex: String,
    pub first_record_id: u64,
    pub last_record_id: u64,
    pub header_size: u32,
    pub last_record_offset: u32,
    pub free_space_offset: u32,
    pub header_checksum_ok: bool,
    pub header_checksum_stored: String,
    pub header_checksum_computed: String,
    pub records_checksum_ok: bool,
    pub records_checksum_stored: String,
    /// Empty when the free space offset is out of range.
    pub records_checksum_computed: String,
    /// Records were walked (signature present, free space offset valid).
    pub records_walked: bool,
    pub record_count: usize,
    pub records_first_id: Option<u64>,
    pub records_last_id: Option<u64>,
    /// Bytes before the free space offset left unread after a bad record.
    pub unread_bytes: usize,
    /// Findings about the chunk container.
    pub findings: Vec<Finding>,
    /// Findings about its records (EV-05).
    pub record_findings: Vec<Finding>,
}

/// Checks one chunk read from file offset `offset`.
pub fn check(b: &[u8], index: u64, offset: u64, count: u16) -> (Chunk, Vec<records::Record>) {
    let mut c = Chunk {
        index,
        offset,
        size: b.len(),
        beyond_count: index >= count as u64,
        sha256: format!("{:x}", Sha256::digest(b)),
        signature_hex: hex(&b[..b.len().min(8)]),
        ..Chunk::default()
    };
    if b.iter().all(|x| *x == 0) && b.len() == CHUNK_SIZE {
        c.state = "empty";
        return (c, Vec::new());
    }
    if b.len() < CHUNK_SIZE {
        c.state = "truncated";
        c.findings.push(Finding::anomaly(
            "chunk_truncated",
            format!(
                "Chunk {index}: file ends after {} B of {CHUNK_SIZE} B; chunk not checked",
                b.len()
            ),
        ));
        return (c, Vec::new());
    }
    let f = &mut c.findings;
    if &b[..8] != SIGNATURE {
        f.push(Finding::anomaly(
            "chunk_signature",
            format!(
                "Chunk {index}: signature {} instead of ElfChnk; chunk not read",
                c.signature_hex
            ),
        ));
        c.state = "damaged";
        return (c, Vec::new());
    }
    c.first_record_id = u64_at(b, 24);
    c.last_record_id = u64_at(b, 32);
    c.header_size = u32_at(b, 40);
    c.last_record_offset = u32_at(b, 44);
    c.free_space_offset = u32_at(b, 48);
    let stored = u32_at(b, 124);
    let computed = crc32(&[&b[..120], &b[128..CHUNK_HEADER]]);
    c.header_checksum_stored = format!("{stored:08x}");
    c.header_checksum_computed = format!("{computed:08x}");
    c.header_checksum_ok = stored == computed;
    if !c.header_checksum_ok {
        f.push(Finding::anomaly(
            "chunk_header_checksum",
            format!(
                "Chunk {index}: header CRC32 {} instead of the stored {}",
                c.header_checksum_computed, c.header_checksum_stored
            ),
        ));
    }
    if c.header_size != 128 {
        f.push(Finding::anomaly(
            "chunk_header_size",
            format!(
                "Chunk {index}: header size {} instead of 128",
                c.header_size
            ),
        ));
    }
    let free = c.free_space_offset as usize;
    c.records_checksum_stored = format!("{:08x}", u32_at(b, 52));
    let mut recs = Vec::new();
    if !(CHUNK_HEADER..=CHUNK_SIZE).contains(&free) {
        f.push(Finding::anomaly(
            "chunk_free_space",
            format!(
                "Chunk {index}: free space start {free} outside the range {CHUNK_HEADER}–{CHUNK_SIZE}; records not read"
            ),
        ));
    } else {
        let rc = crc32(&[&b[CHUNK_HEADER..free]]);
        c.records_checksum_computed = format!("{rc:08x}");
        c.records_checksum_ok = rc == u32_at(b, 52);
        if !c.records_checksum_ok {
            f.push(Finding::anomaly(
                "chunk_records_checksum",
                format!(
                    "Chunk {index}: record data CRC32 {} instead of the stored {}",
                    c.records_checksum_computed, c.records_checksum_stored
                ),
            ));
        }
        if free < CHUNK_SIZE && b[free..].iter().any(|x| *x != 0) {
            f.push(Finding::info(
                "chunk_slack_nonzero",
                format!(
                    "Chunk {index}: nonzero bytes after the free space ({free}); they may be remnants of older records"
                ),
            ));
        }
        let w = records::walk(b, index, offset, free);
        c.records_walked = true;
        c.record_count = w.records.len();
        c.records_first_id = w.first_id;
        c.records_last_id = w.last_id;
        c.unread_bytes = w.unread;
        c.record_findings = w.findings.clone();
        c.record_findings
            .extend(records::against_header(b, index, &w));
        recs = w.records;
    }
    c.state = if c.findings.iter().any(|x| x.kind == "anomaly") {
        "damaged"
    } else {
        "ok"
    };
    (c, recs)
}

/// Findings that need the whole file: size against the chunk count.
pub fn file_findings(h: &FileHeader, chunks: &[Chunk], size: u64) -> Vec<Finding> {
    let mut out = Vec::new();
    let expected = HEADER_BLOCK as u64 + h.chunk_count as u64 * CHUNK_SIZE as u64;
    if size < expected {
        out.push(Finding::anomaly(
            "file_size_chunks",
            format!(
                "Header declares {} chunks ({expected} B), file has {size} B; chunks are missing",
                h.chunk_count
            ),
        ));
    }
    let beyond = chunks.iter().filter(|c| c.beyond_count).count();
    if beyond > 0 {
        let used = chunks
            .iter()
            .filter(|c| c.beyond_count && c.state != "empty")
            .count();
        out.push(Finding::info(
            "chunks_beyond_count",
            format!(
                "Past the chunk count in the header there are {beyond} more chunks, including {used} non-empty"
            ),
        ));
    }
    if let Some(c) = chunks
        .iter()
        .find(|c| !c.beyond_count && c.state == "empty")
    {
        out.push(Finding::anomaly(
            "chunk_empty_within_count",
            format!(
                "Chunk {} is within the chunk count in the header but is empty (all zeros)",
                c.index
            ),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::{Keep, sample, scan};
    use super::*;

    fn codes(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.code).collect()
    }

    #[test]
    fn clean_chunk() {
        let (c, r) = check(&sample::chunk(&[1, 2]), 0, 4096, 1);
        assert_eq!(c.state, "ok", "{:?}", c.findings);
        assert!(c.header_checksum_ok && c.records_checksum_ok);
        assert!(c.record_findings.is_empty());
        assert_eq!(r.len(), 2);
        assert!(!c.beyond_count);
    }

    #[test]
    fn checksums_and_layout() {
        let mut b = sample::chunk(&[1, 2]);
        b[CHUNK_HEADER + 30] ^= 0xff; // event data changed, header kept
        let (c, r) = check(&b, 0, 4096, 1);
        assert_eq!(codes(&c.findings), ["chunk_records_checksum"]);
        assert_eq!((c.state, r.len()), ("damaged", 2));

        let mut b = sample::chunk(&[1, 2]);
        b[200] = 1; // string table changed without a new header sum
        b[60000] = 7;
        assert_eq!(
            codes(&check(&b, 0, 0, 1).0.findings),
            ["chunk_header_checksum", "chunk_slack_nonzero"]
        );

        let mut b = sample::chunk(&[1]);
        b[48..52].copy_from_slice(&100u32.to_le_bytes());
        b[40] = 64;
        sample::seal_chunk_header(&mut b);
        let (c, r) = check(&b, 0, 0, 1);
        assert_eq!(
            codes(&c.findings),
            ["chunk_header_size", "chunk_free_space"]
        );
        assert!(!c.records_walked && r.is_empty());

        let mut b = sample::chunk(&[1]);
        b[0] = b'X';
        let (c, _) = check(&b, 0, 0, 1);
        assert_eq!(
            (c.state, codes(&c.findings)),
            ("damaged", vec!["chunk_signature"])
        );

        let (c, _) = check(&vec![0; CHUNK_SIZE], 3, 0, 2);
        assert_eq!((c.state, c.beyond_count), ("empty", true));
        let (c, _) = check(&sample::chunk(&[1])[..1000], 0, 0, 1);
        assert_eq!(c.state, "truncated");
    }

    #[test]
    fn damaged_second_chunk_keeps_the_first() {
        let d = sample::dir("chunk2");
        let mut f = sample::file();
        let second = HEADER_BLOCK + CHUNK_SIZE;
        f[second + CHUNK_HEADER + 40] ^= 0x55;
        let p = sample::write(&d, "a.evtx", &f);
        let s = scan(&p, Keep::All).unwrap();
        assert_eq!(s.chunks[0].state, "ok");
        assert_eq!(s.chunks[1].state, "damaged");
        assert_eq!(s.chunk_state(), "anomalies");
        assert_eq!(s.records.iter().filter(|r| r.chunk == 0).count(), 3);
        assert_eq!(codes(&s.record_findings), ["records_in_damaged_chunk"]);

        // A missing chunk: the file ends inside chunk 1.
        let p = sample::write(&d, "b.evtx", &f[..second + 100]);
        let s = scan(&p, Keep::All).unwrap();
        assert_eq!(s.chunks[1].state, "truncated");
        assert_eq!(codes(&s.chunk_findings), ["file_size_chunks"]);
        assert_eq!(s.records.len(), 3);
        assert_eq!(s.chunk_state(), "anomalies");
        assert_eq!(s.record_state(), "anomalies");
    }

    #[test]
    fn chunks_past_the_count_and_empty_chunks() {
        let d = sample::dir("chunk3");
        let mut f = sample::file();
        f.extend(vec![0; CHUNK_SIZE]);
        let p = sample::write(&d, "a.evtx", &f);
        let s = scan(&p, Keep::None).unwrap();
        assert_eq!(codes(&s.chunk_findings), ["chunks_beyond_count"]);
        assert_eq!(s.chunk_state(), "ok");

        let mut f = sample::file_header(3, 7, 0);
        f.extend(sample::chunk(&[1, 2, 3]));
        f.extend(vec![0; CHUNK_SIZE]);
        f.extend(sample::chunk(&[4, 5, 6]));
        let p = sample::write(&d, "b.evtx", &f);
        let s = scan(&p, Keep::None).unwrap();
        assert_eq!(codes(&s.chunk_findings), ["chunk_empty_within_count"]);
        assert_eq!(s.record_state(), "ok", "{:?}", s.record_findings);
    }
}
