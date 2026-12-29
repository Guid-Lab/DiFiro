//! Windows XML Event Log files (group EV). Every reader works on a copy
//! or an export taken earlier and only opens it for reading. The file is
//! read once, chunk by chunk, so memory stays constant whatever its size.
//!
//! Format source: Joachim Metz, "Windows XML Event Log (EVTX) format",
//! libyal/libevtx, documentation/Windows XML Event Log (EVTX).asciidoc,
//! commit 64b1bf847df9830a9e31ead17436d26ff433e845 (GNU FDL 1.3), used as
//! a description only. CRC-32 as in RFC 1952. No code was copied.
pub mod accounts;
pub mod binxml;
pub mod chunks;
pub mod header;
pub mod hitreport;
pub mod pair;
pub mod plan;
pub mod records;
pub mod report;
pub mod rules;
pub mod scriptblock;
pub mod system;
pub mod window;

use crate::{Error, Result, steady::Steady};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{io::Read, path::Path};

/// Size of the file header block.
pub const HEADER_BLOCK: usize = 4096;
/// Size of one chunk.
pub const CHUNK_SIZE: usize = 65536;
/// Size of the chunk header (with the string and template tables).
pub const CHUNK_HEADER: usize = 512;
/// The header counts chunks in 16 bits, so a file never needs more than
/// 4 GiB of chunks; larger files are refused rather than half read.
pub const MAX_FILE: u64 = HEADER_BLOCK as u64 + 65_535 * CHUNK_SIZE as u64;

pub(crate) fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
pub(crate) fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
pub(crate) fn u64_at(b: &[u8], i: usize) -> u64 {
    let mut a = [0; 8];
    a.copy_from_slice(&b[i..i + 8]);
    u64::from_le_bytes(a)
}
pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
static CRC_TABLE: [u32; 256] = crc_table();

/// CRC-32 of RFC 1952 over the parts in order (start value 0, as the
/// format description puts it; the register is inverted inside).
pub fn crc32(parts: &[&[u8]]) -> u32 {
    let mut c = !0u32;
    for p in parts {
        for &b in *p {
            c = CRC_TABLE[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
        }
    }
    !c
}

#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Finding {
    /// "anomaly" breaks the expected layout, "info" only notes.
    pub kind: &'static str,
    pub code: &'static str,
    pub text: String,
}
impl Finding {
    pub(crate) fn anomaly(code: &'static str, text: String) -> Self {
        Finding {
            kind: "anomaly",
            code,
            text,
        }
    }
    pub(crate) fn info(code: &'static str, text: String) -> Self {
        Finding {
            kind: "info",
            code,
            text,
        }
    }
}

/// One pass over the whole file.
#[derive(Debug)]
pub struct Scan {
    pub source: String,
    /// SHA-256 of the file exactly as read.
    pub sha256: String,
    pub size: u64,
    pub header: header::FileHeader,
    /// False when the header was rejected or its version is not described.
    pub chunks_read: bool,
    pub chunks: Vec<chunks::Chunk>,
    /// Every record, only when asked for.
    pub records: Vec<records::Record>,
    /// Findings about the chunks of the whole file (size, count, order).
    pub chunk_findings: Vec<Finding>,
    /// Findings about the numbering across chunks.
    pub record_findings: Vec<Finding>,
}

fn has_anomaly(f: &[Finding]) -> bool {
    f.iter().any(|x| x.kind == "anomaly")
}

impl Scan {
    /// EV-04: "ok" only when every chunk is whole and its sums match.
    pub fn chunk_state(&self) -> &'static str {
        if self.header.state == "rejected" {
            "rejected"
        } else if self.header.state != "ok"
            || has_anomaly(&self.chunk_findings)
            || self
                .chunks
                .iter()
                .any(|c| c.state != "ok" && c.state != "empty")
        {
            "anomalies"
        } else {
            "ok"
        }
    }
    /// EV-05: "ok" only when every record of every chunk was read whole.
    pub fn record_state(&self) -> &'static str {
        if self.header.state == "rejected" {
            "rejected"
        } else if !self.chunks_read
            || has_anomaly(&self.record_findings)
            || self.chunks.iter().any(|c| has_anomaly(&c.record_findings))
        {
            "anomalies"
        } else {
            "ok"
        }
    }
}

/// Which records a scan keeps in memory.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Keep {
    None,
    /// Only records with findings.
    Flagged,
    All,
}

/// Reads the copy once: header block, then every 64 KiB chunk, checking
/// sums and walking records. A chunk that fails does not stop the others.
pub fn scan(path: &Path, keep: Keep) -> Result<Scan> {
    scan_with(path, keep, &mut |_, _, _| {})
}

/// Called with the bytes of one read chunk, its description and its records.
pub type ChunkVisitor<'a> = dyn FnMut(&[u8], &chunks::Chunk, &[records::Record]) + 'a;

/// As [`scan`], also handing every read chunk (its bytes, description and
/// all records found in it) to `each` while the bytes are at hand.
pub fn scan_with(path: &Path, keep: Keep, each: &mut ChunkVisitor) -> Result<Scan> {
    // Windows refuses to open a folder as a file (access denied), so the
    // kind of path is checked before opening; the check after opening
    // still covers a path swapped in between.
    if std::fs::metadata(path).is_ok_and(|m| !m.is_file()) {
        return Err(not_file());
    }
    let mut f = Steady::open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(not_file());
    }
    let size = meta.len();
    if size > MAX_FILE {
        return Err(Error::Invalid(format!(
            "EV [file_over_limit]: the file has {size} B, more than the {MAX_FILE} B that an EVTX header can describe"
        )));
    }
    let mut hasher = Sha256::new();
    let mut head = vec![0u8; HEADER_BLOCK];
    let n = read_full(&mut f, &mut head)?;
    head.truncate(n);
    hasher.update(&head);
    let mut read = n as u64;
    let hdr = header::parse(&head);
    let chunks_read = hdr.state != "rejected" && hdr.major_version == 3;
    let mut out_chunks = Vec::new();
    let mut out_records = Vec::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut index = 0u64;
    loop {
        let n = read_full(&mut f, &mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        let offset = read;
        read += n as u64;
        if chunks_read {
            let (c, recs) = chunks::check(&buf[..n], index, offset, hdr.chunk_count);
            each(&buf[..n], &c, &recs);
            match keep {
                Keep::None => {}
                Keep::Flagged => {
                    out_records.extend(recs.into_iter().filter(|r| !r.flags.is_empty()))
                }
                Keep::All => out_records.extend(recs),
            }
            out_chunks.push(c);
        }
        index += 1;
    }
    if read != size {
        return Err(Error::Invalid(format!(
            "EV [size_changed]: size changed during the read ({size} → {read} B)"
        )));
    }
    let sha256 = format!("{:x}", hasher.finalize());
    f.confirm("EV", size, &sha256)?;
    let mut chunk_findings = Vec::new();
    let mut record_findings = Vec::new();
    if chunks_read {
        chunk_findings = chunks::file_findings(&hdr, &out_chunks, size);
        record_findings = records::file_findings(&hdr, &out_chunks);
    } else if hdr.state != "rejected" {
        chunk_findings.push(Finding::anomaly(
            "chunks_not_read",
            format!(
                "Version {}.{} is not documented; chunks not read to avoid guessing their layout",
                hdr.major_version, hdr.minor_version
            ),
        ));
    }
    Ok(Scan {
        source: path.display().to_string(),
        sha256,
        size,
        header: hdr,
        chunks_read,
        chunks: out_chunks,
        records: out_records,
        chunk_findings,
        record_findings,
    })
}

fn not_file() -> Error {
    Error::Invalid("EV [not_file]: this is not a regular file".into())
}

/// Fills `buf` unless the file ends first; returns the bytes read.
fn read_full(f: &mut Steady, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

#[cfg(test)]
pub(crate) mod sample {
    //! Synthetic EVTX files built from the format description, never from
    //! real logs.
    use super::*;

    /// A record with the given identifier and `payload` bytes of event data.
    pub fn record(id: u64, payload: usize) -> Vec<u8> {
        let data: Vec<u8> = (0..payload).map(|i| (i % 251) as u8 | 1).collect();
        record_with(id, &data)
    }

    /// A record with the given identifier and event data.
    pub fn record_with(id: u64, data: &[u8]) -> Vec<u8> {
        let size = (24 + data.len() + 4) as u32;
        let mut r = vec![0x2a, 0x2a, 0, 0];
        r.extend(size.to_le_bytes());
        r.extend(id.to_le_bytes());
        // 2026-12-18 08:00:00 UTC
        r.extend(134_420_544_000_000_000u64.to_le_bytes());
        r.extend(data);
        r.extend(size.to_le_bytes());
        r
    }

    /// A sealed chunk holding the records with identifiers `ids`.
    pub fn chunk(ids: &[u64]) -> Vec<u8> {
        let recs: Vec<(u64, Vec<u8>)> = ids.iter().map(|&id| (id, record(id, 40))).collect();
        chunk_of(&recs)
    }

    /// A sealed chunk holding whole records, in order, with their numbers.
    pub fn chunk_of(recs: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let mut c = vec![0u8; CHUNK_SIZE];
        c[..8].copy_from_slice(b"ElfChnk\0");
        let mut pos = CHUNK_HEADER;
        let mut last = pos;
        for (_, r) in recs {
            c[pos..pos + r.len()].copy_from_slice(r);
            last = pos;
            pos += r.len();
        }
        let (first, lastid) = (recs[0].0, recs.last().unwrap().0);
        c[8..16].copy_from_slice(&first.to_le_bytes());
        c[16..24].copy_from_slice(&lastid.to_le_bytes());
        c[24..32].copy_from_slice(&first.to_le_bytes());
        c[32..40].copy_from_slice(&lastid.to_le_bytes());
        c[40..44].copy_from_slice(&128u32.to_le_bytes());
        c[44..48].copy_from_slice(&(last as u32).to_le_bytes());
        c[48..52].copy_from_slice(&(pos as u32).to_le_bytes());
        seal_chunk(&mut c);
        c
    }

    pub fn seal_chunk(c: &mut [u8]) {
        let free = u32_at(c, 48) as usize;
        let rc = crc32(&[&c[CHUNK_HEADER..free]]);
        c[52..56].copy_from_slice(&rc.to_le_bytes());
        seal_chunk_header(c);
    }

    pub fn seal_chunk_header(c: &mut [u8]) {
        let hc = crc32(&[&c[..120], &c[128..CHUNK_HEADER]]);
        c[124..128].copy_from_slice(&hc.to_le_bytes());
    }

    pub fn file_header(chunks: u16, next_id: u64, flags: u32) -> Vec<u8> {
        let mut h = vec![0u8; HEADER_BLOCK];
        h[..8].copy_from_slice(b"ElfFile\0");
        h[16..24].copy_from_slice(&(chunks.saturating_sub(1) as u64).to_le_bytes());
        h[24..32].copy_from_slice(&next_id.to_le_bytes());
        h[32..36].copy_from_slice(&128u32.to_le_bytes());
        h[36..38].copy_from_slice(&2u16.to_le_bytes());
        h[38..40].copy_from_slice(&3u16.to_le_bytes());
        h[40..42].copy_from_slice(&4096u16.to_le_bytes());
        h[42..44].copy_from_slice(&chunks.to_le_bytes());
        h[120..124].copy_from_slice(&flags.to_le_bytes());
        seal_header(&mut h);
        h
    }

    pub fn seal_header(h: &mut [u8]) {
        let c = crc32(&[&h[..120]]);
        h[124..128].copy_from_slice(&c.to_le_bytes());
    }

    /// A clean file: chunk 0 records 1..=3, chunk 1 records 4..=6.
    pub fn file() -> Vec<u8> {
        let mut f = file_header(2, 7, 0);
        f.extend(chunk(&[1, 2, 3]));
        f.extend(chunk(&[4, 5, 6]));
        f
    }

    /// A scratch directory removed when dropped, also after a failed test.
    pub struct Dir(pub std::path::PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    pub fn dir(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("difiro-ev-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    pub fn write(dir: &Dir, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let p = dir.0.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_reference_vector() {
        assert_eq!(crc32(&[b"123456789"]), 0xCBF4_3926);
        assert_eq!(crc32(&[b"1234", b"56789"]), 0xCBF4_3926);
        assert_eq!(crc32(&[]), 0);
    }

    #[test]
    fn clean_file_is_ok_and_hash_covers_every_byte() {
        let d = sample::dir("clean");
        let bytes = sample::file();
        let p = sample::write(&d, "a.evtx", &bytes);
        let s = scan(&p, Keep::All).unwrap();
        assert_eq!(s.header.state, "ok");
        assert_eq!(s.chunk_state(), "ok", "{:?}", s.chunk_findings);
        assert_eq!(s.record_state(), "ok", "{:?}", s.record_findings);
        assert_eq!(s.sha256, format!("{:x}", Sha256::digest(&bytes)));
        assert_eq!(s.chunks.len(), 2);
        assert_eq!(s.records.len(), 6);
    }

    /// QA-06: the size stays, so only the content can show the change.
    #[test]
    fn change_during_the_scan_is_refused() {
        use std::io::{Seek, SeekFrom, Write};
        let d = sample::dir("ev-steady");
        let p = sample::write(&d, "a.evtx", &sample::file());
        // A writer that was there first and keeps its handle.
        let mut w = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        assert!(scan(&p, Keep::None).is_ok());
        let mut seen = 0;
        let e = scan_with(&p, Keep::None, &mut |_, _, _| {
            seen += 1;
            if seen == 1 {
                w.seek(SeekFrom::Start(200)).unwrap();
                w.write_all(&[0xA5]).unwrap();
            }
        })
        .unwrap_err()
        .to_string();
        assert!(e.contains("EV [source_changed]"), "{e}");
        assert!(seen >= 1);
        // The new content alone is a stable file again.
        assert!(scan(&p, Keep::None).is_ok());
    }

    #[test]
    fn not_a_file_and_missing_file_are_errors() {
        let d = sample::dir("nofile");
        assert!(matches!(scan(&d.0, Keep::None), Err(Error::Invalid(_))));
        assert!(matches!(
            scan(&d.0.join("brak.evtx"), Keep::None),
            Err(Error::Io(_))
        ));
    }
}
