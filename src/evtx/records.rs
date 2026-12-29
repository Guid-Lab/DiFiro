//! EV-05: event records inside a chunk. Each record repeats its size at
//! the end and carries a 64-bit identifier; a size that does not match its
//! copy and a break in the numbering get flags of their own. The event
//! data (binary XML) is not decoded here (EV-06).
use super::{CHUNK_HEADER, Finding, chunks::Chunk, header::FileHeader, u32_at, u64_at};
use crate::hive::header::Filetime;
use serde::Serialize;

pub const SIGNATURE: [u8; 4] = [0x2a, 0x2a, 0, 0];
/// Signature, size, identifier, written time and the size copy.
pub const MIN_SIZE: usize = 28;

#[derive(Serialize, Debug, Clone)]
pub struct Record {
    pub chunk: u64,
    /// Offset of the record in the file.
    pub offset: u64,
    pub id: u64,
    pub size: u32,
    pub written: Filetime,
    /// Codes of findings about this record; empty when it is whole.
    pub flags: Vec<&'static str>,
}

/// What the walk of one chunk found.
#[derive(Debug, Default)]
pub struct Walk {
    pub records: Vec<Record>,
    pub findings: Vec<Finding>,
    pub first_id: Option<u64>,
    pub last_id: Option<u64>,
    /// Chunk offset of the last record found.
    pub last_offset: Option<usize>,
    /// Bytes between the last whole record and the free space offset that
    /// could not be read as records.
    pub unread: usize,
}

/// Walks records from the end of the chunk header up to `free`.
pub fn walk(c: &[u8], chunk: u64, base: u64, free: usize) -> Walk {
    let mut w = Walk::default();
    let free = free.min(c.len());
    let mut pos = CHUNK_HEADER;
    let mut prev: Option<u64> = None;
    let at = |p: usize| base + p as u64;
    while pos < free {
        if free - pos < MIN_SIZE {
            w.findings.push(Finding::anomaly(
                "record_header_truncated",
                format!(
                    "Chunk {chunk}, offset {}: {} B before the free space is too little for a record",
                    at(pos),
                    free - pos
                ),
            ));
            break;
        }
        if c[pos..pos + 4] != SIGNATURE {
            w.findings.push(Finding::anomaly(
                "record_signature",
                format!(
                    "Chunk {chunk}, offset {}: no record signature (2a2a0000)",
                    at(pos)
                ),
            ));
            break;
        }
        let size = u32_at(c, pos + 4);
        let s = size as usize;
        if s < MIN_SIZE || pos + s > c.len() {
            w.findings.push(Finding::anomaly(
                "record_size_invalid",
                format!(
                    "Chunk {chunk}, offset {}: record size {size} B exceeds the chunk or is too small",
                    at(pos)
                ),
            ));
            break;
        }
        let id = u64_at(c, pos + 8);
        let mut r = Record {
            chunk,
            offset: at(pos),
            id,
            size,
            written: Filetime::new(u64_at(c, pos + 16)),
            flags: Vec::new(),
        };
        let mut flag = |r: &mut Record, f: Finding| {
            r.flags.push(f.code);
            w.findings.push(f);
        };
        if pos + s > free {
            flag(
                &mut r,
                Finding::anomaly(
                    "record_beyond_free_space",
                    format!(
                        "Chunk {chunk}, record {id}: ends {} B past the start of the free space",
                        pos + s - free
                    ),
                ),
            );
        }
        let copy = u32_at(c, pos + s - 4);
        if copy != size {
            flag(
                &mut r,
                Finding::anomaly(
                    "record_size_copy",
                    format!(
                        "Chunk {chunk}, record {id}: size at the start {size} B, at the end {copy} B"
                    ),
                ),
            );
        }
        if let Some(p) = prev {
            let (code, text) = if id == p {
                ("record_id_repeat", format!("number {id} repeated"))
            } else if id < p {
                ("record_id_backwards", format!("number {id} after {p}"))
            } else if id > p + 1 {
                (
                    "record_id_gap",
                    format!("after {p} comes {id}, numbers missing: {}", id - p - 1),
                )
            } else {
                ("", String::new())
            };
            if !code.is_empty() {
                flag(
                    &mut r,
                    Finding::anomaly(code, format!("Fragment {chunk}: {text}")),
                );
            }
        }
        prev = Some(id);
        w.first_id.get_or_insert(id);
        w.last_id = Some(id);
        w.last_offset = Some(pos);
        w.records.push(r);
        pos += s;
    }
    w.unread = free.saturating_sub(pos.min(free));
    w
}

/// Compares the chunk header with the records actually found.
pub fn against_header(c: &[u8], chunk: u64, w: &Walk) -> Vec<Finding> {
    let mut out = Vec::new();
    let (first, last, last_off) = (u64_at(c, 24), u64_at(c, 32), u32_at(c, 44) as usize);
    match (w.first_id, w.last_id, w.last_offset) {
        (Some(f), Some(l), Some(o)) => {
            if f != first {
                out.push(Finding::anomaly(
                    "chunk_first_id",
                    format!("Chunk {chunk}: header declares first number {first}, the first record has {f}"),
                ));
            }
            if l != last {
                out.push(Finding::anomaly(
                    "chunk_last_id",
                    format!(
                        "Chunk {chunk}: header declares last number {last}, the last record has {l}"
                    ),
                ));
            }
            if o != last_off {
                out.push(Finding::anomaly(
                    "chunk_last_offset",
                    format!("Chunk {chunk}: header places the last record at offset {last_off}, found at {o}"),
                ));
            }
        }
        _ => out.push(Finding::anomaly(
            "chunk_no_records",
            format!(
                "Chunk {chunk}: no complete record found (header declares numbers {first}–{last})"
            ),
        )),
    }
    out
}

/// Findings across chunks: numbering between chunks and the next record
/// identifier in the file header.
pub fn file_findings(h: &FileHeader, chunks: &[Chunk]) -> Vec<Finding> {
    let mut out = Vec::new();
    for c in chunks {
        if c.state == "empty" {
            continue;
        }
        if !c.records_walked {
            out.push(Finding::anomaly(
                "records_not_read",
                format!(
                    "Chunk {}: records not read ({}); the record list is incomplete",
                    c.index, c.state
                ),
            ));
        } else if !c.records_checksum_ok {
            out.push(Finding::anomaly(
                "records_in_damaged_chunk",
                format!(
                    "Chunk {}: record data CRC32 does not match; its records may be changed",
                    c.index
                ),
            ));
        }
    }
    let mut spans: Vec<(u64, u64, u64)> = chunks
        .iter()
        .filter_map(|c| Some((c.records_first_id?, c.records_last_id?, c.index)))
        .collect();
    spans.sort();
    for p in spans.windows(2) {
        let ((_, l, a), (f, _, b)) = (p[0], p[1]);
        if f <= l {
            out.push(Finding::anomaly(
                "record_id_overlap",
                format!("Chunks {a} and {b}: record numbers overlap ({f} ≤ {l})"),
            ));
        } else if f > l + 1 {
            out.push(Finding::anomaly(
                "record_id_gap_between_chunks",
                format!(
                    "Between chunks {a} and {b}: after {l} comes {f}, numbers missing: {}",
                    f - l - 1
                ),
            ));
        }
    }
    if let Some(&(_, last, _)) = spans.iter().max_by_key(|s| s.1)
        && h.next_record_id != last + 1
    {
        let text = format!(
            "File header declares next number {}, but the last record has {last}",
            h.next_record_id
        );
        out.push(if h.dirty {
            Finding::info("next_record_id_dirty", text + " (file not closed)")
        } else {
            Finding::anomaly("next_record_id", text)
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::{CHUNK_SIZE, sample};
    use super::*;

    fn codes(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.code).collect()
    }

    #[test]
    fn walks_a_clean_chunk() {
        let c = sample::chunk(&[10, 11, 12]);
        let w = walk(&c, 0, 4096, u32_at(&c, 48) as usize);
        assert!(w.findings.is_empty(), "{:?}", w.findings);
        assert_eq!(
            w.records.iter().map(|r| r.id).collect::<Vec<_>>(),
            [10, 11, 12]
        );
        assert_eq!(w.records[0].offset, 4096 + 512);
        assert_eq!(w.records[0].size, 68);
        assert_eq!(
            w.records[0].written.utc.as_deref(),
            Some("2026-12-18T08:00:00.0000000Z")
        );
        assert!(against_header(&c, 0, &w).is_empty());
        assert_eq!(w.unread, 0);
    }

    #[test]
    fn size_copy_and_gap_have_own_flags() {
        let mut c = sample::chunk(&[1, 2, 5, 5, 3]);
        // end copy of record 2 (the second record)
        let end = CHUNK_HEADER + 68 * 2 - 4;
        c[end] = 99;
        let w = walk(&c, 3, 0, u32_at(&c, 48) as usize);
        assert_eq!(
            codes(&w.findings),
            [
                "record_size_copy",
                "record_id_gap",
                "record_id_repeat",
                "record_id_backwards"
            ]
        );
        assert_eq!(w.records[1].flags, ["record_size_copy"]);
        assert_eq!(w.records[2].flags, ["record_id_gap"]);
        assert!(w.findings[1].text.contains("numbers missing: 2"));
        assert_eq!(w.records.len(), 5);
    }

    #[test]
    fn broken_size_stops_the_walk_and_keeps_earlier_records() {
        let mut c = sample::chunk(&[1, 2, 3]);
        let second = CHUNK_HEADER + 68;
        c[second + 4..second + 8].copy_from_slice(&(CHUNK_SIZE as u32).to_le_bytes());
        let w = walk(&c, 0, 0, u32_at(&c, 48) as usize);
        assert_eq!(codes(&w.findings), ["record_size_invalid"]);
        assert_eq!(w.records.len(), 1);
        assert_eq!(w.unread, 68 * 2);
        assert_eq!(
            codes(&against_header(&c, 0, &w)),
            ["chunk_last_id", "chunk_last_offset"]
        );

        let mut c = sample::chunk(&[1, 2]);
        c[second] = 0;
        let w = walk(&c, 0, 0, u32_at(&c, 48) as usize);
        assert_eq!(codes(&w.findings), ["record_signature"]);
    }

    #[test]
    fn record_past_free_space_and_short_tail() {
        let c = sample::chunk(&[1, 2]);
        let free = u32_at(&c, 48) as usize;
        let w = walk(&c, 0, 0, free - 10);
        assert_eq!(codes(&w.findings), ["record_beyond_free_space"]);
        assert_eq!(w.records.len(), 2);
        let w = walk(&c, 0, 0, free + 20);
        assert_eq!(codes(&w.findings), ["record_header_truncated"]);
        let empty = vec![0u8; CHUNK_SIZE];
        let w = walk(&empty, 0, 0, CHUNK_HEADER);
        assert!(w.records.is_empty());
        assert_eq!(codes(&against_header(&empty, 0, &w)), ["chunk_no_records"]);
    }
}
