//! Write-ahead log of a database copy. Frames are checked the way SQLite
//! checks them on recovery: salts equal to the WAL header and a cumulative
//! checksum that holds from the header up to the frame. Only frames up to
//! the last valid commit frame belong to the committed view; the reader
//! never writes a checkpoint.
use super::be32;
use serde::Serialize;
use std::collections::BTreeMap;

pub const HEADER: usize = 32;
pub const FRAME_HEADER: usize = 24;
const MAGIC_LE: u32 = 0x377f_0682;
const MAGIC_BE: u32 = 0x377f_0683;

/// WAL checksum: pairs of 32-bit words in the byte order chosen by the
/// magic, `s0 += x0 + s1; s1 += x1 + s0`.
pub fn checksum(b: &[u8], big: bool, mut s: (u32, u32)) -> (u32, u32) {
    for c in b.as_chunks::<8>().0 {
        let w = |i: usize| {
            let a = [c[i], c[i + 1], c[i + 2], c[i + 3]];
            if big {
                u32::from_be_bytes(a)
            } else {
                u32::from_le_bytes(a)
            }
        };
        s.0 = s.0.wrapping_add(w(0)).wrapping_add(s.1);
        s.1 = s.1.wrapping_add(w(4)).wrapping_add(s.0);
    }
    s
}

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct WalHeader {
    pub big_endian_checksum: bool,
    pub version: u32,
    pub page_size: u32,
    pub checkpoint_seq: u32,
    pub salt1: u32,
    pub salt2: u32,
    pub checksum_ok: bool,
}

/// One frame slot and the reader's verdict on it.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Frame {
    /// 1-based position in the WAL.
    pub index: u32,
    pub page: u32,
    /// Database size in pages for a commit frame, 0 otherwise.
    pub commit_size: u32,
    /// "committed", "uncommitted" (valid, after the last commit),
    /// "invalid" (first frame failing salts or checksum) or "ignored"
    /// (every slot after the first invalid frame).
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// Frame carries the salts of the header (false for leftovers of an
    /// earlier checkpoint generation).
    pub salts_match: bool,
}

#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct Scan {
    pub header: WalHeader,
    pub frames: Vec<Frame>,
    pub committed: u32,
    pub uncommitted: u32,
    pub invalid: u32,
    pub ignored: u32,
    /// Database size in pages after the last valid commit.
    pub db_pages: Option<u32>,
    /// Bytes after the last whole frame slot.
    pub tail_bytes: u64,
}

/// Reads the WAL header and every frame slot. `Err` when there is no
/// usable header (too short, wrong magic, wrong version, page size).
pub fn scan(b: &[u8]) -> Result<Scan, String> {
    if b.len() < HEADER {
        return Err(format!("WAL header has {} B, 32 B required", b.len()));
    }
    let magic = be32(b, 0).unwrap_or(0);
    let big = match magic {
        MAGIC_BE => true,
        MAGIC_LE => false,
        _ => return Err(format!("unknown WAL signature {magic:#010x}")),
    };
    let n = |i| be32(b, i).unwrap_or(0);
    let page_size = n(8);
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return Err(format!("invalid WAL page size {page_size}"));
    }
    let hs = checksum(&b[..24], big, (0, 0));
    let header = WalHeader {
        big_endian_checksum: big,
        version: n(4),
        page_size,
        checkpoint_seq: n(12),
        salt1: n(16),
        salt2: n(20),
        checksum_ok: hs == (n(24), n(28)),
    };
    if header.version != 3_007_000 {
        return Err(format!("unknown WAL version {}", header.version));
    }
    let slot = FRAME_HEADER + page_size as usize;
    let count = (b.len() - HEADER) / slot;
    let mut s = Scan {
        tail_bytes: ((b.len() - HEADER) % slot) as u64,
        ..Scan::default()
    };
    let mut sum = hs;
    let mut broken: Option<&'static str> = (!header.checksum_ok).then_some("header_checksum");
    let mut valid: Vec<usize> = Vec::new();
    for i in 0..count {
        let at = HEADER + i * slot;
        let f = &b[at..at + slot];
        let salts_match = be32(f, 8) == Some(header.salt1) && be32(f, 12) == Some(header.salt2);
        let mut frame = Frame {
            index: i as u32 + 1,
            page: be32(f, 0).unwrap_or(0),
            commit_size: be32(f, 4).unwrap_or(0),
            state: "ignored",
            reason: None,
            salts_match,
        };
        if broken.is_none() {
            let next = checksum(&f[FRAME_HEADER..], big, checksum(&f[..8], big, sum));
            let reason = if !salts_match {
                Some("salt_mismatch")
            } else if next != (be32(f, 16).unwrap_or(0), be32(f, 20).unwrap_or(0)) {
                Some("checksum")
            } else if frame.page == 0 {
                Some("page_zero")
            } else {
                None
            };
            match reason {
                None => {
                    sum = next;
                    frame.state = "uncommitted";
                    if frame.commit_size != 0 {
                        for &k in &valid {
                            s.frames[k].state = "committed";
                        }
                        frame.state = "committed";
                        valid.clear();
                        s.db_pages = Some(frame.commit_size);
                    } else {
                        valid.push(s.frames.len());
                    }
                }
                Some(r) => {
                    broken = Some(r);
                    frame.state = "invalid";
                    frame.reason = Some(r);
                }
            }
        }
        s.frames.push(frame);
    }
    for f in &s.frames {
        match f.state {
            "committed" => s.committed += 1,
            "uncommitted" => s.uncommitted += 1,
            "invalid" => s.invalid += 1,
            _ => s.ignored += 1,
        }
    }
    s.header = header;
    Ok(s)
}

/// Newest committed version of every page, borrowed from the WAL bytes.
pub fn overlay<'a>(b: &'a [u8], s: &Scan) -> BTreeMap<u32, &'a [u8]> {
    let slot = FRAME_HEADER + s.header.page_size as usize;
    let mut m = BTreeMap::new();
    for f in s.frames.iter().filter(|f| f.state == "committed") {
        let at = HEADER + (f.index as usize - 1) * slot + FRAME_HEADER;
        if let Some(p) = b.get(at..at + s.header.page_size as usize) {
            m.insert(f.page, p);
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::super::synth::{Txn, Wal};
    use super::*;

    fn page(n: u8, size: usize) -> Vec<u8> {
        vec![n; size]
    }

    #[test]
    fn committed_uncommitted_and_overlay() {
        let mut w = Wal::new(512, false);
        w.txn(Txn::commit(vec![(2, page(1, 512)), (3, page(2, 512))], 3));
        w.txn(Txn::commit(vec![(2, page(3, 512))], 3));
        w.txn(Txn::open(vec![(4, page(4, 512))]));
        let b = w.bytes();
        let s = scan(&b).unwrap();
        assert!(s.header.checksum_ok);
        assert_eq!((s.committed, s.uncommitted, s.invalid), (3, 1, 0));
        assert_eq!(s.db_pages, Some(3));
        let o = overlay(&b, &s);
        assert_eq!(o.len(), 2);
        assert_eq!(o[&2][0], 3);
        assert!(!o.contains_key(&4));
    }

    #[test]
    fn big_endian_checksum_also_valid() {
        let mut w = Wal::new(1024, true);
        w.txn(Txn::commit(vec![(1, page(9, 1024))], 1));
        let s = scan(&w.bytes()).unwrap();
        assert!(s.header.big_endian_checksum);
        assert_eq!(s.committed, 1);
    }

    #[test]
    fn broken_checksum_stops_at_frame_and_drops_its_transaction() {
        let mut w = Wal::new(512, false);
        w.txn(Txn::commit(vec![(2, page(1, 512))], 2));
        w.txn(Txn::commit(vec![(2, page(2, 512)), (3, page(3, 512))], 3));
        w.txn(Txn::commit(vec![(2, page(5, 512))], 3));
        let mut b = w.bytes();
        // damage the page data of frame 2 (first of the second transaction)
        b[HEADER + (FRAME_HEADER + 512) + FRAME_HEADER + 10] ^= 0xff;
        let s = scan(&b).unwrap();
        assert_eq!((s.committed, s.invalid, s.ignored), (1, 1, 2));
        assert_eq!(s.frames[1].reason, Some("checksum"));
        assert_eq!(s.db_pages, Some(2));
        assert_eq!(overlay(&b, &s)[&2][0], 1);
    }

    #[test]
    fn stale_salts_and_torn_tail() {
        let mut w = Wal::new(512, false);
        w.txn(Txn::commit(vec![(2, page(1, 512))], 2));
        w.stale(vec![(2, page(7, 512))]);
        let mut b = w.bytes();
        b.extend_from_slice(&[0; 100]);
        let s = scan(&b).unwrap();
        assert_eq!((s.committed, s.invalid), (1, 1));
        assert_eq!(s.frames[1].reason, Some("salt_mismatch"));
        assert!(!s.frames[1].salts_match);
        assert_eq!(s.tail_bytes, 100);
    }

    #[test]
    fn header_checksum_or_magic_damage() {
        let mut w = Wal::new(512, false);
        w.txn(Txn::commit(vec![(2, page(1, 512))], 2));
        let mut b = w.bytes();
        b[12] ^= 1;
        let s = scan(&b).unwrap();
        assert!(!s.header.checksum_ok);
        assert_eq!((s.committed, s.ignored), (0, 1));
        b[0] = 0;
        assert!(scan(&b).is_err());
        assert!(scan(&b[..20]).is_err());
    }
}
