//! Extensible Storage Engine databases (group SR, SRUM). Every reader
//! works on a copy taken earlier, opens it for reading only and never
//! replays, repairs or rewrites the database or its logs.
//!
//! Format sources: Microsoft, Extensible-Storage-Engine,
//! github.com/microsoft/Extensible-Storage-Engine, commit on branch main
//! read 2026-12-18 (MIT licence): dev/ese/src/inc/daedef.hxx (DBFILEHDR,
//! LOGTIME, SIGNATURE), dev/ese/src/inc/log.hxx (LGFILEHDR_FIXED,
//! CHECKPOINT_FIXED), dev/ese/src/ese/_osu/fileu.cxx and checksumu.cxx
//! (the header checksum covers the whole header page) and checksum.cxx
//! (ChecksumOldFormat). Joachim Metz, "Extensible Storage Engine (ESE)
//! Database File (EDB) format", libyal/libesedb documentation (GNU FDL 1.3)
//! was read as a description only. No code was copied; where the two
//! differ (offset 12, file type) the Microsoft source is followed.
pub mod header;
pub mod logs;
pub mod ntds;
pub mod page;
pub mod record;
pub mod srum;
pub mod srum_agg;
pub mod srum_app;
pub mod srum_energy;
pub mod srum_iface;
pub mod srum_live;
pub mod srum_net;
pub mod tables;
pub mod webcache;
pub mod xpress;

use crate::evtx::Finding;
use serde::Serialize;

pub(crate) fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
pub(crate) fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
pub(crate) fn i32_at(b: &[u8], i: usize) -> i32 {
    u32_at(b, i) as i32
}
pub(crate) fn u64_at(b: &[u8], i: usize) -> u64 {
    let mut a = [0; 8];
    a.copy_from_slice(&b[i..i + 8]);
    u64::from_le_bytes(a)
}
pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Header magic of database, log and checkpoint files.
pub const MAGIC: u32 = 0x89AB_CDEF;
/// Offset of the file type, the same in database, log and checkpoint headers.
pub const FILE_TYPE_AT: usize = 667;
/// Size of a log file header and of a checkpoint file.
pub const LOG_HEADER: usize = 4096;

/// ChecksumOldFormat of the ESE source: the magic XORed with every
/// little-endian 32-bit word after the first (the first holds the sum).
pub fn checksum_old(b: &[u8]) -> u32 {
    b.as_chunks::<4>()
        .0
        .iter()
        .skip(1)
        .fold(MAGIC, |c, w| c ^ u32::from_le_bytes(*w))
}

/// JET_filetype values.
pub fn file_type_name(t: u32) -> &'static str {
    match t {
        0 => "unknown",
        1 => "database",
        2 => "streaming_file",
        3 => "log",
        4 => "checkpoint",
        5 => "temp_database",
        6 => "ftl",
        7 => "flush_map",
        _ => "undefined",
    }
}

/// LOGTIME: eight bytes, year counted from 1900, UTC flag in byte 6.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct LogTime {
    pub raw: String,
    /// False when every byte is zero (the time was never set).
    pub set: bool,
    /// "YYYY-MM-DDThh:mm:ss.mmm", with "Z" when stored as UTC; empty when
    /// not set or not a valid date.
    pub text: String,
    pub utc: bool,
}

pub fn logtime(b: &[u8]) -> LogTime {
    let (s, mi, h, d, mo, y) = (b[0], b[1], b[2], b[3], b[4], b[5]);
    let utc = b[6] & 1 != 0;
    let ms = (b[6] >> 1) as u16 | (((b[7] >> 1) & 0x7) as u16) << 7;
    let set = b[..8].iter().any(|&x| x != 0);
    let valid =
        set && (1..=12).contains(&mo) && (1..=31).contains(&d) && h < 24 && mi < 60 && s <= 60;
    LogTime {
        raw: hex(&b[..8]),
        set,
        text: if valid {
            format!(
                "{:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{ms:03}{}",
                1900 + y as u32,
                if utc { "Z" } else { "" }
            )
        } else {
            String::new()
        },
        utc,
    }
}

/// LGPOS: byte offset in a sector, sector, log generation.
#[derive(Serialize, Debug, Clone, Copy, Default, PartialEq)]
pub struct LogPosition {
    pub generation: i32,
    pub sector: u16,
    pub offset: u16,
}

pub fn lgpos(b: &[u8]) -> LogPosition {
    LogPosition {
        offset: u16_at(b, 0),
        sector: u16_at(b, 2),
        generation: i32_at(b, 4),
    }
}

/// SIGNATURE: random number, creation time and the NetBIOS name of the
/// computer that created the database or log stream.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Signature {
    pub raw: String,
    pub random: String,
    pub created: LogTime,
    pub computer: String,
}

pub const SIGNATURE_LEN: usize = 28;

pub fn signature(b: &[u8]) -> Signature {
    let name = &b[12..28];
    let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    Signature {
        raw: hex(&b[..SIGNATURE_LEN]),
        random: format!("{:08x}", u32_at(b, 0)),
        created: logtime(&b[4..12]),
        computer: name[..end]
            .iter()
            .map(|&c| if c.is_ascii_graphic() { c as char } else { '?' })
            .collect(),
    }
}

fn has_anomaly(f: &[Finding]) -> bool {
    f.iter().any(|x| x.kind == "anomaly")
}

#[cfg(test)]
pub(crate) mod sample {
    //! Synthetic ESE headers built from the format description, never from
    //! real databases.
    use super::*;

    pub const PAGE: usize = 4096;

    pub fn sign(random: u32, name: &str) -> [u8; SIGNATURE_LEN] {
        let mut s = [0u8; SIGNATURE_LEN];
        s[..4].copy_from_slice(&random.to_le_bytes());
        // 2026-12-18 08:30:15.300 UTC
        s[4..12].copy_from_slice(&time(2026, 12, 18, 8, 30, 15, 300));
        s[12..12 + name.len()].copy_from_slice(name.as_bytes());
        s
    }

    pub fn time(y: u32, mo: u8, d: u8, h: u8, mi: u8, s: u8, ms: u16) -> [u8; 8] {
        [
            s,
            mi,
            h,
            d,
            mo,
            (y - 1900) as u8,
            1 | ((ms & 0x7f) as u8) << 1,
            ((ms >> 7) as u8 & 0x7) << 1,
        ]
    }

    pub fn seal(p: &mut [u8]) {
        let c = checksum_old(p);
        p[..4].copy_from_slice(&c.to_le_bytes());
    }

    /// Database file: header page, its shadow and one empty page.
    /// `state` 2 dirty, 3 clean; `min..=max` the generations required.
    pub fn database(state: u32, min: i32, max: i32, log: &[u8; SIGNATURE_LEN]) -> Vec<u8> {
        let mut p = vec![0u8; PAGE];
        p[4..8].copy_from_slice(&MAGIC.to_le_bytes());
        p[8..12].copy_from_slice(&0x620u32.to_le_bytes());
        p[16..24].copy_from_slice(&0x1234u64.to_le_bytes());
        p[24..52].copy_from_slice(&sign(0xA1B2_C3D4, "LAB-SRU"));
        p[52..56].copy_from_slice(&state.to_le_bytes());
        if state == 3 {
            p[56..64].copy_from_slice(&[0x1c, 0, 8, 0, 5, 0, 0, 0]);
            p[64..72].copy_from_slice(&time(2026, 12, 18, 9, 0, 0, 0));
        }
        p[72..80].copy_from_slice(&time(2026, 12, 18, 8, 31, 0, 5));
        p[80..88].copy_from_slice(&[0x1c, 0, 1, 0, 3, 0, 0, 0]);
        p[104..108].copy_from_slice(&1u32.to_le_bytes());
        p[108..136].copy_from_slice(log);
        p[216..232].copy_from_slice(&[10, 0, 0, 0, 0, 0, 0, 0, 0xF4, 0x65, 0, 0, 0, 0, 0, 0]);
        p[232..236].copy_from_slice(&0x14u32.to_le_bytes());
        p[236..240].copy_from_slice(&(PAGE as u32).to_le_bytes());
        p[296..300].copy_from_slice(&min.to_le_bytes());
        p[300..304].copy_from_slice(&max.to_le_bytes());
        p[416..420].copy_from_slice(&max.to_le_bytes());
        p[FILE_TYPE_AT..FILE_TYPE_AT + 4].copy_from_slice(&1u32.to_le_bytes());
        seal(&mut p);
        let mut f = p.clone();
        f.extend(&p);
        f.extend(vec![0u8; PAGE]);
        f
    }

    /// Log file with the given generation and log signature.
    pub fn log(generation: i32, log: &[u8; SIGNATURE_LEN]) -> Vec<u8> {
        let mut h = vec![0u8; LOG_HEADER];
        h[4..8].copy_from_slice(&generation.to_le_bytes());
        h[8..10].copy_from_slice(&512u16.to_le_bytes());
        h[16..24].copy_from_slice(&time(2026, 12, 18, 8, 31, 0, 0));
        h[44..72].copy_from_slice(log);
        h[FILE_TYPE_AT..FILE_TYPE_AT + 4].copy_from_slice(&3u32.to_le_bytes());
        seal(&mut h);
        h.extend(vec![0u8; 512]);
        h
    }

    /// Checkpoint file pointing at `generation`.
    pub fn checkpoint(generation: i32, log: &[u8; SIGNATURE_LEN]) -> Vec<u8> {
        let mut h = vec![0u8; LOG_HEADER];
        h[16..20].copy_from_slice(&generation.to_le_bytes());
        h[20..48].copy_from_slice(log);
        h[FILE_TYPE_AT..FILE_TYPE_AT + 4].copy_from_slice(&4u32.to_le_bytes());
        seal(&mut h);
        h
    }

    pub use crate::evtx::sample::{Dir, write};
    pub fn dir(tag: &str) -> Dir {
        crate::evtx::sample::dir(&format!("ese-{tag}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_cancels_its_own_field() {
        let mut p = vec![0u8; 4096];
        p[4..8].copy_from_slice(&MAGIC.to_le_bytes());
        // Only the magic word: the magic cancels out.
        assert_eq!(checksum_old(&p), 0);
        p[100] = 0x5a;
        let c = checksum_old(&p);
        p[..4].copy_from_slice(&c.to_le_bytes());
        assert_eq!(checksum_old(&p), c, "the stored sum does not count");
        p[101] ^= 1;
        assert_ne!(checksum_old(&p), c);
    }

    #[test]
    fn logtime_reads_utc_and_milliseconds() {
        let t = logtime(&sample::time(2026, 12, 18, 8, 30, 15, 300));
        assert_eq!(t.text, "2026-12-18T08:30:15.300Z");
        assert!(t.set && t.utc);
        let z = logtime(&[0; 8]);
        assert!(!z.set && z.text.is_empty());
        let local = logtime(&[1, 2, 3, 4, 5, 126, 0, 0]);
        assert_eq!(local.text, "2026-05-04T03:02:01.000");
        assert!(!local.utc);
        let bad = logtime(&[0, 0, 0, 1, 13, 126, 0, 0]);
        assert!(bad.set && bad.text.is_empty());
    }

    #[test]
    fn signature_keeps_printable_name_only() {
        let s = signature(&sample::sign(0x0102_0304, "LAB\u{7f}X"));
        assert_eq!(s.random, "01020304");
        assert_eq!(s.computer, "LAB?X");
        assert_eq!(s.created.text, "2026-12-18T08:30:15.300Z");
        assert_eq!(s.raw.len(), 56);
    }
}
