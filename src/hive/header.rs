//! REG-03. The base block of a hive copy and the consistency of its
//! sequence numbers. A mismatch is not an error: it says that the copy is
//! dirty and that its transaction logs must be checked (REG-09, REG-10).
use crate::{Error, Result, clock, ensure, steady::Steady};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{io::Read, path::Path};

pub const SCHEMA: &str = "difiro.hive-header/1";
/// Length of the base block; the hive bins data starts right after it.
pub const BASE: usize = 4096;
const HBIN_HEADER: usize = 32;

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().expect("4 bytes"))
}
fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().expect("8 bytes"))
}

/// XOR-32 of the first 508 bytes; -1 becomes -2 and 0 becomes 1.
pub fn checksum(base: &[u8]) -> u32 {
    match (0..508).step_by(4).fold(0, |c, i| c ^ u32_at(base, i)) {
        u32::MAX => u32::MAX - 1,
        0 => 1,
        c => c,
    }
}

#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Filetime {
    /// Decimal text: JSON readers keep all 64 bits.
    pub raw: String,
    pub utc: Option<String>,
}
impl Filetime {
    pub(crate) fn new(raw: u64) -> Self {
        Filetime {
            raw: raw.to_string(),
            utc: (raw != 0).then(|| clock::utc(raw).ok()).flatten(),
        }
    }
}

/// UTF-16LE text kept with its raw bytes. Text ends at the first NUL unit.
#[derive(Serialize, PartialEq, Debug)]
pub struct Utf16Field {
    pub text: Option<String>,
    pub raw_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
impl Utf16Field {
    pub fn decode(b: &[u8]) -> Self {
        let units: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|u| *u != 0)
            .collect();
        let raw_hex = b.iter().map(|x| format!("{x:02x}")).collect();
        match String::from_utf16(&units) {
            Ok(text) => Utf16Field {
                text: Some(text),
                raw_hex,
                error: None,
            },
            Err(_) => Utf16Field {
                text: None,
                raw_hex,
                error: Some("Unpaired UTF-16 surrogate".into()),
            },
        }
    }
}

fn guid(b: &[u8]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{}",
        u32_at(b, 0),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10..16]
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>()
    )
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Checksum {
    pub stored: String,
    pub computed: String,
    pub valid: bool,
}

/// Fields of the Kernel Transaction Manager, Windows Vista and later.
#[derive(Serialize, PartialEq, Debug)]
pub struct Ktm {
    pub rm_id: String,
    pub log_id: String,
    pub tm_id: String,
    pub flags: String,
    pub locked_by_ktm: bool,
    /// Windows 8.1+: hive written after defragmentation; Windows 10 RS1+:
    /// layered keys supported. The meaning depends on the writer.
    pub flag_2: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_reorganized: Option<Reorganized>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Reorganized {
    pub time: Filetime,
    pub defragmented: bool,
    pub access_history_cleared: bool,
    /// 1 or 2 order the kind of the next reorganization, not a time.
    pub scheduled_only: bool,
}

/// Fields written by the Offline Registry Library (offreg.dll).
#[derive(Serialize, PartialEq, Debug)]
pub struct Offreg {
    /// "6.1" for the legacy layout at offset 168, "6.2+" at offset 176.
    pub layout: &'static str,
    pub flags: String,
    pub serialized: Filetime,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct FirstBin {
    pub signature_ok: bool,
    pub offset: String,
    pub size: String,
    /// Backup copy of the last written time of the base block.
    pub timestamp: Filetime,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Layout {
    pub file_size: String,
    pub hive_bins_end: String,
    /// Bytes after the last hive bin: padding or remnants, kept untouched.
    pub remnant_bytes: String,
    /// Bytes of hive bins data the copy lacks.
    pub missing_bytes: String,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Finding {
    /// "dirty" needs the logs, "anomaly" breaks the format, "info" only notes.
    pub kind: &'static str,
    pub code: &'static str,
    pub text: String,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Header {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    /// "clean", "needs_logs" or "anomalies".
    pub state: &'static str,
    pub primary_sequence: String,
    pub secondary_sequence: String,
    pub last_written: Filetime,
    pub version: String,
    pub file_type: String,
    pub file_type_name: &'static str,
    pub file_format: String,
    pub root_cell_offset: String,
    pub hive_bins_data_size: String,
    pub clustering_factor: String,
    pub file_name: Utf16Field,
    pub checksum: Checksum,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ktm: Option<Ktm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offreg: Option<Offreg>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_bin: Option<FirstBin>,
    pub layout: Layout,
    pub findings: Vec<Finding>,
}

fn file_type_name(t: u32) -> &'static str {
    match t {
        0 => "primary",
        1 => "log_old_format",
        2 => "log_nt_2000",
        6 => "log_new_format",
        _ => "unknown",
    }
}

/// `head` holds the first bytes of the file (at least the base block,
/// with the first hive bin header when the file is long enough).
pub fn parse(head: &[u8], file_size: u64, source: &str, sha256: &str) -> Result<Header> {
    ensure(
        file_size >= BASE as u64 && head.len() >= BASE,
        "REGF: file is shorter than the 4096 B base block",
    )?;
    ensure(&head[..4] == b"regf", "REGF: no regf signature")?;
    let b = &head[..BASE];
    let mut findings = Vec::new();
    let mut note = |kind, code, text: String| findings.push(Finding { kind, code, text });

    let (primary, secondary) = (u32_at(b, 4), u32_at(b, 8));
    if primary != secondary {
        note(
            "dirty",
            "sequence_mismatch",
            format!(
                "Sequence numbers differ ({primary} and {secondary}): the hive write was not completed, check the LOG1 and LOG2 logs"
            ),
        );
    }
    let (stored, computed) = (u32_at(b, 508), checksum(b));
    if stored != computed {
        note(
            "dirty",
            "checksum_invalid",
            format!(
                "Base block checksum {stored:08x}, calculated {computed:08x}: base block to be restored from a log, time taken from the first hbin block"
            ),
        );
    }
    let (major, minor) = (u32_at(b, 20), u32_at(b, 24));
    if major != 1 || !(3..=6).contains(&minor) {
        note(
            "anomaly",
            "version_unknown",
            format!("Version {major}.{minor} is outside the documented 1.3–1.6"),
        );
    }
    let file_type = u32_at(b, 28);
    if file_type != 0 {
        note(
            "anomaly",
            "not_primary",
            format!(
                "File type {file_type} ({}): this is not a primary hive file",
                file_type_name(file_type)
            ),
        );
    }
    let format = u32_at(b, 32);
    if format != 1 {
        note(
            "anomaly",
            "file_format",
            format!("File format {format}, only 1 is documented"),
        );
    }
    let root = u32_at(b, 36);
    let data = u32_at(b, 40);
    if data == 0 || !data.is_multiple_of(4096) {
        note(
            "anomaly",
            "data_size",
            format!("hbin block data size {data} is not a positive multiple of 4096"),
        );
    }
    if root >= data || !root.is_multiple_of(8) || root < HBIN_HEADER as u32 {
        note(
            "anomaly",
            "root_offset",
            format!("Root offset {root} is outside the hbin block data or unaligned"),
        );
    }
    let clustering = u32_at(b, 44);
    if clustering != 1 && clustering != 8 {
        note(
            "info",
            "clustering_factor",
            format!("Clustering factor {clustering}, usually 1 or 8"),
        );
    }
    let end = BASE as u64 + u64::from(data);
    let missing = end.saturating_sub(file_size);
    if missing > 0 {
        note(
            "anomaly",
            "truncated",
            format!("Copy is {missing} B shorter than the hbin block data declared in the header"),
        );
    }
    let remnant = file_size.saturating_sub(end);
    if remnant > 0 {
        note(
            "info",
            "remnant",
            format!("{remnant} B of padding or remnant data after the last hbin block"),
        );
    }

    let offreg = if &b[176..180] == b"OfRg" {
        Some(Offreg {
            layout: "6.2+",
            flags: format!("{:08x}", u32_at(b, 180)),
            serialized: Filetime::new(u64_at(b, 512)),
        })
    } else if &b[168..172] == b"OfRg" {
        Some(Offreg {
            layout: "6.1",
            flags: format!("{:08x}", u32_at(b, 172)),
            serialized: Filetime::new(u64_at(b, 512)),
        })
    } else {
        None
    };
    let ktm = (&b[164..168] == b"rmtm").then(|| {
        let flags = u32_at(b, 144);
        let raw = u64_at(b, 168);
        let legacy = offreg.as_ref().is_some_and(|o| o.layout == "6.1");
        Ktm {
            rm_id: guid(&b[112..128]),
            log_id: guid(&b[128..144]),
            tm_id: guid(&b[148..164]),
            flags: format!("{flags:08x}"),
            locked_by_ktm: flags & 1 != 0,
            flag_2: flags & 2 != 0,
            last_reorganized: (!legacy && raw != 0).then(|| Reorganized {
                time: Filetime::new(raw),
                defragmented: raw & 1 != 0,
                access_history_cleared: raw & 2 != 0,
                scheduled_only: raw <= 2,
            }),
        }
    });
    if ktm.as_ref().is_some_and(|k| k.locked_by_ktm) {
        note(
            "info",
            "ktm_locked",
            "KTM locked the hive: pending transactions expected, check the logs".into(),
        );
    }

    let first_bin = (head.len() >= BASE + HBIN_HEADER && file_size >= (BASE + HBIN_HEADER) as u64)
        .then(|| {
            let h = &head[BASE..BASE + HBIN_HEADER];
            FirstBin {
                signature_ok: &h[..4] == b"hbin",
                offset: u32_at(h, 4).to_string(),
                size: u32_at(h, 8).to_string(),
                timestamp: Filetime::new(u64_at(h, 20)),
            }
        });
    match &first_bin {
        Some(f) if !f.signature_ok || f.offset != "0" => note(
            "anomaly",
            "first_bin",
            "The first block after the header is not an hbin block with offset 0".into(),
        ),
        None if data > 0 => note(
            "anomaly",
            "first_bin",
            "The copy has no first hbin block".into(),
        ),
        _ => {}
    }

    let state = if findings.iter().any(|f| f.kind == "dirty") {
        "needs_logs"
    } else if findings.iter().any(|f| f.kind == "anomaly") {
        "anomalies"
    } else {
        "clean"
    };
    Ok(Header {
        schema: SCHEMA,
        source: source.into(),
        sha256: sha256.into(),
        state,
        primary_sequence: primary.to_string(),
        secondary_sequence: secondary.to_string(),
        last_written: Filetime::new(u64_at(b, 12)),
        version: format!("{major}.{minor}"),
        file_type: file_type.to_string(),
        file_type_name: file_type_name(file_type),
        file_format: format.to_string(),
        root_cell_offset: root.to_string(),
        hive_bins_data_size: data.to_string(),
        clustering_factor: clustering.to_string(),
        file_name: Utf16Field::decode(&b[48..112]),
        checksum: Checksum {
            stored: format!("{stored:08x}"),
            computed: format!("{computed:08x}"),
            valid: stored == computed,
        },
        ktm,
        offreg,
        first_bin,
        layout: Layout {
            file_size: file_size.to_string(),
            hive_bins_end: end.to_string(),
            remnant_bytes: remnant.to_string(),
            missing_bytes: missing.to_string(),
        },
        findings,
    })
}

/// Reads a hive copy once: the head for the header, the whole file for
/// SHA-256. A copy whose size or content changed while being read is
/// refused.
pub fn read(path: &Path) -> Result<Header> {
    let mut f = Steady::open(path)?;
    let size = f.metadata()?.len();
    ensure(f.metadata()?.is_file(), "REGF: this is not a regular file")?;
    let mut head = Vec::with_capacity(BASE + HBIN_HEADER);
    let mut sha = Sha256::new();
    let mut buf = vec![0; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let want = (BASE + HBIN_HEADER).saturating_sub(head.len()).min(n);
        head.extend_from_slice(&buf[..want]);
        sha.update(&buf[..n]);
        total += n as u64;
    }
    if total != size {
        return Err(Error::Invalid(format!(
            "REGF: size of the copy changed during the read ({size} → {total} B)"
        )));
    }
    let sha256 = format!("{:x}", sha.finalize());
    f.confirm("REGF", size, &sha256)?;
    parse(&head, total, &path.to_string_lossy(), &sha256)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A synthetic base block with one empty hive bin, valid checksum.
    pub(crate) fn hive(data: u32) -> Vec<u8> {
        let mut b = vec![0u8; BASE + data as usize];
        b[..4].copy_from_slice(b"regf");
        for (i, v) in [
            (4, 7),
            (8, 7),
            (20, 1),
            (24, 5),
            (28, 0),
            (32, 1),
            (36, 32),
            (40, data),
            (44, 1),
        ] {
            b[i..i + 4].copy_from_slice(&u32::to_le_bytes(v));
        }
        b[12..20].copy_from_slice(&132_223_104_000_000_000u64.to_le_bytes());
        for (i, u) in "LAB\\NTUSER.DAT".encode_utf16().enumerate() {
            b[48 + 2 * i..50 + 2 * i].copy_from_slice(&u.to_le_bytes());
        }
        if data >= 4096 {
            let h = &mut b[BASE..];
            h[..4].copy_from_slice(b"hbin");
            h[8..12].copy_from_slice(&4096u32.to_le_bytes());
            h[20..28].copy_from_slice(&132_223_104_000_000_000u64.to_le_bytes());
        }
        seal(&mut b);
        b
    }
    pub(crate) fn seal(b: &mut [u8]) {
        let c = checksum(b);
        b[508..512].copy_from_slice(&c.to_le_bytes());
    }
    fn check(b: &[u8]) -> Header {
        parse(b, b.len() as u64, "test", "00").unwrap()
    }
    fn codes(h: &Header) -> Vec<&'static str> {
        h.findings.iter().map(|f| f.code).collect()
    }

    #[test]
    fn clean_copy_reports_fields() {
        let h = check(&hive(4096));
        assert_eq!(h.state, "clean", "{:?}", h.findings);
        assert_eq!(h.version, "1.5");
        assert_eq!(h.file_type_name, "primary");
        assert_eq!(h.file_name.text.as_deref(), Some("LAB\\NTUSER.DAT"));
        assert_eq!(h.file_name.raw_hex.len(), 128);
        assert!(h.checksum.valid);
        assert_eq!(h.primary_sequence, "7");
        assert_eq!(
            h.last_written.utc.as_deref(),
            Some("2020-01-01T00:00:00.0000000Z")
        );
        let f = h.first_bin.as_ref().unwrap();
        assert!(f.signature_ok);
        assert_eq!(f.timestamp, h.last_written);
        assert_eq!(h.layout.remnant_bytes, "0");
        assert!(h.ktm.is_none() && h.offreg.is_none());
    }

    #[test]
    fn sequence_mismatch_needs_logs_not_refusal() {
        let mut b = hive(4096);
        b[4..8].copy_from_slice(&8u32.to_le_bytes());
        seal(&mut b);
        let h = check(&b);
        assert_eq!(h.state, "needs_logs");
        assert_eq!(codes(&h), ["sequence_mismatch"]);
        assert!(h.findings[0].text.contains("8 and 7"));
        assert!(h.checksum.valid);
    }

    #[test]
    fn wrong_checksum_needs_logs() {
        let mut b = hive(4096);
        b[508] ^= 0x40;
        let h = check(&b);
        assert_eq!(h.state, "needs_logs");
        assert_eq!(codes(&h), ["checksum_invalid"]);
        assert!(!h.checksum.valid);
        assert_ne!(h.checksum.stored, h.checksum.computed);
    }

    #[test]
    fn checksum_maps_zero_and_minus_one() {
        let mut b = vec![0u8; 512];
        assert_eq!(checksum(&b), 1);
        b[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(checksum(&b), u32::MAX - 1);
        b[4..8].copy_from_slice(&0x0f0f_0f0fu32.to_le_bytes());
        assert_eq!(checksum(&b), 0xf0f0_f0f0);
        // The stored checksum itself is outside the 508 summed bytes.
        b[508..512].copy_from_slice(&[0xff; 4]);
        assert_eq!(checksum(&b), 0xf0f0_f0f0);
    }

    #[test]
    fn refuses_short_or_foreign_files() {
        let b = hive(4096);
        for (bytes, size, text) in [(&b[..4095], 4095, "shorter"), (&b[..], 4095, "shorter")] {
            let e = parse(bytes, size, "t", "00").unwrap_err().to_string();
            assert!(e.contains(text), "{e}");
        }
        let mut other = b.clone();
        other[..4].copy_from_slice(b"hbin");
        let e = parse(&other, other.len() as u64, "t", "00").unwrap_err();
        assert!(e.to_string().contains("regf signature"));
    }

    #[test]
    fn structural_anomalies_are_listed_each() {
        let mut b = hive(4096);
        for (i, v) in [(20, 2), (28, 6), (32, 2), (36, 4100), (40, 4000), (44, 3)] {
            b[i..i + 4].copy_from_slice(&u32::to_le_bytes(v));
        }
        seal(&mut b);
        let h = check(&b);
        assert_eq!(h.state, "anomalies");
        assert_eq!(h.file_type_name, "log_new_format");
        assert_eq!(
            codes(&h),
            [
                "version_unknown",
                "not_primary",
                "file_format",
                "data_size",
                "root_offset",
                "clustering_factor",
                "remnant"
            ]
        );
    }

    #[test]
    fn truncated_copy_and_missing_first_bin() {
        let b = hive(8192);
        let h = parse(&b[..BASE], BASE as u64, "t", "00").unwrap();
        assert_eq!(codes(&h), ["truncated", "first_bin"]);
        assert_eq!(h.layout.missing_bytes, "8192");
        assert!(h.first_bin.is_none());
        let h = parse(&b[..BASE + 32], 6000, "t", "00").unwrap();
        assert_eq!(codes(&h), ["truncated"]);
        assert_eq!(h.layout.missing_bytes, "6288");
        let mut c = hive(4096);
        c[BASE..BASE + 4].copy_from_slice(b"hbix");
        assert_eq!(codes(&check(&c)), ["first_bin"]);
    }

    #[test]
    fn remnant_is_info_only() {
        let mut b = hive(4096);
        b.extend_from_slice(&[0xab; 512]);
        let h = check(&b);
        assert_eq!(h.state, "clean");
        assert_eq!(codes(&h), ["remnant"]);
        assert_eq!(h.layout.remnant_bytes, "512");
    }

    #[test]
    fn ktm_and_offreg_fields() {
        let mut b = hive(4096);
        b[112..128].copy_from_slice(&[
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]);
        b[144..148].copy_from_slice(&3u32.to_le_bytes());
        b[164..168].copy_from_slice(b"rmtm");
        b[168..176].copy_from_slice(&(132_223_104_000_000_000u64 | 2).to_le_bytes());
        b[176..180].copy_from_slice(b"OfRg");
        b[180..184].copy_from_slice(&1u32.to_le_bytes());
        b[512..520].copy_from_slice(&132_223_104_000_000_000u64.to_le_bytes());
        seal(&mut b);
        let h = check(&b);
        let k = h.ktm.as_ref().unwrap();
        assert_eq!(k.rm_id, "00112233-4455-6677-8899-aabbccddeeff");
        assert!(k.locked_by_ktm && k.flag_2);
        let r = k.last_reorganized.as_ref().unwrap();
        assert!(!r.defragmented && r.access_history_cleared && !r.scheduled_only);
        assert_eq!(h.offreg.as_ref().unwrap().layout, "6.2+");
        assert_eq!(codes(&h), ["ktm_locked"]);
        assert_eq!(h.state, "clean");
        // Legacy offreg 6.1 reuses offset 168: no reorganization time then.
        b[176..180].fill(0);
        b[168..172].copy_from_slice(b"OfRg");
        seal(&mut b);
        let h = check(&b);
        assert_eq!(h.offreg.as_ref().unwrap().layout, "6.1");
        assert!(h.ktm.unwrap().last_reorganized.is_none());
    }

    #[test]
    fn broken_utf16_name_kept_raw() {
        let mut b = hive(4096);
        b[48..52].copy_from_slice(&[0x41, 0x00, 0x00, 0xd8]);
        b[52..112].fill(0x20);
        seal(&mut b);
        let n = check(&b).file_name;
        assert!(n.text.is_none() && n.error.is_some());
        assert!(n.raw_hex.starts_with("410000d8"));
    }

    #[test]
    fn filetime_out_of_range_has_no_text() {
        let mut b = hive(4096);
        b[12..20].copy_from_slice(&u64::MAX.to_le_bytes());
        seal(&mut b);
        let h = check(&b);
        assert_eq!(h.last_written.raw, u64::MAX.to_string());
        assert!(h.last_written.utc.is_none());
    }

    #[test]
    fn read_hashes_whole_file() {
        let dir = std::env::temp_dir().join(format!("difiro-hive-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("NTUSER.DAT");
        let mut b = hive(8192);
        b.extend_from_slice(&[1; 70_000]);
        std::fs::write(&path, &b).unwrap();
        let h = read(&path);
        std::fs::remove_dir_all(&dir).unwrap();
        let h = h.unwrap();
        assert_eq!(h.sha256, crate::hash(&b));
        assert_eq!(h.layout.file_size, b.len().to_string());
        assert_eq!(h.layout.remnant_bytes, "70000");
    }
}
