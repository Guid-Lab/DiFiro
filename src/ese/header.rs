//! SR-01, part one: the database header (DBFILEHDR) in page 0 and its
//! shadow copy in page 1. A wrong magic rejects the file; a wrong checksum,
//! a differing shadow or an unknown state keep the header readable but
//! mark it as an anomaly.
use super::{
    FILE_TYPE_AT, LogPosition, LogTime, MAGIC, SIGNATURE_LEN, Signature, checksum_old,
    file_type_name, hex, i32_at, lgpos, logtime, signature, u32_at, u64_at,
};
use crate::evtx::Finding;
use serde::Serialize;

/// Bytes of DBFILEHDR read here (the structure is 748 bytes long).
pub const USED: usize = 748;
/// Page sizes the engine accepts (2 KiB only up to Windows 8.1).
pub const PAGE_SIZES: [u32; 5] = [2048, 4096, 8192, 16384, 32768];
/// Page size meant by a zero field.
pub const PAGE_DEFAULT: u32 = 4096;
/// Largest header page, so at most two of them are kept in memory.
pub const PAGE_MAX: usize = 32768;

pub fn state_name(s: u32) -> &'static str {
    match s {
        1 => "just_created",
        2 => "dirty_shutdown",
        3 => "clean_shutdown",
        4 => "being_converted",
        5 => "force_detach",
        _ => "unknown",
    }
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct DbHeader {
    pub magic: String,
    pub magic_ok: bool,
    /// ulVersion, 0x620 for every format since Windows 2000.
    pub format_version: String,
    /// ulDaeUpdateMajor and ulDaeUpdateMinor (format revision).
    pub format_update_major: u32,
    pub format_update_minor: u32,
    pub file_type: u32,
    pub file_type_name: &'static str,
    /// dbtime of the last change.
    pub db_time: u64,
    pub db_signature: Signature,
    pub state_code: u32,
    pub state: &'static str,
    pub log_consistent: LogPosition,
    pub time_consistent: LogTime,
    pub time_attach: LogTime,
    pub log_attach: LogPosition,
    pub time_detach: LogTime,
    pub log_detach: LogPosition,
    pub dbid: u32,
    pub log_signature: Signature,
    pub flags: String,
    pub os_version: String,
    /// The field as stored; 0 means 4096.
    pub page_size_field: u32,
    pub page_size: u32,
    pub repair_count: u32,
    pub time_repair: LogTime,
    /// lGenMinRequired..lGenMaxRequired: logs recovery needs.
    pub log_required_min: i32,
    pub log_required_max: i32,
    pub log_committed: i32,
    pub log_recovering: i32,
    pub log_min_consistent: i32,
    pub checksum_stored: String,
    pub checksum_computed: String,
    pub checksum_ok: bool,
    /// Bytes the checksum covered (the whole header page).
    pub checksum_bytes: usize,
    pub findings: Vec<Finding>,
    /// "ok", "anomalies" or "rejected".
    pub state_read: &'static str,
}

/// Reads the header from the bytes of page 0 (may be shorter than a page).
pub fn parse(b: &[u8]) -> DbHeader {
    let mut h = DbHeader::default();
    if b.len() < 8 {
        h.magic = hex(b);
        h.findings.push(Finding::anomaly(
            "header_truncated",
            format!(
                "The file is {} B, too small for an ESE database header",
                b.len()
            ),
        ));
        h.state_read = "rejected";
        return h;
    }
    let magic = u32_at(b, 4);
    h.magic = format!("{magic:08x}");
    h.magic_ok = magic == MAGIC;
    if !h.magic_ok {
        h.findings.push(Finding::anomaly(
            "not_ese",
            format!("Signature {magic:08x} instead of 89abcdef; this is not an ESE database"),
        ));
        h.state_read = "rejected";
        return h;
    }
    if b.len() < USED {
        h.findings.push(Finding::anomaly(
            "header_truncated",
            format!("The header is {} B, {USED} B needed", b.len()),
        ));
        h.state_read = "rejected";
        return h;
    }
    h.format_version = format!("{:#x}", u32_at(b, 8));
    h.db_time = u64_at(b, 16);
    h.db_signature = signature(&b[24..24 + SIGNATURE_LEN]);
    h.state_code = u32_at(b, 52);
    h.state = state_name(h.state_code);
    h.log_consistent = lgpos(&b[56..64]);
    h.time_consistent = logtime(&b[64..72]);
    h.time_attach = logtime(&b[72..80]);
    h.log_attach = lgpos(&b[80..88]);
    h.time_detach = logtime(&b[88..96]);
    h.log_detach = lgpos(&b[96..104]);
    h.dbid = u32_at(b, 104);
    h.log_signature = signature(&b[108..108 + SIGNATURE_LEN]);
    h.flags = format!("{:#x}", u32_at(b, 208));
    h.os_version = format!(
        "{}.{}.{} SP{}",
        u32_at(b, 216),
        u32_at(b, 220),
        u32_at(b, 224),
        u32_at(b, 228)
    );
    h.format_update_major = u32_at(b, 232);
    h.page_size_field = u32_at(b, 236);
    h.repair_count = u32_at(b, 240);
    h.time_repair = logtime(&b[244..252]);
    h.log_required_min = i32_at(b, 296);
    h.log_required_max = i32_at(b, 300);
    h.log_committed = i32_at(b, 416);
    h.log_recovering = i32_at(b, 536);
    h.log_min_consistent = i32_at(b, 640);
    h.format_update_minor = u32_at(b, 644);
    h.file_type = u32_at(b, FILE_TYPE_AT);
    h.file_type_name = file_type_name(h.file_type);
    let f = &mut h.findings;
    h.page_size = if h.page_size_field == 0 {
        PAGE_DEFAULT
    } else {
        h.page_size_field
    };
    if !PAGE_SIZES.contains(&h.page_size) {
        f.push(Finding::anomaly(
            "page_size_invalid",
            format!(
                "Page size {} B is not allowed; the checksum is computed over {PAGE_DEFAULT} B",
                h.page_size_field
            ),
        ));
        h.page_size = PAGE_DEFAULT;
    }
    h.checksum_bytes = (h.page_size as usize).min(b.len());
    if b.len() < h.page_size as usize {
        f.push(Finding::anomaly(
            "header_page_truncated",
            format!(
                "The header page has {} B of {} B; checksum computed from an incomplete page",
                b.len(),
                h.page_size
            ),
        ));
    }
    let stored = u32_at(b, 0);
    let computed = checksum_old(&b[..h.checksum_bytes]);
    h.checksum_stored = format!("{stored:08x}");
    h.checksum_computed = format!("{computed:08x}");
    h.checksum_ok = stored == computed;
    if !h.checksum_ok {
        f.push(Finding::anomaly(
            "header_checksum",
            format!(
                "Header checksum {} differs from the stored {}",
                h.checksum_computed, h.checksum_stored
            ),
        ));
    }
    match h.file_type {
        1 => {}
        0 => f.push(Finding::info(
            "file_type_unset",
            "The file type field is zero (older header format)".into(),
        )),
        t => f.push(Finding::anomaly(
            "file_type_not_database",
            format!(
                "File type {t} ({}) instead of 1 (database)",
                file_type_name(t)
            ),
        )),
    }
    match h.state_code {
        3 => {}
        2 => f.push(Finding::info(
            "state_dirty",
            format!(
                "Database not shut down cleanly; logs {}–{} are needed for consistency",
                h.log_required_min, h.log_required_max
            ),
        )),
        1 | 4 | 5 => f.push(Finding::info(
            "state_other",
            format!("Database state {} ({})", h.state_code, h.state),
        )),
        s => f.push(Finding::anomaly(
            "state_unknown",
            format!("Unknown database state {s}"),
        )),
    }
    if h.log_required_min > h.log_required_max {
        f.push(Finding::anomaly(
            "log_range_reversed",
            format!(
                "Required log range reversed: {} > {}",
                h.log_required_min, h.log_required_max
            ),
        ));
    }
    h.state_read = if super::has_anomaly(&h.findings) {
        "anomalies"
    } else {
        "ok"
    };
    h
}

/// Comparison of the shadow header (page 1) with page 0.
#[derive(Serialize, Debug, Clone, Default)]
pub struct Shadow {
    pub present: bool,
    pub checksum_ok: bool,
    pub identical: bool,
    /// First offset where the pages differ, when they do.
    pub first_difference: Option<usize>,
}

pub fn shadow(page0: &[u8], page1: &[u8], page_size: usize, f: &mut Vec<Finding>) -> Shadow {
    let mut s = Shadow::default();
    if page1.len() < page_size || page0.len() < page_size {
        f.push(Finding::anomaly(
            "shadow_missing",
            format!("No full header copy on page 1 ({page_size} B from offset {page_size})"),
        ));
        return s;
    }
    s.present = true;
    let (a, b) = (&page0[..page_size], &page1[..page_size]);
    s.checksum_ok = u32_at(b, 0) == checksum_old(b) && u32_at(b, 4) == MAGIC;
    s.first_difference = a.iter().zip(b).position(|(x, y)| x != y);
    s.identical = s.first_difference.is_none();
    if !s.checksum_ok {
        f.push(Finding::anomaly(
            "shadow_checksum",
            "The header copy on page 1 has a bad checksum or signature".into(),
        ));
    } else if let Some(at) = s.first_difference {
        f.push(Finding::anomaly(
            "shadow_differs",
            format!("The header copy differs from page 0 from byte {at}"),
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::super::sample;
    use super::*;

    fn page0(f: &[u8]) -> &[u8] {
        &f[..sample::PAGE]
    }

    #[test]
    fn clean_header_reads_every_field() {
        let log = sample::sign(7, "LAB-SRU");
        let f = sample::database(3, 0, 0, &log);
        let h = parse(page0(&f));
        assert_eq!(h.state_read, "ok", "{:?}", h.findings);
        assert!(h.magic_ok && h.checksum_ok);
        assert_eq!(h.state, "clean_shutdown");
        assert_eq!(h.file_type_name, "database");
        assert_eq!(h.format_version, "0x620");
        assert_eq!(h.format_update_major, 0x14);
        assert_eq!(h.page_size, 4096);
        assert_eq!(h.checksum_bytes, 4096);
        assert_eq!(h.db_time, 0x1234);
        assert_eq!(h.db_signature.computer, "LAB-SRU");
        assert_eq!(h.log_signature.random, "00000007");
        assert_eq!(h.os_version, "10.0.26100 SP0");
        assert_eq!(
            h.log_consistent,
            LogPosition {
                generation: 5,
                sector: 8,
                offset: 0x1c
            }
        );
        assert_eq!(h.time_consistent.text, "2026-12-18T09:00:00.000Z");
        assert_eq!(h.time_attach.text, "2026-12-18T08:31:00.005Z");
        assert!(!h.time_detach.set);
        assert_eq!((h.log_required_min, h.log_required_max), (0, 0));
        let mut fs = Vec::new();
        let s = shadow(page0(&f), &f[4096..8192], 4096, &mut fs);
        assert!(s.present && s.checksum_ok && s.identical && fs.is_empty());
    }

    #[test]
    fn dirty_state_is_noted_not_an_anomaly() {
        let f = sample::database(2, 3, 5, &sample::sign(7, "LAB"));
        let h = parse(page0(&f));
        assert_eq!(h.state_read, "ok");
        assert_eq!(h.state, "dirty_shutdown");
        assert!(h.findings.iter().any(|x| x.code == "state_dirty"));
        assert_eq!((h.log_required_min, h.log_required_max), (3, 5));
    }

    #[test]
    fn bad_magic_rejects_and_bad_checksum_is_anomaly() {
        let mut f = sample::database(3, 0, 0, &sample::sign(7, "LAB"));
        f[4] ^= 0xff;
        let h = parse(page0(&f));
        assert_eq!(h.state_read, "rejected");
        assert_eq!(h.findings[0].code, "not_ese");

        let mut f = sample::database(3, 0, 0, &sample::sign(7, "LAB"));
        f[2000] ^= 1;
        let h = parse(page0(&f));
        assert_eq!(h.state_read, "anomalies");
        assert!(!h.checksum_ok);
        assert!(h.findings.iter().any(|x| x.code == "header_checksum"));
        assert!(parse(&f[..100]).state_read == "rejected");
        assert!(parse(&f[..3]).state_read == "rejected");
    }

    #[test]
    fn checksum_covers_the_whole_page_not_only_the_structure() {
        let mut f = sample::database(3, 0, 0, &sample::sign(7, "LAB"));
        f[4000] = 9;
        assert!(!parse(page0(&f)).checksum_ok);
    }

    #[test]
    fn shadow_differences_are_reported() {
        let f = sample::database(3, 0, 0, &sample::sign(7, "LAB"));
        let mut other = f[4096..8192].to_vec();
        other[300] = 9;
        sample::seal(&mut other);
        let mut fs = Vec::new();
        let s = shadow(page0(&f), &other, 4096, &mut fs);
        assert!(s.checksum_ok && !s.identical);
        assert_eq!(s.first_difference, Some(0));
        assert_eq!(fs[0].code, "shadow_differs");

        other[10] ^= 1;
        let mut fs = Vec::new();
        shadow(page0(&f), &other, 4096, &mut fs);
        assert_eq!(fs[0].code, "shadow_checksum");

        let mut fs = Vec::new();
        let s = shadow(page0(&f), &[], 4096, &mut fs);
        assert!(!s.present);
        assert_eq!(fs[0].code, "shadow_missing");
    }

    #[test]
    fn unknown_state_type_and_page_size_are_anomalies() {
        let mut f = sample::database(3, 0, 0, &sample::sign(7, "LAB"));
        f[52] = 9;
        f[FILE_TYPE_AT] = 3;
        f[236..240].copy_from_slice(&5000u32.to_le_bytes());
        sample::seal(&mut f[..4096]);
        let h = parse(page0(&f));
        let codes: Vec<_> = h.findings.iter().map(|x| x.code).collect();
        assert!(codes.contains(&"state_unknown"), "{codes:?}");
        assert!(codes.contains(&"file_type_not_database"), "{codes:?}");
        assert!(codes.contains(&"page_size_invalid"), "{codes:?}");
        assert_eq!(h.page_size, 4096);
    }
}
