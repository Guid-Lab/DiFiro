//! SR-01, part two: the files that travel with a database copy (logs,
//! checkpoint, reserve logs, flush map) and whether the logs a dirty
//! database needs are all there. Nothing is replayed or repaired: a
//! missing generation is only reported, as a visible gap.
use super::{
    FILE_TYPE_AT, LOG_HEADER, SIGNATURE_LEN, checksum_old, file_type_name, has_anomaly, i32_at,
    logtime, u32_at,
};
use super::{LogTime, header};
use crate::evtx::Finding;
use crate::{Error, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

pub const SCHEMA: &str = "difiro.ese-header/1";
/// Missing generations listed by number; the count is always whole.
pub const MISSING_SHOWN: usize = 100;

/// One file next to the database.
#[derive(Serialize, Debug, Clone, Default)]
pub struct Companion {
    pub name: String,
    /// From the name: "log_current", "log_archived", "log_temp",
    /// "log_reserve", "checkpoint", "flush_map" or "other".
    pub kind: &'static str,
    pub size: u64,
    pub sha256: String,
    /// File type stored at offset 667 (none when the file is too short).
    pub file_type: Option<u32>,
    pub file_type_name: &'static str,
    /// Log generation from the header (logs), or the checkpoint generation.
    pub generation: Option<i32>,
    /// Generation written in an archived log name.
    pub name_generation: Option<i32>,
    pub created: Option<LogTime>,
    /// Whether the log signature equals the one in the database header.
    pub log_signature_match: Option<bool>,
    pub checksum_ok: Option<bool>,
    /// "ok", "foreign", "checksum", "type_mismatch", "truncated" or
    /// "unread"; "listed" for files of other kinds.
    pub state: &'static str,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct LogChain {
    pub required_min: i32,
    pub required_max: i32,
    /// Generations of usable logs (own signature, sound header).
    pub present: Vec<i32>,
    /// Highest generation checked for gaps.
    pub checked_to: i32,
    pub missing_count: u64,
    pub missing_required_count: u64,
    pub missing: Vec<i32>,
    pub foreign: Vec<String>,
    pub checkpoint_generation: Option<i32>,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub schema: &'static str,
    /// "ok", "anomalies" or "rejected".
    pub state: &'static str,
    /// "clean", "dirty_complete", "dirty_gap", "dirty_range_unknown",
    /// "other_state" or "not_read".
    pub consistency: &'static str,
    pub source: String,
    pub size: u64,
    /// SHA-256 of the copy before and after everything was read.
    pub sha256: String,
    pub sha256_after: String,
    pub unchanged: bool,
    pub companions_folder: String,
    pub header: header::DbHeader,
    pub shadow: header::Shadow,
    pub files: Vec<Companion>,
    pub logs: LogChain,
    pub findings: Vec<Finding>,
}

pub(super) fn not_file() -> Error {
    Error::Invalid("SR [not_file]: this is not a regular file".into())
}

pub(super) fn read_full(f: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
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

/// Hashes the whole file, keeping its first `keep` bytes.
pub(super) fn hash_file(path: &Path, keep: usize) -> std::io::Result<(String, u64, Vec<u8>)> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut head = vec![0u8; keep];
    let n = read_full(&mut f, &mut head)?;
    head.truncate(n);
    h.update(&head);
    let mut total = n as u64;
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let k = read_full(&mut f, &mut buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        total += k as u64;
    }
    Ok((format!("{:x}", h.finalize()), total, head))
}

fn kind_of(name: &str) -> (&'static str, Option<i32>) {
    let lower = name.to_ascii_lowercase();
    let Some((stem, ext)) = lower.rsplit_once('.') else {
        return ("other", None);
    };
    match ext {
        "chk" => ("checkpoint", None),
        "jfm" => ("flush_map", None),
        "jrs" => ("log_reserve", None),
        "log" if stem.len() == 3 => ("log_current", None),
        "log" if stem.len() == 6 && stem.ends_with("tmp") => ("log_temp", None),
        "log" if matches!(stem.len(), 8 | 11) && stem.is_char_boundary(3) => {
            match u32::from_str_radix(&stem[3..], 16) {
                Ok(g) if stem[3..].bytes().all(|c| c.is_ascii_hexdigit()) => {
                    ("log_archived", i32::try_from(g).ok())
                }
                _ => ("other", None),
            }
        }
        _ => ("other", None),
    }
}

fn companion(path: &Path, name: String, log_sig: &[u8]) -> Companion {
    let (kind, name_generation) = kind_of(&name);
    let mut c = Companion {
        name,
        kind,
        name_generation,
        file_type_name: "",
        ..Companion::default()
    };
    let Ok((sha, size, head)) = hash_file(path, LOG_HEADER) else {
        c.state = "unread";
        return c;
    };
    (c.sha256, c.size) = (sha, size);
    if kind == "other" {
        c.state = "listed";
        return c;
    }
    if head.len() < FILE_TYPE_AT + 4 {
        c.state = "truncated";
        return c;
    }
    let t = u32_at(&head, FILE_TYPE_AT);
    c.file_type = Some(t);
    c.file_type_name = file_type_name(t);
    let expected = match kind {
        "checkpoint" => 4,
        "flush_map" => 7,
        _ => 3,
    };
    if t != expected {
        c.state = "type_mismatch";
        return c;
    }
    if kind == "flush_map" {
        c.state = "ok";
        return c;
    }
    if head.len() < LOG_HEADER {
        c.state = "truncated";
        return c;
    }
    let (generation, sig_at) = if kind == "checkpoint" {
        (i32_at(&head, 16), 20)
    } else {
        c.created = Some(logtime(&head[16..24]));
        (i32_at(&head, 4), 44)
    };
    c.generation = Some(generation);
    let sig_ok = &head[sig_at..sig_at + SIGNATURE_LEN] == log_sig;
    c.log_signature_match = Some(sig_ok);
    let sum_ok = u32_at(&head, 0) == checksum_old(&head[..LOG_HEADER]);
    c.checksum_ok = Some(sum_ok);
    c.state = if !sum_ok {
        "checksum"
    } else if !sig_ok {
        "foreign"
    } else {
        "ok"
    };
    c
}

/// SR-01: header of a database copy and the completeness of the files
/// next to it (`folder`, by default the folder of the copy).
pub fn inspect(path: &Path, folder: Option<&Path>) -> Result<Report> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(not_file());
    }
    let folder: PathBuf = match folder {
        Some(d) => {
            if !std::fs::metadata(d).is_ok_and(|m| m.is_dir()) {
                return Err(Error::Invalid(format!(
                    "SR [folder_missing]: companion file folder missing {}",
                    d.display()
                )));
            }
            d.to_path_buf()
        }
        None => path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf),
    };
    let (sha256, size, head) = hash_file(path, 2 * header::PAGE_MAX)?;
    let h = header::parse(&head[..head.len().min(header::PAGE_MAX)]);
    let mut findings = Vec::new();
    let page = h.page_size as usize;
    let shadow = if h.state_read == "rejected" {
        header::Shadow::default()
    } else {
        let p1 = head.get(page..).unwrap_or(&[]);
        header::shadow(&head, p1, page, &mut findings)
    };
    let mut files = Vec::new();
    let mut logs = LogChain {
        required_min: h.log_required_min,
        required_max: h.log_required_max,
        ..LogChain::default()
    };
    let consistency = if h.state_read == "rejected" {
        "not_read"
    } else {
        let own = std::fs::canonicalize(path).ok();
        let log_sig = head[108..108 + SIGNATURE_LEN].to_vec();
        let mut entries: Vec<_> = std::fs::read_dir(&folder)?
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
            .filter(|e| own.is_none() || std::fs::canonicalize(e.path()).ok() != own)
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            files.push(companion(&e.path(), name, &log_sig));
        }
        chain(&h, &files, &mut logs, &mut findings)
    };
    let (sha256_after, size_after, _) = hash_file(path, 0)?;
    let unchanged = sha256_after == sha256 && size_after == size;
    if !unchanged {
        findings.push(Finding::anomaly(
            "source_changed",
            format!("The database copy changed during the read ({sha256} → {sha256_after})"),
        ));
    }
    let state = if h.state_read == "rejected" {
        "rejected"
    } else if h.state_read != "ok" || has_anomaly(&findings) {
        "anomalies"
    } else {
        "ok"
    };
    Ok(Report {
        schema: SCHEMA,
        state,
        consistency,
        source: path.display().to_string(),
        size,
        sha256,
        sha256_after,
        unchanged,
        companions_folder: folder.display().to_string(),
        header: h,
        shadow,
        files,
        logs,
        findings,
    })
}

fn chain(
    h: &header::DbHeader,
    files: &[Companion],
    logs: &mut LogChain,
    f: &mut Vec<Finding>,
) -> &'static str {
    let mut present = Vec::new();
    for c in files {
        match c.state {
            "foreign" if c.kind == "checkpoint" => f.push(Finding::anomaly(
                "checkpoint_foreign",
                format!("Checkpoint {} belongs to another log stream", c.name),
            )),
            "foreign" => {
                logs.foreign.push(c.name.clone());
                f.push(Finding::anomaly(
                    "log_foreign",
                    format!(
                        "Log {} (generation {}) has a different signature than the database; not counted in the sequence",
                        c.name,
                        c.generation.unwrap_or(0)
                    ),
                ));
            }
            "checksum" => f.push(Finding::anomaly(
                "log_header_checksum",
                format!(
                    "{}: bad header checksum; the file is not counted in the sequence",
                    c.name
                ),
            )),
            // Reserve logs (`*resNNNNN.jrs`) and the prepared next log
            // (`*tmp.log`) are pre-allocated by ESE and never belong to the
            // recovery chain; on Windows 11 `esentutl /ml` rejects them as
            // well (-501, PARTIA-SR). A non-log header there is expected.
            "type_mismatch" if matches!(c.kind, "log_reserve" | "log_temp") => {
                f.push(Finding::info(
                    "companion_preallocated",
                    format!(
                        "{}: file prepared in advance ({}, type {}), without a log header; not part of the sequence",
                        c.name,
                        c.kind,
                        c.file_type.map_or("—".into(), |t| t.to_string()),
                    ),
                ));
            }
            "type_mismatch" | "truncated" => f.push(Finding::anomaly(
                "companion_unusable",
                format!(
                    "{}: {} (type {}), the name indicates {}",
                    c.name,
                    c.state,
                    c.file_type.map_or("—".into(), |t| t.to_string()),
                    c.kind
                ),
            )),
            "unread" => f.push(Finding::anomaly(
                "companion_unread",
                format!("{}: could not read the file", c.name),
            )),
            _ => {}
        }
        if c.state != "ok" {
            continue;
        }
        if c.kind == "checkpoint" {
            logs.checkpoint_generation = c.generation;
        }
        if matches!(c.kind, "log_current" | "log_archived") {
            let g = c.generation.unwrap_or(0);
            if let Some(n) = c.name_generation
                && n != g
            {
                f.push(Finding::anomaly(
                    "log_name_generation",
                    format!(
                        "{}: the name indicates generation {n}, the header {g}",
                        c.name
                    ),
                ));
            }
            present.push(g);
        }
    }
    present.sort_unstable();
    for w in present.windows(2) {
        if w[0] == w[1] {
            f.push(Finding::anomaly(
                "log_generation_duplicate",
                format!("Generation {} occurs in two files", w[0]),
            ));
        }
    }
    present.dedup();
    logs.present = present;
    if h.state_code != 2 {
        return if h.state_code == 3 {
            "clean"
        } else {
            "other_state"
        };
    }
    let (min, max) = (h.log_required_min, h.log_required_max);
    if min <= 0 || max < min {
        f.push(Finding::anomaly(
            "log_range_unknown",
            format!("Database not clean, but the required log range {min}–{max} is unusable"),
        ));
        return "dirty_range_unknown";
    }
    let top = logs.present.last().copied().unwrap_or(max).max(max);
    logs.checked_to = top;
    for g in min..=top {
        if logs.present.binary_search(&g).is_err() {
            logs.missing_count += 1;
            if g <= max {
                logs.missing_required_count += 1;
            }
            if logs.missing.len() < MISSING_SHOWN {
                logs.missing.push(g);
            }
        }
    }
    if logs.missing_count == 0 {
        return "dirty_complete";
    }
    let shown: Vec<String> = logs.missing.iter().map(|g| format!("{g:#x}")).collect();
    f.push(Finding::anomaly(
        "logs_missing",
        format!(
            "Gap in the logs: {} generations missing from range {min:#x}–{top:#x} (including {} required {min:#x}–{max:#x}): {}{}",
            logs.missing_count,
            logs.missing_required_count,
            shown.join(", "),
            if logs.missing_count as usize > shown.len() {
                ", …"
            } else {
                ""
            }
        ),
    ));
    "dirty_gap"
}

#[cfg(test)]
mod tests {
    use super::super::sample;
    use super::*;

    fn codes(r: &Report) -> Vec<&'static str> {
        r.findings.iter().map(|x| x.code).collect()
    }

    #[test]
    fn names_are_classified() {
        assert_eq!(kind_of("SRU.log"), ("log_current", None));
        assert_eq!(kind_of("SRU0000A.log"), ("log_archived", Some(10)));
        assert_eq!(kind_of("sru0000001b.LOG"), ("log_archived", Some(27)));
        assert_eq!(kind_of("SRUtmp.log"), ("log_temp", None));
        assert_eq!(kind_of("SRUres00001.jrs"), ("log_reserve", None));
        assert_eq!(kind_of("SRU.chk"), ("checkpoint", None));
        assert_eq!(kind_of("SRUDB.jfm"), ("flush_map", None));
        assert_eq!(kind_of("SRUzzzzz.log"), ("other", None));
        assert_eq!(kind_of("notatka.txt"), ("other", None));
        assert_eq!(kind_of("README"), ("other", None));
    }

    #[test]
    fn clean_copy_is_ok_and_unchanged() {
        let d = sample::dir("clean");
        let sig = sample::sign(7, "LAB-SRU");
        let db = sample::write(&d, "SRUDB.dat", &sample::database(3, 0, 0, &sig));
        sample::write(&d, "SRU.chk", &sample::checkpoint(5, &sig));
        sample::write(&d, "SRU.log", &sample::log(5, &sig));
        let r = inspect(&db, None).unwrap();
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert_eq!(r.consistency, "clean");
        assert!(r.unchanged && r.sha256 == r.sha256_after);
        assert_eq!(r.size, 3 * 4096);
        assert_eq!(r.files.len(), 2, "the copy itself is not a companion");
        assert_eq!(r.logs.present, vec![5]);
        assert_eq!(r.logs.checkpoint_generation, Some(5));
        assert!(r.shadow.identical);
        let log = r.files.iter().find(|c| c.name == "SRU.log").unwrap();
        assert_eq!(
            log.created.as_ref().unwrap().text,
            "2026-12-18T08:31:00.000Z"
        );
        assert_eq!(log.sha256.len(), 64);
    }

    #[test]
    fn dirty_copy_with_every_log_is_complete() {
        let d = sample::dir("dirtyok");
        let sig = sample::sign(7, "LAB-SRU");
        let db = sample::write(&d, "SRUDB.dat", &sample::database(2, 3, 5, &sig));
        sample::write(&d, "SRU00003.log", &sample::log(3, &sig));
        sample::write(&d, "SRU00004.log", &sample::log(4, &sig));
        sample::write(&d, "SRU.log", &sample::log(5, &sig));
        sample::write(&d, "SRUtmp.log", &sample::log(0, &sig));
        let r = inspect(&db, None).unwrap();
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert_eq!(r.consistency, "dirty_complete");
        assert_eq!(r.logs.present, vec![3, 4, 5]);
        assert_eq!(r.logs.missing_count, 0);
    }

    #[test]
    fn missing_required_log_is_a_visible_gap() {
        let d = sample::dir("gap");
        let sig = sample::sign(7, "LAB-SRU");
        let bytes = sample::database(2, 3, 5, &sig);
        let db = sample::write(&d, "SRUDB.dat", &bytes);
        sample::write(&d, "SRU00003.log", &sample::log(3, &sig));
        sample::write(&d, "SRU.log", &sample::log(5, &sig));
        let r = inspect(&db, None).unwrap();
        assert_eq!(r.state, "anomalies");
        assert_eq!(r.consistency, "dirty_gap");
        assert_eq!(r.logs.missing, vec![4]);
        assert_eq!(r.logs.missing_required_count, 1);
        assert!(codes(&r).contains(&"logs_missing"));
        assert!(r.findings.iter().any(|f| f.text.contains("0x4")));
        assert!(r.unchanged);
        assert_eq!(
            std::fs::read(&db).unwrap(),
            bytes,
            "the copy is never written"
        );
    }

    #[test]
    fn gap_after_the_required_range_also_counts() {
        let d = sample::dir("gaplate");
        let sig = sample::sign(7, "LAB-SRU");
        let db = sample::write(&d, "SRUDB.dat", &sample::database(2, 3, 3, &sig));
        sample::write(&d, "SRU00003.log", &sample::log(3, &sig));
        sample::write(&d, "SRU.log", &sample::log(6, &sig));
        let r = inspect(&db, None).unwrap();
        assert_eq!(r.consistency, "dirty_gap");
        assert_eq!(r.logs.missing, vec![4, 5]);
        assert_eq!(r.logs.missing_required_count, 0);
        assert_eq!(r.logs.checked_to, 6);
    }

    #[test]
    fn foreign_log_does_not_fill_the_gap() {
        let d = sample::dir("foreign");
        let sig = sample::sign(7, "LAB-SRU");
        let other = sample::sign(8, "LAB-SRU");
        let db = sample::write(&d, "SRUDB.dat", &sample::database(2, 3, 4, &sig));
        sample::write(&d, "SRU00003.log", &sample::log(3, &sig));
        sample::write(&d, "SRU.log", &sample::log(4, &other));
        sample::write(&d, "SRU.chk", &sample::checkpoint(4, &other));
        let r = inspect(&db, None).unwrap();
        assert_eq!(r.consistency, "dirty_gap");
        assert_eq!(r.logs.foreign, vec!["SRU.log".to_string()]);
        let c = codes(&r);
        assert!(c.contains(&"log_foreign") && c.contains(&"checkpoint_foreign"));
        assert_eq!(r.logs.missing, vec![4]);
    }

    #[test]
    fn damaged_and_mislabelled_logs_are_named() {
        let d = sample::dir("bad");
        let sig = sample::sign(7, "LAB-SRU");
        let db = sample::write(&d, "SRUDB.dat", &sample::database(2, 3, 5, &sig));
        let mut bad = sample::log(3, &sig);
        bad[1000] ^= 1;
        sample::write(&d, "SRU00003.log", &bad);
        sample::write(&d, "SRU00004.log", &sample::log(7, &sig));
        sample::write(&d, "SRU00005.log", &sample::log(5, &sig));
        sample::write(&d, "SRU.log", &sample::log(5, &sig));
        sample::write(&d, "SRU.chk", &[0u8; 10]);
        sample::write(&d, "SRUDB.jfm", &sample::log(1, &sig));
        let r = inspect(&db, None).unwrap();
        let c = codes(&r);
        for code in [
            "log_header_checksum",
            "log_name_generation",
            "log_generation_duplicate",
            "companion_unusable",
            "logs_missing",
        ] {
            assert!(c.contains(&code), "{code} in {c:?}");
        }
        assert_eq!(r.logs.missing, vec![3, 4, 6]);
    }

    #[test]
    fn preallocated_reserve_and_temp_logs_are_info_only() {
        let d = sample::dir("prealloc");
        let sig = sample::sign(7, "LAB-SRU");
        let db = sample::write(&d, "SRUDB.dat", &sample::database(2, 5, 5, &sig));
        sample::write(&d, "SRU.log", &sample::log(5, &sig));
        // Pre-allocated files as ESE leaves them: no log header (type 0).
        sample::write(&d, "SRUtmp.log", &[0u8; 8192]);
        sample::write(&d, "SRUres00001.jrs", &[0u8; 8192]);
        sample::write(&d, "SRUres00002.jrs", &[0u8; 8192]);
        let r = inspect(&db, None).unwrap();
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert_eq!(r.consistency, "dirty_complete");
        let c = codes(&r);
        assert!(!c.contains(&"companion_unusable"), "{c:?}");
        let pre: Vec<_> = r
            .findings
            .iter()
            .filter(|f| f.code == "companion_preallocated")
            .collect();
        assert_eq!(pre.len(), 3, "{c:?}");
        assert!(pre.iter().all(|f| f.kind == "info"));
        // A truncated reserve file, or a regular log without a log
        // header, stays an anomaly.
        sample::write(&d, "SRUres00003.jrs", &[0u8; 10]);
        sample::write(&d, "SRU00004.log", &[0u8; 8192]);
        let r = inspect(&db, None).unwrap();
        assert_eq!(r.state, "anomalies");
        let bad: Vec<_> = r
            .findings
            .iter()
            .filter(|f| f.code == "companion_unusable")
            .map(|f| f.text.clone())
            .collect();
        assert_eq!(bad.len(), 2, "{bad:?}");
        assert!(bad.iter().any(|t| t.starts_with("SRUres00003.jrs")));
        assert!(bad.iter().any(|t| t.starts_with("SRU00004.log")));
    }

    #[test]
    fn dirty_copy_without_usable_range_is_flagged() {
        let d = sample::dir("range");
        let sig = sample::sign(7, "LAB-SRU");
        let db = sample::write(&d, "SRUDB.dat", &sample::database(2, 0, 0, &sig));
        let r = inspect(&db, None).unwrap();
        assert_eq!(r.consistency, "dirty_range_unknown");
        assert!(codes(&r).contains(&"log_range_unknown"));
    }

    #[test]
    fn rejected_copy_reads_no_companions() {
        let d = sample::dir("rej");
        let db = sample::write(&d, "SRUDB.dat", &[0u8; 5000]);
        sample::write(&d, "SRU.log", &sample::log(5, &sample::sign(7, "X")));
        let r = inspect(&db, None).unwrap();
        assert_eq!(r.state, "rejected");
        assert_eq!(r.consistency, "not_read");
        assert!(r.files.is_empty());
        assert!(r.unchanged);
    }

    #[test]
    fn separate_folder_and_bad_paths() {
        let d = sample::dir("sep");
        let sig = sample::sign(7, "LAB-SRU");
        std::fs::create_dir(d.0.join("logi")).unwrap();
        let db = sample::write(&d, "SRUDB.dat", &sample::database(2, 5, 5, &sig));
        std::fs::write(d.0.join("logi").join("SRU.log"), sample::log(5, &sig)).unwrap();
        let r = inspect(&db, Some(&d.0.join("logi"))).unwrap();
        assert_eq!(r.consistency, "dirty_complete", "{:?}", r.findings);
        assert!(inspect(&db, Some(&d.0.join("none"))).is_err());
        assert!(inspect(&d.0, None).is_err());
        assert!(inspect(&d.0.join("brak.dat"), None).is_err());
    }

    #[test]
    fn shadow_mismatch_in_file_is_an_anomaly() {
        let d = sample::dir("shadow");
        let sig = sample::sign(7, "LAB-SRU");
        let mut bytes = sample::database(3, 0, 0, &sig);
        bytes[4096 + 300] = 1;
        let db = sample::write(&d, "SRUDB.dat", &bytes);
        let r = inspect(&db, None).unwrap();
        assert_eq!(r.state, "anomalies");
        assert!(codes(&r).contains(&"shadow_checksum"));
        assert!(!r.shadow.identical);
    }
}
