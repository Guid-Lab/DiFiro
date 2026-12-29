//! WEB-07. Links browser download records (WEB-04, WEB-06) with the file
//! copies of a checked collect session. The session is first checked in
//! full (`batch::review` with the separately kept SHA-256 of its index), so
//! a forged or changed session is refused before any comparison.
//!
//! Levels of a link, from the strongest:
//! - "confirmed": the SHA-256 recorded by Chromium equals the SHA-256 of
//!   the copy. Only a matching hash confirms; the file may have been moved
//!   (`moved`).
//! - "consistent": the same path and size, but the browser recorded no
//!   hash (Firefox never does). Not a confirmation.
//! - "path_only": the same path, size unknown.
//! - "candidate": only the file name is the same. Never a confirmation.
//! - "contradicted": the same path, but the hash or the size differs. The
//!   file at that path is not the recorded download, or it changed later.
//!
//! A different hash, or a different size at another path, rules a pair
//! out. Paths are compared without the `\\?\` prefix, with `\` separators
//! and ignoring letter case (an approximation of NTFS upcase).
use super::downloads::{self, Download};
use crate::batch::CopiedFile;
use crate::evtx::Finding;
use crate::{Result, batch};
use serde::Serialize;
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "difiro.web-link/1";

#[derive(Serialize, Debug, Clone)]
pub struct Link {
    /// Download record key (`P1/history/downloads/7`).
    pub download: String,
    pub family: &'static str,
    pub download_state: &'static str,
    pub download_completion: &'static str,
    pub target_path: Option<String>,
    pub item_id: String,
    pub folder: String,
    pub source_path: String,
    pub copy_sha256: String,
    pub copy_bytes: usize,
    pub level: &'static str,
    /// "equal", "different" or "not_recorded".
    pub hash: &'static str,
    /// "target_path", "current_path" or "different".
    pub path: &'static str,
    pub name: bool,
    /// "equal", "different" or "not_recorded".
    pub size: &'static str,
    /// Confirmed by hash, but the copy comes from another path.
    pub moved: bool,
    pub note: &'static str,
}

#[derive(Serialize, Debug, Default)]
pub struct Counts {
    pub confirmed: usize,
    pub consistent: usize,
    pub path_only: usize,
    pub candidate: usize,
    pub contradicted: usize,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub schema: &'static str,
    /// "ok" or "anomalies" (contradiction, or anomalies of the records).
    pub state: &'static str,
    pub session_index_sha256: String,
    pub session_scope: &'static str,
    pub downloads_schema: &'static str,
    pub downloads_state: &'static str,
    pub copies: usize,
    pub downloads: usize,
    pub counts: Counts,
    pub links: Vec<Link>,
    /// Download keys with no link of any level.
    pub unlinked_downloads: Vec<String>,
    /// Session folders of copies with no link of any level.
    pub unlinked_copies: Vec<String>,
    pub findings: Vec<Finding>,
}

/// Path as compared: no `\\?\` prefix, `\` separators, lower case.
pub fn normalize(p: &str) -> String {
    let s = p.replace('/', "\\");
    let s = if let Some(r) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{r}")
    } else if let Some(r) = s.strip_prefix(r"\\?\") {
        r.to_owned()
    } else {
        s
    };
    s.to_lowercase()
}

fn file_name(normalized: &str) -> &str {
    normalized.rsplit('\\').next().unwrap_or(normalized)
}

/// One download against one copy; `None` when nothing links them or the
/// evidence rules the pair out.
fn pair(d: &Download, c: &CopiedFile) -> Option<Link> {
    let src = normalize(&c.source_path);
    let target = d.target_path.as_deref().map(normalize);
    let current = d.current_path.as_deref().map(normalize);
    let hash = match &d.content_sha256 {
        Some(h) if h.eq_ignore_ascii_case(&c.sha256) => "equal",
        Some(_) => "different",
        None => "not_recorded",
    };
    let path = if target.as_deref() == Some(src.as_str()) {
        "target_path"
    } else if current.as_deref() == Some(src.as_str()) {
        "current_path"
    } else {
        "different"
    };
    let name = [&target, &current]
        .into_iter()
        .flatten()
        .any(|p| file_name(p) == file_name(&src));
    let bytes = i64::try_from(c.bytes).ok();
    let recorded: Vec<i64> = [d.received_bytes, d.total_bytes.filter(|t| *t > 0)]
        .into_iter()
        .flatten()
        .filter(|v| *v >= 0)
        .collect();
    let size = if recorded.is_empty() {
        "not_recorded"
    } else if recorded.iter().any(|v| Some(*v) == bytes) {
        "equal"
    } else {
        "different"
    };
    let same_path = path != "different";
    let (level, note) = match (hash, same_path, size) {
        ("equal", true, _) => (
            "confirmed",
            "Copy SHA-256 equals the checksum recorded by the browser",
        ),
        ("equal", false, _) => (
            "confirmed",
            "Copy SHA-256 equals the checksum recorded by the browser; the file is at a different path than in the download record",
        ),
        ("different", true, _) => (
            "contradicted",
            "Same path, different SHA-256: the file at this path is not the recorded download or was changed later",
        ),
        ("different", false, _) => return None,
        (_, true, "equal") => (
            "consistent",
            "Path and size match; the browser recorded no checksum, so this is not confirmation",
        ),
        (_, true, "different") => (
            "contradicted",
            "Same path, different size: the file at this path is not the recorded download or was changed later",
        ),
        (_, true, _) => (
            "path_only",
            "Only the path matches; size and checksum unknown, this is not confirmation",
        ),
        (_, false, "different") => return None,
        _ if name => (
            "candidate",
            "Only the file name matches: a candidate, not confirmation",
        ),
        _ => return None,
    };
    Some(Link {
        download: d.key.clone(),
        family: d.family,
        download_state: d.state,
        download_completion: d.completion,
        target_path: d.target_path.clone(),
        item_id: c.item_id.clone(),
        folder: c.folder.clone(),
        source_path: c.source_path.clone(),
        copy_sha256: c.sha256.clone(),
        copy_bytes: c.bytes,
        level,
        hash,
        path,
        name,
        size,
        moved: level == "confirmed" && !same_path,
        note,
    })
}

/// Links every download of the report with every copy. Pure: the inputs
/// were checked by their own readers.
pub fn compare(
    copies: &[CopiedFile],
    report: &downloads::Report,
    session_index_sha256: &str,
    session_scope: &'static str,
) -> Report {
    let all: Vec<&Download> = report.profiles.iter().flat_map(|p| &p.downloads).collect();
    let mut links = Vec::new();
    let mut findings = Vec::new();
    for d in &all {
        for c in copies {
            if let Some(l) = pair(d, c) {
                links.push(l);
            }
        }
    }
    let mut counts = Counts::default();
    for l in &links {
        match l.level {
            "confirmed" => counts.confirmed += 1,
            "consistent" => counts.consistent += 1,
            "path_only" => counts.path_only += 1,
            "candidate" => counts.candidate += 1,
            _ => counts.contradicted += 1,
        }
        if l.level == "contradicted" {
            findings.push(Finding::anomaly(
                "contradiction",
                format!("{} and copy {}: {}", l.download, l.folder, l.note),
            ));
        }
        if l.level == "confirmed" && l.download_completion != "complete" {
            findings.push(Finding::info(
                "confirmed_unfinished_record",
                format!(
                    "{}: checksum matches copy {}, but the download record has state {} ({})",
                    l.download, l.folder, l.download_state, l.download_completion
                ),
            ));
        }
        if l.moved {
            findings.push(Finding::info(
                "moved",
                format!(
                    "{}: a file with a matching checksum was copied from a different path ({})",
                    l.download, l.folder
                ),
            ));
        }
    }
    if copies.is_empty() {
        findings.push(Finding::info(
            "no_copies",
            "The session contains no file copies; nothing to link".into(),
        ));
    }
    if all.iter().any(|d| d.family == "firefox") {
        findings.push(Finding::info(
            "no_firefox_hash",
            "Firefox does not record a checksum of a downloaded file: its downloads cannot be confirmed, at most matched".into(),
        ));
    }
    let unlinked_downloads = all
        .iter()
        .filter(|d| !links.iter().any(|l| l.download == d.key))
        .map(|d| d.key.clone())
        .collect();
    let unlinked_copies = copies
        .iter()
        .filter(|c| !links.iter().any(|l| l.folder == c.folder))
        .map(|c| c.folder.clone())
        .collect();
    let state = if counts.contradicted > 0 || report.state != "ok" {
        "anomalies"
    } else {
        "ok"
    };
    Report {
        schema: SCHEMA,
        state,
        session_index_sha256: session_index_sha256.to_owned(),
        session_scope,
        downloads_schema: report.schema,
        downloads_state: report.state,
        copies: copies.len(),
        downloads: all.len(),
        counts,
        links,
        unlinked_downloads,
        unlinked_copies,
        findings,
    }
}

/// Checks the session against the separately kept SHA-256 of its index,
/// reads the downloads of the profile folders and links them.
pub fn link(session: &Path, index_sha256: &str, profiles: &[PathBuf]) -> Result<Report> {
    let s = batch::review(session, index_sha256)?;
    let report = downloads::read(profiles)?;
    Ok(compare(s.copies(), &report, &s.manifest_sha256, s.scope))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::downloads::tests::{CHAINS, DOWNLOADS, Dl, SLICES, chain, row};
    use super::super::firefox_dl::tests::fx_downloads;
    use super::super::profile::tests::{META, URLS, folder, meta};
    use super::super::visits::tests::T0;
    use super::*;
    use crate::evtx::sample::dir;
    use crate::sqlite::synth::Db;

    const JAN: &str = r"C:\Users\jan\Downloads\";

    fn copy(n: usize, path: &str, content: &[u8]) -> CopiedFile {
        CopiedFile {
            item_id: format!("F{n}"),
            folder: format!("{n:04}"),
            source_path: path.into(),
            bytes: content.len(),
            sha256: crate::hash(content),
        }
    }

    fn dl(key: &str, target: &str, sha: Option<&str>, bytes: Option<i64>) -> Download {
        Download {
            key: key.into(),
            family: if sha.is_some() { "chromium" } else { "firefox" },
            target_path: Some(target.into()),
            current_path: Some(target.into()),
            received_bytes: bytes,
            total_bytes: bytes,
            state: "complete",
            completion: "complete",
            content_sha256: sha.map(str::to_owned),
            ..Download::default()
        }
    }

    fn report(downloads: Vec<Download>) -> downloads::Report {
        downloads::Report {
            schema: downloads::SCHEMA,
            state: "ok",
            mask: super::super::MASK,
            profiles: vec![downloads::ProfileDownloads {
                id: "P1".into(),
                downloads,
                ..Default::default()
            }],
        }
    }

    fn levels(r: &Report) -> Vec<(&str, &str, &str)> {
        r.links
            .iter()
            .map(|l| (l.download.as_str(), l.folder.as_str(), l.level))
            .collect()
    }

    #[test]
    fn a_name_alone_gives_only_a_candidate() {
        // WEB-07 acceptance: the same name in another folder, no hash, no size.
        let c = copy(1, r"C:\Users\ola\Pulpit\raport.pdf", b"raport");
        let d = dl("P1/d/1", &format!("{JAN}raport.pdf"), None, None);
        let r = compare(
            std::slice::from_ref(&c),
            &report(vec![d]),
            "x",
            "batch_complete",
        );
        assert_eq!(levels(&r), [("P1/d/1", "0001", "candidate")]);
        let l = &r.links[0];
        assert_eq!(
            (l.hash, l.path, l.name, l.size, l.moved),
            ("not_recorded", "different", true, "not_recorded", false)
        );
        assert_eq!(r.counts.confirmed + r.counts.consistent, 0);
        assert_eq!(r.state, "ok");
        // Even with an equal size the name stays a candidate.
        let d = dl("P1/d/1", &format!("{JAN}RAPORT.PDF"), None, Some(6));
        let r = compare(
            std::slice::from_ref(&c),
            &report(vec![d]),
            "x",
            "batch_complete",
        );
        assert_eq!(levels(&r), [("P1/d/1", "0001", "candidate")]);
        // A different size at another path rules the pair out.
        let d = dl("P1/d/1", &format!("{JAN}raport.pdf"), None, Some(7));
        let r = compare(&[c], &report(vec![d]), "x", "batch_complete");
        assert!(r.links.is_empty());
        assert_eq!(
            (
                r.unlinked_downloads.as_slice(),
                r.unlinked_copies.as_slice()
            ),
            (&["P1/d/1".to_string()][..], &["0001".to_string()][..])
        );
    }

    #[test]
    fn only_a_matching_hash_confirms() {
        let body = b"narzedzie";
        let at = format!("{JAN}narzedzie.zip");
        let sha = crate::hash(body).to_uppercase();
        let copies = [
            // Same file through the long-path form, other letter case.
            copy(1, &format!(r"\\?\{}", at.to_uppercase()), body),
            // Same contents moved elsewhere under another name.
            copy(2, r"C:\Temp\x.bin", body),
            // Other contents at the recorded path: contradiction.
            copy(3, &at, b"podmiana!"),
        ];
        let mut d = dl("P1/d/1", &at, Some(&sha), Some(9));
        d.completion = "inconsistent";
        let r = compare(&copies, &report(vec![d]), "x", "batch_complete");
        assert_eq!(
            levels(&r),
            [
                ("P1/d/1", "0001", "confirmed"),
                ("P1/d/1", "0002", "confirmed"),
                ("P1/d/1", "0003", "contradicted"),
            ]
        );
        assert_eq!(
            (r.links[0].path, r.links[0].moved, r.links[1].moved),
            ("target_path", false, true)
        );
        assert_eq!((r.links[2].hash, r.links[2].size), ("different", "equal"));
        assert_eq!(r.state, "anomalies");
        let codes: Vec<_> = r.findings.iter().map(|f| f.code).collect();
        assert!(codes.contains(&"contradiction") && codes.contains(&"moved"));
        assert_eq!(
            codes
                .iter()
                .filter(|c| **c == "confirmed_unfinished_record")
                .count(),
            2
        );
        // A different hash at another path is no link at all.
        let other = copy(4, r"C:\Temp\narzedzie.zip", b"inny");
        let r = compare(
            &[other],
            &report(vec![dl("P1/d/1", &at, Some(&sha), Some(9))]),
            "x",
            "s",
        );
        assert!(r.links.is_empty());
    }

    #[test]
    fn without_a_hash_path_and_size_are_at_most_consistent() {
        let at = format!("{JAN}plik.msi");
        let c = copy(1, &at, b"12345");
        let r = compare(
            std::slice::from_ref(&c),
            &report(vec![dl("P1/d/1", &at, None, Some(5))]),
            "x",
            "s",
        );
        assert_eq!(levels(&r), [("P1/d/1", "0001", "consistent")]);
        let r = compare(
            std::slice::from_ref(&c),
            &report(vec![dl("P1/d/1", &at, None, None)]),
            "x",
            "s",
        );
        assert_eq!(levels(&r), [("P1/d/1", "0001", "path_only")]);
        let r = compare(
            std::slice::from_ref(&c),
            &report(vec![dl("P1/d/1", &at, None, Some(6))]),
            "x",
            "s",
        );
        assert_eq!(levels(&r), [("P1/d/1", "0001", "contradicted")]);
        assert_eq!(r.state, "anomalies");
        // The partial file of an unfinished download at its current path.
        let mut d = dl("P1/d/1", &at, None, Some(5));
        d.current_path = Some(format!("{at}.crdownload"));
        d.received_bytes = Some(2);
        let part = copy(2, &format!("{at}.crdownload"), b"12");
        let r = compare(&[part], &report(vec![d]), "x", "s");
        assert_eq!(levels(&r), [("P1/d/1", "0002", "consistent")]);
        assert_eq!(r.links[0].path, "current_path");
    }

    #[test]
    fn long_paths_and_unc_are_normalized() {
        assert_eq!(normalize(r"\\?\C:\A\b.TXT"), r"c:\a\b.txt");
        assert_eq!(normalize(r"\\?\UNC\srv\Udział\X"), r"\\srv\udział\x");
        assert_eq!(normalize("C:/A/Ż.zip"), r"c:\a\ż.zip");
        assert_eq!(normalize(r"\\srv\x"), r"\\srv\x");
    }

    #[test]
    fn firefox_downloads_are_never_confirmed() {
        let d = dir("web-link-fx");
        let fx = folder(
            &d,
            "Users/jan/AppData/Roaming/Mozilla/Firefox/Profiles/abcd1234.default-release",
        );
        std::fs::write(fx.join("places.sqlite"), fx_downloads().bytes()).unwrap();
        let rep = downloads::read(std::slice::from_ref(&fx)).unwrap();
        let copies = [
            copy(1, &format!("{JAN}NARZĘDZIE V2.ZIP"), &[7; 2048]),
            copy(2, r"D:\inne\dl.bin", &[1; 10]),
        ];
        let r = compare(&copies, &rep, "x", "s");
        let found: Vec<_> = r
            .links
            .iter()
            .map(|l| (l.download.as_str(), l.level))
            .collect();
        assert_eq!(
            found,
            [
                ("P1/places/moz_places/10/download", "consistent"),
                ("P1/places/moz_places/16/download", "candidate"),
            ]
        );
        assert!(r.findings.iter().any(|f| f.code == "no_firefox_hash"));
        assert_eq!(r.counts.confirmed, 0);
    }

    /// Chromium profile whose downloads point at the given paths, with the
    /// given hashes and sizes.
    pub(crate) fn chromium(rows: &[(&str, Vec<u8>, i64)]) -> Db {
        let mut d = Db::new(4096);
        d.table("meta", META, meta(70));
        d.table("urls", URLS, vec![]);
        let list = rows
            .iter()
            .enumerate()
            .map(|(i, (path, hash, size))| {
                row(&Dl {
                    id: i as i64 + 1,
                    path,
                    final_path: path,
                    start: T0 + i as i64 * 1_000_000,
                    end: T0 + i as i64 * 1_000_000 + 500_000,
                    received: *size,
                    total: *size,
                    state: 1,
                    danger: 0,
                    interrupt: 0,
                    hash: hash.clone(),
                    mime: "application/octet-stream",
                })
            })
            .collect();
        d.table("downloads", DOWNLOADS, list);
        let chains = (1..=rows.len() as i64)
            .map(|i| chain(i, i, 0, &format!("https://pliki.example/{i}")))
            .collect();
        d.table("downloads_url_chains", CHAINS, chains);
        d.table("downloads_slices", SLICES, vec![]);
        d
    }

    pub(crate) fn unhex(h: &str) -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect()
    }

    /// A finished collect session of three files and a Chromium profile
    /// that records one of them by hash, one only by name and one at its
    /// path with another hash. Returns the session, its index SHA-256 and
    /// the profile folder.
    pub(crate) fn session(d: &crate::evtx::sample::Dir) -> (PathBuf, String, PathBuf) {
        use serde_json::json;
        let base = d.0.join("in");
        let out = d.0.join("out");
        std::fs::create_dir_all(&base).unwrap();
        let files: [(&str, &[u8]); 3] = [
            ("pobrany.exe", b"MZ pobrany program"),
            ("raport.pdf", b"%PDF raport"),
            ("podmieniony.zip", b"PK podmieniona tresc"),
        ];
        let plans: Vec<_> = files
            .iter()
            .map(|(name, raw)| {
                std::fs::write(base.join(name), raw).unwrap();
                json!({"case_id":"lab","session":"s","operator":"test","host":"lab",
                    "authority":"synthetic only","source_id":name,"source_name":name,
                    "size":raw.len(),"profile":crate::modules::RAW})
            })
            .collect();
        let plan = d.0.join("request.json");
        std::fs::write(
            &plan,
            serde_json::to_vec(&json!({"schema":"difiro.batch/1","plans":plans})).unwrap(),
        )
        .unwrap();
        let anchor = batch::collect(&base, &plan, &out).unwrap().manifest_sha256;
        let s = batch::review(&out, &anchor).unwrap();
        let c = s.copies();
        assert_eq!(c.len(), 3);
        let elsewhere = normalize(&c[1].source_path).replace("raport.pdf", r"inny\raport.pdf");
        let db = chromium(&[
            (&c[0].source_path, unhex(&c[0].sha256), c[0].bytes as i64),
            (&elsewhere, vec![], c[1].bytes as i64),
            (&c[2].source_path, vec![0xee; 32], c[2].bytes as i64),
        ]);
        let p = folder(d, "Users/jan/AppData/Local/Google/Chrome/User Data/Default");
        std::fs::write(p.join("History"), db.bytes()).unwrap();
        (out, anchor, p)
    }

    #[test]
    fn a_checked_session_is_linked_and_a_forged_one_refused() {
        let d = dir("web-link-session");
        let (out, anchor, p) = session(&d);
        let r = link(&out, &anchor, std::slice::from_ref(&p)).unwrap();
        assert_eq!(r.schema, SCHEMA);
        assert_eq!((r.copies, r.downloads), (3, 3));
        let found: Vec<_> = r
            .links
            .iter()
            .map(|l| (l.download.as_str(), l.item_id.as_str(), l.level))
            .collect();
        assert_eq!(
            found,
            [
                ("P1/history/downloads/1", "pobrany.exe", "confirmed"),
                ("P1/history/downloads/2", "raport.pdf", "candidate"),
                ("P1/history/downloads/3", "podmieniony.zip", "contradicted"),
            ]
        );
        assert_eq!(r.state, "anomalies");
        assert_eq!(r.session_index_sha256, anchor);
        // Another index hash, and a changed copy, are refused.
        assert!(link(&out, &"0".repeat(64), std::slice::from_ref(&p)).is_err());
        let item = std::fs::read_dir(&out)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.join("source.bin").is_file())
            .unwrap();
        let mut b = std::fs::read(item.join("source.bin")).unwrap();
        b[0] ^= 1;
        std::fs::write(item.join("source.bin"), b).unwrap();
        assert!(link(&out, &anchor, std::slice::from_ref(&p)).is_err());
    }
}
