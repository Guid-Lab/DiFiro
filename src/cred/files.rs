//! CRED-01, CRED-02. Files of the credential stores of one profile.
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

use super::{MODE, anomaly, code_text, dpapi, refuse, state};
use crate::Result;
use crate::evtx::{Finding, hex};
use crate::live::folders;
use crate::original::{Times, attribute_names, utc};
use crate::storage;

pub const SCHEMA: &str = "difiro.cred-files/1";
/// Largest file read. Real files have a few KiB.
pub const FILE_LIMIT: usize = 16 * 1024 * 1024;
/// The DPAPI head of a policy file is looked for in this prefix.
const HEAD_LIMIT: usize = 4096;

/// Stores of a profile: id, path below the profile.
pub const STORES: [(&str, &str); 4] = [
    (
        "credentials_roaming",
        "AppData/Roaming/Microsoft/Credentials",
    ),
    ("credentials_local", "AppData/Local/Microsoft/Credentials"),
    ("vault_roaming", "AppData/Roaming/Microsoft/Vault"),
    ("vault_local", "AppData/Local/Microsoft/Vault"),
];

#[derive(Debug, Clone, Serialize)]
pub struct Store {
    pub id: &'static str,
    pub path: String,
    /// present, absent or unreadable.
    pub state: &'static str,
    pub files: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileView {
    pub store: &'static str,
    /// Path below the profile, separated as given by the store.
    pub path: String,
    /// credential, vault_policy, vault_schema, vault_entry or other.
    pub kind: &'static str,
    pub size: usize,
    pub sha256: String,
    pub created_utc: String,
    pub written_utc: String,
    pub changed_utc: String,
    pub accessed_utc: String,
    /// The same four times as exact FILETIME numbers.
    pub times: Times,
    pub attributes: String,
    /// read, not_expected or a problem code.
    pub dpapi_state: &'static str,
    pub dpapi: Option<dpapi::Header>,
}

#[derive(Debug, Serialize)]
pub struct FilesReport {
    pub schema: &'static str,
    pub mode: &'static str,
    pub profile: String,
    pub state: &'static str,
    pub stores: Vec<Store>,
    pub files: Vec<FileView>,
    pub counts: BTreeMap<&'static str, usize>,
    pub findings: Vec<Finding>,
    pub note: &'static str,
}

const NOTE: &str = "Metadata only: path, size, times, SHA-256 and the plaintext DPAPI header. The encrypted content, salts, keys and signature are not in the output; only their length is recorded. Access time was read before opening the content.";

fn kind(store: &str, name: &str) -> &'static str {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    match (store.starts_with("vault"), ext.as_deref()) {
        (true, Some("vpol")) => "vault_policy",
        (true, Some("vsch")) => "vault_schema",
        (true, Some("vcrd")) => "vault_entry",
        (true, _) => "other",
        (false, None) => "credential",
        (false, Some(_)) => "other",
    }
}

/// The plain DPAPI header of a file of the given kind. Vault entries and
/// schemas hold no DPAPI blob of their own: the vault policy keeps the keys.
pub fn header(kind: &str, bytes: &[u8]) -> (&'static str, Option<dpapi::Header>) {
    if matches!(kind, "vault_schema" | "vault_entry") {
        return ("not_expected", None);
    }
    let Some(at) = dpapi::find(&bytes[..bytes.len().min(HEAD_LIMIT)]) else {
        return ("dpapi_not_found", None);
    };
    match dpapi::parse(bytes, at) {
        Ok(h) => ("read", Some(h)),
        Err(code) => (code, None),
    }
}

/// One file: times first, then content, digest and header.
fn file(store: &'static str, path: &Path, shown: String, name: &str) -> Result<FileView> {
    let input = storage::input(path, FILE_LIMIT)?;
    let times = input.times()?;
    let bytes = input.read()?;
    let kind = kind(store, name);
    let (dpapi_state, dpapi) = header(kind, &bytes);
    Ok(FileView {
        store,
        path: shown,
        kind,
        size: bytes.len(),
        sha256: hex(&Sha256::digest(&bytes)),
        created_utc: utc(times.creation),
        written_utc: utc(times.last_write),
        changed_utc: utc(times.change),
        accessed_utc: utc(times.last_access),
        attributes: attribute_names(times.attributes),
        times,
        dpapi_state,
        dpapi,
    })
}

fn is_link(m: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    m.is_symlink()
}

fn is_sid(name: &str) -> bool {
    name.strip_prefix("S-1-")
        .is_some_and(|n| n.split('-').all(|p| p.parse::<u64>().is_ok()))
}

fn walk(
    store: &'static str,
    dir: &Path,
    shown: &str,
    depth: usize,
    out: &mut Vec<FileView>,
    findings: &mut Vec<Finding>,
) -> std::io::Result<()> {
    let mut list = std::fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    list.sort_by_key(std::fs::DirEntry::file_name);
    for e in list {
        let name = e.file_name().to_string_lossy().into_owned();
        let shown = format!("{shown}/{name}");
        let meta = match e.metadata() {
            Ok(m) => m,
            Err(x) => {
                findings.push(anomaly("cred_file_unreadable", &format!("{shown}: {x}")));
                continue;
            }
        };
        if is_link(&meta) {
            findings.push(anomaly("cred_reparse", &shown));
        } else if meta.is_dir() {
            // Windows XP keeps the credentials in a folder named after the SID.
            let by_sid = is_sid(&name)
                && !dir
                    .file_name()
                    .is_some_and(|n| is_sid(&n.to_string_lossy()));
            if depth == 0 && !by_sid {
                findings.push(anomaly("cred_unexpected_dir", &shown));
            } else if let Err(x) = walk(
                store,
                &e.path(),
                &shown,
                depth.saturating_sub(1),
                out,
                findings,
            ) {
                findings.push(anomaly("cred_file_unreadable", &format!("{shown}: {x}")));
            }
        } else if meta.len() > FILE_LIMIT as u64 {
            findings.push(anomaly("cred_file_too_large", &shown));
        } else {
            match file(store, &e.path(), shown.clone(), &name) {
                Ok(v) => {
                    if v.dpapi_state.starts_with("dpapi_") && v.kind != "other" {
                        findings.push(anomaly(v.dpapi_state, &shown));
                    }
                    out.push(v);
                }
                Err(x) => findings.push(anomaly("cred_file_unreadable", &format!("{shown}: {x}"))),
            }
        }
    }
    Ok(())
}

/// CRED-01: every file of the four stores below `profile`. A missing store
/// is normal and stays in the list as absent.
pub fn report(profile: &Path) -> Result<FilesReport> {
    storage::directory(profile)?;
    if !folders::has_data(profile) {
        return Err(refuse(
            "cred_profile_missing",
            &profile.display().to_string(),
        ));
    }
    let (mut stores, mut files, mut findings) = (Vec::new(), Vec::new(), Vec::new());
    for (id, below) in STORES {
        let below = folders::relative(profile, below);
        let below = below.as_str();
        let dir = below
            .split('/')
            .fold(profile.to_path_buf(), |p, n| p.join(n));
        let before = files.len();
        let depth = usize::from(id.starts_with("vault"));
        let state = match std::fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => "absent",
            Ok(m) if m.is_dir() && !is_link(&m) => {
                match walk(id, &dir, below, depth, &mut files, &mut findings) {
                    Ok(()) => "present",
                    Err(e) => {
                        findings.push(anomaly("cred_file_unreadable", &format!("{below}: {e}")));
                        "unreadable"
                    }
                }
            }
            Ok(_) => {
                findings.push(anomaly("cred_reparse", below));
                "unreadable"
            }
            Err(e) => {
                findings.push(anomaly("cred_file_unreadable", &format!("{below}: {e}")));
                "unreadable"
            }
        };
        stores.push(Store {
            id,
            path: below.into(),
            state,
            files: files.len() - before,
        });
    }
    let count = |k: &str| files.iter().filter(|f| f.kind == k).count();
    let counts = BTreeMap::from([
        ("files", files.len()),
        ("credential", count("credential")),
        ("vault_policy", count("vault_policy")),
        ("vault_schema", count("vault_schema")),
        ("vault_entry", count("vault_entry")),
        ("other", count("other")),
        (
            "dpapi_headers",
            files.iter().filter(|f| f.dpapi.is_some()).count(),
        ),
    ]);
    Ok(FilesReport {
        schema: SCHEMA,
        mode: MODE,
        profile: profile.display().to_string(),
        state: state(&findings),
        stores,
        files,
        counts,
        findings,
        note: NOTE,
    })
}

#[derive(Debug, Serialize)]
pub struct HeaderReport {
    pub schema: &'static str,
    pub mode: &'static str,
    pub source: String,
    pub size: usize,
    pub sha256: String,
    pub state: &'static str,
    pub dpapi: Option<dpapi::Header>,
    pub findings: Vec<Finding>,
}

/// CRED-02: the plain header of one file that holds a DPAPI blob.
pub fn header_report(path: &Path) -> Result<HeaderReport> {
    let bytes = storage::read(path, FILE_LIMIT)?;
    let (code, dpapi) = header("credential", &bytes);
    let source = path.display().to_string();
    let findings: Vec<Finding> = if dpapi.is_none() {
        vec![anomaly(code, &source)]
    } else {
        Vec::new()
    };
    Ok(HeaderReport {
        schema: "difiro.cred-header/1",
        mode: MODE,
        size: bytes.len(),
        sha256: hex(&Sha256::digest(&bytes)),
        state: if dpapi.is_none() { "rejected" } else { "ok" },
        source,
        dpapi,
        findings,
    })
}

pub fn dpapi_text(state: &str) -> &'static str {
    match state {
        "read" => "header read",
        "not_expected" => "this file type has no DPAPI blob of its own",
        c => code_text(c),
    }
}

#[cfg(test)]
mod tests {
    use super::dpapi::sample;
    use super::*;

    fn profile(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("difiro-cred-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("AppData/Roaming/Microsoft/Credentials")).unwrap();
        std::fs::create_dir_all(d.join("AppData/Local/Microsoft/Vault/{GUID}")).unwrap();
        d
    }

    #[test]
    fn store_files_are_listed_with_digest_and_header_without_content() {
        let d = profile("list");
        let mut c = vec![1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        c.extend(sample::blob("Enterprise Credential Data\r\n"));
        let name = "AppData/Roaming/Microsoft/Credentials/0123456789ABCDEF0123456789ABCDEF";
        std::fs::write(d.join(name), &c).unwrap();
        let vault = d.join("AppData/Local/Microsoft/Vault/{GUID}");
        std::fs::write(vault.join("Policy.vpol"), &c).unwrap();
        std::fs::write(vault.join("a.vsch"), sample::CANARY).unwrap();
        std::fs::write(vault.join("b.vcrd"), sample::CANARY).unwrap();
        let r = report(&d).unwrap();
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert_eq!(r.files.len(), 4);
        let states: Vec<_> = r.stores.iter().map(|s| (s.state, s.files)).collect();
        assert_eq!(
            states,
            [("present", 1), ("absent", 0), ("absent", 0), ("present", 3)]
        );
        let f = &r.files[0];
        assert_eq!(
            (f.path.as_str(), f.kind, f.size),
            (name, "credential", c.len())
        );
        assert_eq!(f.sha256, hex(&Sha256::digest(&c)));
        assert_eq!(f.dpapi.as_ref().unwrap().offset, 12);
        assert_eq!(r.counts["dpapi_headers"], 2);
        assert_eq!(r.files[2].dpapi_state, "not_expected");
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("KANAREK"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_sid_folder_of_windows_xp_is_read_once() {
        let d = profile("sid");
        let c = d.join("AppData/Roaming/Microsoft/Credentials/S-1-5-21-1-2-3-1003");
        std::fs::create_dir_all(c.join("S-1-5-19")).unwrap();
        std::fs::write(c.join("Credentials"), sample::blob("x")).unwrap();
        let r = report(&d).unwrap();
        assert_eq!((r.files.len(), r.files[0].kind), (1, "credential"));
        assert!(r.files[0].path.ends_with("S-1-5-21-1-2-3-1003/Credentials"));
        let codes: Vec<_> = r.findings.iter().map(|f| f.code).collect();
        assert_eq!(codes, ["cred_unexpected_dir"]);
        assert!(!is_sid("S-1-") && !is_sid("S-1-5-x") && !is_sid("obcy"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn damage_and_foreign_directories_are_reported() {
        let d = profile("bad");
        let c = d.join("AppData/Roaming/Microsoft/Credentials");
        std::fs::write(c.join("AAAA"), b"nie dpapi").unwrap();
        let cut = sample::blob("x");
        std::fs::write(c.join("BBBB"), &cut[..cut.len() - 1]).unwrap();
        std::fs::create_dir(c.join("obcy")).unwrap();
        let r = report(&d).unwrap();
        assert_eq!(r.state, "anomalies");
        let codes: Vec<_> = r.findings.iter().map(|f| f.code).collect();
        assert_eq!(
            codes,
            ["dpapi_not_found", "dpapi_truncated", "cred_unexpected_dir"]
        );
        assert_eq!(r.files.len(), 2);
        let h = header_report(&c.join("BBBB")).unwrap();
        assert_eq!(
            (h.state, h.findings[0].code),
            ("rejected", "dpapi_truncated")
        );
        std::fs::remove_dir_all(&d).unwrap();
        std::fs::create_dir(&d).unwrap();
        assert!(
            report(&d)
                .unwrap_err()
                .to_string()
                .contains("cred_profile_missing")
        );
        std::fs::remove_dir_all(&d).unwrap();
    }
}
