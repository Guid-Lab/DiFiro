//! WEB-11. SHA-256 of browser stores that hold secrets, kept without a
//! copy of their content.
//!
//! Mode "metadata without secrets" (user decision 2026-12-18): cookie,
//! login, autofill and key stores are not copied. Their bytes pass only
//! through SHA-256; nothing of the content is stored. The manifest lists
//! every such file with its path, size, last write time and SHA-256 and
//! says explicitly that no copy was made (`copied: false`,
//! `copy_reason: "secrets_mode"`). A later check (`web-secret-check`)
//! accepts the manifest only with its own SHA-256, recomputes every file
//! and reports each as `match`, `differs`, `size_differs`, `missing` or
//! `unreadable`.
//!
//! A file that the browser keeps open without read sharing is recorded as
//! `locked` with the system error code: a visible gap, never a guessed
//! hash. Every file is hashed twice. A file whose sum, size or write time
//! differs between the passes is recorded as `changed_during_hash` with the
//! hash of the bytes of the first pass.
use super::{browser_of, profile_name};
use crate::evtx::Finding;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SCHEMA: &str = "difiro.web-secret-sums/1";
pub const REPORT_SCHEMA: &str = "difiro.web-secret-sums-report/1";
pub const CHECK_SCHEMA: &str = "difiro.web-secret-check/1";
pub const MODE: &str = "metadata_without_secrets";
pub const COPY_REASON: &str = "secrets_mode";
/// Largest manifest the check reads.
const MANIFEST_MAX: u64 = 16 * 1024 * 1024;

/// A store whose content holds secrets: file relative to the profile
/// folder (`../` for the browser's user data folder), family, kind and
/// whether SQLite companions (`-wal`, `-journal`, `-shm`) belong to it.
pub struct Store {
    pub file: &'static str,
    pub family: &'static str,
    pub kind: &'static str,
    pub sqlite: bool,
}

/// Secret stores, from the same pinned sources as WEB-08 (Chromium
/// 6c5b98b27f54, Firefox 2161b67e58b2): cookies, saved logins, autofill
/// and payment data (`Web Data`), the key protecting them (`Local State`,
/// `os_crypt.encrypted_key`) and the Firefox key and login stores.
pub const STORES: &[Store] = &[
    Store {
        file: "Cookies",
        family: "chromium",
        kind: "chromium-cookies",
        sqlite: true,
    },
    Store {
        file: "Network/Cookies",
        family: "chromium",
        kind: "chromium-cookies",
        sqlite: true,
    },
    Store {
        file: "Login Data",
        family: "chromium",
        kind: "chromium-logins",
        sqlite: true,
    },
    Store {
        file: "Login Data For Account",
        family: "chromium",
        kind: "chromium-logins",
        sqlite: true,
    },
    Store {
        file: "Web Data",
        family: "chromium",
        kind: "chromium-webdata",
        sqlite: true,
    },
    Store {
        file: "../Local State",
        family: "chromium",
        kind: "chromium-local-state",
        sqlite: false,
    },
    Store {
        file: "cookies.sqlite",
        family: "firefox",
        kind: "firefox-cookies",
        sqlite: true,
    },
    Store {
        file: "logins.json",
        family: "firefox",
        kind: "firefox-logins",
        sqlite: false,
    },
    Store {
        file: "logins-backup.json",
        family: "firefox",
        kind: "firefox-logins",
        sqlite: false,
    },
    Store {
        file: "signons.sqlite",
        family: "firefox",
        kind: "firefox-logins-old",
        sqlite: true,
    },
    Store {
        file: "key4.db",
        family: "firefox",
        kind: "firefox-keys",
        sqlite: true,
    },
    Store {
        file: "key3.db",
        family: "firefox",
        kind: "firefox-keys-old",
        sqlite: false,
    },
];

/// SQLite companions: their pages hold the same content as the store.
pub const COMPANIONS: &[&str] = &["-wal", "-journal", "-shm"];

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProfileRef {
    pub id: String,
    pub path: String,
    pub browser: String,
    pub profile_name: String,
}

/// One secret store or companion in the manifest.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// `P1/Login Data`, `P1/Login Data-wal`, `P1/../Local State`.
    pub key: String,
    /// Profiles that share the file (one `Local State` for many profiles).
    pub profiles: Vec<String>,
    pub path: String,
    pub file: String,
    pub kind: String,
    /// Store the companion belongs to (its key).
    pub companion_of: Option<String>,
    /// "hashed", "changed_during_hash", "locked" or "unreadable".
    pub state: String,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub modified_utc: Option<String>,
    /// Always false: the content is not copied.
    pub copied: bool,
    pub copy_reason: String,
    /// System error code when the file could not be read.
    pub os_error: Option<i32>,
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: String,
    pub difiro_version: String,
    pub created_utc: String,
    pub mode: String,
    /// Plain statement of what is and is not kept.
    pub statement: String,
    pub profiles: Vec<ProfileRef>,
    pub entries: Vec<Entry>,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub schema: &'static str,
    /// "ok" or "anomalies".
    pub state: &'static str,
    pub manifest_path: String,
    pub manifest_sha256: String,
    pub manifest_size: u64,
    pub entries_total: usize,
    pub hashed: usize,
    pub not_hashed: usize,
    pub copied: usize,
    pub manifest: Manifest,
    pub findings: Vec<Finding>,
}

#[derive(Serialize, Debug, Clone)]
pub struct Checked {
    pub key: String,
    pub path: String,
    /// "match", "differs", "size_differs", "missing", "unreadable",
    /// "no_reference" (not hashed when the manifest was made).
    pub result: &'static str,
    pub size_before: Option<u64>,
    pub size_now: Option<u64>,
    pub sha256_before: Option<String>,
    pub sha256_now: Option<String>,
    pub os_error: Option<i32>,
}

#[derive(Serialize, Debug)]
pub struct CheckReport {
    pub schema: &'static str,
    /// "ok" or "anomalies".
    pub state: &'static str,
    pub manifest_path: String,
    pub manifest_sha256: String,
    pub manifest_created_utc: String,
    pub entries: Vec<Checked>,
    pub matched: usize,
    pub findings: Vec<Finding>,
}

fn invalid(code: &str, text: String) -> Error {
    Error::Invalid(format!("WEB [{code}]: {text}"))
}

fn system_utc(t: SystemTime) -> Option<String> {
    let d = t.duration_since(UNIX_EPOCH).ok()?;
    let ticks = u64::try_from(d.as_nanos() / 100)
        .ok()?
        .checked_add(116_444_736_000_000_000)?;
    crate::clock::utc(ticks).ok()
}

/// Opens for reading and lets the browser keep writing and deleting.
fn open_shared(p: &Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.share_mode(7);
    }
    o.open(p)
}

/// What one pass over a file gave.
struct Hashed {
    state: &'static str,
    size: Option<u64>,
    sha256: Option<String>,
    modified: Option<String>,
    os_error: Option<i32>,
    error: Option<String>,
}

fn failed(state: &'static str, e: &std::io::Error) -> Hashed {
    Hashed {
        state,
        size: None,
        sha256: None,
        modified: None,
        os_error: e.raw_os_error(),
        error: Some(e.to_string()),
    }
}

/// Windows: sharing violation (32) and lock violation (33).
fn is_lock(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(32 | 33)) && cfg!(windows)
}

/// SHA-256 and length of what is left to read.
fn stream(f: &mut std::fs::File) -> std::io::Result<(String, u64)> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut read = 0u64;
    let end = loop {
        match f.read(&mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                h.update(&buf[..n]);
                read += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => break Err(e),
        }
    };
    buf.fill(0);
    end.map(|()| (format!("{:x}", h.finalize()), read))
}

/// Streams the file through SHA-256 twice. The browser is not blocked, so
/// its write in between shows as a different sum, size or write time; the
/// time alone is not enough, Windows may set it only when the writer closes
/// the file. Nothing of the content is kept.
fn hash(p: &Path) -> Hashed {
    let mut f = match open_shared(p) {
        Ok(f) => f,
        Err(e) if is_lock(&e) => return failed("locked", &e),
        Err(e) => return failed("unreadable", &e),
    };
    let before = match f.metadata() {
        Ok(m) => m,
        Err(e) => return failed("unreadable", &e),
    };
    let passes = stream(&mut f).and_then(|first| {
        f.rewind()?;
        Ok((first, stream(&mut f)?))
    });
    let ((sha256, read), second) = match passes {
        Ok(p) => p,
        Err(e) if is_lock(&e) => return failed("locked", &e),
        Err(e) => return failed("unreadable", &e),
    };
    let after = f.metadata().ok();
    let stable = after.as_ref().is_some_and(|a| {
        a.len() == before.len()
            && read == before.len()
            && second == (sha256.clone(), read)
            && a.modified().ok() == before.modified().ok()
    });
    Hashed {
        state: if stable {
            "hashed"
        } else {
            "changed_during_hash"
        },
        size: Some(read),
        sha256: Some(sha256),
        modified: before.modified().ok().and_then(system_utc),
        os_error: None,
        error: None,
    }
}

fn entry(
    key: String,
    id: &str,
    path: &Path,
    file: String,
    kind: &str,
    of: Option<String>,
) -> Entry {
    let h = hash(path);
    Entry {
        key,
        profiles: vec![id.into()],
        path: path.display().to_string(),
        file,
        kind: kind.into(),
        companion_of: of,
        state: h.state.into(),
        size: h.size,
        sha256: h.sha256,
        modified_utc: h.modified,
        copied: false,
        copy_reason: COPY_REASON.into(),
        os_error: h.os_error,
        error: h.error,
    }
}

/// Same file reached twice (shared `Local State`, repeated folder).
fn identity(p: &Path) -> String {
    std::fs::canonicalize(p)
        .unwrap_or_else(|_| p.to_path_buf())
        .display()
        .to_string()
        .to_lowercase()
}

/// Entries of one profile; `seen` maps a file identity to its entry index.
fn profile(
    id: &str,
    dir: &Path,
    entries: &mut Vec<Entry>,
    seen: &mut BTreeMap<String, usize>,
    findings: &mut Vec<Finding>,
) -> Result<ProfileRef> {
    if !std::fs::metadata(dir)?.is_dir() {
        return Err(invalid(
            "not_dir",
            format!("{} is not a profile folder", dir.display()),
        ));
    }
    let chromium = ["History", "Preferences", "Cookies", "Network", "Login Data"]
        .iter()
        .any(|f| dir.join(f).exists());
    let mut found = 0;
    for s in STORES {
        if s.file.starts_with("../") && !chromium {
            continue;
        }
        let path = match s.file.strip_prefix("../") {
            Some(f) => match dir.parent() {
                Some(up) => up.join(f),
                None => continue,
            },
            None => dir.join(s.file),
        };
        if !path.is_file() {
            continue;
        }
        found += 1;
        let mut add = |path: &Path, file: String, kind: &str, of: Option<String>| {
            let ident = identity(path);
            if let Some(&i) = seen.get(&ident) {
                let e: &mut Entry = &mut entries[i];
                if !e.profiles.iter().any(|p| p == id) {
                    e.profiles.push(id.into());
                }
                return e.key.clone();
            }
            let key = format!("{id}/{file}");
            seen.insert(ident, entries.len());
            entries.push(entry(key.clone(), id, path, file, kind, of));
            key
        };
        let key = add(&path, s.file.into(), s.kind, None);
        if s.sqlite {
            for c in COMPANIONS {
                let mut name = path.as_os_str().to_owned();
                name.push(c);
                let cp = PathBuf::from(name);
                if cp.is_file() {
                    add(
                        &cp,
                        format!("{}{c}", s.file),
                        "companion",
                        Some(key.clone()),
                    );
                }
            }
        }
    }
    if found == 0 {
        findings.push(Finding::info(
            "no_secret_store",
            format!(
                "{id}: no stores with secrets in {} (nothing to compute)",
                dir.display()
            ),
        ));
    }
    Ok(ProfileRef {
        id: id.into(),
        path: dir.display().to_string(),
        browser: browser_of(dir).into(),
        profile_name: profile_name(dir),
    })
}

fn note_states(entries: &[Entry], findings: &mut Vec<Finding>) {
    for e in entries {
        match e.state.as_str() {
            "locked" => findings.push(Finding::anomaly(
                "store_locked",
                format!(
                    "{}: file locked by another program (code {}), checksum unknown",
                    e.key,
                    e.os_error.unwrap_or(0)
                ),
            )),
            "unreadable" => findings.push(Finding::anomaly(
                "store_unreadable",
                format!(
                    "{}: read failed ({}), checksum unknown",
                    e.key,
                    e.error.as_deref().unwrap_or("")
                ),
            )),
            "changed_during_hash" => findings.push(Finding::anomaly(
                "changed_during_hash",
                format!(
                    "{}: size or write time changed during computation; the checksum covers the bytes read",
                    e.key
                ),
            )),
            _ => {}
        }
    }
}

/// Writes a new file; an existing file is never replaced.
fn create(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(invalid(
                "manifest_exists",
                format!(
                    "{} already exists: DiFiro does not overwrite files",
                    path.display()
                ),
            ));
        }
        Err(e) => return Err(e.into()),
    };
    if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(e.into());
    }
    Ok(())
}

const STATEMENT: &str = "“Metadata without secrets” mode: the files in this list were not copied. Their content went only through SHA-256 and was not saved. The checksum lets you check later whether the file on the computer is the same.";

/// Hashes the secret stores of the profile folders (P1, P2, … in the order
/// given) and writes the manifest to the new file `out`.
pub fn sums(dirs: &[PathBuf], out: &Path) -> Result<Report> {
    if out.exists() {
        return Err(invalid(
            "manifest_exists",
            format!(
                "{} already exists: DiFiro does not overwrite files",
                out.display()
            ),
        ));
    }
    let mut entries = Vec::new();
    let mut seen = BTreeMap::new();
    let mut findings = Vec::new();
    let mut profiles = Vec::new();
    let mut folders = BTreeSet::new();
    for (i, d) in dirs.iter().enumerate() {
        let id = format!("P{}", i + 1);
        if !folders.insert(identity(d)) {
            findings.push(Finding::anomaly(
                "profile_repeated",
                format!("{id}: folder {} given a second time", d.display()),
            ));
        }
        profiles.push(profile(&id, d, &mut entries, &mut seen, &mut findings)?);
    }
    note_states(&entries, &mut findings);
    let manifest = Manifest {
        schema: SCHEMA.into(),
        difiro_version: crate::VERSION.into(),
        created_utc: system_utc(SystemTime::now()).unwrap_or_default(),
        mode: MODE.into(),
        statement: STATEMENT.into(),
        profiles,
        entries,
    };
    let mut bytes = serde_json::to_vec_pretty(&manifest)?;
    bytes.push(b'\n');
    create(out, &bytes)?;
    let hashed = manifest
        .entries
        .iter()
        .filter(|e| e.sha256.is_some())
        .count();
    Ok(Report {
        schema: REPORT_SCHEMA,
        state: if findings.iter().any(|f| f.kind == "anomaly") {
            "anomalies"
        } else {
            "ok"
        },
        manifest_path: out.display().to_string(),
        manifest_sha256: format!("{:x}", Sha256::digest(&bytes)),
        manifest_size: bytes.len() as u64,
        entries_total: manifest.entries.len(),
        hashed,
        not_hashed: manifest.entries.len() - hashed,
        copied: 0,
        manifest,
        findings,
    })
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Every rule the manifest must keep; a manifest that breaks one is
/// rejected as a whole.
fn validate(m: &Manifest) -> Result<()> {
    let bad = |t: String| Err(invalid("manifest_invalid", t));
    if m.schema != SCHEMA {
        return bad(format!("schema {} instead of {SCHEMA}", m.schema));
    }
    if m.mode != MODE {
        return bad(format!("mode {} instead of {MODE}", m.mode));
    }
    let ids: BTreeSet<&str> = m.profiles.iter().map(|p| p.id.as_str()).collect();
    if ids.len() != m.profiles.len() {
        return bad("repeated profile identifier".into());
    }
    let mut keys = BTreeSet::new();
    let mut paths = BTreeSet::new();
    for e in &m.entries {
        if e.copied || e.copy_reason != COPY_REASON {
            return bad(format!(
                "{}: the entry declares a content copy, which this mode does not allow",
                e.key
            ));
        }
        if !keys.insert(e.key.as_str()) || !paths.insert(e.path.to_lowercase()) {
            return bad(format!("{}: repeated key or path", e.key));
        }
        if e.profiles.is_empty() || e.profiles.iter().any(|p| !ids.contains(p.as_str())) {
            return bad(format!("{}: unknown profile", e.key));
        }
        let hashed = matches!(e.state.as_str(), "hashed" | "changed_during_hash");
        match (&e.sha256, hashed) {
            (Some(s), true) if is_sha256(s) && e.size.is_some() => {}
            (None, false) if matches!(e.state.as_str(), "locked" | "unreadable") => {}
            _ => {
                return bad(format!(
                    "{}: state, checksum and size are inconsistent",
                    e.key
                ));
            }
        }
        if let Some(of) = &e.companion_of
            && !m
                .entries
                .iter()
                .any(|x| &x.key == of && x.companion_of.is_none())
        {
            return bad(format!("{}: companion file without a store", e.key));
        }
    }
    Ok(())
}

/// Checks the manifest against its SHA-256 and recomputes every file.
pub fn check(manifest: &Path, expected: &str) -> Result<CheckReport> {
    let expected = expected.to_ascii_lowercase();
    if !is_sha256(&expected) {
        return Err(invalid(
            "manifest_hash",
            "MANIFEST_SHA256 must be 64 hexadecimal characters".into(),
        ));
    }
    let m = std::fs::metadata(manifest)?;
    if !m.is_file() || m.len() > MANIFEST_MAX {
        return Err(invalid(
            "manifest_invalid",
            format!("the manifest must be a regular file of up to {MANIFEST_MAX} B"),
        ));
    }
    let bytes = std::fs::read(manifest)?;
    let actual = format!("{:x}", Sha256::digest(&bytes));
    if actual != expected {
        return Err(invalid(
            "manifest_hash",
            format!(
                "manifest SHA-256 {actual} is not the given {expected}: manifest changed or forged"
            ),
        ));
    }
    let man: Manifest = serde_json::from_slice(&bytes)
        .map_err(|e| invalid("manifest_invalid", format!("JSON: {e}")))?;
    validate(&man)?;
    let mut findings = Vec::new();
    let mut out = Vec::new();
    for e in &man.entries {
        let p = Path::new(&e.path);
        let now = if p.is_file() { Some(hash(p)) } else { None };
        let (result, size_now, sha_now, os_error) = match (&now, &e.sha256) {
            (None, _) => ("missing", None, None, None),
            (Some(h), _) if h.sha256.is_none() => ("unreadable", None, None, h.os_error),
            (Some(h), None) => ("no_reference", h.size, h.sha256.clone(), None),
            (Some(h), Some(before)) => {
                let r = if h.sha256.as_deref() == Some(before.as_str()) {
                    "match"
                } else if h.size != e.size {
                    "size_differs"
                } else {
                    "differs"
                };
                (r, h.size, h.sha256.clone(), None)
            }
        };
        match result {
            "match" => {}
            "no_reference" => findings.push(Finding::info(
                "no_reference",
                format!(
                    "{}: no checksum in the manifest (state {}), not compared",
                    e.key, e.state
                ),
            )),
            r => findings.push(Finding::anomaly(
                match r {
                    "missing" => "store_missing",
                    "unreadable" => "store_unreadable",
                    _ => "sha256_differs",
                },
                format!("{}: {r}", e.key),
            )),
        }
        if let Some(h) = &now
            && h.state == "changed_during_hash"
        {
            findings.push(Finding::anomaly(
                "changed_during_hash",
                format!("{}: file kept changing during recomputation", e.key),
            ));
        }
        out.push(Checked {
            key: e.key.clone(),
            path: e.path.clone(),
            result,
            size_before: e.size,
            size_now,
            sha256_before: e.sha256.clone(),
            sha256_now: sha_now,
            os_error,
        });
    }
    let matched = out.iter().filter(|c| c.result == "match").count();
    Ok(CheckReport {
        schema: CHECK_SCHEMA,
        state: if findings.iter().any(|f| f.kind == "anomaly") {
            "anomalies"
        } else {
            "ok"
        },
        manifest_path: manifest.display().to_string(),
        manifest_sha256: actual,
        manifest_created_utc: man.created_utc,
        entries: out,
        matched,
        findings,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::evtx::sample::{Dir, dir};
    use crate::web::columns::tests::CANARIES;

    fn put(p: &Path, bytes: &[u8]) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    fn sha(b: &[u8]) -> String {
        format!("{:x}", Sha256::digest(b))
    }

    /// Two Chromium profiles sharing `Local State` and one Firefox profile,
    /// every secret file carrying a canary.
    fn lab(tag: &str) -> (Dir, PathBuf, PathBuf, PathBuf) {
        let d = dir(tag);
        let ud = d.0.join("Google/Chrome/User Data");
        let p1 = ud.join("Default");
        let p2 = ud.join("Profile 1");
        let fx = d.0.join("Mozilla/Firefox/Profiles/ab12.default-release");
        put(
            &ud.join("Local State"),
            format!("{{\"os_crypt\":{{\"encrypted_key\":\"{}\"}}}}", CANARIES[0]).as_bytes(),
        );
        put(&p1.join("History"), b"SQLite format 3\0");
        put(
            &p1.join("Login Data"),
            format!("logins {}", CANARIES[1]).as_bytes(),
        );
        put(
            &p1.join("Login Data-journal"),
            format!("j {}", CANARIES[1]).as_bytes(),
        );
        put(
            &p1.join("Network/Cookies"),
            format!("c {}", CANARIES[2]).as_bytes(),
        );
        put(&p2.join("Preferences"), b"{}");
        put(
            &p2.join("Web Data"),
            format!("cards {}", CANARIES[3]).as_bytes(),
        );
        put(
            &fx.join("logins.json"),
            format!(
                "{{\"logins\":[{{\"encryptedPassword\":\"{}\"}}]}}",
                CANARIES[4]
            )
            .as_bytes(),
        );
        put(&fx.join("key4.db"), b"key4");
        put(&fx.join("cookies.sqlite"), b"ck");
        put(
            &fx.join("cookies.sqlite-wal"),
            format!("w {}", CANARIES[5]).as_bytes(),
        );
        (d, p1, p2, fx)
    }

    #[test]
    fn sums_without_copy_and_recheck() {
        let (d, p1, p2, fx) = lab("w11a");
        let out = d.0.join("sumy.json");
        let r = sums(&[p1.clone(), p2.clone(), fx.clone()], &out).unwrap();
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        let keys: Vec<&str> = r.manifest.entries.iter().map(|e| e.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "P1/Network/Cookies",
                "P1/Login Data",
                "P1/Login Data-journal",
                "P1/../Local State",
                "P2/Web Data",
                "P3/cookies.sqlite",
                "P3/cookies.sqlite-wal",
                "P3/logins.json",
                "P3/key4.db",
            ]
        );
        let ls = &r.manifest.entries[3];
        assert_eq!(ls.profiles, ["P1", "P2"]);
        assert_eq!(ls.kind, "chromium-local-state");
        let ld = &r.manifest.entries[1];
        let bytes = std::fs::read(p1.join("Login Data")).unwrap();
        assert_eq!(ld.sha256.as_deref(), Some(sha(&bytes).as_str()));
        assert_eq!(ld.size, Some(bytes.len() as u64));
        assert!(ld.modified_utc.as_deref().is_some_and(|t| t.ends_with('Z')));
        assert_eq!(
            r.manifest.entries[2].companion_of.as_deref(),
            Some("P1/Login Data")
        );
        assert!(
            r.manifest
                .entries
                .iter()
                .all(|e| !e.copied && e.copy_reason == COPY_REASON && e.state == "hashed")
        );
        assert_eq!((r.hashed, r.not_hashed, r.copied), (9, 0, 0));
        let mbytes = std::fs::read(&out).unwrap();
        assert_eq!(r.manifest_sha256, sha(&mbytes));
        // The manifest is never replaced.
        assert!(matches!(
            sums(std::slice::from_ref(&p1), &out),
            Err(Error::Invalid(_))
        ));
        assert_eq!(std::fs::read(&out).unwrap(), mbytes);
        // Recomputation agrees.
        let c = check(&out, &r.manifest_sha256).unwrap();
        assert_eq!(c.state, "ok", "{:?}", c.findings);
        assert_eq!(c.matched, 9);
        // No canary in the manifest or either report.
        let kan = d.0.join("kanarki.txt");
        std::fs::write(&kan, CANARIES.join("\n")).unwrap();
        let rep = d.0.join("raporty.json");
        std::fs::write(
            &rep,
            format!(
                "{}\n{}",
                serde_json::to_string(&r).unwrap(),
                serde_json::to_string(&c).unwrap()
            ),
        )
        .unwrap();
        let k = crate::web::canary::scan(&kan, &[out.clone(), rep]).unwrap();
        assert_eq!((k.state, k.hits_total), ("ok", 0));
        // Changes found by the recheck.
        std::fs::write(
            p1.join("Login Data"),
            b"logins XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
        )
        .unwrap();
        std::fs::write(fx.join("key4.db"), b"KEY4").unwrap();
        std::fs::remove_file(fx.join("cookies.sqlite-wal")).unwrap();
        let c = check(&out, &r.manifest_sha256).unwrap();
        assert_eq!(c.state, "anomalies");
        let res: BTreeMap<&str, &str> = c
            .entries
            .iter()
            .map(|e| (e.key.as_str(), e.result))
            .collect();
        assert_eq!(res["P1/Login Data"], "size_differs");
        assert_eq!(res["P3/key4.db"], "differs");
        assert_eq!(res["P3/cookies.sqlite-wal"], "missing");
        assert_eq!(res["P2/Web Data"], "match");
        assert_eq!(c.matched, 6);
    }

    #[test]
    fn forged_manifests_rejected() {
        let (d, p1, _p2, _fx) = lab("w11b");
        let out = d.0.join("sumy.json");
        let r = sums(&[p1], &out).unwrap();
        let good = std::fs::read_to_string(&out).unwrap();
        let rejected = |name: &str, text: &str, hash: Option<&str>| {
            let p = d.0.join(name);
            std::fs::write(&p, text).unwrap();
            let h = hash.map_or_else(|| sha(text.as_bytes()), str::to_owned);
            match check(&p, &h) {
                Err(Error::Invalid(m)) => m,
                other => panic!("{name}: {other:?}"),
            }
        };
        // Changed byte, old hash.
        let m = rejected(
            "a.json",
            &good.replacen("hashed", "hashex", 1),
            Some(&r.manifest_sha256),
        );
        assert!(m.contains("manifest_hash"), "{m}");
        // Bad hash text.
        assert!(matches!(check(&out, "abc"), Err(Error::Invalid(_))));
        // Consistent hash, but the content breaks the rules.
        for (name, text) in [
            (
                "b.json",
                good.replacen("\"copied\": false", "\"copied\": true", 1),
            ),
            ("c.json", good.replacen("secrets_mode", "full_copy", 1)),
            (
                "d.json",
                good.replacen(
                    "\"copy_reason\"",
                    "\"value\": \"x\",\n      \"copy_reason\"",
                    1,
                ),
            ),
            (
                "e.json",
                good.replacen(SCHEMA, "difiro.web-secret-sums/9", 1),
            ),
            (
                "f.json",
                good.replacen("P1/Login Data-journal", "P1/Login Data", 1),
            ),
            (
                "g.json",
                good.replacen(
                    "\"profiles\": [\n        \"P1\"",
                    "\"profiles\": [\n        \"P7\"",
                    1,
                ),
            ),
        ] {
            assert_ne!(text, good, "{name}");
            let m = rejected(name, &text, None);
            assert!(m.contains("manifest_invalid"), "{name}: {m}");
        }
        let sha_field = r.manifest.entries[0].sha256.clone().unwrap();
        let m = rejected("h.json", &good.replacen(&sha_field, "zz", 1), None);
        assert!(m.contains("manifest_invalid"), "{m}");
    }

    #[test]
    fn empty_and_wrong_inputs() {
        let d = dir("w11c");
        let empty = d.0.join("pusty");
        std::fs::create_dir_all(&empty).unwrap();
        let r = sums(&[empty.clone(), empty.clone()], &d.0.join("s.json")).unwrap();
        assert_eq!(r.state, "anomalies");
        assert!(r.findings.iter().any(|f| f.code == "no_secret_store"));
        assert!(r.findings.iter().any(|f| f.code == "profile_repeated"));
        assert_eq!(r.entries_total, 0);
        let file = d.0.join("plik");
        std::fs::write(&file, b"x").unwrap();
        assert!(matches!(
            sums(&[file], &d.0.join("t.json")),
            Err(Error::Invalid(_))
        ));
        assert!(!d.0.join("t.json").exists());
        assert!(matches!(
            sums(&[d.0.join("none")], &d.0.join("u.json")),
            Err(Error::Io(_))
        ));
        assert!(matches!(
            check(&d.0.join("brak.json"), &"0".repeat(64)),
            Err(Error::Io(_))
        ));
    }

    #[test]
    fn locked_entry_has_no_hash() {
        let e = Entry {
            key: "P1/Cookies".into(),
            profiles: vec!["P1".into()],
            path: "C:\\x\\Cookies".into(),
            file: "Cookies".into(),
            kind: "chromium-cookies".into(),
            companion_of: None,
            state: "locked".into(),
            size: None,
            sha256: None,
            modified_utc: None,
            copied: false,
            copy_reason: COPY_REASON.into(),
            os_error: Some(32),
            error: Some("x".into()),
        };
        let mut f = Vec::new();
        note_states(std::slice::from_ref(&e), &mut f);
        assert_eq!(f[0].code, "store_locked");
        let m = Manifest {
            schema: SCHEMA.into(),
            difiro_version: String::new(),
            created_utc: String::new(),
            mode: MODE.into(),
            statement: String::new(),
            profiles: vec![ProfileRef {
                id: "P1".into(),
                path: String::new(),
                browser: String::new(),
                profile_name: String::new(),
            }],
            entries: vec![e.clone()],
        };
        assert!(validate(&m).is_ok());
        let mut bad = m.clone();
        bad.entries[0].sha256 = Some("0".repeat(64));
        assert!(validate(&bad).is_err());
    }
}
