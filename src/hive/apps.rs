//! SYS-10. Inventory of installed applications from hive copies: the
//! Uninstall keys of SOFTWARE (installations for the machine) and of
//! NTUSER.DAT (installations for one user).
//!
//! Views follow "Registry Keys Affected by WOW64" (Microsoft Learn):
//! HKLM\SOFTWARE is redirected, so on 64-bit Windows the key under the
//! root is the 64-bit view and the one under WOW6432Node the 32-bit view;
//! HKCU\Software is shared, so a user key has one view for both. A SOFTWARE
//! copy without WOW6432Node gives the native view only: the copy does not
//! say whether the system was 32-bit or the node is missing.
//!
//! Value names follow "Uninstall Registry Key" (Windows Installer, Microsoft
//! Learn); SystemComponent, ParentKeyName, ReleaseType and
//! QuietUninstallString are not listed there and are read as written. The
//! "shown" flag only approximates Programs and Features: no DisplayName,
//! SystemComponent = 1 or a ParentKeyName (an update of another entry).
use super::cells::{self, Finding, MAX_FINDINGS};
use super::header::{self, Filetime};
use super::search::{MAX_SOURCES, upper};
use super::{keys, values};
use crate::{Error, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;

pub const SCHEMA: &str = "difiro.hive-apps/1";
/// Rows kept in the reply; counts and the row hash cover all of them.
pub const MAX_ROWS: usize = 8192;
pub const UNINSTALL: &str = r"Microsoft\Windows\CurrentVersion\Uninstall";

const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;

/// One Uninstall key looked for in a copy.
#[derive(Serialize, Debug, Clone)]
pub struct View {
    /// 64, 32 (machine), native (machine, no WOW6432Node), shared (user),
    /// wow_key (a user key under Software\WOW6432Node, not redirected).
    pub view: &'static str,
    /// Path below the root of the copy.
    pub path: String,
    pub present: bool,
    pub entries: u64,
}

#[derive(Serialize, Debug)]
pub struct Source {
    /// Position in the order given, from 0.
    pub index: usize,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// complete, incomplete (base block not clean or values read in part),
    /// rejected (not a hive) or io_error.
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_state: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_last_written: Option<Filetime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values_state: Option<&'static str>,
    /// machine (root holds Microsoft), user (root holds Software) or unknown.
    pub scope: &'static str,
    pub views: Vec<View>,
    pub entries: u64,
}

/// One subkey of an Uninstall key.
#[derive(Serialize, Debug, Clone)]
pub struct Row {
    pub source: usize,
    pub scope: &'static str,
    pub view: &'static str,
    /// Subkey name: a product code for Windows Installer, any name otherwise.
    pub key: String,
    pub key_offset: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_written: Option<Filetime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// As written; the date of the last servicing, not always of installing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_date: Option<String>,
    /// YYYY-MM-DD when install_date is a valid YYYYMMDD.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_day: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uninstall_string: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quiet_uninstall_string: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_key_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_type: Option<String>,
    /// EstimatedSize in KiB, as written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_size_kib: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_component: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows_installer: Option<u32>,
    /// Approximation of Programs and Features; see `hidden`.
    pub shown: bool,
    /// no_display_name, system_component, parent_key.
    pub hidden: Vec<&'static str>,
    /// install_date_format, value_type.
    pub notes: Vec<&'static str>,
}

#[derive(Serialize, Default, Debug, PartialEq)]
pub struct Counts {
    pub machine_64: u64,
    pub machine_32: u64,
    pub machine_native: u64,
    pub user_shared: u64,
    pub user_wow_key: u64,
    pub shown: u64,
    pub hidden: u64,
}

#[derive(Serialize, Debug)]
pub struct Apps {
    pub schema: &'static str,
    /// complete: every copy read whole and of a known kind.
    pub state: &'static str,
    pub sources: Vec<Source>,
    pub counts: Counts,
    pub rows_total: u64,
    pub rows_cut: bool,
    /// SHA-256 of the row lines in row order: "source TAB scope TAB view TAB
    /// key TAB name TAB version TAB publisher TAB install date TAB shown LF",
    /// a missing value as "-", text escaped as by `str::escape_debug`.
    pub rows_sha256: String,
    pub rows: Vec<Row>,
    pub findings: Vec<Finding>,
}

fn upcase(s: &str) -> String {
    upper(s).into_iter().collect()
}

fn note(f: &mut Vec<Finding>, kind: &'static str, code: &'static str, text: String) {
    if f.len() < MAX_FINDINGS {
        f.push(Finding {
            kind,
            code,
            offset: None,
            text,
        });
    }
}

fn dword(v: &values::Value) -> Option<u32> {
    (v.data_type == REG_DWORD)
        .then(|| v.decoded.number.as_deref()?.parse().ok())
        .flatten()
}
fn text(v: &values::Value) -> Option<String> {
    matches!(v.data_type, REG_SZ | REG_EXPAND_SZ)
        .then(|| v.decoded.text.clone())
        .flatten()
}

/// YYYYMMDD to YYYY-MM-DD; none for any other form or a day not in the
/// calendar.
pub fn install_day(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.len() != 8 || !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (y, m, d): (u32, u32, u32) = (
        t[..4].parse().ok()?,
        t[4..6].parse().ok()?,
        t[6..].parse().ok()?,
    );
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    (y >= 1601 && (1..=days).contains(&d)).then(|| format!("{y:04}-{m:02}-{d:02}"))
}

fn view_rank(v: &str) -> u8 {
    match v {
        "64" => 0,
        "native" => 1,
        "32" => 2,
        "shared" => 3,
        _ => 4,
    }
}

fn line(r: &Row) -> String {
    let s = |v: &Option<String>| {
        v.as_deref()
            .map_or("-".into(), |t| t.escape_debug().to_string())
    };
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        r.source,
        r.scope,
        r.view,
        r.key.escape_debug(),
        s(&r.display_name),
        s(&r.display_version),
        s(&r.publisher),
        s(&r.install_date),
        if r.shown { "1" } else { "0" }
    )
}

/// Reads one copy in memory. Not a hive: an error; anything else gives the
/// source record and its rows.
pub fn one(
    index: usize,
    bytes: &[u8],
    source: &str,
    sha256: &str,
    findings: &mut Vec<Finding>,
) -> Result<(Source, Vec<Row>)> {
    let h = header::parse(bytes, bytes.len() as u64, source, sha256)?;
    let w = cells::walk(bytes);
    let k = keys::tree(bytes, h.state, &w, source, sha256, true);
    let v = values::inspect(bytes, source, sha256, true)?;
    let list = k.key_list.as_deref().unwrap_or_default();
    let mut children: HashMap<u32, Vec<&keys::Key>> = HashMap::new();
    for key in list {
        if let Some(p) = key.parent {
            children.entry(p).or_default().push(key);
        }
    }
    let child = |parent: u32, name: &str| -> Option<&keys::Key> {
        let want = upcase(name);
        children
            .get(&parent)?
            .iter()
            .copied()
            .find(|c| c.name.text.as_deref().is_some_and(|t| upcase(t) == want))
    };
    let path = |from: u32, p: &str| -> Option<u32> {
        p.split('\\')
            .try_fold(from, |at, n| child(at, n).map(|c| c.offset))
    };
    let mut by_key: HashMap<u32, Vec<&values::Value>> = HashMap::new();
    for x in v.value_list.as_deref().unwrap_or_default() {
        by_key.entry(x.key).or_default().push(x);
    }
    let value = |key: u32, name: &str| -> Option<&values::Value> {
        let want = upcase(name);
        by_key
            .get(&key)?
            .iter()
            .copied()
            .find(|x| x.name.text.as_deref().is_some_and(|t| upcase(t) == want))
    };

    let root = list
        .first()
        .filter(|r| r.parent.is_none())
        .map(|r| r.offset);
    let (ms, sw) = match root {
        Some(r) => (
            child(r, "Microsoft").is_some(),
            child(r, "Software").is_some(),
        ),
        None => (false, false),
    };
    let scope = match (ms, sw) {
        (true, false) => "machine",
        (false, true) => "user",
        _ => "unknown",
    };
    let mut wanted: Vec<(&'static str, String)> = Vec::new();
    match (scope, root) {
        ("machine", Some(r)) => {
            if child(r, "WOW6432Node").is_some() {
                wanted.push(("64", UNINSTALL.into()));
                wanted.push(("32", format!(r"WOW6432Node\{UNINSTALL}")));
            } else {
                wanted.push(("native", UNINSTALL.into()));
                note(
                    findings,
                    "info",
                    "no_wow64_node",
                    format!(
                        "Copy {source}: no WOW6432Node key in the root; 32/64-bit view not determined (32-bit system or a copy without this key)"
                    ),
                );
            }
        }
        ("user", Some(r)) => {
            wanted.push(("shared", format!(r"Software\{UNINSTALL}")));
            let wow = format!(r"Software\WOW6432Node\{UNINSTALL}");
            if path(r, &wow).is_some() {
                wanted.push(("wow_key", wow));
                note(
                    findings,
                    "info",
                    "user_wow_key",
                    format!(
                        "Copy {source}: Software\\WOW6432Node key in a user hive; HKCU\\Software is not redirected, entries given separately"
                    ),
                );
            }
        }
        _ => note(
            findings,
            "anomaly",
            "hive_kind_unknown",
            format!(
                "Copy {source}: root has {}; this does not look like SOFTWARE or NTUSER.DAT, inventory not read",
                if ms && sw {
                    "the Microsoft and Software keys"
                } else {
                    "no Microsoft or Software keys"
                }
            ),
        ),
    }

    let mut views = Vec::new();
    let mut rows = Vec::new();
    for (view, p) in wanted {
        let key = root.and_then(|r| path(r, &p));
        if key.is_none() {
            note(
                findings,
                "info",
                "uninstall_key_missing",
                format!("Copy {source}: key {p} is missing"),
            );
        }
        let subs = key
            .and_then(|k| children.get(&k))
            .map(Vec::as_slice)
            .unwrap_or_default();
        for sub in subs {
            let name = sub.name.text.clone().unwrap_or_else(|| sub.name.shown());
            let mut notes = Vec::new();
            let mut s = |vname: &str| -> Option<String> {
                let x = value(sub.offset, vname)?;
                let t = text(x);
                if t.is_none() {
                    notes.push("value_type");
                    note(
                        findings,
                        "anomaly",
                        "value_type",
                        format!(
                            "{source}: {p}\\{name}\\{vname}: type {} instead of REG_SZ; value skipped",
                            x.type_name
                        ),
                    );
                }
                t
            };
            let display_name = s("DisplayName");
            let display_version = s("DisplayVersion");
            let publisher = s("Publisher");
            let install_date = s("InstallDate");
            let install_location = s("InstallLocation");
            let install_source = s("InstallSource");
            let uninstall_string = s("UninstallString");
            let quiet_uninstall_string = s("QuietUninstallString");
            let parent_key_name = s("ParentKeyName");
            let release_type = s("ReleaseType");
            let mut d = |vname: &str| -> Option<u32> {
                let x = value(sub.offset, vname)?;
                let n = dword(x);
                if n.is_none() {
                    notes.push("value_type");
                    note(
                        findings,
                        "anomaly",
                        "value_type",
                        format!(
                            "{source}: {p}\\{name}\\{vname}: type {} instead of REG_DWORD; value skipped",
                            x.type_name
                        ),
                    );
                }
                n
            };
            let estimated_size_kib = d("EstimatedSize");
            let system_component = d("SystemComponent");
            let windows_installer = d("WindowsInstaller");
            notes.dedup();
            let day = install_date.as_deref().and_then(install_day);
            if install_date.as_deref().is_some_and(|t| !t.is_empty()) && day.is_none() {
                notes.push("install_date_format");
            }
            let mut hidden = Vec::new();
            if display_name.as_deref().is_none_or(|t| t.trim().is_empty()) {
                hidden.push("no_display_name");
            }
            if system_component == Some(1) {
                hidden.push("system_component");
            }
            if parent_key_name.as_deref().is_some_and(|t| !t.is_empty()) {
                hidden.push("parent_key");
            }
            let time = keys::key_node(bytes, &w, sub.offset)
                .ok()
                .map(|d| Filetime::new(u64::from_le_bytes(d[4..12].try_into().expect("8 bytes"))));
            rows.push(Row {
                source: index,
                scope,
                view,
                key: name,
                key_offset: sub.offset,
                last_written: time,
                display_name,
                display_version,
                publisher,
                install_date,
                install_day: day,
                install_location,
                install_source,
                uninstall_string,
                quiet_uninstall_string,
                parent_key_name,
                release_type,
                estimated_size_kib,
                system_component,
                windows_installer,
                shown: hidden.is_empty(),
                hidden,
                notes,
            });
        }
        views.push(View {
            view,
            path: p,
            present: key.is_some(),
            entries: subs.len() as u64,
        });
    }
    if h.state != "clean" {
        note(
            findings,
            "anomaly",
            "hive_not_clean",
            format!(
                "Copy {source}: base block in state {}; the copy may not contain the latest changes",
                h.state
            ),
        );
    }
    if v.state != "complete" {
        note(
            findings,
            "anomaly",
            "source_incomplete",
            format!("Copy {source}: key or value tree read incompletely"),
        );
    }
    let whole = h.state == "clean" && v.state == "complete";
    Ok((
        Source {
            index,
            source: source.into(),
            sha256: Some(sha256.into()),
            state: if whole { "complete" } else { "incomplete" },
            error: None,
            header_state: Some(h.state),
            header_last_written: Some(h.last_written),
            values_state: Some(v.state),
            scope,
            entries: rows.len() as u64,
            views,
        },
        rows,
    ))
}

/// Builds the reply from the copies already read or refused.
fn finish(sources: Vec<Source>, mut all: Vec<Row>, findings: Vec<Finding>) -> Apps {
    all.sort_by(|a, b| {
        (a.source, view_rank(a.view), upcase(&a.key), a.key_offset).cmp(&(
            b.source,
            view_rank(b.view),
            upcase(&b.key),
            b.key_offset,
        ))
    });
    let mut counts = Counts::default();
    let mut sha = Sha256::new();
    for r in &all {
        match (r.scope, r.view) {
            ("machine", "64") => counts.machine_64 += 1,
            ("machine", "32") => counts.machine_32 += 1,
            ("machine", _) => counts.machine_native += 1,
            (_, "shared") => counts.user_shared += 1,
            _ => counts.user_wow_key += 1,
        }
        if r.shown {
            counts.shown += 1;
        } else {
            counts.hidden += 1;
        }
        sha.update(line(r));
    }
    let total = all.len() as u64;
    all.truncate(MAX_ROWS);
    let whole = sources
        .iter()
        .all(|s| s.state == "complete" && s.scope != "unknown");
    Apps {
        schema: SCHEMA,
        state: if whole { "complete" } else { "incomplete" },
        sources,
        counts,
        rows_total: total,
        rows_cut: total > MAX_ROWS as u64,
        rows_sha256: format!("{:x}", sha.finalize()),
        rows: all,
        findings,
    }
}

fn unread(index: usize, name: &str, e: &Error) -> Source {
    Source {
        index,
        source: name.into(),
        sha256: None,
        state: if matches!(e, Error::Io(_)) {
            "io_error"
        } else {
            "rejected"
        },
        error: Some(e.to_string()),
        header_state: None,
        header_last_written: None,
        values_state: None,
        scope: "unknown",
        views: Vec::new(),
        entries: 0,
    }
}

/// Copies in memory (bytes, source name, SHA-256), for tests and callers
/// that already hold them.
pub fn inventory_bytes(copies: &[(&[u8], &str, &str)]) -> Apps {
    let mut findings = Vec::new();
    let mut sources = Vec::new();
    let mut rows = Vec::new();
    for (i, (b, name, sha)) in copies.iter().enumerate() {
        match one(i, b, name, sha, &mut findings) {
            Ok((s, r)) => {
                sources.push(s);
                rows.extend(r);
            }
            Err(e) => {
                note(
                    &mut findings,
                    "anomaly",
                    "source_unread",
                    format!("Copy {name}: {e}"),
                );
                sources.push(unread(i, name, &e));
            }
        }
    }
    finish(sources, rows, findings)
}

/// Reads the copies in the order given, each only for reading, read once
/// and released before the next. A copy that cannot be read is reported
/// and the others are still read.
pub fn inventory(paths: &[&Path]) -> Result<Apps> {
    if paths.is_empty() {
        return Err(Error::Invalid("No hive copy to read".into()));
    }
    if paths.len() > MAX_SOURCES {
        return Err(Error::Invalid(format!(
            "Copies provided: {}, maximum {MAX_SOURCES}",
            paths.len()
        )));
    }
    for (i, p) in paths.iter().enumerate() {
        if paths[..i].contains(p) {
            return Err(Error::Invalid(format!(
                "Copy {} provided twice; give each source once",
                p.display()
            )));
        }
    }
    let mut findings = Vec::new();
    let mut sources = Vec::new();
    let mut rows = Vec::new();
    let mut seen: Vec<(String, usize)> = Vec::new();
    for (i, path) in paths.iter().enumerate() {
        let name = path.to_string_lossy().into_owned();
        match super::load(path).and_then(|l| {
            if let Some((_, j)) = seen.iter().find(|(s, _)| *s == l.sha256) {
                note(
                    &mut findings,
                    "info",
                    "same_content",
                    format!("Copy {name} has the same content as copy no. {j}"),
                );
            }
            seen.push((l.sha256.clone(), i));
            one(i, &l.bytes, &name, &l.sha256, &mut findings)
        }) {
            Ok((s, r)) => {
                sources.push(s);
                rows.extend(r);
            }
            Err(e) => {
                note(
                    &mut findings,
                    "anomaly",
                    "source_unread",
                    format!("Copy {name}: {e}"),
                );
                sources.push(unread(i, &name, &e));
            }
        }
    }
    Ok(finish(sources, rows, findings))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::hive::cells::NONE;
    use crate::hive::keys::tests::Build;
    use crate::hive::values::tests::{attach, inline, utf16, vk_cell};

    /// A key with values (name, type, data) and subkeys.
    pub(crate) struct K {
        pub(crate) name: &'static str,
        pub(crate) vals: Vec<(&'static str, u32, Vec<u8>)>,
        pub(crate) kids: Vec<K>,
    }
    pub(crate) fn k(name: &'static str, kids: Vec<K>) -> K {
        K {
            name,
            vals: Vec::new(),
            kids,
        }
    }
    pub(crate) fn sz(s: &str) -> Vec<u8> {
        utf16(&format!("{s}\0"))
    }
    /// An Uninstall entry with DisplayName, version, publisher and date.
    pub(crate) fn app(key: &'static str, name: &str, date: &str) -> K {
        K {
            name: key,
            vals: vec![
                ("DisplayName", 1, sz(name)),
                ("DisplayVersion", 1, sz("1.2.3")),
                ("Publisher", 1, sz("DiFiro Lab")),
                ("InstallDate", 1, sz(date)),
                ("EstimatedSize", 4, 2048u32.to_le_bytes().to_vec()),
            ],
            kids: Vec::new(),
        }
    }
    fn put(t: &mut Build, parent: u32, s: &K) -> u32 {
        let key = t.nk_named(parent, s.kids.len() as u32, NONE, s.name.as_bytes(), true);
        let v: Vec<u32> = s
            .vals
            .iter()
            .map(|(n, ty, d)| {
                if d.len() <= 4 && *ty == 4 {
                    inline(t, n, *ty, d)
                } else {
                    vk_cell(t, n, *ty, d)
                }
            })
            .collect();
        if !v.is_empty() {
            attach(t, key, &v);
        }
        let kids: Vec<u32> = s.kids.iter().map(|c| put(t, key, c)).collect();
        if !kids.is_empty() {
            let l = t.list(b"lf", &kids);
            t.set(key, 28, l);
        }
        key
    }
    pub(crate) fn build(root: K) -> Vec<u8> {
        let mut t = Build::new(16);
        put(&mut t, NONE, &root);
        t.done()
    }
    /// The path Microsoft\Windows\CurrentVersion\Uninstall with `apps`.
    pub(crate) fn uninstall(apps: Vec<K>) -> K {
        k(
            "Microsoft",
            vec![k(
                "Windows",
                vec![k("CurrentVersion", vec![k("Uninstall", apps)])],
            )],
        )
    }
    /// SOFTWARE of 64-bit Windows: three 64-bit entries, two 32-bit.
    pub(crate) fn software() -> Vec<u8> {
        let mut hidden = app("KB-Lab", "Lab Update", "20261201");
        hidden.vals.push((
            "ParentKeyName",
            1,
            sz("{11111111-2222-3333-4444-555555555555}"),
        ));
        let mut sys = app("LabSys", "Lab Component", "20261202");
        sys.vals
            .push(("SystemComponent", 4, 1u32.to_le_bytes().to_vec()));
        build(k(
            "ROOT",
            vec![
                k("Classes", vec![]),
                uninstall(vec![
                    app(
                        "{11111111-2222-3333-4444-555555555555}",
                        "Lab Tool x64",
                        "20261130",
                    ),
                    hidden,
                    sys,
                ]),
                k(
                    "WOW6432Node",
                    vec![uninstall(vec![
                        app("Lab32", "Lab Tool x86", "2026-11-30"),
                        K {
                            name: "NoName",
                            vals: vec![("UninstallString", 1, sz(r"C:\Lab\u.exe"))],
                            kids: Vec::new(),
                        },
                    ])],
                ),
            ],
        ))
    }
    /// NTUSER.DAT with one per-user entry.
    pub(crate) fn ntuser() -> Vec<u8> {
        build(k(
            "ROOT",
            vec![
                k("Environment", vec![]),
                k(
                    "Software",
                    vec![uninstall(vec![app("LabUser", "Lab User App", "20261215")])],
                ),
            ],
        ))
    }
    fn codes(a: &Apps) -> Vec<&'static str> {
        a.findings.iter().map(|f| f.code).collect()
    }
    fn row<'a>(a: &'a Apps, key: &str) -> &'a Row {
        a.rows
            .iter()
            .find(|r| r.key == key)
            .unwrap_or_else(|| panic!("no row {key}"))
    }

    #[test]
    fn machine_views_and_user_scope_are_told_apart() {
        let (s, u) = (software(), ntuser());
        let a = inventory_bytes(&[(&s, "SOFTWARE", "aa"), (&u, "NTUSER.DAT", "bb")]);
        assert_eq!(a.state, "complete", "{:?}", a.findings);
        assert_eq!(
            (a.sources[0].scope, a.sources[1].scope),
            ("machine", "user")
        );
        let v: Vec<_> = a.sources[0]
            .views
            .iter()
            .map(|v| (v.view, v.present, v.entries))
            .collect();
        assert_eq!(v, [("64", true, 3), ("32", true, 2)]);
        assert_eq!(a.sources[1].views[0].path, format!(r"Software\{UNINSTALL}"));
        assert_eq!(
            a.counts,
            Counts {
                machine_64: 3,
                machine_32: 2,
                user_shared: 1,
                shown: 3,
                hidden: 3,
                ..Counts::default()
            }
        );
        let x64 = row(&a, "{11111111-2222-3333-4444-555555555555}");
        assert_eq!((x64.scope, x64.view, x64.shown), ("machine", "64", true));
        assert_eq!(x64.install_day.as_deref(), Some("2026-11-30"));
        assert_eq!(x64.estimated_size_kib, Some(2048));
        assert!(x64.last_written.is_some());
        let x86 = row(&a, "Lab32");
        assert_eq!((x86.view, x86.install_day.as_deref()), ("32", None));
        assert_eq!(x86.notes, ["install_date_format"]);
        assert_eq!(row(&a, "NoName").hidden, ["no_display_name"]);
        assert_eq!(row(&a, "KB-Lab").hidden, ["parent_key"]);
        assert_eq!(row(&a, "LabSys").hidden, ["system_component"]);
        let user = row(&a, "LabUser");
        assert_eq!((user.source, user.scope, user.view), (1, "user", "shared"));
        // Order: source, view, key name without case.
        let order: Vec<_> = a.rows.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(
            order,
            [
                "KB-Lab",
                "LabSys",
                "{11111111-2222-3333-4444-555555555555}",
                "Lab32",
                "NoName",
                "LabUser"
            ]
        );
        let again = inventory_bytes(&[(&s, "SOFTWARE", "aa"), (&u, "NTUSER.DAT", "bb")]);
        assert_eq!(a.rows_sha256, again.rows_sha256);
        let swapped = inventory_bytes(&[(&u, "NTUSER.DAT", "bb"), (&s, "SOFTWARE", "aa")]);
        assert_ne!(a.rows_sha256, swapped.rows_sha256);
    }

    #[test]
    fn copy_without_wow_node_gives_native_view() {
        let s = build(k(
            "ROOT",
            vec![uninstall(vec![app("A", "Lab A", "20260101")])],
        ));
        let a = inventory_bytes(&[(&s, "SOFTWARE32", "cc")]);
        assert_eq!(a.state, "complete");
        assert!(codes(&a).contains(&"no_wow64_node"));
        assert_eq!(a.rows[0].view, "native");
        assert_eq!(a.counts.machine_native, 1);
    }

    #[test]
    fn user_wow_key_and_missing_uninstall_are_noted() {
        let u = build(k(
            "ROOT",
            vec![k(
                "Software",
                vec![
                    uninstall(vec![app("U", "Lab U", "20260101")]),
                    k("WOW6432Node", vec![uninstall(vec![app("W", "Lab W", "")])]),
                ],
            )],
        ));
        let a = inventory_bytes(&[(&u, "NTUSER.DAT", "dd")]);
        assert_eq!(a.state, "complete");
        assert!(codes(&a).contains(&"user_wow_key"));
        assert_eq!(
            (row(&a, "W").view, row(&a, "U").view),
            ("wow_key", "shared")
        );
        assert!(
            row(&a, "W").notes.is_empty(),
            "empty date is not a format error"
        );
        assert_eq!(a.counts.user_wow_key, 1);

        let bare = build(k("ROOT", vec![k("Software", vec![])]));
        let a = inventory_bytes(&[(&bare, "NTUSER.DAT", "ee")]);
        assert_eq!(a.state, "complete");
        assert!(codes(&a).contains(&"uninstall_key_missing"));
        assert_eq!(a.rows_total, 0);
        assert!(!a.sources[0].views[0].present);
    }

    #[test]
    fn unknown_kind_and_foreign_file_leave_the_reply_incomplete() {
        let other = build(k("ROOT", vec![k("Lab", vec![])]));
        let both = build(k(
            "ROOT",
            vec![k("Microsoft", vec![]), k("Software", vec![])],
        ));
        let s = software();
        let junk = vec![0u8; 8192];
        let a = inventory_bytes(&[
            (&other, "UsrClass.dat", "01"),
            (&both, "mix", "02"),
            (&junk, "x.bin", "03"),
            (&s, "SOFTWARE", "04"),
        ]);
        assert_eq!(a.state, "incomplete");
        let st: Vec<_> = a.sources.iter().map(|s| (s.state, s.scope)).collect();
        assert_eq!(
            st,
            [
                ("complete", "unknown"),
                ("complete", "unknown"),
                ("rejected", "unknown"),
                ("complete", "machine")
            ]
        );
        let c = codes(&a);
        assert_eq!(c.iter().filter(|c| **c == "hive_kind_unknown").count(), 2);
        assert!(c.contains(&"source_unread"));
        assert_eq!(a.rows_total, 5, "the good copy is still read");
    }

    #[test]
    fn wrong_value_types_are_left_out_and_noted() {
        let s = build(k(
            "ROOT",
            vec![uninstall(vec![K {
                name: "Bad",
                vals: vec![
                    ("DisplayName", 3, b"\x01\x02".to_vec()),
                    ("SystemComponent", 1, sz("1")),
                    ("EstimatedSize", 4, 5u32.to_le_bytes().to_vec()),
                ],
                kids: Vec::new(),
            }])],
        ));
        let a = inventory_bytes(&[(&s, "SOFTWARE", "ff")]);
        let r = row(&a, "Bad");
        assert_eq!((r.display_name.as_ref(), r.system_component), (None, None));
        assert_eq!(r.estimated_size_kib, Some(5));
        assert_eq!(r.notes, ["value_type"]);
        assert_eq!(r.hidden, ["no_display_name"]);
        assert_eq!(codes(&a).iter().filter(|c| **c == "value_type").count(), 2);
    }

    #[test]
    fn install_dates() {
        for (raw, want) in [
            ("20261231", Some("2026-12-31")),
            ("20240229", Some("2024-02-29")),
            ("20230229", None),
            ("21000229", None),
            ("20000229", Some("2000-02-29")),
            ("20261301", None),
            ("20261200", None),
            ("2026-12-01", None),
            ("1/12/2026", None),
            (" 20261201 ", Some("2026-12-01")),
            ("16001231", None),
            ("", None),
        ] {
            assert_eq!(install_day(raw).as_deref(), want, "{raw}");
        }
    }

    #[test]
    fn paths_are_checked_and_unread_copies_reported() {
        let dir = std::env::temp_dir().join(format!("difiro-sys10-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (s, u, s2) = (dir.join("SOFTWARE"), dir.join("NTUSER.DAT"), dir.join("S2"));
        std::fs::write(&s, software()).unwrap();
        std::fs::write(&u, ntuser()).unwrap();
        std::fs::write(&s2, software()).unwrap();
        let (s, u, s2, gone) = (s.as_path(), u.as_path(), s2.as_path(), dir.join("none"));
        let ok = inventory(&[s, u]);
        let twice = inventory(&[s, s2]);
        let missing = inventory(&[gone.as_path(), u]);
        let dup = inventory(&[s, s]);
        std::fs::remove_dir_all(&dir).unwrap();
        let ok = ok.unwrap();
        assert_eq!(ok.state, "complete");
        assert_eq!(
            ok.sources[0].sha256.as_deref(),
            Some(crate::hash(&software()).as_str())
        );
        assert!(codes(&twice.unwrap()).contains(&"same_content"));
        let m = missing.unwrap();
        assert_eq!((m.state, m.sources[0].state), ("incomplete", "io_error"));
        assert_eq!(m.rows_total, 1);
        assert!(dup.is_err());
        assert!(inventory(&[]).is_err());
    }
}
