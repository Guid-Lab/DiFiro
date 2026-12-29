//! ACC-03. User profiles from a copy of SOFTWARE: the subkeys of
//! `Microsoft\Windows NT\CurrentVersion\ProfileList`, one per SID, with
//! the profile folder and the load and unload times, optionally compared
//! with the local accounts of the station (ACC-01, metadata only).
//!
//! Value names follow "Scripts to retrieve profile age" (Microsoft Learn,
//! LocalProfileLoadTimeLow/High and LocalProfileUnloadTimeLow/High, a
//! FILETIME split into two REG_DWORD, used since Windows 10 1809).
//! ProfileImagePath, Flags, State, FullProfile, RefCount and Sid are read
//! as written; State is shown raw, its bits are not documented by
//! Microsoft. A key name ending in `.bak` is a profile Windows set aside
//! (a temporary profile was loaded instead); it is reported as such.
//!
//! A profile without an account is not proof that an account was deleted:
//! it says only that no local account of the station has this SID now.
use super::cells::{self, Finding, MAX_FINDINGS};
use super::header::{self, Filetime};
use super::search::upper;
use super::{keys, values};
use crate::{Error, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

pub const SCHEMA: &str = "difiro.acc-profiles/1";
pub const PROFILE_LIST: &str = r"Microsoft\Windows NT\CurrentVersion\ProfileList";
const NOTE: &str = "Profiles from the ProfileList key of the SOFTWARE copy. Profile load and unload times are metadata, not evidence of a logon. A profile without an account only means that no local account on the computer has this SID today; it does not prove that an account was deleted.";

const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;

#[derive(Serialize, Debug, Clone)]
pub struct Profile {
    /// Subkey name as written.
    pub key: String,
    pub key_offset: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_written: Option<Filetime>,
    /// The key name without `.bak`, when it has the form of a SID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// The key name ends in `.bak`.
    pub backup: bool,
    /// system (S-1-5-18, 19, 20), service (S-1-5-80, 82, 83), account
    /// (S-1-5-21: local or domain), cloud (S-1-12-1, Microsoft Entra) or
    /// other.
    pub kind: &'static str,
    /// As written, environment variables not expanded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_image_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<u32>,
    /// Raw; hexadecimal in the text view.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full_profile: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ref_count: Option<u32>,
    /// The Sid value (REG_BINARY) in text form.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid_value: Option<String>,
    /// The Sid value equals the SID of the key name; none when either is
    /// missing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid_value_matches: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_load_time: Option<Filetime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_unload_time: Option<Filetime>,
    /// not_checked, local_account, no_account (same computer, no account),
    /// not_local (a domain, Entra or another computer) or not_applicable.
    pub account: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_name: Option<String>,
    /// key_not_sid, value_type, time_half, sid_value_mismatch.
    pub notes: Vec<&'static str>,
}

#[derive(Serialize, Debug)]
pub struct Profiles {
    pub schema: &'static str,
    /// ok (copy read whole) or incomplete.
    pub state: &'static str,
    pub source: String,
    pub sha256: String,
    pub header_state: &'static str,
    pub header_last_written: Filetime,
    pub values_state: &'static str,
    /// not_checked or live (local accounts of the station read now).
    pub accounts: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accounts_observed_utc: Option<String>,
    /// SID prefixes (without the RID) of the local accounts read.
    pub machine_prefixes: Vec<String>,
    pub counts: BTreeMap<&'static str, u64>,
    /// SHA-256 of the lines "key TAB sid TAB backup TAB path TAB load raw
    /// TAB unload raw LF" in profile order, a missing value as "-", text
    /// escaped as by `str::escape_debug`.
    pub profiles_sha256: String,
    pub profiles: Vec<Profile>,
    pub findings: Vec<Finding>,
    pub note: &'static str,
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

/// The text form S-1-N-N...: revision 1, then decimal parts.
pub fn sid_like(s: &str) -> bool {
    let mut parts = s.split('-');
    parts.next() == Some("S") && parts.next() == Some("1") && {
        let rest: Vec<&str> = parts.collect();
        (1..=16).contains(&rest.len())
            && rest
                .iter()
                .all(|p| !p.is_empty() && p.len() <= 10 && p.bytes().all(|b| b.is_ascii_digit()))
    }
}

pub fn kind(sid: &str) -> &'static str {
    match sid {
        "S-1-5-18" | "S-1-5-19" | "S-1-5-20" => "system",
        s if s.starts_with("S-1-5-21-") => "account",
        s if ["S-1-5-80-", "S-1-5-82-", "S-1-5-83-"]
            .iter()
            .any(|p| s.starts_with(p)) =>
        {
            "service"
        }
        s if s.starts_with("S-1-12-1-") => "cloud",
        _ => "other",
    }
}

/// The SID without its last part (the RID).
pub fn prefix(sid: &str) -> Option<&str> {
    sid.rsplit_once('-').map(|(p, _)| p)
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    s.len()
        .is_multiple_of(2)
        .then(|| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
                .collect()
        })
        .flatten()
}

fn line(p: &Profile) -> String {
    let s = |v: &Option<String>| {
        v.as_deref()
            .map_or("-".into(), |t| t.escape_debug().to_string())
    };
    let t = |v: &Option<Filetime>| v.as_ref().map_or("-".into(), |f| f.raw.clone());
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\n",
        p.key.escape_debug(),
        s(&p.sid),
        u8::from(p.backup),
        s(&p.profile_image_path),
        t(&p.local_load_time),
        t(&p.local_unload_time)
    )
}

/// Reads the ProfileList of one SOFTWARE copy in memory. Not a hive or no
/// ProfileList key: an error.
pub fn read(bytes: &[u8], source: &str, sha256: &str) -> Result<Profiles> {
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
    let Some(pl) = root.and_then(|r| {
        PROFILE_LIST
            .split('\\')
            .try_fold(r, |at, n| child(at, n).map(|c| c.offset))
    }) else {
        return Err(Error::Invalid(format!(
            "ACC [profile_list_missing]: copy {source}: key {PROFILE_LIST} is missing; this does not look like a SOFTWARE hive"
        )));
    };

    let mut findings = Vec::new();
    let mut profiles = Vec::new();
    for sub in children.get(&pl).map(Vec::as_slice).unwrap_or_default() {
        let name = sub.name.text.clone().unwrap_or_else(|| sub.name.shown());
        let mut notes = Vec::new();
        let (base, backup) = match name.len().checked_sub(4) {
            Some(n) if name.is_char_boundary(n) && name[n..].eq_ignore_ascii_case(".bak") => {
                (&name[..n], true)
            }
            _ => (name.as_str(), false),
        };
        let sid = sid_like(base).then(|| base.to_string());
        if sid.is_none() {
            notes.push("key_not_sid");
            note(
                &mut findings,
                "anomaly",
                "key_not_sid",
                format!("{source}: {PROFILE_LIST}\\{name}: key name is not in SID form"),
            );
        }
        if backup {
            note(
                &mut findings,
                "info",
                "backup_key",
                format!(
                    "{source}: {PROFILE_LIST}\\{name}: profile set aside by Windows (.bak); a temporary profile was usually loaded then"
                ),
            );
        }
        let mut bad = |vname: &str, want: &str, x: &values::Value| {
            notes.push("value_type");
            note(
                &mut findings,
                "anomaly",
                "value_type",
                format!(
                    "{source}: {PROFILE_LIST}\\{name}\\{vname}: type {} instead of {want}; value skipped",
                    x.type_name
                ),
            );
        };
        let profile_image_path = value(sub.offset, "ProfileImagePath").and_then(|x| {
            let t = matches!(x.data_type, REG_SZ | REG_EXPAND_SZ)
                .then(|| x.decoded.text.clone())
                .flatten();
            if t.is_none() {
                bad("ProfileImagePath", "REG_EXPAND_SZ", x);
            }
            t
        });
        let mut d = |vname: &str| -> Option<u32> {
            let x = value(sub.offset, vname)?;
            let n = (x.data_type == REG_DWORD)
                .then(|| x.decoded.number.as_deref()?.parse().ok())
                .flatten();
            if n.is_none() {
                bad(vname, "REG_DWORD", x);
            }
            n
        };
        let flags = d("Flags");
        let state = d("State");
        let full_profile = d("FullProfile");
        let ref_count = d("RefCount");
        let load = (d("LocalProfileLoadTimeHigh"), d("LocalProfileLoadTimeLow"));
        let unload = (
            d("LocalProfileUnloadTimeHigh"),
            d("LocalProfileUnloadTimeLow"),
        );
        let sid_value = value(sub.offset, "Sid").and_then(|x| {
            let s = (x.data_type == REG_BINARY && !x.hex_cut && x.read == x.size)
                .then(|| unhex(&x.data_hex))
                .flatten()
                .and_then(|b| crate::local_accounts::sid_string(&b));
            if s.is_none() {
                bad("Sid", "REG_BINARY with a valid SID", x);
            }
            s
        });
        let mut time = |stem: &str, pair: (Option<u32>, Option<u32>)| -> Option<Filetime> {
            match pair {
                (Some(hi), Some(lo)) => Some(Filetime::new(u64::from(hi) << 32 | u64::from(lo))),
                (None, None) => None,
                _ => {
                    notes.push("time_half");
                    note(
                        &mut findings,
                        "anomaly",
                        "time_half",
                        format!(
                            "{source}: {PROFILE_LIST}\\{name}: only one half of {stem}High/Low is present; time not assembled"
                        ),
                    );
                    None
                }
            }
        };
        let local_load_time = time("LocalProfileLoadTime", load);
        let local_unload_time = time("LocalProfileUnloadTime", unload);
        let sid_value_matches = match (&sid, &sid_value) {
            (Some(a), Some(b)) => Some(a.eq_ignore_ascii_case(b)),
            _ => None,
        };
        if sid_value_matches == Some(false) {
            notes.push("sid_value_mismatch");
            note(
                &mut findings,
                "anomaly",
                "sid_value_mismatch",
                format!(
                    "{source}: {PROFILE_LIST}\\{name}: Sid value is {}, different from the key name",
                    sid_value.as_deref().unwrap_or("-")
                ),
            );
        }
        notes.dedup();
        profiles.push(Profile {
            kind: sid.as_deref().map_or("other", kind),
            key: name,
            key_offset: sub.offset,
            last_written: keys::key_node(bytes, &w, sub.offset)
                .ok()
                .map(|d| Filetime::new(u64::from_le_bytes(d[4..12].try_into().expect("8 bytes")))),
            sid,
            backup,
            profile_image_path,
            flags,
            state,
            full_profile,
            ref_count,
            sid_value,
            sid_value_matches,
            local_load_time,
            local_unload_time,
            account: "not_checked",
            account_name: None,
            notes,
        });
    }
    profiles.sort_by_key(|a| (upcase(&a.key), a.key_offset));
    if h.state != "clean" {
        note(
            &mut findings,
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
            &mut findings,
            "anomaly",
            "source_incomplete",
            format!("Copy {source}: key or value tree read incompletely"),
        );
    }
    let mut sha = Sha256::new();
    for p in &profiles {
        sha.update(line(p));
    }
    let mut r = Profiles {
        schema: SCHEMA,
        state: if h.state == "clean" && v.state == "complete" {
            "ok"
        } else {
            "incomplete"
        },
        source: source.into(),
        sha256: sha256.into(),
        header_state: h.state,
        header_last_written: h.last_written,
        values_state: v.state,
        accounts: "not_checked",
        accounts_observed_utc: None,
        machine_prefixes: Vec::new(),
        counts: BTreeMap::new(),
        profiles_sha256: format!("{:x}", sha.finalize()),
        profiles,
        findings,
        note: NOTE,
    };
    count(&mut r);
    Ok(r)
}

fn count(r: &mut Profiles) {
    let mut c = BTreeMap::new();
    c.insert("profiles", r.profiles.len() as u64);
    for p in &r.profiles {
        *c.entry(p.kind).or_insert(0) += 1;
        *c.entry(p.account).or_insert(0) += 1;
        if p.backup {
            *c.entry("backup").or_insert(0) += 1;
        }
    }
    r.counts = c;
}

/// Marks each profile against the local accounts (SID, name) read at
/// `observed_utc`. An account SID is S-1-5-21-A-B-C-RID; its prefix
/// without the RID names the computer. A profile of kind account or cloud
/// whose SID is not an account is no_account when its prefix is one of the
/// computer, not_local otherwise.
pub fn compare(r: &mut Profiles, accounts: &[(String, String)], observed_utc: &str) {
    let mut prefixes: Vec<String> = accounts
        .iter()
        .filter(|(s, _)| s.starts_with("S-1-5-21-"))
        .filter_map(|(s, _)| prefix(s).map(str::to_string))
        .collect();
    prefixes.sort();
    prefixes.dedup();
    if prefixes.len() > 1 {
        note(
            &mut r.findings,
            "anomaly",
            "machine_prefix_many",
            format!(
                "Local accounts have {} different SID prefixes: {}",
                prefixes.len(),
                prefixes.join(", ")
            ),
        );
    }
    for p in &mut r.profiles {
        let Some(sid) = p.sid.as_deref() else {
            p.account = "not_applicable";
            continue;
        };
        if !matches!(p.kind, "account" | "cloud") {
            p.account = "not_applicable";
            continue;
        }
        if let Some((_, n)) = accounts.iter().find(|(s, _)| s.eq_ignore_ascii_case(sid)) {
            p.account = "local_account";
            p.account_name = Some(n.clone());
        } else if prefix(sid).is_some_and(|x| prefixes.iter().any(|m| m == x)) {
            p.account = "no_account";
            note(
                &mut r.findings,
                "info",
                "profile_without_account",
                format!(
                    "Profile {} ({}) has a SID of this computer, but no local account has this SID today",
                    p.key,
                    p.profile_image_path.as_deref().unwrap_or("no path")
                ),
            );
        } else {
            p.account = "not_local";
        }
    }
    if prefixes.is_empty() {
        note(
            &mut r.findings,
            "anomaly",
            "machine_prefix_unknown",
            "No local account has an S-1-5-21-… SID; a profile without an account cannot be distinguished from a domain profile"
                .into(),
        );
    }
    r.accounts = "live";
    r.accounts_observed_utc = Some(observed_utc.into());
    r.machine_prefixes = prefixes;
    count(r);
}

/// Reads one copy for reading only; with `live`, compares the profiles
/// with the local accounts of this station (Windows only: elsewhere the
/// account reading is refused and so is the command).
pub fn profiles(path: &Path, live: bool) -> Result<Profiles> {
    let accounts = if live {
        Some(crate::local_accounts::report()?)
    } else {
        None
    };
    let l = super::load(path)?;
    let mut r = read(&l.bytes, &path.to_string_lossy(), &l.sha256)?;
    if let Some(a) = accounts {
        let list: Vec<(String, String)> = a
            .accounts
            .iter()
            .filter_map(|x| x.sid.clone().map(|s| (s, x.name.clone())))
            .collect();
        if a.accounts.is_empty() {
            note(
                &mut r.findings,
                "anomaly",
                "accounts_empty",
                "Reading local accounts returned no accounts".into(),
            );
            r.state = "incomplete";
        }
        compare(&mut r, &list, &a.observed_utc);
    }
    Ok(r)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::hive::apps::tests::{K, build, k, sz};

    const PC: &str = "S-1-5-21-1111111111-2222222222-3333333333";

    fn dw(n: u32) -> Vec<u8> {
        n.to_le_bytes().to_vec()
    }
    fn sid_bytes(s: &str) -> Vec<u8> {
        let parts: Vec<u64> = s[2..].split('-').map(|p| p.parse().unwrap()).collect();
        let mut b = vec![parts[0] as u8, (parts.len() - 2) as u8];
        b.extend_from_slice(&parts[1].to_be_bytes()[2..]);
        for p in &parts[2..] {
            b.extend_from_slice(&(*p as u32).to_le_bytes());
        }
        b
    }
    fn profile(key: &'static str, path: &str, load: u64) -> K {
        let sid = key.trim_end_matches(".bak");
        K {
            name: key,
            vals: vec![
                ("ProfileImagePath", 2, sz(path)),
                ("Flags", 4, dw(0)),
                ("State", 4, dw(0x100)),
                ("FullProfile", 4, dw(1)),
                ("Sid", 3, sid_bytes(sid)),
                ("LocalProfileLoadTimeHigh", 4, dw((load >> 32) as u32)),
                ("LocalProfileLoadTimeLow", 4, dw(load as u32)),
                ("LocalProfileUnloadTimeHigh", 4, dw(0)),
                ("LocalProfileUnloadTimeLow", 4, dw(0)),
            ],
            kids: Vec::new(),
        }
    }
    fn software(list: Vec<K>) -> Vec<u8> {
        build(k(
            "ROOT",
            vec![k(
                "Microsoft",
                vec![k(
                    "Windows NT",
                    vec![k("CurrentVersion", vec![k("ProfileList", list)])],
                )],
            )],
        ))
    }
    // 2026-12-18 10:00:00 UTC.
    const T: u64 = 134_420_616_000_000_000;

    pub(crate) fn lab() -> Vec<u8> {
        let lab = Box::leak(format!("{PC}-1001").into_boxed_str());
        let gone = Box::leak(format!("{PC}-1004").into_boxed_str());
        let bak = Box::leak(format!("{PC}-1001.bak").into_boxed_str());
        software(vec![
            K {
                name: "S-1-5-18",
                vals: vec![
                    (
                        "ProfileImagePath",
                        2,
                        sz(r"%systemroot%\system32\config\systemprofile"),
                    ),
                    ("Flags", 4, dw(12)),
                    ("State", 4, dw(0)),
                    ("Sid", 3, sid_bytes("S-1-5-18")),
                ],
                kids: Vec::new(),
            },
            profile(lab, r"C:\Users\labtest", T),
            profile(gone, r"C:\Users\acctest9", T + 600_000_000),
            profile(bak, r"C:\Users\labtest", T),
            profile(
                "S-1-5-21-9999999999-8888888888-7777777777-1105",
                r"C:\Users\domenowy",
                T,
            ),
        ])
    }
    fn codes(r: &Profiles) -> Vec<&'static str> {
        r.findings.iter().map(|f| f.code).collect()
    }
    fn get<'a>(r: &'a Profiles, key: &str) -> &'a Profile {
        r.profiles
            .iter()
            .find(|p| p.key == key)
            .unwrap_or_else(|| panic!("no {key}"))
    }

    #[test]
    fn profiles_paths_and_times_follow_the_copy() {
        let b = lab();
        let r = read(&b, "SOFTWARE", "aa").unwrap();
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert_eq!(r.profiles.len(), 5);
        let s = get(&r, "S-1-5-18");
        assert_eq!(
            (s.kind, s.flags, s.state, s.account),
            ("system", Some(12), Some(0), "not_checked")
        );
        assert_eq!(
            s.profile_image_path.as_deref(),
            Some(r"%systemroot%\system32\config\systemprofile"),
            "path stays unexpanded"
        );
        assert_eq!(s.local_load_time.as_ref().map(|t| t.raw.as_str()), None);
        let l = get(&r, &format!("{PC}-1001"));
        assert_eq!(l.kind, "account");
        assert_eq!(l.sid_value_matches, Some(true));
        assert_eq!(l.state, Some(0x100));
        let t = l.local_load_time.as_ref().unwrap();
        assert_eq!(t.raw, T.to_string());
        assert_eq!(t.utc.as_deref(), Some("2026-12-18T10:00:00.0000000Z"));
        let u = l.local_unload_time.as_ref().unwrap();
        assert_eq!((u.raw.as_str(), u.utc.as_deref()), ("0", None));
        assert!(l.last_written.is_some());
        let bak = get(&r, &format!("{PC}-1001.bak"));
        assert!(bak.backup);
        assert_eq!(bak.sid.as_deref(), Some(&*format!("{PC}-1001")));
        assert!(codes(&r).contains(&"backup_key"));
        assert_eq!(r.counts["backup"], 1);
        assert_eq!(r.counts["not_checked"], 5);
        let again = read(&b, "SOFTWARE", "aa").unwrap();
        assert_eq!(r.profiles_sha256, again.profiles_sha256);
    }

    #[test]
    fn profile_without_account_is_marked_apart() {
        let b = lab();
        let mut r = read(&b, "SOFTWARE", "aa").unwrap();
        let accounts = vec![
            (format!("{PC}-500"), "Administrator".to_string()),
            (format!("{PC}-1001"), "labtest".to_string()),
        ];
        compare(&mut r, &accounts, "2026-12-18T21:00:00Z");
        assert_eq!(r.accounts, "live");
        assert_eq!(r.machine_prefixes, [PC]);
        let l = get(&r, &format!("{PC}-1001"));
        assert_eq!(
            (l.account, l.account_name.as_deref()),
            ("local_account", Some("labtest"))
        );
        assert_eq!(get(&r, &format!("{PC}-1004")).account, "no_account");
        assert_eq!(
            get(&r, "S-1-5-21-9999999999-8888888888-7777777777-1105").account,
            "not_local"
        );
        assert_eq!(get(&r, "S-1-5-18").account, "not_applicable");
        assert_eq!(
            codes(&r)
                .iter()
                .filter(|c| **c == "profile_without_account")
                .count(),
            1
        );
        assert!(
            r.findings
                .iter()
                .any(|f| f.text.contains(r"C:\Users\acctest9"))
        );
        assert_eq!(
            (
                r.counts["no_account"],
                r.counts["local_account"],
                r.counts["not_local"]
            ),
            (1, 2, 1),
            "the .bak key of labtest matches too"
        );
        assert_eq!(r.state, "ok", "a profile without account is a finding");

        let mut none = read(&b, "SOFTWARE", "aa").unwrap();
        compare(&mut none, &[], "2026-12-18T21:00:00Z");
        assert!(codes(&none).contains(&"machine_prefix_unknown"));
        assert_eq!(none.counts["not_local"], 4);
    }

    #[test]
    fn odd_keys_and_values_are_noted_not_trusted() {
        let mut half = profile("S-1-5-21-1-2-3-1001", r"C:\Users\a", T);
        half.vals
            .retain(|(n, _, _)| *n != "LocalProfileLoadTimeLow");
        let mut wrong = profile("S-1-5-21-1-2-3-1002", r"C:\Users\b", T);
        for v in &mut wrong.vals {
            if v.0 == "Sid" {
                v.2 = sid_bytes("S-1-5-21-1-2-3-1003");
            }
            if v.0 == "Flags" {
                *v = ("Flags", 1, sz("0"));
            }
        }
        let b = software(vec![
            half,
            wrong,
            K {
                name: "NieSID",
                vals: vec![("ProfileImagePath", 3, vec![1, 2])],
                kids: Vec::new(),
            },
        ]);
        let r = read(&b, "SOFTWARE", "bb").unwrap();
        let c = codes(&r);
        let h = get(&r, "S-1-5-21-1-2-3-1001");
        assert_eq!(
            (h.local_load_time.is_none(), &h.notes[..]),
            (true, &["time_half"][..])
        );
        let w = get(&r, "S-1-5-21-1-2-3-1002");
        assert_eq!(w.sid_value_matches, Some(false));
        assert_eq!(w.flags, None);
        assert_eq!(w.notes, ["value_type", "sid_value_mismatch"]);
        let n = get(&r, "NieSID");
        assert_eq!((n.sid.as_deref(), n.kind), (None, "other"));
        assert_eq!(n.notes, ["key_not_sid", "value_type"]);
        for code in [
            "time_half",
            "sid_value_mismatch",
            "key_not_sid",
            "value_type",
        ] {
            assert!(c.contains(&code), "{code}: {c:?}");
        }
    }

    #[test]
    fn copies_without_profile_list_are_refused() {
        let other = build(k("ROOT", vec![k("Software", vec![])]));
        match read(&other, "NTUSER.DAT", "cc") {
            Err(Error::Invalid(m)) => assert!(m.contains("profile_list_missing"), "{m}"),
            x => panic!("{x:?}"),
        }
        assert!(read(&[0u8; 8192], "x.bin", "dd").is_err());
        let empty = software(Vec::new());
        let r = read(&empty, "SOFTWARE", "ee").unwrap();
        assert_eq!((r.state, r.profiles.len()), ("ok", 0));
    }

    #[test]
    fn sid_forms_and_kinds() {
        for (s, ok) in [
            ("S-1-5-18", true),
            ("S-1-5-21-1-2-3-1001", true),
            ("S-1-12-1-1-2-3-4", true),
            ("S-1-5", true),
            ("S-1", false),
            ("S-2-5-18", false),
            ("s-1-5-18", false),
            ("S-1-5-x", false),
            ("S-1-5--18", false),
            ("S-1-5-12345678901", false),
            ("Default", false),
        ] {
            assert_eq!(sid_like(s), ok, "{s}");
        }
        assert_eq!(kind("S-1-5-19"), "system");
        assert_eq!(kind("S-1-5-80-1-2-3-4-5"), "service");
        assert_eq!(kind("S-1-12-1-1-2-3-4"), "cloud");
        assert_eq!(kind("S-1-5-32-544"), "other");
        assert_eq!(prefix("S-1-5-21-1-2-3-1001"), Some("S-1-5-21-1-2-3"));
        let b = sid_bytes("S-1-5-21-1-2-3-1001");
        assert_eq!(
            crate::local_accounts::sid_string(&b).as_deref(),
            Some("S-1-5-21-1-2-3-1001")
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn live_comparison_is_refused_outside_windows() {
        let dir = std::env::temp_dir().join(format!("difiro-acc03-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("SOFTWARE");
        std::fs::write(&p, lab()).unwrap();
        let live = profiles(&p, true);
        let plain = profiles(&p, false);
        std::fs::remove_dir_all(&dir).unwrap();
        match live {
            Err(Error::Invalid(m)) => assert!(m.contains("acc_windows_only"), "{m}"),
            x => panic!("{x:?}"),
        }
        let plain = plain.unwrap();
        assert_eq!((plain.state, plain.accounts), ("ok", "not_checked"));
        assert_eq!(plain.sha256, crate::hash(&lab()));
    }
}
