//! WEB-09. Cookie metadata of Chromium and Firefox profiles in the mode
//! "metadata without secrets" (user decision 2026-12-18).
//!
//! Every row is first projected through the WEB-08 allowed-columns set
//! ([`super::columns::project_row`]); the typed record is built only from
//! that projection. A cookie value is therefore never read into a record:
//! the plain `value` column gives only whether it is non-empty, and
//! `encrypted_value` only the kind of encryption from a fixed list.
//!
//! Times keep the raw value, its unit and epoch next to the UTC text.
//! Units come from the pinned sources named in the set:
//! - Chromium `cookies` (sqlite_persistent_cookie_store.cc, schema 24):
//!   `creation_utc`, `last_access_utc`, `expires_utc`, `last_update_utc`
//!   in microseconds since 1601-01-01; `expires_utc` 0 when the cookie has
//!   no expiry. A row with `is_persistent` 0 is a session cookie.
//! - Firefox `moz_cookies` (CookiePersistentStorage.cpp, schema 17):
//!   `creationTime`, `lastAccessed`, `updateTime` in microseconds since
//!   1970-01-01; `expiry` in seconds up to schema 15 and in milliseconds
//!   from schema 16 (the migration multiplies it by 1000). Firefox writes
//!   only non-session cookies to the database.
//!
//! When the Firefox schema version is missing the expiry unit is guessed
//! from the size of the value and the record says so.
use super::columns::{self, ColumnSet, Store};
use super::{EPOCH_CHROMIUM, EPOCH_UNIX, browser_of, chromium_utc, open_db, prtime_utc};
use crate::evtx::Finding;
use crate::sqlite::{self, set};
use crate::{Error, Result};
use serde::Serialize;
use serde_json::Value as Json;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "difiro.web-cookies/1";

/// Stores of the set read by WEB-09.
pub const STORES: [&str; 2] = ["chromium-cookies", "firefox-cookies"];

/// Records per store file; more are counted and reported.
pub const COOKIES_MAX: usize = 100_000;

/// Firefox schema from which `expiry` is in milliseconds.
pub const FIREFOX_EXPIRY_MS_FROM: i64 = 16;

/// Chromium schema from which `expires_utc` is capped to 400 days.
pub const CHROMIUM_CAP_FROM: i64 = 19;

/// 400 days in microseconds (RFC 6265bis cap used by Chromium).
const CAP_US: i64 = 400 * 86_400 * 1_000_000;

/// One day of tolerance for the cap check.
const DAY_US: i64 = 86_400 * 1_000_000;

/// Values from which a Firefox expiry without a schema version is read as
/// milliseconds (1e11 s is year 5138, 1e11 ms is 1973).
const MS_GUESS_FROM: i64 = 100_000_000_000;

/// A time as stored, with its unit, epoch and UTC text (`None` for 0 or a
/// value out of range).
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct Time {
    pub raw: i64,
    /// "us", "ms" or "s".
    pub unit: &'static str,
    pub epoch: &'static str,
    pub utc: Option<String>,
}

impl Time {
    pub(crate) fn new(raw: i64, unit: &'static str, epoch: &'static str) -> Time {
        let utc = self::micros(raw, unit).and_then(|us| {
            if epoch == EPOCH_CHROMIUM {
                chromium_utc(us)
            } else {
                prtime_utc(us)
            }
        });
        Time {
            raw,
            unit,
            epoch,
            utc,
        }
    }

    /// Microseconds since 1970-01-01, for comparisons across epochs.
    pub(crate) fn unix_us(&self) -> Option<i64> {
        let us = micros(self.raw, self.unit)?;
        if self.epoch == EPOCH_CHROMIUM {
            us.checked_sub(11_644_473_600_000_000)
        } else {
            Some(us)
        }
    }

    pub(crate) fn out_of_range(&self) -> bool {
        self.raw != 0 && self.utc.is_none()
    }
}

fn micros(raw: i64, unit: &str) -> Option<i64> {
    match unit {
        "ms" => raw.checked_mul(1_000),
        "s" => raw.checked_mul(1_000_000),
        _ => Some(raw),
    }
}

/// An enumerated attribute: the stored number and its name.
#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct Coded {
    pub raw: i64,
    pub label: &'static str,
}

/// Chromium `samesite` (CookieSameSiteForStorage).
fn chromium_samesite(v: i64) -> &'static str {
    match v {
        -1 => "unspecified",
        0 => "no_restriction",
        1 => "lax",
        2 => "strict",
        3 => "extended",
        _ => "unknown",
    }
}

/// Chromium `priority` (CookiePriorityForStorage).
fn chromium_priority(v: i64) -> &'static str {
    match v {
        0 => "low",
        1 => "medium",
        2 => "high",
        _ => "unknown",
    }
}

/// Firefox `sameSite` (nsICookie.idl).
fn firefox_samesite(v: i64) -> &'static str {
    match v {
        0 => "none",
        1 => "lax",
        2 => "strict",
        256 => "unset",
        _ => "unknown",
    }
}

/// One cookie row as metadata.
#[derive(Serialize, Debug, Clone, Default)]
pub struct Cookie {
    /// `P1/chromium-cookies/Network/Cookies/12`.
    pub key: String,
    pub profile: String,
    pub store: String,
    pub family: &'static str,
    pub browser: &'static str,
    pub rowid: i64,
    /// `host_key` or `host` as stored (leading dot for domain cookies).
    pub domain: Option<String>,
    /// No leading dot: sent only to that exact host.
    pub host_only: Option<bool>,
    /// Firefox `baseDomain`.
    pub base_domain: Option<String>,
    pub name: Option<String>,
    pub path: Option<String>,
    /// Chromium `top_frame_site_key` when not empty.
    pub partition: Option<String>,
    /// Firefox `originAttributes` when not empty.
    pub origin_attributes: Option<String>,
    /// Whether the plain value column is non-empty; the value itself is
    /// never read.
    pub value_present: Option<bool>,
    /// Kind of encryption of `encrypted_value` (v10, v11, v20, dpapi,
    /// other, empty); no bytes.
    pub value_encryption: Option<String>,
    pub created: Option<Time>,
    pub last_access: Option<Time>,
    pub expires: Option<Time>,
    pub last_update: Option<Time>,
    /// Session cookie (no expiry, removed when the browser closes).
    pub session: Option<bool>,
    pub secure: Option<bool>,
    pub http_only: Option<bool>,
    pub same_site: Option<Coded>,
    pub priority: Option<Coded>,
    /// Other allowed columns as projected by the set.
    pub other: BTreeMap<String, Json>,
    /// Per-row notes: time_out_of_range, access_before_creation,
    /// expiry_before_creation, expiry_over_400_days, expiry_unit_guessed.
    pub notes: Vec<&'static str>,
}

/// One cookie store file of one profile.
#[derive(Serialize, Debug, Clone, Default)]
pub struct StoreFile {
    pub store: String,
    pub file: String,
    pub size: u64,
    pub sha256: String,
    pub read_state: &'static str,
    pub view: &'static str,
    pub schema_version: Option<i64>,
    pub table_found: bool,
    pub rows: u64,
    /// Firefox expiry unit used: "s", "ms" or "guessed".
    pub expiry_unit: Option<&'static str>,
    /// Columns of the copy the set does not list (dropped).
    pub unlisted: Vec<String>,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct ProfileCookies {
    pub id: String,
    pub path: String,
    pub browser: &'static str,
    pub stores: Vec<StoreFile>,
    pub cookies: Vec<Cookie>,
    pub findings: Vec<Finding>,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub schema: &'static str,
    /// "ok", "anomalies".
    pub state: &'static str,
    pub set: ColumnSet,
    pub profiles: Vec<ProfileCookies>,
    pub findings: Vec<Finding>,
}

/// Removes a projected field by name, ignoring ASCII case.
pub(super) fn take(m: &mut BTreeMap<String, Json>, name: &str) -> Option<Json> {
    let k = m.keys().find(|k| k.eq_ignore_ascii_case(name))?.clone();
    m.remove(&k)
}

pub(super) fn take_i64(m: &mut BTreeMap<String, Json>, name: &str) -> Option<i64> {
    take(m, name).and_then(|v| v.as_i64())
}

pub(super) fn take_text(m: &mut BTreeMap<String, Json>, name: &str) -> Option<String> {
    take(m, name).and_then(|v| v.as_str().map(str::to_owned))
}

pub(super) fn take_bool(m: &mut BTreeMap<String, Json>, name: &str) -> Option<bool> {
    take(m, name).and_then(|v| match v {
        Json::Bool(b) => Some(b),
        Json::Number(n) => n.as_i64().map(|i| i != 0),
        _ => None,
    })
}

pub(super) fn non_empty(s: Option<String>) -> Option<String> {
    s.filter(|x| !x.is_empty())
}

fn chromium(c: &mut Cookie, m: &mut BTreeMap<String, Json>, version: Option<i64>) {
    let t = |m: &mut BTreeMap<String, Json>, n| {
        take_i64(m, n).map(|v| Time::new(v, "us", EPOCH_CHROMIUM))
    };
    c.domain = take_text(m, "host_key");
    c.name = take_text(m, "name");
    c.path = take_text(m, "path");
    c.partition = non_empty(take_text(m, "top_frame_site_key"));
    c.value_present = take_bool(m, "value");
    c.value_encryption = take_text(m, "encrypted_value");
    c.created = t(m, "creation_utc");
    c.last_access = t(m, "last_access_utc");
    c.expires = t(m, "expires_utc");
    c.last_update = t(m, "last_update_utc");
    let persistent = take_bool(m, "is_persistent");
    let has_expires = take_bool(m, "has_expires");
    c.session = persistent.or(has_expires).map(|p| !p);
    c.secure = take_bool(m, "is_secure");
    c.http_only = take_bool(m, "is_httponly");
    c.same_site = take_i64(m, "samesite").map(|v| Coded {
        raw: v,
        label: chromium_samesite(v),
    });
    c.priority = take_i64(m, "priority").map(|v| Coded {
        raw: v,
        label: chromium_priority(v),
    });
    if version.is_some_and(|v| v >= CHROMIUM_CAP_FROM)
        && c.session == Some(false)
        && let Some(e) = c.expires.as_ref().filter(|e| e.raw != 0)
    {
        let base = [c.created.as_ref(), c.last_update.as_ref()]
            .into_iter()
            .flatten()
            .filter(|x| x.raw != 0)
            .map(|x| x.raw)
            .max();
        if let Some(b) = base
            && e.raw.saturating_sub(b) > CAP_US + DAY_US
        {
            c.notes.push("expiry_over_400_days");
        }
    }
}

/// Unit of a Firefox expiry: from the schema version, or guessed.
fn expiry_unit(version: Option<i64>, raw: i64) -> (&'static str, bool) {
    match version {
        Some(v) if v >= FIREFOX_EXPIRY_MS_FROM => ("ms", false),
        Some(v) if v > 0 => ("s", false),
        _ if raw.unsigned_abs() >= MS_GUESS_FROM.unsigned_abs() => ("ms", true),
        _ => ("s", true),
    }
}

fn firefox(c: &mut Cookie, m: &mut BTreeMap<String, Json>, version: Option<i64>) {
    let t =
        |m: &mut BTreeMap<String, Json>, n| take_i64(m, n).map(|v| Time::new(v, "us", EPOCH_UNIX));
    c.domain = take_text(m, "host");
    c.base_domain = take_text(m, "baseDomain");
    c.name = take_text(m, "name");
    c.path = take_text(m, "path");
    c.origin_attributes = non_empty(take_text(m, "originAttributes"));
    c.value_present = take_bool(m, "value");
    c.created = t(m, "creationTime");
    c.last_access = t(m, "lastAccessed");
    c.last_update = t(m, "updateTime");
    c.expires = take_i64(m, "expiry").map(|v| {
        let (unit, guessed) = expiry_unit(version, v);
        if guessed {
            c.notes.push("expiry_unit_guessed");
        }
        Time::new(v, unit, EPOCH_UNIX)
    });
    c.session = Some(false);
    c.secure = take_bool(m, "isSecure");
    c.http_only = take_bool(m, "isHttpOnly");
    c.same_site = take_i64(m, "sameSite").map(|v| Coded {
        raw: v,
        label: firefox_samesite(v),
    });
}

/// Order checks common to both families.
fn check_times(c: &mut Cookie) {
    let times = [&c.created, &c.last_access, &c.expires, &c.last_update];
    if times
        .iter()
        .any(|t| t.as_ref().is_some_and(Time::out_of_range))
    {
        c.notes.push("time_out_of_range");
    }
    let created = c
        .created
        .as_ref()
        .filter(|t| t.raw != 0)
        .and_then(Time::unix_us);
    let Some(cr) = created else {
        return;
    };
    if let Some(a) = c
        .last_access
        .as_ref()
        .filter(|t| t.raw != 0)
        .and_then(Time::unix_us)
        && a < cr
    {
        c.notes.push("access_before_creation");
    }
    if c.session != Some(true)
        && let Some(e) = c
            .expires
            .as_ref()
            .filter(|t| t.raw != 0)
            .and_then(Time::unix_us)
        && e < cr
    {
        c.notes.push("expiry_before_creation");
    }
}

/// Reads one store file of one profile.
pub(crate) fn read_store(
    pid: &str,
    browser: &'static str,
    store: &Store,
    l: &set::Loaded,
    sf: &mut StoreFile,
    out: &mut Vec<Cookie>,
    f: &mut Vec<Finding>,
) -> Result<()> {
    sf.size = l.report.size;
    sf.sha256 = l.report.sha256.clone();
    sf.read_state = l.report.state;
    let label = format!("{} ({})", sf.file, store.id);
    let Some(db) = open_db(l, &label, f) else {
        return Ok(());
    };
    sf.view = db.view;
    sf.schema_version = if store.family == "firefox" {
        super::user_version(l)
    } else {
        super::profile::meta_versions(&db.pager, db.enc, &db.entries).0
    };
    if let Some(tested) = store.tested_version {
        super::check_version(&label, sf.schema_version, tested, f);
    }
    let Some(t) = sqlite::read_table(&db.pager, db.enc, &db.entries, &store.table) else {
        f.push(Finding::anomaly(
            "table_missing",
            format!("{label}: table {} is missing", store.table),
        ));
        return Ok(());
    };
    sf.table_found = true;
    super::damage(&store.table, &t, f);
    sf.rows = t.rows.len() as u64;
    sf.unlisted = t
        .columns
        .names
        .iter()
        .filter(|n| store.policy(n).is_none())
        .map(|n| n.chars().take(64).collect())
        .collect();
    if !sf.unlisted.is_empty() {
        f.push(Finding::anomaly(
            "column_unlisted",
            format!(
                "{label}: columns outside the set skipped: {}",
                sf.unlisted.join(", ")
            ),
        ));
    }
    let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    for (rowid, r) in t.rows.iter().take(COOKIES_MAX) {
        let mut m = columns::project_row(store, &t, r);
        let mut c = Cookie {
            key: format!("{pid}/{}/{}/{rowid}", store.id, sf.file),
            profile: pid.to_owned(),
            store: store.id.clone(),
            family: store.family,
            browser,
            rowid: *rowid,
            ..Cookie::default()
        };
        if store.family == "firefox" {
            firefox(&mut c, &mut m, sf.schema_version);
        } else {
            chromium(&mut c, &mut m, sf.schema_version);
        }
        c.host_only = c.domain.as_ref().map(|d| !d.starts_with('.'));
        check_times(&mut c);
        for n in &c.notes {
            *counts.entry(n).or_default() += 1;
        }
        c.other = m;
        out.push(c);
    }
    if store.family == "firefox" {
        sf.expiry_unit = Some(match sf.schema_version {
            Some(v) if v >= FIREFOX_EXPIRY_MS_FROM => "ms",
            Some(v) if v > 0 => "s",
            _ => "guessed",
        });
    }
    if t.rows.len() > COOKIES_MAX {
        f.push(Finding::info(
            "rows_truncated",
            format!("{label}: showing {COOKIES_MAX} of {} rows", t.rows.len()),
        ));
    }
    for (code, n) in counts {
        let (anomaly, text) = match code {
            "time_out_of_range" => (true, "time outside the recordable range"),
            "access_before_creation" => (false, "last access before creation"),
            "expiry_before_creation" => (false, "expiry before creation"),
            "expiry_over_400_days" => (false, "expiry more than 400 days after the write"),
            _ => (false, "expiry unit guessed (no schema version)"),
        };
        let text = format!("{label}: {n} rows: {text}");
        f.push(if anomaly {
            Finding::anomaly(code, text)
        } else {
            Finding::info(code, text)
        });
    }
    Ok(())
}

/// Cookie metadata of profile folders, numbered P1, P2, … in the order
/// given, through the built-in allowed-columns set or the one in
/// `set_path`.
pub fn read(set_path: Option<&Path>, dirs: &[PathBuf]) -> Result<Report> {
    let set = columns::set_from(set_path)?;
    let mut findings = Vec::new();
    for id in STORES {
        if !set.stores.iter().any(|s| s.id == id) {
            findings.push(Finding::anomaly(
                "store_not_in_set",
                format!("set {} does not describe store {id}", set.name),
            ));
        }
    }
    let mut profiles = Vec::new();
    let mut seen = HashSet::new();
    for (i, d) in dirs.iter().enumerate() {
        if !std::fs::metadata(d)?.is_dir() {
            return Err(Error::Invalid(format!(
                "WEB [not_folder]: {} is not a profile folder",
                d.display()
            )));
        }
        let mut p = ProfileCookies {
            id: format!("P{}", i + 1),
            path: d.display().to_string(),
            browser: browser_of(d),
            ..ProfileCookies::default()
        };
        if let Ok(c) = d.canonicalize()
            && !seen.insert(c)
        {
            p.findings.push(Finding::anomaly(
                "profile_repeated",
                "the same folder given again".into(),
            ));
        }
        for store in set
            .stores
            .iter()
            .filter(|s| STORES.contains(&s.id.as_str()))
        {
            for file in &store.files {
                let path = file.split('/').fold(d.clone(), |a, c| a.join(c));
                if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                    continue;
                }
                let mut sf = StoreFile {
                    store: store.id.clone(),
                    file: file.clone(),
                    read_state: "unreadable",
                    view: "none",
                    ..StoreFile::default()
                };
                let mut f = Vec::new();
                if let Err(e) = set::load(&path).and_then(|l| {
                    read_store(&p.id, p.browser, store, &l, &mut sf, &mut p.cookies, &mut f)
                }) {
                    f.push(Finding::anomaly(
                        "store_unreadable",
                        format!("{file} ({}): {e}", store.id),
                    ));
                }
                p.findings.extend(f);
                p.stores.push(sf);
            }
        }
        if p.stores.is_empty() {
            p.findings.push(Finding::info(
                "no_cookie_store",
                "no cookie database (Network/Cookies, Cookies, cookies.sqlite)".into(),
            ));
        }
        profiles.push(p);
    }
    let anomalies = findings.iter().any(|f| f.kind == "anomaly")
        || profiles
            .iter()
            .any(|p| p.findings.iter().any(|f| f.kind == "anomaly"));
    Ok(Report {
        schema: SCHEMA,
        state: if anomalies { "anomalies" } else { "ok" },
        set,
        profiles,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::sample::dir;
    use crate::sqlite::Value;
    use crate::sqlite::synth::Db;
    use crate::web::columns::tests::{CANARIES, COOKIES, canary_profiles};
    use crate::web::profile::tests::{META, folder, meta};

    /// 2024-12-30T02:40:00Z in both epochs.
    const CR_T: i64 = 13_380_000_000_000_000;
    const FX_T: i64 = 1_735_526_400_000_000;
    const UTC: &str = "2024-12-30T02:40:00.0000000Z";

    const MOZ15: &str = "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0, sameSite INTEGER DEFAULT 0, schemeMap INTEGER DEFAULT 0, isPartitionedAttributeSet INTEGER DEFAULT 0)";
    const MOZ17: &str = "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0, sameSite INTEGER DEFAULT 0, schemeMap INTEGER DEFAULT 0, isPartitionedAttributeSet INTEGER DEFAULT 0, updateTime INTEGER)";

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn i(v: i64) -> Value {
        Value::Int(v)
    }

    /// Chromium row: (host, name, creation, access, expires, persistent,
    /// update).
    fn cr_row(host: &str, name: &str, times: [i64; 4], persistent: i64) -> Vec<Value> {
        let [c, a, e, u] = times;
        vec![
            i(c),
            t(host),
            t(""),
            t(name),
            t(CANARIES[0]),
            Value::Blob(b"v20 KANAREK".to_vec()),
            t("/"),
            i(e),
            i(1),
            i(1),
            i(a),
            i(persistent),
            i(persistent),
            i(1),
            i(1),
            i(2),
            i(443),
            i(u),
            i(0),
            i(0),
            t(CANARIES[0]),
        ]
    }

    fn chrome_db(rows: Vec<(i64, Vec<Value>)>) -> Db {
        let mut c = Db::new(4096);
        c.table("meta", META, meta(24));
        c.table("cookies", COOKIES, rows);
        c
    }

    /// Firefox row in a schema with updateTime (17) or without (15).
    fn fx_row(expiry: i64, with_update: bool) -> Vec<Value> {
        let mut r = vec![
            Value::Null,
            t("^partitionKey=%28https%2Clab.example%29"),
            t("sid"),
            t(CANARIES[5]),
            t("lab.example"),
            t("/app"),
            i(expiry),
            i(FX_T + 60_000_000),
            i(FX_T),
            i(1),
            i(0),
            i(0),
            i(2),
        ];
        r.extend([i(2), i(0)]);
        if with_update {
            r.push(i(FX_T));
        }
        r
    }

    fn fx_db(version: u32, expiry: i64) -> Db {
        let mut m = Db::new(4096);
        m.user_version = version;
        let (sql, upd) = if version >= 16 {
            (MOZ17, true)
        } else {
            (MOZ15, false)
        };
        m.table("moz_cookies", sql, vec![(1, fx_row(expiry, upd))]);
        m
    }

    fn chrome_profile(d: &crate::evtx::sample::Dir, name: &str, db: &Db) -> PathBuf {
        let p = folder(
            d,
            &format!("Users/lab/AppData/Local/Google/Chrome/User Data/{name}"),
        );
        std::fs::create_dir_all(p.join("Network")).unwrap();
        std::fs::write(p.join("Network/Cookies"), db.bytes()).unwrap();
        p
    }

    fn fx_profile(d: &crate::evtx::sample::Dir, name: &str, db: &Db) -> PathBuf {
        let p = folder(
            d,
            &format!("Users/lab/AppData/Roaming/Mozilla/Firefox/Profiles/{name}"),
        );
        std::fs::write(p.join("cookies.sqlite"), db.bytes()).unwrap();
        p
    }

    #[test]
    fn both_epochs_give_the_same_utc() {
        assert_eq!(chromium_utc(CR_T).as_deref(), Some(UTC));
        assert_eq!(prtime_utc(FX_T).as_deref(), Some(UTC));
        let d = dir("web-cookies-epochs");
        let day = 86_400_000_000;
        let c = chrome_profile(
            &d,
            "Default",
            &chrome_db(vec![(
                7,
                cr_row(
                    ".lab.example",
                    "sid",
                    [CR_T, CR_T + 60_000_000, CR_T + day, 0],
                    1,
                ),
            )]),
        );
        let f17 = fx_profile(&d, "a.v17", &fx_db(17, (FX_T + day) / 1_000));
        let f15 = fx_profile(&d, "b.v15", &fx_db(15, (FX_T + day) / 1_000_000));
        let r = read(None, &[c, f17, f15]).unwrap();
        // Only the synthetic future column of the Chromium fixture is odd.
        assert_eq!(r.state, "anomalies");
        let odd: Vec<_> = r
            .profiles
            .iter()
            .flat_map(|p| &p.findings)
            .filter(|f| f.kind == "anomaly")
            .map(|f| f.code)
            .collect();
        assert_eq!(odd, ["column_unlisted"]);
        let exp = prtime_utc(FX_T + day);
        let acc = prtime_utc(FX_T + 60_000_000);
        for p in &r.profiles {
            assert_eq!(p.cookies.len(), 1, "{}", p.id);
            let k = &p.cookies[0];
            assert_eq!(
                k.created.as_ref().unwrap().utc.as_deref(),
                Some(UTC),
                "{}",
                p.id
            );
            assert_eq!(k.last_access.as_ref().unwrap().utc, acc, "{}", p.id);
            assert_eq!(k.expires.as_ref().unwrap().utc, exp, "{}", p.id);
            assert_eq!(k.name.as_deref(), Some("sid"));
            assert!(k.notes.is_empty(), "{}: {:?}", p.id, k.notes);
        }
        let (c, f17, f15) = (&r.profiles[0], &r.profiles[1], &r.profiles[2]);
        let k = &c.cookies[0];
        assert_eq!(k.key, "P1/chromium-cookies/Network/Cookies/7");
        assert_eq!((k.family, k.browser), ("chromium", "chrome"));
        assert_eq!(k.domain.as_deref(), Some(".lab.example"));
        assert_eq!(k.host_only, Some(false));
        assert_eq!(k.path.as_deref(), Some("/"));
        assert_eq!(k.created.as_ref().unwrap().epoch, EPOCH_CHROMIUM);
        assert_eq!(k.expires.as_ref().unwrap().unit, "us");
        assert_eq!(k.session, Some(false));
        assert_eq!((k.secure, k.http_only), (Some(true), Some(true)));
        assert_eq!(k.same_site.as_ref().unwrap().label, "lax");
        assert_eq!(k.priority.as_ref().unwrap().label, "medium");
        assert_eq!(k.value_present, Some(true));
        assert_eq!(k.value_encryption.as_deref(), Some("v20"));
        assert_eq!(k.last_update.as_ref().unwrap().utc, None);
        assert_eq!(k.other.get("source_port"), Some(&Json::from(443)));
        assert!(!k.other.contains_key("future_secret"));
        assert!(c.findings.iter().any(|f| f.code == "column_unlisted"));
        let k = &f17.cookies[0];
        assert_eq!(k.key, "P2/firefox-cookies/cookies.sqlite/1");
        assert_eq!((k.family, k.browser), ("firefox", "firefox"));
        assert_eq!(k.domain.as_deref(), Some("lab.example"));
        assert_eq!(k.host_only, Some(true));
        assert_eq!(k.path.as_deref(), Some("/app"));
        assert_eq!(k.expires.as_ref().unwrap().unit, "ms");
        assert_eq!(k.created.as_ref().unwrap().epoch, EPOCH_UNIX);
        assert_eq!(k.last_update.as_ref().unwrap().utc.as_deref(), Some(UTC));
        assert_eq!(k.same_site.as_ref().unwrap().label, "strict");
        assert_eq!(k.session, Some(false));
        assert!(
            k.origin_attributes
                .as_deref()
                .unwrap()
                .contains("partitionKey")
        );
        assert_eq!(f17.stores[0].expiry_unit, Some("ms"));
        assert_eq!(f15.cookies[0].expires.as_ref().unwrap().unit, "s");
        assert_eq!(f15.stores[0].expiry_unit, Some("s"));
        assert_eq!(f15.cookies[0].last_update, None);
    }

    #[test]
    fn session_and_order_notes() {
        let d = dir("web-cookies-notes");
        let year = 365 * 86_400_000_000;
        let c = chrome_profile(
            &d,
            "Default",
            &chrome_db(vec![
                (1, cr_row("lab.example", "sesja", [CR_T, CR_T, 0, 0], 0)),
                (
                    2,
                    cr_row("lab.example", "backward", [CR_T, CR_T - 1, CR_T - 1, 0], 1),
                ),
                (
                    3,
                    cr_row("lab.example", "dluga", [CR_T, CR_T, CR_T + 2 * year, 0], 1),
                ),
                (
                    4,
                    cr_row("lab.example", "zakres", [CR_T, i64::MAX, CR_T + 1, 0], 1),
                ),
            ]),
        );
        let r = read(None, &[c]).unwrap();
        let p = &r.profiles[0];
        let by = |n: &str| {
            p.cookies
                .iter()
                .find(|k| k.name.as_deref() == Some(n))
                .unwrap()
        };
        let s = by("sesja");
        assert_eq!(s.session, Some(true));
        assert_eq!(s.expires.as_ref().unwrap().utc, None);
        assert!(s.notes.is_empty(), "{:?}", s.notes);
        assert_eq!(s.host_only, Some(true));
        assert_eq!(
            by("backward").notes,
            ["access_before_creation", "expiry_before_creation"]
        );
        assert_eq!(by("dluga").notes, ["expiry_over_400_days"]);
        assert_eq!(by("zakres").notes, ["time_out_of_range"]);
        assert_eq!(r.state, "anomalies");
        for code in [
            "time_out_of_range",
            "access_before_creation",
            "expiry_over_400_days",
        ] {
            assert!(p.findings.iter().any(|f| f.code == code), "{code}");
        }
        assert_eq!(
            p.findings
                .iter()
                .find(|f| f.code == "access_before_creation")
                .unwrap()
                .kind,
            "info"
        );
    }

    #[test]
    fn firefox_without_version_guesses_expiry_unit() {
        let d = dir("web-cookies-guess");
        let day = 86_400_000_000;
        let ms = fx_profile(&d, "a.ms", &fx_db(0, (FX_T + day) / 1_000));
        let s = fx_profile(&d, "b.s", &fx_db(0, (FX_T + day) / 1_000_000));
        let r = read(None, &[ms, s]).unwrap();
        assert_eq!(r.state, "anomalies");
        for p in &r.profiles {
            let k = &p.cookies[0];
            assert_eq!(
                k.expires.as_ref().unwrap().utc,
                prtime_utc(FX_T + day),
                "{}",
                p.id
            );
            assert_eq!(k.notes, ["expiry_unit_guessed"]);
            assert_eq!(p.stores[0].expiry_unit, Some("guessed"));
            assert!(
                p.findings
                    .iter()
                    .any(|f| f.code == "schema_version_missing")
            );
            assert!(p.findings.iter().any(|f| f.code == "expiry_unit_guessed"));
        }
        assert_eq!(
            r.profiles[0].cookies[0].expires.as_ref().unwrap().unit,
            "ms"
        );
        assert_eq!(r.profiles[1].cookies[0].expires.as_ref().unwrap().unit, "s");
    }

    #[test]
    fn no_secret_reaches_the_result() {
        let (d, chrome, fox) = canary_profiles("web-cookies-canary");
        let r = read(None, &[chrome, fox]).unwrap();
        let json = serde_json::to_string(&r).unwrap();
        for c in CANARIES {
            assert!(!json.contains(c), "{c}");
        }
        assert!(!json.contains("KANAREK"));
        let p = &r.profiles[0];
        assert_eq!(p.cookies.len(), 3);
        let enc: Vec<_> = p
            .cookies
            .iter()
            .map(|k| k.value_encryption.as_deref())
            .collect();
        assert_eq!(enc, [Some("empty"), Some("v10"), Some("dpapi")]);
        let plain: Vec<_> = p.cookies.iter().map(|k| k.value_present).collect();
        assert_eq!(plain, [Some(true), Some(false), Some(false)]);
        assert_eq!(r.profiles[1].cookies[0].value_present, Some(true));
        // A set may hide metadata, never unlock a value.
        let set = d.0.join("zestaw.json");
        let mut v: Json =
            serde_json::from_str(include_str!("../../rules/web/difiro-web-kolumny.json")).unwrap();
        v["stores"][0]["columns"]["name"] = Json::from("drop");
        std::fs::write(&set, v.to_string()).unwrap();
        let r = read(
            Some(&set),
            &[d.0.join("Users/lab/AppData/Local/Google/Chrome/User Data/Default")],
        )
        .unwrap();
        assert!(r.profiles[0].cookies.iter().all(|k| k.name.is_none()));
        assert_eq!(r.set.origin, "file");
        v["stores"][0]["columns"]["value"] = Json::from("keep");
        std::fs::write(&set, v.to_string()).unwrap();
        let e = read(Some(&set), std::slice::from_ref(&d.0)).unwrap_err();
        assert!(e.to_string().contains("columns_invalid"), "{e}");
    }

    #[test]
    fn missing_stores_and_bad_input() {
        let d = dir("web-cookies-bad");
        let empty = folder(&d, "pusty");
        let r = read(None, &[empty.clone(), empty.clone()]).unwrap();
        assert_eq!(r.state, "anomalies");
        assert!(
            r.profiles[0]
                .findings
                .iter()
                .any(|f| f.code == "no_cookie_store")
        );
        assert!(
            r.profiles[1]
                .findings
                .iter()
                .any(|f| f.code == "profile_repeated")
        );
        let file = d.0.join("plik");
        std::fs::write(&file, b"x").unwrap();
        assert!(read(None, &[file]).is_err());
        assert!(read(None, &[d.0.join("none")]).is_err());
        // Not SQLite, and a database without the table.
        let bad = folder(&d, "zly");
        std::fs::write(bad.join("cookies.sqlite"), b"to nie jest baza").unwrap();
        let mut c = Db::new(4096);
        c.table("meta", META, meta(25));
        std::fs::create_dir_all(bad.join("Network")).unwrap();
        std::fs::write(bad.join("Network/Cookies"), c.bytes()).unwrap();
        let r = read(None, &[bad]).unwrap();
        let codes: Vec<_> = r.profiles[0].findings.iter().map(|f| f.code).collect();
        assert!(codes.contains(&"table_missing"), "{codes:?}");
        assert!(codes.contains(&"schema_newer"), "{codes:?}");
        assert!(
            codes.contains(&"db_rejected") || codes.contains(&"store_unreadable"),
            "{codes:?}"
        );
        // A custom set without cookie stores.
        let set = d.0.join("zestaw.json");
        let mut v: Json =
            serde_json::from_str(include_str!("../../rules/web/difiro-web-kolumny.json")).unwrap();
        let stores = v["stores"].as_array_mut().unwrap();
        stores.retain(|s| !s["id"].as_str().unwrap().ends_with("-cookies"));
        std::fs::write(&set, v.to_string()).unwrap();
        let r = read(Some(&set), &[empty]).unwrap();
        assert_eq!(r.findings.len(), 2);
        assert!(r.findings.iter().all(|f| f.code == "store_not_in_set"));
    }
}
