//! WEB-10. Metadata of saved logins of Chromium and Firefox profiles in the
//! mode "metadata without secrets" (user decision 2026-12-18).
//!
//! Every row of `Login Data` and every entry of `logins.json` is first
//! projected through the WEB-08 allowed-columns set
//! ([`super::columns::project_row`], [`super::columns::project_json`]); the
//! typed record is built only from that projection. A password is never
//! read: Chromium `password_value` gives only the kind of encryption from a
//! fixed list, Firefox `encryptedPassword` only whether it is present. A
//! user name is only a presence flag:
//! - Chromium `username_value` is stored in plain text, so the flag says
//!   whether the name is non-empty.
//! - Firefox `encryptedUsername` is encrypted (an empty name still has a
//!   ciphertext), so the record gives only whether the encrypted field is
//!   present and leaves `username_present` empty.
//!
//! Password notes (`password_notes`) are counted per login; their values
//! are dropped by the set.
//!
//! Times keep the raw value, its unit and epoch next to the UTC text.
//! Units come from the pinned sources named in the set:
//! - Chromium `logins` (login_database.cc, schema 43): `date_created`,
//!   `date_last_used`, `date_password_modified`, `date_received`,
//!   `date_last_filled` in microseconds since 1601-01-01 (base::Time
//!   bound by the sql layer); 0 when unset.
//! - Firefox `logins.json` (storage-json.sys.mjs, LoginStore data version
//!   3): `timeCreated`, `timeLastUsed`, `timePasswordChanged`,
//!   `timeLastBreachAlertDismissed` in milliseconds since 1970-01-01
//!   (`Date.now()`). A removed login that was synced stays as an entry with
//!   `deleted` true and only its guid and sync fields.
use super::columns::{self, ColumnSet, Store};
use super::cookies::{Coded, Time, non_empty, take, take_bool, take_i64, take_text};
use super::{EPOCH_CHROMIUM, EPOCH_UNIX, browser_of, open_db};
use crate::evtx::Finding;
use crate::sqlite::{self, set};
use crate::{Error, Result};
use serde::Serialize;
use serde_json::Value as Json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "difiro.web-logins/1";

/// Stores of the set read by WEB-10.
pub const STORES: [&str; 3] = [
    "chromium-logins",
    "chromium-password-notes",
    "firefox-logins",
];

/// Records per store file; more are counted and reported.
pub const LOGINS_MAX: usize = 100_000;

/// LoginStore data version checked (kDataVersion in LoginStore.sys.mjs).
pub const FIREFOX_LOGINS_TESTED: i64 = 3;

/// Chromium file of the account store (logins kept for a signed-in Google
/// account, separate from the profile store `Login Data`).
pub const ACCOUNT_FILE: &str = "Login Data For Account";

/// Unlisted JSON keys named per file.
const UNLISTED_MAX: usize = 64;

/// Chromium `scheme` (PasswordForm::Scheme).
fn chromium_scheme(v: i64) -> &'static str {
    match v {
        0 => "html",
        1 => "basic",
        2 => "digest",
        3 => "other",
        4 => "username_only",
        _ => "unknown",
    }
}

/// Chromium `password_type` (PasswordForm::Type).
fn chromium_type(v: i64) -> &'static str {
    match v {
        0 => "form_submission",
        1 => "generated",
        2 => "api",
        3 => "manually_added",
        4 => "imported",
        5 => "received_via_sharing",
        6 => "imported_via_credential_exchange",
        7 => "change_submission",
        _ => "unknown",
    }
}

/// Firefox `encType` (nsILoginManagerCrypto).
fn firefox_enc(v: i64) -> &'static str {
    match v {
        0 => "base64",
        1 => "sdr",
        _ => "unknown",
    }
}

/// One saved login as metadata.
#[derive(Serialize, Debug, Clone, Default)]
pub struct Login {
    /// `P1/chromium-logins/Login Data/3` or `P2/firefox-logins/logins.json/0`.
    pub key: String,
    pub profile: String,
    pub store: String,
    pub family: &'static str,
    pub browser: &'static str,
    /// Chromium row id (also `parent_id` of its notes); Firefox `id`.
    pub id: Option<i64>,
    /// Firefox `guid`.
    pub guid: Option<String>,
    /// From `Login Data For Account`.
    pub account_store: bool,
    /// `origin_url` or `hostname`, secret parameters masked.
    pub origin: Option<String>,
    /// `action_url` or `formSubmitURL`, secret parameters masked.
    pub action: Option<String>,
    /// `signon_realm` (masked) or `httpRealm`.
    pub realm: Option<String>,
    pub federation: Option<String>,
    /// Names of the form fields, not their values.
    pub username_field: Option<String>,
    pub password_field: Option<String>,
    /// Chromium: the stored user name is non-empty. Firefox: not known
    /// without decryption, left empty.
    pub username_present: Option<bool>,
    /// Firefox: the encrypted user name field is present.
    pub username_encrypted: Option<bool>,
    /// Chromium: v10, v11, v20, dpapi, other or empty from the first bytes.
    /// Firefox: sdr, base64, unknown (encType) or empty. No bytes.
    pub password_encryption: Option<String>,
    /// Chromium `blacklisted_by_user`: the user chose "never save" here.
    pub never_save: Option<bool>,
    pub scheme: Option<Coded>,
    pub password_type: Option<Coded>,
    /// Firefox `encType`.
    pub enc_type: Option<Coded>,
    /// `times_used` or `timesUsed`.
    pub times_used: Option<i64>,
    pub created: Option<Time>,
    pub last_used: Option<Time>,
    pub password_modified: Option<Time>,
    /// Chromium `date_last_filled`.
    pub last_filled: Option<Time>,
    /// Chromium `date_received` (password shared by another user).
    pub received: Option<Time>,
    /// Firefox `timeLastBreachAlertDismissed`.
    pub breach_alert_dismissed: Option<Time>,
    /// Firefox removal mark of a synced login.
    pub deleted: Option<bool>,
    /// Chromium password notes of this login (values never read); `None`
    /// when the notes table was not read.
    pub note_count: Option<u64>,
    /// Other allowed columns as projected by the set.
    pub other: BTreeMap<String, Json>,
    /// Per-row notes: time_out_of_range, last_used_before_creation,
    /// modified_before_creation, obsolete_base64, deleted_entry.
    pub notes: Vec<&'static str>,
}

/// One login store file of one profile.
#[derive(Serialize, Debug, Clone, Default)]
pub struct StoreFile {
    pub store: String,
    pub file: String,
    pub account_store: bool,
    pub size: u64,
    pub sha256: String,
    /// WEB-02 state of an SQLite copy; "ok", "invalid" or "too_large" for
    /// JSON.
    pub read_state: &'static str,
    pub view: &'static str,
    /// Chromium meta version; Firefox LoginStore data `version`.
    pub schema_version: Option<i64>,
    pub table_found: bool,
    pub rows: u64,
    pub notes_table_found: bool,
    pub notes_rows: u64,
    /// Columns or keys of the copy the set does not list (dropped).
    pub unlisted: Vec<String>,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct ProfileLogins {
    pub id: String,
    pub path: String,
    pub browser: &'static str,
    pub stores: Vec<StoreFile>,
    pub logins: Vec<Login>,
    pub findings: Vec<Finding>,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub schema: &'static str,
    /// "ok", "anomalies".
    pub state: &'static str,
    pub set: ColumnSet,
    pub profiles: Vec<ProfileLogins>,
    pub findings: Vec<Finding>,
}

fn chromium(l: &mut Login, m: &mut BTreeMap<String, Json>) {
    let t = |m: &mut BTreeMap<String, Json>, n| {
        take_i64(m, n).map(|v| Time::new(v, "us", EPOCH_CHROMIUM))
    };
    // The row id is the record id; the projected alias column is empty.
    take(m, "id");
    l.origin = take_text(m, "origin_url");
    l.action = non_empty(take_text(m, "action_url"));
    l.realm = take_text(m, "signon_realm");
    l.federation = non_empty(take_text(m, "federation_url"));
    l.username_field = non_empty(take_text(m, "username_element"));
    l.password_field = non_empty(take_text(m, "password_element"));
    l.username_present = take_bool(m, "username_value");
    l.password_encryption = take_text(m, "password_value");
    l.never_save = take_bool(m, "blacklisted_by_user");
    l.scheme = take_i64(m, "scheme").map(|v| Coded {
        raw: v,
        label: chromium_scheme(v),
    });
    l.password_type = take_i64(m, "password_type").map(|v| Coded {
        raw: v,
        label: chromium_type(v),
    });
    l.times_used = take_i64(m, "times_used");
    l.created = t(m, "date_created");
    l.last_used = t(m, "date_last_used");
    l.password_modified = t(m, "date_password_modified");
    l.last_filled = t(m, "date_last_filled");
    l.received = t(m, "date_received");
}

fn firefox(l: &mut Login, m: &mut BTreeMap<String, Json>) {
    let t =
        |m: &mut BTreeMap<String, Json>, n| take_i64(m, n).map(|v| Time::new(v, "ms", EPOCH_UNIX));
    l.id = take_i64(m, "id");
    l.guid = take_text(m, "guid");
    l.origin = take_text(m, "hostname");
    l.action = non_empty(take_text(m, "formSubmitURL"));
    l.realm = take_text(m, "httpRealm");
    l.username_field = non_empty(take_text(m, "usernameField"));
    l.password_field = non_empty(take_text(m, "passwordField"));
    l.username_encrypted = take_bool(m, "encryptedUsername");
    l.enc_type = take_i64(m, "encType").map(|v| Coded {
        raw: v,
        label: firefox_enc(v),
    });
    let password = take_bool(m, "encryptedPassword");
    l.password_encryption = password.map(|p| {
        if p {
            l.enc_type.as_ref().map_or("unknown", |c| c.label)
        } else {
            "empty"
        }
        .to_owned()
    });
    if l.enc_type.as_ref().is_some_and(|c| c.raw == 0) {
        l.notes.push("obsolete_base64");
    }
    l.times_used = take_i64(m, "timesUsed");
    l.created = t(m, "timeCreated");
    l.last_used = t(m, "timeLastUsed");
    l.password_modified = t(m, "timePasswordChanged");
    l.breach_alert_dismissed = t(m, "timeLastBreachAlertDismissed");
    l.deleted = take_bool(m, "deleted");
    if l.deleted == Some(true) {
        l.notes.push("deleted_entry");
    }
}

/// Order checks common to both families.
fn check_times(l: &mut Login) {
    let times = [
        &l.created,
        &l.last_used,
        &l.password_modified,
        &l.last_filled,
        &l.received,
        &l.breach_alert_dismissed,
    ];
    if times
        .iter()
        .any(|t| t.as_ref().is_some_and(Time::out_of_range))
    {
        l.notes.push("time_out_of_range");
    }
    let set = |t: &Option<Time>| t.as_ref().filter(|t| t.raw != 0).and_then(Time::unix_us);
    let Some(cr) = set(&l.created) else {
        return;
    };
    if set(&l.last_used).is_some_and(|u| u < cr) {
        l.notes.push("last_used_before_creation");
    }
    if set(&l.password_modified).is_some_and(|u| u < cr) {
        l.notes.push("modified_before_creation");
    }
}

/// Turns the per-row note counts of one file into findings.
fn note_findings(label: &str, counts: BTreeMap<&'static str, u64>, f: &mut Vec<Finding>) {
    for (code, n) in counts {
        let (anomaly, text) = match code {
            "time_out_of_range" => (true, "time outside the recordable range"),
            "last_used_before_creation" => (false, "last use before creation"),
            "modified_before_creation" => (false, "password change before creation"),
            "obsolete_base64" => (
                false,
                "obsolete base64 encoding (encType 0); password not read",
            ),
            _ => (false, "entry deleted (sync trace)"),
        };
        let text = format!("{label}: {n} entries: {text}");
        f.push(if anomaly {
            Finding::anomaly(code, text)
        } else {
            Finding::info(code, text)
        });
    }
}

fn finish(l: &mut Login, counts: &mut BTreeMap<&'static str, u64>) {
    check_times(l);
    for n in &l.notes {
        *counts.entry(n).or_default() += 1;
    }
}

/// Reads one Chromium `Login Data` file with its password notes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn read_chromium(
    pid: &str,
    browser: &'static str,
    store: &Store,
    notes: Option<&Store>,
    l: &set::Loaded,
    sf: &mut StoreFile,
    out: &mut Vec<Login>,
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
    sf.schema_version = super::profile::meta_versions(&db.pager, db.enc, &db.entries).0;
    if let Some(tested) = store.tested_version {
        super::check_version(&label, sf.schema_version, tested, f);
    }
    let mut per_login: Option<BTreeMap<i64, u64>> = None;
    if let Some(ns) = notes.filter(|ns| ns.files.contains(&sf.file)) {
        match sqlite::read_table(&db.pager, db.enc, &db.entries, &ns.table) {
            Some(nt) => {
                sf.notes_table_found = true;
                super::damage(&ns.table, &nt, f);
                sf.notes_rows = nt.rows.len() as u64;
                let mut c = BTreeMap::new();
                for (_, r) in &nt.rows {
                    let mut m = columns::project_row(ns, &nt, r);
                    if let Some(p) = take_i64(&mut m, "parent_id") {
                        *c.entry(p).or_default() += 1;
                    }
                }
                per_login = Some(c);
            }
            None => f.push(Finding::info(
                "notes_table_missing",
                format!("{label}: table {} is missing (older schema)", ns.table),
            )),
        }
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
    let mut counts = BTreeMap::new();
    let mut ids = HashSet::new();
    for (rowid, r) in t.rows.iter().take(LOGINS_MAX) {
        let mut m = columns::project_row(store, &t, r);
        let mut x = Login {
            key: format!("{pid}/{}/{}/{rowid}", store.id, sf.file),
            profile: pid.to_owned(),
            store: store.id.clone(),
            family: store.family,
            browser,
            id: Some(*rowid),
            account_store: sf.account_store,
            ..Login::default()
        };
        chromium(&mut x, &mut m);
        x.note_count = per_login
            .as_ref()
            .map(|c| c.get(rowid).copied().unwrap_or(0));
        ids.insert(*rowid);
        finish(&mut x, &mut counts);
        x.other = m;
        out.push(x);
    }
    if t.rows.len() > LOGINS_MAX {
        f.push(Finding::info(
            "rows_truncated",
            format!("{label}: showing {LOGINS_MAX} of {} rows", t.rows.len()),
        ));
    }
    if t.rows.len() <= LOGINS_MAX
        && let Some(c) = &per_login
    {
        let orphans: u64 = c
            .iter()
            .filter(|(p, _)| !ids.contains(*p))
            .map(|(_, n)| n)
            .sum();
        if orphans > 0 {
            f.push(Finding::info(
                "note_orphan",
                format!("{label}: {orphans} notes without a saved login"),
            ));
        }
    }
    note_findings(&label, counts, f);
    Ok(())
}

/// Reads one Firefox `logins.json` file.
fn read_json(
    pid: &str,
    browser: &'static str,
    store: &Store,
    path: &Path,
    sf: &mut StoreFile,
    out: &mut Vec<Login>,
    f: &mut Vec<Finding>,
) -> Result<()> {
    let label = format!("{} ({})", sf.file, store.id);
    let meta = std::fs::metadata(path)?;
    sf.size = meta.len();
    sf.view = "json";
    if meta.len() > columns::JSON_BYTES_MAX {
        sf.read_state = "too_large";
        f.push(Finding::anomaly(
            "json_too_large",
            format!(
                "{label}: {} B, limit {} B",
                meta.len(),
                columns::JSON_BYTES_MAX
            ),
        ));
        return Ok(());
    }
    let bytes = crate::steady::read(path, columns::JSON_BYTES_MAX, "WEB")?;
    read_json_bytes(pid, browser, store, &bytes, sf, out, f)
}

/// Reads the bytes of one Firefox `logins.json`.
pub(crate) fn read_json_bytes(
    pid: &str,
    browser: &'static str,
    store: &Store,
    bytes: &[u8],
    sf: &mut StoreFile,
    out: &mut Vec<Login>,
    f: &mut Vec<Finding>,
) -> Result<()> {
    let label = format!("{} ({})", sf.file, store.id);
    sf.view = "json";
    sf.size = bytes.len() as u64;
    sf.sha256 = format!("{:x}", Sha256::digest(bytes));
    let parsed: std::result::Result<Json, _> = serde_json::from_slice(bytes);
    let Ok(Json::Object(top)) = parsed else {
        sf.read_state = "invalid";
        f.push(Finding::anomaly(
            "json_invalid",
            format!("{label}: not a JSON object"),
        ));
        return Ok(());
    };
    sf.read_state = "ok";
    sf.schema_version = top.get("version").and_then(Json::as_i64);
    super::check_version(&label, sf.schema_version, FIREFOX_LOGINS_TESTED, f);
    let Some(Json::Array(list)) = top.get(&store.table) else {
        f.push(Finding::anomaly(
            "table_missing",
            format!("{label}: array {} is missing", store.table),
        ));
        return Ok(());
    };
    sf.table_found = true;
    sf.rows = list.len() as u64;
    let mut counts = BTreeMap::new();
    let mut odd = 0u64;
    for (i, e) in list.iter().enumerate().take(LOGINS_MAX) {
        let Json::Object(o) = e else {
            odd += 1;
            continue;
        };
        for k in o.keys().filter(|k| store.policy(k).is_none()) {
            let short: String = k.chars().take(64).collect();
            if !sf.unlisted.contains(&short) && sf.unlisted.len() < UNLISTED_MAX {
                sf.unlisted.push(short);
            }
        }
        let mut m = columns::project_json(store, o);
        let mut x = Login {
            key: format!("{pid}/{}/{}/{i}", store.id, sf.file),
            profile: pid.to_owned(),
            store: store.id.clone(),
            family: store.family,
            browser,
            ..Login::default()
        };
        firefox(&mut x, &mut m);
        finish(&mut x, &mut counts);
        x.other = m;
        out.push(x);
    }
    if !sf.unlisted.is_empty() {
        f.push(Finding::anomaly(
            "column_unlisted",
            format!(
                "{label}: fields outside the set skipped: {}",
                sf.unlisted.join(", ")
            ),
        ));
    }
    if odd > 0 {
        f.push(Finding::anomaly(
            "json_entry_invalid",
            format!("{label}: {odd} entries in {} are not objects", store.table),
        ));
    }
    if list.len() > LOGINS_MAX {
        f.push(Finding::info(
            "rows_truncated",
            format!("{label}: showing {LOGINS_MAX} of {} entries", list.len()),
        ));
    }
    note_findings(&label, counts, f);
    Ok(())
}

/// Saved-login metadata of profile folders, numbered P1, P2, … in the
/// order given, through the built-in allowed-columns set or the one in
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
    let notes = set.stores.iter().find(|s| s.id == STORES[1]);
    let mut profiles = Vec::new();
    let mut seen = HashSet::new();
    for (i, d) in dirs.iter().enumerate() {
        if !std::fs::metadata(d)?.is_dir() {
            return Err(Error::Invalid(format!(
                "WEB [not_folder]: {} is not a profile folder",
                d.display()
            )));
        }
        let mut p = ProfileLogins {
            id: format!("P{}", i + 1),
            path: d.display().to_string(),
            browser: browser_of(d),
            ..ProfileLogins::default()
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
            .filter(|s| s.id == STORES[0] || s.id == STORES[2])
        {
            for file in &store.files {
                let path = file.split('/').fold(d.clone(), |a, c| a.join(c));
                if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                    continue;
                }
                let mut sf = StoreFile {
                    store: store.id.clone(),
                    file: file.clone(),
                    account_store: file == ACCOUNT_FILE,
                    read_state: "unreadable",
                    view: "none",
                    ..StoreFile::default()
                };
                let mut f = Vec::new();
                let r = if store.format == "json" {
                    read_json(
                        &p.id,
                        p.browser,
                        store,
                        &path,
                        &mut sf,
                        &mut p.logins,
                        &mut f,
                    )
                } else {
                    set::load(&path).and_then(|l| {
                        read_chromium(
                            &p.id,
                            p.browser,
                            store,
                            notes,
                            &l,
                            &mut sf,
                            &mut p.logins,
                            &mut f,
                        )
                    })
                };
                if let Err(e) = r {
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
                "no_login_store",
                "no login store (Login Data, Login Data For Account, logins.json)".into(),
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
    use crate::evtx::sample::{Dir, dir};
    use crate::sqlite::Value;
    use crate::sqlite::synth::Db;
    use crate::web::chromium_utc;
    use crate::web::columns::tests::{CANARIES, LOGINS, NOTES, canary_profiles};
    use crate::web::profile::tests::{META, folder, meta};

    /// 2024-12-30T02:40:00Z: Chromium µs since 1601, Firefox ms since 1970.
    const CR_T: i64 = 13_380_000_000_000_000;
    const FX_T: i64 = 1_735_526_400_000;
    const UTC: &str = "2024-12-30T02:40:00.0000000Z";
    const MIN_US: i64 = 60_000_000;

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn i(v: i64) -> Value {
        Value::Int(v)
    }

    /// Chromium `logins` row: times (created, last used, modified).
    fn cr_row(origin: &str, times: [i64; 3], username: Value, password: Value) -> Vec<Value> {
        let [c, u, m] = times;
        vec![
            t(origin),
            t("https://konto.lab.example/post"),
            t("user"),
            username,
            t("pass"),
            password,
            t(""),
            t("https://konto.lab.example/"),
            i(c),
            i(0),
            i(0),
            i(3),
            i(5),
            Value::Null,
            t(""),
            t(""),
            t(""),
            i(0),
            i(0),
            Value::Null,
            Value::Null,
            i(u),
            Value::Null,
            i(m),
            Value::Null,
            Value::Null,
            i(0),
            i(0),
            Value::Null,
            Value::Null,
            i(c.saturating_add(MIN_US)),
            i(0),
        ]
    }

    /// Login Data with the given rows and notes (id, parent_id).
    fn cr_db(rows: Vec<(i64, Vec<Value>)>, notes: Option<&[(i64, i64)]>) -> Db {
        let mut l = Db::new(4096);
        l.table("meta", META, meta(43));
        l.table("logins", LOGINS, rows);
        if let Some(n) = notes {
            let rows = n
                .iter()
                .map(|(id, p)| {
                    (
                        *id,
                        vec![Value::Null, i(*p), t("note"), t(CANARIES[4]), i(CR_T), i(0)],
                    )
                })
                .collect();
            l.table("password_notes", NOTES, rows);
        }
        l
    }

    fn chrome_profile(d: &Dir, name: &str) -> PathBuf {
        folder(
            d,
            &format!("Users/lab/AppData/Local/Google/Chrome/User Data/{name}"),
        )
    }

    fn fx_profile(d: &Dir, name: &str, json: &Json) -> PathBuf {
        let p = folder(
            d,
            &format!("Users/lab/AppData/Roaming/Mozilla/Firefox/Profiles/{name}"),
        );
        std::fs::write(p.join("logins.json"), json.to_string()).unwrap();
        p
    }

    fn fx_entry(id: i64, created: i64, used: i64, changed: i64) -> Json {
        serde_json::json!({
            "id": id,
            "hostname": "https://konto.lab.example",
            "httpRealm": null,
            "formSubmitURL": "https://konto.lab.example",
            "usernameField": "user",
            "passwordField": "pass",
            "encryptedUsername": CANARIES[2],
            "encryptedPassword": CANARIES[3],
            "guid": format!("{{00000000-0000-4000-8000-00000000000{id}}}"),
            "encType": 1,
            "timeCreated": created,
            "timeLastUsed": used,
            "timePasswordChanged": changed,
            "timesUsed": 2,
            "syncCounter": 0,
            "everSynced": false,
            "encryptedUnknownFields": null
        })
    }

    fn fx_json(logins: Vec<Json>, version: i64) -> Json {
        serde_json::json!({"nextId": 9, "logins": logins, "version": version})
    }

    fn codes(f: &[Finding]) -> Vec<&'static str> {
        f.iter().map(|f| f.code).collect()
    }

    #[test]
    fn both_families_give_the_same_metadata() {
        assert_eq!(chromium_utc(CR_T).as_deref(), Some(UTC));
        let d = dir("web-logins-meta");
        let c = chrome_profile(&d, "Default");
        let rows = vec![(
            7,
            cr_row(
                "https://konto.lab.example/login",
                [CR_T, CR_T + MIN_US, CR_T],
                t("ktos"),
                Value::Blob(b"v20xyz".to_vec()),
            ),
        )];
        std::fs::write(
            c.join("Login Data"),
            cr_db(rows.clone(), Some(&[(1, 7), (2, 7)])).bytes(),
        )
        .unwrap();
        std::fs::write(c.join(ACCOUNT_FILE), cr_db(rows, None).bytes()).unwrap();
        let fx = fx_profile(
            &d,
            "a1b2.default-release",
            &fx_json(vec![fx_entry(1, FX_T, FX_T + 60_000, FX_T)], 3),
        );
        let r = read(None, &[c, fx]).unwrap();
        assert_eq!(r.schema, SCHEMA);
        assert_eq!(r.state, "ok", "{:?}", r.profiles[0].findings);
        let p = &r.profiles[0];
        assert_eq!(p.browser, "chrome");
        assert_eq!(p.stores.len(), 2);
        assert_eq!(p.stores[0].schema_version, Some(43));
        assert!(p.stores[0].notes_table_found && !p.stores[1].notes_table_found);
        assert_eq!(p.stores[0].notes_rows, 2);
        // Older schema without password_notes is information only.
        assert!(codes(&p.findings).contains(&"notes_table_missing"));
        assert_eq!(p.logins.len(), 2);
        let l = &p.logins[0];
        assert_eq!(l.key, "P1/chromium-logins/Login Data/7");
        assert_eq!(l.id, Some(7));
        assert!(!l.account_store && p.logins[1].account_store);
        assert_eq!(l.origin.as_deref(), Some("https://konto.lab.example/login"));
        assert_eq!(l.realm.as_deref(), Some("https://konto.lab.example/"));
        assert_eq!(l.username_field.as_deref(), Some("user"));
        assert_eq!(l.username_present, Some(true));
        assert_eq!(l.username_encrypted, None);
        assert_eq!(l.password_encryption.as_deref(), Some("v20"));
        assert_eq!(l.never_save, Some(false));
        assert_eq!(l.scheme.as_ref().unwrap().label, "html");
        assert_eq!(l.password_type.as_ref().unwrap().label, "manually_added");
        assert_eq!(l.times_used, Some(5));
        let cr = l.created.as_ref().unwrap();
        assert_eq!((cr.raw, cr.unit, cr.epoch), (CR_T, "us", EPOCH_CHROMIUM));
        assert_eq!(cr.utc.as_deref(), Some(UTC));
        assert_eq!(
            l.last_used.as_ref().unwrap().utc.as_deref(),
            Some("2024-12-30T02:41:00.0000000Z")
        );
        assert!(l.last_filled.as_ref().unwrap().utc.is_some());
        assert_eq!(l.received.as_ref().unwrap().utc, None);
        assert_eq!((l.note_count, p.logins[1].note_count), (Some(2), None));
        assert!(l.notes.is_empty(), "{:?}", l.notes);
        assert!(l.other.contains_key("skip_zero_click"));
        assert!(!l.other.contains_key("form_data"));
        let f = &r.profiles[1];
        assert_eq!(f.browser, "firefox");
        assert_eq!(f.stores[0].view, "json");
        assert_eq!(f.stores[0].schema_version, Some(3));
        assert!(f.stores[0].unlisted.is_empty());
        let x = &f.logins[0];
        assert_eq!(x.key, "P2/firefox-logins/logins.json/0");
        assert_eq!(x.id, Some(1));
        assert!(x.guid.as_deref().unwrap().starts_with("{0000"));
        assert_eq!(x.origin.as_deref(), Some("https://konto.lab.example"));
        assert_eq!(x.realm, None);
        assert_eq!(x.username_present, None);
        assert_eq!(x.username_encrypted, Some(true));
        assert_eq!(x.password_encryption.as_deref(), Some("sdr"));
        assert_eq!(x.enc_type.as_ref().unwrap().label, "sdr");
        assert_eq!(x.times_used, Some(2));
        let xc = x.created.as_ref().unwrap();
        assert_eq!((xc.raw, xc.unit, xc.epoch), (FX_T, "ms", EPOCH_UNIX));
        assert_eq!(xc.utc.as_deref(), Some(UTC));
        assert_eq!(xc.unix_us(), cr.unix_us());
        assert_eq!(
            x.last_used.as_ref().unwrap().utc,
            l.last_used.as_ref().unwrap().utc
        );
        assert_eq!(x.deleted, None);
        assert_eq!(x.other.get("everSynced"), Some(&Json::Bool(false)));
        assert!(x.notes.is_empty());
    }

    #[test]
    fn order_range_tombstone_and_old_encoding() {
        let d = dir("web-logins-notes");
        let c = chrome_profile(&d, "Profile 1");
        let rows = vec![
            (
                1,
                cr_row(
                    "https://a.lab.example/",
                    [CR_T, CR_T - MIN_US, CR_T - MIN_US],
                    t(""),
                    Value::Null,
                ),
            ),
            (
                2,
                cr_row(
                    "https://b.lab.example/",
                    [i64::MAX, 0, 0],
                    Value::Null,
                    Value::Null,
                ),
            ),
        ];
        std::fs::write(
            c.join("Login Data"),
            cr_db(rows, Some(&[(1, 1), (2, 99)])).bytes(),
        )
        .unwrap();
        let mut old = fx_entry(1, FX_T, FX_T, FX_T);
        old["encType"] = Json::from(0);
        let tomb = serde_json::json!({
            "id": 2,
            "guid": "{00000000-0000-4000-8000-000000000002}",
            "timePasswordChanged": FX_T,
            "syncCounter": 1,
            "everSynced": true,
            "deleted": true
        });
        let fx = fx_profile(&d, "x.default", &fx_json(vec![old, tomb, Json::from(5)], 3));
        let r = read(None, &[c, fx]).unwrap();
        assert_eq!(r.state, "anomalies");
        let p = &r.profiles[0];
        let n: Vec<_> = p.logins.iter().map(|l| l.notes.clone()).collect();
        assert_eq!(
            n,
            [
                vec!["last_used_before_creation", "modified_before_creation"],
                vec!["time_out_of_range"]
            ]
        );
        assert_eq!(p.logins[0].username_present, Some(false));
        assert_eq!(p.logins[0].password_encryption.as_deref(), Some("empty"));
        assert_eq!(p.logins[1].username_present, Some(false));
        assert_eq!(p.logins[0].note_count, Some(1));
        let pc = codes(&p.findings);
        for c in [
            "last_used_before_creation",
            "modified_before_creation",
            "time_out_of_range",
            "note_orphan",
        ] {
            assert!(pc.contains(&c), "{c} {pc:?}");
        }
        let f = &r.profiles[1];
        assert_eq!(f.logins.len(), 2);
        assert_eq!(f.logins[0].notes, ["obsolete_base64"]);
        assert_eq!(f.logins[0].password_encryption.as_deref(), Some("base64"));
        let t = &f.logins[1];
        assert_eq!(t.deleted, Some(true));
        assert_eq!(t.notes, ["deleted_entry"]);
        assert_eq!((t.origin.as_ref(), t.created.as_ref()), (None, None));
        assert_eq!(t.password_encryption, None);
        let fc = codes(&f.findings);
        for c in ["obsolete_base64", "deleted_entry", "json_entry_invalid"] {
            assert!(fc.contains(&c), "{c} {fc:?}");
        }
    }

    #[test]
    fn no_secret_reaches_the_result() {
        let (d, chrome, fox) = canary_profiles("web-logins-canary");
        let r = read(None, &[chrome.clone(), fox]).unwrap();
        let json = serde_json::to_string(&r).unwrap();
        for c in CANARIES {
            assert!(!json.contains(c), "{c}");
        }
        assert!(!json.contains("KANAREK"));
        let p = &r.profiles[0];
        assert_eq!(p.logins.len(), 2);
        let user: Vec<_> = p.logins.iter().map(|l| l.username_present).collect();
        assert_eq!(user, [Some(true), Some(false)]);
        let enc: Vec<_> = p
            .logins
            .iter()
            .map(|l| l.password_encryption.as_deref())
            .collect();
        assert_eq!(enc, [Some("v10"), Some("empty")]);
        assert_eq!(p.logins[0].note_count, Some(1));
        assert!(p.logins[0].origin.as_deref().unwrap().contains("token="));
        assert_eq!(
            p.logins[0].other.get("display_name"),
            Some(&Json::Bool(true))
        );
        let f = &r.profiles[1];
        assert_eq!(f.stores[0].unlisted, ["futureSecret"]);
        assert!(codes(&f.findings).contains(&"column_unlisted"));
        assert_eq!(f.logins[0].username_encrypted, Some(true));
        // A set may hide metadata, never unlock a value.
        let set = d.0.join("zestaw.json");
        let mut v: Json =
            serde_json::from_str(include_str!("../../rules/web/difiro-web-kolumny.json")).unwrap();
        let k = v["stores"]
            .as_array()
            .unwrap()
            .iter()
            .position(|s| s["id"] == "chromium-logins")
            .unwrap();
        v["stores"][k]["columns"]["origin_url"] = Json::from("drop");
        std::fs::write(&set, v.to_string()).unwrap();
        let r = read(Some(&set), std::slice::from_ref(&chrome)).unwrap();
        assert!(r.profiles[0].logins.iter().all(|l| l.origin.is_none()));
        assert_eq!(r.set.origin, "file");
        v["stores"][k]["columns"]["password_value"] = Json::from("keep");
        std::fs::write(&set, v.to_string()).unwrap();
        let e = read(Some(&set), std::slice::from_ref(&chrome)).unwrap_err();
        assert!(e.to_string().contains("columns_invalid"), "{e}");
    }

    #[test]
    fn missing_stores_and_bad_input() {
        let d = dir("web-logins-bad");
        let empty = folder(&d, "pusty");
        let r = read(None, &[empty.clone(), empty.clone()]).unwrap();
        assert_eq!(r.state, "anomalies");
        assert!(codes(&r.profiles[0].findings).contains(&"no_login_store"));
        assert!(codes(&r.profiles[1].findings).contains(&"profile_repeated"));
        let file = d.0.join("plik");
        std::fs::write(&file, b"x").unwrap();
        assert!(read(None, &[file]).is_err());
        assert!(read(None, &[d.0.join("none")]).is_err());
        // Not JSON; JSON without the logins array; newer LoginStore data.
        let cases = [
            ("zly", Json::Null, "json_invalid"),
            ("bez", serde_json::json!({"version": 3}), "table_missing"),
            ("nowy", fx_json(vec![], 4), "schema_newer"),
            (
                "stary",
                serde_json::json!({"logins": []}),
                "schema_version_missing",
            ),
        ];
        for (name, j, code) in cases {
            let p = folder(&d, name);
            let text = if j.is_null() {
                "nie json".to_owned()
            } else {
                j.to_string()
            };
            std::fs::write(p.join("logins.json"), text).unwrap();
            let r = read(None, &[p]).unwrap();
            assert!(codes(&r.profiles[0].findings).contains(&code), "{name}");
        }
        // Not SQLite, and a database without the logins table.
        let bad = folder(&d, "zla-baza");
        let mut l = Db::new(4096);
        l.table("meta", META, meta(44));
        std::fs::write(bad.join("Login Data"), l.bytes()).unwrap();
        std::fs::write(bad.join(ACCOUNT_FILE), b"to nie jest baza").unwrap();
        let r = read(None, &[bad]).unwrap();
        let pc = codes(&r.profiles[0].findings);
        assert!(pc.contains(&"table_missing"), "{pc:?}");
        assert!(pc.contains(&"schema_newer"), "{pc:?}");
        assert!(
            pc.contains(&"db_rejected") || pc.contains(&"store_unreadable"),
            "{pc:?}"
        );
        // A custom set without login stores.
        let set = d.0.join("zestaw.json");
        let mut v: Json =
            serde_json::from_str(include_str!("../../rules/web/difiro-web-kolumny.json")).unwrap();
        let stores = v["stores"].as_array_mut().unwrap();
        stores.retain(|s| !STORES.contains(&s["id"].as_str().unwrap()));
        std::fs::write(&set, v.to_string()).unwrap();
        let r = read(Some(&set), &[empty]).unwrap();
        assert_eq!(r.findings.len(), 3);
        assert!(r.findings.iter().all(|f| f.code == "store_not_in_set"));
    }
}
