//! WEB-08. Allowed columns of browser cookie and saved-login stores in the
//! mode "metadata without secrets" (user decision 2026-12-18).
//!
//! An editable, versioned rule set (`rules/web/difiro-web-kolumny.json`)
//! names, per store and table, every column DiFiro may put into a result
//! and how: `keep` (the value), `url` (an address with secret-bearing
//! parameters masked), `presence` (only whether a non-empty value exists),
//! `enc_prefix` (only the kind of encryption from a fixed list, no bytes)
//! or `drop`. A column the set does not list is dropped and reported by
//! name only. Columns that hold cookie values, passwords, user names or
//! encrypted blobs can never be `keep` or `url`: the loader rejects such a
//! set. `key4.db` and `Local State` are never read.
//!
//! Every later step that reads these stores (WEB-09 cookies, WEB-10 saved
//! logins) projects rows through [`project_row`] or [`project_json`], so
//! the set used is recorded with its SHA-256 in every result.
use super::{open_db, profile, redact_url, user_version};
use crate::ese::tables::SourceRef;
use crate::evtx::Finding;
use crate::sqlite::{self, TableRows, Value, set};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "difiro.web-columns/1";
pub const SET_SCHEMA: &str = "difiro.web-columns-set/1";
const BUILTIN: &str = include_str!("../../rules/web/difiro-web-kolumny.json");
/// Largest rule set file read.
pub const SET_BYTES_MAX: u64 = 256 * 1024;
const STORES_MAX: usize = 64;
const COLUMNS_MAX: usize = 256;
/// Largest `logins.json` read.
pub const JSON_BYTES_MAX: u64 = 64 * 1024 * 1024;
/// Projected rows given per store file with `--wiersze`.
pub const ROWS_MAX: usize = 10_000;
/// Unlisted column names reported per store file.
const UNLISTED_MAX: usize = 64;

/// Columns whose values are secrets or carry them. They can never be kept
/// or written as an address, whatever the rule set says.
pub const FORBIDDEN: &[&str] = &[
    "value",
    "encrypted_value",
    "password_value",
    "username_value",
    "encryptedusername",
    "encryptedpassword",
    "encryptedunknownfields",
    "keychain_identifier",
    "form_data",
    "possible_username_pairs",
    "moving_blocked_for",
];

/// Labels [`Policy::EncPrefix`] may give.
pub const ENC_LABELS: &[&str] = &["v10", "v11", "v20", "dpapi", "other", "empty"];

/// Header of a DPAPI blob: version 1 and the provider GUID
/// df9d8cd0-1501-11d1-8c7a-00c04fc297eb (public format constant).
const DPAPI_HEAD: [u8; 20] = [
    0x01, 0x00, 0x00, 0x00, 0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0,
    0x4f, 0xc2, 0x97, 0xeb,
];

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Policy {
    Keep,
    Url,
    Presence,
    EncPrefix,
    Drop,
}

impl Policy {
    fn parse(s: &str) -> Option<Policy> {
        Some(match s {
            "keep" => Policy::Keep,
            "url" => Policy::Url,
            "presence" => Policy::Presence,
            "enc_prefix" => Policy::EncPrefix,
            "drop" => Policy::Drop,
            _ => return None,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetFile {
    schema: String,
    name: String,
    version: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    sources: Vec<SourceRef>,
    stores: Vec<StoreDef>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreDef {
    id: String,
    family: String,
    files: Vec<String>,
    format: String,
    table: String,
    #[serde(default)]
    tested_version: Option<i64>,
    source: String,
    columns: BTreeMap<String, String>,
}

#[derive(Serialize, Debug, Clone)]
pub struct ColumnRule {
    pub name: String,
    pub policy: Policy,
}

#[derive(Serialize, Debug, Clone)]
pub struct Store {
    pub id: String,
    /// "chromium" or "firefox".
    pub family: &'static str,
    /// Paths relative to the profile folder, `/` as separator.
    pub files: Vec<String>,
    /// "sqlite" or "json".
    pub format: &'static str,
    /// SQLite table, or the array key of a JSON store.
    pub table: String,
    pub tested_version: Option<i64>,
    pub source: String,
    pub columns: Vec<ColumnRule>,
}

impl Store {
    /// Policy of a column by name, ignoring ASCII case; `None` = unlisted.
    pub fn policy(&self, name: &str) -> Option<Policy> {
        self.columns
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(name))
            .map(|c| c.policy)
    }
}

/// The rule set used, recorded with every result.
#[derive(Serialize, Debug, Clone)]
pub struct ColumnSet {
    pub name: String,
    pub version: String,
    pub description: String,
    /// "builtin" or "file".
    pub origin: &'static str,
    pub path: String,
    pub sha256: String,
    pub sources: Vec<SourceRef>,
    pub stores: Vec<Store>,
}

fn invalid(text: String) -> Error {
    Error::Invalid(format!("WEB [columns_invalid]: {text}"))
}

fn forbidden(name: &str) -> bool {
    FORBIDDEN.iter().any(|f| f.eq_ignore_ascii_case(name))
}

/// Reads and checks a rule set.
pub fn load_set(bytes: &[u8], origin: &'static str, path: &str) -> Result<ColumnSet> {
    let f: SetFile = serde_json::from_slice(bytes)
        .map_err(|e| invalid(format!("this is not a valid JSON rule set: {e}")))?;
    if f.schema != SET_SCHEMA {
        return Err(invalid(format!(
            "schema {} instead of {SET_SCHEMA}",
            f.schema
        )));
    }
    if f.name.trim().is_empty() || f.version.trim().is_empty() {
        return Err(invalid("rule set name or version missing".into()));
    }
    if f.stores.is_empty() || f.stores.len() > STORES_MAX {
        return Err(invalid(format!(
            "the set has {} stores, 1..{STORES_MAX} allowed",
            f.stores.len()
        )));
    }
    let mut ids = HashSet::new();
    for s in &f.sources {
        if s.id.trim().is_empty() || !ids.insert(s.id.as_str()) {
            return Err(invalid(format!(
                "empty or repeated source identifier “{}”",
                s.id
            )));
        }
    }
    let mut seen = HashSet::new();
    let mut stores = Vec::with_capacity(f.stores.len());
    for s in f.stores {
        if s.id.trim().is_empty() || !seen.insert(s.id.clone()) {
            return Err(invalid(format!("empty or repeated store “{}”", s.id)));
        }
        let family = match s.family.as_str() {
            "chromium" => "chromium",
            "firefox" => "firefox",
            x => return Err(invalid(format!("store {}: unknown family “{x}”", s.id))),
        };
        let format = match s.format.as_str() {
            "sqlite" => "sqlite",
            "json" => "json",
            x => return Err(invalid(format!("store {}: unknown format “{x}”", s.id))),
        };
        if s.files.is_empty()
            || s.files.iter().any(|p| {
                p.is_empty()
                    || p.len() > 255
                    || p.contains('\\')
                    || p.starts_with('/')
                    || p.split('/').any(|c| c.is_empty() || c == "." || c == "..")
            })
        {
            return Err(invalid(format!(
                "store {}: files must be relative paths with / and without .. ",
                s.id
            )));
        }
        if s.files.iter().any(|p| {
            let n = p.rsplit('/').next().unwrap_or(p);
            n.eq_ignore_ascii_case("key4.db") || n.eq_ignore_ascii_case("Local State")
        }) {
            return Err(invalid(format!(
                "store {}: key4.db and Local State are not read",
                s.id
            )));
        }
        if s.table.trim().is_empty() {
            return Err(invalid(format!("store {}: no table", s.id)));
        }
        if !ids.contains(s.source.as_str()) {
            return Err(invalid(format!(
                "store {} refers to an unknown source “{}”",
                s.id, s.source
            )));
        }
        if s.columns.is_empty() || s.columns.len() > COLUMNS_MAX {
            return Err(invalid(format!(
                "store {}: {} columns, 1..{COLUMNS_MAX} allowed",
                s.id,
                s.columns.len()
            )));
        }
        let mut names = HashSet::new();
        let mut columns = Vec::with_capacity(s.columns.len());
        for (name, p) in s.columns {
            if name.trim().is_empty() || !names.insert(name.to_ascii_lowercase()) {
                return Err(invalid(format!(
                    "store {}: empty or repeated column “{name}”",
                    s.id
                )));
            }
            let Some(policy) = Policy::parse(&p) else {
                return Err(invalid(format!(
                    "store {}: column {name} has an unknown policy “{p}”",
                    s.id
                )));
            };
            if forbidden(&name) && matches!(policy, Policy::Keep | Policy::Url) {
                return Err(invalid(format!(
                    "store {}: column {name} holds a secret and cannot have the policy “{p}”",
                    s.id
                )));
            }
            columns.push(ColumnRule { name, policy });
        }
        stores.push(Store {
            id: s.id,
            family,
            files: s.files,
            format,
            table: s.table,
            tested_version: s.tested_version,
            source: s.source,
            columns,
        });
    }
    Ok(ColumnSet {
        name: f.name,
        version: f.version,
        description: f.description,
        origin,
        path: path.into(),
        sha256: format!("{:x}", Sha256::digest(bytes)),
        sources: f.sources,
        stores,
    })
}

/// The built-in set, or the one in `path`.
pub fn set_from(path: Option<&Path>) -> Result<ColumnSet> {
    let Some(p) = path else {
        return load_set(BUILTIN.as_bytes(), "builtin", "");
    };
    let m = std::fs::metadata(p)?;
    if !m.is_file() {
        return Err(invalid(format!("{} is not a file", p.display())));
    }
    if m.len() > SET_BYTES_MAX {
        return Err(invalid(format!(
            "the file has {} B, {SET_BYTES_MAX} B allowed",
            m.len()
        )));
    }
    load_set(&std::fs::read(p)?, "file", &p.display().to_string())
}

/// Kind of encryption of a stored secret, from its first bytes only.
pub fn enc_label(b: &[u8]) -> &'static str {
    if b.is_empty() {
        "empty"
    } else if b.starts_with(b"v10") {
        "v10"
    } else if b.starts_with(b"v11") {
        "v11"
    } else if b.starts_with(b"v20") {
        "v20"
    } else if b.starts_with(&DPAPI_HEAD) {
        "dpapi"
    } else {
        "other"
    }
}

fn blob_note(n: usize) -> Json {
    let mut m = Map::new();
    m.insert("blob_bytes".into(), Json::from(n));
    Json::Object(m)
}

/// One SQLite value under a policy; `None` for `drop`.
pub fn project_value(policy: Policy, v: &Value) -> Option<Json> {
    Some(match policy {
        Policy::Drop => return None,
        Policy::Presence => Json::Bool(match v {
            Value::Null => false,
            Value::Text(s) => !s.is_empty(),
            Value::Blob(b) => !b.is_empty(),
            Value::Int(_) | Value::Real(_) => true,
        }),
        Policy::EncPrefix => Json::from(match v {
            Value::Null => "empty",
            Value::Blob(b) => enc_label(b),
            Value::Text(s) => enc_label(s.as_bytes()),
            Value::Int(_) | Value::Real(_) => "other",
        }),
        Policy::Keep | Policy::Url => match v {
            Value::Null => Json::Null,
            Value::Int(i) => Json::from(*i),
            Value::Real(r) => serde_json::Number::from_f64(*r).map_or(Json::Null, Json::Number),
            Value::Text(s) if policy == Policy::Url => Json::from(redact_url(s).0),
            Value::Text(s) => Json::from(s.as_str()),
            Value::Blob(b) => blob_note(b.len()),
        },
    })
}

/// One row of a store table: allowed columns only, by declared name.
pub fn project_row(store: &Store, t: &TableRows, row: &[Value]) -> BTreeMap<String, Json> {
    let mut out = BTreeMap::new();
    for (i, name) in t.columns.names.iter().enumerate() {
        let Some(p) = store.policy(name) else {
            continue;
        };
        if let Some(v) = row.get(i).and_then(|v| project_value(p, v)) {
            out.insert(name.clone(), v);
        }
    }
    out
}

fn json_kind(v: &Json) -> &'static str {
    match v {
        Json::Null => "null",
        Json::Bool(_) => "bool",
        Json::Number(_) => "number",
        Json::String(_) => "string",
        Json::Array(_) => "array",
        Json::Object(_) => "object",
    }
}

/// One JSON value under a policy; nested values are never copied.
pub fn project_json_value(policy: Policy, v: &Json) -> Option<Json> {
    Some(match policy {
        Policy::Drop => return None,
        Policy::Presence => Json::Bool(match v {
            Json::Null => false,
            Json::String(s) => !s.is_empty(),
            Json::Array(a) => !a.is_empty(),
            Json::Object(o) => !o.is_empty(),
            Json::Bool(_) | Json::Number(_) => true,
        }),
        Policy::EncPrefix => Json::from(match v {
            Json::Null => "empty",
            Json::String(s) if s.is_empty() => "empty",
            _ => "other",
        }),
        Policy::Keep | Policy::Url => match v {
            Json::String(s) if policy == Policy::Url => Json::from(redact_url(s).0),
            Json::Null | Json::Bool(_) | Json::Number(_) | Json::String(_) => v.clone(),
            Json::Array(_) | Json::Object(_) => {
                let mut m = Map::new();
                m.insert("json_kind".into(), Json::from(json_kind(v)));
                Json::Object(m)
            }
        },
    })
}

/// One entry of a JSON store: allowed keys only.
pub fn project_json(store: &Store, entry: &Map<String, Json>) -> BTreeMap<String, Json> {
    let mut out = BTreeMap::new();
    for (k, v) in entry {
        if let Some(p) = store.policy(k)
            && let Some(x) = project_json_value(p, v)
        {
            out.insert(k.clone(), x);
        }
    }
    out
}

#[derive(Serialize, Debug, Clone)]
pub struct ColumnAudit {
    pub name: String,
    /// `None` for an unlisted column (dropped).
    pub policy: Option<Policy>,
}

#[derive(Serialize, Debug, Clone)]
pub struct Row {
    /// `P1/chromium-cookies/Network/Cookies/12`.
    pub key: String,
    pub fields: BTreeMap<String, Json>,
}

/// One store file of one profile.
#[derive(Serialize, Debug, Clone, Default)]
pub struct StoreFile {
    pub store: String,
    pub file: String,
    pub size: u64,
    pub sha256: String,
    /// WEB-02 state of an SQLite copy; "ok" or "invalid" for JSON.
    pub read_state: &'static str,
    pub schema_version: Option<i64>,
    pub table_found: bool,
    pub rows: u64,
    /// Columns of the copy in declared order, with the policy applied.
    pub columns: Vec<ColumnAudit>,
    /// Columns or keys of the copy the set does not list (dropped).
    pub unlisted: Vec<String>,
    /// Listed columns the copy does not have (older schema).
    pub missing: Vec<String>,
    pub projected: Vec<Row>,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct ProfileColumns {
    pub id: String,
    pub path: String,
    pub stores: Vec<StoreFile>,
    pub findings: Vec<Finding>,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub schema: &'static str,
    /// "ok", "anomalies".
    pub state: &'static str,
    pub set: ColumnSet,
    pub rows_included: bool,
    pub profiles: Vec<ProfileColumns>,
    pub findings: Vec<Finding>,
}

fn audit_columns(store: &Store, names: &[String], sf: &mut StoreFile) {
    for n in names {
        let p = store.policy(n);
        if p.is_none() && sf.unlisted.len() < UNLISTED_MAX {
            sf.unlisted.push(n.chars().take(64).collect());
        }
        sf.columns.push(ColumnAudit {
            name: n.chars().take(64).collect(),
            policy: p,
        });
    }
    for c in &store.columns {
        if !names.iter().any(|n| n.eq_ignore_ascii_case(&c.name)) {
            sf.missing.push(c.name.clone());
        }
    }
}

fn sqlite_store(
    pid: &str,
    store: &Store,
    path: &Path,
    rows: bool,
    sf: &mut StoreFile,
    f: &mut Vec<Finding>,
) -> Result<()> {
    let l = set::load(path)?;
    sf.size = l.report.size;
    sf.sha256 = l.report.sha256.clone();
    sf.read_state = l.report.state;
    let label = format!("{} ({})", sf.file, store.id);
    let Some(db) = open_db(&l, &label, f) else {
        return Ok(());
    };
    sf.schema_version = if store.family == "firefox" {
        user_version(&l)
    } else {
        profile::meta_versions(&db.pager, db.enc, &db.entries).0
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
    audit_columns(store, &t.columns.names, sf);
    if rows {
        for (rowid, r) in t.rows.iter().take(ROWS_MAX) {
            sf.projected.push(Row {
                key: format!("{pid}/{}/{}/{rowid}", store.id, sf.file),
                fields: project_row(store, &t, r),
            });
        }
    }
    Ok(())
}

fn json_store(
    pid: &str,
    store: &Store,
    path: &Path,
    rows: bool,
    sf: &mut StoreFile,
    f: &mut Vec<Finding>,
) -> Result<()> {
    let m = std::fs::metadata(path)?;
    sf.size = m.len();
    if m.len() > JSON_BYTES_MAX {
        sf.read_state = "too_large";
        f.push(Finding::anomaly(
            "json_too_large",
            format!("{}: {} B, limit {JSON_BYTES_MAX} B", sf.file, m.len()),
        ));
        return Ok(());
    }
    let bytes = crate::steady::read(path, JSON_BYTES_MAX, "WEB")?;
    sf.sha256 = format!("{:x}", Sha256::digest(&bytes));
    let parsed: std::result::Result<Json, _> = serde_json::from_slice(&bytes);
    drop(bytes);
    let Ok(Json::Object(top)) = parsed else {
        sf.read_state = "invalid";
        f.push(Finding::anomaly(
            "json_invalid",
            format!("{}: not a JSON object", sf.file),
        ));
        return Ok(());
    };
    sf.read_state = "ok";
    let Some(Json::Array(list)) = top.get(&store.table) else {
        f.push(Finding::anomaly(
            "table_missing",
            format!("{}: array {} is missing", sf.file, store.table),
        ));
        return Ok(());
    };
    sf.table_found = true;
    sf.rows = list.len() as u64;
    let mut names: Vec<String> = Vec::new();
    let mut odd = 0u64;
    for e in list {
        let Json::Object(o) = e else {
            odd += 1;
            continue;
        };
        for k in o.keys() {
            if !names.iter().any(|n| n == k) && names.len() < COLUMNS_MAX {
                names.push(k.clone());
            }
        }
    }
    if odd > 0 {
        f.push(Finding::anomaly(
            "json_entry_invalid",
            format!(
                "{}: {odd} entries in {} are not objects",
                sf.file, store.table
            ),
        ));
    }
    audit_columns(store, &names, sf);
    if rows {
        for (i, e) in list.iter().enumerate().take(ROWS_MAX) {
            if let Json::Object(o) = e {
                sf.projected.push(Row {
                    key: format!("{pid}/{}/{}/{i}", store.id, sf.file),
                    fields: project_json(store, o),
                });
            }
        }
    }
    Ok(())
}

/// Audits the cookie and login stores of profile folders against a set,
/// with the projected rows when `rows` is set.
pub fn audit(set_path: Option<&Path>, dirs: &[PathBuf], rows: bool) -> Result<Report> {
    let set = set_from(set_path)?;
    let mut profiles = Vec::new();
    let mut seen = HashSet::new();
    for (i, d) in dirs.iter().enumerate() {
        if !std::fs::metadata(d)?.is_dir() {
            return Err(Error::Invalid(format!(
                "WEB [not_folder]: {} is not a profile folder",
                d.display()
            )));
        }
        let mut p = ProfileColumns {
            id: format!("P{}", i + 1),
            path: d.display().to_string(),
            ..ProfileColumns::default()
        };
        if let Ok(c) = d.canonicalize()
            && !seen.insert(c)
        {
            p.findings.push(Finding::anomaly(
                "profile_repeated",
                "the same folder given again".into(),
            ));
        }
        for store in &set.stores {
            for file in &store.files {
                let path = file.split('/').fold(d.clone(), |a, c| a.join(c));
                if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                    continue;
                }
                let mut sf = StoreFile {
                    store: store.id.clone(),
                    file: file.clone(),
                    read_state: "unreadable",
                    ..StoreFile::default()
                };
                let mut f = Vec::new();
                let r = match store.format {
                    "json" => json_store(&p.id, store, &path, rows, &mut sf, &mut f),
                    _ => sqlite_store(&p.id, store, &path, rows, &mut sf, &mut f),
                };
                if let Err(e) = r {
                    f.push(Finding::anomaly(
                        "store_unreadable",
                        format!("{file} ({}): {e}", store.id),
                    ));
                }
                if !sf.unlisted.is_empty() {
                    f.push(Finding::anomaly(
                        "column_unlisted",
                        format!(
                            "{file} ({}): columns outside the set skipped: {}",
                            store.id,
                            sf.unlisted.join(", ")
                        ),
                    ));
                }
                if rows && sf.rows as usize > ROWS_MAX {
                    f.push(Finding::info(
                        "rows_truncated",
                        format!(
                            "{file} ({}): showing {ROWS_MAX} of {} rows",
                            store.id, sf.rows
                        ),
                    ));
                }
                p.findings.extend(f);
                p.stores.push(sf);
            }
        }
        if p.stores.is_empty() {
            p.findings.push(Finding::info(
                "no_stores",
                "no cookie or login stores from the set".into(),
            ));
        }
        profiles.push(p);
    }
    let anomalies = profiles
        .iter()
        .any(|p| p.findings.iter().any(|f| f.kind == "anomaly"));
    Ok(Report {
        schema: SCHEMA,
        state: if anomalies { "anomalies" } else { "ok" },
        set,
        rows_included: rows,
        profiles,
        findings: Vec::new(),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::evtx::sample::{Dir, dir};
    use crate::sqlite::synth::Db;
    use crate::web::profile::tests::{META, folder, meta};

    /// Synthetic canaries: random-looking strings that occur nowhere else.
    pub(crate) const CANARIES: [&str; 6] = [
        "KANAREK-ciastko-7Qm2Vx9pLr",
        "KANAREK-szyfr-3Hd8Zt1wKe",
        "KANAREK-login-5Ny4Bc6uJa",
        "KANAREK-haslo-9Ws2Fq7mTo",
        "KANAREK-notatka-1Lx5Rg8vYi",
        "KANAREK-firefox-4Pk7Dh3sNu",
    ];

    pub(crate) const COOKIES: &str = "CREATE TABLE cookies(creation_utc INTEGER NOT NULL,host_key TEXT NOT NULL,top_frame_site_key TEXT NOT NULL,name TEXT NOT NULL,value TEXT NOT NULL,encrypted_value BLOB NOT NULL,path TEXT NOT NULL,expires_utc INTEGER NOT NULL,is_secure INTEGER NOT NULL,is_httponly INTEGER NOT NULL,last_access_utc INTEGER NOT NULL,has_expires INTEGER NOT NULL,is_persistent INTEGER NOT NULL,priority INTEGER NOT NULL,samesite INTEGER NOT NULL,source_scheme INTEGER NOT NULL,source_port INTEGER NOT NULL,last_update_utc INTEGER NOT NULL,source_type INTEGER NOT NULL,has_cross_site_ancestor INTEGER NOT NULL,future_secret TEXT)";
    pub(crate) const LOGINS: &str = "CREATE TABLE logins (origin_url VARCHAR NOT NULL, action_url VARCHAR, username_element VARCHAR, username_value VARCHAR, password_element VARCHAR, password_value BLOB, submit_element VARCHAR, signon_realm VARCHAR NOT NULL, date_created INTEGER NOT NULL, blacklisted_by_user INTEGER NOT NULL, scheme INTEGER NOT NULL, password_type INTEGER, times_used INTEGER, form_data BLOB, display_name VARCHAR, icon_url VARCHAR, federation_url VARCHAR, skip_zero_click INTEGER, generation_upload_status INTEGER, possible_username_pairs BLOB, id INTEGER PRIMARY KEY AUTOINCREMENT, date_last_used INTEGER NOT NULL DEFAULT 0, moving_blocked_for BLOB, date_password_modified INTEGER NOT NULL DEFAULT 0, sender_email VARCHAR, sender_name VARCHAR, date_received INTEGER, sharing_notification_displayed INTEGER NOT NULL DEFAULT 0, keychain_identifier BLOB, sender_profile_image_url VARCHAR, date_last_filled INTEGER NOT NULL DEFAULT 0, actor_login_approved INTEGER NOT NULL DEFAULT 0)";
    pub(crate) const NOTES: &str = "CREATE TABLE password_notes (id INTEGER PRIMARY KEY AUTOINCREMENT, parent_id INTEGER NOT NULL REFERENCES logins ON UPDATE CASCADE ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED, key VARCHAR NOT NULL, value BLOB, date_created INTEGER NOT NULL, confidential INTEGER)";
    const MOZ: &str = "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0, sameSite INTEGER DEFAULT 0, rawSameSite INTEGER DEFAULT 0, schemeMap INTEGER DEFAULT 0, isPartitionedAttributeSet INTEGER DEFAULT 0, updateTime INTEGER)";

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn blob(prefix: &[u8], s: &str) -> Value {
        let mut b = prefix.to_vec();
        b.extend_from_slice(s.as_bytes());
        Value::Blob(b)
    }

    pub(crate) fn cookies_db() -> Db {
        let mut c = Db::new(4096);
        c.table("meta", META, meta(24));
        let row = |host: &str, value: Value, enc: Value| {
            vec![
                Value::Int(13_380_000_000_000_000),
                t(host),
                t(""),
                t("sid"),
                value,
                enc,
                t("/"),
                Value::Int(13_390_000_000_000_000),
                Value::Int(1),
                Value::Int(1),
                Value::Int(13_380_000_100_000_000),
                Value::Int(1),
                Value::Int(1),
                Value::Int(1),
                Value::Int(-1),
                Value::Int(2),
                Value::Int(443),
                Value::Int(13_380_000_000_000_000),
                Value::Int(0),
                Value::Int(0),
                t(CANARIES[0]),
            ]
        };
        c.table(
            "cookies",
            COOKIES,
            vec![
                (1, row(".lab.example", t(CANARIES[0]), Value::Blob(vec![]))),
                (2, row(".lab.example", t(""), blob(b"v10", CANARIES[1]))),
                (
                    3,
                    row(".lab2.example", t(""), blob(&DPAPI_HEAD, CANARIES[1])),
                ),
            ],
        );
        c
    }

    pub(crate) fn logins_db() -> Db {
        let mut l = Db::new(4096);
        l.table("meta", META, meta(43));
        let mut row = vec![
            t(&format!(
                "https://konto.lab.example/login?token={}",
                CANARIES[3]
            )),
            t("https://konto.lab.example/post"),
            t("user"),
            t(CANARIES[2]),
            t("pass"),
            blob(b"v10", CANARIES[3]),
            t(""),
            t("https://konto.lab.example/"),
            Value::Int(13_380_000_000_000_000),
            Value::Int(0),
            Value::Int(0),
            Value::Int(0),
            Value::Int(3),
            blob(b"", CANARIES[2]),
            t(CANARIES[2]),
            t(""),
            t(""),
            Value::Int(0),
            Value::Int(0),
            blob(b"", CANARIES[3]),
            Value::Null,
            Value::Int(13_380_000_200_000_000),
            blob(b"", CANARIES[2]),
            Value::Int(13_380_000_000_000_000),
            t(CANARIES[2]),
            t(CANARIES[2]),
            Value::Int(0),
            Value::Int(0),
            blob(b"", CANARIES[3]),
            t(""),
            Value::Int(0),
            Value::Int(0),
        ];
        l.table("logins", LOGINS, vec![(1, row.clone())]);
        row[3] = Value::Null;
        row[5] = Value::Null;
        l.rows("logins").push((2, row));
        l.table(
            "password_notes",
            NOTES,
            vec![(
                1,
                vec![
                    Value::Null,
                    Value::Int(1),
                    t("note"),
                    blob(b"v10", CANARIES[4]),
                    Value::Int(13_380_000_000_000_000),
                    Value::Int(0),
                ],
            )],
        );
        l
    }

    pub(crate) fn moz_db() -> Db {
        let mut m = Db::new(4096);
        m.user_version = 17;
        m.table(
            "moz_cookies",
            MOZ,
            vec![(
                1,
                vec![
                    Value::Null,
                    t(""),
                    t("sid"),
                    t(CANARIES[5]),
                    t(".lab.example"),
                    t("/"),
                    Value::Int(1_800_000_000_000),
                    Value::Int(1_760_000_000_000_000),
                    Value::Int(1_760_000_000_000_000),
                    Value::Int(1),
                    Value::Int(1),
                    Value::Int(0),
                    Value::Int(1),
                    Value::Int(1),
                    Value::Int(2),
                    Value::Int(0),
                    Value::Int(1_760_000_000_000_000),
                ],
            )],
        );
        m
    }

    pub(crate) fn logins_json() -> String {
        serde_json::json!({
            "nextId": 2,
            "logins": [{
                "id": 1,
                "hostname": "https://konto.lab.example",
                "httpRealm": null,
                "formSubmitURL": "https://konto.lab.example",
                "usernameField": "user",
                "passwordField": "pass",
                "encryptedUsername": CANARIES[2],
                "encryptedPassword": CANARIES[3],
                "guid": "{00000000-0000-4000-8000-000000000001}",
                "encType": 1,
                "timeCreated": 1_760_000_000_000_i64,
                "timeLastUsed": 1_760_000_000_000_i64,
                "timePasswordChanged": 1_760_000_000_000_i64,
                "timesUsed": 1,
                "encryptedUnknownFields": CANARIES[5],
                "futureSecret": CANARIES[5]
            }],
            "potentiallyVulnerablePasswords": [],
            "version": 3
        })
        .to_string()
    }

    /// One Chromium and one Firefox profile whose secret columns hold the
    /// canaries; returns (root, chromium, firefox).
    pub(crate) fn canary_profiles(tag: &str) -> (Dir, PathBuf, PathBuf) {
        let d = dir(tag);
        let c = folder(
            &d,
            "Users/lab/AppData/Local/Google/Chrome/User Data/Default",
        );
        std::fs::create_dir_all(c.join("Network")).unwrap();
        std::fs::write(c.join("Network/Cookies"), cookies_db().bytes()).unwrap();
        std::fs::write(c.join("Login Data"), logins_db().bytes()).unwrap();
        std::fs::write(
            c.join("History"),
            crate::web::profile::tests::history(70, vec![]).bytes(),
        )
        .unwrap();
        let fx = folder(
            &d,
            "Users/lab/AppData/Roaming/Mozilla/Firefox/Profiles/k4n4.default-release",
        );
        std::fs::write(fx.join("cookies.sqlite"), moz_db().bytes()).unwrap();
        std::fs::write(fx.join("logins.json"), logins_json()).unwrap();
        std::fs::write(fx.join("key4.db"), CANARIES[3]).unwrap();
        (d, c, fx)
    }

    fn set_with(store: &str) -> String {
        format!(
            r#"{{"schema":"{SET_SCHEMA}","name":"t","version":"1","sources":[{{"id":"s","title":"t","url":"u","license":"l","read":"r"}}],"stores":[{store}]}}"#
        )
    }

    #[test]
    fn builtin_set_loads_and_guards_secret_columns() {
        let s = set_from(None).unwrap();
        assert_eq!((s.origin, s.sha256.len()), ("builtin", 64));
        assert_eq!(s.stores.len(), 5);
        for st in &s.stores {
            for c in &st.columns {
                if forbidden(&c.name) {
                    assert!(
                        !matches!(c.policy, Policy::Keep | Policy::Url),
                        "{} {}",
                        st.id,
                        c.name
                    );
                }
            }
        }
        let ck = s
            .stores
            .iter()
            .find(|x| x.id == "chromium-cookies")
            .unwrap();
        assert_eq!(ck.policy("VALUE"), Some(Policy::Presence));
        assert_eq!(ck.policy("encrypted_value"), Some(Policy::EncPrefix));
        assert_eq!(ck.policy("host_key"), Some(Policy::Keep));
        assert_eq!(ck.policy("nowa"), None);
    }

    #[test]
    fn bad_sets_are_rejected() {
        let ok = r#"{"id":"a","family":"chromium","files":["Cookies"],"format":"sqlite","table":"cookies","source":"s","columns":{"name":"keep"}}"#;
        assert!(load_set(set_with(ok).as_bytes(), "file", "x").is_ok());
        let bad = [
            ok.replace(r#""name":"keep""#, r#""value":"keep""#),
            ok.replace(r#""name":"keep""#, r#""encrypted_value":"url""#),
            ok.replace(r#""name":"keep""#, r#""Password_Value":"keep""#),
            ok.replace(r#""name":"keep""#, r#""name":"show""#),
            ok.replace("chromium", "opera"),
            ok.replace(r#""sqlite""#, r#""csv""#),
            ok.replace(r#""Cookies""#, r#""../Cookies""#),
            ok.replace(r#""Cookies""#, r#""Profile\\Cookies""#),
            ok.replace(r#""Cookies""#, r#""key4.db""#),
            ok.replace(r#""Cookies""#, r#""x/Local State""#),
            ok.replace(r#""source":"s""#, r#""source":"brak""#),
            ok.replace(r#""columns":{"name":"keep"}"#, r#""columns":{}"#),
            format!("{ok},{ok}"),
        ];
        for b in bad {
            let e = load_set(set_with(&b).as_bytes(), "file", "x").unwrap_err();
            assert!(e.to_string().contains("columns_invalid"), "{b}: {e}");
        }
        let no_version = set_with(ok).replace(r#""version":"1""#, r#""version":"""#);
        assert!(load_set(no_version.as_bytes(), "file", "x").is_err());
        let other = set_with(ok).replace(SET_SCHEMA, "difiro.web-columns-set/9");
        assert!(load_set(other.as_bytes(), "file", "x").is_err());
        assert!(load_set(b"nie json", "file", "x").is_err());
    }

    #[test]
    fn values_are_projected_by_policy() {
        let sec = Value::Text(CANARIES[0].into());
        assert_eq!(project_value(Policy::Drop, &sec), None);
        assert_eq!(
            project_value(Policy::Presence, &sec),
            Some(Json::Bool(true))
        );
        assert_eq!(
            project_value(Policy::Presence, &Value::Text(String::new())),
            Some(Json::Bool(false))
        );
        assert_eq!(
            project_value(Policy::Presence, &Value::Null),
            Some(Json::Bool(false))
        );
        for (b, l) in [
            (b"v10abc".to_vec(), "v10"),
            (b"v11abc".to_vec(), "v11"),
            (b"v20abc".to_vec(), "v20"),
            (DPAPI_HEAD.to_vec(), "dpapi"),
            (b"zzz".to_vec(), "other"),
            (vec![], "empty"),
        ] {
            assert_eq!(
                project_value(Policy::EncPrefix, &Value::Blob(b)),
                Some(Json::from(l))
            );
        }
        assert_eq!(
            project_value(Policy::Keep, &Value::Blob(b"abc".to_vec())),
            Some(serde_json::json!({"blob_bytes": 3}))
        );
        let u = Value::Text(format!("https://a.example/?token={}&x=1", CANARIES[0]));
        let Some(Json::String(s)) = project_value(Policy::Url, &u) else {
            panic!()
        };
        assert!(!s.contains(CANARIES[0]) && s.contains("x=1"), "{s}");
        assert_eq!(
            project_json_value(Policy::Keep, &serde_json::json!({"a": CANARIES[0]})),
            Some(serde_json::json!({"json_kind": "object"}))
        );
        assert_eq!(
            project_json_value(Policy::EncPrefix, &Json::from(CANARIES[0])),
            Some(Json::from("other"))
        );
    }

    #[test]
    fn audit_projects_stores_without_canaries() {
        let (_d, c, fx) = canary_profiles("web-columns");
        let r = audit(None, &[c.clone(), fx.clone()], true).unwrap();
        assert_eq!(r.schema, SCHEMA);
        let json = serde_json::to_string(&r).unwrap();
        for k in CANARIES {
            assert!(!json.contains(k), "kanarek {k} w raporcie");
        }
        let p1 = &r.profiles[0];
        let ids: Vec<_> = p1.stores.iter().map(|s| s.store.as_str()).collect();
        assert_eq!(
            ids,
            [
                "chromium-cookies",
                "chromium-logins",
                "chromium-password-notes"
            ]
        );
        let ck = &p1.stores[0];
        assert_eq!((ck.rows, ck.schema_version), (3, Some(24)));
        assert_eq!(ck.unlisted, ["future_secret"]);
        assert!(ck.missing.is_empty(), "{:?}", ck.missing);
        let f = &ck.projected[0].fields;
        assert_eq!(f["value"], Json::Bool(true));
        assert_eq!(f["encrypted_value"], Json::from("empty"));
        assert_eq!(f["host_key"], Json::from(".lab.example"));
        assert!(!f.contains_key("future_secret"));
        assert_eq!(ck.projected[1].fields["encrypted_value"], Json::from("v10"));
        assert_eq!(
            ck.projected[2].fields["encrypted_value"],
            Json::from("dpapi")
        );
        assert_eq!(ck.projected[0].key, "P1/chromium-cookies/Network/Cookies/1");
        let lg = &p1.stores[1];
        assert_eq!((lg.rows, lg.schema_version), (2, Some(43)));
        let f = &lg.projected[0].fields;
        assert_eq!(f["username_value"], Json::Bool(true));
        assert_eq!(f["password_value"], Json::from("v10"));
        assert!(!f.contains_key("form_data") && !f.contains_key("keychain_identifier"));
        assert_eq!(lg.projected[1].fields["username_value"], Json::Bool(false));
        assert_eq!(
            lg.projected[1].fields["password_value"],
            Json::from("empty")
        );
        assert!(lg.missing.contains(&"is_zero_click".to_string()));
        assert!(!p1.stores[2].projected[0].fields.contains_key("value"));
        let p2 = &r.profiles[1];
        let ids: Vec<_> = p2.stores.iter().map(|s| s.store.as_str()).collect();
        assert_eq!(ids, ["firefox-cookies", "firefox-logins"]);
        assert_eq!(p2.stores[0].schema_version, Some(17));
        assert_eq!(p2.stores[0].projected[0].fields["value"], Json::Bool(true));
        let lj = &p2.stores[1];
        assert_eq!(lj.unlisted, ["futureSecret"]);
        let f = &lj.projected[0].fields;
        assert_eq!(f["encryptedPassword"], Json::Bool(true));
        assert!(!f.contains_key("encryptedUnknownFields"));
        assert_eq!(r.state, "anomalies");
        assert!(
            p1.findings
                .iter()
                .any(|x| x.code == "column_unlisted" && x.text.contains("future_secret"))
        );
        let r = audit(None, &[c], false).unwrap();
        assert!(r.profiles[0].stores.iter().all(|s| s.projected.is_empty()));
    }

    #[test]
    fn broken_stores_are_reported() {
        let d = dir("web-columns-bad");
        let p = folder(&d, "Default");
        std::fs::write(p.join("Cookies"), b"to nie jest baza SQLite").unwrap();
        std::fs::write(p.join("logins.json"), b"[1,2").unwrap();
        let r = audit(None, std::slice::from_ref(&p), true).unwrap();
        assert_eq!(r.state, "anomalies");
        let codes: Vec<_> = r.profiles[0].findings.iter().map(|f| f.code).collect();
        assert!(codes.contains(&"json_invalid"), "{codes:?}");
        assert!(
            codes.contains(&"db_rejected") || codes.contains(&"store_unreadable"),
            "{codes:?}"
        );
        let e = folder(&d, "pusty");
        let r = audit(None, &[e], false).unwrap();
        assert_eq!(r.profiles[0].findings[0].code, "no_stores");
        assert!(audit(None, &[p.join("Cookies")], false).is_err());
    }
}
