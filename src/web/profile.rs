//! WEB-01. Browser profile folders classified by family (Chromium or
//! Firefox), browser, account and profile name, with every known database
//! read through WEB-02: hashes, view used, tables and schema version. Rows
//! are not read here except the `meta` version keys of Chromium databases.
//! Credential stores (`logins.json`, `key4.db`) are only noted as present
//! with their size; their content is not read.
use super::{browser_of, profile_name, user_of, webmail};
use crate::ese::webcache;
use crate::evtx::Finding;

use crate::sqlite::{self, Value, set};
use crate::{Error, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "difiro.web-profile/1";
/// Newest Chromium History schema version checked against the Chromium
/// source (`history_database.cc`, `kCurrentVersionNumber`, src main
/// 848a3597aa37af670985da04334bd55d89b8b5c2, fetched 2026-12-19).
pub const CHROMIUM_HISTORY_TESTED: i64 = 70;
/// Newest Firefox Places schema checked (`DATABASE_SCHEMA_VERSION` in
/// `toolkit/components/places/nsINavHistoryService.idl`, mozilla-firefox
/// main 2161b67e58b2690b3e1697004a1fffe44f13d2c0, MPL 2.0, used only as a
/// numeric fact).
pub const FIREFOX_PLACES_TESTED: i64 = 89;

/// A database file a profile may hold.
pub struct Known {
    pub file: &'static str,
    pub kind: &'static str,
    pub family: &'static str,
    /// Tables whose absence makes the file unusable for its kind.
    pub tables: &'static [&'static str],
}

pub const DATABASES: &[Known] = &[
    Known {
        file: "History",
        kind: "chromium-history",
        family: "chromium",
        tables: &["meta", "urls", "visits"],
    },
    Known {
        file: "Cookies",
        kind: "chromium-cookies",
        family: "chromium",
        tables: &["meta", "cookies"],
    },
    Known {
        file: "Network/Cookies",
        kind: "chromium-cookies",
        family: "chromium",
        tables: &["meta", "cookies"],
    },
    Known {
        file: "Login Data",
        kind: "chromium-logins",
        family: "chromium",
        tables: &["meta", "logins"],
    },
    Known {
        file: "Login Data For Account",
        kind: "chromium-logins",
        family: "chromium",
        tables: &["meta", "logins"],
    },
    Known {
        file: "Web Data",
        kind: "chromium-webdata",
        family: "chromium",
        tables: &["meta"],
    },
    Known {
        file: "Top Sites",
        kind: "chromium-topsites",
        family: "chromium",
        tables: &["meta"],
    },
    Known {
        file: "Shortcuts",
        kind: "chromium-shortcuts",
        family: "chromium",
        tables: &["meta"],
    },
    Known {
        file: "Favicons",
        kind: "chromium-favicons",
        family: "chromium",
        tables: &["meta"],
    },
    Known {
        file: "places.sqlite",
        kind: "firefox-places",
        family: "firefox",
        tables: &["moz_places", "moz_historyvisits"],
    },
    Known {
        file: "cookies.sqlite",
        kind: "firefox-cookies",
        family: "firefox",
        tables: &["moz_cookies"],
    },
    Known {
        file: "formhistory.sqlite",
        kind: "firefox-formhistory",
        family: "firefox",
        tables: &["moz_formhistory"],
    },
    Known {
        file: "favicons.sqlite",
        kind: "firefox-favicons",
        family: "firefox",
        tables: &["moz_icons"],
    },
];

/// Other files noted by presence (and hash, unless they store secrets).
/// Session files are left for WEB-12.
pub const MARKED: &[(&str, &str, bool)] = &[
    ("Preferences", "chromium", false),
    ("Secure Preferences", "chromium", false),
    ("Bookmarks", "chromium", false),
    ("prefs.js", "firefox", false),
    ("extensions.json", "firefox", false),
    ("logins.json", "firefox", true),
    ("key4.db", "firefox", true),
];

#[derive(Serialize, Debug, Clone, Default)]
pub struct Database {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webmail: Option<webmail::Review>,
    pub file: &'static str,
    pub kind: &'static str,
    /// Profile ID and kind, the prefix of every record key from this file.
    pub key: String,
    pub size: u64,
    pub sha256: String,
    /// WEB-02 state: "ok", "anomalies" or "rejected".
    pub state: &'static str,
    pub unchanged: bool,
    /// View the tables were read from: "committed" or "base".
    pub view: Option<&'static str>,
    /// Chromium `meta` keys `version` and `last_compatible_version`.
    pub schema_version: Option<i64>,
    pub compatible_version: Option<i64>,
    /// SQLite header user_version (Firefox keeps its schema version here).
    pub user_version: Option<u32>,
    /// "tested", "newer_than_tested", "not_checked" or "unreadable".
    pub version_check: &'static str,
    pub tables: Vec<String>,
    pub tables_missing: Vec<&'static str>,
    /// WEB-13. Minimum structural match, not a browser identification.
    pub chromium_history_layout: Option<bool>,
    /// None when neither table was seen, including unreadable databases.
    pub chromium_downloads_layout: Option<bool>,
    /// WEB-15. The Places schema is independent of the product path hint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub places_visits_layout: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub places_annotations_layout: Option<bool>,
    /// Include hashes of sidecars used to construct the history view.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub history_companions: Vec<set::Companion>,
    /// Codes of the WEB-02 findings for this file.
    pub db_findings: Vec<&'static str>,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct Marked {
    pub file: &'static str,
    pub size: u64,
    /// Absent for credential stores: their content is not read.
    pub sha256: Option<String>,
    pub secret_store: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addons_schema: Option<i64>,
    /// Entries in this file, not installed packages.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_entries: Option<usize>,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct Profile {
    /// P1, P2, … in the order the folders were given.
    pub id: String,
    pub path: String,
    /// "chromium", "firefox", "webcache", "mixed" or "unknown".
    pub family: &'static str,
    /// Path hint only. The product and version cannot be authenticated by History.
    pub browser_basis: &'static str,
    pub browser: &'static str,
    pub user: Option<String>,
    pub profile_name: String,
    /// Preferences /profile/created_by_version. Never the installed version.
    pub creation_version: Option<String>,
    pub creation_version_state: &'static str,
    /// SHA-256 of the history database (History or places.sqlite).
    pub fingerprint: Option<String>,
    pub databases: Vec<Database>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webcache: Option<webcache::WebCache>,
    pub files: Vec<Marked>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<super::packages::Package>,
    pub findings: Vec<Finding>,
}

#[derive(Serialize, Debug)]
pub struct Report {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webmail_rules: Option<webmail::Rules>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_rules: Option<super::extension_rules::Review>,
    pub schema: &'static str,
    /// "ok" or "anomalies".
    pub state: &'static str,
    pub profiles: Vec<Profile>,
    pub findings: Vec<Finding>,
}

fn int(v: &Value) -> Option<i64> {
    match v {
        Value::Int(i) => Some(*i),
        Value::Text(t) => t.trim().parse().ok(),
        _ => None,
    }
}

/// Chromium `meta` version keys of a view.
pub fn meta_versions(
    p: &sqlite::Pager,
    enc: &str,
    entries: &[sqlite::SchemaEntry],
) -> (Option<i64>, Option<i64>) {
    let Some(t) = sqlite::read_table(p, enc, entries, "meta") else {
        return (None, None);
    };
    let (Some(k), Some(v)) = (t.col("key"), t.col("value")) else {
        return (None, None);
    };
    if !t.errors.is_empty() || t.short_rows != 0 {
        return (None, None);
    }
    let get = |name: &str| {
        let mut rows = t.rows.iter().filter(|r| r.1[k].as_text() == Some(name));
        let first = rows.next()?;
        if rows.next().is_some() {
            return None;
        }
        int(&first.1[v])
    };
    (get("version"), get("last_compatible_version"))
}

/// Check the declared columns without decoding visits or URL values.
/// Accept additional columns, but no ambiguous table or column names.
fn history_layout(entries: &[sqlite::SchemaEntry], downloads: bool) -> bool {
    let required: [(&str, &[&str]); 3] = [
        ("meta", &["key", "value"]),
        ("urls", &["id", "url", "last_visit_time"]),
        ("visits", &["id", "url", "visit_time", "transition"]),
    ];
    let extra: [(&str, &[&str]); 2] = [
        (
            "downloads",
            &[
                "id",
                "target_path",
                "start_time",
                "state",
                "danger_type",
                "interrupt_reason",
            ],
        ),
        ("downloads_url_chains", &["id", "chain_index", "url"]),
    ];
    table_layout(
        entries,
        required
            .into_iter()
            .chain(extra.into_iter().filter(|_| downloads)),
    )
}

fn places_layout(entries: &[sqlite::SchemaEntry], annotations: bool) -> bool {
    let required: [(&str, &[&str]); 2] = [
        ("moz_places", &["id", "url"]),
        (
            "moz_historyvisits",
            &["id", "place_id", "visit_date", "visit_type"],
        ),
    ];
    let extra: [(&str, &[&str]); 2] = [
        ("moz_anno_attributes", &["id", "name"]),
        (
            "moz_annos",
            &[
                "id",
                "place_id",
                "anno_attribute_id",
                "content",
                "dateAdded",
                "lastModified",
            ],
        ),
    ];
    table_layout(
        entries,
        required
            .into_iter()
            .chain(extra.into_iter().filter(|_| annotations)),
    )
}

fn table_layout<'a>(
    entries: &[sqlite::SchemaEntry],
    tables: impl Iterator<Item = (&'a str, &'a [&'a str])>,
) -> bool {
    let mut roots = Vec::new();
    for (name, fields) in tables {
        let mut candidates = entries.iter().filter(|e| e.name.eq_ignore_ascii_case(name));
        let Some(e) = candidates.next() else {
            return false;
        };
        if candidates.next().is_some()
            || e.kind != "table"
            || !e.tbl_name.eq_ignore_ascii_case(name)
            || e.rootpage <= 1
            || roots.contains(&e.rootpage)
        {
            return false;
        }
        roots.push(e.rootpage);
        let Some(cols) = e.sql.as_deref().and_then(sqlite::columns) else {
            return false;
        };
        if !matches!(name, "meta" | "downloads_url_chains")
            && !cols
                .rowid_alias
                .and_then(|i| cols.names.get(i))
                .is_some_and(|field| field.eq_ignore_ascii_case("id"))
        {
            return false;
        }
        if cols.without_rowid
            || fields.iter().any(|field| {
                cols.names
                    .iter()
                    .filter(|n| n.eq_ignore_ascii_case(field))
                    .count()
                    != 1
            })
        {
            return false;
        }
    }
    true
}

fn database(
    id: &str,
    k: &Known,
    path: &Path,
    f: &mut Vec<Finding>,
    mail: Option<&webmail::Rules>,
) -> Result<Database> {
    let l = set::load(path)?;
    let r = &l.report;
    let mut d = Database {
        file: k.file,
        kind: k.kind,
        key: format!("{id}/{}", k.kind),
        size: r.size,
        sha256: r.sha256.clone(),
        state: r.state,
        unchanged: r.unchanged,
        version_check: "unreadable",
        db_findings: r.findings.iter().map(|x| x.code).collect(),
        ..Database::default()
    };
    if r.state != "ok" {
        f.push(Finding::anomaly(
            "db_anomalies",
            format!(
                "{}: WEB-02 read “{}” ({})",
                k.file,
                r.state,
                d.db_findings.join(", ")
            ),
        ));
    }
    if k.kind == "chromium-history" {
        d.chromium_history_layout = Some(false);
    } else if k.kind == "firefox-places" {
        d.places_visits_layout = Some(false);
    }
    if matches!(k.kind, "chromium-history" | "firefox-places") {
        d.history_companions = r.companions.iter().filter(|c| c.present).cloned().collect();
    }
    let Some((view, p)) = l.pager() else {
        return Ok(d);
    };
    let h = r.header.as_ref().expect("header of the database read");
    d.view = Some(view);
    d.user_version = Some(h.user_version);
    let (entries, schema_errors) = sqlite::schema(&p, h.text_encoding);
    d.tables = entries
        .iter()
        .filter(|e| e.kind == "table")
        .map(|e| e.name.clone())
        .collect();
    d.tables_missing = k
        .tables
        .iter()
        .copied()
        .filter(|t| !d.tables.iter().any(|x| x.eq_ignore_ascii_case(t)))
        .collect();
    if !d.tables_missing.is_empty() {
        f.push(Finding::anomaly(
            "tables_missing",
            format!(
                "{}: tables {} expected for {} are missing",
                k.file,
                d.tables_missing.join(", "),
                k.kind
            ),
        ));
    }
    if k.family == "chromium" {
        (d.schema_version, d.compatible_version) = meta_versions(&p, h.text_encoding, &entries);
    }
    if k.kind == "chromium-history" {
        let layout = schema_errors.is_empty() && history_layout(&entries, false);
        let versions = matches!((d.schema_version, d.compatible_version),
            (Some(v), Some(c)) if c > 0 && c <= v && v <= CHROMIUM_HISTORY_TESTED);
        d.chromium_history_layout = Some(layout && versions && r.state == "ok" && r.unchanged);
        if entries.iter().any(|e| {
            e.name.eq_ignore_ascii_case("downloads")
                || e.name.eq_ignore_ascii_case("downloads_url_chains")
        }) {
            let valid = d.chromium_history_layout == Some(true) && history_layout(&entries, true);
            d.chromium_downloads_layout = Some(valid);
            if !valid {
                f.push(Finding::anomaly(
                    "downloads_layout_unconfirmed",
                    "History has an incomplete or unconfirmed layout of download and address tables.".into(),
                ));
            }
        }
        if !layout || !versions {
            f.push(Finding::anomaly(
                "history_layout_unconfirmed",
                "History does not meet the Chromium table layout, column or version requirements"
                    .into(),
            ));
        }
    }
    if k.kind == "firefox-places" {
        let valid = schema_errors.is_empty()
            && r.state == "ok"
            && r.unchanged
            && (1..=FIREFOX_PLACES_TESTED).contains(&i64::from(h.user_version))
            && places_layout(&entries, false);
        d.places_visits_layout = Some(valid);
        if !valid {
            f.push(Finding::anomaly(
                "places_layout_unconfirmed",
                "Layout of the Places visit tables or schema version not confirmed.".into(),
            ));
        }
        if entries.iter().any(|e| {
            e.name.eq_ignore_ascii_case("moz_annos")
                || e.name.eq_ignore_ascii_case("moz_anno_attributes")
        }) {
            let complete = valid && places_layout(&entries, true);
            d.places_annotations_layout = Some(complete);
            if !complete {
                f.push(Finding::anomaly(
                    "places_annotations_unconfirmed",
                    "Layout of the Places download annotation tables not confirmed.".into(),
                ));
            }
        }
    }
    d.version_check = match (k.kind, d.schema_version) {
        ("chromium-history", Some(v)) if v <= 0 => "unreadable",
        ("chromium-history", Some(v)) if v <= CHROMIUM_HISTORY_TESTED => "tested",
        ("chromium-history", Some(v)) => {
            f.push(Finding::anomaly(
                "schema_newer",
                format!(
                    "History: schema version {v} is newer than the tested {CHROMIUM_HISTORY_TESTED}; columns read by name, missing ones marked"
                ),
            ));
            "newer_than_tested"
        }
        ("chromium-history", None) => {
            f.push(Finding::anomaly(
                "schema_version_missing",
                "History: no version in the meta table".into(),
            ));
            "unreadable"
        }
        ("firefox-places", _) => match h.user_version {
            0 => {
                f.push(Finding::anomaly(
                    "schema_version_missing",
                    "places.sqlite: user_version is 0, no schema version".into(),
                ));
                "unreadable"
            }
            v if i64::from(v) <= FIREFOX_PLACES_TESTED => "tested",
            v => {
                f.push(Finding::anomaly(
                    "schema_newer",
                    format!(
                        "places.sqlite: schema version {v} is newer than the tested {FIREFOX_PLACES_TESTED}; columns read by name, missing ones marked"
                    ),
                ));
                "newer_than_tested"
            }
        },
        _ => "not_checked",
    };
    if let Some(map) = mail
        && (d.chromium_history_layout == Some(true) || d.places_visits_layout == Some(true))
    {
        d.webmail = map.scan(
            id,
            k.kind == "chromium-history",
            &p,
            h.text_encoding,
            &entries,
        );
        if d.webmail
            .as_ref()
            .is_none_or(|review| review.incomplete > 0)
        {
            f.push(Finding::anomaly("webmail_incomplete",format!("{} · incomplete visit read or no unambiguous link to an address, time or type.",k.file)));
        }
    }
    Ok(d)
}

fn hash_file(p: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h)?;
    Ok(format!("{:x}", h.finalize()))
}

/// One folder as profile `id`.
pub fn examine(id: &str, dir: &Path) -> Result<Profile> {
    examine_with_mail(id, dir, None)
}
fn examine_with_mail(id: &str, dir: &Path, mail: Option<&webmail::Rules>) -> Result<Profile> {
    if !std::fs::metadata(dir)?.is_dir() {
        return Err(Error::Invalid(format!(
            "WEB [not_dir]: {} is not a profile folder",
            dir.display()
        )));
    }
    let mut p = Profile {
        id: id.into(),
        path: dir.display().to_string(),
        browser: browser_of(dir),
        creation_version_state: "no_preferences",
        user: user_of(dir),
        profile_name: profile_name(dir),
        ..Profile::default()
    };
    p.browser_basis = if p.browser == "unknown" {
        "unknown"
    } else {
        "path_only"
    };
    let mut families = BTreeMap::new();
    for k in DATABASES {
        let path = dir.join(k.file);
        match std::fs::metadata(&path) {
            Ok(m) if m.is_file() => (),
            Ok(_) => {
                p.findings.push(Finding::anomaly(
                    "database_not_file",
                    format!("{} is not a file.", k.file),
                ));
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        }
        *families.entry(k.family).or_insert(0) += 1;
        let d = database(id, k, &path, &mut p.findings, mail)?;
        if matches!(k.kind, "chromium-history" | "firefox-places") {
            p.fingerprint = Some(d.sha256.clone());
        }
        p.databases.push(d);
    }
    if mail.is_some() && !p.databases.iter().any(|d| d.webmail.is_some()) {
        p.findings.push(Finding::anomaly(
            "webmail_unavailable",
            "No readable Chromium or Places history to assess mail traces.".into(),
        ));
    }
    let mut index = super::packages::Index::default();
    for &(file, family, secret) in MARKED {
        let path = dir.join(file);
        let m = match std::fs::metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        let preferences = matches!(
            file,
            "Preferences" | "Secure Preferences" | "extensions.json"
        );
        let mut addons_schema = None;
        let mut extension_entries = None;
        if !m.is_file() {
            if preferences {
                if file == "Preferences" {
                    p.creation_version_state = "not_file";
                }
                p.findings.push(Finding::anomaly(
                    "preferences_not_file",
                    format!("{file} is not a file."),
                ));
            }
            continue;
        }
        *families.entry(family).or_insert(0) += 1;
        let mut size = m.len();
        let sha256 = if secret {
            None
        } else if preferences {
            let limit = super::columns::JSON_BYTES_MAX;
            if size > limit {
                if file == "Preferences" {
                    p.creation_version_state = "too_large";
                }
                p.findings.push(Finding::anomaly(
                    "preferences_too_large",
                    format!(
                        "{file} exceeds the limit of {limit} B. Only the checksum was checked."
                    ),
                ));
                let (length, digest) = crate::storage::fingerprint(&path, usize::MAX)?;
                size = length as u64;
                Some(digest)
            } else {
                let bytes = crate::storage::read(&path, limit as usize)?;
                size = bytes.len() as u64;
                if file == "extensions.json" {
                    match super::profile_version::addon_index(&bytes) {
                        Ok((version, Some(n))) => {
                            addons_schema = version;
                            extension_entries = Some(n);
                            super::check_version(
                                file,
                                version,
                                super::sources::FIREFOX_ADDONS_TESTED,
                                &mut p.findings,
                            );
                        }
                        _ => p.findings.push(Finding::anomaly(
                            "extension_index_invalid",
                            "extensions.json has an ambiguous or incomplete add-on list.".into(),
                        )),
                    }
                } else {
                    match super::profile_version::extension_count(&bytes) {
                        Ok(n) => {
                            extension_entries = n;
                            if let Some(count) = n {
                                index.add(file, &bytes, count);
                            }
                        }
                        Err(_) => p.findings.push(Finding::anomaly(
                            "extension_index_invalid",
                            format!("{file} has an invalid format or an ambiguous add-on list."),
                        )),
                    }
                }
                if file == "Preferences" {
                    (p.creation_version_state, p.creation_version) =
                        super::profile_version::parse(&bytes);
                    if p.creation_version_state == "invalid" {
                        p.findings.push(Finding::anomaly(
                            "creation_version_invalid",
                            "Invalid Preferences file or ambiguous profile creation version."
                                .into(),
                        ));
                    }
                }
                Some(crate::hash(&bytes))
            }
        } else {
            Some(hash_file(&path)?)
        };
        p.files.push(Marked {
            file,
            size,
            sha256,
            secret_store: secret,
            extension_entries,
            addons_schema,
        });
        if secret {
            p.findings.push(Finding::info(
                "secret_store_present",
                format!("{file}: credential store present, content not read (“metadata without secrets” mode)"),
            ));
        }
    }
    if families.contains_key("chromium") || !families.contains_key("firefox") {
        index.inspect(dir, &mut p);
    }
    let legacy = dir.join(webcache::FILE);
    match std::fs::symlink_metadata(&legacy) {
        Ok(m) if m.is_file() => {
            let cache = webcache::inspect(&crate::storage::local(&legacy)?, id, &mut p.findings)?;
            if families.is_empty() {
                p.fingerprint = Some(cache.sha256.clone());
            } else {
                p.findings.push(Finding::anomaly(
                    "webcache_mixed",
                    "WebCache and files of another family in one folder. Entries stay separate."
                        .into(),
                ));
            }
            p.webcache = Some(cache);
        }
        Ok(_) => p.findings.push(Finding::anomaly(
            "database_not_file",
            "WebCacheV01.dat is not a regular file.".into(),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    p.family = match (
        families.contains_key("chromium"),
        families.contains_key("firefox"),
    ) {
        (false, false) if p.webcache.is_some() => "webcache",
        _ if p.webcache.is_some() => "mixed",
        (true, false) => "chromium",
        (false, true) => "firefox",
        (true, true) => {
            p.findings.push(Finding::anomaly(
                "family_mixed",
                "The folder has both Chromium and Firefox files".into(),
            ));
            "mixed"
        }
        (false, false) => {
            p.findings.push(Finding::anomaly(
                "no_browser_files",
                "The folder has no known browser profile files".into(),
            ));
            "unknown"
        }
    };
    let variant = matches!(
        p.browser,
        "yandex"
            | "avast-secure"
            | "avg-secure"
            | "comodo-dragon"
            | "duckduckgo-webview2"
            | "duckduckgo-cef"
    );
    if variant {
        check_variant_sources(&mut p);
    }
    if variant
        || matches!(
            p.browser,
            "chrome"
                | "chrome-beta"
                | "chrome-dev"
                | "chrome-canary"
                | "edge"
                | "chromium"
                | "brave"
                | "opera"
                | "opera-gx"
                | "vivaldi"
        )
    {
        p.findings.push(Finding::info("browser_path_hint",
            "Brand and channel come from the path only. The History layout does not confirm the product or its version.".into()));
        if p.family == "firefox" {
            p.findings.push(Finding::anomaly(
                "browser_path_conflict",
                "Firefox files in a path typical of the Chromium family".into(),
            ));
        }
    }
    let places_hint = matches!(
        p.browser,
        "firefox" | "librewolf" | "waterfox" | "tor-browser" | "pale-moon" | "zen"
    );
    if places_hint {
        p.findings.push(Finding::info(
            "browser_path_hint",
            "The name comes from the path only. Places does not confirm the product or its version.".into(),
        ));
        if p.family == "chromium" {
            p.findings.push(Finding::anomaly(
                "browser_path_conflict",
                "Chromium files in a path typical of the Firefox family.".into(),
            ));
        }
    }
    if places_hint || matches!(p.family, "firefox" | "mixed") {
        p.findings.push(Finding::info(
            "history_scope",
            "The absence of persistent history does not prove that there was no activity.".into(),
        ));
        if !p.databases.iter().any(|d| d.file == "places.sqlite") {
            p.findings.push(Finding::info(
                "places_absent",
                "No places.sqlite in the copy. Visits and downloads not determined.".into(),
            ));
        }
    }
    if p.browser == "unknown" && p.family != "unknown" {
        p.findings.push(Finding::info(
            "browser_unknown",
            format!(
                "The path does not indicate a browser; family from files: {}",
                p.family
            ),
        ));
    }
    if p.family != "unknown" && p.fingerprint.is_none() {
        p.findings.push(Finding::info(
            "history_absent",
            "Profile without a history database (History or places.sqlite)".into(),
        ));
    }
    Ok(p)
}

/// WEB-16 checks three sources independently. Only count the Chromium
/// dictionaries, never substitute a Firefox list or add the two counts.
fn check_variant_sources(p: &mut Profile) {
    if p.browser == "duckduckgo-webview2" {
        p.findings.push(Finding::info("webview_scope",
            "Older EBWebView layout. It does not cover DuckDuckGo data in CEF format or the application's full history.".into()));
    }
    if p.browser == "duckduckgo-cef" {
        p.findings.push(Finding::info(
            "ddg_history_scope",
            super::DDG_HISTORY.into(),
        ));
    }
    match p.databases.iter().find(|db| db.file == "History") {
        None => p.findings.push(Finding::anomaly(
            "variant_history_unavailable",
            "No History file in the examined layout. Visits and downloads not determined.".into(),
        )),
        Some(db) if db.chromium_downloads_layout.is_none() => p.findings.push(Finding::anomaly(
            "variant_downloads_unavailable",
            "Presence of download tables not confirmed. Download count not determined.".into(),
        )),
        _ => (),
    }
    let mut indexes = p
        .files
        .iter()
        .filter(|file| matches!(file.file, "Preferences" | "Secure Preferences"))
        .filter_map(|file| file.extension_entries);
    match indexes.next() {
        None => p.findings.push(Finding::anomaly("variant_index_unavailable",
            "No unambiguous extensions.settings list obtained. Availability of add-on metadata not determined.".into())),
        Some(0) if indexes.all(|count| count == 0) => p.findings.push(Finding::info("variant_index_empty",
            "The extensions.settings lists read are empty. This does not determine whether add-ons are present.".into())),
        Some(_) => p.findings.push(Finding::info("variant_index_present",
            "extensions.settings keys available. An entry does not confirm installation or use of an add-on.".into())),
    }
}

/// Folders in the given order as P1, P2, …
pub fn classify(dirs: &[PathBuf]) -> Result<Report> {
    classify_with_rules(dirs, None, None)
}

pub(crate) fn classify_with_rules(
    dirs: &[PathBuf],
    file: Option<&Path>,
    mail: Option<&Path>,
) -> Result<Report> {
    let rules = super::extension_rules::Rules::load(file)?;
    let mut r = Report {
        webmail_rules: mail.map(webmail::Rules::load).transpose()?,
        extension_rules: None,
        schema: SCHEMA,
        state: "ok",
        profiles: Vec::new(),
        findings: Vec::new(),
    };
    let mut seen: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut prints: BTreeMap<String, String> = BTreeMap::new();
    for (i, d) in dirs.iter().enumerate() {
        let id = format!("P{}", i + 1);
        let p = examine_with_mail(&id, d, r.webmail_rules.as_ref())?;
        let canon = std::fs::canonicalize(d)?;
        if let Some(first) = seen.get(&canon) {
            r.findings.push(Finding::anomaly(
                "profile_repeated",
                format!("{id} is the same folder as {first}"),
            ));
        } else {
            seen.insert(canon, id.clone());
            if let Some(fp) = &p.fingerprint {
                if let Some(first) = prints.get(fp) {
                    r.findings.push(Finding::anomaly(
                        "profile_duplicate",
                        format!(
                            "{id} has a history database identical to {first} (same SHA-256 checksum)"
                        ),
                    ));
                } else {
                    prints.insert(fp.clone(), id.clone());
                }
            }
        }
        r.profiles.push(p);
    }
    super::permissions::compare(&mut r);
    super::lifecycle::compare(&mut r);
    if file.is_some() || r.profiles.iter().any(|p| !p.packages.is_empty()) {
        r.extension_rules = Some(rules.review(&r.profiles));
    }
    let any = r.findings.iter().any(|x| x.kind == "anomaly")
        || r.profiles
            .iter()
            .flat_map(|p| &p.findings)
            .any(|x| x.kind == "anomaly");
    if any {
        r.state = "anomalies";
    }
    Ok(r)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::evtx::sample::{Dir, dir};
    use crate::sqlite::synth::Db;

    pub(crate) const URLS: &str = "CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,title LONGVARCHAR,visit_count INTEGER DEFAULT 0 NOT NULL,typed_count INTEGER DEFAULT 0 NOT NULL,last_visit_time INTEGER NOT NULL,hidden INTEGER DEFAULT 0 NOT NULL)";
    pub(crate) const VISITS: &str = "CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT,url INTEGER NOT NULL,visit_time INTEGER NOT NULL,from_visit INTEGER,external_referrer_url TEXT,transition INTEGER DEFAULT 0 NOT NULL,segment_id INTEGER,visit_duration INTEGER DEFAULT 0 NOT NULL,incremented_omnibox_typed_score BOOLEAN DEFAULT FALSE NOT NULL,opener_visit INTEGER,originator_cache_guid TEXT,originator_visit_id INTEGER,originator_from_visit INTEGER,originator_opener_visit INTEGER,is_known_to_sync BOOLEAN DEFAULT FALSE NOT NULL,consider_for_ntp_most_visited BOOLEAN DEFAULT FALSE NOT NULL)";
    pub(crate) const META: &str =
        "CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)";

    pub(crate) fn meta(version: i64) -> Vec<(i64, Vec<Value>)> {
        vec![
            (1, vec![Value::Text("mmap_status".into()), Value::Int(-1)]),
            (2, vec![Value::Text("version".into()), Value::Int(version)]),
            (
                3,
                vec![
                    Value::Text("last_compatible_version".into()),
                    Value::Int(16),
                ],
            ),
        ]
    }

    pub(crate) fn history(version: i64, visits: Vec<(i64, Vec<Value>)>) -> Db {
        let mut d = Db::new(4096);
        d.table("meta", META, meta(version));
        d.table("urls", URLS, vec![]);
        d.table("visits", VISITS, visits);
        d
    }

    pub(crate) fn folder(root: &Dir, rel: &str) -> PathBuf {
        let p = root.0.join(rel);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn chromium_and_firefox_profiles_are_told_apart() {
        let d = dir("web-profile");
        let chrome = folder(
            &d,
            "Users/jan/AppData/Local/Google/Chrome/User Data/Default",
        );
        std::fs::write(chrome.join("History"), history(70, vec![]).bytes()).unwrap();
        std::fs::write(chrome.join("Preferences"), b"{}").unwrap();
        let mut c = Db::new(1024);
        c.table("meta", META, meta(24));
        c.table(
            "cookies",
            "CREATE TABLE cookies(creation_utc INTEGER NOT NULL,host_key TEXT NOT NULL,name TEXT NOT NULL,value TEXT NOT NULL,encrypted_value BLOB NOT NULL)",
            vec![],
        );
        std::fs::create_dir_all(chrome.join("Network")).unwrap();
        std::fs::write(chrome.join("Network/Cookies"), c.bytes()).unwrap();
        let fx = folder(
            &d,
            "Users/ola/AppData/Roaming/Mozilla/Firefox/Profiles/ab12.default-release",
        );
        let mut pl = Db::new(1024);
        pl.user_version = 77;
        pl.table(
            "moz_places",
            "CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url LONGVARCHAR)",
            vec![],
        );
        pl.table(
            "moz_historyvisits",
            "CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,place_id INTEGER,visit_date INTEGER,visit_type INTEGER)",
            vec![],
        );
        std::fs::write(fx.join("places.sqlite"), pl.bytes()).unwrap();
        std::fs::write(fx.join("logins.json"), b"{\"logins\":[]}").unwrap();
        let empty = folder(&d, "pusty");
        let r = classify(&[chrome.clone(), fx.clone(), empty]).unwrap();
        let [a, b, e] = &r.profiles[..] else {
            panic!("trzy profile")
        };
        assert_eq!(
            (a.id.as_str(), a.family, a.browser),
            ("P1", "chromium", "chrome")
        );
        assert_eq!(a.user.as_deref(), Some("jan"));
        assert_eq!(a.profile_name, "Default");
        let h = &a.databases[0];
        assert_eq!(
            (h.kind, h.key.as_str()),
            ("chromium-history", "P1/chromium-history")
        );
        assert_eq!(
            (h.schema_version, h.compatible_version),
            (Some(70), Some(16))
        );
        assert_eq!((h.version_check, h.view), ("tested", Some("base")));
        assert_eq!(a.fingerprint.as_deref(), Some(h.sha256.as_str()));
        let ck = &a.databases[1];
        assert_eq!((ck.file, ck.schema_version), ("Network/Cookies", Some(24)));
        assert_eq!(ck.tables, ["meta", "cookies"]);
        assert!(a.files[0].sha256.is_some());
        assert_eq!(
            (b.id.as_str(), b.family, b.browser),
            ("P2", "firefox", "firefox")
        );
        let pl = &b.databases[0];
        assert_eq!((pl.user_version, pl.version_check), (Some(77), "tested"));
        let lj = &b.files[0];
        assert!(lj.secret_store && lj.sha256.is_none() && lj.size > 0);
        assert!(b.findings.iter().any(|f| f.code == "secret_store_present"));
        assert_eq!(e.family, "unknown");
        assert!(e.findings.iter().any(|f| f.code == "no_browser_files"));
        assert_eq!(r.state, "anomalies");
        let ok = classify(&[chrome.clone(), fx]).unwrap();
        assert_eq!(ok.state, "ok", "{:?}", ok.findings);
        let again = classify(&[chrome.clone(), chrome.clone()]).unwrap();
        assert!(again.findings.iter().any(|f| f.code == "profile_repeated"));
        let copy = folder(&d, "kopia/Default");
        std::fs::copy(chrome.join("History"), copy.join("History")).unwrap();
        let dup = classify(&[chrome, copy]).unwrap();
        assert!(dup.findings.iter().any(|f| f.code == "profile_duplicate"));
        assert_eq!(dup.profiles[1].browser, "unknown");
        assert!(
            dup.profiles[1]
                .findings
                .iter()
                .any(|f| f.code == "browser_unknown")
        );
    }

    #[test]
    fn channels_keep_colliding_visits_separate() {
        use crate::web::visits::{
            self,
            tests::{profile_a, profile_b},
        };
        let root = dir("web13");
        for (parent, hint) in [
            ("Google/Chrome", "chrome"),
            ("Google/Chrome Beta", "chrome-beta"),
            ("Google/Chrome Dev", "chrome-dev"),
            ("Google/Chrome SxS", "chrome-canary"),
            ("Microsoft/Edge", "edge"),
            ("Chromium", "chromium"),
        ] {
            let paths = ["A", "B"].map(|id| {
                folder(
                    &root,
                    &format!("Google/Chrome Beta/{id}/{parent}/User Data/Default"),
                )
            });
            for (p, db) in paths.iter().zip([profile_a(), profile_b()]) {
                std::fs::write(p.join("History"), db.bytes()).unwrap();
            }
            let r = classify(&paths).unwrap();
            assert_eq!(r.state, "ok", "{:?}", r.profiles);
            let v = visits::read(&paths).unwrap();
            for (i, p) in r.profiles.iter().enumerate() {
                assert_eq!(
                    (p.browser, p.browser_basis, p.profile_name.as_str()),
                    (hint, "path_only", "Default")
                );
                assert_eq!(p.databases[0].chromium_history_layout, Some(true));
                assert_eq!(v.profiles[i].browser, hint);
                assert_eq!(
                    v.profiles[i].visits[0].key,
                    format!("P{}/history/visits/1", i + 1)
                );
                assert_eq!(p.databases[0].sha256, v.profiles[i].databases[0].sha256);
            }
            assert_ne!(v.profiles[0].visits[0].url, v.profiles[1].visits[0].url);
            std::fs::write(paths[0].join("History"), [0; 4096]).unwrap();
            let bad = classify(&paths).unwrap();
            assert_eq!(bad.state, "anomalies");
            assert_eq!(
                bad.profiles[0].databases[0].chromium_history_layout,
                Some(false)
            );
            assert_eq!(
                bad.profiles[1].databases[0].chromium_history_layout,
                Some(true)
            );
        }
    }

    #[test]
    fn places_products_keep_separate_sources() {
        use crate::web::{downloads, firefox_dl, sources, visits};
        let root = dir("web15");
        let cases = [
            ("Mozilla/Firefox/Profiles/lab", "firefox"),
            ("LibreWolf/Profiles/lab", "librewolf"),
            ("Waterfox/Profiles/lab", "waterfox"),
            (
                "Browser/TorBrowser/Data/Browser/profile.default",
                "tor-browser",
            ),
            ("Moonchild Productions/Pale Moon/Profiles/lab", "pale-moon"),
            ("Zen/Profiles/lab", "zen"),
        ];
        let paths = cases.map(|(path, _)| folder(&root, path));
        for (i, p) in paths.iter().enumerate() {
            let mut db = firefox_dl::tests::fx_downloads();
            db.rows("moz_places").retain(|(n, _)| *n == 10);
            db.rows("moz_places")[0].1[1] = Value::Text(format!("https://p{i}.example/"));
            db.rows("moz_historyvisits").retain(|(n, _)| *n == 20);
            db.rows("moz_annos").retain(|(n, _)| *n <= 2);
            std::fs::write(p.join("places.sqlite"), db.bytes()).unwrap();
            let addon = serde_json::json!({"schemaVersion":37,"addons":[{"id":"one@example.org","defaultLocale":{"name":cases[i].1},"other":"LAB-OMIT"}]});
            std::fs::write(p.join("extensions.json"), addon.to_string()).unwrap();
        }
        let r = classify(&paths).unwrap();
        let v = visits::read(&paths).unwrap();
        let d = downloads::read(&paths).unwrap();
        let x = sources::read(&paths).unwrap();
        assert_eq!(
            (r.state, v.state, d.state, x.state),
            ("ok", "ok", "ok", "ok")
        );
        assert!(!r.summary().contains("LAB-OMIT"));
        for (i, (_, hint)) in cases.into_iter().enumerate() {
            let pid = format!("P{}", i + 1);
            let p = &r.profiles[i];
            assert_eq!((p.browser, p.browser_basis), (hint, "path_only"));
            assert_eq!(p.databases[0].places_visits_layout, Some(true));
            assert_eq!(p.databases[0].places_annotations_layout, Some(true));
            assert_eq!(p.files[0].extension_entries, Some(1));
            assert_eq!(p.files[0].addons_schema, Some(37));
            assert_eq!(v.profiles[i].browser, hint);
            let visit = &v.profiles[i].visits[0];
            assert_eq!(visit.key, format!("{pid}/places/moz_historyvisits/20"));
            assert_eq!(d.profiles[i].browser, hint);
            let dl = &d.profiles[i].downloads[0];
            assert_eq!(dl.key, format!("{pid}/places/moz_places/10/download"));
            assert_eq!(dl.completion, "complete");
            assert_eq!(dl.source_url, visit.url);
            assert_eq!(dl.source_url, Some(format!("https://p{i}.example/")));
            let e = &x.profiles[i].extensions[0];
            assert_eq!((e.browser, e.name.as_deref()), (hint, Some(hint)));
            assert_eq!(e.key, format!("{pid}/extensions.json/0"));
        }
    }

    #[test]
    fn places_no_history_and_unconfirmed_layouts() {
        use crate::web::firefox_dl::tests::fx_downloads;
        for path in [
            "Pale Moon/Profiles/lab",
            "Zen/profile",
            "TorBrowser/Data/Browser/profile.default.old",
            "TorBrowser/Profiles/lab",
        ] {
            assert_eq!(browser_of(Path::new(path)), "unknown");
        }
        let root = dir("web15-absent");
        let path = folder(&root, "TorBrowser/Data/Browser/profile.default");
        std::fs::write(
            path.join("extensions.json"),
            br#"{"schemaVersion":37,"addons":[]}"#,
        )
        .unwrap();
        let paths = std::slice::from_ref(&path);
        let empty = classify(paths).unwrap();
        assert!(empty.summary().contains(
            "The absence of persistent history does not prove that there was no activity."
        ));
        assert!(empty.summary().contains("places_absent"));
        assert_eq!(empty.profiles[0].files[0].extension_entries, Some(0));
        let mut db = fx_downloads();
        db.tables.retain(|t| t.name != "moz_anno_attributes");
        std::fs::write(path.join("places.sqlite"), db.bytes()).unwrap();
        let bad = classify(paths).unwrap();
        assert_eq!(bad.state, "anomalies");
        assert_eq!(
            bad.profiles[0].databases[0].places_annotations_layout,
            Some(false)
        );
        db.tables.retain(|t| t.name != "moz_annos");
        db.tables[0].sql = db.tables[0]
            .sql
            .replace("INTEGER PRIMARY KEY", "INT PRIMARY KEY");
        std::fs::write(path.join("places.sqlite"), db.bytes()).unwrap();
        let bad = classify(paths).unwrap();
        assert!(bad.summary().contains("places_layout_unconfirmed"));
        assert_eq!(bad.profiles[0].databases[0].places_annotations_layout, None);
        let other = folder(&root, "Zen/Profiles/x");
        std::fs::write(other.join("History"), history(70, vec![]).bytes()).unwrap();
        assert!(
            classify(&[other])
                .unwrap()
                .summary()
                .contains("browser_path_conflict")
        );
    }

    #[test]
    fn ambiguous_addon_index_has_no_winner() {
        let root = dir("web15-index");
        let path = folder(&root, "Zen/Profiles/lab");
        let paths = std::slice::from_ref(&path);
        for text in [
            r#"{"addons":[{"id":"one","i\u0064":"two"}]}"#,
            r#"{"addons":[],"add\u006fns":[{"id":"one"}]}"#,
            r#"{"schemaVersion":37,"schemaVersion":38,"addons":[]}"#,
            r#"{"addons":[{"id":""}]}"#,
            r#"{"schemaVersion":0,"addons":[]}"#,
        ] {
            std::fs::write(path.join("extensions.json"), text).unwrap();
            let r = classify(paths).unwrap();
            assert!(r.summary().contains("extension_index_invalid"), "{text}");
            assert_eq!(r.profiles[0].files[0].extension_entries, None);
            let x = crate::web::sources::read(paths).unwrap();
            assert_eq!(x.state, "anomalies");
            assert!(x.profiles[0].extensions.is_empty());
        }
    }

    #[test]
    fn four_variants_keep_separate_record_keys() {
        let root = dir("web14");
        let cases = [
            ("BraveSoftware/Brave-Browser/User Data/Default", "brave"),
            ("Opera Software/Opera Stable/Default", "opera"),
            ("Opera Software/Opera GX Stable/Default", "opera-gx"),
            ("Vivaldi/User Data/Default", "vivaldi"),
        ];
        check_record_keys(&root, cases);
    }

    const VARIANTS: [(&str, &str); 6] = [
        ("Yandex/YandexBrowser/User Data/Default", "yandex"),
        ("Avast Software/Browser/User Data/Profile 2", "avast-secure"),
        ("AVG/Browser/User Data/Default", "avg-secure"),
        ("COMODO/Dragon/User Data/Profile 1", "comodo-dragon"),
        (
            "Packages/DuckDuckGo.DesktopBrowser_ya2fgkz3nks94/LocalState/EBWebView/Default",
            "duckduckgo-webview2",
        ),
        (
            "Packages/DuckDuckGo.DesktopBrowser_ya2fgkz3nks94/LocalState/DDGWebView/Default",
            "duckduckgo-cef",
        ),
    ];

    #[test]
    fn variant_records_stay_with_their_profile() {
        check_record_keys(&dir("web16"), VARIANTS);
    }

    fn check_record_keys<const N: usize>(root: &Dir, cases: [(&str, &str); N]) {
        use crate::web::{downloads, sources, visits};
        let paths = cases.map(|(path, _)| folder(root, path));
        for (i, p) in paths.iter().enumerate() {
            let mut db = downloads::tests::profile();
            db.table(
                "visits",
                VISITS,
                vec![visits::tests::visit(1, 1, visits::tests::T0, 1, 0)],
            );
            *db.rows("urls") = vec![visits::tests::url(
                1,
                &format!("https://p{i}.example/"),
                "A",
            )];
            std::fs::write(p.join("History"), db.bytes()).unwrap();
            let prefs = serde_json::json!({"extensions":{"settings":{"aaaabbbbccccddddeeeeffffgggghhhh":{"manifest":{"name":cases[i].1,"version":"1.0","key":"LAB-OMIT"}}}}});
            std::fs::write(p.join("Secure Preferences"), prefs.to_string()).unwrap();
        }
        let r = classify(&paths).unwrap();
        let v = visits::read(&paths).unwrap();
        let d = downloads::read(&paths).unwrap();
        let x = sources::read(&paths).unwrap();
        assert_eq!(
            (r.state, v.state, d.state, x.state),
            ("ok", "ok", "ok", "ok")
        );
        for (i, (_, hint)) in cases.into_iter().enumerate() {
            let pid = format!("P{}", i + 1);
            let p = &r.profiles[i];
            assert_eq!(p.browser, hint);
            assert_eq!(p.databases[0].chromium_downloads_layout, Some(true));
            assert_eq!(p.files[0].extension_entries, Some(1));
            assert_eq!(v.profiles[i].browser, hint);
            assert_eq!(
                v.profiles[i].visits[0].key,
                format!("{pid}/history/visits/1")
            );
            assert_eq!(d.profiles[i].browser, hint);
            assert_eq!(
                d.profiles[i].downloads[0].key,
                format!("{pid}/history/downloads/1")
            );
            let e = &x.profiles[i].extensions[0];
            assert_eq!(
                (e.browser, e.profile.as_str(), e.name.as_deref()),
                (hint, pid.as_str(), Some(hint))
            );
            assert_eq!(
                p.files[0].sha256.as_ref(),
                Some(&x.profiles[i].files[0].sha256)
            );
        }
        assert!(!serde_json::to_string(&x).unwrap().contains("LAB-OMIT"));
    }

    #[test]
    fn variant_scope_and_missing_sources() {
        let root = dir("web16-scope");
        for (path, hint) in VARIANTS {
            let d = folder(&root, path);
            let check = || examine("P1", &d).unwrap();
            let has = |p: &Profile, code: &str| p.findings.iter().any(|f| f.code == code);
            std::fs::write(
                d.join("extensions.json"),
                r#"{"schemaVersion":37,"addons":[]}"#,
            )
            .unwrap();
            let p = check();
            assert_eq!(p.browser, hint);
            assert!(has(&p, "browser_path_conflict"));
            assert!(has(&p, "variant_history_unavailable"));
            assert!(has(&p, "variant_index_unavailable"));
            assert_eq!(has(&p, "webview_scope"), hint == "duckduckgo-webview2");
            assert_eq!(has(&p, "ddg_history_scope"), hint == "duckduckgo-cef");
            std::fs::remove_file(d.join("extensions.json")).unwrap();
            std::fs::write(d.join("History"), history(70, vec![]).bytes()).unwrap();
            std::fs::write(d.join("Preferences"), r#"{"extensions":{"settings":{}}}"#).unwrap();
            let p = check();
            assert_eq!(p.databases[0].chromium_history_layout, Some(true));
            assert!(has(&p, "variant_downloads_unavailable"));
            assert!(has(&p, "variant_index_empty"));
            std::fs::write(
                d.join("Secure Preferences"),
                r#"{"extensions":{"settings":{"id":{}}}}"#,
            )
            .unwrap();
            let p = check();
            assert!(has(&p, "variant_index_present"));
            assert!(!has(&p, "variant_index_empty"));
            std::fs::write(d.join("History"), history(999, vec![]).bytes()).unwrap();
            let r = classify(&[d]).unwrap();
            assert_eq!(r.state, "anomalies");
            assert!(r.summary().contains("layout unconfirmed"));
            assert!(has(&r.profiles[0], "schema_newer"));
        }
    }

    #[test]
    fn variant_paths_require_exact_components() {
        for path in [
            "Packages/Other/LocalState/EBWebView/Default",
            "Packages/DuckDuckGo.DesktopBrowser_ya2fgkz3nks94/LocalState/CEF/Default",
            "Packages/DuckDuckGo.DesktopBrowser_ya2fgkz3nks94/LocalState/EBWebView/Profile 1",
            "Packages/DuckDuckGo.DesktopBrowser_ya2fgkz3nks94/LocalState/DDGWebView/Profile 1",
            "Packages/DuckDuckGo.DesktopBrowser_ya2fgkz3nks94/LocalState/internalEnvironment/EBWebView/Default",
            "Packages/Other/LocalState/DDGWebView/Default",
            "Comodo/IceDragon/User Data/Default",
            "Yandex/YandexBrowserBeta/User Data/Default",
            "Avast Software/Browser/User Data/Profile 1.bak",
            "AVG/Browser/User Data/Profile 01",
            "AVG/Browser/User Data/backup",
            "AVG/Browser/User Data/Default/History",
        ] {
            assert_eq!(browser_of(Path::new(path)), "unknown", "{path}");
        }
        let root = dir("web16-dir");
        let p = folder(&root, VARIANTS[0].0);
        std::fs::create_dir(p.join("History")).unwrap();
        let r = classify(&[p]).unwrap();
        assert_eq!(r.state, "anomalies");
        assert!(r.summary().contains("database_not_file"));
    }

    #[test]
    fn opera_roots_and_untrusted_indexes() {
        for (name, hint) in [("Opera Stable", "opera"), ("OPERA gx Stable", "opera-gx")] {
            assert_eq!(
                browser_of(Path::new(&format!(r"X:\Opera Software\{name}"))),
                hint
            );
        }
        for path in [
            "Opera Software/Default",
            "Opera Software/Opera StableX",
            "Opera Software/Opera GX Stable/backup",
            "Opera Software/Opera GX StableX/Default",
            "BraveSoftware/Brave-Browser-Beta/User Data/Default",
            "VivaldiX/User Data/Default",
        ] {
            assert_eq!(browser_of(Path::new(path)), "unknown");
        }
        let root = dir("web14-invalid");
        let dir = folder(&root, "Opera Software/Opera GX Stable");
        let mut db = history(70, vec![]);
        db.table("downloads", crate::web::downloads::tests::DOWNLOADS, vec![]);
        std::fs::write(dir.join("History"), db.bytes()).unwrap();
        let prefs = dir.join("Preferences");
        for bad in [
            r#"{"extensions":{"settings":{"a":{},"\u0061":{}}}}"#,
            r#"{"extensions":{"settings":[]}}"#,
            r#"{"extensions":{"settings":{},"settings":{}}}"#,
        ] {
            std::fs::write(&prefs, bad).unwrap();
            let r = examine("P1", &dir).unwrap();
            assert_eq!(r.databases[0].chromium_history_layout, Some(true));
            assert_eq!(r.databases[0].chromium_downloads_layout, Some(false));
            assert!(
                r.findings
                    .iter()
                    .any(|f| f.code == "extension_index_invalid")
            );
            let x = crate::web::sources::read(std::slice::from_ref(&dir)).unwrap();
            assert_eq!(x.state, "anomalies");
            assert!(x.profiles[0].extensions.is_empty());
        }
        std::fs::write(&prefs, r#"{"extensions":{"settings":{}}}"#).unwrap();
        assert_eq!(
            examine("P1", &dir).unwrap().files[0].extension_entries,
            Some(0)
        );
        std::fs::write(&prefs, "{}").unwrap();
        assert_eq!(
            examine("P1", &dir).unwrap().files[0].extension_entries,
            None
        );
        let other = folder(&root, "Vivaldi/User Data/Default");
        std::fs::write(other.join("prefs.js"), "").unwrap();
        assert!(
            examine("P2", &other)
                .unwrap()
                .findings
                .iter()
                .any(|f| f.code == "browser_path_conflict")
        );
    }

    #[test]
    fn path_and_layout_are_independent() {
        for p in [
            "Google/Chrome for Testing/User Data/Default",
            "Google/Chrome BetaX/User Data/Default",
            "Microsoft/Edge Beta/User Data/Default",
            "notChromium/User Data/Default",
            "Google/Chrome/User Data/Default/backup",
            "Google/Chrome/User Data",
            "Chromium",
        ] {
            assert_eq!(browser_of(Path::new(p)), "unknown", "{p}");
        }
        let root = dir("web13-layout");
        let p = folder(&root, "Google/ChromeX/User Data/Default");
        let h = p.join("History");
        std::fs::write(&h, history(70, vec![]).bytes()).unwrap();
        let r = examine("P1", &p).unwrap();
        assert_eq!(r.browser_basis, "unknown");
        assert_eq!(r.databases[0].chromium_history_layout, Some(true));
        let mut fake = Db::new(4096);
        fake.table("meta", META, meta(70));
        fake.table("urls", URLS, vec![]);
        fake.table(
            "visits",
            "CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER)",
            vec![],
        );
        let mut wrong_id = Db::new(4096);
        wrong_id.table("meta", META, meta(70));
        wrong_id.table("urls", URLS, vec![]);
        wrong_id.table(
            "visits",
            "CREATE TABLE visits(id TEXT, url INTEGER, visit_time INTEGER, transition INTEGER)",
            vec![],
        );
        let mut dup = history(70, vec![]);
        dup.rows("meta")
            .push((4, vec![Value::Text("version".into()), Value::Int(70)]));
        for db in [
            fake,
            wrong_id,
            dup,
            history(0, vec![]),
            history(71, vec![]),
            history(15, vec![]),
        ] {
            std::fs::write(&h, db.bytes()).unwrap();
            let r = classify(std::slice::from_ref(&p)).unwrap();
            assert_eq!(r.state, "anomalies");
            assert_eq!(
                r.profiles[0].databases[0].chromium_history_layout,
                Some(false)
            );
            assert!(
                r.profiles[0]
                    .findings
                    .iter()
                    .any(|f| f.code == "history_layout_unconfirmed")
            );
        }
        let p = folder(&root, "MICROSOFT/eDGe/USER DATA/Default");
        std::fs::write(p.join("prefs.js"), b"").unwrap();
        let r = examine("P1", &p).unwrap();
        assert_eq!(r.browser, "edge");
        assert!(r.findings.iter().any(|f| f.code == "browser_path_conflict"));
    }

    #[test]
    fn newer_schema_missing_tables_and_bad_input_are_marked() {
        let d = dir("web-profile-bad");
        let p = folder(&d, "Default");
        let mut h = Db::new(1024);
        h.table("meta", META, meta(71));
        h.table("urls", URLS, vec![]);
        std::fs::write(p.join("History"), h.bytes()).unwrap();
        let r = classify(std::slice::from_ref(&p)).unwrap();
        let codes: Vec<_> = r.profiles[0].findings.iter().map(|f| f.code).collect();
        assert!(codes.contains(&"schema_newer"), "{codes:?}");
        assert!(codes.contains(&"tables_missing"), "{codes:?}");
        assert_eq!(r.profiles[0].databases[0].tables_missing, ["visits"]);
        assert_eq!(r.state, "anomalies");
        std::fs::write(p.join("History"), [7u8; 4096]).unwrap();
        let r = classify(std::slice::from_ref(&p)).unwrap();
        let db = &r.profiles[0].databases[0];
        assert_eq!(
            (db.state, db.view, db.version_check),
            ("rejected", None, "unreadable")
        );
        assert!(matches!(
            classify(&[p.join("History")]),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(classify(&[p.join("none")]), Err(Error::Io(_))));
    }
}
