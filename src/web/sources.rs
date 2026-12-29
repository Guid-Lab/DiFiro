//! WEB-12. Profile sources without secrets: Chromium most visited sites
//! (`Top Sites`), omnibox shortcuts (`Shortcuts`) and extensions
//! (`Preferences`, `Secure Preferences`), Firefox extensions
//! (`extensions.json`). Session files are listed by name, size and time
//! only: their content is never read.
//!
//! Every value comes from a fixed list of fields named below; any other
//! field is counted, not copied. URLs pass through [`super::redact_url`].
//! Never read: `extensions.install_signature`, `protection.macs`, the
//! manifest `key`, OAuth fields of a manifest, extension local storage.
//!
//! Layouts and units from pinned sources (facts only, no code copied):
//! - Chromium 6c5b98b27f54c601b5d665efcb80f3fbf23a5ce3 (BSD-3-Clause):
//!   - components/history/core/browser/top_sites_database.cc: table
//!     `top_sites(url, url_rank, title)`, meta version 5, versions 3 and
//!     older are discarded by Chromium; `url_rank` counts from 0, -1 for a
//!     URL just added. No times.
//!   - components/omnibox/browser/shortcuts_database.cc: table
//!     `omni_box_shortcuts(id, text, fill_into_edit, url, document_type,
//!     contents, contents_class, description, description_class,
//!     transition, type, keyword, last_access_time, number_of_hits)`, meta
//!     version 2, compatible 1; `last_access_time` in microseconds since
//!     1601-01-01 (base::Time).
//!   - extensions/browser/extension_prefs.cc, extension_pref_names.h,
//!     pref_names.h, manifest.mojom, disable_reason.h: dictionary
//!     `extensions.settings` keyed by extension ID; `location`
//!     (ManifestLocation), `from_webstore`, `was_installed_by_default`,
//!     `was_installed_by_oem`, `creation_flags`, `disable_reasons` (a list
//!     of DisableReason bits, formerly one bit mask), `first_install_time`
//!     and `last_update_time` as decimal text of microseconds since
//!     1601-01-01, `path`, `manifest` (kept by Chromium for packed
//!     extensions), `active_permissions`.
//! - Firefox 2161b67e58b2690b3e1697004a1fffe44f13d2c0 (MPL-2.0),
//!   toolkit/mozapps/extensions/internal/XPIDatabase.sys.mjs and
//!   XPIProvider.sys.mjs: `extensions.json` is `{schemaVersion, addons}`,
//!   DB_SCHEMA 37; `installDate` and `updateDate` in milliseconds since
//!   1970-01-01; `location` is the install location name.
use super::cookies::{Coded, Time};
use super::{EPOCH_CHROMIUM, EPOCH_UNIX, browser_of, int, open_db, redact_url, text};
use crate::evtx::Finding;
use crate::sqlite::set;
use crate::{Error, Result};
use serde::Serialize;
use serde_json::{Map, Value as Json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "difiro.web-sources/1";

/// Meta versions checked against the pinned sources.
pub const TOP_SITES_TESTED: i64 = 5;
pub const SHORTCUTS_TESTED: i64 = 2;
/// XPIDatabase DB_SCHEMA checked.
pub const FIREFOX_ADDONS_TESTED: i64 = 37;

/// Records per file and entries per session folder; more are counted.
pub const ROWS_MAX: usize = 100_000;
pub const SESSION_ENTRIES_MAX: usize = 1_000;
/// Permission names per extension and characters per kept text.
const LIST_MAX: usize = 256;
const TEXT_MAX: usize = 2_048;

/// Pinned sources of the layouts read.
#[derive(Serialize, Debug, Clone)]
pub struct Source {
    pub what: &'static str,
    pub file: &'static str,
    pub revision: &'static str,
    pub license: &'static str,
}

const CHROMIUM_REV: &str = "chromium/src 6c5b98b27f54c601b5d665efcb80f3fbf23a5ce3";
const FIREFOX_REV: &str = "mozilla-central 2161b67e58b2690b3e1697004a1fffe44f13d2c0";

pub const SOURCES: &[Source] = &[
    Source {
        what: "chromium-topsites",
        file: "components/history/core/browser/top_sites_database.cc",
        revision: CHROMIUM_REV,
        license: "BSD-3-Clause",
    },
    Source {
        what: "chromium-shortcuts",
        file: "components/omnibox/browser/shortcuts_database.cc",
        revision: CHROMIUM_REV,
        license: "BSD-3-Clause",
    },
    Source {
        what: "chromium-extensions",
        file: "extensions/browser/extension_prefs.cc",
        revision: CHROMIUM_REV,
        license: "BSD-3-Clause",
    },
    Source {
        what: "firefox-extensions",
        file: "toolkit/mozapps/extensions/internal/XPIDatabase.sys.mjs",
        revision: FIREFOX_REV,
        license: "MPL-2.0",
    },
];

/// Why session files are listed and not read.
pub const SESSION_POLICY: &str = "Session files skipped: they contain form content, session cookies and tokens in tab addresses, so in “metadata without secrets” mode only name, size and modification time are listed, without reading content and without a checksum.";

/// What this reader does not cover.
pub const LIMITATIONS: &[&str] = &[
    "Firefox has no separate top sites database or address bar shortcuts; site ranking comes from frecency in places.sqlite (WEB-03).",
    "Chromium extension permissions are taken from active_permissions (API names and host patterns), without granted_permissions and without policy settings.",
    "Session files listed only; their content requires a separate decision.",
];

/// Session files and folders by browser family.
const CHROMIUM_SESSION_FILES: [&str; 4] = [
    "Current Session",
    "Last Session",
    "Current Tabs",
    "Last Tabs",
];
const CHROMIUM_SESSION_DIR: &str = "Sessions";
const FIREFOX_SESSION_FILES: [&str; 2] = ["sessionstore.jsonlz4", "sessionstore.js"];
const FIREFOX_SESSION_DIR: &str = "sessionstore-backups";

/// Chromium ManifestLocation.
pub(super) fn location_label(v: i64) -> &'static str {
    match v {
        0 => "invalid",
        1 => "internal",
        2 => "external_pref",
        3 => "external_registry",
        4 => "unpacked",
        5 => "component",
        6 => "external_pref_download",
        7 => "external_policy_download",
        8 => "command_line",
        9 => "external_policy",
        10 => "external_component",
        _ => "unknown",
    }
}

/// Chromium DisableReason bits.
const DISABLE_REASONS: &[(i64, &str)] = &[
    (1, "user_action"),
    (1 << 1, "permissions_increase"),
    (1 << 2, "reload"),
    (1 << 3, "unsupported_requirement"),
    (1 << 4, "sideload_wipeout"),
    (1 << 8, "not_verified"),
    (1 << 9, "greylist"),
    (1 << 10, "corrupted"),
    (1 << 11, "remote_install"),
    (1 << 13, "external_extension"),
    (1 << 14, "update_required_by_policy"),
    (1 << 15, "custodian_approval_required"),
    (1 << 16, "blocked_by_policy"),
    (1 << 19, "reinstall"),
    (1 << 20, "not_allowlisted"),
    (1 << 22, "published_in_store_required_by_policy"),
    (1 << 23, "unsupported_manifest_version"),
    (1 << 24, "unsupported_developer_extension"),
    (1 << 25, "unknown"),
    (1 << 26, "blocked_by_cloud_policy_check"),
    (1 << 27, "by_another_extension"),
];

pub(super) fn reason_label(bit: i64) -> &'static str {
    DISABLE_REASONS
        .iter()
        .find(|(b, _)| *b == bit)
        .map_or("unlisted", |(_, n)| n)
}

/// One file read.
#[derive(Serialize, Debug, Clone, Default)]
pub struct SourceFile {
    /// chromium-topsites, chromium-shortcuts, chromium-extensions,
    /// firefox-extensions.
    pub source: &'static str,
    pub file: String,
    pub size: u64,
    pub sha256: String,
    /// WEB-02 state for databases; "ok", "invalid", "too_large" for JSON.
    pub read_state: &'static str,
    pub view: &'static str,
    pub schema_version: Option<i64>,
    pub table_found: bool,
    pub rows: u64,
}

/// One most-visited site of Chromium `Top Sites`.
#[derive(Serialize, Debug, Clone, Default)]
pub struct TopSite {
    /// `P1/Top Sites/3` (rowid).
    pub key: String,
    pub profile: String,
    pub browser: &'static str,
    pub rank: Option<i64>,
    /// `url_rank` -1: added and not yet ranked.
    pub new: bool,
    pub url: Option<String>,
    pub title: Option<String>,
    /// Names of URL parameters masked.
    pub masked: Vec<String>,
}

/// One omnibox shortcut of Chromium `Shortcuts`.
#[derive(Serialize, Debug, Clone, Default)]
pub struct Shortcut {
    pub key: String,
    pub profile: String,
    pub browser: &'static str,
    pub id: Option<String>,
    /// What was typed.
    pub text: Option<String>,
    pub fill_into_edit: Option<String>,
    pub url: Option<String>,
    pub contents: Option<String>,
    pub description: Option<String>,
    /// Page transition core with its raw value; qualifiers apart.
    pub transition: Option<Coded>,
    pub qualifiers: Vec<&'static str>,
    /// AutocompleteMatchType as stored.
    pub match_type: Option<i64>,
    pub document_type: Option<i64>,
    pub keyword: Option<String>,
    pub last_access: Option<Time>,
    pub hits: Option<i64>,
    pub masked: Vec<String>,
}

/// One extension of a Chromium or Firefox profile.
#[derive(Serialize, Debug, Clone, Default)]
pub struct Extension {
    /// `P1/Secure Preferences/<id>` or `P2/extensions.json/0`.
    pub key: String,
    pub profile: String,
    pub family: &'static str,
    pub browser: &'static str,
    pub file: String,
    pub id: String,
    pub name: Option<String>,
    pub version: Option<String>,
    pub manifest_version: Option<i64>,
    /// Firefox `type` (extension, theme, dictionary, locale).
    pub kind: Option<String>,
    /// Chromium ManifestLocation or Firefox location name.
    pub location: Option<Coded>,
    pub location_name: Option<String>,
    /// Chromium: no disable reason. Firefox: `active`.
    pub enabled: Option<bool>,
    pub disable_reasons: Vec<Coded>,
    /// Chromium `state` (removed 2025-08), when an older profile has it.
    pub legacy_state: Option<i64>,
    pub from_webstore: Option<bool>,
    pub installed_by_default: Option<bool>,
    pub installed_by_oem: Option<bool>,
    pub creation_flags: Option<i64>,
    pub user_disabled: Option<bool>,
    pub app_disabled: Option<bool>,
    pub soft_disabled: Option<bool>,
    pub foreign_install: Option<bool>,
    pub signed_state: Option<i64>,
    pub installed: Option<Time>,
    pub updated: Option<Time>,
    pub path: Option<String>,
    /// Firefox `sourceURI`, secret parameters masked.
    pub source_uri: Option<String>,
    pub api_permissions: Vec<String>,
    pub host_permissions: Vec<String>,
    /// Fields of the entry outside the fixed list, counted and not copied.
    pub omitted_fields: u64,
    pub masked: Vec<String>,
    pub notes: Vec<&'static str>,
}

/// One session file or folder entry, never opened.
#[derive(Serialize, Debug, Clone, Default)]
pub struct SessionFile {
    pub file: String,
    pub family: &'static str,
    pub size: u64,
    pub modified: Option<Time>,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct ProfileSources {
    pub id: String,
    pub path: String,
    pub browser: &'static str,
    pub files: Vec<SourceFile>,
    pub top_sites: Vec<TopSite>,
    pub shortcuts: Vec<Shortcut>,
    pub extensions: Vec<Extension>,
    pub sessions: Vec<SessionFile>,
    pub findings: Vec<Finding>,
}

#[derive(Serialize, Debug, Clone)]
pub struct Report {
    pub schema: &'static str,
    /// "ok", "anomalies".
    pub state: &'static str,
    pub sources: &'static [Source],
    pub session_policy: &'static str,
    pub limitations: &'static [&'static str],
    pub profiles: Vec<ProfileSources>,
}

fn clip(s: &str) -> String {
    s.chars().take(TEXT_MAX).collect()
}

/// URL text masked, with the masked names added to `masked`.
fn masked_url(s: Option<String>, masked: &mut Vec<String>) -> Option<String> {
    s.map(|u| {
        let (out, names) = redact_url(&u);
        for n in names {
            if !masked.contains(&n) {
                masked.push(n);
            }
        }
        clip(&out)
    })
}

fn rows_truncated(label: &str, n: usize, f: &mut Vec<Finding>) {
    if n > ROWS_MAX {
        f.push(Finding::info(
            "rows_truncated",
            format!("{label}: showing {ROWS_MAX} of {n} rows"),
        ));
    }
}

fn out_of_range(label: &str, n: u64, f: &mut Vec<Finding>) {
    if n > 0 {
        f.push(Finding::anomaly(
            "time_out_of_range",
            format!("{label}: {n} times outside the recordable range"),
        ));
    }
}

/// Opens a Chromium database copy and checks its meta version.
fn open_chromium<'a>(
    l: &'a set::Loaded,
    sf: &mut SourceFile,
    tested: i64,
    f: &mut Vec<Finding>,
) -> Option<super::History<'a>> {
    sf.size = l.report.size;
    sf.sha256 = l.report.sha256.clone();
    sf.read_state = l.report.state;
    let db = open_db(l, &sf.file, f)?;
    sf.view = db.view;
    sf.schema_version = super::profile::meta_versions(&db.pager, db.enc, &db.entries).0;
    super::check_version(&sf.file, sf.schema_version, tested, f);
    Some(db)
}

pub(crate) fn read_top_sites(
    pid: &str,
    browser: &'static str,
    l: &set::Loaded,
    sf: &mut SourceFile,
    out: &mut Vec<TopSite>,
    f: &mut Vec<Finding>,
) -> Result<()> {
    let Some(db) = open_chromium(l, sf, TOP_SITES_TESTED, f) else {
        return Ok(());
    };
    if sf.schema_version.is_some_and(|v| v <= 3) {
        f.push(Finding::info(
            "schema_discarded",
            format!(
                "{}: version {} is rejected by Chromium on open; record predates an update",
                sf.file,
                sf.schema_version.unwrap_or_default()
            ),
        ));
    }
    let Some(t) = db.table("top_sites") else {
        f.push(Finding::anomaly(
            "table_missing",
            format!("{}: table top_sites is missing", sf.file),
        ));
        return Ok(());
    };
    sf.table_found = true;
    super::damage("top_sites", &t, f);
    sf.rows = t.rows.len() as u64;
    for (rowid, r) in t.rows.iter().take(ROWS_MAX) {
        let mut x = TopSite {
            key: format!("{pid}/{}/{rowid}", sf.file),
            profile: pid.to_owned(),
            browser,
            rank: int(&t, r, "url_rank"),
            title: text(&t, r, "title").map(|s| clip(&s)),
            ..TopSite::default()
        };
        x.new = x.rank == Some(-1);
        x.url = masked_url(text(&t, r, "url"), &mut x.masked);
        out.push(x);
    }
    rows_truncated(&sf.file, t.rows.len(), f);
    Ok(())
}

pub(crate) fn read_shortcuts(
    pid: &str,
    browser: &'static str,
    l: &set::Loaded,
    sf: &mut SourceFile,
    out: &mut Vec<Shortcut>,
    f: &mut Vec<Finding>,
) -> Result<()> {
    let Some(db) = open_chromium(l, sf, SHORTCUTS_TESTED, f) else {
        return Ok(());
    };
    let Some(t) = db.table("omni_box_shortcuts") else {
        f.push(Finding::anomaly(
            "table_missing",
            format!("{}: table omni_box_shortcuts is missing", sf.file),
        ));
        return Ok(());
    };
    sf.table_found = true;
    super::damage("omni_box_shortcuts", &t, f);
    sf.rows = t.rows.len() as u64;
    let mut bad = 0;
    for (rowid, r) in t.rows.iter().take(ROWS_MAX) {
        let mut x = Shortcut {
            key: format!("{pid}/{}/{rowid}", sf.file),
            profile: pid.to_owned(),
            browser,
            id: text(&t, r, "id").map(|s| clip(&s)),
            description: text(&t, r, "description").map(|s| clip(&s)),
            match_type: int(&t, r, "type"),
            document_type: int(&t, r, "document_type"),
            keyword: text(&t, r, "keyword").map(|s| clip(&s)),
            hits: int(&t, r, "number_of_hits"),
            last_access: int(&t, r, "last_access_time").map(|v| Time::new(v, "us", EPOCH_CHROMIUM)),
            ..Shortcut::default()
        };
        let mut m = Vec::new();
        x.text = masked_url(text(&t, r, "text"), &mut m);
        x.fill_into_edit = masked_url(text(&t, r, "fill_into_edit"), &mut m);
        x.url = masked_url(text(&t, r, "url"), &mut m);
        x.contents = masked_url(text(&t, r, "contents"), &mut m);
        x.masked = m;
        if let Some(raw) = int(&t, r, "transition") {
            let (core, q, _) = super::visits::transition(raw);
            x.transition = Some(Coded { raw, label: core });
            x.qualifiers = q;
        }
        if x.last_access.as_ref().is_some_and(Time::out_of_range) {
            bad += 1;
        }
        out.push(x);
    }
    rows_truncated(&sf.file, t.rows.len(), f);
    out_of_range(&sf.file, bad, f);
    Ok(())
}

/// Reads a JSON file under the size limit and gives its top object.
fn read_json(path: &Path, sf: &mut SourceFile, f: &mut Vec<Finding>) -> Result<Option<Json>> {
    let meta = std::fs::metadata(path)?;
    sf.size = meta.len();
    sf.view = "json";
    if meta.len() > super::columns::JSON_BYTES_MAX {
        sf.read_state = "too_large";
        f.push(Finding::anomaly(
            "json_too_large",
            format!(
                "{}: {} B, limit {} B",
                sf.file,
                meta.len(),
                super::columns::JSON_BYTES_MAX
            ),
        ));
        return Ok(None);
    }
    let bytes = crate::storage::read(path, super::columns::JSON_BYTES_MAX as usize)?;
    Ok(json_object(&bytes, sf, f))
}

/// The JSON object of a preferences or extension list file.
pub(crate) fn json_object(bytes: &[u8], sf: &mut SourceFile, f: &mut Vec<Finding>) -> Option<Json> {
    sf.view = "json";
    sf.size = bytes.len() as u64;
    sf.sha256 = format!("{:x}", Sha256::digest(bytes));
    match serde_json::from_slice::<Json>(bytes) {
        Ok(v @ Json::Object(_)) => {
            // serde_json::Value alone would silently retain the last duplicate.
            if (sf.source == "chromium-extensions"
                && super::profile_version::extension_count(bytes).is_err())
                || (sf.source == "firefox-extensions"
                    && super::profile_version::addon_index(bytes).is_err())
            {
                sf.read_state = "invalid";
                f.push(Finding::anomaly(
                    "extension_index_invalid",
                    format!("{}: invalid or ambiguous add-on list", sf.file),
                ));
                return None;
            }
            sf.read_state = "ok";
            Some(v)
        }
        _ => {
            sf.read_state = "invalid";
            f.push(Finding::anomaly(
                "json_invalid",
                format!("{}: not a JSON object", sf.file),
            ));
            None
        }
    }
}

fn get_bool(o: &Map<String, Json>, k: &str) -> Option<bool> {
    match o.get(k)? {
        Json::Bool(b) => Some(*b),
        Json::Number(n) => n.as_i64().map(|i| i != 0),
        _ => None,
    }
}

fn get_text(o: &Map<String, Json>, k: &str) -> Option<String> {
    o.get(k).and_then(Json::as_str).map(clip)
}

/// A time stored as a number or as its decimal text.
fn get_time(
    o: &Map<String, Json>,
    k: &str,
    unit: &'static str,
    epoch: &'static str,
) -> Option<Time> {
    let raw = match o.get(k)? {
        Json::Number(n) => n.as_i64(),
        Json::String(s) => s.trim().parse().ok(),
        _ => None,
    }?;
    Some(Time::new(raw, unit, epoch))
}

/// Strings of a list, clipped, at most LIST_MAX.
fn names(v: Option<&Json>) -> Vec<String> {
    v.and_then(Json::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Json::as_str)
                .take(LIST_MAX)
                .map(|s| s.chars().take(256).collect())
                .collect()
        })
        .unwrap_or_default()
}

/// Notes on the times of one extension.
fn check_times(x: &mut Extension) {
    let range = [&x.installed, &x.updated]
        .iter()
        .any(|t| t.as_ref().is_some_and(Time::out_of_range));
    if range {
        x.notes.push("time_out_of_range");
    }
    if let (Some(i), Some(u)) = (
        x.installed.as_ref().and_then(Time::unix_us),
        x.updated.as_ref().and_then(Time::unix_us),
    ) && u > 0
        && i > 0
        && u < i
    {
        x.notes.push("updated_before_install");
    }
}

const CHROMIUM_KEYS: &[&str] = &[
    "location",
    "from_webstore",
    "was_installed_by_default",
    "was_installed_by_oem",
    "creation_flags",
    "disable_reasons",
    "state",
    "first_install_time",
    "last_update_time",
    "path",
    "manifest",
    "active_permissions",
];

fn chromium_extension(x: &mut Extension, o: &Map<String, Json>) {
    x.omitted_fields = o
        .keys()
        .filter(|k| !CHROMIUM_KEYS.contains(&k.as_str()))
        .count() as u64;
    if let Some(Json::Object(m)) = o.get("manifest") {
        x.name = get_text(m, "name");
        x.version = get_text(m, "version");
        x.manifest_version = m.get("manifest_version").and_then(Json::as_i64);
        x.omitted_fields += m
            .keys()
            .filter(|k| !["name", "version", "manifest_version"].contains(&k.as_str()))
            .count() as u64;
    }
    x.location = o.get("location").and_then(Json::as_i64).map(|raw| Coded {
        raw,
        label: location_label(raw),
    });
    x.from_webstore = get_bool(o, "from_webstore");
    x.installed_by_default = get_bool(o, "was_installed_by_default");
    x.installed_by_oem = get_bool(o, "was_installed_by_oem");
    x.creation_flags = o.get("creation_flags").and_then(Json::as_i64);
    x.legacy_state = o.get("state").and_then(Json::as_i64);
    let mut bits = Vec::new();
    match o.get("disable_reasons") {
        Some(Json::Array(a)) => bits.extend(a.iter().filter_map(Json::as_i64)),
        Some(Json::Number(n)) => {
            let mask = n.as_i64().unwrap_or_default();
            bits.extend((0..63).map(|i| 1i64 << i).filter(|b| mask & b != 0));
        }
        _ => {}
    }
    x.disable_reasons = bits
        .into_iter()
        .take(LIST_MAX)
        .map(|raw| Coded {
            raw,
            label: reason_label(raw),
        })
        .collect();
    x.enabled = Some(match x.legacy_state {
        _ if !x.disable_reasons.is_empty() => false,
        Some(s) => s == 1,
        None => true,
    });
    x.installed = get_time(o, "first_install_time", "us", EPOCH_CHROMIUM);
    x.updated = get_time(o, "last_update_time", "us", EPOCH_CHROMIUM);
    x.path = get_text(o, "path");
    if let Some(Json::Object(p)) = o.get("active_permissions") {
        x.api_permissions = names(p.get("api"));
        let mut h = names(p.get("explicit_host"));
        for s in names(p.get("scriptable_host")) {
            if !h.contains(&s) && h.len() < LIST_MAX {
                h.push(s);
            }
        }
        x.host_permissions = h;
    }
    check_times(x);
}

pub(crate) fn read_chromium_prefs(
    pid: &str,
    browser: &'static str,
    top: Json,
    sf: &mut SourceFile,
    out: &mut Vec<Extension>,
    f: &mut Vec<Finding>,
) -> Result<()> {
    let settings = top
        .get("extensions")
        .and_then(|e| e.get("settings"))
        .and_then(Json::as_object);
    let Some(settings) = settings else {
        // Chromium keeps the settings in one of the two files.
        f.push(Finding::info(
            "no_extension_settings",
            format!("{}: extensions.settings is missing", sf.file),
        ));
        return Ok(());
    };
    sf.table_found = true;
    sf.rows = settings.len() as u64;
    let mut odd = 0;
    let mut notes: BTreeMap<&'static str, u64> = BTreeMap::new();
    for (id, v) in settings.iter().take(ROWS_MAX) {
        let Json::Object(o) = v else {
            odd += 1;
            continue;
        };
        let id: String = id.chars().take(64).collect();
        let mut x = Extension {
            key: format!("{pid}/{}/{id}", sf.file),
            profile: pid.to_owned(),
            family: "chromium",
            browser,
            file: sf.file.clone(),
            id,
            ..Extension::default()
        };
        chromium_extension(&mut x, o);
        for n in &x.notes {
            *notes.entry(n).or_default() += 1;
        }
        out.push(x);
    }
    if odd > 0 {
        f.push(Finding::anomaly(
            "json_entry_invalid",
            format!(
                "{}: {odd} extensions.settings entries are not objects",
                sf.file
            ),
        ));
    }
    rows_truncated(&sf.file, settings.len(), f);
    note_findings(&sf.file, notes, f);
    Ok(())
}

const FIREFOX_KEYS: &[&str] = &[
    "id",
    "version",
    "type",
    "location",
    "active",
    "userDisabled",
    "appDisabled",
    "softDisabled",
    "foreignInstall",
    "signedState",
    "installDate",
    "updateDate",
    "path",
    "sourceURI",
    "defaultLocale",
    "manifestVersion",
    "userPermissions",
];

fn firefox_extension(x: &mut Extension, o: &Map<String, Json>) {
    x.omitted_fields = o
        .keys()
        .filter(|k| !FIREFOX_KEYS.contains(&k.as_str()))
        .count() as u64;
    x.id = get_text(o, "id")
        .unwrap_or_default()
        .chars()
        .take(256)
        .collect();
    x.version = get_text(o, "version");
    x.kind = get_text(o, "type");
    x.location_name = get_text(o, "location");
    x.enabled = get_bool(o, "active");
    x.user_disabled = get_bool(o, "userDisabled");
    x.app_disabled = get_bool(o, "appDisabled");
    x.soft_disabled = get_bool(o, "softDisabled");
    x.foreign_install = get_bool(o, "foreignInstall");
    x.signed_state = o.get("signedState").and_then(Json::as_i64);
    x.manifest_version = o.get("manifestVersion").and_then(Json::as_i64);
    x.installed = get_time(o, "installDate", "ms", EPOCH_UNIX);
    x.updated = get_time(o, "updateDate", "ms", EPOCH_UNIX);
    x.path = get_text(o, "path");
    let mut m = Vec::new();
    x.source_uri = masked_url(get_text(o, "sourceURI"), &mut m);
    x.masked = m;
    if let Some(Json::Object(l)) = o.get("defaultLocale") {
        x.name = get_text(l, "name");
    }
    if let Some(Json::Object(p)) = o.get("userPermissions") {
        x.api_permissions = names(p.get("permissions"));
        x.host_permissions = names(p.get("origins"));
    }
    check_times(x);
}

pub(crate) fn read_firefox_addons(
    pid: &str,
    browser: &'static str,
    top: Json,
    sf: &mut SourceFile,
    out: &mut Vec<Extension>,
    f: &mut Vec<Finding>,
) -> Result<()> {
    sf.schema_version = top.get("schemaVersion").and_then(Json::as_i64);
    super::check_version(&sf.file, sf.schema_version, FIREFOX_ADDONS_TESTED, f);
    let Some(Json::Array(list)) = top.get("addons") else {
        f.push(Finding::anomaly(
            "table_missing",
            format!("{}: array addons is missing", sf.file),
        ));
        return Ok(());
    };
    sf.table_found = true;
    sf.rows = list.len() as u64;
    let mut odd = 0;
    let mut notes: BTreeMap<&'static str, u64> = BTreeMap::new();
    for (i, e) in list.iter().enumerate().take(ROWS_MAX) {
        let Json::Object(o) = e else {
            odd += 1;
            continue;
        };
        let mut x = Extension {
            key: format!("{pid}/{}/{i}", sf.file),
            profile: pid.to_owned(),
            family: "firefox",
            browser,
            file: sf.file.clone(),
            ..Extension::default()
        };
        firefox_extension(&mut x, o);
        for n in &x.notes {
            *notes.entry(n).or_default() += 1;
        }
        out.push(x);
    }
    if odd > 0 {
        f.push(Finding::anomaly(
            "json_entry_invalid",
            format!("{}: {odd} addons entries are not objects", sf.file),
        ));
    }
    rows_truncated(&sf.file, list.len(), f);
    note_findings(&sf.file, notes, f);
    Ok(())
}

fn note_findings(label: &str, counts: BTreeMap<&'static str, u64>, f: &mut Vec<Finding>) {
    for (code, n) in counts {
        if code == "time_out_of_range" {
            out_of_range(label, n, f);
        } else {
            f.push(Finding::info(
                code,
                format!("{label}: {n} extensions updated before installation"),
            ));
        }
    }
}

fn modified(m: &std::fs::Metadata) -> Option<Time> {
    let t = m.modified().ok()?;
    let s = match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok()?,
        Err(e) => -i64::try_from(e.duration().as_secs()).ok()?,
    };
    Some(Time::new(s, "s", EPOCH_UNIX))
}

/// Lists session files of a profile without opening them.
pub(crate) fn list_sessions(d: &Path, out: &mut Vec<SessionFile>, f: &mut Vec<Finding>) {
    let groups: [(&'static str, &[&str], &str); 2] = [
        ("chromium", &CHROMIUM_SESSION_FILES, CHROMIUM_SESSION_DIR),
        ("firefox", &FIREFOX_SESSION_FILES, FIREFOX_SESSION_DIR),
    ];
    for (family, files, folder) in groups {
        for name in files {
            if let Ok(m) = std::fs::symlink_metadata(d.join(name))
                && m.is_file()
            {
                out.push(SessionFile {
                    file: (*name).to_owned(),
                    family,
                    size: m.len(),
                    modified: modified(&m),
                });
            }
        }
        let dir = d.join(folder);
        if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                f.push(Finding::anomaly(
                    "session_dir_unreadable",
                    format!("{folder}: {e}"),
                ));
                continue;
            }
        };
        let mut list: Vec<SessionFile> = entries
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let m = e.metadata().ok()?;
                m.is_file().then(|| SessionFile {
                    file: format!("{folder}/{}", e.file_name().to_string_lossy()),
                    family,
                    size: m.len(),
                    modified: modified(&m),
                })
            })
            .collect();
        list.sort_by(|a, b| a.file.cmp(&b.file));
        if list.len() > SESSION_ENTRIES_MAX {
            f.push(Finding::info(
                "rows_truncated",
                format!(
                    "{folder}: showing {SESSION_ENTRIES_MAX} of {} session files",
                    list.len()
                ),
            ));
            list.truncate(SESSION_ENTRIES_MAX);
        }
        out.extend(list);
    }
}

/// Files read and their reader.
const FILES: [(&str, &str); 5] = [
    ("Top Sites", "chromium-topsites"),
    ("Shortcuts", "chromium-shortcuts"),
    ("Preferences", "chromium-extensions"),
    ("Secure Preferences", "chromium-extensions"),
    ("extensions.json", "firefox-extensions"),
];

/// Profile sources of profile folders, numbered P1, P2, … in the order
/// given.
pub fn read(dirs: &[PathBuf]) -> Result<Report> {
    let mut profiles = Vec::new();
    let mut seen = HashSet::new();
    for (i, d) in dirs.iter().enumerate() {
        if !std::fs::metadata(d)?.is_dir() {
            return Err(Error::Invalid(format!(
                "WEB [not_folder]: {} is not a profile folder",
                d.display()
            )));
        }
        let mut p = ProfileSources {
            id: format!("P{}", i + 1),
            path: d.display().to_string(),
            browser: browser_of(d),
            ..ProfileSources::default()
        };
        if let Ok(c) = d.canonicalize()
            && !seen.insert(c)
        {
            p.findings.push(Finding::anomaly(
                "profile_repeated",
                "the same folder given again".into(),
            ));
        }
        for (file, source) in FILES {
            let path = d.join(file);
            if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                continue;
            }
            let mut sf = SourceFile {
                source,
                file: file.to_owned(),
                read_state: "unreadable",
                view: "none",
                ..SourceFile::default()
            };
            let mut f = Vec::new();
            let (pid, b) = (p.id.clone(), p.browser);
            let r = match source {
                "chromium-topsites" => set::load(&path)
                    .and_then(|l| read_top_sites(&pid, b, &l, &mut sf, &mut p.top_sites, &mut f)),
                "chromium-shortcuts" => set::load(&path)
                    .and_then(|l| read_shortcuts(&pid, b, &l, &mut sf, &mut p.shortcuts, &mut f)),
                "chromium-extensions" => match read_json(&path, &mut sf, &mut f) {
                    Ok(Some(top)) => {
                        read_chromium_prefs(&pid, b, top, &mut sf, &mut p.extensions, &mut f)
                    }
                    other => other.map(drop),
                },
                _ => match read_json(&path, &mut sf, &mut f) {
                    Ok(Some(top)) => {
                        read_firefox_addons(&pid, b, top, &mut sf, &mut p.extensions, &mut f)
                    }
                    other => other.map(drop),
                },
            };
            if let Err(e) = r {
                f.push(Finding::anomaly(
                    "source_unreadable",
                    format!("{file} ({source}): {e}"),
                ));
            }
            p.findings.extend(f);
            p.files.push(sf);
        }
        list_sessions(d, &mut p.sessions, &mut p.findings);
        if !p.sessions.is_empty() {
            p.findings.push(Finding::info(
                "sessions_skipped",
                format!(
                    "{} session files listed without reading content",
                    p.sessions.len()
                ),
            ));
        }
        if p.files.is_empty() && p.sessions.is_empty() {
            p.findings.push(Finding::info(
                "no_source",
                "no Top Sites, Shortcuts, Preferences, Secure Preferences, extensions.json or session files".into(),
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
        sources: SOURCES,
        session_policy: SESSION_POLICY,
        limitations: LIMITATIONS,
        profiles,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::evtx::sample::{Dir, dir};
    use crate::sqlite::Value;
    use crate::sqlite::synth::Db;
    use crate::web::columns::tests::CANARIES;
    use crate::web::profile::tests::{META, folder, meta};
    use serde_json::json;

    /// 2024-12-30T02:40:00Z: Chromium µs since 1601, Firefox ms since 1970.
    const CR_T: i64 = 13_380_000_000_000_000;
    const FX_T: i64 = 1_735_526_400_000;
    const UTC: &str = "2024-12-30T02:40:00.0000000Z";

    const TOP: &str = "CREATE TABLE top_sites(url TEXT NOT NULL PRIMARY KEY,url_rank INTEGER NOT NULL,title TEXT NOT NULL)";
    const SHORT: &str = "CREATE TABLE omni_box_shortcuts (id VARCHAR PRIMARY KEY, text VARCHAR, fill_into_edit VARCHAR, url VARCHAR, document_type INTEGER, contents VARCHAR, contents_class VARCHAR, description VARCHAR, description_class VARCHAR, transition INTEGER, type INTEGER, keyword VARCHAR, last_access_time INTEGER, number_of_hits INTEGER)";

    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn i(v: i64) -> Value {
        Value::Int(v)
    }

    fn codes(f: &[Finding]) -> Vec<&'static str> {
        f.iter().map(|x| x.code).collect()
    }

    pub(crate) fn top_db(version: i64) -> Db {
        let mut l = Db::new(4096);
        l.table("meta", META, meta(version));
        l.table(
            "top_sites",
            TOP,
            vec![
                (
                    1,
                    vec![
                        t(&format!(
                            "https://portal.lab.example/?token={}",
                            CANARIES[0]
                        )),
                        i(0),
                        t("Portal"),
                    ],
                ),
                (2, vec![t("https://wiki.lab.example/"), i(1), t("Wiki")]),
                (3, vec![t("https://nowa.lab.example/"), i(-1), t("Nowa")]),
            ],
        );
        l
    }

    pub(crate) fn short_db(version: i64, access: i64) -> Db {
        let mut l = Db::new(4096);
        l.table("meta", META, meta(version));
        let url = format!(
            "https://konto.lab.example/start?access_token={}",
            CANARIES[1]
        );
        l.table(
            "omni_box_shortcuts",
            SHORT,
            vec![(
                1,
                vec![
                    t("00000000-0000-4000-8000-000000000001"),
                    t("kon"),
                    t(&url),
                    t(&url),
                    i(0),
                    t(&url),
                    t("0,1"),
                    t("Account"),
                    t("0,0"),
                    // typed | from address bar
                    i(1 | 0x0200_0000),
                    i(0),
                    t(""),
                    i(access),
                    i(4),
                ],
            )],
        );
        l
    }

    pub(crate) fn prefs() -> Json {
        json!({
            "protection": {"macs": {"extensions": {"settings": {"a": CANARIES[2]}}}},
            "extensions": {
                "install_signature": {"signature": CANARIES[3]},
                "settings": {
                    "aaaabbbbccccddddeeeeffffgggghhhh": {
                        "location": 1,
                        "from_webstore": true,
                        "was_installed_by_default": false,
                        "was_installed_by_oem": false,
                        "creation_flags": 9,
                        "first_install_time": CR_T.to_string(),
                        "last_update_time": (CR_T + 60_000_000).to_string(),
                        "path": "aaaabbbbccccddddeeeeffffgggghhhh/1.2.3_0",
                        "disable_reasons": [],
                        "manifest": {
                            "name": "Notatnik",
                            "version": "1.2.3",
                            "manifest_version": 3,
                            "key": CANARIES[4],
                            "oauth2": {"client_id": CANARIES[5]}
                        },
                        "active_permissions": {
                            "api": ["storage", "tabs"],
                            "explicit_host": ["https://*.lab.example/*"],
                            "scriptable_host": ["https://*.lab.example/*"]
                        },
                        "future_field": CANARIES[0]
                    },
                    "iiiijjjjkkkkllllmmmmnnnnoooopppp": {
                        "location": 4,
                        "first_install_time": (CR_T + 60_000_000).to_string(),
                        "last_update_time": CR_T.to_string(),
                        "path": "C:\\Users\\lab\\rozszerzenie",
                        "disable_reasons": [1, 1 << 20, 1 << 30]
                    },
                    "starystarystarystarystarystaryst": {
                        "location": 5,
                        "state": 0,
                        "disable_reasons": 1 | (1 << 16),
                        "first_install_time": "-5"
                    },
                    "zlywpiszlywpiszlywpiszlywpiszlyw": 7
                }
            }
        })
    }

    pub(crate) fn addons(version: i64) -> Json {
        json!({
            "schemaVersion": version,
            "addons": [
                {
                    "id": "notatnik@lab.example",
                    "syncGUID": CANARIES[2],
                    "version": "2.0",
                    "type": "extension",
                    "location": "app-profile",
                    "active": true,
                    "userDisabled": false,
                    "appDisabled": false,
                    "softDisabled": false,
                    "foreignInstall": false,
                    "signedState": 2,
                    "installDate": FX_T,
                    "updateDate": FX_T + 60_000,
                    "path": "C:\\Users\\lab\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\x.default-release\\extensions\\notatnik@lab.example.xpi",
                    "sourceURI": format!("https://dodatki.lab.example/notatnik.xpi?sig={}", CANARIES[3]),
                    "defaultLocale": {"name": "Notatnik", "creator": CANARIES[4]},
                    "manifestVersion": 2,
                    "userPermissions": {"permissions": ["storage"], "origins": ["<all_urls>"]},
                    "startupData": {"persistentListeners": {"x": CANARIES[5]}}
                },
                {
                    "id": "motyw@lab.example",
                    "type": "theme",
                    "location": "app-builtin",
                    "active": false,
                    "userDisabled": true,
                    "installDate": FX_T
                },
                "nie-obiekt"
            ]
        })
    }

    pub(crate) fn chrome_profile(d: &Dir) -> PathBuf {
        let p = folder(d, "Users/lab/AppData/Local/Google/Chrome/User Data/Default");
        std::fs::write(p.join("Top Sites"), top_db(5).bytes()).unwrap();
        std::fs::write(p.join("Shortcuts"), short_db(2, CR_T).bytes()).unwrap();
        std::fs::write(p.join("Preferences"), json!({"browser": {}}).to_string()).unwrap();
        std::fs::write(p.join("Secure Preferences"), prefs().to_string()).unwrap();
        std::fs::create_dir_all(p.join("Sessions")).unwrap();
        std::fs::write(
            p.join("Sessions").join("Session_13380000000000000"),
            format!("SNSS {} {}", CANARIES[0], CANARIES[3]),
        )
        .unwrap();
        std::fs::write(p.join("Current Tabs"), CANARIES[1]).unwrap();
        p
    }

    pub(crate) fn fox_profile(d: &Dir) -> PathBuf {
        let p = folder(
            d,
            "Users/lab/AppData/Roaming/Mozilla/Firefox/Profiles/x.default-release",
        );
        std::fs::write(p.join("extensions.json"), addons(37).to_string()).unwrap();
        std::fs::write(
            p.join("sessionstore.jsonlz4"),
            format!("mozLz40\0{}", CANARIES[5]),
        )
        .unwrap();
        std::fs::create_dir_all(p.join("sessionstore-backups")).unwrap();
        std::fs::write(
            p.join("sessionstore-backups").join("recovery.jsonlz4"),
            CANARIES[2],
        )
        .unwrap();
        p
    }

    #[test]
    fn sources_of_both_families() {
        let d = dir("web-sources-both");
        let r = read(&[chrome_profile(&d), fox_profile(&d)]).unwrap();
        let c = &r.profiles[0];
        assert_eq!(c.browser, "chrome");
        let files: Vec<_> = c.files.iter().map(|f| f.file.as_str()).collect();
        assert_eq!(
            files,
            [
                "Top Sites",
                "Shortcuts",
                "Preferences",
                "Secure Preferences"
            ]
        );
        assert!(c.files.iter().all(|f| f.sha256.len() == 64));
        assert_eq!(c.files[0].schema_version, Some(5));
        // Top Sites: rank order kept, -1 marked new, token masked.
        let ranks: Vec<_> = c.top_sites.iter().map(|s| (s.rank, s.new)).collect();
        assert_eq!(
            ranks,
            [(Some(0), false), (Some(1), false), (Some(-1), true)]
        );
        assert_eq!(c.top_sites[0].masked, ["token"]);
        assert!(
            c.top_sites[0]
                .url
                .as_deref()
                .unwrap()
                .ends_with("token=[redacted]")
        );
        assert_eq!(c.top_sites[1].title.as_deref(), Some("Wiki"));
        // Shortcuts: time, transition, hits.
        let s = &c.shortcuts[0];
        assert_eq!(s.text.as_deref(), Some("kon"));
        assert_eq!(s.last_access.as_ref().unwrap().utc.as_deref(), Some(UTC));
        assert_eq!(s.last_access.as_ref().unwrap().epoch, EPOCH_CHROMIUM);
        assert_eq!(s.transition.as_ref().unwrap().label, "typed");
        assert_eq!(s.qualifiers, ["from_address_bar"]);
        assert_eq!(s.hits, Some(4));
        assert_eq!(s.masked, ["access_token"]);
        // Extensions: Preferences without settings is only noted.
        let fc = codes(&c.findings);
        assert!(fc.contains(&"no_extension_settings"), "{fc:?}");
        assert!(fc.contains(&"json_entry_invalid"), "{fc:?}");
        assert!(fc.contains(&"updated_before_install"), "{fc:?}");
        assert!(fc.contains(&"time_out_of_range"), "{fc:?}");
        assert!(fc.contains(&"sessions_skipped"), "{fc:?}");
        let e: BTreeMap<_, _> = c.extensions.iter().map(|x| (x.id.as_str(), x)).collect();
        let a = e["aaaabbbbccccddddeeeeffffgggghhhh"];
        assert_eq!(a.name.as_deref(), Some("Notatnik"));
        assert_eq!(a.version.as_deref(), Some("1.2.3"));
        assert_eq!(a.manifest_version, Some(3));
        assert_eq!(a.location.as_ref().unwrap().label, "internal");
        assert_eq!(a.enabled, Some(true));
        assert_eq!(a.from_webstore, Some(true));
        assert_eq!(a.creation_flags, Some(9));
        assert_eq!(a.installed.as_ref().unwrap().utc.as_deref(), Some(UTC));
        assert_eq!(a.api_permissions, ["storage", "tabs"]);
        assert_eq!(a.host_permissions, ["https://*.lab.example/*"]);
        // future_field, manifest key and oauth2.
        assert_eq!(a.omitted_fields, 3);
        let u = e["iiiijjjjkkkkllllmmmmnnnnoooopppp"];
        assert_eq!(u.location.as_ref().unwrap().label, "unpacked");
        assert_eq!(u.enabled, Some(false));
        let labels: Vec<_> = u.disable_reasons.iter().map(|x| x.label).collect();
        assert_eq!(labels, ["user_action", "not_allowlisted", "unlisted"]);
        assert_eq!(u.notes, ["updated_before_install"]);
        let o = e["starystarystarystarystarystaryst"];
        assert_eq!(o.legacy_state, Some(0));
        let labels: Vec<_> = o.disable_reasons.iter().map(|x| x.label).collect();
        assert_eq!(labels, ["user_action", "blocked_by_policy"]);
        assert_eq!(o.notes, ["time_out_of_range"]);
        // Sessions: names and sizes, sorted, no content.
        let names: Vec<_> = c.sessions.iter().map(|s| s.file.as_str()).collect();
        assert_eq!(
            names,
            ["Current Tabs", "Sessions/Session_13380000000000000"]
        );
        assert!(
            c.sessions
                .iter()
                .all(|s| s.modified.is_some() && s.size > 0)
        );
        // Firefox.
        let f = &r.profiles[1];
        assert_eq!(f.browser, "firefox");
        assert_eq!(f.files[0].schema_version, Some(37));
        assert_eq!(f.extensions.len(), 2);
        let n = &f.extensions[0];
        assert_eq!(n.id, "notatnik@lab.example");
        assert_eq!(n.name.as_deref(), Some("Notatnik"));
        assert_eq!(n.location_name.as_deref(), Some("app-profile"));
        assert_eq!(n.enabled, Some(true));
        assert_eq!(n.signed_state, Some(2));
        assert_eq!(n.installed.as_ref().unwrap().utc.as_deref(), Some(UTC));
        assert_eq!(n.installed.as_ref().unwrap().unit, "ms");
        assert_eq!(n.masked, ["sig"]);
        assert_eq!(n.host_permissions, ["<all_urls>"]);
        // syncGUID, startupData.
        assert_eq!(n.omitted_fields, 2);
        let m = &f.extensions[1];
        assert_eq!((m.kind.as_deref(), m.enabled), (Some("theme"), Some(false)));
        assert!(m.updated.is_none());
        let names: Vec<_> = f.sessions.iter().map(|s| s.file.as_str()).collect();
        assert_eq!(
            names,
            [
                "sessionstore.jsonlz4",
                "sessionstore-backups/recovery.jsonlz4"
            ]
        );
        assert!(codes(&f.findings).contains(&"json_entry_invalid"));
        assert_eq!(r.state, "anomalies");
        assert_eq!(r.sources.len(), 4);
    }

    #[test]
    fn no_secret_reaches_the_result() {
        let d = dir("web-sources-canary");
        let r = read(&[chrome_profile(&d), fox_profile(&d)]).unwrap();
        let json = serde_json::to_string(&r).unwrap();
        for c in CANARIES {
            assert!(!json.contains(c), "{c}");
        }
        assert!(!json.contains("KANAREK"));
        assert!(!json.contains("install_signature"));
        assert!(!json.contains("macs"));
    }

    #[test]
    fn versions_and_bad_input() {
        let d = dir("web-sources-bad");
        let empty = folder(&d, "pusty");
        let r = read(&[empty.clone(), empty.clone()]).unwrap();
        assert_eq!(r.state, "anomalies");
        assert!(codes(&r.profiles[0].findings).contains(&"no_source"));
        assert!(codes(&r.profiles[1].findings).contains(&"profile_repeated"));
        let file = d.0.join("plik");
        std::fs::write(&file, b"x").unwrap();
        assert!(read(&[file]).is_err());
        assert!(read(&[d.0.join("none")]).is_err());
        // Old and newer Chromium databases, a database without its table,
        // a time out of range, a copy that is not SQLite.
        let p = folder(&d, "wersje");
        std::fs::write(p.join("Top Sites"), top_db(3).bytes()).unwrap();
        std::fs::write(p.join("Shortcuts"), short_db(3, i64::MAX).bytes()).unwrap();
        let r = read(std::slice::from_ref(&p)).unwrap();
        let pc = codes(&r.profiles[0].findings);
        for c in ["schema_discarded", "schema_newer", "time_out_of_range"] {
            assert!(pc.contains(&c), "{c} {pc:?}");
        }
        let mut l = Db::new(4096);
        l.table("meta", META, meta(5));
        std::fs::write(p.join("Top Sites"), l.bytes()).unwrap();
        std::fs::write(p.join("Shortcuts"), b"to nie jest baza").unwrap();
        let r = read(std::slice::from_ref(&p)).unwrap();
        let pc = codes(&r.profiles[0].findings);
        assert!(pc.contains(&"table_missing"), "{pc:?}");
        assert!(
            pc.contains(&"db_rejected") || pc.contains(&"source_unreadable"),
            "{pc:?}"
        );
        // JSON: not JSON, no addons array, newer and missing schema.
        let cases = [
            ("zly", Json::Null, "json_invalid"),
            ("bez", json!({"schemaVersion": 37}), "table_missing"),
            ("nowy", addons(38), "schema_newer"),
            ("stary", json!({"addons": []}), "schema_version_missing"),
        ];
        for (name, j, code) in cases {
            let p = folder(&d, name);
            let text = if j.is_null() {
                "nie json".to_owned()
            } else {
                j.to_string()
            };
            std::fs::write(p.join("extensions.json"), &text).unwrap();
            std::fs::write(p.join("Secure Preferences"), &text).unwrap();
            let r = read(&[p]).unwrap();
            assert!(codes(&r.profiles[0].findings).contains(&code), "{name}");
        }
    }
}
