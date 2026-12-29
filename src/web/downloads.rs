//! WEB-04. Chromium downloads (`downloads` with `downloads_url_chains` and
//! `downloads_slices`), one record per download, read from the newest
//! committed view of History. The URL chain keeps the order of
//! `chain_index`: index 0 is the first requested address, the last index
//! the address after redirects. A download is "complete" only when
//! Chromium recorded it so and the record agrees (end time, bytes, final
//! path); this is Chromium's record, not proof that the file still exists
//! (WEB-07 compares it with the file system).
//!
//! States, danger types and interrupt reasons follow the Chromium source
//! (`components/download/public/common/download_item.h`,
//! `download_danger_type.h`, `download_interrupt_reason_values.h`,
//! `components/history/core/browser/download_constants.h` and
//! `download_database.cc`, src main 848a3597aa37af670985da04334bd55d89b8b5c2),
//! used only as numeric facts. `embedder_download_data` is not read.
//!
//! WEB-06 adds Firefox downloads from `places.sqlite` (`super::firefox_dl`)
//! to the same records; schema 2 lists the databases of a profile.
use super::{
    EPOCH_CHROMIUM, MASK, browser_of, cell, chromium_utc, damage, int, open_history, redact_url,
    text,
};
use crate::evtx::Finding;
use crate::sqlite::{Value, set};
use crate::{Error, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "difiro.web-downloads/2";

/// `downloads.state`; 3 is the old value of interrupted (bug 140687).
pub fn state_name(raw: i64) -> &'static str {
    match raw {
        0 => "in_progress",
        1 => "complete",
        2 => "cancelled",
        3 | 4 => "interrupted",
        _ => "unknown",
    }
}

/// `downloads.danger_type`, by value.
pub const DANGER: [&str; 26] = [
    "not_dangerous",
    "dangerous_file",
    "dangerous_url",
    "dangerous_content",
    "maybe_dangerous_content",
    "uncommon_content",
    "user_validated",
    "dangerous_host",
    "potentially_unwanted",
    "allowlisted_by_policy",
    "async_scanning",
    "blocked_password_protected",
    "blocked_too_large",
    "sensitive_content_warning",
    "sensitive_content_block",
    "deep_scanned_safe",
    "deep_scanned_opened_dangerous",
    "prompt_for_scanning",
    "blocked_unsupported_filetype",
    "dangerous_account_compromise",
    "deep_scanned_failed",
    "prompt_for_local_password_scanning",
    "async_local_password_scanning",
    "blocked_scan_failed",
    "forced_save_to_gdrive",
    "forced_save_to_onedrive",
];

/// Danger types that carry no warning of Chromium.
pub const DANGER_QUIET: [i64; 3] = [0, 9, 15];

/// `downloads.interrupt_reason`.
pub const INTERRUPT: [(i64, &str); 32] = [
    (0, "none"),
    (1, "file_failed"),
    (2, "file_access_denied"),
    (3, "file_no_space"),
    (5, "file_name_too_long"),
    (6, "file_too_large"),
    (7, "file_virus_infected"),
    (10, "file_transient_error"),
    (11, "file_blocked"),
    (12, "file_security_check_failed"),
    (13, "file_too_short"),
    (14, "file_hash_mismatch"),
    (15, "file_same_as_source"),
    (20, "network_failed"),
    (21, "network_timeout"),
    (22, "network_disconnected"),
    (23, "network_server_down"),
    (24, "network_invalid_request"),
    (30, "server_failed"),
    (31, "server_no_range"),
    (32, "server_precondition"),
    (33, "server_bad_content"),
    (34, "server_unauthorized"),
    (35, "server_cert_problem"),
    (36, "server_forbidden"),
    (37, "server_unreachable"),
    (38, "server_content_length_mismatch"),
    (39, "server_cross_origin_redirect"),
    (40, "user_canceled"),
    (41, "user_shutdown"),
    (50, "crash"),
    (51, "local_download_blocked"),
];

pub fn interrupt_name(raw: i64) -> &'static str {
    INTERRUPT
        .iter()
        .find(|(v, _)| *v == raw)
        .map_or("unknown", |(_, n)| n)
}

#[derive(Serialize, Debug, Clone)]
pub struct ChainUrl {
    pub index: i64,
    /// Address with secret-bearing values replaced (see `web::MASK`).
    pub url: Option<String>,
    pub url_redacted: Vec<String>,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct Slices {
    pub count: u64,
    pub finished: u64,
    pub received_bytes: i64,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct Download {
    /// Profile, database, table and download ID: unique across profiles.
    pub key: String,
    /// "chromium" or "firefox".
    pub family: &'static str,
    /// Chromium `downloads.id`; Firefox `moz_places.id` of the source page.
    pub download_id: i64,
    pub guid: Option<String>,
    pub target_path: Option<String>,
    pub current_path: Option<String>,
    pub start_time: Option<i64>,
    pub start_time_utc: Option<String>,
    pub end_time: Option<i64>,
    pub end_time_utc: Option<String>,
    /// Epoch of the raw times above (microseconds since this instant).
    pub time_epoch: &'static str,
    pub last_access_time: Option<i64>,
    pub last_access_time_utc: Option<String>,
    pub received_bytes: Option<i64>,
    pub total_bytes: Option<i64>,
    pub state: &'static str,
    pub state_raw: Option<i64>,
    /// "complete", "incomplete", "inconsistent" (recorded complete, but
    /// the record disagrees: see `incomplete_reasons`) or, for Firefox,
    /// "unconfirmed" (no usable download metadata: the record does not
    /// confirm that a file was written).
    pub completion: &'static str,
    pub incomplete_reasons: Vec<&'static str>,
    pub danger_type: &'static str,
    pub danger_raw: Option<i64>,
    pub interrupt_reason: &'static str,
    pub interrupt_raw: Option<i64>,
    /// SHA-256 of the contents as Chromium recorded it, hex.
    pub content_sha256: Option<String>,
    pub opened: Option<bool>,
    pub transient: Option<bool>,
    pub mime_type: Option<String>,
    pub original_mime_type: Option<String>,
    pub http_method: Option<String>,
    pub referrer: Option<String>,
    pub site_url: Option<String>,
    pub tab_url: Option<String>,
    pub tab_referrer_url: Option<String>,
    pub by_ext_id: Option<String>,
    pub by_ext_name: Option<String>,
    pub by_web_app_id: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub url_chain: Vec<ChainUrl>,
    /// First and last address of the chain.
    pub source_url: Option<String>,
    pub final_url: Option<String>,
    /// More than one address in the chain.
    pub redirected: bool,
    pub redirects: usize,
    pub slices: Option<Slices>,
    /// Firefox annotations as written (WEB-06).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firefox: Option<super::firefox_dl::FirefoxMeta>,
}

/// One database a profile's downloads come from.
#[derive(Serialize, Debug, Clone, Default)]
pub struct DownloadsDb {
    /// "History" or "places.sqlite".
    pub file: &'static str,
    pub family: &'static str,
    pub time_epoch: &'static str,
    /// SHA-256 of the copy the rows come from.
    pub sha256: String,
    /// WEB-02 state: "ok", "anomalies" or "rejected".
    pub state: &'static str,
    pub view: Option<&'static str>,
    /// Chromium `meta.version` or Firefox `user_version`.
    pub schema_version: Option<i64>,
    pub downloads: usize,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct ProfileDownloads {
    pub id: String,
    pub path: String,
    pub browser: &'static str,
    /// "chromium", "firefox", "mixed" or "unknown".
    pub family: &'static str,
    pub databases: Vec<DownloadsDb>,
    pub downloads: Vec<Download>,
    pub findings: Vec<Finding>,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub schema: &'static str,
    /// "ok" or "anomalies".
    pub state: &'static str,
    pub mask: &'static str,
    pub profiles: Vec<ProfileDownloads>,
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

pub(super) fn some_text(t: &crate::sqlite::TableRows, row: &[Value], name: &str) -> Option<String> {
    text(t, row, name).filter(|s| !s.is_empty())
}

fn url_text(
    t: &crate::sqlite::TableRows,
    row: &[Value],
    name: &str,
    masked: &mut u64,
) -> Option<String> {
    some_text(t, row, name).map(|u| {
        let (u, n) = redact_url(&u);
        *masked += u64::from(!n.is_empty());
        u
    })
}

/// Time of a column: raw value and UTC text; 0 means "not set" unless
/// `required`. Counts values that are set but not a valid time.
fn time(raw: Option<i64>, required: bool, bad: &mut u64) -> (Option<i64>, Option<String>) {
    match raw {
        Some(0) if !required => (None, None),
        Some(v) => {
            let u = chromium_utc(v);
            *bad += u64::from(u.is_none());
            (Some(v), u)
        }
        None => {
            *bad += u64::from(required);
            (None, None)
        }
    }
}

/// Completion of a record and the reasons it is not complete.
fn completion(d: &Download) -> (&'static str, Vec<&'static str>) {
    let mut why = Vec::new();
    match d.state {
        "complete" => {}
        "in_progress" => why.push("state_in_progress"),
        "cancelled" => why.push("state_cancelled"),
        "interrupted" => why.push("state_interrupted"),
        _ => why.push("state_unknown"),
    }
    if d.end_time.is_none() {
        why.push("no_end_time");
    }
    if let (Some(r), Some(t)) = (d.received_bytes, d.total_bytes)
        && t > 0
        && r < t
    {
        why.push("bytes_short");
    }
    match (&d.target_path, &d.current_path) {
        (None, _) => why.push("no_target_path"),
        (Some(t), c) if c.as_ref() != Some(t) => why.push("path_not_final"),
        _ => {}
    }
    if d.slices.as_ref().is_some_and(|s| s.finished < s.count) {
        why.push("slices_unfinished");
    }
    let c = match (d.state, why.is_empty()) {
        ("complete", true) => "complete",
        ("complete", false) => "inconsistent",
        _ => "incomplete",
    };
    (c, why)
}

fn history(id: &str, path: &Path, out: &mut ProfileDownloads) -> Result<()> {
    history_view(id, &set::load(path)?, out)
}

pub(crate) fn history_view(id: &str, l: &set::Loaded, out: &mut ProfileDownloads) -> Result<()> {
    let f = &mut out.findings;
    let mut db = DownloadsDb {
        file: "History",
        family: "chromium",
        time_epoch: EPOCH_CHROMIUM,
        sha256: l.report.sha256.clone(),
        state: l.report.state,
        ..DownloadsDb::default()
    };
    let Some(h) = open_history(l, f) else {
        out.databases.push(db);
        return Ok(());
    };
    db.view = Some(h.view);
    db.schema_version = h.version;
    let Some(dl) = h.table("downloads") else {
        f.push(Finding::anomaly(
            "downloads_missing",
            "History: table downloads is missing".into(),
        ));
        out.databases.push(db);
        return Ok(());
    };
    damage("downloads", &dl, f);
    for c in ["state", "start_time", "target_path"] {
        if dl.col(c).is_none() {
            f.push(Finding::anomaly(
                "column_missing",
                format!("downloads: column {c} is missing"),
            ));
        }
    }
    // Chains: download ID → (chain_index, URL).
    let mut chains: BTreeMap<i64, Vec<(i64, Option<String>)>> = BTreeMap::new();
    match h.table("downloads_url_chains") {
        Some(c) => {
            damage("downloads_url_chains", &c, f);
            for (_, row) in &c.rows {
                if let (Some(d), Some(i)) = (int(&c, row, "id"), int(&c, row, "chain_index")) {
                    chains.entry(d).or_default().push((i, text(&c, row, "url")));
                }
            }
        }
        None => f.push(Finding::anomaly(
            "chains_table_missing",
            "History: table downloads_url_chains is missing; download addresses unknown".into(),
        )),
    }
    let mut slices: BTreeMap<i64, Slices> = BTreeMap::new();
    if let Some(s) = h.table("downloads_slices") {
        damage("downloads_slices", &s, f);
        for (_, row) in &s.rows {
            if let Some(d) = int(&s, row, "download_id") {
                let e = slices.entry(d).or_default();
                e.count += 1;
                e.finished += u64::from(int(&s, row, "finished").unwrap_or(0) != 0);
                e.received_bytes += int(&s, row, "received_bytes").unwrap_or(0);
            }
        }
    }
    let mut n = Counts::default();
    let start = out.downloads.len();
    for (rowid, row) in &dl.rows {
        let did = int(&dl, row, "id").unwrap_or(*rowid);
        let mut d = Download {
            key: format!("{id}/history/downloads/{did}"),
            family: "chromium",
            time_epoch: EPOCH_CHROMIUM,
            download_id: did,
            guid: some_text(&dl, row, "guid"),
            target_path: some_text(&dl, row, "target_path"),
            current_path: some_text(&dl, row, "current_path"),
            received_bytes: int(&dl, row, "received_bytes"),
            total_bytes: int(&dl, row, "total_bytes"),
            mime_type: some_text(&dl, row, "mime_type"),
            original_mime_type: some_text(&dl, row, "original_mime_type"),
            http_method: some_text(&dl, row, "http_method"),
            by_ext_id: some_text(&dl, row, "by_ext_id"),
            by_ext_name: some_text(&dl, row, "by_ext_name"),
            by_web_app_id: some_text(&dl, row, "by_web_app_id"),
            etag: some_text(&dl, row, "etag"),
            last_modified: some_text(&dl, row, "last_modified"),
            opened: int(&dl, row, "opened").map(|v| v != 0),
            transient: int(&dl, row, "transient").map(|v| v != 0),
            ..Download::default()
        };
        d.referrer = url_text(&dl, row, "referrer", &mut n.masked);
        d.site_url = url_text(&dl, row, "site_url", &mut n.masked);
        d.tab_url = url_text(&dl, row, "tab_url", &mut n.masked);
        d.tab_referrer_url = url_text(&dl, row, "tab_referrer_url", &mut n.masked);
        (d.start_time, d.start_time_utc) = time(int(&dl, row, "start_time"), true, &mut n.bad_time);
        (d.end_time, d.end_time_utc) = time(int(&dl, row, "end_time"), false, &mut n.bad_time);
        (d.last_access_time, d.last_access_time_utc) =
            time(int(&dl, row, "last_access_time"), false, &mut n.bad_time);
        if let (Some(s), Some(e)) = (d.start_time, d.end_time)
            && e < s
        {
            n.order += 1;
        }
        d.state_raw = int(&dl, row, "state");
        d.state = d.state_raw.map_or("unknown", state_name);
        n.state_unknown += u64::from(d.state == "unknown");
        d.danger_raw = int(&dl, row, "danger_type");
        d.danger_type = d
            .danger_raw
            .and_then(|v| usize::try_from(v).ok())
            .and_then(|i| DANGER.get(i))
            .copied()
            .unwrap_or("unknown");
        n.danger_unknown += u64::from(d.danger_type == "unknown");
        n.danger += u64::from(d.danger_raw.is_some_and(|v| !DANGER_QUIET.contains(&v)));
        d.interrupt_raw = int(&dl, row, "interrupt_reason");
        d.interrupt_reason = d.interrupt_raw.map_or("unknown", interrupt_name);
        n.interrupt_unknown += u64::from(d.interrupt_reason == "unknown");
        match cell(&dl, row, "hash") {
            Some(Value::Blob(b)) if b.len() == 32 => d.content_sha256 = Some(hex(b)),
            Some(Value::Blob(b)) if b.is_empty() => {}
            None | Some(Value::Null) => {}
            Some(_) => n.bad_hash += 1,
        }
        match chains.remove(&did) {
            Some(mut c) => {
                c.sort_by_key(|(i, _)| *i);
                if c.iter().enumerate().any(|(k, (i, _))| *i != k as i64) {
                    n.gap += 1;
                }
                d.url_chain = c
                    .into_iter()
                    .map(|(index, u)| {
                        let (url, url_redacted) = match u {
                            Some(u) => {
                                let (u, r) = redact_url(&u);
                                (Some(u), r)
                            }
                            None => (None, Vec::new()),
                        };
                        n.masked += u64::from(!url_redacted.is_empty());
                        ChainUrl {
                            index,
                            url,
                            url_redacted,
                        }
                    })
                    .collect();
            }
            None => n.no_chain += 1,
        }
        d.source_url = d.url_chain.first().and_then(|c| c.url.clone());
        d.final_url = d.url_chain.last().and_then(|c| c.url.clone());
        d.redirects = d.url_chain.len().saturating_sub(1);
        d.redirected = d.redirects > 0;
        n.redirected += u64::from(d.redirected);
        d.slices = slices.remove(&did);
        (d.completion, d.incomplete_reasons) = completion(&d);
        n.incomplete += u64::from(d.completion == "incomplete");
        n.inconsistent += u64::from(d.completion == "inconsistent");
        out.downloads.push(d);
    }
    let orphans = chains.len() + slices.len();
    n.report(orphans, &mut out.findings);
    db.downloads = out.downloads.len() - start;
    out.databases.push(db);
    Ok(())
}

/// Per-database counters behind the summary findings.
#[derive(Default)]
pub(super) struct Counts {
    pub masked: u64,
    pub bad_time: u64,
    pub order: u64,
    pub state_unknown: u64,
    pub danger_unknown: u64,
    pub danger: u64,
    pub interrupt_unknown: u64,
    pub bad_hash: u64,
    pub gap: u64,
    pub no_chain: u64,
    pub redirected: u64,
    pub incomplete: u64,
    pub inconsistent: u64,
    pub unconfirmed: u64,
    pub deleted: u64,
}

impl Counts {
    pub(super) fn report(&self, orphans: usize, f: &mut Vec<Finding>) {
        let anomalies = [
            (
                self.no_chain,
                "chain_missing",
                "downloads without an address chain",
            ),
            (self.gap, "chain_gap", "address chains with a numbering gap"),
            (
                self.bad_time,
                "time_invalid",
                "invalid download times (zero, negative or out of range)",
            ),
            (
                self.order,
                "time_order",
                "downloads ended before they started",
            ),
            (
                self.state_unknown,
                "state_unknown",
                "downloads with an unknown state",
            ),
            (
                self.danger_unknown,
                "danger_unknown",
                "downloads with an unknown danger type",
            ),
            (
                self.interrupt_unknown,
                "interrupt_unknown",
                "downloads with an unknown interrupt reason",
            ),
            (
                self.bad_hash,
                "hash_invalid",
                "content checksums of the wrong length or type",
            ),
            (
                self.inconsistent,
                "complete_inconsistent",
                "downloads recorded as complete but with an inconsistent record",
            ),
        ];
        for (n, code, what) in anomalies {
            if n > 0 {
                f.push(Finding::anomaly(code, format!("{n} {what}")));
            }
        }
        if orphans > 0 {
            f.push(Finding::anomaly(
                "chain_orphan",
                format!("{orphans} chains or fragments refer to a download that is not in the downloads table"),
            ));
        }
        let infos = [
            (
                self.incomplete,
                "incomplete",
                "unfinished downloads (interrupted, canceled or in progress)",
            ),
            (
                self.redirected,
                "redirected",
                "downloads with a redirect (more than one address in the chain)",
            ),
            (
                self.danger,
                "danger_flagged",
                "downloads with a browser warning or block",
            ),
            (
                self.unconfirmed,
                "unconfirmed",
                "Firefox downloads without metadata: file write unconfirmed",
            ),
            (
                self.deleted,
                "file_deleted",
                "Firefox downloads marked as deleted from disk",
            ),
        ];
        for (n, code, what) in infos {
            if n > 0 {
                f.push(Finding::info(code, format!("{n} {what}")));
            }
        }
        if self.masked > 0 {
            f.push(Finding::info(
                "url_redacted",
                format!(
                    "{} addresses with values replaced by {MASK} (“metadata without secrets” mode)",
                    self.masked
                ),
            ));
        }
    }
}

/// Downloads of every Chromium and Firefox profile among the folders, P1,
/// P2, … in the order given (the same numbering as `web-profile`).
pub fn read(dirs: &[PathBuf]) -> Result<Report> {
    let mut r = Report {
        schema: SCHEMA,
        state: "ok",
        mask: MASK,
        profiles: Vec::new(),
    };
    for (i, d) in dirs.iter().enumerate() {
        if !std::fs::metadata(d)?.is_dir() {
            return Err(Error::Invalid(format!(
                "WEB [not_dir]: {} is not a profile folder",
                d.display()
            )));
        }
        let id = format!("P{}", i + 1);
        let mut p = ProfileDownloads {
            id: id.clone(),
            path: d.display().to_string(),
            browser: browser_of(d),
            ..ProfileDownloads::default()
        };
        let h = d.join("History");
        let pl = d.join("places.sqlite");
        let (ch, fx) = (h.is_file(), pl.is_file());
        if ch {
            history(&id, &h, &mut p)?;
        }
        if fx {
            super::firefox_dl::places_view(&id, &set::load(&pl)?, &mut p)?;
        }
        p.family = match (ch, fx) {
            (true, false) => "chromium",
            (false, true) => "firefox",
            (true, true) => {
                p.findings.push(Finding::info(
                    "family_mixed",
                    "The folder has History and places.sqlite: downloads of both families in one result".into(),
                ));
                "mixed"
            }
            (false, false) => {
                p.findings.push(Finding::anomaly(
                    "history_absent",
                    "The folder has no History or places.sqlite file".into(),
                ));
                "unknown"
            }
        };
        // UTC text orders both epochs together; no valid start sorts first.
        p.downloads.sort_by(|a, b| {
            (a.start_time_utc.as_deref(), a.family, a.download_id).cmp(&(
                b.start_time_utc.as_deref(),
                b.family,
                b.download_id,
            ))
        });
        r.profiles.push(p);
    }
    if r.profiles
        .iter()
        .flat_map(|p| &p.findings)
        .any(|x| x.kind == "anomaly")
    {
        r.state = "anomalies";
    }
    Ok(r)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::profile::tests::{META, URLS, folder, meta};
    use super::super::visits::tests::T0;
    use super::*;
    use crate::evtx::sample::dir;
    use crate::sqlite::synth::{Db, Txn, Wal, changed_pages};

    pub(crate) const DOWNLOADS: &str = "CREATE TABLE downloads (id INTEGER PRIMARY KEY,guid VARCHAR NOT NULL,current_path LONGVARCHAR NOT NULL,target_path LONGVARCHAR NOT NULL,start_time INTEGER NOT NULL,received_bytes INTEGER NOT NULL,total_bytes INTEGER NOT NULL,state INTEGER NOT NULL,danger_type INTEGER NOT NULL,interrupt_reason INTEGER NOT NULL,hash BLOB NOT NULL,end_time INTEGER NOT NULL,opened INTEGER NOT NULL,last_access_time INTEGER NOT NULL,transient INTEGER NOT NULL,referrer VARCHAR NOT NULL,site_url VARCHAR NOT NULL,embedder_download_data VARCHAR NOT NULL,tab_url VARCHAR NOT NULL,tab_referrer_url VARCHAR NOT NULL,http_method VARCHAR NOT NULL,by_ext_id VARCHAR NOT NULL,by_ext_name VARCHAR NOT NULL,by_web_app_id VARCHAR NOT NULL,etag VARCHAR NOT NULL,last_modified VARCHAR NOT NULL,mime_type VARCHAR(255) NOT NULL,original_mime_type VARCHAR(255) NOT NULL)";
    pub(crate) const CHAINS: &str = "CREATE TABLE downloads_url_chains (id INTEGER NOT NULL,chain_index INTEGER NOT NULL,url LONGVARCHAR NOT NULL, PRIMARY KEY (id, chain_index) )";
    pub(crate) const SLICES: &str = "CREATE TABLE downloads_slices (download_id INTEGER NOT NULL,offset INTEGER NOT NULL,received_bytes INTEGER NOT NULL,finished INTEGER NOT NULL DEFAULT 0,PRIMARY KEY (download_id, offset) )";

    /// What differs between the synthetic downloads.
    pub(crate) struct Dl<'a> {
        pub id: i64,
        pub path: &'a str,
        pub final_path: &'a str,
        pub start: i64,
        pub end: i64,
        pub received: i64,
        pub total: i64,
        pub state: i64,
        pub danger: i64,
        pub interrupt: i64,
        pub hash: Vec<u8>,
        pub mime: &'a str,
    }

    pub(crate) fn row(d: &Dl) -> (i64, Vec<Value>) {
        let t = |s: &str| Value::Text(s.into());
        (
            d.id,
            vec![
                Value::Null,
                t(&format!("0000000{}-aaaa-4bbb-8ccc-000000000000", d.id)),
                t(d.path),
                t(d.final_path),
                Value::Int(d.start),
                Value::Int(d.received),
                Value::Int(d.total),
                Value::Int(d.state),
                Value::Int(d.danger),
                Value::Int(d.interrupt),
                Value::Blob(d.hash.clone()),
                Value::Int(d.end),
                Value::Int(0),
                Value::Int(0),
                Value::Int(0),
                t("https://strona.example/pliki?sid=SEKRET-REF"),
                t("https://strona.example/"),
                t("SEKRET-EMBEDDER"),
                t("https://strona.example/pliki"),
                t(""),
                t("GET"),
                t(""),
                t(""),
                t(""),
                t("\"e1\""),
                t("Fri, 18 Dec 2026 10:00:00 GMT"),
                t(d.mime),
                t(d.mime),
            ],
        )
    }

    pub(crate) fn chain(rowid: i64, id: i64, index: i64, url: &str) -> (i64, Vec<Value>) {
        (
            rowid,
            vec![Value::Int(id), Value::Int(index), Value::Text(url.into())],
        )
    }

    const NETWORK_FAILED: i64 = 20;

    /// Four downloads: 1 complete after two redirects (signed address),
    /// 2 interrupted by the network with a partial file, 3 complete
    /// directly, 4 in progress after a redirect with an unfinished slice.
    pub(crate) fn profile() -> Db {
        let mut d = Db::new(4096);
        d.table("meta", META, meta(70));
        d.table("urls", URLS, vec![]);
        let base = Dl {
            id: 1,
            path: "C:\\Users\\jan\\Downloads\\narzedzie.zip",
            final_path: "C:\\Users\\jan\\Downloads\\narzedzie.zip",
            start: T0,
            end: T0 + 4_000_000,
            received: 2048,
            total: 2048,
            state: 1,
            danger: 0,
            interrupt: 0,
            hash: (0u8..32).collect(),
            mime: "application/zip",
        };
        d.table(
            "downloads",
            DOWNLOADS,
            vec![
                row(&base),
                row(&Dl {
                    id: 2,
                    path: "C:\\Users\\jan\\Downloads\\Niepotwierdzone 1.crdownload",
                    final_path: "C:\\Users\\jan\\Downloads\\obraz.iso",
                    start: T0 + 60_000_000,
                    end: 0,
                    received: 1000,
                    total: 5000,
                    state: 4,
                    interrupt: NETWORK_FAILED,
                    hash: vec![],
                    mime: "application/octet-stream",
                    ..base
                }),
                row(&Dl {
                    id: 3,
                    path: "C:\\Users\\jan\\Downloads\\opis.pdf",
                    final_path: "C:\\Users\\jan\\Downloads\\opis.pdf",
                    start: T0 + 120_000_000,
                    end: T0 + 121_000_000,
                    received: 300,
                    total: 300,
                    danger: 5,
                    hash: vec![0xab; 32],
                    mime: "application/pdf",
                    ..base
                }),
                row(&Dl {
                    id: 4,
                    path: "C:\\Users\\jan\\Downloads\\duzy.bin.crdownload",
                    final_path: "C:\\Users\\jan\\Downloads\\duzy.bin",
                    start: T0 + 180_000_000,
                    end: 0,
                    received: 700,
                    total: 0,
                    state: 0,
                    hash: vec![],
                    mime: "",
                    ..base
                }),
            ],
        );
        d.table(
            "downloads_url_chains",
            CHAINS,
            vec![
                chain(1, 1, 0, "https://strona.example/pobierz/7"),
                chain(2, 1, 1, "https://cdn.example/r/7"),
                chain(
                    3,
                    1,
                    2,
                    "https://pliki.example/narzedzie.zip?X-Amz-Signature=SEKRET-SIG&X-Amz-Expires=60",
                ),
                chain(4, 2, 0, "https://obrazy.example/obraz.iso"),
                chain(5, 3, 0, "https://strona.example/opis.pdf"),
                chain(6, 4, 0, "https://strona.example/duzy"),
                chain(7, 4, 1, "https://lustro.example/duzy.bin"),
            ],
        );
        d.table(
            "downloads_slices",
            SLICES,
            vec![
                (
                    1,
                    vec![Value::Int(4), Value::Int(0), Value::Int(500), Value::Int(1)],
                ),
                (
                    2,
                    vec![
                        Value::Int(4),
                        Value::Int(500),
                        Value::Int(200),
                        Value::Int(0),
                    ],
                ),
            ],
        );
        d
    }

    fn by_id(p: &ProfileDownloads, id: i64) -> &Download {
        p.downloads.iter().find(|d| d.download_id == id).unwrap()
    }

    #[test]
    fn chain_completion_and_redirect_are_told_apart() {
        let d = dir("web-downloads");
        let a = folder(
            &d,
            "Users/jan/AppData/Local/Google/Chrome/User Data/Default",
        );
        std::fs::write(a.join("History"), profile().bytes()).unwrap();
        let r = read(std::slice::from_ref(&a)).unwrap();
        let p = &r.profiles[0];
        assert_eq!(r.state, "ok", "{:?}", p.findings);
        assert_eq!(r.schema, "difiro.web-downloads/2");
        assert_eq!(
            (
                p.browser,
                p.databases[0].view,
                p.databases[0].schema_version
            ),
            ("chrome", Some("base"), Some(70))
        );
        assert_eq!(p.downloads.len(), 4);
        assert_eq!(
            p.downloads
                .iter()
                .map(|d| d.download_id)
                .collect::<Vec<_>>(),
            [1, 2, 3, 4]
        );
        // 1: complete, redirected twice, signed final address masked.
        let one = by_id(p, 1);
        assert_eq!(one.key, "P1/history/downloads/1");
        assert_eq!((one.state, one.completion), ("complete", "complete"));
        assert!(one.incomplete_reasons.is_empty());
        assert!(one.redirected);
        assert_eq!(one.redirects, 2);
        assert_eq!(
            one.url_chain.iter().map(|c| c.index).collect::<Vec<_>>(),
            [0, 1, 2]
        );
        assert_eq!(
            one.source_url.as_deref(),
            Some("https://strona.example/pobierz/7")
        );
        assert_eq!(
            one.final_url.as_deref(),
            Some("https://pliki.example/narzedzie.zip?X-Amz-Signature=[redacted]&X-Amz-Expires=60")
        );
        assert_eq!(one.url_chain[2].url_redacted, ["X-Amz-Signature"]);
        assert_eq!(
            one.content_sha256.as_deref(),
            Some("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        );
        assert_eq!(
            one.start_time_utc.as_deref(),
            Some("2026-12-19T03:17:30.0000000Z")
        );
        assert_eq!(
            one.end_time_utc.as_deref(),
            Some("2026-12-19T03:17:34.0000000Z")
        );
        assert_eq!(one.last_access_time, None);
        assert_eq!(
            one.referrer.as_deref(),
            Some("https://strona.example/pliki?sid=[redacted]")
        );
        assert_eq!(
            (one.danger_type, one.interrupt_reason),
            ("not_dangerous", "none")
        );
        assert_eq!(one.http_method.as_deref(), Some("GET"));
        // 2: interrupted without redirect: not complete, not redirected.
        let two = by_id(p, 2);
        assert_eq!((two.state, two.completion), ("interrupted", "incomplete"));
        assert!(!two.redirected && two.redirects == 0);
        assert_eq!(two.interrupt_reason, "network_failed");
        assert_eq!(
            two.incomplete_reasons,
            [
                "state_interrupted",
                "no_end_time",
                "bytes_short",
                "path_not_final"
            ]
        );
        assert_eq!((two.end_time, two.content_sha256.as_deref()), (None, None));
        assert_eq!(two.source_url, two.final_url);
        // 3: complete, direct, with a Chromium warning.
        let three = by_id(p, 3);
        assert_eq!((three.completion, three.redirected), ("complete", false));
        assert_eq!(three.danger_type, "uncommon_content");
        // 4: in progress after a redirect, one slice not finished.
        let four = by_id(p, 4);
        assert_eq!((four.state, four.completion), ("in_progress", "incomplete"));
        assert!(four.redirected);
        let s = four.slices.as_ref().unwrap();
        assert_eq!((s.count, s.finished, s.received_bytes), (2, 1, 700));
        assert_eq!(
            four.incomplete_reasons,
            [
                "state_in_progress",
                "no_end_time",
                "path_not_final",
                "slices_unfinished"
            ]
        );
        assert_eq!(four.mime_type, None);
        let codes: Vec<_> = p.findings.iter().map(|f| f.code).collect();
        for c in ["incomplete", "redirected", "danger_flagged", "url_redacted"] {
            assert!(codes.contains(&c), "{c} {codes:?}");
        }
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("SEKRET"), "{json}");
    }

    #[test]
    fn broken_chains_and_unknown_codes_are_anomalies() {
        let d = dir("web-downloads-bad");
        let a = folder(&d, "Default");
        let mut db = profile();
        // Download 1 loses chain index 1, download 3 its whole chain,
        // an orphan chain and slice point at download 9.
        db.rows("downloads_url_chains")
            .retain(|(rowid, _)| *rowid != 2 && *rowid != 5);
        db.rows("downloads_url_chains")
            .push(chain(8, 9, 0, "https://sierota.example/"));
        db.rows("downloads_slices").push((
            3,
            vec![Value::Int(9), Value::Int(0), Value::Int(1), Value::Int(1)],
        ));
        let mut odd = row(&Dl {
            id: 5,
            path: "C:\\x",
            final_path: "C:\\y",
            start: T0 + 300_000_000,
            end: T0,
            received: 10,
            total: 10,
            state: 9,
            danger: 99,
            interrupt: 77,
            hash: vec![1, 2, 3],
            mime: "",
        });
        odd.1[3] = Value::Text("C:\\x".into());
        db.rows("downloads").push(odd);
        // Recorded complete, but the received bytes are short.
        let mut short = row(&Dl {
            id: 6,
            path: "C:\\z",
            final_path: "C:\\z",
            start: T0 + 400_000_000,
            end: T0 + 401_000_000,
            received: 5,
            total: 10,
            state: 1,
            danger: 0,
            interrupt: 0,
            hash: vec![],
            mime: "",
        });
        short.1[1] = Value::Text(String::new());
        db.rows("downloads").push(short);
        db.rows("downloads_url_chains")
            .push(chain(9, 6, 0, "https://z.example/"));
        std::fs::write(a.join("History"), db.bytes()).unwrap();
        let r = read(std::slice::from_ref(&a)).unwrap();
        assert_eq!(r.state, "anomalies");
        let p = &r.profiles[0];
        let codes: Vec<_> = p.findings.iter().map(|f| f.code).collect();
        for c in [
            "chain_gap",
            "chain_missing",
            "chain_orphan",
            "state_unknown",
            "danger_unknown",
            "interrupt_unknown",
            "hash_invalid",
            "time_order",
            "complete_inconsistent",
        ] {
            assert!(codes.contains(&c), "{c} {codes:?}");
        }
        let orphan = p
            .findings
            .iter()
            .find(|f| f.code == "chain_orphan")
            .unwrap();
        assert!(orphan.text.starts_with("2 "), "{}", orphan.text);
        let one = by_id(p, 1);
        assert_eq!(
            one.url_chain.iter().map(|c| c.index).collect::<Vec<_>>(),
            [0, 2]
        );
        assert_eq!(by_id(p, 3).url_chain.len(), 0);
        let five = by_id(p, 5);
        assert_eq!(
            (five.state, five.danger_type, five.interrupt_reason),
            ("unknown", "unknown", "unknown")
        );
        assert_eq!(
            (five.state_raw, five.danger_raw, five.interrupt_raw),
            (Some(9), Some(99), Some(77))
        );
        assert_eq!(five.content_sha256, None);
        let six = by_id(p, 6);
        assert_eq!(
            (six.completion, six.guid.as_deref()),
            ("inconsistent", None)
        );
        assert_eq!(six.incomplete_reasons, ["bytes_short"]);
    }

    #[test]
    fn wal_completion_missing_tables_and_bad_input() {
        let d = dir("web-downloads-wal");
        let a = folder(&d, "Default");
        let v1 = profile().bytes();
        let mut db2 = profile();
        // The WAL finishes download 2: complete, final path, full size.
        db2.rows("downloads")[1] = row(&Dl {
            id: 2,
            path: "C:\\Users\\jan\\Downloads\\obraz.iso",
            final_path: "C:\\Users\\jan\\Downloads\\obraz.iso",
            start: T0 + 60_000_000,
            end: T0 + 90_000_000,
            received: 5000,
            total: 5000,
            state: 1,
            danger: 0,
            interrupt: 0,
            hash: vec![0xcd; 32],
            mime: "application/octet-stream",
        });
        db2.change_counter = 2;
        let v2 = db2.bytes();
        let mut w = Wal::new(4096, false);
        w.txn(Txn::commit(
            changed_pages(&v1, &v2, 4096),
            (v2.len() / 4096) as u32,
        ));
        std::fs::write(a.join("History"), &v1).unwrap();
        std::fs::write(a.join("History-wal"), w.bytes()).unwrap();
        let r = read(std::slice::from_ref(&a)).unwrap();
        let p = &r.profiles[0];
        assert_eq!(p.databases[0].view, Some("committed"));
        assert_eq!(by_id(p, 2).completion, "complete");
        std::fs::remove_file(a.join("History-wal")).unwrap();
        let r = read(std::slice::from_ref(&a)).unwrap();
        assert_eq!(by_id(&r.profiles[0], 2).completion, "incomplete");
        // No downloads table; a Firefox profile; no History at all.
        let bare = folder(&d, "bez");
        let mut h = Db::new(1024);
        h.table("meta", META, meta(70));
        std::fs::write(bare.join("History"), h.bytes()).unwrap();
        let fx = folder(&d, "fx");
        std::fs::write(fx.join("places.sqlite"), b"x").unwrap();
        let none = folder(&d, "pusty");
        let r = read(&[bare, fx.clone(), none]).unwrap();
        assert_eq!(r.state, "anomalies");
        assert_eq!(r.profiles[0].findings[0].code, "downloads_missing");
        assert!(
            r.profiles[1]
                .findings
                .iter()
                .any(|f| f.code == "db_rejected")
        );
        assert!(r.profiles[1].downloads.is_empty());
        assert_eq!(r.profiles[1].family, "firefox");
        assert_eq!(r.profiles[2].findings[0].code, "history_absent");
        assert!(matches!(
            read(&[fx.join("places.sqlite")]),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(read(&[fx.join("none")]), Err(Error::Io(_))));
    }
}
