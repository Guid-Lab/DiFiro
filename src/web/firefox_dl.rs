//! WEB-06. Firefox downloads from `places.sqlite`: the page annotations
//! `downloads/destinationFileURI` and `downloads/metaData` in `moz_annos`
//! (names in `moz_anno_attributes`) joined with `moz_places` and with the
//! download visits (`visit_type` 7) of the same page, read from the newest
//! committed view through WEB-02.
//!
//! Firefox keeps one pair of annotations per source page, so a page
//! downloaded twice shows the last download only; the number of download
//! visits is kept beside it. The page is the address before redirects
//! (`source.originalUrl`); the address after redirects is not recorded.
//!
//! Incomplete metadata does not confirm that a file was written: without a
//! usable `state` the record is "unconfirmed", and a finished state without
//! target, end time or size is "inconsistent". `deleted` means the user
//! removed the file through Firefox later; it is not checked on disk here
//! (WEB-07 compares records with the file system).
//!
//! Numeric facts from toolkit/components/downloads/DownloadHistory.sys.mjs
//! (METADATA_STATE_*: 1 finished, 2 failed, 3 canceled, 4 paused, 6 blocked
//! by parental controls, 8 dirty, 9 blocked by content analysis; endTime in
//! milliseconds since 1970), DownloadCore.sys.mjs (BLOCK_VERDICT_*) and
//! places/nsPlacesTables.h (moz_annos, moz_anno_attributes), mozilla-firefox/
//! firefox main 2161b67e58b2690b3e1697004a1fffe44f13d2c0. No Firefox code is
//! copied.
use super::downloads::{ChainUrl, Counts, Download, DownloadsDb, ProfileDownloads, some_text};
use super::{
    EPOCH_UNIX, damage, int, open_db, profile, prtime_utc, redact_url, text, user_version,
};
use crate::Result;
use crate::evtx::Finding;
use crate::sqlite::set;
use serde::Serialize;
use std::collections::BTreeMap;

pub const ANNO_TARGET: &str = "downloads/destinationFileURI";
pub const ANNO_META: &str = "downloads/metaData";
/// `moz_historyvisits.visit_type` of a download (TRANSITION_DOWNLOAD).
pub const VISIT_DOWNLOAD: i64 = 7;

/// `metaData.state`, by value.
pub fn state_name(raw: i64) -> &'static str {
    match raw {
        1 => "complete",
        2 => "failed",
        3 => "cancelled",
        4 => "paused",
        6 => "blocked_parental",
        8 => "blocked_reputation",
        9 => "blocked_content_analysis",
        _ => "unknown",
    }
}

/// `metaData.reputationCheckVerdict` as a danger type.
pub fn verdict_name(v: &str) -> &'static str {
    match v {
        "Malware" => "malware",
        "PotentiallyUnwanted" => "potentially_unwanted",
        "Insecure" => "insecure",
        "Uncommon" => "uncommon",
        "DownloadSpam" => "download_spam",
        _ => "unknown",
    }
}

/// The annotations of one page as Firefox wrote them.
#[derive(Serialize, Debug, Clone, Default)]
pub struct FirefoxMeta {
    /// `downloads/destinationFileURI` (a file: URI).
    pub target_uri: Option<String>,
    /// `downloads/metaData` present, and parsed as a JSON object.
    pub metadata_present: bool,
    pub metadata_valid: bool,
    pub state_raw: Option<i64>,
    /// Milliseconds since 1970-01-01 UTC, as written.
    pub end_time_ms: Option<i64>,
    pub file_size: Option<i64>,
    pub deleted: Option<bool>,
    pub reputation_verdict: Option<String>,
    /// `dateAdded` and `lastModified` of the metadata annotation (PRTime).
    pub anno_added_utc: Option<String>,
    pub anno_modified_utc: Option<String>,
    /// Download visits of the page; the annotations keep the last one.
    pub download_visits: u64,
}

/// Windows path of a file: URI (percent-decoded); `None` for other URIs.
pub fn file_uri_path(uri: &str) -> Option<String> {
    let rest = uri
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("file://"))
        .map(|_| &uri[7..])?;
    let raw = percent_decode(rest)?;
    let p = match raw.strip_prefix('/') {
        // file:///C:/dir → C:\dir
        Some(local) if local.as_bytes().get(1) == Some(&b':') => local.to_owned(),
        Some(_) => return None,
        // file://server/share → \\server\share
        None if !raw.is_empty() => format!("//{raw}"),
        None => return None,
    };
    Some(p.replace('/', "\\"))
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Completion of a Firefox record and the reasons it is not complete.
fn completion(d: &Download, m: &FirefoxMeta) -> (&'static str, Vec<&'static str>) {
    let mut why = Vec::new();
    if !m.metadata_present {
        why.push("metadata_missing");
    } else if !m.metadata_valid {
        why.push("metadata_invalid");
    } else if m.state_raw.is_none() {
        why.push("state_missing");
    }
    match d.state {
        "complete" | "not_recorded" => {}
        "failed" => why.push("state_failed"),
        "cancelled" => why.push("state_cancelled"),
        "paused" => why.push("state_paused"),
        "unknown" => why.push("state_unknown"),
        _ => why.push("state_blocked"),
    }
    if d.end_time.is_none() {
        why.push("no_end_time");
    }
    if d.target_path.is_none() {
        why.push("no_target_path");
    }
    if d.state == "complete" && m.file_size.is_none() {
        why.push("no_file_size");
    }
    let c = match d.state {
        "not_recorded" => "unconfirmed",
        "complete" if why.is_empty() => "complete",
        "complete" => "inconsistent",
        _ => "incomplete",
    };
    (c, why)
}

/// Reads the downloads of one loaded `places.sqlite` into `out`.
pub(crate) fn places_view(id: &str, l: &set::Loaded, out: &mut ProfileDownloads) -> Result<()> {
    let f = &mut out.findings;
    let mut db = DownloadsDb {
        file: "places.sqlite",
        family: "firefox",
        time_epoch: EPOCH_UNIX,
        sha256: l.report.sha256.clone(),
        state: l.report.state,
        ..DownloadsDb::default()
    };
    let Some(h) = open_db(l, "places.sqlite", f) else {
        out.databases.push(db);
        return Ok(());
    };
    let version = user_version(l);
    super::check_version("places.sqlite", version, profile::FIREFOX_PLACES_TESTED, f);
    db.view = Some(h.view);
    db.schema_version = version;

    // Page → annotations and download visits.
    let mut pages: BTreeMap<i64, FirefoxMeta> = BTreeMap::new();
    let mut meta_json: BTreeMap<i64, String> = BTreeMap::new();
    let mut starts: BTreeMap<i64, i64> = BTreeMap::new();
    let mut n = Counts::default();
    let (mut bad_uri, mut bad_meta) = (0u64, 0u64);
    match (h.table("moz_annos"), h.table("moz_anno_attributes")) {
        (Some(a), Some(names)) => {
            damage("moz_annos", &a, f);
            damage("moz_anno_attributes", &names, f);
            let name: BTreeMap<i64, String> = names
                .rows
                .iter()
                .filter_map(|(rowid, row)| Some((*rowid, text(&names, row, "name")?)))
                .collect();
            for (_, row) in &a.rows {
                let (Some(page), Some(attr)) =
                    (int(&a, row, "place_id"), int(&a, row, "anno_attribute_id"))
                else {
                    continue;
                };
                match name.get(&attr).map(String::as_str) {
                    Some(ANNO_TARGET) => {
                        pages.entry(page).or_default().target_uri = some_text(&a, row, "content");
                    }
                    Some(ANNO_META) => {
                        let m = pages.entry(page).or_default();
                        m.metadata_present = true;
                        m.anno_added_utc = int(&a, row, "dateAdded").and_then(prtime_utc);
                        m.anno_modified_utc = int(&a, row, "lastModified").and_then(prtime_utc);
                        meta_json.insert(page, text(&a, row, "content").unwrap_or_default());
                    }
                    _ => {}
                }
            }
        }
        (None, _) => f.push(Finding::anomaly(
            "annos_missing",
            "places.sqlite: table moz_annos is missing; download metadata unknown".into(),
        )),
        (Some(_), None) => f.push(Finding::anomaly(
            "anno_names_missing",
            "places.sqlite: table moz_anno_attributes is missing; annotations cannot be named"
                .into(),
        )),
    }
    if let Some(v) = h.table("moz_historyvisits") {
        damage("moz_historyvisits", &v, f);
        for (_, row) in &v.rows {
            if int(&v, row, "visit_type") != Some(VISIT_DOWNLOAD) {
                continue;
            }
            let Some(page) = int(&v, row, "place_id") else {
                continue;
            };
            pages.entry(page).or_default().download_visits += 1;
            if let Some(t) = int(&v, row, "visit_date") {
                let s = starts.entry(page).or_insert(t);
                *s = (*s).max(t);
            }
        }
    }
    let mut urls: BTreeMap<i64, Option<String>> = BTreeMap::new();
    match h.table("moz_places") {
        Some(p) => {
            damage("moz_places", &p, f);
            for (rowid, row) in &p.rows {
                if pages.contains_key(rowid) {
                    urls.insert(*rowid, text(&p, row, "url"));
                }
            }
        }
        None => f.push(Finding::anomaly(
            "urls_missing",
            "places.sqlite: table moz_places is missing; download addresses unknown".into(),
        )),
    }
    let start = out.downloads.len();
    let mut orphans = 0usize;
    for (page, mut m) in pages {
        if let Some(raw) = meta_json.remove(&page) {
            match serde_json::from_str::<serde_json::Value>(&raw) {
                Ok(serde_json::Value::Object(o)) => {
                    m.metadata_valid = true;
                    let num = |k: &str| {
                        o.get(k)
                            .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|x| x as i64)))
                    };
                    m.state_raw = num("state");
                    m.end_time_ms = num("endTime");
                    m.file_size = num("fileSize");
                    m.deleted = o.get("deleted").and_then(serde_json::Value::as_bool);
                    m.reputation_verdict = o
                        .get("reputationCheckVerdict")
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                }
                _ => bad_meta += 1,
            }
        }
        let url = match urls.get(&page) {
            Some(u) => u.clone(),
            None => {
                orphans += 1;
                None
            }
        };
        let mut d = Download {
            key: format!("{id}/places/moz_places/{page}/download"),
            family: "firefox",
            time_epoch: EPOCH_UNIX,
            download_id: page,
            ..Download::default()
        };
        if let Some(u) = &m.target_uri {
            d.target_path = file_uri_path(u);
            bad_uri += u64::from(d.target_path.is_none());
        }
        if let Some(t) = starts.get(&page) {
            d.start_time = Some(*t);
            d.start_time_utc = prtime_utc(*t);
            n.bad_time += u64::from(d.start_time_utc.is_none());
        }
        if let Some(ms) = m.end_time_ms {
            d.end_time = ms.checked_mul(1000);
            d.end_time_utc = d.end_time.and_then(prtime_utc);
            n.bad_time += u64::from(d.end_time_utc.is_none());
            if d.end_time_utc.is_none() {
                d.end_time = None;
            }
        }
        if let (Some(s), Some(e)) = (d.start_time, d.end_time)
            && e < s
        {
            n.order += 1;
        }
        d.state = match (m.metadata_valid, m.state_raw) {
            (true, Some(s)) => state_name(s),
            _ => "not_recorded",
        };
        n.state_unknown += u64::from(d.state == "unknown");
        d.received_bytes = m.file_size;
        d.danger_type = match m.reputation_verdict.as_deref() {
            None => "none",
            Some(v) => verdict_name(v),
        };
        n.danger_unknown += u64::from(d.danger_type == "unknown");
        n.danger += u64::from(d.danger_type != "none" || d.state.starts_with("blocked_"));
        d.interrupt_reason = "not_recorded";
        n.deleted += u64::from(m.deleted == Some(true));
        if let Some(u) = url {
            let (u, r) = redact_url(&u);
            n.masked += u64::from(!r.is_empty());
            d.url_chain = vec![ChainUrl {
                index: 0,
                url: Some(u.clone()),
                url_redacted: r,
            }];
            d.source_url = Some(u);
        }
        (d.completion, d.incomplete_reasons) = completion(&d, &m);
        n.incomplete += u64::from(d.completion == "incomplete");
        n.inconsistent += u64::from(d.completion == "inconsistent");
        n.unconfirmed += u64::from(d.completion == "unconfirmed");
        d.firefox = Some(m);
        out.downloads.push(d);
    }
    let f = &mut out.findings;
    for (k, code, what) in [
        (
            bad_meta,
            "metadata_invalid",
            "downloads/metaData annotations that are not a JSON object",
        ),
        (
            bad_uri,
            "target_uri_invalid",
            "target file addresses that are not a Windows file: path",
        ),
        (
            orphans as u64,
            "anno_orphan",
            "download annotations or visits refer to a page that is not in moz_places",
        ),
    ] {
        if k > 0 {
            f.push(Finding::anomaly(code, format!("{k} {what}")));
        }
    }
    n.report(0, f);
    db.downloads = out.downloads.len() - start;
    out.databases.push(db);
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::downloads::read;
    use super::super::firefox::tests::{MOZ_PLACES, MOZ_VISITS, T0_PR, fvisit, place, places_db};
    use super::super::profile::tests::folder;
    use super::*;
    use crate::evtx::sample::dir;
    use crate::sqlite::Value;
    use crate::sqlite::synth::{Db, Txn, Wal, changed_pages};

    pub(crate) const ANNOS: &str = "CREATE TABLE moz_annos (  id INTEGER PRIMARY KEY, place_id INTEGER NOT NULL, anno_attribute_id INTEGER, content LONGVARCHAR, flags INTEGER DEFAULT 0, expiration INTEGER DEFAULT 0, type INTEGER DEFAULT 0, dateAdded INTEGER DEFAULT 0, lastModified INTEGER DEFAULT 0)";
    pub(crate) const ANNO_ATTRS: &str = "CREATE TABLE moz_anno_attributes (  id INTEGER PRIMARY KEY, name VARCHAR(32) UNIQUE NOT NULL)";

    /// T0 in milliseconds since 1970.
    const T0_MS: i64 = T0_PR / 1000;

    fn anno(id: i64, page: i64, attr: i64, content: &str) -> (i64, Vec<Value>) {
        (
            id,
            vec![
                Value::Null,
                Value::Int(page),
                Value::Int(attr),
                Value::Text(content.into()),
                Value::Int(0),
                Value::Int(4),
                Value::Int(3),
                Value::Int(T0_PR + 5_000_000),
                Value::Int(T0_PR + 5_000_000),
            ],
        )
    }

    fn meta(state: i64, end_ms: i64, size: Option<i64>, extra: &str) -> String {
        let size = size.map_or(String::new(), |s| format!(",\"fileSize\":{s}"));
        format!("{{\"state\":{state},\"deleted\":false,\"endTime\":{end_ms}{size}{extra}}}")
    }

    /// Firefox profile with downloads: page 10 finished after its download
    /// visit (file with a space in the name), page 11 failed, page 12 has a
    /// target but no metadata (started, never stopped), page 13 finished
    /// without size and end time, page 14 blocked as malware and deleted,
    /// page 15 only a download visit, page 16 an address with a secret.
    pub(crate) fn fx_downloads() -> Db {
        let mut d = places_db(89);
        d.rows("moz_places").extend([
            place(10, "https://pliki.example/narzedzie.zip", "", 0),
            place(11, "https://pliki.example/przerwany.iso", "", 0),
            place(12, "https://pliki.example/bez-metadanych.msi", "", 0),
            place(13, "https://pliki.example/niepelny.7z", "", 0),
            place(14, "https://zle.example/zly.exe", "", 0),
            place(15, "https://pliki.example/sama-wizyta.pdf", "", 0),
            place(16, "https://pliki.example/dl?token=SEKRET-DL&f=1", "", 0),
        ]);
        d.rows("moz_historyvisits").extend([
            fvisit(20, 0, 10, T0_PR, VISIT_DOWNLOAD, 0, 0, 0),
            fvisit(21, 0, 11, T0_PR + 60_000_000, VISIT_DOWNLOAD, 0, 0, 0),
            fvisit(22, 0, 12, T0_PR + 120_000_000, VISIT_DOWNLOAD, 0, 0, 0),
            fvisit(23, 0, 13, T0_PR + 180_000_000, VISIT_DOWNLOAD, 0, 0, 0),
            fvisit(24, 0, 14, T0_PR + 240_000_000, VISIT_DOWNLOAD, 0, 0, 0),
            fvisit(25, 0, 15, T0_PR + 300_000_000, VISIT_DOWNLOAD, 0, 0, 0),
            fvisit(26, 0, 16, T0_PR + 360_000_000, VISIT_DOWNLOAD, 0, 0, 0),
        ]);
        d.table(
            "moz_anno_attributes",
            ANNO_ATTRS,
            vec![
                (1, vec![Value::Null, Value::Text(ANNO_TARGET.into())]),
                (2, vec![Value::Null, Value::Text(ANNO_META.into())]),
                (3, vec![Value::Null, Value::Text("inna/adnotacja".into())]),
            ],
        );
        let u = "file:///C:/Users/jan/Downloads/";
        d.table(
            "moz_annos",
            ANNOS,
            vec![
                anno(1, 10, 1, &format!("{u}narz%C4%99dzie%20v2.zip")),
                anno(2, 10, 2, &meta(1, T0_MS + 4_000, Some(2048), "")),
                anno(3, 11, 1, &format!("{u}przerwany.iso")),
                anno(4, 11, 2, &meta(2, T0_MS + 61_000, None, "")),
                anno(5, 12, 1, &format!("{u}bez-metadanych.msi")),
                anno(6, 13, 1, &format!("{u}niepelny.7z")),
                anno(7, 13, 2, "{\"state\":1,\"deleted\":false}"),
                anno(8, 14, 1, &format!("{u}zly.exe")),
                anno(
                    9,
                    14,
                    2,
                    "{\"state\":8,\"deleted\":true,\"endTime\":1797650491000,\"reputationCheckVerdict\":\"Malware\"}",
                ),
                anno(10, 16, 1, &format!("{u}dl.bin")),
                anno(11, 16, 2, &meta(1, T0_MS + 361_000, Some(10), "")),
                anno(12, 10, 3, "not applicable"),
            ],
        );
        d
    }

    #[test]
    fn incomplete_metadata_does_not_confirm_a_file() {
        // WEB-06 acceptance.
        let d = dir("web-fxdl-meta");
        let fx = folder(
            &d,
            "Users/jan/AppData/Roaming/Mozilla/Firefox/Profiles/abcd1234.default-release",
        );
        std::fs::write(fx.join("places.sqlite"), fx_downloads().bytes()).unwrap();
        let r = read(std::slice::from_ref(&fx)).unwrap();
        let p = &r.profiles[0];
        assert_eq!((p.family, p.browser), ("firefox", "firefox"));
        assert_eq!(r.schema, "difiro.web-downloads/2");
        let db = &p.databases[0];
        assert_eq!(
            (db.file, db.view, db.schema_version, db.downloads),
            ("places.sqlite", Some("base"), Some(89), 7)
        );
        let by = |page: i64| p.downloads.iter().find(|x| x.download_id == page).unwrap();
        let ok = by(10);
        assert_eq!(ok.key, "P1/places/moz_places/10/download");
        assert_eq!(
            (ok.family, ok.state, ok.completion),
            ("firefox", "complete", "complete")
        );
        assert!(ok.incomplete_reasons.is_empty());
        assert_eq!(
            ok.target_path.as_deref(),
            Some("C:\\Users\\jan\\Downloads\\narzędzie v2.zip")
        );
        assert_eq!(
            ok.start_time_utc.as_deref(),
            Some("2026-12-19T03:17:30.0000000Z")
        );
        assert_eq!(
            ok.end_time_utc.as_deref(),
            Some("2026-12-19T03:17:34.0000000Z")
        );
        assert_eq!(ok.time_epoch, EPOCH_UNIX);
        assert_eq!(ok.received_bytes, Some(2048));
        assert_eq!(
            ok.source_url.as_deref(),
            Some("https://pliki.example/narzedzie.zip")
        );
        assert_eq!((ok.final_url.as_deref(), ok.redirected), (None, false));
        let m = ok.firefox.as_ref().unwrap();
        assert_eq!(
            (m.state_raw, m.end_time_ms, m.download_visits),
            (Some(1), Some(T0_MS + 4_000), 1)
        );
        assert_eq!(m.deleted, Some(false));
        assert!(m.metadata_present && m.metadata_valid);
        let failed = by(11);
        assert_eq!((failed.state, failed.completion), ("failed", "incomplete"));
        assert_eq!(failed.incomplete_reasons, ["state_failed"]);
        // Target without metadata: never confirmed.
        let started = by(12);
        assert_eq!(
            (started.state, started.completion),
            ("not_recorded", "unconfirmed")
        );
        assert_eq!(
            started.incomplete_reasons,
            ["metadata_missing", "no_end_time"]
        );
        assert!(started.target_path.is_some());
        // Finished state, but no end time and no size.
        let partial = by(13);
        assert_eq!(partial.completion, "inconsistent");
        assert_eq!(partial.incomplete_reasons, ["no_end_time", "no_file_size"]);
        let bad = by(14);
        assert_eq!(
            (bad.state, bad.danger_type, bad.completion),
            ("blocked_reputation", "malware", "incomplete")
        );
        assert_eq!(bad.incomplete_reasons, ["state_blocked"]);
        assert_eq!(bad.firefox.as_ref().unwrap().deleted, Some(true));
        // Download visit only: no target, no metadata.
        let visit = by(15);
        assert_eq!(visit.completion, "unconfirmed");
        assert_eq!(
            visit.incomplete_reasons,
            ["metadata_missing", "no_end_time", "no_target_path"]
        );
        let s = by(16);
        assert_eq!(
            s.source_url.as_deref(),
            Some("https://pliki.example/dl?token=[redacted]&f=1")
        );
        let codes: Vec<_> = p.findings.iter().map(|f| (f.kind, f.code)).collect();
        for c in [
            "unconfirmed",
            "incomplete",
            "danger_flagged",
            "file_deleted",
            "url_redacted",
        ] {
            assert!(codes.contains(&("info", c)), "{c}: {codes:?}");
        }
        assert!(codes.contains(&("anomaly", "complete_inconsistent")));
        assert_eq!(r.state, "anomalies");
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("SEKRET"));
        // Sorted by UTC start time.
        let ids: Vec<_> = p.downloads.iter().map(|x| x.download_id).collect();
        assert_eq!(ids, [10, 11, 12, 13, 14, 15, 16]);
    }

    #[test]
    fn same_instant_in_chromium_and_firefox_downloads() {
        let d = dir("web-fxdl-mixed");
        let m = folder(&d, "mieszany");
        std::fs::write(
            m.join("History"),
            super::super::downloads::tests::profile().bytes(),
        )
        .unwrap();
        std::fs::write(m.join("places.sqlite"), fx_downloads().bytes()).unwrap();
        let r = read(std::slice::from_ref(&m)).unwrap();
        let p = &r.profiles[0];
        assert_eq!(p.family, "mixed");
        assert!(p.findings.iter().any(|f| f.code == "family_mixed"));
        assert_eq!(p.databases.len(), 2);
        assert_eq!(
            (p.databases[0].file, p.databases[1].file),
            ("History", "places.sqlite")
        );
        assert_eq!(p.downloads.len(), 4 + 7);
        // Chromium download 1 and Firefox page 10 both start at T0.
        let (a, b) = (&p.downloads[0], &p.downloads[1]);
        assert_eq!(a.start_time_utc, b.start_time_utc);
        assert_eq!((a.family, b.family), ("chromium", "firefox"));
        assert_eq!(
            (a.time_epoch, b.time_epoch),
            ("1601-01-01T00:00:00Z", "1970-01-01T00:00:00Z")
        );
    }

    #[test]
    fn broken_metadata_missing_tables_and_uris() {
        assert_eq!(
            file_uri_path("file:///D:/a%20b/c.txt").as_deref(),
            Some("D:\\a b\\c.txt")
        );
        assert_eq!(
            file_uri_path("FILE://serwer/udzial/x.zip").as_deref(),
            Some("\\\\serwer\\udzial\\x.zip")
        );
        assert_eq!(file_uri_path("file:///home/jan/x"), None);
        assert_eq!(file_uri_path("https://a.example/x"), None);
        assert_eq!(file_uri_path("file:///C:/zly%zz"), None);
        assert_eq!(state_name(5), "unknown");
        assert_eq!(verdict_name("Nowy"), "unknown");
        let d = dir("web-fxdl-bad");
        let fx = folder(&d, "fx");
        let mut db = fx_downloads();
        db.rows("moz_annos").extend([
            anno(20, 10, 2, "{\"state\":1"),
            anno(21, 99, 1, "file:///C:/sierota.bin"),
            anno(22, 11, 1, "https://nie-plik.example/x"),
        ]);
        db.rows("moz_annos").retain(|(id, _)| *id != 2);
        db.rows("moz_annos").push(anno(
            23,
            13,
            2,
            &meta(5, -1, Some(1), ",\"reputationCheckVerdict\":\"Nowy\""),
        ));
        db.rows("moz_annos").retain(|(id, _)| *id != 7);
        std::fs::write(fx.join("places.sqlite"), db.bytes()).unwrap();
        let r = read(std::slice::from_ref(&fx)).unwrap();
        let p = &r.profiles[0];
        let codes: Vec<_> = p.findings.iter().map(|f| f.code).collect();
        for c in [
            "metadata_invalid",
            "anno_orphan",
            "target_uri_invalid",
            "state_unknown",
            "danger_unknown",
            "time_invalid",
        ] {
            assert!(codes.contains(&c), "{c}: {codes:?}");
        }
        let by = |page: i64| p.downloads.iter().find(|x| x.download_id == page).unwrap();
        assert_eq!(by(10).completion, "unconfirmed");
        assert_eq!(by(10).incomplete_reasons[0], "metadata_invalid");
        assert_eq!(by(13).state, "unknown");
        assert!(by(13).end_time.is_none());
        assert_eq!(by(11).target_path, None);
        assert_eq!(by(99).source_url, None);
        // No annotation tables: visits only, every record unconfirmed.
        let bare = folder(&d, "bez-adnotacji");
        let mut b = Db::new(4096);
        b.user_version = 89;
        b.table(
            "moz_places",
            MOZ_PLACES,
            vec![place(1, "https://a.example/x.zip", "", 0)],
        );
        b.table(
            "moz_historyvisits",
            MOZ_VISITS,
            vec![fvisit(1, 0, 1, T0_PR, VISIT_DOWNLOAD, 0, 0, 0)],
        );
        std::fs::write(bare.join("places.sqlite"), b.bytes()).unwrap();
        let r = read(std::slice::from_ref(&bare)).unwrap();
        let p = &r.profiles[0];
        assert!(p.findings.iter().any(|f| f.code == "annos_missing"));
        assert_eq!(p.downloads.len(), 1);
        assert_eq!(p.downloads[0].completion, "unconfirmed");
    }

    #[test]
    fn wal_metadata_is_read_from_committed_view() {
        let d = dir("web-fxdl-wal");
        let fx = folder(&d, "fx");
        let v1 = fx_downloads().bytes();
        let mut db2 = fx_downloads();
        // The WAL records the end of page 12: finished, with a size.
        db2.rows("moz_annos")
            .push(anno(30, 12, 2, &meta(1, T0_MS + 125_000, Some(77), "")));
        db2.change_counter = 2;
        let v2 = db2.bytes();
        let mut w = Wal::new(4096, false);
        w.txn(Txn::commit(
            changed_pages(&v1, &v2, 4096),
            (v2.len() / 4096) as u32,
        ));
        std::fs::write(fx.join("places.sqlite"), &v1).unwrap();
        std::fs::write(fx.join("places.sqlite-wal"), w.bytes()).unwrap();
        let r = read(std::slice::from_ref(&fx)).unwrap();
        let p = &r.profiles[0];
        assert_eq!(p.databases[0].view, Some("committed"));
        let twelve = p.downloads.iter().find(|x| x.download_id == 12).unwrap();
        assert_eq!(twelve.completion, "complete");
        assert_eq!(twelve.received_bytes, Some(77));
        std::fs::remove_file(fx.join("places.sqlite-wal")).unwrap();
        let r = read(std::slice::from_ref(&fx)).unwrap();
        let twelve = r.profiles[0]
            .downloads
            .iter()
            .find(|x| x.download_id == 12)
            .unwrap();
        assert_eq!(twelve.completion, "unconfirmed");
    }
}
