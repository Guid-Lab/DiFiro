//! WEB-03 and WEB-05. Browser visits, one record per visit, read from the
//! newest committed view of the history database: Chromium `visits` joined
//! with `urls`, Firefox `moz_historyvisits` joined with `moz_places` (see
//! [`super::firefox`]), both by column name. Two visits of the same address
//! stay two records. Raw times are kept next to the UTC text together with
//! their epoch: Chromium microseconds since 1601-01-01, Firefox PRTime
//! microseconds since 1970-01-01.
//! Transition codes and visit sources follow the Chromium source
//! (`ui/base/page_transition_types.h`, `components/history/core/browser/
//! history_types.h`, src main 848a3597aa37af670985da04334bd55d89b8b5c2),
//! used only as numeric facts.
use super::{
    EPOCH_CHROMIUM, MASK, browser_of, chromium_utc, damage, int, open_history, redact_url, text,
};
use crate::evtx::Finding;
use crate::sqlite::set;
use crate::{Error, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const SCHEMA: &str = "difiro.web-visits/2";

/// Core transition types, `transition & 0xFF`.
pub const CORE: [&str; 11] = [
    "link",
    "typed",
    "auto_bookmark",
    "auto_subframe",
    "manual_subframe",
    "generated",
    "auto_toplevel",
    "form_submit",
    "reload",
    "keyword",
    "keyword_generated",
];

/// Qualifier bits of the transition.
pub const QUALIFIERS: [(u32, &str); 9] = [
    (0x0080_0000, "blocked"),
    (0x0100_0000, "forward_back"),
    (0x0200_0000, "from_address_bar"),
    (0x0400_0000, "home_page"),
    (0x0800_0000, "from_api"),
    (0x1000_0000, "chain_start"),
    (0x2000_0000, "chain_end"),
    (0x4000_0000, "client_redirect"),
    (0x8000_0000, "server_redirect"),
];

/// `visit_source.source`; a visit without a row there was browsed.
pub const SOURCES: [&str; 8] = [
    "synced",
    "browsed",
    "extension",
    "firefox_imported",
    "ie_imported",
    "safari_imported",
    "actor",
    "os_migration_imported",
];

#[derive(Serialize, Debug, Clone, Default)]
pub struct Visit {
    /// Profile, database, table and rowid: unique across profiles.
    pub key: String,
    /// "chromium" or "firefox": the meaning of the raw codes below.
    pub family: &'static str,
    pub visit_id: i64,
    /// Chromium `urls.id` or Firefox `moz_places.id`.
    pub url_id: Option<i64>,
    /// Address with secret-bearing values replaced (see `web::MASK`).
    pub url: Option<String>,
    pub url_redacted: Vec<String>,
    pub title: Option<String>,
    /// `hidden` flag of the address row, when the table has one.
    pub hidden: Option<bool>,
    /// Raw time in microseconds since `time_epoch`.
    pub visit_time: Option<i64>,
    pub time_epoch: &'static str,
    pub visit_time_utc: Option<String>,
    /// Chromium `transition` or Firefox `visit_type`, raw.
    pub transition: Option<i64>,
    pub transition_core: &'static str,
    pub qualifiers: Vec<&'static str>,
    pub redirect: bool,
    pub from_visit: Option<i64>,
    pub opener_visit: Option<i64>,
    pub visit_duration_us: Option<i64>,
    pub segment_id: Option<i64>,
    /// Chromium `visit_source` name or Firefox `source` name.
    pub source: &'static str,
    pub source_raw: Option<i64>,
    pub external_referrer_url: Option<String>,
    pub originator_cache_guid: Option<String>,
    pub originator_visit_id: Option<i64>,
    /// Firefox: address that triggered a redirect source visit.
    pub triggering_place_id: Option<i64>,
    /// Firefox: container (contextual identity), 0 for none.
    pub user_context_id: Option<i64>,
}

/// One history database read for a profile.
#[derive(Serialize, Debug, Clone, Default)]
pub struct SourceDb {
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
    pub visits: usize,
}

#[derive(Serialize, Debug, Clone, Default)]
pub struct ProfileVisits {
    pub id: String,
    pub path: String,
    pub browser: &'static str,
    /// "chromium", "firefox", "mixed" or "unknown".
    pub family: &'static str,
    pub databases: Vec<SourceDb>,
    /// Visits of every database, ordered by UTC time, family and ID.
    pub visits: Vec<Visit>,
    pub findings: Vec<Finding>,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub schema: &'static str,
    /// "ok" or "anomalies".
    pub state: &'static str,
    pub mask: &'static str,
    pub profiles: Vec<ProfileVisits>,
}

/// Core name, qualifier names and the redirect flag of a transition.
pub fn transition(raw: i64) -> (&'static str, Vec<&'static str>, bool) {
    let t = raw as u32;
    let core = CORE.get((t & 0xff) as usize).copied().unwrap_or("unknown");
    let q: Vec<_> = QUALIFIERS
        .iter()
        .filter(|(b, _)| t & b != 0)
        .map(|(_, n)| *n)
        .collect();
    (core, q, t & 0xC000_0000 != 0)
}

/// Reads the visits of one loaded `History` into `out`.
pub(crate) fn history_view(id: &str, l: &set::Loaded, out: &mut ProfileVisits) -> Result<()> {
    let f = &mut out.findings;
    let mut db = SourceDb {
        file: "History",
        family: "chromium",
        time_epoch: EPOCH_CHROMIUM,
        sha256: l.report.sha256.clone(),
        state: l.report.state,
        ..SourceDb::default()
    };
    let Some(h) = open_history(l, f) else {
        out.databases.push(db);
        return Ok(());
    };
    db.view = Some(h.view);
    db.schema_version = h.version;
    let start = out.visits.len();
    let Some(visits) = h.table("visits") else {
        f.push(Finding::anomaly(
            "visits_missing",
            "History: table visits is missing".into(),
        ));
        out.databases.push(db);
        return Ok(());
    };
    damage("visits", &visits, f);
    let mut urls: BTreeMap<i64, Place> = BTreeMap::new();
    match h.table("urls") {
        Some(u) => {
            damage("urls", &u, f);
            for (rowid, row) in &u.rows {
                urls.insert(
                    *rowid,
                    (
                        text(&u, row, "url"),
                        text(&u, row, "title"),
                        int(&u, row, "hidden").map(|v| v != 0),
                    ),
                );
            }
        }
        None => f.push(Finding::anomaly(
            "urls_missing",
            "History: table urls is missing; visit addresses unknown".into(),
        )),
    }
    let mut sources: BTreeMap<i64, i64> = BTreeMap::new();
    if let Some(s) = h.table("visit_source") {
        damage("visit_source", &s, f);
        for (rowid, row) in &s.rows {
            if let Some(v) = int(&s, row, "source") {
                sources.insert(*rowid, v);
            }
        }
    }
    for c in ["url", "visit_time", "transition"] {
        if visits.col(c).is_none() {
            f.push(Finding::anomaly(
                "column_missing",
                format!("visits: column {c} is missing"),
            ));
        }
    }
    let (mut lost, mut bad_time, mut masked) = (0u64, 0u64, 0u64);
    for (rowid, row) in &visits.rows {
        let url_id = int(&visits, row, "url");
        let (url, title, hidden) =
            url_id
                .and_then(|u| urls.get(&u).cloned())
                .unwrap_or_else(|| {
                    lost += 1;
                    (None, None, None)
                });
        let (url, url_redacted) = match url {
            Some(u) => {
                let (u, n) = redact_url(&u);
                (Some(u), n)
            }
            None => (None, Vec::new()),
        };
        let referrer = text(&visits, row, "external_referrer_url")
            .filter(|s| !s.is_empty())
            .map(|s| redact_url(&s).0);
        masked += u64::from(!url_redacted.is_empty());
        let time = int(&visits, row, "visit_time");
        let utc = time.and_then(chromium_utc);
        bad_time += u64::from(utc.is_none());
        let tr = int(&visits, row, "transition");
        let (core, qualifiers, redirect) = tr.map_or(("unknown", Vec::new(), false), transition);
        let source_raw = sources.get(rowid).copied();
        let source = match source_raw {
            None => "browsed",
            Some(s) => usize::try_from(s)
                .ok()
                .and_then(|i| SOURCES.get(i))
                .copied()
                .unwrap_or("unknown"),
        };
        out.visits.push(Visit {
            key: format!("{id}/history/visits/{rowid}"),
            family: "chromium",
            visit_id: *rowid,
            url_id,
            url,
            url_redacted,
            title,
            hidden,
            visit_time: time,
            time_epoch: EPOCH_CHROMIUM,
            visit_time_utc: utc,
            transition: tr,
            transition_core: core,
            qualifiers,
            redirect,
            from_visit: int(&visits, row, "from_visit").filter(|&v| v != 0),
            opener_visit: int(&visits, row, "opener_visit").filter(|&v| v != 0),
            visit_duration_us: int(&visits, row, "visit_duration"),
            segment_id: int(&visits, row, "segment_id").filter(|&v| v != 0),
            source,
            source_raw,
            external_referrer_url: referrer,
            originator_cache_guid: text(&visits, row, "originator_cache_guid")
                .filter(|s| !s.is_empty()),
            originator_visit_id: int(&visits, row, "originator_visit_id").filter(|&v| v != 0),
            ..Visit::default()
        });
    }
    db.visits = out.visits.len() - start;
    out.databases.push(db);
    counts(
        "History",
        "urls",
        [lost, bad_time, masked],
        &mut out.findings,
    );
    Ok(())
}

/// Address, title and hidden flag of an address row.
pub(crate) type Place = (Option<String>, Option<String>, Option<bool>);

/// Findings for visits without an address, without a valid time and with
/// replaced values (`[lost, bad_time, masked]`).
pub(crate) fn counts(label: &str, table: &str, n: [u64; 3], f: &mut Vec<Finding>) {
    let [lost, bad_time, masked] = n;
    if lost > 0 {
        f.push(Finding::anomaly(
            "url_missing",
            format!("{label}: {lost} visits refer to an address that is not in table {table}"),
        ));
    }
    if bad_time > 0 {
        f.push(Finding::anomaly(
            "time_invalid",
            format!(
                "{label}: {bad_time} visits without a valid time (zero, negative or out of range)"
            ),
        ));
    }
    if masked > 0 {
        f.push(Finding::info(
            "url_redacted",
            format!("{label}: {masked} addresses with values replaced by {MASK} (“metadata without secrets” mode)"),
        ));
    }
}

/// Visits of every Chromium and Firefox profile among the folders, P1, P2,
/// … in the order given (the same numbering as `web-profile`).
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
        let mut p = ProfileVisits {
            id: id.clone(),
            path: d.display().to_string(),
            browser: browser_of(d),
            ..ProfileVisits::default()
        };
        let h = d.join("History");
        let pl = d.join("places.sqlite");
        p.family = match (h.is_file(), pl.is_file()) {
            (true, true) => "mixed",
            (true, false) => "chromium",
            (false, true) => "firefox",
            (false, false) => "unknown",
        };
        if h.is_file() {
            history_view(&id, &set::load(&h)?, &mut p)?;
        }
        if pl.is_file() {
            super::firefox::places_view(&id, &set::load(&pl)?, &mut p)?;
        }
        if p.browser == "duckduckgo-cef" && p.family == "chromium" {
            p.findings.push(Finding::info(
                "ddg_history_scope",
                super::DDG_HISTORY.into(),
            ));
        }
        match p.family {
            "mixed" => p.findings.push(Finding::anomaly(
                "family_mixed",
                "The folder has History and places.sqlite; visits of both databases with separate keys".into(),
            )),
            "unknown" => p.findings.push(Finding::anomaly(
                "history_absent",
                "The folder has no History or places.sqlite file".into(),
            )),
            _ => {}
        }
        p.visits.sort_by(|a, b| {
            (&a.visit_time_utc, a.family, a.visit_id).cmp(&(
                &b.visit_time_utc,
                b.family,
                b.visit_id,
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
    use super::super::profile::tests::{META, URLS, folder, history, meta};
    use super::*;
    use crate::evtx::sample::dir;
    use crate::sqlite::Value;
    use crate::sqlite::synth::{Db, Txn, Wal, changed_pages};

    /// 2026-12-19T03:17:30Z in Chromium microseconds.
    pub(crate) const T0: i64 = 13_442_123_850_000_000;

    pub(crate) fn url(id: i64, u: &str, title: &str) -> (i64, Vec<Value>) {
        (
            id,
            vec![
                Value::Null,
                Value::Text(u.into()),
                Value::Text(title.into()),
                Value::Int(1),
                Value::Int(0),
                Value::Int(T0),
                Value::Int(0),
            ],
        )
    }

    /// A visit row with the 16 declared columns.
    pub(crate) fn visit(
        id: i64,
        url: i64,
        time: i64,
        transition: i64,
        from: i64,
    ) -> (i64, Vec<Value>) {
        (
            id,
            vec![
                Value::Null,
                Value::Int(url),
                Value::Int(time),
                Value::Int(from),
                Value::Text(String::new()),
                Value::Int(transition),
                Value::Int(0),
                Value::Int(1_500_000),
                Value::Int(0),
                Value::Int(0),
                Value::Text(String::new()),
                Value::Int(0),
                Value::Int(0),
                Value::Int(0),
                Value::Int(0),
                Value::Int(0),
            ],
        )
    }

    /// Profile A: two typed visits of one address 90 s apart, then a
    /// server redirect chain to a callback with a code; visit 4 synced.
    pub(crate) fn profile_a() -> Db {
        let mut d = history(
            70,
            vec![
                visit(1, 1, T0, 0x3000_0001, 0),
                visit(2, 1, T0 + 90_000_000, 0x3000_0001, 0),
                visit(3, 2, T0 + 120_000_000, 0x1000_0000, 0),
                visit(4, 3, T0 + 120_500_000, -1_610_612_736, 3),
            ],
        );
        *d.rows("urls") = vec![
            url(1, "https://przyklad.example/", "Przykład"),
            url(2, "https://logowanie.example/start", "Start"),
            url(
                3,
                "https://przyklad.example/cb?code=SEKRET-A&state=9",
                "Powrót",
            ),
        ];
        d.table(
            "visit_source",
            "CREATE TABLE visit_source(id INTEGER PRIMARY KEY,source INTEGER NOT NULL)",
            vec![(4, vec![Value::Null, Value::Int(0)])],
        );
        d
    }

    /// Profile B: the same visit ID 1 with a different address and time.
    pub(crate) fn profile_b() -> Db {
        let mut d = history(70, vec![visit(1, 1, T0 + 3_600_000_000, 0x0000_0008, 0)]);
        *d.rows("urls") = vec![url(1, "https://inny.example/", "Inny")];
        d
    }

    #[test]
    fn profiles_do_not_mix_and_same_url_visits_stay_apart() {
        let d = dir("web-visits");
        let a = folder(
            &d,
            "Users/jan/AppData/Local/Google/Chrome/User Data/Default",
        );
        let b = folder(
            &d,
            "Users/jan/AppData/Local/Microsoft/Edge/User Data/Default",
        );
        std::fs::write(a.join("History"), profile_a().bytes()).unwrap();
        std::fs::write(b.join("History"), profile_b().bytes()).unwrap();
        let r = read(&[a, b]).unwrap();
        assert_eq!(r.state, "ok", "{:?}", r.profiles[0].findings);
        let [pa, pb] = &r.profiles[..] else { panic!() };
        assert_eq!((pa.browser, pb.browser), ("chrome", "edge"));
        let v = &pa.visits;
        let db = &pa.databases[0];
        assert_eq!(
            (db.file, db.view, db.schema_version, db.visits),
            ("History", Some("base"), Some(70), 4)
        );
        assert_eq!((pa.family, db.time_epoch), ("chromium", EPOCH_CHROMIUM));
        assert_eq!(v[0].time_epoch, EPOCH_CHROMIUM);
        assert_eq!(v[0].hidden, Some(false));
        assert_eq!(pa.visits.len(), 4);
        assert_eq!(v[0].key, "P1/history/visits/1");
        assert_eq!(pb.visits[0].key, "P2/history/visits/1");
        assert_ne!(v[0].url, pb.visits[0].url);
        assert_eq!((v[0].url_id, v[1].url_id), (Some(1), Some(1)));
        assert_eq!(
            v[0].visit_time_utc.as_deref(),
            Some("2026-12-19T03:17:30.0000000Z")
        );
        assert_eq!(
            v[1].visit_time_utc.as_deref(),
            Some("2026-12-19T03:19:00.0000000Z")
        );
        assert_eq!(
            pb.visits[0].visit_time_utc.as_deref(),
            Some("2026-12-19T04:17:30.0000000Z")
        );
        assert_eq!(
            (v[0].transition_core, v[0].qualifiers.as_slice()),
            ("typed", &["chain_start", "chain_end"][..])
        );
        assert_eq!(v[0].title.as_deref(), Some("Przykład"));
        assert_eq!((v[0].source, v[0].source_raw), ("browsed", None));
        let cb = &v[3];
        assert_eq!(cb.transition, Some(-1_610_612_736));
        assert_eq!(cb.transition_core, "link");
        assert_eq!(cb.qualifiers, ["chain_end", "server_redirect"]);
        assert!(cb.redirect && !v[2].redirect);
        assert_eq!(cb.from_visit, Some(3));
        assert_eq!((cb.source, cb.source_raw), ("synced", Some(0)));
        assert_eq!(
            cb.url.as_deref(),
            Some("https://przyklad.example/cb?code=[redacted]&state=9")
        );
        assert_eq!(cb.url_redacted, ["code"]);
        assert!(!serde_json::to_string(&r).unwrap().contains("SEKRET"));
        assert!(pa.findings.iter().any(|f| f.code == "url_redacted"));
        assert_eq!(pb.visits[0].transition_core, "reload");
        assert_eq!(v[0].visit_duration_us, Some(1_500_000));
    }

    #[test]
    fn wal_visit_and_damaged_rows_are_marked() {
        let d = dir("web-visits-wal");
        let a = folder(&d, "Default");
        let v1 = profile_a().bytes();
        let mut db2 = profile_a();
        db2.rows("visits").push(visit(5, 9, 0, 0x0000_0001, 0));
        db2.rows("visits").push(visit(6, 2, T0 + 1, 0x0000_00ff, 0));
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
        assert_eq!(p.visits.len(), 6);
        let codes: Vec<_> = p.findings.iter().map(|f| f.code).collect();
        assert!(
            codes.contains(&"url_missing") && codes.contains(&"time_invalid"),
            "{codes:?}"
        );
        assert_eq!(r.state, "anomalies");
        let five = p.visits.iter().find(|v| v.visit_id == 5).unwrap();
        assert_eq!(
            (five.url.as_deref(), five.visit_time_utc.as_deref()),
            (None, None)
        );
        let six = p.visits.iter().find(|v| v.visit_id == 6).unwrap();
        assert_eq!(six.transition_core, "unknown");
        // Without the WAL the base view has four visits.
        std::fs::remove_file(a.join("History-wal")).unwrap();
        assert_eq!(
            read(std::slice::from_ref(&a)).unwrap().profiles[0]
                .visits
                .len(),
            4
        );
    }

    #[test]
    fn missing_history_firefox_newer_schema_and_bad_input() {
        let d = dir("web-visits-misc");
        let fx = folder(&d, "fx");
        std::fs::write(fx.join("places.sqlite"), b"x").unwrap();
        let none = folder(&d, "pusty");
        let newer = folder(&d, "nowszy");
        let mut h = Db::new(1024);
        h.table("meta", META, meta(72));
        h.table("urls", URLS, vec![url(1, "https://a.example/", "A")]);
        // An older visits table: fewer columns than version 70 declares.
        h.table(
            "visits",
            "CREATE TABLE visits(id INTEGER PRIMARY KEY,url INTEGER NOT NULL,visit_time INTEGER NOT NULL,from_visit INTEGER,transition INTEGER DEFAULT 0 NOT NULL)",
            vec![(1, vec![Value::Null, Value::Int(1), Value::Int(T0), Value::Int(0), Value::Int(1)])],
        );
        std::fs::write(newer.join("History"), h.bytes()).unwrap();
        let r = read(&[fx.clone(), none, newer]).unwrap();
        let codes: Vec<_> = r.profiles[0].findings.iter().map(|f| f.code).collect();
        assert!(codes.contains(&"db_rejected"), "{codes:?}");
        assert_eq!(r.profiles[0].family, "firefox");
        assert_eq!(r.profiles[0].databases[0].state, "rejected");
        assert_eq!(r.profiles[1].findings[0].code, "history_absent");
        assert_eq!(r.profiles[1].family, "unknown");
        let n = &r.profiles[2];
        assert!(n.findings.iter().any(|f| f.code == "schema_newer"));
        assert_eq!(n.visits[0].transition_core, "typed");
        assert_eq!(n.visits[0].visit_duration_us, None);
        assert!(matches!(
            read(&[fx.join("places.sqlite")]),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(read(&[fx.join("none")]), Err(Error::Io(_))));
    }

    /// DuckDuckGo 0.185.2.0 wrote downloads and no visits to this file.
    #[test]
    fn an_empty_duckduckgo_history_is_explained() {
        let d = dir("web16-ddg-empty");
        let new = folder(
            &d,
            "Packages/DuckDuckGo.DesktopBrowser_ya2fgkz3nks94/LocalState/DDGWebView/Default",
        );
        let other = folder(&d, "Google/Chrome/User Data/Default");
        for p in [&new, &other] {
            std::fs::write(p.join("History"), history(70, vec![]).bytes()).unwrap();
        }
        let r = read(&[new, other]).unwrap();
        let has = |i: usize| {
            r.profiles[i]
                .findings
                .iter()
                .any(|f| f.code == "ddg_history_scope" && f.kind == "info")
        };
        assert_eq!(r.profiles[0].browser, "duckduckgo-cef");
        assert!(r.profiles.iter().all(|p| p.visits.is_empty()));
        assert!(has(0) && !has(1));
    }
}
