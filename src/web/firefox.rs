//! WEB-05. Firefox visits from `places.sqlite`: `moz_historyvisits` joined
//! with `moz_places` by column name, one record per visit, read from the
//! newest committed view through WEB-02.
//!
//! Firefox keeps times as PRTime, microseconds since 1970-01-01 UTC, while
//! Chromium counts from 1601-01-01. Both are kept raw with their epoch and
//! converted to the same UTC text, so one instant gives one text whichever
//! browser wrote it.
//!
//! Code meanings are numeric facts of Firefox Places (toolkit/components/
//! places: nsINavHistoryService TRANSITION_* and VISIT_SOURCE_*, schema
//! version 89 in Database.h), checked at mozilla-firefox/firefox main
//! 2161b67e58b2690b3e1697004a1fffe44f13d2c0. No Firefox code is copied.
use super::visits::{ProfileVisits, SourceDb, Visit, counts};
use super::{
    EPOCH_UNIX, damage, int, open_db, profile, prtime_utc, redact_url, text, user_version,
};
use crate::Result;
use crate::evtx::Finding;
use crate::sqlite::set;
use std::collections::BTreeMap;

/// `moz_historyvisits.visit_type`, by value; 0 is not used by Firefox.
pub const FIREFOX_TYPES: [&str; 10] = [
    "unknown",
    "link",
    "typed",
    "bookmark",
    "embed",
    "redirect_permanent",
    "redirect_temporary",
    "download",
    "framed_link",
    "reload",
];

/// `moz_historyvisits.source`, by value; the column defaults to 0.
pub const FIREFOX_SOURCES: [&str; 4] = ["organic", "sponsored", "bookmarked", "searched"];

/// Name and redirect flag of a Firefox visit type.
pub fn visit_type(raw: i64) -> (&'static str, bool) {
    let name = usize::try_from(raw)
        .ok()
        .and_then(|i| FIREFOX_TYPES.get(i))
        .copied()
        .unwrap_or("unknown");
    (name, matches!(raw, 5 | 6))
}

fn source_name(raw: Option<i64>) -> &'static str {
    match raw {
        None => "organic",
        Some(s) => usize::try_from(s)
            .ok()
            .and_then(|i| FIREFOX_SOURCES.get(i))
            .copied()
            .unwrap_or("unknown"),
    }
}

/// Reads the visits of one loaded `places.sqlite` into `out`.
pub(crate) fn places_view(id: &str, l: &set::Loaded, out: &mut ProfileVisits) -> Result<()> {
    let f = &mut out.findings;
    let mut db = SourceDb {
        file: "places.sqlite",
        family: "firefox",
        time_epoch: EPOCH_UNIX,
        sha256: l.report.sha256.clone(),
        state: l.report.state,
        ..SourceDb::default()
    };
    let Some(h) = open_db(l, "places.sqlite", f) else {
        out.databases.push(db);
        return Ok(());
    };
    let version = user_version(l);
    super::check_version("places.sqlite", version, profile::FIREFOX_PLACES_TESTED, f);
    db.view = Some(h.view);
    db.schema_version = version;
    let start = out.visits.len();
    let Some(visits) = h.table("moz_historyvisits") else {
        f.push(Finding::anomaly(
            "visits_missing",
            "places.sqlite: table moz_historyvisits is missing".into(),
        ));
        out.databases.push(db);
        return Ok(());
    };
    damage("moz_historyvisits", &visits, f);
    let mut places: BTreeMap<i64, super::visits::Place> = BTreeMap::new();
    match h.table("moz_places") {
        Some(p) => {
            damage("moz_places", &p, f);
            for (rowid, row) in &p.rows {
                places.insert(
                    *rowid,
                    (
                        text(&p, row, "url"),
                        text(&p, row, "title"),
                        int(&p, row, "hidden").map(|v| v != 0),
                    ),
                );
            }
        }
        None => f.push(Finding::anomaly(
            "urls_missing",
            "places.sqlite: table moz_places is missing; visit addresses unknown".into(),
        )),
    }
    for c in ["place_id", "visit_date", "visit_type"] {
        if visits.col(c).is_none() {
            f.push(Finding::anomaly(
                "column_missing",
                format!("moz_historyvisits: column {c} is missing"),
            ));
        }
    }
    let (mut lost, mut bad_time, mut masked) = (0u64, 0u64, 0u64);
    for (rowid, row) in &visits.rows {
        let place_id = int(&visits, row, "place_id");
        let (url, title, hidden) = place_id
            .and_then(|p| places.get(&p).cloned())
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
        masked += u64::from(!url_redacted.is_empty());
        let time = int(&visits, row, "visit_date");
        let utc = time.and_then(prtime_utc);
        bad_time += u64::from(utc.is_none());
        let tr = int(&visits, row, "visit_type");
        let (core, redirect) = tr.map_or(("unknown", false), visit_type);
        let source_raw = int(&visits, row, "source");
        out.visits.push(Visit {
            key: format!("{id}/places/moz_historyvisits/{rowid}"),
            family: "firefox",
            visit_id: *rowid,
            url_id: place_id,
            url,
            url_redacted,
            title,
            hidden,
            visit_time: time,
            time_epoch: EPOCH_UNIX,
            visit_time_utc: utc,
            transition: tr,
            transition_core: core,
            redirect,
            from_visit: int(&visits, row, "from_visit").filter(|&v| v != 0),
            source: source_name(source_raw),
            source_raw,
            triggering_place_id: int(&visits, row, "triggeringPlaceId").filter(|&v| v != 0),
            user_context_id: int(&visits, row, "userContextId"),
            ..Visit::default()
        });
    }
    db.visits = out.visits.len() - start;
    out.databases.push(db);
    counts(
        "places.sqlite",
        "moz_places",
        [lost, bad_time, masked],
        &mut out.findings,
    );
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::profile::tests::folder;
    use super::super::visits::read;
    use super::super::visits::tests::{T0, profile_a};
    use super::*;
    use crate::evtx::sample::dir;
    use crate::sqlite::Value;
    use crate::sqlite::synth::{Db, Txn, Wal, changed_pages};

    /// T0 (2026-12-19T03:17:30Z) as PRTime.
    pub(crate) const T0_PR: i64 = 1_797_650_250_000_000;

    pub(crate) const MOZ_PLACES: &str = "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL, typed INTEGER DEFAULT 0 NOT NULL, frecency INTEGER DEFAULT -1 NOT NULL, last_visit_date INTEGER , guid TEXT, foreign_count INTEGER DEFAULT 0 NOT NULL, url_hash INTEGER DEFAULT 0 NOT NULL , description TEXT, preview_image_url TEXT, site_name TEXT, origin_id INTEGER, recalc_frecency INTEGER NOT NULL DEFAULT 0, alt_frecency INTEGER, recalc_alt_frecency INTEGER NOT NULL DEFAULT 0)";
    pub(crate) const MOZ_VISITS: &str = "CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER, visit_type INTEGER, session INTEGER, source INTEGER DEFAULT 0 NOT NULL, triggeringPlaceId INTEGER, userContextId INTEGER DEFAULT 0 NOT NULL)";

    pub(crate) fn place(id: i64, u: &str, title: &str, hidden: i64) -> (i64, Vec<Value>) {
        (
            id,
            vec![
                Value::Null,
                Value::Text(u.into()),
                Value::Text(title.into()),
                Value::Text("elpmaxe.".into()),
                Value::Int(1),
                Value::Int(hidden),
                Value::Int(0),
                Value::Int(100),
                Value::Int(T0_PR),
                Value::Text(format!("guid{id:08}")),
                Value::Int(0),
                Value::Int(0),
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Int(1),
                Value::Int(0),
                Value::Null,
                Value::Int(0),
            ],
        )
    }

    /// A visit: id, from, place, date, type, source, triggering, container.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn fvisit(
        id: i64,
        from: i64,
        place: i64,
        date: i64,
        kind: i64,
        source: i64,
        trig: i64,
        ctx: i64,
    ) -> (i64, Vec<Value>) {
        (
            id,
            vec![
                Value::Null,
                Value::Int(from),
                Value::Int(place),
                Value::Int(date),
                Value::Int(kind),
                Value::Int(0),
                Value::Int(source),
                if trig == 0 {
                    Value::Null
                } else {
                    Value::Int(trig)
                },
                Value::Int(ctx),
            ],
        )
    }

    /// Firefox profile: two typed visits of one address 90 s apart, a
    /// temporary redirect to a callback with a code, a bookmark visit in
    /// container 2.
    pub(crate) fn places_db(version: u32) -> Db {
        let mut d = Db::new(4096);
        d.user_version = version;
        d.table(
            "moz_places",
            MOZ_PLACES,
            vec![
                place(1, "https://przyklad.example/", "Przykład", 0),
                place(2, "https://logowanie.example/start", "Start", 0),
                place(
                    3,
                    "https://przyklad.example/cb?code=SEKRET-F&state=9",
                    "Powrót",
                    1,
                ),
                place(4, "https://zakladka.example/", "Zakładka", 0),
            ],
        );
        d.table(
            "moz_historyvisits",
            MOZ_VISITS,
            vec![
                fvisit(1, 0, 1, T0_PR, 2, 0, 0, 0),
                fvisit(2, 0, 1, T0_PR + 90_000_000, 2, 0, 0, 0),
                fvisit(3, 0, 2, T0_PR + 120_000_000, 1, 0, 0, 0),
                fvisit(4, 3, 3, T0_PR + 120_500_000, 6, 0, 2, 0),
                fvisit(5, 0, 4, T0_PR + 180_000_000, 3, 2, 0, 2),
            ],
        );
        d
    }

    #[test]
    fn same_instant_same_utc_in_both_epochs() {
        // WEB-05 acceptance: the other epoch checked on the same reference date.
        let d = dir("web-firefox-epoch");
        let ch = folder(
            &d,
            "Users/jan/AppData/Local/Google/Chrome/User Data/Default",
        );
        let fx = folder(
            &d,
            "Users/jan/AppData/Roaming/Mozilla/Firefox/Profiles/abcd1234.default-release",
        );
        std::fs::write(ch.join("History"), profile_a().bytes()).unwrap();
        std::fs::write(fx.join("places.sqlite"), places_db(89).bytes()).unwrap();
        let r = read(&[ch, fx]).unwrap();
        let [pc, pf] = &r.profiles[..] else { panic!() };
        assert_eq!((pc.family, pf.family), ("chromium", "firefox"));
        assert_eq!(pf.browser, "firefox");
        assert_eq!(
            pc.visits[0].visit_time_utc.as_deref(),
            Some("2026-12-19T03:17:30.0000000Z")
        );
        assert_eq!(pc.visits[0].visit_time_utc, pf.visits[0].visit_time_utc);
        assert_eq!(pc.visits[3].visit_time_utc, pf.visits[3].visit_time_utc);
        assert_eq!(
            (pc.visits[0].visit_time, pf.visits[0].visit_time),
            (Some(T0), Some(T0_PR))
        );
        assert_eq!(pc.visits[0].time_epoch, "1601-01-01T00:00:00Z");
        assert_eq!(pf.visits[0].time_epoch, "1970-01-01T00:00:00Z");
        let db = &pf.databases[0];
        assert_eq!(
            (db.file, db.family, db.view, db.schema_version, db.visits),
            ("places.sqlite", "firefox", Some("base"), Some(89), 5)
        );
        assert_eq!(db.time_epoch, EPOCH_UNIX);
        assert!(
            !pf.findings.iter().any(|f| f.kind == "anomaly"),
            "{:?}",
            pf.findings
        );
    }

    #[test]
    fn visits_types_sources_and_redaction() {
        let d = dir("web-firefox-visits");
        let fx = folder(&d, "fx");
        std::fs::write(fx.join("places.sqlite"), places_db(89).bytes()).unwrap();
        let r = read(std::slice::from_ref(&fx)).unwrap();
        assert_eq!(r.state, "ok", "{:?}", r.profiles[0].findings);
        let v = &r.profiles[0].visits;
        assert_eq!(v.len(), 5);
        assert_eq!(v[0].key, "P1/places/moz_historyvisits/1");
        assert_eq!(v[0].family, "firefox");
        // Two visits of one address stay two records.
        assert_eq!((v[0].url_id, v[1].url_id), (Some(1), Some(1)));
        assert_ne!(v[0].visit_id, v[1].visit_id);
        assert_eq!(
            v[1].visit_time_utc.as_deref(),
            Some("2026-12-19T03:19:00.0000000Z")
        );
        assert_eq!((v[0].transition, v[0].transition_core), (Some(2), "typed"));
        assert_eq!(v[2].transition_core, "link");
        assert!(v[0].qualifiers.is_empty());
        let cb = &v[3];
        assert_eq!(cb.transition_core, "redirect_temporary");
        assert!(cb.redirect && !v[2].redirect);
        assert_eq!((cb.from_visit, cb.triggering_place_id), (Some(3), Some(2)));
        assert_eq!(cb.hidden, Some(true));
        assert_eq!(v[0].hidden, Some(false));
        assert_eq!(
            cb.url.as_deref(),
            Some("https://przyklad.example/cb?code=[redacted]&state=9")
        );
        assert_eq!(cb.url_redacted, ["code"]);
        assert_eq!((v[0].source, v[0].source_raw), ("organic", Some(0)));
        let bm = &v[4];
        assert_eq!(bm.transition_core, "bookmark");
        assert_eq!((bm.source, bm.source_raw), ("bookmarked", Some(2)));
        assert_eq!(bm.user_context_id, Some(2));
        assert_eq!(bm.title.as_deref(), Some("Zakładka"));
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("SEKRET"));
        assert!(json.contains("\"schema\":\"difiro.web-visits/2\""));
        assert!(
            r.profiles[0]
                .findings
                .iter()
                .any(|f| f.code == "url_redacted")
        );
    }

    #[test]
    fn codes_out_of_range_and_bad_times() {
        assert_eq!(visit_type(0), ("unknown", false));
        assert_eq!(visit_type(5), ("redirect_permanent", true));
        assert_eq!(visit_type(9), ("reload", false));
        assert_eq!(visit_type(42), ("unknown", false));
        assert_eq!(visit_type(-1), ("unknown", false));
        assert_eq!(source_name(Some(3)), "searched");
        assert_eq!(source_name(Some(7)), "unknown");
        assert_eq!(source_name(None), "organic");
        let d = dir("web-firefox-bad");
        let fx = folder(&d, "fx");
        let mut db = places_db(89);
        db.rows("moz_historyvisits").extend([
            fvisit(6, 0, 99, T0_PR, 42, 9, 0, 0),
            fvisit(7, 0, 1, 0, 1, 0, 0, 0),
            fvisit(8, 0, 1, -5, 1, 0, 0, 0),
        ]);
        std::fs::write(fx.join("places.sqlite"), db.bytes()).unwrap();
        let r = read(std::slice::from_ref(&fx)).unwrap();
        assert_eq!(r.state, "anomalies");
        let p = &r.profiles[0];
        let codes: Vec<_> = p.findings.iter().map(|f| f.code).collect();
        assert!(
            codes.contains(&"url_missing") && codes.contains(&"time_invalid"),
            "{codes:?}"
        );
        let six = p.visits.iter().find(|v| v.visit_id == 6).unwrap();
        assert_eq!((six.url.as_deref(), six.transition_core), (None, "unknown"));
        assert_eq!((six.source, six.source_raw), ("unknown", Some(9)));
        // Visits without a valid time sort first.
        assert!(p.visits[0].visit_time_utc.is_none() && p.visits[1].visit_time_utc.is_none());
        assert_eq!(p.visits.len(), 8);
    }

    #[test]
    fn schema_versions_missing_table_and_mixed_folder() {
        let d = dir("web-firefox-schema");
        let newer = folder(&d, "nowszy");
        std::fs::write(newer.join("places.sqlite"), places_db(90).bytes()).unwrap();
        let unset = folder(&d, "bez-wersji");
        std::fs::write(unset.join("places.sqlite"), places_db(0).bytes()).unwrap();
        let empty = folder(&d, "bez-wizyt");
        let mut e = Db::new(4096);
        e.user_version = 89;
        e.table(
            "moz_places",
            MOZ_PLACES,
            vec![place(1, "https://a.example/", "A", 0)],
        );
        std::fs::write(empty.join("places.sqlite"), e.bytes()).unwrap();
        let mixed = folder(&d, "mieszany");
        std::fs::write(mixed.join("places.sqlite"), places_db(89).bytes()).unwrap();
        std::fs::write(mixed.join("History"), profile_a().bytes()).unwrap();
        let junk = folder(&d, "smieci");
        std::fs::write(junk.join("places.sqlite"), b"to nie jest baza").unwrap();
        let r = read(&[newer, unset, empty, mixed, junk]).unwrap();
        let has = |i: usize, c: &str| r.profiles[i].findings.iter().any(|f| f.code == c);
        assert!(has(0, "schema_newer"));
        assert_eq!(r.profiles[0].visits.len(), 5);
        assert_eq!(r.profiles[0].databases[0].schema_version, Some(90));
        assert!(has(1, "schema_version_missing"));
        assert_eq!(r.profiles[1].databases[0].schema_version, None);
        assert!(has(2, "visits_missing"));
        assert!(r.profiles[2].visits.is_empty());
        let m = &r.profiles[3];
        assert_eq!(m.family, "mixed");
        assert!(has(3, "family_mixed"));
        assert_eq!(m.databases.len(), 2);
        assert_eq!(m.visits.len(), 9);
        // Same instant from both databases: sorted together, keys apart.
        assert_eq!(m.visits[0].visit_time_utc, m.visits[1].visit_time_utc);
        assert_eq!(
            (m.visits[0].family, m.visits[1].family),
            ("chromium", "firefox")
        );
        assert_ne!(m.visits[0].key, m.visits[1].key);
        assert!(has(4, "db_rejected"));
        assert_eq!(r.profiles[4].databases[0].state, "rejected");
        assert!(r.profiles[4].visits.is_empty());
    }

    #[test]
    fn wal_visit_is_read_from_committed_view() {
        let d = dir("web-firefox-wal");
        let fx = folder(&d, "fx");
        let v1 = places_db(89).bytes();
        let mut db2 = places_db(89);
        db2.rows("moz_historyvisits")
            .push(fvisit(6, 0, 2, T0_PR + 600_000_000, 9, 3, 0, 0));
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
        assert_eq!(p.visits.len(), 6);
        let last = p.visits.last().unwrap();
        assert_eq!(
            (last.visit_id, last.transition_core, last.source),
            (6, "reload", "searched")
        );
        assert_eq!(
            last.visit_time_utc.as_deref(),
            Some("2026-12-19T03:27:30.0000000Z")
        );
        std::fs::remove_file(fx.join("places.sqlite-wal")).unwrap();
        let base = read(std::slice::from_ref(&fx)).unwrap();
        assert_eq!(base.profiles[0].visits.len(), 5);
        assert_eq!(base.profiles[0].databases[0].view, Some("base"));
    }
}
