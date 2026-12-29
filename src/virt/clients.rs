//! Offline, pinned Chromium History and lab endpoint list. Never return browser text.
use super::*;
use crate::{
    sqlite::{TableRows, set},
    web,
};
use std::collections::BTreeSet;

pub(super) const HEADER: &str = "difiro.virt-clients/1";
const PRODUCTS: [&str; 2] = ["vsphere", "proxmox"];

#[derive(Debug, Serialize, Default)]
struct Counts {
    browsed: usize,
    synced: usize,
    imported: usize,
    unknown: usize,
}

#[derive(Debug, Serialize)]
pub(super) struct Observation {
    history_version: i64,
    view: &'static str,
    source_table: &'static str,
    visits: usize,
    unmatched: usize,
    counts: BTreeMap<&'static str, Counts>,
}

impl Observation {
    pub(super) fn summary(&self, inventory: &Inventory) -> String {
        let mut lines = vec![format!(
            "Chromium History v{} · scope v{} · visit_source {} · visits {} · unmatched {} · gaps {}",
            self.history_version,
            inventory.scope_version,
            self.source_table,
            self.visits,
            self.unmatched,
            inventory.gaps
        )];
        for name in PRODUCTS {
            let c = &self.counts[name];
            lines.push(format!(
                "Remote client · {name} · browsed {} · sync {} · import {} · not determined {}",
                c.browsed, c.synced, c.imported, c.unknown
            ));
        }
        lines.push("A match with the address list does not confirm a sign-in, machine activity or user identity.".into());
        lines.push(format!(
            "History SHA-256 · {}\nScope SHA-256 · {}",
            inventory.inventory.sha256, inventory.scope.sha256
        ));
        lines.join("\n")
    }
}

fn rules(tsv: &str) -> Result<(u32, BTreeMap<&str, &'static str>)> {
    let mut lines = tsv.lines();
    let version = number(header(&mut lines, HEADER)?)?;
    let mut pins = BTreeMap::new();
    for product in PRODUCTS {
        let pin = header(&mut lines, product)?;
        ensure(
            crate::digest(pin) && pins.insert(pin, product).is_none(),
            "Invalid or repeated address checksum",
        )?;
    }
    ensure(
        version > 0 && lines.next().is_none(),
        "Invalid client scope",
    )?;
    Ok((version, pins))
}

fn intact(t: &TableRows, column: &str) -> bool {
    let mut ids = BTreeSet::new();
    t.errors.is_empty()
        && t.short_rows == 0
        && t.columns.rowid_alias.is_some()
        && t.columns.rowid_alias == t.col("id")
        && t.col(column).is_some()
        && t.rows.iter().all(|(id, _)| *id > 0 && ids.insert(*id))
}

// Only an intact sparse table permits Chromium's implicit SOURCE_BROWSED.
// A malformed explicit row invalidates the default for the whole table.
fn sources(h: &web::History<'_>, visits: &TableRows) -> (&'static str, BTreeMap<i64, i64>) {
    let Some(t) = h.table("visit_source") else {
        return ("missing", BTreeMap::new());
    };
    let mut mapping = BTreeMap::new();
    let ids: BTreeSet<_> = visits.rows.iter().map(|(i, _)| *i).collect();
    if intact(&t, "source")
        && t.rows.iter().all(|(id, row)| {
            ids.contains(id)
                && web::int(&t, row, "source")
                    .is_some_and(|code| mapping.insert(*id, code).is_none())
        })
    {
        ("ok", mapping)
    } else {
        ("damaged", BTreeMap::new())
    }
}

fn standalone(path: &Path) -> Result<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut side = path.as_os_str().to_owned();
        side.push(suffix);
        match std::fs::symlink_metadata(side) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
            Ok(_) => {
                return Err(Error::Invalid(
                    "VIRT requires a standalone History copy".into(),
                ));
            }
        }
    }
    Ok(())
}

pub(super) fn inspect(input: &str, pin: &str, scope: Source) -> Result<Inventory> {
    let (scope_version, pins) = rules(&scope.tsv)?;
    let path = storage::local(Path::new(input))?;
    standalone(&path)?;
    let l = set::load(&path)?;
    standalone(&path)?;
    let db = &l.report;
    ensure(
        db.unchanged
            && db.sha256.eq_ignore_ascii_case(pin)
            && db.sha256_after == db.sha256
            && db.companions.iter().all(|c| !c.present),
        "Different or changed History copy",
    )?;
    let mut findings = Vec::new();
    let h = web::open_history(&l, &mut findings).ok_or_else(invalid)?;
    ensure(
        h.version == Some(70) && h.view == "base" && db.findings.is_empty() && findings.is_empty(),
        "A standalone, readable copy of Chromium History v70 is required",
    )?;
    let mut roots = BTreeSet::new();
    for name in ["meta", "visits", "urls", "visit_source"] {
        let mut entries = h
            .entries
            .iter()
            .filter(|e| e.name.eq_ignore_ascii_case(name));
        match entries.next() {
            None if name == "visit_source" => (),
            Some(e)
                if e.kind == "table" && roots.insert(e.rootpage) && entries.next().is_none() => {}
            _ => return Err(invalid()),
        }
    }
    let visits = h.table("visits").ok_or_else(invalid)?;
    let urls = h.table("urls").ok_or_else(invalid)?;
    ensure(
        intact(&visits, "url") && intact(&urls, "url"),
        "Damaged visit or address tables",
    )?;
    let (source_table, source) = sources(&h, &visits);
    let mut matches = BTreeMap::new();
    for (id, row) in &urls.rows {
        let url = web::cell(&urls, row, "url")
            .and_then(crate::sqlite::Value::as_text)
            .filter(|s| !s.is_empty())
            .ok_or_else(invalid)?;
        let base = url.split(['?', '#']).next().ok_or_else(invalid)?;
        let product = base
            .starts_with("https://")
            .then(|| pins.get(hash(base.as_bytes()).as_str()).copied())
            .flatten();
        matches.insert(*id, product);
    }
    let mut obs = Observation {
        history_version: 70,
        view: h.view,
        source_table,
        visits: visits.rows.len(),
        unmatched: 0,
        counts: PRODUCTS
            .into_iter()
            .map(|s| (s, Counts::default()))
            .collect(),
    };
    for (id, row) in &visits.rows {
        let key = web::int(&visits, row, "url").ok_or_else(invalid)?;
        let Some(product) = matches.get(&key).ok_or_else(invalid)? else {
            obs.unmatched += 1;
            continue;
        };
        let c = obs.counts.get_mut(product).ok_or_else(invalid)?;
        let code = source.get(id).copied().unwrap_or(1);
        let remote = web::cell(&visits, row, "originator_cache_guid")
            .and_then(crate::sqlite::Value::as_text)
            != Some("")
            || web::int(&visits, row, "originator_visit_id") != Some(0);
        match code {
            _ if source_table != "ok" => c.unknown += 1,
            0 => c.synced += 1,
            1 if !remote => c.browsed += 1,
            3..=5 | 7 if !remote => c.imported += 1,
            _ => c.unknown += 1,
        }
    }
    let mut gaps = 0;
    let mut rows = Vec::new();
    for (i, name) in PRODUCTS.into_iter().enumerate() {
        let c = &obs.counts[name];
        let state = if source_table != "ok" || c.unknown != 0 {
            gaps += 1;
            "partial"
        } else if c.browsed + c.synced + c.imported != 0 {
            "endpoint_match"
        } else {
            "no_endpoint_match"
        };
        rows.push(Row {
            scope_line: i + 2,
            source_line: None,
            source_line_end: None,
            kind: "client".into(),
            signal: name.into(),
            state: state.into(),
        });
    }
    Ok(Inventory {
        schema: "difiro.virt-history/1",
        version: VERSION,
        state: if gaps == 0 { "ok" } else { "incomplete" },
        account: "not_established".into(),
        scope_version,
        scope,
        inventory: Source {
            path: input.into(),
            sha256: db.sha256.clone(),
            tsv: String::new(),
        },
        rows,
        gaps,
        service_observation: None,
        feature_observation: None,
        program_observation: None,
        process_observation: None,
        client_observation: Some(obs),
        vm_execution: "not_established",
    })
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{
        evtx::sample::{dir, write},
        interface::virt_inventory,
        sqlite::Value,
        web::{
            profile::tests::history,
            visits::tests::{T0, url, visit},
        },
    };
    const RULES: &str = include_str!("../../rules/virt/clients.tsv");

    pub(in crate::virt) fn fixture(case: &str) -> Vec<u8> {
        let mut rows: Vec<_> = (1..=12)
            .map(|i| {
                visit(
                    i,
                    if i <= 4 {
                        1
                    } else if i <= 8 {
                        2
                    } else {
                        i
                    },
                    T0 + i,
                    0,
                    0,
                )
            })
            .collect();
        if case == "remote" {
            rows[0].1[10] = Value::Text("another".into());
        }
        if case == "broken" {
            rows[1].1[1] = Value::Int(100);
        }
        let mut d = history(70, rows);
        d.wal_mode = false;
        *d.rows("urls") = vec![
            url(1, "https://v.example/ui/?q=CANARY", "CANARY"),
            url(2, "https://p.example:8006/#CANARY", "x"),
            url(9, "https://v.example.evil.example/ui/", "vSphere"),
            url(10, "https://p.example:8006@x.example/", "Proxmox"),
            url(11, "https://x.example/?next=https://v.example/ui/", "x"),
            url(12, "https://p.example:8006/other", "x"),
        ];
        if case != "missing" {
            let mut codes: Vec<_> = [(2, 0), (3, 3), (4, 4), (5, 5), (6, 7), (7, 1), (8, 0)]
                .into_iter()
                .map(|(i, c)| (i, vec![Value::Null, Value::Int(c)]))
                .collect();
            match case {
                "damaged" => codes[0].1[1] = Value::Text("0".into()),
                "other" => codes[0].1[1] = Value::Int(99),
                _ => (),
            }
            d.table(
                "visit_source",
                "CREATE TABLE visit_source(id INTEGER PRIMARY KEY,source INTEGER NOT NULL)",
                codes,
            );
        }
        d.bytes()
    }

    // Same visit IDs as the independent lab SQLite generator, different database layout.
    pub(in crate::virt) fn batch_history(missing: bool) -> Vec<u8> {
        let visits = [1, 2, 2, 1, 2, 2, 3, 4, 5, 6]
            .into_iter()
            .zip(1..)
            .map(|(target, id)| visit(id, target, T0 + id, 0, 0))
            .collect();
        let mut d = history(70, visits);
        d.wal_mode = false;
        *d.rows("urls") = vec![
            url(1, "https://p.example:8006/#CANARY", "x"),
            url(2, "https://v.example/ui/?q=CANARY", "x"),
            url(3, "https://p.example:8006@x.example/", "x"),
            url(4, "https://v.example.invalid/ui/", "x"),
            url(5, "https://x.example/?next=https://v.example/ui/", "x"),
            url(6, "https://p.example:8006/other", "x"),
        ];
        if !missing {
            d.table(
                "visit_source",
                "CREATE TABLE visit_source(id INTEGER PRIMARY KEY,source INTEGER NOT NULL)",
                [(2, 0), (3, 4), (4, 7), (5, 1)]
                    .into_iter()
                    .map(|(id, c)| (id, vec![Value::Null, Value::Int(c)]))
                    .collect(),
            );
        }
        d.bytes()
    }

    #[test]
    fn sparse_sources_and_decoys() {
        let root = dir("clients-sparse");
        let scope = write(&root, "rules.tsv", RULES.as_bytes());
        for case in ["ok", "missing", "damaged", "remote", "other"] {
            let bytes = fixture(case);
            let path = write(&root, "History", &bytes);
            let r = super::super::inspect(
                path.to_str().unwrap(),
                &hash(&bytes),
                scope.to_str().unwrap(),
                &hash(RULES.as_bytes()),
            )
            .unwrap();
            let ob = r.client_observation.as_ref().unwrap();
            assert_eq!((ob.visits, ob.unmatched), (12, 4));
            let bad = matches!(case, "missing" | "damaged");
            assert_eq!(ob.source_table, if bad { case } else { "ok" });
            assert_eq!(r.gaps, if bad { 2 } else { usize::from(case != "ok") });
            for name in PRODUCTS {
                let c = &ob.counts[name];
                let expected = match (case, name) {
                    ("missing" | "damaged", _) => (0, 0, 0, 4),
                    ("remote", "vsphere") => (0, 1, 2, 1),
                    ("other", "vsphere") => (1, 0, 2, 1),
                    _ => (1, 1, 2, 0),
                };
                assert_eq!((c.browsed, c.synced, c.imported, c.unknown), expected);
            }
        }
    }

    #[test]
    fn history_never_fills_station_gaps() {
        let root = dir("virt-compare");
        let scope = include_str!("../../rules/virt/scope.tsv");
        let service = format!(
            "{}\televated\n{VERSION}\t{}\t{}\t11\t22\nservice\thyper-v\tvmms\t0\t0\n",
            service::HEADER,
            hash(b"tool"),
            hash(scope.as_bytes())
        );
        let local = write(&root, "service.tsv", service.as_bytes());
        let rules = write(&root, "scope.tsv", scope.as_bytes());
        let extra = write(&root, "clients.tsv", RULES.as_bytes());
        for case in ["missing", "ok"] {
            let bytes = fixture(case);
            let db = write(&root, "History", &bytes);
            let mut args = vec![
                "virt-inventory".into(),
                format!("{}|{}", local.display(), db.display()),
                format!("{}|{}", hash(service.as_bytes()), hash(&bytes)),
                format!("{}|{}", rules.display(), extra.display()),
                format!("{}|{}", hash(scope.as_bytes()), hash(RULES.as_bytes())),
            ];
            let reply = virt_inventory(&args);
            assert_eq!(reply.code, 6, "{:?}", reply.error);
            let r = serde_json::to_value(reply.result.unwrap()).unwrap();
            assert_eq!(r["gaps"], 13);
            assert_eq!(r["rows"][12]["state"], "unreported");
            assert_eq!(r["rows"][12]["history_scope_line"], 2);
            assert_eq!(
                r["separate_history"]["gaps"],
                if case == "ok" { 0 } else { 2 }
            );
            assert!(!r.to_string().contains("CANARY"));
            args[4] = format!("{}|{}", hash(scope.as_bytes()), hash(b"wrong"));
            assert_eq!(virt_inventory(&args).status, "rejected");
        }
    }

    #[test]
    fn history_pins_and_redaction() {
        let root = dir("clients-html");
        let bytes = fixture("ok");
        let input = write(&root, "History", &bytes);
        let scope = write(&root, "clients.tsv", RULES.as_bytes());
        let page = root.0.join("report.html");
        let mut args = vec![
            "virt-inventory".into(),
            input.display().to_string(),
            hash(&bytes),
            scope.display().to_string(),
            hash(RULES.as_bytes()),
            "--html".into(),
            page.display().to_string(),
        ];
        let r = virt_inventory(&args);
        assert_eq!(r.code, 0, "{:?}", r.error);
        let html = std::fs::read_to_string(&page).unwrap();
        assert!(!html.contains("CANARY") && !html.contains(".example"));
        args[5] = "--check".into();
        args.push(r.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 0);
        for i in [2, 4] {
            let pin = std::mem::replace(&mut args[i], "0".repeat(64));
            assert_eq!(virt_inventory(&args).code, 4);
            args[i] = pin;
        }
        args.truncate(5);
        for data in [fixture("broken"), vec![0; 100]] {
            std::fs::write(&input, &data).unwrap();
            args[2] = hash(&data);
            assert_eq!(virt_inventory(&args).code, 4);
        }
        std::fs::write(&input, &bytes).unwrap();
        args[2] = hash(&bytes);
        write(&root, "History-wal", b"");
        assert_eq!(virt_inventory(&args).code, 4);
        let pin = RULES.lines().nth(1).unwrap().split_once('\t').unwrap().1;
        assert!(rules(&format!("{HEADER}\t1\nvsphere\t{pin}\nproxmox\t{pin}")).is_err());
        assert!(rules(&RULES.replace("vsphere", "other")).is_err());
    }
}
