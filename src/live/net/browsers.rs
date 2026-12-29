//! UI-27. Browsers: history, downloads and the metadata of cookies and saved
//! logins. The databases are read from memory, also while the browser runs.
use super::profiles::{self, Profile, bytes, database};
use super::{homes, label, labels, newest_first};
use crate::Result;
use crate::evtx::Finding;
use crate::grid::spec::{self, Field, Kind, Spec, field};
use crate::grid::{Column, Missing};
use crate::live::page::{Tab, tab};
use crate::live::reading::{MAX_ROWS, Reading};
use crate::sqlite::set::Loaded;
use crate::web::cookies::{self, Time};
use crate::web::{MASK, columns, downloads, firefox, firefox_dl, logins, sources, visits};
use serde_json::{Value, json};

const BROWSER: Field = spec::text("Browser", 76, "/browser");
const PROFILE: Field = spec::text("Profile", 84, "/profile");
const USER: Field = spec::text("Account", 100, "/user").hidden();

const fn view(
    id: &'static str,
    title: &'static str,
    rows: &'static str,
    fields: &'static [Field],
    sort: &'static str,
) -> Tab {
    tab(Spec {
        id,
        title,
        rows,
        key: &["/key"],
        fields,
        sort: Some(sort),
    })
}

pub const BROWSERS: &[Tab] = &[
    view(
        "visits",
        "Visits",
        "/tables/visits",
        &[
            spec::utc("Visit Time", "/time"),
            spec::text("Title", 240, "/title"),
            spec::text("URL", 300, "/url"),
            spec::text("Transition", 96, "/transition"),
            field(Column::new("Duration", 78), "/duration", Kind::Duration),
            BROWSER,
            PROFILE,
            USER,
            spec::number("From Visit", 90, "/from_visit").hidden(),
            spec::yes("Redirect", 80, "/redirect").hidden(),
            spec::text("Visit Source", 110, "/source").hidden(),
            spec::yes("Hidden", 70, "/hidden").hidden(),
        ],
        "-Visit Time",
    ),
    view(
        "downloads",
        "Downloads",
        "/tables/downloads",
        &[
            spec::utc("Start Time", "/start"),
            spec::text("Target Path", 300, "/target"),
            spec::text("State", 96, "/state"),
            spec::size("Received", 90, "/received"),
            spec::size("Total", 90, "/total").or(Missing::NotChecked),
            spec::yes("Opened", 72, "/opened"),
            spec::text("Source URL", 230, "/url"),
            spec::utc("End Time", "/end").hidden(),
            spec::text("Referrer", 230, "/referrer").hidden(),
            spec::text("Danger Type", 130, "/danger").hidden(),
            spec::text("MIME Type", 150, "/mime").hidden(),
            spec::text("Completion", 110, "/completion").hidden(),
            BROWSER.hidden(),
            PROFILE.hidden(),
            USER,
        ],
        "-Start Time",
    ),
    view(
        "cookies",
        "Cookies",
        "/tables/cookies",
        &[
            spec::text("Domain", 190, "/domain"),
            spec::text("Name", 150, "/name"),
            spec::utc("Created", "/created"),
            spec::utc("Last Access", "/accessed"),
            spec::utc("Expires", "/expires"),
            spec::yes("Secure", 66, "/secure"),
            spec::yes("HTTP Only", 78, "/http_only"),
            spec::text("Browser", 70, "/browser"),
            spec::text("Path", 160, "/path").hidden(),
            spec::text("Same Site", 110, "/same_site").hidden(),
            spec::yes("Value Present", 100, "/value_present").hidden(),
            spec::text("Value Encryption", 120, "/encryption").hidden(),
            spec::yes("Host Only", 80, "/host_only").hidden(),
            PROFILE.hidden(),
            USER,
        ],
        "-Last Access",
    ),
    view(
        "logins",
        "Saved logins",
        "/tables/logins",
        &[
            spec::text("Origin", 270, "/origin"),
            spec::text("User Name", 100, "/user_name"),
            spec::number("Times Used", 90, "/used"),
            spec::utc("Created", "/created"),
            spec::utc("Last Used", "/last_used"),
            spec::yes("Never Save", 90, "/never_save"),
            BROWSER,
            spec::text("Profile", 80, "/profile"),
            spec::utc("Credential Changed", "/changed").hidden(),
            spec::text("Scheme", 110, "/scheme").hidden(),
            USER,
        ],
        "-Last Used",
    ),
    view(
        "shortcuts",
        "Shortcuts",
        "/tables/shortcuts",
        &[
            spec::utc("Last Access", "/accessed"),
            spec::text("Text", 180, "/text"),
            spec::text("URL", 420, "/url"),
            spec::number("Hits", 70, "/hits"),
            spec::text("Browser", 80, "/browser"),
            spec::text("Profile", 90, "/profile"),
            spec::text("Contents", 230, "/contents").hidden(),
            spec::number("Match Type", 90, "/match_type").hidden(),
            USER,
        ],
        "-Last Access",
    ),
    view(
        "top_sites",
        "Top sites",
        "/tables/top_sites",
        &[
            spec::number("Rank", 60, "/rank"),
            spec::text("Title", 300, "/title"),
            spec::text("URL", 470, "/url"),
            spec::text("Browser", 80, "/browser"),
            spec::text("Profile", 90, "/profile"),
            USER,
        ],
        "Rank",
    ),
    view(
        "session_files",
        "Session files",
        "/tables/session_files",
        &[
            spec::utc("Modified", "/modified"),
            spec::text("File", 420, "/file"),
            spec::text("Family", 110, "/family"),
            spec::size("Size", 100, "/size").or(Missing::NotCollected),
            spec::text("Browser", 80, "/browser"),
            spec::text("Profile", 90, "/profile"),
            USER,
        ],
        "-Modified",
    ),
];

/// Tables with the column that orders them before the row limit.
const TABLES: [(&str, &str); 7] = [
    ("visits", "time"),
    ("downloads", "start"),
    ("cookies", "accessed"),
    ("logins", "last_used"),
    ("shortcuts", "accessed"),
    ("top_sites", ""),
    ("session_files", "modified"),
];

const NOTES: [(&str, &str); 6] = [
    (
        "visits",
        "Sensitive parts of addresses are withheld and marked.",
    ),
    (
        "downloads",
        "A download does not confirm that the file was opened or started.",
    ),
    (
        "logins",
        "User names and passwords are never read into the result.",
    ),
    (
        "shortcuts",
        "Text typed in the address bar and the address chosen for it.",
    ),
    (
        "top_sites",
        "The browser keeps this list and may drop or reorder entries.",
    ),
    (
        "session_files",
        "Only name, size and time. Contents may hold private data and are not read.",
    ),
];

/// What one profile gave.
#[derive(Default)]
struct Part {
    rows: [Vec<Value>; 7],
    unread: Vec<(&'static str, String, String)>,
    notes: Vec<(&'static str, String)>,
}

impl Part {
    /// The findings of a reader in the words of the window.
    fn explain(&mut self, table: &'static str, source: &str, findings: &[Finding]) {
        for (codes, text) in [
            (
                &["db_rejected"][..],
                "The file is damaged or is not a SQLite database.",
            ),
            (
                &[
                    "table_missing",
                    "visits_missing",
                    "downloads_missing",
                    "urls_missing",
                ],
                "A table with the records is missing.",
            ),
            (
                &[
                    "json_invalid",
                    "json_entry_invalid",
                    "extension_index_invalid",
                ],
                "The file holds entries that are not valid.",
            ),
        ] {
            if findings.iter().any(|f| codes.contains(&f.code)) {
                self.unread.push((table, source.into(), text.into()));
            }
        }
        for (codes, text) in [
            (
                &["db_anomalies", "schema_damage", "table_damage"][..],
                "parts of the file are damaged or were being written; rows may be missing.",
            ),
            (
                &["schema_newer"],
                "the layout is newer than the tested one; some columns may be missing.",
            ),
        ] {
            if findings.iter().any(|f| codes.contains(&f.code))
                && !findings.iter().any(|f| f.code == "db_rejected")
            {
                self.notes.push((table, format!("{source}: {text}")));
            }
        }
    }
}

fn when(t: &Option<Time>) -> Option<&str> {
    t.as_ref()?.utc.as_deref()
}

fn shown_duration(us: i64) -> Option<String> {
    let ms = u64::try_from(us).ok()? / 1000;
    let s = ms / 1000;
    Some(format!(
        "{}:{:02}:{:02}.{:03}",
        s / 3600,
        s / 60 % 60,
        s % 60,
        ms % 1000
    ))
}

/// Adds the profile to a row and puts the mark of withheld parts in English.
fn owned(p: &Profile, mut row: Value) -> Value {
    if let Value::Object(o) = &mut row {
        for v in o.values_mut() {
            if let Value::String(s) = v
                && s.contains(MASK)
            {
                *s = s.replace(MASK, "[withheld]");
            }
        }
        o.insert("browser".into(), p.browser.into());
        o.insert("profile".into(), p.name.as_str().into());
        o.insert("user".into(), p.user.as_str().into());
    }
    row
}

fn visit_rows(p: &Profile, all: Vec<visits::Visit>) -> Vec<Value> {
    let row = |v: visits::Visit| {
        json!({
            "key": v.key, "time": v.visit_time_utc, "title": v.title, "url": v.url,
            "transition": label(v.transition_core),
            "duration": v.visit_duration_us.and_then(shown_duration),
            "from_visit": v.from_visit, "redirect": v.redirect,
            "source": label(v.source), "hidden": v.hidden,
            "details": [
                {"name": "Qualifiers", "value": labels(&v.qualifiers).join(", ")},
                {"name": "Withheld", "value": v.url_redacted.join(", ")},
            ],
        })
    };
    all.into_iter().map(|v| owned(p, row(v))).collect()
}

fn download_rows(p: &Profile, all: Vec<downloads::Download>) -> Vec<Value> {
    let row = |d: downloads::Download| {
        json!({
            "key": d.key, "start": d.start_time_utc, "end": d.end_time_utc,
            "target": d.target_path.or(d.current_path),
            "state": label(d.state), "received": d.received_bytes, "total": d.total_bytes,
            "opened": d.opened, "url": d.source_url, "referrer": d.referrer,
            "danger": label(d.danger_type), "mime": d.mime_type,
            "completion": label(d.completion),
            "details": [
                {"name": "Final URL", "value": d.final_url.map(|u| u.replace(MASK, "[withheld]"))},
                {"name": "Redirects", "value": d.redirects},
                {"name": "Interrupt Reason", "value": label(d.interrupt_reason)},
                {"name": "Content SHA-256", "value": d.content_sha256},
            ],
        })
    };
    all.into_iter().map(|d| owned(p, row(d))).collect()
}

fn cookie_rows(p: &Profile, all: Vec<cookies::Cookie>) -> Vec<Value> {
    let row = |c: cookies::Cookie| {
        json!({
            "key": c.key, "domain": c.domain, "name": c.name, "path": c.path,
            "created": when(&c.created), "accessed": when(&c.last_access),
            "expires": when(&c.expires), "secure": c.secure, "http_only": c.http_only,
            "same_site": c.same_site.map(|s| label(s.label)),
            "value_present": c.value_present, "encryption": c.value_encryption,
            "host_only": c.host_only,
        })
    };
    all.into_iter().map(|c| owned(p, row(c))).collect()
}

fn login_rows(p: &Profile, all: Vec<logins::Login>) -> Vec<Value> {
    let row = |l: logins::Login| {
        let name = l.username_present.or(l.username_encrypted);
        json!({
            "key": l.key, "origin": l.origin,
            "user_name": name.filter(|n| *n).map(|_| "Present"),
            "used": l.times_used, "created": when(&l.created),
            "last_used": when(&l.last_used), "changed": when(&l.password_modified),
            "never_save": l.never_save, "scheme": l.scheme.map(|s| label(s.label)),
        })
    };
    all.into_iter().map(|l| owned(p, row(l))).collect()
}

struct Reader<'a> {
    p: &'a Profile,
    id: String,
    part: Part,
}

impl Reader<'_> {
    fn path(&self, file: &str) -> std::path::PathBuf {
        super::under(&self.p.path, file)
    }

    fn open(&mut self, table: &'static str, file: &str) -> Option<Loaded> {
        let path = self.path(file);
        database(&path).unwrap_or_else(|e| {
            self.part
                .unread
                .push((table, path.display().to_string(), e));
            None
        })
    }

    /// Keeps the rows of a reader and explains its findings.
    fn keep(&mut self, table: usize, file: &str, got: Result<Vec<Value>>, findings: &[Finding]) {
        let (name, source) = (TABLES[table].0, self.path(file).display().to_string());
        self.part.explain(name, &source, findings);
        match got {
            Ok(rows) => self.part.rows[table].extend(rows),
            Err(_) => {
                self.part
                    .unread
                    .push((name, source, "The records have an unknown layout.".into()))
            }
        }
    }

    fn history(&mut self) {
        let file = if self.p.firefox {
            "places.sqlite"
        } else {
            "History"
        };
        let Some(db) = self.open("visits", file) else {
            return;
        };
        let read = if self.p.firefox {
            firefox::places_view
        } else {
            visits::history_view
        };
        let mut out = visits::ProfileVisits::default();
        let got = read(&self.id, &db, &mut out).map(|()| visit_rows(self.p, out.visits));
        self.keep(0, file, got, &out.findings);
        let read = if self.p.firefox {
            firefox_dl::places_view
        } else {
            downloads::history_view
        };
        let mut out = downloads::ProfileDownloads::default();
        let got = read(&self.id, &db, &mut out).map(|()| download_rows(self.p, out.downloads));
        self.keep(1, file, got, &out.findings);
    }

    fn family(&self) -> &'static str {
        if self.p.firefox {
            "firefox"
        } else {
            "chromium"
        }
    }

    fn cookies(&mut self, set: &columns::ColumnSet) {
        let family = self.family();
        let stores = set
            .stores
            .iter()
            .filter(|s| s.family == family && cookies::STORES.contains(&s.id.as_str()));
        for store in stores {
            for file in &store.files {
                let Some(db) = self.open("cookies", file) else {
                    continue;
                };
                let mut sf = cookies::StoreFile {
                    file: file.clone(),
                    ..Default::default()
                };
                let (mut out, mut f) = (Vec::new(), Vec::new());
                let got =
                    cookies::read_store(&self.id, family, store, &db, &mut sf, &mut out, &mut f)
                        .map(|()| cookie_rows(self.p, out));
                self.keep(2, file, got, &f);
            }
        }
    }

    fn logins(&mut self, set: &columns::ColumnSet) {
        let find = |id: &str| set.stores.iter().find(|s| s.id == id);
        let id = logins::STORES[if self.p.firefox { 2 } else { 0 }];
        let Some(store) = find(id) else { return };
        for file in &store.files {
            let mut sf = logins::StoreFile {
                file: file.clone(),
                account_store: file == logins::ACCOUNT_FILE,
                ..Default::default()
            };
            let (mut out, mut f) = (Vec::new(), Vec::new());
            let got = if self.p.firefox {
                match bytes(&self.path(file), columns::JSON_BYTES_MAX) {
                    Ok(None) => continue,
                    Err(e) => {
                        let source = self.path(file).display().to_string();
                        self.part.unread.push(("logins", source, e));
                        continue;
                    }
                    Ok(Some(b)) => logins::read_json_bytes(
                        &self.id, "firefox", store, &b, &mut sf, &mut out, &mut f,
                    ),
                }
            } else {
                let Some(db) = self.open("logins", file) else {
                    continue;
                };
                let notes = find(logins::STORES[1]);
                logins::read_chromium(
                    &self.id, "chromium", store, notes, &db, &mut sf, &mut out, &mut f,
                )
            };
            let got = got.map(|()| login_rows(self.p, out));
            self.keep(3, file, got, &f);
        }
    }

    fn address_bar(&mut self) {
        let sf = |file: &str| sources::SourceFile {
            file: file.into(),
            ..Default::default()
        };
        if let Some(db) = self.open("shortcuts", "Shortcuts") {
            let (mut out, mut f) = (Vec::new(), Vec::new());
            let got = sources::read_shortcuts(
                &self.id,
                "chromium",
                &db,
                &mut sf("Shortcuts"),
                &mut out,
                &mut f,
            );
            let row = |s: sources::Shortcut| {
                json!({
                    "key": s.key, "accessed": when(&s.last_access), "text": s.text, "url": s.url,
                    "hits": s.hits, "contents": s.contents, "match_type": s.match_type,
                })
            };
            let rows = out.into_iter().map(|s| owned(self.p, row(s))).collect();
            self.keep(4, "Shortcuts", got.map(|()| rows), &f);
        }
        if let Some(db) = self.open("top_sites", "Top Sites") {
            let (mut out, mut f) = (Vec::new(), Vec::new());
            let got = sources::read_top_sites(
                &self.id,
                "chromium",
                &db,
                &mut sf("Top Sites"),
                &mut out,
                &mut f,
            );
            let row = |s: sources::TopSite| {
                json!({
                    // The browser counts from 0; -1 is a page without a rank yet.
                    "key": s.key, "rank": s.rank.filter(|r| *r >= 0).map(|r| r + 1),
                    "title": s.title, "url": s.url,
                })
            };
            let rows = out.into_iter().map(|s| owned(self.p, row(s))).collect();
            self.keep(5, "Top Sites", got.map(|()| rows), &f);
        }
    }

    fn sessions(&mut self) {
        let (p, family) = (self.p, self.family());
        let (mut out, mut f) = (Vec::new(), Vec::new());
        sources::list_sessions(&self.p.path, &mut out, &mut f);
        if !f.is_empty() {
            let source = self.p.path.display().to_string();
            let why = "The folder of session files was not read in full.";
            self.part.unread.push(("session_files", source, why.into()));
        }
        for s in out.into_iter().filter(|s| s.family == family) {
            let row = json!({
                "key": format!("{}:{}", self.id, s.file), "file": s.file,
                "family": label(s.family), "size": s.size, "modified": when(&s.modified),
            });
            self.part.rows[6].push(owned(p, row));
        }
    }
}

fn read(p: &Profile, set: Option<&columns::ColumnSet>) -> Part {
    let mut r = Reader {
        p,
        id: p.path.display().to_string(),
        part: Part::default(),
    };
    r.history();
    if let Some(set) = set {
        r.cookies(set);
        r.logins(set);
    }
    if !p.firefox {
        r.address_bar();
    }
    r.sessions();
    for (rows, (_, at)) in r.part.rows.iter_mut().zip(TABLES) {
        if rows.len() > MAX_ROWS && !at.is_empty() {
            newest_first(rows, at);
        }
    }
    r.part
}

fn collect(r: &mut Reading, all: &[Profile]) {
    let set = columns::set_from(None).ok();
    let mut parts = std::thread::scope(|s| {
        let work: Vec<_> = all
            .iter()
            .map(|p| s.spawn(|| read(p, set.as_ref())))
            .collect();
        work.into_iter()
            .zip(all)
            .map(|(w, p)| {
                w.join().unwrap_or_else(|_| Part {
                    unread: vec![(
                        "visits",
                        p.path.display().to_string(),
                        "The profile could not be read.".into(),
                    )],
                    ..Part::default()
                })
            })
            .collect::<Vec<_>>()
    });
    for (i, (table, at)) in TABLES.into_iter().enumerate() {
        let mut rows: Vec<_> = parts.iter_mut().flat_map(|p| p.rows[i].drain(..)).collect();
        if !at.is_empty() {
            newest_first(&mut rows, at);
        }
        r.table(table, rows);
    }
    for p in parts {
        for (table, source, why) in p.unread {
            r.unread(table, source, why);
        }
        for (table, text) in p.notes {
            r.note(table, text);
        }
    }
}

/// Only the saved logins, for the list of all credentials.
pub(super) fn saved_logins(r: &mut Reading, table: &str) -> Vec<Value> {
    let Some(set) = r.take(
        table,
        "Browsers",
        columns::set_from(None).map_err(|e| e.to_string()),
    ) else {
        return Vec::new();
    };
    let mut all = Vec::new();
    for user in homes(r, table) {
        let (found, failed) = profiles::browsers(&user);
        all.extend(found);
        for (source, why) in failed {
            r.unread(table, source, why);
        }
    }
    logins_of(r, table, &all, &set)
}

pub(super) fn logins_of(
    r: &mut Reading,
    table: &str,
    all: &[Profile],
    set: &columns::ColumnSet,
) -> Vec<Value> {
    let one = |p: &Profile| {
        let mut reader = Reader {
            p,
            id: p.path.display().to_string(),
            part: Part::default(),
        };
        reader.logins(set);
        for row in &mut reader.part.rows[3] {
            row["location"] = reader.id.clone().into();
        }
        reader.part
    };
    let parts = std::thread::scope(|s| {
        let work: Vec<_> = all.iter().map(|p| s.spawn(|| one(p))).collect();
        work.into_iter().map(|w| w.join().ok()).collect::<Vec<_>>()
    });
    let mut rows = Vec::new();
    for (part, p) in parts.into_iter().zip(all) {
        let Some(mut part) = part else {
            let place = p.path.display().to_string();
            r.unread(table, place, "The profile could not be read.");
            continue;
        };
        rows.append(&mut part.rows[3]);
        for (_, source, why) in part.unread {
            r.unread(table, source, why);
        }
        for (_, text) in part.notes {
            r.note(table, text);
        }
    }
    rows
}

pub fn browsers(_: &str) -> Result<Value> {
    let mut r = Reading::new("browsers");
    let mut all = Vec::new();
    for user in homes(&mut r, "visits") {
        let (found, failed) = profiles::browsers(&user);
        all.extend(found);
        for (source, why) in failed {
            r.unread("visits", source, why);
        }
    }
    collect(&mut r, &all);
    for (table, text) in NOTES {
        r.note(table, text);
    }
    r.note(
        "visits",
        "Profiles are looked for in the usual folders of each account. A portable browser elsewhere is not found.",
    );
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::sample::dir;
    use crate::web::columns::tests::{CANARIES, cookies_db, logins_db, logins_json, moz_db};
    use crate::web::firefox::tests::places_db;
    use crate::web::profile::tests::{VISITS, folder};
    use crate::web::sources::tests::{short_db, top_db};
    use std::path::PathBuf;

    fn profile(path: PathBuf, firefox: bool) -> Profile {
        Profile {
            user: "anna".into(),
            browser: if firefox { "Firefox" } else { "Chrome" },
            name: "Default".into(),
            path,
            firefox,
        }
    }

    #[test]
    fn every_table_is_filled_and_no_secret_leaves_the_parser() {
        let d = dir("live-browsers");
        let c = folder(&d, "chrome");
        let f = folder(&d, "firefox");
        folder(&d, "chrome/Network");
        let put = |p: PathBuf, b: Vec<u8>| std::fs::write(p, b).unwrap();
        put(c.join("Network").join("Cookies"), cookies_db().bytes());
        put(c.join("Login Data"), logins_db().bytes());
        put(
            c.join("Shortcuts"),
            short_db(2, 13_380_000_000_000_000).bytes(),
        );
        put(c.join("Top Sites"), top_db(5).bytes());
        let mut history = crate::web::downloads::tests::profile();
        history.table("visits", VISITS, vec![]);
        put(c.join("History"), history.bytes());
        put(f.join("places.sqlite"), places_db(80).bytes());
        put(f.join("cookies.sqlite"), moz_db().bytes());
        put(f.join("logins.json"), logins_json().into_bytes());
        put(f.join("sessionstore.jsonlz4"), vec![1, 2, 3]);
        let mut r = Reading::new("browsers");
        collect(&mut r, &[profile(c, false), profile(f, true)]);
        let v = r.finish().unwrap();
        let text = v.to_string();
        assert!(CANARIES.iter().all(|c| !text.contains(c)));
        assert!(!text.contains(MASK), "{text}");
        assert_eq!(v["unread"], json!([]), "{:#}", v["unread"]);
        for (t, _) in TABLES {
            let rows = v["tables"][t].as_array().unwrap();
            assert!(!rows.is_empty(), "{t}");
            assert!(rows.iter().all(|r| r["user"] == "anna"));
        }
        let top = v["tables"]["top_sites"].as_array().unwrap();
        assert_eq!(
            top[0]["url"],
            "https://portal.lab.example/?token=[withheld]"
        );
        assert_eq!(top[0]["rank"], 1);
        assert_eq!(top[2]["rank"], Value::Null);
        assert_eq!(v["tables"]["logins"][0]["user_name"], "Present");
        assert_eq!(v["tables"]["session_files"][0]["size"], 3);
    }

    #[test]
    fn a_broken_file_does_not_stop_the_others() {
        let d = dir("live-browsers-broken");
        let c = folder(&d, "chrome");
        std::fs::write(c.join("History"), "broken").unwrap();
        std::fs::write(c.join("Login Data"), logins_db().bytes()).unwrap();
        let mut r = Reading::new("browsers");
        collect(&mut r, &[profile(c, false)]);
        let v = r.finish().unwrap();
        assert!(!v["tables"]["logins"].as_array().unwrap().is_empty());
        assert_eq!(v["tables"]["visits"], json!([]));
        let why = v["unread"][0]["error"].as_str().unwrap();
        assert_eq!(why, "The file is damaged or is not a SQLite database.");
        let v = browsers("").unwrap();
        assert_eq!(v["tables"]["cookies"], json!([]));
        #[cfg(not(windows))]
        assert_eq!(v["unread"].as_array().unwrap().len(), 1);
    }
}
