//! Jump Lists: recent and pinned items of each program, per user.
use super::lnk::{describe, target, utc};
use super::{Details, Found, anomalies, gather, recent, refused, words};
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::jumplist::appids::Map;
use crate::jumplist::destlist::{self, DestList, Entry};
use crate::jumplist::kind::app_id;
use crate::jumplist::links::{self, Links, Record};
use crate::live::file;
use crate::live::page::{Tab, tab};
use crate::live::reading::Reading;
use crate::pshist::redact::{self, RedactSet};
use serde_json::{Value, json};
use std::path::PathBuf;

/// Windows keeps these files far below one megabyte.
const MAX_FILE: u64 = 16 << 20;
const WITHHELD: &str = "Withheld: may contain a password";

pub const TABS: &[Tab] = &[tab(Spec {
    id: "jumplists",
    title: "Jump Lists",
    rows: "/tables/jumplists",
    key: &["/source", "/index"],
    fields: &[
        spec::utc("Last Modified", "/last_modified"),
        spec::text("Application", 140, "/application"),
        spec::text("App ID", 136, "/app_id"),
        spec::text("Path", 270, "/path"),
        spec::text("Computer", 88, "/computer"),
        spec::text("Pinned", 78, "/pinned"),
        spec::number("Count", 78, "/count"),
        spec::text("LNK Record", 100, "/lnk_record"),
        spec::text("User", 120, "/user").hidden(),
        spec::text("Category", 120, "/category")
            .hidden()
            .or(Missing::NotApplicable),
        spec::number("Entry Number", 110, "/entry_number").hidden(),
        spec::number("Pin Position", 100, "/pin_position").hidden(),
        spec::text("LNK State", 110, "/lnk_state").hidden(),
        spec::text("Path Check", 200, "/path_check").hidden(),
        spec::text("File", 420, "/source").hidden(),
        spec::text("Parsing Error", 260, "/error").hidden(),
        spec::hash("File SHA-256", "/sha256"),
    ],
    sort: Some("-Last Modified"),
})];

fn category(l: &Links, r: &Record) -> Value {
    let c = r.category.and_then(|i| l.categories.get(i as usize));
    match c.map(|c| (c.kind, &c.name)) {
        None => Value::Null,
        Some(("custom", Some(name))) => json!(name),
        Some(("tasks", _)) => "Tasks".into(),
        Some((kind, _)) => words(kind).into(),
    }
}

struct Lists {
    names: Map,
    set: RedactSet,
    rows: Vec<Value>,
}

impl Lists {
    /// The map has several programs for some identifiers: all are named.
    fn application(&self, id: Option<&str>) -> Value {
        let mut names: Vec<&str> = Vec::new();
        for n in id.iter().flat_map(|id| self.names.lookup(id)) {
            if !names.contains(&n.name.as_str()) {
                names.push(&n.name);
            }
        }
        match names[..] {
            [] => "Not identified".into(),
            _ => names.join(" or ").into(),
        }
    }

    fn safe(&self, path: &str) -> Value {
        match self.set.hit(path) {
            Some(_) => WITHHELD.into(),
            None => path.into(),
        }
    }

    fn add(&mut self, f: &Found, l: &Links, d: Option<&DestList>) {
        let id = app_id(&f.entry.file_name().to_string_lossy());
        let whole = anomalies(l.findings.iter().map(|x| (x.kind, x.code)));
        for r in &l.records {
            let entry = r.destlist_index.and_then(|i| d?.entries.get(i as usize));
            let mut row = self.row(l, r, entry, d.map(|d| d.state));
            row["source"] = f.path().into();
            row["user"] = json!(f.user);
            row["app_id"] = json!(id);
            row["application"] = self.application(id.as_deref());
            row["sha256"] = json!(l.sha256);
            if row["error"].is_null() {
                row["error"] = whole.clone();
            }
            self.rows.push(row);
        }
        if l.records.is_empty() && l.state != "empty" && l.state != "complete" {
            let why = whole.as_str().unwrap_or("damaged or unknown format");
            self.damaged(f, Some(&l.sha256), why);
        }
    }

    fn row(&self, l: &Links, r: &Record, e: Option<&Entry>, list: Option<&str>) -> Value {
        let lnk = r.lnk.as_ref();
        let stream = r.location.as_ref().and_then(|x| x.stream_name.as_deref());
        // Without its entry a shortcut has no time, count or pin. A damaged
        // list may have held them.
        let none = match list {
            Some("complete" | "inconsistent" | "empty") | None => {
                json!({"state": "not_applicable"})
            }
            Some(state) => json!({"state": words(state)}),
        };
        let of = |get: &dyn Fn(&Entry) -> Value| e.map_or_else(|| none.clone(), get);
        let path = match (e, lnk.and_then(target)) {
            (Some(e), _) => self.safe(&e.path),
            (None, Some(path)) => self.safe(path),
            (None, None) if r.lnk_state == "complete" => Value::Null,
            _ => json!({"state": words(r.lnk_state)}),
        };
        let mut d = Details::default();
        if let Some(e) = e {
            let number = format!("{} (0x{:x})", e.entry_number, e.entry_number);
            d.add("Entry", number);
            d.add("Tracker MAC Address", json!(e.droid_file.node));
            let time = e.droid_file.time.as_ref();
            d.add("Object ID Created", time.map(|t| t.utc.clone()));
        }
        d.add("LNK Stream", stream);
        if let Some(i) = lnk {
            if e.is_some() {
                d.add("LNK Target", target(i).map(|t| self.safe(t)));
            }
            d.add("LNK Target Modified", i.target.write.utc.clone());
            let size = i.target.file_size;
            d.add("LNK Target Size", (size > 0).then(|| format!("{size} B")));
            describe(&mut d, i, &self.set);
        }
        json!({
            "index": r.index,
            "last_modified": of(&|e| utc(&e.last_modified)),
            "path": path,
            "computer": of(&|e| json!(e.hostname)),
            "pinned": of(&|e| match e.pin.state {
                "pinned" => "Yes".into(),
                "unpinned" => "No".into(),
                state => json!({"state": state}),
            }),
            "count": of(&|e| match e.interaction_count.value {
                Some(n) => n.into(),
                None => json!({"state": "not_applicable"}),
            }),
            "lnk_record": match r.pairing {
                "destlist_and_stream" => "Paired",
                "entry_without_stream" => "No LNK",
                "stream_without_entry" => "LNK only",
                _ => "Custom",
            },
            "category": category(l, r),
            "entry_number": of(&|e| e.entry_number.into()),
            "pin_position": of(&|e| json!(e.pin.position)),
            "lnk_state": match r.lnk_state {
                "complete" => "Complete",
                "incomplete" => "Read in part",
                "not_lnk" => "Not a shortcut",
                "stream_broken" => "Damaged stream",
                _ => "Missing",
            },
            "path_check": match r.path_check {
                Some("agree") => "Same path in both records".into(),
                Some("case_only") => "Letter case differs".into(),
                Some("differ") => "Paths differ".into(),
                Some(_) => "No path in the LNK".into(),
                None => json!({"state": "not_applicable"}),
            },
            "error": anomalies(r.findings.iter().map(|x| (x.kind, x.code))),
            "details": d.0,
        })
    }

    fn damaged(&mut self, f: &Found, sha256: Option<&str>, why: &str) {
        let id = app_id(&f.entry.file_name().to_string_lossy());
        let mut row = json!({
            "source": f.path(),
            "user": f.user,
            "app_id": id,
            "application": self.application(id.as_deref()),
            "error": why,
            "sha256": sha256,
            "details": [{"name": "Parsing error", "value": why}],
        });
        for key in [
            "last_modified",
            "path",
            "computer",
            "pinned",
            "count",
            "lnk_record",
            "category",
            "entry_number",
            "pin_position",
            "lnk_state",
        ] {
            row[key] = json!({"state": why});
        }
        row["path_check"] = json!({"state": "not_checked"});
        self.rows.push(row);
    }
}

fn collect(r: &mut Reading, found: Vec<Found>, lists: &mut Lists) {
    for f in found {
        let bytes = match file::read(&f.entry.path(), MAX_FILE) {
            Ok(bytes) => bytes,
            Err(why) => {
                lists.damaged(&f, None, &why);
                r.unread("jumplists", f.path(), why);
                continue;
            }
        };
        let sha256 = crate::hash(&bytes);
        let name = f.entry.file_name().to_string_lossy().into_owned();
        match links::from_bytes(&bytes, &name, f.path(), sha256.clone()) {
            Ok(l) => {
                let list = (l.kind == "automatic")
                    .then(|| destlist::from_bytes(&bytes, &name, f.path(), sha256).ok());
                lists.add(&f, &l, list.flatten().as_ref());
            }
            Err(e) => lists.damaged(&f, Some(&sha256), &refused(&e)),
        }
    }
}

fn found(r: &mut Reading) -> Vec<Found> {
    let mut places = Vec::new();
    for u in &file::users(r, "jumplists") {
        places.push(recent(u, "Automatic", &["AutomaticDestinations"]));
        places.push(recent(u, "Custom", &["CustomDestinations"]));
    }
    let extensions = ["automaticDestinations-ms", "customDestinations-ms"];
    gather(r, "jumplists", places, &extensions)
}

/// The files that this category reads.
pub fn files(r: &mut Reading) -> Vec<PathBuf> {
    found(r).iter().map(|f| f.entry.path()).collect()
}

pub fn read(_: &str) -> Result<Value> {
    let mut lists = Lists {
        names: Map::builtin()?,
        set: redact::load(None)?,
        rows: Vec::new(),
    };
    let mut r = Reading::new("jumplists");
    let found = found(&mut r);
    collect(&mut r, found, &mut lists);
    r.table("jumplists", lists.rows);
    r.note(
        "jumplists",
        "An App ID is a hash of the program's path or name. The names come from a built-in list, the program does not guess the others.",
    );
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::super::Place;
    use super::super::tests::Dir;
    use super::*;
    use crate::jumplist::cfb::build::{Stream, file as container};
    use crate::jumplist::destlist::build::{E, stream};
    use crate::jumplist::links::build::{Cat, custom, lnk};

    const T: u64 = 134_421_480_000_000_000;

    fn run(d: &Dir) -> Value {
        let mut r = Reading::new("jumplists");
        let place = |path| Place {
            user: "labtest".into(),
            name: "Automatic",
            path,
        };
        let places = vec![place(d.0.clone()), place(d.0.join("none"))];
        let found = gather(
            &mut r,
            "jumplists",
            places,
            &["automaticDestinations-ms", "customDestinations-ms"],
        );
        let mut lists = Lists {
            names: Map::builtin().unwrap(),
            set: redact::load(None).unwrap(),
            rows: Vec::new(),
        };
        collect(&mut r, found, &mut lists);
        r.table("jumplists", lists.rows);
        r.finish().unwrap()
    }

    fn e<'a>(number: u32, pin: i32, path: &'a str) -> E<'a> {
        E {
            number,
            time: T,
            pin,
            count: 3,
            host: b"lab-ws03",
            path,
        }
    }

    #[test]
    fn entries_are_joined_with_their_shortcuts() {
        let d = Dir::new("jumplists");
        let put = |name: &str, data: &[u8]| std::fs::write(d.0.join(name), data).unwrap();
        let list = stream(4, &[e(0x25, 0, r"G:\a.txt"), e(2, -1, r"G:\b.txt")], None);
        let of = |name, data| Stream { name, data };
        let auto = container(
            3,
            &[
                of("DestList", list),
                of("25", lnk(r"G:\a.txt")),
                of("7", lnk(r"C:\c.txt")),
            ],
        );
        put("5f7b5f1e01b83767.automaticDestinations-ms", &auto);
        let tasks = custom(&[
            Cat::Tasks(vec![lnk(r"C:\t.exe")]),
            Cat::Custom("Recently closed", vec![lnk(r"C:\r.exe")]),
        ]);
        put("0000000000000001.customDestinations-ms", &tasks);
        put("0000000000000002.customDestinations-ms", b"bad");
        put("desktop.ini", b"x");
        let v = run(&d);
        assert_eq!(v["state"], "ok");
        let rows = v["tables"]["jumplists"].as_array().unwrap();
        assert_eq!(rows.len(), 6, "{v}");
        assert_eq!(rows[0]["application"], "Not identified");
        assert_eq!(rows[0]["category"], "Tasks");
        assert_eq!(rows[0]["path"], r"C:\t.exe");
        assert_eq!(rows[0]["last_modified"]["state"], "not_applicable");
        assert_eq!(rows[1]["category"], "Recently closed");
        assert!(rows[2]["error"].as_str().unwrap().starts_with("damaged"));
        assert_eq!(rows[3]["application"], "Quick Access");
        assert_eq!(rows[3]["lnk_record"], "Paired");
        assert_eq!(rows[3]["path_check"], "Same path in both records");
        assert_eq!(rows[3]["pinned"], "Yes");
        assert_eq!(rows[3]["count"], 3);
        assert_eq!(rows[3]["computer"], "lab-ws03");
        assert_eq!(rows[4]["lnk_record"], "No LNK");
        assert_eq!(rows[4]["pinned"], "No");
        assert_eq!(rows[5]["lnk_record"], "LNK only");
        assert_eq!(rows[5]["path"], r"C:\c.txt");
        assert!(v.to_string().is_ascii(), "{v}");
    }

    #[test]
    fn a_damaged_list_is_not_shown_as_not_applicable() {
        let d = Dir::new("jumplists-damaged");
        let list = stream(9, &[e(1, 0, r"G:\a.txt")], None);
        let of = |name, data| Stream { name, data };
        let auto = container(3, &[of("DestList", list), of("1", lnk(r"G:\a.txt"))]);
        let name = "9b9cdc69c1c24e2b.automaticDestinations-ms";
        std::fs::write(d.0.join(name), &auto).unwrap();
        let v = run(&d);
        let row = &v["tables"]["jumplists"][0];
        assert_eq!(row["lnk_record"], "LNK only");
        assert_eq!(row["count"]["state"], "unsupported version");
    }
}
