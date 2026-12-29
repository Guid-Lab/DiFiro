//! Shortcuts in each user's Recent folder and on the desktops.
use super::{Details, Found, Place, anomalies, gather, recent, refused, words};
use crate::Result;
use crate::grid::spec::{self, Spec};
use crate::live::file::{self, User};
use crate::live::page::{Tab, tab};
use crate::live::reading::Reading;
use crate::live::win::{self, Key, Root};
use crate::lnk::MAX_FILE;
use crate::lnk::extradata::{Fields, Tracker};
use crate::lnk::header::{self, Info, LinkFile, Time};
use crate::lnk::idlist::{FatTime, Name, entry_name};
use crate::pshist::redact::{self, RedactSet};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

const FOLDERS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
const HOME: &str = "%USERPROFILE%";
const NETWORK_DRIVE: u32 = 4;

pub const TABS: &[Tab] = &[
    tab(Spec {
        id: "lnk",
        title: "LNK files",
        rows: "/tables/lnk",
        key: &["/source"],
        fields: &[
            spec::utc("Target Modified", "/target_modified"),
            spec::text("Target Path", 316, "/target"),
            spec::size("Size", 78, "/size"),
            spec::text("Drive Type", 82, "/drive_type"),
            spec::text("Serial Number", 100, "/serial"),
            spec::text("Computer", 92, "/computer"),
            spec::text("Paths", 92, "/paths"),
            spec::text("Source File", 134, "/name"),
            spec::text("User", 120, "/user").hidden(),
            spec::text("Folder", 110, "/folder").hidden(),
            spec::utc("Target Created", "/target_created").hidden(),
            spec::utc("Target Accessed", "/target_accessed").hidden(),
            spec::utc("Source Created", "/created").hidden(),
            spec::utc("Source Modified", "/modified").hidden(),
            spec::utc("Source Accessed", "/accessed").hidden(),
            spec::text("Volume Label", 120, "/label").hidden(),
            spec::text("Network Path", 260, "/network").hidden(),
            spec::text("Attributes", 170, "/attributes").hidden(),
            spec::text("Source Path", 420, "/source").hidden(),
            spec::text("Parsing Error", 260, "/error").hidden(),
            spec::hash("Source SHA-256", "/sha256"),
        ],
        sort: Some("-Target Modified"),
    }),
    tab(Spec {
        id: "lnk-times",
        title: "Times",
        rows: "/tables/times",
        key: &["/source", "/index"],
        fields: &[
            spec::text("Source File", 240, "/name"),
            spec::text("Time Source", 220, "/time_source"),
            spec::utc("Created", "/created"),
            spec::utc("Modified", "/modified"),
            spec::utc("Accessed", "/accessed"),
            spec::text("Source Path", 420, "/source").hidden(),
        ],
        sort: None,
    }),
    tab(Spec {
        id: "lnk-paths",
        title: "Paths",
        rows: "/tables/paths",
        key: &["/source", "/index"],
        fields: &[
            spec::text("Source File", 240, "/name"),
            spec::text("Stored In", 160, "/stored_in"),
            spec::text("Path", 560, "/path"),
            spec::text("Source Path", 420, "/source").hidden(),
        ],
        sort: None,
    }),
];

pub(super) fn utc(t: &Time) -> Value {
    match t.state {
        "set" => json!(t.utc),
        "absent" => Value::Null,
        state => json!({"state": state}),
    }
}

pub(super) fn fat(t: Option<&FatTime>) -> Value {
    match t {
        Some(t) if t.state == "set" => json!(t.utc),
        Some(t) if t.state != "absent" => json!({"state": t.state}),
        _ => Value::Null,
    }
}

/// Bytes of an older code page stay unread: which page is not known.
fn name(n: Option<&Name>) -> Value {
    match n {
        None => Value::Null,
        Some(Name { text: Some(t), .. }) => json!(t),
        Some(_) => json!({"state": "unknown code page"}),
    }
}

fn tracker(i: &Info) -> Option<&Tracker> {
    let blocks = &i.extra_data.as_ref()?.blocks;
    blocks.iter().find_map(|b| match &b.fields {
        Some(Fields::Tracker(t)) => Some(&**t),
        _ => None,
    })
}

pub(super) fn target(i: &Info) -> Option<&str> {
    let all = &i.target_paths.variants;
    let of = |kind: &str| all.iter().find(|v| v.kind == kind);
    let one = of("local")
        .or_else(|| of("network"))
        .or_else(|| of("unexpanded"));
    one.map(|v| v.path.as_str())
}

fn drive_type(i: &Info) -> Option<&'static str> {
    let l = i.link_info.as_ref()?;
    let Some(v) = &l.volume else {
        return l.network.as_ref().map(|_| "Network");
    };
    Some(match v.drive_type? {
        "DRIVE_NO_ROOT_DIR" => "No root",
        "DRIVE_REMOVABLE" => "Removable",
        "DRIVE_FIXED" => "Fixed",
        "DRIVE_REMOTE" => "Network",
        "DRIVE_CDROM" => "CD-ROM",
        "DRIVE_RAMDISK" => "RAM disk",
        _ => "Unknown",
    })
}

fn verdict(i: &Info) -> Value {
    match i.target_paths.verdict {
        "agree" => "Consistent".into(),
        "case_only" => "Case differs".into(),
        "conflict" => "Different".into(),
        _ if i.target_paths.variants.is_empty() => Value::Null,
        _ => json!({"state": "not_checked"}),
    }
}

/// "TrackerDataBlock" as "Tracker".
fn block(name: &str) -> String {
    let name = name.strip_suffix("DataBlock").unwrap_or(name);
    let mut out = String::new();
    let mut small = false;
    for c in name.chars() {
        if small && c.is_ascii_uppercase() {
            out.push(' ');
        }
        small = c.is_ascii_lowercase();
        out.push(c);
    }
    out
}

/// What a shortcut holds beyond the columns.
pub(super) fn describe(d: &mut Details, i: &Info, set: &RedactSet) {
    for s in i.string_data.iter().flat_map(|s| &s.items) {
        let title = match s.field {
            "NAME_STRING" => "Description",
            "RELATIVE_PATH" => "Relative Path",
            "WORKING_DIR" => "Working Directory",
            "COMMAND_LINE_ARGUMENTS" => "Arguments",
            _ => "Icon Location",
        };
        let text = match s.text.as_deref() {
            None => "Not readable, unknown code page",
            Some(t) if set.hit(t).is_some() => "Withheld: may contain a password",
            Some(t) => t,
        };
        d.add(title, text);
    }
    let h = &i.header;
    let window = match h.show_command.effective {
        "SW_SHOWMAXIMIZED" => "Maximized",
        "SW_SHOWMINNOACTIVE" => "Minimized",
        _ => "Normal",
    };
    d.add("Window", window);
    let mut keys = h.hotkey.modifiers.clone();
    if let Some(key) = &h.hotkey.key {
        keys.push(key);
        d.add("Hot Key", keys.join("+"));
    }
    if h.link_flags.iter().any(|f| f.name == "RunAsUser") {
        d.add("Run As", "Administrator");
    }
    let last = i.target_id_list.iter().flat_map(|l| &l.items).next_back();
    if let Some(e) = last.and_then(|l| l.extensions.iter().find(|e| e.mft_entry.is_some())) {
        let sequence = e.mft_sequence.map(|s| format!(", sequence {s}"));
        let entry = e.mft_entry.unwrap_or_default();
        let text = format!("{entry}{}", sequence.unwrap_or_default());
        d.add("Target MFT Entry", text);
    }
    if let Some(t) = tracker(i) {
        d.add("Tracker Volume ID", &*t.droid_volume.guid);
        d.add("Tracker Object ID", &*t.droid_file.guid);
        if t.birth_volume.guid != t.droid_volume.guid || t.birth_file.guid != t.droid_file.guid {
            d.add("Tracker Birth Volume ID", &*t.birth_volume.guid);
            d.add("Tracker Birth Object ID", &*t.birth_file.guid);
        }
        d.add("Tracker MAC Address", t.droid_file.node.clone());
    }
    let blocks = i.extra_data.iter().flat_map(|e| &e.blocks);
    let blocks: Vec<_> = blocks
        .map(|b| b.name.map_or_else(|| b.signature.clone(), block))
        .collect();
    d.add("Extra Blocks", blocks.join(", "));
}

fn parsing(i: &Info) -> Value {
    let mut all: Vec<_> = i.findings.iter().collect();
    all.extend(i.target_id_list.iter().flat_map(|l| &l.findings));
    all.extend(i.link_info.iter().flat_map(|l| &l.findings));
    all.extend(i.string_data.iter().flat_map(|l| &l.findings));
    all.extend(i.extra_data.iter().flat_map(|l| &l.findings));
    let found = anomalies(all.iter().map(|f| (f.kind, f.code)));
    match (&found, i.state) {
        (Value::Null, "complete") => Value::Null,
        (Value::Null, state) => format!("Read in part: {}", words(state)).into(),
        _ => found,
    }
}

#[derive(Default)]
struct Tables {
    main: Vec<Value>,
    times: Vec<Value>,
    paths: Vec<Value>,
}

impl Tables {
    fn add(&mut self, f: &Found, i: &Info, facts: &Value, set: &RedactSet) {
        let source = f.path();
        let file_name = f.entry.file_name().to_string_lossy().into_owned();
        let t = &i.target;
        let info = i.link_info.as_ref();
        let volume = info.and_then(|l| l.volume.as_ref());
        let error = parsing(i);
        let mut d = Details::default();
        describe(&mut d, i, set);
        d.add("Parsing", error.clone());
        let path = match target(i) {
            None if i.state != "complete" => json!({"state": "incomplete"}),
            path => json!(path),
        };
        self.main.push(json!({
            "source": source,
            "name": file_name,
            "user": f.user,
            "folder": f.folder,
            "target_created": utc(&t.creation),
            "target_modified": utc(&t.write),
            "target_accessed": utc(&t.access),
            "target": path,
            "size": if t.attributes.contains(&"DIRECTORY") {
                json!({"state": "not_applicable"})
            } else {
                json!(t.file_size)
            },
            "attributes": t.attributes.join(", "),
            "drive_type": drive_type(i),
            "serial": volume.map(|v| &v.serial),
            "label": name(volume.and_then(|v| v.label.as_ref())),
            "network": info.and_then(|l| l.network_path.as_ref()),
            "computer": name(tracker(i).map(|t| &t.machine_id)),
            "paths": verdict(i),
            "created": facts["created"],
            "modified": facts["modified"],
            "accessed": facts["accessed"],
            "error": error,
            "sha256": i.sha256,
            "details": d.0,
        }));
        self.times(&source, &file_name, i, facts);
        let relative = i.string_data.iter().flat_map(|s| &s.items);
        let relative = relative
            .filter(|s| s.field == "RELATIVE_PATH")
            .filter_map(|s| Some(("Relative path", s.text.as_deref()?)));
        let all = i.target_paths.variants.iter().map(|v| {
            let stored = match (v.source, v.kind) {
                ("LinkTargetIDList", _) => "Item list",
                ("LinkInfo", "network") => "Link info, network",
                ("LinkInfo", _) => "Link info",
                _ => "Environment block",
            };
            (stored, v.path.as_str())
        });
        for (index, (stored, path)) in all.chain(relative).enumerate() {
            self.paths.push(json!({
                "source": source,
                "name": file_name,
                "index": index,
                "stored_in": stored,
                "path": path,
            }));
        }
    }

    fn times(&mut self, source: &str, name: &str, i: &Info, facts: &Value) {
        let mut rows: Vec<(String, [Value; 3])> = vec![(
            "Target, link header".into(),
            [
                utc(&i.target.creation),
                utc(&i.target.write),
                utc(&i.target.access),
            ],
        )];
        let items = i.target_id_list.iter().flat_map(|l| &l.items);
        let items: Vec<_> = items.filter(|x| x.kind == "file_entry").collect();
        for (n, item) in items.iter().enumerate() {
            let from = match entry_name(item) {
                _ if n + 1 == items.len() => "Target, item list".into(),
                Some(name) => format!("Folder {name}, item list"),
                None => "Folder, item list".into(),
            };
            let of = |get: fn(&crate::lnk::idlist::Extension) -> Option<&FatTime>| {
                fat(item.extensions.iter().find_map(get))
            };
            let created = of(|e| e.created.as_ref());
            let accessed = of(|e| e.accessed.as_ref());
            rows.push((from, [created, fat(item.modified.as_ref()), accessed]));
        }
        let own = ["created", "modified", "accessed"].map(|k| facts[k].clone());
        rows.push(("Link file".into(), own));
        if let Some(t) = tracker(i).and_then(|t| t.droid_file.time.as_ref()) {
            let none = json!({"state": "not_applicable"});
            rows.push(("Object ID".into(), [utc(t), none.clone(), none]));
        }
        for (index, (from, [created, modified, accessed])) in rows.into_iter().enumerate() {
            self.times.push(json!({
                "source": source,
                "name": name,
                "index": index,
                "time_source": from,
                "created": created,
                "modified": modified,
                "accessed": accessed,
            }));
        }
    }

    fn damaged(&mut self, f: &Found, sha256: Option<&str>, why: &str, facts: &Value) {
        let failed = json!({"state": why});
        self.main.push(json!({
            "source": f.path(),
            "name": f.entry.file_name().to_string_lossy(),
            "user": f.user,
            "folder": f.folder,
            "target_created": failed,
            "target_modified": failed,
            "target_accessed": failed,
            "target": failed,
            "size": failed,
            "attributes": failed,
            "drive_type": failed,
            "serial": failed,
            "label": failed,
            "network": failed,
            "computer": failed,
            "paths": {"state": "not_checked"},
            "created": facts["created"],
            "modified": facts["modified"],
            "accessed": facts["accessed"],
            "error": why,
            "sha256": sha256,
            "details": [{"name": "Parsing error", "value": why}],
        }));
    }
}

/// The Desktop as set for the user. None when it is not on this computer.
fn placed(set: &str, home: &Path, network: impl Fn(char) -> bool) -> Option<PathBuf> {
    let own = set.get(..HOME.len());
    if own.is_some_and(|s| s.eq_ignore_ascii_case(HOME)) {
        let mut path = home.to_owned();
        path.extend(set[HOME.len()..].split('\\').filter(|p| !p.is_empty()));
        return Some(path);
    }
    let letter = set.chars().next().filter(char::is_ascii_alphabetic)?;
    let local = set[1..].starts_with(r":\") && !set.contains('%');
    (local && !network(letter.to_ascii_uppercase())).then(|| set.into())
}

fn desktop(r: &mut Reading, user: &User) -> Option<Place> {
    let place = |path| Place {
        user: user.name.clone(),
        name: "Desktop",
        path,
    };
    let key = Key::open(Root::Users, &format!(r"{}\{FOLDERS}", user.sid));
    let Some(set) = key.ok().and_then(|k| win::text(&k, "Desktop")) else {
        return Some(place(user.path.join("Desktop")));
    };
    let network = |letter| {
        let mut all = win::drives().into_iter();
        all.any(|d| d.letter == letter && d.kind == NETWORK_DRIVE)
    };
    let path = placed(&set, &user.path, network);
    if path.is_none() {
        let text = format!(
            "The Desktop of {} is not on a local drive and was not read.",
            user.name
        );
        r.note("lnk", text);
    }
    path.map(place)
}

fn collect(r: &mut Reading, places: Vec<Place>, set: &RedactSet) {
    let mut t = Tables::default();
    for f in gather(r, "lnk", places, &["lnk"]) {
        // The times are taken before the file is opened.
        let meta = f.entry.metadata().ok();
        let facts = meta.as_ref().map_or(Value::Null, file::facts);
        let bytes = match file::read(&f.entry.path(), MAX_FILE) {
            Ok(bytes) => bytes,
            Err(why) => {
                t.damaged(&f, None, &why, &facts);
                r.unread("lnk", f.path(), why);
                continue;
            }
        };
        let sha256 = crate::hash(&bytes);
        match header::parse(&bytes, f.path(), sha256.clone(), LinkFile::unknown()) {
            Ok(i) => t.add(&f, &i, &facts, set),
            Err(e) => t.damaged(&f, Some(&sha256), &refused(&e), &facts),
        }
    }
    for (table, rows) in [("lnk", t.main), ("times", t.times), ("paths", t.paths)] {
        r.table(table, rows);
    }
}

fn places(r: &mut Reading) -> Vec<Place> {
    let users = file::users(r, "lnk");
    let mut places = Vec::new();
    for u in &users {
        places.push(recent(u, "Recent", &[]));
        places.extend(desktop(r, u));
    }
    if let Some(public) = std::env::var_os("PUBLIC") {
        places.push(Place {
            user: "Public".into(),
            name: "Public Desktop",
            path: Path::new(&public).join("Desktop"),
        });
    }
    places
}

/// The files that this category reads.
pub fn files(r: &mut Reading) -> Vec<PathBuf> {
    let places = places(r);
    let found = gather(r, "lnk", places, &["lnk"]);
    found.iter().map(|f| f.entry.path()).collect()
}

pub fn read(_: &str) -> Result<Value> {
    let set = redact::load(None)?;
    let mut r = Reading::new("lnk");
    let places = places(&mut r);
    collect(&mut r, places, &set);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::super::tests::Dir;
    use super::*;
    use crate::jumplist::links::build;

    fn place(user: &str, path: PathBuf) -> Place {
        Place {
            user: user.into(),
            name: "Recent",
            path,
        }
    }

    fn run(places: Vec<Place>) -> Value {
        let mut r = Reading::new("lnk");
        collect(&mut r, places, &redact::load(None).unwrap());
        r.finish().unwrap()
    }

    #[test]
    fn shortcuts_give_their_target_times_and_paths() {
        let d = Dir::new("lnk");
        let put = |name: &str, data: &[u8]| std::fs::write(d.0.join(name), data).unwrap();
        put("a.lnk", &crate::lnk::idlist::tests::sample());
        put("b.LNK", &build::lnk(r"D:\x.txt"));
        put("bad.lnk", b"L");
        put("desktop.ini", b"x");
        let v = run(vec![place("labtest", d.0.clone())]);
        assert_eq!(v["state"], "ok");
        let rows = v["tables"]["lnk"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["target"], r"C:\test\a.txt");
        assert_eq!(rows[0]["target_modified"], "2008-09-12T20:27:17.1010000Z");
        assert_eq!(rows[0]["paths"], "Consistent");
        assert_eq!(rows[0]["drive_type"], "Fixed");
        assert_eq!(rows[0]["computer"], "chris-xps");
        assert_eq!(rows[1]["target"], r"D:\x.txt");
        assert_eq!(rows[1]["target_modified"], Value::Null);
        assert_eq!(rows[1]["paths"]["state"], "not_checked");
        assert_eq!(rows[1]["serial"], "1234-ABCD");
        let why = rows[2]["error"].as_str().unwrap();
        assert!(why.starts_with("damaged or unknown format"), "{why}");
        let times = v["tables"]["times"].as_array().unwrap().iter();
        let from = times.map(|t| t["time_source"].as_str().unwrap());
        assert_eq!(
            from.collect::<Vec<_>>(),
            [
                "Target, link header",
                "Folder test, item list",
                "Target, item list",
                "Link file",
                "Object ID",
                "Target, link header",
                "Link file"
            ]
        );
        assert_eq!(v["tables"]["paths"].as_array().unwrap().len(), 4, "{v}");
        assert!(v.to_string().is_ascii(), "{v}");
    }

    #[test]
    fn a_user_that_refuses_is_named_once() {
        let d = Dir::new("lnk-refused");
        let file = d.0.join("file");
        std::fs::write(&file, b"").unwrap();
        let v = run(vec![
            place("a", file.clone()),
            place("a", file),
            place("b", d.0.join("none")),
        ]);
        assert_eq!(v["unread"].as_array().unwrap().len(), 1);
        assert_eq!(v["tables"]["lnk"], json!([]));
    }

    #[test]
    fn a_moved_desktop_is_followed_only_on_this_computer() {
        let at = |set: &str| placed(set, Path::new("/u"), |c| c == 'Z');
        assert_eq!(
            at(r"%userprofile%\OneDrive\Desktop"),
            Some("/u/OneDrive/Desktop".into())
        );
        assert_eq!(at(r"D:\Desk"), Some(r"D:\Desk".into()));
        assert_eq!(at(r"z:\Desk"), None);
        assert_eq!(at(r"\\server\desk"), None);
        assert_eq!(at(r"%OneDrive%\Desktop"), None);
        assert_eq!(at("\u{142}"), None);
    }

    #[test]
    fn a_password_in_the_arguments_is_withheld() {
        let mut args = crate::lnk::strings::tests::string("net use /user:x password=abc123", true);
        args.extend([0; 4]);
        let b = header::tests::header(0x80 | 0x20, &args);
        let i = header::parse(&b, String::new(), String::new(), LinkFile::unknown()).unwrap();
        let mut d = Details::default();
        describe(&mut d, &i, &redact::load(None).unwrap());
        let text = Value::Array(d.0).to_string();
        assert!(text.contains("Withheld"), "{text}");
        assert!(!text.contains("abc123"), "{text}");
    }
}
