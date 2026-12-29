//! UI-27. Files: one folder at a time. The scope is its path, empty for the
//! list of drives.
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::file;
use crate::live::page::{Tab, tab};
use crate::live::reading::{Reading, time, windows};
use crate::live::win::{Drive, Entry, drives, folder};
use serde_json::{Value, json};
use std::path::Path;

/// Entries that are sorted before the first rows of them are shown.
const MAX_ENTRIES: usize = 500_000;
const FOLDER: u32 = 0x10;
/// A reparse tag of a link, not of a cloud or compressed file.
const LINK: u32 = 0x2000_0000;

pub const FILES: &[Tab] = &[tab(Spec {
    id: "files",
    title: "Files",
    rows: "/tables/files",
    key: &["/path", "/name"],
    fields: &[
        spec::text("Name", 240, "/name"),
        spec::text("Type", 100, "/type"),
        spec::size("Size", 100, "/size").or(Missing::NotApplicable),
        spec::utc("Modified", "/modified"),
        spec::text("Attributes", 90, "/attributes"),
        spec::text("State", 124, "/state"),
        spec::utc("Created", "/created").hidden(),
        spec::utc("Accessed", "/accessed").hidden(),
        spec::utc("Changed", "/changed").hidden(),
        spec::text("File ID", 170, "/id").hidden(),
        spec::text("Reparse Tag", 110, "/tag").hidden(),
        spec::text("Path", 420, "/path").hidden(),
    ],
    sort: None,
})];

/// The letters of `attrib` and of Explorer.
fn letters(attributes: u32) -> String {
    const ALL: [(u32, char); 14] = [
        (0x1, 'R'),
        (0x2, 'H'),
        (0x4, 'S'),
        (0x10, 'D'),
        (0x20, 'A'),
        (0x100, 'T'),
        (0x200, 'P'),
        (0x400, 'L'),
        (0x800, 'C'),
        (0x1000, 'O'),
        (0x2000, 'I'),
        (0x4000, 'E'),
        (0x8000, 'V'),
        (0x40_0000, 'M'),
    ];
    let set = ALL.iter().filter(|(bit, _)| attributes & bit != 0);
    set.map(|(_, c)| c).collect()
}

/// A path below a folder, in the way of Windows on every system.
fn join(folder: &str, name: &str) -> String {
    if folder.ends_with(['\\', '/']) {
        format!("{folder}{name}")
    } else if folder.contains('\\') {
        format!(r"{folder}\{name}")
    } else {
        Path::new(folder).join(name).to_string_lossy().into_owned()
    }
}

/// The folder above, empty above the root of a drive.
fn parent(folder: &str) -> String {
    let cut = folder.trim_end_matches(['\\', '/']);
    match cut.rfind(['\\', '/']) {
        // "\\server\share" has nothing above that is a folder.
        Some(1) => String::new(),
        Some(at) if cut[..at].ends_with(':') || at == 0 => cut[..=at].into(),
        Some(at) if cut.starts_with(r"\\") && !cut[2..at].contains('\\') => String::new(),
        Some(at) => cut[..at].into(),
        None => String::new(),
    }
}

fn row(place: &str, e: &Entry) -> Value {
    let kind = match e.tag {
        Some(0xa000_0003) => "Mount point",
        Some(0xa000_000c) => "Symbolic link",
        Some(tag) if tag & LINK != 0 => "Link",
        _ if e.attributes & FOLDER != 0 => "Folder",
        _ => "File",
    };
    let link = e.tag.is_some_and(|t| t & LINK != 0);
    json!({
        "name": e.name, "type": kind, "path": join(place, &e.name),
        "size": (e.attributes & FOLDER == 0).then_some(e.size),
        "created": time(e.created), "modified": time(e.modified),
        "accessed": time(e.accessed), "changed": time(e.changed),
        "attributes": letters(e.attributes),
        "state": if link { "Not followed" } else { "Listed" },
        "id": (e.id != 0).then(|| format!("0x{:016x}", e.id)),
        "tag": e.tag.map(|t| format!("0x{t:08x}")),
    })
}

/// The same row from a file system that has no list with all the facts.
fn plain(place: &str, e: &std::fs::DirEntry) -> Value {
    let name = e.file_name().to_string_lossy().into_owned();
    let mut row = json!({
        "path": join(place, &name), "name": name, "type": null, "state": "Listed",
    });
    match e.metadata() {
        Ok(m) => {
            row["type"] = match m.file_type() {
                t if t.is_symlink() => "Symbolic link",
                t if t.is_dir() => "Folder",
                _ => "File",
            }
            .into();
            if m.is_symlink() {
                row["state"] = "Not followed".into();
            }
            let facts = file::facts(&m);
            for key in ["size", "created", "modified", "accessed"] {
                row[key] = facts[key].clone();
            }
        }
        Err(e) => {
            let failed = json!({"state": "failed", "error": e.raw_os_error()});
            row["state"] = failed.clone();
            row["modified"] = failed;
        }
    }
    row
}

/// The words for a drive, by its number in Windows less one.
pub const DRIVES: [&str; 6] = [
    "Drive",
    "Removable disk",
    "Local disk",
    "Network drive",
    "CD drive",
    "RAM disk",
];

fn drive(d: Drive) -> Value {
    let kind = (d.kind as usize).wrapping_sub(1);
    let kind = DRIVES.get(kind).unwrap_or(&DRIVES[0]);
    let (label, state) = match d.volume {
        Ok((label, ..)) => (label, json!("Listed")),
        Err(e) => (String::new(), json!({"state": "failed", "error": e})),
    };
    let name = format!("{}: {label}", d.letter);
    json!({
        "name": name.trim_end(), "type": kind, "path": format!(r"{}:\", d.letter),
        "size": d.space.ok().map(|(total, _)| total), "modified": null,
        "created": null, "accessed": null, "changed": null, "attributes": null,
        "state": state, "id": null, "tag": null,
    })
}

fn sort(rows: &mut [Value]) {
    rows.sort_by_cached_key(|r| {
        let folder =
            r["type"] == "Folder" || r["attributes"].as_str().is_some_and(|a| a.contains('D'));
        let name = r["name"].as_str().unwrap_or_default().to_lowercase();
        (!folder, name)
    });
}

pub fn files(scope: &str) -> Result<Value> {
    let mut r = Reading::new("files");
    let mut rows = Vec::new();
    if scope.is_empty() {
        rows.extend(drives().into_iter().map(drive));
        if rows.is_empty() {
            r.unread("files", "Drives", "no drive letters");
        }
        r.table("files", rows);
        return r.finish();
    }
    // "C:" alone means the current folder of the drive.
    let place = match scope.strip_suffix(':') {
        Some(letter) if letter.len() == 1 => format!(r"{scope}\"),
        _ => scope.to_owned(),
    };
    match folder(Path::new(&place), MAX_ENTRIES) {
        Ok((all, more)) => {
            rows.extend(all.iter().map(|e| row(&place, e)));
            if more {
                r.note(
                    "files",
                    format!("Only the first {MAX_ENTRIES} entries were read."),
                );
            }
        }
        // Access denied is the same in every way of reading.
        Err(5) => r.unread("files", &place, windows(5)),
        Err(_) => {
            let got = std::fs::read_dir(&place).and_then(|all| {
                let all = all.take(MAX_ENTRIES);
                all.map(|e| e.map(|e| plain(&place, &e))).collect()
            });
            let got: std::result::Result<Vec<_>, _> =
                got.map_err(|e| super::super::reading::io(&e));
            rows.extend(r.take("files", &place, got).unwrap_or_default());
        }
    }
    sort(&mut rows);
    let up = json!({
        "name": "..", "type": "Parent folder", "path": parent(&place), "size": null,
        "modified": null, "created": null, "accessed": null, "changed": null,
        "attributes": null, "state": null, "id": null, "tag": null,
    });
    rows.insert(0, up);
    r.table("files", rows);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, attributes: u32, tag: Option<u32>) -> Entry {
        Entry {
            name: name.into(),
            created: 1,
            accessed: 0,
            modified: 133_000_000_000_000_000,
            changed: 3,
            size: 9,
            attributes,
            tag,
            id: 0x5_0000_0000_1234,
        }
    }

    #[test]
    fn folders_stand_before_files_and_links_are_named() {
        let all = [
            entry("a.txt", 0x20, None),
            entry("Zeta", 0x10, None),
            entry("cloud.doc", 0x40_0420, Some(0x9000_001a)),
            entry("Old", 0x410, Some(0xa000_0003)),
        ];
        let mut rows: Vec<_> = all.iter().map(|e| row(r"C:\Lab", e)).collect();
        sort(&mut rows);
        let of = |key: &str| {
            rows.iter()
                .map(|r| r[key].as_str().unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(of("name"), ["Old", "Zeta", "a.txt", "cloud.doc"]);
        assert_eq!(of("type"), ["Mount point", "Folder", "File", "File"]);
        assert_eq!(of("state"), ["Not followed", "Listed", "Listed", "Listed"]);
        assert_eq!(of("attributes"), ["DL", "D", "A", "ALM"]);
        assert_eq!(rows[1]["path"], r"C:\Lab\Zeta");
        assert_eq!(rows[1]["size"], Value::Null);
        assert_eq!(rows[2]["id"], "0x0005000000001234");
        assert_eq!(rows[2]["accessed"], Value::Null);
    }

    #[test]
    fn the_way_up_ends_at_the_drives() {
        for (path, up) in [
            (r"C:\Users\Ann", r"C:\Users"),
            (r"C:\Users\", r"C:\"),
            (r"C:\", ""),
            (r"\\server\share\x", r"\\server\share"),
            (r"\\server\share", ""),
            ("/tmp/x", "/tmp"),
            ("/tmp", "/"),
        ] {
            assert_eq!(parent(path), up, "{path}");
        }
        assert_eq!(join(r"C:\", "a"), r"C:\a");
    }

    #[test]
    fn a_folder_is_read_and_a_missing_one_is_named() {
        if cfg!(windows) {
            return;
        }
        let dir = std::env::temp_dir().join(format!("difiro-files-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("Sub")).unwrap();
        std::fs::write(dir.join("a.txt"), "abc").unwrap();
        let report = files(dir.to_str().unwrap()).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let rows = report["tables"]["files"].as_array().unwrap();
        let names: Vec<_> = rows.iter().map(|r| r["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["..", "Sub", "a.txt"]);
        assert_eq!(rows[2]["size"], 3);
        let gone = files(dir.to_str().unwrap()).unwrap();
        assert_eq!(gone["unread"][0]["error"], "not found");
        assert_eq!(files("").unwrap()["state"], "partial");
    }
}
