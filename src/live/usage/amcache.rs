//! `%SystemRoot%\appcompat\Programs\Amcache.hve` with its transaction logs.
use super::{Details, older_than_8_without, refused};
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::hive::{Loaded, amcache, header::Filetime, replay};
use crate::live::file;
use crate::live::page::{Tab, tab};
use crate::live::reading::Reading;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

const MAX_HIVE: u64 = 256 << 20;

pub const TABS: &[Tab] = &[
    tab(Spec {
        id: "amcache-files",
        title: "Files",
        rows: "/tables/files",
        key: &["/offset"],
        fields: &[
            spec::utc("Key Last Write", "/written"),
            spec::text("Name", 150, "/name"),
            spec::text("Path", 300, "/path"),
            spec::text("Publisher", 110, "/publisher"),
            spec::text("Version", 90, "/version"),
            spec::size("Size", 84, "/size"),
            spec::text("File ID (SHA-1)", 154, "/sha1"),
            spec::text("Program ID", 330, "/program_id").hidden(),
            spec::text("File ID Scope", 150, "/scope").hidden(),
            spec::text("Volume", 90, "/volume")
                .or(Missing::NotCollected)
                .hidden(),
            spec::text("Path State", 90, "/path_state").hidden(),
            spec::text("Key", 240, "/key").hidden(),
            spec::text("Layout", 70, "/layout").hidden(),
        ],
        sort: Some("-Key Last Write"),
    }),
    tab(Spec {
        id: "amcache-applications",
        title: "Applications",
        rows: "/tables/applications",
        key: &["/offset"],
        fields: &[
            spec::utc("Key Last Write", "/written"),
            spec::text("Name", 250, "/name"),
            spec::text("Version", 120, "/version"),
            spec::text("Publisher", 180, "/publisher"),
            spec::text("Program ID", 330, "/program_id"),
            spec::text("Program ID From", 120, "/program_id_from").hidden(),
            spec::text("Layout", 70, "/layout").hidden(),
            spec::text("Key", 330, "/key").hidden(),
        ],
        sort: Some("-Key Last Write"),
    }),
    tab(Spec {
        id: "amcache-keys",
        title: "Devices and drivers",
        rows: "/tables/keys",
        key: &["/key"],
        fields: &[
            spec::text("Key", 330, "/key"),
            spec::text("Contents", 230, "/contents"),
            spec::yes("Present", 90, "/present"),
            spec::number("Entries", 90, "/entries"),
            spec::utc("Key Last Write", "/written").or(Missing::NotApplicable),
            spec::number("Key Offset", 100, "/offset")
                .or(Missing::NotApplicable)
                .hidden(),
        ],
        sort: Some("Key"),
    }),
];

fn written(t: Option<&Filetime>) -> Value {
    json!(t.and_then(|t| t.utc.as_ref()))
}

fn field(all: &[amcache::Field], labels: &[&str]) -> Option<String> {
    labels.iter().find_map(|l| {
        let f = all.iter().find(|f| f.label == *l)?;
        f.text.clone().filter(|t| !t.is_empty())
    })
}

fn details(all: &[amcache::Field]) -> Vec<Value> {
    let mut d = Details::default();
    for f in all {
        let value = f.text.clone().or_else(|| f.number.clone());
        let value = value.or_else(|| f.strings.as_ref().map(|s| s.join("; ")));
        let name = if f.label.is_empty() { &f.id } else { f.label };
        d.add(name, value);
    }
    d.0
}

/// The drive letter of a full path.
fn drive(path: &str) -> Option<String> {
    let b = path.as_bytes();
    (b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        .then(|| path[..2].to_ascii_uppercase())
}

fn contents(key: &str) -> &'static str {
    match key {
        "File" => "Files, old layout",
        "Programs" => "Applications, old layout",
        "InventoryApplication" => "Applications",
        "InventoryApplicationFile" => "Application files",
        "InventoryApplicationShortcut" => "Application shortcuts",
        "InventoryDeviceContainer" => "Device containers",
        "InventoryDevicePnp" => "Plug and Play devices",
        "InventoryDriverBinary" => "Driver files",
        "InventoryDriverPackage" => "Driver packages",
        _ => "Other",
    }
}

fn file_row(f: &amcache::FileRecord) -> Value {
    let name = field(&f.fields, &["Name"]).or_else(|| {
        let last = f.path.as_deref()?.rsplit('\\').next()?;
        (!last.is_empty()).then(|| last.to_owned())
    });
    let volume = f.volume.clone();
    json!({
        "written": written(f.last_written.as_ref()),
        "name": name,
        "path": f.path,
        "publisher": field(&f.fields, &["Publisher", "CompanyName"]),
        "version": field(&f.fields, &["Version", "FileVersionNumber", "FileVersionString"]),
        "size": f.size,
        "sha1": f.id.sha1,
        "program_id": f.program_id,
        "scope": match f.id.scope {
            "whole_file" => Some("Whole file"),
            "first_bytes" => Some("First 30 MB of the file"),
            "unknown_size" => Some("Unknown, no file size"),
            _ => None,
        },
        "volume": volume.or_else(|| drive(f.path.as_deref()?)),
        "path_state": match f.path_state {
            "full" => "Full",
            "partial" => "Partial",
            _ => "Missing",
        },
        "key": f.key,
        "layout": f.layout,
        "offset": f.key_offset,
        "details": details(&f.fields),
    })
}

fn app_row(a: &amcache::App) -> Value {
    json!({
        "written": written(a.last_written.as_ref()),
        "name": a.name,
        "version": a.version,
        "publisher": a.publisher,
        "program_id": a.program_id,
        "program_id_from": if a.program_id_from == "key" { "Key name" } else { "Value" },
        "layout": a.layout,
        "key": a.key,
        "offset": a.key_offset,
        "details": details(&a.fields),
    })
}

fn key_rows(l: &amcache::Layout) -> Vec<Value> {
    let known = l.known.iter().map(|k| {
        json!({
            "key": k.name,
            "contents": contents(k.name),
            "present": k.present,
            "entries": k.present.then_some(k.entries),
            "written": written(k.last_written.as_ref()),
            "offset": k.key_offset,
        })
    });
    let others = l.others.iter().map(|k| {
        json!({
            "key": k.name,
            "contents": "Other",
            "present": true,
            "entries": k.entries,
            "written": {"state": "not_collected"},
            "offset": {"state": "not_collected"},
        })
    });
    known.chain(others).collect()
}

/// The hive with its logs. Windows keeps the newest changes only there.
fn current(path: &Path, bytes: Vec<u8>) -> (Vec<u8>, Option<String>) {
    let sha256 = crate::hash(&bytes);
    let loaded = Loaded { bytes, sha256 };
    let mut unread = Vec::new();
    let mut logs: Vec<(PathBuf, Result<Loaded>)> = Vec::new();
    for end in [".LOG1", ".LOG2"] {
        let mut name = path.as_os_str().to_owned();
        name.push(end);
        let log = PathBuf::from(name);
        match file::read(&log, MAX_HIVE) {
            Ok(bytes) => {
                let sha256 = crate::hash(&bytes);
                logs.push((log, Ok(Loaded { bytes, sha256 })));
            }
            Err(why) => unread.push(format!("{end}: {why}")),
        }
    }
    match replay::in_memory(&loaded, &logs) {
        Ok(None) => (loaded.bytes, None),
        Ok(Some(bytes)) => {
            let text = "Changes from the transaction logs are included.";
            (bytes, Some(text.into()))
        }
        Err(_) => {
            let mut text = "The file has unsaved changes and its transaction logs \
                            could not be applied. The newest entries may be missing."
                .to_owned();
            if !unread.is_empty() {
                text += &format!(" Not read: {}.", unread.join("; "));
            }
            (loaded.bytes, Some(text))
        }
    }
}

fn collect(r: &mut Reading, path: &Path) {
    let source = path.to_string_lossy().into_owned();
    let Some(bytes) = r.take("files", &source, file::read(path, MAX_HIVE)) else {
        return;
    };
    let sha256 = crate::hash(&bytes);
    let (bytes, logs) = current(path, bytes);
    let words = |e| refused(&e);
    let files = amcache::files_bytes(&bytes, &source, &sha256).map_err(words);
    let Some(files) = r.take("files", &source, files) else {
        return;
    };
    if let Some(text) = logs {
        r.note("files", text);
    }
    let cut = |r: &mut Reading, table: &str, total: u64, rows: usize| {
        if total > rows as u64 {
            r.note(table, format!("First {rows} of {total} entries are shown."));
        }
    };
    cut(r, "files", files.total, files.rows.len());
    r.table("files", files.rows.iter().map(file_row).collect());
    let apps = amcache::apps_bytes(&bytes, &source, &sha256).map_err(words);
    if let Some(apps) = r.take("applications", &source, apps) {
        cut(r, "applications", apps.total, apps.rows.len());
        r.table("applications", apps.rows.iter().map(app_row).collect());
    }
    let layout = amcache::layout_bytes(&bytes, &source, &sha256).map_err(words);
    if let Some(layout) = r.take("keys", &source, layout) {
        if layout.layout == "unknown" {
            let text = "The file has none of the known keys. \
                        Windows 11 26H1 and later may keep the inventory in other files.";
            r.note("files", text);
        }
        r.table("keys", key_rows(&layout));
    }
}

pub fn read(_: &str) -> Result<Value> {
    let mut r = Reading::new("amcache");
    let path = file::system_root().join(r"appcompat\Programs\Amcache.hve");
    if older_than_8_without(&path) {
        r.note(
            "files",
            "Amcache.hve came with Windows 8. This older Windows does not have the file.",
        );
    } else {
        collect(&mut r, &path);
    }
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::super::tests::Dir;
    use super::*;
    use crate::hive::amcache::tests::{new_hive, old_hive};

    fn of(bytes: &[u8]) -> Value {
        let d = Dir::new(&format!("amcache-{}", crate::hash(bytes)));
        let path = d.0.join("Amcache.hve");
        std::fs::write(&path, bytes).unwrap();
        let mut r = Reading::new("amcache");
        collect(&mut r, &path);
        r.finish().unwrap()
    }

    #[test]
    fn both_layouts_give_files_applications_and_keys() {
        let v = of(&new_hive());
        assert_eq!(v["state"], "ok", "{v}");
        let f = &v["tables"]["files"][0];
        assert_eq!((&f["name"], &f["volume"]), (&json!("a.exe"), &json!("C:")));
        assert_eq!(f["path"], r"c:\lab\a.exe");
        assert_eq!(v["tables"]["applications"][0]["key"], "0000app");
        let keys = v["tables"]["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 11);
        let find = |n: &str| keys.iter().find(|k| k["key"] == n).unwrap();
        assert_eq!(find("InventoryApplicationFile")["entries"], 2);
        assert_eq!(find("InventoryDevicePnp")["present"], false);
        assert_eq!(find("DeviceCensus")["contents"], "Other");
        let v = of(&old_hive());
        assert_eq!(v["tables"]["files"][0]["volume"], "{vol}");
    }

    #[test]
    fn a_dirty_hive_without_logs_is_told() {
        let mut hive = new_hive();
        hive[4] = hive[4].wrapping_add(1);
        let sum = crate::hive::header::checksum(&hive[..4096]);
        hive[508..512].copy_from_slice(&sum.to_le_bytes());
        let v = of(&hive);
        assert_eq!(v["tables"]["files"].as_array().unwrap().len(), 2);
        assert!(v.to_string().contains("could not be applied"), "{v}");
    }

    #[test]
    fn a_damaged_file_is_unread() {
        let v = of(b"regf");
        assert_eq!(v["state"], "partial", "{v}");
        assert_eq!(v["notes"], json!([]));
        assert_eq!(v["unread"][0]["error"], "damaged or unknown format");
        assert!(v.to_string().is_ascii());
    }
}
