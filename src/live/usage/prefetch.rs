//! `%SystemRoot%\Prefetch\*.pf`.
use super::{Details, anomalies, has_extension, refused};
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::page::{Tab, tab};
use crate::live::reading::Reading;
use crate::live::win::{Key, Root, number};
use crate::live::{file, reading::windows};
use crate::prefetch::{MAX_DECOMPRESSED, MAX_FILE, container, info};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::Path;

/// The name inside the file has room for this many characters.
const NAME: usize = 29;
/// Windows keeps at most 1024 files; a folder with more is unusual.
const MAX_FILES: usize = 4096;
const SETTINGS: &str =
    r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters";

pub const TABS: &[Tab] = &[
    tab(Spec {
        id: "prefetch",
        title: "Prefetch",
        rows: "/tables/prefetch",
        key: &["/source"],
        fields: &[
            spec::text("Executable Name", 210, "/executable"),
            spec::number("Run Count", 80, "/run_count"),
            spec::utc("Last Run", "/runs/0"),
            spec::text("Hash", 86, "/hash"),
            spec::size("Size", 76, "/size"),
            spec::number("Version", 78, "/version"),
            spec::text("Source Filename", 220, "/source"),
            spec::text("Note", 130, "/note"),
            spec::text("Path", 420, "/path")
                .or(Missing::NotCollected)
                .hidden(),
            spec::utc("Previous Run 0", "/runs/1").hidden(),
            spec::utc("Previous Run 1", "/runs/2").hidden(),
            spec::utc("Previous Run 2", "/runs/3").hidden(),
            spec::utc("Previous Run 3", "/runs/4").hidden(),
            spec::utc("Previous Run 4", "/runs/5").hidden(),
            spec::utc("Previous Run 5", "/runs/6").hidden(),
            spec::utc("Previous Run 6", "/runs/7").hidden(),
            spec::number("Files Declared", 110, "/files_declared").hidden(),
            spec::text("Volume Serial", 110, "/volume_serial").hidden(),
            spec::utc("Volume Created", "/volume_created").hidden(),
            spec::utc("Source Created", "/created").hidden(),
            spec::utc("Source Modified", "/modified").hidden(),
            spec::text("Parsing Error", 260, "/error").hidden(),
            spec::hash("SHA-256", "/sha256"),
        ],
        sort: Some("-Last Run"),
    }),
    tab(Spec {
        id: "prefetch-files",
        title: "Referenced Files",
        rows: "/tables/files",
        key: &["/source", "/index"],
        fields: &[
            spec::text("Executable Name", 190, "/executable"),
            spec::text("File", 620, "/name"),
            spec::text("Volume Serial", 110, "/volume_serial"),
            spec::number("MFT Entry", 90, "/mft_entry").or(Missing::NotCollected),
            spec::number("Sequence", 80, "/sequence").or(Missing::NotCollected),
            spec::text("Source Filename", 230, "/source"),
            spec::number("Index", 70, "/index").hidden(),
        ],
        sort: None,
    }),
    tab(Spec {
        id: "prefetch-directories",
        title: "Directories",
        rows: "/tables/directories",
        key: &["/source", "/volume", "/index"],
        fields: &[
            spec::text("Executable Name", 190, "/executable"),
            spec::text("Directory", 620, "/name"),
            spec::text("Volume Serial", 110, "/volume_serial"),
            spec::text("Source Filename", 230, "/source"),
        ],
        sort: None,
    }),
    tab(Spec {
        id: "prefetch-volumes",
        title: "Volumes",
        rows: "/tables/volumes",
        key: &["/source", "/volume"],
        fields: &[
            spec::text("Executable Name", 190, "/executable"),
            spec::text("Volume Serial", 110, "/volume_serial"),
            spec::utc("Volume Created", "/created"),
            spec::text("Device Path", 380, "/device"),
            spec::number("Files", 80, "/files"),
            spec::number("Directories", 90, "/directories"),
            spec::text("Source Filename", 230, "/source"),
        ],
        sort: None,
    }),
];

#[derive(Default)]
struct Tables {
    main: Vec<Value>,
    files: Vec<Value>,
    directories: Vec<Value>,
    volumes: Vec<Value>,
}

fn last_part(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

/// The one referenced file that has the name of the program.
fn own_path(i: &info::Info) -> Option<String> {
    let name = i.executable.as_deref().filter(|n| !n.is_empty())?;
    let cut = name.chars().count() >= NAME;
    let mut found = i.refs.files.iter().filter_map(|f| f.name.text.as_deref());
    let mut found = found.by_ref().filter(|p| {
        let last = last_part(p).to_lowercase();
        let name = name.to_lowercase();
        last == name || cut && last.starts_with(&name)
    });
    let one = found.next()?;
    found.next().is_none().then(|| one.to_owned())
}

impl Tables {
    fn add(&mut self, source: &str, i: &info::Info, facts: &Value) {
        let runs: Vec<Value> = i.run_times.slots.iter().map(|s| json!(s.utc)).collect();
        let first = i.volumes.volumes.first();
        let path = own_path(i);
        let mut d = Details::default();
        d.add("Path", path.clone());
        for (n, run) in runs.iter().enumerate() {
            let name = match n {
                0 => "Last Run".to_owned(),
                n => format!("Previous Run {}", n - 1),
            };
            let shown = run.as_str().map(crate::grid::clock);
            d.add(&name, shown);
        }
        let error = anomalies(i.findings.iter().map(|f| (f.kind, f.code)));
        d.add("Parsing", error.clone());
        let executable = &i.executable;
        self.main.push(json!({
            "executable": executable,
            "run_count": i.run_count.value,
            "runs": runs,
            "hash": i.path_hash.trim_start_matches("0x"),
            "size": i.size,
            "version": i.version,
            "source": source,
            "path": path,
            "files_declared": i.refs.files_declared,
            "volume_serial": first.map(|v| &v.serial_text),
            "volume_created": first.and_then(|v| v.created_utc.as_ref()),
            "created": facts["created"],
            "modified": facts["modified"],
            "error": error,
            "sha256": i.sha256,
            "details": d.0,
        }));
        let link = |n: u64| i.volumes.links.iter().find(|l| l.file == n);
        for f in &i.refs.files {
            self.files.push(json!({
                "executable": executable,
                "name": f.name.text,
                "volume_serial": link(f.index).and_then(|l| l.serial_text.as_ref()),
                "mft_entry": f.file_reference.as_ref().map(|r| r.mft_entry),
                "sequence": f.file_reference.as_ref().map(|r| r.sequence),
                "source": source,
                "index": f.index,
            }));
        }
        for v in &i.refs.volumes {
            let more = i.volumes.volumes.iter().find(|x| x.index == v.index);
            let serial = more.map(|m| &m.serial_text);
            self.volumes.push(json!({
                "executable": executable,
                "volume": v.index,
                "volume_serial": serial,
                "created": more.and_then(|m| m.created_utc.as_ref()),
                "device": v.device_path.text,
                "files": more.map(|m| m.files.len()),
                "directories": v.directories.len(),
                "source": source,
            }));
            for one in &v.directories {
                self.directories.push(json!({
                    "executable": executable,
                    "name": one.name.text,
                    "volume": v.index,
                    "volume_serial": serial,
                    "index": one.index,
                    "source": source,
                }));
            }
        }
    }

    /// A damaged file stays in the table with the reason.
    fn damaged(&mut self, source: &str, sha256: &str, why: &str, facts: &Value) {
        self.main.push(json!({
            "executable": null,
            "run_count": null,
            "runs": vec![Value::Null; 8],
            "hash": null,
            "size": facts["size"],
            "version": null,
            "source": source,
            "path": null,
            "files_declared": null,
            "volume_serial": null,
            "volume_created": null,
            "created": facts["created"],
            "modified": facts["modified"],
            "note": "Not readable",
            "error": why,
            "sha256": sha256,
            "details": [{"name": "Parsing error", "value": why}],
        }));
    }

    fn hints(&mut self) {
        let mut same: HashMap<String, usize> = HashMap::new();
        for row in &self.main {
            if let Some(name) = row["executable"].as_str() {
                *same.entry(name.to_lowercase()).or_default() += 1;
            }
        }
        for row in &mut self.main {
            let Some(name) = row["executable"].as_str().map(str::to_owned) else {
                continue;
            };
            let mut hints = Vec::new();
            match same[&name.to_lowercase()] {
                0 | 1 => {}
                n => hints.push(format!("Same name in {n} files")),
            }
            if name.chars().count() >= NAME {
                hints.push("Name may be cut".into());
            }
            if row["error"].is_string() {
                hints.push("Read in part".into());
            }
            row["note"] = if hints.is_empty() {
                Value::Null
            } else {
                hints.join(", ").into()
            };
        }
    }
}

fn select_files<T>(r: &mut Reading, all: &mut Vec<T>) {
    if all.len() > MAX_FILES {
        r.row_limit(
            "prefetch",
            format!(
                "Selected the first {MAX_FILES} of {} Prefetch files by name.",
                all.len()
            ),
        );
        all.truncate(MAX_FILES);
    }
}

fn collect(r: &mut Reading, folder: &Path) {
    let mut t = Tables::default();
    let listed = file::list(folder);
    let all = r.take("prefetch", folder.to_string_lossy(), listed);
    let mut all: Vec<_> = all
        .into_iter()
        .flatten()
        .filter(|e| has_extension(&e.path(), "pf"))
        .collect();
    select_files(r, &mut all);
    for e in all {
        let source = e.file_name().to_string_lossy().into_owned();
        let Some(bytes) = r.take("prefetch", &source, file::read(&e.path(), MAX_FILE)) else {
            continue;
        };
        let facts = e.metadata().map_or(Value::Null, |m| file::facts(&m));
        let sha256 = crate::hash(&bytes);
        match container::parse(&bytes, source.clone(), sha256.clone(), MAX_DECOMPRESSED) {
            Ok(opened) => t.add(&source, &info::describe(opened), &facts),
            Err(e) => t.damaged(&source, &sha256, &refused(&e), &facts),
        }
    }
    t.hints();
    r.table("prefetch", t.main);
    r.table("files", t.files);
    r.table("directories", t.directories);
    r.table("volumes", t.volumes);
}

pub fn read(_: &str) -> Result<Value> {
    let mut r = Reading::new("prefetch");
    collect(&mut r, &file::system_root().join("Prefetch"));
    let key = Key::open(Root::LocalMachine, SETTINGS).map_err(windows);
    if let Some(0) = key.ok().and_then(|k| number(&k, "EnablePrefetcher")) {
        r.note(
            "prefetch",
            "Prefetch is turned off in Windows (EnablePrefetcher is 0).",
        );
    }
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::super::tests::Dir;
    use super::*;
    use crate::prefetch::info::tests::file;

    #[test]
    fn files_become_rows_and_a_damaged_one_stays_visible() {
        let d = Dir::new("prefetch");
        let put = |name: &str, data: &[u8]| std::fs::write(d.0.join(name), data).unwrap();
        put("A.EXE-12345678.pf", &file("v30_v2", "A.EXE", 7));
        put("A.EXE-22345678.PF", &file("v30_v2", "a.exe", 1));
        put("BAD.EXE-00000000.pf", b"MAM");
        put("Layout.ini", b"x");
        let mut r = Reading::new("prefetch");
        collect(&mut r, &d.0);
        let v = r.finish().unwrap();
        assert_eq!(v["state"], "ok");
        let rows = v["tables"]["prefetch"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["executable"], "A.EXE");
        assert_eq!(rows[0]["run_count"], 7);
        assert_eq!(rows[0]["hash"], "12345678");
        let note = rows[0]["note"].as_str().unwrap();
        assert!(note.starts_with("Same name in 2 files"), "{note}");
        assert_eq!(rows[2]["note"], "Not readable");
        assert_eq!(rows[2]["size"], 3);
        let why = rows[2]["error"].as_str().unwrap();
        assert!(why.starts_with("damaged or unknown format"), "{why}");
        assert!(v.to_string().is_ascii(), "{v}");
    }

    #[test]
    fn prefetch_file_limit_only_marks_an_actual_omission() {
        for count in [4095, 4096, 4097, 4101] {
            let mut r = Reading::new("prefetch");
            let mut files: Vec<_> = (0..count).collect();
            select_files(&mut r, &mut files);
            assert_eq!(files, (0..count.min(4096)).collect::<Vec<_>>());
            let v = r.finish().unwrap();
            if count <= 4096 {
                assert_eq!(v["state"], "ok");
                assert_eq!(v["unread"], json!([]));
            } else {
                assert_eq!(v["state"], "partial");
                assert_eq!(
                    v["unread"],
                    json!([{
                        "table":"prefetch", "source":"Row limit", "limit":true,
                        "error":format!("Selected the first 4096 of {count} Prefetch files by name.")
                    }])
                );
            }
        }
    }

    #[test]
    fn a_missing_folder_is_empty() {
        let mut r = Reading::new("prefetch");
        collect(&mut r, Path::new("/nowhere/Prefetch"));
        let v = r.finish().unwrap();
        assert_eq!(v["state"], "ok");
        assert_eq!(v["tables"]["prefetch"], json!([]));
    }
}
