//! UI-27. Virtual disk files in known folders and those that a machine names.
use super::{Used, hyperv, image, place, virtualbox, wsl};
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::file::{User, facts, list};
use crate::live::folders;
use crate::live::net::{REMOTE, attributes, cloud_only, exists, homes, under, unread};
use crate::live::page::{Tab, tab};
use crate::live::reading::{Reading, io};
use crate::live::win::expand;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const VDISKS: &[Tab] = &[tab(Spec {
    id: "vdisks",
    title: "Virtual disks",
    rows: "/tables/vdisks",
    key: &["/key"],
    fields: &[
        spec::text("Path", 344, "/path"),
        spec::text("Format", 74, "/format").or(Missing::NotChecked),
        spec::size("File Size", 116, "/size").or(Missing::NotCollected),
        spec::size("Virtual Size", 124, "/virtual_size").or(Missing::NotChecked),
        spec::text("Parent", 160, "/parent").or(Missing::None),
        spec::text("State", 116, "/state"),
        spec::list("Used By", 180, "/used_by").or(Missing::NoEntries),
        spec::utc("Modified", "/modified")
            .hidden()
            .or(Missing::NotCollected),
        spec::utc("Created", "/created")
            .hidden()
            .or(Missing::NotCollected),
        spec::text("Kind", 110, "/kind")
            .hidden()
            .or(Missing::NotChecked),
        spec::text("Disk ID", 280, "/disk_id")
            .hidden()
            .or(Missing::NotChecked),
        spec::size("Block Size", 100, "/block")
            .hidden()
            .or(Missing::NotApplicable),
        spec::yes("Not Closed", 90, "/open")
            .hidden()
            .or(Missing::NotChecked),
        spec::text("Problem", 260, "/problem")
            .hidden()
            .or(Missing::None),
    ],
    sort: Some("Path"),
})];

const NOTE: &str = "Known folders only: the default folders of Hyper-V, WSL, VirtualBox, VMware and Docker, and disks named in the settings of machines. The drives are not searched. Only headers are read.";
const EXTENSIONS: [&str; 8] = [
    "vhd", "vhdx", "avhd", "avhdx", "vdi", "vmdk", "qcow2", "qcow",
];
const DEPTH: usize = 4;
const ENTRIES: usize = 20_000;
const CHAIN: usize = 32;

#[derive(Default)]
struct Found {
    path: PathBuf,
    by: BTreeSet<String>,
}

#[derive(Default)]
struct Disks(BTreeMap<String, Found>);

impl Disks {
    fn add(&mut self, path: PathBuf, by: Option<String>) {
        let key = path.display().to_string().replace('/', "\\").to_lowercase();
        let one = self.0.entry(key).or_insert_with(|| Found {
            path,
            by: BTreeSet::new(),
        });
        one.by.extend(by);
    }

    /// Junctions and other links are not followed.
    fn walk(&mut self, r: &mut Reading, root: &Path, depth: usize) {
        let mut left = ENTRIES;
        let mut folders = vec![(root.to_path_buf(), depth)];
        while let Some((folder, depth)) = folders.pop() {
            let got = r.take("vdisks", folder.display().to_string(), list(&folder));
            for e in got.into_iter().flatten() {
                if left == 0 {
                    let why = format!("more than {ENTRIES} entries, the rest was not listed");
                    r.unread("vdisks", root.display().to_string(), why);
                    return;
                }
                left -= 1;
                let Ok(kind) = e.file_type() else { continue };
                let path = e.path();
                if kind.is_dir() && depth > 0 {
                    folders.push((path, depth - 1));
                } else if kind.is_file() && is_disk(&path) {
                    self.add(path, None);
                }
            }
        }
    }
}

fn is_disk(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| EXTENSIONS.iter().any(|x| e.eq_ignore_ascii_case(x)))
}

/// Folders of the computer and how deep to look.
fn shared() -> Vec<(PathBuf, usize)> {
    let data = PathBuf::from(expand("%ProgramData%"));
    let public = PathBuf::from(expand("%PUBLIC%"));
    let mut all = vec![
        (under(&data, "Microsoft/Windows/Virtual Hard Disks"), DEPTH),
        (
            under(&data, "Microsoft/Windows/Hyper-V/Virtual Hard Disks"),
            DEPTH,
        ),
        (
            under(&public, "Documents/Hyper-V/Virtual Hard Disks"),
            DEPTH,
        ),
        (under(&data, "DockerDesktop/vm-data"), 1),
    ];
    let default = hyperv::setting("DefaultVirtualHardDiskPath").map(|p| (p, 1));
    all.extend(default.filter(|d| all.iter().all(|a| a.0 != d.0)));
    all
}

fn personal(user: &User) -> Vec<(PathBuf, usize)> {
    let below = |path: &str| folders::personal(&user.path, path);
    let mut all = vec![
        (under(&user.path, "VirtualBox VMs"), DEPTH),
        (below("Documents/Virtual Machines"), 2),
        (below("AppData/Local/Docker/wsl"), 2),
        (below("AppData/Local/wsl"), 1),
    ];
    let packages = list(&below("AppData/Local/Packages"));
    for e in packages.unwrap_or_default() {
        all.push((e.path().join("LocalState"), 0));
    }
    all
}

enum State {
    Complete(image::Image),
    Unknown,
    InUse,
    CloudOnly,
    Failed(String),
}

fn header(path: &Path, size: u64) -> State {
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        // A sharing or lock violation: a machine has the disk open.
        Err(e) if matches!(e.raw_os_error(), Some(32 | 33)) => return State::InUse,
        Err(e) => return State::Failed(io(&e)),
    };
    match image::read(&mut file, size) {
        Ok(Some(i)) => State::Complete(i),
        Ok(None) => State::Unknown,
        Err(why) => State::Failed(why),
    }
}

/// The row of a disk and its parent, if it has one.
fn row(key: &str, disk: &Found) -> (Value, Option<PathBuf>) {
    let mut row = json!({
        "key": key,
        "path": disk.path.display().to_string(),
        "used_by": (!disk.by.is_empty()).then_some(&disk.by),
    });
    let m = match exists(&disk.path) {
        Ok(Some(m)) => m,
        Ok(None) => {
            row["state"] = "Missing".into();
            return (row, None);
        }
        Err(why) => {
            let far = why == REMOTE;
            row["state"] = if far { "On the network" } else { "Read failed" }.into();
            row["size"] = unread(&why);
            row["problem"] = why.into();
            return (row, None);
        }
    };
    let facts = facts(&m);
    for name in ["size", "created", "modified"] {
        row[name] = facts[name].clone();
    }
    let state = if cloud_only(attributes(&m)) {
        State::CloudOnly
    } else {
        header(&disk.path, m.len())
    };
    let mut parent = None;
    let state = match state {
        State::Complete(i) => {
            if let Some(text) = &i.parent {
                parent = disk.path.parent().map(|folder| place(folder, text));
            }
            row["format"] = i.format.into();
            row["kind"] = i.kind.into();
            row["virtual_size"] = i.virtual_size.into();
            row["block"] = i.block.into();
            row["disk_id"] = i.id.into();
            row["open"] = i.open.into();
            row["parent"] = i.parent.or(i.parent_id).into();
            "Complete"
        }
        State::Unknown => "Unknown format",
        State::InUse => "In use",
        State::CloudOnly => "Cloud only",
        State::Failed(why) => {
            row["problem"] = why.into();
            "Read failed"
        }
    };
    row["state"] = state.into();
    if state != "Complete" {
        row["parent"] = json!({ "state": "not_checked" });
    }
    (row, parent)
}

fn report(r: &mut Reading, mut disks: Disks) {
    let mut rows = BTreeMap::new();
    for _ in 0..CHAIN {
        let mut parents = Vec::new();
        for (key, disk) in &disks.0 {
            if rows.contains_key(key) {
                continue;
            }
            let (row, parent) = row(key, disk);
            let child = disk.path.file_name().unwrap_or_default().display();
            parents.extend(parent.map(|p| (p, format!("Parent of {child}"))));
            rows.insert(key.clone(), row);
        }
        let known = disks.0.len();
        for (path, by) in parents {
            disks.add(path, Some(by));
        }
        if disks.0.len() == known {
            break;
        }
    }
    for (key, row) in &mut rows {
        let by = &disks.0[key].by;
        if !by.is_empty() {
            row["used_by"] = json!(by);
        }
    }
    r.table("vdisks", rows.into_values().collect());
    r.note("vdisks", NOTE);
}

pub fn vdisks(_: &str) -> Result<Value> {
    let mut r = Reading::new("vdisks");
    let mut disks = Disks::default();
    let users = homes(&mut r, "vdisks");
    let folders = shared()
        .into_iter()
        .chain(users.iter().flat_map(personal))
        .collect::<Vec<_>>();
    for (folder, depth) in folders {
        disks.walk(&mut r, &folder, depth);
    }
    let mut named: Vec<Used> = hyperv::used(&mut r, "vdisks");
    let distributions = wsl::registered(&mut r, "vdisks");
    named.extend(distributions.iter().filter_map(wsl::Registration::used));
    let machines = virtualbox::found(&mut r, "vdisks");
    named.extend(machines.iter().flat_map(virtualbox::Machine::used));
    for used in named {
        disks.add(used.path, Some(used.by));
    }
    report(&mut r, disks);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::sample::dir;

    #[test]
    fn disks_with_parents_states_and_users() {
        let d = dir("live-vdisks");
        let deep = d.0.join("lab");
        std::fs::create_dir_all(&deep).unwrap();
        let child = image::tests::vhdx_file(Some("base.vhdx"));
        std::fs::write(deep.join("child.avhdx"), child).unwrap();
        std::fs::write(deep.join("notes.txt"), "x").unwrap();
        std::fs::write(deep.join("other.vhdx"), [7; 600]).unwrap();
        let mut disks = Disks::default();
        let mut r = Reading::new("vdisks");
        disks.walk(&mut r, &d.0, DEPTH);
        disks.walk(&mut r, &d.0.join("none"), DEPTH);
        disks.add(deep.join("gone.vdi"), Some("VirtualBox: lab".into()));
        report(&mut r, disks);
        let v = r.finish().unwrap();
        assert_eq!(v["unread"], json!([]));
        let rows = v["tables"]["vdisks"].as_array().unwrap();
        let find = |name: &str| {
            let mut all = rows.iter();
            all.find(|r| r["path"].as_str().unwrap().ends_with(name))
                .unwrap()
        };
        assert_eq!(rows.len(), 4);
        assert_eq!(find("child.avhdx")["parent"], "base.vhdx");
        assert_eq!(find("child.avhdx")["state"], "Complete");
        assert_eq!(find("base.vhdx")["state"], "Missing");
        assert_eq!(
            find("base.vhdx")["used_by"],
            json!(["Parent of child.avhdx"])
        );
        assert_eq!(find("gone.vdi")["used_by"], json!(["VirtualBox: lab"]));
        assert_eq!(find("other.vhdx")["state"], "Unknown format");
    }
}
