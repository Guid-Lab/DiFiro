//! UI-27. Machines of Hyper-V: configuration files (VMCX) and the starts and
//! stops that the event log still has.
use super::{Used, place};
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::file::{facts, list, read};
use crate::live::net::{newest_first, remote, under};
use crate::live::page::{Tab, tab};
use crate::live::reading::{Reading, io, time};
use crate::live::win::{Key, Root, events, expand, text};
use crate::virt::live as parse;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const HYPERV: &[Tab] = &[
    tab(Spec {
        id: "machines",
        title: "Hyper-V",
        rows: "/tables/machines",
        key: &["/vm_id", "/path"],
        fields: &[
            spec::text("Name", 170, "/name"),
            spec::text("Source", 170, "/source"),
            spec::utc("Last Start", "/last_start").or(Missing::NoEntries),
            spec::number("Starts", 78, "/starts").or(Missing::NoEntries),
            spec::number("Checkpoints", 108, "/checkpoints").or(Missing::NotCollected),
            spec::number("Disks", 98, "/disks").or(Missing::NotCollected),
            spec::text("Version", 98, "/version").or(Missing::NotCollected),
            spec::text("VM ID", 180, "/vm_id"),
            spec::text("Configuration File", 420, "/path")
                .hidden()
                .or(Missing::NotCollected),
            spec::utc("File Created", "/created")
                .hidden()
                .or(Missing::NotCollected),
            spec::utc("File Modified", "/modified")
                .hidden()
                .or(Missing::NotCollected),
        ],
        sort: Some("-Last Start"),
    }),
    tab(Spec {
        id: "starts",
        title: "Starts",
        rows: "/tables/starts",
        key: &["/vm_id", "/n"],
        fields: &[
            spec::text("Machine", 170, "/machine"),
            spec::utc("Start", "/start").or(Missing::NoEntries),
            spec::utc("End", "/end").or(Missing::NoEntries),
            spec::text("Bounds", 112, "/bounds"),
            spec::yes("Record Gap", 84, "/gap"),
            spec::text("VM ID", 280, "/vm_id").hidden(),
        ],
        sort: Some("-Start"),
    }),
    tab(Spec {
        id: "checkpoints",
        title: "Checkpoints",
        rows: "/tables/checkpoints",
        key: &["/vm_id", "/id", "/path"],
        fields: &[
            spec::text("Machine", 170, "/machine"),
            spec::text("Name", 260, "/name").or(Missing::NotCollected),
            spec::text("ID", 180, "/id"),
            spec::text("Parent", 180, "/parent").or(Missing::None),
            spec::utc("File Created", "/created").or(Missing::NotCollected),
            spec::text("VM ID", 280, "/vm_id").hidden(),
            spec::text("Configuration File", 420, "/path")
                .hidden()
                .or(Missing::NotCollected),
        ],
        sort: Some("-File Created"),
    }),
    tab(Spec {
        id: "disks",
        title: "Disks",
        rows: "/tables/disks",
        key: &["/file", "/n"],
        fields: &[
            spec::text("Machine", 170, "/machine"),
            spec::text("Controller", 150, "/controller"),
            spec::text("Path", 430, "/path"),
            spec::text("Checkpoint", 260, "/checkpoint")
                .hidden()
                .or(Missing::NotApplicable),
            spec::text("Configuration File", 420, "/file").hidden(),
        ],
        sort: Some("Machine"),
    }),
    tab(Spec {
        id: "networks",
        title: "Networks",
        rows: "/tables/networks",
        key: &["/file", "/n"],
        fields: &[
            spec::text("Machine", 170, "/machine"),
            spec::text("Adapter ID", 200, "/adapter_id"),
            spec::text("Switch", 130, "/switch"),
            spec::text("Switch ID", 200, "/switch_id").or(Missing::None),
            spec::text("Configuration File", 420, "/file").hidden(),
        ],
        sort: Some("Machine"),
    }),
];

const LIMIT: u64 = 4 << 20;
const EVENTS: usize = 20_000;
const CHANNEL: &str = "Microsoft-Windows-Hyper-V-Worker-Admin";
const NO_CHANNEL: i32 = 15007;
const SETTINGS: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization";
const SWITCHES: &str = r"SYSTEM\CurrentControlSet\Services\vmsmp\parameters\SwitchList";
const NOTE: &str = "Configuration files from the default folders of Hyper-V. A machine kept in another folder shows only its events. Starts reach back as far as the event log.";

/// One configuration file: a machine or a checkpoint.
struct File {
    path: PathBuf,
    created: Value,
    modified: Value,
    config: Value,
    adapters: Value,
}

impl File {
    fn text(&self, field: &str) -> &str {
        self.config[field].as_str().unwrap_or_default()
    }

    fn is_machine(&self) -> bool {
        self.config["kind"] == "vm"
    }
}

/// A default folder set in the settings of Hyper-V, when it is on this
/// computer.
pub fn setting(name: &str) -> Option<PathBuf> {
    let key = Key::open(Root::LocalMachine, SETTINGS).ok()?;
    let value = text(&key, name).filter(|v| !v.is_empty())?;
    Some(place(Path::new(""), &expand(&value))).filter(|p| !remote(p))
}

/// `Virtual Machines` and `Snapshots` of a root, also one level lower, where
/// a machine with its own folder is.
fn files(r: &mut Reading, table: &str, root: &Path) -> Vec<File> {
    let mut found = Vec::new();
    let mut folders = vec![root.to_path_buf()];
    let below = r.take(table, root.display().to_string(), list(root));
    for e in below.into_iter().flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            folders.push(e.path());
        }
    }
    for folder in folders {
        for part in ["Virtual Machines", "Snapshots"] {
            let folder = folder.join(part);
            let got = list(&folder);
            for e in r
                .take(table, folder.display().to_string(), got)
                .into_iter()
                .flatten()
            {
                let path = e.path();
                if !path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("vmcx"))
                {
                    continue;
                }
                let place = path.display().to_string();
                let got = read(&path, LIMIT).and_then(|b| {
                    parse::vmcx(&b, &place).map_err(|_| "damaged or of an unknown version".into())
                });
                if let Some((config, adapters)) = r.take(table, place, got) {
                    let f = e.metadata().map_or(Value::Null, |m| facts(&m));
                    found.push(File {
                        path,
                        created: f["created"].clone(),
                        modified: f["modified"].clone(),
                        config,
                        adapters,
                    });
                }
            }
        }
    }
    found
}

fn configurations(r: &mut Reading, table: &str) -> Vec<File> {
    let mut roots = vec![under(
        Path::new(&expand("%ProgramData%")),
        "Microsoft/Windows/Hyper-V",
    )];
    roots.extend(setting("DefaultExternalDataRoot").filter(|r| *r != roots[0]));
    let all = roots.iter().flat_map(|root| files(r, table, root));
    let mut seen = BTreeSet::new();
    all.collect::<Vec<_>>()
        .into_iter()
        .filter(|f| seen.insert(f.path.clone()))
        .collect()
}

fn attachments(f: &File) -> impl Iterator<Item = &Value> {
    f.config["attachments"].as_array().into_iter().flatten()
}

/// Disks named in the configuration files, for the list of virtual disks.
pub fn used(r: &mut Reading, table: &str) -> Vec<Used> {
    let all = configurations(r, table);
    let one = |f: &File| {
        let by = format!("Hyper-V: {}", f.text("name"));
        attachments(f)
            .filter_map(|a| a["pathname"].as_str())
            .map(|p| Used {
                path: place(Path::new(""), p),
                by: by.clone(),
            })
            .collect::<Vec<_>>()
    };
    all.iter().flat_map(one).collect()
}

/// `_GUID_/controller0/drive1` as `Controller 0, drive 1`.
fn controller(text: &str) -> String {
    let number = |name: &str| {
        text.split('/')
            .find_map(|p| p.strip_prefix(name))
            .filter(|n| n.bytes().all(|c| c.is_ascii_digit()))
    };
    match (number("controller"), number("drive")) {
        (Some(c), Some(d)) => format!("Controller {c}, drive {d}"),
        _ => text.into(),
    }
}

fn bounds(text: &str) -> &str {
    match text {
        "both_in_copy" => "Both",
        "missing_end" => "No end",
        "missing_begin" => "No start",
        "reversed" => "Reversed",
        other => other,
    }
}

fn switches() -> BTreeMap<String, String> {
    let Ok(list) = Key::open(Root::LocalMachine, SWITCHES) else {
        return BTreeMap::new();
    };
    let one = |name: String| {
        let title = text(&list.child(&name).ok()?, "FriendlyName")?;
        Some((id(&name), title))
    };
    let keys = list.subkeys().unwrap_or_default();
    keys.into_iter().filter_map(|k| one(k.name)).collect()
}

fn id(text: &str) -> String {
    text.trim_matches(['{', '}']).to_ascii_uppercase()
}

/// Runs of every machine in the event log. A computer without the channel has
/// no Hyper-V and nothing is missing.
fn runs(r: &mut Reading) -> Vec<Value> {
    let got = match events::newest(CHANNEL, "*", EVENTS, true) {
        Err(e) if e.raw_os_error() == Some(NO_CHANNEL) => return Vec::new(),
        got => got.map_err(|e| io(&e)),
    };
    let Some(all) = r.take("starts", CHANNEL, got) else {
        return Vec::new();
    };
    if all.len() == EVENTS {
        r.note(
            "starts",
            format!("Only the newest {EVENTS} events were read."),
        );
    }
    let present = all.iter().map(|e| e.record).collect();
    let told = all.into_iter().filter_map(|e| {
        let at = time(e.time).as_str()?.to_owned();
        let [name, vm, ..] = e.data.as_slice() else {
            return None;
        };
        Some((e.record, at, e.event_id, name.clone(), vm.clone()))
    });
    parse::runs(told.collect(), &present)
}

fn report(r: &mut Reading, files: &[File], runs: &[Value], switches: &BTreeMap<String, String>) {
    let machines = files.iter().filter(|f| f.is_machine());
    let by_id = machines
        .map(|f| (id(f.text("id")), f))
        .collect::<BTreeMap<_, _>>();
    let events = runs
        .iter()
        .map(|v| (id(v["vm_id"].as_str().unwrap_or_default()), v))
        .collect::<BTreeMap<_, _>>();
    let ids = by_id.keys().chain(events.keys()).collect::<BTreeSet<_>>();
    // A checkpoint is a copy of the machine; its parent may be another one.
    let owner = |f: &File| {
        let own = id(f.text("id"));
        by_id.values().copied().find(|m| {
            f.is_machine() && id(m.text("id")) == own
                || m.config["checkpoints"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|c| c.as_str().is_some_and(|c| id(c) == own))
        })
    };
    let (mut rows, mut starts, mut points) = (Vec::new(), Vec::new(), Vec::new());
    for vm in ids {
        let (file, log) = (by_id.get(vm), events.get(vm));
        let runs = log.and_then(|l| l["runs"].as_array());
        let last_name = log.and_then(|l| l["names"].as_array()?.last()?.as_str());
        let name = file.map(|f| f.text("name")).or(last_name);
        let begun = || {
            runs.into_iter()
                .flatten()
                .filter_map(|r| r["start"].as_str())
        };
        let count = |field: &str| file.map(|f| f.config[field].as_array().map(Vec::len));
        rows.push(json!({
            "vm_id": vm,
            "name": name,
            "source": match (file, log) {
                (Some(_), Some(_)) => "Configuration and events",
                (Some(_), None) => "Configuration",
                _ => "Events",
            },
            "last_start": begun().max(),
            "starts": log.map(|_| begun().count()),
            "checkpoints": count("checkpoints"),
            "disks": count("attachments"),
            "version": file.map(|f| spec_text(&f.config["configuration_version"])),
            "path": file.map(|f| f.path.display().to_string()),
            "created": file.map(|f| &f.created),
            "modified": file.map(|f| &f.modified),
        }));
        for (n, run) in runs.into_iter().flatten().enumerate() {
            starts.push(json!({
                "vm_id": vm, "n": n, "machine": name,
                "start": run["start"], "end": run["end"],
                "bounds": bounds(run["bounds"].as_str().unwrap_or_default()),
                "gap": run["gap"],
            }));
        }
        let listed = file.and_then(|f| f.config["checkpoints"].as_array());
        for point in listed.into_iter().flatten().filter_map(Value::as_str) {
            let own = id(point);
            if !files
                .iter()
                .any(|f| !f.is_machine() && id(f.text("id")) == own)
            {
                points.push(json!({ "vm_id": vm, "machine": name, "id": own }));
            }
        }
    }
    let (mut disks, mut networks) = (Vec::new(), Vec::new());
    for f in files {
        let vm = owner(f);
        let name = vm.map(|m| m.text("name"));
        let file = f.path.display().to_string();
        if !f.is_machine() {
            points.push(json!({
                "vm_id": vm.map(|m| id(m.text("id"))), "machine": name,
                "id": id(f.text("id")), "name": f.config["name"],
                "parent": f.config["parent_id"], "created": f.created,
                "path": file,
            }));
        }
        let point = (!f.is_machine()).then(|| f.text("name"));
        for (n, a) in attachments(f).enumerate() {
            disks.push(json!({
                "file": file, "n": n, "machine": name, "checkpoint": point,
                "controller": controller(a["controller"].as_str().unwrap_or_default()),
                "path": a["pathname"],
            }));
        }
        let adapters = f.adapters.as_array().into_iter().flatten();
        for (n, a) in adapters.enumerate().filter(|_| f.is_machine()) {
            let known = a["switch_id"].as_str().and_then(|s| switches.get(&id(s)));
            networks.push(json!({
                "file": file, "n": n, "machine": name,
                "adapter_id": a["adapter_id"], "switch_id": a["switch_id"],
                "switch": known,
            }));
        }
    }
    newest_first(&mut rows, "last_start");
    newest_first(&mut starts, "start");
    r.table("machines", rows);
    r.table("starts", starts);
    r.table("checkpoints", points);
    r.table("disks", disks);
    r.table("networks", networks);
    r.note("machines", NOTE);
}

/// The version is a number or a text, depending on the file.
fn spec_text(v: &Value) -> Value {
    match v {
        Value::Null | Value::String(_) => v.clone(),
        v => v.to_string().into(),
    }
}

pub fn hyperv(_: &str) -> Result<Value> {
    let mut r = Reading::new("hyperv");
    let files = configurations(&mut r, "machines");
    let runs = runs(&mut r);
    report(&mut r, &files, &runs, &switches());
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::sample::dir;

    const VM: &str = "11111111-1111-4111-8111-111111111111";
    const ONE: &str = "22222222-2222-4222-8222-222222222222";

    #[test]
    fn configuration_and_events_meet_on_the_identifier() {
        let d = dir("live-hyperv");
        for (folder, name, checkpoint) in [
            ("Virtual Machines", VM, false),
            ("Snapshots", ONE, true),
            ("Virtual Machines", "bad", false),
        ] {
            let folder = d.0.join(folder);
            std::fs::create_dir_all(&folder).unwrap();
            let bytes = match name {
                "bad" => vec![1; 9],
                _ => parse::sample(checkpoint),
            };
            std::fs::write(folder.join(format!("{name}.vmcx")), bytes).unwrap();
        }
        let mut r = Reading::new("hyperv");
        let all = files(&mut r, "machines", &d.0);
        assert_eq!(all.len(), 2);
        let event = |n: u64, id: u32, vm: &str| {
            let at = format!("2026-12-22T0{n}:00:00Z");
            (n, at, id, "lab-machine".into(), vm.into())
        };
        let told = vec![
            event(1, 18500, VM),
            event(2, 18502, VM),
            event(4, 18500, VM),
            event(5, 18500, "44444444-4444-4444-8444-444444444444"),
        ];
        let runs = parse::runs(told, &(1..=5).collect());
        let names = BTreeMap::from([(ONE.into(), "Lab switch".into())]);
        report(&mut r, &all, &runs, &names);
        let v = r.finish().unwrap();
        assert_eq!(v["unread"].as_array().unwrap().len(), 1);
        let t = &v["tables"];
        assert_eq!(t["machines"][0]["source"], "Events");
        let m = &t["machines"][1];
        assert_eq!(m["source"], "Configuration and events");
        assert_eq!((&m["starts"], &m["disks"]), (&json!(2), &json!(1)));
        assert_eq!(t["checkpoints"].as_array().unwrap().len(), 1);
        assert_eq!(t["checkpoints"][0]["machine"], "lab-machine");
        assert_eq!(t["disks"][0]["path"], r"C:\Lab\Disk.vhdx");
        assert_eq!(t["disks"][0]["controller"], "Controller 0, drive 0");
        assert_eq!(t["networks"][0]["switch"], "Lab switch");
        assert_eq!(t["starts"].as_array().unwrap().len(), 3);
    }
}
