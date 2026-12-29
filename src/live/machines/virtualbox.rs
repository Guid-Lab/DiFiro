//! UI-27. Machines of VirtualBox from the settings files of every account.
use super::{Used, place};
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::file::{User, facts, list, read};
use crate::live::net::{REMOTE, homes, label, newest_first, remote, under};
use crate::live::page::{Tab, tab};
use crate::live::reading::Reading;
use crate::virt::live::virtualbox as parse;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const VIRTUALBOX: &[Tab] = &[
    tab(Spec {
        id: "machines",
        title: "VirtualBox",
        rows: "/tables/machines",
        key: &["/path"],
        fields: &[
            spec::text("Name", 160, "/name"),
            spec::text("OS Type", 130, "/os_type"),
            spec::utc("Last State Change", "/last_state_change"),
            spec::yes("Saved State", 100, "/saved_state"),
            spec::yes("Aborted", 78, "/aborted"),
            spec::number("Disks", 64, "/disks"),
            spec::number("Snapshots", 86, "/snapshots"),
            spec::text("UUID", 280, "/uuid"),
            spec::text("Account", 110, "/user"),
            spec::text("Settings Version", 130, "/settings_version").hidden(),
            spec::text("Settings File", 420, "/path").hidden(),
            spec::yes("Registered", 90, "/registered").hidden(),
            spec::utc("Settings Created", "/created").hidden(),
            spec::utc("Settings Modified", "/modified").hidden(),
        ],
        sort: Some("-Last State Change"),
    }),
    tab(Spec {
        id: "folders",
        title: "Shared folders",
        rows: "/tables/folders",
        key: &["/path", "/n"],
        fields: &[
            spec::text("Machine", 160, "/machine"),
            spec::text("Name", 90, "/name"),
            spec::text("Host Path", 280, "/host_path"),
            spec::yes("Writable", 74, "/writable"),
            spec::yes("Auto-mount", 86, "/auto_mount"),
            spec::text("Settings File", 420, "/path").hidden(),
        ],
        sort: Some("Machine"),
    }),
    tab(Spec {
        id: "snapshots",
        title: "Snapshots",
        rows: "/tables/snapshots",
        key: &["/path", "/n"],
        fields: &[
            spec::text("Machine", 160, "/machine"),
            spec::text("Name", 160, "/name"),
            spec::utc("Taken", "/time_utc"),
            spec::yes("Saved State", 100, "/saved_state"),
            spec::text("UUID", 280, "/uuid"),
            spec::text("Parent", 280, "/parent").or(Missing::None),
            spec::text("Settings File", 420, "/path").hidden(),
        ],
        sort: Some("-Taken"),
    }),
    tab(Spec {
        id: "disks",
        title: "Disks",
        rows: "/tables/disks",
        key: &["/path", "/n"],
        fields: &[
            spec::text("Machine", 160, "/machine"),
            spec::text("Controller", 100, "/controller"),
            spec::number("Port", 60, "/port"),
            spec::number("Device", 60, "/device"),
            spec::text("Location", 420, "/location"),
            spec::text("Format", 74, "/format"),
            spec::yes("Encrypted", 84, "/encrypted"),
            spec::text("UUID", 280, "/uuid").hidden(),
            spec::text("Settings File", 420, "/path").hidden(),
        ],
        sort: Some("Machine"),
    }),
    tab(Spec {
        id: "networks",
        title: "Networks",
        rows: "/tables/networks",
        key: &["/path", "/n"],
        fields: &[
            spec::text("Machine", 160, "/machine"),
            spec::number("Slot", 60, "/slot"),
            spec::yes("Enabled", 80, "/enabled"),
            spec::text("Mode", 130, "/mode"),
            spec::text("Network", 280, "/network").or(Missing::NotApplicable),
            spec::text("MAC Address", 130, "/mac").hidden(),
            spec::text("Settings File", 420, "/path").hidden(),
        ],
        sort: Some("Machine"),
    }),
];

const LIMIT: u64 = 4 << 20;
const NOTE: &str = "Machines from VirtualBox.xml and from the default folder VirtualBox VMs of every account. Another settings folder (VBOX_USER_HOME) is not searched.";

pub struct Machine {
    user: String,
    path: PathBuf,
    registered: bool,
    settings: Value,
    file: Value,
}

fn settings(path: &Path) -> std::result::Result<Value, String> {
    if remote(path) {
        return Err(REMOTE.into());
    }
    let bytes = read(path, LIMIT)?;
    parse(&bytes).map_err(|_| "damaged or of an unknown version".into())
}

/// Machines on the list of VirtualBox first, then files beside the list.
fn machines(r: &mut Reading, table: &str, user: &User) -> Vec<Machine> {
    let mut files = BTreeMap::<String, (PathBuf, bool)>::new();
    let mut add = |path: PathBuf, registered| {
        let key = path.display().to_string().to_lowercase();
        files.entry(key).or_insert((path, registered));
    };
    let home = under(&user.path, ".VirtualBox");
    let index = home.join("VirtualBox.xml");
    if index.exists()
        && let Some(v) = r.take(table, index.display().to_string(), settings(&index))
    {
        for e in v["entries"].as_array().into_iter().flatten() {
            add(
                place(&home, e["location"].as_str().unwrap_or_default()),
                true,
            );
        }
    }
    let base = under(&user.path, "VirtualBox VMs");
    let folders = r.take(table, base.display().to_string(), list(&base));
    for folder in folders.into_iter().flatten().map(|e| e.path()) {
        for f in list(&folder).unwrap_or_default() {
            if f.path()
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("vbox"))
            {
                add(f.path(), false);
            }
        }
    }
    let mut found = Vec::new();
    for (path, registered) in files.into_values() {
        let got = settings(&path);
        if let Some(settings) = r.take(table, path.display().to_string(), got) {
            found.push(Machine {
                user: user.name.clone(),
                file: std::fs::metadata(&path).map_or(Value::Null, |m| facts(&m)),
                path,
                registered,
                settings,
            });
        }
    }
    found
}

pub fn found(r: &mut Reading, table: &str) -> Vec<Machine> {
    let users = homes(r, table);
    users.iter().flat_map(|u| machines(r, table, u)).collect()
}

fn array(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

impl Machine {
    fn name(&self) -> &str {
        self.settings["name"].as_str().unwrap_or_default()
    }

    fn location(&self, medium: &Value) -> Option<PathBuf> {
        Some(place(self.path.parent()?, medium["location"].as_str()?))
    }

    /// Every disk of the settings: of the machine and of its snapshots.
    pub fn used(&self) -> Vec<Used> {
        array(&self.settings["media"])
            .filter_map(|m| {
                Some(Used {
                    path: self.location(m)?,
                    by: format!("VirtualBox: {}", self.name()),
                })
            })
            .collect()
    }

    fn rows(&self, tables: &mut BTreeMap<&'static str, Vec<Value>>) {
        let s = &self.settings;
        let hardware = &s["hardware"];
        let count = |v: &Value| v.as_array().map(Vec::len);
        let mut put = |table, mut row: Value| {
            let rows = tables.entry(table).or_default();
            row["path"] = self.path.display().to_string().into();
            row["n"] = rows.len().into();
            row["machine"] = self.name().into();
            rows.push(row);
        };
        put(
            "machines",
            json!({
                "name": s["name"], "os_type": s["os_type"], "uuid": s["uuid"],
                "last_state_change": s["last_state_change"],
                "saved_state": s["saved_state"], "aborted": s["aborted"],
                "disks": count(&hardware["hard_disks"]),
                "snapshots": count(&s["snapshots"]),
                "settings_version": s["settings_version"],
                "user": self.user, "registered": self.registered,
                "created": self.file["created"], "modified": self.file["modified"],
            }),
        );
        for f in array(&hardware["shared_folders"]) {
            put("folders", f.clone());
        }
        for p in array(&s["snapshots"]) {
            let mut row = p.clone();
            row["hardware"].take();
            put("snapshots", row);
        }
        for d in array(&hardware["hard_disks"]) {
            let medium = array(&s["media"]).find(|m| m["uuid"] == d["uuid"]);
            let mut row = d.clone();
            if let Some(m) = medium {
                row["location"] = self.location(m).map(|p| p.display().to_string()).into();
                row["format"] = m["format"].clone();
                row["encrypted"] = m["encrypted"].clone();
            }
            put("disks", row);
        }
        for a in array(&hardware["adapters"]) {
            let mut row = a.clone();
            row["mode"] = label(a["mode"].as_str().unwrap_or_default()).into();
            put("networks", row);
        }
    }
}

fn report(r: &mut Reading, all: &[Machine]) {
    let mut tables = BTreeMap::new();
    for name in ["machines", "folders", "snapshots", "disks", "networks"] {
        tables.insert(name, Vec::new());
    }
    all.iter().for_each(|m| m.rows(&mut tables));
    for (name, mut rows) in tables {
        if name == "machines" {
            newest_first(&mut rows, "last_state_change");
        }
        r.table(name, rows);
    }
    r.note("machines", NOTE);
}

pub fn virtualbox(_: &str) -> Result<Value> {
    let mut r = Reading::new("virtualbox");
    let all = found(&mut r, "machines");
    report(&mut r, &all);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::sample::dir;

    const ID: &str = "11111111-1111-4111-8111-111111111111";
    const DISK: &str = "a0000000-0000-4000-8000-000000000001";

    fn root(body: &str) -> String {
        format!(
            "<VirtualBox xmlns=\"http://www.virtualbox.org/\" version=\"1.19-windows\">{body}</VirtualBox>"
        )
    }

    #[test]
    fn listed_and_other_machines_with_their_parts() {
        let d = dir("live-vbox");
        let home = d.0.join(".VirtualBox");
        let lab = d.0.join("VirtualBox VMs/lab");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&lab).unwrap();
        std::fs::write(
            home.join("VirtualBox.xml"),
            root(&format!(
                r#"<Global><MachineRegistry><MachineEntry uuid="{{{ID}}}" src="../VirtualBox VMs/lab/lab.vbox"/><MachineEntry uuid="{{{DISK}}}" src="gone.vbox"/></MachineRegistry></Global>"#
            )),
        )
        .unwrap();
        let machine = format!(
            r#"<Machine uuid="{{{ID}}}" name="lab" OSType="Other_64" lastStateChange="2026-12-22T03:51:05Z"><MediaRegistry><HardDisks><HardDisk uuid="{{{DISK}}}" location="one.vdi" format="VDI"/></HardDisks></MediaRegistry><Hardware><Network><Adapter slot="0" enabled="true" MACAddress="080027000001"><HostOnlyInterface name="lab net"/></Adapter></Network><SharedFolders><SharedFolder name="share" hostPath="C:\lab" writable="true" autoMount="false"/></SharedFolders><StorageControllers><StorageController name="SATA"><AttachedDevice type="HardDisk" port="0" device="0"><Image uuid="{{{DISK}}}"/></AttachedDevice></StorageController></StorageControllers></Hardware></Machine>"#
        );
        std::fs::write(lab.join("other.vbox"), root(&machine)).unwrap();
        std::fs::write(lab.join("bad.vbox"), "<x").unwrap();
        let user = User {
            name: "lab".into(),
            sid: "S-1-5-21-1".into(),
            path: d.0.clone(),
        };
        let mut r = Reading::new("virtualbox");
        let all = machines(&mut r, "machines", &user);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].used()[0].path, lab.join("one.vdi"));
        assert_eq!(all[0].used()[0].by, "VirtualBox: lab");
        report(&mut r, &all);
        let v = r.finish().unwrap();
        assert_eq!(v["unread"].as_array().unwrap().len(), 3);
        let t = &v["tables"];
        assert_eq!(t["machines"][0]["registered"], false);
        assert_eq!(t["machines"][0]["disks"], 1);
        assert_eq!(t["folders"][0]["host_path"], r"C:\lab");
        assert_eq!(t["networks"][0]["mode"], "Host only");
        assert_eq!(t["disks"][0]["format"], "VDI");
    }
}
