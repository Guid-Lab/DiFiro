//! UI-27. Linux distributions registered for the signed-in accounts.
//! Value names and flags: microsoft/WSL, DistributionRegistration.h.
use super::{Used, place};
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::file::facts;
use crate::live::net::{exists, signed_in, unread};
use crate::live::page::{Tab, tab};
use crate::live::reading::{Reading, time, windows};
use crate::live::win::{Key, number, text};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

pub const WSL: &[Tab] = &[tab(Spec {
    id: "wsl",
    title: "WSL",
    rows: "/tables/wsl",
    key: &["/sid", "/id"],
    fields: &[
        spec::text("Name", 130, "/name"),
        spec::number("WSL Version", 100, "/version").or(Missing::NotChecked),
        spec::text("State", 110, "/state"),
        spec::number("File System", 90, "/fs"),
        spec::text("Base Path", 366, "/base"),
        spec::size("Disk Size", 112, "/size").or(Missing::None),
        spec::utc("Key Written", "/written"),
        spec::text("Account", 110, "/user"),
        spec::text("Registration", 280, "/id").hidden(),
        spec::number("Flags", 70, "/flags").hidden(),
        spec::text("Account SID", 320, "/sid").hidden(),
        spec::yes("Default", 80, "/default").hidden(),
        spec::text("Disk File", 420, "/disk").hidden(),
        spec::utc("Disk Modified", "/disk_modified").hidden(),
    ],
    sort: Some("-Key Written"),
})];

const LXSS: &str = r"Software\Microsoft\Windows\CurrentVersion\Lxss";
const VM_MODE: u64 = 8;
const KNOWN_FLAGS: u64 = 15;
const NOTE: &str = "WSL Version comes from the flags of the registration. It stays empty when the flags and the files do not agree. The registry of an account can be read only while the account is signed in.";

#[derive(Debug, Default, Clone)]
pub struct Registration {
    user: String,
    sid: String,
    id: String,
    written: u64,
    name: Option<String>,
    flags: Option<u64>,
    fs: Option<u64>,
    state: Option<u64>,
    base: Option<String>,
    file: Option<String>,
    default: bool,
}

pub fn registered(r: &mut Reading, table: &str) -> Vec<Registration> {
    let mut all = Vec::new();
    for (user, key) in signed_in(r, table) {
        let lxss = match key.child(LXSS) {
            Err(2) => continue,
            got => got.and_then(|k| Ok((k.subkeys()?, k))).map_err(windows),
        };
        let place = format!(r"HKEY_USERS\{}\{LXSS}", user.sid);
        let Some((keys, lxss)) = r.take(table, place.clone(), lxss) else {
            continue;
        };
        let default = text(&lxss, "DefaultDistribution").unwrap_or_default();
        for k in keys.into_iter().filter(|k| k.name.starts_with('{')) {
            let got = lxss.child(&k.name).map_err(windows);
            let Some(key) = r.take(table, format!(r"{place}\{}", k.name), got) else {
                continue;
            };
            all.push(Registration {
                user: user.name.clone(),
                sid: user.sid.clone(),
                default: default.eq_ignore_ascii_case(&k.name),
                id: k.name,
                written: k.written,
                ..values(&key)
            });
        }
    }
    all
}

fn values(key: &Key) -> Registration {
    Registration {
        name: text(key, "DistributionName"),
        flags: number(key, "Flags"),
        fs: number(key, "Version"),
        state: number(key, "State"),
        base: text(key, "BasePath"),
        file: text(key, "VhdFileName"),
        ..Registration::default()
    }
}

impl Registration {
    fn folder(&self) -> Option<PathBuf> {
        Some(place(Path::new(""), self.base.as_deref()?))
    }

    /// Where WSL 2 keeps the disk. Before the value existed the name was fixed.
    pub fn disk(&self) -> Option<PathBuf> {
        let name = self.file.as_deref().unwrap_or("ext4.vhdx");
        Some(place(&self.folder()?, name))
    }

    pub fn used(&self) -> Option<Used> {
        let name = self.name.as_ref().unwrap_or(&self.id);
        Some(Used {
            path: self.disk()?,
            by: format!("WSL: {name}"),
        })
    }

    fn row(&self) -> Value {
        let disk = self.disk();
        let file = disk.as_deref().map_or(Ok(None), exists);
        let root = self.folder().map(|f| exists(&f.join("rootfs")));
        let has_root = matches!(root, Some(Ok(Some(_))));
        let has_disk = matches!(file, Ok(Some(_)));
        let version = self.flags.zip(self.fs).and_then(|(flags, fs)| {
            let vm = flags & VM_MODE != 0;
            let known = flags & !KNOWN_FLAGS == 0 && fs <= 2 && self.state == Some(1);
            let conflict = if vm {
                has_root && !has_disk
            } else {
                has_disk && !has_root
            };
            (known && !conflict).then_some(if vm { 2 } else { 1 })
        });
        let (size, modified) = match &file {
            _ if version == Some(1) => (json!({"state": "not_applicable"}), Value::Null),
            Ok(Some(m)) => (m.len().into(), facts(m)["modified"].take()),
            Ok(None) => (Value::Null, Value::Null),
            Err(why) => (unread(why), Value::Null),
        };
        json!({
            "name": self.name,
            "version": version,
            "state": self.state.map(|s| match s {
                1 => "Installed".into(),
                3 => "Installing".into(),
                4 => "Uninstalling".into(),
                s => format!("Unknown ({s})"),
            }),
            "fs": self.fs,
            "base": self.base,
            "size": size,
            "written": time(self.written),
            "user": self.user,
            "id": self.id,
            "flags": self.flags,
            "sid": self.sid,
            "default": self.default,
            "disk": disk.filter(|_| version != Some(1)).map(|d| d.display().to_string()),
            "disk_modified": modified,
        })
    }
}

pub fn wsl(_: &str) -> Result<Value> {
    let mut r = Reading::new("wsl");
    let rows = registered(&mut r, "wsl").iter().map(|d| d.row()).collect();
    r.table("wsl", rows);
    r.note("wsl", NOTE);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::sample::dir;
    use crate::live::net::accounts_are_said;

    #[test]
    fn the_version_needs_flags_and_files_that_agree() {
        let d = dir("live-wsl");
        std::fs::write(d.0.join("ext4.vhdx"), [0; 9]).unwrap();
        let mut one = Registration {
            name: Some("Lab".into()),
            flags: Some(15),
            fs: Some(2),
            state: Some(1),
            base: Some(d.0.display().to_string()),
            ..Registration::default()
        };
        let row = one.row();
        assert_eq!((&row["version"], &row["size"]), (&json!(2), &json!(9)));
        assert_eq!(row["state"], "Installed");
        assert_eq!(one.used().unwrap().by, "WSL: Lab");
        one.flags = Some(7);
        assert_eq!(one.row()["version"], Value::Null);
        one.base = Some(d.0.join("none").display().to_string());
        let row = one.row();
        assert_eq!(row["version"], 1);
        assert_eq!(row["size"]["state"], "not_applicable");
        one.flags = Some(31);
        assert_eq!(one.row()["version"], Value::Null);
        assert_eq!(Registration::default().row()["base"], Value::Null);
    }

    #[test]
    fn no_registry_is_said_and_not_an_empty_list() {
        let v = wsl("").unwrap();
        assert_eq!(v["tables"]["wsl"], json!([]));
        assert!(accounts_are_said(&v, "wsl"));
    }
}
