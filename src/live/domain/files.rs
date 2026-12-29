//! Policy files that Windows keeps on this computer: the local policy, the
//! cached policies of a domain and the history of policy preferences.
use super::policy::guid;
use crate::grid::spec::{self, Spec};
use crate::live::file;
use crate::live::folders::personal;
use crate::live::net::{entries, homes, wide};
use crate::live::page::{Tab, tab};
use crate::live::reading::Reading;
use crate::live::win::expand;
use quick_xml::events::{BytesStart, Event};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

const T: &str = "gp-files";
const SET: &str = "gp-settings";
const LARGEST: u64 = 4 << 20;
const DEPTH: usize = 12;
const MOST: usize = 20_000;
const HIDDEN: &str = "Present, not shown";

pub const FILES: Tab = tab(Spec {
    id: T,
    title: "Policy Files",
    rows: "/tables/gp-files",
    key: &["/path"],
    fields: &[
        spec::text("File", 200, "/name"),
        spec::text("Kind", 190, "/kind"),
        spec::text("Target", 110, "/target"),
        spec::number("Items", 70, "/items"),
        spec::number("Stored Passwords", 140, "/passwords"),
        spec::list("Accounts", 220, "/accounts"),
        spec::text("Last Change (as stored)", 180, "/changed"),
        spec::utc("Modified", "/modified"),
        spec::utc("Created", "/created"),
        spec::text("Policy ID", 290, "/gpo"),
        spec::size("Size", 90, "/size"),
        spec::text("Path", 620, "/path"),
    ],
    sort: Some("Path"),
});

pub const SETTINGS: Tab = tab(Spec {
    id: SET,
    title: "Policy Settings",
    rows: "/tables/gp-settings",
    key: &["/path", "/number"],
    fields: &[
        spec::text("Key", 420, "/key"),
        spec::text("Value", 220, "/value"),
        spec::text("Data", 260, "/data"),
        spec::text("Action", 150, "/action"),
        spec::text("Target", 110, "/target"),
        spec::text("Policy ID", 290, "/gpo"),
        spec::number("Order", 70, "/number").hidden(),
        spec::text("Path", 620, "/path").hidden(),
    ],
    sort: Some("Key"),
});

/// What a preference file says besides its settings. Of a password only the
/// place is told: its key is public, so the stored text is as good as clear.
#[derive(Debug, Default, PartialEq)]
struct Preferences {
    root: String,
    items: usize,
    passwords: usize,
    accounts: Vec<String>,
    changed: Option<String>,
}

fn attributes(e: &BytesStart) -> Vec<(String, String)> {
    let all = e.attributes().flatten().map(|a| {
        let value = String::from_utf8_lossy(&a.value).into_owned();
        let value = quick_xml::escape::unescape(&value).map_or(value.clone(), |v| v.into_owned());
        (String::from_utf8_lossy(a.key.as_ref()).into_owned(), value)
    });
    all.collect()
}

fn preferences(xml: &[u8]) -> Result<Preferences, String> {
    let text = String::from_utf8_lossy(xml);
    let mut reader = quick_xml::reader::Reader::from_str(&text);
    let mut out = Preferences::default();
    loop {
        let e = match reader.read_event().map_err(|e| e.to_string())? {
            Event::Start(e) | Event::Empty(e) => e,
            Event::Eof => break,
            _ => continue,
        };
        if out.root.is_empty() {
            out.root = String::from_utf8_lossy(e.name().as_ref()).into_owned();
        }
        let all = attributes(&e);
        let of = |name: &str| {
            let found = all.iter().find(|(n, _)| n.eq_ignore_ascii_case(name));
            found.map(|(_, v)| v.clone()).filter(|v| !v.is_empty())
        };
        if let Some(changed) = of("changed") {
            out.items += 1;
            out.changed = out.changed.max(Some(changed));
        }
        if of("cpassword").is_some() {
            out.passwords += 1;
        }
        let account = ["newName", "userName", "accountName", "runAs"]
            .into_iter()
            .find_map(of);
        if let Some(a) = account.filter(|a| !out.accounts.contains(a)) {
            out.accounts.push(a);
        }
    }
    match out.root.is_empty() {
        true => Err("no element".into()),
        false => Ok(out),
    }
}

#[derive(Debug, PartialEq)]
struct Setting {
    key: String,
    value: String,
    kind: u32,
    data: Vec<u8>,
}

/// Registry.pol: "PReg", version 1, then `[key;value;type;size;data]`.
fn settings(b: &[u8]) -> Result<Vec<Setting>, String> {
    const END: &str = "the file ends within a setting";
    fn sign(b: &[u8], at: &mut usize, c: u8) -> Result<(), String> {
        let got = b.get(*at..*at + 2).ok_or(END)?;
        if got != [c, 0] {
            return Err(format!("unexpected data at offset {at}"));
        }
        *at += 2;
        Ok(())
    }
    fn name(b: &[u8], at: &mut usize) -> Result<String, String> {
        let rest = &b[*at..];
        let units = rest.as_chunks::<2>().0;
        let len = units.iter().position(|u| *u == [0, 0]).ok_or(END)?;
        *at += len * 2 + 2;
        Ok(wide(&rest[..len * 2]))
    }
    fn number(b: &[u8], at: &mut usize) -> Result<u32, String> {
        let got = b.get(*at..*at + 4).ok_or(END)?;
        *at += 4;
        Ok(u32::from_le_bytes([got[0], got[1], got[2], got[3]]))
    }
    if b.get(..8) != Some(b"PReg\x01\0\0\0") {
        return Err("not a registry policy file of version 1".into());
    }
    let mut at = 8;
    let mut out = Vec::new();
    while at < b.len() {
        sign(b, &mut at, b'[')?;
        let key = name(b, &mut at)?;
        sign(b, &mut at, b';')?;
        let value = name(b, &mut at)?;
        sign(b, &mut at, b';')?;
        let kind = number(b, &mut at)?;
        sign(b, &mut at, b';')?;
        let size = number(b, &mut at)? as usize;
        sign(b, &mut at, b';')?;
        let end = at.checked_add(size).ok_or(END)?;
        let data = b.get(at..end).ok_or(END)?.to_vec();
        at = end;
        sign(b, &mut at, b']')?;
        out.push(Setting {
            key,
            value,
            kind,
            data,
        });
    }
    Ok(out)
}

/// Names of values that may hold a secret.
fn secret(value: &str) -> bool {
    let value = value.to_lowercase();
    [
        "password", "passwd", "pwd", "secret", "token", "apikey", "key",
    ]
    .iter()
    .any(|w| match *w {
        "key" => value.ends_with("key"),
        w => value.contains(w),
    })
}

fn setting_row(s: &Setting) -> Value {
    let (action, value) = match s.value.split_once('.') {
        Some(("**del", name)) => ("Delete value", name),
        Some(("**soft", name)) => ("Set if missing", name),
        Some(("**delvals", _)) => ("Delete all values", ""),
        _ => match s.value.to_lowercase().as_str() {
            "**deletevalues" => ("Delete values", ""),
            "**deletekeys" => ("Delete keys", ""),
            "**securekey" => ("Protect key", ""),
            "" if s.data.is_empty() => ("Create key", ""),
            _ => ("Set", s.value.as_str()),
        },
    };
    let data = crate::live::win::shown(&crate::live::win::Value {
        name: String::new(),
        kind: s.kind,
        size: s.data.len() as u32,
        data: s.data.clone(),
    });
    let data = match action {
        "Delete value" | "Delete all values" | "Create key" => Value::Null,
        _ if secret(value) && !s.data.is_empty() && s.kind != 4 => HIDDEN.into(),
        _ => data.into(),
    };
    json!({"key": s.key, "value": value, "data": data, "action": action})
}

/// Whom a file is for, by the folder that holds it.
pub fn target(path: &Path) -> Option<&'static str> {
    let mut parts = path
        .iter()
        .rev()
        .map(|p| p.to_string_lossy().to_lowercase());
    parts.find_map(|p| match p.as_str() {
        "machine" => Some("Computer"),
        "user" => Some("User"),
        _ => None,
    })
}

fn kind(name: &str) -> &'static str {
    match name.to_lowercase().as_str() {
        "registry.pol" => "Registry policy",
        "gpt.ini" => "Version of a policy",
        "scripts.ini" => "Scripts",
        "psscripts.ini" => "PowerShell scripts",
        "gpttmpl.inf" => "Security template",
        "audit.csv" => "Audit policy",
        "comment.cmtx" => "Comments",
        n if n.ends_with(".admx") || n.ends_with(".adml") => "Administrative template",
        n if n.ends_with(".aas") => "Software installation",
        _ => "File",
    }
}

fn walk(r: &mut Reading, folder: &Path, depth: usize, out: &mut Vec<(PathBuf, std::fs::Metadata)>) {
    for (path, m) in entries(r, T, folder) {
        if out.len() >= MOST {
            return;
        }
        if !m.is_dir() {
            out.push((path, m));
        } else if depth == 0 {
            r.unread(T, path.display().to_string(), "too many levels");
        } else {
            walk(r, &path, depth - 1, out);
        }
    }
}

fn folders(r: &mut Reading) -> Vec<PathBuf> {
    let system = file::system_root().join("System32");
    let mut all = vec![system.join("GroupPolicy"), system.join("GroupPolicyUsers")];
    const HISTORY: [&str; 3] = ["Microsoft", "Group Policy", "History"];
    let shared = match expand("%ProgramData%") {
        p if !p.starts_with('%') => PathBuf::from(p),
        _ => PathBuf::from(expand("%ALLUSERSPROFILE%")).join("Application Data"),
    };
    all.push(shared.join(HISTORY.iter().collect::<PathBuf>()));
    for user in homes(r, T) {
        let below = format!("AppData/Local/{}", HISTORY.join("/"));
        all.push(personal(&user.path, &below));
    }
    all
}

pub fn read(r: &mut Reading) {
    let all = folders(r);
    from(r, &all);
}

/// Lists the policy files below `folders` and what they set.
pub fn from(r: &mut Reading, folders: &[PathBuf]) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for folder in folders {
        walk(r, folder, DEPTH, &mut files);
    }
    if files.len() >= MOST {
        r.row_limit(T, format!("First {MOST} files are shown."));
    }
    let (mut rows, mut set, mut all) = (Vec::new(), Vec::new(), Vec::new());
    for (path, m) in files {
        let shown = path.display().to_string();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let mut row = file::facts(&m);
        row["name"] = name.clone().into();
        row["path"] = shown.clone().into();
        row["target"] = target(&path).into();
        row["gpo"] = guid(&shown).into();
        row["kind"] = kind(&name).into();
        let lower = name.to_lowercase();
        if lower == "registry.pol" {
            let got = file::read(&path, LARGEST).and_then(|b| settings(&b));
            if let Some(all) = r.take(SET, &shown, got) {
                row["items"] = all.len().into();
                for (i, s) in all.iter().enumerate() {
                    let mut s = setting_row(s);
                    s["number"] = (i + 1).into();
                    s["target"] = row["target"].clone();
                    s["gpo"] = row["gpo"].clone();
                    s["path"] = shown.clone().into();
                    set.push(s);
                }
            }
        } else if lower.ends_with(".xml") {
            let got = file::read(&path, LARGEST).and_then(|b| preferences(&b));
            if let Some(p) = r.take(T, &shown, got) {
                row["kind"] = format!("Preferences: {}", p.root).into();
                row["items"] = p.items.into();
                row["passwords"] = p.passwords.into();
                row["accounts"] = p.accounts.into();
                row["changed"] = p.changed.into();
            }
        }
        rows.push(row);
        all.push(path);
    }
    r.table(SET, set);
    r.table(T, rows);
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn entry(key: &str, value: &str, kind: u32, data: &[u8]) -> Vec<u8> {
        let mut b = utf16(&format!("[{key}\0;{value}\0;"));
        b.extend(kind.to_le_bytes());
        b.extend(utf16(";"));
        b.extend((data.len() as u32).to_le_bytes());
        b.extend(utf16(";"));
        b.extend(data);
        b.extend(utf16("]"));
        b
    }

    fn policy(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut b = b"PReg\x01\0\0\0".to_vec();
        b.extend(entries.concat());
        b
    }

    #[test]
    fn a_registry_policy_is_read_and_a_cut_one_is_refused() {
        let one = 1u32.to_le_bytes();
        let b = policy(&[
            entry(r"Software\Test", "On", 4, &one),
            entry(r"Software\Test", "**del.Off", 1, &utf16(" \0")),
            entry(r"Software\Test", "DefaultPassword", 1, &utf16("hunter2\0")),
        ]);
        let all = settings(&b).unwrap();
        let rows: Vec<Value> = all.iter().map(setting_row).collect();
        assert_eq!(rows[0]["data"], "1");
        assert_eq!(rows[0]["action"], "Set");
        assert_eq!(rows[1]["action"], "Delete value");
        assert_eq!(rows[1]["value"], "Off");
        assert_eq!(rows[2]["data"], HIDDEN);
        assert!(!format!("{rows:?}").contains("hunter2"));
        for cut in 9..b.len() {
            if let Ok(some) = settings(&b[..cut]) {
                assert!(some.len() < all.len());
            }
        }
        assert!(settings(b"PReg\x02\0\0\0").is_err());
        assert_eq!(settings(&policy(&[])), Ok(Vec::new()));
        let mut long = policy(&[entry("k", "v", 4, &one)]);
        let size = long.len() - 12;
        long[size..size + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(settings(&long).is_err());
    }

    #[test]
    fn a_preference_file_tells_accounts_and_never_a_password() {
        let xml = br#"<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{1}"><User name="old" changed="2026-01-02 03:04:05">
<Properties action="U" cpassword="c2VjcmV0" userName="ann &amp; co"/></User>
<User name="b" changed="2026-02-02 03:04:05"><Properties cpassword="" userName="bob"/></User>
</Groups>"#;
        let p = preferences(xml).unwrap();
        assert_eq!((p.root.as_str(), p.items, p.passwords), ("Groups", 2, 1));
        assert_eq!(p.accounts, ["ann & co", "bob"]);
        assert_eq!(p.changed.as_deref(), Some("2026-02-02 03:04:05"));
        assert!(!format!("{p:?}").contains("c2VjcmV0"));
        assert!(preferences(b"").is_err());
        assert!(preferences(b"<a><b></a>").is_err());
    }

    #[test]
    fn a_policy_file_is_told_by_its_folder() {
        let at = |p: &str| target(&p.split('/').collect::<PathBuf>());
        assert_eq!(
            at("x/Machine/Preferences/Groups/Groups.xml"),
            Some("Computer")
        );
        assert_eq!(at("x/{1}/User/registry.pol"), Some("User"));
        assert_eq!(at("x/gpt.ini"), None);
        assert_eq!(kind("GptTmpl.inf"), "Security template");
    }
}
