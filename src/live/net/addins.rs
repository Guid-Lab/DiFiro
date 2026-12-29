//! UI-27. Add-ins of the mail programs and the programs registered for mail
//! addresses. A registration does not show that it was used.
use super::{exists, homes, label, newest_first, profiles, signed_in, unread};
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::hash;
use crate::live::page::{Tab, tab};
use crate::live::reading::{Reading, time, windows};
use crate::live::win::{Key, Root, number, text};
use crate::pshist::redact;
use crate::web::{self, columns::JSON_BYTES_MAX};
use serde_json::{Value, json};
use std::path::Path;

pub const ADDINS: &[Tab] = &[
    tab(Spec {
        id: "thunderbird",
        title: "Thunderbird",
        rows: "/tables/thunderbird",
        key: &["/key"],
        fields: &[
            spec::text("Name", 210, "/name"),
            spec::text("Kind", 88, "/kind"),
            spec::text("Version", 76, "/version"),
            spec::text("Location", 120, "/location"),
            spec::text("State", 160, "/state"),
            spec::yes("Visible", 66, "/visible"),
            spec::utc("Installed", "/installed").or(Missing::None),
            spec::utc("Updated", "/updated").or(Missing::None),
            spec::text("ID", 260, "/id").hidden(),
            spec::hash("ID SHA-256", "/id_sha256"),
            spec::list("Permissions", 190, "/permissions").hidden(),
            spec::list("Optional Permissions", 190, "/optional").hidden(),
            spec::list("Hosts", 160, "/hosts").hidden(),
            spec::text("Package", 104, "/package")
                .hidden()
                .or(Missing::NotChecked),
            spec::text("Package Path", 360, "/path").hidden(),
            spec::yes("Reversed Times", 110, "/reversed").hidden(),
            spec::text("Profile", 160, "/profile").hidden(),
            spec::text("Account", 110, "/user").hidden(),
        ],
        sort: Some("-Installed"),
    }),
    tab(Spec {
        id: "outlook",
        title: "Outlook",
        rows: "/tables/outlook",
        key: &["/place", "/id"],
        fields: &[
            spec::text("Name", 230, "/name"),
            spec::number("Load Behavior", 110, "/load"),
            spec::text("Meaning", 230, "/meaning").or(Missing::NotChecked),
            spec::utc("Key Last Write", "/written"),
            spec::text("Result", 170, "/result"),
            spec::text("Scope", 130, "/scope"),
            spec::text("File", 420, "/file"),
            spec::text("ID", 260, "/id").hidden(),
            spec::hash("ID SHA-256", "/id_sha256"),
            spec::text("Description", 260, "/description").hidden(),
            spec::text("Registry Key", 480, "/place").hidden(),
        ],
        sort: Some("-Key Last Write"),
    }),
    tab(Spec {
        id: "programs",
        title: "Mail programs",
        rows: "/tables/programs",
        key: &["/place", "/name"],
        fields: &[
            spec::text("Name", 210, "/name"),
            spec::text("Scope", 130, "/scope"),
            spec::list("Chosen By", 130, "/chosen").or(Missing::None),
            spec::text("Handler ID", 200, "/handler"),
            spec::text("Command", 420, "/command"),
            spec::utc("Key Last Write", "/written"),
            spec::text("Registry Key", 480, "/place").hidden(),
        ],
        sort: Some("Name"),
    }),
];

const NOTE: &str = "Installed does not mean used. The registry of an account can be read only while the account is signed in.";
const ADDINS_KEY: &str = r"Microsoft\Office\Outlook\Addins";
const VIRTUAL: &str = r"SOFTWARE\Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software";
const CHOICE: &str =
    r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\mailto\UserChoice";

#[derive(Clone)]
/// A `Software` key: the hive, its path there and the name of its scope.
struct Software {
    root: Root,
    /// Empty, or the SID with a backslash.
    hive: String,
    path: String,
    scope: String,
}

impl Software {
    fn open(&self, path: &str) -> std::result::Result<Key, u32> {
        Key::open(self.root, &format!("{}{path}", self.hive))
    }

    fn below(&self, path: &str) -> std::result::Result<Key, u32> {
        self.open(&format!(r"{}\{path}", self.path))
    }

    fn place(&self, path: &str) -> String {
        let root = match self.root {
            Root::Users => "HKEY_USERS",
            _ => "HKEY_LOCAL_MACHINE",
        };
        format!(r"{root}\{}{}\{path}", self.hive, self.path)
    }
}

fn texts(v: &Value) -> Vec<&str> {
    let all = v.as_array().into_iter().flatten();
    all.filter_map(Value::as_str).collect()
}

fn millis(v: &Value) -> Option<String> {
    web::prtime_utc(v.as_i64()?.checked_mul(1000)?)
}

fn state(a: &Value) -> Option<String> {
    let on = |name: &str| a[name] == true;
    let mut all = vec![if a["active"].as_bool()? {
        "Active"
    } else {
        "Not active"
    }];
    for (name, text) in [
        ("userDisabled", "disabled by the account"),
        ("appDisabled", "disabled by the program"),
        ("softDisabled", "disabled by the block list"),
        ("pendingUninstall", "waits for removal"),
    ] {
        if on(name) {
            all.push(text);
        }
    }
    Some(all.join(", "))
}

fn location(code: &str) -> &str {
    match code {
        "app-profile" => "Profile",
        "app-global" => "Program folder",
        "app-builtin" | "app-builtin-addons" => "Built in",
        "app-system-addons" | "app-system-defaults" => "Program component",
        "app-system-profile" => "Program component, profile",
        "app-system-local" | "app-system-share" => "Shared folder",
        "app-temporary" => "Temporary",
        "winreg-app-global" => "Registry, computer",
        "winreg-app-user" => "Registry, account",
        other => other,
    }
}

fn addon(a: &Value, p: &profiles::Profile) -> Option<Value> {
    let id = a["id"].as_str()?;
    let at = a["location"].as_str().unwrap_or_default();
    let path = a["path"].as_str();
    let found = path
        .map(Path::new)
        .filter(|p| p.is_absolute())
        .and_then(|p| exists(p).ok())
        .map(|m| if m.is_some() { "Present" } else { "Missing" });
    let (installed, updated) = (&a["installDate"], &a["updateDate"]);
    Some(json!({
        "key": format!("{}|{at}|{id}", p.path.display()),
        "id": id,
        "id_sha256": hash(id.as_bytes()),
        "name": a["defaultLocale"]["name"],
        "kind": a["type"].as_str().map(label),
        "version": a["version"],
        "location": location(at),
        "state": state(a),
        "visible": a["visible"],
        "installed": millis(installed),
        "updated": millis(updated),
        "reversed": installed.as_u64().zip(updated.as_u64()).map(|(i, u)| u < i),
        "permissions": texts(&a["userPermissions"]["permissions"]),
        "hosts": texts(&a["userPermissions"]["origins"]),
        "optional": texts(&a["optionalPermissions"]["permissions"]),
        "package": found,
        "path": path,
        "profile": p.name,
        "user": p.user,
    }))
}

fn addons(raw: &[u8], p: &profiles::Profile) -> std::result::Result<Vec<Value>, String> {
    let file: Value = serde_json::from_slice(raw).map_err(|_| "damaged")?;
    let all = file["addons"].as_array().ok_or("unknown layout")?;
    Ok(all.iter().filter_map(|a| addon(a, p)).collect())
}

fn thunderbird(r: &mut Reading) {
    const TABLE: &str = "thunderbird";
    let mut rows = Vec::new();
    for user in homes(r, TABLE) {
        let (all, failed) = profiles::thunderbird(&user);
        for (source, why) in failed {
            r.unread(TABLE, source, why);
        }
        for p in all {
            let path = p.path.join("extensions.json");
            let got = profiles::bytes(&path, JSON_BYTES_MAX)
                .and_then(|b| b.map_or(Ok(Vec::new()), |b| addons(&b, &p)));
            rows.extend(
                r.take(TABLE, path.display().to_string(), got)
                    .into_iter()
                    .flatten(),
            );
        }
    }
    newest_first(&mut rows, "installed");
    r.table(TABLE, rows);
}

/// Microsoft Learn, Registry entries for VSTO Add-ins, LoadBehavior.
fn meaning(load: u64) -> &'static str {
    match load {
        0 => "Not loaded at startup, not loaded",
        1 => "Not loaded at startup, loaded",
        2 => "Load at startup, not loaded",
        3 => "Load at startup, loaded",
        8 => "Load on demand, not loaded",
        9 => "Load on demand, loaded",
        16 => "Load once, then on demand",
        _ => "Unknown value",
    }
}

fn result(load: Option<u64>, manifest: bool) -> &'static str {
    match load {
        None => "No load behavior",
        Some(0..=3 | 8 | 9 | 16) if manifest => "VSTO add-in",
        Some(0..=3 | 8 | 9 | 16) => "COM add-in or partial",
        Some(_) => "Unknown load behavior",
    }
}

/// The library of a COM add-in: ProgID, CLSID, InprocServer32.
fn library(s: &Software, id: &str) -> Option<String> {
    let open = |path: String| s.below(&format!(r"Classes\{path}")).ok();
    let class = text(&open(format!(r"{id}\CLSID"))?, "")?;
    text(&open(format!(r"CLSID\{class}\InprocServer32"))?, "")
}

fn outlook(r: &mut Reading, s: &Software, rows: &mut Vec<Value>) {
    let place = s.place(ADDINS_KEY);
    let list = match s.below(ADDINS_KEY) {
        Err(2 | 3) => return,
        got => got.and_then(|k| Ok((k.subkeys()?, k))).map_err(windows),
    };
    let Some((keys, list)) = r.take("outlook", place.clone(), list) else {
        return;
    };
    for k in keys {
        let mut row = json!({
            "place": place, "scope": s.scope, "id": k.name, "name": k.name,
            "id_sha256": hash(k.name.as_bytes()), "written": time(k.written),
        });
        match list.child(&k.name) {
            Err(e) => {
                row["load"] = unread(&windows(e));
                row["result"] = "Read failed".into();
            }
            Ok(key) => {
                let load = number(&key, "LoadBehavior");
                let manifest = text(&key, "Manifest");
                row["load"] = load.into();
                row["meaning"] = load.map(meaning).into();
                row["result"] = result(load, manifest.is_some()).into();
                row["file"] = manifest.or_else(|| library(s, &k.name)).into();
                row["description"] = text(&key, "Description").into();
                if let Some(name) = text(&key, "FriendlyName") {
                    row["name"] = name.into();
                }
            }
        }
        rows.push(row);
    }
}

/// Programs that registered themselves for `mailto:` addresses.
fn programs(r: &mut Reading, s: &Software, rows: &mut Vec<Value>) {
    let place = s.place("RegisteredApplications");
    let list = match s.below("RegisteredApplications") {
        Err(2 | 3) => return,
        got => got.and_then(|k| Ok((k.values()?, k))).map_err(windows),
    };
    let Some((values, list)) = r.take("programs", place.clone(), list) else {
        return;
    };
    let Some(set) = r.take("programs", place.clone(), redact::load(None)) else {
        return;
    };
    for v in values {
        // The path starts at the root of the same hive.
        let Some(at) = text(&list, &v.name) else {
            continue;
        };
        let Some((abilities, links)) = s.open(&at).ok().and_then(|k| {
            let links = k.child("UrlAssociations").ok()?;
            Some((k, links))
        }) else {
            continue;
        };
        let Some(handler) = text(&links, "mailto") else {
            continue;
        };
        let command = format!(r"Classes\{handler}\shell\open\command");
        let command = s.below(&command).ok().and_then(|k| text(&k, ""));
        let title = text(&abilities, "ApplicationName").filter(|n| !n.starts_with('@'));
        rows.push(json!({
            "place": place, "scope": s.scope, "name": v.name, "handler": handler,
            "command": command.map(|c| if set.hit(&c).is_some() { "[withheld]".into() } else { c }),
            "written": links.info().ok().map(|i| time(i.2)),
            "details": [{"name": "Program Name", "value": title}],
        }));
    }
}

fn registry(r: &mut Reading) {
    let (mut addins, mut handlers, mut chosen) = (Vec::new(), Vec::new(), Vec::new());
    let mut all = [
        ("SOFTWARE".to_owned(), "Computer"),
        (r"SOFTWARE\WOW6432Node".into(), "Computer, 32-bit"),
        (VIRTUAL.into(), "Computer, Office"),
        (
            format!(r"{VIRTUAL}\WOW6432Node"),
            "Computer, Office, 32-bit",
        ),
    ]
    .map(|(path, scope)| Software {
        root: Root::LocalMachine,
        hive: String::new(),
        path,
        scope: scope.into(),
    })
    .to_vec();
    for (user, root) in signed_in(r, "outlook") {
        for path in ["Software", r"Software\WOW6432Node"] {
            all.push(Software {
                root: Root::Users,
                hive: format!(r"{}\", user.sid),
                path: path.into(),
                scope: user.name.clone(),
            });
        }
        let choice = root.child(CHOICE).ok().and_then(|k| text(&k, "ProgId"));
        chosen.extend(choice.map(|c| (user.name, c)));
    }
    for s in &all {
        outlook(r, s, &mut addins);
        programs(r, s, &mut handlers);
    }
    for row in &mut handlers {
        row["chosen"] = chosen_by(row["handler"].as_str().unwrap_or_default(), &chosen);
    }
    newest_first(&mut addins, "written");
    r.table("outlook", addins);
    r.table("programs", handlers);
}

fn chosen_by(handler: &str, all: &[(String, String)]) -> Value {
    let names = all
        .iter()
        .filter(|(_, c)| c.eq_ignore_ascii_case(handler))
        .map(|(name, _)| name)
        .collect::<Vec<_>>();
    if names.is_empty() {
        Value::Null
    } else {
        json!(names)
    }
}

pub fn addins(_: &str) -> Result<Value> {
    let mut r = Reading::new("addins");
    thunderbird(&mut r);
    registry(&mut r);
    r.note("outlook", NOTE);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::net::accounts_are_said;
    use std::path::PathBuf;

    #[test]
    fn thunderbird_list_and_a_damaged_one() {
        let p = profiles::Profile {
            user: "lab".into(),
            browser: "Thunderbird",
            name: "default".into(),
            path: PathBuf::from("p"),
            firefox: true,
        };
        let raw = json!({"schemaVersion": 37, "addons": [{
            "id": "a@lab.test", "type": "extension", "version": "1.2",
            "location": "app-profile", "visible": true, "active": false,
            "userDisabled": true, "installDate": 1_750_000_001_000u64,
            "updateDate": 1_750_000_000_000u64,
            "defaultLocale": {"name": "Lab"},
            "userPermissions": {"permissions": ["messagesRead"], "origins": []}
        }, {"version": "1"}]});
        let rows = addons(raw.to_string().as_bytes(), &p).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["state"], "Not active, disabled by the account");
        assert_eq!(rows[0]["reversed"], true);
        assert_eq!(rows[0]["updated"], "2025-06-15T15:06:40.0000000Z");
        assert_eq!(rows[0]["permissions"], json!(["messagesRead"]));
        assert!(addons(b"{", &p).is_err() && addons(b"{}", &p).is_err());
    }

    #[test]
    fn registrations_of_outlook() {
        assert_eq!(result(Some(3), true), "VSTO add-in");
        assert_eq!(result(None, true), "No load behavior");
        assert_eq!(result(Some(7), false), "Unknown load behavior");
        assert_eq!(meaning(3), "Load at startup, loaded");
        let all = [("lab".to_owned(), "Mail.Url.1".to_owned())];
        assert_eq!(chosen_by("mail.url.1", &all), json!(["lab"]));
        assert_eq!(chosen_by("other", &all), Value::Null);
        let v = addins("").unwrap();
        assert!(accounts_are_said(&v, "outlook"));
    }
}
