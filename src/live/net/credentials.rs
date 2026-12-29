//! UI-27. Stored credentials as metadata: the Credential Manager of the current
//! account, and credential files, saved logins, mail accounts and password
//! stores of every account.
use super::accounts::{self, NONE, PRESENT};
use super::{browsers, homes, newest_first, signed_in, under, vaults};
use crate::Result;
use crate::cred::{files, live};
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::file::{PROFILES, User, list, system_root};
use crate::live::folders;
use crate::live::page::{Tab, tab};
use crate::live::reading::Reading;
use crate::live::win::{Key, Root, expand, text};
use crate::web::{MASK, redact_url};
use serde_json::{Value, json};

const ALL: &str = "all_credentials";

pub const CREDENTIALS: &[Tab] = &[
    tab(Spec {
        id: ALL,
        title: "All",
        rows: "/tables/all_credentials",
        key: &["/key"],
        fields: &[
            spec::text("Target", 340, "/target").or(Missing::None),
            spec::text("Source", 150, "/source"),
            spec::text("Kind", 160, "/kind"),
            spec::text("Login Name", 160, "/login").or(Missing::None),
            spec::text("Secret", 130, "/secret"),
            spec::utc("Changed", "/changed").or(Missing::None),
            spec::text("Account", 120, "/user"),
            spec::text("Location", 420, "/location"),
        ],
        sort: Some("-Changed"),
    }),
    tab(Spec {
        id: "manager",
        title: "Credential Manager",
        rows: "/tables/manager",
        key: &["/key"],
        fields: &[
            spec::text("Target", 366, "/target"),
            spec::text("Kind", 160, "/kind"),
            spec::text("Persistence", 130, "/persistence"),
            spec::utc("Last Written", "/written"),
            spec::size("Stored Length", 118, "/length"),
            spec::text("User Name", 100, "/user_name"),
            spec::text("Comment", 90, "/comment").hidden(),
            spec::number("Attributes", 90, "/attributes").hidden(),
            spec::number("Flags", 70, "/flags").hidden(),
        ],
        sort: Some("-Last Written"),
    }),
    tab(Spec {
        id: "files",
        title: "Stored files",
        rows: "/tables/files",
        key: &["/path"],
        fields: &[
            spec::text("Path", 420, "/path"),
            spec::text("Kind", 130, "/kind"),
            spec::size("Size", 78, "/size"),
            spec::text("State", 116, "/state"),
            spec::utc("Created", "/created"),
            spec::utc("Written", "/written"),
            spec::text("Account", 110, "/user"),
            spec::hash("File SHA-256", "/sha256"),
            spec::utc("Accessed", "/accessed").hidden(),
            spec::text("Attributes", 160, "/attributes").hidden(),
        ],
        sort: Some("-Written"),
    }),
    accounts::TAB,
    vaults::TAB,
];

const NOTE: &str = "Metadata only. DiFiro does not read or show the stored value.";

fn kind(k: u32) -> &'static str {
    match k {
        1 => "Generic",
        2 => "Domain password",
        3 => "Domain certificate",
        4 => "Domain visible password",
        5 => "Generic certificate",
        6 => "Domain extended",
        _ => "Unknown",
    }
}

fn persistence(p: u32) -> &'static str {
    match p {
        1 => "Logon session",
        2 => "This computer",
        3 => "Enterprise",
        _ => "Unknown",
    }
}

fn state(code: &str) -> &'static str {
    match code {
        "read" => "Header read",
        "not_expected" => "No own header",
        _ => "Unknown header",
    }
}

fn why(code: &str) -> &'static str {
    match code {
        "cred_reparse" => "It is a link and was not followed.",
        "cred_unexpected_dir" => "The folder is deeper than the known layout.",
        "cred_file_too_large" => "The file is larger than the reading limit.",
        c if c.starts_with("dpapi_") => "The DPAPI header has an unknown layout.",
        _ => "The file could not be read.",
    }
}

fn manager(entries: Vec<live::EntryView>) -> Vec<Value> {
    let present = |yes: bool| yes.then_some("Present");
    let row = |(i, e): (usize, live::EntryView)| {
        // A target of a program may be an address with a password in it.
        let target = if e.target.contains("://") {
            redact_url(&e.target).0.replace(MASK, "[withheld]")
        } else {
            e.target
        };
        json!({
            "key": format!("{i}:{target}"), "target": target,
            "kind": kind(e.kind), "persistence": persistence(e.persist),
            "written": e.last_written_utc, "length": e.secret_length,
            "user_name": present(e.user_name_present), "comment": present(e.comment_present),
            "attributes": e.attribute_count, "flags": e.flags,
        })
    };
    entries.into_iter().enumerate().map(row).collect()
}

/// Accounts of the system keep credentials as well.
fn system_homes(r: &mut Reading) -> Vec<User> {
    let root = system_root();
    [
        ("SYSTEM", "S-1-5-18", "System32/config/systemprofile"),
        ("LOCAL SERVICE", "S-1-5-19", "ServiceProfiles/LocalService"),
        (
            "NETWORK SERVICE",
            "S-1-5-20",
            "ServiceProfiles/NetworkService",
        ),
    ]
    .into_iter()
    .filter_map(|(name, sid, at)| {
        let key = format!(r"{PROFILES}\{sid}");
        let home = Key::open(Root::LocalMachine, &key).ok();
        let home = home.and_then(|k| text(&k, "ProfileImagePath"));
        let path = home.map_or_else(|| under(root.as_ref(), at), |p| expand(&p).into());
        let place = path.display().to_string();
        r.take("files", place, list(&path))?;
        folders::has_data(&path).then(|| User {
            name: name.into(),
            sid: sid.into(),
            path,
        })
    })
    .collect()
}

fn stored(r: &mut Reading, users: &[User]) -> Vec<Value> {
    let mut rows = Vec::new();
    for u in users {
        let Ok(got) = files::report(&u.path) else {
            let place = u.path.display().to_string();
            r.unread(
                "files",
                place,
                "The profile has no readable AppData folder.",
            );
            continue;
        };
        for f in got.findings {
            let place = f.text.split(": ").next().unwrap_or_default();
            r.unread(
                "files",
                under(&u.path, place).display().to_string(),
                why(f.code),
            );
        }
        rows.extend(got.files.into_iter().map(|f| {
            json!({
                "path": under(&u.path, &f.path), "kind": super::label(f.kind), "size": f.size,
                "state": state(f.dpapi_state), "created": f.created_utc,
                "written": f.written_utc, "accessed": f.accessed_utc, "sha256": f.sha256,
                "attributes": f.attributes, "user": u.name,
            })
        }));
    }
    r.table("files", rows.clone());
    rows
}

/// What every source gave, in the same columns.
#[derive(Default)]
struct Sources {
    manager: Vec<Value>,
    files: Vec<Value>,
    logins: Vec<Value>,
    mail: Vec<Value>,
    vaults: Vec<Value>,
}

const NOT_OPENED: &str = "Not opened";

impl Sources {
    fn all(self) -> Vec<Value> {
        let mut out = Vec::new();
        for e in self.manager {
            let secret = e["length"].as_u64().is_some_and(|n| n > 0);
            out.push(json!({
                "source": "Credential Manager", "kind": e["kind"], "target": e["target"],
                "login": e["user_name"], "secret": if secret { PRESENT } else { NONE },
                "changed": e["written"], "user": "Current account",
                "location": "Credential Manager",
            }));
        }
        for f in self.files {
            out.push(json!({
                "source": "Credential files", "kind": f["kind"], "secret": NOT_OPENED,
                "changed": f["written"], "user": f["user"], "location": f["path"],
            }));
        }
        for l in self.logins {
            let changed = ["changed", "created"].iter().map(|n| &l[*n]);
            out.push(json!({
                "source": l["browser"], "kind": "Saved login", "target": l["origin"],
                "login": l["user_name"],
                "secret": if l["never_save"] == true { "Not stored" } else { PRESENT },
                "changed": changed.into_iter().find(|t| !t.is_null()),
                "user": l["user"], "location": l["location"],
            }));
        }
        for m in self.mail {
            let target = ["server", "address", "name"].iter().map(|n| &m[*n]);
            out.push(json!({
                "source": m["program"],
                "kind": format!("{} account", m["protocol"].as_str().unwrap_or("Mail")),
                "target": target.into_iter().find(|t| !t.is_null()),
                "login": if m["login"].is_null() { &m["address"] } else { &m["login"] },
                "secret": m["secret"], "changed": m["written"],
                "user": m["user"], "location": m["location"],
            }));
        }
        for v in self.vaults {
            let path = v["path"].as_str().unwrap_or_default();
            let name = path.rsplit(['\\', '/']).next();
            out.push(json!({
                "source": v["program"], "kind": v["kind"], "target": name,
                "secret": if v["state"] == "Missing" { "Missing" } else { NOT_OPENED },
                "changed": v["modified"], "user": v["user"], "location": path,
            }));
        }
        for (i, row) in out.iter_mut().enumerate() {
            row["key"] = i.to_string().into();
        }
        newest_first(&mut out, "changed");
        out
    }
}

pub fn credentials(_: &str) -> Result<Value> {
    let mut r = Reading::new("credentials");
    let mut all = Sources::default();
    match live::report() {
        Ok(got) => {
            all.manager = manager(got.entries);
            r.table("manager", all.manager.clone());
        }
        Err(_) => {
            r.table("manager", Vec::new());
            r.unread(
                "manager",
                "Credential Manager",
                "Windows did not return the list.",
            );
        }
    }
    let mut users = homes(&mut r, "files");
    users.extend(system_homes(&mut r));
    all.files = stored(&mut r, &users);
    let keys = signed_in(&mut r, "mail_accounts");
    all.mail = accounts::read(&mut r, &keys);
    all.vaults = vaults::read(&mut r, &keys);
    all.logins = browsers::saved_logins(&mut r, ALL);
    r.table(ALL, all.all());
    r.note(ALL, "One list of what the other tabs and the saved logins of browsers show. No secret is decrypted, shown or kept.");
    r.note("manager", NOTE);
    r.note(
        "manager",
        "The list belongs to the account that runs DiFiro. Windows gives no list of other accounts.",
    );
    r.note("files", NOTE);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::sample::dir;
    use crate::web::profile::tests::folder;

    #[test]
    fn entries_are_in_english_and_hide_a_password_in_an_address() {
        let mut all = live::report_with(live::sample(), 0).entries;
        all[0].target = "git:https://anna:hunter2@git.example/x".into();
        let rows = json!(manager(all));
        let text = rows.to_string();
        assert!(!text.contains("hunter2") && text.is_ascii(), "{text}");
        assert!(rows[0]["kind"].is_string());
    }

    #[test]
    fn files_of_an_account_are_listed_and_a_broken_one_is_named() {
        let d = dir("live-credentials");
        let store = folder(&d, "AppData/Local/Microsoft/Credentials");
        std::fs::write(store.join("0123456789ABCDEF0123456789ABCDEF"), "short").unwrap();
        let user = |path: &std::path::Path| User {
            name: "anna".into(),
            sid: String::new(),
            path: path.into(),
        };
        let mut r = Reading::new("credentials");
        stored(&mut r, &[user(&d.0), user(&d.0.join("none"))]);
        let v = r.finish().unwrap();
        let row = &v["tables"]["files"][0];
        assert_eq!(
            (&row["kind"], &row["size"]),
            (&json!("Credential"), &json!(5))
        );
        assert_eq!(row["state"], "Unknown header");
        let unread = v["unread"].as_array().unwrap();
        assert_eq!(unread.len(), 2);
        assert!(unread[0]["source"].as_str().unwrap().ends_with("CDEF"));
        let v = credentials("").unwrap();
        assert!(v["tables"]["manager"].is_array());
    }

    #[test]
    fn the_common_list_names_every_source_and_no_secret() {
        use crate::web::columns::tests::{CANARIES, logins_json};
        let d = dir("live-credentials-all");
        let at = folder(&d, "AppData/Roaming/Mozilla/Firefox/Profiles/x.default");
        std::fs::write(at.join("logins.json"), logins_json()).unwrap();
        let profile = crate::live::net::profiles::Profile {
            user: "anna".into(),
            browser: "Firefox",
            name: "x".into(),
            path: at.clone(),
            firefox: true,
        };
        let mut r = Reading::new("credentials");
        let set = crate::web::columns::set_from(None).unwrap();
        let logins = browsers::logins_of(&mut r, ALL, &[profile], &set);
        assert!(!logins.is_empty());
        let place = at.display().to_string();
        assert!(logins.iter().all(|l| l["location"] == place.as_str()));
        let count = logins.len();
        let all = Sources {
            manager: manager(live::report_with(live::sample(), 0).entries),
            files: vec![json!({ "kind": "Credential", "path": "C:/c", "user": "anna" })],
            logins,
            mail: vec![json!({
                "program": "Outlook", "protocol": "IMAP", "server": "imap.example.test",
                "address": "anna@example.test", "secret": NONE,
            })],
            vaults: vec![json!({
                "program": "KeePass", "path": r"C:\Users\anna\main.kdbx", "state": "Found",
            })],
        };
        let expected = all.manager.len() + count + 3;
        let rows = all.all();
        assert_eq!(rows.len(), expected);
        let of = |name: &str| rows.iter().find(|r| r["source"] == name).unwrap();
        assert_eq!(of("Outlook")["login"], "anna@example.test");
        assert_eq!(of("Outlook")["kind"], "IMAP account");
        assert_eq!(of("KeePass")["target"], "main.kdbx");
        assert_eq!(of("KeePass")["secret"], NOT_OPENED);
        assert_eq!(of("Firefox")["secret"], PRESENT);
        let text = json!(rows).to_string();
        for canary in CANARIES {
            assert!(!text.contains(canary), "{canary}");
        }
    }
}
