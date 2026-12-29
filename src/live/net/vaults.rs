//! UI-27. Places where programs keep passwords, keys and tokens. Only the
//! existence, size and times are read. Of settings only the paths they name.
use super::accounts::{address, leaves};
use super::{documents, entries, exists, homes, label, newest_first, place};
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::file::{self, User};
use crate::live::folders::personal;
use crate::live::page::{Tab, tab};
use crate::live::reading::{Reading, time, windows};
use crate::live::startup::decode;
use crate::live::win::Key;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs::Metadata;
use std::path::{Path, PathBuf};

const TABLE: &str = "password_stores";

pub const TAB: Tab = tab(Spec {
    id: "password_stores",
    title: "Password stores",
    rows: "/tables/password_stores",
    key: &["/key"],
    fields: &[
        spec::text("Path", 420, "/path"),
        spec::text("Program", 140, "/program"),
        spec::text("Kind", 170, "/kind"),
        spec::text("State", 100, "/state"),
        spec::size("Size", 78, "/size").or(Missing::NotApplicable),
        spec::utc("Modified", "/modified").or(Missing::None),
        spec::utc("Created", "/created").or(Missing::None),
        spec::text("Found In", 190, "/source"),
        spec::text("Account", 110, "/user"),
        spec::number("Items", 64, "/items")
            .hidden()
            .or(Missing::NotApplicable),
    ],
    sort: Some("-Modified"),
});

const NOTE: &str = "Only the place, size and times are read. No database, key or token is opened. \
    A file that may hold a password is listed even when it holds none.";

const DATABASE: &str = "Password database";
const PASSWORDS: &str = "May hold passwords";
const TOKENS: &str = "May hold tokens";
const KEY: &str = "Private key";
const MASTER: &str = "Windows master key";
const SETTINGS: &str = "Settings";
const SESSIONS: &str = "Saved sessions";

/// Program, kind and path below the profile. `*` stands for any text in one name.
const KNOWN: &[(&str, &str, &str)] = &[
    (
        "KeePass",
        SETTINGS,
        "AppData/Roaming/KeePass/KeePass.config.xml",
    ),
    (
        "KeePassXC",
        SETTINGS,
        "AppData/Roaming/KeePassXC/keepassxc.ini",
    ),
    (
        "KeePassXC",
        SETTINGS,
        "AppData/Local/KeePassXC/keepassxc.ini",
    ),
    ("Bitwarden", DATABASE, "AppData/Roaming/Bitwarden/data.json"),
    (
        "Bitwarden",
        DATABASE,
        "AppData/Local/Packages/8bitSolutionsLLC.bitwardendesktop_*/LocalCache/Roaming/Bitwarden/data.json",
    ),
    (
        "1Password",
        DATABASE,
        "AppData/Local/1Password/data/1password*.sqlite",
    ),
    ("LastPass", DATABASE, "AppData/LocalLow/LastPass/*.slps"),
    ("LastPass", DATABASE, "AppData/LocalLow/LastPass/*.sxml"),
    ("Dashlane", DATABASE, "AppData/Roaming/Dashlane/profiles/*"),
    ("RoboForm", DATABASE, "AppData/Local/RoboForm/Profiles/*"),
    (
        "FileZilla",
        PASSWORDS,
        "AppData/Roaming/FileZilla/sitemanager.xml",
    ),
    (
        "FileZilla",
        PASSWORDS,
        "AppData/Roaming/FileZilla/recentservers.xml",
    ),
    (
        "FileZilla",
        PASSWORDS,
        "AppData/Roaming/FileZilla/filezilla.xml",
    ),
    ("WinSCP", PASSWORDS, "AppData/Roaming/WinSCP.ini"),
    (
        "mRemoteNG",
        PASSWORDS,
        "AppData/Roaming/mRemoteNG/confCons.xml",
    ),
    (
        "Remote Desktop Connection Manager",
        SETTINGS,
        "AppData/Local/Microsoft/Remote Desktop Connection Manager/RDCMan.settings",
    ),
    ("OpenSSH", KEY, ".ssh/id_*"),
    ("OpenSSH", KEY, ".ssh/*.pem"),
    ("OpenSSH", KEY, ".ssh/*.key"),
    ("PuTTY", KEY, ".ssh/*.ppk"),
    (
        "GnuPG",
        KEY,
        "AppData/Roaming/gnupg/private-keys-v1.d/*.key",
    ),
    ("AWS CLI", PASSWORDS, ".aws/credentials"),
    ("AWS CLI", TOKENS, ".aws/sso/cache/*.json"),
    ("Azure CLI", TOKENS, ".azure/msal_token_cache.*"),
    ("Azure CLI", TOKENS, ".azure/accessTokens.json"),
    (
        "Google Cloud CLI",
        TOKENS,
        "AppData/Roaming/gcloud/credentials.db",
    ),
    (
        "Google Cloud CLI",
        TOKENS,
        "AppData/Roaming/gcloud/access_tokens.db",
    ),
    (
        "Google Cloud CLI",
        TOKENS,
        "AppData/Roaming/gcloud/application_default_credentials.json",
    ),
    ("Kubernetes", TOKENS, ".kube/config"),
    ("Docker", TOKENS, ".docker/config.json"),
    ("Git", PASSWORDS, ".git-credentials"),
    ("Git", PASSWORDS, ".config/git/credentials"),
    ("GitHub CLI", TOKENS, "AppData/Roaming/GitHub CLI/hosts.yml"),
    ("Network logins", PASSWORDS, ".netrc"),
    ("Network logins", PASSWORDS, "_netrc"),
    ("npm", TOKENS, ".npmrc"),
    ("PyPI", TOKENS, ".pypirc"),
    ("Maven", PASSWORDS, ".m2/settings.xml"),
    ("NuGet", PASSWORDS, "AppData/Roaming/NuGet/NuGet.Config"),
    (
        "Subversion",
        PASSWORDS,
        "AppData/Roaming/Subversion/auth/svn.simple/*",
    ),
    (
        "PostgreSQL",
        PASSWORDS,
        "AppData/Roaming/postgresql/pgpass.conf",
    ),
    ("MySQL", PASSWORDS, "AppData/Roaming/MySQL/.mylogin.cnf"),
    (
        "Windows",
        MASTER,
        "AppData/Roaming/Microsoft/Protect/S-1-*/*-*-*-*-*",
    ),
];

/// Endings of files, or of folders where `true`, among the documents of an account.
const ENDINGS: &[(&str, &str, &str, bool)] = &[
    ("kdbx", "KeePass", DATABASE, false),
    ("kdb", "KeePass", DATABASE, false),
    ("psafe3", "Password Safe", DATABASE, false),
    ("agilekeychain", "1Password", DATABASE, true),
    ("opvault", "1Password", DATABASE, true),
    ("enpassdb", "Enpass", DATABASE, false),
    ("ppk", "PuTTY", KEY, false),
    ("p12", "Certificate", KEY, false),
    ("pfx", "Certificate", KEY, false),
];

/// Whether `name` fits `pattern`, where `*` is any text. Case does not matter.
fn fits(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (pattern.to_lowercase(), name.to_lowercase());
    let mut parts = pattern.split('*');
    let Some(mut rest) = name.strip_prefix(parts.next().unwrap_or_default()) else {
        return false;
    };
    let mut parts: Vec<_> = parts.collect();
    let Some(last) = parts.pop() else {
        return rest.is_empty();
    };
    for part in parts {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// Paths of one pattern. A place that is not there gives none.
fn matching(r: &mut Reading, user: &User, pattern: &str) -> Vec<PathBuf> {
    let parts: Vec<_> = pattern.split('/').collect();
    let fixed = parts.iter().take_while(|p| !p.contains('*')).count();
    let mut found = vec![personal(&user.path, &parts[..fixed].join("/"))];
    for part in &parts[fixed..] {
        let mut next = Vec::new();
        for folder in found {
            if !part.contains('*') {
                next.push(folder.join(part));
                continue;
            }
            let all = entries(r, TABLE, &folder).into_iter().map(|(path, _)| path);
            next.extend(all.filter(|path| {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                fits(part, &name)
            }));
        }
        found = next;
    }
    found
}

#[derive(Default)]
struct Found {
    rows: Vec<Value>,
    seen: HashMap<String, usize>,
}

impl Found {
    /// One row for each path. A second source is added to the first.
    fn add(
        &mut self,
        at: String,
        program: &str,
        kind: &str,
        user: &str,
        source: &str,
        facts: Value,
    ) {
        let key = format!("{user}|{}", at.replace('/', "\\").to_lowercase());
        if let Some(&i) = self.seen.get(&key) {
            let known = self.rows[i]["source"].as_str().unwrap_or_default();
            if !known.split("; ").any(|s| s == source) {
                self.rows[i]["source"] = format!("{known}; {source}").into();
            }
            return;
        }
        self.seen.insert(key.clone(), self.rows.len());
        let mut row = json!({
            "key": key, "path": at, "program": program, "kind": kind,
            "user": user, "source": source,
        });
        for name in ["state", "size", "modified", "created", "items"] {
            row[name] = facts[name].clone();
        }
        self.rows.push(row);
    }
}

fn found(m: &Metadata) -> Value {
    let mut row = file::facts(m);
    row["state"] = "Found".into();
    if m.is_dir() {
        row["size"] = Value::Null;
    }
    row
}

/// Paths that the settings of KeePass name.
fn keepass(xml: &str) -> Result<Vec<(String, &'static str)>, String> {
    let mut out = Vec::new();
    leaves(xml, |path, text| {
        let names: Vec<_> = path.iter().map(String::as_str).collect();
        let kind = match names[..] {
            [.., "LastUsedFile", "Path"] | [.., "ConnectionInfo", "Path"] => DATABASE,
            [.., "Association", "DatabasePath"] => DATABASE,
            [.., "Association", "KeyFilePath"] => "Key file",
            _ => return,
        };
        if !text.is_empty() {
            out.push((text.to_owned(), kind));
        }
    })?;
    Ok(out)
}

/// The texts of one value in a Qt settings file, `a, "b, c"` with `\` escapes.
fn quoted(value: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut chars = value.trim().chars().peekable();
    let mut inside = false;
    while let Some(c) = chars.next() {
        let last = out.last_mut().unwrap();
        match c {
            '"' => inside = !inside,
            ',' if !inside => out.push(String::new()),
            ' ' if !inside && last.is_empty() => {}
            '\\' => match chars.next() {
                Some('x') => {
                    let mut code = 0u32;
                    while let Some(d) = chars.peek().and_then(|c| c.to_digit(16)) {
                        code = code.wrapping_mul(16).wrapping_add(d);
                        chars.next();
                    }
                    last.push(char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER));
                }
                Some(other) => last.push(other),
                None => {}
            },
            c => last.push(c),
        }
    }
    out.retain(|t| !t.is_empty() && t != "@Invalid()");
    out
}

/// Paths that the settings of KeePassXC name.
fn keepassxc(ini: &str) -> Vec<(String, &'static str)> {
    let names = ["LastDatabases", "LastActiveDatabase", "LastOpenedDatabases"];
    let lines = ini.lines().filter_map(|l| l.split_once('='));
    lines
        .filter(|(name, _)| names.contains(&name.trim()))
        .flat_map(|(_, value)| quoted(value))
        .map(|path| (path, DATABASE))
        .collect()
}

/// `C:\x`, `C:/x` and `\\server\x`. The settings are of Windows on any system.
fn is_full(path: &str) -> bool {
    let b = path.as_bytes();
    path.starts_with(r"\\")
        || path.starts_with('/')
        || (b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && b"\\/".contains(&b[2]))
}

fn settings(r: &mut Reading, user: &User, path: &Path, program: &str, out: &mut Found) {
    let place_of = path.display().to_string();
    let got = file::read(path, 4 << 20).and_then(|data| {
        let text = decode(&data);
        match program {
            "KeePass" => keepass(&text),
            _ => Ok(keepassxc(&text)),
        }
    });
    let source = format!("{program} settings");
    for (named, kind) in r.take(TABLE, place_of, got).unwrap_or_default() {
        let facts = if named.contains("://") {
            json!({ "state": "Web address" })
        } else if is_full(&named) {
            place(r, TABLE, Path::new(&named))
        } else {
            json!({ "state": "Relative path" })
        };
        out.add(address(&named), program, kind, &user.name, &source, facts);
    }
}

fn usual(r: &mut Reading, user: &User, out: &mut Found) {
    for (program, kind, pattern) in KNOWN {
        for path in matching(r, user, pattern) {
            let shown = path.display().to_string();
            let Some(Some(m)) = r.take(TABLE, &shown, exists(&path)) else {
                continue;
            };
            let public = path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("pub"));
            if public {
                continue;
            }
            out.add(shown, program, kind, &user.name, "Usual place", found(&m));
            if *kind == SETTINGS && program.starts_with("KeePass") {
                settings(r, user, &path, program, out);
            }
        }
    }
}

fn own_files(r: &mut Reading, user: &User, out: &mut Found) {
    documents(r, TABLE, user, |_, path, m, from| {
        let ending = path.extension().unwrap_or_default().to_string_lossy();
        let known = ENDINGS
            .iter()
            .find(|(e, _, _, folder)| ending.eq_ignore_ascii_case(e) && m.is_dir() == *folder);
        if let Some((_, program, kind, _)) = known {
            let mut facts = found(m);
            if super::cloud_only(super::attributes(m)) {
                facts["state"] = "Cloud only".into();
            }
            let shown = path.display().to_string();
            out.add(shown, program, kind, &user.name, &label(from), facts);
        }
    });
}

/// Sessions in the registry. Only their number is read.
fn sessions(r: &mut Reading, user: &User, key: &Key, out: &mut Found) {
    for (program, at) in [
        ("WinSCP", r"Software\Martin Prikryl\WinSCP 2\Sessions"),
        ("PuTTY", r"Software\SimonTatham\PuTTY\Sessions"),
    ] {
        let full = format!(r"HKEY_USERS\{}\{at}", user.sid);
        let got = match key.child(at) {
            Err(2 | 3) => continue,
            got => got.and_then(|k| k.info()).map_err(windows),
        };
        let Some((items, _, written)) = r.take(TABLE, &full, got) else {
            continue;
        };
        let facts = json!({ "state": "Found", "items": items, "modified": time(written) });
        out.add(full, program, SESSIONS, &user.name, "Registry", facts);
    }
}

/// Fills the table and returns its rows for the common list.
pub(super) fn read(r: &mut Reading, keys: &[(User, Key)]) -> Vec<Value> {
    let mut out = Found::default();
    for user in homes(r, TABLE) {
        usual(r, &user, &mut out);
        own_files(r, &user, &mut out);
    }
    for (user, key) in keys {
        sessions(r, user, key, &mut out);
    }
    newest_first(&mut out.rows, "modified");
    r.table(TABLE, out.rows.clone());
    r.note(TABLE, NOTE);
    out.rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::sample::dir;
    use crate::live::net::profiles::tests::user;
    use crate::web::profile::tests::folder;

    #[test]
    fn a_star_stands_for_any_text() {
        for (pattern, name, yes) in [
            ("id_*", "id_rsa", true),
            ("id_*", "known_hosts", false),
            ("1password*.sqlite", "1Password_resources.SQLITE", true),
            ("*-*-*-*-*", "0a-1b-2c-3d-4e", true),
            ("*-*-*-*-*", "Preferred", false),
            ("a*a", "a", false),
            ("same", "Same", true),
            ("same", "same2", false),
        ] {
            assert_eq!(fits(pattern, name), yes, "{pattern} {name}");
        }
    }

    #[test]
    fn settings_of_password_managers_give_only_paths() {
        let xml = r"<Configuration><Application>
            <LastUsedFile><Path>C:\Users\anna\main.kdbx</Path><CredProtMode>Obf</CredProtMode></LastUsedFile>
            <MostRecentlyUsed><Items><ConnectionInfo><Path>..\old.kdbx</Path><Password>canary1</Password></ConnectionInfo></Items></MostRecentlyUsed>
            </Application><Defaults><KeySources><Association><DatabasePath>D:\a.kdbx</DatabasePath><KeyFilePath>E:\a.key</KeyFilePath></Association></KeySources></Defaults></Configuration>";
        let got = keepass(xml).unwrap();
        let paths: Vec<_> = got.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            [
                r"C:\Users\anna\main.kdbx",
                r"..\old.kdbx",
                r"D:\a.kdbx",
                r"E:\a.key"
            ]
        );
        assert_eq!(got[3].1, "Key file");
        assert!(keepass("<Configuration><A>").is_err());

        let ini = "[General]\nLastDatabases=C:/a.kdbx, \"C:/b, c.kdbx\", C:/\\x142\\xf3.kdbx\nLastDir=C:/x\nLastActiveDatabase=\"D:\\\\d.kdbx\"\nLastOpenedDatabases=@Invalid()\n";
        let got = keepassxc(ini);
        let paths: Vec<_> = got.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            ["C:/a.kdbx", "C:/b, c.kdbx", "C:/łó.kdbx", r"D:\d.kdbx"]
        );
        assert!(is_full(r"C:\a") && is_full(r"\\s\a") && !is_full(r"..\a") && !is_full("C:a"));
    }

    #[test]
    fn stores_are_found_once_and_never_opened() {
        let d = dir("live-vaults");
        let write = |at: &str, name: &str, text: &str| {
            let path = folder(&d, at).join(name);
            std::fs::write(&path, text).unwrap();
            path
        };
        let db = write("Documents/private", "main.kdbx", "canary-database");
        write("Documents", "notes.txt", "x");
        write(".ssh", "id_ed25519", "canary-key");
        write(".ssh", "id_ed25519.pub", "public");
        write(".aws", "credentials", "canary-aws");
        write(
            "AppData/Roaming/Microsoft/Protect/S-1-5-21-1",
            "0a-1b-2c-3d-4e",
            "k",
        );
        write(
            "AppData/Roaming/Microsoft/Protect/S-1-5-21-1",
            "Preferred",
            "k",
        );
        folder(&d, "Downloads/x.opvault");
        let gone = d.0.join("gone.kdbx");
        let config = format!(
            "<Configuration><Application><LastUsedFile><Path>{}</Path></LastUsedFile>\
             <MostRecentlyUsed><Items><ConnectionInfo><Path>{}</Path></ConnectionInfo>\
             <ConnectionInfo><Path>https://anna:canary-pw@dav.test/a.kdbx</Path></ConnectionInfo>\
             </Items></MostRecentlyUsed></Application></Configuration>",
            db.display(),
            gone.display()
        );
        write("AppData/Roaming/KeePass", "KeePass.config.xml", &config);

        let mut r = Reading::new("credentials");
        let mut out = Found::default();
        let user = user(d.0.clone());
        usual(&mut r, &user, &mut out);
        own_files(&mut r, &user, &mut out);
        let row = |end: &str| {
            let all = out.rows.iter();
            let mut all = all.filter(|v| v["path"].as_str().unwrap().ends_with(end));
            let one = all
                .next()
                .unwrap_or_else(|| panic!("{end}: {:?}", out.rows));
            assert!(all.next().is_none(), "{end} is there twice");
            one
        };
        assert_eq!(row("main.kdbx")["source"], "KeePass settings; Documents");
        assert_eq!(row("main.kdbx")["size"], 15);
        assert_eq!(row("gone.kdbx")["state"], "Missing");
        assert_eq!(row("a.kdbx")["state"], "Web address");
        assert_eq!(row("id_ed25519")["kind"], KEY);
        assert_eq!(row("0a-1b-2c-3d-4e")["kind"], MASTER);
        assert_eq!(row("x.opvault")["size"], Value::Null);
        assert_eq!(out.rows.len(), 8, "{:?}", out.rows);
        r.table(TABLE, out.rows);
        let page = r.finish().unwrap();
        assert!(!page.to_string().contains("canary"), "{page}");
        assert!(
            page["unread"].as_array().is_none_or(Vec::is_empty),
            "{page}"
        );
    }
}
