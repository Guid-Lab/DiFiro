//! UI-27. Mail accounts from the settings of Outlook, Outlook Express, Windows
//! Mail, Windows Live Mail and Thunderbird. A saved password is only a yes or no.
use super::{entries, homes, newest_first, profiles, remote};
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::file::{self, User};
use crate::live::folders::personal;
use crate::live::page::{Tab, tab};
use crate::live::reading::{Reading, time, windows};
use crate::live::startup::decode;
use crate::live::win::{self, Key, shown};
use crate::web::{MASK, columns, logins, redact_url};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

const TABLE: &str = "mail_accounts";
pub(super) const PRESENT: &str = "Present, not read";
pub(super) const NONE: &str = "None recorded";
pub(super) const UNKNOWN: &str = "Unknown";

pub const TAB: Tab = tab(Spec {
    id: "mail_accounts",
    title: "Mail accounts",
    rows: "/tables/mail_accounts",
    key: &["/key"],
    fields: &[
        spec::text("Address", 210, "/address").or(Missing::None),
        spec::text("Program", 118, "/program"),
        spec::text("Protocol", 78, "/protocol"),
        spec::text("Server", 190, "/server").or(Missing::None),
        spec::number("Port", 60, "/port").or(Missing::None),
        spec::text("Login Name", 160, "/login").or(Missing::None),
        spec::text("Password", 130, "/secret"),
        spec::utc("Settings Written", "/written"),
        spec::text("Account", 110, "/user"),
        spec::text("Account Name", 170, "/name")
            .hidden()
            .or(Missing::None),
        spec::text("Outgoing Server", 190, "/outgoing")
            .hidden()
            .or(Missing::None),
        spec::text("Location", 420, "/location").hidden(),
    ],
    sort: Some("-Settings Written"),
});

const NOTE: &str = "A saved password is only reported as present. Its value is not decrypted, \
    shown or kept. The write time belongs to the whole settings file or registry key.";

/// One value of the settings of an account. A secret has no value here.
enum Setting {
    Text(String),
    Number(u64),
    Secret(bool),
}

/// Values by name. Files write `POP3_Server` for the `POP3 Server` of the registry.
#[derive(Default)]
struct Settings(BTreeMap<String, Setting>);

/// Names of values with a password, not of a choice about it.
fn is_secret(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["password", "passwd", "token", "secret"]
        .iter()
        .any(|w| name.contains(w))
        && !["prompt", "remember"].iter().any(|w| name.contains(w))
}

/// A server may be an address with a password in it.
pub(super) fn address(text: &str) -> String {
    match text.contains("://") {
        true => redact_url(text).0.replace(MASK, "[withheld]"),
        false => text.to_owned(),
    }
}

impl Settings {
    fn put(&mut self, name: &str, value: Setting) {
        let name = name.replace('_', " ").to_ascii_lowercase();
        self.0.insert(name, value);
    }

    fn registry(all: Vec<win::Value>) -> Self {
        const BINARY: u32 = 3;
        const DWORD: u32 = 4;
        let mut out = Self::default();
        for v in all {
            let value = match v.kind {
                DWORD if v.data.len() == 4 => {
                    let n = [v.data[0], v.data[1], v.data[2], v.data[3]];
                    Setting::Number(u32::from_le_bytes(n).into())
                }
                DWORD => continue,
                _ if is_secret(&v.name) => Setting::Secret(v.size > 0),
                BINARY => Setting::Text(super::wide(&v.data)),
                _ => Setting::Text(shown(&v)),
            };
            out.put(&v.name, value);
        }
        out
    }

    fn text(&self, name: &str) -> Option<&str> {
        match self.0.get(name) {
            Some(Setting::Text(t)) => Some(t.trim()).filter(|t| !t.is_empty()),
            _ => None,
        }
    }

    fn number(&self, name: &str) -> Option<u64> {
        match self.0.get(name) {
            Some(Setting::Number(n)) => Some(*n),
            _ => None,
        }
    }

    fn first(&self, names: &[String]) -> Option<&str> {
        names.iter().find_map(|n| self.text(n))
    }

    /// The account, or `None` for an address book, a directory or a data file.
    fn account(&self) -> Option<Value> {
        let secret = self.0.values().any(|v| matches!(v, Setting::Secret(true)));
        let secret = if secret { PRESENT } else { NONE };
        let name = self.text("account name");
        let mail = self
            .text("email")
            .or_else(|| self.text("smtp email address"))
            .or_else(|| name.filter(|n| n.contains('@')));
        let mut row = json!({
            "name": name, "address": mail, "secret": secret,
            "outgoing": self.text("smtp server").map(address),
        });
        let found = ["IMAP", "POP3", "HTTP", "EAS", "NNTP"]
            .iter()
            .find_map(|p| {
                let of = |rest: &str| format!("{} {rest}", p.to_ascii_lowercase());
                let server = self.first(&[of("server"), of("server url")])?;
                Some((
                    p,
                    address(server),
                    of("port"),
                    [of("user"), of("user name")],
                ))
            });
        if let Some((protocol, server, port, login)) = found {
            row["protocol"] = (*protocol).into();
            row["server"] = server.into();
            row["port"] = self.number(&port).into();
            row["login"] = self.first(&login).into();
        } else if self.text("service name") == Some("MSEMS") {
            // Windows keeps the sign-in of Exchange outside of these settings.
            row["protocol"] = "Exchange".into();
            row["secret"] = UNKNOWN.into();
        } else {
            return None;
        }
        Some(row)
    }
}

/// Texts of the elements that hold no other element, with the names above them.
pub(super) fn leaves(xml: &str, mut each: impl FnMut(&[String], &str)) -> Result<(), String> {
    let mut reader = Reader::from_str(xml);
    let mut path: Vec<String> = Vec::new();
    let (mut value, mut leaf, mut seen) = (String::new(), false, false);
    loop {
        match reader.read_event().map_err(|e| e.to_string())? {
            Event::Start(e) => {
                let name = e.name().local_name();
                path.push(String::from_utf8_lossy(name.as_ref()).into_owned());
                value.clear();
                (leaf, seen) = (true, true);
            }
            Event::Text(t) => value.push_str(&String::from_utf8_lossy(&t.into_inner())),
            Event::CData(t) => value.push_str(&String::from_utf8_lossy(&t.into_inner())),
            Event::GeneralRef(entity) => {
                if let Ok(Some(c)) = entity.resolve_char_ref() {
                    value.push(c);
                } else {
                    let name = String::from_utf8_lossy(&entity).into_owned();
                    value.push_str(quick_xml::escape::resolve_xml_entity(&name).unwrap_or(""));
                }
            }
            Event::End(_) => {
                if std::mem::take(&mut leaf) {
                    each(&path, value.trim());
                }
                path.pop();
                value.clear();
            }
            Event::Eof if path.is_empty() && seen => return Ok(()),
            Event::Eof => return Err("the settings file is cut or empty".into()),
            _ => {}
        }
    }
}

/// An `.oeaccount` file of Windows Mail or Windows Live Mail.
fn file_settings(xml: &str) -> Result<Settings, String> {
    let mut out = Settings::default();
    leaves(xml, |path, text| {
        let [_, name] = path else { return };
        let value = if is_secret(name) {
            Setting::Secret(!text.is_empty())
        } else if name.ends_with("_Port") {
            match u64::from_str_radix(text, 16) {
                Ok(n) => Setting::Number(n),
                Err(_) => return,
            }
        } else {
            Setting::Text(text.to_owned())
        };
        out.put(name, value);
    })?;
    Ok(out)
}

#[derive(Default)]
struct Found(Vec<Value>);

impl Found {
    fn add(&mut self, mut row: Value, program: &str, user: &str, location: String, at: Value) {
        row["key"] = format!("{}:{location}", self.0.len()).into();
        row["program"] = program.into();
        row["user"] = user.into();
        row["location"] = location.into();
        row["written"] = at;
        self.0.push(row);
    }
}

fn windows_mail(r: &mut Reading, user: &User, out: &mut Found) {
    for program in ["Windows Mail", "Windows Live Mail"] {
        let root = personal(&user.path, &format!("AppData/Local/Microsoft/{program}"));
        let mut files = Vec::new();
        for (path, m) in entries(r, TABLE, &root) {
            match m.is_dir() {
                true => files.extend(entries(r, TABLE, &path)),
                false => files.push((path, m)),
            }
        }
        for (path, m) in files {
            let ours = path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("oeaccount"));
            if !ours || !m.is_file() {
                continue;
            }
            let place = path.display().to_string();
            let got = file::read(&path, 1 << 20).and_then(|d| file_settings(&decode(&d)));
            let Some(all) = r.take(TABLE, &place, got) else {
                continue;
            };
            if let Some(row) = all.account() {
                let at = file::facts(&m)["modified"].clone();
                out.add(row, program, &user.name, place, at);
            }
        }
    }
}

/// `user_pref("name", value);` of a profile, by name.
fn preferences(text: &str) -> HashMap<String, Value> {
    let line = |l: &str| {
        let pair = l.trim().strip_prefix("user_pref(")?.strip_suffix(");")?;
        serde_json::from_str::<(String, Value)>(&format!("[{pair}]")).ok()
    };
    text.lines().filter_map(line).collect()
}

/// Origins of `logins.json` with the number of saved logins.
fn origins(path: &Path) -> Result<HashMap<String, usize>, String> {
    let mut out = HashMap::new();
    let Some(data) = profiles::bytes(path, columns::JSON_BYTES_MAX)? else {
        return Ok(out);
    };
    let set = columns::set_from(None).map_err(|e| e.to_string())?;
    let id = logins::STORES[2];
    let store = set.stores.iter().find(|s| s.id == id);
    let store = store.ok_or("the layout of the file is not known")?;
    let mut sf = logins::StoreFile {
        file: "logins.json".into(),
        ..Default::default()
    };
    let (mut all, mut findings) = (Vec::new(), Vec::new());
    logins::read_json_bytes(
        "",
        "firefox",
        store,
        &data,
        &mut sf,
        &mut all,
        &mut findings,
    )
    .map_err(|_| "The records have an unknown layout.")?;
    if findings.iter().any(|f| f.code == "json_invalid") {
        return Err("The file holds entries that are not valid.".into());
    }
    for l in all.into_iter().filter(|l| l.never_save != Some(true)) {
        if let Some(origin) = l.origin {
            *out.entry(origin.to_lowercase()).or_default() += 1;
        }
    }
    Ok(out)
}

/// Accounts of one Thunderbird profile. The key of a row tells the origin under
/// which the program saves the password.
fn thunderbird_accounts(prefs: &HashMap<String, Value>) -> Vec<(Value, String, bool)> {
    let text = |name: String| {
        let v = prefs.get(&name)?.as_str()?.trim();
        (!v.is_empty()).then(|| v.to_owned())
    };
    let number = |name: String| prefs.get(&name).and_then(Value::as_u64);
    let mut ids: Vec<u64> = prefs
        .keys()
        .filter_map(|k| {
            let n = k.strip_prefix("mail.account.account")?;
            n.strip_suffix(".server")?.parse().ok()
        })
        .collect();
    ids.sort_unstable();
    let mut out = Vec::new();
    for id in ids {
        let account = |rest: &str| text(format!("mail.account.account{id}.{rest}"));
        let Some(server) = account("server") else {
            continue;
        };
        let of = |rest: &str| format!("mail.server.{server}.{rest}");
        let kind = text(of("type")).unwrap_or_default();
        let (protocol, scheme) = match kind.as_str() {
            "none" | "rss" | "" => continue,
            "imap" => ("IMAP", "imap"),
            "pop3" => ("POP3", "mailbox"),
            "nntp" => ("NNTP", "news"),
            "ews" => ("Exchange", "ews"),
            other => (other, other),
        };
        let host = text(of("realhostname")).or_else(|| text(of("hostname")));
        let identity = account("identities");
        let identity = identity.and_then(|i| Some(i.split(',').next()?.trim().to_owned()));
        let identity = |rest: &str| text(format!("mail.identity.{}.{rest}", identity.as_ref()?));
        let smtp = identity("smtpServer").or_else(|| text("mail.smtp.defaultserver".into()));
        let smtp = smtp.and_then(|s| text(format!("mail.smtpserver.{s}.hostname")));
        const OAUTH2: u64 = 10;
        let row = json!({
            "name": text(of("name")), "address": identity("useremail"),
            "protocol": protocol, "server": host, "port": number(of("port")),
            "login": text(of("realuserName")).or_else(|| text(of("userName"))),
            "outgoing": smtp,
        });
        let origin = format!("{scheme}://{}", host.unwrap_or_default()).to_lowercase();
        out.push((row, origin, number(of("authMethod")) == Some(OAUTH2)));
    }
    out
}

/// Whether the program saved a password. Its user names are encrypted, so with
/// fewer passwords than accounts on a server the owner is not known.
fn saved(
    origins: Option<&HashMap<String, usize>>,
    origin: &str,
    accounts: usize,
    oauth: bool,
) -> &'static str {
    let Some(all) = origins else { return UNKNOWN };
    match all.get(origin).copied().unwrap_or(0) {
        n if n >= accounts => PRESENT,
        0 if oauth && all.keys().any(|o| o.starts_with("oauth://")) => UNKNOWN,
        0 => NONE,
        _ => UNKNOWN,
    }
}

fn thunderbird(r: &mut Reading, user: &User, out: &mut Found) {
    let (all, failed) = profiles::thunderbird(user);
    for (place, why) in failed {
        r.unread(TABLE, place, why);
    }
    for p in all {
        if remote(&p.path) {
            r.unread(TABLE, p.path.display().to_string(), super::REMOTE);
            continue;
        }
        let path = p.path.join("prefs.js");
        let place = path.display().to_string();
        let got = profiles::bytes(&path, 16 << 20);
        let Some(Some(data)) = r.take(TABLE, &place, got) else {
            continue;
        };
        let accounts = thunderbird_accounts(&preferences(&String::from_utf8_lossy(&data)));
        if accounts.is_empty() {
            continue;
        }
        let store = p.path.join("logins.json");
        let known = r.take(TABLE, store.display().to_string(), origins(&store));
        let at =
            std::fs::metadata(&path).map_or(Value::Null, |m| file::facts(&m)["modified"].clone());
        let mut shared: HashMap<String, usize> = HashMap::new();
        for (_, origin, _) in &accounts {
            *shared.entry(origin.clone()).or_default() += 1;
        }
        for (mut row, origin, oauth) in accounts {
            row["secret"] = saved(known.as_ref(), &origin, shared[&origin], oauth).into();
            out.add(row, "Thunderbird", &p.user, place.clone(), at.clone());
        }
    }
}

/// The accounts below a registry key. A key that is not there has none.
fn registry(r: &mut Reading, user: &User, key: &Key, program: &str, at: &str, out: &mut Found) {
    let full = format!(r"HKEY_USERS\{}\{at}", user.sid);
    let open = match key.child(at) {
        Err(2 | 3) => return,
        got => got.and_then(|k| Ok((k.subkeys()?, k))).map_err(windows),
    };
    let Some((all, base)) = r.take(TABLE, &full, open) else {
        return;
    };
    for one in all {
        let place = format!(r"{full}\{}", one.name);
        let got = base
            .child(&one.name)
            .and_then(|k| k.values_without(is_secret));
        let Some(values) = r.take(TABLE, &place, got.map_err(windows)) else {
            continue;
        };
        if let Some(row) = Settings::registry(values).account() {
            out.add(row, program, &user.name, place, time(one.written));
        }
    }
}

fn signed_in(r: &mut Reading, user: &User, key: &Key, out: &mut Found) {
    const ACCOUNTS: &str = "9375CFF0413111d3B88A00104B2A6676";
    let below = |at: &str| {
        let all = key.child(at).and_then(|k| k.subkeys());
        all.unwrap_or_default().into_iter().map(|k| k.name)
    };
    for base in [
        r"Software\Microsoft\Office\16.0\Outlook\Profiles",
        r"Software\Microsoft\Office\15.0\Outlook\Profiles",
        r"Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles",
    ] {
        for profile in below(base) {
            let at = format!(r"{base}\{profile}\{ACCOUNTS}");
            registry(r, user, key, "Outlook", &at, out);
        }
    }
    const EXPRESS: &str = r"Software\Microsoft\Internet Account Manager\Accounts";
    registry(r, user, key, "Outlook Express", EXPRESS, out);
    for identity in below("Identities") {
        let at = format!(r"Identities\{identity}\{EXPRESS}");
        registry(r, user, key, "Outlook Express", &at, out);
    }
}

/// Fills the table and returns its rows for the common list.
pub(super) fn read(r: &mut Reading, keys: &[(User, Key)]) -> Vec<Value> {
    let mut out = Found::default();
    for user in homes(r, TABLE) {
        windows_mail(r, &user, &mut out);
        thunderbird(r, &user, &mut out);
    }
    for (user, key) in keys {
        signed_in(r, user, key, &mut out);
    }
    newest_first(&mut out.0, "written");
    r.table(TABLE, out.0.clone());
    r.note(TABLE, NOTE);
    out.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::sample::dir;
    use crate::live::net::profiles::tests::user;
    use crate::web::profile::tests::folder;

    const SECRET: &str = "Zx9-canary-password";

    fn value(name: &str, kind: u32, data: &[u8]) -> win::Value {
        let (name, data) = (name.to_owned(), data.to_vec());
        let size = u32::try_from(data.len()).unwrap();
        win::Value {
            name,
            kind,
            data,
            size,
        }
    }

    fn utf16(text: &str) -> Vec<u8> {
        let units = text.encode_utf16().chain([0]);
        units.flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn a_registry_account_says_only_that_a_password_is_there() {
        let mut secret = value("IMAP Password", 3, &[]);
        secret.size = 230;
        let all = vec![
            value("Account Name", 3, &utf16("Work")),
            value("Email", 1, &utf16("anna@example.test")),
            value("IMAP Server", 3, &utf16("imap.example.test")),
            value("IMAP Port", 4, &993u32.to_le_bytes()),
            value("IMAP User", 1, &utf16("anna")),
            value("SMTP Server", 1, &utf16("smtp.example.test")),
            value("IMAP Remember Passwd", 4, &1u32.to_le_bytes()),
            secret,
        ];
        let row = Settings::registry(all).account().unwrap();
        assert_eq!(row["protocol"], "IMAP");
        assert_eq!(row["server"], "imap.example.test");
        assert_eq!(
            (&row["port"], &row["secret"]),
            (&json!(993), &json!(PRESENT))
        );
        assert_eq!(
            (&row["login"], &row["name"]),
            (&json!("anna"), &json!("Work"))
        );
        assert_eq!(row["outgoing"], "smtp.example.test");

        let book = vec![value("LDAP Server", 1, &utf16("ldap.example.test"))];
        assert!(Settings::registry(book).account().is_none());
        let exchange = vec![
            value("Service Name", 1, &utf16("MSEMS")),
            value("Account Name", 1, &utf16("anna@example.test")),
        ];
        let row = Settings::registry(exchange).account().unwrap();
        assert_eq!(row["address"], "anna@example.test");
        assert_eq!(
            (&row["protocol"], &row["secret"]),
            (&json!("Exchange"), &json!(UNKNOWN))
        );
    }

    #[test]
    fn secret_names_are_told_from_choices() {
        for name in [
            "POP3 Password",
            "POP3_Password2",
            "SMTP Passwd",
            "OAuth Token",
        ] {
            assert!(is_secret(name), "{name}");
        }
        for name in [
            "POP3 Prompt for Password",
            "IMAP Remember Passwd",
            "IMAP Server",
        ] {
            assert!(!is_secret(name), "{name}");
        }
        assert!(!address("https://a:pw1@mail.test/x").contains("pw1"));
    }

    fn accounts_of(user: &User) -> (Vec<Value>, Value) {
        let mut r = Reading::new("credentials");
        let mut out = Found::default();
        windows_mail(&mut r, user, &mut out);
        thunderbird(&mut r, user, &mut out);
        r.table(TABLE, out.0.clone());
        (out.0, r.finish().unwrap())
    }

    #[test]
    fn a_live_mail_account_is_read_and_a_broken_one_is_named() {
        let d = dir("live-oeaccount");
        let at = folder(&d, "AppData/Local/Microsoft/Windows Live Mail/Example");
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"utf-16\"?><MessageAccount>\
             <Account_Name type=\"SZ\">A &amp; B</Account_Name>\
             <POP3_Server type=\"SZ\">pop.example.test</POP3_Server>\
             <POP3_User_Name type=\"SZ\">anna</POP3_User_Name>\
             <POP3_Port type=\"DWORD\">000003e3</POP3_Port>\
             <POP3_Password2 type=\"BINARY\">{SECRET}</POP3_Password2>\
             <SMTP_Email_Address type=\"SZ\">anna@example.test</SMTP_Email_Address>\
             </MessageAccount>"
        );
        let mut data = vec![0xFF, 0xFE];
        data.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
        std::fs::write(at.join("account{1}.oeaccount"), data).unwrap();
        std::fs::write(at.join("cut.oeaccount"), "<MessageAccount><POP3_Server>x").unwrap();
        let (rows, page) = accounts_of(&user(d.0.clone()));
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!((&row["name"], &row["port"]), (&json!("A & B"), &json!(995)));
        assert_eq!(
            (&row["login"], &row["secret"]),
            (&json!("anna"), &json!(PRESENT))
        );
        assert_eq!(row["program"], "Windows Live Mail");
        assert!(row["written"].is_string());
        assert_eq!(page["unread"].as_array().unwrap().len(), 1, "{page}");
        assert!(!page.to_string().contains(SECRET));
    }

    const PREFS: &str = r#"
user_pref("mail.account.account1.server", "server1");
user_pref("mail.account.account1.identities", "id1,id2");
user_pref("mail.account.account2.server", "server2");
user_pref("mail.server.server1.type", "imap");
user_pref("mail.server.server1.hostname", "imap.example.test");
user_pref("mail.server.server1.userName", "anna");
user_pref("mail.server.server1.port", 993);
user_pref("mail.server.server1.name", "anna@example.test");
user_pref("mail.server.server2.type", "none");
user_pref("mail.identity.id1.useremail", "anna@example.test");
user_pref("mail.identity.id1.smtpServer", "smtp1");
user_pref("mail.smtpserver.smtp1.hostname", "smtp.example.test");
broken line
"#;

    #[test]
    fn a_thunderbird_account_is_joined_from_its_settings() {
        let all = thunderbird_accounts(&preferences(PREFS));
        assert_eq!(all.len(), 1);
        let (row, origin, oauth) = &all[0];
        assert_eq!(
            (origin.as_str(), *oauth),
            ("imap://imap.example.test", false)
        );
        assert_eq!((&row["port"], &row["login"]), (&json!(993), &json!("anna")));
        assert_eq!(row["address"], "anna@example.test");
        assert_eq!(row["outgoing"], "smtp.example.test");
    }

    #[test]
    fn a_saved_password_is_not_guessed() {
        let of = |all: &[(&str, usize)]| -> HashMap<String, usize> {
            all.iter().map(|(o, n)| ((*o).to_owned(), *n)).collect()
        };
        let (one, none) = (of(&[("imap://h", 1)]), of(&[]));
        let token = of(&[("oauth://login.example.test", 1)]);
        assert_eq!(saved(Some(&one), "imap://h", 1, false), PRESENT);
        assert_eq!(saved(Some(&one), "imap://h", 2, false), UNKNOWN);
        assert_eq!(saved(Some(&none), "imap://h", 1, false), NONE);
        assert_eq!(saved(Some(&token), "imap://h", 1, true), UNKNOWN);
        assert_eq!(saved(None, "imap://h", 1, false), UNKNOWN);
    }
}
