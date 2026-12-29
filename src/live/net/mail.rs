//! UI-27. Mail stores of every account. The messages of a store are read when the
//! store is opened: headers and attachment names, never the text of a message.
use super::{
    REMOTE, documents, entries, exists, homes, label, newest_first, place, profiles, remote,
    signed_in, unread, wide,
};
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::file::{self, User};
use crate::live::folders::personal;
use crate::live::page::{Tab, tab};
use crate::live::reading::{MAX_ROWS, Reading, io, time, windows};
use crate::live::win::Key;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::fs::{File, Metadata};
use std::io::{BufReader, Cursor, Read};
use std::path::{Path, PathBuf};

mod letters;
mod pst;

pub const MAIL: &[Tab] = &[
    tab(Spec {
        id: "stores",
        title: "Mail stores",
        rows: "/tables/stores",
        key: &["/path"],
        fields: &[
            spec::text("Store", 420, "/path"),
            spec::text("Kind", 110, "/kind"),
            spec::size("Size", 84, "/size").or(Missing::NotApplicable),
            spec::utc("Last Written", "/modified").or(Missing::NotApplicable),
            spec::text("Account", 110, "/user").or(Missing::NotCollected),
            spec::text("State", 110, "/state"),
            spec::utc("Created", "/created")
                .hidden()
                .or(Missing::NotApplicable),
            spec::list("Found In", 220, "/found")
                .hidden()
                .or(Missing::NotCollected),
        ],
        sort: Some("-Last Written"),
    }),
    tab(Spec {
        id: "messages",
        title: "Messages",
        rows: "/tables/messages",
        key: &["/container", "/key"],
        fields: &[
            spec::utc("Date", "/date").or(Missing::None),
            spec::text("Zone", 90, "/zone").or(Missing::None),
            spec::text("Subject", 300, "/subject").or(Missing::None),
            spec::text("From", 220, "/from").or(Missing::None),
            spec::text("Container", 288, "/container"),
            spec::size("Size", 84, "/size").or(Missing::NotCollected),
            spec::number("Parts", 80, "/parts"),
            spec::number("Attachments", 96, "/attachments"),
            spec::number("Issues", 84, "/issues"),
            spec::text("SHA-256", 172, "/sha256").or(Missing::NotCollected),
            spec::list("Issue Texts", 260, "/issue").hidden(),
            spec::list("Marks", 130, "/marks")
                .hidden()
                .or(Missing::None),
            spec::text("Folder", 220, "/folder").hidden(),
            spec::utc("Received", "/delivered")
                .hidden()
                .or(Missing::None),
            spec::number("Offset", 86, "/offset").hidden(),
            spec::text("Node ID", 90, "/node").hidden(),
            spec::number("Body Start", 86, "/body").hidden(),
            spec::text("Message Key", 110, "/key").hidden(),
        ],
        sort: Some("-Date"),
    }),
    tab(Spec {
        id: "headers",
        title: "Headers",
        rows: "/tables/headers",
        key: &["/container", "/key", "/offset"],
        fields: &[
            spec::text("Message", 260, "/message").or(Missing::None),
            spec::text("Name", 130, "/name"),
            spec::number("No.", 40, "/nr"),
            spec::number("Offset", 86, "/offset"),
            spec::number("Length", 66, "/length"),
            spec::text("SHA-256", 200, "/sha256"),
            spec::text("Message Key", 110, "/key").hidden(),
        ],
        sort: None,
    }),
    tab(Spec {
        id: "attachments",
        title: "Attachments",
        rows: "/tables/attachments",
        key: &["/container", "/key", "/nr"],
        fields: &[
            spec::text("Message", 260, "/message").or(Missing::None),
            spec::text("Name", 260, "/name").or(Missing::None),
            spec::number("Part", 46, "/part").or(Missing::NotApplicable),
            spec::number("Offset", 86, "/offset").or(Missing::NotApplicable),
            spec::text("Encoding", 84, "/encoding").or(Missing::NotApplicable),
            spec::size("Size", 78, "/size").or(Missing::NotCollected),
            spec::text("Decoded SHA-256", 246, "/sha256").or(Missing::NotCollected),
            spec::text("Message Key", 110, "/key").hidden(),
        ],
        sort: None,
    }),
];

const NOTE: &str = "Stores come from the folders of Outlook and Thunderbird, the Outlook profiles \
    of signed-in accounts, and the Desktop, Documents, Downloads and OneDrive folders of every \
    account. The whole drive is not searched. Windows Mail, the new Outlook and other mail \
    programs are not listed.";
const CLOSED: &str = "Open a mail store to read its messages.";
const HEADERS: &str = "A header is written by the sender and does not prove who sent the message. \
    The text of a message is not shown.";
const PLACES: &str = "Offsets count from the first byte of the message. SHA-256 values of a \
    message and its headers are those of the stored bytes. Attachments are decoded with CRLF \
    line ends.";
const OUTLOOK: &str = "An Outlook data file has no Internet headers to list. Deleted messages that \
    remain in its free space are not searched.";
const TABLES: [&str; 3] = ["messages", "headers", "attachments"];
const ENTRIES: usize = 50_000;
const LOCKED: u64 = 512 << 20;

/// The rows of the messages, their headers and attachments.
#[derive(Default)]
pub struct Rows {
    messages: Vec<Value>,
    headers: Vec<Value>,
    files: Vec<Value>,
    left: [usize; 2],
}

impl Rows {
    fn push(&mut self, row: Value, headers: Vec<Value>, files: Vec<Value>) {
        let all = [(&mut self.headers, headers), (&mut self.files, files)];
        for ((to, from), left) in all.into_iter().zip(&mut self.left) {
            let room = MAX_ROWS - to.len();
            *left += from.len().saturating_sub(room);
            for (nr, mut v) in from.into_iter().enumerate().take(room) {
                for at in ["container", "key"] {
                    v[at] = row[at].clone();
                }
                v["message"] = row["subject"].clone();
                if v["nr"].is_null() {
                    v["nr"] = (nr + 1).into();
                }
                to.push(v);
            }
        }
        self.messages.push(row);
    }

    fn has_room(&self, r: &mut Reading) -> bool {
        if self.messages.len() < MAX_ROWS {
            return true;
        }
        r.row_limit(
            "messages",
            format!("Only the first {MAX_ROWS} messages encountered are listed."),
        );
        false
    }
}

/// A text that a message declares: missing, read, or not readable.
fn said(v: &Value) -> Value {
    match (&v["text"], v["issue"].as_str()) {
        (Value::String(text), _) => json!(text),
        (_, Some(issue)) => unread(&label(issue)),
        _ => Value::Null,
    }
}

fn kind(path: &Path) -> Option<&'static str> {
    let extension = path.extension()?.to_str()?.to_ascii_lowercase();
    Some(match extension.as_str() {
        "ost" | "nst" => "Outlook OST",
        "pst" => "Outlook PST",
        "msg" => "Outlook MSG",
        "eml" => "EML",
        "mbox" => "MBOX",
        _ => return None,
    })
}

/// Stores by their path in lower case.
#[derive(Default)]
struct Stores {
    rows: BTreeMap<String, Value>,
    truncated: bool,
}

impl Stores {
    fn report(self, r: &mut Reading) {
        let mut rows: Vec<_> = self.rows.into_values().collect();
        if self.truncated {
            r.row_limit(
                "stores",
                format!("Only the first {MAX_ROWS} distinct mail stores are listed."),
            );
        }
        newest_first(&mut rows, "modified");
        r.table("stores", rows);
    }

    fn add(&mut self, r: &mut Reading, path: &Path, kind: &str, user: &str, from: &str) {
        let shown = path.display().to_string();
        let key = shown.to_lowercase();
        if let Some(row) = self.rows.get_mut(&key) {
            if let Some(found) = row["found"].as_array_mut()
                && !found.iter().any(|f| f == from)
            {
                found.push(from.into());
            }
            return;
        }
        if self.rows.len() == MAX_ROWS {
            self.truncated = true;
            return;
        }
        let mut row = place(r, "stores", path);
        row["path"] = json!(shown);
        row["kind"] = kind.into();
        row["user"] = user.into();
        row["found"] = json!([from]);
        self.rows.insert(key, row);
    }
}

/// Every folder of Thunderbird is a file next to its `.msf` index, or a maildir.
fn thunderbird(r: &mut Reading, root: PathBuf, user: &str, out: &mut Stores, limit: usize) {
    let mut folders = vec![(root, 0)];
    let mut seen = 0;
    while let Some((folder, depth)) = folders.pop() {
        let all = entries(r, "stores", &folder);
        let names: HashSet<_> = all.iter().map(|(p, _)| p.as_path()).collect();
        for (path, m) in &all {
            if seen == limit {
                let why = format!("Thunderbird search stopped after {limit} files and folders.");
                r.unread("stores", folder.display().to_string(), why);
                return;
            }
            seen += 1;
            let mut index = path.clone().into_os_string();
            index.push(".msf");
            if m.is_dir() {
                let cur = path.join("cur");
                let Some(child) = r.take("stores", cur.display().to_string(), exists(&cur)) else {
                    continue;
                };
                if child.is_some_and(|m| m.is_dir()) {
                    out.add(r, path, "Maildir", user, "Thunderbird");
                } else if depth < 16 {
                    folders.push((path.clone(), depth + 1));
                } else {
                    r.unread(
                        "stores",
                        path.display().to_string(),
                        "Thunderbird search stopped at depth 16.",
                    );
                }
            } else if path.extension().is_none() || names.contains(Path::new(&index)) {
                out.add(r, path, "MBOX", user, "Thunderbird");
            }
        }
    }
}

/// Folders of mail servers that the user moved out of the profile.
fn moved(prefs: &str) -> Vec<PathBuf> {
    let line = |l: &str| {
        let l = l.trim().strip_prefix("user_pref(\"mail.server.server")?;
        let (_, value) = l.split_once(".directory\",")?;
        let value = value.trim().strip_suffix(");")?;
        serde_json::from_str::<String>(value).ok()
    };
    prefs.lines().filter_map(line).map(PathBuf::from).collect()
}

/// Data files that the settings of Outlook name, also those that are gone.
fn configured(r: &mut Reading, user: &User, key: &Key, out: &mut Stores) {
    for version in ["15.0", "16.0"] {
        let base = format!(r"Software\Microsoft\Office\{version}\Outlook");
        let place = |rest: &str| format!(r"HKEY_USERS\{}\{base}\{rest}", user.sid);
        let open = |rest: &str| match key.child(&format!(r"{base}\{rest}")) {
            Err(2) => Ok(None),
            got => got.map(Some).map_err(windows),
        };
        let mut paths = Vec::new();
        if let Some(Some(all)) = r.take("stores", place("Profiles"), open("Profiles")) {
            for profile in all.subkeys().unwrap_or_default() {
                let Ok(profile) = all.child(&profile.name) else {
                    continue;
                };
                for part in profile.subkeys().unwrap_or_default() {
                    let Ok(part) = profile.child(&part.name) else {
                        continue;
                    };
                    for name in ["001f6700", "001f6610"] {
                        if let Ok(Some(v)) = part.value(name) {
                            paths.push(wide(&v.data));
                        }
                    }
                }
            }
        }
        let catalog = r"Search\Catalog";
        if let Some(Some(all)) = r.take("stores", place(catalog), open(catalog)) {
            paths.extend(all.values().unwrap_or_default().into_iter().map(|v| v.name));
        }
        for path in paths {
            let path = PathBuf::from(path);
            if let Some(kind) = kind(&path) {
                out.add(r, &path, kind, &user.name, "Outlook settings");
            }
        }
    }
}

fn account(r: &mut Reading, user: &User, out: &mut Stores) {
    for area in ["AppData/Local", "AppData/Roaming"] {
        let folder = personal(&user.path, &format!("{area}/Microsoft/Outlook"));
        for (path, m) in entries(r, "stores", &folder) {
            if let Some(kind) = kind(&path).filter(|_| m.is_file()) {
                out.add(r, &path, kind, &user.name, "Outlook folder");
            }
        }
    }
    let (all, failed) = profiles::thunderbird(user);
    for (place, why) in failed {
        r.unread("stores", place, why);
    }
    for p in all {
        let mut roots = vec![p.path.join("Mail"), p.path.join("ImapMail")];
        let prefs = p.path.join("prefs.js");
        let got = profiles::bytes(&prefs, 16 << 20);
        let got = r.take("stores", prefs.display().to_string(), got);
        if let Some(Some(data)) = got {
            let other = moved(&String::from_utf8_lossy(&data));
            roots.extend(other.into_iter().filter(|o| !o.starts_with(&p.path)));
        }
        for root in roots {
            if remote(&root) {
                r.unread("stores", root.display().to_string(), REMOTE);
            } else {
                thunderbird(r, root, &p.user, out, ENTRIES);
            }
        }
    }
    documents(r, "stores", user, |r, path, m, from| {
        if let Some(kind) = kind(path).filter(|_| !m.is_dir()) {
            out.add(r, path, kind, &user.name, from);
        }
    });
}

fn stores(r: &mut Reading) {
    let mut out = Stores::default();
    for user in homes(r, "stores") {
        account(r, &user, &mut out);
    }
    for (user, key) in signed_in(r, "stores") {
        configured(r, &user, &key, &mut out);
    }
    out.report(r);
    r.note("stores", NOTE);
    for table in TABLES {
        r.table(table, Vec::new());
        r.note(table, CLOSED);
    }
}

/// The kind of a store by its first bytes.
fn detect(path: &Path, head: &[u8]) -> &'static str {
    let line = head.split(|&b| b == b'\n').next().unwrap_or_default();
    let field = line
        .iter()
        .position(|&b| b == b':')
        .is_some_and(|n| n > 0 && line[..n].iter().all(|b| b.is_ascii_graphic()));
    match head {
        [b'!', b'B', b'D', b'N', _, _, _, _, b'S', b'O', ..] => "Outlook OST",
        [b'!', b'B', b'D', b'N', ..] => "Outlook PST",
        [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, ..] => "Outlook MSG",
        [b'F', b'r', b'o', b'm', b' ' | b'\r' | b'\n', ..] => "MBOX",
        _ if field => "EML",
        _ => kind(path).unwrap_or("MBOX"),
    }
}

/// A message that is there and could not be read.
fn broken(rows: &mut Rows, container: &str, key: String, why: &str) {
    let not = unread(why);
    let mut row = json!({ "container": container, "key": key, "issues": 1, "issue": [why] });
    for at in [
        "date",
        "zone",
        "subject",
        "from",
        "size",
        "parts",
        "attachments",
        "sha256",
        "marks",
        "folder",
        "delivered",
        "offset",
        "node",
        "body",
    ] {
        row[at] = not.clone();
    }
    rows.push(row, Vec::new(), Vec::new());
}

fn text(t: Option<&pst::Text>) -> Value {
    match t {
        None => Value::Null,
        Some(pst::Text::Wide(b)) => said(&crate::mail::live::wide(b)),
        Some(pst::Text::Ascii(b)) if b.is_ascii() => said(&crate::mail::live::plain(b)),
        Some(_) => unread("the text encoding is not known"),
    }
}

/// `name <address>`. Exchange stores its own directory path as the address.
fn sender(name: Value, address: &Value) -> Value {
    match (name.as_str(), address.as_str()) {
        (_, Some(a)) if a.starts_with('/') || a.is_empty() => name,
        (Some(n), Some(a)) if !n.is_empty() && !n.eq_ignore_ascii_case(a) => {
            json!(format!("{n} <{a}>"))
        }
        (None | Some(_), Some(a)) if !name.is_object() => json!(a),
        _ => name,
    }
}

fn data_file(
    r: &mut Reading,
    path: &Path,
    rows: &mut Rows,
    limit: usize,
) -> std::result::Result<(), String> {
    let shown = path.display().to_string();
    let first = File::open(path)
        .map_err(|e| (io(&e), matches!(e.raw_os_error(), Some(5 | 32 | 33))))
        .and_then(|f| all_nodes(Box::new(f), limit));
    let (mut store, all) = match first {
        Err((_, true)) => all_nodes(Box::new(Cursor::new(file::read(path, LOCKED)?)), limit),
        got => got,
    }
    .map_err(|e| e.0)?;
    let mut failed = 0;
    for &node in &all.messages {
        let key = format!("{:#x}", node.id);
        let m = match store.message(node) {
            Ok(m) => m,
            Err(why) => {
                failed += 1;
                broken(rows, &shown, key, &why);
                continue;
            }
        };
        let mut issues = Vec::new();
        if store.suspect {
            issues.push("A checksum does not match, values may be damaged");
        }
        let mut files = Vec::new();
        for f in &m.files {
            files.push(match f {
                None => {
                    issues.push("An attachment could not be read");
                    json!({ "name": unread("damaged"), "size": unread("damaged") })
                }
                Some(f) => json!({
                    "name": match (text(f.name.as_ref()), f.message) {
                        (Value::Null, true) => json!("Attached message"),
                        (name, _) => name,
                    },
                    "size": f.size,
                }),
            });
        }
        let folder: Vec<_> = store
            .folder(&all, node)
            .iter()
            .filter_map(|n| {
                said(&crate::mail::live::wide(n))
                    .as_str()
                    .map(str::to_owned)
            })
            .collect();
        let sent = m.submitted.or(m.delivered).map_or(Value::Null, time);
        let not = json!({ "state": "not_applicable" });
        let row = json!({
            "container": shown,
            "key": key,
            "date": sent,
            "zone": not,
            "subject": text(m.subject.as_ref()),
            "from": sender(text(m.sender.as_ref()), &text(m.address.as_ref())),
            "size": m.size,
            "parts": not,
            "attachments": files.len(),
            "issues": issues.len(),
            "issue": issues,
            "folder": folder.join("/"),
            "delivered": m.delivered.map_or(Value::Null, time),
            "marks": m.flags.filter(|f| f & 1 != 0).map(|_| ["Read"]),
            "offset": not,
            "node": key,
            "body": not,
        });
        rows.push(row, Vec::new(), files);
    }
    let selected = all.messages.len();
    if all.total > selected {
        r.row_limit(
            "messages",
            format!(
                "Selected the first {selected} of {} message nodes found in index order. Only selected messages are sorted by date.",
                all.total
            ),
        );
    }
    if failed > 0 {
        r.unread(
            "messages",
            &shown,
            format!("Failed to read {failed} of {selected} selected message nodes."),
        );
    }
    if all.damaged > 0 {
        let why = format!("{} damaged pages, messages may be missing", all.damaged);
        r.unread("messages", &shown, why);
    }
    if store.locked {
        r.unread("messages", &shown, "Outlook uses parts of the file");
    }
    r.note("messages", OUTLOOK);
    Ok(())
}

fn all_nodes(
    input: Box<dyn pst::Input>,
    limit: usize,
) -> std::result::Result<(pst::Store, pst::Nodes), (String, bool)> {
    let mut store = pst::Store::open(input)?;
    match store.nodes(limit) {
        Ok(all) => Ok((store, all)),
        Err(why) => Err((why, store.locked)),
    }
}

fn message_file(path: &Path, rows: &mut Rows) -> std::result::Result<(), String> {
    let shown = path.display().to_string();
    let data = file::read(path, 4 << 20)?;
    let (m, sent) = crate::mail::live::outlook(&data).map_err(label)?;
    let not = json!({ "state": "not_applicable" });
    let files: Vec<_> = m["attachments"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|a| {
            json!({
                "name": said(&a["name"]),
                "size": a["binary"]["bytes"],
                "sha256": a["binary"]["sha256"],
            })
        })
        .collect();
    let codes = m["attachments"].as_array().into_iter().flatten();
    let issues: Vec<_> = codes
        .filter_map(|a| a["issue"].as_str())
        .map(label)
        .collect();
    let row = json!({
        "container": shown,
        "key": "0",
        "date": sent.map_or(Value::Null, time),
        "zone": not,
        "subject": said(&m["subject"]),
        "from": sender(said(&m["sender_name"]), &said(&m["sender_address"])),
        "size": data.len(),
        "parts": not,
        "attachments": files.len(),
        "issues": issues.len(),
        "issue": issues,
        "sha256": crate::hash(&data),
        "folder": not,
        "delivered": not,
        "marks": Value::Null,
        "offset": 0,
        "node": not,
        "body": not,
    });
    rows.push(row, Vec::new(), files);
    Ok(())
}

fn maildir(r: &mut Reading, folder: &Path, rows: &mut Rows) {
    for part in ["cur", "new"] {
        for (path, m) in entries(r, "stores", &folder.join(part)) {
            let shown = path.display().to_string();
            if !m.is_file() {
                continue;
            }
            if !rows.has_room(r) {
                return;
            }
            match file::read(&path, letters::MESSAGE as u64) {
                Ok(data) => letters::letter(rows, &shown, "0", 0, &data, data.len() as u64),
                Err(why) => broken(rows, &shown, "0".into(), &why),
            }
        }
    }
}

fn folder_file(r: &mut Reading, path: &Path, rows: &mut Rows) -> std::result::Result<(), String> {
    let shown = path.display().to_string();
    let input = BufReader::with_capacity(1 << 20, File::open(path).map_err(|e| io(&e))?);
    letters::split(input, |at, data, size| {
        if !rows.has_room(r) {
            return false;
        }
        letters::letter(rows, &shown, &at.to_string(), at, data, size);
        true
    })
}

/// The kind of the store. Its messages go to `rows`.
fn content(r: &mut Reading, path: &Path, m: &Metadata, rows: &mut Rows) -> (&'static str, String) {
    if m.is_dir() {
        maildir(r, path, rows);
        return ("Maildir", "Read".into());
    }
    let mut head = Vec::new();
    let start = File::open(path).and_then(|f| f.take(1024).read_to_end(&mut head));
    let kind = detect(path, &head);
    let got = match (kind, start) {
        // Outlook keeps its files open, data_file() has a way around it.
        ("Outlook OST" | "Outlook PST", _) => data_file(r, path, rows, MAX_ROWS),
        (_, Err(e)) => Err(io(&e)),
        ("Outlook MSG", _) => message_file(path, rows),
        ("EML", _) => file::read(path, letters::MESSAGE as u64).map(|data| {
            let shown = path.display().to_string();
            letters::letter(rows, &shown, "0", 0, &data, data.len() as u64);
        }),
        _ => folder_file(r, path, rows),
    };
    let state = match got {
        Ok(()) => "Read".into(),
        Err(why) => {
            r.unread("messages", path.display().to_string(), &why);
            "Read failed".into()
        }
    };
    (kind, state)
}

fn store(r: &mut Reading, path: &Path) {
    let mut one = Stores::default();
    one.add(r, path, "", "", "");
    let mut row = one.rows.into_values().next().unwrap_or_default();
    let mut rows = Rows::default();
    row["kind"] = kind(path).unwrap_or("Unknown").into();
    if row["state"] == "Found"
        && let Ok(Some(m)) = exists(path)
    {
        let (kind, state) = content(r, path, &m, &mut rows);
        (row["kind"], row["state"]) = (kind.into(), state.into());
    } else {
        let why = label(row["state"].as_str().unwrap_or_default());
        r.unread("messages", path.display().to_string(), why);
    }
    (row["user"], row["found"]) = (Value::Null, Value::Null);
    r.table("stores", vec![row]);
    report_messages(r, rows);
}

fn report_messages(r: &mut Reading, mut rows: Rows) {
    newest_first(&mut rows.messages, "date");
    for (table, left) in ["headers", "attachments"].into_iter().zip(rows.left) {
        if left > 0 {
            r.row_limit(
                table,
                format!("Showing the first {MAX_ROWS} rows. Omitted {left} more."),
            );
        }
    }
    r.note("messages", HEADERS);
    if !rows.headers.is_empty() {
        r.note("messages", PLACES);
    }
    r.table("messages", rows.messages);
    r.table("headers", rows.headers);
    r.table("attachments", rows.files);
}

/// `scope` is empty for the list of stores, or the path of a store.
pub fn mail(scope: &str) -> Result<Value> {
    let mut r = Reading::new("mail");
    if scope.is_empty() {
        stores(&mut r);
    } else {
        store(&mut r, Path::new(scope));
    }
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::sample::dir;
    use crate::live::net::under;
    use std::fs;

    fn put(home: &Path, relative: &str, data: &[u8]) -> PathBuf {
        let path = under(home, relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, data).unwrap();
        path
    }

    fn open(path: &Path) -> Value {
        mail(&path.display().to_string()).unwrap()
    }

    #[test]
    fn only_a_new_store_beyond_capacity_marks_the_list_partial() {
        let d = dir("mail-cap");
        let last = put(&d.0, "last.pst", b"");
        for overflow in [false, true] {
            let mut r = Reading::new("mail");
            let mut out = Stores::default();
            for n in 1..MAX_ROWS {
                let key = format!("{n}.pst");
                out.rows.insert(key.clone(), json!({"path":key}));
            }
            out.add(&mut r, &last, "Outlook PST", "anna", "Documents");
            if overflow {
                for name in ["next.pst", "more.pst", "next.pst"] {
                    out.add(&mut r, &d.0.join(name), "Outlook PST", "anna", "Documents");
                }
            }
            for _ in 0..2 {
                out.add(
                    &mut r,
                    &d.0.join("LAST.PST"),
                    "Outlook PST",
                    "anna",
                    "Outlook settings",
                );
            }
            out.report(&mut r);
            let v = r.finish().unwrap();
            let rows = v["tables"]["stores"].as_array().unwrap();
            assert_eq!(rows.len(), 50_000);
            let kept = rows
                .iter()
                .find(|row| row["path"] == last.to_str().unwrap())
                .unwrap();
            assert_eq!(kept["found"], json!(["Documents", "Outlook settings"]));
            assert_eq!(v["state"], if overflow { "partial" } else { "ok" });
            assert_eq!(v["unread"].as_array().unwrap().len(), usize::from(overflow));
            if overflow {
                assert_eq!(v["unread"][0]["table"], "stores");
                assert_eq!(v["unread"][0]["limit"], true);
            }
        }
    }

    fn scan(root: &Path, limit: usize) -> Value {
        let mut r = Reading::new("mail");
        let mut out = Stores::default();
        thunderbird(&mut r, root.to_owned(), "anna", &mut out, limit);
        out.report(&mut r);
        r.finish().unwrap()
    }

    #[test]
    fn thunderbird_reports_skipped_entries_in_the_current_folder() {
        let d = dir("mail-items");
        put(&d.0, "Inbox", b"");
        put(&d.0, "Sent", b"");
        assert_eq!(scan(&d.0, 2)["state"], "ok");
        put(&d.0, "Trash", b"");
        let v = scan(&d.0, 2);
        assert_eq!(v["state"], "partial");
        assert_eq!(v["tables"]["stores"].as_array().unwrap().len(), 2);
        assert_eq!(v["unread"][0]["source"], d.0.to_str().unwrap());
        assert_eq!(v["unread"][0]["limit"], Value::Null);
    }

    #[test]
    fn thunderbird_reports_skipped_subfolders() {
        let d = dir("mail-sub");
        put(&d.0, "Inbox", b"");
        put(&d.0, "Archive/Sent", b"");
        let v = scan(&d.0, 2);
        assert_eq!(v["state"], "partial");
        assert_eq!(v["tables"]["stores"].as_array().unwrap().len(), 1);
        assert_eq!(v["unread"][0]["table"], "stores");
        assert_eq!(
            v["unread"][0]["source"],
            d.0.join("Archive").to_str().unwrap()
        );
        let v = scan(&d.0, 3);
        assert_eq!(v["state"], "ok");
        assert_eq!(v["tables"]["stores"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn thunderbird_reports_the_depth_boundary() {
        let d = dir("mail-depth");
        let deepest = "a/".repeat(16);
        put(&d.0, &format!("{deepest}Inbox"), b"");
        assert_eq!(scan(&d.0, ENTRIES)["state"], "ok");
        put(&d.0, &format!("{deepest}b/Sent"), b"");
        let v = scan(&d.0, ENTRIES);
        assert_eq!(v["state"], "partial");
        assert_eq!(v["tables"]["stores"].as_array().unwrap().len(), 1);
        assert_eq!(
            v["unread"][0]["source"],
            under(&d.0, &format!("{deepest}b")).to_str().unwrap()
        );
    }

    #[test]
    fn stores_of_an_account_are_listed_and_not_opened() {
        let d = dir("live-mail");
        let home = d.0.join("anna");
        put(
            &home,
            "AppData/Local/Microsoft/Outlook/a@example.com.ost",
            b"x",
        );
        put(&home, "Documents/Outlook Files/old.pst", b"x");
        put(&home, "Downloads/note.txt", b"x");
        let other = put(&d.0, "moved/Archive", b"").parent().unwrap().to_owned();
        let profile = "AppData/Roaming/Thunderbird/Profiles/x.default";
        let prefs = format!(
            "user_pref(\"mail.server.server2.directory\", {});\nuser_pref(\"mail.server.server2.directory-rel\", \"[ProfD]x\");",
            json!(other.display().to_string())
        );
        put(&home, &format!("{profile}/prefs.js"), prefs.as_bytes());
        let mail = format!("{profile}/Mail/Local Folders");
        put(&home, &format!("{mail}/Inbox"), b"");
        put(&home, &format!("{mail}/Inbox.msf"), b"");
        put(&home, &format!("{mail}/Inbox.sbd/v1.2"), b"");
        put(&home, &format!("{mail}/Inbox.sbd/v1.2.msf"), b"");
        put(&home, &format!("{mail}/Sent/cur/1.eml"), b"");
        put(&home, &format!("{mail}/filterlog.html"), b"");

        let mut r = Reading::new("mail");
        let mut out = Stores::default();
        account(&mut r, &profiles::tests::user(home.clone()), &mut out);
        let gone = home.join("gone.pst");
        out.add(&mut r, &gone, "Outlook PST", "anna", "Outlook settings");
        out.add(&mut r, &gone, "Outlook PST", "anna", "Again");
        let mut names: Vec<_> = out
            .rows
            .values()
            .map(|v| {
                let path = Path::new(v["path"].as_str().unwrap());
                let name = path.file_name().unwrap().to_str().unwrap().to_owned();
                (
                    name,
                    v["kind"].as_str().unwrap(),
                    v["state"].as_str().unwrap(),
                )
            })
            .collect();
        names.sort();
        let want = [
            ("Archive", "MBOX", "Found"),
            ("Inbox", "MBOX", "Found"),
            ("Sent", "Maildir", "Found"),
            ("a@example.com.ost", "Outlook OST", "Found"),
            ("gone.pst", "Outlook PST", "Missing"),
            ("old.pst", "Outlook PST", "Found"),
            ("v1.2", "MBOX", "Found"),
        ];
        assert_eq!(names, want.map(|(a, b, c)| (a.to_owned(), b, c)));
        let gone = &out.rows[&gone.display().to_string().to_lowercase()];
        assert_eq!(gone["found"], json!(["Outlook settings", "Again"]));
    }

    #[test]
    fn header_and_attachment_limits_are_independent() {
        for (extra_headers, extra_files) in [(0, 0), (1, 0), (0, 2), (1, 2)] {
            let mut rows = Rows {
                headers: vec![Value::Null; MAX_ROWS - 1],
                files: vec![Value::Null; MAX_ROWS - 1],
                ..Rows::default()
            };
            rows.push(
                json!({"subject": "Synthetic"}),
                vec![json!({}); 1 + extra_headers],
                vec![json!({}); 1 + extra_files],
            );
            let mut r = Reading::new("mail");
            report_messages(&mut r, rows);
            let v = r.finish().unwrap();
            let gaps = v["unread"].as_array().unwrap();
            assert_eq!(
                gaps.len(),
                usize::from(extra_headers > 0) + usize::from(extra_files > 0)
            );
            for (table, extra) in [("headers", extra_headers), ("attachments", extra_files)] {
                assert_eq!(v["tables"][table].as_array().unwrap().len(), MAX_ROWS);
                if extra > 0 {
                    let gap = gaps.iter().find(|g| g["table"] == table).unwrap();
                    assert_eq!(gap["limit"], true);
                    assert!(
                        gap["error"]
                            .as_str()
                            .unwrap()
                            .ends_with(&format!("Omitted {extra} more."))
                    );
                }
            }
        }
    }

    #[test]
    fn mbox_and_maildir_limits_start_at_the_first_omitted_message() {
        let d = dir("mail-message-cap");
        let folder = d.0.join("Maildir");
        put(&folder, "cur/a", b"Subject: one\n\n");
        put(&folder, "new/b", b"Subject: two\n\n");
        let mbox = put(
            &d.0,
            "Inbox",
            b"From \nSubject: one\n\nA\n\nFrom \nSubject: two\n\nB\n",
        );
        for path in [&folder, &mbox] {
            for free in [2, 1] {
                let mut r = Reading::new("mail");
                let mut rows = Rows {
                    messages: vec![Value::Null; MAX_ROWS - free],
                    ..Rows::default()
                };
                content(&mut r, path, &path.metadata().unwrap(), &mut rows);
                assert_eq!(rows.messages.len(), MAX_ROWS);
                let v = r.finish().unwrap();
                if free == 2 {
                    assert_eq!(v["state"], "ok");
                } else {
                    assert_eq!(v["state"], "partial");
                    assert_eq!(v["unread"].as_array().unwrap().len(), 1);
                    assert_eq!(v["unread"][0]["limit"], true);
                    assert_eq!(v["unread"][0]["table"], "messages");
                }
            }
        }
    }

    #[test]
    fn outlook_selects_nodes_before_sorting_by_date() {
        let d = dir("mail-node-order");
        for (large, name) in [(false, "small.pst"), (true, "large.ost")] {
            let mut sample = pst::tests::two_messages(large, true);
            if large {
                sample[8..10].copy_from_slice(b"SO");
            }
            let path = put(&d.0, name, &sample);
            let read = |limit| {
                let mut r = Reading::new("mail");
                let mut rows = Rows::default();
                data_file(&mut r, &path, &mut rows, limit).unwrap();
                report_messages(&mut r, rows);
                r.finish().unwrap()
            };
            let full = read(2);
            assert_eq!(full["state"], "ok");
            let normal = open(&path);
            assert_eq!(
                normal["tables"]["stores"][0]["kind"],
                if large { "Outlook OST" } else { "Outlook PST" }
            );
            assert_eq!(normal["tables"]["messages"], full["tables"]["messages"]);
            let both = full["tables"]["messages"].as_array().unwrap();
            assert_eq!(both.len(), 2);
            assert!(both[0]["date"].as_str().unwrap() > both[1]["date"].as_str().unwrap());
            let cut = read(1);
            assert_eq!(cut["tables"]["messages"], json!([both[1]]));
            assert_eq!(cut["state"], "partial");
            assert_eq!(
                cut["unread"],
                json!([{
                    "table": "messages", "source": "Row limit", "limit": true,
                    "error": "Selected the first 1 of 2 message nodes found in index order. Only selected messages are sorted by date."
                }])
            );
        }
    }

    #[test]
    fn unreadable_outlook_messages_are_not_a_row_limit() {
        let d = dir("mail-node-damaged");
        let path = put(&d.0, "damaged.pst", &pst::tests::sample(false));
        let v = open(&path);
        assert_eq!(v["tables"]["messages"].as_array().unwrap().len(), 2);
        assert_eq!(v["state"], "partial");
        assert_eq!(v["unread"].as_array().unwrap().len(), 1);
        let gap = &v["unread"][0];
        assert_eq!(gap["table"], "messages");
        assert!(gap["source"].as_str().unwrap().ends_with("damaged.pst"));
        assert!(gap.get("limit").is_none());
        assert_eq!(
            gap["error"],
            "Failed to read 1 of 2 selected message nodes."
        );

        let mut r = Reading::new("mail");
        data_file(&mut r, &path, &mut Rows::default(), 1).unwrap();
        let both = r.finish().unwrap();
        let gaps = both["unread"].as_array().unwrap();
        assert_eq!(gaps.len(), 2);
        assert!(gaps.iter().any(|g| g["limit"] == true));
        assert!(
            gaps.iter()
                .any(|g| g["source"] == gap["source"] && g.get("limit").is_none())
        );
    }

    #[test]
    fn an_opened_store_gives_its_messages() {
        let d = dir("live-mail-open");
        for large in [false, true] {
            let v = open(&put(&d.0, "a.pst", &pst::tests::sample(large)));
            let all = v["tables"]["messages"].as_array().unwrap();
            assert_eq!(v["tables"]["stores"][0]["state"], "Read");
            let m = all.iter().find(|m| m["issues"] == 0).unwrap();
            assert_eq!(m["subject"], "RE: Offer");
            assert_eq!(m["from"], "Jan <jan@example.com>");
            assert_eq!(m["folder"], "Inbox");
            assert!(m["date"].is_string());
            assert_eq!(v["tables"]["attachments"][0]["name"], "offer.pdf");
            assert_eq!(v["tables"]["attachments"][0]["message"], "RE: Offer");
        }
        let v = open(&put(
            &d.0,
            "Inbox",
            b"From \nSubject: a\n\nx\n\nFrom \nSubject: b\n\ny\n",
        ));
        assert_eq!(v["tables"]["stores"][0]["kind"], "MBOX");
        assert_eq!(v["tables"]["messages"].as_array().unwrap().len(), 2);
        assert_eq!(v["tables"]["headers"][1]["message"], "b");
        let v = open(
            put(&d.0, "Sent/cur/1.eml", b"Subject: c\r\n\r\nx\r\n")
                .ancestors()
                .nth(2)
                .unwrap(),
        );
        assert_eq!(v["tables"]["messages"][0]["subject"], "c");
    }

    #[test]
    fn a_broken_or_missing_store_says_so() {
        let d = dir("live-mail-broken");
        for (name, data) in [
            ("a.pst", &b"!BDNxxxxSM"[..]),
            ("b.msg", b"x"),
            ("c", b"a b\n"),
        ] {
            let v = open(&put(&d.0, name, data));
            assert_eq!(v["tables"]["stores"][0]["state"], "Read failed", "{name}");
            assert_eq!(v["unread"].as_array().unwrap().len(), 1);
        }
        let v = open(&d.0.join("none.eml"));
        assert_eq!(v["tables"]["stores"][0]["state"], "Missing");
        assert_eq!(v["tables"]["messages"], json!([]));
    }
}
