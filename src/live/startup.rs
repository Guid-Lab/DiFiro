//! UI-27. Autostart: programs that Windows starts by itself. Read only.
//! Program arguments are never kept: they can hold secrets.
use super::file::{self, User};
use super::page::{Tab, tab};
use super::reading::{Reading, failed, io, time, windows};
use super::win::{Checker, Key, Root, Signature, expand, names, text};
use super::{folders, jobs};
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use quick_xml::{Reader, events::Event};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use std::sync::Mutex;

const TABLE: &str = "entries";
const CURRENT: &str = r"Microsoft\Windows\CurrentVersion";
const NT: &str = r"Microsoft\Windows NT\CurrentVersion";
const CONTROL: &str = r"SYSTEM\CurrentControlSet\Control";
const SCHEDULE: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks";
const NOT_FOUND: u32 = 2;
const MAX_TASK: u64 = 1 << 20;
const MAX_HASHED: u64 = 256 << 20;
const WORKERS: usize = 4;

const LOGON: &str = "Logon";
const TASKS: &str = "Scheduled Tasks";
const SERVICES: &str = "Services";
const DRIVERS: &str = "Drivers";
const EXPLORER: &str = "Explorer";
const OTHER: &str = "Other";

const ENTRIES: Spec = Spec {
    id: "entries",
    title: "Everything",
    rows: "/tables/entries",
    key: &["/tab", "/location", "/entry", "/image"],
    fields: &[
        spec::text("Entry", 262, "/entry"),
        spec::text("Publisher", 236, "/publisher").or(Missing::NotChecked),
        spec::text("Image Path", 382, "/image"),
        spec::utc("Timestamp (file)", "/modified").or(Missing::NotCollected),
        spec::size("File Size", 90, "/size")
            .or(Missing::NotCollected)
            .hidden(),
        spec::hash("SHA-256", "/sha256").or(Missing::NotCollected),
        spec::text("Catalog", 260, "/catalog").hidden(),
        spec::text("Startup Type", 130, "/startup")
            .or(Missing::NotApplicable)
            .hidden(),
        spec::text("Account", 150, "/account")
            .or(Missing::NotApplicable)
            .hidden(),
        spec::utc("Last Run", "/last_run")
            .or(Missing::NotCollected)
            .hidden(),
        spec::text("Kind", 120, "/tab").hidden(),
        spec::text("Vendor", 90, "/vendor").hidden(),
        spec::text("Location", 420, "/location").hidden(),
    ],
    sort: None,
};

const fn only(kind: &'static str) -> Tab {
    Tab {
        spec: ENTRIES,
        only: Some(("Kind", kind, kind)),
    }
}

pub const AUTOSTART: &[Tab] = &[
    tab(ENTRIES),
    only(LOGON),
    only(TASKS),
    only(SERVICES),
    only(DRIVERS),
    only(EXPLORER),
    only(OTHER),
];

struct Entry {
    kind: &'static str,
    location: String,
    name: String,
    image: Option<String>,
    startup: Option<String>,
    account: Option<String>,
    last_run: Value,
    details: Vec<Value>,
}

fn detail(name: &str, value: impl Into<Value>) -> Value {
    json!({"name": name, "value": value.into()})
}

/// Places of one kind. A place without entries is counted, not listed.
struct Walk {
    r: Reading,
    root: String,
    entries: Vec<Entry>,
    empty: usize,
    skipped: usize,
}

impl Walk {
    fn open(&mut self, root: Root, path: &str, label: &str) -> Option<Key> {
        match Key::open(root, path) {
            Ok(key) => Some(key),
            Err(NOT_FOUND) => {
                self.empty += 1;
                None
            }
            Err(code) => {
                self.r.unread(TABLE, label, windows(code));
                None
            }
        }
    }

    fn values(&mut self, key: &Key, label: &str) -> Vec<super::win::Value> {
        let all = self
            .r
            .take(TABLE, label, key.values().map_err(windows))
            .unwrap_or_default();
        self.empty += usize::from(all.is_empty());
        all
    }

    fn children(&mut self, key: &Key, label: &str) -> Vec<String> {
        let all = self
            .r
            .take(TABLE, label, key.subkeys().map_err(windows))
            .unwrap_or_default();
        self.empty += usize::from(all.is_empty());
        all.into_iter().map(|k| k.name).collect()
    }

    fn add(&mut self, kind: &'static str, location: &str, name: &str, line: &str) -> &mut Entry {
        let program = program(line, &self.root, &|p| Path::new(p).is_file());
        let mut details = Vec::new();
        if let Some(host) = program.host {
            details.push(detail("Started by", host));
        }
        if program.arguments {
            details.push(detail("Arguments", "Withheld"));
        }
        details.push(detail("Entry added", "Not collected"));
        self.entries.push(Entry {
            kind,
            location: location.to_owned(),
            name: if name.is_empty() { "(Default)" } else { name }.to_owned(),
            image: program.path,
            startup: None,
            account: None,
            last_run: Value::Null,
            details,
        });
        let last = self.entries.len() - 1;
        &mut self.entries[last]
    }

    /// The entries of a task. `run` is None when the registry was not read.
    fn task(&mut self, name: &str, t: &Task, run: Option<Option<(u64, u32)>>) -> &mut [Entry] {
        let from = self.entries.len();
        for (command, arguments) in &t.commands {
            let quoted = match command.starts_with('"') || !command.contains(' ') {
                true => command.clone(),
                false => format!("\"{command}\""),
            };
            let line = format!("{quoted} {arguments}");
            self.add(TASKS, "Task Scheduler", name, &line);
        }
        for id in &t.classes {
            self.class(TASKS, "Task Scheduler", name, id, "");
        }
        if self.entries.len() == from {
            self.add(TASKS, "Task Scheduler", name, "");
        }
        for entry in &mut self.entries[from..] {
            if let Some(run) = run {
                let at = run.map_or(Value::Null, |r| time(r.0));
                entry.last_run =
                    json!({"state": if at.is_null() { "none" } else { "ok" }, "value": at});
            }
            if let Some((_, result)) = run.flatten().filter(|r| r.0 != 0) {
                let result = format!("0x{result:08X}");
                entry.details.push(detail("Last run result", result));
            }
            if !t.author.is_empty() {
                entry.details.push(detail("Author", t.author.clone()));
            }
        }
        &mut self.entries[from..]
    }

    /// The program of a COM class.
    fn class(&mut self, kind: &'static str, location: &str, name: &str, id: &str, own: &str) {
        let server = [
            (Root::Users, own),
            (Root::LocalMachine, r"SOFTWARE\Classes"),
        ]
        .into_iter()
        .filter(|(_, base)| !base.is_empty())
        .find_map(|(root, base)| {
            let key = Key::open(root, &format!(r"{base}\CLSID\{id}")).ok()?;
            let of = |part: &str| text(&key.child(part).ok()?, "");
            let line = of("InprocServer32").or_else(|| of("LocalServer32"))?;
            Some((line, text(&key, "")))
        });
        let (line, title) = server.unwrap_or_default();
        let shown = match name.starts_with('{') {
            true => title.as_deref().unwrap_or(name),
            false => name,
        };
        let entry = self.add(kind, location, shown, &line);
        entry.details.push(detail("Class", id));
        if let Some(title) = title {
            entry.details.push(detail("Class name", title));
        }
    }
}

struct Program {
    path: Option<String>,
    host: Option<String>,
    arguments: bool,
}

/// The program of a command line without its arguments. For rundll32 it is
/// the DLL, because the DLL is what runs.
fn program(line: &str, root: &str, is_file: &dyn Fn(&str) -> bool) -> Program {
    let line = expand(line);
    let units: Vec<u16> = line.encode_utf16().collect();
    let (kept, arguments) = crate::run_list::program(&units);
    let kept = String::from_utf16_lossy(&kept);
    if kept.is_empty() {
        return Program {
            path: None,
            host: None,
            arguments,
        };
    }
    let path = place(&kept, root, is_file);
    let file = path.rsplit('\\').next().unwrap_or_default();
    if file.eq_ignore_ascii_case("rundll32.exe")
        && let Some(dll) = rundll(&line)
    {
        return Program {
            path: Some(place(&dll, root, is_file)),
            host: Some(path),
            arguments,
        };
    }
    Program {
        path: Some(path),
        host: None,
        arguments,
    }
}

fn rundll(line: &str) -> Option<String> {
    let at = line.to_ascii_lowercase().find("rundll32")?;
    let rest = line[at + "rundll32".len()..].trim_start_matches(['.', 'e', 'x', 'E', 'X', '"']);
    let rest = rest.trim_start();
    let dll = match rest.strip_prefix('"') {
        Some(rest) => rest.split('"').next()?,
        None => rest.split(',').next()?,
    };
    let dll = dll.split(',').next()?.trim();
    (!dll.is_empty() && !dll.starts_with(['/', '-'])).then(|| dll.to_owned())
}

/// The full path of a program as Windows looks for it.
fn place(path: &str, root: &str, is_file: &dyn Fn(&str) -> bool) -> String {
    let path = path.trim().trim_matches('"');
    let bare = path.strip_prefix(r"\??\").unwrap_or(path);
    let bare = bare.strip_prefix(r"\\?\").unwrap_or(bare);
    let lower = bare.to_ascii_lowercase();
    if lower.starts_with(r"\systemroot\") {
        return format!(r"{root}\{}", &bare[r"\systemroot\".len()..]);
    }
    if lower.starts_with(r"system32\") || lower.starts_with(r"syswow64\") {
        return format!(r"{root}\{bare}");
    }
    if bare.contains('\\') {
        return bare.to_owned();
    }
    for folder in [format!(r"{root}\System32"), root.to_owned()] {
        for end in ["", ".exe", ".dll"] {
            let whole = format!(r"{folder}\{bare}{end}");
            if is_file(&whole) {
                return whole;
            }
        }
    }
    bare.to_owned()
}

/// Entries that the user turned off in Task Manager.
fn turned_off(root: Root, base: &str, list: &str) -> BTreeSet<String> {
    let path = format!(r"{base}\{CURRENT}\Explorer\StartupApproved\{list}");
    let values = Key::open(root, &path).and_then(|k| k.values());
    let values = values.unwrap_or_default().into_iter();
    let off = values.filter(|v| v.data.first().is_some_and(|b| b & 1 == 1));
    off.map(|v| v.name.to_lowercase()).collect()
}

fn state(off: &BTreeSet<String>, name: &str) -> Option<String> {
    let off = off.contains(&name.to_lowercase());
    Some(if off { "Disabled" } else { "Enabled" }.to_owned())
}

struct Hive {
    root: Root,
    /// Path of SOFTWARE under the root.
    software: String,
    label: String,
    owner: Option<User>,
}

fn hives(users: &[User]) -> Vec<Hive> {
    let mut all = vec![Hive {
        root: Root::LocalMachine,
        software: "SOFTWARE".into(),
        label: r"HKLM\SOFTWARE".into(),
        owner: None,
    }];
    all.extend(users.iter().map(|u| Hive {
        root: Root::Users,
        software: format!(r"{}\Software", u.sid),
        label: format!(r"HKU\{}\Software", u.sid),
        owner: Some(u.clone()),
    }));
    all
}

fn logon(w: &mut Walk, hives: &[Hive]) {
    for h in hives {
        let account = h.owner.as_ref().map(|u| u.name.clone());
        for (part, list) in [
            (format!(r"{CURRENT}\Run"), "Run"),
            (format!(r"{CURRENT}\RunOnce"), ""),
            (format!(r"{CURRENT}\Policies\Explorer\Run"), ""),
            (format!(r"WOW6432Node\{CURRENT}\Run"), "Run32"),
            (format!(r"WOW6432Node\{CURRENT}\RunOnce"), ""),
        ] {
            let label = format!(r"{}\{part}", h.label);
            let Some(key) = w.open(h.root, &format!(r"{}\{part}", h.software), &label) else {
                continue;
            };
            let off = turned_off(h.root, &h.software, list);
            for v in w.values(&key, &label) {
                let line = super::win::shown(&v);
                let entry = w.add(LOGON, &label, &v.name, &line);
                entry.account.clone_from(&account);
                if !list.is_empty() {
                    entry.startup = state(&off, &v.name);
                }
            }
        }
        for (part, names) in [
            (
                format!(r"{NT}\Winlogon"),
                &["Userinit", "Shell", "Taskman", "VmApplet"][..],
            ),
            (format!(r"{NT}\Windows"), &["Load", "Run"][..]),
        ] {
            let label = format!(r"{}\{part}", h.label);
            let Some(key) = w.open(h.root, &format!(r"{}\{part}", h.software), &label) else {
                continue;
            };
            for name in names {
                let line = text(&key, name).unwrap_or_default();
                for one in line.split(',').map(str::trim).filter(|l| !l.is_empty()) {
                    w.add(LOGON, &label, name, one).account.clone_from(&account);
                }
            }
        }
    }
    let label = format!(r"HKLM\{CONTROL}\SafeBoot");
    if let Some(key) = w.open(Root::LocalMachine, &format!(r"{CONTROL}\SafeBoot"), &label)
        && let Some(line) = text(&key, "AlternateShell")
    {
        w.add(LOGON, &label, "AlternateShell", &line);
    }
    for part in [
        r"SOFTWARE\Microsoft\Active Setup\Installed Components",
        r"SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components",
    ] {
        let label = format!(r"HKLM\{part}");
        let Some(key) = w.open(Root::LocalMachine, part, &label) else {
            continue;
        };
        for id in w.children(&key, &label) {
            let Ok(one) = key.child(&id) else { continue };
            if let Some(line) = text(&one, "StubPath") {
                let name = text(&one, "").unwrap_or_else(|| id.clone());
                w.add(LOGON, &label, &name, &line);
            }
        }
    }
}

fn folders(w: &mut Walk, hives: &[Hive]) {
    const START: &str = "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup";
    for h in hives {
        let folder = match &h.owner {
            None => folders::common_startup(),
            Some(u) => folders::personal(&u.path, START),
        };
        let label = folder.display().to_string();
        let Some(all) = w.r.take(TABLE, label.clone(), file::list(&folder)) else {
            continue;
        };
        let off = turned_off(h.root, &h.software, "StartupFolder");
        let mut any = false;
        for one in all {
            let name = one.file_name().to_string_lossy().into_owned();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            any = true;
            let path = one.path();
            let whole = path.display().to_string();
            let mut target = Some(whole.clone());
            let mut more = Vec::new();
            if name.to_lowercase().ends_with(".lnk") {
                more.push(detail("Shortcut", whole));
                target = match crate::lnk::header::read(&path, None) {
                    Ok(link) => link.target_paths.variants.first().map(|v| v.path.clone()),
                    Err(e) => {
                        more.push(detail("Shortcut target", failed(&e)));
                        None
                    }
                };
            }
            // Quotes keep a path with spaces in one piece.
            let line = target.map(|t| format!("\"{t}\"")).unwrap_or_default();
            let entry = w.add(LOGON, &label, &name, &line);
            entry.details.extend(more);
            entry.startup = state(&off, &name);
            entry.account = h.owner.as_ref().map(|u| u.name.clone());
        }
        w.empty += usize::from(!any);
    }
}

#[derive(Debug, Default, PartialEq)]
struct Task {
    author: String,
    account: String,
    disabled: bool,
    hidden: bool,
    triggers: Vec<String>,
    commands: Vec<(String, String)>,
    classes: Vec<String>,
}

/// Text of a file in UTF-8 or in UTF-16 with a mark.
pub(super) fn decode(data: &[u8]) -> String {
    let units = |big: bool| -> String {
        let (pairs, _) = data[2..].as_chunks::<2>();
        let all = pairs.iter().map(|c| match big {
            true => u16::from_be_bytes(*c),
            false => u16::from_le_bytes(*c),
        });
        char::decode_utf16(all)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect()
    };
    match data {
        [0xFF, 0xFE, ..] => units(false),
        [0xFE, 0xFF, ..] => units(true),
        _ => String::from_utf8_lossy(data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data)).into(),
    }
}

fn task(xml: &str) -> std::result::Result<Task, String> {
    let mut reader = Reader::from_str(xml);
    let mut path: Vec<String> = Vec::new();
    let mut value = String::new();
    let mut out = Task::default();
    let local = |name: quick_xml::name::QName| {
        String::from_utf8_lossy(name.local_name().as_ref()).into_owned()
    };
    loop {
        match reader.read_event().map_err(|e| e.to_string())? {
            Event::Start(e) => {
                path.push(local(e.name()));
                value.clear();
                match path.as_slice() {
                    [_, a, b] if a == "Triggers" => out.triggers.push(b.clone()),
                    [_, a, b] if a == "Actions" && b == "Exec" => {
                        out.commands.push(Default::default());
                    }
                    _ => {}
                }
            }
            Event::Empty(e) if path.len() == 2 && path[1] == "Triggers" => {
                out.triggers.push(local(e.name()));
            }
            Event::Text(t) => value.push_str(&String::from_utf8_lossy(&t.into_inner())),
            Event::CData(t) => value.push_str(&String::from_utf8_lossy(&t.into_inner())),
            Event::GeneralRef(entity) => {
                if entity.is_char_ref() {
                    let c = entity.resolve_char_ref().map_err(|e| e.to_string())?;
                    value.extend(c);
                } else {
                    let name = String::from_utf8_lossy(&entity).into_owned();
                    value.push_str(quick_xml::escape::resolve_xml_entity(&name).unwrap_or(""));
                }
            }
            Event::End(_) => {
                let names: Vec<&str> = path.iter().skip(1).map(String::as_str).collect();
                let text = value.trim();
                match names.as_slice() {
                    ["RegistrationInfo", "Author"] => out.author = text.into(),
                    ["Principals", "Principal", "UserId" | "GroupId"] => out.account = text.into(),
                    ["Settings", "Enabled"] => out.disabled = text == "false",
                    ["Settings", "Hidden"] => out.hidden = text == "true",
                    ["Actions", "Exec", "Command"] => {
                        if let Some(last) = out.commands.last_mut() {
                            last.0 = text.into();
                        }
                    }
                    ["Actions", "Exec", "Arguments"] => {
                        if let Some(last) = out.commands.last_mut() {
                            last.1 = text.into();
                        }
                    }
                    ["Actions", "ComHandler", "ClassId"] => out.classes.push(text.into()),
                    _ => {}
                }
                path.pop();
                value.clear();
            }
            Event::Eof if path.is_empty() => return Ok(out),
            Event::Eof => return Err("the task file is cut".into()),
            _ => {}
        }
    }
}

/// Last start and result of a task from the DynamicInfo value.
fn last_start(data: &[u8]) -> Option<(u64, u32)> {
    let time = u64::from_le_bytes(data.get(12..20)?.try_into().ok()?);
    let result = u32::from_le_bytes(data.get(24..28)?.try_into().ok()?);
    Some((time, result))
}

/// A task as the registry keeps it.
struct Kept {
    path: String,
    run: Option<(u64, u32)>,
    task: Task,
}

fn kept(w: &mut Walk) -> Option<BTreeMap<String, Kept>> {
    let label = format!(r"HKLM\{SCHEDULE}");
    let got = Key::open(Root::LocalMachine, SCHEDULE).and_then(|k| Ok((k.subkeys()?, k)));
    let (all, key) = w.r.take(TABLE, label, got.map_err(windows))?;
    let of = |name: &str| {
        let one = key.child(name).ok()?;
        let path = text(&one, "Path")?;
        let data = |name: &str| Some(one.value(name).ok()??.data);
        let mut task = data("Actions").map_or_else(Task::default, |d| actions(&d));
        task.author = text(&one, "Author").unwrap_or_default();
        let run = data("DynamicInfo").and_then(|d| last_start(&d));
        Some((path.to_lowercase(), Kept { path, run, task }))
    };
    Some(all.iter().filter_map(|k| of(&k.name)).collect())
}

/// Programs and classes from the Actions value: a version, the name of the
/// context, then one record per action. Reading stops at an unknown record.
fn actions(data: &[u8]) -> Task {
    fn take<'a>(rest: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
        let (now, next) = rest.split_at_checked(len)?;
        *rest = next;
        Some(now)
    }
    fn string(rest: &mut &[u8]) -> Option<String> {
        let len = u32::from_le_bytes(take(rest, 4)?.try_into().ok()?);
        let (units, _) = take(rest, len as usize)?.as_chunks::<2>();
        let units: Vec<u16> = units.iter().map(|c| u16::from_le_bytes(*c)).collect();
        Some(String::from_utf16_lossy(&units))
    }
    fn action(rest: &mut &[u8], version: u16, out: &mut Task) -> Option<()> {
        let kind = take(rest, 2)?;
        string(rest)?;
        match kind {
            [0x66, 0x66] => {
                let (command, arguments) = (string(rest)?, string(rest)?);
                out.commands.push((command, arguments));
                string(rest)?;
                take(rest, if version >= 3 { 2 } else { 0 })?;
            }
            [0x77, 0x77] => {
                let id: [u8; 16] = take(rest, 16)?.try_into().ok()?;
                out.classes.push(class_id(&id));
                string(rest)?;
            }
            _ => return None,
        }
        Some(())
    }
    let mut out = Task::default();
    let mut rest = data;
    let version = take(&mut rest, 2).map_or(0, |v| u16::from_le_bytes([v[0], v[1]]));
    if version >= 2 && string(&mut rest).is_none() {
        return out;
    }
    while action(&mut rest, version, &mut out).is_some() {}
    out
}

fn class_id(id: &[u8; 16]) -> String {
    let a = u32::from_le_bytes([id[0], id[1], id[2], id[3]]);
    let b = u16::from_le_bytes([id[4], id[5]]);
    let c = u16::from_le_bytes([id[6], id[7]]);
    let d: String = id[8..].iter().map(|b| format!("{b:02X}")).collect();
    format!("{{{a:08X}-{b:04X}-{c:04X}-{}-{}}}", &d[..4], &d[4..])
}

fn account(id: &str) -> String {
    let known = match id {
        "S-1-5-18" => r"NT AUTHORITY\SYSTEM",
        "S-1-5-19" => r"NT AUTHORITY\LOCAL SERVICE",
        "S-1-5-20" => r"NT AUTHORITY\NETWORK SERVICE",
        "S-1-5-32-544" => r"BUILTIN\Administrators",
        "S-1-5-32-545" => r"BUILTIN\Users",
        "S-1-5-4" => r"NT AUTHORITY\INTERACTIVE",
        "S-1-5-11" => r"NT AUTHORITY\Authenticated Users",
        "S-1-1-0" => "Everyone",
        id => id,
    };
    known.to_owned()
}

fn plan(t: &Task) -> [Value; 2] {
    let triggers = match t.triggers.is_empty() {
        true => "None".to_owned(),
        false => t.triggers.join(", "),
    };
    let hidden = if t.hidden { "Yes" } else { "No" };
    [detail("Triggers", triggers), detail("Hidden", hidden)]
}

/// Tasks of Windows before Vista, one `.job` file each.
fn old_tasks(w: &mut Walk) {
    let base = Path::new(&w.root).join("Tasks");
    let all =
        w.r.take(TABLE, base.display().to_string(), file::list(&base));
    let mut files: Vec<_> = all.into_iter().flatten().map(|e| e.path()).collect();
    files.retain(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("job")));
    files.sort_by_key(|p| p.display().to_string().to_lowercase());
    for path in files {
        let read = file::read(&path, MAX_TASK).and_then(|d| jobs::parse(&d));
        let Some(job) = w.r.take(TABLE, path.display().to_string(), read) else {
            continue;
        };
        let name = path.file_stem().unwrap_or_default().to_string_lossy();
        let t = Task {
            author: job.author,
            disabled: job.disabled,
            hidden: job.hidden,
            triggers: job.triggers,
            commands: vec![(job.program, job.parameters)],
            ..Task::default()
        };
        for entry in w.task(&format!(r"\{name}"), &t, None) {
            entry.startup = Some(if t.disabled { "Disabled" } else { "Enabled" }.into());
            entry.details.extend(plan(&t));
            if !job.comment.is_empty() {
                entry.details.push(detail("Comment", job.comment.clone()));
            }
            if let Some(at) = &job.last_run {
                let result = format!("0x{:x}", job.exit_code);
                entry
                    .details
                    .push(detail("Last run, clock of the computer", at.clone()));
                entry.details.push(detail("Last run result", result));
            }
        }
    }
}

fn tasks(w: &mut Walk, users: &[User]) {
    let base = Path::new(&w.root).join("System32").join("Tasks");
    if !base.is_dir() && Key::open(Root::LocalMachine, SCHEDULE).err() == Some(NOT_FOUND) {
        return old_tasks(w);
    }
    let mut files = Vec::new();
    let mut folders = vec![base.clone()];
    while let Some(folder) = folders.pop() {
        let label = folder.display().to_string();
        for one in
            w.r.take(TABLE, label, file::list(&folder))
                .unwrap_or_default()
        {
            match one.file_type() {
                Ok(kind) if kind.is_dir() => folders.push(one.path()),
                Ok(kind) if kind.is_file() => files.push(one.path()),
                _ => {}
            }
        }
    }
    files.sort_by_key(|p| p.display().to_string().to_lowercase());
    let mut kept = kept(w);
    for path in files {
        let part = path.strip_prefix(&base).unwrap_or(&path);
        let name = format!(r"\{}", part.display());
        let read = file::read(&path, MAX_TASK).and_then(|d| task(&decode(&d)));
        let Some(t) = w.r.take(TABLE, path.display().to_string(), read) else {
            continue;
        };
        let run = kept.as_mut().map(|k| k.remove(&name.to_lowercase()));
        let run = run.map(|k| k.and_then(|k| k.run));
        for entry in w.task(&name, &t, run) {
            entry.startup = Some(if t.disabled { "Disabled" } else { "Enabled" }.into());
            let user = users.iter().find(|u| u.sid == t.account);
            let who = user.map_or_else(|| account(&t.account), |u| u.name.clone());
            entry.account = (!who.is_empty()).then_some(who);
            entry.details.extend(plan(&t));
        }
    }
    // What is left has no file that was read above.
    let mut lone = 0;
    for k in kept.unwrap_or_default().into_values() {
        let path = base.join(k.path.trim_start_matches('\\'));
        let gone = std::fs::symlink_metadata(&path)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
        if gone {
            lone += 1;
            for entry in w.task(&k.path, &k.task, Some(k.run)) {
                entry.details.push(detail("Task file", "Missing"));
            }
        }
    }
    if lone > 0 {
        w.r.note(
            TABLE,
            format!("{lone} scheduled tasks are only in the registry. Their task file is missing."),
        );
    }
}

fn services(w: &mut Walk) {
    const PLACE: &str = r"HKLM\SYSTEM\CurrentControlSet\Services";
    let all = super::services::services().map_err(|e| failed(&e));
    let Some(all) = w.r.take(TABLE, PLACE, all) else {
        return;
    };
    let mut all = all.services;
    all.sort_by_key(|s| s.name.to_lowercase());
    for s in all {
        let Some(startup) = s
            .startup
            .value
            .filter(|v| v.starts_with("Automatic") || matches!(*v, "Boot" | "System"))
        else {
            w.skipped += 1;
            continue;
        };
        let kind = if s.driver { DRIVERS } else { SERVICES };
        let image = s.image_path.value.clone().unwrap_or_default();
        let hosted = image.to_lowercase().ends_with("svchost.exe");
        let dll = hosted.then(|| {
            let path = format!(r"SYSTEM\CurrentControlSet\Services\{}", s.name);
            let of = |k: Key| text(&k, "ServiceDll");
            let own = Key::open(Root::LocalMachine, &format!(r"{path}\Parameters"));
            let own = own.ok().and_then(of);
            own.or_else(|| Key::open(Root::LocalMachine, &path).ok().and_then(of))
        });
        let line = dll.clone().flatten().unwrap_or_else(|| image.clone());
        let line = if line.is_empty() {
            line
        } else {
            format!("\"{line}\"")
        };
        let entry = w.add(kind, PLACE, &s.name, &line);
        if hosted {
            entry.details.push(detail("Started by", image));
        }
        if dll == Some(None) {
            entry.details.push(detail("Service DLL", "Read failed"));
        }
        if s.arguments_omitted {
            entry.details.push(detail("Arguments", "Withheld"));
        }
        for (name, value) in [
            ("Display Name", &s.display_name.value),
            ("Description", &s.description.value),
        ] {
            if let Some(v) = value {
                entry.details.push(detail(name, v.clone()));
            }
        }
        entry.startup = Some(startup.to_owned());
        entry.account = s.account.value;
    }
}

fn explorer(w: &mut Walk, hives: &[Hive]) {
    const TYPES: [&str; 6] = [
        "*",
        "Directory",
        r"Directory\Background",
        "Folder",
        "Drive",
        "AllFilesystemObjects",
    ];
    const HANDLERS: [&str; 5] = [
        "ContextMenuHandlers",
        "PropertySheetHandlers",
        "DragDropHandlers",
        "CopyHookHandlers",
        "ColumnHandlers",
    ];
    for h in hives {
        let own = match &h.owner {
            Some(_) => format!(r"{}\Classes", h.software),
            None => String::new(),
        };
        for kind in TYPES {
            for handler in HANDLERS {
                let part = format!(r"Classes\{kind}\shellex\{handler}");
                let label = format!(r"{}\{part}", h.label);
                let Some(key) = w.open(h.root, &format!(r"{}\{part}", h.software), &label) else {
                    continue;
                };
                for name in w.children(&key, &label) {
                    let id = key.child(&name).ok().and_then(|k| text(&k, ""));
                    let id = id.filter(|t| t.starts_with('{')).unwrap_or(name.clone());
                    w.class(EXPLORER, &label, &name, &id, &own);
                }
            }
        }
        for part in [
            format!(r"{CURRENT}\Explorer\ShellIconOverlayIdentifiers"),
            format!(r"{CURRENT}\Explorer\Browser Helper Objects"),
        ] {
            let label = format!(r"{}\{part}", h.label);
            let Some(key) = w.open(h.root, &format!(r"{}\{part}", h.software), &label) else {
                continue;
            };
            for name in w.children(&key, &label) {
                let id = key.child(&name).ok().and_then(|k| text(&k, ""));
                let id = id.filter(|t| t.starts_with('{')).unwrap_or(name.clone());
                w.class(EXPLORER, &label, name.trim(), &id, &own);
            }
        }
        for (part, named) in [
            (format!(r"{CURRENT}\ShellServiceObjectDelayLoad"), false),
            (format!(r"{CURRENT}\Explorer\ShellExecuteHooks"), true),
            (format!(r"{CURRENT}\Explorer\SharedTaskScheduler"), true),
        ] {
            let label = format!(r"{}\{part}", h.label);
            let Some(key) = w.open(h.root, &format!(r"{}\{part}", h.software), &label) else {
                continue;
            };
            for v in w.values(&key, &label) {
                let data = super::win::shown(&v);
                let id = if named { v.name.clone() } else { data };
                w.class(EXPLORER, &label, &v.name, &id, &own);
            }
        }
    }
}

fn other(w: &mut Walk) {
    let session = format!(r"{CONTROL}\Session Manager");
    let label = format!(r"HKLM\{session}");
    if let Some(key) = w.open(Root::LocalMachine, &session, &label) {
        for name in ["BootExecute", "SetupExecute", "Execute"] {
            let all = text(&key, name).unwrap_or_default();
            for one in all.split("; ").filter(|l| !l.is_empty()) {
                // "autocheck" only names the way the program is started.
                let line = one.strip_prefix("autocheck ").unwrap_or(one);
                w.add(OTHER, &label, name, line);
            }
        }
    }
    for part in ["AppCertDlls", "KnownDLLs"] {
        let path = format!(r"{session}\{part}");
        let label = format!(r"HKLM\{path}");
        let Some(key) = w.open(Root::LocalMachine, &path, &label) else {
            continue;
        };
        for v in w.values(&key, &label) {
            if !v.name.to_lowercase().starts_with("dlldirectory") {
                let line = super::win::shown(&v);
                w.add(OTHER, &label, &v.name, &line);
            }
        }
    }
    for base in ["SOFTWARE", r"SOFTWARE\WOW6432Node"] {
        let path = format!(r"{base}\{NT}\Windows");
        let label = format!(r"HKLM\{path}");
        if let Some(key) = w.open(Root::LocalMachine, &path, &label) {
            let all = text(&key, "AppInit_DLLs").unwrap_or_default();
            let on = super::win::number(&key, "LoadAppInit_DLLs").unwrap_or_default() != 0;
            for one in all.split([',', ' ']).filter(|l| !l.is_empty()) {
                w.add(OTHER, &label, "AppInit_DLLs", one).startup =
                    Some(if on { "Enabled" } else { "Disabled" }.into());
            }
        }
        for (part, value) in [
            ("Image File Execution Options", "Debugger"),
            ("SilentProcessExit", "MonitorProcess"),
        ] {
            let path = format!(r"{base}\{NT}\{part}");
            let label = format!(r"HKLM\{path}");
            let Some(key) = w.open(Root::LocalMachine, &path, &label) else {
                continue;
            };
            for name in w.children(&key, &label) {
                let line = key.child(&name).ok().and_then(|k| text(&k, value));
                if let Some(line) = line {
                    w.add(OTHER, &label, &name, &line);
                }
            }
        }
    }
    for path in [
        format!(r"{CONTROL}\Lsa"),
        format!(r"{CONTROL}\Lsa\OSConfig"),
    ] {
        let label = format!(r"HKLM\{path}");
        let Some(key) = w.open(Root::LocalMachine, &path, &label) else {
            continue;
        };
        for name in [
            "Authentication Packages",
            "Notification Packages",
            "Security Packages",
        ] {
            let all = text(&key, name).unwrap_or_default();
            for one in all.split("; ").map(|l| l.trim_matches('"')) {
                if !one.is_empty() {
                    w.add(OTHER, &label, name, one);
                }
            }
        }
    }
    for (path, value) in [
        (format!(r"{CONTROL}\Print\Monitors"), "Driver"),
        (format!(r"{CONTROL}\Print\Providers"), "Name"),
    ] {
        let label = format!(r"HKLM\{path}");
        let Some(key) = w.open(Root::LocalMachine, &path, &label) else {
            continue;
        };
        for name in w.children(&key, &label) {
            let line = key.child(&name).ok().and_then(|k| text(&k, value));
            w.add(OTHER, &label, &name, &line.unwrap_or_default());
        }
    }
    let order = format!(r"{CONTROL}\NetworkProvider\Order");
    let label = format!(r"HKLM\{order}");
    if let Some(key) = w.open(Root::LocalMachine, &order, &label) {
        let all = text(&key, "ProviderOrder").unwrap_or_default();
        for name in all.split(',').map(str::trim).filter(|n| !n.is_empty()) {
            let path = format!(r"SYSTEM\CurrentControlSet\Services\{name}\NetworkProvider");
            let line = Key::open(Root::LocalMachine, &path).ok();
            let line = line.and_then(|k| text(&k, "ProviderPath"));
            w.add(OTHER, &label, name, &line.unwrap_or_default());
        }
    }
}

/// What is known about one program file.
pub(super) struct Facts {
    pub publisher: Value,
    pub vendor: &'static str,
    pub file: Value,
    pub sha256: Value,
    pub catalog: Option<String>,
    pub details: Vec<Value>,
}

fn publisher(signature: &Signature, company: Option<&str>) -> (String, &'static str) {
    let signer = signature.signer.as_deref();
    if signature.verdict == Some(0) {
        let name = signer.or(company).unwrap_or("Unknown signer");
        let vendor = match name {
            n if n.starts_with("Microsoft Windows") => "Windows",
            n if n.starts_with("Microsoft") => "Microsoft",
            _ => OTHER,
        };
        return (format!("(Verified) {name}"), vendor);
    }
    let name = company.or(signer).unwrap_or("Unknown publisher");
    (format!("(Not verified) {name}"), OTHER)
}

fn sha256(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut sum = Sha256::new();
    let mut part = vec![0; 1 << 20];
    loop {
        match file.read(&mut part)? {
            0 => return Ok(format!("{:x}", sum.finalize())),
            n => sum.update(&part[..n]),
        }
    }
}

pub(super) fn examine(path: &str, checker: Option<&Checker>) -> Facts {
    let mut out = Facts {
        publisher: Value::Null,
        vendor: OTHER,
        file: Value::Null,
        sha256: Value::Null,
        catalog: None,
        details: Vec::new(),
    };
    let meta = match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => {
            out.details.push(detail("File", "This is a folder"));
            return out;
        }
        Err(e) => {
            let missing = e.kind() == std::io::ErrorKind::NotFound;
            let why = match missing {
                true => "File not found".to_owned(),
                false => format!("Read failed: {}", io(&e)),
            };
            out.details.push(detail("File", why.clone()));
            if missing {
                out.publisher = why.into();
            }
            return out;
        }
    };
    out.file = file::facts(&meta);
    if meta.len() <= MAX_HASHED {
        match sha256(Path::new(path)) {
            Ok(sum) => out.sha256 = sum.into(),
            Err(e) => out.details.push(detail("SHA-256", io(&e))),
        }
    }
    let [company, description] = names(path).unwrap_or_default();
    match checker.map(|c| c.check(path)) {
        Some(Ok(signature)) => {
            let (name, vendor) = publisher(&signature, company.as_deref());
            out.publisher = name.into();
            out.vendor = vendor;
            let verdict = match signature.verdict {
                Some(0) => "Valid".to_owned(),
                Some(code) => format!("Not valid (0x{code:08X})"),
                None => "Not signed".to_owned(),
            };
            out.details.push(detail("Signature", verdict));
            out.catalog = signature.catalog;
        }
        Some(Err(e)) => out.details.push(detail("Signature", io(&e))),
        None => out.details.push(detail("Signature", "Not checked")),
    }
    for (name, value) in [("Company", company), ("File description", description)] {
        if let Some(value) = value {
            out.details.push(detail(name, value));
        }
    }
    out
}

/// Every file is read once, by several threads.
fn examine_all(paths: BTreeSet<String>, checker: Option<&Checker>) -> BTreeMap<String, Facts> {
    let next = Mutex::new(paths.into_iter());
    let done = Mutex::new(BTreeMap::new());
    std::thread::scope(|s| {
        for _ in 0..WORKERS {
            s.spawn(|| {
                loop {
                    let one = next.lock().ok().and_then(|mut n| n.next());
                    let Some(path) = one else { break };
                    let facts = examine(&path, checker);
                    if let Ok(mut done) = done.lock() {
                        done.insert(path, facts);
                    }
                }
            });
        }
    });
    done.into_inner().unwrap_or_default()
}

fn rows(entries: Vec<Entry>, facts: &BTreeMap<String, Facts>) -> Vec<Value> {
    let mut rows = Vec::new();
    let mut before = None;
    for e in entries {
        let place = (e.kind, e.location);
        if before.as_ref() != Some(&place) {
            rows.push(json!({
                "heading": true, "tab": place.0, "entry": place.1, "location": place.1,
            }));
        }
        let known = e.image.as_ref().and_then(|p| facts.get(&p.to_lowercase()));
        let mut details = e.details;
        if let Some(f) = known {
            details.extend(f.details.iter().cloned());
        }
        let of = |name: &str| known.map_or(Value::Null, |f| f.file[name].clone());
        rows.push(json!({
            "depth": 1,
            "tab": place.0,
            "entry": e.name,
            "location": place.1,
            "publisher": known.map_or(Value::Null, |f| f.publisher.clone()),
            "vendor": known.map_or(OTHER, |f| f.vendor),
            "image": e.image,
            "modified": of("modified"),
            "size": of("size"),
            "sha256": known.map_or(Value::Null, |f| f.sha256.clone()),
            "catalog": known.and_then(|f| f.catalog.clone()),
            "startup": e.startup,
            "account": e.account,
            "last_run": e.last_run,
            "details": details,
        }));
        before = Some(place);
    }
    rows
}

pub fn autostart(_: &str) -> Result<Value> {
    let mut r = Reading::new("autostart");
    let users = file::users(&mut r, TABLE);
    let mut w = Walk {
        r,
        root: file::system_root().display().to_string(),
        entries: Vec::new(),
        empty: 0,
        skipped: 0,
    };
    let hives = hives(&users);
    logon(&mut w, &hives);
    folders(&mut w, &hives);
    tasks(&mut w, &users);
    services(&mut w);
    explorer(&mut w, &hives);
    other(&mut w);
    let Walk {
        mut r,
        entries,
        empty,
        skipped,
        ..
    } = w;
    let paths: BTreeSet<String> = entries
        .iter()
        .filter_map(|e| e.image.as_ref())
        .filter(|p| p.contains('\\'))
        .map(|p| p.to_lowercase())
        .collect();
    let checker = r.take(TABLE, "Signatures", Checker::new().map_err(|e| io(&e)));
    let facts = examine_all(paths, checker.as_ref());
    if empty > 0 {
        r.note(TABLE, format!("{empty} empty locations are not listed"));
    }
    if skipped > 0 {
        r.note(
            TABLE,
            format!("{skipped} services that do not start by themselves are in Services"),
        );
    }
    r.note(
        TABLE,
        "Profiles that are not loaded, WMI subscriptions and Winsock providers are not read",
    );
    r.table(TABLE, rows(entries, &facts));
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = r"C:\Windows";

    fn known(path: &str) -> bool {
        [
            r"c:\windows\system32\userinit.exe",
            r"c:\windows\explorer.exe",
            r"c:\windows\system32\msv1_0.dll",
            r"c:\windows\system32\rundll32.exe",
        ]
        .contains(&path.to_lowercase().as_str())
    }

    #[test]
    fn a_command_line_gives_its_program() {
        for (line, path, arguments) in [
            (
                r#""C:\Program Files\A b\a.exe" /key secret"#,
                r"C:\Program Files\A b\a.exe",
                true,
            ),
            ("explorer.exe", r"C:\Windows\explorer.exe", false),
            ("msv1_0", r"C:\Windows\System32\msv1_0.dll", false),
            (
                r"\SystemRoot\System32\d.sys",
                r"C:\Windows\System32\d.sys",
                false,
            ),
            (
                r"system32\DRIVERS\d.sys",
                r"C:\Windows\system32\DRIVERS\d.sys",
                false,
            ),
            (r"\??\C:\d.sys", r"C:\d.sys", false),
            ("unknown.exe", "unknown.exe", false),
        ] {
            let p = program(line, ROOT, &known);
            assert_eq!(p.path.as_deref(), Some(path), "{line}");
            assert_eq!(p.arguments, arguments, "{line}");
            assert!(p.host.is_none(), "{line}");
        }
        assert!(program("", ROOT, &known).path.is_none());
    }

    #[test]
    fn rundll32_gives_its_dll() {
        for line in [
            r#"rundll32.exe C:\a\x.dll,Start secret"#,
            r#""C:\Windows\System32\rundll32.exe" "C:\a\x.dll",Start secret"#,
            r#"C:\Windows\System32\rundll32.exe  C:\a\x.dll,Start"#,
        ] {
            let p = program(line, ROOT, &known);
            assert_eq!(p.path.as_deref(), Some(r"C:\a\x.dll"), "{line}");
            assert!(p.host.unwrap().ends_with("rundll32.exe"), "{line}");
            assert!(p.arguments, "{line}");
        }
    }

    #[test]
    fn a_publisher_reads_as_in_autoruns() {
        let sign = |verdict, signer: Option<&str>| Signature {
            verdict,
            signer: signer.map(str::to_owned),
            catalog: None,
        };
        let windows = sign(Some(0), Some("Microsoft Windows Publisher"));
        let of = |s: &Signature| publisher(s, Some("Lab"));
        assert_eq!(
            of(&windows),
            ("(Verified) Microsoft Windows Publisher".into(), "Windows")
        );
        let microsoft = sign(Some(0), Some("Microsoft Corporation"));
        assert_eq!(of(&microsoft).1, "Microsoft");
        // A name in a signature that is not trusted proves nothing.
        let bad = sign(Some(0x800B_0109), Some("Microsoft Corporation"));
        assert_eq!(of(&bad), ("(Not verified) Lab".into(), OTHER));
        assert_eq!(of(&sign(None, None)), ("(Not verified) Lab".into(), OTHER));
    }

    #[test]
    fn a_task_file_is_read() {
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>Lab &amp; Co</Author></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger><BootTrigger/></Triggers>
  <Principals><Principal id="A"><UserId>S-1-5-18</UserId></Principal></Principals>
  <Settings><Enabled>false</Enabled><Hidden>true</Hidden></Settings>
  <Actions Context="A">
    <Exec><Command>C:\a b\t.exe</Command><Arguments>secret</Arguments></Exec>
    <ComHandler><ClassId>{0-1}</ClassId><Data>x</Data></ComHandler>
  </Actions>
</Task>"#;
        let mut data = vec![0xFF, 0xFE];
        data.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
        let t = task(&decode(&data)).unwrap();
        assert_eq!(t.author, "Lab & Co");
        assert_eq!(t.triggers, ["LogonTrigger", "BootTrigger"]);
        assert_eq!(account(&t.account), r"NT AUTHORITY\SYSTEM");
        assert!(t.disabled && t.hidden);
        assert_eq!(t.commands, [(r"C:\a b\t.exe".into(), "secret".into())]);
        assert_eq!(t.classes, ["{0-1}"]);
        assert!(task(&xml[..300]).is_err());
    }

    #[test]
    fn the_actions_kept_in_the_registry_are_read() {
        let string = |t: &str| {
            let text: Vec<u8> = t.encode_utf16().flat_map(u16::to_le_bytes).collect();
            [&(text.len() as u32).to_le_bytes()[..], &text].concat()
        };
        let mut data = vec![3, 0];
        data.extend(string("Author"));
        data.extend([0x66, 0x66]);
        for part in ["", r"%windir%\a b.exe", "/secret", ""] {
            data.extend(string(part));
        }
        data.extend([0, 0, 0x77, 0x77]);
        data.extend(string(""));
        data.extend([0x78, 0x56, 0x34, 0x12, 0xCD, 0xAB, 0x01, 0xEF]);
        data.extend(1..=8);
        data.extend(string("data"));
        let t = actions(&data);
        assert_eq!(
            t.commands,
            [(r"%windir%\a b.exe".to_owned(), "/secret".to_owned())]
        );
        assert_eq!(t.classes, ["{12345678-ABCD-EF01-0102-030405060708}"]);
        for len in 0..data.len() {
            assert!(actions(&data[..len]).classes.len() <= 1);
        }
    }

    #[test]
    fn the_last_start_of_a_task_is_read() {
        let mut data = vec![0; 28];
        data[12..20].copy_from_slice(&133_000_000_000_000_000_u64.to_le_bytes());
        data[24..28].copy_from_slice(&1_u32.to_le_bytes());
        assert_eq!(last_start(&data), Some((133_000_000_000_000_000, 1)));
        assert_eq!(last_start(&data[..20]), None);
    }

    #[test]
    fn entries_stand_under_their_place() {
        let entry = |kind, location: &str, name: &str| Entry {
            kind,
            location: location.into(),
            name: name.into(),
            image: None,
            startup: None,
            account: None,
            last_run: Value::Null,
            details: Vec::new(),
        };
        let all = vec![
            entry(LOGON, "A", "1"),
            entry(LOGON, "A", "2"),
            entry(OTHER, "B", "3"),
        ];
        let mut r = Reading::new("autostart");
        r.table(TABLE, rows(all, &BTreeMap::new()));
        let report = r.finish().unwrap();
        let read_utc = String::new();
        let source = crate::grid::Source::Live { read_utc };
        let page = super::super::page::find("autostart").unwrap();
        let grids = page.grids(&report, "", &source);
        let whole = &grids[0];
        let depths: Vec<_> = whole.rows.iter().map(|r| (r.heading, r.depth)).collect();
        assert_eq!(
            depths,
            [(true, 0), (false, 1), (false, 1), (true, 0), (false, 1)]
        );
        assert_eq!(whole.entries(), 3);
        assert_eq!(whole.rows[0].cells[1].text, "");
        assert_eq!(whole.rows[1].cells[1].text, "Not checked");
        assert_eq!((grids[1].rows.len(), grids[1].entries()), (3, 2));
        let mut look = crate::grid::Look::of(whole);
        assert_eq!(whole.shown(&look).len(), 5);
        look.filter = "3".into();
        assert_eq!(whole.shown(&look).len(), 2);
    }
}
