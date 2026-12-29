//! UI-27. Event logs, Rule hits and PowerShell of the running system.
use super::file;
use super::folders::personal;
use super::page::{Tab, tab};
use super::reading::{MAX_ROWS, Reading, io, time as moment};
use super::win::events::{Event, each_document, newest, xml as event_xml};
use crate::evtx::{rules as ev_rules, system::SystemFields};
use crate::grid::spec::{self, Spec};
use crate::pshist::{history, link, redact};
use crate::{Error, Result};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Error as IoError, Result as IoResult};

pub mod xml;

const MAIN: &[&str] = &["Application", "Security", "Setup", "System"];
const POWERSHELL_LOG: &str = "Microsoft-Windows-PowerShell/Operational";
const MORE: &[&str] = &[
    "Windows PowerShell",
    POWERSHELL_LOG,
    "PowerShellCore/Operational",
    "Microsoft-Windows-TaskScheduler/Operational",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "Microsoft-Windows-Bits-Client/Operational",
    "Microsoft-Windows-WMI-Activity/Operational",
    "Microsoft-Windows-WinRM/Operational",
    "Microsoft-Windows-CodeIntegrity/Operational",
    "Microsoft-Windows-AppLocker/EXE and DLL",
    "Microsoft-Windows-AppLocker/MSI and Script",
    "Microsoft-Windows-Sysmon/Operational",
];
const NO_CHANNEL: i32 = 15007;
const DAY: u64 = 24 * 3600 * 10_000_000;
const AUDIT_FAILURE: u64 = 1 << 52;
const AUDIT_SUCCESS: u64 = 1 << 53;
const RULES: &[u8] = include_bytes!("../../rules/ev/difiro-ev-wzorcowe.json");
const MAX_HISTORY: u64 = 64 * 1024 * 1024;

const ALL: Spec = Spec {
    id: "events",
    title: "All events",
    rows: "/tables/events",
    key: &["/log", "/record"],
    fields: &[
        spec::text("Level", 124, "/level"),
        spec::utc("Date and Time", "/time"),
        spec::text("Source", 266, "/source"),
        spec::number("Event ID", 72, "/event_id"),
        spec::number("Task", 66, "/task"),
        spec::number("Record ID", 84, "/record"),
        spec::text("Event Data", 420, "/data"),
        spec::text("Log", 260, "/log"),
        spec::text("Computer", 160, "/computer").hidden(),
        spec::text("User SID", 220, "/user").hidden(),
        spec::number("Process ID", 84, "/pid").hidden(),
        spec::number("Thread ID", 84, "/tid").hidden(),
        spec::number("Opcode", 72, "/opcode").hidden(),
        spec::text("Age", 110, "/age").hidden(),
    ],
    sort: Some("-Date and Time"),
};

const fn log(name: &'static str) -> Tab {
    Tab {
        spec: ALL,
        only: Some(("Log", name, name)),
    }
}

pub const EVENTS: &[Tab] = &[
    tab(ALL),
    log("Application"),
    log("Security"),
    log("Setup"),
    log("System"),
];

/// Channels whose values can hold a command line or a script.
fn withheld(channel: &str, id: u32) -> bool {
    match channel {
        "Security" => matches!(id, 4688 | 4697 | 4698 | 4702),
        "System" => id == 7045,
        c => c.contains("Sysmon") || c.contains("PowerShell") || c.contains("TaskScheduler"),
    }
}

fn level(e: &Event) -> &'static str {
    match e.level {
        _ if e.keywords & AUDIT_FAILURE != 0 && e.channel == "Security" => "Audit Failure",
        _ if e.keywords & AUDIT_SUCCESS != 0 && e.channel == "Security" => "Audit Success",
        1 => "Critical",
        2 => "Error",
        3 => "Warning",
        5 => "Verbose",
        _ => "Information",
    }
}

/// First values of an event in one line.
fn brief(e: &Event, set: &redact::RedactSet) -> Value {
    if withheld(&e.channel, e.event_id) && !e.data.is_empty() {
        return "Open Event Data below".into();
    }
    let mut out = String::new();
    for v in e.data.iter().filter(|v| !v.trim().is_empty()) {
        if set.hit(v).is_some() {
            return xml::WITHHELD.into();
        }
        if out.chars().count() < 200 {
            out.push_str(if out.is_empty() { "" } else { ", " });
            let words: Vec<&str> = v.split_whitespace().collect();
            out.extend(words.join(" ").chars().take(120));
        }
    }
    out.into()
}

/// Notes a channel that this computer does not have, and tells the rest.
pub(super) fn channel_error(r: &mut Reading, tables: &[&str], channel: &str, e: &IoError) {
    for t in tables {
        if e.raw_os_error() == Some(NO_CHANNEL) {
            r.note(t, format!("{channel}: this log is not on this computer"));
        } else {
            r.unread(t, channel, io(e));
        }
    }
}

/// Runs a reading of every channel at once.
pub(super) fn channels<T: Send>(
    names: &[&str],
    read: impl Fn(&str) -> IoResult<T> + Sync,
) -> Vec<(String, IoResult<T>)> {
    std::thread::scope(|s| {
        let read = &read;
        let all: Vec<_> = names
            .iter()
            .map(|n| (*n, s.spawn(move || read(n))))
            .collect();
        all.into_iter()
            .map(|(n, t)| {
                let got = t.join().unwrap_or_else(|_| Err(IoError::other("stopped")));
                (n.to_owned(), got)
            })
            .collect()
    })
}

pub const TRIAGE: &str = "Security + System";

fn event_channels(scope: &str) -> Vec<&str> {
    match scope {
        "" => MAIN.iter().chain(MORE).copied().collect(),
        TRIAGE => vec!["Security", "System"],
        one => vec![one],
    }
}

pub const REGISTERED: &str = "Registered channels";

pub(super) const CHANNELS: Spec = Spec {
    id: "channels",
    title: "Channel inventory",
    rows: "/tables/channels",
    key: &["/channel"],
    fields: &[
        spec::text("Channel", 390, "/channel"),
        spec::text("State", 120, "/state"),
        spec::number("Read", 100, "/read"),
        spec::number("Retained", 100, "/retained"),
        spec::text("Error", 180, "/error"),
    ],
    sort: Some("Channel"),
};

fn registered_events(
    list: impl FnOnce(&mut Vec<String>) -> IoResult<()>,
    read: impl Fn(&str, usize) -> IoResult<Vec<Event>>,
    limit: usize,
) -> Result<Value> {
    let mut r = Reading::new("events");
    let mut names = Vec::new();
    if let Err(e) = list(&mut names) {
        r.unread("channels", "Channel enumeration", io(&e));
    } else if names.is_empty() {
        r.unread("channels", "Channel enumeration", "No channels returned");
    }
    names.sort();
    let count = names.len();
    names.dedup();
    if count != names.len() {
        r.unread(
            "channels",
            "Channel enumeration",
            "Duplicate names returned",
        );
    }
    if names.len() > MAX_ROWS {
        r.row_limit(
            "channels",
            format!(
                "First {MAX_ROWS} of {} registered channels queried.",
                names.len()
            ),
        );
        names.truncate(MAX_ROWS);
    }
    let mut inventory = Vec::new();
    let mut found = Vec::new();
    // Bound the working set independently of the number of registered logs.
    let rank =
        |(i, e): &(usize, Event)| (std::cmp::Reverse(e.time), *i, std::cmp::Reverse(e.record));
    for (i, name) in names.iter().enumerate() {
        match read(name, limit + 1) {
            Ok(events) => {
                let n = events.len();
                inventory.push(json!({"channel":name,"read":n,"retained":0,"error":""}));
                found.extend(events.into_iter().map(|event| (i, event)));
                if found.len() > 2 * limit {
                    found.select_nth_unstable_by_key(limit, rank);
                    found.truncate(limit);
                }
            }
            Err(e) => {
                let error = io(&e);
                r.unread("channels", name, &error);
                inventory.push(
                    json!({"channel":name,"read":null,"retained":0,"state":"Unread","error":error}),
                );
            }
        }
    }
    found.sort_by_key(rank);
    found.truncate(limit);
    let mut kept = vec![0usize; names.len()];
    for (i, _) in &found {
        kept[*i] += 1;
    }
    let mut limited = false;
    for (row, n) in inventory.iter_mut().zip(kept) {
        if let Some(read) = row["read"].as_u64() {
            row["retained"] = json!(n);
            row["state"] = if read > n as u64 {
                limited = true;
                "Limited"
            } else if read == 0 {
                "Empty"
            } else {
                "Read"
            }
            .into();
        }
    }
    if limited {
        r.row_limit(
            "events",
            format!("Only {limit} event headers retained across all channels"),
        );
    }
    r.note("channels", format!("Event headers only. Read counts include the extra row used to detect truncation, up to {} per channel.", limit + 1));
    r.table("channels", inventory);
    let rows = found
        .iter()
        .map(|(i, event)| (event, Some(names[*i].as_str())));
    event_rows(r, rows, None)
}

pub fn events(scope: &str) -> Result<Value> {
    if scope == REGISTERED {
        return registered_events(
            super::win::events::registered,
            |name, n| newest(name, "*", n, false),
            MAX_ROWS,
        );
    }
    selected_events(scope, MAX_ROWS, |name, n| newest(name, "*", n, true))
}

fn selected_events(
    scope: &str,
    limit: usize,
    read: impl Fn(&str, usize) -> IoResult<Vec<Event>> + Sync,
) -> Result<Value> {
    let set = redact::load(None)?;
    let mut r = Reading::new("events");
    let names = event_channels(scope);
    let mut found = Vec::new();
    for (name, got) in channels(&names, |c| read(c, limit + 1)) {
        match got {
            Ok(mut some) => found.append(&mut some),
            Err(e) if !scope.is_empty() => r.unread("events", name, io(&e)),
            Err(e) => channel_error(&mut r, &["events"], &name, &e),
        }
    }
    if found.is_empty() && !scope.is_empty() {
        r.note("events", format!("{scope}: no events were read"));
    }
    found.sort_by_key(|e| std::cmp::Reverse(e.time));
    if found.len() > limit {
        found.truncate(limit);
        r.row_limit(
            "events",
            format!("Only the newest {limit} events were retained across the selected logs"),
        );
    }
    event_rows(r, found.iter().map(|e| (e, None)), Some(&set))
}

fn event_rows<'a>(
    mut r: Reading,
    found: impl Iterator<Item = (&'a Event, Option<&'a str>)>,
    set: Option<&redact::RedactSet>,
) -> Result<Value> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() * 10_000_000 + 116_444_736_000_000_000);
    let rows = found
        .map(|(e, channel)| {
            let mut row = json!({
                "level": level(e),
                "time": moment(e.time),
                "source": e.provider,
                "event_id": e.event_id,
                "task": e.task,
                "record": e.record,
                "data": set.map(|set| brief(e, set)),
                "log": e.channel,
                "computer": e.computer,
                "user": e.user,
                "pid": e.pid,
                "tid": e.tid,
                "opcode": e.opcode,
                "age": if e.time.saturating_add(DAY) >= now { "Last 24 hours" } else { "Older" },
            });
            if let Some(channel) = channel {
                row["queried_channel"] = channel.into();
            }
            row
        })
        .collect();
    r.table("events", rows);
    r.finish()
}

pub const HITS: &[Tab] = &[
    tab(Spec {
        id: "hits",
        title: "Rule hits",
        rows: "/tables/hits",
        key: &["/rule", "/channel", "/record"],
        fields: &[
            spec::utc("Time Created", "/time"),
            spec::text("Level", 90, "/level"),
            spec::text("Rule Title", 292, "/title"),
            spec::text("Rule ID", 150, "/rule"),
            spec::list("ATT&CK", 110, "/attack"),
            spec::text("Channel", 180, "/channel"),
            spec::number("Event ID", 76, "/event_id"),
            spec::number("Record ID", 88, "/record"),
            spec::text("Computer", 150, "/computer"),
            spec::text("Provider", 240, "/provider").hidden(),
        ],
        sort: Some("-Time Created"),
    }),
    tab(Spec {
        id: "rules",
        title: "Rules",
        rows: "/tables/rules",
        key: &["/index"],
        fields: &[
            spec::text("Rule ID", 150, "/rule"),
            spec::text("Rule Title", 292, "/title"),
            spec::text("Level", 90, "/level"),
            spec::text("State", 110, "/state"),
            spec::number("Events Checked", 120, "/checked"),
            spec::number("Hits", 80, "/hits"),
            spec::list("ATT&CK", 110, "/attack"),
            spec::text("Channel", 260, "/channel"),
            spec::text("Reason", 260, "/reason"),
        ],
        sort: Some("Rule ID"),
    }),
];

#[derive(Default)]
struct Checked {
    events: usize,
    unread: usize,
    counts: BTreeMap<usize, (usize, usize)>,
    hits: Vec<Value>,
}

fn check(set: &ev_rules::RuleSet, document: &str, out: &mut Checked, limit: usize) {
    out.events += 1;
    let root = xml::parse(document).ok();
    let Some((root, (f, _))) = root.and_then(|r| SystemFields::read(&r).map(|f| (r, f))) else {
        out.unread += 1;
        return;
    };
    let (scoped, matched) = set.matching(&ev_rules::event_fields(&f, &root));
    for i in scoped {
        out.counts.entry(i).or_default().0 += 1;
    }
    for i in matched {
        out.counts.entry(i).or_default().1 += 1;
        if out.hits.len() < limit {
            let rule = &set.report.rules[i];
            out.hits.push(json!({
                "time": f.time_created,
                "level": rule.level,
                "title": rule.title,
                "rule": rule.id,
                "attack": rule.attack,
                "channel": f.channel,
                "event_id": f.event_id,
                "record": f.record_id,
                "computer": f.computer,
                "provider": f.provider,
            }));
        }
    }
}

pub fn hits(_: &str) -> Result<Value> {
    let set = ev_rules::parse("built-in", RULES)?;
    let loaded = || set.report.rules.iter().filter(|x| x.state == "loaded");
    let named: BTreeSet<&str> = loaded().filter_map(|x| x.channel.as_deref()).collect();
    let mut names: Vec<&str> = named.into_iter().collect();
    if loaded().any(|x| x.channel.is_none()) {
        let more = MAIN.iter().chain(MORE).copied();
        let more: Vec<&str> = more.filter(|c| !names.contains(c)).collect();
        names.extend(more);
    }
    let done = channels(&names, |c| {
        let mut out = Checked::default();
        each_document(c, "*", |document| {
            check(&set, &document, &mut out, MAX_ROWS);
            true
        })?;
        Ok(out)
    });
    hit_report(&set, done, MAX_ROWS)
}

fn hit_report(
    set: &ev_rules::RuleSet,
    done: Vec<(String, IoResult<Checked>)>,
    limit: usize,
) -> Result<Value> {
    let mut r = Reading::new("rules");
    let mut counts: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
    let mut rows = Vec::new();
    let mut unread: BTreeSet<String> = BTreeSet::new();
    for (name, got) in done {
        match got {
            Ok(mut some) => {
                r.note("hits", format!("{name}: {} events checked", some.events));
                if some.unread > 0 {
                    let why = format!("{} events could not be decoded", some.unread);
                    r.unread("hits", &name, why);
                }
                for (i, (a, b)) in some.counts {
                    let sum = counts.entry(i).or_default();
                    *sum = (sum.0 + a, sum.1 + b);
                }
                rows.append(&mut some.hits);
            }
            Err(e) => {
                channel_error(&mut r, &["hits", "rules"], &name, &e);
                unread.insert(name);
            }
        }
    }
    rows.sort_by(|a, b| b["time"].as_str().cmp(&a["time"].as_str()));
    let total: usize = counts.values().map(|(_, hits)| hits).sum();
    if total > limit {
        r.row_limit("hits", format!("Showing {limit} of {total} rule hits."));
        rows.truncate(limit);
    }
    r.table("hits", rows);
    let rules = set.report.rules.iter().map(|x| {
        let here = x.channel.as_ref().is_none_or(|c| !unread.contains(c));
        let (checked, hits) = counts.get(&x.index).copied().unwrap_or_default();
        let count = |n: usize| match x.state {
            "loaded" if here => json!(n),
            _ => json!({"state": "failed", "error": "Not checked"}),
        };
        json!({
            "index": x.index,
            "rule": x.id,
            "title": x.title,
            "level": x.level,
            "state": match x.state {
                "loaded" if here => "Checked",
                "loaded" => "Log not read",
                "skipped" => "Not supported",
                _ => "Invalid",
            },
            "checked": count(checked),
            "hits": count(hits),
            "attack": x.attack,
            "channel": x.channel,
            "reason": x.text,
        })
    });
    r.table("rules", rules.collect());
    r.note(
        "rules",
        format!(
            "Built-in rule set, version {}, SHA-256 {}",
            set.report.version, set.report.sha256
        ),
    );
    r.finish()
}

pub const POWERSHELL: &[Tab] = &[
    tab(Spec {
        id: "history",
        title: "History file",
        rows: "/tables/history",
        key: &["/file", "/number"],
        fields: &[
            spec::number("#", 56, "/number"),
            spec::text("User", 120, "/user"),
            spec::text("Command", 560, "/command"),
            spec::number("Lines", 60, "/lines"),
            spec::text("State", 100, "/state"),
            spec::text("Script Block", 110, "/block"),
            spec::utc("Candidate Time", "/time"),
            spec::number("First Line", 80, "/first").hidden(),
            spec::number("Last Line", 80, "/last").hidden(),
            spec::text("File", 420, "/file").hidden(),
        ],
        sort: None,
    }),
    tab(Spec {
        id: "blocks",
        title: "Script blocks (4104)",
        rows: "/tables/blocks",
        key: &["/id", "/computer", "/record"],
        fields: &[
            spec::utc("First Time", "/time"),
            spec::text("Script Text", 460, "/text"),
            spec::text("Parts", 80, "/parts"),
            spec::number("Not Collected", 104, "/missing"),
            spec::text("State", 110, "/state"),
            spec::text("Path", 206, "/path"),
            spec::text("Script Block ID", 270, "/id").hidden(),
            spec::utc("Last Time", "/last").hidden(),
            spec::text("User SID", 220, "/user").hidden(),
            spec::text("Computer", 160, "/computer").hidden(),
            spec::text("Channel", 280, "/channel").hidden(),
            spec::number("Record ID", 88, "/record").hidden(),
        ],
        sort: Some("-First Time"),
    }),
    tab(Spec {
        id: "files",
        title: "Files",
        rows: "/tables/files",
        key: &["/file"],
        fields: &[
            spec::text("User", 120, "/user"),
            spec::text("File", 520, "/file"),
            spec::size("Size", 100, "/size"),
            spec::number("Commands", 90, "/commands"),
            spec::text("Encoding", 110, "/encoding"),
            spec::utc("Created", "/created"),
            spec::utc("Modified", "/modified"),
            spec::hash("SHA-256", "/sha256"),
        ],
        sort: Some("User"),
    }),
];

#[derive(Default)]
struct Block {
    parts: BTreeMap<u32, String>,
    total: u32,
    first: String,
    last: String,
    path: String,
    user: String,
    record: u64,
    conflict: bool,
}

/// Script blocks by their identifier and computer.
type Blocks = BTreeMap<(String, String), Block>;

enum Part {
    Stored,
    Limit,
}

fn part(out: &mut Blocks, document: &str, limit: usize) -> Option<Part> {
    let root = xml::parse(document).ok()?;
    let (f, _) = SystemFields::read(&root)?;
    let data: HashMap<String, String> = xml::data(&root).into_iter().collect();
    let text = |name: &str| data.get(name).cloned().unwrap_or_default();
    let id = text("ScriptBlockId")
        .trim_matches(['{', '}'])
        .to_ascii_lowercase();
    let (number, total) = (
        text("MessageNumber").parse().ok()?,
        text("MessageTotal").parse().ok()?,
    );
    if id.is_empty() || number == 0 || number > total {
        return None;
    }
    let key = (id, f.computer.unwrap_or_default());
    if out.len() >= limit && !out.contains_key(&key) {
        return Some(Part::Limit);
    }
    let time = f.time_created.unwrap_or_default();
    let block = out.entry(key).or_insert_with(|| Block {
        total,
        first: time.clone(),
        last: time.clone(),
        path: text("Path"),
        user: f.user_sid.clone().unwrap_or_default(),
        ..Block::default()
    });
    if time <= block.first {
        block.record = f.record_id.unwrap_or_default();
        block.first = time.clone();
    }
    block.last = std::mem::take(&mut block.last).max(time);
    let words = text("ScriptBlockText");
    let before = block.parts.insert(number, words.clone());
    block.conflict |= block.total != total || before.is_some_and(|b| b != words);
    Some(Part::Stored)
}

impl Block {
    fn missing(&self) -> usize {
        let have = self.parts.keys().filter(|n| **n <= self.total).count();
        (self.total as usize).saturating_sub(have)
    }
    fn text(&self) -> String {
        self.parts.values().map(String::as_str).collect()
    }
}

fn read_blocks(
    r: &mut Reading,
    limit: usize,
    visit: impl FnOnce(&mut dyn FnMut(String) -> bool) -> IoResult<()>,
) -> (Blocks, bool) {
    let mut blocks = Blocks::new();
    let mut bad = 0;
    let mut limited = false;
    let read = visit(&mut |document| {
        match part(&mut blocks, &document, limit) {
            None => bad += 1,
            Some(Part::Limit) => limited = true,
            Some(Part::Stored) => {}
        }
        !limited
    });
    if limited {
        r.row_limit(
            "blocks",
            format!("Stopped at {limit} script blocks. Further events were omitted."),
        );
    }
    if let Err(e) = &read {
        channel_error(r, &["blocks"], POWERSHELL_LOG, e);
    }
    if bad > 0 {
        let why = format!("{bad} events could not be decoded");
        r.unread("blocks", POWERSHELL_LOG, why);
    }
    let damaged = blocks
        .values()
        .filter(|b| b.conflict || b.missing() > 0)
        .count();
    if damaged > 0 {
        r.unread(
            "blocks",
            POWERSHELL_LOG,
            format!("Incomplete or conflicting script blocks: {damaged}"),
        );
    }
    let complete = read.is_ok() && !limited && bad == 0 && damaged == 0;
    (blocks, complete)
}

pub fn powershell(_: &str) -> Result<Value> {
    let set = redact::load(None)?;
    let mut r = Reading::new("powershell");
    let (blocks, complete) = read_blocks(&mut r, MAX_ROWS, |visit| {
        each_document(POWERSHELL_LOG, "*[System[(EventID=4104)]]", visit)
    });
    // One block with the same text and user gives the command its time.
    let mut times: HashMap<(String, String), Vec<&Block>> = HashMap::new();
    for b in blocks.values().filter(|_| complete) {
        let key = (b.user.clone(), link::normalize(&b.text()));
        times.entry(key).or_default().push(b);
    }
    let (mut commands, mut files) = (Vec::new(), Vec::new());
    for user in file::users(&mut r, "history") {
        let below = "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine";
        let folder = personal(&user.path, below);
        let place = folder.display().to_string();
        let Some(all) = r.take("history", place, file::list(&folder)) else {
            continue;
        };
        for entry in all {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.to_ascii_lowercase().ends_with("_history.txt") {
                continue;
            }
            let path = entry.path();
            let place = path.display().to_string();
            let Some(bytes) = r.take("history", &*place, file::read(&path, MAX_HISTORY)) else {
                continue;
            };
            let mut h = history::describe(&path, &bytes, true);
            let found: Vec<&[&Block]> = h
                .commands
                .iter()
                .map(|c| {
                    let key = (user.sid.clone(), link::normalize(&c.text));
                    times.get(&key).map(Vec::as_slice).unwrap_or_default()
                })
                .collect();
            let shown: Vec<bool> = h
                .commands
                .iter()
                .map(|c| set.hit(&c.text).is_none())
                .collect();
            redact::history(&mut h, &set);
            let facts = entry
                .metadata()
                .map(|m| file::facts(&m))
                .unwrap_or_default();
            files.push(json!({
                "user": user.name,
                "file": place,
                "size": h.size,
                "commands": h.command_count,
                "encoding": h.encoding,
                "created": facts["created"],
                "modified": facts["modified"],
                "sha256": h.sha256,
            }));
            for ((c, found), shown) in h.commands.iter().zip(found).zip(shown) {
                let (block, time) = match (complete, found) {
                    (false, _) => ("Not checked", Value::Null),
                    (_, []) => ("None", Value::Null),
                    (_, [one]) => ("One match", json!(one.first)),
                    _ => ("Several", Value::Null),
                };
                commands.push(json!({
                    "number": c.index,
                    "user": user.name,
                    "command": if shown { c.text.replace('\n', " \u{21b5} ") } else { xml::WITHHELD.into() },
                    "lines": c.line_count,
                    "state": match () {
                        () if !shown => "Withheld",
                        () if c.damaged => "Damaged",
                        () if !c.complete => "Incomplete",
                        () => "Complete",
                    },
                    "block": block,
                    "time": time,
                    "first": c.first_line,
                    "last": c.last_line,
                    "file": place,
                }));
            }
        }
    }
    if complete {
        r.note(
            "history",
            "A candidate time requires a single script block with matching text and user.",
        );
    } else {
        r.note(
            "history",
            "Script block coverage is incomplete. Candidate times were omitted.",
        );
    }
    r.table("history", commands);
    r.table("files", files);
    let rows = blocks.iter().map(|((id, computer), b)| {
        let text = b.text();
        let shown: Vec<&str> = text
            .lines()
            .map(|l| {
                if set.hit(l).is_some() {
                    xml::WITHHELD
                } else {
                    l
                }
            })
            .collect();
        // A word split between two lines is still found in the whole text.
        let hidden = shown.contains(&xml::WITHHELD);
        let whole = set.hit(&text).is_some() && !hidden;
        let details: Vec<Value> = shown
            .iter()
            .take(if whole { 0 } else { 500 })
            .enumerate()
            .map(|(i, l)| json!({"name": format!("Line {}", i + 1), "value": l}))
            .collect();
        json!({
            "id": id,
            "computer": computer,
            "time": b.first,
            "last": b.last,
            "text": if whole {
                xml::WITHHELD.to_owned()
            } else {
                shown.iter().map(|l| l.trim()).filter(|l| !l.is_empty()).collect::<Vec<_>>()
                    .join(" \u{21b5} ").chars().take(400).collect()
            },
            "parts": format!("{} of {}", b.parts.len(), b.total),
            "missing": b.missing(),
            "state": match () {
                () if b.conflict => "Conflict",
                () if b.missing() > 0 => "Incomplete",
                () if hidden || whole => "Withheld parts",
                () => "Complete",
            },
            "path": b.path,
            "user": b.user,
            "channel": POWERSHELL_LOG,
            "record": b.record,
            "details": details,
        })
    });
    r.table("blocks", rows.collect());
    r.finish()
}

pub const EVENT: &[Tab] = &[
    tab(Spec {
        id: "data",
        title: "Event Data",
        rows: "/tables/data",
        key: &["/number"],
        fields: &[
            spec::text("Name", 200, "/name"),
            spec::text("Value", 900, "/value"),
        ],
        sort: None,
    }),
    tab(Spec {
        id: "xml",
        title: "XML",
        rows: "/tables/xml",
        key: &["/number"],
        fields: &[
            spec::number("Line", 56, "/number"),
            spec::text("XML", 1100, "/text"),
        ],
        sort: None,
    }),
];

/// One event in full: "System:1234" is the log and the record.
pub fn event(scope: &str) -> Result<Value> {
    let parts = scope.rsplit_once(':');
    let known = parts.and_then(|(channel, n)| Some((channel, n.parse::<u64>().ok()?)));
    let (channel, record) = known.ok_or_else(|| Error::Invalid("LOG:RECORD".into()))?;
    let query = format!("*[System[(EventRecordID={record})]]");
    let document = event_xml(channel, &query)
        .map_err(|e| Error::Invalid(format!("{channel}: {}", io(&e))))?
        .ok_or_else(|| Error::Invalid("The event is no longer in the log".into()))?;
    describe(&document)
}

fn describe(document: &str) -> Result<Value> {
    let set = redact::load(None)?;
    let mut root = xml::parse(document).map_err(Error::Invalid)?;
    xml::withhold(&mut root, &set);
    let mut r = Reading::new("event");
    let mut rows = Vec::new();
    for (name, value) in xml::data(&root) {
        // A long value continues in the rows below its name.
        let lines: Vec<&str> = value.trim_end().split('\n').collect();
        for (i, line) in lines.iter().enumerate() {
            let name = if i == 0 { name.as_str() } else { "\u{2026}" };
            let line = line.trim_end_matches('\r').replace('\t', "  ");
            rows.push(json!({"number": rows.len(), "name": name, "value": line}));
        }
    }
    r.table("data", rows);
    let lines = xml::lines(&root);
    let rows = lines.iter().enumerate();
    let rows = rows.map(|(i, l)| json!({"number": i + 1, "text": l}));
    r.table("xml", rows.collect());
    r.finish()
}

#[cfg(test)]
mod tests;
