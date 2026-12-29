//! UI-32. One running process: its program, account and rights, threads,
//! handles, memory map and windows, and who has a file open. The page
//! never has the command line or content of the memory.
use super::page::{Tab, tab};
use super::reading::{Reading, time, windows as reason};
use super::win::details::{
    self as api, Details, Handles, Name, OTHER_WIDTH, Read, Region, Sid, Start, Token, Window,
};
use super::win::{Checker, image, modules};
use super::{Raw, Thread, cpu_time, refuse, startup};
use crate::Result;
use crate::grid::spec::{self, Kind, Spec, field};
use crate::grid::{Column, Missing};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Mutex;

const fn hex(name: &'static str, width: u16, at: &'static str) -> spec::Field {
    field(Column::new(name, width).right(), at, Kind::Hex)
}

pub const GENERAL: &[Tab] = &[tab(Spec {
    id: "process",
    title: "General",
    rows: "/tables/process",
    key: &["/number"],
    fields: &[
        spec::text("Group", 130, "/group"),
        spec::text("Name", 210, "/name"),
        spec::text("Value", 620, "/value"),
    ],
    sort: None,
})];

pub const THREADS: &[Tab] = &[tab(Spec {
    id: "threads",
    title: "Threads",
    rows: "/tables/threads",
    key: &["/tid", "/created"],
    fields: &[
        spec::number("TID", 64, "/tid"),
        spec::text("Start Module", 170, "/module").or(Missing::NotApplicable),
        hex("Start Address", 150, "/address"),
        spec::text("Name", 170, "/name").or(Missing::None),
        spec::text("State", 90, "/state"),
        spec::text("Wait Reason", 130, "/wait").or(Missing::NotApplicable),
        field(Column::new("CPU Time", 96).right(), "/cpu", Kind::Duration),
        field(
            Column::new("Kernel Time", 96).right(),
            "/kernel",
            Kind::Duration,
        )
        .hidden(),
        spec::number("Priority", 70, "/priority"),
        spec::number("Base Priority", 90, "/base_priority").hidden(),
        spec::number("Context Switches", 120, "/switches"),
        spec::utc("Started (UTC)", "/created").or(Missing::None),
    ],
    sort: None,
})];

pub const HANDLES: &[Tab] = &[tab(Spec {
    id: "handles",
    title: "Handles",
    rows: "/tables/handles",
    key: &["/handle"],
    fields: &[
        spec::text("Type", 130, "/type").or(Missing::NotCollected),
        spec::text("Name", 560, "/name").or(Missing::None),
        hex("Handle", 80, "/handle"),
        hex("Access", 100, "/access"),
        spec::text("Attributes", 140, "/attributes").or(Missing::None),
    ],
    sort: None,
})];

pub const MEMORY: &[Tab] = &[tab(Spec {
    id: "memorymap",
    title: "Memory",
    rows: "/tables/memorymap",
    key: &["/address"],
    fields: &[
        hex("Address", 150, "/address"),
        spec::size("Size", 100, "/size"),
        spec::text("State", 90, "/state"),
        spec::text("Type", 80, "/type").or(Missing::None),
        spec::text("Protection", 170, "/protection").or(Missing::NotApplicable),
        spec::text("Remarks", 210, "/remarks").or(Missing::None),
        spec::text("File", 420, "/file").or(Missing::None),
        hex("Allocation", 150, "/allocation").hidden(),
    ],
    sort: None,
})];

pub const WINDOWS: &[Tab] = &[tab(Spec {
    id: "windows",
    title: "Windows",
    rows: "/tables/windows",
    key: &["/window"],
    fields: &[
        spec::text("Title", 360, "/title").or(Missing::None),
        spec::text("Class", 220, "/class"),
        spec::yes("Visible", 64, "/visible"),
        spec::number("TID", 64, "/tid"),
        hex("Window", 110, "/window"),
    ],
    sort: None,
})];

pub const HOLDERS: &[Tab] = &[tab(Spec {
    id: "holders",
    title: "Used By",
    rows: "/tables/holders",
    key: &["/pid"],
    fields: &[
        spec::text("Process", 180, "/process").or(Missing::NotCollected),
        spec::number("PID", 70, "/pid"),
        spec::text("Path", 460, "/path").or(Missing::NotCollected),
        spec::utc("Started (UTC)", "/started").or(Missing::NotCollected),
    ],
    sort: None,
})];

/// "PID" or "PID:START", where START is the creation time of the process.
pub(super) fn target(scope: &str) -> Result<(u32, Option<u64>)> {
    let (pid, start) = match scope.split_once(':') {
        Some((pid, start)) => (pid, Some(start)),
        None => (scope, None),
    };
    let bad = || refuse("use a process ID, or a process ID and its start time");
    let pid = pid.parse().map_err(|_| bad())?;
    let start = start.map(str::parse).transpose().map_err(|_| bad())?;
    if pid == 0 {
        return Err(refuse("the idle process has no details"));
    }
    Ok((pid, start))
}

pub(super) fn opened<T>(pid: u32, got: Read<T>) -> Result<T> {
    got.map_err(|e| {
        refuse(&match e {
            87 => format!("process {pid} is not running"),
            50 => "not available on this version of Windows".to_owned(),
            OTHER_WIDTH => {
                format!("process {pid} is a 64-bit process, use the 64-bit version of this program")
            }
            e => format!("process {pid} could not be read: {}", reason(e)),
        })
    })
}

pub(super) fn same(pid: u32, expected: Option<u64>, created: u64) -> Result<()> {
    match expected {
        Some(t) if t != created => Err(refuse(&format!(
            "process ID {pid} now belongs to another process"
        ))),
        _ => Ok(()),
    }
}

/// Codes of a question that this version of Windows does not know.
const fn unknown(code: u32) -> bool {
    matches!(code, 1 | 50 | 87 | 120 | 124 | 127)
}

/// Rows of the general page and the values that could not be read.
#[derive(Default)]
pub(super) struct Rows {
    rows: Vec<Value>,
    unread: Vec<(String, String)>,
}

impl Rows {
    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }
    /// The rows, and the values that could not be read with their reasons.
    pub(super) fn parts(self) -> (Vec<Value>, Vec<(String, String)>) {
        (self.rows, self.unread)
    }
    pub(super) fn add(&mut self, group: &str, name: &str, value: impl Into<String>) {
        let number = self.rows.len();
        let value: String = value.into();
        self.rows
            .push(json!({"number": number, "group": group, "name": name, "value": value}));
    }
    pub(super) fn read<T>(
        &mut self,
        group: &str,
        name: &str,
        got: &Read<T>,
        text: impl Fn(&T) -> String,
    ) {
        match got {
            Ok(v) => self.add(group, name, text(v)),
            Err(e) if unknown(*e) => {
                self.add(group, name, "Not available on this version of Windows");
            }
            Err(e) => {
                self.add(group, name, format!("Not read: {}", reason(*e)));
                self.unread.push((name.to_owned(), reason(*e)));
            }
        }
    }
}

fn yes(v: bool) -> String {
    if v { "Yes" } else { "No" }.to_owned()
}

pub(super) fn grouped(n: u64) -> String {
    spec::grouped(n.into())
}

pub(super) fn kilobytes(n: u64) -> String {
    format!("{} KB", grouped(n.div_ceil(1024)))
}

fn clock(t: u64) -> String {
    match time(t) {
        Value::String(text) => crate::grid::clock(&text),
        _ => "None".to_owned(),
    }
}

fn machine(code: u16) -> String {
    match code {
        0x14C => "x86 (32-bit)".into(),
        0x8664 => "x64 (64-bit)".into(),
        0xAA64 => "ARM64 (64-bit)".into(),
        0x1C0 | 0x1C4 => "ARM (32-bit)".into(),
        c => format!("0x{c:04X}"),
    }
}

pub(super) fn priority(class: u32) -> String {
    match class {
        0x20 => "Normal".into(),
        0x40 => "Idle".into(),
        0x80 => "High".into(),
        0x100 => "Realtime".into(),
        0x4000 => "Below normal".into(),
        0x8000 => "Above normal".into(),
        c => format!("0x{c:X}"),
    }
}

/// PS_PROTECTION: the kind of protection and who signed the program.
fn protection(level: u8) -> String {
    let kind = match level & 7 {
        0 => return "None".into(),
        1 => "Protected light".to_owned(),
        2 => "Protected".to_owned(),
        k => format!("Kind {k}"),
    };
    let signer = match level >> 4 {
        0 => "no signer",
        1 => "Authenticode",
        2 => "code generation",
        3 => "Antimalware",
        4 => "LSA",
        5 => "Windows",
        6 => "Windows TCB",
        7 => "Windows system",
        8 => "App",
        _ => "unknown signer",
    };
    format!("{kind} ({signer})")
}

fn integrity(rid: u32) -> String {
    match rid {
        0..0x1000 => "Untrusted".into(),
        0x1000 => "Low".into(),
        0x2000 => "Medium".into(),
        0x2100 => "Medium plus".into(),
        0x3000 => "High".into(),
        0x4000 => "System".into(),
        0x5000 => "Protected process".into(),
        r => format!("0x{r:X}"),
    }
}

pub(super) fn logon_kind(kind: u32) -> String {
    match kind {
        0 => "System".into(),
        2 => "Interactive".into(),
        3 => "Network".into(),
        4 => "Batch".into(),
        5 => "Service".into(),
        7 => "Unlock".into(),
        8 => "Network, clear text".into(),
        9 => "New credentials".into(),
        10 => "Remote interactive".into(),
        11 => "Cached interactive".into(),
        12 => "Cached remote interactive".into(),
        13 => "Cached unlock".into(),
        k => format!("Type {k}"),
    }
}

/// Which of its protections a process has switched on.
fn policy(number: u32, flags: u32) -> (&'static str, String) {
    let on = |all: &[(u32, &str)], none: &str| {
        let set: Vec<&str> = all
            .iter()
            .filter(|(bit, _)| flags >> bit & 1 != 0)
            .map(|(_, name)| *name)
            .collect();
        match set.is_empty() {
            true => none.to_owned(),
            false => set.join(", "),
        }
    };
    let off = "Off";
    match number {
        0 => ("DEP", on(&[(0, "On")], off)),
        1 => (
            "ASLR",
            on(
                &[
                    (0, "Bottom up"),
                    (1, "Forced relocation"),
                    (2, "High entropy"),
                    (3, "No stripped images"),
                ],
                off,
            ),
        ),
        2 => ("Dynamic code", on(&[(0, "Blocked")], "Allowed")),
        3 => (
            "Strict handle checks",
            on(&[(0, "On"), (1, "Permanent")], off),
        ),
        6 => ("Extension points", on(&[(0, "Blocked")], "Allowed")),
        7 => ("Control Flow Guard", on(&[(0, "On"), (2, "Strict")], off)),
        8 => (
            "Image signatures",
            on(
                &[(0, "Microsoft only"), (1, "Store only"), (2, "Opted in")],
                "Any",
            ),
        ),
        10 => (
            "Image loading",
            on(
                &[(0, "No remote images"), (1, "No low integrity images")],
                "Any",
            ),
        ),
        13 => ("Child processes", on(&[(0, "Blocked")], "Allowed")),
        15 => ("User shadow stack", on(&[(0, "On")], off)),
        _ => ("Policy", format!("{number}: 0x{flags:X}")),
    }
}

fn account(sid: &Sid) -> String {
    match &sid.name {
        Some(name) => format!("{name} ({})", sid.id),
        None if sid.id.starts_with("S-1-5-5-") => format!("Logon session ({})", sid.id),
        None => sid.id.clone(),
    }
}

fn group(sid: &Sid) -> String {
    let a = sid.attributes;
    let mut out = Vec::new();
    match (a & 0x10 != 0, a & 4 != 0) {
        (true, _) => out.push("Deny only"),
        (_, true) => out.push("Enabled"),
        _ => out.push("Disabled"),
    }
    for (bit, name) in [(8, "Owner"), (0x20, "Integrity"), (0x2000_0000, "Domain")] {
        if a & bit != 0 {
            out.push(name);
        }
    }
    out.join(", ")
}

fn privilege(attributes: u32) -> String {
    let state = match attributes {
        a if a & 4 != 0 => "Removed",
        a if a & 2 != 0 => "Enabled",
        _ => "Disabled",
    };
    match attributes & 1 != 0 {
        true => format!("{state}, on by default"),
        false => state.to_owned(),
    }
}

fn token(out: &mut Rows, t: &Token) {
    const A: &str = "Account";
    out.read(A, "User", &t.user, account);
    out.read(A, "Integrity level", &t.integrity, |v| integrity(*v));
    out.read(A, "Elevated", &t.elevated, |v| yes(*v != 0));
    out.read(A, "Elevation type", &t.elevation, |v| match v {
        1 => "Default (no linked token)".into(),
        2 => "Full".into(),
        3 => "Limited".into(),
        v => format!("Type {v}"),
    });
    out.read(A, "Session", &t.session, u32::to_string);
    out.read(A, "Logon ID", &t.logon_id, |v| format!("0x{v:X}"));
    match &t.logon {
        Ok(l) => {
            out.add(A, "Logon type", logon_kind(l.kind));
            out.add(A, "Logon time", clock(l.time));
            out.add(A, "Authentication", l.package.clone());
        }
        // Windows tells only the user of the session and administrators.
        Err(e) => out.add(A, "Logon", format!("Not read: {}", reason(*e))),
    }
    out.read(A, "UAC virtualization", &t.virtualized, |v| yes(*v != 0));
    out.read(A, "UI access", &t.ui_access, |v| yes(*v != 0));
    out.read(A, "App container", &t.container, |v| yes(*v != 0));
    match &t.groups {
        Ok(all) => all.iter().for_each(|g| {
            out.add("Groups", &account(g), group(g));
        }),
        Err(_) => out.read("Groups", "Groups", &t.groups, |_| String::new()),
    }
    match &t.privileges {
        Ok(all) => all.iter().for_each(|(name, attributes)| {
            out.add("Privileges", name, privilege(*attributes));
        }),
        Err(_) => out.read("Privileges", "Privileges", &t.privileges, |_| String::new()),
    }
}

fn parent(raw: &Raw, all: &[Raw]) -> String {
    let id = raw.parent;
    match all.iter().find(|r| r.pid == id) {
        _ if id == 0 => "None".to_owned(),
        None => format!("PID {id}, no longer running"),
        Some(p) if p.created > raw.created => {
            format!(
                "PID {id}, no longer running. The ID now belongs to {}",
                p.name
            )
        }
        Some(p) => format!("{} (PID {id})", p.name),
    }
}

fn describe(out: &mut Rows, d: &Details) {
    const P: &str = "Process";
    out.add(P, "Started", clock(d.created));
    out.read(P, "Architecture", &d.machine, |(own, windows)| match own {
        0 => machine(*windows),
        own => format!("{} on {}", machine(*own), machine(*windows)),
    });
    out.read(P, "Command line", &d.command, |n| match n {
        0 => "Empty".into(),
        n => format!("{n} characters. Not shown, because it can hold passwords. Use \"Show command line\" to read it."),
    });
    out.read(P, "Priority", &d.priority, |v| priority(*v));
    out.read(P, "Debugged", &d.debugged, |v| yes(*v));
    out.read(P, "In a job", &d.job, |v| yes(*v));
    out.read(P, "Critical for Windows", &d.critical, |v| yes(*v != 0));
    match &d.token {
        Ok(t) => token(out, t),
        Err(_) => out.read("Account", "Token", &d.token, |_| String::new()),
    }
    const S: &str = "Protection";
    out.read(S, "Protected process", &d.protection, |v| protection(*v));
    for (number, flags) in &d.policies {
        let (name, _) = policy(*number, 0);
        out.read(S, name, flags, |v| policy(*number, *v).1);
    }
    const M: &str = "Memory";
    match &d.memory {
        Ok(m) => {
            out.add(M, "Private bytes", kilobytes(m.private));
            out.add(M, "Peak private bytes", kilobytes(m.peak_private));
            out.add(M, "Working set", kilobytes(m.working_set));
            out.add(M, "Peak working set", kilobytes(m.peak_working_set));
            out.add(M, "Virtual size", kilobytes(m.virtual_size));
            out.add(M, "Page faults", grouped(m.faults));
        }
        Err(_) => out.read(M, "Memory", &d.memory, |_| String::new()),
    }
    match &d.io {
        Ok(io) => {
            for (name, i) in [("Reads", 0), ("Writes", 1), ("Other", 2)] {
                let text = format!("{}, {}", grouped(io[i]), kilobytes(io[i + 3]));
                out.add("I/O", name, text);
            }
        }
        Err(_) => out.read("I/O", "I/O", &d.io, |_| String::new()),
    }
}

/// Size, times, SHA-256 and signature of a program. Each version of a file is
/// read once, because the window asks again with every refresh.
fn program(path: &str) -> Vec<(String, String)> {
    type Key = (String, u64, Option<std::time::SystemTime>);
    static KNOWN: Mutex<BTreeMap<Key, Vec<(String, String)>>> = Mutex::new(BTreeMap::new());
    let known = || KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    let meta = std::fs::metadata(path).ok();
    let key = meta.map(|m| (path.to_owned(), m.len(), m.modified().ok()));
    if let Some(found) = key.as_ref().and_then(|k| known().get(k).cloned()) {
        return found;
    }
    let facts = startup::examine(path, Checker::new().ok().as_ref());
    let mut out = Vec::new();
    let mut add = |name: &str, value: String| out.push((name.to_owned(), value));
    if let Some(size) = facts.file["size"].as_u64() {
        add("Size", format!("{} bytes", grouped(size)));
    }
    for (name, at) in [("Created", "created"), ("Modified", "modified")] {
        if let Some(t) = facts.file[at].as_str() {
            add(name, crate::grid::clock(t));
        }
    }
    if let Some(sum) = facts.sha256.as_str() {
        add("SHA-256", sum.to_owned());
    }
    if let Some(name) = facts.publisher.as_str() {
        add("Publisher", name.to_owned());
    }
    for d in &facts.details {
        add(&spec::text_of(&d["name"]), spec::text_of(&d["value"]));
    }
    if let Some(catalog) = facts.catalog {
        add("Catalog", catalog);
    }
    if let Some(key) = key {
        let mut known = known();
        if known.len() >= 256 {
            known.clear();
        }
        known.insert(key, out.clone());
    }
    out
}

pub fn general(scope: &str) -> Result<Value> {
    let (pid, start) = target(scope)?;
    let details = opened(pid, api::details(pid))?;
    same(pid, start, details.created)?;
    let mut r = Reading::new("process");
    let mut out = Rows::default();
    let all = r.take("process", "Process list", super::table());
    let row = all.as_ref().and_then(|all| {
        let row = all.iter().find(|r| r.pid == pid);
        row.filter(|r| r.created == details.created)
    });
    if let Some(row) = row {
        out.add("File", "Name", row.name.clone());
    }
    match path_of(pid, Some(details.created)) {
        Ok(path) => {
            out.add("File", "Path", path.clone());
            for (name, value) in program(&path) {
                out.add("File", &name, value);
            }
        }
        // System and its companions have no program file.
        Err(_) if pid == 4 => out.add("File", "Path", "None"),
        Err(e) => {
            out.add("File", "Path", format!("Not read: {e}"));
            r.unread("process", "Path", e);
        }
    }
    out.add("Process", "PID", pid.to_string());
    if let (Some(row), Some(all)) = (row, &all) {
        out.add("Process", "Parent", parent(row, all));
        out.add("Process", "CPU time", cpu_time(row.cpu));
        out.add("Process", "Threads", row.threads.to_string());
        out.add("Process", "Handles", row.handles.to_string());
    }
    describe(&mut out, &details);
    let named = |s: &Sid| s.name.is_none() && !s.id.starts_with("S-1-5-5-");
    if let Ok(t) = &details.token
        && (t.user.as_ref().is_ok_and(named)
            || t.groups.as_ref().is_ok_and(|g| g.iter().any(named)))
    {
        r.note(
            "process",
            "Accounts of a domain are shown by their ID, because asking for the name could send \
             a request to a domain controller.",
        );
    }
    let (rows, unread) = out.parts();
    for (name, why) in unread {
        r.unread("process", name, why);
    }
    r.table("process", rows);
    r.finish()
}

/// Path of the program that a process runs.
pub fn path_of(pid: u32, start: Option<u64>) -> Result<String> {
    let (created, path) = opened(pid, image(pid))?;
    same(pid, start, created)?;
    path.map_err(|e| refuse(&reason(e)))
}

/// Name, first address and length of a module.
type Loaded = (String, u64, u64);

fn module_at(all: &[Loaded], address: u64) -> Option<&str> {
    let found = all
        .iter()
        .find(|(_, base, size)| address.checked_sub(*base).is_some_and(|n| n < *size));
    found.map(|(name, ..)| name.as_str())
}

fn thread_state(state: u32) -> String {
    const NAMES: [&str; 9] = [
        "Initialized",
        "Ready",
        "Running",
        "Standby",
        "Terminated",
        "Waiting",
        "Transition",
        "Deferred ready",
        "Gate wait",
    ];
    let name = NAMES.get(state as usize).map(|n| (*n).to_owned());
    name.unwrap_or_else(|| format!("State {state}"))
}

/// KWAIT_REASON. Reasons without a common meaning keep their number.
fn wait_reason(reason: u32) -> String {
    let name = match reason {
        0 | 7 => "Executive",
        1 | 8 => "Free page",
        2 | 9 => "Page in",
        3 | 10 => "Pool allocation",
        4 | 11 => "Delay",
        5 | 12 => "Suspended",
        6 | 13 => "User request",
        15 => "Queue",
        16 => "LPC receive",
        17 => "LPC reply",
        18 => "Virtual memory",
        19 => "Page out",
        37 => "Alert by thread ID",
        r => return format!("Reason {r}"),
    };
    name.to_owned()
}

fn thread_rows(list: &[Thread], starts: Read<&[Start]>, loaded: Read<&[Loaded]>) -> Vec<Value> {
    list.iter()
        .enumerate()
        .map(|(i, t)| {
            let start = starts.map(|s| s.get(i));
            let address = match start {
                Ok(Some(s)) => s.address,
                Ok(None) => Err(87),
                Err(e) => Err(e),
            };
            let module = match (address, loaded) {
                (Ok(0) | Err(_), _) | (_, Err(_)) => Value::Null,
                (Ok(a), Ok(all)) => module_at(all, a).unwrap_or("Not in a module").into(),
            };
            json!({
                "tid": t.tid,
                "address": match address {
                    Ok(a) => json!(format!("0x{a:X}")),
                    Err(e) => json!({"state": "failed", "value": null, "error": cause(e)}),
                },
                "module": module,
                "name": start.ok().flatten().and_then(|s| s.name.clone()),
                "state": thread_state(t.state),
                "wait": (t.state == 5).then(|| wait_reason(t.wait)),
                "cpu": cpu_time(t.kernel.saturating_add(t.user)),
                "kernel": cpu_time(t.kernel),
                "priority": t.priority,
                "base_priority": t.base_priority,
                "switches": t.switches,
                "created": time(t.created),
            })
        })
        .collect()
}

pub(super) fn cause(code: u32) -> String {
    match code {
        87 => "no longer running".into(),
        OTHER_WIDTH => "use the 64-bit version of this program".into(),
        code => reason(code),
    }
}

pub fn threads(scope: &str) -> Result<Value> {
    let (pid, start) = target(scope)?;
    let mut r = Reading::new("threads");
    let (created, list) =
        super::threads(pid)?.ok_or_else(|| refuse(&format!("process {pid} is not running")))?;
    same(pid, start, created)?;
    let ids: Vec<u32> = list.iter().map(|t| t.tid).collect();
    let starts = api::starts(pid, &ids);
    let loaded = modules(pid).and_then(|(same, list)| {
        if same != created {
            return Err(87);
        }
        let named = |m: super::win::Module| (m.name, m.base, u64::from(m.size));
        Ok(list?.into_iter().map(named).collect::<Vec<_>>())
    });
    if let Err(e) = &starts {
        r.unread("threads", "Start addresses", cause(*e));
    } else if let Err(e) = &loaded {
        r.unread("threads", "Modules", cause(*e));
    }
    let rows = thread_rows(
        &list,
        starts.as_deref().map_err(|e| *e),
        loaded.as_deref().map_err(|e| *e),
    );
    let failed = rows.iter().filter(|v| v["address"].is_object()).count();
    if starts.is_ok() && failed != 0 {
        let why = format!("{failed} of {} could not be read", rows.len());
        r.unread("threads", "Start addresses", why);
    }
    r.table("threads", rows);
    r.finish()
}

fn registry(path: &str) -> String {
    for (native, short) in [(r"\REGISTRY\MACHINE", "HKLM"), (r"\REGISTRY\USER", "HKU")] {
        if let Some(start) = path.get(..native.len())
            && start.eq_ignore_ascii_case(native)
        {
            let rest = &path[native.len()..];
            if rest.is_empty() || rest.starts_with('\\') {
                return format!("{short}{rest}");
            }
        }
    }
    path.to_owned()
}

/// Error of a handle that was closed since the list was read.
pub(super) const CLOSED: &str = "closed meanwhile";

pub(super) fn handle_rows(h: &Handles, names: &BTreeMap<u32, String>) -> Vec<Value> {
    let process = |pid: &u32| match names.get(pid) {
        Some(name) => format!("{name} (PID {pid})"),
        None => format!("PID {pid}, no longer running"),
    };
    let failed = |why: &str| json!({"state": "failed", "value": null, "error": why});
    h.rows
        .iter()
        .map(|(e, name)| {
            let kind = h.kinds.get(&e.kind);
            let name = match name {
                _ if h.opened.is_err() => json!({"state": "not_collected", "value": null}),
                Name::None => Value::Null,
                Name::Text(t) if kind.is_some_and(|k| k == "Key") => registry(t).into(),
                Name::Text(t) => t.clone().into(),
                Name::Process(pid) => process(pid).into(),
                Name::Thread(pid, tid) => format!("{}, TID {tid}", process(pid)).into(),
                Name::Failed(6) => failed(CLOSED),
                Name::Failed(code) => failed(&reason(*code)),
                Name::Silent => failed("no answer in time"),
                Name::NotAsked => failed("not asked, too many files gave no answer"),
                Name::CanBlock => failed("not asked, this pipe can block"),
            };
            let attributes: Vec<&str> = [(1, "Protected"), (2, "Inherited")]
                .into_iter()
                .filter(|(bit, _)| e.attributes & bit != 0)
                .map(|(_, name)| name)
                .collect();
            json!({
                "type": match kind {
                    Some(kind) => kind.clone(),
                    None => format!("Type {}", e.kind),
                },
                "name": name,
                "handle": format!("0x{:X}", e.value),
                "access": format!("0x{:08X}", e.access),
                "attributes": (!attributes.is_empty()).then(|| attributes.join(", ")),
            })
        })
        .collect()
}

pub fn handles(scope: &str) -> Result<Value> {
    let (pid, start) = target(scope)?;
    let mut r = Reading::new("handles");
    let list = opened(pid, api::handles(pid))?;
    same(pid, start, list.created)?;
    let names = r.take("handles", "Process names", super::table());
    let names = names.unwrap_or_default();
    let names = names.into_iter().map(|p| (p.pid, p.name)).collect();
    let rows = handle_rows(&list, &names);
    match list.opened {
        Err(e) => r.unread("handles", "Names", reason(e)),
        Ok(()) => {
            let failed = rows.iter().filter(|v| v["name"].is_object()).count();
            if failed != 0 {
                let why = format!("{failed} of {} could not be read", rows.len());
                r.unread("handles", "Names", why);
            }
        }
    }
    r.table("handles", rows);
    r.finish()
}

pub(super) fn protect(flags: u32) -> String {
    let mut out = match flags & 0xFF {
        0x01 => "No access",
        0x02 => "Read",
        0x04 => "Read, write",
        0x08 => "Read, copy on write",
        0x10 => "Execute",
        0x20 => "Execute, read",
        0x40 => "Execute, read, write",
        0x80 => "Execute, read, copy on write",
        _ => "Unknown",
    }
    .to_owned();
    for (bit, name) in [
        (0x100, ", guard"),
        (0x200, ", no cache"),
        (0x400, ", write combine"),
    ] {
        if flags & bit != 0 {
            out.push_str(name);
        }
    }
    out
}

fn remarks(m: &Region) -> Option<&'static str> {
    if m.state != 0x1000 || m.protect & 0xF0 == 0 {
        return None;
    }
    match (m.protect & 0xFF, m.kind) {
        (0x40, 0x100_0000) => Some("Writable program code"),
        (0x40, _) => Some("Executable and writable"),
        (_, 0x2_0000) => Some("Executable, no file"),
        _ => None,
    }
}

fn region(m: &Region) -> Value {
    json!({
        "address": format!("0x{:X}", m.base),
        "size": m.size,
        "allocation": format!("0x{:X}", m.allocation),
        "state": match m.state {
            0x1000 => "Committed".to_owned(),
            0x2000 => "Reserved".to_owned(),
            s => format!("0x{s:X}"),
        },
        "type": match m.kind {
            0x2_0000 => "Private".to_owned(),
            0x4_0000 => "Mapped".to_owned(),
            0x100_0000 => "Image".to_owned(),
            k => format!("0x{k:X}"),
        },
        "protection": (m.state == 0x1000).then(|| protect(m.protect)),
        "remarks": remarks(m),
        "file": m.file,
    })
}

pub fn memory(scope: &str) -> Result<Value> {
    let (pid, start) = target(scope)?;
    let mut r = Reading::new("memorymap");
    let (created, list) = opened(pid, api::regions(pid))?;
    same(pid, start, created)?;
    if list.iter().any(|m| remarks(m).is_some()) {
        r.note(
            "memorymap",
            "Programs that compile code while they run, such as browsers and .NET programs, have \
             executable memory without a file too.",
        );
    }
    r.table("memorymap", list.iter().map(region).collect());
    r.finish()
}

fn window(w: &Window) -> Value {
    json!({
        "window": format!("0x{:X}", w.handle),
        "tid": w.thread,
        "title": (!w.title.is_empty()).then_some(&w.title),
        "class": w.class,
        "visible": w.visible,
    })
}

pub fn windows(scope: &str) -> Result<Value> {
    let (pid, start) = target(scope)?;
    let mut r = Reading::new("windows");
    let (created, list) = opened(pid, api::windows(pid))?;
    same(pid, start, created)?;
    r.note(
        "windows",
        "Only windows on the desktop of this program are listed. Windows of other sessions \
         cannot be seen from here.",
    );
    r.table("windows", list.iter().map(window).collect());
    r.finish()
}

pub fn holders(path: &str) -> Result<Value> {
    if path.is_empty() {
        return Err(refuse("a file is needed"));
    }
    let mut r = Reading::new("holders");
    let list = api::holders(path).map_err(|e| {
        refuse(&match e {
            code if unknown(code) => {
                "not available for this file on this version of Windows".into()
            }
            code => reason(code),
        })
    })?;
    let all = r.take("holders", "Process list", super::table());
    let all = all.unwrap_or_default();
    let rows = list
        .iter()
        .map(|pid| {
            let row = all.iter().find(|p| p.pid == *pid);
            let path = row.and_then(|p| path_of(*pid, Some(p.created)).ok());
            json!({
                "pid": pid,
                "process": row.map(|p| &p.name),
                "path": path,
                "started": row.map(|p| time(p.created)),
            })
        })
        .collect();
    r.table("holders", rows);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use api::Entry;

    fn thread(tid: u32, state: u32, wait: u32) -> Thread {
        Thread {
            tid,
            created: 133_000_000_000_000_000,
            kernel: 10_000_000,
            user: 20_000_000,
            priority: 8,
            base_priority: 8,
            switches: 5,
            state,
            wait,
        }
    }

    #[test]
    fn a_scope_names_one_process() {
        assert_eq!(target("12").unwrap(), (12, None));
        assert_eq!(target("12:99").unwrap(), (12, Some(99)));
        for bad in ["", "0", "x", "1:", "1:x", "-1", "1:2:3"] {
            assert!(target(bad).is_err(), "{bad}");
        }
        assert!(same(12, Some(1), 2).is_err());
        assert!(same(12, None, 2).is_ok() && same(12, Some(2), 2).is_ok());
    }

    #[test]
    fn a_thread_start_is_placed_in_its_module() {
        let list = [thread(1, 5, 6), thread(2, 2, 0), thread(3, 5, 99)];
        let at = |address| Start {
            address,
            name: None,
        };
        let starts = [at(Ok(0x1010)), at(Ok(0x5000)), at(Err(5))];
        let loaded = [("a.dll".to_owned(), 0x1000, 0x100)];
        let rows = thread_rows(&list, Ok(&starts), Ok(&loaded));
        assert_eq!(rows[0]["module"], "a.dll");
        assert_eq!(rows[0]["address"], "0x1010");
        assert_eq!(rows[0]["wait"], "User request");
        assert_eq!(rows[1]["module"], "Not in a module");
        assert_eq!(rows[1]["wait"], Value::Null);
        assert_eq!(rows[2]["module"], Value::Null);
        assert_eq!(rows[2]["address"]["state"], "failed");
        assert_eq!(rows[2]["wait"], "Reason 99");
        // Without the module list nothing may look like foreign code.
        let rows = thread_rows(&list, Ok(&starts), Err(5));
        assert!(rows.iter().all(|r| r["module"].is_null()));
        assert_eq!(module_at(&loaded, 0x1100), None);
    }

    #[test]
    fn handles_have_readable_names() {
        let entry = |value, kind| Entry {
            value,
            access: 0x20019,
            attributes: 2,
            kind,
        };
        let mut h = Handles {
            created: 1,
            rows: vec![
                (
                    entry(4, 1),
                    Name::Text(r"\Registry\Machine\SOFTWARE".into()),
                ),
                (entry(8, 2), Name::Process(40)),
                (entry(12, 2), Name::Thread(41, 7)),
                (entry(16, 9), Name::Silent),
                (entry(20, 9), Name::None),
            ],
            kinds: [(1, "Key".to_owned()), (2, "Process".to_owned())].into(),
            opened: Ok(()),
        };
        let names = [(40, "lsass.exe".to_owned())].into();
        let rows = handle_rows(&h, &names);
        assert_eq!(rows[0]["name"], r"HKLM\SOFTWARE");
        assert_eq!(rows[0]["access"], "0x00020019");
        assert_eq!(rows[0]["attributes"], "Inherited");
        assert_eq!(rows[1]["name"], "lsass.exe (PID 40)");
        assert_eq!(rows[2]["name"], "PID 41, no longer running, TID 7");
        assert_eq!(rows[3]["name"]["state"], "failed");
        assert_eq!(rows[3]["type"], "Type 9");
        assert_eq!(rows[4]["name"], Value::Null);
        h.opened = Err(5);
        let rows = handle_rows(&h, &names);
        assert!(rows.iter().all(|r| r["name"]["state"] == "not_collected"));
        assert_eq!(registry(r"\REGISTRY\MACHINEX"), r"\REGISTRY\MACHINEX");
    }

    #[test]
    fn executable_memory_without_a_file_is_marked() {
        let region = |state, protect, kind| Region {
            base: 0x1000,
            size: 4096,
            allocation: 0x1000,
            state,
            protect,
            kind,
            file: None,
        };
        let told = |state, protect, kind| remarks(&region(state, protect, kind));
        assert_eq!(
            told(0x1000, 0x40, 0x2_0000),
            Some("Executable and writable")
        );
        assert_eq!(told(0x1000, 0x20, 0x2_0000), Some("Executable, no file"));
        assert_eq!(
            told(0x1000, 0x40, 0x100_0000),
            Some("Writable program code")
        );
        assert_eq!(told(0x1000, 0x20, 0x100_0000), None);
        assert_eq!(told(0x1000, 0x80, 0x100_0000), None);
        assert_eq!(told(0x1000, 0x04, 0x2_0000), None);
        assert_eq!(told(0x2000, 0, 0x2_0000), None);
        assert_eq!(protect(0x104), "Read, write, guard");
        let row = super::region(&region(0x2000, 0, 0x2_0000));
        assert_eq!(row["protection"], Value::Null);
    }

    #[test]
    fn rights_and_protections_are_told_in_words() {
        assert_eq!(protection(0), "None");
        assert_eq!(protection(0x31), "Protected light (Antimalware)");
        assert_eq!(protection(0x72), "Protected (Windows system)");
        assert_eq!(integrity(0x3000), "High");
        assert_eq!(integrity(0), "Untrusted");
        assert_eq!(policy(1, 5).1, "Bottom up, High entropy");
        assert_eq!(policy(2, 0).1, "Allowed");
        assert_eq!(policy(7, 0).1, "Off");
        assert_eq!(privilege(3), "Enabled, on by default");
        assert_eq!(privilege(0), "Disabled");
        let sid = |id: &str, name: Option<&str>, attributes| Sid {
            id: id.into(),
            name: name.map(Into::into),
            attributes,
        };
        let admins = sid("S-1-5-32-544", Some(r"BUILTIN\Administrators"), 0x10);
        assert_eq!(account(&admins), r"BUILTIN\Administrators (S-1-5-32-544)");
        assert_eq!(group(&admins), "Deny only");
        assert_eq!(
            account(&sid("S-1-5-5-0-1", None, 7)),
            "Logon session (S-1-5-5-0-1)"
        );
    }

    #[test]
    fn an_unknown_question_is_not_a_failure() {
        let mut out = Rows::default();
        out.read("G", "old", &Err::<u32, _>(87), u32::to_string);
        assert!(out.unread.is_empty());
        out.read("G", "refused", &Err::<u32, _>(5), u32::to_string);
        assert_eq!(out.unread.len(), 1);
        assert_eq!(out.rows[1]["number"], 1);
        assert!(
            out.rows[1]["value"]
                .as_str()
                .unwrap()
                .starts_with("Not read")
        );
    }

    #[test]
    fn a_command_line_is_never_shown() {
        let failed = || Err(5);
        let d = Details {
            created: 1,
            machine: Ok((0, 0x8664)),
            priority: Ok(0x20),
            protection: Ok(0),
            critical: Ok(0),
            debugged: Ok(false),
            job: Ok(false),
            io: Err(5),
            memory: Err(5),
            command: Ok(31),
            policies: Vec::new(),
            token: failed(),
        };
        let mut out = Rows::default();
        describe(&mut out, &d);
        let row = out.rows.iter().find(|r| r["name"] == "Command line");
        let text = row.unwrap()["value"].as_str().unwrap();
        assert!(text.starts_with("31 characters. Not shown"));
        assert_eq!(out.unread.len(), 3);
    }
}
