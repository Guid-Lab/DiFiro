//! DI-006bm. DFRN0009. Task Scheduler registrations kept apart from run data.
//! Argument text never enters the frame. The probe leaves only a mark that it was omitted.
//! A registration is not an execution. Run data is what Task Scheduler itself reports.
use super::*;

pub const TASKS: &str = "run-tasks-lab-v1";
pub(super) const LOCATION: &str = "DFRN0009 · source.bin · FILETIME at 8 and 16, connection result +24, enumeration end +28, folders +32, elevation +36. From 40, a folder block: GetTasks result +0, GetFolders result +4, tasks +8, path characters +12, UTF-16LE path +16. After the block, the tasks: registration result +0, run data result +4, enabled +8, hidden +12, state +16, last result +20, omitted +24, level +28, last run DATE +32, next run DATE +40, triggers +48, actions +52, path characters +56, author +60, date +64, account +68, UTF-16LE texts from +72, trigger type and enabled flag of 8 bytes, action type +0, markers +4, characters +8, text +12.";
const START: usize = 40;
const FOLDER: usize = 16;
const TASK: usize = 72;
const ACTION: usize = 12;
/// DiFiro limits. Reaching one is recorded by the probe as a gap.
pub const MAX_TASKS: usize = 1024;
pub const MAX_FOLDERS: usize = 512;
pub const MAX_TEXT: usize = 4096;
/// Documented Task Scheduler limits for one task.
pub const MAX_ACTIONS: usize = 32;
pub const MAX_TRIGGERS: usize = 48;
/// Action marks. Text of the arguments or the cut part is never stored.
pub const ARGUMENTS: u32 = 1;
pub const CUT: u32 = 2;
const HAS_NOT_RUN: u32 = 0x0004_1303;
const RUNNING: u32 = 0x0004_1301;
const RUNNING_STATE: u32 = 4;
/// Days from 1601-01-01 to the OLE Automation epoch 1899-12-30.
const OLE_EPOCH_DAYS: u64 = 109_205;
const OLE_END_DAYS: f64 = 2_958_466.0;
/// 1999-11-30. SystemTimeToVariantTime result of a zeroed SYSTEMTIME, seen for tasks without a run.
const ZERO_SYSTEMTIME: f64 = 36_494.0;
const PATH_PREVIEW: usize = 64;
const TEXT_PREVIEW: usize = 48;
const SMALL_PREVIEW: usize = 24;
/// The manifest limit is 16 KiB. Rows beyond the budget stay in source.bin.
const PREVIEW_BYTES: usize = 11 << 10;
const MAX_PREVIEW: usize = 16;
const QUOTE: u16 = 0x22;
pub(crate) struct Tasks;

/// Keeps the program and drops everything that can be an argument. Used by the probe.
/// Returns the kept units and whether something was dropped. An unknown extension keeps
/// the text up to the first space, so a path may be cut too early but never too late.
pub fn program(units: &[u16]) -> (Vec<u16>, bool) {
    let start = units.iter().position(|u| !space(u)).unwrap_or(units.len());
    let end = units
        .iter()
        .rposition(|u| !space(u))
        .map_or(start, |i| i + 1);
    let text = &units[start..end];
    if text.first() == Some(&QUOTE)
        && let Some(close) = text[1..].iter().position(|&u| u == QUOTE)
    {
        let (kept, cut) = bare(&text[1..=close]);
        return (kept, cut || close + 2 < text.len());
    }
    bare(text)
}

fn space(u: &u16) -> bool {
    matches!(*u, 0x09..=0x0D | 0x20 | 0xA0)
}

fn bare(text: &[u16]) -> (Vec<u16>, bool) {
    let blank = text.iter().take_while(|u| space(u) || **u == QUOTE).count();
    let text = &text[blank..];
    let lower: Vec<u16> = text
        .iter()
        .map(|&u| {
            if (0x41..=0x5A).contains(&u) {
                u + 32
            } else {
                u
            }
        })
        .collect();
    // A name goes on after an extension only with these characters, as in a.com.exe.
    let inner = |u: u16| {
        matches!(u, 0x2E | 0x5C | 0x5F)
            || char::from_u32(u.into()).is_none_or(char::is_alphanumeric)
    };
    let extension = [
        ".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".msc",
        ".scr", ".dll", ".cpl", ".pif",
    ]
    .iter()
    .filter_map(|e| {
        let e: Vec<u16> = e.encode_utf16().collect();
        (1..lower.len().saturating_sub(e.len()) + 1).find_map(|i| {
            let after = i + e.len();
            (lower[i..].starts_with(&e) && lower.get(after).is_none_or(|&u| !inner(u)))
                .then_some(after)
        })
    })
    .min();
    let keep = extension
        .or_else(|| text.iter().position(|u| space(u) || *u == QUOTE))
        .unwrap_or(text.len());
    (text[..keep].to_vec(), keep < text.len())
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Survey {
    #[serde(deserialize_with = "object")]
    interval: crate::clock::Interval,
    /// Rights of the probe. Without elevation Task Scheduler hides other accounts' tasks.
    view: String,
    connect_code: u32,
    end_code: u32,
    folders: usize,
    folder_gaps: usize,
    tasks: usize,
    gaps: usize,
    disabled: usize,
    hidden: usize,
    never_run: usize,
    with_run: usize,
    omitted: usize,
    outside_microsoft: usize,
    shown: Vec<Row>,
}
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Row(#[serde(deserialize_with = "object")] Task);
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Task {
    offset: usize,
    path: String,
    marked: bool,
    shortened: bool,
    registration: String,
    registration_code: u32,
    author: String,
    registered: String,
    account: String,
    triggers: String,
    actions: usize,
    program: String,
    omitted: bool,
    run: String,
    run_code: u32,
    state: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    last_run_local: Option<String>,
    last_result: u32,
    missed: u32,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    next_run_local: Option<String>,
    /// SHA-256 of the whole record in source.bin. The record has no argument text.
    record_sha256: String,
}
pub(super) fn read<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Box<Survey>>, D::Error> {
    object(d).map(Some)
}

fn dash(text: &str) -> &str {
    if text.is_empty() { "—" } else { text }
}
impl Survey {
    pub(super) fn heading(&self) -> String {
        format!(
            "Task Scheduler · registered {} in folders {} · view {}. Synthetic sample. Registration is not proof of execution. Never run {} · with a recorded run {} · disabled {} · hidden {} · outside \\Microsoft {}. Arguments omitted in tasks · {}. Gaps · {}. Preview {} of {}, the rest in source.bin.",
            self.tasks,
            self.folders,
            self.view,
            self.never_run,
            self.with_run,
            self.disabled,
            self.hidden,
            self.outside_microsoft,
            self.omitted,
            self.gaps,
            self.shown.len(),
            self.tasks
        )
    }
    pub(super) fn summary(&self) -> String {
        let mut out = format!(
            "\nSource · Task Scheduler 2.0 · connection 0x{:08X} · end 0x{:08X} · folder gaps {}",
            self.connect_code, self.end_code, self.folder_gaps
        );
        for Row(t) in &self.shown {
            out.push_str(&format!(
                "\nRegistration · {} · {} · from {} · author {} · account {} · triggers {} · actions {} · program {}{} · byte {}\n  Execution · {} · state {} · result 0x{:08X} · missed {} · next {}",
                t.path,
                t.registration,
                dash(&t.registered),
                dash(&t.author),
                dash(&t.account),
                dash(&t.triggers),
                t.actions,
                dash(&t.program),
                if t.omitted { " · arguments omitted" } else { "" },
                t.offset,
                t.run,
                t.state,
                t.last_result,
                t.missed,
                t.next_run_local.as_deref().unwrap_or("—")
            ));
        }
        out
    }
    pub(super) fn html(&self) -> String {
        use crate::report::escape;
        let mut out = String::from(
            "<table><thead><tr><th rowspan=\"2\">Byte</th><th rowspan=\"2\">Task</th><th colspan=\"7\">Registration</th><th colspan=\"5\">Execution according to Task Scheduler</th></tr><tr><th>Entry state</th><th>Entry date</th><th>Author</th><th>Account</th><th>Triggers</th><th>Program</th><th>Arguments</th><th>Last (local time)</th><th>Result</th><th>State</th><th>Missed</th><th>Next (local time)</th></tr></thead><tbody>",
        );
        for Row(t) in &self.shown {
            out.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>0x{:08X}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                t.offset,
                escape(&t.path),
                escape(&t.registration),
                escape(dash(&t.registered)),
                escape(dash(&t.author)),
                escape(dash(&t.account)),
                escape(dash(&t.triggers)),
                escape(dash(&t.program)),
                if t.omitted { "omitted" } else { "none" },
                escape(&t.run),
                t.last_result,
                escape(&t.state),
                t.missed,
                t.next_run_local.as_deref().unwrap_or("—")
            ));
        }
        out.push_str("</tbody></table>");
        out
    }
}

impl Module for Tasks {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: TASKS,
            name: "Windows Autostart · Task Scheduler, registration and runs in the lab",
            format: "DFRN0009",
            structure: "run_list_v9",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }
    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name)
                && (START..=wide::MAX_FRAME).contains(&p.size),
            "Invalid Task Scheduler read plan",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.ok_or_else(|| Error::Invalid("Task Scheduler read missing".into()))?;
        ensure(
            raw.len() == p.size,
            "Task Scheduler read size does not match the plan",
        )?;
        parse(raw).map(Inspection::Run)
    }
}

/// A cursor that never reads past the frame.
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure(
            n <= self.raw.len() - self.at,
            "Truncated Task Scheduler frame",
        )?;
        self.at += n;
        Ok(&self.raw[self.at - n..self.at])
    }
    fn text(&mut self, units: usize) -> Result<Vec<u16>> {
        ensure(
            units <= MAX_TEXT,
            "Task Scheduler text over the DiFiro limit",
        )?;
        let units: Vec<u16> = self
            .take(2 * units)?
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        ensure(!units.contains(&0), "NUL character in Task Scheduler text")?;
        Ok(units)
    }
}

fn boolean(v: u32) -> Result<bool> {
    ensure(v <= 1, "Task Scheduler marker out of range")?;
    Ok(v == 1)
}

/// OLE Automation DATE in the local time of the station. None means no date was given.
fn local(raw: [u8; 8]) -> Result<Option<String>> {
    let days = f64::from_le_bytes(raw);
    ensure(
        days.is_finite() && (0.0..OLE_END_DAYS).contains(&days),
        "Task Scheduler date out of range",
    )?;
    if days == 0.0 || days == ZERO_SYSTEMTIME {
        return Ok(None);
    }
    let seconds = (days * 86_400.0).round() as u64 + OLE_EPOCH_DAYS * 86_400;
    let mut text = crate::clock::utc(seconds * 10_000_000)?;
    text.truncate(19);
    Ok(Some(text))
}

fn trigger(kind: u32) -> Result<&'static str> {
    Ok(match kind {
        0 => "event",
        1 => "once",
        2 => "daily",
        3 => "weekly",
        4 => "monthly",
        5 => "day of week in month",
        6 => "idle",
        7 => "registration",
        8 => "system startup",
        9 => "sign-in",
        11 => "session change",
        12 => "custom",
        _ => {
            return Err(Error::Invalid("Unknown Task Scheduler trigger type".into()));
        }
    })
}

fn state(code: u32) -> Result<&'static str> {
    Ok(match code {
        0 => "unknown",
        1 => "disabled",
        2 => "queued",
        3 => "ready",
        4 => "running",
        _ => {
            return Err(Error::Invalid("Unknown Task Scheduler task state".into()));
        }
    })
}

/// What Task Scheduler reports about runs. Never derived from the registration.
enum Run {
    Never,
    Seen,
    Gap,
}
fn run(code: u32, state: u32, last: Option<&str>, result: u32) -> (String, Run) {
    if code != 0 {
        return (format!("Not read · HRESULT 0x{code:08X} · gap"), Run::Gap);
    }
    match (result, last) {
        (HAS_NOT_RUN, None) if state == RUNNING_STATE => {
            ("Running, not run before".into(), Run::Seen)
        }
        (HAS_NOT_RUN, None) => ("Never run".into(), Run::Never),
        (HAS_NOT_RUN, Some(_)) => ("Run date with a “never run” result · gap".into(), Run::Gap),
        (RUNNING, Some(at)) => (format!("Running since {at}"), Run::Seen),
        (_, Some(at)) => (format!("Last run {at}"), Run::Seen),
        (_, None) => ("Result without a run date · gap".into(), Run::Gap),
    }
}

struct Counted {
    key: String,
    row: Task,
    outside: bool,
    disabled: bool,
    hidden: bool,
    never: bool,
    seen: bool,
    gap: bool,
}

fn task(r: &mut Reader, folder: &[u16]) -> Result<Counted> {
    let offset = r.at;
    let head = r.take(TASK)?;
    let word = |i: usize| wide::word(head, i);
    let (registration_code, run_code) = (word(0), word(4));
    let (enabled, hidden) = (boolean(word(8))?, boolean(word(12))?);
    let (state_code, last_result, missed, level) = (word(16), word(20), word(24), word(28));
    let date = |i: usize| local(head[i..i + 8].try_into().expect("DATE"));
    let (last, next) = (date(32)?, date(40)?);
    let (triggers, actions) = (word(48) as usize, word(52) as usize);
    ensure(
        triggers <= MAX_TRIGGERS && actions <= MAX_ACTIONS && level <= 1,
        "Too many task triggers or actions",
    )?;
    let path = r.text(word(56) as usize)?;
    let author = r.text(word(60) as usize)?;
    let registered = r.text(word(64) as usize)?;
    let account = r.text(word(68) as usize)?;
    ensure(
        registration_code == 0
            || (head[8..16].iter().all(|&b| b == 0)
                && triggers + actions == 0
                && level == 0
                && author.is_empty()
                && registered.is_empty()
                && account.is_empty()),
        "Registration data for a failed task read",
    )?;
    ensure(
        run_code == 0
            || (head[16..28].iter().all(|&b| b == 0) && head[32..48].iter().all(|&b| b == 0)),
        "Run data for a failed task read",
    )?;
    // The task sits directly in the folder that was enumerated.
    let prefix = folder.len() + usize::from(folder.len() > 1);
    ensure(
        path.len() > prefix
            && path.starts_with(folder)
            && path[prefix - 1] == 0x5C
            && !path[prefix..].contains(&0x5C),
        "Task path outside the enumerated folder",
    )?;
    let mut kinds = Vec::new();
    for _ in 0..triggers {
        let t = r.take(8)?;
        let kind = trigger(wide::word(t, 0))?;
        kinds.push(if boolean(wide::word(t, 4))? {
            kind.to_string()
        } else {
            format!("{kind} (disabled)")
        });
    }
    let more = kinds.len().saturating_sub(3);
    kinds.truncate(3);
    let mut trigger_text = kinds.join(", ");
    if more > 0 {
        trigger_text.push_str(&format!(" and {more} more"));
    }
    let mut omitted = false;
    let mut first: Option<wide::Shown> = None;
    for _ in 0..actions {
        let a = r.take(ACTION)?;
        let (kind, marks) = (wide::word(a, 0), wide::word(a, 4));
        let text = r.text(wide::word(a, 8) as usize)?;
        ensure(
            marks & !(ARGUMENTS | CUT) == 0 && (kind == 0 || marks & CUT == 0),
            "Unknown task action marker",
        )?;
        let label = match kind {
            0 => "",
            5 => "COM ",
            6 => "e-mail (content omitted)",
            7 => "message (content omitted)",
            _ => {
                return Err(Error::Invalid("Unknown Task Scheduler action type".into()));
            }
        };
        if kind == 0 {
            // The probe must have cut the command line. A second pass changes nothing.
            ensure(
                program(&text) == (text.clone(), false),
                "Arguments in the task program field",
            )?;
        } else {
            ensure(
                if kind == 5 {
                    text.len() == 38
                } else {
                    text.is_empty()
                },
                "Unexpected task action text",
            )?;
        }
        omitted |= marks != 0 || matches!(kind, 6 | 7);
        if first.is_none() {
            // The label is one piece. Without a label the program keeps the whole limit.
            let mut all = Vec::new();
            if !label.is_empty() {
                all.push((label.to_string(), false));
            }
            all.extend(wide::pieces(&text));
            first = Some(wide::show(&all, TEXT_PREVIEW));
        }
    }
    let last_text = last.as_deref();
    let (run_text, seen) = run(run_code, state_code, last_text, last_result);
    let name = key(&path);
    let outside = !name.starts_with("\\MICROSOFT\\");
    let registration = if registration_code != 0 {
        format!("Not read · code 0x{registration_code:08X} · gap")
    } else {
        let mut text = String::from(if enabled {
            "Registered, enabled"
        } else {
            "Registered, disabled"
        });
        if hidden {
            text.push_str(", hidden");
        }
        if level == 1 {
            text.push_str(", highest privileges");
        }
        text
    };
    let state = if run_code == 0 {
        state(state_code)?
    } else {
        "—"
    };
    let shown = |units: &[u16], limit| wide::show(&wide::pieces(units), limit);
    let texts = [
        shown(&path, PATH_PREVIEW),
        shown(&author, SMALL_PREVIEW),
        shown(&registered, SMALL_PREVIEW),
        shown(&account, SMALL_PREVIEW),
        first.unwrap_or_else(|| wide::show(&[], TEXT_PREVIEW)),
    ];
    let marked = texts.iter().any(|t| t.marked);
    let shortened = texts.iter().any(|t| t.shortened);
    let [path, author, registered, account, program] = texts.map(|t| t.text);
    Ok(Counted {
        key: name,
        outside,
        disabled: registration_code == 0 && !enabled,
        hidden,
        never: matches!(seen, Run::Never),
        seen: matches!(seen, Run::Seen),
        gap: registration_code != 0 || matches!(seen, Run::Gap),
        row: Task {
            offset,
            path,
            marked,
            shortened,
            registration,
            registration_code,
            author,
            registered,
            account,
            triggers: trigger_text,
            actions,
            program,
            omitted,
            run: run_text,
            run_code,
            state: state.into(),
            last_run_local: last,
            last_result,
            missed,
            next_run_local: next,
            record_sha256: crate::hash(&r.raw[offset..r.at]),
        },
    })
}

pub(super) fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        (START..=wide::MAX_FRAME).contains(&raw.len()) && raw.starts_with(b"DFRN0009"),
        "Invalid Task Scheduler frame",
    )?;
    let interval = crate::clock::interval(&raw[8..24], "win32_lab_unconfirmed")?;
    let word = |i: usize| wide::word(raw, i);
    let (connect_code, end_code, folders) = (word(24), word(28), word(32) as usize);
    let view = match word(36) {
        0 => "non-elevated account, other tasks may not be visible",
        1 => "elevated account",
        _ => {
            return Err(Error::Invalid(
                "Unknown privilege level of the Task Scheduler read".into(),
            ));
        }
    };
    ensure(
        matches!(end_code, 0 | wide::LIMIT)
            && folders <= MAX_FOLDERS
            && (connect_code == 0) == (folders > 0)
            && (connect_code == 0 || end_code == 0),
        "Inconsistent Task Scheduler header",
    )?;
    let mut r = Reader { raw, at: START };
    let mut seen_folders = std::collections::BTreeSet::new();
    let mut seen_tasks = std::collections::BTreeSet::new();
    let mut folder_gaps = 0;
    let mut all = Vec::new();
    for index in 0..folders {
        let head = r.take(FOLDER)?;
        let (tasks_code, folders_code) = (wide::word(head, 0), wide::word(head, 4));
        let count = wide::word(head, 8) as usize;
        let path = r.text(wide::word(head, 12) as usize)?;
        ensure(
            path.first() == Some(&0x5C)
                && (index == 0) == (path.len() == 1)
                && (path.len() == 1 || path.last() != Some(&0x5C))
                && seen_folders.insert(key(&path)),
            "Invalid or repeated task folder path",
        )?;
        ensure(
            count <= MAX_TASKS - all.len(),
            "Too many tasks in the Task Scheduler frame",
        )?;
        folder_gaps += usize::from(tasks_code != 0 || folders_code != 0);
        for _ in 0..count {
            let t = task(&mut r, &path)?;
            ensure(seen_tasks.insert(t.key.clone()), "Repeated scheduled task")?;
            all.push(t);
        }
    }
    ensure(r.at == raw.len(), "Extra Task Scheduler data")?;
    let count = |f: fn(&Counted) -> bool| all.iter().filter(|t| f(t)).count();
    let mut survey = Survey {
        interval,
        view: view.into(),
        connect_code,
        end_code,
        folders,
        folder_gaps,
        tasks: all.len(),
        gaps: count(|t| t.gap)
            + folder_gaps
            + usize::from(end_code != 0)
            + usize::from(connect_code != 0),
        disabled: count(|t| t.disabled),
        hidden: count(|t| t.hidden),
        never_run: count(|t| t.never),
        with_run: count(|t| t.seen),
        omitted: count(|t| t.row.omitted),
        outside_microsoft: count(|t| t.outside),
        shown: Vec::new(),
    };
    // Tasks outside \Microsoft first, then the order of the frame. A stable sort keeps it.
    all.sort_by_key(|t| !t.outside);
    let mut used = 0;
    for t in all.into_iter().take(MAX_PREVIEW) {
        let row = Row(t.row);
        used += serde_json::to_vec(&row)?.len();
        if used > PREVIEW_BYTES {
            break;
        }
        survey.shown.push(row);
    }
    Ok(Snapshot {
        schema: "difiro.run_list/9".into(),
        source_kind: "synthetic_unconfirmed".into(),
        records: Vec::new(),
        machine: None,
        profiles: None,
        startup: None,
        tasks: Some(Box::new(survey)),
        services: None,
        shellex: None,
        publisher: None,
    })
}

/// Task Scheduler names ignore case.
fn key(units: &[u16]) -> String {
    wide::pieces(units)
        .into_iter()
        .map(|p| p.0)
        .collect::<String>()
        .to_uppercase()
}

/// RUN-11. Walks the frame again after the full check in `parse`.
/// Run history is left out, because it changes without any change of the task.
pub(super) fn readout(raw: &[u8]) -> Result<compare::State> {
    let Some(s) = parse(raw)?.tasks else {
        return Err(Error::Invalid("Task Scheduler read missing".into()));
    };
    let hresult =
        |what: &str, code: u32| (code != 0).then(|| format!("{what} · HRESULT 0x{code:08X} · gap"));
    let mut list_gap = if s.end_code == wide::LIMIT {
        Some("DiFiro limit · gap".to_string())
    } else {
        hresult("No connection to Task Scheduler", s.connect_code)
    };
    let mut r = Reader { raw, at: START };
    let mut scopes = Vec::new();
    for _ in 0..s.folders {
        let head = r.take(FOLDER)?;
        let count = wide::word(head, 8) as usize;
        let path = r.text(wide::word(head, 12) as usize)?;
        let label = wide::show(&wide::pieces(&path), MAX_TEXT).text;
        let sub = hresult("Subfolders not read", wide::word(head, 4));
        list_gap = list_gap.or(sub.map(|why| format!("{label} · {why}")));
        let prefix = path.len() + usize::from(path.len() > 1);
        let mut rows = Vec::new();
        for _ in 0..count {
            rows.push(row(&mut r, prefix)?);
        }
        scopes.push(compare::Scope {
            label,
            place: None,
            gap: hresult("Folder tasks not read", wide::word(head, 0))
                // The limit stops the walk inside a folder too.
                .or((s.end_code != 0).then(|| "DiFiro limit · gap".to_string())),
            rows,
        });
    }
    Ok(compare::State {
        interval: Some(s.interval),
        view: (wide::word(raw, 36) == 0)
            .then(|| "Read from a non-elevated account, some tasks may not be visible".into()),
        list_gap,
        scopes,
    })
}
fn row(r: &mut Reader, prefix: usize) -> Result<compare::Row> {
    let offset = r.at;
    let head = r.take(TASK)?;
    let word = |i: usize| wide::word(head, i);
    let path = r.text(word(56) as usize)?;
    let author = r.text(word(60) as usize)?;
    let registered = r.text(word(64) as usize)?;
    let account = r.text(word(68) as usize)?;
    let mut triggers = Vec::new();
    for _ in 0..word(48) {
        let t = r.take(8)?;
        let off = if wide::word(t, 4) == 0 {
            " (disabled)"
        } else {
            ""
        };
        triggers.push(format!("{}{off}", trigger(wide::word(t, 0))?));
    }
    let (mut actions, mut limited) = (Vec::new(), false);
    for _ in 0..word(52) {
        let a = r.take(ACTION)?;
        let (kind, marks) = (wide::word(a, 0), wide::word(a, 4));
        let text = r.text(wide::word(a, 8) as usize)?;
        if !actions.is_empty() {
            actions.extend("; ".encode_utf16());
        }
        actions.extend(
            match kind {
                0 => "",
                5 => "COM ",
                6 => "e-mail (content omitted)",
                _ => "message (content omitted)",
            }
            .encode_utf16(),
        );
        actions.extend(text);
        if marks != 0 {
            actions.extend(" (arguments omitted)".encode_utf16());
        }
        limited |= marks != 0 || kind > 5;
    }
    let yes = |v: u32| compare::Value::text(if v == 1 { "yes" } else { "no" });
    let mut fields = vec![
        ("Actions", compare::Value::units(&actions)),
        ("Triggers", compare::Value::text(&triggers.join(", "))),
        ("Enabled", yes(word(8))),
        ("Hidden", yes(word(12))),
        ("Highest privileges", yes(word(28))),
        ("Account", compare::Value::units(&account)),
        ("Author", compare::Value::units(&author)),
        ("Registration date", compare::Value::units(&registered)),
    ];
    if word(0) != 0 {
        for f in &mut fields {
            f.1 = compare::Value::Unread(format!("registration · HRESULT 0x{:08X}", word(0)));
        }
    }
    Ok(compare::Row {
        offset,
        sha256: crate::hash(&r.raw[offset..r.at]),
        name: path[prefix..].to_vec(),
        fields: fields
            .into_iter()
            .map(|(label, value)| compare::Field { label, value })
            .collect(),
        limited,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide16(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }
    fn bytes(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
    fn date(text_days: f64) -> [u8; 8] {
        text_days.to_le_bytes()
    }
    /// 2026-12-16 18:00:00 as an OLE Automation date.
    const DAY: f64 = 46_372.75;

    #[derive(Clone)]
    struct T {
        codes: (u32, u32),
        enabled: u32,
        hidden: u32,
        state: u32,
        result: u32,
        missed: u32,
        level: u32,
        last: f64,
        next: f64,
        path: String,
        author: String,
        registered: String,
        account: String,
        triggers: Vec<(u32, u32)>,
        actions: Vec<(u32, u32, String)>,
    }
    fn plain(path: &str) -> T {
        T {
            codes: (0, 0),
            enabled: 1,
            hidden: 0,
            state: 3,
            result: HAS_NOT_RUN,
            missed: 0,
            level: 0,
            last: ZERO_SYSTEMTIME,
            next: 0.0,
            path: path.into(),
            author: "LAB\\operator".into(),
            registered: "2026-12-16T18:00:00".into(),
            account: "operator".into(),
            triggers: vec![(9, 1)],
            actions: vec![(0, 0, r"C:\Lab\atlas.exe".into())],
        }
    }
    fn record(t: &T) -> Vec<u8> {
        let mut raw = Vec::new();
        for v in [
            t.codes.0, t.codes.1, t.enabled, t.hidden, t.state, t.result, t.missed, t.level,
        ] {
            raw.extend(v.to_le_bytes());
        }
        raw.extend(date(t.last));
        raw.extend(date(t.next));
        let texts = [&t.path, &t.author, &t.registered, &t.account];
        raw.extend((t.triggers.len() as u32).to_le_bytes());
        raw.extend((t.actions.len() as u32).to_le_bytes());
        for s in texts {
            raw.extend((wide16(s).len() as u32).to_le_bytes());
        }
        for s in texts {
            raw.extend(bytes(s));
        }
        for (kind, on) in &t.triggers {
            raw.extend(kind.to_le_bytes());
            raw.extend(on.to_le_bytes());
        }
        for (kind, marks, text) in &t.actions {
            for v in [*kind, *marks, wide16(text).len() as u32] {
                raw.extend(v.to_le_bytes());
            }
            raw.extend(bytes(text));
        }
        raw
    }
    fn frame(folders: &[(u32, u32, &str, Vec<T>)]) -> Vec<u8> {
        let mut raw = b"DFRN0009".to_vec();
        raw.extend(130_000_000_000_000_000u64.to_le_bytes());
        raw.extend(130_000_000_000_010_000u64.to_le_bytes());
        for v in [0, 0, folders.len() as u32, 0] {
            raw.extend(v.to_le_bytes());
        }
        for (tasks_code, folders_code, path, tasks) in folders {
            for v in [
                *tasks_code,
                *folders_code,
                tasks.len() as u32,
                wide16(path).len() as u32,
            ] {
                raw.extend(v.to_le_bytes());
            }
            raw.extend(bytes(path));
            for t in tasks {
                raw.extend(record(t));
            }
        }
        raw
    }
    fn lab() -> Vec<u8> {
        let mut done = plain(r"\DiFiroLab\Wykonane");
        (done.last, done.result, done.missed) = (DAY, 7, 2);
        done.next = DAY + 1.0;
        done.actions = vec![(0, ARGUMENTS, r"C:\Windows\System32\cmd.exe".into())];
        let mut off = plain(r"\DiFiroLab\Wylaczone");
        (off.enabled, off.hidden, off.state, off.level) = (0, 1, 1, 1);
        off.triggers = vec![(1, 0), (8, 1), (9, 1), (0, 1), (7, 1)];
        let mut com = plain(r"\Microsoft\Windows\Lab\Com");
        com.actions = vec![(
            5,
            ARGUMENTS,
            "{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}".into(),
        )];
        frame(&[
            (0, 0, r"\", vec![]),
            (
                0,
                0,
                r"\DiFiroLab",
                vec![plain(r"\DiFiroLab\Nigdy"), done, off],
            ),
            (0, 0, r"\Microsoft", vec![]),
            (0, 0, r"\Microsoft\Windows", vec![]),
            (0, 0, r"\Microsoft\Windows\Lab", vec![com]),
        ])
    }
    fn survey(raw: &[u8]) -> Box<Survey> {
        parse(raw).unwrap().tasks.unwrap()
    }

    #[test]
    fn compared_tasks_need_an_elevated_reading_to_call_one_removed() {
        use super::super::compare::tests::{compare, counts};
        let read = |elevated: u32, tasks: Vec<T>| {
            let mut raw = frame(&[(0, 0, r"\", vec![]), (0, 0, r"\DiFiroLab", tasks)]);
            raw[36..40].copy_from_slice(&elevated.to_le_bytes());
            raw
        };
        let a = || plain(r"\DiFiroLab\A");
        let mut other = a();
        other.actions = vec![(0, ARGUMENTS, r"C:\Lab\inny.exe".into())];
        (other.enabled, other.state) = (0, 1);
        let before = read(1, vec![a(), plain(r"\DiFiroLab\B")]);
        let c = compare(TASKS, &before, &read(1, vec![other]));
        assert_eq!(counts(&c), [1, 1, 0, 0, 0]);
        let text = c.summary();
        assert!(text.contains("A hidden entry looks the same here as a removed one"));
        assert!(text.contains("Actions · change from character 8") && text.contains("Enabled"));
        assert!(text.contains("without times or repetitions"));
        let c = compare(TASKS, &before, &read(0, vec![a()]));
        assert_eq!(counts(&c), [0, 0, 0, 1, 1]);
        assert!(c.summary().contains("non-elevated account"));
        // Arguments are not in the reading, so an equal row says so.
        let mut silent = a();
        silent.actions[0].1 = ARGUMENTS;
        let raw = read(1, vec![silent]);
        let text = compare(TASKS, &raw, &raw).summary();
        assert!(text.contains("1 of 1 entries"));
        // A registration that cannot be read is unread, not changed.
        let mut broken = a();
        broken.codes.0 = 0x8007_0005;
        (broken.enabled, broken.triggers, broken.actions) = (0, vec![], vec![]);
        (broken.author, broken.registered, broken.account) = Default::default();
        let c = compare(TASKS, &read(1, vec![a()]), &read(1, vec![broken]));
        assert_eq!(counts(&c), [0, 0, 0, 1, 0]);
    }
    #[test]
    fn registration_is_kept_apart_from_run_data() {
        let snap = parse(&lab()).unwrap();
        let s = snap.tasks.as_ref().unwrap();
        assert_eq!((s.tasks, s.folders, s.gaps), (4, 5, 0));
        assert_eq!((s.never_run, s.with_run), (3, 1));
        assert_eq!((s.disabled, s.hidden, s.omitted), (1, 1, 2));
        assert_eq!(s.outside_microsoft, 3);
        let row = |i: usize| &s.shown[i].0;
        assert_eq!(row(0).run, "Never run");
        assert_eq!(row(0).last_run_local, None);
        assert_eq!(row(0).registration, "Registered, enabled");
        assert_eq!(row(1).run, "Last run 2026-12-16T18:00:00");
        assert_eq!(row(1).last_result, 7);
        assert_eq!(
            row(1).next_run_local.as_deref(),
            Some("2026-12-17T18:00:00")
        );
        assert!(row(1).omitted);
        assert_eq!(
            row(2).registration,
            "Registered, disabled, hidden, highest privileges"
        );
        assert_eq!(
            row(2).triggers,
            "once (disabled), system startup, sign-in and 2 more"
        );
        assert_eq!(row(2).run, "Never run");
        assert_eq!(row(3).program, "COM {0F87369F-A4E5-4CFC-BD3E-73E6154572DD}");
        let text = snap.summary();
        assert!(text.contains("Registration is not proof of execution"));
        assert!(text.contains("arguments omitted"));
        assert!(
            snap.html()
                .contains("Execution according to Task Scheduler")
        );
        let back: Snapshot = serde_json::from_slice(&serde_json::to_vec(&snap).unwrap()).unwrap();
        assert_eq!(back, snap);
    }

    #[test]
    fn program_preview_keeps_the_whole_limit() {
        let row = |kind: u32, text: &str| {
            let mut t = plain(r"\Lab");
            t.actions = vec![(kind, 0, text.into())];
            let s = survey(&frame(&[(0, 0, r"\", vec![t])]));
            (s.shown[0].0.program.clone(), s.shown[0].0.shortened)
        };
        let exact = format!(r"C:\{}.exe", "a".repeat(TEXT_PREVIEW - 7));
        assert_eq!(row(0, &exact), (exact.clone(), false));
        let long = format!(r"C:\{}.exe", "a".repeat(TEXT_PREVIEW - 6));
        assert_eq!(row(0, &long), (long[..TEXT_PREVIEW].into(), true));
        let class = "{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}";
        assert_eq!(row(5, class), (format!("COM {class}"), false));
    }

    #[test]
    fn program_drops_every_argument() {
        for (input, kept, cut) in [
            (r"C:\Lab\a.exe", r"C:\Lab\a.exe", false),
            (
                r#""C:\Program Files\A\a.exe""#,
                r"C:\Program Files\A\a.exe",
                false,
            ),
            (
                r#""C:\Program Files\A\a.exe" /p SEKRET"#,
                r"C:\Program Files\A\a.exe",
                true,
            ),
            (
                r"C:\Program Files\A\a.exe /p SEKRET",
                r"C:\Program Files\A\a.exe",
                true,
            ),
            (r#""powershell.exe -enc SEKRET""#, "powershell.exe", true),
            (r"cmd.exe/c SEKRET", "cmd.exe", true),
            (r#"cmd.exe"SEKRET""#, "cmd.exe", true),
            (r"C:\a.com.exe SEKRET", r"C:\a.com.exe", true),
            (
                r"C:\x.exe.old\b.CMD SEKRET.exe",
                r"C:\x.exe.old\b.CMD",
                true,
            ),
            (r"rundll32 SEKRET", "rundll32", true),
            (r#""bez konca SEKRET"#, "bez", true),
            (r#"tool"SEKRET""#, "tool", true),
            ("  a.exe  ", "a.exe", false),
            ("a.exe\tSEKRET", "a.exe", true),
            (
                "%windir%\\system32\\sc.exe start SEKRET",
                "%windir%\\system32\\sc.exe",
                true,
            ),
            // Cut too early, never too late.
            (r#""C:\Program Files\narzedzie""#, r"C:\Program", true),
            ("", "", false),
            ("   ", "", false),
            ("\"", "", false),
        ] {
            let (text, dropped) = program(&wide16(input));
            assert_eq!(
                (String::from_utf16(&text).unwrap().as_str(), dropped),
                (kept, cut),
                "{input}"
            );
            assert_eq!(program(&text), (text.clone(), false), "{input}");
        }
    }

    #[test]
    fn command_line_in_the_program_field_is_refused() {
        for bad in [r"C:\a.exe SEKRET", r#""C:\a.exe""#, "tool SEKRET"] {
            let mut t = plain(r"\A");
            t.actions = vec![(0, 0, bad.into())];
            let e = parse(&frame(&[(0, 0, r"\", vec![t])])).unwrap_err();
            assert!(!e.to_string().contains("SEKRET"));
        }
    }

    #[test]
    fn rejects_truncation_and_trailing_data() {
        let raw = lab();
        for end in 0..raw.len() {
            assert!(parse(&raw[..end]).is_err(), "{end}");
        }
        let mut longer = raw;
        longer.push(0);
        assert!(parse(&longer).is_err());
    }

    #[test]
    fn gaps_are_counted_and_contradictions_refused() {
        let one = |t: T| frame(&[(0, 0, r"\", vec![t])]);
        // A date beside "has not run" and a result without a date are gaps.
        let mut t = plain(r"\A");
        t.last = DAY;
        assert_eq!(survey(&one(t)).gaps, 1);
        let mut t = plain(r"\A");
        t.result = 0;
        let s = survey(&one(t));
        assert_eq!((s.gaps, s.with_run, s.never_run), (1, 0, 0));
        let mut t = plain(r"\A");
        (t.result, t.last, t.state) = (RUNNING, DAY, 4);
        let s = survey(&one(t));
        assert_eq!((s.gaps, s.with_run), (0, 1));
        // Unread parts carry no data.
        let mut t = plain(r"\A");
        t.codes.0 = 0x8007_0005;
        assert!(parse(&one(t.clone())).is_err());
        (t.enabled, t.triggers, t.actions) = (0, vec![], vec![]);
        (t.author, t.registered, t.account) = Default::default();
        let s = survey(&one(t.clone()));
        assert_eq!((s.gaps, s.disabled), (1, 0));
        t.codes.1 = 0x8007_0005;
        assert!(parse(&one(t.clone())).is_err());
        (t.state, t.result, t.last) = (0, 0, 0.0);
        let s = survey(&one(t));
        assert_eq!((s.gaps, s.never_run), (1, 0));
        // Folder gaps, the DiFiro limit and a refused connection.
        let mut raw = frame(&[(0x8007_0005, 0, r"\", vec![]), (0, 5, r"\B", vec![])]);
        assert_eq!(survey(&raw).gaps, 2);
        raw[28..32].copy_from_slice(&wide::LIMIT.to_le_bytes());
        assert_eq!(survey(&raw).gaps, 3);
        let mut none = frame(&[]);
        assert!(parse(&none).is_err());
        none[24..28].copy_from_slice(&0x8007_0005u32.to_le_bytes());
        assert_eq!(survey(&none).gaps, 1);
        // Dates, names, marks and kinds outside the contract.
        type Change = fn(&mut T);
        let bad: [Change; 16] = [
            |t| t.last = f64::NAN,
            |t| t.last = -1.0,
            |t| t.next = OLE_END_DAYS,
            |t| t.enabled = 2,
            |t| t.state = 5,
            |t| t.level = 2,
            |t| t.path = r"\B\A".into(),
            |t| t.path = "A".into(),
            |t| t.path = r"\".into(),
            |t| t.author = "a\0b".into(),
            |t| t.triggers = vec![(10, 1)],
            |t| t.triggers = vec![(1, 1); MAX_TRIGGERS + 1],
            |t| t.actions = vec![(1, 0, String::new())],
            |t| t.actions = vec![(0, 4, "a.exe".into())],
            |t| t.actions = vec![(6, 0, "SEKRET".into())],
            |t| t.actions = vec![(5, 0, "SEKRET".into())],
        ];
        for (i, change) in bad.iter().enumerate() {
            let mut t = plain(r"\A");
            change(&mut t);
            assert!(parse(&one(t)).is_err(), "{i}");
        }
        let twice = frame(&[(0, 0, r"\", vec![plain(r"\A"), plain(r"\a")])]);
        assert!(parse(&twice).is_err());
        let folder = frame(&[(0, 0, r"\", vec![]), (0, 0, r"\", vec![])]);
        assert!(parse(&folder).is_err());
    }

    #[test]
    fn preview_fits_manifest_and_prefers_tasks_outside_microsoft() {
        let mut many: Vec<T> = (0..MAX_TASKS - 1)
            .map(|i| {
                let mut t = plain(&format!(r"\Microsoft\{i:04}{}", "\u{202E}".repeat(200)));
                t.author = "\u{7F}".repeat(MAX_TEXT / 8);
                t.account = t.author.clone();
                t.registered = t.author.clone();
                t.triggers = vec![(5, 0); 4];
                t.actions = vec![(0, ARGUMENTS | CUT, "\u{202E}".repeat(300))];
                (t.last, t.next, t.result) = (DAY, DAY, u32::MAX);
                t
            })
            .collect();
        let last = plain(r"\Zewnetrzne");
        let raw = frame(&[
            (0, 0, r"\", vec![last]),
            (0, 0, r"\Microsoft", many.clone()),
        ]);
        let snap = parse(&raw).unwrap();
        let s = snap.tasks.as_ref().unwrap();
        assert_eq!(s.tasks, MAX_TASKS);
        assert_eq!(s.shown[0].0.path, r"\Zewnetrzne");
        assert!(s.shown.len() > 4);
        let size = serde_json::to_vec(&snap).unwrap().len();
        assert!(size <= 14 << 10, "{size}");
        many.push(plain(r"\Microsoft\x"));
        let raw = frame(&[
            (0, 0, r"\", vec![plain(r"\Zewnetrzne")]),
            (0, 0, r"\Microsoft", many),
        ]);
        assert!(parse(&raw).is_err());
    }
}
