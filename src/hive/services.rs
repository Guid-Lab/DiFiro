//! SVC-09. Services in a copy of the SYSTEM hive set beside one live read
//! of the service control manager (a DFRN0010 frame from RUN-08).
//!
//! The registry copy says how a service is configured; only the manager
//! says whether it runs. A service found only in the copy never gets a
//! running state: the manager may not know it (a key written without a
//! restart, a key left after removal) or may not have shown it (a limited
//! view). Its state is shown as unknown. Drivers are counted, not listed:
//! the frame holds Win32 services only.
use super::cells::{self, Finding, MAX_FINDINGS};
use super::header::{self, Filetime};
use super::search::upper;
use super::{keys, values};
use crate::clock::Interval;
use crate::run_list::{STATE_LIMIT, program, scm};
use crate::service_list::live::Service;
use crate::service_list::startup::Mode;
use crate::{Error, Result, steady::Steady};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::Path;

pub const SCHEMA: &str = "difiro.hive-services/1";
/// Rows kept in the reply; counts and the row hash cover all of them.
pub const MAX_ROWS: usize = 4096;

const OWN: u32 = 0x10;
const SHARED: u32 = 0x20;
const USER: u32 = 0x40;
const INSTANCE: u32 = 0x80;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;

/// Values of the root key Select. Absent when missing or not a REG_DWORD.
#[derive(Serialize, Default, Debug, PartialEq)]
pub struct Select {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_known_good: Option<u32>,
}

#[derive(Serialize, Debug)]
pub struct Registry {
    pub source: String,
    pub sha256: String,
    /// complete: base block clean, key tree and values read whole.
    pub state: &'static str,
    pub header_state: &'static str,
    pub header_last_written: Filetime,
    pub values_state: &'static str,
    pub select: Select,
    /// Name of the control set read, from Select\Current.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_set: Option<String>,
    /// Subkeys of Services.
    pub service_keys: u64,
    /// Keys with a Win32 type (own or shared process); only these are rows.
    pub win32: u64,
    /// Keys with a driver or other non-Win32 type.
    pub other_types: u64,
    /// Keys without a readable REG_DWORD Type.
    pub untyped: u64,
}

#[derive(Serialize, Debug)]
pub struct Scm {
    pub source: String,
    pub sha256: String,
    pub interval: Interval,
    /// elevated (full view) or limited (the manager may leave services out).
    pub view: &'static str,
    pub open_code: u32,
    pub end_code: u32,
    /// complete: opened and enumerated to the end.
    pub state: &'static str,
    pub services: u64,
    pub running: u64,
}

/// One service key of the copy.
#[derive(Serialize, Debug, Clone)]
pub struct RegRow {
    pub key_offset: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_written: Option<Filetime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_type: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delayed: Option<u32>,
    /// boot, system, automatic, delayed, manual, disabled, unknown, absent.
    pub mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_path: Option<String>,
    /// ImagePath without arguments, cut as the probe cuts it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_name: Option<String>,
}

/// One service of the manager's read.
#[derive(Serialize, Debug)]
pub struct ScmRow {
    /// Position of the record in the frame.
    pub offset: usize,
    pub sha256: String,
    pub state: &'static str,
    pub pid: u32,
    /// automatic, delayed, manual, disabled, auto_unspecified, unknown.
    pub mode: &'static str,
    pub startup: String,
    pub kind: String,
    pub program: String,
}

#[derive(Serialize, Debug)]
pub struct Row {
    pub name: String,
    /// both, registry_only, scm_only, registry_unconfirmed, scm_unconfirmed.
    pub presence: &'static str,
    /// Shown state: from the manager, or "nieustalony" with the reason.
    pub state: String,
    /// From the manager only; none when it did not show the service.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub running: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry: Option<RegRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scm: Option<ScmRow>,
    /// same, differs, not_compared.
    pub start: &'static str,
    /// same, same_after_variable, differs, not_compared.
    pub program: &'static str,
    pub notes: Vec<&'static str>,
}

#[derive(Serialize, Default, Debug, PartialEq)]
pub struct Counts {
    pub both: u64,
    pub registry_only: u64,
    pub scm_only: u64,
    pub registry_unconfirmed: u64,
    pub scm_unconfirmed: u64,
    pub start_differs: u64,
    pub program_differs: u64,
    pub running: u64,
}

#[derive(Serialize, Debug)]
pub struct Services {
    pub schema: &'static str,
    /// complete: the copy was read whole, the control set is known and the
    /// manager's read (when given) is whole and from a full view.
    pub state: &'static str,
    pub registry: Registry,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scm: Option<Scm>,
    pub counts: Counts,
    pub rows_total: u64,
    pub rows_cut: bool,
    /// SHA-256 of the row lines in name order:
    /// "name TAB presence TAB running TAB type TAB start TAB delayed TAB scm
    /// mode TAB start TAB program LF".
    pub rows_sha256: String,
    pub rows: Vec<Row>,
    pub findings: Vec<Finding>,
}

fn upcase(s: &str) -> String {
    upper(s).into_iter().collect()
}

fn note(f: &mut Vec<Finding>, kind: &'static str, code: &'static str, text: String) {
    if f.len() < MAX_FINDINGS {
        f.push(Finding {
            kind,
            code,
            offset: None,
            text,
        });
    }
}

/// Values of one key that the comparison reads, checked by type.
#[derive(Default)]
struct Fields {
    service_type: Option<u32>,
    start: Option<u32>,
    delayed: Option<u32>,
    image_path: Option<String>,
    object_name: Option<String>,
}

fn dword(v: &values::Value) -> Option<u32> {
    (v.data_type == REG_DWORD)
        .then(|| v.decoded.number.as_deref()?.parse().ok())
        .flatten()
}
fn text(v: &values::Value) -> Option<String> {
    matches!(v.data_type, REG_SZ | REG_EXPAND_SZ)
        .then(|| v.decoded.text.clone())
        .flatten()
}

fn reg_mode(start: Option<u32>, delayed: Option<u32>) -> &'static str {
    match start {
        None => "absent",
        Some(0) => "boot",
        Some(1) => "system",
        Some(2) if delayed == Some(1) => "delayed",
        Some(2) => "automatic",
        Some(3) => "manual",
        Some(4) => "disabled",
        Some(_) => "unknown",
    }
}
fn scm_mode(m: Mode) -> &'static str {
    match m {
        Mode::Automatic => "automatic",
        Mode::Delayed => "delayed",
        Mode::Manual => "manual",
        Mode::Disabled => "disabled",
        Mode::AutoUnspecified => "auto_unspecified",
        Mode::Unknown => "unknown",
    }
}

fn compare_start(r: &RegRow, s: &Service) -> &'static str {
    let m = s.startup.mode();
    match (m, r.mode) {
        (Mode::Unknown, _) | (_, "absent" | "unknown") => "not_compared",
        (Mode::AutoUnspecified, _) if r.start == Some(2) => "same",
        (m, reg) if scm_mode(m) == reg => "same",
        _ => "differs",
    }
}

/// The manager returns the path with variables expanded; the copy often
/// keeps "%SystemRoot%\...". A leading variable is accepted when the rest
/// matches the end of the manager's path; its value is not checked.
fn compare_program(reg: Option<&str>, scm: &str) -> &'static str {
    let Some(reg) = reg.filter(|r| !r.is_empty()) else {
        return "not_compared";
    };
    if scm.is_empty() {
        return "not_compared";
    }
    let (r, s) = (upcase(reg), upcase(scm));
    if r == s {
        return "same";
    }
    if let Some(rest) = r.strip_prefix('%')
        && let Some(end) = rest.find('%')
        && end > 0
    {
        let tail = &rest[end + 1..];
        if tail.starts_with('\\') && s.ends_with(tail) && s.len() > tail.len() {
            return "same_after_variable";
        }
    }
    "differs"
}

fn line(r: &Row) -> String {
    let reg = r.registry.as_ref();
    let num = |v: Option<u32>| v.map_or("-".into(), |v| v.to_string());
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        r.name.escape_debug(),
        r.presence,
        r.running.map_or("-", |b| if b { "1" } else { "0" }),
        num(reg.and_then(|x| x.service_type)),
        num(reg.and_then(|x| x.start)),
        num(reg.and_then(|x| x.delayed)),
        r.scm.as_ref().map_or("-", |s| s.mode),
        r.start,
        r.program
    )
}

/// Compares the copy in memory with an optional frame (bytes and source
/// name). A copy that is not a hive and a frame that fails a RUN-08 check
/// are refused.
pub fn compare(
    bytes: &[u8],
    source: &str,
    sha256: &str,
    frame: Option<(&[u8], &str)>,
) -> Result<Services> {
    let h = header::parse(bytes, bytes.len() as u64, source, sha256)?;
    let live = match frame {
        Some((raw, name)) => Some((
            scm(raw).map_err(|e| match e {
                Error::Invalid(t) => Error::Invalid(format!("DFRN0010 frame {name}: {t}")),
                e => e,
            })?,
            crate::hash(raw),
            name.to_string(),
        )),
        None => None,
    };
    let w = cells::walk(bytes);
    let k = keys::tree(bytes, h.state, &w, source, sha256, true);
    let v = values::inspect(bytes, source, sha256, true)?;
    let mut findings = Vec::new();
    let list = k.key_list.as_deref().unwrap_or_default();
    let mut children: HashMap<u32, Vec<&keys::Key>> = HashMap::new();
    for key in list {
        if let Some(p) = key.parent {
            children.entry(p).or_default().push(key);
        }
    }
    let child = |parent: u32, name: &str| -> Option<&keys::Key> {
        let want = upcase(name);
        children
            .get(&parent)?
            .iter()
            .copied()
            .find(|c| c.name.text.as_deref().is_some_and(|t| upcase(t) == want))
    };
    let mut by_key: HashMap<u32, Vec<&values::Value>> = HashMap::new();
    for x in v.value_list.as_deref().unwrap_or_default() {
        by_key.entry(x.key).or_default().push(x);
    }
    let value = |key: u32, name: &str| -> Option<&values::Value> {
        let want = upcase(name);
        by_key
            .get(&key)?
            .iter()
            .copied()
            .find(|x| x.name.text.as_deref().is_some_and(|t| upcase(t) == want))
    };

    let mut select = Select::default();
    let root = list
        .first()
        .filter(|r| r.parent.is_none())
        .map(|r| r.offset);
    let sel = root.and_then(|r| child(r, "Select"));
    if let Some(sel) = sel {
        for (name, slot) in [
            ("Current", &mut select.current),
            ("Default", &mut select.default),
            ("Failed", &mut select.failed),
            ("LastKnownGood", &mut select.last_known_good),
        ] {
            match value(sel.offset, name) {
                Some(x) if dword(x).is_some() => *slot = dword(x),
                Some(x) => note(
                    &mut findings,
                    "anomaly",
                    "value_type",
                    format!("Select\\{name}: type {} instead of REG_DWORD", x.type_name),
                ),
                None => {}
            }
        }
    }
    let set_name = select
        .current
        .filter(|c| (1..=999).contains(c))
        .map(|c| format!("ControlSet{c:03}"));
    let set = match (root, &set_name) {
        (Some(r), Some(n)) => child(r, n),
        _ => None,
    };
    let services_key = set.and_then(|s| child(s.offset, "Services"));
    match (sel, select.current, &set_name, set, services_key) {
        (None, ..) => note(
            &mut findings,
            "anomaly",
            "control_set_unknown",
            "No Select key in the root of the copy; the current control set is unknown".into(),
        ),
        (_, None, ..) => note(
            &mut findings,
            "anomaly",
            "control_set_unknown",
            "No Select\\Current value of type REG_DWORD".into(),
        ),
        (_, Some(c), None, ..) => note(
            &mut findings,
            "anomaly",
            "control_set_unknown",
            format!("Select\\Current = {c} is outside the range 1–999"),
        ),
        (_, _, Some(n), None, _) => note(
            &mut findings,
            "anomaly",
            "control_set_unknown",
            format!("Key {n} indicated by Select\\Current is missing"),
        ),
        (_, _, Some(n), Some(_), None) => note(
            &mut findings,
            "anomaly",
            "services_key_missing",
            format!("Key {n}\\Services is missing"),
        ),
        _ => {}
    }

    // Registry side: every subkey of Services, looked up by its name in
    // upper case. Names cannot repeat in a sound hive; a repeat is noted.
    let mut reg: BTreeMap<String, (String, RegRow, bool)> = BTreeMap::new();
    let (mut service_keys, mut win32, mut other_types, mut untyped) = (0u64, 0u64, 0u64, 0u64);
    for key in services_key
        .and_then(|s| children.get(&s.offset))
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        service_keys += 1;
        let name = key.name.text.clone().unwrap_or_else(|| key.name.shown());
        let mut r = Fields::default();
        for (vname, kind) in [
            ("Type", 0),
            ("Start", 1),
            ("DelayedAutostart", 2),
            ("ImagePath", 3),
            ("ObjectName", 4),
        ] {
            let Some(x) = value(key.offset, vname) else {
                continue;
            };
            let ok = match kind {
                0 => dword(x).map(|d| r.service_type = Some(d)),
                1 => dword(x).map(|d| r.start = Some(d)),
                2 => dword(x).map(|d| r.delayed = Some(d)),
                3 => text(x).map(|t| r.image_path = Some(t)),
                _ => text(x).map(|t| r.object_name = Some(t)),
            };
            if ok.is_none() {
                note(
                    &mut findings,
                    "anomaly",
                    "value_type",
                    format!(
                        "{name}\\{vname}: type {} does not fit; value skipped",
                        x.type_name
                    ),
                );
            }
        }
        let is_win32 = r.service_type.is_some_and(|t| t & (OWN | SHARED) != 0);
        match r.service_type {
            None => untyped += 1,
            Some(_) if is_win32 => win32 += 1,
            Some(_) => other_types += 1,
        }
        let time = keys::key_node(bytes, &w, key.offset)
            .ok()
            .map(|d| Filetime::new(u64::from_le_bytes(d[4..12].try_into().expect("8 bytes"))));
        let cut = r.image_path.as_ref().map(|p| {
            let units: Vec<u16> = p.encode_utf16().collect();
            String::from_utf16_lossy(&program(&units).0)
        });
        let row = RegRow {
            key_offset: key.offset,
            last_written: time,
            service_type: r.service_type,
            start: r.start,
            delayed: r.delayed,
            mode: reg_mode(r.start, r.delayed),
            image_path: r.image_path,
            program: cut,
            object_name: r.object_name,
        };
        let up = upcase(&name);
        if reg.contains_key(&up) {
            note(
                &mut findings,
                "anomaly",
                "registry_duplicate",
                format!("Service key {name} repeated; the first one used"),
            );
            continue;
        }
        reg.insert(up, (name, row, is_win32));
    }

    let values_state = v.state;
    let reg_complete = h.state == "clean" && values_state == "complete";
    if h.state != "clean" {
        note(
            &mut findings,
            "anomaly",
            "hive_not_clean",
            format!(
                "Base block of the copy in state {}; the copy may not contain the latest changes",
                h.state
            ),
        );
    }
    if values_state != "complete" {
        note(
            &mut findings,
            "anomaly",
            "registry_incomplete",
            "Key or value tree of the copy read incompletely".into(),
        );
    }
    let set_known = services_key.is_some();
    let registry_whole = reg_complete && set_known;

    // Manager side.
    let mut scm_side = None;
    let mut live_rows: BTreeMap<String, (String, &Service)> = BTreeMap::new();
    let mut scm_full = false;
    if let Some((s, sha, name)) = &live {
        let complete = s.open_code == 0 && s.end_code == 0;
        scm_full = complete && s.elevated;
        if !complete {
            note(
                &mut findings,
                "anomaly",
                "scm_incomplete",
                format!(
                    "Service manager read incomplete (open code {}, enumeration code {}); a service missing from the read proves nothing",
                    s.open_code, s.end_code
                ),
            );
        }
        if !s.elevated {
            note(
                &mut findings,
                "anomaly",
                "scm_limited_view",
                "Service manager read without elevation; the manager may have omitted services without an error, so a service missing from the read proves nothing"
                    .into(),
            );
        }
        for x in &s.services {
            let n = String::from_utf16_lossy(&x.name);
            live_rows.insert(upcase(&n), (n, x));
        }
        scm_side = Some(Scm {
            source: name.clone(),
            sha256: sha.clone(),
            interval: s.interval.clone(),
            view: if s.elevated { "elevated" } else { "limited" },
            open_code: s.open_code,
            end_code: s.end_code,
            state: if complete { "complete" } else { "incomplete" },
            services: s.services.len() as u64,
            running: s.services.iter().filter(|x| x.running()).count() as u64,
        });
    } else {
        note(
            &mut findings,
            "info",
            "scm_absent",
            "No service manager read: the state of no service is determined; state is not inferred from the registry copy"
                .into(),
        );
    }

    let mut names: Vec<&String> = reg
        .iter()
        .filter(|(_, (_, _, w))| *w)
        .map(|(k, _)| k)
        .chain(live_rows.keys())
        .collect();
    names.sort();
    names.dedup();
    let mut counts = Counts::default();
    let mut rows = Vec::new();
    let mut sha = Sha256::new();
    let mut total = 0u64;
    for up in names {
        let r = reg.get(up);
        let s = live_rows.get(up).map(|(n, x)| (n, *x));
        let mut notes = Vec::new();
        let (presence, state, running) = match (r, s) {
            (Some(_), Some((_, x))) => ("both", x.state().to_string(), Some(x.running())),
            (None, Some((_, x))) if registry_whole => {
                ("scm_only", x.state().to_string(), Some(x.running()))
            }
            (None, Some((_, x))) => ("scm_unconfirmed", x.state().to_string(), Some(x.running())),
            (Some(_), None) if live.is_some() && scm_full => (
                "registry_only",
                "not determined: service only in the registry copy, missing from the service manager read"
                    .to_string(),
                None,
            ),
            (Some(_), None) if live.is_some() => (
                "registry_unconfirmed",
                "not determined: no complete service manager read".to_string(),
                None,
            ),
            (Some(_), None) => (
                "registry_unconfirmed",
                "not determined: no service manager read".to_string(),
                None,
            ),
            (None, None) => unreachable!("name from one of the sides"),
        };
        match presence {
            "both" => counts.both += 1,
            "registry_only" => counts.registry_only += 1,
            "scm_only" => counts.scm_only += 1,
            "registry_unconfirmed" => counts.registry_unconfirmed += 1,
            _ => counts.scm_unconfirmed += 1,
        }
        if running == Some(true) {
            counts.running += 1;
        }
        let (start, prog) = match (r, s) {
            (Some((_, rr, _)), Some((_, x))) => (
                compare_start(rr, x),
                compare_program(rr.program.as_deref(), &String::from_utf16_lossy(&x.program)),
            ),
            _ => ("not_compared", "not_compared"),
        };
        if start == "differs" {
            counts.start_differs += 1;
        }
        if prog == "differs" {
            counts.program_differs += 1;
        }
        if let Some((_, rr, w)) = r {
            if !w {
                notes.push("registry_not_win32");
            }
            if rr
                .service_type
                .is_some_and(|t| t & USER != 0 && t & INSTANCE == 0)
            {
                notes.push("user_template");
            }
        }
        if let Some((_, x)) = s {
            if x.instance() {
                notes.push("session_instance");
            }
            if x.gap() {
                notes.push("scm_gap");
            }
        }
        let name = r
            .map(|(n, _, _)| n.clone())
            .or_else(|| s.map(|(n, _)| n.clone()))
            .expect("one side");
        let row = Row {
            name,
            presence,
            state,
            running,
            registry: r.map(|(_, rr, _)| rr.clone()),
            scm: s.map(|(_, x)| ScmRow {
                offset: x.offset,
                sha256: x.sha256.clone(),
                state: x.state(),
                pid: x.pid,
                mode: scm_mode(x.startup.mode()),
                startup: x.startup.label(),
                kind: x.kind(),
                program: String::from_utf16_lossy(&x.program),
            }),
            start,
            program: prog,
            notes,
        };
        sha.update(line(&row));
        total += 1;
        if rows.len() < MAX_ROWS {
            rows.push(row);
        }
    }

    let scm_ok = live.is_none() || scm_full;
    let state = if registry_whole && scm_ok {
        "complete"
    } else {
        "incomplete"
    };
    Ok(Services {
        schema: SCHEMA,
        state,
        registry: Registry {
            source: source.into(),
            sha256: sha256.into(),
            state: if reg_complete {
                "complete"
            } else {
                "incomplete"
            },
            header_state: h.state,
            header_last_written: h.last_written,
            values_state,
            select,
            control_set: set.and(set_name),
            service_keys,
            win32,
            other_types,
            untyped,
        },
        scm: scm_side,
        counts,
        rows_total: total,
        rows_cut: total > MAX_ROWS as u64,
        rows_sha256: format!("{:x}", sha.finalize()),
        rows,
        findings,
    })
}

/// Reads the frame whole, only for reading; a larger file is refused.
fn load_frame(path: &Path) -> Result<Vec<u8>> {
    let mut f = Steady::open(path)?;
    if !f.metadata()?.is_file() {
        return Err(Error::Invalid(format!(
            "DFRN0010 frame {}: this is not a regular file",
            path.display()
        )));
    }
    let mut raw = Vec::new();
    f.by_ref()
        .take(STATE_LIMIT as u64 + 1)
        .read_to_end(&mut raw)?;
    if raw.len() > STATE_LIMIT {
        return Err(Error::Invalid(format!(
            "DFRN0010 frame {}: more than {STATE_LIMIT} B",
            path.display()
        )));
    }
    f.confirm("DFRN0010 frame", raw.len() as u64, &crate::hash(&raw))?;
    Ok(raw)
}

/// Reads the copy and the optional frame, each only for reading.
pub fn read(hive: &Path, frame: Option<&Path>) -> Result<Services> {
    let l = super::load(hive)?;
    let f = frame.map(|p| load_frame(p).map(|b| (b, p.to_string_lossy().into_owned())));
    let f = f.transpose()?;
    compare(
        &l.bytes,
        &hive.to_string_lossy(),
        &l.sha256,
        f.as_ref().map(|(b, n)| (b.as_slice(), n.as_str())),
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::hive::cells::NONE;
    use crate::hive::keys::tests::Build;
    use crate::hive::values::tests::{attach, inline, utf16, vk_cell};
    use crate::run_list::{ScmRow as S, scm_frame, scm_plain};

    pub(crate) struct Svc {
        pub(crate) name: &'static str,
        pub(crate) ty: Option<u32>,
        pub(crate) start: Option<u32>,
        pub(crate) delayed: Option<u32>,
        pub(crate) image: Option<&'static str>,
    }
    pub(crate) fn svc(name: &'static str, start: u32) -> Svc {
        Svc {
            name,
            ty: Some(0x20),
            start: Some(start),
            delayed: None,
            image: Some(r"%SystemRoot%\System32\svchost.exe -k netsvcs -p"),
        }
    }

    /// Root with Select (Current = `current`) and ControlSet001\Services.
    pub(crate) fn hive(current: Option<u32>, all: &[Svc]) -> Vec<u8> {
        let mut t = Build::new(8);
        let root = t.nk_named(NONE, 2, NONE, b"ROOT", true);
        let sel = t.nk_named(root, 0, NONE, b"Select", true);
        if let Some(c) = current {
            let v = [
                inline(&mut t, "Current", 4, &c.to_le_bytes()),
                inline(&mut t, "LastKnownGood", 4, &c.to_le_bytes()),
            ];
            attach(&mut t, sel, &v);
        }
        let cs = t.nk_named(root, 1, NONE, b"ControlSet001", true);
        let l = t.list(b"lf", &[sel, cs]);
        t.set(root, 28, l);
        let services = t.nk_named(cs, all.len() as u32, NONE, b"Services", true);
        let l = t.list(b"lf", &[services]);
        t.set(cs, 28, l);
        let mut keys = Vec::new();
        for s in all {
            let k = t.nk_named(services, 0, NONE, s.name.as_bytes(), true);
            let mut v = Vec::new();
            for (n, x) in [
                ("Type", s.ty),
                ("Start", s.start),
                ("DelayedAutostart", s.delayed),
            ] {
                if let Some(x) = x {
                    v.push(inline(&mut t, n, 4, &x.to_le_bytes()));
                }
            }
            if let Some(p) = s.image {
                v.push(vk_cell(&mut t, "ImagePath", 2, &utf16(&format!("{p}\0"))));
            }
            attach(&mut t, k, &v);
            keys.push(k);
        }
        if !keys.is_empty() {
            let l = t.list(b"lf", &keys);
            t.set(services, 28, l);
        }
        t.done()
    }

    fn running(name: &str) -> S {
        let mut s = scm_plain(name, 2);
        (s.state, s.pid) = (4, 77);
        s
    }

    fn lab() -> Vec<u8> {
        let mut driver = svc("LabDriver", 3);
        driver.ty = Some(1);
        hive(
            Some(1),
            &[
                svc("LabBoth", 2),
                svc("LabOnlyReg", 2),
                svc("LabStart", 3),
                driver,
            ],
        )
    }
    fn frame(codes: [u32; 2]) -> Vec<u8> {
        scm_frame(
            codes,
            &[
                running("labboth"),
                scm_plain("LabOnlySCM", 3),
                scm_plain("LabStart", 2),
            ],
        )
    }
    fn run(h: &[u8], f: Option<&[u8]>) -> Services {
        compare(h, "SYSTEM", "00", f.map(|b| (b, "services.bin"))).unwrap()
    }
    fn row<'a>(s: &'a Services, n: &str) -> &'a Row {
        s.rows
            .iter()
            .find(|r| r.name == n)
            .unwrap_or_else(|| panic!("no row {n}"))
    }
    fn codes(s: &Services) -> Vec<&'static str> {
        s.findings.iter().map(|f| f.code).collect()
    }

    #[test]
    fn registry_only_service_never_runs() {
        let s = run(&lab(), Some(&frame([0, 0])));
        assert_eq!(s.state, "complete", "{:?}", s.findings);
        assert_eq!(s.registry.control_set.as_deref(), Some("ControlSet001"));
        assert_eq!(s.registry.select.last_known_good, Some(1));
        assert_eq!(
            (
                s.registry.service_keys,
                s.registry.win32,
                s.registry.other_types
            ),
            (4, 3, 1)
        );
        let both = row(&s, "LabBoth");
        assert_eq!((both.presence, both.running), ("both", Some(true)));
        assert_eq!(both.state, "running");
        assert_eq!((both.start, both.program), ("same", "same_after_variable"));
        assert_eq!(
            both.registry.as_ref().unwrap().program.as_deref(),
            Some(r"%SystemRoot%\System32\svchost.exe")
        );
        let only = row(&s, "LabOnlyReg");
        assert_eq!((only.presence, only.running), ("registry_only", None));
        assert!(only.state.starts_with("not determined"), "{}", only.state);
        assert!(!only.state.contains("running"));
        assert_eq!(row(&s, "LabOnlySCM").presence, "scm_only");
        assert_eq!(row(&s, "LabStart").start, "differs");
        assert!(s.rows.iter().all(|r| r.name != "LabDriver"));
        assert_eq!(
            s.counts,
            Counts {
                both: 2,
                registry_only: 1,
                scm_only: 1,
                start_differs: 1,
                running: 1,
                ..Counts::default()
            }
        );
        assert_eq!(s.rows_total, 4);
        assert_eq!(s.scm.as_ref().unwrap().view, "elevated");
        // The same input gives the same row hash.
        assert_eq!(s.rows_sha256, run(&lab(), Some(&frame([0, 0]))).rows_sha256);
    }

    #[test]
    fn limited_or_cut_read_leaves_registry_services_unconfirmed() {
        let mut limited = frame([0, 0]);
        limited[36..40].copy_from_slice(&0u32.to_le_bytes());
        let s = run(&lab(), Some(&limited));
        assert_eq!(s.state, "incomplete");
        assert!(codes(&s).contains(&"scm_limited_view"));
        assert_eq!(s.scm.as_ref().unwrap().view, "limited");
        let only = row(&s, "LabOnlyReg");
        assert_eq!(
            (only.presence, only.running),
            ("registry_unconfirmed", None)
        );
        assert_eq!(s.counts.registry_only, 0);

        let s = run(&lab(), Some(&frame([0, 234])));
        assert_eq!(s.state, "incomplete");
        assert!(codes(&s).contains(&"scm_incomplete"));
        assert_eq!(row(&s, "LabOnlyReg").presence, "registry_unconfirmed");
        assert_eq!(row(&s, "LabBoth").running, Some(true));
    }

    #[test]
    fn without_frame_no_state_is_inferred() {
        let s = run(&lab(), None);
        assert_eq!(s.state, "complete");
        assert!(codes(&s).contains(&"scm_absent"));
        assert!(s.scm.is_none());
        assert!(s.rows.iter().all(|r| r.running.is_none()
            && r.presence == "registry_unconfirmed"
            && r.state.starts_with("not determined")));
        assert_eq!(s.counts.registry_unconfirmed, 3);
    }

    #[test]
    fn unknown_control_set_marks_scm_services_unconfirmed() {
        for current in [None, Some(2), Some(0)] {
            let s = run(&hive(current, &[svc("A", 2)]), Some(&frame([0, 0])));
            assert_eq!(s.state, "incomplete");
            assert!(codes(&s).contains(&"control_set_unknown"), "{current:?}");
            assert_eq!(s.registry.service_keys, 0);
            assert!(s.rows.iter().all(|r| r.presence == "scm_unconfirmed"));
            assert_eq!(row(&s, "labboth").running, Some(true));
        }
    }

    #[test]
    fn wrong_value_types_are_noted_and_not_compared() {
        let mut h = hive(Some(1), &[svc("LabBoth", 2)]);
        // Start becomes REG_SZ: the type field of its value record.
        let at = h
            .windows(9)
            .position(|w| w == b"vk\x05\x00\x04\x00\x00\x80\x02")
            .expect("Start record");
        h[at + 12..at + 16].copy_from_slice(&1u32.to_le_bytes());
        let s = run(&h, Some(&frame([0, 0])));
        assert!(codes(&s).contains(&"value_type"), "{:?}", s.findings);
        let r = row(&s, "LabBoth");
        assert_eq!(
            (r.start, r.registry.as_ref().unwrap().mode),
            ("not_compared", "absent")
        );
    }

    #[test]
    fn programs_compare_with_variables_and_case() {
        let p = r"C:\Windows\System32\svchost.exe";
        assert_eq!(compare_program(Some(p), &p.to_lowercase()), "same");
        assert_eq!(
            compare_program(Some(r"%windir%\system32\svchost.exe"), p),
            "same_after_variable"
        );
        assert_eq!(compare_program(Some(r"%%\svchost.exe"), p), "differs");
        assert_eq!(compare_program(Some(r"C:\Lab\x.exe"), p), "differs");
        assert_eq!(compare_program(None, p), "not_compared");
        assert_eq!(compare_program(Some(p), ""), "not_compared");
    }

    #[test]
    fn bad_frame_and_foreign_copy_are_refused() {
        let mut bad = frame([0, 0]);
        bad[0] = b'X';
        let e = compare(&lab(), "S", "00", Some((&bad, "f.bin"))).unwrap_err();
        assert!(e.to_string().contains("DFRN0010 frame f.bin"), "{e}");
        assert!(compare(&[0u8; 8192], "S", "00", None).is_err());
        let dir = std::env::temp_dir().join(format!("difiro-svc09-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (h, f) = (dir.join("SYSTEM"), dir.join("services.bin"));
        std::fs::write(&h, lab()).unwrap();
        std::fs::write(&f, frame([0, 0])).unwrap();
        let ok = read(&h, Some(&f)).unwrap();
        let missing = read(&h, Some(&dir.join("none")));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(ok.registry.sha256, crate::hash(&lab()));
        assert_eq!(ok.scm.unwrap().sha256, crate::hash(&frame([0, 0])));
        assert!(matches!(missing, Err(Error::Io(_))));
    }
}
