//! UI-21. Live module list of one process.
use super::{Field, NOTE, refuse};
use crate::Result;
use crate::original::utc;
use difiro_disk_space::live_loader::{Loaded, NOT_KEPT, reason};
use serde::Serialize;
use std::collections::HashMap;

pub const SCHEMA: &str = "difiro.live-modules/1";
const SOURCE: &str = "CreateToolhelp32Snapshot(TH32CS_SNAPMODULE), GetFileVersionInfoExW, loader list of the process";

#[derive(Debug, Clone)]
pub struct Raw {
    pub base: u64,
    pub size: u32,
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Module {
    pub name: String,
    pub base: String,
    pub last_address: String,
    pub size_bytes: u32,
    pub path: String,
    pub file_version: Field<String>,
    /// Another module of this process has the same name.
    pub repeated_name: bool,
    /// What the loader of the process states about this module.
    pub load_reason: Option<&'static str>,
    pub load_time_utc: Option<String>,
    /// The module that asked for this one.
    pub loaded_by: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema: &'static str,
    pub evidence: bool,
    pub source: &'static str,
    pub read_started_utc: String,
    pub read_finished_utc: String,
    pub state: &'static str,
    pub pid: u32,
    pub started_utc: Option<String>,
    pub started_filetime: String,
    pub count: usize,
    pub unread_versions: usize,
    /// "not_applicable" before Windows 8, which does not keep these values.
    pub load_details: Field<()>,
    pub modules: Vec<Module>,
    pub note: &'static str,
}

/// Creation time of the process and its module list.
pub type Opened = std::result::Result<(u64, std::result::Result<Vec<Raw>, u32>), u32>;
/// Creation time of the process and the values that its loader keeps.
pub type Loader = std::result::Result<(u64, Vec<Loaded>), u32>;
/// VS_FIXEDFILEINFO of one file, when it has one.
pub type Version = std::result::Result<Option<[u32; 13]>, u32>;

fn version(raw: Version) -> Field<String> {
    match raw {
        Ok(Some(v)) if v[0] == 0xFEEF_04BD => Field::ok(format!(
            "{}.{}.{}.{}",
            v[2] >> 16,
            v[2] & 0xFFFF,
            v[3] >> 16,
            v[3] & 0xFFFF
        )),
        Ok(_) => Field::empty("none"),
        Err(e) => Field::failed(e),
    }
}

/// `expected` is the start time of the process the caller has selected.
pub fn view(
    pid: u32,
    expected: Option<u64>,
    opened: Opened,
    loader: Loader,
    file: &mut dyn FnMut(&str) -> Version,
    started: u64,
    finished: &dyn Fn() -> u64,
) -> Result<Report> {
    let (created, list) = opened.map_err(|e| match e {
        87 => refuse(&format!("process {pid} is not running, Win32 error 87")),
        e => refuse(&format!(
            "process {pid} could not be opened, Win32 error {e}"
        )),
    })?;
    if expected.is_some_and(|t| t != created) {
        return Err(refuse(&format!(
            "process ID {pid} now belongs to another process"
        )));
    }
    let list = list.map_err(|e| {
        refuse(&format!(
            "the modules of process {pid} could not be read, Win32 error {e}"
        ))
    })?;
    let mut names: HashMap<String, usize> = HashMap::new();
    for m in &list {
        *names.entry(m.name.to_lowercase()).or_default() += 1;
    }
    let (load_details, loaded) = match loader {
        Ok((time, all)) if time == created => {
            let all = all.into_iter().map(|l| (l.base, l));
            (Field::ok(()), all.collect::<HashMap<_, _>>())
        }
        Ok(_) => (Field::failed(87), HashMap::new()),
        Err(NOT_KEPT) => (Field::empty("not_applicable"), HashMap::new()),
        Err(e) => (Field::failed(e), HashMap::new()),
    };
    let bases: HashMap<u64, &str> = list.iter().map(|m| (m.base, &*m.name)).collect();
    let end = finished();
    let modules = list
        .iter()
        .map(|m| {
            let load = loaded.get(&m.base);
            let last = m
                .base
                .checked_add(u64::from(m.size.saturating_sub(1)))
                .ok_or_else(|| refuse("module address out of range"))?;
            Ok(Module {
                name: m.name.clone(),
                base: format!("0x{:016X}", m.base),
                last_address: format!("0x{last:016X}"),
                size_bytes: m.size,
                path: m.path.clone(),
                file_version: version(file(&m.path)),
                repeated_name: names[&m.name.to_lowercase()] > 1,
                load_reason: load.and_then(|l| reason(l.reason)),
                load_time_utc: load
                    .filter(|l| l.time >= created && l.time <= end)
                    .map(|l| utc(l.time)),
                loaded_by: load
                    .and_then(|l| bases.get(&l.parent))
                    .map(|name| (*name).to_owned()),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let unread = modules
        .iter()
        .filter(|m| m.file_version.state == "failed")
        .count();
    Ok(Report {
        schema: SCHEMA,
        evidence: false,
        source: SOURCE,
        read_started_utc: utc(started),
        read_finished_utc: utc(finished()),
        state: match load_details.state {
            "failed" => "partial",
            _ if unread != 0 => "partial",
            _ => "ok",
        },
        pid,
        started_utc: (created != 0).then(|| utc(created)),
        started_filetime: created.to_string(),
        count: modules.len(),
        unread_versions: unread,
        load_details,
        modules,
        note: NOTE,
    })
}

#[cfg(windows)]
pub fn modules(pid: u32, expected: Option<u64>) -> Result<Report> {
    use difiro_disk_space::live_modules as api;
    let started = crate::cred::now();
    let opened = api::modules(pid).map(|(created, list)| {
        let list = list.map(|all| {
            all.into_iter()
                .map(|m| Raw {
                    base: m.base,
                    size: m.size,
                    name: m.name,
                    path: m.path,
                })
                .collect()
        });
        (created, list)
    });
    view(
        pid,
        expected,
        opened,
        difiro_disk_space::live_loader::loaded(pid),
        &mut api::version,
        started,
        &crate::cred::now,
    )
}

#[cfg(not(windows))]
pub fn modules(_: u32, _: Option<u64>) -> Result<Report> {
    Err(refuse("available only on Windows"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 134_413_344_000_000_000;

    fn raw(base: u64, name: &str) -> Raw {
        Raw {
            base,
            size: 0x1000,
            name: name.into(),
            path: format!(r"C:\x\{name}"),
        }
    }

    fn run(expected: Option<u64>, opened: Opened) -> Result<Report> {
        with(expected, opened, Err(50))
    }

    fn with(expected: Option<u64>, opened: Opened, loader: Loader) -> Result<Report> {
        view(
            7,
            expected,
            opened,
            loader,
            &mut |p| match p {
                r"C:\x\a.dll" => {
                    let mut v = [0; 13];
                    (v[0], v[2], v[3]) = (0xFEEF_04BD, 10 << 16, (26100 << 16) | 7);
                    Ok(Some(v))
                }
                r"C:\x\b.dll" => Ok(None),
                _ => Err(2),
            },
            T,
            &|| T,
        )
    }

    #[test]
    fn modules_keep_loader_order_and_every_version_state() {
        let list = vec![
            raw(0x7FF0_0000_0000, "a.dll"),
            raw(0x1000, "b.dll"),
            raw(0x9000, "A.DLL"),
        ];
        let r = run(Some(T), Ok((T, Ok(list)))).unwrap();
        assert_eq!((r.state, r.count, r.unread_versions), ("partial", 3, 1));
        assert_eq!(
            r.modules[0].file_version.value.as_deref(),
            Some("10.0.26100.7")
        );
        assert_eq!(r.modules[0].last_address, "0x00007FF000000FFF");
        assert_eq!(r.modules[1].file_version.state, "none");
        assert_eq!(r.modules[2].file_version.error, Some(2));
        let repeated: Vec<_> = r.modules.iter().map(|m| m.repeated_name).collect();
        assert_eq!(repeated, [true, false, true]);
    }

    #[test]
    fn the_loader_tells_when_why_and_for_whom() {
        let loaded = |base, parent, time, reason| Loaded {
            base,
            parent,
            time,
            reason,
        };
        let all = vec![
            loaded(0x1000, 0, T, -1),
            loaded(0x9000, 0x1000, T - 1, 4),
            loaded(0x5000, 0x7777, T, 0),
        ];
        let list = || {
            vec![
                raw(0x1000, "a.dll"),
                raw(0x9000, "b.dll"),
                raw(0x5000, "a.dll"),
            ]
        };
        let r = with(None, Ok((T, Ok(list()))), Ok((T, all.clone()))).unwrap();
        let got = |n: usize| {
            let m = &r.modules[n];
            (
                m.load_reason,
                m.load_time_utc.is_some(),
                m.loaded_by.as_deref(),
            )
        };
        assert_eq!(got(0), (None, true, None));
        assert_eq!(got(1), (Some("Dynamic load"), false, Some("a.dll")));
        assert_eq!(got(2), (Some("Static dependency"), true, None));
        assert_eq!((r.state, r.load_details.state), ("ok", "ok"));

        let r = run(None, Ok((T, Ok(list())))).unwrap();
        assert_eq!((r.state, r.load_details.state), ("ok", "not_applicable"));
        for loader in [Err(299), Ok((T + 1, all))] {
            let r = with(None, Ok((T, Ok(list()))), loader).unwrap();
            assert_eq!((r.state, r.load_details.state), ("partial", "failed"));
            assert!(r.modules.iter().all(|m| m.load_reason.is_none()));
        }
    }

    #[test]
    fn refusals_name_their_cause() {
        let text = |r: Result<Report>| r.unwrap_err().to_string();
        assert!(text(run(None, Err(87))).contains("not running"));
        assert!(text(run(None, Err(5))).contains("error 5"));
        assert!(text(run(None, Ok((T, Err(5))))).contains("could not be read, Win32 error 5"));
        assert!(text(run(Some(T - 1), Ok((T, Ok(vec![]))))).contains("another process"));
        assert!(run(None, Ok((T, Ok(vec![raw(u64::MAX, "z")])))).is_err());
    }
}
