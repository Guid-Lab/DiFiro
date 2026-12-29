//! UI-23. Live services and drivers with their configuration.
use super::{Field, NOTE, refuse};
use crate::Result;
use crate::original::utc;
use serde::Serialize;

pub const SCHEMA: &str = "difiro.live-services/1";
const SOURCE: &str = "EnumServicesStatusExW, QueryServiceConfigW, QueryServiceConfig2W";

#[derive(Debug, Clone)]
pub struct Setup {
    pub start: u32,
    pub program: String,
    pub arguments_cut: bool,
    pub account: String,
    pub dependencies: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Raw {
    pub name: String,
    pub display: String,
    pub service_type: u32,
    pub state: u32,
    pub pid: u32,
    pub setup: std::result::Result<Setup, u32>,
    pub delayed: std::result::Result<bool, u32>,
    pub description: std::result::Result<String, u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Service {
    pub name: String,
    pub display_name: Field<String>,
    pub description: Field<String>,
    pub state: Field<&'static str>,
    pub startup: Field<&'static str>,
    pub service_type: String,
    pub service_type_code: u32,
    pub driver: bool,
    pub pid: Option<u32>,
    pub image_path: Field<String>,
    /// The command line had arguments. They are never kept or shown.
    pub arguments_omitted: bool,
    pub account: Field<String>,
    pub dependencies: Field<Vec<String>>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema: &'static str,
    pub evidence: bool,
    pub source: &'static str,
    pub read_started_utc: String,
    pub read_finished_utc: String,
    pub state: &'static str,
    pub count: usize,
    pub running: usize,
    pub drivers: usize,
    /// Services with at least one value that could not be read.
    pub unread: usize,
    pub services: Vec<Service>,
    pub note: &'static str,
}

const STATES: [&str; 7] = [
    "Stopped",
    "Start pending",
    "Stop pending",
    "Running",
    "Continue pending",
    "Pause pending",
    "Paused",
];

/// Name of a `SERVICE_STATUS` state.
pub(crate) fn state(code: u32) -> Option<&'static str> {
    STATES.get((code as usize).wrapping_sub(1)).copied()
}

pub(crate) fn driver(code: u32) -> bool {
    code & 0x0B != 0
}

pub(crate) fn kind(code: u32) -> String {
    let mut out = match code & 0x3F {
        0x01 => "Kernel driver".to_owned(),
        0x02 => "File system driver".to_owned(),
        0x04 => "Adapter".to_owned(),
        0x08 => "Recognizer driver".to_owned(),
        0x10 => "Own process".to_owned(),
        0x20 => "Shared process".to_owned(),
        other => format!("Unknown (0x{other:X})"),
    };
    for (bit, text) in [
        (0x40, "user template"),
        (0x80, "user instance"),
        (0x100, "interactive"),
        (0x200, "packaged"),
    ] {
        // An instance also carries the template bit.
        if code & bit != 0 && !(bit == 0x40 && code & 0x80 != 0) {
            out.push_str(", ");
            out.push_str(text);
        }
    }
    out
}

fn string(value: String) -> Field<String> {
    if value.is_empty() {
        Field::empty("none")
    } else {
        Field::ok(value)
    }
}

fn service(r: Raw) -> Service {
    let driver = driver(r.service_type);
    let startup = match (&r.setup, &r.delayed) {
        (Err(e), _) => Field::failed(*e),
        (Ok(s), late) => match (s.start, late) {
            (0, _) => Field::ok("Boot"),
            (1, _) => Field::ok("System"),
            (2, Ok(false)) => Field::ok("Automatic"),
            (2, Ok(true)) => Field::ok("Automatic (delayed)"),
            // Without the second answer the exact kind of start is unknown.
            (2, Err(e)) => Field::failed(*e),
            (3, _) => Field::ok("Manual"),
            (4, _) => Field::ok("Disabled"),
            _ => Field::empty("failed"),
        },
    };
    let (image_path, arguments_omitted, account, dependencies) = match r.setup {
        Ok(s) => (
            string(s.program),
            s.arguments_cut,
            string(s.account),
            if s.dependencies.is_empty() {
                Field::empty("none")
            } else {
                Field::ok(s.dependencies)
            },
        ),
        Err(e) => (Field::failed(e), false, Field::failed(e), Field::failed(e)),
    };
    Service {
        display_name: string(r.display),
        description: r.description.map_or_else(Field::failed, string),
        state: STATES
            .get((r.state as usize).wrapping_sub(1))
            .map_or_else(|| Field::empty("failed"), |t| Field::ok(*t)),
        startup,
        service_type: kind(r.service_type),
        service_type_code: r.service_type,
        driver,
        pid: (r.pid != 0).then_some(r.pid),
        image_path,
        arguments_omitted,
        account,
        dependencies,
        name: r.name,
    }
}

impl Service {
    fn unread(&self) -> bool {
        [
            self.state.state,
            self.startup.state,
            self.description.state,
            self.image_path.state,
        ]
        .contains(&"failed")
    }
}

pub fn view(raw: Vec<Raw>, started: u64, finished: u64) -> Report {
    let services: Vec<Service> = raw.into_iter().map(service).collect();
    let count = |f: &dyn Fn(&Service) -> bool| services.iter().filter(|s| f(s)).count();
    let unread = count(&Service::unread);
    Report {
        schema: SCHEMA,
        evidence: false,
        source: SOURCE,
        read_started_utc: utc(started),
        read_finished_utc: utc(finished),
        state: if unread == 0 { "ok" } else { "partial" },
        count: services.len(),
        running: count(&|s| s.state.value == Some("Running")),
        drivers: count(&|s| s.driver),
        unread,
        services,
        note: NOTE,
    }
}

#[cfg(windows)]
pub fn services() -> Result<Report> {
    let started = crate::cred::now();
    let raw = difiro_disk_space::live_services::services(crate::run_list::program)
        .map_err(|e| {
            refuse(&format!(
                "the service list could not be read, Win32 error {e}"
            ))
        })?
        .into_iter()
        .map(|s| Raw {
            name: s.name,
            display: s.display,
            service_type: s.service_type,
            state: s.state,
            pid: s.pid,
            setup: s.setup.map(|c| Setup {
                start: c.start,
                program: c.program,
                arguments_cut: c.arguments_cut,
                account: c.account,
                dependencies: c.dependencies,
            }),
            delayed: s.delayed,
            description: s.description,
        })
        .collect();
    Ok(view(raw, started, crate::cred::now()))
}

#[cfg(not(windows))]
pub fn services() -> Result<Report> {
    Err(refuse("available only on Windows"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 134_413_344_000_000_000;

    fn raw(name: &str, service_type: u32, state: u32, start: u32) -> Raw {
        Raw {
            name: name.into(),
            display: format!("{name} display"),
            service_type,
            state,
            pid: if state == 4 { 900 } else { 0 },
            setup: Ok(Setup {
                start,
                program: r"C:\x\svc.exe".into(),
                arguments_cut: true,
                account: "LocalSystem".into(),
                dependencies: vec!["RpcSs".into()],
            }),
            delayed: Ok(false),
            description: Ok("Text".into()),
        }
    }

    #[test]
    fn one_refusal_hides_nothing_else() {
        let mut refused = raw("Guarded", 0x10, 4, 2);
        refused.setup = Err(5);
        refused.delayed = Err(5);
        refused.description = Err(5);
        let r = view(
            vec![raw("A", 0x20, 4, 2), refused, raw("B", 0x01, 1, 0)],
            T,
            T,
        );
        assert_eq!(
            (r.state, r.count, r.running, r.drivers, r.unread),
            ("partial", 3, 2, 1, 1)
        );
        assert_eq!(r.services[1].name, "Guarded");
        assert_eq!(r.services[1].state.value, Some("Running"));
        assert_eq!(r.services[1].startup.error, Some(5));
        assert_eq!(r.services[1].image_path.error, Some(5));
        assert_eq!(r.services[2].pid, None);
        assert_eq!(r.services[2].startup.value, Some("Boot"));
        assert_eq!(view(vec![raw("A", 0x20, 4, 2)], T, T).state, "ok");
    }

    #[test]
    fn startup_and_type_names() {
        let start = |start, late| {
            let mut s = raw("A", 0x10, 1, start);
            s.delayed = late;
            service(s).startup
        };
        assert_eq!(start(2, Ok(true)).value, Some("Automatic (delayed)"));
        assert_eq!(start(2, Err(5)).error, Some(5));
        assert_eq!(start(3, Ok(false)).value, Some("Manual"));
        assert_eq!(start(4, Ok(false)).value, Some("Disabled"));
        assert_eq!(start(9, Ok(false)).state, "failed");
        assert_eq!(kind(0x110), "Own process, interactive");
        assert_eq!(kind(0xE0), "Shared process, user instance");
        assert_eq!(kind(0x60), "Shared process, user template");
        assert_eq!(kind(0x02), "File system driver");
        assert_eq!(kind(0x30), "Unknown (0x30)");
        let mut bare = raw("A", 0x10, 1, 3);
        bare.description = Ok(String::new());
        assert_eq!(service(bare).description.state, "none");
    }
}
