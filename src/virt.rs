//! VIRT-01: local observations and offline projections. Never interpret a field as a path.
use crate::{Error, Result, VERSION, ensure, hash, storage};
use serde::Serialize;
use std::{collections::BTreeMap, path::Path};

mod audit;
mod clients;
mod combined;
pub(crate) mod disk_id;
mod disks;
mod hyperv;
mod lab;
mod network;
pub(crate) mod profile;
mod qemu;
mod sandbox;
mod set;
mod timeline;
mod vhdx;
mod virtualbox;
mod vmware;
mod wsl;
pub use combined::Review;
pub(crate) mod features;
pub(crate) mod process;
pub(crate) mod programs;
pub(crate) mod service;
/// UI-27. Files and events of the running computer.
pub(crate) mod live {
    #[cfg(test)]
    pub(crate) use super::hyperv::vmcx::tests::sample;
    pub(crate) use super::hyperv::vmcx::view as vmcx;
    pub(crate) use super::hyperv::worker::view as runs;
    pub(crate) use super::virtualbox::native::view as virtualbox;
}
const LIMIT: usize = 8192;
const KINDS: [&str; 6] = [
    "feature", "program", "service", "process", "guest", "client",
];

#[derive(Clone, Serialize, Debug)]
struct Source {
    path: String,
    sha256: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    tsv: String,
}

impl Source {
    fn read(path: &str, pin: &str) -> Result<Self> {
        Self::bounded(path, pin, LIMIT)
    }
    fn bounded(path: &str, pin: &str, limit: usize) -> Result<Self> {
        let bytes = storage::read(Path::new(path), limit)?;
        let sha256 = hash(&bytes);
        ensure(
            sha256.eq_ignore_ascii_case(pin),
            "Different VIRT source SHA-256",
        )?;
        let tsv = String::from_utf8(bytes).map_err(|_| Error::Invalid("UTF-8 required".into()))?;
        Ok(Self {
            path: path.into(),
            sha256,
            tsv,
        })
    }
}

#[derive(Serialize, Debug)]
struct Row {
    scope_line: usize,
    source_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_line_end: Option<usize>,
    kind: String,
    signal: String,
    state: String,
}

#[derive(Serialize, Debug)]
pub struct Inventory {
    schema: &'static str,
    version: &'static str,
    pub(crate) state: &'static str,
    account: String,
    scope_version: u32,
    scope: Source,
    inventory: Source,
    rows: Vec<Row>,
    gaps: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    service_observation: Option<service::Observation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    feature_observation: Option<features::Observation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    program_observation: Option<programs::Observation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_observation: Option<process::Observation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_observation: Option<clients::Observation>,
    vm_execution: &'static str,
}

// Closed vocabulary for projected facts. The scope may select observations,
// never reclassify a client as a host, or split a shared component into hosts.
fn allowed(kind: &str, signal: &str) -> bool {
    matches!(
        (kind, signal),
        (
            "feature",
            "wsl" | "hyper-v" | "sandbox" | "shared-virtualization"
        ) | ("program", "workstation" | "player" | "virtualbox" | "qemu")
            | ("service", "hyper-v" | "virtualbox" | "vmware")
            | (
                "process",
                "qemu" | "virtualbox" | "vmware" | "hyper-v" | "wsl" | "sandbox"
            )
            | ("guest", "vmware-tools" | "virtualbox-additions")
            | ("client", "vsphere" | "proxmox" | "hyper-v")
    )
}

fn invalid() -> Error {
    Error::Invalid("Invalid format or scope of the VIRT inventory".into())
}

fn header<'a>(lines: &mut std::str::Lines<'a>, expected: &str) -> Result<&'a str> {
    let (schema, value) = lines
        .next()
        .and_then(|s| s.split_once('\t'))
        .ok_or_else(invalid)?;
    ensure(schema == expected, "Unknown VIRT header")?;
    Ok(value)
}

fn number<T: std::str::FromStr + ToString>(s: &str) -> Result<T> {
    s.parse::<T>()
        .ok()
        .filter(|n| n.to_string() == s)
        .ok_or_else(invalid)
}

#[derive(Debug, Serialize)]
struct Origin {
    pub(super) collector_version: String,
    pub(super) collector_sha256: String,
    pub(super) started_utc: String,
    pub(super) ended_utc: String,
    pub(super) started_filetime: u64,
    pub(super) ended_filetime: u64,
}

fn provenance(
    lines: &mut std::str::Lines<'_>,
    schema: &str,
    scope: &Source,
    min_revision: usize,
) -> Result<(String, Origin)> {
    let account = header(lines, schema)?;
    ensure(
        matches!(account, "elevated" | "not_elevated"),
        "Invalid rights information",
    )?;
    let fields = lines
        .next()
        .ok_or_else(invalid)?
        .split('\t')
        .collect::<Vec<_>>();
    let [version, tool, rules, start, end] = fields[..] else {
        return Err(invalid());
    };
    ensure(
        crate::lab_revision(version)? >= min_revision
            && crate::digest(tool)
            && rules == scope.sha256,
        "Different scope or invalid observation origin",
    )?;
    let started_filetime = number(start)?;
    let ended_filetime = number(end)?;
    ensure(
        started_filetime > 0 && ended_filetime > 0,
        "No observation time",
    )?;
    Ok((
        account.into(),
        Origin {
            collector_version: version.into(),
            collector_sha256: tool.into(),
            started_utc: crate::clock::utc(started_filetime)?,
            ended_utc: crate::clock::utc(ended_filetime)?,
            started_filetime,
            ended_filetime,
        },
    ))
}

// Closed labels only. Never copy a path or the source error text into a
// collection diagnostic. A missing native code is distinct from code zero.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy)]
enum Stage {
    Scope,
    ExeBefore,
    Elevation,
    Read,
    ExeAfter,
    Write,
}

#[cfg(any(windows, test))]
impl Stage {
    fn check<T>(self, result: Result<T>) -> Result<T> {
        result.map_err(|error| match error {
            Error::Io(e) => {
                let code = e
                    .raw_os_error()
                    .map_or_else(|| "none".into(), |n| n.to_string());
                Error::Io(std::io::Error::new(
                    e.kind(),
                    format!("VIRT stage={self:?} os={code}"),
                ))
            }
            other => other,
        })
    }
}

#[cfg(windows)]
fn capture(
    path: &str,
    scope: Source,
    schema: &str,
    read: impl FnOnce() -> Result<String>,
) -> Result<Inventory> {
    let (source, tool) = observe(path, &scope, schema, LIMIT, read)?;
    let report = project(source, scope)?;
    write_observation(&report.inventory, &tool)?;
    Ok(report)
}

#[cfg(windows)]
fn observe(
    path: &str,
    scope: &Source,
    schema: &str,
    limit: usize,
    read: impl FnOnce() -> Result<String>,
) -> Result<(Source, String)> {
    use difiro_disk_space::precise_filetime;
    let tool = Stage::ExeBefore.check(storage::program_hash_raw())?;
    let start = u64::from_le_bytes(precise_filetime());
    let account = if Stage::Elevation.check(difiro_disk_space::elevated().map_err(Error::from))? {
        "elevated"
    } else {
        "not_elevated"
    };
    let body = Stage::Read.check(read())?;
    let end = u64::from_le_bytes(precise_filetime());
    let tsv = format!(
        "{schema}\t{account}\n{VERSION}\t{tool}\t{}\t{start}\t{end}\n{body}",
        scope.sha256
    );
    ensure(tsv.len() <= limit, "VIRT inventory too large")?;
    let source = Source {
        path: path.into(),
        sha256: hash(tsv.as_bytes()),
        tsv,
    };
    Ok((source, tool))
}

#[cfg(windows)]
fn write_observation(source: &Source, tool: &str) -> Result<()> {
    ensure(
        Stage::ExeAfter.check(storage::program_hash_raw())? == tool,
        "Program changed during the read",
    )?;
    Stage::Write.check(storage::write_new(
        Path::new(&source.path),
        source.tsv.as_bytes(),
    ))
}

fn parse_scope(scope: &Source) -> Result<(u32, Vec<Row>)> {
    let mut rules = scope.tsv.lines();
    let revision = header(&mut rules, "difiro.virt-scope/1")?;
    let scope_version: u32 = revision.parse().map_err(|_| invalid())?;
    ensure(
        scope_version != 0 && scope_version.to_string() == revision,
        "Invalid scope version",
    )?;
    let mut keys = std::collections::BTreeSet::new();
    let mut rows = Vec::new();
    for (i, line) in rules.enumerate() {
        let (kind, signal) = line.split_once('\t').ok_or_else(invalid)?;
        ensure(
            allowed(kind, signal) && keys.insert(line),
            "Unknown or repeated scope field",
        )?;
        rows.push(Row {
            scope_line: i + 2,
            source_line: None,
            source_line_end: None,
            kind: kind.into(),
            signal: signal.into(),
            state: "unreported".into(),
        });
    }
    ensure(
        KINDS
            .iter()
            .all(|kind| rows.iter().any(|r| r.kind == *kind)),
        "All inventory categories are required",
    )?;
    Ok((scope_version, rows))
}

fn synthetic(inventory: &Source, rows: &mut [Row]) -> Result<String> {
    let index: BTreeMap<_, _> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| (format!("{}\t{}", r.kind, r.signal), i))
        .collect();
    let mut lines = inventory.tsv.lines();
    let account = header(&mut lines, "difiro.virt-synthetic/1")?.to_owned();
    ensure(
        matches!(account.as_str(), "standard" | "admin"),
        "Unknown account class",
    )?;
    for (i, line) in lines.enumerate() {
        let (key, state) = line.rsplit_once('\t').ok_or_else(invalid)?;
        let row = &mut rows[*index.get(key).ok_or_else(invalid)?];
        ensure(row.source_line.is_none(), "Repeated VIRT observation")?;
        ensure(
            matches!(state, "present" | "absent" | "denied" | "partial"),
            "Unknown observation state",
        )?;
        row.source_line = Some(i + 2);
        row.state = state.into();
    }
    Ok(account)
}

fn is_gap(state: &str) -> bool {
    !matches!(
        state,
        "present"
            | "absent"
            | "enabled"
            | "disabled"
            | "removed"
            | "not_listed"
            | "image_match"
            | "no_image_match"
            | "name_match"
            | "no_name_match"
            | "enable_pending"
            | "disable_pending"
    )
}

fn project(inventory: Source, scope: Source) -> Result<Inventory> {
    let (scope_version, mut rows) = parse_scope(&scope)?;
    let mut service_observation = None;
    let mut feature_observation = None;
    let mut program_observation = None;
    let mut process_observation = None;
    let account = if inventory.tsv.starts_with(service::HEADER) {
        let (account, obs) = service::decode(&inventory.tsv, &scope, &mut rows)?;
        service_observation = Some(obs);
        account
    } else if inventory.tsv.starts_with(features::HEADER) {
        let (account, obs) = features::decode(&inventory.tsv, &scope, &mut rows)?;
        feature_observation = Some(obs);
        account
    } else if inventory.tsv.starts_with(programs::HEADER)
        || inventory.tsv.starts_with(programs::LEGACY)
    {
        let (account, obs) = programs::decode(&inventory.tsv, &scope, &mut rows)?;
        program_observation = Some(obs);
        account
    } else if inventory.tsv.starts_with(process::HEADER) {
        let (account, obs) = process::decode(&inventory.tsv, &scope, &mut rows)?;
        process_observation = Some(obs);
        account
    } else {
        synthetic(&inventory, &mut rows)?
    };
    let gaps = rows.iter().filter(|r| is_gap(&r.state)).count();
    Ok(Inventory {
        schema: "difiro.virt-inventory/1",
        version: VERSION,
        state: if gaps == 0 { "ok" } else { "incomplete" },
        account,
        scope_version,
        scope,
        inventory,
        rows,
        gaps,
        service_observation,
        feature_observation,
        program_observation,
        process_observation,
        client_observation: None,
        vm_execution: "not_established",
    })
}

#[cfg(test)]
pub(crate) fn inspect(input: &str, pin: &str, scope: &str, scope_pin: &str) -> Result<Inventory> {
    inspect_scoped(input, pin, Source::read(scope, scope_pin)?)
}
fn inspect_scoped(input: &str, pin: &str, scope: Source) -> Result<Inventory> {
    if scope.tsv.starts_with(clients::HEADER) {
        return clients::inspect(input, pin, scope);
    }
    project(Source::read(input, pin)?, scope)
}

impl Row {
    fn summary(&self) -> String {
        let category = match self.kind.as_str() {
            "feature" => "System feature",
            "program" => "Program",
            "service" => "Service",
            "process" => "Process",
            "guest" => "Guest additions",
            _ => "Remote client",
        };
        let state = match self.state.as_str() {
            "present" => "trace present",
            "absent" => "no trace",
            "denied" => "access denied",
            "partial" => "incomplete read",
            "enabled" => "enabled",
            "disabled" => "disabled",
            "removed" => "disabled, files removed",
            "enable_pending" => "enable pending restart",
            "disable_pending" => "disable pending restart",
            "not_listed" => "not in the DISM list",
            "image_match" => "matching process name in both snapshots",
            "no_image_match" => "neither examined name in the snapshots",
            "interrupted" => "read interrupted",
            "changed" => "different counts between snapshots",
            "other_prefix" => "also or only other names starting with qemu-",
            "name_match" => "matching name in the registry",
            "no_name_match" => "no matching name in the examined views",
            "ambiguous" => "ambiguous name or multiple entries",
            "unavailable" => "tool unavailable",
            "error" => "read error",
            _ => "no entry",
        };
        format!("{category} · {} · {state}", self.signal)
    }
}

impl Inventory {
    pub fn summary(&self) -> String {
        if let Some(obs) = &self.client_observation {
            return obs.summary(self);
        }
        let title = if let Some(obs) = &self.service_observation {
            let privilege = if self.account == "elevated" {
                "elevated process"
            } else {
                "process not elevated"
            };
            let clock = if obs.origin.started_filetime > obs.origin.ended_filetime {
                " · clock moved back"
            } else {
                ""
            };
            let code = obs
                .service_code
                .map(|v| v.to_string())
                .unwrap_or_else(|| "no attempt".into());
            format!(
                "Windows · {privilege} · SCM {} · vmms {code}{clock}\nUTC from {} to {}\nService registration only, its operation not assessed",
                obs.manager_code, obs.origin.started_utc, obs.origin.ended_utc
            )
        } else if let Some(obs) = &self.feature_observation {
            obs.title(&self.account)
        } else if let Some(obs) = &self.program_observation {
            obs.title(&self.account)
        } else if let Some(obs) = &self.process_observation {
            obs.title(&self.account)
        } else {
            format!("Synthetic inventory · account {}", self.account)
        };
        let mut lines = vec![
            format!(
                "{title} · scope v{} · gaps {} of {}",
                self.scope_version,
                self.gaps,
                self.rows.len()
            ),
            "The trace does not confirm that a machine ran. A shared component does not identify the platform."
                .into(),
        ];
        for row in &self.rows {
            lines.push(row.summary());
        }
        lines.push(format!(
            "Inventory SHA-256 · {}\nScope SHA-256 · {}",
            self.inventory.sha256, self.scope.sha256
        ));
        lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SCOPE: &str = include_str!("../rules/virt/scope.tsv");
    const HEADER: &str = "difiro.virt-synthetic/1\tstandard\n";
    fn source(s: &str) -> Source {
        Source {
            path: "test.tsv".into(),
            sha256: hash(s.as_bytes()),
            tsv: s.into(),
        }
    }
    #[test]
    fn observation_io_diagnostics() {
        use std::io;
        for stage in [
            Stage::Scope,
            Stage::ExeBefore,
            Stage::Elevation,
            Stage::Read,
            Stage::ExeAfter,
            Stage::Write,
        ] {
            for (cause, expected) in [
                (io::Error::from_raw_os_error(5), "5"),
                (io::Error::from_raw_os_error(32), "32"),
                (
                    io::Error::other(r"C:\LAB_PRIVATE\input.tsv LAB_CONTENT"),
                    "none",
                ),
            ] {
                let kind = cause.kind();
                let Err(Error::Io(e)) = stage.check::<()>(Err(cause.into())) else {
                    panic!()
                };
                assert_eq!(e.kind(), kind);
                assert_eq!(e.to_string(), format!("VIRT stage={stage:?} os={expected}"));
            }
            assert_eq!(stage.check(Ok(7)).unwrap(), 7);
            assert!(matches!(
                stage.check::<()>(Err(invalid())),
                Err(Error::Invalid(_))
            ));
        }
    }

    #[test]
    fn coverage_and_provenance() {
        let mut tsv = HEADER.to_owned();
        for key in SCOPE.lines().skip(1).collect::<Vec<_>>().into_iter().rev() {
            tsv.push_str(&format!("{key}\tabsent\r\n"));
        }
        let r = project(source(&tsv), source(SCOPE)).unwrap();
        assert_eq!((r.rows.len(), r.gaps, r.state), (14, 0, "ok"));
        assert_eq!(r.rows[0].source_line, Some(15));
        assert_eq!(r.inventory.tsv, tsv);
        let empty = project(source(HEADER), source(SCOPE)).unwrap();
        assert_eq!((empty.gaps, empty.state), (14, "incomplete"));
        let tsv = format!(
            "{HEADER}guest\tvmware-tools\tdenied\nclient\tproxmox\tpartial\nfeature\tshared-virtualization\tpresent\n"
        );
        let r = project(source(&tsv), source(SCOPE)).unwrap();
        assert_eq!(r.gaps, 13);
        assert_eq!(r.rows.iter().filter(|r| r.state == "present").count(), 1);
        assert_eq!(r.vm_execution, "not_established");
        for msg in ["access denied", "incomplete read", "no entry"] {
            assert!(r.summary().contains(msg));
        }
    }
    #[test]
    fn closed_projection() {
        for bad in [
            "guest\tqemu\tpresent",
            "client\tproxmox\tunknown",
            "process\tqemu\tpresent\tLAB_SECRET",
            "feature\twsl\tabsent\nfeature\twsl\tpresent",
            "program\tqemu\tpresent\n\n",
            "service\tvmware\tpresent",
        ] {
            let err = project(source(&format!("{HEADER}{bad}")), source(SCOPE)).unwrap_err();
            assert!(!err.to_string().contains("LAB_SECRET"));
        }
        for bad in [
            SCOPE.replace("process\tqemu\n", ""),
            SCOPE.replace("client\tproxmox", "program\tproxmox"),
            SCOPE.replace("\t1\n", "\t0\n"),
            format!("{SCOPE}feature\twsl\n"),
        ] {
            assert!(project(source(HEADER), source(&bad)).is_err());
        }
    }

    #[test]
    fn service_visibility_and_scope() {
        let tool = hash(b"lab");
        let pin = hash(SCOPE.as_bytes());
        let build = |codes: &str| {
            format!(
                "{}\tnot_elevated\n{VERSION}\t{tool}\t{pin}\t11\t12\nservice\thyper-v\tvmms\t{codes}\n",
                service::HEADER
            )
        };
        for (pair, state, gaps) in [
            ("0\t0", "present", 13),
            ("0\t1060", "absent", 13),
            ("0\t5", "denied", 14),
            ("5\t-", "denied", 14),
            ("1060\t-", "partial", 14),
            ("0\t1722", "partial", 14),
        ] {
            let r = project(source(&build(pair)), source(SCOPE)).unwrap();
            assert_eq!(r.gaps, gaps);
            assert_eq!(r.state, "incomplete");
            assert_eq!(
                r.rows.iter().filter(|v| v.state == "unreported").count(),
                13
            );
            let row = &r.rows[8];
            assert_eq!((row.source_line, row.state.as_str()), (Some(3), state));
            assert!(r.summary().contains("not elevated"));
        }
        let good = build("0\t0");
        for bad in [
            build("0\t-"),
            build("5\t1060"),
            build("0\t05"),
            build("0\t0\tLAB_SECRET"),
            good.replace(&pin, &tool),
            good.replace("vmms", "other"),
            good.replace("not_elevated", "admin"),
            good.replace(&tool, "bad"),
            good.replace(VERSION, "0.1.0-lab.316"),
            good.replace("11\t12", "0\t12"),
            good.replace("11\t12", "11\t18446744073709551615"),
            format!("{good}feature\twsl\tpresent\n"),
        ] {
            assert!(project(source(&bad), source(SCOPE)).is_err());
        }
        let reverse = good.replace("11\t12", "12\t11");
        assert!(
            project(source(&reverse), source(SCOPE))
                .unwrap()
                .summary()
                .contains("clock moved back")
        );
        let excluded = SCOPE.replace("service\thyper-v", "service\tvmware");
        assert!(
            project(
                source(&good.replace(&pin, &hash(excluded.as_bytes()))),
                source(&excluded)
            )
            .is_err()
        );
    }

    #[test]
    fn report_binds_sources() {
        use crate::{
            evtx::sample::{dir, write},
            interface::virt_inventory,
        };
        let root = dir("virt-report");
        let sample = format!("{HEADER}process\tqemu\tpresent\r\n");
        let file = write(&root, "inventory.tsv", sample.as_bytes());
        let scope = write(&root, "scope.tsv", SCOPE.as_bytes());
        let page = root.0.join("report.html");
        let mut args = vec![
            "virt-inventory".into(),
            file.display().to_string(),
            hash(sample.as_bytes()),
            scope.display().to_string(),
            hash(SCOPE.as_bytes()),
            "--html".into(),
            page.display().to_string(),
        ];
        let reply = virt_inventory(&args);
        assert_eq!(reply.code, 6);
        assert_eq!(
            reply.report_manifest_sha256.unwrap(),
            hash(&serde_json::to_vec(reply.result.as_ref().unwrap()).unwrap())
        );
        assert_eq!(virt_inventory(&args).status, "report_error");
        args[5] = "--check".into();
        args.push(reply.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        for slot in [2, 4] {
            let saved = std::mem::replace(&mut args[slot], "0".repeat(64));
            assert_eq!(virt_inventory(&args).status, "rejected");
            args[slot] = saved;
        }
        let changed = SCOPE.replacen("\t1\n", "\t2\n", 1);
        std::fs::write(&scope, &changed).unwrap();
        args[4] = hash(changed.as_bytes());
        assert_eq!(virt_inventory(&args).status, "report_error");
        std::fs::write(&scope, SCOPE).unwrap();
        args[4] = hash(SCOPE.as_bytes());
        std::fs::write(&page, "changed").unwrap();
        assert_eq!(virt_inventory(&args).status, "report_error");
        for bad in [
            vec![b'x'; LIMIT + 1],
            vec![0xff],
            format!("{HEADER}process\tqemu\tpresent\tLAB_SECRET").into_bytes(),
        ] {
            std::fs::write(&file, &bad).unwrap();
            args[2] = hash(&bad);
            let r = virt_inventory(&args);
            assert_eq!(r.status, "rejected");
            assert!(!serde_json::to_string(&r).unwrap().contains("LAB_SECRET"));
        }
    }
}
