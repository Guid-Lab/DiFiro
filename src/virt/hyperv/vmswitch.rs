//! VIRT-09. Copies of the System channel beside native machine files.
//! Event layout: measured on Windows 11 with private and internal switches.
//! A configured adapter, a recorded connection and traffic are three states;
//! the channel holds no traffic, no translation (NAT) session and no folder.
//! Only the exact pair of machine and adapter identifiers makes a link: names,
//! hardware addresses, ports and a common switch never do.
use super::*;
use crate::evtx::binxml::{Element, Node};
use std::collections::BTreeMap;

pub(in crate::virt) const SCOPE: &str = "difiro.virt-vmswitch-scope/1";
const LOG: log::Channel = log::Channel {
    name: "System",
    provider: "Microsoft-Windows-Hyper-V-VmSwitch",
    guid: "{67dc0d66-3695-47c0-9642-33f76f7bd7ad}",
};
const NAMES: [&str; 4] = ["connected", "disconnected", "started", "stopped"];
const NIC: [&str; 4] = ["NicNameLen", "NicName", "NicFNameLen", "NicFName"];

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    /// What the channel and the machine files cannot show.
    traffic: &'static str,
    nat: &'static str,
    folders: &'static str,
    hardware_addresses: &'static str,
    scope: Source,
    scope_version: u32,
    configs: Vec<Config>,
    inputs: Vec<Input>,
    rows: Vec<Row>,
    links: Vec<Link>,
    /// Rows of a machine adapter that no given configuration names.
    rows_without_config: Vec<usize>,
    /// Rows with one identifier only: ports of the host itself.
    host_rows: Vec<usize>,
    shared_switches: Vec<Shared>,
}

#[derive(Debug, Serialize)]
struct Config {
    path: String,
    sha256: String,
    kind: &'static str,
    id: String,
    name: String,
    adapters: Vec<vmcx::Adapter>,
    /// Ethernet devices of a type that was not measured. Never matched.
    other_ethernet: usize,
}

#[derive(Debug, Serialize)]
struct Input {
    path: String,
    sha256: String,
    header_dirty: bool,
    records: usize,
    first_record_id: Option<u64>,
    last_record_id: Option<u64>,
    renumbered: usize,
    skipped: BTreeMap<&'static str, usize>,
    other_switch_events: BTreeMap<u16, usize>,
}

#[derive(Debug, Serialize)]
struct Row {
    input: usize,
    offset: u64,
    header_record_id: u64,
    record_id: u64,
    time_utc: String,
    computer_sha256: String,
    #[serde(flatten)]
    event: Event,
    rotation: &'static str,
}

#[derive(Debug, PartialEq, Serialize)]
struct Event {
    event_id: u16,
    action: &'static str,
    /// Absent for a port of the host.
    vm_id: Option<String>,
    adapter_id: String,
    port_id: Option<String>,
    switch_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct Link {
    config: usize,
    vm_id: String,
    adapter_id: String,
    configured_switch: Option<String>,
    state: &'static str,
    rows: Vec<usize>,
}

/// One switch used or configured by several machine adapters. It says nothing
/// about which of them sent anything.
#[derive(Debug, Serialize)]
struct Shared {
    switch_id: String,
    adapters: Vec<String>,
    use_attribution: &'static str,
}

type Fields<'a> = Vec<(&'a str, Option<&'a str>)>;

/// Every field once, in the measured order; a repeated or an added field is
/// a layout that nobody measured.
fn fields<'a>(root: &'a Element, names: &[&str]) -> Option<Fields<'a>> {
    let data = log::unique(root, "EventData").filter(|e| e.attributes.is_empty())?;
    let found = data
        .children
        .iter()
        .map(|n| match n {
            Node::Element(e) if e.name == "Data" && e.attributes.len() == 1 => {
                let value = match e.children.as_slice() {
                    [] => None,
                    [Node::Text(t)] if t.is_empty() => None,
                    _ => Some(log::content(e)?),
                };
                Some((e.attribute("Name")?, value))
            }
            _ => None,
        })
        .collect::<Option<Fields>>()?;
    found
        .iter()
        .map(|f| f.0)
        .eq(names.iter().copied())
        .then_some(found)
}

fn guid(v: &str) -> std::result::Result<String, log::Skip> {
    if !profile::guid(v) {
        return Err(("identifier_invalid", None));
    }
    Ok(v.to_ascii_uppercase())
}

fn classify(
    root: &Element,
    written: Option<&str>,
    selected: &BTreeSet<&str>,
) -> std::result::Result<(log::Stamp, Event), log::Skip> {
    let header = LOG.header(root)?;
    let event_id = header.event;
    let port = ["PortNameLen", "PortName"];
    let names = match event_id {
        232 => [
            &NIC[..],
            &port,
            &["PortFNameLen", "PortFName", "SwitchNameLen", "SwitchName"],
            &["SwitchFNameLen", "SwitchFName"],
        ]
        .concat(),
        233 => [&NIC[..], &["Operation", "NicInstanceId"]].concat(),
        234 => [&NIC[..2], &port].concat(),
        _ => return Err(("other_event", Some(event_id))),
    };
    let stamp = header.stamp(written)?;
    let found = fields(root, &names).ok_or(log::GAP)?;
    let field = |name: &str| found.iter().find(|f| f.0 == name).and_then(|f| f.1);
    // The written length must agree with every identifier that is used.
    let id = |name: &str| match field(name) {
        None => Ok(None),
        Some(v) if field(&format!("{name}Len")) == Some(v.len().to_string().as_str()) => {
            Ok(Some(v))
        }
        Some(_) => Err(log::GAP),
    };
    let nic = id("NicName")?.ok_or(log::GAP)?;
    let (vm_id, adapter_id) = match nic.split_once("--") {
        Some((vm, adapter)) => (Some(guid(vm)?), guid(adapter)?),
        None => (None, guid(nic)?),
    };
    let action = match (event_id, field("Operation")) {
        (232, _) => "connected",
        (234, _) => "disconnected",
        (_, Some("7")) => "started",
        (_, Some("8")) => "stopped",
        _ => return Err(("other_operation", None)),
    };
    let port_id = id("PortName")?.map(guid).transpose()?;
    let switch_id = id("SwitchName")?.map(guid).transpose()?;
    if event_id == 232 && (port_id.is_none() || switch_id.is_none()) {
        return Err(log::GAP);
    }
    if !selected.contains(action) {
        return Err(("outside_scope", None));
    }
    Ok((
        stamp,
        Event {
            event_id,
            action,
            vm_id,
            adapter_id,
            port_id,
            switch_id,
        },
    ))
}

fn link(
    rows: &[Row],
    index: usize,
    c: &Config,
    a: &vmcx::Adapter,
    selected: &BTreeSet<&str>,
) -> Link {
    let own = (0..rows.len())
        .filter(|&i| {
            let e = &rows[i].event;
            e.vm_id.as_deref() == Some(c.id.as_str()) && e.adapter_id == a.adapter_id
        })
        .collect::<Vec<_>>();
    let mut switches = own
        .iter()
        .filter(|&&i| rows[i].event.action == "connected")
        .map(|&i| rows[i].event.switch_id.as_deref())
        .peekable();
    let state = if c.kind != "vm" {
        // The file of a checkpoint does not name its machine.
        "checkpoint_without_machine_id"
    } else if own.iter().any(|&i| rows[i].rotation == "record_conflict") {
        "record_conflict"
    } else if !selected.contains("connected") {
        "connections_outside_scope"
    } else if switches.peek().is_none() {
        match own.is_empty() {
            true => "configured_only",
            false => "only_operation_recorded",
        }
    } else if switches.any(|s| s.is_some() && s == a.switch_id.as_deref()) {
        "connection_recorded"
    } else {
        "connection_to_other_switch_recorded"
    };
    Link {
        config: index + 1,
        vm_id: match c.kind {
            "vm" => c.id.clone(),
            _ => String::new(),
        },
        adapter_id: a.adapter_id.clone(),
        configured_switch: a.switch_id.clone(),
        state,
        rows: own.into_iter().map(|i| i + 1).collect(),
    }
}

fn shared(configs: &[Config], rows: &[Row]) -> Vec<Shared> {
    let mut users = BTreeMap::<&str, BTreeSet<String>>::new();
    for c in configs.iter().filter(|c| c.kind == "vm") {
        for a in &c.adapters {
            if let Some(s) = &a.switch_id {
                let user = format!("{}--{}", c.id, a.adapter_id);
                users.entry(s).or_default().insert(user);
            }
        }
    }
    for e in rows.iter().map(|r| &r.event) {
        if let (Some(vm), Some(s)) = (&e.vm_id, &e.switch_id) {
            let user = format!("{vm}--{}", e.adapter_id);
            users.entry(s).or_default().insert(user);
        }
    }
    users
        .into_iter()
        .filter(|(_, u)| u.len() > 1)
        .map(|(switch_id, u)| Shared {
            switch_id: switch_id.to_owned(),
            adapters: u.into_iter().collect(),
            use_attribution: "not_possible",
        })
        .collect()
}

pub(in crate::virt) fn read(files: &[(&str, &str)], scope: Source) -> Result<Report> {
    let (scope_version, selected) = lab::scope(&scope, SCOPE, &NAMES)?;
    let (logs, machines) = log::split(files)?;
    let mut configs = Vec::<Config>::new();
    for (path, pin) in machines {
        let bytes = storage::read(Path::new(path), vmcx::LIMIT)?;
        let sha256 = hash(&bytes);
        ensure(
            sha256.eq_ignore_ascii_case(pin),
            "VMCX: different copy SHA-256",
        )?;
        let file = vmcx::open(&bytes)?;
        let (kind, id, name) = file.identity()?;
        let (adapters, other_ethernet) = file.adapters()?;
        ensure(
            configs.iter().all(|c| c.id != id),
            "VMCX: two copies of the same object",
        )?;
        configs.push(Config {
            path: path.to_owned(),
            sha256,
            kind,
            id,
            name,
            adapters,
            other_ethernet,
        });
    }
    configs.sort_by(|a, b| (a.kind != "vm", &a.id).cmp(&(b.kind != "vm", &b.id)));
    let mut inputs = Vec::<Input>::new();
    let mut rows = Vec::<Row>::new();
    for (index, file) in logs.into_iter().enumerate() {
        let copy = log::copy(
            file,
            rows.len(),
            |root, written| classify(root, written, &selected),
            |offset, header_record_id, (stamp, event)| {
                rows.push(Row {
                    input: index + 1,
                    offset,
                    header_record_id,
                    record_id: stamp.record_id,
                    time_utc: stamp.time_utc,
                    computer_sha256: stamp.computer_sha256,
                    event,
                    rotation: "single",
                });
            },
        )?;
        ensure(
            inputs.iter().all(|i| i.sha256 != copy.sha256),
            "The same EVTX copy given twice",
        )?;
        inputs.push(Input {
            path: copy.path,
            sha256: copy.sha256,
            header_dirty: copy.header_dirty,
            records: copy.records,
            first_record_id: copy.ids.first().copied(),
            last_record_id: copy.ids.last().copied(),
            renumbered: copy.renumbered,
            skipped: copy.skipped,
            other_switch_events: copy.other,
        });
    }
    let states = log::rotation(
        rows.iter()
            .map(|r| (r.computer_sha256.clone(), r.record_id)),
        |a, b| rows[a].time_utc == rows[b].time_utc && rows[a].event == rows[b].event,
    );
    for (row, state) in rows.iter_mut().zip(states) {
        row.rotation = state;
    }
    let links = configs
        .iter()
        .enumerate()
        .flat_map(|(i, c)| c.adapters.iter().map(move |a| (i, c, a)))
        .map(|(i, c, a)| link(&rows, i, c, a, &selected))
        .collect::<Vec<_>>();
    let pick = |f: &dyn Fn(usize, &Row) -> bool| {
        (1..)
            .zip(&rows)
            .filter(|(i, r)| f(*i, r))
            .map(|(i, _)| i)
            .collect::<Vec<_>>()
    };
    let known = |i: usize| links.iter().any(|l| l.rows.contains(&i));
    Ok(Report {
        schema: "difiro.virt-vmswitch/1",
        version: VERSION,
        state: "incomplete",
        traffic: "not_established",
        nat: "not_in_sources",
        folders: "not_in_sources",
        hardware_addresses: "not_read",
        rows_without_config: pick(&|i, r| r.event.vm_id.is_some() && !known(i)),
        host_rows: pick(&|_, r| r.event.vm_id.is_none()),
        shared_switches: shared(&configs, &rows),
        scope,
        scope_version,
        configs,
        inputs,
        rows,
        links,
    })
}

fn or_none(v: Option<&str>) -> &str {
    v.unwrap_or("none")
}

fn list(rows: &[usize]) -> String {
    if rows.is_empty() {
        return "none".into();
    }
    let all = rows.iter().map(usize::to_string).collect::<Vec<_>>();
    all.join(", ")
}

fn describe(state: &str) -> &'static str {
    match state {
        "connection_recorded" => "Recorded adapter connection to the configured switch",
        "connection_to_other_switch_recorded" => {
            "Recorded connection only to a switch other than the one in the file"
        }
        "only_operation_recorded" => "Recorded adapter start or stop, no connection",
        "configured_only" => "Adapter only in the configuration, no use recorded in these copies",
        "record_conflict" => "Conflicting record copies, not assessed",
        "connections_outside_scope" => "Connections out of scope",
        _ => "Adapter from a checkpoint file, the file does not identify the machine",
    }
}

impl Report {
    pub(in crate::virt) fn summary(&self) -> String {
        let mut s = String::from(
            "Hyper-V · adapters from VMCX files next to switch events from the System log.\nAn adapter connection does not confirm traffic. NAT and shared folders: not in these sources.\nAdapter addresses are not read and are not used for linking.\n",
        );
        for (i, f) in self.inputs.iter().enumerate() {
            s.push_str(&format!(
                "Log copy {} | records {} | numbers {}–{} | header {}\n",
                i + 1,
                f.records,
                f.first_record_id.unwrap_or(0),
                f.last_record_id.unwrap_or(0),
                match f.header_dirty {
                    true => "marked as open",
                    false => "closed",
                }
            ));
            for (reason, n) in &f.skipped {
                s.push_str(&format!("  skipped {reason}: {n}\n"));
            }
            for (event, n) in &f.other_switch_events {
                s.push_str(&format!("  other switch event {event}: {n}\n"));
            }
        }
        for (i, c) in self.configs.iter().enumerate() {
            s.push_str(&format!(
                "File {} | {} {} | {} | adapters {}{}\n",
                i + 1,
                match c.kind {
                    "vm" => "machine",
                    _ => "checkpoint",
                },
                c.id,
                c.name,
                c.adapters.len(),
                match c.other_ethernet {
                    0 => String::new(),
                    n => format!(" | adapters of an unmeasured type: {n}"),
                }
            ));
        }
        for l in &self.links {
            s.push_str(&format!(
                "{} | file {} | adapter {} | switch from file {} | events {}\n",
                describe(l.state),
                l.config,
                l.adapter_id,
                or_none(l.configured_switch.as_deref()),
                list(&l.rows)
            ));
        }
        for (i, r) in self.rows.iter().enumerate() {
            let e = &r.event;
            s.push_str(&format!(
                "{} | copy {} | record {} | {} | {} {} | machine {} | adapter {} | port {} | switch {} | {}\n",
                i + 1,
                r.input,
                r.record_id,
                r.time_utc,
                e.event_id,
                e.action,
                e.vm_id.as_deref().unwrap_or("host"),
                e.adapter_id,
                or_none(e.port_id.as_deref()),
                or_none(e.switch_id.as_deref()),
                r.rotation
            ));
        }
        s.push_str(&format!(
            "Adapter events without a machine file: {}\n",
            list(&self.rows_without_config)
        ));
        for x in &self.shared_switches {
            s.push_str(&format!(
                "Shared switch {} | adapters {} | does not show which adapter used it\n",
                x.switch_id,
                x.adapters.join(", ")
            ));
        }
        s
    }
}

#[cfg(test)]
pub(in crate::virt) mod tests;
