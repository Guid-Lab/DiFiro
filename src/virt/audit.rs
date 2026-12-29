//! VIRT-08/09/10. A process creation record is not a guest start.
//! Microsoft Learn, Audit Process Creation 4688 v2. No event text in output.
mod filter;
mod share;
pub(super) const FILTER: &str = "difiro.virt-filter-scope/1";
const GAP: &str = "metadata_invalid";
#[derive(Clone, Copy)]
enum Kind {
    Process,
    Share,
    Filter,
}

use super::*;
pub(super) const SHARE: &str = "difiro.virt-share-scope/1";
use crate::evtx::{
    self,
    binxml::{Element, Node},
    system::SystemFields,
};
use std::collections::BTreeSet;

pub(super) const SCOPE: &str = "difiro.virt-audit-scope/1";
const GUID: &str = "{54849625-5478-4994-a5ba-3e3b0328c30d}";
const LAUNCHER: &str = r"C:\Windows\System32\WindowsSandbox.exe";
const WORKER: &str = r"C:\Windows\System32\vmwp.exe";
const NS: &str = "http://schemas.microsoft.com/win/2004/08/events/event";

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    transfer: Option<&'static str>,
    scope_version: u32,
    scope: Source,
    input_path: String,
    input_sha256: String,
    rows: Vec<Row>,
}

#[derive(Debug, Serialize)]
struct Row {
    offset: u64,
    record_id: String,
    status: &'static str,
    observation: Option<Observation>,
}

#[derive(Debug, Serialize)]
struct Observation {
    event_record_id: String,
    computer_sha256: String,
    time_utc: String,
    #[serde(flatten)]
    detail: Detail,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Detail {
    Process {
        new_process_id: u32,
    },
    Filter {
        event_id: u16,
        event_version: u8,
        protocol: u8,
    },
    Access {
        event_id: u16,
        event_version: u8,
        access_mask: u32,
        outcome: &'static str,
    },
}

fn unique<'a>(e: &'a Element, name: &str) -> Option<&'a Element> {
    let mut found = e.children.iter().filter_map(|n| match n {
        Node::Element(c) if c.name == name => Some(c),
        _ => None,
    });
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

fn scalar(e: &Element) -> Option<&str> {
    match e.children.as_slice() {
        [Node::Text(t)] if !t.is_empty() && t.trim() == t && !t.chars().any(char::is_control) => {
            Some(t)
        }
        _ => None,
    }
}

fn fields(data: &Element) -> Option<(u32, &str)> {
    let mut pid = None;
    let mut image = None;
    let mut seen = BTreeSet::new();
    for n in &data.children {
        let Node::Element(e) = n else { return None };
        let [(attr, name)] = e.attributes.as_slice() else {
            return None;
        };
        if e.name != "Data" || attr != "Name" || name.is_empty() || !seen.insert(name) {
            return None;
        }
        match name.as_str() {
            "NewProcessName" => image = Some(scalar(e)?),
            "NewProcessId" => {
                let hex = scalar(e)?.strip_prefix("0x")?;
                if hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                pid = u32::from_str_radix(hex, 16).ok().filter(|v| *v != 0);
            }
            _ => {}
        }
    }
    Some((pid?, image?))
}

fn hex(s: &str) -> Option<u64> {
    let digits = s.strip_prefix("0x")?;
    if digits.len() > 16 || !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

// StandardEventKeywords.AuditSuccess and AuditFailure. Other bits do not
// describe the audit result. A failure is not a valid 4663 observation.
fn outcome(system: &Element, event: u16) -> std::result::Result<&'static str, &'static str> {
    let mut keys = system.children.iter().filter_map(|n| match n {
        Node::Element(e) if e.name == "Keywords" => Some(e),
        _ => None,
    });
    let Some(key) = keys.next() else {
        return Ok("unknown");
    };
    if keys.next().is_some() || !key.attributes.is_empty() {
        return Err(GAP);
    }
    let bits = scalar(key).and_then(hex).ok_or(GAP)?;
    match (bits >> 52) & 3 {
        0 => Ok("unknown"),
        1 if event != 4663 => Ok("denied"),
        2 => Ok("success"),
        _ => Err("outcome_conflict"),
    }
}

fn named(
    data: &Element,
) -> std::result::Result<std::collections::BTreeMap<&str, &Element>, &'static str> {
    if !data.attributes.is_empty() {
        return Err(GAP);
    }
    let mut fields = std::collections::BTreeMap::new();
    for node in &data.children {
        let Node::Element(e) = node else {
            return Err(GAP);
        };
        let [(attr, name)] = e.attributes.as_slice() else {
            return Err(GAP);
        };
        if e.name != "Data"
            || attr != "Name"
            || name.is_empty()
            || fields.insert(name.as_str(), e).is_some()
        {
            return Err(GAP);
        }
    }
    Ok(fields)
}

fn classify(
    root: &Element,
    written: Option<&str>,
    selected: &BTreeSet<&str>,
    kind: Kind,
) -> std::result::Result<(&'static str, Observation), &'static str> {
    let conflict = "identity_conflict";
    if root.name != "Event" || root.attributes.len() != 1 || root.attribute("xmlns") != Some(NS) {
        return Err(conflict);
    }
    // These samples inherit the event namespace. A local xmlns declaration
    // can otherwise make an identically named node mean something else.
    let system = unique(root, "System")
        .filter(|e| e.attributes.is_empty())
        .ok_or(conflict)?;
    let plain = |name| {
        unique(system, name)
            .filter(|e| e.attributes.is_empty())
            .and_then(scalar)
    };
    if !system
        .children
        .iter()
        .any(|n| matches!(n,Node::Element(e) if e.name=="Channel"))
    {
        return Err("channel_missing");
    }
    let (f, notes) = SystemFields::read(root).ok_or(conflict)?;
    let id = unique(system, "EventID").ok_or(conflict)?;
    let event = f.event_id.ok_or(conflict)?;
    if scalar(id) != Some(event.to_string().as_str()) || !id.attributes.is_empty() {
        return Err(conflict);
    }
    let version = match (kind, event) {
        (Kind::Process, 4688) => "2",
        (Kind::Share, 5140 | 4663) => "1",
        (Kind::Share, 5145) => "0",
        (Kind::Filter, 5156 | 5157) => "1",
        _ => return Err("other_event"),
    };
    let provider = unique(system, "Provider").ok_or(conflict)?;
    if provider.attributes.len() != 2
        || !provider.children.is_empty()
        || f.provider.as_deref() != Some(evtx::accounts::PROVIDER)
        || !f
            .provider_guid
            .is_some_and(|g| g.eq_ignore_ascii_case(GUID))
        || plain("Channel") != Some("Security")
    {
        return Err(conflict);
    }
    let actual = plain("Version").ok_or(conflict)?;
    if actual != version {
        return Err(
            if matches!(kind, Kind::Filter)
                && actual.parse::<u8>().is_ok_and(|v| v.to_string() == actual)
            {
                "unsupported_version"
            } else {
                conflict
            },
        );
    }
    let gap = GAP;
    let rec = plain("EventRecordID").ok_or(gap)?;
    let computer = plain("Computer").ok_or(gap)?;
    let time = unique(system, "TimeCreated").ok_or(gap)?;
    if !notes.is_empty()
        || time.attributes.len() != 1
        || !time.children.is_empty()
        || f.time_created.as_deref() != written
        || written.is_none()
        || !f
            .record_id
            .is_some_and(|id| id > 0 && id.to_string() == rec)
    {
        return Err(gap);
    }
    let data = unique(root, "EventData")
        .filter(|e| e.attributes.is_empty())
        .ok_or(gap)?;
    let (label, detail) = if matches!(kind, Kind::Filter) {
        filter::decision(system, data, event)?
    } else if matches!(kind, Kind::Share) {
        share::access(system, data, event)?
    } else {
        let (pid, image) = fields(data).ok_or(gap)?;
        let label = if image.eq_ignore_ascii_case(LAUNCHER) {
            "sandbox_launcher"
        } else if image.eq_ignore_ascii_case(WORKER) {
            "shared_worker"
        } else {
            return Err("other_image");
        };
        (
            label,
            Detail::Process {
                new_process_id: pid,
            },
        )
    };
    if !selected.contains(label) {
        return Err("outside_scope");
    }
    Ok((
        label,
        Observation {
            event_record_id: rec.to_owned(),
            computer_sha256: hash(computer.as_bytes()),
            time_utc: f.time_created.ok_or(gap)?,
            detail,
        },
    ))
}

pub(super) fn read(path: &str, pin: &str, scope: Source) -> Result<Report> {
    let (kind, schema, (scope_version, selected)) = if scope.tsv.starts_with(FILTER) {
        (
            Kind::Filter,
            "difiro.virt-filter/1",
            lab::scope(&scope, FILTER, &filter::ROLES)?,
        )
    } else if scope.tsv.starts_with(SHARE) {
        (
            Kind::Share,
            "difiro.virt-share/1",
            lab::scope(&scope, SHARE, &share::ROLES)?,
        )
    } else {
        (
            Kind::Process,
            "difiro.virt-audit/1",
            lab::scope(&scope, SCOPE, &["sandbox_launcher", "shared_worker"])?,
        )
    };
    let mut rows = Vec::new();
    let mut overflow = false;
    let scan = evtx::scan_with(Path::new(path), evtx::Keep::None, &mut |c, chunk, recs| {
        for r in recs {
            if rows.len() == 64 {
                overflow = true;
                break;
            }
            let d = evtx::report::decode_record(c, chunk, r);
            let result = match d.nodes.as_deref() {
                Some([Node::Element(root)]) if d.error.is_none() && d.notes.is_empty() => {
                    classify(root, r.written.utc.as_deref(), &selected, kind)
                }
                _ => Err("undecoded"),
            };
            let (status, observation) = match result {
                Ok((kind, o)) => (kind, Some(o)),
                Err(reason) => (reason, None),
            };
            rows.push(Row {
                offset: r.offset,
                record_id: r.id.to_string(),
                status,
                observation,
            });
        }
    })?;
    ensure(
        scan.sha256.eq_ignore_ascii_case(pin),
        "Different EVTX source SHA-256",
    )?;
    ensure(
        !overflow
            && !scan.header.dirty
            && scan.chunk_state() == "ok"
            && scan.record_state() == "ok",
        "Inconsistent EVTX excerpt or more than 64 records",
    )?;
    Ok(Report {
        schema,
        transfer: (!matches!(kind, Kind::Process)).then_some("not_established"),
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        scope_version,
        scope,
        input_path: scan.source,
        input_sha256: scan.sha256,
        rows,
    })
}

impl Report {
    pub(super) fn summary(&self) -> String {
        let mut s = if self.schema == "difiro.virt-filter/1" {
            String::from(
                "Security 5156, 5157 v1 | a filter decision does not confirm a transfer or use by the guest.\n",
            )
        } else if self.transfer.is_some() {
            String::from(
                "Security 5140, 5145, 4663 | an audit result does not confirm a transfer or a guest session. 4663 does not identify a share.\n",
            )
        } else {
            String::from(
                "Security 4688 v2 | a process name does not confirm a Sandbox start or WSB use.\n",
            )
        };
        if self.rows.is_empty() {
            s.push_str("No records in the excerpt.\n")
        }
        for row in &self.rows {
            s.push_str(&format!(
                "#{} @{} {}",
                row.record_id, row.offset, row.status
            ));
            if let Some(o) = &row.observation {
                s.push_str(&format!(
                    " | {} | EventRecordID {}",
                    o.time_utc, o.event_record_id
                ));
                match o.detail {
                    Detail::Process { new_process_id } => {
                        s.push_str(&format!(" | PID {new_process_id}"))
                    }
                    Detail::Filter {
                        event_id,
                        event_version,
                        protocol,
                    } => s.push_str(&format!(
                        " | {event_id} v{event_version} | protocol {protocol}"
                    )),
                    Detail::Access {
                        event_id,
                        event_version,
                        access_mask,
                        outcome,
                    } => s.push_str(&format!(
                        " | {event_id} v{event_version} | mask {access_mask:#x} | {outcome}"
                    )),
                }
            }
            s.push('\n')
        }
        s
    }
}

#[cfg(test)]
mod tests;
