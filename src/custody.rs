//! Local declarations, not signatures. A trusted external digest of the most
//! recent record is needed even if the package and all records agree.
use crate::{Error, Outcome, Result, VERSION, ensure, hash, label, now, storage, verify};
use serde::{Deserialize, Serialize};
use std::path::Path;

const MAX_RECORDS: usize = 256;
const LIMIT: usize = 16384;
const SCHEMA: &str = "difiro.custody/1";

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Open,
    Transfer,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Event {
    kind: Kind,
    from: String,
    to: String,
    purpose: String,
    location: String,
    medium: String,
    occurred_unix_s: u64,
    from_confirmation: String,
    to_confirmation: String,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Entry {
    schema: String,
    version: String,
    number: usize,
    case_id: String,
    session: String,
    source_id: String,
    manifest_sha256: String,
    previous_sha256: String,
    recorded_unix_ns: u128,
    program_sha256: String,
    event: Event,
}

#[derive(Serialize, Debug)]
pub struct Ledger {
    pub head_sha256: String,
    entries: Vec<Entry>,
}

impl Ledger {
    pub fn len_entries(&self) -> usize {
        self.entries.len()
    }
    pub fn holder(&self) -> Option<&str> {
        self.entries.last().map(|e| e.event.to.as_str())
    }
}

fn reference(head: &str) -> Result<()> {
    if head.is_empty() {
        return Err(Error::MissingAnchor);
    }
    ensure(crate::digest(head), "Invalid registry reference checksum")
}

fn check(entry: &Entry, history: &Ledger, package: &Outcome) -> Result<()> {
    let e = &entry.event;
    ensure(
        entry.schema == SCHEMA
            && crate::lab_revision(&entry.version)? >= 3
            && package.plan.supports_version(&entry.version)
            && entry.number == history.entries.len() + 1
            && entry.case_id == package.plan.case_id
            && entry.session == package.plan.session
            && entry.source_id == package.plan.source_id
            && entry.manifest_sha256 == package.manifest_sha256
            && entry.previous_sha256 == history.head_sha256
            && crate::digest(&entry.program_sha256),
        "Mismatch of entry, package or registry continuity",
    )?;
    for text in [
        &e.from,
        &e.to,
        &e.purpose,
        &e.location,
        &e.medium,
        &e.from_confirmation,
        &e.to_confirmation,
    ] {
        ensure(
            label(text) && text.trim() == text,
            "Empty or invalid handover field",
        )?;
    }
    let occurred = u128::from(e.occurred_unix_s);
    ensure(
        occurred > 0
            && occurred >= package.manifest.finished_unix_ns / 1_000_000_000
            && occurred <= entry.recorded_unix_ns / 1_000_000_000
            && entry.recorded_unix_ns >= package.manifest.finished_unix_ns,
        "Time outside the period from the end of writing to the entry",
    )?;
    if let Some(last) = history.entries.last() {
        ensure(
            e.kind == Kind::Transfer && e.from == last.event.to && e.from != e.to,
            "No continuity of the releasing person",
        )?;
        ensure(
            entry.recorded_unix_ns >= last.recorded_unix_ns
                && e.occurred_unix_s >= last.event.occurred_unix_s,
            "Time goes backward in the registry",
        )?;
    } else {
        ensure(
            e.kind == Kind::Open && e.from == package.plan.operator && e.to == e.from,
            "Opening requires the operator from the plan on both sides",
        )?;
    }
    Ok(())
}

fn count(dir: &Path) -> Result<usize> {
    let mut names = storage::entries(dir)?
        .take(MAX_RECORDS + 1)
        .map(|r| r.map(|f| f.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    names.sort();
    ensure(
        !names.is_empty() && names.len() <= MAX_RECORDS,
        "Registry empty or over the limit",
    )?;
    for (i, name) in names.iter().enumerate() {
        ensure(
            *name == std::ffi::OsStr::new(&format!("{:04}.json", i + 1)),
            "Gap or unexpected file in the registry",
        )?;
    }
    Ok(names.len())
}

pub fn audit(package: &Path, dir: &Path, head: &str) -> Result<Outcome> {
    reference(head)?;
    storage::local(package)?;
    storage::local(dir)?;
    let total = count(dir)?;
    let first = storage::read(&dir.join("0001.json"), LIMIT)?;
    let initial: Entry = serde_json::from_slice(&first)?;
    let mut result = verify(package, &initial.manifest_sha256)?;
    let mut history = Ledger {
        head_sha256: result.manifest_sha256.clone(),
        entries: Vec::new(),
    };
    for i in 1..=total {
        let raw = storage::read(&dir.join(format!("{i:04}.json")), LIMIT)?;
        let entry: Entry = serde_json::from_slice(&raw)?;
        check(&entry, &history, &result)?;
        history.head_sha256 = hash(&raw);
        history.entries.push(entry);
    }
    ensure(
        history.head_sha256 == head && count(dir)? == total,
        "Final checksum or entry count does not match",
    )?;
    result.scope = if result.plan.profile == crate::uptime::PROFILE {
        "ledger_uptime_unconfirmed"
    } else if result.plan.profile == crate::volumes::PROFILE {
        "ledger_volumes_unconfirmed"
    } else if result.plan.profile == crate::hotfixes::PROFILE {
        "ledger_hotfixes_unconfirmed"
    } else if result.plan.profile == crate::offset::PROFILE {
        "ledger_offset_unconfirmed"
    } else if result.plan.profile == crate::process_observation::PROFILE {
        "ledger_process_observation_unconfirmed"
    } else if result.plan.profile == crate::timeline::PROFILE {
        "ledger_timeline_unconfirmed"
    } else if result.plan.profile == crate::cpu_groups::PROFILE {
        "ledger_cpu_groups_unconfirmed"
    } else if result.plan.profile == crate::edition::PROFILE {
        "ledger_edition_unconfirmed"
    } else if result.plan.profile == crate::library_search::PROFILE {
        "ledger_library_search_unconfirmed"
    } else if result.plan.profile == crate::library_signature::PROFILE {
        "ledger_library_signature_unconfirmed"
    } else if result.plan.profile == crate::library_base::PROFILE {
        "ledger_library_base_unconfirmed"
    } else if result.plan.profile == crate::library_version::PROFILE {
        "ledger_library_version_unconfirmed"
    } else if result.plan.profile == crate::library_files::PROFILE {
        "ledger_library_files_unconfirmed"
    } else if result.plan.profile == crate::library_visibility::PROFILE {
        "ledger_library_visibility_unconfirmed"
    } else if result.plan.profile == crate::library_x64::PROFILE {
        "ledger_library_x64_unconfirmed"
    } else if result.plan.profile == crate::library_binding::PROFILE {
        "ledger_library_binding_unconfirmed"
    } else if result.plan.profile == crate::process_reference::PROFILE {
        "ledger_process_reference_unconfirmed"
    } else if result.plan.profile == crate::process_memory::PROFILE {
        "ledger_process_memory_unconfirmed"
    } else if result.plan.profile == crate::process_cpu::PROFILE {
        "ledger_process_cpu_unconfirmed"
    } else if result.plan.profile == crate::process_counts::PROFILE {
        "ledger_process_counts_unconfirmed"
    } else if result.plan.profile == crate::pid_reuse::PROFILE {
        "ledger_pid_reuse_unconfirmed"
    } else if result.plan.profile == crate::ip_owner::PROFILE {
        "ledger_ip_owner_unconfirmed"
    } else if result.plan.profile == crate::ip_pair::PROFILE {
        "ledger_ip_pair_unconfirmed"
    } else if result.plan.profile == crate::table_retry::PROFILE {
        "ledger_table_retry_unconfirmed"
    } else if result.plan.is_tcp6() {
        "ledger_tcp6_list_unconfirmed"
    } else if result.plan.is_udp6() {
        "ledger_udp6_list_unconfirmed"
    } else if result.plan.is_udp4() {
        "ledger_udp4_list_unconfirmed"
    } else if result.plan.is_tcp4() {
        "ledger_tcp4_list_unconfirmed"
    } else if result.plan.is_run_list() {
        "ledger_run_list_unconfirmed"
    } else if result.plan.is_service_list() {
        "ledger_service_list_unconfirmed"
    } else if result.plan.profile == crate::library_list::PROFILE {
        "ledger_library_list_unconfirmed"
    } else if result.plan.is_process_list() {
        "ledger_process_list_unconfirmed"
    } else if result.plan.is_version() {
        "ledger_os_version_unconfirmed"
    } else if result.plan.is_system() {
        "ledger_system_info_unconfirmed"
    } else if result.plan.is_zone() {
        "ledger_timezone_unconfirmed"
    } else if result.plan.is_clock() {
        "ledger_clock_unconfirmed"
    } else if result.plan.bytes_only() {
        "ledger_bytes_only"
    } else {
        "ledger_matches_reference_only"
    };
    result.checks.custody = "declarations_linked_identities_unconfirmed";
    result.checks.reference = "matches_supplied_ledger_head";
    result.ledger = Some(history);
    Ok(result)
}

pub fn record(package: &Path, dir: &Path, head: &str, input: &Path) -> Result<Outcome> {
    reference(head)?;
    storage::local(package)?;
    storage::local(dir)?;
    let event: Event = serde_json::from_slice(&storage::read(input, LIMIT)?)?;
    let opening = event.kind == Kind::Open;
    let mut result = if opening {
        let parent = dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        ensure(
            dir.file_name().is_some()
                && !storage::canonical(parent)?.starts_with(storage::canonical(package)?),
            "The registry must be outside the package",
        )?;
        verify(package, head)?
    } else {
        audit(package, dir, head)?
    };
    let history = result.ledger.take().unwrap_or_else(|| Ledger {
        head_sha256: head.into(),
        entries: Vec::new(),
    });
    ensure(history.entries.len() < MAX_RECORDS, "Registry entry limit")?;
    let entry = Entry {
        schema: SCHEMA.into(),
        version: VERSION.into(),
        number: history.entries.len() + 1,
        case_id: result.plan.case_id.clone(),
        session: result.plan.session.clone(),
        source_id: result.plan.source_id.clone(),
        manifest_sha256: result.manifest_sha256.clone(),
        previous_sha256: head.into(),
        recorded_unix_ns: now()?,
        program_sha256: storage::program_hash()?,
        event,
    };
    check(&entry, &history, &result)?;
    let bytes = serde_json::to_vec_pretty(&entry)?;
    ensure(bytes.len() <= LIMIT, "Entry too large")?;
    if opening {
        #[cfg(windows)]
        storage::output_tree(dir, "0001.json")?;
        storage::new_dir(dir)?;
    }
    storage::write_new(&dir.join(format!("{:04}.json", entry.number)), &bytes)?;
    storage::sync_dir(dir)?;
    let mut updated = audit(package, dir, &hash(&bytes))?;
    updated.scope = "ledger_updated_unanchored";
    updated.checks.reference = "new_head_local_only";
    Ok(updated)
}
