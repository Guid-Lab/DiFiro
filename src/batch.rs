//! One immutable plan and independent item packages. Even rejected payloads
//! are inventoried. A damaged item never becomes a successful observation.
mod case;
pub mod chain;
mod compare;
pub(crate) mod control;
pub(crate) mod filter;
pub mod provenance;
pub mod recovery;
pub(crate) mod reference;
pub mod scope;
pub(crate) mod snapshot_report;
pub mod space;
pub(crate) mod view;
use crate::{
    Error, Plan, Result, VERSION, capture_in_dir, digest, ensure, hash, modules, now,
    rights::Rights, storage, verify,
};
use provenance::Observation;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
#[cfg(test)]
use std::fs;
use std::path::Path;

const LIMIT: usize = 256 * 1024;
const MAX_COUNT: usize = 32;
/// RC-12: planned bytes of one session, from lab revision 105 (earlier
/// 64 MiB). Free space is checked before any copy (RC-04).
const MAX_BYTES: u64 = 1 << 40;
const SCHEMA: &str = "difiro.batch/1";
const STOP_SCHEMA: &str = "difiro.batch-stopped/1";
pub(crate) const INTERRUPTED: &str = "Copying interrupted";
const SKIPPED: &str = "Not started after the session was stopped";

#[derive(Serialize, Deserialize, Debug, Clone, Copy)]
#[serde(rename_all = "snake_case", try_from = "String")]
pub enum StopReason {
    WindowRequest,
    MarkerPresent,
    MarkerUnavailable,
}
impl TryFrom<String> for StopReason {
    type Error = &'static str;
    fn try_from(s: String) -> std::result::Result<Self, Self::Error> {
        match s.as_str() {
            "window_request" => Ok(Self::WindowRequest),
            "marker_present" => Ok(Self::MarkerPresent),
            "marker_unavailable" => Ok(Self::MarkerUnavailable),
            _ => Err("Unknown stop reason"),
        }
    }
}

pub(crate) type CheckStop<'a> = dyn FnMut() -> Option<StopReason> + 'a;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Prefix {
    pub(crate) expected_bytes: usize,
    pub(crate) bytes: usize,
    pub(crate) stream_sha256: String,
    /// RC-11: identifier of the interrupted source file, from lab revision
    /// 104. Live readings have no file and no identifier.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_originals"
    )]
    pub(crate) source_identity: Option<String>,
}

/// RC-11: this session continues a stopped one in a new directory. The
/// previous directory is only read. Its plan positions from `first_item`
/// form this plan. A prefix is present when the first item was interrupted
/// there; it was compared with the current file before anything was written.
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Resume {
    previous_index_sha256: String,
    previous_plan_sha256: String,
    previous_items: usize,
    first_item: usize,
    #[serde(deserialize_with = "Option::deserialize")]
    prefix: Option<Prefix>,
}

fn identity_text(s: &str) -> bool {
    s.len() <= 96
        && ["win-ext:", "win-cdfs:", "unix:"]
            .iter()
            .any(|p| s.starts_with(p))
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() || c.is_ascii_lowercase() || b":-".contains(&c))
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Stop {
    reason: StopReason,
    recorded_unix_ns: u128,
    started_items: usize,
    // If present, the last started item contains only this prefix.
    #[serde(deserialize_with = "Option::deserialize")]
    prefix: Option<Prefix>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FailureLog {
    state: String,
    version: String,
    error: String,
    source: String,
    plan: String,
    unix_ns: String,
    #[serde(deserialize_with = "Option::deserialize")]
    retained_bytes: Option<usize>,
}

fn present_stop<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Stop>, D::Error> {
    Stop::deserialize(d).map(Some)
}

fn present_budget<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<space::Budget>, D::Error> {
    space::Budget::deserialize(d).map(Some)
}

fn present_originals<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

fn present_resume<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Resume>, D::Error> {
    Resume::deserialize(d).map(Some)
}

fn present_rights<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Rights>, D::Error> {
    Rights::deserialize(d).map(Some)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(
        default,
        deserialize_with = "scope::present",
        skip_serializing_if = "Option::is_none"
    )]
    collection: Option<scope::Snapshot>,
    schema: String,
    plans: Vec<Plan>,
}

pub(crate) fn portable(s: &str) -> bool {
    let base = s
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    !base.is_empty()
        && s.len() <= 160
        && !s.ends_with(['.', ' '])
        && !s.starts_with(' ')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b" ._-".contains(&c))
        && !matches!(&*base, "CON" | "PRN" | "AUX" | "NUL")
        && !(base.len() == 4
            && (base.starts_with("COM") || base.starts_with("LPT"))
            && base.as_bytes()[3].is_ascii_digit())
}

impl Request {
    fn parse(raw: &[u8]) -> Result<Self> {
        let r: Self = serde_json::from_slice(raw)?;
        ensure(
            r.schema == SCHEMA && (1..=MAX_COUNT).contains(&r.plans.len()),
            "Invalid session schema or file count",
        )?;
        r.scope()?;
        let first = &r.plans[0];
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut live = BTreeSet::new();
        let mut apis = BTreeSet::new();
        let mut total = 0;
        for p in &r.plans {
            let bytes = serde_json::to_vec_pretty(p)?;
            ensure(bytes.len() <= crate::JSON_LIMIT, "File plan too large")?;
            Plan::parse(&bytes)?;
            ensure(
                p.case_id == first.case_id
                    && p.session == first.session
                    && p.host == first.host
                    && p.operator == first.operator
                    && p.authority == first.authority,
                "Shared session metadata does not match",
            )?;
            // A file name is an input path and stays unique. A live table has
            // no input file: its name is the fixed Windows function, which the
            // IPv4 and IPv6 tables share. Each live profile is taken once.
            let name = p.source_name.to_ascii_lowercase();
            let fresh = if p.origin().is_some() {
                !names.contains(&name) && live.insert(p.profile.as_str()) && {
                    apis.insert(name);
                    true
                }
            } else {
                !apis.contains(&name) && names.insert(name)
            };
            ensure(
                portable(&p.source_name)
                    && portable(&p.source_id)
                    && ids.insert(p.source_id.to_ascii_lowercase())
                    && fresh,
                "Disallowed or duplicate name or identifier",
            )?;
            total = (p.size as u64)
                .checked_add(total)
                .filter(|t| *t <= MAX_BYTES)
                .ok_or_else(|| Error::Invalid("Session budget exceeded".into()))?;
        }
        Ok(r)
    }
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
struct Stored {
    name: String,
    bytes: usize,
    sha256: String,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Row {
    id: String,
    profile: String,
    folder: String,
    files: Vec<Stored>,
    error: Option<String>,
}
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Index {
    #[serde(
        default,
        deserialize_with = "scope::present",
        skip_serializing_if = "Option::is_none"
    )]
    collection: Option<scope::Identity>,
    schema: String,
    version: String,
    program_sha256: String,
    plan_sha256: String,
    case_id: String,
    session: String,
    started_unix_ns: u128,
    finished_unix_ns: u128,
    #[serde(
        default,
        deserialize_with = "present_stop",
        skip_serializing_if = "Option::is_none"
    )]
    stop: Option<Stop>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_budget"
    )]
    budget: Option<space::Budget>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_rights"
    )]
    rights: Option<Rights>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::impact::list"
    )]
    planned_impacts: Option<Vec<crate::impact::Planned>>,
    /// RC-08: SHA-256 of `originals.json`, the separate list of original
    /// times and attributes. Written from lab revision 101.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_originals"
    )]
    originals_sha256: Option<String>,
    /// RC-11: link to the stopped session continued here. Lab revision 104.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_resume"
    )]
    resume: Option<Resume>,
    items: Vec<Row>,
}

#[derive(Serialize)]
struct RequestRef<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    collection: Option<&'a scope::Snapshot>,
    schema: &'a str,
    plans: &'a [Plan],
}

/// Derived only after checking the failed item, its log and the saved file.
/// This describes retained bytes, never the cause or contents of the failure.
#[derive(Serialize, Debug)]
pub struct ShortObservation {
    pub item_id: String,
    pub retained_bytes: usize,
    pub expected_bytes: usize,
    pub sha256: String,
}

impl ShortObservation {
    pub fn summary(&self) -> String {
        format!(
            "Kept {} of {} B after the error. Data not interpreted.",
            self.retained_bytes, self.expected_bytes
        )
    }
}

/// WEB-07: one file copy whose bytes `review` checked against the index,
/// with the path of the original from its manifest. Live readings have no
/// original file and are not listed.
#[derive(Serialize, Clone, Debug)]
pub struct CopiedFile {
    pub item_id: String,
    pub folder: String,
    pub source_path: String,
    pub bytes: usize,
    /// SHA-256 of `source.bin`, as checked against the index.
    pub sha256: String,
}

#[derive(Serialize, Debug)]
pub struct Session {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collection: Option<scope::Scope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip_filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    publisher_filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compare: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    comparisons: Vec<crate::run_list::Comparison>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub short_observations: Vec<ShortObservation>,
    /// RC-08: list of original metadata, checked against each copied item.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub originals: Option<crate::original::List>,
    /// RC-11: set only after the link to the previous session was checked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resume_check: Option<&'static str>,
    pub scope: &'static str,
    pub manifest_sha256: String,
    pub matched: usize,
    pub bytes_only: usize,
    pub clock_unconfirmed: usize,
    pub timezone_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub library_search_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub library_signature_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub library_base_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub library_version_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub library_files_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub library_visibility_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub library_x64_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub library_binding_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub process_reference_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub process_memory_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub process_cpu_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub process_counts_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub pid_reuse_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub ip_owner_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub ip_pair_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub edition_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub cpu_groups_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub volumes_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub hotfixes_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub offset_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub process_observation_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub timeline_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub uptime_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub table_retry_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub tcp6_list_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub udp6_list_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub udp4_list_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub tcp4_list_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub run_list_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub service_list_unconfirmed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub library_list_unconfirmed: usize,
    pub process_list_unconfirmed: usize,
    pub os_version_unconfirmed: usize,
    pub system_info_unconfirmed: usize,
    pub failed: usize,
    pub interrupted: usize,
    pub skipped: usize,
    index: Index,
    observations: Vec<Observation>,
    #[serde(skip)]
    copies: Vec<CopiedFile>,
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}
impl Session {
    /// WEB-07: the checked file copies of the session, in item order.
    pub fn copies(&self) -> &[CopiedFile] {
        &self.copies
    }

    pub fn limited(&self) -> bool {
        self.collection.is_some()
            || self.bytes_only
                + self.clock_unconfirmed
                + self.timezone_unconfirmed
                + self.system_info_unconfirmed
                + self.library_search_unconfirmed
                + self.library_signature_unconfirmed
                + self.library_base_unconfirmed
                + self.library_version_unconfirmed
                + self.library_files_unconfirmed
                + self.library_visibility_unconfirmed
                + self.library_x64_unconfirmed
                + self.library_binding_unconfirmed
                + self.process_reference_unconfirmed
                + self.process_memory_unconfirmed
                + self.process_cpu_unconfirmed
                + self.process_counts_unconfirmed
                + self.pid_reuse_unconfirmed
                + self.ip_owner_unconfirmed
                + self.ip_pair_unconfirmed
                + self.edition_unconfirmed
                + self.cpu_groups_unconfirmed
                + self.volumes_unconfirmed
                + self.hotfixes_unconfirmed
                + self.offset_unconfirmed
                + self.process_observation_unconfirmed
                + self.timeline_unconfirmed
                + self.uptime_unconfirmed
                + self.table_retry_unconfirmed
                + self.tcp6_list_unconfirmed
                + self.udp6_list_unconfirmed
                + self.udp4_list_unconfirmed
                + self.tcp4_list_unconfirmed
                + self.run_list_unconfirmed
                + self.service_list_unconfirmed
                + self.library_list_unconfirmed
                + self.process_list_unconfirmed
                + self.os_version_unconfirmed
                > 0
    }

    pub fn process_summaries(&self) -> impl Iterator<Item = (&str, String)> {
        self.index
            .items
            .iter()
            .zip(&self.observations)
            .filter_map(|(row, obs)| {
                if let (Some(view), Some(query)) = (&obs.ip_view, &self.ip_filter)
                    && view.hidden_all()
                {
                    return Some((row.folder.as_str(), view.summary(query)));
                }
                obs.process_list
                    .as_ref()
                    .map(|p| {
                        let mut summary = p.summary();
                        if let (Some(v), Some(q)) = (&obs.process_view, &self.process_filter) {
                            summary = format!("{}\r\n{summary}", v.summary(q));
                        }
                        if let Some(tree) = &obs.process_tree {
                            summary.push_str("\r\n");
                            summary.push_str(&p.tree_text(tree));
                        }
                        summary
                    })
                    .or_else(|| obs.library_search.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.library_signature.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.library_base.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.library_version.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.library_files.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.library_visibility.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.library_x64.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.library_binding.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.process_reference.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.process_memory.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.process_cpu.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.process_counts.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.pid_reuse.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.ip_owner.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.ip_pair.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.edition.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.cpu_groups.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.volumes.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.hotfixes.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.offset.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.process_observation.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.timeline.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.uptime.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.table_retry.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.tcp6_list.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.udp6_list.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.udp4_list.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.tcp4_list.as_ref().map(|p| p.summary()))
                    .or_else(|| {
                        obs.run_list.as_ref().map(|p| {
                            match (&obs.publisher_view, &self.publisher_filter) {
                                (Some(v), Some(q)) => {
                                    format!("{}\n{}", v.summary(q), p.summary_view(v.hidden()))
                                }
                                _ => p.summary(),
                            }
                        })
                    })
                    .or_else(|| obs.service_list.as_ref().map(|p| p.summary()))
                    .or_else(|| obs.library_list.as_ref().map(|p| p.summary()))
                    .map(|s| {
                        let text = match (&obs.ip_view, &self.ip_filter) {
                            (Some(v), Some(q)) => format!("{}\n{s}", v.summary(q)),
                            _ => s,
                        };
                        (row.folder.as_str(), text)
                    })
            })
    }

    pub fn version_summaries(&self) -> impl Iterator<Item = (&str, String)> {
        self.index
            .items
            .iter()
            .zip(&self.observations)
            .filter_map(|(row, obs)| {
                obs.os_version
                    .as_ref()
                    .map(|v| (row.folder.as_str(), v.summary()))
            })
    }

    pub fn system_summaries(&self) -> impl Iterator<Item = (&str, String)> {
        self.index
            .items
            .iter()
            .zip(&self.observations)
            .filter_map(|(row, obs)| {
                obs.system_info
                    .as_ref()
                    .map(|s| (row.folder.as_str(), s.summary()))
            })
    }

    pub fn clock_summaries(&self) -> impl Iterator<Item = (&str, String)> {
        self.index
            .items
            .iter()
            .zip(&self.observations)
            .filter_map(|(row, obs)| {
                obs.clock_interval
                    .as_ref()
                    .map(|c| (row.folder.as_str(), c.summary()))
            })
    }

    pub fn timezone_summaries(&self) -> impl Iterator<Item = (&str, String)> {
        self.index
            .items
            .iter()
            .zip(&self.observations)
            .filter_map(|(row, obs)| {
                obs.timezone
                    .as_ref()
                    .map(|z| (row.folder.as_str(), z.summary()))
            })
    }

    /// Includes interrupted and unstarted items. Messages are untrusted data.
    pub fn item_errors(&self) -> impl Iterator<Item = (&str, &str)> {
        self.index.items.iter().filter_map(|row| {
            row.error
                .as_deref()
                .map(|message| (row.folder.as_str(), message))
        })
    }

    /// Plan order, including skipped items. Empty for legacy sessions.
    pub fn planned_impacts(&self) -> impl Iterator<Item = String> + '_ {
        self.index
            .planned_impacts
            .iter()
            .flatten()
            .map(crate::impact::Planned::line)
    }

    /// From the saved index, so a later review keeps the level of the collection.
    pub fn rights_warning(&self) -> Option<&'static str> {
        self.index.rights.and_then(Rights::warning)
    }

    /// RC-08: one line about the separate list of original metadata.
    pub fn originals_summary(&self) -> Option<String> {
        self.originals_line(true)
    }

    fn originals_line(&self, security: bool) -> Option<String> {
        let list = self.originals.as_ref()?;
        let read = list
            .items
            .iter()
            .filter(|o| o.pair.last_access_changed)
            .count();
        let security = match list.security_counts().filter(|_| security) {
            Some((ok, denied, failed)) => format!(
                " · permissions description: read {ok}, no read right {denied}, failed {failed}"
            ),
            None => String::new(),
        };
        Some(format!(
            "Original metadata ({}) · files: {} · creation, write and change times and attributes unchanged after copy · last access time changed: {read}{security}",
            crate::original::FILE,
            list.items.len()
        ))
    }

    pub fn interrupted_prefix(&self) -> Option<(usize, usize, &str)> {
        let p = self.index.stop.as_ref()?.prefix.as_ref()?;
        Some((p.bytes, p.expected_bytes, &p.stream_sha256))
    }
}

fn names(dir: &Path, limit: usize) -> Result<Vec<String>> {
    let mut list = Vec::new();
    for file in storage::entries(dir)?.take(limit + 1) {
        list.push(
            file?
                .file_name()
                .into_string()
                .map_err(|_| Error::Invalid("Name is not valid UTF-8".into()))?,
        );
    }
    ensure(list.len() <= limit, "Extra session files")?;
    list.sort();
    Ok(list)
}

fn stored(dir: &Path, p: &Plan) -> Result<Vec<Stored>> {
    let mut files = Vec::new();
    for name in names(dir, 4)? {
        let limit = match &*name {
            "source.bin" => p.size,
            "manifest.json" | "plan.json" => crate::JSON_LIMIT,
            "failure.json" => LIMIT,
            _ => return Err(Error::Invalid("Foreign file in the package".into())),
        };
        let (bytes, sha256) = storage::fingerprint(&dir.join(&name), limit)?;
        files.push(Stored {
            name,
            bytes,
            sha256,
        });
    }
    Ok(files)
}

pub fn collect(base: &Path, plan: &Path, dir: &Path) -> Result<Session> {
    collect_with_options(base, plan, dir, None, None)
}

pub fn collect_with_marker(base: &Path, plan: &Path, dir: &Path, marker: &Path) -> Result<Session> {
    collect_with_options(base, plan, dir, Some(marker), None)
}

pub fn collect_with_options(
    base: &Path,
    plan: &Path,
    dir: &Path,
    marker: Option<&Path>,
    limit: Option<u64>,
) -> Result<Session> {
    collect_checked(base, plan, dir, marker.map(StopSource::Marker), limit, None)
}

pub(crate) enum StopSource<'a> {
    Marker(&'a Path),
    Window(&'a mut dyn FnMut() -> bool),
}

pub(crate) fn collect_checked(
    base: &Path,
    plan: &Path,
    dir: &Path,
    signal: Option<StopSource<'_>>,
    limit: Option<u64>,
    expected: Option<&str>,
) -> Result<Session> {
    let (base, plan, dir) = (
        storage::local(base)?,
        storage::local(plan)?,
        storage::local(dir)?,
    );
    let (base, plan, dir) = (base.as_path(), plan.as_path(), dir.as_path());
    with_stop(base, dir, signal, |check| {
        collect_until(base, plan, dir, limit, expected, check)
    })
}

/// RC-11: continue a stopped session in a new directory `dir`. The
/// previous session must pass review and stays unchanged. An interrupted
/// source file must keep its identity, size and retained prefix.
pub fn resume(
    previous: &Path,
    reference: &str,
    base: &Path,
    dir: &Path,
    marker: Option<&Path>,
    limit: Option<u64>,
) -> Result<Session> {
    let (previous, base, dir) = (
        storage::local(previous)?,
        storage::local(base)?,
        storage::local(dir)?,
    );
    let (previous, base, dir) = (previous.as_path(), base.as_path(), dir.as_path());
    with_stop(base, dir, marker.map(StopSource::Marker), |check| {
        resume_until(previous, reference, base, dir, limit, check)
    })
}

fn with_stop(
    base: &Path,
    dir: &Path,
    signal: Option<StopSource<'_>>,
    run: impl FnOnce(&mut CheckStop<'_>) -> Result<Session>,
) -> Result<Session> {
    let marker = match signal {
        None => return run(&mut || None),
        Some(StopSource::Window(requested)) => {
            return run(&mut || requested().then_some(StopReason::WindowRequest));
        }
        Some(StopSource::Marker(path)) => path,
    };
    let marker = storage::local(marker)?;
    let parent = marker
        .parent()
        .filter(|x| !x.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    storage::directory(parent)?;
    let key = storage::canonical(parent)?;
    let name = marker
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| portable(n))
        .ok_or_else(|| Error::Invalid("Disallowed marker name".into()))?;
    ensure(
        !key.starts_with(storage::canonical(base)?),
        "Marker inside the sources",
    )?;
    let output_parent = dir
        .parent()
        .filter(|x| !x.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    ensure(
        key != storage::canonical(output_parent)?
            || !dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(name)),
        "Marker conflicts with the session folder",
    )?;
    // Inspect only the directory entry. Never read or remove the marker.
    run(&mut || match storage::metadata(&marker) {
        Ok(m) if m.is_file() && m.len() == 0 => Some(StopReason::MarkerPresent),
        Err(Error::Io(e))
            if e.kind() == std::io::ErrorKind::NotFound && storage::directory(parent).is_ok() =>
        {
            None
        }
        _ => Some(StopReason::MarkerUnavailable),
    })
}

fn collect_until(
    base: &Path,
    plan: &Path,
    dir: &Path,
    limit: Option<u64>,
    expected: Option<&str>,
    check: &mut CheckStop<'_>,
) -> Result<Session> {
    let start = now()?;
    let raw = storage::read(plan, LIMIT)?;
    if let Some(reference) = expected {
        ensure(
            reference == hash(&raw),
            "Plan SHA-256 does not match the given checksum. Check the plan again.",
        )?;
    }
    run(base, plan, raw, dir, limit, None, start, check)
}

fn stopped_plan<'a>(before: &Session, request: &'a Request) -> Result<(&'a [Plan], usize)> {
    let stop = before
        .index
        .stop
        .as_ref()
        .ok_or_else(|| Error::Invalid("Only a stopped session can be resumed".into()))?;
    let first = stop.started_items - usize::from(stop.prefix.is_some());
    ensure(
        first < request.plans.len(),
        "No items to resume in the stopped session",
    )?;
    Ok((&request.plans[first..], first))
}

fn resume_until(
    previous: &Path,
    reference: &str,
    base: &Path,
    dir: &Path,
    limit: Option<u64>,
    check: &mut CheckStop<'_>,
) -> Result<Session> {
    let start = now()?;
    #[cfg(windows)]
    let previous_tree = storage::Tree::hold(previous)?;
    #[cfg(windows)]
    let inputs = storage::Tree::hold(base)?;
    let before = review(previous, reference)?;
    // Creating the new result inside the previous one would change it.
    let parent = dir
        .parent()
        .filter(|x| !x.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    ensure(
        !storage::canonical(parent)?.starts_with(storage::canonical(previous)?),
        "New output is inside the previous session",
    )?;
    let raw = storage::read(&previous.join("batch.json"), LIMIT)?;
    ensure(
        hash(&raw) == before.index.plan_sha256,
        "Session plan changed",
    )?;
    let request = Request::parse(&raw)?;
    let (rest, first) = stopped_plan(&before, &request)?;
    let stop = before.index.stop.as_ref().expect("checked stop");
    let prefix = match &stop.prefix {
        Some(p) if rest[0].origin().is_none() => {
            let recorded = p.source_identity.as_deref().ok_or_else(|| {
                Error::Invalid("No saved identity of the interrupted file. Resume refused".into())
            })?;
            let input = storage::input(&base.join(&rest[0].source_name), modules::RAW_MAX)?;
            ensure(
                input.identity()? == recorded,
                "Different file identity. Resume refused, previous session unchanged",
            )?;
            let (len, digest) = input.prefix_sha256(p.bytes, p.expected_bytes)?;
            ensure(
                len == p.expected_bytes,
                "File size changed. Resume refused, previous session unchanged",
            )?;
            ensure(
                digest == p.stream_sha256,
                "File prefix does not match. Resume refused, previous session unchanged",
            )?;
            Some(p.clone())
        }
        // A live reading is taken again. Its earlier bytes are not compared.
        _ => None,
    };
    let own = serde_json::to_vec_pretty(&RequestRef {
        collection: request.collection.as_ref(),
        schema: SCHEMA,
        plans: rest,
    })?;
    ensure(own.len() <= LIMIT, "Resume plan too large")?;
    let resume = Resume {
        previous_index_sha256: reference.to_owned(),
        previous_plan_sha256: before.index.plan_sha256.clone(),
        previous_items: request.plans.len(),
        first_item: first + 1,
        prefix,
    };
    let label = dir.join("batch.json");
    #[cfg(windows)]
    {
        previous_tree.check()?;
        inputs.check()?;
    }
    let mut r = run(base, &label, own, dir, limit, Some(resume), start, check)?;
    link(&mut r, dir, previous, reference)?;
    #[cfg(windows)]
    {
        previous_tree.check()?;
        inputs.check()?;
    }
    Ok(r)
}

/// RC-11: check a resumed session against the previous one. Both pass
/// review on their own. The plans, positions and prefix must agree.
pub fn check_resume(
    dir: &Path,
    reference: &str,
    previous: &Path,
    previous_reference: &str,
) -> Result<Session> {
    let mut r = review(dir, reference)?;
    link(&mut r, dir, previous, previous_reference)?;
    Ok(r)
}

fn link(r: &mut Session, dir: &Path, previous: &Path, reference: &str) -> Result<()> {
    let resume = r
        .index
        .resume
        .as_ref()
        .ok_or_else(|| Error::Invalid("The session is not a resume".into()))?;
    ensure(
        resume.previous_index_sha256 == reference,
        "The resume belongs to another session",
    )?;
    let before = review(previous, reference)?;
    let raw = storage::read(&previous.join("batch.json"), LIMIT)?;
    ensure(
        hash(&raw) == before.index.plan_sha256
            && before.index.plan_sha256 == resume.previous_plan_sha256,
        "Previous session plan changed",
    )?;
    let request = Request::parse(&raw)?;
    let (rest, first) = stopped_plan(&before, &request)?;
    let own_raw = storage::read(&dir.join("batch.json"), LIMIT)?;
    ensure(
        hash(&own_raw) == r.index.plan_sha256,
        "Session plan changed",
    )?;
    let own = Request::parse(&own_raw)?;
    ensure(
        own.collection == request.collection
            && resume.first_item == first + 1
            && resume.previous_items == request.plans.len()
            && serde_json::to_vec(rest)? == serde_json::to_vec(&own.plans)?,
        "Resume plan does not match the previous session",
    )?;
    let stop = before.index.stop.as_ref().expect("checked stop");
    let expected = stop.prefix.as_ref().filter(|_| rest[0].origin().is_none());
    ensure(
        resume.prefix.as_ref() == expected,
        "Resume fragment does not match the stop of the previous session",
    )?;
    r.resume_check = Some("linked_to_previous_session");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run(
    base: &Path,
    plan: &Path,
    raw: Vec<u8>,
    dir: &Path,
    limit: Option<u64>,
    resume: Option<Resume>,
    start: u128,
    check: &mut CheckStop<'_>,
) -> Result<Session> {
    // A detected stop must survive a transient marker or a later write error.
    let mut latched = None;
    let check = &mut || {
        latched = latched.or_else(&mut *check);
        latched
    };
    // Hash, parse and save one bounded buffer. Never reopen the plan for execution.
    let plan_sha256 = hash(&raw);
    let request = Request::parse(&raw)?;
    #[cfg(windows)]
    let inputs = storage::Tree::hold(base)?;
    #[cfg(windows)]
    let parent = storage::Tree::parent(dir)?;
    let budget = Some(space::check(base, &request, raw.len(), dir, limit)?);
    let rights = Rights::current();
    #[cfg(windows)]
    parent.check()?;
    storage::new_dir(dir)?;
    #[cfg(windows)]
    let mut output = storage::Tree::hold(dir)?;
    #[cfg(windows)]
    {
        parent.check()?;
        inputs.check()?;
    }
    storage::write_new(&dir.join("batch.json"), &raw)?;
    let mut items = Vec::new();
    let mut originals = Vec::new();
    let mut stop = None;
    for (i, p) in request.plans.iter().enumerate() {
        let folder = format!("item-{:04}", i + 1);
        if stop.is_none()
            && let Some(reason) = check()
        {
            stop = Some(Stop {
                reason,
                recorded_unix_ns: now()?,
                started_items: i,
                prefix: None,
            });
        }
        // A poll can run application code. Recheck even when it requested stop.
        #[cfg(windows)]
        {
            inputs.check()?;
            output.check()?;
        }
        let (files, error) = if stop.is_some() {
            (Vec::new(), Some(SKIPPED.to_owned()))
        } else {
            let target = dir.join(&folder);
            let input = serde_json::to_vec_pretty(p)?;
            let path = base.join(&p.source_name);
            let mut reader = crate::clock::sample;
            let mut system = crate::system_info::sample;
            let mut zone = crate::timezone::sample;
            let mut version = crate::os_version::sample;
            let mut tcp4 = || crate::ip_live::sample(crate::ip_live::Table::Tcp4);
            let mut tcp6 = || crate::ip_live::sample(crate::ip_live::Table::Tcp6);
            let mut udp4 = || crate::ip_live::sample(crate::ip_live::Table::Udp4);
            let mut udp6 = || crate::ip_live::sample(crate::ip_live::Table::Udp6);
            let source = if p.profile == crate::udp6_list::LIVE {
                crate::Source::Udp6(&mut udp6)
            } else if p.profile == crate::udp4_list::LIVE {
                crate::Source::Udp4(&mut udp4)
            } else if p.profile == crate::tcp6_list::LIVE {
                crate::Source::Tcp6(&mut tcp6)
            } else if p.profile == crate::tcp4_list::LIVE {
                crate::Source::Tcp4(&mut tcp4)
            } else if p.profile == crate::os_version::LIVE {
                crate::Source::Version(&mut version)
            } else if p.profile == crate::system_info::LIVE {
                crate::Source::System(&mut system)
            } else if p.profile == crate::clock::LIVE {
                crate::Source::Clock(&mut reader)
            } else if p.profile == crate::timezone::LIVE {
                crate::Source::Zone(&mut zone)
            } else {
                crate::Source::File(&path)
            };
            storage::new_dir(&target)?;
            #[cfg(windows)]
            output.add(&target)?;
            let result = capture_in_dir(source, plan, &target, Some(input), check);
            #[cfg(windows)]
            {
                inputs.check()?;
                output.check()?;
            }
            let error = match result {
                Err(Error::Stopped(reason, prefix)) => {
                    stop = Some(Stop {
                        reason,
                        recorded_unix_ns: now()?,
                        started_items: i + 1,
                        prefix: Some(prefix),
                    });
                    Some(INTERRUPTED.to_owned())
                }
                Err(e) => Some(e.to_string()),
                Ok(outcome) => {
                    if let Some(pair) = outcome.original {
                        originals.push(crate::original::Original {
                            folder: folder.clone(),
                            id: p.source_id.clone(),
                            path: outcome.manifest.source_path,
                            bytes: outcome.manifest.bytes,
                            pair,
                            security: outcome.original_security,
                        });
                    }
                    None
                }
            };
            (stored(&target, p)?, error)
        };
        items.push(Row {
            id: p.source_id.clone(),
            profile: p.profile.clone(),
            folder,
            files,
            error,
        });
    }
    if stop.is_none()
        && let Some(reason) = check()
    {
        stop = Some(Stop {
            reason,
            recorded_unix_ns: now()?,
            started_items: items.len(),
            prefix: None,
        });
    }
    #[cfg(windows)]
    {
        inputs.check()?;
        output.check()?;
    }
    // Written before the index, which binds it by SHA-256.
    let list = serde_json::to_vec_pretty(&crate::original::List::new(originals))?;
    ensure(list.len() <= LIMIT, "Original metadata list too large")?;
    storage::write_new(&dir.join(crate::original::FILE), &list)?;
    let first = &request.plans[0];
    let index = Index {
        collection: request.identity()?,
        schema: if stop.is_some() { STOP_SCHEMA } else { SCHEMA }.into(),
        stop,
        version: VERSION.into(),
        program_sha256: storage::program_hash()?,
        plan_sha256,
        case_id: first.case_id.clone(),
        session: first.session.clone(),
        started_unix_ns: start,
        finished_unix_ns: now()?,
        budget,
        rights: Some(rights),
        planned_impacts: Some(crate::impact::Planned::from_plans(&request.plans)),
        originals_sha256: Some(hash(&list)),
        resume,
        items,
    };
    let encoded = serde_json::to_vec_pretty(&index)?;
    ensure(encoded.len() <= LIMIT, "Session manifest too large")?;
    #[cfg(windows)]
    {
        inputs.check()?;
        output.check()?;
    }
    storage::write_new(&dir.join("index.json"), &encoded)?;
    storage::sync_dir(dir)?;
    let mut r = review(dir, &hash(&encoded))?;
    #[cfg(windows)]
    {
        inputs.check()?;
        output.check()?;
    }
    if r.index.stop.is_none() && r.failed == 0 {
        r.scope = "batch_unanchored";
    }
    Ok(r)
}

pub fn review(dir: &Path, reference: &str) -> Result<Session> {
    if reference.is_empty() {
        return Err(Error::MissingAnchor);
    }
    ensure(digest(reference), "Invalid index SHA-256")?;
    #[cfg(windows)]
    let mut held = storage::Tree::hold(dir)?;
    let entries = names(dir, MAX_COUNT + 3)?;
    let raw = storage::read(&dir.join("index.json"), LIMIT)?;
    ensure(
        hash(&raw) == reference,
        "Session index checksum does not match",
    )?;
    let index: Index = serde_json::from_slice(&crate::legacy::current(&raw))?;
    let bytes = storage::read(&dir.join("batch.json"), LIMIT)?;
    ensure(hash(&bytes) == index.plan_sha256, "Session plan changed")?;
    let request = Request::parse(&bytes)?;
    let first = &request.plans[0];
    let revision = crate::lab_revision(&index.version)?;
    ensure(
        (revision >= 299 || request.collection.is_none())
            && request.identity()? == index.collection,
        "Inconsistent session profile or index version",
    )?;
    ensure(
        request
            .plans
            .iter()
            .all(|p| p.supports_version(&index.version)),
        "Profile not available in this index version",
    )?;
    match (&index.budget, revision >= 8) {
        (Some(b), true) => b.consistent(&request, bytes.len(), revision)?,
        (None, false) => (),
        _ => return Err(Error::Invalid("Missing or invalid budget version".into())),
    }
    ensure(
        index.rights.is_some() == (revision >= 92),
        "Missing or invalid permissions record version",
    )?;
    ensure(
        index.planned_impacts
            == (revision >= crate::impact::FIRST)
                .then(|| crate::impact::Planned::from_plans(&request.plans)),
        "Missing or inconsistent impact declarations in the index",
    )?;
    let originals = match (&index.originals_sha256, revision >= 101) {
        (Some(sha), true) => {
            ensure(
                entries.iter().any(|e| e == crate::original::FILE),
                "No original metadata list",
            )?;
            let raw = storage::read(&dir.join(crate::original::FILE), LIMIT)?;
            ensure(
                digest(sha) && hash(&raw) == *sha,
                "Original metadata list changed",
            )?;
            Some(crate::original::List::parse(&raw, revision >= 102)?)
        }
        (None, false) => None,
        _ => {
            return Err(Error::Invalid(
                "Missing or invalid original metadata list version".into(),
            ));
        }
    };
    if let Some(r) = &index.resume {
        ensure(
            revision >= 104
                && digest(&r.previous_index_sha256)
                && r.previous_index_sha256 != reference
                && digest(&r.previous_plan_sha256)
                && r.first_item >= 1
                && r.previous_items <= MAX_COUNT
                && r.first_item - 1 + request.plans.len() == r.previous_items,
            "Inconsistent session resume",
        )?;
        if let Some(p) = &r.prefix {
            ensure(
                first.origin().is_none()
                    && p.source_identity.as_deref().is_some_and(identity_text)
                    && p.expected_bytes == first.size
                    && p.bytes < first.size
                    && digest(&p.stream_sha256),
                "Inconsistent resume fragment",
            )?;
        }
    }
    let mut used = 0;
    let started = if let Some(stop) = &index.stop {
        ensure(
            index.schema == STOP_SCHEMA
                && revision >= 6
                && (revision >= 14 || !matches!(stop.reason, StopReason::WindowRequest))
                && stop.started_items <= request.plans.len()
                && (stop.prefix.is_none() || stop.started_items > 0)
                && stop.prefix.as_ref().is_none_or(|p| {
                    p.source_identity.is_some()
                        == (revision >= 104
                            && request.plans[stop.started_items - 1].origin().is_none())
                        && p.source_identity.as_deref().is_none_or(identity_text)
                })
                && (index.started_unix_ns..=index.finished_unix_ns)
                    .contains(&stop.recorded_unix_ns),
            "Inconsistent session stop",
        )?;
        stop.started_items
    } else {
        ensure(
            index.schema == SCHEMA
                && (revision >= 5
                    || (revision == 4 && !request.plans.iter().any(Plan::bytes_only))),
            "Unknown index version",
        )?;
        request.plans.len()
    };
    #[cfg(windows)]
    for n in 1..=started {
        held.add(&dir.join(format!("item-{n:04}")))?;
    }
    if let Some(p) = index.resume.as_ref().and_then(|r| r.prefix.as_ref())
        && started >= 1
        && index.items[0].error.is_none()
    {
        // The new copy must begin with the bytes kept by the stopped session.
        let input = storage::input(&dir.join("item-0001").join("source.bin"), modules::RAW_MAX)?;
        ensure(
            input.prefix_sha256(p.bytes, p.expected_bytes)?
                == (p.expected_bytes, p.stream_sha256.clone()),
            "The resumed copy does not start with the kept fragment",
        )?;
    }
    let item_deadline = index
        .stop
        .as_ref()
        .map_or(index.finished_unix_ns, |s| s.recorded_unix_ns);
    let prefix = index.stop.as_ref().and_then(|stop| stop.prefix.as_ref());
    let interrupted = usize::from(prefix.is_some());
    let skipped = request.plans.len() - started;
    ensure(
        digest(&index.plan_sha256)
            && index.case_id == first.case_id
            && index.session == first.session
            && digest(&index.program_sha256)
            && index.finished_unix_ns >= index.started_unix_ns
            && index.items.len() == request.plans.len()
            && entries.len() == started + 2 + usize::from(originals.is_some()),
        "Incomplete or inconsistent session index",
    )?;
    let mut observations = Vec::with_capacity(index.items.len());
    let mut short_observations = Vec::new();
    let mut copies = Vec::new();
    let mut failed = 0;
    let mut bytes_only = 0;
    let mut clock_unconfirmed = 0;
    let mut timezone_unconfirmed = 0;
    let mut library_search_unconfirmed = 0;
    let mut library_signature_unconfirmed = 0;
    let mut library_base_unconfirmed = 0;
    let mut library_version_unconfirmed = 0;
    let mut library_files_unconfirmed = 0;
    let mut library_visibility_unconfirmed = 0;
    let mut library_x64_unconfirmed = 0;
    let mut library_binding_unconfirmed = 0;
    let mut process_reference_unconfirmed = 0;
    let mut process_memory_unconfirmed = 0;
    let mut process_cpu_unconfirmed = 0;
    let mut process_counts_unconfirmed = 0;
    let mut pid_reuse_unconfirmed = 0;
    let mut ip_owner_unconfirmed = 0;
    let mut ip_pair_unconfirmed = 0;
    let mut edition_unconfirmed = 0;
    let mut cpu_groups_unconfirmed = 0;
    let mut volumes_unconfirmed = 0;
    let mut hotfixes_unconfirmed = 0;
    let mut offset_unconfirmed = 0;
    let mut process_observation_unconfirmed = 0;
    let mut timeline_unconfirmed = 0;
    let mut uptime_unconfirmed = 0;
    let mut table_retry_unconfirmed = 0;
    let mut tcp6_list_unconfirmed = 0;
    let mut udp6_list_unconfirmed = 0;
    let mut udp4_list_unconfirmed = 0;
    let mut tcp4_list_unconfirmed = 0;
    let mut run_list_unconfirmed = 0;
    let mut service_list_unconfirmed = 0;
    let mut library_list_unconfirmed = 0;
    let mut process_list_unconfirmed = 0;
    let mut os_version_unconfirmed = 0;
    let mut system_info_unconfirmed = 0;
    for (i, (row, p)) in index.items.iter().zip(&request.plans).enumerate() {
        let folder = format!("item-{:04}", i + 1);
        ensure(
            row.folder == folder && p.source_id == row.id && p.profile == row.profile,
            "Order or identifier changed",
        )?;
        let mut observation = Observation::planned(p, row);
        if i >= started {
            ensure(
                row.files.is_empty() && row.error.as_deref() == Some(SKIPPED),
                "Inconsistent not-started item",
            )?;
            observations.push(observation);
            continue;
        }
        ensure(entries.contains(&folder), "Item folder missing")?;
        let item = dir.join(folder);
        let files = stored(&item, p)?;
        ensure(files == row.files, "Session element changed")?;
        let plan = serde_json::to_vec_pretty(p)?;
        ensure(
            storage::read(&item.join("plan.json"), crate::JSON_LIMIT)? == plan,
            "Unlinked element plan",
        )?;
        let fragment = prefix.filter(|_| i + 1 == started);
        if row.error.is_some() || fragment.is_some() {
            let log: FailureLog = serde_json::from_slice(&crate::legacy::current(&storage::read(
                &item.join("failure.json"),
                LIMIT,
            )?))?;
            let payload = files.iter().find(|f| f.name == "source.bin");
            // stage writes the manifest only after a full readback. A later
            // write or sync can still fail, so allow it for a full payload.
            ensure(
                !files.iter().any(|f| f.name == "manifest.json")
                    || payload.is_some_and(|f| f.bytes == p.size),
                "Item manifest without complete data write",
            )?;
            let recorded = log.unix_ns.parse::<u128>().ok();
            let source_ok = if let Some(origin) = p.origin() {
                log.source == origin
            } else {
                log.source.rsplit(['/', '\\']).next() == Some(p.source_name.as_str())
            };
            ensure(
                source_ok
                    && !log.plan.trim().is_empty()
                    && recorded
                        .is_some_and(|t| (index.started_unix_ns..=item_deadline).contains(&t))
                    && log.version == index.version
                    && log.retained_bytes == payload.map(|f| f.bytes)
                    && row.error.as_deref() == Some(log.error.as_str()),
                "Inconsistent error origin",
            )?;
            observation.failure_unix_ns = recorded;
            if let Some(prefix) = fragment {
                // storage::observe polls before each whole reading. Only the
                // clock takes a second reading. Short writes are I/O errors.
                if p.origin().is_some() {
                    ensure(
                        prefix.bytes == 0 || (p.profile == crate::clock::LIVE && prefix.bytes == 8),
                        "Stop outside the Windows read boundary",
                    )?;
                }
                ensure(
                    files.len() == 3
                        && payload.is_some_and(|f| {
                            f.bytes == prefix.bytes && f.sha256 == prefix.stream_sha256
                        })
                        && prefix.expected_bytes == p.size
                        && prefix.bytes < p.size
                        && log.state == "interrupted"
                        && log.error == INTERRUPTED,
                    "Inconsistent fragment of the interrupted copy",
                )?;
                observation.state = "interrupted_prefix";
            } else {
                ensure(
                    !log.error.trim().is_empty()
                        && log.error != INTERRUPTED
                        && log.error != SKIPPED
                        && log.state == "incomplete",
                    "Inconsistent error record",
                )?;
                if p.origin().is_some()
                    && let Some(file) = payload.filter(|file| file.bytes < p.size)
                {
                    short_observations.push(ShortObservation {
                        item_id: row.folder.clone(),
                        retained_bytes: file.bytes,
                        expected_bytes: p.size,
                        sha256: file.sha256.clone(),
                    });
                }
                observation.state = "failed";
                failed += 1;
            }
        } else {
            let m = files
                .iter()
                .find(|f| f.name == "manifest.json")
                .ok_or_else(|| Error::Invalid("File manifest missing".into()))?;
            let mut result = verify(&item, &m.sha256)?;
            if let Some(list) = &originals
                && p.origin().is_none()
            {
                // One record per copied file, in item order. Live readings
                // have no original file and no record.
                let record = list.items.get(used);
                used += 1;
                ensure(
                    record.is_some_and(|o| {
                        o.folder == row.folder
                            && o.id == row.id
                            && o.path == result.manifest.source_path
                            && o.bytes == result.manifest.bytes
                            && result
                                .manifest
                                .source_mtime_unix_ns
                                .is_some_and(|t| o.pair.matches_unix_ns(t))
                    }),
                    "Original metadata list does not match the item",
                )?;
                result.original = record.map(|o| o.pair);
                result.original_security = record.and_then(|o| o.security.clone());
            }
            if result.plan.bytes_only() {
                bytes_only += 1;
            } else if result.plan.is_clock() {
                clock_unconfirmed += 1;
            } else if result.plan.is_zone() {
                timezone_unconfirmed += 1;
            } else if result.plan.is_system() {
                system_info_unconfirmed += 1;
            } else if result.plan.profile == crate::library_search::PROFILE {
                library_search_unconfirmed += 1;
            } else if result.plan.profile == crate::library_signature::PROFILE {
                library_signature_unconfirmed += 1;
            } else if result.plan.profile == crate::library_base::PROFILE {
                library_base_unconfirmed += 1;
            } else if result.plan.profile == crate::library_version::PROFILE {
                library_version_unconfirmed += 1;
            } else if result.plan.profile == crate::library_files::PROFILE {
                library_files_unconfirmed += 1;
            } else if result.plan.profile == crate::library_visibility::PROFILE {
                library_visibility_unconfirmed += 1;
            } else if result.plan.profile == crate::library_x64::PROFILE {
                library_x64_unconfirmed += 1;
            } else if result.plan.profile == crate::library_binding::PROFILE {
                library_binding_unconfirmed += 1;
            } else if result.plan.profile == crate::process_reference::PROFILE {
                process_reference_unconfirmed += 1;
            } else if result.plan.profile == crate::process_memory::PROFILE {
                process_memory_unconfirmed += 1;
            } else if result.plan.profile == crate::process_cpu::PROFILE {
                process_cpu_unconfirmed += 1;
            } else if result.plan.profile == crate::process_counts::PROFILE {
                process_counts_unconfirmed += 1;
            } else if result.plan.profile == crate::pid_reuse::PROFILE {
                pid_reuse_unconfirmed += 1;
            } else if result.plan.profile == crate::ip_owner::PROFILE {
                ip_owner_unconfirmed += 1;
            } else if result.plan.profile == crate::ip_pair::PROFILE {
                ip_pair_unconfirmed += 1;
            } else if result.plan.profile == crate::edition::PROFILE {
                edition_unconfirmed += 1;
            } else if result.plan.profile == crate::cpu_groups::PROFILE {
                cpu_groups_unconfirmed += 1;
            } else if result.plan.profile == crate::volumes::PROFILE {
                volumes_unconfirmed += 1;
            } else if result.plan.profile == crate::hotfixes::PROFILE {
                hotfixes_unconfirmed += 1;
            } else if result.plan.profile == crate::offset::PROFILE {
                offset_unconfirmed += 1;
            } else if result.plan.profile == crate::process_observation::PROFILE {
                process_observation_unconfirmed += 1;
            } else if result.plan.profile == crate::timeline::PROFILE {
                timeline_unconfirmed += 1;
            } else if result.plan.profile == crate::uptime::PROFILE {
                uptime_unconfirmed += 1;
            } else if result.plan.profile == crate::table_retry::PROFILE {
                table_retry_unconfirmed += 1;
            } else if result.plan.is_tcp6() {
                tcp6_list_unconfirmed += 1;
            } else if result.plan.is_udp6() {
                udp6_list_unconfirmed += 1;
            } else if result.plan.is_udp4() {
                udp4_list_unconfirmed += 1;
            } else if result.plan.is_tcp4() {
                tcp4_list_unconfirmed += 1;
            } else if result.plan.is_run_list() {
                run_list_unconfirmed += 1;
            } else if result.plan.is_service_list() {
                service_list_unconfirmed += 1;
            } else if result.plan.profile == crate::library_list::PROFILE {
                library_list_unconfirmed += 1;
            } else if result.plan.is_process_list() {
                process_list_unconfirmed += 1;
            } else if result.plan.is_version() {
                os_version_unconfirmed += 1;
            }
            ensure(
                result.manifest.program_sha256 == index.program_sha256
                    && result.manifest.version == index.version
                    && result.manifest.started_unix_ns >= index.started_unix_ns
                    && result.manifest.finished_unix_ns <= item_deadline,
                "Unlinked execution of a session element",
            )?;
            result.checks.reference = "matches_index_entry";
            if p.origin().is_none()
                && let Some(f) = files.iter().find(|f| f.name == "source.bin")
            {
                copies.push(CopiedFile {
                    item_id: row.id.clone(),
                    folder: row.folder.clone(),
                    source_path: result.manifest.source_path.clone(),
                    bytes: f.bytes,
                    sha256: f.sha256.clone(),
                });
            }
            observation.completed(result);
        }
        observations.push(observation);
    }
    ensure(
        originals.as_ref().is_none_or(|l| l.items.len() == used),
        "Extra entries in the original metadata list",
    )?;
    ensure(
        entries == names(dir, MAX_COUNT + 3)?,
        "Session folder changed",
    )?;
    #[cfg(windows)]
    held.check()?;
    Ok(Session {
        collection: request.scope()?,
        reference_sha256: None,
        process_filter: None,
        resume_check: None,
        ip_filter: None,
        publisher_filter: None,
        compare: None,
        comparisons: Vec::new(),
        short_observations,
        originals,
        scope: if index.stop.is_some() {
            "batch_stopped"
        } else if failed > 0 {
            "batch_incomplete"
        } else if request.collection.is_some()
            || bytes_only > 0
            || clock_unconfirmed > 0
            || timezone_unconfirmed > 0
            || system_info_unconfirmed > 0
            || library_search_unconfirmed > 0
            || library_signature_unconfirmed > 0
            || library_base_unconfirmed > 0
            || library_version_unconfirmed > 0
            || library_files_unconfirmed > 0
            || library_visibility_unconfirmed > 0
            || library_x64_unconfirmed > 0
            || library_binding_unconfirmed > 0
            || process_reference_unconfirmed > 0
            || process_memory_unconfirmed > 0
            || process_cpu_unconfirmed > 0
            || process_counts_unconfirmed > 0
            || pid_reuse_unconfirmed > 0
            || ip_owner_unconfirmed > 0
            || ip_pair_unconfirmed > 0
            || edition_unconfirmed > 0
            || cpu_groups_unconfirmed > 0
            || volumes_unconfirmed > 0
            || hotfixes_unconfirmed > 0
            || offset_unconfirmed > 0
            || process_observation_unconfirmed > 0
            || timeline_unconfirmed > 0
            || uptime_unconfirmed > 0
            || table_retry_unconfirmed > 0
            || tcp6_list_unconfirmed > 0
            || udp6_list_unconfirmed > 0
            || udp4_list_unconfirmed > 0
            || tcp4_list_unconfirmed > 0
            || run_list_unconfirmed > 0
            || service_list_unconfirmed > 0
            || library_list_unconfirmed > 0
            || process_list_unconfirmed > 0
            || os_version_unconfirmed > 0
        {
            "batch_limited"
        } else {
            "batch_matches_reference_only"
        },
        manifest_sha256: reference.to_owned(),
        matched: started
            - interrupted
            - failed
            - bytes_only
            - clock_unconfirmed
            - timezone_unconfirmed
            - system_info_unconfirmed
            - library_search_unconfirmed
            - library_signature_unconfirmed
            - library_base_unconfirmed
            - library_version_unconfirmed
            - library_files_unconfirmed
            - library_visibility_unconfirmed
            - library_x64_unconfirmed
            - library_binding_unconfirmed
            - process_reference_unconfirmed
            - process_memory_unconfirmed
            - process_cpu_unconfirmed
            - process_counts_unconfirmed
            - pid_reuse_unconfirmed
            - ip_owner_unconfirmed
            - ip_pair_unconfirmed
            - edition_unconfirmed
            - cpu_groups_unconfirmed
            - volumes_unconfirmed
            - hotfixes_unconfirmed
            - offset_unconfirmed
            - process_observation_unconfirmed
            - timeline_unconfirmed
            - uptime_unconfirmed
            - table_retry_unconfirmed
            - tcp6_list_unconfirmed
            - udp6_list_unconfirmed
            - udp4_list_unconfirmed
            - tcp4_list_unconfirmed
            - run_list_unconfirmed
            - service_list_unconfirmed
            - library_list_unconfirmed
            - process_list_unconfirmed
            - os_version_unconfirmed,
        library_search_unconfirmed,
        library_signature_unconfirmed,
        library_base_unconfirmed,
        library_version_unconfirmed,
        library_files_unconfirmed,
        library_visibility_unconfirmed,
        library_x64_unconfirmed,
        library_binding_unconfirmed,
        process_reference_unconfirmed,
        process_memory_unconfirmed,
        process_cpu_unconfirmed,
        process_counts_unconfirmed,
        pid_reuse_unconfirmed,
        ip_owner_unconfirmed,
        ip_pair_unconfirmed,
        edition_unconfirmed,
        cpu_groups_unconfirmed,
        volumes_unconfirmed,
        hotfixes_unconfirmed,
        offset_unconfirmed,
        process_observation_unconfirmed,
        timeline_unconfirmed,
        uptime_unconfirmed,
        table_retry_unconfirmed,
        tcp6_list_unconfirmed,
        udp6_list_unconfirmed,
        udp4_list_unconfirmed,
        tcp4_list_unconfirmed,
        run_list_unconfirmed,
        service_list_unconfirmed,
        library_list_unconfirmed,
        process_list_unconfirmed,
        os_version_unconfirmed,
        system_info_unconfirmed,
        timezone_unconfirmed,
        clock_unconfirmed,
        skipped,
        interrupted,
        bytes_only,
        failed,
        observations,
        index,
        copies,
    })
}

fn render(r: &Session, program_sha256: &str, generated: u128, version: &str) -> Result<String> {
    use crate::report::escape;
    let revision = crate::lab_revision(version)?;
    let show_case = revision >= 9;
    let title = if r.index.stop.is_some() {
        "Session stopped · incomplete"
    } else if r.failed > 0 {
        "Session incomplete"
    } else if r.collection.is_some() {
        "Completion of the full profile scope is not confirmed"
    } else if r.limited() {
        "Session with limited content check"
    } else {
        "Session matches the given reference"
    };
    let (begin, end) = include_str!("report.html")
        .split_once("<!--body-->")
        .expect("template");
    let mut html = format!(
        "{begin}<h1>{title}</h1><p>Case {} · session {}</p><p class=warning>Matches reference · {}. Bytes only · {}. Errors · {}. Lab check without authentication of the source or handovers.</p>",
        escape(&r.index.case_id),
        escape(&r.index.session),
        r.matched,
        r.bytes_only,
        r.failed
    );
    if let Some(sha) = &r.reference_sha256 {
        ensure(
            revision >= 237,
            "Report version does not support the registry",
        )?;
        html.push_str(&format!("<h2>Registry outside the session</h2><p>Entry SHA-256 <code>{sha}</code>. Match with the entry checked. The origin of the given checksum needs separate confirmation.</p>"));
    }
    if let Some(warning) = r.rights_warning() {
        html.push_str(&format!("<p class=warning role=alert>{warning}</p>"));
    }
    for c in &r.comparisons {
        html.push_str(&c.html());
    }
    html.push_str("<dl>");
    if let Some(q) = &r.compare {
        html.push_str(&format!("<dt>Autostart state comparison</dt><dd><code>{}</code> · the first item is the earlier state, the second the later one. Both reads remain below in full. The comparison is built from the saved source.bin files.</dd>",escape(q)));
    }
    if let Some(q) = &r.process_filter {
        html.push_str(&format!("<dt>Process filter</dt><dd><code>{}</code> · standalone lists only, without the tree. ASCII letters are case-insensitive, other characters are literal. Other modules remain in full. No hits does not rule out activity.</dd>",escape(q)));
    }
    if let Some(q) = &r.publisher_filter {
        html.push_str(&format!("<dt>Publisher filter</dt><dd><code>{}</code> · hides from the view only entries whose publisher was confirmed by Windows on the examined computer and whose name is shown in full. Names are literal and case-sensitive. Hidden entries remain in the report in a collapsed part and in the source data. Entries without a signature, or with a rejected, conflicting or unchecked signature, are always visible. Hiding does not mean the file is safe.</dd>",escape(q)));
    }
    if let Some(q) = &r.ip_filter {
        html.push_str(&format!("<dt>IP table filter · family, protocol, port, PID</dt><dd><code>{}</code> · * means any value. Local or remote port. The filter applies only to TCP and UDP tables. Comparisons and other modules remain in full. No hits does not rule out activity.</dd>",escape(q)));
    }
    if r.library_search_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>DLL searches without independent confirmation</dt><dd>{}</dd>",
            r.library_search_unconfirmed
        ));
    }
    if r.library_signature_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>DLL signature assessments without independent confirmation</dt><dd>{}</dd>",
            r.library_signature_unconfirmed
        ));
    }
    if r.library_base_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>DLL base assessments without independent confirmation</dt><dd>{}</dd>",
            r.library_base_unconfirmed
        ));
    }
    if r.library_version_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>DLL version assessments without independent confirmation</dt><dd>{}</dd>",
            r.library_version_unconfirmed
        ));
    }
    if r.library_files_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>DLL file assessments without independent confirmation</dt><dd>{}</dd>",
            r.library_files_unconfirmed
        ));
    }
    if r.library_visibility_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>DLL visibility assessments without independent confirmation</dt><dd>{}</dd>",
            r.library_visibility_unconfirmed
        ));
    }
    if r.library_x64_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>x64 module comparisons without independent confirmation</dt><dd>{}</dd>",
            r.library_x64_unconfirmed
        ));
    }
    if r.library_binding_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>DLL links without independent confirmation</dt><dd>{}</dd>",
            r.library_binding_unconfirmed
        ));
    }
    if r.process_reference_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Inventory comparisons without independent confirmation</dt><dd>{}</dd>",
            r.process_reference_unconfirmed
        ));
    }
    if r.process_memory_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Process memory without independent confirmation</dt><dd>{}</dd>",
            r.process_memory_unconfirmed
        ));
    }
    if r.process_cpu_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Process CPU times without independent confirmation</dt><dd>{}</dd>",
            r.process_cpu_unconfirmed
        ));
    }
    if r.process_counts_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Process counter pairs without independent confirmation</dt><dd>{}</dd>",
            r.process_counts_unconfirmed
        ));
    }
    if r.pid_reuse_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Process list comparisons without independent confirmation</dt><dd>{}</dd>",
            r.pid_reuse_unconfirmed
        ));
    }
    if r.ip_owner_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>PID links without independent confirmation</dt><dd>{}</dd>",
            r.ip_owner_unconfirmed
        ));
    }
    if r.ip_pair_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Offline comparisons without independent confirmation</dt><dd>{}</dd>",
            r.ip_pair_unconfirmed
        ));
    }
    if r.edition_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Unconfirmed edition and installation type samples</dt><dd>{}</dd>",
            r.edition_unconfirmed
        ));
    }
    if r.uptime_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Unconfirmed uptime samples</dt><dd>{}</dd>",
            r.uptime_unconfirmed
        ));
    }
    if r.volumes_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Unconfirmed volume samples</dt><dd>{}</dd>",
            r.volumes_unconfirmed
        ));
    }
    if r.hotfixes_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Unconfirmed update samples</dt><dd>{}</dd>",
            r.hotfixes_unconfirmed
        ));
    }
    if r.offset_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Unconfirmed clock comparison samples</dt><dd>{}</dd>",
            r.offset_unconfirmed
        ));
    }
    if r.process_observation_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Unconfirmed process observations</dt><dd>{}</dd>",
            r.process_observation_unconfirmed
        ));
    }
    if r.timeline_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Unconfirmed timeline samples</dt><dd>{}</dd>",
            r.timeline_unconfirmed
        ));
    }
    if r.cpu_groups_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Unconfirmed processor group samples</dt><dd>{}</dd>",
            r.cpu_groups_unconfirmed
        ));
    }
    if r.table_retry_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Unconfirmed table read simulations</dt><dd>{}</dd>",
            r.table_retry_unconfirmed
        ));
    }
    if r.tcp6_list_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Unconfirmed TCP IPv6 lists</dt><dd>{}</dd>",
            r.tcp6_list_unconfirmed
        ));
    }
    if r.udp6_list_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Unconfirmed UDP IPv6 lists</dt><dd>{}</dd>",
            r.udp6_list_unconfirmed
        ));
    }
    if r.udp4_list_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Unconfirmed UDP IPv4 lists</dt><dd>{}</dd>",
            r.udp4_list_unconfirmed
        ));
    }
    if r.tcp4_list_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Unconfirmed TCP IPv4 lists</dt><dd>{}</dd>",
            r.tcp4_list_unconfirmed
        ));
    }
    if r.run_list_unconfirmed > 0 {
        let lists = || r.observations.iter().filter_map(|o| o.run_list.as_ref());
        let keys = if lists().any(|s| s.is_tasks()) {
            "scheduled task"
        } else if lists().any(|s| s.is_services()) {
            "startup service"
        } else if lists().any(|s| s.is_shellex()) {
            "shell extension"
        } else if lists().any(|s| s.is_publisher()) {
            "publisher check"
        } else if lists().any(|s| s.is_startup()) {
            "autostart"
        } else if lists().any(|s| s.has_keys()) {
            "Run and RunOnce"
        } else {
            "Run"
        };
        html.push_str(&format!(
            "<dt>Unconfirmed {keys} lists</dt><dd>{}</dd>",
            r.run_list_unconfirmed
        ));
    }
    if r.service_list_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Unconfirmed service lists</dt><dd>{}</dd>",
            r.service_list_unconfirmed
        ));
    }
    if r.library_list_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Unconfirmed DLL lists</dt><dd>{}</dd>",
            r.library_list_unconfirmed
        ));
    }
    if r.process_list_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Unconfirmed process lists</dt><dd>{}</dd>",
            r.process_list_unconfirmed
        ));
    }
    if r.os_version_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>{} of the Windows version without independent confirmation</dt><dd>{}</dd>",
            if r.index
                .items
                .iter()
                .any(|o| o.profile == crate::os_version::LIVE)
            {
                "Reads"
            } else {
                "Samples"
            },
            r.os_version_unconfirmed
        ));
    }
    if r.system_info_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>System samples without independent confirmation</dt><dd>{}</dd>",
            r.system_info_unconfirmed
        ));
    }
    if r.timezone_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Time zones without independent confirmation</dt><dd>{}</dd>",
            r.timezone_unconfirmed
        ));
    }
    if r.clock_unconfirmed > 0 {
        html.push_str(&format!(
            "<dt>Time observations without independent confirmation</dt><dd>{}</dd>",
            r.clock_unconfirmed
        ));
    }
    if let Some(b) = &r.index.budget {
        html.push_str(&format!("<dt>Space before writing</dt><dd>{}. Point-in-time measurement, without reservation and without a later report.</dd>",b.detail()));
        for line in b.lines() {
            html.push_str(&format!("<dt>Plan budget</dt><dd>{}</dd>", escape(&line)));
        }
    }
    if let Some(list) = &r.originals {
        html.push_str("<dt>Original metadata before and after copy</dt><dd>");
        // The rights column came with RC-09. A lab.101 report must be reproduced byte for byte.
        let security = revision >= 102;
        html.push_str(&escape(&r.originals_line(security).unwrap_or_default()));
        html.push_str(". FILE_BASIC_INFO read from the source handle before the first byte and after the reread. The program does not set the times of the original. The system itself may change the access time on read, so it is only noted.");
        if security {
            html.push_str(" The permissions description (owner, group, DACL, no SACL) is read once from the same object. Access denied on read (code 5) means an unknown list, not an empty one.");
        }
        if !list.items.is_empty() {
            html.push_str("<table><tr><th>Item<th>Source<th>Created UTC<th>Written UTC<th>Changed UTC<th>Access before<th>Access after<th>Attributes");
            if security {
                html.push_str("<th>Permissions");
            }
            for o in &list.items {
                let (b, a) = (&o.pair.before, &o.pair.after);
                html.push_str(&format!(
                    "<tr><td>{}<td><code>{}</code><td>{}<td>{}<td>{}<td>{}<td>{}<td>{}",
                    escape(&o.folder),
                    escape(&o.path),
                    crate::original::utc(b.creation),
                    crate::original::utc(b.last_write),
                    crate::original::utc(b.change),
                    crate::original::utc(b.last_access),
                    crate::original::utc(a.last_access),
                    crate::original::attribute_names(b.attributes),
                ));
                if security {
                    html.push_str("<td>");
                    html.push_str(&o.security.as_ref().map_or_else(
                        || "not recorded (version before RC-09)".to_owned(),
                        |s| escape(&s.label()),
                    ));
                }
            }
            html.push_str("</table>");
        }
        html.push_str("</dd>");
    }
    if let Some(rows) = &r.index.planned_impacts {
        html.push_str("<dt>Planned impact on the computer</dt><dd>Also applies to skipped items. The actual run is described separately.<ol>");
        for row in rows {
            html.push_str(&format!("<li>{}</li>", escape(&row.line())));
        }
        html.push_str("</ol></dd>");
    }
    if let Some(rights) = r.index.rights {
        html.push_str(&format!(
            "<dt>DiFiro rights during writing</dt><dd>{}. Does not apply to the program that created the imported files.</dd>",
            rights.detail()
        ));
    }
    if let Some(stop) = &r.index.stop {
        let cause = match stop.reason {
            StopReason::WindowRequest => "Stop requested from the window",
            StopReason::MarkerPresent => "Stop marker detected",
            StopReason::MarkerUnavailable => "Cannot confirm the marker state",
        };
        html.push_str(&format!(
            "<dt>{cause}</dt><dd>Interrupted · {}. Not started · {}.</dd>",
            r.interrupted, r.skipped
        ));
    }
    if let Some(resume) = &r.index.resume {
        let fragment = match &resume.prefix {
            Some(p) => format!(
                " Before copying, the first file had the same identity, size {} B and beginning {} B with SHA-256 <code>{}</code> as in the previous session. The copy was made anew in full.",
                p.expected_bytes,
                p.bytes,
                escape(&p.stream_sha256)
            ),
            None => String::new(),
        };
        let link = if r.resume_check.is_some() {
            "Link to the previous session checked."
        } else {
            "Checking the link to the previous session requires check-resume with its folder and checksum."
        };
        html.push_str(&format!(
            "<dt>Session resume</dt><dd>Items {}–{} of {} from the previous session with index SHA-256 <code>{}</code>. The previous folder was only read.{fragment} {link}</dd>",
            resume.first_item,
            resume.previous_items,
            resume.previous_items,
            escape(&resume.previous_index_sha256)
        ));
    }
    for (row, observation) in r.index.items.iter().zip(&r.observations) {
        let profile = modules::resolve(&row.profile)?.descriptor();
        let status = match row.error.as_deref() {
            Some(SKIPPED) => SKIPPED.into(),
            Some(INTERRUPTED) => {
                let prefix = r
                    .index
                    .stop
                    .as_ref()
                    .and_then(|s| s.prefix.as_ref())
                    .ok_or_else(|| Error::Invalid("No fragment description".into()))?;
                format!(
                    "<strong>Copying interrupted</strong>. Kept {} of {} B from the start of the file. Fragment SHA-256 <code>{}</code>",
                    prefix.bytes,
                    prefix.expected_bytes,
                    escape(&prefix.stream_sha256)
                )
            }
            Some(e) => format!("<strong role=alert>Error · {}</strong>", escape(e)),
            None if observation
                .ip_view
                .as_ref()
                .is_some_and(filter::View::hidden_all) =>
            {
                "All entries outside the filter.".into()
            }
            None if observation.edition.is_some() => observation.edition.as_ref().unwrap().html(),
            None if observation.uptime.is_some() => observation.uptime.as_ref().unwrap().html(),
            None if observation.volumes.is_some() => observation.volumes.as_ref().unwrap().html(),
            None if observation.hotfixes.is_some() => observation.hotfixes.as_ref().unwrap().html(),
            None if observation.offset.is_some() => observation.offset.as_ref().unwrap().html(),
            None if observation.process_observation.is_some() => {
                observation.process_observation.as_ref().unwrap().html()
            }
            None if observation.timeline.is_some() => observation.timeline.as_ref().unwrap().html(),
            None if observation.cpu_groups.is_some() => {
                observation.cpu_groups.as_ref().unwrap().html()
            }
            None if observation.library_search.is_some() => {
                observation.library_search.as_ref().unwrap().html()
            }
            None if observation.library_signature.is_some() => {
                observation.library_signature.as_ref().unwrap().html()
            }
            None if observation.library_base.is_some() => {
                observation.library_base.as_ref().unwrap().html()
            }
            None if observation.library_version.is_some() => {
                observation.library_version.as_ref().unwrap().html()
            }
            None if observation.library_files.is_some() => {
                observation.library_files.as_ref().unwrap().html()
            }
            None if observation.library_visibility.is_some() => {
                observation.library_visibility.as_ref().unwrap().html()
            }
            None if observation.library_x64.is_some() => {
                observation.library_x64.as_ref().unwrap().html()
            }
            None if observation.library_binding.is_some() => {
                observation.library_binding.as_ref().unwrap().html()
            }
            None if observation.process_reference.is_some() => {
                observation.process_reference.as_ref().unwrap().html()
            }
            None if observation.process_memory.is_some() => {
                observation.process_memory.as_ref().unwrap().html()
            }
            None if observation.process_cpu.is_some() => {
                observation.process_cpu.as_ref().unwrap().html()
            }
            None if observation.process_counts.is_some() => {
                observation.process_counts.as_ref().unwrap().html()
            }
            None if observation.pid_reuse.is_some() => {
                observation.pid_reuse.as_ref().unwrap().html()
            }
            None if observation.ip_owner.is_some() => observation.ip_owner.as_ref().unwrap().html(),
            None if observation.ip_pair.is_some() => observation.ip_pair.as_ref().unwrap().html(),
            None => match (
                &observation.timezone,
                &observation.clock_interval,
                &observation.system_info,
                &observation.os_version,
                &observation.process_list,
                &observation.library_list,
                &observation.service_list,
                &observation.run_list,
                &observation.table_retry,
                &observation.tcp6_list,
                &observation.udp6_list,
                &observation.udp4_list,
                &observation.tcp4_list,
            ) {
                (.., Some(t)) => t.html(),
                (.., Some(u), _) => u.html(),
                (.., Some(u), _, _) => u.html(),
                (.., Some(t), _, _, _) => t.html(),
                (.., Some(t), _, _, _, _) => t.html(),
                (.., Some(r), _, _, _, _, _) => r.html_view(
                    observation
                        .publisher_view
                        .as_ref()
                        .map_or(&[], |v| v.hidden()),
                ),
                (.., Some(s), _, _, _, _, _, _) => s.html(),
                (_, _, _, _, _, Some(l), ..) => l.html(),
                (_, _, _, _, Some(p), ..) => p.html_with_tree(observation.process_tree.as_ref()),
                (_, _, _, Some(v), ..) => format!(
                    "<strong>{}</strong><br>{}",
                    escape(&v.summary()),
                    v.locator()
                ),
                (_, _, Some(s), ..) => format!(
                    "<strong>{}</strong><br>{}",
                    escape(&s.summary()),
                    s.locator()
                ),
                (Some(zone), ..) => format!(
                    "<strong>{}</strong><br>{}",
                    escape(&zone.summary()),
                    zone.locator()
                ),
                (_, Some(c), ..) => format!(
                    "<strong>{}</strong><br>{}",
                    escape(&c.summary()),
                    c.locator()
                ),
                _ if row.profile == modules::RAW => crate::report::BYTE_NOTICE.into(),
                _ => "Matches reference".into(),
            },
        };
        let status = match (&observation.process_view, &r.process_filter) {
            (Some(v), Some(q)) => format!("<strong>{}</strong><br>{status}", escape(&v.summary(q))),
            _ => status,
        };
        let status = match (&observation.publisher_view, &r.publisher_filter) {
            (Some(v), Some(q)) => format!("<strong>{}</strong><br>{status}", escape(&v.summary(q))),
            _ => status,
        };
        let status = match (&observation.ip_view, &r.ip_filter) {
            (Some(v), Some(q)) => format!("<strong>{}</strong><br>{status}", escape(&v.summary(q))),
            _ => status,
        };
        let source = &observation.source;
        html.push_str(&format!(
            "<dt id='{}'>{}</dt><dd>{} · {}<br>{status}<br>Source from the plan · {} / {} · {} B",
            row.folder,
            escape(&row.id),
            escape(profile.name),
            if row.files.is_empty() {
                "no folder".into()
            } else {
                escape(&row.folder)
            },
            escape(&source.host),
            escape(&source.name),
            source.expected_bytes
        ));
        if revision >= 33
            && let Some(short) = r
                .short_observations
                .iter()
                .find(|s| s.item_id == row.folder)
        {
            html.push_str(&format!("<br>{}", escape(&short.summary())));
        }
        if let Some(file) = row.files.iter().find(|f| f.name == "source.bin") {
            html.push_str(&format!(
                "<br>Kept bytes · {}/source.bin · {} B<br>SHA-256 <code>{}</code>",
                row.folder, file.bytes, file.sha256
            ));
        }
        if show_case {
            let item = case::iri(&format!("{}{}", case::base(r), row.folder));
            html.push_str(&format!("<br>CASE item <code>{item}</code>"));
        }
        html.push_str("</dd>");
    }
    if let Some(scope) = &r.collection {
        ensure(revision >= 299, "Report version does not support profiles")?;
        html.push_str(&format!(
            "<dt>Collection profile</dt><dd><pre>{}</pre></dd>",
            escape(&scope.summary())
        ));
    }
    if show_case {
        html.push_str(&format!("<dt>Link to CASE 1.4.0 export</dt><dd>Session identifier <code>{}</code>. Export is optional.</dd>",case::iri(&format!("{}session",case::base(r)))));
    }
    html.push_str(&format!(
        "</dl><h2>Report origin</h2><p>Session index SHA-256</p><code>{}</code><p>Plan SHA-256</p><code>{}</code><p>To check the report, use the .html.json file and the separately kept checksums of the index and the report record.</p><details><summary>Observations and sources</summary><pre>{}</pre></details><details><summary>Index and checksums</summary><pre>{}</pre></details><footer>DiFiro {version} · creation time by the local clock (ns since Unix epoch) {generated}<br>Generator SHA-256 <code>{program_sha256}</code></footer>{end}",
        r.manifest_sha256, r.index.plan_sha256, escape(&serde_json::to_string_pretty(&r.observations)?), escape(&serde_json::to_string_pretty(&r.index)?)
    ));
    Ok(html)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Trigger at a precise boundary, independent of OS thread scheduling.
    fn scenario(trigger: usize, missing: bool, test: impl FnOnce(&Path, Session)) {
        let tmp = std::env::temp_dir().join(format!(
            "difiro-{}-{}-{}",
            std::process::id(),
            trigger,
            now().unwrap()
        ));
        storage::new_dir(&tmp).unwrap();
        let base = tmp.join("in");
        let out = tmp.join("out");
        storage::new_dir(&base).unwrap();
        let plan = tmp.join("request.json");
        let plans: Vec<_>=["a","b","c"].into_iter().map(|name|{
            if !missing || name!="a" {
                fs::write(base.join(name),vec![42;131073]).unwrap();
            }
            json!({"case_id":"lab","session":"s","operator":"test","host":"lab","authority":"lab",
                "source_id":name,"source_name":name,"size":131073,"profile":modules::RAW})
        }).collect();
        fs::write(
            &plan,
            serde_json::to_vec(&json!({"schema":SCHEMA,"plans":plans})).unwrap(),
        )
        .unwrap();
        let mut calls = 0;
        let r = collect_until(&base, &plan, &out, None, None, &mut || {
            calls += 1;
            (calls == trigger).then_some(StopReason::MarkerPresent)
        })
        .unwrap();
        assert_eq!(calls, trigger);
        assert_eq!(r.scope, "batch_stopped");
        fs::rename(&base, tmp.join("offline")).unwrap();
        let again = review(&out, &r.manifest_sha256).unwrap();
        assert_eq!(again.scope, "batch_stopped");
        test(&out, again);
        fs::remove_dir_all(tmp).unwrap();
    }
    // RUN-10. A publisher filter changes the view. The report keeps every entry.
    #[test]
    fn publisher_view_hides_rows_but_keeps_them_in_the_report() {
        let tmp = std::env::temp_dir().join(format!(
            "difiro-publisher-{}-{}",
            std::process::id(),
            now().unwrap()
        ));
        storage::new_dir(&tmp).unwrap();
        let (base, out, plan) = (tmp.join("in"), tmp.join("out"), tmp.join("request.json"));
        storage::new_dir(&base).unwrap();
        let raw = crate::run_list::publisher_lab_frame();
        fs::write(base.join("publisher.bin"), &raw).unwrap();
        fs::write(
            &plan,
            serde_json::to_vec(
                &json!({"schema":SCHEMA,"plans":[{"case_id":"lab","session":"s",
                "operator":"test","host":"lab","authority":"lab","source_id":"R95",
                "source_name":"publisher.bin","size":raw.len(),"sha256":hash(&raw),
                "profile":crate::run_list::PUBLISHER}]}),
            )
            .unwrap(),
        )
        .unwrap();
        let anchor = collect(&base, &plan, &out).unwrap().manifest_sha256;
        let open = || review(&out, &anchor).unwrap();
        let page = |r: &Session| render(r, &"0".repeat(64), 1, VERSION).unwrap();
        let names = [
            "embedded.exe",
            "catalog.dll",
            "plain.exe",
            "tampered.exe",
            "selfsigned.exe",
            "missing.exe",
            "denied.exe",
            "busy.exe",
            "locked.exe",
        ];
        const HIDDEN: &str = "<details><summary>Hidden in view";
        let full = page(&open());
        assert!(names.iter().all(|n| full.contains(n)) && !full.contains(HIDDEN));
        assert!(!full.contains("Publisher filter"));

        let all = open().filtered("hide-publisher=*").unwrap();
        let html = page(&all);
        let (visible, kept) = html.split_once(HIDDEN).unwrap();
        assert!(visible.contains("Publisher filter</dt><dd><code>hide-publisher=*</code>"));
        assert!(visible.contains("showing 7 of 9 · hidden ones remain in the report"));
        for (i, name) in names.iter().enumerate() {
            // Hidden rows leave the visible table and stay in the same file.
            assert_eq!(visible.contains(name), i > 1, "{name}");
            assert!(kept.contains(name), "{name}");
        }
        assert!(kept.starts_with(" · 2 · publisher confirmed. Entries remain in the report."));
        // The session text for CLI and GUI names the hidden count and keeps the gaps.
        let text: String = all.process_summaries().map(|(_, t)| t).collect();
        assert!(text.contains("Publisher filter hide-publisher=* · showing 7 of 9"));
        assert!(text.contains("Hidden in view · 2 · publisher confirmed"));
        assert!(text.contains("selfsigned.exe") && !text.contains("embedded.exe"));

        // A name from a rejected certificate never hides its entry.
        let fake = open()
            .filtered("hide-publisher=Microsoft Corporation")
            .unwrap();
        let html = page(&fake);
        assert!(html.contains("showing 9 of 9") && !html.contains(HIDDEN));
        let one = page(&open().filtered("hide-publisher=Lab Publisher").unwrap());
        assert!(one.contains("showing 7 of 9") && one.contains(HIDDEN));
        let none = page(&open().filtered("hide-publisher=lab publisher").unwrap());
        assert!(none.contains("showing 9 of 9") && !none.contains(HIDDEN));
        for bad in ["hide-publisher=", "hide-publisher=*|x", "hide-publisher= x"] {
            assert!(open().filtered(bad).is_err(), "{bad}");
        }

        // The receipt names the filter, and the check rebuilds the same view from the session.
        let view = tmp.join("view.html");
        let (_, result) = provenance::Format::Html
            .publish_view(&out, &anchor, &view, Some("hide-publisher=*"))
            .unwrap();
        let receipt = result.unwrap().receipt;
        let sidecar = fs::read(tmp.join("view.html.json")).unwrap();
        let saved: serde_json::Value = serde_json::from_slice(&sidecar).unwrap();
        let text = String::from_utf8(sidecar).unwrap();
        assert!(text.contains("session_html_publisher_view/1"));
        assert!(text.contains("hide-publisher=*"), "{saved}");
        let check = || provenance::Format::Html.check(&out, &anchor, &view, &receipt);
        let (checked, _) = check().unwrap();
        assert_eq!(
            checked.publisher_filter.as_deref(),
            Some("hide-publisher=*")
        );
        let saved_html = fs::read_to_string(&view).unwrap();
        assert!(names.iter().all(|n| saved_html.contains(n)));
        // A report with the hidden rows cut out is not the report of this receipt.
        let (head, tail) = saved_html.split_once(HIDDEN).unwrap();
        let (_, rest) = tail.split_once("</details>").unwrap();
        fs::write(&view, format!("{head}{rest}")).unwrap();
        assert!(check().is_err());
        fs::write(&view, &saved_html).unwrap();
        assert!(check().is_ok());

        // The full report has its own receipt and no filter. The source stays as collected.
        let plain = tmp.join("plain.html");
        let (_, result) = provenance::Format::Html
            .publish(&out, &anchor, &plain)
            .unwrap();
        let plain_receipt = result.unwrap().receipt;
        let text = fs::read_to_string(tmp.join("plain.html.json")).unwrap();
        assert!(!text.contains("publisher_filter") && !text.contains("publisher_view"));
        assert!(
            provenance::Format::Html
                .check(&out, &anchor, &plain, &plain_receipt)
                .is_ok()
        );
        assert!(
            provenance::Format::Html
                .check(&out, &anchor, &plain, &receipt)
                .is_err()
        );
        assert_eq!(fs::read(out.join("item-0001/source.bin")).unwrap(), raw);
        let case = tmp.join("view.jsonld");
        assert!(
            provenance::Format::Case
                .publish_view(&out, &anchor, &case, Some("hide-publisher=*"))
                .is_err()
        );
        fs::remove_dir_all(tmp).unwrap();
    }
    #[test]
    fn comparison_names_changed_removed_and_unread_in_every_view() {
        use crate::run_list::{FIRST, LATER, MACHINE_FULL, machine_frame, run64, sz};
        let tmp = std::env::temp_dir().join(format!(
            "difiro-compare-{}-{}",
            std::process::id(),
            now().unwrap()
        ));
        storage::new_dir(&tmp).unwrap();
        let (base, out, plan) = (tmp.join("in"), tmp.join("out"), tmp.join("request.json"));
        storage::new_dir(&base).unwrap();
        let (old, new) = (sz(r"C:\Lab\stary.exe"), sz(r"C:\Lab\nowy.exe"));
        let frames = [
            run64(FIRST, &[("Atlas", 1, &old), ("Znika", 1, &old)]),
            run64(LATER, &[("Atlas", 1, &new)]),
            machine_frame(
                LATER + 600_000_000,
                [(2, 0, &[]), (5, 0, &[]), (2, 0, &[]), (2, 0, &[])],
            ),
        ];
        let plans: Vec<_> = frames
            .iter()
            .zip(["BEFORE", "AFTER", "DENIED"])
            .chain([(&vec![0; 104], "CUT")])
            .map(|(raw, id)| {
                let name = format!("{id}.bin");
                fs::write(base.join(&name), raw).unwrap();
                json!({"case_id":"lab","session":"s","operator":"test","host":"lab",
                    "authority":"lab","source_id":id,"source_name":name,"size":raw.len(),
                    "sha256":hash(raw),"profile":MACHINE_FULL})
            })
            .collect();
        fs::write(
            &plan,
            serde_json::to_vec(&json!({"schema":SCHEMA,"plans":plans})).unwrap(),
        )
        .unwrap();
        let anchor = collect(&base, &plan, &out).unwrap().manifest_sha256;
        let open = || review(&out, &anchor).unwrap();
        let text = |q: &str| {
            let r = open().viewed(&out, q).unwrap();
            let all: Vec<_> = r
                .comparison_summaries()
                .map(|(a, b)| format!("{a} {b}"))
                .collect();
            all.join("\n")
        };
        assert!(text("compare=BEFORE,AFTER").contains(
            "item-0001 → item-0002 Autostart state comparison · Computer Run and RunOnce · changed 1 · removed 1 · added 0 · not determined due to missing read 0"
        ));
        let denied = text("compare=BEFORE,DENIED");
        assert!(
            denied
                .contains("changed 0 · removed 0 · added 0 · not determined due to missing read 2")
        );
        let failed = text("compare=BEFORE,CUT");
        assert!(failed.contains("not determined due to missing read 2"));
        assert!(failed.contains("Item ended with an error"));
        for bad in [
            "compare=",
            "compare=*",
            "compare=BEFORE",
            "compare=BEFORE,BEFORE",
            "compare=BEFORE,MISSING",
            "compare=BEFORE,AFTER,DENIED",
        ] {
            assert!(open().viewed(&out, bad).is_err(), "{bad}");
        }

        // The receipt names the query, and the check compares the same sources again.
        let query = "compare=BEFORE,AFTER";
        let view = tmp.join("view.html");
        let (_, result) = provenance::Format::Html
            .publish_view(&out, &anchor, &view, Some(query))
            .unwrap();
        let receipt = result.unwrap().receipt;
        let sidecar = fs::read_to_string(tmp.join("view.html.json")).unwrap();
        assert!(sidecar.contains("session_html_compare_view/1") && sidecar.contains(query));
        assert!(sidecar.contains("difiro.run_compare/1"));
        let check = || provenance::Format::Html.check(&out, &anchor, &view, &receipt);
        assert_eq!(check().unwrap().0.compare.as_deref(), Some(query));
        let html = fs::read_to_string(&view).unwrap();
        for part in ["Changed", "Removed", "stary.exe", "nowy.exe", query] {
            assert!(html.contains(part), "{part}");
        }
        fs::write(&view, html.replacen("Removed", "Changed", 1)).unwrap();
        assert!(check().is_err());
        fs::write(&view, &html).unwrap();
        assert!(check().is_ok());

        // The plain report knows nothing about a comparison. The sources stay as collected.
        let plain = tmp.join("plain.html");
        let (_, result) = provenance::Format::Html
            .publish(&out, &anchor, &plain)
            .unwrap();
        assert!(result.is_ok());
        let sidecar = fs::read_to_string(tmp.join("plain.html.json")).unwrap();
        assert!(!sidecar.contains("compare"));
        assert!(
            !fs::read_to_string(&plain)
                .unwrap()
                .contains("Autostart state comparison")
        );
        for (i, raw) in frames.iter().enumerate() {
            assert_eq!(
                &fs::read(out.join(format!("item-000{}/source.bin", i + 1))).unwrap(),
                raw
            );
        }
        assert!(
            provenance::Format::Case
                .publish_view(&out, &anchor, &tmp.join("v.jsonld"), Some(query))
                .is_err()
        );
        // A source changed after the session check is never compared.
        let r = open();
        fs::write(out.join("item-0002/source.bin"), &frames[0]).unwrap();
        assert!(r.viewed(&out, query).is_err());
        fs::remove_dir_all(tmp).unwrap();
    }
    #[test]
    fn legacy_session_checks_explain_what_was_not_regenerated() {
        scenario(1, false, |dir, _| {
            let file = dir.join("index.json");
            let index = fs::read_to_string(&file)
                .unwrap()
                .replacen(VERSION, "0.1.0-lab.373", 1);
            fs::write(&file, &index).unwrap();
            let anchor = hash(index.as_bytes());
            for (format, command, name, warning) in [
                (
                    provenance::Format::Html,
                    "check-report",
                    "view.html",
                    "page layout was not drawn again",
                ),
                (
                    provenance::Format::Case,
                    "check-case",
                    "view.jsonld",
                    "JSON-LD was not regenerated",
                ),
            ] {
                let path = dir.parent().unwrap().join(name);
                let (_, saved) = format.publish(dir, &anchor, &path).unwrap();
                let saved = saved.unwrap();
                let check = |pin: &str| {
                    crate::interface::session(&[
                        command.into(),
                        dir.to_str().unwrap().into(),
                        anchor.clone(),
                        path.to_str().unwrap().into(),
                        pin.into(),
                    ])
                };
                let current = check(&saved.receipt);
                assert_eq!(current.code, 7, "{:?}", current.error);
                assert!(current.report_note.is_none());
                let record = dir.parent().unwrap().join(format!("{name}.json"));
                let old =
                    fs::read_to_string(&record)
                        .unwrap()
                        .replacen(VERSION, "0.1.0-lab.373", 1);
                fs::write(&record, &old).unwrap();
                let pin = hash(old.as_bytes());
                let result = check(&pin);
                assert_eq!(result.code, 7, "{:?}", result.error);
                assert_eq!(result.report_sha256, Some(saved.output));
                assert_eq!(result.report_manifest_sha256, Some(pin.clone()));
                assert!(result.report_note.unwrap().contains(warning));
                fs::write(&path, "changed").unwrap();
                let rejected = check(&pin);
                assert_eq!(rejected.code, 4);
                assert!(rejected.report_note.is_none() && rejected.report_sha256.is_none());
            }
        });
    }

    #[test]
    fn publisher_filter_needs_a_publisher_list() {
        scenario(13, false, |_, r| {
            assert!(r.filtered("hide-publisher=*").is_err());
        });
    }
    #[test]
    fn impact_covers_skipped_items_and_rejects_rehashed_edits() {
        scenario(1, false, |dir, r| {
            assert_eq!(r.skipped, 3);
            let html = render(&r, &"0".repeat(64), 1, VERSION).unwrap();
            assert!(html.contains("Planned impact on the computer"));
            assert_eq!(r.planned_impacts().count(), 3);
            for line in r.planned_impacts() {
                assert!(html.contains(&line));
            }
            let file = dir.join("index.json");
            let saved: serde_json::Value =
                serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
            let check = |v: &serde_json::Value| {
                let raw = serde_json::to_vec(v).unwrap();
                fs::write(&file, &raw).unwrap();
                review(dir, &hash(&raw))
            };
            check(&saved).unwrap();
            let mut edited = saved.clone();
            edited["planned_impacts"].as_array_mut().unwrap().swap(0, 1);
            assert!(check(&edited).is_err());
            for bad in [json!(null), json!([]), json!({}), json!([null])] {
                edited["planned_impacts"] = bad;
                assert!(check(&edited).is_err());
            }
            for key in [
                "source_kind",
                "profile",
                "duration_basis",
                "permissions",
                "space_basis",
                "expected_changes",
            ] {
                let mut v = saved.clone();
                let row = &mut v["planned_impacts"][1]["impact"];
                row[key] = json!("changed");
                assert!(check(&v).is_err());
                v["planned_impacts"][1]["impact"]
                    .as_object_mut()
                    .unwrap()
                    .remove(key);
                assert!(check(&v).is_err());
            }
            edited.as_object_mut().unwrap().remove("planned_impacts");
            assert!(check(&edited).is_err());
            edited["version"] = json!("0.1.0-lab.234");
            edited["budget"]
                .as_object_mut()
                .unwrap()
                .remove("allocation");
            assert_eq!(check(&edited).unwrap().planned_impacts().count(), 0);
            edited["planned_impacts"] = saved["planned_impacts"].clone();
            assert!(check(&edited).is_err());
        });
    }

    #[test]
    fn rights_are_recorded_shown_and_gated_by_version() {
        for (level, name) in [
            (Rights::Administrator, "administrator"),
            (Rights::Standard, "standard"),
            (Rights::Unknown, "unknown"),
        ] {
            crate::rights::NEXT.set(Some(level));
            scenario(1, false, |out, r| {
                // A stop keeps the level too, and review never measures again.
                let index = out.join("index.json");
                let saved: serde_json::Value =
                    serde_json::from_slice(&fs::read(&index).unwrap()).unwrap();
                assert_eq!(saved["rights"], name);
                assert_eq!(r.index.rights, Some(level));
                assert_eq!(r.rights_warning(), level.warning());
                let html = render(&r, &"0".repeat(64), 1, VERSION).unwrap();
                assert!(html.contains(&format!("<dd>{}. Does not apply", level.detail())));
                let alerts = html.matches("<p class=warning role=alert>").count();
                assert_eq!(alerts, usize::from(level != Rights::Administrator));
                assert!(level.warning().is_none_or(|text| html.contains(text)));
                let check = |value: &serde_json::Value| {
                    let raw = serde_json::to_vec(value).unwrap();
                    fs::write(&index, &raw).unwrap();
                    review(out, &hash(&raw)).map(|_| ())
                };
                check(&saved).unwrap();
                for bad in [json!(null), json!("admin"), json!(true), json!({})] {
                    let mut forged = saved.clone();
                    forged["rights"] = bad;
                    assert!(check(&forged).is_err());
                }
                let mut old = saved.clone();
                old["version"] = json!("0.1.0-lab.91");
                old["budget"].as_object_mut().unwrap().remove("allocation");
                old.as_object_mut().unwrap().remove("planned_impacts");
                assert!(check(&old).is_err());
                let mut missing = saved.clone();
                missing.as_object_mut().unwrap().remove("rights");
                assert!(check(&missing).is_err());
                missing["version"] = old["version"].clone();
                missing["budget"]
                    .as_object_mut()
                    .unwrap()
                    .remove("allocation");
                missing.as_object_mut().unwrap().remove("planned_impacts");
                // Version 91 predates the list of original metadata too.
                missing.as_object_mut().unwrap().remove("originals_sha256");
                let list = out.join(crate::original::FILE);
                let kept = fs::read(&list).unwrap();
                fs::remove_file(&list).unwrap();
                check(&missing).unwrap();
                // A session from an earlier version gets neither text.
                let raw = fs::read(&index).unwrap();
                let r = review(out, &hash(&raw)).unwrap();
                assert_eq!(r.rights_warning(), None);
                let html = render(&r, &"0".repeat(64), 1, VERSION).unwrap();
                assert!(!html.contains("DiFiro rights"));
                assert!(!html.contains("role=alert>"));
                fs::write(&list, kept).unwrap();
            });
        }
    }
    // RC-08. A separate list of original metadata, bound by the index.
    #[test]
    fn originals_are_listed_bound_and_gated_by_version() {
        scenario(13, false, |out, r| {
            let list = r.originals.as_ref().unwrap();
            assert_eq!(list.items.len(), 3);
            for (i, o) in list.items.iter().enumerate() {
                assert_eq!(o.folder, format!("item-{:04}", i + 1));
                assert_eq!(o.bytes, 131_073);
                assert_eq!(o.pair.before.last_write, o.pair.after.last_write);
                assert_eq!(o.pair.before.attributes, o.pair.after.attributes);
            }
            let line = r.originals_summary().unwrap();
            assert!(line.contains("files: 3 ·"), "{line}");
            assert!(super::control::details(&r).contains(&line));
            let html = render(&r, &"0".repeat(64), 1, VERSION).unwrap();
            assert!(html.contains("Original metadata before and after copy"));
            assert_eq!(html.matches("<tr><td>item-").count(), 3);
            // QA-08: a lab.101 report has no permission column and no note about it.
            assert!(html.contains("<th>Attributes<th>Permissions<tr>"));
            let first = render(&r, &"0".repeat(64), 1, "0.1.0-lab.101").unwrap();
            assert!(first.contains("only noted.<table>"));
            assert!(
                !first.contains("permissions description")
                    && html.contains("permissions description")
            );
            assert!(first.contains("<th>Attributes<tr>") && !first.contains("<th>Permissions"));
            assert_eq!(first.matches("<tr><td>item-").count(), 3);
            let index = out.join("index.json");
            let file = out.join(crate::original::FILE);
            let saved: serde_json::Value =
                serde_json::from_slice(&fs::read(&index).unwrap()).unwrap();
            let good = fs::read(&file).unwrap();
            assert_eq!(saved["originals_sha256"], json!(hash(&good)));
            let check = |idx: &serde_json::Value, list: Option<&[u8]>| {
                let raw = serde_json::to_vec(idx).unwrap();
                fs::write(&index, &raw).unwrap();
                match list {
                    Some(bytes) => fs::write(&file, bytes).unwrap(),
                    None => {
                        let _ = fs::remove_file(&file);
                    }
                }
                review(out, &hash(&raw)).map(|_| ())
            };
            let bound = |list: &serde_json::Value| {
                let raw = serde_json::to_vec(list).unwrap();
                let mut idx = saved.clone();
                idx["originals_sha256"] = json!(hash(&raw));
                (idx, raw)
            };
            check(&saved, Some(&good)).unwrap();
            let value: serde_json::Value = serde_json::from_slice(&good).unwrap();
            // Edited after the index: the hash no longer matches.
            let mut edited = value.clone();
            edited["items"][0]["bytes"] = json!(131_074);
            let raw = serde_json::to_vec(&edited).unwrap();
            let e = check(&saved, Some(&raw)).unwrap_err().to_string();
            assert!(e.contains("Original metadata list changed"), "{e}");
            // Re-bound, but no longer matching its item.
            let mismatch = |list: serde_json::Value| {
                let (idx, raw) = bound(&list);
                check(&idx, Some(&raw)).unwrap_err().to_string()
            };
            for (field, bad) in [
                ("bytes", json!(131_074)),
                ("id", json!("x")),
                ("folder", json!("item-0002")),
                ("path", json!("C:\\inny")),
            ] {
                let mut forged = value.clone();
                forged["items"][0][field] = bad;
                let e = mismatch(forged);
                assert!(e.contains("does not match the item"), "{field}: {e}");
            }
            let mut moved = value.clone();
            let write = moved["items"][0]["before"]["last_write"].clone();
            let later = (write.as_str().unwrap().parse::<u64>().unwrap() + 1).to_string();
            moved["items"][0]["before"]["last_write"] = json!(later);
            moved["items"][0]["after"]["last_write"] = json!(later);
            assert!(mismatch(moved).contains("does not match the item"));
            let mut swapped = value.clone();
            swapped["items"].as_array_mut().unwrap().swap(0, 1);
            assert!(mismatch(swapped).contains("does not match the item"));
            let mut short = value.clone();
            short["items"].as_array_mut().unwrap().pop();
            assert!(mismatch(short).contains("does not match the item"));
            let mut extra = value.clone();
            let copy = extra["items"][2].clone();
            extra["items"].as_array_mut().unwrap().push(copy);
            assert!(mismatch(extra).contains("Extra entries"));
            // A change of the original itself is refused when read.
            let mut changed = value.clone();
            changed["items"][1]["after"]["attributes"] = json!("00000023");
            assert!(mismatch(changed).contains("Original metadata changed"));
            // RC-09: every item carries the security record; host tests use
            // a fixed synthetic descriptor.
            assert!(
                line.ends_with("permissions description: read 3, no read right 0, failed 0"),
                "{line}"
            );
            #[cfg(not(windows))]
            assert_eq!(html.matches("list: 1 ACE, no inheritance").count(), 3);
            // Windows reads the real, inherited descriptor of each temp file.
            #[cfg(windows)]
            assert_eq!(html.matches("<td>list: ").count(), 3, "{html}");
            let mut denied = value.clone();
            denied["items"][1]["security"] = json!({"state":"denied","os_error":5});
            let (idx, raw) = bound(&denied);
            check(&idx, Some(&raw)).unwrap();
            let r = review(out, &hash(&fs::read(&index).unwrap())).unwrap();
            let line = r.originals_summary().unwrap();
            assert!(
                line.ends_with("read 2, no read right 1, failed 0"),
                "{line}"
            );
            let html = render(&r, &"0".repeat(64), 1, VERSION).unwrap();
            assert!(
                html.contains("no right to read the permission descriptor (code 5), list unknown")
            );
            let mut forged = value.clone();
            forged["items"][1]["security"] = json!({"state":"denied","os_error":2});
            assert!(mismatch(forged).contains("Access denied without code 5"));
            let mut without = value.clone();
            without["items"][1]
                .as_object_mut()
                .unwrap()
                .remove("security");
            assert!(mismatch(without).contains("No description of original permissions"));
            // The RC-08 form is refused from revision 102 on.
            let mut old = value.clone();
            old["schema"] = json!(crate::original::SCHEMA_V1);
            for i in 0..3 {
                old["items"][i].as_object_mut().unwrap().remove("security");
            }
            assert!(
                mismatch(old.clone()).contains("Unknown version of the original metadata list")
            );
            // Missing file, missing hash, or a hash for an older version.
            let e = check(&saved, None).unwrap_err().to_string();
            assert!(e.contains("No original metadata list"), "{e}");
            let mut unbound = saved.clone();
            unbound.as_object_mut().unwrap().remove("originals_sha256");
            assert!(check(&unbound, Some(&good)).is_err());
            assert!(check(&unbound, None).is_err());
            check(&saved, Some(&good)).unwrap();
        });
        // Sessions of earlier versions have neither the file nor the hash.
        scenario(1, false, |out, r| {
            assert!(r.originals.as_ref().unwrap().items.is_empty());
            let index = out.join("index.json");
            let mut saved: serde_json::Value =
                serde_json::from_slice(&fs::read(&index).unwrap()).unwrap();
            let check = |idx: &serde_json::Value| {
                let raw = serde_json::to_vec(idx).unwrap();
                fs::write(&index, &raw).unwrap();
                review(out, &hash(&raw))
            };
            saved["version"] = json!("0.1.0-lab.100");
            saved["budget"]
                .as_object_mut()
                .unwrap()
                .remove("allocation");
            saved.as_object_mut().unwrap().remove("planned_impacts");
            assert!(check(&saved).is_err());
            saved.as_object_mut().unwrap().remove("originals_sha256");
            assert!(check(&saved).is_err(), "file left over");
            fs::remove_file(out.join(crate::original::FILE)).unwrap();
            let old = check(&saved).unwrap();
            assert!(old.originals.is_none() && old.originals_summary().is_none());
            let html = render(&old, &"0".repeat(64), 1, VERSION).unwrap();
            assert!(!html.contains("Original metadata before"));
        });
    }
    #[test]
    fn live_tables_share_a_function_name_once_per_profile() {
        let plan = |id: &str, name: &str, profile: &str, size: usize| {
            json!({"case_id":"lab", "session":"s", "operator":"test", "host":"lab",
                "authority":"synthetic only", "source_id":id, "source_name":name,
                "size":size, "profile":profile})
        };
        let parse = |plans: Vec<serde_json::Value>| {
            Request::parse(&serde_json::to_vec(&json!({"schema":SCHEMA, "plans":plans})).unwrap())
        };
        let tcp = crate::ip_live::API;
        let udp = crate::ip_live::UDP_API;
        let size = crate::ip_live::SIZE;
        let four = vec![
            plan("A24", tcp, crate::tcp4_list::LIVE, size),
            plan("A25", tcp, crate::tcp6_list::LIVE, size),
            plan("A26", udp, crate::udp4_list::LIVE, size),
            plan("A27", udp, crate::udp6_list::LIVE, size),
        ];
        assert_eq!(parse(four.clone()).unwrap().plans.len(), 4);
        let refused =
            |plans| matches!(parse(plans), Err(Error::Invalid(e)) if e.contains("duplicate name"));
        // The same live table twice, also under another identifier.
        let mut twice = four.clone();
        twice.push(plan("A28", tcp, crate::tcp6_list::LIVE, size));
        assert!(refused(twice));
        // Two files of one name, in either letter case.
        let raw = crate::modules::RAW;
        assert!(refused(vec![
            plan("A", "dane.bin", raw, 1),
            plan("B", "DANE.BIN", raw, 1)
        ]));
        // A file may not take the name of a live table of the session, in either order.
        for at in [0, 4] {
            let mut mixed = four.clone();
            mixed.insert(at, plan("F", &tcp.to_ascii_uppercase(), raw, 1));
            assert!(refused(mixed));
        }
        // One identifier for two live tables stays refused.
        let mut same_id = four;
        same_id[1]["source_id"] = json!("a24");
        assert!(refused(same_id));
    }
    #[test]
    fn single_read_stops_only_before_the_response() {
        for (profile, name, size) in [
            (crate::timezone::LIVE, crate::timezone::API, 464),
            (
                crate::system_info::LIVE,
                "GetNativeSystemInfo-IsWow64Process2",
                48,
            ),
            (crate::os_version::LIVE, "RtlGetVersion", 320),
        ] {
            let root = std::env::temp_dir().join(format!(
                "difiro-stop-{}-{}",
                std::process::id(),
                now().unwrap()
            ));
            storage::new_dir(&root).unwrap();
            let base = root.join("in");
            storage::new_dir(&base).unwrap();
            let dir = root.join("out");
            let plan = root.join("request.json");
            let request = json!({"schema":SCHEMA, "plans":[{
                "case_id":"lab", "session":"s", "operator":"test", "host":"lab",
                "authority":"synthetic only", "source_id":"A", "source_name":name,
                "size":size, "profile":profile
            }]});
            storage::write_new(&plan, &serde_json::to_vec(&request).unwrap()).unwrap();
            let mut polls = 0;
            let r = collect_until(&base, &plan, &dir, None, None, &mut || {
                polls += 1;
                (polls == 2).then_some(StopReason::MarkerPresent)
            })
            .unwrap();
            assert_eq!(r.interrupted_prefix(), Some((0, size, hash(&[]).as_str())));

            // Eight bytes are a valid boundary for a clock pair only.
            let item = dir.join("item-0001");
            let log = item.join("failure.json");
            let mut failure: serde_json::Value =
                serde_json::from_slice(&fs::read(&log).unwrap()).unwrap();
            failure["retained_bytes"] = json!(8);
            fs::write(log, serde_json::to_vec(&failure).unwrap()).unwrap();
            fs::write(item.join("source.bin"), [42; 8]).unwrap();
            let mut index = r.index;
            index.items[0].files = stored(
                &item,
                &Request::parse(&fs::read(plan).unwrap()).unwrap().plans[0],
            )
            .unwrap();
            let prefix = index.stop.as_mut().unwrap().prefix.as_mut().unwrap();
            prefix.bytes = 8;
            prefix.stream_sha256 = hash(&[42; 8]);
            let rebuilt = serde_json::to_vec(&index).unwrap();
            fs::write(dir.join("index.json"), &rebuilt).unwrap();
            assert!(
                matches!(review(&dir, &hash(&rebuilt)), Err(Error::Invalid(e)) if e.contains("outside the Windows read boundary"))
            );
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn stopped_before_first_read() {
        scenario(2, false, |dir, r| {
            assert_eq!((r.interrupted, r.skipped), (1, 2));
            assert_eq!(
                fs::metadata(dir.join("item-0001/source.bin"))
                    .unwrap()
                    .len(),
                0
            );
        });
    }
    #[test]
    fn stopped_between_files() {
        scenario(5, false, |dir, r| {
            assert_eq!((r.bytes_only, r.interrupted, r.skipped), (1, 0, 2));
            assert!(!dir.join("item-0002").exists());
        });
    }
    #[test]
    fn stopped_after_failure() {
        scenario(4, true, |_, r| {
            assert_eq!((r.failed, r.interrupted, r.skipped), (1, 1, 1));
        });
    }
    #[test]
    fn stopped_after_last_copy() {
        scenario(13, false, |_, r| {
            assert_eq!((r.bytes_only, r.interrupted, r.skipped), (3, 0, 0));
        });
    }
    #[test]
    fn prefix_integrity() {
        scenario(7, false, |dir, r| {
            assert_eq!((r.bytes_only, r.interrupted, r.skipped), (1, 1, 1));
            let path = dir.with_extension("html");
            let (_, result) = provenance::Format::Html
                .publish(dir, &r.manifest_sha256, &path)
                .unwrap();
            let receipt = result.unwrap().receipt;
            let (checked, _) = provenance::Format::Html
                .check(dir, &r.manifest_sha256, &path, &receipt)
                .unwrap();
            assert_eq!(checked.scope, "batch_stopped");
            assert_eq!(checked.observations[1].state, "interrupted_prefix");
            assert_eq!(checked.observations[2].state, "not_started");
            let payload = dir.join("item-0002/source.bin");
            let data = fs::read(&payload).unwrap();
            assert_eq!(data, vec![42; 65536]);
            let index = dir.join("index.json");
            for patch in [
                json!({"expected_bytes":131072}),
                json!({"bytes":131073}),
                json!({"stream_sha256":"0".repeat(64)}),
                json!({"source_identity":"win-ext:ZZ"}),
                json!({"source_identity":null}),
            ] {
                let mut v = serde_json::to_value(&r.index).unwrap();
                for (k, x) in patch.as_object().unwrap() {
                    v["stop"]["prefix"][k] = x.clone();
                }
                let forged = serde_json::to_vec(&v).unwrap();
                fs::write(&index, &forged).unwrap();
                assert!(review(dir, &hash(&forged)).is_err());
            }
            fs::write(index, serde_json::to_vec_pretty(&r.index).unwrap()).unwrap();
            fs::write(payload, vec![41; 65536]).unwrap();
            assert!(review(dir, &r.manifest_sha256).is_err());
        });
    }
}

#[cfg(test)]
mod resume_tests;

#[cfg(test)]
mod size_tests;

#[cfg(all(test, target_os = "linux"))]
mod block_write;

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod clock_write;

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static RESTORE_BEFORE_LOG: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn before_log() {
    if RESTORE_BEFORE_LOG.replace(false) {
        checkpoint("restore");
    }
}

#[cfg(all(test, target_os = "linux"))]
fn checkpoint(name: &str) {
    use std::io::{self, Write};
    println!("WRITE-TRIAL {name}");
    io::stdout().flush().unwrap();
    let mut reply = String::new();
    io::stdin().read_line(&mut reply).unwrap();
    assert_eq!(reply, "ok\n");
}

#[cfg(all(test, windows))]
mod directory_tests;
