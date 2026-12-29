//! Offline derivation of a session report. No paths from the receipt are opened.
use super::{Row, Session, render};
use crate::{Checks, Error, Outcome, Plan, Result, VERSION, digest, ensure, hash, now, storage};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const RECEIPT_LIMIT: usize = 1024 * 1024;
const OUTPUT_LIMIT: usize = 4 * RECEIPT_LIMIT;

#[derive(Debug, Serialize)]
pub(super) struct Source {
    schema: &'static str,
    id: String,
    pub(super) host: String,
    pub(super) name: String,
    pub(super) expected_bytes: usize,
    expected_sha256: Option<String>,
    identity: &'static str,
}

#[derive(Debug, Serialize)]
pub(super) struct Observation {
    schema: &'static str,
    item_id: String,
    pub(super) source: Source,
    profile: String,
    pub(super) state: &'static str,
    started_unix_ns: Option<u128>,
    finished_unix_ns: Option<u128>,
    source_mtime_unix_ns: Option<u128>,
    pub(super) failure_unix_ns: Option<u128>,
    checks: Option<Checks>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) clock_interval: Option<crate::clock::Interval>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) system_info: Option<crate::system_info::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) ip_view: Option<super::filter::View>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) library_search: Option<Box<crate::library_search::Snapshot>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) library_signature: Option<Box<crate::library_signature::Snapshot>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) library_base: Option<Box<crate::library_base::Snapshot>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) library_version: Option<Box<crate::library_version::Snapshot>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) library_files: Option<Box<crate::library_files::Snapshot>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) library_visibility: Option<Box<crate::library_visibility::Snapshot>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) library_x64: Option<Box<crate::library_x64::Snapshot>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) library_binding: Option<Box<crate::library_binding::Snapshot>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) process_reference: Option<Box<crate::process_reference::Snapshot>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) process_memory: Option<Box<crate::process_memory::Snapshot>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) process_cpu: Option<Box<crate::process_cpu::Snapshot>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) process_counts: Option<Box<crate::process_counts::Snapshot>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) pid_reuse: Option<Box<crate::pid_reuse::Snapshot>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) ip_owner: Option<Box<crate::ip_owner::Snapshot>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) ip_pair: Option<Box<crate::ip_pair::Snapshot>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) edition: Option<crate::edition::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) cpu_groups: Option<crate::cpu_groups::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) volumes: Option<crate::volumes::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) hotfixes: Option<crate::hotfixes::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) offset: Option<crate::offset::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) process_observation: Option<crate::process_observation::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) timeline: Option<crate::timeline::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) uptime: Option<crate::uptime::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) table_retry: Option<crate::table_retry::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) tcp6_list: Option<crate::tcp6_list::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) udp6_list: Option<crate::udp6_list::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) udp4_list: Option<crate::udp4_list::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) tcp4_list: Option<crate::tcp4_list::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) run_list: Option<crate::run_list::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) service_list: Option<crate::service_list::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) library_list: Option<crate::library_list::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) process_view: Option<super::filter::ProcessView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) publisher_view: Option<super::filter::PublisherView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) process_tree: Option<crate::process_list::Tree>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) process_list: Option<crate::process_list::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) os_version: Option<crate::os_version::Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) timezone: Option<crate::timezone::Snapshot>,
}

impl Observation {
    pub(super) fn planned(p: &Plan, row: &Row) -> Self {
        Self {
            schema: "difiro.observation/1",
            item_id: row.folder.clone(),
            source: Source {
                schema: "difiro.source/1",
                id: p.source_id.clone(),
                host: p.host.clone(),
                name: p.source_name.clone(),
                expected_bytes: p.size,
                expected_sha256: p.sha256.clone(),
                identity: "declared_only",
            },
            profile: p.profile.clone(),
            state: "not_started",
            started_unix_ns: None,
            finished_unix_ns: None,
            source_mtime_unix_ns: None,
            failure_unix_ns: None,
            checks: None,
            clock_interval: None,
            system_info: None,
            library_search: None,
            library_signature: None,
            library_base: None,
            library_version: None,
            library_files: None,
            library_visibility: None,
            library_x64: None,
            library_binding: None,
            process_reference: None,
            process_memory: None,
            process_cpu: None,
            process_counts: None,
            pid_reuse: None,
            ip_owner: None,
            ip_pair: None,
            ip_view: None,
            edition: None,
            cpu_groups: None,
            volumes: None,
            hotfixes: None,
            offset: None,
            process_observation: None,
            timeline: None,
            uptime: None,
            table_retry: None,
            tcp6_list: None,
            udp6_list: None,
            udp4_list: None,
            tcp4_list: None,
            run_list: None,
            service_list: None,
            library_list: None,
            process_view: None,
            publisher_view: None,
            process_tree: None,
            process_list: None,
            os_version: None,
            timezone: None,
        }
    }

    pub(super) fn completed(&mut self, r: Outcome) {
        self.state = r.scope;
        self.started_unix_ns = Some(r.manifest.started_unix_ns);
        self.finished_unix_ns = Some(r.manifest.finished_unix_ns);
        self.source_mtime_unix_ns = r.manifest.source_mtime_unix_ns;
        self.checks = Some(r.checks);
        self.process_tree = r.process_tree;
        match r.manifest.layout {
            crate::modules::Inspection::LibrarySearch(p) => self.library_search = Some(p),
            crate::modules::Inspection::LibrarySignature(p) => self.library_signature = Some(p),
            crate::modules::Inspection::LibraryBase(p) => self.library_base = Some(p),
            crate::modules::Inspection::LibraryVersion(p) => self.library_version = Some(p),
            crate::modules::Inspection::LibraryFiles(p) => self.library_files = Some(p),
            crate::modules::Inspection::Visibility(p) => self.library_visibility = Some(p),
            crate::modules::Inspection::X64(p) => self.library_x64 = Some(p),
            crate::modules::Inspection::Binding(p) => self.library_binding = Some(p),
            crate::modules::Inspection::Reference(p) => self.process_reference = Some(p),
            crate::modules::Inspection::Memory(p) => self.process_memory = Some(p),
            crate::modules::Inspection::Cpu(p) => self.process_cpu = Some(p),
            crate::modules::Inspection::Counts(p) => self.process_counts = Some(p),
            crate::modules::Inspection::Reuse(p) => self.pid_reuse = Some(p),
            crate::modules::Inspection::Owner(p) => self.ip_owner = Some(p),
            crate::modules::Inspection::Pair(p) => self.ip_pair = Some(p),
            crate::modules::Inspection::Edition(p) => self.edition = Some(p),
            crate::modules::Inspection::CpuGroups(p) => self.cpu_groups = Some(p),
            crate::modules::Inspection::Volumes(p) => self.volumes = Some(p),
            crate::modules::Inspection::Hotfixes(p) => self.hotfixes = Some(p),
            crate::modules::Inspection::Offset(p) => self.offset = Some(p),
            crate::modules::Inspection::ProcessObservation(p) => self.process_observation = Some(p),
            crate::modules::Inspection::Timeline(p) => self.timeline = Some(p),
            crate::modules::Inspection::Uptime(p) => self.uptime = Some(p),
            crate::modules::Inspection::Retry(p) => self.table_retry = Some(p),
            crate::modules::Inspection::Tcp6(p) => self.tcp6_list = Some(p),
            crate::modules::Inspection::Udp6(p) => self.udp6_list = Some(p),
            crate::modules::Inspection::Udp4(p) => self.udp4_list = Some(p),
            crate::modules::Inspection::Tcp4(p) => self.tcp4_list = Some(p),
            crate::modules::Inspection::Run(p) => self.run_list = Some(p),
            crate::modules::Inspection::Services(p) => self.service_list = Some(p),
            crate::modules::Inspection::Libraries(p) => self.library_list = Some(p),
            crate::modules::Inspection::Processes(p) => self.process_list = Some(p),
            crate::modules::Inspection::Version(v) => self.os_version = Some(v),
            crate::modules::Inspection::System(s) => self.system_info = Some(s),
            crate::modules::Inspection::Clock(c) => self.clock_interval = Some(c),
            crate::modules::Inspection::Zone(z) => self.timezone = Some(z),
            _ => (),
        }
    }
}

// These are the only producer-specific values needed for cross-platform replay.
// Every other byte of the receipt is rebuilt from the reviewed inputs.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Producer {
    program_sha256: String,
    generated_unix_ns: u128,
}

#[derive(Deserialize)]
struct Header {
    process_filter: Option<String>,
    ip_filter: Option<String>,
    publisher_filter: Option<String>,
    compare: Option<String>,
    version: String,
    producer: Producer,
    output: super::Stored,
}

#[derive(Serialize)]
struct Derivative<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    process_filter: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip_filter: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    publisher_filter: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compare: Option<&'a str>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    comparisons: &'a [crate::run_list::Comparison],
    schema: &'static str,
    operation: &'static str,
    version: &'a str,
    producer: Producer,
    clock: &'static str,
    case_id: &'a str,
    session: &'a str,
    scope: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reference_sha256: Option<&'a str>,
    index_sha256: &'a str,
    plan_sha256: &'a str,
    inputs: &'a [Row],
    observations: &'a [Observation],
    output: super::Stored,
}

pub struct Hashes {
    pub output: String,
    pub receipt: String,
    pub note: Option<&'static str>,
}

pub(super) fn parent(p: &Path) -> &Path {
    p.parent()
        .filter(|s| !s.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

#[derive(Clone, Copy, PartialEq)]
pub enum Format {
    Html,
    Case,
}

impl Format {
    fn checked_session(self, dir: &Path, anchor: &str) -> Result<Session> {
        match self {
            Self::Html => super::reference::review_with_entry(dir, anchor),
            Self::Case => super::review(dir, anchor),
        }
    }

    pub(super) fn paths(self, dir: &Path, path: &Path) -> Result<(PathBuf, String)> {
        storage::local(path)?;
        let extension = match self {
            Self::Html => "html",
            Self::Case => "jsonld",
        };
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| crate::label(s) && !s.contains(['\\', ':']))
            .ok_or_else(|| Error::Invalid("Disallowed report name".into()))?;
        ensure(
            dir.file_name().is_some()
                && storage::canonical(parent(path))? == storage::canonical(parent(dir))?
                && path.extension().is_some_and(|e| e == extension),
            "A report next to the session with the right extension (.html or .jsonld) is required",
        )?;
        Ok((
            path.with_extension(format!("{extension}.json")),
            name.to_owned(),
        ))
    }

    fn derive(
        self,
        r: &Session,
        name: String,
        producer: Producer,
        version: &str,
        older: Option<String>,
    ) -> Result<(String, Vec<u8>)> {
        ensure(
            digest(&producer.program_sha256) && producer.generated_unix_ns > 0,
            "Invalid report generator data",
        )?;
        let operation = match self {
            Self::Case => super::case::OPERATION,
            Self::Html => {
                if r.process_filter.is_some() {
                    "session_html_process_view/1"
                } else if r.ip_filter.is_some() {
                    "session_html_ip_view/1"
                } else if r.publisher_filter.is_some() {
                    "session_html_publisher_view/1"
                } else if r.compare.is_some() {
                    "session_html_compare_view/1"
                } else {
                    "session_html/1"
                }
            }
        };
        let output = match (older, self) {
            (Some(page), _) => page,
            (None, Self::Case) => super::case::render(r)?,
            (None, Self::Html) => render(
                r,
                &producer.program_sha256,
                producer.generated_unix_ns,
                version,
            )?,
        };
        let derivative = Derivative {
            process_filter: r.process_filter.as_deref(),
            ip_filter: r.ip_filter.as_deref(),
            publisher_filter: r.publisher_filter.as_deref(),
            compare: r.compare.as_deref(),
            comparisons: &r.comparisons,
            schema: "difiro.derivative/1",
            operation,
            version,
            producer,
            clock: "local_clock_unconfirmed",
            case_id: &r.index.case_id,
            session: &r.index.session,
            scope: r.scope,
            reference_sha256: r.reference_sha256.as_deref(),
            index_sha256: &r.manifest_sha256,
            plan_sha256: &r.index.plan_sha256,
            inputs: &r.index.items,
            observations: &r.observations,
            output: super::Stored {
                name,
                bytes: output.len(),
                sha256: hash(output.as_bytes()),
            },
        };
        let receipt = if r.tcp6_list_unconfirmed > 0
            || r.ip_pair_unconfirmed > 0
            || r.library_search_unconfirmed > 0
            || r.library_signature_unconfirmed > 0
            || r.library_base_unconfirmed > 0
            || r.library_version_unconfirmed > 0
            || r.library_files_unconfirmed > 0
            || r.library_visibility_unconfirmed > 0
            || r.library_x64_unconfirmed > 0
            || r.library_binding_unconfirmed > 0
            || r.process_reference_unconfirmed > 0
            || r.process_memory_unconfirmed > 0
            || r.process_cpu_unconfirmed > 0
            || r.process_counts_unconfirmed > 0
            || r.pid_reuse_unconfirmed > 0
            || r.process_filter.is_some()
            || r.compare.is_some()
            || r.observations.iter().any(|o| o.process_tree.is_some())
            || r.ip_owner_unconfirmed > 0
        {
            serde_json::to_vec(&derivative)?
        } else {
            serde_json::to_vec_pretty(&derivative)?
        };
        ensure(
            receipt.len() <= RECEIPT_LIMIT && output.len() <= OUTPUT_LIMIT,
            "Report exceeds the limit",
        )?;
        Ok((output, receipt))
    }

    /// Keep a valid session result available even if publishing the report fails.
    pub fn publish(
        self,
        dir: &Path,
        index: &str,
        path: &Path,
    ) -> Result<(Session, Result<Hashes>)> {
        self.publish_view(dir, index, path, None)
    }

    pub(crate) fn publish_view(
        self,
        dir: &Path,
        index: &str,
        path: &Path,
        filter: Option<&str>,
    ) -> Result<(Session, Result<Hashes>)> {
        storage::local(path)?;
        let mut r = self.checked_session(dir, index)?;
        if let Some(q) = filter {
            ensure(self == Self::Html, "The filter requires HTML")?;
            r = r.viewed(dir, q)?;
        }
        let result = self.save(dir, path, &r);
        Ok((r, result))
    }

    fn save(self, dir: &Path, path: &Path, r: &Session) -> Result<Hashes> {
        let (sidecar, name) = self.paths(dir, path)?;
        // Reserve neither name by truncation. Preflight also catches dangling links.
        match storage::metadata(&sidecar) {
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
            Ok(_) => return Err(Error::Invalid("The report record already exists".into())),
        }
        let (output, receipt) = self.derive(
            r,
            name,
            Producer {
                program_sha256: storage::program_hash()?,
                generated_unix_ns: now()?,
            },
            VERSION,
            None,
        )?;
        storage::write_new(path, output.as_bytes())?;
        storage::write_new(&sidecar, &receipt)?;
        storage::sync_dir(parent(path))?;
        Ok(Hashes {
            output: hash(output.as_bytes()),
            receipt: hash(&receipt),
            note: None,
        })
    }

    pub fn check(
        self,
        dir: &Path,
        index: &str,
        path: &Path,
        anchor: &str,
    ) -> Result<(Session, Hashes)> {
        storage::local(path)?;
        let r = self.checked_session(dir, index)?;
        if anchor.is_empty() {
            return Err(Error::MissingAnchor);
        }
        ensure(digest(anchor), "Invalid report record SHA-256")?;
        let (sidecar, name) = self.paths(dir, path)?;
        let raw = storage::read(&sidecar, RECEIPT_LIMIT)?;
        ensure(
            hash(&raw) == anchor,
            "Report record checksum does not match",
        )?;
        let header: Header = serde_json::from_slice(&raw)?;
        let version = header.version.as_str();
        let generator = crate::lab_revision(version)?;
        let first = if self == Self::Html { 7 } else { 9 };
        ensure(
            generator >= first && generator >= crate::lab_revision(&r.index.version)?,
            "Unsupported report generator",
        )?;
        let mut r = r;
        if generator < 64 {
            for obs in &mut r.observations {
                obs.process_tree = None;
            }
        }
        let r = if let Some(query) = header.ip_filter {
            ensure(
                self == Self::Html && generator >= 51,
                "Disallowed report filter",
            )?;
            r.ip_filtered(&query)?
        } else if let Some(query) = header.process_filter {
            ensure(
                self == Self::Html && generator >= 65,
                "Disallowed process filter",
            )?;
            r.process_filtered(&query)?
        } else if let Some(query) = header.publisher_filter {
            ensure(
                self == Self::Html && generator >= 95,
                "Disallowed publisher filter",
            )?;
            r.publisher_filtered(&query)?
        } else if let Some(query) = header.compare {
            ensure(
                self == Self::Html && generator >= 96,
                "Disallowed state comparison",
            )?;
            r.compared(dir, &query)?
        } else {
            r
        };
        let older = generator < crate::CURRENT_PAGES;
        let kept = older
            .then(|| -> Result<String> {
                let page = storage::read(path, OUTPUT_LIMIT)?;
                ensure(
                    page.len() == header.output.bytes && hash(&page) == header.output.sha256,
                    "The report page was changed",
                )?;
                String::from_utf8(page)
                    .map_err(|_| Error::Invalid("The report page is not UTF-8".into()))
            })
            .transpose()?;
        let (output, receipt) = self.derive(&r, name, header.producer, version, kept)?;
        ensure(
            receipt == raw
                || (older && crate::legacy::plain(&receipt) == crate::legacy::plain(&raw)),
            "The report record does not match the checked session and report version",
        )?;
        ensure(
            storage::read(path, output.len())? == output.as_bytes(),
            "Report content does not match the session",
        )?;
        Ok((
            r,
            Hashes {
                output: hash(output.as_bytes()),
                receipt: anchor.to_owned(),
                note: older.then_some(match self {
                    Self::Html => crate::PAGE_NOTE,
                    Self::Case => "This CASE export was made by an older DiFiro. The file matches the recorded SHA-256 and the record matches the evidence. The JSON-LD was not regenerated.",
                }),
            },
        ))
    }
}
