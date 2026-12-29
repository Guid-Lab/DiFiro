mod single;
use crate::modules::Inspection;
use crate::{Outcome, Result, VERSION, ensure, hash, now, storage};
pub use single::CopyReport;
use std::path::Path;
pub(crate) const BYTE_NOTICE: &str =
    "Bytes match the manifest. No source reference. Type, structure, and content were not checked.";
pub(crate) fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
pub fn save(
    path: &Path,
    dir: &Path,
    result: &Result<Outcome>,
    reference: &str,
    audit_package: Option<&Path>,
) -> Result<String> {
    sibling(path, dir, audit_package)?;
    let html = render(
        result.as_ref(),
        reference,
        audit_package.is_some(),
        &storage::program_hash()?,
        now()?,
        VERSION,
    )?;
    storage::write_new(path, html.as_bytes())?;
    Ok(hash(html.as_bytes()))
}

fn sibling(path: &Path, dir: &Path, audit_package: Option<&Path>) -> Result<()> {
    // Only allow a new sibling of the package, never a path from the manifest.
    storage::local(path)?;
    storage::local(dir)?;
    let parent = |p: &Path| {
        storage::canonical(
            p.parent()
                .filter(|x| !x.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )
    };
    ensure(
        parent(path)? == parent(dir)?
            && path.extension().is_some_and(|x| x == "html")
            && dir.file_name().is_some(),
        "The report must be a new .html file next to the package folder",
    )?;
    if let Some(package) = audit_package {
        ensure(
            !parent(path)?.starts_with(storage::canonical(package)?),
            "A report inside the package is not allowed",
        )?;
    }
    Ok(())
}

fn render(
    result: std::result::Result<&Outcome, &crate::Error>,
    reference: &str,
    audit: bool,
    program_sha256: &str,
    checked_ns: u128,
    version: &str,
) -> Result<String> {
    let (title, details) = match result {
        Ok(x) => (
            if x.plan.profile == crate::uptime::PROFILE {
                "Uptime from a sample, unconfirmed"
            } else if x.plan.profile == crate::volumes::PROFILE {
                "Volumes and space from a sample, unconfirmed"
            } else if x.plan.profile == crate::hotfixes::PROFILE {
                "Updates from a sample, unconfirmed"
            } else if x.plan.profile == crate::offset::PROFILE {
                "Clock comparison from a sample, unconfirmed"
            } else if x.plan.profile == crate::process_observation::PROFILE {
                "Process observation from a sample, unconfirmed"
            } else if x.plan.profile == crate::timeline::PROFILE {
                "Timeline from a sample, unconfirmed"
            } else if x.plan.profile == crate::cpu_groups::PROFILE {
                "Processor groups from a sample, unconfirmed"
            } else if x.plan.profile == crate::edition::PROFILE {
                "Installation edition and type, unconfirmed"
            } else if x.plan.profile == crate::library_search::PROFILE {
                "DLL search, unconfirmed"
            } else if x.plan.profile == crate::library_signature::PROFILE {
                "DLL signature, unconfirmed"
            } else if x.plan.profile == crate::library_base::PROFILE {
                "DLL base, unconfirmed"
            } else if x.plan.profile == crate::library_version::PROFILE {
                "DLL version, unconfirmed"
            } else if x.plan.profile == crate::library_files::PROFILE {
                "DLL files, unconfirmed"
            } else if x.plan.profile == crate::library_visibility::PROFILE {
                "DLL visibility, unconfirmed"
            } else if x.plan.profile == crate::library_x64::PROFILE {
                "x64 module comparison, unconfirmed"
            } else if x.plan.profile == crate::library_binding::PROFILE {
                "DLL linkage, unconfirmed"
            } else if x.plan.profile == crate::process_reference::PROFILE {
                "List comparison, unconfirmed"
            } else if x.plan.profile == crate::process_memory::PROFILE {
                "Process memory, unconfirmed"
            } else if x.plan.profile == crate::process_cpu::PROFILE {
                "Process CPU times, unconfirmed"
            } else if x.plan.profile == crate::process_counts::PROFILE {
                "Process counters, unconfirmed"
            } else if x.plan.profile == crate::pid_reuse::PROFILE {
                "Process list comparison, unconfirmed"
            } else if x.plan.profile == crate::ip_owner::PROFILE {
                "PID linkage, unconfirmed"
            } else if x.plan.profile == crate::ip_pair::PROFILE {
                "Comparison of two samples, unconfirmed"
            } else if x.plan.profile == crate::table_retry::PROFILE {
                "Table read simulation, unconfirmed"
            } else if x.plan.is_tcp6() {
                "TCP IPv6 entries, unconfirmed"
            } else if x.plan.is_udp6() {
                "UDP IPv6 entries, unconfirmed"
            } else if x.plan.is_udp4() {
                "UDP IPv4 entries, unconfirmed"
            } else if x.plan.is_tcp4() {
                "TCP IPv4 entries, unconfirmed"
            } else if x.plan.profile == crate::run_list::TASKS {
                "Task Scheduler in the lab, unconfirmed"
            } else if x.plan.profile == crate::run_list::PUBLISHER {
                "File publisher check in the lab, unconfirmed"
            } else if x.plan.profile == crate::run_list::SHELLEX {
                "Shell extensions from a registry copy in the lab, unconfirmed"
            } else if x.plan.profile == crate::run_list::SERVICES {
                "Startup services in the lab, unconfirmed"
            } else if x.plan.profile == crate::run_list::STARTUP {
                "Startup folders in the lab, unconfirmed"
            } else if x.plan.profile == crate::run_list::PROFILES_FULL {
                "User profile Autostart, full names and data, unconfirmed"
            } else if x.plan.profile == crate::run_list::MACHINE_FULL {
                "HKLM Autostart, full names and data, unconfirmed"
            } else if x.plan.profile == crate::run_list::PROFILES {
                "User profile Autostart, unconfirmed"
            } else if x.plan.profile == crate::run_list::MACHINE {
                "HKLM Autostart in the lab, unconfirmed"
            } else if x.plan.profile == crate::run_list::VIEWS {
                "Run and RunOnce registry views, unconfirmed"
            } else if x.plan.profile == crate::run_list::KEYS {
                "Run and RunOnce entries, unconfirmed"
            } else if x.plan.profile == crate::run_list::PROFILE {
                "Run entries, unconfirmed"
            } else if x.plan.is_service_list() {
                "Service list, unconfirmed"
            } else if x.plan.profile == crate::library_list::PROFILE {
                "DLL list, unconfirmed"
            } else if x.plan.is_process_list() {
                "Process list, unconfirmed"
            } else if x.plan.profile == crate::os_version::LIVE {
                "Windows version, unconfirmed"
            } else if x.plan.profile == crate::os_version::PROFILE {
                "Windows version sample, unconfirmed"
            } else if x.plan.profile == crate::system_info::LIVE {
                "Windows system, unconfirmed"
            } else if x.plan.profile == crate::system_info::PROFILE {
                "System sample, unconfirmed"
            } else if x.plan.profile == crate::timezone::LIVE {
                "Windows time zone, unconfirmed"
            } else if x.plan.profile == crate::timezone::PROFILE {
                "Time zone sample, unconfirmed"
            } else if x.plan.is_clock() {
                "Time observation, unconfirmed"
            } else if x.plan.bytes_only() {
                "Check of bytes only"
            } else {
                "Copy matches the provided reference"
            },
            format!(
                "<dl>{}</dl><h2>Check results</h2><ul><li>The package contains exactly the three expected files.</li><li>SHA-256 checksums of the plan and the copy match the manifest.</li><li>{}</li><li>Checksums were checked against the specified reference. Its source requires separate confirmation.</li></ul>{}{}<details><summary>Plan and manifest · JSON</summary><pre>{}</pre></details>",
                [
                    ("Case", x.plan.case_id.clone()),
                    ("Session", x.plan.session.clone()),
                    ("Source", x.plan.source_id.clone()),
                    ("Profile", x.plan.profile.clone()),
                    (
                        "Module",
                        crate::modules::resolve(&x.plan.profile)?
                            .descriptor()
                            .name
                            .to_owned()
                    ),
                    (
                        "Planned impact on the computer",
                        x.manifest.impact.as_ref().map_or_else(
                            || "No declaration in this version".into(),
                            crate::impact::Impact::detail
                        )
                    ),
                    ("Bytes", x.plan.size.to_string()),
                    ("File SHA-256", x.manifest.readback_sha256.clone()),
                    ("Plan SHA-256", x.manifest.plan_sha256.clone())
                ]
                .iter()
                .map(|(k, v)| format!("<dt>{k}</dt><dd>{}</dd>", escape(v)))
                .collect::<String>(),
                if matches!(
                    &x.manifest.layout,
                    Inspection::Edition(_)
                        | Inspection::CpuGroups(_)
                        | Inspection::Volumes(_)
                        | Inspection::Hotfixes(_)
                        | Inspection::Offset(_)
                        | Inspection::ProcessObservation(_)
                        | Inspection::Timeline(_)
                        | Inspection::Uptime(_)
                        | Inspection::LibrarySearch(_)
                        | Inspection::LibrarySignature(_)
                        | Inspection::LibraryBase(_)
                        | Inspection::LibraryVersion(_)
                        | Inspection::LibraryFiles(_)
                        | Inspection::Visibility(_)
                        | Inspection::X64(_)
                        | Inspection::Binding(_)
                        | Inspection::Reference(_)
                        | Inspection::Memory(_)
                        | Inspection::Cpu(_)
                        | Inspection::Counts(_)
                        | Inspection::Reuse(_)
                        | Inspection::Owner(_)
                ) {
                    "Synthetic sample. The computer was not read."
                } else if matches!(&x.manifest.layout, Inspection::Pair(_)) {
                    "Two synthetic samples. No observation between measurements."
                } else if matches!(&x.manifest.layout, Inspection::Retry(_)) {
                    "Synthetic sample. The result applies only to the simulation."
                } else if let Inspection::Tcp6(p) = &x.manifest.layout {
                    p.location()
                } else if let Inspection::Udp6(p) = &x.manifest.layout {
                    p.location()
                } else if let Inspection::Udp4(p) = &x.manifest.layout {
                    p.location()
                } else if let Inspection::Tcp4(p) = &x.manifest.layout {
                    p.location()
                } else if let Inspection::Run(p) = &x.manifest.layout {
                    p.location()
                } else if let Inspection::Services(p) = &x.manifest.layout {
                    p.location()
                } else if let Inspection::Libraries(_) = &x.manifest.layout {
                    crate::library_list::LOCATION
                } else if let Inspection::Processes(p) = &x.manifest.layout {
                    p.locator()
                } else if let Inspection::Version(v) = &x.manifest.layout {
                    v.locator()
                } else if let Inspection::System(info) = &x.manifest.layout {
                    info.locator()
                } else if let Inspection::Zone(zone) = &x.manifest.layout {
                    zone.locator()
                } else if x.plan.profile == crate::clock::LIVE {
                    "Two FILETIME reads from the local Windows API. UTC computed from bytes 0–7 and 8–15 of source.bin. No source reference."
                } else if x.plan.profile == crate::clock::PROFILE {
                    "Two FILETIME reads in non-decreasing order. UTC computed from bytes 8–15 and 16–23 of source.bin."
                } else if x.plan.bytes_only() {
                    BYTE_NOTICE
                } else {
                    "Size, block layout, and root match the REGF 1.5 profile."
                },
                match &x.manifest.layout {
                    Inspection::Uptime(p) => p.html(),
                    Inspection::Volumes(p) => p.html(),
                    Inspection::Hotfixes(p) => p.html(),
                    Inspection::Offset(p) => p.html(),
                    Inspection::ProcessObservation(p) => p.html(),
                    Inspection::Timeline(p) => p.html(),
                    Inspection::CpuGroups(p) => p.html(),
                    Inspection::Edition(p) => p.html(),
                    Inspection::LibrarySearch(p) => p.html(),
                    Inspection::LibrarySignature(p) => p.html(),
                    Inspection::LibraryBase(p) => p.html(),
                    Inspection::LibraryVersion(p) => p.html(),
                    Inspection::LibraryFiles(p) => p.html(),
                    Inspection::Visibility(p) => p.html(),
                    Inspection::X64(p) => p.html(),
                    Inspection::Binding(p) => p.html(),
                    Inspection::Reference(p) => p.html(),
                    Inspection::Memory(p) => p.html(),
                    Inspection::Cpu(p) => p.html(),
                    Inspection::Counts(p) => p.html(),
                    Inspection::Reuse(p) => p.html(),
                    Inspection::Owner(p) => p.html(),
                    Inspection::Pair(p) => p.html(),
                    Inspection::Retry(p) => p.html(),
                    Inspection::Tcp6(p) => p.html(),
                    Inspection::Udp6(p) => p.html(),
                    Inspection::Udp4(p) => p.html(),
                    Inspection::Tcp4(p) => p.html(),
                    Inspection::Run(p) => p.html(),
                    Inspection::Services(p) => p.html(),
                    Inspection::Libraries(p) => p.html(),
                    Inspection::Processes(p) => p.html_with_tree(x.process_tree.as_ref()),
                    Inspection::Bytes(_) => String::new(),
                    Inspection::Version(v) =>
                        format!("<p class=warning>{}</p>", escape(&v.summary())),
                    Inspection::System(s) =>
                        format!("<p class=warning>{}</p>", escape(&s.summary())),
                    Inspection::Zone(z) => format!("<p class=warning>{}</p>", escape(&z.summary())),
                    Inspection::Clock(c) =>
                        format!("<p class=warning>{}</p>", escape(&c.summary())),
                    Inspection::Regf(layout) => match &layout.trace {
                        Some(t) => format!(
                            "<h2>Control value</h2><p><code>{}</code> · {} · REG_DWORD = <b>{}</b></p><p>Start of the vk record in the source file · byte {} (from zero)</p>",
                            escape(&t.key_path),
                            escape(&t.name),
                            t.dword,
                            t.record_file_offset
                        ),
                        None => format!(
                            "<p>Empty root profile without subkeys or values. Root · {}</p>",
                            escape(x.plan.root.as_deref().unwrap_or_default())
                        ),
                    },
                },
                match &x.ledger {
                    Some(log) => format!(
                        "<h2>Chain of custody</h2><p>Consistent entries · {}. Last declared custodian · {}. The identities of the parties and their acknowledgments were not authenticated.</p>",
                        log.len_entries(),
                        escape(log.holder().unwrap_or(""))
                    ),
                    None => String::new(),
                },
                escape(&serde_json::to_string_pretty(x)?)
            ),
        ),
        Err(e) => (
            "Check failed",
            format!("<p role=alert>{}</p>", escape(&e.to_string())),
        ),
    };
    let template = include_str!("report.html");
    let (head, end) = template.split_once("<!--body-->").expect("static template");
    let reference_label = if audit {
        "of the last chain of custody entry"
    } else {
        "of the manifest"
    };
    let html = format!(
        "{head}<h1>{title}</h1><p class=warning>Lab check. Origin, time, and handover history remain unconfirmed.</p>{details}<h2>Reference</h2><p>Provided SHA-256 {reference_label}</p><code>{}</code><footer>DiFiro {version} · check time per system clock (ns since the Unix epoch) {}<br>Verifier SHA-256 <code>{program_sha256}</code></footer>{end}",
        escape(reference),
        checked_ns
    );
    Ok(html)
}

/// Deterministic offline view. Checking binds both the external digest and a fresh render.
pub(crate) fn derived(
    model: &impl serde::Serialize,
    title: &str,
    state: &str,
    summary: &str,
    path: &Path,
    anchor: Option<&str>,
) -> Result<(String, String)> {
    ensure(
        path.extension()
            .is_some_and(|x| x.eq_ignore_ascii_case("html")),
        "An .html file is required",
    )?;
    let (page, manifest) = derived_page(model, title, state, summary, VERSION)?;
    let sum = hash(page.as_bytes());
    if let Some(expected) = anchor {
        ensure(
            sum.eq_ignore_ascii_case(expected),
            "Checksum of the regenerated report does not match",
        )?;
        ensure(
            storage::read(path, page.len())? == page.as_bytes(),
            "Changed report",
        )?;
    } else {
        storage::write_new(path, page.as_bytes())?;
    }
    Ok((sum, manifest))
}

/// A saved definition package must reproduce the page with its original producer label.
pub(crate) fn derived_page(
    model: &impl serde::Serialize,
    title: &str,
    state: &str,
    summary: &str,
    version: &str,
) -> Result<(String, String)> {
    let title = escape(title);
    let json = serde_json::to_string(model)?;
    let manifest = hash(json.as_bytes());
    let page = format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>DiFiro | {title}</title>
<style>body{{margin:3em auto;max-width:65rem;padding:0 1em;color:#173345;font:16px system-ui}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.55}}</style>
<h1>{title}</h1><p>DiFiro {} · {}</p><pre>{}</pre>
<details><summary>Manifest · SHA-256 {manifest}</summary><pre id="manifest">{}</pre></details></html>"#,
        escape(version),
        escape(state),
        escape(summary),
        escape(&json)
    );
    Ok((page, manifest))
}
