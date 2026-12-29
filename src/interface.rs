//! Shared command contract for CLI and the native Windows form.
pub mod raw;
pub mod sb;
pub mod usb;
use crate::{Error, batch, batch::provenance::Format};
use serde::Serialize;
use std::path::Path;

#[derive(Serialize)]
pub struct Reply<T> {
    pub status: &'static str,
    pub code: u8,
    pub result: Option<T>,
    pub error: Option<String>,
    pub report_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_manifest_sha256: Option<String>,
    pub report_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_note: Option<&'static str>,
}

#[derive(Default)]
struct Options<'a> {
    limit: Option<u64>,
    marker: Option<&'a Path>,
    expected: Option<&'a str>,
    module: Option<crate::impact::CatalogItem>,
}

/// Compatibility parser for clients that cannot enforce a plan reference.
/// Never silently discard a requested SHA-256 check.
pub fn options(tail: &[String], collect: bool) -> crate::Result<(Option<u64>, Option<&Path>)> {
    let opts = parse_options(tail, collect)?;
    crate::ensure(
        opts.expected.is_none() && opts.module.is_none(),
        "Use the session interface to check the plan SHA-256 or to select a module",
    )?;
    Ok((opts.limit, opts.marker))
}

fn parse_options(tail: &[String], collect: bool) -> crate::Result<Options<'_>> {
    let bad = || Error::Invalid("Invalid or repeated option".into());
    let mut opts = Options::default();
    for pair in tail.chunks(2) {
        let [key, value] = pair else {
            return Err(bad());
        };
        match key.as_str() {
            "--only-module" if !collect && opts.module.is_none() => {
                let item = crate::impact::catalog()
                    .into_iter()
                    .find(|m| m.id() == value)
                    .ok_or_else(|| {
                        Error::Invalid(
                            "Unknown module. Check the list with difiro.exe modules.".into(),
                        )
                    })?;
                opts.module = Some(item);
            }
            "--limit-bytes"
                if opts.limit.is_none() && value.bytes().all(|c| c.is_ascii_digit()) =>
            {
                opts.limit = Some(value.parse().map_err(|_| bad())?)
            }
            "--stop-file" if collect && opts.marker.is_none() && value != "--plan-sha256" => {
                opts.marker = Some(Path::new(value))
            }
            "--plan-sha256" if collect && opts.expected.is_none() && crate::digest(value) => {
                opts.expected = Some(value)
            }
            _ => return Err(bad()),
        }
    }
    Ok(opts)
}

pub fn preflight(a: &[String]) -> Reply<batch::space::Preview> {
    let answer = match a {
        [cmd, base, plan, dir, tail @ ..] if cmd == "preflight" => parse_options(tail, false)
            .and_then(|opts| {
                let preview = batch::space::preview_plan(
                    Path::new(base),
                    Path::new(plan),
                    Path::new(dir),
                    opts.limit,
                )?;
                if let Some(module) = opts.module {
                    module.require_only(preview.items.iter().map(|p| p.profile.as_str()))?;
                }
                Ok(preview)
            }),
        _ => Err(Error::Invalid(
            "preflight SOURCE_DIR BATCH.json OUT [--limit-bytes N] [--only-module ID]".into(),
        )),
    };
    let (status, code, error) = match &answer {
        Ok(p) => match p.shortage() {
            Some(message) => ("insufficient_space", 8, Some(message)),
            None => ("space_estimate", 0, None),
        },
        Err(e) => {
            let (status, code) = match e {
                Error::NoSpace(_) => ("insufficient_space", 8),
                Error::SpaceUnknown(_) => ("space_unknown", 9),
                Error::Io(_) => ("io_error", 3),
                _ => ("rejected", 4),
            };
            (status, code, Some(e.to_string()))
        }
    };
    let result = answer.ok();
    Reply {
        status,
        code,
        error,
        result,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    }
}

const CHAIN_USAGE: &str = "chain-issue SESSION INDEX_SHA DECLARATION.json NEW.chain.json | (chain-retry | chain-respond) SESSION INDEX_SHA ENTRY.chain.json ENTRY_SHA DECLARATION.json | chain-audit SESSION INDEX_SHA ENTRY.chain.json ENTRY_SHA [--response RESPONSE_SHA] [--roles ROLES.json ROLES_SHA] [--time TIME.json TIME_SHA] [--html NEW.html | --check REPORT.html RECORD_SHA]";

pub fn chain(a: &[String]) -> Reply<batch::chain::History> {
    use batch::chain::{Action, run};
    let [cmd, dir, sha, first, second, tail @ ..] = a else {
        return usage_reply(CHAIN_USAGE);
    };
    let dir = Path::new(dir);
    let path = Path::new(first);
    let (path, action, report) = match (cmd.as_str(), tail) {
        ("chain-issue", []) => (Path::new(second), Action::Issue(path), tail),
        ("chain-retry", [input]) => (path, Action::Retry(second, Path::new(input)), &tail[1..]),
        ("chain-respond", [input]) => (path, Action::Respond(second, Path::new(input)), &tail[1..]),
        ("chain-audit", [flag, expected, rest @ ..]) if flag == "--response" => {
            (path, Action::Audit(second, Some(expected)), rest)
        }
        ("chain-audit", _) => (path, Action::Audit(second, None), tail),
        _ => return usage_reply(CHAIN_USAGE),
    };
    let (roles, report) = match report {
        [flag, file, expected, rest @ ..] if cmd == "chain-audit" && flag == "--roles" => {
            (Some((Path::new(file), expected)), rest)
        }
        _ => (None, report),
    };
    let (time, report) = match report {
        [flag, file, expected, rest @ ..] if cmd == "chain-audit" && flag == "--time" => {
            (Some((Path::new(file), expected)), rest)
        }
        _ => (None, report),
    };
    let mut reply = snapshot_reply(CHAIN_USAGE, dir, report, ("handover_pending", 6), || {
        let mut history = run(dir, sha, path, action)?;
        if let Some((file, expected)) = roles {
            history.check_roles(file, expected)?;
        }
        if let Some((file, expected)) = time {
            history.check_time(file, expected)?;
        }
        Ok(history)
    });
    if let Some(history) = &reply.result {
        reply.status = if history.retry {
            "handover_retry"
        } else {
            history.status()
        };
    }
    reply
}

/// CORE-09 always returns 5 for an inventory, even with no visible gaps in items.
pub fn recover(a: &[String]) -> Reply<batch::recovery::Snapshot> {
    let usage = "recover DIR PLAN_SHA256 [--html NEW.html | --check REPORT.html RECORD_SHA256]";
    let [cmd, dir, sha, tail @ ..] = a else {
        return usage_reply(usage);
    };
    if cmd != "recover" {
        return usage_reply(usage);
    }
    let dir = Path::new(dir);
    snapshot_reply(usage, dir, tail, ("batch_incomplete", 5), || {
        batch::recovery::inspect(dir, sha)
    })
}

fn snapshot_reply<T: batch::snapshot_report::SnapshotReport>(
    usage: &str,
    dir: &Path,
    tail: &[String],
    success: (&'static str, u8),
    inspect: impl FnOnce() -> crate::Result<T>,
) -> Reply<T> {
    let bad = || usage_reply(usage);
    let output = match tail {
        [] => None,
        [flag, path] if flag == "--html" => Some((Path::new(path), None)),
        [flag, path, reference] if flag == "--check" => {
            Some((Path::new(path), Some(reference.as_str())))
        }
        _ => return bad(),
    };
    let mut reply = bad();
    reply.error = None;
    match inspect().and_then(|snapshot| {
        let hashes = output
            .map(|(path, reference)| snapshot.report(dir, path, reference))
            .transpose()?;
        Ok((snapshot, hashes))
    }) {
        Ok((snapshot, hashes)) => {
            (reply.status, reply.code) = success;
            reply.result = Some(snapshot);
            if let Some(h) = hashes {
                reply.report_sha256 = Some(h.output);
                reply.report_manifest_sha256 = Some(h.receipt);
                reply.report_note = h.note;
            }
        }
        Err(e) => {
            (reply.status, reply.code) = if matches!(e, Error::Io(_)) {
                ("io_error", 3)
            } else {
                ("rejected", 4)
            };
            reply.error = Some(e.to_string());
        }
    }
    reply
}

pub fn session(a: &[String]) -> Reply<batch::Session> {
    execute(a, None)
}

/// Native collection requires an approved plan and exactly one stop source.
pub fn window_session(a: &[String], requested: &mut dyn FnMut() -> bool) -> Reply<batch::Session> {
    execute(a, Some(requested))
}

/// Result of the session itself, independent of any derivative write error.
pub fn session_code(x: &batch::Session) -> u8 {
    match x.scope {
        "batch_stopped" => 7,
        _ if x.failed > 0 => 5,
        "batch_unanchored" => 2,
        "batch_matches_reference_only" if !x.limited() => 0,
        _ => 6,
    }
}

pub const VIEW_USAGE: &str = "view DIR SHA256 [VIEW [NEW.tsv] [--filter CONDITION]] · without VIEW, lists categories · connections: IP filter 6,tcp,443,* · processes: filter pid=88, name=Lab.exe, or prefix=Lab · libraries, services, system, time, autostart, files, registry: no table in this version";

/// UI-15. A table of a checked session, identical for the console and the window.
/// A session that fails review yields no table. An export error stays separate
/// from the session result, like a report error.
pub fn view(a: &[String]) -> Reply<crate::view::Table> {
    let (a, filter) = match a {
        [rest @ .., flag, q] if flag == "--filter" => (rest, Some(q.as_str())),
        _ => (a, None),
    };
    let mut report_sha256 = None;
    let mut report_error = None;
    let r = match a {
        [cmd, dir, anchor, id, out @ ..] if cmd == "view" && out.len() <= 1 => (|| {
            use crate::view::{CONNECTIONS, PROCESSES};
            let known = crate::view::CATEGORIES.iter().any(|c| c.0 == id);
            crate::ensure(
                id == CONNECTIONS || id == PROCESSES,
                if known {
                    "This category has no table view yet"
                } else {
                    "Unknown view"
                },
            )?;
            let dir = Path::new(dir);
            // Reject a bad target before the session is read, as for a report.
            if let Some(path) = out.first() {
                batch::view::target(dir, Path::new(path))?;
            }
            let mut r = batch::review(dir, anchor)?;
            if let Some(q) = filter {
                // Each view takes only its own filter, never a comparison.
                if id == CONNECTIONS {
                    crate::ensure(
                        !q.contains('='),
                        "The connections view accepts only an IP filter",
                    )?;
                } else {
                    crate::ensure(
                        ["pid=", "name=", "prefix="]
                            .iter()
                            .any(|p| q.starts_with(p)),
                        "The processes view accepts only a pid=, name=, or prefix= filter",
                    )?;
                }
                r = r.viewed(dir, q)?;
            }
            let table = if id == CONNECTIONS {
                r.connections()
            } else {
                r.processes()
            };
            if let Some(path) = out.first() {
                match batch::view::save(dir, Path::new(path), &table) {
                    Ok(h) => report_sha256 = Some(h),
                    Err(e) => report_error = Some(e.to_string()),
                }
            }
            Ok((r.scope, session_code(&r), table))
        })(),
        _ => {
            return Reply {
                status: "usage",
                code: 64,
                error: Some(VIEW_USAGE.into()),
                result: None,
                report_sha256: None,
                report_manifest_sha256: None,
                report_note: None,
                report_error: None,
            };
        }
    };
    let (status, code) = match &r {
        Ok(_) if report_error.is_some() => ("report_error", 3),
        Ok((scope, code, _)) => (*scope, *code),
        Err(Error::SpaceUnknown(_)) => ("space_unknown", 9),
        Err(Error::NoSpace(_)) => ("insufficient_space", 8),
        Err(Error::MissingAnchor) => ("missing_reference", 2),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(Error::Invalid(_) | Error::Stopped(..)) => ("rejected", 4),
    };
    let error = r.as_ref().err().map(ToString::to_string);
    Reply {
        status,
        code,
        result: r.ok().map(|x| x.2),
        error,
        report_sha256,
        report_manifest_sha256: None,
        report_note: None,
        report_error,
    }
}

/// UI-18. Categories of a checked session, identical for the console and
/// the window. A session that fails review yields no catalog.
pub fn catalog(a: &[String]) -> Reply<crate::view::Catalog> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(VIEW_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let [cmd, dir, anchor] = a else { return reply };
    if cmd != "view" {
        return reply;
    }
    let r = batch::review(Path::new(dir), anchor);
    (reply.status, reply.code) = match &r {
        Ok(x) => (x.scope, session_code(x)),
        Err(Error::SpaceUnknown(_)) => ("space_unknown", 9),
        Err(Error::NoSpace(_)) => ("insufficient_space", 8),
        Err(Error::MissingAnchor) => ("missing_reference", 2),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(Error::Invalid(_) | Error::Stopped(..)) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok().map(|s| s.catalog());
    reply
}

/// One line about the checked session for the header of the viewer.
pub fn catalog_headline(reply: &Reply<crate::view::Catalog>) -> String {
    headline(
        reply.result.is_some(),
        reply.status,
        reply.code,
        "session not opened",
    )
}

fn headline(open: bool, status: &str, code: u8, closed: &str) -> String {
    let summary = match (open, status, code) {
        (false, _, 2) => format!("No reference checksum · {closed}"),
        (false, _, 3) => format!("Session read error · {closed}"),
        (false, ..) => format!("Session consistency not confirmed · {closed}"),
        (true, "report_error", _) => "Session checked · export write error".into(),
        (true, _, 0) => "Checksums match · matches the reference within the plan scope".into(),
        (true, _, 5) => "Checksums match · session incomplete".into(),
        (true, _, 7) => "Checksums match · session stopped".into(),
        (true, ..) => "Checksums match · limited content check".into(),
    };
    format!("{summary} · {status} · code {code} · Read-only")
}

/// One line about the checked session for the header of a view.
pub fn view_headline(reply: &Reply<crate::view::Table>) -> String {
    headline(
        reply.result.is_some(),
        reply.status,
        reply.code,
        "table not opened",
    )
}

pub const CONTROL_USAGE: &str = "control DIR SHA256";

/// UI-17. The control table of a saved session, identical for the console and
/// the window. The table is always present. `open` in it and the code say
/// whether the session passed the same review as `review` and `view`.
pub fn control(a: &[String]) -> Reply<crate::control::Control> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(CONTROL_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let [cmd, dir, anchor] = a else { return reply };
    if cmd != "control" {
        return reply;
    }
    let (control, r) = batch::control::run(Path::new(dir), anchor);
    (reply.status, reply.code) = match &r {
        Ok(x) => (x.scope, session_code(x)),
        Err(Error::MissingAnchor) => ("missing_reference", 2),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.err().map(|e| e.to_string());
    reply.result = Some(control);
    reply
}

/// One line about the control for the header of the opening screen.
pub fn control_headline(reply: &Reply<crate::control::Control>) -> String {
    headline(
        reply.result.as_ref().is_some_and(|c| c.open),
        reply.status,
        reply.code,
        "session not opened",
    )
}

pub const TREE_PLAN_USAGE: &str = "tree-plan FOLDER NEW_PLAN.json [--include MASKS] [--exclude-file PATTERNS] [--exclude-dir PATTERNS]";

/// One line about a tree plan for the header of the plan screen.
pub fn tree_plan_headline(reply: &Reply<crate::tree_plan::Outcome>) -> String {
    let summary = match (reply.result.is_some(), reply.code) {
        (true, 0) => "Plan complete · new file saved",
        (true, _) => "Plan incomplete · new file saved, check notes",
        (false, 64) => "Provide a folder and a new plan file",
        (false, 3) => "Read or write error · no plan",
        (false, _) => "Refused · no plan",
    };
    format!("{summary} · {} · code {}", reply.status, reply.code)
}

/// The whole tree-plan reply as text to read and copy. Lines end with CR LF.
pub fn tree_plan_text(reply: &Reply<crate::tree_plan::Outcome>) -> String {
    let Some(o) = &reply.result else {
        return format!(
            "No plan in the response.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let mut out = format!(
        "Plan: {}\r\nPlan SHA-256: {}\r\n\r\n",
        o.plan, o.plan_sha256
    );
    for [name, n] in o.summary.rows() {
        out.push_str(&format!("{name}: {n}\r\n"));
    }
    let f = &o.filters;
    let show = |v: &[String]| {
        if v.is_empty() {
            "none".to_owned()
        } else {
            v.join(" | ")
        }
    };
    out.push_str(&format!(
        "\r\nFile masks: {}\r\nExcluded files: {}\r\nExcluded folders: {}\r\nNames are compared case-insensitively.\r\n",
        show(&f.include),
        show(&f.exclude_files),
        show(&f.exclude_directories)
    ));
    if o.summary.case_collisions > 0 {
        out.push_str(
            "\r\nOne folder has names that differ only in case: the collides_with field in the plan file points to the pair. A case-insensitive destination cannot hold both.\r\n",
        );
    }
    if !o.complete {
        out.push_str(
            "\r\nPlan incomplete: the unreadable_directory, changed, cycle, and limit entries in the plan file show what was not covered.\r\n",
        );
    }
    out.push_str(
        "\r\nThe plan was built from directory listings. Reparse points were not traversed. The new plan file was saved outside the tree. The plan does not start collection yet.",
    );
    out
}

/// RC-06. Plan of one allowed directory tree, shared by the CLI and the window.
/// 0 means every name was accounted for and every directory was listed;
/// 6 means the plan was saved but is incomplete (unreadable, changed, limit).
pub fn tree_plan(a: &[String]) -> Reply<crate::tree_plan::Outcome> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(TREE_PLAN_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let [cmd, root, out, options @ ..] = a else {
        return reply;
    };
    if cmd != "tree-plan" || options.len() % 2 != 0 {
        return reply;
    }
    let (mut include, mut files, mut dirs) = (Vec::new(), Vec::new(), Vec::new());
    for pair in options.chunks(2) {
        match pair[0].as_str() {
            "--include" => include.push(pair[1].clone()),
            "--exclude-file" => files.push(pair[1].clone()),
            "--exclude-dir" => dirs.push(pair[1].clone()),
            _ => return reply,
        }
    }
    let r = crate::tree_plan::Filters::parse(&include, &files, &dirs)
        .and_then(|f| crate::tree_plan::build(Path::new(root), Path::new(out), &f));
    (reply.status, reply.code) = match &r {
        Ok(x) if x.complete => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// UI-16. The computer that runs DiFiro now.
pub fn station(a: &[String]) -> Reply<crate::station::Station> {
    let known = matches!(a, [cmd] if cmd == "station");
    Reply {
        status: if known { "station" } else { "usage" },
        code: if known { 0 } else { 64 },
        result: known.then(crate::station::Station::current),
        error: (!known).then(|| "station".into()),
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    }
}

pub const HIVE_HEADER_USAGE: &str = "hive-header HIVE_COPY";

/// REG-03. Base block of one hive copy, shared by the CLI and the window.
/// 0 clean; 6 the copy needs its logs or breaks the format; 4 not a hive.
pub fn hive_header(a: &[String]) -> Reply<crate::hive::header::Header> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(HIVE_HEADER_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let [cmd, path] = a else {
        return reply;
    };
    if cmd != "hive-header" {
        return reply;
    }
    let r = crate::hive::header::read(Path::new(path));
    (reply.status, reply.code) = match &r {
        Ok(h) if h.state == "clean" => ("clean", 0),
        Ok(h) => (h.state, 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The hive header reply as text to read and copy. Lines end with CR LF.
pub fn hive_header_text(reply: &Reply<crate::hive::header::Header>) -> String {
    let Some(h) = &reply.result else {
        return format!(
            "No header in the response.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let state = match h.state {
        "clean" => "consistent, counters match",
        "needs_logs" => "write not completed, check the LOG1 and LOG2 logs",
        _ => "does not match the format description",
    };
    let time = |t: &crate::hive::header::Filetime| t.utc.clone().unwrap_or_else(|| t.raw.clone());
    let mut out = format!(
        "Copy: {}\r\nSHA-256: {}\r\nState: {state}\r\n\r\nSequences: {} / {}\r\nBlock checksum: stored {}, calculated {}\r\nLast write: {}\r\nVersion: {}\r\nFile type: {} ({})\r\nName in header: {}\r\nhbin block data: {} B, file {} B\r\n",
        h.source,
        h.sha256,
        h.primary_sequence,
        h.secondary_sequence,
        h.checksum.stored,
        h.checksum.computed,
        time(&h.last_written),
        h.version,
        h.file_type,
        h.file_type_name,
        h.file_name
            .text
            .as_deref()
            .unwrap_or("(cannot be read, see raw_hex)"),
        h.hive_bins_data_size,
        h.layout.file_size,
    );
    if let Some(f) = &h.first_bin {
        out.push_str(&format!(
            "Time in the first hbin block: {}\r\n",
            time(&f.timestamp)
        ));
    }
    if h.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &h.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str("\r\nThe copy was opened read-only. Logs were not applied.");
    out
}

pub const HIVE_CELLS_USAGE: &str = "hive-cells HIVE_COPY [--cells]";

/// REG-04. Bins and cells of one hive copy, shared by the CLI and the
/// window. 0 every bin and cell passed; 6 the walk stopped somewhere or the
/// root is wrong; 4 not a hive; 3 read error. `--cells` adds the lists.
pub fn hive_cells(a: &[String]) -> Reply<crate::hive::cells::Cells> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(HIVE_CELLS_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let (path, lists) = match a {
        [cmd, path] if cmd == "hive-cells" => (path, false),
        [cmd, path, flag] if cmd == "hive-cells" && flag == "--cells" => (path, true),
        _ => return reply,
    };
    let r = crate::hive::cells::read(Path::new(path), lists);
    (reply.status, reply.code) = match &r {
        Ok(c) if c.state == "complete" => ("complete", 0),
        Ok(_) => ("stopped", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The cell walk reply as text to read and copy. Lines end with CR LF.
pub fn hive_cells_text(reply: &Reply<crate::hive::cells::Cells>) -> String {
    let Some(c) = &reply.result else {
        return format!(
            "No cell walk result.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let state = match c.state {
        "complete" => "all blocks and cells within bounds",
        _ => "walk stopped in part of the data, see notes",
    };
    let signatures = c
        .signatures
        .iter()
        .map(|(k, v)| format!("{k} {v}"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut out = format!(
        "Copy: {}\r\nSHA-256: {}\r\nState: {state}\r\nHeader: {}\r\n\r\nhbin blocks: {}\r\nAllocated cells: {} ({} B)\r\nFree cells: {} ({} B)\r\nAllocated cell signatures: {signatures}\r\nRead: {} B of {} B, gaps {} B\r\nRoot: {} ({})\r\nCell list SHA-256: {}\r\n",
        c.source,
        c.sha256,
        c.header_state,
        c.bins,
        c.cells_allocated,
        c.bytes_allocated,
        c.cells_free,
        c.bytes_free,
        c.walked_bytes,
        c.walk_end,
        c.gap_bytes,
        c.root.offset,
        c.root.state,
        c.cells_sha256,
    );
    if c.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &c.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
        if c.findings_dropped > 0 {
            out.push_str(&format!(
                "- and {} more notes without description\r\n",
                c.findings_dropped
            ));
        }
    }
    out.push_str("\r\nThe copy was opened read-only. Logs were not applied.");
    out
}

pub const HIVE_KEYS_USAGE: &str = "hive-keys HIVE_COPY [--keys]";

/// REG-05 and REG-06. Key tree of one hive copy expanded through its
/// subkey lists, with decoded key names, shared by the CLI and the window.
/// 0 every list and name passed; 6 a list, a key, a name or the cell walk
/// is wrong (the tree is partial or a name is kept raw); 4 not a hive;
/// 3 read error. `--keys` adds the key list in walk order.
pub fn hive_keys(a: &[String]) -> Reply<crate::hive::keys::Keys> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(HIVE_KEYS_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let (path, lists) = match a {
        [cmd, path] if cmd == "hive-keys" => (path, false),
        [cmd, path, flag] if cmd == "hive-keys" && flag == "--keys" => (path, true),
        _ => return reply,
    };
    let r = crate::hive::keys::read(Path::new(path), lists);
    (reply.status, reply.code) = match &r {
        Ok(k) if k.state == "complete" => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The key tree reply as text to read and copy. Lines end with CR LF.
pub fn hive_keys_text(reply: &Reply<crate::hive::keys::Keys>) -> String {
    let Some(k) = &reply.result else {
        return format!(
            "No key expansion result.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let state = match k.state {
        "complete" => "all subkey lists expanded without errors",
        _ => "tree incomplete or with errors, see notes",
    };
    let lists = if k.lists.is_empty() {
        "none".to_string()
    } else {
        k.lists
            .iter()
            .map(|(s, n)| format!("{s} {n}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut out = format!(
        "Copy: {}\r\nSHA-256: {}\r\nState: {state}\r\nHeader: {}\r\nCells: {} (notes {})\r\n\r\nRoot: {}\r\nKeys in tree: {}\r\nMaximum depth: {}\r\nLists: {lists}\r\nList elements: {}\r\nAllocated nk outside the tree: {}\r\nKey list SHA-256: {}\r\n\r\nRoot name: {}\r\nCompressed names (Latin-1): {}\r\nUTF-16 names: {}\r\nNames kept raw with an error: {}\r\nEmpty names below the root: {}\r\nNames with a NUL character: {}\r\nNames with a backslash: {}\r\nName list SHA-256: {}\r\n",
        k.source,
        k.sha256,
        k.header_state,
        k.cells_state,
        k.cells_findings,
        k.root,
        k.keys,
        k.max_depth,
        k.elements,
        k.nk_unreached,
        k.keys_sha256,
        k.root_name.as_deref().unwrap_or("(none)"),
        k.names.latin1,
        k.names.utf16,
        k.names.errors,
        k.names.empty,
        k.names.with_nul,
        k.names.with_separator,
        k.names_sha256,
    );
    if k.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &k.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
        if k.findings_dropped > 0 {
            out.push_str(&format!(
                "- and {} more notes without description\r\n",
                k.findings_dropped
            ));
        }
    }
    out.push_str(
        "\r\nThe copy was opened read-only. Logs were not applied. Key values are shown by the hive-values command.",
    );
    out
}

pub const HIVE_VALUES_USAGE: &str = "hive-values HIVE_COPY [--values]";

/// REG-07. Values of every key of one hive copy: raw data kept with its
/// SHA-256, strings, string lists and numbers decoded; shared by the CLI and
/// the window. 0 the tree and every value were read whole; 6 something is
/// cut or broken (a big data segment included); 4 not a hive; 3 read error.
/// `--values` adds the value list in walk order.
pub fn hive_values(a: &[String]) -> Reply<crate::hive::values::Values> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(HIVE_VALUES_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let (path, lists) = match a {
        [cmd, path] if cmd == "hive-values" => (path, false),
        [cmd, path, flag] if cmd == "hive-values" && flag == "--values" => (path, true),
        _ => return reply,
    };
    let r = crate::hive::values::read(Path::new(path), lists);
    (reply.status, reply.code) = match &r {
        Ok(v) if v.state == "complete" => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The values reply as text to read and copy. Lines end with CR LF.
pub fn hive_values_text(reply: &Reply<crate::hive::values::Values>) -> String {
    let Some(v) = &reply.result else {
        return format!(
            "No value read result.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let state = match v.state {
        "complete" => "all values read in full",
        _ => "read incomplete or with errors, see notes",
    };
    let types = if v.types.is_empty() {
        "none".to_string()
    } else {
        v.types
            .iter()
            .map(|(t, n)| format!("{t} {n}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let c = &v.counts;
    let mut out = format!(
        "Copy: {}\r\nSHA-256: {}\r\nState: {state}\r\nHeader: {}\r\nCells: {}\r\nKey tree: {} (keys {})\r\n\r\nValues: {}\r\nKeys with values: {}\r\nDefault values (unnamed): {}\r\nData in the record field: {}\r\nData in a cell: {}\r\nNo data: {}\r\nBig data from segments (db): {}, incomplete: {}\r\nTruncated data: {}\r\nKept raw (not decoded): {}\r\nTypes: {types}\r\nKey list SHA-256: {}\r\nValue list SHA-256: {}\r\n",
        v.source,
        v.sha256,
        v.header_state,
        v.cells_state,
        v.keys_state,
        v.keys,
        c.values,
        c.keys_with_values,
        c.default_values,
        c.inline,
        c.cell,
        c.empty,
        c.big,
        c.big_incomplete,
        c.cut,
        c.decode_errors,
        v.keys_sha256,
        v.values_sha256,
    );
    if v.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &v.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
        if v.findings_dropped > 0 {
            out.push_str(&format!(
                "- and {} more notes without description\r\n",
                v.findings_dropped
            ));
        }
    }
    out.push_str(
        "\r\nThe copy was opened read-only. Logs were not applied. Raw data of each value is retained (SHA-256 in the --values list).",
    );
    out
}

pub const HIVE_APPS_USAGE: &str = "hive-apps HIVE_COPY [HIVE_COPY ...]";

/// SYS-10. Installed applications from the Uninstall keys of SOFTWARE and
/// NTUSER.DAT copies, shared by the CLI and the window. 0 every copy read
/// whole and of a known kind; 6 a copy stopped early, is of an unknown kind
/// or could not be read while another was; 4 the paths were refused or no
/// copy is a hive; 3 no copy could be read.
pub fn hive_apps(a: &[String]) -> Reply<crate::hive::apps::Apps> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(HIVE_APPS_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let Some((cmd, files)) = a.split_first() else {
        return reply;
    };
    if cmd != "hive-apps" || files.is_empty() || files.iter().any(|f| f.starts_with("--")) {
        return reply;
    }
    let paths: Vec<&Path> = files.iter().map(Path::new).collect();
    let r = crate::hive::apps::inventory(&paths);
    (reply.status, reply.code) = match &r {
        Ok(s) if s.state == "complete" => ("complete", 0),
        Ok(s) if s.sources.iter().any(|x| x.sha256.is_some()) => ("incomplete", 6),
        Ok(s) if s.sources.iter().any(|x| x.state == "io_error") => ("io_error", 3),
        Ok(_) => ("rejected", 4),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The inventory as text to read and copy. Lines end with CR LF.
pub fn hive_apps_text(reply: &Reply<crate::hive::apps::Apps>) -> String {
    let Some(s) = &reply.result else {
        return format!(
            "No application inventory.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let mut out = format!(
        "State: {}\r\n",
        if s.state == "complete" {
            "whole copies of a known kind read"
        } else {
            "inventory incomplete, see notes"
        }
    );
    for x in &s.sources {
        out.push_str(&format!(
            "\r\nCopy {}: {}\r\nSHA-256: {}\r\nRead: {}{}\r\nKind: {}\r\n",
            x.index,
            x.source,
            x.sha256.as_deref().unwrap_or("-"),
            x.state,
            x.error
                .as_deref()
                .map_or(String::new(), |e| format!(" ({e})")),
            match x.scope {
                "machine" => "SOFTWARE, per-computer installations",
                "user" => "NTUSER.DAT, per-user installations",
                _ => "not determined",
            }
        ));
        for v in &x.views {
            out.push_str(&format!(
                "View {}: {} ({})\r\n",
                v.view,
                v.path,
                if v.present {
                    format!("entries {}", v.entries)
                } else {
                    "key not found".to_string()
                }
            ));
        }
    }
    let c = &s.counts;
    out.push_str(&format!(
        "\r\nComputer, 64-bit view: {}\r\nComputer, 32-bit view: {}\r\nComputer, view not determined: {}\r\nUser: {}\r\nUser, WOW6432Node key: {}\r\nShown in Programs and Features (approximate): {}\r\nHidden: {}\r\nRows: {}{}\r\nRows SHA-256: {}\r\n",
        c.machine_64,
        c.machine_32,
        c.machine_native,
        c.user_shared,
        c.user_wow_key,
        c.shown,
        c.hidden,
        s.rows_total,
        if s.rows_cut {
            format!(", list truncated to {}", s.rows.len())
        } else {
            String::new()
        },
        s.rows_sha256
    ));
    if !s.rows.is_empty() {
        out.push_str(
            "\r\nApplications (copy | scope/view | key | name | version | publisher | date | visibility):\r\n",
        );
        let t = |v: &Option<String>| {
            v.as_deref()
                .map_or("-".into(), |x| x.escape_debug().to_string())
        };
        for x in &s.rows {
            let mut line = format!(
                "- {} | {}/{} | {} | {} | {} | {} | {} | {}",
                x.source,
                x.scope,
                x.view,
                x.key.escape_debug(),
                t(&x.display_name),
                t(&x.display_version),
                t(&x.publisher),
                x.install_day.clone().unwrap_or_else(|| t(&x.install_date)),
                if x.shown {
                    "visible".to_string()
                } else {
                    format!("hidden: {}", x.hidden.join(", "))
                }
            );
            if !x.notes.is_empty() {
                line.push_str(&format!(" | {}", x.notes.join(", ")));
            }
            out.push_str(&line);
            out.push_str("\r\n");
        }
    }
    if s.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &s.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str(
        "\r\nCopies were opened read-only. The inventory comes from the Uninstall keys; a program removed without its uninstaller may remain there, and a program without an entry is not visible.",
    );
    out
}

pub const LNK_INFO_USAGE: &str = "lnk-info LNK_FILE [--code-page 1250|1252]";

/// LNK-01 to LNK-06. Header of a shortcut copy, what it recorded about the
/// target and its strings, shared by the CLI and the window. ANSI bytes get
/// text only in the code page named with `--strona-kodowa`. The copy is read as bytes;
/// no target, share or argument is touched. 0 header read and the declared
/// structures follow it; 6 the file ends where the flags promise more; 4 not
/// a Shell Link or cut inside the header; 3 the copy could not be read.
pub fn lnk_info(a: &[String]) -> Reply<crate::lnk::header::Info> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(LNK_INFO_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let (cmd, file, codepage) = match a {
        [cmd, file] => (cmd, file, None),
        [cmd, file, opt, cp] if opt == "--code-page" => match cp.parse::<u16>() {
            Ok(n) if crate::lnk::codepage::SUPPORTED.contains(&n) => (cmd, file, Some(n)),
            _ => {
                reply.error = Some(format!(
                    "{LNK_INFO_USAGE}; code page {cp} is unsupported, available: 1250, 1252"
                ));
                return reply;
            }
        },
        _ => return reply,
    };
    if cmd != "lnk-info" || file.starts_with("--") {
        return reply;
    }
    let r = crate::lnk::header::read(Path::new(file), codepage);
    (reply.status, reply.code) = match &r {
        Ok(s) if s.state == "complete" => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// Arguments of `lnk-info` for the window fields: the file, and the code
/// page only when one is typed. An empty file field gives the usage reply.
pub fn lnk_info_args(file: &str, codepage: &str) -> Vec<String> {
    let mut a = vec!["lnk-info".to_owned()];
    let (file, codepage) = (file.trim(), codepage.trim());
    if !file.is_empty() {
        a.push(file.to_owned());
        if !codepage.is_empty() {
            a.extend(["--code-page".to_owned(), codepage.to_owned()]);
        }
    }
    a
}

/// One line above the shortcut text in the window: what the reply means,
/// with the status and exit code that `difiro.exe lnk-info` gives.
pub fn lnk_info_headline(reply: &Reply<crate::lnk::header::Info>) -> String {
    let summary = match (&reply.result, reply.code) {
        (Some(_), 0) => "Shortcut read, structures declared in the flags are in the file",
        (Some(_), _) => "Partial result, see notes",
        (None, 64) => "Provide an .lnk file; code page 1250, 1252, or an empty field",
        (None, 3) => "Copy read error",
        (None, _) => "Refused: this is not a Shell Link shortcut or the header is truncated",
    };
    format!("{summary} · {} · code {}", reply.status, reply.code)
}

pub fn lnk_info_text(reply: &Reply<crate::lnk::header::Info>) -> String {
    use crate::lnk::header::Time;
    let Some(s) = &reply.result else {
        return format!(
            "Shortcut header not read.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let time = |t: &Time| match t.state {
        "absent" => "none (zero: time not recorded)".to_string(),
        "set" => format!("{} (raw {})", t.utc.as_deref().unwrap_or("-"), t.raw),
        _ => format!("invalid (raw {})", t.raw),
    };
    let own = |t: &Option<Time>| t.as_ref().map_or("unknown".into(), time);
    let h = &s.header;
    let flags: Vec<String> = h
        .link_flags
        .iter()
        .map(|f| format!("{} {}", f.letter, f.name))
        .collect();
    let mut hotkey: Vec<String> = h.hotkey.modifiers.iter().map(|m| m.to_string()).collect();
    if let Some(k) = &h.hotkey.key {
        hotkey.push(k.clone());
    }
    let t = &s.target;
    let mut out = format!(
        "State: {}\r\nCopy: {}\r\nSHA-256: {}\r\nSize: {} B (per header {} B)\r\nCLSID: {}\r\nLinkFlags: {} ({})\r\nShowCommand: {} ({})\r\nHotKey: {} ({})\r\n\r\nTarget according to the shortcut (recorded when the shortcut was created):\r\n- attributes: {} ({})\r\n- creation: {}\r\n- access: {}\r\n- write: {}\r\n- size: {} B (low 32 bits)\r\n- icon index: {}\r\n\r\nThe shortcut file itself ({}):\r\n- creation: {}\r\n- modification: {}\r\n- access: {}\r\n",
        if s.state == "complete" {
            "header read, structures declared in the flags are in the file"
        } else {
            "partial result, see notes"
        },
        s.source,
        s.sha256,
        s.size,
        s.after_header,
        h.clsid,
        h.link_flags_raw,
        if flags.is_empty() {
            "none".into()
        } else {
            flags.join(", ")
        },
        h.show_command.raw,
        h.show_command.effective,
        h.hotkey.raw,
        if hotkey.is_empty() {
            "none".into()
        } else {
            hotkey.join("+")
        },
        t.attributes_raw,
        if t.attributes.is_empty() {
            "none".into()
        } else {
            t.attributes.join(", ")
        },
        time(&t.creation),
        time(&t.access),
        time(&t.write),
        t.file_size,
        t.icon_index,
        s.link_file.origin,
        own(&s.link_file.created),
        own(&s.link_file.modified),
        own(&s.link_file.accessed),
    );
    if let Some(l) = &s.target_id_list {
        out.push_str(&lnk_idlist_text(l));
    }
    if let Some(l) = &s.link_info {
        out.push_str(&lnk_link_info_text(l));
    }
    if let Some(d) = &s.string_data {
        out.push_str(&lnk_strings_text(d));
    }
    if let Some(e) = &s.extra_data {
        out.push_str(&lnk_extra_text(e));
    }
    out.push_str(&lnk_paths_text(&s.target_paths));
    out.push_str(&match &s.codepage {
        Some(c) => format!(
            "\r\nANSI string code page: {} ({}; table {}); strings read: {}, with a byte that has no character in this code page: {}.\r\n",
            c.name, c.origin, c.table, c.decoded, c.undefined
        ),
        None => "\r\nANSI string code page: not specified; non-ASCII bytes are given only in hexadecimal (--code-page 1250 or 1252).\r\n"
            .into(),
    });
    if s.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &s.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str(
        "\r\nThe shortcut was read only as the bytes of the copy: the target, network shares, and arguments were not opened or run.",
    );
    out
}

pub const JL_KIND_USAGE: &str = "jl-kind JUMP_LIST_FILE";
pub const JL_STREAMS_USAGE: &str = "jl-streams JUMP_LIST_FILE [--sectors]";

fn usage_reply<T>(usage: &str) -> Reply<T> {
    Reply {
        status: "usage",
        code: 64,
        error: Some(usage.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    }
}

/// JL-01. Kind of a Jump List copy from its bytes; the extension is only
/// compared. 0 Automatic or Custom recognised and, for Automatic, the
/// container read whole; 6 Automatic with a damaged container or a compound
/// file that cannot be read; 4 not a Jump List (result kept, with the
/// evidence); 3 the copy could not be read.
pub fn jl_kind(a: &[String]) -> Reply<crate::jumplist::kind::Kind> {
    let mut reply = usage_reply(JL_KIND_USAGE);
    let [cmd, file] = a else { return reply };
    if cmd != "jl-kind" || file.starts_with("--") {
        return reply;
    }
    match crate::jumplist::kind::read(Path::new(file)) {
        Ok(k) => {
            (reply.status, reply.code, reply.error) = match (k.kind, k.container_state) {
                ("automatic", Some("complete")) | ("custom", _) => ("complete", 0, None),
                ("automatic", _) | ("compound_unreadable", _) => (
                    "incomplete",
                    6,
                    Some("JL [container_damaged]: compound container damaged, see notes".into()),
                ),
                _ => (
                    "rejected",
                    4,
                    Some(format!("JL [not_jump_list]: bytes indicate {}", k.kind)),
                ),
            };
            reply.result = Some(k);
        }
        Err(e) => {
            (reply.status, reply.code) = match e {
                Error::Io(_) => ("io_error", 3),
                _ => ("rejected", 4),
            };
            reply.error = Some(e.to_string());
        }
    }
    reply
}

/// JL-02. Inventory of the streams of a compound file with the sector chain
/// of each. 0 every chain complete; 6 at least one chain or the directory,
/// FAT or DIFAT damaged (complete streams keep their hashes, broken ones get
/// none); 4 not a compound file or no root entry; 3 the copy could not be
/// read.
pub fn jl_streams(a: &[String]) -> Reply<crate::jumplist::cfb::Container> {
    let mut reply = usage_reply(JL_STREAMS_USAGE);
    let (cmd, file, sectors) = match a {
        [cmd, file] => (cmd, file, false),
        [cmd, file, opt] if opt == "--sectors" => (cmd, file, true),
        _ => return reply,
    };
    if cmd != "jl-streams" || file.starts_with("--") {
        return reply;
    }
    let r = crate::jumplist::cfb::read(Path::new(file)).map(|p| {
        if sectors {
            p.with_sectors()
        } else {
            p.container
        }
    });
    (reply.status, reply.code) = match &r {
        Ok(c) if c.state == "complete" => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// Text of `jl-kind` and `jl-streams` for the window, shared with the CLI
/// replies above.
pub fn jl_text(
    kind: &Reply<crate::jumplist::kind::Kind>,
    streams: Option<&Reply<crate::jumplist::cfb::Container>>,
) -> String {
    let mut out = String::new();
    match &kind.result {
        None => {
            return format!(
                "File not recognized.\r\nError: {}",
                kind.error.as_deref().unwrap_or("no description")
            );
        }
        Some(k) => {
            out.push_str(&format!(
                "Kind from bytes: {}\r\nExtension indicates: {}\r\nAppID from name: {}\r\nCopy: {}\r\nSHA-256: {}\r\nSize: {} B\r\nBasis:\r\n",
                k.kind,
                k.by_extension.unwrap_or("none"),
                k.app_id.as_deref().unwrap_or("none"),
                k.source,
                k.sha256,
                k.size
            ));
            for e in &k.evidence {
                out.push_str(&format!("- {e}\r\n"));
            }
            for f in &k.findings {
                out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
            }
        }
    }
    if let Some(Reply {
        result: Some(c), ..
    }) = streams
    {
        out.push_str(&format!(
            "\r\nContainer: version {}, sector {} B, state {}\r\nStreams: {} (full {})\r\n",
            c.header.major_version,
            c.header.sector_size,
            c.state,
            c.streams_total,
            c.streams_complete
        ));
        for e in c.entries.iter().filter(|e| e.object_type == "stream") {
            let ch = e.chain.as_ref();
            out.push_str(&format!(
                "- {} · {} B · {} · {}{}\r\n",
                e.path.as_deref().unwrap_or(&format!("(orphan) {}", e.name)),
                e.size,
                ch.map_or("-", |c| c.storage),
                ch.map_or("-", |c| c.state),
                ch.and_then(|c| c.reason)
                    .map_or(String::new(), |r| format!(" ({r})"))
            ));
        }
        for f in &c.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str(
        "\r\nThe copy was opened read-only. The kind was determined from the bytes; the extension was only compared. A stream with a damaged chain has no checksum or content.",
    );
    out
}

pub const JL_DESTLIST_USAGE: &str = "jl-destlist JUMP_LIST_FILE";

/// JL-03 and JL-04. The DestList of an Automatic Destinations copy. 0 read
/// whole with the header numbers agreeing, an empty stream (0 B), or a
/// Custom Destinations copy (which has no DestList); 6 numbers disagree,
/// the stream is cut, missing, has a broken chain or a version whose
/// entries are not known; 4 not a Jump List or a damaged container header;
/// 3 the copy could not be read.
pub fn jl_destlist(a: &[String]) -> Reply<crate::jumplist::destlist::DestList> {
    let mut reply = usage_reply(JL_DESTLIST_USAGE);
    let [cmd, file] = a else { return reply };
    if cmd != "jl-destlist" || file.starts_with("--") {
        return reply;
    }
    let r = crate::jumplist::destlist::read(Path::new(file));
    (reply.status, reply.code) = match &r {
        Ok(d) if matches!(d.state, "complete" | "empty" | "not_applicable") => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = match &r {
        Ok(d) if reply.code == 6 => Some(format!(
            "JL [destlist_{}]: DestList not fully read or does not match, see notes",
            d.state
        )),
        Ok(_) => None,
        Err(e) => Some(e.to_string()),
    };
    reply.result = r.ok();
    reply
}

/// Text of `jl-destlist` for the window, shared with the CLI reply above.
pub fn jl_destlist_text(reply: &Reply<crate::jumplist::destlist::DestList>) -> String {
    let Some(d) = &reply.result else {
        return format!(
            "DestList not read.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let mut out = format!(
        "DestList: state {}\r\nKind from bytes: {}\r\nCopy: {}\r\nSHA-256: {}\r\n",
        d.state, d.kind, d.source, d.sha256
    );
    if let Some(s) = &d.stream {
        out.push_str(&format!(
            "Stream: directory entry {}, {} B, {} · {}, SHA-256 {}\r\n",
            s.id,
            s.size,
            s.storage,
            s.chain_state,
            s.sha256.as_deref().unwrap_or("none (damaged chain)")
        ));
    }
    if let Some(h) = &d.header {
        out.push_str(&format!(
            "Version: {} (layout {})\r\nEntries: header {}, read {}\r\nPinned: header {}, read {}\r\n",
            h.version,
            h.layout.unwrap_or("unknown"),
            h.entries_declared,
            d.entries_read,
            h.pinned_declared,
            d.pinned_read
        ));
    }
    if !d.entries.is_empty() {
        out.push_str("\r\nNo. · stream · last change (UTC) · pin · interactions · host · path\r\n");
    }
    for e in &d.entries {
        let time = match e.last_modified.state {
            "set" => e.last_modified.utc.clone().unwrap_or_default(),
            "absent" => "none (0)".into(),
            _ => format!("invalid ({})", e.last_modified.raw),
        };
        let pin = match (e.pin.state, e.pin.position) {
            ("pinned", Some(p)) => format!("pinned, position {p}"),
            ("unpinned", _) => "no".into(),
            _ => format!("invalid ({})", e.pin.raw),
        };
        let count = e
            .interaction_count
            .value
            .map_or("field missing".into(), |v| v.to_string());
        out.push_str(&format!(
            "- {} · {} · {} · {} · {} · {} · {}\r\n",
            e.entry_number,
            e.stream_name,
            time,
            pin,
            count,
            e.hostname.as_deref().unwrap_or("-"),
            e.path
        ));
    }
    if !d.findings.is_empty() {
        out.push_str("\r\nNotes:\r\n");
    }
    for f in &d.findings {
        out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
    }
    out.push_str(
        "\r\nCounts from the header are shown next to the counts read and do not correct anything. A missing time and a missing counter field (version 1) are not zero; pin 0 is the first position. Entries were read to the end of the stream.",
    );
    out
}

pub const JL_LINKS_USAGE: &str = "jl-links JUMP_LIST_FILE";
pub const JL_REF_USAGE: &str = "jl-ref JUMP_LIST_FILE REFERENCE";

/// JL-05, JL-06 and JL-08. The shortcuts of a Jump List with their
/// references. 0 every entry paired with its stream (Automatic) or every
/// Custom record read to its end, also an empty list; 6 an entry without
/// stream, a stream without entry, bytes that are no shortcut, a cut file,
/// a broken chain or a DestList not read whole; 4 not a Jump List or a
/// damaged container header; 3 the copy could not be read.
pub fn jl_links(a: &[String]) -> Reply<crate::jumplist::links::Links> {
    let mut reply = usage_reply(JL_LINKS_USAGE);
    let [cmd, file] = a else { return reply };
    if cmd != "jl-links" || file.starts_with("--") {
        return reply;
    }
    let r = crate::jumplist::links::read(Path::new(file));
    (reply.status, reply.code) = match &r {
        Ok(l) if matches!(l.state, "complete" | "empty") => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = match &r {
        Ok(l) if reply.code == 6 => Some(format!(
            "JL [links_{}]: shortcuts not fully read or unpaired, see notes",
            l.state
        )),
        Ok(_) => None,
        Err(e) => Some(e.to_string()),
    };
    reply.result = r.ok();
    reply
}

/// JL-08. Follows a reference from `jl-links` back to the bytes of the
/// copy. 0 the copy, stream, range and hash agree; 4 the reference does
/// not fit this copy (forged or for another copy); 3 the copy could not be
/// read.
pub fn jl_ref(a: &[String]) -> Reply<crate::jumplist::links::Resolved> {
    let mut reply = usage_reply(JL_REF_USAGE);
    let [cmd, file, reference] = a else {
        return reply;
    };
    if cmd != "jl-ref" || file.starts_with("--") || reference.starts_with("--") {
        return reply;
    }
    let r = crate::jumplist::links::resolve(Path::new(file), reference);
    (reply.status, reply.code) = match &r {
        Ok(_) => ("complete", 0),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(|e| e.to_string());
    reply.result = r.ok();
    reply
}

pub const JL_APP_USAGE: &str = "jl-app JUMP_LIST_FILE [--map MAP.json]";
pub const JL_APPIDS_USAGE: &str = "jl-appids [--map MAP.json]";

fn jl_map_reply<T>(
    reply: &mut Reply<T>,
    map: Option<&str>,
) -> Option<crate::jumplist::appids::Map> {
    match crate::jumplist::appids::Map::load(map.map(Path::new)) {
        Ok(m) => Some(m),
        Err(e) => {
            (reply.status, reply.code) = match e {
                Error::Io(_) => ("io_error", 3),
                _ => ("rejected", 4),
            };
            reply.error = Some(format!(
                "{}{e}",
                if reply.code == 3 {
                    "JL [appid_map_io]: "
                } else {
                    ""
                }
            ));
            None
        }
    }
}

/// JL-07. The application of a Jump List copy from the AppID in its name
/// and a versioned map (built in, or `--mapa`). 0 an answer: known,
/// ambiguous, unknown (the AppID stays visible without a name) or no
/// AppID in the name; 4 the map refused; 3 the copy or the map could not
/// be read.
pub fn jl_app(a: &[String]) -> Reply<crate::jumplist::appids::App> {
    let mut reply = usage_reply(JL_APP_USAGE);
    let (cmd, file, map) = match a {
        [cmd, file] => (cmd, file, None),
        [cmd, file, opt, map] if opt == "--map" && !map.starts_with("--") => {
            (cmd, file, Some(map.as_str()))
        }
        _ => return reply,
    };
    if cmd != "jl-app" || file.starts_with("--") {
        return reply;
    }
    let Some(m) = jl_map_reply(&mut reply, map) else {
        return reply;
    };
    let r = crate::jumplist::appids::identify(Path::new(file), &m);
    (reply.status, reply.code) = match &r {
        Ok(_) => ("complete", 0),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// JL-07. Checks a map and shows what it is: name, version, origin,
/// SHA-256, counts, sources and legal notice. 0 the map is valid; 4
/// refused; 3 could not be read.
pub fn jl_appids(a: &[String]) -> Reply<crate::jumplist::appids::MapInfo> {
    let mut reply = usage_reply(JL_APPIDS_USAGE);
    let map = match a {
        [cmd] if cmd == "jl-appids" => None,
        [cmd, opt, map] if cmd == "jl-appids" && opt == "--map" && !map.starts_with("--") => {
            Some(map.as_str())
        }
        _ => return reply,
    };
    if let Some(m) = jl_map_reply(&mut reply, map) {
        (reply.status, reply.code) = ("complete", 0);
        reply.error = None;
        reply.result = Some(m.info);
    }
    reply
}

/// Text of `jl-app` for the window, shared with the CLI reply above.
pub fn jl_app_text(reply: &Reply<crate::jumplist::appids::App>) -> String {
    let Some(a) = &reply.result else {
        return format!(
            "Jump List application not determined.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let mut out = match &a.app_id {
        None => format!(
            "Application: file name “{}” does not contain an AppID (16 hexadecimal digits before the extension)\r\n",
            a.file_name
        ),
        Some(id) => format!(
            "Application: AppID {id} from the file name · state {}\r\n",
            a.state
        ),
    };
    match a.state {
        "unknown" => out.push_str("- not in the map; AppID shown without an application name\r\n"),
        "ambiguous" => out.push_str(&format!(
            "- names the map lists for this AppID: {}; none selected\r\n",
            a.names.len()
        )),
        _ => {}
    }
    for n in &a.names {
        out.push_str(&format!("- {} (source {}", n.name, n.source));
        if !n.original.is_empty() {
            out.push_str(&format!(", recorded in the source as {}", n.original));
        }
        out.push_str(")\r\n");
    }
    let m = &a.map;
    out.push_str(&format!(
        "AppID map: {} {} ({}{}), SHA-256 {}, entries {}\r\n",
        m.name,
        m.version,
        if m.origin == "builtin" {
            "built in"
        } else {
            "from file "
        },
        m.path,
        m.sha256,
        m.entries
    ));
    out.push_str("Limitations:\r\n");
    for l in a.limitations {
        out.push_str(&format!("- {l}\r\n"));
    }
    out
}

/// Notes of a shortcut read from a Jump List, part by part, so the window
/// shows every note that the `jl-links` reply carries for it.
fn jl_lnk_findings(
    i: &crate::lnk::header::Info,
) -> Vec<(&'static str, &crate::lnk::header::Finding)> {
    let mut v: Vec<_> = i.findings.iter().map(|f| ("header", f)).collect();
    if let Some(l) = &i.target_id_list {
        v.extend(l.findings.iter().map(|f| ("IDList", f)));
        for it in &l.items {
            v.extend(it.findings.iter().map(|f| ("IDList", f)));
        }
    }
    if let Some(l) = &i.link_info {
        v.extend(l.findings.iter().map(|f| ("LinkInfo", f)));
    }
    if let Some(s) = &i.string_data {
        v.extend(s.findings.iter().map(|f| ("StringData", f)));
    }
    if let Some(e) = &i.extra_data {
        v.extend(e.findings.iter().map(|f| ("ExtraData", f)));
    }
    v.extend(i.target_paths.findings.iter().map(|f| ("target paths", f)));
    v
}

/// Text of `jl-links` for the window, shared with the CLI reply above.
pub fn jl_links_text(reply: &Reply<crate::jumplist::links::Links>) -> String {
    let Some(l) = &reply.result else {
        return format!(
            "Jump List shortcuts not read.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let mut out = format!(
        "Shortcuts: state {}\r\nKind from bytes: {}\r\n",
        l.state, l.kind
    );
    if let Some(d) = l.destlist_state {
        out.push_str(&format!(
            "DestList: {d}\r\nPaired: {} · entry without stream: {} · stream without entry: {}\r\n",
            l.paired, l.entries_without_stream, l.streams_without_entry
        ));
    }
    if let Some(n) = l.categories_declared {
        out.push_str(&format!(
            "Categories: header {n}, read {}\r\n",
            l.categories.len()
        ));
        for c in &l.categories {
            let label = match (c.kind, &c.name, c.known) {
                ("custom", Some(n), _) => format!("custom “{n}”"),
                ("known", _, Some(k)) => format!("known {k} ({})", c.known_raw.unwrap_or(0)),
                ("tasks", _, _) => "tasks".into(),
                _ => format!("unknown type {}", c.type_raw),
            };
            out.push_str(&format!(
                "- {} · 0x{:X} · {label} · entries {} · footer {}\r\n",
                c.index, c.offset, c.entries_read, c.footer
            ));
        }
    }
    out.push_str(&format!(
        "Records: {}, full shortcuts: {}\r\n",
        l.records.len(),
        l.lnk_complete
    ));
    if !l.records.is_empty() {
        out.push_str(
            "\r\nNo. · link · entry · location · shortcut · shortcut target · DestList path\r\n",
        );
    }
    for r in &l.records {
        let place = match &r.location {
            Some(x) if x.scope == "stream" => format!(
                "stream {} (directory entry {}), {} B",
                x.stream_name.as_deref().unwrap_or("?"),
                x.stream_id.unwrap_or(0),
                x.length
            ),
            Some(x) => format!("file 0x{:X}, {} B", x.offset, x.length),
            None => format!(
                "stream {} not found",
                r.expected_stream.as_deref().unwrap_or("-")
            ),
        };
        let target = r
            .lnk
            .as_ref()
            .and_then(|i| i.target_paths.variants.first())
            .map_or("-".to_string(), |v| v.path.clone());
        out.push_str(&format!(
            "- {} · {} · {} · {place} · {} · {target} · {}\r\n",
            r.index,
            r.pairing,
            r.entry_number.map_or("-".into(), |n| n.to_string()),
            r.lnk_state,
            r.destlist_path.as_deref().unwrap_or("-")
        ));
        if let Some(c) = r.path_check {
            out.push_str(&format!("  path match: {c}\r\n"));
        }
        if let Some(x) = &r.reference {
            out.push_str(&format!("  reference: {x}\r\n"));
        }
        for f in &r.findings {
            out.push_str(&format!("  [{}] {}\r\n", f.code, f.text));
        }
        if let Some(i) = &r.lnk {
            for (part, f) in jl_lnk_findings(i) {
                out.push_str(&format!("  shortcut, {part}: [{}] {}\r\n", f.code, f.text));
            }
        }
    }
    if !l.findings.is_empty() {
        out.push_str("\r\nNotes:\r\n");
    }
    for f in &l.findings {
        out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
    }
    out.push_str(
        "\r\nAn entry and a stream are linked only by the stream name; an entry without a stream and a stream without an entry remain separate. The end of a shortcut in Custom was determined from the TerminalBlock. The reference is checked by the jl-ref command.",
    );
    out
}

/// The Jump List screen of `difiro-gui.exe`: the replies of `jl-kind`,
/// `jl-streams` (only for a compound file), `jl-destlist` and `jl-links`
/// (only for a recognised Jump List, `jl-links` also for a Custom copy
/// whose end was cut) for one copy.
pub struct JlView {
    pub kind: Reply<crate::jumplist::kind::Kind>,
    pub streams: Option<Reply<crate::jumplist::cfb::Container>>,
    pub destlist: Option<Reply<crate::jumplist::destlist::DestList>>,
    pub links: Option<Reply<crate::jumplist::links::Links>>,
    /// JL-07 with the built-in map, for every copy that could be read.
    pub app: Option<Reply<crate::jumplist::appids::App>>,
}

pub fn jl_view(file: &str) -> JlView {
    let args = |cmd: &str| [cmd.to_string(), file.to_string()];
    if file.trim().is_empty() {
        return JlView {
            kind: usage_reply(JL_KIND_USAGE),
            streams: None,
            destlist: None,
            links: None,
            app: None,
        };
    }
    let kind = jl_kind(&args("jl-kind"));
    let found = kind.result.as_ref().map_or("", |k| k.kind);
    let by_ext = kind.result.as_ref().and_then(|k| k.by_extension);
    let streams = matches!(
        found,
        "automatic" | "compound_other" | "compound_unreadable"
    )
    .then(|| jl_streams(&args("jl-streams")));
    let destlist =
        matches!(found, "automatic" | "custom").then(|| jl_destlist(&args("jl-destlist")));
    let links = (matches!(found, "automatic" | "custom")
        || (found == "unknown" && by_ext == Some("custom")))
    .then(|| jl_links(&args("jl-links")));
    let app = kind.result.is_some().then(|| jl_app(&args("jl-app")));
    JlView {
        kind,
        streams,
        destlist,
        links,
        app,
    }
}

/// One line with the status and code of each call behind the screen.
pub fn jl_view_headline(v: &JlView) -> String {
    if v.kind.code == 64 {
        return "Provide a Jump List file · usage · code 64".into();
    }
    let mut out = format!("Kind · {} · code {}", v.kind.status, v.kind.code);
    if let Some(s) = &v.streams {
        out.push_str(&format!("   |   Streams · {} · code {}", s.status, s.code));
    }
    if let Some(d) = &v.destlist {
        out.push_str(&format!("   |   DestList · {} · code {}", d.status, d.code));
    }
    if let Some(l) = &v.links {
        out.push_str(&format!(
            "   |   Shortcuts · {} · code {}",
            l.status, l.code
        ));
    }
    if let Some(a) = &v.app {
        out.push_str(&format!(
            "   |   Application · {} · code {}",
            a.status, a.code
        ));
    }
    out
}

pub fn jl_view_text(v: &JlView) -> String {
    if v.kind.code == 64 {
        return format!("Usage: {JL_KIND_USAGE}");
    }
    let mut out = jl_text(&v.kind, v.streams.as_ref());
    if let Some(d) = &v.destlist {
        out.push_str("\r\n\r\n");
        out.push_str(&jl_destlist_text(d));
    }
    if let Some(l) = &v.links {
        out.push_str("\r\n\r\n");
        out.push_str(&jl_links_text(l));
    }
    if let Some(a) = &v.app {
        out.push_str("\r\n\r\n");
        out.push_str(&jl_app_text(a));
    }
    out
}

/// One name of a shortcut: text, else the bytes, with the examiner's code
/// page reading next to the bytes when one was named.
fn lnk_name(n: &Option<crate::lnk::idlist::Name>) -> String {
    match n {
        None => "-".to_string(),
        Some(n) => lnk_text(
            &n.text,
            n.encoding,
            &n.raw_hex,
            n.codepage,
            &n.codepage_text,
        ),
    }
}

fn lnk_text(
    text: &Option<String>,
    encoding: &str,
    raw_hex: &str,
    codepage: Option<u16>,
    codepage_text: &Option<String>,
) -> String {
    match (text, codepage, codepage_text) {
        (Some(t), ..) => format!("\"{t}\" ({encoding})"),
        (None, Some(cp), Some(t)) => {
            format!("\"{t}\" (ansi in code page {cp} specified by the examiner; bytes {raw_hex})")
        }
        (None, Some(cp), None) => {
            format!("bytes {raw_hex} (ansi; byte without a character in code page {cp})")
        }
        (None, None, _) => format!("bytes {raw_hex} ({encoding})"),
    }
}

fn lnk_n(n: &crate::lnk::idlist::Name) -> String {
    lnk_text(
        &n.text,
        n.encoding,
        &n.raw_hex,
        n.codepage,
        &n.codepage_text,
    )
}

fn lnk_droid(what: &str, d: &crate::lnk::extradata::Droid) -> String {
    let mut out = format!("  - {what}: {{{}}} (GUID version {})", d.guid, d.version);
    if let Some(t) = &d.time {
        out.push_str(&format!(
            ", GUID time {}",
            t.utc.as_deref().unwrap_or("out of range")
        ));
    }
    if let Some(n) = &d.node {
        out.push_str(&format!(", node {n}"));
    }
    out.push_str("\r\n");
    out
}

fn lnk_extra_text(e: &crate::lnk::extradata::ExtraData) -> String {
    use crate::lnk::extradata::Fields;
    let mut out = format!(
        "\r\nExtraData (at 0x{:X}, {}):\r\n- state: {}\r\n",
        e.offset,
        e.start_origin,
        match (e.state, e.terminal_offset) {
            ("complete", Some(t)) => format!(
                "blocks read: {}, TerminalBlock 0x{:08X} at 0x{t:X}",
                e.blocks.len(),
                e.terminal_value.unwrap_or_default()
            ),
            _ => "incomplete, see ExtraData notes".to_string(),
        }
    );
    for b in &e.blocks {
        out.push_str(&format!(
            "- [{}] {} at 0x{:X}, BlockSize {} B, signature {}{}, SHA-256 {}\r\n",
            b.index,
            b.name.unwrap_or("unknown block"),
            b.offset,
            b.size,
            b.signature,
            if b.complete { "" } else { ", TRUNCATED" },
            b.sha256,
        ));
        match &b.fields {
            None => out.push_str("  - content not read, bytes retained\r\n"),
            Some(Fields::EnvironmentVariable(t))
            | Some(Fields::Darwin(t))
            | Some(Fields::IconEnvironment(t)) => out.push_str(&format!(
                "  - ANSI: {}\r\n  - Unicode: {}\r\n",
                lnk_n(&t.ansi),
                lnk_n(&t.unicode)
            )),
            Some(Fields::Console(c)) => out.push_str(&format!(
                "  - buffer {}×{}, window {}×{} from ({}, {}), font {}, size 0x{:X}, cursor {}, history {}×{}\r\n",
                c.screen_buffer_size[0],
                c.screen_buffer_size[1],
                c.window_size[0],
                c.window_size[1],
                c.window_origin[0],
                c.window_origin[1],
                lnk_n(&c.face_name),
                c.font_size,
                c.cursor_size,
                c.number_of_history_buffers,
                c.history_buffer_size,
            )),
            Some(Fields::Tracker(t)) => {
                out.push_str(&format!("  - MachineID: {}\r\n", lnk_n(&t.machine_id)));
                out.push_str(&lnk_droid("Droid volume", &t.droid_volume));
                out.push_str(&lnk_droid("Droid file", &t.droid_file));
                out.push_str(&lnk_droid("DroidBirth volume", &t.birth_volume));
                out.push_str(&lnk_droid("DroidBirth file", &t.birth_file));
            }
            Some(Fields::ConsoleFe { code_page }) => {
                out.push_str(&format!("  - CodePage (LCID) {code_page}\r\n"))
            }
            Some(Fields::SpecialFolder {
                special_folder_id,
                offset,
            }) => out.push_str(&format!(
                "  - SpecialFolderID {special_folder_id}, offset in IDList 0x{offset:X}\r\n"
            )),
            Some(Fields::Shim { layer_name }) => {
                out.push_str(&format!("  - LayerName: {}\r\n", lnk_n(layer_name)))
            }
            Some(Fields::PropertyStore { storages }) => {
                for st in storages {
                    out.push_str(&format!(
                        "  - storage at 0x{:X}, {} B, version {}, FormatID {{{}}}; properties not read\r\n",
                        st.offset,
                        st.size,
                        st.version,
                        st.format_id.as_deref().unwrap_or("-")
                    ));
                }
            }
            Some(Fields::KnownFolder {
                known_folder_id,
                offset,
            }) => out.push_str(&format!(
                "  - KnownFolderID {{{known_folder_id}}}, offset in IDList 0x{offset:X}\r\n"
            )),
            Some(Fields::VistaIdList { items, terminated }) => out.push_str(&format!(
                "  - IDList: {items} elements{}\r\n",
                if *terminated { "" } else { ", without TerminalID" }
            )),
        }
    }
    if e.trailing_size > 0 {
        out.push_str(&format!(
            "- after TerminalBlock: {} B, SHA-256 {}\r\n",
            e.trailing_size,
            e.trailing_sha256.as_deref().unwrap_or("-")
        ));
    }
    if !e.findings.is_empty() {
        out.push_str("ExtraData notes:\r\n");
        for f in &e.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out
}

fn lnk_paths_text(p: &crate::lnk::paths::Paths) -> String {
    let verdict = match p.verdict {
        "agree" => "local paths from IDList and LinkInfo match",
        "case_only" => "local paths differ only in case",
        "conflict" => "local paths CONFLICT, both variants retained",
        "single" => "one local path, no comparison made",
        _ => "no local path to compare",
    };
    let mut out = format!("\r\nTarget path, variants: {verdict}\r\n");
    for v in &p.variants {
        let kind = match v.kind {
            "local" => "local",
            "network" => "network, text only, not compared",
            _ => "not expanded, not compared",
        };
        let page = v
            .codepage
            .map(|c| format!("; code page {c} chosen by the examiner"))
            .unwrap_or_default();
        out.push_str(&format!(
            "- {} ({kind}): \"{}\" from {}{page}\r\n",
            v.source, v.path, v.origin
        ));
    }
    if !p.findings.is_empty() {
        out.push_str("Path notes:\r\n");
        for f in &p.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out
}

fn lnk_strings_text(d: &crate::lnk::strings::StringData) -> String {
    let mut out = format!(
        "\r\nStringData (at 0x{:X}, {}; {}):\r\n- state: {}\r\n- next structure at: 0x{:X}\r\n",
        d.offset,
        d.start_origin,
        if d.unicode {
            "UTF-16LE, IsUnicode"
        } else {
            "ANSI, code page of the recording system"
        },
        if d.state == "complete" {
            "all declared strings read"
        } else {
            "incomplete, see StringData notes"
        },
        d.next_offset,
    );
    for it in &d.items {
        out.push_str(&format!(
            "- {} ({}) at 0x{:X}, {} characters{}: {}\r\n",
            it.field,
            it.flag,
            it.offset,
            it.count_characters,
            if it.complete { "" } else { ", TRUNCATED" },
            lnk_text(
                &it.text,
                it.encoding,
                &it.raw_hex,
                it.codepage,
                &it.codepage_text
            ),
        ));
    }
    if !d.findings.is_empty() {
        out.push_str("StringData notes:\r\n");
        for f in &d.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str(
        "Arguments, working directory, and icon are given as the text stored in the shortcut; nothing was run or opened, and no environment variables were expanded.\r\n",
    );
    out
}

fn lnk_idlist_text(l: &crate::lnk::idlist::IdList) -> String {
    use crate::lnk::idlist::{FatTime, entry_name};
    let fat = |t: &Option<FatTime>| match t {
        None => "-".to_string(),
        Some(t) => match t.state {
            "absent" => "none (zero)".into(),
            "set" => format!("{} ({})", t.utc.as_deref().unwrap_or("-"), t.raw),
            _ => format!("invalid ({})", t.raw),
        },
    };
    let name = lnk_name;
    let mut out = format!(
        "\r\nLinkTargetIDList (at 0x{:X}, IDListSize {}):\r\n- state: {}\r\n- path from IDList: {}\r\n- components: {}\r\n- TerminalID: {}\r\n- next structure at: 0x{:X}\r\n",
        l.offset,
        l.declared_size.map_or("none".into(), |d| format!("{d} B")),
        if l.state == "complete" {
            "list walked to TerminalID"
        } else {
            "list incomplete, see list notes"
        },
        l.path
            .as_deref()
            .unwrap_or("cannot be reconstructed (missing name or unhandled type)"),
        l.path_parts.join(" | "),
        l.terminal_offset
            .map_or("none".into(), |t| format!("at 0x{t:X}")),
        l.next_offset,
    );
    for it in &l.items {
        out.push_str(&format!(
            "  [{}] at 0x{:X}, {} B, type {} ({})\r\n",
            it.index,
            it.offset,
            it.size,
            it.class_type.as_deref().unwrap_or("-"),
            it.kind
        ));
        if let Some(g) = &it.folder_id {
            out.push_str(&format!(
                "      folder {g}{}\r\n",
                it.folder_name.map_or(String::new(), |n| format!(" ({n})"))
            ));
        }
        if it.volume_name.is_some() {
            out.push_str(&format!("      volume {}\r\n", name(&it.volume_name)));
        }
        if it.kind == "file_entry" && it.primary_name.is_some() {
            out.push_str(&format!(
                "      name {}; long name: {}; flags {}; size {} B; attributes {}; modification {}\r\n",
                name(&it.primary_name),
                entry_name(it).unwrap_or("-"),
                it.flags.join(","),
                it.file_size.unwrap_or(0),
                it.attributes_raw.as_deref().unwrap_or("-"),
                fat(&it.modified),
            ));
        }
        for e in &it.extensions {
            out.push_str(&format!(
                "      block {} v{} at 0x{:X}, {} B; creation {}; access {}; MFT {}\r\n",
                e.signature,
                e.version,
                e.offset,
                e.size,
                fat(&e.created),
                fat(&e.accessed),
                e.mft_entry.map_or("-".into(), |m| format!(
                    "{m} sekw. {}",
                    e.mft_sequence.unwrap_or(0)
                )),
            ));
        }
        if !matches!(it.kind, "root_folder" | "volume" | "file_entry") {
            out.push_str(&format!("      bytes {}\r\n", it.raw_hex));
        }
        for f in &it.findings {
            out.push_str(&format!("      - [{}] {}\r\n", f.code, f.text));
        }
    }
    if !l.findings.is_empty() {
        out.push_str("List notes:\r\n");
        for f in &l.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str(
        "FAT times of elements have a 2 s resolution and are the times of the target when the shortcut was saved, not the times of the shortcut itself.\r\n",
    );
    out
}

fn lnk_link_info_text(l: &crate::lnk::linkinfo::LinkInfo) -> String {
    let name = lnk_name;
    let opt = |v: Option<u32>| v.map_or("none".to_string(), |v| format!("0x{v:X}"));
    let mut out = format!(
        "\r\nLinkInfo (at 0x{:X}, LinkInfoSize {}, header {}):\r\n- state: {}\r\n- flags: {} {}\r\n- local path from LinkInfo: {}{}\r\n- network path from LinkInfo: {}{}\r\n- LocalBasePath: {}\r\n- CommonPathSuffix: {}\r\n- LocalBasePathUnicode: {}\r\n- CommonPathSuffixUnicode: {}\r\n- next structure at: 0x{:X}\r\n",
        l.offset,
        opt(l.size),
        opt(l.header_size),
        if l.state == "complete" {
            "all indicated fields read"
        } else {
            "incomplete, see LinkInfo notes"
        },
        l.flags_raw.as_deref().unwrap_or("-"),
        l.flags.join(","),
        l.local_path.as_deref().unwrap_or("none"),
        l.local_path_origin
            .as_deref()
            .map_or(String::new(), |o| format!(" ({o})")),
        l.network_path.as_deref().unwrap_or("none"),
        l.network_path_origin
            .as_deref()
            .map_or(String::new(), |o| format!(" ({o})")),
        name(&l.local_base_path),
        name(&l.common_path_suffix),
        name(&l.local_base_path_unicode),
        name(&l.common_path_suffix_unicode),
        l.next_offset,
    );
    let offsets = |out: &mut String, list: &[crate::lnk::linkinfo::Offset]| {
        for o in list {
            let state = match o.state {
                "inside" => "inside the structure",
                "unused" => "unused",
                "unexpected" => "nonzero with the flag off",
                "outside" => "OUTSIDE THE STRUCTURE",
                _ => "PAST END OF FILE",
            };
            out.push_str(&format!(
                "  {} = 0x{:X}{}: {state}\r\n",
                o.field,
                o.value,
                o.file_offset
                    .map_or(String::new(), |f| format!(" (at 0x{f:X})")),
            ));
        }
    };
    out.push_str("Offsets:\r\n");
    offsets(&mut out, &l.offsets);
    if let Some(v) = &l.volume {
        out.push_str(&format!(
            "VolumeID at 0x{:X}, {} B: type {} ({}), serial number {}, label {}\r\n",
            v.offset,
            v.size,
            v.drive_type.unwrap_or("unknown"),
            v.drive_type_raw,
            v.serial,
            name(&v.label),
        ));
    }
    if let Some(n) = &l.network {
        let provider = match (n.provider, n.provider_source) {
            (Some(p), Some(s)) => format!("{p} (0x{:08X}, per {s})", n.provider_raw),
            _ if n.flags.contains(&"ValidNetType") => {
                format!("unknown (0x{:08X})", n.provider_raw)
            }
            _ => "not provided (ValidNetType off)".to_string(),
        };
        out.push_str(&format!(
            "CommonNetworkRelativeLink at 0x{:X}, {} B, flags {} {}:\r\n- share: {}{}\r\n- device: {}{}\r\n- network provider: {provider}\r\n- NetName: {}\r\n- DeviceName: {}\r\n- NetNameUnicode: {}\r\n- DeviceNameUnicode: {}\r\n",
            n.offset,
            n.size,
            n.flags_raw,
            n.flags.join(","),
            n.share.as_deref().unwrap_or("none"),
            n.share_origin.map_or(String::new(), |o| format!(" ({o})")),
            n.device.as_deref().unwrap_or("none"),
            n.device_origin.map_or(String::new(), |o| format!(" ({o})")),
            name(&n.net_name),
            name(&n.device_name),
            name(&n.net_name_unicode),
            name(&n.device_name_unicode),
        ));
        out.push_str("CommonNetworkRelativeLink offsets:\r\n");
        offsets(&mut out, &n.offsets);
    }
    if !l.findings.is_empty() {
        out.push_str("LinkInfo notes:\r\n");
        for f in &l.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str(
        "LinkInfo paths are a record from the time the shortcut was created; the volume, share, and target were not checked, and no network connection was made.\r\n",
    );
    out
}

pub const AM_LAYOUT_USAGE: &str = "am-layout AMCACHE_COPY";

/// AM-01. Layout of an Amcache.hve copy, shared by the CLI and the window.
/// 0 the copy was read whole and its layout is known; 6 the layout is
/// unknown or the copy was read in part; 4 not a hive; 3 the copy could not
/// be read.
pub fn am_layout(a: &[String]) -> Reply<crate::hive::amcache::Layout> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(AM_LAYOUT_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let [cmd, file] = a else {
        return reply;
    };
    if cmd != "am-layout" || file.starts_with("--") {
        return reply;
    }
    let r = crate::hive::amcache::layout(Path::new(file));
    (reply.status, reply.code) = match &r {
        Ok(s) if s.state == "complete" => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The layout as text to read and copy. Lines end with CR LF.
pub fn am_layout_text(reply: &Reply<crate::hive::amcache::Layout>) -> String {
    let Some(s) = &reply.result else {
        return format!(
            "Amcache layout not determined.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let mut out = format!(
        "Status: {}\r\nCopy: {}\r\nSHA-256: {}\r\nBase block: {}, values: {}\r\nRoot: {}\r\nRoot key: {}\r\nLayout: {}\r\nEntries: old layout {}, new layout {}\r\n",
        if s.state == "complete" {
            "whole copy read, layout known"
        } else {
            "partial result, see notes"
        },
        s.source,
        s.sha256,
        s.header_state,
        s.values_state,
        s.root_name.as_deref().unwrap_or("-").escape_debug(),
        if s.root_key { "present" } else { "none" },
        match s.layout {
            "old" => "old (Root\\File, Root\\Programs)",
            "new" => "new (Root\\Inventory*)",
            "mixed" => "mixed (old and new together)",
            _ => "unknown",
        },
        s.old_entries,
        s.new_entries
    );
    out.push_str("\r\nKnown keys (layout | key | entries):\r\n");
    for k in &s.known {
        out.push_str(&format!(
            "- {} | Root\\{} | {}\r\n",
            k.family,
            k.name,
            if k.present {
                k.entries.to_string()
            } else {
                "key not found".into()
            }
        ));
    }
    if s.others_total > 0 {
        out.push_str(&format!(
            "\r\nOther Root subkeys ({}{}):\r\n",
            s.others_total,
            if s.others_total > s.others.len() as u64 {
                format!(", list truncated to {}", s.others.len())
            } else {
                String::new()
            }
        ));
        for o in &s.others {
            out.push_str(&format!(
                "- {} | {} | entries {}\r\n",
                o.name.escape_debug(),
                o.family,
                o.entries
            ));
        }
    }
    if s.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &s.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str(
        "\r\nThe copy was opened read-only; logs were not applied. The layout describes the keys in the copy; it does not prove that any program was run.",
    );
    out
}

pub const AM_OLD_FILES_USAGE: &str = "am-old-files AMCACHE_COPY";

/// AM-02. Old-layout file entries of an Amcache.hve copy, shared by the CLI
/// and the window. 0 the copy was read whole, its layout is known and every
/// entry is listed; 6 otherwise; 4 not a hive; 3 the copy could not be read.
pub fn am_old_files(a: &[String]) -> Reply<crate::hive::amcache::OldFiles> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(AM_OLD_FILES_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let [cmd, file] = a else {
        return reply;
    };
    if cmd != "am-old-files" || file.starts_with("--") {
        return reply;
    }
    let r = crate::hive::amcache::old_files(Path::new(file));
    (reply.status, reply.code) = match &r {
        Ok(s) if s.state == "complete" => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The old-layout entries as text to read and copy. Lines end with CR LF.
pub fn am_old_files_text(reply: &Reply<crate::hive::amcache::OldFiles>) -> String {
    let Some(s) = &reply.result else {
        return format!(
            "Root\\File entries not read.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let mut out = format!(
        "Status: {}\r\nCopy: {}\r\nSHA-256: {}\r\nBase block: {}, values: {}\r\nLayout: {}\r\nVolumes: {}, entries: {} (full path {}, incomplete {}, none {})\r\nRow checksum: {}\r\n",
        if s.state == "complete" {
            "whole copy read, all entries"
        } else {
            "partial result, see notes"
        },
        s.source,
        s.sha256,
        s.header_state,
        s.values_state,
        s.layout,
        s.volumes,
        s.total,
        s.path_full,
        s.path_partial,
        s.path_missing,
        s.rows_sha256
    );
    if !s.rows.is_empty() {
        out.push_str("\r\nEntries (volume | key | path | path status | product | ProgramID):\r\n");
        let d = |v: &Option<String>| v.as_deref().unwrap_or("-").escape_debug().to_string();
        for r in &s.rows {
            out.push_str(&format!(
                "- {} | {} | {} | {} | {} | {}\r\n",
                r.volume.escape_debug(),
                r.key.escape_debug(),
                d(&r.path),
                r.path_state,
                d(&r.product_name),
                d(&r.program_id)
            ));
        }
    }
    if s.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &s.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str(
        "\r\nThe copy was opened read-only; logs were not applied. An entry is an inventory record; it does not prove that the file was run. Value 101 is an identifier from the artifact, not the SHA-256 of the material.",
    );
    out
}

pub const AM_APPS_USAGE: &str = "am-apps AMCACHE_COPY";

/// AM-03. Application entries of an Amcache.hve copy (Root\Programs and
/// Root\InventoryApplication), shared by the CLI and the window. 0 the copy
/// was read whole, its layout is known and every entry is listed; 6
/// otherwise; 4 not a hive; 3 the copy could not be read.
pub fn am_apps(a: &[String]) -> Reply<crate::hive::amcache::Apps> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(AM_APPS_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let [cmd, file] = a else {
        return reply;
    };
    if cmd != "am-apps" || file.starts_with("--") {
        return reply;
    }
    let r = crate::hive::amcache::apps(Path::new(file));
    (reply.status, reply.code) = match &r {
        Ok(s) if s.state == "complete" => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The application entries as text to read and copy. Lines end with CR LF.
pub fn am_apps_text(reply: &Reply<crate::hive::amcache::Apps>) -> String {
    let Some(s) = &reply.result else {
        return format!(
            "Amcache application list not read.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let yes = |b: bool| if b { "present" } else { "none" };
    let mut out = format!(
        "Status: {}\r\nCopy: {}\r\nSHA-256: {}\r\nBase block: {}, values: {}\r\nLayout: {}\r\nRoot\\Programs: {}, Root\\InventoryApplication: {}\r\nEntries: {} (old layout {}, new {}); without name {}, without version {}, without publisher {}\r\nRow checksum: {}\r\n",
        if s.state == "complete" {
            "whole copy read, all entries"
        } else {
            "partial result, see notes"
        },
        s.source,
        s.sha256,
        s.header_state,
        s.values_state,
        s.layout,
        yes(s.programs_key),
        yes(s.application_key),
        s.total,
        s.old_total,
        s.new_total,
        s.no_name,
        s.no_version,
        s.no_publisher,
        s.rows_sha256
    );
    if !s.rows.is_empty() {
        out.push_str(
            "\r\nApplications (layout | key | name | version | publisher | ProgramID):\r\n",
        );
        let d = |v: &Option<String>| v.as_deref().unwrap_or("-").escape_debug().to_string();
        for r in &s.rows {
            out.push_str(&format!(
                "- {} | {} | {} | {} | {} | {}\r\n",
                r.layout,
                r.key.escape_debug(),
                d(&r.name),
                d(&r.version),
                d(&r.publisher),
                r.program_id.escape_debug()
            ));
        }
    }
    if s.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &s.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str(
        "\r\nThe copy was opened read-only; logs were not applied. An entry is an inventory record; it does not prove installation at a given time or execution.",
    );
    out
}

pub const AM_FILES_USAGE: &str = "am-files AMCACHE_COPY";

/// AM-04. File records of an Amcache.hve copy with their identifiers (old
/// value 101, new FileId), shared by the CLI and the window. 0 the copy was
/// read whole, its layout is known and every record is listed; 6 otherwise;
/// 4 not a hive; 3 the copy could not be read.
pub fn am_files(a: &[String]) -> Reply<crate::hive::amcache::Files> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(AM_FILES_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let [cmd, file] = a else {
        return reply;
    };
    if cmd != "am-files" || file.starts_with("--") {
        return reply;
    }
    let r = crate::hive::amcache::files(Path::new(file));
    (reply.status, reply.code) = match &r {
        Ok(s) if s.state == "complete" => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The file records as text to read and copy. Lines end with CR LF.
pub fn am_files_text(reply: &Reply<crate::hive::amcache::Files>) -> String {
    let Some(s) = &reply.result else {
        return format!(
            "Amcache file records not read.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let mut out = format!(
        "Status: {}\r\nCopy: {}\r\nSHA-256: {}\r\nBase block: {}, values: {}\r\nLayout: {}\r\nRecords: {} (old layout {}, new {})\r\nIdentifiers: SHA-1 {}, without prefix {}, other form {}, none {}\r\nSHA-1 scope: whole file {}, beginning only {}, unknown {}\r\nRow checksum: {}\r\nRule: {}\r\n",
        if s.state == "complete" {
            "whole copy read, all records"
        } else {
            "partial result, see notes"
        },
        s.source,
        s.sha256,
        s.header_state,
        s.values_state,
        s.layout,
        s.total,
        s.old_total,
        s.new_total,
        s.id_sha1,
        s.id_no_prefix,
        s.id_malformed,
        s.id_absent,
        s.scope_whole,
        s.scope_first_bytes,
        s.scope_unknown,
        s.rows_sha256,
        s.id_rule
    );
    if !s.rows.is_empty() {
        out.push_str(
            "\r\nFiles (layout | key | path | size | source: identifier | form | scope):\r\n",
        );
        let d = |v: Option<&str>| v.unwrap_or("-").escape_debug().to_string();
        for r in &s.rows {
            out.push_str(&format!(
                "- {} | {} | {} | {} | {}: {} | {} | {}\r\n",
                r.layout,
                r.key.escape_debug(),
                d(r.path.as_deref()),
                d(r.size_raw.as_deref()),
                r.id.value,
                d(r.id.raw.as_deref()),
                r.id.form,
                r.id.scope
            ));
        }
    }
    if s.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &s.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str(
        "\r\nThe copy was opened read-only; logs were not applied. A file record is an inventory entry; it does not prove execution.",
    );
    out
}

pub const AM_LINKS_USAGE: &str = "am-links AMCACHE_COPY";

/// AM-05. Links between the file records and the applications of an
/// Amcache.hve copy by exactly equal ProgramID, shared by the CLI and the
/// window. 0 the copy was read whole, its layout is known and every record
/// was matched; 6 otherwise; 4 not a hive; 3 the copy could not be read.
pub fn am_links(a: &[String]) -> Reply<crate::hive::amcache::Links> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(AM_LINKS_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let [cmd, file] = a else {
        return reply;
    };
    if cmd != "am-links" || file.starts_with("--") {
        return reply;
    }
    let r = crate::hive::amcache::links(Path::new(file));
    (reply.status, reply.code) = match &r {
        Ok(s) if s.state == "complete" => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The links as text to read and copy. Lines end with CR LF.
pub fn am_links_text(reply: &Reply<crate::hive::amcache::Links>) -> String {
    let Some(s) = &reply.result else {
        return format!(
            "Amcache files not linked.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let mut out = format!(
        "Status: {}\r\nCopy: {}\r\nSHA-256: {}\r\nBase block: {}, values: {}\r\nLayout: {}\r\nFiles: {}; linked {}, orphaned {}, without ProgramID {}, ambiguous {}, case-insensitive only {}\r\nApplications: {}, with files {}, without files {}\r\nPath relative to application: matches {}, outside {}, unknown {}\r\nApplication checksum: {}\r\nFile checksum: {}\r\nRow checksum: {}\r\nRule: {}\r\n",
        if s.state == "complete" {
            "whole copy read, all records"
        } else {
            "partial result, see notes"
        },
        s.source,
        s.sha256,
        s.header_state,
        s.values_state,
        s.layout,
        s.files_total,
        s.linked,
        s.orphan,
        s.no_program_id,
        s.ambiguous,
        s.case_only,
        s.apps_total,
        s.apps_with_files,
        s.apps_without_files,
        s.path_agrees,
        s.path_differs,
        s.path_unknown,
        s.apps_sha256,
        s.files_sha256,
        s.rows_sha256,
        s.rule
    );
    if !s.rows.is_empty() {
        out.push_str(
            "\r\nFiles (layout | key | path | ProgramID | status | application | path relative to application):\r\n",
        );
        let d = |v: Option<&str>| v.unwrap_or("-").escape_debug().to_string();
        for r in &s.rows {
            let app = match (&r.app, r.candidates.is_empty()) {
                (Some(a), _) => format!("{} ({})", d(a.name.as_deref()), a.key.escape_debug()),
                (None, false) => format!(
                    "candidates: {}",
                    r.candidates
                        .iter()
                        .map(|c| c.escape_debug().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                (None, true) => "-".into(),
            };
            out.push_str(&format!(
                "- {} | {} | {} | {} | {} | {} | {}\r\n",
                r.layout,
                r.key.escape_debug(),
                d(r.path.as_deref()),
                d(r.program_id.as_deref()),
                r.state,
                app,
                r.path_check
            ));
        }
    }
    if s.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &s.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str(
        "\r\nThe copy was opened read-only; logs were not applied. A link between a file and an application is an inventory record; it does not prove installation or execution.",
    );
    out
}

pub const AM_DRIVERS_USAGE: &str = "am-drivers AMCACHE_COPY";

/// AM-06. Devices, driver files and driver packages of an Amcache.hve copy,
/// shared by the CLI and the window. 0 the copy was read whole, its layout
/// is known and every entry is in the reply; 6 otherwise; 4 not a hive; 3
/// the copy could not be read.
pub fn am_drivers(a: &[String]) -> Reply<crate::hive::amcache::Drivers> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(AM_DRIVERS_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let [cmd, file] = a else {
        return reply;
    };
    if cmd != "am-drivers" || file.starts_with("--") {
        return reply;
    }
    let r = crate::hive::amcache::drivers(Path::new(file));
    (reply.status, reply.code) = match &r {
        Ok(s) if s.state == "complete" => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The driver entries as text to read and copy. Lines end with CR LF.
pub fn am_drivers_text(reply: &Reply<crate::hive::amcache::Drivers>) -> String {
    let Some(s) = &reply.result else {
        return format!(
            "Amcache drivers not read.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let mut out = format!(
        "Status: {}\r\nCopy: {}\r\nSHA-256: {}\r\nBase block: {}, values: {}\r\nLayout: {}\r\nDevices: {}, driver files: {}, packages: {}\r\nPackage links: listed {}, case-insensitive only {}, package missing {}, without package name {}\r\nPackages without devices and files: {}; with IsActive value: {}\r\nRow checksum: {}\r\nRule: {}\r\n",
        if s.state == "complete" {
            "whole copy read, all records"
        } else {
            "partial result, see notes"
        },
        s.source,
        s.sha256,
        s.header_state,
        s.values_state,
        s.layout,
        s.devices_total,
        s.binaries_total,
        s.packages_total,
        s.in_inventory,
        s.case_only,
        s.not_in_inventory,
        s.no_strong_name,
        s.packages_unused,
        s.packages_is_active,
        s.rows_sha256,
        s.rule
    );
    if !s.rows.is_empty() {
        out.push_str(
            "\r\nRecords (kind | key | name | package | link status | provider | version | raw values):\r\n",
        );
        let d = |v: Option<&str>| v.unwrap_or("-").escape_debug().to_string();
        for r in &s.rows {
            let raw: Vec<String> = [
                ("IsActive", &r.is_active_raw),
                ("DriverInBox", &r.in_box_raw),
                ("DriverSigned", &r.signed_raw),
                ("DriverIsKernelMode", &r.kernel_mode_raw),
                ("DeviceState", &r.device_state_raw),
                ("ProblemCode", &r.problem_code_raw),
            ]
            .iter()
            .filter_map(|(n, v)| v.as_deref().map(|v| format!("{n}={}", v.escape_debug())))
            .collect();
            let package = match (r.kind, &r.package_key) {
                ("package", _) => d(r.strong_name.as_deref()),
                (_, Some(k)) => k.escape_debug().to_string(),
                (_, None) => d(r.strong_name.as_deref()),
            };
            out.push_str(&format!(
                "- {} | {} | {} | {} | {} | {} | {} | {}\r\n",
                r.kind,
                r.key.escape_debug(),
                d(r.name.as_deref()),
                package,
                r.package_state,
                d(r.provider.as_deref()),
                d(r.version.as_deref()),
                if raw.is_empty() {
                    "-".into()
                } else {
                    raw.join(", ")
                }
            ));
        }
    }
    if s.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &s.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str(
        "\r\nThe copy was opened read-only; logs were not applied. A package, file, or device record does not prove that the driver was loaded or active.",
    );
    out
}

pub const AM_TIMES_USAGE: &str = "am-times AMCACHE_COPY";

/// AM-07. Install, file, build and observation times of an Amcache.hve
/// copy, shared by the CLI and the window. 0 the copy was read whole, its
/// layout is known and every time is in the reply; 6 otherwise; 4 not a
/// hive; 3 the copy could not be read.
pub fn am_times(a: &[String]) -> Reply<crate::hive::amcache::Times> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(AM_TIMES_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let [cmd, file] = a else {
        return reply;
    };
    if cmd != "am-times" || file.starts_with("--") {
        return reply;
    }
    let r = crate::hive::amcache::times(Path::new(file));
    (reply.status, reply.code) = match &r {
        Ok(s) if s.state == "complete" => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The times as text to read and copy. Lines end with CR LF.
pub fn am_times_text(reply: &Reply<crate::hive::amcache::Times>) -> String {
    let Some(s) = &reply.result else {
        return format!(
            "Amcache times not read.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let mut out = format!(
        "Status: {}\r\nCopy: {}\r\nSHA-256: {}\r\nBase block: {}, values: {}\r\nLayout: {}\r\nRecords: {}\r\nTimes: installation {}, file write {}, file creation {}, build {}, observation {}, unconfirmed meaning {}\r\nValue status: read {}, zero {}, empty {}, invalid {}; without time zone {}\r\nRow checksum: {}\r\nRule: {}\r\n",
        if s.state == "complete" {
            "whole copy read, all times"
        } else {
            "partial result, see notes"
        },
        s.source,
        s.sha256,
        s.header_state,
        s.values_state,
        s.layout,
        s.records,
        s.install,
        s.file_written,
        s.file_created,
        s.build,
        s.observation,
        s.unclear,
        s.ok,
        s.zero,
        s.empty,
        s.invalid,
        s.zone_unspecified,
        s.rows_sha256,
        s.rule
    );
    if !s.rows.is_empty() {
        out.push_str(
            "\r\nTimes (record | key | value | meaning | encoding | raw | status | time):\r\n",
        );
        let d = |v: Option<&str>| v.unwrap_or("-").escape_debug().to_string();
        for r in &s.rows {
            out.push_str(&format!(
                "- {} | {} | {} | {} | {} | {} | {} | {}\r\n",
                r.record,
                r.key.escape_debug(),
                if r.value.is_empty() {
                    "(key write)".to_string()
                } else {
                    r.value.escape_debug().to_string()
                },
                r.meaning,
                r.encoding,
                d(r.raw.as_deref()),
                r.state,
                match (&r.time, r.zone) {
                    (Some(t), "unspecified") => format!("{t} (no time zone)"),
                    (Some(t), _) => t.clone(),
                    (None, _) => "-".into(),
                }
            ));
        }
    }
    if s.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &s.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str(
        "\r\nThe copy was opened read-only; logs were not applied. None of these times is an execution time; an invalid date stays raw, with no substitute date.",
    );
    out
}

pub const AM_DATABASES_USAGE: &str = "am-databases COPY_FOLDER";

/// AM-08. The separate inventory databases (Inventory*.db) of a folder
/// copy, classified, shared by the CLI and the window. 0 every *.db is
/// described and every typed database was read whole; 6 otherwise; 4 not a
/// folder; 3 the folder could not be read.
pub fn am_databases(a: &[String]) -> Reply<crate::hive::amdb::Databases> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(AM_DATABASES_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let [cmd, folder] = a else {
        return reply;
    };
    if cmd != "am-databases" || folder.starts_with("--") {
        return reply;
    }
    let r = crate::hive::amdb::databases(Path::new(folder));
    (reply.status, reply.code) = match &r {
        Ok(s) if s.state == "complete" => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The classification as text to read and copy. Lines end with CR LF.
pub fn am_databases_text(reply: &Reply<crate::hive::amdb::Databases>) -> String {
    let Some(s) = &reply.result else {
        return format!(
            "Inventory databases not read.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let mut out = format!(
        "Status: {}\r\nFolder: {}\r\nAmcache.hve in folder: {}\r\n*.db databases: {} (typed {}, Inventory*.db outside the profile {}, other {})\r\nMissing typed databases: {}\r\nInventory entries: {}, older entry copies: {}\r\nCompanion files: {}, other files: {}\r\nListing checksum: {}\r\nRule: {}\r\n",
        if s.state == "complete" {
            "all databases described, typed databases read in full"
        } else {
            "partial result, see notes"
        },
        s.folder,
        if s.hive_present { "yes" } else { "no" },
        s.databases,
        s.typed,
        s.inventory_outside,
        s.other,
        if s.typed_missing.is_empty() {
            "-".to_string()
        } else {
            s.typed_missing.join(", ")
        },
        s.entries,
        s.older_copies,
        s.companions,
        s.other_files,
        s.listing_sha256,
        s.rule
    );
    if !s.files.is_empty() {
        out.push_str("\r\nDatabases (name | class | record | size | status | view | SHA-256):\r\n");
        for f in &s.files {
            out.push_str(&format!(
                "- {} | {} | {} | {} B | {} | {} | {}\r\n",
                f.name.escape_debug(),
                f.class,
                f.record.unwrap_or("-"),
                f.size,
                f.state,
                f.view.unwrap_or("-"),
                f.sha256.as_deref().unwrap_or("-")
            ));
            if let Some(l) = f.limitation {
                out.push_str(&format!("  limitation: {l}\r\n"));
            }
            for t in &f.tables {
                out.push_str(&format!(
                    "  table {} | {} | rows {}{}{}{}\r\n",
                    t.name.escape_debug(),
                    t.kind,
                    t.rows,
                    t.item_keys
                        .map(|k| format!(
                            " | ItemKey {k}, older copies {}",
                            t.older_copies.unwrap_or(0)
                        ))
                        .unwrap_or_default(),
                    match (&t.last_modified_first, &t.last_modified_last) {
                        (Some(a), Some(b)) => format!(" | LastModified {a} – {b}"),
                        _ => String::new(),
                    },
                    t.limitation
                        .map(|l| format!(" | limitation: {l}"))
                        .unwrap_or_default()
                ));
            }
        }
    }
    if s.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &s.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str(
        "\r\nDatabases were read from a copy in memory, without the SQLite engine and without writing next to the copy. An inventory entry is not proof of execution; databases and tables outside the profile are not interpreted.",
    );
    out
}

pub const HIVE_SEARCH_USAGE: &str =
    "hive-search [--key|--value] [--path PATH_PATTERN] NAME_PATTERN HIVE_COPY [HIVE_COPY ...]";

/// REG-12. Search of several hive copies by names of keys and values,
/// shared by the CLI and the window. 0 every copy was read whole; 6 a copy
/// stopped early or could not be read while another was searched; 4 the
/// query was refused or no copy is a hive; 3 no copy could be read.
pub fn hive_search(a: &[String]) -> Reply<crate::hive::search::Search> {
    use crate::hive::search::{Query, Target};
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(HIVE_SEARCH_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let Some((cmd, mut rest)) = a.split_first() else {
        return reply;
    };
    if cmd != "hive-search" {
        return reply;
    }
    let mut target = None;
    let mut path = None;
    while let Some((opt, tail)) = rest.split_first() {
        match opt.as_str() {
            "--key" | "--value" if target.is_none() => {
                target = Some(if opt == "--key" {
                    Target::Key
                } else {
                    Target::Value
                });
                rest = tail;
            }
            "--path" if path.is_none() => match tail.split_first() {
                Some((p, t)) => {
                    path = Some(p.clone());
                    rest = t;
                }
                None => return reply,
            },
            o if o.starts_with("--") => return reply,
            _ => break,
        }
    }
    let Some((name, files)) = rest.split_first() else {
        return reply;
    };
    if files.is_empty() {
        return reply;
    }
    let q = Query {
        target: target.unwrap_or(Target::Any),
        name: name.clone(),
        path,
    };
    let paths: Vec<&Path> = files.iter().map(Path::new).collect();
    let r = crate::hive::search::search(&q, &paths);
    (reply.status, reply.code) = match &r {
        Ok(s) if s.state == "complete" => ("complete", 0),
        Ok(s) if s.sources.iter().any(|x| x.sha256.is_some()) => ("incomplete", 6),
        Ok(s) if s.sources.iter().any(|x| x.state == "io_error") => ("io_error", 3),
        Ok(_) => ("rejected", 4),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The search reply as text to read and copy. Lines end with CR LF.
pub fn hive_search_text(reply: &Reply<crate::hive::search::Search>) -> String {
    let Some(s) = &reply.result else {
        return format!(
            "No hive search result.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let mut out = search_body(s);
    out.push_str(SEARCH_FOOTER);
    out
}

const SEARCH_FOOTER: &str = "\r\nThe copies were opened read-only. Only the active tree was searched, without logs or free cells. Each hit identifies its source.";

/// One search as text, without the closing note.
fn search_body(s: &crate::hive::search::Search) -> String {
    let target = match s.query.target.name() {
        "key" => "key names",
        "value" => "value names",
        _ => "key and value names",
    };
    let mut out = format!(
        "Searched: {target}, pattern \"{}\"{}\r\nStatus: {}\r\n\r\nSources:\r\n",
        s.query.name.escape_debug(),
        s.query
            .path
            .as_ref()
            .map(|p| format!(", path \"{}\"", p.escape_debug()))
            .unwrap_or_default(),
        if s.state == "complete" {
            "all copies searched in full"
        } else {
            "search incomplete, see notes"
        }
    );
    for x in &s.sources {
        out.push_str(&format!(
            "[{}] {} | SHA-256 {} | {} | keys {}, values {} | hits: keys {}, values {}\r\n",
            x.index,
            x.source,
            x.sha256.as_deref().unwrap_or("-"),
            x.state,
            x.keys,
            x.values,
            x.key_hits,
            x.value_hits
        ));
    }
    out.push_str(&format!(
        "\r\nHits: {} (keys {}, values {}){}\r\nHits SHA-256: {}\r\nPaths in more than one source: {}\r\n",
        s.hits_total,
        s.key_hits,
        s.value_hits,
        if s.hits_cut {
            format!(", list truncated to {}", s.hits.len())
        } else {
            String::new()
        },
        s.hits_sha256,
        s.multi_source_groups
    ));
    if !s.groups.is_empty() {
        out.push_str("\r\nGroups (path, sources):\r\n");
        for g in &s.groups {
            let at = if g.kind == "key" {
                format!("key {}", g.path)
            } else {
                let n = if g.name.is_empty() {
                    "(default)"
                } else {
                    &g.name
                };
                format!("value {} : {n}", g.path)
            };
            let src: Vec<String> = g.sources.iter().map(|i| format!("[{i}]")).collect();
            out.push_str(&format!("- {at} | {}\r\n", src.join(" ")));
        }
        if s.groups_cut {
            out.push_str("- further groups omitted (limit)\r\n");
        }
    }
    if !s.hits.is_empty() {
        out.push_str("\r\nHits:\r\n");
        for h in &s.hits {
            let mut line = format!("- [{}] {} {}", h.source, h.kind, h.path);
            if h.kind == "value" {
                let n = h.name.shown();
                line.push_str(&format!(
                    " : {}",
                    if n.is_empty() { "(default)".into() } else { n }
                ));
                if let Some(t) = h.type_name {
                    line.push_str(&format!(", {t}"));
                }
                if let Some(p) = &h.preview {
                    line.push_str(&format!(" = {p}"));
                }
            }
            if let Some(t) = &h.last_written {
                line.push_str(&format!(
                    ", key write {}",
                    t.utc.as_deref().unwrap_or(&t.raw)
                ));
            }
            out.push_str(&line);
            out.push_str("\r\n");
        }
    }
    if s.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &s.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out
}

pub const HIVE_SERVICES_USAGE: &str = "hive-services SYSTEM_COPY [DFRN0010_FRAME]";

/// SVC-09. Services of a SYSTEM hive copy beside a live read of the service
/// manager, shared by the CLI and the window. 0 both read whole from a full
/// view; 6 a part is missing (limited view, cut enumeration, unknown control
/// set, copy not clean); 4 not a hive or a refused frame; 3 a file unread.
pub fn hive_services(a: &[String]) -> Reply<crate::hive::services::Services> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(HIVE_SERVICES_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let (hive, frame) = match a {
        [c, h] if c == "hive-services" && !h.starts_with("--") => (h, None),
        [c, h, f] if c == "hive-services" && !h.starts_with("--") && !f.starts_with("--") => {
            (h, Some(f))
        }
        _ => return reply,
    };
    let r = crate::hive::services::read(Path::new(hive), frame.map(Path::new));
    (reply.status, reply.code) = match &r {
        Ok(s) if s.state == "complete" => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The comparison as text to read and copy. Lines end with CR LF.
pub fn hive_services_text(reply: &Reply<crate::hive::services::Services>) -> String {
    let Some(s) = &reply.result else {
        return format!(
            "No service comparison result.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let r = &s.registry;
    let num = |v: Option<u32>| v.map_or("-".to_string(), |v| v.to_string());
    let mut out = format!(
        "Status: {}\r\n\r\nRegistry copy: {}\r\nSHA-256: {}\r\nCopy read: {} (header {}, last write {})\r\nSelect: current {}, default {}, failed {}, last known good {}\r\nControl set: {}\r\nService keys: {} (Win32 {}, drivers and other {}, without type {})\r\n",
        if s.state == "complete" {
            "full copy compared with a full service manager read"
        } else {
            "comparison incomplete, see notes"
        },
        r.source,
        r.sha256,
        r.state,
        r.header_state,
        r.header_last_written
            .utc
            .as_deref()
            .unwrap_or(&r.header_last_written.raw),
        num(r.select.current),
        num(r.select.default),
        num(r.select.failed),
        num(r.select.last_known_good),
        r.control_set.as_deref().unwrap_or("not determined"),
        r.service_keys,
        r.win32,
        r.other_types,
        r.untyped,
    );
    match &s.scm {
        Some(m) => out.push_str(&format!(
            "\r\nService manager read: {}\r\nSHA-256: {}\r\nRead time: {}\r\nView: {}\r\nCodes: open {}, enumeration {} ({})\r\nServices: {}, running {}\r\n",
            m.source,
            m.sha256,
            m.interval.range(),
            if m.view == "elevated" {
                "full (elevated)"
            } else {
                "limited (not elevated)"
            },
            m.open_code,
            m.end_code,
            if m.state == "complete" {
                "full"
            } else {
                "incomplete"
            },
            m.services,
            m.running
        )),
        None => out.push_str("\r\nService manager read: none\r\n"),
    }
    let c = &s.counts;
    out.push_str(&format!(
        "\r\nIn both: {}\r\nOnly in registry copy: {}\r\nOnly in service manager: {}\r\nIn copy, unconfirmed by manager read: {}\r\nIn manager, unconfirmed by copy: {}\r\nDifferent start type: {}\r\nDifferent program: {}\r\nRunning: {}\r\nRows: {}{}\r\nRows SHA-256: {}\r\n",
        c.both,
        c.registry_only,
        c.scm_only,
        c.registry_unconfirmed,
        c.scm_unconfirmed,
        c.start_differs,
        c.program_differs,
        c.running,
        s.rows_total,
        if s.rows_cut {
            format!(", list truncated to {}", s.rows.len())
        } else {
            String::new()
        },
        s.rows_sha256
    ));
    if !s.rows.is_empty() {
        out.push_str(
            "\r\nServices (name | presence | status | start type registry/manager | program):\r\n",
        );
        for x in &s.rows {
            let reg = x
                .registry
                .as_ref()
                .map_or("-".to_string(), |g| g.mode.to_string());
            let scm = x.scm.as_ref().map_or("-", |m| m.mode);
            let mut line = format!(
                "- {} | {} | {} | {reg}/{scm} {} | {}",
                x.name.escape_debug(),
                x.presence,
                x.state,
                x.start,
                x.program
            );
            if !x.notes.is_empty() {
                line.push_str(&format!(" | {}", x.notes.join(", ")));
            }
            out.push_str(&line);
            out.push_str("\r\n");
        }
    }
    if s.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &s.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str(
        "\r\nThe copy and frame were opened read-only. Service status comes only from the service manager read; it is not derived from the registry copy.",
    );
    out
}

pub const HIVE_QUERY_USAGE: &str = "hive-query RULES.json HIVE_COPY [HIVE_COPY ...]";
pub const HIVE_QUERY_CHECK_USAGE: &str = "hive-query-check RULES.json";

/// REG-13. Runs a versioned set of queries (`difiro.hive-queries/1`) over
/// several hive copies, shared by the CLI and the window. The set is kept
/// in the result byte for byte. Statuses as in `hive-search`; a set that
/// cannot be read gives 3, a refused set 4 and no copy is read.
pub fn hive_query(a: &[String]) -> Reply<crate::hive::queries::Run> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(HIVE_QUERY_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let [cmd, set, files @ ..] = a else {
        return reply;
    };
    if cmd != "hive-query" || files.is_empty() || a.iter().skip(1).any(|x| x.starts_with("--")) {
        return reply;
    }
    let paths: Vec<&Path> = files.iter().map(Path::new).collect();
    let r = crate::hive::queries::load(Path::new(set))
        .and_then(|set| crate::hive::queries::run(set, &paths));
    let read = |r: &crate::hive::queries::Run, f: fn(&crate::hive::search::Source) -> bool| {
        r.results.iter().any(|o| o.search.sources.iter().any(f))
    };
    (reply.status, reply.code) = match &r {
        Ok(x) if x.state == "complete" => ("complete", 0),
        Ok(x) if read(x, |s| s.sha256.is_some()) => ("incomplete", 6),
        Ok(x) if read(x, |s| s.state == "io_error") => ("io_error", 3),
        Ok(_) => ("rejected", 4),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// REG-13. Checks a set without searching: 0 accepted, 4 refused, 3 the
/// file cannot be read.
pub fn hive_query_check(a: &[String]) -> Reply<crate::hive::queries::Check> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(HIVE_QUERY_CHECK_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let [cmd, set] = a else {
        return reply;
    };
    if cmd != "hive-query-check" || set.starts_with("--") {
        return reply;
    }
    let r = crate::hive::queries::check(Path::new(set));
    (reply.status, reply.code) = match &r {
        Ok(_) => ("accepted", 0),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

fn set_head(s: &crate::hive::queries::Set) -> String {
    format!(
        "Rule set: {} version {}{}\r\nFile: {} | SHA-256 {} | {} B{}\r\nQueries: {}\r\n",
        s.id,
        s.version,
        s.title
            .as_ref()
            .map(|t| format!(" ({t})"))
            .unwrap_or_default(),
        s.file,
        s.sha256,
        s.size,
        if s.bom { " | with UTF-8 BOM" } else { "" },
        s.queries.len()
    )
}

/// The set run as text: the set, then every query as in `hive-search`.
pub fn hive_query_text(reply: &Reply<crate::hive::queries::Run>) -> String {
    let Some(r) = &reply.result else {
        return format!(
            "No query set result.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let mut out = set_head(&r.set);
    out.push_str(&format!(
        "Status: {}\r\nTotal hits: {}\r\n",
        if r.state == "complete" {
            "all queries searched all copies in full"
        } else {
            "Partial result, see query notes"
        },
        r.hits_total
    ));
    for o in &r.results {
        out.push_str(&format!(
            "\r\n=== Query {}{} ===\r\n",
            o.id,
            o.title
                .as_ref()
                .map(|t| format!(" ({t})"))
                .unwrap_or_default()
        ));
        out.push_str(&search_body(&o.search));
    }
    out.push_str(SEARCH_FOOTER);
    out.push_str(
        " The rule set was only read; nothing in it was run; its full content is kept in the result (set.text).",
    );
    out
}

/// The check of a set as text.
pub fn hive_query_check_text(reply: &Reply<crate::hive::queries::Check>) -> String {
    let Some(c) = &reply.result else {
        return format!(
            "Query set rejected.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let mut out = set_head(&c.set);
    for q in &c.set.queries {
        out.push_str(&format!(
            "- {} | {} | name \"{}\"{}\r\n",
            q.id,
            q.query.target.name(),
            q.query.name.escape_debug(),
            q.query
                .path
                .as_ref()
                .map(|p| format!(", path \"{}\"", p.escape_debug()))
                .unwrap_or_default()
        ));
    }
    out.push_str("\r\nRule set accepted. Nothing was searched or run.");
    out
}

pub const HIVE_DELETED_USAGE: &str = "hive-deleted HIVE_COPY [--records]";

/// REG-11. Remnants of deleted keys and values found in free cells of one
/// hive copy, kept apart from the active tree; shared by the CLI and the
/// window. 0 every free cell was searched and the active tree read whole;
/// 6 the walk or the tree stopped early, or a remnant overlaps the active
/// tree; 4 not a hive; 3 read error. `--records` adds the records,
/// fragments and orphaned keys.
pub fn hive_deleted(a: &[String]) -> Reply<crate::hive::deleted::Deleted> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(HIVE_DELETED_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let (path, lists) = match a {
        [cmd, path] if cmd == "hive-deleted" => (path, false),
        [cmd, path, flag] if cmd == "hive-deleted" && flag == "--records" => (path, true),
        _ => return reply,
    };
    let r = crate::hive::deleted::read(Path::new(path), lists);
    (reply.status, reply.code) = match &r {
        Ok(d) if d.state == "complete" => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The deleted-remnants reply as text to read and copy. Lines end with CR LF.
pub fn hive_deleted_text(reply: &Reply<crate::hive::deleted::Deleted>) -> String {
    let Some(d) = &reply.result else {
        return format!(
            "No deleted cell search result.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let state = match d.state {
        "complete" => "all free cells searched",
        _ => "search incomplete, see notes",
    };
    let mut out = format!(
        "Copy: {}\r\nSHA-256: {}\r\nStatus: {state}\r\nHeader: {}\r\nCells: {}\r\nKey tree: {} (active keys {})\r\nActive key list SHA-256: {}\r\n\r\nFree cells: {} ({} B)\r\nDeleted keys: {}\r\nDeleted values: {}\r\nRecords with truncated name: {}\r\nFragments without a full record: {}\r\nKeys with an active parent: {}\r\nValues assigned to a key: {}\r\nValues with data read: {}\r\nAllocated keys outside the tree: {}\r\nRecovery kept separate from active tree: {}\r\nRecords SHA-256: {}\r\n",
        d.source,
        d.sha256,
        d.header_state,
        d.cells_state,
        d.keys_state,
        d.keys,
        d.keys_sha256,
        d.free_cells,
        d.free_bytes,
        d.deleted_keys,
        d.deleted_values,
        d.partial,
        d.fragments,
        d.keys_with_active_parent,
        d.values_with_owner,
        d.values_with_data,
        d.orphan_keys,
        if d.separated { "yes" } else { "NO" },
        d.records_sha256,
    );
    if d.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &d.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
        if d.findings_dropped > 0 {
            out.push_str(&format!(
                "- and {} more notes without description\r\n",
                d.findings_dropped
            ));
        }
    }
    if let Some(list) = &d.record_list {
        out.push_str("\r\nRecords:\r\n");
        for r in list {
            let what = if r.kind == "nk" { "key" } else { "value" };
            let mut line = format!(
                "- {what} @{} (cell {}, {} B, {}): {}",
                r.offset,
                r.free_cell,
                r.extent,
                r.state,
                r.path.clone().unwrap_or_else(|| r.name.shown())
            );
            if let Some(t) = &r.last_written {
                line.push_str(&format!(", write {}", t.utc.as_deref().unwrap_or(&t.raw)));
            }
            if let Some(p) = r.parent_state {
                line.push_str(&format!(", parent {p}"));
            }
            if let Some(o) = r.owner {
                line.push_str(&format!(", in key @{o}"));
            }
            if let Some(t) = r.type_name {
                line.push_str(&format!(", {t}"));
            }
            if let Some(s) = r.data_state {
                line.push_str(&format!(", data {s}"));
            }
            out.push_str(&line);
            out.push_str("\r\n");
        }
    }
    if let Some(list) = &d.fragment_list {
        for f in list {
            out.push_str(&format!(
                "- fragment {} @{} (cell {}, available {} B): {}\r\n",
                f.kind, f.offset, f.free_cell, f.available, f.reason
            ));
        }
    }
    if let Some(list) = &d.orphan_list {
        for o in list {
            out.push_str(&format!(
                "- allocated key outside the tree @{} (parent {}): {}\r\n",
                o.offset,
                o.parent,
                o.name.shown()
            ));
        }
    }
    out.push_str(
        "\r\nThe copy was opened read-only. Logs were not applied. Items recovered from free cells are not added to the list of active keys.",
    );
    out
}

pub const HIVE_LOGS_USAGE: &str = "hive-logs HIVE_COPY [LOG ...]";

/// REG-09. Transaction logs bound to one hive copy: which log belongs to
/// it, which is foreign, stale or broken, and in which order recovery would
/// use the rest. Nothing is applied. Without named logs NAME.LOG1, NAME.LOG2
/// and NAME.LOG next to the copy are used. 0 every log was read; 6 a log
/// could not be read; 4 the copy is not a hive; 3 read error of the copy.
pub fn hive_logs(a: &[String]) -> Reply<crate::hive::logs::Logs> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(HIVE_LOGS_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let (path, named) = match a {
        [cmd, path, named @ ..]
            if cmd == "hive-logs" && !named.iter().any(|n| n.starts_with("--")) =>
        {
            (path, named)
        }
        _ => return reply,
    };
    let named: Vec<std::path::PathBuf> = named.iter().map(std::path::PathBuf::from).collect();
    let r = crate::hive::logs::read(Path::new(path), &named);
    (reply.status, reply.code) = match &r {
        Ok(l) if l.state == "complete" => ("complete", 0),
        Ok(_) => ("incomplete", 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The logs reply as text to read and copy. Lines end with CR LF.
pub fn hive_logs_text(reply: &Reply<crate::hive::logs::Logs>) -> String {
    let Some(l) = &reply.result else {
        return format!(
            "No log matching result.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let recovery = match l.recovery {
        "not_needed" => "not needed, the copy is clean",
        "possible" => "possible in full",
        "partial" => "partially possible, see gaps",
        _ => "not possible, no log matches",
    };
    let p = &l.primary;
    let mut out = format!(
        "Copy: {}\r\nSHA-256: {}\r\nCopy status: {}\r\nSequence numbers: {} and {}\r\nName in base block: {}\r\nLogs: {} ({})\r\nRead: {}\r\nReplay: {recovery}\r\n",
        l.source,
        l.sha256,
        p.state,
        p.primary_sequence,
        p.secondary_sequence,
        p.file_name.text.as_deref().unwrap_or("(unreadable)"),
        l.logs.len(),
        if l.discovery == "given" {
            "provided"
        } else {
            "found next to the copy"
        },
        if l.state == "complete" {
            "all logs read"
        } else {
            "incomplete, some logs not read"
        },
    );
    for g in &l.logs {
        out.push_str(&format!(
            "\r\nLog: {}\r\nSize: {} B\r\nSHA-256: {}\r\nFormat: {}\r\nVerdict: {} — {}\r\n",
            g.path,
            g.size,
            g.sha256.as_deref().unwrap_or("none"),
            g.format,
            g.verdict,
            g.verdict_text
        ));
        if let Some(id) = &g.identity {
            out.push_str(&format!(
                "Identity: name {}, KTM {}, time {}\r\n",
                id.file_name, id.ktm, id.timestamp
            ));
        }
        if !g.entries.is_empty() {
            let bad = g.entries.iter().filter(|e| e.state != "ok").count();
            out.push_str(&format!(
                "HvLE entries: {}, defective: {bad}\r\n",
                g.entries.len()
            ));
        }
        if let Some(c) = &g.chain {
            out.push_str(&format!(
                "Chain: {}–{} ({} entries), end: {}\r\n",
                c.first, c.last, c.entries, c.stop
            ));
        }
        if let Some(v) = &g.dirty_vector {
            out.push_str(&format!(
                "DIRT vector: {}, dirty pages {}, complete: {}\r\n",
                if v.signature_ok { "present" } else { "none" },
                v.dirty_pages,
                if v.pages_complete { "yes" } else { "no" }
            ));
        }
        for f in &g.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str("\r\nReplay plan:");
    if l.plan.steps.is_empty() {
        out.push_str(" none\r\n");
    } else {
        out.push_str("\r\n");
        for (i, s) in l.plan.steps.iter().enumerate() {
            let what = match (&s.first, &s.last, &s.dirty_pages) {
                (Some(a), Some(b), _) => format!("entries {a}–{b}"),
                (_, _, Some(n)) => format!("dirty pages {n}"),
                _ => String::new(),
            };
            out.push_str(&format!("{}. {} — {what}\r\n", i + 1, s.log));
        }
        for g in &l.plan.gaps {
            out.push_str(&format!("Gap: {g}\r\n"));
        }
    }
    if l.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &l.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str(
        "\r\nThe copy and logs were opened read-only. Logs were not applied (replay onto a derived copy: hive-replay).",
    );
    out
}

pub const HIVE_REPLAY_USAGE: &str = "hive-replay HIVE_COPY NEW_DERIVED [LOG ...]";

/// REG-10. Replays the REG-09 plan on a new derived file; the copy and the
/// logs stay as they were and are hashed again. 0 every step applied or the
/// copy is clean (nothing written); 6 partial replay, or a dirty copy with
/// no applicable log (nothing written); 4 not a hive or the derived file
/// exists; 3 read or write error.
pub fn hive_replay(a: &[String]) -> Reply<crate::hive::replay::Replay> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(HIVE_REPLAY_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let (path, out, named) = match a {
        [cmd, path, out, named @ ..]
            if cmd == "hive-replay"
                && !out.starts_with("--")
                && !named.iter().any(|n| n.starts_with("--")) =>
        {
            (path, out, named)
        }
        _ => return reply,
    };
    let named: Vec<std::path::PathBuf> = named.iter().map(std::path::PathBuf::from).collect();
    let r = crate::hive::replay::replay(Path::new(path), Path::new(out), &named);
    (reply.status, reply.code) = match &r {
        Ok(x) if matches!(x.state, "replayed" | "not_needed") => (x.state, 0),
        Ok(x) => (x.state, 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The replay reply as text to read and copy. Lines end with CR LF.
pub fn hive_replay_text(reply: &Reply<crate::hive::replay::Replay>) -> String {
    let Some(r) = &reply.result else {
        return format!(
            "No replay result.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let state = match r.state {
        "replayed" => "entire plan replayed",
        "partial" => "partially replayed, see gaps and notes",
        "not_needed" => "not needed, the copy is clean; no file created",
        _ => "not possible, no log matches; no file created",
    };
    let kept = |k: &crate::hive::replay::Kept| {
        format!(
            "{} ({} B), SHA-256 before {} after {}: {}\r\n",
            k.path,
            k.size,
            k.sha256_before,
            k.sha256_after.as_deref().unwrap_or("unreadable"),
            if k.unchanged { "unchanged" } else { "CHANGED" }
        )
    };
    let mut out = format!(
        "Replay: {state}\r\nLog format: {}\r\nBase block: {}\r\nCopy: {}",
        r.format,
        if r.base_block == "log" {
            "from the log (copy block invalid)"
        } else {
            "from the copy"
        },
        kept(&r.source),
    );
    for k in &r.logs {
        out.push_str(&format!("Log: {}", kept(k)));
    }
    if let Some(d) = &r.derived {
        out.push_str(&format!(
            "\r\nDerived file: {}\r\nSize: {} B\r\nSHA-256: {}\r\nRead back after writing: {}\r\n",
            d.path,
            d.size,
            d.sha256,
            if d.verified {
                "matches"
            } else {
                "DOES NOT MATCH"
            }
        ));
    }
    if !r.applied.is_empty() {
        out.push_str("\r\nApplied:\r\n");
        for a in &r.applied {
            let what = match &a.sequence {
                Some(n) => format!("entry {n}"),
                None => "dirty pages".into(),
            };
            out.push_str(&format!(
                "{}. {} - {what}, writes {}\r\n",
                a.order,
                a.log,
                a.writes.len()
            ));
            if let Some(s) = &a.stopped {
                out.push_str(&format!("   Stopped: {s}\r\n"));
            }
        }
    }
    for g in &r.gaps {
        out.push_str(&format!("Gap: {g}\r\n"));
    }
    if !r.changes.is_empty() {
        out.push_str("\r\nBase block changes:\r\n");
        for c in &r.changes {
            out.push_str(&format!(
                "- {} (offset {}): {} → {}\r\n",
                c.field, c.offset, c.before, c.after
            ));
        }
    }
    if !r.regions.is_empty() {
        out.push_str("\r\nOrigin of ranges:\r\n");
        for x in &r.regions {
            let from = match (x.source, &x.log, &x.sequence) {
                ("log", Some(l), Some(n)) => format!("log {l}, entry {n}"),
                ("log", Some(l), None) => format!("log {l}"),
                ("base_block", Some(l), _) => format!("base block from log {l}"),
                ("base_block", None, _) => "base block of the copy, recalculated".into(),
                ("growth", _, _) => "zero padding".into(),
                _ => "copy".into(),
            };
            out.push_str(&format!("{}–{}: {from}\r\n", x.start, x.end));
        }
    }
    if let Some(b) = &r.bins {
        out.push_str(&format!(
            "\r\nBins checked: {}, invalid: {}\r\n",
            b.checked,
            if b.invalid.is_empty() {
                "none".into()
            } else {
                b.invalid.join(", ")
            }
        ));
    }
    if r.findings.is_empty() {
        out.push_str("\r\nNotes: none\r\n");
    } else {
        out.push_str("\r\nNotes:\r\n");
        for f in &r.findings {
            out.push_str(&format!("- [{}] {}\r\n", f.code, f.text));
        }
    }
    out.push_str(
        "\r\nThe copy and logs were opened read-only. The derived file was created as new; DiFiro does not overwrite an existing file.",
    );
    out
}

fn execute(a: &[String], requested: Option<&mut dyn FnMut() -> bool>) -> Reply<batch::Session> {
    let mut report_note = None;
    let mut report_sha256 = None;
    let mut report_error = None;
    let mut report_manifest_sha256 = None;
    let (a, filter) = match a {
        [cmd, _, _, flag, q] if cmd == "review" && flag == "--filter" => {
            (&a[..3], Some(q.as_str()))
        }
        [cmd, _, _, path, flag, q]
            if cmd == "review" && path != "--filter" && flag == "--filter" =>
        {
            (&a[..4], Some(q.as_str()))
        }
        _ => (a, None),
    };
    let r = match a {
        [cmd, base, plan, dir, tail @ ..] if cmd == "collect" => parse_options(tail, true)
            .and_then(|opts| {
                let signal = match requested {
                    Some(check) => {
                        crate::ensure(
                            opts.expected.is_some() && opts.marker.is_none(),
                            "Starting from the window requires the plan checksum and does not accept a marker",
                        )?;
                        Some(batch::StopSource::Window(check))
                    }
                    None => opts.marker.map(batch::StopSource::Marker),
                };
                batch::collect_checked(
                    Path::new(base),
                    Path::new(plan),
                    Path::new(dir),
                    signal,
                    opts.limit,
                    opts.expected,
                )
            }),
        _ if requested.is_some() => Err(Error::Invalid("Expected the collect command".into())),
        [cmd, previous, anchor, base, dir, tail @ ..] if cmd == "resume" => {
            parse_options(tail, true).and_then(|opts| {
                crate::ensure(
                    opts.expected.is_none(),
                    "Resume uses the plan of the previous session. Provide its index checksum",
                )?;
                batch::resume(
                    Path::new(previous),
                    anchor,
                    Path::new(base),
                    Path::new(dir),
                    opts.marker,
                    opts.limit,
                )
            })
        }
        [cmd, dir, index, path] if cmd == "register" => {
            batch::reference::register(Path::new(dir), index, Path::new(path))
        }
        [cmd, dir, anchor, previous, previous_anchor] if cmd == "check-resume" => {
            batch::check_resume(Path::new(dir), anchor, Path::new(previous), previous_anchor)
        }
        [cmd, dir, anchor, out, receipt] if cmd == "check-report" || cmd == "check-case" => {
            let format = if cmd == "check-case" {
                Format::Case
            } else {
                Format::Html
            };
            format
                .check(Path::new(dir), anchor, Path::new(out), receipt)
                .map(|(r, h)| {
                    report_note = h.note;
                    report_sha256 = Some(h.output);
                    report_manifest_sha256 = Some(h.receipt);
                    r
                })
        }
        [cmd, dir, anchor, out]
            if (cmd == "review" && out != "--filter") || cmd == "export-case" =>
        {
            let format = if cmd == "export-case" {
                Format::Case
            } else {
                Format::Html
            };
            format
                .publish_view(Path::new(dir), anchor, Path::new(out), filter)
                .map(|(r, result)| {
                    match result {
                        Ok(h) => {
                            report_sha256 = Some(h.output);
                            report_manifest_sha256 = Some(h.receipt);
                        }
                        Err(e) => report_error = Some(e.to_string()),
                    }
                    r
                })
        }
        [cmd, dir, args @ ..] if cmd == "review" && args.len() <= 1 => {
            batch::reference::review_with_entry(
                Path::new(dir),
                args.first().map_or("", String::as_str),
            )
            .and_then(|r| match filter {
                Some(q) => r.viewed(Path::new(dir), q),
                None => Ok(r),
            })
        }
        _ => {
            return Reply {
                status: "usage",
                code: 64,
                error: Some(
                    "collect SOURCE_DIR BATCH.json OUT [--plan-sha256 HASH] [--limit-bytes N] [--stop-file PATH] | resume PREV_DIR PREV_SHA256 SOURCE_DIR OUT [--limit-bytes N] [--stop-file PATH] | check-resume DIR SHA256 PREV_DIR PREV_SHA256 | register DIR SHA256 NEW.ref.json | review DIR SHA256_OR_SHA256@FILE.ref.json [REPORT.html] [--filter 6,tcp,443,*|pid=88|name=Lab.exe|prefix=Lab|hide-publisher=*|compare=BEFORE,AFTER] | check-report DIR SHA256_OR_SHA256@FILE.ref.json REPORT.html REPORT_RECORD_SHA256 | export-case DIR SHA256 REPORT.jsonld | check-case DIR SHA256 REPORT.jsonld REPORT_RECORD_SHA256".into(),
                ),
                result: None,
                report_sha256,
                report_manifest_sha256,
                report_note: None,
                report_error,
            };
        }
    };
    let (status, code) = match &r {
        Ok(_) if report_error.is_some() => ("report_error", 3),
        Ok(x) => (x.scope, session_code(x)),
        Err(Error::SpaceUnknown(_)) => ("space_unknown", 9),
        Err(Error::NoSpace(_)) => ("insufficient_space", 8),
        Err(Error::MissingAnchor) => ("missing_reference", 2),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(Error::Invalid(_) | Error::Stopped(..)) => ("rejected", 4),
    };
    let error = r.as_ref().err().map(ToString::to_string);
    Reply {
        status,
        code,
        result: r.ok(),
        error,
        report_sha256,
        report_manifest_sha256,
        report_note,
        report_error,
    }
}

pub const PF_OPEN_USAGE: &str = "pf-open PREFETCH_FILE";

/// PF-01 and PF-02. Container and SCCA header of one Prefetch copy,
/// shared by the CLI and the window. 0 ok; 6 anomalies; 4 refused
/// (no signature, unsupported format, size over limit, broken stream).
pub fn pf_open(a: &[String]) -> Reply<crate::prefetch::container::Container> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(PF_OPEN_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let [cmd, path] = a else {
        return reply;
    };
    if cmd != "pf-open" {
        return reply;
    }
    let r = crate::prefetch::container::read(Path::new(path));
    (reply.status, reply.code) = match &r {
        Ok(c) if c.state == "ok" => ("ok", 0),
        Ok(c) => (c.state, 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The Prefetch container reply as text to read and copy. Lines end
/// with CR LF.
pub fn pf_open_text(reply: &Reply<crate::prefetch::container::Container>) -> String {
    let Some(c) = &reply.result else {
        return format!(
            "No Prefetch file description.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let mut out = format!(
        "File: {}\r\nSHA-256: {}\r\nSize: {} B\r\nKind: {}\r\nStatus: {}\r\n",
        c.source,
        c.sha256,
        c.size,
        if c.kind == "compressed_mam" {
            "MAM compressed container"
        } else {
            "plain SCCA file"
        },
        if c.state == "ok" {
            "matches the format description"
        } else {
            "deviations, see notes"
        }
    );
    if let Some(z) = &c.compression {
        out.push_str(&format!(
            "\r\nCompression: {} (format {})\r\nDeclared size: {} B (limit {} B)\r\nCompressed data: {} B from offset {}, blocks {}, excess {} B\r\nContainer checksum: {}{}\r\n",
            z.format_name,
            z.format,
            z.declared_size,
            z.limit,
            z.compressed_size,
            z.data_offset,
            z.blocks,
            z.trailing_bytes,
            z.checksum_stored.as_deref().unwrap_or("none"),
            if z.checksum_present {
                " (not checked)"
            } else {
                ""
            },
        ));
    }
    let s = &c.scca;
    out.push_str(&format!(
        "\r\nSCCA SHA-256: {}\r\nVersion: {} ({})\r\nSize in header: {} B, data {} B\r\nProgram: {}\r\nPath hash: {}\r\n",
        c.scca_sha256,
        s.version,
        s.version_name,
        s.header_file_size,
        s.actual_size,
        s.executable
            .text
            .as_deref()
            .unwrap_or("(cannot be read, see raw_hex)"),
        s.path_hash,
    ));
    if !c.findings.is_empty() {
        out.push_str("\r\nNotes:\r\n");
        for f in &c.findings {
            out.push_str(&format!("- [{}] {}: {}\r\n", f.code, f.kind, f.text));
        }
    }
    out
}

pub const PF_INFO_USAGE: &str = "pf-info PREFETCH_FILE | pf-info --layouts | pf-info --compat";

/// PF-03. File information of one Prefetch copy read with the fixed
/// pattern of its version (30 variant 1, 30 variant 2 and 31 separate),
/// or, with `--layouts`, all patterns and their field differences. PF-04:
/// every file carries the explicit result and limits of its pattern;
/// `--compat` lists them for all patterns.
/// 0 ok; 6 anomalies; 4 refused container; 3 read error; 64 usage.
pub fn pf_info(a: &[String]) -> Reply<serde_json::Value> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(PF_INFO_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let [cmd, arg] = a else {
        return reply;
    };
    if cmd != "pf-info" {
        return reply;
    }
    if arg == "--layouts" {
        reply.status = "ok";
        reply.code = 0;
        reply.error = None;
        reply.result = serde_json::to_value(crate::prefetch::info::layouts()).ok();
        return reply;
    }
    if arg == "--compat" {
        reply.status = "ok";
        reply.code = 0;
        reply.error = None;
        reply.result = serde_json::to_value(crate::prefetch::compat::table()).ok();
        return reply;
    }
    let r = crate::prefetch::info::read(Path::new(arg));
    (reply.status, reply.code) = match &r {
        Ok(i) if i.state == "ok" => ("ok", 0),
        Ok(i) => (i.state, 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok().and_then(|i| serde_json::to_value(i).ok());
    reply
}

/// The file information reply as text. Lines end with CR LF.
pub fn pf_info_text(reply: &Reply<serde_json::Value>) -> String {
    use serde_json::Value;
    let Some(v) = &reply.result else {
        return format!(
            "No Prefetch file information description.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let s = |v: &Value, k: &str| match &v[k] {
        Value::String(x) => x.clone(),
        Value::Null => "none".into(),
        x => x.to_string(),
    };
    let diffs = |l: &Value| {
        let d = l["differences"].as_array().cloned().unwrap_or_default();
        if d.is_empty() {
            return format!("Differences from {}: none known\r\n", s(l, "base"));
        }
        let mut out = format!("Differences from {}:\r\n", s(l, "base"));
        for x in &d {
            let at = |o: &str, z: &str| match (&x[o], &x[z]) {
                (Value::Number(a), Value::Number(b)) => format!("{a}+{b}"),
                _ => "—".into(),
            };
            out.push_str(&format!(
                "- {}: {} ({} → {})\r\n",
                s(x, "field"),
                s(x, "change"),
                at("base_offset", "base_size"),
                at("offset", "size")
            ));
        }
        out
    };
    let result_name = |r: &Value| match r.as_str() {
        Some(crate::prefetch::compat::WINDOWS_LAB) => "compared with Windows 11 files from the lab",
        Some(crate::prefetch::compat::SYNTHETIC_ONLY) => "synthetic samples only",
        _ => "unsupported, fields not read",
    };
    let limits = |c: &Value| {
        let mut out = String::new();
        for x in c["limits"].as_array().into_iter().flatten() {
            out.push_str(&format!("- [{}] {}\r\n", s(x, "code"), s(x, "text")));
        }
        out
    };
    if v["schema"] == crate::prefetch::compat::SCHEMA {
        let mut out = String::from("Prefetch reference compatibility\r\n");
        for e in v["entries"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "\r\n{}: version {}, {}\r\nResult: {}\r\nBasis: {}\r\nWindows compresses: {}\r\nLimitations:\r\n{}",
                s(e, "layout"),
                s(e, "version"),
                s(e, "systems"),
                result_name(&e["result"]),
                s(e, "basis"),
                if e["windows_compresses"] == true { "yes" } else { "no" },
                limits(e),
            ));
        }
        return out;
    }
    if v["schema"] == crate::prefetch::info::LAYOUTS_SCHEMA {
        let mut out = String::from("Prefetch file information references\r\n");
        for l in v["layouts"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "\r\n{}: version {}{}, {} B, metrics table from {}, entries {}/{}/{} B\r\nSource: {}\r\n",
                s(l, "id"),
                s(l, "version"),
                l["variant"]
                    .as_u64()
                    .map(|x| format!(" variant {x}"))
                    .unwrap_or_default(),
                s(l, "info_size"),
                s(l, "metrics_offset"),
                s(l, "metric_entry"),
                s(l, "chain_entry"),
                s(l, "volume_entry"),
                s(l, "source"),
            ));
            if !l["base"].is_null() {
                out.push_str(&diffs(l));
            }
        }
        return out;
    }
    let mut out = format!(
        "File: {}\r\nSHA-256: {}\r\nSCCA SHA-256: {} ({} B)\r\nVersion: {}\r\nProgram: {}\r\nStatus: {}\r\n",
        s(v, "source"),
        s(v, "sha256"),
        s(v, "scca_sha256"),
        s(v, "scca_size"),
        s(v, "version"),
        s(v, "executable"),
        if v["state"] == "ok" {
            "matches the reference"
        } else {
            "deviations, see notes"
        }
    );
    let c = &v["compatibility"];
    out.push_str(&format!(
        "\r\nCompatibility: {} ({})\r\nBasis: {}\r\n",
        result_name(&c["result"]),
        s(c, "systems"),
        s(c, "basis"),
    ));
    let lim = limits(c);
    if !lim.is_empty() {
        out.push_str("Limitations:\r\n");
        out.push_str(&lim);
    }
    let r = &v["run_count"];
    out.push_str(&format!("\r\nRun count: {}\r\n", s(r, "text")));
    if let Some(a) = r["alternative"].as_object() {
        out.push_str(&format!(
            "Other variant (not selected): {} gives {} (field {}+4)\r\n",
            a.get("layout").and_then(|x| x.as_str()).unwrap_or("none"),
            a.get("value").map(ToString::to_string).unwrap_or_default(),
            a.get("file_offset")
                .map(ToString::to_string)
                .unwrap_or_default(),
        ));
    }
    let t = &v["run_times"];
    out.push_str(&format!("Run times: {}\r\n", s(t, "text")));
    for slot in t["slots"].as_array().into_iter().flatten() {
        let n = slot["index"].as_u64().unwrap_or(0) + 1;
        let line = match slot["state"].as_str() {
            Some("set") if slot["event"].as_bool() == Some(true) => {
                format!("  {n}. {} (UTC)", s(slot, "utc"))
            }
            Some("set") => format!(
                "  {n}. {} (UTC), beyond the run count, not counted",
                s(slot, "utc")
            ),
            Some("invalid") => format!("  {n}. invalid FILETIME {}", s(slot, "raw")),
            _ => continue,
        };
        out.push_str(&line);
        out.push_str("\r\n");
    }
    let name = |t: &Value| {
        let shown = match &t["text"] {
            Value::String(x) => x.replace('\0', "\\0"),
            _ => "(not read)".into(),
        };
        let errs: Vec<String> = t["errors"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|e| {
                format!(
                    "{} from character {} ({})",
                    s(e, "code"),
                    s(e, "unit"),
                    s(e, "file_offset")
                )
            })
            .collect();
        if errs.is_empty() {
            shown
        } else {
            format!("{shown} [error: {}]", errs.join(", "))
        }
    };
    let r = &v["refs"];
    out.push_str(&format!("References: {}\r\n", s(r, "text")));
    for f in r["files"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "  file {}: {}\r\n",
            f["index"].as_u64().unwrap_or(0) + 1,
            name(&f["name"])
        ));
    }
    for vol in r["volumes"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "  volume {}: {}\r\n",
            vol["index"].as_u64().unwrap_or(0) + 1,
            name(&vol["device_path"])
        ));
        for d in vol["directories"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "    folder {}: {}\r\n",
                d["index"].as_u64().unwrap_or(0) + 1,
                name(&d["name"])
            ));
        }
    }
    let w = &v["volumes"];
    out.push_str(&format!("Volumes: {}\r\n", s(w, "text")));
    for vol in w["volumes"].as_array().into_iter().flatten() {
        let created = match vol["created_utc"].as_str() {
            Some(t) => t.to_string(),
            None => format!("{} ({})", s(vol, "created_state"), s(vol, "created_hex")),
        };
        let refs = &vol["file_refs"];
        out.push_str(&format!(
            "  volume {}: number {}, created {}, name: {}, NTFS references: {} ({}), files: {}\r\n",
            vol["index"].as_u64().unwrap_or(0) + 1,
            s(vol, "serial_text"),
            created,
            s(&vol["name_check"], "state"),
            refs["entries"].as_array().map_or(0, Vec::len),
            s(refs, "state"),
            vol["files"].as_array().map_or(0, Vec::len)
        ));
    }
    match &v["layout"] {
        Value::Null => out.push_str("\r\nReference: not selected, fields not read\r\n"),
        l => {
            out.push_str(&format!(
                "\r\nReference: {} ({})\r\nFile information: {} B from offset {}\r\nSource: {}\r\n",
                s(l, "id"),
                s(l, "basis"),
                s(l, "info_size"),
                s(l, "info_offset"),
                s(l, "source"),
            ));
            if !l["base"].is_null() {
                out.push_str(&diffs(l));
            }
            out.push_str("\r\nFields (offset in SCCA, size, value):\r\n");
            for f in l["fields"].as_array().into_iter().flatten() {
                let known = f["known"] == true;
                if !known && f["nonzero"] != true {
                    continue;
                }
                out.push_str(&format!(
                    "- {}{}: {}+{} = {}\r\n",
                    s(f, "name"),
                    if known { "" } else { " (unknown)" },
                    s(f, "file_offset"),
                    s(f, "size"),
                    match &f["value"] {
                        Value::Number(n) => n.to_string(),
                        _ => format!("0x{}", s(f, "hex")),
                    }
                ));
            }
        }
    }
    let secs = v["sections"].as_array().cloned().unwrap_or_default();
    if !secs.is_empty() {
        out.push_str("\r\nSections:\r\n");
        for x in &secs {
            out.push_str(&format!(
                "- {}: {}–{} ({} B{}) {}\r\n",
                s(x, "name"),
                s(x, "offset"),
                s(x, "end"),
                s(x, "size"),
                x["count"]
                    .as_u64()
                    .map(|c| format!(", entries {c} of {} B", s(x, "entry_size")))
                    .unwrap_or_default(),
                match x["state"].as_str() {
                    Some("ok") => "within bounds",
                    Some("empty") => "empty",
                    _ => "OUTSIDE DATA",
                }
            ));
        }
    }
    let found = v["findings"].as_array().cloned().unwrap_or_default();
    if !found.is_empty() {
        out.push_str("\r\nNotes:\r\n");
        for f in &found {
            out.push_str(&format!(
                "- [{}] {}: {}\r\n",
                s(f, "code"),
                s(f, "kind"),
                s(f, "text")
            ));
        }
    }
    out
}

pub const PF_LIST_USAGE: &str = "pf-list FILE_OR_FOLDER [FILE_OR_FOLDER ...]";

/// PF-05. Prefetch copies with their identity (header name and path
/// hash), grouped by identity; the same name with another path hash
/// stays a separate entry. Shared by the CLI and the window.
/// 0 ok; 6 anomalies, refused copies or nothing found; 4 too many
/// files; 3 folder read error; 64 usage.
pub fn pf_list(a: &[String]) -> Reply<crate::prefetch::identity::List> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(PF_LIST_USAGE.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let [cmd, inputs @ ..] = a else {
        return reply;
    };
    if cmd != "pf-list" || inputs.is_empty() || inputs.iter().any(|x| x.starts_with("--")) {
        return reply;
    }
    let r = crate::prefetch::identity::list(inputs);
    (reply.status, reply.code) = match &r {
        Ok(l) if l.state == "ok" => ("ok", 0),
        Ok(l) => (l.state, 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// The Prefetch list as text. Lines end with CR LF.
pub fn pf_list_text(reply: &Reply<crate::prefetch::identity::List>) -> String {
    let Some(l) = &reply.result else {
        return format!(
            "No Prefetch file list.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let c = &l.counts;
    let mut out = format!(
        "Prefetch files: {}, read {}, rejected {}\r\nIdentities (name and path hash): {}, names: {}, names with several paths: {}\r\nList SHA-256: {}\r\nStatus: {}\r\n",
        c.files,
        c.read,
        c.refused,
        c.identities,
        c.names,
        c.names_with_several_paths,
        l.list_sha256,
        match l.state {
            "ok" => "matches",
            "empty" => "no Prefetch files",
            _ => "deviations, see notes",
        }
    );
    if !l.groups.is_empty() {
        out.push_str("\r\nProgram\tPath hash\tCopies\tContent\r\n");
        for g in &l.groups {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\r\n",
                g.executable.as_deref().unwrap_or("(unreadable name)"),
                g.path_hash,
                g.entries.len(),
                if g.entries.len() < 2 {
                    "—"
                } else if g.same_content {
                    "identical"
                } else {
                    "different"
                }
            ));
        }
    }
    for s in &l.same_name {
        out.push_str(&format!(
            "\r\nSame name, different paths, not merged: {} ({})\r\n",
            s.executable,
            s.identities.join(", ")
        ));
    }
    let notes: Vec<_> = l.entries.iter().filter(|e| !e.notes.is_empty()).collect();
    if !notes.is_empty() {
        out.push_str("\r\nNotes:\r\n");
        for e in notes {
            for n in &e.notes {
                out.push_str(&format!(
                    "- {} [{}] {}: {}\r\n",
                    e.file_name.text, n.code, n.kind, n.text
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_plan_usage_and_platform() {
        for a in [
            vec![],
            vec!["tree-plan".to_string()],
            vec!["tree-plan".into(), "a".into()],
            vec!["tree".into(), "a".into(), "b".into()],
            vec!["tree-plan".into(), "a".into(), "b".into(), "c".into()],
            vec![
                "tree-plan".into(),
                "a".into(),
                "b".into(),
                "--include".into(),
            ],
            vec![
                "tree-plan".into(),
                "a".into(),
                "b".into(),
                "--layouts".into(),
                "*".into(),
            ],
        ] {
            let r = tree_plan(&a);
            assert_eq!((r.status, r.code), ("usage", 64));
            assert_eq!(r.error.as_deref(), Some(TREE_PLAN_USAGE));
        }
        let missing = std::env::temp_dir().join("difiro-tree-plan-brak-katalogu-x");
        let a = [
            "tree-plan".to_string(),
            missing.to_string_lossy().into_owned(),
            missing.join("p.json").to_string_lossy().into_owned(),
        ];
        let r = tree_plan(&a);
        assert!(r.code == 3 || r.code == 4, "{:?}", r.error);
        assert!(r.result.is_none());
        assert!(
            tree_plan_headline(&r)
                .ends_with(&format!(" · no plan · {} · code {}", r.status, r.code))
        );
        assert_eq!(
            tree_plan_text(&r),
            format!("No plan in the response.\r\nError: {}", r.error.unwrap())
        );
        // A bad pattern is refused before any directory or file is touched.
        let r = tree_plan(&[
            "tree-plan".into(),
            missing.to_string_lossy().into_owned(),
            missing.join("p.json").to_string_lossy().into_owned(),
            "--exclude-dir".into(),
            "a|..\\b".into(),
        ]);
        assert_eq!((r.status, r.code), ("rejected", 4));
        assert!(r.error.unwrap().contains("Invalid pattern “..\\b”"));
    }

    #[test]
    fn tree_plan_words_follow_the_reply() {
        let usage = tree_plan(&[]);
        assert_eq!(
            tree_plan_headline(&usage),
            "Provide a folder and a new plan file · usage · code 64"
        );
        let summary = crate::tree_plan::Summary {
            files: 2,
            bytes: 8,
            limits: 1,
            ..Default::default()
        };
        let mut reply = Reply {
            status: "incomplete",
            code: 6,
            error: None,
            result: Some(crate::tree_plan::Outcome {
                plan_sha256: "ab".repeat(32),
                plan: "C:\\plany\\p.json".into(),
                complete: false,
                summary,
                filters: crate::tree_plan::Filters {
                    exclude_files: vec!["x\\*.tmp".into(), "*.bak".into()],
                    ..Default::default()
                },
            }),
            report_sha256: None,
            report_manifest_sha256: None,
            report_note: None,
            report_error: None,
        };
        assert_eq!(
            tree_plan_headline(&reply),
            "Plan incomplete · new file saved, check notes · incomplete · code 6"
        );
        let text = tree_plan_text(&reply);
        assert!(text.starts_with(&format!(
            "Plan: C:\\plany\\p.json\r\nPlan SHA-256: {}\r\n\r\nFiles: 2\r\nFile bytes: 8\r\n",
            "ab".repeat(32)
        )));
        assert!(text.contains("Depth or count limits: 1\r\n"));
        assert!(text.contains(
            "Names differing only in letter case: 0\r\n\r\nFile masks: none\r\nExcluded files: x\\*.tmp | *.bak\r\nExcluded folders: none\r\n"
        ));
        assert!(text.contains("\r\n\r\nPlan incomplete: "));
        assert!(!text.contains("collides_with"));
        assert!(!text.contains('\n') || !text.replace("\r\n", "").contains('\n'));
        let o = reply.result.as_mut().unwrap();
        o.complete = true;
        o.summary.limits = 0;
        (reply.status, reply.code) = ("complete", 0);
        assert_eq!(
            tree_plan_headline(&reply),
            "Plan complete · new file saved · complete · code 0"
        );
        assert!(!tree_plan_text(&reply).contains("Plan incomplete"));
        reply.result.as_mut().unwrap().summary.case_collisions = 2;
        assert!(tree_plan_text(&reply).contains("collides_with field"));
        assert_eq!(crate::tree_plan::Summary::default().rows().len(), 13);
    }

    #[test]
    fn window_needs_a_plan_digest_and_one_signal() {
        let mut args = ["collect", "x", "y", "z"].map(String::from).to_vec();
        let mut unexpected = || panic!("invalid command must not start collection");
        assert_eq!(window_session(&args, &mut unexpected).code, 4);
        args.extend([
            "--plan-sha256".into(),
            "0".repeat(64),
            "--stop-file".into(),
            "flag".into(),
        ]);
        assert_eq!(window_session(&args, &mut unexpected).code, 4);
        assert_eq!(
            window_session(&["review".into(), "z".into()], &mut unexpected).code,
            4
        );
    }

    #[test]
    fn window_stop_before_first_item_binds_plan_and_version() {
        use std::fs;
        let temp = std::env::temp_dir().join(format!(
            "difiro-window-{}-{}",
            std::process::id(),
            crate::now().unwrap()
        ));
        fs::create_dir(&temp).unwrap();
        let base = temp.join("inputs");
        fs::create_dir(&base).unwrap();
        let file = temp.join("plan.json");
        let dir = temp.join("session");
        let request = serde_json::json!({"schema":"difiro.batch/1","plans":[{
            "case_id":"lab","session":"s","operator":"test","host":"lab","authority":"lab",
            "source_id":"A","source_name":"a","size":12,"profile":crate::modules::RAW
        }]});
        let raw = serde_json::to_vec(&request).unwrap();
        fs::write(&file, &raw).unwrap();
        let mut args = vec![
            "collect".into(),
            base.to_str().unwrap().into(),
            file.to_str().unwrap().into(),
            dir.to_str().unwrap().into(),
            "--plan-sha256".into(),
            "0".repeat(64),
        ];
        assert_eq!(window_session(&args, &mut || true).code, 4);
        assert!(!dir.exists());
        args[5] = crate::hash(&raw);
        let reply = window_session(&args, &mut || true);
        assert_eq!(reply.code, 7, "{:?}", reply.error);
        let r = reply.result.unwrap();
        assert_eq!((r.skipped, r.interrupted, r.failed), (1, 0, 0));
        assert_eq!(r.interrupted_prefix(), None);
        assert!(!dir.join("item-0001").exists());
        let index = dir.join("index.json");
        let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&index).unwrap()).unwrap();
        assert_eq!(v["stop"]["reason"], "window_request");
        v["version"] = "0.1.0-lab.13".into();
        v["budget"].as_object_mut().unwrap().remove("allocation");
        v.as_object_mut().unwrap().remove("planned_impacts");
        let edited = serde_json::to_vec(&v).unwrap();
        fs::write(&index, &edited).unwrap();
        assert!(batch::review(&dir, &crate::hash(&edited)).is_err());
        fs::remove_dir_all(&temp).unwrap();
    }

    // UI-15. Valid, filtered, incomplete and misleading input of the table view.
    #[test]
    fn connections_view_follows_the_checked_session() {
        use std::fs;
        let temp = std::env::temp_dir().join(format!(
            "difiro-view-{}-{}",
            std::process::id(),
            crate::now().unwrap()
        ));
        let base = temp.join("inputs");
        fs::create_dir_all(&base).unwrap();
        let (plan, files) = crate::view::lab_plan();
        for (i, (_, raw)) in files.iter().enumerate() {
            fs::write(base.join(format!("tabela{}.bin", i + 1)), raw).unwrap();
        }
        let file = temp.join("plan.json");
        fs::write(&file, &plan).unwrap();
        let dir = temp.join("session");
        let text = |p: &Path| p.to_str().unwrap().to_owned();
        let collected = session(&[
            "collect".into(),
            text(&base),
            text(&file),
            text(&dir),
            "--plan-sha256".into(),
            crate::hash(&plan),
        ]);
        // A fresh session is complete but not yet bound to a recorded hash.
        assert_eq!(
            (collected.status, collected.code, &collected.error),
            ("batch_unanchored", 2, &None)
        );
        let anchor = collected.result.unwrap().manifest_sha256;
        let args = |extra: &[&str]| {
            let mut a = vec![
                "view".to_owned(),
                text(&dir),
                anchor.clone(),
                "connections".into(),
            ];
            a.extend(extra.iter().map(|s| (*s).to_owned()));
            a
        };

        // UI-25. The same session in the table of the live view.
        let table_args = |extra: &[&str]| {
            let mut a = vec!["table".to_owned(), text(&dir), anchor.clone()];
            a.extend(extra.iter().map(|s| (*s).to_owned()));
            a
        };
        let shared = super::table(&table_args(&["connections"]));
        let grid = shared.result.unwrap().grid;
        assert!(!grid.rows.is_empty() && grid.unread.is_empty());
        assert!(grid.source.caption().starts_with("Session"));
        for row in &grid.rows {
            assert!(row.cells.iter().all(|c| !c.text.is_empty()));
            assert!(row.provenance.iter().any(|f| f.name == "Byte position"));
        }
        let shared = super::table(&table_args(&[
            "connections",
            "--sort",
            "Local Port:desc",
            "--filter",
            "established",
            "--tsv",
        ]));
        let shared = shared.result.unwrap();
        assert!(
            shared
                .grid
                .rows
                .iter()
                .all(|r| r.cells[3].text == "Established")
        );
        let plain = shared.tsv.unwrap();
        assert!(plain.contains("49712") && !plain.contains("Remote Scope ID"));
        let with = |names| {
            let reply = super::table(&table_args(&["connections", "--columns", names, "--tsv"]));
            (reply.code, reply.result.and_then(|v| v.tsv))
        };
        assert!(with("all").1.unwrap().contains("\tRemote Scope ID"));
        let few = with("Remote Scope ID, Local Port").1.unwrap();
        assert!(few.contains("\r\nLocal Port\tRemote Scope ID\r\n"), "{few}");
        assert_eq!(with("Local Port,Nope").0, 4);
        for bad in [
            &["disk"][..],
            &["connections", "--again", "5"],
            &["connections", "--sort"],
        ] {
            assert_eq!(super::table(&table_args(bad)).code, 64, "{bad:?}");
        }
        assert_eq!(
            super::table(&table_args(&["connections", "--sort", "Nope"])).code,
            4
        );
        let none = super::table(&table_args(&["processes"]))
            .result
            .unwrap()
            .grid;
        assert_eq!(
            (none.rows.len(), none.empty),
            (0, crate::grid::Missing::NotCollected)
        );

        // Decoded sample tables have no independent reference: limited control.
        let reply = view(&args(&[]));
        assert_eq!((reply.status, reply.code), ("batch_limited", 6));
        assert!(view_headline(&reply).starts_with("Checksums match · limited content check"));
        let table = reply.result.unwrap();
        let cells: Vec<Vec<&str>> = table
            .rows
            .iter()
            .map(|r| r.cells.iter().map(String::as_str).collect())
            .collect();
        let (none, na) = (crate::view::ABSENT, crate::view::NOT_APPLICABLE);
        assert_eq!(
            cells,
            [
                [none, "964", "TCP", "LISTEN", "0.0.0.0", "135", na, na],
                [
                    none,
                    "4321",
                    "TCP",
                    "ESTABLISHED",
                    "192.0.2.10",
                    "49712",
                    "198.51.100.7",
                    "443"
                ],
                [
                    none,
                    "None",
                    "TCP",
                    "TIME_WAIT",
                    "192.0.2.10",
                    "49713",
                    "198.51.100.7",
                    "80"
                ],
                [none, "4", "TCP", "LISTEN", "::", "445", na, na],
                [
                    none,
                    "4321",
                    "TCP",
                    "ESTABLISHED",
                    "fe80::1%7",
                    "49800",
                    "fe80::2%7",
                    "5357"
                ],
                [none, "1500", "UDP", na, "0.0.0.0", "5353", na, na],
                [none, "4", "UDP", na, "192.0.2.10", "137", na, na],
                [none, "1200", "UDP", na, "fe80::1%7", "546", na, na],
            ]
        );
        assert_eq!(table.status(), "Visible: 8 of 8 · Hidden: 0 · Sources: 4");
        let caption = table.caption();
        assert!(caption.starts_with("Case: lab · Session: widok · Collected: 20"));
        assert!(caption.ends_with(&format!(
            " UTC · Rights during collection: {} · Collected with version: {}",
            table.session.rights,
            crate::VERSION
        )));
        assert_eq!(table.session.started_utc.len(), 19);
        // Each row points at the preserved bytes it was decoded from.
        for (i, (profile, raw)) in files.iter().enumerate() {
            let s = &table.sources[i];
            assert_eq!(
                (s.profile.as_str(), s.sha256.as_str()),
                (*profile, crate::hash(raw).as_str())
            );
            assert_eq!(fs::read(dir.join(&s.item).join(s.file)).unwrap(), *raw);
        }
        assert_eq!(
            table
                .rows
                .iter()
                .map(|r| (r.source, r.offset))
                .collect::<Vec<_>>(),
            [
                (0, 4),
                (0, 28),
                (0, 52),
                (1, 4),
                (1, 60),
                (2, 4),
                (2, 16),
                (3, 4)
            ]
        );
        assert!(
            table
                .origin(4)
                .unwrap()
                .contains("item-0002 · NET-2 · tcp6-mib-x64-sample-v1")
        );

        // The filter narrows the view and keeps the full count.
        let reply = view(&args(&["--filter", "*,*,*,4321"]));
        let filtered = reply.result.unwrap();
        assert_eq!(
            filtered.status(),
            "Visible: 2 of 8 · Hidden: 6 · Sources: 4"
        );
        assert_eq!(filtered.rows[1].cells, table.rows[4].cells);
        assert_eq!(view(&args(&["--filter", "pid=4321"])).code, 4);

        // Export beside the session, never over an existing file.
        let out = temp.join("widok.tsv");
        let reply = view(&args(&[&text(&out)]));
        let written = fs::read(&out).unwrap();
        assert_eq!(written, table.tsv().as_bytes());
        assert_eq!(
            reply.report_sha256.as_deref(),
            Some(crate::hash(&written).as_str())
        );
        let again = view(&args(&[&text(&out)]));
        assert_eq!((again.status, again.code), ("report_error", 3));
        assert!(again.result.is_some() && again.report_sha256.is_none());
        assert_eq!(fs::read(&out).unwrap(), written);
        for bad in [dir.join("w.tsv"), temp.join("widok.csv")] {
            let reply = view(&args(&[&text(&bad)]));
            assert_eq!((reply.code, reply.result.is_none()), (4, true));
            assert!(!bad.exists());
        }

        // The control table of the same session, before anything is shown.
        let checked = |dir: &Path, anchor: &str| {
            let reply = control(&["control".into(), text(dir), anchor.into()]);
            let c = reply.result.as_ref().unwrap();
            assert_eq!(c.open, c.session.is_some());
            assert_eq!(reply.error.is_none(), c.open);
            let results: Vec<&'static str> = c.checks.iter().map(|c| c.result).collect();
            (reply.code, results, control_headline(&reply), reply)
        };
        let (code, results, head, reply) = checked(&dir, &anchor);
        let shown = reply.result.unwrap();
        assert_eq!((code, shown.open), (6, true));
        assert_eq!(results, ["Matches", "Matches", "Limited check"]);
        assert_eq!(
            head,
            "Checksums match · limited content check · batch_limited · code 6 · Read-only"
        );
        assert_eq!(shown.caption(), table.caption());
        assert_eq!(shown.columns, ["Check", "Result", "Finding"]);
        // Counted on disk, independently of the index.
        let files: usize = (1..=4)
            .map(|i| {
                fs::read_dir(dir.join(format!("item-{i:04}")))
                    .unwrap()
                    .count()
            })
            .sum();
        assert!(files >= 4, "{files}");
        assert!(
            shown.checks[1]
                .finding
                .ends_with(&format!("Items: 4, files: {files}.")),
            "{}",
            shown.checks[1].finding
        );
        // Nothing failed: at most the rights warning of the collection,
        // and the line about the list of original metadata (RC-08).
        assert!(shown.details.len() <= 2, "{:?}", shown.details);
        assert!(shown.details.iter().all(|line| {
            line.starts_with("Rights during collection. ")
                || line.starts_with("Original metadata (")
        }));
        assert!(shown.details.iter().any(|line| line.contains("files: 4 ·")));
        let (code, results, head, reply) = checked(&dir, &"0".repeat(64));
        assert_eq!(code, 4);
        assert_eq!(results, ["Does not match", "Not checked", "Not checked"]);
        assert_eq!(
            head,
            "Session consistency not confirmed · session not opened · rejected · code 4 · Read-only"
        );
        let refused = reply.result.unwrap();
        assert_eq!(refused.caption(), crate::control::CLOSED);
        // The sum of the index on disk is never offered for copying.
        let json = serde_json::to_string(&refused).unwrap();
        assert!(!json.contains(&anchor));
        let (code, results, head, _) = checked(&dir, "");
        assert_eq!(code, 2);
        assert_eq!(results, ["Not checked"; 3]);
        assert!(head.starts_with("No reference checksum · session not opened"));
        let (code, results, head, _) = checked(&temp.join("none"), &anchor);
        assert_eq!(code, 3);
        assert_eq!(results, ["Read failed", "Not checked", "Not checked"]);
        assert!(head.starts_with("Session read error · session not opened"));
        assert_eq!(control(&["control".into(), text(&dir)]).code, 64);
        assert_eq!(control(&args(&[])[..3]).code, 64);
        assert_eq!(station(&["station".into()]).code, 0);
        assert_eq!(station(&["station".into(), "x".into()]).code, 64);

        // Misleading input opens nothing.
        let mut wrong = args(&[]);
        wrong[2] = "0".repeat(64);
        let reply = view(&wrong);
        assert_eq!((reply.code, reply.result.is_none()), (4, true));
        assert!(view_headline(&reply).contains("table not opened"));
        wrong[2] = String::new();
        assert_eq!(view(&wrong).code, 2);
        let mut unknown = args(&[]);
        unknown[3] = "unlisted".into();
        assert_eq!(view(&unknown).code, 4);
        assert_eq!(view(&args(&["a.tsv", "b.tsv"])).code, 64);
        unknown[3] = "libraries".into();
        let reply = view(&unknown);
        assert_eq!(reply.code, 4);
        assert_eq!(
            reply.error.as_deref(),
            Some("This category has no table view yet")
        );
        // UI-19. A session without process lists says so and shows no row.
        unknown[3] = "processes".into();
        let none = view(&unknown).result.unwrap();
        assert_eq!(none.columns, crate::view::PROCESS_COLUMNS);
        assert_eq!(
            none.status(),
            "Visible: 0 of 0 · Hidden: 0 · Sources: 0 · The session contains no process lists"
        );
        // Each view refuses the filter of the other one.
        let mut crossed = unknown.clone();
        crossed.extend(["--filter".into(), "6,tcp,443,*".into()]);
        assert_eq!(
            view(&crossed).error.as_deref(),
            Some("The processes view accepts only a pid=, name=, or prefix= filter")
        );
        crossed[5] = "compare=*".into();
        assert_eq!(view(&crossed).code, 4);
        crossed[3] = "connections".into();
        crossed[5] = "pid=4".into();
        assert_eq!(
            view(&crossed).error.as_deref(),
            Some("The connections view accepts only an IP filter")
        );
        assert!(VIEW_USAGE.contains("connections") && VIEW_USAGE.contains("processes"));

        // UI-18. The categories of the same session. Every item is placed once.
        let cat = |dir: &Path, anchor: &str| catalog(&["view".into(), text(dir), anchor.into()]);
        let reply = cat(&dir, &anchor);
        assert_eq!((reply.status, reply.code), ("batch_limited", 6));
        assert_eq!(
            catalog_headline(&reply),
            "Checksums match · limited content check · batch_limited · code 6 · Read-only"
        );
        let c = reply.result.unwrap();
        assert_eq!((c.schema, c.items), ("difiro.view-catalog/1", 4));
        assert_eq!(c.session, table.session);
        assert_eq!(c.caption(), table.caption());
        let lines: Vec<Vec<String>> = c.categories.iter().map(|c| c.cells()).collect();
        assert_eq!(
            lines,
            [
                ["Connections", "4", "Table"],
                ["Processes", "0", "None"],
                ["Libraries", "0", "None"],
                ["Services", "0", "None"],
                ["System", "0", "None"],
                ["Time", "0", "None"],
                ["Autostart", "0", "None"],
                ["Files from the plan", "0", "None"],
                ["Registry", "0", "Planned"],
            ]
        );
        assert_eq!(
            c.status(),
            "Session items: 4 · Categories with items: 1 of 9 · Table views: Connections, Processes"
        );
        assert_eq!(c.position("connections"), Some(0));
        assert_eq!(c.position("other"), None);
        let members = c.categories[0].members();
        assert_eq!(members.split("\r\n").count(), 4);
        assert!(members.starts_with("item-0001 · NET-1 · tcp4-mib-x64-sample-v1\r\n"));
        assert_eq!(
            c.categories[1].members(),
            "The session contains no items in category Processes."
        );
        assert_eq!(
            c.categories[1].status(),
            "Processes · Items in session: 0 · Not in session · Rows not shown"
        );
        // The console prints the same catalog that the window lists.
        let json = serde_json::to_value(&c).unwrap();
        assert_eq!(
            json["categories"][0]["items"][1]["profile"],
            "tcp6-mib-x64-sample-v1"
        );
        assert_eq!(json["categories"][8]["planned"], true);
        let reply = cat(&dir, &"0".repeat(64));
        assert_eq!((reply.code, reply.result.is_none()), (4, true));
        assert!(
            catalog_headline(&reply)
                .starts_with("Session consistency not confirmed · session not opened")
        );
        assert_eq!(cat(&dir, "").code, 2);
        assert_eq!(cat(&temp.join("none"), &anchor).code, 3);
        assert_eq!(catalog(&args(&[])).code, 64);
        assert_eq!(catalog(&args(&[])[..2]).code, 64);
        assert_eq!(
            catalog(&["control".into(), text(&dir), anchor.clone()]).code,
            64
        );

        // A session with items outside the network tables. Plan files are
        // named here, so their category says that no table exists yet.
        let mixed = temp.join("mieszana");
        fs::create_dir_all(&mixed).unwrap();
        let raw = "Zażółć gęślą jaźń\r\n".as_bytes();
        fs::write(mixed.join("notatka.txt"), raw).unwrap();
        fs::copy(base.join("tabela2.bin"), mixed.join("tabela2.bin")).unwrap();
        let mut both: serde_json::Value = serde_json::from_slice(&plan).unwrap();
        let mut second_plan = both["plans"][1].clone();
        let mut file_plan = second_plan.clone();
        file_plan["source_id"] = "PLIK-1".into();
        file_plan["source_name"] = "notatka.txt".into();
        file_plan["size"] = raw.len().into();
        // A byte copy has no reference sum in the plan.
        file_plan.as_object_mut().unwrap().remove("sha256");
        file_plan["profile"] = crate::modules::RAW.into();
        second_plan["source_id"] = "NET-2".into();
        both["plans"] = serde_json::json!([file_plan, second_plan]);
        let both = serde_json::to_vec(&both).unwrap();
        let mixed_plan = temp.join("plan-mieszany.json");
        fs::write(&mixed_plan, &both).unwrap();
        let out_mixed = temp.join("sesja-mieszana");
        let collected = session(&[
            "collect".into(),
            text(&mixed),
            text(&mixed_plan),
            text(&out_mixed),
            "--plan-sha256".into(),
            crate::hash(&both),
        ]);
        assert_eq!(collected.error, None);
        let mixed_anchor = collected.result.unwrap().manifest_sha256;
        let c = cat(&out_mixed, &mixed_anchor).result.unwrap();
        assert_eq!(c.items, 2);
        assert_eq!(c.categories[0].cells(), ["Connections", "1", "Table"]);
        assert_eq!(
            c.categories[7].cells(),
            ["Files from the plan", "1", "No table"]
        );
        assert_eq!(
            c.categories[7].members(),
            "item-0001 · PLIK-1 · file-bytes-v1"
        );
        assert_eq!(
            c.categories[7].status(),
            "Files from the plan · Items in session: 1 · In session · view in preparation · Rows not shown"
        );
        let placed: usize = c.categories.iter().map(|c| c.items.len()).sum();
        assert_eq!(placed, c.items);
        let mut opened = vec![
            "view".to_owned(),
            text(&out_mixed),
            mixed_anchor.clone(),
            "connections".into(),
        ];
        let mixed_table = view(&opened).result.unwrap();
        assert_eq!(
            mixed_table.status(),
            "Visible: 2 of 2 · Hidden: 0 · Sources: 1"
        );
        opened[3] = "files".into();
        assert_eq!(view(&opened).code, 4);

        // A table that could not be collected is named. The other tables stay visible.
        fs::write(base.join("tabela3.bin"), [1, 0, 0, 0]).unwrap();
        let second = temp.join("sesja-2");
        let collected = session(&[
            "collect".into(),
            text(&base),
            text(&file),
            text(&second),
            "--plan-sha256".into(),
            crate::hash(&plan),
        ]);
        assert_eq!(collected.code, 5);
        let partial = vec![
            "view".to_owned(),
            text(&second),
            collected.result.unwrap().manifest_sha256,
            "connections".into(),
        ];
        let reply = view(&partial);
        assert_eq!(reply.code, 5);
        assert!(view_headline(&reply).starts_with("Checksums match · session incomplete"));
        let damaged = reply.result.unwrap();
        assert_eq!(damaged.unread, ["item-0003"]);
        let (code, results, head, reply) = checked(&second, &partial[2]);
        assert_eq!(code, 5);
        assert_eq!(results, ["Matches", "Matches", "Incomplete"]);
        assert!(head.starts_with("Checksums match · session incomplete"));
        let incomplete = reply.result.unwrap();
        assert!(
            incomplete.checks[2]
                .finding
                .starts_with("Not collected: 1 of 4 items.")
        );
        assert!(
            incomplete
                .details
                .iter()
                .any(|line| line.starts_with("item-0003: \""))
        );
        assert_eq!(
            damaged.status(),
            "Visible: 6 of 6 · Hidden: 0 · Sources: 3 · Read failed: item-0003"
        );

        // Preserved bytes changed after collection: nothing is shown at all.
        let payload = dir.join("item-0003/source.bin");
        let mut raw = fs::read(&payload).unwrap();
        raw[8] ^= 1;
        fs::write(&payload, raw).unwrap();
        let reply = view(&args(&[]));
        assert_eq!((reply.code, reply.result.is_none()), (4, true));
        assert!(view_headline(&reply).starts_with("Session consistency not confirmed"));
        let reply = cat(&dir, &anchor);
        assert_eq!((reply.code, reply.result.is_none()), (4, true));
        let (code, results, _, reply) = checked(&dir, &anchor);
        assert_eq!(code, 4);
        assert_eq!(results, ["Matches", "Does not match", "Not checked"]);
        let changed = reply.result.unwrap();
        assert_eq!(changed.details, [changed.checks[1].finding.clone()]);
        fs::remove_dir_all(&temp).unwrap();
    }

    // UI-19. The process view of a checked session: every record with its
    // byte position, the parent status of the whole list and the filter.
    #[test]
    fn processes_view_follows_the_checked_session() {
        use std::fs;
        let temp = std::env::temp_dir().join(format!(
            "difiro-procesy-{}-{}",
            std::process::id(),
            crate::now().unwrap()
        ));
        let base = temp.join("inputs");
        fs::create_dir_all(&base).unwrap();
        let (plan, files) = crate::view::lab_processes();
        for (i, (_, raw)) in files.iter().enumerate() {
            fs::write(base.join(format!("procesy{}.bin", i + 1)), raw).unwrap();
        }
        let file = temp.join("plan.json");
        fs::write(&file, &plan).unwrap();
        let dir = temp.join("session");
        let text = |p: &Path| p.to_str().unwrap().to_owned();
        let collected = session(&[
            "collect".into(),
            text(&base),
            text(&file),
            text(&dir),
            "--plan-sha256".into(),
            crate::hash(&plan),
        ]);
        assert_eq!(collected.error, None);
        let anchor = collected.result.unwrap().manifest_sha256;
        let args = |extra: &[&str]| {
            let mut a = vec![
                "view".to_owned(),
                text(&dir),
                anchor.clone(),
                "processes".into(),
            ];
            a.extend(extra.iter().map(|s| (*s).to_owned()));
            a
        };
        let reply = view(&args(&[]));
        assert_eq!((reply.status, reply.code), ("batch_limited", 6));
        let table = reply.result.unwrap();
        let cells: Vec<String> = table.rows.iter().map(|r| r.cells.join(" | ")).collect();
        for line in &cells {
            println!("PROC {line}");
        }
        let none = crate::view::ABSENT;
        assert_eq!(table.columns, crate::view::PROCESS_COLUMNS);
        assert_eq!(cells.len(), 7);
        assert_eq!(
            cells[0],
            format!("System | 4 | 0 | Zero, no reference | {none} | {none}")
        );
        assert!(cells[2].starts_with("Łódź-ćma.exe | 4321 | 88 | "));
        assert_eq!(
            cells[3],
            format!("Lab.exe | 500 | 77 | PID not on the list | {none} | {none}")
        );
        assert!(cells[4].starts_with("Init.exe | 600 | 0 | Zero, no reference | 2026-12-17"));
        assert!(cells[5].starts_with("Żuraw.exe | 700 | 600 | "));
        assert!(cells[5].ends_with(" | Earlier"), "{}", cells[5]);
        assert!(cells[6].contains(" | No time | "), "{}", cells[6]);
        let offsets: Vec<_> = table.rows.iter().map(|r| (r.source, r.offset)).collect();
        assert_eq!(
            offsets,
            [
                (0, 12),
                (0, 148),
                (0, 284),
                (0, 420),
                (1, 12),
                (1, 160),
                (1, 308)
            ]
        );
        assert_eq!(table.status(), "Visible: 7 of 7 · Hidden: 0 · Sources: 2");
        let origin = table.origin(2).unwrap();
        assert!(origin.starts_with("item-0001 · PROC-1 · process-list-sample-v1 · source.bin"));
        assert!(origin.contains("Record position: byte 284"));
        assert!(origin.contains(&crate::hash(&files[0].1)));
        // The filter hides rows, the parent status still comes from the whole list.
        let reply = view(&args(&["--filter", "prefix=Ż"]));
        let filtered = reply.result.unwrap();
        assert_eq!(filtered.rows.len(), 1);
        assert_eq!(filtered.rows[0].cells, table.rows[5].cells);
        assert_eq!(filtered.rows[0].offset, 160);
        assert_eq!(
            filtered.status(),
            "Visible: 1 of 7 · Hidden: 6 · Sources: 2"
        );
        let wrong = view(&args(&["--filter", "pid=x"]));
        assert_eq!((wrong.code, wrong.result.is_none()), (4, true));
        // The export holds the same cells with their source, UTF-8 with a BOM.
        let out = temp.join("sesja-procesy.tsv");
        let saved = view(&args(&[out.to_str().unwrap()]));
        let written = fs::read(&out).unwrap();
        assert_eq!(saved.report_sha256, Some(crate::hash(&written)));
        let tsv = String::from_utf8(written).unwrap();
        assert!(tsv.starts_with("\u{feff}Process\tPID\tPPID\t"));
        assert!(tsv.contains("Łódź-ćma.exe\t4321\t88\t"));
        assert_eq!(tsv.matches("\r\n").count(), 8);
        // The catalog lists the process category with its table.
        let c = catalog(&args(&[])[..3]).result.unwrap();
        assert_eq!(c.categories[1].cells(), ["Processes", "2", "Table"]);
        assert_eq!(c.categories[0].cells(), ["Connections", "0", "None"]);
        fs::remove_dir_all(&temp).unwrap();
    }

    #[test]
    fn pf_open_statuses_and_text() {
        use crate::prefetch::container::tests::{mam, scca};
        let dir = std::env::temp_dir().join(format!("difiro-pf-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = |name: &str, bytes: Option<Vec<u8>>| {
            let path = dir.join(name);
            if let Some(b) = bytes {
                std::fs::write(&path, b).unwrap();
            }
            pf_open(&["pf-open".into(), path.to_string_lossy().into_owned()])
        };
        let plain = run(
            "NOTEPAD.EXE-0A1B2C3D.pf",
            Some(scca(30, "NOTEPAD.EXE", 0x0a1b_2c3d, 2000)),
        );
        let packed = run(
            "CMD.EXE-11111111.pf",
            Some(mam(&scca(31, "CMD.EXE", 0x1111_1111, 90_000), Some(5))),
        );
        let mut odd = scca(30, "ŻÓŁW.EXE", 1, 500);
        odd[12..16].copy_from_slice(&1u32.to_le_bytes());
        let odd = run("żółw.pf", Some(odd));
        let foreign = run("fake.pf", Some(vec![0x41; 500]));
        let mut over = mam(&scca(30, "A.EXE", 1, 300), None);
        over[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        let over = run("over.pf", Some(over));
        let missing = run("brak.pf", None);
        std::fs::remove_dir_all(&dir).unwrap();
        let got: Vec<_> = [&plain, &packed, &odd, &foreign, &over, &missing]
            .iter()
            .map(|r| (r.status, r.code))
            .collect();
        assert_eq!(
            got,
            [
                ("ok", 0),
                ("ok", 0),
                ("anomalies", 6),
                ("rejected", 4),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        assert!(foreign.error.as_deref().unwrap().contains("[no_signature]"));
        assert!(over.error.as_deref().unwrap().contains("[size_over_limit]"));
        let text = pf_open_text(&packed);
        assert!(text.contains("MAM compressed container"), "{text}");
        assert!(text.contains("blocks 2"), "{text}");
        assert!(text.contains("0x00000005 (not checked)"), "{text}");
        assert!(text.contains("Version: 31 (Windows 11)"), "{text}");
        assert!(text.contains("Program: CMD.EXE\r\n"), "{text}");
        assert!(text.lines().all(|l| !l.ends_with('\r')) && text.contains("\r\n"));
        let text = pf_open_text(&odd);
        assert!(text.contains("Program: ŻÓŁW.EXE"), "{text}");
        assert!(text.contains("[size_mismatch]"), "{text}");
        assert!(pf_open_text(&foreign).contains("No Prefetch file description."));
        assert_eq!(pf_open(&["pf-open".into()]).code, 64);
    }

    #[test]
    fn pf_info_statuses_and_text() {
        use crate::prefetch::container::tests::mam;
        use crate::prefetch::info::tests::file;
        let dir = std::env::temp_dir().join(format!("difiro-pf-info-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = |name: &str, bytes: Option<Vec<u8>>| {
            let path = dir.join(name);
            if let Some(b) = bytes {
                std::fs::write(&path, b).unwrap();
            }
            pf_info(&["pf-info".into(), path.to_string_lossy().into_owned()])
        };
        let v1 = run("A-1.pf", Some(file("v30_v1", "A.EXE", 3)));
        let v2 = run("A-2.pf", Some(mam(&file("v30_v2", "A.EXE", 3), None)));
        let v31 = run("A-3.pf", Some(file("v31", "A.EXE", 3)));
        let mut odd = file("v30_v1", "A.EXE", 3);
        odd[84..88].copy_from_slice(&300u32.to_le_bytes());
        let odd = run("odd.pf", Some(odd));
        let old = run("OLD.pf", Some(mam(&file("v17", "OLD.EXE", 2), None)));
        let foreign = run("fake.pf", Some(vec![0x41; 500]));
        let missing = run("brak.pf", None);
        std::fs::remove_dir_all(&dir).unwrap();
        let got: Vec<_> = [&v1, &v2, &v31, &old, &odd, &foreign, &missing]
            .iter()
            .map(|r| (r.status, r.code))
            .collect();
        assert_eq!(
            got,
            [
                ("ok", 0),
                ("ok", 0),
                ("ok", 0),
                ("anomalies", 6),
                ("anomalies", 6),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        let t = pf_info_text(&v1);
        assert!(t.contains("Reference: v30_v1"), "{t}");
        assert!(t.contains("Run count: 3\r\n"), "{t}");
        assert!(!t.contains("Other variant"), "{t}");
        assert!(
            t.contains("Run times: 3 of 3 runs have a recorded time (8 slots)\r\n"),
            "{t}"
        );
        assert!(t.contains("  1. 2026-12-18T07:00:00"), "{t}");
        assert!(t.contains("  3. 2026-12-18T05:00:00"), "{t}");
        assert!(!t.contains("  4. "), "{t}");
        assert!(
            t.contains(
                "References: 3 of 3 files (0 with errors), 1 of 1 volumes, 2 folders (0 with errors)\r\n"
            ),
            "{t}"
        );
        assert!(t.contains("  file 1: \\V\\A0\r\n"), "{t}");
        assert!(t.contains("  file 3: \\V\\A2\r\n"), "{t}");
        assert!(
            t.contains("  volume 1: \\V\r\n    folder 1: \\V\\D0\r\n    folder 2: \\V\\D1\r\n"),
            "{t}"
        );
        assert!(
            t.contains(
                "Volumes: 1 volumes, 3 of 3 files assigned (0 without a volume, 0 ambiguous)\r\n"
            ),
            "{t}"
        );
        assert!(
            t.contains(", name: not_applicable, NTFS references: 3 (read), files: 3\r\n"),
            "{t}"
        );
        assert!(t.contains("- run_count: 208+4 = 3\r\n"), "{t}");
        assert!(t.contains("hash_string_offset: added"), "{t}");
        let t = pf_info_text(&v2);
        assert!(t.contains("- run_count: 200+4 = 3\r\n"), "{t}");
        assert!(t.contains("- run_count: moved (124+4 → 116+4)"), "{t}");
        let t = pf_info_text(&v31);
        assert!(t.contains("Differences from v30_v2: none known"), "{t}");
        assert!(t.contains("to be confirmed"), "{t}");
        assert!(t.contains("after_count_1 (unknown): 204+4 = 1"), "{t}");
        assert!(
            t.contains("Compatibility: compared with Windows 11 files from the lab (Windows 11 (24H2 and later))"),
            "{t}"
        );
        assert!(t.contains("- [pattern_from_30_v2] "), "{t}");
        let t = pf_info_text(&v1);
        assert!(t.contains("Compatibility: synthetic samples only"), "{t}");
        let t = pf_info_text(&old);
        assert!(
            t.contains("Compatibility: synthetic samples only (Windows XP, Windows Server 2003)"),
            "{t}"
        );
        assert!(t.contains("- [single_last_run] "), "{t}");
        assert!(t.contains("- [compressed_old_version] "), "{t}");
        assert!(t.contains("Run count: 2\r\n"), "{t}");
        assert!(
            t.contains(
                "Run times: 1 of 2 runs have a recorded time (1 slots), 1 without a time\r\n"
            ),
            "{t}"
        );
        let t = pf_info_text(&odd);
        assert!(t.contains("Run count: none: no reference selected"), "{t}");
        assert!(
            t.contains("Run times: none: file information not read"),
            "{t}"
        );
        assert!(
            t.contains("References: none: file information not read"),
            "{t}"
        );
        assert!(
            t.contains("Volumes: none: file information not read, volumes were not linked"),
            "{t}"
        );
        assert!(t.contains("Compatibility: unsupported"), "{t}");
        assert!(t.contains("not selected"), "{t}");
        assert!(t.contains("[layout_unknown]"), "{t}");
        assert!(pf_info_text(&foreign).contains("[no_signature]"));
        let all = pf_info(&["pf-info".into(), "--layouts".into()]);
        assert_eq!(all.code, 0);
        let t = pf_info_text(&all);
        assert!(t.contains("v30_v2: version 30 variant 2, 212 B, metrics table from 296"));
        assert!(t.contains("v17: version 17, 68 B"));
        assert!(t.lines().all(|l| !l.ends_with('\r')) && t.contains("\r\n"));
        let all = pf_info(&["pf-info".into(), "--compat".into()]);
        assert_eq!((all.status, all.code), ("ok", 0));
        let t = pf_info_text(&all);
        assert!(
            t.contains(
                "v23: version 23, Windows Vista, Windows 7\r\nResult: synthetic samples only"
            ),
            "{t}"
        );
        assert!(t.contains("v31: version 31"), "{t}");
        assert!(t.contains("Windows compresses: no"), "{t}");
        assert_eq!(t.matches("Limitations:").count(), 6, "{t}");
        assert!(t.lines().all(|l| !l.ends_with('\r')) && t.contains("\r\n"));
        assert_eq!(pf_info(&["pf-info".into()]).code, 64);
        assert_eq!(pf_info(&["pf-info".into(), "--kompat".into()]).code, 3);
        assert_eq!(pf_info(&["pf-open".into(), "x".into()]).code, 64);
    }

    #[test]
    fn hive_header_statuses_and_text() {
        use crate::hive::header::tests::{hive, seal};
        let dir = std::env::temp_dir().join(format!("difiro-hive-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = |name: &str, bytes: Option<Vec<u8>>| {
            let path = dir.join(name);
            if let Some(b) = bytes {
                std::fs::write(&path, b).unwrap();
            }
            hive_header(&["hive-header".into(), path.to_string_lossy().into_owned()])
        };
        let clean = run("SOFTWARE", Some(hive(4096)));
        let mut dirty = hive(4096);
        dirty[8..12].copy_from_slice(&6u32.to_le_bytes());
        seal(&mut dirty);
        let dirty = run("SYSTEM", Some(dirty));
        let mut odd = hive(4096);
        odd[28..32].copy_from_slice(&1u32.to_le_bytes());
        seal(&mut odd);
        let odd = run("SYSTEM.LOG1", Some(odd));
        let foreign = run("x.bin", Some(vec![0; 8192]));
        let missing = run("none", None);
        std::fs::remove_dir_all(&dir).unwrap();
        let got: Vec<_> = [&clean, &dirty, &odd, &foreign, &missing]
            .iter()
            .map(|r| (r.status, r.code))
            .collect();
        assert_eq!(
            got,
            [
                ("clean", 0),
                ("needs_logs", 6),
                ("anomalies", 6),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        let text = hive_header_text(&dirty);
        assert!(text.contains("Sequences: 7 / 6"), "{text}");
        assert!(text.contains("[sequence_mismatch]"), "{text}");
        assert!(text.contains("check the LOG1 and LOG2 logs"), "{text}");
        assert!(hive_header_text(&clean).contains("Notes: none"));
        assert!(hive_header_text(&foreign).contains("regf signature"));
        for a in [
            vec![],
            vec!["hive-header".to_string()],
            vec!["hive".into(), "a".into()],
        ] {
            assert_eq!(hive_header(&a).code, 64);
        }
    }

    #[test]
    fn hive_cells_statuses_and_text() {
        use crate::hive::cells::tests::{put, sample};
        let dir = std::env::temp_dir().join(format!("difiro-cells-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = |name: &str, bytes: Option<Vec<u8>>, extra: &[&str]| {
            let path = dir.join(name);
            if let Some(b) = bytes {
                std::fs::write(&path, b).unwrap();
            }
            let mut a = vec!["hive-cells".into(), path.to_string_lossy().into_owned()];
            a.extend(extra.iter().map(|s| s.to_string()));
            hive_cells(&a)
        };
        let whole = run("NTUSER.DAT", Some(sample(2)), &[]);
        let listed = run("NTUSER.DAT", None, &["--cells"]);
        let mut broken = sample(2);
        put(&mut broken, 4096 + 48, 0, b"");
        let broken = run("gałąź.dat", Some(broken), &[]);
        let foreign = run("x.bin", Some(vec![0; 8192]), &[]);
        let missing = run("none", None, &[]);
        std::fs::remove_dir_all(&dir).unwrap();
        let got: Vec<_> = [&whole, &listed, &broken, &foreign, &missing]
            .iter()
            .map(|r| (r.status, r.code))
            .collect();
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("complete", 0),
                ("stopped", 6),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        assert!(whole.result.as_ref().unwrap().cell_list.is_none());
        let l = listed.result.as_ref().unwrap();
        assert_eq!(l.cell_list.as_ref().unwrap().len(), 5);
        assert_eq!(l.bin_list.as_ref().unwrap().len(), 2);
        let text = hive_cells_text(&broken);
        assert!(text.contains("[cell_zero_size]"), "{text}");
        assert!(text.contains("walk stopped"), "{text}");
        assert!(
            text.contains("Allocated cell signatures: lf 1, nk 1, vk 1"),
            "{text}"
        );
        assert!(hive_cells_text(&whole).contains("Notes: none"));
        assert!(hive_cells_text(&foreign).contains("regf signature"));
        for a in [
            vec![],
            vec!["hive-cells".to_string()],
            vec!["hive-cells".into(), "a".into(), "--all".into()],
        ] {
            assert_eq!(hive_cells(&a).code, 64);
        }
    }

    #[test]
    fn hive_keys_statuses_and_text() {
        use crate::hive::header::{BASE, tests::seal};
        use crate::hive::keys::tests::tree;
        let dir = std::env::temp_dir().join(format!("difiro-keys-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = |name: &str, bytes: Option<Vec<u8>>, extra: &[&str]| {
            let path = dir.join(name);
            if let Some(b) = bytes {
                std::fs::write(&path, b).unwrap();
            }
            let mut a = vec!["hive-keys".into(), path.to_string_lossy().into_owned()];
            a.extend(extra.iter().map(|s| s.to_string()));
            hive_keys(&a)
        };
        let (b, [root, ..]) = tree();
        let whole = run("NTUSER.DAT", Some(b.clone()), &[]);
        let listed = run("NTUSER.DAT", None, &["--keys"]);
        let mut broken = b;
        let at = BASE + root as usize + 4 + 20;
        broken[at..at + 4].copy_from_slice(&7u32.to_le_bytes());
        seal(&mut broken);
        let broken = run("gałąź.dat", Some(broken), &[]);
        let foreign = run("x.bin", Some(vec![0; 8192]), &[]);
        let missing = run("none", None, &[]);
        std::fs::remove_dir_all(&dir).unwrap();
        let got: Vec<_> = [&whole, &listed, &broken, &foreign, &missing]
            .iter()
            .map(|r| (r.status, r.code))
            .collect();
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("complete", 0),
                ("incomplete", 6),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        assert!(whole.result.as_ref().unwrap().key_list.is_none());
        assert_eq!(
            listed
                .result
                .as_ref()
                .unwrap()
                .key_list
                .as_ref()
                .unwrap()
                .len(),
            6
        );
        let text = hive_keys_text(&broken);
        assert!(text.contains("[count_mismatch]"), "{text}");
        assert!(text.contains("tree incomplete"), "{text}");
        assert!(text.contains("Lists: lf 1, lh 2, li 1, ri 1\r\n"), "{text}");
        assert!(text.contains("Keys in tree: 6\r\n"), "{text}");
        assert!(text.contains("Root name: k0\r\n"), "{text}");
        assert!(text.contains("Compressed names (Latin-1): 6\r\n"), "{text}");
        assert!(
            text.contains("Names kept raw with an error: 0\r\n"),
            "{text}"
        );
        assert!(!text.contains("Key names not yet"), "{text}");
        assert!(hive_keys_text(&whole).contains("Notes: none"));
        assert!(hive_keys_text(&foreign).contains("regf signature"));
        for a in [
            vec![],
            vec!["hive-keys".to_string()],
            vec!["hive-keys".into(), "a".into(), "--cells".into()],
        ] {
            assert_eq!(hive_keys(&a).code, 64);
        }
    }

    #[test]
    fn hive_values_statuses_and_text() {
        use crate::hive::header::{BASE, tests::seal};
        use crate::hive::values::tests::sample;
        let dir = std::env::temp_dir().join(format!("difiro-values-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = |name: &str, bytes: Option<Vec<u8>>, extra: &[&str]| {
            let path = dir.join(name);
            if let Some(b) = bytes {
                std::fs::write(&path, b).unwrap();
            }
            let mut a = vec!["hive-values".into(), path.to_string_lossy().into_owned()];
            a.extend(extra.iter().map(|s| s.to_string()));
            hive_values(&a)
        };
        let b = sample();
        let whole = run("NTUSER.DAT", Some(b.clone()), &[]);
        let listed = run("NTUSER.DAT", None, &["--values"]);
        // The values count of the root (offset 32) larger than its list.
        let mut broken = b;
        let at = BASE + 32 + 4 + 36;
        broken[at..at + 4].copy_from_slice(&50u32.to_le_bytes());
        seal(&mut broken);
        let broken = run("gałąź.dat", Some(broken), &[]);
        let foreign = run("x.bin", Some(vec![0; 8192]), &[]);
        let missing = run("none", None, &[]);
        std::fs::remove_dir_all(&dir).unwrap();
        let got: Vec<_> = [&whole, &listed, &broken, &foreign, &missing]
            .iter()
            .map(|r| (r.status, r.code))
            .collect();
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("complete", 0),
                ("incomplete", 6),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        assert!(whole.result.as_ref().unwrap().value_list.is_none());
        let list = listed.result.as_ref().unwrap().value_list.as_ref().unwrap();
        assert_eq!(list.len(), 10);
        let text = hive_values_text(&whole);
        assert!(text.contains("Values: 10\r\n"), "{text}");
        assert!(text.contains("Default values (unnamed): 1\r\n"), "{text}");
        assert!(text.contains("REG_SZ 2"), "{text}");
        assert!(text.contains("[data_size]"), "{text}");
        assert!(text.contains("all values read in full"), "{text}");
        let text = hive_values_text(&broken);
        assert!(text.contains("[value_list_count]"), "{text}");
        assert!(text.contains("read incomplete"), "{text}");
        assert!(hive_values_text(&foreign).contains("regf signature"));
        for a in [
            vec![],
            vec!["hive-values".to_string()],
            vec!["hive-values".into(), "a".into(), "--keys".into()],
        ] {
            assert_eq!(hive_values(&a).code, 64);
        }
    }

    #[test]
    fn hive_search_statuses_and_text() {
        let dir = std::env::temp_dir().join(format!("difiro-search-cli-{}", std::process::id()));
        let (pa, pb) = crate::hive::search::tests::two(&dir);
        let bad = dir.join("x.bin");
        std::fs::write(&bad, vec![0u8; 8192]).unwrap();
        let s = |p: &std::path::Path| p.to_string_lossy().into_owned();
        let run = |v: &[&str]| {
            let a: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            hive_search(&a)
        };
        let (a, b, x, m) = (s(&pa), s(&pb), s(&bad), s(&dir.join("none")));
        let both = run(&["hive-search", "--value", "DW", &a, &b]);
        let keys = run(&["hive-search", "--key", "--path", "k*", "*", &a, &b]);
        let part = run(&["hive-search", "dw", &a, &x]);
        let foreign = run(&["hive-search", "dw", &x]);
        let missing = run(&["hive-search", "dw", &m, &m.replace("none", "brak2")]);
        let twice = run(&["hive-search", "dw", &a, &a]);
        std::fs::remove_dir_all(&dir).unwrap();
        let got: Vec<_> = [&both, &keys, &part, &foreign, &missing, &twice]
            .iter()
            .map(|r| (r.status, r.code))
            .collect();
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("complete", 0),
                ("incomplete", 6),
                ("rejected", 4),
                ("io_error", 3),
                ("rejected", 4)
            ]
        );
        let r = both.result.as_ref().unwrap();
        assert_eq!(r.groups[0].sources, [0, 1]);
        assert_eq!(keys.result.as_ref().unwrap().key_hits, 2);
        let text = hive_search_text(&both);
        assert!(
            text.contains("Paths in more than one source: 1\r\n"),
            "{text}"
        );
        assert!(text.contains("- value  : Dw | [0] [1]\r\n"), "{text}");
        assert!(text.contains("- [1] value  : Dw, REG_DWORD = 7"), "{text}");
        assert!(text.contains("all copies searched"), "{text}");
        let text = hive_search_text(&part);
        assert!(text.contains("[source_unread]"), "{text}");
        assert!(hive_search_text(&twice).contains("twice"));
        for v in [
            vec![],
            vec!["hive-search"],
            vec!["hive-search", "x"],
            vec!["hive-search", "--key", "--value", "x", "a"],
            vec!["hive-search", "--path"],
            vec!["hive-search", "--records", "x", "a"],
        ] {
            assert_eq!(run(&v).code, 64, "{v:?}");
        }
    }

    #[test]
    fn hive_services_statuses_and_text() {
        use crate::hive::services::tests::{hive, svc};
        let dir = std::env::temp_dir().join(format!("difiro-svc-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let h = dir.join("SYSTEM");
        std::fs::write(&h, hive(Some(1), &[svc("LabOnlyReg", 2)])).unwrap();
        let f = dir.join("services.bin");
        let mut s = crate::run_list::scm_plain("LabBoth", 2);
        (s.state, s.pid) = (4, 9);
        std::fs::write(&f, crate::run_list::scm_frame([0, 0], &[s])).unwrap();
        let bad = dir.join("bad.bin");
        std::fs::write(&bad, b"DFRN0011").unwrap();
        let p = |x: &std::path::Path| x.to_string_lossy().into_owned();
        let run = |v: &[&str]| {
            let a: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            hive_services(&a)
        };
        let (hs, fs, bs, ms) = (p(&h), p(&f), p(&bad), p(&dir.join("none")));
        let full = run(&["hive-services", &hs, &fs]);
        let alone = run(&["hive-services", &hs]);
        let refused = run(&["hive-services", &hs, &bs]);
        let foreign = run(&["hive-services", &fs]);
        let missing = run(&["hive-services", &ms]);
        std::fs::remove_dir_all(&dir).unwrap();
        let got: Vec<_> = [&full, &alone, &refused, &foreign, &missing]
            .iter()
            .map(|r| (r.status, r.code))
            .collect();
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("complete", 0),
                ("rejected", 4),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        let text = hive_services_text(&full);
        assert!(text.contains("Only in registry copy: 1\r\n"), "{text}");
        assert!(
            text.contains("- LabOnlyReg | registry_only | not determined"),
            "{text}"
        );
        assert!(text.contains("- LabBoth | scm_only | running |"), "{text}");
        assert!(text.contains("Control set: ControlSet001\r\n"), "{text}");
        assert!(hive_services_text(&alone).contains("[scm_absent]"));
        assert!(hive_services_text(&refused).contains("DFRN0010 frame"));
        for v in [
            vec![],
            vec!["hive-services"],
            vec!["hive-services", "a", "b", "c"],
            vec!["hive-services", "--x"],
            vec!["hive-values", "a"],
        ] {
            assert_eq!(run(&v).code, 64, "{v:?}");
        }
    }

    #[test]
    fn hive_apps_statuses_and_text() {
        use crate::hive::apps::tests::{ntuser, software};
        let dir = std::env::temp_dir().join(format!("difiro-apps-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (s, u, bad) = (
            dir.join("SOFTWARE"),
            dir.join("NTUSER.DAT"),
            dir.join("x.bin"),
        );
        std::fs::write(&s, software()).unwrap();
        std::fs::write(&u, ntuser()).unwrap();
        std::fs::write(&bad, vec![0u8; 8192]).unwrap();
        let p = |x: &std::path::Path| x.to_string_lossy().into_owned();
        let run = |v: &[&str]| {
            let a: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            hive_apps(&a)
        };
        let (ss, us, bs, ms) = (p(&s), p(&u), p(&bad), p(&dir.join("none")));
        let full = run(&["hive-apps", &ss, &us]);
        let part = run(&["hive-apps", &ss, &bs]);
        let foreign = run(&["hive-apps", &bs]);
        let missing = run(&["hive-apps", &ms]);
        let twice = run(&["hive-apps", &ss, &ss]);
        std::fs::remove_dir_all(&dir).unwrap();
        let got: Vec<_> = [&full, &part, &foreign, &missing, &twice]
            .iter()
            .map(|r| (r.status, r.code))
            .collect();
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("incomplete", 6),
                ("rejected", 4),
                ("io_error", 3),
                ("rejected", 4)
            ]
        );
        let text = hive_apps_text(&full);
        assert!(text.contains("Computer, 64-bit view: 3\r\n"), "{text}");
        assert!(text.contains("Computer, 32-bit view: 2\r\n"), "{text}");
        assert!(text.contains("User: 1\r\n"), "{text}");
        assert!(
            text.contains("- 1 | user/shared | LabUser | Lab User App | 1.2.3 | DiFiro Lab | 2026-12-15 | visible"),
            "{text}"
        );
        assert!(text.contains("| hidden: parent_key"), "{text}");
        assert!(
            text.contains("| 2026-11-30 | visible | install_date_format"),
            "{text}"
        );
        assert!(hive_apps_text(&part).contains("[source_unread]"));
        assert!(hive_apps_text(&twice).contains("twice"));
        for v in [
            vec![],
            vec!["hive-apps"],
            vec!["hive-apps", "--x", "a"],
            vec!["hive-values", "a"],
        ] {
            assert_eq!(run(&v).code, 64, "{v:?}");
        }
    }

    #[test]
    fn lnk_info_statuses_and_text() {
        use crate::lnk::header::tests::header;
        let dir = std::env::temp_dir().join(format!("difiro-lnk-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut odd = header(0x80, &[0; 4]);
        odd[0x40..0x42].copy_from_slice(&0x0346u16.to_le_bytes());
        let mut pl =
            crate::lnk::strings::tests::ansi(b"Za\xbf\xf3\xb3\xe6 g\xea\x9cl\xb9 ja\x9f\xf1");
        pl.extend(crate::lnk::strings::tests::ansi(b"/c x"));
        pl.extend([0; 4]);
        let mut wide = crate::lnk::strings::tests::string("Opis próby", true);
        wide.extend(crate::lnk::strings::tests::string("%TEMP%\\a.exe", true));
        wide.extend([0; 4]);
        odd[0x1c..0x24].copy_from_slice(&u64::MAX.to_le_bytes());
        let files = [
            ("ok.lnk", header(0x80, &[0; 4])),
            ("cut.lnk", header(0x83, &[])),
            ("odd.lnk", odd),
            ("x.bin", vec![0u8; 100]),
            ("ms.lnk", crate::lnk::idlist::tests::sample()),
            ("pl.lnk", header(0x24, &pl)),
            ("wide.lnk", header(0xC4, &wide)),
            (
                "unc.lnk",
                header(
                    0x82,
                    &crate::lnk::netlink::tests::link_info(
                        &crate::lnk::netlink::tests::net(
                            "\\\\SERWER-LAB\\Dział",
                            Some("Z:"),
                            true,
                            Some(0x0002_0000),
                        ),
                        "raport.txt",
                    )
                    .into_iter()
                    .chain([0; 4])
                    .collect::<Vec<u8>>(),
                ),
            ),
        ];
        for (n, b) in &files {
            std::fs::write(dir.join(n), b).unwrap();
        }
        let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
        let run = |v: &[&str]| {
            let a: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            lnk_info(&a)
        };
        let got: Vec<_> = ["ok.lnk", "cut.lnk", "x.bin", "none"]
            .iter()
            .map(|f| {
                let r = run(&["lnk-info", &p(f)]);
                (r.status, r.code)
            })
            .collect();
        let odd = run(&["lnk-info", &p("odd.lnk")]);
        let bad = run(&["lnk-info", &p("x.bin")]);
        let ms = run(&["lnk-info", &p("ms.lnk")]);
        let unc = run(&["lnk-info", &p("unc.lnk")]);
        let pl_raw = run(&["lnk-info", &p("pl.lnk")]);
        let pl_1250 = run(&["lnk-info", &p("pl.lnk"), "--code-page", "1250"]);
        let wide = run(&["lnk-info", &p("wide.lnk"), "--code-page", "1252"]);
        let pl_866 = run(&["lnk-info", &p("pl.lnk"), "--code-page", "866"]);
        let heads: Vec<_> = [
            lnk_info_args("", "1250"),
            lnk_info_args(&format!(" {} ", p("ok.lnk")), ""),
            lnk_info_args(&p("cut.lnk"), " "),
            lnk_info_args(&p("x.bin"), ""),
            lnk_info_args(&p("none"), ""),
            lnk_info_args(&p("pl.lnk"), " 866 "),
        ]
        .iter()
        .map(|a| lnk_info_headline(&lnk_info(a)))
        .collect();
        assert_eq!(
            lnk_info_args(" a.lnk ", " 1250 "),
            ["lnk-info", "a.lnk", "--code-page", "1250"]
        );
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!((pl_866.status, pl_866.code), ("usage", 64));
        assert_eq!(
            heads,
            [
                "Provide an .lnk file; code page 1250, 1252, or an empty field · usage · code 64",
                "Shortcut read, structures declared in the flags are in the file · complete · code 0",
                "Partial result, see notes · incomplete · code 6",
                "Refused: this is not a Shell Link shortcut or the header is truncated · rejected · code 4",
                "Copy read error · io_error · code 3",
                "Provide an .lnk file; code page 1250, 1252, or an empty field · usage · code 64",
            ]
        );
        for r in [&pl_raw, &pl_1250, &wide] {
            assert_eq!((r.status, r.code), ("complete", 0));
        }
        let t = lnk_info_text(&pl_raw);
        for want in [
            "StringData (at 0x4C, after the header (76 B); ANSI, code page of the recording system):\r\n",
            "- NAME_STRING (HasName) at 0x4C, 17 characters: bytes 5A61BFF3B3E62067EA9C6CB9206A619FF1 (ansi)\r\n",
            "- COMMAND_LINE_ARGUMENTS (HasArguments) at 0x5F, 4 characters: \"/c x\"",
            "- next structure at: 0x65\r\n",
            "ANSI string code page: not specified;",
            "nothing was run or opened",
        ] {
            assert!(t.contains(want), "{want}\n{t}");
        }
        let t = lnk_info_text(&pl_1250);
        for want in [
            "17 characters: \"Zażółć gęślą jaźń\" (ansi in code page 1250 specified by the examiner; bytes 5A61BFF3B3E62067EA9C6CB9206A619FF1)\r\n",
            "ANSI string code page: Windows-1250 (Central European, including Polish) (chosen by the examiner (--codepage), not determined from the file;",
            "strings read: 1, with a byte that has no character in this code page: 0.",
        ] {
            assert!(t.contains(want), "{want}\n{t}");
        }
        let t = lnk_info_text(&wide);
        for want in [
            "StringData (at 0x4C, after the header (76 B); UTF-16LE, IsUnicode):\r\n",
            "- NAME_STRING (HasName) at 0x4C, 10 characters: \"Opis próby\" (utf16)\r\n",
            "- ICON_LOCATION (HasIconLocation) at 0x62, 12 characters: \"%TEMP%\\a.exe\" (utf16)\r\n",
            "all declared strings read",
        ] {
            assert!(t.contains(want), "{want}\n{t}");
        }
        assert_eq!((unc.status, unc.code), ("complete", 0));
        let t = lnk_info_text(&unc);
        for want in [
            "- network path from LinkInfo: \\\\SERWER-LAB\\Dział\\raport.txt (NetNameUnicode + CommonPathSuffix)\r\n",
            "- flags: 0x00000002 CommonNetworkRelativeLinkAndPathSuffix\r\n",
            "CommonNetworkRelativeLink at 0x68, ",
            "- share: \\\\SERWER-LAB\\Dział (NetNameUnicode)\r\n",
            "- device: Z: (DeviceNameUnicode)\r\n",
            "- network provider: WNNC_NET_LANMAN (0x00020000, per winnetwk.h)\r\n",
            "  NetNameOffset = 0x1C (at 0x84): inside the structure\r\n",
            "no network connection was made.",
        ] {
            assert!(t.contains(want), "{want}\n{t}");
        }
        assert_eq!((ms.status, ms.code), ("complete", 0));
        let t = lnk_info_text(&ms);
        for want in [
            "LinkTargetIDList (at 0x4C, IDListSize 189 B):\r\n",
            "- path from IDList: C:\\test\\a.txt\r\n",
            "- TerminalID: at 0x109\r\n- next structure at: 0x10B\r\n",
            "  [3] at 0xC1, 72 B, type 0x32 (file_entry)\r\n",
            "name \"a.txt\" (ascii); long name: a.txt; flags file; size 0 B; attributes 0x0020; modification 2008-09-12T20:27:18Z",
            "block 0xBEEF0004 v7 at 0xD5, 52 B;",
            "LinkInfo (at 0x10B, LinkInfoSize 0x3C, header 0x1C):\r\n",
            "- flags: 0x00000001 VolumeIDAndLocalBasePath\r\n",
            "- local path from LinkInfo: C:\\test\\a.txt (LocalBasePath + CommonPathSuffix)\r\n",
            "  VolumeIDOffset = 0x1C (at 0x127): inside the structure\r\n",
            "  CommonNetworkRelativeLinkOffset = 0x0: unused\r\n",
            "VolumeID at 0x127, 17 B: type DRIVE_FIXED (3), serial number 307A-8A81, label \"\" (ascii)\r\n",
            "- next structure at: 0x147\r\n",
            "ExtraData (at 0x167, after StringData):\r\n- state: blocks read: 1, TerminalBlock 0x00000000 at 0x1C7\r\n",
            "- [0] TrackerDataBlock at 0x167, BlockSize 96 B, signature 0xA0000003, SHA-256 ",
            "  - MachineID: \"chris-xps\" (ascii)\r\n",
            "  - Droid file: {7BCD46EC-7F22-11DD-9499-00137216874A} (GUID version 1), GUID time 2008-09-",
            ", node 00:13:72:16:87:4a\r\n",
            "Target path, variants: local paths from IDList and LinkInfo match\r\n- LinkTargetIDList (local): \"C:\\test\\a.txt\" from [1] volume, [2] long name, [3] long name\r\n- LinkInfo (local): \"C:\\test\\a.txt\" from LocalBasePath + CommonPathSuffix\r\n",
        ] {
            assert!(t.contains(want), "{want}\n{t}");
        }
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("incomplete", 6),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        let text = lnk_info_text(&odd);
        assert!(
            text.contains("CLSID: 00021401-0000-0000-C000-000000000046\r\n"),
            "{text}"
        );
        assert!(
            text.contains("LinkFlags: 0x00000080 (H IsUnicode)\r\n"),
            "{text}"
        );
        assert!(text.contains("HotKey: 0x0346 (SHIFT+CTRL+F)\r\n"), "{text}");
        assert!(
            text.contains("- creation: invalid (raw 18446744073709551615)\r\n"),
            "{text}"
        );
        assert!(
            text.contains("- access: none (zero: time not recorded)\r\n"),
            "{text}"
        );
        assert!(
            text.contains("The shortcut file itself (file system metadata of the copy being read)"),
            "{text}"
        );
        assert!(text.contains("[target_time_invalid]"), "{text}");
        let t = lnk_info_text(&bad);
        assert!(
            t.starts_with("Shortcut header not read.") && t.contains("LNK [lnk_header_size]"),
            "{t}"
        );
        for v in [
            vec![],
            vec!["lnk-info"],
            vec!["lnk-info", "--x"],
            vec!["lnk-info", "a", "b"],
            vec!["lnk-info", "a", "--code-page"],
            vec!["lnk-info", "a", "--code-page", "x"],
            vec!["lnk-info", "a", "--x", "1250"],
            vec!["am-layout", "a"],
        ] {
            let r = run(&v);
            assert_eq!((r.status, r.code), ("usage", 64), "{v:?}");
        }
    }

    #[test]
    fn jl_kind_and_streams_statuses_and_text() {
        use crate::jumplist::cfb::build::{Stream, fat_entry_offset, file};
        let dir = std::env::temp_dir().join(format!("difiro-jl-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let auto = file(
            3,
            &[
                Stream {
                    name: "DestList",
                    data: vec![0; 32],
                },
                Stream {
                    name: "1",
                    data: vec![0x4C; 5000],
                },
            ],
        );
        let mut broken = auto.clone();
        let o = fat_entry_offset(&broken, 0);
        broken[o..o + 4].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
        let mut custom = Vec::new();
        for v in [2u32, 1, 0, 1, 2, 0xBABF_FBAB] {
            custom.extend(v.to_le_bytes());
        }
        let doc = file(
            4,
            &[Stream {
                name: "WordDocument",
                data: vec![1; 10],
            }],
        );
        let id = "5f7b5f1e01b83767";
        let files = [
            (format!("{id}.automaticDestinations-ms"), auto.clone()),
            (format!("{id}.customDestinations-ms"), auto),
            (format!("{id}.automaticDestinations-ms.kopia"), custom),
            ("broken.automaticDestinations-ms".into(), broken),
            ("doc.automaticDestinations-ms".into(), doc),
            ("x.bin".into(), vec![0u8; 100]),
        ];
        for (n, b) in &files {
            std::fs::write(dir.join(n), b).unwrap();
        }
        let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let kinds: Vec<_> = files
            .iter()
            .map(|(n, _)| {
                let r = jl_kind(&s(&["jl-kind", &p(n)]));
                (
                    r.result.as_ref().map(|k| k.kind),
                    r.code,
                    r.result
                        .as_ref()
                        .is_some_and(|k| k.findings.iter().any(|f| f.code == "extension_mismatch")),
                )
            })
            .collect();
        assert_eq!(
            kinds,
            [
                (Some("automatic"), 0, false),
                (Some("automatic"), 0, true),
                (Some("custom"), 0, false),
                (Some("automatic"), 6, false),
                (Some("compound_other"), 4, true),
                (Some("unknown"), 4, false),
            ]
        );
        let missing = jl_kind(&s(&["jl-kind", &p("none")]));
        assert_eq!((missing.status, missing.code), ("io_error", 3));
        assert_eq!(jl_kind(&s(&["jl-kind"])).code, 64);
        assert_eq!(jl_kind(&s(&["jl-kind", "--x"])).code, 64);
        assert_eq!(jl_kind(&s(&["jl-kind", &p("x.bin"), "y"])).code, 64);
        let ok = jl_streams(&s(&["jl-streams", &p(&files[0].0)]));
        assert_eq!((ok.status, ok.code), ("complete", 0));
        let c = ok.result.as_ref().unwrap();
        assert!(
            c.entries
                .iter()
                .all(|e| e.chain.as_ref().is_none_or(|c| c.sectors.is_none()))
        );
        let with = jl_streams(&s(&["jl-streams", &p(&files[0].0), "--sectors"]));
        let one = &with.result.as_ref().unwrap().entries[2];
        assert_eq!(
            one.chain.as_ref().unwrap().sectors.as_ref().unwrap().len(),
            10
        );
        let bad = jl_streams(&s(&["jl-streams", &p("broken.automaticDestinations-ms")]));
        assert_eq!((bad.status, bad.code), ("incomplete", 6));
        let ch = bad.result.as_ref().unwrap().entries[2]
            .chain
            .as_ref()
            .unwrap();
        assert_eq!((ch.state, ch.sha256.as_deref()), ("broken", None));
        let not = jl_streams(&s(&["jl-streams", &p("x.bin")]));
        assert_eq!((not.status, not.code), ("rejected", 4));
        assert!(not.error.unwrap().contains("[not_cfb]"));
        assert_eq!(
            jl_streams(&s(&["jl-streams", &p("x.bin"), "--all"])).code,
            64
        );
        let folder = jl_streams(&s(&["jl-streams", &dir.to_string_lossy()]));
        assert!(folder.error.unwrap().contains("[not_file]"));
        let k = jl_kind(&s(&["jl-kind", &p("broken.automaticDestinations-ms")]));
        let text = jl_text(&k, Some(&bad));
        assert!(text.contains("Kind from bytes: automatic"));
        assert!(text.contains("- 1 · 5000 B · fat · broken (chain_too_short)"));
        assert!(text.contains("[stream_chain_broken]"));
        let text = jl_text(&missing, None);
        assert!(text.starts_with("File not recognized."));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn jl_links_and_ref_statuses_and_text() {
        use crate::jumplist::cfb::build::{Stream, file};
        use crate::jumplist::destlist::build::{E, stream};
        use crate::jumplist::links::build::{Cat, custom, lnk};
        let dir = std::env::temp_dir().join(format!("difiro-jl-links-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let e = |number: u32, path: &'static str| E {
            number,
            time: 134_421_480_000_000_000,
            pin: -1,
            count: 1,
            host: b"LAB-PC",
            path,
        };
        let auto = |entries: &[E], streams: &[(&'static str, Vec<u8>)]| {
            let mut all = vec![Stream {
                name: "DestList",
                data: stream(4, entries, None),
            }];
            for (n, d) in streams {
                all.push(Stream {
                    name: n,
                    data: d.clone(),
                });
            }
            file(3, &all)
        };
        let a = lnk("C:\\Lab\\a.txt");
        let b = lnk("C:\\Lab\\b.txt");
        let good = custom(&[
            Cat::Known(2),
            Cat::Custom("Ulubione", vec![a.clone(), b.clone()]),
        ]);
        let mut cut = good.clone();
        cut.truncate(good.len() - 10);
        let files = [
            (
                "ok.automaticDestinations-ms",
                auto(
                    &[e(1, "C:\\Lab\\a.txt"), e(2, "C:\\Lab\\b.txt")],
                    &[("1", a.clone()), ("2", b.clone())],
                ),
            ),
            (
                "odd.automaticDestinations-ms",
                auto(
                    &[e(1, "C:\\Lab\\a.txt"), e(3, "C:\\x")],
                    &[("1", a.clone()), ("7", b.clone())],
                ),
            ),
            ("empty.automaticDestinations-ms", auto(&[], &[])),
            ("good.customDestinations-ms", good.clone()),
            ("cut.customDestinations-ms", cut),
            ("x.bin", vec![0u8; 100]),
        ];
        for (n, b) in &files {
            std::fs::write(dir.join(n), b).unwrap();
        }
        let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
        let args = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let run = |v: &[&str]| jl_links(&args(v));
        let got: Vec<_> = files
            .iter()
            .map(|(n, _)| {
                let r = run(&["jl-links", &p(n)]);
                (r.code, r.result.as_ref().map(|l| l.state))
            })
            .collect();
        assert_eq!(
            got,
            [
                (0, Some("complete")),
                (6, Some("inconsistent")),
                (0, Some("empty")),
                (0, Some("complete")),
                (6, Some("incomplete")),
                (4, None),
            ]
        );
        assert_eq!(run(&["jl-links", &p("none")]).code, 3);
        assert_eq!(run(&["jl-links"]).code, 64);
        assert_eq!(run(&["jl-links", "--x"]).code, 64);
        assert_eq!(run(&["jl-links", &p("x.bin"), "y"]).code, 64);
        let odd = run(&["jl-links", &p("odd.automaticDestinations-ms")]);
        assert!(
            odd.error
                .as_deref()
                .unwrap()
                .contains("[links_inconsistent]")
        );
        let l = odd.result.as_ref().unwrap();
        assert_eq!(
            (l.paired, l.entries_without_stream, l.streams_without_entry),
            (1, 1, 1)
        );
        let text = jl_links_text(&odd);
        for want in [
            "Paired: 1 · entry without stream: 1 · stream without entry: 1\r\n",
            " · entry_without_stream · 3 · stream 3 not found · absent · - · C:\\x\r\n",
            " · stream_without_entry · - · stream 7 (directory entry 3), 139 B · complete · C:\\Lab\\b.txt · -\r\n",
        ] {
            assert!(text.contains(want), "{want}\n{text}");
        }
        let text = jl_links_text(&run(&["jl-links", &p("good.customDestinations-ms")]));
        assert!(text.contains("Categories: header 2, read 2\r\n"), "{text}");
        assert!(
            text.contains(" · custom “Ulubione” · entries 2 · footer ok\r\n"),
            "{text}"
        );
        let text = jl_links_text(&run(&["jl-links", &p("x.bin")]));
        assert!(text.starts_with("Jump List shortcuts not read."), "{text}");

        // The window shows every note of the reply, also the notes of the
        // shortcut itself (here bytes after its TerminalBlock).
        let mut tail = a.clone();
        tail.extend_from_slice(&[0xEE; 8]);
        std::fs::write(
            dir.join("tail.automaticDestinations-ms"),
            auto(&[e(1, "C:\\Lab\\a.txt")], &[("1", tail)]),
        )
        .unwrap();
        fn codes(v: &serde_json::Value, out: &mut Vec<String>) {
            match v {
                serde_json::Value::Array(a) => a.iter().for_each(|x| codes(x, out)),
                serde_json::Value::Object(m) => {
                    for (k, x) in m {
                        if k == "findings" {
                            for f in x.as_array().into_iter().flatten() {
                                out.push(f["code"].as_str().unwrap().to_string());
                            }
                        } else {
                            codes(x, out);
                        }
                    }
                }
                _ => {}
            }
        }
        for n in files
            .iter()
            .map(|(n, _)| *n)
            .chain(["tail.automaticDestinations-ms"])
        {
            let r = run(&["jl-links", &p(n)]);
            let mut all = Vec::new();
            codes(&serde_json::to_value(&r.result).unwrap(), &mut all);
            let text = jl_links_text(&r);
            for c in &all {
                assert!(text.contains(&format!("[{c}]")), "{n} {c}\n{text}");
            }
        }
        let text = jl_links_text(&run(&["jl-links", &p("tail.automaticDestinations-ms")]));
        assert!(
            text.contains("  shortcut, ExtraData: [extra_trailing_bytes] 8 B after TerminalBlock"),
            "{text}"
        );

        // Every reference from the reply leads back to its bytes; forged
        // or foreign references are refused.
        let refs = |n: &str| -> Vec<String> {
            run(&["jl-links", &p(n)])
                .result
                .unwrap()
                .records
                .iter()
                .filter_map(|r| r.reference.clone())
                .collect()
        };
        let resolve = |n: &str, r: &str| jl_ref(&args(&["jl-ref", &p(n), r]));
        for n in ["ok.automaticDestinations-ms", "good.customDestinations-ms"] {
            let all = refs(n);
            assert_eq!(all.len(), 2, "{n}");
            for r in &all {
                let x = resolve(n, r);
                assert_eq!(x.code, 0, "{n} {r} {:?}", x.error);
                assert_eq!(x.result.as_ref().unwrap().reference, *r);
            }
        }
        let r = refs("ok.automaticDestinations-ms")[0].clone();
        let other = resolve("good.customDestinations-ms", &r);
        assert_eq!(other.code, 4);
        assert!(
            other
                .error
                .as_deref()
                .unwrap()
                .contains("[ref_container_mismatch]")
        );
        let forged = r.replace(":stream/", ":stream/9");
        assert_eq!(resolve("ok.automaticDestinations-ms", &forged).code, 4);
        assert_eq!(resolve("ok.automaticDestinations-ms", "jl1:zz").code, 4);
        assert_eq!(resolve("none", &r).code, 3);
        assert_eq!(jl_ref(&args(&["jl-ref", &p("x.bin")])).code, 64);
        assert_eq!(jl_ref(&args(&["jl-ref", "--x", &r])).code, 64);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn jl_app_and_appids_statuses_and_text() {
        let dir = std::env::temp_dir().join(format!("difiro-jl-app-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
        let run = |v: &[&str]| {
            let a: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            jl_app(&a)
        };
        let builtin = crate::jumplist::appids::Map::builtin().unwrap();
        // An AppID from the built-in map with one name, one with two, one
        // outside the map and a name without an AppID.
        let one = "0046e77b87767b92";
        let two = "6f39a16f693777f6";
        let none = "ffffffffffffff00";
        assert!(builtin.lookup(none).is_empty());
        for n in [
            format!("{}.automaticDestinations-ms", one.to_uppercase()),
            format!("{two}.automaticDestinations-ms"),
            format!("{none}.customDestinations-ms"),
            "kopia.automaticDestinations-ms".to_string(),
        ] {
            std::fs::write(dir.join(&n), b"jl").unwrap();
        }
        let state = |n: &str| {
            let r = run(&["jl-app", &p(n)]);
            let a = r.result.as_ref().unwrap();
            (r.code, a.state, a.app_id.clone(), a.names.len())
        };
        assert_eq!(
            state(&format!("{}.automaticDestinations-ms", one.to_uppercase())),
            (0, "known", Some(one.into()), 1)
        );
        assert_eq!(
            state(&format!("{two}.automaticDestinations-ms")),
            (0, "ambiguous", Some(two.into()), 2)
        );
        assert_eq!(
            state(&format!("{none}.customDestinations-ms")),
            (0, "unknown", Some(none.into()), 0)
        );
        assert_eq!(
            state("kopia.automaticDestinations-ms"),
            (0, "no_appid", None, 0)
        );
        let r = run(&["jl-app", &p(&format!("{none}.customDestinations-ms"))]);
        let a = r.result.as_ref().unwrap();
        assert_eq!(
            (a.map.origin, a.map.version.as_str()),
            ("builtin", "2026.12.23-1")
        );
        assert_eq!(a.map.sha256, builtin.info.sha256);
        let text = jl_app_text(&r);
        assert!(
            text.starts_with(&format!(
                "Application: AppID {none} from the file name · state unknown\r\n- not in the map; AppID shown without an application name\r\n"
            )),
            "{text}"
        );
        assert!(
            text.contains("AppID map: difiro-jl-appids 2026.12.23-1 (built in)"),
            "{text}"
        );
        let text = jl_app_text(&run(&[
            "jl-app",
            &p(&format!("{two}.automaticDestinations-ms")),
        ]));
        assert!(
            text.contains("- names the map lists for this AppID: 2; none selected\r\n"),
            "{text}"
        );
        let text = jl_app_text(&run(&[
            "jl-app",
            &p(&format!("{}.automaticDestinations-ms", one.to_uppercase())),
        ]));
        assert!(
            text.contains(", recorded in the source as 46E77B87767B92)\r\n"),
            "{text}"
        );

        // A map of the examiner's own: a name for the unknown ID.
        let map = dir.join("mapa.json");
        let own = format!(
            r#"{{"schema":"difiro.jl-appids/1","name":"lab","version":"2026.12.19-lab",
            "sources":[{{"id":"lab","title":"Próba w labie","url":"-","license":"własne","read":"2026-12-19"}}],
            "entries":[{{"appid":"{none}","name":"Aplikacja testowa","source":"lab"}}]}}"#
        );
        std::fs::write(&map, &own).unwrap();
        let r = run(&[
            "jl-app",
            &p(&format!("{none}.customDestinations-ms")),
            "--map",
            &p("mapa.json"),
        ]);
        let a = r.result.as_ref().unwrap();
        assert_eq!(
            (r.code, a.state, a.names[0].name.as_str()),
            (0, "known", "Aplikacja testowa")
        );
        assert_eq!(
            (a.map.origin, a.map.path.as_str()),
            ("file", p("mapa.json").as_str())
        );
        let info = jl_appids(&["jl-appids".into(), "--map".into(), p("mapa.json")]);
        assert_eq!((info.code, info.result.as_ref().unwrap().entries), (0, 1));
        let info = jl_appids(&["jl-appids".into()]);
        let i = info.result.as_ref().unwrap();
        assert_eq!(
            (info.code, i.origin, i.ambiguous_app_ids),
            (0, "builtin", 5)
        );
        assert!(i.notice.contains("Copyright (c) 2016 Eric"));

        // Refusals and errors.
        std::fs::write(&map, own.replace(none, &none.to_uppercase())).unwrap();
        let r = run(&[
            "jl-app",
            &p("kopia.automaticDestinations-ms"),
            "--map",
            &p("mapa.json"),
        ]);
        assert_eq!(
            (r.status, r.code, r.result.is_none()),
            ("rejected", 4, true)
        );
        assert!(
            r.error
                .as_deref()
                .unwrap()
                .starts_with("JL [appid_map_invalid]: ")
        );
        assert_eq!(
            jl_appids(&["jl-appids".into(), "--map".into(), p("mapa.json")]).code,
            4
        );
        let r = run(&[
            "jl-app",
            &p("kopia.automaticDestinations-ms"),
            "--map",
            &p("brak.json"),
        ]);
        assert_eq!((r.status, r.code), ("io_error", 3));
        assert!(
            r.error
                .as_deref()
                .unwrap()
                .starts_with("JL [appid_map_io]: ")
        );
        assert_eq!(
            run(&["jl-app", &p("brak.automaticDestinations-ms")]).code,
            3
        );
        assert_eq!(run(&["jl-app", dir.to_str().unwrap()]).code, 4);
        for bad in [
            &["jl-app"][..],
            &["jl-app", "--map", "m.json"],
            &["jl-app", "a", "--map"],
            &["jl-app", "a", "--inna", "m.json"],
            &["jl-app", "a", "--map", "--x"],
        ] {
            assert_eq!(run(bad).code, 64, "{bad:?}");
        }
        assert_eq!(jl_appids(&["jl-appids".into(), "--map".into()]).code, 64);
        assert_eq!(jl_appids(&["jl-appids".into(), "x".into()]).code, 64);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn jl_destlist_statuses_and_text() {
        use crate::jumplist::cfb::build::{Stream, file};
        use crate::jumplist::destlist::build::{E, stream};
        let dir = std::env::temp_dir().join(format!("difiro-jl-dl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let entries = |v1_time: u64| {
            [
                E {
                    number: 2,
                    time: v1_time,
                    pin: 0,
                    count: 0,
                    host: b"LAB-PC",
                    path: "C:\\Dane\\raport.txt",
                },
                E {
                    number: 1,
                    time: 0,
                    pin: -1,
                    count: 3,
                    host: b"",
                    path: "C:\\b.txt",
                },
            ]
        };
        let lnk = Stream {
            name: "2",
            data: vec![0x4C; 80],
        };
        let auto = |dl: Vec<u8>| {
            file(
                3,
                &[
                    Stream {
                        name: "DestList",
                        data: dl,
                    },
                    Stream {
                        name: lnk.name,
                        data: lnk.data.clone(),
                    },
                ],
            )
        };
        let t = 134_421_480_000_000_000;
        let v4 = stream(4, &entries(t), None);
        let mut cut = v4.clone();
        cut.truncate(v4.len() - 20);
        let mut custom = Vec::new();
        for v in [2u32, 1, 0, 1, 2, 0xBABF_FBAB] {
            custom.extend(v.to_le_bytes());
        }
        let files = [
            ("v4.automaticDestinations-ms", auto(v4)),
            (
                "v1.automaticDestinations-ms",
                auto(stream(1, &entries(t), None)),
            ),
            (
                "odd.automaticDestinations-ms",
                auto(stream(3, &entries(t), Some((9, 2)))),
            ),
            ("cut.automaticDestinations-ms", auto(cut)),
            ("v7.automaticDestinations-ms", auto(stream(7, &[], None))),
            ("empty.automaticDestinations-ms", auto(Vec::new())),
            ("c.customDestinations-ms", custom),
            ("x.bin", vec![0u8; 100]),
        ];
        for (n, b) in &files {
            std::fs::write(dir.join(n), b).unwrap();
        }
        let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
        let run = |v: &[&str]| {
            let a: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            jl_destlist(&a)
        };
        let got: Vec<_> = files
            .iter()
            .map(|(n, _)| {
                let r = run(&["jl-destlist", &p(n)]);
                (r.code, r.result.as_ref().map(|d| d.state))
            })
            .collect();
        assert_eq!(
            got,
            [
                (0, Some("complete")),
                (0, Some("complete")),
                (6, Some("inconsistent")),
                (6, Some("incomplete")),
                (6, Some("unsupported_version")),
                (0, Some("empty")),
                (0, Some("not_applicable")),
                (4, None),
            ]
        );
        assert_eq!(run(&["jl-destlist", &p("none")]).code, 3);
        assert_eq!(run(&["jl-destlist"]).code, 64);
        assert_eq!(run(&["jl-destlist", "--x"]).code, 64);
        assert_eq!(run(&["jl-destlist", &p("x.bin"), "y"]).code, 64);
        let text = jl_destlist_text(&run(&["jl-destlist", &p(files[0].0)]));
        for want in [
            "DestList: state complete\r\n",
            "Version: 4 (layout v2+)\r\nEntries: header 2, read 2\r\n",
            "Pinned: header 1, read 1\r\n",
            "- 2 · 2 · 2026-12-19T10:00:00.0000000Z · pinned, position 0 · 0 · LAB-PC · C:\\Dane\\raport.txt\r\n",
            "- 1 · 1 · none (0) · no · 3 · - · C:\\b.txt\r\n",
        ] {
            assert!(text.contains(want), "{want}\n{text}");
        }
        let text = jl_destlist_text(&run(&["jl-destlist", &p(files[1].0)]));
        assert!(
            text.contains(" · no · field missing · - · C:\\b.txt\r\n"),
            "{text}"
        );
        let odd = run(&["jl-destlist", &p(files[2].0)]);
        assert!(
            odd.error
                .as_deref()
                .unwrap()
                .contains("[destlist_inconsistent]")
        );
        let text = jl_destlist_text(&odd);
        assert!(text.contains("Entries: header 9, read 2\r\n"), "{text}");
        assert!(text.contains("[entry_count_mismatch]"));
        assert!(text.contains("[pinned_count_mismatch]"));
        let text = jl_destlist_text(&run(&["jl-destlist", &p("x.bin")]));
        assert!(text.starts_with("DestList not read."), "{text}");

        // The screen of difiro-gui.exe asks only the calls that fit the kind.
        let view = |n: &str| {
            let v = jl_view(&p(n));
            (
                v.kind.code,
                v.streams.as_ref().map(|s| s.code),
                v.destlist.as_ref().map(|d| d.code),
                jl_view_headline(&v),
                jl_view_text(&v),
            )
        };
        let (k, s, d, head, text) = view(files[0].0);
        assert_eq!((k, s, d), (0, Some(0), Some(0)));
        assert_eq!(
            head,
            "Kind · complete · code 0   |   Streams · complete · code 0   |   DestList · complete · code 0   |   Shortcuts · incomplete · code 6   |   Application · complete · code 0"
        );
        // Stream "2" is not a shortcut and entry 1 has no stream.
        assert!(
            text.contains("\r\n\r\nShortcuts: state inconsistent\r\n"),
            "{text}"
        );
        assert!(
            text.contains("\r\n\r\nDestList: state complete\r\n"),
            "{text}"
        );
        assert_eq!(view(files[2].0).2, Some(6));
        let (k, s, d, ..) = view("c.customDestinations-ms");
        assert_eq!((k, s, d), (0, None, Some(0)));
        let (k, s, d, ..) = view("x.bin");
        assert_eq!((k, s, d), (4, None, None));
        assert_eq!(view("none").3, "Kind · io_error · code 3");
        let blank = jl_view(" ");
        assert_eq!(
            (jl_view_headline(&blank).as_str(), blank.kind.code),
            ("Provide a Jump List file · usage · code 64", 64)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn am_layout_statuses_and_text() {
        use crate::hive::amcache::tests::{hive, new_hive, old_hive};
        let dir = std::env::temp_dir().join(format!("difiro-am-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let files = [
            ("new.hve", new_hive()),
            ("old.hve", old_hive()),
            ("empty.hve", hive(vec![])),
            ("x.bin", vec![0u8; 8192]),
        ];
        for (n, b) in &files {
            std::fs::write(dir.join(n), b).unwrap();
        }
        let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
        let run = |v: &[&str]| {
            let a: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            am_layout(&a)
        };
        let (n, o, e, x, m) = (
            p("new.hve"),
            p("old.hve"),
            p("empty.hve"),
            p("x.bin"),
            p("none"),
        );
        let got: Vec<_> = [&n, &o, &e, &x, &m]
            .iter()
            .map(|f| {
                let r = run(&["am-layout", f]);
                (r.status, r.code)
            })
            .collect();
        let new = run(&["am-layout", &n]);
        let empty = run(&["am-layout", &e]);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("complete", 0),
                ("incomplete", 6),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        let text = am_layout_text(&new);
        assert!(
            text.contains("Layout: new (Root\\Inventory*)\r\n"),
            "{text}"
        );
        assert!(
            text.contains("- new | Root\\InventoryApplicationFile | 2\r\n"),
            "{text}"
        );
        assert!(
            text.contains("- old | Root\\File | key not found\r\n"),
            "{text}"
        );
        assert!(
            text.contains("- InventoryMiscellaneousMemorySlotArrayInfo | inventory | entries 1"),
            "{text}"
        );
        let t = am_layout_text(&empty);
        assert!(
            t.contains("Layout: unknown") && t.contains("[layout_unknown]"),
            "{t}"
        );
        for v in [
            vec![],
            vec!["am-layout"],
            vec!["am-layout", "--x"],
            vec!["am-layout", "a", "b"],
            vec!["hive-apps", "a"],
        ] {
            assert_eq!(run(&v).code, 64, "{v:?}");
        }
    }

    #[test]
    fn am_apps_statuses_and_text() {
        use crate::hive::amcache::tests::{apps_hive, hive, new_hive};
        let dir = std::env::temp_dir().join(format!("difiro-am03-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let files = [
            ("apps.hve", apps_hive()),
            ("new.hve", new_hive()),
            ("empty.hve", hive(vec![])),
            ("x.bin", vec![0u8; 8192]),
        ];
        for (n, b) in &files {
            std::fs::write(dir.join(n), b).unwrap();
        }
        let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
        let run = |v: &[&str]| {
            let a: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            am_apps(&a)
        };
        let names = ["apps.hve", "new.hve", "empty.hve", "x.bin", "none"];
        let got: Vec<_> = names
            .iter()
            .map(|f| {
                let r = run(&["am-apps", &p(f)]);
                (r.status, r.code)
            })
            .collect();
        let apps = run(&["am-apps", &p("apps.hve")]);
        let bad = run(&["am-apps", &p("x.bin")]);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("complete", 0),
                ("incomplete", 6),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        let text = am_apps_text(&apps);
        assert!(
            text.contains(
                "Entries: 5 (old layout 2, new 3); without name 1, without version 2, without publisher 3"
            ),
            "{text}"
        );
        assert!(
            text.contains("- new | 0000nopub | Lab Viewer | 2.0.1 | - | 0000nopub\r\n"),
            "{text}"
        );
        assert!(
            text.contains("- old | 0000f4lab | Lab Suite | 1.0 | - | 0000f4lab\r\n"),
            "{text}"
        );
        assert!(text.contains("[publisher_missing]"), "{text}");
        assert!(am_apps_text(&bad).starts_with("Amcache application list not read."));
        for v in [
            vec![],
            vec!["am-apps"],
            vec!["am-apps", "--x"],
            vec!["am-apps", "a", "b"],
            vec!["am-layout", "a"],
        ] {
            let r = run(&v);
            assert_eq!((r.status, r.code), ("usage", 64), "{v:?}");
        }
    }

    #[test]
    fn am_files_statuses_and_text() {
        use crate::hive::amcache::tests::{files_hive, hive, new_hive};
        let dir = std::env::temp_dir().join(format!("difiro-am04-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let files = [
            ("files.hve", files_hive()),
            ("new.hve", new_hive()),
            ("empty.hve", hive(vec![])),
            ("x.bin", vec![0u8; 8192]),
        ];
        for (n, b) in &files {
            std::fs::write(dir.join(n), b).unwrap();
        }
        let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
        let run = |v: &[&str]| {
            let a: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            am_files(&a)
        };
        let names = ["files.hve", "new.hve", "empty.hve", "x.bin", "none"];
        let got: Vec<_> = names
            .iter()
            .map(|f| {
                let r = run(&["am-files", &p(f)]);
                (r.status, r.code)
            })
            .collect();
        let ok = run(&["am-files", &p("files.hve")]);
        let bad = run(&["am-files", &p("x.bin")]);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("complete", 0),
                ("incomplete", 6),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        let text = am_files_text(&ok);
        for want in [
            "Records: 9 (old layout 3, new 6)\r\n",
            "Identifiers: SHA-1 4, without prefix 1, other form 1, none 3\r\n",
            "SHA-1 scope: whole file 3, beginning only 1, unknown 1\r\n",
            "- new | big.exe|1 | c:\\\\lab\\\\big.exe | 0x2000000 | FileId: 0000da39a3ee5e6b4b0d3255bfef95601890afd80709 | sha1 | first_bytes\r\n",
            "- old | 3 | C:\\\\Lab\\\\noid.exe | - | 101: - | missing | none\r\n",
            "[id_partial]",
            "31,457,280 bytes",
        ] {
            assert!(text.contains(want), "{want}\n{text}");
        }
        assert!(am_files_text(&bad).starts_with("Amcache file records not read."));
        for v in [
            vec![],
            vec!["am-files"],
            vec!["am-files", "--x"],
            vec!["am-files", "a", "b"],
            vec!["am-apps", "a"],
        ] {
            let r = run(&v);
            assert_eq!((r.status, r.code), ("usage", 64), "{v:?}");
        }
    }

    #[test]
    fn am_links_statuses_and_text() {
        use crate::hive::amcache::tests::{files_hive, hive, links_hive};
        let dir = std::env::temp_dir().join(format!("difiro-am05-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let files = [
            ("links.hve", links_hive()),
            ("files.hve", files_hive()),
            ("empty.hve", hive(vec![])),
            ("x.bin", vec![0u8; 8192]),
        ];
        for (n, b) in &files {
            std::fs::write(dir.join(n), b).unwrap();
        }
        let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
        let run = |v: &[&str]| {
            let a: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            am_links(&a)
        };
        let names = ["links.hve", "files.hve", "empty.hve", "x.bin", "none"];
        let got: Vec<_> = names
            .iter()
            .map(|f| {
                let r = run(&["am-links", &p(f)]);
                (r.status, r.code)
            })
            .collect();
        let ok = run(&["am-links", &p("links.hve")]);
        let bad = run(&["am-links", &p("x.bin")]);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("complete", 0),
                ("incomplete", 6),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        let text = am_links_text(&ok);
        for want in [
            "Files: 12; linked 5, orphaned 3, without ProgramID 2, ambiguous 1, case-insensitive only 1\r\n",
            "Applications: 5, with files 2, without files 3\r\n",
            "Path relative to application: matches 2, outside 2, unknown 1\r\n",
            "- new | viewer.exe|1 | ",
            "- new | dup.exe|3 | ",
            "candidates: 0000dupa, 0000dupb",
            "[orphan_same_name]",
            "does not prove installation or execution",
        ] {
            assert!(text.contains(want), "{want}\n{text}");
        }
        assert!(am_links_text(&bad).starts_with("Amcache files not linked."));
        for v in [
            vec![],
            vec!["am-links"],
            vec!["am-links", "--x"],
            vec!["am-links", "a", "b"],
            vec!["am-files", "a"],
        ] {
            let r = run(&v);
            assert_eq!((r.status, r.code), ("usage", 64), "{v:?}");
        }
    }

    #[test]
    fn am_drivers_statuses_and_text() {
        use crate::hive::amcache::tests::{drivers_hive, hive, old_hive};
        let dir = std::env::temp_dir().join(format!("difiro-am06-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let files = [
            ("drivers.hve", drivers_hive()),
            ("old.hve", old_hive()),
            ("empty.hve", hive(vec![])),
            ("x.bin", vec![0u8; 8192]),
        ];
        for (n, b) in &files {
            std::fs::write(dir.join(n), b).unwrap();
        }
        let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
        let run = |v: &[&str]| {
            let a: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            am_drivers(&a)
        };
        let names = ["drivers.hve", "old.hve", "empty.hve", "x.bin", "none"];
        let got: Vec<_> = names
            .iter()
            .map(|f| {
                let r = run(&["am-drivers", &p(f)]);
                (r.status, r.code)
            })
            .collect();
        let ok = run(&["am-drivers", &p("drivers.hve")]);
        let bad = run(&["am-drivers", &p("x.bin")]);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("complete", 0),
                ("incomplete", 6),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        let text = am_drivers_text(&ok);
        for want in [
            "Devices: 3, driver files: 2, packages: 3\r\n",
            "Package links: listed 2, case-insensitive only 1, package missing 1, without package name 1\r\n",
            "Packages without devices and files: 1; with IsActive value: 1\r\n",
            "- package | oem1.inf_amd64_aaa | oem1.inf | oem1.inf_amd64_aaa | package | Lab | 1.0.0.0 | IsActive=1, DriverInBox=0\r\n",
            "- binary | lab.sys|1 | lab.sys | keyonly | in_inventory | ",
            "[is_active_raw]",
            "does not prove that the driver was loaded or active",
        ] {
            assert!(text.contains(want), "{want}\n{text}");
        }
        assert!(am_drivers_text(&bad).starts_with("Amcache drivers not read."));
        for v in [
            vec![],
            vec!["am-drivers"],
            vec!["am-drivers", "--x"],
            vec!["am-drivers", "a", "b"],
            vec!["am-links", "a"],
        ] {
            let r = run(&v);
            assert_eq!((r.status, r.code), ("usage", 64), "{v:?}");
        }
    }

    #[test]
    fn am_databases_statuses_and_text() {
        use crate::evtx::sample::{dir, write};
        use crate::hive::amdb::tests::folder_mix;
        let mix = dir("am08-cli-mix");
        folder_mix(&mix);
        let bad = dir("am08-cli-bad");
        write(&bad, "InventoryDevicePnp.db", &[0u8; 2048]);
        let file = write(&bad, "file.txt", b"x");
        let run = |v: &[&str]| {
            let a: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            am_databases(&a)
        };
        let s = |p: &std::path::Path| p.to_string_lossy().into_owned();
        let ok = run(&["am-databases", &s(&mix.0)]);
        let got: Vec<_> = [s(&mix.0), s(&bad.0), s(&file), s(&mix.0.join("none"))]
            .iter()
            .map(|p| {
                let r = run(&["am-databases", p]);
                (r.status, r.code)
            })
            .collect();
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("incomplete", 6),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        let text = am_databases_text(&ok);
        for want in [
            "Amcache.hve in folder: yes\r\n",
            "*.db databases: 4 (typed 2, Inventory*.db outside the profile 1, other 1)\r\n",
            "Inventory entries: 4, older entry copies: 1\r\n",
            "- InventoryApplication.db | typed | application | ",
            "  table InventoryApplication | data | rows 3 | ItemKey 2, older copies 1 | LastModified 2020-09-13T12:26:40.0000000Z – 2020-09-13T12:26:41.0000000Z\r\n",
            "  table Zzz | extra | rows 2 | limitation: Table outside the AM profile",
            "- InventoryNowa.db | inventory_outside | - | ",
            "  limitation: Database outside the AM profile",
            "[outside_profile]",
            "An inventory entry is not proof of execution",
        ] {
            assert!(text.contains(want), "{want}\n{text}");
        }
        let rej = run(&["am-databases", &s(&file)]);
        assert!(am_databases_text(&rej).starts_with("Inventory databases not read."));
        for v in [
            vec![],
            vec!["am-databases"],
            vec!["am-databases", "--x"],
            vec!["am-times", &s(&mix.0)],
            vec!["am-databases", "a", "b"],
        ] {
            let r = run(&v);
            assert_eq!((r.status, r.code), ("usage", 64), "{v:?}");
        }
    }

    #[test]
    fn am_times_statuses_and_text() {
        use crate::hive::amcache::tests::{hive, old_hive, times_hive};
        let dir = std::env::temp_dir().join(format!("difiro-am07-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let files = [
            ("times.hve", times_hive()),
            ("old.hve", old_hive()),
            ("empty.hve", hive(vec![])),
            ("x.bin", vec![0u8; 8192]),
        ];
        for (n, b) in &files {
            std::fs::write(dir.join(n), b).unwrap();
        }
        let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
        let run = |v: &[&str]| {
            let a: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            am_times(&a)
        };
        let names = ["times.hve", "old.hve", "empty.hve", "x.bin", "none"];
        let got: Vec<_> = names
            .iter()
            .map(|f| {
                let r = run(&["am-times", &p(f)]);
                (r.status, r.code)
            })
            .collect();
        let ok = run(&["am-times", &p("times.hve")]);
        let bad = run(&["am-times", &p("x.bin")]);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("complete", 0),
                ("incomplete", 6),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        let text = am_times_text(&ok);
        for want in [
            "Records: 7\r\n",
            "Times: installation 3, file write 2, file creation 1, build 5, observation 7, unconfirmed meaning 3\r\n",
            "Value status: read 9, zero 9, empty 1, invalid 2; without time zone 4\r\n",
            "- application | 0000app | InstallDate | install | text | 04/12/2023 10:20:31 | ok | 2023-04-12T10:20:31 (no time zone)\r\n",
            "- application | 0000app | MsiInstallDate | install | text | 53/16/2024 | invalid | -\r\n",
            "- binary | lab.sys|1 | DriverTimeStamp | build | unix | 1600000000 | ok | \
             2020-09-13T12:26:40.0000000Z\r\n",
            "(key write) | observation | key | ",
            "[date_invalid]",
            "None of these times is an execution time",
        ] {
            assert!(text.contains(want), "{want}\n{text}");
        }
        assert!(am_times_text(&bad).starts_with("Amcache times not read."));
        for v in [
            vec![],
            vec!["am-times"],
            vec!["am-times", "--x"],
            vec!["am-times", "a", "b"],
            vec!["am-drivers", "a"],
        ] {
            let r = run(&v);
            assert_eq!((r.status, r.code), ("usage", 64), "{v:?}");
        }
    }

    #[test]
    fn am_old_files_statuses_and_text() {
        use crate::hive::amcache::tests::{hive, new_hive, old_files_hive};
        let dir = std::env::temp_dir().join(format!("difiro-am02-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let files = [
            ("old.hve", old_files_hive()),
            ("new.hve", new_hive()),
            ("empty.hve", hive(vec![])),
            ("x.bin", vec![0u8; 8192]),
        ];
        for (n, b) in &files {
            std::fs::write(dir.join(n), b).unwrap();
        }
        let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
        let run = |v: &[&str]| {
            let a: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            am_old_files(&a)
        };
        let names = ["old.hve", "new.hve", "empty.hve", "x.bin", "none"];
        let got: Vec<_> = names
            .iter()
            .map(|f| {
                let r = run(&["am-old-files", &p(f)]);
                (r.status, r.code)
            })
            .collect();
        let old = run(&["am-old-files", &p("old.hve")]);
        let bad = run(&["am-old-files", &p("x.bin")]);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("complete", 0),
                ("incomplete", 6),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        let text = am_old_files_text(&old);
        assert!(
            text.contains("entries: 4 (full path 1, incomplete 1, none 2)"),
            "{text}"
        );
        assert!(
            text.contains(
                "- {a0b1c2d3-0000-0000-0000-000000000001} | 30000c | - | missing | No Path | -\r\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("| 20000a | C:\\\\Lab\\\\tool.exe | full | Lab Tool | 0000f4lab\r\n"),
            "{text}"
        );
        assert!(text.contains("[path_incomplete]"), "{text}");
        assert!(am_old_files_text(&bad).starts_with("Root\\File entries not read."));
        for v in [
            vec![],
            vec!["am-old-files"],
            vec!["am-old-files", "--x"],
            vec!["am-old-files", "a", "b"],
            vec!["am-layout", "a"],
        ] {
            assert_eq!(run(&v).code, 64, "{v:?}");
        }
    }

    #[test]
    fn hive_query_statuses_and_text() {
        let dir = std::env::temp_dir().join(format!("difiro-query-cli-{}", std::process::id()));
        let (pa, pb) = crate::hive::search::tests::two(&dir);
        let bad = dir.join("x.bin");
        std::fs::write(&bad, vec![0u8; 8192]).unwrap();
        let good = r#"{"schema": "difiro.hive-queries/1", "id": "lab", "version": "2.1.0",
            "title": "Próba", "queries": [
            {"id": "dw", "target": "value", "name": "DW"},
            {"id": "klucze", "target": "key", "name": "*", "path": "k*"}]}"#;
        let set = dir.join("zestaw.json");
        std::fs::write(&set, good).unwrap();
        let no_version = dir.join("bez-wersji.json");
        std::fs::write(&no_version, good.replace("\"version\": \"2.1.0\",", "")).unwrap();
        let plugin = dir.join("wtyczka.json");
        std::fs::write(
            &plugin,
            good.replace("\"title\": \"Próba\"", "\"plugin\": \"x.dll\""),
        )
        .unwrap();
        let s = |p: &std::path::Path| p.to_string_lossy().into_owned();
        let run = |v: &[&str]| {
            let a: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            hive_query(&a)
        };
        let chk = |v: &[&str]| {
            let a: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            hive_query_check(&a)
        };
        let (z, a, b, x, m) = (s(&set), s(&pa), s(&pb), s(&bad), s(&dir.join("none")));
        let (nv, pl) = (s(&no_version), s(&plugin));
        let both = run(&["hive-query", &z, &a, &b]);
        let part = run(&["hive-query", &z, &a, &x]);
        let foreign = run(&["hive-query", &z, &x]);
        let missing_copy = run(&["hive-query", &z, &m]);
        let missing_set = run(&["hive-query", &m, &a]);
        let unversioned = run(&["hive-query", &nv, &a]);
        let with_plugin = run(&["hive-query", &pl, &a]);
        let twice = run(&["hive-query", &z, &a, &a]);
        let ok = chk(&["hive-query-check", &z]);
        let refused = chk(&["hive-query-check", &nv]);
        let gone = chk(&["hive-query-check", &m]);
        let alone = hive_search(&[
            "hive-search".into(),
            "--value".into(),
            "DW".into(),
            a.clone(),
            b.clone(),
        ]);
        std::fs::remove_dir_all(&dir).unwrap();
        let got: Vec<_> = [
            &both,
            &part,
            &foreign,
            &missing_copy,
            &missing_set,
            &unversioned,
            &with_plugin,
            &twice,
        ]
        .iter()
        .map(|r| (r.status, r.code))
        .collect();
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("incomplete", 6),
                ("rejected", 4),
                ("io_error", 3),
                ("io_error", 3),
                ("rejected", 4),
                ("rejected", 4),
                ("rejected", 4)
            ]
        );
        let c: Vec<_> = [&ok, &refused, &gone].iter().map(|r| r.code).collect();
        assert_eq!(c, [0, 4, 3]);
        let r = both.result.as_ref().unwrap();
        assert_eq!(r.set.version, "2.1.0");
        assert_eq!(r.set.text, good);
        assert_eq!(
            r.results[0].search.hits_sha256,
            alone.result.as_ref().unwrap().hits_sha256
        );
        let text = hive_query_text(&both);
        assert!(
            text.contains("Rule set: lab version 2.1.0 (Próba)\r\n"),
            "{text}"
        );
        assert!(text.contains("=== Query dw ===\r\n"), "{text}");
        assert!(text.contains("=== Query klucze ===\r\n"), "{text}");
        assert!(text.contains("- [1] value  : Dw, REG_DWORD = 7"), "{text}");
        assert!(text.contains("nothing in it was run"), "{text}");
        assert!(hive_query_text(&unversioned).contains("set version is missing"));
        assert!(hive_query_text(&with_plugin).contains("plugin"));
        let text = hive_query_check_text(&ok);
        assert!(
            text.contains("- klucze | key | name \"*\", path \"k*\"\r\n"),
            "{text}"
        );
        assert!(hive_query_check_text(&refused).contains("rejected"));
        for v in [
            vec![],
            vec!["hive-query"],
            vec!["hive-query", "z.json"],
            vec!["hive-query", "--key", "z.json", "a"],
            vec!["hive-query", "z.json", "a", "--records"],
        ] {
            assert_eq!(run(&v).code, 64, "{v:?}");
        }
        for v in [
            vec!["hive-query-check"],
            vec!["hive-query-check", "a", "b"],
            vec!["hive-query-check", "--x"],
        ] {
            assert_eq!(chk(&v).code, 64, "{v:?}");
        }
    }

    #[test]
    fn hive_deleted_statuses_and_text() {
        use crate::hive::deleted::tests::sample;
        use crate::hive::header::{BASE, tests::seal};
        let dir = std::env::temp_dir().join(format!("difiro-deleted-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = |name: &str, bytes: Option<Vec<u8>>, extra: &[&str]| {
            let path = dir.join(name);
            if let Some(b) = bytes {
                std::fs::write(&path, b).unwrap();
            }
            let mut a = vec!["hive-deleted".into(), path.to_string_lossy().into_owned()];
            a.extend(extra.iter().map(|s| s.to_string()));
            hive_deleted(&a)
        };
        let (b, _, _) = sample();
        let whole = run("NTUSER.DAT", Some(b.clone()), &[]);
        let listed = run("NTUSER.DAT", None, &["--records"]);
        // A size that is not a multiple of 8 stops the walk at k1.
        let mut broken = b;
        broken[BASE + 120..BASE + 124].copy_from_slice(&(-12i32).to_le_bytes());
        seal(&mut broken);
        let broken = run("gałąź.dat", Some(broken), &[]);
        let foreign = run("x.bin", Some(vec![0; 8192]), &[]);
        let missing = run("none", None, &[]);
        std::fs::remove_dir_all(&dir).unwrap();
        let got: Vec<_> = [&whole, &listed, &broken, &foreign, &missing]
            .iter()
            .map(|r| (r.status, r.code))
            .collect();
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("complete", 0),
                ("incomplete", 6),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        assert!(whole.result.as_ref().unwrap().record_list.is_none());
        assert_eq!(
            listed
                .result
                .as_ref()
                .unwrap()
                .record_list
                .as_ref()
                .unwrap()
                .len(),
            3
        );
        let text = hive_deleted_text(&whole);
        assert!(text.contains("Deleted keys: 1\r\n"), "{text}");
        assert!(text.contains("Deleted values: 2\r\n"), "{text}");
        assert!(
            text.contains("kept separate from active tree: yes"),
            "{text}"
        );
        assert!(text.contains("all free cells searched"), "{text}");
        let text = hive_deleted_text(&listed);
        assert!(text.contains("key @"), "{text}");
        assert!(text.contains("Haslo, in key @"), "{text}");
        assert!(text.contains("parent active"), "{text}");
        let text = hive_deleted_text(&broken);
        assert!(text.contains("[cells_stopped]"), "{text}");
        assert!(text.contains("search incomplete"), "{text}");
        assert!(hive_deleted_text(&foreign).contains("regf signature"));
        for a in [
            vec![],
            vec!["hive-deleted".to_string()],
            vec!["hive-deleted".into(), "a".into(), "--values".into()],
        ] {
            assert_eq!(hive_deleted(&a).code, 64);
        }
    }

    #[test]
    fn hive_logs_statuses_and_text() {
        use crate::hive::logs::tests::{new_log, primary_copy};
        let dir = std::env::temp_dir().join(format!("difiro-logs-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = |p: &std::path::Path| p.to_string_lossy().into_owned();
        let copy = dir.join("NTUSER.DAT");
        std::fs::write(&copy, primary_copy(8, 7)).unwrap();
        std::fs::write(dir.join("NTUSER.DAT.LOG1"), new_log(7, &[7, 8])).unwrap();
        let other = dir.join("inny.LOG1");
        let mut b = new_log(7, &[7, 8]);
        b[48..50].copy_from_slice(&u16::to_le_bytes(u16::from(b'X')));
        crate::hive::header::tests::seal(&mut b[..512]);
        std::fs::write(&other, b).unwrap();
        std::fs::write(dir.join("x.bin"), vec![0u8; 8192]).unwrap();
        let run = |a: &[String]| hive_logs(a);
        let cmd = |rest: &[String]| {
            let mut a = vec!["hive-logs".to_string()];
            a.extend(rest.iter().cloned());
            a
        };
        let found = run(&cmd(&[s(&copy)]));
        let foreign = run(&cmd(&[s(&copy), s(&other)]));
        let missing_log = run(&cmd(&[s(&copy), s(&dir.join("brak.LOG1"))]));
        let not_hive = run(&cmd(&[s(&dir.join("x.bin"))]));
        let missing = run(&cmd(&[s(&dir.join("none"))]));
        std::fs::remove_dir_all(&dir).unwrap();
        let got: Vec<_> = [&found, &foreign, &missing_log, &not_hive, &missing]
            .iter()
            .map(|r| (r.status, r.code))
            .collect();
        assert_eq!(
            got,
            [
                ("complete", 0),
                ("complete", 0),
                ("incomplete", 6),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        let text = hive_logs_text(&found);
        assert!(text.contains("Replay: possible in full\r\n"), "{text}");
        assert!(text.contains("Chain: 7–8 (2 entries)"), "{text}");
        assert!(text.contains("found next to the copy"), "{text}");
        assert!(text.contains("Logs were not applied"), "{text}");
        let text = hive_logs_text(&foreign);
        assert!(text.contains("Verdict: foreign"), "{text}");
        assert!(text.contains("[foreign_log]"), "{text}");
        assert!(text.contains("[no_applicable_log]"), "{text}");
        assert!(text.contains("Replay plan: none"), "{text}");
        assert!(hive_logs_text(&missing_log).contains("Verdict: unreadable"));
        assert!(hive_logs_text(&not_hive).contains("regf signature"));
        for a in [
            vec![],
            vec!["hive-logs".to_string()],
            vec!["hive-logs".into(), "a".into(), "--values".into()],
        ] {
            assert_eq!(hive_logs(&a).code, 64);
        }
    }

    #[test]
    fn hive_replay_statuses_and_text() {
        use crate::hive::logs::tests::{new_log, primary_copy};
        let dir = std::env::temp_dir().join(format!("difiro-replay-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let s = |p: &std::path::Path| p.to_string_lossy().into_owned();
        let copy = dir.join("NTUSER.DAT");
        std::fs::write(&copy, primary_copy(8, 7)).unwrap();
        // Entries 8 and 9 overwrite the first bin with plain bytes: the
        // replay keeps them and reports the bin as invalid (partial).
        std::fs::write(dir.join("NTUSER.DAT.LOG1"), new_log(8, &[8, 9])).unwrap();
        let clean = dir.join("CZYSTA.DAT");
        std::fs::write(&clean, primary_copy(7, 7)).unwrap();
        std::fs::write(dir.join("x.bin"), vec![0u8; 8192]).unwrap();
        let cmd = |rest: &[String]| {
            let mut a = vec!["hive-replay".to_string()];
            a.extend(rest.iter().cloned());
            hive_replay(&a)
        };
        let out = dir.join("pochodna.dat");
        let done = cmd(&[s(&copy), s(&out)]);
        let exists = cmd(&[s(&copy), s(&out)]);
        let not_needed = cmd(&[s(&clean), s(&dir.join("p2.dat"))]);
        let none = cmd(&[s(&copy), s(&dir.join("p3.dat")), s(&clean)]);
        let not_hive = cmd(&[s(&dir.join("x.bin")), s(&dir.join("p4.dat"))]);
        let missing = cmd(&[s(&dir.join("none")), s(&dir.join("p5.dat"))]);
        let written: Vec<bool> = ["p2.dat", "p3.dat", "p4.dat", "p5.dat"]
            .iter()
            .map(|n| dir.join(n).exists())
            .collect();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(written, [false; 4]);
        let got: Vec<_> = [&done, &exists, &not_needed, &none, &not_hive, &missing]
            .iter()
            .map(|r| (r.status, r.code))
            .collect();
        assert_eq!(
            got,
            [
                ("partial", 6),
                ("rejected", 4),
                ("not_needed", 0),
                ("none", 6),
                ("rejected", 4),
                ("io_error", 3)
            ]
        );
        let text = hive_replay_text(&done);
        assert!(text.contains("1. ") && text.contains("entry 8"), "{text}");
        assert!(text.contains("entry 9, writes 1\r\n"), "{text}");
        assert!(text.contains("[invalid_dirty_bin]"), "{text}");
        assert!(text.contains("unchanged"), "{text}");
        assert!(text.contains("Read back after writing: matches"), "{text}");
        assert!(text.contains("4096–8192: log"), "{text}");
        assert!(hive_replay_text(&exists).contains("already exists"));
        assert!(hive_replay_text(&not_needed).contains("the copy is clean"));
        for a in [
            vec!["hive-replay".to_string(), "a".into()],
            vec!["hive-replay".into(), "a".into(), "--x".into()],
            vec![
                "hive-replay".into(),
                "a".into(),
                "b".into(),
                "--values".into(),
            ],
        ] {
            assert_eq!(hive_replay(&a).code, 64);
        }
    }

    #[test]
    fn pf_list_statuses_and_text() {
        use crate::prefetch::container::tests::scca;
        let dir = std::env::temp_dir().join(format!("difiro-pf-list-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_string_lossy().into_owned();
        let run = |extra: &[&str]| {
            let mut a = vec!["pf-list".to_string()];
            a.extend(extra.iter().map(|x| x.to_string()));
            pf_list(&a)
        };
        let empty = run(&[&d]);
        std::fs::write(
            dir.join("CMD.EXE-11111111.pf"),
            scca(30, "CMD.EXE", 0x1111_1111, 300),
        )
        .unwrap();
        std::fs::write(
            dir.join("CMD.EXE-22222222.pf"),
            scca(30, "CMD.EXE", 0x2222_2222, 300),
        )
        .unwrap();
        let ok = run(&[&d]);
        std::fs::write(dir.join("zly.pf"), vec![0x41; 300]).unwrap();
        let bad = run(&[&d]);
        let missing = run(&[&format!("{d}/brak")]);
        std::fs::remove_dir_all(&dir).unwrap();
        let got: Vec<_> = [&empty, &ok, &bad, &missing]
            .iter()
            .map(|r| (r.status, r.code))
            .collect();
        assert_eq!(
            got,
            [("empty", 6), ("ok", 0), ("anomalies", 6), ("anomalies", 6)]
        );
        assert_eq!(run(&[]).code, 64);
        assert_eq!(run(&["--all"]).code, 64);
        let t = pf_list_text(&ok);
        assert!(
            t.contains("Identities (name and path hash): 2, names: 1"),
            "{t}"
        );
        assert!(t.contains("CMD.EXE\t0x11111111\t1\t—\r\n"), "{t}");
        assert!(
            t.contains("Same name, different paths, not merged: CMD.EXE"),
            "{t}"
        );
        assert!(t.lines().all(|l| !l.ends_with('\r')) && t.contains("\r\n"));
        let t = pf_list_text(&bad);
        assert!(t.contains("zly.pf [source_unread]"), "{t}");
        assert!(pf_list_text(&run(&[])).contains("No Prefetch file list."));
    }
}

pub const EV_HEADER_USAGE: &str = "ev-header EVTX_FILE";
pub const ESE_HEADER_USAGE: &str = "ese-header DATABASE_COPY [COMPANION_FOLDER]";
pub const ESE_TABLES_USAGE: &str = "ese-tables DATABASE_COPY [EXPECTED.json]";
pub const SRUM_IDS_USAGE: &str = "srum-ids DATABASE_COPY";
pub const SRUM_NET_USAGE: &str = "srum-net DATABASE_COPY [--rows]";
pub const SRUM_APP_USAGE: &str = "srum-app DATABASE_COPY [--rows]";
pub const SRUM_ENERGY_USAGE: &str = "srum-energy DATABASE_COPY [--rows]";
pub const SRUM_AGG_USAGE: &str = "srum-agg DATABASE_COPY [--per record|hour|day]";
pub const SRUM_IFACE_USAGE: &str =
    "srum-iface DATABASE_COPY [--system SYSTEM_COPY] [--software SOFTWARE_COPY]";
pub const EV_CHUNKS_USAGE: &str = "ev-chunks EVTX_FILE [--chunks]";
pub const EV_RECORDS_USAGE: &str = "ev-records EVTX_FILE [--records]";
pub const EV_XML_USAGE: &str = "ev-xml EVTX_FILE [--records]";
pub const EV_EVENTS_USAGE: &str = "ev-events EVTX_FILE [--records]";
pub const EV_SCRIPTBLOCKS_USAGE: &str = "ev-scriptblocks EVTX_FILE [--parts] [--redact RULES.json]";
pub const EV_ACCOUNTS_USAGE: &str = "ev-accounts EVTX_FILE [--all]";
pub const EV_RULES_USAGE: &str = "ev-rules RULES.json";
pub const EV_MATCH_USAGE: &str = "ev-match EVTX_FILE RULES.json [--all]";
pub const EV_WINDOW_USAGE: &str = "ev-window EVTX_FILE FROM TO [--records]";
pub const EV_REPORT_USAGE: &str = "ev-report EVTX_FILE RULES.json NEW_REPORT.html";
pub const EV_PLAN_USAGE: &str = "ev-plan FROM TO CHANNEL [CHANNEL ...]";
pub const ACC_LIVE_USAGE: &str = "acc-live";
pub const EV_PAIR_USAGE: &str = "ev-pair ORIGINAL_COPY EXPORT [--all]";

fn ev_reply<T>(
    usage: &str,
    r: Option<crate::Result<T>>,
    state: fn(&T) -> &'static str,
) -> Reply<T> {
    let mut reply = Reply {
        status: "usage",
        code: 64,
        error: Some(usage.into()),
        result: None,
        report_sha256: None,
        report_manifest_sha256: None,
        report_note: None,
        report_error: None,
    };
    let Some(r) = r else {
        return reply;
    };
    (reply.status, reply.code) = match &r {
        Ok(v) if state(v) == "ok" => ("ok", 0),
        Ok(v) if state(v) == "rejected" => ("rejected", 4),
        Ok(v) => (state(v), 6),
        Err(Error::Io(_)) => ("io_error", 3),
        Err(_) => ("rejected", 4),
    };
    reply.error = r.as_ref().err().map(ToString::to_string);
    reply.result = r.ok();
    reply
}

/// `cmd PATH [flag]`: the path and whether the flag was given.
fn ev_args<'a>(a: &'a [String], cmd: &str, flag: &str) -> Option<(&'a Path, bool)> {
    match a {
        [c, p] if c == cmd => Some((Path::new(p), false)),
        [c, p, f] if c == cmd && !flag.is_empty() && f == flag => Some((Path::new(p), true)),
        _ => None,
    }
}

/// EV-03. Header of one EVTX copy. 0 ok; 6 anomalies (checksum, unknown
/// version, fields); 4 rejected (no or damaged signature, header too short).
pub fn ev_header(a: &[String]) -> Reply<crate::evtx::report::HeaderReport> {
    ev_reply(
        EV_HEADER_USAGE,
        ev_args(a, "ev-header", "").map(|(p, _)| crate::evtx::report::header(p)),
        |h| h.state,
    )
}

pub const WEB_DB_USAGE: &str = "web-db DATABASE_COPY";

/// WEB-02. An SQLite database copy with its -wal, -shm and -journal files,
/// read as a base view and a committed view (base plus committed WAL
/// frames), with row counts and rowid differences and no row values.
/// 0 ok; 6 anomalies (damaged tree, invalid WAL frame before current ones,
/// hot journal, page size mismatch, copy changed while read); 4 rejected
/// (not SQLite, not a file, too large); 3 read error.
pub fn web_db(a: &[String]) -> Reply<crate::sqlite::set::Report> {
    ev_reply(
        WEB_DB_USAGE,
        ev_args(a, "web-db", "").map(|(p, _)| crate::sqlite::set::inspect(p)),
        |r| r.state,
    )
}

mod indicators;
pub use indicators::{
    Accounting, Archive, Comparison, Hit, Inspection, Revision, Score, ScoreFilter, ScoreOutcome,
    TextComparison, TextOutcome, TextReason, indicator_account, indicator_archive, indicator_check,
    indicator_compare, indicator_edit, indicator_score, indicator_text,
};
mod scope;
pub use scope::scope;
mod chronology;
pub use chronology::chronology;

pub fn virt_service(a: &[String]) -> Reply<crate::virt::Review> {
    if a.first().is_some_and(|s| s == "virt-disk-id") {
        const ID_USAGE: &str = "virt-disk-id FILE.vhdx NEW.tsv RANGE.tsv RANGE_SHA256";
        let [_, disk, path, scope, pin] = a else {
            return usage_reply(ID_USAGE);
        };
        if ![disk, path, scope]
            .iter()
            .all(|s| crate::label(s) && !s.starts_with("--") && !s.contains('|'))
            || ![path, scope]
                .iter()
                .all(|s| s.to_ascii_lowercase().ends_with(".tsv"))
            || !crate::digest(&pin.to_ascii_lowercase())
        {
            return usage_reply(ID_USAGE);
        }
        let result = crate::virt::disk_id::collect(disk, path, scope, pin)
            .map(Box::new)
            .map(crate::virt::Review::DiskId);
        return ev_reply(ID_USAGE, Some(result), crate::virt::Review::state);
    }
    const USAGE: &str = "(virt-service | virt-features | virt-programs | virt-process | virt-wsl-profile) NEW.tsv RANGE.tsv RANGE_SHA256";
    let [cmd, path, scope, pin] = a else {
        return usage_reply(USAGE);
    };
    if !matches!(
        cmd.as_str(),
        "virt-service" | "virt-features" | "virt-programs" | "virt-process" | "virt-wsl-profile"
    ) || ![path, scope]
        .iter()
        .all(|p| crate::label(p) && !p.starts_with("--"))
        || !crate::digest(&pin.to_ascii_lowercase())
    {
        return usage_reply(USAGE);
    }
    let result = if cmd == "virt-wsl-profile" {
        crate::virt::Review::profile(path, scope, pin)
    } else if cmd == "virt-process" {
        crate::virt::Review::process(path, scope, pin)
    } else {
        (if cmd == "virt-programs" {
            crate::virt::programs::collect(path, scope, pin)
        } else if cmd == "virt-features" {
            crate::virt::features::collect(path, scope, pin)
        } else {
            crate::virt::service::collect(path, scope, pin)
        })
        .map(Box::new)
        .map(crate::virt::Review::Single)
    };
    ev_reply(USAGE, Some(result), crate::virt::Review::state)
}

pub fn virt_inventory(a: &[String]) -> Reply<crate::virt::Review> {
    const USAGE: &str = "virt-inventory (LIST.tsv|History|FILE_LIST|REGISTRATIONS.tsv|RECORD.tsv|PROFILE.tsv|LAB_RECORD.tsv|LOCATIONS.tsv|DISKS.tsv) SUMS RANGES RANGES_SUMS (list separator in quotes: |, History and client range at the end, WSL: measurement or measurement|measurement from disk-id.tsv, all profiles from wsl-native.tsv, profile|record|locations|disks from wsl.tsv|disks.tsv, Hyper-V: objects|files from hyperv.tsv or base.vhdx|child.vhdx from vhdx.tsv or 1–8 copies of VMCX and VHDX/AVHDX from vmcx.tsv or 1–4 Worker-Admin EVTX copies from worker.tsv or VMCX copies|Worker-Admin EVTX copies from vmcx.tsv|worker.tsv or objects|files|map|base|child from hyperv.tsv|vhdx.tsv, Sandbox: a .wsb copy or left.wsb|right.wsb from sandbox.tsv or copy.wsb|1–4 Worker-Admin EVTX copies from sandbox.tsv|worker.tsv, VMware: configurations|history from vmware.tsv or configurations|history|VMX excerpt from vmware.tsv|vmx.tsv, VirtualBox: VirtualBox.xml|Lab.vbox|VDI.tsv[|VDI prefix 472 B] from virtualbox.tsv or 1–8 copies of VirtualBox.xml, .vbox and VDI from vbox-native.tsv, QEMU: processes|links|QCOW2 v2/v3 fragments[|observation.tsv] from qemu.tsv or 1–8 QCOW2 copies and a process list from qcow-native.tsv, network configurations|events from network.tsv or VMCX and EVTX System copies from vmswitch.tsv, archive|current chronology from timeline.tsv, set index.tsv from virt-set.tsv) [--html NEW.html | --check REPORT.html REPORT_SHA256]";
    let [cmd, input, pin, scope, scope_pin, options @ ..] = a else {
        return usage_reply(USAGE);
    };
    let valid = |p: &String| crate::label(p) && !p.starts_with("--");
    if cmd != "virt-inventory" || !crate::virt::Review::valid(input, pin, scope, scope_pin) {
        return usage_reply(USAGE);
    }
    let output = match options {
        [] => None,
        [flag, path] if flag == "--html" && valid(path) => Some((path, None)),
        [flag, path, sum]
            if flag == "--check"
                && valid(path)
                && sum.len() == 64
                && sum.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            Some((path, Some(sum.as_str())))
        }
        _ => return usage_reply(USAGE),
    };
    let inspection = crate::virt::Review::read(input, pin, scope, scope_pin);
    let mut reply = ev_reply(USAGE, Some(inspection), |r| r.state());
    if let (Some((path, anchor)), Some(result)) = (output, reply.result.as_ref()) {
        match crate::report::derived(
            result,
            "Virtualization and WSL",
            result.state(),
            &result.summary(),
            Path::new(path),
            anchor,
        ) {
            Ok((page, manifest)) => {
                reply.report_sha256 = Some(page);
                reply.report_manifest_sha256 = Some(manifest);
            }
            Err(e) => {
                reply.status = "report_error";
                reply.code = 4;
                reply.report_error = Some(e.to_string());
            }
        }
    }
    reply
}

pub fn cloud_state(a: &[String]) -> Reply<crate::cloud::Report> {
    const USAGE: &str = "cloud-state ATTRIBUTES:TAG:SIZE:LOCAL[,SECOND_OBSERVATION] [--compare COPY.eml FILE_COPY_OR_-] [--html NEW.html | --check REPORT.html REPORT_SHA256]";
    let [cmd, input, options @ ..] = a else {
        return usage_reply(USAGE);
    };
    if cmd != "cloud-state" {
        return usage_reply(USAGE);
    }
    let valid = |p: &String| crate::label(p) && !p.starts_with("--");
    let (copies, options) = match options {
        [flag, eml, file, rest @ ..] if flag == "--compare" && valid(eml) && valid(file) => {
            (Some((eml, file)), rest)
        }
        _ => (None, options),
    };
    let output = match options {
        [] => None,
        [flag, path] if flag == "--html" && valid(path) => Some((path, None)),
        [flag, path, sum]
            if flag == "--check"
                && valid(path)
                && sum.len() == 64
                && sum.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            Some((path, Some(sum.as_str())))
        }
        _ => return usage_reply(USAGE),
    };
    let inspection = match copies {
        Some((eml, file)) => crate::cloud::compare(input, eml, file),
        None => crate::cloud::inspect(input),
    };
    let mut reply = ev_reply(USAGE, Some(inspection), |r| r.state);
    if let (Some((path, anchor)), Some(result)) = (output, reply.result.as_ref()) {
        match result.report(std::path::Path::new(path), anchor) {
            Ok((page, manifest)) => {
                reply.report_sha256 = Some(page);
                reply.report_manifest_sha256 = Some(manifest);
            }
            Err(e) => {
                reply.status = "report_error";
                reply.code = 4;
                reply.report_error = Some(e.to_string());
            }
        }
    }
    reply
}

pub fn mail_headers(a: &[String]) -> Reply<crate::mail::Inspection> {
    const USAGE: &str = "mail-headers (COPY.{eml,pst,ost,msg,mbox} | FOLDER.maildir | (COPY.{mbox,maildir,ntuser,software,tbp,bav} | addon-rules.json | extensions.json | manifest.json | AppxManifest.xml | emclient.appinstaller) --store COPY_OR_LIST_SHA256 PROFILE.json PROFILE_SHA256 | PACKAGE (--outlook|--profile) MANIFEST_SHA256 PROFILE.json PROFILE_SHA256) [--html NEW.html | --check REPORT.html REPORT_SHA256]";
    let valid = |p: &String| {
        !p.trim().is_empty() && !p.starts_with("--") && !p.chars().any(char::is_control)
    };
    let [cmd, file, options @ ..] = a else {
        return usage_reply(USAGE);
    };
    if cmd != "mail-headers" || !valid(file) {
        return usage_reply(USAGE);
    }
    let (context, options) = match options {
        [flag, anchor, record, sum, tail @ ..]
            if matches!(flag.as_str(), "--outlook" | "--profile" | "--store")
                && crate::digest(&anchor.to_ascii_lowercase())
                && valid(record)
                && crate::digest(&sum.to_ascii_lowercase()) =>
        {
            (Some((flag, anchor, record, sum)), tail)
        }
        _ => (None, options),
    };
    let output = match options {
        [] => None,
        [flag, path] if flag == "--html" && valid(path) => Some((path, None)),
        [flag, path, sum]
            if flag == "--check"
                && valid(path)
                && sum.len() == 64
                && sum.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            Some((path, Some(sum.as_str())))
        }
        _ => return usage_reply(USAGE),
    };
    let path = std::path::Path::new(file);
    let package = context
        .filter(|(flag, ..)| *flag != "--store")
        .map(|_| path);
    let inspection = match context {
        Some((flag, anchor, record, sum)) if flag == "--store" => crate::mail::store::compare(
            path,
            &anchor.to_ascii_lowercase(),
            std::path::Path::new(record),
            &sum.to_ascii_lowercase(),
        ),
        Some((flag, anchor, record, sum)) => crate::mail::compare_profile(
            flag == "--profile",
            path,
            &anchor.to_ascii_lowercase(),
            std::path::Path::new(record),
            &sum.to_ascii_lowercase(),
        ),
        None => crate::mail::inspect(path),
    };
    let failure = match &inspection {
        Err(crate::Error::Io(e)) => match e.kind() {
            std::io::ErrorKind::NotFound => Some("missing_copy"),
            std::io::ErrorKind::PermissionDenied => Some("access_denied"),
            _ => None,
        },
        _ => None,
    };
    let mut reply = ev_reply(USAGE, Some(inspection), crate::mail::Inspection::state);
    if let Some(reason) = failure {
        reply.status = reason;
    }
    if let (Some((path, anchor)), Some(result)) = (output, reply.result.as_ref()) {
        match result.report(std::path::Path::new(path), anchor, package) {
            Ok((page, manifest)) => {
                reply.report_sha256 = Some(page);
                reply.report_manifest_sha256 = Some(manifest);
            }
            Err(e) => {
                reply.status = "report_error";
                reply.code = 4;
                reply.report_error = Some(e.to_string());
            }
        }
    }
    reply
}

pub const WEB_PROFILE_USAGE: &str = "web-profile [--rules RULES.json] [--mail HOSTS.json] PROFILE_FOLDER [PROFILE_FOLDER ...] [--html NEW.html | --check REPORT.html REPORT_SHA256]";
pub const WEB_VISITS_USAGE: &str = "web-visits FOLDER_PROFILU [FOLDER_PROFILU ...]";
pub const WEB_DOWNLOADS_USAGE: &str = "web-downloads FOLDER_PROFILU [FOLDER_PROFILU ...]";
pub const WEB_LINK_USAGE: &str =
    "web-link SESJA SHA256_INDEKSU FOLDER_PROFILU [FOLDER_PROFILU ...]";

pub const WEB_COLUMNS_USAGE: &str =
    "web-columns [--rules RULES.json] [--rows] PROFILE_FOLDER [PROFILE_FOLDER ...]";
pub const WEB_CANARY_USAGE: &str = "web-canary CANARIES.txt TARGET [TARGET ...]";
pub const WEB_COOKIES_USAGE: &str =
    "web-cookies [--rules RULES.json] PROFILE_FOLDER [PROFILE_FOLDER ...]";
pub const WEB_LOGINS_USAGE: &str =
    "web-logins [--rules RULES.json] PROFILE_FOLDER [PROFILE_FOLDER ...]";

/// `cmd DIR [DIR ...]`: the folders in the order given.
fn web_dirs(a: &[String], cmd: &str) -> Option<Vec<std::path::PathBuf>> {
    match a {
        [c, rest @ ..]
            if c == cmd && !rest.is_empty() && !rest.iter().any(|x| x.starts_with("--")) =>
        {
            Some(rest.iter().map(std::path::PathBuf::from).collect())
        }
        _ => None,
    }
}

/// WEB-01. Browser profile folders as P1, P2, … in the order given:
/// family, browser, account, databases read through WEB-02 with their
/// schema versions. 0 ok; 6 anomalies (no browser files, mixed families,
/// newer schema, missing tables, duplicate or repeated profile, damaged
/// database); 4 rejected (not a folder); 3 read error.
pub fn web_profile(a: &[String]) -> Reply<crate::web::profile::Report> {
    let (args, output) = match a {
        [rest @ .., flag, path] if flag == "--html" => (rest, Some((path, None))),
        [rest @ .., flag, path, sha]
            if flag == "--check"
                && sha.len() == 64
                && sha.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            (rest, Some((path, Some(sha.as_str()))))
        }
        _ => (a, None),
    };
    if output.is_some_and(|(path, _)| {
        path.starts_with("--") || path.trim().is_empty() || path.chars().any(char::is_control)
    }) {
        return usage_reply(WEB_PROFILE_USAGE);
    }
    let mut rest = args;
    let mut extensions = None;
    let mut mail = None;
    if let [cmd, dirs @ ..] = rest
        && cmd == "web-profile"
    {
        rest = dirs;
        for (flag, slot) in [("--rules", &mut extensions), ("--mail", &mut mail)] {
            if let [key, path, dirs @ ..] = rest
                && key == flag
            {
                if path.trim().is_empty()
                    || path.starts_with("--")
                    || path.chars().any(char::is_control)
                {
                    return usage_reply(WEB_PROFILE_USAGE);
                }
                *slot = Some(std::path::Path::new(path));
                rest = dirs;
            }
        }
    } else {
        return usage_reply(WEB_PROFILE_USAGE);
    }
    if rest.is_empty()
        || rest
            .iter()
            .any(|d| d.starts_with("--") || d.trim().is_empty())
    {
        return usage_reply(WEB_PROFILE_USAGE);
    }
    let paths: Vec<_> = rest.iter().map(std::path::PathBuf::from).collect();
    let input = Some(crate::web::profile::classify_with_rules(
        &paths, extensions, mail,
    ));
    let mut reply = ev_reply(WEB_PROFILE_USAGE, input, |r| r.state);
    if let (Some((path, anchor)), Some(result)) = (output, reply.result.as_ref()) {
        match result.report(std::path::Path::new(path), anchor) {
            Ok((page, manifest)) => {
                reply.report_sha256 = Some(page);
                reply.report_manifest_sha256 = Some(manifest);
            }
            Err(e) => {
                reply.status = "report_error";
                reply.code = 4;
                reply.report_error = Some(e.to_string());
            }
        }
    }
    reply
}

/// WEB-08. Cookie and saved-login stores of the profile folders checked
/// against the allowed-columns set (built-in or `--zestaw`): columns with
/// the policy applied, unlisted and missing columns, and with `--wiersze`
/// the projected rows (metadata only). 0 ok; 6 anomalies (unlisted
/// column, newer schema, missing table, damaged store); 4 rejected (bad
/// set, not a folder); 3 read error.
pub fn web_columns(a: &[String]) -> Reply<crate::web::columns::Report> {
    let parsed = match a {
        [c, rest @ ..] if c == "web-columns" => {
            let mut set = None;
            let mut rows = false;
            let mut dirs = Vec::new();
            let mut it = rest.iter();
            let mut ok = true;
            while let Some(x) = it.next() {
                match x.as_str() {
                    "--rules" if set.is_none() => match it.next() {
                        Some(p) if !p.starts_with("--") => set = Some(std::path::PathBuf::from(p)),
                        _ => ok = false,
                    },
                    "--rows" if !rows => rows = true,
                    s if s.starts_with("--") => ok = false,
                    s => dirs.push(std::path::PathBuf::from(s)),
                }
            }
            (ok && !dirs.is_empty()).then_some((set, rows, dirs))
        }
        _ => None,
    };
    ev_reply(
        WEB_COLUMNS_USAGE,
        parsed.map(|(set, rows, dirs)| crate::web::columns::audit(set.as_deref(), &dirs, rows)),
        |r| r.state,
    )
}

/// WEB-09. Cookie metadata of the profile folders through the
/// allowed-columns set: domain, name, path, the creation, access, expiry
/// and update times in UTC with their raw value, unit and epoch, flags and
/// notes. Values are never read. 0 ok; 6 anomalies (unlisted column, newer
/// schema, time out of range, missing or damaged store); 4 rejected (bad
/// set, not a folder); 3 read error.
pub fn web_cookies(a: &[String]) -> Reply<crate::web::cookies::Report> {
    ev_reply(
        WEB_COOKIES_USAGE,
        web_set_dirs(a, "web-cookies")
            .map(|(set, dirs)| crate::web::cookies::read(set.as_deref(), &dirs)),
        |r| r.state,
    )
}

/// `cmd [--zestaw ZESTAW.json] DIR [DIR ...]`: the set and the folders.
fn web_set_dirs(
    a: &[String],
    cmd: &str,
) -> Option<(Option<std::path::PathBuf>, Vec<std::path::PathBuf>)> {
    let [c, rest @ ..] = a else {
        return None;
    };
    if c != cmd {
        return None;
    }
    let mut set = None;
    let mut dirs = Vec::new();
    let mut it = rest.iter();
    while let Some(x) = it.next() {
        match x.as_str() {
            "--rules" if set.is_none() => match it.next() {
                Some(p) if !p.starts_with("--") => set = Some(std::path::PathBuf::from(p)),
                _ => return None,
            },
            s if s.starts_with("--") => return None,
            s => dirs.push(std::path::PathBuf::from(s)),
        }
    }
    (!dirs.is_empty()).then_some((set, dirs))
}

/// WEB-10. Saved-login metadata of the profile folders through the
/// allowed-columns set: address, realm, form field names, the creation,
/// last use and password change times in UTC with their raw value, unit
/// and epoch, use count, kind of password encryption and the presence of a
/// user name, number of password notes. Passwords, user names and note
/// values are never read. 0 ok; 6 anomalies (unlisted column, newer
/// schema, time out of range, missing or damaged store); 4 rejected (bad
/// set, not a folder); 3 read error.
pub fn web_logins(a: &[String]) -> Reply<crate::web::logins::Report> {
    ev_reply(
        WEB_LOGINS_USAGE,
        web_set_dirs(a, "web-logins")
            .map(|(set, dirs)| crate::web::logins::read(set.as_deref(), &dirs)),
        |r| r.state,
    )
}

pub const WEB_SOURCES_USAGE: &str = "web-sources FOLDER_PROFILU [FOLDER_PROFILU ...]";

/// WEB-12. Profile sources without secrets: Chromium most visited sites
/// (`Top Sites`) and omnibox shortcuts (`Shortcuts`) with masked URLs,
/// extensions of Chromium (`Preferences`, `Secure Preferences`) and
/// Firefox (`extensions.json`) from a fixed list of fields with install
/// and update times; session files listed by name, size and time only.
/// 0 ok; 6 anomalies (newer schema, missing table, invalid JSON, time out
/// of range, repeated folder); 4 rejected (not a folder); 3 read error.
pub fn web_sources(a: &[String]) -> Reply<crate::web::sources::Report> {
    ev_reply(
        WEB_SOURCES_USAGE,
        web_dirs(a, "web-sources").map(|d| crate::web::sources::read(&d)),
        |r| r.state,
    )
}

pub const PS_HISTORY_USAGE: &str = "ps-history HISTORY_FILE [--lines] [--redact RULES.json]";

type Presented<T> = crate::pshist::redact::Presented<T>;

/// Takes one `--redakcja ZESTAW.json` pair out of the arguments. None when
/// the option has no value or is given twice.
fn redact_args(a: &[String]) -> Option<(Vec<String>, Option<std::path::PathBuf>)> {
    let mut rest = Vec::with_capacity(a.len());
    let mut set = None;
    let mut it = a.iter();
    while let Some(x) = it.next() {
        if x == "--redact" {
            let v = it.next()?;
            if set.replace(std::path::PathBuf::from(v)).is_some() {
                return None;
            }
        } else {
            rest.push(x.clone());
        }
    }
    Some((rest, set))
}

/// The redaction line of the PS text views.
fn redaction_text(s: &crate::pshist::redact::Summary) -> String {
    format!(
        "Redaction: rule set {} {} ({}, SHA-256 {}), withheld: {}{}\r\n",
        s.set.name,
        s.set.version,
        match s.set.origin {
            "builtin" => "built-in",
            _ => "from file",
        },
        s.set.sha256,
        s.withheld,
        if s.withheld_parts > 0 {
            format!(", 4104 parts: {}", s.withheld_parts)
        } else {
            String::new()
        }
    )
}

/// PS-01, PS-02. A PSReadLine history file (`<Host>_history.txt`): the
/// encoding (UTF-8, UTF-16 with or without a mark), bad sequences with
/// their offsets, line breaks, and commands joined by PSReadLine's rule
/// with line and byte ranges. `--lines` adds every line. 0 ok; 6 anomalies
/// (bad sequence, UTF-16 without a mark, cut continuation, missing final
/// line break); 4 rejected (not a file, too large, bad redaction set); 3
/// read error. PS-05: commands with a word of the redaction set (built-in
/// or `--redakcja`) are shown as a marker, without their SHA-256.
pub fn ps_history(a: &[String]) -> Reply<Presented<crate::pshist::history::HistoryReport>> {
    use crate::pshist::{history, redact};
    let r = redact_args(a).and_then(|(rest, set)| {
        let (p, all) = ev_args(&rest, "ps-history", "--lines")?;
        let p = p.to_path_buf();
        Some((|| {
            let set = redact::load(set.as_deref())?;
            let mut report = history::history(&p, all)?;
            let redaction = redact::history(&mut report, &set);
            Ok(Presented { report, redaction })
        })())
    });
    ev_reply(PS_HISTORY_USAGE, r, |r| r.report.state)
}

/// The history reply as text. Lines end with CR LF. Command text is shown
/// on one line, a line break inside a command as ⏎; it is never run.
pub fn ps_history_text(reply: &Reply<Presented<crate::pshist::history::HistoryReport>>) -> String {
    let Some(p) = &reply.result else {
        return format!(
            "No PowerShell history description.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let r = &p.report;
    let enc = serde_json::to_value(r.encoding)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    let mut out = format!(
        "File: {}\r\nSHA-256: {}\r\nSize: {} B\r\nHost: {}\r\nEncoding: {}{}{}\r\n\
         Status: {}\r\nTime: not in the format, line order does not prove a date\r\n\r\n\
         Lines: {} (CRLF {}, LF {}, CR {}, no line end {}), empty outside commands: {}\r\n\
         Invalid sequences: {}\r\n\
         Commands: {} (multi-line: {}, incomplete: {})\r\n",
        r.source,
        r.sha256,
        r.size,
        r.host_name.as_deref().unwrap_or("not determined"),
        enc,
        if r.bom {
            ", with a byte order mark"
        } else {
            ""
        },
        if r.encoding_guessed {
            ", recognized without a byte order mark"
        } else {
            ""
        },
        match r.state {
            "ok" => "matches the format description",
            _ => "deviations, see notes",
        },
        r.line_count,
        r.endings.crlf,
        r.endings.lf,
        r.endings.cr,
        r.endings.none,
        r.blank_lines,
        r.bad_sequences,
        r.command_count,
        r.multiline_commands,
        r.incomplete_commands,
    );
    out.push_str(&redaction_text(&p.redaction));
    ev_findings(&mut out, "Notes", &r.findings);
    if !r.commands.is_empty() {
        out.push_str("\r\nNo.\tLines\tBytes\tSHA-256\tCommand\r\n");
        for c in &r.commands {
            out.push_str(&format!(
                "{}\t{}-{}\t{}-{}\t{}\t{}{}\r\n",
                c.index,
                c.first_line,
                c.last_line,
                c.byte_start,
                c.byte_end,
                c.sha256,
                c.text.replace('\n', " ⏎ "),
                if c.complete { "" } else { " [incomplete]" },
            ));
        }
    }
    out
}

pub const PS_LINK_USAGE: &str =
    "ps-link HISTORY_FILE EVTX_FILE [EVTX_FILE ...] [--redact RULES.json]";

/// PS-04. A PSReadLine history set against complete 4104 script blocks of
/// one or more EVTX copies. Same texts form groups; a pair is named only
/// when one command and one block share a text, and no history command is
/// given a time. 0 ok; 6 an input has anomalies; 3 read error; 4 rejected.
/// PS-05: digests of commands and groups whose text holds a word of the
/// redaction set are withheld; the comparison itself uses the full texts.
pub fn ps_link(a: &[String]) -> Reply<Presented<crate::pshist::link::LinkReport>> {
    use crate::pshist::redact;
    let r = redact_args(a).and_then(|(args, set)| match args.as_slice() {
        [c, h, rest @ ..] if c == "ps-link" && !rest.is_empty() => {
            let ev: Vec<&Path> = rest.iter().map(Path::new).collect();
            Some(redact::load(set.as_deref()).and_then(|set| redact::link(Path::new(h), &ev, &set)))
        }
        _ => None,
    });
    ev_reply(PS_LINK_USAGE, r, |r| r.report.state)
}

/// The link reply as text, CR LF. Command texts are not repeated: commands
/// are named by number and SHA-256.
pub fn ps_link_text(reply: &Reply<Presented<crate::pshist::link::LinkReport>>) -> String {
    let Some(p) = &reply.result else {
        return format!(
            "PowerShell history not linked to the channel.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let r = &p.report;
    let mut out = format!(
        "History: {} (SHA-256 {}, commands {})\r\n",
        r.history.source, r.history.sha256, r.history.command_count
    );
    for (i, c) in r.channels.iter().enumerate() {
        out.push_str(&format!(
            "Channel {}: {} (SHA-256 {}, complete blocks {} of {})\r\n",
            i + 1,
            c.source,
            c.sha256,
            c.complete,
            c.blocks_total
        ));
    }
    out.push_str(&format!(
        "Status: {}\r\nTime of history commands: not assigned; the candidate time is the time of event 4104\r\n\r\n\
         Groups with the same text: {} (only candidate: {}, ambiguous: {})\r\n\
         Only in history: {}, only in the channel: {}, order conflicts: {}\r\n",
        match r.state {
            "ok" => "sources without deviations",
            _ => "deviations in the sources, see notes",
        },
        r.groups_total,
        r.single,
        r.ambiguous,
        r.history_only,
        r.channel_only,
        r.order_conflicts,
    ));
    out.push_str(&redaction_text(&p.redaction));
    ev_findings(&mut out, "Notes", &r.findings);
    if !r.groups.is_empty() {
        out.push_str("\r\nGroup\tRelation\tMatch\tCommands\t4104 blocks\tCandidate time\r\n");
        for g in &r.groups {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\r\n",
                g.index,
                match g.relation {
                    "single" => "only candidate",
                    _ => "ambiguous, no pair",
                },
                match g.matched_by {
                    "exact" => "exact",
                    _ => "after normalization",
                },
                g.history_commands
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
                g.blocks
                    .iter()
                    .map(|b| format!("{}:{}", b.channel + 1, b.script_block_id))
                    .collect::<Vec<_>>()
                    .join(","),
                g.candidate_time.as_deref().unwrap_or("—"),
            ));
        }
    }
    out
}

pub const WEB_SECRET_SUMS_USAGE: &str =
    "web-secret-sums PROFILE_FOLDER [PROFILE_FOLDER ...] NEW_MANIFEST.json";
pub const WEB_SECRET_CHECK_USAGE: &str = "web-secret-check MANIFEST.json MANIFEST_SHA256";

/// WEB-11. SHA-256 of the secret stores of the profile folders (cookies,
/// saved logins, autofill, `Local State`, Firefox keys and logins, with
/// their SQLite companions), without a copy of their content, written to a
/// new manifest that states `copied: false`. 0 ok; 6 anomalies (store
/// locked or unreadable, changed while hashed, no secret store, repeated
/// folder); 4 rejected (not a folder, manifest exists); 3 read error.
pub fn web_secret_sums(a: &[String]) -> Reply<crate::web::secret_sums::Report> {
    let parsed = match web_dirs(a, "web-secret-sums") {
        Some(mut d) if d.len() >= 2 => d.pop().map(|out| (d, out)),
        _ => None,
    };
    ev_reply(
        WEB_SECRET_SUMS_USAGE,
        parsed.map(|(d, out)| crate::web::secret_sums::sums(&d, &out)),
        |r| r.state,
    )
}

/// WEB-11. Recomputation of a secret-sums manifest accepted only with its
/// own SHA-256: every store `match`, `differs`, `size_differs`, `missing`
/// or `unreadable`. 0 all match; 6 differences; 4 rejected (manifest hash
/// differs, manifest breaks the rules); 3 read error.
pub fn web_secret_check(a: &[String]) -> Reply<crate::web::secret_sums::CheckReport> {
    let parsed = match a {
        [c, m, h] if c == "web-secret-check" && !m.starts_with("--") && !h.starts_with("--") => {
            Some((std::path::PathBuf::from(m), h.clone()))
        }
        _ => None,
    };
    ev_reply(
        WEB_SECRET_CHECK_USAGE,
        parsed.map(|(m, h)| crate::web::secret_sums::check(&m, &h)),
        |r| r.state,
    )
}

/// WEB-08. Canary scan of files and folders: none of the known synthetic
/// secret values of the canary file may occur in any form (UTF-8, UTF-16,
/// hex, Base64, percent, JSON escapes) or file name. 0 clean; 6 leak or
/// incomplete scan; 4 rejected (bad canary file); 3 read error.
pub fn web_canary(a: &[String]) -> Reply<crate::web::canary::Report> {
    let parsed = match a {
        [c, k, rest @ ..]
            if c == "web-canary"
                && !rest.is_empty()
                && !k.starts_with("--")
                && !rest.iter().any(|x| x.starts_with("--")) =>
        {
            Some((
                std::path::PathBuf::from(k),
                rest.iter()
                    .map(std::path::PathBuf::from)
                    .collect::<Vec<_>>(),
            ))
        }
        _ => None,
    };
    ev_reply(
        WEB_CANARY_USAGE,
        parsed.map(|(k, t)| crate::web::canary::scan(&k, &t)),
        |r| r.state,
    )
}

/// WEB-03. Chromium visits of the profile folders, one record per visit,
/// keys prefixed with the profile ID, UTC times, transitions and sources;
/// secret-bearing URL values replaced. 0 ok; 6 anomalies (missing History,
/// tables or columns, address or time missing, newer schema, damaged
/// database); 4 rejected (not a folder); 3 read error.
pub fn web_visits(a: &[String]) -> Reply<crate::web::visits::Report> {
    ev_reply(
        WEB_VISITS_USAGE,
        web_dirs(a, "web-visits").map(|d| crate::web::visits::read(&d)),
        |r| r.state,
    )
}

/// WEB-04. Chromium downloads of the profile folders, one record per
/// download with its ordered URL chain, state, completion and the reasons
/// it is not complete, kept apart from redirects; secret-bearing URL
/// values replaced. 0 ok; 6 anomalies (missing History or tables, broken
/// or orphan chain, unknown codes, invalid times, record claiming
/// completion against its own fields); 4 rejected (not a folder); 3 read
/// error.
pub fn web_downloads(a: &[String]) -> Reply<crate::web::downloads::Report> {
    ev_reply(
        WEB_DOWNLOADS_USAGE,
        web_dirs(a, "web-downloads").map(|d| crate::web::downloads::read(&d)),
        |r| r.state,
    )
}

/// WEB-07. Download records of the profile folders linked with the file
/// copies of a collect session, checked first against the separately kept
/// SHA-256 of its index. Only an equal SHA-256 confirms a link; a name
/// alone is a candidate. 0 ok; 6 anomalies (same path with another hash or
/// size, anomalies of the records); 4 rejected (session forged, changed or
/// unbound, not a folder); 3 read error.
pub fn web_link(a: &[String]) -> Reply<crate::web::link::Report> {
    let r = match a {
        [c, s, h, rest @ ..]
            if c == "web-link" && !rest.is_empty() && !a.iter().any(|x| x.starts_with("--")) =>
        {
            let dirs: Vec<_> = rest.iter().map(std::path::PathBuf::from).collect();
            Some(crate::web::link::link(Path::new(s), h, &dirs))
        }
        _ => None,
    };
    ev_reply(WEB_LINK_USAGE, r, |r| r.state)
}

/// SR-01. State of an ESE database copy and completeness of the logs and
/// checkpoint next to it. 0 ok; 6 anomalies (log gap, foreign or damaged
/// log, checksum, shadow, copy changed while read); 4 rejected (not ESE,
/// header too short, not a file, missing folder); 3 read error.
pub fn ese_header(a: &[String]) -> Reply<crate::ese::logs::Report> {
    let r = match a {
        [c, p] if c == "ese-header" => Some(crate::ese::logs::inspect(Path::new(p), None)),
        [c, p, d] if c == "ese-header" => {
            Some(crate::ese::logs::inspect(Path::new(p), Some(Path::new(d))))
        }
        _ => None,
    };
    ev_reply(ESE_HEADER_USAGE, r, |h| h.state)
}

/// SR-02. Catalog of an ESE database copy: tables, columns, indexes and
/// row counts, compared with a versioned list of expected tables. A table
/// absent from a fully read catalog is "missing"; one present with no rows
/// is "present_empty". 0 ok; 6 anomalies (damaged or foreign page, cycle,
/// unreadable catalog record, copy changed while read); 4 rejected (not
/// ESE, invalid expected list, not a file); 3 read error.
pub fn ese_tables(a: &[String]) -> Reply<crate::ese::tables::Report> {
    let r = match a {
        [c, p] if c == "ese-tables" => Some(crate::ese::tables::inspect(Path::new(p), None)),
        [c, p, e] if c == "ese-tables" => Some(crate::ese::tables::inspect(
            Path::new(p),
            Some(Path::new(e)),
        )),
        _ => None,
    };
    ev_reply(ESE_TABLES_USAGE, r, |h| h.state)
}

/// SR-03 and SR-04. The SruDbIdMapTable of a SRUM database copy and how
/// AppId and UserId of its tables resolve: an index absent from the map
/// stays a raw number, a user without a SID is attributed to nobody. 0 ok;
/// 6 partial (undecoded or unresolved values, map missing) or anomalies
/// (duplicate index, damaged page, columns not as documented, copy changed
/// while read); 4 rejected (not ESE, not a file); 3 read error.
pub fn srum_ids(a: &[String]) -> Reply<crate::ese::srum::Report> {
    ev_reply(
        SRUM_IDS_USAGE,
        ev_args(a, "srum-ids", "").map(|(p, _)| crate::ese::srum::inspect(p)),
        |h| h.state,
    )
}

/// SR-05/SR-06. Bytes per direction and connection times of a SRUM
/// database copy. 0 only when both tables and the map were read whole.
pub fn srum_net(a: &[String]) -> Reply<crate::ese::srum_net::Report> {
    ev_reply(
        SRUM_NET_USAGE,
        ev_args(a, "srum-net", "--rows").map(|(p, all)| crate::ese::srum_net::inspect(p, all)),
        |h| h.state,
    )
}

/// SR-07. Application resource use of a SRUM database copy, foreground
/// and background apart. 0 only when the table and the map were read whole.
pub fn srum_app(a: &[String]) -> Reply<crate::ese::srum_app::Report> {
    ev_reply(
        SRUM_APP_USAGE,
        ev_args(a, "srum-app", "--rows").map(|(p, all)| crate::ese::srum_app::inspect(p, all)),
        |h| h.state,
    )
}

/// SR-08. Energy, long-term energy, push notification and Energy
/// Estimator records of a SRUM database copy, each table apart, and an
/// inventory of all its tables. 0 only when the four tables and the map
/// were read whole.
pub fn srum_energy(a: &[String]) -> Reply<crate::ese::srum_energy::Report> {
    ev_reply(
        SRUM_ENERGY_USAGE,
        ev_args(a, "srum-energy", "--rows")
            .map(|(p, all)| crate::ese::srum_energy::inspect(p, all)),
        |h| h.state,
    )
}

/// SR-09. Interfaces and profiles of the SRUM network rows matched to the
/// SYSTEM and SOFTWARE copies. 0 only when both copies were given and read
/// whole and both tables were read; 6 partial or anomalies; 4 rejected;
/// 3 when the database copy cannot be read.
pub fn srum_iface(a: &[String]) -> Reply<crate::ese::srum_iface::Report> {
    let parsed = match a {
        [c, p, rest @ ..] if c == "srum-iface" && rest.len() % 2 == 0 => {
            let (mut system, mut software, mut ok) = (None, None, true);
            for pair in rest.chunks(2) {
                let slot = match pair[0].as_str() {
                    "--system" => &mut system,
                    "--software" => &mut software,
                    _ => {
                        ok = false;
                        break;
                    }
                };
                if slot.is_some() {
                    ok = false;
                    break;
                }
                *slot = Some(Path::new(&pair[1]));
            }
            ok.then_some((Path::new(p), system, software))
        }
        _ => None,
    };
    ev_reply(
        SRUM_IFACE_USAGE,
        parsed.map(|(p, sys, soft)| crate::ese::srum_iface::inspect(p, sys, soft)),
        |h| h.state,
    )
}

/// SR-10. The SRUM network tables summed per interval (record, hour by
/// default, or day) and per interface; 0 only when both tables were read
/// whole and every check of the sums agrees.
pub fn srum_agg(a: &[String]) -> Reply<crate::ese::srum_agg::Report> {
    use crate::ese::srum_agg::{Period, inspect};
    let parsed = match a {
        [c, p] if c == "srum-agg" => Some((Path::new(p), Period::Hour)),
        [c, p, f, v] if c == "srum-agg" && f == "--per" => {
            Period::parse(v).map(|per| (Path::new(p), per))
        }
        _ => None,
    };
    ev_reply(
        SRUM_AGG_USAGE,
        parsed.map(|(p, per)| inspect(p, per)),
        |h| h.state,
    )
}

/// EV-04. Chunks and their checksums. 0 only when every chunk is whole.
pub fn ev_chunks(a: &[String]) -> Reply<crate::evtx::report::ChunksReport> {
    ev_reply(
        EV_CHUNKS_USAGE,
        ev_args(a, "ev-chunks", "--chunks").map(|(p, all)| crate::evtx::report::chunks(p, all)),
        |c| c.state,
    )
}

/// EV-05. Record sizes and numbering. 0 only when every record was read.
pub fn ev_records(a: &[String]) -> Reply<crate::evtx::report::RecordsReport> {
    ev_reply(
        EV_RECORDS_USAGE,
        ev_args(a, "ev-records", "--records").map(|(p, all)| crate::evtx::report::records(p, all)),
        |r| r.state,
    )
}

/// EV-06. Event XML from the templates. 0 only when every record was decoded
/// without notes; a missing template definition gives 6 and keeps the record.
pub fn ev_xml(a: &[String]) -> Reply<crate::evtx::report::XmlReport> {
    ev_reply(
        EV_XML_USAGE,
        ev_args(a, "ev-xml", "--records").map(|(p, all)| crate::evtx::report::xml(p, all)),
        |x| x.state,
    )
}

/// EV-07. System fields of each event: provider, event number, channel,
/// UTC time, record number, computer and user. 0 when every event has its
/// System fields and they agree with the record header; a write time that
/// differs from TimeCreated is only a remark.
pub fn ev_events(a: &[String]) -> Reply<crate::evtx::report::EventsReport> {
    ev_reply(
        EV_EVENTS_USAGE,
        ev_args(a, "ev-events", "--records").map(|(p, all)| crate::evtx::report::events(p, all)),
        |x| x.state,
    )
}

/// PS-03. PowerShell script blocks from event 4104, put together by
/// ScriptBlockId and MessageNumber. 0 when every block is complete; a
/// missing part, conflicting parts or unread records give 6.
/// PS-05: logical lines with a word of the redaction set (built-in or
/// `--redakcja`) are shown as a marker; the SHA-256 of such a block and the
/// texts and digests of its parts are withheld.
pub fn ev_scriptblocks(
    a: &[String],
) -> Reply<Presented<crate::evtx::scriptblock::ScriptBlocksReport>> {
    use crate::pshist::redact;
    let r = redact_args(a).and_then(|(rest, set)| {
        let (p, all) = ev_args(&rest, "ev-scriptblocks", "--parts")?;
        let p = p.to_path_buf();
        Some((|| {
            let set = redact::load(set.as_deref())?;
            let mut report = crate::evtx::scriptblock::scriptblocks(&p, all)?;
            let redaction = redact::blocks(&mut report, &set);
            Ok(Presented { report, redaction })
        })())
    });
    ev_reply(EV_SCRIPTBLOCKS_USAGE, r, |x| x.report.state)
}

/// ACC-04. Account changes from a Security log copy (4720, 4722, 4724,
/// 4726, 4732, 4738), metadata only: UTC time, account SID and the SID of
/// the account that made the change. 0 when every event has its SIDs and
/// UTC time; a missing or malformed SID, or unread records, give 6.
pub fn ev_accounts(a: &[String]) -> Reply<crate::evtx::accounts::AccountsReport> {
    ev_reply(
        EV_ACCOUNTS_USAGE,
        ev_args(a, "ev-accounts", "--all").map(|(p, all)| crate::evtx::accounts::accounts(p, all)),
        |x| x.state,
    )
}

/// EV-08. Checks a versioned rule file without any event log: every rule
/// with its SHA-256 and state. 0 all loaded; 6 some skipped (unsupported)
/// or invalid; 4 the file itself is refused (no name/version, not JSON).
pub fn ev_rules(a: &[String]) -> Reply<crate::evtx::rules::RuleSetReport> {
    ev_reply(
        EV_RULES_USAGE,
        ev_args(a, "ev-rules", "").map(|(p, _)| crate::evtx::rules::load(p).map(|s| s.report)),
        |x| x.state,
    )
}

/// EV-09. Applies a rule file to an event log copy: AND/OR/NOT, `1 of`,
/// `all of`, exclusions and null. 0 when every rule loaded and every
/// record was read; skipped rules give 6 ("partial").
pub fn ev_match(a: &[String]) -> Reply<crate::evtx::rules::MatchReport> {
    let r = match a {
        [c, p, rp] if c == "ev-match" => Some((Path::new(p), Path::new(rp), false)),
        [c, p, rp, f] if c == "ev-match" && f == "--all" => {
            Some((Path::new(p), Path::new(rp), true))
        }
        _ => None,
    };
    ev_reply(
        EV_MATCH_USAGE,
        r.map(|(p, rp, all)| crate::evtx::rules::match_file(p, rp, all)),
        |x| x.state,
    )
}

/// EV-10. Counts events of a log copy before, in and after a window
/// `[OD, DO)` given in RFC 3339 with an explicit zone (`Z` or `±GG:MM`).
/// 0 when every record has a usable time; records that cannot be placed
/// give 6; a wrong window (no zone, reversed, empty) gives 4 before any
/// file is read.
pub fn ev_window(a: &[String]) -> Reply<crate::evtx::window::WindowReport> {
    let r = match a {
        [c, p, s, e] if c == "ev-window" => Some((Path::new(p), s, e, false)),
        [c, p, s, e, f] if c == "ev-window" && f == "--records" => Some((Path::new(p), s, e, true)),
        _ => None,
    };
    ev_reply(
        EV_WINDOW_USAGE,
        r.map(|(p, s, e, all)| crate::evtx::window::count(p, s, e, all)),
        |x| x.state,
    )
}

pub fn ev_report(a: &[String]) -> Reply<crate::evtx::hitreport::HitReport> {
    let r = match a {
        [c, p, r, o] if c == "ev-report" => Some((Path::new(p), Path::new(r), Path::new(o))),
        _ => None,
    };
    ev_reply(
        EV_REPORT_USAGE,
        r.map(|(p, r, o)| crate::evtx::hitreport::write(p, r, o)),
        |x| x.state,
    )
}

/// EV-01. Plan of live channels in a time window, read only. 0 when every
/// channel is reachable (events in the window, an empty window or an empty
/// channel); a missing channel, a refusal or a service error gives 6; a
/// wrong window or channel list gives 4 before the service is asked.
pub fn ev_plan(a: &[String]) -> Reply<crate::evtx::plan::PlanReport> {
    let r = match a {
        [c, s, e, rest @ ..] if c == "ev-plan" && !rest.is_empty() => Some((s, e, rest)),
        _ => None,
    };
    ev_reply(
        EV_PLAN_USAGE,
        r.map(|(s, e, ch)| crate::evtx::plan::plan(s, e, ch)),
        |x| x.state,
    )
}

/// ACC-01, ACC-02. Local accounts and local groups of this Windows, read
/// live, metadata only. 0 when every list and SID was read; a failed list, a
/// missing SID, a RID that differs from its SID or no group with SID
/// S-1-5-32-544 gives 6; outside Windows 4.
pub fn acc_live(a: &[String]) -> Reply<crate::local_accounts::AccountsReport> {
    let r = match a {
        [c] if c == "acc-live" => Some(crate::local_accounts::report()),
        _ => None,
    };
    ev_reply(ACC_LIVE_USAGE, r, |x| x.state)
}

pub const CRED_FILES_USAGE: &str = "cred-files PROFILE_FOLDER";

/// CRED-01. Files of the Credentials and Vault stores of a profile with the
/// plain DPAPI header, metadata only. 0 every file was read; 6 a file or a
/// header was not; 4 not a profile; 3 the directory could not be read.
pub fn cred_files(a: &[String]) -> Reply<crate::cred::files::FilesReport> {
    let r = match a {
        [c, p] if c == "cred-files" && !p.starts_with("--") => {
            Some(crate::cred::files::report(Path::new(p)))
        }
        _ => None,
    };
    ev_reply(CRED_FILES_USAGE, r, |x| x.state)
}

pub const CRED_HEADER_USAGE: &str = "cred-header FILE";

/// CRED-02. The plain DPAPI header of one file. 0 read; 4 no readable
/// header; 3 the file could not be read.
pub fn cred_header(a: &[String]) -> Reply<crate::cred::files::HeaderReport> {
    let r = match a {
        [c, p] if c == "cred-header" && !p.starts_with("--") => {
            Some(crate::cred::files::header_report(Path::new(p)))
        }
        _ => None,
    };
    ev_reply(CRED_HEADER_USAGE, r, |x| x.state)
}

pub const LIVE_USAGE: &str = "live processes | live modules PID [START_FILETIME] | live connections | live services | live CATEGORY";

/// UI-20 to UI-23. Live view of the running system. Nothing is written to
/// disk. 0 complete; 6 some values could not be read; 4 no list.
pub fn live(a: &[String]) -> Reply<LiveView> {
    use crate::live;
    let words: Vec<&str> = a.iter().map(String::as_str).collect();
    let r = match words[..] {
        ["live", "processes"] => Some(live::processes().map(LiveView::Processes)),
        ["live", "connections"] => {
            Some(live::connections::connections().map(LiveView::Connections))
        }
        ["live", "services"] => Some(live::services::services().map(LiveView::Services)),
        ["live", "modules", pid, ref start @ ..] if start.len() < 2 => {
            let start = start.first().map(|t| t.parse::<u64>()).transpose();
            match (pid.parse::<u32>(), start) {
                (Ok(pid), Ok(start)) => {
                    Some(live::modules::modules(pid, start).map(LiveView::Modules))
                }
                _ => None,
            }
        }
        ["live", id] if live::page::find(live::page::split(id).0).is_some() => {
            Some(live::page::report(id).map(LiveView::Page))
        }
        _ => None,
    };
    ev_reply(LIVE_USAGE, r, LiveView::state)
}

pub const BYTES_SAVE_USAGE: &str = "bytes-save FILE OFFSET LENGTH NEW_FILE";

#[derive(Debug, Serialize)]
pub struct SavedBytes {
    pub source: String,
    pub offset: u64,
    pub length: u64,
    pub sha256: String,
    pub saved: String,
}

/// A part of a file as a new file. A shorter length than asked for means that
/// the file ended.
pub fn bytes_save(a: &[String]) -> Reply<SavedBytes> {
    use crate::live::disk::content;
    let r = match a {
        [_, source, at, len, to] => match (content::number(at), content::number(len)) {
            (Ok(offset), Ok(length)) => {
                let saved = content::save(Path::new(source), offset, length, Path::new(to));
                Some(
                    saved
                        .map_err(Error::Invalid)
                        .map(|(length, sha256)| SavedBytes {
                            source: source.clone(),
                            offset,
                            length,
                            sha256,
                            saved: to.clone(),
                        }),
                )
            }
            _ => None,
        },
        _ => None,
    };
    ev_reply(BYTES_SAVE_USAGE, r, |_| "ok")
}

pub const DELETED_SAVE_USAGE: &str =
    "deleted-save DRIVE ENTRY-SEQUENCE NEW_FILE [--stream NAME] | recycled-save ITEM NEW_FILE";

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum SavedDeleted {
    Record(crate::live::disk::recover::Recovered),
    Item(crate::live::disk::recover::Recycled),
}

/// The content of a deleted $MFT record or of a Recycle Bin item as a new file
/// on another volume.
pub fn deleted_save(a: &[String]) -> Reply<SavedDeleted> {
    use crate::live::disk::recover;
    let words: Vec<&str> = a.iter().map(String::as_str).collect();
    let record = |drive: &str, entry: &str, to: &str, stream: &str| {
        recover::entry(entry)
            .and_then(|entry| recover::save(drive, entry, stream, Path::new(to)))
            .map(SavedDeleted::Record)
    };
    let r = match words[..] {
        ["deleted-save", drive, entry, to] => Some(record(drive, entry, to, "")),
        ["deleted-save", drive, entry, to, "--stream", name] => {
            Some(record(drive, entry, to, name))
        }
        ["recycled-save", item, to] => {
            Some(recover::recycled(Path::new(item), Path::new(to)).map(SavedDeleted::Item))
        }
        _ => None,
    };
    let r = r.map(|r| r.map_err(Error::Invalid));
    ev_reply(DELETED_SAVE_USAGE, r, |saved| match saved {
        SavedDeleted::Record(r) => r.state,
        SavedDeleted::Item(i) => i.state,
    })
}

pub const CARVED_SAVE_USAGE: &str = "carved-save PLACE OFFSET SIGNATURE NEW_FILE [--set FILE|FOLDER] [--sha256 SHA256] | signatures-save NEW_FILE";

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum SavedCarved {
    File(Box<crate::live::disk::recover::Recovered>),
    Signatures { saved: String },
}

/// One file found by its signature as a new file, or the signatures of the
/// program as a file that can be edited.
pub fn carved_save(a: &[String]) -> Reply<SavedCarved> {
    let r = carved_save_of(a).map(|r| r.map_err(Error::Invalid));
    ev_reply(CARVED_SAVE_USAGE, r, |saved| match saved {
        SavedCarved::File(r) => r.state,
        SavedCarved::Signatures { .. } => "ok",
    })
}

fn carved_save_of(a: &[String]) -> Option<Result<SavedCarved, String>> {
    use crate::live::disk::carve;
    let words: Vec<&str> = a.iter().map(String::as_str).collect();
    if let ["signatures-save", to] = words[..] {
        let saved = to.to_owned();
        let done = carve::export(Path::new(to));
        return Some(done.map(|()| SavedCarved::Signatures { saved }));
    }
    let ["carved-save", place, offset, signature, to, options @ ..] = &words[..] else {
        return None;
    };
    let mut wanted = carve::Wanted {
        set: "",
        place,
        offset: carve::number(offset)?,
        signature,
        sha256: None,
    };
    let (pairs, []) = options.as_chunks::<2>() else {
        return None;
    };
    for pair in pairs {
        match *pair {
            ["--set", set] => wanted.set = set,
            ["--sha256", sum] => wanted.sha256 = Some(sum),
            _ => return None,
        }
    }
    let saved = carve::save(&wanted, Path::new(to));
    Some(saved.map(|r| SavedCarved::File(Box::new(r))))
}

pub const RULESET_USAGE: &str = "ruleset add FILE|FOLDER|ZIP [--name NAME] [--version VERSION] [--source TEXT] [--sha256 SHA256] [--store FOLDER] | ruleset use ID VERSION [--store FOLDER] | ruleset update [--automatic on|off] [--store FOLDER]";

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum RuleSet {
    Added(crate::live::disk::content::RulesAdded),
    Used {
        id: String,
        version: String,
        /// The version in use before.
        before: String,
    },
    Updated(crate::live::disk::content::RulesUpdated),
    /// Whether the window updates the shipped sets by itself.
    Automatic {
        automatic: bool,
    },
}

/// Keeps rules in the store of rule sets, puts another version in use or
/// updates the sets that come with the program.
pub fn ruleset(a: &[String]) -> Reply<RuleSet> {
    ev_reply(RULESET_USAGE, ruleset_of(a), |done| match done {
        RuleSet::Added(d) if !d.problems.is_empty() => "partial",
        RuleSet::Updated(d) if !d.problems.is_empty() => "partial",
        _ => "ok",
    })
}

fn ruleset_of(a: &[String]) -> Option<crate::Result<RuleSet>> {
    use crate::live::disk::content;
    let (mut wanted, mut store) = (content::RulesWanted::default(), content::rule_store());
    let (mut plain, mut words) = (Vec::new(), a.iter().skip(1));
    let mut automatic = None;
    while let Some(word) = words.next() {
        if !word.starts_with("--") {
            plain.push(word.as_str());
            continue;
        }
        let value = words.next()?.clone();
        match word.as_str() {
            "--automatic" => {
                automatic = Some(match value.as_str() {
                    "on" => true,
                    "off" => false,
                    _ => return None,
                });
            }
            "--store" => store = value.into(),
            "--name" => wanted.name = value,
            "--version" => wanted.version = value,
            "--source" => wanted.source = value,
            "--sha256" => wanted.sha256 = value,
            _ => return None,
        }
    }
    let alone = a.len() - 1 == plain.len() + 2 * usize::from(a.iter().any(|w| w == "--store"));
    let done =
        match (&plain[..], automatic) {
            (["update"], None) if alone => content::update_rules(&store).map(RuleSet::Updated),
            (["update"], Some(on)) => content::set_rules_automatic(&store, on)
                .map(|()| RuleSet::Automatic { automatic: on }),
            (["add", path], None) => {
                wanted.path = (*path).to_owned();
                content::add_rules(&store, &wanted).map(RuleSet::Added)
            }
            (["use", id, version], None) if alone => content::choose_rules(&store, id, version)
                .map(|before| RuleSet::Used {
                    id: (*id).to_owned(),
                    version: (*version).to_owned(),
                    before,
                }),
            _ => return None,
        };
    Some(done.map_err(Error::Invalid))
}

pub const TABLE_USAGE: &str = "table live|SESSION_DIR SHA256 CATEGORY[/TABLE]|modules[:PID] [--sort COLUMN[:desc]] [--filter TEXT] [--columns all|NAME,NAME] [--again MILLISECONDS] [--tsv]";

/// UI-24, UI-25. The table that the window shows, live or from a checked
/// session, in the order on screen. `--again` reads twice and marks the
/// changes. `--tsv` gives the export instead of JSON.
pub fn table(a: &[String]) -> Reply<TableView> {
    ev_reply(TABLE_USAGE, table_of(a), |t| t.grid.state())
}

#[derive(Debug, Serialize)]
pub struct TableView {
    #[serde(flatten)]
    pub grid: crate::grid::Grid,
    #[serde(skip)]
    pub tsv: Option<String>,
}

/// The report of a category, read now.
pub fn live_report(id: &str) -> crate::Result<serde_json::Value> {
    let (name, scope) = crate::live::page::split(id);
    if crate::live::page::find(name).is_some() {
        return crate::live::page::report(id);
    }
    let mut words = vec!["live".to_owned(), name.to_owned()];
    words.extend(
        scope
            .split(':')
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    );
    let reply = live(&words);
    let refused = || Error::Invalid(reply.error.clone().unwrap_or_else(|| "no reading".into()));
    let report = reply.result.as_ref().ok_or_else(refused)?;
    serde_json::to_value(report).map_err(|e| Error::Invalid(e.to_string()))
}

/// The tables of a report of `id`, in the order of the window.
pub fn report_grids(
    id: &str,
    report: &serde_json::Value,
    source: &crate::grid::Source,
) -> Option<Vec<crate::grid::Grid>> {
    let (name, scope) = crate::live::page::split(id);
    if let Some(page) = crate::live::page::find(name) {
        return Some(page.grids(report, scope, source));
    }
    crate::grid::catalog::grid(name, report, source.clone()).map(|g| vec![g])
}

/// One reading of a live category. `modules` needs a process.
pub fn live_grid(id: &str) -> crate::Result<crate::grid::Grid> {
    // "system/volumes" is a further table of a category.
    let (name, scope) = crate::live::page::split(id);
    let (name, table) = name.split_once('/').unwrap_or((name, ""));
    let whole = match scope {
        "" => name.to_owned(),
        _ => format!("{name}:{scope}"),
    };
    let report = live_report(&whole)?;
    let read = report["read_finished_utc"].as_str().unwrap_or_default();
    let read_utc = read.to_owned();
    let grids = report_grids(&whole, &report, &crate::grid::Source::Live { read_utc });
    grids
        .into_iter()
        .flatten()
        .find(|g| table.is_empty() || g.id == table)
        .ok_or_else(|| Error::Invalid(TABLE_USAGE.into()))
}

fn table_of(a: &[String]) -> Option<crate::Result<TableView>> {
    use crate::grid::{Look, Sort};
    let words: Vec<&str> = a.iter().map(String::as_str).collect();
    let (from, id, mut rest) = match &words[..] {
        ["table", "live", id, rest @ ..] => (None, *id, rest),
        ["table", dir, anchor, id, rest @ ..] => (Some((*dir, *anchor)), *id, rest),
        _ => return None,
    };
    let (mut sort, mut filter, mut columns, mut again, mut tsv) = (None, "", None, None, false);
    while let Some((flag, more)) = rest.split_first() {
        rest = match (*flag, more) {
            ("--tsv", _) => {
                tsv = true;
                more
            }
            ("--sort", [v, more @ ..]) => {
                sort = Some(*v);
                more
            }
            ("--filter", [v, more @ ..]) => {
                filter = v;
                more
            }
            ("--columns", [v, more @ ..]) => {
                columns = Some(*v);
                more
            }
            ("--again", [v, more @ ..]) if from.is_none() => {
                again = Some(v.parse::<u16>().ok()?);
                more
            }
            _ => return None,
        };
    }
    let known = ["connections", "processes", "services", "modules"];
    let name = id.split([':', '/']).next().unwrap_or_default();
    if !known.contains(&name) && crate::live::page::find(name).is_none() {
        return None;
    }
    Some((|| {
        let mut grid = match from {
            None => live_grid(id)?,
            Some((dir, anchor)) if crate::evidence::is_session(Path::new(dir)) => {
                crate::evidence::review(Path::new(dir), anchor)?
                    .grid(id)
                    .ok_or_else(|| Error::Invalid("Not collected in this session".into()))?
            }
            Some((dir, anchor)) => batch::review(Path::new(dir), anchor)?
                .grid(id)
                .ok_or_else(|| Error::Invalid(TABLE_USAGE.into()))?,
        };
        if let Some(ms) = again {
            std::thread::sleep(std::time::Duration::from_millis(ms.into()));
            grid = live_grid(id)?.follow(&grid);
        }
        let mut look = Look::of(&grid);
        look.filter = filter.to_owned();
        if let Some(names) = columns {
            let all = grid.columns.iter().map(|c| c.name);
            look.chosen = Some(if names == "all" {
                all.collect()
            } else {
                let known = |name: &str| {
                    let at = grid.column(name).map(|i| grid.columns[i].name);
                    at.ok_or_else(|| Error::Invalid(format!("Unknown column: {name}")))
                };
                names
                    .split(',')
                    .map(|n| known(n.trim()))
                    .collect::<Result<_, _>>()?
            });
        }
        if let Some(sort) = sort {
            let (name, descending) = match sort.strip_suffix(":desc") {
                Some(name) => (name, true),
                None => (sort, false),
            };
            let column = grid
                .column(name)
                .ok_or_else(|| Error::Invalid(format!("Unknown column: {name}")))?;
            look.sort = Some(Sort { column, descending });
        }
        let text = tsv.then(|| grid.tsv(&look));
        let shown = grid.shown(&look);
        grid.rows = shown.iter().map(|s| grid.rows[s.row].clone()).collect();
        Ok(TableView { grid, tsv: text })
    })())
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum LiveView {
    Processes(crate::live::Report),
    Modules(crate::live::modules::Report),
    Connections(crate::live::connections::Report),
    Services(crate::live::services::Report),
    Page(serde_json::Value),
}

impl LiveView {
    fn state(&self) -> &'static str {
        match self {
            Self::Processes(r) => r.state,
            Self::Modules(r) => r.state,
            Self::Connections(r) => r.state,
            Self::Services(r) => r.state,
            Self::Page(r) if r["state"] == "ok" => "ok",
            Self::Page(_) => "partial",
        }
    }
}

pub const EVIDENCE_USAGE: &str = "evidence plan | evidence collect [--profile quick|incident|full] [--categories ID,ID] [--only CATEGORY:PLACE] [--case NAME] [--operator NAME] [--folder DIR] [--originals on|off] | evidence check SESSION_DIR SHA256";

/// UI-28. The collection of the window. `plan` shows what it fills in.
/// 0 complete; 6 a part could not be read; 4 refused or changed.
pub fn evidence(a: &[String]) -> Reply<serde_json::Value> {
    ev_reply(EVIDENCE_USAGE, evidence_of(a), |v| match &v["state"] {
        s if s == "ok" => "ok",
        _ => "partial",
    })
}

fn evidence_of(a: &[String]) -> Option<crate::Result<serde_json::Value>> {
    use crate::evidence::{self, Setup};
    use serde_json::json;
    let words: Vec<&str> = a.iter().map(String::as_str).collect();
    let mut rest = match &words[..] {
        ["evidence", "plan"] => {
            return Some(Setup::suggested().and_then(|s| {
                Ok(json!({
                    "state": "ok",
                    "case_id": s.case_id,
                    "operator": s.operator,
                    "profile": s.profile,
                    "categories": s.categories,
                    "originals": s.originals,
                    "folder": s.folder,
                    "places": evidence::place::places(),
                    "profiles": evidence::profiles()?,
                    "available_categories": evidence::categories().collect::<Vec<_>>(),
                }))
            }));
        }
        ["evidence", "check", dir, anchor] => {
            return Some(evidence::review(Path::new(dir), anchor).map(|s| {
                let state = match s.index.whole(&s.start) {
                    true => "ok",
                    false => "partial",
                };
                json!({ "state": state, "start": s.start, "index": s.index })
            }));
        }
        ["evidence", "collect", rest @ ..] => rest,
        _ => return None,
    };
    let mut given = std::collections::BTreeMap::new();
    while let [flag, value, more @ ..] = rest {
        let known = [
            "--profile",
            "--categories",
            "--only",
            "--case",
            "--operator",
            "--folder",
            "--originals",
        ];
        if !known.contains(flag) || given.insert(*flag, *value).is_some() {
            return None;
        }
        rest = more;
    }
    if !rest.is_empty() {
        return None;
    }
    let mut setup = match Setup::suggested() {
        Ok(setup) => setup,
        Err(e) => return Some(Err(e)),
    };
    if let Some(id) = given.get("--profile") {
        let profile = evidence::profiles()
            .ok()?
            .into_iter()
            .find(|p| p.id == *id)?;
        let ready = |id: &&str| crate::category::readable(id);
        let ids = profile.categories.iter().filter(|id| ready(id));
        setup.categories = ids.map(|id| (*id).to_owned()).collect();
        setup.originals = profile.originals;
        setup.profile = profile.id;
    }
    if let Some(list) = given.get("--categories") {
        setup.categories = list.split(',').map(str::to_owned).collect();
        setup.profile = "custom".into();
    }
    if let Some(place) = given.get("--only") {
        let (id, scope) = place.split_once(':')?;
        setup.scopes.insert(id.to_owned(), scope.to_owned());
        if !given.contains_key("--profile") && !given.contains_key("--categories") {
            setup.categories = vec![id.to_owned()];
            setup.profile = "custom".into();
        }
    }
    for (flag, field) in [
        ("--case", &mut setup.case_id),
        ("--operator", &mut setup.operator),
    ] {
        if let Some(value) = given.get(flag) {
            *field = (*value).to_owned();
        }
    }
    if let Some(folder) = given.get("--folder") {
        setup.folder = folder.into();
    }
    match given.get("--originals") {
        None => {}
        Some(&"on") => setup.originals = true,
        Some(&"off") => setup.originals = false,
        Some(_) => return None,
    }
    let go = std::sync::atomic::AtomicBool::new(false);
    Some(
        evidence::collect(&setup, &go, &mut |_| ())
            .and_then(|done| Ok(serde_json::to_value(done)?)),
    )
}

pub const CRED_LIVE_USAGE: &str = "cred-live";

/// CRED-03. Credential Manager entries of the current user, metadata only.
/// 0 read with every secret zeroed; 6 the zeroing of a secret was not
/// confirmed; outside Windows 4.
pub fn cred_live(a: &[String]) -> Reply<crate::cred::live::LiveReport> {
    let r = match a {
        [c] if c == "cred-live" => Some(crate::cred::live::report()),
        _ => None,
    };
    ev_reply(CRED_LIVE_USAGE, r, |x| x.state)
}

pub const CRED_WINDOW_USAGE: &str = "cred-window FROM TO RULES.json [CRED_LIVE_RESULT.json]";

/// CRED-04. Entries written in the incident window marked by a versioned
/// rule set, live or from a saved `cred-live` result. 0 done (hits are
/// hints); 4 the window, the rules or the saved result were refused.
pub fn cred_window(a: &[String]) -> Reply<crate::cred::window::WindowReport> {
    let r = match a {
        [c, from, to, rules, rest @ ..] if c == "cred-window" && rest.len() < 2 => Some(
            crate::cred::window::report(from, to, Path::new(rules), rest.first().map(Path::new)),
        ),
        _ => None,
    };
    ev_reply(CRED_WINDOW_USAGE, r, |x| x.state)
}

pub const CRED_REFUSE_USAGE: &str = "cred-decrypt|cred-export OBJECT [--log FOLDER]";

/// CRED-05. Decryption and content export are always refused with code 4;
/// `--dziennik` records the refusal. 3 the record could not be written.
pub fn cred_refuse(a: &[String]) -> Reply<crate::cred::refusal::Refusal> {
    cred_refuse_from("cli", a)
}

/// The same refusal with the channel (`cli` or `gui`) named in the record.
pub fn cred_refuse_from(
    channel: &'static str,
    a: &[String],
) -> Reply<crate::cred::refusal::Refusal> {
    use crate::cred::refusal::{Action, refuse_action};
    let action = match a.first().map(String::as_str) {
        Some("cred-decrypt") => Some(Action::Decrypt),
        Some("cred-export") => Some(Action::Export),
        _ => None,
    };
    let r = match (action, a.get(1..).unwrap_or_default()) {
        (Some(x), [object]) if !object.starts_with("--") => {
            Some(refuse_action(x, object, channel, None))
        }
        (Some(x), [object, flag, dir]) if !object.starts_with("--") && flag == "--log" => {
            Some(refuse_action(x, object, channel, Some(Path::new(dir))))
        }
        _ => None,
    };
    let mut reply = ev_reply(CRED_REFUSE_USAGE, r, |x| x.state);
    if let Some(x) = &reply.result {
        reply.error = Some(format!(
            "CRED [{}]: {}",
            x.record.reason_code, x.record.reason
        ));
    }
    reply
}

pub const ACC_PROFILES_USAGE: &str = "acc-profiles SOFTWARE_COPY [--live-accounts]";

/// ACC-03. Profiles of the ProfileList key of a SOFTWARE copy, with
/// `--live-accounts` compared with the local accounts of this station
/// (Windows only). 0 the copy was read whole; 6 it was read in part or the
/// account reading gave nothing; 4 not a hive, no ProfileList or the
/// account comparison refused; 3 the copy could not be read.
pub fn acc_profiles(a: &[String]) -> Reply<crate::hive::profiles::Profiles> {
    let r = match a {
        [c, p] if c == "acc-profiles" && !p.starts_with("--") => Some((Path::new(p), false)),
        [c, p, f] if c == "acc-profiles" && !p.starts_with("--") && f == "--live-accounts" => {
            Some((Path::new(p), true))
        }
        _ => None,
    };
    ev_reply(
        ACC_PROFILES_USAGE,
        r.map(|(p, live)| crate::hive::profiles::profiles(p, live)),
        |x| x.state,
    )
}

/// The profiles reply as text. Lines end with CR LF.
pub fn acc_profiles_text(reply: &Reply<crate::hive::profiles::Profiles>) -> String {
    let Some(r) = &reply.result else {
        return format!(
            "No profile list.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let c = |k: &str| r.counts.get(k).copied().unwrap_or(0);
    let t = |v: &Option<crate::hive::header::Filetime>| match v {
        None => "none".to_string(),
        Some(f) => f
            .utc
            .clone()
            .unwrap_or_else(|| format!("none (raw {})", f.raw)),
    };
    let n = |v: Option<u32>| v.map_or("-".to_string(), |x| x.to_string());
    let mut out = format!(
        "User profiles: {}\r\nCopy: {}\r\nSHA-256: {}\r\n\
         Base block: {}; values: {}\r\nAccounts: {}\r\n\
         Profiles: {} (system {}, accounts {}, services {}, Entra {}, other {}, set aside .bak {})\r\n\
         With a local account: {}; without an account: {}; from outside this computer: {}\r\n{}\r\n",
        if r.state == "ok" {
            "whole copy read"
        } else {
            "copy read incompletely, see notes"
        },
        r.source,
        r.sha256,
        r.header_state,
        r.values_state,
        match &r.accounts_observed_utc {
            Some(o) => format!(
                "compared with the local accounts of this computer ({o}; prefixes {})",
                if r.machine_prefixes.is_empty() {
                    "-".to_string()
                } else {
                    r.machine_prefixes.join(", ")
                }
            ),
            None => "not compared (without --live-accounts)".to_string(),
        },
        c("profiles"),
        c("system"),
        c("account"),
        c("service"),
        c("cloud"),
        c("other"),
        c("backup"),
        c("local_account"),
        c("no_account"),
        c("not_local"),
        r.note,
    );
    if !r.findings.is_empty() {
        out.push_str("\r\nNotes:\r\n");
        for x in &r.findings {
            let mark = if x.kind == "anomaly" { "!" } else { "i" };
            out.push_str(&format!("[{mark}] {} ({})\r\n", x.text, x.code));
        }
    }
    for p in &r.profiles {
        out.push_str(&format!(
            "\r\nProfile: {}{}\r\nKind: {}; account: {}{}\r\nPath: {}\r\n\
             Loaded: {}\r\nUnloaded: {}\r\nKey saved: {}\r\n\
             Flags: {}; State: {}; FullProfile: {}; RefCount: {}\r\nSid: {}{}\r\n",
            p.key,
            if p.backup { " (set aside .bak)" } else { "" },
            p.kind,
            p.account,
            p.account_name
                .as_deref()
                .map_or(String::new(), |x| format!(" ({x})")),
            opt(&p.profile_image_path),
            t(&p.local_load_time),
            t(&p.local_unload_time),
            t(&p.last_written),
            n(p.flags),
            p.state.map_or("-".to_string(), |x| format!("0x{x:X}")),
            n(p.full_profile),
            n(p.ref_count),
            opt(&p.sid_value),
            match p.sid_value_matches {
                Some(true) => " (matches the key name)",
                Some(false) => " (DIFFERENT from the key name)",
                None => "",
            },
        ));
        if !p.notes.is_empty() {
            out.push_str(&format!("Notes: {}\r\n", p.notes.join(", ")));
        }
    }
    out
}

pub const MEM_MODULES_USAGE: &str = "mem-modules MODEL.json";

/// MEM-05. Modules of each process in an offline memory model: loader
/// list, pages of each module and the PE header at its base. 0 every list
/// complete and every module whole; 6 a list partial or unavailable, a
/// module not whole or anomalies (size mismatch, overlap, no header);
/// 4 the model refused; 3 a file could not be read.
pub fn mem_modules(a: &[String]) -> Reply<crate::mem::modules::ModulesReport> {
    let r = match a {
        [c, p] if c == "mem-modules" && !p.starts_with("--") => Some(Path::new(p)),
        _ => None,
    };
    ev_reply(
        MEM_MODULES_USAGE,
        r.map(crate::mem::modules::modules),
        |x| x.state,
    )
}

/// The paths of a memory command with a fixed number of files. A value
/// that looks like a flag is not a path.
fn mem_paths<'a, const N: usize>(a: &'a [String], command: &str) -> Option<[&'a Path; N]> {
    let (c, rest) = a.split_first()?;
    let rest: &[String; N] = rest.try_into().ok()?;
    (c == command && rest.iter().all(|p| !p.starts_with("--")))
        .then(|| rest.each_ref().map(Path::new))
}

pub const MEM_MAP_USAGE: &str = "mem-map IMAGE.json";

/// MEM-01. Physical ranges of an offline image: covered, missing, repeated
/// and outside the file. 0 the whole declared range is covered once and
/// lies in the file; 6 a gap, a conflict or a range outside the file;
/// 4 the manifest refused; 3 a file could not be read.
pub fn mem_map(a: &[String]) -> Reply<crate::mem::image::MapReport> {
    let r = mem_paths(a, "mem-map").map(|[i]| crate::mem::image::map(i));
    ev_reply(MEM_MAP_USAGE, r, |x| x.state)
}

pub const MEM_VIEW_USAGE: &str = "mem-view IMAGE.json PHYSICAL_ADDRESS LENGTH";

/// MEM-02. Bytes of a physical range with the file position of each part.
/// 0 every byte is in the image; 6 the range crosses a gap, which stays
/// without bytes; 4 refused; 3 a file could not be read.
pub fn mem_view(a: &[String]) -> Reply<crate::mem::image::ViewReport> {
    use crate::mem::image::{parse_address, view};
    let r = match a {
        [c, p, pa, len] if c == "mem-view" && !p.starts_with("--") => parse_address(pa)
            .zip(parse_address(len))
            .map(|(pa, len)| view(Path::new(p), pa, len)),
        _ => None,
    };
    ev_reply(MEM_VIEW_USAGE, r, |x| x.state)
}

pub const MEM_PROFILE_USAGE: &str = "mem-profile IMAGE.json PROFILE.json";

/// MEM-03. A structure profile against the build recorded in the image.
/// 0 compatible; 4 another build or a refused file; 3 a file could not be
/// read.
pub fn mem_profile(a: &[String]) -> Reply<crate::mem::profile::ProfileCheck> {
    let r = mem_paths(a, "mem-profile").map(|[i, p]| crate::mem::profile::check(i, p));
    ev_reply(MEM_PROFILE_USAGE, r, |x| x.state)
}

pub const MEM_PROCS_USAGE: &str = "mem-procs IMAGE.json PROFILE.json";

/// MEM-04. Process records found in physical memory, each with its offset.
/// 0 the whole image was searched; 6 with gaps or damaged records; 4 an
/// incompatible profile or a refused file; 3 a file could not be read.
pub fn mem_procs(a: &[String]) -> Reply<crate::mem::procview::ProcessReport> {
    let r = mem_paths(a, "mem-procs").map(|[i, p]| crate::mem::procview::processes(i, p));
    ev_reply(MEM_PROCS_USAGE, r, |x| x.state)
}

pub const MEM_TIMES_USAGE: &str = "mem-times IMAGE.json PROFILE.json";

/// MEM-06. Creation and exit times of the records of MEM-04, apart from
/// the time the image was observed. Codes as `mem-procs`.
pub fn mem_times(a: &[String]) -> Reply<crate::mem::procview::TimesReport> {
    let r = mem_paths(a, "mem-times").map(|[i, p]| crate::mem::procview::times(i, p));
    ev_reply(MEM_TIMES_USAGE, r, |x| x.state)
}

pub const MEM_EXPORT_USAGE: &str = "mem-export IMAGE.json PROFILE.json NEW_FOLDER";

/// MEM-07. The records of MEM-04 as a table and as JSON in a new folder,
/// read back and compared. 0 both hold the same records and gaps; 6 the
/// image itself has gaps; 4 refused, also when the folder exists.
pub fn mem_export(a: &[String]) -> Reply<crate::mem::export::ExportReport> {
    let r = mem_paths(a, "mem-export").map(|[i, p, o]| crate::mem::export::export(i, p, o));
    ev_reply(MEM_EXPORT_USAGE, r, |x| x.state)
}

pub const VOL_SYMBOLS_USAGE: &str = "vol-symbols IMAGE.json SYMBOLS.json";

/// VOL-01. A versioned local symbol file against the kernel identity in
/// the image. 0 the same identity; 4 a different or missing one, never an
/// empty process list; 3 a file could not be read.
pub fn vol_symbols(a: &[String]) -> Reply<crate::mem::symbols::SymbolCheck> {
    let r = mem_paths(a, "vol-symbols").map(|[i, p]| crate::mem::symbols::check(i, p));
    ev_reply(VOL_SYMBOLS_USAGE, r, |x| x.state)
}

pub const VOL_DTB_USAGE: &str = "vol-dtb IMAGE.json";

/// VOL-02. The page table base of the image: usable, absent from the
/// manifest or damaged, and the commands each case leaves available.
/// 0 usable; 6 absent or damaged; 4 refused; 3 not read.
pub fn vol_dtb(a: &[String]) -> Reply<crate::mem::xlate::DtbReport> {
    let r = mem_paths(a, "vol-dtb").map(|[i]| crate::mem::xlate::dtb(i));
    ev_reply(VOL_DTB_USAGE, r, |x| x.state)
}

pub const VOL_TRANSLATE_USAGE: &str =
    "vol-translate IMAGE.json ADDRESS [ADDRESS ...] [--dtb ADDRESS]";

/// VOL-03. Virtual addresses translated step by step. 0 every address has
/// a page in the image; 6 an address without one; 4 refused; 3 not read.
pub fn vol_translate(a: &[String]) -> Reply<crate::mem::xlate::TranslateReport> {
    use crate::mem::image::parse_address;
    let r = match a {
        [c, p, rest @ ..] if c == "vol-translate" && !p.starts_with("--") => {
            let (list, dtb) = match rest {
                [list @ .., flag, base] if flag == "--dtb" => (list, Some(parse_address(base))),
                list => (list, None),
            };
            let vas: Option<Vec<u64>> = list.iter().map(|v| parse_address(v)).collect();
            match (vas, dtb) {
                (Some(vas), None) if !vas.is_empty() => Some((p, vas, None)),
                (Some(vas), Some(Some(base))) if !vas.is_empty() => Some((p, vas, Some(base))),
                _ => None,
            }
        }
        _ => None,
    };
    ev_reply(
        VOL_TRANSLATE_USAGE,
        r.map(|(p, vas, dtb)| crate::mem::xlate::addresses(Path::new(p), &vas, dtb)),
        |x| x.state,
    )
}

pub const VOL_PROCS_USAGE: &str = "vol-procs IMAGE.json SYMBOLS.json [--pid N ...]";

/// VOL-04 and VOL-05. The linked process list walked both ways with a
/// limit, the parents and an optional PID filter. 0 a closed list; 6 a
/// broken link, a cycle or a PID that is not there; 4 other symbols or a
/// refused file; 3 a file could not be read.
pub fn vol_procs(a: &[String]) -> Reply<crate::mem::proclist::ListReport> {
    let r = match a {
        [c, i, s, rest @ ..]
            if c == "vol-procs" && !i.starts_with("--") && !s.starts_with("--") =>
        {
            hh_flags(rest)
                .filter(|o| o.images.is_none())
                .map(|o| (i, s, o.pids.iter().map(|&n| n.into()).collect::<Vec<u64>>()))
        }
        _ => None,
    };
    ev_reply(
        VOL_PROCS_USAGE,
        r.map(|(i, s, pids)| crate::mem::proclist::list(Path::new(i), Path::new(s), &pids)),
        |x| x.state,
    )
}

pub const VOL_COMPARE_USAGE: &str = "vol-compare IMAGE.json PROFILE.json SYMBOLS.json";

/// VOL-06. The records of MEM-04 against the list of VOL-04, each
/// difference with its range and a cause or the state unexplained. 0 no
/// unexplained difference; 6 with one, or with gaps; 4 refused.
pub fn vol_compare(a: &[String]) -> Reply<crate::mem::interp::InterpReport> {
    let r = mem_paths(a, "vol-compare").map(|[i, p, o]| crate::mem::interp::compare(i, p, o));
    ev_reply(VOL_COMPARE_USAGE, r, |x| x.state)
}

pub const MEM_REPORT_USAGE: &str =
    "mem-report IMAGE.json PROFILE.json NEW_REPORT.html [--symbols SYMBOLS.json]";

/// The MEM and VOL results of one image as a new, reproducible HTML page.
/// Codes as the weakest part; 4 also when the page would overwrite a file
/// or is not `.html`.
pub fn mem_report(a: &[String]) -> Reply<crate::mem::imagereport::ImageReport> {
    let path = |s: &String| !s.starts_with("--");
    let r = match a {
        [c, i, p, o] if c == "mem-report" && [i, p, o].into_iter().all(path) => {
            Some((i, p, None, o))
        }
        [c, i, p, o, flag, s]
            if c == "mem-report" && flag == "--symbols" && [i, p, o, s].into_iter().all(path) =>
        {
            Some((i, p, Some(Path::new(s)), o))
        }
        _ => None,
    };
    ev_reply(
        MEM_REPORT_USAGE,
        r.map(|(i, p, s, o)| {
            crate::mem::imagereport::write(Path::new(i), Path::new(p), s, Path::new(o))
        }),
        |x| x.state,
    )
}

fn findings_text(out: &mut String, f: &[crate::evtx::Finding]) {
    if !f.is_empty() {
        out.push_str("\r\nNotes:\r\n");
        for x in f {
            let mark = if x.kind == "anomaly" { "!" } else { "i" };
            out.push_str(&format!("[{mark}] {} ({})\r\n", x.text, x.code));
        }
    }
}

/// The MEM-05 reply as text. Lines end with CR LF.
pub fn mem_modules_text(reply: &Reply<crate::mem::modules::ModulesReport>) -> String {
    let Some(r) = &reply.result else {
        return format!(
            "No module list.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let c = |k: &str| r.counts.get(k).copied().unwrap_or(0);
    let mut out = format!(
        "Process modules from the memory model: {}\r\nModel: {} (SHA-256 {}; data {} SHA-256 {}; {})\r\n\
         Processes: {}; complete lists: {}, partial: {}, unavailable: {}\r\n\
         Modules: {}; whole: {}, partial: {}, not observed: {}; headers outside the list: {}\r\n{}\r\n",
        match r.state {
            "ok" => "complete lists, whole modules",
            "anomalies" => "deviations, see notes",
            _ => "incomplete, see notes",
        },
        r.source,
        r.sha256,
        r.data_file,
        r.data_sha256,
        if r.synthetic {
            "synthetic"
        } else {
            "not synthetic"
        },
        c("processes"),
        c("lists_complete"),
        c("lists_partial"),
        c("lists_unavailable"),
        c("modules"),
        c("modules_complete"),
        c("modules_partial"),
        c("modules_not_observed"),
        c("unlisted_headers"),
        r.note,
    );
    findings_text(&mut out, &r.findings);
    for p in &r.processes {
        out.push_str(&format!(
            "\r\nPID {} {} ({}-bit; access {}; list {})\r\n",
            p.pid,
            p.name,
            p.bitness,
            p.access,
            match p.list {
                "complete" => "complete",
                "partial" => "partial",
                _ => "unavailable",
            }
        ));
        for m in &p.modules {
            out.push_str(&format!(
                "  {:#x} +{:#x} {} [{}; header {}; pages present {}, not present {}, unknown {}]\r\n",
                m.base,
                m.size,
                m.path,
                m.state,
                m.header,
                m.pages.present,
                m.pages.absent,
                m.pages.unknown
            ));
        }
        for u in &p.unlisted {
            out.push_str(&format!(
                "  {:#x} header {} outside the list\r\n",
                u.va,
                u.format.unwrap_or("PE?")
            ));
        }
    }
    out
}

pub const HH_SCAN_USAGE: &str = "hh-scan MODEL.json [--images FOLDER] [--pid N ...]";

/// HH-01. Scope of the image comparison per process and module of an
/// offline memory model. 0 every process left by the filter completely in
/// scope; 6 any process or module not assessable, a PID not in the model
/// or nothing in scope; 4 the model refused; 3 a file could not be read.
pub fn hh_scan(a: &[String]) -> Reply<crate::mem::scope::ScanReport> {
    ev_reply(
        HH_SCAN_USAGE,
        hh_args(a, "hh-scan").map(|(p, o)| crate::mem::scope::scan(p, &o)),
        |x| x.state,
    )
}

/// `cmd MODEL.json [--obrazy FOLDER] [--pid N ...]`, each flag value once.
fn hh_args<'a>(a: &'a [String], cmd: &str) -> Option<(&'a Path, crate::mem::scope::Options<'a>)> {
    match a {
        [c, p, rest @ ..] if c == cmd && !p.starts_with("--") => {
            hh_flags(rest).map(|o| (Path::new(p), o))
        }
        _ => None,
    }
}

/// `[--obrazy FOLDER] [--pid N ...]`, each flag value once.
fn hh_flags(rest: &[String]) -> Option<crate::mem::scope::Options<'_>> {
    if !rest.len().is_multiple_of(2) {
        return None;
    }
    let mut o = crate::mem::scope::Options::default();
    for pair in rest.chunks(2) {
        match (pair[0].as_str(), pair[1].parse::<u32>()) {
            ("--images", _) if o.images.is_none() => o.images = Some(Path::new(&pair[1])),
            ("--pid", Ok(n)) if !o.pids.contains(&n) => o.pids.push(n),
            _ => return None,
        }
    }
    Some(o)
}

pub const HH_REPORT_USAGE: &str =
    "hh-report MODEL.json NEW_REPORT.html --images FOLDER [--pid N ...]";

/// HH-05. The comparison of HH-02 to HH-04 with every module sorted into
/// the groups zgodny, odchylenie and nieoceniony, written as a new,
/// reproducible HTML page. Codes as `hh-compare`; 4 also when the page
/// would overwrite a file or is not `.html`.
pub fn hh_report(a: &[String]) -> Reply<crate::mem::hhreport::HhReport> {
    let r = match a {
        [c, p, out, rest @ ..]
            if c == "hh-report" && !p.starts_with("--") && !out.starts_with("--") =>
        {
            hh_flags(rest)
                .filter(|o| o.images.is_some())
                .map(|o| (Path::new(p), Path::new(out), o))
        }
        _ => None,
    };
    ev_reply(
        HH_REPORT_USAGE,
        r.map(|(p, out, o)| crate::mem::hhreport::write(p, &o, out)),
        |x| x.state,
    )
}

/// The HH-05 reply as text: the groups and their observations. Lines end
/// with CR LF.
pub fn hh_report_text(reply: &Reply<crate::mem::hhreport::HhReport>) -> String {
    use crate::mem::hhreport::{GROUPS, group_text};
    let Some(r) = &reply.result else {
        return format!(
            "No image comparison report.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let g = &r.groups;
    let mut out = format!(
        "Report: {}\r\nReport SHA-256: {}\r\nReport size: {} B\r\n\r\n\
         Model: {} (SHA-256 {})\r\nStatus: {}\r\n\
         Groups (observations against the reference file, not a diagnosis):\r\n",
        r.report,
        r.report_sha256,
        r.report_size,
        r.compare.source,
        r.compare.sha256,
        match r.state {
            "ok" => "all modules consistent",
            "deviations" => "deviations, see the deviation group",
            _ => "incomplete assessment, see the not assessed group",
        },
    );
    for k in GROUPS {
        out.push_str(&format!("  {}: {}\r\n", group_text(k).0, g.counts[k]));
    }
    out.push_str(&format!(
        "  processes without modules to assess: {}\r\nGroup total matches the number of modules ({}): {}\r\n",
        g.counts["processes_not_assessed"],
        g.modules,
        if g.sum_matches { "yes" } else { "NO" }
    ));
    for k in GROUPS {
        let (label, meaning) = group_text(k);
        out.push_str(&format!("\r\n[{label}] {meaning}\r\n"));
        for o in g.observations.iter().filter(|o| o.group == k) {
            out.push_str(&format!(
                "  PID {} {}: {}: {}\r\n",
                o.pid,
                o.process,
                o.module.as_deref().unwrap_or("(whole process)"),
                o.detail
            ));
        }
    }
    findings_text(&mut out, &r.compare.findings);
    out
}

pub const HH_EVAL_USAGE: &str = "hh-eval MODEL.json LABELS.json --images FOLDER [--pid N ...] \
     [--report NEW_REPORT.html]";

/// HH-06. The groups of HH-05 against a labelled set of synthetic,
/// neutral samples (`difiro.hh-labels/1`): the confusion matrix, the
/// measures with their counts and every mismatch. 0 every sample in the
/// group of its label and nothing unmatched; 6 mismatches or unmatched
/// observations or labels; 4 the model or the label set refused (also a
/// model that is not synthetic, labels of another model, a page that
/// would overwrite a file); 3 a file could not be read; 64 usage.
pub fn hh_eval(a: &[String]) -> Reply<crate::mem::hheval::EvalReport> {
    let r = match a {
        [c, p, l, rest @ ..] if c == "hh-eval" && !p.starts_with("--") && !l.starts_with("--") => {
            hh_eval_flags(rest).map(|(o, out)| (Path::new(p), Path::new(l), o, out))
        }
        _ => None,
    };
    ev_reply(
        HH_EVAL_USAGE,
        r.map(|(p, l, o, out)| crate::mem::hheval::run(p, l, &o, out)),
        |x| x.state,
    )
}

/// `hh_flags` with one optional `--raport FILE` pair anywhere.
fn hh_eval_flags(rest: &[String]) -> Option<(crate::mem::scope::Options<'_>, Option<&Path>)> {
    if !rest.len().is_multiple_of(2) {
        return None;
    }
    let at: Vec<usize> = (0..rest.len())
        .step_by(2)
        .filter(|&i| rest[i] == "--report")
        .collect();
    let (o, out) = match at[..] {
        [] => (hh_flags(rest)?, None),
        [i] => {
            let mut o = hh_flags(&rest[..i])?;
            let after = hh_flags(&rest[i + 2..])?;
            if after.images.is_some() {
                if o.images.is_some() {
                    return None;
                }
                o.images = after.images;
            }
            for n in after.pids {
                if o.pids.contains(&n) {
                    return None;
                }
                o.pids.push(n);
            }
            (o, Some(Path::new(&rest[i + 1])))
        }
        _ => return None,
    };
    o.images?;
    Some((o, out))
}

/// The HH-06 reply as text: the matrix, the measures with their counts
/// and the lists. Lines end with CR LF.
pub fn hh_eval_text(reply: &Reply<crate::mem::hheval::EvalReport>) -> String {
    use crate::mem::hheval::ratio_text;
    use crate::mem::hhreport::group_text;
    let Some(r) = &reply.result else {
        return format!(
            "No matrix of groups against labels.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let label = |g: &str| group_text(g).0;
    let mut out = format!(
        "Model: {} (SHA-256 {})\r\nLabels: {} (set {}, version {}, SHA-256 {})\r\n\
         Samples: {}, matched: {}\r\nStatus: {}\r\n",
        r.compare.source,
        r.compare.sha256,
        r.labels,
        r.set,
        r.version,
        r.labels_sha256,
        r.samples,
        r.matched,
        match r.state {
            "ok" => "all samples in groups that agree with the labels",
            "mismatches" => "disagreements with the labels, see the list",
            _ =>
                "incomplete match, see observations without a label and labels without an observation",
        },
    );
    if let Some(p) = &r.report {
        out.push_str(&format!(
            "Report: {p}\r\nReport SHA-256: {}\r\nReport size: {} B\r\n",
            r.report_sha256.as_deref().unwrap_or(""),
            r.report_size.unwrap_or(0)
        ));
    }
    out.push_str(
        "\r\nMatrix (row: label; columns: consistent, deviation, not assessed, total):\r\n",
    );
    for m in &r.matrix {
        out.push_str(&format!(
            "  {}: {} {} {} {}\r\n",
            label(m.expected),
            m.consistent,
            m.deviation,
            m.not_assessed,
            m.total
        ));
    }
    out.push_str("\r\nMeasures (numbers from the labels of this set):\r\n");
    for x in &r.measures {
        out.push_str(&format!(
            "  {}: {} of {} ({})\r\n",
            ratio_text(x.key).0,
            x.numerator,
            x.denominator,
            x.percent
                .as_ref()
                .map_or("no samples".to_string(), |p| format!("{p}%"))
        ));
    }
    out.push_str(&format!("\r\nDisagreements: {}\r\n", r.mismatches.len()));
    for x in &r.mismatches {
        out.push_str(&format!(
            "  {} [{}] PID {} {}: label {}, group {}: {}\r\n",
            x.id,
            x.kind,
            x.pid,
            x.module.as_deref().unwrap_or("(whole process)"),
            label(x.expected),
            label(x.observed),
            x.detail
        ));
    }
    out.push_str(&format!(
        "Observations without a label: {}\r\n",
        r.unlabelled.len()
    ));
    for x in &r.unlabelled {
        out.push_str(&format!(
            "  PID {} {}: {}: {}\r\n",
            x.pid,
            x.process,
            x.module.as_deref().unwrap_or("(whole process)"),
            label(x.observed)
        ));
    }
    out.push_str(&format!(
        "Labels without an observation: {}\r\n",
        r.missing.len()
    ));
    for x in &r.missing {
        out.push_str(&format!(
            "  {} PID {} {}\r\n",
            x.id,
            x.pid,
            x.module.as_deref().unwrap_or("(whole process)")
        ));
    }
    out.push_str(&format!("\r\n{}\r\n", r.note));
    out
}

/// Columns of the HH-05 table in the window: one row per observation.
pub const HH_GROUP_COLUMNS: [&str; 5] = ["Group", "PID", "Process", "Module", "Observation"];

/// Rows of the HH-05 table, groups in the order of the report, observations
/// in the order of the comparison. A process without modules to assess is
/// listed as "(whole process)".
pub fn hh_report_rows(r: &crate::mem::hhreport::HhReport) -> Vec<[String; 5]> {
    use crate::mem::hhreport::{GROUPS, group_text};
    GROUPS
        .iter()
        .flat_map(|k| r.groups.observations.iter().filter(move |o| o.group == *k))
        .map(|o| {
            [
                group_text(o.group).0.to_owned(),
                o.pid.to_string(),
                o.process.clone(),
                o.module.clone().unwrap_or_else(|| "(whole process)".into()),
                o.detail.clone(),
            ]
        })
        .collect()
}

/// One line about an HH-05 reply for the header of the window.
pub fn hh_report_headline(reply: &Reply<crate::mem::hhreport::HhReport>) -> String {
    let summary = match (&reply.result, reply.code) {
        (Some(r), _) => match r.state {
            "ok" => "All modules consistent with the reference files · new report saved",
            "deviations" => {
                "Deviations from the reference files, not a diagnosis · new report saved"
            }
            _ => "Incomplete assessment, see the not assessed group · new report saved",
        },
        (None, 64) => "Choose the model, the image folder and a new .html report",
        (None, 3) => "Read or write error · no report",
        (None, _) => "Refused · no report",
    };
    format!("{summary} · {} · code {}", reply.status, reply.code)
}

/// Columns of the HH-06 table in the window: one row per label.
pub const HH_EVAL_COLUMNS: [&str; 5] =
    ["Label", "Consistent", "Deviation", "Not assessed", "Total"];

/// Rows of the HH-06 table: the confusion matrix, label × observed group.
pub fn hh_eval_rows(r: &crate::mem::hheval::EvalReport) -> Vec<[String; 5]> {
    use crate::mem::hhreport::group_text;
    r.matrix
        .iter()
        .map(|m| {
            [
                group_text(m.expected).0.to_owned(),
                m.consistent.to_string(),
                m.deviation.to_string(),
                m.not_assessed.to_string(),
                m.total.to_string(),
            ]
        })
        .collect()
}

/// One line about an HH-06 reply for the header of the window.
pub fn hh_eval_headline(reply: &Reply<crate::mem::hheval::EvalReport>) -> String {
    let summary = match (&reply.result, reply.code) {
        (Some(r), _) => {
            let state = match r.state {
                "ok" => "All samples in groups that agree with the labels",
                "mismatches" => "Disagreements with the labels, see the list",
                _ => "Incomplete match, see the lists",
            };
            let page = if r.report.is_some() {
                " · new report saved"
            } else {
                " · no report"
            };
            return format!("{state}{page} · {} · code {}", reply.status, reply.code);
        }
        (None, 64) => "Choose the model, the labels and the image folder",
        (None, 3) => "Read or write error · no matrix",
        (None, _) => "Refused · no matrix",
    };
    format!("{summary} · {} · code {}", reply.status, reply.code)
}

pub const HH_COMPARE_USAGE: &str = "hh-compare MODEL.json --images FOLDER [--pid N ...]";

/// HH-02. Modules in scope (HH-01) compared page by page with the image
/// expected from the reference file. 0 the scope complete and every
/// module equal; 6 any deviation, page not observed, module not
/// assessable or reference changed; 4 the model refused; 3 a file could
/// not be read; 64 usage, also without `--obrazy`.
pub fn hh_compare(a: &[String]) -> Reply<crate::mem::compare::CompareReport> {
    ev_reply(
        HH_COMPARE_USAGE,
        hh_args(a, "hh-compare")
            .filter(|(_, o)| o.images.is_some())
            .map(|(p, o)| crate::mem::compare::run(p, &o)),
        |x| x.state,
    )
}

/// The HH-02 reply as text. Lines end with CR LF.
pub fn hh_compare_text(reply: &Reply<crate::mem::compare::CompareReport>) -> String {
    use crate::mem::compare::code_text;
    let Some(r) = &reply.result else {
        return format!(
            "No image comparison.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let c = |k: &str| r.summary.get(k).copied().unwrap_or(0);
    let mut out = format!(
        "Image comparison: {}\r\nModel: {} (SHA-256 {}; data SHA-256 {}; {})\r\n\
         Reference images: {}\r\nModules: {}; consistent: {}, with a deviation: {}, partial: {}, \
         not compared: {}, not assessable: {}\r\n{}\r\n",
        match r.state {
            "ok" => "all modules consistent",
            "deviations" => "deviations, see modules",
            _ => "incomplete, see reasons",
        },
        r.source,
        r.sha256,
        r.data_sha256,
        if r.synthetic {
            "synthetic"
        } else {
            "not synthetic"
        },
        r.images.as_deref().unwrap_or("not provided"),
        c("modules"),
        c("equal"),
        c("differs"),
        c("partial"),
        c("not_compared"),
        c("not_assessable"),
        r.note,
    );
    findings_text(&mut out, &r.findings);
    for p in &r.processes {
        out.push_str(&format!(
            "\r\nPID {} {}: {}{}\r\n",
            p.pid,
            p.name,
            match p.scope {
                "in_scope" => "in range",
                "excluded" => "excluded",
                _ => "not assessable",
            },
            p.reason
                .map_or(String::new(), |x| format!(" ({})", code_text(x)))
        ));
        for m in &p.modules {
            out.push_str(&format!(
                "  {:#x} {}: {}{}\r\n",
                m.base,
                m.path,
                code_text(m.result),
                m.reason
                    .map_or(String::new(), |x| format!(" ({})", code_text(x)))
            ));
            if m.result == "not_assessable" {
                continue;
            }
            out.push_str(&format!(
                "    pages: {} equal, {} different, {} not observed, {} without a reference; \
                 bytes compared: {}, different: {}\r\n",
                m.pages_equal,
                m.pages_differ,
                m.pages_not_observed,
                m.pages_no_expectation,
                m.bytes_compared,
                m.bytes_differ
            ));
            out.push_str(&format!(
                "    bytes with a reference: {} (compared {}, not observed {}); without a reference: {}\r\n",
                m.bytes_with_expectation,
                m.bytes_compared,
                m.bytes_not_observed,
                if m.bytes_no_expectation.is_empty() {
                    "0".to_string()
                } else {
                    m.bytes_no_expectation
                        .iter()
                        .map(|(k, v)| format!("{v} ({})", code_text(k)))
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            ));
            for n in &m.without_expectation {
                out.push_str(&format!("    without a reference: {n}\r\n"));
            }
            if let Some(x) = &m.relocation {
                out.push_str(&format!(
                    "    relocations: {} (ImageBase in the file {:#x}); entries {}, applied {}, \
                     without a reference {}, unsupported {}, outside the image {}, bytes after relocation {}{}; \
                     ImageBase field: {}{}\r\n",
                    code_text(x.state),
                    x.preferred_base,
                    x.entries,
                    x.applied,
                    x.no_expectation,
                    x.unsupported,
                    x.outside,
                    x.bytes_adjusted,
                    x.damaged
                        .map_or(String::new(), |d| format!("; table: {}", code_text(d))),
                    code_text(x.image_base_field),
                    if x.dynamic_relocations {
                        "; dynamic relocations not included"
                    } else {
                        ""
                    }
                ));
            }
            if m.diff_runs > 0 {
                out.push_str(&format!(
                    "    difference runs: {} (listed {})\r\n",
                    m.diff_runs,
                    m.runs.len()
                ));
            }
            for d in &m.runs {
                out.push_str(&format!(
                    "    difference RVA {:#x} (address {:#x}), {} B, {}: {}{}; expected {}, found {}\r\n",
                    d.rva,
                    d.address,
                    d.length,
                    d.section.as_deref().unwrap_or("headers"),
                    match d.file_offset {
                        Some(o) => format!("{} at {o:#x}", code_text(d.source)),
                        None => code_text(d.source).to_string(),
                    },
                    if d.adjusted { " (after relocation)" } else { "" },
                    d.expected,
                    d.observed
                ));
            }
            for e in &m.pages {
                out.push_str(&format!(
                    "    RVA {:#x}: {}\r\n",
                    e.rva,
                    if e.state == "differs" {
                        format!(
                            "{} of {} B different, first {:#x}{}",
                            e.bytes_differ,
                            e.bytes_expected,
                            e.first_difference.unwrap_or(0),
                            e.section
                                .as_deref()
                                .map_or(String::new(), |s| format!(" ({s})"))
                        )
                    } else {
                        format!(
                            "not observed ({})",
                            e.reason.as_deref().map_or("no reason", code_text)
                        )
                    }
                ));
            }
        }
    }
    for (i, x) in r.references.iter().enumerate() {
        out.push_str(&format!(
            "{}Reference {i}: {} (SHA-256 {}; {} B; {})\r\n",
            if i == 0 { "\r\n" } else { "" },
            x.path,
            x.sha256,
            x.size,
            x.format
        ));
    }
    out
}

/// The HH-01 reply as text. Lines end with CR LF.
pub fn hh_scan_text(reply: &Reply<crate::mem::scope::ScanReport>) -> String {
    use crate::mem::scope::reason_text;
    let Some(r) = &reply.result else {
        return format!(
            "No assessment range.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let c = |k: &str| r.summary.get(k).copied().unwrap_or(0);
    let mut out = format!(
        "Image assessment range: {}\r\nModel: {} (SHA-256 {}; data SHA-256 {}; {})\r\n\
         Reference images: {}\r\nProcesses: {}; in range: {}, not assessable: {}, excluded: {}\r\n\
         Modules in range: {}; not assessable: {}\r\n{}\r\n",
        if r.state == "ok" {
            "full"
        } else {
            "incomplete, see reasons"
        },
        r.source,
        r.sha256,
        r.data_sha256,
        if r.synthetic {
            "synthetic"
        } else {
            "not synthetic"
        },
        r.images.as_deref().unwrap_or("not provided"),
        c("total"),
        c("in_scope"),
        c("not_assessable"),
        c("excluded"),
        c("modules_in_scope"),
        c("modules_not_assessable"),
        r.note,
    );
    findings_text(&mut out, &r.findings);
    for p in &r.processes {
        out.push_str(&format!(
            "\r\nPID {} {}: {}{}\r\n",
            p.pid,
            p.name,
            match p.scope {
                "in_scope" if p.complete => "in range, complete",
                "in_scope" => "in range, partial",
                "excluded" => "excluded",
                _ => "not assessable",
            },
            p.reason
                .map_or(String::new(), |x| format!(" ({})", reason_text(x)))
        ));
        for m in &p.modules {
            out.push_str(&format!(
                "  {:#x} {}: {}{}\r\n",
                m.base,
                m.path,
                if m.scope == "in_scope" {
                    "in range"
                } else {
                    "not assessable"
                },
                m.reason
                    .map_or(String::new(), |x| format!(" ({})", reason_text(x)))
            ));
        }
    }
    for (i, x) in r.references.iter().enumerate() {
        out.push_str(&format!(
            "{}Reference {i}: {} (SHA-256 {}; {} B; {})\r\n",
            if i == 0 { "\r\n" } else { "" },
            x.path,
            x.sha256,
            x.size,
            x.format
        ));
    }
    out
}

pub const ACC_STATE_USAGE: &str =
    "acc-state SECURITY_EVTX_COPY (--live-accounts | --accounts ACC_LIVE.json)";

/// ACC-05. Account events of a Security log copy against the live state of
/// local accounts: read now on this station (`--konta-na-zywo`, Windows
/// only) or a saved `acc-live` result (`--konta`). An account deleted on
/// this computer is seen only in the log and marked absent in the state.
/// 0 both sources read and no contradiction; 6 a source with anomalies, a
/// deletion while the SID is present or no computer SID prefix; 4 the log
/// copy or the saved state refused, or the live reading outside Windows;
/// 3 a file could not be read.
pub fn acc_state(a: &[String]) -> Reply<crate::account_state::StateReport> {
    use crate::account_state::{LiveFrom, state};
    let r = match a {
        [c, p, f] if c == "acc-state" && !p.starts_with("--") && f == "--live-accounts" => {
            Some((Path::new(p), LiveFrom::Station))
        }
        [c, p, f, j] if c == "acc-state" && !p.starts_with("--") && f == "--accounts" => {
            Some((Path::new(p), LiveFrom::File(Path::new(j))))
        }
        _ => None,
    };
    ev_reply(ACC_STATE_USAGE, r.map(|(p, from)| state(p, from)), |x| {
        x.state
    })
}

/// The ACC-05 reply as text. Lines end with CR LF.
pub fn acc_state_text(reply: &Reply<crate::account_state::StateReport>) -> String {
    use crate::account_state::verdict_text;
    let Some(r) = &reply.result else {
        return format!(
            "No account state comparison.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let c = |k: &str| r.counts.get(k).copied().unwrap_or(0);
    let mut out = format!(
        "Account state against the log: {}\r\nLog: {} (SHA-256 {}; status {}; account events {})\r\n\
         State: {} {}{} (read {}; status {})\r\nComputer prefixes: {}\r\n\
         Accounts in the log: {}; in the state: {}; only in the state: {}\r\n\
         Present: {}; deleted (only in an event): {}; absent without a deletion event: {}; \
         conflicting: {}; after the state was read: {}; from outside this computer: {}\r\n{}\r\n",
        match r.state {
            "ok" => "both sources compared",
            "rejected" => "log rejected",
            _ => "comparison incomplete, see notes",
        },
        r.log_source,
        r.log_sha256,
        r.log_state,
        r.log_account_events,
        if r.live_origin == "live" {
            "live read of this computer"
        } else {
            "saved acc-live result"
        },
        r.live_source,
        r.live_sha256
            .as_deref()
            .map_or(String::new(), |h| format!(" (SHA-256 {h})")),
        r.live_observed_utc,
        r.live_state,
        if r.machine_prefixes.is_empty() {
            "-".to_string()
        } else {
            r.machine_prefixes.join(", ")
        },
        c("log_accounts"),
        c("live_accounts"),
        c("live_only"),
        c("present"),
        c("deleted_absent"),
        c("absent_without_deletion"),
        c("deleted_but_present"),
        c("deleted_after_live_read") + c("created_after_live_read"),
        c("not_local"),
        r.note,
    );
    if !r.findings.is_empty() {
        out.push_str("\r\nNotes:\r\n");
        for x in &r.findings {
            let mark = if x.kind == "anomaly" { "!" } else { "i" };
            out.push_str(&format!("[{mark}] {} ({})\r\n", x.text, x.code));
        }
    }
    for a in &r.accounts {
        out.push_str(&format!(
            "\r\nAccount: {} ({})\r\nResult: {} ({})\r\nIn the state: {}\r\n\
             Last life cycle event: {}\r\nEvents: from {} to {}\r\n",
            a.sid,
            if a.log_names.is_empty() {
                "no name".to_string()
            } else {
                a.log_names.join(", ")
            },
            verdict_text(a.verdict),
            a.verdict,
            match (a.live, &a.live_name) {
                ("present", Some(n)) => format!("present as {n}"),
                ("absent", _) => "absent".to_string(),
                _ => "not compared".to_string(),
            },
            match (a.last_lifecycle, &a.last_lifecycle_time) {
                (Some(k), t) => format!(
                    "{} {} (record {}, EventRecordID {})",
                    if k == "deleted" {
                        "deletion"
                    } else {
                        "creation"
                    },
                    t.as_deref().unwrap_or("no time"),
                    a.last_lifecycle_record
                        .map_or("-".to_string(), |x| x.to_string()),
                    a.last_lifecycle_event_record_id
                        .map_or("-".to_string(), |x| x.to_string())
                ),
                (None, _) => "none".to_string(),
            },
            a.first_time.as_deref().unwrap_or("-"),
            a.last_time.as_deref().unwrap_or("-"),
        ));
        if let Some(h) = &a.name_now_held_by {
            out.push_str(&format!("The name belongs today to: {h}\r\n"));
        }
        for m in &a.memberships {
            out.push_str(&format!(
                "Group: {} {} (record {}): {}\r\n",
                m.group_name.as_deref().unwrap_or("-"),
                m.group_sid.as_deref().unwrap_or("-"),
                m.record_id,
                match m.now {
                    "member" => "is a member today",
                    "not_member" => "is not a member today",
                    "group_absent" => "the group is not in the state",
                    "members_unknown" => "group members not read",
                    _ => "group without a SID in the event",
                }
            ));
        }
    }
    if !r.live_only.is_empty() {
        out.push_str("\r\nAccounts only in the state (no events in this copy):\r\n");
        for x in &r.live_only {
            out.push_str(&format!("{} {}\r\n", x.sid, x.name));
        }
    }
    out
}

/// EV-02. A copy of the original log and an export of it (EvtExportLog,
/// `wevtutil epl`): every common record with both references. 0 when each
/// common event has the same content; another content, a repeated event,
/// an undecoded record or no common record gives 6; the same file twice
/// gives 4 before pairing.
pub fn ev_pair(a: &[String]) -> Reply<crate::evtx::pair::PairReport> {
    let r = match a {
        [c, o, e] if c == "ev-pair" => Some((Path::new(o), Path::new(e), false)),
        [c, o, e, f] if c == "ev-pair" && f == "--all" => Some((Path::new(o), Path::new(e), true)),
        _ => None,
    };
    ev_reply(
        EV_PAIR_USAGE,
        r.map(|(o, e, all)| crate::evtx::pair::pair(o, e, all)),
        |x| x.state,
    )
}

fn ev_state_text(state: &str) -> &'static str {
    match state {
        "ok" => "matches the format description",
        "rejected" => "rejected, this is not a readable EVTX file",
        _ => "deviations, see notes",
    }
}

fn ev_findings(out: &mut String, title: &str, f: &[crate::evtx::Finding]) {
    if f.is_empty() {
        return;
    }
    out.push_str(&format!("\r\n{title}:\r\n"));
    for x in f {
        let mark = if x.kind == "anomaly" { "!" } else { "i" };
        out.push_str(&format!("[{mark}] {} ({})\r\n", x.text, x.code));
    }
}

fn ev_missing<T>(reply: &Reply<T>) -> String {
    format!(
        "No EVTX file description.\r\nError: {}",
        reply.error.as_deref().unwrap_or("no description")
    )
}

/// The EVTX header reply as text. Lines end with CR LF.
pub fn ev_header_text(reply: &Reply<crate::evtx::report::HeaderReport>) -> String {
    let Some(r) = &reply.result else {
        return ev_missing(reply);
    };
    let h = &r.header;
    let mut out = format!(
        "File: {}\r\nSHA-256: {}\r\nSize: {} B\r\nHeader status: {}\r\n\r\n\
         Signature: {} ({})\r\nVersion: {}.{}\r\nChunks: {} (numbers {}–{})\r\n\
         Next record number: {}\r\nFlags: 0x{:08x}{}{}\r\nCRC32: stored {}, calculated {}\r\n",
        r.source,
        r.sha256,
        r.size,
        ev_state_text(r.state),
        h.signature,
        h.signature_hex,
        h.major_version,
        h.minor_version,
        h.chunk_count,
        h.first_chunk,
        h.last_chunk,
        h.next_record_id,
        h.flags,
        if h.dirty { ", not closed" } else { "" },
        if h.full { ", full" } else { "" },
        h.checksum_stored,
        h.checksum_computed,
    );
    ev_findings(&mut out, "Notes", &h.findings);
    out
}

/// The EVTX chunk reply as text. Lines end with CR LF.
pub fn ev_chunks_text(reply: &Reply<crate::evtx::report::ChunksReport>) -> String {
    let Some(r) = &reply.result else {
        return ev_missing(reply);
    };
    let n = &r.counts;
    let mut out = format!(
        "File: {}\r\nSHA-256: {}\r\nSize: {} B\r\nChunk status: {}\r\n\r\n\
         Chunks in the header: {}, in the file: {}\r\nConsistent: {}, empty: {}, damaged: {}, truncated: {}\r\n",
        r.source,
        r.sha256,
        r.size,
        ev_state_text(r.state),
        r.chunk_count_header,
        r.chunks_in_file,
        n.ok,
        n.empty,
        n.damaged,
        n.truncated,
    );
    ev_findings(&mut out, "Notes on the header", &r.header_findings);
    ev_findings(&mut out, "Notes on the file", &r.findings);
    for c in &r.chunks {
        out.push_str(&format!(
            "\r\nFragment {} (offset {}): {}, SHA-256 {}\r\n",
            c.index, c.offset, c.state, c.sha256
        ));
        for x in &c.findings {
            out.push_str(&format!(
                "  [{}] {} ({})\r\n",
                if x.kind == "anomaly" { "!" } else { "i" },
                x.text,
                x.code
            ));
        }
    }
    out
}

/// The EVTX record reply as text. Lines end with CR LF.
pub fn ev_records_text(reply: &Reply<crate::evtx::report::RecordsReport>) -> String {
    let Some(r) = &reply.result else {
        return ev_missing(reply);
    };
    let id = |v: Option<u64>| v.map_or("none".to_string(), |v| v.to_string());
    let mut out = format!(
        "File: {}\r\nSHA-256: {}\r\nSize: {} B\r\nRecord status: {}\r\n\r\n\
         Records: {} (numbers {}–{}), with notes: {}\r\n\
         Chunks read: {}, not read: {}, bytes not examined: {}\r\n",
        r.source,
        r.sha256,
        r.size,
        ev_state_text(r.state),
        r.record_count,
        id(r.first_id),
        id(r.last_id),
        r.flagged_records,
        r.chunks_walked,
        r.chunks_not_walked,
        r.unread_bytes,
    );
    ev_findings(&mut out, "Notes", &r.findings);
    if r.findings_total > r.findings.len() {
        out.push_str(&format!(
            "… and {} more notes (full list: --records)\r\n",
            r.findings_total - r.findings.len()
        ));
    }
    if !r.records.is_empty() {
        out.push_str("\r\nNumber\tChunk\tOffset\tSize\tWritten UTC\tNotes\r\n");
        for x in &r.records {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\r\n",
                x.id,
                x.chunk,
                x.offset,
                x.size,
                x.written.utc.as_deref().unwrap_or("none"),
                x.flags.join(",")
            ));
        }
    }
    out
}

/// The event XML reply as text. Lines end with CR LF; the XML of each event is
/// kept on one line as decoded.
pub fn ev_xml_text(reply: &Reply<crate::evtx::report::XmlReport>) -> String {
    let Some(r) = &reply.result else {
        return ev_missing(reply);
    };
    let t = &r.templates;
    let mut out = format!(
        "File: {}\r\nSHA-256: {}\r\nSize: {} B\r\nEvent data status: {}\r\n\r\n\
         Records: {}, read as XML: {}, not read: {}, without a template definition: {}\r\n\
         Templates: definition in the record {}, reference {}, distinct definitions {}\r\n\
         Records with notes: {}\r\n",
        r.source,
        r.sha256,
        r.size,
        ev_state_text(r.state),
        r.record_count,
        r.decoded,
        r.not_decoded,
        r.template_missing,
        t.inline,
        t.referenced,
        t.distinct,
        r.flagged,
    );
    ev_findings(&mut out, "Notes", &r.findings);
    if r.findings_total > r.findings.len() {
        out.push_str(&format!(
            "… and {} more notes (full list: --records)\r\n",
            r.findings_total - r.findings.len()
        ));
    }
    for e in &r.events {
        out.push_str(&format!(
            "\r\nRecord {} (chunk {}, offset {}), written UTC {}\r\n",
            e.id,
            e.chunk,
            e.offset,
            e.written.utc.as_deref().unwrap_or("none")
        ));
        if let Some(s) = &e.template {
            out.push_str(&format!(
                "Template: definition offset {}, {}{}\r\n",
                s.definition_offset,
                if s.inline {
                    "definition in the record"
                } else {
                    "reference"
                },
                s.guid
                    .as_deref()
                    .map(|g| format!(", GUID {g}"))
                    .unwrap_or_default()
            ));
        }
        if !e.record_flags.is_empty() || !e.notes.is_empty() {
            let mut all = e.record_flags.clone();
            all.extend(&e.notes);
            out.push_str(&format!("Notes: {}\r\n", all.join(", ")));
        }
        if let Some(x) = &e.xml {
            out.push_str(x);
            out.push_str("\r\n");
        }
        if let Some(err) = &e.error {
            out.push_str(&format!(
                "Error: {} ({}, offset in the chunk {})\r\n",
                err.text, err.code, err.offset
            ));
        }
        for v in &e.values {
            out.push_str(&format!(
                "  value {}: {} {} ({} B) {}\r\n",
                v.index, v.value_type, v.type_name, v.size, v.text
            ));
        }
    }
    out
}

fn opt(v: &Option<String>) -> &str {
    v.as_deref().unwrap_or("-")
}

/// The event System fields reply as text. Lines end with CR LF; events are
/// listed one per line, columns separated by tabs.
pub fn ev_events_text(reply: &Reply<crate::evtx::report::EventsReport>) -> String {
    let Some(r) = &reply.result else {
        return ev_missing(reply);
    };
    let mut out = format!(
        "File: {}\r\nSHA-256: {}\r\nSize: {} B\r\nEvent field status: {}\r\n\r\n\
         Records: {}, with System fields: {}, without System fields: {}\r\n\
         EventRecordID different from the record number: {}\r\n\
         Creation time different from the write time: {}\r\n",
        r.source,
        r.sha256,
        r.size,
        ev_state_text(r.state),
        r.record_count,
        r.with_system,
        r.without_system,
        r.record_id_differs,
        r.time_differs,
    );
    if !r.channels.is_empty() {
        out.push_str("\r\nChannels:\r\n");
        for c in &r.channels {
            out.push_str(&format!("{}\t{}\r\n", opt(&c.channel), c.count));
        }
    }
    if !r.kinds.is_empty() {
        out.push_str("\r\nEvent kinds (provider, GUID, source, EventID, Qualifiers, count):\r\n");
        for k in &r.kinds {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\r\n",
                opt(&k.provider),
                opt(&k.provider_guid),
                opt(&k.event_source),
                k.event_id.map(|v| v.to_string()).unwrap_or("-".into()),
                k.qualifiers.map(|v| v.to_string()).unwrap_or("-".into()),
                k.count
            ));
        }
    }
    ev_findings(&mut out, "Notes", &r.findings);
    if r.findings_total > r.findings.len() {
        out.push_str(&format!(
            "… and {} more notes (full list: --records)\r\n",
            r.findings_total - r.findings.len()
        ));
    }
    if !r.events.is_empty() {
        out.push_str(&format!(
            "\r\n{}:\r\nRecord\tChunk\tOffset\tCreated UTC\tChannel\tProvider\tEventID\tQualifiers\tEventRecordID\tComputer\tUser\tPID\tTID\tNotes\r\n",
            if r.all_records { "Events" } else { "Events with notes" }
        ));
        for e in &r.events {
            let mut notes: Vec<&str> = e.error.into_iter().collect();
            notes.extend(e.notes.iter().copied());
            let notes = if notes.is_empty() {
                "-".into()
            } else {
                notes.join(",")
            };
            let num = |v: Option<u64>| v.map(|v| v.to_string()).unwrap_or("-".into());
            match &e.system {
                Some(s) => out.push_str(&format!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\r\n",
                    e.id,
                    e.chunk,
                    e.offset,
                    opt(&s.time_created),
                    opt(&s.channel),
                    s.provider_label(),
                    s.event_id
                        .map(|v| v.to_string())
                        .or_else(|| s.event_id_text.clone())
                        .unwrap_or("-".into()),
                    num(s.qualifiers.map(u64::from)),
                    num(s.record_id),
                    opt(&s.computer),
                    opt(&s.user_sid),
                    num(s.process_id.map(u64::from)),
                    num(s.thread_id.map(u64::from)),
                    notes
                )),
                None => out.push_str(&format!(
                    "{}\t{}\t{}\t{}\t-\t-\t-\t-\t-\t-\t-\t-\t-\t{}\r\n",
                    e.id,
                    e.chunk,
                    e.offset,
                    e.written.utc.as_deref().unwrap_or("-"),
                    notes
                )),
            }
        }
    }
    out
}

fn block_state_text(state: &str) -> &'static str {
    match state {
        "complete" => "full",
        "incomplete" => "incomplete",
        _ => "conflicting",
    }
}

/// The script block reply as text. Lines end with CR LF; blocks are listed
/// one per line, columns separated by tabs. The joined script is not
/// printed: it is in the JSON reply, with its SHA-256 here.
pub fn ev_scriptblocks_text(
    reply: &Reply<Presented<crate::evtx::scriptblock::ScriptBlocksReport>>,
) -> String {
    let Some(p) = &reply.result else {
        return ev_missing(reply);
    };
    let r = &p.report;
    let mut out = format!(
        "File: {}\r\nSHA-256: {}\r\nSize: {} B\r\nScript block status: {}\r\n\r\n\
         Records: {}, without a read event: {}\r\n\
         PowerShell 4104 events: {}, without ScriptBlockId: {}\r\n\
         Blocks: {} (complete: {}, incomplete: {}, conflicting: {})\r\n",
        r.source,
        r.sha256,
        r.size,
        ev_state_text(r.state),
        r.record_count,
        r.undecoded_records,
        r.script_events,
        r.parts_without_id,
        r.blocks_total,
        r.complete,
        r.incomplete,
        r.conflicting,
    );
    out.push_str(&redaction_text(&p.redaction));
    ev_findings(&mut out, "Notes", &r.findings);
    if r.findings_total > r.findings.len() {
        out.push_str(&format!(
            "… and {} more notes (full list: --parts)\r\n",
            r.findings_total - r.findings.len()
        ));
    }
    if !r.blocks.is_empty() {
        out.push_str(
            "\r\nBlocks:\r\nScriptBlockId\tComputer\tStatus\tParts\tMessageTotal\tMissing\t\
             Records\tFirst UTC\tLast UTC\tPath\tCharacters\tText SHA-256\r\n",
        );
        for b in &r.blocks {
            let missing: Vec<String> = b
                .missing
                .iter()
                .map(|[x, z]| {
                    if x == z {
                        x.to_string()
                    } else {
                        format!("{x}-{z}")
                    }
                })
                .collect();
            let records: Vec<String> = b.records.iter().map(u64::to_string).collect();
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\r\n",
                b.script_block_id,
                opt(&b.computer),
                block_state_text(b.state),
                b.part_count,
                b.message_total.map(|v| v.to_string()).unwrap_or("-".into()),
                if missing.is_empty() {
                    "-".into()
                } else {
                    missing.join(",")
                },
                records.join(","),
                opt(&b.first_time),
                opt(&b.last_time),
                opt(&b.path),
                b.text_chars.map(|v| v.to_string()).unwrap_or("-".into()),
                opt(&b.text_sha256),
            ));
        }
    }
    out
}

/// The account changes reply as text. Lines end with CR LF; events and
/// accounts are listed one per line, columns separated by tabs.
pub fn ev_accounts_text(reply: &Reply<crate::evtx::accounts::AccountsReport>) -> String {
    use crate::evtx::accounts::action_text;
    let Some(r) = &reply.result else {
        return ev_missing(reply);
    };
    let per: Vec<String> = r
        .per_event
        .iter()
        .map(|(e, n)| format!("{e}: {n}"))
        .collect();
    let mut out = format!(
        "File: {}\r\nSHA-256: {}\r\nSize: {} B\r\nAccount event status: {}\r\n\r\n\
         Records: {}, without a read event: {}\r\n\
         Account events (Security-Auditing): {} ({})\r\n\
         Same numbers from other providers: {}\r\n\
         Accounts (by SID): {}\r\n\
         Mode: metadata without secrets (UserParameters values are not copied)\r\n",
        r.source,
        r.sha256,
        r.size,
        ev_state_text(r.state),
        r.record_count,
        r.undecoded_records,
        r.account_events,
        per.join(", "),
        r.other_provider_events,
        r.accounts.len(),
    );
    ev_findings(&mut out, "Notes", &r.findings);
    if r.findings_total > r.findings.len() {
        out.push_str(&format!(
            "… and {} more notes (full list: --all)\r\n",
            r.findings_total - r.findings.len()
        ));
    }
    if !r.events.is_empty() {
        out.push_str(
            "\r\nEvents:\r\nCreated UTC\tRecord\tEventID\tChange\tComputer\t\
             Account SID\tAccount\tMember SID\tChanged by SID\tChanged by\tLogonId\t\
             Attributes\tNotes\r\n",
        );
        for e in &r.events {
            let attrs: Vec<String> = e
                .attributes
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .chain(
                    e.withheld
                        .iter()
                        .map(|w| format!("{w}=(changed, not copied)")),
                )
                .collect();
            let name = match (&e.target_domain, &e.target_name) {
                (Some(d), Some(n)) => format!("{d}\\{n}"),
                (None, Some(n)) => n.clone(),
                _ => "-".into(),
            };
            let subject = match (&e.subject_domain, &e.subject_name) {
                (Some(d), Some(n)) => format!("{d}\\{n}"),
                (None, Some(n)) => n.clone(),
                _ => "-".into(),
            };
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\r\n",
                opt(&e.time_created),
                e.record_id,
                e.event_id,
                action_text(e.action),
                opt(&e.computer),
                opt(&e.target_sid),
                name,
                opt(&e.member_sid),
                opt(&e.subject_sid),
                subject,
                opt(&e.subject_logon_id),
                if attrs.is_empty() {
                    "-".into()
                } else {
                    attrs.join("; ")
                },
                if e.notes.is_empty() {
                    "-".into()
                } else {
                    e.notes.join(",")
                },
            ));
        }
    }
    if !r.accounts.is_empty() {
        out.push_str(
            "\r\nAccounts:\r\nSID\tComputer\tNames\tFirst UTC\tLast UTC\t\
             Created\tDeleted\tLast in the log\tChanges\r\n",
        );
        let yes = |b: bool| if b { "yes" } else { "no" };
        for a in &r.accounts {
            let actions: Vec<String> = a
                .actions
                .iter()
                .map(|x| match &x.group_name {
                    Some(g) => format!("{}({g})", x.event_id),
                    None => x.event_id.to_string(),
                })
                .collect();
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\r\n",
                a.sid,
                opt(&a.computer),
                if a.names.is_empty() {
                    "-".into()
                } else {
                    a.names.join(",")
                },
                opt(&a.first_time),
                opt(&a.last_time),
                yes(a.created),
                yes(a.deleted),
                a.last_lifecycle.map(action_text).unwrap_or("-"),
                actions.join(","),
            ));
        }
    }
    out
}

fn rules_state_text(state: &str) -> &'static str {
    match state {
        "ok" => "all rules loaded",
        "partial" => "some rules explicitly skipped (unsupported)",
        "rejected" => "rejected, this is not a readable EVTX file",
        _ => "deviations, see notes",
    }
}

fn rules_set_text(out: &mut String, s: &crate::evtx::rules::RuleSetReport) {
    out.push_str(&format!(
        "Rule set: {} {}\r\nRule file: {}\r\nRule file SHA-256: {}\r\n\
         Rules: {} (loaded {}, skipped {}, invalid {})\r\n",
        s.name, s.version, s.source, s.sha256, s.rules_total, s.loaded, s.skipped, s.invalid
    ));
    out.push_str("\r\nRules:\r\nNo.\tId\tStatus\tLevel\tChannel\tProvider\tATT&CK (trace)\tRule SHA-256\tReason\r\n");
    for r in &s.rules {
        let state = match r.state {
            "loaded" => "wczytana",
            "skipped" => "skipped",
            _ => "invalid",
        };
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\r\n",
            r.index,
            r.id,
            state,
            opt(&r.level),
            opt(&r.channel),
            opt(&r.provider),
            if r.attack.is_empty() {
                "-".into()
            } else {
                r.attack.join(",")
            },
            r.sha256,
            opt(&r.text),
        ));
    }
}

/// The rule set check (EV-08) as text. Lines end with CR LF.
pub fn ev_rules_text(reply: &Reply<crate::evtx::rules::RuleSetReport>) -> String {
    let Some(s) = &reply.result else {
        return format!(
            "No rule set description.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let mut out = format!("Rule set status: {}\r\n", rules_state_text(s.state));
    rules_set_text(&mut out, s);
    out
}

/// Rules applied to an event log copy (EV-09) as text. Lines end with
/// CR LF; a hit is a lead for an analyst, not a finding of an attack.
pub fn ev_match_text(reply: &Reply<crate::evtx::rules::MatchReport>) -> String {
    let Some(r) = &reply.result else {
        return ev_missing(reply);
    };
    let mut out = format!(
        "File: {}\r\nSHA-256: {}\r\nSize: {} B\r\nMatch status: {}\r\n\r\n\
         Records: {}, without a read event: {}, events evaluated: {}\r\n\
         Hits: {} (a hit is a clue to check, not a detected attack)\r\n",
        r.source,
        r.sha256,
        r.size,
        rules_state_text(r.state),
        r.record_count,
        r.undecoded_records,
        r.events_examined,
        r.hits_total,
    );
    rules_set_text(&mut out, &r.rule_set);
    ev_findings(&mut out, "Notes", &r.findings);
    match_inventory_text(&mut out, r);
    out.push_str("\r\nRules loaded:\r\nId\tEvents in scope\tHits\r\n");
    for c in &r.per_rule {
        out.push_str(&format!("{}\t{}\t{}\r\n", c.rule_id, c.in_scope, c.hits));
    }
    if !r.hits.is_empty() {
        out.push_str(
            "\r\nHits:\r\nCreated UTC\tRecord\tChunk\tOffset\tEventID\t\
             Channel\tProvider\tComputer\tRule\tLevel\r\n",
        );
        for h in &r.hits {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\r\n",
                opt(&h.time_created),
                h.record_id,
                h.chunk,
                h.offset,
                h.event_id
                    .map(|x| x.to_string())
                    .unwrap_or_else(|| "-".into()),
                opt(&h.channel),
                opt(&h.provider),
                opt(&h.computer),
                h.rule_id,
                opt(&h.level),
            ));
        }
    }
    if r.hits_total > r.hits.len() {
        out.push_str(&format!(
            "… and {} more hits (full list: --all)\r\n",
            r.hits_total - r.hits.len()
        ));
    }
    out
}

/// EV-11: the control inventory and the per-channel table.
fn match_inventory_text(out: &mut String, r: &crate::evtx::rules::MatchReport) {
    let i = &r.inventory;
    out.push_str(&format!(
        "\r\nReconciliation: evaluated {}, rejected {}, skipped {}, total {}, \
         records read {}, by chunk headers {}\r\n\
         Total matches the reconciliation: {}\r\n\
         \r\nChannels:\r\nChannel\tEvaluated\tSkipped\tEvents with a hit\tHits\r\n",
        i.checked,
        i.rejected,
        i.skipped,
        i.checked + i.rejected + i.skipped,
        i.records_walked,
        i.records_declared
            .map(|x| x.to_string())
            .unwrap_or_else(|| "unknown".into()),
        if i.sum_matches { "yes" } else { "NO" },
    ));
    for (k, c) in &r.per_channel {
        out.push_str(&format!(
            "{k}\t{}\t{}\t{}\t{}\r\n",
            c.checked, c.skipped, c.events_hit, c.hits
        ));
    }
}

/// The hit report reply as text: where the page went, its hash, then the
/// same summary as ev-match without the hit list (it is in the page).
pub fn ev_report_text(reply: &Reply<crate::evtx::hitreport::HitReport>) -> String {
    let Some(r) = &reply.result else {
        return ev_missing(reply);
    };
    let m = &r.matched;
    let mut out = format!(
        "Report: {}\r\nReport SHA-256: {}\r\nReport size: {} B\r\n\r\n\
         File: {}\r\nSHA-256: {}\r\nMatch status: {}\r\n\
         Hits: {} (a hit is a clue to check, not a detected attack)\r\n",
        r.report,
        r.report_sha256,
        r.report_size,
        m.source,
        m.sha256,
        rules_state_text(m.state),
        m.hits_total,
    );
    rules_set_text(&mut out, &m.rule_set);
    ev_findings(&mut out, "Notes", &m.findings);
    match_inventory_text(&mut out, m);
    out
}

/// The time window reply as text. Lines end with CR LF; per-channel and
/// per-event counts and the events in the window one per line, columns
/// separated by tabs.
/// The channel plan reply as text. Lines end with CR LF.
/// The local accounts reply as text. Lines end with CR LF.
pub fn acc_live_text(reply: &Reply<crate::local_accounts::AccountsReport>) -> String {
    use crate::local_accounts::state_text;
    let Some(r) = &reply.result else {
        return format!(
            "No local account list.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let yes = |v: bool| if v { "yes" } else { "no" };
    let num = |v: Option<u32>| v.map_or("unknown".to_string(), |n| n.to_string());
    let c = |k: &str| r.counts.get(k).copied().unwrap_or(0);
    let mut out = format!(
        "Local accounts: {}\r\nSource: {}\r\n\
         Mode: metadata only (no passwords, password hashes or SAM copy)\r\n\
         Read: {}\r\n\
         Accounts: {} (enabled {}, disabled {}, in the Administrators group {})\r\n\
         Local groups: {}, members: {} (deleted accounts: {})\r\n{}\r\n",
        state_text(r.state),
        r.source,
        r.observed_utc,
        c("accounts"),
        c("enabled"),
        c("disabled"),
        c("administrators"),
        c("groups"),
        c("members"),
        c("deleted_members"),
        r.note,
    );
    ev_findings(&mut out, "Notes", &r.findings);
    for a in &r.accounts {
        out.push_str(&format!(
            "\r\nAccount: {}\r\nSID: {} (RID {}{})\r\n\
             Type: {}; enabled: {}; locked out: {}\r\n\
             Privileges: {}; in the Administrators group: {}\r\n\
             Groups: {}\r\nLast sign-in: {}\r\nSign-in count: {}\r\n\
             Bad passwords: {}\r\nPassword age: {} s (set about {})\r\n\
             Password expired: {}\r\nAccount expires: {}\r\nFlags: {}\r\n\
             Full name: {}\r\nProfile: {}\r\n",
            a.name,
            opt(&a.sid),
            a.rid,
            a.well_known.map(|w| format!(", {w}")).unwrap_or_default(),
            a.account_type,
            yes(a.enabled),
            yes(a.locked),
            a.privilege,
            yes(a.administrator),
            if a.groups.is_empty() {
                "-".to_string()
            } else {
                a.groups.join(", ")
            },
            a.last_logon_utc.as_deref().unwrap_or("none"),
            num(a.logon_count),
            num(a.bad_password_count),
            a.password_age_seconds,
            opt(&a.password_last_set_utc),
            yes(a.password_expired),
            a.account_expires_utc.as_deref().unwrap_or("never"),
            a.flags.join(", "),
            opt(&a.full_name),
            opt(&a.profile),
        ));
    }
    for g in &r.groups {
        out.push_str(&format!(
            "\r\nGroup: {}\r\nSID: {} ({}); Administrators: {}\r\n",
            g.name,
            opt(&g.sid),
            g.sid_type,
            yes(g.administrators),
        ));
        match &g.members {
            None => out.push_str(&format!(
                "Members: not read (Windows error {})\r\n",
                g.members_error.unwrap_or(-1)
            )),
            Some(m) if m.is_empty() => out.push_str("Members: none\r\n"),
            Some(m) => {
                for x in m {
                    out.push_str(&format!(
                        "Member: {}\t{}\t{}\r\n",
                        opt(&x.name),
                        opt(&x.sid),
                        x.sid_type
                    ));
                }
            }
        }
    }
    out
}

pub fn ev_plan_text(reply: &Reply<crate::evtx::plan::PlanReport>) -> String {
    use crate::evtx::plan::state_text;
    let Some(r) = &reply.result else {
        return format!(
            "No channel plan.\r\nError: {}",
            reply.error.as_deref().unwrap_or("no description")
        );
    };
    let num = |v: Option<u64>| v.map_or("unknown".to_string(), |n| n.to_string());
    let yes = |v: Option<bool>| match v {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    };
    let mut out = format!(
        "Channel plan: {}\r\nSource: {}\r\n\r\n\
         From (inside the window): {} (FILETIME {})\r\n\
         To (outside the window): {} (FILETIME {})\r\n\
         Filter: {}\r\nFilter precision: {}\r\n\
         Events in the window in total: {}\r\n",
        if r.state == "ok" {
            "all channels available"
        } else {
            "deviations, see channel states"
        },
        r.source,
        r.start.utc,
        r.start.filetime,
        r.end.utc,
        r.end.filetime,
        r.query,
        if r.query_precision == "milliseconds" {
            "1 ms"
        } else {
            "100 ns"
        },
        r.events_planned,
    );
    ev_findings(&mut out, "Notes", &r.findings);
    for c in &r.channels {
        out.push_str(&format!(
            "\r\nChannel: {}\r\nStatus: {} ({})\r\n\
             Enabled: {}\r\nType: {}\r\nClassic log: {}\r\n\
             File: {}\r\nMaximum size: {} B\r\n\
             Records: {}\r\nOldest record number: {}\r\nFile size: {} B\r\n\
             In the window: {}{}\r\n",
            c.channel,
            state_text(c.state),
            c.state,
            yes(c.enabled),
            opt(&c.channel_type),
            yes(c.classic),
            opt(&c.log_file_path),
            num(c.max_size),
            num(c.records),
            num(c.oldest_record),
            num(c.file_size),
            num(c.in_window),
            if c.count_capped { " (at least)" } else { "" },
        ));
        for e in &c.errors {
            out.push_str(&format!(
                "Service error ({}): Windows code {}\r\n",
                e.step, e.code
            ));
        }
        ev_findings(&mut out, "Notes on the channel", &c.findings);
    }
    out
}

pub fn ev_window_text(reply: &Reply<crate::evtx::window::WindowReport>) -> String {
    let Some(r) = &reply.result else {
        return ev_missing(reply);
    };
    let bound = |b: &crate::evtx::window::Bound| {
        let sign = if b.offset_minutes < 0 { '-' } else { '+' };
        let m = b.offset_minutes.unsigned_abs();
        format!(
            "{} (given: {}, offset {sign}{:02}:{:02}, FILETIME {})",
            b.utc,
            b.given,
            m / 60,
            m % 60,
            b.filetime
        )
    };
    let mut out = format!(
        "File: {}\r\nSHA-256: {}\r\nSize: {} B\r\nTime window status: {}\r\n\r\n\
         From (inside the window): {}\r\n\
         To (outside the window): {}\r\n\
         Rule: from ≤ time < to; time from {}, stored by Windows in UTC\r\n\r\n\
         Records: {}\r\n\
         Before the window: {}\r\nIn the window: {}\r\nAfter the window: {}\r\n\
         Without a time (cannot be placed): {}, of these without a read event: {}\r\n\
         Total matches the number of records: {}\r\n\
         Events in the file: {} – {}\r\n\
         First and last in the window: {} – {}\r\n",
        r.source,
        r.sha256,
        r.size,
        ev_state_text(r.state),
        bound(&r.start),
        bound(&r.end),
        r.time_field,
        r.record_count,
        r.before,
        r.in_window,
        r.after,
        r.without_time,
        r.undecoded_records,
        if r.sum_matches { "yes" } else { "NO" },
        opt(&r.log_first_time),
        opt(&r.log_last_time),
        opt(&r.first_in_window),
        opt(&r.last_in_window),
    );
    ev_findings(&mut out, "Notes", &r.findings);
    if r.findings_total > r.findings.len() {
        out.push_str(&format!(
            "… and {} more notes (full list: --records)\r\n",
            r.findings_total - r.findings.len()
        ));
    }
    if !r.per_channel.is_empty() {
        out.push_str("\r\nChannels in the window:\r\nChannel\tEvents\r\n");
        for (c, n) in &r.per_channel {
            out.push_str(&format!("{c}\t{n}\r\n"));
        }
        out.push_str("\r\nKinds in the window:\r\nProvider\tEventID\tEvents\r\n");
        for k in &r.per_kind {
            out.push_str(&format!(
                "{}\t{}\t{}\r\n",
                k.provider,
                k.event_id
                    .map(|x| x.to_string())
                    .unwrap_or_else(|| "-".into()),
                k.count
            ));
        }
    }
    if !r.events.is_empty() {
        out.push_str(
            "\r\nEvents in the window:\r\nCreated UTC\tRecord\tChunk\tOffset\t\
             EventID\tChannel\tProvider\tComputer\r\n",
        );
        for e in &r.events {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\r\n",
                e.time_created,
                e.record_id,
                e.chunk,
                e.offset,
                e.event_id
                    .map(|x| x.to_string())
                    .unwrap_or_else(|| "-".into()),
                opt(&e.channel),
                e.provider,
                opt(&e.computer),
            ));
        }
    }
    if r.events_total > r.events.len() {
        out.push_str(&format!(
            "… and {} more events (full list: --records)\r\n",
            r.events_total - r.events.len()
        ));
    }
    out
}

/// The EV-02 reply as text. Lines end with CR LF.
pub fn ev_pair_text(reply: &Reply<crate::evtx::pair::PairReport>) -> String {
    let Some(r) = &reply.result else {
        return ev_missing(reply);
    };
    let kind = |a: &str| match a {
        "original_copy" => "copy of the original",
        "export" => "export (EvtExportLog, wevtutil epl)",
        _ => "other",
    };
    let side = |s: &crate::evtx::pair::Side| {
        format!(
            "File: {}\r\nAcquisition: {}\r\nSHA-256: {}\r\nSize: {} B\r\n\
             Header: {}, flags 0x{:08x}{}\r\nRecord status: {}\r\n\
             Records: {}, without an identity: {}, repeated: {}\r\nNumbers: {} – {}\r\n",
            s.source,
            kind(s.acquisition),
            s.sha256,
            s.size,
            s.header_state,
            s.header_flags,
            if s.dirty { " (dirty)" } else { "" },
            s.record_state,
            s.records,
            s.undecoded,
            s.duplicates,
            s.first_record_id
                .map(|x| x.to_string())
                .unwrap_or_else(|| "-".into()),
            s.last_record_id
                .map(|x| x.to_string())
                .unwrap_or_else(|| "-".into()),
        )
    };
    let state = match r.state {
        "ok" => "consistent: shared events have the same content",
        "rejected" => "rejected, one of the files is not a readable EVTX",
        _ => "deviations, see notes",
    };
    let mut out = format!(
        "Pair status: {state}\r\nRecord identity: {}\r\n\r\n{}\r\n{}\r\n\
         Paired (same content): {}\r\nSame identity, different content: {}\r\n\
         Only in the copy of the original: {}\r\nOnly in the export: {}\r\n\
         Pairs with identical record bytes: {}\r\n\
         Total matches the number of records in both files: {}\r\n",
        r.identity,
        side(&r.original),
        side(&r.export),
        r.paired,
        r.content_differs,
        r.original_only,
        r.export_only,
        r.bytes_identical,
        if r.sum_matches { "yes" } else { "NO" },
    );
    ev_findings(&mut out, "Notes", &r.findings);
    if r.findings_total > r.findings.len() {
        out.push_str(&format!(
            "… and {} more notes (full list: --all)\r\n",
            r.findings_total - r.findings.len()
        ));
    }
    if !r.pairs.is_empty() {
        out.push_str(
            "\r\nRecords:\r\nNumber\tStatus\tEventID\tProvider\tCreated UTC\t\
             Original (chunk:offset)\tExport (chunk:offset)\tSame bytes\r\n",
        );
        let at = |x: &Option<crate::evtx::pair::RecordRef>| {
            x.as_ref()
                .map(|x| format!("{}:{}", x.chunk, x.offset))
                .unwrap_or_else(|| "-".into())
        };
        for p in &r.pairs {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\r\n",
                p.record_id,
                p.state,
                p.event_id
                    .map(|x| x.to_string())
                    .unwrap_or_else(|| "-".into()),
                p.provider,
                opt(&p.time_created),
                at(&p.original),
                at(&p.export),
                if p.bytes_identical { "yes" } else { "no" },
            ));
        }
        if r.pairs_total > r.pairs.len() {
            out.push_str(&format!(
                "… and {} more records (full list: --all)\r\n",
                r.pairs_total - r.pairs.len()
            ));
        }
    }
    out
}

#[cfg(test)]
mod ev_tests {
    use super::*;
    use crate::evtx::sample;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn cred_usage_and_refusal_codes() {
        assert_eq!(cred_files(&args(&["cred-files"])).code, 64);
        assert_eq!(cred_header(&args(&["cred-header", "a", "b"])).code, 64);
        assert_eq!(cred_live(&args(&["cred-live", "x"])).code, 64);
        assert_eq!(live(&args(&["live"])).code, 64);
        assert_eq!(live(&args(&["live", "processes", "x"])).code, 64);
        assert_eq!(live(&args(&["live", "modules"])).code, 64);
        assert_eq!(live(&args(&["live", "modules", "x"])).code, 64);
        assert_eq!(live(&args(&["live", "modules", "4", "x"])).code, 64);
        assert_eq!(live(&args(&["live", "modules", "4", "1", "2"])).code, 64);
        #[cfg(not(windows))]
        for view in [
            &["live", "processes"][..],
            &["live", "connections"],
            &["live", "services"],
            &["live", "modules", "4"],
            &["live", "modules", "4", "134413344000000000"],
        ] {
            assert_eq!(live(&args(view)).code, 4);
        }
        assert_eq!(cred_window(&args(&["cred-window", "a", "b"])).code, 64);
        assert_eq!(cred_refuse(&args(&["cred-decrypt"])).code, 64);
        for c in ["cred-decrypt", "cred-export"] {
            let w = cred_refuse(&args(&[c, "brak/pliku"]));
            assert_eq!((w.status, w.code), ("rejected", 4));
            assert!(w.error.unwrap().contains("only credential metadata"));
        }
        #[cfg(not(windows))]
        assert!(
            cred_live(&args(&["cred-live"]))
                .error
                .unwrap()
                .contains("cred_windows_only")
        );
    }

    #[test]
    fn acc_live_usage_codes_and_text() {
        use crate::local_accounts::{Facts, report_with, sample};
        assert_eq!(acc_live(&args(&["acc-live", "x"])).code, 64);
        assert_eq!(acc_live(&args(&[])).code, 64);
        #[cfg(not(windows))]
        {
            let w = acc_live(&args(&["acc-live"]));
            assert_eq!((w.status, w.code), ("rejected", 4));
            assert!(w.error.unwrap().contains("acc_windows_only"));
        }
        let w = ev_reply(
            ACC_LIVE_USAGE,
            Some(Ok(report_with(&sample(), 1_797_800_000))),
            |x| x.state,
        );
        assert_eq!((w.status, w.code), ("ok", 0));
        let t = acc_live_text(&w);
        assert!(t.starts_with("Local accounts: no deviations\r\n"), "{t}");
        assert!(t.contains("Account: labtest\r\nSID: S-1-5-21-111-222-333-1001 (RID 1001)\r\n"));
        assert!(t.contains("SID: S-1-5-21-111-222-333-500 (RID 500, administrator)\r\n"));
        assert!(t.contains("Privileges: admin; in the Administrators group: yes\r\n"));
        assert!(
            t.contains("Group: Administrators\r\nSID: S-1-5-32-544 (alias); Administrators: yes")
        );
        assert!(t.contains("Member: -\tS-1-5-21-111-222-333-1003\tdeleted_account\r\n"));
        assert!(t.contains("Sign-in count: unknown\r\n"));
        assert!(t.contains("not evidence of account use"));
        assert!(!t.replace("\r\n", "").contains('\n'), "bare LF");
        let w = ev_reply(
            ACC_LIVE_USAGE,
            Some(Ok(report_with(
                &Facts {
                    users: Err(5),
                    groups: Err(5),
                },
                1_797_800_000,
            ))),
            |x| x.state,
        );
        assert_eq!((w.status, w.code), ("anomalies", 6));
        assert!(acc_live_text(&w).contains("(acc_users_failed)"));
        let w = ev_reply::<crate::local_accounts::AccountsReport>(
            ACC_LIVE_USAGE,
            Some(Err(Error::Invalid("ACC [acc_windows_only]: linux".into()))),
            |x| x.state,
        );
        assert!(acc_live_text(&w).starts_with("No local account list."));
    }

    #[test]
    fn memory_image_commands_and_codes() {
        use crate::mem::synth;
        let d = crate::mem::sample::dir("iface-image");
        let (image, _) = synth::scene();
        let text = |p: std::path::PathBuf| p.to_string_lossy().to_string();
        let i = text(image.save(&d.0, "obraz"));
        let p = text(synth::save_json(&d.0, "profil.json", &synth::profile()));
        let s = text(synth::save_json(&d.0, "symbole.json", &synth::symbols()));
        let mut other = synth::profile();
        other["build"] = 1.into();
        let foreign = text(synth::save_json(&d.0, "obcy.json", &other));
        let (out, html) = (text(d.0.join("export")), text(d.0.join("r.html")));
        let run = |a: &[&str]| {
            let a = args(a);
            match a[0].as_str() {
                "mem-map" => mem_map(&a).code,
                "mem-view" => mem_view(&a).code,
                "mem-profile" => mem_profile(&a).code,
                "mem-procs" => mem_procs(&a).code,
                "mem-times" => mem_times(&a).code,
                "mem-export" => mem_export(&a).code,
                "vol-symbols" => vol_symbols(&a).code,
                "vol-dtb" => vol_dtb(&a).code,
                "vol-translate" => vol_translate(&a).code,
                "vol-procs" => vol_procs(&a).code,
                "vol-compare" => vol_compare(&a).code,
                _ => mem_report(&a).code,
            }
        };
        let good: [&[&str]; 13] = [
            &["mem-map", &i],
            &["mem-view", &i, "0x0", "16"],
            &["mem-profile", &i, &p],
            &["mem-procs", &i, &p],
            &["mem-times", &i, &p],
            &["mem-export", &i, &p, &out],
            &["vol-symbols", &i, &s],
            &["vol-dtb", &i],
            &["vol-translate", &i, "0x1000"],
            &["vol-procs", &i, &s],
            &["vol-procs", &i, &s, "--pid", "4"],
            &["vol-compare", &i, &p, &s],
            &["mem-report", &i, &p, &html, "--symbols", &s],
        ];
        for a in good {
            let mut gone = a.to_vec();
            gone[1] = "/nonexistent/difiro/obraz.json";
            assert_eq!(run(&gone), 3, "{a:?}");
            let code = run(a);
            assert!(matches!(code, 0 | 6), "{a:?} {code}");
            // One argument less and one flag more.
            assert_eq!(run(&a[..1]), 64, "{a:?}");
            assert_eq!(run(&[a, &["--inne"]].concat()), 64, "{a:?}");
        }
        // A second export or page never replaces the first.
        assert_eq!(run(&["mem-export", &i, &p, &out]), 4);
        assert_eq!(run(&["mem-report", &i, &p, &html]), 4);
        // A foreign profile is refused by every command that needs one.
        for a in [
            &["mem-profile", &i, &foreign] as &[&str],
            &["mem-procs", &i, &foreign],
            &["mem-times", &i, &foreign],
            &["vol-compare", &i, &foreign, &s],
        ] {
            assert_eq!(run(a), 4, "{a:?}");
        }
        for bad in [
            &["mem-view", &i, "x", "16"] as &[&str],
            &["mem-view", &i, "0", "-1"],
            &["vol-translate", &i, "--dtb", "0x1000"],
            &["vol-translate", &i, "0x1000", "--dtb", "x"],
            &["vol-procs", &i, &s, "--pid", "4", "--pid", "4"],
            &["vol-procs", &i, &s, "--images", "a"],
            &["mem-report", &i, &p, &html, "--symbols", "--x"],
        ] {
            assert_eq!(run(bad), 64, "{bad:?}");
        }
    }

    #[test]
    fn mem_and_hh_usage_codes_and_text() {
        assert_eq!(mem_modules(&args(&["mem-modules"])).code, 64);
        assert_eq!(mem_modules(&args(&["mem-modules", "a", "b"])).code, 64);
        assert_eq!(hh_scan(&args(&["hh-scan"])).code, 64);
        assert_eq!(hh_scan(&args(&["hh-scan", "m.json", "--pid"])).code, 64);
        assert_eq!(
            hh_scan(&args(&["hh-scan", "m.json", "--pid", "x"])).code,
            64
        );
        assert_eq!(
            hh_scan(&args(&[
                "hh-scan", "m.json", "--images", "a", "--images", "b"
            ]))
            .code,
            64
        );
        assert_eq!(
            hh_scan(&args(&["hh-scan", "m.json", "--pid", "1", "--pid", "1"])).code,
            64
        );
        let r = mem_modules(&args(&["mem-modules", "/nonexistent/difiro/m.json"]));
        assert_eq!(r.code, 3);
        assert!(mem_modules_text(&r).starts_with("No module list."));
        let r = hh_scan(&args(&[
            "hh-scan",
            "/nonexistent/difiro/m.json",
            "--pid",
            "4",
        ]));
        assert_eq!(r.code, 3);
        assert!(hh_scan_text(&r).starts_with("No assessment range."));
    }

    #[test]
    fn mem_and_hh_reply_codes_and_text() {
        use crate::mem::sample::*;
        let d = dir("iface-mem");
        let exe = pe_file(64, 0x1_4000_0000, &[SampleSection::code(&[0xc3; 8])]);
        std::fs::create_dir_all(d.0.join("img").join("Lab")).unwrap();
        std::fs::write(d.0.join("img").join("Lab").join("a.exe"), &exe).unwrap();
        let mut b = Builder::default();
        let o = b.put(&map_image(&exe));
        b.processes.push(process(
            7,
            "a.exe",
            "read",
            vec![present(0x1_4000_0000, 2, o)],
            "complete",
            &[(0x1_4000_0000, 0x2000, "C:\\Lab\\a.exe")],
        ));
        let m = b.write(&d, "m");
        let ms = m.to_string_lossy().to_string();
        let img = d.0.join("img").to_string_lossy().to_string();
        let r = mem_modules(&args(&["mem-modules", &ms]));
        assert_eq!((r.status, r.code), ("ok", 0));
        let t = mem_modules_text(&r);
        assert!(t.contains("PID 7 a.exe") && t.contains("\r\n"));
        let r = hh_scan(&args(&["hh-scan", &ms, "--images", &img]));
        assert_eq!((r.status, r.code), ("ok", 0), "{:?}", r.result);
        assert!(hh_scan_text(&r).contains("in range, complete"));
        let r = hh_scan(&args(&["hh-scan", &ms]));
        assert_eq!((r.status, r.code), ("incomplete", 6));
        assert!(hh_scan_text(&r).contains("no reference image folder given"));
        let r = hh_compare(&args(&["hh-compare", &ms, "--images", &img]));
        assert_eq!((r.status, r.code), ("ok", 0), "{:?}", r.result);
        let t = hh_compare_text(&r);
        assert!(t.contains("all modules consistent") && t.contains("\r\n"));
        for bad in [
            vec!["hh-compare", &ms],
            vec!["hh-compare", &ms, "--images", &img, "--images", &img],
            vec!["hh-compare", &ms, "--images", &img, "--pid", "x"],
            vec![
                "hh-compare",
                &ms,
                "--images",
                &img,
                "--pid",
                "7",
                "--pid",
                "7",
            ],
            vec!["hh-compare", "--images", &img],
        ] {
            let r = hh_compare(&args(&bad));
            assert_eq!((r.status, r.code), ("usage", 64), "{bad:?}");
        }
        let r = hh_compare(&args(&["hh-compare", &ms, "--images", &img, "--pid", "9"]));
        assert_eq!((r.status, r.code), ("incomplete", 6));
        let mut changed = exe.clone();
        changed[0x400] ^= 0xff;
        std::fs::write(d.0.join("img").join("Lab").join("a.exe"), &changed).unwrap();
        let r = hh_compare(&args(&["hh-compare", &ms, "--images", &img]));
        assert_eq!((r.status, r.code), ("deviations", 6), "{:?}", r.result);
        assert!(
            hh_compare_text(&r).contains("1 different")
                && hh_compare_text(&r).contains("RVA 0x1000")
        );
        let t = hh_compare_text(&r);
        assert!(
            t.contains("difference runs: 1")
                && t.contains("bytes from the reference file at 0x400")
                && t.contains("without a reference:")
                && t.contains("    relocations: ")
                && t.contains("ImageBase field: ")
                && !t.contains("(after relocation)"),
            "{t}"
        );
        let x = &r.result.as_ref().unwrap().processes[0].modules[0];
        assert_eq!(
            (x.runs[0].rva, x.runs[0].file_offset, x.runs[0].source),
            (0x1000, Some(0x400), "file")
        );
        std::fs::write(d.0.join("m.bin"), b"changed").unwrap();
        let r = mem_modules(&args(&["mem-modules", &ms]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let r = hh_compare(&args(&["hh-compare", &ms, "--images", &img]));
        assert_eq!((r.status, r.code), ("rejected", 4));
    }

    #[test]
    fn hh_eval_reply_codes_matrix_and_refusals() {
        use crate::mem::sample::*;
        let d = dir("iface-hh06");
        let c = crate::mem::hheval::corpus::write(&d.0);
        let s = |p: &Path| p.to_string_lossy().to_string();
        let (ms, ls, img) = (s(&c.model), s(&c.labels), s(&c.images));
        let page = s(&d.0.join("macierz.html"));
        let r = hh_eval(&args(&[
            "hh-eval", &ms, &ls, "--report", &page, "--images", &img,
        ]));
        assert_eq!((r.status, r.code), ("ok", 0), "{:?}", r.error);
        let t = hh_eval_text(&r);
        assert!(
            t.contains("Samples: 10, matched: 10\r\n")
                && t.contains("  consistent: 3 0 0 3\r\n")
                && t.contains("  deviation: 0 4 0 4\r\n")
                && t.contains("  not assessed: 0 0 3 3\r\n")
                && t.contains("  sensitivity: 4 of 4 (100.0%)\r\n")
                && t.contains("  false positives: 0 of 3 (0.0%)\r\n")
                && t.contains("Disagreements: 0\r\n")
                && t.contains("Report SHA-256: ")
                && t.contains("not the ability to detect attacks"),
            "{t}"
        );
        assert!(d.0.join("macierz.html").exists());
        // Without the page; one PID filter after the flag.
        let r = hh_eval(&args(&[
            "hh-eval", &ms, &ls, "--images", &img, "--pid", "100",
        ]));
        assert_eq!((r.status, r.code), ("incomplete", 6), "{:?}", r.error);
        assert!(hh_eval_text(&r).contains("Labels without an observation: "));
        for bad in [
            vec!["hh-eval", &ms, &ls],
            vec!["hh-eval", &ms, "--images", &img],
            vec!["hh-eval", &ms, &ls, "--images", &img, "--report"],
            vec![
                "hh-eval", &ms, &ls, "--images", &img, "--report", "a.html", "--report", "b.html",
            ],
            vec![
                "hh-eval", &ms, &ls, "--images", &img, "--report", "a.html", "--images", &img,
            ],
            vec![
                "hh-eval", &ms, &ls, "--pid", "1", "--report", "a.html", "--pid", "1",
            ],
        ] {
            let r = hh_eval(&args(&bad));
            assert_eq!((r.status, r.code), ("usage", 64), "{bad:?}");
        }
        // The page exists already; labels of another model.
        let again = ["hh-eval", &ms, &ls, "--images", &img, "--report", &page];
        let r = hh_eval(&args(&again));
        assert_eq!((r.status, r.code), ("rejected", 4));
        assert!(hh_eval_text(&r).starts_with("No matrix of groups against labels."));
        let t = std::fs::read_to_string(&c.labels).unwrap();
        std::fs::write(&c.labels, t.replace(&c.model_sha256, &"0".repeat(64))).unwrap();
        let r = hh_eval(&args(&["hh-eval", &ms, &ls, "--images", &img]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        assert!(r.error.unwrap().contains("[hh_labels_model_mismatch]"));
        let r = hh_eval(&args(&[
            "hh-eval",
            &ms,
            &s(&d.0.join("brak.json")),
            "--images",
            &img,
        ]));
        assert_eq!(r.code, 3);
    }

    /// The rows and headers shown by the HH window: groups in report order,
    /// the matrix row by row, no evaluative words.
    #[test]
    fn hh_window_rows_and_headlines() {
        use crate::mem::sample::*;
        let d = dir("iface-hh-okno");
        let c = crate::mem::hheval::corpus::write(&d.0);
        let s = |p: &Path| p.to_string_lossy().to_string();
        let (ms, ls, img) = (s(&c.model), s(&c.labels), s(&c.images));
        let page = s(&d.0.join("grupy.html"));
        let r = hh_report(&args(&["hh-report", &ms, &page, "--images", &img]));
        assert_eq!((r.status, r.code), ("deviations", 6), "{:?}", r.error);
        let rows = hh_report_rows(r.result.as_ref().unwrap());
        let groups: Vec<&str> = rows.iter().map(|x| x[0].as_str()).collect();
        let n = |g: &str| groups.iter().filter(|x| **x == g).count();
        assert_eq!(
            (n("consistent"), n("deviation"), n("not assessed")),
            (3, 4, 3)
        );
        assert!(groups.is_sorted_by_key(|g| {
            ["consistent", "deviation", "not assessed"]
                .iter()
                .position(|x| x == g)
        }));
        let blocked = rows.iter().find(|x| x[1] == "200").unwrap();
        assert_eq!(
            blocked[..4],
            ["not assessed", "200", "zablokowany.exe", "(whole process)"]
        );
        assert_eq!(
            hh_report_headline(&r),
            "Deviations from the reference files, not a diagnosis · new report saved · deviations · code 6"
        );
        let r = hh_report(&args(&["hh-report", &ms, &page, "--images", &img]));
        assert_eq!(
            hh_report_headline(&r),
            "Refused · no report · rejected · code 4"
        );
        let two = s(&d.0.join("grupy-pid.html"));
        let r = hh_report(&args(&[
            "hh-report",
            &ms,
            &two,
            "--images",
            &img,
            "--pid",
            "100",
            "--pid",
            "101",
        ]));
        let some = hh_report_rows(r.result.as_ref().unwrap());
        // The process outside the filter stays listed, marked as excluded.
        assert_eq!(some.len(), 10, "{some:?}");
        let out = some.iter().find(|x| x[1] == "200").unwrap();
        assert_eq!(out[0], "not assessed");
        assert!(out[4].contains("outside the PID filter"), "{out:?}");
        let r = hh_report(&args(&["hh-report", &ms, &page]));
        assert!(hh_report_headline(&r).starts_with("Choose the model, the image folder"));
        let r = hh_eval(&args(&["hh-eval", &ms, &ls, "--images", &img]));
        assert_eq!(
            hh_eval_headline(&r),
            "All samples in groups that agree with the labels · no report · ok · code 0"
        );
        assert_eq!(
            hh_eval_rows(r.result.as_ref().unwrap()),
            [
                ["consistent", "3", "0", "0", "3"],
                ["deviation", "0", "4", "0", "4"],
                ["not assessed", "0", "0", "3", "3"],
            ]
            .map(|x| x.map(String::from))
        );
        let r = hh_eval(&args(&[
            "hh-eval",
            &ms,
            &s(&d.0.join("brak.json")),
            "--images",
            &img,
        ]));
        assert_eq!(
            hh_eval_headline(&r),
            "Read or write error · no matrix · io_error · code 3"
        );
        for t in rows.iter().flatten() {
            let t = t.to_lowercase();
            assert!(!t.contains("malicious") && !t.contains("wykryto"), "{t}");
        }
    }

    #[test]
    fn hh_report_reply_codes_groups_and_refusals() {
        use crate::mem::sample::*;
        let d = dir("iface-hh05");
        let exe = pe_file(64, 0x1_4000_0000, &[SampleSection::code(&[0xc3; 8])]);
        std::fs::create_dir_all(d.0.join("img").join("Lab")).unwrap();
        std::fs::write(d.0.join("img").join("Lab").join("a.exe"), &exe).unwrap();
        let mut b = Builder::default();
        let o = b.put(&map_image(&exe));
        b.processes.push(process(
            7,
            "a.exe",
            "read",
            vec![present(0x1_4000_0000, 2, o)],
            "complete",
            &[(0x1_4000_0000, 0x2000, "C:\\Lab\\a.exe")],
        ));
        let m = b.write(&d, "m");
        let ms = m.to_string_lossy().to_string();
        let img = d.0.join("img").to_string_lossy().to_string();
        let out = |n: &str| d.0.join(n).to_string_lossy().to_string();
        let r = hh_report(&args(&[
            "hh-report",
            &ms,
            &out("ok.html"),
            "--images",
            &img,
        ]));
        assert_eq!((r.status, r.code), ("ok", 0), "{:?}", r.error);
        let t = hh_report_text(&r);
        assert!(
            t.contains("  consistent: 1\r\n")
                && t.contains("  deviation: 0\r\n")
                && t.contains("Group total matches the number of modules (1): yes")
                && t.contains("[consistent] ")
                && t.contains("PID 7 a.exe: C:\\Lab\\a.exe: 2 pages match"),
            "{t}"
        );
        for bad in [
            vec!["hh-report", &ms, "--images", &img],
            vec!["hh-report", &ms, "x.html"],
            vec!["hh-report", &ms, "x.html", "--pid", "7"],
            vec!["hh-report", &ms, "x.html", "--images", &img, "--pid"],
            vec!["hh-report", "--images", &img, "x.html"],
        ] {
            let r = hh_report(&args(&bad));
            assert_eq!((r.status, r.code), ("usage", 64), "{bad:?}");
        }
        let r = hh_report(&args(&[
            "hh-report",
            &ms,
            &out("ok.html"),
            "--images",
            &img,
        ]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        assert!(hh_report_text(&r).starts_with("No image comparison report."));
        let r = hh_report(&args(&["hh-report", &ms, &out("r.txt"), "--images", &img]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let mut changed = exe.clone();
        changed[0x400] ^= 0xff;
        std::fs::write(d.0.join("img").join("Lab").join("a.exe"), &changed).unwrap();
        let r = hh_report(&args(&[
            "hh-report",
            &ms,
            &out("odch.html"),
            "--images",
            &img,
        ]));
        assert_eq!((r.status, r.code), ("deviations", 6));
        let t = hh_report_text(&r);
        assert!(
            t.contains("  deviation: 1\r\n") && t.contains("RVA 0x1000"),
            "{t}"
        );
        let r = hh_report(&args(&[
            "hh-report",
            &ms,
            &out("filtr.html"),
            "--images",
            &img,
            "--pid",
            "9",
        ]));
        assert_eq!((r.status, r.code), ("incomplete", 6));
        assert!(hh_report_text(&r).contains("processes without modules to assess: 1"));
    }

    #[test]
    fn acc_state_usage_codes_and_text() {
        use crate::evtx::accounts::build::{a, acc_records};
        use crate::evtx::sample;
        assert_eq!(acc_state(&args(&["acc-state"])).code, 64);
        assert_eq!(acc_state(&args(&["acc-state", "S"])).code, 64);
        assert_eq!(acc_state(&args(&["acc-state", "S", "--accounts"])).code, 64);
        assert_eq!(acc_state(&args(&["acc-state", "--accounts", "J"])).code, 64);
        let pc = "S-1-5-21-1111111111-2222222222-3333333333";
        let (gone, kept, adm) = (
            format!("{pc}-1002"),
            format!("{pc}-1001"),
            format!("{pc}-500"),
        );
        let f = |sid: &str, name: &str| -> Vec<(String, String)> {
            [
                ("TargetSid", sid),
                ("TargetUserName", name),
                ("TargetDomainName", "LAB-01"),
                ("SubjectUserSid", adm.as_str()),
                ("SubjectUserName", "admin-lab"),
                ("SubjectDomainName", "LAB-01"),
                ("SubjectLogonId", "0x30dc2"),
            ]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
        };
        let (f1, f2) = (f(&kept, "acctest1"), f(&gone, "acctest2"));
        fn r(v: &[(String, String)]) -> Vec<(&str, &str)> {
            v.iter().map(|(k, x)| (k.as_str(), x.as_str())).collect()
        }
        let (r1, r2) = (r(&f1), r(&f2));
        let evs = vec![a(1, 4720, 0, &r1), a(2, 4720, 1, &r2), a(3, 4726, 4, &r2)];
        let mut ev = sample::file_header(1, 4, 0);
        ev.extend(sample::chunk_of(&acc_records(&evs)));
        let d = sample::dir("acc05i");
        let log = sample::write(&d, "Security.evtx", &ev);
        let live = |accounts: &[(&str, &str)]| {
            let acc: Vec<serde_json::Value> = accounts
                .iter()
                .map(|(s, n)| serde_json::json!({"name": n, "sid": s}))
                .collect();
            serde_json::json!({"status": "ok", "code": 0, "result": {
                "schema": "difiro.acc-live/1",
                "observed_utc": "2026-12-18T09:00:00.0000000Z",
                "state": "ok", "accounts": acc, "groups": []
            }})
            .to_string()
        };
        let ok_json = sample::write(&d, "ok.json", live(&[(&kept, "acctest1")]).as_bytes());
        let bad_json = sample::write(
            &d,
            "bad.json",
            live(&[(&kept, "acctest1"), (&gone, "acctest2")]).as_bytes(),
        );
        let other = sample::write(&d, "other.json", br#"{"schema":"difiro.acc-profiles/1"}"#);
        let junk = sample::write(&d, "junk.evtx", &[0u8; 8192]);
        let l = log.to_str().unwrap();
        let run = |p: &str, j: &std::path::Path| {
            acc_state(&args(&["acc-state", p, "--accounts", j.to_str().unwrap()]))
        };
        let ok = run(l, &ok_json);
        let contra = run(l, &bad_json);
        let wrong = run(l, &other);
        let missing = run(l, &d.0.join("brak.json"));
        let rejected = run(junk.to_str().unwrap(), &ok_json);
        let station = acc_state(&args(&["acc-state", l, "--live-accounts"]));
        assert_eq!((ok.status, ok.code), ("ok", 0), "{:?}", ok.error);
        assert_eq!((contra.status, contra.code), ("incomplete", 6));
        assert_eq!((wrong.status, wrong.code), ("rejected", 4));
        assert!(
            wrong
                .error
                .as_deref()
                .unwrap()
                .contains("acc_state_live_schema")
        );
        assert_eq!((missing.status, missing.code), ("io_error", 3));
        assert_eq!(rejected.code, 4, "{:?}", rejected.error);
        #[cfg(not(windows))]
        {
            assert_eq!((station.status, station.code), ("rejected", 4));
            assert!(station.error.unwrap().contains("acc_windows_only"));
        }
        #[cfg(windows)]
        let _ = station;
        let t = acc_state_text(&ok);
        assert!(
            t.starts_with("Account state against the log: both sources compared\r\n"),
            "{t}"
        );
        assert!(t.contains("deleted (only in an event): 1;"), "{t}");
        assert!(t.contains(&format!("Account: {gone} (acctest2)\r\n")));
        assert!(t.contains("Result: account deleted: visible only in the event, absent from the state (deleted_absent)\r\n"));
        assert!(t.contains("In the state: absent\r\n"));
        assert!(
            t.contains(
                "Last life cycle event: deletion 2026-12-18T08:04:00.0000000Z (record 3, EventRecordID 3)\r\n"
            ),
            "{t}"
        );
        assert!(t.contains("In the state: present as acctest1\r\n"));
        assert!(t.contains("(account_deleted_log_only)"));
        assert!(!t.replace("\r\n", "").contains('\n'), "bare LF");
        assert!(acc_state_text(&contra).contains("(account_deleted_but_present)"));
        assert!(acc_state_text(&wrong).starts_with("No account state comparison.\r\n"));
    }

    #[test]
    fn acc_profiles_usage_codes_and_text() {
        use crate::hive::profiles::{compare, read, tests::lab};
        assert_eq!(acc_profiles(&args(&["acc-profiles"])).code, 64);
        assert_eq!(
            acc_profiles(&args(&["acc-profiles", "--live-accounts"])).code,
            64
        );
        assert_eq!(acc_profiles(&args(&["acc-profiles", "S", "--x"])).code, 64);
        let dir = std::env::temp_dir().join(format!("difiro-acc03i-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (s, junk) = (dir.join("SOFTWARE"), dir.join("junk"));
        std::fs::write(&s, lab()).unwrap();
        std::fs::write(&junk, vec![0u8; 8192]).unwrap();
        let ok = acc_profiles(&args(&["acc-profiles", s.to_str().unwrap()]));
        let live = acc_profiles(&args(&[
            "acc-profiles",
            s.to_str().unwrap(),
            "--live-accounts",
        ]));
        let bad = acc_profiles(&args(&["acc-profiles", junk.to_str().unwrap()]));
        let gone = acc_profiles(&args(&["acc-profiles", dir.join("none").to_str().unwrap()]));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!((ok.status, ok.code), ("ok", 0));
        assert_eq!((bad.status, bad.code), ("rejected", 4));
        assert_eq!((gone.status, gone.code), ("io_error", 3));
        #[cfg(not(windows))]
        {
            assert_eq!((live.status, live.code), ("rejected", 4));
            assert!(live.error.unwrap().contains("acc_windows_only"));
        }
        #[cfg(windows)]
        let _ = live;
        let t = acc_profiles_text(&ok);
        assert!(t.starts_with("User profiles: whole copy read\r\n"), "{t}");
        assert!(t.contains("Accounts: not compared (without --live-accounts)\r\n"));
        assert!(t.contains(r"Path: C:\Users\acctest9"));
        assert!(t.contains("Loaded: 2026-12-18T10:00:00.0000000Z\r\n"));
        assert!(t.contains("Unloaded: none (raw 0)\r\n"));
        assert!(t.contains("State: 0x100;"));
        assert!(t.contains("(matches the key name)"));
        assert!(t.contains("(set aside .bak)"));
        assert!(!t.replace("\r\n", "").contains('\n'), "bare LF");
        let pc = "S-1-5-21-1111111111-2222222222-3333333333";
        let mut r = read(&lab(), "SOFTWARE", "aa").unwrap();
        compare(
            &mut r,
            &[(format!("{pc}-1001"), "labtest".into())],
            "2026-12-18T21:00:00Z",
        );
        let w = ev_reply(ACC_PROFILES_USAGE, Some(Ok(r)), |x| x.state);
        let t = acc_profiles_text(&w);
        assert!(
            t.contains(
                "With a local account: 2; without an account: 1; from outside this computer: 1\r\n"
            ),
            "{t}"
        );
        assert!(t.contains("account: local_account (labtest)\r\n"));
        assert!(t.contains("account: no_account\r\n"));
        assert!(t.contains("(profile_without_account)"));
        assert!(acc_profiles_text(&bad).starts_with("No profile list.\r\nError: "));
    }

    #[test]
    fn ev_plan_usage_codes_and_text() {
        use crate::evtx::plan::{Config, Counters, Facts, plan_with};
        let (s, e) = ("2026-12-18T08:00:00+01:00", "2026-12-18T09:00:00Z");
        assert_eq!(ev_plan(&args(&["ev-plan", s, e])).code, 64);
        assert_eq!(ev_plan(&args(&["ev-plan"])).code, 64);
        let w = ev_plan(&args(&["ev-plan", e, s, "Application"]));
        assert_eq!((w.status, w.code), ("rejected", 4));
        assert!(w.error.as_deref().unwrap().contains("window_reversed"));
        assert!(ev_plan_text(&w).starts_with("No channel plan."));
        let w = ev_plan(&args(&["ev-plan", s, e, "System", "SYSTEM"]));
        assert!(
            w.error
                .as_deref()
                .unwrap()
                .contains("plan_channel_duplicate")
        );
        let w = ev_plan(&args(&["ev-plan", s, e, r"C:\x\System.evtx"]));
        assert!(w.error.as_deref().unwrap().contains("plan_channel_is_path"));
        #[cfg(not(windows))]
        {
            let w = ev_plan(&args(&["ev-plan", s, e, "Application"]));
            assert_eq!((w.status, w.code), ("rejected", 4));
            assert!(w.error.as_deref().unwrap().contains("plan_windows_only"));
        }
        let ok = |n| Facts {
            config: Ok(Config {
                enabled: Some(true),
                channel_type: Some(1),
                ..Config::default()
            }),
            log: Ok(Counters {
                records: Some(10),
                ..Counters::default()
            }),
            window: Ok((n, false)),
        };
        let names = args(&["Application", "None"]);
        let r = plan_with(s, e, &names, &mut |c, _, _| {
            if c == "None" {
                Facts {
                    config: Err(15007),
                    log: Err(15007),
                    window: Err(15007),
                }
            } else {
                ok(4)
            }
        });
        let w = ev_reply(EV_PLAN_USAGE, Some(r), |x| x.state);
        assert_eq!((w.status, w.code), ("anomalies", 6));
        let t = ev_plan_text(&w);
        assert!(t.contains(
            "Channel: Application\r\nStatus: ready to collect, the window has events (planned)"
        ));
        assert!(t.contains("Channel: None\r\nStatus: channel not found (channel_missing)"));
        assert!(t.contains("Type: Operational"));
        assert!(t.contains("Service error (query): Windows code 15007"));
        assert!(t.contains("Events in the window in total: 4"));
        assert!(t.contains("2026-12-18T07:00:00.000Z"));
        let r = plan_with(s, e, &names[..1], &mut |_, _, _| ok(0));
        let w = ev_reply(EV_PLAN_USAGE, Some(r), |x| x.state);
        assert_eq!((w.status, w.code), ("ok", 0));
        assert!(ev_plan_text(&w).contains("(window_empty)"));
    }

    #[test]
    fn ev_window_usage_codes_and_text() {
        let d = sample::dir("iface-window");
        let mut f = sample::file_header(1, 4, 0);
        f.extend(sample::chunk_of(
            &crate::evtx::binxml::build::event_records(&[1, 2, 3], Some(3)),
        ));
        let p = sample::write(&d, "a.evtx", &f);
        let g = p.to_str().unwrap();
        let (s, e) = ("2026-12-18T08:30:00+01:00", "2026-12-18T09:00:00Z");
        assert_eq!(ev_window(&args(&["ev-window", g, s])).code, 64);
        assert_eq!(ev_window(&args(&["ev-window", g, s, e, "--all"])).code, 64);
        let w = ev_window(&args(&["ev-window", g, e, s]));
        assert_eq!((w.status, w.code), ("rejected", 4));
        assert!(w.error.as_deref().unwrap().contains("window_reversed"));
        assert!(ev_window_text(&w).starts_with("No EVTX file description."));
        let z = ev_window(&args(&["ev-window", g, "2026-12-18T07:30:00", e]));
        assert!(z.error.as_deref().unwrap().contains("window_zone_missing"));
        assert_eq!(z.code, 4);
        // Record 3 has no template: it cannot be placed, so 6.
        let w = ev_window(&args(&["ev-window", g, s, e, "--records"]));
        assert_eq!((w.status, w.code), ("anomalies", 6));
        let r = w.result.as_ref().unwrap();
        assert_eq!(
            (r.before, r.in_window, r.after, r.without_time),
            (0, 2, 0, 1)
        );
        let t = ev_window_text(&w);
        assert!(t.contains(
            "From (inside the window): 2026-12-18T07:30:00.0000000Z (given: 2026-12-18T08:30:00+01:00, offset +01:00, FILETIME 134420526000000000)\r\n"
        ));
        assert!(t.contains("In the window: 2\r\n"));
        assert!(t.contains("Total matches the number of records: yes\r\n"));
        assert!(t.contains("\r\nApplication\t2\r\n"));
        assert!(t.contains("\r\nDiFiro-Lab\t4624\t2\r\n"));
        assert!(t.contains("\r\n2026-12-18T08:00:00.0000000Z\t1\t"));
        assert!(t.contains("(window_records_undecoded)"));
    }

    #[test]
    fn ev_pair_usage_codes_and_text() {
        use crate::evtx::binxml::build::event_records;
        let d = sample::dir("iface-pair");
        let mut o = sample::file_header(1, 4, 0);
        o.extend(sample::chunk_of(&event_records(&[1, 2, 3], None)));
        let mut e = sample::file_header(2, 5, 0);
        e.extend(sample::chunk_of(&event_records(&[2], None)));
        e.extend(sample::chunk_of(&event_records(&[3, 4], None)));
        let po = sample::write(&d, "Application.evtx", &o);
        let pe = sample::write(&d, "Application-epl.evtx", &e);
        let (go, ge) = (po.to_str().unwrap(), pe.to_str().unwrap());
        assert_eq!(ev_pair(&args(&["ev-pair", go])).code, 64);
        assert_eq!(ev_pair(&args(&["ev-pair", go, ge, "--records"])).code, 64);
        let w = ev_pair(&args(&["ev-pair", go, go]));
        assert_eq!((w.status, w.code), ("rejected", 4));
        assert!(w.error.as_deref().unwrap().contains("pair_same_file"));
        assert!(ev_pair_text(&w).starts_with("No EVTX file description."));
        let w = ev_pair(&args(&["ev-pair", go, ge]));
        assert_eq!((w.status, w.code), ("ok", 0), "{:?}", w.error);
        let r = w.result.as_ref().unwrap();
        assert_eq!((r.paired, r.original_only, r.export_only), (2, 1, 1));
        let t = ev_pair_text(&w);
        assert!(t.starts_with("Pair status: consistent"));
        assert!(t.contains("Acquisition: copy of the original\r\n"));
        assert!(t.contains("Acquisition: export (EvtExportLog, wevtutil epl)\r\n"));
        assert!(t.contains("Paired (same content): 2\r\n"));
        assert!(t.contains("Total matches the number of records in both files: yes\r\n"));
        assert!(t.contains("\r\n2\tpaired\t4624\tDiFiro-Lab\t"));
        assert!(t.contains("\r\n1\toriginal_only\t"));
        assert!(t.contains("(pair_export_only)"));
        let w = ev_pair(&args(&[
            "ev-pair",
            go,
            &d.0.join("brak.evtx").to_string_lossy(),
        ]));
        assert_eq!((w.status, w.code), ("io_error", 3));
    }

    #[test]
    fn ev_report_usage_codes_and_text() {
        use crate::evtx::accounts::build::{a, acc_records};
        let d = sample::dir("iface-report");
        let mut f = sample::file_header(1, 3, 0);
        f.extend(sample::chunk_of(&acc_records(&[
            a(1, 4720, 0, &[("TargetUserName", "x")]),
            a(2, 4732, 1, &[("TargetUserName", "y")]),
        ])));
        let p = sample::write(&d, "Security.evtx", &f);
        let rules = sample::write(
            &d,
            "r.json",
            br#"{"schema":"difiro.ev-rules/1","name":"lab","version":"1","rules":[
            {"id":"ACC-NEW","logsource":{"product":"windows","service":"security"},
             "detection":{"sel":{"EventID":4720},"condition":"sel"}}]}"#,
        );
        let (g, r) = (p.to_str().unwrap(), rules.to_str().unwrap());
        let out = d.0.join("raport.html");
        let o = out.to_str().unwrap();
        assert_eq!(ev_report(&args(&["ev-report", g, r])).code, 64);
        assert_eq!(ev_report(&args(&["ev-report", g, r, o, "--all"])).code, 64);
        let x = ev_report(&args(&["ev-report", g, r, o]));
        assert_eq!((x.status, x.code), ("ok", 0));
        let t = ev_report_text(&x);
        assert!(t.starts_with(&format!("Report: {o}\r\nReport SHA-256: ")));
        assert!(t.contains(
            "Reconciliation: evaluated 2, rejected 0, skipped 0, total 2, records read 2, by chunk headers 2\r\n"
        ));
        assert!(t.contains("Total matches the reconciliation: yes\r\n"));
        assert!(t.contains("\r\nSecurity\t2\t0\t1\t1\r\n"));
        // The page exists now and is never overwritten.
        let again = ev_report(&args(&["ev-report", g, r, o]));
        assert_eq!((again.status, again.code), ("rejected", 4));
        assert!(again.error.as_deref().unwrap().contains("report_exists"));
        let m = ev_match(&args(&["ev-match", g, r]));
        assert!(ev_match_text(&m).contains("Total matches the reconciliation: yes\r\n"));
    }

    #[test]
    fn ev_commands_usage_and_exit_codes() {
        let d = sample::dir("iface");
        let good = sample::write(&d, "a.evtx", &sample::file());
        let g = good.to_str().unwrap();
        assert_eq!(ev_header(&args(&["ev-header"])).code, 64);
        assert_eq!(ev_header(&args(&["ev-header", g, "--chunks"])).code, 64);
        assert_eq!(ev_chunks(&args(&["ev-chunks", g, "--records"])).code, 64);
        assert_eq!(ev_records(&args(&["ev-chunks", g])).code, 64);
        let h = ev_header(&args(&["ev-header", g]));
        assert_eq!((h.status, h.code), ("ok", 0));
        assert!(ev_header_text(&h).contains("Version: 3.2\r\n"));
        let c = ev_chunks(&args(&["ev-chunks", g, "--chunks"]));
        assert_eq!(c.code, 0);
        assert!(ev_chunks_text(&c).contains("Consistent: 2, empty: 0"));
        let r = ev_records(&args(&["ev-records", g, "--records"]));
        assert_eq!(r.code, 0);
        let t = ev_records_text(&r);
        assert!(t.contains("Records: 6 (numbers 1–6)"));
        assert!(t.contains("\r\n6\t1\t"));

        let mut f = sample::file();
        f[4096 + 65536 + 600] ^= 1;
        let bad = sample::write(&d, "b.evtx", &f);
        let c = ev_chunks(&args(&["ev-chunks", bad.to_str().unwrap()]));
        assert_eq!((c.status, c.code), ("anomalies", 6));
        assert!(ev_chunks_text(&c).contains("(chunk_records_checksum)"));

        let mut f = sample::file();
        f[0] = b'X';
        let rej = sample::write(&d, "c.evtx", &f);
        let h = ev_header(&args(&["ev-header", rej.to_str().unwrap()]));
        assert_eq!((h.status, h.code), ("rejected", 4));
        let miss = d.0.join("brak.evtx");
        let h = ev_records(&args(&["ev-records", miss.to_str().unwrap()]));
        assert_eq!((h.status, h.code), ("io_error", 3));
        assert!(ev_records_text(&h).starts_with("No EVTX file description."));
    }

    #[test]
    fn ese_header_command() {
        use crate::ese::sample as es;
        let d = es::dir("iface");
        let sig = es::sign(7, "LAB-SRU");
        assert_eq!(ese_header(&args(&["ese-header"])).code, 64);
        assert_eq!(ese_header(&args(&["ese-head", "a"])).code, 64);
        assert_eq!(ese_header(&args(&["ese-header", "a", "b", "c"])).code, 64);
        let db = es::write(&d, "SRUDB.dat", &es::database(2, 3, 4, &sig));
        es::write(&d, "SRU00003.log", &es::log(3, &sig));
        let p = db.to_str().unwrap();
        let r = ese_header(&args(&["ese-header", p]));
        assert_eq!((r.status, r.code), ("anomalies", 6));
        assert_eq!(r.result.as_ref().unwrap().consistency, "dirty_gap");
        es::write(&d, "SRU.log", &es::log(4, &sig));
        let r = ese_header(&args(&["ese-header", p, d.0.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("ok", 0));
        let bad = es::write(&d, "x.dat", &[0u8; 900]);
        let r = ese_header(&args(&["ese-header", bad.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let r = ese_header(&args(&["ese-header", d.0.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let miss = d.0.join("brak.dat");
        let r = ese_header(&args(&["ese-header", miss.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("io_error", 3));
    }

    #[test]
    fn ese_tables_command() {
        use crate::ese::sample as es;
        use crate::ese::tables::build;
        let d = es::dir("iface-tables");
        assert_eq!(ese_tables(&args(&["ese-tables"])).code, 64);
        assert_eq!(ese_tables(&args(&["ese-table", "a"])).code, 64);
        assert_eq!(ese_tables(&args(&["ese-tables", "a", "b", "c"])).code, 64);
        let db = es::write(&d, "SRUDB.dat", &build::file(&build::database()));
        let p = db.to_str().unwrap();
        let r = ese_tables(&args(&["ese-tables", p]));
        assert_eq!((r.status, r.code), ("ok", 0), "{:?}", r.error);
        let t = r.result.as_ref().unwrap();
        assert_eq!(t.tables.len(), 4);
        assert_eq!(t.expected.name, "difiro-srum-tabele");
        assert!(t.expected.entries.iter().all(|e| e.state == "missing"));
        let bad = es::write(&d, "zla.json", b"{\"schema\":\"inna\"}");
        let r = ese_tables(&args(&["ese-tables", p, bad.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        assert!(r.error.unwrap().contains("expected_invalid"));
        let mut pages = build::database();
        pages[6][100] ^= 1;
        let dmg = es::write(&d, "uszk.dat", &build::file(&pages));
        let r = ese_tables(&args(&["ese-tables", dmg.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("anomalies", 6));
        let r = ese_tables(&args(&["ese-tables", d.0.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let miss = d.0.join("brak.dat");
        let r = ese_tables(&args(&["ese-tables", miss.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("io_error", 3));
    }

    #[test]
    fn srum_ids_command() {
        use crate::ese::sample as es;
        use crate::ese::srum::build;
        let d = es::dir("iface-srum");
        assert_eq!(srum_ids(&args(&["srum-ids"])).code, 64);
        assert_eq!(srum_ids(&args(&["srum-id", "a"])).code, 64);
        assert_eq!(srum_ids(&args(&["srum-ids", "a", "b"])).code, 64);
        let mut map = build::standard_map();
        map.pop();
        let rows = vec![build::usage_row(1, Some(1), Some(3))];
        let ok = es::write(&d, "ok.dat", &build::bytes(Some(map), rows));
        let r = srum_ids(&args(&["srum-ids", ok.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("ok", 0), "{:?}", r.error);
        assert_eq!(r.result.as_ref().unwrap().schema, "difiro.srum-ids/1");
        let full = build::bytes(Some(build::standard_map()), build::standard_usage());
        let p = es::write(&d, "SRUDB.dat", &full);
        let r = srum_ids(&args(&["srum-ids", p.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("partial", 6));
        let mut pages = build::database(Some(build::standard_map()), build::standard_usage());
        pages[5][300] ^= 1;
        let dmg = es::write(&d, "uszk.dat", &crate::ese::tables::build::file(&pages));
        let r = srum_ids(&args(&["srum-ids", dmg.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("anomalies", 6));
        let zero = es::write(&d, "zero.dat", &[0u8; 9000]);
        let r = srum_ids(&args(&["srum-ids", zero.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let r = srum_ids(&args(&["srum-ids", d.0.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let miss = d.0.join("brak.dat");
        let r = srum_ids(&args(&["srum-ids", miss.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("io_error", 3));
    }

    #[test]
    fn web_db_command() {
        use crate::evtx::sample::{dir, write};
        use crate::sqlite::{Value, synth::Db};
        let d = dir("iface-webdb");
        assert_eq!(web_db(&args(&["web-db"])).code, 64);
        assert_eq!(web_db(&args(&["web-db", "a", "b"])).code, 64);
        let mut db = Db::new(1024);
        db.table(
            "t",
            "CREATE TABLE t(id INTEGER PRIMARY KEY,v INTEGER)",
            vec![(1, vec![Value::Null, Value::Int(5)])],
        );
        let ok = write(&d, "History", &db.bytes());
        let r = web_db(&args(&["web-db", ok.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("ok", 0), "{:?}", r.error);
        assert_eq!(r.result.as_ref().unwrap().schema, "difiro.web-db/1");
        write(
            &d,
            "History-journal",
            &[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7],
        );
        let r = web_db(&args(&["web-db", ok.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("anomalies", 6));
        let junk = write(&d, "junk", &[1u8; 2048]);
        let r = web_db(&args(&["web-db", junk.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let r = web_db(&args(&["web-db", d.0.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let miss = d.0.join("none");
        let r = web_db(&args(&["web-db", miss.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("io_error", 3));
    }

    #[test]
    fn web_profile_and_visits_commands() {
        use crate::evtx::sample::dir;
        use crate::web::visits::tests::profile_a;
        let d = dir("iface-webprof");
        assert_eq!(web_profile(&args(&["web-profile"])).code, 64);
        assert_eq!(web_visits(&args(&["web-visits"])).code, 64);
        assert_eq!(web_visits(&args(&["web-visits", "a", "--rows"])).code, 64);
        let p = d.0.join("Default");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("History"), profile_a().bytes()).unwrap();
        let ps = p.to_str().unwrap();
        let r = web_profile(&args(&["web-profile", ps]));
        assert_eq!((r.status, r.code), ("ok", 0), "{:?}", r.error);
        assert_eq!(r.result.as_ref().unwrap().schema, "difiro.web-profile/1");
        let r = web_visits(&args(&["web-visits", ps]));
        assert_eq!((r.status, r.code), ("ok", 0), "{:?}", r.error);
        assert_eq!(r.result.as_ref().unwrap().profiles[0].visits.len(), 4);
        let r = web_visits(&args(&["web-visits", ps, d.0.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("anomalies", 6));
        let h = p.join("History");
        let r = web_profile(&args(&["web-profile", h.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let miss = d.0.join("none");
        let r = web_visits(&args(&["web-visits", miss.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("io_error", 3));
    }

    #[test]
    fn web_downloads_command() {
        use crate::evtx::sample::dir;
        use crate::web::downloads::tests::profile;
        let d = dir("iface-webdl");
        assert_eq!(web_downloads(&args(&["web-downloads"])).code, 64);
        assert_eq!(
            web_downloads(&args(&["web-downloads", "a", "--all"])).code,
            64
        );
        let p = d.0.join("Default");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("History"), profile().bytes()).unwrap();
        let ps = p.to_str().unwrap();
        let r = web_downloads(&args(&["web-downloads", ps]));
        assert_eq!((r.status, r.code), ("ok", 0), "{:?}", r.error);
        let res = r.result.as_ref().unwrap();
        assert_eq!(res.schema, "difiro.web-downloads/2");
        assert_eq!(res.profiles[0].downloads.len(), 4);
        let r = web_downloads(&args(&["web-downloads", ps, d.0.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("anomalies", 6));
        let h = p.join("History");
        let r = web_downloads(&args(&["web-downloads", h.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let miss = d.0.join("none");
        let r = web_downloads(&args(&["web-downloads", miss.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("io_error", 3));
    }

    #[test]
    fn web_columns_and_canary_commands() {
        use crate::web::columns::tests::{CANARIES, canary_profiles};
        assert_eq!(web_columns(&args(&["web-columns"])).code, 64);
        assert_eq!(web_columns(&args(&["web-columns", "--rows"])).code, 64);
        assert_eq!(web_columns(&args(&["web-columns", "--rules"])).code, 64);
        assert_eq!(web_columns(&args(&["web-columns", "a", "--x"])).code, 64);
        assert_eq!(web_canary(&args(&["web-canary", "k.txt"])).code, 64);
        assert_eq!(web_canary(&args(&["web-canary", "--k", "a"])).code, 64);
        assert_eq!(web_cookies(&args(&["web-cookies"])).code, 64);
        assert_eq!(web_cookies(&args(&["web-cookies", "--rules"])).code, 64);
        assert_eq!(web_cookies(&args(&["web-cookies", "a", "--x"])).code, 64);
        assert_eq!(
            web_cookies(&args(&["web-cookies", "--rules", "a", "--rules", "b", "c"])).code,
            64
        );
        assert_eq!(web_logins(&args(&["web-logins"])).code, 64);
        assert_eq!(web_logins(&args(&["web-logins", "--rules"])).code, 64);
        assert_eq!(web_logins(&args(&["web-logins", "a", "--rows"])).code, 64);
        assert_eq!(web_logins(&args(&["web-cookies", "a"])).code, 64);
        assert_eq!(web_sources(&args(&["web-sources"])).code, 64);
        assert_eq!(web_sources(&args(&["web-sources", "a", "--x"])).code, 64);
        assert_eq!(web_secret_sums(&args(&["web-secret-sums"])).code, 64);
        assert_eq!(web_secret_sums(&args(&["web-secret-sums", "a"])).code, 64);
        assert_eq!(
            web_secret_sums(&args(&["web-secret-sums", "a", "--x", "b"])).code,
            64
        );
        assert_eq!(web_secret_check(&args(&["web-secret-check", "a"])).code, 64);
        assert_eq!(
            web_secret_check(&args(&["web-secret-check", "a", "b", "c"])).code,
            64
        );
        let (d, chrome, fox) = canary_profiles("iface-webcanary");
        {
            let m = d.0.join("sumy-iface.json");
            let ms = m.to_str().unwrap().to_owned();
            let cs = chrome.to_str().unwrap();
            let r = web_secret_sums(&args(&["web-secret-sums", cs, &ms]));
            assert_eq!(r.code, 0, "{:?}", r.error);
            let h = r.result.unwrap().manifest_sha256;
            assert_eq!(
                web_secret_sums(&args(&["web-secret-sums", cs, &ms])).code,
                4
            );
            assert_eq!(
                web_secret_check(&args(&["web-secret-check", &ms, &h])).code,
                0
            );
            let bad = "0".repeat(64);
            assert_eq!(
                web_secret_check(&args(&["web-secret-check", &ms, &bad])).code,
                4
            );
            std::fs::remove_file(&m).unwrap();
        }
        let (cs, fs) = (chrome.to_str().unwrap(), fox.to_str().unwrap());
        let kdir = d.0.join("kanarki");
        std::fs::create_dir_all(&kdir).unwrap();
        let kf = kdir.join("kanarki.txt");
        std::fs::write(&kf, CANARIES.join("\n")).unwrap();
        let kfs = kf.to_str().unwrap();
        // Control: the raw stores hold every canary.
        let r = web_canary(&args(&["web-canary", kfs, cs, fs]));
        assert_eq!((r.status, r.code), ("leak", 6), "{:?}", r.error);
        // Every web command run on the same stores.
        let out = d.0.join("wyniki");
        std::fs::create_dir_all(&out).unwrap();
        let put = |name: &str, json: String| {
            std::fs::write(out.join(format!("{name}.json")), json).unwrap();
        };
        let r = web_columns(&args(&["web-columns", "--rows", cs, fs]));
        assert_eq!((r.status, r.code), ("anomalies", 6), "{:?}", r.error);
        assert!(r.result.as_ref().unwrap().rows_included);
        put("columns", serde_json::to_string(&r).unwrap());
        let r = web_columns(&args(&["web-columns", cs]));
        put("columns-meta", serde_json::to_string(&r).unwrap());
        let r = web_profile(&args(&["web-profile", cs, fs]));
        put("profile", serde_json::to_string(&r).unwrap());
        let r = web_cookies(&args(&["web-cookies", cs, fs]));
        assert_eq!((r.status, r.code), ("anomalies", 6), "{:?}", r.error);
        assert_eq!(r.result.as_ref().unwrap().profiles[0].cookies.len(), 3);
        put("cookies", serde_json::to_string(&r).unwrap());
        let r = web_logins(&args(&["web-logins", cs, fs]));
        assert_eq!((r.status, r.code), ("anomalies", 6), "{:?}", r.error);
        let res = r.result.as_ref().unwrap();
        assert_eq!(
            (res.profiles[0].logins.len(), res.profiles[1].logins.len()),
            (2, 1)
        );
        put("logins", serde_json::to_string(&r).unwrap());
        let r = web_visits(&args(&["web-visits", cs]));
        put("visits", serde_json::to_string(&r).unwrap());
        let r = web_downloads(&args(&["web-downloads", cs]));
        put("downloads", serde_json::to_string(&r).unwrap());
        for (i, f) in [
            chrome.join("Network/Cookies"),
            chrome.join("Login Data"),
            fox.join("cookies.sqlite"),
        ]
        .iter()
        .enumerate()
        {
            let r = web_db(&args(&["web-db", f.to_str().unwrap()]));
            assert_eq!(r.code, 0, "{:?}", r.error);
            put(&format!("db{i}"), serde_json::to_string(&r).unwrap());
        }
        let r = web_canary(&args(&["web-canary", kfs, out.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("ok", 0), "{:?}", r.result);
        let res = r.result.as_ref().unwrap();
        assert_eq!((res.files_scanned, res.hits_total), (10, 0));
        let json = serde_json::to_string(&r).unwrap();
        for k in CANARIES {
            assert!(!json.contains(k));
        }
        let bad = d.0.join("zly.txt");
        std::fs::write(&bad, "krotki\n").unwrap();
        let r = web_canary(&args(&["web-canary", bad.to_str().unwrap(), cs]));
        assert_eq!((r.status, r.code), ("rejected", 4));
    }

    #[test]
    fn web_link_command() {
        use crate::evtx::sample::dir;
        let d = dir("iface-weblink");
        assert_eq!(web_link(&args(&["web-link"])).code, 64);
        assert_eq!(web_link(&args(&["web-link", "a", "b"])).code, 64);
        assert_eq!(
            web_link(&args(&["web-link", "a", "b", "c", "--all"])).code,
            64
        );
        let (out, anchor, p) = crate::web::link::tests::session(&d);
        let (o, ps) = (out.to_str().unwrap(), p.to_str().unwrap());
        let r = web_link(&args(&["web-link", o, &anchor, ps]));
        assert_eq!((r.status, r.code), ("anomalies", 6), "{:?}", r.error);
        let res = r.result.as_ref().unwrap();
        assert_eq!(res.schema, "difiro.web-link/1");
        assert_eq!(
            (
                res.counts.confirmed,
                res.counts.candidate,
                res.counts.contradicted
            ),
            (1, 1, 1)
        );
        let zero = "0".repeat(64);
        let r = web_link(&args(&["web-link", o, &zero, ps]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let h = p.join("History");
        let r = web_link(&args(&["web-link", o, &anchor, h.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
    }

    #[test]
    fn srum_net_command() {
        use crate::ese::sample as es;
        use crate::ese::srum_net::build;
        let d = es::dir("iface-srum-net");
        assert_eq!(srum_net(&args(&["srum-net"])).code, 64);
        assert_eq!(srum_net(&args(&["srum-nett", "a"])).code, 64);
        assert_eq!(srum_net(&args(&["srum-net", "a", "--all"])).code, 64);
        let ok = es::write(&d, "ok.dat", &build::bytes(&build::standard()));
        let r = srum_net(&args(&["srum-net", ok.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("ok", 0), "{:?}", r.error);
        let res = r.result.as_ref().unwrap();
        assert_eq!(res.schema, "difiro.srum-net/1");
        assert_eq!(res.connectivity.rows.len(), 5);
        let r = srum_net(&args(&["srum-net", ok.to_str().unwrap(), "--rows"]));
        assert_eq!(r.result.as_ref().unwrap().connectivity.rows.len(), 6);
        let none = es::write(
            &d,
            "brak-tabel.dat",
            &build::bytes(&build::database(None, None)),
        );
        let r = srum_net(&args(&["srum-net", none.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("partial", 6));
        let mut pages = build::standard();
        pages[6][300] ^= 1;
        let dmg = es::write(&d, "uszk.dat", &build::bytes(&pages));
        let r = srum_net(&args(&["srum-net", dmg.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("anomalies", 6));
        let zero = es::write(&d, "zero.dat", &[0u8; 9000]);
        let r = srum_net(&args(&["srum-net", zero.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let r = srum_net(&args(&["srum-net", d.0.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let miss = d.0.join("brak.dat");
        let r = srum_net(&args(&["srum-net", miss.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("io_error", 3));
    }

    #[test]
    fn srum_agg_command() {
        use crate::ese::sample as es;
        use crate::ese::srum_net::build;
        let d = es::dir("iface-srum-agg");
        assert_eq!(srum_agg(&args(&["srum-agg"])).code, 64);
        assert_eq!(srum_agg(&args(&["srum-aggs", "a"])).code, 64);
        assert_eq!(srum_agg(&args(&["srum-agg", "a", "--per"])).code, 64);
        assert_eq!(
            srum_agg(&args(&["srum-agg", "a", "--per", "week"])).code,
            64
        );
        assert_eq!(srum_agg(&args(&["srum-agg", "a", "--rows"])).code, 64);
        let ok = es::write(&d, "ok.dat", &build::bytes(&build::standard()));
        let r = srum_agg(&args(&["srum-agg", ok.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("ok", 0), "{:?}", r.error);
        let res = r.result.as_ref().unwrap();
        assert_eq!((res.schema, res.period), ("difiro.srum-agg/1", "hour"));
        let r = srum_agg(&args(&["srum-agg", ok.to_str().unwrap(), "--per", "day"]));
        assert_eq!(r.result.as_ref().unwrap().period, "day");
        let none = es::write(
            &d,
            "brak-tabel.dat",
            &build::bytes(&build::database(None, None)),
        );
        let r = srum_agg(&args(&["srum-agg", none.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("partial", 6));
        let mut pages = build::standard();
        pages[6][300] ^= 1;
        let dmg = es::write(&d, "uszk.dat", &build::bytes(&pages));
        let r = srum_agg(&args(&["srum-agg", dmg.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("anomalies", 6));
        let zero = es::write(&d, "zero.dat", &[0u8; 9000]);
        let r = srum_agg(&args(&["srum-agg", zero.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let miss = d.0.join("brak.dat");
        let r = srum_agg(&args(&["srum-agg", miss.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("io_error", 3));
    }

    #[test]
    fn srum_app_command() {
        use crate::ese::sample as es;
        use crate::ese::srum_app::build;
        let d = es::dir("iface-srum-app");
        assert_eq!(srum_app(&args(&["srum-app"])).code, 64);
        assert_eq!(srum_app(&args(&["srum-apps", "a"])).code, 64);
        assert_eq!(srum_app(&args(&["srum-app", "a", "--all"])).code, 64);
        let ok = es::write(&d, "ok.dat", &build::bytes(&build::standard()));
        let r = srum_app(&args(&["srum-app", ok.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("ok", 0), "{:?}", r.error);
        let res = r.result.as_ref().unwrap();
        assert_eq!(res.schema, "difiro.srum-app/1");
        assert_eq!(res.resources.rows_total, 4);
        let many: Vec<_> = (1..=7)
            .map(|i| {
                build::app_row(
                    i,
                    build::side(10),
                    build::zeros(),
                    build::side(1)[0].clone(),
                    0,
                )
            })
            .collect();
        let many = es::write(
            &d,
            "wiele.dat",
            &build::bytes(&build::database(Some((build::APP_COLS, many)))),
        );
        let r = srum_app(&args(&["srum-app", many.to_str().unwrap()]));
        let res = r.result.as_ref().unwrap();
        assert_eq!((res.resources.rows.len(), res.resources.rows_cut), (5, 2));
        let r = srum_app(&args(&["srum-app", many.to_str().unwrap(), "--rows"]));
        assert_eq!(r.result.as_ref().unwrap().resources.rows.len(), 7);
        let none = es::write(&d, "brak-tabeli.dat", &build::bytes(&build::database(None)));
        let r = srum_app(&args(&["srum-app", none.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("partial", 6));
        let mut pages = build::standard();
        pages[8][300] ^= 1;
        let dmg = es::write(&d, "uszk.dat", &build::bytes(&pages));
        let r = srum_app(&args(&["srum-app", dmg.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("anomalies", 6));
        let zero = es::write(&d, "zero.dat", &[0u8; 9000]);
        let r = srum_app(&args(&["srum-app", zero.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let r = srum_app(&args(&["srum-app", d.0.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let miss = d.0.join("brak.dat");
        let r = srum_app(&args(&["srum-app", miss.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("io_error", 3));
    }

    #[test]
    fn srum_energy_command() {
        use crate::ese::sample as es;
        use crate::ese::srum_energy::{ENERGY_TABLE, build};
        let d = es::dir("iface-srum-energy");
        assert_eq!(srum_energy(&args(&["srum-energy"])).code, 64);
        assert_eq!(srum_energy(&args(&["srum-energ", "a"])).code, 64);
        assert_eq!(srum_energy(&args(&["srum-energy", "a", "--all"])).code, 64);
        let ok = es::write(&d, "ok.dat", &build::bytes(&build::standard()));
        let r = srum_energy(&args(&["srum-energy", ok.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("ok", 0), "{:?}", r.error);
        let res = r.result.as_ref().unwrap();
        assert_eq!(res.schema, "difiro.srum-energy/1");
        assert_eq!(res.push_notifications.rows_total, 3);
        assert!(res.inventory.iter().any(|t| t.state == "inventory_only"));
        let many: Vec<_> = (1..=7).map(|i| build::row(i, vec![], 0)).collect();
        let mut defs = build::standard_tables();
        defs[0] = (ENERGY_TABLE, &[], many);
        let many = es::write(&d, "wiele.dat", &build::bytes(&build::database(defs)));
        let r = srum_energy(&args(&["srum-energy", many.to_str().unwrap()]));
        let res = r.result.as_ref().unwrap();
        assert_eq!((res.energy.rows.len(), res.energy.rows_cut), (5, 2));
        assert_eq!((r.status, r.code), ("partial", 6), "columns missing");
        let r = srum_energy(&args(&["srum-energy", many.to_str().unwrap(), "--rows"]));
        assert_eq!(r.result.as_ref().unwrap().energy.rows.len(), 7);
        let mut pages = build::standard();
        pages[6][300] ^= 1;
        let dmg = es::write(&d, "uszk.dat", &build::bytes(&pages));
        let r = srum_energy(&args(&["srum-energy", dmg.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("anomalies", 6));
        let zero = es::write(&d, "zero.dat", &[0u8; 9000]);
        let r = srum_energy(&args(&["srum-energy", zero.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let r = srum_energy(&args(&["srum-energy", d.0.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let miss = d.0.join("brak.dat");
        let r = srum_energy(&args(&["srum-energy", miss.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("io_error", 3));
    }

    #[test]
    fn srum_iface_command() {
        use crate::ese::sample as es;
        use crate::ese::srum_iface::build;
        use crate::ese::srum_net::build::bytes;
        let d = es::dir("iface-srum-iface");
        assert_eq!(srum_iface(&args(&["srum-iface"])).code, 64);
        assert_eq!(srum_iface(&args(&["srum-iface", "a", "--system"])).code, 64);
        assert_eq!(
            srum_iface(&args(&["srum-iface", "a", "--rows", "b"])).code,
            64
        );
        let twice = ["srum-iface", "a", "--system", "b", "--system", "c"];
        assert_eq!(srum_iface(&args(&twice)).code, 64);
        let db = es::write(&d, "SRUDB.dat", &bytes(&build::standard_db()));
        let sys = build::system(Some(1), build::standard_adapters());
        let sys = es::write(&d, "SYSTEM", &sys);
        let soft = es::write(&d, "SOFTWARE", &build::software(true));
        let (db, sys, soft) = (
            db.to_str().unwrap(),
            sys.to_str().unwrap(),
            soft.to_str().unwrap(),
        );
        let r = srum_iface(&args(&[
            "srum-iface",
            db,
            "--software",
            soft,
            "--system",
            sys,
        ]));
        assert_eq!((r.status, r.code), ("ok", 0), "{:?}", r.error);
        let res = r.result.as_ref().unwrap();
        assert_eq!(res.schema, "difiro.srum-iface/1");
        assert_eq!(res.interfaces.len(), 5);
        let r = srum_iface(&args(&["srum-iface", db]));
        assert_eq!((r.status, r.code), ("partial", 6));
        let r = srum_iface(&args(&["srum-iface", db, "--system", soft]));
        assert_eq!((r.status, r.code), ("anomalies", 6));
        let zero = es::write(&d, "zero.dat", &[0u8; 9000]);
        let r = srum_iface(&args(&["srum-iface", zero.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let miss = d.0.join("brak.dat");
        let r = srum_iface(&args(&["srum-iface", miss.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("io_error", 3));
    }

    #[test]
    fn ev_events_command() {
        use crate::evtx::binxml::build::{ev, records_of};
        let d = sample::dir("iface-events");
        assert_eq!(ev_events(&args(&["ev-events"])).code, 64);
        assert_eq!(ev_events(&args(&["ev-events", "a", "--chunks"])).code, 64);
        let mut b = ev(2);
        b.provider = "DiFiro-Inny";
        b.guid = None;
        let recs = records_of(&[(1, ev(1)), (2, b)], None);
        let mut f = sample::file_header(1, 3, 0);
        f.extend(sample::chunk_of(&recs));
        let p = sample::write(&d, "a.evtx", &f);
        let r = ev_events(&args(&["ev-events", p.to_str().unwrap(), "--records"]));
        assert_eq!((r.status, r.code), ("ok", 0));
        let t = ev_events_text(&r);
        assert!(t.contains("Records: 2, with System fields: 2, without System fields: 0\r\n"));
        assert!(t.contains("\r\nApplication\t2\r\n"));
        assert!(
            t.contains("\r\nDiFiro-Lab\t{54849625-5478-4994-a5ba-3e3b0328c30d}\t-\t4624\t-\t1\r\n")
        );
        assert!(t.contains("\r\nDiFiro-Inny\t-\t-\t4624\t-\t1\r\n"));
        assert!(t.contains("\r\n2\t0\t"));
        assert!(t.contains("\t2026-12-18T08:00:00.0000000Z\tApplication\tDiFiro-Inny\t4624\t-\t2\tLAB-01\tS-1-5-18\t-\t-\t-\r\n"));

        let recs = crate::evtx::binxml::build::event_records(&[1, 2], Some(2));
        let mut f = sample::file_header(1, 3, 0);
        f.extend(sample::chunk_of(&recs));
        let p = sample::write(&d, "b.evtx", &f);
        let r = ev_events(&args(&["ev-events", p.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("anomalies", 6));
        let t = ev_events_text(&r);
        assert!(t.contains("Events with notes:"));
        assert!(t.contains("\t-\t-\t-\t-\t-\t-\t-\t-\t-\tbinxml_template_missing\r\n"));
        let miss = d.0.join("brak.evtx");
        let r = ev_events(&args(&["ev-events", miss.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("io_error", 3));
    }

    #[test]
    fn ps_history_command() {
        use crate::evtx::sample::{dir, write};
        assert_eq!(ps_history(&args(&["ps-history"])).code, 64);
        assert_eq!(ps_history(&args(&["ps-history", "a", "--all"])).code, 64);
        let d = dir("ps-history-cmd");
        let ok = write(
            &d,
            "ConsoleHost_history.txt",
            b"Get-Date\r\nGet-Item `\r\n  -Path a\r\n",
        );
        let r = ps_history(&args(&["ps-history", ok.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("ok", 0));
        let t = ps_history_text(&r);
        assert!(
            t.contains("Commands: 2 (multi-line: 1, incomplete: 0)"),
            "{t}"
        );
        assert!(t.contains("Get-Item  ⏎   -Path a"), "{t}");
        assert!(r.result.as_ref().unwrap().report.lines.is_empty());
        let bad = write(&d, "ConsoleHost_history.txt", b"dir \xff\r\n");
        let r = ps_history(&args(&["ps-history", bad.to_str().unwrap(), "--lines"]));
        assert_eq!((r.status, r.code), ("anomalies", 6));
        assert_eq!(r.result.as_ref().unwrap().report.lines.len(), 1);
        assert!(ps_history_text(&r).contains("(bad_utf8)"));
        let r = ps_history(&args(&["ps-history", d.0.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        let r = ps_history(&args(&["ps-history", d.0.join("none").to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("io_error", 3));
        assert!(ps_history_text(&r).starts_with("No PowerShell history description."));
    }

    #[test]
    fn ps_link_command_reports_groups_and_codes() {
        assert_eq!(ps_link(&args(&["ps-link"])).code, 64);
        assert_eq!(ps_link(&args(&["ps-link", "h.txt"])).code, 64);
        let d = crate::evtx::sample::dir("ps-link-cmd");
        let h = d.0.join("ConsoleHost_history.txt");
        std::fs::write(&h, "Get-Date\r\nGet-Date\r\n").unwrap();
        let ev = d.0.join("brak.evtx");
        let r = ps_link(&args(&[
            "ps-link",
            h.to_str().unwrap(),
            ev.to_str().unwrap(),
        ]));
        assert_eq!(r.code, 3);
        assert!(ps_link_text(&r).starts_with("PowerShell history not linked"));
        let r = ps_link(&args(&[
            "ps-link",
            h.to_str().unwrap(),
            d.0.to_str().unwrap(),
        ]));
        assert_ne!(r.code, 0, "a folder is not an EVTX copy");
    }

    #[test]
    fn ev_scriptblocks_command() {
        use crate::evtx::scriptblock::build::{P, ps_records};
        let d = sample::dir("iface-ps");
        assert_eq!(ev_scriptblocks(&args(&["ev-scriptblocks"])).code, 64);
        assert_eq!(
            ev_scriptblocks(&args(&["ev-scriptblocks", "a", "--records"])).code,
            64
        );
        let id = "6f1c4bb2-1f0e-4f43-9b2a-3c0d8a5e7b11";
        let p = |record, number, total, text| P {
            record,
            computer: "LAB-01",
            id,
            number,
            total,
            text,
            path: "",
        };
        let write = |name: &str, parts: &[P]| {
            let mut f = sample::file_header(1, parts.len() as u64 + 1, 0);
            f.extend(sample::chunk_of(&ps_records(parts)));
            sample::write(&d, name, &f)
        };
        let a = write("a.evtx", &[p(1, 1, 2, "Get-"), p(2, 2, 2, "Date")]);
        let r = ev_scriptblocks(&args(&["ev-scriptblocks", a.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("ok", 0));
        let t = ev_scriptblocks_text(&r);
        assert!(
            t.contains("Blocks: 1 (complete: 1, incomplete: 0, conflicting: 0)\r\n"),
            "{t}"
        );
        let sum = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(b"Get-Date"));
        assert!(
            t.contains(&format!(
                "{id}\tLAB-01\tfull\t2\t2\t-\t1,2\t2026-12-18T08:00:00.0000000Z\t2026-12-18T08:00:00.0000000Z\t-\t8\t{sum}\r\n"
            )),
            "{t}"
        );

        let b = write("b.evtx", &[p(1, 1, 3, "a"), p(2, 3, 3, "c")]);
        let r = ev_scriptblocks(&args(&["ev-scriptblocks", b.to_str().unwrap(), "--parts"]));
        assert_eq!((r.status, r.code), ("anomalies", 6));
        let t = ev_scriptblocks_text(&r);
        assert!(t.contains("\tincomplete\t2\t3\t2\t1,2\t"), "{t}");
        assert!(
            t.contains("missing parts 2 of 3 (block_missing_middle)"),
            "{t}"
        );
        let miss = d.0.join("brak.evtx");
        let r = ev_scriptblocks(&args(&["ev-scriptblocks", miss.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("io_error", 3));
    }

    #[test]
    fn ps_redaction_keeps_canary_out_of_json_and_text() {
        use crate::evtx::scriptblock::build::{P, ps_records};
        const CANARY: &str = "DFR-KANAREK-3V8N5K2W";
        let d = sample::dir("iface-ps-redact");
        let cmd = format!("$cred = New-Object x -Password '{CANARY}'");
        let h = sample::write(
            &d,
            "ConsoleHost_history.txt",
            format!("Get-Date\r\n{cmd}\r\nConnect-X -Token `\r\n  '{CANARY}'\r\n").as_bytes(),
        );
        let p = |record, id, text| P {
            record,
            computer: "LAB-01",
            id,
            number: 1,
            total: 1,
            text,
            path: "",
        };
        let block = format!("Get-Date\nConvertTo-SecureString '{CANARY}' -AsPlainText -Force");
        let parts = [
            p(1, "6f1c4bb2-1f0e-4f43-9b2a-3c0d8a5e7b11", cmd.as_str()),
            p(2, "0a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d", block.as_str()),
        ];
        let mut f = sample::file_header(1, parts.len() as u64 + 1, 0);
        f.extend(sample::chunk_of(&ps_records(&parts)));
        let ev = sample::write(&d, "ps.evtx", &f);
        let (h, ev) = (h.to_str().unwrap(), ev.to_str().unwrap());

        let r = ps_history(&args(&["ps-history", h, "--lines"]));
        assert_eq!(r.code, 0, "{:?}", r.error);
        let json = serde_json::to_string(&r).unwrap();
        let text = ps_history_text(&r);
        assert_eq!(r.result.as_ref().unwrap().redaction.withheld, 2);
        assert!(
            text.contains("Redaction: rule set difiro-ps-redakcja "),
            "{text}"
        );
        assert!(text.contains("withheld: 2\r\n"), "{text}");
        for out in [&json, &text] {
            assert!(!out.contains(CANARY), "{out}");
        }
        assert!(text.contains("Get-Date"));

        let r = ev_scriptblocks(&args(&["ev-scriptblocks", ev, "--parts"]));
        assert_eq!(r.code, 0, "{:?}", r.error);
        assert_eq!(r.result.as_ref().unwrap().redaction.withheld, 2);
        for out in [serde_json::to_string(&r).unwrap(), ev_scriptblocks_text(&r)] {
            assert!(!out.contains(CANARY), "{out}");
        }

        let r = ps_link(&args(&["ps-link", h, ev, "--redact"]));
        assert_eq!(r.code, 64, "option without a value");
        let r = ps_link(&args(&["ps-link", "--redact", "a", h, ev, "--redact", "b"]));
        assert_eq!(r.code, 64, "option twice");
        let r = ps_link(&args(&["ps-link", h, ev]));
        assert_eq!(r.result.as_ref().unwrap().report.single, 1);
        for out in [serde_json::to_string(&r).unwrap(), ps_link_text(&r)] {
            assert!(!out.contains(CANARY), "{out}");
        }

        // An own set: the canary itself as a word; a bad set is rejected.
        let own = sample::write(
            &d,
            "zestaw.json",
            br#"{"schema":"difiro.ps-redact-set/1","name":"wlasny","version":"1","rules":[{"id":"kanarek","words":["dfr-kanarek"]}]}"#,
        );
        let r = ps_history(&args(&["ps-history", "--redact", own.to_str().unwrap(), h]));
        let red = &r.result.as_ref().unwrap().redaction;
        assert_eq!((red.set.origin, red.withheld), ("file", 2));
        assert!(ps_history_text(&r).contains("(from file, SHA-256 "));
        let bad = sample::write(&d, "zly.json", b"{}");
        let r = ev_scriptblocks(&args(&[
            "ev-scriptblocks",
            ev,
            "--redact",
            bad.to_str().unwrap(),
        ]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        assert!(r.error.unwrap().contains("redaction_invalid"));
    }

    #[test]
    fn ev_rules_and_match_commands() {
        use crate::evtx::accounts::build::{a, acc_records};
        let d = sample::dir("iface-rules");
        assert_eq!(ev_rules(&args(&["ev-rules"])).code, 64);
        assert_eq!(ev_match(&args(&["ev-match", "a"])).code, 64);
        assert_eq!(ev_match(&args(&["ev-match", "a", "b", "--parts"])).code, 64);
        let rules = d.0.join("reguly.json");
        std::fs::write(
            &rules,
            include_bytes!("../rules/ev/difiro-ev-wzorcowe.json"),
        )
        .unwrap();
        let r = ev_rules(&args(&["ev-rules", rules.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("ok", 0));
        let t = ev_rules_text(&r);
        assert!(
            t.contains("Rule set: difiro-ev-wzorcowe 2026.12.23-1\r\n"),
            "{t}"
        );
        assert!(
            t.contains("Rules: 7 (loaded 7, skipped 0, invalid 0)\r\n"),
            "{t}"
        );
        let new = "S-1-5-21-1111111111-2222222222-3333333333-1001";
        let evs = vec![
            a(
                1,
                4720,
                0,
                &[("TargetSid", new), ("TargetUserName", "lab-konto")],
            ),
            a(
                2,
                4720,
                1,
                &[("TargetSid", new), ("TargetUserName", "LAB-02$")],
            ),
            a(
                3,
                4732,
                2,
                &[("MemberSid", new), ("TargetSid", "S-1-5-32-544")],
            ),
            a(
                4,
                4732,
                3,
                &[("MemberSid", new), ("TargetSid", "S-1-5-32-545")],
            ),
        ];
        let mut f = sample::file_header(1, 5, 0);
        f.extend(sample::chunk_of(&acc_records(&evs)));
        let p = sample::write(&d, "Security.evtx", &f);
        let r = ev_match(&args(&[
            "ev-match",
            p.to_str().unwrap(),
            rules.to_str().unwrap(),
        ]));
        assert_eq!((r.status, r.code), ("ok", 0), "{:?}", r.error);
        let m = r.result.as_ref().unwrap();
        let hits: Vec<(&str, u64)> = m
            .hits
            .iter()
            .map(|h| (h.rule_id.as_str(), h.record_id))
            .collect();
        assert_eq!(hits, vec![("DFR-EV-0001", 1), ("DFR-EV-0002", 3)]);
        let t = ev_match_text(&r);
        assert!(
            t.contains("Records: 4, without a read event: 0, events evaluated: 4\r\n"),
            "{t}"
        );
        assert!(t.contains("DFR-EV-0004\t4\t0\r\n"), "{t}");
        assert!(t.contains("DFR-EV-0007\t0\t0\r\n"), "{t}");
        assert!(t.contains("2026-12-18T08:02:00.0000000Z\t3\t0\t"), "{t}");
        // A rule set without a version is refused, not run silently.
        let bad = sample::write(
            &d,
            "zle.json",
            br#"{"schema":"difiro.ev-rules/1","name":"x","rules":[]}"#,
        );
        let r = ev_match(&args(&[
            "ev-match",
            p.to_str().unwrap(),
            bad.to_str().unwrap(),
        ]));
        assert_eq!((r.status, r.code), ("rejected", 4));
        assert!(r.error.unwrap().contains("rules_unversioned"));
        let r = ev_rules(&args(&[
            "ev-rules",
            d.0.join("brak.json").to_str().unwrap(),
        ]));
        assert_eq!((r.status, r.code), ("io_error", 3));
        assert!(ev_rules_text(&r).starts_with("No rule set description."));
    }

    #[test]
    fn ev_accounts_command() {
        use crate::evtx::accounts::build::{a, acc_records};
        let d = sample::dir("iface-acc");
        assert_eq!(ev_accounts(&args(&["ev-accounts"])).code, 64);
        assert_eq!(
            ev_accounts(&args(&["ev-accounts", "a", "--parts"])).code,
            64
        );
        let new = "S-1-5-21-1111111111-2222222222-3333333333-1001";
        let adm = "S-1-5-21-1111111111-2222222222-3333333333-500";
        let base = [
            ("TargetSid", new),
            ("TargetUserName", "lab-konto"),
            ("TargetDomainName", "LAB-01"),
            ("SubjectUserSid", adm),
            ("SubjectUserName", "admin-lab"),
            ("SubjectDomainName", "LAB-01"),
            ("SubjectLogonId", "0x30dc2"),
        ];
        let mut created = base.to_vec();
        created.push(("NewUacValue", "0x15"));
        let group = [
            ("MemberSid", new),
            ("TargetSid", "S-1-5-32-544"),
            ("TargetUserName", "Administrators"),
            ("TargetDomainName", "Builtin"),
            ("SubjectUserSid", adm),
        ];
        let evs = vec![
            a(1, 4720, 0, &created),
            a(2, 4732, 1, &group),
            a(3, 4726, 2, &base),
        ];
        let mut f = sample::file_header(1, 4, 0);
        f.extend(sample::chunk_of(&acc_records(&evs)));
        let p = sample::write(&d, "Security.evtx", &f);
        let r = ev_accounts(&args(&["ev-accounts", p.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("ok", 0));
        let t = ev_accounts_text(&r);
        assert!(
            t.contains("Account events (Security-Auditing): 3 (4720: 1, 4722: 0, 4724: 0, 4726: 1, 4732: 1, 4738: 0)\r\n"),
            "{t}"
        );
        assert!(
            t.contains(&format!(
                "2026-12-18T08:00:00.0000000Z\t1\t4720\taccount created\tLAB-01\t{new}\tLAB-01\\lab-konto\t-\t{adm}\tLAB-01\\admin-lab\t0x30dc2\tNewUacValue=0x15\t-\r\n"
            )),
            "{t}"
        );
        assert!(
            t.contains(&format!(
                "{new}\tLAB-01\tlab-konto\t2026-12-18T08:00:00.0000000Z\t2026-12-18T08:02:00.0000000Z\tyes\tyes\taccount deleted\t4720,4732(Administrators),4726\r\n"
            )),
            "{t}"
        );
        let miss = d.0.join("brak.evtx");
        let r = ev_accounts(&args(&["ev-accounts", miss.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("io_error", 3));
        assert!(ev_accounts_text(&r).starts_with("No EVTX file description."));
    }

    #[test]
    fn ev_xml_command() {
        use crate::evtx::binxml::build::event_records;
        let d = sample::dir("iface-xml");
        assert_eq!(ev_xml(&args(&["ev-xml"])).code, 64);
        assert_eq!(ev_xml(&args(&["ev-xml", "a", "--chunks"])).code, 64);

        let mut f = sample::file_header(1, 4, 0);
        f.extend(sample::chunk_of(&event_records(&[1, 2, 3], None)));
        let good = sample::write(&d, "a.evtx", &f);
        let r = ev_xml(&args(&["ev-xml", good.to_str().unwrap(), "--records"]));
        assert_eq!((r.status, r.code), ("ok", 0));
        let t = ev_xml_text(&r);
        assert!(t.contains("Records: 3, read as XML: 3, not read: 0"));
        assert!(t.contains(
            "Templates: definition in the record 1, reference 2, distinct definitions 1"
        ));
        assert!(t.contains("\r\nRecord 3 (chunk 0, offset "));
        assert!(t.contains("<EventRecordID>3</EventRecordID>"));
        assert!(t.contains("\r\n<Event"));

        let mut f = sample::file_header(1, 4, 0);
        f.extend(sample::chunk_of(&event_records(&[1, 2, 3], Some(2))));
        let bad = sample::write(&d, "b.evtx", &f);
        let r = ev_xml(&args(&["ev-xml", bad.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("anomalies", 6));
        let t = ev_xml_text(&r);
        assert!(t.contains("without a template definition: 1"));
        assert!(t.contains("\r\nRecord 2 (chunk 0, offset "));
        assert!(t.contains("(binxml_template_missing, offset in the chunk "));
        assert!(t.contains("definition offset 4294967280, reference"));
        assert!(t.contains("  value 5: 0x0a uint64 (8 B) 2\r\n"));
        assert!(!t.contains("Record 3 ("));

        let miss = d.0.join("brak.evtx");
        let r = ev_xml(&args(&["ev-xml", miss.to_str().unwrap()]));
        assert_eq!((r.status, r.code), ("io_error", 3));
        assert!(ev_xml_text(&r).starts_with("No EVTX file description."));
    }
}

/// REP-02. Both front ends require a pinned input and an explicit operation.
pub fn copy_report(a: &[String]) -> Reply<crate::report::CopyReport> {
    const USAGE: &str =
        "copy-report PACKAGE MANIFEST_SHA256 (--html NEW.html | --check REPORT.html LIST_SHA256)";
    let [cmd, dir, sum, flag, page, tail @ ..] = a else {
        return usage_reply(USAGE);
    };
    let valid = |s: &String| crate::digest(&s.to_ascii_lowercase());
    if cmd != "copy-report"
        || !valid(sum)
        || [dir, page]
            .iter()
            .any(|s| s.trim().is_empty() || s.starts_with("--") || s.chars().any(char::is_control))
    {
        return usage_reply(USAGE);
    }
    let pin = match tail {
        [] if flag == "--html" => None,
        [v] if flag == "--check" && valid(v) => Some(v.as_str()),
        _ => return usage_reply(USAGE),
    };
    let result = crate::report::CopyReport::process(
        std::path::Path::new(dir),
        &sum.to_ascii_lowercase(),
        std::path::Path::new(page),
        pin,
    );
    let mut anchor = None;
    let mut reply = ev_reply(
        USAGE,
        Some(result.map(|(r, h)| {
            anchor = Some(h);
            r
        })),
        |_| "source_unconfirmed",
    );
    if let Some(r) = &reply.result {
        reply.report_sha256 = Some(r.html_sha256.clone());
        reply.report_manifest_sha256 = anchor;
        reply.report_note = r.page_note();
    }
    reply
}

pub const COMMAND_LINE_USAGE: &str = "command-line PID[:START]";

/// The command line can hold passwords, so no report and no page has it.
pub fn command_line(a: &[String]) -> Reply<crate::live::memdump::CommandLine> {
    let r = match a {
        [_, who] => Some(crate::live::memdump::command(who)),
        _ => None,
    };
    ev_reply(COMMAND_LINE_USAGE, r, |_| "ok")
}

pub const MEMORY_DUMP_USAGE: &str = "memory-dump PID[:START] NEW_FILE";

pub fn memory_dump(a: &[String]) -> Reply<crate::live::memdump::Dumped> {
    let r = match a {
        [_, who, to] => Some(crate::live::memdump::save(who, Path::new(to))),
        _ => None,
    };
    ev_reply(MEMORY_DUMP_USAGE, r, |_| "ok")
}

pub const HASH_LOOKUP_USAGE: &str = "hash-lookup SHA256|FILE [--key-stdin]";

/// The key is a line of the standard input, so no command line has it.
pub fn hash_lookup(a: &[String]) -> Reply<crate::live::hashlookup::Looked> {
    let key = match a {
        [_, _] => Ok(String::new()),
        [_, _, flag] if flag == "--key-stdin" => {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).map(|_| line)
        }
        _ => return ev_reply(HASH_LOOKUP_USAGE, None, |_| "ok"),
    };
    let r = key
        .map_err(Into::into)
        .and_then(|key| crate::live::hashlookup::look(&a[1], &key));
    ev_reply(HASH_LOOKUP_USAGE, Some(r), |looked| looked.state())
}
