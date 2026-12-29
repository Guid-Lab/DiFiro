//! Screen text of the MEM and VOL results: the same facts as in the JSON
//! result, one per line. A missing value is always written as such, never
//! as zero or as an empty line.
use std::fmt::Write;

use super::export::ExportReport;
use super::image::{MapReport, Segment, Source, ViewReport};
use super::imagereport::ImageReport;
use super::interp::InterpReport;
use super::layout::Record;
use super::proclist::{ListReport, Walk};
use super::procview::{ProcessReport, TimesReport};
use super::profile::{Info, ProfileCheck};
use super::symbols::{Pdb, SymbolCheck};
use super::xlate::{DtbReport, TranslateReport, state_text};
use crate::evtx::Finding;

const NONE: &str = "none";

pub(crate) fn hex(v: Option<u64>) -> String {
    v.map_or(NONE.into(), |v| format!("{v:#x}"))
}

pub(crate) fn number(v: Option<u64>) -> String {
    v.map_or(NONE.into(), |v| v.to_string())
}

pub(crate) fn word(v: &Option<String>) -> String {
    v.clone().unwrap_or_else(|| NONE.into())
}

pub(crate) fn state(s: &str) -> &'static str {
    match s {
        "ok" => "full",
        "partial" => "incomplete, see notes",
        "rejected" => "rejected",
        _ => "deviations, see notes",
    }
}

/// Meaning of a part of the physical map.
pub(crate) fn part(s: &str) -> &'static str {
    match s {
        "data" => "data",
        "repeated" => "repeat, same content",
        "conflict" => "repeat, different content",
        "outside_image" => "range outside the image",
        "gap" => "gap",
        _ => "outside the map",
    }
}

pub(crate) fn run(s: &str) -> &'static str {
    match s {
        "whole" => "whole in the image",
        "truncated" => "truncated by the end of the image",
        _ => "outside the image",
    }
}

pub(crate) fn compared(s: &str) -> &'static str {
    match s {
        "equal" => "match",
        "different" => "differ",
        "not_stated" => "the image does not provide it",
        _ => "the profile does not require it",
    }
}

pub(crate) fn property(s: &str) -> &'static str {
    match s {
        "arch" => "architecture",
        "build" => "build",
        "revision" => "revision",
        _ => "other",
    }
}

pub(crate) fn record(s: &str) -> &'static str {
    match s {
        "valid" => "full",
        "partial" => "incomplete",
        _ => "rejected",
    }
}

pub(crate) fn time(s: &str) -> &'static str {
    match s {
        "read" => "read",
        "missing" => "no bytes in the image",
        "running" => "not recorded, process not exited",
        _ => "field has value 0",
    }
}

pub(crate) fn event(s: &str) -> &'static str {
    match s {
        "created" => "creation",
        "exited" => "exit",
        _ => "observation",
    }
}

pub(crate) fn identity(s: &str) -> &'static str {
    match s {
        "equal" => "matches",
        "other_version" => "different version of this file",
        _ => "different file",
    }
}

pub(crate) fn basis(s: &str) -> &'static str {
    match s {
        "ok" => "present",
        "lack" => "none",
        _ => "damaged",
    }
}

pub(crate) fn parent(s: &str) -> &'static str {
    match s {
        "present" => "on the list",
        "missing" => "not in the complete list",
        "reused" => "PID reused",
        "none" => "none",
        _ => "not determined, list incomplete",
    }
}

pub(crate) fn walk(w: &Walk) -> String {
    format!(
        "{}: {} · processes {}{}{}",
        if w.direction == "forward" {
            "forward"
        } else {
            "backward"
        },
        match w.state {
            "complete" => "full",
            "broken" => "broken",
            "cycle" => "cycle",
            _ => "stopped at the step limit",
        },
        w.processes,
        w.stopped_at
            .map_or(String::new(), |a| format!(" · stopped at {a:#x}")),
        w.reason
            .map_or(String::new(), |r| format!(" · {}", state_text(r)))
    )
}

pub(crate) fn difference(s: &str) -> &'static str {
    match s {
        "both" => "matches in both reads",
        "different" => "in both reads, different fields",
        "scan_only" => "only in the MEM scan",
        _ => "only in the VOL list",
    }
}

pub(crate) fn pdb(p: &Pdb) -> String {
    format!("{} {} age {}", p.pdb, p.guid, p.age)
}

/// Fields of a record on one line.
pub(crate) fn who(r: &Record) -> String {
    format!(
        "PID {} · {} · parent {}",
        number(r.pid),
        word(&r.name),
        number(r.ppid)
    )
}

fn utc(t: Option<u64>) -> String {
    t.map_or(NONE.into(), crate::original::utc)
}

pub(crate) fn exit(t: Option<u64>) -> String {
    match t {
        Some(0) => "process not exited".into(),
        t => utc(t),
    }
}

fn source(o: &mut String, s: &Source) {
    let _ = write!(
        o,
        "Image · {}\n- manifest SHA-256: {}\n- data: {} · {} B\n- data SHA-256: {}\n- origin: {}, {}\n",
        s.manifest,
        s.sha256,
        s.data_file,
        s.data_size,
        s.data_sha256,
        if s.synthetic {
            "synthetic"
        } else {
            "not synthetic"
        },
        s.generator
    );
}

fn described(o: &mut String, what: &str, i: &Info) {
    let _ = write!(
        o,
        "{what} · {} · version {}\n- SHA-256: {}\n",
        i.name, i.version, i.sha256
    );
}

fn findings(o: &mut String, list: &[Finding]) {
    if !list.is_empty() {
        o.push_str("\nNotes\n");
        for f in list {
            let mark = if f.kind == "anomaly" { "!" } else { "i" };
            let _ = writeln!(o, "[{mark}] {} ({})", f.text, f.code);
        }
    }
}

fn segment(s: &Segment) -> String {
    format!(
        "{:#x} · {} B · {}{}",
        s.pa,
        s.length,
        part(s.state),
        s.offset
            .map_or(String::new(), |x| format!(" · in file from {x:#x}"))
    )
}

pub fn map(r: &MapReport) -> String {
    let mut o = format!("Physical memory map · {}\n", state(r.state));
    source(&mut o, &r.source);
    let _ = write!(
        o,
        "\nCoverage from {:#x} to {:#x} · {} B\n",
        r.start, r.end, r.bytes["span"]
    );
    for k in ["data", "repeated", "conflict", "outside_image", "gap"] {
        let _ = writeln!(o, "- {}: {} B", part(k), r.bytes[k]);
    }
    let _ = writeln!(
        o,
        "- total matches the range: {}",
        if r.sum_matches { "yes" } else { "NO" }
    );
    o.push_str("\nRanges from the manifest\n");
    for (n, x) in r.runs.iter().enumerate() {
        let _ = writeln!(
            o,
            "- {n}: {:#x} · {} B · in file from {:#x} · {}",
            x.pa,
            x.length,
            x.offset,
            run(x.state)
        );
    }
    let _ = writeln!(o, "\nMap parts ({})", r.segments_total);
    for s in &r.segments {
        let _ = writeln!(o, "- {}", segment(s));
    }
    if r.segments.len() < r.segments_total {
        let _ = writeln!(o, "- showing first {}", r.segments.len());
    }
    findings(&mut o, &r.findings);
    let _ = write!(o, "\n{}\n", r.note);
    o
}

pub fn view(r: &ViewReport) -> String {
    let mut o = format!(
        "Read {:#x} · {} B · {}\n- read: {} B\n- missing: {} B\n- range SHA-256: {}\n",
        r.pa,
        r.length,
        state(r.state),
        r.bytes_present,
        r.bytes_missing,
        r.range_sha256
            .as_deref()
            .unwrap_or("not computed, the range has gaps")
    );
    source(&mut o, &r.source);
    for p in &r.pieces {
        let _ = write!(o, "\n{}\n", segment(&p.part));
        match &p.hex {
            Some(h) => {
                for (n, line) in h.as_bytes().chunks(32).enumerate() {
                    let bytes: Vec<&str> = line
                        .chunks(2)
                        .map(|b| std::str::from_utf8(b).unwrap_or("??"))
                        .collect();
                    let _ = writeln!(
                        o,
                        "  {:012x}  {}",
                        p.part.pa + n as u64 * 16,
                        bytes.join(" ")
                    );
                }
            }
            None => o.push_str("  no bytes, DiFiro inserts nothing here\n"),
        }
    }
    o
}

pub fn profile(r: &ProfileCheck) -> String {
    let mut o = format!(
        "Profile {}\n{}\n",
        match r.verdict {
            "compatible" => "matches the image",
            "incompatible" => "does not match the image, read rejected",
            _ => "unconfirmed, read rejected",
        },
        r.reason
    );
    described(&mut o, "Profile", &r.profile);
    source(&mut o, &r.source);
    o.push_str("\nComparison\n");
    for c in &r.compared {
        let _ = writeln!(
            o,
            "- {}: profile {}, image {} · {}",
            property(c.property),
            word(&c.profile),
            word(&c.image),
            compared(c.result)
        );
    }
    o
}

fn missing(o: &mut String, r: &Record) {
    if !r.missing.is_empty() {
        let _ = writeln!(o, "- missing field bytes: {}", r.missing.join(", "));
    }
    if !r.faults.is_empty() {
        let _ = writeln!(o, "- unreadable fields: {}", r.faults.join(", "));
    }
}

pub fn processes(r: &ProcessReport) -> String {
    let c = |k: &str| r.counts.get(k).copied().unwrap_or(0);
    let mut o = format!(
        "Process records · {} · read {}\n- full: {}, incomplete: {}, rejected: {}\n",
        c("records"),
        state(r.state),
        c("valid"),
        c("partial"),
        c("rejected")
    );
    described(&mut o, "Profile", &r.profile);
    source(&mut o, &r.source);
    for f in &r.records {
        let _ = write!(
            o,
            "\n{}\n- record: {}{}\n- physical address: {:#x} · {} B\n- in file from: {:#x} · {} B on the first page\n- record SHA-256: {}\n",
            who(&f.record),
            record(f.state),
            f.reason.map_or(String::new(), |x| format!(" ({x})")),
            f.pa,
            f.length,
            f.file_offset,
            f.bytes_in_page,
            f.record_sha256
                .as_deref()
                .unwrap_or("not computed, no bytes")
        );
        missing(&mut o, &f.record);
    }
    findings(&mut o, &r.findings);
    let _ = write!(o, "\n{}\n", r.note);
    o
}

pub fn times(r: &TimesReport) -> String {
    let mut o = format!(
        "Process times · {} · read {}\n- image observation time: {}\n",
        r.processes.len(),
        state(r.state),
        utc(r.observed)
    );
    described(&mut o, "Profile", &r.profile);
    source(&mut o, &r.source);
    for p in &r.processes {
        let _ = write!(
            o,
            "\nPID {} · {} · record at {:#x}\n- creation field: {}\n- exit field: {}\n",
            number(p.pid),
            word(&p.name),
            p.pa,
            time(p.created_state),
            time(p.exited_state)
        );
        for e in &p.events {
            let _ = writeln!(o, "- {}: {} · {}", event(e.kind), word(&e.utc), e.origin);
        }
    }
    findings(&mut o, &r.findings);
    let _ = write!(o, "\n{}\n", r.note);
    o
}

pub fn export(r: &ExportReport) -> String {
    let mut o = format!(
        "Process export · {}\n- records: {} · {} in table · {} in JSON\n- differing values: {}\n- both files match: {}\n",
        state(r.state),
        r.records,
        r.table_records,
        r.json_records,
        r.values_different,
        if r.same { "yes" } else { "NO" }
    );
    let _ = write!(
        o,
        "\n{}\n- SHA-256: {}\n{}\n- SHA-256: {}\n",
        r.table_file, r.table_sha256, r.json_file, r.json_sha256
    );
    described(&mut o, "Profile", &r.profile);
    source(&mut o, &r.source);
    o.push_str("\nGaps in columns (table, JSON)\n");
    for c in &r.columns {
        let _ = writeln!(
            o,
            "- {}: {}, {} · {}",
            c.column,
            c.table_missing,
            c.json_missing,
            if c.equal { "match" } else { "DIFFERENT" }
        );
    }
    findings(&mut o, &r.findings);
    o
}

pub fn symbols(r: &SymbolCheck) -> String {
    let mut o = format!(
        "Symbols {}\n{}\n",
        match r.verdict {
            "match" => "match the image",
            "mismatch" => "do not match the image, read rejected",
            _ => "unconfirmed, read rejected",
        },
        r.reason
    );
    described(&mut o, "Symbols", &r.symbols);
    let _ = writeln!(o, "- required kernel: {}", pdb(&r.wanted));
    source(&mut o, &r.source);
    let _ = writeln!(o, "\nIdentities in the image ({})", r.found.len());
    for f in &r.found {
        let _ = writeln!(
            o,
            "- {} · {} · address {:#x} · in file from {:#x}",
            pdb(&f.pdb),
            identity(f.result),
            f.pa,
            f.file_offset
        );
    }
    if r.limited {
        o.push_str("- list truncated at the identity count limit\n");
    }
    o
}

pub fn dtb(r: &DtbReport) -> String {
    let mut o = format!(
        "Translation base (DTB) · {}\n{}\n- DTB: {}\n- present entries: {} · tables in the image: {}\n- image still usable: {} · pages in the image: {}\n- available: {}\n- unavailable: {}\n",
        basis(r.basis),
        r.reason,
        hex(r.dtb),
        r.entries_present,
        r.tables_in_image,
        if r.image_usable { "yes" } else { "no" },
        r.pages_present,
        r.available.join(", "),
        if r.unavailable.is_empty() {
            NONE.into()
        } else {
            r.unavailable.join(", ")
        }
    );
    source(&mut o, &r.source);
    if !r.candidates.is_empty() {
        o.push_str("\nPages resembling a top-level table\n");
        for c in &r.candidates {
            let _ = writeln!(
                o,
                "- {:#x} · entry {}{}",
                c.pa,
                c.index,
                if c.is_dtb {
                    " · this is the given DTB"
                } else {
                    ""
                }
            );
        }
    }
    findings(&mut o, &r.findings);
    o
}

pub fn translate(r: &TranslateReport) -> String {
    let mut o = format!(
        "Address translation · {}\n- translated: {} · unresolved: {}\n- DTB: {} · source: {} · base: {}\n- {}\n",
        state(r.state),
        r.translated,
        r.unresolved,
        hex(r.dtb),
        if r.dtb_origin == "given" {
            "given in the command"
        } else {
            "manifest"
        },
        basis(r.basis),
        r.basis_reason
    );
    source(&mut o, &r.source);
    for a in &r.addresses {
        let _ = write!(
            o,
            "\n{:#x}\n- {}\n- physical address: {} · page: {} B · in file from: {}\n",
            a.va,
            state_text(a.state),
            hex(a.pa),
            number(a.page_size),
            hex(a.file_offset)
        );
        for l in &a.levels {
            let _ = writeln!(
                o,
                "- {} [{}] at {:#x} · value {}",
                l.level,
                l.index,
                l.entry_pa,
                hex(l.value)
            );
        }
    }
    o
}

pub fn list(r: &ListReport) -> String {
    let c = &r.context;
    let mut o = format!(
        "Processes from the kernel list · read {}\n- list complete: {}\n- on the list: {} · shown: {} · hidden by filter: {}\n- translation base: {} · DTB {} · kernel {} · list head {}\n",
        state(r.state),
        if r.complete { "yes" } else { "no" },
        c.processes_total,
        c.processes_shown,
        c.processes_left_out,
        basis(r.basis),
        hex(r.dtb),
        hex(r.kernel_base),
        hex(r.head)
    );
    if !c.filter.is_empty() {
        let join = |l: &[u64]| {
            if l.is_empty() {
                NONE.into()
            } else {
                l.iter().map(u64::to_string).collect::<Vec<_>>().join(", ")
            }
        };
        let _ = writeln!(
            o,
            "- PID filter: {} · not found: {}",
            join(&c.filter),
            join(&c.pids_not_found)
        );
    }
    described(&mut o, "Symbols", &r.symbols);
    source(&mut o, &r.source);
    o.push_str("\nList walks\n");
    for w in &r.walks {
        let _ = writeln!(o, "- {}", walk(w));
    }
    for p in &r.processes {
        let _ = write!(
            o,
            "\n{}\n- address: {:#x} · physical {} · in file from {}\n- parent: {}{}\n- children: {}\n- created: {} · exited: {}\n",
            who(&p.record),
            p.va,
            hex(p.pa),
            hex(p.file_offset),
            parent(p.parent),
            p.parent_name
                .as_ref()
                .map_or(String::new(), |n| format!(" ({n})")),
            p.children.len(),
            utc(p.record.created),
            exit(p.record.exited)
        );
        missing(&mut o, &p.record);
    }
    if !c.related.is_empty() {
        o.push_str("\nContext outside the filter\n");
        for x in &c.related {
            let _ = writeln!(
                o,
                "- PID {} · {} · {} of process {}",
                number(x.pid),
                word(&x.name),
                if x.relation == "child" {
                    "child"
                } else {
                    "ancestor"
                },
                x.of
            );
        }
    }
    findings(&mut o, &r.findings);
    let _ = write!(o, "\n{}\n", r.note);
    o
}

pub fn compare(r: &InterpReport) -> String {
    let c = |k: &str| r.counts.get(k).copied().unwrap_or(0);
    let mut o = format!(
        "MEM and VOL comparison · {}\n- matching: {} · different fields: {} · MEM only: {} · VOL only: {}\n- explained: {} · unexplained: {}\n- VOL list complete: {} · MEM scan truncated: {}\n",
        match r.state {
            "ok" => "no differences",
            "partial" => "differences with a stated cause",
            _ => "there are unexplained differences",
        },
        c("both"),
        c("different"),
        c("scan_only"),
        c("list_only"),
        c("explained"),
        c("unexplained"),
        if r.list_complete { "yes" } else { "no" },
        if r.scan_limited { "yes" } else { "no" }
    );
    described(&mut o, "Profile", &r.profile);
    described(&mut o, "Symbols", &r.symbols);
    source(&mut o, &r.source);
    for i in &r.items {
        let _ = write!(
            o,
            "\nPID {} · {} · {}\n- range: physical {} · {} B · in file from {} · address {}\n",
            number(i.pid),
            word(&i.name),
            difference(i.result),
            hex(i.pa),
            i.length,
            hex(i.file_offset),
            hex(i.va)
        );
        for f in &i.fields {
            let _ = writeln!(
                o,
                "- field {}: MEM {}, VOL {}",
                f.field,
                word(&f.scan),
                word(&f.list)
            );
        }
        if i.explained.is_some() {
            let _ = writeln!(
                o,
                "- cause: {}",
                i.cause.as_deref().unwrap_or("unexplained")
            );
        }
    }
    findings(&mut o, &r.findings);
    let _ = write!(o, "\n{}\n", r.note);
    o
}

pub fn report(r: &ImageReport) -> String {
    format!(
        "Report · {}\n- SHA-256: {}\n- size: {} B\n- read: {}\n- parts: {}\n",
        r.report,
        r.report_sha256,
        r.report_size,
        state(r.state),
        r.parts.join(", ")
    )
}
