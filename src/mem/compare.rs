//! HH-02. Expected image of each module in scope (HH-01) paired with the
//! pages the memory model observed. Modelled on the image comparison of
//! Hollows Hunter / PE-sieve (BSD-2-Clause, rev cd694375): headers and
//! sections laid out by the PE section table, compared with what is in
//! memory. Only the idea is taken; the code follows the Microsoft PE
//! format description (Microsoft Learn, "PE Format", section table).
//!
//! The expected image is built byte by byte from the reference file:
//! - headers `[0, SizeOfHeaders)` from the file start;
//! - each non-writable section: `[VirtualAddress, +min(SizeOfRawData,
//!   VirtualSize))` from `PointerToRawData`, the rest up to VirtualSize
//!   zero (the loader zero-pads it); VirtualSize 0 means SizeOfRawData;
//! - everything else has no expectation: gaps between sections, the tail
//!   of the header page, writable sections (their content changes while
//!   the process runs) and the import address table (written by the
//!   loader). A section whose raw data is not aligned to FileAlignment or
//!   lies outside the file has no expectation either, with a note.
//!
//! Each page of the module then gets one state: equal, differs (a present
//! page whose expected bytes differ), not observed (absent or unknown
//! page) or no expectation. An absent or unknown page never counts as a
//! difference, and a difference is a deviation from the file, not a
//! proven modification.
//!
//! HH-03 keeps a data difference apart from a missing expectation. Every
//! run of differing bytes names where its expected bytes come from (file
//! offset in the reference, or the zero fill past SizeOfRawData), its RVA,
//! address and section, with at most 16 expected and observed bytes. Only
//! bytes with an expectation can differ; every other byte of the module is
//! counted under the reason it has none (writable section, IAT, gap...),
//! so the bytes of a module always add up to its size.
//!
//! HH-04 accounts for what the loader writes (see `reloc`). A module
//! loaded away from ImageBase gets its expected image relocated: each
//! HIGHLOW or DIR64 target fully inside the expectation holds the file
//! value plus the delta, and a difference run that touches such bytes is
//! marked `adjusted`. Targets of unsupported types, targets only partly
//! inside the expectation and the locations named by the load
//! configuration (security cookie, guard pointers) have no expectation.
//! The ImageBase field of the mapped header may hold the file value or
//! the load address; both are accepted and the report says which.
use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;

use super::scope::{self, Options, ScanReport};
use super::{Model, PAGE, Page, pe, reloc};
use crate::Result;
use crate::evtx::Finding;

pub const SCHEMA: &str = "difiro.hh-compare/3";
/// Most page entries listed in one report; counts stay complete.
pub const MAX_PAGE_ENTRIES: usize = 4096;
/// Most difference runs listed in one report; counts stay complete.
pub const MAX_RUN_ENTRIES: usize = 4096;
/// Bytes of each side shown per run.
pub const RUN_PREVIEW: u64 = 16;
const SCN_MEM_WRITE: u32 = 0x8000_0000;
const DIR_IAT: usize = 12;
const NOTE: &str = "Comparison of the image in memory with the reference file. A difference is a deviation from the file, not proof of modification. HIGHLOW and DIR64 base relocations from the reference file are applied to the reference of a module moved relative to ImageBase; fields filled by the loader (IAT, stack cookie and pointers from the Load Config directory) have no reference, and dynamic relocations (DVRT) are not applied. A page that is absent or unknown is never counted as a difference; a module with such pages is assessed partially, not treated as unchanged. A byte without a reference (e.g. writable section, IAT, gap) is not compared and cannot produce a difference; it is counted separately with the reason.";

pub fn code_text(code: &str) -> &'static str {
    match code {
        "equal" => "matches the reference on all pages that have one",
        "differs" => "deviation from the reference",
        "partial" => "no differences on present pages, some pages not observed",
        "not_compared" => "no page with a reference is present",
        "not_assessable" => "outside the comparison scope",
        "hh_module_differs" => "image in memory departs from the reference file",
        "hh_base_relocated" => {
            "module loaded at an address other than ImageBase; reference shifted using base relocations from the reference file"
        }
        "hh_relocations_unavailable" => {
            "module moved and the reference file has no relocation table: absolute addresses in code and data may differ"
        }
        "hh_relocations_damaged" => {
            "relocation table of the reference file is damaged; entries after the damaged point are not applied"
        }
        "hh_dynamic_relocations" => {
            "file declares dynamic relocations (DVRT): they are not applied and may cause deviations in code"
        }
        "loader_field" => {
            "Load Config directory field filled by the loader (stack cookie, CFG, XFG, RF pointers)"
        }
        "reloc_unsupported" => {
            "relocation target of a type that is not applied (HIGH, LOW, HIGHADJ or processor-specific)"
        }
        "reloc_partial" => "relocation target only partly inside the area with a reference",
        "reloc_block" => "invalid relocation table block",
        "reloc_unreadable" => "relocation table outside the file data",
        "not_needed" => "not needed, module at ImageBase",
        "applied" => "applied",
        "applied_partial" => "partially applied",
        "unavailable" => "no relocation table",
        "file_value" => "value from file",
        "load_address" => "load address",
        "other" => "other value",
        "not_observed" => "not observed",
        "hh_reference_changed" => "reference image changed since the scope was established",
        "hh_pages_truncated" => "page list truncated to 4096 entries; counts are complete",
        "hh_runs_truncated" => {
            "list of difference runs truncated to 4096 entries; counts are complete"
        }
        "gap" => "gap outside headers and sections",
        "file" => "bytes from the reference file",
        "zero_fill" => "zero padding past SizeOfRawData",
        "writable" => "writable section: content changes at run time",
        "raw_unaligned" => "section data not aligned to FileAlignment",
        "raw_outside" => "section data outside the file",
        "headers_outside" => "SizeOfHeaders larger than the file",
        "loader_written" => "import address table (IAT) written by the loader",
        "unknown" => "page outside the model ranges",
        other => scope::reason_text(other),
    }
}

/// Where the expected bytes of a span come from.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Src {
    /// File offset of the span start.
    File(u64),
    Zero,
}

/// A stretch of RVAs with an expectation.
#[derive(Clone, Debug, PartialEq)]
struct Span {
    start: u64,
    end: u64,
    src: Src,
    /// Section index; None for headers.
    section: Option<usize>,
}

/// The expected image: sorted, non-overlapping spans, and notes on what
/// has no expectation and why.
#[derive(Clone, Debug, PartialEq)]
struct Expected {
    spans: Vec<Span>,
    /// RVA ranges without an expectation and their reason (not "gap").
    holes: Vec<(u64, u64, &'static str)>,
    notes: Vec<String>,
    /// Section names by index.
    names: Vec<String>,
    /// The load configuration declares dynamic value relocations.
    dynamic: bool,
}

/// Takes `[a, b)` out of the spans as a hole with reason `why`; false
/// when no span covered any of it.
fn cut(
    spans: &mut Vec<Span>,
    holes: &mut Vec<(u64, u64, &'static str)>,
    a: u64,
    b: u64,
    why: &'static str,
) -> bool {
    let hit: Vec<(u64, u64)> = spans
        .iter()
        .filter(|s| s.start < b && s.end > a)
        .map(|s| (s.start.max(a), s.end.min(b)))
        .collect();
    if hit.is_empty() {
        return false;
    }
    holes.extend(hit.into_iter().map(|(x, y)| (x, y, why)));
    *spans = carve(std::mem::take(spans), a, b);
    true
}

/// Removes `[a, b)` from the spans.
fn carve(spans: Vec<Span>, a: u64, b: u64) -> Vec<Span> {
    let mut out = Vec::with_capacity(spans.len() + 1);
    for s in spans {
        if s.end <= a || s.start >= b {
            out.push(s);
            continue;
        }
        if s.start < a {
            out.push(Span {
                end: a,
                ..s.clone()
            });
        }
        if s.end > b {
            let src = match s.src {
                Src::File(o) => Src::File(o + (b - s.start)),
                Src::Zero => Src::Zero,
            };
            out.push(Span { start: b, src, ..s });
        }
    }
    out
}

fn expected(img: &pe::Image, file: &[u8]) -> std::result::Result<Expected, &'static str> {
    let file_len = file.len() as u64;
    let mut spans = Vec::new();
    let mut holes = Vec::new();
    let mut notes = Vec::new();
    let hdr = u64::from(img.size_of_headers);
    if hdr > file_len {
        notes.push(format!("headers: {}", code_text("headers_outside")));
        holes.push((file_len, hdr, "headers_outside"));
    }
    spans.push(Span {
        start: 0,
        end: hdr.min(file_len),
        src: Src::File(0),
        section: None,
    });
    for (i, s) in img.sections.iter().enumerate() {
        let vs = u64::from(if s.vsize == 0 { s.raw_size } else { s.vsize });
        if vs == 0 {
            continue;
        }
        let note = |code| format!("{}: {}", s.name, code_text(code));
        let va = u64::from(s.va);
        if s.characteristics & SCN_MEM_WRITE != 0 {
            notes.push(note("writable"));
            holes.push((va, va + vs, "writable"));
            continue;
        }
        let n = u64::from(s.raw_size).min(vs);
        if n > 0 {
            let (ptr, fa) = (u64::from(s.raw_ptr), u64::from(img.file_alignment));
            if fa != 0 && ptr % fa != 0 {
                notes.push(note("raw_unaligned"));
                holes.push((va, va + vs, "raw_unaligned"));
                continue;
            }
            if ptr + n > file_len {
                notes.push(note("raw_outside"));
                holes.push((va, va + vs, "raw_outside"));
                continue;
            }
            spans.push(Span {
                start: va,
                end: va + n,
                src: Src::File(ptr),
                section: Some(i),
            });
        }
        if vs > n {
            spans.push(Span {
                start: va + n,
                end: va + vs,
                src: Src::Zero,
                section: Some(i),
            });
        }
    }
    spans.retain(|s| s.end > s.start);
    spans.sort_by_key(|s| s.start);
    if spans.windows(2).any(|w| w[0].end > w[1].start) {
        return Err("reference_layout");
    }
    if let Some(&(rva, size)) = img.dirs.get(DIR_IAT).filter(|d| d.1 > 0) {
        let (a, b) = (u64::from(rva), u64::from(rva) + u64::from(size));
        if cut(&mut spans, &mut holes, a, b, "loader_written") {
            notes.push(format!("IAT: {}", code_text("loader_written")));
        }
    }
    let lc = reloc::load_config(img, file);
    let mut fields = Vec::new();
    for &(a, b, name) in &lc.fields {
        if cut(&mut spans, &mut holes, a, b, "loader_field") {
            fields.push(name);
        }
    }
    if !fields.is_empty() {
        notes.push(format!(
            "Load Config ({}): {}",
            fields.join(", "),
            code_text("loader_field")
        ));
    }
    holes.sort_by_key(|h| h.0);
    let names = img.sections.iter().map(|s| s.name.clone()).collect();
    Ok(Expected {
        spans,
        holes,
        notes,
        names,
        dynamic: lc.dynamic,
    })
}

/// The expected byte at `at`, if any.
fn expected_byte(e: &Expected, file: &[u8], at: u64) -> Option<u8> {
    let i = e.spans.partition_point(|s| s.end <= at);
    let s = e.spans.get(i).filter(|s| s.start <= at)?;
    Some(match s.src {
        Src::File(o) => file[(o + (at - s.start)) as usize],
        Src::Zero => 0,
    })
}

/// HH-04. The expected image of a module loaded `delta` away from
/// ImageBase, and the relocated bytes by RVA.
fn relocate(
    e: &Expected,
    r: &reloc::Relocs,
    delta: u64,
    file: &[u8],
    x: &mut Relocation,
) -> (Expected, BTreeMap<u64, u8>) {
    let mut e = e.clone();
    let mut fix: BTreeMap<u64, u8> = BTreeMap::new();
    let (mut unsupported, mut partial) = (false, false);
    for &(a, b) in &r.unsupported {
        unsupported |= cut(&mut e.spans, &mut e.holes, a, b, "reloc_unsupported");
    }
    x.unsupported = r.unsupported.len() as u64;
    for &(at, w) in &r.targets {
        let k = (at..at + w)
            .filter(|&i| expected_byte(&e, file, i).is_some())
            .count() as u64;
        if k == 0 {
            x.no_expectation += 1;
            continue;
        }
        if k < w {
            x.partial += 1;
            partial |= cut(&mut e.spans, &mut e.holes, at, at + w, "reloc_partial");
            continue;
        }
        // Applied in table order, so a repeated target adds the delta twice
        // as the loader would.
        let raw: Vec<u8> = (at..at + w)
            .map(|i| match fix.get(&i) {
                Some(&v) => v,
                None => expected_byte(&e, file, i).unwrap_or(0),
            })
            .collect();
        let mut v = [0u8; 8];
        v[..w as usize].copy_from_slice(&raw);
        let moved = u64::from_le_bytes(v).wrapping_add(delta).to_le_bytes();
        for (i, b) in (at..at + w).zip(moved) {
            fix.insert(i, b);
        }
        x.applied += 1;
    }
    for (hit, code) in [
        (unsupported, "reloc_unsupported"),
        (partial, "reloc_partial"),
    ] {
        if hit {
            e.notes.push(format!("relocations: {}", code_text(code)));
        }
    }
    e.holes.sort_by_key(|h| h.0);
    x.bytes_adjusted = fix.len() as u64;
    (e, fix)
}

/// One page that is not equal to the expectation.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PageEntry {
    pub rva: u64,
    /// "differs" or "not_observed".
    pub state: &'static str,
    /// Absent reason from the model, or "unknown".
    pub reason: Option<String>,
    pub bytes_expected: u64,
    pub bytes_differ: u64,
    pub first_difference: Option<u64>,
    pub section: Option<String>,
}

/// HH-03. One run of consecutive differing bytes within one span of the
/// expected image: the source and position of the comparison.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct DiffRun {
    pub rva: u64,
    pub address: u64,
    pub length: u64,
    /// "headers" or "section".
    pub region: &'static str,
    pub section: Option<String>,
    /// "file" (expected bytes read from the reference at `file_offset`)
    /// or "zero_fill" (past SizeOfRawData, the loader fills zeros).
    pub source: &'static str,
    pub file_offset: Option<u64>,
    /// First bytes of each side, hex, at most RUN_PREVIEW.
    pub expected: String,
    pub observed: String,
    /// HH-04: some expected bytes of the run are relocated values, not
    /// the file bytes.
    pub adjusted: bool,
}

/// HH-04. Relocation of one module's expected image.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Relocation {
    /// "not_needed" (loaded at ImageBase), "applied", "applied_partial"
    /// (unsupported, partial or damaged entries) or "unavailable" (moved,
    /// but the reference has no relocation table).
    pub state: &'static str,
    pub preferred_base: u64,
    /// Entries of the table other than ABSOLUTE padding.
    pub entries: u64,
    /// HIGHLOW and DIR64 targets relocated in the expected image.
    pub applied: u64,
    /// Targets in parts without an expectation (writable section, IAT...).
    pub no_expectation: u64,
    /// Targets only partly inside the expectation; no expectation.
    pub partial: u64,
    /// Entries of types not applied; their bytes have no expectation.
    pub unsupported: u64,
    /// Entries pointing past SizeOfImage.
    pub outside: u64,
    pub bytes_adjusted: u64,
    /// Why the table could not be read to its end.
    pub damaged: Option<&'static str>,
    /// ImageBase field of the mapped header: "file_value",
    /// "load_address", "other" or "not_observed".
    pub image_base_field: &'static str,
    /// The reference declares dynamic value relocations (not applied).
    pub dynamic_relocations: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct ModuleCompare {
    pub base: u64,
    pub size: u64,
    pub path: String,
    pub reference: Option<usize>,
    /// "equal", "differs", "partial", "not_compared" or "not_assessable".
    pub result: &'static str,
    pub reason: Option<&'static str>,
    pub pages_total: u64,
    pub pages_equal: u64,
    pub pages_differ: u64,
    pub pages_not_observed: u64,
    pub pages_no_expectation: u64,
    /// Bytes of the module with an expectation; equal to bytes_compared
    /// plus bytes_not_observed.
    pub bytes_with_expectation: u64,
    pub bytes_compared: u64,
    pub bytes_not_observed: u64,
    pub bytes_differ: u64,
    /// Bytes without an expectation by reason; with bytes_with_expectation
    /// they add up to the module size.
    pub bytes_no_expectation: BTreeMap<&'static str, u64>,
    /// RVA, section and source position of the first differing byte.
    pub first_difference: Option<u64>,
    pub first_difference_section: Option<String>,
    pub first_difference_file_offset: Option<u64>,
    /// Count of difference runs; the list may be cut (runs_listed).
    pub diff_runs: u64,
    pub runs: Vec<DiffRun>,
    /// Parts of the image without an expectation, with the reason.
    pub without_expectation: Vec<String>,
    /// HH-04; None when the module was not compared.
    pub relocation: Option<Relocation>,
    pub pages: Vec<PageEntry>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ProcessCompare {
    pub pid: u32,
    pub name: String,
    /// Scope of HH-01: "in_scope", "not_assessable" or "excluded".
    pub scope: &'static str,
    pub reason: Option<&'static str>,
    pub modules: Vec<ModuleCompare>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CompareReport {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub data_sha256: String,
    pub synthetic: bool,
    pub images: Option<String>,
    pub pid_filter: Vec<u32>,
    /// "ok" (scope complete, every module equal), "deviations" (any
    /// module differs) or "incomplete".
    pub state: &'static str,
    pub summary: BTreeMap<&'static str, u64>,
    pub processes: Vec<ProcessCompare>,
    pub references: Vec<scope::Reference>,
    pub findings: Vec<Finding>,
    pub pages_truncated: bool,
    pub runs_truncated: bool,
    pub note: &'static str,
}

/// Room left in the bounded lists of one report.
struct Budget {
    pages: usize,
    runs: usize,
    pages_cut: bool,
    runs_cut: bool,
}

fn hex(v: &[u8]) -> String {
    v.iter().map(|b| format!("{b:02x}")).collect()
}

/// HH-03. Bytes of `[0, size)` with an expectation, and the others by
/// reason; overlapping holes are counted once, the rest is "gap".
fn account(e: &Expected, size: u64) -> (u64, BTreeMap<&'static str, u64>) {
    let clip = |a: u64, b: u64| b.min(size).saturating_sub(a.min(size));
    let with: u64 = e.spans.iter().map(|s| clip(s.start, s.end)).sum();
    let mut by: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut cursor = 0u64;
    let mut counted = 0u64;
    for &(a, b, why) in &e.holes {
        let a = a.max(cursor);
        if b <= a {
            continue;
        }
        // Holes never overlap spans; skip any part a span still covers.
        let mut n = clip(a, b);
        for s in e.spans.iter().filter(|s| s.start < b && s.end > a) {
            n = n.saturating_sub(clip(s.start.max(a), s.end.min(b)));
        }
        if n > 0 {
            *by.entry(why).or_default() += n;
            counted += n;
        }
        cursor = b;
    }
    let gap = size.saturating_sub(with + counted);
    if gap > 0 {
        by.insert("gap", gap);
    }
    (with, by)
}

/// Ends the open run, if any, and lists it while there is room.
fn close(open: &mut Option<(DiffRun, usize)>, x: &mut ModuleCompare, room: &mut Budget) {
    if let Some((r, _)) = open.take() {
        x.diff_runs += 1;
        if room.runs > 0 {
            room.runs -= 1;
            x.runs.push(r);
        } else {
            room.runs_cut = true;
        }
    }
}

/// Compares one module with its expected image.
fn compare_module(
    m: &Model,
    p: &super::Process,
    x: &mut ModuleCompare,
    e: &Expected,
    file: &[u8],
    fix: &BTreeMap<u64, u8>,
    room: &mut Budget,
) {
    x.without_expectation = e.notes.clone();
    x.pages_total = x.size.div_ceil(PAGE);
    (x.bytes_with_expectation, x.bytes_no_expectation) = account(e, x.size);
    let name = |s: &Span| s.section.map(|i| e.names[i].clone());
    let want = |s: &Span, at: u64| match fix.get(&at) {
        Some(&v) => (v, true),
        None => match s.src {
            Src::File(o) => (file[(o + (at - s.start)) as usize], false),
            Src::Zero => (0, false),
        },
    };
    let (size, base) = (x.size, x.base);
    // The open run and the span index it belongs to.
    let mut open: Option<(DiffRun, usize)> = None;
    for k in 0..x.pages_total {
        let rva = k * PAGE;
        let first = e.spans.partition_point(|s| s.end <= rva);
        let owner: Vec<usize> = (first..e.spans.len())
            .take_while(|&i| e.spans[i].start < rva + PAGE)
            .collect();
        let part = |i: usize| {
            let s = &e.spans[i];
            (s.start.max(rva), s.end.min(rva + PAGE).min(size))
        };
        let known: u64 = owner
            .iter()
            .map(|&i| {
                let (a, b) = part(i);
                b.saturating_sub(a)
            })
            .sum();
        if known == 0 {
            x.pages_no_expectation += 1;
            close(&mut open, x, room);
            continue;
        }
        let entry = match m.page(p, base + rva) {
            Page::Present(b) => {
                let mut n = 0u64;
                let mut first_at = None;
                let mut first_section = None;
                let mut first_offset = None;
                for &si in &owner {
                    let s = &e.spans[si];
                    let (a, z) = part(si);
                    for at in a..z {
                        let ((want, adjusted), got) = (want(s, at), b[(at - rva) as usize]);
                        if want == got {
                            close(&mut open, x, room);
                            continue;
                        }
                        n += 1;
                        if first_at.is_none() {
                            first_at = Some(at);
                            first_section = name(s);
                            first_offset = match s.src {
                                Src::File(o) => Some(o + (at - s.start)),
                                Src::Zero => None,
                            };
                        }
                        let extend = matches!(&open, Some((r, i))
                            if *i == si && r.rva + r.length == at);
                        if !extend {
                            close(&mut open, x, room);
                            open = Some((
                                DiffRun {
                                    rva: at,
                                    address: base + at,
                                    length: 0,
                                    region: if s.section.is_some() {
                                        "section"
                                    } else {
                                        "headers"
                                    },
                                    section: name(s),
                                    source: match s.src {
                                        Src::File(_) => "file",
                                        Src::Zero => "zero_fill",
                                    },
                                    file_offset: match s.src {
                                        Src::File(o) => Some(o + (at - s.start)),
                                        Src::Zero => None,
                                    },
                                    expected: String::new(),
                                    observed: String::new(),
                                    adjusted: false,
                                },
                                si,
                            ));
                        }
                        if let Some((r, _)) = open.as_mut() {
                            if r.length < RUN_PREVIEW {
                                r.expected.push_str(&hex(&[want]));
                                r.observed.push_str(&hex(&[got]));
                            }
                            r.length += 1;
                            r.adjusted |= adjusted;
                        }
                    }
                }
                x.bytes_compared += known;
                if n == 0 {
                    x.pages_equal += 1;
                    continue;
                }
                x.pages_differ += 1;
                x.bytes_differ += n;
                if x.first_difference.is_none() {
                    x.first_difference = first_at;
                    x.first_difference_section.clone_from(&first_section);
                    x.first_difference_file_offset = first_offset;
                }
                PageEntry {
                    rva,
                    state: "differs",
                    reason: None,
                    bytes_expected: known,
                    bytes_differ: n,
                    first_difference: first_at,
                    section: first_section,
                }
            }
            other => {
                close(&mut open, x, room);
                x.pages_not_observed += 1;
                x.bytes_not_observed += known;
                PageEntry {
                    rva,
                    state: "not_observed",
                    reason: Some(match other {
                        Page::Absent(why) => why.to_string(),
                        _ => "unknown".to_string(),
                    }),
                    bytes_expected: known,
                    bytes_differ: 0,
                    first_difference: None,
                    section: None,
                }
            }
        };
        if room.pages > 0 {
            room.pages -= 1;
            x.pages.push(entry);
        } else {
            room.pages_cut = true;
        }
    }
    close(&mut open, x, room);
    x.result = if x.pages_differ > 0 {
        "differs"
    } else if x.pages_equal == 0 {
        "not_compared"
    } else if x.pages_not_observed > 0 {
        "partial"
    } else {
        "equal"
    };
}

/// HH-02 over a validated model.
pub fn compare(m: &Model, o: &Options) -> CompareReport {
    compare_with(m, scope::scope(m, o))
}

/// HH-02 over a model and its HH-01 scope.
fn compare_with(m: &Model, s: ScanReport) -> CompareReport {
    let mut findings = s.findings.clone();
    let mut processes: Vec<ProcessCompare> = s
        .processes
        .iter()
        .map(|p| ProcessCompare {
            pid: p.pid,
            name: p.name.clone(),
            scope: p.scope,
            reason: p.reason,
            modules: p
                .modules
                .iter()
                .map(|x| ModuleCompare {
                    base: x.base,
                    size: x.size,
                    path: x.path.clone(),
                    reference: x.reference,
                    result: "not_assessable",
                    reason: x.reason,
                    ..Default::default()
                })
                .collect(),
        })
        .collect();
    let mut room = Budget {
        pages: MAX_PAGE_ENTRIES,
        runs: MAX_RUN_ENTRIES,
        pages_cut: false,
        runs_cut: false,
    };
    // One reference in memory at a time.
    for (ri, r) in s.references.iter().enumerate() {
        let users: Vec<(usize, usize)> = processes
            .iter()
            .enumerate()
            .flat_map(|(pi, p)| {
                p.modules
                    .iter()
                    .enumerate()
                    .filter(|(_, x)| x.reference == Some(ri))
                    .map(move |(xi, _)| (pi, xi))
            })
            .collect();
        if users.is_empty() {
            continue;
        }
        let loaded = scope::read_reference(Path::new(&r.path))
            .and_then(|(again, img, bytes)| {
                if again.sha256 == r.sha256 && again.size == r.size {
                    Ok((img, bytes))
                } else {
                    Err("reference_changed")
                }
            })
            .and_then(|(img, bytes)| Ok((expected(&img, &bytes)?, img, bytes)));
        let (e, img, bytes) = match loaded {
            Ok(v) => v,
            Err(code) => {
                if code == "reference_changed" || code == "no_reference_image" {
                    findings.push(Finding::anomaly(
                        "hh_reference_changed",
                        format!("{}: {}", r.path, code_text("hh_reference_changed")),
                    ));
                }
                for (pi, xi) in users {
                    let x = &mut processes[pi].modules[xi];
                    x.reason = Some(if code == "no_reference_image" {
                        "reference_changed"
                    } else {
                        code
                    });
                }
                continue;
            }
        };
        let relocs = reloc::relocations(&img, &bytes);
        let wide = img.format == "PE32+";
        let field = img.opt_offset as u64 + if wide { 24 } else { 28 };
        let width = if wide { 8 } else { 4 };
        for (pi, xi) in users {
            let p = &m.processes[pi];
            let x = &mut processes[pi].modules[xi];
            let delta = x.base.wrapping_sub(img.image_base);
            let mut rel = Relocation {
                preferred_base: img.image_base,
                entries: relocs.entries,
                outside: relocs.outside,
                damaged: relocs.damaged,
                dynamic_relocations: e.dynamic,
                ..Default::default()
            };
            let (moved, mut fix) = if delta == 0 {
                (None, BTreeMap::new())
            } else {
                let (moved, fix) = relocate(&e, &relocs, delta, &bytes, &mut rel);
                (Some(moved), fix)
            };
            rel.state = if delta == 0 {
                "not_needed"
            } else if !relocs.present {
                "unavailable"
            } else if relocs.damaged.is_some() || rel.unsupported > 0 || rel.partial > 0 {
                "applied_partial"
            } else {
                "applied"
            };
            // The loader may store the load address in the mapped header.
            let (f, w) = (field as usize, width as usize);
            let load = &x.base.to_le_bytes()[..w];
            rel.image_base_field = match m.page(p, x.base) {
                Page::Present(b) if b[f..f + w] == bytes[f..f + w] => "file_value",
                Page::Present(b) if b[f..f + w] == *load => {
                    for (i, &v) in load.iter().enumerate() {
                        fix.insert(field + i as u64, v);
                    }
                    "load_address"
                }
                Page::Present(_) => "other",
                _ => "not_observed",
            };
            compare_module(
                m,
                p,
                x,
                moved.as_ref().unwrap_or(&e),
                &bytes,
                &fix,
                &mut room,
            );
            let head = format!("PID {} {}: {}", p.pid, p.name, x.path);
            if delta != 0 {
                findings.push(Finding::info(
                    "hh_base_relocated",
                    format!(
                        "{head}: {:#x} vs. ImageBase {:#x}; relocations {}: {} of {} entries: {}",
                        x.base,
                        img.image_base,
                        code_text(rel.state),
                        rel.applied,
                        rel.entries,
                        code_text("hh_base_relocated")
                    ),
                ));
                if !relocs.present {
                    findings.push(Finding::info(
                        "hh_relocations_unavailable",
                        format!("{head}: {}", code_text("hh_relocations_unavailable")),
                    ));
                }
                if let Some(why) = relocs.damaged {
                    findings.push(Finding::info(
                        "hh_relocations_damaged",
                        format!(
                            "{head}: {} ({})",
                            code_text("hh_relocations_damaged"),
                            code_text(why)
                        ),
                    ));
                }
            }
            if e.dynamic {
                findings.push(Finding::info(
                    "hh_dynamic_relocations",
                    format!("{head}: {}", code_text("hh_dynamic_relocations")),
                ));
            }
            x.relocation = Some(rel);
            if x.result == "differs" {
                findings.push(Finding::anomaly(
                    "hh_module_differs",
                    format!(
                        "{head}: {} B differ in {} runs on {} pages, first at RVA {:#x}{}{}: {}",
                        x.bytes_differ,
                        x.diff_runs,
                        x.pages_differ,
                        x.first_difference.unwrap_or(0),
                        x.first_difference_section
                            .as_deref()
                            .map_or(String::new(), |n| format!(" ({n})")),
                        x.first_difference_file_offset
                            .map_or(String::new(), |o| format!(", in file {o:#x}")),
                        code_text("hh_module_differs")
                    ),
                ));
            }
        }
    }
    for (cut, code) in [
        (room.pages_cut, "hh_pages_truncated"),
        (room.runs_cut, "hh_runs_truncated"),
    ] {
        if cut {
            findings.push(Finding::info(code, code_text(code).to_string()));
        }
    }
    let mut summary: BTreeMap<&'static str, u64> = BTreeMap::new();
    summary.insert("processes", processes.len() as u64);
    let all = || processes.iter().flat_map(|p| &p.modules);
    summary.insert("modules", all().count() as u64);
    for k in [
        "equal",
        "differs",
        "partial",
        "not_compared",
        "not_assessable",
    ] {
        summary.insert(k, all().filter(|x| x.result == k).count() as u64);
    }
    summary.insert(
        "relocated",
        all()
            .filter(|x| {
                x.relocation
                    .as_ref()
                    .is_some_and(|r| r.state != "not_needed")
            })
            .count() as u64,
    );
    let compared = summary["equal"] + summary["differs"] + summary["partial"];
    let state = if summary["differs"] > 0 {
        "deviations"
    } else if s.state == "ok"
        && compared > 0
        && summary["equal"] == summary["modules"]
        && !findings.iter().any(|f| f.kind == "anomaly")
    {
        "ok"
    } else {
        "incomplete"
    };
    CompareReport {
        schema: SCHEMA,
        source: s.source,
        sha256: s.sha256,
        data_sha256: s.data_sha256,
        synthetic: s.synthetic,
        images: s.images,
        pid_filter: s.pid_filter,
        state,
        summary,
        processes,
        references: s.references,
        findings,
        pages_truncated: room.pages_cut,
        runs_truncated: room.runs_cut,
        note: NOTE,
    }
}

/// HH-02 over one model manifest.
pub fn run(manifest: &Path, o: &Options) -> Result<CompareReport> {
    Ok(compare(&Model::open(manifest)?, o))
}

#[cfg(test)]
mod tests {
    use super::super::sample::*;
    use super::*;
    use std::path::PathBuf;

    const EXE: u64 = 0x7ff6_1000_0000;
    const DLL: u64 = 0x7ffa_2000_0000;

    struct Lab {
        d: Dir,
        images: PathBuf,
        exe: Vec<u8>,
        dll: Vec<u8>,
    }

    /// Reference folder with one EXE (code) and one DLL (code, data).
    fn lab(tag: &str) -> Lab {
        let d = dir(&format!("hh02-{tag}"));
        let code: Vec<u8> = (0..200u8).collect();
        let exe = pe_file(64, EXE, &[SampleSection::code(&code)]);
        let dll = pe_file(
            64,
            DLL,
            &[SampleSection::code(&[0x90; 64]), SampleSection::data(b"x")],
        );
        let images = d.0.join("obrazy");
        std::fs::create_dir_all(images.join("Lab")).unwrap();
        std::fs::write(images.join("Lab").join("lab.exe"), &exe).unwrap();
        std::fs::write(images.join("Lab").join("a.dll"), &dll).unwrap();
        Lab {
            d,
            images,
            exe,
            dll,
        }
    }

    /// One process 100 with the EXE and the DLL as mapped in `exe_mem` and
    /// `dll_mem`; `exe_absent` makes that EXE page absent.
    fn model(l: &Lab, exe_mem: &[u8], dll_mem: &[u8], exe_absent: Option<u64>) -> PathBuf {
        let mut b = Builder::default();
        let (oe, od) = (b.put(exe_mem), b.put(dll_mem));
        let mut ranges = match exe_absent {
            None => vec![present(EXE, 2, oe)],
            Some(k) => {
                let mut v = Vec::new();
                if k > 0 {
                    v.push(present(EXE, k, oe));
                }
                v.push(absent(EXE + k * PAGE, 1, "paged_out"));
                if k + 1 < 2 {
                    v.push(present(EXE + (k + 1) * PAGE, 1 - k, oe + (k + 1) * PAGE));
                }
                v
            }
        };
        ranges.push(present(DLL, 3, od));
        b.processes.push(process(
            100,
            "lab.exe",
            "read",
            ranges,
            "complete",
            &[
                (EXE, 0x2000, "C:\\Lab\\lab.exe"),
                (DLL, 0x3000, "C:\\Lab\\a.dll"),
            ],
        ));
        b.write(&l.d, "m")
    }

    fn opts(l: &Lab) -> Options<'_> {
        Options {
            images: Some(&l.images),
            pids: Vec::new(),
        }
    }

    fn module<'a>(r: &'a CompareReport, path: &str) -> &'a ModuleCompare {
        r.processes[0]
            .modules
            .iter()
            .find(|x| x.path.ends_with(path))
            .unwrap()
    }

    #[test]
    fn identical_image_is_equal_and_writable_section_has_no_expectation() {
        let l = lab("eq");
        let m = model(&l, &map_image(&l.exe), &map_image(&l.dll), None);
        let r = run(&m, &opts(&l)).unwrap();
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        let e = module(&r, "lab.exe");
        assert_eq!((e.result, e.pages_equal, e.pages_differ), ("equal", 2, 0));
        assert_eq!(e.bytes_compared, 0x400 + 200);
        let d = module(&r, "a.dll");
        assert_eq!(d.result, "equal");
        assert_eq!((d.pages_equal, d.pages_no_expectation), (2, 1));
        assert!(d.without_expectation.iter().any(|n| n.starts_with(".data")));
        assert_eq!(r.summary["equal"], 2);
    }

    #[test]
    fn changed_code_byte_differs_with_rva_and_section() {
        let l = lab("diff");
        let mut mem = map_image(&l.exe);
        mem[0x1000 + 0x42] ^= 0xff;
        let m = model(&l, &mem, &map_image(&l.dll), None);
        let r = run(&m, &opts(&l)).unwrap();
        assert_eq!(r.state, "deviations");
        let e = module(&r, "lab.exe");
        assert_eq!(e.result, "differs");
        assert_eq!((e.bytes_differ, e.pages_differ), (1, 1));
        assert_eq!(e.first_difference, Some(0x1042));
        assert_eq!(e.first_difference_section.as_deref(), Some(".text"));
        assert_eq!(e.pages[0].state, "differs");
        assert!(
            r.findings
                .iter()
                .any(|f| f.code == "hh_module_differs" && f.text.contains("0x1042"))
        );
        assert_eq!(module(&r, "a.dll").result, "equal");
    }

    /// HH-02 acceptance: an absent page whose content would differ is
    /// not a difference; the module is partial, never "differs".
    #[test]
    fn absent_page_is_partial_not_a_modification() {
        let l = lab("absent");
        let mut mem = map_image(&l.exe);
        mem[0x1000..0x2000].fill(0xcc);
        let m = model(&l, &mem, &map_image(&l.dll), Some(1));
        let r = run(&m, &opts(&l)).unwrap();
        let e = module(&r, "lab.exe");
        assert_eq!(e.result, "partial");
        assert_eq!(
            (e.pages_equal, e.pages_not_observed, e.pages_differ),
            (1, 1, 0)
        );
        assert_eq!(e.bytes_differ, 0);
        assert_eq!(e.pages[0].reason.as_deref(), Some("paged_out"));
        balanced(e);
        assert_eq!((e.bytes_not_observed, e.diff_runs), (200, 0));
        assert_eq!(r.state, "incomplete");
        assert!(!r.findings.iter().any(|f| f.code == "hh_module_differs"));
    }

    /// Byte accounting of HH-03: every byte has an expectation or a
    /// reason, and every byte with an expectation was compared or not
    /// observed.
    fn balanced(x: &ModuleCompare) {
        let none: u64 = x.bytes_no_expectation.values().sum();
        assert_eq!(x.bytes_with_expectation + none, x.size, "{x:?}");
        assert_eq!(
            x.bytes_with_expectation,
            x.bytes_compared + x.bytes_not_observed,
            "{x:?}"
        );
        assert_eq!(x.runs.iter().map(|r| r.length).sum::<u64>(), x.bytes_differ);
    }

    /// HH-03 acceptance: a changed neutral byte names the source and the
    /// position of the comparison.
    #[test]
    fn difference_run_names_source_and_position() {
        let l = lab("runs");
        let mut mem = map_image(&l.exe);
        mem[0x1042] ^= 0xff;
        for b in &mut mem[0x1050..0x1053] {
            *b = 0xcc;
        }
        mem[0x90] ^= 1;
        let m = model(&l, &mem, &map_image(&l.dll), None);
        let r = run(&m, &opts(&l)).unwrap();
        let e = module(&r, "lab.exe");
        balanced(e);
        assert_eq!((e.diff_runs, e.bytes_differ), (3, 5));
        let h = &e.runs[0];
        assert_eq!(
            (h.rva, h.region, h.section.as_deref()),
            (0x90, "headers", None)
        );
        assert_eq!((h.source, h.file_offset), ("file", Some(0x90)));
        let t = &e.runs[1];
        assert_eq!((t.rva, t.address, t.length), (0x1042, EXE + 0x1042, 1));
        assert_eq!((t.region, t.section.as_deref()), ("section", Some(".text")));
        assert_eq!((t.source, t.file_offset), ("file", Some(0x442)));
        assert_eq!(t.expected, format!("{:02x}", l.exe[0x442]));
        assert_eq!(t.observed, format!("{:02x}", l.exe[0x442] ^ 0xff));
        let c = &e.runs[2];
        assert_eq!((c.rva, c.length, c.file_offset), (0x1050, 3, Some(0x450)));
        assert_eq!(c.observed, "cccccc");
        assert_eq!(c.expected, hex(&l.exe[0x450..0x453]));
        assert_eq!(e.first_difference_file_offset, Some(0x90));
        assert!(
            r.findings
                .iter()
                .any(|f| f.code == "hh_module_differs" && f.text.contains("in file 0x90"))
        );
    }

    #[test]
    fn zero_fill_difference_has_no_file_offset_and_runs_cross_pages() {
        let l = lab("zero");
        // .text: VirtualSize 0x1800 over 0x200 raw bytes: zero fill from
        // RVA 0x1200 to 0x2800, across the page at 0x2000. SizeOfImage
        // grows to 0x3000.
        let mut exe = l.exe.clone();
        exe[0x190..0x194].copy_from_slice(&0x1800u32.to_le_bytes());
        exe[0x84 + 20 + 56..0x84 + 20 + 60].copy_from_slice(&0x3000u32.to_le_bytes());
        std::fs::write(l.images.join("Lab").join("lab.exe"), &exe).unwrap();
        let mut mem = map_image(&exe);
        for b in &mut mem[0x1ffe..0x2002] {
            *b = 0xcc;
        }
        let mut bld = Builder::default();
        let (oe, od) = (bld.put(&mem), bld.put(&map_image(&l.dll)));
        bld.processes.push(process(
            100,
            "lab.exe",
            "read",
            vec![present(EXE, 3, oe), present(DLL, 3, od)],
            "complete",
            &[
                (EXE, 0x3000, "C:\\Lab\\lab.exe"),
                (DLL, 0x3000, "C:\\Lab\\a.dll"),
            ],
        ));
        let mp = bld.write(&l.d, "m");
        let r = run(&mp, &opts(&l)).unwrap();
        let e = module(&r, "lab.exe");
        assert_eq!(e.result, "differs", "{:?}", r.findings);
        balanced(e);
        assert_eq!(e.runs.len(), 1);
        let z = &e.runs[0];
        assert_eq!((z.rva, z.length, z.source), (0x1ffe, 4, "zero_fill"));
        assert_eq!((z.file_offset, z.expected.as_str()), (None, "00000000"));
        assert_eq!(e.pages_differ, 2);
        assert_eq!(e.first_difference_file_offset, None);
    }

    /// HH-03: a change where nothing is expected is not a difference; it
    /// is counted under its reason.
    #[test]
    fn writable_change_is_no_expectation_not_difference() {
        let l = lab("wr");
        let mut dll = map_image(&l.dll);
        dll[0x2000] ^= 0xff;
        dll[0x2400] = 0x41;
        let m = model(&l, &map_image(&l.exe), &dll, None);
        let r = run(&m, &opts(&l)).unwrap();
        let d = module(&r, "a.dll");
        assert_eq!((d.result, d.diff_runs, d.bytes_differ), ("equal", 0, 0));
        balanced(d);
        assert_eq!(d.bytes_no_expectation.get("writable"), Some(&1));
        assert_eq!(d.bytes_with_expectation, 0x400 + 64);
        assert_eq!(
            d.bytes_no_expectation.get("gap"),
            Some(&(0x3000 - 0x400 - 64 - 1))
        );
        assert_eq!(r.state, "ok");
    }

    #[test]
    fn header_page_absent_leaves_module_out_of_scope() {
        let l = lab("hdr");
        let m = model(&l, &map_image(&l.exe), &map_image(&l.dll), Some(0));
        let r = run(&m, &opts(&l)).unwrap();
        let e = module(&r, "lab.exe");
        assert_eq!(
            (e.result, e.reason),
            ("not_assessable", Some("header_not_observed"))
        );
        assert_eq!(r.state, "incomplete");
    }

    #[test]
    fn changed_reference_between_reads_is_caught() {
        let l = lab("chg");
        let m = model(&l, &map_image(&l.exe), &map_image(&l.dll), None);
        let model = Model::open(&m).unwrap();
        let o = opts(&l);
        let s = scope::scope(&model, &o);
        assert_eq!(s.state, "ok");
        // Same size, different bytes: changed after HH-01 read it.
        let mut other = l.dll.clone();
        other[0x400] ^= 1;
        let p = l.images.join("Lab").join("a.dll");
        std::fs::write(&p, &other).unwrap();
        let r = compare_with(&model, s);
        let d = module(&r, "a.dll");
        assert_eq!(
            (d.result, d.reason),
            ("not_assessable", Some("reference_changed"))
        );
        assert!(r.findings.iter().any(|f| f.code == "hh_reference_changed"));
        assert_eq!(r.state, "incomplete");
    }

    #[test]
    fn relocated_base_is_noted_not_hidden() {
        let l = lab("reloc");
        // Same bytes mapped at another base than ImageBase.
        let exe = pe_file(64, 0x1_4000_0000, &[SampleSection::code(&[0xc3; 16])]);
        std::fs::write(l.images.join("Lab").join("lab.exe"), &exe).unwrap();
        let m = model(&l, &map_image(&exe), &map_image(&l.dll), None);
        let r = run(&m, &opts(&l)).unwrap();
        let e = module(&r, "lab.exe");
        assert_eq!(e.result, "equal");
        let rel = e.relocation.as_ref().unwrap();
        assert_eq!((rel.state, rel.entries), ("unavailable", 0));
        assert_eq!(rel.image_base_field, "file_value");
        assert!(r.findings.iter().any(|f| f.code == "hh_base_relocated"));
        assert!(
            r.findings
                .iter()
                .any(|f| f.code == "hh_relocations_unavailable")
        );
        assert_eq!(r.summary["relocated"], 1);
        let d = module(&r, "a.dll");
        assert_eq!(d.relocation.as_ref().unwrap().state, "not_needed");
    }

    /// File ImageBase of the HH-04 samples; they are loaded elsewhere.
    const PREFERRED: u64 = 0x1_4000_0000;

    /// An image with one absolute pointer to RVA 0x1020 at RVA 0x1010
    /// (DIR64 for PE32+, HIGHLOW for PE32), and `extra` relocation entries.
    fn movable(bits: u8, base: u64, extra: &[(u16, u16)]) -> Vec<u8> {
        let mut code = vec![0x90u8; 0x80];
        let w = if bits == 64 { 8 } else { 4 };
        code[0x10..0x10 + w].copy_from_slice(&(base + 0x1020).to_le_bytes()[..w]);
        let mut items = vec![(if bits == 64 { 10 } else { 3 }, 0x10)];
        items.extend_from_slice(extra);
        let table = reloc_table(&[(0x1000, items)]);
        with_dirs(
            pe_file(
                bits,
                base,
                &[SampleSection::code(&code), SampleSection::reloc(&table)],
            ),
            &[(5, 0x2000, table.len() as u32)],
        )
    }

    /// One process with `file` mapped as `mem` at `at`; the model path.
    fn one_module(l: &Lab, file: &[u8], mem: &[u8], at: u64) -> PathBuf {
        std::fs::write(l.images.join("Lab").join("lab.exe"), file).unwrap();
        let mut b = Builder::default();
        let o = b.put(mem);
        let size = mem.len() as u64;
        b.processes.push(process(
            100,
            "lab.exe",
            "read",
            vec![present(at, size / PAGE, o)],
            "complete",
            &[(at, size, "C:\\Lab\\lab.exe")],
        ));
        b.write(&l.d, "m")
    }

    /// The mapped image as the loader would leave it at `at`: the pointer
    /// moved by the delta and, when `header`, the load address in the
    /// ImageBase field. Written by hand, independent of `relocate`.
    fn loaded(file: &[u8], bits: u8, at: u64, header: bool) -> Vec<u8> {
        let mut mem = map_image(file);
        let w = if bits == 64 { 8 } else { 4 };
        mem[0x1010..0x1010 + w].copy_from_slice(&(at + 0x1020).to_le_bytes()[..w]);
        if header {
            let f = 0x98 + if bits == 64 { 24 } else { 28 };
            mem[f..f + w].copy_from_slice(&at.to_le_bytes()[..w]);
        }
        mem
    }

    /// HH-04 acceptance: a module correctly relocated to another base
    /// gives no difference and no anomaly on its own.
    #[test]
    fn correct_relocation_is_equal_without_alarm() {
        for (bits, at) in [(64u8, EXE), (32, 0x1000_0000)] {
            let l = lab(&format!("rel{bits}"));
            let base = if bits == 64 { PREFERRED } else { 0x40_0000 };
            let file = movable(bits, base, &[]);
            for header in [true, false] {
                let m = one_module(&l, &file, &loaded(&file, bits, at, header), at);
                let r = run(&m, &opts(&l)).unwrap();
                let e = &r.processes[0].modules[0];
                assert_eq!((e.result, r.state), ("equal", "ok"), "{bits} {r:?}");
                balanced(e);
                let rel = e.relocation.as_ref().unwrap();
                assert_eq!((rel.state, rel.entries, rel.applied), ("applied", 1, 1));
                assert_eq!(rel.bytes_adjusted, if bits == 64 { 8 } else { 4 });
                assert_eq!(rel.preferred_base, base);
                assert_eq!(
                    rel.image_base_field,
                    if header { "load_address" } else { "file_value" }
                );
                assert!(!r.findings.iter().any(|f| f.kind == "anomaly"));
                assert!(
                    r.findings.iter().any(
                        |f| f.code == "hh_base_relocated" && f.text.contains("applied: 1 of 1")
                    )
                );
            }
        }
    }

    /// A pointer left at its file value in a moved module is a difference,
    /// marked as compared with a relocated value.
    #[test]
    fn unrelocated_pointer_in_moved_module_differs_as_adjusted() {
        let l = lab("unrel");
        let file = movable(64, PREFERRED, &[]);
        let mut mem = loaded(&file, 64, EXE, true);
        mem[0x1010..0x1018].copy_from_slice(&file[0x410..0x418]);
        let m = one_module(&l, &file, &mem, EXE);
        let r = run(&m, &opts(&l)).unwrap();
        let e = &r.processes[0].modules[0];
        assert_eq!((e.result, r.state), ("differs", "deviations"));
        balanced(e);
        let run0 = &e.runs[0];
        assert!(run0.adjusted);
        // The low three and high two bytes agree (0x001020, 0x0000): the
        // run covers bytes 3..6 and expects the relocated value there.
        assert_eq!((run0.rva, run0.length), (0x1013, 3));
        assert_eq!(run0.expected, hex(&(EXE + 0x1020).to_le_bytes()[3..6]));
        // A change elsewhere is not adjusted.
        let mut mem = loaded(&file, 64, EXE, true);
        mem[0x1040] ^= 0xff;
        let m = one_module(&l, &file, &mem, EXE);
        let r = run(&m, &opts(&l)).unwrap();
        let e = &r.processes[0].modules[0];
        assert_eq!((e.runs.len(), e.runs[0].adjusted), (1, false));
        // An ImageBase field holding neither value is compared with the file.
        let mut mem = loaded(&file, 64, EXE, true);
        mem[0x98 + 24] ^= 0x10;
        let m = one_module(&l, &file, &mem, EXE);
        let r = run(&m, &opts(&l)).unwrap();
        let e = &r.processes[0].modules[0];
        assert_eq!(e.relocation.as_ref().unwrap().image_base_field, "other");
        assert_eq!((e.result, e.runs[0].rva), ("differs", 0x98 + 24));
    }

    /// Loaded at ImageBase nothing is relocated, so the file bytes stay
    /// the expectation.
    #[test]
    fn zero_delta_applies_nothing() {
        let l = lab("zero-delta");
        let file = movable(64, EXE, &[(2, 0x40)]);
        let m = one_module(&l, &file, &map_image(&file), EXE);
        let r = run(&m, &opts(&l)).unwrap();
        let e = &r.processes[0].modules[0];
        assert_eq!((e.result, r.state), ("equal", "ok"));
        let rel = e.relocation.as_ref().unwrap();
        assert_eq!(
            (rel.state, rel.applied, rel.bytes_adjusted),
            ("not_needed", 0, 0)
        );
        // Unsupported targets keep their expectation without a delta.
        assert!(!e.bytes_no_expectation.contains_key("reloc_unsupported"));
        assert!(!r.findings.iter().any(|f| f.code == "hh_base_relocated"));
    }

    /// Unsupported types and a damaged table leave bytes without an
    /// expectation and say so; nothing is hidden or counted twice.
    #[test]
    fn unsupported_and_damaged_relocations_are_reported() {
        let l = lab("unsup");
        let file = movable(64, PREFERRED, &[(2, 0x40), (4, 0x50), (7, 0x2), (9, 0x60)]);
        let mut mem = loaded(&file, 64, EXE, true);
        mem[0x1040] ^= 0xff;
        mem[0x1062] ^= 0xff;
        let m = one_module(&l, &file, &mem, EXE);
        let r = run(&m, &opts(&l)).unwrap();
        let e = &r.processes[0].modules[0];
        assert_eq!(e.result, "equal", "{:?}", e.runs);
        balanced(e);
        let rel = e.relocation.as_ref().unwrap();
        // LOW, HIGHADJ (with its parameter) and type 9.
        assert_eq!(
            (rel.state, rel.entries, rel.unsupported),
            ("applied_partial", 4, 3)
        );
        assert_eq!(
            e.bytes_no_expectation.get("reloc_unsupported"),
            Some(&(2 + 2 + 8))
        );
        assert!(
            e.without_expectation
                .iter()
                .any(|n| n.starts_with("relocations"))
        );
        // A block size past the table: damaged, still reported, no alarm.
        let mut bad = file.clone();
        bad[0x604..0x608].copy_from_slice(&0x7000u32.to_le_bytes());
        let m = one_module(&l, &bad, &loaded(&bad, 64, EXE, true), EXE);
        let r = run(&m, &opts(&l)).unwrap();
        let e = &r.processes[0].modules[0];
        let rel = e.relocation.as_ref().unwrap();
        assert_eq!(
            (rel.state, rel.damaged),
            ("applied_partial", Some("reloc_block"))
        );
        assert_eq!(e.result, "differs");
        assert!(
            r.findings
                .iter()
                .any(|f| f.code == "hh_relocations_damaged")
        );
    }

    /// Targets only partly inside the expectation (here crossing into a
    /// writable section) get no expectation.
    #[test]
    fn partial_target_has_no_expectation() {
        let file = movable(64, PREFERRED, &[]);
        let img = pe::parse(&file).unwrap();
        let mut e = expected(&img, &file).unwrap();
        e.spans = carve(e.spans, 0x1014, 0x1100);
        let r = reloc::Relocs {
            present: true,
            entries: 2,
            targets: vec![(0x1010, 8), (0x1200, 8)],
            ..Default::default()
        };
        let mut x = Relocation::default();
        let (moved, fix) = relocate(&e, &r, 0x1000, &file, &mut x);
        assert_eq!((x.applied, x.partial, x.no_expectation), (0, 1, 1));
        assert!(fix.is_empty());
        assert!(moved.holes.contains(&(0x1010, 0x1014, "reloc_partial")));
        // Repeated target: the delta is added twice, as the loader does.
        let r = reloc::Relocs {
            targets: vec![(0x1010, 8), (0x1010, 8)],
            ..r
        };
        let e = expected(&img, &file).unwrap();
        let (_, fix) = relocate(&e, &r, 0x1000, &file, &mut Relocation::default());
        let v: Vec<u8> = (0x1010..0x1018).map(|i| fix[&i]).collect();
        assert_eq!(v, (PREFERRED + 0x1020 + 0x2000).to_le_bytes());
    }

    /// Fields named by the load configuration have no expectation; the
    /// security cookie may differ without a deviation.
    #[test]
    fn load_config_fields_have_no_expectation() {
        let l = lab("lcfg");
        let mut lc = vec![0u8; 0x140];
        lc[..4].copy_from_slice(&0x140u32.to_le_bytes());
        lc[88..96].copy_from_slice(&(EXE + 0x2100).to_le_bytes());
        lc[112..120].copy_from_slice(&(EXE + 0x2108).to_le_bytes());
        let file = with_dirs(
            pe_file(
                64,
                EXE,
                &[
                    SampleSection::code(&[0x90; 0x80]),
                    SampleSection::rdata(&{
                        let mut r = lc.clone();
                        r.resize(0x200, 0);
                        r
                    }),
                ],
            ),
            &[(10, 0x2000, 0x140)],
        );
        let mut mem = map_image(&file);
        mem[0x2100..0x2110].fill(0x5a);
        let m = one_module(&l, &file, &mem, EXE);
        let r = run(&m, &opts(&l)).unwrap();
        let e = &r.processes[0].modules[0];
        assert_eq!((e.result, r.state), ("equal", "ok"), "{:?}", e.runs);
        balanced(e);
        assert_eq!(e.bytes_no_expectation.get("loader_field"), Some(&16));
        assert!(
            e.without_expectation
                .iter()
                .any(|n| n.contains("SecurityCookie, GuardCFCheckFunctionPointer"))
        );
        // Dynamic relocations are noted, not applied.
        let mut dv = file.clone();
        dv[0x600 + 192..0x600 + 200].copy_from_slice(&(EXE + 0x2180).to_le_bytes());
        let m = one_module(&l, &dv, &map_image(&dv), EXE);
        let r = run(&m, &opts(&l)).unwrap();
        assert!(
            r.findings
                .iter()
                .any(|f| f.code == "hh_dynamic_relocations")
        );
        let rel = r.processes[0].modules[0].relocation.as_ref().unwrap();
        assert!(rel.dynamic_relocations);
    }

    #[test]
    fn expected_image_layout_rules() {
        let file = pe_file(
            64,
            EXE,
            &[SampleSection::code(&[1; 16]), SampleSection::code(&[2; 16])],
        );
        let mut img = pe::parse(&file).unwrap();
        let e = expected(&img, &file).unwrap();
        // Headers, then per section raw bytes and a zero tail? vsize equals
        // the data length here, so no tail.
        assert_eq!(e.spans.len(), 3);
        assert_eq!((e.spans[1].start, e.spans[1].end), (0x1000, 0x1010));
        // VirtualSize larger than raw: zero tail up to VirtualSize.
        img.sections[0].vsize = 0x300;
        img.sections[0].raw_size = 0x10;
        let e = expected(&img, &file).unwrap();
        assert_eq!(e.spans[2].src, Src::Zero);
        assert_eq!((e.spans[2].start, e.spans[2].end), (0x1010, 0x1300));
        // Unaligned raw data: no expectation, with a note.
        img.sections[1].raw_ptr += 1;
        let e = expected(&img, &file).unwrap();
        assert!(e.notes.iter().any(|n| n.contains("FileAlignment")));
        assert!(e.spans.iter().all(|s| s.section != Some(1)));
        // Raw data beyond the file.
        img.sections[1].raw_ptr = 0x10_0000;
        let e = expected(&img, &file).unwrap();
        assert!(e.notes.iter().any(|n| n.contains("outside the file")));
        // Overlapping sections make the reference unusable.
        img.sections[1].raw_ptr = 0x600;
        img.sections[1].va = 0x1100;
        assert_eq!(expected(&img, &file), Err("reference_layout"));
        // The IAT is carved out.
        img.sections[1].va = 0x2000;
        img.dirs[DIR_IAT] = (0x1004, 8);
        let e = expected(&img, &file).unwrap();
        assert!(e.notes.iter().any(|n| n.starts_with("IAT")));
        let s = e.spans.iter().find(|s| s.start == 0x100c).unwrap();
        assert_eq!(s.src, Src::File(0x400 + 0xc));
        let (with, by) = account(&e, 0x3000);
        assert_eq!(by.get("loader_written"), Some(&8));
        assert_eq!(with + by.values().sum::<u64>(), 0x3000);
    }

    #[test]
    fn carve_keeps_offsets() {
        let s = vec![Span {
            start: 10,
            end: 20,
            src: Src::File(100),
            section: Some(0),
        }];
        let c = carve(s, 12, 15);
        assert_eq!(c.len(), 2);
        assert_eq!((c[0].start, c[0].end, c[0].src), (10, 12, Src::File(100)));
        assert_eq!((c[1].start, c[1].end, c[1].src), (15, 20, Src::File(105)));
    }

    #[test]
    fn page_list_is_bounded_but_counts_complete() {
        let l = lab("cap");
        let mut mem = map_image(&l.exe);
        for i in 0..200 {
            mem[0x1000 + i] ^= 0x55;
        }
        let m = model(&l, &mem, &map_image(&l.dll), None);
        let model = Model::open(&m).unwrap();
        let mut x = ModuleCompare {
            base: EXE,
            size: 0x2000,
            ..Default::default()
        };
        let img = pe::parse(&l.exe).unwrap();
        let e = expected(&img, &l.exe).unwrap();
        let mut room = Budget {
            pages: 0,
            runs: 0,
            pages_cut: false,
            runs_cut: false,
        };
        let none = BTreeMap::new();
        compare_module(
            &model,
            &model.processes[0],
            &mut x,
            &e,
            &l.exe,
            &none,
            &mut room,
        );
        assert!(room.pages_cut && x.pages.is_empty());
        assert!(room.runs_cut && x.runs.is_empty());
        assert_eq!((x.result, x.bytes_differ, x.diff_runs), ("differs", 200, 1));
    }
}
