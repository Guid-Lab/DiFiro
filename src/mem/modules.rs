//! MEM-05. Process modules from the memory model: the loader list each
//! process carries, the pages of each listed module and the PE header at
//! its base. A list the model marks truncated or unreadable, or a process
//! that could not be read, never gets a complete module list: the result
//! says partial or unavailable. A PE header found in present pages
//! outside every listed module is reported as an observation, not as a
//! diagnosis: images can be mapped for many ordinary reasons.
use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;

use super::pe::{self, Fault};
use super::{Coverage, Model, Page, Process};
use crate::Result;
use crate::evtx::Finding;

pub const SCHEMA: &str = "difiro.mem-modules/1";
/// Allocation granularity at which unlisted images are looked for.
const GRANULE: u64 = 0x10000;
/// Unlisted headers kept per process.
pub const MAX_UNLISTED: usize = 256;
const NOTE: &str = "The module list comes from the loader list recorded in the memory model. A truncated or unreadable list and a process without access do not get a full list. A page that is absent or unknown is not read as zeros. An image header outside the list is an observation to check, not a diagnosis.";

/// One module of a loader list.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ModuleInfo {
    pub base: u64,
    pub size: u64,
    pub path: String,
    pub pages: Coverage,
    /// "pe", "not_pe", "unsupported", "damaged" or "not_observed".
    pub header: &'static str,
    pub format: Option<&'static str>,
    pub size_of_image: Option<u32>,
    pub image_base: Option<u64>,
    /// None when the header was not read.
    pub size_matches: Option<bool>,
    /// "complete" (every page present), "partial" or "not_observed".
    pub state: &'static str,
}

/// A PE header in present pages outside every listed module.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Unlisted {
    pub va: u64,
    pub format: Option<&'static str>,
    pub size_of_image: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ProcessModules {
    pub pid: u32,
    pub name: String,
    pub bitness: u8,
    pub access: &'static str,
    pub loader_state: &'static str,
    /// "complete", "partial" or "unavailable".
    pub list: &'static str,
    pub modules: Vec<ModuleInfo>,
    pub unlisted: Vec<Unlisted>,
    /// More unlisted headers than `MAX_UNLISTED` were seen.
    pub unlisted_more: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ModulesReport {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub generator: String,
    pub synthetic: bool,
    pub data_file: String,
    pub data_sha256: String,
    /// "ok", "incomplete" or "anomalies".
    pub state: &'static str,
    pub counts: BTreeMap<&'static str, u64>,
    pub processes: Vec<ProcessModules>,
    pub findings: Vec<Finding>,
    pub note: &'static str,
}

pub fn code_text(code: &str) -> &'static str {
    match code {
        "mem_process_denied" => "process without access: no module list",
        "mem_loader_unreadable" => "module list unreadable",
        "mem_loader_truncated" => "module list truncated: partial list",
        "mem_module_size_mismatch" => "size from the list differs from the header SizeOfImage",
        "mem_module_overlap" => "modules on the list overlap",
        "mem_module_header" => "no readable PE header at the module address",
        "mem_unlisted_image_header" => "PE image header outside the module list",
        _ => super::code_text(code),
    }
}

fn note(f: &mut Vec<Finding>, anomaly: bool, code: &'static str, detail: String) {
    let text = format!("{detail}: {}", code_text(code));
    f.push(if anomaly {
        Finding::anomaly(code, text)
    } else {
        Finding::info(code, text)
    });
}

/// The header of a module from its first page.
fn header(m: &Model, p: &Process, base: u64) -> (&'static str, Option<pe::Image>) {
    match m.page(p, base) {
        Page::Present(b) => match pe::parse(b) {
            Ok(i) => ("pe", Some(i)),
            Err(Fault::NotPe) if pe::looks_like_pe(b) => ("damaged", None),
            Err(Fault::NotPe) => ("not_pe", None),
            Err(Fault::Unsupported) => ("unsupported", None),
            Err(Fault::Damaged) => ("damaged", None),
        },
        _ => ("not_observed", None),
    }
}

fn module_info(m: &Model, p: &Process, x: &super::Module) -> ModuleInfo {
    let pages = m.coverage(p, x.base, x.base + x.size);
    let (header, image) = header(m, p, x.base);
    let size_of_image = image.as_ref().map(|i| i.size_of_image);
    ModuleInfo {
        base: x.base,
        size: x.size,
        path: x.path.clone(),
        pages,
        header,
        format: image.as_ref().map(|i| i.format),
        size_of_image,
        image_base: image.as_ref().map(|i| i.image_base),
        size_matches: size_of_image.map(|s| u64::from(s) == x.size),
        state: if pages.present == pages.total() {
            "complete"
        } else if pages.present > 0 {
            "partial"
        } else {
            "not_observed"
        },
    }
}

/// Headers at granule-aligned present pages outside listed modules.
fn unlisted(m: &Model, p: &Process) -> (Vec<Unlisted>, bool) {
    let mut out = Vec::new();
    let listed = |va: u64| {
        p.modules
            .iter()
            .any(|x| va >= x.base && va < x.base + x.size)
    };
    for r in p.ranges.iter().filter(|r| r.data_offset.is_some()) {
        let mut va = r.va.div_ceil(GRANULE) * GRANULE;
        while va < r.end() {
            if !listed(va)
                && let Page::Present(b) = m.page(p, va)
                && pe::looks_like_pe(b)
            {
                if out.len() == MAX_UNLISTED {
                    return (out, true);
                }
                let i = pe::parse(b).ok();
                out.push(Unlisted {
                    va,
                    format: i.as_ref().map(|i| i.format),
                    size_of_image: i.as_ref().map(|i| i.size_of_image),
                });
            }
            va += GRANULE;
        }
    }
    (out, false)
}

/// MEM-05 over a validated model.
pub fn describe(m: &Model) -> ModulesReport {
    let mut findings = Vec::new();
    let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut anomalies = false;
    let mut processes = Vec::with_capacity(m.processes.len());
    for p in &m.processes {
        let who = format!("PID {} {}", p.pid, p.name);
        let list = if p.access == "denied" {
            note(&mut findings, false, "mem_process_denied", who.clone());
            "unavailable"
        } else {
            match p.loader_state {
                "complete" => "complete",
                "truncated" => {
                    note(&mut findings, false, "mem_loader_truncated", who.clone());
                    "partial"
                }
                _ => {
                    note(&mut findings, false, "mem_loader_unreadable", who.clone());
                    "unavailable"
                }
            }
        };
        *counts
            .entry(match list {
                "complete" => "lists_complete",
                "partial" => "lists_partial",
                _ => "lists_unavailable",
            })
            .or_default() += 1;
        let modules: Vec<ModuleInfo> = if p.access == "denied" {
            Vec::new()
        } else {
            p.modules.iter().map(|x| module_info(m, p, x)).collect()
        };
        let mut sorted: Vec<&ModuleInfo> = modules.iter().collect();
        sorted.sort_by_key(|x| x.base);
        for w in sorted.windows(2) {
            if w[0].base + w[0].size > w[1].base {
                anomalies = true;
                note(
                    &mut findings,
                    true,
                    "mem_module_overlap",
                    format!("{who}: {:#x} and {:#x}", w[0].base, w[1].base),
                );
            }
        }
        for x in &modules {
            *counts.entry("modules").or_default() += 1;
            *counts
                .entry(match x.state {
                    "complete" => "modules_complete",
                    "partial" => "modules_partial",
                    _ => "modules_not_observed",
                })
                .or_default() += 1;
            if x.size_matches == Some(false) {
                anomalies = true;
                *counts.entry("size_mismatch").or_default() += 1;
                note(
                    &mut findings,
                    true,
                    "mem_module_size_mismatch",
                    format!(
                        "{who}: {} at {:#x}, list {:#x}, header {:#x}",
                        x.path,
                        x.base,
                        x.size,
                        x.size_of_image.unwrap_or(0)
                    ),
                );
            }
            if matches!(x.header, "not_pe" | "damaged" | "unsupported") {
                anomalies = true;
                note(
                    &mut findings,
                    true,
                    "mem_module_header",
                    format!("{who}: {} at {:#x} ({})", x.path, x.base, x.header),
                );
            }
        }
        let (unlisted, unlisted_more) = if p.access == "denied" {
            (Vec::new(), false)
        } else {
            unlisted(m, p)
        };
        if !unlisted.is_empty() {
            *counts.entry("unlisted_headers").or_default() += unlisted.len() as u64;
            note(
                &mut findings,
                false,
                "mem_unlisted_image_header",
                format!(
                    "{who}: {} at {}{}",
                    unlisted.len(),
                    unlisted
                        .iter()
                        .take(8)
                        .map(|u| format!("{:#x}", u.va))
                        .collect::<Vec<_>>()
                        .join(", "),
                    if unlisted.len() > 8 || unlisted_more {
                        ", …"
                    } else {
                        ""
                    }
                ),
            );
        }
        processes.push(ProcessModules {
            pid: p.pid,
            name: p.name.clone(),
            bitness: p.bitness,
            access: p.access,
            loader_state: p.loader_state,
            list,
            modules,
            unlisted,
            unlisted_more,
        });
    }
    counts.insert("processes", processes.len() as u64);
    let incomplete = processes
        .iter()
        .any(|p| p.list != "complete" || p.modules.iter().any(|x| x.state != "complete"));
    ModulesReport {
        schema: SCHEMA,
        source: m.source.clone(),
        sha256: m.sha256.clone(),
        generator: m.generator.clone(),
        synthetic: m.synthetic,
        data_file: m.data_file.clone(),
        data_sha256: m.data_sha256.clone(),
        state: if anomalies {
            "anomalies"
        } else if incomplete {
            "incomplete"
        } else {
            "ok"
        },
        counts,
        processes,
        findings,
        note: NOTE,
    }
}

/// MEM-05 over one model manifest.
pub fn modules(manifest: &Path) -> Result<ModulesReport> {
    Ok(describe(&Model::open(manifest)?))
}

#[cfg(test)]
mod tests {
    use super::super::sample::*;
    use super::*;

    const BASE: u64 = 0x7ff6_1000_0000;
    const DLL: u64 = 0x7ffa_2000_0000;

    /// A process with an EXE and a DLL mapped whole.
    fn mapped(b: &mut Builder, pid: u32, loader: &str, listed: &[(u64, u64, &str)]) {
        let exe = map_image(&pe_file(64, BASE, &[SampleSection::code(&[0xc3; 32])]));
        let dll = map_image(&pe_file(
            64,
            DLL,
            &[SampleSection::code(&[0x90; 64]), SampleSection::data(b"x")],
        ));
        let (oe, od) = (b.put(&exe), b.put(&dll));
        b.processes.push(process(
            pid,
            "lab.exe",
            "read",
            vec![present(BASE, 2, oe), present(DLL, 3, od)],
            loader,
            listed,
        ));
    }

    fn run(b: &Builder, tag: &str) -> ModulesReport {
        let d = dir(&format!("mem05-{tag}"));
        modules(&b.write(&d, "m")).unwrap()
    }

    #[test]
    fn complete_list_of_whole_modules_is_ok() {
        let mut b = Builder::default();
        mapped(
            &mut b,
            100,
            "complete",
            &[
                (BASE, 0x2000, "C:\\Lab\\lab.exe"),
                (DLL, 0x3000, "C:\\Lab\\a.dll"),
            ],
        );
        let r = run(&b, "ok");
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        let p = &r.processes[0];
        assert_eq!(p.list, "complete");
        assert_eq!(p.modules.len(), 2);
        assert!(
            p.modules
                .iter()
                .all(|m| m.state == "complete" && m.header == "pe")
        );
        assert_eq!(p.modules[1].size_matches, Some(true));
        assert_eq!(p.modules[1].image_base, Some(DLL));
        assert!(p.unlisted.is_empty());
    }

    #[test]
    fn truncated_list_is_never_complete() {
        let mut b = Builder::default();
        mapped(
            &mut b,
            100,
            "truncated",
            &[(BASE, 0x2000, "C:\\Lab\\lab.exe")],
        );
        let r = run(&b, "trunc");
        let p = &r.processes[0];
        assert_eq!(p.list, "partial");
        assert_eq!(r.state, "incomplete");
        assert_eq!(r.counts["lists_partial"], 1);
        // The DLL left off the cut list is an observation, not a diagnosis.
        assert_eq!(p.unlisted.len(), 1);
        assert_eq!(p.unlisted[0].va, DLL);
        let f = r
            .findings
            .iter()
            .find(|f| f.code == "mem_unlisted_image_header");
        assert_eq!(f.unwrap().kind, "info");
    }

    #[test]
    fn denied_unreadable_and_missing_pages() {
        let mut b = Builder::default();
        mapped(
            &mut b,
            100,
            "complete",
            &[(BASE, 0x2000, "C:\\Lab\\lab.exe")],
        );
        // Second listed module: header page absent, the rest unknown.
        b.processes[0]["loader"]["modules"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"base": 0x5000_0000u64, "size": 0x3000, "path": "C:\\Lab\\b.dll"}));
        b.processes[0]["ranges"]
            .as_array_mut()
            .unwrap()
            .push(absent(0x5000_0000, 1, "not_resident"));
        b.processes.push(process(
            200,
            "locked.exe",
            "denied",
            vec![],
            "unreadable",
            &[],
        ));
        b.processes
            .push(process(300, "odd.exe", "read", vec![], "unreadable", &[]));
        let r = run(&b, "denied");
        assert_eq!(r.state, "incomplete");
        let p = &r.processes[0];
        let m = p
            .modules
            .iter()
            .find(|m| m.path.ends_with("b.dll"))
            .unwrap();
        assert_eq!(m.header, "not_observed");
        assert_eq!(m.state, "not_observed");
        assert_eq!(
            (m.pages.present, m.pages.absent, m.pages.unknown),
            (0, 1, 2)
        );
        assert_eq!(m.size_matches, None);
        assert_eq!(r.processes[1].list, "unavailable");
        assert!(r.processes[1].modules.is_empty());
        assert_eq!(r.processes[2].list, "unavailable");
        assert_eq!(r.counts["lists_unavailable"], 2);
    }

    #[test]
    fn size_mismatch_and_overlap_are_anomalies() {
        let mut b = Builder::default();
        mapped(
            &mut b,
            100,
            "complete",
            &[
                (BASE, 0x2000, "C:\\Lab\\lab.exe"),
                (DLL, 0x2000, "C:\\Lab\\a.dll"),
                (DLL + 0x1000, 0x1000, "C:\\Lab\\c.dll"),
            ],
        );
        let r = run(&b, "anom");
        assert_eq!(r.state, "anomalies");
        assert!(
            r.findings
                .iter()
                .any(|f| f.code == "mem_module_size_mismatch")
        );
        assert!(r.findings.iter().any(|f| f.code == "mem_module_overlap"));
        // c.dll starts inside a.dll: its first page holds no PE header.
        assert!(r.findings.iter().any(|f| f.code == "mem_module_header"));
    }
}
