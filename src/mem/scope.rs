//! HH-01. Scope of the image comparison per process and per module,
//! over the offline memory model. Modelled on the coverage accounting of
//! Hollows Hunter (BSD-2-Clause, rev cd694375, hh_scanner.cpp: scanned,
//! could not access, ignored), without its engine: DiFiro reads a saved
//! model only, never a live process.
//!
//! Each process gets one of three results: in scope (at least one module
//! can be compared with a reference image), not assessable (with the
//! reason) or excluded by the PID filter. Each module of an assessable
//! process is in scope or not assessable with its own reason. The scope
//! is not a comparison result: a process or module outside the scope is
//! not declared unchanged or harmless.
//!
//! Reference images come from a folder that mirrors the module paths
//! without the drive (`C:\Windows\System32\a.dll` is
//! `FOLDER\Windows\System32\a.dll`). Each reference read is recorded with
//! its SHA-256 and size.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::pe;
use super::{MAX_IMAGE, Model, Page, Process};
use crate::Result;
use crate::evtx::Finding;

pub const SCHEMA: &str = "difiro.hh-scan/1";
const NOTE: &str = "Assessment scope: which processes and modules can be compared with a reference image. This is not a comparison result. A process or module outside the scope is not considered unchanged or harmless; no assessment does not mean no changes.";

/// One reference image read from the images folder.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Reference {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub format: &'static str,
    pub size_of_image: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ModuleScope {
    pub base: u64,
    pub size: u64,
    pub path: String,
    /// "in_scope" or "not_assessable".
    pub scope: &'static str,
    pub reason: Option<&'static str>,
    /// Index into `references`.
    pub reference: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ProcessScope {
    pub pid: u32,
    pub name: String,
    pub access: &'static str,
    pub loader_state: &'static str,
    /// "in_scope", "not_assessable" or "excluded".
    pub scope: &'static str,
    pub reason: Option<&'static str>,
    /// In scope with a complete loader list and every module in scope.
    pub complete: bool,
    pub modules_in_scope: u64,
    pub modules: Vec<ModuleScope>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ScanReport {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub data_sha256: String,
    pub synthetic: bool,
    pub images: Option<String>,
    pub pid_filter: Vec<u32>,
    /// "ok" (every process not excluded is completely in scope) or
    /// "incomplete".
    pub state: &'static str,
    pub summary: BTreeMap<&'static str, u64>,
    pub processes: Vec<ProcessScope>,
    pub references: Vec<Reference>,
    pub findings: Vec<Finding>,
    pub note: &'static str,
}

/// Scan options.
#[derive(Default)]
pub struct Options<'a> {
    pub images: Option<&'a Path>,
    pub pids: Vec<u32>,
}

pub fn reason_text(code: &str) -> &'static str {
    match code {
        "filtered" => "outside the PID filter",
        "access_denied" => "no access to the process",
        "loader_unavailable" => "module list unreadable",
        "no_pages" => "no present pages",
        "no_module_in_scope" => "no module has a reference to compare with",
        "module_not_observed" => "no module page is present",
        "header_not_observed" => "module header page is not present",
        "header_not_pe" => "no PE header at the module address",
        "no_reference_folder" => "no reference image folder given",
        "reference_path_invalid" => "module path cannot be mapped into the folder",
        "no_reference_image" => "no reference image",
        "reference_unreadable" => "reference image unreadable",
        "reference_over_limit" => "reference image larger than 2 GiB",
        "reference_not_pe" => "reference image is not a supported PE",
        "reference_size_differs" => "reference SizeOfImage differs from the module size",
        "reference_changed" => "reference image changed since the scope was established",
        "reference_layout" => "reference sections overlap each other or the headers",
        "hh_pid_not_in_model" => "PID from the filter is not in the model",
        "hh_nothing_in_scope" => "no process is in scope",
        "hh_loader_truncated" => "module list truncated: partial process scope",
        _ => "undescribed code",
    }
}

/// Path components of a module under the images folder, without the
/// drive, `\\?\`, `\Device\HarddiskVolumeN` or `\SystemRoot` prefix.
pub fn relative(path: &str) -> Option<Vec<String>> {
    let s = path.replace('/', "\\");
    let s = s
        .strip_prefix("\\\\?\\")
        .or_else(|| s.strip_prefix("\\??\\"))
        .unwrap_or(&s);
    let b = s.as_bytes();
    let rest: String = if b.len() > 3 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\" {
        s[3..].to_string()
    } else if s
        .to_ascii_lowercase()
        .starts_with("\\device\\harddiskvolume")
    {
        s.splitn(4, '\\').nth(3)?.to_string()
    } else if s.to_ascii_lowercase().starts_with("\\systemroot\\") {
        format!("Windows\\{}", &s["\\systemroot\\".len()..])
    } else {
        return None;
    };
    let parts: Vec<String> = rest.split('\\').map(str::to_string).collect();
    let bad = |p: &String| {
        p.is_empty()
            || p == "."
            || p == ".."
            || p.contains(':')
            || p.chars().any(|c| c.is_control() || c == '*' || c == '?')
    };
    (!parts.iter().any(bad)).then_some(parts)
}

/// Reads one reference image with its bytes; the reason when it cannot
/// be used.
pub(super) fn read_reference(
    p: &Path,
) -> std::result::Result<(Reference, pe::Image, Vec<u8>), &'static str> {
    let meta = match std::fs::metadata(p) {
        Ok(m) if m.is_file() => m,
        Ok(_) => return Err("no_reference_image"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err("no_reference_image"),
        Err(_) => return Err("reference_unreadable"),
    };
    if meta.len() > MAX_IMAGE {
        return Err("reference_over_limit");
    }
    // A reference that changes while being read is as useless as none.
    let bytes = crate::steady::read(p, MAX_IMAGE, "MEM").map_err(|_| "reference_unreadable")?;
    if bytes.len() as u64 > MAX_IMAGE {
        return Err("reference_over_limit");
    }
    let image = pe::parse(&bytes).map_err(|_| "reference_not_pe")?;
    Ok((
        Reference {
            path: p.to_string_lossy().into_owned(),
            sha256: crate::hash(&bytes),
            size: bytes.len() as u64,
            format: image.format,
            size_of_image: image.size_of_image,
        },
        image,
        bytes,
    ))
}

type Cached = std::result::Result<usize, &'static str>;

struct Refs<'a> {
    folder: Option<&'a Path>,
    list: Vec<Reference>,
    cache: BTreeMap<PathBuf, Cached>,
}
impl Refs<'_> {
    fn find(&mut self, module_path: &str) -> Cached {
        let folder = self.folder.ok_or("no_reference_folder")?;
        let rel = relative(module_path).ok_or("reference_path_invalid")?;
        let p = rel.iter().fold(folder.to_path_buf(), |p, c| p.join(c));
        if let Some(c) = self.cache.get(&p) {
            return *c;
        }
        let r = read_reference(&p).map(|(r, _, _)| {
            self.list.push(r);
            self.list.len() - 1
        });
        self.cache.insert(p, r);
        r
    }
}

fn module_scope(m: &Model, p: &Process, x: &super::Module, refs: &mut Refs) -> ModuleScope {
    let c = m.coverage(p, x.base, x.base + x.size);
    let reason = if c.present == 0 {
        Err("module_not_observed")
    } else {
        match m.page(p, x.base) {
            Page::Present(b) if pe::parse(b).is_ok() => Ok(()),
            Page::Present(_) => Err("header_not_pe"),
            _ => Err("header_not_observed"),
        }
    }
    .and_then(|()| refs.find(&x.path))
    .and_then(|i| {
        if u64::from(refs.list[i].size_of_image) == x.size {
            Ok(i)
        } else {
            Err("reference_size_differs")
        }
    });
    ModuleScope {
        base: x.base,
        size: x.size,
        path: x.path.clone(),
        scope: if reason.is_ok() {
            "in_scope"
        } else {
            "not_assessable"
        },
        reason: reason.err(),
        reference: reason.ok(),
    }
}

/// HH-01 over a validated model.
pub fn scope(m: &Model, o: &Options) -> ScanReport {
    let mut refs = Refs {
        folder: o.images,
        list: Vec::new(),
        cache: BTreeMap::new(),
    };
    let mut findings = Vec::new();
    for pid in &o.pids {
        if !m.processes.iter().any(|p| p.pid == *pid) {
            findings.push(Finding::anomaly(
                "hh_pid_not_in_model",
                format!("PID {pid}: {}", reason_text("hh_pid_not_in_model")),
            ));
        }
    }
    let mut processes = Vec::with_capacity(m.processes.len());
    for p in &m.processes {
        let base = |scope, reason| ProcessScope {
            pid: p.pid,
            name: p.name.clone(),
            access: p.access,
            loader_state: p.loader_state,
            scope,
            reason,
            complete: false,
            modules_in_scope: 0,
            modules: Vec::new(),
        };
        if !o.pids.is_empty() && !o.pids.contains(&p.pid) {
            processes.push(base("excluded", Some("filtered")));
            continue;
        }
        if p.access == "denied" {
            processes.push(base("not_assessable", Some("access_denied")));
            continue;
        }
        if p.loader_state == "unreadable" {
            processes.push(base("not_assessable", Some("loader_unavailable")));
            continue;
        }
        if !p.ranges.iter().any(|r| r.data_offset.is_some()) {
            processes.push(base("not_assessable", Some("no_pages")));
            continue;
        }
        let modules: Vec<ModuleScope> = p
            .modules
            .iter()
            .map(|x| module_scope(m, p, x, &mut refs))
            .collect();
        let n = modules.iter().filter(|x| x.scope == "in_scope").count() as u64;
        if p.loader_state == "truncated" {
            findings.push(Finding::info(
                "hh_loader_truncated",
                format!(
                    "PID {} {}: {}",
                    p.pid,
                    p.name,
                    reason_text("hh_loader_truncated")
                ),
            ));
        }
        let mut r = base(
            if n > 0 { "in_scope" } else { "not_assessable" },
            (n == 0).then_some("no_module_in_scope"),
        );
        r.complete = n > 0 && p.loader_state == "complete" && n == modules.len() as u64;
        r.modules_in_scope = n;
        r.modules = modules;
        processes.push(r);
    }
    let mut summary: BTreeMap<&'static str, u64> = BTreeMap::new();
    summary.insert("total", processes.len() as u64);
    for k in ["in_scope", "not_assessable", "excluded"] {
        summary.insert(k, processes.iter().filter(|p| p.scope == k).count() as u64);
    }
    summary.insert(
        "modules_in_scope",
        processes.iter().map(|p| p.modules_in_scope).sum(),
    );
    summary.insert(
        "modules_not_assessable",
        processes
            .iter()
            .flat_map(|p| &p.modules)
            .filter(|x| x.scope != "in_scope")
            .count() as u64,
    );
    if summary["in_scope"] == 0 {
        findings.push(Finding::anomaly(
            "hh_nothing_in_scope",
            reason_text("hh_nothing_in_scope").to_string(),
        ));
    }
    let all = processes
        .iter()
        .filter(|p| p.scope != "excluded")
        .all(|p| p.complete);
    ScanReport {
        schema: SCHEMA,
        source: m.source.clone(),
        sha256: m.sha256.clone(),
        data_sha256: m.data_sha256.clone(),
        synthetic: m.synthetic,
        images: o.images.map(|p| p.to_string_lossy().into_owned()),
        pid_filter: o.pids.clone(),
        state: if all && summary["in_scope"] > 0 && !findings.iter().any(|f| f.kind == "anomaly") {
            "ok"
        } else {
            "incomplete"
        },
        summary,
        processes,
        references: refs.list,
        findings,
        note: NOTE,
    }
}

/// HH-01 over one model manifest.
pub fn scan(manifest: &Path, o: &Options) -> Result<ScanReport> {
    Ok(scope(&Model::open(manifest)?, o))
}

#[cfg(test)]
mod tests {
    use super::super::sample::*;
    use super::*;

    const EXE: u64 = 0x7ff6_1000_0000;
    const DLL: u64 = 0x7ffa_2000_0000;

    struct Lab {
        _d: Dir,
        model: PathBuf,
        images: PathBuf,
    }

    /// Two readable processes with the same EXE and DLL, one denied; the
    /// reference folder holds both files.
    fn lab(tag: &str) -> Lab {
        let d = dir(&format!("hh01-{tag}"));
        let exe = pe_file(64, EXE, &[SampleSection::code(&[0xc3; 32])]);
        let dll = pe_file(
            64,
            DLL,
            &[SampleSection::code(&[0x90; 64]), SampleSection::data(b"x")],
        );
        let images = d.0.join("obrazy");
        std::fs::create_dir_all(images.join("Lab")).unwrap();
        std::fs::write(images.join("Lab").join("lab.exe"), &exe).unwrap();
        std::fs::write(images.join("Lab").join("a.dll"), &dll).unwrap();
        let mut b = Builder::default();
        let (oe, od) = (b.put(&map_image(&exe)), b.put(&map_image(&dll)));
        let mods = [
            (EXE, 0x2000, "C:\\Lab\\lab.exe"),
            (DLL, 0x3000, "\\Device\\HarddiskVolume3\\Lab\\a.dll"),
        ];
        for pid in [100, 101] {
            b.processes.push(process(
                pid,
                "lab.exe",
                "read",
                vec![present(EXE, 2, oe), present(DLL, 3, od)],
                "complete",
                &mods,
            ));
        }
        // Pages of both processes share one copy of the data.
        b.put(&vec![0u8; 5 * 4096]);
        b.processes.push(process(
            200,
            "locked.exe",
            "denied",
            vec![],
            "unreadable",
            &[],
        ));
        let model = b.write(&d, "m");
        Lab {
            _d: d,
            model,
            images,
        }
    }

    #[test]
    fn two_readable_and_one_denied_have_three_results() {
        let l = lab("three");
        let r = scan(
            &l.model,
            &Options {
                images: Some(&l.images),
                pids: vec![],
            },
        )
        .unwrap();
        assert_eq!(r.processes.len(), 3);
        let s: Vec<(u32, &str, Option<&str>)> = r
            .processes
            .iter()
            .map(|p| (p.pid, p.scope, p.reason))
            .collect();
        assert_eq!(
            s,
            vec![
                (100, "in_scope", None),
                (101, "in_scope", None),
                (200, "not_assessable", Some("access_denied")),
            ]
        );
        assert!(r.processes[0].complete && r.processes[1].complete);
        assert_eq!(r.summary["in_scope"], 2);
        assert_eq!(r.summary["not_assessable"], 1);
        assert_eq!(r.summary["modules_in_scope"], 4);
        // Each reference read once, recorded with its hash.
        assert_eq!(r.references.len(), 2);
        let dll = std::fs::read(l.images.join("Lab").join("a.dll")).unwrap();
        assert!(r.references.iter().any(|x| x.sha256 == crate::hash(&dll)));
        assert_eq!(r.state, "incomplete");
        // Filter: only the denied process is left out by PID.
        let r = scan(
            &l.model,
            &Options {
                images: Some(&l.images),
                pids: vec![100, 101],
            },
        )
        .unwrap();
        assert_eq!(r.processes[2].scope, "excluded");
        assert_eq!(r.state, "ok", "{:?}", r.findings);
    }

    #[test]
    fn module_reasons_are_kept_apart() {
        let l = lab("reasons");
        // No reference folder: nothing to compare, every module says why.
        let r = scan(&l.model, &Options::default()).unwrap();
        assert_eq!(r.processes[0].scope, "not_assessable");
        assert_eq!(r.processes[0].reason, Some("no_module_in_scope"));
        assert!(
            r.processes[0]
                .modules
                .iter()
                .all(|m| m.reason == Some("no_reference_folder"))
        );
        assert!(r.findings.iter().any(|f| f.code == "hh_nothing_in_scope"));
        // Reference missing for one module, other one changed size.
        std::fs::remove_file(l.images.join("Lab").join("lab.exe")).unwrap();
        let big = pe_file(
            64,
            DLL,
            &[
                SampleSection::code(&[0x90; 64]),
                SampleSection::data(b"x"),
                SampleSection::data(b"y"),
            ],
        );
        std::fs::write(l.images.join("Lab").join("a.dll"), big).unwrap();
        let o = Options {
            images: Some(&l.images),
            pids: vec![100, 999],
        };
        let r = scan(&l.model, &o).unwrap();
        let m = &r.processes[0].modules;
        assert_eq!(m[0].reason, Some("no_reference_image"));
        assert_eq!(m[1].reason, Some("reference_size_differs"));
        assert!(r.findings.iter().any(|f| f.code == "hh_pid_not_in_model"));
        assert_eq!(r.state, "incomplete");
    }

    #[test]
    fn unobserved_modules_are_not_assessable() {
        let l = lab("pages");
        let t = std::fs::read_to_string(&l.model).unwrap();
        let mut v: serde_json::Value = serde_json::from_str(&t).unwrap();
        // PID 100: EXE header page absent; PID 101: DLL not captured at all.
        v["processes"][0]["ranges"][0] = absent(EXE, 1, "not_resident");
        v["processes"][0]["ranges"]
            .as_array_mut()
            .unwrap()
            .push(present(EXE + 0x1000, 1, 0x1000));
        v["processes"][1]["ranges"][1] = absent(DLL, 3, "not_captured");
        std::fs::write(&l.model, serde_json::to_vec(&v).unwrap()).unwrap();
        let o = Options {
            images: Some(&l.images),
            pids: vec![],
        };
        let r = scan(&l.model, &o).unwrap();
        assert_eq!(
            r.processes[0].modules[0].reason,
            Some("header_not_observed")
        );
        assert_eq!(
            r.processes[1].modules[1].reason,
            Some("module_not_observed")
        );
        assert!(!r.processes[0].complete);
        assert_eq!(r.processes[0].scope, "in_scope");
    }

    #[test]
    fn maps_module_paths_without_escaping_the_folder() {
        let ok = |p: &str| relative(p).map(|v| v.join("/"));
        assert_eq!(ok("C:\\Windows\\a.dll").as_deref(), Some("Windows/a.dll"));
        assert_eq!(ok("\\\\?\\D:\\x\\b.dll").as_deref(), Some("x/b.dll"));
        assert_eq!(
            ok("\\Device\\HarddiskVolume2\\Windows\\c.dll").as_deref(),
            Some("Windows/c.dll")
        );
        assert_eq!(
            ok("\\SystemRoot\\System32\\ntdll.dll").as_deref(),
            Some("Windows/System32/ntdll.dll")
        );
        for bad in [
            "C:\\..\\x.dll",
            "C:\\a\\\\b.dll",
            "relative\\a.dll",
            "C:\\a\\b:stream.dll",
            "\\\\server\\share\\a.dll",
        ] {
            assert_eq!(relative(bad), None, "{bad}");
        }
    }
}
