//! HH-05. Observations of the image comparison (HH-02 to HH-04) sorted
//! into three groups, without any automatic diagnosis:
//! - zgodny (`consistent`): every page with an expectation is present and
//!   equal to the reference file;
//! - odchylenie (`deviation`): at least one byte with an expectation
//!   differs from the reference file;
//! - nieoceniony (`not_assessed`): no basis for a full assessment (pages
//!   not observed, no reference, process out of scope or unreadable).
//!
//! A group says how the memory image relates to the reference file, not
//! why. A deviation is a difference from the file, not a detection, and a
//! module or process that could not be assessed is not thereby harmless.
//! Every module lands in exactly one group; a process without any module
//! to assess (excluded, unreadable) is listed as not assessed on its own.
//!
//! The HTML page is built only from the comparison: no clock, no host
//! name, no absolute path of the analyst's machine, so the same model,
//! the same reference images and the same DiFiro version give the same
//! bytes. It is written as a new file and never overwrites one.
use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;

use super::compare::{self, CompareReport, ModuleCompare, code_text};
use super::scope::Options;
use crate::evtx::hitreport::{file_name, opt, row, table};
use crate::report::escape;
use crate::{Error, Result, VERSION, hash, storage};

pub const REPORT_SCHEMA: &str = "difiro.hh-report/1";
/// Group keys in report order.
pub const GROUPS: [&str; 3] = ["consistent", "deviation", "not_assessed"];

/// Polish label and meaning of a group.
pub fn group_text(key: &str) -> (&'static str, &'static str) {
    match key {
        "consistent" => (
            "consistent",
            "All pages with a reference are present and equal to the reference file. The comparison covers only bytes with a reference; bytes without one (e.g. writable sections, IAT) are not assessed.",
        ),
        "deviation" => (
            "deviation",
            "At least one byte with a reference differs from the reference file. This is a difference from the file, not a diagnosis or detection of an attack.",
        ),
        _ => (
            "not assessed",
            "No basis for a full assessment: pages not observed, no reference, or a process outside the scope or unreadable. Lack of visibility does not justify concluding that it is harmless.",
        ),
    }
}

/// The group of a module result.
pub fn group_of(result: &str) -> &'static str {
    match result {
        "equal" => "consistent",
        "differs" => "deviation",
        _ => "not_assessed",
    }
}

/// One module, or one process without any module to assess.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Observation {
    pub group: &'static str,
    pub pid: u32,
    pub process: String,
    /// None for a process listed on its own.
    pub module: Option<String>,
    pub base: Option<u64>,
    /// Module result, or the process scope for a process entry.
    pub result: &'static str,
    pub reason: Option<&'static str>,
    pub detail: String,
    /// Relocation state of a module loaded away from ImageBase.
    pub relocation: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Groups {
    /// Modules per group and `processes_not_assessed`.
    pub counts: BTreeMap<&'static str, u64>,
    pub modules: u64,
    /// The module groups add up to the modules of the comparison.
    pub sum_matches: bool,
    pub observations: Vec<Observation>,
}

fn detail(x: &ModuleCompare) -> String {
    match x.result {
        "equal" => format!(
            "{} pages match; {} B compared",
            x.pages_equal, x.bytes_compared
        ),
        "differs" => format!(
            "{} B differ in {} runs on {} pages; first at RVA {:#x}{}{}",
            x.bytes_differ,
            x.diff_runs,
            x.pages_differ,
            x.first_difference.unwrap_or(0),
            x.first_difference_section
                .as_deref()
                .map_or(String::new(), |n| format!(" ({n})")),
            x.first_difference_file_offset
                .map_or(String::new(), |o| format!(", in file {o:#x}"))
        ),
        "partial" => format!(
            "{} pages match, {} not observed; no differences on present pages",
            x.pages_equal, x.pages_not_observed
        ),
        r => format!(
            "{}{}",
            code_text(r),
            x.reason
                .map_or(String::new(), |c| format!(": {}", code_text(c)))
        ),
    }
}

/// Sorts every observation of `r` into one group.
pub fn groups(r: &CompareReport) -> Groups {
    let mut obs = Vec::new();
    for p in &r.processes {
        if p.modules.is_empty() {
            obs.push(Observation {
                group: "not_assessed",
                pid: p.pid,
                process: p.name.clone(),
                module: None,
                base: None,
                result: p.scope,
                reason: p.reason,
                detail: format!(
                    "process {}{}",
                    match p.scope {
                        "excluded" => "excluded",
                        "in_scope" => "no modules",
                        _ => "nieocenialny",
                    },
                    p.reason
                        .map_or(String::new(), |c| format!(": {}", code_text(c)))
                ),
                relocation: None,
            });
        }
        for x in &p.modules {
            obs.push(Observation {
                group: group_of(x.result),
                pid: p.pid,
                process: p.name.clone(),
                module: Some(x.path.clone()),
                base: Some(x.base),
                result: x.result,
                reason: x.reason,
                detail: detail(x),
                relocation: x
                    .relocation
                    .as_ref()
                    .map(|l| l.state)
                    .filter(|s| *s != "not_needed"),
            });
        }
    }
    let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    for g in GROUPS {
        counts.insert(
            g,
            obs.iter()
                .filter(|o| o.group == g && o.module.is_some())
                .count() as u64,
        );
    }
    counts.insert(
        "processes_not_assessed",
        obs.iter().filter(|o| o.module.is_none()).count() as u64,
    );
    let modules = r.summary.get("modules").copied().unwrap_or(0);
    let sum: u64 = GROUPS.iter().map(|g| counts[g]).sum();
    let listed: u64 = r.processes.iter().map(|p| p.modules.len() as u64).sum();
    Groups {
        counts,
        modules,
        sum_matches: sum == modules && sum == listed,
        observations: obs,
    }
}

#[derive(Debug, Serialize)]
pub struct HhReport {
    pub schema: &'static str,
    pub report: String,
    pub report_sha256: String,
    pub report_size: usize,
    pub state: &'static str,
    pub groups: Groups,
    /// The comparison the page was made from.
    pub compare: CompareReport,
}

/// Compares the model at `manifest` (HH-02) and writes the grouped page
/// to `out`, a new `.html` file.
pub fn write(manifest: &Path, o: &Options, out: &Path) -> Result<HhReport> {
    if !out
        .extension()
        .is_some_and(|x| x.eq_ignore_ascii_case("html"))
    {
        return Err(Error::Invalid(
            "HH [report_not_html]: report must be a new .html file".into(),
        ));
    }
    if out.exists() {
        return Err(Error::Invalid(
            "HH [report_exists]: report file already exists and will not be overwritten".into(),
        ));
    }
    if o.images.is_none() {
        return Err(Error::Invalid(
            "HH [no_reference_folder]: report requires a reference image folder".into(),
        ));
    }
    let c = compare::run(manifest, o)?;
    let g = groups(&c);
    let html = page(&c, &g);
    storage::write_new(out, html.as_bytes())?;
    Ok(HhReport {
        schema: REPORT_SCHEMA,
        report: out.display().to_string(),
        report_sha256: hash(html.as_bytes()),
        report_size: html.len(),
        state: c.state,
        groups: g,
        compare: c,
    })
}

/// `s` without the images folder of the analyst's machine.
fn hide(s: &str, images: Option<&str>) -> String {
    match images.filter(|i| !i.is_empty()) {
        Some(i) => s.replace(i, "[images]"),
        None => s.to_string(),
    }
}

fn state_text(state: &str) -> &'static str {
    match state {
        "ok" => "all modules in the consistent group, full scope",
        "deviations" => "at least one module in the deviation group",
        _ => "incomplete assessment, see the not assessed group and notes",
    }
}

/// The whole page; the same comparison always gives the same text.
pub fn page(r: &CompareReport, g: &Groups) -> String {
    let images = r.images.as_deref();
    let label = |k: &str| group_text(k).0;
    let mut body = format!(
        "<h1>Comparison of modules in memory with reference files</h1><p class=warning>Groups describe how a module image in memory relates to the reference file, not why. A deviation is a difference from the file, not a diagnosis or detection of an attack. Not assessed means there is no basis for assessment; lack of visibility does not justify concluding that it is harmless. The origin of the memory model requires separate confirmation.</p><dl><dt>Model</dt><dd>{}</dd><dt>Manifest SHA-256</dt><dd>{}</dd><dt>Data SHA-256</dt><dd>{}</dd><dt>Synthetic model</dt><dd>{}</dd><dt>Reference image folder</dt><dd>{}</dd><dt>PID filter</dt><dd>{}</dd><dt>State</dt><dd>{}</dd></dl>",
        escape(&file_name(&r.source)),
        r.sha256,
        r.data_sha256,
        if r.synthetic { "yes" } else { "no" },
        escape(
            &images
                .map(file_name)
                .unwrap_or_else(|| "not provided".into())
        ),
        if r.pid_filter.is_empty() {
            "none".to_string()
        } else {
            r.pid_filter
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        },
        state_text(r.state),
    );
    body.push_str("<h2>Groups</h2>");
    let mut rows: Vec<String> = GROUPS
        .iter()
        .map(|k| {
            row(&[
                label(k).into(),
                g.counts[k].to_string(),
                group_text(k).1.into(),
            ])
        })
        .collect();
    rows.push(row(&[
        "Module total".into(),
        GROUPS.iter().map(|k| g.counts[k]).sum::<u64>().to_string(),
        format!("modules in the comparison: {}", g.modules),
    ]));
    rows.push(row(&[
        "Processes without modules to assess".into(),
        g.counts["processes_not_assessed"].to_string(),
        "counted in the not assessed group separately from modules".into(),
    ]));
    body.push_str(&table(&["Group", "Count", "Meaning"], &rows));
    body.push_str(&format!(
        "<p{}>Group total matches the module count: <b>{}</b></p>",
        if g.sum_matches { "" } else { " role=alert" },
        if g.sum_matches { "yes" } else { "NO" }
    ));
    for k in GROUPS {
        let list: Vec<&Observation> = g.observations.iter().filter(|o| o.group == k).collect();
        body.push_str(&format!(
            "<h2 id={k}>Group: {} ({})</h2>",
            label(k),
            list.len()
        ));
        if list.is_empty() {
            body.push_str("<p>No observations in this group.</p>");
            continue;
        }
        let rows: Vec<String> = list
            .iter()
            .map(|o| {
                row(&[
                    o.pid.to_string(),
                    o.process.clone(),
                    o.module.clone().unwrap_or_else(|| "(whole process)".into()),
                    o.base.map_or("–".into(), |b| format!("{b:#x}")),
                    o.detail.clone(),
                    o.relocation.map_or("–".into(), |s| code_text(s).into()),
                ])
            })
            .collect();
        body.push_str(&table(
            &[
                "PID",
                "Process",
                "Module",
                "Base",
                "Observation",
                "Relocations",
            ],
            &rows,
        ));
    }
    let runs: Vec<String> = r
        .processes
        .iter()
        .flat_map(|p| {
            p.modules
                .iter()
                .filter(|x| x.result == "differs")
                .flat_map(move |x| {
                    x.runs.iter().map(move |d| {
                        row(&[
                            p.pid.to_string(),
                            x.path.clone(),
                            format!("{:#x}", d.rva),
                            opt(&d.section),
                            d.length.to_string(),
                            code_text(d.source).into(),
                            d.file_offset.map_or("–".into(), |o| format!("{o:#x}")),
                            d.expected.clone(),
                            d.observed.clone(),
                            if d.adjusted { "yes" } else { "no" }.into(),
                        ])
                    })
                })
        })
        .collect();
    if !runs.is_empty() {
        body.push_str(&format!(
            "<h2>Difference runs in the deviation group ({})</h2>",
            runs.len()
        ));
        body.push_str(&table(
            &[
                "PID",
                "Module",
                "RVA",
                "Section",
                "Length B",
                "Reference source",
                "In file",
                "Expected",
                "Observed",
                "After relocation",
            ],
            &runs,
        ));
    }
    if !r.references.is_empty() {
        body.push_str("<h2>Reference images</h2>");
        let rows: Vec<String> = r
            .references
            .iter()
            .map(|x| {
                row(&[
                    hide(&x.path, images),
                    x.sha256.clone(),
                    x.size.to_string(),
                    x.format.into(),
                    format!("{:#x}", x.size_of_image),
                ])
            })
            .collect();
        body.push_str(&table(
            &["File", "SHA-256", "Size B", "Format", "SizeOfImage"],
            &rows,
        ));
    }
    if !r.findings.is_empty() {
        body.push_str("<h2>Notes</h2><ul>");
        for f in &r.findings {
            body.push_str(&format!(
                "<li>{} · {} · {}</li>",
                if f.kind == "anomaly" {
                    "anomaly"
                } else {
                    "information"
                },
                escape(f.code),
                escape(&hide(&f.text, images))
            ));
        }
        body.push_str("</ul>");
    }
    body.push_str(&format!("<h2>Method</h2><p>{}</p>", escape(r.note)));
    body.push_str(&format!(
        "<footer>DiFiro {VERSION} · {REPORT_SCHEMA} · {} · no creation time, so that the same model and images produce the same report</footer>",
        compare::SCHEMA
    ));
    let template = include_str!("../report.html")
        .replace("Package check", "Module image comparison")
        .replace(
            "</style>",
            "table{border-collapse:collapse;width:100%;font-size:14px}th,td{border-bottom:1px solid #dfebef;padding:6px;text-align:left}</style>",
        );
    let (head, end) = template.split_once("<!--body-->").expect("static template");
    format!("{head}{body}{end}")
}

#[cfg(test)]
mod tests {
    use super::super::sample::*;
    use super::*;
    use std::path::PathBuf;

    const EXE: u64 = 0x7ff6_1000_0000;
    const DLL: u64 = 0x7ffa_2000_0000;
    const ODD: u64 = 0x7ffb_0000_0000;

    struct Lab {
        d: Dir,
        images: PathBuf,
        model: PathBuf,
    }

    /// PID 100: lab.exe equal, a.dll with one changed code byte.
    /// PID 101 `<script>.exe`: lab.exe with its code page absent, and a
    /// module without a reference image. PID 200: access denied.
    /// `same` leaves a.dll unchanged and drops 101 and 200.
    fn lab(tag: &str, same: bool) -> Lab {
        let d = dir(&format!("hh05-{tag}"));
        let code: Vec<u8> = (0..200u8).collect();
        let exe = pe_file(64, EXE, &[SampleSection::code(&code)]);
        let dll = pe_file(64, DLL, &[SampleSection::code(&[0x90; 64])]);
        let images = d.0.join("obrazy");
        std::fs::create_dir_all(images.join("Lab")).unwrap();
        std::fs::write(images.join("Lab").join("lab.exe"), &exe).unwrap();
        std::fs::write(images.join("Lab").join("a.dll"), &dll).unwrap();
        let mut b = Builder::default();
        let oe = b.put(&map_image(&exe));
        let mut dm = map_image(&dll);
        if !same {
            dm[0x1003] ^= 0xff;
        }
        let od = b.put(&dm);
        b.processes.push(process(
            100,
            "lab.exe",
            "read",
            vec![present(EXE, 2, oe), present(DLL, 2, od)],
            "complete",
            &[
                (EXE, 0x2000, "C:\\Lab\\lab.exe"),
                (DLL, 0x2000, "C:\\Lab\\a.dll"),
            ],
        ));
        if !same {
            let image = map_image(&exe);
            let oh = b.put(&image[..0x1000]);
            let oo = b.put(&image);
            b.processes.push(process(
                101,
                "<script>.exe",
                "read",
                vec![
                    present(EXE, 1, oh),
                    absent(EXE + 0x1000, 1, "paged_out"),
                    present(ODD, 2, oo),
                ],
                "complete",
                &[
                    (EXE, 0x2000, "C:\\Lab\\lab.exe"),
                    (ODD, 0x2000, "C:\\Lab\\brak.dll"),
                ],
            ));
            b.processes.push(process(
                200,
                "zablokowany.exe",
                "denied",
                vec![],
                "complete",
                &[],
            ));
        }
        let model = b.write(&d, "m");
        Lab { d, images, model }
    }

    fn opts(l: &Lab) -> Options<'_> {
        Options {
            images: Some(&l.images),
            pids: Vec::new(),
        }
    }

    #[test]
    fn every_module_lands_in_one_group_and_processes_apart() {
        let l = lab("groups", false);
        let c = compare::run(&l.model, &opts(&l)).unwrap();
        let g = groups(&c);
        assert_eq!(g.modules, 4);
        assert!(g.sum_matches);
        assert_eq!(
            (
                g.counts["consistent"],
                g.counts["deviation"],
                g.counts["not_assessed"],
                g.counts["processes_not_assessed"]
            ),
            (1, 1, 2, 1)
        );
        let of = |pid: u32, end: &str| {
            g.observations
                .iter()
                .find(|o| o.pid == pid && o.module.as_deref().is_some_and(|m| m.ends_with(end)))
                .unwrap()
        };
        assert_eq!(of(100, "lab.exe").group, "consistent");
        let d = of(100, "a.dll");
        assert_eq!((d.group, d.result), ("deviation", "differs"));
        assert!(d.detail.contains("RVA 0x1003") && d.detail.contains(".text"));
        let p = of(101, "lab.exe");
        assert_eq!((p.group, p.result), ("not_assessed", "partial"));
        assert!(p.detail.contains("1 not observed"));
        let n = of(101, "brak.dll");
        assert_eq!((n.group, n.result), ("not_assessed", "not_assessable"));
        let x = g.observations.iter().find(|o| o.pid == 200).unwrap();
        assert_eq!(
            (x.group, x.module.as_ref(), x.reason),
            ("not_assessed", None, Some("access_denied"))
        );
        // A partial module or an unreadable process never counts as consistent.
        for o in &g.observations {
            assert_eq!(o.group == "consistent", o.result == "equal", "{o:?}");
        }
    }

    #[test]
    fn pid_filter_puts_excluded_processes_in_not_assessed() {
        let l = lab("filter", false);
        let o = Options {
            images: Some(&l.images),
            pids: vec![100],
        };
        let g = groups(&compare::run(&l.model, &o).unwrap());
        assert!(g.sum_matches);
        assert_eq!((g.modules, g.counts["processes_not_assessed"]), (2, 2));
        assert!(
            g.observations
                .iter()
                .filter(|o| o.pid != 100)
                .all(|o| o.group == "not_assessed" && o.detail.contains("excluded"))
        );
    }

    #[test]
    fn same_input_gives_same_bytes_with_groups_and_no_diagnosis() {
        let l = lab("page", false);
        let one = write(&l.model, &opts(&l), &l.d.0.join("raport-1.html")).unwrap();
        let two = write(&l.model, &opts(&l), &l.d.0.join("raport-2.html")).unwrap();
        assert_eq!(one.schema, REPORT_SCHEMA);
        assert_eq!(one.state, "deviations");
        assert_eq!(one.report_sha256, two.report_sha256);
        let b1 = std::fs::read(l.d.0.join("raport-1.html")).unwrap();
        assert_eq!(b1, std::fs::read(l.d.0.join("raport-2.html")).unwrap());
        assert_eq!(
            (hash(&b1), b1.len()),
            (one.report_sha256.clone(), one.report_size)
        );
        let html = String::from_utf8(b1).unwrap();
        for k in [
            "<td>consistent</td><td>1</td>",
            "<td>deviation</td><td>1</td>",
            "<td>not assessed</td><td>2</td>",
            "<td>Processes without modules to assess</td><td>1</td>",
            "Group total matches the module count: <b>yes</b>",
            "<h2 id=consistent>Group: consistent (1)</h2>",
            "<h2 id=deviation>Group: deviation (1)</h2>",
            "<h2 id=not_assessed>Group: not assessed (3)</h2>",
            "Difference runs in the deviation group (1)",
            "<td>0x1003</td><td>.text</td><td>1</td>",
            "(whole process)",
            "no access to the process",
            "not a diagnosis or detection of an attack",
            "lack of visibility does not justify concluding that it is harmless",
            "[images]",
        ] {
            assert!(html.contains(k), "{k}");
        }
        assert!(html.contains("&lt;script&gt;.exe"));
        assert!(!html.contains("<script>"));
        assert!(!html.contains(&l.d.0.display().to_string()), "no path");
        let low = html.to_lowercase();
        for w in [
            "malicious",
            "wstrzyk",
            "zainfek",
            "malware",
            "inject",
            "hollow",
            "wykryto",
        ] {
            assert!(!low.contains(w), "{w}");
        }
    }

    #[test]
    fn all_equal_model_is_ok_with_empty_groups_stated() {
        let l = lab("ok", true);
        let r = write(&l.model, &opts(&l), &l.d.0.join("raport.html")).unwrap();
        assert_eq!(r.state, "ok");
        assert_eq!(r.groups.counts["consistent"], 2);
        let html = std::fs::read_to_string(l.d.0.join("raport.html")).unwrap();
        assert!(html.contains("<h2 id=deviation>Group: deviation (0)</h2><p>No observations"));
        assert!(!html.contains("Difference runs"));
    }

    #[test]
    fn refuses_overwrite_other_names_missing_images_and_bad_models() {
        let l = lab("refuse", false);
        let taken = l.d.0.join("jest.html");
        std::fs::write(&taken, b"x").unwrap();
        assert!(write(&l.model, &opts(&l), &taken).is_err());
        assert_eq!(std::fs::read(&taken).unwrap(), b"x");
        assert!(write(&l.model, &opts(&l), &l.d.0.join("raport.txt")).is_err());
        let out = l.d.0.join("bez-obrazow.html");
        assert!(write(&l.model, &Options::default(), &out).is_err());
        assert!(!out.exists());
        std::fs::write(l.d.0.join("m.bin"), b"zmienione").unwrap();
        let out = l.d.0.join("zly-model.html");
        assert!(write(&l.model, &opts(&l), &out).is_err());
        assert!(!out.exists());
    }
}
