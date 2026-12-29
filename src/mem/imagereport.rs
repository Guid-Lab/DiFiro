//! One HTML page of a memory image: the map (MEM-01), the profile check
//! (MEM-03), the process records with their place in the file (MEM-04) and
//! their times (MEM-06); with a symbol set also the check of the symbols
//! (VOL-01), the translation basis (VOL-02), the kernel list (VOL-04) and
//! the comparison of both readings (VOL-06).
//!
//! The page is built only from those results: no clock, no host name, no
//! absolute path, so the same input and the same DiFiro version give the
//! same bytes. It is written as a new file and never overwrites one. A
//! wrong profile or symbol set gives no page at all.
use std::path::Path;

use serde::Serialize;

use super::image::{self, MapReport};
use super::interp::{self, InterpReport};
use super::proclist::{self, ListReport};
use super::procview::{self, ProcessReport, TimesReport};
use super::profile::{self, Info, ProfileCheck};
use super::symbols::{self, SymbolCheck};
use super::text;
use super::xlate::{self, DtbReport};
use crate::evtx::Finding;
use crate::evtx::hitreport::{file_name, row, table};
use crate::report::escape;
use crate::{Error, Result, VERSION, hash, storage};

pub const SCHEMA: &str = "difiro.mem-report/1";

/// The parts read with a symbol set.
struct Kernel {
    check: SymbolCheck,
    dtb: DtbReport,
    list: ListReport,
    compare: InterpReport,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ImageReport {
    pub schema: &'static str,
    pub report: String,
    pub report_sha256: String,
    pub report_size: usize,
    /// The least complete state of the parts.
    pub state: &'static str,
    /// Commands whose results are on the page.
    pub parts: Vec<&'static str>,
}

fn refuse(code: &str, text: &str) -> Error {
    Error::Invalid(format!("MEM [{code}]: {text}"))
}

pub fn write(
    manifest: &Path,
    profile_file: &Path,
    symbol_file: Option<&Path>,
    out: &Path,
) -> Result<ImageReport> {
    if !out
        .extension()
        .is_some_and(|x| x.eq_ignore_ascii_case("html"))
    {
        return Err(refuse(
            "mem_report_not_html",
            "report must be a new .html file",
        ));
    }
    if out.exists() {
        return Err(refuse(
            "mem_report_exists",
            "report file already exists and will not be overwritten",
        ));
    }
    let (i, p) = profile::open_checked(manifest, profile_file)?;
    let map = image::map_of(&i);
    let check = profile::check_of(&i, &p);
    let processes = procview::processes_of(&i, &p);
    let times = procview::times_of(&i, &p);
    let kernel = match symbol_file {
        Some(f) => {
            let s = symbols::Symbols::open(f)?;
            symbols::require(&i, &s)?;
            Some(Kernel {
                check: symbols::check_of(&i, &s),
                dtb: xlate::dtb_of(&i),
                list: proclist::list_of(&i, &s, &[]),
                compare: interp::compare_of(&i, &p, &s),
            })
        }
        None => None,
    };
    let mut states = vec![map.state, processes.state, times.state];
    let mut parts = vec!["mem-map", "mem-profile", "mem-procs", "mem-times"];
    if let Some(k) = &kernel {
        states.extend([k.dtb.state, k.list.state, k.compare.state]);
        parts.extend(["vol-symbols", "vol-dtb", "vol-procs", "vol-compare"]);
    }
    let state = if states.contains(&"anomalies") {
        "anomalies"
    } else if states.iter().any(|s| *s != "ok") {
        "partial"
    } else {
        "ok"
    };
    let html = page(&map, &check, &processes, &times, kernel.as_ref());
    storage::write_new(out, html.as_bytes())?;
    Ok(ImageReport {
        schema: SCHEMA,
        report: out.display().to_string(),
        report_sha256: hash(html.as_bytes()),
        report_size: html.len(),
        state,
        parts,
    })
}

fn facts(list: &[(&str, String)]) -> String {
    let mut o = String::from("<dl>");
    for (k, v) in list {
        o.push_str(&format!("<dt>{}</dt><dd>{}</dd>", escape(k), escape(v)));
    }
    o.push_str("</dl>");
    o
}

fn info(i: &Info) -> String {
    format!("{} · version {} · SHA-256 {}", i.name, i.version, i.sha256)
}

fn notes(o: &mut String, list: &[Finding], note: &str) {
    if !list.is_empty() {
        o.push_str("<ul>");
        for f in list {
            o.push_str(&format!(
                "<li>{} · {} · {}</li>",
                if f.kind == "anomaly" {
                    "anomaly"
                } else {
                    "information"
                },
                escape(f.code),
                escape(&f.text)
            ));
        }
        o.push_str("</ul>");
    }
    if !note.is_empty() {
        o.push_str(&format!("<p>{}</p>", escape(note)));
    }
}

fn page(
    map: &MapReport,
    check: &ProfileCheck,
    processes: &ProcessReport,
    times: &TimesReport,
    kernel: Option<&Kernel>,
) -> String {
    let s = &map.source;
    let mut o = String::from(
        "<h1>Memory image: map and processes</h1><p class=warning>The report describes what was recorded in the image and what is missing from it. A missing record does not prove that the process did not exist, and a difference between reads is not detection of an attack.</p>",
    );
    o.push_str(&facts(&[
        ("Image", file_name(&s.manifest)),
        ("Manifest SHA-256", s.sha256.clone()),
        ("Data file", format!("{} · {} B", s.data_file, s.data_size)),
        ("Data SHA-256", s.data_sha256.clone()),
        (
            "Origin",
            format!(
                "{} · {}",
                if s.synthetic {
                    "synthetic"
                } else {
                    "not synthetic"
                },
                s.generator
            ),
        ),
        ("Profile", info(&check.profile)),
    ]));

    o.push_str("<h2>Physical memory map</h2>");
    let rows: Vec<String> = [
        "data",
        "repeated",
        "conflict",
        "outside_image",
        "gap",
        "span",
    ]
    .iter()
    .map(|k| {
        let name = if *k == "span" {
            "whole range"
        } else {
            text::part(k)
        };
        row(&[name.into(), map.bytes[k].to_string()])
    })
    .collect();
    o.push_str(&table(&["Part", "Bytes"], &rows));
    o.push_str(&format!(
        "<p{}>Part total matches the range: <b>{}</b></p>",
        if map.sum_matches { "" } else { " role=alert" },
        if map.sum_matches { "yes" } else { "NO" }
    ));
    let rows: Vec<String> = map
        .segments
        .iter()
        .map(|x| {
            row(&[
                format!("{:#x}", x.pa),
                x.length.to_string(),
                text::part(x.state).into(),
                text::hex(x.offset),
            ])
        })
        .collect();
    o.push_str(&table(
        &["Address", "Bytes", "State", "In file from"],
        &rows,
    ));
    if map.segments.len() < map.segments_total {
        o.push_str(&format!(
            "<p>Showing {} of {} parts.</p>",
            map.segments.len(),
            map.segments_total
        ));
    }
    notes(&mut o, &map.findings, map.note);

    o.push_str("<h2>Profile match</h2>");
    let rows: Vec<String> = check
        .compared
        .iter()
        .map(|c| {
            row(&[
                text::property(c.property).into(),
                text::word(&c.profile),
                text::word(&c.image),
                text::compared(c.result).into(),
            ])
        })
        .collect();
    o.push_str(&table(&["Property", "Profile", "Image", "Result"], &rows));
    o.push_str(&format!("<p>{}</p>", escape(check.reason)));

    o.push_str(&format!(
        "<h2>Process records ({})</h2>",
        processes.records.len()
    ));
    let rows: Vec<String> = processes
        .records
        .iter()
        .map(|f| {
            row(&[
                text::number(f.record.pid),
                text::word(&f.record.name),
                text::number(f.record.ppid),
                text::record(f.state).into(),
                format!("{:#x}", f.pa),
                format!("{:#x}", f.file_offset),
                f.length.to_string(),
                if f.record.missing.is_empty() {
                    "–".into()
                } else {
                    f.record.missing.join(", ")
                },
                f.record_sha256.clone().unwrap_or_else(|| "–".into()),
            ])
        })
        .collect();
    o.push_str(&table(
        &[
            "PID",
            "Name",
            "Parent",
            "Record",
            "Address",
            "In file from",
            "Bytes",
            "Missing fields",
            "SHA-256",
        ],
        &rows,
    ));
    notes(&mut o, &processes.findings, processes.note);

    o.push_str("<h2>Process times</h2>");
    let rows: Vec<String> = times
        .processes
        .iter()
        .flat_map(|p| {
            p.events.iter().map(move |e| {
                row(&[
                    text::number(p.pid),
                    text::word(&p.name),
                    text::event(e.kind).into(),
                    text::word(&e.utc),
                    match e.kind {
                        "created" => text::time(p.created_state).into(),
                        "exited" => text::time(p.exited_state).into(),
                        _ => "–".to_string(),
                    },
                    e.origin.clone(),
                ])
            })
        })
        .collect();
    o.push_str(&table(
        &["PID", "Name", "Event", "UTC", "Field state", "Time source"],
        &rows,
    ));
    notes(&mut o, &times.findings, times.note);

    if let Some(k) = kernel {
        with_symbols(&mut o, k);
    }
    o.push_str(&format!(
        "<footer>DiFiro {VERSION} · {SCHEMA} · no creation time, so that the same data produces the same report</footer>"
    ));
    let template = include_str!("../report.html")
        .replace("Package check", "Memory image")
        .replace(
            "</style>",
            "table{border-collapse:collapse;width:100%;font-size:14px}th,td{border-bottom:1px solid #dfebef;padding:6px;text-align:left;overflow-wrap:anywhere}</style>",
        );
    let (head, end) = template.split_once("<!--body-->").expect("static template");
    format!("{head}{o}{end}")
}

fn with_symbols(o: &mut String, k: &Kernel) {
    o.push_str("<h2>Symbols and translation base</h2>");
    o.push_str(&facts(&[
        ("Symbols", info(&k.check.symbols)),
        ("Required kernel", text::pdb(&k.check.wanted)),
        ("Match", k.check.reason.into()),
        ("DTB", text::hex(k.dtb.dtb)),
        (
            "Translation base",
            format!("{} · {}", text::basis(k.dtb.basis), k.dtb.reason),
        ),
    ]));
    notes(o, &k.dtb.findings, "");

    let l = &k.list;
    o.push_str(&format!(
        "<h2>Kernel process list ({})</h2><p>List complete: <b>{}</b></p><ul>",
        l.processes.len(),
        if l.complete { "yes" } else { "no" }
    ));
    for w in &l.walks {
        o.push_str(&format!("<li>{}</li>", escape(&text::walk(w))));
    }
    o.push_str("</ul>");
    let rows: Vec<String> = l
        .processes
        .iter()
        .map(|p| {
            row(&[
                text::number(p.record.pid),
                text::word(&p.record.name),
                text::number(p.record.ppid),
                text::parent(p.parent).into(),
                format!("{:#x}", p.va),
                text::hex(p.pa),
                text::hex(p.file_offset),
                p.record.created.map_or("none".into(), crate::original::utc),
                text::exit(p.record.exited),
            ])
        })
        .collect();
    o.push_str(&table(
        &[
            "PID",
            "Name",
            "Parent",
            "Parent state",
            "Address",
            "Physical",
            "In file from",
            "Created",
            "Exited",
        ],
        &rows,
    ));
    notes(o, &l.findings, l.note);

    let c = &k.compare;
    o.push_str("<h2>Comparison of the two reads</h2>");
    let rows: Vec<String> = c
        .items
        .iter()
        .map(|i| {
            let fields: Vec<String> = i
                .fields
                .iter()
                .map(|f| {
                    format!(
                        "{}: MEM {}, VOL {}",
                        f.field,
                        text::word(&f.scan),
                        text::word(&f.list)
                    )
                })
                .collect();
            row(&[
                text::number(i.pid),
                text::word(&i.name),
                text::difference(i.result).into(),
                format!("{} · {} B", text::hex(i.pa), i.length),
                if fields.is_empty() {
                    "–".into()
                } else {
                    fields.join("; ")
                },
                match (i.explained, &i.cause) {
                    (None, _) => "–".into(),
                    (_, Some(t)) => t.clone(),
                    _ => "unexplained".into(),
                },
            ])
        })
        .collect();
    o.push_str(&table(
        &["PID", "Name", "Result", "Range", "Fields", "Cause"],
        &rows,
    ));
    notes(o, &c.findings, c.note);
}

#[cfg(test)]
mod tests {
    use super::super::sample::dir;
    use super::super::synth;
    use super::*;

    #[test]
    fn the_page_is_new_repeatable_and_never_made_from_a_wrong_profile() {
        let d = dir("mem-report");
        let image = synth::scene().0.save(&d.0, "a");
        let p = synth::save_json(&d.0, "p.json", &synth::profile());
        let s = synth::save_json(&d.0, "s.json", &synth::symbols());
        let one = d.0.join("1.html");
        let r = write(&image, &p, Some(&s), &one).unwrap();
        assert_eq!(r.parts.len(), 8);
        let html = std::fs::read_to_string(&one).unwrap();
        assert_eq!(r.report_sha256, hash(html.as_bytes()));
        for t in [
            "Physical memory map",
            "Process records",
            "Process times",
            "Kernel process list (5)",
            "Comparison of the two reads",
        ] {
            assert!(html.contains(t), "{t}");
        }
        assert!(!html.contains(&*d.0.to_string_lossy()));
        let two = d.0.join("2.html");
        write(&image, &p, Some(&s), &two).unwrap();
        assert_eq!(html, std::fs::read_to_string(&two).unwrap());
        // Without symbols the kernel part is left out, not shown empty.
        let r = write(&image, &p, None, &d.0.join("3.html")).unwrap();
        assert_eq!(r.parts.len(), 4);
        let html = std::fs::read_to_string(d.0.join("3.html")).unwrap();
        assert!(!html.contains("Kernel process list"));

        let refused = |p: &Path, s: Option<&Path>, out: &str| {
            let out = d.0.join(out);
            let before = out.exists();
            let e = write(&image, p, s, &out).unwrap_err().to_string();
            assert_eq!(out.exists(), before);
            e
        };
        assert!(refused(&p, None, "1.html").contains("mem_report_exists"));
        assert!(refused(&p, None, "4.txt").contains("mem_report_not_html"));
        let mut other = synth::profile();
        other["system"]["build"] = 1.into();
        let other = synth::save_json(&d.0, "p2.json", &other);
        assert!(refused(&other, None, "5.html").contains("mem_profile_mismatch"));
        let mut other = synth::symbols();
        other["kernel"]["age"] = 77.into();
        let other = synth::save_json(&d.0, "s2.json", &other);
        assert!(refused(&p, Some(&other), "6.html").contains("vol_symbols_mismatch"));
    }
}
