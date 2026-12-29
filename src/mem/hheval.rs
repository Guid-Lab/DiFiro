//! HH-06. The groups of HH-05 compared with a labelled set of synthetic,
//! neutral samples: an explicit confusion matrix (label × observed group)
//! with the counts behind every measure.
//!
//! A label set (`difiro.hh-labels/1`) is an editable, versioned JSON file
//! bound to one model by the SHA-256 of its manifest. Each sample names
//! one module of one process (or a whole process, `module: null`) and the
//! group it is expected to land in. The set is synthetic by construction:
//! both the model and the label set must say so, or the evaluation is
//! refused. The SHA-256 of the label set goes into the result, so the set
//! used in a run is fixed.
//!
//! The matrix measures how the method agrees with the labels of this set,
//! not whether it detects attacks: the samples are neutral byte changes,
//! relocations and missing data. Every ratio is given with its numerator
//! and denominator; a ratio without samples is "no data", not zero.
//! Observations without a label and labels without an observation make
//! the run incomplete; they are listed, never dropped.
use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::compare::{self, CompareReport};
use super::hhreport::{self, GROUPS, Groups, group_text};
use super::scope::Options;
use crate::evtx::hitreport::{file_name, row, table};
use crate::report::escape;
use crate::{Error, Result, VERSION, hash, storage};

pub const LABELS_SCHEMA: &str = "difiro.hh-labels/1";
pub const SCHEMA: &str = "difiro.hh-eval/1";
/// Largest label file read (8 MiB).
pub const MAX_LABELS: u64 = 8 << 20;
pub const MAX_SAMPLES: usize = 100_000;
const MAX_NOTE: usize = 512;

const NOTE: &str = "The matrix sets HH-05 groups against the labels of this set's synthetic, neutral samples. It measures agreement of the method with the labels on this set, not the ability to detect attacks or effectiveness on real computers. A deviation is a difference from the reference file, not a diagnosis.";

pub fn code_text(code: &str) -> &'static str {
    match code {
        "hh_labels_too_large" => "label file larger than 8 MiB",
        "hh_labels_schema" => "file is not a difiro.hh-labels/1 label set",
        "hh_labels_not_synthetic" => "label set is not marked as synthetic",
        "hh_model_not_synthetic" => {
            "memory model is not synthetic; the matrix is computed only on synthetic data"
        }
        "hh_labels_model_mismatch" => "label set is for a different model (manifest SHA-256)",
        "hh_labels_empty" => "label set has no samples",
        "hh_labels_many" => "more than 100000 samples",
        "hh_label_text" => "text field empty, too long or with disallowed characters",
        "hh_label_expected" => "expected group is not consistent, deviation or not_assessed",
        "hh_label_process_group" => "a whole-process sample can only expect not_assessed",
        "hh_label_id_duplicate" => "same sample ID used twice",
        "hh_label_key_duplicate" => "same process and module described twice",
        "hh_eval_not_html" => "report must be a new .html file",
        "hh_eval_exists" => "report file already exists and will not be overwritten",
        "hh_eval_no_images" => "assessment requires a reference image folder",
        _ => "undescribed code",
    }
}

fn refuse(code: &str, detail: &str) -> Error {
    Error::Invalid(format!("HH [{code}]: {detail}: {}", code_text(code)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLabels {
    schema: String,
    set: String,
    version: String,
    synthetic: bool,
    model_sha256: String,
    samples: Vec<RawSample>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSample {
    id: String,
    pid: u32,
    module: Option<String>,
    expected: String,
    kind: String,
    #[serde(default)]
    note: Option<String>,
}

/// One labelled sample.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Sample {
    pub id: String,
    pub pid: u32,
    pub module: Option<String>,
    pub expected: &'static str,
    pub kind: String,
    pub note: Option<String>,
}

/// A validated label set.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Labels {
    pub source: String,
    pub sha256: String,
    pub set: String,
    pub version: String,
    pub model_sha256: String,
    pub samples: Vec<Sample>,
}

/// Identifier-like text: 1-64 of `[A-Za-z0-9_.-]`.
fn token_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn text_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

/// The key of a sample or observation: PID and module path without case.
fn key(pid: u32, module: Option<&str>) -> (u32, Option<String>) {
    (pid, module.map(str::to_ascii_lowercase))
}

fn group_key(s: &str) -> Option<&'static str> {
    GROUPS.iter().copied().find(|g| *g == s)
}

impl Labels {
    /// Reads and validates a label set.
    pub fn open(p: &Path) -> Result<Labels> {
        let source = p.to_string_lossy().into_owned();
        let bytes = crate::steady::read(p, MAX_LABELS, "HH")?;
        if bytes.len() as u64 > MAX_LABELS {
            return Err(refuse("hh_labels_too_large", &source));
        }
        let raw: RawLabels = serde_json::from_slice(&bytes)
            .map_err(|e| refuse("hh_labels_schema", &format!("{source}: {e}")))?;
        if raw.schema != LABELS_SCHEMA {
            return Err(refuse("hh_labels_schema", &raw.schema));
        }
        if !raw.synthetic {
            return Err(refuse("hh_labels_not_synthetic", &source));
        }
        for (name, v) in [("set", &raw.set), ("version", &raw.version)] {
            if !token_ok(v) {
                return Err(refuse("hh_label_text", name));
            }
        }
        if raw.model_sha256.len() != 64
            || !raw
                .model_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(refuse("hh_label_text", "model_sha256"));
        }
        if raw.samples.is_empty() {
            return Err(refuse("hh_labels_empty", &source));
        }
        if raw.samples.len() > MAX_SAMPLES {
            return Err(refuse("hh_labels_many", &raw.samples.len().to_string()));
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut keys = std::collections::BTreeSet::new();
        let mut samples = Vec::with_capacity(raw.samples.len());
        for s in raw.samples {
            if !token_ok(&s.id) {
                return Err(refuse("hh_label_text", "id"));
            }
            if !token_ok(&s.kind) {
                return Err(refuse("hh_label_text", &format!("{}: kind", s.id)));
            }
            if s.module.as_deref().is_some_and(|m| !text_ok(m, 1024)) {
                return Err(refuse("hh_label_text", &format!("{}: module", s.id)));
            }
            if s.note.as_deref().is_some_and(|n| !text_ok(n, MAX_NOTE)) {
                return Err(refuse("hh_label_text", &format!("{}: note", s.id)));
            }
            let expected = group_key(&s.expected)
                .ok_or_else(|| refuse("hh_label_expected", &format!("{}: {}", s.id, s.expected)))?;
            if s.module.is_none() && expected != "not_assessed" {
                return Err(refuse("hh_label_process_group", &s.id));
            }
            if !ids.insert(s.id.clone()) {
                return Err(refuse("hh_label_id_duplicate", &s.id));
            }
            if !keys.insert(key(s.pid, s.module.as_deref())) {
                return Err(refuse("hh_label_key_duplicate", &s.id));
            }
            samples.push(Sample {
                id: s.id,
                pid: s.pid,
                module: s.module,
                expected,
                kind: s.kind,
                note: s.note,
            });
        }
        Ok(Labels {
            source,
            sha256: hash(&bytes),
            set: raw.set,
            version: raw.version,
            model_sha256: raw.model_sha256,
            samples,
        })
    }
}

/// One row of the matrix: a label and where its samples landed.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MatrixRow {
    pub expected: &'static str,
    pub consistent: u64,
    pub deviation: u64,
    pub not_assessed: u64,
    pub total: u64,
}

impl MatrixRow {
    fn get(&self, g: &str) -> u64 {
        match g {
            "consistent" => self.consistent,
            "deviation" => self.deviation,
            _ => self.not_assessed,
        }
    }
}

/// A ratio with its counts; `percent` is None without samples.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Ratio {
    pub key: &'static str,
    pub numerator: u64,
    pub denominator: u64,
    /// One decimal, computed in integers ("66.7").
    pub percent: Option<String>,
}

fn ratio(key: &'static str, n: u64, d: u64) -> Ratio {
    Ratio {
        key,
        numerator: n,
        denominator: d,
        percent: (d > 0).then(|| {
            let t = (n * 2000 / d).div_ceil(2);
            format!("{}.{}", t / 10, t % 10)
        }),
    }
}

/// Polish name and meaning of a measure.
pub fn ratio_text(key: &str) -> (&'static str, &'static str) {
    match key {
        "sensitivity" => (
            "sensitivity",
            "samples labeled deviation that landed in the deviation group",
        ),
        "false_indications" => (
            "false positives",
            "samples labeled consistent that landed in the deviation group",
        ),
        "missed" => (
            "missed deviations",
            "samples labeled deviation that landed in the consistent group",
        ),
        "overconfidence" => (
            "overconfidence",
            "samples labeled not assessed that landed in the consistent group",
        ),
        "unassessed" => (
            "not assessed",
            "samples labeled consistent or deviation that landed in the not assessed group",
        ),
        _ => (
            "agreement with labels",
            "all matched samples on the matrix diagonal",
        ),
    }
}

/// A sample whose observed group differs from its label.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Mismatch {
    pub id: String,
    pub kind: String,
    pub pid: u32,
    pub module: Option<String>,
    pub expected: &'static str,
    pub observed: &'static str,
    pub result: &'static str,
    pub detail: String,
}

/// An observation that no sample describes.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Unlabelled {
    pub pid: u32,
    pub process: String,
    pub module: Option<String>,
    pub observed: &'static str,
}

/// Samples of one kind and label, and where they landed.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct KindRow {
    pub kind: String,
    pub expected: &'static str,
    pub consistent: u64,
    pub deviation: u64,
    pub not_assessed: u64,
}

#[derive(Debug, Serialize)]
pub struct EvalReport {
    pub schema: &'static str,
    pub labels_schema: &'static str,
    pub labels: String,
    pub labels_sha256: String,
    pub set: String,
    pub version: String,
    pub samples: u64,
    pub matched: u64,
    /// "ok" (every sample on the diagonal, nothing unmatched),
    /// "mismatches" or "incomplete" (unlabelled observations or samples
    /// without an observation).
    pub state: &'static str,
    pub matrix: Vec<MatrixRow>,
    pub measures: Vec<Ratio>,
    pub per_kind: Vec<KindRow>,
    pub mismatches: Vec<Mismatch>,
    pub unlabelled: Vec<Unlabelled>,
    /// Samples that no observation matches.
    pub missing: Vec<Sample>,
    pub report: Option<String>,
    pub report_sha256: Option<String>,
    pub report_size: Option<usize>,
    pub note: &'static str,
    pub groups: Groups,
    pub compare: CompareReport,
}

/// Compares the groups of `c` with the labels.
pub fn evaluate(c: CompareReport, l: &Labels) -> Result<EvalReport> {
    if !c.synthetic {
        return Err(refuse("hh_model_not_synthetic", &c.source));
    }
    if l.model_sha256 != c.sha256 {
        return Err(refuse(
            "hh_labels_model_mismatch",
            &format!("{} ≠ {}", l.model_sha256, c.sha256),
        ));
    }
    let g = hhreport::groups(&c);
    let mut by_key: BTreeMap<(u32, Option<String>), &Sample> = l
        .samples
        .iter()
        .map(|s| (key(s.pid, s.module.as_deref()), s))
        .collect();
    let mut matrix: Vec<MatrixRow> = GROUPS
        .iter()
        .map(|e| MatrixRow {
            expected: e,
            consistent: 0,
            deviation: 0,
            not_assessed: 0,
            total: 0,
        })
        .collect();
    let mut kinds: BTreeMap<(String, &'static str), [u64; 3]> = BTreeMap::new();
    let mut mismatches = Vec::new();
    let mut unlabelled = Vec::new();
    let mut matched = 0u64;
    for o in &g.observations {
        let Some(s) = by_key.remove(&key(o.pid, o.module.as_deref())) else {
            unlabelled.push(Unlabelled {
                pid: o.pid,
                process: o.process.clone(),
                module: o.module.clone(),
                observed: o.group,
            });
            continue;
        };
        matched += 1;
        let col = GROUPS.iter().position(|x| *x == o.group).unwrap_or(2);
        let r = matrix
            .iter_mut()
            .find(|r| r.expected == s.expected)
            .expect("all groups");
        match col {
            0 => r.consistent += 1,
            1 => r.deviation += 1,
            _ => r.not_assessed += 1,
        }
        r.total += 1;
        kinds.entry((s.kind.clone(), s.expected)).or_default()[col] += 1;
        if o.group != s.expected {
            mismatches.push(Mismatch {
                id: s.id.clone(),
                kind: s.kind.clone(),
                pid: o.pid,
                module: o.module.clone(),
                expected: s.expected,
                observed: o.group,
                result: o.result,
                detail: o.detail.clone(),
            });
        }
    }
    let mut missing: Vec<Sample> = by_key.into_values().cloned().collect();
    missing.sort_by(|a, b| a.id.cmp(&b.id));
    let m = |e: &str, o: &str| matrix.iter().find(|r| r.expected == e).unwrap().get(o);
    let total = |e: &str| matrix.iter().find(|r| r.expected == e).unwrap().total;
    let diagonal: u64 = GROUPS.iter().map(|x| m(x, x)).sum();
    let measures = vec![
        ratio(
            "sensitivity",
            m("deviation", "deviation"),
            total("deviation"),
        ),
        ratio(
            "false_indications",
            m("consistent", "deviation"),
            total("consistent"),
        ),
        ratio("missed", m("deviation", "consistent"), total("deviation")),
        ratio(
            "overconfidence",
            m("not_assessed", "consistent"),
            total("not_assessed"),
        ),
        ratio(
            "unassessed",
            m("consistent", "not_assessed") + m("deviation", "not_assessed"),
            total("consistent") + total("deviation"),
        ),
        ratio("agreement", diagonal, matched),
    ];
    let state = if !unlabelled.is_empty() || !missing.is_empty() {
        "incomplete"
    } else if !mismatches.is_empty() {
        "mismatches"
    } else {
        "ok"
    };
    Ok(EvalReport {
        schema: SCHEMA,
        labels_schema: LABELS_SCHEMA,
        labels: l.source.clone(),
        labels_sha256: l.sha256.clone(),
        set: l.set.clone(),
        version: l.version.clone(),
        samples: l.samples.len() as u64,
        matched,
        state,
        matrix,
        measures,
        per_kind: kinds
            .into_iter()
            .map(|((kind, expected), n)| KindRow {
                kind,
                expected,
                consistent: n[0],
                deviation: n[1],
                not_assessed: n[2],
            })
            .collect(),
        mismatches,
        unlabelled,
        missing,
        report: None,
        report_sha256: None,
        report_size: None,
        note: NOTE,
        groups: g,
        compare: c,
    })
}

/// Compares the model at `manifest` (HH-02 to HH-05) and evaluates the
/// groups against the label set; with `out`, also writes the page as a
/// new `.html` file. Nothing is written when anything is refused.
pub fn run(manifest: &Path, labels: &Path, o: &Options, out: Option<&Path>) -> Result<EvalReport> {
    if let Some(out) = out {
        if !out
            .extension()
            .is_some_and(|x| x.eq_ignore_ascii_case("html"))
        {
            return Err(refuse("hh_eval_not_html", &out.to_string_lossy()));
        }
        if out.exists() {
            return Err(refuse("hh_eval_exists", &out.to_string_lossy()));
        }
    }
    if o.images.is_none() {
        return Err(refuse("hh_eval_no_images", "--images"));
    }
    let l = Labels::open(labels)?;
    let mut r = evaluate(compare::run(manifest, o)?, &l)?;
    if let Some(out) = out {
        let html = page(&r);
        storage::write_new(out, html.as_bytes())?;
        r.report = Some(out.display().to_string());
        r.report_sha256 = Some(hash(html.as_bytes()));
        r.report_size = Some(html.len());
    }
    Ok(r)
}

fn label(g: &str) -> &'static str {
    group_text(g).0
}

fn state_text(s: &str) -> &'static str {
    match s {
        "ok" => "all samples in groups that agree with their labels, nothing unmatched",
        "mismatches" => "some samples outside the labeled group, see discrepancies",
        _ => "incomplete matching: observations without a label or labels without an observation",
    }
}

/// The page; the same model, images and labels give the same text.
pub fn page(r: &EvalReport) -> String {
    let c = &r.compare;
    let images = c.images.as_deref();
    let hide = |s: &str| match images.filter(|i| !i.is_empty()) {
        Some(i) => s.replace(i, "[images]"),
        None => s.to_string(),
    };
    let mut body = format!(
        "<h1>Matrix of groups against synthetic sample labels</h1><p class=warning>{}</p><dl><dt>Model</dt><dd>{}</dd><dt>Manifest SHA-256</dt><dd>{}</dd><dt>Label set</dt><dd>{} (set {}, version {})</dd><dt>Label set SHA-256</dt><dd>{}</dd><dt>Reference image folder</dt><dd>{}</dd><dt>Samples</dt><dd>{}, matched {}</dd><dt>State</dt><dd>{}</dd></dl>",
        escape(NOTE),
        escape(&file_name(&c.source)),
        c.sha256,
        escape(&file_name(&r.labels)),
        escape(&r.set),
        escape(&r.version),
        r.labels_sha256,
        escape(
            &images
                .map(file_name)
                .unwrap_or_else(|| "not provided".into())
        ),
        r.samples,
        r.matched,
        state_text(r.state),
    );
    body.push_str("<h2>Matrix: label × observed group</h2>");
    let rows: Vec<String> = r
        .matrix
        .iter()
        .map(|m| {
            row(&[
                label(m.expected).into(),
                m.consistent.to_string(),
                m.deviation.to_string(),
                m.not_assessed.to_string(),
                m.total.to_string(),
            ])
        })
        .collect();
    body.push_str(&table(
        &[
            "Label \\ group",
            "consistent",
            "deviation",
            "not assessed",
            "Total",
        ],
        &rows,
    ));
    body.push_str("<h2>Measures</h2>");
    let rows: Vec<String> = r
        .measures
        .iter()
        .map(|x| {
            let (name, meaning) = ratio_text(x.key);
            row(&[
                name.into(),
                format!("{} of {}", x.numerator, x.denominator),
                x.percent
                    .as_ref()
                    .map_or("no samples".into(), |p| format!("{p}%")),
                meaning.into(),
            ])
        })
        .collect();
    body.push_str(&table(&["Measure", "Counts", "Share", "Meaning"], &rows));
    body.push_str("<h2>Sample types</h2>");
    let rows: Vec<String> = r
        .per_kind
        .iter()
        .map(|k| {
            row(&[
                k.kind.clone(),
                label(k.expected).into(),
                k.consistent.to_string(),
                k.deviation.to_string(),
                k.not_assessed.to_string(),
            ])
        })
        .collect();
    body.push_str(&table(
        &["Type", "Label", "consistent", "deviation", "not assessed"],
        &rows,
    ));
    body.push_str(&format!("<h2>Discrepancies ({})</h2>", r.mismatches.len()));
    if r.mismatches.is_empty() {
        body.push_str("<p>No discrepancies.</p>");
    } else {
        let rows: Vec<String> = r
            .mismatches
            .iter()
            .map(|x| {
                row(&[
                    x.id.clone(),
                    x.kind.clone(),
                    x.pid.to_string(),
                    x.module.clone().unwrap_or_else(|| "(whole process)".into()),
                    label(x.expected).into(),
                    label(x.observed).into(),
                    hide(&x.detail),
                ])
            })
            .collect();
        body.push_str(&table(
            &[
                "Sample",
                "Type",
                "PID",
                "Module",
                "Label",
                "Group",
                "Observation",
            ],
            &rows,
        ));
    }
    body.push_str(&format!(
        "<h2>Observations without a label ({})</h2>",
        r.unlabelled.len()
    ));
    if !r.unlabelled.is_empty() {
        let rows: Vec<String> = r
            .unlabelled
            .iter()
            .map(|x| {
                row(&[
                    x.pid.to_string(),
                    x.process.clone(),
                    x.module.clone().unwrap_or_else(|| "(whole process)".into()),
                    label(x.observed).into(),
                ])
            })
            .collect();
        body.push_str(&table(&["PID", "Process", "Module", "Group"], &rows));
    }
    body.push_str(&format!(
        "<h2>Labels without an observation ({})</h2>",
        r.missing.len()
    ));
    if !r.missing.is_empty() {
        let rows: Vec<String> = r
            .missing
            .iter()
            .map(|x| {
                row(&[
                    x.id.clone(),
                    x.pid.to_string(),
                    x.module.clone().unwrap_or_else(|| "(whole process)".into()),
                    label(x.expected).into(),
                ])
            })
            .collect();
        body.push_str(&table(&["Sample", "PID", "Module", "Label"], &rows));
    }
    body.push_str(&format!(
        "<footer>DiFiro {VERSION} · {SCHEMA} · {LABELS_SCHEMA} · {} · no creation time, so that the same model, images and labels produce the same report</footer>",
        compare::SCHEMA
    ));
    let template = include_str!("../report.html")
        .replace("Package check", "HH group matrix")
        .replace(
            "</style>",
            "table{border-collapse:collapse;width:100%;font-size:14px}th,td{border-bottom:1px solid #dfebef;padding:6px;text-align:left}</style>",
        );
    let (head, end) = template.split_once("<!--body-->").expect("static template");
    format!("{head}{body}{end}")
}

/// The HH-06 corpus of labelled neutral samples, built from the format
/// descriptions. Used by the tests, by the native GUI tests and written for
/// the Windows trial (feature `lab-corpus`). No program of DiFiro calls it.
#[cfg(any(test, feature = "lab-corpus"))]
#[doc(hidden)]
pub mod corpus {
    use super::super::sample::*;
    use serde_json::json;
    use std::path::{Path, PathBuf};

    pub const EXE: u64 = 0x7ff6_1000_0000;
    const PREFERRED: u64 = 0x1_4000_0000;
    const MOVED: u64 = 0x7ffa_3000_0000;

    pub struct Corpus {
        pub model: PathBuf,
        pub images: PathBuf,
        pub labels: PathBuf,
        pub model_sha256: String,
    }

    /// A module with an absolute pointer at RVA 0x1010 and its relocation.
    fn movable() -> Vec<u8> {
        let mut code = vec![0x90u8; 0x80];
        code[0x10..0x18].copy_from_slice(&(PREFERRED + 0x1020).to_le_bytes());
        let table = reloc_table(&[(0x1000, vec![(10, 0x10)])]);
        with_dirs(
            pe_file(
                64,
                PREFERRED,
                &[SampleSection::code(&code), SampleSection::reloc(&table)],
            ),
            &[(5, 0x2000, table.len() as u32)],
        )
    }

    /// Writes model `m.json`, images `obrazy/` and `etykiety.json` into `at`.
    /// Samples (all neutral): unchanged module; one code byte flipped;
    /// one read-only data byte changed; header TimeDateStamp changed;
    /// module correctly relocated; relocated module with one pointer left
    /// at its file value; changed writable data; absent code page; module
    /// without a reference image; process without access.
    pub fn write(at: &Path) -> Corpus {
        let images = at.join("obrazy");
        let lab = images.join("Lab");
        std::fs::create_dir_all(&lab).unwrap();
        let code: Vec<u8> = (0..=255u8).collect();
        let plain = |base| pe_file(64, base, &[SampleSection::code(&code)]);
        let mut b = Builder::default();
        let mut mods: Vec<(u64, u64, String)> = Vec::new();
        let mut ranges = Vec::new();
        let mut put = |b: &mut Builder, name: &str, base: u64, file: &[u8], mem: Vec<u8>| {
            std::fs::write(lab.join(name), file).unwrap();
            let o = b.put(&mem);
            ranges.push(present(base, mem.len() as u64 / 4096, o));
            mods.push((base, mem.len() as u64, format!("C:\\Lab\\{name}")));
        };
        let base = |i: u64| EXE + i * 0x10_0000;
        // N01 unchanged.
        let f = plain(base(0));
        put(&mut b, "bez-zmian.exe", base(0), &f, map_image(&f));
        // N02 one code byte flipped.
        let f = plain(base(1));
        let mut m = map_image(&f);
        m[0x1040] ^= 0x01;
        put(&mut b, "bajt-kodu.dll", base(1), &f, m);
        // N03 read-only data byte changed.
        let f = pe_file(
            64,
            base(2),
            &[
                SampleSection::code(&code),
                SampleSection::rdata(&[0x41; 64]),
            ],
        );
        let mut m = map_image(&f);
        m[0x2008] = 0x42;
        put(&mut b, "bajt-rdata.dll", base(2), &f, m);
        // N04 header TimeDateStamp changed (COFF header + 4).
        let f = plain(base(3));
        let mut m = map_image(&f);
        m[0x88] ^= 0x01;
        put(&mut b, "naglowek.dll", base(3), &f, m);
        // N05 correctly relocated to MOVED.
        let f = movable();
        let mut m = map_image(&f);
        m[0x1010..0x1018].copy_from_slice(&(MOVED + 0x1020).to_le_bytes());
        put(&mut b, "relokacja.dll", MOVED, &f, m);
        // N06 relocated module with the pointer left at its file value.
        let f = movable();
        let m = map_image(&f);
        let moved2 = MOVED + 0x10_0000;
        put(&mut b, "relokacja-pominieta.dll", moved2, &f, m);
        // N07 writable data changed.
        let f = pe_file(
            64,
            base(4),
            &[SampleSection::code(&code), SampleSection::data(&[0; 64])],
        );
        let mut m = map_image(&f);
        m[0x2010] = 0x77;
        put(&mut b, "dane-zapisywalne.dll", base(4), &f, m);
        let mut ranges_100 = std::mem::take(&mut ranges);
        let mods_100 = std::mem::take(&mut mods);
        // Process 101: absent code page and a module without a reference.
        let f = plain(base(5));
        std::fs::write(lab.join("strona.dll"), &f).unwrap();
        let image = map_image(&f);
        let oh = b.put(&image[..0x1000]);
        let f2 = plain(base(6));
        let o2 = b.put(&map_image(&f2));
        ranges_100.sort_by_key(|r| r["va"].as_u64().unwrap());
        b.processes.push(process(
            100,
            "lab.exe",
            "read",
            ranges_100,
            "complete",
            &mods_100
                .iter()
                .map(|(a, s, p)| (*a, *s, p.as_str()))
                .collect::<Vec<_>>(),
        ));
        b.processes.push(process(
            101,
            "lab2.exe",
            "read",
            vec![
                present(base(5), 1, oh),
                absent(base(5) + 0x1000, 1, "paged_out"),
                present(base(6), 2, o2),
            ],
            "complete",
            &[
                (base(5), 0x2000, "C:\\Lab\\strona.dll"),
                (base(6), 0x2000, "C:\\Lab\\bez-obrazu.dll"),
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
        let model = b.write_in(at, "m");
        let model_sha256 = crate::hash(&std::fs::read(&model).unwrap());
        let s = |id: &str, pid: u32, m: Option<&str>, e: &str, k: &str| {
            json!({"id": id, "pid": pid, "module": m.map(|m| format!("C:\\Lab\\{m}")),
                   "expected": e, "kind": k})
        };
        let labels = json!({
            "schema": super::LABELS_SCHEMA,
            "set": "hh06-neutralne",
            "version": "1",
            "synthetic": true,
            "model_sha256": model_sha256,
            "samples": [
                s("N01", 100, Some("bez-zmian.exe"), "consistent", "bez_zmian"),
                s("N02", 100, Some("bajt-kodu.dll"), "deviation", "bajt_kodu"),
                s("N03", 100, Some("bajt-rdata.dll"), "deviation", "bajt_danych_tylko_do_odczytu"),
                s("N04", 100, Some("naglowek.dll"), "deviation", "pole_naglowka"),
                s("N05", 100, Some("relokacja.dll"), "consistent", "relokacja_zgodna"),
                s("N06", 100, Some("relokacja-pominieta.dll"), "deviation", "relokacja_pominieta"),
                s("N07", 100, Some("dane-zapisywalne.dll"), "consistent", "dane_zapisywalne"),
                s("N08", 101, Some("strona.dll"), "not_assessed", "strona_nieobecna"),
                s("N09", 101, Some("bez-obrazu.dll"), "not_assessed", "brak_obrazu"),
                s("N10", 200, None, "not_assessed", "brak_dostepu"),
            ],
        });
        let labels_path = at.join("etykiety.json");
        std::fs::write(&labels_path, serde_json::to_vec_pretty(&labels).unwrap()).unwrap();
        Corpus {
            model,
            images,
            labels: labels_path,
            model_sha256,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::sample::*;
    use super::corpus::Corpus;
    use super::*;
    use serde_json::Value;

    fn lab(tag: &str) -> (Dir, Corpus) {
        let d = dir(&format!("hh06-{tag}"));
        let c = corpus::write(&d.0);
        (d, c)
    }

    fn opts(c: &Corpus) -> Options<'_> {
        Options {
            images: Some(&c.images),
            pids: Vec::new(),
        }
    }

    fn edit(c: &Corpus, f: impl FnOnce(&mut Value)) {
        let mut v: Value = serde_json::from_slice(&std::fs::read(&c.labels).unwrap()).unwrap();
        f(&mut v);
        std::fs::write(&c.labels, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
    }

    fn refused(c: &Corpus) -> String {
        match run(&c.model, &c.labels, &opts(c), None) {
            Err(Error::Invalid(s)) => s,
            other => panic!("not refused: {:?}", other.map(|r| r.state)),
        }
    }

    fn measure<'a>(r: &'a EvalReport, k: &str) -> &'a Ratio {
        r.measures.iter().find(|x| x.key == k).unwrap()
    }

    /// HH-06 acceptance: an explicit matrix against labelled neutral
    /// samples, with counts behind every measure.
    #[test]
    fn labelled_corpus_gives_full_diagonal_and_counted_measures() {
        let (_d, c) = lab("diag");
        let r = run(&c.model, &c.labels, &opts(&c), None).unwrap();
        assert_eq!(r.state, "ok", "{:?}", r.mismatches);
        assert_eq!((r.samples, r.matched), (10, 10));
        let row = |e: &str| r.matrix.iter().find(|m| m.expected == e).unwrap().clone();
        let t = |m: MatrixRow| (m.consistent, m.deviation, m.not_assessed, m.total);
        assert_eq!(t(row("consistent")), (3, 0, 0, 3));
        assert_eq!(t(row("deviation")), (0, 4, 0, 4));
        assert_eq!(t(row("not_assessed")), (0, 0, 3, 3));
        let s = measure(&r, "sensitivity");
        assert_eq!(
            (s.numerator, s.denominator, s.percent.as_deref()),
            (4, 4, Some("100.0"))
        );
        let f = measure(&r, "false_indications");
        assert_eq!(
            (f.numerator, f.denominator, f.percent.as_deref()),
            (0, 3, Some("0.0"))
        );
        assert_eq!(measure(&r, "overconfidence").numerator, 0);
        assert_eq!(measure(&r, "agreement").numerator, 10);
        assert_eq!(r.per_kind.len(), 10);
        assert!(r.unlabelled.is_empty() && r.missing.is_empty());
        assert_eq!(r.labels_sha256, hash(&std::fs::read(&c.labels).unwrap()));
        assert_eq!(r.compare.sha256, c.model_sha256);
        // The relocated sample is consistent through HH-04, the skipped one
        // differs with the adjusted marker.
        let o = |end: &str| {
            r.groups
                .observations
                .iter()
                .find(|o| o.module.as_deref().is_some_and(|m| m.ends_with(end)))
                .unwrap()
        };
        assert_eq!(o("\\relokacja.dll").relocation, Some("applied"));
        assert_eq!(o("relokacja-pominieta.dll").group, "deviation");
    }

    #[test]
    fn wrong_labels_are_off_diagonal_and_counted() {
        let (_d, c) = lab("off");
        edit(&c, |v| {
            // Writable data labelled as a deviation; the absent page as consistent.
            v["samples"][6]["expected"] = "deviation".into();
            v["samples"][7]["expected"] = "consistent".into();
        });
        let r = run(&c.model, &c.labels, &opts(&c), None).unwrap();
        assert_eq!(r.state, "mismatches");
        assert_eq!(r.mismatches.len(), 2);
        let s = measure(&r, "sensitivity");
        assert_eq!(
            (s.numerator, s.denominator, s.percent.as_deref()),
            (4, 5, Some("80.0"))
        );
        let m = measure(&r, "missed");
        assert_eq!((m.numerator, m.denominator), (1, 5));
        let u = measure(&r, "unassessed");
        assert_eq!((u.numerator, u.denominator), (1, 8));
        let n = measure(&r, "overconfidence");
        assert_eq!(
            (n.numerator, n.denominator, n.percent.as_deref()),
            (0, 2, Some("0.0"))
        );
        let x = r.mismatches.iter().find(|x| x.id == "N08").unwrap();
        assert_eq!(
            (x.expected, x.observed, x.result),
            ("consistent", "not_assessed", "partial")
        );
        assert_eq!(measure(&r, "agreement").numerator, 8);
    }

    #[test]
    fn unmatched_observations_and_labels_make_it_incomplete() {
        let (_d, c) = lab("unmatched");
        edit(&c, |v| {
            let s = v["samples"].as_array_mut().unwrap();
            s.remove(9);
            s.push(
                serde_json::json!({"id": "X01", "pid": 999, "module": "C:\\Lab\\nie.dll",
                                       "expected": "consistent", "kind": "none"}),
            );
        });
        let r = run(&c.model, &c.labels, &opts(&c), None).unwrap();
        assert_eq!(r.state, "incomplete");
        assert_eq!((r.samples, r.matched), (10, 9));
        assert_eq!(r.unlabelled.len(), 1);
        assert_eq!(
            (r.unlabelled[0].pid, r.unlabelled[0].module.as_ref()),
            (200, None)
        );
        assert_eq!(r.missing[0].id, "X01");
        // No label for a group: "no data", not zero.
        edit(&c, |v| {
            let s = v["samples"].as_array_mut().unwrap();
            s.retain(|x| x["expected"] != "deviation");
        });
        let r = run(&c.model, &c.labels, &opts(&c), None).unwrap();
        let s = measure(&r, "sensitivity");
        assert_eq!((s.denominator, s.percent.as_ref()), (0, None));
        // Module paths match without case, as on Windows.
        let (_d, c) = lab("case");
        edit(&c, |v| {
            v["samples"][0]["module"] = "c:\\lab\\BEZ-ZMIAN.EXE".into()
        });
        assert_eq!(
            run(&c.model, &c.labels, &opts(&c), None).unwrap().state,
            "ok"
        );
    }

    #[test]
    fn refuses_foreign_unsynthetic_and_malformed_label_sets() {
        type Edit = Box<dyn Fn(&mut Value)>;
        let cases: Vec<(&str, Edit)> = vec![
            (
                "hh_labels_model_mismatch",
                Box::new(|v| v["model_sha256"] = "0".repeat(64).into()),
            ),
            (
                "hh_labels_not_synthetic",
                Box::new(|v| v["synthetic"] = false.into()),
            ),
            (
                "hh_labels_schema",
                Box::new(|v| v["schema"] = "difiro.hh-labels/2".into()),
            ),
            ("hh_labels_schema", Box::new(|v| v["extra"] = 1.into())),
            (
                "hh_label_text",
                Box::new(|v| v["model_sha256"] = "ABC".into()),
            ),
            ("hh_label_text", Box::new(|v| v["set"] = "z spacją".into())),
            (
                "hh_label_text",
                Box::new(|v| v["samples"][0]["kind"] = "".into()),
            ),
            (
                "hh_label_text",
                Box::new(|v| v["samples"][0]["note"] = "a\nb".into()),
            ),
            (
                "hh_label_expected",
                Box::new(|v| v["samples"][0]["expected"] = "malicious".into()),
            ),
            (
                "hh_label_process_group",
                Box::new(|v| v["samples"][9]["expected"] = "consistent".into()),
            ),
            (
                "hh_label_id_duplicate",
                Box::new(|v| v["samples"][1]["id"] = "N01".into()),
            ),
            (
                "hh_label_key_duplicate",
                Box::new(|v| v["samples"][1]["module"] = "C:\\LAB\\bez-zmian.exe".into()),
            ),
            (
                "hh_labels_empty",
                Box::new(|v| v["samples"] = Value::Array(vec![])),
            ),
        ];
        for (code, f) in cases {
            let (_d, c) = lab("refuse");
            edit(&c, f);
            let e = refused(&c);
            assert!(e.contains(&format!("[{code}]")), "{code}: {e}");
        }
        // A model that is not synthetic is never evaluated.
        let (_d, c) = lab("real");
        let t = std::fs::read_to_string(&c.model).unwrap();
        std::fs::write(
            &c.model,
            t.replace("\"synthetic\": true", "\"synthetic\": false"),
        )
        .unwrap();
        let sha = hash(&std::fs::read(&c.model).unwrap());
        edit(&c, |v| v["model_sha256"] = sha.into());
        assert!(refused(&c).contains("[hh_model_not_synthetic]"));
        // Too large a label file.
        let (_d, c) = lab("big");
        std::fs::write(&c.labels, vec![b' '; MAX_LABELS as usize + 1]).unwrap();
        assert!(refused(&c).contains("[hh_labels_too_large]"));
    }

    #[test]
    fn page_is_reproducible_new_file_without_paths_or_diagnosis() {
        let (d, c) = lab("page");
        // The flipped code byte labelled consistent: one false indication.
        edit(&c, |v| v["samples"][1]["expected"] = "consistent".into());
        let one = d.0.join("macierz-1.html");
        let two = d.0.join("macierz-2.html");
        let r1 = run(&c.model, &c.labels, &opts(&c), Some(&one)).unwrap();
        let r2 = run(&c.model, &c.labels, &opts(&c), Some(&two)).unwrap();
        assert_eq!(r1.report_sha256, r2.report_sha256);
        let b = std::fs::read(&one).unwrap();
        assert_eq!(b, std::fs::read(&two).unwrap());
        assert_eq!(Some(hash(&b)), r1.report_sha256);
        assert_eq!(Some(b.len()), r1.report_size);
        let html = String::from_utf8(b).unwrap();
        for k in [
            "<td>consistent</td><td>3</td><td>1</td><td>0</td><td>4</td>",
            "<td>deviation</td><td>0</td><td>3</td><td>0</td><td>3</td>",
            "<td>not assessed</td><td>0</td><td>0</td><td>3</td><td>3</td>",
            "<td>false positives</td><td>1 of 4</td><td>25.0%</td>",
            "<td>sensitivity</td><td>3 of 3</td><td>100.0%</td>",
            "Discrepancies (1)",
            "not the ability to detect attacks",
            "hh06-neutralne",
            "<td>N02</td><td>bajt_kodu</td>",
        ] {
            assert!(html.contains(k), "{k}");
        }
        assert!(!html.contains(&d.0.display().to_string()), "no path");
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
        // Existing file, other extension, no images: refused, nothing written.
        std::fs::write(d.0.join("jest.html"), b"x").unwrap();
        for (out, o) in [
            (d.0.join("jest.html"), opts(&c)),
            (d.0.join("m.txt"), opts(&c)),
            (d.0.join("bez.html"), Options::default()),
        ] {
            assert!(run(&c.model, &c.labels, &o, Some(&out)).is_err());
        }
        assert_eq!(std::fs::read(d.0.join("jest.html")).unwrap(), b"x");
        assert!(!d.0.join("m.txt").exists() && !d.0.join("bez.html").exists());
        // A refused label set writes no page.
        edit(&c, |v| v["synthetic"] = false.into());
        let out = d.0.join("odmowa.html");
        assert!(run(&c.model, &c.labels, &opts(&c), Some(&out)).is_err());
        assert!(!out.exists());
    }

    #[test]
    fn ratio_rounds_in_integers() {
        assert_eq!(ratio("x", 2, 3).percent.as_deref(), Some("66.7"));
        assert_eq!(ratio("x", 1, 3).percent.as_deref(), Some("33.3"));
        assert_eq!(ratio("x", 1, 8).percent.as_deref(), Some("12.5"));
        assert_eq!(ratio("x", 0, 0).percent, None);
    }

    /// Writes the corpus for the Windows trial to `DIFIRO_HH06_KORPUS`.
    #[test]
    #[ignore = "only for preparing the trial media"]
    fn write_trial_corpus() {
        let at = std::path::PathBuf::from(std::env::var("DIFIRO_HH06_KORPUS").unwrap());
        assert!(!at.exists(), "the corpus folder must be new");
        std::fs::create_dir_all(&at).unwrap();
        let c = corpus::write(&at);
        println!("{} {}", c.model.display(), c.model_sha256);
    }
}
