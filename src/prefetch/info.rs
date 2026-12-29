//! PF-03. The file information that follows the 84-byte SCCA header,
//! read with one fixed pattern per format version. Version 30 has two
//! variants, told apart by where the file metrics array starts (right
//! after the file information); version 31 has its own pattern, even
//! though its fields currently match version 30 variant 2. Every pattern
//! lists the fields that differ from the one it was derived from, so a
//! change between versions is visible instead of hidden in shared code.
//!
//! Field layout: libscca documentation "Windows Prefetch File (PF)
//! format", revision 0.0.22 and later (Joachim Metz, GFDL 1.3), commit
//! 3d7f0b9929d782e390bcfc8f749edbe671a81e23. Only the facts are used.
//! Counters and times are shown raw in `fields`; PF-06 interprets the run
//! counter (`run_count`), PF-07 the times, PF-08 the file and folder
//! references (`refs`), PF-09 the volumes they lie on (`volumes`).
use super::compat::{self, FileCompat};
use super::container::{self, Finding, SCCA_HEADER};
use super::refs::{self, Refs};
use super::runs::{self, RunCount};
use super::times::{self, RunTimes};
use super::volumes::{self, Volumes};
use crate::Result;
use serde::Serialize;
use std::path::Path;

pub const SCHEMA: &str = "difiro.pf-info/6";
pub const LAYOUTS_SCHEMA: &str = "difiro.pf-layouts/1";

/// One field of the file information; `offset` counts from its start.
#[derive(Clone, Copy, Debug)]
pub struct FieldDef {
    pub name: &'static str,
    pub offset: usize,
    pub size: usize,
    /// false for ranges whose meaning the sources do not know.
    pub known: bool,
}

const fn f(name: &'static str, offset: usize, size: usize) -> FieldDef {
    FieldDef {
        name,
        offset,
        size,
        known: true,
    }
}
const fn u(name: &'static str, offset: usize, size: usize) -> FieldDef {
    FieldDef {
        name,
        offset,
        size,
        known: false,
    }
}

/// Section pointers common to all versions (first 36 bytes).
const fn common() -> [FieldDef; 9] {
    [
        f("metrics_offset", 0, 4),
        f("metrics_count", 4, 4),
        f("chains_offset", 8, 4),
        f("chains_count", 12, 4),
        f("strings_offset", 16, 4),
        f("strings_size", 20, 4),
        f("volumes_offset", 24, 4),
        f("volumes_count", 28, 4),
        f("volumes_size", 32, 4),
    ]
}

macro_rules! fields {
    ($($x:expr),* $(,)?) => {{
        const C: [FieldDef; 9] = common();
        &[C[0], C[1], C[2], C[3], C[4], C[5], C[6], C[7], C[8], $($x),*]
    }};
}

/// The fixed pattern of one version or variant.
#[derive(Debug)]
pub struct LayoutDef {
    pub id: &'static str,
    pub version: u32,
    pub variant: Option<u8>,
    pub info_size: usize,
    /// Where the file metrics array starts: SCCA header + file information.
    pub metrics_offset: u32,
    pub metric_entry: u32,
    pub chain_entry: u32,
    pub volume_entry: u32,
    pub has_hash_string: bool,
    /// The pattern this one is compared with.
    pub base: Option<&'static str>,
    pub source: &'static str,
    pub fields: &'static [FieldDef],
}

const SRC: &str = "libscca, Windows Prefetch File (PF) format, 3d7f0b9";

pub static LAYOUTS: &[LayoutDef] = &[
    LayoutDef {
        id: "v17",
        version: 17,
        variant: None,
        info_size: 68,
        metrics_offset: 152,
        metric_entry: 20,
        chain_entry: 12,
        volume_entry: 40,
        has_hash_string: false,
        base: None,
        source: SRC,
        fields: fields![
            f("last_run", 36, 8),
            u("after_runs", 44, 16),
            f("run_count", 60, 4),
            u("after_count_1", 64, 4),
        ],
    },
    LayoutDef {
        id: "v23",
        version: 23,
        variant: None,
        info_size: 156,
        metrics_offset: 240,
        metric_entry: 32,
        chain_entry: 12,
        volume_entry: 104,
        has_hash_string: false,
        base: Some("v17"),
        source: SRC,
        fields: fields![
            u("before_runs", 36, 8),
            f("last_run", 44, 8),
            u("after_runs", 52, 16),
            f("run_count", 68, 4),
            u("after_count_1", 72, 4),
            u("tail", 76, 80),
        ],
    },
    LayoutDef {
        id: "v26",
        version: 26,
        variant: None,
        info_size: 220,
        metrics_offset: 304,
        metric_entry: 32,
        chain_entry: 12,
        volume_entry: 104,
        has_hash_string: false,
        base: Some("v23"),
        source: SRC,
        fields: fields![
            u("before_runs", 36, 8),
            f("last_runs", 44, 64),
            u("after_runs", 108, 16),
            f("run_count", 124, 4),
            u("after_count_1", 128, 4),
            u("after_count_2", 132, 4),
            u("tail", 136, 84),
        ],
    },
    LayoutDef {
        id: "v30_v1",
        version: 30,
        variant: Some(1),
        info_size: 220,
        metrics_offset: 304,
        metric_entry: 32,
        chain_entry: 8,
        volume_entry: 96,
        has_hash_string: true,
        base: Some("v26"),
        source: SRC,
        fields: fields![
            u("before_runs", 36, 8),
            f("last_runs", 44, 64),
            u("after_runs", 108, 16),
            f("run_count", 124, 4),
            u("after_count_1", 128, 4),
            u("after_count_2", 132, 4),
            f("hash_string_offset", 136, 4),
            f("hash_string_size", 140, 4),
            u("tail", 144, 76),
        ],
    },
    LayoutDef {
        id: "v30_v2",
        version: 30,
        variant: Some(2),
        info_size: 212,
        metrics_offset: 296,
        metric_entry: 32,
        chain_entry: 8,
        volume_entry: 96,
        has_hash_string: true,
        base: Some("v30_v1"),
        source: SRC,
        fields: fields![
            u("before_runs", 36, 8),
            f("last_runs", 44, 64),
            u("after_runs", 108, 8),
            f("run_count", 116, 4),
            u("after_count_1", 120, 4),
            u("after_count_2", 124, 4),
            f("hash_string_offset", 128, 4),
            f("hash_string_size", 132, 4),
            u("tail", 136, 76),
        ],
    },
    LayoutDef {
        id: "v31",
        version: 31,
        variant: None,
        info_size: 212,
        metrics_offset: 296,
        metric_entry: 32,
        chain_entry: 8,
        volume_entry: 96,
        has_hash_string: true,
        base: Some("v30_v2"),
        source: "libscca 0.0.22 (2024): version 31 described as similar to 30 variant 2; separate reference, to be confirmed on Windows 11 files",
        fields: fields![
            u("before_runs", 36, 8),
            f("last_runs", 44, 64),
            u("after_runs", 108, 8),
            f("run_count", 116, 4),
            u("after_count_1", 120, 4),
            u("after_count_2", 124, 4),
            f("hash_string_offset", 128, 4),
            f("hash_string_size", 132, 4),
            u("tail", 136, 76),
        ],
    },
];

pub fn layout(id: &str) -> Option<&'static LayoutDef> {
    LAYOUTS.iter().find(|l| l.id == id)
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Difference {
    pub field: &'static str,
    /// "moved", "resized", "moved_resized", "added" or "removed".
    pub change: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_size: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<usize>,
}

/// Field by field, what changed against the base pattern.
pub fn differences(l: &LayoutDef) -> Vec<Difference> {
    let Some(base) = l.base.and_then(layout) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for x in l.fields {
        match base.fields.iter().find(|b| b.name == x.name) {
            None => out.push(Difference {
                field: x.name,
                change: "added",
                base_offset: None,
                base_size: None,
                offset: Some(x.offset),
                size: Some(x.size),
            }),
            Some(b) if (b.offset, b.size) != (x.offset, x.size) => out.push(Difference {
                field: x.name,
                change: match (b.offset != x.offset, b.size != x.size) {
                    (true, true) => "moved_resized",
                    (true, false) => "moved",
                    _ => "resized",
                },
                base_offset: Some(b.offset),
                base_size: Some(b.size),
                offset: Some(x.offset),
                size: Some(x.size),
            }),
            Some(_) => {}
        }
    }
    for b in base.fields {
        if !l.fields.iter().any(|x| x.name == b.name) {
            out.push(Difference {
                field: b.name,
                change: "removed",
                base_offset: Some(b.offset),
                base_size: Some(b.size),
                offset: None,
                size: None,
            });
        }
    }
    out
}

#[derive(Serialize, PartialEq, Debug)]
pub struct FieldValue {
    pub name: &'static str,
    pub known: bool,
    /// Offset in the SCCA data (header included).
    pub file_offset: usize,
    pub size: usize,
    /// Little-endian value of 4- and 8-byte fields.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<u64>,
    pub hex: String,
    pub nonzero: bool,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct LayoutOut {
    pub id: &'static str,
    pub version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variant: Option<u8>,
    /// How the pattern was chosen.
    pub basis: String,
    pub source: &'static str,
    pub info_offset: usize,
    pub info_size: usize,
    pub metric_entry: u32,
    pub chain_entry: u32,
    pub volume_entry: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<&'static str>,
    pub differences: Vec<Difference>,
    pub fields: Vec<FieldValue>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Section {
    pub name: &'static str,
    pub offset: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_size: Option<u32>,
    pub size: u64,
    pub end: u64,
    /// "ok", "empty" or "out_of_bounds".
    pub state: &'static str,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Info {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub size: u64,
    pub kind: &'static str,
    pub scca_sha256: String,
    pub scca_size: u64,
    pub version: u32,
    pub executable: Option<String>,
    pub path_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layout: Option<LayoutOut>,
    pub sections: Vec<Section>,
    /// PF-04: the explicit result and limits of the chosen pattern.
    pub compatibility: FileCompat,
    /// PF-06: the run counter, with zero, absent and large kept apart.
    pub run_count: RunCount,
    /// PF-07: the stored run times, never more events than the counter.
    pub run_times: RunTimes,
    /// PF-08: file names and volume folders, broken ones kept with the
    /// position of the error.
    pub refs: Refs,
    /// PF-09: serial number and creation time of every volume, with the
    /// files and folders that lie on it.
    pub volumes: Volumes,
    /// "ok" or "anomalies".
    pub state: &'static str,
    /// Container findings first, then those of the file information.
    pub findings: Vec<Finding>,
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn anomaly(code: &'static str, text: String) -> Finding {
    Finding {
        kind: "anomaly",
        code,
        text,
    }
}

/// Picks the pattern for `version`; for 30 and 31 by the metrics offset.
fn choose(version: u32, metrics_offset: u32) -> (Option<&'static LayoutDef>, String) {
    let by_offset = |id1: &'static str, id2: &'static str| {
        let l = [id1, id2]
            .into_iter()
            .filter_map(layout)
            .find(|l| l.metrics_offset == metrics_offset);
        let text = match l {
            Some(l) => format!(
                "version {version}, metrics array from {metrics_offset} = 84 + {}",
                l.info_size
            ),
            None => format!("version {version}, metrics array from {metrics_offset}: no reference"),
        };
        (l, text)
    };
    match version {
        17 => (layout("v17"), "version 17".into()),
        23 => (layout("v23"), "version 23".into()),
        26 => (layout("v26"), "version 26".into()),
        30 => by_offset("v30_v1", "v30_v2"),
        31 => by_offset("v31", "v31"),
        _ => (None, format!("version {version} without a reference")),
    }
}

pub fn read(path: &Path) -> Result<Info> {
    let o = container::open(path)?;
    Ok(describe(o))
}

/// Describes an opened container; never fails, departures are findings.
pub fn describe(o: container::Opened) -> Info {
    let c = o.container;
    let scca = o.scca;
    let mut findings = c.findings;
    let len = scca.len() as u64;
    let version = c.scca.version;
    let mut sections = Vec::new();
    let metrics_offset = (scca.len() >= SCCA_HEADER + 4).then(|| u32_at(&scca, SCCA_HEADER));
    let (def, basis) = match metrics_offset {
        Some(m) => choose(version, m),
        None => (None, "no metrics array field".into()),
    };
    let mut out = None;
    let mut absent_reason = "layout_unknown";
    let mut other_variant = None;
    match def {
        None => findings.push(anomaly(
            "layout_unknown",
            format!("file information not read: {basis}"),
        )),
        Some(l) if scca.len() < SCCA_HEADER + l.info_size => {
            absent_reason = "info_truncated";
            findings.push(anomaly(
                "info_truncated",
                format!(
                    "reference {} requires {} B of file information, SCCA data is {} B",
                    l.id,
                    l.info_size,
                    scca.len()
                ),
            ))
        }
        Some(l) => {
            if metrics_offset != Some(l.metrics_offset) {
                findings.push(anomaly(
                    "metrics_offset_unexpected",
                    format!(
                        "metrics array from {}, reference {} expects {}",
                        metrics_offset.unwrap_or(0),
                        l.id,
                        l.metrics_offset
                    ),
                ));
            }
            let info = &scca[SCCA_HEADER..SCCA_HEADER + l.info_size];
            let fields: Vec<FieldValue> = l
                .fields
                .iter()
                .map(|d| {
                    let b = &info[d.offset..d.offset + d.size];
                    FieldValue {
                        name: d.name,
                        known: d.known,
                        file_offset: SCCA_HEADER + d.offset,
                        size: d.size,
                        value: match d.size {
                            4 => Some(u64::from(u32_at(b, 0))),
                            8 => Some(u64::from_le_bytes(b.try_into().unwrap())),
                            _ => None,
                        },
                        hex: b.iter().map(|x| format!("{x:02x}")).collect(),
                        nonzero: b.iter().any(|x| *x != 0),
                    }
                })
                .collect();
            let val = |n: &str| {
                fields
                    .iter()
                    .find(|x| x.name == n)
                    .and_then(|x| x.value)
                    .unwrap_or(0)
            };
            if version == 30 {
                // Cross-check with the content rule used by other readers:
                // a non-zero value at file information offset 120 means the
                // run count sits at 116 (variant 2).
                let other = if u32_at(info, 120) != 0 {
                    "v30_v2"
                } else {
                    "v30_v1"
                };
                if other != l.id {
                    other_variant = layout(other);
                    findings.push(Finding {
                        kind: "info",
                        code: "variant_cross_check",
                        text: format!(
                            "variant by metrics array offset: {}; the content rule (field 120 {}) would indicate {other}",
                            l.id,
                            if other == "v30_v2" { "nonzero" } else { "zero" }
                        ),
                    });
                }
            }
            let mut sec = |name, offset: u64, count: Option<u64>, entry: Option<u32>, size: u64| {
                let end = offset.saturating_add(size);
                let state = if size == 0 {
                    "empty"
                } else if end > len {
                    "out_of_bounds"
                } else {
                    "ok"
                };
                sections.push(Section {
                    name,
                    offset,
                    count,
                    entry_size: entry,
                    size,
                    end,
                    state,
                });
            };
            let (mc, cc, vc) = (
                val("metrics_count"),
                val("chains_count"),
                val("volumes_count"),
            );
            sec(
                "metrics",
                val("metrics_offset"),
                Some(mc),
                Some(l.metric_entry),
                mc * u64::from(l.metric_entry),
            );
            sec(
                "trace_chains",
                val("chains_offset"),
                Some(cc),
                Some(l.chain_entry),
                cc * u64::from(l.chain_entry),
            );
            sec(
                "filename_strings",
                val("strings_offset"),
                None,
                None,
                val("strings_size"),
            );
            sec(
                "volumes",
                val("volumes_offset"),
                Some(vc),
                Some(l.volume_entry),
                val("volumes_size"),
            );
            if l.has_hash_string {
                sec(
                    "hash_string",
                    val("hash_string_offset"),
                    None,
                    None,
                    val("hash_string_size"),
                );
            }
            if vc * u64::from(l.volume_entry) > val("volumes_size") {
                findings.push(anomaly(
                    "volumes_size_small",
                    format!(
                        "{vc} volume entries of {} B each do not fit in {} B",
                        l.volume_entry,
                        val("volumes_size")
                    ),
                ));
            }
            out = Some(LayoutOut {
                id: l.id,
                version: l.version,
                variant: l.variant,
                basis,
                source: l.source,
                info_offset: SCCA_HEADER,
                info_size: l.info_size,
                metric_entry: l.metric_entry,
                chain_entry: l.chain_entry,
                volume_entry: l.volume_entry,
                base: l.base,
                differences: differences(l),
                fields,
            });
        }
    }
    let info_end = out
        .as_ref()
        .map_or(SCCA_HEADER as u64, |l| (SCCA_HEADER + l.info_size) as u64);
    for s in &sections {
        if s.state == "out_of_bounds" {
            findings.push(anomaly(
                "section_out_of_bounds",
                format!(
                    "section {} from {} to {} extends beyond the SCCA data ({len} B)",
                    s.name, s.offset, s.end
                ),
            ));
        } else if s.state == "ok" && s.offset < info_end {
            findings.push(anomaly(
                "section_in_header",
                format!(
                    "section {} starts at {}, before the end of file information ({info_end})",
                    s.name, s.offset
                ),
            ));
        }
    }
    let mut live: Vec<&Section> = sections.iter().filter(|s| s.state == "ok").collect();
    live.sort_by_key(|s| (s.offset, s.end));
    for w in live.windows(2) {
        if w[1].offset < w[0].end {
            findings.push(anomaly(
                "section_overlap",
                format!(
                    "sections {} ({}–{}) and {} ({}–{}) overlap",
                    w[0].name, w[0].offset, w[0].end, w[1].name, w[1].offset, w[1].end
                ),
            ));
        }
    }
    let read = def.filter(|_| out.is_some());
    let compatibility = compat::for_file(version, read);
    let (run_count, run_findings) = runs::count(
        read,
        out.as_ref()
            .and_then(|l| l.fields.iter().find(|x| x.name == "run_count")),
        absent_reason,
        &scca,
        other_variant,
    );
    findings.extend(run_findings);
    let (run_times, time_findings) = times::times(read, &scca, &run_count);
    findings.extend(time_findings);
    let (refs, ref_findings) = refs::walk(out.as_ref(), &scca);
    findings.extend(ref_findings);
    let (volumes, volume_findings) = volumes::link(out.as_ref(), &scca, &refs);
    findings.extend(volume_findings);
    let state = if findings.iter().any(|f| f.kind == "anomaly") {
        "anomalies"
    } else {
        "ok"
    };
    Info {
        schema: SCHEMA,
        source: c.source,
        sha256: c.sha256,
        size: c.size,
        kind: c.kind,
        scca_sha256: c.scca_sha256,
        scca_size: len,
        version,
        executable: c.scca.executable.text,
        path_hash: c.scca.path_hash,
        layout: out,
        sections,
        compatibility,
        run_count,
        run_times,
        refs,
        volumes,
        state,
        findings,
    }
}

#[derive(Serialize)]
pub struct LayoutTable {
    pub id: &'static str,
    pub version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variant: Option<u8>,
    pub info_size: usize,
    pub metrics_offset: u32,
    pub metric_entry: u32,
    pub chain_entry: u32,
    pub volume_entry: u32,
    pub source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<&'static str>,
    pub fields: Vec<(&'static str, usize, usize, bool)>,
    pub differences: Vec<Difference>,
}

#[derive(Serialize)]
pub struct Layouts {
    pub schema: &'static str,
    pub layouts: Vec<LayoutTable>,
}

/// All patterns with their differences, for review and for the
/// independent reader of the Windows trial.
pub fn layouts() -> Layouts {
    Layouts {
        schema: LAYOUTS_SCHEMA,
        layouts: LAYOUTS
            .iter()
            .map(|l| LayoutTable {
                id: l.id,
                version: l.version,
                variant: l.variant,
                info_size: l.info_size,
                metrics_offset: l.metrics_offset,
                metric_entry: l.metric_entry,
                chain_entry: l.chain_entry,
                volume_entry: l.volume_entry,
                source: l.source,
                base: l.base,
                fields: l
                    .fields
                    .iter()
                    .map(|x| (x.name, x.offset, x.size, x.known))
                    .collect(),
                differences: differences(l),
            })
            .collect(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::prefetch::MAX_DECOMPRESSED;
    use crate::prefetch::container::tests::{mam, scca};

    /// Synthetic SCCA with consistent file information for `id`: sections
    /// laid out one after another, `runs` in the run counter and a
    /// non-zero marker in every unknown range.
    pub fn file(id: &str, name: &str, runs: u32) -> Vec<u8> {
        let l = layout(id).unwrap();
        let (mc, cc, vc) = (3u32, 5u32, 1u32);
        let metrics = l.metrics_offset;
        let chains = metrics + mc * l.metric_entry;
        let strings = chains + cc * l.chain_entry;
        let strings_size = 64u32;
        let volumes = strings + strings_size;
        let volumes_size = vc * l.volume_entry + 96;
        let hash = volumes + volumes_size;
        let hash_size = if l.has_hash_string { 16 } else { 0 };
        let total = (hash + hash_size) as usize;
        let mut b = scca(l.version, name, 0x1234_5678, total);
        b[SCCA_HEADER..SCCA_HEADER + l.info_size].fill(0);
        let put = |b: &mut Vec<u8>, n: &str, v: u32| {
            let d = l.fields.iter().find(|x| x.name == n).unwrap();
            let at = SCCA_HEADER + d.offset;
            b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        };
        for (n, v) in [
            ("metrics_offset", metrics),
            ("metrics_count", mc),
            ("chains_offset", chains),
            ("chains_count", cc),
            ("strings_offset", strings),
            ("strings_size", strings_size),
            ("volumes_offset", volumes),
            ("volumes_count", vc),
            ("volumes_size", volumes_size),
            ("run_count", runs),
        ] {
            put(&mut b, n, v);
        }
        if l.has_hash_string {
            put(&mut b, "hash_string_offset", hash);
            put(&mut b, "hash_string_size", hash_size);
        }
        // Variant 2 and version 31 carry "1" right after the run count.
        if matches!(id, "v30_v2" | "v31") {
            put(&mut b, "after_count_1", 1);
        }
        // PF-08: one name per metrics entry ("\V\A0".."\V\A2"), then zeros;
        // one volume "\V" with folders "\V\D0" and "\V\D1" and three NTFS
        // references (PF-09) after them.
        let (s, v) = (strings as usize, volumes as usize);
        b[s..s + strings_size as usize].fill(0);
        let me = l.metric_entry as usize;
        let ve = l.volume_entry as usize;
        let at16 = |b: &mut Vec<u8>, at: usize, t: &str| {
            for (i, u) in t.encode_utf16().enumerate() {
                b[at + 2 * i..at + 2 * i + 2].copy_from_slice(&u.to_le_bytes());
            }
        };
        for i in 0..mc as usize {
            let e = metrics as usize + i * me;
            b[e..e + me].fill(0);
            let (n, f) = if l.version == 17 { (8, 16) } else { (12, 20) };
            b[e + n..e + n + 4].copy_from_slice(&(i as u32 * 12).to_le_bytes());
            b[e + n + 4..e + n + 8].copy_from_slice(&5u32.to_le_bytes());
            b[e + f..e + f + 4].copy_from_slice(&0x200u32.to_le_bytes());
            if l.version != 17 {
                let r = 0x0003_0000_0000_0040u64 + i as u64;
                b[e + 24..e + 32].copy_from_slice(&r.to_le_bytes());
            }
            at16(&mut b, s + i * 12, &format!("\\V\\A{i}"));
        }
        b[v..v + volumes_size as usize].fill(0);
        for (o, x) in [
            (0, ve as u32),
            (4, 2),
            (16, 0x1234_abcd),
            (28, ve as u32 + 6),
            (32, 2),
        ] {
            b[v + o..v + o + 4].copy_from_slice(&u32::to_le_bytes(x));
        }
        b[v + 8..v + 16].copy_from_slice(&134_420_000_000_000_000u64.to_le_bytes());
        at16(&mut b, v + ve, "\\V");
        for d in 0..2 {
            let at = v + ve + 6 + d * 14;
            b[at..at + 2].copy_from_slice(&5u16.to_le_bytes());
            at16(&mut b, at + 2, &format!("\\V\\D{d}"));
        }
        let (r, header) = (ve + 40, if l.version == 17 { 8 } else { 16 });
        for (o, x) in [
            (20, r as u32),
            (24, header as u32 + 24),
            (r, if l.version == 17 { 1 } else { 3 }),
            (r + 4, 3),
        ] {
            b[v + o..v + o + 4].copy_from_slice(&u32::to_le_bytes(x));
        }
        for i in 0..3 {
            let at = v + r + header + i * 8;
            b[at..at + 8].copy_from_slice(&(0x0003_0000_0000_0040u64 + i as u64).to_le_bytes());
        }
        // As many run times as the counter allows, newest first, an hour
        // apart (PF-07).
        let t = l
            .fields
            .iter()
            .find(|x| x.name.starts_with("last_run"))
            .unwrap();
        let at = SCCA_HEADER + t.offset;
        for i in 0..(t.size / 8).min(runs as usize) {
            let v = 134_420_508_000_000_000u64 - i as u64 * 36_000_000_000;
            b[at + i * 8..at + i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    fn info(bytes: &[u8]) -> Info {
        describe(container::parse(bytes, "x.pf".into(), "h".into(), MAX_DECOMPRESSED).unwrap())
    }
    fn codes(i: &Info) -> Vec<&'static str> {
        i.findings.iter().map(|f| f.code).collect()
    }
    fn field<'a>(i: &'a Info, n: &str) -> &'a FieldValue {
        let l = i.layout.as_ref().unwrap();
        l.fields.iter().find(|x| x.name == n).unwrap()
    }

    #[test]
    fn patterns_cover_the_file_information_exactly() {
        for l in LAYOUTS {
            let mut at = 0;
            for x in l.fields {
                assert_eq!(x.offset, at, "{} {}", l.id, x.name);
                at += x.size;
            }
            assert_eq!(at, l.info_size, "{}", l.id);
            assert_eq!(l.metrics_offset as usize, SCCA_HEADER + l.info_size);
            let mut names: Vec<_> = l.fields.iter().map(|x| x.name).collect();
            names.sort();
            names.dedup();
            assert_eq!(names.len(), l.fields.len(), "{}", l.id);
        }
    }

    #[test]
    fn version_30_variants_and_31_are_separate() {
        let v1 = info(&file("v30_v1", "A.EXE", 7));
        let v2 = info(&file("v30_v2", "A.EXE", 7));
        let v31 = info(&file("v31", "A.EXE", 7));
        for (i, id, off) in [
            (&v1, "v30_v1", 84 + 124),
            (&v2, "v30_v2", 84 + 116),
            (&v31, "v31", 84 + 116),
        ] {
            assert_eq!(i.state, "ok", "{id} {:?}", i.findings);
            assert_eq!(i.layout.as_ref().unwrap().id, id);
            let r = field(i, "run_count");
            assert_eq!((r.file_offset, r.value), (off, Some(7)), "{id}");
            assert_eq!(i.sections.len(), 5);
            assert!(i.sections.iter().all(|s| s.state == "ok"));
        }
        assert_eq!(v1.layout.as_ref().unwrap().variant, Some(1));
        assert_eq!(v2.layout.as_ref().unwrap().variant, Some(2));
        assert_eq!(v31.layout.as_ref().unwrap().variant, None);
        // Variant 2 against variant 1: exactly the fields libscca marks.
        let d: Vec<_> = v2
            .layout
            .as_ref()
            .unwrap()
            .differences
            .iter()
            .map(|d| (d.field, d.change, d.base_offset, d.offset))
            .collect();
        assert_eq!(
            d,
            [
                ("after_runs", "resized", Some(108), Some(108)),
                ("run_count", "moved", Some(124), Some(116)),
                ("after_count_1", "moved", Some(128), Some(120)),
                ("after_count_2", "moved", Some(132), Some(124)),
                ("hash_string_offset", "moved", Some(136), Some(128)),
                ("hash_string_size", "moved", Some(140), Some(132)),
                ("tail", "moved", Some(144), Some(136)),
            ]
        );
        // 31 against 30 variant 2: no field differs, said explicitly.
        let l31 = v31.layout.as_ref().unwrap();
        assert_eq!(l31.base, Some("v30_v2"));
        assert!(l31.differences.is_empty());
        assert!(l31.source.contains("to be confirmed"));
        // Version 30 variant 1 against 26: the hash string fields.
        let d = differences(layout("v30_v1").unwrap());
        let added: Vec<_> = d
            .iter()
            .filter(|d| d.change == "added")
            .map(|d| d.field)
            .collect();
        assert_eq!(added, ["hash_string_offset", "hash_string_size"]);
        // The same bytes read as version 31 and as 30: same values, other ids.
        let mut as30 = file("v31", "A.EXE", 7);
        as30[0..4].copy_from_slice(&30u32.to_le_bytes());
        let i = info(&as30);
        assert_eq!(i.layout.as_ref().unwrap().id, "v30_v2");
        assert_eq!(field(&i, "run_count").value, Some(7));
    }

    #[test]
    fn unknown_variant_is_not_guessed() {
        let mut b = file("v30_v1", "A.EXE", 2);
        b[84..88].copy_from_slice(&300u32.to_le_bytes());
        let i = info(&b);
        assert!(i.layout.is_none());
        assert!(i.sections.is_empty());
        assert_eq!(codes(&i), ["layout_unknown"]);
        // Version 31 with the variant 1 offset: not described, not guessed.
        let mut b = file("v30_v1", "A.EXE", 2);
        b[0..4].copy_from_slice(&31u32.to_le_bytes());
        let i = info(&b);
        assert!(i.layout.is_none());
        assert_eq!(codes(&i), ["layout_unknown"]);
        // Unknown version: the container finding and no pattern.
        let mut b = file("v31", "A.EXE", 2);
        b[0..4].copy_from_slice(&32u32.to_le_bytes());
        let i = info(&b);
        assert_eq!(codes(&i), ["unknown_version", "layout_unknown"]);
    }

    #[test]
    fn content_rule_disagreement_is_reported() {
        let mut b = file("v30_v1", "A.EXE", 2);
        b[84 + 120..84 + 124].copy_from_slice(&1u32.to_le_bytes());
        let i = info(&b);
        assert_eq!(i.layout.as_ref().unwrap().id, "v30_v1");
        assert_eq!(codes(&i), ["variant_cross_check", "run_count_alternative"]);
        assert_eq!(i.state, "ok");
        let mut b = file("v30_v2", "A.EXE", 2);
        b[84 + 120..84 + 124].fill(0);
        let i = info(&b);
        assert_eq!(codes(&i), ["variant_cross_check", "run_count_alternative"]);
        assert!(i.findings[0].text.contains("v30_v1"));
    }

    #[test]
    fn sections_are_checked_against_the_data() {
        let base = file("v31", "A.EXE", 1);
        // Strings beyond the end.
        let mut b = base.clone();
        b[84 + 20..84 + 24].copy_from_slice(&0x7fff_0000u32.to_le_bytes());
        let i = info(&b);
        assert!(
            codes(&i).contains(&"section_out_of_bounds"),
            "{:?}",
            codes(&i)
        );
        // Counts that overflow 32 bits do not wrap.
        let mut b = base.clone();
        b[84 + 4..84 + 8].copy_from_slice(&u32::MAX.to_le_bytes());
        let i = info(&b);
        let m = &i.sections[0];
        assert_eq!(m.size, u64::from(u32::MAX) * 32);
        assert_eq!(m.state, "out_of_bounds");
        // Chains pointing into the file information.
        let mut b = base.clone();
        b[84 + 8..84 + 12].copy_from_slice(&100u32.to_le_bytes());
        assert!(codes(&info(&b)).contains(&"section_in_header"));
        // Strings over the volumes.
        let mut b = base.clone();
        let v = u32_at(&b, 84 + 24);
        b[84 + 16..84 + 20].copy_from_slice(&(v - 8).to_le_bytes());
        assert!(codes(&info(&b)).contains(&"section_overlap"));
        // Too many volumes for the declared size.
        let mut b = base.clone();
        b[84 + 28..84 + 32].copy_from_slice(&9u32.to_le_bytes());
        assert!(codes(&info(&b)).contains(&"volumes_size_small"));
        // Empty strings section is not out of bounds.
        let mut b = base;
        b[84 + 20..84 + 24].fill(0);
        let i = info(&b);
        assert_eq!(i.sections[2].state, "empty");
    }

    #[test]
    fn short_file_information_is_reported() {
        let mut b = file("v30_v2", "A.EXE", 1);
        b.truncate(200);
        b[12..16].copy_from_slice(&200u32.to_le_bytes());
        let i = info(&b);
        assert!(i.layout.is_none());
        assert_eq!(codes(&i), ["info_truncated"]);
        let b = scca(30, "A.EXE", 1, 86);
        assert_eq!(b.len(), 86);
        let i = info(&b);
        assert_eq!(codes(&i), ["layout_unknown"]);
    }

    #[test]
    fn older_versions_and_compressed_input() {
        for (id, v, off) in [
            ("v17", 17, 84 + 60),
            ("v23", 23, 84 + 68),
            ("v26", 26, 84 + 124),
        ] {
            let i = info(&file(id, "OLD.EXE", 4));
            assert_eq!(i.state, "ok", "{id} {:?}", i.findings);
            assert_eq!(i.version, v);
            assert_eq!(field(&i, "run_count").file_offset, off);
            assert_eq!(i.sections.len(), 4, "{id}: no hash string");
        }
        let mut b = file("v26", "OLD.EXE", 4);
        b[84..88].copy_from_slice(&296u32.to_le_bytes());
        let i = info(&b);
        assert_eq!(i.layout.as_ref().unwrap().id, "v26");
        assert!(codes(&i).contains(&"metrics_offset_unexpected"));
        let plain = file("v31", "NOTEPAD.EXE", 12);
        let i = info(&mam(&plain, None));
        assert_eq!(i.kind, "compressed_mam");
        assert_eq!(i.layout.as_ref().unwrap().id, "v31");
        assert_eq!(field(&i, "run_count").value, Some(12));
        assert_eq!(i.executable.as_deref(), Some("NOTEPAD.EXE"));
        assert_eq!(i.state, "ok", "{:?}", i.findings);
        let t = layouts();
        assert_eq!(t.layouts.len(), 6);
        let j = serde_json::to_string(&t).unwrap();
        assert!(j.contains("\"difiro.pf-layouts/1\""));
    }
}
