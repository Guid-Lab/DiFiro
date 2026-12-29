//! PF-04. Compatibility of every file information pattern: an explicit
//! result and the documented limits, so a reader never has to guess how
//! far the values of an old version were checked.
//!
//! The result says what DiFiro checked, not what the format allows. The
//! lab has only Windows 11 (VM 112): patterns of Windows XP, Vista, 7, 8
//! and early Windows 10 are checked on synthetic samples (unit tests and
//! the independent PowerShell generator of the PF batch trial), built from
//! the libscca description (commit 3d7f0b9). Only facts are used.
use super::info::{self, LayoutDef};
use serde::Serialize;

pub const SCHEMA: &str = "difiro.pf-compat/1";

/// Checked on files written by Windows 11 in the lab (PF batch trial).
pub const WINDOWS_LAB: &str = "windows_lab";
/// Checked only on synthetic samples; no Windows of that build in the lab.
pub const SYNTHETIC_ONLY: &str = "synthetic_only";
/// No pattern: the fields are not read.
pub const UNSUPPORTED: &str = "unsupported";

#[derive(Serialize, Clone, Copy, PartialEq, Debug)]
pub struct Limit {
    pub code: &'static str,
    pub text: &'static str,
}

const fn l(code: &'static str, text: &'static str) -> Limit {
    Limit { code, text }
}

const NOT_COMPRESSED: Limit = l(
    "not_compressed_by_windows",
    "This Windows generation does not compress Prefetch files; this version in a MAM container gets the compressed_old_version note.",
);
const SINGLE_LAST_RUN: Limit = l(
    "single_last_run",
    "The format records one last run time; earlier runs cannot be reconstructed from this file.",
);
const RAW_VALUES: Limit = l(
    "values_raw",
    "Counter, times, names and volumes shown raw; PF-06 to PF-09 give them meaning.",
);

#[derive(Serialize, Debug)]
pub struct Entry {
    pub layout: &'static str,
    pub version: u32,
    pub systems: &'static str,
    pub windows_compresses: bool,
    pub result: &'static str,
    pub basis: &'static str,
    pub limits: &'static [Limit],
}

pub static ENTRIES: &[Entry] = &[
    Entry {
        layout: "v17",
        version: 17,
        systems: "Windows XP, Windows Server 2003",
        windows_compresses: false,
        result: SYNTHETIC_ONLY,
        basis: "synthetic samples based on libscca; the lab has no Windows XP or Server 2003",
        limits: &[
            SINGLE_LAST_RUN,
            l(
                "metric_without_file_reference",
                "Metrics entry is 20 B, without a reference to the file's MFT record (from version 23 the entry is 32 B).",
            ),
            l(
                "volume_entry_40",
                "Volume entry is 40 B, unlike versions 23 and 26 (104 B) and 30 and 31 (96 B).",
            ),
            NOT_COMPRESSED,
            RAW_VALUES,
        ],
    },
    Entry {
        layout: "v23",
        version: 23,
        systems: "Windows Vista, Windows 7",
        windows_compresses: false,
        result: SYNTHETIC_ONLY,
        basis: "synthetic samples based on libscca; the lab has no Windows Vista or 7",
        limits: &[SINGLE_LAST_RUN, NOT_COMPRESSED, RAW_VALUES],
    },
    Entry {
        layout: "v26",
        version: 26,
        systems: "Windows 8, Windows 8.1, Windows Server 2012",
        windows_compresses: false,
        result: SYNTHETIC_ONLY,
        basis: "synthetic samples based on libscca; the lab has no Windows 8 or 8.1",
        limits: &[
            l(
                "last_runs_eight",
                "Up to 8 run times (64 B); older runs are not recorded, empty slots are zeros.",
            ),
            NOT_COMPRESSED,
            RAW_VALUES,
        ],
    },
    Entry {
        layout: "v30_v1",
        version: 30,
        systems: "Windows 10 (early releases)",
        windows_compresses: true,
        result: SYNTHETIC_ONLY,
        basis: "synthetic samples based on libscca; lab Windows 11 writes variant 2 or version 31",
        limits: &[
            l(
                "variant_by_metrics_offset",
                "Variant recognized by the metrics array offset (304); the content rule appears only as the variant_cross_check note.",
            ),
            RAW_VALUES,
        ],
    },
    Entry {
        layout: "v30_v2",
        version: 30,
        systems: "Windows 10, Windows 11",
        windows_compresses: true,
        result: WINDOWS_LAB,
        basis: "C:\\Windows\\Prefetch files from Windows 11 in VM 112 against an independent read in PowerShell (PF batch test)",
        limits: &[
            l(
                "variant_by_metrics_offset",
                "Variant recognized by the metrics array offset (296); the content rule appears only as the variant_cross_check note.",
            ),
            RAW_VALUES,
        ],
    },
    Entry {
        layout: "v31",
        version: 31,
        systems: "Windows 11 (24H2 and later)",
        windows_compresses: true,
        result: WINDOWS_LAB,
        basis: "C:\\Windows\\Prefetch files from Windows 11 in VM 112 against an independent read in PowerShell (PF batch test)",
        limits: &[
            l(
                "pattern_from_30_v2",
                "Reference taken from libscca 0.0.22 as equal to 30 variant 2; only a test on Windows 11 files will confirm the match.",
            ),
            RAW_VALUES,
        ],
    },
];

pub fn entry(layout: &str) -> Option<&'static Entry> {
    ENTRIES.iter().find(|e| e.layout == layout)
}

/// The compatibility of one described file.
#[derive(Serialize, PartialEq, Debug)]
pub struct FileCompat {
    pub version: u32,
    pub systems: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layout: Option<&'static str>,
    pub result: &'static str,
    pub basis: String,
    pub limits: Vec<Limit>,
}

/// `layout` is the pattern chosen for the file, if any.
pub fn for_file(version: u32, layout: Option<&LayoutDef>) -> FileCompat {
    let systems = super::container::version_name(version);
    match layout.and_then(|l| entry(l.id)) {
        Some(e) => FileCompat {
            version,
            systems: e.systems,
            layout: Some(e.layout),
            result: e.result,
            basis: e.basis.into(),
            limits: e.limits.to_vec(),
        },
        None => FileCompat {
            version,
            systems,
            layout: None,
            result: UNSUPPORTED,
            basis: format!("version {version} without a matching reference; fields were not read"),
            limits: Vec::new(),
        },
    }
}

#[derive(Serialize)]
pub struct Table {
    pub schema: &'static str,
    pub entries: &'static [Entry],
}

pub fn table() -> Table {
    Table {
        schema: SCHEMA,
        entries: ENTRIES,
    }
}

/// Every pattern has exactly one entry and the other way round.
pub fn covers_all_layouts() -> bool {
    info::LAYOUTS.len() == ENTRIES.len()
        && info::LAYOUTS
            .iter()
            .all(|l| entry(l.id).is_some_and(|e| e.version == l.version))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prefetch::MAX_DECOMPRESSED;
    use crate::prefetch::container::tests::mam;
    use crate::prefetch::container::{self, SCCA_HEADER};
    use crate::prefetch::info::{Info, describe, layout};

    fn info(bytes: &[u8]) -> Info {
        describe(container::parse(bytes, "x.pf".into(), "h".into(), MAX_DECOMPRESSED).unwrap())
    }
    fn put32(b: &mut [u8], at: usize, v: u32) {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], at: usize, v: u64) {
        b[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn value(i: &Info, n: &str) -> (usize, Option<u64>) {
        let f = i
            .layout
            .as_ref()
            .unwrap()
            .fields
            .iter()
            .find(|x| x.name == n);
        let f = f.unwrap();
        (f.file_offset, f.value)
    }

    /// Sample of an old version written with literal offsets from the
    /// libscca description, not from the pattern table, so a wrong entry in
    /// the table shows as a wrong value.
    struct Old {
        version: u32,
        metrics: u32,
        metric_entry: u32,
        chain_entry: u32,
        volume_entry: u32,
        last_run_at: usize,
        last_run_len: usize,
        run_count_at: usize,
    }

    const V17: Old = Old {
        version: 17,
        metrics: 152,
        metric_entry: 20,
        chain_entry: 12,
        volume_entry: 40,
        last_run_at: 120,
        last_run_len: 1,
        run_count_at: 144,
    };
    const V23: Old = Old {
        version: 23,
        metrics: 240,
        metric_entry: 32,
        chain_entry: 12,
        volume_entry: 104,
        last_run_at: 128,
        last_run_len: 1,
        run_count_at: 152,
    };
    const V26: Old = Old {
        version: 26,
        metrics: 304,
        metric_entry: 32,
        chain_entry: 12,
        volume_entry: 104,
        last_run_at: 128,
        last_run_len: 8,
        run_count_at: 208,
    };

    const TIME: u64 = 0x01d0_a1b2_c3d4_e5f6;

    fn sample(o: &Old, runs: u32) -> Vec<u8> {
        let (mc, cc, vc) = (2u32, 4u32, 1u32);
        let chains = o.metrics + mc * o.metric_entry;
        let strings = chains + cc * o.chain_entry;
        let volumes = strings + 48;
        let volumes_size = vc * o.volume_entry + 24;
        let total = (volumes + volumes_size) as usize;
        let mut b = container::tests::scca(o.version, "STARY.EXE", 0x0bad_cafe, total);
        b[SCCA_HEADER..o.metrics as usize].fill(0);
        for (at, v) in [
            (84, o.metrics),
            (88, mc),
            (92, chains),
            (96, cc),
            (100, strings),
            (104, 48),
            (108, volumes),
            (112, vc),
            (116, volumes_size),
        ] {
            put32(&mut b, at, v);
        }
        for k in 0..o.last_run_len {
            put64(&mut b, o.last_run_at + 8 * k, TIME - k as u64);
        }
        put32(&mut b, o.run_count_at, runs);
        // PF-08/PF-09: names "\V\S0" and "\V\S1" (filename strings, 16 B
        // apart), one volume with device path "\V", so both names lie on it,
        // and no folders; offsets from libscca.
        let (s, v) = (strings as usize, volumes as usize);
        b[o.metrics as usize..chains as usize].fill(0);
        b[s..s + 48].fill(0);
        b[v..v + volumes_size as usize].fill(0);
        let name_at = if o.version == 17 { 8 } else { 12 };
        for i in 0..mc as usize {
            let e = o.metrics as usize + i * o.metric_entry as usize;
            put32(&mut b, e + name_at, i as u32 * 16);
            put32(&mut b, e + name_at + 4, 5);
            for (k, c) in format!("\\V\\S{i}").encode_utf16().enumerate() {
                b[s + i * 16 + 2 * k..s + i * 16 + 2 * k + 2].copy_from_slice(&c.to_le_bytes());
            }
        }
        put32(&mut b, v, o.volume_entry);
        put32(&mut b, v + 4, 2);
        let p = v + o.volume_entry as usize;
        b[p..p + 4].copy_from_slice(&[0x5c, 0, 0x56, 0]);
        b
    }

    #[test]
    fn every_pattern_has_one_explicit_result() {
        assert!(covers_all_layouts());
        for e in ENTRIES {
            assert!(
                [WINDOWS_LAB, SYNTHETIC_ONLY].contains(&e.result),
                "{}",
                e.layout
            );
            assert!(!e.basis.is_empty() && !e.limits.is_empty(), "{}", e.layout);
            let l = layout(e.layout).unwrap();
            // Windows compresses from version 30 on, as the container says.
            assert_eq!(e.windows_compresses, l.version >= 30, "{}", e.layout);
            let codes: Vec<_> = e.limits.iter().map(|x| x.code).collect();
            let mut d = codes.clone();
            d.sort();
            d.dedup();
            assert_eq!(d.len(), codes.len(), "{}", e.layout);
        }
        // 17, 23 and 26: synthetic samples only, stated with the reason.
        for id in ["v17", "v23", "v26"] {
            let e = entry(id).unwrap();
            assert_eq!(e.result, SYNTHETIC_ONLY);
            assert!(e.basis.contains("the lab has no"), "{id}");
            assert!(e.limits.contains(&NOT_COMPRESSED), "{id}");
        }
        // Limits that name entry sizes agree with the pattern table.
        let v17 = layout("v17").unwrap();
        assert_eq!((v17.metric_entry, v17.volume_entry), (20, 40));
        assert_eq!(layout("v23").unwrap().metric_entry, 32);
        assert_eq!(layout("v23").unwrap().volume_entry, 104);
        assert_eq!(layout("v30_v2").unwrap().volume_entry, 96);
        let j = serde_json::to_string(&table()).unwrap();
        assert!(j.contains("\"difiro.pf-compat/1\""));
    }

    #[test]
    fn samples_of_versions_17_23_26_read_with_literal_offsets() {
        for (o, id) in [(&V17, "v17"), (&V23, "v23"), (&V26, "v26")] {
            let i = info(&sample(o, 9));
            assert_eq!(i.state, "ok", "{id} {:?}", i.findings);
            let l = i.layout.as_ref().unwrap();
            assert_eq!(l.id, id);
            assert_eq!(
                (l.metric_entry, l.chain_entry, l.volume_entry),
                (o.metric_entry, o.chain_entry, o.volume_entry),
                "{id}"
            );
            assert_eq!(value(&i, "run_count"), (o.run_count_at, Some(9)), "{id}");
            let name = if o.last_run_len == 1 {
                "last_run"
            } else {
                "last_runs"
            };
            let f = l.fields.iter().find(|x| x.name == name).unwrap();
            assert_eq!((f.file_offset, f.size), (o.last_run_at, 8 * o.last_run_len));
            let want: String = (0..o.last_run_len)
                .flat_map(|k| (TIME - k as u64).to_le_bytes())
                .map(|x| format!("{x:02x}"))
                .collect();
            assert_eq!(f.hex, want, "{id}");
            assert_eq!(i.executable.as_deref(), Some("STARY.EXE"));
            assert_eq!(i.sections.len(), 4, "{id}: no hash string");
            assert!(i.sections.iter().all(|s| s.state == "ok"), "{id}");
            let c = &i.compatibility;
            assert_eq!(
                (c.version, c.layout, c.result),
                (o.version, Some(id), SYNTHETIC_ONLY)
            );
            assert!(c.limits.iter().any(|x| x.code == "values_raw"));
            // A zero run counter is a value, not a missing field.
            assert_eq!(value(&info(&sample(o, 0)), "run_count").1, Some(0));
        }
        // Only 17 and 23 have a single last run time.
        assert!(entry("v17").unwrap().limits.contains(&SINGLE_LAST_RUN));
        assert!(entry("v23").unwrap().limits.contains(&SINGLE_LAST_RUN));
        assert!(!entry("v26").unwrap().limits.contains(&SINGLE_LAST_RUN));
    }

    #[test]
    fn departures_of_old_versions_stay_visible() {
        // Compressed old version: read, but marked as not from Windows.
        let i = info(&mam(&sample(&V23, 5), None));
        assert_eq!(i.kind, "compressed_mam");
        assert_eq!(value(&i, "run_count").1, Some(5));
        assert!(
            i.findings
                .iter()
                .any(|f| f.code == "compressed_old_version")
        );
        assert_eq!(i.state, "anomalies");
        assert_eq!(i.compatibility.result, SYNTHETIC_ONLY);
        // Version 17 numbers with the version 23 sizes: not taken for 23.
        let mut b = sample(&V17, 3);
        put32(&mut b, 0, 23);
        let i = info(&b);
        assert_eq!(i.layout.as_ref().unwrap().id, "v23");
        assert!(
            i.findings
                .iter()
                .any(|f| f.code == "metrics_offset_unexpected")
        );
        // Version 26 cut inside the file information.
        let mut b = sample(&V26, 3);
        b.truncate(250);
        put32(&mut b, 12, 250);
        let i = info(&b);
        assert!(i.layout.is_none());
        assert_eq!(i.compatibility.result, UNSUPPORTED);
        assert!(i.findings.iter().any(|f| f.code == "info_truncated"));
        // Unknown version between the known ones: no pattern, no guess.
        let mut b = sample(&V23, 3);
        put32(&mut b, 0, 24);
        let i = info(&b);
        assert!(i.layout.is_none());
        let c = &i.compatibility;
        assert_eq!((c.version, c.layout, c.result), (24, None, UNSUPPORTED));
        assert!(c.limits.is_empty());
        assert!(c.basis.contains("version 24"));
    }
}
