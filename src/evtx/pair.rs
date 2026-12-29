//! EV-02: the same events in a copy of the original log file and in an
//! export of that log, each record kept with two references that say how
//! it was acquired.
//!
//! Two ways of acquiring a Windows event log are kept apart:
//! - `original_copy`: the file from `%SystemRoot%\System32\winevt\Logs`
//!   copied byte for byte (raw copy, VSS or a copy of a closed log);
//! - `export`: a new file written by the Event Log service through
//!   `EvtExportLog` (`wevtutil epl`, "Save All Events As").
//!
//! The export is a new file, so its chunks, templates and record offsets
//! need not match the original; an exact copy of the original is not an
//! export, so two byte-identical files are refused. A record is identified
//! in both files by its event, not by its bytes: EventRecordID (the header
//! number when the event has none), provider, event id with qualifiers and
//! TimeCreated. The rendered event XML gives the content hash; the same
//! identity with another content is an anomaly. Nothing is merged: every
//! pair lists the file, chunk, offset and record hash of both sides.
//!
//! Sources: Microsoft Learn, "EvtExportLog function (winevt.h)" and
//! "wevtutil" (export-log); format as in `mod.rs`.
use super::binxml;
use super::report::{FINDINGS_SHOWN, decode_record};
use super::system::SystemFields;
use super::{Finding, Keep, scan_with};
use crate::{Error, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, btree_map::Entry};
use std::path::Path;

pub const PAIR_SCHEMA: &str = "difiro.ev-pair/1";
pub const ORIGINAL: &str = "original_copy";
pub const EXPORT: &str = "export";
/// Pairs listed without `--all`.
pub const PAIRS_SHOWN: usize = 1000;
/// Identity of a record, written into every report.
pub const IDENTITY: &str = "EventRecordID (or the number from the record header), provider, EventID with Qualifiers, TimeCreated";

/// Where one side of a pair lies.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct RecordRef {
    pub acquisition: &'static str,
    pub chunk: u64,
    /// Offset of the record in its file.
    pub offset: u64,
    /// Number from the record header.
    pub header_record_id: u64,
    pub size: u32,
    /// SHA-256 of the record bytes as stored in this file.
    pub record_sha256: String,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Pair {
    pub record_id: u64,
    /// "event" when EventRecordID was read, "header" otherwise.
    pub record_id_source: &'static str,
    pub provider: String,
    pub event_id: Option<u32>,
    pub time_created: Option<String>,
    pub channel: Option<String>,
    pub computer: Option<String>,
    /// "paired", "content_differs", "original_only" or "export_only".
    pub state: &'static str,
    /// SHA-256 of the rendered event XML on each side.
    pub original_content_sha256: Option<String>,
    pub export_content_sha256: Option<String>,
    pub original: Option<RecordRef>,
    pub export: Option<RecordRef>,
    /// True when the record bytes are identical, not only the event.
    pub bytes_identical: bool,
}

/// One file of the pair.
#[derive(Serialize, Debug, Clone)]
pub struct Side {
    pub acquisition: &'static str,
    pub source: String,
    pub sha256: String,
    pub size: u64,
    pub header_state: &'static str,
    /// Header flags as stored (dirty 0x1, full 0x2); described, not judged.
    pub header_flags: u32,
    pub dirty: bool,
    pub record_state: &'static str,
    pub records: usize,
    pub undecoded: usize,
    /// Records that repeat an identity already seen in the same file.
    pub duplicates: usize,
    pub first_record_id: Option<u64>,
    pub last_record_id: Option<u64>,
    pub channels: BTreeMap<String, usize>,
}

#[derive(Serialize, Debug)]
pub struct PairReport {
    pub schema: &'static str,
    pub identity: &'static str,
    pub original: Side,
    pub export: Side,
    pub paired: usize,
    pub content_differs: usize,
    pub original_only: usize,
    pub export_only: usize,
    /// Pairs whose record bytes are identical too.
    pub bytes_identical: usize,
    /// For each file: paired + content_differs + only + undecoded +
    /// duplicates == records.
    pub sum_matches: bool,
    pub pairs_total: usize,
    pub pairs: Vec<Pair>,
    pub findings_total: usize,
    pub findings: Vec<Finding>,
    pub state: &'static str,
}

pub fn code_text(code: &str) -> &'static str {
    match code {
        "pair_same_file" => {
            "original and export are the same path; a pair requires two acquisitions"
        }
        "pair_identical_files" => {
            "both files have the same SHA-256; an export is a new file, so these are two copies of one acquisition, not an original–export pair"
        }
        "pair_content_differs" => {
            "the same record (number, provider, EventID, time) has different event content in the export than in the original copy"
        }
        "pair_key_duplicate" => {
            "the same event identity occurs more than once in one file; the second record was not paired"
        }
        "pair_records_undecoded" => {
            "records cannot be decoded, so they have no identity and were not paired"
        }
        "pair_no_common_records" => {
            "no record occurs in both files; this is probably not an export of the same log"
        }
        "pair_original_only" => {
            "records only in the original copy (export with a query or time range, or made earlier)"
        }
        "pair_export_only" => {
            "records only in the export (added after the copy or overwritten in the original before the copy)"
        }
        "pair_bytes_differ" => {
            "an export writes records anew; the same event content has different record bytes here, which is expected"
        }
        "pair_file_anomalies" => {
            "one of the files has layout anomalies (see ev-chunks and ev-records)"
        }
        _ => "",
    }
}

type Key = (u64, String, Option<u32>, Option<String>);

struct Item {
    key: Key,
    pair: Pair,
    content: Option<[u8; 32]>,
    record_hash: [u8; 32],
}

struct Read {
    side: Side,
    items: Vec<Item>,
    findings: Vec<Finding>,
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// Reads one file: every decoded record with its identity. Undecoded
/// records are counted and named, never paired.
fn read(path: &Path, acquisition: &'static str) -> Result<Read> {
    let mut items = Vec::new();
    let mut undecoded = 0usize;
    let mut findings = Vec::new();
    let mut total = 0usize;
    let mut channels: BTreeMap<String, usize> = BTreeMap::new();
    let (mut first, mut last): (Option<u64>, Option<u64>) = (None, None);
    let scan = scan_with(path, Keep::None, &mut |c, chunk, recs| {
        for r in recs {
            total += 1;
            let pos = r.offset.saturating_sub(chunk.offset) as usize;
            let bytes = c.get(pos..pos + r.size as usize).unwrap_or(&[]);
            let d = decode_record(c, chunk, r);
            let parsed = d.nodes.as_deref().and_then(|n| {
                binxml::root_element(n)
                    .and_then(SystemFields::read)
                    .map(|(f, _)| (f, binxml::to_xml(n)))
            });
            let Some((f, xml)) = parsed else {
                undecoded += 1;
                if undecoded <= FINDINGS_SHOWN {
                    findings.push(Finding::anomaly(
                        "pair_records_undecoded",
                        format!(
                            "{acquisition}: record {} (chunk {}, offset {}) has no event identity",
                            r.id, r.chunk, r.offset
                        ),
                    ));
                }
                continue;
            };
            let (record_id, record_id_source) = match f.record_id {
                Some(x) => (x, "event"),
                None => (r.id, "header"),
            };
            first = Some(first.map_or(record_id, |x| x.min(record_id)));
            last = Some(last.map_or(record_id, |x| x.max(record_id)));
            *channels
                .entry(f.channel.clone().unwrap_or_else(|| "-".into()))
                .or_default() += 1;
            let provider = f.provider_label();
            let event_id = f.full_id();
            let record_hash = sha(bytes);
            let rref = RecordRef {
                acquisition,
                chunk: r.chunk,
                offset: r.offset,
                header_record_id: r.id,
                size: r.size,
                record_sha256: super::hex(&record_hash),
            };
            let content = sha(xml.as_bytes());
            items.push(Item {
                key: (
                    record_id,
                    provider.clone(),
                    event_id,
                    f.time_created.clone(),
                ),
                pair: Pair {
                    record_id,
                    record_id_source,
                    provider,
                    event_id,
                    time_created: f.time_created.clone(),
                    channel: f.channel.clone(),
                    computer: f.computer.clone(),
                    state: if acquisition == ORIGINAL {
                        "original_only"
                    } else {
                        "export_only"
                    },
                    original_content_sha256: None,
                    export_content_sha256: None,
                    original: None,
                    export: None,
                    bytes_identical: false,
                },
                content: Some(content),
                record_hash,
            });
            let it = items.last_mut().unwrap();
            let hexed = Some(super::hex(&content));
            if acquisition == ORIGINAL {
                it.pair.original = Some(rref);
                it.pair.original_content_sha256 = hexed;
            } else {
                it.pair.export = Some(rref);
                it.pair.export_content_sha256 = hexed;
            }
        }
    })?;
    if undecoded > FINDINGS_SHOWN {
        findings.push(Finding::anomaly(
            "pair_records_undecoded",
            format!(
                "{acquisition}: … and {} more records without identity",
                undecoded - FINDINGS_SHOWN
            ),
        ));
    }
    let record_state = scan.record_state();
    Ok(Read {
        side: Side {
            acquisition,
            source: scan.source,
            sha256: scan.sha256,
            size: scan.size,
            header_state: scan.header.state,
            header_flags: scan.header.flags,
            dirty: scan.header.dirty,
            record_state,
            records: total,
            undecoded,
            duplicates: 0,
            first_record_id: first,
            last_record_id: last,
            channels,
        },
        items,
        findings,
    })
}

/// Same path, also through `..` or a link, when both can be resolved.
fn same_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

/// EV-02 over a copy of the original log and an export of it. `all`
/// lists every pair and every finding.
pub fn pair(original: &Path, export: &Path, all: bool) -> Result<PairReport> {
    if same_path(original, export) {
        return Err(Error::Invalid(format!(
            "EV [pair_same_file]: {}",
            code_text("pair_same_file")
        )));
    }
    let o = read(original, ORIGINAL)?;
    let e = read(export, EXPORT)?;
    if o.side.sha256 == e.side.sha256 {
        return Err(Error::Invalid(format!(
            "EV [pair_identical_files]: {} ({})",
            code_text("pair_identical_files"),
            o.side.sha256
        )));
    }
    let (mut oside, mut eside) = (o.side, e.side);
    let mut findings = Vec::new();
    findings.extend(o.findings);
    findings.extend(e.findings);
    let mut dup_findings = Vec::new();
    let mut dup = |side: &'static str, p: &Pair, n: &mut usize| {
        *n += 1;
        let r = if side == ORIGINAL {
            &p.original
        } else {
            &p.export
        };
        let r = r.as_ref().unwrap();
        dup_findings.push(Finding::anomaly(
            "pair_key_duplicate",
            format!(
                "{side}: record {} (chunk {}, offset {}) repeats event {} {} {:?}",
                r.header_record_id, r.chunk, r.offset, p.record_id, p.provider, p.event_id
            ),
        ));
    };
    // The original side, keyed by identity; a repeated key is not paired.
    let mut map: BTreeMap<Key, Item> = BTreeMap::new();
    let mut odup = 0usize;
    for it in o.items {
        match map.entry(it.key.clone()) {
            Entry::Vacant(v) => {
                v.insert(it);
            }
            Entry::Occupied(_) => dup(ORIGINAL, &it.pair, &mut odup),
        }
    }
    let mut out: Vec<Pair> = Vec::new();
    let mut seen: BTreeMap<Key, ()> = BTreeMap::new();
    let (mut paired, mut differs, mut export_only, mut identical) = (0, 0, 0, 0);
    let mut edup = 0usize;
    let mut differ_findings = Vec::new();
    for it in e.items {
        if seen.insert(it.key.clone(), ()).is_some() {
            dup(EXPORT, &it.pair, &mut edup);
            continue;
        }
        match map.remove(&it.key) {
            Some(mut orig) => {
                orig.pair.export = it.pair.export;
                orig.pair.export_content_sha256 = it.pair.export_content_sha256;
                orig.pair.bytes_identical = orig.record_hash == it.record_hash;
                if orig.content == it.content {
                    orig.pair.state = "paired";
                    paired += 1;
                } else {
                    orig.pair.state = "content_differs";
                    differs += 1;
                    differ_findings.push(Finding::anomaly(
                        "pair_content_differs",
                        format!(
                            "Record {} ({} {:?}, {}): {}",
                            orig.pair.record_id,
                            orig.pair.provider,
                            orig.pair.event_id,
                            orig.pair.time_created.as_deref().unwrap_or("-"),
                            code_text("pair_content_differs")
                        ),
                    ));
                }
                if orig.pair.bytes_identical {
                    identical += 1;
                }
                out.push(orig.pair);
            }
            None => {
                export_only += 1;
                out.push(it.pair);
            }
        }
    }
    let original_only = map.len();
    out.extend(map.into_values().map(|x| x.pair));
    out.sort_by(|a, b| {
        (a.record_id, &a.provider, a.event_id, &a.time_created).cmp(&(
            b.record_id,
            &b.provider,
            b.event_id,
            &b.time_created,
        ))
    });
    oside.duplicates = odup;
    eside.duplicates = edup;
    let common = paired + differs;
    let sum_matches = common + original_only + oside.undecoded + odup == oside.records
        && common + export_only + eside.undecoded + edup == eside.records;
    findings.extend(dup_findings);
    findings.extend(differ_findings);
    let mut head = Vec::new();
    if common == 0 && oside.records > oside.undecoded && eside.records > eside.undecoded {
        head.push(Finding::anomaly(
            "pair_no_common_records",
            code_text("pair_no_common_records").to_string(),
        ));
    }
    for (side, s) in [(ORIGINAL, &oside), (EXPORT, &eside)] {
        if s.record_state != "ok" {
            head.push(Finding::anomaly(
                "pair_file_anomalies",
                format!(
                    "{side}: record state {}; {}",
                    s.record_state,
                    code_text("pair_file_anomalies")
                ),
            ));
        }
    }
    let range = |side: &[Pair], st: &str| -> String {
        let ids: Vec<u64> = side
            .iter()
            .filter(|p| p.state == st)
            .map(|p| p.record_id)
            .collect();
        match (ids.iter().min(), ids.iter().max()) {
            (Some(a), Some(b)) => format!("numbers {a}–{b}"),
            _ => String::new(),
        }
    };
    if original_only > 0 {
        head.push(Finding::info(
            "pair_original_only",
            format!(
                "{original_only} ({}): {}",
                range(&out, "original_only"),
                code_text("pair_original_only")
            ),
        ));
    }
    if export_only > 0 {
        head.push(Finding::info(
            "pair_export_only",
            format!(
                "{export_only} ({}): {}",
                range(&out, "export_only"),
                code_text("pair_export_only")
            ),
        ));
    }
    if common > identical {
        head.push(Finding::info(
            "pair_bytes_differ",
            format!(
                "{} of {common}: {}",
                common - identical,
                code_text("pair_bytes_differ")
            ),
        ));
    }
    head.extend(findings);
    let mut findings = head;
    let anomalous = !sum_matches || findings.iter().any(|f| f.kind == "anomaly");
    let state = if oside.record_state == "rejected" || eside.record_state == "rejected" {
        "rejected"
    } else if anomalous {
        "anomalies"
    } else {
        "ok"
    };
    let findings_total = findings.len();
    let pairs_total = out.len();
    if !all {
        findings.truncate(FINDINGS_SHOWN);
        out.truncate(PAIRS_SHOWN);
    }
    Ok(PairReport {
        schema: PAIR_SCHEMA,
        identity: IDENTITY,
        original: oside,
        export: eside,
        paired,
        content_differs: differs,
        original_only,
        export_only,
        bytes_identical: identical,
        sum_matches,
        pairs_total,
        pairs: out,
        findings_total,
        findings,
        state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::binxml::build::{Ev, ev, records_of};
    use crate::evtx::sample;

    fn file(chunks: &[Vec<(u64, Ev)>]) -> Vec<u8> {
        let last = chunks.iter().flatten().map(|x| x.0).max().unwrap();
        let mut f = sample::file_header(chunks.len() as u16, last + 1, 0);
        for c in chunks {
            f.extend(sample::chunk_of(&records_of(c, None)));
        }
        f
    }

    fn evs(ids: &[u64]) -> Vec<(u64, Ev<'static>)> {
        ids.iter().map(|&i| (i, ev(i))).collect()
    }

    fn by_id(r: &PairReport, id: u64) -> &Pair {
        r.pairs.iter().find(|p| p.record_id == id).unwrap()
    }

    #[test]
    fn same_record_has_two_references_and_two_acquisitions() {
        let d = sample::dir("pair-two");
        // Original: one chunk 1..=4. Export: 2..=5 in two chunks, so record
        // 4 opens a chunk and carries its own template definition.
        let o = sample::write(&d, "Application.evtx", &file(&[evs(&[1, 2, 3, 4])]));
        let e = sample::write(
            &d,
            "Application-eksport.evtx",
            &file(&[evs(&[2, 3]), evs(&[4, 5])]),
        );
        let r = pair(&o, &e, true).unwrap();
        assert_eq!(r.schema, PAIR_SCHEMA);
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert_eq!(
            (r.paired, r.content_differs, r.original_only, r.export_only),
            (3, 0, 1, 1)
        );
        assert!(r.sum_matches);
        assert_eq!(
            (r.original.acquisition, r.export.acquisition),
            (ORIGINAL, EXPORT)
        );
        assert_eq!((r.original.records, r.export.records), (4, 4));
        let p = by_id(&r, 4);
        assert_eq!(p.state, "paired");
        let (a, b) = (p.original.as_ref().unwrap(), p.export.as_ref().unwrap());
        assert_eq!((a.acquisition, b.acquisition), (ORIGINAL, EXPORT));
        assert_eq!((a.chunk, b.chunk), (0, 1));
        assert_ne!(a.offset, b.offset);
        // Same event, other bytes: the export defines the template again.
        assert!(!p.bytes_identical);
        assert_ne!(a.record_sha256, b.record_sha256);
        assert_eq!(p.original_content_sha256, p.export_content_sha256);
        assert_eq!(p.record_id_source, "event");
        assert_eq!(p.provider, "DiFiro-Lab");
        assert_eq!(p.event_id, Some(4624));
        // Record 3 references the template in both files.
        let p3 = by_id(&r, 3);
        assert_eq!(p3.state, "paired");
        assert_eq!(p3.original.as_ref().unwrap().chunk, 0);
        assert_eq!(p3.export.as_ref().unwrap().chunk, 0);
        let one = by_id(&r, 1);
        assert_eq!(one.state, "original_only");
        assert!(one.export.is_none() && one.export_content_sha256.is_none());
        let five = by_id(&r, 5);
        assert_eq!(five.state, "export_only");
        assert!(five.original.is_none());
        let codes: Vec<_> = r.findings.iter().map(|f| f.code).collect();
        assert!(codes.contains(&"pair_original_only"), "{codes:?}");
        assert!(codes.contains(&"pair_export_only"), "{codes:?}");
        assert!(codes.contains(&"pair_bytes_differ"), "{codes:?}");
        assert!(r.findings.iter().all(|f| f.kind == "info"));
        assert_eq!(r.original.sha256.len(), 64);
        assert_ne!(r.original.sha256, r.export.sha256);
        // Pairs come in record order.
        let ids: Vec<u64> = r.pairs.iter().map(|p| p.record_id).collect();
        assert_eq!(ids, vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn other_content_with_same_identity_is_an_anomaly() {
        let d = sample::dir("pair-differs");
        let o = sample::write(&d, "o.evtx", &file(&[evs(&[1, 2, 3])]));
        let mut ex = evs(&[1, 2, 3]);
        ex[1].1.data = "podmienione";
        let e = sample::write(&d, "e.evtx", &file(&[ex]));
        let r = pair(&o, &e, false).unwrap();
        assert_eq!(r.state, "anomalies");
        assert_eq!((r.paired, r.content_differs), (2, 1));
        let p = by_id(&r, 2);
        assert_eq!(p.state, "content_differs");
        assert_ne!(p.original_content_sha256, p.export_content_sha256);
        assert!(p.original.is_some() && p.export.is_some());
        assert!(
            r.findings
                .iter()
                .any(|f| f.code == "pair_content_differs" && f.kind == "anomaly")
        );
        assert!(r.sum_matches);
    }

    #[test]
    fn identical_files_and_same_path_are_refused() {
        let d = sample::dir("pair-same");
        let bytes = file(&[evs(&[1, 2])]);
        let o = sample::write(&d, "o.evtx", &bytes);
        let e = sample::write(&d, "kopia.evtx", &bytes);
        let err = pair(&o, &e, false).err().unwrap();
        assert!(matches!(err, Error::Invalid(_)));
        assert!(err.to_string().contains("pair_identical_files"), "{err}");
        let err = pair(&o, &o, false).err().unwrap();
        assert!(err.to_string().contains("pair_same_file"), "{err}");
        let dotted = d.0.join(".").join("o.evtx");
        let err = pair(&o, &dotted, false).err().unwrap();
        assert!(err.to_string().contains("pair_same_file"), "{err}");
        // A missing file is an I/O error, not a pair.
        assert!(matches!(
            pair(&o, &d.0.join("brak.evtx"), false),
            Err(Error::Io(_))
        ));
    }

    #[test]
    fn duplicate_identity_is_not_paired_twice() {
        let d = sample::dir("pair-dup");
        let o = sample::write(&d, "o.evtx", &file(&[evs(&[1, 2, 3])]));
        // Header numbers 1..=4, the event of record 3 repeats event 2.
        let ex = vec![(1, ev(1)), (2, ev(2)), (3, ev(2)), (4, ev(3))];
        let e = sample::write(&d, "e.evtx", &file(&[ex]));
        let r = pair(&o, &e, true).unwrap();
        assert_eq!(r.state, "anomalies");
        assert_eq!(r.paired, 3);
        assert_eq!(r.export.duplicates, 1);
        assert!(r.sum_matches);
        let f = r
            .findings
            .iter()
            .find(|f| f.code == "pair_key_duplicate")
            .unwrap();
        assert!(f.text.starts_with("export: record 3 "), "{}", f.text);
    }

    #[test]
    fn undecoded_and_unrelated_records_are_named() {
        let d = sample::dir("pair-undecoded");
        let o = sample::write(&d, "o.evtx", &file(&[evs(&[1, 2, 3])]));
        let mut f = sample::file_header(1, 4, 0);
        f.extend(sample::chunk_of(&records_of(&evs(&[1, 2, 3]), Some(3))));
        let e = sample::write(&d, "e.evtx", &f);
        let r = pair(&o, &e, true).unwrap();
        assert_eq!(r.state, "anomalies");
        assert_eq!((r.paired, r.original_only), (2, 1));
        assert_eq!(r.export.undecoded, 1);
        assert!(r.sum_matches);
        assert!(
            r.findings
                .iter()
                .any(|f| f.code == "pair_records_undecoded" && f.text.starts_with("export:"))
        );
        // A log of another computer: nothing in common.
        let mut other = evs(&[1, 2]);
        for x in &mut other {
            x.1.computer = "INNY";
        }
        let u = sample::write(&d, "u.evtx", &file(&[other]));
        let mut mine = evs(&[1, 2]);
        for x in &mut mine {
            x.1.time += 10_000_000;
        }
        let m = sample::write(&d, "m.evtx", &file(&[mine]));
        let r = pair(&m, &u, false).unwrap();
        assert_eq!(r.paired + r.content_differs, 0);
        assert!(
            r.findings
                .iter()
                .any(|f| f.code == "pair_no_common_records")
        );
        assert_eq!(r.state, "anomalies");
    }

    #[test]
    fn same_number_other_provider_is_not_a_pair() {
        let d = sample::dir("pair-provider");
        let o = sample::write(&d, "o.evtx", &file(&[evs(&[1, 2])]));
        let mut ex = evs(&[1, 2]);
        ex[1].1.provider = "Inny-Dostawca";
        let e = sample::write(&d, "e.evtx", &file(&[ex]));
        let r = pair(&o, &e, true).unwrap();
        assert_eq!(
            (r.paired, r.content_differs, r.original_only, r.export_only),
            (1, 0, 1, 1)
        );
        assert_eq!(r.state, "ok");
        assert!(r.sum_matches);
    }

    #[test]
    fn split_export_changes_bytes_only_where_the_template_is_defined_again() {
        let d = sample::dir("pair-cut");
        let ids: Vec<u64> = (1..=40).collect();
        let o = sample::write(&d, "o.evtx", &file(&[evs(&ids)]));
        let e = sample::write(&d, "e.evtx", &file(&[evs(&ids[..20]), evs(&ids[20..])]));
        let r = pair(&o, &e, false).unwrap();
        assert_eq!(r.paired, 40);
        assert_eq!(r.pairs_total, 40);
        assert!(r.pairs.len() <= PAIRS_SHOWN);
        assert_eq!(r.bytes_identical, 39);
    }
}
