//! PS-03: PowerShell script blocks put back together from event 4104
//! ("Creating Scriptblock text") of Script Block Logging. PowerShell splits
//! a long block into several events with the same ScriptBlockId and numbers
//! them MessageNumber 1..=MessageTotal; the EventData fields are named
//! ScriptBlockText, ScriptBlockId, MessageNumber, MessageTotal and Path.
//! Field names: the 4104 event of providers Microsoft-Windows-PowerShell
//! (Windows PowerShell 5.1) and PowerShellCore (PowerShell 7), as listed in
//! the public descriptions of the event (evtxparser.com, soceventlookup.com,
//! Microsoft Sentinel community blog); to be checked against
//! `Get-WinEvent` in the Windows trial.
//!
//! Parts are grouped by computer and ScriptBlockId and ordered by
//! MessageNumber. A block is "complete" only when every part 1..=total is
//! present; a missing part (first, middle or last) makes it "incomplete"
//! and its text is not joined. Gaps are never filled and parts are never
//! reordered by time. Different totals, numbers out of range and two
//! different texts under one number make the block "conflicting".
use super::binxml::{self, Element, Node};
use super::report::{FINDINGS_SHOWN, decode_record};
use super::system::SystemFields;
use super::{Finding, Keep, scan_with};
use crate::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

pub const SCRIPTBLOCKS_SCHEMA: &str = "difiro.ev-scriptblocks/1";
/// Event number of a script block part.
pub const SCRIPT_BLOCK_EVENT: u16 = 4104;
/// Providers whose 4104 events are script block parts.
pub const PROVIDERS: [&str; 2] = ["Microsoft-Windows-PowerShell", "PowerShellCore"];
/// Script text kept in memory for one file. Parts read after the limit keep
/// only their hash, and their block gets `block_text_not_kept`.
pub const MAX_KEPT_TEXT: usize = 256 << 20;

/// One 4104 event: one part of a script block.
#[derive(Serialize, Debug, Clone)]
pub struct Part {
    pub number: Option<u32>,
    pub total: Option<u32>,
    /// MessageNumber as stored, when it is not a number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub number_text: Option<String>,
    /// MessageTotal as stored, when it is not a number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_text: Option<String>,
    pub chunk: u64,
    /// Offset of the record in the file.
    pub offset: u64,
    /// Record number from the record header.
    pub record_id: u64,
    /// EventRecordID from the System element, the number Event Viewer shows;
    /// `wevtutil epl` renumbers record headers but keeps this one.
    pub event_record_id: Option<u64>,
    pub time_created: Option<String>,
    /// Characters of ScriptBlockText.
    pub chars: usize,
    /// SHA-256 of ScriptBlockText in UTF-8.
    pub sha256: String,
    /// The text of the part, listed for blocks that could not be joined.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip)]
    path: Option<String>,
    #[serde(skip)]
    kept: bool,
}

#[derive(Serialize, Debug)]
pub struct Block {
    /// ScriptBlockId as stored in the first part.
    pub script_block_id: String,
    pub computer: Option<String>,
    pub provider: Option<String>,
    pub channel: Option<String>,
    pub path: Option<String>,
    /// MessageTotal, when every part gives the same one.
    pub message_total: Option<u32>,
    /// "complete", "incomplete" or "conflicting".
    pub state: &'static str,
    pub part_count: usize,
    /// Numbers 1..=total with no part.
    pub missing_count: u64,
    /// Missing numbers as ranges [from, to].
    pub missing: Vec<[u32; 2]>,
    /// Numbers stored more than once with the same text.
    pub repeated: Vec<u32>,
    /// Numbers out of range or stored more than once with different texts.
    pub conflicting: Vec<u32>,
    pub notes: Vec<&'static str>,
    pub first_time: Option<String>,
    pub last_time: Option<String>,
    /// Record numbers of the parts, in MessageNumber order.
    pub records: Vec<u64>,
    /// EventRecordID of the parts, in MessageNumber order (None when a part
    /// has none): the numbers Event Viewer and Get-WinEvent show, which differ
    /// from `records` in a `wevtutil epl` export.
    pub event_record_ids: Vec<Option<u64>>,
    /// The joined script, only for a complete block.
    pub text: Option<String>,
    /// SHA-256 of the joined script in UTF-8.
    pub text_sha256: Option<String>,
    pub text_chars: Option<usize>,
    /// Parts in MessageNumber order: always for blocks not complete, for
    /// complete ones only with `--parts` (without their text).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<Part>,
}

#[derive(Serialize, Debug)]
pub struct ScriptBlocksReport {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub size: u64,
    pub header_state: &'static str,
    pub chunks_read: bool,
    pub record_count: usize,
    /// Records without a readable event: they may have been parts.
    pub undecoded_records: usize,
    /// 4104 events of the PowerShell providers.
    pub script_events: usize,
    /// 4104 events without ScriptBlockId, not put in any block.
    pub parts_without_id: usize,
    pub blocks_total: usize,
    pub complete: usize,
    pub incomplete: usize,
    pub conflicting: usize,
    /// True when the parts of complete blocks are listed too.
    pub all_parts: bool,
    pub blocks: Vec<Block>,
    pub findings_total: usize,
    pub findings: Vec<Finding>,
    pub state: &'static str,
}

/// Notes that do not make a block or the file anomalous.
fn info_note(code: &str) -> bool {
    matches!(code, "block_part_repeated" | "block_path_differs")
}

pub fn note_text(code: &str) -> &'static str {
    match code {
        "block_missing_start" => "initial parts missing, text not assembled",
        "block_missing_middle" => "a middle part is missing, text not assembled",
        "block_missing_end" => "final parts missing, text not assembled",
        "block_total_differs" => "parts declare different MessageTotal values",
        "block_part_unnumbered" => "part without a readable MessageNumber or MessageTotal",
        "block_part_out_of_range" => "MessageNumber outside the range 1..MessageTotal",
        "block_part_differs" => "same part number with different text",
        "block_part_repeated" => "same part number written again with the same text",
        "block_path_differs" => "parts declare different script paths",
        "block_text_not_kept" => "part text not retained (memory limit), checksums only",
        "script_part_no_id" => "event 4104 without ScriptBlockId, not assigned to a block",
        "script_records_undecoded" => {
            "records without a read event; they may have contained block parts"
        }
        _ => "other note",
    }
}

/// Values of the named Data elements of EventData (first of each name).
/// Adjacent elements with the same name are the items of one array value
/// (Windows repeats the element per item); they are joined with commas.
pub(crate) fn event_data(root: &Element) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::new();
    if let Some(d) = root.child("EventData") {
        let mut prev: Option<&str> = None;
        for n in &d.children {
            let Node::Element(e) = n else { continue };
            let name = e.attribute("Name").filter(|_| e.name == "Data");
            match name {
                Some(name) if prev == Some(name) => {
                    if let Some(v) = out.get_mut(name) {
                        v.push(',');
                        v.push_str(&e.text());
                    }
                }
                Some(name) if !out.contains_key(name) => {
                    out.insert(name.to_string(), e.text());
                }
                // A later element of a name already read: the first wins,
                // and its items are not extended by this one.
                Some(_) => {
                    prev = None;
                    continue;
                }
                None => {}
            }
            prev = name;
        }
    }
    out
}

/// A number field: the value, or the text as stored when it is not one.
fn field_number(v: Option<&String>) -> (Option<u32>, Option<String>) {
    match v {
        None => (None, None),
        Some(s) => match s.trim().parse::<u32>() {
            Ok(n) => (Some(n), None),
            Err(_) => (None, Some(s.clone())),
        },
    }
}

/// ScriptBlockId compared without braces and case: Windows renders a GUID
/// value in braces and upper case, PowerShell writes the string without.
fn block_key(computer: &Option<String>, id: &str) -> (String, String) {
    let id = id.trim().trim_start_matches('{').trim_end_matches('}');
    (
        computer.clone().unwrap_or_default().to_lowercase(),
        id.to_lowercase(),
    )
}

fn sha(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

struct Pending {
    id: String,
    computer: Option<String>,
    provider: Option<String>,
    channel: Option<String>,
    parts: Vec<Part>,
}

fn finish(p: Pending, all: bool) -> Block {
    let mut parts = p.parts;
    parts.sort_by_key(|x| (x.number.unwrap_or(u32::MAX), x.record_id));
    let mut notes: Vec<&'static str> = Vec::new();
    let mut note = |n: &'static str| {
        if !notes.contains(&n) {
            notes.push(n);
        }
    };
    let totals: BTreeSet<u32> = parts.iter().filter_map(|x| x.total).collect();
    let mut conflict = false;
    if totals.len() > 1 {
        note("block_total_differs");
        conflict = true;
    }
    if parts
        .iter()
        .any(|x| x.number.is_none() || x.total.is_none())
    {
        note("block_part_unnumbered");
        conflict = true;
    }
    let total = totals.iter().next_back().copied();
    let mut by_number: BTreeMap<u32, Vec<&Part>> = BTreeMap::new();
    for x in &parts {
        if let Some(n) = x.number {
            by_number.entry(n).or_default().push(x);
        }
    }
    let (mut repeated, mut conflicting) = (Vec::new(), Vec::new());
    for (&n, ps) in &by_number {
        if n == 0 || total.is_some_and(|t| n > t) {
            note("block_part_out_of_range");
            conflicting.push(n);
        } else if ps.len() > 1 {
            if ps.iter().all(|x| x.sha256 == ps[0].sha256) {
                note("block_part_repeated");
                repeated.push(n);
            } else {
                note("block_part_differs");
                conflicting.push(n);
            }
        }
    }
    conflict |= !conflicting.is_empty();
    let mut missing = Vec::new();
    let mut missing_count = 0u64;
    if let Some(t) = total {
        let mut prev = 0u32;
        for &n in by_number.keys().filter(|&&n| n >= 1 && n <= t) {
            if n > prev + 1 {
                missing.push([prev + 1, n - 1]);
            }
            prev = n;
        }
        if prev < t {
            missing.push([prev + 1, t]);
        }
        for &[a, b] in &missing {
            missing_count += u64::from(b - a) + 1;
            if a == 1 {
                note("block_missing_start");
            }
            if b == t {
                note("block_missing_end");
            }
            if a > 1 && b < t {
                note("block_missing_middle");
            }
        }
    }
    let paths: BTreeSet<&str> = parts
        .iter()
        .filter_map(|x| x.path.as_deref())
        .filter(|s| !s.is_empty())
        .collect();
    if paths.len() > 1 {
        note("block_path_differs");
    }
    let path = parts
        .iter()
        .filter_map(|x| x.path.clone())
        .find(|s| !s.is_empty());
    let state = if conflict {
        "conflicting"
    } else if missing_count > 0 || total.is_none() {
        "incomplete"
    } else {
        "complete"
    };
    let mut text = None;
    if state == "complete" {
        if parts.iter().all(|x| x.kept) {
            let mut s = String::new();
            for ps in by_number.values() {
                s.push_str(ps[0].text.as_deref().unwrap_or(""));
            }
            text = Some(s);
        } else {
            note("block_text_not_kept");
        }
    } else if parts.iter().any(|x| !x.kept) {
        note("block_text_not_kept");
    }
    let times: Vec<&String> = parts
        .iter()
        .filter_map(|x| x.time_created.as_ref())
        .collect();
    let first_time = times.iter().min().map(|s| s.to_string());
    let last_time = times.iter().max().map(|s| s.to_string());
    let records = parts.iter().map(|x| x.record_id).collect();
    let event_record_ids = parts.iter().map(|x| x.event_record_id).collect();
    let part_count = parts.len();
    if state == "complete" {
        for x in &mut parts {
            x.text = None;
        }
        if !all {
            parts.clear();
        }
    }
    Block {
        script_block_id: p.id,
        computer: p.computer,
        provider: p.provider,
        channel: p.channel,
        path,
        message_total: (totals.len() == 1).then_some(total).flatten(),
        state,
        part_count,
        missing_count,
        missing,
        repeated,
        conflicting,
        notes,
        first_time,
        last_time,
        records,
        event_record_ids,
        text_sha256: text.as_deref().map(sha),
        text_chars: text.as_ref().map(|t| t.chars().count()),
        text,
        parts,
    }
}

fn block_finding(b: &Block, code: &'static str) -> Finding {
    let mut text = format!(
        "Block {} ({}): {}",
        b.script_block_id,
        b.computer.as_deref().unwrap_or("-"),
        note_text(code)
    );
    if code.starts_with("block_missing_") {
        let ranges: Vec<String> = b
            .missing
            .iter()
            .map(|[a, z]| {
                if a == z {
                    a.to_string()
                } else {
                    format!("{a}–{z}")
                }
            })
            .collect();
        text.push_str(&format!(
            "; missing parts {} of {}",
            ranges.join(", "),
            b.message_total.map(|t| t.to_string()).unwrap_or("?".into())
        ));
    }
    if info_note(code) {
        Finding::info(code, text)
    } else {
        Finding::anomaly(code, text)
    }
}

/// PS-03 over one EVTX copy. `all` lists the parts of complete blocks too.
pub fn scriptblocks(path: &Path, all: bool) -> Result<ScriptBlocksReport> {
    let mut pending: Vec<Pending> = Vec::new();
    let mut index: HashMap<(String, String), usize> = HashMap::new();
    let (mut total, mut undecoded, mut script_events, mut no_id) = (0, 0, 0, 0);
    let mut kept = 0usize;
    let mut findings = Vec::new();
    let s = scan_with(path, Keep::None, &mut |c, chunk, recs| {
        for r in recs {
            total += 1;
            let d = decode_record(c, chunk, r);
            let Some(root) = d.nodes.as_deref().and_then(binxml::root_element) else {
                undecoded += 1;
                continue;
            };
            let Some((f, _)) = SystemFields::read(root) else {
                undecoded += 1;
                continue;
            };
            let ps = f
                .provider
                .as_deref()
                .is_some_and(|p| PROVIDERS.iter().any(|x| x.eq_ignore_ascii_case(p)));
            if !ps || f.event_id != Some(SCRIPT_BLOCK_EVENT) {
                continue;
            }
            script_events += 1;
            let data = event_data(root);
            let id = data
                .get("ScriptBlockId")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if id.is_empty() {
                no_id += 1;
                findings.push(Finding::anomaly(
                    "script_part_no_id",
                    format!(
                        "Record {} (offset {}): {}",
                        r.id,
                        r.offset,
                        note_text("script_part_no_id")
                    ),
                ));
                continue;
            }
            let text = data.get("ScriptBlockText").cloned().unwrap_or_default();
            let (number, number_text) = field_number(data.get("MessageNumber"));
            let (total_n, total_text) = field_number(data.get("MessageTotal"));
            let keep = kept + text.len() <= MAX_KEPT_TEXT;
            if keep {
                kept += text.len();
            }
            let part = Part {
                number,
                total: total_n,
                number_text,
                total_text,
                chunk: r.chunk,
                offset: r.offset,
                record_id: r.id,
                event_record_id: f.record_id,
                time_created: f.time_created.clone(),
                chars: text.chars().count(),
                sha256: sha(&text),
                text: keep.then_some(text),
                path: data.get("Path").map(|s| s.to_string()),
                kept: keep,
            };
            let key = block_key(&f.computer, &id);
            let i = *index.entry(key).or_insert_with(|| {
                pending.push(Pending {
                    id: id.clone(),
                    computer: f.computer.clone(),
                    provider: f.provider.clone(),
                    channel: f.channel.clone(),
                    parts: Vec::new(),
                });
                pending.len() - 1
            });
            pending[i].parts.push(part);
        }
    })?;
    let mut blocks: Vec<Block> = pending.into_iter().map(|p| finish(p, all)).collect();
    blocks.sort_by_key(|b| b.records.iter().min().copied());
    if undecoded > 0 {
        findings.insert(
            0,
            Finding::anomaly(
                "script_records_undecoded",
                format!(
                    "{undecoded} of {total}: {}",
                    note_text("script_records_undecoded")
                ),
            ),
        );
    }
    for b in &blocks {
        for &n in &b.notes {
            findings.push(block_finding(b, n));
        }
    }
    let count = |st: &str| blocks.iter().filter(|b| b.state == st).count();
    let (complete, incomplete, conflicting) =
        (count("complete"), count("incomplete"), count("conflicting"));
    let text_lost = blocks
        .iter()
        .any(|b| b.notes.contains(&"block_text_not_kept"));
    let findings_total = findings.len();
    if !all {
        findings.truncate(FINDINGS_SHOWN);
    }
    let record_state = s.record_state();
    let state = if record_state == "rejected" {
        "rejected"
    } else if record_state == "anomalies"
        || undecoded > 0
        || no_id > 0
        || incomplete + conflicting > 0
        || text_lost
    {
        "anomalies"
    } else {
        "ok"
    };
    Ok(ScriptBlocksReport {
        schema: SCRIPTBLOCKS_SCHEMA,
        header_state: s.header.state,
        chunks_read: s.chunks_read,
        record_count: total,
        undecoded_records: undecoded,
        script_events,
        parts_without_id: no_id,
        blocks_total: blocks.len(),
        complete,
        incomplete,
        conflicting,
        all_parts: all,
        blocks,
        findings_total,
        findings,
        source: s.source,
        sha256: s.sha256,
        size: s.size,
        state,
    })
}

#[cfg(test)]
pub(crate) mod build {
    //! Synthetic 4104 events: the sample event tree with the five named
    //! Data fields of a script block part instead of one data field.
    use super::super::binxml::build::{Ev, T, ev, event_tree, records_tree, s16, values};

    pub fn ps_tree() -> T<'static> {
        use T::*;
        let T::E(name, attrs, mut children) = event_tree() else {
            unreachable!()
        };
        let data = |n: &'static str, id: u16, ty: u8| {
            E("Data", vec![("Name", vec![Text(n)])], vec![Sub(id, ty)])
        };
        children[1] = E(
            "EventData",
            vec![],
            vec![
                data("MessageNumber", 9, 0x07),
                data("MessageTotal", 10, 0x07),
                data("ScriptBlockText", 11, 0x01),
                data("ScriptBlockId", 12, 0x01),
                data("Path", 13, 0x01),
            ],
        );
        E(name, attrs, children)
    }

    /// One part: record number, computer, block id, number, total, text.
    pub struct P<'a> {
        pub record: u64,
        pub computer: &'a str,
        pub id: &'a str,
        pub number: i32,
        pub total: i32,
        pub text: &'a str,
        pub path: &'a str,
    }

    pub fn ps_event(p: &P) -> Ev<'static> {
        let mut e = ev(p.record);
        e.provider = "Microsoft-Windows-PowerShell";
        e.guid = None;
        e.event_id = 4104;
        e.channel = "Microsoft-Windows-PowerShell/Operational";
        e
    }

    pub fn ps_values(p: &P) -> Vec<(u8, Vec<u8>)> {
        let mut e = ps_event(p);
        e.computer = Box::leak(p.computer.to_string().into_boxed_str());
        let mut v = values(&e);
        v.pop();
        v.push((0x07, p.number.to_le_bytes().to_vec()));
        v.push((0x07, p.total.to_le_bytes().to_vec()));
        v.push((0x01, s16(p.text)));
        v.push((0x01, s16(p.id)));
        v.push((0x01, s16(p.path)));
        v
    }

    /// Records of one chunk holding these parts.
    pub fn ps_records(parts: &[P]) -> Vec<(u64, Vec<u8>)> {
        let items: Vec<(u64, super::super::binxml::build::Values)> =
            parts.iter().map(|p| (p.record, ps_values(p))).collect();
        records_tree(&items, &ps_tree(), None)
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;
    use crate::evtx::binxml::build::records_tree;
    use crate::evtx::sample;

    const A: &str = "6f1c4bb2-1f0e-4f43-9b2a-3c0d8a5e7b11";

    #[test]
    fn event_data_joins_array_items_and_keeps_the_first_name() {
        let data = |name: &str, text: &str| {
            Node::Element(Element {
                name: "Data".into(),
                attributes: vec![("Name".into(), name.into())],
                children: vec![Node::Text(text.into())],
            })
        };
        let root = Element {
            name: "Event".into(),
            attributes: vec![],
            children: vec![Node::Element(Element {
                name: "EventData".into(),
                attributes: vec![],
                children: vec![
                    data("Files", "a"),
                    data("Files", "b"),
                    data("User", "x"),
                    data("Files", "late"),
                    data("User", "y"),
                ],
            })],
        };
        let d = event_data(&root);
        assert_eq!(d["Files"], "a,b");
        assert_eq!(d["User"], "x");
    }
    const B: &str = "0a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d";

    fn p<'a>(record: u64, id: &'a str, number: i32, total: i32, text: &'a str) -> P<'a> {
        P {
            record,
            computer: "LAB-01",
            id,
            number,
            total,
            text,
            path: "C:\\lab\\skrypt.ps1",
        }
    }

    fn file(parts: &[P]) -> Vec<u8> {
        let mut f = sample::file_header(1, parts.len() as u64 + 1, 0);
        f.extend(sample::chunk_of(&ps_records(parts)));
        f
    }

    #[test]
    fn complete_block_is_joined_in_number_order() {
        let d = sample::dir("ps-complete");
        // Parts written out of order: the number decides, not the record.
        let f = file(&[
            p(1, A, 2, 3, "Write-Output 'b'\n"),
            p(2, A, 1, 3, "Write-Output 'a'\n"),
            p(3, A, 3, 3, "Write-Output 'c'\n"),
            p(4, B, 1, 1, "Get-Date"),
        ]);
        let path = sample::write(&d, "a.evtx", &f);
        let r = scriptblocks(&path, false).unwrap();
        assert_eq!(r.schema, SCRIPTBLOCKS_SCHEMA);
        assert_eq!((r.record_count, r.script_events), (4, 4));
        assert_eq!((r.blocks_total, r.complete, r.incomplete), (2, 2, 0));
        assert_eq!(r.state, "ok", "{:?}", r.findings.first().map(|f| &f.text));
        let a = &r.blocks[0];
        assert_eq!(a.script_block_id, A);
        assert_eq!(a.computer.as_deref(), Some("LAB-01"));
        assert_eq!(a.provider.as_deref(), Some("Microsoft-Windows-PowerShell"));
        assert_eq!(a.message_total, Some(3));
        assert_eq!(a.records, vec![2, 1, 3]);
        assert_eq!(a.event_record_ids.len(), 3);
        let joined = "Write-Output 'a'\nWrite-Output 'b'\nWrite-Output 'c'\n";
        assert_eq!(a.text.as_deref(), Some(joined));
        assert_eq!(a.text_sha256.as_deref(), Some(sha(joined).as_str()));
        assert_eq!(a.text_chars, Some(joined.chars().count()));
        assert_eq!(a.path.as_deref(), Some("C:\\lab\\skrypt.ps1"));
        assert!(
            a.parts.is_empty(),
            "parts of complete blocks only with --parts"
        );
        assert_eq!(
            a.first_time.as_deref(),
            Some("2026-12-18T08:00:00.0000000Z")
        );
        let r = scriptblocks(&path, true).unwrap();
        assert_eq!(r.blocks[0].parts.len(), 3);
        assert!(r.blocks[0].parts.iter().all(|x| x.text.is_none()));
        assert_eq!(r.blocks[0].parts[0].number, Some(1));
        assert_eq!(r.blocks[0].parts[0].sha256, sha("Write-Output 'a'\n"));
    }

    #[test]
    fn missing_middle_part_makes_block_incomplete() {
        let d = sample::dir("ps-middle");
        let f = file(&[p(1, A, 1, 4, "a"), p(2, A, 2, 4, "b"), p(3, A, 4, 4, "d")]);
        let path = sample::write(&d, "a.evtx", &f);
        let r = scriptblocks(&path, false).unwrap();
        assert_eq!(r.state, "anomalies");
        assert_eq!((r.complete, r.incomplete, r.conflicting), (0, 1, 0));
        let b = &r.blocks[0];
        assert_eq!(b.state, "incomplete");
        assert_eq!(b.missing, vec![[3, 3]]);
        assert_eq!(b.missing_count, 1);
        assert_eq!(b.notes, vec!["block_missing_middle"]);
        assert!(b.text.is_none() && b.text_sha256.is_none(), "never joined");
        // The parts there are stay listed with their text, nothing filled.
        let texts: Vec<_> = b.parts.iter().map(|x| x.text.as_deref()).collect();
        assert_eq!(texts, vec![Some("a"), Some("b"), Some("d")]);
        let f = &r.findings[0];
        assert_eq!((f.kind, f.code), ("anomaly", "block_missing_middle"));
        assert!(f.text.contains("missing parts 3 of 4"), "{}", f.text);
    }

    #[test]
    fn missing_start_and_end_are_named() {
        let d = sample::dir("ps-ends");
        let f = file(&[p(1, A, 3, 5, "c"), p(2, A, 4, 5, "d")]);
        let path = sample::write(&d, "a.evtx", &f);
        let b = &scriptblocks(&path, false).unwrap().blocks[0];
        assert_eq!(b.missing, vec![[1, 2], [5, 5]]);
        assert_eq!(b.missing_count, 3);
        assert_eq!(b.notes, vec!["block_missing_start", "block_missing_end"]);
    }

    #[test]
    fn conflicts_are_not_joined() {
        let d = sample::dir("ps-conflict");
        let f = file(&[
            // Same number twice with different text.
            p(1, A, 1, 2, "a"),
            p(2, A, 1, 2, "x"),
            p(3, A, 2, 2, "b"),
            // Totals differ between parts.
            p(4, B, 1, 2, "a"),
            p(5, B, 2, 3, "b"),
        ]);
        let path = sample::write(&d, "a.evtx", &f);
        let r = scriptblocks(&path, false).unwrap();
        assert_eq!((r.complete, r.incomplete, r.conflicting), (0, 0, 2));
        let a = &r.blocks[0];
        assert_eq!(a.state, "conflicting");
        assert_eq!(a.conflicting, vec![1]);
        assert_eq!(a.notes, vec!["block_part_differs"]);
        assert!(a.text.is_none());
        let b = &r.blocks[1];
        assert_eq!(b.message_total, None);
        assert!(b.notes.contains(&"block_total_differs"));
        assert!(b.notes.contains(&"block_missing_end"), "{:?}", b.notes);
        assert_eq!(b.missing, vec![[3, 3]]);
    }

    #[test]
    fn out_of_range_and_repeated_parts() {
        let d = sample::dir("ps-range");
        let f = file(&[
            p(1, A, 1, 1, "a"),
            p(2, A, 1, 1, "a"),
            p(3, B, 0, 1, "z"),
            p(4, B, 1, 1, "b"),
            p(5, B, 2, 1, "y"),
        ]);
        let path = sample::write(&d, "a.evtx", &f);
        let r = scriptblocks(&path, false).unwrap();
        let a = &r.blocks[0];
        // An identical copy is only a remark; the block is still whole.
        assert_eq!(a.state, "complete");
        assert_eq!(a.repeated, vec![1]);
        assert_eq!(a.text.as_deref(), Some("a"));
        assert!(
            r.findings
                .iter()
                .any(|f| f.kind == "info" && f.code == "block_part_repeated")
        );
        let b = &r.blocks[1];
        assert_eq!(b.state, "conflicting");
        assert_eq!(b.conflicting, vec![0, 2]);
        assert_eq!(b.notes, vec!["block_part_out_of_range"]);
        assert_eq!(r.state, "anomalies");
    }

    #[test]
    fn blocks_keyed_by_computer_and_id_without_braces_or_case() {
        let d = sample::dir("ps-key");
        let upper = format!("{{{}}}", A.to_uppercase());
        let mut other = p(3, A, 1, 1, "inny komputer");
        other.computer = "LAB-02";
        let f = file(&[p(1, A, 1, 2, "a"), p(2, &upper, 2, 2, "b"), other]);
        let path = sample::write(&d, "a.evtx", &f);
        let r = scriptblocks(&path, false).unwrap();
        assert_eq!(r.blocks_total, 2);
        assert_eq!(r.blocks[0].text.as_deref(), Some("ab"));
        assert_eq!(r.blocks[0].script_block_id, A);
        assert_eq!(r.blocks[1].computer.as_deref(), Some("LAB-02"));
        assert_eq!(r.state, "ok");
    }

    #[test]
    fn other_events_ignored_and_bad_fields_flagged() {
        use crate::evtx::binxml::build::{ev, records_of};
        let d = sample::dir("ps-other");
        // Plain events of another provider are not parts.
        let mut f = sample::file_header(2, 7, 0);
        f.extend(sample::chunk_of(&records_of(
            &[(1, ev(1)), (2, ev(2))],
            None,
        )));
        let mut parts = vec![p(3, "", 1, 1, "bez id"), p(4, A, 1, 1, "x")];
        parts[1].path = "";
        f.extend(sample::chunk_of(&ps_records(&parts)));
        let path = sample::write(&d, "a.evtx", &f);
        let r = scriptblocks(&path, false).unwrap();
        assert_eq!((r.record_count, r.script_events), (4, 2));
        assert_eq!(r.parts_without_id, 1);
        assert_eq!(r.blocks_total, 1);
        assert_eq!(r.blocks[0].path, None);
        assert_eq!(r.state, "anomalies");
        assert!(r.findings.iter().any(|f| f.code == "script_part_no_id"));
    }

    #[test]
    fn unnumbered_part_and_undecoded_record() {
        let d = sample::dir("ps-unnum");
        let mut v = ps_values(&p(2, A, 1, 1, "a"));
        v[9] = (0x01, crate::evtx::binxml::build::s16("pierwsza"));
        let mut items = vec![(1, ps_values(&p(1, B, 1, 1, "b"))), (2, v)];
        items.push((3, ps_values(&p(3, B, 1, 1, "c"))));
        let recs = records_tree(&items, &ps_tree(), Some(3));
        let mut f = sample::file_header(1, 4, 0);
        f.extend(sample::chunk_of(&recs));
        let path = sample::write(&d, "a.evtx", &f);
        let r = scriptblocks(&path, false).unwrap();
        assert_eq!(r.undecoded_records, 1);
        assert_eq!(r.findings[0].code, "script_records_undecoded");
        let a = r.blocks.iter().find(|b| b.script_block_id == A).unwrap();
        assert_eq!(a.state, "conflicting");
        // The only part has no readable number, so number 1 is not there.
        assert_eq!(
            a.notes,
            vec![
                "block_part_unnumbered",
                "block_missing_start",
                "block_missing_end"
            ]
        );
        assert_eq!(a.parts[0].number_text.as_deref(), Some("pierwsza"));
        assert_eq!(r.state, "anomalies");
    }

    #[test]
    fn rejected_and_missing_files() {
        let d = sample::dir("ps-rej");
        let path = sample::write(&d, "a.evtx", b"nie EVTX");
        assert_eq!(scriptblocks(&path, false).unwrap().state, "rejected");
        assert!(scriptblocks(&d.0.join("brak.evtx"), false).is_err());
    }
}
