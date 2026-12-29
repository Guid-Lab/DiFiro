//! The views of one scan shared by the CLI and the window: header (EV-03),
//! chunks (EV-04), records (EV-05), event XML from templates (EV-06) and
//! the System fields of each event (EV-07).
use super::binxml::{self, DecodeError, Template, Value};
use super::system::SystemFields;
use super::{Finding, Keep, chunks::Chunk, header::FileHeader, records::Record, scan, scan_with};
use crate::Result;
use crate::hive::header::Filetime;
use serde::Serialize;
use std::path::Path;

pub const HEADER_SCHEMA: &str = "difiro.ev-header/1";
pub const CHUNKS_SCHEMA: &str = "difiro.ev-chunks/1";
pub const RECORDS_SCHEMA: &str = "difiro.ev-records/1";
pub const XML_SCHEMA: &str = "difiro.ev-xml/1";
pub const EVENTS_SCHEMA: &str = "difiro.ev-events/1";
/// Findings listed in the record view without `--records`.
pub const FINDINGS_SHOWN: usize = 1000;

#[derive(Serialize, Debug)]
pub struct HeaderReport {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub size: u64,
    pub header: FileHeader,
    pub state: &'static str,
}

#[derive(Serialize, Debug, Default, PartialEq)]
pub struct ChunkCounts {
    pub ok: usize,
    pub empty: usize,
    pub damaged: usize,
    pub truncated: usize,
}

#[derive(Serialize, Debug)]
pub struct ChunksReport {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub size: u64,
    pub header_state: &'static str,
    pub header_findings: Vec<Finding>,
    pub chunk_count_header: u16,
    pub chunks_read: bool,
    pub chunks_in_file: usize,
    pub counts: ChunkCounts,
    /// True when every chunk is listed, otherwise only those not "ok".
    pub all_chunks: bool,
    pub chunks: Vec<Chunk>,
    pub findings: Vec<Finding>,
    pub state: &'static str,
}

#[derive(Serialize, Debug)]
pub struct RecordsReport {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub size: u64,
    pub header_state: &'static str,
    pub chunks_read: bool,
    /// Chunks whose records were walked, of the non-empty ones.
    pub chunks_walked: usize,
    pub chunks_not_walked: usize,
    pub record_count: usize,
    pub first_id: Option<u64>,
    pub last_id: Option<u64>,
    pub flagged_records: usize,
    pub unread_bytes: usize,
    /// True when every record is listed, otherwise only flagged ones.
    pub all_records: bool,
    pub records: Vec<Record>,
    pub findings_total: usize,
    pub findings: Vec<Finding>,
    pub state: &'static str,
}

pub fn header(path: &Path) -> Result<HeaderReport> {
    let s = scan(path, Keep::None)?;
    Ok(HeaderReport {
        schema: HEADER_SCHEMA,
        state: s.header.state,
        source: s.source,
        sha256: s.sha256,
        size: s.size,
        header: s.header,
    })
}

pub fn chunks(path: &Path, all: bool) -> Result<ChunksReport> {
    let s = scan(path, Keep::None)?;
    let state = s.chunk_state();
    let mut counts = ChunkCounts::default();
    for c in &s.chunks {
        match c.state {
            "ok" => counts.ok += 1,
            "empty" => counts.empty += 1,
            "truncated" => counts.truncated += 1,
            _ => counts.damaged += 1,
        }
    }
    let chunks_in_file = s.chunks.len();
    Ok(ChunksReport {
        schema: CHUNKS_SCHEMA,
        header_state: s.header.state,
        header_findings: s.header.findings,
        chunk_count_header: s.header.chunk_count,
        chunks_read: s.chunks_read,
        chunks_in_file,
        counts,
        all_chunks: all,
        chunks: s
            .chunks
            .into_iter()
            .filter(|c| all || (c.state != "ok" && c.state != "empty"))
            .collect(),
        findings: s.chunk_findings,
        source: s.source,
        sha256: s.sha256,
        size: s.size,
        state,
    })
}

pub fn records(path: &Path, all: bool) -> Result<RecordsReport> {
    let s = scan(path, if all { Keep::All } else { Keep::Flagged })?;
    let state = s.record_state();
    let used: Vec<&Chunk> = s.chunks.iter().filter(|c| c.state != "empty").collect();
    let walked = used.iter().filter(|c| c.records_walked).count();
    let mut findings: Vec<Finding> = s
        .chunks
        .iter()
        .flat_map(|c| c.record_findings.iter().cloned())
        .collect();
    findings.extend(s.record_findings.iter().cloned());
    let findings_total = findings.len();
    if !all {
        findings.truncate(FINDINGS_SHOWN);
    }
    let flagged = if all {
        s.records.iter().filter(|r| !r.flags.is_empty()).count()
    } else {
        s.records.len()
    };
    Ok(RecordsReport {
        schema: RECORDS_SCHEMA,
        header_state: s.header.state,
        chunks_read: s.chunks_read,
        chunks_walked: walked,
        chunks_not_walked: used.len() - walked,
        record_count: s.chunks.iter().map(|c| c.record_count).sum(),
        first_id: s.chunks.iter().filter_map(|c| c.records_first_id).min(),
        last_id: s.chunks.iter().filter_map(|c| c.records_last_id).max(),
        flagged_records: flagged,
        unread_bytes: s.chunks.iter().map(|c| c.unread_bytes).sum(),
        all_records: all,
        records: s.records,
        findings_total,
        findings,
        source: s.source,
        sha256: s.sha256,
        size: s.size,
        state,
    })
}

/// One record with its event XML, or the reason it has none.
#[derive(Serialize, Debug)]
pub struct Event {
    pub chunk: u64,
    /// Offset of the record in the file.
    pub offset: u64,
    pub id: u64,
    pub written: Filetime,
    /// Findings about the record itself (EV-05).
    pub record_flags: Vec<&'static str>,
    pub template: Option<Template>,
    pub xml: Option<String>,
    pub error: Option<DecodeError>,
    /// Problems that did not stop reading, such as a value of the wrong size.
    pub notes: Vec<&'static str>,
    /// Template values as stored, kept when there is no XML.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<Value>,
}

impl Event {
    fn flagged(&self) -> bool {
        self.xml.is_none() || !self.notes.is_empty() || !self.record_flags.is_empty()
    }
}

#[derive(Serialize, Debug, Default, PartialEq)]
pub struct TemplateCounts {
    /// Records that carry their template definition.
    pub inline: usize,
    /// Records that point at a definition written earlier in the chunk.
    pub referenced: usize,
    /// Distinct definitions (chunk and offset) in use.
    pub distinct: usize,
}

#[derive(Serialize, Debug)]
pub struct XmlReport {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub size: u64,
    pub header_state: &'static str,
    pub chunks_read: bool,
    pub record_count: usize,
    pub decoded: usize,
    pub not_decoded: usize,
    pub template_missing: usize,
    /// Records with notes, findings or without XML.
    pub flagged: usize,
    pub templates: TemplateCounts,
    /// True when every record is listed, otherwise only flagged ones.
    pub all_records: bool,
    pub events: Vec<Event>,
    pub findings_total: usize,
    pub findings: Vec<Finding>,
    pub state: &'static str,
}

/// Binary XML of one record decoded from its chunk.
pub(crate) fn decode_record(c: &[u8], chunk: &Chunk, r: &Record) -> binxml::Decoded {
    let pos = r.offset.saturating_sub(chunk.offset) as usize;
    let size = r.size as usize;
    if pos + size <= c.len() && size >= super::records::MIN_SIZE {
        binxml::decode(c, pos + 24, pos + size - 4)
    } else {
        binxml::Decoded {
            error: Some(DecodeError {
                code: "binxml_no_data",
                offset: pos,
                text: "record data exceeds the chunk".into(),
            }),
            ..binxml::Decoded::default()
        }
    }
}

/// The event data of one record decoded from its chunk.
fn event(c: &[u8], chunk: &Chunk, r: &Record) -> Event {
    let d = decode_record(c, chunk, r);
    let xml = d.nodes.as_deref().map(binxml::to_xml);
    Event {
        chunk: r.chunk,
        offset: r.offset,
        id: r.id,
        written: r.written.clone(),
        record_flags: r.flags.clone(),
        template: d.template,
        values: if xml.is_none() { d.values } else { Vec::new() },
        xml,
        error: d.error,
        notes: d.notes,
    }
}

pub fn xml(path: &Path, all: bool) -> Result<XmlReport> {
    let mut events = Vec::new();
    let mut counts = TemplateCounts::default();
    let mut seen = std::collections::HashSet::new();
    let (mut total, mut decoded, mut missing, mut flagged) = (0, 0, 0, 0);
    let mut findings = Vec::new();
    let s = scan_with(path, Keep::None, &mut |c, chunk, recs| {
        for r in recs {
            let e = event(c, chunk, r);
            total += 1;
            if e.xml.is_some() {
                decoded += 1;
            }
            if let Some(t) = &e.template {
                if t.inline {
                    counts.inline += 1;
                } else {
                    counts.referenced += 1;
                }
                if e.xml.is_some() || t.inline {
                    seen.insert((chunk.index, t.definition_offset));
                }
            }
            if let Some(er) = &e.error {
                if er.code == "binxml_template_missing" {
                    missing += 1;
                }
                findings.push(Finding::anomaly(
                    er.code,
                    format!(
                        "Record {} (offset {}): {} (offset in chunk {})",
                        e.id, e.offset, er.text, er.offset
                    ),
                ));
            }
            for n in &e.notes {
                findings.push(Finding::anomaly(
                    n,
                    format!("Record {} (offset {}): {}", e.id, e.offset, note_text(n)),
                ));
            }
            if e.flagged() {
                flagged += 1;
            }
            if all || e.flagged() {
                events.push(e);
            }
        }
    })?;
    counts.distinct = seen.len();
    let findings_total = findings.len();
    if !all {
        findings.truncate(FINDINGS_SHOWN);
    }
    let record_state = s.record_state();
    let state = if record_state == "rejected" {
        "rejected"
    } else if record_state == "anomalies" || flagged > 0 {
        "anomalies"
    } else {
        "ok"
    };
    Ok(XmlReport {
        schema: XML_SCHEMA,
        header_state: s.header.state,
        chunks_read: s.chunks_read,
        record_count: total,
        decoded,
        not_decoded: total - decoded,
        template_missing: missing,
        flagged,
        templates: counts,
        all_records: all,
        events,
        findings_total,
        findings,
        source: s.source,
        sha256: s.sha256,
        size: s.size,
        state,
    })
}

/// One record with the System fields of its event (EV-07).
#[derive(Serialize, Debug)]
pub struct EventRow {
    pub chunk: u64,
    pub offset: u64,
    /// Record number from the record header.
    pub id: u64,
    pub written: Filetime,
    pub system: Option<SystemFields>,
    /// Why there are no System fields: the decoder error code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'static str>,
    /// Problems ("anomaly") and remarks ("info"), as codes.
    pub notes: Vec<&'static str>,
}

/// Events of one kind: the same provider and the same event number.
#[derive(Serialize, Debug, PartialEq)]
pub struct EventKind {
    pub provider: Option<String>,
    pub provider_guid: Option<String>,
    pub event_source: Option<String>,
    pub event_id: Option<u16>,
    pub qualifiers: Option<u16>,
    pub count: usize,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct ChannelCount {
    pub channel: Option<String>,
    pub count: usize,
}

#[derive(Serialize, Debug)]
pub struct EventsReport {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub size: u64,
    pub header_state: &'static str,
    pub chunks_read: bool,
    pub record_count: usize,
    /// Records whose event has a System element.
    pub with_system: usize,
    pub without_system: usize,
    /// EventRecordID differs from the record header number.
    pub record_id_differs: usize,
    /// TimeCreated differs from the record write time (remark only).
    pub time_differs: usize,
    pub channels: Vec<ChannelCount>,
    /// Sorted by count, most frequent first.
    pub kinds: Vec<EventKind>,
    pub all_records: bool,
    pub events: Vec<EventRow>,
    pub findings_total: usize,
    pub findings: Vec<Finding>,
    pub state: &'static str,
}

/// Remarks that do not make the file anomalous.
/// Remarks that do not change the file state. `event_record_id_differs` is
/// one of them because `wevtutil epl` renumbers record headers from 1 while
/// the event keeps its EventRecordID (VM 112, 18 December 2026); the count
/// stays in `record_id_differs` for originals where it is unexpected.
fn info_note(code: &str) -> bool {
    matches!(
        code,
        "event_time_differs" | "event_no_channel" | "event_record_id_differs"
    )
}

type KindKey = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<u16>,
    Option<u16>,
);

pub fn events(path: &Path, all: bool) -> Result<EventsReport> {
    use std::collections::HashMap;
    let mut rows = Vec::new();
    let mut kinds: HashMap<KindKey, usize> = HashMap::new();
    let mut channels: HashMap<Option<String>, usize> = HashMap::new();
    let (mut total, mut with_system, mut id_differs, mut time_differs) = (0, 0, 0, 0);
    let mut anomalous = 0;
    let mut findings = Vec::new();
    let s = scan_with(path, Keep::None, &mut |c, chunk, recs| {
        for r in recs {
            total += 1;
            let d = decode_record(c, chunk, r);
            let mut notes: Vec<&'static str> = r.flags.clone();
            let mut error = d.error.as_ref().map(|e| e.code);
            let system = match d.nodes.as_deref().and_then(binxml::root_element) {
                Some(root) => match SystemFields::read(root) {
                    Some((f, n)) => {
                        notes.extend(n);
                        Some(f)
                    }
                    None => {
                        error = Some("event_no_system");
                        None
                    }
                },
                None => None,
            };
            if let Some(f) = &system {
                with_system += 1;
                if f.record_id.is_some_and(|v| v != r.id) {
                    id_differs += 1;
                    notes.push("event_record_id_differs");
                }
                if f.time_created.is_some()
                    && r.written.utc.is_some()
                    && f.time_created != r.written.utc
                {
                    time_differs += 1;
                    notes.push("event_time_differs");
                }
                *kinds
                    .entry((
                        f.provider.clone(),
                        f.provider_guid.clone(),
                        f.event_source.clone(),
                        f.event_id,
                        f.qualifiers,
                    ))
                    .or_default() += 1;
                *channels.entry(f.channel.clone()).or_default() += 1;
            }
            if let Some(code) = error {
                findings.push(Finding::anomaly(
                    code,
                    format!(
                        "Record {} (offset {}): {}",
                        r.id,
                        r.offset,
                        event_note_text(code)
                    ),
                ));
            }
            for &n in &notes {
                let text = format!(
                    "Record {} (offset {}): {}",
                    r.id,
                    r.offset,
                    event_note_text(n)
                );
                findings.push(if info_note(n) {
                    Finding::info(n, text)
                } else {
                    Finding::anomaly(n, text)
                });
            }
            let flagged = error.is_some() || notes.iter().any(|n| !info_note(n));
            if flagged {
                anomalous += 1;
            }
            if all || flagged {
                rows.push(EventRow {
                    chunk: r.chunk,
                    offset: r.offset,
                    id: r.id,
                    written: r.written.clone(),
                    system,
                    error,
                    notes,
                });
            }
        }
    })?;
    let mut kinds: Vec<EventKind> = kinds
        .into_iter()
        .map(
            |((provider, provider_guid, event_source, event_id, qualifiers), count)| EventKind {
                provider,
                provider_guid,
                event_source,
                event_id,
                qualifiers,
                count,
            },
        )
        .collect();
    kinds.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.provider.cmp(&b.provider))
            .then_with(|| a.provider_guid.cmp(&b.provider_guid))
            .then_with(|| a.event_source.cmp(&b.event_source))
            .then_with(|| a.event_id.cmp(&b.event_id))
            .then_with(|| a.qualifiers.cmp(&b.qualifiers))
    });
    let mut channels: Vec<ChannelCount> = channels
        .into_iter()
        .map(|(channel, count)| ChannelCount { channel, count })
        .collect();
    channels.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.channel.cmp(&b.channel))
    });
    let findings_total = findings.len();
    if !all {
        findings.truncate(FINDINGS_SHOWN);
    }
    let record_state = s.record_state();
    let state = if record_state == "rejected" {
        "rejected"
    } else if record_state == "anomalies" || anomalous > 0 {
        "anomalies"
    } else {
        "ok"
    };
    Ok(EventsReport {
        schema: EVENTS_SCHEMA,
        header_state: s.header.state,
        chunks_read: s.chunks_read,
        record_count: total,
        with_system,
        without_system: total - with_system,
        record_id_differs: id_differs,
        time_differs,
        channels,
        kinds,
        all_records: all,
        events: rows,
        findings_total,
        findings,
        source: s.source,
        sha256: s.sha256,
        size: s.size,
        state,
    })
}

pub fn event_note_text(code: &str) -> &'static str {
    match code {
        "event_no_system" => "event without a System element",
        "event_no_provider" => "no provider (Name, Guid, or EventSourceName)",
        "event_no_id" => "no event number (EventID)",
        "event_id_invalid" => "EventID is not a 16-bit number; text kept",
        "event_qualifiers_invalid" => "Qualifiers is not a 16-bit number; skipped",
        "event_record_id_invalid" => "EventRecordID is not a number; skipped",
        "event_execution_invalid" => "ProcessID or ThreadID is not a number; skipped",
        "event_no_time" => "no creation time (TimeCreated/SystemTime)",
        "event_no_channel" => "no channel (Channel)",
        "event_record_id_differs" => "EventRecordID differs from the number in the record header",
        "event_time_differs" => "creation time differs from the record write time",
        c if c.starts_with("binxml_") => "event not read as XML (details: ev-xml)",
        c if c.starts_with("record_") => "record note (details: ev-records)",
        _ => "event note",
    }
}

fn note_text(code: &str) -> &'static str {
    match code {
        "binxml_value_size" => "value size does not fit the type; bytes shown in hexadecimal",
        "binxml_value_type" => "undocumented value type; bytes shown in hexadecimal",
        "binxml_substitution_missing" => "substitution without a value in the template; skipped",
        "binxml_entity_unknown" => "unknown entity; its name kept",
        "binxml_char_ref" => "reference to a nonexistent character; number kept",
        "binxml_utf16" => "UTF-16 text with an unpaired surrogate; replaced with U+FFFD",
        "binxml_name_terminator" => "name without a terminating zero",
        "binxml_fragment_version" => "XML fragment header has a version other than 1.1",
        _ => "decoder note",
    }
}

#[cfg(test)]
mod tests {
    use super::super::{CHUNK_HEADER, CHUNK_SIZE, HEADER_BLOCK, sample};
    use super::*;

    #[test]
    fn views_of_a_clean_file() {
        let d = sample::dir("views");
        let p = sample::write(&d, "a.evtx", &sample::file());
        let h = header(&p).unwrap();
        assert_eq!((h.schema, h.state), (HEADER_SCHEMA, "ok"));
        let c = chunks(&p, false).unwrap();
        assert_eq!(c.state, "ok");
        assert!(c.chunks.is_empty());
        assert_eq!(c.counts.ok, 2);
        assert_eq!(chunks(&p, true).unwrap().chunks.len(), 2);
        let r = records(&p, false).unwrap();
        assert_eq!((r.state, r.record_count, r.flagged_records), ("ok", 6, 0));
        assert_eq!((r.first_id, r.last_id), (Some(1), Some(6)));
        assert!(r.records.is_empty());
        assert_eq!(records(&p, true).unwrap().records.len(), 6);
    }

    #[test]
    fn flagged_records_and_rejected_file() {
        let d = sample::dir("views2");
        let mut f = sample::file_header(2, 7, 0);
        f.extend(sample::chunk(&[1, 2, 3]));
        let mut c = sample::chunk(&[5, 6]);
        c[CHUNK_HEADER + 64] = 1; // size copy of record 5
        sample::seal_chunk(&mut c);
        f.extend(c);
        let p = sample::write(&d, "a.evtx", &f);
        let r = records(&p, false).unwrap();
        assert_eq!(r.state, "anomalies");
        assert_eq!(r.flagged_records, 1);
        assert_eq!(r.records[0].flags, ["record_size_copy"]);
        let codes: Vec<&str> = r.findings.iter().map(|f| f.code).collect();
        assert_eq!(codes, ["record_size_copy", "record_id_gap_between_chunks"]);
        // Chunk sums were recomputed, so the container view stays clean.
        assert_eq!(chunks(&p, false).unwrap().state, "ok");

        let mut f = sample::file();
        f[1] = b'1';
        let p = sample::write(&d, "b.evtx", &f);
        assert_eq!(header(&p).unwrap().state, "rejected");
        assert_eq!(chunks(&p, false).unwrap().chunks_in_file, 0);
        assert_eq!(records(&p, false).unwrap().state, "rejected");
        assert_eq!(f.len(), HEADER_BLOCK + 2 * CHUNK_SIZE);
    }

    #[test]
    fn event_system_fields() {
        use super::super::binxml::build::{ev, records_of};
        let d = sample::dir("events");
        let mut a = ev(1);
        a.provider = "DiFiro-Lab";
        let mut b = ev(2);
        b.provider = "DiFiro-Inny";
        b.guid = None;
        let mut c = ev(3);
        c.provider = "DiFiro-Inny";
        c.guid = None;
        c.qualifiers = Some(0x4000);
        c.channel = "System";
        let mut e = ev(9); // EventRecordID 9 in record 4
        e.time += 10_000_000;
        let recs = records_of(&[(1, a), (2, b), (3, c), (4, e)], None);
        let mut f = sample::file_header(1, 5, 0);
        f.extend(sample::chunk_of(&recs));
        let p = sample::write(&d, "a.evtx", &f);
        let r = events(&p, true).unwrap();
        assert_eq!(r.schema, EVENTS_SCHEMA);
        assert_eq!((r.record_count, r.with_system, r.without_system), (4, 4, 0));
        assert_eq!((r.record_id_differs, r.time_differs), (1, 1));
        // Both differences are remarks: an export renumbers record headers.
        assert_eq!(r.state, "ok");
        // The same event number from different providers (and qualifiers)
        // gives three kinds, not one.
        type Row<'a> = (Option<&'a str>, Option<u16>, Option<u16>, usize);
        let k: Vec<Row> = r
            .kinds
            .iter()
            .map(|k| (k.provider.as_deref(), k.event_id, k.qualifiers, k.count))
            .collect();
        assert_eq!(
            k,
            [
                (Some("DiFiro-Lab"), Some(4624), None, 2),
                (Some("DiFiro-Inny"), Some(4624), None, 1),
                (Some("DiFiro-Inny"), Some(4624), Some(0x4000), 1),
            ]
        );
        assert_eq!(
            r.kinds[0].provider_guid.as_deref(),
            Some("{54849625-5478-4994-a5ba-3e3b0328c30d}")
        );
        assert_eq!(r.kinds[1].provider_guid, None);
        assert_eq!(
            r.channels,
            [
                ChannelCount {
                    channel: Some("Application".into()),
                    count: 3
                },
                ChannelCount {
                    channel: Some("System".into()),
                    count: 1
                },
            ]
        );
        let s = r.events[0].system.as_ref().unwrap();
        assert_eq!(
            s.time_created.as_deref(),
            Some("2026-12-18T08:00:00.0000000Z")
        );
        assert_eq!(s.time_created, r.events[0].written.utc);
        assert_eq!(
            (s.record_id, s.computer.as_deref()),
            (Some(1), Some("LAB-01"))
        );
        assert_eq!(s.user_sid.as_deref(), Some("S-1-5-18"));
        assert_eq!(
            r.events[2].system.as_ref().unwrap().full_id(),
            Some(0x4000_1210)
        );
        assert_eq!(
            r.events[3].notes,
            ["event_record_id_differs", "event_time_differs"]
        );
        let kinds: Vec<&str> = r.findings.iter().map(|f| f.kind).collect();
        assert_eq!(kinds, ["info", "info"]);

        // Without --records only anomalous records are listed; remarks alone
        // do not list a record.
        let r = events(&p, false).unwrap();
        assert!(r.events.is_empty());
        assert_eq!(r.findings.len(), 2);

        let mut e = ev(2);
        e.time += 1;
        let recs = records_of(&[(1, ev(1)), (2, e)], None);
        let mut f = sample::file_header(1, 3, 0);
        f.extend(sample::chunk_of(&recs));
        let p = sample::write(&d, "b.evtx", &f);
        let r = events(&p, false).unwrap();
        assert_eq!((r.state, r.time_differs, r.events.len()), ("ok", 1, 0));
        assert_eq!(r.findings[0].kind, "info");

        // A record without its template keeps its number and gets no fields.
        let mut f = sample::file_header(1, 4, 0);
        f.extend(sample::chunk_of(
            &super::super::binxml::build::event_records(&[1, 2, 3], Some(2)),
        ));
        let p = sample::write(&d, "c.evtx", &f);
        let r = events(&p, false).unwrap();
        assert_eq!(
            (r.state, r.with_system, r.without_system),
            ("anomalies", 2, 1)
        );
        assert_eq!(r.events[0].id, 2);
        assert!(r.events[0].system.is_none());
        assert_eq!(r.events[0].error, Some("binxml_template_missing"));
        assert_eq!(r.kinds[0].count, 2);
    }

    #[test]
    fn event_xml_view() {
        use super::super::binxml::build::event_records;
        let d = sample::dir("xml");
        let mut f = sample::file_header(2, 7, 0);
        f.extend(sample::chunk_of(&event_records(&[1, 2, 3], None)));
        f.extend(sample::chunk_of(&event_records(&[4, 5, 6], Some(5))));
        let p = sample::write(&d, "a.evtx", &f);
        assert_eq!(records(&p, false).unwrap().state, "ok");
        let x = xml(&p, false).unwrap();
        assert_eq!(x.state, "anomalies");
        assert_eq!((x.record_count, x.decoded, x.not_decoded), (6, 5, 1));
        assert_eq!((x.template_missing, x.flagged), (1, 1));
        assert_eq!(
            x.templates,
            TemplateCounts {
                inline: 2,
                referenced: 4,
                distinct: 2
            }
        );
        // The record without its template keeps number, offset and values.
        let e = &x.events[0];
        assert_eq!((e.id, e.chunk), (5, 1));
        assert!(e.xml.is_none());
        assert_eq!(e.error.as_ref().unwrap().code, "binxml_template_missing");
        assert_eq!(e.template.as_ref().unwrap().definition_offset, 0xffff_fff0);
        assert_eq!(e.values[5].text, "5");
        assert_eq!(x.findings[0].code, "binxml_template_missing");
        let all = xml(&p, true).unwrap();
        assert_eq!(all.events.len(), 6);
        let x4 = all.events[3].xml.as_deref().unwrap();
        assert!(x4.contains("<EventRecordID>4</EventRecordID>"), "{x4}");
        assert!(all.events[3].values.is_empty());

        let mut f = sample::file_header(1, 4, 0);
        f.extend(sample::chunk_of(&event_records(&[1, 2, 3], None)));
        let p = sample::write(&d, "b.evtx", &f);
        let x = xml(&p, false).unwrap();
        assert_eq!((x.state, x.decoded, x.events.len()), ("ok", 3, 0));
        // Pattern payloads of the record samples are no binary XML.
        let p = sample::write(&d, "c.evtx", &sample::file());
        let x = xml(&p, false).unwrap();
        assert_eq!((x.state, x.not_decoded), ("anomalies", 6));
    }
}
