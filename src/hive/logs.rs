//! REG-09. Transaction logs (LOG, LOG1, LOG2) bound to one hive copy. Each
//! log is read once, only for reading, and judged: does it belong to this
//! hive, is it valid, and which of its entries would recovery apply. A log
//! of another hive is never applicable. Nothing is applied here: replaying
//! the plan on a derived copy is REG-10.
//!
//! Format: the specification named in `hive/mod.rs`, sections "Format of
//! transaction log files", "Dirty state of a hive" and "Multiple
//! transaction log files". Marvin32 is written from its published
//! description (seed and mixing steps), no code was copied.
use super::header::{self, BASE, Checksum, Filetime, Finding, Header, Utf16Field};
use crate::Result;
use serde::Serialize;
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "difiro.hive-logs/1";
/// Length of the base block copy at the start of a log file.
const SECTOR: usize = 512;
/// Size of a log entry header up to the first dirty page reference.
const ENTRY_HEADER: usize = 40;
/// Marvin32 seed of log entry hashes, bytes 82 EF 4D 88 7A 4E 55 C5.
const SEED: u64 = 0x82EF_4D88_7A4E_55C5;
/// Sibling log names, in the order recovery tries them.
const SUFFIXES: [&str; 3] = ["LOG1", "LOG2", "LOG"];

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().expect("4 bytes"))
}
fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().expect("8 bytes"))
}

/// Marvin32 of `data` with a 64-bit seed: the low half of the seed starts
/// the first state word, the high half the second. Tail bytes are packed
/// little-endian under a 0x80 marker, then a zero word ends the hash.
pub fn marvin32(data: &[u8], seed: u64) -> u64 {
    fn mix(s: &mut (u32, u32), v: u32) {
        let (mut lo, mut hi) = *s;
        lo = lo.wrapping_add(v);
        hi ^= lo;
        lo = lo.rotate_left(20).wrapping_add(hi);
        hi = hi.rotate_left(9) ^ lo;
        lo = lo.rotate_left(27).wrapping_add(hi);
        hi = hi.rotate_left(19);
        *s = (lo, hi);
    }
    let mut s = (seed as u32, (seed >> 32) as u32);
    let (words, tail) = data.as_chunks::<4>();
    for w in words {
        mix(&mut s, u32::from_le_bytes(*w));
    }
    let last = tail
        .iter()
        .rev()
        .fold(0x80u32, |acc, b| (acc << 8) | u32::from(*b));
    mix(&mut s, last);
    mix(&mut s, 0);
    (u64::from(s.1) << 32) | u64::from(s.0)
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Primary {
    /// State from REG-03: "clean", "needs_logs" or "anomalies".
    pub state: &'static str,
    /// Wrong checksum or unequal sequence numbers.
    pub dirty: bool,
    pub base_valid: bool,
    pub primary_sequence: String,
    pub secondary_sequence: String,
    pub last_written: Filetime,
    /// Stands in for the last written time when the base block is invalid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_bin_timestamp: Option<Filetime>,
    pub hive_bins_data_size: String,
    pub file_name: Utf16Field,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ktm_ids: Option<KtmIds>,
}

#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct KtmIds {
    pub rm_id: String,
    pub log_id: String,
    pub tm_id: String,
}

fn ktm_ids(b: &[u8]) -> Option<KtmIds> {
    (&b[164..168] == b"rmtm").then(|| {
        let g = |r: std::ops::Range<usize>| {
            let x = &b[r];
            format!(
                "{:08x}-{:04x}-{:04x}-{}-{}",
                u32_at(x, 0),
                u16::from_le_bytes([x[4], x[5]]),
                u16::from_le_bytes([x[6], x[7]]),
                hex(&x[8..10]),
                hex(&x[10..16])
            )
        };
        KtmIds {
            rm_id: g(112..128),
            log_id: g(128..144),
            tm_id: g(148..164),
        }
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The base block copy in the first sector of a log.
#[derive(Serialize, PartialEq, Debug)]
pub struct LogBase {
    pub signature_ok: bool,
    pub primary_sequence: String,
    pub secondary_sequence: String,
    pub last_written: Filetime,
    pub version: String,
    pub file_type: String,
    pub file_type_name: &'static str,
    pub hive_bins_data_size: String,
    pub clustering_factor: String,
    pub file_name: Utf16Field,
    pub checksum: Checksum,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ktm_ids: Option<KtmIds>,
}

/// What ties the log to the hive copy. "match", "mismatch" or "unknown";
/// for KTM also "absent" when neither block carries the fields.
#[derive(Serialize, PartialEq, Debug)]
pub struct Identity {
    pub file_name: &'static str,
    pub ktm: &'static str,
    /// Old format only: last written time equal to the primary's.
    pub timestamp: &'static str,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct HashCheck {
    pub stored: String,
    pub computed: String,
    pub valid: bool,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct PageRef {
    pub offset: String,
    pub size: String,
}

/// One HvLE log entry (new format).
#[derive(Serialize, PartialEq, Debug)]
pub struct Entry {
    pub offset: String,
    pub size: String,
    pub flags: String,
    pub sequence: String,
    pub hive_bins_data_size: String,
    pub dirty_pages: String,
    pub hash1: HashCheck,
    pub hash2: HashCheck,
    /// "ok" or the first fault: "hash1", "hash2", "data_size",
    /// "page_count", "page_bounds".
    pub state: &'static str,
    pub pages: Vec<PageRef>,
    /// Sequence number not below the one in the log's base block.
    pub subsequent: bool,
    /// Part of the chain recovery would apply.
    pub in_chain: bool,
}

/// Dirty vector and dirty pages (old format).
#[derive(Serialize, PartialEq, Debug)]
pub struct DirtyVector {
    pub offset: String,
    pub signature_ok: bool,
    pub bitmap_bits: String,
    pub dirty_pages: String,
    pub pages_offset: String,
    /// Every dirty page is inside the file.
    pub pages_complete: bool,
    /// Only bytes 0x00 and 0xFF in the bitmap, as Windows writes it.
    pub bitmap_whole_blocks: bool,
}

#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Chain {
    pub first: String,
    pub last: String,
    pub entries: String,
    pub hive_bins_data_size: String,
    /// Why the chain ended: "end", "gap", "invalid_entry".
    pub stop: &'static str,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Log {
    pub path: String,
    pub size: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// "new", "old", "empty", "unknown" or "unreadable".
    pub format: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<LogBase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<Identity>,
    /// "applicable", "not_needed", "stale", "foreign", "invalid", "empty",
    /// "unreadable".
    pub verdict: &'static str,
    pub verdict_text: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<Entry>,
    /// Where and why the walk over entries ended (new format).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entries_end: Option<WalkEnd>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dirty_vector: Option<DirtyVector>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<Chain>,
    pub findings: Vec<Finding>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct WalkEnd {
    pub offset: String,
    /// "end_of_file", "zeros", "no_signature", "entry_size", "entry_cut".
    pub reason: &'static str,
    /// Bytes from `offset` to the end of the file.
    pub remaining: String,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Step {
    pub log: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entries: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dirty_pages: Option<String>,
}

/// The order in which recovery would use the logs. Never applied here.
#[derive(Serialize, PartialEq, Debug)]
pub struct Plan {
    pub applied: bool,
    /// "none", "new", "old".
    pub format: &'static str,
    pub steps: Vec<Step>,
    pub gaps: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_sequence: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hive_bins_data_size: Option<String>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Logs {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    /// "given" when logs were named, "siblings" when found next to the copy.
    pub discovery: &'static str,
    /// "complete" every log was read; "incomplete" some could not be.
    pub state: &'static str,
    /// "not_needed", "possible", "partial" (a gap or a stop), "none".
    pub recovery: &'static str,
    pub primary: Primary,
    pub logs: Vec<Log>,
    pub plan: Plan,
    pub findings: Vec<Finding>,
}

fn note(list: &mut Vec<Finding>, kind: &'static str, code: &'static str, text: String) {
    list.push(Finding { kind, code, text });
}

fn primary(h: &Header, bytes: &[u8]) -> Primary {
    let b = &bytes[..BASE];
    Primary {
        state: h.state,
        dirty: h.findings.iter().any(|f| f.kind == "dirty"),
        base_valid: h.checksum.valid,
        primary_sequence: h.primary_sequence.clone(),
        secondary_sequence: h.secondary_sequence.clone(),
        last_written: h.last_written.clone(),
        first_bin_timestamp: h.first_bin.as_ref().map(|f| f.timestamp.clone()),
        hive_bins_data_size: h.hive_bins_data_size.clone(),
        file_name: Utf16Field::decode(&b[48..112]),
        ktm_ids: ktm_ids(b),
    }
}

fn file_type_name(t: u32) -> &'static str {
    match t {
        0 => "primary",
        1 => "log_old_format",
        2 => "log_nt_2000",
        6 => "log_new_format",
        _ => "unknown",
    }
}

fn log_base(b: &[u8]) -> LogBase {
    let (stored, computed) = (u32_at(b, 508), header::checksum(b));
    let t = u32_at(b, 28);
    LogBase {
        signature_ok: &b[..4] == b"regf",
        primary_sequence: u32_at(b, 4).to_string(),
        secondary_sequence: u32_at(b, 8).to_string(),
        last_written: Filetime::new(u64_at(b, 12)),
        version: format!("{}.{}", u32_at(b, 20), u32_at(b, 24)),
        file_type: t.to_string(),
        file_type_name: file_type_name(t),
        hive_bins_data_size: u32_at(b, 40).to_string(),
        clustering_factor: u32_at(b, 44).to_string(),
        file_name: Utf16Field::decode(&b[48..112]),
        checksum: Checksum {
            stored: format!("{stored:08x}"),
            computed: format!("{computed:08x}"),
            valid: stored == computed,
        },
        ktm_ids: ktm_ids(b),
    }
}

fn hash_check(stored: u64, computed: u64) -> HashCheck {
    HashCheck {
        stored: format!("{stored:016x}"),
        computed: format!("{computed:016x}"),
        valid: stored == computed,
    }
}

/// Walks HvLE entries from the second sector. The walk goes on past a
/// faulty entry while its size field is sane, so old entries stay listed.
fn walk_entries(b: &[u8]) -> (Vec<Entry>, WalkEnd) {
    let mut entries = Vec::new();
    let mut at = SECTOR;
    let end = |at: usize, reason| WalkEnd {
        offset: at.to_string(),
        reason,
        remaining: (b.len() - at).to_string(),
    };
    loop {
        if at >= b.len() {
            return (entries, end(at.min(b.len()), "end_of_file"));
        }
        let rest = &b[at..];
        if rest.len() < ENTRY_HEADER || &rest[..4] != b"HvLE" {
            let reason = if rest.iter().all(|x| *x == 0) {
                "zeros"
            } else {
                "no_signature"
            };
            return (entries, end(at, reason));
        }
        let size = u32_at(rest, 4) as usize;
        if size < SECTOR || !size.is_multiple_of(SECTOR) {
            return (entries, end(at, "entry_size"));
        }
        if size > rest.len() {
            return (entries, end(at, "entry_cut"));
        }
        let e = &rest[..size];
        let data = u32_at(e, 16);
        let count = u32_at(e, 20) as usize;
        let (h1, h2) = (u64_at(e, 24), u64_at(e, 32));
        let hash1 = hash_check(h1, marvin32(&e[ENTRY_HEADER..], SEED));
        let hash2 = hash_check(h2, marvin32(&e[..32], SEED));
        let mut pages = Vec::new();
        let mut state = "ok";
        let refs_end = count
            .checked_mul(8)
            .and_then(|n| n.checked_add(ENTRY_HEADER));
        match refs_end {
            Some(r) if r <= size => {
                let mut total = 0u64;
                for i in 0..count {
                    let p = ENTRY_HEADER + 8 * i;
                    let (off, len) = (u32_at(e, p), u32_at(e, p + 4));
                    total += u64::from(len);
                    if u64::from(off) + u64::from(len) > u64::from(data) && state == "ok" {
                        state = "page_bounds";
                    }
                    pages.push(PageRef {
                        offset: off.to_string(),
                        size: len.to_string(),
                    });
                }
                if r as u64 + total > size as u64 && state == "ok" {
                    state = "page_bounds";
                }
            }
            _ => state = "page_count",
        }
        // Faults in the order recovery checks them.
        if !hash1.valid {
            state = "hash1";
        } else if !hash2.valid {
            state = "hash2";
        } else if data == 0 || !data.is_multiple_of(4096) {
            state = "data_size";
        }
        entries.push(Entry {
            offset: at.to_string(),
            size: size.to_string(),
            flags: format!("{:08x}", u32_at(e, 8)),
            sequence: u32_at(e, 12).to_string(),
            hive_bins_data_size: data.to_string(),
            dirty_pages: count.to_string(),
            hash1,
            hash2,
            state,
            pages,
            subsequent: false,
            in_chain: false,
        });
        at += size;
    }
}

fn dirty_vector(b: &[u8], data: u32, clustering: u32) -> DirtyVector {
    let sector = SECTOR * clustering.clamp(1, 8) as usize;
    let bits = (data / 512) as usize;
    let bitmap = &b[(sector + 4).min(b.len())..(sector + 4 + bits.div_ceil(8)).min(b.len())];
    let set: usize = bitmap
        .iter()
        .enumerate()
        .map(|(i, x)| {
            let valid = (bits - 8 * i).min(8);
            (x & (0xffu16 >> (8 - valid)) as u8).count_ones() as usize
        })
        .sum();
    let vector_end = sector + 4 + bits.div_ceil(8);
    let pages_offset = vector_end.div_ceil(sector) * sector;
    DirtyVector {
        offset: sector.to_string(),
        signature_ok: b.len() >= sector + 4 && &b[sector..sector + 4] == b"DIRT",
        bitmap_bits: bits.to_string(),
        dirty_pages: set.to_string(),
        pages_offset: pages_offset.to_string(),
        pages_complete: bitmap.len() == bits.div_ceil(8) && pages_offset + 512 * set <= b.len(),
        bitmap_whole_blocks: bitmap.iter().all(|x| *x == 0 || *x == 0xff),
    }
}

fn parse_seq(s: &str) -> u32 {
    s.parse().expect("number written by this module")
}

/// Judges one log against the primary. `bytes` is None when the log could
/// not be read; then `error` holds the reason.
fn judge(path: &Path, read: &Result<super::Loaded>, p: &Primary) -> Log {
    let mut log = Log {
        path: path.to_string_lossy().into_owned(),
        size: "0".into(),
        sha256: None,
        error: None,
        format: "unreadable",
        base: None,
        identity: None,
        verdict: "unreadable",
        verdict_text: String::new(),
        entries: Vec::new(),
        entries_end: None,
        dirty_vector: None,
        chain: None,
        findings: Vec::new(),
    };
    let loaded = match read {
        Ok(l) => l,
        Err(e) => {
            log.verdict_text = format!("Log not read: {e}");
            log.error = Some(e.to_string());
            return log;
        }
    };
    let b = &loaded.bytes;
    log.size = b.len().to_string();
    log.sha256 = Some(loaded.sha256.clone());
    if b.is_empty() || (b.len() >= SECTOR && b[..SECTOR].iter().all(|x| *x == 0)) {
        log.format = "empty";
        log.verdict = "empty";
        log.verdict_text = "Empty log: no copy of the base block, nothing to apply".into();
        return log;
    }
    if b.len() < SECTOR {
        log.format = "unknown";
        log.verdict = "invalid";
        log.verdict_text = format!("Log has {} B, less than the 512 B base block", b.len());
        note(
            &mut log.findings,
            "anomaly",
            "log_short",
            log.verdict_text.clone(),
        );
        return log;
    }
    let base = log_base(&b[..SECTOR]);
    let t = parse_seq(&base.file_type);
    log.format = match t {
        6 => "new",
        1 | 2 => "old",
        _ => "unknown",
    };
    let (seq1, seq2) = (
        parse_seq(&base.primary_sequence),
        parse_seq(&base.secondary_sequence),
    );
    let mut faults = Vec::new();
    if !base.signature_ok {
        faults.push("no regf signature");
    }
    if !base.checksum.valid {
        faults.push("invalid checksum of the base block copy");
    }
    if seq1 != seq2 {
        faults.push("different sequence numbers in the base block copy");
    }
    if log.format == "unknown" {
        faults.push("file type is not a log (1, 2, or 6)");
    }

    // Identity: the copy of the base block comes from the same hive in
    // memory, so its file name and KTM identifiers equal the primary's.
    let name = if base.file_name.raw_hex == p.file_name.raw_hex {
        "match"
    } else {
        "mismatch"
    };
    let ktm = match (&base.ktm_ids, &p.ktm_ids) {
        (Some(a), Some(b)) if a == b => "match",
        (Some(_), Some(_)) => "mismatch",
        (None, None) => "absent",
        _ => "unknown",
    };
    let primary_time = if p.base_valid {
        &p.last_written
    } else {
        p.first_bin_timestamp.as_ref().unwrap_or(&p.last_written)
    };
    let timestamp = match log.format {
        "old" if base.last_written == *primary_time => "match",
        "old" => "mismatch",
        _ => "unknown",
    };
    if ktm == "unknown" {
        note(
            &mut log.findings,
            "info",
            "ktm_partial",
            "KTM fields are present in only one of the base blocks: identity taken from the file name".into(),
        );
    }
    log.identity = Some(Identity {
        file_name: name,
        ktm,
        timestamp,
    });

    if log.format == "new" {
        let (mut entries, end) = walk_entries(b);
        for e in &mut entries {
            e.subsequent = parse_seq(&e.sequence) >= seq1;
        }
        if end.reason == "no_signature" || end.reason == "entry_size" || end.reason == "entry_cut" {
            note(
                &mut log.findings,
                "info",
                "entries_end",
                format!(
                    "Entry scan ended at {} ({}), followed by {} B of remnant data",
                    end.offset, end.reason, end.remaining
                ),
            );
        }
        log.entries = entries;
        log.entries_end = Some(end);
    } else if log.format == "old" {
        log.dirty_vector = Some(dirty_vector(
            b,
            parse_seq(&base.hive_bins_data_size),
            parse_seq(&base.clustering_factor),
        ));
    }

    let bad_base = !faults.is_empty();
    let foreign = name == "mismatch" || ktm == "mismatch";
    log.base = Some(base);
    if bad_base {
        log.verdict = "invalid";
        log.verdict_text = format!("Invalid log: {}", faults.join(", "));
        for f in &faults {
            note(&mut log.findings, "anomaly", "log_base", (*f).into());
        }
        return log;
    }
    if foreign {
        log.verdict = "foreign";
        log.verdict_text =
            format!("Log of another hive (file name: {name}, KTM: {ktm}): never applied");
        note(
            &mut log.findings,
            "anomaly",
            "foreign_log",
            log.verdict_text.clone(),
        );
        return log;
    }

    let (chain, why) = match log.format {
        "new" => new_chain(&mut log.entries, seq1, p),
        _ => old_ready(log.dirty_vector.as_ref(), timestamp),
    };
    log.chain = chain;
    match (&log.chain, log.format) {
        (Some(_), _) | (None, "old") if why.is_empty() => {
            if p.dirty {
                log.verdict = "applicable";
                log.verdict_text = match &log.chain {
                    Some(c) => format!(
                        "Log of this hive: entries {}–{} ({}) to apply to a derived copy",
                        c.first, c.last, c.entries
                    ),
                    None => "Log of this hive (old format): dirty pages to apply to a derived copy"
                        .into(),
                };
            } else {
                log.verdict = "not_needed";
                log.verdict_text =
                    "Log of this hive, but the copy is clean: further entries are skipped".into();
            }
        }
        _ => {
            log.verdict = "stale";
            log.verdict_text = format!("Log of this hive without entries to apply: {why}");
        }
    }
    log
}

/// The chain recovery would apply from one new-format log: it starts at
/// the first entry, which must carry the base block's sequence number and
/// (with a valid primary) not be below the primary's secondary number; it
/// stops at the first faulty entry or the first missing number.
fn new_chain(entries: &mut [Entry], seq1: u32, p: &Primary) -> (Option<Chain>, String) {
    let Some(first) = entries.first() else {
        return (None, "no HvLE entries".into());
    };
    let start = parse_seq(&first.sequence);
    if first.state != "ok" {
        return (None, format!("first entry is faulty ({})", first.state));
    }
    if start != seq1 {
        return (
            None,
            format!("first entry has number {start}, the base block copy {seq1}"),
        );
    }
    let secondary = parse_seq(&p.secondary_sequence);
    if p.base_valid && start < secondary {
        return (
            None,
            format!("first entry {start} is older than number {secondary} of the hive copy"),
        );
    }
    let mut last = start;
    let mut count = 0usize;
    let mut stop = "end";
    for (i, e) in entries.iter_mut().enumerate() {
        let n = parse_seq(&e.sequence);
        if i > 0 && n != last.wrapping_add(1) {
            stop = "gap";
            break;
        }
        if e.state != "ok" {
            stop = "invalid_entry";
            break;
        }
        e.in_chain = true;
        last = n;
        count += 1;
    }
    let data = entries[count - 1].hive_bins_data_size.clone();
    (
        Some(Chain {
            first: start.to_string(),
            last: last.to_string(),
            entries: count.to_string(),
            hive_bins_data_size: data,
            stop,
        }),
        String::new(),
    )
}

fn old_ready(v: Option<&DirtyVector>, timestamp: &str) -> (Option<Chain>, String) {
    let Some(v) = v else {
        return (None, "no dirty page vector".into());
    };
    let why = if !v.signature_ok {
        "no DIRT signature"
    } else if !v.pages_complete {
        "dirty pages truncated"
    } else if v.dirty_pages == "0" {
        "vector without dirty pages"
    } else if timestamp != "match" {
        "write time differs from the time of the hive copy"
    } else {
        ""
    };
    (None, why.into())
}

/// Recovery order: with a valid primary all new-format chains from the
/// earliest, each next one expected at N + 1; with an invalid primary only
/// the log with the latest entries. Old format: the first applicable log.
fn plan(logs: &[Log], p: &Primary, findings: &mut Vec<Finding>) -> Plan {
    let mut plan = Plan {
        applied: false,
        format: "none",
        steps: Vec::new(),
        gaps: Vec::new(),
        last_sequence: None,
        hive_bins_data_size: None,
    };
    let usable: Vec<&Log> = logs.iter().filter(|l| l.verdict == "applicable").collect();
    let mut chains: Vec<(&Log, &Chain)> = usable
        .iter()
        .filter_map(|l| l.chain.as_ref().map(|c| (*l, c)))
        .collect();
    if !chains.is_empty() {
        plan.format = "new";
        chains.sort_by_key(|(_, c)| parse_seq(&c.first));
        if !p.base_valid {
            let latest = *chains
                .iter()
                .max_by_key(|(_, c)| parse_seq(&c.last))
                .expect("not empty");
            chains = vec![latest];
            note(
                findings,
                "info",
                "latest_log_only",
                "Base block of the copy is invalid: only the log with the newest entries is used"
                    .into(),
            );
        }
        let mut last: Option<u32> = None;
        for (l, c) in chains {
            let first = parse_seq(&c.first);
            if let Some(n) = last
                && first != n.wrapping_add(1)
            {
                plan.gaps.push(format!(
                    "After entry {n} the next log starts at {first}: replay ends at {n}"
                ));
                break;
            }
            plan.steps.push(Step {
                log: l.path.clone(),
                first: Some(c.first.clone()),
                last: Some(c.last.clone()),
                entries: Some(c.entries.clone()),
                dirty_pages: None,
            });
            last = Some(parse_seq(&c.last));
            plan.hive_bins_data_size = Some(c.hive_bins_data_size.clone());
            if c.stop != "end" {
                plan.gaps.push(format!(
                    "Log {} stops the replay at entry {} ({})",
                    l.path, c.last, c.stop
                ));
            }
        }
        plan.last_sequence = last.map(|n| n.to_string());
        if usable.iter().any(|l| l.format == "old") {
            note(
                findings,
                "info",
                "mixed_formats",
                "Logs in both formats: the plan covers only the new format".into(),
            );
        }
    } else if let Some(l) = usable.iter().find(|l| l.format == "old") {
        plan.format = "old";
        plan.steps.push(Step {
            log: l.path.clone(),
            first: None,
            last: None,
            entries: None,
            dirty_pages: l.dirty_vector.as_ref().map(|v| v.dirty_pages.clone()),
        });
        if usable.len() > 1 {
            note(
                findings,
                "info",
                "old_format_single",
                "Old format: the first matching log is used".into(),
            );
        }
    }
    plan
}

/// Sibling logs of a copy: NAME.LOG1, NAME.LOG2, NAME.LOG, letter case
/// ignored as on Windows.
pub fn siblings(copy: &Path) -> Vec<PathBuf> {
    let (Some(dir), Some(name)) = (copy.parent(), copy.file_name()) else {
        return Vec::new();
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let name = name.to_string_lossy().to_lowercase();
    let Ok(read) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<(usize, PathBuf)> = read
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().to_lowercase();
            SUFFIXES
                .iter()
                .position(|s| n == format!("{name}.{}", s.to_lowercase()))
                .map(|i| (i, e.path()))
        })
        .collect();
    found.sort();
    found.into_iter().map(|(_, p)| p).collect()
}

/// Binds logs to a hive already read. `logs` pairs each path with the
/// result of reading it.
pub fn bind(
    bytes: &[u8],
    sha256: &str,
    source: &str,
    discovery: &'static str,
    logs: &[(PathBuf, Result<super::Loaded>)],
) -> Result<Logs> {
    let h = header::parse(bytes, bytes.len() as u64, source, sha256)?;
    let p = primary(&h, bytes);
    let mut findings = Vec::new();
    let logs: Vec<Log> = logs.iter().map(|(path, r)| judge(path, r, &p)).collect();
    if logs.is_empty() {
        note(
            &mut findings,
            "info",
            "no_logs",
            "No logs provided and none found next to the copy".into(),
        );
    }
    let plan = plan(&logs, &p, &mut findings);
    let recovery = if !p.dirty {
        "not_needed"
    } else if plan.steps.is_empty() {
        "none"
    } else if plan.gaps.is_empty() {
        "possible"
    } else {
        "partial"
    };
    if p.dirty && plan.steps.is_empty() {
        note(
            &mut findings,
            "anomaly",
            "no_applicable_log",
            "The copy requires logs, but none match: the read will lack unwritten transactions"
                .into(),
        );
    }
    let state = if logs.iter().any(|l| l.verdict == "unreadable") {
        "incomplete"
    } else {
        "complete"
    };
    Ok(Logs {
        schema: SCHEMA,
        source: source.into(),
        sha256: sha256.into(),
        discovery,
        state,
        recovery,
        primary: p,
        logs,
        plan,
        findings,
    })
}

/// Logs to use for a copy: the named ones, or else its siblings.
pub fn chosen(copy: &Path, named: &[PathBuf]) -> (&'static str, Vec<PathBuf>) {
    if named.is_empty() {
        ("siblings", siblings(copy))
    } else {
        ("given", named.to_vec())
    }
}

/// Reads each log once, only for reading; a failure stays with its path.
pub fn load_logs(paths: Vec<PathBuf>) -> Vec<(PathBuf, Result<super::Loaded>)> {
    paths
        .into_iter()
        .map(|p| {
            let r = super::load(&p);
            (p, r)
        })
        .collect()
}

/// Reads the copy and its logs once each, only for reading. With no logs
/// named, siblings NAME.LOG1, NAME.LOG2 and NAME.LOG are used.
pub fn read(copy: &Path, named: &[PathBuf]) -> Result<Logs> {
    let loaded = super::load(copy)?;
    let (discovery, paths) = chosen(copy, named);
    let logs = load_logs(paths);
    bind(
        &loaded.bytes,
        &loaded.sha256,
        &copy.to_string_lossy(),
        discovery,
        &logs,
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::hive::header::tests::{hive, seal};

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn marvin32_reference_vectors() {
        // The 30 vectors of dotnet/corefx MarvinTests.cs, 64-bit output.
        let (s1, s2, s3) = (
            0x004F_B61A_001B_DBCC,
            0x804F_B61A_001B_DBCC,
            0x804F_B61A_801B_DBCC,
        );
        for (seed, hex_in, want) in [
            (s1, "", 0x30ED_35C1_00CD_3C7Du64),
            (s1, "af", 0x48E7_3FC7_7D75_DDC1),
            (s1, "e70f", 0xB5F6_E1FC_485D_BFF8),
            (s1, "37f495", 0xF0B0_7C78_9B8C_F7E8),
            (s1, "8642dc59", 0x7008_F2E8_7E9C_F556),
            (s1, "153fb79826", 0xE6C0_8C6D_A2AF_A997),
            (s1, "0932e6246c47", 0x6F04_BF1A_5EA2_4060),
            (s1, "ab427ea8d10fc7", 0xE118_47E4_F067_8C41),
            (s2, "", 0x10A9_D5D3_996F_D65D),
            (s2, "af", 0x6820_1F91_960E_BF91),
            (s2, "e70f", 0x64B5_8163_1F6A_B378),
            (s2, "37f495", 0xE1F2_DFA6_E513_1408),
            (s2, "8642dc59", 0x3628_9D96_54FB_49F6),
            (s2, "153fb79826", 0x0A06_114B_1346_4DBD),
            (s2, "0932e6246c47", 0xD6DD_5E40_AD1B_C2ED),
            (s2, "ab427ea8d10fc7", 0xE203_987D_BA25_2FB3),
            (s3, "00", 0xA37F_B0DA_2ECA_E06C),
            (s3, "ff", 0xFECE_F370_701A_E054),
            (s3, "00ff", 0xA638_E757_0004_8880),
            (s3, "ff00", 0xBDFB_46D9_6973_0E2A),
            (s3, "ff00ff", 0x9D85_77C0_FE0D_30BF),
            (s3, "00ff00", 0x4F9F_BDDE_1509_9497),
            (s3, "00ff00ff", 0x24EA_A279_D9A5_29CA),
            (s3, "ff00ff00", 0xD3BE_C772_6B05_7943),
            (s3, "ff00ff00ff", 0x920B_62BB_CA3E_0B72),
            (s3, "00ff00ff00", 0x1D7D_DF9D_FDF3_C1BF),
            (s3, "00ff00ff00ff", 0xEC21_276A_17E8_21A5),
            (s3, "ff00ff00ff00", 0x6911_A53C_A8C1_2254),
            (s3, "ff00ff00ff00ff", 0xFDFD_187B_1D3C_E784),
            (s3, "00ff00ff00ff00", 0x7187_6F2E_FB1B_0EE8),
        ] {
            assert_eq!(marvin32(&unhex(hex_in), seed), want, "{seed:x} {hex_in}");
        }
    }

    const NAME: &str = "LAB\\NTUSER.DAT";

    /// Primary copy: sequence numbers 8 and 7 make it dirty, 7 and 7 clean.
    pub(crate) fn primary_copy(seq1: u32, seq2: u32) -> Vec<u8> {
        let mut b = hive(4096);
        b[4..8].copy_from_slice(&seq1.to_le_bytes());
        b[8..12].copy_from_slice(&seq2.to_le_bytes());
        seal(&mut b);
        b
    }

    fn set_name(b: &mut [u8], name: &str) {
        b[48..112].fill(0);
        for (i, u) in name.encode_utf16().enumerate() {
            b[48 + 2 * i..50 + 2 * i].copy_from_slice(&u.to_le_bytes());
        }
    }

    fn set_ktm(b: &mut [u8], fill: u8) {
        b[112..164].fill(fill);
        b[164..168].copy_from_slice(b"rmtm");
    }

    /// The base block copy of a log: the primary's first sector with the
    /// given sequence number on both places and file type 6 (or `t`).
    fn log_base_block(seq: u32, t: u32, name: &str) -> Vec<u8> {
        let mut b = hive(4096)[..SECTOR].to_vec();
        b[4..8].copy_from_slice(&seq.to_le_bytes());
        b[8..12].copy_from_slice(&seq.to_le_bytes());
        b[28..32].copy_from_slice(&t.to_le_bytes());
        set_name(&mut b, name);
        seal(&mut b);
        b
    }

    /// One HvLE entry with valid hashes; pages are (offset, size) in the
    /// hive bins data, filled with `fill`.
    pub(crate) fn entry(seq: u32, data: u32, pages: &[(u32, u32)], fill: u8) -> Vec<u8> {
        let body: u32 = pages.iter().map(|p| p.1).sum();
        let raw = ENTRY_HEADER + 8 * pages.len() + body as usize;
        let size = raw.div_ceil(SECTOR) * SECTOR;
        let mut e = vec![0u8; size];
        e[..4].copy_from_slice(b"HvLE");
        for (i, v) in [
            (4, size as u32),
            (12, seq),
            (16, data),
            (20, pages.len() as u32),
        ] {
            e[i..i + 4].copy_from_slice(&v.to_le_bytes());
        }
        for (i, (off, len)) in pages.iter().enumerate() {
            let p = ENTRY_HEADER + 8 * i;
            e[p..p + 4].copy_from_slice(&off.to_le_bytes());
            e[p + 4..p + 8].copy_from_slice(&len.to_le_bytes());
        }
        let start = ENTRY_HEADER + 8 * pages.len();
        e[start..start + body as usize].fill(fill);
        rehash(&mut e);
        e
    }

    fn rehash(e: &mut [u8]) {
        let h1 = marvin32(&e[ENTRY_HEADER..], SEED);
        e[24..32].copy_from_slice(&h1.to_le_bytes());
        let h2 = marvin32(&e[..32], SEED);
        e[32..40].copy_from_slice(&h2.to_le_bytes());
    }

    /// A new-format log with entries numbered from `first`.
    pub(crate) fn new_log(base_seq: u32, seqs: &[u32]) -> Vec<u8> {
        let mut b = log_base_block(base_seq, 6, NAME);
        for (i, s) in seqs.iter().enumerate() {
            b.extend(entry(*s, 4096, &[(0, 4096)], i as u8 + 1));
        }
        b
    }

    fn ok(bytes: Vec<u8>) -> Result<super::super::Loaded> {
        Ok(super::super::Loaded {
            sha256: crate::hash(&bytes),
            bytes,
        })
    }

    fn run(primary: &[u8], logs: Vec<(&str, Result<super::super::Loaded>)>) -> Logs {
        let logs: Vec<_> = logs
            .into_iter()
            .map(|(n, r)| (PathBuf::from(n), r))
            .collect();
        bind(primary, "00", "copy", "given", &logs).unwrap()
    }

    fn codes(f: &[Finding]) -> Vec<&'static str> {
        f.iter().map(|x| x.code).collect()
    }

    #[test]
    fn applicable_chain_on_dirty_copy() {
        let r = run(&primary_copy(8, 7), vec![("L1", ok(new_log(7, &[7, 8])))]);
        let l = &r.logs[0];
        assert_eq!((l.format, l.verdict), ("new", "applicable"), "{l:?}");
        let id = l.identity.as_ref().unwrap();
        assert_eq!(
            (id.file_name, id.ktm, id.timestamp),
            ("match", "absent", "unknown")
        );
        let c = l.chain.as_ref().unwrap();
        assert_eq!(
            (c.first.as_str(), c.last.as_str(), c.entries.as_str()),
            ("7", "8", "2")
        );
        assert_eq!(c.stop, "end");
        assert!(l.entries.iter().all(|e| e.in_chain && e.state == "ok"));
        assert!(l.entries[0].hash1.valid && l.entries[0].hash2.valid);
        assert_eq!(l.entries_end.as_ref().unwrap().reason, "end_of_file");
        assert_eq!((r.state, r.recovery), ("complete", "possible"));
        assert_eq!(r.plan.format, "new");
        assert!(!r.plan.applied);
        assert_eq!(r.plan.last_sequence.as_deref(), Some("8"));
        assert!(r.plan.gaps.is_empty() && r.findings.is_empty());
    }

    #[test]
    fn clean_copy_needs_no_log() {
        let r = run(&primary_copy(7, 7), vec![("L1", ok(new_log(7, &[7, 8])))]);
        assert_eq!(r.logs[0].verdict, "not_needed");
        assert_eq!(r.recovery, "not_needed");
        assert!(r.plan.steps.is_empty());
        assert_eq!(r.plan.format, "none");
    }

    #[test]
    fn two_logs_are_ordered_and_gaps_stop_recovery() {
        let p = primary_copy(8, 7);
        let r = run(
            &p,
            vec![
                ("L1", ok(new_log(9, &[9, 10]))),
                ("L2", ok(new_log(7, &[7, 8]))),
            ],
        );
        let order: Vec<_> = r.plan.steps.iter().map(|s| s.log.as_str()).collect();
        assert_eq!(order, ["L2", "L1"]);
        assert_eq!(r.plan.last_sequence.as_deref(), Some("10"));
        assert_eq!(r.recovery, "possible");

        let r = run(
            &p,
            vec![
                ("L1", ok(new_log(10, &[10, 11]))),
                ("L2", ok(new_log(7, &[7, 8]))),
            ],
        );
        assert_eq!(r.plan.steps.len(), 1);
        assert_eq!(r.plan.last_sequence.as_deref(), Some("8"));
        assert!(r.plan.gaps[0].contains("at 10"), "{:?}", r.plan.gaps);
        assert_eq!(r.recovery, "partial");
    }

    #[test]
    fn foreign_log_is_never_applied() {
        // Another hive's log with fitting sequence numbers and valid hashes.
        let mut b = new_log(7, &[7, 8]);
        set_name(&mut b[..SECTOR], "LAB\\SOFTWARE");
        seal(&mut b[..SECTOR]);
        let r = run(&primary_copy(8, 7), vec![("L1", ok(b))]);
        let l = &r.logs[0];
        assert_eq!(l.verdict, "foreign");
        assert_eq!(l.identity.as_ref().unwrap().file_name, "mismatch");
        assert!(l.chain.is_none() && l.entries.iter().all(|e| !e.in_chain));
        assert_eq!(codes(&l.findings), ["foreign_log"]);
        assert!(r.plan.steps.is_empty());
        assert_eq!(r.recovery, "none");
        assert_eq!(codes(&r.findings), ["no_applicable_log"]);

        // Same name, other KTM identifiers.
        let mut p = primary_copy(8, 7);
        set_ktm(&mut p, 0x11);
        seal(&mut p);
        let mut b = new_log(7, &[7, 8]);
        set_ktm(&mut b[..SECTOR], 0x22);
        seal(&mut b[..SECTOR]);
        let r = run(&p, vec![("L1", ok(b))]);
        let id = r.logs[0].identity.as_ref().unwrap();
        assert_eq!((id.file_name, id.ktm), ("match", "mismatch"));
        assert_eq!(r.logs[0].verdict, "foreign");

        // Same KTM identifiers: the log belongs to the hive.
        let mut b = new_log(7, &[7, 8]);
        set_ktm(&mut b[..SECTOR], 0x11);
        seal(&mut b[..SECTOR]);
        let r = run(&p, vec![("L1", ok(b))]);
        assert_eq!(r.logs[0].identity.as_ref().unwrap().ktm, "match");
        assert_eq!(r.logs[0].verdict, "applicable");
        let base = r.logs[0].base.as_ref().unwrap();
        assert_eq!(base.ktm_ids, r.primary.ktm_ids);
        assert!(base.ktm_ids.is_some());
    }

    #[test]
    fn faulty_entries_end_the_chain_but_stay_listed() {
        let p = primary_copy(8, 7);
        for (pos, want) in [(30usize, "hash1"), (26, "hash1"), (100, "hash1")] {
            let mut b = new_log(7, &[7, 8, 9]);
            b[SECTOR + 4096 + 512 + pos] ^= 1;
            let r = run(&p, vec![("L1", ok(b))]);
            let l = &r.logs[0];
            assert_eq!(l.entries.len(), 3, "{pos}");
            assert_eq!(l.entries[1].state, want, "{pos}");
            assert_eq!(l.entries[2].state, "ok");
            assert!(!l.entries[2].in_chain);
            let c = l.chain.as_ref().unwrap();
            assert_eq!((c.last.as_str(), c.stop), ("7", "invalid_entry"));
            assert_eq!(r.recovery, "partial");
        }
        // Header field changed after hashing: Hash-2 fails, Hash-1 holds.
        let mut b = new_log(7, &[7, 8]);
        let e = SECTOR + 4096 + 512;
        b[e + 8] = 1;
        let r = run(&p, vec![("L1", ok(b))]);
        assert_eq!(r.logs[0].entries[1].state, "hash2");
        // Data size not a multiple of 4096, hashes valid.
        let mut b = new_log(7, &[7]);
        b.extend(entry(8, 4095, &[(0, 4095)], 9));
        let r = run(&p, vec![("L1", ok(b))]);
        assert_eq!(r.logs[0].entries[1].state, "data_size");
        // Page past the data size.
        let mut b = new_log(7, &[7]);
        b.extend(entry(8, 4096, &[(4096, 4096)], 9));
        let r = run(&p, vec![("L1", ok(b))]);
        assert_eq!(r.logs[0].entries[1].state, "page_bounds");
    }

    #[test]
    fn cut_entry_and_residue_are_reported() {
        let p = primary_copy(8, 7);
        let mut b = new_log(7, &[7, 8]);
        b.truncate(b.len() - 512);
        let r = run(&p, vec![("L1", ok(b))]);
        let l = &r.logs[0];
        assert_eq!(l.entries.len(), 1);
        let end = l.entries_end.as_ref().unwrap();
        assert_eq!(end.reason, "entry_cut");
        assert_eq!(end.remaining, (4096).to_string());
        assert_eq!(codes(&l.findings), ["entries_end"]);
        assert_eq!(l.verdict, "applicable");

        let mut b = new_log(7, &[7]);
        b.extend(vec![0u8; 1024]);
        let r = run(&p, vec![("L1", ok(b))]);
        assert_eq!(r.logs[0].entries_end.as_ref().unwrap().reason, "zeros");
        assert!(r.logs[0].findings.is_empty());

        let mut b = new_log(7, &[7]);
        b.extend(b"junk".repeat(128));
        let r = run(&p, vec![("L1", ok(b))]);
        assert_eq!(
            r.logs[0].entries_end.as_ref().unwrap().reason,
            "no_signature"
        );
    }

    #[test]
    fn stale_logs_are_not_planned() {
        let p = primary_copy(8, 7);
        // First entry not equal to the base block copy's number.
        let r = run(&p, vec![("L1", ok(new_log(7, &[6, 7])))]);
        assert_eq!(r.logs[0].verdict, "stale");
        assert!(r.logs[0].verdict_text.contains("number 6"));
        // Older than the primary's secondary number.
        let r = run(&p, vec![("L1", ok(new_log(5, &[5, 6])))]);
        assert_eq!(r.logs[0].verdict, "stale");
        assert!(r.logs[0].verdict_text.contains("older"));
        // No entries at all.
        let r = run(&p, vec![("L1", ok(new_log(7, &[])))]);
        assert_eq!(r.logs[0].verdict, "stale");
        assert_eq!(r.recovery, "none");
    }

    #[test]
    fn invalid_short_and_empty_logs() {
        let p = primary_copy(8, 7);
        let mut b = new_log(7, &[7]);
        b[508] ^= 0x40;
        let r = run(&p, vec![("L1", ok(b))]);
        assert_eq!(r.logs[0].verdict, "invalid");
        assert!(codes(&r.logs[0].findings).contains(&"log_base"));

        let mut b = new_log(7, &[7]);
        b[8..12].copy_from_slice(&6u32.to_le_bytes());
        seal(&mut b[..SECTOR]);
        let r = run(&p, vec![("L1", ok(b))]);
        assert_eq!(r.logs[0].verdict, "invalid");
        assert!(
            r.logs[0]
                .verdict_text
                .contains("different sequence numbers")
        );

        let r = run(&p, vec![("L1", ok(new_log(7, &[7])[..100].to_vec()))]);
        assert_eq!(
            (r.logs[0].verdict, r.logs[0].format),
            ("invalid", "unknown")
        );
        assert_eq!(codes(&r.logs[0].findings), ["log_short"]);

        let r = run(&p, vec![("L1", ok(Vec::new())), ("L2", ok(vec![0; 4096]))]);
        assert!(r.logs.iter().all(|l| l.verdict == "empty"));
        assert_eq!(r.state, "complete");
    }

    /// Old format: DIRT vector in the second sector, pages after it.
    fn old_log(time_shift: u64, bitmap: u8) -> Vec<u8> {
        let mut b = log_base_block(7, 1, NAME);
        let t = u64_at(&b, 12) + time_shift;
        b[12..20].copy_from_slice(&t.to_le_bytes());
        seal(&mut b);
        let mut v = vec![0u8; 512];
        v[..4].copy_from_slice(b"DIRT");
        v[4] = bitmap;
        b.extend(v);
        b.extend(vec![0xAB; 512 * bitmap.count_ones() as usize]);
        b
    }

    #[test]
    fn old_format_needs_matching_timestamp() {
        let p = primary_copy(8, 7);
        let r = run(&p, vec![("L", ok(old_log(0, 0xff)))]);
        let l = &r.logs[0];
        assert_eq!((l.format, l.verdict), ("old", "applicable"), "{l:?}");
        let v = l.dirty_vector.as_ref().unwrap();
        assert!(v.signature_ok && v.pages_complete && v.bitmap_whole_blocks);
        assert_eq!(
            (
                v.bitmap_bits.as_str(),
                v.dirty_pages.as_str(),
                v.pages_offset.as_str()
            ),
            ("8", "8", "1024")
        );
        assert_eq!(r.plan.format, "old");
        assert_eq!(r.plan.steps[0].dirty_pages.as_deref(), Some("8"));

        let r = run(&p, vec![("L", ok(old_log(1, 0xff)))]);
        assert_eq!(r.logs[0].identity.as_ref().unwrap().timestamp, "mismatch");
        assert_eq!(r.logs[0].verdict, "stale");

        let mut b = old_log(0, 0xff);
        b.truncate(b.len() - 1);
        let r = run(&p, vec![("L", ok(b))]);
        assert!(!r.logs[0].dirty_vector.as_ref().unwrap().pages_complete);
        assert_eq!(r.logs[0].verdict, "stale");

        let r = run(&p, vec![("L", ok(old_log(0, 0x0f)))]);
        assert!(!r.logs[0].dirty_vector.as_ref().unwrap().bitmap_whole_blocks);
    }

    #[test]
    fn invalid_primary_uses_only_the_latest_log() {
        let mut p = primary_copy(8, 7);
        p[508] ^= 0x40;
        let r = run(
            &p,
            vec![
                ("L1", ok(new_log(9, &[9, 10]))),
                ("L2", ok(new_log(7, &[7, 8]))),
            ],
        );
        assert!(!r.primary.base_valid && r.primary.dirty);
        assert_eq!(r.plan.steps.len(), 1);
        assert_eq!(r.plan.steps[0].log, "L1");
        assert_eq!(codes(&r.findings), ["latest_log_only"]);
    }

    #[test]
    fn siblings_and_unreadable_logs() {
        let dir = std::env::temp_dir().join(format!(
            "difiro-reg09-{}-{}",
            std::process::id(),
            crate::now().unwrap()
        ));
        std::fs::create_dir(&dir).unwrap();
        let copy = dir.join("NTUSER.DAT");
        std::fs::write(&copy, primary_copy(8, 7)).unwrap();
        std::fs::write(dir.join("ntuser.dat.log2"), new_log(9, &[9])).unwrap();
        std::fs::write(dir.join("NTUSER.DAT.LOG1"), new_log(7, &[7, 8])).unwrap();
        std::fs::write(dir.join("NTUSER.DAT.LOG3"), b"x").unwrap();
        std::fs::create_dir(dir.join("NTUSER.DAT.LOG")).unwrap();
        let found = siblings(&copy);
        let names: Vec<_> = found
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["NTUSER.DAT.LOG1", "ntuser.dat.log2"]);

        let r = read(&copy, &[]).unwrap();
        assert_eq!(
            (r.discovery, r.state, r.recovery),
            ("siblings", "complete", "possible")
        );
        assert_eq!(r.plan.last_sequence.as_deref(), Some("9"));
        assert_eq!(r.sha256, crate::hash(&primary_copy(8, 7)));

        let r = read(
            &copy,
            &[dir.join("missing.LOG1"), dir.join("NTUSER.DAT.LOG1")],
        )
        .unwrap();
        assert_eq!((r.discovery, r.state), ("given", "incomplete"));
        assert_eq!(r.logs[0].verdict, "unreadable");
        assert!(r.logs[0].error.is_some());
        assert_eq!(r.logs[1].verdict, "applicable");

        assert!(read(&dir.join("absent"), &[]).is_err());
        std::fs::write(dir.join("junk"), vec![1u8; 8192]).unwrap();
        assert!(matches!(
            read(&dir.join("junk"), &[]),
            Err(crate::Error::Invalid(_))
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
