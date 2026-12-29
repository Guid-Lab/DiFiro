//! REG-10. Replays the recovery plan of REG-09 on a new derived file. The
//! copy and every log are read once, only for reading, and hashed again
//! after the derived file is written: the original keeps its SHA-256. The
//! derived file records where each byte range came from (the copy, which
//! log and entry, or growth), the order of the sources and every gap.
//!
//! Format: the specification named in `hive/mod.rs`, sections "Format of
//! transaction log files" (both formats) and "Dirty state of a hive".
//! DiFiro's own choices, written down because Windows does them in memory:
//! the derived base block gets both sequence numbers equal to the last
//! applied entry (old format: the log's base block number), file type 0
//! and a new checksum. An invalid dirty bin of the new format is reported,
//! not replaced with a dummy bin: the bytes stay as the log gave them.
use super::Loaded;
use super::header::{self, BASE, Finding};
use super::logs::{self, Log, Logs};
use crate::{Error, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

pub const SCHEMA: &str = "difiro.hive-replay/1";
/// Length of the base block copy at the start of a log file.
const SECTOR: usize = 512;
/// Size of a log entry header up to the first dirty page reference.
const ENTRY_HEADER: usize = 40;
/// Smallest and step size of a hive bin.
const BIN: usize = 4096;

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().expect("4 bytes"))
}
fn put(b: &mut [u8], i: usize, v: u32) {
    b[i..i + 4].copy_from_slice(&v.to_le_bytes());
}
fn num(s: &str) -> usize {
    s.parse().expect("number written by REG-09")
}

/// A file read for the replay and hashed again afterwards.
#[derive(Serialize, PartialEq, Debug)]
pub struct Kept {
    pub path: String,
    pub size: String,
    pub sha256_before: String,
    /// None when the file could not be read again.
    pub sha256_after: Option<String>,
    pub unchanged: bool,
}

/// One range written into the derived file.
#[derive(Serialize, PartialEq, Debug)]
pub struct Written {
    pub file_offset: String,
    pub size: String,
    pub sha256: String,
}

/// One applied log entry (new format) or the dirty pages of one log (old).
#[derive(Serialize, PartialEq, Debug)]
pub struct Applied {
    pub order: String,
    pub log: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hive_bins_data_size: Option<String>,
    pub writes: Vec<Written>,
    /// Old format: why replay stopped inside this log.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<String>,
}

/// Where a byte range of the derived file came from.
#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Region {
    pub start: String,
    pub end: String,
    /// "copy", "log", "growth" (zeros after the copy's end) or
    /// "base_block" (rewritten base block).
    pub source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence: Option<String>,
}

/// A base block field before and after the replay.
#[derive(Serialize, PartialEq, Debug)]
pub struct Change {
    pub field: &'static str,
    pub offset: String,
    pub before: String,
    pub after: String,
}

/// Hive bins of the derived file walked after the replay.
#[derive(Serialize, PartialEq, Debug)]
pub struct Bins {
    pub checked: String,
    /// File offsets where no valid bin starts.
    pub invalid: Vec<String>,
    /// Invalid bins inside ranges written from logs.
    pub invalid_from_logs: Vec<String>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Derived {
    pub path: String,
    pub size: String,
    pub sha256: String,
    /// Read back after writing with the same SHA-256.
    pub verified: bool,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Replay {
    pub schema: &'static str,
    /// "replayed" every planned step applied; "partial" a gap, a stop, an
    /// invalid bin from a log, an unreadable log or a changed source;
    /// "not_needed" clean copy, nothing written; "none" dirty copy with no
    /// applicable log, nothing written.
    pub state: &'static str,
    pub source: Kept,
    pub logs: Vec<Kept>,
    /// "none", "new", "old".
    pub format: &'static str,
    /// "copy" or "log" when the copy's base block was invalid.
    pub base_block: &'static str,
    pub applied: Vec<Applied>,
    pub gaps: Vec<String>,
    pub changes: Vec<Change>,
    pub regions: Vec<Region>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bins: Option<Bins>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derived: Option<Derived>,
    pub findings: Vec<Finding>,
    /// The REG-09 binding the replay followed.
    pub binding: Logs,
}

fn note(list: &mut Vec<Finding>, kind: &'static str, code: &'static str, text: String) {
    list.push(Finding { kind, code, text });
}

#[derive(Clone, PartialEq)]
struct Label {
    source: &'static str,
    log: Option<String>,
    sequence: Option<String>,
}

/// Non-overlapping ranges of the derived file keyed by start.
#[derive(Default)]
struct Map(BTreeMap<usize, (usize, Label)>);

impl Map {
    fn paint(&mut self, start: usize, end: usize, label: Label) {
        if start >= end {
            return;
        }
        let hit: Vec<usize> = self
            .0
            .range(..end)
            .rev()
            .take_while(|(_, (e, _))| *e > start)
            .map(|(k, _)| *k)
            .collect();
        for k in hit {
            let (e, l) = self.0.remove(&k).expect("listed");
            if k < start {
                self.0.insert(k, (start, l.clone()));
            }
            if e > end {
                self.0.insert(end, (e, l));
            }
        }
        self.0.insert(start, (end, label));
    }

    fn touches(&self, start: usize, end: usize, source: &str) -> bool {
        self.0
            .range(..end)
            .rev()
            .take_while(|(_, (e, _))| *e > start)
            .any(|(_, (_, l))| l.source == source)
    }

    fn regions(&self) -> Vec<Region> {
        let mut out: Vec<(usize, usize, Label)> = Vec::new();
        for (s, (e, l)) in &self.0 {
            match out.last_mut() {
                Some(last) if last.1 == *s && last.2 == *l => last.1 = *e,
                _ => out.push((*s, *e, l.clone())),
            }
        }
        out.into_iter()
            .map(|(s, e, l)| Region {
                start: s.to_string(),
                end: e.to_string(),
                source: l.source,
                log: l.log,
                sequence: l.sequence,
            })
            .collect()
    }
}

fn label(source: &'static str, log: Option<&str>, sequence: Option<u32>) -> Label {
    Label {
        source,
        log: log.map(Into::into),
        sequence: sequence.map(|n| n.to_string()),
    }
}

/// The derived file being built, with the origin of every range.
struct Build {
    buf: Vec<u8>,
    map: Map,
}

impl Build {
    fn grow(&mut self, len: usize) {
        if len > self.buf.len() {
            let old = self.buf.len();
            self.buf.resize(len, 0);
            self.map.paint(old, len, label("growth", None, None));
        }
    }

    fn write(&mut self, at: usize, data: &[u8], l: Label) -> Written {
        self.grow(at + data.len());
        self.buf[at..at + data.len()].copy_from_slice(data);
        self.map.paint(at, at + data.len(), l);
        Written {
            file_offset: at.to_string(),
            size: data.len().to_string(),
            sha256: crate::hash(data),
        }
    }
}

/// New format: every chain entry of every planned log, in plan order.
fn replay_new(
    b: &mut Build,
    binding: &Logs,
    bytes: &BTreeMap<&str, &[u8]>,
    applied: &mut Vec<Applied>,
) -> Option<u32> {
    let mut last = None;
    for step in &binding.plan.steps {
        let log: &Log = binding
            .logs
            .iter()
            .find(|l| l.path == step.log)
            .expect("planned log is listed");
        let raw = bytes[step.log.as_str()];
        for e in log.entries.iter().filter(|e| e.in_chain) {
            let at = num(&e.offset);
            let seq = num(&e.sequence) as u32;
            let data = num(&e.hive_bins_data_size);
            b.grow(BASE + data);
            put(&mut b.buf, 40, data as u32);
            let flags = u32_at(raw, at + 8);
            let base_flags = u32_at(&b.buf, 144);
            put(&mut b.buf, 144, (base_flags & !1) | (flags & 1));
            let mut from = at + ENTRY_HEADER + 8 * e.pages.len();
            let mut writes = Vec::new();
            for p in &e.pages {
                let (off, len) = (num(&p.offset), num(&p.size));
                let l = label("log", Some(&log.path), Some(seq));
                writes.push(b.write(BASE + off, &raw[from..from + len], l));
                from += len;
            }
            applied.push(Applied {
                order: (applied.len() + 1).to_string(),
                log: log.path.clone(),
                sequence: Some(seq.to_string()),
                flags: Some(e.flags.clone()),
                hive_bins_data_size: Some(data.to_string()),
                writes,
                stopped: None,
            });
            last = Some(seq);
        }
    }
    last
}

/// Bins of the copy as they start from the first one, offset → size.
fn primary_bins(copy: &[u8], data: usize) -> BTreeMap<usize, usize> {
    let mut out = BTreeMap::new();
    let end = (BASE + data).min(copy.len());
    let mut at = BASE;
    while at + 32 <= end {
        let h = &copy[at..];
        let size = u32_at(h, 8) as usize;
        if &h[..4] != b"hbin"
            || u32_at(h, 4) as usize != at - BASE
            || size < BIN
            || !size.is_multiple_of(BIN)
            || at + size > end
        {
            break;
        }
        out.insert(at - BASE, size);
        at += size;
    }
    out
}

/// Old format: dirty pages in bitmap order. Contiguous pages of one bin of
/// the copy go together; a group that starts a bin must carry a valid bin
/// header with the same offset, else replay stops there.
fn replay_old(
    b: &mut Build,
    copy: &[u8],
    log: &Log,
    raw: &[u8],
    gaps: &mut Vec<String>,
    applied: &mut Vec<Applied>,
) -> u32 {
    let base = log.base.as_ref().expect("old log has a base");
    let v = log.dirty_vector.as_ref().expect("old log has a vector");
    let data = num(&base.hive_bins_data_size);
    let bins = primary_bins(copy, copy.len().saturating_sub(BASE));
    let bitmap_at = num(&v.offset) + 4;
    let dirty: Vec<usize> = (0..num(&v.bitmap_bits))
        .filter(|i| raw[bitmap_at + i / 8] >> (i % 8) & 1 == 1)
        .collect();
    b.grow(BASE + data);
    put(&mut b.buf, 40, data as u32);
    let pages_at = num(&v.pages_offset);
    let bin_of = |h: usize| {
        bins.range(..=h)
            .next_back()
            .filter(|(s, z)| h < *s + *z)
            .map(|(s, _)| *s)
    };
    // Groups: (first page index into `dirty`, count).
    let mut groups: Vec<(usize, usize)> = Vec::new();
    for (k, page) in dirty.iter().enumerate() {
        let joins = k > 0
            && dirty[k - 1] + 1 == *page
            && bin_of(512 * page) == bin_of(512 * dirty[k - 1])
            && bin_of(512 * page).is_some();
        match groups.last_mut() {
            Some(g) if joins => g.1 += 1,
            _ => groups.push((k, 1)),
        }
    }
    let mut writes = Vec::new();
    let mut stopped = None;
    for (k, n) in groups {
        let h = 512 * dirty[k];
        let src = pages_at + 512 * k;
        let chunk = &raw[src..src + 512 * n];
        if bins.contains_key(&h) {
            let size = u32_at(chunk, 8) as usize;
            if &chunk[..4] != b"hbin" || size < BIN || u32_at(chunk, 4) as usize != h {
                let why = format!(
                    "Dirty bin at offset {h} is invalid (signature, size, or offset): old format replay ends before it"
                );
                gaps.push(why.clone());
                stopped = Some(why);
                break;
            }
        }
        writes.push(b.write(BASE + h, chunk, label("log", Some(&log.path), None)));
    }
    applied.push(Applied {
        order: "1".into(),
        log: log.path.clone(),
        sequence: None,
        flags: None,
        hive_bins_data_size: Some(data.to_string()),
        writes,
        stopped,
    });
    u32_at(raw, 4)
}

/// The largest hive bins data size the planned logs ask for: data sizes of
/// chain entries, ends of their pages and the old-format base block.
fn largest(binding: &Logs) -> u64 {
    let mut most = 0u64;
    for step in &binding.plan.steps {
        let Some(log) = binding.logs.iter().find(|l| l.path == step.log) else {
            continue;
        };
        for e in log.entries.iter().filter(|e| e.in_chain) {
            most = most.max(num(&e.hive_bins_data_size) as u64);
            for p in &e.pages {
                most = most.max(num(&p.offset) as u64 + num(&p.size) as u64);
            }
        }
        if binding.plan.format == "old"
            && let Some(base) = &log.base
        {
            most = most.max(num(&base.hive_bins_data_size) as u64);
        }
    }
    most
}

/// Walks the bins of the derived file; after an invalid place the walk
/// goes on at the next 4 KiB step.
fn check_bins(b: &Build) -> Bins {
    let data = u32_at(&b.buf, 40) as usize;
    let end = (BASE + data).min(b.buf.len());
    let (mut at, mut checked) = (BASE, 0usize);
    let (mut invalid, mut from_logs) = (Vec::new(), Vec::new());
    while at + 32 <= end {
        let h = &b.buf[at..];
        let size = u32_at(h, 8) as usize;
        checked += 1;
        if &h[..4] == b"hbin"
            && u32_at(h, 4) as usize == at - BASE
            && size >= BIN
            && size.is_multiple_of(BIN)
            && at + size <= end
        {
            at += size;
            continue;
        }
        invalid.push(at.to_string());
        if b.map.touches(at, at + BIN, "log") {
            from_logs.push(at.to_string());
        }
        at += BIN;
    }
    Bins {
        checked: checked.to_string(),
        invalid,
        invalid_from_logs: from_logs,
    }
}

const FIELDS: [(&str, usize); 6] = [
    ("primary_sequence", 4),
    ("secondary_sequence", 8),
    ("file_type", 28),
    ("hive_bins_data_size", 40),
    ("flags", 144),
    ("checksum", 508),
];

fn changes(before: &[u8], after: &[u8]) -> Vec<Change> {
    FIELDS
        .iter()
        .filter(|(_, o)| before[*o..*o + 4] != after[*o..*o + 4])
        .map(|(field, o)| Change {
            field,
            offset: o.to_string(),
            before: format!("{:08x}", u32_at(before, *o)),
            after: format!("{:08x}", u32_at(after, *o)),
        })
        .collect()
}

fn kept(path: &Path, l: &Loaded) -> Kept {
    let after = super::load(path).ok().map(|x| x.sha256);
    Kept {
        path: path.to_string_lossy().into_owned(),
        size: l.bytes.len().to_string(),
        unchanged: after.as_deref() == Some(l.sha256.as_str()),
        sha256_before: l.sha256.clone(),
        sha256_after: after,
    }
}

/// Writes a new file; an existing file is never replaced. A failed write
/// removes what it created.
fn create(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(Error::Invalid(format!(
                "Derived file {} already exists: DiFiro does not overwrite files",
                path.display()
            )));
        }
        Err(e) => return Err(e.into()),
    };
    if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(e.into());
    }
    Ok(())
}

/// The recovered hive in memory, with the source of its base block. Without
/// steps to apply it is the copy as it is.
fn build(
    loaded: &Loaded,
    binding: &Logs,
    logs: &[(PathBuf, Result<Loaded>)],
    findings: &mut Vec<Finding>,
    gaps: &mut Vec<String>,
    applied: &mut Vec<Applied>,
) -> Result<(Build, &'static str)> {
    let mut b = Build {
        buf: loaded.bytes.clone(),
        map: Map::default(),
    };
    b.map.paint(0, b.buf.len(), label("copy", None, None));
    let bytes: BTreeMap<&str, &[u8]> = logs
        .iter()
        .filter_map(|(p, r)| {
            r.as_ref().ok().map(|l| {
                // REG-09 names logs with the same lossy text.
                (
                    binding
                        .logs
                        .iter()
                        .find(|g| g.path == p.to_string_lossy())
                        .map(|g| g.path.as_str())
                        .expect("bound log"),
                    l.bytes.as_slice(),
                )
            })
        })
        .collect();
    let mut base_block = "copy";
    if binding.primary.dirty && !binding.plan.steps.is_empty() {
        let need = BASE as u64 + largest(binding);
        if need > super::MAX_FILE {
            return Err(Error::Invalid(format!(
                "REGF: the replayed hive would have {need} B, more than the supported {} B",
                super::MAX_FILE
            )));
        }
        // The base block from the log when the copy's own is invalid.
        if !binding.primary.base_valid {
            let first = &binding.plan.steps[0].log;
            b.buf[..SECTOR].copy_from_slice(&bytes[first.as_str()][..SECTOR]);
            put(&mut b.buf, 28, 0);
            base_block = "log";
            note(
                findings,
                "info",
                "base_from_log",
                format!("Base block of the copy is invalid: rebuilt from log {first}"),
            );
        }
        let seq = match binding.plan.format {
            "new" => replay_new(&mut b, binding, &bytes, applied),
            _ => {
                let path = &binding.plan.steps[0].log;
                let log = binding
                    .logs
                    .iter()
                    .find(|l| &l.path == path)
                    .expect("planned log");
                Some(replay_old(
                    &mut b,
                    &loaded.bytes,
                    log,
                    bytes[path.as_str()],
                    gaps,
                    applied,
                ))
            }
        };
        let seq = seq.expect("a planned step applies");
        put(&mut b.buf, 4, seq);
        put(&mut b.buf, 8, seq);
        put(&mut b.buf, 28, 0);
        let sum = header::checksum(&b.buf[..BASE]);
        put(&mut b.buf, 508, sum);
        let base_label = if base_block == "log" {
            label("base_block", Some(&binding.plan.steps[0].log), None)
        } else {
            label("base_block", None, None)
        };
        b.map.paint(0, BASE, base_label);
        let data = u32_at(&b.buf, 40) as usize;
        if b.buf.len() > BASE + data {
            note(
                findings,
                "info",
                "data_size_smaller",
                format!(
                    "Bin data size from the log ({data} B) is smaller than the file: the extra {} B remain unchanged",
                    b.buf.len() - BASE - data
                ),
            );
        }
    }
    Ok((b, base_block))
}

/// The hive with its logs applied, for a reader that must not write files.
/// None: the copy is clean. An error: it is dirty and no log fits it.
pub fn in_memory(loaded: &Loaded, logs: &[(PathBuf, Result<Loaded>)]) -> Result<Option<Vec<u8>>> {
    let binding = logs::bind(&loaded.bytes, &loaded.sha256, "", "given", logs)?;
    if !binding.primary.dirty {
        return Ok(None);
    }
    if binding.plan.steps.is_empty() {
        return Err(Error::Invalid("[no_matching_log]".into()));
    }
    let (mut f, mut g, mut a) = (Vec::new(), Vec::new(), Vec::new());
    Ok(Some(
        build(loaded, &binding, logs, &mut f, &mut g, &mut a)?.0.buf,
    ))
}

/// Replays on files already read. Writes `out` only when the plan has
/// steps; the source and the logs are hashed again afterwards.
pub fn replay_loaded(
    copy: &Path,
    loaded: &Loaded,
    out: &Path,
    discovery: &'static str,
    logs: &[(PathBuf, Result<Loaded>)],
) -> Result<Replay> {
    let source_name = copy.to_string_lossy().into_owned();
    let binding = logs::bind(&loaded.bytes, &loaded.sha256, &source_name, discovery, logs)?;
    let mut findings = Vec::new();
    let mut gaps = binding.plan.gaps.clone();
    let mut applied = Vec::new();
    let (b, base_block) = build(
        loaded,
        &binding,
        logs,
        &mut findings,
        &mut gaps,
        &mut applied,
    )?;
    let state_early = if !binding.primary.dirty {
        Some("not_needed")
    } else if binding.plan.steps.is_empty() {
        Some("none")
    } else {
        None
    };
    let written = state_early.is_none();
    if written {
        create(out, &b.buf)?;
    }
    let bins = written.then(|| check_bins(&b));
    if let Some(x) = &bins {
        if !x.invalid_from_logs.is_empty() {
            note(
                &mut findings,
                "anomaly",
                "invalid_dirty_bin",
                format!(
                    "Invalid bins from the log at offsets {}: Windows would replace them with an empty bin, DiFiro keeps the log bytes",
                    x.invalid_from_logs.join(", ")
                ),
            );
        }
        let copy_only = x.invalid.len() - x.invalid_from_logs.len();
        if copy_only > 0 {
            note(
                &mut findings,
                "anomaly",
                "invalid_bin",
                format!("Invalid bins from the copy after replay: {copy_only}"),
            );
        }
    }
    let derived = if written {
        let sha256 = crate::hash(&b.buf);
        let back = super::load(out).ok().map(|l| l.sha256);
        Some(Derived {
            path: out.to_string_lossy().into_owned(),
            size: b.buf.len().to_string(),
            verified: back.as_deref() == Some(sha256.as_str()),
            sha256,
        })
    } else {
        None
    };
    if derived.as_ref().is_some_and(|d| !d.verified) {
        note(
            &mut findings,
            "anomaly",
            "derived_mismatch",
            "Derived file read back after writing has a different SHA-256".into(),
        );
    }
    let source = kept(copy, loaded);
    let kept_logs: Vec<Kept> = logs
        .iter()
        .filter_map(|(p, r)| r.as_ref().ok().map(|l| kept(p, l)))
        .collect();
    if !source.unchanged || kept_logs.iter().any(|k| !k.unchanged) {
        note(
            &mut findings,
            "anomaly",
            "source_changed",
            "The copy or a log changed during replay or could not be read again".into(),
        );
    }
    let state = match state_early {
        Some(s) => s,
        None if gaps.is_empty()
            && binding.state == "complete"
            && findings.iter().all(|f| f.kind != "anomaly") =>
        {
            "replayed"
        }
        None => "partial",
    };
    let before = &loaded.bytes[..BASE];
    Ok(Replay {
        schema: SCHEMA,
        state,
        source,
        logs: kept_logs,
        format: if written { binding.plan.format } else { "none" },
        base_block,
        applied,
        gaps,
        changes: if written {
            changes(before, &b.buf[..BASE])
        } else {
            Vec::new()
        },
        regions: if written { b.map.regions() } else { Vec::new() },
        bins,
        derived,
        findings,
        binding,
    })
}

/// Reads the copy and its logs (named, or NAME.LOG1, NAME.LOG2, NAME.LOG
/// next to it) and replays them on the new file `out`.
pub fn replay(copy: &Path, out: &Path, named: &[PathBuf]) -> Result<Replay> {
    let loaded = super::load(copy)?;
    let (discovery, paths) = logs::chosen(copy, named);
    let logs = logs::load_logs(paths);
    replay_loaded(copy, &loaded, out, discovery, &logs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::header::tests::seal;
    use crate::hive::logs::tests::{entry, new_log, primary_copy};

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn dir(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("difiro-reg10-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    /// A copy with one valid bin of 4096 bytes after the base block.
    fn copy_with_bin(seq1: u32, seq2: u32) -> Vec<u8> {
        let mut b = primary_copy(seq1, seq2);
        b.resize(BASE + BIN, 0);
        b[BASE..BASE + 4].copy_from_slice(b"hbin");
        put(&mut b, BASE + 8, BIN as u32);
        b
    }

    /// A log page that is a whole valid bin at `off`, filled with `fill`.
    fn bin_page(off: u32, fill: u8) -> Vec<u8> {
        let mut p = vec![fill; BIN];
        p[..4].copy_from_slice(b"hbin");
        put(&mut p, 4, off);
        put(&mut p, 8, BIN as u32);
        p
    }

    /// An entry whose single page is a whole bin, hashes set again.
    fn bin_entry(seq: u32, data: u32, off: u32, fill: u8) -> Vec<u8> {
        let mut e = entry(seq, data, &[(off, BIN as u32)], fill);
        let at = ENTRY_HEADER + 8;
        e[at..at + BIN].copy_from_slice(&bin_page(off, fill));
        let h1 = logs::marvin32(&e[ENTRY_HEADER..], 0x82EF_4D88_7A4E_55C5);
        e[24..32].copy_from_slice(&h1.to_le_bytes());
        let h2 = logs::marvin32(&e[..32], 0x82EF_4D88_7A4E_55C5);
        e[32..40].copy_from_slice(&h2.to_le_bytes());
        e
    }

    fn log_with(base_seq: u32, entries: &[Vec<u8>]) -> Vec<u8> {
        let mut b = new_log(base_seq, &[]);
        for e in entries {
            b.extend_from_slice(e);
        }
        b
    }

    fn sources(r: &Replay) -> Vec<(String, String, &'static str, Option<String>)> {
        r.regions
            .iter()
            .map(|x| (x.start.clone(), x.end.clone(), x.source, x.sequence.clone()))
            .collect()
    }

    #[test]
    fn two_logs_replay_in_order_and_keep_the_originals() {
        let d = dir("order");
        let copy = d.0.join("NTUSER.DAT");
        std::fs::write(&copy, copy_with_bin(8, 7)).unwrap();
        // LOG2 holds the earlier entries 8 and 9, LOG1 the later 10 which
        // grows the hive by a second bin.
        let early = log_with(
            8,
            &[bin_entry(8, 4096, 0, 0x11), bin_entry(9, 4096, 0, 0x22)],
        );
        let late = log_with(10, &[bin_entry(10, 8192, 4096, 0x33)]);
        std::fs::write(d.0.join("NTUSER.DAT.LOG1"), &late).unwrap();
        std::fs::write(d.0.join("NTUSER.DAT.LOG2"), &early).unwrap();
        let before = crate::hash(&std::fs::read(&copy).unwrap());
        let out = d.0.join("pochodna.dat");
        let r = replay(&copy, &out, &[]).unwrap();
        assert_eq!(r.state, "replayed", "{:?}", r.findings);
        assert_eq!(r.format, "new");
        assert!(r.source.unchanged);
        assert_eq!(r.source.sha256_before, before);
        assert!(r.logs.iter().all(|k| k.unchanged));
        let order: Vec<_> = r
            .applied
            .iter()
            .map(|a| {
                (
                    a.log.rsplit('.').next().unwrap(),
                    a.sequence.clone().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            order,
            [
                ("LOG2", "8".into()),
                ("LOG2", "9".into()),
                ("LOG1", "10".into())
            ]
        );
        let got = std::fs::read(&out).unwrap();
        assert_eq!(got.len(), BASE + 2 * BIN);
        assert_eq!(crate::hash(&got), r.derived.as_ref().unwrap().sha256);
        assert!(r.derived.as_ref().unwrap().verified);
        // Entry 9 overwrote entry 8; entry 10 wrote the grown bin.
        assert_eq!(got[BASE + 100], 0x22);
        assert_eq!(got[BASE + BIN + 100], 0x33);
        assert_eq!((u32_at(&got, 4), u32_at(&got, 8)), (10, 10));
        assert_eq!(u32_at(&got, 40), 8192);
        assert_eq!(u32_at(&got, 508), header::checksum(&got[..BASE]));
        assert_eq!(
            sources(&r),
            [
                ("0".into(), "4096".into(), "base_block", None),
                ("4096".into(), "8192".into(), "log", Some("9".into())),
                ("8192".into(), "12288".into(), "log", Some("10".into())),
            ]
        );
        let f: Vec<_> = r.changes.iter().map(|c| c.field).collect();
        assert_eq!(
            f,
            [
                "primary_sequence",
                "secondary_sequence",
                "hive_bins_data_size",
                "checksum"
            ]
        );
        assert!(r.bins.as_ref().unwrap().invalid.is_empty());
        // The original copy and logs still hash as before.
        assert_eq!(crate::hash(&std::fs::read(&copy).unwrap()), before);
        // A second run never overwrites the derived file.
        let again = replay(&copy, &out, &[]);
        assert!(matches!(again, Err(Error::Invalid(m)) if m.contains("already exists")));
        assert_eq!(std::fs::read(&out).unwrap(), got);
    }

    #[test]
    fn gap_stops_replay_and_is_reported() {
        let d = dir("gap");
        let copy = d.0.join("NTUSER.DAT");
        std::fs::write(&copy, copy_with_bin(8, 7)).unwrap();
        let a = d.0.join("a.LOG1");
        let c = d.0.join("c.LOG2");
        std::fs::write(&a, log_with(8, &[bin_entry(8, 4096, 0, 0x11)])).unwrap();
        // Entry 9 is missing: the second log starts at 10.
        std::fs::write(&c, log_with(10, &[bin_entry(10, 4096, 0, 0x33)])).unwrap();
        let out = d.0.join("pochodna.dat");
        let r = replay(&copy, &out, &[a.clone(), c]).unwrap();
        assert_eq!(r.state, "partial");
        assert_eq!(r.applied.len(), 1);
        assert_eq!(r.gaps.len(), 1, "{:?}", r.gaps);
        assert!(r.gaps[0].contains("at 10"), "{:?}", r.gaps);
        let got = std::fs::read(&out).unwrap();
        assert_eq!(got[BASE + 100], 0x11);
        assert_eq!(u32_at(&got, 4), 8);
    }

    #[test]
    fn clean_copy_and_no_log_write_nothing() {
        let d = dir("nothing");
        let copy = d.0.join("NTUSER.DAT");
        std::fs::write(&copy, copy_with_bin(7, 7)).unwrap();
        let out = d.0.join("pochodna.dat");
        let r = replay(&copy, &out, &[]).unwrap();
        assert_eq!((r.state, r.derived.is_none()), ("not_needed", true));
        assert!(!out.exists());
        std::fs::write(&copy, copy_with_bin(8, 7)).unwrap();
        let r = replay(&copy, &out, &[]).unwrap();
        assert_eq!((r.state, r.derived.is_none()), ("none", true));
        assert!(!out.exists());
        // A foreign log is never replayed.
        let other = d.0.join("inny.LOG1");
        let mut b = log_with(8, &[bin_entry(8, 4096, 0, 0x11)]);
        b[48..50].copy_from_slice(&u16::to_le_bytes(u16::from(b'X')));
        seal(&mut b[..SECTOR]);
        std::fs::write(&other, b).unwrap();
        let r = replay(&copy, &out, &[other]).unwrap();
        assert_eq!(r.state, "none");
        assert!(!out.exists());
    }

    #[test]
    fn invalid_dirty_bin_is_kept_and_reported() {
        let d = dir("badbin");
        let copy = d.0.join("NTUSER.DAT");
        std::fs::write(&copy, copy_with_bin(8, 7)).unwrap();
        // A page of plain bytes over the bin header: no hbin signature.
        let log = d.0.join("NTUSER.DAT.LOG1");
        std::fs::write(&log, log_with(8, &[entry(8, 4096, &[(0, 4096)], 0x44)])).unwrap();
        let out = d.0.join("pochodna.dat");
        let r = replay(&copy, &out, &[]).unwrap();
        assert_eq!(r.state, "partial");
        let bins = r.bins.as_ref().unwrap();
        assert_eq!(bins.invalid_from_logs, ["4096"]);
        assert!(r.findings.iter().any(|f| f.code == "invalid_dirty_bin"));
        assert_eq!(std::fs::read(&out).unwrap()[BASE], 0x44);
    }

    #[test]
    fn oversized_data_size_is_refused_before_writing() {
        let d = dir("big");
        let copy = d.0.join("NTUSER.DAT");
        std::fs::write(&copy, copy_with_bin(8, 7)).unwrap();
        let log = d.0.join("NTUSER.DAT.LOG1");
        std::fs::write(&log, log_with(8, &[bin_entry(8, 0xFFFF_F000, 0, 0x11)])).unwrap();
        let out = d.0.join("pochodna.dat");
        let r = replay(&copy, &out, &[]);
        assert!(matches!(r, Err(Error::Invalid(m)) if m.contains("more than")));
        assert!(!out.exists());
    }

    #[test]
    fn invalid_base_block_is_taken_from_the_log() {
        let d = dir("base");
        let copy = d.0.join("NTUSER.DAT");
        let mut c = copy_with_bin(8, 8);
        c[508] ^= 0xff; // wrong checksum
        std::fs::write(&copy, &c).unwrap();
        let log = d.0.join("NTUSER.DAT.LOG1");
        std::fs::write(&log, log_with(8, &[bin_entry(8, 4096, 0, 0x55)])).unwrap();
        let out = d.0.join("pochodna.dat");
        let r = replay(&copy, &out, &[]).unwrap();
        assert_eq!(r.base_block, "log");
        assert!(r.findings.iter().any(|f| f.code == "base_from_log"));
        let got = std::fs::read(&out).unwrap();
        assert_eq!(u32_at(&got, 28), 0);
        assert_eq!(u32_at(&got, 508), header::checksum(&got[..BASE]));
        assert_eq!(r.regions[0].log.as_deref(), Some(log.to_str().unwrap()));
    }

    /// Old-format log: base block copy (type 1) in the first sector, the
    /// dirty vector at 512 and pages after it.
    fn old_log(copy: &[u8], bitmap: u8, pages: &[Vec<u8>]) -> Vec<u8> {
        let mut b = copy[..SECTOR].to_vec();
        put(&mut b, 28, 1);
        let seq = u32_at(&b, 4);
        put(&mut b, 8, seq);
        seal(&mut b);
        b.resize(1024, 0);
        b[512..516].copy_from_slice(b"DIRT");
        b[516] = bitmap;
        for p in pages {
            b.extend_from_slice(p);
        }
        b
    }

    #[test]
    fn old_format_pages_follow_the_bitmap_and_stop_at_a_bad_bin() {
        let d = dir("old");
        let copy = d.0.join("NTUSER.DAT");
        let c = copy_with_bin(8, 7);
        std::fs::write(&copy, &c).unwrap();
        // Bits 0 and 2: the bin header page and the third page of the bin.
        let mut head = bin_page(0, 0x66)[..512].to_vec();
        head[100] = 0x66;
        let pages = [head, vec![0x77; 512]];
        let log = d.0.join("NTUSER.DAT.LOG");
        std::fs::write(&log, old_log(&c, 0b101, &pages)).unwrap();
        let out = d.0.join("pochodna.dat");
        let r = replay(&copy, &out, &[]).unwrap();
        assert_eq!(r.format, "old");
        assert_eq!(r.state, "replayed", "{:?} {:?}", r.findings, r.gaps);
        let got = std::fs::read(&out).unwrap();
        assert_eq!(got[BASE + 100], 0x66);
        assert_eq!(got[BASE + 1024], 0x77);
        assert_eq!(got[BASE + 600], 0);
        assert_eq!(r.applied[0].writes.len(), 2);
        // A header page without the bin signature stops replay.
        let out2 = d.0.join("pochodna2.dat");
        std::fs::write(
            &log,
            old_log(&c, 0b101, &[vec![0x88; 512], vec![0x77; 512]]),
        )
        .unwrap();
        let r = replay(&copy, &out2, &[]).unwrap();
        assert_eq!(r.state, "partial");
        assert!(r.applied[0].stopped.is_some());
        assert!(r.applied[0].writes.is_empty());
        assert_eq!(std::fs::read(&out2).unwrap()[BASE + 1024], 0);
    }

    #[test]
    fn map_paints_and_merges() {
        let mut m = Map::default();
        m.paint(0, 100, label("copy", None, None));
        m.paint(10, 20, label("log", Some("a"), Some(1)));
        m.paint(15, 30, label("log", Some("a"), Some(2)));
        m.paint(30, 40, label("log", Some("a"), Some(2)));
        let r: Vec<_> = m
            .regions()
            .into_iter()
            .map(|x| (x.start, x.end, x.sequence))
            .collect();
        assert_eq!(
            r,
            [
                ("0".into(), "10".into(), None),
                ("10".into(), "15".into(), Some("1".into())),
                ("15".into(), "40".into(), Some("2".into())),
                ("40".into(), "100".into(), None),
            ]
        );
        assert!(m.touches(12, 13, "log"));
        assert!(!m.touches(50, 60, "log"));
    }
}
