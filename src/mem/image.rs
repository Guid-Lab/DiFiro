//! MEM-01, MEM-02. Offline physical memory image (`difiro.mem-image/1`):
//! a JSON manifest with the physical runs and one raw data file next to
//! it. DiFiro only reads both files: it opens no live process, mounts
//! nothing and needs no driver. Only generated (synthetic) images are
//! accepted at this stage, because a dump of a real computer carries
//! secrets that the "metadata without secrets" mode must not collect.
//!
//! The map accounts for every physical byte between the first and the last
//! run and for every byte of the file. A hole between runs (`gap`), a run
//! that points past the end of the file (`outside_image`), a range given
//! more than once with the same bytes (`repeated`) and one given with
//! different bytes (`conflict`) stay separate states. The view returns
//! bytes only for `data` and `repeated`; a missing byte is never read as
//! zero and a conflicting byte is never chosen.
use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::{MAX_DATA, MAX_MANIFEST, PAGE, read_capped, refuse, text_ok};
use crate::evtx::Finding;
use crate::{Result, hash};

pub const SCHEMA: &str = "difiro.mem-image/1";
pub const MAP_SCHEMA: &str = "difiro.mem-map/1";
pub const VIEW_SCHEMA: &str = "difiro.mem-view/1";
pub const MAX_RUNS: usize = 4096;
/// Largest range one view returns (64 KiB).
pub const MAX_VIEW: u64 = 64 << 10;
/// Highest physical address + 1 on x64.
pub const PA_LIMIT: u64 = 1 << 52;
/// Parts of the map kept in a report.
pub const MAX_LISTED: usize = 4096;
/// In-file bytes of all runs together, so that comparing repeated
/// ranges stays bounded.
const MAX_COVERED: u64 = 4 * MAX_DATA;
const NOTE: &str = "The map accounts for every byte from the first to the last range and every byte of the file. A gap and a range outside the file are not zeros. For an address given twice with different content, DiFiro picks neither version.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawImage {
    schema: String,
    generator: String,
    synthetic: bool,
    page_size: u64,
    image: RawFile,
    runs: Vec<RawRun>,
    captured_filetime: Option<u64>,
    system: Option<System>,
    dtb: Option<u64>,
    kernel_base: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    file: String,
    size: u64,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRun {
    pa: u64,
    length: u64,
    offset: u64,
}

/// The system the image was taken from, as the manifest states it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct System {
    pub arch: String,
    pub build: u32,
    pub revision: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Run {
    pub pa: u64,
    pub length: u64,
    pub offset: u64,
    /// Bytes of the run that the file has.
    pub in_image: u64,
    /// "whole", "truncated" or "outside".
    pub state: &'static str,
}

/// A part of the physical span with one state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Segment {
    pub pa: u64,
    pub length: u64,
    /// "data", "repeated", "conflict", "outside_image" or "gap"; a view
    /// also uses "beyond" for addresses outside the span of the map.
    pub state: &'static str,
    /// File offset of the bytes; None when there are none or no single
    /// source.
    pub offset: Option<u64>,
    /// Runs that name this part, by position in the manifest.
    pub runs: Vec<usize>,
}

impl Segment {
    pub fn end(&self) -> u64 {
        self.pa + self.length
    }
    pub fn readable(&self) -> bool {
        self.offset.is_some()
    }
}

/// A part of the file named by no run or by more than one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FilePart {
    pub offset: u64,
    pub length: u64,
    /// "unmapped" or "reused".
    pub state: &'static str,
}

pub struct Image {
    pub source: String,
    pub sha256: String,
    pub generator: String,
    pub data_file: String,
    pub data_sha256: String,
    pub captured: Option<u64>,
    pub system: Option<System>,
    pub dtb: Option<u64>,
    pub kernel_base: Option<u64>,
    pub runs: Vec<Run>,
    pub segments: Vec<Segment>,
    pub file_parts: Vec<FilePart>,
    data: Vec<u8>,
}

impl Image {
    /// Reads and validates the manifest and its data file. Runs that are
    /// inconsistent with each other or with the file are not refused:
    /// the map accounts for them.
    pub fn open(manifest: &Path) -> Result<Image> {
        let raw = read_capped(manifest, MAX_MANIFEST, "mem_image_manifest_large")?;
        let m: RawImage =
            serde_json::from_slice(&raw).map_err(|e| refuse("mem_image_schema", &e.to_string()))?;
        if m.schema != SCHEMA {
            return Err(refuse("mem_image_schema", "schema"));
        }
        if !m.synthetic {
            return Err(refuse("mem_image_not_synthetic", "synthetic"));
        }
        if m.page_size != PAGE {
            return Err(refuse("mem_model_page_size", &m.page_size.to_string()));
        }
        if !text_ok(&m.generator) || !text_ok(&m.image.file) {
            return Err(refuse("mem_model_text", "generator / image.file"));
        }
        if m.image.file.contains(['/', '\\', ':']) || [".", ".."].contains(&m.image.file.as_str()) {
            return Err(refuse("mem_data_name", &m.image.file));
        }
        if let Some(s) = &m.system
            && !text_ok(&s.arch)
        {
            return Err(refuse("mem_model_text", "system.arch"));
        }
        if m.runs.is_empty() || m.runs.len() > MAX_RUNS {
            return Err(refuse("mem_image_runs", &m.runs.len().to_string()));
        }
        for (i, r) in m.runs.iter().enumerate() {
            if r.length == 0 || r.pa % PAGE != 0 || r.length % PAGE != 0 || r.offset % PAGE != 0 {
                return Err(refuse("mem_image_run_alignment", &format!("runs[{i}]")));
            }
            if r.pa.checked_add(r.length).is_none_or(|e| e > PA_LIMIT)
                || r.offset.checked_add(r.length).is_none()
            {
                return Err(refuse("mem_image_run_bounds", &format!("runs[{i}]")));
            }
        }
        let p = manifest
            .parent()
            .unwrap_or(Path::new(""))
            .join(&m.image.file);
        let data = read_capped(&p, MAX_DATA, "mem_data_too_large")?;
        let size = data.len() as u64;
        if size != m.image.size {
            return Err(refuse("mem_data_size", &m.image.file));
        }
        let data_sha256 = hash(&data);
        if !data_sha256.eq_ignore_ascii_case(&m.image.sha256) {
            return Err(refuse("mem_data_sha256", &m.image.file));
        }
        let runs: Vec<Run> = m
            .runs
            .iter()
            .map(|r| {
                let in_image = size.saturating_sub(r.offset).min(r.length);
                Run {
                    pa: r.pa,
                    length: r.length,
                    offset: r.offset,
                    in_image,
                    state: match in_image {
                        0 => "outside",
                        n if n == r.length => "whole",
                        _ => "truncated",
                    },
                }
            })
            .collect();
        if runs.iter().map(|r| r.in_image).sum::<u64>() > MAX_COVERED {
            return Err(refuse("mem_image_covered", &m.image.file));
        }
        Ok(Image {
            source: manifest.to_string_lossy().into_owned(),
            sha256: hash(&raw),
            generator: m.generator,
            data_file: m.image.file,
            data_sha256,
            captured: m.captured_filetime,
            system: m.system,
            dtb: m.dtb,
            kernel_base: m.kernel_base,
            segments: segments(&runs, &data),
            file_parts: file_parts(&runs, size),
            runs,
            data,
        })
    }

    pub fn data_size(&self) -> u64 {
        self.data.len() as u64
    }

    /// First and last + 1 physical address named by a run.
    pub fn span(&self) -> (u64, u64) {
        (
            self.segments.first().map_or(0, |s| s.pa),
            self.segments.last().map_or(0, Segment::end),
        )
    }

    /// `pa..pa + len` cut along the map. Addresses outside the span are
    /// "beyond"; the lengths always add up to `len`.
    pub fn pieces(&self, pa: u64, len: u64) -> Vec<Segment> {
        let end = pa.saturating_add(len);
        let mut out = Vec::new();
        let mut at = pa;
        let mut i = self.segments.partition_point(|s| s.end() <= pa);
        while at < end {
            let (stop, state, offset, runs) = match self.segments.get(i) {
                Some(s) if s.pa <= at => {
                    i += 1;
                    let off = s.offset.map(|o| o + (at - s.pa));
                    (s.end().min(end), s.state, off, s.runs.clone())
                }
                Some(s) => (s.pa.min(end), "beyond", None, Vec::new()),
                None => (end, "beyond", None, Vec::new()),
            };
            out.push(Segment {
                pa: at,
                length: stop - at,
                state,
                offset,
                runs,
            });
            at = stop;
        }
        out
    }

    /// The bytes at a file offset that a readable piece names.
    pub fn bytes(&self, offset: u64, len: u64) -> Option<&[u8]> {
        let s = usize::try_from(offset).ok()?;
        let e = usize::try_from(offset.checked_add(len)?).ok()?;
        self.data.get(s..e)
    }

    /// The bytes of `pa..pa + len`, only when each one has a certain
    /// source.
    pub fn read(&self, pa: u64, len: u64) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        for p in self.pieces(pa, len) {
            out.extend_from_slice(self.bytes(p.offset?, p.length)?);
        }
        (out.len() as u64 == len).then_some(out)
    }

    pub fn read_u64(&self, pa: u64) -> Option<u64> {
        let b = self.read(pa, 8)?;
        Some(u64::from_le_bytes(b.try_into().ok()?))
    }

    /// Physical addresses of the pages whose bytes are all present, in
    /// order.
    pub fn pages(&self) -> Vec<u64> {
        let mut out = Vec::new();
        let mut range: Option<(u64, u64)> = None;
        let mut close = |r: Option<(u64, u64)>| {
            if let Some((s, e)) = r {
                out.extend((s.div_ceil(PAGE)..e / PAGE).map(|n| n * PAGE));
            }
        };
        for s in self.segments.iter().filter(|s| s.readable()) {
            match &mut range {
                Some((_, e)) if *e == s.pa => *e = s.end(),
                _ => {
                    close(range.take());
                    range = Some((s.pa, s.end()));
                }
            }
        }
        close(range);
        out
    }
}

/// Appends `s`, joining it with the previous part when nothing changes.
fn push(out: &mut Vec<Segment>, s: Segment) {
    if let Some(l) = out.last_mut()
        && l.end() == s.pa
        && l.state == s.state
        && l.runs == s.runs
        && l.offset.map(|o| o + l.length) == s.offset
    {
        l.length += s.length;
        return;
    }
    out.push(s);
}

fn segments(runs: &[Run], data: &[u8]) -> Vec<Segment> {
    let mut cuts: Vec<u64> = runs
        .iter()
        .flat_map(|r| [r.pa, r.pa + r.in_image, r.pa + r.length])
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    let mut order: Vec<usize> = (0..runs.len()).collect();
    order.sort_by_key(|&i| runs[i].pa);
    let mut next = 0;
    let mut active: Vec<usize> = Vec::new();
    let mut out = Vec::new();
    for w in cuts.windows(2) {
        let (pa, end) = (w[0], w[1]);
        active.retain(|&i| runs[i].pa + runs[i].length > pa);
        while let Some(&i) = order.get(next)
            && runs[i].pa <= pa
        {
            active.push(i);
            next += 1;
        }
        let mut named = active.clone();
        named.sort_unstable();
        let sources: Vec<u64> = named
            .iter()
            .filter(|&&i| pa < runs[i].pa + runs[i].in_image)
            .map(|&i| runs[i].offset + (pa - runs[i].pa))
            .collect();
        let one = |state, offset| Segment {
            pa,
            length: end - pa,
            state,
            offset,
            runs: named.clone(),
        };
        match sources.as_slice() {
            [] if named.is_empty() => push(&mut out, one("gap", None)),
            [] => push(&mut out, one("outside_image", None)),
            [o] => push(&mut out, one("data", Some(*o))),
            [first, rest @ ..] => {
                // Page by page, so one changed page does not take the
                // whole overlap with it.
                let mut at = pa;
                while at < end {
                    let stop = (at / PAGE * PAGE + PAGE).min(end);
                    let part = |o: u64| {
                        let s = (o + (at - pa)) as usize;
                        &data[s..s + (stop - at) as usize]
                    };
                    let same = rest.iter().all(|o| part(*o) == part(*first));
                    push(
                        &mut out,
                        Segment {
                            pa: at,
                            length: stop - at,
                            state: if same { "repeated" } else { "conflict" },
                            offset: same.then_some(first + (at - pa)),
                            runs: named.clone(),
                        },
                    );
                    at = stop;
                }
            }
        }
    }
    out
}

fn file_parts(runs: &[Run], size: u64) -> Vec<FilePart> {
    let mut edges: BTreeMap<u64, i64> = BTreeMap::from([(0, 0), (size, 0)]);
    for r in runs.iter().filter(|r| r.in_image > 0) {
        *edges.entry(r.offset).or_default() += 1;
        *edges.entry(r.offset + r.in_image).or_default() -= 1;
    }
    let edges: Vec<(u64, i64)> = edges.into_iter().collect();
    let mut out: Vec<FilePart> = Vec::new();
    let mut depth = 0;
    for w in edges.windows(2) {
        depth += w[0].1;
        let state = match depth {
            0 => "unmapped",
            1 => continue,
            _ => "reused",
        };
        let length = w[1].0 - w[0].0;
        match out.last_mut() {
            Some(l) if l.state == state && l.offset + l.length == w[0].0 => l.length += length,
            _ => out.push(FilePart {
                offset: w[0].0,
                length,
                state,
            }),
        }
    }
    out
}

/// What identifies the image in every report built from it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Source {
    pub manifest: String,
    pub sha256: String,
    pub generator: String,
    pub data_file: String,
    pub data_size: u64,
    pub data_sha256: String,
    pub synthetic: bool,
}

impl Source {
    pub fn of(i: &Image) -> Source {
        Source {
            manifest: i.source.clone(),
            sha256: i.sha256.clone(),
            generator: i.generator.clone(),
            data_file: i.data_file.clone(),
            data_size: i.data_size(),
            data_sha256: i.data_sha256.clone(),
            synthetic: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MapReport {
    pub schema: &'static str,
    pub source: Source,
    pub system: Option<System>,
    /// "ok" when every byte of the span has one certain source.
    pub state: &'static str,
    pub start: u64,
    pub end: u64,
    /// Bytes per state; `span` is their sum.
    pub bytes: BTreeMap<&'static str, u64>,
    pub sum_matches: bool,
    pub runs: Vec<Run>,
    pub segments: Vec<Segment>,
    pub segments_total: usize,
    pub file_parts: Vec<FilePart>,
    pub file_parts_total: usize,
    pub findings: Vec<Finding>,
    pub note: &'static str,
}

pub fn map(manifest: &Path) -> Result<MapReport> {
    Ok(map_of(&Image::open(manifest)?))
}

pub fn map_of(i: &Image) -> MapReport {
    let (start, end) = i.span();
    let mut bytes: BTreeMap<&'static str, u64> =
        ["data", "repeated", "conflict", "outside_image", "gap"]
            .into_iter()
            .map(|k| (k, 0))
            .collect();
    for s in &i.segments {
        *bytes.entry(s.state).or_default() += s.length;
    }
    let sum: u64 = bytes.values().sum();
    let mut findings = Vec::new();
    for (code, state, text) in [
        (
            "mem_map_outside",
            "outside_image",
            "range outside the image",
        ),
        (
            "mem_map_conflict",
            "conflict",
            "repeat with different content",
        ),
        ("mem_map_gap", "gap", "gap between ranges"),
        (
            "mem_map_repeated",
            "repeated",
            "repeat with the same content",
        ),
    ] {
        let parts: Vec<&Segment> = i.segments.iter().filter(|s| s.state == state).collect();
        if let Some(f) = parts.first() {
            let t = format!(
                "{text}: parts {}, bytes {}, first at {:#x}",
                parts.len(),
                bytes[state],
                f.pa
            );
            findings.push(if state == "outside_image" || state == "conflict" {
                Finding::anomaly(code, t)
            } else {
                Finding::info(code, t)
            });
        }
    }
    for (code, state, text) in [
        (
            "mem_map_file_reused",
            "reused",
            "file location used by several ranges",
        ),
        (
            "mem_map_file_unmapped",
            "unmapped",
            "file location without a physical address",
        ),
    ] {
        let n: u64 = i
            .file_parts
            .iter()
            .filter(|p| p.state == state)
            .map(|p| p.length)
            .sum();
        if n > 0 {
            findings.push(Finding::info(code, format!("{text}: {n} B")));
        }
    }
    let whole = bytes["data"] + bytes["repeated"] == sum;
    bytes.insert("span", end - start);
    MapReport {
        schema: MAP_SCHEMA,
        source: Source::of(i),
        system: i.system.clone(),
        state: if whole { "ok" } else { "partial" },
        start,
        end,
        sum_matches: sum == end - start,
        bytes,
        runs: i.runs.clone(),
        segments_total: i.segments.len(),
        segments: i.segments.iter().take(MAX_LISTED).cloned().collect(),
        file_parts_total: i.file_parts.len(),
        file_parts: i.file_parts.iter().take(MAX_LISTED).cloned().collect(),
        findings,
        note: NOTE,
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Piece {
    #[serde(flatten)]
    pub part: Segment,
    /// Lower-case hex; None where the image has no certain byte.
    pub hex: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ViewReport {
    pub schema: &'static str,
    pub source: Source,
    /// "ok" when every byte was read, else "partial".
    pub state: &'static str,
    pub pa: u64,
    pub length: u64,
    pub bytes_present: u64,
    pub bytes_missing: u64,
    /// SHA-256 of the range; None when a byte is missing.
    pub range_sha256: Option<String>,
    pub pieces: Vec<Piece>,
}

pub fn view(manifest: &Path, pa: u64, len: u64) -> Result<ViewReport> {
    if len == 0 || len > MAX_VIEW || pa.checked_add(len).is_none_or(|e| e > PA_LIMIT) {
        return Err(refuse("mem_view_range", &format!("{pa:#x} +{len:#x}")));
    }
    Ok(view_of(&Image::open(manifest)?, pa, len))
}

fn view_of(i: &Image, pa: u64, len: u64) -> ViewReport {
    let pieces: Vec<Piece> = i
        .pieces(pa, len)
        .into_iter()
        .map(|part| Piece {
            hex: part
                .offset
                .and_then(|o| i.bytes(o, part.length))
                .map(|b| b.iter().map(|x| format!("{x:02x}")).collect()),
            part,
        })
        .collect();
    let present = pieces
        .iter()
        .filter(|p| p.hex.is_some())
        .map(|p| p.part.length)
        .sum();
    ViewReport {
        schema: VIEW_SCHEMA,
        source: Source::of(i),
        state: if present == len { "ok" } else { "partial" },
        pa,
        length: len,
        bytes_present: present,
        bytes_missing: len - present,
        range_sha256: i.read(pa, len).map(|b| hash(&b)),
        pieces,
    }
}

/// Decimal or 0x hexadecimal address.
pub fn parse_address(s: &str) -> Option<u64> {
    let t = s.replace('`', "");
    let digits = |d: &str, radix| {
        d.bytes()
            .all(|b| b.is_ascii_alphanumeric())
            .then(|| u64::from_str_radix(d, radix).ok())?
    };
    match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(h) => digits(h, 16),
        None => digits(&t, 10),
    }
}
