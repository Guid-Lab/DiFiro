//! Offline memory model (`difiro.mem-model/1`): a JSON manifest that
//! describes processes, their virtual address ranges and loader module
//! lists, and one data file next to it with the bytes of the pages that
//! were captured. DiFiro reads the model only: it never opens a live
//! process, never maps or runs code from it and needs no driver.
//!
//! A range is either present (its bytes are in the data file at
//! `data_offset`) or absent with a reason (not resident, guard page,
//! unreadable, not captured). Addresses outside every range are unknown.
//! Absent and unknown pages are never read as zeroes: whatever builds on
//! the model (MEM-05 module list, HH scan scope) keeps them apart from
//! present pages, so a missing page never turns into a finding about
//! its content.
//!
//! The data file is bound to the manifest by name, size and SHA-256; a
//! model whose data does not match is refused as a whole.
use std::path::Path;

use serde::Deserialize;

use crate::{Error, Result};

pub mod clr;
pub mod compare;
pub mod export;
pub mod hheval;
pub mod hhreport;
pub mod image;
pub mod imagereport;
pub mod interp;
pub mod layout;
pub mod modules;
pub mod pe;
pub mod proclist;
pub mod procview;
pub mod profile;
pub mod reloc;
pub mod scope;
pub mod symbols;
#[cfg(any(test, feature = "lab-corpus"))]
pub mod synth;
pub mod text;
pub mod xlate;

pub const SCHEMA: &str = "difiro.mem-model/1";
pub const PAGE: u64 = 4096;
/// Largest manifest read (16 MiB).
pub const MAX_MANIFEST: u64 = 16 << 20;
/// Largest data file read (256 MiB).
pub const MAX_DATA: u64 = 256 << 20;
pub const MAX_PROCESSES: usize = 4096;
pub const MAX_RANGES: usize = 65_536;
pub const MAX_MODULES: usize = 4096;
/// Largest module or reference image size accepted (2 GiB).
pub const MAX_IMAGE: u64 = 2 << 30;
const MAX_TEXT: usize = 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawModel {
    schema: String,
    generator: String,
    synthetic: bool,
    page_size: u64,
    data: RawData,
    processes: Vec<RawProcess>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawData {
    file: String,
    size: u64,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProcess {
    pid: u32,
    name: String,
    bitness: u8,
    access: String,
    #[serde(default)]
    ranges: Vec<RawRange>,
    loader: RawLoader,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRange {
    va: u64,
    pages: u64,
    #[serde(default)]
    data_offset: Option<u64>,
    #[serde(default)]
    absent: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLoader {
    state: String,
    #[serde(default)]
    modules: Vec<RawModule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawModule {
    base: u64,
    size: u64,
    path: String,
}

/// One address range of a process.
#[derive(Clone, Debug, PartialEq)]
pub struct Range {
    pub va: u64,
    pub pages: u64,
    /// Offset of the bytes in the data file; None for an absent range.
    pub data_offset: Option<u64>,
    /// Why the range has no bytes; None for a present range.
    pub absent: Option<String>,
}
impl Range {
    pub fn end(&self) -> u64 {
        self.va + self.pages * PAGE
    }
}

/// One module from the process loader list, as the model gives it.
#[derive(Clone, Debug, PartialEq)]
pub struct Module {
    pub base: u64,
    pub size: u64,
    pub path: String,
}

/// One process of the model, with ranges sorted by address.
#[derive(Clone, Debug, PartialEq)]
pub struct Process {
    pub pid: u32,
    pub name: String,
    pub bitness: u8,
    /// "read" or "denied".
    pub access: &'static str,
    pub ranges: Vec<Range>,
    /// "complete", "truncated" or "unreadable".
    pub loader_state: &'static str,
    pub modules: Vec<Module>,
}

/// State of one page.
#[derive(Debug, PartialEq)]
pub enum Page<'a> {
    Present(&'a [u8]),
    Absent(&'a str),
    Unknown,
}

/// Pages of an address span by state.
#[derive(Clone, Copy, Debug, Default, PartialEq, serde::Serialize)]
pub struct Coverage {
    pub present: u64,
    pub absent: u64,
    pub unknown: u64,
}
impl Coverage {
    pub fn total(&self) -> u64 {
        self.present + self.absent + self.unknown
    }
}

/// A validated model with its data.
#[derive(Debug)]
pub struct Model {
    pub source: String,
    pub sha256: String,
    pub generator: String,
    pub synthetic: bool,
    pub data_file: String,
    pub data_sha256: String,
    pub data_size: u64,
    pub processes: Vec<Process>,
    data: Vec<u8>,
}

pub fn code_text(code: &str) -> &'static str {
    match code {
        "mem_model_too_large" => "model manifest larger than 16 MiB",
        "mem_model_schema" => "file is not a difiro.mem-model/1 memory model",
        "mem_model_page_size" => "only a 4096 B page size is supported",
        "mem_model_text" => "text field empty, too long or with control characters",
        "mem_data_name" => "data file must be a bare name next to the manifest",
        "mem_data_too_large" => "data file larger than 256 MiB",
        "mem_data_size" => "data file size differs from the manifest",
        "mem_data_sha256" => "data file SHA-256 differs from the manifest",
        "mem_processes_many" => "more than 4096 processes",
        "mem_pid_duplicate" => "same PID twice",
        "mem_bitness" => "process bitness is not 32 or 64",
        "mem_access" => "process access is not read or denied",
        "mem_denied_with_pages" => "process without access has pages with data",
        "mem_ranges_many" => "more than 65536 ranges in a process",
        "mem_range_alignment" => "range does not start on a page boundary or is empty",
        "mem_range_bounds" => "range outside the process address space",
        "mem_range_kind" => "range must have exactly one of: data_offset, absent",
        "mem_range_overlap" => "process ranges overlap",
        "mem_data_bounds" => "range data outside the data file",
        "mem_data_overcommitted" => "present pages require more data than the file has",
        "mem_absent_reason" => "reason for a missing page is not an [a-z_] identifier",
        "mem_loader_state" => "module list state is not complete, truncated or unreadable",
        "mem_modules_many" => "more than 4096 modules in a process",
        "mem_module_bounds" => "module empty, too large or outside the address space",
        "mem_unreadable_with_modules" => "list is unreadable but gives modules",
        "mem_image_manifest_large" => "image manifest larger than 16 MiB",
        "mem_image_schema" => "file is not a difiro.mem-image/1 image description",
        "mem_image_not_synthetic" => {
            "only an image generated for testing is accepted; a dump of a real computer contains secrets and requires a separate decision"
        }
        "mem_image_runs" => "image must have 1 to 4096 physical ranges",
        "mem_image_run_alignment" => "range empty or not on a 4096 B page boundary",
        "mem_image_run_bounds" => "range outside the x64 physical address space",
        "mem_image_covered" => "ranges repeat the file beyond the allowed 1 GiB",
        "mem_view_range" => "view covers 1 to 65536 B within the physical address range",
        "mem_export_exists" => {
            "export folder already exists, DiFiro does not overwrite anything in it"
        }
        "mem_export_read" => "saved export cannot be read back",
        "vol_symbols_large" => "symbol file larger than 1 MiB",
        "vol_symbols_schema" => "file is not a difiro.vol-symbols/1 symbol set",
        "vol_symbols_guid" => "symbol database GUID is malformed",
        "vol_symbols_rva" => {
            "symbol address outside the kernel image or a required symbol is missing"
        }
        "vol_symbols_mismatch" => "symbol set is for a different kernel, list not run",
        "vol_symbols_no_identity" => {
            "image has no kernel description to check the set against, list not run"
        }
        "vol_addresses" => "enter 1 to 256 addresses",
        "mem_layout" => "process record description incomplete or contradictory",
        "mem_profile_large" => "profile file larger than 1 MiB",
        "mem_profile_schema" => "file is not a difiro.mem-profile/1 profile",
        "mem_profile_not_synthetic" => "only a profile for generated data is accepted",
        "mem_profile_mismatch" => "profile is for a different system, read not performed",
        "mem_profile_unconfirmed" => {
            "image provides no data to check the profile, read not performed"
        }
        _ => "undescribed code",
    }
}

fn refuse(code: &str, detail: &str) -> Error {
    Error::Invalid(format!("MEM [{code}]: {detail}: {}", code_text(code)))
}

fn text_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_TEXT && !s.chars().any(char::is_control)
}

/// Highest user address + 1 for the bitness.
fn limit(bitness: u8) -> u64 {
    if bitness == 32 { 1 << 32 } else { 1 << 47 }
}

/// Reads at most `max` bytes, refusing a longer file with `code`.
fn read_capped(p: &Path, max: u64, code: &str) -> Result<Vec<u8>> {
    let bytes = crate::steady::read(p, max, "MEM")?;
    if bytes.len() as u64 > max {
        return Err(refuse(code, &p.to_string_lossy()));
    }
    Ok(bytes)
}

impl Model {
    /// Reads and validates the manifest and its data file.
    pub fn open(manifest: &Path) -> Result<Model> {
        let bytes = read_capped(manifest, MAX_MANIFEST, "mem_model_too_large")?;
        let source = manifest.to_string_lossy().into_owned();
        let raw: RawModel = serde_json::from_slice(&bytes)
            .map_err(|e| refuse("mem_model_schema", &format!("{source}: {e}")))?;
        if raw.schema != SCHEMA {
            return Err(refuse("mem_model_schema", &raw.schema));
        }
        if raw.page_size != PAGE {
            return Err(refuse("mem_model_page_size", &raw.page_size.to_string()));
        }
        if !text_ok(&raw.generator) {
            return Err(refuse("mem_model_text", "generator"));
        }
        let f = &raw.data.file;
        if !text_ok(f)
            || f == "."
            || f == ".."
            || f.contains(['/', '\\', ':'])
            || Path::new(f).file_name().is_none()
        {
            return Err(refuse("mem_data_name", f));
        }
        if raw.data.size > MAX_DATA {
            return Err(refuse("mem_data_too_large", f));
        }
        let path = manifest.parent().unwrap_or(Path::new(".")).join(f);
        let data = read_capped(&path, MAX_DATA, "mem_data_too_large")?;
        if data.len() as u64 != raw.data.size {
            return Err(refuse(
                "mem_data_size",
                &format!("{f}: {} B, {} B in manifest", data.len(), raw.data.size),
            ));
        }
        let data_sha256 = crate::hash(&data);
        if !raw.data.sha256.eq_ignore_ascii_case(&data_sha256) {
            return Err(refuse("mem_data_sha256", f));
        }
        if raw.processes.len() > MAX_PROCESSES {
            return Err(refuse(
                "mem_processes_many",
                &raw.processes.len().to_string(),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut present_bytes: u64 = 0;
        let mut processes = Vec::with_capacity(raw.processes.len());
        for p in raw.processes {
            if !seen.insert(p.pid) {
                return Err(refuse("mem_pid_duplicate", &p.pid.to_string()));
            }
            let proc = validate(p, data.len() as u64, &mut present_bytes)?;
            processes.push(proc);
        }
        if present_bytes > data.len() as u64 {
            return Err(refuse("mem_data_overcommitted", f));
        }
        Ok(Model {
            source,
            sha256: crate::hash(&bytes),
            generator: raw.generator,
            synthetic: raw.synthetic,
            data_file: raw.data.file,
            data_sha256,
            data_size: data.len() as u64,
            processes,
            data,
        })
    }

    /// State of the page at `va` (rounded down to the page).
    pub fn page<'a>(&'a self, p: &'a Process, va: u64) -> Page<'a> {
        let va = va - va % PAGE;
        let i = p.ranges.partition_point(|r| r.end() <= va);
        let Some(r) = p.ranges.get(i).filter(|r| r.va <= va) else {
            return Page::Unknown;
        };
        match (&r.data_offset, &r.absent) {
            (Some(o), _) => {
                let start = (o + (va - r.va)) as usize;
                Page::Present(&self.data[start..start + PAGE as usize])
            }
            (_, Some(why)) => Page::Absent(why),
            _ => Page::Unknown,
        }
    }

    /// Pages of `[start, end)` by state; `start` and `end` rounded out to
    /// whole pages.
    pub fn coverage(&self, p: &Process, start: u64, end: u64) -> Coverage {
        let start = start - start % PAGE;
        let end = end.div_ceil(PAGE).saturating_mul(PAGE);
        let mut c = Coverage::default();
        let mut at = start;
        let first = p.ranges.partition_point(|r| r.end() <= start);
        for r in &p.ranges[first..] {
            if r.va >= end {
                break;
            }
            if r.va > at {
                c.unknown += (r.va - at) / PAGE;
                at = r.va;
            }
            let upto = r.end().min(end);
            let n = (upto - at) / PAGE;
            if r.data_offset.is_some() {
                c.present += n;
            } else {
                c.absent += n;
            }
            at = upto;
        }
        if end > at {
            c.unknown += (end - at) / PAGE;
        }
        c
    }

    /// Bytes of `[va, va + len)` when every page is present.
    pub fn read(&self, p: &Process, va: u64, len: u64) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(len.min(MAX_IMAGE) as usize);
        let mut at = va;
        let end = va.checked_add(len)?;
        while at < end {
            let Page::Present(page) = self.page(p, at) else {
                return None;
            };
            let off = (at % PAGE) as usize;
            let take = ((end - at) as usize).min(PAGE as usize - off);
            out.extend_from_slice(&page[off..off + take]);
            at += take as u64;
        }
        Some(out)
    }
}

fn validate(p: RawProcess, data_len: u64, present_bytes: &mut u64) -> Result<Process> {
    let who = format!("PID {}", p.pid);
    if !text_ok(&p.name) {
        return Err(refuse("mem_model_text", &format!("{who}: name")));
    }
    if p.bitness != 32 && p.bitness != 64 {
        return Err(refuse("mem_bitness", &who));
    }
    let access = match p.access.as_str() {
        "read" => "read",
        "denied" => "denied",
        _ => return Err(refuse("mem_access", &who)),
    };
    if p.ranges.len() > MAX_RANGES {
        return Err(refuse("mem_ranges_many", &who));
    }
    let top = limit(p.bitness);
    let mut ranges = Vec::with_capacity(p.ranges.len());
    for r in p.ranges {
        if r.va % PAGE != 0 || r.pages == 0 {
            return Err(refuse(
                "mem_range_alignment",
                &format!("{who}: {:#x}", r.va),
            ));
        }
        let len = r.pages.checked_mul(PAGE);
        if len
            .and_then(|l| r.va.checked_add(l))
            .is_none_or(|e| e > top)
        {
            return Err(refuse("mem_range_bounds", &format!("{who}: {:#x}", r.va)));
        }
        let len = r.pages * PAGE;
        match (&r.data_offset, &r.absent) {
            (Some(o), None) => {
                if access == "denied" {
                    return Err(refuse("mem_denied_with_pages", &who));
                }
                if o.checked_add(len).is_none_or(|e| e > data_len) {
                    return Err(refuse("mem_data_bounds", &format!("{who}: {:#x}", r.va)));
                }
                *present_bytes = present_bytes.saturating_add(len);
            }
            (None, Some(why)) => {
                if why.is_empty()
                    || why.len() > 32
                    || !why.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                {
                    return Err(refuse("mem_absent_reason", &who));
                }
            }
            _ => return Err(refuse("mem_range_kind", &format!("{who}: {:#x}", r.va))),
        }
        ranges.push(Range {
            va: r.va,
            pages: r.pages,
            data_offset: r.data_offset,
            absent: r.absent,
        });
    }
    ranges.sort_by_key(|r| r.va);
    if let Some(w) = ranges.windows(2).find(|w| w[0].end() > w[1].va) {
        return Err(refuse(
            "mem_range_overlap",
            &format!("{who}: {:#x} and {:#x}", w[0].va, w[1].va),
        ));
    }
    let loader_state = match p.loader.state.as_str() {
        "complete" => "complete",
        "truncated" => "truncated",
        "unreadable" => "unreadable",
        _ => return Err(refuse("mem_loader_state", &who)),
    };
    if loader_state == "unreadable" && !p.loader.modules.is_empty() {
        return Err(refuse("mem_unreadable_with_modules", &who));
    }
    if p.loader.modules.len() > MAX_MODULES {
        return Err(refuse("mem_modules_many", &who));
    }
    let mut modules = Vec::with_capacity(p.loader.modules.len());
    for m in p.loader.modules {
        if m.size == 0
            || m.size > MAX_IMAGE
            || m.base % PAGE != 0
            || m.base.checked_add(m.size).is_none_or(|e| e > top)
        {
            return Err(refuse(
                "mem_module_bounds",
                &format!("{who}: {:#x}", m.base),
            ));
        }
        if !text_ok(&m.path) {
            return Err(refuse("mem_model_text", &format!("{who}: {:#x}", m.base)));
        }
        modules.push(Module {
            base: m.base,
            size: m.size,
            path: m.path,
        });
    }
    Ok(Process {
        pid: p.pid,
        name: p.name,
        bitness: p.bitness,
        access,
        ranges,
        loader_state,
        modules,
    })
}

/// Synthetic PE images and memory models built from the format descriptions,
/// never from a real process or a real memory image. For the tests and, with
/// the `lab-corpus` feature, for the native GUI tests and the trial media. No
/// program of DiFiro calls this module.
#[cfg(any(test, feature = "lab-corpus"))]
#[doc(hidden)]
pub mod sample {
    use serde_json::{Value, json};
    use std::path::{Path, PathBuf};

    #[cfg(test)]
    pub use crate::evtx::sample::{Dir, dir};

    pub struct SampleSection {
        pub name: &'static str,
        pub data: Vec<u8>,
        pub characteristics: u32,
    }
    impl SampleSection {
        pub fn code(data: &[u8]) -> Self {
            SampleSection {
                name: ".text",
                data: data.to_vec(),
                characteristics: 0x6000_0020,
            }
        }
        pub fn data(data: &[u8]) -> Self {
            SampleSection {
                name: ".data",
                data: data.to_vec(),
                characteristics: 0xC000_0040,
            }
        }
        /// Read-only initialized data.
        pub fn rdata(data: &[u8]) -> Self {
            SampleSection {
                name: ".rdata",
                data: data.to_vec(),
                characteristics: 0x4000_0040,
            }
        }
        /// Base relocations: read-only, discardable.
        pub fn reloc(data: &[u8]) -> Self {
            SampleSection {
                name: ".reloc",
                data: data.to_vec(),
                characteristics: 0x4200_0040,
            }
        }
    }

    /// A base relocation table: per block its page RVA and (type, offset)
    /// entries, padded with ABSOLUTE to a 4-byte block size.
    pub fn reloc_table(blocks: &[(u32, Vec<(u16, u16)>)]) -> Vec<u8> {
        let mut t = Vec::new();
        for (page, items) in blocks {
            let mut items = items.clone();
            if items.len() % 2 == 1 {
                items.push((0, 0));
            }
            t.extend_from_slice(&page.to_le_bytes());
            t.extend_from_slice(&(8 + 2 * items.len() as u32).to_le_bytes());
            for (kind, off) in items {
                t.extend_from_slice(&((kind << 12) | (off & 0xfff)).to_le_bytes());
            }
        }
        t
    }

    /// Sets data directories (index, RVA, size) of a `pe_file` image.
    pub fn with_dirs(mut f: Vec<u8>, dirs: &[(usize, u32, u32)]) -> Vec<u8> {
        let opt = 0x98;
        let fixed = if f[opt] == 0x0b && f[opt + 1] == 0x02 {
            112
        } else {
            96
        };
        for &(i, rva, size) in dirs {
            let at = opt + fixed + 8 * i;
            put(&mut f, at, &rva.to_le_bytes());
            put(&mut f, at + 4, &size.to_le_bytes());
        }
        f
    }

    fn put(b: &mut [u8], at: usize, v: &[u8]) {
        b[at..at + v.len()].copy_from_slice(v);
    }

    /// A PE file: headers 0x400, file alignment 0x200, section alignment
    /// 0x1000, section i at RVA 0x1000 * (i + 1).
    pub fn pe_file(bits: u8, base: u64, sections: &[SampleSection]) -> Vec<u8> {
        let wide = bits == 64;
        let opt_size: usize = if wide { 240 } else { 224 };
        let fixed = if wide { 112 } else { 96 };
        let mut raw_at = 0x400usize;
        let mut layout = Vec::new();
        for s in sections {
            assert!(s.data.len() <= 0x1000);
            let raw = s.data.len().div_ceil(0x200) * 0x200;
            layout.push((raw_at, raw));
            raw_at += raw;
        }
        let mut f = vec![0u8; raw_at];
        put(&mut f, 0, b"MZ");
        put(&mut f, 60, &0x80u32.to_le_bytes());
        put(&mut f, 0x80, b"PE\0\0");
        let coff = 0x84;
        put(
            &mut f,
            coff,
            &(if wide { 0x8664u16 } else { 0x14c }).to_le_bytes(),
        );
        put(&mut f, coff + 2, &(sections.len() as u16).to_le_bytes());
        put(&mut f, coff + 16, &(opt_size as u16).to_le_bytes());
        put(&mut f, coff + 18, &0x2022u16.to_le_bytes());
        let opt = coff + 20;
        put(
            &mut f,
            opt,
            &(if wide { 0x20bu16 } else { 0x10b }).to_le_bytes(),
        );
        put(&mut f, opt + 16, &0x1000u32.to_le_bytes());
        if wide {
            put(&mut f, opt + 24, &base.to_le_bytes());
        } else {
            put(&mut f, opt + 28, &(base as u32).to_le_bytes());
        }
        put(&mut f, opt + 32, &0x1000u32.to_le_bytes());
        put(&mut f, opt + 36, &0x200u32.to_le_bytes());
        put(&mut f, opt + 40, &6u16.to_le_bytes());
        put(&mut f, opt + 48, &6u16.to_le_bytes());
        let image = 0x1000 * (sections.len() as u32 + 1);
        put(&mut f, opt + 56, &image.to_le_bytes());
        put(&mut f, opt + 60, &0x400u32.to_le_bytes());
        put(&mut f, opt + 68, &3u16.to_le_bytes());
        put(&mut f, opt + fixed - 4, &16u32.to_le_bytes());
        let table = opt + opt_size;
        for (i, (s, (raw_at, raw))) in sections.iter().zip(&layout).enumerate() {
            let e = table + 40 * i;
            put(&mut f, e, s.name.as_bytes());
            put(&mut f, e + 8, &(s.data.len() as u32).to_le_bytes());
            put(&mut f, e + 12, &(0x1000 * (i as u32 + 1)).to_le_bytes());
            put(&mut f, e + 16, &(*raw as u32).to_le_bytes());
            put(&mut f, e + 20, &(*raw_at as u32).to_le_bytes());
            put(&mut f, e + 36, &s.characteristics.to_le_bytes());
            put(&mut f, *raw_at, &s.data);
        }
        f
    }

    /// The image as the loader lays it out, without relocations.
    pub fn map_image(file: &[u8]) -> Vec<u8> {
        let i = super::pe::parse(file).unwrap();
        let mut m = vec![0u8; i.size_of_image as usize];
        let h = i.size_of_headers as usize;
        m[..h].copy_from_slice(&file[..h]);
        for s in &i.sections {
            let n = s.raw_size.min(s.vsize) as usize;
            let (r, v) = (s.raw_ptr as usize, s.va as usize);
            m[v..v + n].copy_from_slice(&file[r..r + n]);
        }
        m
    }

    /// A model under construction: data bytes and processes.
    #[derive(Default)]
    pub struct Builder {
        pub data: Vec<u8>,
        pub processes: Vec<Value>,
    }
    impl Builder {
        /// Appends bytes padded to whole pages; returns their offset.
        pub fn put(&mut self, bytes: &[u8]) -> u64 {
            let at = self.data.len() as u64;
            self.data.extend_from_slice(bytes);
            let pad = self.data.len().div_ceil(4096) * 4096;
            self.data.resize(pad, 0);
            at
        }

        /// Writes `NAME.json` and `NAME.bin`; returns the manifest path.
        #[cfg(test)]
        pub fn write(&self, d: &Dir, name: &str) -> PathBuf {
            self.write_in(&d.0, name)
        }

        /// Writes `NAME.json` and `NAME.bin` into `at`; returns the
        /// manifest path.
        pub fn write_in(&self, at: &Path, name: &str) -> PathBuf {
            let bin = format!("{name}.bin");
            std::fs::write(at.join(&bin), &self.data).unwrap();
            let m = json!({
                "schema": super::SCHEMA,
                "generator": "difiro test sample",
                "synthetic": true,
                "page_size": 4096,
                "data": {
                    "file": bin,
                    "size": self.data.len(),
                    "sha256": crate::hash(&self.data),
                },
                "processes": self.processes,
            });
            let p = at.join(format!("{name}.json"));
            std::fs::write(&p, serde_json::to_vec_pretty(&m).unwrap()).unwrap();
            p
        }
    }

    pub fn present(va: u64, pages: u64, offset: u64) -> Value {
        json!({"va": va, "pages": pages, "data_offset": offset})
    }
    pub fn absent(va: u64, pages: u64, why: &str) -> Value {
        json!({"va": va, "pages": pages, "absent": why})
    }
    pub fn process(
        pid: u32,
        name: &str,
        access: &str,
        ranges: Vec<Value>,
        loader: &str,
        modules: &[(u64, u64, &str)],
    ) -> Value {
        let modules: Vec<Value> = modules
            .iter()
            .map(|(b, s, p)| json!({"base": b, "size": s, "path": p}))
            .collect();
        json!({
            "pid": pid, "name": name, "bitness": 64, "access": access,
            "ranges": ranges,
            "loader": {"state": loader, "modules": modules},
        })
    }
}

#[cfg(test)]
mod tests {
    use super::sample::*;
    use super::*;

    fn one(b: &Builder, tag: &str) -> (Dir, std::path::PathBuf) {
        let d = dir(&format!("mem-{tag}"));
        let p = b.write(&d, "m");
        (d, p)
    }

    fn refused(p: &Path) -> String {
        match Model::open(p) {
            Err(Error::Invalid(s)) => s,
            other => panic!("not refused: {other:?}"),
        }
    }

    #[test]
    fn pages_are_present_absent_or_unknown() {
        let mut b = Builder::default();
        let o = b.put(&[7u8; 8192]);
        b.processes.push(process(
            10,
            "lab.exe",
            "read",
            vec![present(0x10000, 2, o), absent(0x12000, 1, "not_resident")],
            "complete",
            &[],
        ));
        let (_d, p) = one(&b, "pages");
        let m = Model::open(&p).unwrap();
        let pr = &m.processes[0];
        assert!(matches!(m.page(pr, 0x11fff), Page::Present(x) if x[0] == 7));
        assert_eq!(m.page(pr, 0x12000), Page::Absent("not_resident"));
        assert_eq!(m.page(pr, 0x13000), Page::Unknown);
        assert_eq!(m.page(pr, 0xf000), Page::Unknown);
        let c = m.coverage(pr, 0xf000, 0x14000);
        assert_eq!((c.present, c.absent, c.unknown), (2, 1, 2));
        assert_eq!(m.read(pr, 0x10ffe, 4).unwrap(), vec![7u8; 4]);
        assert_eq!(m.read(pr, 0x11ffe, 4), None);
        assert!(m.synthetic);
        assert_eq!(m.data_sha256, crate::hash(&b.data));
    }

    #[test]
    fn refuses_inconsistent_models() {
        let base = |ranges: Vec<serde_json::Value>, access: &str| {
            let mut b = Builder::default();
            b.put(&[1u8; 4096]);
            b.processes
                .push(process(1, "a.exe", access, ranges, "complete", &[]));
            b
        };
        let cases: Vec<(Builder, &str)> = vec![
            (
                base(vec![present(0x10001, 1, 0)], "read"),
                "mem_range_alignment",
            ),
            (
                base(vec![present(0x10000, 2, 0)], "read"),
                "mem_data_bounds",
            ),
            (
                base(
                    vec![present(0x10000, 1, 0), absent(0x10000, 1, "guard")],
                    "read",
                ),
                "mem_range_overlap",
            ),
            (
                base(vec![present(0x10000, 1, 0)], "denied"),
                "mem_denied_with_pages",
            ),
            (
                base(vec![absent(0x10000, 1, "Bad reason")], "read"),
                "mem_absent_reason",
            ),
            (
                base(vec![present(1 << 47, 1, 0)], "read"),
                "mem_range_bounds",
            ),
            (base(vec![], "maybe"), "mem_access"),
            (
                base(vec![present(0x10000, 1, 0), present(0x20000, 1, 0)], "read"),
                "mem_data_overcommitted",
            ),
        ];
        for (i, (b, code)) in cases.into_iter().enumerate() {
            let (_d, p) = one(&b, &format!("bad{i}"));
            assert!(refused(&p).contains(code), "{code}");
        }
        // Data changed after the manifest was written.
        let b = base(vec![present(0x10000, 1, 0)], "read");
        let (d, p) = one(&b, "sha");
        std::fs::write(d.0.join("m.bin"), [2u8; 4096]).unwrap();
        assert!(refused(&p).contains("mem_data_sha256"));
        // Data file outside the model folder.
        let (_d, p) = one(&b, "name");
        let t = std::fs::read_to_string(&p)
            .unwrap()
            .replace("\"m.bin\"", "\"../m.bin\"");
        std::fs::write(&p, t).unwrap();
        assert!(refused(&p).contains("mem_data_name"));
        // Unknown field and wrong schema.
        let (_d, p) = one(&b, "schema");
        let t = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, t.replace("mem-model/1", "mem-model/9")).unwrap();
        assert!(refused(&p).contains("mem_model_schema"));
        std::fs::write(
            &p,
            t.replace("\"synthetic\"", "\"extra\": 1, \"synthetic\""),
        )
        .unwrap();
        assert!(refused(&p).contains("mem_model_schema"));
        // Unreadable loader list that still names modules.
        let mut b = base(vec![], "read");
        b.processes[0]["loader"]["state"] = "unreadable".into();
        b.processes[0]["loader"]["modules"] =
            serde_json::json!([{"base": 65536, "size": 4096, "path": "C:\\a.dll"}]);
        let (_d, p) = one(&b, "unread");
        assert!(refused(&p).contains("mem_unreadable_with_modules"));
    }

    #[test]
    fn pe_sample_maps_sections() {
        let f = pe_file(64, 0x1_8000_0000, &[SampleSection::code(&[0x90; 16])]);
        let m = map_image(&f);
        assert_eq!(m.len(), 0x2000);
        assert_eq!(&m[0x1000..0x1010], &[0x90; 16]);
        assert!(pe::looks_like_pe(&m));
    }
}
