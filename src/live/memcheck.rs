//! UI-39. Signs of foreign code in running programs: executable memory
//! without a file, program code that differs from its file, threads that
//! start outside program files and a replaced main program. Read only.
use super::page::{Tab, tab};
use super::process::{cause, protect, target};
use super::reading::{Reading, io};
use super::win::details::{self as api, Read, Region};
use super::win::{Space, image};
use crate::Result;
use crate::grid::spec::{self, Spec};
use crate::grid::{Column, Missing};
use crate::mem::{pe, reloc};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::{Duration, Instant};

const TABLE: &str = "memorycheck";
pub const EVERY: &str = "all";
const LIMIT: Duration = Duration::from_secs(180);
const PAGE: usize = 4096;
/// Pages asked about and read at once.
const STEP: usize = 256;
const LARGEST_FILE: u64 = if cfg!(target_pointer_width = "64") {
    1 << 30
} else {
    128 << 20
};
const KEPT: usize = LARGEST_FILE as usize / 4;
/// Changed places listed for one file.
const PLACES: usize = 32;
const SHOWN: usize = 16;
/// Changed bytes this close are one change.
const NEAR: u64 = 16;
pub(super) const IMAGE: u32 = 0x100_0000;
const COMMITTED: u32 = 0x1000;

const NO_FILE: &str = "Executable memory without a file";
const DATA_FILE: &str = "Executable data file";
const WRITABLE: &str = "Writable program code";
const CHANGED: &str = "Changed program code";
const HEADER: &str = "Changed program header";
const OTHER_FILE: &str = "Different file on disk";
const THREAD: &str = "Thread outside program files";
const REPLACED: &str = "Main program not from its file";

pub const CHECK: &[Tab] = &[tab(Spec {
    id: TABLE,
    title: "Memory Check",
    rows: "/tables/memorycheck",
    key: &["/pid", "/finding", "/address"],
    fields: &[
        spec::text("Process", 170, "/process").or(Missing::NotCollected),
        spec::number("PID", 70, "/pid"),
        spec::text("Finding", 220, "/finding"),
        spec::field(
            Column::new("Address", 150).right(),
            "/address",
            spec::Kind::Hex,
        ),
        spec::size("Size", 90, "/size").or(Missing::NotApplicable),
        spec::text("Location", 380, "/location").or(Missing::NotApplicable),
        spec::text("Detail", 520, "/detail").or(Missing::NotApplicable),
    ],
    sort: None,
})];

/// The memory of a process, or a made-up one in the tests.
pub(super) trait Memory {
    fn read(&self, at: u64, out: &mut [u8]) -> Read<()>;
    fn own(&self, at: u64, pages: usize) -> Read<Vec<bool>>;
}

impl Memory for Space {
    fn read(&self, at: u64, out: &mut [u8]) -> Read<()> {
        Self::read(self, at, out)
    }
    fn own(&self, at: u64, pages: usize) -> Read<Vec<bool>> {
        Self::own(self, at, pages)
    }
}

#[derive(Debug, PartialEq)]
struct Finding {
    kind: &'static str,
    address: u64,
    size: Option<u64>,
    location: Option<String>,
    detail: Option<String>,
}

/// One allocation of the process, from its first to its last region.
pub(super) struct Block<'a> {
    pub base: u64,
    pub end: u64,
    pub kind: u32,
    pub file: Option<&'a str>,
    pub regions: Vec<&'a Region>,
}

pub(super) fn blocks(regions: &[Region]) -> Vec<Block<'_>> {
    let mut out: Vec<Block> = Vec::new();
    for m in regions {
        match out.last_mut() {
            Some(b) if b.base == m.allocation => {
                b.end = m.base + m.size;
                b.file = b.file.or(m.file.as_deref());
                b.regions.push(m);
            }
            _ => out.push(Block {
                base: m.allocation,
                end: m.base + m.size,
                kind: m.kind,
                file: m.file.as_deref(),
                regions: vec![m],
            }),
        }
    }
    out
}

pub(super) fn holding<'a, 'b>(all: &'b [Block<'a>], at: u64) -> Option<&'b Block<'a>> {
    let n = all.partition_point(|b| b.base <= at).checked_sub(1)?;
    all.get(n).filter(|b| at < b.end)
}

fn name(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

pub(super) fn place(all: &[Block], at: u64) -> String {
    match holding(all, at) {
        None => "memory that is no longer used".into(),
        Some(b) => match (b.file, b.kind) {
            (Some(file), IMAGE) => format!("{}+0x{:X}", name(file), at - b.base),
            (Some(file), _) => format!("data file {file}"),
            (None, _) => "memory without a file".into(),
        },
    }
}

pub(super) const fn runs(m: &Region) -> bool {
    m.state == COMMITTED && m.protect & 0xF0 != 0
}

fn executable(all: &[Block], memory: Option<&dyn Memory>, out: &mut Vec<Finding>) {
    for b in all {
        let code: Vec<_> = b.regions.iter().filter(|m| runs(m)).collect();
        let (kind, code) = match (b.kind, b.file) {
            (IMAGE, _) => (
                WRITABLE,
                code.into_iter()
                    .filter(|m| m.protect & 0xFF == 0x40)
                    .collect::<Vec<_>>(),
            ),
            (_, None) => (NO_FILE, code),
            (_, Some(_)) => (DATA_FILE, code),
        };
        let Some(first) = code.first() else { continue };
        let mut detail = protect(first.protect);
        let mut start = [0; 2];
        if b.kind != IMAGE
            && b.regions[0].state == COMMITTED
            && memory.is_some_and(|m| m.read(b.base, &mut start).is_ok())
            && start == *b"MZ"
        {
            detail.push_str(", starts with a program header");
        }
        out.push(Finding {
            kind,
            address: first.base,
            size: Some(code.iter().map(|m| m.size).sum()),
            location: b.file.map(str::to_owned),
            detail: Some(detail),
        });
    }
}

fn thread_starts(all: &[Block], starts: &[(u32, u64)], out: &mut Vec<Finding>) {
    for (tid, at) in starts.iter().filter(|(_, at)| *at != 0) {
        if holding(all, *at).is_none_or(|b| b.kind != IMAGE) {
            out.push(Finding {
                kind: THREAD,
                address: *at,
                size: None,
                location: Some(place(all, *at)),
                detail: Some(format!("Thread {tid}")),
            });
        }
    }
}

fn main_program(all: &[Block], at: u64, path: &str, out: &mut Vec<Finding>) {
    let found = holding(all, at);
    if let Some(b) = found
        && b.kind == IMAGE
        && b.file.is_none_or(|f| f.eq_ignore_ascii_case(path))
    {
        return;
    }
    out.push(Finding {
        kind: REPLACED,
        address: at,
        size: found.map(|b| b.end - b.base),
        location: Some(match found.and_then(|b| b.file) {
            Some(file) => file.to_owned(),
            None => place(all, at),
        }),
        detail: Some(format!("Started from {path}")),
    });
}

/// What a program file should look like in memory.
struct Program {
    image: pe::Image,
    file: Vec<u8>,
    /// Places where Windows adds the distance from the preferred address.
    moved: Vec<(u64, u64)>,
    /// Places that Windows fills in.
    filled: Vec<(u64, u64)>,
    exports: BTreeMap<u32, String>,
}

/// Values of the header that name one build of a program.
#[derive(PartialEq)]
struct Build {
    time: u32,
    size: u32,
    checksum: u32,
}

/// Sorted ranges that do not overlap.
fn joined(mut list: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    list.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (from, end) in list {
        match out.last_mut() {
            Some(last) if from <= last.1 => last.1 = last.1.max(end),
            _ => out.push((from, end)),
        }
    }
    out
}

fn dword(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn build(b: &[u8]) -> Option<Build> {
    if !pe::looks_like_pe(b) {
        return None;
    }
    let at = dword(b, 60)? as usize;
    Some(Build {
        time: dword(b, at + 8)?,
        size: dword(b, at + 24 + 56)?,
        checksum: dword(b, at + 24 + 64)?,
    })
}

impl Program {
    fn new(file: Vec<u8>) -> std::result::Result<Self, String> {
        let image = pe::parse(&file).map_err(|_| "Not a program file that can be compared")?;
        let relocs = reloc::relocations(&image, &file);
        if relocs.damaged.is_some() {
            return Err("The relocation table of the file is damaged".into());
        }
        let dir = |n: usize| image.dirs.get(n).copied().filter(|d| d.1 != 0);
        let mut moved = relocs.targets;
        let mut filled = relocs.unsupported;
        // Windows does not move every .NET program that it loads.
        if dir(14).is_some() {
            filled.extend(moved.drain(..).map(|(at, n)| (at, at + n)));
        }
        moved.sort_unstable();
        for (at, end, _) in reloc::load_config(&image, &file).fields {
            filled.push((at, end));
        }
        filled.extend(reloc::overrides(&image, &file));
        if let Some((at, size)) = dir(12) {
            filled.push((at.into(), u64::from(at) + u64::from(size)));
        } else {
            filled.extend(import_tables(&image, &file));
        }
        let filled = joined(filled);
        let exports = exports(&image, &file).unwrap_or_default();
        Ok(Self {
            image,
            file,
            moved,
            filled,
            exports,
        })
    }

    /// Executable sections that the program does not write to.
    fn code(&self) -> impl Iterator<Item = (u64, u64)> {
        const EXECUTE: u32 = 0x2000_0000;
        const WRITE: u32 = 0x8000_0000;
        self.image
            .sections
            .iter()
            .filter(|s| s.characteristics & (EXECUTE | WRITE) == EXECUTE)
            .map(|s| {
                let size = if s.vsize == 0 { s.raw_size } else { s.vsize };
                (u64::from(s.va), u64::from(size))
            })
            .filter(|(_, size)| *size != 0)
    }

    /// The bytes at `at`, of one section, for a program loaded `by` bytes
    /// away from its preferred address.
    fn expected(&self, at: u64, len: usize, by: u64) -> Vec<u8> {
        let mut out = vec![0; len];
        let end = at + len as u64;
        if let Some(s) = self.image.sections.iter().find(|s| {
            let va = u64::from(s.va);
            va <= at && at < va + u64::from(s.vsize.max(s.raw_size))
        }) {
            let skip = (at - u64::from(s.va)) as usize;
            let raw = self.file.get(s.raw_ptr as usize..).unwrap_or_default();
            let mut have = s.raw_size as usize;
            if s.vsize != 0 {
                have = have.min(s.vsize as usize);
            }
            let raw = raw.get(..have).unwrap_or(raw).get(skip..);
            if let Some(raw) = raw {
                let n = raw.len().min(len);
                out[..n].copy_from_slice(&raw[..n]);
            }
        }
        if by == 0 {
            return out;
        }
        let from = self.moved.partition_point(|(p, n)| p + n <= at);
        for (p, n) in self.moved[from..].iter().take_while(|(p, _)| *p < end) {
            let size = self.file.len() as u64;
            let Some(raw) = reloc::rva_to_off(&self.image, *p, *n, size) else {
                continue;
            };
            let mut word = [0u8; 8];
            word[..*n as usize].copy_from_slice(&self.file[raw as usize..(raw + n) as usize]);
            let word = u64::from_le_bytes(word).wrapping_add(by).to_le_bytes();
            for (i, b) in word[..*n as usize].iter().enumerate() {
                let to = p + i as u64;
                if (at..end).contains(&to) {
                    out[(to - at) as usize] = *b;
                }
            }
        }
        out
    }

    /// Adds the changed places of `seen`, which starts at `at`.
    fn compare(&self, at: u64, seen: &[u8], by: u64, out: &mut Vec<(u64, u64)>) {
        let expected = self.expected(at, seen.len(), by);
        if expected == seen {
            return;
        }
        for (i, _) in seen
            .iter()
            .zip(&expected)
            .enumerate()
            .filter(|(_, (a, b))| a != b)
        {
            let p = at + i as u64;
            let n = self.filled.partition_point(|(from, _)| *from <= p);
            if n > 0 && p < self.filled[n - 1].1 {
                continue;
            }
            match out.last_mut() {
                Some((from, len)) if p < *from + *len + NEAR => *len = p + 1 - *from,
                _ => out.push((p, 1)),
            }
        }
    }

    fn near(&self, at: u64) -> Option<String> {
        let at = u32::try_from(at).ok()?;
        let (from, name) = self.exports.range(..=at).next_back()?;
        match at - from {
            0 => Some(name.clone()),
            n if n < 32 => Some(format!("{name}+0x{n:X}")),
            _ => None,
        }
    }
}

fn exports(image: &pe::Image, file: &[u8]) -> Option<BTreeMap<u32, String>> {
    let len = file.len() as u64;
    let at = |rva: u32, n: u64| reloc::rva_to_off(image, rva.into(), n, len).map(|o| o as usize);
    let table = at(image.dirs.first().filter(|d| d.1 >= 40)?.0, 40)?;
    let field = |n: usize| dword(file, table + n);
    let (functions, names) = (field(20)?.min(0x1_0000), field(24)?.min(0x1_0000));
    let addresses = at(field(28)?, u64::from(functions) * 4)?;
    let texts = at(field(32)?, u64::from(names) * 4)?;
    let numbers = at(field(36)?, u64::from(names) * 2)?;
    let mut out = BTreeMap::new();
    for n in 0..names as usize {
        let number = file.get(numbers + 2 * n..numbers + 2 * n + 2)?;
        let number = usize::from(u16::from_le_bytes([number[0], number[1]]));
        if number >= functions as usize {
            continue;
        }
        let text = file.get(at(dword(file, texts + 4 * n)?, 1)?..)?;
        let end = text.iter().take(256).position(|b| *b == 0)?;
        out.entry(dword(file, addresses + 4 * number)?)
            .or_insert_with(|| String::from_utf8_lossy(&text[..end]).into_owned());
    }
    Some(out)
}

/// Import addresses of a program that does not say where they are.
fn import_tables(image: &pe::Image, file: &[u8]) -> Vec<(u64, u64)> {
    let len = file.len() as u64;
    let word = if image.format == "PE32+" { 8 } else { 4 };
    let mut out = Vec::new();
    let Some(&(first, _)) = image.dirs.get(1).filter(|d| d.1 != 0) else {
        return out;
    };
    for n in 0..4096u64 {
        let Some(at) = reloc::rva_to_off(image, u64::from(first) + n * 20, 20, len) else {
            break;
        };
        let Some(table) = dword(file, at as usize + 16).filter(|t| *t != 0) else {
            break;
        };
        let table = u64::from(table);
        let mut end = table;
        while let Some(o) = reloc::rva_to_off(image, end, word, len) {
            if file[o as usize..(o + word) as usize]
                .iter()
                .all(|b| *b == 0)
            {
                break;
            }
            end += word;
        }
        out.push((table, end));
    }
    out
}

/// Where a jump that starts these bytes leads.
fn jump(code: &[u8], at: u64, wide: bool, memory: &dyn Memory) -> Option<u64> {
    let near = |n: usize| Some(dword(code, n)? as i32 as i64 as u64);
    let long = |n: usize| Some(u64::from_le_bytes(code.get(n..n + 8)?.try_into().ok()?));
    let cut = |to: u64| if wide { to } else { to & 0xFFFF_FFFF };
    let to = match code {
        [0xE9 | 0xE8, ..] => at.wrapping_add(5).wrapping_add(near(1)?),
        [0xFF, 0x25, ..] => {
            let mut from = near(2)?;
            if wide {
                from = from.wrapping_add(at).wrapping_add(6);
            }
            let mut to = [0; 8];
            let n = if wide { 8 } else { 4 };
            memory.read(cut(from), &mut to[..n]).ok()?;
            u64::from_le_bytes(to)
        }
        [0x48, 0xB8, .., _, _] if wide && code.get(10..12) == Some(&[0xFF, 0xE0]) => long(2)?,
        [0x49, 0xBB, ..] if wide && code.get(10..13) == Some(&[0x41, 0xFF, 0xE3]) => long(2)?,
        [0xB8, ..] if !wide && code.get(5..7) == Some(&[0xFF, 0xE0]) => near(1)?,
        [0x68, ..] if code.get(5) == Some(&0xC3) => near(1)?,
        _ => return None,
    };
    Some(cut(to))
}

/// Which stretches of the code are not shared with other processes.
fn own_pages(memory: &dyn Memory, at: u64, size: u64) -> Vec<(u64, usize)> {
    let mut out: Vec<(u64, usize)> = Vec::new();
    let pages = size.div_ceil(PAGE as u64) as usize;
    for first in (0..pages).step_by(STEP) {
        let count = STEP.min(pages - first);
        let from = at + (first * PAGE) as u64;
        let own = memory
            .own(from, count)
            .unwrap_or_else(|_| vec![true; count]);
        for (n, _) in own.iter().enumerate().filter(|(_, own)| **own) {
            let p = from + (n * PAGE) as u64;
            match out.last_mut() {
                Some((start, len)) if *start + *len as u64 == p && *len < STEP * PAGE => {
                    *len += PAGE;
                }
                _ => out.push((p, PAGE)),
            }
        }
    }
    out
}

enum Compared {
    Same,
    Unread(String),
}

/// Compares the code of one loaded program with its file, which is only
/// read when the process has pages of its own.
fn program(
    all: &[Block],
    b: &Block,
    path: &str,
    memory: &dyn Memory,
    files: &mut Files,
    out: &mut Vec<Finding>,
) -> Compared {
    let mut head = vec![0; PAGE];
    if let Err(code) = memory.read(b.base, &mut head) {
        return Compared::Unread(cause(code));
    }
    let mapped = pe::parse_loaded(&head);
    // Without a header the file says where the code is.
    let spans = |image: &pe::Image| -> Vec<(u64, usize)> {
        image
            .sections
            .iter()
            .filter(|s| s.characteristics & 0xA000_0000 == 0x2000_0000)
            .flat_map(|s| {
                let size = u64::from(if s.vsize == 0 { s.raw_size } else { s.vsize });
                own_pages(memory, b.base + u64::from(s.va), size)
            })
            .collect()
    };
    if let Ok(image) = &mapped
        && spans(image).is_empty()
    {
        return Compared::Same;
    }
    let file = match files.get(path) {
        Ok(file) => file,
        Err(why) => return Compared::Unread(why),
    };
    let finding = |kind, address, size, location, detail| Finding {
        kind,
        address,
        size,
        location: Some(location),
        detail,
    };
    match (build(&head), build(&file.file)) {
        (Some(a), Some(b2)) if a != b2 => {
            let detail = "The program in memory is another build than the file. The file was \
                          replaced since the program started, or the program was.";
            out.push(finding(
                OTHER_FILE,
                b.base,
                None,
                path.to_owned(),
                Some(detail.into()),
            ));
            return Compared::Same;
        }
        (None, _) => out.push(finding(
            HEADER,
            b.base,
            None,
            path.to_owned(),
            Some("The program header in memory was erased or changed".into()),
        )),
        _ => {}
    }
    let by = b.base.wrapping_sub(file.image.image_base);
    let wide = file.image.format == "PE32+";
    let mut changes = Vec::new();
    let mut unread = None;
    for (va, size) in file.code() {
        // Later changes must not join those of another section.
        let mut found = Vec::new();
        for (at, len) in own_pages(memory, b.base + va, size) {
            let from = at - b.base;
            let len = len.min((va + size - from) as usize);
            let mut seen = vec![0; len];
            if let Err(code) = memory.read(at, &mut seen) {
                // Guarded or unloaded pages in a larger stretch.
                for (n, page) in seen.chunks_mut(PAGE).enumerate() {
                    let skip = (n * PAGE) as u64;
                    match memory.read(at + skip, page) {
                        Ok(()) => file.compare(from + skip, page, by, &mut found),
                        Err(_) => unread = Some(cause(code)),
                    }
                }
                continue;
            }
            file.compare(from, &seen, by, &mut found);
        }
        changes.append(&mut found);
    }
    for (rva, size) in changes.iter().take(PLACES) {
        let at = b.base + rva;
        let mut code = [0; SHOWN];
        let n = (*size).clamp(14, SHOWN as u64) as usize;
        let code = match memory.read(at, &mut code[..n]) {
            Ok(()) => &code[..n],
            Err(_) => &[],
        };
        let mut detail = match size {
            1 => "1 byte:".to_owned(),
            size => format!("{size} bytes:"),
        };
        for b in &code[..code.len().min(*size as usize)] {
            detail.push_str(&format!(" {b:02X}"));
        }
        if let Some(to) = jump(code, at, wide, memory) {
            detail.push_str(&format!(", leads to 0x{to:X} in {}", place(all, to)));
        }
        let mut location = format!("{}+0x{rva:X}", name(path));
        if let Some(near) = file.near(*rva) {
            location.push_str(&format!(" ({near})"));
        }
        out.push(finding(CHANGED, at, Some(*size), location, Some(detail)));
    }
    if let Some((rva, _)) = changes.get(PLACES) {
        out.push(finding(
            CHANGED,
            b.base + rva,
            Some(changes[PLACES..].iter().map(|(_, n)| n).sum()),
            path.to_owned(),
            Some(format!("{} more changed places", changes.len() - PLACES)),
        ));
    }
    unread.map_or(Compared::Same, Compared::Unread)
}

/// Program files of the last processes, so that one file is read once.
#[derive(Default)]
struct Files {
    kept: BTreeMap<String, Rc<Program>>,
    size: usize,
}

impl Files {
    fn get(&mut self, path: &str) -> std::result::Result<Rc<Program>, String> {
        let key = path.to_lowercase();
        if let Some(file) = self.kept.get(&key) {
            return Ok(file.clone());
        }
        let size = std::fs::metadata(path).map_err(|e| io(&e))?.len();
        if size > LARGEST_FILE {
            return Err(format!("Larger than {} MB", LARGEST_FILE >> 20));
        }
        let file = Rc::new(Program::new(std::fs::read(path).map_err(|e| io(&e))?)?);
        if self.size + file.file.len() > KEPT {
            self.kept.clear();
            self.size = 0;
        }
        self.size += file.file.len();
        self.kept.insert(key, file.clone());
        Ok(file)
    }
}

/// Processes or files that could not be read, by reason.
#[derive(Default)]
pub(super) struct Silent(BTreeMap<(&'static str, String), Vec<String>>);

impl Silent {
    pub(super) fn add(&mut self, what: &'static str, why: String, name: &str) {
        let list = self.0.entry((what, why)).or_default();
        if !list.iter().any(|n| n == name) {
            list.push(name.to_owned());
        }
    }
    pub(super) fn tell(self, r: &mut Reading, table: &'static str) {
        for ((what, why), list) in self.0 {
            let more = list.len().saturating_sub(5);
            let mut names = list[..list.len() - more].join(", ");
            if more != 0 {
                names.push_str(&format!(" and {more} more"));
            }
            r.unread(table, format!("{what} {names}"), why);
        }
    }
}

struct Check {
    files: Files,
    silent: Silent,
    processes: usize,
    programs: usize,
}

impl Check {
    /// `None` when the process has ended.
    fn process(&mut self, pid: u32, threads: &[u32], title: &str) -> Read<(u64, Vec<Finding>)> {
        let (created, regions) = api::regions(pid)?;
        let all = blocks(&regions);
        let mut out = Vec::new();
        let space = Space::open(pid).and_then(|s| match s.created == created {
            true => Ok(s),
            false => Err(87),
        });
        let memory = space.as_ref().ok().map(|s| s as &dyn Memory);
        executable(&all, memory, &mut out);
        match api::starts(pid, threads) {
            Ok(list) => {
                let list: Vec<_> = threads
                    .iter()
                    .zip(list)
                    .filter_map(|(tid, s)| Some((*tid, s.address.ok()?)))
                    .collect();
                thread_starts(&all, &list, &mut out);
            }
            Err(code) => self.silent.add("Threads of", cause(code), title),
        }
        let space = match &space {
            Ok(space) => space,
            Err(code) => {
                self.silent.add("Program code of", cause(*code), title);
                return Ok((created, out));
            }
        };
        match (space.main_image(), image(pid).and_then(|(_, path)| path)) {
            (Ok(at), Ok(path)) => main_program(&all, at, &path, &mut out),
            (Err(code), _) | (_, Err(code)) => {
                self.silent.add("Main program of", cause(code), title);
            }
        }
        for b in all.iter().filter(|b| b.kind == IMAGE) {
            // Programs mapped as data have no code that can run.
            if !b.regions.iter().any(|m| runs(m)) {
                continue;
            }
            let Some(path) = b.file else {
                self.silent
                    .add("Program code of", "The file has no name".into(), title);
                continue;
            };
            self.programs += 1;
            if let Compared::Unread(why) = program(&all, b, path, space, &mut self.files, &mut out)
            {
                self.silent.add("Program code of", why, path);
            }
        }
        self.processes += 1;
        Ok((created, out))
    }
}

pub fn check(scope: &str) -> Result<Value> {
    let mut r = Reading::new(TABLE);
    if scope.is_empty() {
        r.note(
            TABLE,
            "Choose Scan, \"Check memory of every process\", or \"Check memory\" in the menu of one process.",
        );
        r.table(TABLE, Vec::new());
        return r.finish();
    }
    let one = if scope == EVERY {
        None
    } else {
        Some(target(scope)?)
    };
    let started = Instant::now();
    let (table, base) = super::table_bytes()?;
    let list = super::parse(&table, base)?;
    let mut state = Check {
        files: Files::default(),
        silent: Silent::default(),
        processes: 0,
        programs: 0,
    };
    let mut rows = Vec::new();
    let targets: Vec<_> = list
        .iter()
        .filter(|p| match one {
            Some((pid, _)) => p.pid == pid,
            None => p.pid > 4,
        })
        .collect();
    let total = targets.len();
    for (examined, p) in targets.into_iter().enumerate() {
        if crate::live::scan::measured(examined, rows.len(), Some(total)) {
            r.unread(TABLE, "Memory", "Stopped by the operator");
            break;
        }
        if one.is_none() && started.elapsed() > LIMIT {
            let why = format!("Stopped after {} seconds", LIMIT.as_secs());
            r.unread(TABLE, "Memory", why);
            break;
        }
        let title = format!("{} (PID {})", p.name, p.pid);
        let threads: Vec<u32> = super::threads_as(&super::NATIVE, &table, p.pid)?
            .map(|(_, list)| list.iter().map(|t| t.tid).collect())
            .unwrap_or_default();
        let got = state.process(p.pid, &threads, &title);
        let found = match (one, got) {
            (Some((pid, start)), got) => {
                let (created, found) = super::process::opened(pid, got)?;
                super::process::same(pid, start, created)?;
                found
            }
            (None, Ok((_, found))) => found,
            (None, Err(code)) => {
                if code != 87 {
                    state.silent.add("Memory of", cause(code), &title);
                }
                continue;
            }
        };
        rows.extend(found.into_iter().map(|f| {
            json!({
                "process": p.name,
                "pid": p.pid,
                "finding": f.kind,
                "address": format!("0x{:016X}", f.address),
                "size": f.size,
                "location": f.location,
                "detail": f.detail,
            })
        }));
    }
    if let Some((pid, _)) = one
        && !list.iter().any(|p| p.pid == pid)
    {
        super::process::opened::<()>(pid, Err(87))?;
    }
    r.note(
        TABLE,
        format!(
            "Checked processes: {}, program files in memory: {}.",
            state.processes, state.programs
        ),
    );
    if !rows.is_empty() {
        r.note(
            TABLE,
            "A finding is not proof of an attack. Browsers, .NET, security products and \
             compatibility fixes also make code in memory or change it.",
        );
    }
    state.silent.tell(&mut r, TABLE);
    r.table(TABLE, rows);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::sample::*;

    const PREFERRED: u64 = 0x1_4000_0000;
    const BASE: u64 = 0x7FF6_0000_0000;
    const FOREIGN: u64 = 0x2_0000;

    /// Mapped stretches, and the pages that are shared with other processes.
    #[derive(Default)]
    struct Fake {
        parts: Vec<(u64, Vec<u8>)>,
        shared: Vec<u64>,
        old: bool,
    }

    impl Memory for Fake {
        fn read(&self, at: u64, out: &mut [u8]) -> Read<()> {
            let end = at + out.len() as u64;
            let (base, bytes) = self
                .parts
                .iter()
                .find(|(base, b)| *base <= at && end <= base + b.len() as u64)
                .ok_or(299u32)?;
            let from = (at - base) as usize;
            out.copy_from_slice(&bytes[from..from + out.len()]);
            Ok(())
        }
        fn own(&self, at: u64, pages: usize) -> Read<Vec<bool>> {
            if self.old {
                return Err(87);
            }
            let page = |n| at + (n * PAGE) as u64;
            Ok((0..pages)
                .map(|n| !self.shared.contains(&page(n)))
                .collect())
        }
    }

    fn region(base: u64, size: u64, allocation: u64, kind: u32, file: Option<&str>) -> Region {
        Region {
            base,
            size,
            allocation,
            state: COMMITTED,
            protect: 0x20,
            kind,
            file: file.map(str::to_owned),
        }
    }

    fn kinds(list: &[Finding]) -> Vec<&'static str> {
        list.iter().map(|f| f.kind).collect()
    }

    #[test]
    fn memory_that_can_run_needs_a_program_file() {
        let app = r"C:\App\a.exe";
        let mut writable = region(0x40_1000, 0x1000, 0x40_0000, IMAGE, Some(app));
        writable.protect = 0x40;
        let mut plain = region(0x50_0000, 0x1000, 0x50_0000, 0x2_0000, None);
        plain.protect = 0x04;
        let mut reserved = region(0x60_0000, 0x1000, 0x60_0000, 0x2_0000, None);
        reserved.state = 0x2000;
        let mut second = region(0x2_1000, 0x2000, FOREIGN, 0x2_0000, None);
        second.protect = 0x40;
        let regions = [
            region(FOREIGN, 0x1000, FOREIGN, 0x2_0000, None),
            second,
            region(0x30_0000, 0x1000, 0x30_0000, 0x4_0000, Some(r"C:\d.dat")),
            region(0x40_0000, 0x1000, 0x40_0000, IMAGE, Some(app)),
            writable,
            plain,
            reserved,
        ];
        let all = blocks(&regions);
        assert_eq!(all.len(), 5);
        let memory = Fake {
            parts: vec![(FOREIGN, b"MZ".to_vec())],
            ..Fake::default()
        };
        let mut out = Vec::new();
        executable(&all, Some(&memory), &mut out);
        assert_eq!(kinds(&out), [NO_FILE, DATA_FILE, WRITABLE]);
        assert_eq!((out[0].address, out[0].size), (FOREIGN, Some(0x3000)));
        assert!(out[0].detail.as_ref().unwrap().ends_with("program header"));
        assert_eq!(out[1].location.as_deref(), Some(r"C:\d.dat"));
        assert_eq!(out[2].address, 0x40_1000);

        out.clear();
        thread_starts(
            &all,
            &[(1, 0x40_1010), (2, FOREIGN + 16), (3, 0), (4, 0x99_0000)],
            &mut out,
        );
        assert_eq!(kinds(&out), [THREAD, THREAD]);
        assert_eq!(out[0].location.as_deref(), Some("memory without a file"));
        assert_eq!(out[0].detail.as_deref(), Some("Thread 2"));

        out.clear();
        main_program(&all, 0x40_0000, r"c:\app\A.EXE", &mut out);
        assert!(out.is_empty());
        main_program(&all, FOREIGN, app, &mut out);
        main_program(&all, 0x40_0000, r"C:\App\b.exe", &mut out);
        assert_eq!(kinds(&out), [REPLACED, REPLACED]);
        assert_eq!(out[1].location.as_deref(), Some(app));
    }

    /// Code with a moved address at 0x1010, imports at 0x1100 and a name
    /// at 0x1020.
    fn sample() -> Vec<u8> {
        let mut code = vec![0x90u8; 0x300];
        code[0x10..0x18].copy_from_slice(&(PREFERRED + 0x1200).to_le_bytes());
        let mut names = vec![0u8; 0x80];
        for (at, v) in [
            (20, 1u32),
            (24, 1),
            (28, 0x2030),
            (32, 0x2034),
            (36, 0x2038),
        ] {
            names[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        names[0x30..0x34].copy_from_slice(&0x1020u32.to_le_bytes());
        names[0x34..0x38].copy_from_slice(&0x2040u32.to_le_bytes());
        names[0x40..0x48].copy_from_slice(b"Harmless");
        let table = reloc_table(&[(0x1000, vec![(10, 0x10)])]);
        with_dirs(
            pe_file(
                64,
                PREFERRED,
                &[
                    SampleSection::code(&code),
                    SampleSection::rdata(&names),
                    SampleSection::reloc(&table),
                ],
            ),
            &[
                (0, 0x2000, 0x80),
                (5, 0x3000, table.len() as u32),
                (12, 0x1100, 0x10),
            ],
        )
    }

    fn loaded(file: &[u8]) -> Vec<u8> {
        let mut m = map_image(file);
        m[0x1010..0x1018].copy_from_slice(&(BASE + 0x1200).to_le_bytes());
        m[0x1100..0x1110].fill(0x77);
        m
    }

    fn compared(path: &str, memory: Fake) -> (Compared, Vec<Finding>) {
        let regions = [
            region(FOREIGN, 0x1000, FOREIGN, 0x2_0000, None),
            region(BASE, 0x4000, BASE, IMAGE, Some(path)),
        ];
        let all = blocks(&regions);
        let mut out = Vec::new();
        let got = program(
            &all,
            &all[1],
            path,
            &memory,
            &mut Files::default(),
            &mut out,
        );
        (got, out)
    }

    #[test]
    fn code_is_compared_with_its_file() {
        let d = dir("memcheck");
        let path = d.0.join("a.exe");
        let file = sample();
        std::fs::write(&path, &file).unwrap();
        let path = path.to_str().unwrap();
        let fake = |m: &[u8]| Fake {
            parts: vec![(BASE, m.to_vec())],
            ..Fake::default()
        };
        let clean = loaded(&file);
        let (got, out) = compared(path, fake(&clean));
        assert!(matches!(got, Compared::Same));
        assert_eq!(out, []);

        let mut changed = clean.clone();
        let from = BASE + 0x1024;
        changed[0x1024] = 0xE9;
        let step = FOREIGN.wrapping_sub(from + 5) as u32;
        changed[0x1025..0x1029].copy_from_slice(&step.to_le_bytes());
        changed[0x1200] = 0xCC;
        let (_, out) = compared(path, fake(&changed));
        assert_eq!(kinds(&out), [CHANGED, CHANGED]);
        assert_eq!((out[0].address, out[0].size), (from, Some(5)));
        assert!(
            out[0]
                .location
                .as_ref()
                .unwrap()
                .ends_with("a.exe+0x1024 (Harmless+0x4)")
        );
        assert_eq!(out[1].detail.as_deref(), Some("1 byte: CC"));

        // A shared page is the page of the file.
        let mut shared = fake(&changed);
        shared.shared.push(BASE + 0x1000);
        assert_eq!(compared(path, shared).1, []);
        let mut old = fake(&changed);
        old.old = true;
        assert_eq!(compared(path, old).1.len(), 2);

        let mut other = clean.clone();
        other[0x88] ^= 1;
        assert_eq!(kinds(&compared(path, fake(&other)).1), [OTHER_FILE]);
        let mut erased = changed.clone();
        erased[..0x400].fill(0);
        let (_, out) = compared(path, fake(&erased));
        assert_eq!(kinds(&out), [HEADER, CHANGED, CHANGED]);

        assert!(matches!(
            compared(path, Fake::default()).0,
            Compared::Unread(_)
        ));
        let gone = format!("{path}.gone");
        assert!(matches!(
            compared(&gone, fake(&clean)).0,
            Compared::Unread(_)
        ));
    }

    #[test]
    fn a_moved_address_on_an_edge_is_moved() {
        let program = Program::new(sample()).unwrap();
        let by = BASE.wrapping_sub(PREFERRED);
        let whole = program.expected(0x1000, 0x40, by);
        assert_eq!(whole[0x10..0x18], (BASE + 0x1200).to_le_bytes());
        assert_eq!(program.expected(0x1000, 0x14, by), whole[..0x14]);
        assert_eq!(program.expected(0x1014, 0x2C, by), whole[0x14..]);
        assert_eq!(program.expected(0x1310, 4, by), [0; 4]);
        assert_eq!(joined(vec![(5, 9), (1, 6), (20, 21)]), [(1, 9), (20, 21)]);
    }

    #[test]
    fn dotnet_addresses_are_not_compared() {
        let file = with_dirs(sample(), &[(14, 0x2000, 72)]);
        let seen = map_image(&file);
        let program = Program::new(file).unwrap();
        let mut out = Vec::new();
        let by = BASE.wrapping_sub(PREFERRED);
        program.compare(0x1000, &seen[0x1000..0x1100], by, &mut out);
        assert_eq!(out, []);
    }

    #[test]
    fn jumps_are_followed() {
        let at = BASE;
        let mut slot = vec![0u8; 0x40];
        slot[0x26..0x2E].copy_from_slice(&FOREIGN.to_le_bytes());
        let memory = Fake {
            parts: vec![(at, slot)],
            ..Fake::default()
        };
        let mut long = vec![0x48, 0xB8];
        long.extend(FOREIGN.to_le_bytes());
        long.extend([0xFF, 0xE0]);
        assert_eq!(jump(&long, at, true, &memory), Some(FOREIGN));
        assert_eq!(jump(&long, at, false, &memory), None);
        let slot = [0xFF, 0x25, 0x20, 0, 0, 0];
        assert_eq!(jump(&slot, at, true, &memory), Some(FOREIGN));
        assert_eq!(
            jump(&[0x68, 0, 0, 2, 0, 0xC3], at, false, &memory),
            Some(FOREIGN)
        );
        assert_eq!(jump(&[0x90; 16], at, true, &memory), None);
        assert_eq!(jump(&[0xE9, 1], at, true, &memory), None);
    }

    #[test]
    fn imports_without_a_table_of_their_own_are_found() {
        let mut data = vec![0u8; 0x80];
        data[16..20].copy_from_slice(&0x1040u32.to_le_bytes());
        data[0x40..0x50].fill(1);
        let file = pe_file(64, PREFERRED, &[SampleSection::code(&data)]);
        let file = with_dirs(file, &[(1, 0x1000, 40)]);
        let program = Program::new(file).unwrap();
        assert_eq!(program.filled, [(0x1040, 0x1050)]);
    }

    #[test]
    fn a_reading_without_a_scope_only_explains() {
        let r = check("").unwrap();
        assert_eq!(r["tables"][TABLE].as_array().map(Vec::len), Some(0));
        assert!(check("notepad").is_err());
    }
}
