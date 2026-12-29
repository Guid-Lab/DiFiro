//! UI-43. The .NET modules of one process, found by their headers in its
//! memory, with those that have no file. Read only: no debugger, no code in
//! the process and no trace session.
use super::memcheck::{Block, IMAGE, Memory, blocks};
use super::page::{Tab, tab};
use super::process::{cause, opened, same, target};
use super::reading::Reading;
use super::win::Space;
use super::win::details as api;
use crate::Result;
use crate::grid::spec::{self, Spec};
use crate::grid::{Column, Missing};
use crate::mem::{clr, pe};
use serde_json::{Value, json};

const T: &str = "assemblies";
const HEADERS: usize = 4096;
/// A view of a file starts at a multiple of this, so a module packed into a
/// larger file begins somewhere in the first part of the view.
const VIEW: usize = 0x1_0000;
const ALIGNED: usize = 16;
const MAPPED: u32 = 0x4_0000;
const CLI: usize = 14;

const RUNTIMES: [&str; 5] = [
    "clr.dll",
    "coreclr.dll",
    "mscorwks.dll",
    "mscorsvr.dll",
    "mono-2.0-sgen.dll",
];

pub const ASSEMBLIES: &[Tab] = &[tab(Spec {
    id: T,
    title: ".NET Modules",
    rows: "/tables/assemblies",
    key: &["/address"],
    fields: &[
        spec::text("Name", 210, "/name"),
        spec::text("Assembly", 210, "/assembly").or(Missing::NotApplicable),
        spec::field(Column::new("Version", 110), "/version", spec::Kind::Version)
            .or(Missing::NotApplicable),
        spec::text("Culture", 70, "/culture").or(Missing::NotApplicable),
        spec::text("Runtime", 100, "/runtime"),
        spec::text("Code", 100, "/code"),
        spec::text("Loaded From", 160, "/from"),
        spec::field(
            Column::new("Address", 150).right(),
            "/address",
            spec::Kind::Hex,
        ),
        spec::size("Size", 90, "/size"),
        spec::text("Module ID", 270, "/id"),
        spec::text("Path", 460, "/path").or(Missing::NotApplicable),
    ],
    sort: None,
})];

#[derive(Debug, PartialEq)]
struct Found {
    address: u64,
    size: u64,
    module: std::result::Result<clr::Module, &'static str>,
}

/// The place of an address relative to the image start in a file that is
/// in memory as it is on disk.
fn flat(image: &pe::Image, at: u32) -> Option<u32> {
    if at < image.size_of_headers {
        return Some(at);
    }
    let s = image
        .sections
        .iter()
        .find(|s| at >= s.va && at - s.va < s.raw_size)?;
    s.raw_ptr.checked_add(at - s.va)
}

/// The .NET module whose headers start at `base`, if there is one.
fn module(memory: &dyn Memory, b: &Block, base: u64, head: &[u8]) -> Option<Found> {
    let image = pe::parse_loaded(head).ok()?;
    let (header, _) = *image
        .dirs
        .get(CLI)
        .filter(|(at, size)| *at != 0 && *size != 0)?;
    let read = |at: u32, size: usize| {
        let at = base.checked_add(at.into())?;
        let end = at.checked_add(size as u64)?;
        if end > b.end {
            return None;
        }
        let mut out = vec![0; size];
        memory.read(at, &mut out).ok()?;
        Some(out)
    };
    let as_file = || clr::module(header, &|at, size| read(flat(&image, at)?, size));
    let as_image = || clr::module(header, &read);
    let (module, size) = if b.kind == IMAGE {
        (as_image(), image.size_of_image.into())
    } else {
        let ends = |s: &pe::Section| u64::from(s.raw_ptr) + u64::from(s.raw_size);
        let size = image.sections.iter().map(ends).max().unwrap_or(0);
        match as_file() {
            Ok(m) => (Ok(m), size),
            // The runtime lays some modules out by itself.
            Err(why) => match as_image() {
                Ok(m) => (Ok(m), image.size_of_image.into()),
                Err(_) => (Err(why), size),
            },
        }
    };
    Some(Found {
        address: base,
        size,
        module,
    })
}

fn modules(memory: &dyn Memory, b: &Block) -> Vec<Found> {
    let start = |size: usize| {
        let mut out = vec![0; size.min((b.end - b.base) as usize)];
        memory.read(b.base, &mut out).ok()?;
        Some(out)
    };
    if b.kind != MAPPED {
        let found = start(HEADERS).and_then(|head| module(memory, b, b.base, &head));
        return found.into_iter().collect();
    }
    let Some(head) = start(VIEW).or_else(|| start(HEADERS)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(bytes) = head.get(at..).filter(|b| !b.is_empty()) {
        let mut next = at + ALIGNED;
        if bytes.starts_with(b"MZ") {
            let base = b.base + at as u64;
            let mut own = vec![0; HEADERS.min((b.end - base) as usize)];
            if memory.read(base, &mut own).is_ok()
                && let Some(found) = module(memory, b, base, &own)
            {
                next = next.max(at + found.size as usize).next_multiple_of(ALIGNED);
                out.push(found);
            }
        }
        at = next;
    }
    out
}

fn from(b: &Block) -> &'static str {
    match (b.kind, b.file) {
        (IMAGE, _) => "Program file",
        (_, Some(_)) => "File read as data",
        (_, None) => "Memory without a file",
    }
}

fn row(b: &Block, address: u64, size: u64, m: &clr::Module) -> Value {
    let a = m.assembly.as_ref();
    let culture = |a: &clr::Assembly| match a.culture.as_str() {
        "" => "neutral".to_owned(),
        c => c.to_owned(),
    };
    json!({
        "name": m.name,
        "assembly": a.map(|a| &a.name),
        "version": a.map(|a| a.version.map(|n| n.to_string()).join(".")),
        "culture": a.map(culture),
        "runtime": m.runtime,
        "code": m.code,
        "from": from(b),
        "address": format!("0x{address:016X}"),
        "size": size,
        "id": m.id,
        "path": b.file,
    })
}

/// Fills the table from the memory of one process.
fn fill(r: &mut Reading, memory: &dyn Memory, all: &[Block]) {
    let mut rows = Vec::new();
    for b in all {
        for found in modules(memory, b) {
            match found.module {
                Ok(m) => rows.push(row(b, found.address, found.size, &m)),
                Err(why) => {
                    let place = b.file.unwrap_or("memory without a file");
                    r.unread(T, format!("Module at 0x{:X}, {place}", found.address), why);
                }
            }
        }
    }
    let runtimes: Vec<&str> = all
        .iter()
        .filter(|b| b.kind == IMAGE)
        .filter_map(|b| b.file)
        .filter(|path| {
            let name = path.rsplit('\\').next().unwrap_or(path);
            RUNTIMES.iter().any(|r| r.eq_ignore_ascii_case(name))
        })
        .collect();
    if runtimes.is_empty() {
        r.note(T, "No .NET runtime library was found in this process. A program packed into one file can hold its own.");
    } else {
        r.note(T, format!(".NET runtime: {}.", runtimes.join(", ")));
        r.note(T, "Assemblies that a program builds while it runs have no program header and are not listed.");
    }
    if rows.iter().any(|v| v["from"] == "Memory without a file") {
        r.note(T, "PowerShell and other programs also load their own modules from memory, so a module without a file is not proof of an attack.");
    }
    r.table(T, rows);
}

pub fn assemblies(scope: &str) -> Result<Value> {
    let (pid, start) = target(scope)?;
    let mut r = Reading::new(T);
    let (created, regions) = opened(pid, api::regions(pid))?;
    same(pid, start, created)?;
    match Space::open(pid) {
        Ok(space) => {
            same(pid, Some(created), space.created)?;
            fill(&mut r, &space, &blocks(&regions));
        }
        Err(e) => {
            r.unread(T, "Memory", cause(e));
            r.table(T, Vec::new());
        }
    }
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::clr::sample::{HEADER, ID, Made};
    use api::{Read, Region};

    struct Fake(Vec<(u64, Vec<u8>)>);

    impl Memory for Fake {
        fn read(&self, at: u64, out: &mut [u8]) -> Read<()> {
            let end = at + out.len() as u64;
            let holds = |p: &&(u64, Vec<u8>)| p.0 <= at && end <= p.0 + p.1.len() as u64;
            let (base, bytes) = self.0.iter().find(holds).ok_or(299u32)?;
            let from = (at - base) as usize;
            out.copy_from_slice(&bytes[from..from + out.len()]);
            Ok(())
        }
        fn own(&self, _: u64, _: usize) -> Read<Vec<bool>> {
            Err(50)
        }
    }

    /// One section at 0x2000 that a file holds at 0x200.
    fn file(made: &Made, laid_out: bool) -> Vec<u8> {
        let mut b = vec![0u8; 0x200];
        let mut put = |at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
        put(0, b"MZ");
        put(60, &[0x80]);
        put(0x80, b"PE\0\0\x4C\x01\x01\0");
        put(0x94, &[0xE0, 0]);
        put(0x98, &[0x0B, 1]);
        for (at, value) in [
            (32, 0x2000),
            (36, 0x200),
            (56, 0x4000),
            (60, 0x200),
            (92, 16),
            (96 + 8 * CLI, HEADER),
            (100 + 8 * CLI, 72),
            (0xE0 + 8, 0x1000),
            (0xE0 + 12, 0x2000),
            (0xE0 + 16, 0x1000),
            (0xE0 + 20, 0x200),
        ] {
            put(0x98 + at, &u32::to_le_bytes(value));
        }
        b.resize(if laid_out { 0x2000 } else { 0x200 }, 0);
        b.extend(made.bytes());
        b.resize(if laid_out { 0x4000 } else { 0x1200 }, 0);
        b
    }

    /// The header as .NET rewrites it in a 64-bit process.
    fn converted(mut b: Vec<u8>) -> Vec<u8> {
        let base = b[0x98 + 28..0x98 + 32].to_vec();
        b.copy_within(0x98 + 96..0x98 + 0xE0 + 40, 0x98 + 112);
        b[0x98 + 24..0x98 + 32].fill(0);
        b[0x98 + 24..0x98 + 28].copy_from_slice(&base);
        b[0x98 + 108..0x98 + 112].copy_from_slice(&[16, 0, 0, 0]);
        b[0x94] = 0xF0;
        b[0x99] = 2;
        b
    }

    fn region(base: u64, size: usize, kind: u32, file: Option<&str>) -> Region {
        Region {
            base,
            size: size as u64,
            allocation: base,
            state: 0x1000,
            protect: 4,
            kind,
            file: file.map(str::to_owned),
        }
    }

    fn read(parts: Vec<(u64, Vec<u8>, u32, Option<&str>)>) -> Value {
        let regions: Vec<Region> = parts
            .iter()
            .map(|(base, bytes, kind, file)| region(*base, bytes.len(), *kind, *file))
            .collect();
        let memory = Fake(parts.into_iter().map(|p| (p.0, p.1)).collect());
        let mut r = Reading::new(T);
        fill(&mut r, &memory, &blocks(&regions));
        r.finish().unwrap()
    }

    const CLR: &str = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\clr.dll";

    #[test]
    fn modules_from_files_and_from_memory() {
        let made = Made::default();
        let got = read(vec![
            (
                0x10_0000,
                file(&made, true),
                IMAGE,
                Some(r"C:\App\Sample.dll"),
            ),
            (0x20_0000, file(&made, false), MAPPED, None),
            (0x30_0000, file(&made, true), 0x2_0000, None),
            (0x40_0000, vec![0; 0x1000], IMAGE, Some(CLR)),
            (0x50_0000, vec![7; 0x1000], 0x2_0000, None),
        ]);
        assert_eq!(got["state"], "ok");
        let rows = got["tables"][T].as_array().unwrap();
        let from: Vec<_> = rows.iter().map(|v| v["from"].as_str().unwrap()).collect();
        assert_eq!(
            from,
            [
                "Program file",
                "Memory without a file",
                "Memory without a file"
            ]
        );
        for v in rows {
            assert_eq!(v["id"], ID);
            assert_eq!(v["version"], "1.2.3.4");
            assert_eq!(v["culture"], "pl");
        }
        assert_eq!(rows[0]["path"], r"C:\App\Sample.dll");
        assert_eq!(rows[1]["address"], "0x0000000000200000");
        assert_eq!(
            (&rows[1]["size"], &rows[2]["size"]),
            (&json!(0x1200), &json!(0x4000))
        );
        let notes = got["notes"].to_string();
        assert!(notes.contains("clr.dll") && notes.contains("not proof"));
    }

    #[test]
    fn a_header_that_the_runtime_rewrote_is_read() {
        let bytes = converted(file(&Made::default(), true));
        assert!(pe::parse(&bytes).is_err());
        let got = read(vec![(0x10_0000, bytes, IMAGE, Some(r"C:\App\Sample.dll"))]);
        assert_eq!(got["state"], "ok");
        assert_eq!(got["tables"][T][0]["id"], ID);
        assert_eq!(got["tables"][T][0]["code"], "IL");
    }

    #[test]
    fn modules_packed_into_one_file() {
        let mut bytes = vec![0x4D; 0x130];
        bytes.extend(file(&Made::default(), false));
        bytes.resize(0x3000, 0);
        bytes.extend(file(
            &Made {
                name: "Other.dll",
                ..Made::default()
            },
            false,
        ));
        let got = read(vec![(0x10_0000, bytes, MAPPED, Some(r"C:\App\one.exe"))]);
        let rows = got["tables"][T].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["address"], "0x0000000000100130");
        assert_eq!(rows[1]["name"], "Other.dll");
        assert_eq!(rows[1]["from"], "File read as data");
        assert!(got["notes"].to_string().contains("No .NET runtime"));
    }

    #[test]
    fn a_damaged_module_is_named_as_unread() {
        let mut bytes = file(&Made::default(), true);
        bytes[0x2000 + 72] = 0;
        let got = read(vec![(0x10_0000, bytes, IMAGE, Some(r"C:\App\Sample.dll"))]);
        assert_eq!(got["state"], "partial");
        let text = got["unread"].to_string();
        assert!(text.contains("Sample.dll") && text.contains("metadata is damaged"));
    }
}
