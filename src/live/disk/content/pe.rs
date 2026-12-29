//! Facts of a Windows program: headers, imports, exports, version, debug path.
use super::facts::{Facts, bytes, unix};
use super::read::{find, text, u16, u32, u64, wide};
use super::source::Source;
use crate::mem::pe::{self, Fault, Image};

const IMAGE: &str = "Program";
const VERSION: &str = "Version";
const IMPORTS: &str = "Imports";
const EXPORTS: &str = "Exports";
const SECTIONS: &str = "Sections";

const HEAD: usize = 64 << 10;
const MAX_DLLS: usize = 1_000;
const MAX_NAMES: usize = 2_000;

struct File<'a> {
    source: &'a mut Source,
    image: Image,
}

impl File<'_> {
    fn offset(&self, rva: u32) -> Option<u64> {
        if rva < self.image.size_of_headers {
            return Some(rva.into());
        }
        let s = self.image.sections.iter().find(|s| {
            rva.checked_sub(s.va)
                .is_some_and(|d| d < s.raw_size.max(s.vsize) && d < s.raw_size)
        })?;
        Some(u64::from(s.raw_ptr) + u64::from(rva - s.va))
    }

    fn at(&mut self, rva: u32, len: usize) -> Option<Vec<u8>> {
        let at = self.offset(rva)?;
        self.source.at(at, len).ok().filter(|b| !b.is_empty())
    }

    fn name(&mut self, rva: u32) -> Option<String> {
        self.at(rva, 512)
            .map(|b| text(&b))
            .filter(|s| !s.is_empty())
    }

    fn dir(&self, n: usize) -> Option<(u32, u32)> {
        self.image
            .dirs
            .get(n)
            .copied()
            .filter(|d| d.0 != 0 && d.1 != 0)
    }
}

fn machine(code: u16) -> String {
    match code {
        0x14c => "x86, 32-bit".into(),
        0x8664 => "x64, 64-bit".into(),
        0xaa64 => "ARM64".into(),
        0x1c0 | 0x1c4 => "ARM".into(),
        0x200 => "Itanium".into(),
        c => format!("0x{c:04X}"),
    }
}

fn subsystem(code: u16) -> String {
    match code {
        1 => "Native, driver".into(),
        2 => "Windows, graphical".into(),
        3 => "Windows, console".into(),
        9 => "Windows CE".into(),
        10..=13 => "EFI".into(),
        16 => "Boot application".into(),
        c => c.to_string(),
    }
}

pub fn read(source: &mut Source, f: &mut Facts) {
    let head = match source.at(0, HEAD) {
        Ok(b) => b,
        Err(e) => return f.fail(IMAGE, e),
    };
    let image = match pe::parse(&head) {
        Ok(i) => i,
        Err(Fault::NotPe) => {
            f.add(IMAGE, "Format", "DOS program, without a Windows part");
            return;
        }
        Err(Fault::Unsupported) => return f.fail(IMAGE, "this machine type is not supported"),
        Err(Fault::Damaged) => return f.fail(IMAGE, "the headers are damaged"),
    };
    let coff = image.opt_offset - 20;
    let opt = image.opt_offset;
    f.add(IMAGE, "Format", image.format);
    f.add(IMAGE, "Machine", machine(image.machine));
    let marks = u16(&head, coff + 18).unwrap_or(0);
    f.add(
        IMAGE,
        "Kind",
        if marks & 0x2000 != 0 {
            "Library (DLL)"
        } else {
            "Program"
        },
    );
    f.some(IMAGE, "Subsystem", u16(&head, opt + 68).map(subsystem));
    let stamp = u32(&head, coff + 4).unwrap_or(0);
    let mut file = File { source, image };
    let entries = debug(&mut file, f);
    if entries.contains(&16) {
        f.add(
            IMAGE,
            "Link time",
            format!("0x{stamp:08X}, a content hash, not a time"),
        );
    } else if stamp != 0 {
        f.some(IMAGE, "Link time", unix(stamp.into()));
    }
    f.some(
        IMAGE,
        "Entry point",
        u32(&head, opt + 16).map(|v| format!("0x{v:08X}")),
    );
    let guards = u16(&head, opt + 70).unwrap_or(0);
    for (bit, name) in [
        (0x40, "ASLR"),
        (0x20, "ASLR, 64-bit"),
        (0x100, "DEP"),
        (0x4000, "Control Flow Guard"),
    ] {
        if bit != 0x20 || file.image.format == "PE32+" {
            f.add(IMAGE, name, if guards & bit != 0 { "Yes" } else { "No" });
        }
    }
    if let Some((rva, _)) = file.dir(14) {
        let version = file.at(rva, 16).and_then(|b| u32(&b, 8));
        let version = version.and_then(|at| file.at(at, 280));
        let version = version
            .filter(|b| b.starts_with(b"BSJB"))
            .map(|b| text(&b[16..]));
        f.add(IMAGE, ".NET", version.unwrap_or_else(|| "Yes".into()));
    }
    trailer(&mut file, f);
    if let Some((rva, size)) = file.dir(2)
        && let Some(data) = resource(&mut file, rva, size)
    {
        versions(&data, f);
    }
    sections(&file.image, f);
    exports(&mut file, f);
    imports(&mut file, f);
}

/// Bytes after the last section, without the certificates.
fn trailer(file: &mut File, f: &mut Facts) {
    let sections = file.image.sections.iter();
    let end = sections
        .filter(|s| s.raw_size > 0)
        .map(|s| u64::from(s.raw_ptr) + u64::from(s.raw_size))
        .max()
        .unwrap_or(file.image.size_of_headers.into());
    // The certificate directory holds a file offset.
    let certificates = file
        .dir(4)
        .map(|(at, size)| (u64::from(at), u64::from(size)));
    if let Some((at, size)) = certificates {
        let inside = at.checked_add(size).is_some_and(|e| e <= file.source.size);
        let more = if inside { "" } else { ", outside the file" };
        f.add(IMAGE, "Certificate table", format!("{}{more}", bytes(size)));
    }
    let size = file.source.size;
    if size < end {
        f.add(
            IMAGE,
            "Cut",
            format!("{} are missing at the end", bytes(end - size)),
        );
    }
    let after = size.saturating_sub(end);
    let signed = certificates.filter(|c| c.0 >= end).map_or(0, |c| c.1);
    let extra = after.saturating_sub(signed);
    // Up to 8 bytes only align the certificates.
    if extra >= 8 {
        f.add(
            IMAGE,
            "Data after the program",
            format!("{} at 0x{end:X}", bytes(extra)),
        );
    }
}

/// Types of the debug entries. The path of the symbols is a fact.
fn debug(file: &mut File, f: &mut Facts) -> Vec<u32> {
    let mut types = Vec::new();
    let Some((rva, size)) = file.dir(6) else {
        return types;
    };
    let table = file
        .at(rva, (size as usize).min(28 * 64))
        .unwrap_or_default();
    for e in table.as_chunks::<28>().0.iter() {
        let kind = u32(e, 12).unwrap_or(0);
        types.push(kind);
        let (len, at) = (u32(e, 16).unwrap_or(0), u32(e, 24).unwrap_or(0));
        if kind != 2 {
            continue;
        }
        let data = file
            .source
            .at(at.into(), (len as usize).min(4096))
            .unwrap_or_default();
        if data.starts_with(b"RSDS") && data.len() > 24 {
            f.add(IMAGE, "Symbols (PDB)", text(&data[24..]));
        } else if data.starts_with(b"NB10") && data.len() > 16 {
            f.add(IMAGE, "Symbols (PDB)", text(&data[16..]));
        }
    }
    types
}

fn flags(c: u32) -> String {
    [(0x4000_0000, 'R'), (0x8000_0000, 'W'), (0x2000_0000, 'X')]
        .iter()
        .filter(|(bit, _)| c & bit != 0)
        .map(|(_, l)| *l)
        .collect()
}

fn sections(image: &Image, f: &mut Facts) {
    for s in &image.sections {
        f.add(
            SECTIONS,
            if s.name.is_empty() {
                "(no name)"
            } else {
                &s.name
            },
            format!(
                "{}, address 0x{:08X}, {} in memory, {} in the file at 0x{:X}",
                flags(s.characteristics),
                s.va,
                bytes(s.vsize.into()),
                bytes(s.raw_size.into()),
                s.raw_ptr
            ),
        );
    }
}

fn exports(file: &mut File, f: &mut Facts) {
    let Some((rva, _)) = file.dir(0) else { return };
    let Some(table) = file.at(rva, 40).filter(|b| b.len() == 40) else {
        return f.fail(EXPORTS, "the table is outside the file");
    };
    let get = |at| u32(&table, at).unwrap_or(0);
    let (functions, named, names) = (get(20), get(24), get(32));
    let name = file.name(get(12));
    f.some(EXPORTS, "Own name", name);
    f.add(
        EXPORTS,
        "Functions",
        format!("{functions}, {named} with a name"),
    );
    let count = (named as usize).min(MAX_NAMES);
    let list = file.at(names, count * 4).unwrap_or_default();
    let mut found = Vec::new();
    for at in list.as_chunks::<4>().0.iter() {
        found.extend(u32(at, 0).and_then(|rva| file.name(rva)));
    }
    if found.is_empty() {
        return;
    }
    if named as usize > found.len() {
        found.push(format!("and {} more", named as usize - found.len()));
    }
    f.add(EXPORTS, "Names", found.join(", "));
}

fn imports(file: &mut File, f: &mut Facts) {
    for (dir, size, name_at, table_at, group) in
        [(1, 20, 12, 0, IMPORTS), (13, 32, 4, 16, "Delayed imports")]
    {
        let Some((rva, _)) = file.dir(dir) else {
            continue;
        };
        for n in 0..MAX_DLLS {
            let at = rva.wrapping_add((n * size) as u32);
            let Some(entry) = file.at(at, size).filter(|b| b.len() == size) else {
                f.fail(group, "the list is cut");
                break;
            };
            let name = u32(&entry, name_at).unwrap_or(0);
            if name == 0 {
                break;
            }
            let Some(dll) = file.name(name) else {
                f.fail(group, "a name is outside the file");
                break;
            };
            let first = u32(&entry, table_at).unwrap_or(0);
            let table = if first == 0 {
                u32(&entry, 16).unwrap_or(0)
            } else {
                first
            };
            let functions = functions(file, table);
            f.add(group, &dll, functions);
        }
    }
}

fn functions(file: &mut File, table: u32) -> String {
    let size = if file.image.format == "PE32+" { 8 } else { 4 };
    let list = file.at(table, MAX_NAMES * size).unwrap_or_default();
    let mut names = Vec::new();
    for entry in list.chunks_exact(size) {
        let v = if size == 8 {
            u64(entry, 0)
        } else {
            u32(entry, 0).map(u64::from)
        };
        let v = v.unwrap_or(0);
        if v == 0 {
            break;
        }
        if v >> (size * 8 - 1) == 1 {
            names.push(format!("#{}", v & 0xffff));
        } else {
            match file.name((v as u32).wrapping_add(2)) {
                Some(name) => names.push(name),
                None => break,
            }
        }
    }
    if names.is_empty() {
        return "no functions".into();
    }
    format!("{}: {}", names.len(), names.join(", "))
}

/// The first version resource.
fn resource(file: &mut File, root: u32, size: u32) -> Option<Vec<u8>> {
    let mut at = 0;
    for level in 0..3 {
        let head = file.at(root.checked_add(at)?, 16)?;
        let count = usize::from(u16(&head, 12)?) + usize::from(u16(&head, 14)?);
        let list = file.at(root.checked_add(at + 16)?, count.min(4096) * 8)?;
        let mut entries = list.as_chunks::<8>().0.iter();
        let entry = entries.find(|e| level != 0 || u32(*e, 0) == Some(16))?;
        let next = u32(entry, 4)?;
        at = next & 0x7fff_ffff;
        if at >= size || (next >> 31 == 1) != (level < 2) {
            return None;
        }
    }
    let leaf = file.at(root.checked_add(at)?, 16)?;
    file.at(u32(&leaf, 0)?, (u32(&leaf, 4)? as usize).min(1 << 16))
}

fn versions(data: &[u8], f: &mut Facts) {
    if let Some(at) = find(data, &[0xbd, 0x04, 0xef, 0xfe])
        && let (Some(high), Some(low)) = (u32(data, at + 8), u32(data, at + 12))
    {
        let version = format!(
            "{}.{}.{}.{}",
            high >> 16,
            high & 0xffff,
            low >> 16,
            low & 0xffff
        );
        f.add(VERSION, "Fixed file version", version);
    }
    node(data, 0, f);
}

/// One block: length, length of the value, type, name, value, inner blocks.
fn node(data: &[u8], depth: usize, f: &mut Facts) -> Option<()> {
    let value_len = usize::from(u16(data, 2)?);
    let is_text = u16(data, 4)? == 1;
    let name = wide(&data[6..]);
    let mut at = (6 + (name.encode_utf16().count() + 1) * 2).next_multiple_of(4);
    let size = if is_text { value_len * 2 } else { value_len };
    if depth == 3 {
        let end = data.len().min(at.checked_add(size)?);
        f.add(VERSION, &name, wide(data.get(at..end)?));
        return Some(());
    }
    at = at.checked_add(size)?.next_multiple_of(4);
    while let Some(len) = u16(data, at).map(usize::from).filter(|&l| l > 6) {
        let end = data.len().min(at + len);
        let inner = &data[at..end];
        if depth > 0 || wide(&inner[6.min(inner.len())..]) == "StringFileInfo" {
            node(inner, depth + 1, f);
        }
        at = (at + len).next_multiple_of(4);
    }
    Some(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn put(b: &mut [u8], at: usize, data: &[u8]) {
        b[at..at + data.len()].copy_from_slice(data);
    }
    fn block(name: &str, value: &[u8], text: bool, inner: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0; 6];
        b.extend(name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        b.resize(b.len().next_multiple_of(4), 0);
        b.extend(value);
        for i in inner {
            b.resize(b.len().next_multiple_of(4), 0);
            b.extend(i);
        }
        let len = b.len() as u16;
        put(&mut b, 0, &len.to_le_bytes());
        let size = value.len() / if text { 2 } else { 1 };
        put(&mut b, 2, &(size as u16).to_le_bytes());
        put(&mut b, 4, &u16::from(text).to_le_bytes());
        b
    }

    /// PE32+ with one section: imports, exports, version, PDB path, overlay.
    pub fn sample() -> Vec<u8> {
        let mut b = vec![0; 0x1200];
        let d = |v: u32| v.to_le_bytes();
        put(&mut b, 0, b"MZ");
        put(&mut b, 60, &d(0x80));
        put(&mut b, 0x80, b"PE\0\0\x64\x86\x01\0");
        put(&mut b, 0x88, &d(1_600_000_000));
        put(&mut b, 0x94, &[0xf0, 0, 0x22, 0x20]);
        let opt = 0x98;
        put(&mut b, opt, &[0x0b, 2]);
        put(&mut b, opt + 16, &d(0x1010));
        put(&mut b, opt + 24, &0x1_4000_0000u64.to_le_bytes());
        put(&mut b, opt + 32, &d(0x1000));
        put(&mut b, opt + 36, &d(0x200));
        put(&mut b, opt + 56, &d(0x2000));
        put(&mut b, opt + 60, &d(0x200));
        put(&mut b, opt + 68, &[3, 0, 0x40, 0x01]);
        put(&mut b, opt + 108, &d(16));
        for (n, rva, size) in [
            (0, 0x1400, 40),
            (1, 0x1100, 40),
            (2, 0x1800, 0x400),
            (6, 0x1300, 28),
        ] {
            put(&mut b, opt + 112 + n * 8, &d(rva));
            put(&mut b, opt + 116 + n * 8, &d(size));
        }
        let s = opt + 0xf0;
        put(&mut b, s, b".text");
        for (at, v) in [
            (8, 0x1000),
            (12, 0x1000),
            (16, 0x1000),
            (20, 0x200),
            (36, 0x6000_0020),
        ] {
            put(&mut b, s + at, &d(v));
        }
        let raw = |rva: usize| rva - 0x1000 + 0x200;
        put(&mut b, raw(0x1100), &d(0x1180));
        put(&mut b, raw(0x110c), &d(0x11c0));
        put(&mut b, raw(0x1180), &0x11d0u64.to_le_bytes());
        put(&mut b, raw(0x1188), &(1u64 << 63 | 7).to_le_bytes());
        put(&mut b, raw(0x11c0), b"KERNEL32.dll\0");
        put(&mut b, raw(0x11d2), b"CreateFileW\0");
        put(&mut b, raw(0x130c), &d(2));
        put(&mut b, raw(0x1310), &d(64));
        put(&mut b, raw(0x1318), &d(raw(0x1340) as u32));
        put(&mut b, raw(0x1340), b"RSDS");
        put(&mut b, raw(0x1358), b"C:\\build\\lab.pdb\0");
        for (at, v) in [(12, 0x1440), (20, 1), (24, 1), (32, 0x1450)] {
            put(&mut b, raw(0x1400) + at, &d(v));
        }
        put(&mut b, raw(0x1440), b"lab.dll\0");
        put(&mut b, raw(0x1450), &d(0x1460));
        put(&mut b, raw(0x1460), b"Run\0");
        for (at, id, next) in [
            (0, 16, 1u32 << 31 | 24),
            (24, 1, 1 << 31 | 48),
            (48, 1033, 72),
        ] {
            put(&mut b, raw(0x1800) + at + 14, &[1, 0]);
            put(&mut b, raw(0x1800) + at + 16, &d(id));
            put(&mut b, raw(0x1800) + at + 20, &d(next));
        }
        let mut fixed = vec![0; 52];
        put(&mut fixed, 0, &[0xbd, 0x04, 0xef, 0xfe]);
        put(&mut fixed, 8, &d(1 << 16 | 2));
        put(&mut fixed, 12, &d(3 << 16 | 4));
        let wide: Vec<u8> = "Lab Ltd\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let company = block("CompanyName", &wide, true, &[]);
        let table = block("040904b0", &[], true, &[company]);
        let strings = block("StringFileInfo", &[], true, &[table]);
        let version = block("VS_VERSION_INFO", &fixed, false, &[strings]);
        put(&mut b, raw(0x1800) + 72, &d(0x1900));
        put(&mut b, raw(0x1800) + 76, &d(version.len() as u32));
        put(&mut b, raw(0x1900), &version);
        b.extend([0xaa; 100]);
        b
    }

    #[test]
    fn a_program_gives_its_headers_imports_and_version() {
        let mut f = Facts::default();
        read(&mut Source::bytes(sample()), &mut f);
        assert!(f.failed.is_empty(), "{:?}", f.failed);
        for (name, value) in [
            ("Format", "PE32+"),
            ("Machine", "x64, 64-bit"),
            ("Kind", "Library (DLL)"),
            ("Subsystem", "Windows, console"),
            ("Link time", "2020-09-13 12:26:40 UTC"),
            ("ASLR", "Yes"),
            ("DEP", "Yes"),
            ("Control Flow Guard", "No"),
            ("KERNEL32.dll", "2: CreateFileW, #7"),
            ("Symbols (PDB)", r"C:\build\lab.pdb"),
            ("Own name", "lab.dll"),
            ("Names", "Run"),
            ("Fixed file version", "1.2.3.4"),
            ("CompanyName", "Lab Ltd"),
            ("Data after the program", "100 bytes at 0x1200"),
        ] {
            assert_eq!(f.get(&[name]), Some(value), "{name}");
        }
    }

    #[test]
    fn any_damage_ends_without_a_crash() {
        let good = sample();
        for cut in (0..good.len()).step_by(7) {
            read(
                &mut Source::bytes(good[..cut].to_vec()),
                &mut Facts::default(),
            );
        }
        for at in 0..good.len() {
            for v in [0, 0xff, 0x80] {
                let mut bad = good.clone();
                bad[at] = v;
                read(&mut Source::bytes(bad), &mut Facts::default());
            }
        }
    }
}
