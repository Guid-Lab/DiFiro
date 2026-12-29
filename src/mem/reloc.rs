//! HH-04. What the Windows loader writes into an image on load, read from
//! the reference file, so that an expected write is not reported as a
//! deviation. Written from the Microsoft PE format description (Microsoft
//! Learn, "PE Format": "The .reloc Section (Image Only)", "Base
//! Relocation Types", "The Load Configuration Structure (Image Only)";
//! winnt.h IMAGE_LOAD_CONFIG_DIRECTORY32/64 field order). No code from
//! another project.
//!
//! - Base relocations (data directory 5): blocks of a 4-byte page RVA, a
//!   4-byte block size (with the header) and 2-byte entries (type in the
//!   high 4 bits, offset in the low 12). HIGHLOW (3) adds the delta to a
//!   32-bit field, DIR64 (10) to a 64-bit field, ABSOLUTE (0) is padding.
//!   HIGH (1), LOW (2) and HIGHADJ (4, which takes the next entry as its
//!   parameter) change 16-bit halves; they and the machine-specific types
//!   are not applied, their bytes get no expectation. The delta is the
//!   load address minus ImageBase; a zero delta changes nothing.
//! - Load configuration (data directory 10): fields that hold the virtual
//!   address of a location the loader fills: the security cookie and the
//!   CFG, XFG, RF and memcpy guard pointers. A field is read only when it
//!   lies within the structure Size the image declares. Dynamic value
//!   relocations (DVRT) are only noted, not applied.

use super::pe;

const DIR_BASERELOC: usize = 5;
const DIR_LOAD_CONFIG: usize = 10;

/// Offsets of the loader-filled pointer fields of the load configuration
/// (PE32+, PE32), from IMAGE_LOAD_CONFIG_DIRECTORY64/32.
const FIELDS: [(&str, usize, usize); 8] = [
    ("SecurityCookie", 88, 60),
    ("GuardCFCheckFunctionPointer", 112, 72),
    ("GuardCFDispatchFunctionPointer", 120, 76),
    ("GuardRFVerifyStackPointerFunctionPointer", 232, 144),
    ("GuardXFGCheckFunctionPointer", 280, 172),
    ("GuardXFGDispatchFunctionPointer", 288, 176),
    ("GuardXFGTableDispatchFunctionPointer", 296, 180),
    ("GuardMemcpyFunctionPointer", 312, 188),
];
/// DynamicValueRelocTable (VA), DynamicValueRelocTableOffset (4 bytes)
/// and DynamicValueRelocTableSection (2 bytes) for PE32+ and PE32.
const DVRT: [(usize, usize); 3] = [(192, 120), (224, 136), (228, 140)];

/// File offset of `len` bytes at `rva` when the file holds all of them.
pub fn rva_to_off(img: &pe::Image, rva: u64, len: u64, file_len: u64) -> Option<u64> {
    let end = rva.checked_add(len)?;
    let off = if end <= u64::from(img.size_of_headers) {
        rva
    } else {
        let s = img.sections.iter().find(|s| {
            let va = u64::from(s.va);
            rva >= va && end <= va + u64::from(s.raw_size)
        })?;
        u64::from(s.raw_ptr) + (rva - u64::from(s.va))
    };
    (off + len <= file_len).then_some(off)
}

fn bytes<'a>(img: &pe::Image, file: &'a [u8], rva: u64, len: u64) -> Option<&'a [u8]> {
    let o = rva_to_off(img, rva, len, file.len() as u64)? as usize;
    file.get(o..o + len as usize)
}

fn le(b: &[u8]) -> u64 {
    b.iter().rev().fold(0, |v, &x| (v << 8) | u64::from(x))
}

/// Base relocations of one reference image.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Relocs {
    /// The image has a base relocation directory.
    pub present: bool,
    /// Entries other than ABSOLUTE padding.
    pub entries: u64,
    /// HIGHLOW and DIR64 targets (RVA, width 4 or 8) in table order.
    pub targets: Vec<(u64, u64)>,
    /// RVA ranges of entries that are not applied.
    pub unsupported: Vec<(u64, u64)>,
    /// Entries whose target lies outside SizeOfImage.
    pub outside: u64,
    /// Why the table could not be read to its end, if so.
    pub damaged: Option<&'static str>,
}

/// Reads the base relocation table of `img` from its file.
pub fn relocations(img: &pe::Image, file: &[u8]) -> Relocs {
    let mut r = Relocs::default();
    let Some(&(rva, size)) = img.dirs.get(DIR_BASERELOC).filter(|d| d.1 > 0) else {
        return r;
    };
    r.present = true;
    let Some(t) = bytes(img, file, u64::from(rva), u64::from(size)) else {
        r.damaged = Some("reloc_unreadable");
        return r;
    };
    let image = u64::from(img.size_of_image);
    let mut pos = 0usize;
    while pos + 8 <= t.len() {
        let page = le(&t[pos..pos + 4]);
        let block = le(&t[pos + 4..pos + 8]) as usize;
        if page == 0 && block == 0 {
            break;
        }
        if block < 8 || !block.is_multiple_of(2) || pos + block > t.len() {
            r.damaged = Some("reloc_block");
            return r;
        }
        let items = &t[pos + 8..pos + block];
        let mut i = 0;
        while i + 2 <= items.len() {
            let e = le(&items[i..i + 2]);
            i += 2;
            let (kind, at) = (e >> 12, page + (e & 0xfff));
            if kind == 0 {
                continue;
            }
            r.entries += 1;
            let width = match kind {
                3 => 4,
                10 => 8,
                1 | 2 => 2,
                4 => {
                    // HIGHADJ: the next entry is its parameter.
                    i += 2;
                    2
                }
                _ => 8,
            };
            if at + width > image {
                r.outside += 1;
            } else if kind == 3 || kind == 10 {
                r.targets.push((at, width));
            } else {
                r.unsupported.push((at, at + width));
            }
        }
        pos += block;
    }
    if pos < t.len() && t[pos..].iter().any(|&b| b != 0) {
        r.damaged = Some("reloc_block");
    }
    r
}

/// Loader writes named by the load configuration.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LoadConfig {
    /// RVA ranges of locations the loader fills, with the field name.
    pub fields: Vec<(u64, u64, &'static str)>,
    /// The image declares dynamic value relocations (not applied).
    pub dynamic: bool,
}

/// Reads the loader-filled locations from the load configuration of `img`.
pub fn load_config(img: &pe::Image, file: &[u8]) -> LoadConfig {
    let mut c = LoadConfig::default();
    let Some(&(rva, _)) = img.dirs.get(DIR_LOAD_CONFIG).filter(|d| d.1 >= 4) else {
        return c;
    };
    let rva = u64::from(rva);
    let Some(declared) = bytes(img, file, rva, 4).map(le) else {
        return c;
    };
    // The structure Size governs (the directory size of older images is
    // a fixed 0x40); never read past what the file holds.
    let limit = declared;
    let wide = img.format == "PE32+";
    let w: u64 = if wide { 8 } else { 4 };
    let field = |off: usize, n: u64| {
        let off = off as u64;
        (off + n <= limit)
            .then(|| bytes(img, file, rva + off, n).map(le))
            .flatten()
    };
    let image = u64::from(img.size_of_image);
    for (name, o64, o32) in FIELDS {
        let Some(va) = field(if wide { o64 } else { o32 }, w).filter(|&v| v != 0) else {
            continue;
        };
        let Some(at) = va.checked_sub(img.image_base).filter(|a| a + w <= image) else {
            continue;
        };
        c.fields.push((at, at + w, name));
    }
    let [(t64, t32), (o64, o32), (s64, s32)] = DVRT;
    c.dynamic = field(if wide { t64 } else { t32 }, w).is_some_and(|v| v != 0)
        || field(if wide { o64 } else { o32 }, 4).is_some_and(|v| v != 0)
        || field(if wide { s64 } else { s32 }, 2).is_some_and(|v| v != 0);
    c
}

/// RVA ranges that Windows rewrites when it picks another version of a
/// function for the processor (dynamic relocations, function overrides).
pub fn overrides(img: &pe::Image, file: &[u8]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let _ = read_overrides(img, file, &mut out);
    out
}

fn read_overrides(img: &pe::Image, file: &[u8], out: &mut Vec<(u64, u64)>) -> Option<()> {
    const FUNCTION_OVERRIDE: u64 = 7;
    let len = file.len() as u64;
    let rva = u64::from(img.dirs.get(DIR_LOAD_CONFIG).filter(|d| d.1 >= 4)?.0);
    let limit = le(bytes(img, file, rva, 4)?);
    let wide = img.format == "PE32+";
    let field = |(o64, o32): (usize, usize), n: u64| {
        let at = if wide { o64 } else { o32 } as u64;
        (at + n <= limit)
            .then(|| bytes(img, file, rva + at, n).map(le))
            .flatten()
    };
    let start = match field(DVRT[2], 2) {
        Some(n) if n != 0 => {
            let s = img.sections.get(n as usize - 1)?;
            u64::from(s.va) + field(DVRT[1], 4)?
        }
        _ => field(DVRT[0], if wide { 8 } else { 4 })?.checked_sub(img.image_base)?,
    };
    let start = rva_to_off(img, start, 8, len)? as usize;
    let half = |b: &[u8], at: usize| b.get(at..at + 4).map(|b| le(b) as usize);
    let (version, size) = (half(file, start)?, half(file, start + 4)?);
    let mut rest = file.get(start + 8..start.checked_add(8)?.checked_add(size)?)?;
    let word = if wide { 8 } else { 4 };
    while !rest.is_empty() {
        let (head, size, symbol) = match version {
            1 => (word + 4, half(rest, word)?, le(rest.get(..word)?)),
            2 => (half(rest, 0)?, half(rest, 4)?, le(rest.get(8..8 + word)?)),
            _ => return None,
        };
        let data = rest.get(head..head.checked_add(size)?)?;
        if symbol == FUNCTION_OVERRIDE {
            override_blocks(data, out)?;
        }
        // An empty record would never end.
        rest = rest.get((head + size).max(1)..)?;
    }
    Some(())
}

fn override_blocks(data: &[u8], out: &mut Vec<(u64, u64)>) -> Option<()> {
    let half = |b: &[u8], at: usize| b.get(at..at + 4).map(|b| le(b) as usize);
    let mut list = data.get(4..half(data, 0)?.checked_add(4)?)?;
    while !list.is_empty() {
        let (functions, size) = (half(list, 8)?, half(list, 12)?);
        let from = functions.checked_add(16)?;
        let end = from.checked_add(size)?;
        let mut blocks = list.get(from..end)?;
        while blocks.len() >= 8 {
            let (page, block) = (half(blocks, 0)? as u64, half(blocks, 4)?);
            if block < 8 {
                return None;
            }
            for e in blocks.get(8..block)?.as_chunks::<2>().0 {
                let e = u64::from(u16::from_le_bytes(*e));
                if e >> 12 != 0 {
                    out.push((page + (e & 0xfff), page + (e & 0xfff) + 4));
                }
            }
            blocks = blocks.get(block..)?;
        }
        list = list.get(end..)?;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::sample::*;

    #[test]
    fn function_overrides_are_found() {
        // One function, no override addresses, one block with one entry.
        let mut block = 0x1000u32.to_le_bytes().to_vec();
        block.extend(12u32.to_le_bytes());
        block.extend(0x1024u16.to_le_bytes());
        block.extend([0, 0]);
        let mut function = [0u8; 16].to_vec();
        function[12..].copy_from_slice(&(block.len() as u32).to_le_bytes());
        function.extend(&block);
        let mut record = (function.len() as u32).to_le_bytes().to_vec();
        record.extend(&function);
        let mut table = 7u64.to_le_bytes().to_vec();
        table.extend((record.len() as u32).to_le_bytes());
        table.extend(&record);
        let mut data = vec![0u8; 0x200];
        data[..4].copy_from_slice(&0x118u32.to_le_bytes());
        data[DVRT[1].0..DVRT[1].0 + 4].copy_from_slice(&0x180u32.to_le_bytes());
        data[DVRT[2].0] = 2;
        data[0x180] = 1;
        data[0x184..0x188].copy_from_slice(&(table.len() as u32).to_le_bytes());
        data[0x188..0x188 + table.len()].copy_from_slice(&table);
        let sections = [
            SampleSection::code(&[0x90; 64]),
            SampleSection::rdata(&data),
        ];
        let f = with_dirs(
            pe_file(64, 0x1_4000_0000, &sections),
            &[(DIR_LOAD_CONFIG, 0x2000, 0x118)],
        );
        let img = pe::parse(&f).unwrap();
        assert_eq!(overrides(&img, &f), [(0x1024, 0x1028)]);
        // A damaged table gives what was read before the damage.
        let mut cut = f.clone();
        cut[0x600 + 0x184] = 0xFF;
        cut[0x600 + 0x185] = 0xFF;
        assert_eq!(overrides(&pe::parse(&cut).unwrap(), &cut), []);
    }

    #[test]
    fn reads_blocks_types_and_damage() {
        let base = 0x1_4000_0000u64;
        let table = reloc_table(&[(
            0x1000,
            vec![
                (10, 0x10),
                (0, 0),
                (3, 0x20),
                (4, 0x30),
                (9, 0x7ff),
                (2, 0x40),
            ],
        )]);
        let f = with_dirs(
            pe_file(
                64,
                base,
                &[
                    SampleSection::code(&[0; 0x80]),
                    SampleSection::reloc(&table),
                ],
            ),
            &[(5, 0x2000, table.len() as u32)],
        );
        let img = pe::parse(&f).unwrap();
        let r = relocations(&img, &f);
        assert!(r.present && r.damaged.is_none(), "{r:?}");
        // ABSOLUTE skipped, HIGHADJ consumed its parameter entry (9, 0x7ff).
        assert_eq!(r.entries, 4);
        assert_eq!(r.targets, vec![(0x1010, 8), (0x1020, 4)]);
        assert_eq!(r.unsupported, vec![(0x1030, 0x1032), (0x1040, 0x1042)]);
        // Block size past the directory.
        let mut bad = table.clone();
        bad[4..8].copy_from_slice(&0x400u32.to_le_bytes());
        let f2 = with_dirs(
            pe_file(
                64,
                base,
                &[SampleSection::code(&[0; 0x80]), SampleSection::reloc(&bad)],
            ),
            &[(5, 0x2000, bad.len() as u32)],
        );
        let r = relocations(&pe::parse(&f2).unwrap(), &f2);
        assert_eq!(r.damaged, Some("reloc_block"));
        // Directory outside the file.
        let f3 = with_dirs(f.clone(), &[(5, 0x9000, 0x10)]);
        let r = relocations(&pe::parse(&f3).unwrap(), &f3);
        assert_eq!(r.damaged, Some("reloc_unreadable"));
        // Target beyond SizeOfImage.
        let far = reloc_table(&[(0x2ff8, vec![(10, 0x4)])]);
        let f4 = with_dirs(
            pe_file(
                64,
                base,
                &[SampleSection::code(&[0; 0x80]), SampleSection::reloc(&far)],
            ),
            &[(5, 0x2000, far.len() as u32)],
        );
        let r = relocations(&pe::parse(&f4).unwrap(), &f4);
        assert_eq!((r.entries, r.outside, r.targets.len()), (1, 1, 0));
    }

    #[test]
    fn load_config_fields_follow_declared_size() {
        for bits in [64u8, 32] {
            let base = 0x1000_0000u64;
            let wide = bits == 64;
            let (cookie, cf, dvrt, size) = if wide {
                (88, 112, 192, 320u32)
            } else {
                (60, 72, 120, 192)
            };
            let mut lc = vec![0u8; size as usize];
            lc[..4].copy_from_slice(&size.to_le_bytes());
            let put = |b: &mut Vec<u8>, at: usize, v: u64| {
                let n = if wide { 8 } else { 4 };
                b[at..at + n].copy_from_slice(&v.to_le_bytes()[..n]);
            };
            put(&mut lc, cookie, base + 0x1040);
            put(&mut lc, cf, base + 0x1048);
            put(&mut lc, dvrt, base + 0x1050);
            let f = with_dirs(
                pe_file(
                    bits,
                    base,
                    &[SampleSection::code(&[0; 0x80]), SampleSection::rdata(&lc)],
                ),
                &[(10, 0x2000, if wide { 0x140 } else { 0x40 })],
            );
            let img = pe::parse(&f).unwrap();
            let c = load_config(&img, &f);
            let w = if wide { 8 } else { 4 };
            assert_eq!(
                c.fields,
                vec![
                    (0x1040, 0x1040 + w, "SecurityCookie"),
                    (0x1048, 0x1048 + w, "GuardCFCheckFunctionPointer")
                ],
                "{bits}"
            );
            assert!(c.dynamic);
            // A smaller declared Size hides the later fields.
            let mut short = f.clone();
            let at = 0x600;
            short[at..at + 4].copy_from_slice(&(cookie as u32 + w as u32).to_le_bytes());
            let c = load_config(&pe::parse(&short).unwrap(), &short);
            assert_eq!(c.fields.len(), 1);
            assert!(!c.dynamic);
        }
    }

    #[test]
    fn rva_maps_to_file_only_inside_raw_data() {
        let f = pe_file(64, 0x1000_0000, &[SampleSection::code(&[7; 0x10])]);
        let img = pe::parse(&f).unwrap();
        let n = f.len() as u64;
        assert_eq!(rva_to_off(&img, 0x80, 4, n), Some(0x80));
        assert_eq!(rva_to_off(&img, 0x1004, 4, n), Some(0x404));
        // Past VirtualSize but within SizeOfRawData: the raw data holds it.
        assert_eq!(rva_to_off(&img, 0x1100, 4, n), Some(0x500));
        assert_eq!(rva_to_off(&img, 0x1200, 4, n), None);
        assert_eq!(rva_to_off(&img, u64::MAX, 4, n), None);
    }
}
