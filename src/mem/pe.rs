//! Bounded PE header reader for memory model pages and reference images.
//! Reads headers only: DOS, COFF, optional header, data directories and
//! the section table. Accepts EXE and DLL images, PE32 and PE32+.

/// One section table entry.
#[derive(Clone, Debug, PartialEq)]
pub struct Section {
    pub name: String,
    pub va: u32,
    pub vsize: u32,
    pub raw_ptr: u32,
    pub raw_size: u32,
    pub characteristics: u32,
}

/// Headers of one PE image.
#[derive(Clone, Debug, PartialEq)]
pub struct Image {
    /// "PE32" or "PE32+".
    pub format: &'static str,
    pub machine: u16,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    /// Offset of the optional header from the image start.
    pub opt_offset: usize,
    /// Data directories (RVA, size), at most 16.
    pub dirs: Vec<(u32, u32)>,
    pub sections: Vec<Section>,
}

/// Why bytes are not a usable PE image.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Fault {
    /// No MZ/PE signatures or headers outside the bytes.
    NotPe,
    /// A PE, but machine or optional header magic not supported.
    Unsupported,
    /// Signatures present, field values impossible.
    Damaged,
}

fn word(b: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(p..p + 2)?.try_into().ok()?))
}
fn dword(b: &[u8], p: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(p..p + 4)?.try_into().ok()?))
}
fn qword(b: &[u8], p: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(p..p + 8)?.try_into().ok()?))
}

/// True when the bytes start with an MZ header pointing at a PE signature.
pub fn looks_like_pe(b: &[u8]) -> bool {
    b.starts_with(b"MZ")
        && dword(b, 60)
            .and_then(|o| b.get(o as usize..o as usize + 4))
            .is_some_and(|s| s == b"PE\0\0")
}

/// Reads the headers from `b`, which holds at least the image start.
pub fn parse(b: &[u8]) -> Result<Image, Fault> {
    headers(b, false)
}

/// Like `parse` for a loaded image. In a 64-bit process the .NET runtime
/// rewrites the PE32 header of an IL only program as PE32+ and leaves the
/// machine field at x86.
pub fn parse_loaded(b: &[u8]) -> Result<Image, Fault> {
    headers(b, true)
}

fn headers(b: &[u8], loaded: bool) -> Result<Image, Fault> {
    use Fault::*;
    if !looks_like_pe(b) {
        return Err(NotPe);
    }
    let pe = dword(b, 60).ok_or(NotPe)? as usize;
    let coff = pe + 4;
    let machine = word(b, coff).ok_or(NotPe)?;
    let count = word(b, coff + 2).ok_or(NotPe)? as usize;
    let opt_size = word(b, coff + 16).ok_or(NotPe)? as usize;
    let opt = coff + 20;
    let magic = word(b, opt).ok_or(NotPe)?;
    let wide = match (machine, magic) {
        (0x14c, 0x10b) => false,
        (0x8664, 0x20b) => true,
        (0x14c, 0x20b) if loaded => true,
        _ => return Err(Unsupported),
    };
    let fixed = if wide { 112 } else { 96 };
    if opt_size < fixed || pe < 64 {
        return Err(Damaged);
    }
    let image_base = if wide {
        qword(b, opt + 24).ok_or(NotPe)?
    } else {
        u64::from(dword(b, opt + 28).ok_or(NotPe)?)
    };
    let section_alignment = dword(b, opt + 32).ok_or(NotPe)?;
    let file_alignment = dword(b, opt + 36).ok_or(NotPe)?;
    let size_of_image = dword(b, opt + 56).ok_or(NotPe)?;
    let size_of_headers = dword(b, opt + 60).ok_or(NotPe)?;
    let ndirs = dword(b, opt + fixed - 4).ok_or(NotPe)? as usize;
    if !(1..=96).contains(&count)
        || size_of_image == 0
        || section_alignment == 0
        || !section_alignment.is_power_of_two()
        || file_alignment == 0
        || !file_alignment.is_power_of_two()
        || ndirs > 16
        || fixed + 8 * ndirs > opt_size
        || u64::from(size_of_headers) > u64::from(size_of_image)
    {
        return Err(Damaged);
    }
    let mut dirs = Vec::with_capacity(ndirs);
    for i in 0..ndirs {
        let p = opt + fixed + 8 * i;
        dirs.push((dword(b, p).ok_or(NotPe)?, dword(b, p + 4).ok_or(NotPe)?));
    }
    let table = opt + opt_size;
    let mut sections = Vec::with_capacity(count);
    for i in 0..count {
        let s = b.get(table + 40 * i..table + 40 * i + 40).ok_or(NotPe)?;
        let name: String = s[..8]
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| if c.is_ascii_graphic() { c as char } else { '?' })
            .collect();
        let sec = Section {
            name,
            vsize: dword(s, 8).ok_or(NotPe)?,
            va: dword(s, 12).ok_or(NotPe)?,
            raw_size: dword(s, 16).ok_or(NotPe)?,
            raw_ptr: dword(s, 20).ok_or(NotPe)?,
            characteristics: dword(s, 36).ok_or(NotPe)?,
        };
        if u64::from(sec.va) + u64::from(sec.vsize) > u64::from(size_of_image) {
            return Err(Damaged);
        }
        sections.push(sec);
    }
    Ok(Image {
        format: if wide { "PE32+" } else { "PE32" },
        machine,
        image_base,
        section_alignment,
        file_alignment,
        size_of_image,
        size_of_headers,
        opt_offset: opt,
        dirs,
        sections,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::sample::{SampleSection, pe_file};

    #[test]
    fn reads_both_formats_and_refuses_others() {
        for bits in [32u8, 64] {
            let f = pe_file(bits, 0x1000_0000, &[SampleSection::code(b"abc")]);
            let i = parse(&f).unwrap();
            assert_eq!(i.format, if bits == 64 { "PE32+" } else { "PE32" });
            assert_eq!(i.image_base, 0x1000_0000);
            assert_eq!(i.size_of_image, 0x2000);
            assert_eq!(i.sections[0].name, ".text");
            assert_eq!(i.sections[0].va, 0x1000);
        }
        assert_eq!(parse(b"plain text"), Err(Fault::NotPe));
        let mut f = pe_file(64, 0x1000_0000, &[SampleSection::code(b"abc")]);
        let pe = dword(&f, 60).unwrap() as usize;
        f[pe + 4..pe + 6].copy_from_slice(&0x1c0u16.to_le_bytes());
        assert_eq!(parse(&f), Err(Fault::Unsupported));
        f[pe + 4..pe + 6].copy_from_slice(&0x14cu16.to_le_bytes());
        assert_eq!(parse(&f), Err(Fault::Unsupported));
        assert_eq!(parse_loaded(&f).unwrap().format, "PE32+");
        let mut f = pe_file(64, 0x1000_0000, &[SampleSection::code(b"abc")]);
        f[pe + 4 + 20 + 56..pe + 4 + 20 + 60].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse(&f), Err(Fault::Damaged));
        // Section table cut off: headers do not fit in the bytes given.
        assert_eq!(parse(&f[..pe + 30]), Err(Fault::NotPe));
    }
}
