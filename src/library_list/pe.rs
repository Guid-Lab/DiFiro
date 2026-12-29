//! Shared bounded PE header reader for synthetic DLL copies.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Error {
    Image,
    Unsupported,
}
use Error::*;

pub(super) struct Headers<'a> {
    pub format: &'static str,
    pub opt_offset: usize,
    pub opt: &'a [u8],
    pub dirs: usize,
    pub available: usize,
    pub headers: usize,
    pub sections: &'a [u8],
}
// Read integers only within previously bounded slices of known minimum size.
pub(super) fn word(bytes: &[u8], pos: usize) -> u16 {
    u16::from_le_bytes(bytes[pos..pos + 2].try_into().unwrap())
}
pub(super) fn dword(bytes: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap())
}
pub(super) fn span(raw: &[u8], start: usize, len: usize) -> Option<&[u8]> {
    raw.get(start..)?.get(..len)
}

pub(super) fn read(raw: &[u8]) -> Result<Headers<'_>, Error> {
    let dos = span(raw, 0, 64).ok_or(Image)?;
    let pe = dword(dos, 60) as usize;
    let coff = span(raw, pe, 24).ok_or(Image)?;
    if !dos.starts_with(b"MZ")
        || pe < 64
        || !coff.starts_with(b"PE\0\0")
        || word(coff, 22) & 0x2002 != 0x2002
    {
        return Err(Image);
    }
    let count = word(coff, 6) as usize;
    let opt = span(raw, pe + 24, word(coff, 20) as usize).ok_or(Image)?;
    if !(1..=96).contains(&count) || opt.len() < 2 {
        return Err(Image);
    }
    let (format, dirs) = match (word(coff, 4), word(opt, 0)) {
        (0x14c, 0x10b) => ("PE32", 96),
        (0x8664, 0x20b) => ("PE32+", 112),
        _ => return Err(Unsupported),
    };
    if opt.len() < dirs {
        return Err(Image);
    }
    let headers = dword(opt, 60) as usize;
    let available = dword(opt, dirs - 4) as usize;
    if headers > raw.len() || available > (opt.len() - dirs) / 8 {
        return Err(Image);
    }
    let sections = span(&raw[..headers], pe + 24 + opt.len(), 40 * count).ok_or(Image)?;
    Ok(Headers {
        format,
        opt_offset: pe + 24,
        opt,
        dirs,
        available,
        headers,
        sections,
    })
}
