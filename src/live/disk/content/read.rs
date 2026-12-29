//! Numbers and texts at an offset, or None outside the data.

pub fn u16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}
pub fn u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}
pub fn u64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}
pub fn be32(b: &[u8], at: usize) -> Option<u32> {
    u32(b, at).map(u32::swap_bytes)
}

pub fn find(b: &[u8], what: &[u8]) -> Option<usize> {
    b.windows(what.len()).position(|w| w == what)
}

/// Text up to the first zero.
pub fn text(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    eight(&b[..end], 0)
}

/// UTF-16LE text up to the first zero.
pub fn wide(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&c| c != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// Text of a code page. UTF-8 wins, a page that is not known reads as 1252.
pub fn eight(b: &[u8], page: u16) -> String {
    if let Ok(s) = std::str::from_utf8(b) {
        return s.to_owned();
    }
    let page = if page == 1250 { 1250 } else { 1252 };
    crate::lnk::codepage::decode(b, page).unwrap_or_else(|_| String::from_utf8_lossy(b).into())
}
