//! Strict laboratory subset. Offsets refer to cells including the 4-byte size.
//! Profile-specific checks follow the physical cell walk.
use crate::{Result, ensure, tree};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Layout {
    bins: usize,
    cells: usize,
    root_offset: usize,
    sequence: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace: Option<tree::Trace>,
}

pub(super) fn word(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}
fn check_root(cell: &[u8], name: &str) -> Result<()> {
    ensure(
        cell.len() >= 80 && &cell[4..6] == b"nk",
        "REGF: nk record missing",
    )?;
    let flags = u16::from_le_bytes([cell[6], cell[7]]);
    ensure(flags == 0x2c, "REGF: expected a root with an ASCII name")?;
    ensure(
        [24, 28, 40].iter().all(|i| word(cell, *i) == 0)
            && [20, 32, 36, 44, 48, 52]
                .iter()
                .all(|i| word(cell, *i) == u32::MAX)
            && cell[78..80] == [0, 0],
        "REGF: outside the empty lab root profile",
    )?;
    let n = u16::from_le_bytes([cell[76], cell[77]]) as usize;
    ensure(
        n == name.len() && cell.get(80..80 + n) == Some(name.as_bytes()),
        "REGF: root name does not match the plan",
    )
}
pub fn inspect(b: &[u8], name: &str, control: Option<&tree::Control>) -> Result<Layout> {
    ensure(
        b.len() >= 8192 && &b[..4] == b"regf",
        "REGF: regf header missing",
    )?;
    ensure(
        word(b, 4) == word(b, 8),
        "REGF: sequence numbers differ, transaction logs need assessment",
    )?;
    ensure(
        [
            word(b, 20),
            word(b, 24),
            word(b, 28),
            word(b, 32),
            word(b, 44),
        ] == [1, 5, 0, 1, 1],
        "REGF: outside profile 1.5",
    )?;
    let sum = (0..508).step_by(4).fold(0, |s, i| s ^ word(b, i));
    ensure(
        sum != 0 && sum != u32::MAX && sum == word(b, 508),
        "REGF: invalid or unsupported header checksum",
    )?;
    let data = &b[4096..];
    ensure(
        word(b, 40) as usize == data.len(),
        "REGF: inconsistent block size",
    )?;
    let mut result = Layout {
        bins: 0,
        cells: 0,
        root_offset: word(b, 36) as usize,
        sequence: word(b, 4),
        trace: None,
    };
    let mut found = false;
    let mut graph = tree::Cells::default();
    let mut pos = 0;
    while pos < data.len() {
        let bin = &data[pos..];
        ensure(
            bin.len() >= 4096 && &bin[..4] == b"hbin" && word(bin, 4) as usize == pos,
            "REGF: hbin header or offset",
        )?;
        let size = word(bin, 8) as usize;
        ensure(
            size >= 4096 && size.is_multiple_of(4096) && size <= bin.len(),
            "REGF: hbin length",
        )?;
        let end = pos + size;
        result.bins += 1;
        pos += 32;
        // The end and cursor are multiples of eight, so a size word always fits.
        while pos < end {
            let signed = word(data, pos) as i32;
            let len = signed.unsigned_abs() as usize;
            ensure(
                len >= 8 && len.is_multiple_of(8) && len <= end - pos,
                "REGF: cell outside the block boundary or invalid length",
            )?;
            if control.is_some() {
                if signed < 0 {
                    graph.add(pos, &data[pos..pos + len])?;
                }
            } else if pos == result.root_offset {
                ensure(signed < 0, "REGF: root in a free cell")?;
                check_root(&data[pos..pos + len], name)?;
                found = true;
            } else {
                ensure(
                    signed > 0,
                    "REGF: additional allocated cell outside the profile",
                )?;
            }
            pos += len;
            result.cells += 1;
        }
    }
    if let Some(expected) = control {
        result.trace = Some(graph.inspect(result.root_offset, name, expected)?);
    } else {
        ensure(found, "REGF: root not at the start of a cell")?;
    }
    Ok(result)
}
