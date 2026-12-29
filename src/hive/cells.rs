//! REG-04. Hive bins and cells walked with bounds checks. A cell of zero
//! length, a cell that crosses the end of its bin or a size that is not a
//! multiple of 8 stops the walk of that bin only: the rest of the bin is a
//! gap, and the next bin, found by the size in the bin header, is walked
//! again. A broken bin header stops the walk of the hive, because the
//! position of the next bin is then unknown. Every byte of the hive bins
//! data is either walked or in a listed gap.
//!
//! Offsets are relative to the start of the hive bins data (file offset
//! 4096), as in the format and in every reference between cells.
use super::header::{self, BASE};
use crate::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const SCHEMA: &str = "difiro.hive-cells/1";
const HBIN_HEADER: u64 = 32;
const BIN_UNIT: u64 = 4096;
/// Later findings are counted, not listed, so a broken copy cannot grow
/// the reply without bound.
pub const MAX_FINDINGS: usize = 1000;
/// The null reference of the format.
pub const NONE: u32 = u32::MAX;
const KEY_HIVE_ENTRY: u16 = 0x0004;

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().expect("4 bytes"))
}

#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Cell {
    pub offset: u32,
    /// Absolute cell size with its 4-byte size field.
    pub size: u32,
    pub allocated: bool,
    /// nk, vk, sk, lf, lh, li, ri, db, or "data" for anything else.
    pub signature: &'static str,
}
impl Cell {
    /// One line of the canonical list hashed into `cells_sha256`.
    pub fn line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\n",
            self.offset,
            self.size,
            if self.allocated { "a" } else { "f" },
            self.signature
        )
    }
}

#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Bin {
    pub offset: u32,
    pub size: u32,
    pub cells: u64,
    /// Code of the finding that stopped the walk inside this bin.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<&'static str>,
}

#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Gap {
    pub offset: u32,
    pub length: u64,
    pub reason: &'static str,
}

#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Finding {
    /// "anomaly" breaks the format, "info" only notes.
    pub kind: &'static str,
    pub code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    pub text: String,
}

/// Why a reference does not lead to an allocated cell.
#[derive(Serialize, PartialEq, Debug, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum RefError {
    /// Past the end of the walked hive bins data.
    OutOfData,
    /// Inside a part the walk could not read (after a stop).
    InGap,
    /// Inside a cell or a bin header, not at the start of a cell.
    NotCellStart,
    /// At the start of a free cell.
    Free,
}
impl RefError {
    pub fn text(self) -> &'static str {
        match self {
            RefError::OutOfData => "outside the hbin block data",
            RefError::InGap => "in the unread part after the stop",
            RefError::NotCellStart => "not at the start of a cell",
            RefError::Free => "on a free cell",
        }
    }
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Root {
    pub offset: u32,
    /// "ok", "not_nk" or a reference error.
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<String>,
    pub hive_entry: bool,
}

/// The walk result kept in memory for later readers (REG-05 and on).
pub struct Walk {
    pub end: u64,
    pub cells: Vec<Cell>,
    pub bins: Vec<Bin>,
    pub gaps: Vec<Gap>,
    pub findings: Vec<Finding>,
    pub findings_dropped: u64,
    /// Anomalies among the dropped findings: only these stop the walk.
    pub anomalies_dropped: u64,
}

impl Walk {
    /// Resolves a cell reference to an allocated cell.
    pub fn resolve(&self, offset: u32) -> std::result::Result<&Cell, RefError> {
        if u64::from(offset) >= self.end {
            return Err(RefError::OutOfData);
        }
        if let Ok(i) = self.cells.binary_search_by_key(&offset, |c| c.offset) {
            let c = &self.cells[i];
            return if c.allocated {
                Ok(c)
            } else {
                Err(RefError::Free)
            };
        }
        let o = u64::from(offset);
        if self
            .gaps
            .iter()
            .any(|g| o >= u64::from(g.offset) && o < u64::from(g.offset) + g.length)
        {
            Err(RefError::InGap)
        } else {
            Err(RefError::NotCellStart)
        }
    }

    /// Cell data after the 4-byte size field. `bytes` is the whole file.
    pub fn data<'a>(bytes: &'a [u8], cell: &Cell) -> &'a [u8] {
        let start = BASE + cell.offset as usize;
        &bytes[start + 4..start + cell.size as usize]
    }

    fn note(&mut self, kind: &'static str, code: &'static str, offset: Option<u32>, text: String) {
        if self.findings.len() < MAX_FINDINGS {
            self.findings.push(Finding {
                kind,
                code,
                offset,
                text,
            });
        } else {
            self.findings_dropped += 1;
            if kind == "anomaly" {
                self.anomalies_dropped += 1;
            }
        }
    }
    fn gap(&mut self, offset: u64, length: u64, reason: &'static str) {
        if length > 0 {
            self.gaps.push(Gap {
                offset: offset as u32,
                length,
                reason,
            });
        }
    }
}

fn signature(data: &[u8]) -> &'static str {
    match data.get(..2) {
        Some(b"nk") => "nk",
        Some(b"vk") => "vk",
        Some(b"sk") => "sk",
        Some(b"lf") => "lf",
        Some(b"lh") => "lh",
        Some(b"li") => "li",
        Some(b"ri") => "ri",
        Some(b"db") => "db",
        _ => "data",
    }
}

/// Walks the hive bins of a whole copy. `bytes` starts with the base block,
/// which the caller has already accepted (`header::parse`).
pub fn walk(bytes: &[u8]) -> Walk {
    let file = bytes.len() as u64;
    let data = u64::from(u32_at(bytes, 40));
    let end = data.min(file.saturating_sub(BASE as u64));
    let mut w = Walk {
        end,
        cells: Vec::new(),
        bins: Vec::new(),
        gaps: Vec::new(),
        findings: Vec::new(),
        findings_dropped: 0,
        anomalies_dropped: 0,
    };
    if data == 0 || !data.is_multiple_of(BIN_UNIT) {
        w.note(
            "anomaly",
            "data_size",
            None,
            format!("hbin block data size {data} B is not a positive multiple of 4096"),
        );
    }
    if end < data {
        w.note(
            "anomaly",
            "truncated",
            None,
            format!(
                "Copy ends after {end} B of hbin block data, header declares {data} B; {} B are missing",
                data - end
            ),
        );
    }
    let at = |rel: u64| BASE + rel as usize;
    let mut pos = 0u64;
    while pos < end {
        let o = Some(pos as u32);
        if end - pos < HBIN_HEADER {
            w.note(
                "anomaly",
                "bin_header_cut",
                o,
                format!("hbin block header at {pos} is truncated"),
            );
            w.gap(pos, end - pos, "bin_header_cut");
            break;
        }
        let h = &bytes[at(pos)..at(pos) + HBIN_HEADER as usize];
        if &h[..4] != b"hbin" {
            w.note(
                "anomaly",
                "bin_signature",
                o,
                format!("No hbin signature at {pos}: further blocks cannot be located"),
            );
            w.gap(pos, end - pos, "bin_signature");
            break;
        }
        let stated = u32_at(h, 4);
        if u64::from(stated) != pos {
            w.note(
                "anomaly",
                "bin_offset",
                o,
                format!("hbin block at {pos} declares offset {stated}"),
            );
        }
        let size = u64::from(u32_at(h, 8));
        if size < BIN_UNIT || !size.is_multiple_of(BIN_UNIT) || pos + size > data {
            w.note(
                "anomaly",
                "bin_size",
                o,
                format!(
                    "hbin block at {pos} has size {size} B: not a multiple of 4096 or exceeds the data size in the header; further blocks cannot be located"
                ),
            );
            w.gap(pos, end - pos, "bin_size");
            break;
        }
        let bin_end = (pos + size).min(end);
        let mut bin = Bin {
            offset: pos as u32,
            size: size as u32,
            cells: 0,
            stopped: None,
        };
        let mut c = pos + HBIN_HEADER;
        while c < bin_end {
            let co = Some(c as u32);
            let stop = if bin_end - c < 4 {
                Some(("cell_cut", format!("Cell size field at {c} is truncated")))
            } else {
                let raw = u32_at(bytes, at(c)) as i32;
                let len = u64::from(raw.unsigned_abs());
                if raw == 0 {
                    Some((
                        "cell_zero_size",
                        format!("Cell at {c} has length 0: rest of the hbin block skipped"),
                    ))
                } else if !len.is_multiple_of(8) {
                    Some((
                        "cell_unaligned",
                        format!(
                            "Cell at {c} has length {len} B, not divisible by 8: rest of the hbin block skipped"
                        ),
                    ))
                } else if c + len > pos + size {
                    Some((
                        "cell_out_of_bin",
                        format!(
                            "Cell at {c} of length {len} B exceeds the hbin block ending at {}: rest of the block skipped",
                            pos + size
                        ),
                    ))
                } else if c + len > bin_end {
                    Some((
                        "cell_cut",
                        format!("Cell at {c} is truncated by the end of the copy"),
                    ))
                } else {
                    let a = at(c);
                    w.cells.push(Cell {
                        offset: c as u32,
                        size: len as u32,
                        allocated: raw < 0,
                        signature: signature(&bytes[a + 4..a + len as usize]),
                    });
                    bin.cells += 1;
                    c += len;
                    None
                }
            };
            if let Some((code, text)) = stop {
                w.note("anomaly", code, co, text);
                w.gap(c, bin_end - c, code);
                bin.stopped = Some(code);
                break;
            }
        }
        w.bins.push(bin);
        if pos + size > end {
            break;
        }
        pos += size;
    }
    w
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Cells {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    /// "complete" when every bin and cell passed the checks, else "stopped".
    pub state: &'static str,
    /// State of the base block (REG-03): clean, needs_logs or anomalies.
    pub header_state: &'static str,
    pub hive_bins_data_size: u64,
    /// Bytes of hive bins data present in the copy and walked or gapped.
    pub walk_end: u64,
    pub bins: u64,
    pub cells_allocated: u64,
    pub bytes_allocated: u64,
    pub cells_free: u64,
    pub bytes_free: u64,
    /// Allocated cells by signature.
    pub signatures: BTreeMap<&'static str, u64>,
    /// Bin headers and cells read; with `gap_bytes` equals `walk_end`.
    pub walked_bytes: u64,
    pub gap_bytes: u64,
    pub gaps: Vec<Gap>,
    pub root: Root,
    /// SHA-256 of the cell lines "offset TAB size TAB a|f TAB signature LF".
    pub cells_sha256: String,
    pub findings: Vec<Finding>,
    pub findings_dropped: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bin_list: Option<Vec<Bin>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cell_list: Option<Vec<Cell>>,
}

fn root(bytes: &[u8], w: &Walk) -> Root {
    let offset = u32_at(bytes, 36);
    match w.resolve(offset) {
        Ok(c) => {
            let d = Walk::data(bytes, c);
            let flags = (d.len() >= 4).then(|| u16_at(d, 2));
            Root {
                offset,
                state: if c.signature == "nk" { "ok" } else { "not_nk" }.into(),
                flags: flags.map(|f| format!("{f:04x}")),
                hive_entry: flags.is_some_and(|f| f & KEY_HIVE_ENTRY != 0),
            }
        }
        Err(e) => Root {
            offset,
            state: serde_json::to_value(e)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default(),
            flags: None,
            hive_entry: false,
        },
    }
}

/// Header check, walk and summary of one copy already in memory.
pub fn inspect(bytes: &[u8], source: &str, sha256: &str, lists: bool) -> Result<Cells> {
    let h = header::parse(bytes, bytes.len() as u64, source, sha256)?;
    let mut w = walk(bytes);
    let r = root(bytes, &w);
    match r.state.as_str() {
        "ok" if !r.hive_entry => w.note(
            "anomaly",
            "root_not_entry",
            Some(r.offset),
            format!(
                "Root cell at {} lacks the KEY_HIVE_ENTRY flag (flags {})",
                r.offset,
                r.flags.as_deref().unwrap_or("?")
            ),
        ),
        "ok" => {}
        "not_nk" => w.note(
            "anomaly",
            "root_not_nk",
            Some(r.offset),
            format!("Root cell at {} is not an nk key", r.offset),
        ),
        _ => {
            let why = w.resolve(r.offset).err().map_or("", RefError::text);
            w.note(
                "anomaly",
                "root_reference",
                Some(r.offset),
                format!("Root reference {} is {why}", r.offset),
            )
        }
    }
    let mut sha = Sha256::new();
    let (mut ca, mut ba, mut cf, mut bf) = (0, 0, 0, 0);
    let mut signatures = BTreeMap::new();
    for c in &w.cells {
        sha.update(c.line());
        if c.allocated {
            ca += 1;
            ba += u64::from(c.size);
            *signatures.entry(c.signature).or_insert(0) += 1;
        } else {
            cf += 1;
            bf += u64::from(c.size);
        }
    }
    let gap_bytes = w.gaps.iter().map(|g| g.length).sum();
    let walked_bytes = w.bins.len() as u64 * HBIN_HEADER + ba + bf;
    let stopped = w.findings.iter().any(|f| f.kind == "anomaly") || w.anomalies_dropped > 0;
    Ok(Cells {
        schema: SCHEMA,
        source: source.into(),
        sha256: sha256.into(),
        state: if stopped { "stopped" } else { "complete" },
        header_state: h.state,
        hive_bins_data_size: u64::from(u32_at(bytes, 40)),
        walk_end: w.end,
        bins: w.bins.len() as u64,
        cells_allocated: ca,
        bytes_allocated: ba,
        cells_free: cf,
        bytes_free: bf,
        signatures,
        walked_bytes,
        gap_bytes,
        gaps: w.gaps.clone(),
        root: r,
        cells_sha256: format!("{:x}", sha.finalize()),
        findings_dropped: w.findings_dropped,
        findings: std::mem::take(&mut w.findings),
        bin_list: lists.then(|| w.bins.clone()),
        cell_list: lists.then(|| std::mem::take(&mut w.cells)),
    })
}

/// Reads one copy and walks it. Only opens the file for reading.
pub fn read(path: &std::path::Path, lists: bool) -> Result<Cells> {
    let l = super::load(path)?;
    inspect(&l.bytes, &path.to_string_lossy(), &l.sha256, lists)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::hive::header::tests::{hive, seal};

    /// Writes a cell at a relative offset. Negative size = allocated.
    pub(crate) fn put(b: &mut [u8], rel: u32, size: i32, sig: &[u8]) {
        let a = BASE + rel as usize;
        b[a..a + 4].copy_from_slice(&size.to_le_bytes());
        b[a + 4..a + 4 + sig.len()].copy_from_slice(sig);
    }
    /// Adds a hive bin header at a relative offset.
    pub(crate) fn bin(b: &mut [u8], rel: u32, size: u32) {
        let a = BASE + rel as usize;
        b[a..a + 4].copy_from_slice(b"hbin");
        b[a + 4..a + 8].copy_from_slice(&rel.to_le_bytes());
        b[a + 8..a + 12].copy_from_slice(&size.to_le_bytes());
    }
    /// Root nk at 32 (96 B, KEY_HIVE_ENTRY|KEY_NO_DELETE|KEY_COMP_NAME),
    /// a vk at 128 (32 B) and one free cell to the end of each bin.
    pub(crate) fn sample(bins: u32) -> Vec<u8> {
        let mut b = hive(4096 * bins);
        for i in 0..bins {
            bin(&mut b, 4096 * i, 4096);
        }
        put(&mut b, 32, -96, b"nk\x2c\x00");
        put(&mut b, 128, -32, b"vk");
        put(&mut b, 160, 4096 - 160, b"");
        for i in 1..bins {
            let r = 4096 * i;
            put(&mut b, r + 32, -16, b"lf");
            put(&mut b, r + 48, -4048, b"xyz");
        }
        seal(&mut b);
        b
    }
    fn check(b: &[u8]) -> Cells {
        let c = inspect(b, "t", "00", true).unwrap();
        assert_eq!(c.walked_bytes + c.gap_bytes, c.walk_end, "pokrycie {c:?}");
        c
    }
    fn codes(c: &Cells) -> Vec<&'static str> {
        c.findings.iter().map(|f| f.code).collect()
    }

    #[test]
    fn complete_walk_counts_cells() {
        let c = check(&sample(2));
        assert_eq!(c.state, "complete", "{:?}", c.findings);
        assert_eq!(c.header_state, "clean");
        assert_eq!((c.bins, c.cells_allocated, c.cells_free), (2, 4, 1));
        assert_eq!(
            (c.bytes_allocated, c.bytes_free),
            (96 + 32 + 16 + 4048, 3936)
        );
        let s: Vec<_> = c.signatures.iter().map(|(k, v)| (*k, *v)).collect();
        assert_eq!(s, [("data", 1), ("lf", 1), ("nk", 1), ("vk", 1)]);
        assert_eq!(c.root.state, "ok");
        assert!(c.root.hive_entry);
        assert_eq!(c.root.flags.as_deref(), Some("002c"));
        assert!(c.gaps.is_empty());
        let lines: String = c
            .cell_list
            .as_ref()
            .unwrap()
            .iter()
            .map(Cell::line)
            .collect();
        assert!(lines.starts_with("32\t96\ta\tnk\n128\t32\ta\tvk\n160\t3936\tf\tdata\n"));
        assert_eq!(c.cells_sha256, crate::hash(lines.as_bytes()));
        assert!(
            inspect(&sample(2), "t", "00", false)
                .unwrap()
                .cell_list
                .is_none()
        );
    }

    #[test]
    fn zero_size_stops_only_its_bin() {
        let mut b = sample(3);
        put(&mut b, 4096 + 48, 0, b"");
        let c = check(&b);
        assert_eq!(c.state, "stopped");
        assert_eq!(codes(&c), ["cell_zero_size"]);
        assert_eq!(c.findings[0].offset, Some(4144));
        assert_eq!(
            c.gaps,
            [Gap {
                offset: 4144,
                length: 4096 - 48,
                reason: "cell_zero_size"
            }]
        );
        // The third bin is walked again after the stop in the second.
        let bins = c.bin_list.as_ref().unwrap();
        assert_eq!(bins[1].stopped, Some("cell_zero_size"));
        assert_eq!(
            (bins[1].cells, bins[2].cells, bins[2].stopped),
            (1, 2, None)
        );
        assert_eq!(c.cells_allocated, 2 + 1 + 2);
    }

    #[test]
    fn cell_crossing_bin_end_stops_its_bin() {
        let mut b = sample(2);
        put(&mut b, 160, 4096 - 160 + 8, b"");
        let c = check(&b);
        assert_eq!(codes(&c), ["cell_out_of_bin"]);
        assert_eq!(c.gaps[0].offset, 160);
        assert_eq!(c.bin_list.as_ref().unwrap()[1].cells, 2);
        // Allocated with the smallest negative size: also out of the bin.
        put(&mut b, 160, i32::MIN, b"");
        assert_eq!(codes(&check(&b)), ["cell_out_of_bin"]);
    }

    #[test]
    fn unaligned_size_stops_its_bin() {
        let mut b = sample(1);
        put(&mut b, 128, -36, b"vk");
        let c = check(&b);
        assert_eq!(codes(&c), ["cell_unaligned"]);
        assert_eq!(c.cells_allocated, 1);
        assert_eq!(c.gaps[0].length, 4096 - 128);
    }

    #[test]
    fn broken_bin_header_stops_the_walk() {
        let mut b = sample(3);
        b[BASE + 4096..BASE + 4100].copy_from_slice(b"hbix");
        let c = check(&b);
        assert_eq!(codes(&c), ["bin_signature"]);
        assert_eq!(
            (c.bins, c.gaps[0].offset, c.gaps[0].length),
            (1, 4096, 8192)
        );
        let mut b = sample(3);
        bin(&mut b, 4096, 4000);
        assert_eq!(codes(&check(&b)), ["bin_size"]);
        let mut b = sample(2);
        bin(&mut b, 4096, 8192);
        assert_eq!(codes(&check(&b)), ["bin_size"]);
    }

    #[test]
    fn wrong_bin_offset_is_noted_and_walked() {
        let mut b = sample(2);
        b[BASE + 4100..BASE + 4104].copy_from_slice(&0u32.to_le_bytes());
        let c = check(&b);
        assert_eq!(codes(&c), ["bin_offset"]);
        assert_eq!(c.cells_allocated, 4);
    }

    #[test]
    fn truncated_copy_walks_what_is_there() {
        let b = sample(2);
        let cut = &b[..BASE + 4096 + 1024];
        let c = check(cut);
        assert_eq!(codes(&c), ["truncated", "cell_cut"]);
        assert_eq!(c.walk_end, 5120);
        assert_eq!(c.gaps[0].offset, 4096 + 48);
        let c = check(&b[..BASE + 4096 + 16]);
        assert_eq!(codes(&c), ["truncated", "bin_header_cut"]);
        assert_eq!(c.bins, 1);
    }

    #[test]
    fn references_are_resolved_with_reasons() {
        let mut b = sample(3);
        put(&mut b, 8192 + 48, 0, b"");
        seal(&mut b);
        let w = walk(&b);
        assert_eq!(w.resolve(32).unwrap().signature, "nk");
        assert_eq!(w.resolve(160), Err(RefError::Free));
        assert_eq!(w.resolve(40), Err(RefError::NotCellStart));
        assert_eq!(w.resolve(4096), Err(RefError::NotCellStart));
        assert_eq!(w.resolve(8192 + 64), Err(RefError::InGap));
        assert_eq!(w.resolve(3 * 4096), Err(RefError::OutOfData));
        assert_eq!(w.resolve(NONE), Err(RefError::OutOfData));
        assert_eq!(Walk::data(&b, w.resolve(128).unwrap()), {
            let a = BASE + 132;
            &b[a..a + 28]
        });
    }

    #[test]
    fn root_problems_are_findings() {
        for (root, code, state) in [
            (128, "root_not_nk", "not_nk"),
            (160, "root_reference", "free"),
            (40, "root_reference", "not_cell_start"),
        ] {
            let mut b = sample(1);
            b[36..40].copy_from_slice(&u32::to_le_bytes(root));
            seal(&mut b);
            let c = check(&b);
            assert_eq!((codes(&c), c.root.state.as_str()), (vec![code], state));
        }
        let mut b = sample(1);
        put(&mut b, 32, -96, b"nk\x20\x00");
        let c = check(&b);
        assert_eq!(codes(&c), ["root_not_entry"]);
        assert!(!c.root.hive_entry);
    }

    #[test]
    fn findings_are_capped() {
        let n = MAX_FINDINGS as u32 + 5;
        let mut b = hive(4096 * n);
        for i in 0..n {
            bin(&mut b, 4096 * i, 4096);
            b[BASE + 4096 * i as usize + 4..][..4].fill(0xee);
            put(&mut b, 4096 * i + 32, 4064, b"");
        }
        put(&mut b, 32, -96, b"nk\x2c\x00");
        put(&mut b, 128, 4096 - 128, b"");
        seal(&mut b);
        let c = check(&b);
        assert_eq!(c.findings.len(), MAX_FINDINGS);
        assert_eq!(c.findings_dropped, 5);
        assert_eq!(c.state, "stopped");
        assert_eq!(c.bins, u64::from(n));
    }

    #[test]
    fn foreign_file_is_refused() {
        let mut b = sample(1);
        b[0] = b'R';
        assert!(inspect(&b, "t", "00", false).is_err());
        assert!(inspect(&b[..100], "t", "00", false).is_err());
    }

    #[test]
    fn read_matches_inspect() {
        let dir = std::env::temp_dir().join(format!("difiro-cells-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("gałąź.dat");
        let b = sample(2);
        std::fs::write(&path, &b).unwrap();
        let r = read(&path, false);
        std::fs::remove_dir_all(&dir).unwrap();
        let r = r.unwrap();
        assert_eq!(r.sha256, crate::hash(&b));
        assert_eq!(r.cells_sha256, check(&b).cells_sha256);
    }
}
