//! JL-02. Strict reader of a compound file ([MS-CFB]) that lists every
//! directory entry and, for each stream, the sector chain behind it. A
//! stream gets the state "complete" and a SHA-256 only when its whole chain
//! was followed to ENDOFCHAIN, every sector lies inside the file and no
//! sector is used twice. Anything else is "broken" with the reason, and the
//! container as a whole is then "incomplete": a damaged chain never yields a
//! full result.
use crate::lnk::header::{Finding, Time, guid};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};

pub const SCHEMA: &str = "difiro.jl-streams/1";
pub const SIGNATURE: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

const MAXREGSECT: u32 = 0xFFFF_FFFA;
const DIFSECT: u32 = 0xFFFF_FFFC;
const FATSECT: u32 = 0xFFFF_FFFD;
const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
const FREESECT: u32 = 0xFFFF_FFFF;
const NOSTREAM: u32 = 0xFFFF_FFFF;
const MAXREGSID: u32 = 0xFFFF_FFFA;
/// [MS-CFB] 2.2: the mini stream cutoff MUST be 4096 bytes.
const MINI_CUTOFF: u64 = 0x1000;
const MINI_SECTOR: u64 = 64;
const ENTRY: usize = 128;

#[derive(Serialize, PartialEq, Debug)]
pub struct Header {
    pub minor_version: u16,
    pub major_version: u16,
    pub sector_size: u32,
    pub mini_sector_size: u32,
    pub directory_sectors: u32,
    /// Number of FAT sectors the header declares.
    pub fat_sectors_declared: u32,
    /// Number of FAT sectors actually found through the DIFAT.
    pub fat_sectors_read: u32,
    pub first_directory_sector: u32,
    pub transaction_signature: u32,
    pub mini_stream_cutoff: u32,
    pub first_mini_fat_sector: u32,
    pub mini_fat_sectors: u32,
    pub first_difat_sector: u32,
    pub difat_sectors_declared: u32,
    pub difat_sectors_read: u32,
}

/// Sector chain of one stream (or of the directory, mini FAT or mini stream).
#[derive(Serialize, PartialEq, Debug, Clone)]
pub struct Chain {
    /// "fat" (sectors of the file) or "mini" (64-byte mini sectors inside the
    /// mini stream).
    pub storage: &'static str,
    /// "complete" or "broken".
    pub state: &'static str,
    /// Why the chain is broken: chain_too_short, chain_too_long, cycle,
    /// free_sector, special_sector, sector_beyond_file, fat_missing,
    /// mini_stream_broken, mini_fat_missing, sector_shared.
    pub reason: Option<&'static str>,
    pub sectors_needed: u64,
    pub sectors_read: u64,
    /// Sector numbers in chain order; listed with `--sectors`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sectors: Option<Vec<u32>>,
    /// File offset of the first sector, for a link to the bytes (JL-08).
    pub first_offset: Option<u64>,
    /// Only for a complete chain.
    pub sha256: Option<String>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Entry {
    pub id: u32,
    /// Offset of the 128-byte entry in the file.
    pub offset: u64,
    pub name: String,
    /// "unused", "storage", "stream", "root" or "invalid".
    pub object_type: &'static str,
    pub object_type_raw: u8,
    pub color: u8,
    pub left: Option<u32>,
    pub right: Option<u32>,
    pub child: Option<u32>,
    pub clsid: String,
    pub state_bits: u32,
    pub created: Time,
    pub modified: Time,
    pub start_sector: u32,
    pub size: u64,
    /// Reached from the root through the red-black trees; an entry that is
    /// in use but not reached is an orphan.
    pub reachable: bool,
    /// Path from the root, e.g. "DestList" or "Storage/Stream"; None for an
    /// orphan.
    pub path: Option<String>,
    /// Chain for a stream and for the root (the mini stream).
    pub chain: Option<Chain>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Container {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub size: u64,
    pub header: Header,
    /// Sectors of the file after the header (a partial last sector counts).
    pub sectors_in_file: u64,
    pub directory: Chain,
    pub mini_fat: Option<Chain>,
    pub entries: Vec<Entry>,
    pub streams_total: u32,
    pub streams_complete: u32,
    /// "complete" or "incomplete".
    pub state: &'static str,
    pub findings: Vec<Finding>,
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().expect("4 bytes"))
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().expect("8 bytes"))
}

fn anomaly(f: &mut Vec<Finding>, code: &'static str, text: String) {
    f.push(Finding {
        kind: "anomaly",
        code,
        text,
    });
}
fn info(f: &mut Vec<Finding>, code: &'static str, text: String) {
    f.push(Finding {
        kind: "info",
        code,
        text,
    });
}

/// Why a copy is not read at all.
pub fn reject(code: &str, text: &str) -> crate::Error {
    crate::Error::Invalid(format!("JL [{code}]: {text}"))
}

/// The file bytes with the sector geometry.
struct Geometry<'a> {
    data: &'a [u8],
    shift: u32,
}

impl Geometry<'_> {
    fn size(&self) -> u64 {
        1u64 << self.shift
    }
    fn offset(&self, n: u32) -> u64 {
        (u64::from(n) + 1) << self.shift
    }
    /// Bytes of sector `n` that are present in the file (a partial last
    /// sector gives fewer bytes).
    fn sector(&self, n: u32) -> Option<&[u8]> {
        let start = usize::try_from(self.offset(n)).ok()?;
        if start >= self.data.len() {
            return None;
        }
        let end = (start + self.size() as usize).min(self.data.len());
        Some(&self.data[start..end])
    }
}

/// Follows a chain through `next`. `needed` None reads until ENDOFCHAIN
/// (the directory); otherwise the chain must hold exactly `needed` sectors.
fn walk(
    storage: &'static str,
    start: u32,
    needed: Option<u64>,
    limit: u64,
    next: &dyn Fn(u32) -> Option<u32>,
    present: &dyn Fn(u32) -> bool,
) -> (Chain, Vec<u32>) {
    let mut sectors = Vec::new();
    let mut seen = HashSet::new();
    let mut cur = start;
    let broken = |reason, sectors: &Vec<u32>| Chain {
        storage,
        state: "broken",
        reason: Some(reason),
        sectors_needed: needed.unwrap_or(sectors.len() as u64),
        sectors_read: sectors.len() as u64,
        sectors: None,
        first_offset: None,
        sha256: None,
    };
    if needed == Some(0) {
        return (
            Chain {
                storage,
                state: "complete",
                reason: None,
                sectors_needed: 0,
                sectors_read: 0,
                sectors: None,
                first_offset: None,
                sha256: None,
            },
            sectors,
        );
    }
    loop {
        if needed.is_some_and(|n| sectors.len() as u64 == n) {
            if cur != ENDOFCHAIN {
                return (broken("chain_too_long", &sectors), sectors);
            }
            break;
        }
        match cur {
            ENDOFCHAIN if needed.is_none() => break,
            ENDOFCHAIN => return (broken("chain_too_short", &sectors), sectors),
            FREESECT => return (broken("free_sector", &sectors), sectors),
            c if c > MAXREGSECT => return (broken("special_sector", &sectors), sectors),
            _ => {}
        }
        if !seen.insert(cur) {
            return (broken("cycle", &sectors), sectors);
        }
        if !present(cur) {
            return (broken("sector_beyond_file", &sectors), sectors);
        }
        sectors.push(cur);
        if sectors.len() as u64 > limit {
            return (broken("cycle", &sectors), sectors);
        }
        match next(cur) {
            Some(n) => cur = n,
            None => return (broken("fat_missing", &sectors), sectors),
        }
    }
    let n = sectors.len() as u64;
    (
        Chain {
            storage,
            state: "complete",
            reason: None,
            sectors_needed: needed.unwrap_or(n),
            sectors_read: n,
            sectors: None,
            first_offset: None,
            sha256: None,
        },
        sectors,
    )
}

/// Parsed container with the sector lists kept for later readers.
pub struct Parsed {
    pub container: Container,
    /// Sector lists of entries by id (FAT or mini sectors).
    lists: BTreeMap<u32, Vec<u32>>,
    data_shift: u32,
    mini_stream: Vec<u8>,
}

impl Parsed {
    /// Bytes of a stream whose chain is complete.
    pub fn stream(&self, data: &[u8], id: u32) -> Option<Vec<u8>> {
        let e = self.container.entries.get(id as usize)?;
        let chain = e.chain.as_ref()?;
        if chain.state != "complete" || e.object_type != "stream" {
            return None;
        }
        let list = self.lists.get(&id)?;
        stream_bytes(
            data,
            self.data_shift,
            &self.mini_stream,
            chain,
            list,
            e.size,
        )
    }
    /// Keeps the sector numbers in the result (`--sectors`).
    pub fn with_sectors(mut self) -> Container {
        for e in &mut self.container.entries {
            if let (Some(c), Some(l)) = (e.chain.as_mut(), self.lists.get(&e.id)) {
                c.sectors = Some(l.clone());
            }
        }
        self.container
    }
}

fn stream_bytes(
    data: &[u8],
    shift: u32,
    mini: &[u8],
    chain: &Chain,
    list: &[u32],
    size: u64,
) -> Option<Vec<u8>> {
    let (unit, src_mini) = match chain.storage {
        "mini" => (MINI_SECTOR, true),
        _ => (1u64 << shift, false),
    };
    let mut out = Vec::with_capacity(size as usize);
    for &n in list {
        let want = (size - out.len() as u64).min(unit) as usize;
        let start = if src_mini {
            u64::from(n) * MINI_SECTOR
        } else {
            (u64::from(n) + 1) << shift
        } as usize;
        let src = if src_mini { mini } else { data };
        out.extend_from_slice(src.get(start..start.checked_add(want)?)?);
    }
    (out.len() as u64 == size).then_some(out)
}

/// Reads the copy at `path` and lists its streams.
pub fn read(path: &std::path::Path) -> crate::Result<Parsed> {
    let l = super::load(path)?;
    parse(&l.bytes, path.display().to_string(), l.sha256)
}

pub fn parse(data: &[u8], source: String, sha256: String) -> crate::Result<Parsed> {
    parse_bounded(data, source, sha256, usize::MAX)
}

/// A caller with a small, known directory can bound path expansion before
/// the tree walk. Limit the total declared stream work in that mode, too.
pub(crate) fn parse_bounded(
    data: &[u8],
    source: String,
    sha256: String,
    max_entries: usize,
) -> crate::Result<Parsed> {
    let mut f = Vec::new();
    if data.len() < 512 {
        return Err(if data.starts_with(&SIGNATURE) {
            reject(
                "cfb_header_cut",
                "the file ends before the end of the 512 B header",
            )
        } else {
            reject(
                "not_cfb",
                "compound file signature D0 CF 11 E0 A1 B1 1A E1 missing",
            )
        });
    }
    if data[..8] != SIGNATURE {
        return Err(reject(
            "not_cfb",
            "compound file signature D0 CF 11 E0 A1 B1 1A E1 missing",
        ));
    }
    if data[8..24].iter().any(|&b| b != 0) {
        anomaly(&mut f, "header_clsid", "header CLSID is not zero".into());
    }
    let minor = u16_at(data, 24);
    let major = u16_at(data, 26);
    if minor != 0x3E {
        info(
            &mut f,
            "minor_version",
            format!("minor version {minor:#06x}, expected 0x003E"),
        );
    }
    if u16_at(data, 28) != 0xFFFE {
        return Err(reject("cfb_byte_order", "byte order mark is not 0xFFFE"));
    }
    let shift = u32::from(u16_at(data, 30));
    match (major, shift) {
        (3, 9) | (4, 12) => {}
        (3 | 4, _) => {
            return Err(reject(
                "cfb_sector_shift",
                &format!("version {major} does not allow sector shift {shift}"),
            ));
        }
        _ => {
            return Err(reject(
                "cfb_version",
                &format!("major version {major}, supported 3 and 4"),
            ));
        }
    }
    if u16_at(data, 32) != 6 {
        return Err(reject(
            "cfb_mini_shift",
            "mini sector shift is not 6 (64 B)",
        ));
    }
    if data[34..40].iter().any(|&b| b != 0) {
        anomaly(
            &mut f,
            "header_reserved",
            "reserved field is not zero".into(),
        );
    }
    let g = Geometry { data, shift };
    let ss = g.size();
    if (data.len() as u64) < ss {
        return Err(reject(
            "cfb_header_cut",
            &format!("version 4 file ends before the end of the {ss} B header"),
        ));
    }
    if major == 4 && data[512..4096].iter().any(|&b| b != 0) {
        anomaly(
            &mut f,
            "header_tail",
            "the rest of the version 4 header after 512 B is not zero".into(),
        );
    }
    let dir_sectors = u32_at(data, 40);
    if major == 3 && dir_sectors != 0 {
        anomaly(
            &mut f,
            "directory_sectors_v3",
            format!("version 3 declares {dir_sectors} directory sectors, required 0"),
        );
    }
    let cutoff = u32_at(data, 56);
    if u64::from(cutoff) != MINI_CUTOFF {
        anomaly(
            &mut f,
            "mini_cutoff",
            format!("mini stream cutoff {cutoff} B, required 4096 B; 4096 used"),
        );
    }
    let body = data.len() as u64 - ss;
    let sectors_in_file = body.div_ceil(ss);
    if !body.is_multiple_of(ss) {
        info(
            &mut f,
            "partial_last_sector",
            format!(
                "the file does not end on a sector boundary ({} B excess)",
                body % ss
            ),
        );
    }
    let present = |n: u32| u64::from(n) < sectors_in_file;

    // FAT sector numbers from the header DIFAT and the DIFAT chain.
    let fat_declared = u32_at(data, 44);
    let difat_first = u32_at(data, 68);
    let difat_declared = u32_at(data, 72);
    let mut fat_list: Vec<u32> = Vec::new();
    let mut free_seen = false;
    let mut push_difat = |v: u32, f: &mut Vec<Finding>, fat_list: &mut Vec<u32>| {
        if v == FREESECT {
            free_seen = true;
        } else if free_seen {
            anomaly(
                f,
                "difat_after_free",
                format!("DIFAT entry {v} after a free entry"),
            );
        } else {
            fat_list.push(v);
        }
    };
    for i in 0..109 {
        push_difat(u32_at(data, 76 + i * 4), &mut f, &mut fat_list);
    }
    let per_difat = (ss / 4 - 1) as usize;
    let mut difat_read = 0u32;
    let mut difat_sectors = Vec::new();
    let mut cur = difat_first;
    let mut seen = HashSet::new();
    while cur != ENDOFCHAIN && !(cur == FREESECT && difat_declared == 0) {
        if difat_read >= difat_declared {
            anomaly(
                &mut f,
                "difat_chain_long",
                format!("DIFAT chain longer than the declared {difat_declared} sectors"),
            );
            break;
        }
        if cur > MAXREGSECT || !present(cur) || !seen.insert(cur) {
            anomaly(
                &mut f,
                "difat_chain_broken",
                format!("DIFAT chain broken at sector {cur:#x}"),
            );
            break;
        }
        let s = g.sector(cur).expect("present");
        if s.len() < ss as usize {
            anomaly(
                &mut f,
                "difat_chain_broken",
                "truncated DIFAT sector".into(),
            );
            break;
        }
        difat_sectors.push(cur);
        difat_read += 1;
        for i in 0..per_difat {
            push_difat(u32_at(s, i * 4), &mut f, &mut fat_list);
        }
        cur = u32_at(s, per_difat * 4);
    }
    if difat_read < difat_declared {
        anomaly(
            &mut f,
            "difat_count",
            format!("the header declares {difat_declared} DIFAT sectors, read {difat_read}"),
        );
    }
    if fat_list.len() as u64 != u64::from(fat_declared) {
        anomaly(
            &mut f,
            "fat_count",
            format!(
                "the header declares {fat_declared} FAT sectors, DIFAT points to {}",
                fat_list.len()
            ),
        );
    }
    let per_fat = (ss / 4) as usize;
    let mut fat: Vec<Option<u32>> = Vec::with_capacity(fat_list.len() * per_fat);
    for &s in &fat_list {
        match g
            .sector(s)
            .filter(|b| b.len() == ss as usize && s <= MAXREGSECT)
        {
            Some(b) => fat.extend((0..per_fat).map(|i| Some(u32_at(b, i * 4)))),
            None => {
                anomaly(
                    &mut f,
                    "fat_sector_missing",
                    format!("FAT sector {s:#x} outside the file"),
                );
                fat.extend(std::iter::repeat_n(None, per_fat));
            }
        }
    }
    let next = |n: u32| fat.get(n as usize).copied().flatten();
    for &s in &fat_list {
        if next(s).is_some_and(|v| v != FATSECT) {
            anomaly(
                &mut f,
                "fat_not_marked",
                format!("FAT sector {s:#x} is not marked FATSECT in the FAT"),
            );
        }
    }
    for &s in &difat_sectors {
        if next(s).is_some_and(|v| v != DIFSECT) {
            anomaly(
                &mut f,
                "difat_not_marked",
                format!("DIFAT sector {s:#x} is not marked DIFSECT in the FAT"),
            );
        }
    }
    let limit = sectors_in_file;

    // Directory.
    let dir_first = u32_at(data, 48);
    let (mut directory, dir_list) = walk("fat", dir_first, None, limit, &next, &present);
    directory.first_offset = dir_list.first().map(|&s| g.offset(s));
    if directory.state != "complete" {
        anomaly(
            &mut f,
            "directory_chain",
            format!(
                "directory chain broken ({}), read {} sectors",
                directory.reason.unwrap_or("-"),
                directory.sectors_read
            ),
        );
    }
    if major == 4 && directory.sectors_read != u64::from(dir_sectors) {
        anomaly(
            &mut f,
            "directory_sectors_v4",
            format!(
                "the header declares {dir_sectors} directory sectors, the chain has {}",
                directory.sectors_read
            ),
        );
    }
    if dir_list.len() > max_entries / (ss as usize / ENTRY) {
        return Err(reject("directory_limit", "too many directory entries"));
    }
    let mut entries = Vec::new();
    for &s in &dir_list {
        let b = g.sector(s).expect("present");
        for k in 0..b.len() / ENTRY {
            let id = entries.len() as u32;
            let e = &b[k * ENTRY..(k + 1) * ENTRY];
            entries.push(entry(
                id,
                g.offset(s) + (k * ENTRY) as u64,
                e,
                major,
                &mut f,
            ));
        }
    }
    if entries.first().is_none_or(|e| e.object_type != "root") {
        return Err(reject(
            "cfb_no_root",
            "the first directory entry is not the root entry (Root Entry)",
        ));
    }

    if max_entries != usize::MAX {
        let mut budget = data.len() as u64;
        for e in entries.iter().filter(|e| e.object_type == "stream") {
            budget = budget.checked_sub(e.size).ok_or_else(|| {
                reject(
                    "stream_budget",
                    "total stream length exceeds the size of the copy",
                )
            })?;
        }
    }

    // Tree from the root.
    tree(&mut entries, &mut f);

    // Mini stream (root chain) and mini FAT.
    let root_size = entries[0].size;
    let (mut root_chain, root_list) = walk(
        "fat",
        entries[0].start_sector,
        Some(root_size.div_ceil(ss)),
        limit,
        &next,
        &present,
    );
    let mini_stream = if root_chain.state == "complete" {
        stream_bytes(data, shift, &[], &root_chain, &root_list, root_size)
    } else {
        None
    };
    if root_chain.state == "complete" && mini_stream.is_none() {
        root_chain.state = "broken";
        root_chain.reason = Some("sector_beyond_file");
    }
    let mut lists = BTreeMap::new();
    let mut fat_owner: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for &s in &root_list {
        fat_owner.entry(s).or_default().push(0);
    }
    root_chain.first_offset = root_list.first().map(|&s| g.offset(s));
    let mini_first = u32_at(data, 60);
    let mini_count = u32_at(data, 64);
    let (mini_fat_chain, minifat) = if mini_count == 0 && mini_first == ENDOFCHAIN {
        (None, Some(Vec::new()))
    } else {
        let (mut c, l) = walk(
            "fat",
            mini_first,
            Some(u64::from(mini_count)),
            limit,
            &next,
            &present,
        );
        c.first_offset = l.first().map(|&s| g.offset(s));
        let table = (c.state == "complete").then(|| {
            l.iter()
                .flat_map(|&s| {
                    let b = g.sector(s).expect("present");
                    (0..b.len() / 4)
                        .map(|i| u32_at(b, i * 4))
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        });
        if c.state != "complete" {
            anomaly(
                &mut f,
                "mini_fat_chain",
                format!("mini FAT chain broken ({})", c.reason.unwrap_or("-")),
            );
        }
        (Some(c), table)
    };
    lists.insert(0, root_list);
    entries[0].chain = Some(root_chain);
    let mini_len = mini_stream.as_ref().map_or(0, |m| m.len() as u64);
    let mini_ok = mini_stream.is_some();
    let mini_bytes = mini_stream.unwrap_or_default();

    // Streams.
    let mut mini_owner: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for e in entries.iter_mut().skip(1) {
        if e.object_type != "stream" {
            continue;
        }
        let (mut c, l) = if e.size < MINI_CUTOFF {
            let needed = e.size.div_ceil(MINI_SECTOR);
            match (&minifat, mini_ok) {
                (Some(t), true) => {
                    let nx = |n: u32| t.get(n as usize).copied();
                    let pr = |n: u32| (u64::from(n) + 1) * MINI_SECTOR <= mini_len;
                    walk("mini", e.start_sector, Some(needed), limit * 64, &nx, &pr)
                }
                _ if needed == 0 => walk("mini", e.start_sector, Some(0), 0, &|_| None, &|_| false),
                (None, _) => (
                    Chain {
                        storage: "mini",
                        state: "broken",
                        reason: Some("mini_fat_missing"),
                        sectors_needed: needed,
                        sectors_read: 0,
                        sectors: None,
                        first_offset: None,
                        sha256: None,
                    },
                    Vec::new(),
                ),
                (Some(_), false) => (
                    Chain {
                        storage: "mini",
                        state: "broken",
                        reason: Some("mini_stream_broken"),
                        sectors_needed: needed,
                        sectors_read: 0,
                        sectors: None,
                        first_offset: None,
                        sha256: None,
                    },
                    Vec::new(),
                ),
            }
        } else {
            walk(
                "fat",
                e.start_sector,
                Some(e.size.div_ceil(ss)),
                limit,
                &next,
                &present,
            )
        };
        if c.storage == "mini" {
            for &s in &l {
                mini_owner.entry(s).or_default().push(e.id);
            }
            c.first_offset = l.first().and_then(|&s| {
                let at = u64::from(s) * MINI_SECTOR;
                let root = lists.get(&0)?;
                let fs = *root.get((at / ss) as usize)?;
                Some(g.offset(fs) + at % ss)
            });
        } else {
            for &s in &l {
                fat_owner.entry(s).or_default().push(e.id);
            }
            c.first_offset = l.first().map(|&s| g.offset(s));
        }
        if e.size == 0 && e.start_sector != ENDOFCHAIN {
            info(
                &mut f,
                "empty_stream_start",
                format!(
                    "empty stream {} has start sector {:#x} instead of ENDOFCHAIN",
                    e.id, e.start_sector
                ),
            );
        }
        lists.insert(e.id, l);
        e.chain = Some(c);
    }
    // A sector used by two chains belongs to neither with certainty.
    let mut shared = HashSet::new();
    for (what, owners) in [("FAT", &fat_owner), ("mini", &mini_owner)] {
        for (s, ids) in owners {
            if ids.len() > 1 {
                anomaly(
                    &mut f,
                    "sector_shared",
                    format!("{what} sector {s:#x} belongs to the chains of entries {ids:?}"),
                );
                shared.extend(ids.iter().copied());
            }
        }
    }
    for e in &mut entries {
        if let Some(c) = e.chain.as_mut()
            && shared.contains(&e.id)
            && c.state == "complete"
        {
            c.state = "broken";
            c.reason = Some("sector_shared");
        }
    }
    // Hashes of complete streams.
    for e in &mut entries {
        if e.object_type != "stream" {
            continue;
        }
        let Some(c) = e.chain.as_mut() else { continue };
        if c.state != "complete" {
            anomaly(
                &mut f,
                "stream_chain_broken",
                format!(
                    "stream {} ({}) has a damaged chain: {}, {} of {} sectors",
                    e.id,
                    e.name,
                    c.reason.unwrap_or("-"),
                    c.sectors_read,
                    c.sectors_needed
                ),
            );
            continue;
        }
        let l = lists.get(&e.id).expect("listed");
        match stream_bytes(data, shift, &mini_bytes, c, l, e.size) {
            Some(b) => c.sha256 = Some(format!("{:x}", Sha256::digest(&b))),
            None => {
                c.state = "broken";
                c.reason = Some("sector_beyond_file");
            }
        }
    }
    let streams: Vec<&Entry> = entries
        .iter()
        .filter(|e| e.object_type == "stream")
        .collect();
    let streams_total = streams.len() as u32;
    let streams_complete = streams
        .iter()
        .filter(|e| e.chain.as_ref().is_some_and(|c| c.state == "complete"))
        .count() as u32;
    let root_ok = entries[0]
        .chain
        .as_ref()
        .is_some_and(|c| c.state == "complete");
    if !root_ok {
        anomaly(
            &mut f,
            "mini_stream_chain",
            "the mini stream chain (root entry) is damaged".into(),
        );
    }
    let state = if directory.state == "complete"
        && streams_complete == streams_total
        && root_ok
        && mini_fat_chain
            .as_ref()
            .is_none_or(|c| c.state == "complete")
        && !f.iter().any(|x| {
            matches!(
                x.code,
                "difat_chain_broken"
                    | "difat_count"
                    | "fat_count"
                    | "fat_sector_missing"
                    | "tree_cycle"
                    | "bad_sibling_id"
            )
        }) {
        "complete"
    } else {
        "incomplete"
    };
    let header = Header {
        minor_version: minor,
        major_version: major,
        sector_size: ss as u32,
        mini_sector_size: MINI_SECTOR as u32,
        directory_sectors: dir_sectors,
        fat_sectors_declared: fat_declared,
        fat_sectors_read: fat_list.len() as u32,
        first_directory_sector: dir_first,
        transaction_signature: u32_at(data, 52),
        mini_stream_cutoff: cutoff,
        first_mini_fat_sector: mini_first,
        mini_fat_sectors: mini_count,
        first_difat_sector: difat_first,
        difat_sectors_declared: difat_declared,
        difat_sectors_read: difat_read,
    };
    Ok(Parsed {
        container: Container {
            schema: SCHEMA,
            source,
            sha256,
            size: data.len() as u64,
            header,
            sectors_in_file,
            directory,
            mini_fat: mini_fat_chain,
            entries,
            streams_total,
            streams_complete,
            state,
            findings: f,
        },
        lists,
        data_shift: shift,
        mini_stream: mini_bytes,
    })
}

fn sid(v: u32) -> Option<u32> {
    (v != NOSTREAM).then_some(v)
}

fn entry(id: u32, offset: u64, e: &[u8], major: u16, f: &mut Vec<Finding>) -> Entry {
    let raw_type = e[66];
    let object_type = match raw_type {
        0 => "unused",
        1 => "storage",
        2 => "stream",
        5 => "root",
        _ => "invalid",
    };
    let name_len = u16_at(e, 64) as usize;
    let mut name = String::new();
    if object_type != "unused" {
        if object_type == "invalid" {
            anomaly(
                f,
                "entry_type",
                format!("entry {id}: unknown object type {raw_type}"),
            );
        }
        if name_len > 64 || !name_len.is_multiple_of(2) || name_len < 2 {
            anomaly(
                f,
                "entry_name_length",
                format!("entry {id}: name length {name_len} B outside the even range 2–64"),
            );
        }
        let units: Vec<u16> = (0..name_len.min(64) / 2)
            .map(|i| u16_at(e, i * 2))
            .collect();
        let (body, nul) = match units.split_last() {
            Some((&0, body)) => (body, true),
            _ => (&units[..], false),
        };
        if !nul && name_len >= 2 {
            anomaly(
                f,
                "entry_name_nul",
                format!("entry {id}: name does not end with a NUL character"),
            );
        }
        name = char::decode_utf16(body.iter().copied())
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        if name.contains(['/', '\\', ':', '!']) {
            anomaly(
                f,
                "entry_name_chars",
                format!("entry {id}: name contains a disallowed character / \\ : !"),
            );
        }
        if e[67] > 1 {
            anomaly(
                f,
                "entry_color",
                format!("entry {id}: color {} outside 0–1", e[67]),
            );
        }
    }
    let mut size = u64_at(e, 120);
    if major == 3 && size >> 32 != 0 {
        info(
            f,
            "size_high_bits_ignored",
            format!("entry {id}: upper 32 bits of size ignored in version 3"),
        );
        size &= 0xFFFF_FFFF;
    }
    Entry {
        id,
        offset,
        name,
        object_type,
        object_type_raw: raw_type,
        color: e[67],
        left: sid(u32_at(e, 68)),
        right: sid(u32_at(e, 72)),
        child: sid(u32_at(e, 76)),
        clsid: guid(&e[80..96]),
        state_bits: u32_at(e, 96),
        created: Time::new(u64_at(e, 100)),
        modified: Time::new(u64_at(e, 108)),
        start_sector: u32_at(e, 116),
        size,
        reachable: false,
        path: None,
        chain: None,
    }
}

/// Walks the red-black trees from the root, marks reachable entries and
/// gives them paths. Cycles and bad ids are findings; orphans are listed.
fn tree(entries: &mut [Entry], f: &mut Vec<Finding>) {
    let n = entries.len() as u32;
    let mut seen = HashSet::new();
    seen.insert(0u32);
    entries[0].reachable = true;
    // (entry id, parent path)
    let mut stack: Vec<(u32, String)> = Vec::new();
    if let Some(c) = entries[0].child {
        stack.push((c, String::new()));
    }
    let mut names: HashSet<(String, String)> = HashSet::new();
    let mut cycle = false;
    while let Some((id, parent)) = stack.pop() {
        if id > MAXREGSID || id >= n {
            anomaly(
                f,
                "bad_sibling_id",
                format!("reference to entry {id:#x} outside the directory ({n} entries)"),
            );
            continue;
        }
        if !seen.insert(id) {
            if !cycle {
                anomaly(
                    f,
                    "tree_cycle",
                    format!("entry {id} reached a second time: loop in the directory tree"),
                );
            }
            cycle = true;
            continue;
        }
        let e = &mut entries[id as usize];
        if matches!(e.object_type, "unused" | "root") {
            anomaly(
                f,
                "tree_bad_member",
                format!("the tree points to entry {id} of type {}", e.object_type),
            );
            continue;
        }
        e.reachable = true;
        let path = if parent.is_empty() {
            e.name.clone()
        } else {
            format!("{parent}/{}", e.name)
        };
        if !names.insert((parent.clone(), e.name.to_uppercase())) {
            anomaly(
                f,
                "duplicate_name",
                format!("name “{path}” occurs twice in one storage"),
            );
        }
        e.path = Some(path.clone());
        for s in [e.left, e.right].into_iter().flatten() {
            stack.push((s, parent.clone()));
        }
        if let Some(c) = e.child {
            if e.object_type == "storage" {
                stack.push((c, path));
            } else {
                anomaly(
                    f,
                    "stream_with_child",
                    format!("stream {id} has a child entry"),
                );
            }
        }
    }
    for e in entries.iter() {
        if !e.reachable && matches!(e.object_type, "stream" | "storage") {
            info(
                f,
                "orphan_entry",
                format!(
                    "entry {} ({}) is not reachable from the root: remnant or damage",
                    e.id, e.name
                ),
            );
        }
    }
}

/// Synthetic compound files for tests, also of difiro-gui.exe; not called by the program (JL-01, JL-02).
#[doc(hidden)]
pub mod build {
    use super::*;

    pub struct Stream<'a> {
        pub name: &'a str,
        pub data: Vec<u8>,
    }

    fn name_bytes(name: &str) -> ([u8; 64], u16) {
        let mut b = [0u8; 64];
        let units: Vec<u16> = name.encode_utf16().collect();
        for (i, u) in units.iter().enumerate() {
            b[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        (b, ((units.len() + 1) * 2) as u16)
    }

    /// A valid compound file of version `major` (3 or 4) holding `streams`
    /// directly under the root. Streams below 4096 B go to the mini stream.
    /// The directory is a degenerate tree: each stream is the right sibling
    /// of the one before (allowed by [MS-CFB] for readers; colours black).
    pub fn file(major: u16, streams: &[Stream]) -> Vec<u8> {
        let shift: u32 = if major == 4 { 12 } else { 9 };
        let ss = 1usize << shift;
        let mut sectors: Vec<Vec<u8>> = Vec::new();
        let mut fat: Vec<u32> = Vec::new();
        let alloc = |data: &[u8], sectors: &mut Vec<Vec<u8>>, fat: &mut Vec<u32>| -> u32 {
            if data.is_empty() {
                return ENDOFCHAIN;
            }
            let first = sectors.len() as u32;
            let count = data.len().div_ceil(ss);
            for i in 0..count {
                let mut s = data[i * ss..((i + 1) * ss).min(data.len())].to_vec();
                s.resize(ss, 0);
                sectors.push(s);
                fat.push(if i + 1 == count {
                    ENDOFCHAIN
                } else {
                    first + i as u32 + 1
                });
            }
            first
        };
        // Mini stream and mini FAT.
        let mut mini = Vec::new();
        let mut minifat: Vec<u32> = Vec::new();
        let mut starts = Vec::new();
        for s in streams {
            if s.data.len() < MINI_CUTOFF as usize {
                if s.data.is_empty() {
                    starts.push(ENDOFCHAIN);
                    continue;
                }
                let first = minifat.len() as u32;
                let count = s.data.len().div_ceil(64);
                for i in 0..count {
                    let mut c = s.data[i * 64..((i + 1) * 64).min(s.data.len())].to_vec();
                    c.resize(64, 0);
                    mini.extend(c);
                    minifat.push(if i + 1 == count {
                        ENDOFCHAIN
                    } else {
                        first + i as u32 + 1
                    });
                }
                starts.push(first);
            } else {
                starts.push(u32::MAX - 1); // placeholder, set below
            }
        }
        for (i, s) in streams.iter().enumerate() {
            if s.data.len() >= MINI_CUTOFF as usize {
                starts[i] = alloc(&s.data, &mut sectors, &mut fat);
            }
        }
        let mini_start = alloc(&mini, &mut sectors, &mut fat);
        let mut mf_bytes: Vec<u8> = minifat.iter().flat_map(|v| v.to_le_bytes()).collect();
        if !mf_bytes.is_empty() {
            mf_bytes.resize(mf_bytes.len().div_ceil(ss) * ss, 0xFF);
        }
        let mf_count = (mf_bytes.len() / ss) as u32;
        let mf_start = alloc(&mf_bytes, &mut sectors, &mut fat);
        // Directory.
        let mut dir = Vec::new();
        let mut put = |name: &str, t: u8, right: u32, child: u32, start: u32, size: u64| {
            let mut e = [0u8; 128];
            let (nb, nl) = name_bytes(name);
            e[..64].copy_from_slice(&nb);
            e[64..66].copy_from_slice(&nl.to_le_bytes());
            e[66] = t;
            e[67] = 1;
            e[68..72].copy_from_slice(&NOSTREAM.to_le_bytes());
            e[72..76].copy_from_slice(&right.to_le_bytes());
            e[76..80].copy_from_slice(&child.to_le_bytes());
            e[116..120].copy_from_slice(&start.to_le_bytes());
            e[120..128].copy_from_slice(&size.to_le_bytes());
            dir.extend_from_slice(&e);
        };
        let child = if streams.is_empty() { NOSTREAM } else { 1 };
        put(
            "Root Entry",
            5,
            NOSTREAM,
            child,
            mini_start,
            mini.len() as u64,
        );
        for (i, s) in streams.iter().enumerate() {
            let right = if i + 1 < streams.len() {
                i as u32 + 2
            } else {
                NOSTREAM
            };
            put(s.name, 2, right, NOSTREAM, starts[i], s.data.len() as u64);
        }
        dir.resize(dir.len().div_ceil(ss) * ss, 0);
        let dir_count = (dir.len() / ss) as u32;
        let dir_start = alloc(&dir, &mut sectors, &mut fat);
        // FAT sectors: enough to cover all sectors including themselves.
        let per = ss / 4;
        let mut nfat = 1;
        while (sectors.len() + nfat).div_ceil(per) > nfat {
            nfat += 1;
        }
        assert!(nfat <= 109, "test builder covers the header DIFAT only");
        let fat_first = sectors.len() as u32;
        fat.extend(std::iter::repeat_n(FATSECT, nfat));
        fat.resize(nfat * per, FREESECT);
        for k in 0..nfat {
            sectors.push(
                fat[k * per..(k + 1) * per]
                    .iter()
                    .flat_map(|v| v.to_le_bytes())
                    .collect(),
            );
        }
        let mut h = vec![0u8; ss];
        h[..8].copy_from_slice(&SIGNATURE);
        h[24..26].copy_from_slice(&0x3Eu16.to_le_bytes());
        h[26..28].copy_from_slice(&major.to_le_bytes());
        h[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
        h[30..32].copy_from_slice(&(shift as u16).to_le_bytes());
        h[32..34].copy_from_slice(&6u16.to_le_bytes());
        let dsec = if major == 4 { dir_count } else { 0 };
        h[40..44].copy_from_slice(&dsec.to_le_bytes());
        h[44..48].copy_from_slice(&(nfat as u32).to_le_bytes());
        h[48..52].copy_from_slice(&dir_start.to_le_bytes());
        h[56..60].copy_from_slice(&0x1000u32.to_le_bytes());
        h[60..64].copy_from_slice(&mf_start.to_le_bytes());
        h[64..68].copy_from_slice(&mf_count.to_le_bytes());
        h[68..72].copy_from_slice(&ENDOFCHAIN.to_le_bytes());
        for i in 0..109 {
            let v = if i < nfat {
                fat_first + i as u32
            } else {
                FREESECT
            };
            h[76 + i * 4..80 + i * 4].copy_from_slice(&v.to_le_bytes());
        }
        let mut out = h;
        for s in sectors {
            out.extend(s);
        }
        out
    }

    /// Byte offset of FAT entry `n` (header DIFAT only).
    pub fn fat_entry_offset(file: &[u8], n: u32) -> usize {
        let shift = u16_at(file, 30) as u32;
        let per = (1u32 << shift) / 4;
        let fat_sector = u32_at(file, 76 + (n / per) as usize * 4);
        (((fat_sector + 1) << shift) + (n % per) * 4) as usize
    }
}

#[cfg(test)]
mod tests {
    use super::build::{Stream, fat_entry_offset, file};
    use super::*;

    fn parsed(b: &[u8]) -> Parsed {
        parse(b, "t".into(), "x".into()).expect("parsed")
    }

    fn sample(major: u16) -> Vec<u8> {
        file(
            major,
            &[
                Stream {
                    name: "DestList",
                    data: (0..200u8).collect(),
                },
                Stream {
                    name: "1",
                    data: vec![0x4C; 5000],
                },
                Stream {
                    name: "a",
                    data: Vec::new(),
                },
            ],
        )
    }

    #[test]
    fn v3_and_v4_inventory_complete() {
        for major in [3, 4] {
            let b = sample(major);
            let p = parsed(&b);
            let c = &p.container;
            assert_eq!(c.state, "complete", "{major}: {:?}", c.findings);
            assert_eq!(c.header.major_version, major);
            assert_eq!((c.streams_total, c.streams_complete), (3, 3));
            let names: Vec<_> = c.entries.iter().map(|e| e.path.clone()).collect();
            assert_eq!(names[1].as_deref(), Some("DestList"));
            let dl = c.entries[1].chain.as_ref().unwrap();
            assert_eq!(dl.storage, "mini");
            assert_eq!(dl.sectors_needed, 4);
            let one = c.entries[2].chain.as_ref().unwrap();
            assert_eq!(one.storage, "fat");
            assert_eq!(
                one.sha256.as_deref(),
                Some(format!("{:x}", Sha256::digest(vec![0x4C; 5000])).as_str())
            );
            assert_eq!(p.stream(&b, 1).unwrap(), (0..200u8).collect::<Vec<_>>());
            assert_eq!(p.stream(&b, 3).unwrap(), Vec::<u8>::new());
            // The mini stream offset points at the DestList bytes in the file.
            let off = dl.first_offset.unwrap() as usize;
            assert_eq!(&b[off..off + 4], &[0, 1, 2, 3]);
            let off = one.first_offset.unwrap() as usize;
            assert_eq!(b[off], 0x4C);
        }
    }

    #[test]
    fn broken_fat_chain_never_complete() {
        let mut b = sample(3);
        let c = parsed(&b).container;
        let start = c.entries[2].start_sector;
        // Cut: the first sector of stream "1" ends the chain at once.
        let o = fat_entry_offset(&b, start);
        b[o..o + 4].copy_from_slice(&ENDOFCHAIN.to_le_bytes());
        let p = parsed(&b);
        let ch = p.container.entries[2].chain.as_ref().unwrap();
        assert_eq!((ch.state, ch.reason), ("broken", Some("chain_too_short")));
        assert_eq!(ch.sha256, None);
        assert_eq!(p.stream(&b, 2), None);
        assert_eq!(p.container.state, "incomplete");
        assert_eq!(p.container.streams_complete, 2);
        // Cycle: the first sector points to itself.
        b[o..o + 4].copy_from_slice(&start.to_le_bytes());
        let ch = parsed(&b).container.entries[2].chain.clone().unwrap();
        assert_eq!(ch.reason, Some("cycle"));
        // Free sector in the chain.
        b[o..o + 4].copy_from_slice(&FREESECT.to_le_bytes());
        let ch = parsed(&b).container.entries[2].chain.clone().unwrap();
        assert_eq!(ch.reason, Some("free_sector"));
        // Pointer beyond the file.
        b[o..o + 4].copy_from_slice(&5000u32.to_le_bytes());
        let ch = parsed(&b).container.entries[2].chain.clone().unwrap();
        assert_eq!(ch.reason, Some("sector_beyond_file"));
    }

    #[test]
    fn chain_longer_than_size_and_cut_file() {
        let mut b = sample(3);
        let c = parsed(&b).container;
        let start = c.entries[2].start_sector;
        // 5000 B need 10 sectors; make the last one point on to another.
        let last = start + 9;
        let o = fat_entry_offset(&b, last);
        b[o..o + 4].copy_from_slice(&(c.entries[0].start_sector).to_le_bytes());
        let ch = parsed(&b).container.entries[2].chain.clone().unwrap();
        assert_eq!(ch.reason, Some("chain_too_long"));
        // A file cut inside the stream loses the FAT and directory behind
        // it: nothing is listed as if it were whole.
        let b = sample(3);
        let at = ((start + 5 + 1) << 9) as usize;
        assert!(matches!(
            parse(&b[..at], "t".into(), "x".into()),
            Err(crate::Error::Invalid(s)) if s.contains("[cfb_no_root]")
        ));
    }

    #[test]
    fn broken_mini_chain_and_shared_sector() {
        let mut b = file(
            3,
            &[
                Stream {
                    name: "DestList",
                    data: vec![1; 130],
                },
                Stream {
                    name: "2",
                    data: vec![2; 70],
                },
            ],
        );
        let p = parsed(&b);
        assert_eq!(p.container.state, "complete");
        // Mini FAT entry 1 (second sector of DestList) points to mini
        // sector 3, the first sector of stream "2": the chain continues
        // into the other stream.
        let mf = p.container.mini_fat.as_ref().unwrap().first_offset.unwrap() as usize;
        b[mf + 4..mf + 8].copy_from_slice(&3u32.to_le_bytes());
        let c = parsed(&b).container;
        assert_eq!(c.state, "incomplete");
        assert!(
            c.entries[1..3]
                .iter()
                .all(|e| e.chain.as_ref().unwrap().state == "broken")
        );
        assert!(c.findings.iter().any(|f| f.code == "sector_shared"));
    }

    #[test]
    fn header_rejections() {
        let b = sample(3);
        let err = |b: &[u8]| match parse(b, "t".into(), "x".into()) {
            Err(crate::Error::Invalid(s)) => s,
            _ => panic!("expected rejection"),
        };
        assert!(err(&b[..100]).contains("[cfb_header_cut]"));
        assert!(err(b"MZ").contains("[not_cfb]"));
        let mut x = b.clone();
        x[26] = 5;
        assert!(err(&x).contains("[cfb_version]"));
        let mut x = b.clone();
        x[30] = 12;
        assert!(err(&x).contains("[cfb_sector_shift]"));
        let mut x = b.clone();
        x[28] = 0;
        assert!(err(&x).contains("[cfb_byte_order]"));
        let mut x = b.clone();
        x[32] = 7;
        assert!(err(&x).contains("[cfb_mini_shift]"));
        // FAT count mismatch is kept as a finding with both numbers.
        let mut x = b.clone();
        x[44] = 9;
        let c = parsed(&x).container;
        assert_eq!(c.header.fat_sectors_declared, 9);
        assert_eq!(c.header.fat_sectors_read, 1);
        assert_eq!(c.state, "incomplete");
    }

    #[test]
    fn tree_cycle_and_orphan() {
        let mut b = sample(3);
        let c = parsed(&b).container;
        // Stream 3 ("a") points right back to 1: a loop.
        let off = c.entries[3].offset as usize;
        b[off + 72..off + 76].copy_from_slice(&1u32.to_le_bytes());
        let c = parsed(&b).container;
        assert!(c.findings.iter().any(|f| f.code == "tree_cycle"));
        assert_eq!(c.state, "incomplete");
        // Unhook stream 3 from the tree: it stays listed as an orphan.
        let mut b = sample(3);
        let off = c.entries[2].offset as usize;
        b[off + 72..off + 76].copy_from_slice(&NOSTREAM.to_le_bytes());
        let c = parsed(&b).container;
        assert!(!c.entries[3].reachable);
        assert_eq!(c.entries[3].path, None);
        assert!(c.findings.iter().any(|f| f.code == "orphan_entry"));
    }

    #[test]
    fn many_streams_need_more_directory_and_fat_sectors() {
        let streams: Vec<Stream> = (1..=40)
            .map(|i| Stream {
                name: Box::leak(format!("{i:x}").into_boxed_str()),
                data: vec![i as u8; 300 + i * 150],
            })
            .collect();
        let b = file(3, &streams);
        let c = parsed(&b).container;
        assert_eq!(c.state, "complete", "{:?}", c.findings);
        assert_eq!(c.streams_complete, 40);
        assert!(c.directory.sectors_read > 1);
    }
}
