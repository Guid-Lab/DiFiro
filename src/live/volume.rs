//! UI-27. An NTFS volume of the running system, read sector by sector.
//! It needs administrator rights and shows what is on the disk: changes that
//! Windows still holds in memory are missing.
//! https://flatcap.github.io/linux-ntfs/ntfs/
use crate::raw::FileName;
use std::{
    collections::BTreeSet,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

pub const STANDARD: u32 = 0x10;
const LIST: u32 = 0x20;
pub const NAME: u32 = 0x30;
pub const DATA: u32 = 0x80;
const INDEX_ROOT: u32 = 0x90;
const INDEX_ALLOCATION: u32 = 0xa0;
/// The answer for a name that is not in its folder.
pub const GONE: &str = "not found";
const REPARSE: u32 = 0xc0;
pub const ROOT: u64 = 5;
/// The largest block for one read, a whole number of sectors on every disk.
pub const BLOCK: usize = 1 << 20;
const MAX_INDEX: u64 = 256 << 20;
const MAX_LIST: u64 = 4 << 20;

type Read1<T> = Result<T, String>;

pub fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
pub fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
pub fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}
/// The record number and the sequence of a file reference.
pub fn reference(raw: u64) -> (u64, u16) {
    (raw & 0xffff_ffff_ffff, (raw >> 48) as u16)
}
pub fn utf16(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Undo the update sequence of a FILE, INDX, RSTR or RCRD block.
pub fn restore(b: &mut [u8]) -> Option<()> {
    let at = usize::from(u16_at(b, 4)?);
    let count = usize::from(u16_at(b, 6)?);
    if b.is_empty() || !b.len().is_multiple_of(512) || count != b.len() / 512 + 1 || at < 8 {
        return None;
    }
    let marks = b.get(at..at + 2 * count)?.to_vec();
    let ends = (1..count).map(|n| n * 512 - 2);
    if ends.clone().any(|p| b[p..p + 2] != marks[..2]) {
        return None;
    }
    for (n, p) in ends.enumerate() {
        b[p..p + 2].copy_from_slice(&marks[2 * n + 2..2 * n + 4]);
    }
    Some(())
}

/// One restored FILE record.
pub struct Record {
    pub number: u64,
    pub sequence: u16,
    pub in_use: bool,
    pub directory: bool,
    /// The reference of the base record, 0 in a base record.
    pub base: u64,
    data: Vec<u8>,
}

impl Record {
    pub fn parse(number: u64, raw: &[u8]) -> Option<Self> {
        if !raw.starts_with(b"FILE") {
            return None;
        }
        let mut data = raw.to_vec();
        restore(&mut data)?;
        let flags = u16_at(&data, 22)?;
        let used = u32_at(&data, 24)? as usize;
        if used > data.len() {
            return None;
        }
        data.truncate(used);
        data.shrink_to_fit();
        Some(Self {
            number,
            sequence: u16_at(&data, 16)?,
            in_use: flags & 1 != 0,
            directory: flags & 2 != 0,
            base: u64_at(&data, 32)?,
            data,
        })
    }

    pub fn attributes(&self) -> impl Iterator<Item = Attribute<'_>> {
        let mut rest = u16_at(&self.data, 20)
            .and_then(|at| self.data.get(usize::from(at)..))
            .unwrap_or_default();
        std::iter::from_fn(move || {
            if u32_at(rest, 0)? == u32::MAX {
                return None;
            }
            let size = u32_at(rest, 4)? as usize;
            if size < 24 {
                return None;
            }
            let (raw, next) = rest.split_at_checked(size)?;
            rest = next;
            Some(Attribute { raw })
        })
    }

    fn first(&self, kind: u32) -> Option<&[u8]> {
        self.attributes()
            .find(|a| a.kind() == kind)
            .and_then(|a| a.value())
    }
    /// $STANDARD_INFORMATION.
    pub fn standard(&self) -> Option<&[u8]> {
        self.first(STANDARD).filter(|v| v.len() >= 36)
    }
    /// The time of the last change of the record.
    pub fn changed(&self) -> Option<u64> {
        u64_at(self.standard()?, 16)
    }
    pub fn has_list(&self) -> bool {
        self.attributes().any(|a| a.kind() == LIST)
    }
    pub fn size(&self) -> usize {
        self.data.len()
    }
}

/// One attribute with its header.
#[derive(Clone, Copy)]
pub struct Attribute<'a> {
    raw: &'a [u8],
}

impl<'a> Attribute<'a> {
    pub fn kind(self) -> u32 {
        u32_at(self.raw, 0).unwrap_or(0)
    }
    pub fn resident(self) -> bool {
        self.raw[8] == 0
    }
    /// The size of the content, None in a later part of a long list.
    pub fn size(self) -> Option<u64> {
        if self.resident() {
            return Some(self.value()?.len() as u64);
        }
        (u64_at(self.raw, 16)? == 0).then(|| u64_at(self.raw, 48))?
    }
    pub fn name(self) -> String {
        let at = usize::from(u16_at(self.raw, 10).unwrap_or(0));
        self.raw
            .get(at..at + 2 * usize::from(self.raw[9]))
            .map(utf16)
            .unwrap_or_default()
    }
    /// The value of a resident attribute.
    pub fn value(self) -> Option<&'a [u8]> {
        let size = u32_at(self.raw, 16)? as usize;
        let at = usize::from(u16_at(self.raw, 20)?);
        self.resident().then(|| self.raw.get(at..at + size))?
    }
    pub fn names(record: &Record) -> impl Iterator<Item = FileName> + '_ {
        record
            .attributes()
            .filter(|a| a.kind() == NAME)
            .filter_map(|a| FileName::from_value(0, 0, 0, a.value()?).ok())
    }
    fn first_cluster(self) -> u64 {
        u64_at(self.raw, 16).unwrap_or(0)
    }

    fn stream(self) -> Option<Stream> {
        let flags = u16_at(self.raw, 12)?;
        if let Some(v) = self.value() {
            let size = v.len() as u64;
            return Some(Stream {
                name: self.name(),
                flags,
                unit: 0,
                size,
                valid: size,
                resident: Some(v.to_vec()),
                runs: Vec::new(),
            });
        }
        // Only the first part of a divided attribute has the sizes.
        let head = |at| {
            if self.first_cluster() == 0 {
                u64_at(self.raw, at)
            } else {
                Some(0)
            }
        };
        Some(Stream {
            name: self.name(),
            flags,
            unit: u16_at(self.raw, 34)?,
            size: head(48)?,
            valid: head(56)?,
            resident: None,
            runs: runs(
                self.raw.get(usize::from(u16_at(self.raw, 32)?)..)?,
                self.first_cluster(),
            )?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub vcn: u64,
    /// None in a hole of a sparse file.
    pub lcn: Option<u64>,
    pub clusters: u64,
}

fn runs(mut b: &[u8], mut vcn: u64) -> Option<Vec<Run>> {
    let mut out = Vec::new();
    let mut lcn = 0i64;
    loop {
        let (&tag, rest) = b.split_first()?;
        if tag == 0 {
            return Some(out);
        }
        let (count, offset) = (usize::from(tag & 15), usize::from(tag >> 4));
        if !(1..=8).contains(&count) || offset > 8 || rest.len() < count + offset {
            return None;
        }
        let number = |b: &[u8]| {
            let fill = if b.last().is_some_and(|x| x & 128 != 0) {
                255
            } else {
                0
            };
            let mut n = [fill; 8];
            n[..b.len()].copy_from_slice(b);
            i64::from_le_bytes(n)
        };
        let clusters = u64::try_from(number(&rest[..count]))
            .ok()
            .filter(|n| *n > 0)?;
        let place = if offset == 0 {
            None
        } else {
            lcn = lcn.checked_add(number(&rest[count..count + offset]))?;
            Some(u64::try_from(lcn).ok()?)
        };
        out.push(Run {
            vcn,
            lcn: place,
            clusters,
        });
        vcn = vcn.checked_add(clusters)?;
        b = &rest[count + offset..];
    }
}

/// The content of one attribute, joined from all its parts.
#[derive(Debug, Clone)]
pub struct Stream {
    pub name: String,
    flags: u16,
    /// Clusters that are compressed together, as a power of two.
    unit: u16,
    pub size: u64,
    /// Bytes after this place were never written and read as zeros.
    pub valid: u64,
    pub resident: Option<Vec<u8>>,
    pub runs: Vec<Run>,
}

impl Stream {
    fn complete(&self, cluster: u64) -> bool {
        let mut next = 0;
        self.resident.is_some()
            || self.runs.iter().all(|r| {
                let fits = r.vcn == next;
                next = r.vcn.saturating_add(r.clusters);
                fits
            }) && next.saturating_mul(cluster) >= self.size
    }
    pub fn encrypted(&self) -> bool {
        self.flags & 0x4000 != 0
    }
    /// The number of clusters that NTFS compresses together.
    pub fn compressed(&self) -> Option<u64> {
        let compressed = self.flags & 0x00ff != 0 && self.resident.is_none();
        compressed.then(|| 1 << self.unit.min(8))
    }
    fn refused(&self) -> Option<&'static str> {
        match self.flags {
            f if f & 0x4000 != 0 => Some("the file is encrypted"),
            f if f & 0x00ff != 0 => Some("the file is compressed"),
            _ => None,
        }
    }
    /// The clusters on the disk, without the holes.
    pub fn clusters(&self) -> u64 {
        let real = self.runs.iter().filter(|r| r.lcn.is_some());
        real.map(|r| r.clusters).sum()
    }
    /// The number of separate places on the disk.
    pub fn fragments(&self) -> usize {
        let mut last = None;
        self.runs
            .iter()
            .filter_map(|r| Some((r.lcn?, r.clusters)))
            .filter(|&(lcn, clusters)| last.replace(lcn + clusters) != Some(lcn))
            .count()
    }
}

/// A block of a volume: its place, or None for a hole, and its length.
type Piece = (Option<u64>, usize);

pub struct Volume<S> {
    source: S,
    pub sector: u64,
    pub cluster: u64,
    pub size: u64,
    pub record: usize,
    mft: Stream,
}

/// Lets this handle read the sectors after the last whole cluster too. A
/// refusal is not an error, those sectors are then told as unreadable.
#[cfg(windows)]
pub fn whole(source: &File) {
    let _ = difiro_disk_space::allow_whole_volume(source);
}
#[cfg(not(windows))]
pub fn whole(_: &File) {}

/// Open the volume of a drive such as "C:".
pub fn open(drive: &str) -> Read1<Volume<File>> {
    let source = File::open(format!(r"\\.\{drive}")).map_err(|e| {
        if e.raw_os_error() == Some(5) {
            "reading the volume needs administrator rights".into()
        } else {
            super::reading::io(&e)
        }
    })?;
    whole(&source);
    Volume::new(source)
}

impl<S: Read + Seek> Volume<S> {
    pub fn new(source: S) -> Read1<Self> {
        let mut v = Self {
            source,
            // The largest sector of a disk, until the boot sector tells more.
            sector: 4096,
            cluster: 4096,
            size: 0,
            record: 0,
            mft: Stream {
                name: String::new(),
                flags: 0,
                unit: 0,
                size: 0,
                valid: 0,
                resident: None,
                runs: Vec::new(),
            },
        };
        let boot = v.bytes(0, 512)?;
        if &boot[3..11] != b"NTFS    " || boot[510..] != [0x55, 0xaa] {
            return Err("not an NTFS volume".into());
        }
        let wrong = || "unknown layout of the NTFS volume".to_string();
        let sector = u64::from(u16_at(&boot, 11).unwrap_or(0));
        let per = match boot[13] {
            n @ 1..=128 => u64::from(n),
            n @ 244..=255 => 1 << (256 - u64::from(n)),
            _ => 0,
        };
        let cluster = sector * per;
        if !(512..=4096).contains(&sector)
            || !sector.is_power_of_two()
            || !cluster.is_power_of_two()
            || cluster > 2 << 20
        {
            return Err(wrong());
        }
        let record = match boot[64] as i8 {
            n @ 1.. => n as u64 * cluster,
            n @ -12..=-9 => 1 << -n,
            _ => 0,
        };
        if !matches!(record, 1024 | 2048 | 4096) {
            return Err(wrong());
        }
        v.sector = sector;
        v.cluster = cluster;
        v.record = record as usize;
        v.size = u64_at(&boot, 40)
            .and_then(|n| n.checked_mul(sector))
            .ok_or_else(wrong)?;
        let damaged = || "the $MFT cannot be read".to_string();
        let start = u64_at(&boot, 48)
            .and_then(|n| n.checked_mul(cluster))
            .ok_or_else(wrong)?;
        let raw = v.bytes(start, v.record)?;
        let first = Record::parse(0, &raw).ok_or_else(damaged)?;
        v.mft = first
            .attributes()
            .filter(|a| a.kind() == DATA)
            .find_map(|a| a.stream())
            .ok_or_else(damaged)?;
        // Every further part of $MFT lies in the parts read before it.
        for (_, owner) in v.list(&first)?.into_iter().filter(|(k, _)| *k == DATA) {
            if owner != 0 {
                let part = v.at(owner)?;
                let more = part
                    .attributes()
                    .filter(|a| a.kind() == DATA)
                    .filter_map(|a| a.stream());
                v.mft.runs.extend(more.flat_map(|s| s.runs));
            }
        }
        if v.mft.complete(v.cluster) {
            Ok(v)
        } else {
            Err(damaged())
        }
    }

    /// Bytes of the volume. A device accepts only whole sectors.
    pub fn bytes(&mut self, offset: u64, length: usize) -> Read1<Vec<u8>> {
        let start = offset - offset % self.sector;
        let skip = (offset - start) as usize;
        let mut data = vec![0; (skip + length).next_multiple_of(self.sector as usize)];
        self.source
            .seek(SeekFrom::Start(start))
            .and_then(|_| self.source.read_exact(&mut data))
            .map_err(|e| super::reading::io(&e))?;
        data.drain(..skip);
        data.truncate(length);
        Ok(data)
    }

    fn pieces(&self, s: &Stream, mut offset: u64, mut length: usize) -> Read1<Vec<Piece>> {
        let mut out = Vec::new();
        while length > 0 {
            let vcn = offset / self.cluster;
            let run = s
                .runs
                .get(s.runs.partition_point(|r| r.vcn + r.clusters <= vcn))
                .filter(|r| r.vcn <= vcn)
                .ok_or("a part of the file is missing in the $MFT")?;
            let inside = offset - run.vcn * self.cluster;
            let n = (run.clusters * self.cluster - inside).min(length as u64);
            let place = match run.lcn {
                Some(lcn) => Some(
                    lcn.checked_mul(self.cluster)
                        .and_then(|p| p.checked_add(inside))
                        .filter(|p| p + n <= self.size)
                        .ok_or("the file points outside of the volume")?,
                ),
                None => None,
            };
            out.push((place, n as usize));
            offset += n;
            length -= n as usize;
        }
        Ok(out)
    }

    /// The place of one byte of a stream on the volume.
    pub fn place(&self, s: &Stream, offset: u64) -> Option<u64> {
        self.pieces(s, offset, 1).ok()?.first()?.0
    }

    /// Bytes of a stream, short at its end.
    pub fn read(&mut self, s: &Stream, offset: u64, length: usize) -> Read1<Vec<u8>> {
        let length = s.size.saturating_sub(offset).min(length as u64) as usize;
        if let Some(b) = &s.resident {
            let at = offset.min(b.len() as u64) as usize;
            return Ok(b[at..at + length].to_vec());
        }
        let real = s.valid.saturating_sub(offset).min(length as u64) as usize;
        let mut out = Vec::with_capacity(length);
        for (place, n) in self.pieces(s, offset, real)? {
            match place {
                Some(p) => out.extend(self.bytes(p, n)?),
                None => out.resize(out.len() + n, 0),
            }
        }
        out.resize(length, 0);
        Ok(out)
    }

    pub fn all(&mut self, s: &Stream, limit: u64) -> Read1<Vec<u8>> {
        if s.size > limit {
            return Err(format!("larger than {} MB", limit >> 20));
        }
        let mut out = Vec::new();
        while (out.len() as u64) < s.size {
            out.extend(self.read(s, out.len() as u64, BLOCK)?);
        }
        Ok(out)
    }

    pub fn records(&self) -> u64 {
        self.mft.size / self.record as u64
    }

    /// Every slot of the $MFT in order: its number, its place and its bytes.
    pub fn scan(&mut self, mut visit: impl FnMut(u64, u64, &[u8])) -> Read1<()> {
        let mft = self.mft.clone();
        let step = self.record;
        let mut number = 0;
        while number < self.records() {
            let block = self.read(&mft, number * step as u64, BLOCK)?;
            for raw in block.chunks_exact(step) {
                let place = self.place(&mft, number * step as u64).unwrap_or(0);
                visit(number, place, raw);
                number += 1;
            }
        }
        Ok(())
    }

    /// A record by its number, also one that is not in use.
    pub fn at(&mut self, number: u64) -> Read1<Record> {
        if number >= self.records() {
            return Err("the record is outside of the $MFT".into());
        }
        let mft = self.mft.clone();
        let raw = self.read(&mft, number * self.record as u64, self.record)?;
        Record::parse(number, &raw).ok_or_else(|| "damaged $MFT record".into())
    }

    /// The place of a record on the volume.
    pub fn record_place(&self, number: u64) -> Option<u64> {
        self.place(&self.mft, number * self.record as u64)
    }

    /// The record behind a file reference, only while it is still the same file.
    pub fn record(&mut self, reference: (u64, u16)) -> Read1<Record> {
        let r = self.at(reference.0)?;
        if r.in_use && r.sequence == reference.1 {
            Ok(r)
        } else {
            Err("the file does not exist any more".into())
        }
    }

    /// The attribute list: the kind and the record of every part.
    fn list(&mut self, base: &Record) -> Read1<Vec<(u32, u64)>> {
        let Some(a) = base.attributes().find(|a| a.kind() == LIST) else {
            return Ok(Vec::new());
        };
        let s = a.stream().ok_or("damaged $MFT record")?;
        let b = self.all(&s, MAX_LIST)?;
        let mut rest = b.as_slice();
        let mut out = Vec::new();
        while let (Some(kind), Some(size), Some(raw)) =
            (u32_at(rest, 0), u16_at(rest, 4), u64_at(rest, 16))
        {
            out.push((kind, reference(raw).0));
            match rest.get(usize::from(size).max(24)..) {
                Some(next) => rest = next,
                None => break,
            }
        }
        Ok(out)
    }

    /// The extension records of a base record.
    pub fn extensions(&mut self, base: &Record) -> Read1<Vec<Record>> {
        let owners: BTreeSet<u64> = self.list(base)?.into_iter().map(|(_, n)| n).collect();
        let mut out = Vec::new();
        for n in owners.into_iter().filter(|n| *n != base.number) {
            let r = self.at(n)?;
            // The sequence grows when a record is freed, the reference to it stays.
            let was = if base.in_use {
                base.sequence
            } else {
                base.sequence
                    .checked_sub(1)
                    .filter(|n| *n > 0)
                    .unwrap_or(u16::MAX)
            };
            if r.in_use == base.in_use && reference(r.base) == (base.number, was) {
                out.push(r);
            }
        }
        Ok(out)
    }

    /// All streams of one kind, also those divided between records.
    pub fn streams(&mut self, base: &Record, kind: u32) -> Read1<Vec<Stream>> {
        let more = self.extensions(base)?;
        self.join(std::iter::once(base).chain(&more), kind)
    }

    pub fn join<'a>(
        &self,
        records: impl Iterator<Item = &'a Record>,
        kind: u32,
    ) -> Read1<Vec<Stream>> {
        let mut parts: Vec<_> = records
            .flat_map(Record::attributes)
            .filter(|a| a.kind() == kind)
            .collect();
        parts.sort_by_key(|a| (a.name(), if a.resident() { 0 } else { a.first_cluster() }));
        let mut out = Vec::<Stream>::new();
        for a in parts {
            let part = a.stream().ok_or("damaged list of clusters")?;
            match out.last_mut() {
                Some(last) if last.name == part.name && part.resident.is_none() => {
                    last.runs.extend(part.runs);
                }
                _ => out.push(part),
            }
        }
        if out.iter().all(|s| s.complete(self.cluster)) {
            Ok(out)
        } else {
            Err("a part of the file is missing in the $MFT".into())
        }
    }

    /// The entries of a folder with this name, a stale entry included.
    fn entries(&mut self, folder: &Record, name: &str) -> Read1<Vec<(u64, u16)>> {
        let mut found = Vec::new();
        let i30 = |s: &Stream| s.name == "$I30";
        let root = self.streams(folder, INDEX_ROOT)?.into_iter().find(i30);
        let root = root.and_then(|s| s.resident).ok_or("not a folder")?;
        let block = u32_at(&root, 8).unwrap_or(0) as usize;
        search(root.get(16..).unwrap_or_default(), name, &mut found);
        if let Some(s) = self
            .streams(folder, INDEX_ALLOCATION)?
            .into_iter()
            .find(i30)
        {
            if !matches!(block, 512..=65536) || !block.is_multiple_of(512) || s.size > MAX_INDEX {
                return Err("unknown layout of the folder".into());
            }
            let mut at = 0;
            while at < s.size {
                let mut data = self.read(&s, at, BLOCK)?;
                at += data.len() as u64;
                for b in data.chunks_exact_mut(block) {
                    if b.starts_with(b"INDX") && restore(b).is_some() {
                        search(&b[24..], name, &mut found);
                    }
                }
            }
        }
        Ok(found)
    }

    /// A file or a folder by its path below the root.
    pub fn find<'a>(&mut self, parts: impl Iterator<Item = &'a str>) -> Read1<Record> {
        let mut folder = self.at(ROOT)?;
        for name in parts {
            if linked(&folder) {
                return Err("the path goes through a link".into());
            }
            let mut next = Err(GONE.to_string());
            for r in self.entries(&folder, name)? {
                let place = (folder.number, folder.sequence);
                next = self.record(r).and_then(|r| {
                    let more = self.extensions(&r)?;
                    let real = std::iter::once(&r)
                        .chain(&more)
                        .flat_map(Attribute::names)
                        .any(|n| {
                            (n.parent.record, n.parent.sequence) == place && same(&n.name, name)
                        });
                    if real { Ok(r) } else { Err(GONE.into()) }
                });
                if next.is_ok() {
                    break;
                }
            }
            folder = next?;
        }
        Ok(folder)
    }

    /// The main content of a file.
    pub fn content(&mut self, file: &Record, limit: u64) -> Read1<Vec<u8>> {
        let main = self.stream(file, "")?;
        self.all(&main, limit)
    }

    fn stream(&mut self, file: &Record, name: &str) -> Read1<Stream> {
        if file.directory {
            return Err("not a file".into());
        }
        if linked(file) {
            return Err("the file is a link or is compressed by Windows".into());
        }
        let all = self.streams(file, DATA)?;
        let found = all.into_iter().find(|s| same(&s.name, name));
        let found = found.ok_or("the file has no content")?;
        match found.refused() {
            Some(why) => Err(why.into()),
            None => Ok(found),
        }
    }

    /// The content behind a path such as `$Extend\$UsnJrnl:$J`.
    pub fn named(&mut self, path: &[&str]) -> Read1<Stream> {
        // The $MFT is known already and its record cannot be found by a name
        // on every volume.
        if path == ["$MFT"] {
            return Ok(self.mft.clone());
        }
        let (last, folders) = path.split_last().ok_or("not a file")?;
        let (last, stream) = last.split_once(':').unwrap_or((last, ""));
        let file = self.find(folders.iter().copied().chain([last]))?;
        self.stream(&file, stream)
    }
}

fn linked(r: &Record) -> bool {
    r.attributes().any(|a| a.kind() == REPARSE)
}

fn same(a: &str, b: &str) -> bool {
    a == b || a.to_uppercase() == b.to_uppercase()
}

/// Entries of one index node. Its header is 16 bytes long.
fn search(node: &[u8], name: &str, found: &mut Vec<(u64, u16)>) {
    let (Some(first), Some(used)) = (u32_at(node, 0), u32_at(node, 4)) else {
        return;
    };
    let units: Vec<u16> = name.encode_utf16().collect();
    let mut rest = node.get(first as usize..used as usize).unwrap_or_default();
    while let (Some(target), Some(size), Some(flags)) =
        (u64_at(rest, 0), u16_at(rest, 8), u16_at(rest, 12))
    {
        let size = usize::from(size);
        if flags & 2 != 0 || size < 16 {
            return;
        }
        // The length of the name is the cheap test before the text.
        if rest.get(80).is_some_and(|n| usize::from(*n) == units.len())
            && rest
                .get(82..82 + 2 * units.len())
                .is_some_and(|n| same(&utf16(n), name))
        {
            found.push(reference(target));
        }
        match rest.get(size..) {
            Some(next) => rest = next,
            None => return,
        }
    }
}

/// The drive letter and the names of an absolute Windows path.
pub fn split(path: &str) -> Option<(char, impl Iterator<Item = &str>)> {
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    let mut chars = path.chars();
    let letter = chars.next().filter(char::is_ascii_alphabetic)?;
    let rest = chars.as_str().strip_prefix(':')?;
    let parts = rest.strip_prefix(['\\', '/'])?.split(['\\', '/']);
    Some((letter, parts.filter(|p| !p.is_empty())))
}

/// A file that Windows keeps open, from the clusters of its volume.
pub fn file(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let text = path.to_string_lossy();
    let (letter, parts) = split(&text).ok_or("not a path on a local drive")?;
    let mut volume = open(&format!("{letter}:"))?;
    let record = volume.find(parts)?;
    volume.content(&record, limit)
}

/// Small NTFS images for the tests: 1 KB clusters and records. The $MFT has
/// two parts and the second one is known only from its attribute list.
#[cfg(test)]
pub mod image {
    use super::*;
    use std::io::Cursor;

    pub const KB: usize = 1024;
    pub const SEQUENCE: u16 = 3;
    const FIRST: usize = 16;
    const SECOND: usize = 64;

    pub fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
    pub fn put(b: &mut [u8], at: usize, v: &[u8]) {
        b[at..at + v.len()].copy_from_slice(v);
    }
    /// A file reference with the common sequence.
    pub fn link(number: u64) -> u64 {
        number | u64::from(SEQUENCE) << 48
    }
    fn finish(mut a: Vec<u8>) -> Vec<u8> {
        a.resize(a.len().next_multiple_of(8), 0);
        let size = a.len() as u32;
        put(&mut a, 4, &size.to_le_bytes());
        a
    }
    fn header(kind: u32, name: &str, head: usize) -> Vec<u8> {
        let mut a = vec![0; head];
        put(&mut a, 0, &kind.to_le_bytes());
        a[9] = name.len() as u8;
        put(&mut a, 10, &(head as u16).to_le_bytes());
        a.extend(wide(name));
        a.resize(a.len().next_multiple_of(8), 0);
        a
    }
    pub fn near(kind: u32, name: &str, value: &[u8]) -> Vec<u8> {
        let mut a = header(kind, name, 24);
        let at = a.len() as u16;
        put(&mut a, 16, &(value.len() as u32).to_le_bytes());
        put(&mut a, 20, &at.to_le_bytes());
        a.extend(value);
        finish(a)
    }
    /// An attribute in clusters. A run without a place is a hole.
    pub fn far(kind: u32, name: &str, vcn: u64, size: u64, runs: &[(Option<i32>, u16)]) -> Vec<u8> {
        let mut a = header(kind, name, 64);
        let at = a.len() as u16;
        a[8] = 1;
        put(&mut a, 16, &vcn.to_le_bytes());
        put(&mut a, 32, &at.to_le_bytes());
        for at in [40, 48, 56] {
            put(&mut a, at, &size.to_le_bytes());
        }
        let mut last = 0;
        for (place, count) in runs {
            a.push(if place.is_some() { 0x42 } else { 0x02 });
            a.extend(count.to_le_bytes());
            if let Some(p) = place {
                a.extend((p - last).to_le_bytes());
                last = *p;
            }
        }
        a.push(0);
        finish(a)
    }
    pub fn standard(changed: u64) -> Vec<u8> {
        let mut v = [0; 72];
        for (n, t) in [changed - 3, changed - 2, changed, changed - 1]
            .iter()
            .enumerate()
        {
            put(&mut v, n * 8, &t.to_le_bytes());
        }
        v[32] = 0x20;
        near(STANDARD, "", &v)
    }
    pub fn name_value(parent: u64, name: &str) -> Vec<u8> {
        let mut v = vec![0; 66];
        put(&mut v, 0, &link(parent).to_le_bytes());
        for at in [8, 16, 24, 32] {
            put(&mut v, at, &1u64.to_le_bytes());
        }
        v[64] = name.len() as u8;
        v[65] = 1;
        v.extend(wide(name));
        v
    }
    pub fn named(parent: u64, name: &str) -> Vec<u8> {
        near(NAME, "", &name_value(parent, name))
    }
    /// Protect a block with an update sequence at `at`.
    pub fn protect(b: &mut [u8], at: usize) {
        let count = b.len() / 512 + 1;
        put(b, 4, &(at as u16).to_le_bytes());
        put(b, 6, &(count as u16).to_le_bytes());
        put(b, at, &[7, 0]);
        for n in 1..count {
            let end: [u8; 2] = b[n * 512 - 2..n * 512].try_into().unwrap();
            put(b, at + 2 * n, &end);
            put(b, n * 512 - 2, &[7, 0]);
        }
    }
    pub fn record(flags: u16, base: u64, attributes: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0; 56];
        put(&mut b, 0, b"FILE");
        put(&mut b, 16, &SEQUENCE.to_le_bytes());
        put(&mut b, 20, &56u16.to_le_bytes());
        put(&mut b, 22, &flags.to_le_bytes());
        put(&mut b, 28, &1024u32.to_le_bytes());
        put(&mut b, 32, &base.to_le_bytes());
        b.extend(attributes.concat());
        b.extend(u64::from(u32::MAX).to_le_bytes());
        let used = b.len() as u32;
        put(&mut b, 24, &used.to_le_bytes());
        assert!(b.len() <= KB);
        b.resize(KB, 0);
        protect(&mut b, 48);
        b
    }
    fn node(entries: &[(u64, &str)], first: usize) -> Vec<u8> {
        let mut b = vec![0; first];
        for (target, name) in entries {
            let v = name_value(0, name);
            let size = (16 + v.len()).next_multiple_of(8);
            let mut e = link(*target).to_le_bytes().to_vec();
            e.extend((size as u16).to_le_bytes());
            e.extend((v.len() as u16).to_le_bytes());
            e.extend([0; 4]);
            e.extend(v);
            e.resize(size, 0);
            b.extend(e);
        }
        b.extend([0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0, 2, 0, 0, 0]);
        let used = b.len() as u32;
        put(&mut b, 0, &(first as u32).to_le_bytes());
        put(&mut b, 4, &used.to_le_bytes());
        b
    }
    pub fn folder(entries: &[(u64, &str)]) -> Vec<u8> {
        let mut v = vec![0; 16];
        put(&mut v, 0, &NAME.to_le_bytes());
        put(&mut v, 8, &1024u32.to_le_bytes());
        v.extend(node(entries, 16));
        near(INDEX_ROOT, "$I30", &v)
    }
    pub fn index_block(entries: &[(u64, &str)]) -> Vec<u8> {
        let mut b = vec![0; 24];
        put(&mut b, 0, b"INDX");
        b.extend(node(entries, 40));
        b.resize(KB, 0);
        protect(&mut b, 40);
        b
    }

    pub struct Image(pub Vec<u8>);

    impl Image {
        pub fn blank() -> Self {
            let mut b = vec![0; 256 * KB];
            put(&mut b, 3, b"NTFS    ");
            put(&mut b, 11, &512u16.to_le_bytes());
            b[13] = 2;
            put(&mut b, 40, &512u64.to_le_bytes());
            put(&mut b, 48, &(FIRST as u64).to_le_bytes());
            b[64] = 1;
            put(&mut b, 510, &[0x55, 0xaa]);
            let mut image = Self(b);
            let mut parts = Vec::new();
            for (vcn, owner) in [(0u64, 0u64), (16, 15)] {
                let mut e = vec![0; 32];
                put(&mut e, 0, &DATA.to_le_bytes());
                e[4] = 32;
                put(&mut e, 8, &vcn.to_le_bytes());
                put(&mut e, 16, &link(owner).to_le_bytes());
                parts.extend(e);
            }
            let size = 32 * KB as u64;
            let whole = far(DATA, "", 0, size, &[(Some(FIRST as i32), 16)]);
            image.file(
                0,
                1,
                &[standard(9), near(LIST, "", &parts), named(5, "$MFT"), whole],
            );
            let rest = far(DATA, "", 16, 0, &[(Some(SECOND as i32), 16)]);
            image.slot(15, record(1, link(0), &[rest]));
            image
        }
        pub fn slot(&mut self, number: usize, record: Vec<u8>) {
            let cluster = if number < 16 { FIRST } else { SECOND - 16 } + number;
            self.cluster(cluster, &record);
        }
        pub fn file(&mut self, number: usize, flags: u16, attributes: &[Vec<u8>]) {
            self.slot(number, record(flags, 0, attributes));
        }
        pub fn cluster(&mut self, cluster: usize, data: &[u8]) {
            put(&mut self.0, cluster * KB, data);
        }
        pub fn volume(self) -> Volume<Cursor<Vec<u8>>> {
            Volume::new(Cursor::new(self.0)).unwrap()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{image::*, *};

    fn sample() -> Image {
        let mut i = Image::blank();
        i.file(5, 3, &[named(5, "."), folder(&[(20, "Docs")])]);
        let block = far(INDEX_ALLOCATION, "$I30", 0, 1024, &[(Some(100), 1)]);
        i.file(20, 3, &[named(5, "Docs"), folder(&[]), block]);
        i.cluster(
            100,
            &index_block(&[
                (21, "Big.DAT"),
                (22, "small"),
                (23, "packed"),
                (24, "stale"),
            ]),
        );
        let runs = [(Some(120), 1), (None, 1), (Some(110), 1)];
        i.file(
            21,
            1,
            &[named(20, "Big.DAT"), far(DATA, "", 0, 2600, &runs)],
        );
        i.cluster(120, &[1; KB]);
        i.cluster(110, &[2; KB]);
        i.file(22, 1, &[named(20, "small"), near(DATA, "", b"inside")]);
        let mut packed = far(DATA, "", 0, 1024, &[(Some(130), 1)]);
        packed[12] = 1;
        i.file(23, 1, &[named(20, "packed"), packed]);
        i.file(24, 1, &[named(20, "other"), near(DATA, "", b"other file")]);
        i
    }
    fn read(v: &mut Volume<std::io::Cursor<Vec<u8>>>, path: &str) -> Read1<Vec<u8>> {
        let (_, parts) = split(path).unwrap();
        let r = v.find(parts)?;
        v.content(&r, 1 << 20)
    }

    #[test]
    fn a_file_is_read_by_its_path() {
        let mut v = sample().volume();
        let data = read(&mut v, r"C:\docs\big.dat").unwrap();
        let want = [vec![1; KB], vec![0; KB], vec![2; 2600 - 2 * KB]].concat();
        assert!(data == want);
        assert_eq!(read(&mut v, r"\\?\C:\Docs\small").unwrap(), b"inside");
        let r = v.find(["Docs", "Big.DAT"].into_iter()).unwrap();
        let s = &v.streams(&r, DATA).unwrap()[0];
        assert_eq!((s.fragments(), v.place(s, 2048)), (2, Some(110 * 1024)));
        assert!(v.content(&r, 100).unwrap_err().starts_with("larger"));
        let mut seen = 0;
        v.scan(|n, _, raw| seen += u64::from(Record::parse(n, raw).is_some()))
            .unwrap();
        assert_eq!((v.records(), seen), (32, 8));
    }

    #[test]
    fn what_cannot_be_read_has_a_reason() {
        let mut v = sample().volume();
        let mut why = |path| read(&mut v, path).unwrap_err();
        assert_eq!(why(r"C:\Docs\packed"), "the file is compressed");
        assert_eq!(why(r"C:\Docs\none"), "not found");
        assert_eq!(why(r"C:\Docs\stale"), "not found");
        assert_eq!(why(r"C:\Docs"), "not a file");
        assert!(split(r"\\server\share\x").is_none());
        let new = |b: Vec<u8>| Volume::new(std::io::Cursor::new(b)).err().unwrap();
        assert_eq!(new(vec![0; 8192]), "not an NTFS volume");
        let mut torn = sample();
        torn.0[17 * KB - 1] ^= 1;
        assert_eq!(new(torn.0), "the $MFT cannot be read");
        let mut far_away = sample();
        let runs = [(Some(9999), 3)];
        far_away.file(21, 1, &[named(20, "Big.DAT"), far(DATA, "", 0, 9, &runs)]);
        assert_eq!(
            read(&mut far_away.volume(), r"C:\Docs\Big.DAT").unwrap_err(),
            "the file points outside of the volume"
        );
    }

    #[test]
    fn a_freed_record_keeps_its_extension_records() {
        let entry = |vcn: u64, owner: u64| {
            let mut e = vec![0; 32];
            put(&mut e, 0, &DATA.to_le_bytes());
            put(&mut e, 4, &32u16.to_le_bytes());
            put(&mut e, 7, &[26]);
            put(&mut e, 8, &vcn.to_le_bytes());
            put(&mut e, 16, &link(owner).to_le_bytes());
            e
        };
        let list = [entry(0, 20), entry(1, 21)].concat();
        let first = far(DATA, "", 0, 2 * KB as u64, &[(Some(100), 1)]);
        let mut base = record(0, 0, &[standard(9), near(LIST, "", &list), first]);
        for (sequence, found) in [(SEQUENCE + 1, 1), (SEQUENCE, 0)] {
            put(&mut base, 16, &sequence.to_le_bytes());
            let mut i = Image::blank();
            i.slot(20, base.clone());
            let rest = far(DATA, "", 1, 0, &[(Some(110), 1)]);
            i.slot(21, record(0, link(20), &[rest]));
            i.cluster(100, &[1; KB]);
            i.cluster(110, &[2; KB]);
            let mut v = i.volume();
            let base = v.at(20).unwrap();
            assert_eq!(v.extensions(&base).unwrap().len(), found);
        }
    }
}
