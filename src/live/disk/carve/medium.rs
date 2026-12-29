//! DEL-08, DEL-09. The bytes that a signature search reads: a volume of this
//! computer or a raw image, split into places with and without clusters.
use crate::live::disk::deleted::Bitmap;
use crate::live::reading::io;
use crate::live::volume::{Volume, u32_at, u64_at};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

type Read1<T> = std::result::Result<T, String>;

pub const SECTOR: u64 = 512;
const WINDOW: u64 = 256 << 10;
/// Partitions that are followed from one table.
const MOST: usize = 1024;

pub struct Medium<S> {
    source: S,
    pub size: u64,
    /// The smallest part that can be read alone.
    step: u64,
    held: Option<(u64, Vec<u8>)>,
    /// Offsets of parts that could not be read. They are searched as zeros.
    pub bad: BTreeSet<u64>,
    pub read: u64,
}

impl<S: Read + Seek> Medium<S> {
    pub fn new(source: S, size: u64) -> Self {
        Self {
            source,
            size,
            step: SECTOR,
            held: None,
            bad: BTreeSet::new(),
            read: 0,
        }
    }

    fn fill(&mut self, at: u64, to: &mut [u8]) -> io::Result<()> {
        self.source.seek(SeekFrom::Start(at))?;
        self.source.read_exact(to)
    }

    fn window(&mut self, at: u64) -> &[u8] {
        if self.held.as_ref().is_none_or(|h| h.0 != at) {
            let mut data = vec![0; (self.size - at).min(WINDOW) as usize];
            if self.fill(at, &mut data).is_err() {
                let step = self.step as usize;
                for (n, part) in data.chunks_mut(step).enumerate() {
                    let place = at + (n * step) as u64;
                    if self.fill(place, part).is_err() {
                        part.fill(0);
                        self.bad.insert(place);
                    }
                }
            }
            self.read += data.len() as u64;
            self.held = Some((at, data));
        }
        &self.held.as_ref().unwrap().1
    }

    /// Up to `len` bytes, fewer at the end of the medium.
    pub fn bytes(&mut self, at: u64, len: usize) -> Vec<u8> {
        let end = at.saturating_add(len as u64).min(self.size);
        let mut out = Vec::with_capacity(end.saturating_sub(at) as usize);
        let mut at = at;
        while at < end {
            let first = at / WINDOW * WINDOW;
            let n = (first + WINDOW).min(end) - at;
            let from = (at - first) as usize;
            out.extend(&self.window(first)[from..from + n as usize]);
            at += n;
        }
        out
    }

    /// Whether a part that starts here could not be read.
    pub fn failed(&self, at: u64, len: u64) -> bool {
        let first = at / self.step * self.step;
        self.bad
            .range(first..at.saturating_add(len))
            .next()
            .is_some()
    }
}

/// A part of the medium as a medium of its own.
struct Slice<'a, S> {
    source: &'a mut S,
    start: u64,
    size: u64,
    at: u64,
}

impl<S: Read + Seek> Read for Slice<'_, S> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        let n = self.size.saturating_sub(self.at).min(to.len() as u64) as usize;
        self.source.seek(SeekFrom::Start(self.start + self.at))?;
        let n = self.source.read(&mut to[..n])?;
        self.at += n as u64;
        Ok(n)
    }
}

impl<S> Seek for Slice<'_, S> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let at = match to {
            SeekFrom::Start(at) => Some(at),
            SeekFrom::Current(by) => self.at.checked_add_signed(by),
            SeekFrom::End(by) => self.size.checked_add_signed(by),
        };
        self.at = at.ok_or(io::ErrorKind::InvalidInput)?;
        Ok(self.at)
    }
}

/// The clusters of an NTFS volume.
pub struct Clusters {
    pub size: u64,
    pub sector: u64,
    pub serial: u64,
    pub bitmap: Read1<Bitmap>,
}

/// A part of the medium where files begin at the same distance.
pub struct Area {
    pub start: u64,
    pub end: u64,
    pub what: String,
    pub clusters: Option<Clusters>,
}

impl Area {
    pub fn block(&self) -> u64 {
        self.clusters.as_ref().map_or(SECTOR, |c| c.size)
    }
    fn bitmap(&self) -> Option<(&Bitmap, u64)> {
        let c = self.clusters.as_ref()?;
        Some((c.bitmap.as_ref().ok()?, c.size))
    }
    /// Whether a file has the cluster now, None without a known $Bitmap.
    pub fn used(&self, at: u64) -> Option<bool> {
        let (bitmap, size) = self.bitmap()?;
        Some(bitmap.used((at - self.start) / size))
    }
    /// The end of the clusters from here that share a state.
    pub fn same(&self, at: u64) -> u64 {
        let Some((bitmap, size)) = self.bitmap() else {
            return self.end;
        };
        let first = (at - self.start) / size;
        let all = (self.end - self.start).div_ceil(size);
        (self.start + (first + bitmap.same(first, all)) * size).min(self.end)
    }
    /// Clusters of a part of the area, and how many of them are in use.
    pub fn count(&self, start: u64, end: u64) -> Option<(u64, u64)> {
        let (_, size) = self.bitmap()?;
        let (mut at, mut used) = (start, 0);
        let end = end.min(self.end);
        while at < end {
            let next = self.same(at);
            if self.used(at) == Some(true) {
                used += (next.min(end) - at).div_ceil(size);
            }
            at = next;
        }
        Some(((end - start).div_ceil(size), used))
    }
}

impl<S: Read + Seek> Medium<S> {
    /// The NTFS volume that starts here, and the end of its last cluster.
    fn ntfs(&mut self, start: u64, end: u64) -> Option<(Clusters, u64)> {
        let boot = self.bytes(start, 512);
        let serial = u64_at(&boot, 72)?;
        let part = Slice {
            source: &mut self.source,
            start,
            size: end - start,
            at: 0,
        };
        let mut v = Volume::new(part).ok()?;
        let clusters = Clusters {
            size: v.cluster,
            sector: v.sector,
            serial,
            bitmap: Bitmap::read(&mut v),
        };
        let last = v.size.min(end - start) / v.cluster * v.cluster;
        Some((clusters, start + last))
    }

    /// Splits the medium. Every byte belongs to one area.
    pub fn areas(&mut self) -> Vec<Area> {
        let mut parts = vec![(0, self.size, String::new())];
        if self.ntfs(0, self.size).is_none() {
            parts = partitions(self);
        }
        let mut areas: Vec<Area> = Vec::new();
        let mut done = 0;
        let sectors = |start, end, what: String| Area {
            start,
            end,
            what,
            clusters: None,
        };
        for (start, end, name) in parts {
            // Tables can name parts that overlap or lie behind the end.
            let (start, end) = (start.max(done), end.min(self.size));
            if start >= end {
                continue;
            }
            if start > done {
                areas.push(sectors(done, start, "Outside of partitions".into()));
            }
            done = end;
            let comma = if name.is_empty() { "" } else { ", " };
            if let Some((clusters, last)) = self.ntfs(start, end) {
                areas.push(Area {
                    start,
                    end: last,
                    what: format!("{name}{comma}NTFS volume"),
                    clusters: Some(clusters),
                });
                if last < end {
                    let what = format!("{name}{comma}after the last cluster");
                    areas.push(sectors(last, end, what));
                }
            } else {
                areas.push(sectors(start, end, format!("{name}{comma}not NTFS")));
            }
        }
        if done < self.size {
            let what = if done == 0 {
                "Whole image, not NTFS"
            } else {
                "Outside of partitions"
            };
            areas.push(sectors(done, self.size, what.into()));
        }
        areas
    }
}

/// Start, end and name of the partitions in an MBR or a GPT.
fn partitions<S: Read + Seek>(m: &mut Medium<S>) -> Vec<(u64, u64, String)> {
    let entries = |b: &[u8]| -> Option<Vec<(u8, u64, u64)>> {
        if b.get(510..512)? != b"\x55\xAA" {
            return None;
        }
        let (all, _) = b[446..510].as_chunks::<16>();
        // Boot sectors of volumes have the same mark and code in this place.
        if all.iter().any(|e| e[0] & 0x7F != 0) {
            return None;
        }
        let number = |e: &[u8], at| u64::from(u32_at(e, at).unwrap_or(0)) * SECTOR;
        Some(
            all.iter()
                .filter(|e| e[4] != 0)
                .map(|e| (e[4], number(e, 8), number(e, 12)))
                .collect(),
        )
    };
    let first = m.bytes(0, 512);
    let Some(main) = entries(&first) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    if main.iter().any(|e| e.0 == 0xEE) {
        found = gpt(m);
    } else {
        for (kind, start, size) in main {
            if !matches!(kind, 0x05 | 0x0F | 0x85) {
                found.push((start, start.saturating_add(size)));
                continue;
            }
            let mut next = start;
            let mut seen = BTreeSet::new();
            while seen.insert(next) && seen.len() < MOST {
                let table = m.bytes(next, 512);
                let Some(table) = entries(&table) else { break };
                let extended = |k: u8| matches!(k, 0x05 | 0x0F | 0x85);
                for e in table.iter().filter(|e| !extended(e.0)) {
                    let at = next.saturating_add(e.1);
                    found.push((at, at.saturating_add(e.2)));
                }
                match table.iter().find(|e| extended(e.0)) {
                    Some(e) => next = start.saturating_add(e.1),
                    None => break,
                }
            }
        }
    }
    found.retain(|(start, end)| *start > 0 && start < end && *start < m.size);
    found.sort_unstable();
    let named = |(n, (start, end))| (start, end, format!("Partition {}", n + 1));
    found.into_iter().enumerate().map(named).collect()
}

fn gpt<S: Read + Seek>(m: &mut Medium<S>) -> Vec<(u64, u64)> {
    for sector in [512, 4096] {
        let head = m.bytes(sector, 92);
        if !head.starts_with(b"EFI PART") {
            continue;
        }
        let number = |at| u64::from(u32_at(&head, at).unwrap_or(0));
        let (count, size) = (number(80) as usize, number(84) as usize);
        if !(128..=4096).contains(&size) {
            continue;
        }
        let table = u64_at(&head, 72).unwrap_or(0).saturating_mul(sector);
        let all = m.bytes(table, count.min(MOST) * size);
        let place = |e: &[u8]| {
            let kind = e[..16].iter().any(|b| *b != 0);
            let (first, last) = (u64_at(e, 32)?, u64_at(e, 40)?);
            let end = last.checked_add(1)?.checked_mul(sector)?;
            kind.then_some((first.checked_mul(sector)?, end))
        };
        return all.chunks_exact(size).filter_map(place).collect();
    }
    Vec::new()
}

/// Opens "D:" or the file of a raw image. The second value tells the drive.
pub fn open(place: &str) -> Read1<(Medium<File>, Option<String>)> {
    let place = place.trim();
    let letter = place.trim_end_matches('\\');
    if letter.len() == 2 && letter.ends_with(':') {
        let drive = super::super::drive(letter).ok_or("not a local drive")?;
        let v = crate::live::volume::open(&drive)?;
        let source = File::open(format!(r"\\.\{drive}")).map_err(|e| io(&e))?;
        crate::live::volume::whole(&source);
        let mut m = Medium::new(source, v.size);
        m.step = v.sector;
        return Ok((m, Some(drive)));
    }
    if place.starts_with(r"\\.\") || place.starts_with(r"\\?\") {
        return Err("type a drive such as D: or the file of a raw image".into());
    }
    let path = Path::new(place);
    if !path.is_file() {
        return Err(format!("{place} is not a file"));
    }
    let mut source = File::open(path).map_err(|e| self::io(&e))?;
    let size = source.seek(SeekFrom::End(0)).map_err(|e| self::io(&e))?;
    let mut m = Medium::new(source, size);
    let head = m.bytes(0, 8);
    let packed: [(&[u8], &str); 8] = [
        (b"EVF\x09\x0D\x0A\xFF", "an E01 image"),
        (b"EVF2\x0D\x0A\x81", "an Ex01 image"),
        (b"LVF\x09", "an L01 image"),
        (b"vhdxfile", "a VHDX disk"),
        (b"conectix", "a dynamic VHD disk"),
        (b"KDMV", "a VMDK disk"),
        (b"QFI\xFB", "a QCOW disk"),
        (b"AFF", "an AFF image"),
    ];
    if let Some((_, what)) = packed.iter().find(|(m, _)| head.starts_with(m)) {
        return Err(format!(
            "{what} cannot be searched, only a raw image or a fixed VHD"
        ));
    }
    Ok((m, None))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::live::volume::image::{Image, put};
    use std::io::Cursor;

    pub fn medium(data: Vec<u8>) -> Medium<Cursor<Vec<u8>>> {
        let size = data.len() as u64;
        Medium::new(Cursor::new(data), size)
    }

    /// Kind, first sector and number of sectors of each partition.
    fn mbr(b: &mut [u8], at: usize, parts: &[(u8, u32, u32)]) {
        for (n, (kind, first, count)) in parts.iter().enumerate() {
            let e = at + 446 + 16 * n;
            b[e + 4] = *kind;
            put(b, e + 8, &first.to_le_bytes());
            put(b, e + 12, &count.to_le_bytes());
        }
        put(b, at + 510, b"\x55\xAA");
    }

    fn told(areas: &[Area]) -> Vec<(u64, u64, &str)> {
        let row = |a: &Area| (a.start / 512, a.end / 512, a.block());
        areas
            .iter()
            .map(|a| (row(a).0, row(a).1, a.what.as_str()))
            .collect()
    }

    #[test]
    fn every_byte_of_a_disk_is_in_one_area() {
        let volume = Image::blank().0;
        let sectors = (volume.len() / 512) as u32;
        let mut disk = vec![0; 1 << 20];
        let last = 200 + sectors;
        mbr(
            &mut disk,
            0,
            &[(7, 100, 50), (5, 180, 1700), (6, 5000, 9), (7, 100, 20)],
        );
        mbr(&mut disk, 180 * 512, &[(7, 20, sectors), (5, 1000, 100)]);
        mbr(&mut disk, 1180 * 512, &[(0x83, 10, 20), (5, 0, 100)]);
        put(&mut disk, 200 * 512, &volume);
        let areas = medium(disk).areas();
        assert_eq!(
            told(&areas),
            [
                (0, 100, "Outside of partitions"),
                (100, 120, "Partition 1, not NTFS"),
                (120, 150, "Partition 2, not NTFS"),
                (150, 200, "Outside of partitions"),
                (200, u64::from(last), "Partition 3, NTFS volume"),
                (u64::from(last), 1190, "Outside of partitions"),
                (1190, 1210, "Partition 4, not NTFS"),
                (1210, 2048, "Outside of partitions"),
            ]
        );
        assert_eq!((areas[4].block(), areas[5].block()), (1024, 512));
    }

    #[test]
    fn a_gpt_and_a_plain_volume_are_read() {
        let volume = Image::blank().0;
        let mut disk = vec![0; 1 << 20];
        mbr(&mut disk, 0, &[(0xEE, 1, u32::MAX)]);
        put(&mut disk, 512, b"EFI PART");
        put(&mut disk, 512 + 72, &2u64.to_le_bytes());
        put(&mut disk, 512 + 80, &4u32.to_le_bytes());
        put(&mut disk, 512 + 84, &128u32.to_le_bytes());
        disk[1024] = 1;
        put(&mut disk, 1024 + 32, &300u64.to_le_bytes());
        put(&mut disk, 1024 + 40, &1299u64.to_le_bytes());
        put(&mut disk, 300 * 512, &volume);
        let areas = medium(disk).areas();
        let end = 300 + volume.len() as u64 / 512;
        assert_eq!(
            told(&areas),
            [
                (0, 300, "Outside of partitions"),
                (300, end, "Partition 1, NTFS volume"),
                (end, 1300, "Partition 1, after the last cluster"),
                (1300, 2048, "Outside of partitions"),
            ]
        );
        let size = volume.len() as u64 / 512;
        assert_eq!(told(&medium(volume).areas()), [(0, size, "NTFS volume")]);
        let areas = medium(vec![7; 1000]).areas();
        assert_eq!((areas.len(), areas[0].end), (1, 1000));
        assert_eq!(areas[0].what, "Whole image, not NTFS");
    }

    /// Fails on one sector.
    struct Broken(Cursor<Vec<u8>>, u64);
    impl Read for Broken {
        fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
            let at = self.0.position();
            if at < self.1 + 512 && self.1 < at + to.len() as u64 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.0.read(to)
        }
    }
    impl Seek for Broken {
        fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
            self.0.seek(to)
        }
    }

    #[test]
    fn a_sector_that_fails_is_zeros_and_told() {
        let mut m = Medium::new(Broken(Cursor::new(vec![7; 300 << 10]), 1024), 300 << 10);
        let data = m.bytes(0, 300 << 10);
        assert_eq!(data.iter().filter(|b| **b == 0).count(), 512);
        assert_eq!(m.bad.iter().copied().collect::<Vec<_>>(), [1024]);
        assert!(m.failed(1500, 1) && m.failed(0, 1025));
        assert!(!m.failed(0, 1024) && !m.failed(1536, 9));
        assert_eq!(m.bytes((300 << 10) - 3, 10).len(), 3);
        assert!(m.bytes(400 << 10, 10).is_empty());
    }
}
