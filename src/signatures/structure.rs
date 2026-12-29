//! DEL-10. Where a file of a known format ends and whether its parts fit
//! together. Contents are not opened: a consistent structure is no proof that
//! the file is whole or that all of it belongs to one file.
use super::End;
use crate::evtx::crc32;
use crate::live::inflate::inflate;
use crate::prefetch::xpress;

type Told<T> = std::result::Result<T, String>;

/// Checks that a signature can name.
pub const NAMES: [&str; 19] = [
    "7z", "bmp", "cab", "evtx", "gif", "gzip", "jpeg", "lnk", "mp4", "ole", "pdf", "pe", "png",
    "prefetch", "pst", "regf", "riff", "sqlite", "zip",
];

/// The largest part that is read at once to check a sum.
const LARGEST_PART: u64 = 64 << 20;
const PIECE: usize = 64 << 10;

/// Bytes from the start of a found file, fewer at the end of the medium.
pub trait Bytes {
    fn at(&mut self, at: u64, len: usize) -> Vec<u8>;
}

impl Bytes for &[u8] {
    fn at(&mut self, at: u64, len: usize) -> Vec<u8> {
        let from = usize::try_from(at).unwrap_or(usize::MAX).min(self.len());
        self[from..self.len().min(from.saturating_add(len))].to_vec()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Found {
    pub size: u64,
    pub end: End,
    /// The end is known, but a part does not fit.
    pub problem: Option<String>,
    pub extension: Option<&'static str>,
}

/// Reads fields inside of the size limit.
struct Fields<'a> {
    bytes: &'a mut dyn Bytes,
    limit: u64,
    problem: Option<String>,
}

macro_rules! numbers {
    ($($name:ident $kind:ident $from:ident;)*) => {$(
        fn $name(&mut self, at: u64) -> Told<u64> {
            const LEN: usize = size_of::<$kind>();
            let data = self.get(at, LEN)?;
            Ok(u64::from($kind::$from(*data.first_chunk::<LEN>().unwrap())))
        }
    )*};
}

impl Fields<'_> {
    fn get(&mut self, at: u64, len: usize) -> Told<Vec<u8>> {
        let short = || {
            format!(
                "the file ends before byte {}",
                at.saturating_add(len as u64)
            )
        };
        if at
            .checked_add(len as u64)
            .is_none_or(|end| end > self.limit)
        {
            return Err(short());
        }
        let data = self.bytes.at(at, len);
        if data.len() < len {
            return Err(short());
        }
        Ok(data)
    }
    /// Up to `len` bytes, fewer at the limit.
    fn some(&mut self, at: u64, len: usize) -> Vec<u8> {
        let len = self.limit.saturating_sub(at).min(len as u64) as usize;
        self.bytes.at(at, len)
    }
    numbers! {
        u8 u8 from_le_bytes;
        le16 u16 from_le_bytes;
        le32 u32 from_le_bytes;
        le64 u64 from_le_bytes;
        be16 u16 from_be_bytes;
        be32 u32 from_be_bytes;
        be64 u64 from_be_bytes;
    }
    /// Keeps the first problem.
    fn wrong(&mut self, why: impl Into<String>) {
        self.problem.get_or_insert_with(|| why.into());
    }
    fn done(self, size: u64, end: End, extension: Option<&'static str>) -> Told<Found> {
        Ok(Found {
            size,
            end,
            problem: self.problem,
            extension,
        })
    }
}

pub fn check(name: &str, bytes: &mut dyn Bytes, limit: u64) -> Told<Found> {
    let f = Fields {
        bytes,
        limit,
        problem: None,
    };
    match name {
        "7z" => seven_zip(f),
        "bmp" => bmp(f),
        "cab" => cab(f),
        "evtx" => evtx(f),
        "gif" => gif(f),
        "gzip" => gzip(f),
        "jpeg" => jpeg(f),
        "lnk" => lnk(f),
        "mp4" => mp4(f),
        "ole" => ole(f),
        "pe" => pe(f),
        "png" => png(f),
        "prefetch" => prefetch(f),
        "pst" => pst(f),
        "regf" => regf(f),
        "riff" => riff(f),
        "sqlite" => sqlite(f),
        "zip" => zip(f),
        _ => Err("the program has no check for this format".into()),
    }
}

fn jpeg(mut f: Fields) -> Told<Found> {
    let (mut at, mut frame, mut scan) = (2, false, false);
    loop {
        let mut pair = f.get(at, 2)?;
        while pair == [0xFF, 0xFF] {
            at += 1;
            pair = f.get(at, 2)?;
        }
        let [0xFF, mark] = pair[..] else {
            return Err(format!("there is no marker at byte {at}"));
        };
        match mark {
            0xD9 => {
                if !frame || !scan {
                    f.wrong("there is no picture before the end marker");
                }
                return f.done(at + 2, End::Structure, None);
            }
            0xC0..=0xCF if ![0xC4, 0xC8, 0xCC].contains(&mark) => {
                if std::mem::replace(&mut frame, true) {
                    return Err(format!("a second frame begins at byte {at}"));
                }
            }
            0xC4 | 0xCC | 0xDA..=0xDF | 0xE0..=0xEF | 0xFE => {}
            _ => return Err(format!("the marker at byte {at} does not belong there")),
        }
        let len = f.be16(at + 2)?;
        if len < 2 {
            return Err(format!("the part at byte {at} has no size"));
        }
        at += 2 + len;
        if mark != 0xDA {
            continue;
        }
        scan = true;
        // Compressed data go on to the next marker that is no restart.
        loop {
            let data = f.some(at, PIECE);
            if data.len() < 2 {
                return Err("the file ends inside of the picture".into());
            }
            let next = data
                .windows(2)
                .position(|w| w[0] == 0xFF && !matches!(w[1], 0 | 0xD0..=0xD7 | 0xFF));
            match next {
                Some(n) => {
                    at += n as u64;
                    break;
                }
                None => at += data.len() as u64 - 1,
            }
        }
    }
}

fn png(mut f: Fields) -> Told<Found> {
    let mut at = 8;
    loop {
        let len = f.be32(at)?;
        let kind = f.get(at + 4, 4)?;
        if len > i32::MAX as u64 || !kind.iter().all(u8::is_ascii_alphabetic) {
            return Err(format!("there is no chunk at byte {at}"));
        }
        if (at == 8) != (kind == *b"IHDR") {
            return Err("the first chunk is not the picture header".into());
        }
        let name = String::from_utf8_lossy(&kind).into_owned();
        let sum = f.be32(at + 8 + len)?;
        if len > LARGEST_PART {
            f.wrong(format!("the chunk {name} is too large to check"));
        } else {
            let data = f.get(at + 8, len as usize)?;
            if u64::from(crc32(&[&kind, &data])) != sum {
                f.wrong(format!("the sum of the chunk {name} at byte {at} is wrong"));
            }
        }
        at += 12 + len;
        if name == "IEND" {
            return f.done(at, End::Structure, None);
        }
    }
}

fn gif(mut f: Fields) -> Told<Found> {
    let table = |flags: u64| match flags & 0x80 {
        0 => 0,
        _ => 3 << ((flags & 7) + 1),
    };
    let mut at = 13 + table(f.u8(10)?);
    let mut pictures = 0;
    loop {
        match f.u8(at)? {
            0x3B => {
                if pictures == 0 {
                    f.wrong("there is no picture in it");
                }
                return f.done(at + 1, End::Structure, None);
            }
            0x21 => at += 2,
            0x2C => {
                pictures += 1;
                at += 11 + table(f.u8(at + 9)?);
            }
            _ => return Err(format!("there is no block at byte {at}")),
        }
        loop {
            let len = f.u8(at)?;
            at += 1 + len;
            if len == 0 {
                break;
            }
        }
    }
}

fn bmp(mut f: Fields) -> Told<Found> {
    let (size, pixels, head) = (f.le32(2)?, f.le32(10)?, f.le32(14)?);
    if ![12, 40, 52, 56, 64, 108, 124].contains(&head) || pixels < 14 + head || size < pixels {
        return Err("the sizes in the header do not fit".into());
    }
    let (planes, bits, packed) = if head == 12 {
        (f.le16(22)?, f.le16(24)?, 0)
    } else {
        (f.le16(26)?, f.le16(28)?, f.le32(30)?)
    };
    if planes != 1 || ![0, 1, 4, 8, 16, 24, 32].contains(&bits) {
        return Err("the header does not describe a picture".into());
    }
    if packed == 0 || packed == 3 {
        let (wide, high) = if head == 12 {
            (f.le16(18)?, f.le16(20)?)
        } else {
            let high = f.le32(22)? as u32 as i32;
            (f.le32(18)?, u64::from(high.unsigned_abs()))
        };
        let row = (wide * bits).div_ceil(32) * 4;
        if row.checked_mul(high).is_none_or(|all| pixels + all > size) {
            f.wrong("the picture is larger than the file");
        }
    }
    f.done(size, End::Header, None)
}

fn riff(mut f: Fields) -> Told<Found> {
    let mut end = 8 + f.le32(4)?;
    let kind = match &f.get(8, 4)?[..] {
        b"WAVE" => Some("wav"),
        b"AVI " => Some("avi"),
        b"WEBP" => Some("webp"),
        b"ACON" => Some("ani"),
        _ => None,
    };
    let mut at = 12;
    while at + 8 <= end && end <= f.limit {
        let (id, len) = (f.get(at, 4)?, f.le32(at + 4)?);
        if !id.iter().all(|b| (0x20..0x7F).contains(b)) {
            f.wrong(format!("there is no chunk at byte {at}"));
            break;
        }
        at += 8 + len;
        if at > end {
            f.wrong("the last chunk is larger than the file");
        }
        at += len % 2;
    }
    // A long video goes on in more parts of the same kind.
    while kind == Some("avi") && end <= f.limit {
        let next = f.some(end, 12);
        if next.len() < 12 || !next.starts_with(b"RIFF") || !next.ends_with(b"AVIX") {
            break;
        }
        end += 8 + f.le32(end + 4)?;
    }
    f.done(end, End::Header, kind)
}

/// `end` is behind the last end mark.
pub fn pdf(bytes: &mut dyn Bytes, end: u64, limit: u64) -> (u64, Told<()>) {
    let mut f = Fields {
        bytes,
        limit,
        problem: None,
    };
    let line = match &f.some(end, 2)[..] {
        [b'\r', b'\n'] => 2,
        [b'\r' | b'\n', ..] => 1,
        _ => 0,
    };
    let state = (|| {
        let from = end.saturating_sub(1024);
        let tail = f.get(from, (end - from) as usize)?;
        let mark = b"startxref";
        let at = tail.windows(mark.len()).rposition(|w| w == mark);
        let rest = &tail[at.ok_or("the place of the object table is missing")? + mark.len()..];
        let digits: Vec<u8> = rest
            .iter()
            .skip_while(|b| b.is_ascii_whitespace())
            .take_while(|b| b.is_ascii_digit())
            .copied()
            .collect();
        let place = String::from_utf8_lossy(&digits).parse::<u64>();
        let place = place.map_err(|_| "the place of the object table is missing")?;
        let table = f.some(place, 32);
        let table = table.trim_ascii_start();
        let object =
            table.first().is_some_and(u8::is_ascii_digit) && table.windows(3).any(|w| w == b"obj");
        if place >= end || !(table.starts_with(b"xref") || object) {
            return Err(format!("there is no object table at byte {place}"));
        }
        Ok(())
    })();
    (end + line, state)
}

/// The place and size of the central directory, its number of entries and
/// the end of the archive.
fn directory(f: &mut Fields, at: u64) -> Option<(u64, u64, u64, u64)> {
    let end = at + 22 + f.le16(at + 20).ok()?;
    let (count, size, place) = (
        f.le16(at + 10).ok()?,
        f.le32(at + 12).ok()?,
        f.le32(at + 16).ok()?,
    );
    if place + size == at {
        return Some((place, size, count, end));
    }
    // The larger layout has a record of its own and a pointer to it.
    let pointer = at.checked_sub(20)?;
    if f.get(pointer, 4).ok()? != *b"PK\x06\x07" {
        return None;
    }
    let record = f.le64(pointer + 8).ok()?;
    if record >= pointer || f.get(record, 4).ok()? != *b"PK\x06\x06" {
        return None;
    }
    let (count, size, place) = (
        f.le64(record + 32).ok()?,
        f.le64(record + 40).ok()?,
        f.le64(record + 48).ok()?,
    );
    (place.checked_add(size)? == record).then_some((place, size, count, end))
}

fn zip(mut f: Fields) -> Told<Found> {
    let mut at = 0;
    // Entries with a known size are passed over.
    loop {
        let head = f.some(at, 30);
        if head.len() < 30 || !head.starts_with(b"PK\x03\x04") {
            break;
        }
        let two = |n: usize| u64::from(u16::from_le_bytes([head[n], head[n + 1]]));
        let packed = two(18) | two(20) << 16;
        let next = at + 30 + two(26) + two(28) + packed;
        if two(6) & 8 != 0 || packed == u64::from(u32::MAX) || next > f.limit {
            break;
        }
        at = next;
    }
    let found = 'search: loop {
        let data = f.some(at, PIECE);
        if data.len() < 22 {
            return Err("the end of the archive is missing".into());
        }
        for n in 0..data.len() - 3 {
            if data[n] == b'P'
                && data[n..].starts_with(b"PK\x05\x06")
                && let Some(found) = directory(&mut f, at + n as u64)
            {
                break 'search found;
            }
        }
        at += data.len() as u64 - 3;
    };
    let (place, size, count, end) = found;
    if size > LARGEST_PART {
        f.wrong("the list of files is too large to check");
        return f.done(end, End::Structure, None);
    }
    let list = f.get(place, size as usize)?;
    let (mut rest, mut seen, mut names) = (&list[..], 0, Vec::new());
    while rest.len() >= 46 && rest.starts_with(b"PK\x01\x02") {
        let two = |n: usize| usize::from(u16::from_le_bytes([rest[n], rest[n + 1]]));
        let (name, more) = (two(28), two(30) + two(32));
        let Some(text) = rest.get(46..46 + name) else {
            break;
        };
        let start = (two(42) | two(44) << 16) as u64;
        if start != u64::from(u32::MAX) {
            let head = f.some(start, 30 + name);
            if !head.starts_with(b"PK\x03\x04") || head.get(30..) != Some(text) {
                let text = String::from_utf8_lossy(text);
                f.wrong(format!("the entry of {text:?} is not at byte {start}"));
            }
        }
        if names.len() < 2000 {
            names.push(String::from_utf8_lossy(text).into_owned());
        }
        seen += 1;
        rest = rest.get(46 + name + more..).unwrap_or(&[]);
    }
    if seen != count {
        f.wrong(format!("the list has {seen} of {count} files"));
    }
    let any = |start: &str| names.iter().any(|n| n.starts_with(start));
    let extension = if any("[Content_Types].xml") && any("word/") {
        Some("docx")
    } else if any("[Content_Types].xml") && any("xl/") {
        Some("xlsx")
    } else if any("[Content_Types].xml") && any("ppt/") {
        Some("pptx")
    } else if any("AndroidManifest.xml") {
        Some("apk")
    } else if names.first().is_some_and(|n| n == "mimetype") {
        let text = f.some(38, 60);
        [
            (&b"application/epub+zip"[..], "epub"),
            (b"application/vnd.oasis.opendocument.text", "odt"),
            (b"application/vnd.oasis.opendocument.spreadsheet", "ods"),
            (b"application/vnd.oasis.opendocument.presentation", "odp"),
        ]
        .into_iter()
        .find(|(kind, _)| text.starts_with(kind))
        .map(|(_, e)| e)
    } else if any("META-INF/MANIFEST.MF") {
        Some("jar")
    } else {
        None
    };
    f.done(end, End::Structure, extension)
}

fn seven_zip(mut f: Fields) -> Told<Found> {
    let start = f.get(12, 20)?;
    if u64::from(crc32(&[&start])) != f.le32(8)? {
        return Err("the sum of the header is wrong".into());
    }
    let (at, len, sum) = (f.le64(12)?, f.le64(20)?, f.le32(28)?);
    let at = at.checked_add(32);
    let end = at.and_then(|at| at.checked_add(len));
    let (Some(at), Some(end)) = (at, end) else {
        return Err("the sizes in the header do not fit".into());
    };
    if end <= f.limit {
        if len > LARGEST_PART {
            f.wrong("the list of files is too large to check");
        } else if u64::from(crc32(&[&f.get(at, len as usize)?])) != sum {
            f.wrong("the sum of the list of files is wrong");
        }
    }
    f.done(end, End::Header, None)
}

fn cab(mut f: Fields) -> Told<Found> {
    let mut size = f.le32(8)?;
    let (files, folders, flags) = (f.le32(16)?, f.le16(26)?, f.le16(30)?);
    if f.le16(24)? != 0x0103 || files >= size || folders == 0 {
        return Err("the sizes in the header do not fit".into());
    }
    if flags == 0 {
        for n in 0..folders {
            if f.le32(36 + n * 8)? >= size {
                f.wrong("the content of a folder begins behind the end");
            }
        }
    }
    // A digital signature is stored behind the archive.
    if flags & 4 != 0 && f.le16(36)? == 20 && f.le32(44)? == size {
        size += f.le32(48)?;
    }
    f.done(size, End::Header, None)
}

fn ole(mut f: Fields) -> Told<Found> {
    const FREE: u32 = u32::MAX;
    let shift = f.le16(30)?;
    if ![9, 12].contains(&shift) || f.le16(28)? != 0xFFFE {
        return Err("the header is not whole".into());
    }
    let size = 1u64 << shift;
    let place = |n: u32| (u64::from(n) + 1) * size;
    let numbers = |data: &[u8]| -> Vec<u32> {
        let parts = data.as_chunks::<4>().0.iter();
        parts.map(|b| u32::from_le_bytes(*b)).collect()
    };
    let (count, first, mut more) = (f.le32(44)?, f.le32(48)? as u32, f.le32(68)? as u32);
    if count == 0 || count * size * (size / 4) > f.limit.saturating_add(size * size) {
        return Err("the sector table does not fit".into());
    }
    let mut tables = numbers(&f.get(76, 436)?);
    while (tables.len() as u64) < count && more < 0xFFFF_FFFA {
        let next = numbers(&f.get(place(more), size as usize)?);
        let (list, last) = next.split_at(next.len() - 1);
        tables.extend(list);
        more = last[0];
    }
    tables.truncate(count as usize);
    if (tables.len() as u64) < count {
        return Err("the sector table is not whole".into());
    }
    let mut sectors = Vec::new();
    for n in tables {
        if n >= 0xFFFF_FFFA {
            return Err("the sector table is not whole".into());
        }
        sectors.extend(numbers(&f.get(place(n), size as usize)?));
    }
    let last = sectors.iter().rposition(|n| *n != FREE);
    let end = place(last.ok_or("the sector table is empty")? as u32) + size;
    let (mut n, mut kind, mut start) = (first, None, true);
    for _ in 0..1000 {
        if n >= 0xFFFF_FFFA {
            break;
        }
        let data = f.get(place(n), size as usize)?;
        for entry in data.as_chunks::<128>().0 {
            if std::mem::take(&mut start) && entry[66] != 5 {
                f.wrong("the first entry is not the root");
            }
            let len = usize::from(u16::from_le_bytes([entry[64], entry[65]])).min(64);
            let units = entry[..len.saturating_sub(2)].as_chunks::<2>().0;
            let units: Vec<_> = units.iter().map(|b| u16::from_le_bytes(*b)).collect();
            let found = match &*String::from_utf16_lossy(&units) {
                "WordDocument" => "doc",
                "Workbook" | "Book" => "xls",
                "PowerPoint Document" => "ppt",
                "VisioDocument" => "vsd",
                "__properties_version1.0" => "msg",
                "DestList" => "automaticDestinations-ms",
                _ => continue,
            };
            kind.get_or_insert(found);
        }
        let Some(next) = sectors.get(n as usize) else {
            f.wrong("the list of streams is not whole");
            break;
        };
        n = *next;
    }
    f.done(end, End::Structure, kind)
}

fn sqlite(mut f: Fields) -> Told<Found> {
    let page = match f.be16(16)? {
        1 => 65536,
        n => n,
    };
    if page < 512 || !page.is_power_of_two() {
        return Err("the page size is wrong".into());
    }
    let count = f.be32(28)?;
    if count == 0 || f.be32(24)? != f.be32(92)? {
        return Err("the number of pages in the header is not up to date".into());
    }
    if ![5, 13].contains(&f.u8(100)?) {
        f.wrong("the first page is not a table");
    }
    f.done(page * count, End::Header, None)
}

fn pe(mut f: Fields) -> Told<Found> {
    let at = f.le32(60)?;
    if !(4..=1 << 20).contains(&at) || f.get(at, 4)? != *b"PE\0\0" {
        return Err("there is no program header".into());
    }
    let (sections, optional, flags) = (f.le16(at + 6)?, f.le16(at + 20)?, f.le16(at + 22)?);
    let head = at + 24;
    let list = match f.le16(head)? {
        0x10B => 96,
        0x20B => 112,
        _ => return Err("the program header is not whole".into()),
    };
    if sections == 0 || sections > 96 {
        return Err("the number of sections is wrong".into());
    }
    let mut end = f.le32(head + 60)?;
    for n in 0..sections {
        let entry = head + optional + n * 40;
        let (len, place) = (f.le32(entry + 16)?, f.le32(entry + 20)?);
        if len > 0 {
            end = end.max(place + len);
        }
    }
    // Names for a debugger, in programs from other compilers.
    let (names, count) = (f.le32(at + 12)?, f.le32(at + 16)?);
    if names != 0 {
        let texts = names + count * 18;
        match f.le32(texts) {
            Ok(len) if names >= end && names - end < PIECE as u64 => end = texts + len.max(4),
            _ => f.wrong("the list of names is not behind the sections"),
        }
    }
    // The fifth directory is the digital signature, with a place in the file.
    if f.le32(head + list - 4)? > 4 && optional >= list + 40 {
        let (place, len) = (f.le32(head + list + 32)?, f.le32(head + list + 36)?);
        if len > 0 && place >= end && place - end < PIECE as u64 {
            end = place + len;
        } else if len > 0 {
            f.wrong("the digital signature is not behind the sections");
        }
    }
    let (sum, mine) = (f.le32(head + 64)?, head + 64);
    if sum != 0 && end <= f.limit.min(LARGEST_PART) {
        let data = f.get(0, end as usize)?;
        let mut total = 0u64;
        for (n, pair) in data.chunks(2).enumerate() {
            if !(mine..mine + 4).contains(&(n as u64 * 2)) {
                total += u64::from(pair[0]) | u64::from(*pair.get(1).unwrap_or(&0)) << 8;
            }
        }
        while total > 0xFFFF {
            total = (total & 0xFFFF) + (total >> 16);
        }
        if total + end != sum {
            f.wrong("the checksum does not fit, or there are data behind the last section");
        }
    }
    let kind = if flags & 0x2000 != 0 {
        "dll"
    } else if f.le16(head + 68)? == 1 {
        "sys"
    } else {
        "exe"
    };
    f.done(end, End::Structure, Some(kind))
}

fn evtx(mut f: Fields) -> Told<Found> {
    let head = f.get(0, 128)?;
    let (block, count) = (f.le16(40)?, f.le16(42)?);
    if block < 128 {
        return Err("the header is not whole".into());
    }
    if u64::from(crc32(&[&head[..120]])) != f.le32(124)? {
        f.wrong("the sum of the header is wrong");
    }
    let mut n = 0;
    loop {
        let at = block + n * 65536;
        let chunk = f.some(at, 512);
        if chunk.len() < 512 || !chunk.starts_with(b"ElfChnk\0") {
            if n < count {
                f.wrong(format!("part {} of {count} is missing", n + 1));
                n = count;
            }
            // Space kept for later events is not told in the header.
            return f.done(block + n * 65536, End::Structure, None);
        }
        if crc32(&[&chunk[..120], &chunk[128..]]).to_le_bytes() != chunk[124..128] {
            f.wrong(format!("the sum of part {} is wrong", n + 1));
        }
        n += 1;
    }
}

fn lnk(mut f: Fields) -> Told<Found> {
    let flags = f.le32(20)?;
    let mut at = 76;
    if flags & 1 != 0 {
        at += 2 + f.le16(at)?;
    }
    if flags & 2 != 0 {
        let len = f.le32(at)?;
        if len < 28 {
            return Err("the part about the volume is not whole".into());
        }
        at += len;
    }
    for bit in 2..7 {
        if flags & 1 << bit != 0 {
            let wide = if flags & 0x80 != 0 { 2 } else { 1 };
            at += 2 + f.le16(at)? * wide;
        }
    }
    loop {
        let len = f.le32(at)?;
        if len < 4 {
            return f.done(at + 4, End::Structure, None);
        }
        if len < 8 || f.le32(at + 4)? >> 16 != 0xA000 {
            return Err(format!("there is no part at byte {at}"));
        }
        at += len;
    }
}

fn prefetch(mut f: Fields) -> Told<Found> {
    let known = |v: u64| [17, 23, 26, 30, 31].contains(&v);
    let head = f.get(0, 8)?;
    if head.ends_with(b"SCCA") {
        let (version, size) = (f.le32(0)?, f.le32(12)?);
        if !known(version) || size < 84 {
            return Err("the header is not whole".into());
        }
        return f.done(size, End::Header, None);
    }
    if !head.starts_with(b"MAM") || head[3] & 0x7F != 4 {
        return Err("the header is not whole".into());
    }
    let (size, from) = (f.le32(4)?, if head[3] & 0x80 == 0 { 8 } else { 12 });
    if !(84..=32 << 20).contains(&size) {
        return Err("the size of the content is wrong".into());
    }
    // Packed data are hardly longer than the content.
    let packed = f.some(from, size as usize + (1 << 20));
    let out = xpress::decompress(&packed, size as usize)
        .map_err(|_| "the content cannot be unpacked".to_owned())?;
    let part = |at: usize| u32::from_le_bytes(*out.bytes[at..].first_chunk().unwrap());
    if &out.bytes[4..8] != b"SCCA" || !known(part(0).into()) {
        return Err("the content is not a prefetch file".into());
    }
    if u64::from(part(12)) != size {
        f.wrong("the size of the content does not fit");
    }
    f.done(from + out.end as u64, End::Structure, None)
}

fn regf(mut f: Fields) -> Told<Found> {
    let head = f.get(0, 512)?;
    let size = f.le32(40)?;
    if size == 0 || size % 4096 != 0 {
        return Err("the size in the header is wrong".into());
    }
    let parts = head[..508].as_chunks::<4>().0.iter();
    let sum = match parts.fold(0, |sum, b| sum ^ u32::from_le_bytes(*b)) {
        0 => 1,
        u32::MAX => u32::MAX - 1,
        sum => sum,
    };
    if sum.to_le_bytes() != head[508..] {
        f.wrong("the sum of the header is wrong");
    }
    let mut at = 4096;
    while at < 4096 + size && 4096 + size <= f.limit {
        let len = f.le32(at + 8)?;
        if f.get(at, 4)? != *b"hbin" || len == 0 || len % 4096 != 0 {
            f.wrong(format!("there is no block of keys at byte {at}"));
            break;
        }
        at += len;
    }
    f.done(4096 + size, End::Header, None)
}

fn mp4(mut f: Fields) -> Told<Found> {
    const KNOWN: [&[u8; 4]; 19] = [
        b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"uuid", b"moof", b"mfra", b"pnot",
        b"udta", b"meta", b"sidx", b"styp", b"ssix", b"prft", b"emsg", b"pdin", b"mfro",
    ];
    let kind = match &f.get(8, 4)?[..] {
        b"qt  " => "mov",
        b"heic" | b"heix" | b"hevc" | b"mif1" | b"msf1" => "heic",
        b"avif" | b"avis" => "avif",
        b"M4A " | b"M4B " => "m4a",
        b"3gp4" | b"3gp5" | b"3gp6" => "3gp",
        _ => "mp4",
    };
    let (mut at, mut index, mut content) = (0, false, false);
    loop {
        let head = f.some(at, 8);
        let Some(name) = head.get(4..).filter(|n| KNOWN.iter().any(|k| k[..] == **n)) else {
            break;
        };
        index |= name == b"moov" || name == b"meta";
        content |= name == b"mdat";
        let len = match f.be32(at)? {
            0 => return Err("the last part has no size".into()),
            1 => f.be64(at + 8)?,
            len => len,
        };
        if len < 8 {
            return Err(format!("the part at byte {at} has no size"));
        }
        at = at.checked_add(len).ok_or("a part has a wrong size")?;
        if at > f.limit {
            break;
        }
    }
    if !index || !content {
        f.wrong(if index {
            "there is no content in it"
        } else {
            "the index of the content is missing"
        });
    }
    f.done(at, End::Structure, Some(kind))
}

fn pst(mut f: Fields) -> Told<Found> {
    let kind = match &f.get(8, 2)?[..] {
        b"SM" => "pst",
        b"SO" => "ost",
        _ => return Err("the header is not whole".into()),
    };
    let size = match f.le16(10)? {
        14 | 15 => f.le32(168)?,
        23.. => f.le64(184)?,
        _ => return Err("the version is not known".into()),
    };
    if size < 564 {
        return Err("the size in the header is wrong".into());
    }
    f.done(size, End::Header, Some(kind))
}

fn gzip(mut f: Fields) -> Told<Found> {
    let flags = f.u8(3)?;
    let mut at = 10;
    if flags & 0xE0 != 0 {
        return Err("the header is not whole".into());
    }
    if flags & 4 != 0 {
        at += 2 + f.le16(at)?;
    }
    for bit in [8, 16] {
        if flags & bit != 0 {
            let text = f.some(at, 4096);
            let end = text.iter().position(|b| *b == 0);
            at += end.ok_or("the name in the header is not whole")? as u64 + 1;
        }
    }
    if flags & 2 != 0 {
        at += 2;
    }
    // Most hits by chance fail in the first piece.
    let mut len = PIECE;
    let (out, taken) = loop {
        let data = f.some(at, len);
        if let Some(found) = inflate(&data, LARGEST_PART as usize) {
            break found;
        }
        if data.len() < len || len as u64 >= LARGEST_PART {
            return Err("the content cannot be unpacked, or is too large to check".into());
        }
        len = (len * 8).min(LARGEST_PART as usize);
    };
    at += taken as u64;
    if u64::from(crc32(&[&out])) != f.le32(at)? || out.len() as u64 != f.le32(at + 4)? {
        f.wrong("the sum of the content is wrong");
    }
    f.done(at + 8, End::Structure, None)
}

#[cfg(test)]
pub mod tests;
