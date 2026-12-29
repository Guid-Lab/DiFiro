//! Facts of pictures and films: Exif with position, XMP and text parts.
use super::facts::{Facts, bytes, unix};
use super::pdf::packet;
use super::read::{be32, eight, text, u16, u32, wide};
use super::source::Source;
use crate::live::inflate::unzlib;

const PICTURE: &str = "Picture";
const POSITION: &str = "Position";
const PART: usize = 16 << 20;

struct Tiff<'a> {
    source: &'a mut Source,
    big: bool,
}

struct Field {
    tag: u16,
    kind: u16,
    data: Vec<u8>,
}

impl Tiff<'_> {
    fn n16(&self, b: &[u8], at: usize) -> Option<u16> {
        u16(b, at).map(|v| if self.big { v.swap_bytes() } else { v })
    }
    fn n32(&self, b: &[u8], at: usize) -> Option<u32> {
        u32(b, at).map(|v| if self.big { v.swap_bytes() } else { v })
    }

    fn fields(&mut self, at: u32) -> Option<Vec<Field>> {
        let head = self.source.exact(at.into(), 2)?;
        let count = usize::from(self.n16(&head, 0)?).min(1_000);
        let list = self.source.exact(u64::from(at) + 2, count * 12)?;
        let mut out = Vec::new();
        for e in list.as_chunks::<12>().0.iter() {
            let (tag, kind) = (self.n16(e, 0)?, self.n16(e, 2)?);
            let unit = match kind {
                1 | 2 | 6 | 7 => 1,
                3 | 8 => 2,
                4 | 9 | 11 | 13 => 4,
                5 | 10 | 12 => 8,
                _ => continue,
            };
            let len = (self.n32(e, 4)? as usize).saturating_mul(unit);
            if len > PART {
                continue;
            }
            let data = if len <= 4 {
                e[8..8 + len].to_vec()
            } else {
                let from = self.n32(e, 8)?;
                match self.source.exact(from.into(), len) {
                    Some(d) => d,
                    None => continue,
                }
            };
            out.push(Field { tag, kind, data });
        }
        Some(out)
    }

    fn numbers(&self, f: &Field) -> Vec<f64> {
        let ratio = |c: &[u8; 8]| {
            let (a, b) = (self.n32(c, 0).unwrap_or(0), self.n32(c, 4).unwrap_or(0));
            if f.kind == 10 {
                f64::from(a as i32) / f64::from(b as i32)
            } else {
                f64::from(a) / f64::from(b)
            }
        };
        match f.kind {
            1 | 7 => f.data.iter().map(|&v| f64::from(v)).collect(),
            3 => f
                .data
                .as_chunks::<2>()
                .0
                .iter()
                .filter_map(|c| self.n16(c, 0))
                .map(f64::from)
                .collect(),
            4 => f
                .data
                .as_chunks::<4>()
                .0
                .iter()
                .filter_map(|c| self.n32(c, 0))
                .map(f64::from)
                .collect(),
            5 | 10 => f.data.as_chunks::<8>().0.iter().map(ratio).collect(),
            _ => Vec::new(),
        }
    }

    fn show(&self, f: &Field) -> Option<String> {
        if f.kind == 2 {
            return Some(text(&f.data));
        }
        let v = *self.numbers(f).first()?;
        v.is_finite().then(|| match f.tag {
            0x829a if v > 0.0 && v < 0.5 => format!("1/{:.0} s", 1.0 / v),
            0x829a => format!("{v} s"),
            0x829d => format!("f/{v:.1}"),
            0x920a => format!("{v:.1} mm"),
            _ => v.to_string(),
        })
    }
}

fn title(tag: u16) -> Option<&'static str> {
    Some(match tag {
        0x100 | 0xa002 => "Width",
        0x101 | 0xa003 => "Height",
        0x10e => "Description",
        0x10f => "Camera maker",
        0x110 => "Camera model",
        0x112 => "Orientation",
        0x131 => "Software",
        0x132 => "Changed",
        0x13b => "Author",
        0x13c => "Computer",
        0x8298 => "Copyright",
        0x829a => "Exposure time",
        0x829d => "Aperture",
        0x8827 => "ISO",
        0x9003 => "Taken",
        0x9004 => "Digitized",
        0x9010 => "Changed, time zone",
        0x9011 => "Taken, time zone",
        0x9012 => "Digitized, time zone",
        0x920a => "Focal length",
        0xa420 => "Picture ID",
        0xa430 => "Camera owner",
        0xa431 => "Camera serial number",
        0xa434 => "Lens model",
        0xa435 => "Lens serial number",
        _ => return None,
    })
}

/// "2026:01:02 03:04:05" with dashes in the date.
fn local_time(text: String) -> String {
    let b = text.as_bytes();
    if text.is_ascii() && b.len() >= 19 && b[4] == b':' && b[7] == b':' {
        format!("{}-{}-{}", &text[..4], &text[5..7], &text[8..])
    } else {
        text
    }
}

/// A TIFF file, or the Exif part of another picture.
pub fn tiff(source: &mut Source, f: &mut Facts) {
    if exif(source, f).is_none() {
        f.fail(PICTURE, "the Exif data are damaged");
    }
}

fn exif(source: &mut Source, f: &mut Facts) -> Option<()> {
    let head = source.exact(0, 8)?;
    let mut t = Tiff {
        big: head.starts_with(b"MM"),
        source,
    };
    if t.n16(&head, 2)? != 42 {
        return None;
    }
    let first = t.n32(&head, 4)?;
    let mut fields = t.fields(first)?;
    let pointer = |t: &Tiff, fields: &[Field], tag| {
        let field = fields.iter().find(|f| f.tag == tag)?;
        t.n32(&field.data, 0)
    };
    let more = pointer(&t, &fields, 0x8769);
    let gps = pointer(&t, &fields, 0x8825);
    if let Some(at) = more {
        fields.extend(t.fields(at)?);
    }
    for field in &fields {
        match field.tag {
            700 => packet(&field.data, f),
            0x9c9b => f.add(PICTURE, "Title (Windows)", wide(&field.data)),
            0x9c9c => f.add(PICTURE, "Comment (Windows)", wide(&field.data)),
            0x9c9d => f.add(PICTURE, "Author (Windows)", wide(&field.data)),
            0x9c9e => f.add(PICTURE, "Keywords (Windows)", wide(&field.data)),
            0x9286 if field.data.starts_with(b"ASCII") => {
                f.add(PICTURE, "Comment", text(field.data.get(8..)?));
            }
            tag => {
                if let Some(name) = title(tag) {
                    f.some(PICTURE, name, t.show(field).map(local_time));
                }
            }
        }
    }
    if let Some(at) = gps {
        let fields = t.fields(at)?;
        position(&t, &fields, f);
    }
    Some(())
}

fn position(t: &Tiff, fields: &[Field], f: &mut Facts) {
    let field = |tag| fields.iter().find(|f| f.tag == tag);
    let letter = |tag| field(tag).and_then(|f| f.data.first().copied());
    let degrees = |tag, side, minus| {
        let v = t.numbers(field(tag)?);
        let [d, m, s] = v[..] else { return None };
        let v = d
            + if m.is_finite() { m / 60.0 } else { 0.0 }
            + if s.is_finite() { s / 3600.0 } else { 0.0 };
        let v = if letter(side) == Some(minus) { -v } else { v };
        (v.is_finite() && v.abs() <= 180.0).then_some(v)
    };
    if let (Some(lat), Some(lon)) = (degrees(2, 1, b'S'), degrees(4, 3, b'W')) {
        f.add(POSITION, "Coordinates", format!("{lat:.6}, {lon:.6}"));
    }
    if let Some(v) = field(6)
        .and_then(|f| t.numbers(f).first().copied())
        .filter(|v| v.is_finite())
    {
        let v = if letter(5) == Some(1) { -v } else { v };
        f.add(POSITION, "Height above sea level", format!("{v:.1} m"));
    }
    let day = field(0x1d).map(|f| text(&f.data).replace(':', "-"));
    let clock = field(7).map(|f| t.numbers(f)).filter(|v| v.len() == 3);
    if let (Some(day), Some(v)) = (day, clock) {
        f.add(
            POSITION,
            "Time of the position",
            format!("{day} {:02}:{:02}:{:02} UTC", v[0], v[1], v[2].floor()),
        );
    }
    f.some(POSITION, "Datum", field(0x12).map(|f| text(&f.data)));
}

fn size(f: &mut Facts, w: u32, h: u32) {
    f.add(PICTURE, "Size", format!("{w} × {h}"));
}

pub fn jpeg(source: &mut Source, f: &mut Facts) {
    let mut at = 2;
    // The picture data start with SOS, all facts stand before it.
    for _ in 0..10_000 {
        let Some(head) = source.exact(at, 4).filter(|h| h[0] == 0xff) else {
            return f.fail(PICTURE, "the picture is cut or damaged");
        };
        let (kind, len) = (head[1], u64::from(u16::from_be_bytes([head[2], head[3]])));
        if kind == 0xff {
            at += 1;
            continue;
        }
        if matches!(kind, 0xda | 0xd9) {
            return;
        }
        let wanted =
            matches!(kind, 0xe1 | 0xfe | 0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf);
        if wanted && let Some(b) = source.exact(at + 4, len.saturating_sub(2) as usize) {
            match kind {
                0xe1 if b.starts_with(b"Exif\0\0") => tiff(&mut Source::bytes(b[6..].to_vec()), f),
                0xe1 => {
                    if let Some(xmp) = b.strip_prefix(b"http://ns.adobe.com/xap/1.0/\0") {
                        packet(xmp, f);
                    }
                }
                0xfe => f.add(PICTURE, "Comment", text(&b)),
                _ if b.len() >= 5 => {
                    let of = |i| u32::from(u16::from_be_bytes([b[i], b[i + 1]]));
                    size(f, of(3), of(1));
                }
                _ => {}
            }
        }
        at += 2 + len.max(2);
    }
}

pub fn png(source: &mut Source, f: &mut Facts) {
    let mut at = 8;
    for _ in 0..1_000_000 {
        let Some(head) = source.exact(at, 8) else {
            return f.fail(PICTURE, "the picture is cut or damaged");
        };
        let len = be32(&head, 0).unwrap_or(0);
        let next = at + 12 + u64::from(len);
        let kind = &head[4..];
        if kind == b"IEND" {
            if source.size > next {
                f.add(
                    PICTURE,
                    "Data after the picture",
                    format!("{} at 0x{next:X}", bytes(source.size - next)),
                );
            }
            return;
        }
        let wanted = [b"IHDR", b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"tIME"]
            .iter()
            .any(|k| *k == kind);
        if wanted
            && len as usize <= PART
            && let Some(b) = source.exact(at + 8, len as usize)
        {
            chunk(kind, b, f);
        }
        at = next;
    }
}

fn chunk(kind: &[u8], b: Vec<u8>, f: &mut Facts) -> Option<()> {
    match kind {
        b"IHDR" => size(f, be32(&b, 0)?, be32(&b, 4)?),
        b"eXIf" => tiff(&mut Source::bytes(b), f),
        b"tIME" if b.len() == 7 => f.add(
            PICTURE,
            "Changed",
            format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                u16::from_be_bytes([b[0], b[1]]),
                b[2],
                b[3],
                b[4],
                b[5],
                b[6]
            ),
        ),
        _ => {
            let end = b.iter().position(|&c| c == 0)?;
            let (name, rest) = (eight(&b[..end], 1252), &b[end + 1..]);
            let value = match kind {
                b"tEXt" => rest.to_vec(),
                b"zTXt" => unzlib(rest.get(1..)?, PART)?,
                _ => {
                    let mut texts = rest.get(2..)?.splitn(3, |&c| c == 0);
                    let data = texts.nth(2)?;
                    if rest[0] == 1 {
                        unzlib(data, PART)?
                    } else {
                        data.to_vec()
                    }
                }
            };
            if name == "XML:com.adobe.xmp" {
                packet(&value, f);
            } else {
                f.add("Text parts", &name, eight(&value, 1252));
            }
        }
    }
    Some(())
}

pub fn webp(source: &mut Source, f: &mut Facts) {
    let mut at = 12;
    while let Some(head) = source.exact(at, 8) {
        let len = u32(&head, 4).unwrap_or(0);
        let wanted = [&b"EXIF"[..], b"XMP ", b"VP8X"].contains(&&head[..4]);
        if wanted
            && len as usize <= PART
            && let Some(b) = source.exact(at + 8, len as usize)
        {
            match &head[..4] {
                b"EXIF" => {
                    let b = b.strip_prefix(b"Exif\0\0").unwrap_or(&b).to_vec();
                    tiff(&mut Source::bytes(b), f);
                }
                b"XMP " => packet(&b, f),
                _ if b.len() >= 10 => {
                    let of = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], 0]) + 1;
                    size(f, of(4), of(7));
                }
                _ => {}
            }
        }
        at += 8 + u64::from(len) + u64::from(len % 2);
    }
}

/// The boxes from `at` to `end`: name, start and end of the content.
fn boxes(source: &mut Source, mut at: u64, end: u64) -> Vec<([u8; 4], u64, u64)> {
    let mut out = Vec::new();
    while out.len() < 10_000
        && at < end
        && let Some(head) = source.exact(at, 8)
    {
        let mut start = at + 8;
        let mut len = u64::from(be32(&head, 0).unwrap_or(0));
        if len == 1 {
            let Some(b) = source.exact(start, 8) else {
                break;
            };
            len = u64::from_be_bytes(b.try_into().unwrap_or_default());
            start += 8;
        } else if len == 0 {
            len = end - at;
        }
        let Some(next) = at.checked_add(len).filter(|&n| n >= start && n <= end) else {
            break;
        };
        out.push(([head[4], head[5], head[6], head[7]], start, next));
        at = next;
    }
    out
}

pub fn mp4(source: &mut Source, f: &mut Facts) {
    const FILM: &str = "Film";
    /// Seconds from 1904 to 1970.
    const EPOCH: i64 = 2_082_844_800;
    f.some(FILM, "Brand", source.exact(8, 4).map(|b| text(&b)));
    let size = source.size;
    let all = boxes(source, 0, size);
    let Some(film) = all.iter().find(|b| &b.0 == b"moov") else {
        return;
    };
    for (kind, start, end) in boxes(source, film.1, film.2) {
        if &kind == b"mvhd"
            && let Some(b) = source.exact(start, 32)
        {
            let at = |i: usize| i64::from(be32(&b, i).unwrap_or(0));
            let long = |i| (at(i) << 32) | at(i + 4);
            let (made, changed, scale, length) = if b[0] == 1 {
                (long(4), long(12), at(20), long(24))
            } else {
                (at(4), at(8), at(12), at(16))
            };
            for (name, v) in [("Created", made), ("Modified", changed)] {
                f.some(
                    FILM,
                    name,
                    v.checked_sub(EPOCH).filter(|_| v != 0).and_then(unix),
                );
            }
            if scale > 0 {
                f.add(FILM, "Length", format!("{} s", length / scale));
            }
        } else if &kind == b"udta" {
            for (kind, start, end) in boxes(source, start, end) {
                let name = match &kind {
                    b"\xa9xyz" => "Coordinates",
                    b"\xa9mak" => "Camera maker",
                    b"\xa9mod" => "Camera model",
                    b"\xa9too" | b"\xa9swr" => "Software",
                    b"\xa9day" => "Taken",
                    _ => continue,
                };
                // Length, language, text.
                let b = source.exact(start, (end - start).min(4096) as usize);
                f.some(FILM, name, b.and_then(|b| b.get(4..).map(text)));
            }
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn exif_data() -> Vec<u8> {
        let mut b = b"MM\0*\0\0\0\x08".to_vec();
        let field = |tag: u16, kind: u16, count: u32, v: [u8; 4]| {
            [
                &tag.to_be_bytes()[..],
                &kind.to_be_bytes(),
                &count.to_be_bytes(),
                &v,
            ]
            .concat()
        };
        let at = |v: u32| v.to_be_bytes();
        b.extend([0, 3]);
        b.extend(field(0x110, 2, 4, *b"Lab\0"));
        b.extend(field(0x132, 2, 20, at(100)));
        b.extend(field(0x8825, 4, 1, at(120)));
        b.resize(100, 0);
        b.extend(b"2026:01:02 03:04:05\0");
        b.extend([0, 4]);
        b.extend(field(1, 2, 2, *b"N\0\0\0"));
        b.extend(field(2, 5, 3, at(200)));
        b.extend(field(3, 2, 2, *b"W\0\0\0"));
        b.extend(field(4, 5, 3, at(224)));
        b.resize(200, 0);
        for v in [52u32, 1, 13, 1, 30, 1, 21, 1, 0, 1, 36, 1] {
            b.extend(at(v));
        }
        b
    }

    pub fn photo() -> Vec<u8> {
        let mut b = vec![0xff, 0xd8];
        let mut part = |kind: u8, data: &[u8]| {
            b.extend([0xff, kind]);
            b.extend((data.len() as u16 + 2).to_be_bytes());
            b.extend(data);
        };
        part(0xe1, &[b"Exif\0\0", exif_data().as_slice()].concat());
        part(0xfe, b"made in the lab");
        part(0xc0, &[8, 0, 30, 0, 40, 3]);
        part(0xda, &[]);
        b
    }

    #[test]
    fn a_photo_gives_its_camera_time_and_position() {
        let mut f = Facts::default();
        jpeg(&mut Source::bytes(photo()), &mut f);
        assert!(f.failed.is_empty(), "{:?}", f.failed);
        for (name, value) in [
            ("Camera model", "Lab"),
            ("Changed", "2026-01-02 03:04:05"),
            ("Coordinates", "52.225000, -21.010000"),
            ("Comment", "made in the lab"),
            ("Size", "40 × 30"),
        ] {
            assert_eq!(f.get(&[name]), Some(value), "{name}");
        }
        let good = photo();
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at] = 0xff;
            jpeg(&mut Source::bytes(bad), &mut Facts::default());
            jpeg(
                &mut Source::bytes(good[..at].to_vec()),
                &mut Facts::default(),
            );
        }
    }

    #[test]
    fn a_png_gives_its_texts_and_hidden_data() {
        let mut b = b"\x89PNG\r\n\x1a\n".to_vec();
        for (kind, data) in [
            (b"IHDR", &[0, 0, 0, 5, 0, 0, 0, 6, 8, 2, 0, 0, 0][..]),
            (b"tEXt", b"Software\0Lab"),
            (b"iTXt", b"Title\0\0\0\0\0Za\xc5\xbc"),
            (b"IEND", b""),
        ] {
            b.extend((data.len() as u32).to_be_bytes());
            b.extend(kind);
            b.extend(data);
            b.extend([0; 4]);
        }
        b.extend(b"more");
        let mut f = Facts::default();
        png(&mut Source::bytes(b.clone()), &mut f);
        assert_eq!(f.get(&["Size"]), Some("5 × 6"));
        assert_eq!(f.get(&["Software"]), Some("Lab"));
        assert_eq!(f.get(&["Title"]), Some("Zaż"));
        assert!(
            f.get(&["Data after the picture"])
                .unwrap()
                .starts_with("4 bytes")
        );
        for at in 0..b.len() {
            png(&mut Source::bytes(b[..at].to_vec()), &mut Facts::default());
        }
    }

    #[test]
    fn a_film_gives_its_time() {
        let part = |kind: &[u8], data: &[u8]| {
            [&(data.len() as u32 + 8).to_be_bytes()[..], kind, data].concat()
        };
        let mut head = vec![0; 32];
        head[4..8].copy_from_slice(&(2_082_844_800u32 + 1_600_000_000).to_be_bytes());
        head[12..16].copy_from_slice(&1000u32.to_be_bytes());
        head[16..20].copy_from_slice(&5000u32.to_be_bytes());
        let place = part(b"\xa9xyz", b"\0\x08\x15\xc7+52-021/");
        let film = [part(b"mvhd", &head), part(b"udta", &place)].concat();
        let b = [part(b"ftyp", b"mp42"), part(b"moov", &film)].concat();
        let mut f = Facts::default();
        mp4(&mut Source::bytes(b.clone()), &mut f);
        assert_eq!(f.get(&["Brand"]), Some("mp42"));
        assert_eq!(f.get(&["Created"]), Some("2020-09-13 12:26:40 UTC"));
        assert_eq!(f.get(&["Length"]), Some("5 s"));
        assert_eq!(f.get(&["Coordinates"]), Some("+52-021/"));
        for at in 0..b.len() {
            mp4(&mut Source::bytes(b[..at].to_vec()), &mut Facts::default());
        }
    }
}
