//! UI-27. Header of a virtual disk: format, capacity, identity and parent.
//! Only the headers are read, the content of the disk is not.
use crate::evtx::{u16_at, u32_at, u64_at};
use crate::live::reading::io;
use crate::lnk::header::guid;
use std::io::{Read, Seek, SeekFrom};

const K: u64 = 1024;
const TEXT: usize = 64 << 10;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Image {
    pub format: &'static str,
    pub kind: Option<&'static str>,
    pub virtual_size: Option<u64>,
    pub block: Option<u64>,
    pub sector: Option<u64>,
    pub id: Option<String>,
    pub parent: Option<String>,
    pub parent_id: Option<String>,
    /// The journal of the format was not empty: the disk is in use or was
    /// not closed.
    pub open: bool,
}

type Got<T> = Result<T, String>;

fn part(s: &mut (impl Read + Seek), at: u64, length: usize) -> Got<Vec<u8>> {
    let mut b = vec![0; length];
    s.seek(SeekFrom::Start(at)).map_err(|e| io(&e))?;
    s.read_exact(&mut b).map_err(|e| io(&e))?;
    Ok(b)
}

fn damaged<T>(what: &str) -> Got<T> {
    Err(format!("damaged {what}"))
}

fn some(id: String) -> Option<String> {
    id.bytes().any(|c| !matches!(c, b'0' | b'-')).then_some(id)
}

fn utf16(units: impl Iterator<Item = u16>) -> String {
    char::decode_utf16(units.take_while(|u| *u != 0))
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

fn little(b: &[u8]) -> String {
    utf16(b.as_chunks::<2>().0.iter().copied().map(u16::from_le_bytes))
}

/// None when the file is not a disk of a known format.
pub fn read(s: &mut (impl Read + Seek), size: u64) -> Got<Option<Image>> {
    if size < 512 {
        return Ok(None);
    }
    let head = part(s, 0, 512)?;
    if head.starts_with(b"vhdxfile") {
        return vhdx(s).map(Some);
    }
    if u32_at(&head, 0x40) == 0xbeda_107f {
        return vdi(&head).map(Some);
    }
    if head.starts_with(b"QFI\xfb") {
        return qcow(s, &head).map(Some);
    }
    if head.starts_with(b"KDMV") {
        return vmdk(s, &head).map(Some);
    }
    if head.starts_with(b"# Disk DescriptorFile") {
        let text = part(s, 0, size.min(TEXT as u64) as usize)?;
        return Ok(Some(descriptor(&text)));
    }
    let foot = part(s, size - 512, 512)?;
    for f in [&foot, &head] {
        if f.starts_with(b"conectix") {
            return vhd(s, f).map(Some);
        }
    }
    Ok(None)
}

const META: &str = "8B7CA206-4790-4B9A-B8FE-575F050F886E";
const PARAM: &str = "CAA16737-FA36-4D43-B3B6-33F0AA44E76B";
const SIZE: &str = "2FA54224-CD1B-4876-B211-5DBED83BF4B8";
const ID: &str = "BECA12AB-B2E6-4523-93EF-C309E000C746";
const LOGICAL: &str = "8141BF1D-A96F-4709-BA47-F233A8FAAB5F";
const PARENT: &str = "A8D35F2D-B30B-454D-ABF7-D3D84834AB0C";

/// MS-VHDX 2.2 and 2.6. Of the two headers the newer one counts.
fn vhdx(s: &mut (impl Read + Seek)) -> Got<Image> {
    let mut header: Option<Vec<u8>> = None;
    for at in [64 * K, 128 * K] {
        let h = part(s, at, 80)?;
        let newer = |o: &Vec<u8>| u64_at(&h, 8) > u64_at(o, 8);
        if h.starts_with(b"head") && header.as_ref().is_none_or(newer) {
            header = Some(h);
        }
    }
    let Some(header) = header else {
        return damaged("VHDX header");
    };
    let mut table = part(s, 192 * K, 4096)?;
    if !table.starts_with(b"regi") {
        table = part(s, 256 * K, 4096)?;
    }
    let count = (u32_at(&table, 8) as usize).min(127);
    let region = table[16..].as_chunks::<32>().0.iter().take(count);
    let Some(region) = region.clone().find(|r| guid(&r[..]) == META) else {
        return damaged("VHDX region table");
    };
    let start = u64_at(region, 16);
    let meta = part(s, start, 64 << 10)?;
    if !meta.starts_with(b"metadata") {
        return damaged("VHDX metadata");
    }
    let mut image = Image {
        format: "VHDX",
        kind: Some("Dynamic"),
        open: header[48..64].iter().any(|b| *b != 0),
        ..Image::default()
    };
    let count = (u16_at(&meta, 10) as usize).min(2047);
    for item in meta[32..].as_chunks::<32>().0.iter().take(count) {
        let length = u32_at(item, 20) as usize;
        let mut value = |need: usize| -> Got<Vec<u8>> {
            if !(need..=1 << 20).contains(&length) {
                return damaged("VHDX metadata");
            }
            part(s, start.saturating_add(u32_at(item, 16).into()), length)
        };
        match guid(&item[..]).as_str() {
            PARAM => {
                let v = value(8)?;
                image.block = Some(u32_at(&v, 0).into());
                image.kind = Some(match u32_at(&v, 4) & 3 {
                    0 => "Dynamic",
                    1 => "Fixed",
                    _ => "Differencing",
                });
            }
            SIZE => image.virtual_size = Some(u64_at(&value(8)?, 0)),
            ID => image.id = some(guid(&value(16)?)),
            LOGICAL => image.sector = Some(u32_at(&value(4)?, 0).into()),
            PARENT => locator(&value(20)?, &mut image),
            _ => {}
        }
    }
    Ok(image)
}

fn locator(b: &[u8], image: &mut Image) {
    let (mut relative, mut absolute) = (None, None);
    let count = u16_at(b, 18) as usize;
    for row in b[20..].as_chunks::<12>().0.iter().take(count) {
        let field = |at: usize, length: usize| b.get(at..at.saturating_add(length)).map(little);
        let key = field(u32_at(row, 0) as usize, u16_at(row, 8).into());
        let value = field(u32_at(row, 4) as usize, u16_at(row, 10).into());
        match key.as_deref() {
            Some("parent_linkage") => {
                image.parent_id = value.map(|v| v.trim_matches(['{', '}']).to_uppercase());
            }
            Some("relative_path") => relative = value,
            Some("absolute_win32_path") => absolute = value,
            _ => {}
        }
    }
    image.parent = absolute.or(relative).filter(|p| !p.is_empty());
}

fn big(b: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(b[at..at + 8].try_into().unwrap())
}

fn big32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}

/// The identifier as written, byte by byte.
fn plain(b: &[u8]) -> Option<String> {
    let mut text = String::new();
    for (i, byte) in b[..16].iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        text += &format!("{byte:02X}");
    }
    some(text)
}

fn vhd(s: &mut (impl Read + Seek), foot: &[u8]) -> Got<Image> {
    let kind = big32(foot, 60);
    let mut image = Image {
        format: "VHD",
        kind: match kind {
            2 => Some("Fixed"),
            3 => Some("Dynamic"),
            4 => Some("Differencing"),
            _ => None,
        },
        virtual_size: Some(big(foot, 48)),
        id: plain(&foot[68..]),
        sector: Some(512),
        ..Image::default()
    };
    if matches!(kind, 3 | 4) {
        let h = part(s, big(foot, 16), 1024)?;
        if !h.starts_with(b"cxsparse") {
            return damaged("VHD header");
        }
        image.block = Some(big32(&h, 32).into());
        if kind == 4 {
            image.parent_id = plain(&h[40..]);
            let units = h[64..576].as_chunks::<2>().0.iter().copied();
            image.parent = Some(utf16(units.map(u16::from_be_bytes))).filter(|p| !p.is_empty());
        }
    }
    Ok(image)
}

fn vdi(b: &[u8]) -> Got<Image> {
    if u32_at(b, 0x44) >> 16 != 1 {
        return Err("this version of VDI is not supported".into());
    }
    Ok(Image {
        format: "VDI",
        kind: match u32_at(b, 0x4c) {
            1 => Some("Dynamic"),
            2 => Some("Fixed"),
            3 => Some("Undo"),
            4 => Some("Differencing"),
            _ => None,
        },
        virtual_size: Some(u64_at(b, 0x170)),
        block: Some(u32_at(b, 0x178).into()),
        sector: Some(u32_at(b, 0x168).into()),
        id: some(guid(&b[392..408])),
        parent_id: some(guid(&b[424..440])),
        ..Image::default()
    })
}

fn qcow(s: &mut (impl Read + Seek), b: &[u8]) -> Got<Image> {
    let bits = big32(b, 20);
    if !matches!(big32(b, 4), 2 | 3) || !(9..=21).contains(&bits) {
        return damaged("QCOW2 header");
    }
    let (at, length) = (big(b, 8), big32(b, 16) as usize);
    let parent = if at == 0 || length == 0 {
        None
    } else if length > 1023 {
        return damaged("QCOW2 header");
    } else {
        Some(String::from_utf8_lossy(&part(s, at, length)?).into_owned())
    };
    Ok(Image {
        format: "QCOW2",
        kind: Some(if parent.is_some() {
            "Differencing"
        } else {
            "Dynamic"
        }),
        virtual_size: Some(big(b, 24)),
        block: Some(1 << bits),
        parent,
        open: big32(b, 4) == 3 && big(b, 72) & 1 != 0,
        ..Image::default()
    })
}

fn vmdk(s: &mut (impl Read + Seek), b: &[u8]) -> Got<Image> {
    let (at, sectors) = (u64_at(b, 28), u64_at(b, 36));
    let mut image = Image::default();
    if at != 0 && sectors != 0 {
        let length = sectors.saturating_mul(512).min(TEXT as u64) as usize;
        image = descriptor(&part(s, at.saturating_mul(512), length)?);
    }
    image.format = "VMDK";
    image.virtual_size = u64_at(b, 12).checked_mul(512);
    image.block = u64_at(b, 20).checked_mul(512);
    image.open = b[72] != 0;
    Ok(image)
}

/// The text part of a VMDK. Extents are `RW <sectors> <type> "<file>"`.
fn descriptor(b: &[u8]) -> Image {
    let text = String::from_utf8_lossy(b);
    let text = text.split('\0').next().unwrap_or_default();
    let find = |name: &str| {
        text.lines().find_map(|l| {
            let (key, value) = l.split_once('=')?;
            let value = value.trim().trim_matches('"');
            (key.trim().eq_ignore_ascii_case(name) && !value.is_empty()).then(|| value.to_owned())
        })
    };
    let sectors = text.lines().filter_map(|l| {
        let mut words = l.split_whitespace();
        matches!(words.next()?, "RW" | "RDONLY" | "NOACCESS").then_some(())?;
        words.next()?.parse::<u64>().ok()
    });
    let total = sectors.fold(0u64, u64::saturating_add);
    let parent = find("parentFileNameHint");
    let fixed = find("createType").is_some_and(|t| t.to_ascii_lowercase().contains("flat"));
    Image {
        format: "VMDK",
        kind: Some(match (&parent, fixed) {
            (Some(_), _) => "Differencing",
            (_, true) => "Fixed",
            _ => "Dynamic",
        }),
        virtual_size: (total > 0).then(|| total.saturating_mul(512)),
        sector: Some(512),
        id: find("ddb.uuid.image").map(|v| v.to_uppercase()),
        parent_id: find("ddb.uuid.parent")
            .and_then(some)
            .map(|v| v.to_uppercase()),
        parent,
        ..Image::default()
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::io::Cursor;

    fn probe(b: &[u8]) -> Got<Option<Image>> {
        read(&mut Cursor::new(b), b.len() as u64)
    }

    fn put(b: &mut [u8], at: usize, v: &[u8]) {
        b[at..at + v.len()].copy_from_slice(v);
    }

    fn raw(id: &str) -> [u8; 16] {
        let n = u128::from_str_radix(&id.replace('-', ""), 16).unwrap();
        let mut b = n.to_be_bytes();
        b[..4].reverse();
        b[4..6].reverse();
        b[6..8].reverse();
        b
    }

    pub fn vhdx_file(parent: Option<&str>) -> Vec<u8> {
        let mut b = vec![0; 0x12_0000];
        put(&mut b, 0, b"vhdxfile");
        for (at, sequence) in [(0x10000, 4u64), (0x20000, 5)] {
            put(&mut b, at, b"head");
            put(&mut b, at + 8, &sequence.to_le_bytes());
        }
        put(&mut b, 0x30000, b"regi");
        put(&mut b, 0x30008, &1u32.to_le_bytes());
        put(&mut b, 0x30010, &raw(META));
        put(&mut b, 0x30020, &0x10_0000u64.to_le_bytes());
        let m = 0x10_0000;
        put(&mut b, m, b"metadata");
        let mut items = vec![
            (
                PARAM,
                [
                    0x200_0000u32.to_le_bytes(),
                    (parent.is_some() as u32 * 2).to_le_bytes(),
                ]
                .concat(),
            ),
            (SIZE, (64u64 << 30).to_le_bytes().to_vec()),
            (ID, raw("11111111-1111-4111-8111-111111111111").to_vec()),
            (LOGICAL, 512u32.to_le_bytes().to_vec()),
        ];
        if let Some(parent) = parent {
            let wide = |s: &str| {
                s.encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect::<Vec<u8>>()
            };
            let (key, value) = (wide("absolute_win32_path"), wide(parent));
            let mut l = vec![0; 32];
            put(&mut l, 18, &1u16.to_le_bytes());
            put(&mut l, 20, &32u32.to_le_bytes());
            put(&mut l, 24, &(32 + key.len() as u32).to_le_bytes());
            put(&mut l, 28, &(key.len() as u16).to_le_bytes());
            put(&mut l, 30, &(value.len() as u16).to_le_bytes());
            items.push((PARENT, [l, key, value].concat()));
        }
        put(&mut b, m + 10, &(items.len() as u16).to_le_bytes());
        let mut free = 0x1_0000;
        for (i, (id, value)) in items.iter().enumerate() {
            let at = m + 32 + 32 * i;
            put(&mut b, at, &raw(id));
            put(&mut b, at + 16, &(free as u32).to_le_bytes());
            put(&mut b, at + 20, &(value.len() as u32).to_le_bytes());
            put(&mut b, m + free, value);
            free += value.len();
        }
        b
    }

    #[test]
    fn vhdx_headers_give_the_capacity_and_the_parent() {
        let one = probe(&vhdx_file(None)).unwrap().unwrap();
        assert_eq!((one.format, one.kind), ("VHDX", Some("Dynamic")));
        assert_eq!(one.virtual_size, Some(64 << 30));
        assert_eq!(one.block, Some(32 << 20));
        assert_eq!(
            one.id.as_deref(),
            Some("11111111-1111-4111-8111-111111111111")
        );
        assert!(!one.open);
        let mut b = vhdx_file(Some(r"C:\Lab\base.vhdx"));
        b[0x20000 + 50] = 7;
        let child = probe(&b).unwrap().unwrap();
        assert_eq!(child.kind, Some("Differencing"));
        assert_eq!(child.parent.as_deref(), Some(r"C:\Lab\base.vhdx"));
        assert!(child.open);
        b[0x10_0000] = 0;
        assert!(probe(&b).is_err());
        assert!(probe(&vhdx_file(None)[..4096]).is_err());
    }

    #[test]
    fn the_other_formats_are_told_apart() {
        let mut vhd = vec![0; 2048];
        put(&mut vhd, 1536, b"conectix");
        put(&mut vhd, 1536 + 16, &0u64.to_be_bytes());
        put(&mut vhd, 1536 + 48, &4096u64.to_be_bytes());
        put(&mut vhd, 1536 + 60, &4u32.to_be_bytes());
        put(&mut vhd, 0, b"cxsparse");
        put(&mut vhd, 32, &(2u32 << 20).to_be_bytes());
        put(&mut vhd, 64, &[0, b'b', 0, b'.', 0, b'v']);
        let one = probe(&vhd).unwrap().unwrap();
        assert_eq!((one.format, one.kind), ("VHD", Some("Differencing")));
        assert_eq!(one.parent.as_deref(), Some("b.v"));

        let mut vdi = vec![0; 512];
        put(&mut vdi, 0x40, &0xbeda_107fu32.to_le_bytes());
        put(&mut vdi, 0x44, &0x0001_0001u32.to_le_bytes());
        put(&mut vdi, 0x4c, &2u32.to_le_bytes());
        put(&mut vdi, 0x170, &9u64.to_le_bytes());
        let one = probe(&vdi).unwrap().unwrap();
        assert_eq!(
            (one.format, one.kind, one.virtual_size),
            ("VDI", Some("Fixed"), Some(9))
        );

        let mut qcow = vec![0; 1024];
        put(&mut qcow, 0, b"QFI\xfb");
        put(&mut qcow, 4, &3u32.to_be_bytes());
        put(&mut qcow, 8, &600u64.to_be_bytes());
        put(&mut qcow, 16, &6u32.to_be_bytes());
        put(&mut qcow, 20, &16u32.to_be_bytes());
        put(&mut qcow, 24, &5u64.to_be_bytes());
        put(&mut qcow, 600, b"b.qcow");
        let one = probe(&qcow).unwrap().unwrap();
        assert_eq!(
            (one.block, one.parent.as_deref()),
            (Some(65536), Some("b.qcow"))
        );

        let text = format!(
            "# Disk DescriptorFile\nversion=1\nparentFileNameHint=\"base.vmdk\"\ncreateType=\"monolithicSparse\"\nRW 8 SPARSE \"a.vmdk\"\n{}",
            " ".repeat(512)
        );
        let one = probe(text.as_bytes()).unwrap().unwrap();
        assert_eq!(
            (one.virtual_size, one.parent.as_deref()),
            (Some(4096), Some("base.vmdk"))
        );
        assert_eq!(probe(&[0; 1024]), Ok(None));
        assert_eq!(probe(&[]), Ok(None));
    }
}
