//! RAW-03 through RAW-10. A deliberately narrow synthetic NTFS layout. The MFT's own
//! unnamed DATA describes the entire table. Never scan for FILE signatures.
mod sizes;
pub use sizes::{Layout as SizeLayout, Sizes};
mod compressed;
pub use compressed::Compressed;
pub(crate) use compressed::unit;
mod streams;
pub use streams::ResidentStream;
mod list;
pub use list::{AttributeList, MissingRecord, Segment};
mod runs;
use super::Geometry;
use crate::{Error, Result, ensure, hash};
pub use runs::{Run, Stream};
use serde::Serialize;
use std::collections::BTreeMap;

const SIZE: usize = 1024;
const ROOT: usize = 5;
const BAD: &str = "RAW [record] FILE record does not match";
const ATTR: &str = "RAW [attribute] Unsupported or damaged attribute";
const TABLE: &str = "RAW [table] A contiguous reference MFT table is required";
const NAME: &str = "RAW [name] Record name does not match";
const PATH: &str =
    "RAW [path] Enter the exact path from the root directory, for example A/file.txt";

#[derive(Debug, Serialize)]
pub struct Lookup {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sizes: Option<Sizes>,
    pub path: String,
    pub mft_offset_in_volume: usize,
    pub record_bytes: usize,
    pub record_count: usize,
    pub chain: Vec<Entry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator_reference: Option<FileReference>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resident: Option<Resident>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream: Option<Stream>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compressed: Option<Compressed>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribute_list: Option<AttributeList>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub streams: Option<Vec<ResidentStream>>,
}

#[derive(Clone, Copy)]
pub(crate) enum Mode {
    Path,
    Reference(FileReference),
    Resident(FileReference),
    Runs(FileReference),
    Sizes(FileReference),
    List(FileReference),
    Streams(FileReference),
}

#[derive(Debug, Serialize)]
pub struct Resident {
    pub attribute_offset_in_record: usize,
    pub attribute_bytes: usize,
    pub instance: u16,
    pub value_offset_in_attribute: usize,
    pub value_bytes: usize,
    pub value_sha256: String,
    pub value_hex: String,
}

// The input has already passed the FILE fixups. These are logical record
// offsets, never a promise that the value is contiguous in the source image.
fn resident_value(a: &[u8]) -> Result<&[u8]> {
    const DATA: &str = "RAW [resident] A single unnamed data attribute in the record is required";
    ensure(
        a.len() >= 24 && dword(a, 0) == 0x80 && a[8] == 0 && a[9] == 0 && word(a, 12) == 0,
        DATA,
    )?;
    let start = usize::from(word(a, 20));
    let n = dword(a, 16);
    ensure(
        start == 24 && n <= a.len() - 24 && (start + n).next_multiple_of(8) == a.len(),
        "RAW [resident_range] Data boundaries in the record do not match",
    )?;
    Ok(&a[start..start + n])
}

fn resident(a: &[u8], offset: usize) -> Result<Resident> {
    let value = resident_value(a)?;
    let start = usize::from(word(a, 20));
    let n = value.len();
    let mut value_hex = String::with_capacity(n * 2);
    for b in value {
        use std::fmt::Write;
        write!(value_hex, "{b:02x}").expect("String");
    }
    Ok(Resident {
        attribute_offset_in_record: offset,
        attribute_bytes: a.len(),
        instance: word(a, 14),
        value_offset_in_attribute: start,
        value_bytes: n,
        value_sha256: hash(value),
        value_hex,
    })
}

/// Independent expectation, never derived from the lookup result.
#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq)]
pub struct FileReference {
    pub record: u64,
    pub sequence: u16,
}

#[derive(Debug, Serialize)]
pub struct Entry {
    pub name: String,
    pub directory: bool,
    pub record: usize,
    pub sequence: u16,
    pub offset_in_volume: usize,
    pub record_sha256: String,
}

// Only used on fixed headers after checking their lengths.
fn word(b: &[u8], p: usize) -> u16 {
    u16::from_le_bytes([b[p], b[p + 1]])
}
fn dword(b: &[u8], p: usize) -> usize {
    u32::from_le_bytes(b[p..p + 4].try_into().unwrap()) as usize
}
fn quad(b: &[u8], p: usize) -> u64 {
    u64::from_le_bytes(b[p..p + 8].try_into().unwrap())
}

fn attributes(raw: &[u8], index: usize, base: u64) -> Result<Vec<Vec<u8>>> {
    ensure(
        raw.len() == SIZE
            && &raw[..4] == b"FILE"
            && word(raw, 4) == 48
            && word(raw, 6) == 3
            && word(raw, 16) != 0
            && word(raw, 20) == 56
            && matches!(word(raw, 22), 1 | 3)
            && dword(raw, 28) == SIZE
            && quad(raw, 32) == base
            && dword(raw, 44) == index,
        BAD,
    )?;
    let mut fixed = raw.to_vec();
    let stamp = word(raw, 48);
    for (end, restore) in [(510, 50), (1022, 52)] {
        ensure(
            stamp != 0 && word(raw, end) == stamp,
            "RAW [fixup] FILE sector fixup does not match",
        )?;
        fixed[end..end + 2].copy_from_slice(&raw[restore..restore + 2]);
    }
    let used = dword(raw, 24);
    ensure((64..=SIZE).contains(&used) && used.is_multiple_of(8), BAD)?;
    let mut rest = &fixed[56..used];
    let mut attrs = Vec::new();
    while rest.len() >= 8 {
        if dword(rest, 0) == 0xffffffff {
            ensure(rest.len() == 8, ATTR)?;
            return Ok(attrs);
        }
        let n = dword(rest, 4);
        ensure(n >= 24 && n.is_multiple_of(8) && n <= rest.len(), ATTR)?;
        attrs.push(rest[..n].to_vec());
        rest = &rest[n..];
    }
    Err(Error::Invalid(ATTR.into()))
}

// One run with single-byte length and positive single-byte displacement.
// The lab table occupies whole clusters and has no uninitialized tail.
fn table<'a>(v: &'a [u8], g: &Geometry) -> Result<(usize, &'a [u8])> {
    ensure(
        g.sector_bytes == 512 && g.cluster_bytes == 1024 && v[64] == 0xf6,
        TABLE,
    )?;
    let lcn = quad(v, 48);
    ensure((1..=127).contains(&lcn), TABLE)?;
    let start = lcn as usize * SIZE;
    let data = &v[..g.backup_offset_in_volume as usize];
    let base = data
        .get(start..start + SIZE)
        .ok_or_else(|| Error::Invalid(TABLE.into()))?;
    let attrs = attributes(base, 0, 0)?;
    let [a] = attrs.as_slice() else {
        return Err(Error::Invalid(TABLE.into()));
    };
    ensure(
        word(base, 22) == 1
            && a.len() == 72
            && dword(a, 0) == 0x80
            && a[8] == 1
            && a[9] == 0
            && word(a, 12) == 0
            && quad(a, 16) == 0
            && word(a, 32) == 64
            && a[64] == 0x11
            && a[66] == lcn as u8
            && a[67] == 0,
        TABLE,
    )?;
    let count = a[65] as usize;
    let len = count * SIZE;
    ensure(
        count >= 17
            && quad(a, 24) == (count - 1) as u64
            && [40, 48, 56].into_iter().all(|p| quad(a, p) == len as u64)
            && start + len <= data.len(),
        TABLE,
    )?;
    Ok((start, &data[start..start + len]))
}

fn component(s: &str) -> bool {
    !s.is_empty()
        && !matches!(s, "." | "..")
        && !s.ends_with([' ', '.'])
        && !s
            .chars()
            .any(|c| c.is_control() || r#"\/:*?"<>|"#.contains(c))
        && s.encode_utf16().count() <= 255
}

fn filename(a: &[u8]) -> Result<(u64, String)> {
    ensure(
        a.len() >= 24 + 66
            && dword(a, 0) == 0x30
            && a[8] == 0
            && a[9] == 0
            && word(a, 12) == 0
            && word(a, 20) == 24,
        NAME,
    )?;
    let n = 66 + 2 * usize::from(a[24 + 64]);
    ensure(
        a[24 + 65] == 1 && dword(a, 16) == n && a.len() == (24 + n).next_multiple_of(8),
        NAME,
    )?;
    let units = a[24 + 66..24 + n]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| word(p, 0))
        .collect::<Vec<_>>();
    let name = String::from_utf16(&units).map_err(|_| Error::Invalid(NAME.into()))?;
    Ok((quad(a, 24), name))
}

impl Lookup {
    pub(super) fn find(v: &[u8], g: &Geometry, path: &str, mode: Mode) -> Result<Self> {
        let expected = match mode {
            Mode::Path => None,
            Mode::Reference(r)
            | Mode::Resident(r)
            | Mode::Runs(r)
            | Mode::Sizes(r)
            | Mode::List(r)
            | Mode::Streams(r) => Some(r),
        };
        let mut listed = None;
        let mut extensions = BTreeMap::new();
        let mut single_data = None;
        let mut residents = BTreeMap::new();
        let mut sets = BTreeMap::new();
        let parts = path.split('/').collect::<Vec<_>>();
        ensure(
            parts.len() <= 64 && parts.iter().all(|s| component(s)),
            PATH,
        )?;
        let (start, bytes) = table(v, g)?;
        let mut nodes = BTreeMap::new();
        let mut children = BTreeMap::new();
        let mut parents = BTreeMap::new();
        for (i, raw) in bytes.as_chunks::<SIZE>().0.iter().enumerate().skip(1) {
            if i != ROOT && raw.iter().all(|&b| b == 0) {
                continue;
            }
            ensure(i == ROOT || i >= 16, BAD)?;
            if matches!(mode, Mode::List(_)) && i != ROOT && quad(raw, 32) != 0 {
                extensions.insert(i, raw);
                continue;
            }
            let attrs = attributes(raw, i, 0)?;
            let a = match attrs.as_slice() {
                [name] => name,
                [name, data @ ..] if matches!(mode, Mode::Streams(_)) && word(raw, 22) == 1 => {
                    sets.insert(i, streams::read(i, word(raw, 16), name, data)?);
                    name
                }
                [list, name, head] if matches!(mode, Mode::List(_)) && word(raw, 22) == 1 => {
                    ensure(listed.is_none(), ATTR)?;
                    listed = Some((i, [list.clone(), name.clone(), head.clone()]));
                    name
                }
                [name, data]
                    if matches!(mode, Mode::Runs(_) | Mode::Sizes(_)) && word(raw, 22) == 1 =>
                {
                    ensure(
                        word(name, 14) != word(data, 14) && single_data.is_none(),
                        ATTR,
                    )?;
                    single_data = Some((i, 56 + name.len(), data.clone()));
                    name
                }
                [name, data] if matches!(mode, Mode::Resident(_)) && word(raw, 22) == 1 => {
                    ensure(word(name, 14) != word(data, 14), ATTR)?;
                    residents.insert(i, resident(data, 56 + name.len())?);
                    name
                }
                _ => return Err(Error::Invalid(ATTR.into())),
            };
            let (parent, name) = filename(a)?;
            let entry = Entry {
                name,
                directory: word(raw, 22) == 3,
                record: i,
                sequence: word(raw, 16),
                offset_in_volume: start + i * SIZE,
                record_sha256: hash(raw),
            };
            if i == ROOT {
                ensure(
                    entry.directory && entry.name == "." && parent == entry.reference(),
                    BAD,
                )?;
            } else {
                ensure(component(&entry.name), NAME)?;
                parents.insert(i, parent);
                ensure(
                    children.insert((parent, entry.name.clone()), i).is_none(),
                    "RAW [ambiguous] Repeated name in the directory",
                )?;
            }
            nodes.insert(i, entry);
        }
        // A loop elsewhere in the table is also a malformed fixture.
        for &child in parents.keys() {
            let mut id = child;
            for _ in 0..nodes.len() {
                if id == ROOT {
                    break;
                }
                let parent = parents[&id];
                let p = nodes
                    .get(&((parent & 0xffff_ffff_ffff) as usize))
                    .filter(|p| p.directory && p.reference() == parent)
                    .ok_or_else(|| {
                        Error::Invalid("RAW [parent] No matching parent directory".into())
                    })?;
                id = p.record;
            }
            ensure(id == ROOT, "RAW [cycle] MFT directory cycle")?;
        }
        let mut current = nodes
            .remove(&ROOT)
            .ok_or_else(|| Error::Invalid(BAD.into()))?;
        let mut chain = Vec::new();
        for part in parts {
            let next = children
                .get(&(current.reference(), part.to_owned()))
                .and_then(|i| nodes.remove(i))
                .ok_or_else(|| {
                    Error::Invalid("RAW [missing] Full path not found in the MFT".into())
                })?;
            chain.push(current);
            current = next;
        }
        ensure(
            !current.directory,
            "RAW [directory] A directory was specified instead of a file",
        )?;
        if let Some(want) = expected {
            ensure(
                want.record == current.record as u64,
                "RAW [record_mismatch] File record number differs from the reference",
            )?;
            ensure(
                want.sequence == current.sequence,
                "RAW [sequence_mismatch] Record sequence differs. The reference may be stale",
            )?;
        }
        let resident = if matches!(mode, Mode::Resident(_)) {
            Some(residents.remove(&current.record).ok_or_else(|| {
                Error::Invalid("RAW [missing_data] The specified file has no data attribute".into())
            })?)
        } else {
            None
        };
        let mut sizes = None;
        let (stream, compressed) = if matches!(mode, Mode::Runs(_) | Mode::Sizes(_)) {
            let (_, offset, a) = single_data
                .filter(|(i, _, _)| *i == current.record)
                .ok_or_else(|| {
                    Error::Invalid(
                        "RAW [missing_data] The specified file has no data attribute".into(),
                    )
                })?;
            let volume = &v[..g.backup_offset_in_volume as usize];
            let table = start / SIZE..(start + bytes.len()) / SIZE;
            if matches!(mode, Mode::Sizes(_)) {
                sizes = Some(Sizes::read(&a, offset, volume, table)?);
                (None, None)
            } else if word(&a, 12) == 1 {
                (None, Some(Compressed::read(&a, offset, volume, table)?))
            } else {
                (Some(Stream::read(&a, offset, volume, table)?), None)
            }
        } else {
            (None, None)
        };
        let attribute_list = if matches!(mode, Mode::List(_)) {
            let (_, attrs) = listed
                .filter(|(i, _)| *i == current.record)
                .ok_or_else(|| Error::Invalid(list::LIST.into()))?;
            Some(AttributeList::read(
                &current,
                attrs,
                extensions,
                &v[..g.backup_offset_in_volume as usize],
                start..start + bytes.len(),
            )?)
        } else {
            None
        };
        let streams = if matches!(mode, Mode::Streams(_)) {
            let set = sets
                .remove(&current.record)
                .ok_or_else(|| Error::Invalid(streams::SET.into()))?;
            ensure(set.len() >= 2, streams::SET)?;
            Some(set)
        } else {
            None
        };
        chain.push(current);
        Ok(Self {
            sizes,
            streams,
            attribute_list,
            stream,
            compressed,
            resident,
            operator_reference: expected,
            path: path.into(),
            mft_offset_in_volume: start,
            record_bytes: SIZE,
            record_count: bytes.len() / SIZE,
            chain,
        })
    }

    pub(super) fn text(&self) -> String {
        let mut s = format!(
            "Path in the image {}\r\nMFT from {} B · {} records of {} B",
            self.path, self.mft_offset_in_volume, self.record_count, self.record_bytes
        );
        for e in &self.chain {
            s.push_str(&format!("\r\n{} · record {} · sequence {} · {} B from the start of the range\r\nRecord SHA-256 {}",e.name,e.record,e.sequence,e.offset_in_volume,e.record_sha256));
        }
        if let Some(want) = self.operator_reference {
            s.push_str(&format!(
                "\r\nOperator reference matches the file · record {} · sequence {}",
                want.record, want.sequence
            ));
        }
        if let Some(info) = &self.sizes {
            s.push_str(&info.text());
        } else if let Some(set) = &self.streams {
            for item in set {
                s.push_str(&item.text());
            }
            s.push_str("\r\nResident data only. Directory indexes were not checked.");
        } else if let Some(list) = &self.attribute_list {
            s.push_str(&list.text());
        } else if let Some(unit) = &self.compressed {
            s.push_str(&unit.text());
        } else if let Some(stream) = &self.stream {
            s.push_str("\r\n");
            s.push_str(&stream.text());
        } else if let Some(d) = &self.resident {
            s.push_str(&format!("\r\nUnnamed $DATA no. {} · {} B from record start after sector fixup repair · attribute size {} B\r\nData from {} B in the attribute · length {} B\r\nData SHA-256 {}\r\nBytes in hex [{}]\r\nDirectory indexes were not checked.",d.instance,d.attribute_offset_in_record,d.attribute_bytes,d.value_offset_in_attribute,d.value_bytes,d.value_sha256,d.value_hex));
        } else {
            s.push_str("\r\nNames and directories were matched in a synthetic MFT. Indexes and file data were not checked.");
        }
        s
    }
}
impl Entry {
    fn reference(&self) -> u64 {
        (u64::from(self.sequence) << 48) | self.record as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raw::Reference;

    pub(super) fn fixture(leaf: &str) -> Vec<u8> {
        let mut v = vec![0; 24 * SIZE + 512];
        v[3..11].copy_from_slice(b"NTFS    ");
        v[12] = 2;
        v[13] = 2;
        v[40] = 48;
        v[48] = 2;
        v[64] = 246;
        v[510..512].copy_from_slice(&[0x55, 0xaa]);
        v.copy_within(..512, 24 * SIZE);
        for (i, parent, name) in [
            (0, 0, ""),
            (5, 5, "."),
            (16, 5, "A"),
            (17, 5, "B"),
            (18, 16, leaf),
            (19, 17, leaf),
        ] {
            let at = (i + 2) * SIZE;
            let r = &mut v[at..at + SIZE];
            r[..4].copy_from_slice(b"FILE");
            r[4] = 48;
            r[6] = 3;
            r[16] = 1;
            r[20] = 56;
            r[22] = if (5..18).contains(&i) { 3 } else { 1 };
            r[29] = 4;
            r[44] = i as u8;
            let a = &mut r[56..];
            let n = if i == 0 {
                a[0] = 128;
                a[8] = 1;
                a[24] = 19;
                a[32] = 64;
                for p in [41, 49, 57] {
                    a[p] = 80;
                }
                a[64..68].copy_from_slice(&[17, 20, 2, 0]);
                72
            } else {
                a[0] = 48;
                a[20] = 24;
                a[24] = parent;
                a[30] = 1;
                a[89] = 1;
                a[88] = name.encode_utf16().count() as u8;
                let len = 66 + 2 * usize::from(a[88]);
                a[16..20].copy_from_slice(&(len as u32).to_le_bytes());
                for (j, u) in name.encode_utf16().enumerate() {
                    a[90 + 2 * j..92 + 2 * j].copy_from_slice(&u.to_le_bytes());
                }
                (24 + len).next_multiple_of(8)
            };
            a[4..8].copy_from_slice(&(n as u32).to_le_bytes());
            a[n..n + 4].fill(255);
            r[24..28].copy_from_slice(&((64 + n) as u32).to_le_bytes());
            r.copy_within(510..512, 50);
            for p in [48, 510, 1022] {
                r[p] = 7;
                r[p + 1] = 0;
            }
        }
        v
    }

    fn lookup(v: &[u8], path: &str) -> Result<Lookup> {
        lookup_with_reference(v, path, None)
    }
    fn lookup_with_reference(
        v: &[u8],
        path: &str,
        expected: Option<FileReference>,
    ) -> Result<Lookup> {
        let g = Geometry::check(
            v,
            0,
            Reference {
                sector_bytes: 512,
                cluster_bytes: 1024,
            },
        )?;
        Lookup::find(v, &g, path, expected.map_or(Mode::Path, Mode::Reference))
    }
    #[test]
    fn reused_slot_requires_the_new_sequence_even_at_the_same_path() {
        let mut v = fixture("same");
        let check = |v: &[u8], record, sequence| {
            lookup_with_reference(v, "A/same", Some(FileReference { record, sequence }))
        };
        let old = check(&v, 18, 1).unwrap();
        for other in [5, 16, 19, (1 << 32) + 18, (1 << 48) - 1] {
            assert!(
                check(&v, other, 1)
                    .unwrap_err()
                    .to_string()
                    .contains("[record_mismatch]")
            );
        }
        let pos = 20 * SIZE + 16;
        for seq in [257, u16::MAX] {
            v[pos..pos + 2].copy_from_slice(&seq.to_le_bytes());
            assert!(
                check(&v, 18, 1)
                    .unwrap_err()
                    .to_string()
                    .contains("[sequence_mismatch]")
            );
            let new = check(&v, 18, seq).unwrap();
            assert_ne!(old.chain[2].record_sha256, new.chain[2].record_sha256);
            assert_eq!(new.chain[2].sequence, seq);
            assert!(new.text().contains(&format!("record 18 · sequence {seq}")));
            let json = serde_json::to_value(&new).unwrap();
            assert_eq!(json["operator_reference"]["sequence"], seq);
            assert_eq!(json["operator_reference"]["record"], 18);
        }
        v[pos..pos + 2].fill(0);
        assert!(check(&v, 18, 0).is_err());
    }
    #[test]
    fn reference_does_not_replace_path_checks_or_leak_into_raw_path() {
        let v = fixture("same");
        let want = Some(FileReference {
            record: 18,
            sequence: 1,
        });
        for path in ["B/same", "same", "A"] {
            assert!(lookup_with_reference(&v, path, want).is_err());
        }
        let plain = lookup(&v, "A/same").unwrap();
        assert!(
            serde_json::to_value(plain)
                .unwrap()
                .get("operator_reference")
                .is_none()
        );
    }
    #[test]
    fn exact_chain_selects_distinct_records() {
        let v = fixture("Ż&😀.txt");
        for (path, id) in [("A/Ż&😀.txt", 18), ("B/Ż&😀.txt", 19)] {
            let found = lookup(&v, path).unwrap();
            assert_eq!(
                found.chain.iter().map(|e| e.record).collect::<Vec<_>>(),
                [5, id - 2, id]
            );
            let p = (id + 2) * SIZE;
            assert_eq!(found.chain[2].record_sha256, hash(&v[p..p + SIZE]));
        }
        for path in [
            "A",
            "Ż&😀.txt",
            "a/Ż&😀.txt",
            "C/Ż&😀.txt",
            "A/ż&😀.txt",
            "/A/Ż&😀.txt",
            "A/../B/Ż&😀.txt",
            "A//Ż&😀.txt",
            "A/Ż&😀.txt:ads",
            "A\\Ż&😀.txt",
        ] {
            assert!(lookup(&v, path).is_err(), "{path}");
        }
    }
    #[test]
    fn restore_name_across_sector_boundary() {
        let leaf = "ą".repeat(255);
        let v = fixture(&leaf);
        assert_eq!(
            lookup(&v, &format!("B/{leaf}")).unwrap().chain[2].name,
            leaf
        );
    }
    #[test]
    fn invalid_table_name_record_or_parent_never_yields_a_hit() {
        let v = fixture("file");
        let p = 20 * SIZE;
        for (pos, b) in [
            (2 * SIZE + 121, 21),
            (2 * SIZE + 122, 3),
            (p + 44, 19),
            (p + 22, 0),
            (p + 510, 0),
            (p + 1022, 0),
            (p + 80, 17),
            (p + 86, 2),
            (p + 147, 216),
            (p + 60, 0),
            (p + 27, 255),
            (p + 144, 255),
            (18 * SIZE + 80, 16),
            (18 * SIZE + 22, 1),
            (7 * SIZE + 80, 16),
        ] {
            let mut damaged = v.clone();
            damaged[pos] = b;
            assert!(lookup(&damaged, "B/file").is_err(), "offset {pos}");
        }
    }

    const LEAF: usize = 20 * SIZE;
    const ATTR_POS: usize = 56 + 104; // FILE_NAME for "same"
    fn sample(value: &[u8]) -> Vec<u8> {
        let mut v = fixture("same");
        let r = &mut v[LEAF..LEAF + SIZE];
        let len = (24 + value.len()).next_multiple_of(8);
        let end = ATTR_POS + len;
        r[24..28].copy_from_slice(&((end + 8) as u32).to_le_bytes());
        let a = &mut r[ATTR_POS..end];
        a.fill(0);
        a[0] = 128;
        a[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        a[14] = 1;
        a[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
        a[20] = 24;
        a[24..24 + value.len()].copy_from_slice(value);
        a[24 + value.len()..].fill(0xdd);
        r[end..end + 4].fill(255);
        r[end + 8..].fill(0xab);
        r.copy_within(510..512, 50);
        for at in [510, 1022] {
            r[at..at + 2].copy_from_slice(&[7, 0]);
        }
        v
    }

    fn extract(v: &[u8], path: &str, record: u64, sequence: u16) -> Result<Lookup> {
        let g = Geometry::check(
            v,
            0,
            Reference {
                sector_bytes: 512,
                cluster_bytes: 1024,
            },
        )?;
        Lookup::find(
            v,
            &g,
            path,
            Mode::Resident(FileReference { record, sequence }),
        )
    }

    #[test]
    fn resident_exact_size_padding_and_fixup_boundaries() {
        for n in [0, 1, 7, 8, 9, 326, 327, 328, 329, 831, 832] {
            let value = (0..n).map(|i| i as u8).collect::<Vec<_>>();
            let v = sample(&value);
            let hit = extract(&v, "A/same", 18, 1).unwrap();
            let d = hit.resident.as_ref().unwrap();
            assert_eq!(d.value_bytes, n);
            assert_eq!(d.value_sha256, hash(&value));
            assert_eq!(
                d.value_hex,
                value.iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
            assert_eq!(d.attribute_offset_in_record, ATTR_POS);
            assert_eq!(hit.chain[2].record_sha256, hash(&v[LEAF..LEAF + SIZE]));
            assert!(hit.text().contains(&d.value_sha256));
        }
    }

    #[test]
    fn resident_requires_exact_reference_and_stream() {
        let v = sample(&[0, 255, 1, 0]);
        for (path, record, seq) in [("A/same", 19, 1), ("A/same", 18, 2), ("B/same", 19, 1)] {
            assert!(extract(&v, path, record, seq).is_err());
        }
        let empty = fixture("same");
        assert!(
            extract(&empty, "A/same", 18, 1)
                .unwrap_err()
                .to_string()
                .contains("[missing_data]")
        );
        assert!(lookup(&v, "A/same").is_err());
        assert!(lookup(&empty, "A/same").unwrap().resident.is_none());
    }

    #[test]
    fn resident_rejects_bad_headers_and_duplicate_data() {
        let v = sample(&[0, 255, 1, 0]);
        for (pos, b) in [
            (0, 32),
            (4, 24),
            (8, 1),
            (9, 2),
            (12, 1),
            (13, 128),
            (14, 0),
            (16, 0),
            (16, 9),
            (19, 255),
            (20, 23),
            (20, 25),
            (21, 1),
        ] {
            let mut damaged = v.clone();
            damaged[LEAF + ATTR_POS + pos] = b;
            assert!(extract(&damaged, "A/same", 18, 1).is_err(), "{pos} / {b}");
        }
        let mut dup = v;
        let r = &mut dup[LEAF..LEAF + SIZE];
        r.copy_within(ATTR_POS..ATTR_POS + 40, ATTR_POS + 32);
        r[ATTR_POS + 32 + 14] = 2;
        r[24] += 32;
        assert!(extract(&dup, "A/same", 18, 1).is_err());
    }

    #[test]
    fn padding_changes_record_hash_only() {
        let mut v = sample(&[0, 255, 1, 0]);
        let before = extract(&v, "A/same", 18, 1).unwrap();
        v[LEAF + ATTR_POS + 28] ^= 1;
        let after = extract(&v, "A/same", 18, 1).unwrap();
        assert_ne!(before.chain[2].record_sha256, after.chain[2].record_sha256);
        assert_eq!(
            before.resident.unwrap().value_sha256,
            after.resident.unwrap().value_sha256
        );
    }

    fn measure(v: &[u8]) -> Result<Lookup> {
        let g = Geometry::check(
            v,
            0,
            Reference {
                sector_bytes: 512,
                cluster_bytes: 1024,
            },
        )?;
        Lookup::find(
            v,
            &g,
            "A/same",
            Mode::Sizes(FileReference {
                record: 18,
                sequence: 1,
            }),
        )
    }

    #[test]
    fn inline_sizes_exclude_attribute_padding_and_never_export_contents() {
        for value in [vec![], vec![0x5c; 7], vec![0x5c; 353]] {
            let v = sample(&value);
            let hit = measure(&v).unwrap();
            let info = hit.sizes.as_ref().unwrap();
            assert_eq!(info.logical_bytes, value.len());
            assert_eq!(info.inline_bytes, value.len());
            assert_eq!(info.allocated_cluster_bytes, 0);
            assert_eq!(info.cluster_padding_bytes, 0);
            assert!(hit.text().contains(&hash(&value)));
            let json = serde_json::to_value(hit).unwrap();
            assert_eq!(json["sizes"]["storage"], "resident");
            assert!(json.get("resident").is_none());
            assert!(!json.to_string().contains("value_hex"));
        }
    }

    #[test]
    fn measurement_rejects_bad_record_and_data_before_reporting() {
        for (p, b) in [
            (16, 2),
            (510, 0),
            (ATTR_POS + 8, 2),
            (ATTR_POS + 9, 1),
            (ATTR_POS + 16, 250),
            (ATTR_POS + 20, 16),
        ] {
            let mut v = sample(b"seven");
            v[LEAF + p] = b;
            assert!(measure(&v).is_err(), "offset {p}");
        }
        assert!(measure(&fixture("same")).is_err());
    }

    #[test]
    fn runs_bind_selected_path_and_reference_before_hashing() {
        let mut v = fixture("same");
        let at = LEAF + ATTR_POS;
        v[at..at + 72].fill(0);
        v[LEAF + 24..LEAF + 28].copy_from_slice(&((ATTR_POS + 80) as u32).to_le_bytes());
        let a = &mut v[at..at + 72];
        a[0] = 128;
        a[4] = 72;
        a[8] = 1;
        a[14] = 1;
        a[24] = 1;
        a[32] = 64;
        a[41] = 8;
        for i in [48, 56] {
            a[i] = 1;
            a[i + 1] = 4;
        }
        a[64..71].copy_from_slice(&[17, 1, 23, 17, 1, 255, 0]);
        v[at + 72..at + 76].fill(255);
        v[23 * SIZE..24 * SIZE].fill(37);
        v[22 * SIZE] = 24;
        let g = Geometry::check(
            &v,
            0,
            Reference {
                sector_bytes: 512,
                cluster_bytes: 1024,
            },
        )
        .unwrap();
        let find = |path, record, sequence| {
            Lookup::find(&v, &g, path, Mode::Runs(FileReference { record, sequence }))
        };
        let hit = find("A/same", 18, 1).unwrap();
        let mut expected = vec![37; SIZE];
        expected.push(24);
        assert_eq!(hit.stream.as_ref().unwrap().value_sha256, hash(&expected));
        assert!(hit.text().contains(&hash(&expected)));
        assert!(hit.resident.is_none());
        assert!(hit.sizes.is_none());
        let measurement = measure(&v).unwrap();
        let info = measurement.sizes.unwrap();
        assert_eq!(
            (
                info.logical_bytes,
                info.allocated_cluster_bytes,
                info.cluster_padding_bytes
            ),
            (1025, 2048, 1023)
        );
        assert_eq!(info.logical_zero_bytes, 0);
        let SizeLayout::Runs { stream } = info.layout else {
            panic!()
        };
        assert_eq!(stream.value_sha256, hash(&expected));
        assert!(find("A/same", 18, 2).is_err());
        assert!(find("B/same", 19, 1).is_err());
        assert!(extract(&v, "A/same", 18, 1).is_err());
    }
}

#[cfg(test)]
mod list_tests {
    use super::*;
    use crate::raw::Reference;
    const BASE: usize = 20 * SIZE;
    const EXTRA: usize = 21 * SIZE;
    const LIST: usize = BASE + 56;
    const LAST: usize = LIST + 24 + 64;

    fn image() -> Vec<u8> {
        let mut v = super::tests::fixture("same");
        v.copy_within(LIST..LIST + 104, LIST + 120);
        v[LIST..LIST + 120].fill(0);
        v[LIST] = 32;
        v[LIST + 4] = 120;
        v[LIST + 14] = 2;
        v[LIST + 16] = 96;
        v[LIST + 20] = 24;
        for (i, (kind, id, seq, instance)) in [(48, 18, 1, 0), (128, 18, 1, 1), (128, 19, 3, 7)]
            .into_iter()
            .enumerate()
        {
            let e = LIST + 24 + i * 32;
            v[e] = kind;
            v[e + 4] = 32;
            v[e + 8] = u8::from(i == 2);
            v[e + 16] = id;
            v[e + 22] = seq;
            v[e + 24] = instance;
        }
        v[EXTRA + 16] = 3;
        v[EXTRA + 32] = 18;
        v[EXTRA + 38] = 1;
        v[EXTRA + 56..EXTRA + 510].fill(0);
        for (start, offset, instance, vcn, lcn) in [(BASE, 280, 1, 0, 23), (EXTRA, 56, 7, 1, 22)] {
            v[start + 24..start + 28].copy_from_slice(&((offset + 80) as u32).to_le_bytes());
            let a = &mut v[start + offset..start + offset + 80];
            a.fill(0);
            a[0] = 128;
            a[4] = 72;
            a[8] = 1;
            a[14] = instance;
            a[16] = vcn;
            a[24] = vcn;
            a[32] = 64;
            if vcn == 0 {
                a[41] = 8;
                a[48] = 3;
                a[49] = 4;
                a[56] = 3;
                a[57] = 4;
            }
            a[64..67].copy_from_slice(&[17, 1, lcn]);
            a[72..76].fill(255);
        }
        v[23 * SIZE..24 * SIZE].fill(42);
        v[22 * SIZE..22 * SIZE + 3].copy_from_slice(b"end");
        v
    }

    fn read(v: &[u8]) -> Result<Lookup> {
        let g = Geometry::check(
            v,
            0,
            Reference {
                sector_bytes: 512,
                cluster_bytes: 1024,
            },
        )?;
        Lookup::find(
            v,
            &g,
            "A/same",
            Mode::List(FileReference {
                record: 18,
                sequence: 1,
            }),
        )
    }

    #[test]
    fn list_hashes_in_logical_order_and_binds_both_records() {
        let mut v = image();
        let mut expected = vec![42; SIZE];
        expected.extend_from_slice(b"end");
        let hit = read(&v).unwrap();
        let l = hit.attribute_list.unwrap();
        assert_eq!(l.segments.len(), 2);
        assert!(l.complete());
        assert_eq!(l.segments[1].record_sha256, hash(&v[EXTRA..EXTRA + SIZE]));
        assert_eq!(l.segments[1].value_sha256, hash(b"end"));
        assert_eq!(l.value_sha256, Some(hash(&expected)));
        v[22 * SIZE + 3] = 255;
        assert!(read(&v).unwrap().text().contains(&hash(&expected)));
        v[22 * SIZE] ^= 1;
        assert!(!read(&v).unwrap().text().contains(&hash(&expected)));
    }

    #[test]
    fn missing_slot_preserves_reference_without_whole_file_digest() {
        let mut v = image();
        v[EXTRA..EXTRA + SIZE].fill(0);
        let hit = read(&v).unwrap();
        assert!(hit.text().contains("Missing record 19"));
        let l = hit.attribute_list.unwrap();
        assert!(!l.complete());
        assert_eq!(l.segments.len(), 1);
        assert_eq!(l.missing_records[0].sequence, 3);
        assert_eq!(l.missing_records[0].vcn, 1);
        assert!(l.value_sha256.is_none());
        v[EXTRA + 1] = 1;
        assert!(read(&v).is_err());
    }

    #[test]
    fn middle_gap_never_relabels_later_data_or_hides_a_bad_link() {
        let mut v = image();
        let third = 19 * SIZE; // replace the now empty B directory
        v.copy_within(EXTRA..EXTRA + SIZE, third);
        v[third + 44] = 17;
        v[third + 56 + 16] = 2;
        v[third + 56 + 24] = 2;
        v[third + 56 + 66] = 1;
        v[SIZE..SIZE + 3].copy_from_slice(b"fin");
        v.copy_within(LAST..BASE + 360, LAST + 32);
        v[LAST + 32 + 16] = 17;
        v[LAST + 32 + 8] = 2;
        v[LIST + 4] += 32;
        v[LIST + 16] += 32;
        v[BASE + 24] += 32;
        v[BASE + 312 + 41] = 12;
        v[BASE + 312 + 49] = 8;
        v[BASE + 312 + 57] = 8;
        let mut expected = vec![42; SIZE];
        expected.extend_from_slice(&v[22 * SIZE..23 * SIZE]);
        expected.extend_from_slice(b"fin");
        assert_eq!(
            read(&v).unwrap().attribute_list.unwrap().value_sha256,
            Some(hash(&expected))
        );
        v[EXTRA..EXTRA + SIZE].fill(0);
        let l = read(&v).unwrap().attribute_list.unwrap();
        assert_eq!(l.segments[1].vcn, 2);
        assert_eq!(l.segments[1].value_sha256, hash(b"fin"));
        assert!(!l.complete());
        v[third + 38] = 2;
        assert!(read(&v).is_err());
    }

    #[test]
    fn refuse_bad_list_lengths_links_fixups_and_segment_ranges() {
        let v = image();
        for (p, b) in [
            (LIST + 16, 64),
            (LIST + 20, 32),
            (LIST + 24, 128),
            (LIST + 40, 19),
            (LAST, 48),
            (LAST + 4, 0),
            (LAST + 6, 1),
            (LAST + 8, 2),
            (LAST + 16, 18),
            (LAST + 16, 20),
            (LAST + 22, 0),
            (LAST + 22, 4),
            (LAST + 24, 0),
            (BASE + 280 + 41, 4),
            (BASE + 280 + 49, 8),
            (EXTRA + 32, 17),
            (EXTRA + 38, 2),
            (EXTRA + 510, 0),
            (EXTRA + 56 + 16, 2),
            (EXTRA + 56 + 66, 23),
            (EXTRA + 56 + 66, 12),
            (EXTRA + 56 + 66, 24),
        ] {
            let mut bad = v.clone();
            bad[p] = b;
            assert!(read(&bad).is_err(), "{p} / {b}");
        }
    }
}

#[cfg(test)]
mod regf_regression {
    use super::{SIZE, tests::fixture};
    use crate::{hash, raw::RegfCheck};

    #[test]
    fn correct_digest_of_eight_mft_records_cannot_prove_regf() {
        let image = fixture("same");
        let mut bytes = image[2 * SIZE..10 * SIZE].to_vec();
        assert_eq!(&bytes[..4], b"FILE");
        for marker in [b"FILE", b"regf"] {
            bytes[..4].copy_from_slice(marker);
            let error = RegfCheck::check(&bytes, &hash(&bytes)).unwrap_err();
            assert!(error.to_string().contains("[regf_type]"));
        }
    }

    #[test]
    fn separate_size_and_hash_failures() {
        for (len, code) in [
            (4096, "regf_size"),
            (8193, "regf_size"),
            (8192, "regf_hash"),
        ] {
            let error = RegfCheck::check(&vec![0; len], &"0".repeat(64)).unwrap_err();
            assert!(error.to_string().contains(code));
        }
    }
}
