//! RAW-09. Separate resident DATA attributes in one synthetic FILE record.
use super::{Error, Result, Serialize, component, dword, ensure, hash, word};
use std::collections::BTreeSet;

pub(super) const SET: &str =
    "RAW [stream_set] The selected file must have one default stream and at least one named stream";
const NAME: &str = "RAW [stream_name] Invalid or repeated stream name";
const RANGE: &str = "RAW [stream_range] Stream name or value boundaries do not match";

#[derive(Debug, Serialize)]
pub struct ResidentStream {
    pub id: String,
    pub name: Option<String>,
    pub instance: u16,
    pub attribute_offset_in_record: usize,
    pub attribute_bytes: usize,
    pub value_offset_in_attribute: usize,
    pub value_bytes: usize,
    pub value_sha256: String,
}

impl ResidentStream {
    pub(super) fn text(&self) -> String {
        let label = match &self.name {
            Some(name) => format!("name “{name}”"),
            None => "default".into(),
        };
        format!(
            "\r\n$DATA {} · {} · {} B\r\nAttribute from {} B in the restored record · data from {} B in the attribute\r\nData SHA-256 {}",
            self.id,
            label,
            self.value_bytes,
            self.attribute_offset_in_record,
            self.value_offset_in_attribute,
            self.value_sha256
        )
    }
}

pub(super) fn read(
    record: usize,
    sequence: u16,
    filename: &[u8],
    data: &[Vec<u8>],
) -> Result<Vec<ResidentStream>> {
    let mut ids = BTreeSet::from([word(filename, 14)]);
    let mut names = BTreeSet::new();
    let mut offset = 56 + filename.len();
    let mut out = Vec::new();
    for a in data {
        // attributes() checked the 24-byte minimum and aligned record bounds.
        ensure(
            dword(a, 0) == 0x80 && a[8] == 0 && word(a, 12) == 0,
            "RAW [stream_form] Resident data without flags is required",
        )?;
        let instance = word(a, 14);
        ensure(
            ids.insert(instance),
            "RAW [stream_id] Repeated attribute number",
        )?;
        let end = 24 + 2 * usize::from(a[9]);
        let start = usize::from(word(a, 20));
        let n = dword(a, 16);
        ensure(
            start == end.next_multiple_of(8)
                && start <= a.len()
                && n <= a.len() - start
                && (start + n).next_multiple_of(8) == a.len(),
            RANGE,
        )?;
        let name = if end == 24 {
            None
        } else {
            ensure(word(a, 10) == 24, RANGE)?;
            let units = a[24..end]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|b| word(b, 0))
                .collect::<Vec<_>>();
            let name = String::from_utf16(&units).map_err(|_| Error::Invalid(NAME.into()))?;
            ensure(component(&name), NAME)?;
            Some(name)
        };
        // Conservative collision check for fixtures only, not NTFS $UpCase.
        ensure(names.insert(name.as_deref().map(str::to_uppercase)), NAME)?;
        out.push(ResidentStream {
            id: format!("{record}:{sequence}:{instance}"),
            name,
            instance,
            attribute_offset_in_record: offset,
            attribute_bytes: a.len(),
            value_offset_in_attribute: start,
            value_bytes: n,
            value_sha256: hash(&a[start..start + n]),
        });
        offset += a.len();
    }
    ensure(names.contains(&None), SET)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::{FileReference, Geometry, Lookup, Mode, tests::fixture};
    use super::*;
    use crate::raw::Reference;

    const FILE: usize = 20 * 1024;
    fn image(items: &[(u8, &str, &[u8])]) -> Vec<u8> {
        let mut v = fixture("same");
        let r = &mut v[FILE..FILE + 1024];
        r[160..].fill(0);
        let mut pos = 160;
        for &(instance, name, value) in items {
            let units: Vec<_> = name.encode_utf16().collect();
            let start = (24 + 2 * units.len()).next_multiple_of(8);
            let len = (start + value.len()).next_multiple_of(8);
            let a = &mut r[pos..pos + len];
            a[0] = 128;
            a[4..8].copy_from_slice(&(len as u32).to_le_bytes());
            a[9] = units.len() as u8;
            a[10] = 24;
            a[14] = instance;
            a[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
            a[20..22].copy_from_slice(&(start as u16).to_le_bytes());
            for (p, u) in a[24..].as_chunks_mut::<2>().0.iter_mut().zip(units) {
                p.copy_from_slice(&u.to_le_bytes());
            }
            a[start..start + value.len()].copy_from_slice(value);
            a[start + value.len()..].fill(0xdd);
            pos += len;
        }
        r[pos..pos + 4].fill(255);
        r[24..28].copy_from_slice(&((pos + 8) as u32).to_le_bytes());
        r.copy_within(510..512, 50);
        r[510..512].copy_from_slice(&[7, 0]);
        r[1022..].copy_from_slice(&[7, 0]);
        v
    }

    fn inspect(v: &[u8], mode: Mode) -> Result<Lookup> {
        let g = Geometry::check(
            v,
            0,
            Reference {
                sector_bytes: 512,
                cluster_bytes: 1024,
            },
        )?;
        Lookup::find(v, &g, "A/same", mode)
    }
    const REF: FileReference = FileReference {
        record: 18,
        sequence: 1,
    };
    const MODE: Mode = Mode::Streams(REF);

    #[test]
    fn streams_preserve_identity_across_order_and_equal_values() {
        let data = [0x6a; 330];
        let main = (9, "", data.as_slice());
        let a = (7, "Ż&😀", b"".as_slice());
        let b = (2, "copy", data.as_slice());
        for items in [[main, a, b], [a, b, main]] {
            let v = image(&items);
            assert!(inspect(&v, Mode::Resident(REF)).is_err());
            let hit = inspect(&v, MODE).unwrap();
            assert!(hit.text().contains("Ż&😀"));
            assert_eq!(hit.streams.as_ref().unwrap().len(), 3);
            for (item, (id, name, value)) in hit.streams.unwrap().iter().zip(items) {
                assert_eq!(item.id, format!("18:1:{id}"));
                assert_eq!(item.name.as_deref(), (!name.is_empty()).then_some(name));
                assert_eq!(item.value_bytes, value.len());
                assert_eq!(item.value_sha256, hash(value));
            }
        }
    }

    #[test]
    fn names_cross_fixups_and_use_utf16_unit_counts() {
        let name = "ż".repeat(255);
        let v = image(&[(1, "", b""), (2, &name, b"end")]);
        let set = inspect(&v, MODE).unwrap().streams.unwrap();
        assert_eq!(set.len(), 2);
        assert_eq!(set[1].name.as_ref(), Some(&name));
        assert_eq!(set[1].value_sha256, hash(b"end"));
    }

    #[test]
    fn reject_ambiguous_or_missing_streams() {
        let base = (1, "", b"data".as_slice());
        assert!(inspect(&image(&[base]), MODE).is_err());
        assert!(inspect(&image(&[(1, "a", b""), (2, "b", b"")]), MODE).is_err());
        for (id, name) in [
            (0, "x"),
            (1, "x"),
            (3, "a"),
            (3, "A"),
            (3, ""),
            (3, "x:y"),
            (3, "\0"),
            (3, "a/b"),
        ] {
            assert!(inspect(&image(&[base, (2, "a", b""), (id, name, b"")]), MODE).is_err());
        }
    }

    #[test]
    fn malformed_last_stream_invalidates_the_set() {
        let v = image(&[(1, "", b"x"), (2, "ab", b"123")]);
        assert!(inspect(&v, MODE).is_ok());
        for (pos, byte) in [
            (0, 48),
            (8, 1),
            (9, 255),
            (10, 22),
            (12, 1),
            (16, 9),
            (19, 255),
            (20, 24),
            (25, 216),
        ] {
            let mut bad = v.clone();
            bad[FILE + 192 + pos] = byte;
            assert!(inspect(&bad, MODE).is_err(), "{pos}");
        }
    }
}
