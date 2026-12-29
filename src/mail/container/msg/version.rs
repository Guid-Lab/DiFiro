//! MS-OXMSG §2.2.3.1, MS-OXCMSG §2.2.1.35. This is a declaration in
//! the item, never evidence of the client installed on the source host.
use super::{Check, Properties, Reader, Serialize, Value, number};

const COMMON: [u8; 16] = [8, 32, 6, 0, 0, 0, 0, 0, 192, 0, 0, 0, 0, 0, 0, 70];
const LID: u32 = 0x8554;

#[derive(Debug, Serialize)]
pub(super) struct Hint {
    pub(super) numeric: String,
    property_set: &'static str,
    lid: u32,
    guid_stream_id: u32,
    guid_offset: usize,
    entry_stream_id: u32,
    entry_offset: usize,
    value: Value,
}

// Resolve from the forward map. Never assume a fixed 0x8xxx tag or
// interpret an offset into the strings stream as a numeric LID.
fn locate(guids: &[u8], entries: &[u8]) -> Check<(usize, usize)> {
    let (sets, tail) = guids.as_chunks::<16>();
    if !tail.is_empty() || sets.len() > 0x7ffd {
        return Err("invalid_guid_stream");
    }
    let mut common = sets.iter().enumerate().filter(|(_, g)| **g == COMMON);
    let set = common.next().ok_or("missing_common_set")?.0;
    if common.next().is_some() {
        return Err("duplicate_common_set");
    }
    let (rows, tail) = entries.as_chunks::<8>();
    if !tail.is_empty() || rows.len() > 0x7fff {
        return Err("invalid_entry_stream");
    }
    let mut found = None;
    for (i, row) in rows.iter().enumerate() {
        let flags = number(row, 4) as usize;
        let guid = (flags & 0xffff) >> 1;
        if flags >> 16 != i || guid == 0 || guid > sets.len() + 2 {
            return Err("invalid_name_index");
        }
        if guid == set + 3 && flags & 1 == 0 && number(row, 0) == LID && found.replace(i).is_some()
        {
            return Err("duplicate_version_mapping");
        }
    }
    Ok((set, found.ok_or("missing_version_mapping")?))
}

// Allow only short dotted decimal components. No free text reaches a report.
fn numeric(data: &[u8]) -> Check<String> {
    let error = "unsupported_version_text";
    let (pairs, tail) = data.as_chunks::<2>();
    if !tail.is_empty() || pairs.len() > 23 || pairs.iter().any(|b| b[1] != 0) {
        return Err(error);
    }
    let s: String = pairs.iter().map(|b| char::from(b[0])).collect();
    if !(2..=4).contains(&s.split('.').count())
        || !s
            .split('.')
            .all(|c| (1..=5).contains(&c.len()) && c.bytes().all(|n| n.is_ascii_digit()))
    {
        return Err(error);
    }
    Ok(s)
}

impl Reader<'_> {
    pub(super) fn item_version(&self, props: &Properties) -> Check<Hint> {
        let get = |name, limit| {
            let stream = self.stream(name).map_err(|_| "missing_name_stream")?;
            if stream.size > limit {
                return Err("name_stream_limit");
            }
            let bytes = self
                .parsed
                .stream(self.file, stream.id)
                .ok_or("broken_name_stream")?;
            Ok((stream.id, bytes))
        };
        let (guid_stream_id, sets) = get("__nameid_version1.0/__substg1.0_00020102", 0x7ffd * 16)?;
        let (entry_stream_id, entries) =
            get("__nameid_version1.0/__substg1.0_00030102", 0x7fff * 8)?;
        let (set, row) = locate(&sets, &entries)?;
        let tag = ((0x8000 + row as u32) << 16) | 0x001f;
        let value = self.value("", props, tag)?;
        if value.bytes > 46 {
            return Err("unsupported_version_text");
        }
        let bytes = self
            .parsed
            .stream(self.file, value.stream_id)
            .ok_or("broken_version_stream")?;
        Ok(Hint {
            numeric: numeric(&bytes)?,
            property_set: "00062008-0000-0000-c000-000000000046",
            lid: LID,
            guid_stream_id,
            guid_offset: set * 16,
            entry_stream_id,
            entry_offset: row * 8,
            value,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        hash,
        jumplist::cfb::build::{Stream, file},
    };

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
    #[test]
    fn only_dotted_decimal_is_disclosed() {
        for s in ["16.0", "15.0.01234", "16.0.12345.20001"] {
            assert_eq!(numeric(&wide(s)).unwrap(), s);
        }
        for s in [
            "",
            "16",
            ".1",
            "1.",
            "1..3",
            "1.2.3.4.5",
            "123456.0",
            "1.0\0",
            "16.０",
            "HIDDEN",
            "+1.2",
        ] {
            assert!(numeric(&wide(s)).is_err());
        }
        assert!(numeric(&[49, 0, 46, 0, 49]).is_err());
    }

    #[test]
    fn reject_ambiguous_names_and_partial_maps() {
        let mut rows = [84, 133, 0, 0, 6, 0, 0, 0, 84, 133, 0, 0, 6, 0, 1, 0];
        assert_eq!(locate(&COMMON, &rows), Err("duplicate_version_mapping"));
        rows[12] = 7;
        assert_eq!(locate(&COMMON, &rows), Ok((0, 0)));
        assert_eq!(
            locate(&COMMON.repeat(2), &rows),
            Err("duplicate_common_set")
        );
        assert!(locate(&COMMON[..15], &rows).is_err());
        assert!(locate(&COMMON, &rows[..15]).is_err());
        for v in [0, 8, 255] {
            rows[12] = v;
            assert_eq!(locate(&COMMON, &rows), Err("invalid_name_index"));
        }
        rows[12] = 2;
        rows[14] = 0;
        assert_eq!(locate(&COMMON, &rows), Err("invalid_name_index"));
    }

    #[test]
    fn mapped_version_is_item_only() {
        for major in [3, 4] {
            let mut props = vec![0; 64];
            let h = wide("Subject: HIDDEN");
            let v = wide("16.0");
            for (at, tag, len) in [
                (32, super::super::HEADERS, h.len()),
                (48, 0x8001001f, v.len()),
            ] {
                props[at..at + 4].copy_from_slice(&tag.to_le_bytes());
                props[at + 4] = 2;
                props[at + 8] = (len + 2) as u8;
            }
            let mut data = file(
                major,
                &[
                    Stream {
                        name: super::super::PROPS,
                        data: props,
                    },
                    Stream {
                        name: "__substg1.0_007D001F",
                        data: h.clone(),
                    },
                    Stream {
                        name: "__substg1.0_8001001F",
                        data: v.clone(),
                    },
                    Stream {
                        name: "__nameid_version1.0",
                        data: vec![],
                    },
                    Stream {
                        name: "__substg1.0_00020102",
                        data: [[4; 16], COMMON].concat(),
                    },
                    Stream {
                        name: "__substg1.0_00030102",
                        data: vec![84, 133, 0, 0, 6, 0, 0, 0, 84, 133, 0, 0, 8, 0, 1, 0],
                    },
                ],
            );
            let sector = if major == 3 { 512 } else { 4096 };
            let storage = (1 + number(&data, 48) as usize) * sector + 4 * 128;
            data[storage + 66] = 1;
            data[storage + 72..storage + 76].fill(255);
            data[storage + 76..storage + 80].copy_from_slice(&5u32.to_le_bytes());
            data[storage + 116..storage + 120].fill(0);
            let parse = |d: &[u8]| super::super::inspect(d, "fixture", &hash(d)).unwrap();
            let index = parse(&data);
            assert!(
                index
                    .summary()
                    .contains("local Outlook version not determined")
            );
            let hint = index.item_version_hint.unwrap();
            assert_eq!(hint.numeric, "16.0");
            assert_eq!(
                (hint.guid_offset, hint.entry_offset, hint.value.tag),
                (16, 8, 0x8001001f)
            );
            assert_eq!(hint.value.sha256, hash(&v));
            for (at, b, reason) in [
                (48, 30, "unsupported_property_type"),
                (56, 8, "stream_size_mismatch"),
                (128, 65, "unsupported_version_text"),
                (192 + 16, 3, "missing_common_set"),
                (256 + 12, 9, "missing_version_mapping"),
            ] {
                let mut bad = data.clone();
                bad[sector + at] = b;
                let r = parse(&bad);
                assert!(r.item_version_hint.is_none());
                assert_eq!(r.item_version_issue, Some(reason));
                assert_eq!(r.transport_headers.unwrap().sha256, hash(&h));
            }
        }
    }
}
