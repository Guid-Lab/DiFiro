//! DEL-01. Decode exactly one bounded synthetic $I record. The original
//! path is untrusted display data, never a source or destination to open.
use crate::hive::header::Filetime;
use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BinMetadata {
    Decoded {
        version: u8,
        original_bytes: String,
        deleted: Filetime,
        name_offset_in_range: usize,
        name_units_including_nul: usize,
        original_path: String,
    },
    UnknownVersion {
        version: String,
    },
    Invalid {
        version: Option<u8>,
        issue: &'static str,
    },
}

impl BinMetadata {
    pub(crate) fn read(record: &[u8]) -> Self {
        let Some(head) = record.first_chunk::<8>() else {
            return Self::Invalid {
                version: None,
                issue: "short_version",
            };
        };
        let version = match i64::from_le_bytes(*head) {
            1 => 1,
            2 => 2,
            other => {
                return Self::UnknownVersion {
                    version: other.to_string(),
                };
            }
        };
        Self::decode(record, version).unwrap_or_else(|issue| Self::Invalid {
            version: Some(version),
            issue,
        })
    }

    fn decode(b: &[u8], version: u8) -> Result<Self, &'static str> {
        let start = if version == 1 { 24 } else { 28 };
        if b.len() < start {
            return Err("short_header");
        }
        let size = i64::from_le_bytes(b[8..16].try_into().unwrap());
        if size < 0 {
            return Err("negative_size");
        }
        let deleted = Filetime::new(u64::from_le_bytes(b[16..24].try_into().unwrap()));
        if deleted.utc.is_none() {
            return Err("invalid_filetime");
        }
        // Check the declared count before allocating or decoding. The v2
        // fixture count includes the terminating NUL, never bytes or scalars.
        let (pairs, odd) = b[start..].as_chunks::<2>();
        let expected = if version == 1 {
            260
        } else {
            u32::from_le_bytes(b[24..28].try_into().unwrap()) as usize
        };
        if !odd.is_empty() || !(2..=32768).contains(&expected) || pairs.len() != expected {
            return Err("name_length");
        }
        let end = pairs
            .iter()
            .position(|p| *p == [0, 0])
            .ok_or("missing_nul")?;
        if end == 0
            || (version == 2 && end + 1 != expected)
            || pairs[end + 1..].iter().any(|p| *p != [0, 0])
        {
            return Err("name_boundary");
        }
        let original_path =
            char::decode_utf16(pairs[..end].iter().copied().map(u16::from_le_bytes))
                .collect::<Result<String, _>>()
                .map_err(|_| "invalid_utf16")?;
        if original_path.chars().any(|c| {
            c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        }) {
            return Err("unsafe_display");
        }
        Ok(Self::Decoded {
            version,
            original_bytes: size.to_string(),
            deleted,
            name_offset_in_range: start,
            name_units_including_nul: end + 1,
            original_path,
        })
    }

    pub(super) fn text(&self) -> String {
        match self {
            Self::Decoded {
                version,
                original_bytes,
                deleted,
                original_path,
                ..
            } => format!(
                "\r\nRecycle Bin · version {version} · {original_bytes} B\r\nDeleted {} · FILETIME {}\r\nPath from metadata {}\r\nFile content was not checked.",
                deleted.utc.as_deref().unwrap_or("time not determined"),
                deleted.raw,
                original_path
            ),
            Self::UnknownVersion { version } => {
                format!(
                    "\r\nRecycle Bin · unknown version {version}. Remaining fields were not read."
                )
            }
            Self::Invalid { issue, .. } => {
                format!("\r\nRecycle Bin · metadata rejected [{issue}].")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(version: i64, path: &str) -> Vec<u8> {
        let mut b = version.to_le_bytes().to_vec();
        b.extend(i64::MAX.to_le_bytes());
        b.extend(116444736012345678u64.to_le_bytes());
        if version != 1 {
            b.extend((path.encode_utf16().count() as u32 + 1).to_le_bytes());
        }
        b.extend(path.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        if version == 1 {
            b.resize(544, 0);
        }
        b
    }
    fn invalid(b: &[u8]) {
        assert!(matches!(BinMetadata::read(b), BinMetadata::Invalid { .. }));
    }
    #[test]
    fn exact_extent_and_lossless_text() {
        for v in [1, 2] {
            let b = fixture(v, "Ć📄");
            let BinMetadata::Decoded {
                original_path,
                original_bytes,
                deleted,
                name_units_including_nul,
                ..
            } = BinMetadata::read(&b)
            else {
                panic!()
            };
            assert_eq!(original_path, "Ć📄");
            assert_eq!(original_bytes, i64::MAX.to_string());
            assert_eq!(name_units_including_nul, 4);
            assert_eq!(deleted.utc.as_deref(), Some("1970-01-01T00:00:01.2345678Z"));
            for n in 0..b.len() {
                invalid(&b[..n]);
            }
            invalid(&[b.as_slice(), &[0, 0]].concat());
        }
    }
    #[test]
    fn unknown_never_inherits_a_v2_tail() {
        for v in [0, 99, -1, i64::MAX] {
            let m = BinMetadata::read(&fixture(v, "hidden"));
            assert!(matches!(&m,BinMetadata::UnknownVersion{version} if version==&v.to_string()));
            assert!(!m.text().contains("hidden"));
            assert!(!serde_json::to_string(&m).unwrap().contains("hidden"));
        }
    }
    #[test]
    fn reject_spoofed_boundaries_and_display() {
        for v in [1, 2] {
            for p in ["", "a\0b", "a\nb", "a\u{202e}b"] {
                invalid(&fixture(v, p));
            }
            for (at, value) in [(8, 255), (16, 0), (16, 255)] {
                let mut b = fixture(v, "a");
                b[at..at + 8].fill(value);
                invalid(&b);
            }
            let mut b = fixture(v, "a");
            let start = if v == 1 { 24 } else { 28 };
            b[start + 1] = 0xd8;
            invalid(&b);
            b[start..].fill(1);
            invalid(&b);
        }
        for n in [0u32, 1, 3, u32::MAX] {
            let mut b = fixture(2, "a");
            b[24..28].copy_from_slice(&n.to_le_bytes());
            invalid(&b);
        }
        invalid(&fixture(2, &"a".repeat(32768)));
        assert!(matches!(
            BinMetadata::read(&fixture(2, &"a".repeat(32767))),
            BinMetadata::Decoded { .. }
        ));
    }
    #[test]
    fn report_escapes_record_and_binds_padding() {
        let mut b = fixture(1, "<b>&");
        let page = |b: &[u8]| {
            let mut m =
                super::super::Manifest::inspect("a.img", "id".into(), b, 0, b.len() as u64, None)
                    .unwrap();
            m.bin_metadata = Some(BinMetadata::read(b));
            m.page().unwrap()
        };
        let (html, sha) = page(&b);
        assert!(
            html.contains("DEL-01") && html.contains("&lt;b&gt;&amp;") && !html.contains("<b>")
        );
        b[543] = 1;
        invalid(&b);
        assert_ne!(page(&b).1, sha);
    }
}
