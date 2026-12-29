//! DEL-02. One synthetic DFBIN001 directory per selected range. Neither
//! directory entries nor decoded paths are ever passed to the filesystem.
use super::BinMetadata;
use crate::hash;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write;

#[derive(Debug, Serialize)]
pub struct BinEntry {
    pub name: String,
    pub data_offset_in_range: usize,
    pub bytes: usize,
    pub sha256: String,
}

#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Association {
    Paired { original_path: String, version: u8 },
    MissingContent,
    MissingMetadata,
    Duplicate,
    CaseConflict,
    SizeMismatch { expected_bytes: String },
    UnknownVersion { version: String },
    InvalidMetadata { issue: &'static str },
}

#[derive(Debug, Serialize)]
pub struct BinGroup {
    pub metadata: Vec<BinEntry>,
    pub content: Vec<BinEntry>,
    pub association: Association,
}

#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BinPairs {
    Directory {
        paired: usize,
        groups: Vec<BinGroup>,
    },
    Invalid {
        issue: &'static str,
    },
}

fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8], &'static str> {
    let (b, rest) = input.split_at_checked(n).ok_or("truncated")?;
    *input = rest;
    Ok(b)
}

fn entry_name(raw: &[u8]) -> Result<&str, &'static str> {
    // Strict lab alphabet, six alphanumeric characters and optional extension.
    if !(8..=64).contains(&raw.len())
        || !matches!(&raw[..2], b"$I" | b"$R")
        || !raw[2..8].iter().all(u8::is_ascii_alphanumeric)
        || (raw.len() > 8
            && (raw[8] != b'.'
                || raw[9..]
                    .split(|&b| b == b'.')
                    .any(|s| s.is_empty() || !s.iter().all(u8::is_ascii_alphanumeric))))
    {
        return Err("invalid_name");
    }
    std::str::from_utf8(raw).map_err(|_| "invalid_name")
}

impl Association {
    fn resolve(range: &[u8], metadata: &[BinEntry], content: &[BinEntry]) -> Self {
        let (meta, data) = match (metadata, content) {
            ([m], [d]) => (m, d),
            ([_], []) => return Association::MissingContent,
            ([], [_]) => return Association::MissingMetadata,
            _ => return Association::Duplicate,
        };
        // Folding only detects collisions. A link needs an exact suffix.
        if meta.name[2..] != data.name[2..] {
            return Association::CaseConflict;
        }
        let start = meta.data_offset_in_range;
        match BinMetadata::read(&range[start..start + meta.bytes]) {
            BinMetadata::Decoded {
                original_bytes,
                original_path,
                version,
                ..
            } => {
                if original_bytes == data.bytes.to_string() {
                    Association::Paired {
                        original_path,
                        version,
                    }
                } else {
                    Association::SizeMismatch {
                        expected_bytes: original_bytes,
                    }
                }
            }
            BinMetadata::Invalid { issue, .. } => Association::InvalidMetadata { issue },
            BinMetadata::UnknownVersion { version } => Association::UnknownVersion { version },
        }
    }
}

impl BinPairs {
    pub(super) fn read(range: &[u8]) -> Self {
        Self::parse(range).unwrap_or_else(|issue| Self::Invalid { issue })
    }

    fn parse(range: &[u8]) -> Result<Self, &'static str> {
        let mut input = range.strip_prefix(b"DFBIN001").ok_or("signature")?;
        let count = u16::from_le_bytes(take(&mut input, 2)?.try_into().unwrap());
        if !(1..=64).contains(&count) {
            return Err("entry_count");
        }
        let mut index = BTreeMap::new();
        for _ in 0..count {
            let n = u16::from_le_bytes(take(&mut input, 2)?.try_into().unwrap());
            let bytes = u32::from_le_bytes(take(&mut input, 4)?.try_into().unwrap()) as usize;
            let name = entry_name(take(&mut input, n as usize)?)?;
            let entry = BinEntry {
                name: name.into(),
                data_offset_in_range: range.len() - input.len(),
                bytes,
                sha256: hash(take(&mut input, bytes)?),
            };
            let (meta, data) = index
                .entry(name[2..].to_ascii_lowercase())
                .or_insert_with(|| (Vec::new(), Vec::new()));
            if name.starts_with("$I") {
                meta.push(entry)
            } else {
                data.push(entry)
            }
        }
        if !input.is_empty() {
            return Err("trailing_bytes");
        }
        // Never emit a partial match before validating the entire directory.
        let mut groups = Vec::new();
        let mut paired = 0;
        for (metadata, content) in index.into_values() {
            let group = BinGroup {
                association: Association::resolve(range, &metadata, &content),
                metadata,
                content,
            };
            if matches!(group.association, Association::Paired { .. }) {
                paired += 1;
            }
            groups.push(group);
        }
        Ok(Self::Directory { paired, groups })
    }

    pub(super) fn text(&self) -> String {
        let mut text = String::from(
            "\r\nRecycle Bin · DFBIN001 mock. A link does not confirm that the content matches the original.",
        );
        match self {
            Self::Invalid { issue } => {
                let _ = write!(text, "\r\nDirectory rejected [{issue}].");
            }
            Self::Directory { paired, groups } => {
                let _ = write!(text, "\r\nPaired {paired} of {} groups.", groups.len());
                for group in groups {
                    for e in group.metadata.iter().chain(&group.content) {
                        let _ = write!(
                            text,
                            "\r\n{} · from {} B in the range · {} B · SHA-256 {}",
                            e.name, e.data_offset_in_range, e.bytes, e.sha256
                        );
                    }
                    text.push_str("\r\n");
                    use Association::*;
                    match &group.association {
                        Paired {
                            original_path,
                            version,
                        } => {
                            let _ = write!(text, "Pair · version {version} · {original_path}");
                        }
                        MissingContent => text.push_str("$R content missing."),
                        MissingMetadata => text.push_str("$I metadata missing."),
                        Duplicate => text.push_str("Repeated entry. No unambiguous pair."),
                        CaseConflict => text.push_str("Letter case differs. Not assigned."),
                        SizeMismatch { expected_bytes } => {
                            let _ =
                                write!(text, "Size does not match. Expected {expected_bytes} B.");
                        }
                        UnknownVersion { version } => {
                            let _ = write!(text, "Unknown version {version}.");
                        }
                        InvalidMetadata { issue } => {
                            let _ = write!(text, "Invalid metadata [{issue}].");
                        }
                    }
                }
            }
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const I: &str = "$IABC123.txt";
    const R: &str = "$RABC123.txt";
    fn meta(v: u64, bytes: i64) -> Vec<u8> {
        let mut b = v.to_le_bytes().to_vec();
        b.extend(bytes.to_le_bytes());
        b.extend(116444736000000000u64.to_le_bytes());
        if v != 1 {
            b.extend(7u32.to_le_bytes());
        }
        b.extend("Lab<&>\0".encode_utf16().flat_map(u16::to_le_bytes));
        if v == 1 {
            b.resize(544, 0);
        }
        b
    }
    fn directory(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = b"DFBIN001".to_vec();
        b.extend((entries.len() as u16).to_le_bytes());
        for (name, data) in entries {
            b.extend((name.len() as u16).to_le_bytes());
            b.extend((data.len() as u32).to_le_bytes());
            b.extend(name.as_bytes());
            b.extend(*data);
        }
        b
    }
    fn groups(entries: &[(&str, &[u8])], expected: usize) -> Vec<BinGroup> {
        let value = BinPairs::read(&directory(entries));
        for text in [value.text(), serde_json::to_string(&value).unwrap()] {
            assert_eq!(text.matches("Lab<&>").count(), expected);
        }
        let BinPairs::Directory { paired, groups } = value else {
            panic!()
        };
        assert_eq!(expected, paired);
        groups
    }
    #[test]
    fn exact_pair_in_either_order_and_empty_content() {
        for v in [1, 2] {
            for bytes in [b"".as_slice(), b"abc"] {
                let m = meta(v, bytes.len() as i64);
                let mut entries = [(R, bytes), (I, &m[..])];
                for _ in 0..2 {
                    let g = groups(&entries, 1);
                    assert_eq!(g.len(), 1);
                    assert_eq!(g[0].content[0].sha256, hash(bytes));
                    let input = directory(&entries);
                    for entry in [&g[0].metadata[0], &g[0].content[0]] {
                        let start = entry.data_offset_in_range;
                        assert_eq!(hash(&input[start..start + entry.bytes]), entry.sha256);
                    }
                    entries.reverse();
                }
            }
        }
    }
    #[test]
    fn identical_content_does_not_confer_a_name() {
        let m = meta(2, 1);
        let orphan = ("$RABC123.bin", &b"x"[..]);
        let g = groups(&[orphan, (I, &m)], 0);
        assert!(matches!(g[0].association, Association::MissingMetadata));
        assert!(matches!(g[1].association, Association::MissingContent));
        let g = groups(&[(R, b"x"), orphan, (I, &m)], 1);
        assert!(matches!(g[0].association, Association::MissingMetadata));
        assert_eq!(g[0].content[0].sha256, g[1].content[0].sha256);
        assert!(matches!(g[1].association, Association::Paired { .. }));
    }
    #[test]
    fn no_name_for_duplicates_case_collisions_or_bad_metadata() {
        let m = meta(1, 1);
        for extra in [(I, &m[..]), (R, b"x"), ("$Rabc123.TXT", b"x")] {
            let g = groups(&[(I, &m), (R, b"x"), extra], 0);
            assert!(matches!(g[0].association, Association::Duplicate));
            assert_eq!(g[0].metadata.len() + g[0].content.len(), 3);
        }
        let g = groups(&[(I, &m), ("$Rabc123.TXT", b"x")], 0);
        assert!(matches!(g[0].association, Association::CaseConflict));
        for (v, n, state) in [
            (2, 0, "size_mismatch"),
            (99, 1, "unknown_version"),
            (2, -1, "invalid_metadata"),
        ] {
            let g = groups(&[(I, &meta(v, n)), (R, b"x")], 0);
            assert_eq!(
                serde_json::to_value(&g[0].association).unwrap()["state"],
                state
            );
        }
    }
    #[test]
    fn reject_whole_directory_on_any_framing_error() {
        let reject = |b: &[u8]| assert!(matches!(BinPairs::read(b), BinPairs::Invalid { .. }));
        let mut b = directory(&[(I, &meta(2, 1)), (R, b"x")]);
        for n in 0..b.len() {
            reject(&b[..n]);
        }
        b.push(0);
        reject(&b);
        b.pop();
        b[12..16].fill(255);
        reject(&b);
        for name in [
            "$R",
            "$Rabc123.",
            "$Rabc123..txt",
            "$Rabc123/dir",
            "$Rabc123.é",
            "$Rabc123.a:b",
            "$Xabc123",
        ] {
            reject(&directory(&[(name, b"")]));
        }
        reject(&directory(&[]));
        let e = (R, &b""[..]);
        assert_eq!(groups(&[e; 64], 0)[0].content.len(), 64);
        reject(&directory(&[e; 65]));
    }
    #[test]
    fn page_escapes_paths_and_binds_same_size_replacement() {
        let page = |data: &[u8]| {
            let b = directory(&[(I, &meta(2, 1)), (R, data)]);
            let mut m =
                super::super::Manifest::inspect("t.img", "id".into(), &b, 0, b.len() as u64, None)
                    .unwrap();
            m.bin_pairs = Some(BinPairs::read(&b));
            m.page().unwrap()
        };
        let (html, sha) = page(b"x");
        assert!(
            html.contains("DEL-02")
                && html.contains("Lab&lt;&amp;&gt;")
                && !html.contains("Lab<&>")
        );
        assert_ne!(sha, page(b"y").1);
    }
}
