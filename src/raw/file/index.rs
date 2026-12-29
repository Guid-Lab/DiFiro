//! MFT-08. A single resident $INDEX_ROOT:$I30 leaf in a restored FILE.
//! https://flatcap.github.io/linux-ntfs/ntfs/attributes/index_root.html
//! https://flatcap.github.io/linux-ntfs/ntfs/concepts/{node_header,index_entry}.html
use super::{FileName, attributes, dword, word};
use crate::{hash, raw::FileReference};
use serde::Serialize;
use std::fmt::Write;

#[derive(Debug, Serialize)]
pub struct DirectoryIndex {
    pub issue: Option<&'static str>,
    pub node: Option<IndexNode>,
}

#[derive(Debug, Serialize)]
pub struct IndexNode {
    pub root_offset: usize,
    pub used_bytes: usize,
    pub allocated_bytes: usize,
    pub slack_offset: usize,
    pub slack_bytes: usize,
    pub slack_sha256: String,
    pub active: Vec<IndexEntry>,
    pub slack_candidates: Vec<IndexEntry>,
}

#[derive(Debug, Serialize)]
pub struct IndexEntry {
    pub offset_in_record: usize,
    pub length_bytes: usize,
    pub target: FileReference,
    pub key: FileName,
    pub existence_confirmed: bool,
}

struct Root {
    attribute: usize,
    instance: u16,
    parent: FileReference,
}

impl Root {
    fn entry(&self, b: &[u8], offset: usize) -> Result<IndexEntry, &'static str> {
        if b.len() < 16 || dword(b, 12) != 0 {
            return Err("entry_flags");
        }
        let length = usize::from(word(b, 8));
        let size = usize::from(word(b, 10));
        if length != (16 + size).next_multiple_of(8) || length > b.len() {
            return Err("entry_bounds");
        }
        let target = FileReference {
            record: u64::from(dword(b, 0)) | (u64::from(word(b, 4)) << 32),
            sequence: word(b, 6),
        };
        if target.sequence == 0 {
            return Err("target_sequence");
        }
        let key = FileName::from_value(
            self.attribute,
            self.instance,
            offset + 16,
            &b[16..16 + size],
        )?;
        if key.parent.record != self.parent.record || key.parent.sequence != self.parent.sequence {
            return Err("index_parent");
        }
        Ok(IndexEntry {
            offset_in_record: offset,
            length_bytes: length,
            target,
            key,
            existence_confirmed: false,
        })
    }

    fn parse(&self, a: &[u8]) -> Result<IndexNode, &'static str> {
        if a.len() < 80
            || a[8] != 0
            || a[9] != 4
            || word(a, 10) != 24
            || word(a, 12) != 0
            || word(a, 20) != 32
            || a[24..32] != [b'$', 0, b'I', 0, b'3', 0, b'0', 0]
            || dword(a, 16) as usize != a.len() - 32
        {
            return Err("index_form");
        }
        let v = &a[32..];
        if dword(v, 0) != 0x30 || dword(v, 4) != 1 || dword(v, 8) != 4096 || dword(v, 12) != 1 {
            return Err("index_profile");
        }
        let node = &v[16..];
        let used = dword(node, 4) as usize;
        let allocated = dword(node, 8) as usize;
        if dword(node, 12) != 0 {
            return Err("not_leaf");
        }
        if dword(node, 0) != 16
            || allocated != node.len()
            || !used.is_multiple_of(8)
            || !(32..=allocated).contains(&used)
        {
            return Err("node_bounds");
        }
        let base = self.attribute + 48;
        let mut active = Vec::new();
        let mut p = 16;
        // The last 16 bytes MUST be a terminal entry. Do not recover a
        // plausible prefix or infer the end from untrusted slack bytes.
        let end = used - 16;
        if node[end..used] != [0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0, 2, 0, 0, 0] {
            return Err("index_end");
        }
        while p < end {
            let item = self.entry(&node[p..end], base + p)?;
            p += item.length_bytes;
            active.push(item);
        }
        // Every aligned start is considered independently. No candidate
        // controls the next start, even when candidates overlap.
        let mut slack_candidates = Vec::new();
        for p in (used..allocated).step_by(8) {
            if let Ok(item) = self.entry(&node[p..], base + p) {
                slack_candidates.push(item);
            }
        }
        Ok(IndexNode {
            root_offset: self.attribute + 32,
            used_bytes: used,
            allocated_bytes: allocated,
            slack_offset: base + used,
            slack_bytes: allocated - used,
            slack_sha256: hash(&node[used..]),
            active,
            slack_candidates,
        })
    }
}

impl DirectoryIndex {
    fn inspect(record: &[u8], first: usize) -> Result<IndexNode, &'static str> {
        if word(record, 22) != 3 {
            return Err("inactive_or_not_directory");
        }
        let parent = FileReference {
            record: u64::from(dword(record, 44)),
            sequence: word(record, 16),
        };
        let mut node = None;
        attributes(record, first, |at, kind, a| {
            match kind {
                0x20 => return Err("attribute_list"),
                0xa0 | 0xb0 => return Err("external_index"),
                0x90 if node.is_some() => return Err("duplicate_root"),
                0x90 => {
                    node = Some(
                        Root {
                            attribute: at,
                            instance: word(a, 14),
                            parent,
                        }
                        .parse(a)?,
                    )
                }
                _ => (),
            }
            Ok(())
        })?;
        node.ok_or("missing_root")
    }

    pub(super) fn read(record: &[u8], first: usize) -> Self {
        match Self::inspect(record, first) {
            Ok(node) => Self {
                issue: None,
                node: Some(node),
            },
            Err(issue) => Self {
                issue: Some(issue),
                node: None,
            },
        }
    }

    pub(super) fn text(&self) -> String {
        let Some(node) = &self.node else {
            let issue = self.issue.unwrap_or_default();
            let reason = match issue {
                "inactive_or_not_directory" => "a directory record in use is required",
                "missing_root" => "index root missing",
                "index_parent" => "directory reference does not match",
                "external_index" | "not_leaf" | "attribute_list" | "extension_record" => {
                    "index extends beyond a single record"
                }
                _ => "damaged structure or layout outside the profile",
            };
            return format!(
                "\r\nIndex uncertain · {reason} ({issue}). Entries and remnants skipped."
            );
        };
        let mut s = format!(
            "\r\n$I30 · root from {} B in the record · node occupies {} of {} B\r\nRemnant area from {} B in the record · {} B · SHA-256 {}",
            node.root_offset,
            node.used_bytes,
            node.allocated_bytes,
            node.slack_offset,
            node.slack_bytes,
            node.slack_sha256
        );
        for (label, entries) in [
            ("Entries in the used part", &node.active),
            ("Possible remnants", &node.slack_candidates),
        ] {
            write!(s, "\r\n{label} · {}", entries.len()).unwrap();
            for e in entries {
                write!(
                    s,
                    "\r\n{} B · {:?} · {} · reference {} · sequence {}",
                    e.offset_in_record,
                    e.key.name,
                    e.key.namespace_label,
                    e.target.record,
                    e.target.sequence
                )
                .unwrap();
            }
        }
        s.push_str("\r\nTarget records were not checked. Neither entries nor remnants confirm that a file exists or was deleted.");
        s
    }
}
