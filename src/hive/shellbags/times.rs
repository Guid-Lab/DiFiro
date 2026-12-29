//! SB-07. The nk timestamp belongs to the key, never to an individual vk.
//! Format references in hive/mod.rs and lnk/idlist.rs.
use crate::hive::{cells::Walk, header::Filetime, keys};
use crate::lnk::idlist::{FatTime, Item};
use serde::Serialize;
use std::fmt::Write;

pub(super) fn last_write(
    bytes: &[u8],
    walk: &Walk,
    offset: u32,
    issues: &mut Vec<&'static str>,
) -> Option<Filetime> {
    let Ok(nk) = keys::key_node(bytes, walk, offset) else {
        issues.push("unreadable_key_time");
        return None;
    };
    let raw = u64::from_le_bytes(nk[4..12].try_into().expect("fixed nk header"));
    let t = Filetime::new(raw);
    if t.utc.is_none() {
        issues.push(if raw == 0 {
            "missing_key_time"
        } else {
            "invalid_key_time"
        });
    }
    Some(t)
}

#[derive(Debug, Serialize)]
pub struct Directory {
    pub modified: FatTime,
    pub extensions: Vec<Extension>,
}

#[derive(Debug, Serialize)]
pub struct Extension {
    pub offset: u64,
    pub version: u16,
    pub created: FatTime,
    pub accessed: FatTime,
}

impl Directory {
    pub(super) fn from_item(item: Item) -> Result<Self, &'static str> {
        let modified = item.modified.ok_or("missing_directory_header")?;
        let mut extensions = vec![];
        for ext in item.extensions {
            if let (Some(created), Some(accessed)) = (ext.created, ext.accessed) {
                if !matches!(ext.version, 3 | 7 | 8 | 9) {
                    return Err("extension_version");
                }
                extensions.push(Extension {
                    offset: ext.offset,
                    version: ext.version,
                    created,
                    accessed,
                });
            }
        }
        Ok(Self {
            modified,
            extensions,
        })
    }

    pub(super) fn check(&self) -> Result<(), &'static str> {
        let fields = std::iter::once(&self.modified).chain(
            self.extensions
                .iter()
                .flat_map(|e| [&e.created, &e.accessed]),
        );
        if fields.clone().any(|t| t.state == "invalid") {
            return Err("fat_time_invalid");
        }
        if fields.into_iter().any(|t| t.state == "absent") {
            return Err("fat_time_missing");
        }
        Ok(())
    }

    pub(super) fn describe(&self, out: &mut String) {
        fn field(out: &mut String, label: &str, t: &FatTime) {
            let text = t.utc.as_deref().unwrap_or(if t.state == "absent" {
                "none"
            } else {
                "invalid time"
            });
            let _ = write!(out, "  Element · {label} {text} · FAT {}\r\n", t.raw);
        }
        field(out, "modification", &self.modified);
        if self.extensions.is_empty() {
            out.push_str("  No 0xBEEF0004 block with creation and access times.\r\n");
        }
        for ext in &self.extensions {
            let _ = write!(
                out,
                "  0xBEEF0004 · +{} B · version {}\r\n",
                ext.offset, ext.version
            );
            field(out, "creation", &ext.created);
            field(out, "access", &ext.accessed);
        }
    }
}
