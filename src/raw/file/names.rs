//! MFT-05. All resident FILE_NAME values in one restored base record.
//! https://learn.microsoft.com/windows/win32/devnotes/file-name
//! https://learn.microsoft.com/windows/win32/devnotes/mft-segment-reference
//! https://flatcap.github.io/linux-ntfs/ntfs/attributes/file_name.html
use super::{attributes, dword, word};
use crate::{hive::header::Filetime, raw::FileReference};
use serde::Serialize;
use std::fmt::Write;

#[derive(Debug, Serialize)]
pub struct Names {
    pub issue: Option<&'static str>,
    pub entries: Vec<FileName>,
}

#[derive(Debug, Serialize)]
pub struct FileName {
    pub attribute_offset: usize,
    pub instance: u16,
    pub value_offset_in_record: usize,
    pub value_bytes: usize,
    pub parent: FileReference,
    pub namespace: u8,
    pub namespace_label: &'static str,
    pub name: String,
    pub created: Filetime,
    pub modified: Filetime,
    pub mft_changed: Filetime,
    pub accessed: Filetime,
}

impl FileName {
    fn parse(at: usize, a: &[u8]) -> Result<Self, &'static str> {
        if a[8] != 0 || a[9] != 0 || word(a, 12) != 0 {
            return Err("name_form");
        }
        let size = dword(a, 16) as usize;
        let begin = usize::from(word(a, 20));
        if !(68..=576).contains(&size)
            || begin < 24
            || !begin.is_multiple_of(8)
            || begin + size > a.len()
        {
            return Err("name_bounds");
        }
        Self::from_value(at, word(a, 14), at + begin, &a[begin..begin + size])
    }

    // FILE_NAME attributes and I30 keys share the same value layout.
    pub(crate) fn from_value(
        at: usize,
        instance: u16,
        offset: usize,
        v: &[u8],
    ) -> Result<Self, &'static str> {
        let size = v.len();
        if !(68..=576).contains(&size) {
            return Err("name_bounds");
        }
        if 66 + 2 * usize::from(v[64]) != size {
            return Err("name_length");
        }
        let namespace_label = match v[65] {
            0 => "POSIX",
            1 => "Win32",
            2 => "DOS",
            3 => "Win32 + DOS",
            _ => return Err("namespace"),
        };
        let units: Vec<_> = v[66..]
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        let name = String::from_utf16(&units).map_err(|_| "name_utf16")?;
        if name.contains('\0') {
            return Err("name_nul");
        }
        let parent = FileReference {
            record: u64::from(dword(v, 0)) | (u64::from(word(v, 4)) << 32),
            sequence: word(v, 6),
        };
        if parent.sequence == 0 {
            return Err("parent_sequence");
        }
        let time = |p: usize| Filetime::new(u64::from_le_bytes(v[p..p + 8].try_into().unwrap()));
        Ok(Self {
            attribute_offset: at,
            instance,
            value_offset_in_record: offset,
            value_bytes: size,
            parent,
            namespace: v[65],
            namespace_label,
            name,
            created: time(8),
            modified: time(16),
            mft_changed: time(24),
            accessed: time(32),
        })
    }

    fn fields(&self) -> [(&'static str, &Filetime); 4] {
        [
            ("Created", &self.created),
            ("Data modified", &self.modified),
            ("MFT record changed", &self.mft_changed),
            ("Last accessed", &self.accessed),
        ]
    }
}

impl Names {
    pub(super) fn read(record: &[u8], first: usize) -> Self {
        let mut entries = Vec::<FileName>::new();
        let result = attributes(record, first, |at, kind, a| {
            match kind {
                // A single record cannot establish completeness across segments.
                0x20 => return Err("attribute_list"),
                0x30 => {
                    let entry = FileName::parse(at, a)?;
                    if entries.iter().any(|e| e.instance == entry.instance) {
                        return Err("duplicate_name_instance");
                    }
                    entries.push(entry);
                }
                _ => (),
            }
            Ok(())
        });
        let issue = if let Err(reason) = result {
            entries.clear();
            Some(reason)
        } else if entries.is_empty() {
            Some("missing_names")
        } else if entries
            .iter()
            .any(|e| e.fields().iter().any(|(_, t)| t.utc.is_none()))
        {
            Some("incomplete_times")
        } else {
            None
        };
        Self { issue, entries }
    }

    pub(super) fn text(&self) -> String {
        let mut s = String::new();
        for e in &self.entries {
            write!(s,"\r\nFILE_NAME {:?} · {} ({}) · parent {} · sequence {}\r\nAttribute from {} B · instance {} · value from {} B in the record · {} B",
                e.name,e.namespace_label,e.namespace,e.parent.record,e.parent.sequence,
                e.attribute_offset,e.instance,e.value_offset_in_record,e.value_bytes).unwrap();
            for (field, t) in e.fields() {
                let utc = t.utc.as_deref().unwrap_or(if t.raw == "0" {
                    "zero, time not determined"
                } else {
                    "outside the years 1601–9999"
                });
                write!(s, "\r\n{field} · FILETIME {} · {utc}", t.raw).unwrap();
            }
        }
        if let Some(issue) = self.issue {
            let why = match issue {
                "extension_record" => "extension record",
                "attribute_list" => "the attribute list may point to other records",
                "missing_names" => "no FILE_NAME",
                "incomplete_times" => "no complete set of UTC dates",
                "duplicate_name_instance" => "repeated FILE_NAME instance",
                "namespace" => "unknown namespace",
                "parent_sequence" => "zero parent sequence",
                "name_nul" | "name_utf16" => "invalid UTF-16 name",
                "name_form" => "FILE_NAME form outside the profile",
                "name_bounds" | "name_length" => "inconsistent FILE_NAME length or position",
                _ => "damaged attribute chain",
            };
            write!(s, "\r\nNames uncertain ({why}).").unwrap();
        }
        s.push_str("\r\nPosition in the MFT and parent records were not checked. Names and times do not confirm that the file or path exists.");
        s
    }
}
