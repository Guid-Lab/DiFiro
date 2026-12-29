//! MFT-04. Only one unnamed resident value in a restored base segment.
//! https://learn.microsoft.com/windows/win32/devnotes/attribute-record-header
//! https://flatcap.github.io/linux-ntfs/ntfs/attributes/standard_information.html
use super::{dword, word};
use crate::hive::header::Filetime;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct StandardInfo {
    pub issue: Option<&'static str>,
    pub value: Option<Times>,
}

#[derive(Debug, Serialize)]
pub struct Times {
    pub attribute_offset: usize,
    pub instance: u16,
    pub value_offset_in_record: usize,
    pub value_bytes: usize,
    pub created: Filetime,
    pub modified: Filetime,
    pub mft_changed: Filetime,
    pub accessed: Filetime,
}

impl Times {
    fn fields(&self) -> [(&'static str, &Filetime); 4] {
        [
            ("Created", &self.created),
            ("Data modified", &self.modified),
            ("MFT record changed", &self.mft_changed),
            ("Last accessed", &self.accessed),
        ]
    }
}

pub(super) fn parse(record: &[u8], first: usize, security: bool) -> Result<Times, &'static str> {
    let mut found = None;
    super::attributes(record, first, |at, kind, a| {
        if security && matches!(kind, 0x20 | 0x50) {
            return Err("unsupported_security_source");
        }
        if kind == 0x10 {
            if found.is_some() {
                return Err("duplicate_standard");
            }
            if a[8] != 0 || a[9] != 0 || word(a, 12) != 0 {
                return Err("standard_form");
            }
            let size = dword(a, 16) as usize;
            let begin = usize::from(word(a, 20));
            if !matches!(size, 48 | 72)
                || begin < 24
                || !begin.is_multiple_of(8)
                || begin + size > a.len()
            {
                return Err("standard_bounds");
            }
            let v = &a[begin..begin + size];
            let time =
                |p: usize| Filetime::new(u64::from_le_bytes(v[p..p + 8].try_into().unwrap()));
            found = Some(Times {
                attribute_offset: at,
                instance: word(a, 14),
                value_offset_in_record: at + begin,
                value_bytes: size,
                created: time(0),
                modified: time(8),
                mft_changed: time(16),
                accessed: time(24),
            });
        }
        Ok(())
    })?;
    found.ok_or("missing_standard")
}

impl StandardInfo {
    pub(super) fn read(record: &[u8], first: usize) -> Self {
        match parse(record, first, false) {
            Ok(value) => Self {
                issue: value
                    .fields()
                    .iter()
                    .any(|(_, t)| t.utc.is_none())
                    .then_some("incomplete_times"),
                value: Some(value),
            },
            Err(issue) => Self {
                issue: Some(issue),
                value: None,
            },
        }
    }

    pub(super) fn text(&self) -> String {
        use std::fmt::Write;
        let mut s = String::from("\r\nSTANDARD_INFORMATION");
        if let Some(v) = &self.value {
            write!(
                s,
                " · attribute from {} B · instance {} · value from {} B in the record · {} B",
                v.attribute_offset, v.instance, v.value_offset_in_record, v.value_bytes
            )
            .unwrap();
            for (name, t) in v.fields() {
                let display = t.utc.as_deref().unwrap_or(if t.raw == "0" {
                    "zero, time not determined"
                } else {
                    "outside the years 1601–9999"
                });
                write!(s, "\r\n{name} · FILETIME {} · {display}", t.raw).unwrap();
            }
        }
        if let Some(issue) = self.issue {
            let why = match issue {
                "missing_standard" => "attribute missing",
                "duplicate_standard" => "more than one attribute",
                "extension_record" => "extension record",
                "attribute_end" => "invalid end of attributes",
                "attribute_bounds" => "invalid attribute boundaries",
                "standard_form" => "attribute form outside the profile",
                "standard_bounds" => "invalid value range",
                _ => "no complete set of UTC dates",
            };
            write!(s, "\r\nTimes uncertain ({why}).").unwrap();
        }
        s
    }
}
