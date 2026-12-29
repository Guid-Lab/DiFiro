//! SB-04. One SHITEMID per numeric REG_BINARY. Keep the whole value,
//! including any terminal, independently of the interpretation.
//! Layout references and license: see lnk/idlist.rs.
use crate::lnk::idlist;
use serde::Serialize;
use std::fmt::Write;

pub(super) const MAX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Serialize)]
pub struct ShellItem {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub times: Option<super::times::Directory>,
    pub raw_hex: String,
    pub declared_size: Option<u16>,
    pub class: Option<u8>,
    pub kind: &'static str,
    pub name: Option<String>,
    pub name_source: Option<&'static str>,
    pub folder_id: Option<String>,
    pub issue: Option<&'static str>,
}

impl ShellItem {
    pub(crate) fn read(raw: &[u8], with_times: bool) -> Self {
        let mut result = Self {
            times: None,
            raw_hex: idlist::hex(raw),
            declared_size: raw.first_chunk().copied().map(u16::from_le_bytes),
            class: raw.get(2).copied(),
            kind: "unknown",
            name: None,
            name_source: None,
            folder_id: None,
            issue: None,
        };
        result.issue = result.decode(raw, with_times).err();
        result
    }

    fn decode(&mut self, raw: &[u8], with_times: bool) -> Result<(), &'static str> {
        let size = usize::from(self.declared_size.ok_or("short_header")?);
        if size < 3 || size > raw.len() {
            return Err("invalid_size");
        }
        if !matches!(&raw[size..], [] | [0, 0]) {
            return Err("unexpected_tail");
        }
        let bytes = &raw[..size];
        self.kind = match bytes[2] {
            0x31 | 0x35 => "directory",
            0x23 | 0x25 | 0x29 | 0x2f => "volume",
            0x1f => "root_folder",
            _ => return Err("unsupported_class"),
        };
        let item = idlist::single(bytes).ok_or("invalid_size")?;
        if let Some(f) = item
            .findings
            .iter()
            .find(|f| f.kind == "anomaly" && !(with_times && f.code == "fat_time_invalid"))
        {
            return Err(f.code);
        }
        if self.kind == "root_folder" {
            if bytes[4..20] == [0; 16] {
                return Err("empty_guid");
            }
            self.folder_id = item.folder_id;
            return Ok(());
        }
        let (field, source) = if self.kind == "volume" {
            if size < 25 {
                return Err("short_volume");
            }
            let n = item.volume_name.as_ref().ok_or("no_volume_name")?;
            if bytes[3 + n.raw_hex.len() / 2..23].iter().any(|&v| v != 0) {
                return Err("volume_padding");
            }
            (n, "volume")
        } else {
            directory_name(bytes, &item)?
        };
        let name = field.text.as_deref().ok_or("unknown_encoding")?;
        if name.is_empty()
            || name.chars().any(|c| {
                c.is_control() || matches!(c,'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
            })
        {
            return Err("invalid_name");
        }
        if self.kind == "directory"
            && (matches!(name, "." | "..") || name.contains(['\\', '/', ':']))
        {
            return Err("invalid_component");
        }
        self.name = Some(name.into());
        self.name_source = Some(source);
        if with_times && self.kind == "directory" {
            let times = super::times::Directory::from_item(item)?;
            let result = times.check();
            self.times = Some(times);
            result?;
        }
        Ok(())
    }

    pub(super) fn describe(&self, out: &mut String) {
        let label = match self.kind {
            "directory" => "Directory",
            "volume" => "Volume",
            "root_folder" => "Root folder",
            _ => "Unrecognized item",
        };
        let _ = write!(
            out,
            "  {label} · {} · {}\r\n",
            self.name
                .as_ref()
                .or(self.folder_id.as_ref())
                .map_or("no name", String::as_str),
            self.name_source.unwrap_or(if self.folder_id.is_some() {
                "GUID"
            } else {
                "not interpreted"
            })
        );
        if let Some(t) = &self.times {
            t.describe(out);
        }
        if let Some(issue) = self.issue {
            let _ = write!(out, "  Note: {issue} · HEX {}\r\n", self.raw_hex);
        }
    }
}

fn directory_name<'a>(
    bytes: &[u8],
    item: &'a idlist::Item,
) -> Result<(&'a idlist::Name, &'static str), &'static str> {
    let primary = item.primary_name.as_ref().ok_or("no_primary_name")?;
    let end = 14 + primary.raw_hex.len() / 2 + if primary.encoding == "utf16" { 2 } else { 1 };
    let mut next = end;
    let mut long = None;
    for ext in &item.extensions {
        let at = ext.offset as usize;
        if at < next || at > next + 1 || bytes[next..at].iter().any(|&b| b != 0) {
            return Err("extension_gap");
        }
        next = at + usize::from(ext.size);
        if let Some(n) = &ext.long_name {
            // Reject offsets pointing into the file reference or other header fields.
            let min = match ext.version {
                3 => 20,
                7 => 38,
                8 => 42,
                9 => 46,
                _ => return Err("extension_version"),
            };
            let off = u16::from_le_bytes([bytes[at + 16], bytes[at + 17]]);
            if off < min || !off.is_multiple_of(2) {
                return Err("long_name_offset");
            }
            if long.replace(n).is_some() {
                return Err("ambiguous_long_name");
            }
        }
    }
    if bytes[next..].iter().any(|&b| b != 0) {
        return Err("unparsed_directory_tail");
    }
    Ok(match long {
        Some(n) => (n, "long_utf16"),
        None => (primary, primary.encoding),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sized(mut v: Vec<u8>) -> Vec<u8> {
        let n = v.len() as u16;
        v[..2].copy_from_slice(&n.to_le_bytes());
        v
    }
    fn folder(class: u8, name: &[u8]) -> Vec<u8> {
        let mut v = vec![0; 14];
        v[2] = class;
        v[12] = 16;
        v.extend(name);
        sized(v)
    }
    #[test]
    fn bounded_single_item_and_terminal() {
        let mut v = vec![0; 25];
        v[2] = 0x2f;
        v[3..6].copy_from_slice(b"Q:\\");
        v = sized(v);
        for n in 0..v.len() {
            let r = ShellItem::read(&v[..n], false);
            assert!(r.name.is_none() && r.issue.is_some());
            assert_eq!(r.raw_hex.len(), 2 * n);
        }
        v.extend([0, 0]);
        let r = ShellItem::read(&v, false);
        assert_eq!(r.name.as_deref(), Some("Q:\\"));
        assert_eq!(r.raw_hex.len(), 54);
        v[10] = 1;
        assert_eq!(ShellItem::read(&v, false).issue, Some("volume_padding"));
        v[26] = 1;
        assert_eq!(ShellItem::read(&v, false).issue, Some("unexpected_tail"));
    }
    #[test]
    fn never_guess_a_component() {
        for (c, n, why) in [
            (0x32, &b"file\0"[..], "unsupported_class"),
            (0x33, b"X\0", "unsupported_class"),
            (0x31, b"abc", "name_unterminated"),
            (0x31, b"\xff\0", "unknown_encoding"),
            (0x35, b"\0\xd8\0\0", "name_utf16_invalid"),
            (0x31, b"..\0", "invalid_component"),
            (0x31, b"a\\b\0", "invalid_component"),
            (0x31, b"a\nb\0", "invalid_name"),
            (0x31, b"a\0x", "unparsed_directory_tail"),
        ] {
            let r = ShellItem::read(&folder(c, n), false);
            assert_eq!(r.issue, Some(why));
            assert!(r.name.is_none() && r.name_source.is_none());
        }
    }
    #[test]
    fn bounded_long_name_takes_precedence() {
        let mut v = folder(0x31, b"SHORT\0");
        let mut ext = vec![0; 26];
        ext[..8].copy_from_slice(&[26, 0, 3, 0, 4, 0, 0xef, 0xbe]);
        ext[16] = 20;
        ext[20..].copy_from_slice(&[0x41, 1, 0, 0, 20, 0]);
        v.extend(ext);
        v = sized(v);
        let r = ShellItem::read(&v, false);
        assert_eq!(r.name.as_deref(), Some("Ł"));
        assert_eq!(r.name_source, Some("long_utf16"));
        v[22] = 9;
        assert_eq!(ShellItem::read(&v, false).issue, Some("long_name_offset"));
        v[20] = 28;
        assert_eq!(
            ShellItem::read(&v, false).issue,
            Some("extension_beyond_item")
        );
    }
    #[test]
    fn root_guid_is_not_a_name() {
        let mut v = vec![0; 20];
        v[0] = 20;
        v[2] = 0x1f;
        v[4] = 1;
        let r = ShellItem::read(&v, false);
        assert_eq!(
            r.folder_id.as_deref(),
            Some("00000001-0000-0000-0000-000000000000")
        );
        assert!(r.name.is_none() && r.issue.is_none());
    }
}
