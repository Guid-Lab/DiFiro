//! LinkTargetIDList ([MS-SHLLINK] 2.2): IDListSize, the ItemID structures
//! and the TerminalID (LNK-03).
//!
//! The walk only moves forward and every step consumes at least three
//! bytes, so a zero, too small or too large ItemIDSize ends the loop with a
//! finding instead of a hang or a read past the list. Each item keeps its
//! bytes in hexadecimal; decoded fields are added only for the shell item
//! types whose layout is documented: root folder, volume and file entry
//! with the 0xBEEF0004 extension block. Layouts of shell items are not part
//! of [MS-SHLLINK]; the facts come from the Windows Shell Item format
//! description of libfwsi by Joachim Metz (github.com/libyal/libfwsi,
//! documentation/Windows Shell Item format.asciidoc, commit
//! 8baccd6c6df3e463dee7eb9c3a3c54c9fd13a08a, GFDL 1.3). No code or text was
//! copied. ANSI names outside ASCII stay as bytes here; code pages belong to
//! LNK-06.
use super::header::{Finding, guid, u16_at, u32_at};
use serde::Serialize;

/// Offset of IDListSize: directly after the 76-byte header.
pub const START: usize = 0x4c;

#[derive(Serialize, PartialEq, Debug)]
pub struct IdList {
    pub offset: u64,
    /// IDListSize: bytes of the IDList including the TerminalID.
    pub declared_size: Option<u16>,
    pub items: Vec<Item>,
    pub terminal_offset: Option<u64>,
    /// One element per item: a name, `::{GUID}` or `?` when unknown.
    pub path_parts: Vec<String>,
    /// File system path rebuilt from the volume item and the file entry
    /// items after it; absent when any of them has no readable name.
    pub path: Option<String>,
    /// First byte after the list as declared by IDListSize, where LinkInfo
    /// or StringData starts (LNK-04).
    pub next_offset: u64,
    /// "complete" or "incomplete".
    pub state: &'static str,
    pub findings: Vec<Finding>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Item {
    pub index: usize,
    pub offset: u64,
    /// ItemIDSize as stored.
    pub size: u16,
    pub class_type: Option<String>,
    /// root_folder, volume, file_entry, network_location, uri,
    /// control_panel, unknown or truncated.
    pub kind: &'static str,
    pub raw_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sort_index: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_name: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume_name: Option<Name>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified: Option<FatTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes_raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_name: Option<Name>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<Extension>,
    pub findings: Vec<Finding>,
}

/// A name from a shell item, bytes kept.
#[derive(Serialize, PartialEq, Debug)]
pub struct Name {
    /// None when the bytes are not ASCII (ANSI code page unknown here) or
    /// not valid UTF-16.
    pub text: Option<String>,
    /// "ascii", "ansi" or "utf16".
    pub encoding: &'static str,
    pub raw_hex: String,
    pub terminated: bool,
    /// Code page chosen by the examiner (LNK-06), set only for "ansi".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codepage: Option<u16>,
    /// The bytes read in that code page; None when a byte is undefined in it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codepage_text: Option<String>,
}

/// FAT date and time, two seconds resolution. libfwsi documents them as
/// UTC; the sample of [MS-SHLLINK] 3 matches its header times in UTC.
#[derive(Serialize, PartialEq, Debug)]
pub struct FatTime {
    pub raw: String,
    /// "absent" (both zero), "set" or "invalid".
    pub state: &'static str,
    pub utc: Option<String>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Extension {
    /// Offset in the file.
    pub offset: u64,
    pub size: u16,
    pub version: u16,
    pub signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<FatTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accessed: Option<FatTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mft_entry: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mft_sequence: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub long_name: Option<Name>,
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

pub(super) fn anomaly(code: &'static str, text: String) -> Finding {
    Finding {
        kind: "anomaly",
        code,
        text,
    }
}

pub(super) fn info(code: &'static str, text: String) -> Finding {
    Finding {
        kind: "info",
        code,
        text,
    }
}

impl FatTime {
    pub fn new(date: u16, time: u16) -> Self {
        let raw = format!("date 0x{date:04X}, time 0x{time:04X}");
        if date == 0 && time == 0 {
            return FatTime {
                raw,
                state: "absent",
                utc: None,
            };
        }
        let year = 1980 + u32::from(date >> 9);
        let month = u32::from((date >> 5) & 0xf);
        let day = u32::from(date & 0x1f);
        let hour = u32::from(time >> 11);
        let minute = u32::from((time >> 5) & 0x3f);
        let second = u32::from(time & 0x1f) * 2;
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => 0,
        };
        let valid = (1..=days).contains(&day) && hour < 24 && minute < 60 && second < 60;
        FatTime {
            raw,
            state: if valid { "set" } else { "invalid" },
            utc: valid.then(|| {
                format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
            }),
        }
    }

    fn at(b: &[u8], o: usize) -> Self {
        FatTime::new(u16_at(b, o), u16_at(b, o + 2))
    }
}

/// Name stored with an end-of-string character inside `b`.
pub(super) fn name(b: &[u8], wide: bool) -> Name {
    if wide {
        let units: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let end = units.iter().position(|&u| u == 0);
        let used = &units[..end.unwrap_or(units.len())];
        Name {
            text: String::from_utf16(used).ok(),
            encoding: "utf16",
            raw_hex: hex(&b[..used.len() * 2]),
            terminated: end.is_some(),
            codepage: None,
            codepage_text: None,
        }
    } else {
        let end = b.iter().position(|&x| x == 0);
        let used = &b[..end.unwrap_or(b.len())];
        let ascii = used.is_ascii();
        Name {
            text: ascii.then(|| String::from_utf8_lossy(used).into_owned()),
            encoding: if ascii { "ascii" } else { "ansi" },
            raw_hex: hex(used),
            terminated: end.is_some(),
            codepage: None,
            codepage_text: None,
        }
    }
}

pub(super) fn name_findings(what: &str, n: &Name, findings: &mut Vec<Finding>) {
    if !n.terminated {
        findings.push(anomaly(
            "name_unterminated",
            format!("{what}: no string terminator before the end of the structure"),
        ));
    }
    if n.text.is_none() {
        findings.push(match n.encoding {
            "utf16" => anomaly(
                "name_utf16_invalid",
                format!("{what}: UTF-16 with an unpaired surrogate, bytes kept"),
            ),
            _ => info(
                "name_ansi",
                format!("{what}: non-ASCII bytes in the code page of the writing system, kept without guessing the page"),
            ),
        });
    }
}

/// Parses the LinkTargetIDList at offset 0x4C of `bytes`.
pub fn parse(bytes: &[u8]) -> IdList {
    let n = bytes.len();
    let mut findings = Vec::new();
    let mut list = IdList {
        offset: START as u64,
        declared_size: None,
        items: Vec::new(),
        terminal_offset: None,
        path_parts: Vec::new(),
        path: None,
        next_offset: n as u64,
        state: "incomplete",
        findings: Vec::new(),
    };
    if n < START + 2 {
        findings.push(anomaly(
            "idlist_size_truncated",
            format!(
                "HasLinkTargetIDList set, but the file ends at {n} B, before the IDListSize field (2 B)"
            ),
        ));
        list.findings = findings;
        return list;
    }
    let declared = u16_at(bytes, START);
    list.declared_size = Some(declared);
    let declared_end = START + 2 + usize::from(declared);
    list.next_offset = declared_end as u64;
    let end = declared_end.min(n);
    let mut complete = true;
    if declared_end > n {
        complete = false;
        findings.push(anomaly(
            "idlist_beyond_file",
            format!(
                "IDListSize = {declared} B reaches 0x{declared_end:X}, but the file is {n} B; items read to the end of the file"
            ),
        ));
    }
    let mut pos = START + 2;
    loop {
        if pos + 2 > end {
            complete = false;
            findings.push(anomaly(
                "terminal_missing",
                format!("no TerminalID (2 zero B) before the end of the list at 0x{end:X}"),
            ));
            break;
        }
        let size = u16_at(bytes, pos);
        if size == 0 {
            list.terminal_offset = Some(pos as u64);
            pos += 2;
            break;
        }
        let index = list.items.len();
        if size < 3 {
            complete = false;
            findings.push(anomaly(
                "item_size_invalid",
                format!(
                    "item {index} at 0x{pos:X}: ItemIDSize = {size}, less than the size field and type; further items skipped"
                ),
            ));
            break;
        }
        let item_end = pos + usize::from(size);
        if item_end > end {
            complete = false;
            findings.push(anomaly(
                "item_beyond_list",
                format!(
                    "item {index} at 0x{pos:X}: ItemIDSize = {size} reaches 0x{item_end:X}, beyond the list ending at 0x{end:X}; available {} B kept",
                    end - pos
                ),
            ));
            list.items
                .push(truncated(index, pos, size, &bytes[pos..end]));
            break;
        }
        list.items.push(item(index, pos, &bytes[pos..item_end]));
        pos = item_end;
    }
    if list.terminal_offset.is_some() && pos < end {
        findings.push(anomaly(
            "idlist_trailing_bytes",
            format!(
                "{} B between TerminalID and the end of the list per IDListSize (0x{pos:X}–0x{end:X})",
                end - pos
            ),
        ));
    }
    list.path_parts = list.items.iter().map(part).collect();
    list.path = path(&list.items);
    list.state = if complete { "complete" } else { "incomplete" };
    list.findings = findings;
    list
}

fn empty(index: usize, offset: usize, size: u16, b: &[u8], kind: &'static str) -> Item {
    Item {
        index,
        offset: offset as u64,
        size,
        class_type: b.get(2).map(|c| format!("0x{c:02X}")),
        kind,
        raw_hex: hex(b),
        sort_index: None,
        folder_id: None,
        folder_name: None,
        volume_name: None,
        flags: Vec::new(),
        file_size: None,
        modified: None,
        attributes_raw: None,
        primary_name: None,
        extensions: Vec::new(),
        findings: Vec::new(),
    }
}

fn truncated(index: usize, offset: usize, size: u16, b: &[u8]) -> Item {
    empty(index, offset, size, b, "truncated")
}

/// A single, exactly bounded SHITEMID outside a shortcut. All offsets are local.
pub(crate) fn single(bytes: &[u8]) -> Option<Item> {
    (bytes.len() >= 3 && usize::from(u16_at(bytes, 0)) == bytes.len()).then(|| item(0, 0, bytes))
}

fn item(index: usize, offset: usize, b: &[u8]) -> Item {
    let size = b.len() as u16;
    let ct = b[2];
    let kind = match ct {
        0x1f => "root_folder",
        0x61 => "uri",
        0x71 => "control_panel",
        _ => match ct & 0x70 {
            0x20 => "volume",
            0x30 => "file_entry",
            0x40 => "network_location",
            _ => "unknown",
        },
    };
    let mut it = empty(index, offset, size, b, kind);
    match kind {
        "root_folder" => root_folder(&mut it, b),
        "volume" => volume(&mut it, b, ct),
        "file_entry" => file_entry(&mut it, b, ct, offset),
        _ => {}
    }
    it
}

fn short(it: &mut Item, need: usize, what: &str) -> bool {
    let have = it.size as usize;
    if have < need {
        it.findings.push(anomaly(
            "item_short",
            format!("{what}: item is {have} B, the description requires at least {need} B; only bytes kept"),
        ));
        return true;
    }
    false
}

fn root_folder(it: &mut Item, b: &[u8]) {
    if short(it, 20, "root folder") {
        return;
    }
    it.sort_index = Some(format!("0x{:02X}", b[3]));
    let id = guid(&b[4..20]);
    // Only the identifier named in the [MS-SHLLINK] 3 sample.
    it.folder_name = (id == "20D04FE0-3AEA-1069-A2D8-08002B30309D").then_some("This PC");
    it.folder_id = Some(id);
}

fn volume(it: &mut Item, b: &[u8], ct: u8) {
    if ct & 0x01 != 0 {
        it.flags.push("has_name");
        let stop = b.len().min(23);
        let n = name(&b[3..stop], false);
        name_findings("volume name", &n, &mut it.findings);
        it.volume_name = Some(n);
    } else if !short(it, 20, "volume without a name") {
        it.folder_id = Some(guid(&b[4..20]));
    }
}

fn file_entry(it: &mut Item, b: &[u8], ct: u8, offset: usize) {
    for (bit, flag) in [
        (0x01, "directory"),
        (0x02, "file"),
        (0x04, "unicode"),
        (0x80, "has_class_id"),
    ] {
        if ct & bit != 0 {
            it.flags.push(flag);
        }
    }
    if short(it, 14, "file entry") {
        return;
    }
    let len = b.len();
    it.file_size = Some(u32_at(b, 4));
    it.modified = Some(FatTime::at(b, 8));
    it.attributes_raw = Some(format!("0x{:04X}", u16_at(b, 12)));
    let first = u16_at(b, len - 2) as usize;
    let has_ext = first >= 16 && first + 8 <= len - 2 && u16_at(b, first + 6) == 0xbeef;
    let name_end = if has_ext { first } else { len };
    let n = name(&b[14..name_end], ct & 0x04 != 0);
    name_findings("root name", &n, &mut it.findings);
    it.primary_name = Some(n);
    if let Some(t) = it.modified.as_ref().filter(|t| t.state == "invalid") {
        it.findings.push(anomaly(
            "fat_time_invalid",
            format!("FAT modification time ({}) outside the calendar", t.raw),
        ));
    }
    if !has_ext {
        if first != 0 {
            it.findings.push(info(
                "extension_offset_unused",
                format!(
                    "the last 2 B = 0x{first:04X} do not point to a 0xBEEFxxxx block; items from before Windows XP have a second name here"
                ),
            ));
        }
        return;
    }
    let mut p = first;
    while p + 8 <= len {
        let bsz = usize::from(u16_at(b, p));
        if bsz == 0 {
            break;
        }
        if bsz < 8 {
            it.findings.push(anomaly(
                "extension_size_invalid",
                format!(
                    "extension block at 0x{:X}: size {bsz} B, too small for a block header",
                    offset + p
                ),
            ));
            break;
        }
        if p + bsz > len {
            it.findings.push(anomaly(
                "extension_beyond_item",
                format!(
                    "extension block at 0x{:X}: size {bsz} B extends beyond the item ({} B available)",
                    offset + p,
                    len - p
                ),
            ));
            break;
        }
        let e = extension(&b[p..p + bsz], offset + p, &mut it.findings);
        it.extensions.push(e);
        p += bsz;
    }
}

fn extension(e: &[u8], at: usize, findings: &mut Vec<Finding>) -> Extension {
    let size = e.len();
    let version = u16_at(e, 2);
    let signature = u32_at(e, 4);
    let mut x = Extension {
        offset: at as u64,
        size: size as u16,
        version,
        signature: format!("0x{signature:08X}"),
        created: None,
        accessed: None,
        mft_entry: None,
        mft_sequence: None,
        long_name: None,
    };
    if signature >> 16 != 0xbeef {
        findings.push(anomaly(
            "extension_signature",
            format!("block at 0x{at:X}: signature 0x{signature:08X} without the 0xBEEF prefix"),
        ));
        return x;
    }
    if signature != 0xbeef_0004 {
        return x;
    }
    if size < 20 {
        findings.push(anomaly(
            "extension_short",
            format!(
                "block 0xBEEF0004 at 0x{at:X} is {size} B, too small for the times and name offset"
            ),
        ));
        return x;
    }
    x.created = Some(FatTime::at(e, 8));
    x.accessed = Some(FatTime::at(e, 12));
    for (what, t) in [("creation", &x.created), ("access", &x.accessed)] {
        if let Some(t) = t.as_ref().filter(|t| t.state == "invalid") {
            findings.push(anomaly(
                "fat_time_invalid",
                format!(
                    "FAT {what} time in 0xBEEF0004 ({}) outside the calendar",
                    t.raw
                ),
            ));
        }
    }
    if version >= 7 && size >= 28 {
        let r = &e[20..28];
        x.mft_entry = Some(u64::from_le_bytes([
            r[0], r[1], r[2], r[3], r[4], r[5], 0, 0,
        ]));
        x.mft_sequence = Some(u16::from_le_bytes([r[6], r[7]]));
    }
    let off = usize::from(u16_at(e, 16));
    // The long name ends before the 2-byte offset that closes the block.
    if off >= 18 && off < size - 2 {
        let n = name(&e[off..size - 2], true);
        name_findings("0xBEEF0004 long name", &n, findings);
        x.long_name = Some(n);
    } else {
        findings.push(anomaly(
            "long_name_offset",
            format!("block 0xBEEF0004 at 0x{at:X}: long name offset 0x{off:04X} outside the block ({size} B)"),
        ));
    }
    x
}

/// Best readable name of a file entry: the long name of 0xBEEF0004, else
/// the primary name.
pub fn entry_name(it: &Item) -> Option<&str> {
    it.extensions
        .iter()
        .find_map(|e| e.long_name.as_ref().and_then(|n| n.text.as_deref()))
        .filter(|s| !s.is_empty())
        .or_else(|| it.primary_name.as_ref().and_then(|n| n.text.as_deref()))
}

fn part(it: &Item) -> String {
    let named = match it.kind {
        "root_folder" | "volume" if it.folder_id.is_some() && it.volume_name.is_none() => {
            it.folder_id.as_ref().map(|g| format!("::{{{g}}}"))
        }
        "volume" => it.volume_name.as_ref().and_then(|n| n.text.clone()),
        "file_entry" => entry_name(it).map(String::from),
        _ => None,
    };
    named.unwrap_or_else(|| "?".into())
}

fn path(items: &[Item]) -> Option<String> {
    let v = items.iter().rposition(|i| i.kind == "volume")?;
    let mut out = items[v].volume_name.as_ref()?.text.clone()?;
    for (k, it) in items[v + 1..].iter().enumerate() {
        if it.kind != "file_entry" {
            return None;
        }
        if k > 0 || !out.ends_with('\\') {
            out.push('\\');
        }
        out.push_str(entry_name(it)?);
    }
    Some(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The "Shortcut to a File" sample of [MS-SHLLINK] section 3, 459 B.
    pub const MS_SAMPLE: &str = "\
4C 00 00 00 01 14 02 00 00 00 00 00 C0 00 00 00\n\
00 00 00 46 9B 00 08 00 20 00 00 00 D0 E9 EE F2\n\
15 15 C9 01 D0 E9 EE F2 15 15 C9 01 D0 E9 EE F2\n\
15 15 C9 01 00 00 00 00 00 00 00 00 01 00 00 00\n\
00 00 00 00 00 00 00 00 00 00 00 00 BD 00 14 00\n\
1F 50 E0 4F D0 20 EA 3A 69 10 A2 D8 08 00 2B 30\n\
30 9D 19 00 2F 43 3A 5C 00 00 00 00 00 00 00 00\n\
00 00 00 00 00 00 00 00 00 00 00 46 00 31 00 00\n\
00 00 00 2C 39 69 A3 10 00 74 65 73 74 00 00 32\n\
00 07 00 04 00 EF BE 2C 39 65 A3 2C 39 69 A3 26\n\
00 00 00 03 1E 00 00 00 00 F5 1E 00 00 00 00 00\n\
00 00 00 00 00 74 00 65 00 73 00 74 00 00 00 14\n\
00 48 00 32 00 00 00 00 00 2C 39 69 A3 20 00 61\n\
2E 74 78 74 00 34 00 07 00 04 00 EF BE 2C 39 69\n\
A3 2C 39 69 A3 26 00 00 00 2D 6E 00 00 00 00 96\n\
01 00 00 00 00 00 00 00 00 00 00 61 00 2E 00 74\n\
00 78 00 74 00 00 00 14 00 00 00 3C 00 00 00 1C\n\
00 00 00 01 00 00 00 1C 00 00 00 2D 00 00 00 00\n\
00 00 00 3B 00 00 00 11 00 00 00 03 00 00 00 81\n\
8A 7A 30 10 00 00 00 00 43 3A 5C 74 65 73 74 5C\n\
61 2E 74 78 74 00 00 07 00 2E 00 5C 00 61 00 2E\n\
00 74 00 78 00 74 00 07 00 43 00 3A 00 5C 00 74\n\
00 65 00 73 00 74 00 60 00 00 00 03 00 00 A0 58\n\
00 00 00 00 00 00 00 63 68 72 69 73 2D 78 70 73\n\
00 00 00 00 00 00 00 40 78 C7 94 47 FA C7 46 B3\n\
56 5C 2D C6 B6 D1 15 EC 46 CD 7B 22 7F DD 11 94\n\
99 00 13 72 16 87 4A 40 78 C7 94 47 FA C7 46 B3\n\
56 5C 2D C6 B6 D1 15 EC 46 CD 7B 22 7F DD 11 94\n\
99 00 13 72 16 87 4A 00 00 00 00";

    pub fn sample() -> Vec<u8> {
        let h: String = MS_SAMPLE
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect();
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect()
    }

    fn codes(l: &IdList) -> Vec<&str> {
        l.findings.iter().map(|f| f.code).collect()
    }

    /// Header bytes (zeros) followed by an IDList with `items`.
    fn list(items: &[&[u8]], terminal: bool, declared: Option<u16>) -> Vec<u8> {
        let mut body: Vec<u8> = items.concat();
        if terminal {
            body.extend_from_slice(&[0, 0]);
        }
        let mut b = vec![0u8; START];
        let size = declared.unwrap_or(body.len() as u16);
        b.extend_from_slice(&size.to_le_bytes());
        b.extend_from_slice(&body);
        b
    }

    #[test]
    fn ms_sample_walks_four_items() {
        let b = sample();
        assert_eq!(b.len(), 459);
        let l = parse(&b);
        assert_eq!(l.state, "complete", "{:?}", l.findings);
        assert!(l.findings.is_empty(), "{:?}", l.findings);
        assert_eq!(l.declared_size, Some(0xbd));
        assert_eq!(l.terminal_offset, Some(0x109));
        assert_eq!(l.next_offset, 0x10b);
        let offs: Vec<u64> = l.items.iter().map(|i| i.offset).collect();
        assert_eq!(offs, [0x4e, 0x62, 0x7b, 0xc1]);
        let kinds: Vec<&str> = l.items.iter().map(|i| i.kind).collect();
        assert_eq!(kinds, ["root_folder", "volume", "file_entry", "file_entry"]);
        let r = &l.items[0];
        assert_eq!(
            r.folder_id.as_deref(),
            Some("20D04FE0-3AEA-1069-A2D8-08002B30309D")
        );
        assert_eq!(r.sort_index.as_deref(), Some("0x50"));
        assert_eq!(
            l.items[1].volume_name.as_ref().unwrap().text.as_deref(),
            Some("C:\\")
        );
        let d = &l.items[2];
        assert_eq!(d.flags, ["directory"]);
        assert_eq!(
            d.primary_name.as_ref().unwrap().text.as_deref(),
            Some("test")
        );
        assert_eq!(d.attributes_raw.as_deref(), Some("0x0010"));
        assert_eq!(
            d.modified.as_ref().unwrap().utc.as_deref(),
            Some("2008-09-12T20:27:18Z")
        );
        let e = &d.extensions[0];
        assert_eq!((e.offset, e.size, e.version), (0x8f, 0x32, 7));
        assert_eq!(e.signature, "0xBEEF0004");
        assert_eq!(
            e.created.as_ref().unwrap().utc.as_deref(),
            Some("2008-09-12T20:27:10Z")
        );
        assert_eq!(e.long_name.as_ref().unwrap().text.as_deref(), Some("test"));
        assert_eq!((e.mft_entry, e.mft_sequence), (Some(0x1e03), Some(0x1ef5)));
        let f = &l.items[3];
        assert_eq!(f.flags, ["file"]);
        assert_eq!(entry_name(f), Some("a.txt"));
        assert_eq!(
            l.path_parts,
            [
                "::{20D04FE0-3AEA-1069-A2D8-08002B30309D}",
                "C:\\",
                "test",
                "a.txt"
            ]
        );
        assert_eq!(l.path.as_deref(), Some("C:\\test\\a.txt"));
    }

    #[test]
    fn zero_size_is_terminal_and_empty_list_is_complete() {
        let l = parse(&list(&[], true, None));
        assert_eq!(l.state, "complete");
        assert_eq!(l.terminal_offset, Some(0x4e));
        assert!(l.items.is_empty());
        assert_eq!(l.path, None);
        // A zero ItemIDSize ahead of declared bytes stops the walk there.
        let l = parse(&list(&[&[0, 0, 0x41, 0x42]], false, None));
        assert_eq!(l.terminal_offset, Some(0x4e));
        assert_eq!(codes(&l), ["idlist_trailing_bytes"]);
        assert_eq!(l.state, "complete");
    }

    #[test]
    fn too_small_and_too_large_sizes_end_the_loop() {
        for size in [1u16, 2] {
            let item = [size.to_le_bytes().as_slice(), &[0x31, 0, 0]].concat();
            let l = parse(&list(&[&item], true, None));
            assert_eq!(codes(&l), ["item_size_invalid"], "{size}");
            assert_eq!(l.state, "incomplete");
            assert!(l.items.is_empty());
        }
        // ItemIDSize past the declared list: the walk keeps what is there.
        let item = [0xff, 0x7f, 0x31, 0x00, 0x01];
        let l = parse(&list(&[&item], true, None));
        assert_eq!(codes(&l), ["item_beyond_list"]);
        assert_eq!(l.items[0].kind, "truncated");
        assert_eq!(l.items[0].size, 0x7fff);
        assert_eq!(l.items[0].raw_hex, "FF7F3100010000");
        assert_eq!(l.state, "incomplete");
        // Largest possible ItemIDSize in the largest possible list still ends.
        let mut b = list(&[], false, Some(0xffff));
        b.extend(std::iter::repeat_n(0xff, 0xffff));
        let l = parse(&b);
        assert_eq!(codes(&l), ["terminal_missing"]);
        assert_eq!(l.items[0].size, 0xffff);
    }

    #[test]
    fn declared_size_beyond_file_and_missing_terminal() {
        let mut vol = [0u8; 25];
        vol[0] = 0x19;
        vol[2] = 0x2f;
        vol[3..6].copy_from_slice(b"C:\\");
        let vol = &vol[..];
        let mut b = list(&[vol], true, Some(200));
        let l = parse(&b);
        assert_eq!(codes(&l), ["idlist_beyond_file"]);
        assert_eq!(l.terminal_offset, Some(0x4e + 25));
        assert_eq!(l.next_offset, 0x4e + 200);
        assert_eq!(l.state, "incomplete");
        b.truncate(b.len() - 2);
        let l = parse(&b);
        assert_eq!(codes(&l), ["idlist_beyond_file", "terminal_missing"]);
        let l = parse(&list(&[vol], false, None));
        assert_eq!(codes(&l), ["terminal_missing"]);
        assert_eq!(l.path.as_deref(), Some("C:\\"));
        let l = parse(&[0u8; START + 1]);
        assert_eq!(codes(&l), ["idlist_size_truncated"]);
        assert_eq!(l.declared_size, None);
    }

    #[test]
    fn names_keep_bytes_and_broken_extensions_are_findings() {
        let b = sample();
        // ANSI name with a Polish letter (0xB3 in windows-1250) stays bytes.
        let mut item = b[0xc1..0x109].to_vec();
        item[0x0e] = 0xb3;
        let l = parse(&list(&[&b[0x62..0x7b], &item], true, None));
        let f = &l.items[1];
        let p = f.primary_name.as_ref().unwrap();
        assert_eq!((p.text.as_deref(), p.encoding), (None, "ansi"));
        assert_eq!(p.raw_hex, "B32E747874");
        assert!(f.findings.iter().any(|x| x.code == "name_ansi"));
        // Long name still gives the path.
        assert_eq!(l.path.as_deref(), Some("C:\\a.txt"));
        // Unpaired surrogate in the long name.
        let mut item = b[0xc1..0x109].to_vec();
        item[0x3a] = 0x00;
        item[0x3b] = 0xd8;
        let l = parse(&list(&[&b[0x62..0x7b], &item], true, None));
        let f = &l.items[1];
        assert!(f.findings.iter().any(|x| x.code == "name_utf16_invalid"));
        assert_eq!(
            l.path.as_deref(),
            Some("C:\\a.txt"),
            "falls back to primary"
        );
        // Extension block size larger than the item.
        let mut item = b[0xc1..0x109].to_vec();
        item[0x14] = 0x60;
        let l = parse(&list(&[&item], true, None));
        assert!(
            l.items[0]
                .findings
                .iter()
                .any(|x| x.code == "extension_beyond_item")
        );
        assert_eq!(l.state, "complete", "walk of the list is unaffected");
        // Extension block size too small.
        let mut item = b[0xc1..0x109].to_vec();
        item[0x14] = 0x04;
        let l = parse(&list(&[&item], true, None));
        assert!(
            l.items[0]
                .findings
                .iter()
                .any(|x| x.code == "extension_size_invalid")
        );
        // Short file entry keeps bytes only.
        let l = parse(&list(&[&[0x05, 0x00, 0x32, 0x00, 0x00]], true, None));
        assert_eq!(l.items[0].findings[0].code, "item_short");
        assert_eq!(l.items[0].raw_hex, "0500320000");
        assert_eq!(l.path_parts, ["?"]);
    }

    #[test]
    fn unknown_kinds_keep_bytes_and_block_the_path() {
        let net = [0x08, 0x00, 0x41, 0x01, 0x5c, 0x5c, 0x78, 0x00];
        let l = parse(&list(&[&net], true, None));
        assert_eq!(l.items[0].kind, "network_location");
        assert_eq!(l.items[0].raw_hex, "080041015C5C7800");
        assert_eq!(l.path, None);
        let odd = [0x04, 0x00, 0x00, 0x99];
        assert_eq!(parse(&list(&[&odd], true, None)).items[0].kind, "unknown");
    }

    #[test]
    fn fat_time_decoding() {
        let t = FatTime::new(0x392c, 0xa369);
        assert_eq!(
            (t.state, t.utc.as_deref()),
            ("set", Some("2008-09-12T20:27:18Z"))
        );
        assert_eq!(FatTime::new(0, 0).state, "absent");
        // 29 February only in leap years: 2024 yes, 2023 no.
        assert_eq!(FatTime::new((44 << 9) | (2 << 5) | 29, 0).state, "set");
        assert_eq!(FatTime::new((43 << 9) | (2 << 5) | 29, 0).state, "invalid");
        // Month 13, hour 24, seconds 60.
        assert_eq!(FatTime::new((1 << 9) | (13 << 5) | 1, 0).state, "invalid");
        assert_eq!(FatTime::new(0x392c, 24 << 11).state, "invalid");
        assert_eq!(FatTime::new(0x392c, 30).state, "invalid");
        assert_eq!(FatTime::new(0x392c, 30).raw, "date 0x392C, time 0x001E");
    }
}
