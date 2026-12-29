//! ShellLinkHeader ([MS-SHLLINK] 2.1): identification, LinkFlags,
//! ShowCommand, HotKey (LNK-01) and what the header records about the
//! target (LNK-02): attributes, three target times, size and icon index.
//!
//! Target times are copied into the shortcut when it is saved; they say
//! nothing about the shortcut file itself. The times of the shortcut file
//! come from the file system of the copy being read and are kept apart, in
//! `link_file`.
use crate::{Error, Result};
use serde::Serialize;
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub const SCHEMA: &str = "difiro.lnk-info/8";
pub const HEADER_SIZE: usize = 0x4c;
/// 00021401-0000-0000-C000-000000000046 as stored (GUID little-endian).
pub const LINK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
/// FILETIME of 1970-01-01T00:00:00Z.
const UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

#[derive(Serialize, PartialEq, Debug)]
pub struct Finding {
    /// "anomaly" breaks the specification, "info" only notes.
    pub kind: &'static str,
    pub code: &'static str,
    pub text: String,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Flag {
    pub bit: u8,
    /// Letter used in [MS-SHLLINK] 2.1.1.
    pub letter: &'static str,
    pub name: &'static str,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct ShowCommand {
    pub raw: u32,
    pub name: Option<&'static str>,
    /// Value the shell uses; undefined values count as SW_SHOWNORMAL.
    pub effective: &'static str,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct HotKey {
    /// Hexadecimal u16, low byte key, high byte modifiers.
    pub raw: String,
    pub key: Option<String>,
    pub modifiers: Vec<&'static str>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Header {
    pub header_size: u32,
    pub clsid: String,
    pub link_flags_raw: String,
    pub link_flags: Vec<Flag>,
    pub show_command: ShowCommand,
    pub hotkey: HotKey,
    pub reserved1: u16,
    pub reserved2: u32,
    pub reserved3: u32,
}

/// One FILETIME from the header, decimal raw value kept.
#[derive(Serialize, PartialEq, Debug)]
pub struct Time {
    pub raw: String,
    /// "absent" (zero: no time recorded), "set" or "invalid".
    pub state: &'static str,
    pub utc: Option<String>,
}

impl Time {
    pub(crate) fn new(raw: u64) -> Self {
        let (state, utc) = match raw {
            0 => ("absent", None),
            _ => match crate::clock::utc(raw) {
                Ok(t) => ("set", Some(t)),
                Err(_) => ("invalid", None),
            },
        };
        Time {
            raw: raw.to_string(),
            state,
            utc,
        }
    }
}

/// What the shortcut recorded about its target when it was saved.
#[derive(Serialize, PartialEq, Debug)]
pub struct Target {
    pub attributes_raw: String,
    pub attributes: Vec<&'static str>,
    pub creation: Time,
    pub access: Time,
    pub write: Time,
    /// Low 32 bits of the size when the target is larger than 4 GiB.
    pub file_size: u32,
    pub icon_index: i32,
}

/// Times of the shortcut file itself, from the file system holding the
/// copy, read before its content. Never mixed with target times.
#[derive(Serialize, PartialEq, Debug)]
pub struct LinkFile {
    pub origin: &'static str,
    pub created: Option<Time>,
    pub modified: Option<Time>,
    pub accessed: Option<Time>,
}

impl LinkFile {
    pub fn from_metadata(m: &std::fs::Metadata) -> Self {
        let t = |r: std::io::Result<SystemTime>| r.ok().and_then(filetime).map(Time::new);
        LinkFile {
            origin: "file system metadata of the copy being read",
            created: t(m.created()),
            modified: t(m.modified()),
            accessed: t(m.accessed()),
        }
    }

    pub fn unknown() -> Self {
        LinkFile {
            origin: "none: read without file system metadata",
            created: None,
            modified: None,
            accessed: None,
        }
    }
}

fn filetime(t: SystemTime) -> Option<u64> {
    let ticks = |d: std::time::Duration| {
        d.as_secs()
            .checked_mul(10_000_000)?
            .checked_add(u64::from(d.subsec_nanos() / 100))
    };
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => UNIX_EPOCH_TICKS.checked_add(ticks(d)?),
        Err(e) => UNIX_EPOCH_TICKS.checked_sub(ticks(e.duration())?),
    }
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Info {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub size: u64,
    pub header: Header,
    pub target: Target,
    pub link_file: LinkFile,
    /// Bytes after the 76-byte header; later steps read them.
    pub after_header: u64,
    /// LinkTargetIDList (LNK-03), present when HasLinkTargetIDList is set
    /// and the file goes on after the header.
    pub target_id_list: Option<super::idlist::IdList>,
    /// LinkInfo (LNK-04), present when HasLinkInfo is set and its start is
    /// known: right after the IDList, or after the header without one.
    pub link_info: Option<super::linkinfo::LinkInfo>,
    /// StringData (LNK-06), present when a flag C–G is set and its start is
    /// known from the sizes declared before it.
    pub string_data: Option<super::strings::StringData>,
    /// ExtraData (LNK-07), present when its start is known: after
    /// StringData, LinkInfo, LinkTargetIDList or the header.
    pub extra_data: Option<super::extradata::ExtraData>,
    /// Target path variants from IDList, LinkInfo and ExtraData with their
    /// comparison (LNK-08); rebuilt when a code page is applied.
    pub target_paths: super::paths::Paths,
    /// ANSI code page named by the examiner for this reading; None means
    /// ANSI bytes outside ASCII were left as bytes.
    pub codepage: Option<super::codepage::CodePage>,
    /// "complete" or "incomplete".
    pub state: &'static str,
    pub findings: Vec<Finding>,
}

const FLAGS: [(&str, &str); 27] = [
    ("A", "HasLinkTargetIDList"),
    ("B", "HasLinkInfo"),
    ("C", "HasName"),
    ("D", "HasRelativePath"),
    ("E", "HasWorkingDir"),
    ("F", "HasArguments"),
    ("G", "HasIconLocation"),
    ("H", "IsUnicode"),
    ("I", "ForceNoLinkInfo"),
    ("J", "HasExpString"),
    ("K", "RunInSeparateProcess"),
    ("L", "Unused1"),
    ("M", "HasDarwinID"),
    ("N", "RunAsUser"),
    ("O", "HasExpIcon"),
    ("P", "NoPidlAlias"),
    ("Q", "Unused2"),
    ("R", "RunWithShimLayer"),
    ("S", "ForceNoLinkTrack"),
    ("T", "EnableTargetMetadata"),
    ("U", "DisableLinkPathTracking"),
    ("V", "DisableKnownFolderTracking"),
    ("W", "DisableKnownFolderAlias"),
    ("X", "AllowLinkToLink"),
    ("Y", "UnaliasOnSave"),
    ("Z", "PreferEnvironmentPath"),
    ("AA", "KeepLocalIDListForUNCTarget"),
];
pub const HAS_LINK_TARGET_ID_LIST: u32 = 1;
pub const HAS_LINK_INFO: u32 = 1 << 1;
pub const IS_UNICODE: u32 = 1 << 7;
pub const FORCE_NO_LINK_INFO: u32 = 1 << 8;
/// Flags A–G: structures stored between the header and ExtraData.
const DECLARES_DATA: u32 = 0x7f;

const ATTRIBUTES: [(u32, &str); 15] = [
    (0x1, "READONLY"),
    (0x2, "HIDDEN"),
    (0x4, "SYSTEM"),
    (0x8, "Reserved1"),
    (0x10, "DIRECTORY"),
    (0x20, "ARCHIVE"),
    (0x40, "Reserved2"),
    (0x80, "NORMAL"),
    (0x100, "TEMPORARY"),
    (0x200, "SPARSE_FILE"),
    (0x400, "REPARSE_POINT"),
    (0x800, "COMPRESSED"),
    (0x1000, "OFFLINE"),
    (0x2000, "NOT_CONTENT_INDEXED"),
    (0x4000, "ENCRYPTED"),
];

fn refuse(code: &str, text: impl std::fmt::Display) -> Error {
    Error::Invalid(format!("LNK [{code}]: {text}"))
}

pub(super) fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
pub(super) fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().expect("4 bytes"))
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().expect("8 bytes"))
}

pub fn guid(b: &[u8]) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{}",
        u32_at(b, 0),
        u16_at(b, 4),
        u16_at(b, 6),
        b[8],
        b[9],
        b[10..16]
            .iter()
            .map(|x| format!("{x:02X}"))
            .collect::<String>()
    )
}

fn hotkey(raw: u16, findings: &mut Vec<Finding>) -> HotKey {
    let (low, high) = ((raw & 0xff) as u8, (raw >> 8) as u8);
    let key = match low {
        0 => None,
        0x30..=0x39 | 0x41..=0x5a => Some(char::from(low).to_string()),
        0x70..=0x87 => Some(format!("F{}", low - 0x6f)),
        0x90 => Some("NUM LOCK".into()),
        0x91 => Some("SCROLL LOCK".into()),
        x => {
            findings.push(Finding {
                kind: "info",
                code: "hotkey_key_unknown",
                text: format!("HotKey: key code 0x{x:02x} not in the [MS-SHLLINK] 2.1.3 list"),
            });
            Some(format!("0x{x:02X}"))
        }
    };
    let modifiers = [(1, "SHIFT"), (2, "CTRL"), (4, "ALT")]
        .iter()
        .filter(|(bit, _)| high & bit != 0)
        .map(|(_, n)| *n)
        .collect();
    if high & !7 != 0 {
        findings.push(Finding {
            kind: "info",
            code: "hotkey_modifier_unknown",
            text: format!("HotKey: unknown modifier bits 0x{:02x}", high & !7),
        });
    }
    HotKey {
        raw: format!("0x{raw:04X}"),
        key,
        modifiers,
    }
}

fn show_command(raw: u32, findings: &mut Vec<Finding>) -> ShowCommand {
    let name = match raw {
        1 => Some("SW_SHOWNORMAL"),
        3 => Some("SW_SHOWMAXIMIZED"),
        7 => Some("SW_SHOWMINNOACTIVE"),
        _ => None,
    };
    if name.is_none() {
        findings.push(Finding {
            kind: "info",
            code: "show_command_undefined",
            text: format!(
                "ShowCommand {raw} is not one of the values 1, 3, 7; per [MS-SHLLINK] treated as SW_SHOWNORMAL"
            ),
        });
    }
    ShowCommand {
        raw,
        name,
        effective: name.unwrap_or("SW_SHOWNORMAL"),
    }
}

fn attributes(raw: u32, findings: &mut Vec<Finding>) -> Vec<&'static str> {
    for (bit, name) in [(0x8, "Reserved1"), (0x40, "Reserved2")] {
        if raw & bit != 0 {
            findings.push(Finding {
                kind: "anomaly",
                code: "target_attributes_reserved",
                text: format!("target attributes: bit {name} (0x{bit:x}) is set but must be zero"),
            });
        }
    }
    if raw & 0x80 != 0 && raw != 0x80 {
        findings.push(Finding {
            kind: "anomaly",
            code: "target_attributes_normal_mixed",
            text: format!("target attributes 0x{raw:08x}: NORMAL together with other bits"),
        });
    }
    if raw & !0x7fff != 0 {
        findings.push(Finding {
            kind: "info",
            code: "target_attributes_undefined",
            text: format!(
                "target attributes: bits 0x{:08x} not in [MS-SHLLINK] 2.1.2, kept in the raw value",
                raw & !0x7fff
            ),
        });
    }
    ATTRIBUTES
        .iter()
        .filter(|(bit, _)| raw & bit != 0)
        .map(|(_, n)| *n)
        .collect()
}

/// Reads the copy only for reading and describes it. `codepage` is the
/// ANSI code page named by the examiner, applied after parsing; a page
/// outside `codepage::SUPPORTED` is refused before the file is opened.
pub fn read(path: &Path, codepage: Option<u16>) -> Result<Info> {
    if let Some(cp) = codepage
        && super::codepage::name(cp).is_none()
    {
        return Err(Error::Invalid(format!(
            "LNK [codepage_unsupported]: code page {cp} unsupported; available: 1250, 1252"
        )));
    }
    let loaded = super::load(path)?;
    let mut info = parse(
        &loaded.bytes,
        path.display().to_string(),
        loaded.sha256,
        LinkFile::from_metadata(&loaded.meta),
    )?;
    if let Some(cp) = codepage {
        super::codepage::apply(&mut info, cp).map_err(Error::Invalid)?;
    }
    Ok(info)
}

pub fn parse(bytes: &[u8], source: String, sha256: String, link_file: LinkFile) -> Result<Info> {
    let n = bytes.len();
    if n < 4 {
        return Err(refuse(
            "lnk_truncated",
            format!(
                "the file is {n} B, too small for the HeaderSize field (4 B); this is not a recognized shortcut"
            ),
        ));
    }
    let header_size = u32_at(bytes, 0);
    if header_size != HEADER_SIZE as u32 {
        return Err(refuse(
            "lnk_header_size",
            format!(
                "HeaderSize = 0x{header_size:08x}, a Shell Link shortcut has 0x0000004c; this is not a recognized shortcut"
            ),
        ));
    }
    if n < 20 {
        return Err(refuse(
            "lnk_truncated",
            format!("the file is {n} B, truncated before the end of LinkCLSID (20 B)"),
        ));
    }
    if bytes[4..20] != LINK_CLSID {
        return Err(refuse(
            "lnk_clsid",
            format!(
                "LinkCLSID = {}, a Shell Link shortcut has 00021401-0000-0000-C000-000000000046",
                guid(&bytes[4..20])
            ),
        ));
    }
    if n < HEADER_SIZE {
        return Err(refuse(
            "lnk_truncated",
            format!("the file is {n} B, truncated inside ShellLinkHeader (76 B)"),
        ));
    }
    let mut findings = Vec::new();
    let flags = u32_at(bytes, 0x14);
    let link_flags = FLAGS
        .iter()
        .enumerate()
        .filter(|(i, _)| flags & (1 << i) != 0)
        .map(|(i, (letter, name))| Flag {
            bit: i as u8,
            letter,
            name,
        })
        .collect();
    if flags >> 27 != 0 {
        findings.push(Finding {
            kind: "anomaly",
            code: "link_flags_undefined",
            text: format!(
                "LinkFlags: bits 27–31 are set (0x{:08x}) but must be zero",
                flags & 0xf800_0000
            ),
        });
    }
    for (bit, name) in [(11, "Unused1"), (16, "Unused2")] {
        if flags & (1 << bit) != 0 {
            findings.push(Finding {
                kind: "info",
                code: "link_flags_unused",
                text: format!("LinkFlags: {name} set (bit {bit}), ignored when reading"),
            });
        }
    }
    if flags & IS_UNICODE == 0 {
        findings.push(Finding {
            kind: "info",
            code: "ansi_strings",
            text: "IsUnicode off: StringData strings are in the code page of the system that wrote the shortcut".into(),
        });
    }
    if flags & FORCE_NO_LINK_INFO != 0 && flags & HAS_LINK_INFO != 0 {
        findings.push(Finding {
            kind: "info",
            code: "link_info_ignored",
            text: "ForceNoLinkInfo and HasLinkInfo both set: the shell ignores LinkInfo".into(),
        });
    }
    let reserved1 = u16_at(bytes, 0x42);
    let reserved2 = u32_at(bytes, 0x44);
    let reserved3 = u32_at(bytes, 0x48);
    if reserved1 != 0 || reserved2 != 0 || reserved3 != 0 {
        findings.push(Finding {
            kind: "anomaly",
            code: "reserved_nonzero",
            text: format!(
                "reserved header fields are nonzero: Reserved1 0x{reserved1:04x}, Reserved2 0x{reserved2:08x}, Reserved3 0x{reserved3:08x}"
            ),
        });
    }
    let show = show_command(u32_at(bytes, 0x3c), &mut findings);
    let hot = hotkey(u16_at(bytes, 0x40), &mut findings);

    let attributes_raw = u32_at(bytes, 0x18);
    let names = attributes(attributes_raw, &mut findings);
    let target = Target {
        attributes_raw: format!("0x{attributes_raw:08X}"),
        attributes: names,
        creation: Time::new(u64_at(bytes, 0x1c)),
        access: Time::new(u64_at(bytes, 0x24)),
        write: Time::new(u64_at(bytes, 0x2c)),
        file_size: u32_at(bytes, 0x34),
        icon_index: u32_at(bytes, 0x38) as i32,
    };
    for (name, t) in [
        ("CreationTime", &target.creation),
        ("AccessTime", &target.access),
        ("WriteTime", &target.write),
    ] {
        if t.state == "invalid" {
            findings.push(Finding {
                kind: "anomaly",
                code: "target_time_invalid",
                text: format!("target {name} = {} outside the years 1601–9999", t.raw),
            });
        }
    }

    let after_header = (n - HEADER_SIZE) as u64;
    let mut state = "complete";
    if after_header == 0 && flags & DECLARES_DATA != 0 {
        state = "incomplete";
        findings.push(Finding {
            kind: "anomaly",
            code: "declared_structures_missing",
            text: format!(
                "LinkFlags 0x{:02x} announce structures after the header, but the file ends at 76 B",
                flags & DECLARES_DATA
            ),
        });
    }
    let target_id_list = (flags & HAS_LINK_TARGET_ID_LIST != 0 && after_header > 0)
        .then(|| super::idlist::parse(bytes));
    if target_id_list
        .as_ref()
        .is_some_and(|l| l.state != "complete")
    {
        state = "incomplete";
    }
    let link_info_start = match &target_id_list {
        Some(l) if l.declared_size.is_none() => None,
        Some(l) => Some(l.next_offset),
        None => Some(HEADER_SIZE as u64),
    };
    let link_info = match link_info_start {
        Some(start) if flags & HAS_LINK_INFO != 0 && after_header > 0 => {
            Some(super::linkinfo::parse(bytes, start as usize))
        }
        _ => None,
    };
    if link_info.as_ref().is_some_and(|l| l.state != "complete") {
        state = "incomplete";
    }
    let mut string_data = None;
    if flags & super::strings::DECLARES_STRINGS != 0 && after_header > 0 {
        match super::strings::start(
            flags,
            link_info_start,
            target_id_list.is_some(),
            link_info.as_ref(),
        ) {
            Some((at, origin)) => {
                let s = super::strings::parse(bytes, at, origin, flags);
                if s.state != "complete" {
                    state = "incomplete";
                }
                string_data = Some(s);
            }
            None => {
                state = "incomplete";
                findings.push(Finding {
                    kind: "anomaly",
                    code: "string_data_start_unknown",
                    text: "LinkFlags announce StringData, but the size of the structure before it is unknown or invalid; strings not read".into(),
                });
            }
        }
    }
    let extra_start = if flags & super::strings::DECLARES_STRINGS != 0 {
        string_data
            .as_ref()
            .filter(|s| s.state == "complete")
            .map(|s| (s.next_offset, "after StringData"))
    } else if after_header > 0 {
        super::strings::start(
            flags,
            link_info_start,
            target_id_list.is_some(),
            link_info.as_ref(),
        )
    } else {
        Some((HEADER_SIZE as u64, "after the header (76 B)"))
    };
    let extra_data = match extra_start {
        Some((at, origin)) => {
            let e = super::extradata::parse(bytes, at, origin, flags);
            if e.state != "complete" {
                state = "incomplete";
            }
            Some(e)
        }
        None => {
            state = "incomplete";
            findings.push(Finding {
                kind: "anomaly",
                code: "extra_data_start_unknown",
                text: "ExtraData position unknown after an incomplete or invalid structure before it; extra blocks not read".into(),
            });
            None
        }
    };
    let mut info = Info {
        schema: SCHEMA,
        source,
        sha256,
        size: n as u64,
        header: Header {
            header_size,
            clsid: guid(&bytes[4..20]),
            link_flags_raw: format!("0x{flags:08X}"),
            link_flags,
            show_command: show,
            hotkey: hot,
            reserved1,
            reserved2,
            reserved3,
        },
        target,
        link_file,
        after_header,
        target_id_list,
        link_info,
        string_data,
        extra_data,
        codepage: None,
        target_paths: super::paths::Paths {
            variants: Vec::new(),
            verdict: "none",
            findings: Vec::new(),
        },
        state,
        findings,
    };
    info.target_paths = super::paths::build(&info);
    Ok(info)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Synthetic ShellLinkHeader followed by `tail`.
    pub fn header(flags: u32, tail: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; HEADER_SIZE];
        b[0..4].copy_from_slice(&0x4cu32.to_le_bytes());
        b[4..20].copy_from_slice(&LINK_CLSID);
        b[0x14..0x18].copy_from_slice(&flags.to_le_bytes());
        b[0x3c..0x40].copy_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(tail);
        b
    }

    fn put(b: &mut [u8], o: usize, v: &[u8]) {
        b[o..o + v.len()].copy_from_slice(v);
    }

    fn run(b: &[u8]) -> Result<Info> {
        parse(b, "t.lnk".into(), "00".into(), LinkFile::unknown())
    }

    fn codes(i: &Info) -> Vec<&str> {
        i.findings.iter().map(|f| f.code).collect()
    }

    fn err(b: &[u8]) -> String {
        run(b).unwrap_err().to_string()
    }

    #[test]
    fn minimal_header_with_terminal_block() {
        let i = run(&header(IS_UNICODE, &[0; 4])).unwrap();
        assert_eq!(i.schema, "difiro.lnk-info/8");
        assert_eq!(i.target_id_list, None);
        assert_eq!(i.header.clsid, "00021401-0000-0000-C000-000000000046");
        assert_eq!(i.header.link_flags_raw, "0x00000080");
        assert_eq!(i.header.link_flags.len(), 1);
        assert_eq!(i.header.link_flags[0].name, "IsUnicode");
        assert_eq!(i.header.link_flags[0].letter, "H");
        assert_eq!(i.header.show_command.name, Some("SW_SHOWNORMAL"));
        assert_eq!(i.header.hotkey.key, None);
        assert_eq!(i.after_header, 4);
        assert_eq!(i.state, "complete");
        assert!(i.findings.is_empty(), "{:?}", i.findings);
    }

    #[test]
    fn wrong_identification_and_truncation_are_explicit() {
        for n in [0, 3] {
            assert!(err(&header(0, &[])[..n]).contains("LNK [lnk_truncated]"));
        }
        let mut b = header(0, &[0; 4]);
        b[0] = 0x4d;
        assert!(err(&b).contains("LNK [lnk_header_size]: HeaderSize = 0x0000004d"));
        let mut b = header(0, &[0; 4]);
        b[19] = 0x47;
        let e = err(&b);
        assert!(
            e.contains("LNK [lnk_clsid]: LinkCLSID = 00021401-0000-0000-C000-000000000047"),
            "{e}"
        );
        assert!(err(&header(0, &[])[..12]).contains("before the end of LinkCLSID"));
        let e = err(&header(0, &[])[..40]);
        assert!(e.contains("LNK [lnk_truncated]: the file is 40 B"), "{e}");
        assert!(err(&header(0, &[])[..75]).contains("the file is 75 B"));
        // Text that is no shortcut at all.
        assert!(err(b"MZ\x90\x00 to nie skrot").contains("lnk_header_size"));
    }

    #[test]
    fn ms_sample_header_and_target_id_list() {
        let b = crate::lnk::idlist::tests::sample();
        let i = run(&b).unwrap();
        assert_eq!(i.state, "complete", "{:?}", i.findings);
        assert_eq!(i.header.link_flags_raw, "0x0008009B");
        assert_eq!(i.target.attributes, ["ARCHIVE"]);
        assert!(
            i.target
                .write
                .utc
                .as_deref()
                .unwrap()
                .starts_with("2008-09-12T20:27:17")
        );
        let l = i.target_id_list.as_ref().unwrap();
        assert_eq!(l.path.as_deref(), Some("C:\\test\\a.txt"));
        assert_eq!(l.next_offset, 0x10b);
        let li = i.link_info.as_ref().unwrap();
        assert_eq!(li.offset, 0x10b);
        assert_eq!(li.local_path.as_deref(), Some("C:\\test\\a.txt"));
        assert_eq!(li.next_offset, 0x147);
        // A broken IDList makes the whole result incomplete.
        let mut cut = b.clone();
        cut[0x4d] = 0x01;
        let i = run(&cut).unwrap();
        assert_eq!(i.state, "incomplete");
        assert_eq!(
            i.target_id_list.unwrap().findings[0].code,
            "idlist_beyond_file"
        );
    }

    #[test]
    fn link_info_start() {
        // Without an IDList LinkInfo starts right after the header.
        let li = crate::lnk::linkinfo::tests::local("D:\\x.txt", "", None, "");
        let with_end: Vec<u8> = li.iter().copied().chain([0; 4]).collect();
        let i = run(&header(HAS_LINK_INFO | IS_UNICODE, &with_end)).unwrap();
        assert_eq!(i.state, "complete", "{:?}", i.link_info);
        let l = i.link_info.unwrap();
        assert_eq!(l.offset, 0x4c);
        assert_eq!(l.local_path.as_deref(), Some("D:\\x.txt"));
        // A broken LinkInfo makes the whole result incomplete.
        let mut bad = li.clone();
        bad[0x10..0x14].copy_from_slice(&0x4u32.to_le_bytes());
        let i = run(&header(HAS_LINK_INFO | IS_UNICODE, &bad)).unwrap();
        assert_eq!(i.state, "incomplete");
        // IDList without a readable size: LinkInfo start unknown, not read.
        let i = run(&header(
            HAS_LINK_TARGET_ID_LIST | HAS_LINK_INFO | IS_UNICODE,
            &[0x10],
        ))
        .unwrap();
        assert_eq!(i.link_info, None);
        // HasLinkInfo off: nothing read even if bytes follow.
        let i = run(&header(IS_UNICODE, &li)).unwrap();
        assert_eq!(i.link_info, None);
    }

    #[test]
    fn declared_structures_missing_is_incomplete() {
        let i = run(&header(
            HAS_LINK_TARGET_ID_LIST | HAS_LINK_INFO | IS_UNICODE,
            &[],
        ))
        .unwrap();
        assert_eq!(i.state, "incomplete");
        assert_eq!(codes(&i), ["declared_structures_missing"]);
        // No declared structures: the header alone lacks the TerminalBlock.
        let i = run(&header(IS_UNICODE, &[])).unwrap();
        assert_eq!(i.state, "incomplete");
        let e = i.extra_data.unwrap();
        assert_eq!(e.offset, 0x4c);
        assert_eq!(e.findings[0].code, "extra_terminal_missing");
    }

    #[test]
    fn flag_findings() {
        let i = run(&header(
            0xf800_0000 | 1 << 11 | 1 << 16 | HAS_LINK_INFO | FORCE_NO_LINK_INFO,
            &[0; 4],
        ))
        .unwrap();
        assert_eq!(
            codes(&i),
            [
                "link_flags_undefined",
                "link_flags_unused",
                "link_flags_unused",
                "ansi_strings",
                "link_info_ignored",
                "extra_data_start_unknown"
            ]
        );
        assert_eq!(i.header.link_flags.len(), 4);
        assert_eq!(i.header.link_flags[3].letter, "Q");
        let all = run(&header(0x07ff_ffff, &[0; 4])).unwrap();
        assert_eq!(all.header.link_flags.len(), 27);
        assert_eq!(
            all.header.link_flags[26].name,
            "KeepLocalIDListForUNCTarget"
        );
    }

    #[test]
    fn reserved_show_command_and_hotkey() {
        let mut b = header(IS_UNICODE, &[0; 4]);
        put(&mut b, 0x48, &1u32.to_le_bytes());
        put(&mut b, 0x3c, &5u32.to_le_bytes());
        put(&mut b, 0x40, &0x0646u16.to_le_bytes());
        let i = run(&b).unwrap();
        assert_eq!(codes(&i), ["reserved_nonzero", "show_command_undefined"]);
        assert_eq!(i.header.show_command.name, None);
        assert_eq!(i.header.show_command.effective, "SW_SHOWNORMAL");
        assert_eq!(i.header.hotkey.raw, "0x0646");
        assert_eq!(i.header.hotkey.key.as_deref(), Some("F"));
        assert_eq!(i.header.hotkey.modifiers, ["CTRL", "ALT"]);
        for (raw, key) in [
            (0x0170, "F1"),
            (0x0187, "F24"),
            (0x0190, "NUM LOCK"),
            (0x0291, "SCROLL LOCK"),
            (0x0135, "5"),
        ] {
            put(&mut b, 0x40, &(raw as u16).to_le_bytes());
            assert_eq!(run(&b).unwrap().header.hotkey.key.as_deref(), Some(key));
        }
        put(&mut b, 0x40, &0x0820u16.to_le_bytes());
        let i = run(&b).unwrap();
        assert!(codes(&i).contains(&"hotkey_key_unknown"));
        assert!(codes(&i).contains(&"hotkey_modifier_unknown"));
        put(&mut b, 0x3c, &3u32.to_le_bytes());
        assert_eq!(
            run(&b).unwrap().header.show_command.name,
            Some("SW_SHOWMAXIMIZED")
        );
        put(&mut b, 0x3c, &7u32.to_le_bytes());
        assert_eq!(
            run(&b).unwrap().header.show_command.name,
            Some("SW_SHOWMINNOACTIVE")
        );
    }

    #[test]
    fn target_metadata_and_zero_times() {
        let mut b = header(IS_UNICODE, &[0; 4]);
        put(&mut b, 0x18, &0x21u32.to_le_bytes());
        // 2026-12-19T10:00:00Z, zero, out of range.
        let set: u64 = UNIX_EPOCH_TICKS + 1_797_674_400 * 10_000_000;
        put(&mut b, 0x1c, &set.to_le_bytes());
        put(&mut b, 0x2c, &u64::MAX.to_le_bytes());
        put(&mut b, 0x34, &123_456u32.to_le_bytes());
        put(&mut b, 0x38, &(-3i32).to_le_bytes());
        let i = run(&b).unwrap();
        let t = &i.target;
        assert_eq!(t.attributes_raw, "0x00000021");
        assert_eq!(t.attributes, ["READONLY", "ARCHIVE"]);
        assert_eq!(t.creation.state, "set");
        assert_eq!(
            t.creation.utc.as_deref().map(|s| &s[..19]),
            Some("2026-12-19T10:00:00")
        );
        assert_eq!(t.access.state, "absent");
        assert_eq!(t.access.raw, "0");
        assert_eq!(t.access.utc, None);
        assert_eq!(t.write.state, "invalid");
        assert_eq!(t.write.raw, u64::MAX.to_string());
        assert_eq!(t.file_size, 123_456);
        assert_eq!(t.icon_index, -3);
        assert_eq!(codes(&i), ["target_time_invalid"]);
        assert_eq!(i.state, "complete");
    }

    #[test]
    fn attribute_findings() {
        let mut b = header(IS_UNICODE, &[0; 4]);
        put(
            &mut b,
            0x18,
            &(0x8u32 | 0x40 | 0x80 | 0x10_0000).to_le_bytes(),
        );
        let i = run(&b).unwrap();
        assert_eq!(
            codes(&i),
            [
                "target_attributes_reserved",
                "target_attributes_reserved",
                "target_attributes_normal_mixed",
                "target_attributes_undefined"
            ]
        );
        put(&mut b, 0x18, &0x80u32.to_le_bytes());
        assert!(run(&b).unwrap().findings.is_empty());
    }

    #[test]
    fn link_file_times_are_separate_from_target_times() {
        let d = std::env::temp_dir().join(format!("difiro-lnk-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("a.lnk");
        // Target times all zero: the times of the file must not leak in.
        std::fs::write(&p, header(IS_UNICODE, &[0; 4])).unwrap();
        let i = read(&p, None);
        std::fs::remove_dir_all(&d).unwrap();
        let i = i.unwrap();
        assert_eq!(i.target.creation.state, "absent");
        assert_eq!(i.target.write.state, "absent");
        let m = i.link_file.modified.expect("modification time of the copy");
        assert_eq!(m.state, "set");
        assert!(m.utc.unwrap().starts_with("20"));
        assert_eq!(
            i.link_file.origin,
            "file system metadata of the copy being read"
        );
        assert_eq!(i.sha256.len(), 64);
        assert_eq!(i.size, 80);
    }

    #[test]
    fn filetime_conversion() {
        assert_eq!(filetime(UNIX_EPOCH), Some(UNIX_EPOCH_TICKS));
        let t = UNIX_EPOCH + std::time::Duration::new(1, 250);
        assert_eq!(filetime(t), Some(UNIX_EPOCH_TICKS + 10_000_002));
        let t = UNIX_EPOCH - std::time::Duration::from_secs(1);
        assert_eq!(filetime(t), Some(UNIX_EPOCH_TICKS - 10_000_000));
    }

    #[test]
    fn not_a_file_and_over_limit_are_refused() {
        let d = std::env::temp_dir().join(format!("difiro-lnk-dir-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let e = read(&d, None).err().map(|e| e.to_string());
        let big = d.join("big.lnk");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(super::super::MAX_FILE + 1).unwrap();
        // Before Windows 10 1809 an open file keeps its folder from being removed.
        drop(f);
        let e2 = read(&big, None).err().map(|e| e.to_string());
        std::fs::remove_dir_all(&d).unwrap();
        // Opening a directory fails earlier on some systems; either way it is refused.
        assert!(e.is_some());
        assert!(e2.unwrap().contains("LNK [file_over_limit]"));
    }
}
