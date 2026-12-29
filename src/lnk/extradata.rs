//! ExtraData ([MS-SHLLINK] 2.5), LNK-07: the blocks after StringData, each
//! BlockSize (u32) and BlockSignature (u32), ended by a TerminalBlock, a
//! u32 below 0x00000004.
//!
//! Known blocks are decoded only when BlockSize matches the size the
//! specification gives for them. A block of unknown type, or of known type
//! and wrong size, keeps its offset, size, signature, SHA-256 and bytes;
//! its content is not guessed. Strings are bytes first, text only for ASCII
//! and valid UTF-16; ANSI bytes get text in a code page the examiner names.
//! Nothing named in a block (paths, variables, MSI descriptors, shim
//! layers) is opened, expanded or run.
//!
//! Source: [MS-SHLLINK] 2.5–2.5.11, read on learn.microsoft.com on 19
//! December 2026. Version 1 GUIDs in TrackerDataBlock (time and node):
//! RFC 4122 section 4.1.
use super::header::{Finding, Time, guid, u16_at, u32_at};
use super::idlist::{Name, anomaly, hex, info, name};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Blocks kept as hexadecimal bytes up to this size; larger blocks keep
/// SHA-256, offset and size.
pub const RAW_HEX_MAX: u32 = 4096;
/// Blocks read before giving up; Windows writes a handful.
pub const MAX_BLOCKS: usize = 1024;

/// (signature, name, size rule, related LinkFlags bit and name).
/// Size rule: exact when the first value is true, else a minimum.
type Known = (u32, &'static str, bool, u32, Option<(u32, &'static str)>);
const KNOWN: [Known; 11] = [
    (
        0xA000_0001,
        "EnvironmentVariableDataBlock",
        true,
        0x314,
        Some((1 << 9, "HasExpString")),
    ),
    (0xA000_0002, "ConsoleDataBlock", true, 0xCC, None),
    (0xA000_0003, "TrackerDataBlock", true, 0x60, None),
    (0xA000_0004, "ConsoleFEDataBlock", true, 0x0C, None),
    (0xA000_0005, "SpecialFolderDataBlock", true, 0x10, None),
    (
        0xA000_0006,
        "DarwinDataBlock",
        true,
        0x314,
        Some((1 << 12, "HasDarwinID")),
    ),
    (
        0xA000_0007,
        "IconEnvironmentDataBlock",
        true,
        0x314,
        Some((1 << 14, "HasExpIcon")),
    ),
    (
        0xA000_0008,
        "ShimDataBlock",
        false,
        0x88,
        Some((1 << 17, "RunWithShimLayer")),
    ),
    (0xA000_0009, "PropertyStoreDataBlock", false, 0x0C, None),
    (0xA000_000B, "KnownFolderDataBlock", true, 0x1C, None),
    (
        0xA000_000C,
        "VistaAndAboveIDListDataBlock",
        false,
        0x0A,
        None,
    ),
];
const FORCE_NO_LINK_TRACK: u32 = 1 << 18;
const DISABLE_KNOWN_FOLDER_TRACKING: u32 = 1 << 21;
/// 100 ns intervals from 1582-10-15 (RFC 4122) to 1601-01-01 (FILETIME).
const UUID_TO_FILETIME: u64 = 5_748_192_000_000_000;

/// Target string pair of EnvironmentVariable, IconEnvironment and Darwin.
#[derive(Serialize, PartialEq, Debug)]
pub struct Targets {
    /// TargetAnsi (DarwinDataAnsi), 260 B, code page of the saving system.
    pub ansi: Name,
    /// TargetUnicode (DarwinDataUnicode), 520 B UTF-16LE.
    pub unicode: Name,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Console {
    pub fill_attributes: String,
    pub popup_fill_attributes: String,
    pub screen_buffer_size: [i16; 2],
    pub window_size: [i16; 2],
    pub window_origin: [i16; 2],
    pub font_size: u32,
    pub font_family: String,
    pub font_weight: u32,
    pub face_name: Name,
    pub cursor_size: u32,
    pub full_screen: u32,
    pub quick_edit: u32,
    pub insert_mode: u32,
    pub auto_position: u32,
    pub history_buffer_size: u32,
    pub number_of_history_buffers: u32,
    pub history_no_dup: u32,
    pub color_table_hex: String,
}

/// One GUID of the Droid pairs, with time and node of a version 1 GUID.
#[derive(Serialize, PartialEq, Debug)]
pub struct Droid {
    pub guid: String,
    pub version: u8,
    /// Creation time of a version 1 GUID (RFC 4122), else absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<Time>,
    /// Node of a version 1 GUID, usually a network card MAC address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Tracker {
    pub length: u32,
    pub version: u32,
    /// NetBIOS name of the machine that last saw the target.
    pub machine_id: Name,
    pub droid_volume: Droid,
    pub droid_file: Droid,
    pub birth_volume: Droid,
    pub birth_file: Droid,
}

/// Header of one serialized property storage ([MS-PROPSTORE] 2.2); the
/// properties inside are not decoded.
#[derive(Serialize, PartialEq, Debug)]
pub struct Storage {
    pub offset: u64,
    pub size: u32,
    pub version: String,
    pub format_id: Option<String>,
}

#[derive(Serialize, PartialEq, Debug)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Fields {
    EnvironmentVariable(Targets),
    Console(Box<Console>),
    Tracker(Box<Tracker>),
    ConsoleFe {
        code_page: u32,
    },
    SpecialFolder {
        special_folder_id: u32,
        offset: u32,
    },
    Darwin(Targets),
    IconEnvironment(Targets),
    Shim {
        layer_name: Name,
    },
    PropertyStore {
        storages: Vec<Storage>,
    },
    KnownFolder {
        known_folder_id: String,
        offset: u32,
    },
    VistaIdList {
        items: usize,
        terminated: bool,
    },
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Block {
    pub index: usize,
    pub offset: u64,
    pub size: u32,
    pub signature: String,
    /// Name from [MS-SHLLINK] 2.5; None for an unknown signature.
    pub name: Option<&'static str>,
    /// False when the file ends inside the block.
    pub complete: bool,
    /// SHA-256 of the block bytes present in the file.
    pub sha256: String,
    /// Bytes of the block (up to `RAW_HEX_MAX`).
    pub raw_hex: Option<String>,
    /// Decoded fields; None for unknown types and wrong sizes.
    pub fields: Option<Fields>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct ExtraData {
    pub offset: u64,
    /// Which structure put ExtraData here.
    pub start_origin: &'static str,
    pub blocks: Vec<Block>,
    /// Offset and value of the TerminalBlock.
    pub terminal_offset: Option<u64>,
    pub terminal_value: Option<u32>,
    /// Bytes after the TerminalBlock, not part of the shortcut format.
    pub trailing_size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trailing_sha256: Option<String>,
    /// "complete" or "incomplete".
    pub state: &'static str,
    pub findings: Vec<Finding>,
}

fn sha(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}

pub(crate) fn droid(b: &[u8]) -> Droid {
    let version = (u16_at(b, 6) >> 12) as u8;
    let rfc = b[8] & 0xC0 == 0x80;
    let (time, node) = if version == 1 && rfc {
        let ts = (u64::from(u16_at(b, 6) & 0x0FFF) << 48)
            | (u64::from(u16_at(b, 4)) << 32)
            | u64::from(u32_at(b, 0));
        let node = b[10..16]
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        (ts.checked_sub(UUID_TO_FILETIME).map(Time::new), Some(node))
    } else {
        (None, None)
    };
    Droid {
        guid: guid(b),
        version,
        time,
        node,
    }
}

fn targets(b: &[u8]) -> Targets {
    Targets {
        ansi: name(&b[8..268], false),
        unicode: name(&b[268..788], true),
    }
}

fn i16_at(b: &[u8], o: usize) -> i16 {
    u16_at(b, o) as i16
}

fn property_storages(b: &[u8], base: u64) -> (Vec<Storage>, Option<String>) {
    let mut out = Vec::new();
    let mut at = 8;
    while at + 4 <= b.len() {
        let size = u32_at(b, at);
        if size == 0 {
            return (out, None);
        }
        let s = Storage {
            offset: base + at as u64,
            size,
            version: if at + 8 <= b.len() {
                format!("0x{:08X}", u32_at(b, at + 4))
            } else {
                String::new()
            },
            format_id: (at + 24 <= b.len()).then(|| guid(&b[at + 8..at + 24])),
        };
        out.push(s);
        if size < 24 || at + size as usize > b.len() {
            return (
                out,
                Some(format!(
                    "property store at 0x{:X}: StorageSize {size} smaller than the header or outside the block; further stores skipped",
                    base + at as u64
                )),
            );
        }
        at += size as usize;
    }
    (
        out,
        Some("no terminating store (StorageSize 0) in PropertyStoreDataBlock".into()),
    )
}

fn vista_items(b: &[u8]) -> (usize, bool) {
    let mut at = 8;
    let mut items = 0;
    while at + 2 <= b.len() {
        let s = usize::from(u16_at(b, at));
        if s == 0 {
            return (items, true);
        }
        if s < 2 || at + s > b.len() {
            return (items, false);
        }
        items += 1;
        at += s;
    }
    (items, false)
}

fn decode(sig: u32, b: &[u8], base: u64, findings: &mut Vec<Finding>) -> Fields {
    match sig {
        0xA000_0001 => Fields::EnvironmentVariable(targets(b)),
        0xA000_0002 => Fields::Console(Box::new(Console {
            fill_attributes: format!("0x{:04X}", u16_at(b, 8)),
            popup_fill_attributes: format!("0x{:04X}", u16_at(b, 10)),
            screen_buffer_size: [i16_at(b, 12), i16_at(b, 14)],
            window_size: [i16_at(b, 16), i16_at(b, 18)],
            window_origin: [i16_at(b, 20), i16_at(b, 22)],
            font_size: u32_at(b, 32),
            font_family: format!("0x{:08X}", u32_at(b, 36)),
            font_weight: u32_at(b, 40),
            face_name: name(&b[44..108], true),
            cursor_size: u32_at(b, 108),
            full_screen: u32_at(b, 112),
            quick_edit: u32_at(b, 116),
            insert_mode: u32_at(b, 120),
            auto_position: u32_at(b, 124),
            history_buffer_size: u32_at(b, 128),
            number_of_history_buffers: u32_at(b, 132),
            history_no_dup: u32_at(b, 136),
            color_table_hex: hex(&b[140..204]),
        })),
        0xA000_0003 => {
            let t = Tracker {
                length: u32_at(b, 8),
                version: u32_at(b, 12),
                machine_id: name(&b[16..32], false),
                droid_volume: droid(&b[32..48]),
                droid_file: droid(&b[48..64]),
                birth_volume: droid(&b[64..80]),
                birth_file: droid(&b[80..96]),
            };
            if t.length != 0x58 || t.version != 0 {
                findings.push(anomaly(
                    "tracker_header",
                    format!(
                        "TrackerDataBlock at 0x{base:X}: Length 0x{:X} (must be 0x58), Version {} (must be 0)",
                        t.length, t.version
                    ),
                ));
            }
            Fields::Tracker(Box::new(t))
        }
        0xA000_0004 => Fields::ConsoleFe {
            code_page: u32_at(b, 8),
        },
        0xA000_0005 => Fields::SpecialFolder {
            special_folder_id: u32_at(b, 8),
            offset: u32_at(b, 12),
        },
        0xA000_0006 => Fields::Darwin(targets(b)),
        0xA000_0007 => Fields::IconEnvironment(targets(b)),
        0xA000_0008 => Fields::Shim {
            layer_name: name(&b[8..], true),
        },
        0xA000_0009 => {
            let (storages, problem) = property_storages(b, base);
            if let Some(p) = problem {
                findings.push(anomaly("property_store_damaged", p));
            }
            Fields::PropertyStore { storages }
        }
        0xA000_000B => Fields::KnownFolder {
            known_folder_id: guid(&b[8..24]),
            offset: u32_at(b, 24),
        },
        _ => {
            let (items, terminated) = vista_items(b);
            if !terminated {
                findings.push(anomaly(
                    "vista_idlist_damaged",
                    format!(
                        "VistaAndAboveIDListDataBlock at 0x{base:X}: list without TerminalID or with an item outside the block"
                    ),
                ));
            }
            Fields::VistaIdList { items, terminated }
        }
    }
}

/// Reads ExtraData from `start` to the TerminalBlock.
pub fn parse(bytes: &[u8], start: u64, start_origin: &'static str, flags: u32) -> ExtraData {
    let n = bytes.len();
    let mut e = ExtraData {
        offset: start,
        start_origin,
        blocks: Vec::new(),
        terminal_offset: None,
        terminal_value: None,
        trailing_size: 0,
        trailing_sha256: None,
        state: "incomplete",
        findings: Vec::new(),
    };
    if start > n as u64 {
        e.findings.push(anomaly(
            "extra_data_outside",
            format!(
                "ExtraData {start_origin} falls at 0x{start:X}, past the end of the file ({n} B)"
            ),
        ));
        return e;
    }
    let mut at = start as usize;
    loop {
        if at == n {
            e.findings.push(anomaly(
                "extra_terminal_missing",
                format!("the file ends at 0x{at:X} without TerminalBlock (4 B below 0x4)"),
            ));
            return e;
        }
        if n - at < 4 {
            e.findings.push(anomaly(
                "extra_truncated",
                format!(
                    "{} B left at 0x{at:X}, too few for BlockSize or TerminalBlock (4 B)",
                    n - at
                ),
            ));
            return e;
        }
        let size = u32_at(bytes, at);
        if size < 4 {
            e.terminal_offset = Some(at as u64);
            e.terminal_value = Some(size);
            at += 4;
            break;
        }
        let index = e.blocks.len();
        if index == MAX_BLOCKS {
            e.findings.push(anomaly(
                "extra_too_many_blocks",
                format!("more than {MAX_BLOCKS} blocks; read stopped at 0x{at:X}"),
            ));
            return e;
        }
        if size < 8 {
            e.findings.push(anomaly(
                "extra_block_size_invalid",
                format!(
                    "block {index} at 0x{at:X}: BlockSize {size}, less than the BlockSize and BlockSignature fields (8 B); further blocks skipped"
                ),
            ));
            return e;
        }
        if n - at < 8 {
            e.findings.push(anomaly(
                "extra_truncated",
                format!(
                    "block {index} at 0x{at:X}: the file ends before BlockSignature ({} B of 8)",
                    n - at
                ),
            ));
            return e;
        }
        let sig = u32_at(bytes, at + 4);
        let end = at as u64 + u64::from(size);
        let avail = (end.min(n as u64) as usize) - at;
        let b = &bytes[at..at + avail];
        let complete = avail as u64 == u64::from(size);
        let known = KNOWN.iter().find(|k| k.0 == sig);
        let mut block = Block {
            index,
            offset: at as u64,
            size,
            signature: format!("0x{sig:08X}"),
            name: known.map(|k| k.1),
            complete,
            sha256: sha(b),
            raw_hex: (size <= RAW_HEX_MAX).then(|| hex(b)),
            fields: None,
        };
        match known {
            None => e.findings.push(info(
                "extra_block_unknown",
                format!(
                    "block {index} at 0x{at:X}: unknown BlockSignature 0x{sig:08X}, {size} B; position, size, SHA-256, and bytes kept, content not read"
                ),
            )),
            Some(&(_, bname, exact, need, _)) => {
                let ok = if exact { size == need } else { size >= need };
                if !ok {
                    e.findings.push(anomaly(
                        "extra_block_size",
                        format!(
                            "{bname} at 0x{at:X}: BlockSize 0x{size:X}, specification: {} 0x{need:X}; fields not read, bytes kept",
                            if exact { "exactly" } else { "at least" }
                        ),
                    ));
                } else if complete {
                    block.fields = Some(decode(sig, b, at as u64, &mut e.findings));
                }
            }
        }
        if size > RAW_HEX_MAX {
            e.findings.push(info(
                "extra_block_large",
                format!(
                    "block {index} at 0x{at:X}: {size} B, more than {RAW_HEX_MAX} B; bytes described by SHA-256, position, and size"
                ),
            ));
        }
        e.blocks.push(block);
        if !complete {
            e.findings.push(anomaly(
                "extra_block_truncated",
                format!(
                    "block {index} at 0x{at:X}: BlockSize {size} reaches 0x{end:X}, but the file is {n} B; available {avail} B kept"
                ),
            ));
            return e;
        }
        at = end as usize;
    }
    if at < n {
        e.trailing_size = (n - at) as u64;
        e.trailing_sha256 = Some(sha(&bytes[at..]));
        e.findings.push(info(
            "extra_trailing_bytes",
            format!(
                "{} B after TerminalBlock (0x{at:X}–0x{n:X}), outside the shortcut format; SHA-256 kept",
                n - at
            ),
        ));
    }
    relations(&mut e, flags);
    e.state = "complete";
    e
}

/// Notes on duplicate blocks and on LinkFlags that name a block.
fn relations(e: &mut ExtraData, flags: u32) {
    for (i, b) in e.blocks.iter().enumerate() {
        if b.name.is_some() && e.blocks[..i].iter().any(|p| p.signature == b.signature) {
            e.findings.push(info(
                "extra_block_duplicate",
                format!(
                    "{} repeated at 0x{:X}; the shell uses the first one",
                    b.name.unwrap_or_default(),
                    b.offset
                ),
            ));
        }
    }
    let has = |sig: u32| {
        e.blocks
            .iter()
            .any(|b| b.signature == format!("0x{sig:08X}"))
    };
    let mut notes = Vec::new();
    for (sig, bname, _, _, flag) in KNOWN {
        let Some((bit, fname)) = flag else { continue };
        match (flags & bit != 0, has(sig)) {
            (true, false) => notes.push(format!("LinkFlags {fname} set, {bname} missing")),
            (false, true) => notes.push(format!("{bname} present but LinkFlags {fname} off")),
            _ => {}
        }
    }
    if flags & FORCE_NO_LINK_TRACK != 0 && has(0xA000_0003) {
        notes.push("ForceNoLinkTrack set: the shell does not use TrackerDataBlock".into());
    }
    if flags & DISABLE_KNOWN_FOLDER_TRACKING != 0 && has(0xA000_000B) {
        notes.push(
            "DisableKnownFolderTracking set: the shell does not use KnownFolderDataBlock".into(),
        );
    }
    for n in notes {
        e.findings.push(info("extra_flag_relation", n));
    }
}

/// Every ANSI name of the blocks, for a code page chosen by the examiner.
pub fn ansi_names(e: &mut ExtraData) -> Vec<(String, &mut Name)> {
    let mut out = Vec::new();
    for b in &mut e.blocks {
        let at = b.offset;
        match &mut b.fields {
            Some(Fields::Tracker(t)) => {
                out.push((
                    format!("TrackerDataBlock 0x{at:X} MachineID"),
                    &mut t.machine_id,
                ));
            }
            Some(
                Fields::EnvironmentVariable(t) | Fields::Darwin(t) | Fields::IconEnvironment(t),
            ) => {
                out.push((
                    format!("{} 0x{at:X} TargetAnsi", b.name.unwrap_or_default()),
                    &mut t.ansi,
                ));
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// One block: BlockSize, BlockSignature and `body`.
    pub fn block(sig: u32, body: &[u8]) -> Vec<u8> {
        let mut b = ((body.len() + 8) as u32).to_le_bytes().to_vec();
        b.extend_from_slice(&sig.to_le_bytes());
        b.extend_from_slice(body);
        b
    }

    fn codes(e: &ExtraData) -> Vec<&str> {
        e.findings.iter().map(|f| f.code).collect()
    }

    fn ansi_wide(ansi: &[u8], wide: &str) -> Vec<u8> {
        let mut body = vec![0u8; 0x314 - 8];
        body[..ansi.len()].copy_from_slice(ansi);
        for (i, u) in wide.encode_utf16().enumerate() {
            body[260 + i * 2..262 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        body
    }

    #[test]
    fn ms_sample_tracker_block() {
        let s = super::super::idlist::tests::sample();
        let e = parse(&s, 0x167, "test", 0x9B);
        assert_eq!(e.state, "complete");
        assert!(e.findings.is_empty(), "{:?}", e.findings);
        assert_eq!(e.blocks.len(), 1);
        let b = &e.blocks[0];
        assert_eq!(b.offset, 0x167);
        assert_eq!(b.size, 0x60);
        assert_eq!(b.signature, "0xA0000003");
        assert_eq!(b.name, Some("TrackerDataBlock"));
        assert_eq!(e.terminal_offset, Some(0x1C7));
        assert_eq!(e.terminal_value, Some(0));
        let Some(Fields::Tracker(t)) = &b.fields else {
            panic!("{:?}", b.fields)
        };
        assert_eq!(t.machine_id.text.as_deref(), Some("chris-xps"));
        assert_eq!(t.droid_volume.guid, "94C77840-FA47-46C7-B356-5C2DC6B6D115");
        assert_eq!(t.droid_volume.version, 4);
        assert_eq!(t.droid_volume.time, None);
        assert_eq!(t.droid_file.guid, "7BCD46EC-7F22-11DD-9499-00137216874A");
        assert_eq!(t.droid_file.version, 1);
        assert_eq!(t.droid_file.node.as_deref(), Some("00:13:72:16:87:4a"));
        let time = t.droid_file.time.as_ref().unwrap();
        assert_eq!(time.state, "set");
        assert!(
            time.utc.as_deref().unwrap().starts_with("2008-09-1"),
            "{time:?}"
        );
        assert_eq!(t.birth_file, t.droid_file);
    }

    #[test]
    fn every_known_block_is_decoded() {
        let mut b = Vec::new();
        b.extend(block(
            0xA000_0001,
            &ansi_wide(b"%TEMP%\\x.exe", "%TEMP%\\x.exe"),
        ));
        let mut console = vec![0u8; 0xCC - 8];
        console[0..2].copy_from_slice(&7u16.to_le_bytes());
        console[4..6].copy_from_slice(&120u16.to_le_bytes());
        console[6..8].copy_from_slice(&9001u16.to_le_bytes());
        for (i, u) in "Consolas".encode_utf16().enumerate() {
            console[36 + i * 2..38 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        console[100..104].copy_from_slice(&1u32.to_le_bytes());
        b.extend(block(0xA000_0002, &console));
        b.extend(block(0xA000_0004, &1250u32.to_le_bytes()));
        let mut sf = 0x24u32.to_le_bytes().to_vec();
        sf.extend(0x14u32.to_le_bytes());
        b.extend(block(0xA000_0005, &sf));
        b.extend(block(0xA000_0006, &ansi_wide(b"w~>abc", "w~>abc")));
        b.extend(block(0xA000_0007, &ansi_wide(b"%SystemRoot%\\a.ico", "")));
        let mut shim = vec![0u8; 0x80];
        for (i, u) in "WinXPSp3".encode_utf16().enumerate() {
            shim[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        b.extend(block(0xA000_0008, &shim));
        // One storage of 24 B header only, then the terminating storage.
        let mut ps = 24u32.to_le_bytes().to_vec();
        ps.extend(0x5350_5331u32.to_le_bytes());
        ps.extend([0x11; 16]);
        ps.extend(0u32.to_le_bytes());
        b.extend(block(0xA000_0009, &ps));
        let mut kf = vec![0x22; 16];
        kf.extend(0x2Eu32.to_le_bytes());
        b.extend(block(0xA000_000B, &kf));
        b.extend(block(0xA000_000C, &[4, 0, 0x1F, 0x50, 0, 0]));
        b.extend([0, 0, 0, 0]);
        let flags = (1 << 9) | (1 << 12) | (1 << 14) | (1 << 17);
        let e = parse(&b, 0, "test", flags);
        assert_eq!(e.state, "complete");
        assert!(e.findings.is_empty(), "{:?}", e.findings);
        let names: Vec<_> = e.blocks.iter().map(|b| b.name.unwrap()).collect();
        assert_eq!(names.len(), 10);
        assert!(e.blocks.iter().all(|b| b.fields.is_some()));
        let Some(Fields::EnvironmentVariable(t)) = &e.blocks[0].fields else {
            panic!()
        };
        assert_eq!(t.ansi.text.as_deref(), Some("%TEMP%\\x.exe"));
        assert_eq!(t.unicode.text.as_deref(), Some("%TEMP%\\x.exe"));
        let Some(Fields::Console(c)) = &e.blocks[1].fields else {
            panic!()
        };
        assert_eq!(c.fill_attributes, "0x0007");
        assert_eq!(c.screen_buffer_size, [120, 9001]);
        assert_eq!(c.face_name.text.as_deref(), Some("Consolas"));
        assert_eq!(c.cursor_size, 1);
        assert_eq!(
            e.blocks[2].fields,
            Some(Fields::ConsoleFe { code_page: 1250 })
        );
        assert_eq!(
            e.blocks[3].fields,
            Some(Fields::SpecialFolder {
                special_folder_id: 0x24,
                offset: 0x14
            })
        );
        let Some(Fields::Shim { layer_name }) = &e.blocks[6].fields else {
            panic!()
        };
        assert_eq!(layer_name.text.as_deref(), Some("WinXPSp3"));
        let Some(Fields::PropertyStore { storages }) = &e.blocks[7].fields else {
            panic!()
        };
        assert_eq!(storages.len(), 1);
        assert_eq!(storages[0].version, "0x53505331");
        let Some(Fields::KnownFolder { offset, .. }) = &e.blocks[8].fields else {
            panic!()
        };
        assert_eq!(*offset, 0x2E);
        assert_eq!(
            e.blocks[9].fields,
            Some(Fields::VistaIdList {
                items: 1,
                terminated: true
            })
        );
    }

    #[test]
    fn unknown_type_keeps_size_and_place() {
        let mut b = vec![0xEE; 5];
        b.extend(block(0xA000_00FF, b"tajemnica"));
        b.extend(block(0x1234_5678, &[]));
        b.extend([1, 0, 0, 0]);
        let e = parse(&b, 5, "test", 0);
        assert_eq!(e.state, "complete");
        assert_eq!(codes(&e), ["extra_block_unknown", "extra_block_unknown"]);
        let u = &e.blocks[0];
        assert_eq!(u.offset, 5);
        assert_eq!(u.size, 17);
        assert_eq!(u.signature, "0xA00000FF");
        assert_eq!(u.name, None);
        assert_eq!(u.fields, None);
        assert_eq!(
            u.raw_hex.as_deref(),
            Some("11000000FF0000A074616A656D6E696361")
        );
        assert_eq!(u.sha256, sha(&b[5..22]));
        assert_eq!(e.blocks[1].offset, 22);
        assert_eq!(e.blocks[1].size, 8);
        assert_eq!(e.terminal_offset, Some(30));
        assert_eq!(e.terminal_value, Some(1));
    }

    #[test]
    fn damaged_lists_stop_safely() {
        // No terminal block at the end of the file.
        let b = block(0xA000_0004, &[0; 4]);
        let e = parse(&b, 0, "test", 0);
        assert_eq!(e.state, "incomplete");
        assert_eq!(codes(&e), ["extra_terminal_missing"]);
        assert_eq!(e.blocks.len(), 1);
        // BlockSize between 4 and 7.
        let e = parse(&[6, 0, 0, 0, 1, 2, 3, 4], 0, "test", 0);
        assert_eq!(codes(&e), ["extra_block_size_invalid"]);
        assert!(e.blocks.is_empty());
        // BlockSize past the end of the file keeps the bytes present.
        let mut b = block(0xA000_0003, &[0; 0x58]);
        b.truncate(0x30);
        let e = parse(&b, 0, "test", 0);
        assert_eq!(codes(&e), ["extra_block_truncated"]);
        assert!(!e.blocks[0].complete);
        assert_eq!(e.blocks[0].fields, None);
        assert_eq!(e.blocks[0].raw_hex.as_ref().unwrap().len(), 0x60);
        // Huge BlockSize: no allocation, no hex beyond the limit.
        let mut b = 0xFFFF_FFF0u32.to_le_bytes().to_vec();
        b.extend(0xA000_0009u32.to_le_bytes());
        let e = parse(&b, 0, "test", 0);
        assert_eq!(codes(&e), ["extra_block_large", "extra_block_truncated"]);
        assert_eq!(e.blocks[0].raw_hex, None);
        // Two or three bytes left, and a start past the end.
        assert_eq!(codes(&parse(&[0, 0], 0, "test", 0)), ["extra_truncated"]);
        assert_eq!(codes(&parse(&[0; 4], 9, "test", 0)), ["extra_data_outside"]);
    }

    #[test]
    fn wrong_size_and_relations() {
        // Known type with a wrong size: bytes kept, no fields.
        let mut b = block(0xA000_0003, &[0; 0x50]);
        b.extend(block(0xA000_0004, &[0; 4]));
        b.extend(block(0xA000_0004, &[0; 4]));
        b.extend([0, 0, 0, 0, 0xAB, 0xCD]);
        let e = parse(&b, 0, "test", (1 << 12) | FORCE_NO_LINK_TRACK);
        assert_eq!(e.blocks[0].fields, None);
        assert_eq!(e.blocks[0].name, Some("TrackerDataBlock"));
        assert_eq!(
            codes(&e),
            [
                "extra_block_size",
                "extra_trailing_bytes",
                "extra_block_duplicate",
                "extra_flag_relation",
                "extra_flag_relation"
            ]
        );
        assert_eq!(e.trailing_size, 2);
        assert!(e.findings[3].text.contains("HasDarwinID"));
        assert!(e.findings[4].text.contains("ForceNoLinkTrack"));
        // Tracker with a wrong Length field.
        let mut body = vec![0u8; 0x58];
        body[0] = 0x50;
        let mut b = block(0xA000_0003, &body);
        b.extend([0; 4]);
        assert_eq!(codes(&parse(&b, 0, "test", 0)), ["tracker_header"]);
    }
}
