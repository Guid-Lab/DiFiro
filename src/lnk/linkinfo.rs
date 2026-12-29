//! LinkInfo ([MS-SHLLINK] 2.3) and VolumeID (2.3.1), local part (LNK-04).
//!
//! Every offset field is checked before it is followed: it has to point
//! behind the LinkInfo header, inside LinkInfoSize and inside the file. A
//! field that fails is named in the finding and its target is not read;
//! the other fields are still read. Strings are taken only up to the end of
//! their structure. ANSI strings outside ASCII stay as bytes; text in a
//! code page is added only when the examiner names one (`codepage`, LNK-06). CommonNetworkRelativeLink (2.3.2) is read as text by
//! `netlink` (LNK-05), never by contacting the network.
//! Source: [MS-SHLLINK] 2.3 and 2.3.1 and the sample in section 3, read on
//! learn.microsoft.com on 19 December 2026.
use super::header::{Finding, u32_at};
use super::idlist::{Name, anomaly, info, name, name_findings};
use super::netlink::{self, Network};
use serde::Serialize;

/// Size of a LinkInfo header without the optional Unicode offsets.
pub const HEADER_MIN: u32 = 0x1c;
/// Size of a LinkInfo header with LocalBasePathOffsetUnicode and
/// CommonPathSuffixOffsetUnicode.
pub const HEADER_UNICODE: u32 = 0x24;
pub const VOLUME_ID_AND_LOCAL_BASE_PATH: u32 = 1;
pub const COMMON_NETWORK_RELATIVE_LINK_AND_PATH_SUFFIX: u32 = 2;

#[derive(Serialize, PartialEq, Debug)]
pub struct Offset {
    pub field: &'static str,
    pub value: u32,
    /// Offset in the file the value points at, when it was followed.
    pub file_offset: Option<u64>,
    /// "inside" (followed), "unused" (zero, flag off), "unexpected"
    /// (non-zero although the flag is off, not followed), "outside" (into
    /// the header or past LinkInfoSize) or "beyond_file".
    pub state: &'static str,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct Volume {
    pub offset: u64,
    pub size: u32,
    pub drive_type_raw: u32,
    pub drive_type: Option<&'static str>,
    /// DriveSerialNumber as XXXX-XXXX, the form shown by `vol`.
    pub serial: String,
    pub label_offset: u32,
    /// Present only when VolumeLabelOffset is 0x14.
    pub label_offset_unicode: Option<u32>,
    pub label: Option<Name>,
}

#[derive(Serialize, PartialEq, Debug)]
pub struct LinkInfo {
    pub offset: u64,
    pub size: Option<u32>,
    pub header_size: Option<u32>,
    pub flags_raw: Option<String>,
    pub flags: Vec<&'static str>,
    pub offsets: Vec<Offset>,
    pub volume: Option<Volume>,
    pub local_base_path: Option<Name>,
    pub local_base_path_unicode: Option<Name>,
    pub common_path_suffix: Option<Name>,
    pub common_path_suffix_unicode: Option<Name>,
    /// LocalBasePath followed by CommonPathSuffix ([MS-SHLLINK] 2.3), the
    /// Unicode variant of each part preferred.
    pub local_path: Option<String>,
    pub local_path_origin: Option<String>,
    pub network: Option<Network>,
    /// Share path followed by CommonPathSuffix, Unicode preferred. Text
    /// only, as written in the shortcut: never resolved or opened.
    pub network_path: Option<String>,
    pub network_path_origin: Option<String>,
    /// First byte after LinkInfo as declared by LinkInfoSize, where
    /// StringData or ExtraData starts.
    pub next_offset: u64,
    /// "complete" or "incomplete".
    pub state: &'static str,
    pub findings: Vec<Finding>,
}

const DRIVE_TYPES: [&str; 7] = [
    "DRIVE_UNKNOWN",
    "DRIVE_NO_ROOT_DIR",
    "DRIVE_REMOVABLE",
    "DRIVE_FIXED",
    "DRIVE_REMOTE",
    "DRIVE_CDROM",
    "DRIVE_RAMDISK",
];

/// Parses the LinkInfo that starts at `start` of `bytes`.
pub fn parse(bytes: &[u8], start: usize) -> LinkInfo {
    let n = bytes.len();
    let mut li = LinkInfo {
        offset: start as u64,
        size: None,
        header_size: None,
        flags_raw: None,
        flags: Vec::new(),
        offsets: Vec::new(),
        volume: None,
        local_base_path: None,
        local_base_path_unicode: None,
        common_path_suffix: None,
        common_path_suffix_unicode: None,
        local_path: None,
        local_path_origin: None,
        network: None,
        network_path: None,
        network_path_origin: None,
        next_offset: n as u64,
        state: "incomplete",
        findings: Vec::new(),
    };
    let f = &mut li.findings;
    if start > n || n - start < 4 {
        f.push(anomaly(
            "link_info_truncated",
            format!(
                "HasLinkInfo set, but the file is {n} B: the LinkInfoSize field at 0x{start:X} (4 B) does not fit in the file"
            ),
        ));
        return li;
    }
    let avail = n - start;
    let size = u32_at(bytes, start);
    li.size = Some(size);
    li.next_offset = start as u64 + u64::from(size);
    if size < HEADER_MIN {
        f.push(anomaly(
            "link_info_size",
            format!(
                "LinkInfoSize = 0x{size:X}, less than the smallest LinkInfo header (0x1C); structure not read"
            ),
        ));
        return li;
    }
    let mut complete = true;
    let bound = if size as usize > avail {
        complete = false;
        f.push(anomaly(
            "link_info_beyond_file",
            format!(
                "LinkInfoSize = 0x{size:X} B, but {avail} B remain from 0x{start:X} to the end of the file; only what is in the file is read"
            ),
        ));
        avail
    } else {
        size as usize
    };
    if bound < HEADER_MIN as usize {
        f.push(anomaly(
            "link_info_truncated",
            format!("the file ends inside the LinkInfo header ({bound} B of 0x1C available)"),
        ));
        return li;
    }
    let hs = u32_at(bytes, start + 4);
    li.header_size = Some(hs);
    if hs < HEADER_MIN || (hs > HEADER_MIN && hs < HEADER_UNICODE) || hs > size {
        complete = false;
        f.push(anomaly(
            "link_info_header_size",
            format!(
                "LinkInfoHeaderSize = 0x{hs:X}: allowed 0x1C, or at least 0x24 and no more than LinkInfoSize 0x{size:X}"
            ),
        ));
        if hs < HEADER_MIN {
            return li;
        }
    }
    let mut unicode = hs >= HEADER_UNICODE && hs <= size;
    if unicode && bound < HEADER_UNICODE as usize {
        unicode = false;
        complete = false;
        f.push(anomaly(
            "link_info_truncated",
            format!(
                "LinkInfoHeaderSize 0x{hs:X} announces Unicode offsets, but the file ends after {bound} B of LinkInfo"
            ),
        ));
    }
    let flags = u32_at(bytes, start + 8);
    li.flags_raw = Some(format!("0x{flags:08X}"));
    let local = flags & VOLUME_ID_AND_LOCAL_BASE_PATH != 0;
    let network = flags & COMMON_NETWORK_RELATIVE_LINK_AND_PATH_SUFFIX != 0;
    if local {
        li.flags.push("VolumeIDAndLocalBasePath");
    }
    if network {
        li.flags.push("CommonNetworkRelativeLinkAndPathSuffix");
    }
    if flags & !3 != 0 {
        f.push(anomaly(
            "link_info_flags_undefined",
            format!(
                "LinkInfoFlags: bits 0x{:08X} not in [MS-SHLLINK] 2.3 are set but must be zero",
                flags & !3
            ),
        ));
    }
    if !local && !network {
        f.push(info(
            "link_info_no_location",
            "LinkInfoFlags without VolumeIDAndLocalBasePath and without CommonNetworkRelativeLinkAndPathSuffix: LinkInfo does not describe the target location".into(),
        ));
    }

    // (field, position in the header, used, present)
    let fields: [(&'static str, usize, bool, bool, &str); 6] = [
        (
            "VolumeIDOffset",
            0x0c,
            local,
            true,
            "VolumeIDAndLocalBasePath",
        ),
        (
            "LocalBasePathOffset",
            0x10,
            local,
            true,
            "VolumeIDAndLocalBasePath",
        ),
        (
            "CommonNetworkRelativeLinkOffset",
            0x14,
            network,
            true,
            "CommonNetworkRelativeLinkAndPathSuffix",
        ),
        ("CommonPathSuffixOffset", 0x18, true, true, ""),
        (
            "LocalBasePathOffsetUnicode",
            0x1c,
            local,
            unicode,
            "VolumeIDAndLocalBasePath",
        ),
        ("CommonPathSuffixOffsetUnicode", 0x20, true, unicode, ""),
    ];
    for (field, pos, used, present, flag) in fields {
        if !present {
            continue;
        }
        let value = u32_at(bytes, start + pos);
        let (state, file_offset) = if !used {
            if value != 0 {
                f.push(anomaly(
                    "link_info_offset_unexpected",
                    format!(
                        "{field} = 0x{value:X} with flag {flag} off; must be zero, field not read"
                    ),
                ));
                ("unexpected", None)
            } else {
                ("unused", None)
            }
        } else if value < hs || value >= size {
            complete = false;
            f.push(anomaly(
                "link_info_offset_outside",
                format!(
                    "{field} = 0x{value:X} points outside LinkInfo (header 0x{hs:X} B, LinkInfoSize 0x{size:X} B); field not read"
                ),
            ));
            ("outside", None)
        } else if value as usize >= bound {
            complete = false;
            f.push(anomaly(
                "link_info_offset_beyond_file",
                format!(
                    "{field} = 0x{value:X} points past the end of the file (at 0x{:X}); field not read",
                    start as u64 + u64::from(value)
                ),
            ));
            ("beyond_file", None)
        } else {
            ("inside", Some(start as u64 + u64::from(value)))
        };
        li.offsets.push(Offset {
            field,
            value,
            file_offset,
            state,
        });
    }

    let end = start + bound;
    let mut string = |field: &str, label: &str, wide: bool, f: &mut Vec<Finding>| {
        let o = li.offsets.iter().find(|o| o.field == field)?;
        let at = o.file_offset? as usize;
        let s = name(&bytes[at..end], wide);
        name_findings(label, &s, f);
        if !s.terminated {
            complete = false;
        }
        Some(s)
    };
    li.local_base_path = string("LocalBasePathOffset", "LocalBasePath", false, f);
    li.common_path_suffix = string("CommonPathSuffixOffset", "CommonPathSuffix", false, f);
    li.local_base_path_unicode = string(
        "LocalBasePathOffsetUnicode",
        "LocalBasePathUnicode",
        true,
        f,
    );
    li.common_path_suffix_unicode = string(
        "CommonPathSuffixOffsetUnicode",
        "CommonPathSuffixUnicode",
        true,
        f,
    );

    if let Some(at) = li
        .offsets
        .iter()
        .find(|o| o.field == "VolumeIDOffset")
        .and_then(|o| o.file_offset)
    {
        let (v, ok) = volume(bytes, at as usize, start, size, end, f);
        li.volume = v;
        complete &= ok;
    }
    if let Some(at) = li
        .offsets
        .iter()
        .find(|o| o.field == "CommonNetworkRelativeLinkOffset")
        .and_then(|o| o.file_offset)
    {
        let (v, ok) = netlink::parse(bytes, at as usize, start, size, end, f);
        li.network = v;
        complete &= ok;
    }

    let pick = |u: &Option<Name>, a: &Option<Name>, nu: &'static str, na: &'static str| match (u, a)
    {
        (Some(Name { text: Some(t), .. }), _) => Some((t.clone(), nu)),
        (_, Some(Name { text: Some(t), .. })) => Some((t.clone(), na)),
        _ => None,
    };
    let suffix = pick(
        &li.common_path_suffix_unicode,
        &li.common_path_suffix,
        "CommonPathSuffixUnicode",
        "CommonPathSuffix",
    );
    if let (Some(n), Some((s, so))) = (&li.network, &suffix)
        && let (Some(share), Some(origin)) = (&n.share, n.share_origin)
    {
        li.network_path = Some(netlink::join(share, s));
        li.network_path_origin = Some(format!("{origin} + {so}"));
    }
    if local {
        let base = pick(
            &li.local_base_path_unicode,
            &li.local_base_path,
            "LocalBasePathUnicode",
            "LocalBasePath",
        );
        if let (Some((b, bo)), Some((s, so))) = (base, suffix) {
            li.local_path = Some(format!("{b}{s}"));
            li.local_path_origin = Some(format!("{bo} + {so}"));
        }
    }
    li.state = if complete { "complete" } else { "incomplete" };
    li
}

/// VolumeID at `at`; `li_start`, `li_size` and `end` bound the LinkInfo.
/// Returns the volume, if its fixed fields could be read, and whether it
/// was read without loss.
fn volume(
    bytes: &[u8],
    at: usize,
    li_start: usize,
    li_size: u32,
    end: usize,
    f: &mut Vec<Finding>,
) -> (Option<Volume>, bool) {
    if end - at < 0x10 {
        f.push(anomaly(
            "volume_id_truncated",
            format!(
                "VolumeID at 0x{at:X}: {} B remain to the end of LinkInfo, too few for the fixed fields (0x10 B)",
                end - at
            ),
        ));
        return (None, false);
    }
    let mut ok = true;
    let size = u32_at(bytes, at);
    if size <= 0x10 {
        ok = false;
        f.push(anomaly(
            "volume_id_size",
            format!("VolumeIDSize = 0x{size:X}: must be greater than 0x10; label not read"),
        ));
    }
    let rel = at - li_start;
    if rel as u64 + u64::from(size) > u64::from(li_size) {
        ok = false;
        f.push(anomaly(
            "volume_id_outside",
            format!(
                "VolumeIDSize = 0x{size:X}: VolumeID from 0x{rel:X} extends beyond LinkInfoSize 0x{li_size:X}"
            ),
        ));
    }
    let vend = at + (size as usize).min(end - at);
    let drive_type_raw = u32_at(bytes, at + 4);
    let drive_type = DRIVE_TYPES.get(drive_type_raw as usize).copied();
    if drive_type.is_none() {
        f.push(anomaly(
            "volume_drive_type_undefined",
            format!(
                "DriveType = {drive_type_raw} is not one of the values 0–6 in [MS-SHLLINK] 2.3.1"
            ),
        ));
    }
    let serial = u32_at(bytes, at + 8);
    let label_offset = u32_at(bytes, at + 12);
    let mut v = Volume {
        offset: at as u64,
        size,
        drive_type_raw,
        drive_type,
        serial: format!("{:04X}-{:04X}", serial >> 16, serial & 0xffff),
        label_offset,
        label_offset_unicode: None,
        label: None,
    };
    if size <= 0x10 {
        return (Some(v), ok);
    }
    let (field, off, min, wide) = if label_offset == 0x14 {
        if vend - at < 0x14 {
            f.push(anomaly(
                "volume_id_truncated",
                "VolumeLabelOffset = 0x14 announces VolumeLabelOffsetUnicode, but VolumeID ends earlier".into(),
            ));
            return (Some(v), false);
        }
        let u = u32_at(bytes, at + 0x10);
        v.label_offset_unicode = Some(u);
        ("VolumeLabelOffsetUnicode", u, 0x14, true)
    } else {
        ("VolumeLabelOffset", label_offset, 0x10, false)
    };
    if off < min || off >= size {
        f.push(anomaly(
            "volume_label_offset_outside",
            format!(
                "{field} = 0x{off:X} points outside the VolumeID data (0x{min:X}–0x{:X}); label not read",
                size - 1
            ),
        ));
        return (Some(v), false);
    }
    if at + off as usize >= vend {
        f.push(anomaly(
            "volume_label_beyond_file",
            format!("{field} = 0x{off:X} points past the end of the file; label not read"),
        ));
        return (Some(v), false);
    }
    let label = name(&bytes[at + off as usize..vend], wide);
    name_findings("VolumeLabel", &label, f);
    ok &= label.terminated;
    v.label = Some(label);
    (Some(v), ok)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn codes(l: &LinkInfo) -> Vec<&str> {
        l.findings.iter().map(|f| f.code).collect()
    }

    fn utf16z(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    /// LinkInfo with a VolumeID, ANSI paths and optionally Unicode paths,
    /// written the way Windows lays it out. Returns the bytes from the
    /// start of LinkInfo.
    pub fn local(base: &str, suffix: &str, unicode: Option<(&str, &str)>, label: &str) -> Vec<u8> {
        let hs: u32 = if unicode.is_some() { 0x24 } else { 0x1c };
        let mut vol = vec![0u8; 0x10];
        vol[4..8].copy_from_slice(&3u32.to_le_bytes());
        vol[8..12].copy_from_slice(&0x1234_ABCDu32.to_le_bytes());
        vol[12..16].copy_from_slice(&0x10u32.to_le_bytes());
        vol.extend_from_slice(label.as_bytes());
        vol.push(0);
        let vsize = vol.len() as u32;
        vol[0..4].copy_from_slice(&vsize.to_le_bytes());
        let mut body = vol;
        let vol_off = hs;
        let base_off = hs + body.len() as u32;
        body.extend_from_slice(base.as_bytes());
        body.push(0);
        let suffix_off = hs + body.len() as u32;
        body.extend_from_slice(suffix.as_bytes());
        body.push(0);
        let mut uni = [0u32; 2];
        if let Some((ub, us)) = unicode {
            uni[0] = hs + body.len() as u32;
            body.extend(utf16z(ub));
            uni[1] = hs + body.len() as u32;
            body.extend(utf16z(us));
        }
        let size = hs + body.len() as u32;
        let mut b = Vec::new();
        for v in [size, hs, 1, vol_off, base_off, 0, suffix_off] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        if unicode.is_some() {
            b.extend_from_slice(&uni[0].to_le_bytes());
            b.extend_from_slice(&uni[1].to_le_bytes());
        }
        b.extend(body);
        b
    }

    fn put(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn state<'a>(l: &'a LinkInfo, field: &str) -> &'a str {
        l.offsets.iter().find(|o| o.field == field).unwrap().state
    }

    #[test]
    fn ms_sample_link_info() {
        let b = crate::lnk::idlist::tests::sample();
        let l = parse(&b, 0x10b);
        assert_eq!(l.state, "complete", "{:?}", l.findings);
        assert!(l.findings.is_empty(), "{:?}", l.findings);
        assert_eq!(l.size, Some(0x3c));
        assert_eq!(l.header_size, Some(0x1c));
        assert_eq!(l.flags, ["VolumeIDAndLocalBasePath"]);
        assert_eq!(l.offsets.len(), 4);
        assert_eq!(l.offsets[0].file_offset, Some(0x127));
        assert_eq!(state(&l, "CommonNetworkRelativeLinkOffset"), "unused");
        assert_eq!(l.offsets[3].file_offset, Some(0x146));
        let v = l.volume.as_ref().unwrap();
        assert_eq!(v.offset, 0x127);
        assert_eq!(v.size, 0x11);
        assert_eq!(v.drive_type, Some("DRIVE_FIXED"));
        assert_eq!(v.serial, "307A-8A81");
        assert_eq!(v.label.as_ref().unwrap().text.as_deref(), Some(""));
        assert_eq!(
            l.local_base_path.as_ref().unwrap().text.as_deref(),
            Some("C:\\test\\a.txt")
        );
        assert_eq!(l.local_path.as_deref(), Some("C:\\test\\a.txt"));
        assert_eq!(
            l.local_path_origin.as_deref(),
            Some("LocalBasePath + CommonPathSuffix")
        );
        assert_eq!(l.next_offset, 0x147);
    }

    #[test]
    fn unicode_paths_with_polish_letters_are_preferred() {
        let b = local(
            "C:\\Dane\\?olw.txt",
            "",
            Some(("C:\\Dane\\Żółw.txt", "")),
            "LAB",
        );
        let l = parse(&b, 0);
        assert_eq!(l.state, "complete", "{:?}", l.findings);
        assert_eq!(l.header_size, Some(0x24));
        assert_eq!(l.offsets.len(), 6);
        assert_eq!(l.local_path.as_deref(), Some("C:\\Dane\\Żółw.txt"));
        assert_eq!(
            l.local_path_origin.as_deref(),
            Some("LocalBasePathUnicode + CommonPathSuffixUnicode")
        );
        assert_eq!(
            l.local_base_path.as_ref().unwrap().text.as_deref(),
            Some("C:\\Dane\\?olw.txt")
        );
        let v = l.volume.unwrap();
        assert_eq!(v.serial, "1234-ABCD");
        assert_eq!(v.label.unwrap().text.as_deref(), Some("LAB"));
        assert_eq!(l.next_offset, b.len() as u64);
    }

    #[test]
    fn ansi_bytes_outside_ascii_are_kept() {
        // "Żółw" in Windows-1250, no Unicode variant: bytes kept, no path.
        let mut b = local("C:\\X", "", None, "");
        let at = b.windows(4).position(|w| w == b"C:\\X").unwrap();
        b[at + 3] = 0xaf;
        let l = parse(&b, 0);
        assert_eq!(l.state, "complete");
        assert_eq!(codes(&l), ["name_ansi"]);
        let p = l.local_base_path.unwrap();
        assert_eq!(p.raw_hex, "433A5CAF");
        assert_eq!(p.encoding, "ansi");
        assert_eq!(l.local_path, None);
    }

    #[test]
    fn offset_outside_names_the_field() {
        let good = local("C:\\a.txt", "", Some(("C:\\a.txt", "")), "L");
        let size = good.len() as u32;
        for (pos, field, value) in [
            (0x0c, "VolumeIDOffset", size),
            (0x10, "LocalBasePathOffset", 0x08),
            (0x18, "CommonPathSuffixOffset", 0xffff_ffff),
            (0x1c, "LocalBasePathOffsetUnicode", size + 2),
            (0x20, "CommonPathSuffixOffsetUnicode", 0x23),
        ] {
            let mut b = good.clone();
            put(&mut b, pos, value);
            let l = parse(&b, 0);
            assert_eq!(l.state, "incomplete", "{field}");
            assert_eq!(state(&l, field), "outside", "{field}");
            let f = l
                .findings
                .iter()
                .find(|f| f.code == "link_info_offset_outside")
                .unwrap();
            assert!(
                f.text.starts_with(&format!("{field} = 0x{value:X}")),
                "{}",
                f.text
            );
            // The other fields are still read.
            assert_eq!(
                l.findings
                    .iter()
                    .filter(|f| f.code == "link_info_offset_outside")
                    .count(),
                1
            );
        }
        let mut b = good.clone();
        put(&mut b, 0x0c, size);
        let l = parse(&b, 0);
        assert_eq!(l.volume, None);
        assert_eq!(l.local_path.as_deref(), Some("C:\\a.txt"));
    }

    #[test]
    fn size_beyond_file_and_offset_beyond_file() {
        let mut b = local("C:\\a.txt", "", None, "");
        let n = b.len();
        b.truncate(n - 1);
        let l = parse(&b, 0);
        assert_eq!(l.state, "incomplete");
        assert_eq!(
            codes(&l),
            ["link_info_beyond_file", "link_info_offset_beyond_file"]
        );
        assert_eq!(state(&l, "CommonPathSuffixOffset"), "beyond_file");
        assert!(
            l.findings[1]
                .text
                .starts_with("CommonPathSuffixOffset = 0x")
        );
        // The path cut by the end of the file is kept unterminated.
        b.truncate(n - 3);
        let l = parse(&b, 0);
        assert!(codes(&l).contains(&"name_unterminated"));
        assert_eq!(l.next_offset, n as u64);
    }

    #[test]
    fn truncated_and_bad_headers() {
        let b = local("C:\\a", "", None, "");
        for cut in [0, 3] {
            let l = parse(&b[..cut], 0);
            assert_eq!(codes(&l), ["link_info_truncated"]);
            assert_eq!(l.size, None);
        }
        let l = parse(&b[..0x10], 0);
        assert_eq!(codes(&l), ["link_info_beyond_file", "link_info_truncated"]);
        assert_eq!(
            parse(&b, b.len() + 5).findings[0].code,
            "link_info_truncated"
        );
        let mut s = b.clone();
        put(&mut s, 0, 0x10);
        assert_eq!(codes(&parse(&s, 0)), ["link_info_size"]);
        for hs in [0x08, 0x20, 0x1000] {
            let mut h = b.clone();
            put(&mut h, 4, hs);
            let l = parse(&h, 0);
            assert_eq!(l.findings[0].code, "link_info_header_size", "{hs:#x}");
            assert_eq!(l.state, "incomplete");
        }
    }

    #[test]
    fn flags_and_unexpected_offsets() {
        let mut b = local("C:\\a", "", None, "");
        put(&mut b, 8, 0x8000_0000);
        let l = parse(&b, 0);
        assert_eq!(
            codes(&l),
            [
                "link_info_flags_undefined",
                "link_info_no_location",
                "link_info_offset_unexpected",
                "link_info_offset_unexpected"
            ]
        );
        assert_eq!(state(&l, "VolumeIDOffset"), "unexpected");
        assert_eq!(l.volume, None);
        assert_eq!(l.local_path, None);
        assert_eq!(l.state, "complete");
    }

    #[test]
    fn volume_id_checks() {
        let good = local("C:\\a", "", None, "DANE");
        let v = 0x1c;
        let mut b = good.clone();
        put(&mut b, v, 0x10);
        let l = parse(&b, 0);
        assert_eq!(codes(&l), ["volume_id_size"]);
        assert_eq!(l.volume.as_ref().unwrap().label, None);
        let mut b = good.clone();
        put(&mut b, v, 0x400);
        assert!(codes(&parse(&b, 0)).contains(&"volume_id_outside"));
        let mut b = good.clone();
        put(&mut b, v + 4, 9);
        let l = parse(&b, 0);
        assert_eq!(codes(&l), ["volume_drive_type_undefined"]);
        assert_eq!(l.state, "complete");
        let mut b = good.clone();
        put(&mut b, v + 12, 0x40);
        let l = parse(&b, 0);
        assert_eq!(codes(&l), ["volume_label_offset_outside"]);
        assert!(l.findings[0].text.starts_with("VolumeLabelOffset = 0x40"));
        assert_eq!(l.state, "incomplete");
    }

    #[test]
    fn unicode_volume_label() {
        // VolumeLabelOffset 0x14 switches to VolumeLabelOffsetUnicode.
        let mut vol = vec![0u8; 0x14];
        vol[4..8].copy_from_slice(&2u32.to_le_bytes());
        vol[12..16].copy_from_slice(&0x14u32.to_le_bytes());
        vol[16..20].copy_from_slice(&0x14u32.to_le_bytes());
        vol.extend(utf16z("Pendrive Łódź"));
        let vs = vol.len() as u32;
        vol[0..4].copy_from_slice(&vs.to_le_bytes());
        let mut b = Vec::new();
        let base_off = 0x1c + vs;
        let size = base_off + 5;
        for x in [size, 0x1c, 1, 0x1c, base_off, 0, base_off + 4] {
            b.extend_from_slice(&x.to_le_bytes());
        }
        b.extend(vol);
        b.extend_from_slice(b"E:\\\0\0");
        let l = parse(&b, 0);
        assert_eq!(l.state, "complete", "{:?}", l.findings);
        let v = l.volume.unwrap();
        assert_eq!(v.drive_type, Some("DRIVE_REMOVABLE"));
        assert_eq!(v.label_offset_unicode, Some(0x14));
        assert_eq!(v.label.unwrap().text.as_deref(), Some("Pendrive Łódź"));
        assert_eq!(l.local_path.as_deref(), Some("E:\\"));
        // Unicode offset pointing into the fixed fields is refused by name.
        let mut c = b.clone();
        put(&mut c, 0x1c + 16, 0x08);
        let l = parse(&c, 0);
        assert!(
            l.findings[0]
                .text
                .starts_with("VolumeLabelOffsetUnicode = 0x8")
        );
    }

    #[test]
    fn network_offset_into_volume_id() {
        // CommonNetworkRelativeLinkOffset aimed at the VolumeID: its size
        // (0x11) is too small for the network structure, the local part
        // is still read.
        let mut b = local("C:\\a", "", None, "");
        put(&mut b, 8, 3);
        put(&mut b, 0x14, 0x1c);
        let l = parse(&b, 0);
        assert_eq!(state(&l, "CommonNetworkRelativeLinkOffset"), "inside");
        // DriveType 3 reads as both network flags, VolumeLabelOffset as
        // the provider.
        assert_eq!(codes(&l), ["network_provider_unlisted", "network_size"]);
        assert_eq!(l.state, "incomplete");
        assert_eq!(l.network.as_ref().unwrap().share, None);
        assert_eq!(l.network_path, None);
        assert_eq!(l.local_path.as_deref(), Some("C:\\a"));
        assert_eq!(
            l.flags,
            [
                "VolumeIDAndLocalBasePath",
                "CommonNetworkRelativeLinkAndPathSuffix"
            ]
        );
    }
}
