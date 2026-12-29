//! CommonNetworkRelativeLink ([MS-SHLLINK] 2.3.2), read as text (LNK-05).
//!
//! The share name, device name and provider type are taken from the bytes
//! of the copy only. Nothing here resolves a name, opens a share, maps a
//! drive or asks a network provider: the module has no file, network or
//! process access at all, which `no_io_in_parsers` checks in the source.
//! Offsets are checked like in LinkInfo: a field that points outside the
//! structure is named in the finding and not read.
//! Source: [MS-SHLLINK] 2.3.2, read on learn.microsoft.com on 19 December
//! 2026 (NetworkProviderType values from the same section). Windows writes
//! 0x00020000 (WNNC_NET_LANMAN) for SMB shares, a value the 2.3.2 list
//! leaves out; the five oldest WNNC_NET_* values come from winnetwk.h of
//! the Windows SDK (checked in ReactOS sdk/include/psdk/winnetwk.h on
//! 19 December 2026). Any other value is kept raw and reported as info.
use super::header::{Finding, u32_at};
use super::idlist::{Name, anomaly, info, name, name_findings};
use super::linkinfo::Offset;
use serde::Serialize;

/// Size of the structure without the optional Unicode offsets.
pub const HEADER_MIN: u32 = 0x14;
/// Size with NetNameOffsetUnicode and DeviceNameOffsetUnicode.
pub const HEADER_UNICODE: u32 = 0x1c;
pub const VALID_DEVICE: u32 = 1;
pub const VALID_NET_TYPE: u32 = 2;

#[derive(Serialize, PartialEq, Debug)]
pub struct Network {
    pub offset: u64,
    pub size: u32,
    pub flags_raw: String,
    pub flags: Vec<&'static str>,
    pub offsets: Vec<Offset>,
    pub provider_raw: u32,
    /// WNNC_NET_* name when ValidNetType is set and the value is known.
    pub provider: Option<&'static str>,
    /// Where the name comes from: "MS-SHLLINK 2.3.2" or "winnetwk.h".
    pub provider_source: Option<&'static str>,
    pub net_name: Option<Name>,
    pub device_name: Option<Name>,
    pub net_name_unicode: Option<Name>,
    pub device_name_unicode: Option<Name>,
    /// Share path as written in the shortcut, Unicode preferred. Text only:
    /// it was never resolved or opened.
    pub share: Option<String>,
    pub share_origin: Option<&'static str>,
    pub device: Option<String>,
    pub device_origin: Option<&'static str>,
}

const PROVIDERS: [(u32, &str); 41] = [
    (0x001a_0000, "WNNC_NET_AVID"),
    (0x001b_0000, "WNNC_NET_DOCUSPACE"),
    (0x001c_0000, "WNNC_NET_MANGOSOFT"),
    (0x001d_0000, "WNNC_NET_SERNET"),
    (0x001e_0000, "WNNC_NET_RIVERFRONT1"),
    (0x001f_0000, "WNNC_NET_RIVERFRONT2"),
    (0x0020_0000, "WNNC_NET_DECORB"),
    (0x0021_0000, "WNNC_NET_PROTSTOR"),
    (0x0022_0000, "WNNC_NET_FJ_REDIR"),
    (0x0023_0000, "WNNC_NET_DISTINCT"),
    (0x0024_0000, "WNNC_NET_TWINS"),
    (0x0025_0000, "WNNC_NET_RDR2SAMPLE"),
    (0x0026_0000, "WNNC_NET_CSC"),
    (0x0027_0000, "WNNC_NET_3IN1"),
    (0x0029_0000, "WNNC_NET_EXTENDNET"),
    (0x002a_0000, "WNNC_NET_STAC"),
    (0x002b_0000, "WNNC_NET_FOXBAT"),
    (0x002c_0000, "WNNC_NET_YAHOO"),
    (0x002d_0000, "WNNC_NET_EXIFS"),
    (0x002e_0000, "WNNC_NET_DAV"),
    (0x002f_0000, "WNNC_NET_KNOWARE"),
    (0x0030_0000, "WNNC_NET_OBJECT_DIRE"),
    (0x0031_0000, "WNNC_NET_MASFAX"),
    (0x0032_0000, "WNNC_NET_HOB_NFS"),
    (0x0033_0000, "WNNC_NET_SHIVA"),
    (0x0034_0000, "WNNC_NET_IBMAL"),
    (0x0035_0000, "WNNC_NET_LOCK"),
    (0x0036_0000, "WNNC_NET_TERMSRV"),
    (0x0037_0000, "WNNC_NET_SRT"),
    (0x0038_0000, "WNNC_NET_QUINCY"),
    (0x0039_0000, "WNNC_NET_OPENAFS"),
    (0x003a_0000, "WNNC_NET_AVID1"),
    (0x003b_0000, "WNNC_NET_DFS"),
    (0x003c_0000, "WNNC_NET_KWNP"),
    (0x003d_0000, "WNNC_NET_ZENWORKS"),
    (0x003e_0000, "WNNC_NET_DRIVEONWEB"),
    (0x003f_0000, "WNNC_NET_VMWARE"),
    (0x0040_0000, "WNNC_NET_RSFX"),
    (0x0041_0000, "WNNC_NET_MFILES"),
    (0x0042_0000, "WNNC_NET_MS_NFS"),
    (0x0043_0000, "WNNC_NET_GOOGLE"),
];

/// Values left out of the 2.3.2 list, from winnetwk.h.
const SDK_PROVIDERS: [(u32, &str); 5] = [
    (0x0001_0000, "WNNC_NET_MSNET"),
    (0x0002_0000, "WNNC_NET_LANMAN"),
    (0x0003_0000, "WNNC_NET_NETWARE"),
    (0x0004_0000, "WNNC_NET_VINES"),
    (0x0005_0000, "WNNC_NET_10NET"),
];

/// WNNC_NET_* name of a NetworkProviderType value and the source naming it.
pub fn provider_name(v: u32) -> Option<(&'static str, &'static str)> {
    let find = |t: &[(u32, &'static str)]| t.iter().find(|(k, _)| *k == v).map(|(_, n)| *n);
    find(&PROVIDERS)
        .map(|n| (n, "MS-SHLLINK 2.3.2"))
        .or_else(|| find(&SDK_PROVIDERS).map(|n| (n, "winnetwk.h")))
}

/// Reads the structure at `at`; `li_start`/`li_size` describe LinkInfo and
/// `end` is where the readable part of LinkInfo stops in the file. Returns
/// the structure, if its fixed fields could be read, and whether it was
/// read without loss.
pub fn parse(
    bytes: &[u8],
    at: usize,
    li_start: usize,
    li_size: u32,
    end: usize,
    f: &mut Vec<Finding>,
) -> (Option<Network>, bool) {
    if end - at < HEADER_MIN as usize {
        f.push(anomaly(
            "network_truncated",
            format!(
                "CommonNetworkRelativeLink at 0x{at:X}: {} B remain to the end of LinkInfo, too few for the fixed fields (0x14 B)",
                end - at
            ),
        ));
        return (None, false);
    }
    let mut ok = true;
    let size = u32_at(bytes, at);
    let flags = u32_at(bytes, at + 4);
    let net_off = u32_at(bytes, at + 8);
    let dev_off = u32_at(bytes, at + 12);
    let provider_raw = u32_at(bytes, at + 16);
    let mut n = Network {
        offset: at as u64,
        size,
        flags_raw: format!("0x{flags:08X}"),
        flags: Vec::new(),
        offsets: Vec::new(),
        provider_raw,
        provider: None,
        provider_source: None,
        net_name: None,
        device_name: None,
        net_name_unicode: None,
        device_name_unicode: None,
        share: None,
        share_origin: None,
        device: None,
        device_origin: None,
    };
    let valid_device = flags & VALID_DEVICE != 0;
    let valid_type = flags & VALID_NET_TYPE != 0;
    if valid_device {
        n.flags.push("ValidDevice");
    }
    if valid_type {
        n.flags.push("ValidNetType");
    }
    if flags & !3 != 0 {
        f.push(anomaly(
            "network_flags_undefined",
            format!(
                "CommonNetworkRelativeLinkFlags: bits 0x{:08X} not in [MS-SHLLINK] 2.3.2 are set but must be zero",
                flags & !3
            ),
        ));
    }
    if valid_type {
        if let Some((name, source)) = provider_name(provider_raw) {
            n.provider = Some(name);
            n.provider_source = Some(source);
        } else {
            f.push(info(
                "network_provider_unlisted",
                format!(
                    "NetworkProviderType = 0x{provider_raw:08X}: value unknown to [MS-SHLLINK] 2.3.2 and winnetwk.h; raw value kept, provider not guessed"
                ),
            ));
        }
    } else if provider_raw != 0 {
        f.push(info(
            "network_provider_ignored",
            format!(
                "NetworkProviderType = 0x{provider_raw:08X} with the ValidNetType flag off; value ignored"
            ),
        ));
    }
    if size < HEADER_MIN {
        f.push(anomaly(
            "network_size",
            format!(
                "CommonNetworkRelativeLinkSize = 0x{size:X}: must be at least 0x14; names not read"
            ),
        ));
        return (Some(n), false);
    }
    let rel = at - li_start;
    if rel as u64 + u64::from(size) > u64::from(li_size) {
        ok = false;
        f.push(anomaly(
            "network_outside",
            format!(
                "CommonNetworkRelativeLinkSize = 0x{size:X}: structure from 0x{rel:X} extends beyond LinkInfoSize 0x{li_size:X}"
            ),
        ));
    }
    let avail = (size as usize).min(end - at);
    let mut header = HEADER_MIN;
    let mut unicode = net_off > HEADER_MIN;
    if unicode {
        if avail < HEADER_UNICODE as usize {
            unicode = false;
            ok = false;
            f.push(anomaly(
                "network_truncated",
                format!(
                    "NetNameOffset = 0x{net_off:X} announces Unicode offsets, but the structure ends after {avail} B"
                ),
            ));
        } else {
            header = HEADER_UNICODE;
        }
    }
    let mut fields = vec![
        ("NetNameOffset", net_off, true),
        ("DeviceNameOffset", dev_off, valid_device),
    ];
    if unicode {
        fields.push(("NetNameOffsetUnicode", u32_at(bytes, at + 0x14), true));
        fields.push((
            "DeviceNameOffsetUnicode",
            u32_at(bytes, at + 0x18),
            valid_device,
        ));
    }
    for (field, value, used) in fields {
        let (state, file_offset) = if !used {
            if value != 0 {
                f.push(anomaly(
                    "network_offset_unexpected",
                    format!(
                        "{field} = 0x{value:X} with the ValidDevice flag off; must be zero, field not read"
                    ),
                ));
                ("unexpected", None)
            } else {
                ("unused", None)
            }
        } else if value < header || value >= size {
            ok = false;
            f.push(anomaly(
                "network_offset_outside",
                format!(
                    "{field} = 0x{value:X} points outside CommonNetworkRelativeLink (header 0x{header:X} B, size 0x{size:X} B); field not read"
                ),
            ));
            ("outside", None)
        } else if value as usize >= avail {
            ok = false;
            f.push(anomaly(
                "network_offset_beyond_file",
                format!(
                    "{field} = 0x{value:X} points past the end of the file (at 0x{:X}); field not read",
                    at as u64 + u64::from(value)
                ),
            ));
            ("beyond_file", None)
        } else {
            ("inside", Some(at as u64 + u64::from(value)))
        };
        n.offsets.push(Offset {
            field,
            value,
            file_offset,
            state,
        });
    }
    let vend = at + avail;
    let mut string = |field: &str, label: &str, wide: bool, f: &mut Vec<Finding>| {
        let o = n.offsets.iter().find(|o| o.field == field)?;
        let p = o.file_offset? as usize;
        let s = name(&bytes[p..vend], wide);
        name_findings(label, &s, f);
        ok &= s.terminated;
        Some(s)
    };
    let net_name = string("NetNameOffset", "NetName", false, f);
    let device_name = string("DeviceNameOffset", "DeviceName", false, f);
    let net_name_unicode = string("NetNameOffsetUnicode", "NetNameUnicode", true, f);
    let device_name_unicode = string("DeviceNameOffsetUnicode", "DeviceNameUnicode", true, f);
    let pick = |u: &Option<Name>, a: &Option<Name>, nu: &'static str, na: &'static str| match (u, a)
    {
        (Some(Name { text: Some(t), .. }), _) => (Some(t.clone()), Some(nu)),
        (_, Some(Name { text: Some(t), .. })) => (Some(t.clone()), Some(na)),
        _ => (None, None),
    };
    (n.share, n.share_origin) = pick(&net_name_unicode, &net_name, "NetNameUnicode", "NetName");
    (n.device, n.device_origin) = pick(
        &device_name_unicode,
        &device_name,
        "DeviceNameUnicode",
        "DeviceName",
    );
    n.net_name = net_name;
    n.device_name = device_name;
    n.net_name_unicode = net_name_unicode;
    n.device_name_unicode = device_name_unicode;
    (Some(n), ok)
}

/// Share path joined with CommonPathSuffix, the way the shell shows a
/// network target: one backslash between them, nothing added for an empty
/// suffix.
pub fn join(share: &str, suffix: &str) -> String {
    if suffix.is_empty() {
        share.to_string()
    } else if share.ends_with('\\') || suffix.starts_with('\\') {
        format!("{share}{suffix}")
    } else {
        format!("{share}\\{suffix}")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::lnk::linkinfo;

    fn utf16z(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    /// CommonNetworkRelativeLink as Windows writes it for a mapped drive.
    pub fn net(share: &str, device: Option<&str>, unicode: bool, provider: Option<u32>) -> Vec<u8> {
        let header: u32 = if unicode { 0x1c } else { 0x14 };
        let mut body = Vec::new();
        let net_off = header;
        body.extend_from_slice(share.as_bytes());
        body.push(0);
        let dev_off = device.map(|d| {
            let o = header + body.len() as u32;
            body.extend_from_slice(d.as_bytes());
            body.push(0);
            o
        });
        let mut uni = [0u32; 2];
        if unicode {
            uni[0] = header + body.len() as u32;
            body.extend(utf16z(share));
            if let Some(d) = device {
                uni[1] = header + body.len() as u32;
                body.extend(utf16z(d));
            }
        }
        let size = header + body.len() as u32;
        let flags = u32::from(device.is_some()) | if provider.is_some() { 2 } else { 0 };
        let mut b = Vec::new();
        for v in [
            size,
            flags,
            net_off,
            dev_off.unwrap_or(0),
            provider.unwrap_or(0),
        ] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        if unicode {
            b.extend_from_slice(&uni[0].to_le_bytes());
            b.extend_from_slice(&uni[1].to_le_bytes());
        }
        b.extend(body);
        b
    }

    /// LinkInfo with only CommonNetworkRelativeLink (flag B) and an ANSI
    /// CommonPathSuffix, as for a target on a share that is not mapped.
    pub fn link_info(netlink: &[u8], suffix: &str) -> Vec<u8> {
        let net_off: u32 = 0x1c;
        let suffix_off = net_off + netlink.len() as u32;
        let size = suffix_off + suffix.len() as u32 + 1;
        let mut b = Vec::new();
        for v in [size, 0x1c, 2, 0, 0, net_off, suffix_off] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(netlink);
        b.extend_from_slice(suffix.as_bytes());
        b.push(0);
        b
    }

    fn put(b: &mut [u8], o: usize, v: u32) {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn codes(l: &linkinfo::LinkInfo) -> Vec<&str> {
        l.findings.iter().map(|f| f.code).collect()
    }

    #[test]
    fn unc_share_is_text_only() {
        let b = link_info(
            &net("\\\\SERWER-LAB\\Dział", None, true, Some(0x0002_0000)),
            "raport.txt",
        );
        let l = linkinfo::parse(&b, 0);
        // The ANSI copy of "Dział" is UTF-8 here, so it is kept as bytes;
        // the Unicode copy wins.
        assert_eq!(codes(&l), ["name_ansi"]);
        assert_eq!(l.state, "complete");
        let n = l.network.as_ref().unwrap();
        assert_eq!(n.offset, 0x1c);
        assert_eq!(n.flags, ["ValidNetType"]);
        assert_eq!(n.provider, Some("WNNC_NET_LANMAN"));
        assert_eq!(n.provider_source, Some("winnetwk.h"));
        assert_eq!(n.share.as_deref(), Some("\\\\SERWER-LAB\\Dział"));
        assert_eq!(n.share_origin, Some("NetNameUnicode"));
        assert_eq!(n.device, None);
        assert_eq!(
            l.network_path.as_deref(),
            Some("\\\\SERWER-LAB\\Dział\\raport.txt")
        );
        assert_eq!(
            l.network_path_origin.as_deref(),
            Some("NetNameUnicode + CommonPathSuffix")
        );
        assert_eq!(l.local_path, None);
    }

    #[test]
    fn mapped_drive_with_device_and_known_provider() {
        let b = link_info(
            &net("\\\\srv\\share", Some("Z:"), false, Some(0x003b_0000)),
            "",
        );
        let l = linkinfo::parse(&b, 0);
        assert_eq!(l.state, "complete", "{:?}", l.findings);
        assert!(l.findings.is_empty(), "{:?}", l.findings);
        let n = l.network.unwrap();
        assert_eq!(n.flags, ["ValidDevice", "ValidNetType"]);
        assert_eq!(n.provider, Some("WNNC_NET_DFS"));
        assert_eq!(n.provider_source, Some("MS-SHLLINK 2.3.2"));
        assert_eq!(n.device.as_deref(), Some("Z:"));
        assert_eq!(n.device_origin, Some("DeviceName"));
        assert_eq!(n.offsets.len(), 2);
        assert_eq!(l.network_path.as_deref(), Some("\\\\srv\\share"));
    }

    #[test]
    fn offset_outside_names_the_field() {
        let good = net("\\\\s\\x", Some("Y:"), true, None);
        let size = good.len() as u32;
        for (pos, field, value) in [
            (8, "NetNameOffset", size + 4),
            (12, "DeviceNameOffset", 0x10),
            (0x14, "NetNameOffsetUnicode", size),
            (0x18, "DeviceNameOffsetUnicode", 0x04),
        ] {
            let mut n = good.clone();
            put(&mut n, pos, value);
            let l = linkinfo::parse(&link_info(&n, ""), 0);
            assert_eq!(l.state, "incomplete", "{field}");
            let net = l.network.as_ref().unwrap();
            let o = net.offsets.iter().find(|o| o.field == field).unwrap();
            assert_eq!(o.state, "outside", "{field}");
            let f: Vec<_> = l
                .findings
                .iter()
                .filter(|f| f.code == "network_offset_outside")
                .collect();
            assert_eq!(f.len(), 1, "{field}");
            assert!(
                f[0].text.starts_with(&format!("{field} = 0x{value:X}")),
                "{}",
                f[0].text
            );
        }
    }

    #[test]
    fn sizes_flags_and_truncation() {
        let good = net("\\\\s\\x", None, false, None);
        let mut n = good.clone();
        put(&mut n, 0, 0x10);
        let l = linkinfo::parse(&link_info(&n, ""), 0);
        assert_eq!(codes(&l), ["network_size"]);
        assert_eq!(l.network.unwrap().share, None);
        let mut n = good.clone();
        put(&mut n, 0, 0x400);
        let l = linkinfo::parse(&link_info(&n, ""), 0);
        assert!(codes(&l).contains(&"network_outside"));
        assert_eq!(l.state, "incomplete");
        let mut n = good.clone();
        put(&mut n, 4, 0x10);
        put(&mut n, 12, 0x14);
        put(&mut n, 16, 0x1234);
        let l = linkinfo::parse(&link_info(&n, ""), 0);
        assert_eq!(
            codes(&l),
            [
                "network_flags_undefined",
                "network_provider_ignored",
                "network_offset_unexpected"
            ]
        );
        assert_eq!(l.state, "complete");
        // Fixed fields cut by the end of LinkInfo.
        let b = link_info(&good, "");
        let mut cut = b[..0x1c + 0x10].to_vec();
        put(&mut cut, 0, 0x2c);
        put(&mut cut, 0x18, 0x2b);
        let l = linkinfo::parse(&cut, 0);
        assert_eq!(codes(&l), ["network_truncated"]);
        assert_eq!(l.network, None);
        // NetNameOffset above 0x14 announces Unicode offsets that do not fit.
        let mut n = vec![0u8; 0x18];
        put(&mut n, 0, 0x18);
        put(&mut n, 8, 0x16);
        let l = linkinfo::parse(&link_info(&n, ""), 0);
        assert!(codes(&l).contains(&"network_truncated"), "{:?}", codes(&l));
        // An unknown provider is kept raw, without a guess.
        let l = linkinfo::parse(
            &link_info(&net("\\\\s\\x", None, false, Some(0x0028_0000)), ""),
            0,
        );
        assert_eq!(codes(&l), ["network_provider_unlisted"]);
        let n = l.network.unwrap();
        assert_eq!((n.provider_raw, n.provider), (0x0028_0000, None));
    }

    #[test]
    fn ansi_share_keeps_bytes() {
        let mut n = net("\\\\s\\Dzial", None, false, None);
        let at = n.windows(5).position(|w| w == b"Dzial").unwrap();
        n[at + 3] = 0xb3; // ł in Windows-1250
        let l = linkinfo::parse(&link_info(&n, ""), 0);
        assert_eq!(codes(&l), ["name_ansi"]);
        let net = l.network.unwrap();
        assert_eq!(net.share, None);
        assert_eq!(net.net_name.unwrap().encoding, "ansi");
        assert_eq!(l.network_path, None);
    }

    #[test]
    fn join_rules() {
        assert_eq!(join("\\\\s\\x", ""), "\\\\s\\x");
        assert_eq!(join("\\\\s\\x", "a"), "\\\\s\\x\\a");
        assert_eq!(join("\\\\s\\x\\", "a"), "\\\\s\\x\\a");
        assert_eq!(
            provider_name(0x0043_0000),
            Some(("WNNC_NET_GOOGLE", "MS-SHLLINK 2.3.2"))
        );
        assert_eq!(
            provider_name(0x0001_0000),
            Some(("WNNC_NET_MSNET", "winnetwk.h"))
        );
        assert_eq!(provider_name(0x0028_0000), None);
    }

    /// LNK-05 criterion: a synthetic UNC path causes no network contact.
    /// No reader of the group has network or process access; the parsers
    /// have no file access either. Only `lnk::load` opens the copy of the
    /// shortcut (header.rs reads its metadata through it).
    #[test]
    fn no_io_in_parsers() {
        let net = [
            "std::net",
            "std::process",
            "Command::",
            "windows::",
            "WNet",
            "to_socket_addrs",
            "UdpSocket",
            "TcpStream",
        ];
        let fs = ["std::fs", "File::", "read_dir", "canonicalize"];
        for (file, src, files_too) in [
            ("mod.rs", include_str!("mod.rs"), false),
            ("header.rs", include_str!("header.rs"), false),
            ("idlist.rs", include_str!("idlist.rs"), true),
            ("linkinfo.rs", include_str!("linkinfo.rs"), true),
            ("netlink.rs", include_str!("netlink.rs"), true),
            ("strings.rs", include_str!("strings.rs"), true),
            ("codepage.rs", include_str!("codepage.rs"), true),
            ("extradata.rs", include_str!("extradata.rs"), true),
            ("paths.rs", include_str!("paths.rs"), true),
        ] {
            let code = src.split("#[cfg(test)]").next().unwrap();
            let fs: &[&str] = if files_too { &fs } else { &[] };
            for bad in net.iter().chain(fs) {
                assert!(!code.contains(bad), "{file} zawiera {bad}");
            }
        }
    }
}
