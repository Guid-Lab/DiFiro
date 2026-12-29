//! UI-45. What the firmware tells about the computer (SMBIOS) and the TPM.
//! Serial numbers tie the evidence to one machine.
use super::reading::{Reading, windows};
use super::win::{Key, Root, firmware};
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use serde_json::{Value, json};

const T: &str = "hardware";
const DATA: &str = r"SYSTEM\CurrentControlSet\Services\mssmbios\Data";
const NOT_SUPPORTED: u32 = 50;

pub const HARDWARE: Spec = Spec {
    id: T,
    title: "Hardware",
    rows: "/tables/hardware",
    key: &["/part", "/handle", "/property"],
    fields: &[
        spec::text("Part", 150, "/part"),
        spec::text("Property", 190, "/property"),
        spec::text("Value", 380, "/value"),
        spec::text("Handle", 80, "/handle").or(Missing::NotApplicable),
        spec::text("Method", 230, "/method"),
    ],
    sort: None,
};

struct Structure<'a> {
    kind: u8,
    handle: u16,
    body: &'a [u8],
    strings: Vec<String>,
}

impl Structure<'_> {
    fn byte(&self, at: usize) -> Option<u8> {
        self.body.get(at).copied()
    }

    fn word(&self, at: usize) -> Option<u16> {
        let b = self.body.get(at..at + 2)?;
        Some(u16::from_le_bytes(b.try_into().ok()?))
    }

    fn long(&self, at: usize) -> Option<u32> {
        let b = self.body.get(at..at + 4)?;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    }

    /// The text whose number is at this place. Zero stands for no text.
    fn text(&self, at: usize) -> Option<String> {
        let n = usize::from(self.byte(at)?).checked_sub(1)?;
        self.strings.get(n).filter(|t| !t.is_empty()).cloned()
    }
}

/// The structures of a table and, if it ends too early, where.
fn structures(table: &[u8]) -> (Vec<Structure<'_>>, Option<usize>) {
    let mut out = Vec::new();
    let mut at = 0;
    while at < table.len() {
        let rest = &table[at..];
        let whole = rest.get(1).map_or(0, |n| usize::from(*n));
        let end = rest
            .get(whole..)
            .filter(|_| whole >= 4)
            .and_then(|t| t.windows(2).position(|w| w == [0, 0]));
        let Some(end) = end else {
            return (out, Some(at));
        };
        let strings = rest[whole..whole + end].split(|b| *b == 0);
        let strings = strings.map(|t| String::from_utf8_lossy(t).trim().to_owned());
        let one = Structure {
            kind: rest[0],
            handle: u16::from_le_bytes([rest[2], rest[3]]),
            body: &rest[..whole],
            strings: strings.collect(),
        };
        if one.kind == 127 {
            return (out, None);
        }
        out.push(one);
        at += whole + end + 2;
    }
    (out, None)
}

const NOT_SET: &str = "Not set";

fn uuid(s: &Structure) -> Option<String> {
    let b: &[u8; 16] = s.body.get(8..24)?.try_into().ok()?;
    if b.iter().all(|b| *b == 0) || b.iter().all(|b| *b == 0xff) {
        return Some(NOT_SET.into());
    }
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02X}")).collect::<String>();
    Some(format!(
        "{:08X}-{:04X}-{:04X}-{}-{}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        hex(&b[8..10]),
        hex(&b[10..]),
    ))
}

fn named(names: &[&str], n: u8) -> String {
    match names.get(usize::from(n)) {
        Some(name) if !name.is_empty() => (*name).into(),
        _ => format!("Type {n}"),
    }
}

fn wake_up(n: u8) -> String {
    const NAMES: &[&str] = &[
        "",
        "Other",
        "Unknown",
        "APM timer",
        "Modem ring",
        "Network",
        "Power switch",
        "PCI PME",
        "AC power restored",
    ];
    named(NAMES, n)
}

fn chassis(n: u8) -> String {
    const NAMES: &[&str] = &[
        "",
        "Other",
        "Unknown",
        "Desktop",
        "Low profile desktop",
        "Pizza box",
        "Mini tower",
        "Tower",
        "Portable",
        "Laptop",
        "Notebook",
        "Handheld",
        "Docking station",
        "All in one",
        "Sub notebook",
        "Space-saving",
        "Lunch box",
        "Main server chassis",
        "Expansion chassis",
        "Sub chassis",
        "Bus expansion chassis",
        "Peripheral chassis",
        "RAID chassis",
        "Rack mount chassis",
        "Sealed-case PC",
        "Multi-system chassis",
        "Compact PCI",
        "Advanced TCA",
        "Blade",
        "Blade enclosure",
        "Tablet",
        "Convertible",
        "Detachable",
        "IoT gateway",
        "Embedded PC",
        "Mini PC",
        "Stick PC",
    ];
    named(NAMES, n & 0x7f)
}

fn memory_type(n: u8) -> String {
    match n {
        1 => "Other",
        2 => "Unknown",
        3 => "DRAM",
        7 => "RAM",
        0x0f => "SDRAM",
        0x12 => "DDR",
        0x13 => "DDR2",
        0x18 => "DDR3",
        0x1a => "DDR4",
        0x1b => "LPDDR",
        0x1c => "LPDDR2",
        0x1d => "LPDDR3",
        0x1e => "LPDDR4",
        0x20 => "HBM",
        0x21 => "HBM2",
        0x22 => "DDR5",
        0x23 => "LPDDR5",
        n => return format!("Type {n}"),
    }
    .into()
}

fn memory_size(s: &Structure) -> Option<String> {
    let megabytes = match s.word(0x0c)? {
        0 => return Some("Empty slot".into()),
        0xffff => return Some("Unknown".into()),
        0x7fff => s.long(0x1c)? & 0x7fff_ffff,
        n if n & 0x8000 != 0 => return Some(format!("{} KB", n & 0x7fff)),
        n => n.into(),
    };
    Some(if megabytes % 1024 == 0 {
        format!("{} GB", megabytes / 1024)
    } else {
        format!("{megabytes} MB")
    })
}

/// A processor count that got a wider field in SMBIOS 3.0.
fn wide(s: &Structure, old: usize, new: usize) -> Option<String> {
    let n = match s.byte(old)? {
        0 => return None,
        0xff => s.word(new).unwrap_or(0xff),
        n => n.into(),
    };
    Some(n.to_string())
}

/// Whether a password is set. The password itself is not in the table.
fn setting(n: u8) -> String {
    ["Disabled", "Enabled", "Not implemented", "Unknown"][usize::from(n & 3)].into()
}

/// A virtual machine can get credentials in these texts. Only the name stays.
fn vendor_text(text: &str) -> String {
    let secret = text.to_ascii_lowercase().contains("credential");
    match text.split_once('=') {
        Some((name, _)) if secret => format!("{name}=<not shown>"),
        _ if secret => "<not shown>".into(),
        _ => text.into(),
    }
}

/// The name of the part and its known properties.
fn describe(s: &Structure) -> (&'static str, Vec<(String, Option<String>)>) {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    let mut add = |name: &str, value: Option<String>| out.push((name.into(), value));
    let flag = |at: usize, bit: u8| {
        s.byte(at)
            .map(|b| if b >> bit & 1 == 1 { "Yes" } else { "No" }.to_owned())
    };
    let speed = |at: usize, unit: &str| {
        let n = s.word(at).filter(|n| !matches!(n, 0 | 0xffff));
        n.map(|n| format!("{n} {unit}"))
    };
    let part = match s.kind {
        0 => {
            add("Vendor", s.text(4));
            add("Version", s.text(5));
            add("Release date", s.text(8));
            let release = |at: usize| {
                let (major, minor) = (s.byte(at)?, s.byte(at + 1)?);
                (major != 0xff && minor != 0xff).then(|| format!("{major}.{minor}"))
            };
            add("System BIOS release", release(0x14));
            add("Embedded controller release", release(0x16));
            add("UEFI supported", flag(0x13, 3));
            add("Reports a virtual machine", flag(0x13, 4));
            "BIOS"
        }
        1 => {
            add("Manufacturer", s.text(4));
            add("Product", s.text(5));
            add("Version", s.text(6));
            add("Serial number", s.text(7));
            add("UUID", uuid(s));
            add("SKU number", s.text(0x19));
            add("Family", s.text(0x1a));
            add("Started by", s.byte(0x18).map(wake_up));
            "System"
        }
        2 => {
            add("Manufacturer", s.text(4));
            add("Product", s.text(5));
            add("Version", s.text(6));
            add("Serial number", s.text(7));
            add("Asset tag", s.text(8));
            add("Location", s.text(0x0a));
            "Board"
        }
        3 => {
            add("Manufacturer", s.text(4));
            add("Type", s.byte(5).map(chassis));
            add("Version", s.text(6));
            add("Serial number", s.text(7));
            add("Asset tag", s.text(8));
            "Chassis"
        }
        4 => {
            add("Socket", s.text(4));
            if s.byte(0x18).is_some_and(|b| b & 0x40 == 0) {
                add("State", Some("Empty socket".into()));
            }
            add("Manufacturer", s.text(7));
            add("Version", s.text(0x10));
            let id = s.body.get(8..16).filter(|b| b.iter().any(|b| *b != 0));
            let id = id.map(|b| b.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>());
            add("Processor ID", id.map(|b| b.join(" ")));
            add("Cores", wide(s, 0x23, 0x2a));
            add("Threads", wide(s, 0x25, 0x2e));
            add("Serial number", s.text(0x20));
            add("Asset tag", s.text(0x21));
            add("Part number", s.text(0x22));
            "Processor"
        }
        11 | 12 => {
            let count = s.byte(4).unwrap_or(0).into();
            for (n, text) in s.strings.iter().take(count).enumerate() {
                let text = Some(vendor_text(text)).filter(|t| !t.is_empty());
                add(&format!("Text {}", n + 1), text);
            }
            if s.kind == 11 {
                "OEM Strings"
            } else {
                "Configuration Options"
            }
        }
        17 => {
            add("Slot", s.text(0x10));
            add("Bank", s.text(0x11));
            add("Size", memory_size(s));
            if s.word(0x0c) != Some(0) {
                add("Type", s.byte(0x12).map(memory_type));
                add("Speed", speed(0x15, "MT/s"));
                add("Manufacturer", s.text(0x17));
                add("Serial number", s.text(0x18));
                add("Asset tag", s.text(0x19));
                add("Part number", s.text(0x1a));
            }
            "Memory Device"
        }
        22 => {
            add("Location", s.text(4));
            add("Manufacturer", s.text(5));
            add("Manufactured", s.text(6));
            add("Serial number", s.text(7));
            add("Name", s.text(8));
            add("Design capacity", speed(0x0a, "mWh"));
            "Battery"
        }
        24 => {
            let of = |shift: u8| s.byte(4).map(|b| setting(b >> shift));
            add("Power-on password", of(6));
            add("Keyboard password", of(4));
            add("Administrator password", of(2));
            add("Front panel reset", of(0));
            "Firmware Security"
        }
        43 => {
            let vendor = s.body.get(4..8).map(String::from_utf8_lossy);
            let vendor = vendor.map(|v| v.trim_matches(['\0', ' ']).to_owned());
            add("Vendor", vendor.filter(|v| !v.is_empty()));
            let version = s.byte(8).zip(s.byte(9));
            add("Version", version.map(|(a, b)| format!("{a}.{b}")));
            add("Description", s.text(0x12));
            "TPM Device"
        }
        _ => "",
    };
    (part, out)
}

/// Rows of a table and what is wrong with it.
fn table(data: &[u8], method: &str) -> (Vec<Value>, Option<String>) {
    let Some((header, all)) = data.split_first_chunk::<8>() else {
        return (Vec::new(), Some("the table has no header".into()));
    };
    let size = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
    let mut problem =
        (size > all.len()).then(|| format!("the table has {} of {size} bytes", all.len()));
    let (parts, end) = structures(&all[..size.min(all.len())]);
    if let Some(at) = end {
        problem.get_or_insert(format!("the table is damaged at byte {at}"));
    }
    let mut rows = vec![json!({
        "part": "SMBIOS", "property": "Version", "method": method,
        "value": format!("{}.{}", header[1], header[2]),
    })];
    for s in &parts {
        let (part, values) = describe(s);
        for (property, value) in values {
            if let Some(mut value) = value {
                if method == KEPT && property == "UUID" && value == NOT_SET {
                    value = NOT_KEPT.into();
                }
                rows.push(json!({
                    "part": part, "property": property, "value": value, "method": method,
                    "handle": format!("0x{:04X}", s.handle),
                }));
            }
        }
    }
    (rows, problem)
}

const KEPT: &str = "Registry, mssmbios";
const NOT_KEPT: &str = "Not in the registry copy";

/// Windows before Vista has the function only in a few releases.
fn smbios() -> std::result::Result<(Vec<u8>, &'static str), u32> {
    let code = match firmware::smbios() {
        Ok(data) => return Ok((data, "GetSystemFirmwareTable")),
        Err(code) => code,
    };
    let kept = Key::open(Root::LocalMachine, DATA).and_then(|k| k.value("SMBiosData"));
    match kept {
        Ok(Some(v)) => Ok((v.data, KEPT)),
        _ => Err(code),
    }
}

pub fn fill(r: &mut Reading) {
    let mut rows = Vec::new();
    let got = smbios().map_err(|e| match e {
        NOT_SUPPORTED => "not available on this Windows".into(),
        e => windows(e),
    });
    if let Some((data, method)) = r.take(T, "SMBIOS table", got) {
        let (found, problem) = table(&data, method);
        rows = found;
        if rows.iter().any(|r| r["value"] == NOT_KEPT) {
            r.note(
                T,
                "This version of Windows gives only its copy of the table in the registry. \
                 The UUID in it is blank. Win32_ComputerSystemProduct can show it.",
            );
        }
        if let Some(problem) = problem {
            r.unread(T, "SMBIOS table", problem);
        }
    }
    let tpm = match firmware::tpm() {
        Ok(None) => Some("Not present".to_owned()),
        Ok(Some(1)) => Some("1.2".into()),
        Ok(Some(2)) => Some("2.0".into()),
        Ok(Some(n)) => Some(format!("Type {n}")),
        Err(NOT_SUPPORTED) => {
            r.note(T, "The TPM version is available from Windows 8.");
            None
        }
        Err(e) => {
            r.unread(T, "Tbsi_GetDeviceInfo", windows(e));
            None
        }
    };
    if let Some(tpm) = tpm {
        rows.push(json!({
            "part": "TPM", "property": "Version", "value": tpm, "method": "Tbsi_GetDeviceInfo",
        }));
    }
    r.note(
        T,
        "The manufacturer writes these texts. A serial number can be missing, \
         a placeholder or the same on many computers.",
    );
    r.table(T, rows);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(kind: u8, handle: u16, body: &[u8], strings: &[&str]) -> Vec<u8> {
        let mut out = vec![kind, body.len() as u8 + 4];
        out.extend(handle.to_le_bytes());
        out.extend(body);
        for s in strings {
            out.extend(s.as_bytes());
            out.push(0);
        }
        out.extend(if strings.is_empty() {
            &[0, 0][..]
        } else {
            &[0]
        });
        out
    }

    fn whole(parts: &[Vec<u8>]) -> Vec<u8> {
        let all = parts.concat();
        let mut out = vec![0, 2, 8, 0];
        out.extend((all.len() as u32).to_le_bytes());
        out.extend(all);
        out
    }

    fn value<'a>(rows: &'a [Value], part: &str, property: &str) -> Option<&'a str> {
        rows.iter()
            .find(|r| r["part"] == part && r["property"] == property)
            .and_then(|r| r["value"].as_str())
    }

    fn system() -> Vec<u8> {
        let mut body = vec![1, 2, 0, 3];
        body.extend((0x00..0x10).collect::<Vec<u8>>());
        body.extend([6, 0, 0]);
        part(1, 0x100, &body, &["Maker", "Model 1", " SN-1 "])
    }

    #[test]
    fn known_parts_are_read_with_their_texts() {
        let mut bios = vec![1, 2, 0, 0, 3];
        bios.resize(0x14, 0);
        bios[0x0f] = 0x18;
        bios[0x10] = 4;
        bios[0x11] = 7;
        bios[0x12] = 0xff;
        let mut memory = vec![0; 0x1c];
        memory[8..10].copy_from_slice(&0x7fffu16.to_le_bytes());
        memory[0x18..0x1c].copy_from_slice(&65_536u32.to_le_bytes());
        memory[0x0c] = 1;
        memory[0x0e] = 0x22;
        memory[0x11..0x13].copy_from_slice(&5600u16.to_le_bytes());
        memory[0x14] = 2;
        let data = whole(&[
            part(0, 0, &bios, &["Vendor", "1.0", "01/02/2026"]),
            system(),
            part(3, 0x300, &[0, 0x8a, 0, 1, 0], &["CH-7"]),
            part(17, 0x1100, &memory, &["DIMM 0", "M-5"]),
            part(17, 0x1101, &[0; 0x1c], &[]),
            part(24, 0x1800, &[0b0110_0100], &[]),
            part(200, 0xc800, &[1, 2, 3], &["unknown part"]),
            part(127, 0x7f00, &[], &[]),
            vec![0xee; 9],
        ]);
        let (rows, problem) = table(&data, "test");
        assert_eq!(problem, None);
        for (part, property, expected) in [
            ("SMBIOS", "Version", Some("2.8")),
            ("BIOS", "Release date", Some("01/02/2026")),
            ("BIOS", "System BIOS release", Some("4.7")),
            ("BIOS", "Embedded controller release", None),
            ("BIOS", "UEFI supported", Some("Yes")),
            ("BIOS", "Reports a virtual machine", Some("Yes")),
            ("System", "Serial number", Some("SN-1")),
            ("System", "Version", None),
            ("System", "Started by", Some("Power switch")),
            (
                "System",
                "UUID",
                Some("03020100-0504-0706-0809-0A0B0C0D0E0F"),
            ),
            ("Chassis", "Type", Some("Notebook")),
            ("Chassis", "Serial number", Some("CH-7")),
            ("Memory Device", "Size", Some("64 GB")),
            ("Memory Device", "Type", Some("DDR5")),
            ("Memory Device", "Speed", Some("5600 MT/s")),
            ("Memory Device", "Serial number", Some("M-5")),
            ("Firmware Security", "Power-on password", Some("Enabled")),
            (
                "Firmware Security",
                "Administrator password",
                Some("Enabled"),
            ),
            (
                "Firmware Security",
                "Keyboard password",
                Some("Not implemented"),
            ),
        ] {
            assert_eq!(value(&rows, part, property), expected, "{part} {property}");
        }
        let empty: Vec<_> = rows.iter().filter(|r| r["handle"] == "0x1101").collect();
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0]["value"], "Empty slot");
        assert!(!rows.iter().any(|r| r["handle"] == "0xC800"));
    }

    #[test]
    fn a_damaged_table_keeps_what_was_read_before() {
        let good = whole(&[system(), system()]);
        assert_eq!(table(&good, "").1, None);
        let one = system().len();
        for cut in 0..good.len() {
            let (rows, problem) = table(&good[..cut], "");
            assert!(problem.is_some(), "{cut}");
            assert_eq!(value(&rows, "System", "Product").is_some(), cut >= 8 + one);
        }
        let mut short = whole(&[system(), vec![1, 3, 0, 0, 0, 0]]);
        let (rows, problem) = table(&short, "");
        assert_eq!(
            problem.unwrap(),
            format!("the table is damaged at byte {one}")
        );
        assert!(value(&rows, "System", "Product").is_some());
        short[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(table(&short, "").1.unwrap().contains("of 4294967295 bytes"));
        for n in 0..=255u8 {
            table(&whole(&[part(n, 1, &[0xff; 3], &["x"])]), "");
            table(&whole(&[part(n, 1, &[0xff; 60], &[])]), "");
        }
    }

    #[test]
    fn sizes_and_identifiers_keep_their_special_values() {
        let read = |body: &[u8]| {
            let data = part(17, 1, body, &[]);
            memory_size(&structures(&data).0[0])
        };
        let mut body = [0; 0x1c];
        for (word, text) in [
            (0x0200u16, "512 MB"),
            (0x4000, "16 GB"),
            (0x8200, "512 KB"),
            (0xffff, "Unknown"),
            (0, "Empty slot"),
        ] {
            body[8..10].copy_from_slice(&word.to_le_bytes());
            assert_eq!(read(&body).as_deref(), Some(text));
        }
        for fill in [0, 0xff] {
            let data = part(1, 1, &[fill; 23], &[]);
            assert_eq!(uuid(&structures(&data).0[0]).as_deref(), Some(NOT_SET));
            for (method, text) in [(KEPT, NOT_KEPT), ("Test", NOT_SET)] {
                let rows = table(&whole(std::slice::from_ref(&data)), method).0;
                let row = rows.iter().find(|r| r["property"] == "UUID").unwrap();
                assert_eq!(row["value"], text);
            }
        }
        let mut cpu = [0; 0x2c];
        cpu[0x1f] = 0xff;
        cpu[0x26..0x28].copy_from_slice(&320u16.to_le_bytes());
        let data = part(4, 1, &cpu, &[]);
        let cpu = &structures(&data).0[0];
        assert_eq!(wide(cpu, 0x23, 0x2a).as_deref(), Some("320"));
        assert_eq!(wide(cpu, 0x25, 0x2e), None);
    }

    #[test]
    fn a_credential_for_a_virtual_machine_is_not_shown() {
        let made = "SYNTHETIC-7";
        let texts = [
            format!("io.systemd.credential:passwd.root={made}"),
            format!("Credential {made}"),
            "Default string".to_owned(),
        ];
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        let (rows, _) = table(&whole(&[part(11, 1, &[3], &texts)]), "");
        assert!(!format!("{rows:?}").contains(made));
        assert_eq!(
            value(&rows, "OEM Strings", "Text 1"),
            Some("io.systemd.credential:passwd.root=<not shown>")
        );
        assert_eq!(
            value(&rows, "OEM Strings", "Text 3"),
            Some("Default string")
        );
    }
}
