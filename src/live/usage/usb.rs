//! USB devices that Windows remembers, their volumes and events. A value is
//! joined to a device only through an identifier that both sources name.
use super::Details;
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::file;
use crate::live::page::{Tab, tab};
use crate::live::reading::{self, Reading};
use crate::live::win::events::{self, Event};
use crate::live::win::{self, Device, Drive, Key, Root};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fmt::Write;

const MOUNTED: &str = r"SYSTEM\MountedDevices";
const POINTS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2";
const REG_BINARY: u32 = 3;
const GONE: u32 = 2;
const NO_CHANNEL: i32 = 15007;
const REMOTE: u32 = 4;
const MAX_EVENTS: usize = 4096;

pub const TABS: &[Tab] = &[
    tab(Spec {
        id: "usb",
        title: "USB devices",
        rows: "/tables/devices",
        key: &["/id"],
        fields: &[
            spec::text("Friendly Name", 198, "/name"),
            spec::text("Serial Number", 146, "/serial").or(Missing::NotApplicable),
            spec::utc("First Install", "/first_installed").or(Missing::NotCollected),
            spec::utc("Last Arrival", "/last_arrival").or(Missing::NotCollected),
            spec::utc("Last Removal", "/last_removal"),
            spec::text("Letter", 96, "/letter"),
            spec::text("Profile", 118, "/profile"),
            spec::text("Kind", 120, "/kind").hidden(),
            spec::yes("Connected", 90, "/connected").hidden(),
            spec::text("Device", 260, "/device").hidden(),
            spec::text("Instance ID", 420, "/id").hidden(),
            spec::text("Volume GUID", 300, "/volume").hidden(),
            spec::text("Issue", 240, "/issue").hidden(),
        ],
        sort: Some("-Last Arrival"),
    }),
    tab(Spec {
        id: "usb-events",
        title: "Events",
        rows: "/tables/events",
        key: &["/channel", "/record", "/id"],
        fields: &[
            spec::utc("Time", "/time"),
            spec::number("Event ID", 72, "/event_id"),
            spec::text("Channel", 264, "/channel"),
            spec::text("Event", 230, "/event"),
            spec::text("Device Name", 198, "/name"),
            spec::text("Matched By", 130, "/basis"),
            spec::text("Instance ID", 420, "/id").hidden(),
            spec::number("Record", 90, "/record").hidden(),
        ],
        sort: Some("-Time"),
    }),
    tab(Spec {
        id: "usb-volumes",
        title: "Volumes",
        rows: "/tables/volumes",
        key: &["/identifier", "/letter", "/volume"],
        fields: &[
            spec::text("Letter", 70, "/letter"),
            spec::text("Volume GUID", 300, "/volume"),
            spec::text("Device Name", 198, "/name").or(Missing::NotChecked),
            spec::text("Identified By", 150, "/kind"),
            spec::text("Label", 130, "/label").or(Missing::NotCollected),
            spec::text("Volume Serial", 100, "/serial").or(Missing::NotCollected),
            spec::text("File System", 90, "/system")
                .hidden()
                .or(Missing::NotCollected),
            spec::text("Identifier", 420, "/identifier").hidden(),
        ],
        sort: Some("Letter"),
    }),
];

/// Letters and volume names that share one identifier in MountedDevices.
#[derive(Default)]
struct Mount {
    letters: Vec<String>,
    volumes: Vec<String>,
    kind: &'static str,
    identifier: String,
    /// Instance ID in lower case, when the identifier is a device path.
    device: Option<String>,
}

/// `_??_USBSTOR#Disk&Ven_X#SERIAL&0#{class}` as an instance ID in lower case.
fn instance(text: &str) -> Option<String> {
    let at = text.find(r"_??_").or_else(|| text.find(r"\??\"))?;
    let mut parts = text[at + 4..].split('#');
    let id = [parts.next()?, parts.next()?, parts.next()?];
    id.iter()
        .all(|p| !p.is_empty())
        .then(|| id.join(r"\").to_lowercase())
}

fn is_guid(text: &str) -> bool {
    text.len() == 38
        && text.bytes().enumerate().all(|(i, b)| match i {
            0 => b == b'{',
            37 => b == b'}',
            9 | 14 | 19 | 24 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// What the bytes of an identifier are, as text.
fn identifier(data: &[u8]) -> (&'static str, String) {
    if let Some((signature, offset)) = data.split_first_chunk::<4>()
        && let Ok(offset) = <[u8; 8]>::try_from(offset)
    {
        let (signature, offset) = (u32::from_le_bytes(*signature), u64::from_le_bytes(offset));
        let text = format!("signature {signature:08X}, offset {offset}");
        return ("MBR disk signature", text);
    }
    if let Some(id) = data.strip_prefix(b"DMIO:ID:")
        && let Ok(b) = <[u8; 16]>::try_from(id)
    {
        return ("GPT partition", crate::lnk::header::guid(&b));
    }
    let units: Vec<u16> = data
        .as_chunks()
        .0
        .iter()
        .map(|b| u16::from_le_bytes(*b))
        .collect();
    match String::from_utf16(&units) {
        Ok(t) if instance(&t).is_some() => ("Device path", t.trim_end_matches('\0').into()),
        _ => {
            let mut out = String::new();
            for b in data.iter().take(64) {
                let _ = write!(out, "{b:02x}");
            }
            ("Unknown", out)
        }
    }
}

fn mounts(values: &[win::Value]) -> Vec<Mount> {
    let mut all: Vec<Mount> = Vec::new();
    let mut known: HashMap<&[u8], usize> = HashMap::new();
    for v in values {
        let letter = v.name.strip_prefix(r"\DosDevices\");
        let volume = v.name.strip_prefix(r"\??\Volume").filter(|g| is_guid(g));
        let letter = letter.filter(|l| l.len() == 2 && l.ends_with(':'));
        if (letter.is_none() && volume.is_none())
            || v.kind != REG_BINARY
            || v.data.len() != v.size as usize
            || v.data.iter().all(|b| *b == 0)
        {
            continue;
        }
        let at = *known.entry(&v.data).or_insert_with(|| {
            let (kind, identifier) = identifier(&v.data);
            let device = (kind == "Device path").then(|| instance(&identifier));
            all.push(Mount {
                kind,
                device: device.flatten(),
                identifier,
                ..Mount::default()
            });
            all.len() - 1
        });
        all[at].letters.extend(letter.map(str::to_uppercase));
        all[at].volumes.extend(volume.map(str::to_lowercase));
    }
    all
}

struct Sources {
    devices: Vec<Device>,
    portable: Vec<Device>,
    /// None when MountedDevices could not be read.
    mounts: Option<Vec<Mount>>,
    /// Volume GUIDs in the MountPoints2 key of each loaded profile.
    profiles: Vec<(String, HashSet<String>)>,
    every_profile: bool,
    drives: Vec<Drive>,
}

/// Windows makes up an identifier when the device reports no serial number.
/// Such an identifier has "&" as its second character.
fn generated(tail: &str) -> bool {
    tail.as_bytes().get(1) == Some(&b'&')
}

fn serial(id: &str) -> Option<&str> {
    let tail = id.rsplit('\\').next().filter(|t| !t.is_empty())?;
    if generated(tail) || !is_disk(id) {
        return Some(tail);
    }
    Some(tail.rsplit_once('&').map_or(tail, |(serial, _)| serial))
}

fn is_disk(id: &str) -> bool {
    id.get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(r"USBSTOR\"))
}

fn same(a: Option<&String>, b: &str) -> bool {
    a.is_some_and(|a| a.eq_ignore_ascii_case(b))
}

fn is_storage(d: &Device) -> bool {
    let service = d.service.as_ref();
    is_disk(&d.id) || same(service, "USBSTOR") || same(service, "UASPStor")
}

fn kind(d: &Device) -> String {
    if is_storage(d) {
        return "Storage".into();
    }
    let hub = d.service.as_deref().unwrap_or("").to_ascii_lowercase();
    match d.class.as_deref() {
        Some("WPD") => "Phone or player",
        Some("HIDClass" | "Keyboard" | "Mouse") => "Input device",
        Some("Net") => "Network adapter",
        Some("Image" | "Camera") => "Camera or scanner",
        Some("MEDIA" | "AudioEndpoint") => "Audio",
        Some("USB") if hub.starts_with("usbhub") => "Hub",
        Some("USB") => "USB controller or parent",
        Some(class) if !class.is_empty() => class,
        _ => return String::new(),
    }
    .into()
}

fn name(d: &Device) -> Option<&String> {
    d.friendly_name.as_ref().or(d.description.as_ref())
}

/// The USB entry behind each disk that reports its own serial number. It is
/// used only when a single one carries that number.
fn parents(devices: &[Device]) -> HashMap<usize, usize> {
    let mut by_serial: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, d) in devices.iter().enumerate() {
        if !is_disk(&d.id) && same(d.service.as_ref(), "USBSTOR") {
            let serial = serial(&d.id).filter(|s| !generated(s));
            let Some(serial) = serial else { continue };
            by_serial.entry(serial.to_lowercase()).or_default().push(i);
        }
    }
    let disks = devices.iter().enumerate().filter(|(_, d)| is_disk(&d.id));
    disks
        .filter_map(
            |(i, d)| match by_serial.get(&serial(&d.id)?.to_lowercase())?.as_slice() {
                [one] => Some((i, *one)),
                _ => None,
            },
        )
        .collect()
}

fn drive<'a>(drives: &'a [Drive], letters: &[String]) -> Option<&'a (String, String, u32)> {
    let here = |d: &&Drive| {
        let letter = d.letter.to_ascii_uppercase();
        d.kind != REMOTE && letters.iter().any(|l| l.starts_with(letter))
    };
    drives.iter().find(here)?.volume.as_ref().ok()
}

fn volume_serial(n: u32) -> String {
    format!("{:04X}-{:04X}", n >> 16, n & 0xffff)
}

fn state(name: &str) -> Value {
    json!({ "state": name })
}

/// Rows of the devices, and the row that each known identifier leads to.
fn rows(s: &Sources) -> (Vec<Value>, HashMap<String, usize>) {
    let parents = parents(&s.devices);
    let folded: HashSet<usize> = parents.values().copied().collect();
    let mut out = Vec::new();
    let mut ids = HashMap::new();
    for (i, d) in s.devices.iter().enumerate() {
        if folded.contains(&i) {
            continue;
        }
        let id = d.id.to_lowercase();
        ids.insert(id.clone(), out.len());
        let mut details = Details::default();
        let mut issue = None;
        if let Some(parent) = parents.get(&i).map(|p| &s.devices[*p]) {
            // Several disks of one card reader share their USB entry.
            ids.entry(parent.id.to_lowercase()).or_insert(out.len());
            details.add("USB Entry", parent.id.as_str());
        }
        let tail = serial(&d.id);
        if let Some(tail) = tail {
            let from = if generated(tail) {
                "made up by Windows, the device reports none"
            } else {
                "reported by the device"
            };
            details.add("Serial Number", format!("{tail}, {from}"));
        }
        let mounts: Vec<&Mount> = s
            .mounts
            .iter()
            .flatten()
            .filter(|m| m.device.as_ref() == Some(&id))
            .collect();
        let join = |of: fn(&Mount) -> &Vec<String>| -> Vec<String> {
            mounts.iter().flat_map(|m| of(m)).cloned().collect()
        };
        let (letters, volumes) = (join(|m| &m.letters), join(|m| &m.volumes));
        let unknown = if is_storage(d) {
            "not_checked"
        } else {
            "not_applicable"
        };
        let or_unknown = |all: &[String]| match all {
            _ if mounts.is_empty() => state(unknown),
            [] => Value::Null,
            all => all.join(", ").into(),
        };
        if volumes.len() > 1 {
            issue = Some("Several volume names for one device");
        }
        if !letters.is_empty() {
            let text = format!("{}, last assignment", letters.join(", "));
            details.add("Letter", text);
            if d.connected
                && let Some((label, system, serial)) = drive(&s.drives, &letters)
            {
                let label = if label.is_empty() { "No label" } else { label };
                let serial = volume_serial(*serial);
                details.add("Volume", format!("{label}, serial {serial}, {system}"));
            }
        }
        let users: Vec<&str> = s
            .profiles
            .iter()
            .filter(|(_, seen)| volumes.iter().any(|v| seen.contains(v)))
            .map(|(name, _)| name.as_str())
            .collect();
        let profile = match (volumes.is_empty(), users.is_empty()) {
            (true, _) => state(unknown),
            (_, false) => {
                let text = format!("{}, volume seen in the profile", users.join(", "));
                details.add("Profile", text);
                users.join(", ").into()
            }
            _ if s.every_profile => Value::Null,
            _ => state("not_checked"),
        };
        let portable = s.portable.iter();
        for p in portable.filter(|p| instance(&p.id).as_ref() == Some(&id)) {
            details.add("Portable Device Name", p.friendly_name.clone());
        }
        let time = |t: Option<u64>| t.map_or(Value::Null, reading::time);
        let removal = match d.last_removal {
            None if !d.connected => state("not_collected"),
            t => time(t),
        };
        if !d.connected && name(d).is_none() && d.first_installed.is_none() {
            issue = Some("Windows gave no properties of this device");
        }
        details.add("Description", d.description.clone());
        details.add("Manufacturer", d.manufacturer.clone());
        details.add("Service", d.service.clone());
        details.add("Class", d.class.clone());
        details.add("Location", d.location.clone());
        details.add("Last Install", time(d.installed));
        let device = d.id.split('\\').nth(1);
        out.push(json!({
            "id": d.id,
            "device": device,
            "name": name(d),
            "serial": tail,
            "first_installed": time(d.first_installed),
            "last_arrival": time(d.last_arrival),
            "last_removal": removal,
            "letter": or_unknown(&letters),
            "volume": or_unknown(&volumes),
            "profile": profile,
            "kind": kind(d),
            "connected": d.connected,
            "issue": issue,
            "details": details.0,
        }));
    }
    (out, ids)
}

fn volumes(s: &Sources, devices: &[Value], ids: &HashMap<String, usize>) -> Vec<Value> {
    let row = |m: &Mount| {
        let device = m.device.as_ref().and_then(|d| ids.get(d));
        let now = drive(&s.drives, &m.letters);
        json!({
            "letter": m.letters.join(", "),
            "volume": m.volumes.join(", "),
            "name": device.map(|i| &devices[*i]["name"]),
            "kind": m.kind,
            "identifier": m.identifier,
            "label": now.map(|n| &n.0),
            "serial": now.map(|n| volume_serial(n.2)),
            "system": now.map(|n| &n.1),
        })
    };
    s.mounts.iter().flatten().map(row).collect()
}

/// Channel, the events to read and what they say.
const CHANNELS: &[(&str, &[(u32, &str)])] = &[
    (
        "Microsoft-Windows-Partition/Diagnostic",
        &[(1006, "Disk came, changed or went")],
    ),
    (
        "Microsoft-Windows-Ntfs/Operational",
        &[(142, "Summary of volume space")],
    ),
    (
        "Microsoft-Windows-Kernel-PnP/Configuration",
        &[
            (400, "Device was configured"),
            (410, "Device was started"),
            (411, "Device had a problem starting"),
            (420, "Device was deleted"),
            (430, "Device needs further installation"),
        ],
    ),
];

/// Devices that an event names, by row, each once.
fn named(
    e: &Event,
    ids: &HashMap<String, usize>,
    guids: &HashMap<&str, usize>,
) -> Vec<(usize, &'static str)> {
    let mut out: Vec<(usize, &'static str)> = Vec::new();
    for text in &e.data {
        let text = text.trim().to_lowercase();
        let inner = instance(&text);
        let hit = ids.get(&text).or_else(|| ids.get(inner.as_ref()?));
        let hit = hit
            .map(|i| (*i, "Instance ID"))
            .or_else(|| Some((*guids.get(text.as_str())?, "Volume GUID")));
        out.extend(hit.filter(|h| !out.iter().any(|o| o.0 == h.0)));
    }
    out
}

fn linked(
    all: &[Event],
    names: &[(u32, &str)],
    devices: &[Value],
    ids: &HashMap<String, usize>,
    guids: &HashMap<&str, usize>,
) -> Vec<Value> {
    let row = |e: &Event, (at, basis): (usize, &str)| {
        json!({
            "time": reading::time(e.time),
            "event_id": e.event_id,
            "channel": e.channel,
            "event": names.iter().find(|n| n.0 == e.event_id).map(|n| n.1),
            "record": e.record,
            "basis": basis,
            "id": devices[at]["id"],
            "name": devices[at]["name"],
        })
    };
    all.iter()
        .flat_map(|e| named(e, ids, guids).into_iter().map(move |hit| row(e, hit)))
        .collect()
}

fn found(r: &mut Reading, enumerator: &str) -> Vec<Device> {
    let got = win::devices(enumerator).map_err(|n| format!("Configuration Manager error {n}"));
    r.take("devices", format!("{enumerator} devices"), got)
        .unwrap_or_default()
}

/// Volume GUIDs of each loaded profile, and the names of the others.
fn profiles(r: &mut Reading) -> (Vec<(String, HashSet<String>)>, Vec<String>) {
    let (mut seen, mut absent) = (Vec::new(), Vec::new());
    for u in file::users(r, "devices") {
        if let Err(GONE) = Key::open(Root::Users, &u.sid) {
            absent.push(u.name);
            continue;
        }
        let place = format!(r"{}\{POINTS}", u.sid);
        let keys = match Key::open(Root::Users, &place).and_then(|k| k.subkeys()) {
            Err(GONE) => Ok(Vec::new()),
            keys => keys,
        };
        let place = format!(r"HKU\{place}");
        match r.take("devices", place, keys.map_err(reading::windows)) {
            Some(keys) => {
                let guids = keys.into_iter().map(|k| k.name.to_lowercase());
                seen.push((u.name, guids.filter(|g| is_guid(g)).collect()));
            }
            None => absent.push(u.name),
        }
    }
    (seen, absent)
}

pub fn read(_: &str) -> Result<Value> {
    let mut r = Reading::new("usb");
    let mut devices = found(&mut r, "USBSTOR");
    devices.extend(found(&mut r, "USB"));
    let portable = found(&mut r, r"SWD\WPDBUSENUM");
    let values = Key::open(Root::LocalMachine, MOUNTED).and_then(|k| k.values());
    let values = r.take(
        "volumes",
        format!(r"HKLM\{MOUNTED}"),
        values.map_err(reading::windows),
    );
    let (profiles, absent) = profiles(&mut r);
    let s = Sources {
        devices,
        portable,
        mounts: values.as_deref().map(mounts),
        profiles,
        every_profile: absent.is_empty(),
        drives: win::drives(),
    };
    let (rows, ids) = rows(&s);
    let guids: HashMap<&str, usize> = s
        .mounts
        .iter()
        .flatten()
        .filter_map(|m| Some((ids.get(m.device.as_ref()?)?, m)))
        .flat_map(|(at, m)| m.volumes.iter().map(move |v| (v.as_str(), *at)))
        .collect();
    let mut seen = Vec::new();
    for (channel, names) in CHANNELS {
        let wanted: Vec<_> = names.iter().map(|n| format!("EventID={}", n.0)).collect();
        let query = format!("*[System[({})]]", wanted.join(" or "));
        let all = match events::newest(channel, &query, MAX_EVENTS, true) {
            Err(e) if e.raw_os_error() == Some(NO_CHANNEL) => {
                r.note("events", format!("This Windows has no channel {channel}."));
                continue;
            }
            all => all.map_err(|e| reading::io(&e)),
        };
        let Some(all) = r.take("events", *channel, all) else {
            continue;
        };
        if all.len() == MAX_EVENTS {
            let text = format!("Only the newest {MAX_EVENTS} events of {channel} were checked.");
            r.note("events", text);
        }
        seen.extend(linked(&all, names, &rows, &ids, &guids));
    }
    if !absent.is_empty() {
        let text = format!(
            "Profiles that are not loaded or not readable were not checked for volumes: {}.",
            absent.join(", ")
        );
        r.note("devices", text);
    }
    r.note(
        "devices",
        "The letter is known only for devices that Windows stores by their own name, usually removable media. A USB hard disk is stored by its disk signature or partition, so its letter is not checked.",
    );
    r.note(
        "events",
        "Only events that name the device or its volume are listed. A channel can be turned off or overwritten.",
    );
    r.table("volumes", volumes(&s, &rows, &ids));
    r.table("devices", rows);
    r.table("events", seen);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DISK: &str = r"USBSTOR\Disk&Ven_Example&Prod_Flash_64GB\LABUSB000417&0";
    const PARENT: &str = r"USB\VID_1234&PID_5678\LABUSB000417";
    const GUID: &str = "{0f1e2d3c-0000-1111-2222-333344445555}";
    const TIME: u64 = 134_421_480_000_000_000;

    fn device(id: &str, service: &str, class: &str) -> Device {
        Device {
            id: id.into(),
            friendly_name: Some(format!("Name of {id}")),
            service: Some(service.into()),
            class: Some(class.into()),
            last_arrival: Some(TIME),
            ..Device::default()
        }
    }
    fn value(name: &str, data: &[u8]) -> win::Value {
        win::Value {
            name: name.into(),
            kind: REG_BINARY,
            data: data.into(),
            size: data.len() as u32,
        }
    }
    fn sources() -> Sources {
        let path = format!(
            "_??_{}#{{53f56307-b6bf-11d0-94f2-00a0c91efb8b}}",
            DISK.replace('\\', "#")
        );
        let path: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mbr = [0x78, 0x56, 0x34, 0x12, 0, 0, 0x10, 0, 0, 0, 0, 0];
        let values = [
            value(r"\DosDevices\G:", &path),
            value(&format!(r"\??\Volume{GUID}"), &path),
            value(r"\DosDevices\C:", &mbr),
            value(r"\DosDevices\X:", &[0, 0]),
            value(r"\??\Volume{bad}", &path),
        ];
        let mut disk = device(DISK, "disk", "DiskDrive");
        disk.connected = true;
        Sources {
            devices: vec![
                disk,
                device(r"USBSTOR\Disk&Ven_Reader\7&2a1c90e4&0", "disk", "DiskDrive"),
                device(PARENT, "USBSTOR", "USB"),
                device(r"USB\VID_1&PID_2\EXP77A0113", "WUDFWpdMtp", "WPD"),
            ],
            portable: Vec::new(),
            mounts: Some(mounts(&values)),
            profiles: vec![("labtest".into(), HashSet::from([GUID.into()]))],
            every_profile: true,
            drives: vec![Drive {
                letter: 'G',
                kind: 2,
                volume: Ok(("LAB_DANE".into(), "exFAT".into(), 0x4c21_9a07)),
                space: Err(5),
            }],
        }
    }

    #[test]
    fn a_disk_gets_its_letter_volume_and_profile() {
        let s = sources();
        let (rows, ids) = rows(&s);
        // The USB entry of the first disk is part of its row.
        assert_eq!(rows.len(), 3);
        assert_eq!(ids[&PARENT.to_lowercase()], 0);
        let a = &rows[0];
        assert_eq!(a["serial"], "LABUSB000417");
        assert_eq!((&a["letter"], &a["volume"]), (&json!("G:"), &json!(GUID)));
        assert_eq!(a["profile"], "labtest");
        assert_eq!(a["last_removal"], Value::Null);
        let details = a["details"].to_string();
        assert!(details.contains("LAB_DANE, serial 4C21-9A07, exFAT"));
        assert!(details.contains("reported by the device"));
        let b = &rows[1];
        assert_eq!(b["serial"], "7&2a1c90e4&0");
        assert_eq!(b["letter"]["state"], "not_checked");
        assert_eq!(b["last_removal"]["state"], "not_collected");
        assert_eq!(rows[2]["letter"]["state"], "not_applicable");
        assert_eq!(rows[2]["kind"], "Phone or player");

        let v = volumes(&s, &rows, &ids);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0]["name"], a["name"]);
        assert_eq!(v[1]["identifier"], "signature 12345678, offset 1048576");
        assert_eq!(v[1]["name"], Value::Null);
    }

    #[test]
    fn events_need_the_exact_identifier() {
        let s = sources();
        let (rows, ids) = rows(&s);
        let guids = HashMap::from([(GUID, 0)]);
        let event = |data: &[&str]| Event {
            event_id: 1006,
            time: TIME,
            data: data.iter().map(|t| (*t).into()).collect(),
            ..Event::default()
        };
        let all = [
            event(&["4", PARENT, &GUID.to_uppercase()]),
            event(&[&GUID.to_uppercase()]),
            event(&["LABUSB000417", r"USB\VID_1234&PID_5678\LABUSB0004"]),
        ];
        let v = linked(&all, CHANNELS[0].1, &rows, &ids, &guids);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0]["basis"], "Instance ID");
        assert_eq!(v[0]["id"], DISK);
        assert_eq!(v[1]["basis"], "Volume GUID");
    }

    #[test]
    fn unread_mounts_are_not_shown_as_none() {
        let mut s = sources();
        s.mounts = None;
        let (rows, _) = rows(&s);
        assert_eq!(rows[0]["letter"]["state"], "not_checked");
        assert_eq!(rows[0]["profile"]["state"], "not_checked");
        assert_eq!(instance("żółw"), None);
        assert_eq!(instance(r"_??_USBSTOR#a"), None);
    }
}
