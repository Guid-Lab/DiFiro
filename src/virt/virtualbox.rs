//! Two bounded synthetic XML extracts and a VDI inventory. No path from XML is used for I/O.
use super::*;
use quick_xml::{Reader, events::Event};

pub(super) mod native;

pub(super) const SCOPE: &str = "difiro.virt-virtualbox-scope/1";
pub(super) const MAX_XML: usize = 65536;
const SETTINGS: &str = "1.20-windows";

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    disk_attachment: &'static str,
    scope_version: u32,
    scope: Source,
    index: Source,
    machine: Source,
    media: Source,
    index_version: String,
    machine_version: String,
    rows: [Link; 4],
    #[serde(skip_serializing_if = "Option::is_none")]
    prefix: Option<Prefix>,
    #[serde(skip_serializing_if = "Option::is_none")]
    controllers: Option<[Link; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    controller_vdi: Option<[Link; 2]>,
}

struct Settings {
    index_version: String,
    machine_version: String,
    rows: [Link; 4],
    images: Option<[String; 2]>,
    disk: String,
    catalog: String,
}

#[derive(Debug, Serialize)]
struct Prefix {
    path: String,
    sha256: String,
    file_bytes: usize,
    creation_offset: usize,
    modification_offset: usize,
    creation: String,
    modification: String,
    links: [Link; 2],
}

const SIZE: usize = 472;
const CREATE: usize = 392;
const MODIFY: usize = 408;

// Exact lab subset of VDICore.h 04248050. Reject any other bytes,
// including comments, parent IDs, allocation tables and guest contents.
fn identifiers(b: &[u8]) -> Result<(String, String)> {
    use crate::{
        evtx::{u32_at, u64_at},
        lnk::header::guid,
    };
    ensure(
        b.len() == SIZE
            && b[..64] == [0; 64]
            && u32_at(b, 64) == 0xbeda107f
            && u32_at(b, 68) == 0x10001
            && u32_at(b, 72) == 400
            && u32_at(b, 76) == 1
            && b[80..340] == [0; 260]
            && u32_at(b, 340) == 1 << 20
            && u32_at(b, 344) == 2 << 20
            && b[348..360] == [0; 12]
            && u32_at(b, 360) == 512
            && u32_at(b, 364) == 0
            && u64_at(b, 368) == 4 << 20
            && u32_at(b, 376) == 1 << 20
            && u32_at(b, 380) == 0
            && u32_at(b, 384) == 4
            && u32_at(b, 388) == 0
            && b[424..] == [0; 48],
        "VDI: a synthetic 472 B excerpt in format 1.1 is required",
    )?;
    let creation = guid(&b[CREATE..MODIFY]).to_ascii_lowercase();
    let modification = guid(&b[MODIFY..424]).to_ascii_lowercase();
    ensure(
        profile::guid(&creation) && profile::guid(&modification) && creation != modification,
        "VDI: two different nonzero UUIDs are required",
    )?;
    Ok((creation, modification))
}

const CREATION_ID: &str = "prefix:392..408";

impl Settings {
    // Compare the Image UUIDs directly. Two misses against the registry do
    // not imply that the identifiers agree with each other or the prefix.
    fn controller_links(&self, prefix: Option<&Prefix>) -> Option<[Link; 2]> {
        let [machine, snapshot] = self.images.as_ref()?;
        let (id, right, roles) = match prefix {
            None => (&self.disk, DISK_ID, ["machine-image", "snapshot-image"]),
            Some(p) => (&p.creation, CREATION_ID, ["machine-vdi", "snapshot-vdi"]),
        };
        Some([
            Link {
                kind: roles[0],
                left: "machine:/VirtualBox/Machine/Hardware/StorageControllers/StorageController/AttachedDevice/Image/@uuid",
                right,
                matches: machine == id,
            },
            Link {
                kind: roles[1],
                left: "machine:/VirtualBox/Machine/Snapshot/Hardware/StorageControllers/StorageController/AttachedDevice/Image/@uuid",
                right,
                matches: snapshot == id,
            },
        ])
    }
}

impl Prefix {
    fn read((path, pin): (&str, &str), settings: &Settings) -> Result<Self> {
        let bytes = storage::read(Path::new(path), SIZE)?;
        let sha256 = hash(&bytes);
        ensure(
            sha256.eq_ignore_ascii_case(pin),
            "VDI: different excerpt SHA-256",
        )?;
        let (creation, modification) = identifiers(&bytes)?;
        let left = CREATION_ID;
        Ok(Self {
            path: path.into(),
            sha256,
            file_bytes: bytes.len(),
            creation_offset: CREATE,
            modification_offset: MODIFY,
            links: [
                Link {
                    kind: "vdi-xml",
                    left,
                    right: DISK_ID,
                    matches: creation == settings.disk,
                },
                Link {
                    kind: "vdi-media",
                    left,
                    right: "media:2",
                    matches: creation == settings.catalog,
                },
            ],
            creation,
            modification,
        })
    }
}

#[derive(Debug, Serialize)]
struct Link {
    kind: &'static str,
    left: &'static str,
    right: &'static str,
    matches: bool,
}

// A deliberately small grammar. No namespace aliases, entity expansion or ignored subtrees.
#[derive(Clone, Copy)]
enum Layout {
    Compact,
    SnapshotFirst,
}

struct Xml<'a>(Reader<&'a [u8]>);
impl<'a> Xml<'a> {
    fn next(&mut self) -> Option<Event<'a>> {
        loop {
            let ev = self.0.read_event().ok()?;
            if !matches!(&ev, Event::Text(t) if t.iter().all(|c|matches!(c,b' '|b'\t'|b'\n'|b'\r')))
            {
                return Some(ev);
            }
        }
    }
    fn tag<const N: usize>(
        &mut self,
        expected: &str,
        empty: bool,
        keys: [&str; N],
    ) -> Option<[String; N]> {
        Self::tag_from(self.next()?, expected, empty, keys)
    }
    fn tag_from<const N: usize>(
        event: Event<'a>,
        expected: &str,
        empty: bool,
        keys: [&str; N],
    ) -> Option<[String; N]> {
        let tag = match event {
            Event::Start(s) if !empty => s,
            Event::Empty(s) if empty => s,
            _ => return None,
        };
        if tag.name().as_ref() != expected.as_bytes() {
            return None;
        }
        let mut attrs = BTreeMap::new();
        let mut rest = std::str::from_utf8(tag.attributes_raw()).ok()?;
        for a in tag.attributes() {
            let a = a.ok()?;
            let key = std::str::from_utf8(a.key.as_ref()).ok()?;
            let v = std::str::from_utf8(&a.value).ok()?;
            // Require whitespace between attributes, literal double-quoted values only.
            if !keys.contains(&key)
                || v.contains(['<', '&', '"'])
                || !rest.starts_with([' ', '\n', '\r', '\t'])
            {
                return None;
            }
            rest = rest
                .trim_start_matches([' ', '\n', '\r', '\t'])
                .strip_prefix(key)?
                .strip_prefix("=\"")?
                .strip_prefix(v)?
                .strip_prefix('"')?;
            if attrs.insert(key.to_owned(), v.to_owned()).is_some() {
                return None;
            }
        }
        if attrs.len() != N || !rest.trim_matches([' ', '\n', '\r', '\t']).is_empty() {
            return None;
        }
        Some(keys.map(|k| attrs.remove(k).expect("all requested keys checked")))
    }
    fn close(&mut self, name: &str) -> Option<()> {
        matches!(self.next()?,Event::End(e) if e.name().as_ref()==name.as_bytes()).then_some(())
    }
    fn open(text: &'a str) -> Option<(Self, String)> {
        if text.len() > MAX_XML
            || text.contains(['&', '\u{fffe}', '\u{ffff}'])
            || text
                .bytes()
                .any(|b| b < 32 && !matches!(b, b'\t' | b'\r' | b'\n'))
        {
            return None;
        }
        let mut xml = Self(Reader::from_str(text));
        let [ns, version] = xml.tag("VirtualBox", false, ["xmlns", "version"])?;
        (ns == "http://www.virtualbox.org/" && version == SETTINGS).then_some((xml, version))
    }
    // Strict projection: exactly one SATA device in each Hardware section.
    fn image(&mut self, start: Event<'a>, layout: Layout) -> Option<String> {
        Self::tag_from(start, "Hardware", false, [])?;
        self.tag("StorageControllers", false, [])?;
        let ([name, kind, count], [device, port, slot]) = match layout {
            Layout::Compact => (
                self.tag("StorageController", false, ["name", "type", "PortCount"])?,
                self.tag("AttachedDevice", false, ["type", "port", "device"])?,
            ),
            // Project the fields emitted for one Intel AHCI controller, instance zero.
            Layout::SnapshotFirst => {
                let [
                    name,
                    kind,
                    count,
                    cache,
                    boot,
                    master0,
                    slave0,
                    master1,
                    slave1,
                ] = self.tag(
                    "StorageController",
                    false,
                    [
                        "name",
                        "type",
                        "PortCount",
                        "useHostIOCache",
                        "Bootable",
                        "IDE0MasterEmulationPort",
                        "IDE0SlaveEmulationPort",
                        "IDE1MasterEmulationPort",
                        "IDE1SlaveEmulationPort",
                    ],
                )?;
                let [device, hot, port, slot] = self.tag(
                    "AttachedDevice",
                    false,
                    ["type", "hotpluggable", "port", "device"],
                )?;
                if [cache, boot, hot]
                    .iter()
                    .any(|v| !matches!(v.as_str(), "true" | "false"))
                    || [master0, slave0, master1, slave1] != ["0", "1", "2", "3"]
                {
                    return None;
                }
                ([name, kind, count], [device, port, slot])
            }
        };
        if name != "SATA"
            || kind != "AHCI"
            || count != "1"
            || device != "HardDisk"
            || port != "0"
            || slot != "0"
        {
            return None;
        }
        let [image] = self.tag("Image", true, ["uuid"])?;
        for tag in [
            "AttachedDevice",
            "StorageController",
            "StorageControllers",
            "Hardware",
        ] {
            self.close(tag)?;
        }
        uuid(&image)
    }
    fn finish(mut self) -> Option<()> {
        self.close("VirtualBox")?;
        matches!(self.next()?, Event::Eof).then_some(())
    }
}

fn uuid(s: &str) -> Option<String> {
    let id = s.strip_prefix('{')?.strip_suffix('}')?;
    profile::guid(id).then(|| id.to_ascii_lowercase())
}
fn label(s: &str, ext: &str) -> bool {
    s.strip_suffix(ext).is_some_and(|stem| {
        (1..=64).contains(&stem.len())
            && stem
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    })
}
fn valid_time(t: &str) -> bool {
    let b = t.as_bytes();
    if b.len() != 20
        || !b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'Z',
            _ => c.is_ascii_digit(),
        })
    {
        return false;
    }
    let two = |p: usize| (b[p] - b'0') * 10 + b[p + 1] - b'0';
    let year = u32::from(two(0)) * 100 + u32::from(two(2));
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let last = match two(5) {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + u8::from(leap),
        _ => return false,
    };
    year > 0 && (1..=last).contains(&two(8)) && two(11) < 24 && two(14) < 60 && two(17) < 60
}

const DISK_ID: &str = "machine:/VirtualBox/Machine/MediaRegistry/HardDisks/HardDisk/@uuid";

fn links(index: &str, machine: &str, media: &str, expected: &str) -> Option<Settings> {
    let (mut g, gv) = Xml::open(index)?;
    g.tag("Global", false, [])?;
    g.tag("MachineRegistry", false, [])?;
    let [entry, file] = g.tag("MachineEntry", true, ["uuid", "src"])?;
    g.close("MachineRegistry")?;
    g.close("Global")?;
    g.finish()?;
    let (mut m, mv) = Xml::open(machine)?;
    let [vm, name, os, current] = m.tag(
        "Machine",
        false,
        ["uuid", "name", "OSType", "currentSnapshot"],
    )?;
    m.tag("MediaRegistry", false, [])?;
    m.tag("HardDisks", false, [])?;
    let [disk, location, format] = m.tag("HardDisk", true, ["uuid", "location", "format"])?;
    m.close("HardDisks")?;
    m.close("MediaRegistry")?;
    let disk = uuid(&disk)?;
    let next = m.next()?;
    let fields = ["uuid", "name", "timeStamp"];
    let ([point, title, time], images) = if matches!(next, Event::Empty(_)) {
        (Xml::tag_from(next, "Snapshot", true, fields)?, None)
    } else if matches!(&next, Event::Start(s) if s.name().as_ref() == b"Snapshot") {
        // The 7.1.6 writer emits Snapshot before Machine/Hardware. Keep the
        // report in machine, snapshot order regardless of serialization order.
        let attrs = Xml::tag_from(next, "Snapshot", false, fields)?;
        let start = m.next()?;
        let snapshot_id = m.image(start, Layout::SnapshotFirst)?;
        m.close("Snapshot")?;
        let start = m.next()?;
        let machine_id = m.image(start, Layout::SnapshotFirst)?;
        (attrs, Some([machine_id, snapshot_id]))
    } else {
        let machine_id = m.image(next, Layout::Compact)?;
        let attrs = m.tag("Snapshot", false, fields)?;
        let start = m.next()?;
        let snapshot_id = m.image(start, Layout::Compact)?;
        m.close("Snapshot")?;
        (attrs, Some([machine_id, snapshot_id]))
    };
    m.close("Machine")?;
    m.finish()?;
    let mut lines = media.lines();
    if lines.next()? != "difiro.virt-vdi/1\tsynthetic" {
        return None;
    }
    let (vdi, id) = lines.next()?.split_once('\t')?;
    if lines.next().is_some()
        || !label(&file, ".vbox")
        || !label(vdi, ".vdi")
        || !label(&location, ".vdi")
        || format != "VDI"
        || !label(&name, "")
        || !label(&title, "")
        || os != "Other"
        || !valid_time(&time)
    {
        return None;
    }
    let [vm, point] = [uuid(&vm)?, uuid(&point)?];
    if vm == disk || disk == point || vm == point {
        return None;
    }
    let catalog = uuid(id)?;
    Some(Settings {
        index_version: gv,
        machine_version: mv,
        rows: [
            Link {
                kind: "file",
                left: "index:/VirtualBox/Global/MachineRegistry/MachineEntry/@src",
                right: "scope:2",
                matches: file == expected,
            },
            Link {
                kind: "machine",
                left: "index:/VirtualBox/Global/MachineRegistry/MachineEntry/@uuid",
                right: "machine:/VirtualBox/Machine/@uuid",
                matches: uuid(&entry)? == vm,
            },
            Link {
                kind: "disk",
                left: "machine:/VirtualBox/Machine/MediaRegistry/HardDisks/HardDisk/@location,@uuid,@format",
                right: "media:2",
                matches: catalog == disk && location == vdi,
            },
            Link {
                kind: "snapshot",
                left: "machine:/VirtualBox/Machine/@currentSnapshot",
                right: "machine:/VirtualBox/Machine/Snapshot/@uuid",
                matches: uuid(&current)? == point,
            },
        ],
        images,
        disk,
        catalog,
    })
}

pub(super) fn compare(
    index: Source,
    machine: Source,
    media: Source,
    scope: Source,
    input: Option<(&str, &str)>,
) -> Result<Report> {
    let mut lines = scope.tsv.lines();
    let scope_version = number::<u32>(header(&mut lines, SCOPE)?)?;
    let expected = lines.next().ok_or_else(invalid)?;
    ensure(
        scope_version > 0
            && lines.next().is_none()
            && label(expected, ".vbox")
            && Path::new(&machine.path)
                .file_name()
                .and_then(|s| s.to_str())
                == Some(expected),
        "VirtualBox copy label does not match",
    )?;
    let settings = links(&index.tsv, &machine.tsv, &media.tsv, expected).ok_or_else(invalid)?;
    let prefix = input.map(|v| Prefix::read(v, &settings)).transpose()?;
    let controllers = settings.controller_links(None);
    let controller_vdi = prefix
        .as_ref()
        .and_then(|p| settings.controller_links(Some(p)));
    Ok(Report {
        schema: if controller_vdi.is_some() {
            "difiro.virt-virtualbox/4"
        } else if controllers.is_some() {
            "difiro.virt-virtualbox/3"
        } else if prefix.is_some() {
            "difiro.virt-virtualbox/2"
        } else {
            "difiro.virt-virtualbox/1"
        },
        controllers,
        controller_vdi,
        prefix,
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        disk_attachment: "not_established",
        scope_version,
        scope,
        index,
        machine,
        media,
        index_version: settings.index_version,
        machine_version: settings.machine_version,
        rows: settings.rows,
    })
}
impl Report {
    pub(super) fn summary(&self) -> String {
        let mut lines = vec![
            format!(
                "VirtualBox · synthetic sample · scope v{} · XML {} / {}",
                self.scope_version, self.index_version, self.machine_version
            ),
            "Disk attachment and machine start unconfirmed.".into(),
        ];
        for (role, s) in [
            ("Registry", &self.index),
            ("Machine", &self.machine),
            ("VDI", &self.media),
            ("Range", &self.scope),
        ] {
            lines.push(format!("{role} · {} · SHA-256 {}", s.path, s.sha256))
        }
        if let Some(p) = &self.prefix {
            lines.push(format!(
                "VDI 1.1 excerpt · {} · {} B · SHA-256 {}",
                p.path, p.file_bytes, p.sha256
            ));
            lines.push(format!("Creation UUID (+{}) {} · modification UUID (+{}) {}. Only the creation UUID was compared.",p.creation_offset,p.creation,p.modification_offset,p.modification));
        }
        for r in self
            .rows
            .iter()
            .chain(self.controllers.iter().flatten())
            .chain(self.controller_vdi.iter().flatten())
            .chain(self.prefix.iter().flat_map(|p| &p.links))
        {
            lines.push(format!(
                "{} · {} · {} ↔ {}",
                r.kind,
                if r.matches { "match" } else { "discrepancy" },
                r.left,
                r.right
            ))
        }
        lines.join("\n")
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{
        evtx::sample::{dir, write},
        interface::virt_inventory,
    };
    const S: &str = include_str!("../../rules/virt/virtualbox.tsv");
    pub(in crate::virt) const I: &str = r#"<VirtualBox version="1.20-windows" xmlns="http://www.virtualbox.org/">
 <Global><MachineRegistry><MachineEntry uuid="{AAAAAAAA-2222-4333-8444-555555555555}" src="Lab.vbox"/></MachineRegistry></Global>
 </VirtualBox>"#;
    pub(in crate::virt) const M: &str = r#"<VirtualBox xmlns="http://www.virtualbox.org/" version="1.20-windows">
 <Machine uuid="{aaaaaaaa-2222-4333-8444-555555555555}" name="Lab" OSType="Other" currentSnapshot="{33333333-2222-4333-8444-555555555555}">
 <MediaRegistry><HardDisks><HardDisk uuid="{22222222-2222-4333-8444-555555555555}" location="Base.vdi" format="VDI"/></HardDisks></MediaRegistry>
 <Snapshot uuid="{33333333-2222-4333-8444-555555555555}" name="Point" timeStamp="2024-02-29T03:04:05Z"/>
 </Machine></VirtualBox>"#;
    pub(in crate::virt) const V: &str =
        "difiro.virt-vdi/1\tsynthetic\nBase.vdi\t{22222222-2222-4333-8444-555555555555}\n";
    fn controlled(live: &str, point: &str) -> String {
        let hw = |id: &str| {
            format!(
                r#"<Hardware><StorageControllers><StorageController name="SATA" type="AHCI" PortCount="1"><AttachedDevice type="HardDisk" port="0" device="0"><Image uuid="{{{id}-2222-4333-8444-555555555555}}"/></AttachedDevice></StorageController></StorageControllers></Hardware>"#
            )
        };
        M.replace("</MediaRegistry>", &format!("</MediaRegistry>{}", hw(live)))
            .replace("05Z\"/>", &format!("05Z\">{}</Snapshot>", hw(point)))
    }
    fn snapshot_first(live: &str, point: &str) -> String {
        let hardware = |id: &str| {
            format!(
                r#"<Hardware><StorageControllers>
            <StorageController name="SATA" type="AHCI" PortCount="1" useHostIOCache="false" Bootable="true" IDE0MasterEmulationPort="0" IDE0SlaveEmulationPort="1" IDE1MasterEmulationPort="2" IDE1SlaveEmulationPort="3">
            <AttachedDevice type="HardDisk" hotpluggable="false" port="0" device="0">
            <Image uuid="{{{id}-2222-4333-8444-555555555555}}"/>
            </AttachedDevice></StorageController></StorageControllers></Hardware>"#
            )
        };
        M.replace(
            "05Z\"/>",
            &format!("05Z\">{}</Snapshot>{}", hardware(point), hardware(live)),
        )
    }

    #[test]
    fn box_snapshot_first_roles() {
        for live in ["22222222", "99999999"] {
            for point in ["22222222", "99999999"] {
                let xml = snapshot_first(live, point);
                let old = links(I, &controlled(live, point), V, "Lab.vbox").unwrap();
                for mask in 0..8 {
                    let mut sample = xml.clone();
                    for (bit, field, before, after) in [
                        (1, "useHostIOCache", "false", "true"),
                        (2, "Bootable", "true", "false"),
                        (4, "hotpluggable", "false", "true"),
                    ] {
                        if mask & bit != 0 {
                            sample = sample.replacen(
                                &format!(r#"{field}="{before}""#),
                                &format!(r#"{field}="{after}""#),
                                1,
                            );
                        }
                    }
                    let parsed = links(I, &sample, V, "Lab.vbox").unwrap();
                    assert_eq!(parsed.images, old.images);
                    let [machine, snapshot] = parsed.controller_links(None).unwrap();
                    assert_eq!(machine.matches, live == "22222222");
                    assert_eq!(snapshot.matches, point == "22222222");
                }
            }
        }
    }

    #[test]
    fn box_snapshot_first_rejections() {
        let xml = snapshot_first("22222222", "99999999");
        for (attr, bad) in [
            (r#"useHostIOCache="false""#, r#"useHostIOCache="0""#),
            (r#"Bootable="true""#, r#"Bootable="True""#),
            (r#"hotpluggable="false""#, r#"hotpluggable="no""#),
            (
                r#"IDE0MasterEmulationPort="0""#,
                r#"IDE0MasterEmulationPort="1""#,
            ),
            (
                r#"IDE0SlaveEmulationPort="1""#,
                r#"IDE0SlaveEmulationPort="2""#,
            ),
            (
                r#"IDE1MasterEmulationPort="2""#,
                r#"IDE1MasterEmulationPort="3""#,
            ),
            (
                r#"IDE1SlaveEmulationPort="3""#,
                r#"IDE1SlaveEmulationPort="0""#,
            ),
        ] {
            assert_eq!(xml.matches(attr).count(), 2);
            for (at, _) in xml.match_indices(attr) {
                for replacement in ["", bad, &format!("{attr} {attr}")] {
                    let mut invalid = xml.clone();
                    invalid.replace_range(at..at + attr.len(), replacement);
                    assert!(links(I, &invalid, V, "Lab.vbox").is_none(), "{invalid}");
                }
            }
        }
        let (before, live) = xml.split_once("</Snapshot>").unwrap();
        let (head, snap) = before.split_once("<Snapshot ").unwrap();
        let (hardware, end) = live.split_once("</Machine>").unwrap();
        let reversed = format!("{head}{hardware}<Snapshot {snap}</Snapshot></Machine>{end}");
        for bad in [
            reversed,
            format!("{before}</Snapshot></Machine>{end}"),
            xml.replace("1.20-windows", "1.21-windows"),
            xml.replace("<AttachedDevice ", r#"<AttachedDevice extra="x" "#),
        ] {
            assert!(links(I, &bad, V, "Lab.vbox").is_none());
        }
    }

    #[test]
    fn box_controllers() {
        let ids = ["22222222", "99999999"];
        for mask in 0..16 {
            let m = controlled(ids[mask & 1], ids[(mask >> 1) & 1]);
            let m = m.replacen("22222222", ids[(mask >> 2) & 1], 1);
            let v = V.replace("22222222", ids[mask >> 3]);
            let result = links(I, &m, &v, "Lab.vbox").unwrap();
            let [a, b] = result.controller_links(None).unwrap();
            assert_eq!(a.matches, (mask & 1) == ((mask >> 2) & 1));
            assert_eq!(b.matches, ((mask >> 1) & 1) == ((mask >> 2) & 1));
            assert_eq!(result.rows[2].matches, (mask >> 3) == ((mask >> 2) & 1));
            assert!(!a.left.contains("/Snapshot/") && b.left.contains("/Snapshot/"));
            assert_eq!((a.right, b.right), (DISK_ID, DISK_ID));
        }
        assert!(links(I, M, V, "Lab.vbox").unwrap().images.is_none());
    }
    #[test]
    fn box_controller_rejections() {
        let m = controlled("22222222", "22222222");
        for (from, to) in [
            ("port=\"0\"", "port=\"1\""),
            ("device=\"0\"", "device=\"1\""),
            ("HardDisk\" port", "DVD\" port"),
            ("AHCI", "IDE"),
            ("SATA", "other"),
            ("PortCount=\"1\"", "PortCount=\"2\""),
            ("Image uuid=\"", "Image uuid=\"invalid"),
            (
                "Image uuid=\"{22222222-2222-4333-8444-555555555555}",
                "Image uuid=\"{00000000-0000-0000-0000-000000000000}",
            ),
            ("</AttachedDevice>", "<HostDrive/></AttachedDevice>"),
            ("<Image ", "<Image extra=\"x\" "),
            ("</Hardware>", "</Hardware><Hardware/>"),
            ("<Hardware>", "<Hardware xmlns=\"urn:x\">"),
        ] {
            let positions = m.match_indices(from).collect::<Vec<_>>();
            assert_eq!(positions.len(), 2);
            for (at, _) in positions {
                let mut bad = m.clone();
                bad.replace_range(at..at + from.len(), to);
                assert!(links(I, &bad, V, "Lab.vbox").is_none(), "{bad}");
            }
        }
        let hw = &m[m.find("<Hardware>").unwrap()..m.find("</Hardware>").unwrap() + 11];
        for bad in [
            m.replacen(hw, "", 1),
            M.replace("<Snapshot ", &format!("{hw}<Snapshot ")),
            m.replace(hw, ""),
        ] {
            assert!(links(I, &bad, V, "Lab.vbox").is_none());
        }
        for end in 0..m.len() {
            assert!(links(I, &m[..end], V, "Lab.vbox").is_none());
        }
    }
    #[test]
    fn box_links() {
        for bits in 0..16 {
            let mut i = I.to_owned();
            let mut m = M.to_owned();
            let mut v = V.to_owned();
            if bits & 1 != 0 {
                i = i.replace("Lab.", "Else.")
            }
            if bits & 2 != 0 {
                i = i.replace("AAAAAAAA", "11111111")
            }
            if bits & 4 != 0 {
                v = v.replace("22222222", "99999999")
            }
            if bits & 8 != 0 {
                m = m.replacen("33333333", "88888888", 1)
            }
            let Settings {
                index_version: gv,
                machine_version: mv,
                rows,
                ..
            } = links(&i, &m, &v, "Lab.vbox").unwrap();
            assert_eq!((gv.as_str(), mv.as_str()), (SETTINGS, SETTINGS));
            for (n, r) in rows.iter().enumerate() {
                assert_eq!(r.matches, bits & (1 << n) == 0)
            }
            assert_eq!(rows[2].right, "media:2");
        }
        assert!(
            !links(I, M, &V.replace("Base", "Else"), "Lab.vbox")
                .unwrap()
                .rows[2]
                .matches
        );
    }
    #[test]
    fn box_xml_rejections() {
        for bad in [
            M.replace("name=\"Lab\"", "name=\"Lab\" name=\"Lab\""),
            M.replace(" OSType", "OSType"),
            M.replace(" OSType", " extra=\"x\" OSType"),
            M.replace("Other", "&other;"),
            M.replace("Point", "&#65;"),
            M.replace("Point", "A<B"),
            M.replace("2024", "2100"),
            M.replace("03:04", "24:04"),
            M.replace("1.20", "1.21"),
            M.replace("http:", "https:"),
            M.replace("<Snapshot", "<Snapshot/><Snapshot"),
            M.replace("Base.vdi", "../Base.vdi"),
            M.replace("22222222", "33333333"),
            M.replace("aaaaaaaa", "?"),
            M.replace("</Machine>", ""),
            format!("{M}<more/>"),
            format!("<!DOCTYPE VirtualBox>{M}"),
            format!("{}{}", " ".repeat(MAX_XML), M),
            M.replace("<Machine ", "<Machine xmlns=\"x\" "),
            M.replace("MediaRegistry", "Registry"),
            M.replace("VDI", "VMDK"),
            M.replace("Lab", "A\u{b}B"),
        ] {
            assert!(links(I, &bad, V, "Lab.vbox").is_none(), "{bad}")
        }
        for pos in 0..I.len() {
            assert!(links(&I[..pos], M, V, "Lab.vbox").is_none())
        }
        for pos in 0..M.len() {
            assert!(links(I, &M[..pos], V, "Lab.vbox").is_none())
        }
    }
    #[test]
    fn box_catalog_rejections() {
        for bad in [
            format!("{V}{V}"),
            V.replace("synthetic", "other"),
            V.replace("Base", "path/Base"),
            V.replace("22222222", "x"),
            V.replace("Base", "Other").replace("22222222", "?"),
            V.replace(
                "22222222-2222-4333-8444-555555555555",
                "00000000-0000-0000-0000-000000000000",
            ),
        ] {
            assert!(links(I, M, &bad, "Lab.vbox").is_none())
        }
    }
    #[test]
    fn box_pins_and_report() {
        let root = dir("virt-virtualbox");
        let paths = [
            ("VirtualBox.xml", I),
            ("Lab.vbox", M),
            ("vdi.tsv", V),
            ("scope.tsv", S),
        ]
        .map(|(name, data)| write(&root, name, data.as_bytes()).display().to_string());
        let mut args = vec![
            "virt-inventory".into(),
            paths[..3].join("|"),
            [I, M, V].map(|t| hash(t.as_bytes())).join("|"),
            paths[3].clone(),
            hash(S.as_bytes()),
            "--html".into(),
            root.0.join("report.html").display().to_string(),
        ];
        let reply = virt_inventory(&args);
        assert_eq!(reply.code, 6);
        let html = std::fs::read_to_string(&args[6]).unwrap();
        assert!(html.contains("difiro.virt-virtualbox/1") && html.contains("media:2"));
        args[5] = "--check".into();
        args.push(reply.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        for (path, t) in paths.iter().zip([I, M, V, S]) {
            let changed = t.replace('\n', "\r\n");
            std::fs::write(path, &changed).unwrap();
            assert_eq!(virt_inventory(&args).code, 4);
            let mut alt = args.clone();
            for n in [2, 4] {
                alt[n] = alt[n].replace(&hash(t.as_bytes()), &hash(changed.as_bytes()))
            }
            assert_eq!(virt_inventory(&alt[..5]).code, 6);
            assert!(virt_inventory(&alt).report_error.is_some());
            std::fs::write(path, t).unwrap();
        }
        for bad in [
            S.replace("Lab", "Other"),
            S.replace("\t1", "\t0"),
            format!("{S}Lab.vbox\n"),
        ] {
            std::fs::write(&paths[3], &bad).unwrap();
            let mut alt = args.clone();
            alt[4] = hash(bad.as_bytes());
            assert_eq!(virt_inventory(&alt[..5]).code, 4);
        }
        std::fs::write(&paths[3], S).unwrap();
        let fake = html.replace("media:2", "media:3");
        std::fs::write(&args[6], &fake).unwrap();
        args[7] = hash(fake.as_bytes());
        assert!(virt_inventory(&args).report_error.is_some());
    }
    fn fixture() -> Vec<u8> {
        let mut b = vec![0; 472];
        for (i, n) in [
            (64, 0xbeda107fu32),
            (68, 65537),
            (72, 400),
            (76, 1),
            (340, 1048576),
            (344, 2097152),
            (360, 512),
            (368, 4194304),
            (376, 1048576),
            (384, 4),
        ] {
            b[i..i + 4].copy_from_slice(&n.to_le_bytes());
        }
        b[392..408].copy_from_slice(&[
            34, 34, 34, 34, 34, 34, 51, 67, 132, 68, 85, 85, 85, 85, 85, 85,
        ]);
        b[408..424].copy_from_slice(&[
            0x67, 0x45, 0x23, 0x01, 0xab, 0x89, 0xde, 0x4c, 0x8f, 0xed, 1, 0x23, 0x45, 0x67, 0x89,
            0xab,
        ]);
        b
    }
    // Pin the full Windows lab pages independently of the PowerShell reader.
    #[test]
    fn direct_batch_pages() {
        const LABEL: &str = "0.1.0-lab.369";
        const OUT: &str = r"C:\Users\labtest\lab-virt-24-42";
        let root = dir("virt-box-pages");
        let source = |path: &str, text: &str| Source {
            path: path.into(),
            sha256: hash(text.as_bytes()),
            tsv: text.into(),
        };
        let index = r#"<VirtualBox xmlns="http://www.virtualbox.org/" version="1.20-windows">
  <Global><MachineRegistry><MachineEntry uuid="{11111111-2222-4333-8444-555555555555}" src="Lab.vbox"/></MachineRegistry></Global>
</VirtualBox>"#.replace('\n',"\r\n");
        let catalog = V.replace("22222222-", "99999999-");
        let mut pages = Vec::new();
        for (live, point) in [
            ("22222222", "22222222"),
            ("22222222", "99999999"),
            ("99999999", "22222222"),
            ("99999999", "99999999"),
        ] {
            let xml = if live == point {
                controlled(live, point)
            } else {
                snapshot_first(live, point).replace("\n            ", "")
            };
            let xml = xml
                .replace("aaaaaaaa-", "11111111-")
                .replace("2024-02-29", "2026-01-02")
                .replace("\n <Machine ", "\n  <Machine ")
                .replace("\n <MediaRegistry>", "\n    <MediaRegistry>")
                .replace("\n <Snapshot ", "\n    <Snapshot ")
                .replace(
                    "\n </Machine></VirtualBox>",
                    "\n  </Machine>\n</VirtualBox>",
                )
                .replace('\n', "\r\n");
            for tag in ["match", "foreign", "swap"] {
                let mut b = fixture();
                match tag {
                    "foreign" => b[392..396].fill(0x99),
                    "swap" => b[392..424].rotate_left(16),
                    _ => {}
                }
                let path = write(&root, "header.bin", &b);
                let mut r = compare(
                    source(&format!(r"{OUT}\VirtualBox.xml"), &index),
                    source("Lab.vbox", &xml),
                    source(&format!(r"{OUT}\virt06-other.tsv"), &catalog),
                    source(r"D:\virt-virtualbox.tsv", S),
                    Some((path.to_str().unwrap(), &hash(&b))),
                )
                .unwrap();
                r.version = LABEL;
                r.machine.path =
                    r"C:\Users\labtest\virt06-0123456789abcdef0123456789abcdef\Lab.vbox".into();
                r.prefix.as_mut().unwrap().path = format!(r"{OUT}\virt06-{tag}.bin");
                let (page, _) = crate::report::derived_page(
                    &r,
                    "Virtualization and WSL",
                    r.state,
                    &r.summary(),
                    LABEL,
                )
                .unwrap();
                pages.push(hash(page.as_bytes()));
            }
        }
        assert_eq!(pages.len(), 12);
        assert_eq!(
            hash(pages.concat().as_bytes()),
            "ccf885c956d6bbe0dface1674f7e7cb970f5872156a488b8d385f92e032e7bc6"
        );
    }
    #[test]
    fn vdi_shape() {
        let mut b = fixture();
        let (created, modified) = identifiers(&b).unwrap();
        assert_eq!(created, "22222222-2222-4333-8444-555555555555");
        assert_eq!(modified, "01234567-89ab-4cde-8fed-0123456789ab");
        for n in 0..472 {
            assert!(identifiers(&b[..n]).is_err());
            if !(392..424).contains(&n) {
                b[n] ^= 1;
                assert!(identifiers(&b).is_err(), "offset {n}");
                b[n] ^= 1;
            }
        }
        b.push(0);
        assert!(identifiers(&b).is_err());
        for pos in [392, 408] {
            let mut empty = fixture();
            empty[pos..pos + 16].fill(0);
            assert!(identifiers(&empty).is_err());
        }
        let mut duplicate = fixture();
        duplicate.copy_within(392..408, 408);
        assert!(identifiers(&duplicate).is_err());
    }
    #[test]
    fn vdi_roles() {
        let root = dir("virt-vdi-roles");
        let mut b = fixture();
        for swapped in [false, true] {
            if swapped {
                b[392..424].rotate_left(16);
            }
            let path = write(&root, if swapped { "second.bin" } else { "first.bin" }, &b);
            for mask in 0..8 {
                let mut m = M.to_owned();
                let mut v = V.to_owned();
                if mask & 1 != 0 {
                    m = m.replace("22222222", "99999999");
                }
                if mask & 2 != 0 {
                    v = v.replace("22222222", "99999999");
                }
                if mask & 4 != 0 {
                    v = v.replace("Base.", "Else.");
                }
                let settings = links(I, &m, &v, "Lab.vbox").unwrap();
                let prefix = Prefix::read((path.to_str().unwrap(), &hash(&b)), &settings).unwrap();
                assert_eq!(prefix.links[0].matches, !swapped && mask & 1 == 0);
                assert_eq!(prefix.links[1].matches, !swapped && mask & 2 == 0);
                assert_eq!(settings.rows[2].matches, mask == 0 || mask == 3);
                assert!(settings.rows.iter().all(|l| l.kind == "disk" || l.matches));
            }
        }
    }
    #[test]
    fn controller_vdi_matrix() {
        let root = dir("virt-vdi-matrix");
        let ids = ["22222222", "99999999", "aaaaaaaa"];
        for i in 0..3 {
            let mut b = fixture();
            b[392..396].fill([0x22, 0x99, 0xaa][i]);
            let path = write(&root, &format!("header{i}.bin"), &b);
            for live in ids {
                for point in ids {
                    let m = controlled(live, point);
                    for catalog in ids {
                        let v = V.replace("22222222", catalog);
                        let settings = links(I, &m, &v, "Lab.vbox").unwrap();
                        let p =
                            Prefix::read((path.to_str().unwrap(), &hash(&b)), &settings).unwrap();
                        let direct = settings.controller_links(Some(&p)).unwrap();
                        let registry = settings.controller_links(None).unwrap();
                        for (j, image) in [live, point].into_iter().enumerate() {
                            assert_eq!(direct[j].matches, image == ids[i]);
                            assert_eq!(registry[j].matches, image == ids[0]);
                            assert_eq!(direct[j].left, registry[j].left);
                            assert_eq!(direct[j].right, "prefix:392..408");
                        }
                        assert_eq!(p.links[1].matches, ids[i] == catalog);
                    }
                }
            }
        }
    }

    #[test]
    fn controller_vdi_modification_only() {
        let root = dir("virt-vdi-modification");
        let mut b = fixture();
        b[392..424].rotate_left(16);
        let path = write(&root, "header.bin", &b);
        let m = controlled("22222222", "99999999").replace(
            "99999999-2222-4333-8444-555555555555",
            "01234567-89AB-4CDE-8FED-0123456789AB",
        );
        let settings = links(I, &m, V, "Lab.vbox").unwrap();
        let p = Prefix::read((path.to_str().unwrap(), &hash(&b)), &settings).unwrap();
        let [a, b] = settings.controller_links(Some(&p)).unwrap();
        assert!(!a.matches && b.matches);
        assert_eq!((a.kind, b.kind), ("machine-vdi", "snapshot-vdi"));
        assert!(
            links(I, M, V, "Lab.vbox")
                .unwrap()
                .controller_links(Some(&p))
                .is_none()
        );
    }

    #[test]
    fn controller_replay() {
        for make in [controlled, snapshot_first] {
            check_controller_replay(make);
        }
    }

    fn check_controller_replay(make: fn(&str, &str) -> String) {
        let m = make("22222222", "99999999");
        let root = dir("virt-controllers");
        let b = fixture();
        for with_prefix in [false, true] {
            let mut files = vec![
                ("VirtualBox.xml", I.as_bytes()),
                ("Lab.vbox", m.as_bytes()),
                ("vdi.tsv", V.as_bytes()),
            ];
            if with_prefix {
                files.push(("header.bin", &b));
            }
            let paths = files
                .iter()
                .map(|(name, data)| write(&root, name, data).display().to_string())
                .collect::<Vec<_>>();
            let mut args = vec![
                "virt-inventory".into(),
                paths.join("|"),
                files
                    .iter()
                    .map(|(_, data)| hash(data))
                    .collect::<Vec<_>>()
                    .join("|"),
                write(&root, "scope.tsv", S.as_bytes())
                    .display()
                    .to_string(),
                hash(S.as_bytes()),
                "--html".into(),
                root.0
                    .join(format!("controls-{with_prefix}.html"))
                    .display()
                    .to_string(),
            ];
            let reply = virt_inventory(&args);
            assert_eq!(reply.code, 6);
            let html = std::fs::read_to_string(&args[6]).unwrap();
            for marker in [
                if with_prefix {
                    "difiro.virt-virtualbox/4"
                } else {
                    "difiro.virt-virtualbox/3"
                },
                "machine-image · match",
                "snapshot-image · discrepancy",
                &hash(m.as_bytes()),
                DISK_ID,
            ] {
                assert!(html.contains(marker), "{marker}");
            }
            for marker in [
                "vdi-xml",
                "machine-vdi · match",
                "snapshot-vdi · discrepancy",
                "controller_vdi",
            ] {
                assert_eq!(html.contains(marker), with_prefix, "{marker}");
            }
            args[5] = "--check".into();
            args.push(reply.report_sha256.unwrap());
            assert_eq!(virt_inventory(&args).code, 6);
            let swapped = make("99999999", "22222222");
            std::fs::write(&paths[1], &swapped).unwrap();
            assert_eq!(virt_inventory(&args).code, 4);
            let mut changed = args.clone();
            changed[2] = args[2].replace(&hash(m.as_bytes()), &hash(swapped.as_bytes()));
            assert_eq!(virt_inventory(&changed[..5]).code, 6);
            assert!(virt_inventory(&changed).report_error.is_some());
            std::fs::write(&paths[1], &m).unwrap();
            let mut markers = vec!["snapshot-image", "/Snapshot/Hardware/", DISK_ID];
            if with_prefix {
                let mut other = b.clone();
                other[392..424].rotate_left(16);
                std::fs::write(&paths[3], &other).unwrap();
                assert_eq!(virt_inventory(&args).code, 4);
                let mut updated = args.clone();
                updated[2] = args[2].replace(&hash(&b), &hash(&other));
                assert_eq!(virt_inventory(&updated[..5]).code, 6);
                assert!(virt_inventory(&updated).report_error.is_some());
                std::fs::write(&paths[3], &b).unwrap();
                markers.extend(["machine-vdi", "snapshot-vdi", "controller_vdi", CREATION_ID]);
            }
            for marker in markers {
                let fake = html.replace(marker, "altered");
                assert_ne!(html, fake);
                std::fs::write(&args[6], &fake).unwrap();
                args[7] = hash(fake.as_bytes());
                assert!(virt_inventory(&args).report_error.is_some());
            }
        }
    }
    #[test]
    fn vdi_replay() {
        let root = dir("virt-vdi-report");
        let b = fixture();
        let inputs = [I.as_bytes(), M.as_bytes(), V.as_bytes(), &b, S.as_bytes()];
        let paths = [
            "VirtualBox.xml",
            "Lab.vbox",
            "media.tsv",
            "prefix.bin",
            "scope.tsv",
        ]
        .into_iter()
        .zip(inputs)
        .map(|(name, data)| write(&root, name, data).display().to_string())
        .collect::<Vec<_>>();
        let mut args = vec![
            "virt-inventory".into(),
            paths[..4].join("|"),
            inputs[..4]
                .iter()
                .map(|t| hash(t))
                .collect::<Vec<_>>()
                .join("|"),
            paths[4].clone(),
            hash(inputs[4]),
            "--html".into(),
            root.0.join("vdi.html").display().to_string(),
        ];
        assert!(Review::read_item(&args[1], &args[2], &args[3], &args[4], false).is_err());
        let reply = virt_inventory(&args);
        assert_eq!(reply.code, 6);
        let html = std::fs::read_to_string(&args[6]).unwrap();
        for marker in [
            "difiro.virt-virtualbox/2",
            "prefix:392..408",
            "vdi-xml",
            "vdi-media",
            "01234567-89ab-4cde-8fed-0123456789ab",
            &hash(&b),
        ] {
            assert!(html.contains(marker), "{marker}");
        }
        args[5] = "--check".into();
        args.push(reply.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        for (i, data) in inputs.iter().enumerate() {
            let mut changed = data.to_vec();
            match i {
                0 | 1 => changed.push(b' '),
                3 => changed[409] ^= 1,
                _ => changed.insert(data.len() - 1, b'\r'),
            }
            std::fs::write(&paths[i], &changed).unwrap();
            assert_eq!(virt_inventory(&args).code, 4);
            let mut alt = args.clone();
            let slot = if i == 4 { 4 } else { 2 };
            alt[slot] = alt[slot].replace(&hash(data), &hash(&changed));
            assert_eq!(virt_inventory(&alt[..5]).code, 6);
            assert!(virt_inventory(&alt).report_error.is_some());
            std::fs::write(&paths[i], data).unwrap();
        }
        let mut swapped = args.clone();
        swapped[1] = [&paths[0], &paths[1], &paths[3], &paths[2]]
            .map(String::as_str)
            .join("|");
        swapped[2] = [inputs[0], inputs[1], inputs[3], inputs[2]]
            .map(hash)
            .join("|");
        assert_eq!(virt_inventory(&swapped[..5]).code, 4);
        let fake = html.replace("prefix:392..408", "prefix:408..424");
        std::fs::write(&args[6], &fake).unwrap();
        args[7] = hash(fake.as_bytes());
        assert!(virt_inventory(&args).report_error.is_some());
    }
}
