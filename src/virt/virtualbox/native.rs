//! Native VirtualBox copies: `VirtualBox.xml`, `.vbox` and VDI headers.
//! Layout: measured on VirtualBox 7.2.24 (settings 1.12 and 1.19, VDI 1.1).
//! Paths from XML are reported, never opened. Free text, extra data and
//! medium properties, which can hold an encrypted key store, are not copied.
use super::*;
use crate::{
    evtx::{u32_at, u64_at},
    lnk::header::guid as text_guid,
};
use std::collections::BTreeSet;

pub(in crate::virt) const SCOPE: &str = "difiro.virt-vbox-native-scope/1";
const NAMESPACE: &str = "http://www.virtualbox.org/";
const XML_LIMIT: usize = 4 << 20;
const DISK_LIMIT: usize = 80 << 20;
const DEPTH: usize = 256;
const NODES: usize = 50_000;

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    disk_binding: &'static str,
    scope: Source,
    scope_version: u32,
    indexes: Vec<Index>,
    machines: Vec<Machine>,
    disks: Vec<Vdi>,
    registrations: Vec<Registration>,
    rows: Vec<Link>,
    unreferenced_disks: Vec<usize>,
    matches: usize,
}

#[derive(Debug, Serialize)]
struct Copy {
    path: String,
    sha256: String,
    file_bytes: usize,
}

#[derive(Debug, Serialize)]
struct Index {
    #[serde(flatten)]
    copy: Copy,
    settings_version: String,
    entries: Vec<Entry>,
}

#[derive(Debug, Serialize)]
struct Entry {
    uuid: String,
    location: String,
}

#[derive(Debug, Serialize)]
struct Machine {
    #[serde(flatten)]
    copy: Copy,
    settings_version: String,
    uuid: String,
    name: String,
    os_type: String,
    last_state_change: Option<String>,
    /// VirtualBox writes these when the last session did not end normally.
    aborted: bool,
    saved_state: bool,
    current_snapshot: Option<String>,
    media: Vec<Medium>,
    snapshots: Vec<Snapshot>,
    hardware: Hardware,
}

/// One registered hard disk; nesting in XML gives the parent.
#[derive(Debug, Serialize)]
struct Medium {
    uuid: String,
    parent: Option<String>,
    location: String,
    format: String,
    encrypted: bool,
}

#[derive(Debug, Serialize)]
struct Snapshot {
    uuid: String,
    parent: Option<String>,
    name: String,
    time_utc: String,
    saved_state: bool,
    hardware: Hardware,
}

/// Settings, not proof that a network or a folder was used.
#[derive(Debug, Serialize)]
struct Hardware {
    hard_disks: Vec<Attached>,
    adapters: Vec<Adapter>,
    shared_folders: Vec<Folder>,
}

#[derive(Debug, Serialize)]
struct Attached {
    controller: String,
    port: u32,
    device: u32,
    uuid: String,
}

#[derive(Debug, Serialize)]
struct Adapter {
    slot: u32,
    enabled: bool,
    mac: String,
    mode: &'static str,
    network: Option<String>,
}

#[derive(Debug, Serialize)]
struct Folder {
    name: String,
    host_path: String,
    writable: bool,
    auto_mount: bool,
}

#[derive(Debug, Serialize)]
struct Vdi {
    #[serde(flatten)]
    copy: Copy,
    kind: &'static str,
    virtual_bytes: u64,
    block_size: u32,
    blocks: u32,
    allocated_blocks: u32,
    creation: String,
    modification: String,
    parent_creation: Option<String>,
    parent_modification: Option<String>,
}

#[derive(Debug, Serialize)]
struct Registration {
    machine: String,
    index: usize,
    machine_index: Option<usize>,
    location: String,
    reason: &'static str,
}

#[derive(Debug, Serialize, Clone)]
struct Link {
    machine: String,
    machine_index: usize,
    /// Empty for the present state of the machine.
    snapshot: String,
    controller: String,
    disk: String,
    disk_chain: Vec<usize>,
    reason: &'static str,
}

fn bad() -> Error {
    Error::Invalid("Invalid or unsupported VirtualBox file".into())
}

#[derive(Debug, Default)]
struct Node {
    name: String,
    attributes: Vec<(String, String)>,
    children: Vec<Node>,
}

impl Node {
    fn get(&self, key: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
    fn need(&self, key: &str) -> Result<&str> {
        self.get(key).ok_or_else(bad)
    }
    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Self> {
        self.children.iter().filter(move |n| n.name == name)
    }
    /// At most one child; a second one would leave the choice to the reader.
    fn one(&self, name: &str) -> Result<Option<&Self>> {
        let mut found = self.children.iter().filter(|n| n.name == name);
        let first = found.next();
        ensure(
            found.next().is_none(),
            "VirtualBox: repeated settings element",
        )?;
        Ok(first)
    }
    fn text(&self, key: &str) -> Result<String> {
        bounded(self.need(key)?)
    }
    fn id(&self, key: &str) -> Result<String> {
        uuid(self.need(key)?).ok_or_else(bad)
    }
    fn flag(&self, key: &str) -> Result<bool> {
        match self.get(key) {
            None | Some("false" | "0") => Ok(false),
            Some("true" | "1") => Ok(true),
            Some(_) => Err(bad()),
        }
    }
}

fn bounded(s: &str) -> Result<String> {
    ensure(
        s.len() <= 4096 && !s.chars().any(char::is_control),
        "VirtualBox: disallowed attribute text",
    )?;
    Ok(s.into())
}

fn element(e: &quick_xml::events::BytesStart) -> Option<Node> {
    let name = std::str::from_utf8(e.name().as_ref()).ok()?.to_owned();
    let mut attributes = Vec::new();
    // Duplicate names are refused by the reader itself.
    for a in e.attributes() {
        let a = a.ok()?;
        let key = std::str::from_utf8(a.key.as_ref()).ok()?.to_owned();
        let raw = std::str::from_utf8(&a.value).ok()?;
        attributes.push((key, quick_xml::escape::unescape(raw).ok()?.into_owned()));
    }
    Some(Node {
        name,
        attributes,
        children: vec![],
    })
}

/// The whole tree, with no DTD, no external entity and no processing
/// instruction. A cut file ends with an open element and is refused.
fn tree(bytes: &[u8]) -> Option<Node> {
    if bytes.len() > XML_LIMIT {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let mut reader = Reader::from_str(text.strip_prefix('\u{feff}').unwrap_or(text));
    let mut open: Vec<Node> = Vec::new();
    let mut root = None;
    let mut nodes = 0;
    loop {
        let event = reader.read_event().ok()?;
        let done = match event {
            Event::Start(ref e) | Event::Empty(ref e) => {
                nodes += 1;
                if root.is_some() || nodes > NODES || open.len() >= DEPTH {
                    return None;
                }
                let node = element(e)?;
                if matches!(event, Event::Start(_)) {
                    open.push(node);
                    continue;
                }
                node
            }
            Event::End(_) => open.pop()?,
            Event::Eof => break,
            Event::Decl(_) | Event::Comment(_) => continue,
            // Free text such as a machine description is not copied.
            Event::Text(ref t) => {
                if open.is_empty() && !t.iter().all(u8::is_ascii_whitespace) {
                    return None;
                }
                continue;
            }
            Event::GeneralRef(_) | Event::CData(_) if !open.is_empty() => continue,
            _ => return None,
        };
        match open.last_mut() {
            Some(parent) => parent.children.push(done),
            None => root = Some(done),
        }
    }
    root.filter(|_| open.is_empty())
}

fn settings(root: &Node) -> Result<String> {
    let version = root.need("version")?;
    let (number, platform) = version.split_once('-').ok_or_else(bad)?;
    ensure(
        root.name == "VirtualBox"
            && root.need("xmlns")? == NAMESPACE
            && number.strip_prefix("1.").is_some_and(|n| {
                (1..=3).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit())
            })
            && matches!(
                platform,
                "windows" | "linux" | "macosx" | "solaris" | "freebsd"
            ),
        "VirtualBox: unsupported settings version",
    )?;
    Ok(version.into())
}

fn media(node: &Node, parent: Option<&str>, out: &mut Vec<Medium>) -> Result<()> {
    for d in node.all("HardDisk") {
        let id = d.id("uuid")?;
        out.push(Medium {
            uuid: id.clone(),
            parent: parent.map(Into::into),
            location: d.text("location")?,
            format: d.text("format")?,
            encrypted: d
                .all("Property")
                .any(|p| p.get("name").is_some_and(|n| n.starts_with("CRYPT/"))),
        });
        media(d, Some(&id), out)?;
    }
    Ok(())
}

fn slot(node: &Node, key: &str) -> Result<u32> {
    node.need(key)?.parse().map_err(|_| bad())
}

impl Hardware {
    fn read(node: &Node) -> Result<Self> {
        let mut hard_disks = Vec::new();
        // Settings before 1.19 may keep controllers beside the hardware.
        let own = node
            .one("Hardware")?
            .and_then(|h| h.one("StorageControllers").transpose())
            .transpose()?;
        let old = node.one("StorageControllers")?;
        for c in [own, old]
            .into_iter()
            .flatten()
            .flat_map(|n| n.all("StorageController"))
        {
            for a in c
                .all("AttachedDevice")
                .filter(|a| a.get("type") == Some("HardDisk"))
            {
                let image = a.one("Image")?.ok_or_else(bad)?;
                hard_disks.push(Attached {
                    controller: c.text("name")?,
                    port: slot(a, "port")?,
                    device: slot(a, "device")?,
                    uuid: image.id("uuid")?,
                });
            }
        }
        let hardware = node.one("Hardware")?.ok_or_else(bad)?;
        let mut adapters = Vec::new();
        if let Some(network) = hardware.one("Network")? {
            for a in network.all("Adapter") {
                adapters.push(Adapter::read(a)?);
            }
        }
        let mut shared_folders = Vec::new();
        if let Some(folders) = hardware.one("SharedFolders")? {
            for f in folders.all("SharedFolder") {
                shared_folders.push(Folder {
                    name: f.text("name")?,
                    host_path: f.text("hostPath")?,
                    writable: f.flag("writable")?,
                    auto_mount: f.flag("autoMount")?,
                });
            }
        }
        Ok(Self {
            hard_disks,
            adapters,
            shared_folders,
        })
    }
}

impl Adapter {
    fn read(node: &Node) -> Result<Self> {
        let mut mode = ("none", None);
        for n in &node.children {
            let (name, key) = match n.name.as_str() {
                "NAT" => ("nat", ""),
                "NATNetwork" => ("nat_network", "name"),
                "BridgedInterface" => ("bridged", "name"),
                "HostOnlyInterface" => ("host_only", "name"),
                "HostOnlyNetwork" => ("host_only_network", "name"),
                "InternalNetwork" => ("internal", "name"),
                "GenericInterface" => ("generic", "driver"),
                "CloudNetwork" => ("cloud", "name"),
                // Settings of modes that are not selected.
                _ => continue,
            };
            ensure(mode.0 == "none", "VirtualBox: two modes on one adapter")?;
            mode = (name, n.get(key).map(bounded).transpose()?);
        }
        Ok(Self {
            slot: slot(node, "slot")?,
            enabled: node.flag("enabled")?,
            mac: node
                .get("MACAddress")
                .map(bounded)
                .transpose()?
                .unwrap_or_default(),
            mode: mode.0,
            network: mode.1,
        })
    }
}

fn time(node: &Node, key: &str) -> Result<String> {
    let t = node.need(key)?;
    ensure(valid_time(t), "VirtualBox: invalid UTC time")?;
    Ok(t.into())
}

fn snapshots(node: &Node, parent: Option<&str>, out: &mut Vec<Snapshot>) -> Result<()> {
    for s in node.all("Snapshot") {
        let id = s.id("uuid")?;
        out.push(Snapshot {
            uuid: id.clone(),
            parent: parent.map(Into::into),
            name: s.text("name")?,
            time_utc: time(s, "timeStamp")?,
            saved_state: s.get("stateFile").is_some(),
            hardware: Hardware::read(s)?,
        });
        if let Some(children) = s.one("Snapshots")? {
            snapshots(children, Some(&id), out)?;
        }
    }
    Ok(())
}

fn unique<'a>(ids: impl Iterator<Item = &'a String>) -> bool {
    let mut seen = BTreeSet::new();
    ids.into_iter().all(|id| seen.insert(id))
}

impl Machine {
    fn read(node: &Node, copy: Copy, settings_version: String) -> Result<Self> {
        let mut list = Vec::new();
        if let Some(disks) = node
            .one("MediaRegistry")?
            .and_then(|m| m.one("HardDisks").transpose())
            .transpose()?
        {
            media(disks, None, &mut list)?;
        }
        let mut points = Vec::new();
        ensure(
            node.all("Snapshot").count() <= 1,
            "VirtualBox: repeated settings element",
        )?;
        snapshots(node, None, &mut points)?;
        ensure(
            unique(list.iter().map(|m| &m.uuid)) && unique(points.iter().map(|s| &s.uuid)),
            "VirtualBox: repeated identifier in the machine file",
        )?;
        Ok(Self {
            copy,
            settings_version,
            uuid: node.id("uuid")?,
            name: node.text("name")?,
            os_type: node.text("OSType")?,
            last_state_change: node
                .get("lastStateChange")
                .map(|_| time(node, "lastStateChange"))
                .transpose()?,
            aborted: node.flag("aborted")?,
            saved_state: node.get("stateFile").is_some(),
            current_snapshot: node
                .get("currentSnapshot")
                .map(|_| node.id("currentSnapshot"))
                .transpose()?,
            media: list,
            snapshots: points,
            hardware: Hardware::read(node)?,
        })
    }
    fn medium(&self, id: &str) -> Option<&Medium> {
        self.media.iter().find(|m| m.uuid == id)
    }
    fn snapshot(&self, id: &str) -> Option<&Snapshot> {
        self.snapshots.iter().find(|s| s.uuid == id)
    }
}

fn is_vdi(b: &[u8]) -> bool {
    b.len() >= 512 && u32_at(b, 0x40) == 0xbeda_107f
}

impl Vdi {
    fn read(b: &[u8], copy: Copy) -> Result<Self> {
        let kind = match u32_at(b, 0x4c) {
            1 => "dynamic",
            2 => "fixed",
            3 => "undo",
            4 => "differencing",
            _ => return Err(bad()),
        };
        let (block_size, blocks, allocated_blocks) =
            (u32_at(b, 0x178), u32_at(b, 0x180), u32_at(b, 0x184));
        let virtual_bytes = u64_at(b, 0x170);
        ensure(
            // Version 1.1 and its 400-byte header, the only layout measured.
            u32_at(b, 0x44) == 0x0001_0001
                && u32_at(b, 0x48) == 400
                && u32_at(b, 0x168) == 512
                && block_size.is_power_of_two()
                && allocated_blocks <= blocks
                && virtual_bytes > 0
                && virtual_bytes.div_ceil(u64::from(block_size)) == u64::from(blocks),
            "VDI: unsupported or contradictory header",
        )?;
        let id = |o: usize| {
            let raw = &b[o..o + 16];
            raw.iter()
                .any(|&x| x != 0)
                .then(|| text_guid(raw).to_ascii_lowercase())
        };
        let (parent_creation, parent_modification) = (id(424), id(440));
        ensure(
            parent_creation.is_some() == (kind == "differencing"),
            "VDI: disk type does not match the parent",
        )?;
        Ok(Self {
            copy,
            kind,
            virtual_bytes,
            block_size,
            blocks,
            allocated_blocks,
            creation: id(392).ok_or_else(bad)?,
            modification: id(408).ok_or_else(bad)?,
            parent_creation,
            parent_modification,
        })
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

struct Evidence<'a> {
    machines: &'a [Machine],
    disks: &'a [Vdi],
    snapshot: bool,
    disk: bool,
}

impl Evidence<'_> {
    fn copy(&self, id: &str) -> std::result::Result<usize, &'static str> {
        let mut found = (0..self.disks.len()).filter(|&i| self.disks[i].creation == id);
        match (found.next(), found.next()) {
            (Some(i), None) => Ok(i),
            (None, _) => Err("missing_disk"),
            // A file copied outside VirtualBox keeps its identifiers.
            _ => Err("ambiguous_disk"),
        }
    }

    /// Compares every level with both the header and the registry tree.
    fn chain(&self, m: &Machine, id: &str) -> (Vec<usize>, &'static str) {
        let mut chain = Vec::new();
        let mut id = id.to_owned();
        let mut wanted: Option<String> = None;
        loop {
            let Some(medium) = m.medium(&id) else {
                return (chain, "unregistered_disk");
            };
            if medium.format != "VDI" {
                return (chain, "unsupported_format");
            }
            let i = match self.copy(&id) {
                Ok(i) => i,
                Err("missing_disk") if !chain.is_empty() => return (chain, "missing_parent"),
                Err(reason) => return (chain, reason),
            };
            if chain.contains(&i) {
                return (chain, "cycle");
            }
            let d = &self.disks[i];
            if wanted.as_ref().is_some_and(|w| *w != d.modification) {
                return (chain, "changed_parent");
            }
            chain.push(i);
            if d.parent_creation != medium.parent {
                return (chain, "conflicting_parent");
            }
            wanted.clone_from(&d.parent_modification);
            match &d.parent_creation {
                Some(next) => id.clone_from(next),
                None if chain.len() == 1 => return (chain, "matching_disk"),
                None => return (chain, "matching_chain"),
            }
        }
    }

    fn attached(
        &self,
        m: &Machine,
        above: Option<&str>,
        a: &Attached,
    ) -> (Vec<usize>, &'static str) {
        let (chain, reason) = self.chain(m, &a.uuid);
        if reason != "matching_chain" {
            return (chain, reason);
        }
        // The parent must be the disk that the previous snapshot froze.
        let parent = &self.disks[chain[1]].creation;
        let frozen = above
            .and_then(|id| m.snapshot(id))
            .is_some_and(|s| s.hardware.hard_disks.iter().any(|d| &d.uuid == parent));
        let reason = if frozen {
            "matching_chain"
        } else {
            "parent_outside_snapshots"
        };
        (chain, reason)
    }

    fn rows(&self) -> Vec<Link> {
        let mut rows = Vec::new();
        for (i, m) in self.machines.iter().enumerate() {
            let live = (None, m.current_snapshot.as_deref(), &m.hardware);
            let points = m
                .snapshots
                .iter()
                .map(|s| (Some(&s.uuid), s.parent.as_deref(), &s.hardware));
            for (own, above, hardware) in std::iter::once(live).chain(points) {
                let base = Link {
                    machine: m.uuid.clone(),
                    machine_index: i,
                    snapshot: own.cloned().unwrap_or_default(),
                    controller: String::new(),
                    disk: String::new(),
                    disk_chain: vec![],
                    reason: "no_disk",
                };
                let hidden = own.is_some() && !self.snapshot;
                let lost = above.is_some_and(|id| m.snapshot(id).is_none());
                if hardware.hard_disks.is_empty() {
                    rows.push(Link {
                        reason: if hidden {
                            "outside_scope"
                        } else if lost {
                            "missing_snapshot"
                        } else {
                            "no_disk"
                        },
                        ..base
                    });
                    continue;
                }
                for a in &hardware.hard_disks {
                    let (disk_chain, reason) = if hidden || !self.disk {
                        (vec![], "outside_scope")
                    } else if lost {
                        (vec![], "missing_snapshot")
                    } else {
                        self.attached(m, above, a)
                    };
                    rows.push(Link {
                        controller: format!("{}/{}/{}", a.controller, a.port, a.device),
                        disk: a.uuid.clone(),
                        disk_chain,
                        reason,
                        ..base.clone()
                    });
                }
            }
        }
        rows
    }
}

fn registrations(indexes: &[Index], machines: &[Machine]) -> Vec<Registration> {
    let mut out = Vec::new();
    for (index, list) in indexes.iter().enumerate() {
        for e in &list.entries {
            let copies = (0..machines.len()).filter(|&i| machines[i].uuid == e.uuid);
            let copies = copies.collect::<Vec<_>>();
            let one = copies.first().copied().filter(|_| copies.len() == 1);
            let same = |i: usize| {
                file_name(&machines[i].copy.path).eq_ignore_ascii_case(file_name(&e.location))
            };
            out.push(Registration {
                machine: e.uuid.clone(),
                index,
                machine_index: one,
                location: e.location.clone(),
                reason: match one {
                    Some(i) if same(i) => "registered",
                    Some(_) => "different_file_name",
                    None if copies.is_empty() => "missing_machine",
                    None => "ambiguous_machine",
                },
            });
        }
        for (i, m) in machines.iter().enumerate() {
            if list.entries.iter().all(|e| e.uuid != m.uuid) {
                out.push(Registration {
                    machine: m.uuid.clone(),
                    index,
                    machine_index: Some(i),
                    location: String::new(),
                    reason: "unregistered_machine",
                });
            }
        }
    }
    out
}

/// Files may come in any order; the content decides the role.
fn index(node: &Node) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    if let Some(list) = node.one("MachineRegistry")? {
        for e in list.all("MachineEntry") {
            entries.push(Entry {
                uuid: e.id("uuid")?,
                location: e.text("src")?,
            });
        }
    }
    ensure(
        unique(entries.iter().map(|e| &e.uuid)),
        "VirtualBox: repeated identifier in the machine registry",
    )?;
    Ok(entries)
}

/// A machine, or the list of machines, of the running computer.
pub(crate) fn view(bytes: &[u8]) -> Result<serde_json::Value> {
    let root = tree(bytes).ok_or_else(bad)?;
    let version = settings(&root)?;
    let copy = Copy {
        path: String::new(),
        sha256: String::new(),
        file_bytes: bytes.len(),
    };
    Ok(match (root.one("Machine")?, root.one("Global")?) {
        (Some(m), None) => serde_json::to_value(Machine::read(m, copy, version)?)?,
        (None, Some(g)) => serde_json::json!({ "entries": index(g)? }),
        _ => return Err(bad()),
    })
}

pub(in crate::virt) fn compare(files: &[(&str, &str)], scope: Source) -> Result<Report> {
    let (scope_version, values) = lab::scope(&scope, SCOPE, &["machine", "snapshot", "disk"])?;
    ensure(
        values.contains("machine"),
        "The VirtualBox scope requires a machine item",
    )?;
    let (snapshot, disk) = (values.contains("snapshot"), values.contains("disk"));
    let (mut indexes, mut machines, mut disks) = (Vec::new(), Vec::new(), Vec::new());
    for &(path, pin) in files {
        let bytes = storage::read(Path::new(path), DISK_LIMIT)?;
        let sha256 = hash(&bytes);
        ensure(
            sha256.eq_ignore_ascii_case(pin),
            "VirtualBox: different copy SHA-256",
        )?;
        let copy = Copy {
            path: path.into(),
            sha256,
            file_bytes: bytes.len(),
        };
        if is_vdi(&bytes) {
            disks.push(Vdi::read(&bytes, copy)?);
            continue;
        }
        let root = tree(&bytes).ok_or_else(bad)?;
        let settings_version = settings(&root)?;
        match (root.one("Machine")?, root.one("Global")?) {
            (Some(m), None) => machines.push(Machine::read(m, copy, settings_version)?),
            (None, Some(g)) => {
                let entries = index(g)?;
                indexes.push(Index {
                    copy,
                    settings_version,
                    entries,
                });
            }
            _ => return Err(bad()),
        }
    }
    let sums = [
        indexes.iter().map(|x| &x.copy.sha256).collect::<Vec<_>>(),
        machines.iter().map(|x| &x.copy.sha256).collect(),
        disks.iter().map(|x| &x.copy.sha256).collect(),
    ];
    ensure(
        !machines.is_empty() && sums.iter().all(|s| unique(s.iter().copied())),
        "VirtualBox: no machine file or two identical copies",
    )?;
    let rows = Evidence {
        machines: &machines,
        disks: &disks,
        snapshot,
        disk,
    }
    .rows();
    let unreferenced_disks = (0..disks.len())
        .filter(|i| rows.iter().all(|r| !r.disk_chain.contains(i)))
        .collect();
    let matches = rows
        .iter()
        .filter(|r| matches!(r.reason, "matching_chain" | "matching_disk"))
        .count();
    Ok(Report {
        schema: "difiro.virt-vbox-native/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        disk_binding: "medium_uuid_and_parent_modification",
        scope,
        scope_version,
        registrations: registrations(&indexes, &machines),
        indexes,
        machines,
        disks,
        rows,
        unreferenced_disks,
        matches,
    })
}

impl Report {
    pub(in crate::virt) fn summary(&self) -> String {
        let mut lines = vec![
            format!(
                "VirtualBox · machine files {} · registries {} · VDI disks {} · matching {} of {} · scope v{} · SHA-256 {}",
                self.machines.len(),
                self.indexes.len(),
                self.disks.len(),
                self.matches,
                self.rows.len(),
                self.scope_version,
                self.scope.sha256
            ),
            "A record in a machine file does not confirm that it ran or used a network or folder. Paths from the XML were not opened.".into(),
        ];
        for m in &self.machines {
            lines.push(format!(
                "Machine {} · {} · system {} · settings {} · last state change {} · aborted {} · saved state {} · snapshots {} · SHA-256 {}",
                m.uuid,
                m.name,
                m.os_type,
                m.settings_version,
                m.last_state_change.as_deref().unwrap_or("none"),
                yes(m.aborted),
                yes(m.saved_state),
                m.snapshots.len(),
                m.copy.sha256
            ));
            m.hardware.describe("current state", &mut lines);
            for s in &m.snapshots {
                lines.push(format!(
                    "Snapshot {} · {} · {} · parent {} · current {}",
                    s.uuid,
                    s.name,
                    s.time_utc,
                    s.parent.as_deref().unwrap_or("none"),
                    yes(m.current_snapshot.as_ref() == Some(&s.uuid))
                ));
                s.hardware.describe(&s.name, &mut lines);
            }
        }
        for r in &self.registrations {
            lines.push(format!("{} · machine {}", describe(r.reason), r.machine));
        }
        for r in &self.rows {
            lines.push(format!(
                "{} · machine {} · snapshot {} · disk {}",
                describe(r.reason),
                r.machine,
                or_none(&r.snapshot),
                or_none(&r.disk)
            ));
        }
        for &i in &self.unreferenced_disks {
            let d = &self.disks[i];
            lines.push(format!(
                "Disk not linked to the machine files · {} · {}",
                file_name(&d.copy.path),
                d.creation
            ));
        }
        lines.join("\r\n")
    }
}

impl Hardware {
    fn describe(&self, place: &str, lines: &mut Vec<String>) {
        for a in self.adapters.iter().filter(|a| a.enabled) {
            lines.push(format!(
                "Network setting · {place} · adapter {} · mode {} · network {} · MAC {}",
                a.slot,
                a.mode,
                a.network.as_deref().unwrap_or("none"),
                or_none(&a.mac)
            ));
        }
        for f in &self.shared_folders {
            lines.push(format!(
                "Folder setting · {place} · {} · {} · write {}",
                f.name,
                f.host_path,
                yes(f.writable)
            ));
        }
    }
}

fn yes(v: bool) -> &'static str {
    if v { "yes" } else { "no" }
}

fn or_none(v: &str) -> &str {
    if v.is_empty() { "none" } else { v }
}

fn describe(reason: &str) -> &'static str {
    match reason {
        "registered" => "Machine in the VirtualBox registry",
        "unregistered_machine" => "Machine not in the VirtualBox registry",
        "missing_machine" => "No copy of a registered machine's file",
        "ambiguous_machine" => "Several files with the same machine identifier",
        "different_file_name" => "File name differs from the registry",
        "matching_chain" => "Matching chain of disk and snapshot",
        "matching_disk" => "Matching disk without a parent",
        "no_disk" => "No hard disk in the settings",
        "missing_snapshot" => "Referenced snapshot does not exist in the file",
        "unregistered_disk" => "Disk not in the machine's media registry",
        "unsupported_format" => "Disk format out of scope",
        "missing_disk" => "No disk copy",
        "ambiguous_disk" => "Several copies with the same disk identifier",
        "missing_parent" => "No parent disk copy",
        "changed_parent" => "Parent disk changed after the differencing disk was created",
        "conflicting_parent" => "Conflicting parent in the machine file and disk header",
        "parent_outside_snapshots" => "Parent disk outside the previous snapshot",
        "cycle" => "Cycle",
        _ => "Out of scope",
    }
}

#[cfg(test)]
mod tests;
