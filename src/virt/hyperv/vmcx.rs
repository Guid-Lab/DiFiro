//! Native Hyper-V configuration copies (VMCX) compared with VHDX headers.
//! Layout: measured on Windows 11 configuration 12.0 and the constants of
//! Microsoft OpenVMM `hvs_file` (MIT). No log replay, no file objects, no saved
//! memory. Serial numbers, owner SID and key protector values are never copied.
use super::*;
use crate::{
    evtx::{crc32, u16_at, u32_at, u64_at},
    lnk::header::{LinkFile, Time},
    virt::vhdx,
};

pub(in crate::virt) const SCOPE: &str = "difiro.virt-vmcx-scope/1";
const MAGIC: u32 = 0x0128_2014;
const LOG: u32 = 0x0111_0003;
const OBJECTS: usize = 0x2000;
const PAGE: usize = 0x1000;
const SLOTS: usize = 227;
pub(super) const LIMIT: usize = 4 << 20;
/// Device identifier of `Synthetic Ethernet Port` in the manifest.
const SYNTHETIC_ETHERNET: &str = "2fc216b0-d2e2-4967-9b6d-b8a5c9ca2778";
const DISK_LIMIT: usize = 80 << 20;

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    /// The attached disk is found by file name, its parents by write identity.
    disk_binding: &'static str,
    scope: Source,
    scope_version: u32,
    pub(super) configs: Vec<Config>,
    disks: Vec<vhdx::Disk>,
    rows: Vec<Link>,
    unreferenced_configs: Vec<usize>,
    unreferenced_disks: Vec<usize>,
    matches: usize,
}

#[derive(Debug, Serialize)]
pub(super) struct Config {
    path: String,
    sha256: String,
    /// Windows writes a checkpoint file when it takes the checkpoint: measured
    /// equal to its CreationTime. An ordinary copy gets the time of copying.
    pub(super) file_created: Option<Time>,
    file_bytes: usize,
    header_offset: usize,
    sequence: u16,
    log_area_complete: bool,
    key_tables: usize,
    keys: usize,
    pub(super) kind: &'static str,
    pub(super) id: String,
    pub(super) parent_id: Option<String>,
    pub(super) name: String,
    configuration_version: String,
    file_name_matches_id: bool,
    pub(super) checkpoints: Vec<String>,
    attachments: Vec<Attachment>,
    other_media: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
struct Attachment {
    controller: String,
    pathname: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct Adapter {
    pub(super) adapter_id: String,
    pub(super) switch_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct Link {
    vm: String,
    checkpoint: String,
    config_index: Option<usize>,
    controller: String,
    disk: String,
    /// The attached disk first, then its parents.
    disk_chain: Vec<usize>,
    reason: &'static str,
}

fn sealed(b: &[u8], at: usize) -> bool {
    u32_at(b, at) == crc32(&[&b[..at], &[0; 4], &b[at + 4..]])
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

enum Value {
    Node,
    Number(u64),
    Text(String),
    /// Free text, bytes and booleans that the comparison does not need.
    Other,
}

struct Key {
    parent: (u16, u32),
    name: String,
    value: Value,
}

fn text(b: &[u8]) -> Result<String> {
    let (units, rest) = b.as_chunks::<2>();
    ensure(rest.is_empty(), "VMCX: odd text length")?;
    let units = match units {
        [body @ .., [0, 0]] => body,
        all => all,
    };
    char::decode_utf16(units.iter().copied().map(u16::from_le_bytes))
        .map(|c| c.ok().filter(|v| !v.is_control()).ok_or_else(invalid))
        .collect()
}

/// One entry. The declared size may exceed the value: the rest is old slack
/// outside the checksum and is never interpreted.
fn key(e: &[u8]) -> Result<Key> {
    let named = 21 + e[20] as usize;
    let name = e
        .get(21..named)
        .and_then(|n| n.split_last())
        .filter(|(end, n)| **end == 0 && !n.is_empty() && n.iter().all(u8::is_ascii_graphic))
        .map(|(_, n)| String::from_utf8_lossy(n).into_owned())
        .ok_or_else(|| Error::Invalid("VMCX: key name".into()))?;
    let fixed = match e[0] {
        3 => 8,
        6..=8 => 4,
        9 => 12,
        _ => return Err(Error::Invalid("VMCX: unknown key type".into())),
    };
    ensure(
        e[1] == 0 && named + fixed <= e.len(),
        "VMCX: key data outside the table",
    )?;
    let extra = match e[0] {
        6 | 7 => u32_at(e, named) as usize,
        _ => 0,
    };
    let end = (named + fixed).checked_add(extra).ok_or_else(invalid)?;
    let body = e.get(..end).ok_or_else(invalid)?;
    ensure(sealed(body, 12), "VMCX: key CRC-32")?;
    let value = match e[0] {
        9 => Value::Node,
        3 => Value::Number(u64_at(e, named)),
        6 if wanted(&name) => Value::Text(text(&body[named + 4..])?),
        _ => Value::Other,
    };
    Ok(Key {
        parent: (u16_at(e, 6), u32_at(e, 8)),
        name,
        value,
    })
}

/// Text is decoded only for these names, so serial numbers and SIDs are not
/// even held as strings.
fn wanted(name: &str) -> bool {
    matches!(
        name,
        "global_id"
            | "parent_instance_id"
            | "type_id"
            | "name"
            | "guid"
            | "pathname"
            | "type"
            | "device"
            | "instance"
            | "SwitchName"
    )
}

pub(super) struct File {
    header_offset: usize,
    sequence: u16,
    log_area_complete: bool,
    key_tables: usize,
    values: BTreeMap<String, Value>,
}

pub(super) fn open(b: &[u8]) -> Result<File> {
    ensure(
        (OBJECTS + PAGE..=LIMIT).contains(&b.len()),
        "VMCX: size outside the sample range",
    )?;
    let headers = [0, PAGE].map(|at| (at, &b[at..at + 46]));
    for (_, h) in headers {
        ensure(
            u32_at(h, 0) == MAGIC && sealed(h, 4) && u16_at(h, 10) == 0x400,
            "VMCX: header signature, CRC-32 or version",
        )?;
    }
    let [a, z] = headers.map(|(_, h)| u16_at(h, 8));
    ensure(a != z, "VMCX: ambiguous header")?;
    let (header_offset, h) = headers[usize::from(z > a)];
    let mut spans = vec![(0, OBJECTS + PAGE)];
    // Only `need` bytes must be present: Hyper-V ends a checkpoint file inside
    // the reserved log area.
    let mut take = |offset: u64, len: usize, need: usize| -> Result<&[u8]> {
        let start = usize::try_from(offset).map_err(|_| invalid())?;
        let end = start.checked_add(len).ok_or_else(invalid)?;
        ensure(
            len >= PAGE && spans.iter().all(|&(a, z)| end <= a || start >= z),
            "VMCX: object overlap or size",
        )?;
        spans.push((start, end));
        b.get(start..start + need)
            .ok_or_else(|| Error::Invalid("VMCX: object outside the copy".into()))
    };
    let log = take(
        u64_at(h, 26),
        usize::try_from(u64_at(h, 34)).map_err(|_| invalid())?,
        34,
    )?;
    ensure(u32_at(log, 0) == LOG && sealed(log, 4), "VMCX: log header")?;
    ensure(
        u32_at(log, 8) == 0,
        "VMCX: pending log entries, copy inconsistent",
    )?;
    let table = &b[OBJECTS..OBJECTS + PAGE];
    ensure(
        table[..4] == [1, 0, 0x11, 1] && u32_at(table, 4) as usize == SLOTS,
        "VMCX: object table",
    )?;
    let mut keys = BTreeMap::new();
    let mut tables = BTreeSet::new();
    for slot in table[8..8 + 18 * SLOTS].as_chunks::<18>().0 {
        ensure(sealed(slot, 1), "VMCX: object CRC-32")?;
        match slot[0] {
            0 => continue,
            2 => {}
            _ => return Err(Error::Invalid("VMCX: unmeasured object type".into())),
        }
        let size = u32_at(slot, 13) as usize;
        let t = take(u64_at(slot, 5), size, size)?;
        let index = u16_at(t, 2);
        ensure(
            u16_at(t, 0) == 2 && sealed(&t[..10], 6) && tables.insert(index),
            "VMCX: header or repeated key table",
        )?;
        let mut at = 10;
        while at < t.len() {
            let head = t.get(at..at + 21).ok_or_else(invalid)?;
            let size = u32_at(head, 2) as usize;
            let end = at.checked_add(size).ok_or_else(invalid)?;
            let entry = t
                .get(at..end)
                .filter(|e| e.len() >= 21)
                .ok_or_else(|| Error::Invalid("VMCX: entry size".into()))?;
            // Freed entries keep stale bytes and carry no checksum.
            if entry[0] != 1 {
                keys.insert((index, at as u32), key(entry)?);
            }
            at = end;
        }
    }
    let paths = keys
        .values()
        .map(|item| full_path(&keys, item))
        .collect::<Result<Vec<_>>>()?;
    let count = keys.len();
    let values = paths
        .into_iter()
        .zip(keys.into_values().map(|k| k.value))
        .collect::<BTreeMap<_, _>>();
    ensure(count > 0 && values.len() == count, "VMCX: repeated key")?;
    Ok(File {
        header_offset,
        sequence: a.max(z),
        log_area_complete: u64_at(h, 26) + u64_at(h, 34) <= b.len() as u64,
        key_tables: tables.len(),
        values,
    })
}

fn full_path(keys: &BTreeMap<(u16, u32), Key>, item: &Key) -> Result<String> {
    let mut parts = vec![item.name.as_str()];
    let mut parent = item.parent;
    while parent != (0, 0) {
        let above = keys
            .get(&parent)
            .filter(|k| matches!(k.value, Value::Node) && parts.len() < 16)
            .ok_or_else(|| Error::Invalid("VMCX: missing parent node or cycle".into()))?;
        parts.push(&above.name);
        parent = above.parent;
    }
    parts.reverse();
    Ok(parts.join("/"))
}

impl File {
    fn text(&self, path: &str) -> Result<Option<&str>> {
        match self.values.get(&format!("configuration/{path}")) {
            None => Ok(None),
            Some(Value::Text(v)) => Ok(Some(v)),
            Some(_) => Err(Error::Invalid("VMCX: different field type".into())),
        }
    }

    fn number(&self, path: &str) -> Result<u64> {
        match self.values.get(&format!("configuration/{path}")) {
            Some(Value::Number(v)) => Ok(*v),
            _ => Err(Error::Invalid("VMCX: missing numeric field".into())),
        }
    }

    fn guid(&self, path: &str) -> Result<Option<String>> {
        self.text(path)?
            .map(|v| {
                ensure(profile::guid(v), "VMCX: invalid identifier")?;
                Ok(v.to_ascii_uppercase())
            })
            .transpose()
    }

    /// Every drive node must state its type; only virtual disks are compared.
    fn attachments(&self) -> Result<(Vec<Attachment>, usize)> {
        let mut found = Vec::new();
        let mut other = 0;
        for path in self.values.keys() {
            let parts = path.split('/').collect::<Vec<_>>();
            let ["configuration", _, controller, drive, "pathname"] = parts[..] else {
                continue;
            };
            if !controller.starts_with("controller") || !drive.starts_with("drive") {
                continue;
            }
            let node = &path["configuration/".len()..path.len() - "/pathname".len()];
            let pathname = self
                .text(&format!("{node}/pathname"))?
                .ok_or_else(invalid)?;
            let kind = self.text(&format!("{node}/type"))?.ok_or_else(invalid)?;
            match (kind, pathname) {
                (_, "") => {}
                ("VHD", _) => found.push(Attachment {
                    controller: node.into(),
                    pathname: pathname.into(),
                }),
                _ => other += 1,
            }
        }
        Ok((found, other))
    }

    /// Kind, identifier and name, as in the full comparison.
    pub(super) fn identity(&self) -> Result<(&'static str, String, String)> {
        let missing = || Error::Invalid("VMCX: required field missing".into());
        let kind = match self.text("properties/type_id")? {
            Some("Virtual Machines") => "vm",
            Some("Snapshots") => "checkpoint",
            _ => return Err(missing()),
        };
        Ok((
            kind,
            self.guid("properties/global_id")?.ok_or_else(missing)?,
            self.text("properties/name")?
                .ok_or_else(missing)?
                .to_owned(),
        ))
    }

    /// Synthetic network adapters named by the device manifest and the switch
    /// written in their settings, plus Ethernet devices of an unmeasured type.
    /// The hardware address is not decoded: it does not identify a user.
    pub(super) fn adapters(&self) -> Result<(Vec<Adapter>, usize)> {
        let mut found = Vec::<Adapter>::new();
        let mut other = 0;
        for path in self.values.keys() {
            let parts = path.split('/').collect::<Vec<_>>();
            let ["configuration", "manifest", device, "device"] = parts[..] else {
                continue;
            };
            let field = |name: &str| self.text(&format!("manifest/{device}/{name}"));
            let ethernet = field("name")?.is_some_and(|n| n.contains("Ethernet"));
            if !field("device")?.is_some_and(|d| d.eq_ignore_ascii_case(SYNTHETIC_ETHERNET)) {
                other += usize::from(ethernet);
                continue;
            }
            let id = self
                .guid(&format!("manifest/{device}/instance"))?
                .ok_or_else(|| Error::Invalid("VMCX: adapter without an identifier".into()))?;
            let node = format!("_{}_", id.to_ascii_lowercase());
            ensure(
                self.values.contains_key(&format!("configuration/{node}"))
                    && found.iter().all(|a| a.adapter_id != id),
                "VMCX: missing adapter settings or repeated adapter",
            )?;
            let switch = format!("{node}/SwitchName");
            found.push(Adapter {
                switch_id: match self.text(&switch)? {
                    None | Some("") => None,
                    Some(_) => self.guid(&switch)?,
                },
                adapter_id: id,
            });
        }
        Ok((found, other))
    }

    fn config(
        self,
        path: &str,
        sha256: String,
        file_bytes: usize,
        file_created: Option<Time>,
    ) -> Result<Config> {
        let missing = || Error::Invalid("VMCX: required field missing".into());
        let (kind, id, name) = self.identity()?;
        let version = self.number("properties/version")?;
        ensure(version <= 0xffff, "VMCX: configuration version")?;
        let mut checkpoints = Vec::new();
        if kind == "vm" {
            // An unmeasured layout without the list must not look like "none".
            let n = self.number("global_settings/snapshots/list/size")?;
            ensure(n <= 64, "VMCX: checkpoint count")?;
            for i in 0..n {
                let point = self
                    .guid(&format!("global_settings/snapshots/list/node{i}/guid"))?
                    .ok_or_else(missing)?;
                ensure(
                    point != id && !checkpoints.contains(&point),
                    "VMCX: repeated checkpoint",
                )?;
                checkpoints.push(point);
            }
        }
        let (attachments, other_media) = self.attachments()?;
        Ok(Config {
            path: path.into(),
            sha256,
            file_created,
            file_bytes,
            header_offset: self.header_offset,
            sequence: self.sequence,
            log_area_complete: self.log_area_complete,
            key_tables: self.key_tables,
            keys: self.values.len(),
            kind,
            parent_id: self.guid("properties/parent_instance_id")?,
            name,
            configuration_version: format!("{}.{}", version >> 8, version & 0xff),
            file_name_matches_id: file_name(path)
                .to_ascii_uppercase()
                .strip_suffix(".VMCX")
                .is_some_and(|v| v == id),
            id,
            checkpoints,
            attachments,
            other_media,
        })
    }
}

/// Settings and network adapters of one file of the running computer.
pub(crate) fn view(b: &[u8], path: &str) -> Result<(serde_json::Value, serde_json::Value)> {
    let file = open(b)?;
    let (adapters, _) = file.adapters()?;
    let config = file.config(path, String::new(), b.len(), None)?;
    Ok((
        serde_json::to_value(config)?,
        serde_json::to_value(adapters)?,
    ))
}

struct Evidence<'a> {
    configs: &'a [Config],
    disks: &'a [vhdx::Disk],
    checkpoint: bool,
    disk: bool,
}

impl Evidence<'_> {
    fn config(&self, id: &str) -> Option<usize> {
        self.configs.iter().position(|c| c.id == id)
    }

    /// The machine whose own list names the checkpoint; the checkpoint copy
    /// itself does not state its machine.
    fn owner(&self, c: &Config) -> Result<Option<&Config>> {
        if c.kind == "vm" {
            return Ok(self.configs.iter().find(|m| m.id == c.id));
        }
        let mut owners = self
            .configs
            .iter()
            .filter(|m| m.kind == "vm" && m.checkpoints.contains(&c.id));
        let first = owners.next();
        ensure(
            owners.next().is_none(),
            "VMCX: checkpoint listed by two machines",
        )?;
        Ok(first)
    }

    /// Why the configuration itself cannot be placed, if so.
    fn lineage(&self, c: &Config, vm: Option<&Config>) -> Option<&'static str> {
        let Some(vm) = vm else {
            return Some("foreign_config");
        };
        let mut seen = vec![c.id.as_str()];
        let mut parent = c.parent_id.as_deref();
        while let Some(id) = parent {
            if seen.contains(&id) {
                return Some("cycle");
            }
            if !vm.checkpoints.iter().any(|p| p == id) {
                return Some("unlisted_parent_config");
            }
            seen.push(id);
            match self.config(id) {
                Some(i) if self.configs[i].kind == "checkpoint" => {
                    parent = self.configs[i].parent_id.as_deref();
                }
                Some(_) => return Some("foreign_config"),
                None => return Some("missing_parent_config"),
            }
        }
        None
    }

    /// Name match only. Two different attached paths with one name, or two
    /// copies with one name, cannot be told apart.
    fn named(&self, pathname: &str) -> std::result::Result<usize, &'static str> {
        let name = file_name(pathname);
        let same = |other: &str| file_name(other).eq_ignore_ascii_case(name);
        if self
            .configs
            .iter()
            .flat_map(|c| &c.attachments)
            .any(|a| same(&a.pathname) && !a.pathname.eq_ignore_ascii_case(pathname))
        {
            return Err("ambiguous_disk_name");
        }
        self.copy(name)
    }

    fn copy(&self, name: &str) -> std::result::Result<usize, &'static str> {
        let mut found = (0..self.disks.len())
            .filter(|&i| file_name(self.disks[i].path()).eq_ignore_ascii_case(name));
        match (found.next(), found.next()) {
            (Some(i), None) => Ok(i),
            (None, _) => Err("missing_disk"),
            _ => Err("ambiguous_disk_name"),
        }
    }

    fn chain(&self, first: usize) -> (Vec<usize>, Option<&'static str>) {
        let mut chain = vec![first];
        let mut next = self.disks[first].parent();
        // A child without own writes keeps its parent's write identity, so the
        // identity alone does not select a copy. The recorded name must agree.
        while let Some((id, file)) = next {
            let i = match file.map(|f| self.copy(f)) {
                Some(Ok(i)) if self.disks[i].written_as(id) => i,
                Some(Ok(_)) => return (chain, Some("foreign_parent")),
                Some(Err("ambiguous_disk_name")) => return (chain, Some("ambiguous_disk_name")),
                _ => return (chain, Some("missing_parent")),
            };
            if chain.contains(&i) {
                return (chain, Some("cycle"));
            }
            chain.push(i);
            next = self.disks[i].parent();
        }
        (chain, None)
    }

    fn attached(&self, c: &Config, a: &Attachment) -> (Vec<usize>, &'static str) {
        let first = match self.named(&a.pathname) {
            Ok(i) => i,
            Err(reason) => return (vec![], reason),
        };
        let (chain, problem) = self.chain(first);
        if let Some(reason) = problem {
            return (chain, reason);
        }
        let above = c.parent_id.as_deref().and_then(|id| self.config(id));
        let expected = above.and_then(|i| {
            self.configs[i]
                .attachments
                .iter()
                .find(|p| p.controller == a.controller)
        });
        let reason = match (expected.map(|p| self.named(&p.pathname)), chain.get(1)) {
            (Some(Ok(want)), Some(&have)) if want == have => "matching_chain",
            (Some(Err(reason)), _) => reason,
            // The attached file does not continue the disk of the checkpoint.
            (Some(Ok(_)), _) => "foreign_disk",
            (None, None) => "matching_disk",
            (None, Some(_)) => "parent_outside_checkpoints",
        };
        (chain, reason)
    }

    fn rows(&self) -> Result<Vec<Link>> {
        let mut rows = Vec::new();
        for (i, c) in self.configs.iter().enumerate() {
            let vm = self.owner(c)?;
            let base = Link {
                vm: vm.map(|m| m.id.clone()).unwrap_or_default(),
                checkpoint: match c.kind {
                    "checkpoint" => c.id.clone(),
                    _ => String::new(),
                },
                config_index: Some(i),
                controller: String::new(),
                disk: String::new(),
                disk_chain: vec![],
                reason: "no_disk",
            };
            // A copy that names no compared disk still gets its own row.
            let slots = c.attachments.iter().map(Some);
            let none = c.attachments.is_empty().then_some(None);
            for slot in slots.chain(none) {
                let mut row = base.clone();
                if let Some(a) = slot {
                    row.controller.clone_from(&a.controller);
                    row.disk = file_name(&a.pathname).into();
                }
                row.reason = if c.kind == "checkpoint" && !self.checkpoint {
                    "outside_scope"
                } else if let Some(reason) = self.lineage(c, vm) {
                    reason
                } else if let Some(a) = slot {
                    if self.disk {
                        let (chain, reason) = self.attached(c, a);
                        row.disk_chain = chain;
                        reason
                    } else {
                        "outside_scope"
                    }
                } else {
                    "no_disk"
                };
                rows.push(row);
            }
            for point in &c.checkpoints {
                if self.config(point).is_none() {
                    rows.push(Link {
                        checkpoint: point.clone(),
                        config_index: None,
                        reason: if self.checkpoint {
                            "missing_config"
                        } else {
                            "outside_scope"
                        },
                        ..base.clone()
                    });
                }
            }
        }
        Ok(rows)
    }
}

/// Files may come in any order; the signature decides the role.
pub(in crate::virt) fn compare(files: &[(&str, &str)], scope: Source) -> Result<Report> {
    let (scope_version, values) = lab::scope(&scope, SCOPE, &["vm", "checkpoint", "disk"])?;
    ensure(values.contains("vm"), "The VMCX scope requires a vm item")?;
    let (checkpoint, disk) = (values.contains("checkpoint"), values.contains("disk"));
    let mut configs: Vec<Config> = Vec::new();
    let mut disks: Vec<vhdx::Disk> = Vec::new();
    for &(path, pin) in files {
        // Taken before the content, as for shortcut files.
        let created = std::fs::metadata(path)
            .ok()
            .and_then(|m| LinkFile::from_metadata(&m).created);
        let bytes = storage::read(Path::new(path), DISK_LIMIT)?;
        let sum = hash(&bytes);
        ensure(
            sum.eq_ignore_ascii_case(pin),
            "VMCX: different copy SHA-256",
        )?;
        if bytes.starts_with(b"vhdxfile") {
            disks.push(vhdx::parse(&bytes, path, sum, None)?);
        } else {
            configs.push(open(&bytes)?.config(path, sum, bytes.len(), created)?);
        }
    }
    configs.sort_by(|a, b| (a.kind == "checkpoint", &a.id).cmp(&(b.kind == "checkpoint", &b.id)));
    let ids = configs.iter().map(|c| &c.id).collect::<BTreeSet<_>>();
    let copies = disks
        .iter()
        .map(vhdx::Disk::sha256)
        .collect::<BTreeSet<_>>();
    ensure(
        !configs.is_empty() && ids.len() == configs.len() && copies.len() == disks.len(),
        "VMCX: no configuration or two copies of the same object",
    )?;
    let rows = Evidence {
        configs: &configs,
        disks: &disks,
        checkpoint,
        disk,
    }
    .rows()?;
    let unreferenced_configs = (0..configs.len())
        .filter(|&i| {
            let mut own = rows.iter().filter(|r| r.config_index == Some(i));
            own.all(|r| r.reason == "foreign_config")
        })
        .collect();
    let unreferenced_disks = (0..disks.len())
        .filter(|i| rows.iter().all(|r| !r.disk_chain.contains(i)))
        .collect();
    let matches = rows
        .iter()
        .filter(|r| matches!(r.reason, "matching_chain" | "matching_disk"))
        .count();
    Ok(Report {
        schema: "difiro.virt-vmcx/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        disk_binding: "file_name_and_parent_identity",
        scope,
        scope_version,
        configs,
        disks,
        rows,
        unreferenced_configs,
        unreferenced_disks,
        matches,
    })
}

impl Report {
    pub(in crate::virt) fn summary(&self) -> String {
        let mut lines = vec![
            format!(
                "Hyper-V · VMCX copies {} · VHDX disks {} · matching {} of {} · scope v{} · SHA-256 {}",
                self.configs.len(),
                self.disks.len(),
                self.matches,
                self.rows.len(),
                self.scope_version,
                self.scope.sha256
            ),
            "VMCX refers to a disk by file name. This does not confirm a machine start or the origin of the copy.".into(),
            "The creation time of a checkpoint file is the moment of the checkpoint if the copy kept timestamps. Ordinary copying records the copy time.".into(),
        ];
        for c in &self.configs {
            lines.push(format!(
                "{} {} · {} · configuration {} · parent {} · checkpoints {} · sequence {} · file created {} · SHA-256 {}",
                if c.kind == "vm" { "Machine" } else { "Checkpoint" },
                c.id,
                c.name,
                c.configuration_version,
                c.parent_id.as_deref().unwrap_or("none"),
                c.checkpoints.len(),
                c.sequence,
                c.file_created
                    .as_ref()
                    .and_then(|t| t.utc.as_deref())
                    .unwrap_or("none"),
                c.sha256
            ));
        }
        for r in &self.rows {
            lines.push(format!(
                "{} · machine {} · checkpoint {} · disk {}",
                describe(r.reason),
                or_none(&r.vm),
                or_none(&r.checkpoint),
                or_none(&r.disk)
            ));
        }
        for &i in &self.unreferenced_disks {
            lines.push(format!(
                "Disk not linked to the VMCX copies · {}",
                file_name(self.disks[i].path())
            ));
        }
        lines.join("\r\n")
    }
}

fn or_none(v: &str) -> &str {
    if v.is_empty() { "none" } else { v }
}

fn describe(reason: &str) -> &'static str {
    match reason {
        "matching_chain" => "Matching chain of disk and checkpoint",
        "matching_disk" => "Matching disk name without a parent",
        "no_disk" => "Configuration without a VHD disk",
        "missing_config" => "No copy of a checkpoint listed by the machine",
        "missing_parent_config" => "No copy of the parent checkpoint",
        "unlisted_parent_config" => "Parent not in the machine's list",
        "foreign_config" => "Foreign configuration",
        "missing_disk" => "No disk copy",
        "missing_parent" => "No parent disk copy",
        "foreign_parent" => "Parent disk has a different write identity",
        "foreign_disk" => "Disk does not continue the checkpoint disk",
        "parent_outside_checkpoints" => "Parent disk outside the checkpoints",
        "ambiguous_disk_name" => "Ambiguous disk name",
        "cycle" => "Cycle",
        _ => "Out of scope",
    }
}

#[cfg(test)]
pub(in crate::virt) mod tests;
