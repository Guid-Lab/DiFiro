//! USB-02. Property IDs from Microsoft win32metadata f1ccbb001907,
//! shared/devpkey.h. Only the modern USBSTOR default-value layout.
use super::{Instance, Read, Registry, header::Filetime, keys, named, word};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fmt::Write;

pub(super) const SCHEMA: &str = "difiro.usb-times/1";
const GROUP: &str = "{83da6326-97a6-4088-9453-a1923f573b29}";
const FILETIME: u32 = 0xffff0010;
const FIELDS: [(&str, &str, &str); 4] = [
    ("0064", "InstallDate", "Installation"),
    ("0065", "FirstInstallDate", "First installation"),
    ("0066", "LastArrivalDate", "Last connection"),
    ("0067", "LastRemovalDate", "Last removal"),
];

#[derive(Debug, Serialize)]
pub struct Property {
    pub code: &'static str,
    pub name: &'static str,
    pub group: &'static str,
    pub key_offset: Option<u32>,
    pub value_offset: Option<u32>,
    pub value_type: Option<u32>,
    pub time: Option<Filetime>,
    pub issue: Option<&'static str>,
}

impl Property {
    fn decode(&mut self, key: Read<u32>, reg: &mut Registry) -> Read<()> {
        let key = key?;
        self.key_offset = Some(key);
        let (offset, vk) = named::lookup(
            "",
            reg.bytes,
            reg.walk,
            key,
            &mut reg.budget,
            |_, _, _, _| Ok(()),
        )?;
        self.value_offset = Some(offset);
        let ty = word(vk, 12);
        self.value_type = Some(ty);
        if ty != FILETIME {
            return Err("wrong_type");
        }
        let bytes = named::payload(reg.bytes, reg.walk, vk)?;
        let ticks = u64::from_le_bytes(bytes.try_into().map_err(|_| "wrong_length")?);
        let stamp = Filetime::new(ticks);
        let valid = stamp.utc.is_some();
        self.time = Some(stamp);
        if ticks == 0 {
            Err("zero_time")
        } else if !valid {
            Err("out_of_range")
        } else {
            Ok(())
        }
    }
}

// One scan per level, not per device. Keep at most one result for a
// requested (parent, name), including an explicit ambiguity on duplicates.
fn level<const N: usize>(
    nodes: &[keys::Key],
    parents: impl Iterator<Item = Read<u32>>,
    names: [&str; N],
) -> HashMap<u32, [Read<u32>; N]> {
    let ids: HashSet<_> = parents.flatten().collect();
    let mut found = HashMap::new();
    for node in nodes {
        let Some(parent) = node.parent.filter(|p| ids.contains(p)) else {
            continue;
        };
        let Some(name) = node.name.text.as_deref() else {
            continue;
        };
        if let Some(i) = names.iter().position(|v| v.eq_ignore_ascii_case(name)) {
            let item = &mut found.entry(parent).or_insert([Err("missing"); N])[i];
            *item = if *item == Err("missing") {
                Ok(node.offset)
            } else {
                Err("ambiguous")
            };
        }
    }
    found
}

pub(super) fn collect(rows: &mut [Instance], nodes: &[keys::Key], reg: &mut Registry) {
    let props = level(nodes, rows.iter().map(|r| Ok(r.key_offset)), ["Properties"]);
    let groups = level(nodes, props.values().map(|a| a[0]), [GROUP]);
    let keys = level(nodes, groups.values().map(|a| a[0]), FIELDS.map(|f| f.0));
    for row in rows {
        let group = (|| {
            let p = props.get(&row.key_offset).ok_or("missing_properties")?[0]?;
            groups.get(&p).ok_or("missing_group")?[0]
        })();
        row.times = Some(std::array::from_fn(|i| {
            let (code, name, _) = FIELDS[i];
            let mut field = Property {
                code,
                name,
                group: GROUP,
                key_offset: None,
                value_offset: None,
                value_type: None,
                time: None,
                issue: None,
            };
            let key = group.and_then(|id| keys.get(&id).ok_or("missing")?[i]);
            field.issue = field.decode(key, reg).err();
            field
        }));
    }
}

pub(super) fn render(fields: &[Property; 4], out: &mut String) {
    for (field, (_, _, label)) in fields.iter().zip(FIELDS) {
        let _ = write!(out, "{} · {label}: ", field.code);
        if let Some(issue) = field.issue {
            let _ = write!(out, "no UTC date ({issue})");
        } else if let Some(utc) = field.time.as_ref().and_then(|t| t.utc.as_ref()) {
            out.push_str(utc);
        }
        if let Some(t) = &field.time {
            let _ = write!(out, " · FILETIME {}", t.raw);
        }
        out.push_str("\r\n");
    }
}
