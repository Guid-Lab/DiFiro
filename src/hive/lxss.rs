//! Lxss registrations from a closed hive. Offsets are relative to the first bin.
//! `scan` takes only a clean and complete hive, `native` also a real user hive
//! and tells its state.
use super::{
    cells::Walk,
    keys,
    named::{self, Read},
    values,
};
use std::collections::BTreeSet;

pub(crate) struct Field {
    pub offset: u32,
    pub kind: u32,
    pub data: Vec<u8>,
}
pub(crate) struct Entry<const N: usize = 5> {
    pub key: u32,
    pub name: String,
    pub fields: [Option<Field>; N],
}

/// Name, the only accepted type and the size limit in bytes.
type Wanted = (&'static str, u32, usize);

pub(crate) fn scan(bytes: &[u8], import: Option<&str>) -> Read<Vec<Entry>> {
    const WANTED: [Wanted; 5] = [
        ("DistributionName", 1, 130),
        ("Flags", 4, 130),
        ("Version", 4, 130),
        ("BasePath", 1, 520),
        ("VhdFileName", 1, 130),
    ];
    let (walk, nodes, root) = named::checked_tree(bytes)?;
    registrations(bytes, &walk, &nodes, root, &WANTED, |name| {
        if import.is_some_and(|id| name.is_some_and(|s| s.eq_ignore_ascii_case(id))) {
            5
        } else {
            3
        }
    })
}

/// Every registration of a user hive. The state is "clean" or "needs_logs": the latter
/// has changes in its transaction logs that this reading does not show.
#[cfg(any(windows, test))]
pub(crate) fn native(bytes: &[u8]) -> Read<(&'static str, Vec<(u64, Entry<6>)>)> {
    const WANTED: [Wanted; 6] = [
        ("DistributionName", 1, 2048),
        ("Flags", 4, 4),
        ("Version", 4, 4),
        ("State", 4, 4),
        ("BasePath", 1, 2048),
        ("VhdFileName", 1, 2048),
    ];
    let h = super::header::parse(bytes, bytes.len() as u64, "", "").map_err(|_| "header")?;
    let walk = super::cells::walk(bytes);
    let tree = keys::tree(bytes, h.state, &walk, "", "", true);
    let nodes = tree.key_list.ok_or("keys")?;
    // The cell walk must reach the end. A missing list would hide registrations.
    if tree.cells_state != "complete" || tree.state != "complete" {
        return Err("tree");
    }
    let state = match h.state {
        "clean" => "clean",
        "needs_logs" => "needs_logs",
        _ => return Err("header"),
    };
    let rows = match registrations(bytes, &walk, &nodes, tree.root, &WANTED, |_| 6) {
        Err("missing") => Vec::new(),
        other => other?,
    };
    let rows = rows
        .into_iter()
        .map(|e| {
            // Base block, cell size, signature and flags come before the time.
            let at = 4096 + e.key as usize + 8;
            let time = bytes
                .get(at..at + 8)
                .and_then(|b| <[u8; 8]>::try_from(b).ok())
                .ok_or("bad_key_time")?;
            Ok((u64::from_le_bytes(time), e))
        })
        .collect::<Read<Vec<_>>>()?;
    Ok((state, rows))
}

fn registrations<const N: usize>(
    bytes: &[u8],
    walk: &Walk,
    nodes: &[keys::Key],
    mut parent: u32,
    wanted: &[Wanted; N],
    count: impl Fn(Option<&str>) -> usize,
) -> Read<Vec<Entry<N>>> {
    for segment in ["Software", "Microsoft", "Windows", "CurrentVersion", "Lxss"] {
        parent = named::child(nodes, parent, segment)?;
    }
    let mut entries = Vec::new();
    let mut remaining = 1024;
    let mut seen = BTreeSet::new();
    for key in nodes.iter().filter(|k| k.parent == Some(parent)) {
        if entries.len() == 64 {
            return Err("registration_limit");
        }
        let mut fields = [const { None }; N];
        let wanted = &wanted[..count(key.name.text.as_deref())];
        let result = named::visit_values(
            bytes,
            walk,
            key.offset,
            &mut remaining,
            |name, offset, flags, vk| {
                // Each VK has one owner, including names omitted from the report.
                // Compare positions only, without reading any extra payload.
                if !seen.insert(offset) {
                    return Err("shared_value");
                }
                let Some(i) = wanted
                    .iter()
                    .position(|(field, ..)| field.eq_ignore_ascii_case(name))
                else {
                    return Ok(());
                };
                if fields[i].is_some() || flags & !values::VALUE_COMP_NAME != 0 {
                    return Err("ambiguous_value");
                }
                let kind = named::word(vk, 12);
                // Do not fetch a payload of a different type, even for an allowed name.
                let data = if kind == wanted[i].1 {
                    let payload = named::payload(bytes, walk, vk)?;
                    if payload.len() > wanted[i].2 {
                        return Err("value_limit");
                    }
                    payload.to_vec()
                } else {
                    Vec::new()
                };
                fields[i] = Some(Field { offset, kind, data });
                Ok(())
            },
        );
        if !matches!(result, Ok(()) | Err("missing")) {
            result?;
        }
        entries.push(Entry {
            key: key.offset,
            name: key.name.text.clone().ok_or("bad_key_name")?,
            fields,
        });
    }
    Ok(entries)
}
