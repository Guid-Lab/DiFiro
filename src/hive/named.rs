//! Bounded lookup in one REGF key. Only the requested payload is read.
use super::{cells::Walk, keys, names::Name, values};
use std::collections::HashSet;

pub(super) type Read<T> = Result<T, &'static str>;

// Fixed fields below are accessed only after checking nk/vk and list lengths.
pub(super) fn word(d: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(d[i..i + 4].try_into().unwrap())
}

fn cell<'a>(bytes: &'a [u8], walk: &Walk, offset: u32) -> Read<&'a [u8]> {
    let c = walk.resolve(offset).map_err(|_| "bad_reference")?;
    Ok(Walk::data(bytes, c))
}

// Inspect names in just this key. Do not fetch payloads of other values.
pub(super) fn lookup<'a>(
    wanted: &str,
    bytes: &'a [u8],
    walk: &Walk,
    key: u32,
    remaining: &mut usize,
    mut visit: impl FnMut(&str, u32, u16, &[u8]) -> Read<()>,
) -> Read<(u32, &'a [u8])> {
    let mut found = None;
    visit_values(bytes, walk, key, remaining, |name, offset, flags, vk| {
        visit(name, offset, flags, vk)?;
        if name.eq_ignore_ascii_case(wanted) {
            if flags & values::VALUE_TOMBSTONE != 0 {
                return Err("deleted");
            }
            if found.replace((offset, vk)).is_some() {
                return Err("ambiguous");
            }
        }
        Ok(())
    })?;
    found.ok_or("missing")
}

pub(super) fn visit_values<'a>(
    bytes: &'a [u8],
    walk: &Walk,
    key: u32,
    remaining: &mut usize,
    mut visit: impl FnMut(&str, u32, u16, &'a [u8]) -> Read<()>,
) -> Read<()> {
    let nk = keys::key_node(bytes, walk, key).map_err(|_| "bad_key")?;
    let count = word(nk, 36) as usize;
    if count == 0 {
        return Err("missing");
    }
    if count > 65536 {
        return Err("size_limit");
    }
    *remaining = remaining.checked_sub(count).ok_or("value_limit")?;
    let list = cell(bytes, walk, word(nk, 40))?
        .get(..count * 4)
        .ok_or("short_list")?;
    let mut seen = HashSet::new();
    for entry in list.as_chunks::<4>().0 {
        let offset = u32::from_le_bytes(*entry);
        if !seen.insert(offset) {
            return Err("repeated_reference");
        }
        let vk = cell(bytes, walk, offset)?;
        if vk.len() < values::VK_FIXED || &vk[..2] != b"vk" {
            return Err("bad_value");
        }
        let flags = u16::from_le_bytes([vk[16], vk[17]]);
        let name = Name::decode(
            &vk[values::VK_FIXED..],
            u16::from_le_bytes([vk[2], vk[3]]),
            flags & values::VALUE_COMP_NAME != 0,
        );
        let name = name.text.as_deref().ok_or("bad_name")?;
        visit(name, offset, flags, vk)?;
    }
    Ok(())
}

pub(super) fn payload<'a>(bytes: &'a [u8], walk: &Walk, vk: &'a [u8]) -> Read<&'a [u8]> {
    let raw = word(vk, 4);
    let size = raw & !values::INLINE;
    if size > values::BIG_LIMIT {
        return Err("size_limit");
    }
    let data = if size == 0 {
        &[][..]
    } else if raw & values::INLINE != 0 {
        &vk[8..12]
    } else {
        cell(bytes, walk, word(vk, 8))?
    };
    data.get(..size as usize).ok_or("short_data")
}

pub(super) fn label(data: &[u8]) -> Read<String> {
    let (pairs, tail) = data.as_chunks::<2>();
    if !tail.is_empty() || pairs.last() != Some(&[0, 0]) {
        return Err("invalid_string");
    }
    let units: Vec<_> = pairs[..pairs.len() - 1]
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();
    let text = String::from_utf16(&units).map_err(|_| "invalid_utf16")?;
    if text.trim().is_empty() || text.chars().any(char::is_control) {
        return Err("invalid_string");
    }
    Ok(text)
}

pub(super) fn child(nodes: &[keys::Key], parent: u32, name: &str) -> Read<u32> {
    let mut matched = nodes.iter().filter(|n| {
        n.parent == Some(parent)
            && n.name
                .text
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(name))
    });
    let key = matched.next().ok_or("missing")?;
    if matched.next().is_some() {
        return Err("ambiguous");
    }
    Ok(key.offset)
}

pub(super) fn checked_tree(bytes: &[u8]) -> Read<(Walk, Vec<keys::Key>, u32)> {
    let h = super::header::parse(bytes, bytes.len() as u64, "", "").map_err(|_| "header")?;
    let walk = super::cells::walk(bytes);
    let tree = keys::tree(bytes, h.state, &walk, "", "", true);
    if h.state != "clean" || tree.state != "complete" || tree.nk_unreached != 0 {
        return Err("tree");
    }
    let nodes = tree.key_list.ok_or("keys")?;
    Ok((walk, nodes, tree.root))
}
