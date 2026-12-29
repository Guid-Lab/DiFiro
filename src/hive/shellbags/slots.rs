//! SB-05. NodeSlot belongs to the current BagMRU key. A matching Bags
//! subkey must be a direct child in the same source, never in the other hive.
use super::{Location, mru, tree::Node};
use crate::hive::{cells::Walk, keys, values};
use serde::Serialize;
use std::{collections::HashMap, fmt::Write};

#[derive(Debug, Serialize)]
pub struct SlotValue {
    pub offset: u32,
    pub data_type: u32,
    pub size: u32,
    pub number: Option<u32>,
    pub data_sha256: Option<String>,
    pub issue: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct Link {
    pub state: &'static str,
    pub values: Vec<SlotValue>,
    pub bag_offset: Option<u32>,
}

impl Link {
    pub(super) fn new() -> Self {
        Self {
            state: "unknown",
            values: vec![],
            bag_offset: None,
        }
    }

    pub(super) fn observe(
        &mut self,
        bytes: &[u8],
        walk: &Walk,
        offset: u32,
        flags: u16,
        vk: &[u8],
    ) {
        let data_type = mru::word(vk, 12);
        let size = mru::word(vk, 4) & !values::INLINE;
        let result = if flags & values::VALUE_TOMBSTONE != 0 {
            Err("deleted")
        } else if data_type != 4 {
            Err("wrong_type")
        } else if size != 4 {
            Err("wrong_size")
        } else {
            mru::payload(bytes, walk, vk)
        };
        self.values.push(SlotValue {
            offset,
            data_type,
            size,
            number: result.ok().map(|b| mru::word(b, 0)),
            data_sha256: result.ok().map(crate::hash),
            issue: result.err(),
        });
    }

    pub(super) fn describe(&self, out: &mut String) {
        let _ = write!(out, "NodeSlot · {}\r\n", self.state);
        for v in &self.values {
            let _ = write!(
                out,
                "  vk {} · type {} · {} B · number {} · SHA-256 {}\r\n",
                v.offset,
                v.data_type,
                v.size,
                v.number.map_or_else(|| "?".into(), |x| x.to_string()),
                v.data_sha256.as_deref().unwrap_or("none")
            );
            if let Some(reason) = v.issue {
                let _ = write!(out, "  Note: {reason}\r\n");
            }
        }
        if let (Some(offset), [v]) = (self.bag_offset, self.values.as_slice())
            && let Some(n) = v.number
        {
            let _ = write!(out, "  Bags\\{n} · nk {offset}\r\n");
        }
    }
}

pub(super) fn resolve(
    nodes: &mut [Node],
    tree: &keys::Keys,
    bags: &Location,
    reliable: bool,
) -> bool {
    // Repeated slots and duplicate names must not cause quadratic expansion.
    let mut targets = HashMap::new();
    let mut readable = reliable;
    if let Some(root) = bags.offset {
        for key in tree
            .key_list
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|k| k.parent == Some(root))
        {
            let Some(name) = key.name.text.as_deref() else {
                readable = false;
                continue;
            };
            if let Ok(n) = name.parse::<u32>()
                && name == n.to_string()
            {
                targets
                    .entry(n)
                    .and_modify(|offset| *offset = None)
                    .or_insert(Some(key.offset));
            }
        }
    }
    let mut counts = HashMap::new();
    for node in nodes.iter() {
        if let Some(link) = &node.node_slot {
            for n in link.values.iter().filter_map(|v| v.number) {
                *counts.entry(n).or_insert(0usize) += 1;
            }
        }
    }
    let mut complete = true;
    for node in nodes {
        let Some(link) = &mut node.node_slot else {
            continue;
        };
        // A failed enumeration can hide a second value of the same name.
        link.state = if !reliable
            || (node.order.value_offset.is_none() && node.order.issues != ["missing"])
        {
            "unknown"
        } else {
            match link.values.as_slice() {
                [] => "missing_slot",
                [v] => match v.number {
                    None => "invalid_slot",
                    Some(n) if counts[&n] > 1 => "shared_slot",
                    Some(_) if bags.state == "missing" => "missing_bags",
                    Some(_) if !readable || bags.offset.is_none() => "unknown",
                    Some(n) => match targets.get(&n) {
                        None => "missing_bag",
                        Some(None) => "ambiguous_bag",
                        Some(Some(offset)) => {
                            link.bag_offset = Some(*offset);
                            "matched"
                        }
                    },
                },
                _ => "ambiguous_slot",
            }
        };
        complete &= link.state == "matched";
    }
    complete
}
