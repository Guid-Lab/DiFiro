//! SB-03. A numeric index is local to a single BagMRU key. Never use
//! untrusted key names as paths or allocate an array indexed by an MRU.
use super::items::{MAX_BYTES, ShellItem};
use super::mru::{self, Order};
use super::{Location, Mode, paths, slots, times};
use crate::hive::{cells::Walk, keys, values};
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fmt::Write,
};

const MAX_DEPTH: u32 = 32;
const MAX_NODES: usize = 16384;
const MAX_VALUES: usize = 65536;
const MAX_ORDER_WORDS: usize = 65536;

#[derive(Debug, Serialize)]
pub struct BagTree {
    pub state: &'static str,
    pub max_depth: u32,
    pub nodes: Vec<Node>,
}

#[derive(Debug, Serialize)]
pub struct Node {
    pub depth: u32,
    pub parent_offset: Option<u32>,
    pub order: Order,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_last_write: Option<crate::hive::header::Filetime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_slot: Option<slots::Link>,
    pub entries: Vec<Entry>,
    pub issues: Vec<&'static str>,
}

#[derive(Debug, Serialize, Default)]
pub struct Entry {
    pub index: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<paths::Trace>,
    pub positions: Vec<usize>,
    pub values: Vec<Item>,
    pub child_offsets: Vec<u32>,
    pub issues: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct Item {
    pub offset: u32,
    pub data_type: u32,
    pub size: u32,
    pub data_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shell_item: Option<ShellItem>,
    pub issue: Option<&'static str>,
}

impl Item {
    fn read(
        bytes: &[u8],
        walk: &Walk,
        offset: u32,
        flags: u16,
        vk: &[u8],
        budget: Option<(&mut usize, bool)>,
    ) -> Self {
        let data_type = mru::word(vk, 12);
        let size = mru::word(vk, 4) & !values::INLINE;
        let result = if flags & values::VALUE_TOMBSTONE != 0 {
            Err("deleted")
        } else if data_type != 3 {
            Err("wrong_type")
        } else if size == 0 {
            Err("empty_value")
        } else {
            mru::payload(bytes, walk, vk)
        };
        let (data_sha256, shell_item, issue) = match result {
            Ok(raw) => {
                let digest = Some(crate::hash(raw));
                match budget {
                    None => (digest, None, None),
                    Some((left, with_times)) if raw.len() <= *left => {
                        *left -= raw.len();
                        (digest, Some(ShellItem::read(raw, with_times)), None)
                    }
                    Some(_) => (digest, None, Some("item_bytes_limit")),
                }
            }
            Err(e) => (None, None, Some(e)),
        };
        Self {
            offset,
            data_type,
            size,
            data_sha256,
            shell_item,
            issue,
        }
    }
}

fn index(name: &str, issues: &mut Vec<&'static str>) -> Option<u32> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Ok(n) = name.parse::<u32>()
        && n != u32::MAX
        && (name.len() == 1 || !name.starts_with('0'))
    {
        return Some(n);
    }
    // Do not guess whether 01 and 1 designate the same entry.
    if !issues.contains(&"invalid_index") {
        issues.push("invalid_index");
    }
    None
}

impl Entry {
    fn check(&mut self, known: bool) {
        if self.values.is_empty() {
            self.issues.push(if !known {
                "unknown_value"
            } else if self.child_offsets.is_empty() {
                "dangling_mru"
            } else {
                "orphan_key"
            });
        }
        if self.values.len() > 1 {
            self.issues.push("ambiguous_value");
        }
        if self.child_offsets.len() > 1 {
            self.issues.push("ambiguous_key");
        }
        if !self.values.is_empty() {
            if self.child_offsets.is_empty() {
                self.issues.push(if known {
                    "orphan_value"
                } else {
                    "unknown_child"
                });
            }
            if self.positions.is_empty() {
                self.issues.push(if known {
                    "unlisted_value"
                } else {
                    "unknown_order"
                });
            }
        }
    }
}

pub(super) fn read(
    bytes: &[u8],
    walk: &Walk,
    tree: &keys::Keys,
    root: u32,
    reliable: bool,
    mode: Mode,
    bags: &Location,
) -> BagTree {
    // REG-05 already validates offsets and prevents cycles. Only expand
    // numeric children reachable from the exact SB-01 root.
    let mut children: HashMap<u32, Vec<&keys::Key>> = HashMap::new();
    for key in tree.key_list.as_deref().unwrap_or_default() {
        if let Some(parent) = key.parent {
            children.entry(parent).or_default().push(key);
        }
    }
    let mut result = BagTree {
        state: "complete",
        max_depth: MAX_DEPTH,
        nodes: vec![],
    };
    let mut queue = VecDeque::from([(root, None, 0)]);
    let mut budget =
        matches!(mode, Mode::Items | Mode::Slots | Mode::Paths | Mode::Times).then_some(MAX_BYTES);
    let mut remaining = MAX_VALUES;
    let mut order_words = MAX_ORDER_WORDS;
    let mut seen = HashSet::new();
    while let Some((key, parent_offset, depth)) = queue.pop_front() {
        let mut entries = BTreeMap::<u32, Entry>::new();
        let mut issues = vec![];
        let mut node_slot = (mode == Mode::Slots).then(slots::Link::new);
        let order = Order::read_with(
            bytes,
            walk,
            key,
            reliable,
            &mut remaining,
            |name, offset, flags, vk| {
                if !seen.insert(offset) {
                    return Err("shared_value");
                }
                if name.eq_ignore_ascii_case("NodeSlot")
                    && let Some(link) = &mut node_slot
                {
                    link.observe(bytes, walk, offset, flags, vk);
                }
                if name.eq_ignore_ascii_case("MRUListEx") {
                    let words = ((mru::word(vk, 4) & !values::INLINE) as usize).div_ceil(4);
                    order_words = order_words.checked_sub(words).ok_or("order_limit")?;
                }
                if let Some(n) = index(name, &mut issues) {
                    entries.entry(n).or_default().values.push(Item::read(
                        bytes,
                        walk,
                        offset,
                        flags,
                        vk,
                        budget.as_mut().map(|left| (left, mode == Mode::Times)),
                    ));
                }
                Ok(())
            },
        );
        for (pos, &n) in order.indices.iter().enumerate() {
            entries.entry(n).or_default().positions.push(pos);
        }
        for child in children.remove(&key).unwrap_or_default() {
            let Some(name) = child.name.text.as_deref() else {
                issues.push("bad_child_name");
                continue;
            };
            let Some(n) = index(name, &mut issues) else {
                continue;
            };
            let entry = entries.entry(n).or_default();
            entry.child_offsets.push(child.offset);
            if depth == MAX_DEPTH {
                entry.issues.push("depth_limit");
            } else if result.nodes.len() + 1 + queue.len() >= MAX_NODES {
                entry.issues.push("node_limit");
            } else {
                queue.push_back((child.offset, Some(key), depth + 1));
            }
        }
        let known = order.state == "complete" && issues.is_empty();
        let key_last_write = if mode == Mode::Times {
            times::last_write(bytes, walk, key, &mut issues)
        } else {
            None
        };
        for (&n, e) in &mut entries {
            e.index = n;
            e.check(known);
            if !e.issues.is_empty()
                || e.values.iter().any(|v| {
                    v.issue.is_some() || v.shell_item.as_ref().is_some_and(|s| s.issue.is_some())
                })
            {
                result.state = "incomplete";
            }
        }
        if !known || !issues.is_empty() {
            result.state = "incomplete";
        }
        result.nodes.push(Node {
            depth,
            parent_offset,
            key_last_write,
            node_slot,
            order,
            entries: entries.into_values().collect(),
            issues,
        });
    }
    if mode == Mode::Paths && !paths::resolve(&mut result.nodes) {
        result.state = "incomplete";
    }
    if mode == Mode::Slots && !slots::resolve(&mut result.nodes, tree, bags, reliable) {
        result.state = "incomplete";
    }
    result
}

impl BagTree {
    pub(super) fn describe(&self, out: &mut String) {
        let _ = write!(
            out,
            "BagMRU tree · {} · keys: {} · depth limit: {}\r\n",
            self.state,
            self.nodes.len(),
            self.max_depth
        );
        for node in &self.nodes {
            let _ = write!(
                out,
                "Depth {} · parent {}\r\n",
                node.depth,
                node.parent_offset
                    .map_or_else(|| "root".into(), |x| x.to_string())
            );
            node.order.describe(out);
            if let Some(t) = &node.key_last_write {
                let _ = write!(
                    out,
                    "Key · last write {} · FILETIME {}\r\n",
                    t.utc.as_deref().unwrap_or("not determined"),
                    t.raw
                );
            }
            if let Some(link) = &node.node_slot {
                link.describe(out);
            }
            for issue in &node.issues {
                let _ = write!(out, "Note: {issue}\r\n");
            }
            for e in &node.entries {
                let _ = write!(
                    out,
                    "Index {} · MRU positions {:?} · nk subkeys {:?}\r\n",
                    e.index, e.positions, e.child_offsets
                );
                if let Some(trace) = &e.path {
                    trace.describe(out);
                }
                for v in &e.values {
                    let _ = write!(
                        out,
                        "  vk {} · {} B · SHA-256 {}\r\n",
                        v.offset,
                        v.size,
                        v.data_sha256.as_deref().unwrap_or("none")
                    );
                    if let Some(item) = &v.shell_item {
                        item.describe(out);
                    }
                    if let Some(issue) = v.issue {
                        let _ = write!(out, "  Note: {issue}\r\n");
                    }
                }
                for issue in &e.issues {
                    let why = match *issue {
                        "orphan_key" => "subkey without a value",
                        "orphan_value" => "value without a subkey",
                        "dangling_mru" => "MRU index without a value and subkey",
                        "unlisted_value" => "value not in the MRU list",
                        "depth_limit" => "subkey past the depth limit not expanded",
                        "node_limit" => "key limit exceeded",
                        _ => "uncertain link",
                    };
                    let _ = write!(out, "  Note: {why} ({issue})\r\n");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hive::{cells, keys::tests::Build};
    #[test]
    fn item_limit_retains_digest_and_flags_gap() {
        let b = Build::new(16);
        let mut vk = [0; 20];
        vk[4..8].copy_from_slice(&(values::INLINE | 4).to_le_bytes());
        vk[8..12].copy_from_slice(&[4, 0, 254, 0]);
        vk[12] = 3;
        let mut left = 4;
        let bytes = b.done();
        let walk = cells::walk(&bytes);
        let first = Item::read(&bytes, &walk, 0, 0, &vk, Some((&mut left, false)));
        assert!(first.shell_item.is_some());
        let limited = Item::read(&bytes, &walk, 1, 0, &vk, Some((&mut left, false)));
        assert_eq!(limited.issue, Some("item_bytes_limit"));
        assert!(limited.shell_item.is_none());
        assert_eq!(limited.data_sha256, first.data_sha256);
    }
}
