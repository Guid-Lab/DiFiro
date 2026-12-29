//! A display forest derived from one checked list. Never modify the source graph.
use super::{Comparison, Record, Snapshot};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

#[derive(Debug, Serialize)]
pub(crate) struct Tree {
    schema: &'static str,
    nodes: Vec<Node>,
}

#[derive(Debug, Serialize)]
struct Node {
    record_index: usize,
    pid: u32,
    depth: usize,
    reason: &'static str,
}

impl Snapshot {
    pub(crate) fn tree(&self) -> Tree {
        let index: BTreeMap<_, _> = self
            .records
            .iter()
            .enumerate()
            .map(|(i, Record(e))| (e.pid, i))
            .collect();
        let mut edges = BTreeMap::new();
        let mut roots = BTreeMap::new();
        for Record(e) in &self.records {
            let reason = if e.parent_pid == 0 {
                "No reference"
            } else if e.pid == e.parent_pid {
                "Self-reference"
            } else if !index.contains_key(&e.parent_pid) {
                "Parent not on the list"
            } else if e
                .timing
                .as_ref()
                .is_some_and(|t| t.parent_time == Comparison::Later)
            {
                "Time conflict · later parent"
            } else {
                edges.insert(e.pid, e.parent_pid);
                continue;
            };
            roots.insert(e.pid, reason);
        }

        // A walk ends at a root, a completed path or its own repeated vertex.
        // Cut only the lowest PID *inside* the remaining cycle, never its tail.
        let mut done = BTreeSet::new();
        for &start in index.keys() {
            let mut path = Vec::new();
            let mut pid = start;
            while let Some(&next) = edges.get(&pid) {
                if !done.insert(pid) {
                    if let Some(pos) = path.iter().position(|&p| p == pid) {
                        let cut = *path[pos..].iter().min().unwrap();
                        edges.remove(&cut);
                        roots.insert(cut, "Cycle · link skipped");
                    }
                    break;
                }
                path.push(pid);
                pid = next;
            }
        }
        let mut children = BTreeMap::<_, Vec<_>>::new();
        for (child, parent) in edges {
            children.entry(parent).or_default().push(child);
        }
        let mut stack: Vec<_> = roots
            .into_iter()
            .rev()
            .map(|(pid, reason)| (pid, 0, reason))
            .collect();
        let mut nodes = Vec::with_capacity(index.len());
        while let Some((pid, depth, reason)) = stack.pop() {
            nodes.push(Node {
                record_index: index[&pid],
                pid,
                depth,
                reason,
            });
            if let Some(group) = children.get(&pid) {
                stack.extend(
                    group
                        .iter()
                        .rev()
                        .map(|&child| (child, depth + 1, "Candidate by PPID")),
                );
            }
        }
        debug_assert_eq!(nodes.len(), self.records.len());
        Tree {
            schema: "difiro.process_tree/1",
            nodes,
        }
    }

    pub(crate) fn tree_text(&self, tree: &Tree) -> String {
        let mut text = format!(
            "Process tree · {} · relations unconfirmed",
            tree.nodes.len()
        );
        for n in &tree.nodes {
            let e = &self.records[n.record_index].0;
            write!(
                text,
                "\r\n{}{} · PID {} · PPID {} · {} · byte {}",
                "│  ".repeat(n.depth),
                e.image,
                e.pid,
                e.parent_pid,
                n.reason,
                e.offset
            )
            .unwrap();
        }
        text
    }

    pub(crate) fn html_with_tree(&self, tree: Option<&Tree>) -> String {
        let Some(tree) = tree else { return self.html() };
        format!(
            "<pre style=\"white-space:pre-wrap;overflow-wrap:anywhere\">{}</pre>{}",
            crate::report::escape(&self.tree_text(tree)),
            self.html()
        )
    }
}

#[test]
fn cut_respects_time_before_pid_order_and_preserves_input() {
    let mut raw = b"DFPL0002".to_vec();
    raw.extend(4u32.to_le_bytes());
    for (pid, parent, time) in [(1u32, 3u32, 5u64), (3, 4, 2), (4, 2, 4), (2, 3, 3)] {
        raw.extend(pid.to_le_bytes());
        raw.extend(parent.to_le_bytes());
        raw.push(b'x');
        raw.extend([0; 127]);
        raw.extend(1u32.to_le_bytes());
        raw.extend(time.to_le_bytes());
    }
    let list = super::parse(&raw, super::ProcessSample::Timed).unwrap();
    let before = serde_json::to_vec(&list).unwrap();
    let view = list.tree();
    assert_eq!(
        view.nodes
            .iter()
            .map(|n| (n.pid, n.depth))
            .collect::<Vec<_>>(),
        [(3, 0), (1, 1), (2, 1), (4, 2)]
    );
    assert_eq!(view.nodes[0].reason, "Time conflict · later parent");
    assert_eq!(before, serde_json::to_vec(&list).unwrap());
    assert_eq!(list.html_with_tree(None), list.html());
    assert!(list.tree_text(&view).contains("│  │  x · PID 4 · PPID 2"));
}
