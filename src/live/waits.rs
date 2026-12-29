//! UI-44. What the threads of one process wait for, who holds it and whether
//! they wait for each other.
use super::page::{Tab, tab};
use super::process::{cause, same, target};
use super::reading::Reading;
use super::win::waits::{Chain, Node, Tracer};
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::refuse;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const T: &str = "waits";

pub const WAITS: &[Tab] = &[tab(Spec {
    id: T,
    title: "Wait Chains",
    rows: "/tables/waits",
    key: &["/tid", "/step"],
    fields: &[
        spec::number("TID", 80, "/tid"),
        spec::number("Step", 60, "/step"),
        spec::text("Waits For", 170, "/kind"),
        spec::text("Object", 240, "/object").or(Missing::NotApplicable),
        spec::text("Object State", 110, "/state"),
        spec::text("Held By", 180, "/holder").or(Missing::None),
        spec::number("Holder PID", 90, "/holder_pid").or(Missing::None),
        spec::number("Holder TID", 90, "/holder_tid").or(Missing::None),
        spec::text("Holder State", 130, "/holder_state").or(Missing::None),
        spec::yes("Deadlock", 80, "/deadlock"),
    ],
    sort: None,
})];

fn kind(kind: u32) -> String {
    match kind {
        1 => "Critical section",
        2 => "Window message",
        3 => "Mutex",
        4 => "ALPC call",
        5 => "COM call",
        6 => "End of a thread",
        7 => "End of a process",
        9 => "COM activation",
        10 => "Unknown object",
        11 => "Network connection",
        12 => "Network file (SMB)",
        n => return format!("Type {n}"),
    }
    .into()
}

fn state(state: u32) -> String {
    match state {
        1 => "Access denied",
        2 => "Running",
        3 => "Blocked",
        4 => "Only process known",
        5 => "Only RPC service known",
        6 => "Owned",
        7 => "Not owned",
        8 => "Abandoned",
        9 => "Unknown",
        10 => "Error",
        n => return format!("State {n}"),
    }
    .into()
}

/// One row for each object of the chain, with the thread that follows it.
fn rows(tid: u32, chain: &Chain, names: &BTreeMap<u32, String>) -> Vec<Value> {
    let mut out = Vec::new();
    for (n, node) in chain.nodes.iter().enumerate() {
        let Node::Object {
            kind: k,
            state: s,
            name,
        } = node
        else {
            continue;
        };
        let holder = match chain.nodes.get(n + 1) {
            Some(Node::Thread { state, pid, tid }) => Some((*state, *pid, *tid)),
            _ => None,
        };
        let known = |v: u32| (v != 0).then_some(v);
        out.push(json!({
            "tid": tid,
            "step": out.len() + 1,
            "kind": kind(*k),
            "object": (!name.is_empty()).then_some(name),
            "state": state(*s),
            "holder": holder.and_then(|(_, pid, _)| names.get(&pid)),
            "holder_pid": holder.and_then(|(_, pid, _)| known(pid)),
            "holder_tid": holder.and_then(|(_, _, tid)| known(tid)),
            "holder_state": holder.map(|(s, _, _)| state(s)),
            "deadlock": chain.deadlock,
        }));
    }
    out
}

fn threads(n: usize) -> String {
    format!("{n} {}", if n == 1 { "thread" } else { "threads" })
}

fn fill(
    r: &mut Reading,
    ids: &[u32],
    names: &BTreeMap<u32, String>,
    ask: impl Fn(u32) -> super::win::details::Read<Chain>,
) {
    let mut all = Vec::new();
    let mut failed: BTreeMap<u32, usize> = BTreeMap::new();
    let (mut none, mut dead, mut cut) = (0, 0, 0);
    for tid in ids {
        match ask(*tid) {
            Ok(chain) => {
                let rows = rows(*tid, &chain, names);
                none += usize::from(rows.is_empty());
                dead += usize::from(chain.deadlock);
                cut += usize::from(chain.cut);
                all.extend(rows);
            }
            Err(code) => *failed.entry(code).or_default() += 1,
        }
    }
    for (code, n) in failed {
        r.unread(T, threads(n), cause(code));
    }
    if dead != 0 {
        r.note(
            T,
            format!("Deadlock: {} of this process cannot go on, because the threads in the chain wait for each other.", threads(dead)),
        );
    }
    if none != 0 {
        r.note(
            T,
            format!("{} with no wait that Windows can trace. They run, or wait for something else, such as an event, a timer or input. Some Windows versions also do not trace critical sections.", threads(none)),
        );
    }
    if cut != 0 {
        r.note(
            T,
            format!(
                "The chains of {} go on further than Windows tells.",
                threads(cut)
            ),
        );
    }
    r.note(
        T,
        "The state of one moment. A short wait is normal, refresh to see whether it stays.",
    );
    r.table(T, all);
}

pub fn waits(scope: &str) -> Result<Value> {
    let (pid, start) = target(scope)?;
    let mut r = Reading::new(T);
    let (created, list) =
        super::threads(pid)?.ok_or_else(|| refuse(&format!("process {pid} is not running")))?;
    same(pid, start, created)?;
    match Tracer::open() {
        Ok(tracer) => {
            let names = r.take(T, "Process names", super::table());
            let names = names.unwrap_or_default();
            let names = names.into_iter().map(|p| (p.pid, p.name)).collect();
            let ids: Vec<u32> = list.iter().map(|t| t.tid).collect();
            fill(&mut r, &ids, &names, |tid| tracer.chain(tid));
        }
        Err(e) => {
            let why = match e {
                50 => "available from Windows Vista".to_owned(),
                e => cause(e),
            };
            r.unread(T, "Wait chains", why);
            r.table(T, Vec::new());
        }
    }
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn thread(state: u32, pid: u32, tid: u32) -> Node {
        Node::Thread { state, pid, tid }
    }

    fn object(kind: u32, state: u32, name: &str) -> Node {
        Node::Object {
            kind,
            state,
            name: name.into(),
        }
    }

    #[test]
    fn a_chain_becomes_one_row_for_each_object_with_its_holder() {
        let names = BTreeMap::from([(7, "lab.exe".to_owned())]);
        let ask = |tid| match tid {
            1 => Ok(Chain {
                nodes: vec![
                    thread(3, 7, 1),
                    object(1, 6, ""),
                    thread(3, 7, 2),
                    object(3, 6, r"\BaseNamedObjects\Lab"),
                    thread(3, 7, 1),
                ],
                deadlock: true,
                cut: false,
            }),
            2 => Ok(Chain {
                nodes: vec![thread(3, 7, 2)],
                ..Chain::default()
            }),
            3 => Ok(Chain {
                nodes: vec![thread(3, 7, 3), object(4, 9, ""), thread(4, 9, 0)],
                deadlock: false,
                cut: true,
            }),
            4 => Ok(Chain {
                nodes: vec![thread(3, 7, 4), object(77, 78, "x")],
                ..Chain::default()
            }),
            _ => Err(5),
        };
        let mut r = Reading::new(T);
        fill(&mut r, &[1, 2, 3, 4, 5, 6], &names, ask);
        let v = r.finish().unwrap();
        let rows = v["tables"][T].as_array().unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(
            rows[1],
            json!({
                "tid": 1, "step": 2, "kind": "Mutex", "object": r"\BaseNamedObjects\Lab",
                "state": "Owned", "holder": "lab.exe", "holder_pid": 7, "holder_tid": 1,
                "holder_state": "Blocked", "deadlock": true,
            })
        );
        assert_eq!(rows[0]["object"], Value::Null);
        assert_eq!(rows[2]["holder_pid"], 9);
        assert_eq!(rows[2]["holder"], Value::Null);
        assert_eq!(rows[2]["holder_tid"], Value::Null);
        assert_eq!(rows[3]["kind"], "Type 77");
        assert_eq!(rows[3]["state"], "State 78");
        assert_eq!(rows[3]["holder_state"], Value::Null);
        assert_eq!(v["unread"][0]["source"], "2 threads");
        assert_eq!(v["unread"][0]["error"], "access denied");
        let notes = v["notes"].to_string();
        assert!(notes.contains("Deadlock: 1 thread of"), "{notes}");
        assert!(notes.contains("1 thread with no wait"), "{notes}");
        assert!(notes.contains("chains of 1 thread go on"), "{notes}");
    }
}
