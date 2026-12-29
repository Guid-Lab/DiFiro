//! Connections, Processes, DLLs and Services. The columns follow TCPView,
//! Process Explorer and PsService.
use super::spec::{Field, Kind, Spec, field};
use super::{Column, Grid, Missing, Source, fact, tree};
use serde_json::Value;

const fn text(name: &'static str, width: u16) -> Column {
    Column::new(name, width)
}
const fn number(name: &'static str, width: u16) -> Column {
    Column::new(name, width).right()
}

const CONNECTIONS: Spec = Spec {
    id: "connections",
    title: "Connections",
    rows: "/connections",
    key: &[
        "/protocol",
        "/local_address",
        "/local_port",
        "/local_scope_id",
        "/remote_address/value",
        "/remote_port/value",
        "/pid",
        "/created_filetime",
    ],
    fields: &[
        field(text("Process Name", 176), "/process", Kind::Text),
        field(number("Process ID", 82), "/pid", Kind::Number).or(Missing::ReadFailed),
        field(text("Protocol", 74), "/protocol", Kind::Text),
        field(text("State", 112), "/state", Kind::Text),
        field(text("Local Address", 196), "/local_address", Kind::Address),
        field(number("Local Port", 78), "/local_port", Kind::Number),
        field(
            text("Remote Address", 222),
            "/remote_address",
            Kind::Address,
        ),
        field(number("Remote Port", 98), "/remote_port", Kind::Number),
        field(
            text("Create Time", 150).optional(),
            "/created_utc",
            Kind::Utc,
        ),
        field(
            number("Local Scope ID", 100).optional(),
            "/local_scope_id",
            Kind::Number,
        )
        .or(Missing::NotApplicable),
        field(
            number("Remote Scope ID", 110).optional(),
            "/remote_scope_id",
            Kind::Number,
        )
        .or(Missing::NotApplicable),
    ],
    sort: Some("Process Name"),
};

const PROCESSES: Spec = Spec {
    id: "processes",
    title: "Processes",
    rows: "/processes",
    key: &["/pid", "/started_filetime"],
    fields: &[
        field(text("Process", 262), "/name", Kind::Text),
        field(number("PID", 58), "/pid", Kind::Number),
        field(
            number("CPU Time", 96).volatile(),
            "/cpu_time",
            Kind::Duration,
        ),
        field(
            number("Working Set", 110).volatile(),
            "/working_set_bytes",
            Kind::Kilobytes,
        ),
        field(number("Threads", 66).volatile(), "/threads", Kind::Number),
        field(number("Handles", 68).volatile(), "/handles", Kind::Number),
        field(text("Start Time", 150), "/started_utc", Kind::Utc).or(Missing::NotApplicable),
        field(text("Image Path", 242), "/image", Kind::Text),
        field(
            number("Parent PID", 80).optional(),
            "/parent_pid",
            Kind::Number,
        ),
        field(
            number("Virtual Size", 120).optional().volatile(),
            "/virtual_size_bytes",
            Kind::Kilobytes,
        ),
        field(
            text("Parent Status", 130).optional(),
            "/parent_status",
            Kind::Text,
        ),
        field(number("Session", 70).optional(), "/session", Kind::Number),
    ],
    sort: None,
};

const MODULES: Spec = Spec {
    id: "modules",
    title: "DLLs",
    rows: "/modules",
    key: &["/base", "/path"],
    fields: &[
        field(text("Name", 190), "/name", Kind::Text),
        field(text("File Version", 130), "/file_version", Kind::Version),
        field(text("Signature", 120), "/signature", Kind::Text),
        field(text("Base", 160), "/base", Kind::Hex),
        field(number("Size", 96), "/size_bytes", Kind::Kilobytes),
        field(text("Path", 342), "/path", Kind::Text),
        field(
            text("Last Address", 160).optional(),
            "/last_address",
            Kind::Hex,
        ),
        field(
            text("Repeated Name", 110).optional(),
            "/repeated_name",
            Kind::YesNo,
        ),
        field(
            text("Load Reason", 130).optional(),
            "/load_reason",
            Kind::Text,
        ),
        field(
            text("Load Time (UTC)", 150).optional(),
            "/load_time_utc",
            Kind::Utc,
        ),
        field(text("Loaded By", 130).optional(), "/loaded_by", Kind::Text),
    ],
    sort: None,
};

const SERVICES: Spec = Spec {
    id: "services",
    title: "Services",
    rows: "/services",
    key: &["/name"],
    fields: &[
        field(text("Name", 160), "/name", Kind::Text),
        field(text("Description", 212), "/description", Kind::Text),
        field(text("State", 84), "/state", Kind::Text),
        field(text("Startup", 160), "/startup", Kind::Text),
        field(text("Type", 116), "/service_type", Kind::Text),
        field(number("PID", 60), "/pid", Kind::Number),
        field(text("Image Path", 246), "/image_path", Kind::Text),
        field(
            text("Display Name", 190).optional(),
            "/display_name",
            Kind::Text,
        ),
        field(text("Account", 160).optional(), "/account", Kind::Text),
        field(
            text("Dependencies", 180).optional(),
            "/dependencies",
            Kind::List,
        ),
    ],
    sort: Some("Name"),
};

fn count(rows: &[Value], at: &str, value: &str) -> usize {
    let same = |r: &&Value| r.pointer(at).is_some_and(|v| v == value);
    rows.iter().filter(same).count()
}

fn rows<'a>(report: &'a Value, spec: &Spec) -> &'a [Value] {
    let rows = report.pointer(spec.rows).and_then(Value::as_array);
    rows.map_or(&[], Vec::as_slice)
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// TCP states in the words of TCPView.
fn tcp_state(code: &str) -> Option<&'static str> {
    Some(match code {
        "CLOSED" => "Closed",
        "LISTEN" => "Listening",
        "SYN_SENT" => "Syn Sent",
        "SYN_RCVD" => "Syn Received",
        "ESTABLISHED" => "Established",
        "FIN_WAIT1" => "Fin Wait 1",
        "FIN_WAIT2" => "Fin Wait 2",
        "CLOSE_WAIT" => "Close Wait",
        "CLOSING" => "Closing",
        "LAST_ACK" => "Last Ack",
        "TIME_WAIT" => "Time Wait",
        "DELETE_TCB" => "Delete TCB",
        _ => return None,
    })
}

/// Column of the state in the table of connections.
const STATE: usize = 3;

pub fn connections(report: &Value, source: Source) -> Grid {
    let mut grid = CONNECTIONS.grid(report, source);
    let all = rows(report, &CONNECTIONS);
    const NAMES: [&str; 4] = ["TCP", "TCPv6", "UDP", "UDPv6"];
    let group = |v: &Value| {
        let name = v.get("protocol").and_then(Value::as_str);
        NAMES.into_iter().find(|n| Some(*n) == name).unwrap_or("")
    };
    for (row, raw) in grid.rows.iter_mut().zip(all) {
        row.group = group(raw);
        if let Some(name) = tcp_state(&row.cells[STATE].text) {
            row.cells[STATE] = super::Cell::text(name);
            row.details[STATE].value = name.into();
        }
        // The tool never asks the network for a name.
        row.details
            .push(fact("Address names", Missing::NotChecked.label()));
    }
    for t in report["tables"].as_array().into_iter().flatten() {
        if t["state"] != "ok" {
            grid.silent.push(group(t));
            let why = t["error"].as_u64();
            let why = why.map_or(String::new(), |c| format!(", Windows error {c}"));
            grid.unread.push(format!("{} table{why}", group(t)));
        }
    }
    let state = |name| count(all, "/state/value", name);
    grid.counts = vec![
        ("Endpoints", all.len()),
        ("Established", state("ESTABLISHED")),
        ("Listening", state("LISTEN")),
        ("Time Wait", state("TIME_WAIT")),
        ("Close Wait", state("CLOSE_WAIT")),
    ];
    grid.settled()
}

/// Rows come in tree order. A parent that started later than its child only
/// has the same number, so it is not a parent.
pub fn processes(report: &Value, source: Source) -> Grid {
    let mut grid = PROCESSES.grid(report, source);
    let all = rows(report, &PROCESSES);
    let id = |v: &Value, at: &str| v.get(at).and_then(Value::as_u64);
    let started = |v: &Value| match &v["started_filetime"] {
        Value::String(s) => s.parse::<u64>().unwrap_or(0),
        _ => 0,
    };
    let list = |v: &Value| v["list"].as_str().unwrap_or_default().to_owned();
    // Older tables can hold several process lists. Each has its own tree.
    let places: std::collections::HashMap<_, _> = all
        .iter()
        .enumerate()
        .map(|(i, v)| ((list(v), id(v, "pid")), i))
        .collect();
    let mut order: Vec<usize> = (0..all.len()).collect();
    order.sort_by_key(|i| (list(&all[*i]), started(&all[*i]), id(&all[*i], "pid")));
    let mut rank = vec![0; all.len()];
    for (place, i) in order.iter().enumerate() {
        rank[*i] = place;
    }
    let parents: Vec<Option<usize>> = order
        .iter()
        .map(|i| {
            let v = &all[*i];
            let linked = matches!(v["parent_status"].as_str(), Some("running"));
            let parent = places.get(&(list(v), id(v, "parent_pid")));
            parent.filter(|p| linked && *p != i).map(|p| rank[*p])
        })
        .collect();
    let mut old: Vec<Option<super::Row>> = std::mem::take(&mut grid.rows)
        .into_iter()
        .map(Some)
        .collect();
    for (place, depth) in tree(&parents) {
        if let Some(mut row) = old[order[place]].take() {
            row.depth = depth;
            grid.rows.push(row);
        }
    }
    for row in &mut grid.rows {
        for f in &mut row.details {
            if f.name == "Parent Status" {
                f.value = parent_status(&f.value).into();
            }
        }
        let status = &mut row.cells[10];
        if status.missing.is_none() {
            *status = super::Cell::text(parent_status(&status.text));
        }
    }
    let unread = report["unread_paths"].as_u64().unwrap_or(0) as usize;
    if unread > 0 {
        let whose = plural(unread, "process", "processes");
        grid.unread.push(format!("image path of {whose}"));
    }
    for name in report["unread_lists"].as_array().into_iter().flatten() {
        grid.unread.push(super::spec::text_of(name));
    }
    grid.counts = vec![("Processes", all.len())];
    grid.settled()
}

fn parent_status(code: &str) -> &str {
    match code {
        "running" => "Running",
        "exited" => "Exited",
        "pid_reused" => "PID reused",
        "none" => "None",
        other => other,
    }
}

pub fn modules(report: &Value, source: Source) -> Grid {
    let mut grid = MODULES.grid(report, source);
    let started = super::spec::text_of(&report["started_filetime"]);
    grid.scope = format!("{}:{started}", report["pid"]);
    let unread = report["unread_versions"].as_u64().unwrap_or(0) as usize;
    if unread > 0 {
        let whose = plural(unread, "file", "files");
        grid.unread.push(format!("version of {whose}"));
    }
    if report["load_details"]["state"] == "failed" {
        grid.unread.push("load reason and time".into());
    }
    grid.counts = vec![("DLLs", grid.rows.len())];
    // The live reading leaves the signature out. A session never had it.
    let live = matches!(grid.source, Source::Live { .. });
    for row in &mut grid.rows {
        if live && row.cells[2].missing == Some(Missing::NotCollected) {
            row.cells[2] = super::Cell::missing(Missing::NotChecked);
            row.details[2].value = Missing::NotChecked.label().into();
        }
    }
    grid.settled()
}

pub fn services(report: &Value, source: Source) -> Grid {
    let mut grid = SERVICES.grid(report, source);
    let all = rows(report, &SERVICES);
    let unread = report["unread"].as_u64().unwrap_or(0) as usize;
    if unread > 0 {
        let whose = plural(unread, "service", "services");
        grid.unread.push(format!("some values of {whose}"));
    }
    let drivers = all.iter().filter(|s| s["driver"] == true).count();
    grid.counts = vec![
        ("Services", all.len() - drivers),
        ("Drivers", drivers),
        ("Running", count(all, "/state/value", "Running")),
        ("Not readable", unread),
    ];
    grid.settled()
}

/// Every table of this module by its name.
pub fn grid(id: &str, report: &Value, source: Source) -> Option<Grid> {
    Some(match id {
        "connections" => connections(report, source),
        "processes" => processes(report, source),
        "modules" => modules(report, source),
        "services" => services(report, source),
        _ => return None,
    })
}

/// Columns of a table without a reading, for the tests and the window.
pub fn fields(id: &str) -> &'static [Field] {
    match id {
        "connections" => CONNECTIONS.fields,
        "processes" => PROCESSES.fields,
        "modules" => MODULES.fields,
        "services" => SERVICES.fields,
        _ => crate::live::page::find(id).map_or(&[], |p| p.tabs[0].spec.fields),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grid::{Look, Mark};
    use serde_json::json;

    fn live() -> Source {
        let read_utc = "2026-12-23T14:32:05.1234567Z".into();
        Source::Live { read_utc }
    }
    fn session() -> Source {
        Source::Session {
            case_id: "LAB-1".into(),
            session: "S1".into(),
            collected_utc: "2026-12-23 14:00:00".into(),
        }
    }
    fn texts(g: &Grid, column: usize) -> Vec<&str> {
        g.rows
            .iter()
            .map(|r| r.cells[column].text.as_str())
            .collect()
    }

    fn endpoint(protocol: &str, port: u16, state: Value) -> Value {
        json!({"protocol": protocol, "pid": 4, "process": {"state": "ok", "value": "System"},
            "local_address": "127.0.0.1", "local_port": port, "state": state,
            "remote_address": {"state": "none"}, "remote_port": {"state": "none"}})
    }

    #[test]
    fn socket_states_read_like_tcpview_and_an_unread_table_is_named() {
        let ok = |s: &str| json!({"state": "ok", "value": s});
        let report = json!({
            "tables": [{"protocol": "TCP", "state": "ok"}, {"protocol": "UDPv6", "state": "failed", "error": 5}],
            "connections": [
                endpoint("TCP", 445, ok("LISTEN")),
                endpoint("TCP", 50000, ok("ESTABLISHED")),
                endpoint("UDP", 53, json!({"state": "not_applicable"})),
            ],
        });
        let g = connections(&report, live());
        assert_eq!(
            texts(&g, STATE),
            ["Listening", "Established", "Not applicable"]
        );
        assert_eq!(
            g.counts[..3],
            [("Endpoints", 3), ("Established", 1), ("Listening", 1)]
        );
        assert_eq!(g.unread, ["UDPv6 table, Windows error 5"]);
        assert_eq!(
            (g.silent.as_slice(), g.state()),
            (&["UDPv6"][..], "partial")
        );
        assert_eq!(g.rows[0].details[STATE].value, "Listening");
    }

    fn process(pid: u32, parent: u32, status: &str, started: u64) -> Value {
        json!({"pid": pid, "parent_pid": parent, "parent_status": status, "name": format!("p{pid}.exe"),
            "started_filetime": started.to_string(), "threads": 1})
    }

    #[test]
    fn a_reused_pid_is_no_parent_and_a_new_process() {
        let first = json!({"processes": [
            process(30, 20, "running", 300), process(20, 10, "exited", 200),
            process(40, 30, "pid_reused", 100),
        ]});
        let g = processes(&first, live());
        let tree: Vec<_> = g
            .rows
            .iter()
            .map(|r| (r.cells[0].text.as_str(), r.depth))
            .collect();
        assert_eq!(tree, [("p40.exe", 0), ("p20.exe", 0), ("p30.exe", 1)]);
        assert_eq!(texts(&g, 10), ["PID reused", "Exited", "Running"]);
        // The same number with another start time closes one row, opens one.
        let second = json!({"processes": [
            process(30, 20, "running", 999), process(20, 10, "exited", 200),
            process(40, 30, "pid_reused", 100),
        ]});
        let next = processes(&second, live()).follow(&g);
        let marks: Vec<_> = next
            .rows
            .iter()
            .filter_map(|r| r.mark.map(|m| (r.key.as_str(), m)))
            .collect();
        assert!(
            marks
                .iter()
                .any(|(k, m)| k.contains("999") && *m == Mark::Added),
            "{marks:?}"
        );
        assert!(
            marks
                .iter()
                .any(|(k, m)| k.contains("300") && *m == Mark::Closed),
            "{marks:?}"
        );
        assert_eq!(marks.len(), 2);
    }

    #[test]
    fn live_and_session_share_columns_and_never_leave_a_blank() {
        for id in ["connections", "processes", "modules", "services"] {
            let names = |g: &Grid| g.columns.iter().map(|c| c.name).collect::<Vec<_>>();
            let list = id;
            let report = json!({ list: [{"pid": 1, "name": "a"}, {"pid": null, "name": ""}] });
            let (a, b) = (
                grid(id, &report, live()).unwrap(),
                grid(id, &report, session()).unwrap(),
            );
            assert_eq!((names(&a), a.sort), (names(&b), b.sort));
            assert_eq!(fields(id).len(), a.columns.len());
            assert_ne!(a.source.caption(), b.source.caption());
            for row in a.rows.iter().chain(&b.rows) {
                assert!(row.cells.iter().all(|c| !c.text.is_empty()), "{id}");
                assert!(row.details.iter().all(|f| !f.value.is_empty()), "{id}");
            }
            assert_eq!(
                a.tsv(&Look::of(&a)).lines().count(),
                b.tsv(&Look::of(&b)).lines().count()
            );
        }
        assert!(grid("files", &json!({}), live()).is_none());
    }

    #[test]
    fn modules_belong_to_one_process() {
        let report = json!({"pid": 88, "started_filetime": "12", "unread_versions": 1,
            "load_details": {"state": "failed", "error": 299},
            "modules": [{"name": "a.dll", "base": "0x1000", "size_bytes": 4096}]});
        let g = modules(&report, live());
        assert_eq!(g.scope, "88:12");
        assert_eq!(g.rows[0].cells[2].text, "Not checked");
        assert_eq!(g.unread, ["version of 1 file", "load reason and time"]);
    }
}
