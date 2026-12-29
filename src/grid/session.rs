//! Records of a checked session in the shape of the live reports, so both
//! give the same table. A value that the session does not hold is left out
//! and shown as `Not collected`.
use serde_json::{Map, Value, json};

/// Where the rows of one source file came from.
pub struct Origin<'a> {
    pub item: &'a str,
    pub profile: &'a str,
    pub file: &'a str,
    pub sha256: &'a str,
}

impl Origin<'_> {
    fn of(&self, offset: usize) -> Value {
        json!({
            "Item": self.item,
            "Profile": self.profile,
            "Source file": self.file,
            "Byte position": offset,
            "SHA-256": self.sha256,
        })
    }
}

fn ok(value: Value) -> Value {
    json!({"state": "ok", "value": value})
}
fn state(name: &str) -> Value {
    json!({"state": name})
}
/// The value, or the Windows error of its own reading.
fn read(error: &Value, value: Value) -> Value {
    match error.as_u64() {
        Some(0) | None => ok(value),
        Some(e) => json!({"state": "failed", "error": e}),
    }
}

fn records(snapshot: &Value) -> impl Iterator<Item = (usize, &Value)> {
    let all = snapshot["records"].as_array().into_iter().flatten();
    all.map(|r| (r["offset"].as_u64().unwrap_or(0) as usize, r))
}

pub(crate) fn connection(r: crate::view::Connection, from: &Origin) -> Value {
    let part = |endpoint: &str| {
        let (address, port) = endpoint.rsplit_once(':').unwrap_or((endpoint, ""));
        let address = address.trim_start_matches('[').trim_end_matches(']');
        let port = port.parse::<u16>().map_or(Value::Null, Value::from);
        (Value::from(address), port)
    };
    let v6 = r.local.starts_with('[');
    let (address, port) = part(&r.local);
    let listening = r.state.as_deref() == Some("LISTEN");
    let mut row = json!({
        "protocol": match (r.protocol, v6) {
            ("TCP", false) => "TCP",
            ("TCP", true) => "TCPv6",
            (_, false) => "UDP",
            (_, true) => "UDPv6",
        },
        // Windows gives 0 when no process owns the row.
        "pid": r.pid.unwrap_or(0),
        "local_address": address,
        "local_port": port,
        "local_scope_id": v6.then_some(r.local_scope),
        "remote_scope_id": null,
        "provenance": from.of(r.offset),
    });
    row["state"] = r
        .state
        .map_or_else(|| state("not_applicable"), |s| ok(s.into()));
    let (address, port) = match &r.remote {
        _ if listening => (state("none"), state("none")),
        None => (state("not_applicable"), state("not_applicable")),
        Some(peer) => {
            let (address, port) = part(peer);
            if v6 {
                row["remote_scope_id"] = r.remote_scope.into();
            }
            (ok(address), ok(port))
        }
    };
    row["remote_address"] = address;
    row["remote_port"] = port;
    row
}

pub(crate) fn processes(snapshot: &Value, from: &Origin) -> Vec<Value> {
    let row = |(offset, r): (usize, &Value)| {
        let time = r.get("timing");
        let parent = match (r["parent_status"].as_str(), time) {
            (Some("zero"), _) => "none",
            (Some("absent"), _) => "exited",
            (Some("pid_match_only"), Some(t)) => match t["parent_time"].as_str() {
                Some("earlier" | "equal") => "running",
                Some("later") => "pid_reused",
                _ => "PID match only",
            },
            (Some("pid_match_only"), None) => "PID match only",
            _ => "Cycle",
        };
        let mut row = json!({
            "list": from.item,
            "pid": r["pid"],
            "parent_pid": r["parent_pid"],
            "parent_status": parent,
            "name": r["image"],
            "provenance": from.of(offset),
        });
        if let Some(t) = time {
            row["started_filetime"] = t["creation_filetime"].clone();
            row["started_utc"] = match &t["creation_utc"] {
                Value::Null => state("failed"),
                utc => ok(utc.clone()),
            };
        }
        row
    };
    records(snapshot).map(row).collect()
}

pub(crate) fn modules(snapshot: &Value, from: &Origin) -> Vec<Value> {
    let row = |(offset, r): (usize, &Value)| {
        let mut row = Map::new();
        for name in [
            "name",
            "base",
            "size_bytes",
            "last_address",
            "repeated_name",
        ] {
            row.insert(name.into(), r[name].clone());
        }
        row.insert("provenance".into(), from.of(offset));
        Value::Object(row)
    };
    records(snapshot).map(row).collect()
}

pub(crate) fn services(snapshot: &Value, from: &Origin) -> Vec<Value> {
    let row = |(offset, r): (usize, &Value)| {
        let code = |at: &str| r[at].as_u64().unwrap_or(0) as u32;
        let kind = code("service_type");
        let mut row = json!({
            "name": r["name"],
            "state": crate::live::services::state(code("state"))
                .map_or_else(|| state("failed"), |s| ok(s.into())),
            "service_type": crate::live::services::kind(kind),
            "driver": crate::live::services::driver(kind),
            "pid": match r["pid_status"].as_str() {
                Some("missing" | "uncertain") => state("failed"),
                _ if r["pid"].is_null() || r["pid"] == 0 => state("none"),
                _ => ok(r["pid"].clone()),
            },
            "provenance": from.of(offset),
        });
        if let Some(s) = r.get("startup") {
            let mode = match s["mode"].as_str().unwrap_or_default() {
                "manual" => "Manual",
                "automatic" => "Automatic",
                "delayed" => "Automatic (delayed)",
                "disabled" => "Disabled",
                "auto_unspecified" => "Automatic, delay not read",
                _ => "Unknown",
            };
            row["startup"] = read(&s["start_error"], mode.into());
        }
        if let Some(d) = r.get("details") {
            row["description"] = read(&d["description_error"], d["description"].clone());
            row["image_path"] = read(&d["image_error"], d["image"].clone());
        }
        if let Some(d) = r.get("dependencies") {
            let edges = d["edges"].as_array().into_iter().flatten();
            let names: Vec<Value> = edges.map(|e| e["name"].clone()).collect();
            row["dependencies"] = read(&d["error"], names.into());
        }
        row
    };
    records(snapshot).map(row).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grid::{Grid, Source, catalog};

    fn table(id: &str, rows: Vec<Value>) -> Grid {
        let source = Source::Session {
            case_id: "C".into(),
            session: "S".into(),
            collected_utc: "2026-12-23 14:32:05".into(),
        };
        catalog::grid(id, &json!({ id: rows }), source).unwrap()
    }
    const FROM: Origin = Origin {
        item: "item-0001",
        profile: "p",
        file: "source.bin",
        sha256: "00",
    };

    #[test]
    fn a_listener_has_no_peer_and_pid_zero_is_a_value() {
        let row = crate::view::Connection {
            offset: 4,
            protocol: "TCP",
            state: Some("LISTEN".into()),
            local: "[fe80::1]:445".into(),
            local_scope: 7,
            remote: None,
            remote_scope: 0,
            pid: None,
        };
        let g = table("connections", vec![connection(row, &FROM)]);
        let cell = |name: &str| {
            let c = g.columns.iter().position(|c| c.name == name).unwrap();
            g.rows[0].cells[c].text.as_str()
        };
        assert_eq!(cell("Process ID"), "0");
        assert_eq!(cell("Local Scope ID"), "7");
        assert_eq!(
            (cell("Remote Address"), cell("Remote Port")),
            ("None", "None")
        );
    }

    #[test]
    fn a_session_never_claims_a_checked_signature() {
        let g = table("modules", vec![json!({"name": "a.dll", "base": "0x1000"})]);
        assert_eq!(g.rows[0].cells[2].text, "Not collected");
    }
}
