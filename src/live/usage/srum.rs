//! `%SystemRoot%\System32\sru\SRUDB.dat`, the use of network, processor,
//! disk and battery per program and interval.
use super::{Details, anomalies, older_than_8_without, refused, words};
use crate::Result;
use crate::ese::srum::Sample;
use crate::ese::srum_app::{AppRow, Side, Value as Count};
use crate::ese::srum_energy::{Cell, Row};
use crate::ese::srum_iface::{WLAN_INTERFACES, decode_luid, hint_ssid};
use crate::ese::srum_live::{self, Live};
use crate::ese::srum_net::{ConnectionRow, Table, Time, UsageRow};
use crate::grid::Missing;
use crate::grid::spec::{self, Field, Spec};
use crate::grid::{Column, spec::Kind};
use crate::live::file::{self, User};
use crate::live::page::{Tab, tab};
use crate::live::reading::{MAX_ROWS, Reading};
use crate::live::win::{Key, Root, number, text};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

const MAX_DATABASE: u64 = 1 << 30;

const TIMESTAMP: Field = spec::utc("Timestamp", "/timestamp");
const USER_SID: Field = spec::text("User SID", 330, "/sid").hidden();
const RECORD: Field = spec::number("Auto Inc ID", 100, "/auto_inc_id").hidden();
const INTERFACE: Field = spec::text("Interface Type", 110, "/interface").or(Missing::NotCollected);
const LUID: Field = spec::text("Interface LUID", 150, "/luid").hidden();
const PROFILE_ID: Field = spec::number("Profile ID", 100, "/profile_id").hidden();
const fn count(name: &'static str, at: &'static str) -> Field {
    spec::number(name, 150, at).hidden()
}

pub const TABS: &[Tab] = &[
    tab(Spec {
        id: "srum-usage",
        title: "Network usage",
        rows: "/tables/usage",
        key: &["/id"],
        fields: &[
            TIMESTAMP,
            spec::text("Application", 300, "/application"),
            spec::text("User", 100, "/user"),
            spec::number("Bytes Sent", 116, "/sent"),
            spec::number("Bytes Received", 124, "/received"),
            INTERFACE,
            spec::text("Profile", 130, "/profile"),
            LUID,
            PROFILE_ID,
            USER_SID,
            RECORD,
            spec::text("Application State", 130, "/application_state").hidden(),
        ],
        sort: Some("-Timestamp"),
    }),
    tab(Spec {
        id: "srum-connections",
        title: "Connections",
        rows: "/tables/connections",
        key: &["/id"],
        fields: &[
            TIMESTAMP,
            spec::text("Application", 290, "/application"),
            spec::text("User", 100, "/user"),
            spec::utc("Connect Start", "/start"),
            spec::field(
                Column::new("Connected", 100).right(),
                "/connected",
                Kind::Duration,
            ),
            INTERFACE,
            spec::text("Profile", 110, "/profile"),
            LUID,
            PROFILE_ID,
            USER_SID,
            RECORD,
        ],
        sort: Some("-Timestamp"),
    }),
    tab(Spec {
        id: "srum-applications",
        title: "Application use",
        rows: "/tables/applications",
        key: &["/id"],
        fields: &[
            TIMESTAMP,
            spec::text("Application", 230, "/application"),
            spec::text("User", 84, "/user"),
            spec::number("Foreground Cycles", 132, "/fg_cycles"),
            spec::number("Background Cycles", 136, "/bg_cycles"),
            spec::number("Face Time", 78, "/face_time"),
            spec::number("Bytes Read", 106, "/read"),
            spec::number("Bytes Written", 112, "/written"),
            count("Read Operations", "/reads"),
            count("Write Operations", "/writes"),
            count("Flushes", "/flushes"),
            count("Foreground Context Switches", "/fg_switches"),
            count("Background Context Switches", "/bg_switches"),
            count("Foreground Bytes Read", "/fg_read"),
            count("Background Bytes Read", "/bg_read"),
            count("Foreground Bytes Written", "/fg_written"),
            count("Background Bytes Written", "/bg_written"),
            count("Foreground Read Operations", "/fg_reads"),
            count("Background Read Operations", "/bg_reads"),
            count("Foreground Write Operations", "/fg_writes"),
            count("Background Write Operations", "/bg_writes"),
            count("Foreground Flushes", "/fg_flushes"),
            count("Background Flushes", "/bg_flushes"),
            USER_SID,
            RECORD,
        ],
        sort: Some("-Timestamp"),
    }),
    tab(Spec {
        id: "srum-energy",
        title: "Energy",
        rows: "/tables/energy",
        key: &["/id"],
        fields: &[
            TIMESTAMP,
            spec::utc("Event Timestamp", "/event"),
            spec::number("State Transition", 120, "/transition"),
            spec::number("Charge Level", 110, "/charge"),
            spec::number("Full Charged Capacity", 150, "/full"),
            spec::number("Designed Capacity", 130, "/designed"),
            spec::number("Cycle Count", 100, "/cycles"),
            RECORD,
        ],
        sort: Some("-Timestamp"),
    }),
    tab(Spec {
        id: "srum-notifications",
        title: "Notifications",
        rows: "/tables/notifications",
        key: &["/id"],
        fields: &[
            TIMESTAMP,
            spec::text("Application", 380, "/application"),
            spec::text("User", 130, "/user"),
            spec::number("Notification Type", 140, "/type"),
            spec::number("Payload Size", 120, "/payload"),
            spec::number("Network Type", 110, "/network"),
            USER_SID,
            RECORD,
        ],
        sort: Some("-Timestamp"),
    }),
];

/// Names for the numbers of the database.
#[derive(Default)]
struct Names {
    users: Vec<User>,
    /// Wi-Fi profiles by their index. None when the registry was not read.
    profiles: Option<BTreeMap<u64, Vec<String>>>,
}

/// A value with its state. What was not stored is null, what this version of
/// the database does not have is not collected.
fn stated(state: &str, value: impl Into<Value>) -> Value {
    match state {
        "ok" | "value" => value.into(),
        "zero" => 0.into(),
        "null" | "absent" => Value::Null,
        "no_column" | "wrong_type" | "" => json!({"state": "not_collected"}),
        other => json!({"state": other}),
    }
}

fn moment(t: &Time) -> Value {
    match t.state {
        "zero" => Value::Null,
        state => stated(state, t.utc.clone()),
    }
}

fn cell(row: &Row, name: &str) -> Value {
    let Some(Cell {
        state, number, utc, ..
    }) = row.values.get(name)
    else {
        return stated("no_column", ());
    };
    if utc.is_some() || (*state == "zero" && name == "EventTimestamp") {
        return json!(utc);
    }
    stated(state, number.as_ref().and_then(|n| n.parse::<i64>().ok()))
}

impl Names {
    fn user(&self, ids: &Sample) -> Value {
        let Some(sid) = &ids.user_sid else {
            return match ids.user_state {
                "null" => Value::Null,
                _ => json!({"state": "not_collected"}),
            };
        };
        let own = self.users.iter().find(|u| u.sid == *sid);
        match (sid.as_str(), own) {
            ("S-1-5-18", _) => "SYSTEM".into(),
            ("S-1-5-19", _) => "LOCAL SERVICE".into(),
            ("S-1-5-20", _) => "NETWORK SERVICE".into(),
            (_, Some(u)) => u.name.as_str().into(),
            _ => sid.as_str().into(),
        }
    }

    /// The columns that every table has.
    fn row(&self, ids: &Sample, time: &Time) -> Value {
        json!({
            "timestamp": moment(time),
            "auto_inc_id": ids.auto_inc_id,
            "application": match &ids.app {
                Some(app) => app.as_str().into(),
                None if ids.app_state == "null" => Value::Null,
                None => json!({"state": "not_collected"}),
            },
            "user": self.user(ids),
            "sid": ids.user_sid,
        })
    }

    /// The interface and the Wi-Fi profile of a network row.
    fn network(&self, row: &mut Value, luid: Option<i64>, profile: Option<i32>) {
        let mut details = Details::default();
        row["interface"] = luid.map(|l| interface(decode_luid(l).if_type)).into();
        row["luid"] = json!(luid.map(|l| decode_luid(l).luid_hex));
        row["profile_id"] = json!(profile);
        row["profile"] = match profile {
            None | Some(0) => Value::Null,
            Some(id) => {
                let of = self.profiles.as_ref();
                let of = of.map(|p| p.get(&u64::from(id as u32)).map_or(&[][..], |v| v));
                match of {
                    Some([one]) => one.as_str().into(),
                    Some([]) => {
                        details.add("Profile Check", "Not among the profiles of this computer");
                        json!({"state": "not_collected"})
                    }
                    Some(many) => {
                        details.add("Possible Profiles", many.join("; "));
                        json!({"state": "not_collected"})
                    }
                    None => json!({"state": "not_collected"}),
                }
            }
        };
        if !details.0.is_empty() {
            row["details"] = details.0.into();
        }
    }
}

/// Interface type of IANA in the words of Windows.
fn interface(kind: u16) -> String {
    match kind {
        6 => "Ethernet".into(),
        23 => "PPP".into(),
        24 => "Loopback".into(),
        53 => "Virtual".into(),
        71 => "Wi-Fi".into(),
        131 => "Tunnel".into(),
        237 => "WiMAX".into(),
        243 | 244 => "Mobile".into(),
        other => format!("Type {other}"),
    }
}

fn usage(n: &Names, u: &UsageRow) -> Value {
    let mut row = n.row(&u.ids, &u.timestamp);
    row["sent"] = stated(u.sent.state, u.sent.bytes);
    row["received"] = stated(u.received.state, u.received.bytes);
    row["application_state"] = match u.ids.app_state {
        "null" => Value::Null,
        state => words(state).into(),
    };
    n.network(&mut row, u.interface_luid, u.l2_profile_id);
    row
}

fn connection(n: &Names, c: &ConnectionRow) -> Value {
    let mut row = n.row(&c.ids, &c.timestamp);
    row["start"] = moment(&c.start);
    let ticks = |s: i64| u64::try_from(s).ok()?.checked_mul(10_000_000);
    let time = |s| ticks(s).map(crate::live::cpu_time);
    row["connected"] = match c.connected.state {
        "zero" => time(0).into(),
        state => stated(state, c.connected.seconds.and_then(time)),
    };
    n.network(&mut row, c.interface_luid, c.l2_profile_id);
    row
}

type Get = fn(&Side) -> &Count;

fn application(n: &Names, a: &AppRow) -> Value {
    let mut row = n.row(&a.ids, &a.timestamp);
    let one = |c: &Count| stated(c.state, c.value);
    row["face_time"] = one(&a.face_time);
    let names: [(&str, &str, Get); 7] = [
        ("cycles", "", |s| &s.cycle_time),
        ("switches", "", |s| &s.context_switches),
        ("read", "read", |s| &s.bytes_read),
        ("written", "written", |s| &s.bytes_written),
        ("reads", "reads", |s| &s.read_operations),
        ("writes", "writes", |s| &s.write_operations),
        ("flushes", "flushes", |s| &s.flushes),
    ];
    for (name, both, get) in names {
        let (fg, bg) = (get(&a.foreground), get(&a.background));
        row[format!("fg_{name}")] = one(fg);
        row[format!("bg_{name}")] = one(bg);
        if !both.is_empty() {
            row[both] = match (fg.value, bg.value) {
                (Some(f), Some(b)) => f.checked_add(b).into(),
                (None, _) => one(fg),
                _ => one(bg),
            };
        }
    }
    row
}

fn energy(n: &Names, e: &Row) -> Value {
    let mut row = n.row(&e.ids, &e.timestamp);
    for (at, name) in [
        ("event", "EventTimestamp"),
        ("transition", "StateTransition"),
        ("charge", "ChargeLevel"),
        ("full", "FullChargedCapacity"),
        ("designed", "DesignedCapacity"),
        ("cycles", "CycleCount"),
    ] {
        row[at] = cell(e, name);
    }
    row
}

fn notification(n: &Names, p: &Row) -> Value {
    let mut row = n.row(&p.ids, &p.timestamp);
    row["type"] = cell(p, "NotificationType");
    row["payload"] = cell(p, "PayloadSize");
    row["network"] = cell(p, "NetworkType");
    row
}

fn put<R, S>(
    r: &mut Reading,
    name: &str,
    source: &str,
    t: &Table<R, S>,
    row: impl Fn(&R) -> Value,
) {
    match t.state {
        "missing" => r.note(name, "This version of Windows does not have the table."),
        "rows" | "empty" => {}
        _ => r.unread(name, source, "the table was read only in part"),
    }
    if t.rows_cut > 0 {
        let text = format!(
            "The newest {} of {} rows are shown.",
            t.rows.len(),
            t.rows_total
        );
        r.row_limit(name, text);
    }
    let mut seen = HashSet::new();
    let rows = t.rows.iter().map(row).enumerate().map(|(n, mut row)| {
        let id = row["auto_inc_id"].as_i64().filter(|id| seen.insert(*id));
        row["id"] = id.map_or_else(|| format!("row {n}").into(), Value::from);
        row
    });
    r.table(name, rows.collect());
}

fn fill(r: &mut Reading, source: &str, live: &Live, names: &Names) {
    if !live.clean {
        r.note(
            "usage",
            "The database is in use by Windows. The last hour or more may be only in its logs, \
             which are not read.",
        );
    }
    if !live.catalog_complete {
        r.unread("usage", source, "the list of tables was read only in part");
    }
    if !matches!(live.map_state, "read" | "empty") {
        let why = "the names of applications and users were read only in part";
        r.unread("usage", source, why);
    }
    let found = live.findings.iter().map(|f| (f.kind, f.code));
    if let Value::String(text) = anomalies(found) {
        r.note("usage", text + ".");
    }
    put(r, "usage", source, &live.usage, |u| usage(names, u));
    put(r, "connections", source, &live.connectivity, |c| {
        connection(names, c)
    });
    put(r, "applications", source, &live.resources, |a| {
        application(names, a)
    });
    r.note(
        "applications",
        "Bytes, operations and flushes are foreground and background together. \
         The unit of Face Time is not documented.",
    );
    put(r, "energy", source, &live.energy, |e| energy(names, e));
    put(r, "notifications", source, &live.notifications, |p| {
        notification(names, p)
    });
}

fn collect(r: &mut Reading, path: &Path, names: impl FnOnce(&mut Reading) -> Names) {
    let source = path.to_string_lossy().into_owned();
    let Some(bytes) = r.take("usage", &source, file::read(path, MAX_DATABASE)) else {
        return;
    };
    let live = srum_live::read(bytes, MAX_ROWS).map_err(|e| refused(&e));
    if let Some(live) = r.take("usage", &source, live) {
        let names = names(r);
        fill(r, &source, &live, &names);
    }
}

/// Names of the Wi-Fi profiles by index. Nothing else of a profile is read.
fn profiles() -> std::result::Result<BTreeMap<u64, Vec<String>>, u32> {
    let path = format!(r"SOFTWARE\{WLAN_INTERFACES}");
    let mut out = BTreeMap::<u64, Vec<String>>::new();
    // The key is missing on a computer without the Wi-Fi service.
    let root = match Key::open(Root::LocalMachine, &path) {
        Err(2) => return Ok(out),
        root => root?,
    };
    for card in root.subkeys()? {
        let Ok(all) = root.child(&format!(r"{}\Profiles", card.name)) else {
            continue;
        };
        for one in all.subkeys()? {
            let Ok(key) = all.child(&one.name) else {
                continue;
            };
            let Some(index) = number(&key, "ProfileIndex") else {
                continue;
            };
            let name = key.child("MetaData").ok().and_then(|m| {
                let hint = |name| {
                    let raw = m.value(name).ok()??;
                    String::from_utf8(hint_ssid(&raw.data)?).ok()
                };
                text(&m, "Description")
                    .or_else(|| hint("Channel Hints"))
                    .or_else(|| hint("Band Channel Hints"))
            });
            let names = out.entry(index).or_default();
            let name = name.unwrap_or_else(|| one.name.clone());
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    Ok(out)
}

pub fn read(_: &str) -> Result<Value> {
    let mut r = Reading::new("srum");
    let path = file::system_root().join(r"System32\sru\SRUDB.dat");
    if older_than_8_without(&path) {
        r.note(
            "usage",
            "SRUM came with Windows 8. This older Windows does not have the database.",
        );
        return r.finish();
    }
    collect(&mut r, &path, |r| Names {
        users: file::users(r, "usage"),
        profiles: r.take(
            "usage",
            format!(r"HKLM\SOFTWARE\{WLAN_INTERFACES}"),
            profiles().map_err(crate::live::reading::windows),
        ),
    });
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::super::tests::Dir;
    use super::*;
    use crate::ese::{srum_app, srum_energy, srum_net};

    fn of(name: &str, bytes: &[u8]) -> Value {
        let d = Dir::new(&format!("srum-{name}"));
        let path = d.0.join("SRUDB.dat");
        std::fs::write(&path, bytes).unwrap();
        let mut r = Reading::new("srum");
        collect(&mut r, &path, |_| Names {
            users: vec![User {
                name: "anna".into(),
                sid: "S-1-5-21-1-2-3-1001".into(),
                path: r"C:\Users\anna".into(),
            }],
            profiles: Some(BTreeMap::from([(7, vec!["office".into()])])),
        });
        r.finish().unwrap()
    }

    #[test]
    fn omitted_usage_rows_are_named_in_the_reading() {
        let bytes = srum_net::build::bytes(&srum_net::build::standard());
        let live = srum_live::read(bytes, 1).unwrap();
        let mut r = Reading::new("srum");
        fill(&mut r, "Lab", &live, &Names::default());
        let report = r.finish().unwrap();
        assert_eq!(report["state"], "partial");
        assert!(
            report["unread"]
                .as_array()
                .unwrap()
                .iter()
                .any(|u| u["source"] == "Row limit"
                    && u["table"] == "usage"
                    && u["error"] == "The newest 1 of 4 rows are shown.")
        );
    }

    #[test]
    fn network_tables_have_programs_users_and_profiles() {
        let v = of("net", &srum_net::build::bytes(&srum_net::build::standard()));
        let u = v["tables"]["usage"].as_array().unwrap();
        assert_eq!(u.len(), 4, "{v}");
        assert_eq!((&u[0]["sent"], &u[1]["sent"]), (&json!(1000), &json!(0)));
        assert_eq!(u[2]["sent"], Value::Null);
        assert_eq!(u[0]["timestamp"], "2025-12-18T12:00:00.0000000Z");
        assert_eq!(
            (&u[0]["interface"], &u[0]["profile"]),
            (&json!("Ethernet"), &Value::Null)
        );
        assert!(
            u[0]["application"].is_string() && u[0]["user"].is_string(),
            "{}",
            u[0]
        );
        let c = &v["tables"]["connections"];
        assert_eq!(c[0]["connected"], "1:00:00.000");
        assert_eq!(c[0]["profile"], "office");
        assert_eq!(c[5]["start"], Value::Null);
        assert_eq!(c[0]["user"], "SYSTEM", "{}", c[0]);
        assert_eq!(v["tables"]["energy"], json!([]));
        assert!(v["notes"].to_string().contains("does not have the table"));
        assert!(v.to_string().is_ascii());
    }

    #[test]
    fn both_sides_are_added_only_when_both_were_read() {
        let v = of("app", &srum_app::build::bytes(&srum_app::build::standard()));
        let rows = v["tables"]["applications"].as_array().unwrap();
        assert!(!rows.is_empty(), "{v}");
        for row in rows {
            let n = |at: &str| row[at].as_u64();
            match (n("fg_read"), n("bg_read")) {
                (Some(f), Some(b)) => assert_eq!(n("read"), Some(f + b)),
                _ => assert_eq!(n("read"), None),
            }
        }
    }

    #[test]
    fn battery_and_notification_rows() {
        let all = srum_energy::build::bytes(&srum_energy::build::standard());
        let v = of("energy", &all);
        let e = v["tables"]["energy"].as_array().unwrap();
        assert_eq!(
            (&e[0]["charge"], &e[0]["cycles"]),
            (&json!(30_000), &json!(12))
        );
        assert_eq!(
            (&e[1]["event"], &e[1]["cycles"]),
            (&Value::Null, &Value::Null)
        );
        let n = &v["tables"]["notifications"];
        assert_eq!(
            (&n[0]["payload"], &n[2]["network"]),
            (&json!(1024), &json!(-1))
        );
    }

    #[test]
    fn a_damaged_or_missing_database_is_unread() {
        let v = of("bad", b"not a database");
        assert_eq!(
            v["unread"][0]["error"],
            "damaged or unknown format: header rejected"
        );
        let mut r = Reading::new("srum");
        collect(&mut r, Path::new("/none/SRUDB.dat"), |_| Names::default());
        let v = r.finish().unwrap();
        assert_eq!((&v["state"], &v["tables"]), (&json!("partial"), &json!({})));
    }
}
