//! Active Directory traces on a station: membership, logon sessions, names
//! and times of Kerberos tickets, and the Group Policy that was applied.
//! Nothing here asks a domain controller, and no ticket or key is read.
pub(super) mod files;
pub(super) mod policy;

use super::host::{Rows, properties};
use super::page::{Tab, tab};
use super::process::logon_kind;
use super::reading::{Reading, time, windows};
use super::win::logons::{self, Kerberos, Role, Session, Ticket};
use super::win::{Key, Root, number, text};
use crate::Result;
use crate::grid::spec::{self, Spec};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const POLICY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy";
const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";

pub const DOMAIN: &[Tab] = &[
    properties("Membership", [250, 430, 360]),
    tab(Spec {
        id: "logons",
        title: "Logon Sessions",
        rows: "/tables/logons",
        key: &["/id"],
        fields: &[
            spec::text("Account", 200, "/account"),
            spec::text("Domain", 150, "/domain"),
            spec::text("Logon Type", 160, "/type"),
            spec::text("Package", 100, "/package"),
            spec::utc("Logon Time", "/time"),
            spec::text("Logon Server", 140, "/server"),
            spec::text("DNS Domain", 180, "/dns_domain"),
            spec::number("Session", 80, "/session"),
            spec::text("Logon ID", 110, "/id"),
            spec::text("SID", 340, "/sid"),
            spec::text("UPN", 240, "/upn").hidden(),
            spec::list("Flags", 260, "/flags").hidden(),
            spec::utc("Last Logon", "/last_logon").hidden(),
            spec::utc("Last Failed Logon", "/last_failed").hidden(),
            spec::number("Failed Logons", 110, "/failed").hidden(),
            spec::utc("Password Set", "/password_set").hidden(),
            spec::utc("Password Must Change", "/password_must_change").hidden(),
            spec::utc("Forced Logoff", "/kick_off").hidden(),
            spec::text("Logon Script", 260, "/script").hidden(),
            spec::text("Roaming Profile", 260, "/profile").hidden(),
            spec::text("Home Folder", 260, "/home").hidden(),
        ],
        sort: Some("-Logon Time"),
    }),
    tab(Spec {
        id: "tickets",
        title: "Kerberos Tickets",
        rows: "/tables/tickets",
        key: &["/id", "/client", "/server", "/start"],
        fields: &[
            spec::text("Client", 240, "/client"),
            spec::text("Service", 340, "/server"),
            spec::text("Kind", 130, "/kind"),
            spec::utc("Start", "/start"),
            spec::utc("End", "/end"),
            spec::utc("Renew Until", "/renew"),
            spec::text("Encryption", 130, "/encryption"),
            spec::list("Flags", 320, "/flags"),
            spec::text("Session Key", 130, "/key_type"),
            spec::text("Issued By", 220, "/kdc"),
            spec::text("Logon ID", 110, "/id"),
            spec::text("Cache Flags", 110, "/cache_flags").hidden(),
        ],
        sort: Some("-Start"),
    }),
    policy::OBJECTS,
    policy::EXTENSIONS,
    policy::PROCESSING,
    policy::SCRIPTS,
    policy::GROUPS,
    files::SETTINGS,
    files::FILES,
];

pub fn domain(_: &str) -> Result<Value> {
    let mut r = Reading::new("domain");
    membership(&mut r);
    let ids = sessions(&mut r);
    tickets(&mut r, ids);
    policy::read(&mut r);
    files::read(&mut r);
    r.finish()
}

/// A key below HKEY_LOCAL_MACHINE. A missing one is not an error.
fn open(r: &mut Reading, table: &str, path: &str) -> Option<Key> {
    let got = Key::open(Root::LocalMachine, path);
    found(r, table, format!(r"HKLM\{path}"), got)
}

fn found(
    r: &mut Reading,
    table: &str,
    place: String,
    got: std::result::Result<Key, u32>,
) -> Option<Key> {
    match got {
        Err(2 | 3) => None,
        got => r.take(table, place, got.map_err(windows)),
    }
}

/// The keys below `path` with their names, numbered ones in order.
fn below(r: &mut Reading, table: &str, place: &str, key: &Key) -> Vec<(String, Key)> {
    let all = r.take(table, place, key.subkeys().map_err(windows));
    let mut names: Vec<String> = all
        .unwrap_or_default()
        .into_iter()
        .map(|k| k.name)
        .collect();
    names.sort_by_key(|n| (n.parse::<u32>().unwrap_or(u32::MAX), n.to_lowercase()));
    names
        .into_iter()
        .filter_map(|n| {
            let key = found(r, table, format!(r"{place}\{n}"), key.child(&n))?;
            Some((n, key))
        })
        .collect()
}

pub(super) fn role_name(role: u32) -> String {
    match role {
        0 => "Workstation, not in a domain".into(),
        1 => "Workstation in a domain".into(),
        2 => "Server, not in a domain".into(),
        3 => "Server in a domain".into(),
        4 => "Backup domain controller".into(),
        5 => "Primary domain controller".into(),
        n => format!("Role {n}"),
    }
}

fn add_role(rows: &mut Rows, role: &Role) {
    const METHOD: &str = "DsRoleGetPrimaryDomainInformation";
    let member = !matches!(role.role, 0 | 2);
    rows.add("Role", role_name(role.role), METHOD);
    let flat = if member { "Domain" } else { "Workgroup" };
    rows.add(flat, role.flat.clone(), METHOD);
    rows.add("DNS Domain", role.dns.clone(), METHOD);
    rows.add("Forest", role.forest.clone(), METHOD);
    let guid = role.guid.as_ref().map(|g| crate::lnk::header::guid(g));
    rows.add("Domain GUID", guid, METHOD);
    if role.flags & 9 != 0 {
        let kind = if role.flags & 8 != 0 {
            "Running, read-only"
        } else {
            "Running"
        };
        rows.add("Directory Service", kind, METHOD);
    }
}

fn membership(r: &mut Reading) {
    const T: &str = "properties";
    let mut rows = Rows(Vec::new());
    let role = logons::role().map_err(windows);
    if let Some(role) = r.take(T, "Domain role", role) {
        add_role(&mut rows, &role);
    }
    let state = format!(r"{POLICY}\State\Machine");
    let history = format!(r"{POLICY}\History");
    let named: [(&str, &[(&str, &str)]); 6] = [
        (
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
            &[
                ("DNS Suffix", "Domain"),
                ("DNS Suffix after Restart", "NV Domain"),
            ],
        ),
        (
            r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters",
            &[
                ("Site", "DynamicSiteName"),
                ("Site Set by Hand", "SiteName"),
                ("Computer Password Change Disabled", "DisablePasswordChange"),
                ("Computer Password Maximum Age", "MaximumPasswordAge"),
            ],
        ),
        (
            &state,
            &[
                ("Computer Object", "Distinguished-Name"),
                ("Site at Last Policy", "Site-Name"),
            ],
        ),
        (
            &history,
            &[
                ("Domain Controller of Last Policy", "DCName"),
                ("Computer Domain at Last Policy", "MachineDomain"),
                ("Network at Last Policy", "NetworkName"),
            ],
        ),
        (
            WINLOGON,
            &[
                ("Default Logon Domain", "DefaultDomainName"),
                ("Default Logon User", "DefaultUserName"),
                ("Cached Domain Logons Allowed", "CachedLogonsCount"),
            ],
        ),
        (
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI",
            &[
                ("Last Logged On User", "LastLoggedOnUser"),
                ("Last Logged On SAM User", "LastLoggedOnSAMUser"),
                ("Last Logged On SID", "LastLoggedOnUserSID"),
            ],
        ),
    ];
    for (path, values) in named {
        let Some(key) = open(r, T, path) else {
            continue;
        };
        for (property, name) in values {
            rows.add(property, text(&key, name), &format!(r"HKLM\{path}: {name}"));
        }
    }
    let cache = format!(r"{WINLOGON}\DomainCache");
    if let Some(key) = open(r, T, &cache) {
        let all = r.take(T, format!(r"HKLM\{cache}"), key.values().map_err(windows));
        for v in all.unwrap_or_default() {
            let dns = super::win::shown(&v);
            let shown = match dns.is_empty() {
                true => v.name.clone(),
                false => format!("{} ({dns})", v.name),
            };
            rows.add("Known Domain", shown, &format!(r"HKLM\{cache}"));
        }
    }
    let networks = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Nla\Cache\Intranet";
    if let Some(key) = open(r, T, networks) {
        for (name, _) in below(r, T, &format!(r"HKLM\{networks}"), &key) {
            rows.add("Domain Network Seen", name, &format!(r"HKLM\{networks}"));
        }
    }
    cloud(r, &mut rows);
    r.table(T, rows.0);
}

fn cloud(r: &mut Reading, rows: &mut Rows) {
    const T: &str = "properties";
    const JOIN: &str = r"SYSTEM\CurrentControlSet\Control\CloudDomainJoin";
    for (part, values) in [
        (
            "JoinInfo",
            [
                ("Entra Tenant", "TenantId"),
                ("Entra Joined By", "UserEmail"),
            ]
            .as_slice(),
        ),
        ("TenantInfo", &[("Entra Tenant Name", "DisplayName")]),
    ] {
        let path = format!(r"{JOIN}\{part}");
        let Some(key) = open(r, T, &path) else {
            continue;
        };
        for (name, key) in below(r, T, &format!(r"HKLM\{path}"), &key) {
            for (property, value) in values {
                let method = format!(r"HKLM\{path}\{name}: {value}");
                rows.add(property, text(&key, value), &method);
            }
        }
    }
}

fn id(session: u64) -> String {
    format!("0x{session:X}")
}

fn named(bits: u32, names: &[(u32, &str)]) -> Vec<String> {
    let mut out: Vec<String> = names
        .iter()
        .filter(|(b, _)| bits & b != 0)
        .map(|(_, n)| (*n).to_owned())
        .collect();
    let rest = names.iter().fold(bits, |b, (n, _)| b & !n);
    if rest != 0 {
        out.push(format!("0x{rest:X}"));
    }
    out
}

const SESSION_FLAGS: &[(u32, &str)] = &[
    (0x1, "Guest"),
    (0x2, "No encryption"),
    (0x4, "Cached credentials"),
    (0x8, "LM password used"),
    (0x20, "Extra SIDs"),
    (0x40, "Subauthentication key"),
    (0x80, "Server trust account"),
    (0x100, "NTLMv2 enabled"),
    (0x200, "Resource groups"),
    (0x400, "Profile path returned"),
    (0x800, "NTLMv2 used (NT)"),
    (0x1000, "LMv2 used"),
    (0x2000, "NTLMv2 used"),
    (0x4000, "Optimized"),
    (0x8000, "Winlogon"),
    (0x10000, "Smart card or certificate"),
    (0x20000, "Not optimized"),
    (0x40000, "No elevation"),
    (0x80000, "Managed service account"),
    (0x0100_0000, "Grace logon"),
];

const TICKET_FLAGS: &[(u32, &str)] = &[
    (0x4000_0000, "Forwardable"),
    (0x2000_0000, "Forwarded"),
    (0x1000_0000, "Proxiable"),
    (0x0800_0000, "Proxy"),
    (0x0400_0000, "May postdate"),
    (0x0200_0000, "Postdated"),
    (0x0100_0000, "Invalid"),
    (0x0080_0000, "Renewable"),
    (0x0040_0000, "Initial"),
    (0x0020_0000, "Pre-authenticated"),
    (0x0010_0000, "Hardware authenticated"),
    (0x0004_0000, "OK as delegate"),
    (0x0001_0000, "Name canonicalized"),
];

pub(super) fn encryption(kind: i32) -> String {
    match kind {
        1 => "DES-CBC-CRC".into(),
        3 => "DES-CBC-MD5".into(),
        17 => "AES-128".into(),
        18 => "AES-256".into(),
        19 => "AES-128-SHA256".into(),
        20 => "AES-256-SHA384".into(),
        23 => "RC4-HMAC".into(),
        24 => "RC4-HMAC-EXP".into(),
        n => format!("Type {n}"),
    }
}

fn some(text: &str) -> Value {
    match text {
        "" => Value::Null,
        t => t.into(),
    }
}

fn session_row(number: u64, s: &Session) -> Value {
    let mut row = json!({
        "id": id(number),
        "account": some(&s.user),
        "domain": some(&s.domain),
        "type": logon_kind(s.kind),
        "package": some(&s.package),
        "time": time(s.time),
        "server": some(&s.server),
        "dns_domain": some(&s.dns_domain),
        "session": s.session,
        "sid": s.sid,
        "upn": some(&s.upn),
    });
    if let Some(m) = &s.more {
        row["flags"] = named(m.flags, SESSION_FLAGS).into();
        row["last_logon"] = time(m.last_logon);
        row["last_failed"] = time(m.last_failed);
        row["failed"] = m.failed.into();
        row["password_set"] = time(m.password_set);
        row["password_must_change"] = time(m.password_must_change);
        row["kick_off"] = time(m.kick_off);
        row["script"] = some(&m.script);
        row["profile"] = some(&m.profile);
        row["home"] = some(&m.home);
    }
    row
}

/// Refusals of many sessions as one entry for each reason.
fn refused(r: &mut Reading, table: &str, what: &str, codes: BTreeMap<u32, usize>) {
    for (code, count) in codes {
        r.unread(table, format!("{what} ({count})"), windows(code));
    }
}

fn sessions(r: &mut Reading) -> Vec<u64> {
    const T: &str = "logons";
    let all = r.take(T, "Logon sessions", logons::sessions().map_err(windows));
    let mut rows = Vec::new();
    let mut codes = BTreeMap::new();
    let mut ids = Vec::new();
    for (number, got) in all.unwrap_or_default() {
        ids.push(number);
        match got {
            Ok(s) => rows.push(session_row(number, &s)),
            Err(e) => *codes.entry(e).or_default() += 1,
        }
    }
    refused(r, T, "Logon sessions", codes);
    r.table(T, rows);
    ids
}

fn at(name: &str, realm: &str) -> Value {
    match (name, realm) {
        ("", "") => Value::Null,
        (n, "") => n.into(),
        (n, realm) => format!("{n}@{realm}").into(),
    }
}

fn ticket_row(session: u64, t: &Ticket) -> Value {
    let service = t.server.to_lowercase();
    let kind = match service.starts_with("krbtgt/") || service == "krbtgt" {
        true => "Ticket-granting",
        false => "Service",
    };
    json!({
        "id": id(session),
        "client": at(&t.client, &t.client_realm),
        "server": at(&t.server, &t.server_realm),
        "kind": kind,
        "start": time(t.start),
        "end": time(t.end),
        "renew": time(t.renew),
        "encryption": encryption(t.encryption),
        "flags": named(t.flags & 0xFFFF_0000, TICKET_FLAGS),
        "key_type": t.key_type.map(encryption),
        "kdc": t.kdc.as_deref().map(some),
        "cache_flags": t.cache_flags.map(|f| format!("0x{f:X}")),
    })
}

/// Session 0 stands for the one of this program.
fn tickets(r: &mut Reading, mut ids: Vec<u64>) {
    const T: &str = "tickets";
    let mut rows = Vec::new();
    if ids.is_empty() {
        ids.push(0);
    }
    if let Some(k) = r.take(T, "Kerberos", Kerberos::open().map_err(windows)) {
        let mut codes = BTreeMap::new();
        for number in ids {
            match k.tickets(number) {
                Ok(all) => rows.extend(all.iter().map(|t| ticket_row(number, t))),
                Err(e) => *codes.entry(e).or_default() += 1,
            }
        }
        refused(r, T, "Tickets of logon sessions", codes);
    }
    r.table(T, rows);
}

/// The number behind a policy value that may be stored as text.
fn flag(key: &Key, name: &str) -> Option<bool> {
    number(key, name).map(|n| n != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ticket_is_told_by_names_and_times_only() {
        let t = Ticket {
            client: "ann".into(),
            client_realm: "LAB.TEST".into(),
            server: "krbtgt/LAB.TEST".into(),
            server_realm: "LAB.TEST".into(),
            start: 133_000_000_000_000_000,
            end: i64::MAX as u64,
            encryption: 18,
            flags: 0x40E1_0000,
            key_type: Some(23),
            cache_flags: Some(1),
            ..Default::default()
        };
        let row = ticket_row(0x3E7, &t);
        assert_eq!(row["client"], "ann@LAB.TEST");
        assert_eq!(row["kind"], "Ticket-granting");
        assert_eq!(row["encryption"], "AES-256");
        assert_eq!(row["key_type"], "RC4-HMAC");
        assert_eq!(row["end"], Value::Null);
        assert_eq!(row["id"], "0x3E7");
        let flags = [
            "Forwardable",
            "Renewable",
            "Initial",
            "Pre-authenticated",
            "Name canonicalized",
        ];
        assert_eq!(row["flags"], json!(flags));
        assert_eq!(named(0x8000_0001, SESSION_FLAGS), ["Guest", "0x80000000"]);
    }

    #[test]
    fn an_old_session_has_no_flags_and_a_workgroup_is_no_domain() {
        let s = Session {
            user: "ann".into(),
            kind: 2,
            ..Default::default()
        };
        let row = session_row(1, &s);
        assert_eq!(row["type"], "Interactive");
        assert_eq!(row["domain"], Value::Null);
        assert!(row.get("flags").is_none());
        let mut rows = Rows(Vec::new());
        let role = Role {
            flat: Some("WORKGROUP".into()),
            ..Default::default()
        };
        add_role(&mut rows, &role);
        assert_eq!(rows.0[1]["property"], "Workgroup");
        assert_eq!(rows.0.len(), 2);
    }

    #[cfg(windows)]
    #[test]
    fn the_session_of_this_program_gives_its_tickets() {
        let own = difiro_disk_space::logon_session().unwrap();
        let listed = logons::sessions().unwrap();
        assert!(listed.iter().any(|(id, _)| *id == own));
        for (id, got) in &listed {
            if let Ok(s) = got {
                let row = session_row(*id, s).to_string();
                assert!(!row.contains("\\u0000"), "{row}");
            }
        }
        Kerberos::open().unwrap().tickets(own).unwrap();
    }

    #[test]
    fn a_reading_without_windows_names_what_is_missing() {
        if cfg!(windows) {
            return;
        }
        let report = domain("").unwrap();
        assert_eq!(report["schema"], "difiro.live-domain/1");
        assert_eq!(report["state"], "partial");
        assert!(!report["unread"].as_array().unwrap().is_empty());
        for t in DOMAIN {
            let rows = report.pointer(t.spec.rows).and_then(Value::as_array);
            assert!(rows.is_some(), "{}", t.spec.id);
        }
    }
}
