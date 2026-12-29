//! What Windows wrote to the registry about the Group Policy it applied.
use super::{POLICY, WINLOGON, below, flag, open, some};
use crate::grid::spec::{self, Spec};
use crate::live::page::{Tab, tab};
use crate::live::reading::{Reading, time, windows};
use crate::live::win::{Key, number, text};
use crate::live::{file, net};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const GPOS: &str = "gpos";
const EXTENSION: &str = "gp-extensions";
const PROCESS: &str = "gp-processing";
const SCRIPT: &str = "gp-scripts";
const GROUP: &str = "gp-groups";

pub const OBJECTS: Tab = tab(Spec {
    id: GPOS,
    title: "Group Policy",
    rows: "/tables/gpos",
    key: &["/target", "/gpo", "/number"],
    fields: &[
        spec::text("Policy", 260, "/name"),
        spec::text("Target", 160, "/target"),
        spec::text("Status", 190, "/status"),
        spec::list("Linked To", 300, "/links"),
        spec::yes("Enforced", 90, "/enforced"),
        spec::text("Version", 110, "/version"),
        spec::text("Policy ID", 420, "/gpo"),
        spec::number("Order", 70, "/number"),
        spec::text("WMI Filter", 260, "/filter").hidden(),
        spec::text("Scope", 260, "/scope").hidden(),
        spec::text("Options", 90, "/options").hidden(),
    ],
    sort: Some("Target"),
});

pub const EXTENSIONS: Tab = tab(Spec {
    id: EXTENSION,
    title: "Extension History",
    rows: "/tables/gp-extensions",
    key: &["/target", "/extension", "/number", "/source"],
    fields: &[
        spec::text("Extension", 260, "/name"),
        spec::text("Policy", 240, "/policy"),
        spec::text("Target", 160, "/target"),
        spec::text("Linked To", 280, "/link"),
        spec::text("Version", 110, "/version"),
        spec::text("Files", 460, "/files"),
        spec::text("Policy ID", 290, "/gpo"),
        spec::utc("Written", "/written"),
        spec::text("Extension ID", 290, "/extension").hidden(),
        spec::text("Directory Path", 420, "/path").hidden(),
        spec::number("Order", 70, "/number").hidden(),
        spec::text("Source", 460, "/source").hidden(),
    ],
    sort: Some("Extension"),
});

pub const PROCESSING: Tab = tab(Spec {
    id: PROCESS,
    title: "Policy Processing",
    rows: "/tables/gp-processing",
    key: &["/target", "/extension"],
    fields: &[
        spec::text("Extension", 280, "/name"),
        spec::text("Target", 160, "/target"),
        spec::utc("Start", "/start"),
        spec::utc("End", "/end"),
        spec::text("Result", 220, "/result"),
        spec::text("Extension ID", 290, "/extension"),
    ],
    sort: Some("-Start"),
});

pub const SCRIPTS: Tab = tab(Spec {
    id: SCRIPT,
    title: "Policy Scripts",
    rows: "/tables/gp-scripts",
    key: &["/target", "/when", "/gpo", "/script", "/number"],
    fields: &[
        spec::text("Script", 320, "/script"),
        spec::text("Runs At", 100, "/when"),
        spec::text("Target", 160, "/target"),
        spec::text("Policy", 240, "/policy"),
        spec::text("Parameters", 150, "/parameters"),
        spec::text("Last Run (as stored)", 180, "/run"),
        spec::yes("PowerShell", 90, "/powershell"),
        spec::text("Files", 420, "/files"),
        spec::text("Policy ID", 290, "/gpo"),
        spec::text("Order", 70, "/number").hidden(),
        spec::text("Source", 460, "/source").hidden(),
    ],
    sort: Some("Script"),
});

pub const GROUPS: Tab = tab(Spec {
    id: GROUP,
    title: "Group Membership",
    rows: "/tables/gp-groups",
    key: &["/target", "/sid"],
    fields: &[
        spec::text("Target", 180, "/target"),
        spec::text("Group SID", 380, "/sid"),
        spec::text("Known As", 300, "/known"),
    ],
    sort: Some("Target"),
});

/// Names of the accounts with a profile, by SID.
type Names = BTreeMap<String, String>;

pub fn read(r: &mut Reading) {
    let users = net::signed_in(r, EXTENSION);
    let names: Names = file::users(r, GPOS)
        .into_iter()
        .map(|u| (u.sid, u.name))
        .collect();
    let known = extensions(r);
    let mut gpos = Vec::new();
    let mut processing = Vec::new();
    let mut scripts = Vec::new();
    let mut history = Vec::new();
    let state = format!(r"{POLICY}\State");
    if let Some(key) = open(r, GPOS, &state) {
        let place = format!(r"HKLM\{state}");
        for (name, key) in below(r, GPOS, &place, &key) {
            let (target, place) = (target(&names, &name), format!(r"{place}\{name}"));
            objects(r, &target, &place, &key, &mut gpos);
            times(r, &target, &place, &key, &known, &mut processing);
            run(r, &target, &format!(r"{place}\Scripts"), &key, &mut scripts);
        }
    }
    let mut groups = Vec::new();
    if let Some(key) = open(r, GROUP, POLICY) {
        let place = format!(r"HKLM\{POLICY}");
        run(
            r,
            "Computer",
            &format!(r"{place}\Scripts"),
            &key,
            &mut scripts,
        );
        applied(r, "Computer", &place, &key, &known, &mut history);
        members("Computer", &key, &mut groups);
        for (sid, key) in below(r, GROUP, &place, &key) {
            if sid.starts_with("S-1-") {
                let (target, place) = (target(&names, &sid), format!(r"{place}\{sid}"));
                applied(r, &target, &place, &key, &known, &mut history);
                members(&target, &key, &mut groups);
            }
        }
    }
    for (user, key) in users {
        let place = format!(r"HKU\{}\{POLICY}", user.sid);
        if let Some(key) = super::found(r, EXTENSION, place.clone(), key.child(POLICY)) {
            run(
                r,
                &user.name,
                &format!(r"{place}\Scripts"),
                &key,
                &mut scripts,
            );
            applied(r, &user.name, &place, &key, &known, &mut history);
        }
    }
    r.table(GPOS, gpos);
    r.table(EXTENSION, history);
    r.table(PROCESS, processing);
    r.table(SCRIPT, once(scripts));
    r.table(GROUP, groups);
}

fn target(names: &Names, key: &str) -> String {
    match key {
        "Machine" => "Computer".into(),
        sid => names.get(sid).cloned().unwrap_or_else(|| sid.to_owned()),
    }
}

/// Names of the client-side extensions by their GUID in upper case.
fn extensions(r: &mut Reading) -> Names {
    const CORE: &str = "{00000000-0000-0000-0000-000000000000}";
    let mut names = Names::from([(CORE.to_owned(), "Group Policy core".to_owned())]);
    let path = format!(r"{WINLOGON}\GPExtensions");
    if let Some(key) = open(r, EXTENSION, &path) {
        for (guid, key) in below(r, EXTENSION, &format!(r"HKLM\{path}"), &key) {
            if let Some(name) = text(&key, "") {
                names.insert(guid.to_uppercase(), name);
            }
        }
    }
    names
}

/// `{GUID}` within a path of the directory or of SYSVOL, in upper case.
pub fn guid(text: &str) -> Option<String> {
    text.match_indices('{')
        .filter_map(|(i, _)| text.get(i..i + 38))
        .find(|t| {
            t.ends_with('}')
                && t[1..37].bytes().enumerate().all(|(i, b)| match i {
                    8 | 13 | 18 | 23 => b == b'-',
                    _ => b.is_ascii_hexdigit(),
                })
        })
        .map(str::to_uppercase)
}

/// The same policy is named by a path, by a GUID or only as the local one.
fn same(a: &str, b: &str) -> bool {
    let local = |t: &str| {
        let t: String = t.split_whitespace().collect();
        t.eq_ignore_ascii_case("LocalGPO") || t.eq_ignore_ascii_case("LocalGroupPolicy")
    };
    match (guid(a), guid(b)) {
        (Some(a), Some(b)) => a == b,
        (None, None) => a.eq_ignore_ascii_case(b) || (local(a) && local(b)),
        _ => false,
    }
}

struct Object {
    denied: Option<bool>,
    disabled: Option<bool>,
    filter_pass: Option<bool>,
    version: Option<u64>,
}

fn status(o: &Object) -> &'static str {
    if o.denied == Some(true) {
        "Denied (security)"
    } else if o.disabled == Some(true) {
        "Disabled"
    } else if o.filter_pass == Some(false) {
        "Denied (WMI filter)"
    } else if o.version == Some(0) {
        "Not applied (empty)"
    } else {
        "Applied"
    }
}

fn version(key: &Key) -> Value {
    number(key, "Version").map_or(Value::Null, |v| format!("{v} (0x{v:X})").into())
}

fn objects(r: &mut Reading, target: &str, place: &str, key: &Key, rows: &mut Vec<Value>) {
    let mut list = |name: &str| {
        let place = format!(r"{place}\{name}");
        let key = super::found(r, GPOS, place.clone(), key.child(name));
        key.map_or_else(Vec::new, |k| below(r, GPOS, &place, &k))
    };
    let links: Vec<_> = list("GPLink-List")
        .iter()
        .map(|(_, k)| {
            let forced = flag(k, "NoOverride");
            (
                text(k, "DsPath"),
                text(k, "SOM"),
                forced,
                flag(k, "Enabled"),
            )
        })
        .collect();
    for (order, k) in list("GPO-List") {
        let gpo = text(&k, "GPOID").unwrap_or_default();
        let mine = links.iter().filter(|(path, ..)| {
            let path = path.as_deref();
            path.is_some_and(|p| same(p, &gpo))
        });
        let mine: Vec<_> = mine.collect();
        let shown: Vec<String> = mine
            .iter()
            .filter_map(|(_, som, _, on)| {
                let som = som.clone()?;
                Some(match on {
                    Some(false) => format!("{som} (link disabled)"),
                    _ => som,
                })
            })
            .collect();
        let state = Object {
            denied: flag(&k, "AccessDenied"),
            disabled: flag(&k, "GPO-Disabled"),
            filter_pass: flag(&k, "WQLFilterPass"),
            version: number(&k, "Version"),
        };
        rows.push(json!({
            "target": target,
            "number": order.parse::<u32>().ok(),
            "name": text(&k, "DisplayName").unwrap_or_else(|| gpo.clone()),
            "gpo": some(&gpo),
            "status": status(&state),
            "links": shown,
            "enforced": mine.iter().any(|l| l.2 == Some(true)),
            "version": version(&k),
            "filter": text(&k, "WQL-Id"),
            "scope": text(&k, "SOM"),
            "options": number(&k, "Options").map(|n| format!("0x{n:X}")),
        }));
    }
}

fn halves(key: &Key, name: &str) -> Value {
    let part = |end: &str| number(key, &format!("{name}{end}"));
    match (part("Hi"), part("Lo")) {
        (Some(hi), Some(lo)) => time((hi << 32) | (lo & 0xFFFF_FFFF)),
        _ => Value::Null,
    }
}

fn known_as(known: &Names, guid: &str) -> String {
    let name = known.get(&guid.to_uppercase());
    name.cloned().unwrap_or_else(|| guid.to_owned())
}

fn times(
    r: &mut Reading,
    target: &str,
    place: &str,
    key: &Key,
    known: &Names,
    rows: &mut Vec<Value>,
) {
    let place = format!(r"{place}\Extension-List");
    let Some(key) = super::found(r, PROCESS, place.clone(), key.child("Extension-List")) else {
        return;
    };
    for (guid, k) in below(r, PROCESS, &place, &key) {
        let result = number(&k, "Status").map(|code| match code as u32 {
            0 => "Completed".to_owned(),
            code => windows(code),
        });
        rows.push(json!({
            "target": target,
            "extension": guid,
            "name": known_as(known, &guid),
            "start": halves(&k, "StartTime"),
            "end": halves(&k, "EndTime"),
            "result": result,
        }));
    }
}

fn applied(
    r: &mut Reading,
    target: &str,
    place: &str,
    key: &Key,
    known: &Names,
    rows: &mut Vec<Value>,
) {
    let place = format!(r"{place}\History");
    let Some(key) = super::found(r, EXTENSION, place.clone(), key.child("History")) else {
        return;
    };
    for (extension, k) in below(r, EXTENSION, &place, &key) {
        let place = format!(r"{place}\{extension}");
        let written: BTreeMap<String, u64> = k
            .subkeys()
            .unwrap_or_default()
            .into_iter()
            .map(|s| (s.name, s.written))
            .collect();
        for (order, k) in below(r, EXTENSION, &place, &k) {
            rows.push(json!({
                "target": target,
                "extension": extension,
                "name": known_as(known, &extension),
                "number": order.parse::<u32>().ok(),
                "policy": text(&k, "DisplayName"),
                "gpo": text(&k, "GPOName"),
                "link": text(&k, "Link"),
                "version": version(&k),
                "files": text(&k, "FileSysPath"),
                "path": text(&k, "DSPath"),
                "written": written.get(&order).map(|&w| time(w)),
                "source": format!(r"{place}\{order}"),
            }));
        }
    }
}

/// A SYSTEMTIME as Windows stored it. Its time zone is not known.
fn stored(data: &[u8]) -> Option<String> {
    let (parts, []) = data.as_chunks::<2>() else {
        return None;
    };
    let [y, mo, _, d, h, mi, s, _] = parts else {
        return None;
    };
    let n = |b: &[u8; 2]| u16::from_le_bytes(*b);
    (n(y) != 0).then(|| {
        let date = format!("{:04}-{:02}-{:02}", n(y), n(mo), n(d));
        format!("{date} {:02}:{:02}:{:02}", n(h), n(mi), n(s))
    })
}

fn run(r: &mut Reading, target: &str, place: &str, key: &Key, rows: &mut Vec<Value>) {
    let Some(key) = super::found(r, SCRIPT, place.to_owned(), key.child("Scripts")) else {
        return;
    };
    for (when, k) in below(r, SCRIPT, place, &key) {
        let place = format!(r"{place}\{when}");
        for (object, k) in below(r, SCRIPT, &place, &k) {
            let place = format!(r"{place}\{object}");
            let policy = text(&k, "DisplayName");
            let gpo = text(&k, "GPOName").or_else(|| text(&k, "GPO-ID"));
            let files = text(&k, "FileSysPath");
            for (order, k) in below(r, SCRIPT, &place, &k) {
                let ran = k.value("ExecTime").ok().flatten();
                rows.push(json!({
                    "target": target,
                    "when": when,
                    "script": text(&k, "Script"),
                    "parameters": text(&k, "Parameters").map(|_| "Present, not shown"),
                    "run": ran.and_then(|v| stored(&v.data)),
                    "powershell": flag(&k, "IsPowershell"),
                    "policy": policy,
                    "gpo": gpo,
                    "files": files,
                    "number": format!("{object}.{order}"),
                    "source": format!(r"{place}\{order}"),
                }));
            }
        }
    }
}

/// Windows writes a script to several places. A row that tells when the
/// script ran is kept before one that does not.
fn once(rows: Vec<Value>) -> Vec<Value> {
    let mut kept: Vec<Value> = Vec::new();
    for row in rows {
        let same = |k: &&mut Value| {
            let keys = ["target", "when", "number", "script", "files"];
            keys.iter().all(|n| k[*n] == row[*n])
        };
        match kept.iter_mut().find(same) {
            Some(k) if k["run"].is_null() && !row["run"].is_null() => *k = row,
            Some(_) => {}
            None => kept.push(row),
        }
    }
    kept
}

/// Groups that every domain or computer has under the same number.
fn known_group(sid: &str) -> Option<&'static str> {
    if let Some(rid) = sid.strip_prefix("S-1-5-32-") {
        return Some(match rid {
            "544" => "Administrators",
            "545" => "Users",
            "546" => "Guests",
            "547" => "Power Users",
            "551" => "Backup Operators",
            "555" => "Remote Desktop Users",
            "559" => "Performance Log Users",
            "580" => "Remote Management Users",
            _ => return None,
        });
    }
    if sid.starts_with("S-1-5-21-") {
        return Some(match sid.rsplit('-').next()? {
            "512" => "Domain Admins",
            "513" => "Domain Users or None (local)",
            "514" => "Domain Guests",
            "515" => "Domain Computers",
            "516" => "Domain Controllers",
            "517" => "Cert Publishers",
            "518" => "Schema Admins",
            "519" => "Enterprise Admins",
            "520" => "Group Policy Creator Owners",
            "521" => "Read-only Domain Controllers",
            "522" => "Cloneable Domain Controllers",
            "525" => "Protected Users",
            "526" => "Key Admins",
            "527" => "Enterprise Key Admins",
            "572" => "Denied RODC Password Replication Group",
            _ => return None,
        });
    }
    Some(match sid {
        "S-1-0-0" => "Nobody",
        "S-1-1-0" => "Everyone",
        "S-1-2-0" => "Local",
        "S-1-2-1" => "Console Logon",
        "S-1-5-2" => "Network",
        "S-1-5-3" => "Batch",
        "S-1-5-4" => "Interactive",
        "S-1-5-6" => "Service",
        "S-1-5-11" => "Authenticated Users",
        "S-1-5-14" => "Remote Interactive Logon",
        "S-1-5-15" => "This Organization",
        "S-1-5-64-10" => "NTLM Authentication",
        "S-1-5-113" => "Local account",
        "S-1-5-114" => "Local account and member of Administrators",
        "S-1-18-1" => "Authentication authority asserted identity",
        "S-1-18-2" => "Service asserted identity",
        "S-1-16-4096" => "Low integrity",
        "S-1-16-8192" => "Medium integrity",
        "S-1-16-8448" => "Medium plus integrity",
        "S-1-16-12288" => "High integrity",
        "S-1-16-16384" => "System integrity",
        _ => return None,
    })
}

/// The groups of the last policy run. Windows does not renew them otherwise.
fn members(target: &str, key: &Key, rows: &mut Vec<Value>) {
    let Ok(key) = key.child("GroupMembership") else {
        return;
    };
    let mut all: Vec<(u32, String)> = key
        .values()
        .unwrap_or_default()
        .iter()
        .filter_map(|v| {
            let number = v.name.strip_prefix("Group")?.parse().ok()?;
            Some((number, crate::live::win::shown(v)))
        })
        .collect();
    all.sort();
    rows.extend(
        all.into_iter()
            .map(|(_, sid)| json!({"target": target, "known": known_group(&sid), "sid": sid})),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "{31B2F340-016D-11D2-945F-00C04FB984F9}";

    #[test]
    fn a_policy_is_found_by_its_guid_or_as_the_local_one() {
        let path = format!("LDAP://CN=Machine,cn={},cn=policies", ID.to_lowercase());
        assert_eq!(guid(&path).as_deref(), Some(ID));
        assert_eq!(guid("{31B2F340}, żółć {"), None);
        assert!(same(&path, &format!("cn={ID},cn=policies,cn=system")));
        assert!(same("LocalGPO", "Local Group Policy"));
        assert!(!same("LocalGPO", ID));
        assert!(!same("Site", "Other"));
    }

    #[test]
    fn the_first_reason_against_a_policy_is_its_status() {
        let o = |denied, disabled, pass, version| {
            status(&Object {
                denied: Some(denied),
                disabled: Some(disabled),
                filter_pass: Some(pass),
                version: Some(version),
            })
        };
        assert_eq!(o(false, false, true, 3), "Applied");
        assert_eq!(o(false, false, true, 0), "Not applied (empty)");
        assert_eq!(o(false, false, false, 3), "Denied (WMI filter)");
        assert_eq!(o(false, true, true, 3), "Disabled");
        assert_eq!(o(true, true, false, 0), "Denied (security)");
    }

    #[test]
    fn a_stored_time_is_shown_only_when_whole() {
        let parts = [2026u16, 12, 0, 27, 3, 4, 5, 6];
        let data: Vec<u8> = parts.iter().flat_map(|n| n.to_le_bytes()).collect();
        assert_eq!(stored(&data).as_deref(), Some("2026-12-27 03:04:05"));
        assert_eq!(stored(&data[..15]), None);
        assert_eq!(stored(&data[..14]), None);
        assert_eq!(stored(&[0; 16]), None);
    }

    #[test]
    fn a_script_in_two_places_is_one_row_with_its_time() {
        let row = |run: Value, script: &str| json!({"script": script, "run": run, "number": "0.0"});
        let rows = vec![
            row(Value::Null, "a.cmd"),
            row("2026".into(), "a.cmd"),
            row(Value::Null, "a.cmd"),
            row(Value::Null, "b.cmd"),
        ];
        let rows = once(rows);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["run"], "2026");
    }

    #[test]
    fn groups_are_known_by_their_number() {
        assert_eq!(known_group("S-1-5-21-1-2-3-512"), Some("Domain Admins"));
        assert_eq!(known_group("S-1-5-21-1-2-3-1105"), None);
        assert_eq!(known_group("S-1-5-32-544"), Some("Administrators"));
        assert_eq!(known_group("S-1-5-11"), Some("Authenticated Users"));
    }
}
