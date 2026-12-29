//! AD-05 to AD-08. Active Directory of this domain controller, or of a copy of
//! ntds.dit: accounts, groups, policies, trusts and what changed when. Columns
//! that hold password hashes or keys are never read.
use super::domain::files::{self, target};
use super::domain::policy::guid;
use super::domain::role_name;
use super::file;
use super::host::{Rows, properties};
use super::net::{entries, wide};
use super::page::{Tab, tab};
use super::reading::{Reading, failed, windows};
use super::win::{Key, Root, ldap, logons, text};
use crate::Result;
use crate::ad::ldap::read as query;
use crate::ad::tables::{Directory, Sysvol};
use crate::ese::ntds::{self, Loaded};
use crate::grid::spec::{self, Field, Spec};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

const T: &str = "properties";
const SCRIPTS: &str = "ad-scripts";
const POLICIES: &str = "ad-policies";
const NETLOGON: &str = r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters";

const ACCOUNT: &[Field] = &[
    spec::text("Account", 190, "/account"),
    spec::text("Name", 170, "/name"),
    spec::yes("Enabled", 75, "/enabled"),
    spec::list("Options", 260, "/options"),
    spec::utc("Password Set", "/password_set"),
    spec::utc("Last Logon", "/last_logon"),
    spec::utc("Last Logon (replicated)", "/last_logon_replicated"),
    spec::number("Logons", 75, "/logons"),
    spec::utc("Created", "/created"),
    spec::utc("Changed", "/changed"),
    spec::yes("Admin Count", 100, "/admin_count"),
    spec::list("SID History", 260, "/sid_history"),
    spec::yes("Key Credentials", 120, "/key_credentials"),
    spec::list("Service Names", 300, "/services"),
    spec::list("Encryption", 180, "/encryption"),
    spec::text("Primary Group", 150, "/primary_group"),
    spec::number("Password Writes", 120, "/password_writes"),
    spec::utc("Expires", "/expires"),
    spec::number("Bad Passwords", 110, "/bad_passwords").hidden(),
    spec::utc("Last Bad Password", "/bad_password").hidden(),
    spec::utc("Locked", "/locked").hidden(),
    spec::text("UPN", 220, "/upn"),
    spec::text("Description", 260, "/description"),
    spec::text("Role", 160, "/role"),
    spec::text("DNS Name", 220, "/dns_name"),
    spec::text("System", 220, "/system"),
    spec::text("System Version", 130, "/system_version"),
    spec::text("SID", 340, "/sid"),
    spec::text("Distinguished Name", 460, "/dn"),
];

const fn table(
    id: &'static str,
    title: &'static str,
    rows: &'static str,
    key: &'static [&'static str],
    fields: &'static [Field],
    sort: &'static str,
) -> Tab {
    tab(Spec {
        id,
        title,
        rows,
        key,
        fields,
        sort: Some(sort),
    })
}

pub const DIRECTORY: &[Tab] = &[
    properties("Overview", [250, 430, 360]),
    table(
        "ad-users",
        "Users",
        "/tables/ad-users",
        &["/dn"],
        ACCOUNT,
        "Account",
    ),
    table(
        "ad-computers",
        "Computers",
        "/tables/ad-computers",
        &["/dn"],
        ACCOUNT,
        "Account",
    ),
    table(
        "ad-groups",
        "Groups",
        "/tables/ad-groups",
        &["/dn"],
        &[
            spec::text("Group", 240, "/group"),
            spec::text("Scope", 110, "/scope"),
            spec::text("Category", 110, "/category"),
            spec::number("Members", 80, "/members"),
            spec::yes("Built In", 75, "/built_in"),
            spec::yes("Admin Count", 100, "/admin_count"),
            spec::utc("Created", "/created"),
            spec::utc("Changed", "/changed"),
            spec::text("Manager", 200, "/manager"),
            spec::text("Description", 360, "/description"),
            spec::text("SID", 340, "/sid"),
            spec::text("Distinguished Name", 460, "/dn"),
        ],
        "Group",
    ),
    table(
        "ad-privileged",
        "Privileged Members",
        "/tables/ad-privileged",
        &["/group_sid", "/dn"],
        &[
            spec::text("Group", 210, "/group"),
            spec::text("Account", 190, "/account"),
            spec::text("Class", 100, "/class"),
            spec::yes("Direct", 70, "/direct"),
            spec::text("Path", 360, "/path"),
            spec::text("Membership", 120, "/how"),
            spec::yes("Enabled", 75, "/enabled"),
            spec::utc("Password Set", "/password_set"),
            spec::utc("Last Logon", "/last_logon"),
            spec::text("SID", 340, "/sid"),
            spec::text("Group SID", 340, "/group_sid").hidden(),
            spec::text("Distinguished Name", 460, "/dn"),
        ],
        "Group",
    ),
    table(
        "ad-memberships",
        "Memberships",
        "/tables/ad-memberships",
        &["/group_dn", "/dn", "/state"],
        &[
            spec::text("Group", 220, "/group"),
            spec::text("Member", 220, "/member"),
            spec::text("Class", 100, "/class"),
            spec::text("State", 110, "/state"),
            spec::utc("Added", "/added"),
            spec::utc("Removed", "/removed"),
            spec::utc("Changed", "/changed"),
            spec::number("Version", 75, "/version"),
            spec::text("SID", 340, "/sid"),
            spec::text("Group SID", 340, "/group_sid").hidden(),
            spec::text("Distinguished Name", 460, "/dn"),
            spec::text("Group Distinguished Name", 460, "/group_dn").hidden(),
        ],
        "Group",
    ),
    table(
        "ad-delegation",
        "Delegation",
        "/tables/ad-delegation",
        &["/account", "/sid", "/kind", "/to"],
        &[
            spec::text("Account", 200, "/account"),
            spec::text("Kind", 230, "/kind"),
            spec::text("To", 320, "/to"),
            spec::text("Note", 280, "/note"),
            spec::yes("Enabled", 75, "/enabled"),
            spec::text("Class", 100, "/class"),
            spec::text("SID", 340, "/sid"),
            spec::text("Distinguished Name", 460, "/dn"),
        ],
        "Account",
    ),
    table(
        "ad-passwords",
        "Password Policies",
        "/tables/ad-passwords",
        &["/dn"],
        &[
            spec::text("Policy", 220, "/policy"),
            spec::list("Applies To", 260, "/applies"),
            spec::number("Precedence", 95, "/precedence"),
            spec::number("Minimum Length", 120, "/length"),
            spec::number("History", 75, "/history"),
            spec::yes("Complexity", 90, "/complexity"),
            spec::yes("Reversible Encryption", 160, "/reversible"),
            spec::text("Maximum Age", 110, "/max_age"),
            spec::text("Minimum Age", 110, "/min_age"),
            spec::number("Lockout Threshold", 130, "/threshold"),
            spec::text("Lockout Duration", 130, "/duration"),
            spec::text("Lockout Window", 120, "/window"),
            spec::utc("Changed", "/changed"),
            spec::text("Distinguished Name", 460, "/dn"),
        ],
        "Policy",
    ),
    table(
        "ad-trusts",
        "Trusts",
        "/tables/ad-trusts",
        &["/dn"],
        &[
            spec::text("Partner", 220, "/partner"),
            spec::text("NetBIOS Name", 130, "/flat"),
            spec::text("Direction", 110, "/direction"),
            spec::text("Kind", 220, "/kind"),
            spec::list("Attributes", 320, "/attributes"),
            spec::list("Encryption", 180, "/encryption"),
            spec::utc("Incoming Key Changed", "/incoming_key"),
            spec::utc("Outgoing Key Changed", "/outgoing_key"),
            spec::utc("Created", "/created"),
            spec::utc("Changed", "/changed"),
            spec::text("SID", 340, "/sid"),
            spec::text("Distinguished Name", 460, "/dn"),
        ],
        "Partner",
    ),
    table(
        POLICIES,
        "Group Policies",
        "/tables/ad-policies",
        &["/id", "/dn"],
        &[
            spec::text("Policy", 240, "/policy"),
            spec::text("Status", 200, "/status"),
            spec::number("Links", 60, "/links"),
            spec::text("State", 210, "/state"),
            spec::number("Computer Version", 130, "/computer"),
            spec::number("Computer Version (SYSVOL)", 190, "/computer_sysvol"),
            spec::number("User Version", 100, "/user"),
            spec::number("User Version (SYSVOL)", 165, "/user_sysvol"),
            spec::text("WMI Filter", 200, "/filter"),
            spec::utc("Created", "/created"),
            spec::utc("Changed", "/changed"),
            spec::text("Policy ID", 290, "/id"),
            spec::text("Path", 460, "/path"),
            spec::text("Distinguished Name", 460, "/dn"),
        ],
        "Policy",
    ),
    table(
        "ad-links",
        "Policy Links",
        "/tables/ad-links",
        &["/dn", "/order", "/id"],
        &[
            spec::text("Place", 260, "/place"),
            spec::text("Kind", 150, "/kind"),
            spec::number("Order", 65, "/order"),
            spec::text("Policy", 240, "/policy"),
            spec::yes("Enabled", 75, "/enabled"),
            spec::yes("Enforced", 80, "/enforced"),
            spec::yes("Inheritance Blocked", 145, "/blocked"),
            spec::text("State", 140, "/state"),
            spec::utc("Changed", "/changed"),
            spec::text("Policy ID", 290, "/id"),
            spec::text("Distinguished Name", 460, "/dn"),
        ],
        "Place",
    ),
    table(
        SCRIPTS,
        "Policy Scripts",
        "/tables/ad-scripts",
        &["/path", "/when", "/number"],
        &[
            spec::text("Script", 300, "/script"),
            spec::text("Runs At", 100, "/when"),
            spec::text("Target", 110, "/target"),
            spec::text("Policy", 240, "/policy"),
            spec::text("Parameters", 150, "/parameters"),
            spec::yes("PowerShell", 95, "/powershell"),
            spec::number("Order", 65, "/number"),
            spec::text("Policy ID", 290, "/gpo"),
            spec::text("Path", 620, "/path"),
        ],
        "Policy",
    ),
    files::SETTINGS,
    files::FILES,
    table(
        "ad-templates",
        "Certificate Templates",
        "/tables/ad-templates",
        &["/dn"],
        &[
            spec::text("Template", 240, "/title"),
            spec::list("Published By", 200, "/authorities"),
            spec::list("Usage", 320, "/usage"),
            spec::list("Subject", 280, "/subject"),
            spec::list("Enrollment", 280, "/enrollment"),
            spec::list("Private Key", 220, "/key"),
            spec::number("Signatures Required", 145, "/signatures"),
            spec::list("Issuance Policies", 240, "/policies"),
            spec::number("Schema Version", 120, "/version"),
            spec::utc("Created", "/created"),
            spec::utc("Changed", "/changed"),
            spec::text("Name", 200, "/name"),
            spec::text("OID", 340, "/oid").hidden(),
            spec::text("Distinguished Name", 460, "/dn"),
        ],
        "Template",
    ),
    table(
        "ad-authorities",
        "Certificate Authorities",
        "/tables/ad-authorities",
        &["/dn"],
        &[
            spec::text("Authority", 260, "/authority"),
            spec::text("Host", 260, "/host"),
            spec::list("Templates", 460, "/templates"),
            spec::utc("Created", "/created"),
            spec::utc("Changed", "/changed"),
            spec::text("Distinguished Name", 460, "/dn"),
        ],
        "Authority",
    ),
    table(
        "ad-dns",
        "DNS Zones",
        "/tables/ad-dns",
        &["/dn"],
        &[
            spec::text("Zone", 300, "/zone"),
            spec::text("Partition", 260, "/partition"),
            spec::yes("Deleted", 75, "/deleted"),
            spec::utc("Created", "/created"),
            spec::utc("Changed", "/changed"),
            spec::text("Distinguished Name", 460, "/dn"),
        ],
        "Zone",
    ),
    table(
        "ad-changes",
        "Changes",
        "/tables/ad-changes",
        &["/dn", "/attribute"],
        &[
            spec::utc("Time", "/time"),
            spec::text("Object", 240, "/object"),
            spec::text("Class", 150, "/class"),
            spec::text("Attribute", 240, "/attribute"),
            spec::number("Version", 75, "/version"),
            spec::number("USN", 90, "/usn"),
            spec::text("Origin", 300, "/origin"),
            spec::text("Distinguished Name", 460, "/dn"),
        ],
        "-Time",
    ),
    table(
        "ad-deleted",
        "Deleted Objects",
        "/tables/ad-deleted",
        &["/guid", "/dn"],
        &[
            spec::text("Name", 240, "/name"),
            spec::text("Class", 150, "/class"),
            spec::text("Account", 190, "/account"),
            spec::utc("Deleted", "/deleted"),
            spec::yes("Recycled", 80, "/recycled"),
            spec::text("Last Parent", 360, "/parent"),
            spec::utc("Created", "/created"),
            spec::utc("Changed", "/changed"),
            spec::text("SID", 340, "/sid"),
            spec::text("GUID", 290, "/guid"),
            spec::text("Distinguished Name", 460, "/dn"),
        ],
        "-Deleted",
    ),
];

/// `scope` is empty for this domain controller, or the path of an ntds.dit.
pub fn directory(scope: &str) -> Result<Value> {
    let mut r = Reading::new("directory");
    let mut rows = Rows(Vec::new());
    match scope {
        "" => live(&mut r, &mut rows),
        path => copy(&mut r, &mut rows, Path::new(path)),
    }
    r.table(T, rows.0);
    r.finish()
}

fn live(r: &mut Reading, rows: &mut Rows) {
    const FROM: &str = "DsRoleGetPrimaryDomainInformation";
    let Some(role) = r.take(T, FROM, logons::role().map_err(windows)) else {
        return;
    };
    rows.add("Source", "This computer", "");
    rows.add("Role", role_name(role.role), FROM);
    if !matches!(role.role, 4 | 5) {
        let text = "This computer is not a domain controller. Open a copy of ntds.dit instead.";
        rows.add("State", "Not a domain controller", FROM);
        r.note(T, text);
        return;
    }
    const LDAP: &str = "LDAP, localhost:389";
    let got = ldap::Ldap::local().and_then(|d| query(&d));
    let Some(found) = r.take(T, LDAP, got.map_err(windows)) else {
        return;
    };
    let state = match found.unread.is_empty() && !found.cut {
        true => "Read",
        false => "Partly read",
    };
    rows.add("State", state, LDAP);
    rows.add("Domain controller", found.host, "dnsHostName");
    for (what, code) in found.unread {
        r.unread(T, what, windows(code));
    }
    if found.cut {
        r.unread(T, LDAP, "too many objects, the rest was not read");
    }
    let d = Directory::new(&found.objects);
    let place = Key::open(Root::LocalMachine, NETLOGON)
        .ok()
        .and_then(|k| text(&k, "SysVol"));
    let sysvol = place
        .zip(d.dns_name())
        .map(|(p, dns)| Path::new(&p).join(dns).join("Policies"));
    show(r, rows, &d, sysvol.filter(|p| p.is_dir()));
}

fn copy(r: &mut Reading, rows: &mut Rows, path: &Path) {
    let shown = path.display().to_string();
    rows.add("Source", shown.clone(), "Copy of the database");
    let mut findings = Vec::new();
    let got = ntds::read(path, &mut findings);
    let Some(l) = r.take(T, &shown, got.map_err(|e| failed(&e))) else {
        return;
    };
    about(rows, &l);
    if !matches!(l.state, "read" | "partial") {
        r.unread(T, &shown, state(l.state));
    }
    // A damaged page of a tree that is walked twice is one problem.
    let mut told = BTreeSet::new();
    for f in findings.iter().filter(|f| f.kind == "anomaly") {
        if told.insert(&f.text) {
            r.unread(T, &shown, &f.text);
        }
    }
    for ((what, why), n) in &l.unread {
        r.unread(T, what, format!("{} ({n})", reason(why)));
    }
    let d = Directory::new(&l.objects);
    let sysvol = d.dns_name().and_then(|dns| beside(path, &dns));
    show(r, rows, &d, sysvol);
}

fn state(of: &str) -> &str {
    match of {
        "read" => "Read",
        "partial" => "Partly read",
        "invalid_header" => "The header of the database is damaged or missing",
        "not_a_directory" => "The database is not an Active Directory database",
        "schema_unreadable" => "The directory schema could not be read",
        "source_changed" => "The file changed while it was read",
        other => other,
    }
}

fn about(rows: &mut Rows, l: &Loaded) {
    rows.add("State", state(l.state), "");
    rows.add(
        "Database state",
        l.database_state.replace('_', " "),
        "Database header",
    );
    rows.add("Database format", l.format.clone(), "Database header");
    rows.add(
        "Page size",
        spec::grouped(l.page_size.into()),
        "Database header",
    );
    rows.add("Size", spec::grouped(l.size.into()), "File");
    rows.add("SHA-256", l.sha256.clone(), "File");
    let same = if l.unchanged { "Yes" } else { "No" };
    rows.add("Unchanged after reading", same, "File");
}

fn reason(why: &str) -> String {
    match why {
        "damaged_pages" => "damaged pages",
        "too_many_rows" => "too many rows, the rest was not read",
        "parent_missing" => "the parent object is missing",
        "value_type" => "values of an unexpected kind",
        "metadata_format" => "replication metadata of an unknown format",
        "descriptor_missing" => "the security descriptor is missing",
        "target_missing" => "the linked object is missing",
        "long_value_missing" => "a long value is missing",
        "table_missing" => "the table is missing",
        other => return other.replace('_', " "),
    }
    .into()
}

/// SYSVOL next to a copied database, as a backup or a disk image holds it.
fn beside(database: &Path, dns: &str) -> Option<PathBuf> {
    // The name comes from the database and must not lead anywhere else.
    if dns.starts_with('.') || dns.contains(['/', '\\', ':']) {
        return None;
    }
    let folder = database.parent()?;
    let places = [Some(folder), folder.parent()].into_iter().flatten();
    places
        .flat_map(|p| {
            let sysvol = p.join("SYSVOL");
            [
                sysvol.join(dns),
                sysvol.join("sysvol").join(dns),
                sysvol.join("domain"),
            ]
        })
        .map(|p| p.join("Policies"))
        .find(|p| p.is_dir())
}

fn show(r: &mut Reading, rows: &mut Rows, d: &Directory, sysvol: Option<PathBuf>) {
    for (name, value, from) in d.facts() {
        rows.add(name, value, from);
    }
    let place = sysvol.as_ref().map(|p| p.display().to_string());
    let missing = place.is_none();
    rows.add(
        "SYSVOL",
        place.unwrap_or_else(|| "Not available".into()),
        "Folder",
    );
    if missing {
        r.note(
            T,
            "Without SYSVOL, versions, scripts and settings of policies are not shown.",
        );
    }
    let versions = sysvol.as_deref().map(|p| versions(r, p));
    let mut names = HashMap::new();
    for (id, all) in d.tables(versions.as_ref()) {
        if id == POLICIES {
            for p in &all {
                if let (Some(id), Some(name)) = (p["id"].as_str(), p["policy"].as_str()) {
                    names.insert(id.to_uppercase(), name.to_owned());
                }
            }
        }
        r.table(id, all);
    }
    let Some(sysvol) = sysvol else {
        return;
    };
    let files = files::from(r, &[sysvol]);
    let mut out = Vec::new();
    for path in files {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let powershell = match name.to_lowercase().as_str() {
            "scripts.ini" => false,
            "psscripts.ini" => true,
            _ => continue,
        };
        let shown = path.display().to_string();
        let Some(b) = r.take(SCRIPTS, &shown, file::read(&path, 1 << 20)) else {
            continue;
        };
        let gpo = guid(&shown);
        for mut s in scripts(&ini(&b)) {
            s["policy"] = gpo.as_ref().and_then(|g| names.get(g)).cloned().into();
            s["gpo"] = gpo.clone().into();
            s["target"] = target(&path).into();
            s["powershell"] = powershell.into();
            s["path"] = shown.clone().into();
            out.push(s);
        }
    }
    r.table(SCRIPTS, out);
}

/// Versions that the policy folders hold themselves.
fn versions(r: &mut Reading, policies: &Path) -> Sysvol {
    let mut out = Sysvol::new();
    for (path, m) in entries(r, POLICIES, policies) {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let Some(id) = guid(&name).filter(|g| m.is_dir() && g.len() == name.len()) else {
            continue;
        };
        let file = path.join("gpt.ini");
        let got = file::read(&file, 1 << 20);
        let text = r.take(POLICIES, file.display().to_string(), got);
        out.insert(id, text.and_then(|b| version(&ini(&b))));
    }
    out
}

/// Sections with their names and values, in the order of the file.
type Ini = Vec<(String, Vec<(String, String)>)>;

fn ini(b: &[u8]) -> Ini {
    let text = match b {
        [0xff, 0xfe, rest @ ..] => wide(rest),
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        // Some tools leave the mark out.
        [_, 0, ..] => wide(b),
        _ => String::from_utf8_lossy(b).into_owned(),
    };
    let mut out = Ini::new();
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            out.push((name.trim().to_owned(), Vec::new()));
        } else if let (Some((_, all)), Some((name, value))) = (out.last_mut(), line.split_once('='))
        {
            all.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }
    out
}

fn version(ini: &Ini) -> Option<i64> {
    let general = ini
        .iter()
        .find(|(s, _)| s.eq_ignore_ascii_case("General"))?;
    let mut all = general.1.iter();
    let (_, v) = all.find(|(n, _)| n.eq_ignore_ascii_case("Version"))?;
    v.parse().ok()
}

fn scripts(ini: &Ini) -> Vec<Value> {
    let mut out = Vec::new();
    for (when, all) in ini {
        let mut found: Vec<(u32, &str, bool)> = Vec::new();
        for (name, value) in all {
            let digits = name.bytes().take_while(u8::is_ascii_digit).count();
            let Ok(n) = name[..digits].parse() else {
                continue;
            };
            let at = match found.iter().position(|(i, ..)| *i == n) {
                Some(i) => i,
                None => {
                    found.push((n, "", false));
                    found.len() - 1
                }
            };
            match name[digits..].to_ascii_lowercase().as_str() {
                "cmdline" => found[at].1 = value,
                "parameters" => found[at].2 = !value.is_empty(),
                _ => {}
            }
        }
        for (n, script, parameters) in found {
            out.push(json!({
                "when": when,
                "number": n + 1,
                "script": script,
                "parameters": parameters.then_some("Present, not shown"),
            }));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ese::{ntds::build, sample};

    const ID: &str = "{31B2F340-016D-11D2-945F-00C04FB984F9}";
    const LOST: &str = "{06E0079C-E05F-46D3-ABF7-2FE0AB37B18E}";

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn put(root: &Path, name: &str, bytes: &[u8]) {
        let path = name.split('/').fold(root.to_path_buf(), |p, n| p.join(n));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    fn value<'a>(page: &'a Value, name: &str) -> &'a Value {
        let mut all = page["tables"][T].as_array().unwrap().iter();
        &all.find(|r| r["property"] == name).unwrap()["value"]
    }

    #[test]
    fn a_file_that_is_no_directory_is_an_error() {
        let d = sample::dir("directory-none");
        let root: &Path = &d.0;
        put(root, "ntds.dit", &vec![0x41; 3 * sample::PAGE]);
        let page = directory(root.join("ntds.dit").to_str().unwrap()).unwrap();
        assert_eq!(page["state"], "partial");
        let said = page["unread"].to_string();
        assert!(said.contains("header of the database is damaged"), "{said}");
        assert!(page["tables"]["ad-users"].as_array().unwrap().is_empty());
    }

    #[test]
    fn a_copy_is_shown_with_the_folder_of_policies_next_to_it() {
        let d = sample::dir("directory");
        let root: &Path = &d.0;
        put(root, "Active Directory/ntds.dit", &build::database());
        let policies = "SYSVOL/lab.test/Policies";
        put(
            root,
            &format!("{policies}/{ID}/gpt.ini"),
            b"[General]\r\nVersion=65538\r\n",
        );
        let mut ini = vec![0xff, 0xfe];
        ini.extend(utf16(
            "\r\n[Startup]\r\n0CmdLine=lab.cmd\r\n0Parameters=LabPlantedParameter\r\n\
             1CmdLine=second.cmd\r\n1Parameters=\r\n",
        ));
        put(
            root,
            &format!("{policies}/{ID}/Machine/Scripts/scripts.ini"),
            &ini,
        );
        put(
            root,
            &format!("{policies}/{ID}/User/Scripts/psscripts.ini"),
            &utf16("[Logon]\r\n0CmdLine=lab.ps1\r\n"),
        );
        put(root, &format!("{policies}/{LOST}/gpt.ini"), b"nothing");
        put(
            root,
            &format!("{policies}/{ID}/Machine/Preferences/Groups/Groups.xml"),
            br#"<Groups><User><Properties cpassword="TGFiUGxhbnRlZA" userName="ann"/></User></Groups>"#,
        );
        let page = directory(root.join("Active Directory/ntds.dit").to_str().unwrap()).unwrap();
        assert_eq!(value(&page, "State"), "Read");
        assert_eq!(value(&page, "Domain"), "lab.test");
        assert_eq!(value(&page, "Unchanged after reading"), "Yes");
        let users = page["tables"]["ad-users"].as_array().unwrap();
        assert_eq!((users.len(), &users[0]["account"]), (1, &json!("jdoe")));

        let scripts = page["tables"][SCRIPTS].as_array().unwrap();
        let mut seen: Vec<_> = scripts
            .iter()
            .map(|s| {
                let t = |n: &str| s[n].as_str().unwrap_or_default().to_owned();
                (t("script"), t("when"), t("target"), t("parameters"))
            })
            .collect();
        seen.sort();
        let row = |a: &str, b: &str, c: &str, d: &str| {
            (a.to_owned(), b.to_owned(), c.to_owned(), d.to_owned())
        };
        assert_eq!(
            seen,
            [
                row("lab.cmd", "Startup", "Computer", "Present, not shown"),
                row("lab.ps1", "Logon", "User", ""),
                row("second.cmd", "Startup", "Computer", ""),
            ]
        );
        let states: Vec<_> = page["tables"][POLICIES]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p["id"].as_str().unwrap(), &p["computer_sysvol"]))
            .collect();
        assert_eq!(states, [(LOST, &Value::Null), (ID, &json!(2))]);
        let text = page.to_string();
        for planted in ["LabPlantedHash00", "LabPlantedParameter", "TGFiUGxhbnRlZA"] {
            assert!(!text.contains(planted), "{planted}");
        }
    }

    #[test]
    fn a_damaged_copy_and_other_files_say_what_is_missing() {
        let d = sample::dir("directory-bad");
        let root: &Path = &d.0;
        put(root, "ntds.dit", &build::damaged());
        let page = directory(root.join("ntds.dit").to_str().unwrap()).unwrap();
        assert_eq!(value(&page, "State"), "Partly read");
        assert_eq!(value(&page, "SYSVOL"), "Not available");
        assert!(!page["unread"].as_array().unwrap().is_empty());
        assert_ne!(page["state"], "ok");

        put(root, "other.dit", &[0; 4096]);
        let page = directory(root.join("other.dit").to_str().unwrap()).unwrap();
        assert_eq!(
            value(&page, "State"),
            "The header of the database is damaged or missing"
        );
        assert!(
            page["tables"]["ad-users"]
                .as_array()
                .is_none_or(Vec::is_empty)
        );
    }

    #[test]
    fn a_domain_name_never_leads_to_another_folder() {
        let d = sample::dir("directory-name");
        let root: &Path = &d.0;
        put(root, "Policies/x", b"");
        put(root, "SYSVOL/sysvol/lab.test/Policies/x", b"");
        let db = root.join("ntds.dit");
        for name in ["..", "\\\\host\\share", "c:", "/", root.to_str().unwrap()] {
            assert_eq!(beside(&db, name), None, "{name}");
        }
        assert!(beside(&db, "lab.test").is_some());
    }

    #[test]
    fn versions_and_scripts_of_odd_files() {
        assert_eq!(
            version(&ini(b"\xef\xbb\xbf[general]\nVERSION = 7")),
            Some(7)
        );
        assert_eq!(version(&ini(b"Version=7")), None);
        assert_eq!(version(&ini(b"[General]\nVersion=x")), None);
        assert!(scripts(&ini(b"[Logon]\nCmdLine=a\n99999999999CmdLine=b")).is_empty());
        assert!(ini(b"").is_empty());
    }
}
