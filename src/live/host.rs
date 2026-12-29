//! UI-27. System, Time and Accounts.
use super::file;
use super::page::{Tab, tab};
use super::reading::{Reading, time as moment, windows};
use super::win::{Key, Root, drives, memory, number, shown, since_start, text, uptime_source};
use crate::Result;
use crate::grid::spec::{self, Spec};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const PACKAGES: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages";
const UPDATES: &str = r"SOFTWARE\Microsoft\Updates";
const HOTFIX: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\HotFix";
const ZONE: &str = r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation";

pub(super) const fn properties(title: &'static str, widths: [u16; 3]) -> Tab {
    const NARROW: &[spec::Field] = &[
        spec::text("Property", 230, "/property"),
        spec::text("Value", 470, "/value"),
        spec::text("Method", 340, "/method"),
    ];
    const WIDE: &[spec::Field] = &[
        spec::text("Property", 250, "/property"),
        spec::text("Value", 430, "/value"),
        spec::text("Method", 360, "/method"),
    ];
    tab(Spec {
        id: "properties",
        title,
        rows: "/tables/properties",
        key: &["/property"],
        fields: if widths[0] == 230 { NARROW } else { WIDE },
        sort: None,
    })
}

pub const SYSTEM: &[Tab] = &[
    properties("System", [230, 470, 340]),
    tab(super::hardware::HARDWARE),
    tab(Spec {
        id: "volumes",
        title: "Volumes",
        rows: "/tables/volumes",
        key: &["/volume"],
        fields: &[
            spec::text("Volume", 80, "/volume"),
            spec::text("Type", 130, "/type"),
            spec::text("File System", 110, "/file_system"),
            spec::text("Label", 200, "/label"),
            spec::size("Size", 120, "/size"),
            spec::size("Free", 120, "/free"),
            spec::number("Free %", 80, "/free_percent"),
            spec::text("Serial Number", 130, "/serial"),
        ],
        sort: Some("Volume"),
    }),
    tab(Spec {
        id: "hotfixes",
        title: "Hotfixes",
        rows: "/tables/hotfixes",
        key: &["/id"],
        fields: &[
            spec::text("Hotfix ID", 140, "/id"),
            spec::utc("Installed", "/installed"),
            spec::text("Package", 620, "/package"),
        ],
        sort: Some("-Installed"),
    }),
];

pub const TIME: &[Tab] = &[properties("Time", [250, 430, 360])];

pub const ACCOUNTS: &[Tab] = &[
    tab(Spec {
        id: "accounts",
        title: "Accounts",
        rows: "/tables/accounts",
        key: &["/sid", "/name"],
        fields: &[
            spec::text("Name", 180, "/name"),
            spec::yes("Enabled", 80, "/enabled"),
            spec::yes("Administrator", 110, "/administrator"),
            spec::utc("Last Logon", "/last_logon_utc"),
            spec::number("Logons", 80, "/logon_count"),
            spec::utc("Password Set", "/password_last_set_utc"),
            spec::text("SID", 340, "/sid"),
            spec::list("Groups", 260, "/groups"),
            spec::text("Full Name", 180, "/full_name").hidden(),
            spec::text("Comment", 300, "/comment").hidden(),
            spec::yes("Locked", 80, "/locked").hidden(),
            spec::utc("Expires", "/account_expires_utc").hidden(),
            spec::number("Failed Logons", 110, "/bad_password_count").hidden(),
        ],
        sort: Some("Name"),
    }),
    tab(Spec {
        id: "groups",
        title: "Groups",
        rows: "/tables/groups",
        key: &["/sid", "/name"],
        fields: &[
            spec::text("Group", 240, "/name"),
            spec::number("Members", 80, "/count"),
            spec::list("Member Names", 420, "/members"),
            spec::text("SID", 260, "/sid"),
            spec::text("Comment", 500, "/comment"),
        ],
        sort: Some("Group"),
    }),
    tab(Spec {
        id: "profiles",
        title: "User Profiles",
        rows: "/tables/profiles",
        key: &["/sid"],
        fields: &[
            spec::text("Profile", 320, "/path"),
            spec::utc("Loaded", "/loaded"),
            spec::utc("Unloaded", "/unloaded"),
            spec::text("SID", 400, "/sid"),
        ],
        sort: Some("Profile"),
    }),
];

pub(super) struct Rows(pub(super) Vec<Value>);

impl Rows {
    pub(super) fn add(&mut self, property: &str, value: impl Into<Value>, method: &str) {
        let value = value.into();
        if value != Value::Null {
            self.0
                .push(json!({"property": property, "value": value, "method": method}));
        }
    }
}

fn open(r: &mut Reading, table: &str, path: &str) -> Option<Key> {
    let got = Key::open(Root::LocalMachine, path).map_err(windows);
    r.take(table, format!(r"HKLM\{path}"), got)
}

/// "26100" with product name "Windows 10 Pro" is Windows 11 Pro.
fn product(name: &str, build: u64) -> String {
    if build >= 22000 {
        name.replacen("Windows 10", "Windows 11", 1)
    } else {
        name.to_owned()
    }
}

fn duration(ms: u64) -> String {
    let s = ms / 1000;
    let (d, h, m, s) = (s / 86400, s / 3600 % 24, s / 60 % 60, s % 60);
    format!("{d} d {h:02}:{m:02}:{s:02}")
}

fn bias(minutes: u64) -> String {
    // Windows stores UTC minus local time.
    let m = -i64::from(minutes as u32 as i32);
    let sign = if m < 0 { '-' } else { '+' };
    format!("UTC{sign}{:02}:{:02}", m.abs() / 60, m.abs() % 60)
}

fn shown_time(utc: &Value) -> Value {
    utc.as_str()
        .map_or(Value::Null, |t| crate::grid::clock(t).into())
}

fn seconds(unix: u64) -> Value {
    unix.checked_add(11_644_473_600)
        .and_then(|s| s.checked_mul(10_000_000))
        .map_or(Value::Null, moment)
}

/// A key that this release of Windows does not have.
fn absent(path: &str) -> bool {
    Key::open(Root::LocalMachine, path).err() == Some(2)
}

fn stamp(key: &Key, name: &str) -> Value {
    let raw = key.value(name).ok().flatten();
    let bytes = raw.and_then(|v| v.data.get(..8)?.try_into().ok());
    bytes.map_or(Value::Null, |b| moment(u64::from_le_bytes(b)))
}

pub fn system(_: &str) -> Result<Value> {
    let mut r = Reading::new("system");
    let mut p = Rows(Vec::new());
    p.add("Computer name", crate::category::computer(), "Windows API");
    if let Some(k) = open(&mut r, "properties", VERSION) {
        let from = "Registry, CurrentVersion";
        // Before Vista CurrentBuild holds other text.
        let build = number(&k, "CurrentBuild").or_else(|| number(&k, "CurrentBuildNumber"));
        let build = build.unwrap_or(0);
        p.add(
            "Windows",
            text(&k, "ProductName").map(|n| product(&n, build)),
            from,
        );
        p.add("Version", text(&k, "DisplayVersion"), from);
        let full = match number(&k, "UBR") {
            Some(u) => format!("{build}.{u}"),
            None => build.to_string(),
        };
        p.add("Build", (build > 0).then_some(full), from);
        p.add("Service pack", text(&k, "CSDVersion"), from);
        p.add("Edition", text(&k, "EditionID"), from);
        p.add("Installation type", text(&k, "InstallationType"), from);
        let installed = match stamp(&k, "InstallTime") {
            Value::Null => number(&k, "InstallDate").map_or(Value::Null, seconds),
            time => time,
        };
        p.add("Installed", shown_time(&installed), from);
        p.add("Build lab", text(&k, "BuildLabEx"), from);
        p.add("System root", text(&k, "SystemRoot"), from);
    }
    const BOARD: &str = r"HARDWARE\DESCRIPTION\System";
    const BIOS: &str = r"HARDWARE\DESCRIPTION\System\BIOS";
    if absent(BIOS) {
        if let Some(k) = open(&mut r, "properties", BOARD) {
            for (name, value) in [
                ("BIOS version", "SystemBiosVersion"),
                ("BIOS date", "SystemBiosDate"),
                ("Video BIOS version", "VideoBiosVersion"),
            ] {
                p.add(name, text(&k, value), "Registry, System");
            }
        }
    } else if let Some(k) = open(&mut r, "properties", BIOS) {
        let from = "Registry, BIOS";
        for (name, value) in [
            ("Manufacturer", "SystemManufacturer"),
            ("Model", "SystemProductName"),
            ("BIOS vendor", "BIOSVendor"),
            ("BIOS version", "BIOSVersion"),
            ("BIOS date", "BIOSReleaseDate"),
        ] {
            p.add(name, text(&k, value), from);
        }
    }
    const CPU: &str = r"HARDWARE\DESCRIPTION\System\CentralProcessor";
    if let Some(k) = open(&mut r, "properties", CPU) {
        let from = "Registry, CentralProcessor";
        let name = k.child("0").ok();
        let name = name.and_then(|c| text(&c, "ProcessorNameString"));
        p.add("Processor", name.map(|n| n.trim().to_owned()), from);
        let count = k.info().ok().map(|(keys, ..)| keys.to_string());
        p.add("Logical processors", count, from);
    }
    let gib = |b: u64| format!("{:.1} GB", b as f64 / f64::from(1 << 30));
    p.add("Memory", memory().map(gib), "GlobalMemoryStatusEx");
    let secure = Key::open(
        Root::LocalMachine,
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
    );
    let secure = match secure
        .ok()
        .and_then(|k| number(&k, "UEFISecureBootEnabled"))
    {
        Some(1) => "On",
        Some(_) => "Off",
        None => "Not collected",
    };
    p.add("Secure Boot", secure, "Registry, SecureBoot");
    const TCPIP: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
    if let Some(k) = open(&mut r, "properties", TCPIP) {
        p.add("Host name", text(&k, "Hostname"), "Registry, Tcpip");
        let domain = text(&k, "Domain").or_else(|| text(&k, "DhcpDomain"));
        p.add("DNS domain", domain, "Registry, Tcpip");
    }
    let up = since_start();
    if up > 0 {
        p.add("Time since start", duration(up), uptime_source());
    }
    r.table("properties", p.0);
    super::hardware::fill(&mut r);

    let rows = drives().into_iter().map(|d| {
        let kind = match d.kind {
            2 => "Removable",
            3 => "Fixed",
            4 => "Network",
            5 => "CD-ROM",
            6 => "RAM disk",
            _ => "Unknown",
        };
        let (label, system, serial) = match &d.volume {
            Ok((l, f, s)) => (
                json!(l),
                json!(f),
                json!(format!("{:04X}-{:04X}", s >> 16, s & 0xffff)),
            ),
            Err(_) => Default::default(),
        };
        let (total, free) = d.space.map_or((None, None), |(t, f)| (Some(t), Some(f)));
        let part = |(t, f): (u64, u64)| f.checked_mul(100)?.checked_div(t);
        json!({
            "volume": format!("{}:", d.letter), "type": kind, "label": label,
            "file_system": system, "serial": serial, "size": total, "free": free,
            "free_percent": total.zip(free).and_then(part),
        })
    });
    let rows = rows.collect();
    r.table("volumes", rows);

    let mut fixes = BTreeMap::new();
    let manifests = file::system_root().join("servicing").join("Packages");
    if absent(PACKAGES) {
        old_fixes(&mut r, &mut fixes);
    } else if let Some(k) = open(&mut r, "hotfixes", PACKAGES)
        && let Some(all) = r.take(
            "hotfixes",
            format!(r"HKLM\{PACKAGES}"),
            k.subkeys().map_err(windows),
        )
    {
        for package in all {
            let Ok(one) = k.child(&package.name) else {
                continue;
            };
            // Some updates, such as a new Internet Explorer, are named after
            // what they install. Windows shows only their top package.
            let update = package.name.contains("_for_");
            if !update && number(&one, "Visibility") != Some(1) {
                continue;
            }
            if package.name.contains("-FOD-") {
                continue;
            }
            if !number(&one, "CurrentState").is_some_and(installed) {
                continue;
            }
            // A rollup has its number only in the name of its source file, a
            // servicing stack only in its manifest.
            let source = || hotfix(&text(&one, "InstallLocation").filter(|_| update)?);
            let manifest = || {
                let path = manifests.join(format!("{}.mum", package.name));
                let data = file::read(&path, 16 << 20).ok()?;
                let data = String::from_utf8_lossy(&data);
                hotfix(&manifest_update(&data)?)
            };
            let Some(id) = hotfix(&package.name).or_else(source).or_else(manifest) else {
                continue;
            };
            let half = |n: &str| number(&one, n);
            let at = half("InstallTimeHigh")
                .zip(half("InstallTimeLow"))
                .map_or(Value::Null, |(h, l)| moment(h << 32 | l));
            fixes
                .entry(id.clone())
                .or_insert_with(|| json!({"id": id, "installed": at, "package": package.name}));
        }
    }
    r.table("hotfixes", fixes.into_values().collect());
    r.note(
        "hotfixes",
        "The list of updates kept by Windows can be incomplete.",
    );
    r.finish()
}

/// Identifier in the manifest of a package. An optional feature can carry a
/// number there that belongs to no update.
fn manifest_update(data: &str) -> Option<String> {
    let (_, package) = data.split_once("<package ")?;
    let (package, _) = package.split_once('>')?;
    let value = |name: &str| {
        let (_, rest) = package.split_once(&format!("{name}=\""))?;
        Some(rest.split_once('"')?.0)
    };
    if value("releaseType").is_some_and(|t| t.eq_ignore_ascii_case("OnDemand Pack")) {
        return None;
    }
    value("identifier").map(str::to_owned)
}

/// Updates of Windows before Vista, from the keys their installers leave.
fn old_fixes(r: &mut Reading, fixes: &mut BTreeMap<String, Value>) {
    let mut add = |k: &Key, name: &str| {
        let Some(id) = old_hotfix(name) else {
            return;
        };
        let mut about = text(k, "Description")
            .or_else(|| text(k, "Fix Description"))
            .unwrap_or_default();
        if let Some(day) = text(k, "InstalledDate") {
            about += &format!(" (installed {day}, as the installer wrote it)");
        }
        let row = json!({"id": id, "installed": null, "package": about.trim()});
        fixes.entry(id).or_insert(row);
    };
    // Product, service pack, update.
    let mut level = vec![UPDATES.to_owned()];
    for depth in 0..3 {
        let mut next = Vec::new();
        for path in level {
            if depth == 0 && absent(&path) {
                continue;
            }
            let Some(k) = open(r, "hotfixes", &path) else {
                continue;
            };
            let label = format!(r"HKLM\{path}");
            let all = r.take("hotfixes", label, k.subkeys().map_err(windows));
            for one in all.into_iter().flatten() {
                match k.child(&one.name) {
                    Ok(update) if old_hotfix(&one.name).is_some() => add(&update, &one.name),
                    _ => next.push(format!(r"{path}\{}", one.name)),
                }
            }
        }
        level = next;
    }
    if absent(HOTFIX) {
        return;
    }
    let Some(k) = open(r, "hotfixes", HOTFIX) else {
        return;
    };
    let all = r.take(
        "hotfixes",
        format!(r"HKLM\{HOTFIX}"),
        k.subkeys().map_err(windows),
    );
    for one in all.into_iter().flatten() {
        if let Ok(update) = k.child(&one.name) {
            add(&update, &one.name);
        }
    }
}

/// "KB898461", "KB2079403-v2" or, in older updates, "Q147222".
fn old_hotfix(name: &str) -> Option<String> {
    let digits = name.strip_prefix("KB").or_else(|| name.strip_prefix('Q'))?;
    let len = digits.bytes().take_while(u8::is_ascii_digit).count();
    (len >= 6).then(|| name[..name.len() - digits.len() + len].to_owned())
}

/// "Package_for_KB5043080~31bf…" holds KB5043080.
/// Installed or Permanent; Vista and Server 2008 count the states from 0 to 8,
/// later systems in steps of 16.
fn installed(state: u64) -> bool {
    matches!(state, 7 | 8 | 0x70 | 0x80)
}

fn hotfix(package: &str) -> Option<String> {
    package.split("KB").skip(1).find_map(|rest| {
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        (digits.len() >= 6).then(|| format!("KB{digits}"))
    })
}

pub fn time(_: &str) -> Result<Value> {
    let mut r = Reading::new("time");
    let mut p = Rows(Vec::new());
    p.add(
        "System time (UTC)",
        crate::category::now_utc(),
        "Windows API",
    );
    if let Some(k) = open(&mut r, "properties", ZONE) {
        let from = "Registry, TimeZoneInformation";
        p.add("Time zone", text(&k, "TimeZoneKeyName"), from);
        p.add("Offset now", number(&k, "ActiveTimeBias").map(bias), from);
        p.add("Standard offset", number(&k, "Bias").map(bias), from);
        let off = number(&k, "DynamicDaylightTimeDisabled").map(|n| n != 0);
        p.add(
            "Daylight saving adjustment",
            off.map(|off| if off { "Off" } else { "On" }),
            from,
        );
        let utc = number(&k, "RealTimeIsUniversal") == Some(1);
        p.add(
            "Hardware clock",
            if utc { "UTC" } else { "Local time" },
            from,
        );
    }
    const SYNC: &str = r"SYSTEM\CurrentControlSet\Services\W32Time\Parameters";
    if let Some(k) = open(&mut r, "properties", SYNC) {
        let from = "Registry, W32Time";
        let kind = text(&k, "Type").map(|t| match &*t {
            "NTP" => "Time server".to_owned(),
            "NT5DS" => "Domain".to_owned(),
            "NoSync" => "Off".to_owned(),
            "AllSync" => "Time server or domain".to_owned(),
            _ => t,
        });
        p.add("Time synchronization", kind, from);
        let server = text(&k, "NtpServer");
        // "time.windows.com,0x9" is a name with flags.
        let server = server.map(|s| {
            let names = s.split(' ').filter_map(|n| n.split(',').next());
            names
                .filter(|n| !n.is_empty())
                .collect::<Vec<_>>()
                .join(", ")
        });
        p.add("Time server", server, from);
    }
    if let Ok(k) = Key::open(
        Root::LocalMachine,
        r"SYSTEM\CurrentControlSet\Control\Windows",
    ) {
        let from = "Registry, ShutdownTime";
        p.add(
            "Last shutdown",
            shown_time(&stamp(&k, "ShutdownTime")),
            from,
        );
    }
    let up = since_start();
    if up > 0 {
        p.add("Time since start", duration(up), uptime_source());
    }
    p.add(
        "Reference clock",
        "Not collected",
        "No trusted clock was given",
    );
    r.table("properties", p.0);
    r.finish()
}

pub fn accounts(_: &str) -> Result<Value> {
    let mut r = Reading::new("accounts");
    let got = crate::local_accounts::report();
    if let Some(report) = r.take("accounts", "Security Accounts Manager", got) {
        let v = super::reading::value(&report);
        r.table(
            "accounts",
            v["accounts"].as_array().cloned().unwrap_or_default(),
        );
        let mut groups = v["groups"].as_array().cloned().unwrap_or_default();
        for g in &mut groups {
            let Some(all) = g["members"].as_array() else {
                continue;
            };
            let name = |m: &Value| {
                let name = m["name"].as_str().filter(|n| !n.is_empty());
                name.or(m["sid"].as_str()).map(str::to_owned)
            };
            let names: Vec<_> = all.iter().filter_map(name).collect();
            g["count"] = names.len().into();
            g["members"] = names.into();
        }
        r.table("groups", groups);
    }
    let root = format!(r"{VERSION}\ProfileList");
    let mut rows = Vec::new();
    if let Some(k) = open(&mut r, "profiles", &root)
        && let Some(all) = r.take(
            "profiles",
            format!(r"HKLM\{root}"),
            k.subkeys().map_err(windows),
        )
    {
        for one in all {
            let Ok(key) = k.child(&one.name) else {
                continue;
            };
            let path = key.value("ProfileImagePath").ok().flatten();
            let path = path.map(|v| super::win::expand(&shown(&v)));
            let at = |name: &str| {
                let half = |end: &str| number(&key, &format!("LocalProfile{name}Time{end}"));
                half("High")
                    .zip(half("Low"))
                    .map_or(Value::Null, |(h, l)| moment(h << 32 | l))
            };
            rows.push(json!({
                "sid": one.name, "path": path, "loaded": at("Load"), "unloaded": at("Unload"),
            }));
        }
    }
    r.table("profiles", rows);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_optional_feature_is_not_an_update() {
        let manifest = |kind: &str| {
            format!(
                "<?xml version=\"1.0\"?><assembly><package identifier=\"KB777778\" releaseType=\"{kind}\"><parent/></package></assembly>"
            )
        };
        let update = manifest_update(&manifest("Security Update"));
        assert_eq!(update.as_deref(), Some("KB777778"));
        assert_eq!(manifest_update(&manifest("OnDemand Pack")), None);
        assert_eq!(manifest_update("<package identifier=\"KB1"), None);
    }

    #[test]
    fn values_have_their_usual_form() {
        assert_eq!(product("Windows 10 Pro", 26100), "Windows 11 Pro");
        assert_eq!(product("Windows 10 Pro", 19045), "Windows 10 Pro");
        assert_eq!(bias((-60i32) as u32 as u64), "UTC+01:00");
        assert_eq!(bias(300), "UTC-05:00");
        assert_eq!(bias(0), "UTC+00:00");
        assert_eq!(duration(90_061_000), "1 d 01:01:01");
        let package = "Package_for_KB5043080~31bf3856ad364e35~amd64~~26100.1742.1.10";
        assert_eq!(hotfix(package).as_deref(), Some("KB5043080"));
        assert_eq!(hotfix("Microsoft-Windows-Foundation"), None);
        assert!([7, 8, 0x70, 0x80].into_iter().all(installed));
        assert!(
            ![0, 4, 5, 6, 0x40, 0x50, 0x60, 0x65]
                .into_iter()
                .any(installed)
        );
        assert_eq!(old_hotfix("KB898461").as_deref(), Some("KB898461"));
        assert_eq!(old_hotfix("KB2079403-v2").as_deref(), Some("KB2079403"));
        assert_eq!(old_hotfix("Q147222").as_deref(), Some("Q147222"));
        assert_eq!(old_hotfix("Windows XP"), None);
        assert_eq!(old_hotfix("SP4"), None);
        assert_eq!(seconds(1_383_210_307), "2013-10-31T09:05:07.0000000Z");
        let source = r"\\?\D:\KB1\metadata\Windows11.0-KB5074109-x64";
        assert_eq!(hotfix(source).as_deref(), Some("KB5074109"));
    }

    #[test]
    fn a_reading_without_windows_names_what_is_missing() {
        if cfg!(windows) {
            return;
        }
        for (page, read) in [("system", system as fn(&str) -> _), ("accounts", accounts)] {
            let report: Value = read("").unwrap();
            assert_eq!(report["schema"], format!("difiro.live-{page}/1"));
            assert_eq!(report["state"], "partial");
            assert!(!report["unread"].as_array().unwrap().is_empty());
        }
    }
}
