//! UI-27. Extensions that the browsers of every account have registered.
use super::profiles::{self, Profile, bytes};
use super::{exists, homes, label, labels, under};
use crate::Result;
use crate::evtx::Finding;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::page::{Tab, tab};
use crate::live::reading::Reading;
use crate::web::cookies::Time;
use crate::web::sources::{self, Extension, SourceFile};
use crate::web::{MASK, columns::JSON_BYTES_MAX};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const EXTENSIONS: &[Tab] = &[tab(Spec {
    id: "extensions",
    title: "Extensions",
    rows: "/tables/extensions",
    key: &["/key"],
    fields: &[
        spec::text("Name", 196, "/name"),
        spec::text("Version", 86, "/version"),
        spec::text("State", 76, "/state"),
        spec::text("Source", 130, "/source"),
        spec::list("Permissions", 190, "/permissions"),
        spec::list("Hosts", 160, "/hosts"),
        spec::text("Package", 104, "/package").or(Missing::NotChecked),
        spec::text("Browser", 80, "/browser"),
        spec::text("ID", 240, "/id").hidden(),
        spec::utc("Installed", "/installed").hidden(),
        spec::utc("Updated", "/updated").hidden(),
        spec::number("Manifest Version", 110, "/manifest_version").hidden(),
        spec::yes("From Web Store", 110, "/from_store").hidden(),
        spec::text("Signed State", 110, "/signed").hidden(),
        spec::text("Kind", 90, "/kind").hidden(),
        spec::text("Profile", 90, "/profile").hidden(),
        spec::text("Account", 100, "/user").hidden(),
        spec::text("Package Path", 360, "/path").hidden(),
    ],
    sort: Some("Name"),
})];

const TABLE: &str = "extensions";
const MANIFEST_MAX: u64 = 4 << 20;

fn source(e: &Extension) -> Option<String> {
    let known = match (
        e.location.as_ref().map(|c| c.raw),
        e.location_name.as_deref(),
    ) {
        (Some(1), _) => "Normal install",
        (Some(2), _) => "External file",
        (Some(3), _) => "Registry",
        (Some(4), _) => "Unpacked folder",
        (Some(5), _) => "Browser component",
        (Some(6), _) => "External address",
        (Some(7 | 9), _) => "Policy",
        (Some(8), _) => "Command line",
        (Some(10), _) => "External component",
        (_, Some("app-profile")) => "Profile",
        (_, Some("app-builtin" | "app-builtin-addons")) => "Built in",
        (_, Some("app-system-defaults" | "app-system-addons")) => "Browser component",
        (_, Some("app-temporary")) => "Temporary",
        (_, Some("winreg-app-global")) => "Registry, computer",
        (_, Some("winreg-app-user")) => "Registry, account",
        (_, other) => return other.map(str::to_owned),
    };
    Some(known.into())
}

fn signed(state: i64) -> String {
    match state {
        -2 => "Broken",
        -1 => "Unknown",
        0 => "Not signed",
        1 => "Preliminary",
        2 => "Signed",
        3 => "System",
        4 => "Privileged",
        other => return other.to_string(),
    }
    .into()
}

/// The folder or the file that the browser recorded.
fn package(p: &Profile, path: &str) -> PathBuf {
    let full = Path::new(path);
    if full.is_absolute() {
        full.to_owned()
    } else {
        under(&p.path.join("Extensions"), &path.replace('\\', "/"))
    }
}

fn json_file(path: &Path) -> Option<Value> {
    let raw = bytes(path, MANIFEST_MAX).ok()??;
    let raw = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw);
    serde_json::from_slice(raw).ok()
}

/// A name such as `__MSG_appName__` is a key of the texts in the package.
fn translated(folder: &Path, manifest: &Value, name: &str) -> Option<String> {
    let key = name.strip_prefix("__MSG_")?.strip_suffix("__")?;
    let locale = manifest["default_locale"].as_str()?;
    if !locale
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    let texts = json_file(&folder.join("_locales").join(locale).join("messages.json"))?;
    let (_, text) = texts
        .as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))?;
    text["message"].as_str().map(str::to_owned)
}

fn when(t: &Option<Time>) -> Option<&str> {
    t.as_ref()?.utc.as_deref()
}

fn row(p: &Profile, e: Extension) -> Value {
    let (from, path) = (source(&e), e.path.as_deref().map(|x| package(p, x)));
    let (mut name, mut version) = (e.name, e.version);
    let mut found = None;
    if let Some(path) = path.as_deref().filter(|p| p.is_absolute()) {
        found = exists(path).ok().map(|m| m.is_some());
        let place = name.as_deref().is_none_or(|n| n.starts_with("__MSG_"));
        if !p.firefox && found == Some(true) && (place || version.is_none()) {
            let manifest = json_file(&path.join("manifest.json"));
            let text = |k: &str| Some(manifest.as_ref()?[k].as_str()?.to_owned());
            name = name.or_else(|| text("name"));
            version = version.or_else(|| text("version"));
            let full = name.as_deref().zip(manifest.as_ref());
            name = full.and_then(|(n, m)| translated(path, m, n)).or(name);
        }
    }
    let reasons: Vec<_> = e.disable_reasons.iter().map(|c| c.label).collect();
    json!({
        "key": format!("{}|{}|{}", p.path.display(), e.id, e.location_name.unwrap_or_default()),
        "name": name, "version": version, "id": e.id,
        "state": e.enabled.map(|on| if on { "Enabled" } else { "Disabled" }),
        "source": from, "permissions": e.api_permissions, "hosts": e.host_permissions,
        "package": found.map(|f| if f { "Present" } else { "Missing" }),
        "path": path, "installed": when(&e.installed), "updated": when(&e.updated),
        "manifest_version": e.manifest_version, "from_store": e.from_webstore,
        "signed": e.signed_state.map(signed), "kind": e.kind.as_deref().map(label),
        "browser": p.browser, "profile": p.name, "user": p.user,
        "details": [
            {"name": "Disable Reasons", "value": labels(&reasons).join(", ")},
            {"name": "Source Address",
             "value": e.source_uri.map(|u| u.replace(MASK, "[withheld]"))},
            {"name": "Settings File", "value": e.file},
        ],
    })
}

/// `Secure Preferences` goes first; `Preferences` fills what it leaves out.
fn merged(all: Vec<Extension>) -> Vec<Extension> {
    let mut by_id: BTreeMap<(String, Option<String>), Extension> = BTreeMap::new();
    for e in all {
        let key = (
            e.id.clone(),
            e.location_name.clone().filter(|_| e.family == "firefox"),
        );
        match by_id.get_mut(&key) {
            None => {
                by_id.insert(key, e);
            }
            Some(own) => {
                own.name = own.name.take().or(e.name);
                own.version = own.version.take().or(e.version);
                own.manifest_version = own.manifest_version.or(e.manifest_version);
                own.location = own.location.take().or(e.location);
                own.enabled = own.enabled.or(e.enabled);
                own.from_webstore = own.from_webstore.or(e.from_webstore);
                own.installed = own.installed.take().or(e.installed);
                own.updated = own.updated.take().or(e.updated);
                own.path = own.path.take().or(e.path);
                if own.api_permissions.is_empty() {
                    own.api_permissions = e.api_permissions;
                }
                if own.host_permissions.is_empty() {
                    own.host_permissions = e.host_permissions;
                }
            }
        }
    }
    by_id.into_values().collect()
}

fn collect(r: &mut Reading, all: &[Profile]) {
    let mut rows = Vec::new();
    for p in all {
        let files: &[&str] = if p.firefox {
            &["extensions.json"]
        } else {
            &["Secure Preferences", "Preferences"]
        };
        let mut found = Vec::new();
        for file in files {
            let path = p.path.join(file);
            let place = path.display().to_string();
            let Some(Some(raw)) = r.take(TABLE, place.clone(), bytes(&path, JSON_BYTES_MAX)) else {
                continue;
            };
            let kind = if p.firefox { "firefox" } else { "chromium" };
            let mut sf = SourceFile {
                source: if p.firefox {
                    "firefox-extensions"
                } else {
                    "chromium-extensions"
                },
                file: (*file).into(),
                ..Default::default()
            };
            let mut f: Vec<Finding> = Vec::new();
            let read = if p.firefox {
                sources::read_firefox_addons
            } else {
                sources::read_chromium_prefs
            };
            let done = sources::json_object(&raw, &mut sf, &mut f)
                .map(|top| read(&place, kind, top, &mut sf, &mut found, &mut f));
            if !matches!(done, Some(Ok(()))) {
                r.unread(
                    TABLE,
                    place,
                    "The file is damaged or has an unknown layout.",
                );
            } else if f.iter().any(|f| f.code.ends_with("invalid")) {
                r.unread(TABLE, place, "The file holds entries that are not valid.");
            }
        }
        rows.extend(merged(found).into_iter().map(|e| row(p, e)));
    }
    r.table(TABLE, rows);
}

pub fn extensions(_: &str) -> Result<Value> {
    let mut r = Reading::new("extensions");
    let mut all = Vec::new();
    for user in homes(&mut r, TABLE) {
        let (found, failed) = profiles::browsers(&user);
        all.extend(found);
        for (source, why) in failed {
            r.unread(TABLE, source, why);
        }
    }
    collect(&mut r, &all);
    r.note(
        TABLE,
        "The list comes from the settings of each profile. Package shows only whether the recorded folder or file exists.",
    );
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::sample::dir;
    use crate::web::columns::tests::CANARIES;
    use crate::web::profile::tests::folder;
    use crate::web::sources::tests::{addons, prefs};
    use std::fs;

    fn profile(path: PathBuf, firefox: bool) -> Profile {
        Profile {
            user: "anna".into(),
            browser: if firefox { "Firefox" } else { "Edge" },
            name: "Default".into(),
            path,
            firefox,
        }
    }

    #[test]
    fn both_families_give_one_row_for_each_extension() {
        let d = dir("live-extensions");
        let (c, f) = (folder(&d, "edge"), folder(&d, "firefox"));
        fs::write(c.join("Secure Preferences"), prefs().to_string()).unwrap();
        let id = "aaaabbbbccccddddeeeeffffgggghhhh";
        let more = json!({"extensions": {"settings": {
            id: {"location": 1, "manifest": {"name": "Other"}},
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {"location": 5, "path": "b/1_0"},
        }}});
        fs::write(c.join("Preferences"), more.to_string()).unwrap();
        let b = folder(&d, "edge/Extensions/b/1_0/_locales/en");
        fs::write(
            b.join("messages.json"),
            r#"{"APPNAME": {"message": "Reader"}}"#,
        )
        .unwrap();
        fs::write(
            b.join("../../manifest.json"),
            r#"{"name": "__MSG_appName__", "version": "1.0", "default_locale": "en"}"#,
        )
        .unwrap();
        fs::write(f.join("extensions.json"), addons(37).to_string()).unwrap();
        let mut r = Reading::new("extensions");
        collect(&mut r, &[profile(c, false), profile(f, true)]);
        let v = r.finish().unwrap();
        assert!(CANARIES.iter().all(|c| !v.to_string().contains(c)));
        let rows = v["tables"]["extensions"].as_array().unwrap();
        let one = |id: &str| rows.iter().filter(|r| r["id"] == id).collect::<Vec<_>>();
        assert_eq!(one(id).len(), 1);
        assert_eq!(one(id)[0]["name"], "Notatnik");
        assert_eq!(one(id)[0]["package"], "Missing");
        assert_eq!(one(id)[0]["state"], "Enabled");
        let own = one("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")[0];
        assert_eq!(
            (&own["name"], &own["version"]),
            (&json!("Reader"), &json!("1.0"))
        );
        assert_eq!(own["source"], "Browser component");
        let fox = one("notatnik@lab.example")[0];
        assert_eq!(
            (&fox["source"], &fox["signed"]),
            (&json!("Profile"), &json!("Signed"))
        );
    }

    #[test]
    fn a_damaged_file_is_named() {
        let d = dir("live-extensions-broken");
        let c = folder(&d, "edge");
        fs::write(c.join("Preferences"), "{").unwrap();
        let mut r = Reading::new("extensions");
        collect(&mut r, &[profile(c, false)]);
        let v = r.finish().unwrap();
        assert_eq!(v["unread"].as_array().unwrap().len(), 1);
        assert_eq!(v["tables"]["extensions"], json!([]));
    }
}
