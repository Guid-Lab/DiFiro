//! UI-27. Keys and values of the running system, one key at a time.
use super::page::{Tab, tab};
use super::reading::{Reading, time as moment, windows};
use super::win::{Key, Root, Value as Entry, shown};
use crate::Result;
use crate::grid::Missing::NotApplicable;
use crate::grid::spec::{self, Spec};
use crate::pshist::redact::{self, RedactSet};
use serde_json::{Value, json};

pub const REGISTRY: &[Tab] = &[tab(Spec {
    id: "keys",
    title: "Keys",
    rows: "/tables/keys",
    key: &["/path", "/type", "/name"],
    fields: &[
        spec::text("Name", 240, "/name"),
        spec::text("Type", 120, "/type"),
        spec::text("Data", 420, "/data").or(NotApplicable),
        spec::size("Size", 80, "/size").or(NotApplicable),
        spec::utc("Last Write", "/written").or(NotApplicable),
        spec::text("Path", 420, "/path").hidden(),
    ],
    sort: None,
})];

const ROOTS: [(&str, &str, Root); 4] = [
    ("HKCR", "HKEY_CLASSES_ROOT", Root::ClassesRoot),
    ("HKCU", "HKEY_CURRENT_USER", Root::CurrentUser),
    ("HKLM", "HKEY_LOCAL_MACHINE", Root::LocalMachine),
    ("HKU", "HKEY_USERS", Root::Users),
];

/// Keys that hold password hashes, private data or pairing keys.
const CLOSED: [&str; 5] = [
    r"hklm\sam",
    r"hklm\security",
    r"\bthport\parameters\keys",
    r"\microsoft\identitycrl",
    r"\microsoft\protected storage system provider",
];
const SECRET: [&str; 7] = [
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "token",
    "deviceticket",
];
const WITHHELD: &str = "Withheld, may hold a secret";

/// `HKLM\SYSTEM` has the parent `HKLM`, a root key has the empty one.
fn parent(path: &str) -> &str {
    path.rsplit_once('\\').map_or("", |(up, _)| up)
}

/// The short form of a path: `HKLM\Software`.
fn place(scope: &str) -> Option<(String, Root)> {
    let parts: Vec<&str> = scope.split('\\').filter(|p| !p.is_empty()).collect();
    let (first, rest) = parts.split_first()?;
    let (short, _, root) = ROOTS
        .iter()
        .find(|(s, long, _)| s.eq_ignore_ascii_case(first) || long.eq_ignore_ascii_case(first))?;
    let mut path = (*short).to_owned();
    for part in rest {
        path.push('\\');
        path.push_str(part);
    }
    Some((path, *root))
}

fn closed(path: &str) -> bool {
    let path = format!("{}\\", path.to_lowercase());
    CLOSED.iter().any(|c| {
        let c = format!("{c}\\");
        match c.starts_with('\\') {
            true => path.contains(&c),
            false => path.starts_with(&c),
        }
    })
}

fn key(name: &str, path: String, written: Value) -> Value {
    json!({
        "name": name, "type": "Key", "path": path,
        "data": null, "size": null, "written": written,
    })
}

fn value(path: &str, v: &Entry, secrets: Option<&RedactSet>) -> Value {
    let lower = v.name.to_lowercase();
    let data = shown(v);
    let named = SECRET.iter().any(|w| lower.contains(w));
    let held = !v.data.is_empty() && (named || secrets.is_none_or(|s| s.hit(&data).is_some()));
    json!({
        "name": if v.name.is_empty() { "(Default)" } else { &v.name },
        "type": crate::hive::values::type_name(v.kind),
        "path": path,
        "data": if held { WITHHELD.to_owned() } else { data },
        "size": v.size,
        "written": null,
    })
}

fn rows(r: &mut Reading, path: &str, root: Root) -> Vec<Value> {
    let below = path.split_once('\\').map_or("", |(_, rest)| rest);
    let opened = Key::open(root, below).map_err(windows);
    let Some(opened) = r.take("keys", path, opened) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut keys = r
        .take("keys", path, opened.subkeys().map_err(windows))
        .unwrap_or_default();
    keys.sort_by_cached_key(|k| k.name.to_lowercase());
    out.extend(keys.iter().map(|k| {
        let path = format!("{path}\\{}", k.name);
        key(&k.name, path, moment(k.written))
    }));
    let mut values = r
        .take("keys", path, opened.values().map_err(windows))
        .unwrap_or_default();
    values.sort_by_cached_key(|v| v.name.to_lowercase());
    let secrets = redact::load(None).ok();
    out.extend(values.iter().map(|v| value(path, v, secrets.as_ref())));
    out
}

pub fn registry(scope: &str) -> Result<Value> {
    let mut r = Reading::new("registry");
    let Some((path, root)) = place(scope) else {
        if !scope.is_empty() {
            r.unread("keys", scope, "not a registry path");
        }
        let all = ROOTS.iter().map(|(short, long, root)| {
            let written = Key::open(*root, "").and_then(|k| k.info());
            let written = written.map_or(Value::Null, |i| moment(i.2));
            key(long, (*short).into(), written)
        });
        r.table("keys", all.collect());
        return r.finish();
    };
    let mut all = vec![json!({
        "name": "..", "type": "Parent key", "path": parent(&path),
        "data": null, "size": null, "written": null,
    })];
    if closed(&path) {
        r.note(
            "keys",
            "DiFiro does not open this key, because it holds secrets.",
        );
    } else {
        all.extend(rows(&mut r, &path, root));
    }
    r.table("keys", all);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, kind: u32, data: &[u8]) -> Entry {
        Entry {
            name: name.into(),
            kind,
            data: data.into(),
            size: data.len() as u32,
        }
    }
    fn wide(text: &str) -> Vec<u8> {
        let units = text.encode_utf16().chain([0]);
        units.flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn a_path_has_one_form() {
        let path = |s| place(s).map(|p| p.0);
        assert_eq!(path(""), None);
        assert_eq!(path("Software"), None);
        assert_eq!(
            path(r"hkey_local_machine\Software\").unwrap(),
            r"HKLM\Software"
        );
        assert_eq!(parent(r"HKLM\Software\Classes"), r"HKLM\Software");
        assert_eq!(parent("HKLM"), "");
    }

    #[test]
    fn keys_with_secrets_stay_closed() {
        for path in [
            r"HKLM\SAM",
            r"HKLM\Sam\SAM\Domains",
            r"HKLM\SECURITY\Policy\Secrets",
            r"HKLM\SYSTEM\ControlSet001\Services\BTHPORT\Parameters\Keys\aa",
            r"HKU\.DEFAULT\Software\Microsoft\IdentityCRL\Immersive",
        ] {
            assert!(closed(path), "{path}");
        }
        for path in ["HKLM", r"HKLM\SYSTEM", r"HKLM\SAMPLE", r"HKCU\Software"] {
            assert!(!closed(path), "{path}");
        }
        let report = registry(r"HKLM\SAM").unwrap();
        assert_eq!(report["tables"]["keys"].as_array().unwrap().len(), 1);
        assert!(report["unread"].as_array().is_none_or(Vec::is_empty));
    }

    #[test]
    fn a_secret_value_shows_only_its_size() {
        let set = redact::load(None).unwrap();
        let of = |e: &Entry| value("HKCU", e, Some(&set))["data"].clone();
        assert_eq!(of(&entry("DefaultPassword", 1, &wide("tajne-1"))), WITHHELD);
        assert_eq!(of(&entry("Run", 1, &wide("a.exe --password x"))), WITHHELD);
        assert_eq!(of(&entry("", 1, &wide("plain"))), "plain");
        assert_eq!(of(&entry("n", 4, &7u32.to_le_bytes())), "7");
        let row = value("HKCU", &entry("", 3, &[1, 2]), Some(&set));
        assert_eq!(
            (&row["name"], &row["data"]),
            (&"(Default)".into(), &"01 02".into())
        );
        assert_eq!(
            value("HKCU", &entry("x", 1, &wide("y")), None)["data"],
            WITHHELD
        );
    }

    #[test]
    fn the_beginning_lists_the_root_keys() {
        let report = registry("").unwrap();
        let rows = report["tables"]["keys"].as_array().unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[2]["path"], "HKLM");
    }
}
