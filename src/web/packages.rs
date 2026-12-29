//! WEB-18. Compare Chromium profile copies with installed directory trees.
//! Fields follow the pinned extension_prefs.cc in sources.rs. Never use a
//! preference as an I/O path. Only directory entries supply file names.
use super::{
    permissions::{Declaration, Recorded},
    profile::Profile,
};
use crate::{Error, Result, ensure, evtx::Finding, hash, storage};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const MAX_ENTRIES: usize = 16384;
const MAX_PACKAGES: usize = 512;
const MAX_BYTES: usize = 512 << 20;
const MAX_MANIFEST: usize = 1 << 20;
/// Chromium ManifestLocation kComponent.
const COMPONENT: i64 = 5;

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub source: &'static str,
    /// Absolute Windows path outside this profile, as recorded. Never opened.
    pub declared_path: Option<String>,
    pub version: Option<String>,
    pub location: Option<i64>,
    pub from_webstore: Option<bool>,
    pub recorded: Option<Recorded>,
    pub lifecycle: Option<super::lifecycle::Lifecycle>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Package {
    pub id: String,
    /// Relative to Extensions. Null for an unsafe or unrecognised claim.
    pub path: Option<String>,
    pub entries: Vec<Entry>,
    pub state: &'static str,
    pub version: Option<String>,
    pub manifest_version: Option<u32>,
    pub declaration: Option<Declaration>,
    pub manifest_sha256: Option<String>,
    pub tree_sha256: Option<String>,
    pub file_count: usize,
    pub bytes: usize,
}

// A derived struct also accepts a positional array. Require an object
// for both the extension record and its cached manifest.
pub(crate) struct Object<T>(pub(crate) T);
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Map<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Map<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }
        d.deserialize_map(Map(std::marker::PhantomData))
    }
}

#[derive(Deserialize)]
struct Preferences<T> {
    extensions: Extensions<T>,
}
#[derive(Deserialize)]
struct Extensions<T> {
    settings: BTreeMap<String, Object<T>>,
}
#[derive(Deserialize)]
struct Claim {
    path: Option<String>,
    manifest: Option<Object<Cached>>,
    location: Option<i64>,
    from_webstore: Option<bool>,
}
#[derive(Deserialize)]
struct Cached {
    version: Option<String>,
}
#[derive(Deserialize)]
struct Manifest {
    version: String,
    manifest_version: u32,
    name: String,
}

pub(super) fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|c| (b'a'..=b'p').contains(&c))
}
fn version(s: &str) -> bool {
    let mut parts = s.split('.');
    (1..=4).contains(&parts.clone().count())
        && parts.clone().any(|n| n != "0")
        && parts.all(|n| {
            n.bytes().all(|c| c.is_ascii_digit())
                && n.parse::<u16>().is_ok()
                && (n.len() == 1 || !n.starts_with('0'))
        })
}
fn release(name: &str) -> Option<&str> {
    let (v, suffix) = name.split_once('_')?;
    (version(v)
        && suffix.bytes().all(|b| b.is_ascii_digit())
        && suffix
            .parse::<u8>()
            .is_ok_and(|n| n < 100 && n.to_string() == suffix))
    .then_some(v)
}

/// A drive or UNC path. Real profiles record browser components and unpacked
/// extensions this way. Relative or device paths stay unsupported.
fn absolute(path: &str) -> bool {
    let b = path.as_bytes();
    let sep = |c: Option<&u8>| matches!(c, Some(b'\\' | b'/'));
    let drive = b.first().is_some_and(u8::is_ascii_alphabetic) && b.get(1) == Some(&b':');
    let unc = path.starts_with(r"\\")
        && b.get(2)
            .is_some_and(|c| !matches!(c, b'\\' | b'/' | b'?' | b'.'));
    path.len() <= 1024 && !path.chars().any(char::is_control) && ((drive && sep(b.get(2))) || unc)
}

// Parse every record on its own. One unsupported record must not hide the
// fields of its neighbours. Repeated keys inside a record stay an error.
fn each<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> BTreeMap<String, T> {
    #[derive(Deserialize)]
    struct Raw<'a> {
        #[serde(borrow)]
        extensions: Settings<'a>,
    }
    #[derive(Deserialize)]
    struct Settings<'a> {
        #[serde(borrow)]
        settings: BTreeMap<String, &'a RawValue>,
    }
    let Ok(raw) = serde_json::from_slice::<Raw>(bytes) else {
        return BTreeMap::new();
    };
    raw.extensions
        .settings
        .into_iter()
        .filter_map(|(id, v)| Some((id, serde_json::from_str::<Object<T>>(v.get()).ok()?.0)))
        .collect()
}

#[derive(Default)]
pub(super) struct Index {
    rows: BTreeMap<String, Package>,
    invalid: bool,
    readable: bool,
    uncertain: BTreeSet<String>,
    outside: BTreeSet<String>,
    seen: BTreeSet<String>,
    duplicate: BTreeSet<String>,
}
impl Index {
    // WEB-13 has already rejected repeated keys, including escaped ID aliases.
    pub(super) fn add(&mut self, source: &'static str, bytes: &[u8], count: usize) {
        if count + self.rows.len() > MAX_PACKAGES {
            self.invalid = true;
            return;
        }
        let Ok(data) = serde_json::from_slice::<Preferences<Claim>>(bytes) else {
            self.invalid = true;
            return;
        };
        // Isolate unsupported permission shapes from the WEB-18 inventory.
        let mut permissions = each::<Recorded>(bytes);
        // Keep malformed lifecycle data separate from the package inventory.
        let mut history = each::<super::lifecycle::Lifecycle>(bytes);
        self.readable = true;
        for (id, Object(claim)) in data.extensions.settings {
            let Some(path) = claim.path else {
                self.uncertain.insert(id);
                continue;
            };
            if !valid_id(&id) {
                self.invalid = true;
                continue;
            }
            if !self.seen.insert(id.clone()) {
                self.duplicate.insert(id.clone());
            }
            let declared_path = absolute(&path).then(|| path.clone());
            let path = path.replace('\\', "/");
            let safe = path
                .split_once('/')
                .is_some_and(|(key, name)| key == id && release(name).is_some());
            if declared_path.is_some() {
                self.outside.insert(id.clone());
            } else if !safe {
                self.uncertain.insert(id.clone());
            }
            let key = if safe { path.clone() } else { id.clone() };
            let lifecycle = history.remove(&id);
            let recorded = permissions.remove(&id);
            let row = self.rows.entry(key).or_insert_with(|| Package {
                id,
                path: safe.then_some(path),
                state: if safe { "missing" } else { "unsupported_path" },
                ..Default::default()
            });
            row.entries.push(Entry {
                source,
                declared_path,
                version: claim
                    .manifest
                    .and_then(|Object(m)| m.version)
                    .filter(|v| version(v)),
                location: claim.location,
                from_webstore: claim.from_webstore,
                recorded,
                lifecycle,
            });
        }
    }

    pub(super) fn inspect(mut self, dir: &Path, profile: &mut Profile) {
        let root = dir.join("Extensions");
        let mut budget = Budget {
            remaining: MAX_ENTRIES,
            bytes: MAX_BYTES,
        };
        let absent = matches!(storage::metadata(&root), Err(Error::Io(e)) if e.kind()==std::io::ErrorKind::NotFound);
        if absent && self.rows.is_empty() && !self.invalid {
            if !self.uncertain.is_empty() {
                profile.findings.push(Finding::info(
                    "package_no_path",
                    "List has no paths and there is no Extensions folder. Packages not determined."
                        .into(),
                ));
            }
            return;
        }
        if profile.findings.iter().any(|f| {
            matches!(
                f.code,
                "extension_index_invalid" | "preferences_not_file" | "preferences_too_large"
            )
        }) {
            self.invalid = true;
        }
        if !self.uncertain.is_empty() {
            profile.findings.push(Finding::anomaly(
                "package_path_unknown",
                "Not all entries have a supported package path.".into(),
            ));
        }
        if self.invalid {
            profile.findings.push(Finding::anomaly(
                "package_index_incomplete",
                "Add-on list incomplete, ambiguous or over the limit.".into(),
            ));
        }
        if !absent && let Err(e) = self.visit(&root, &mut budget) {
            let code = match e {
                Error::Io(ref err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                    "package_denied"
                }
                _ => "package_scan_incomplete",
            };
            profile.findings.push(Finding::anomaly(
                code,
                "Incomplete Extensions read. Check access, folder layout and limits.".into(),
            ));
            for row in self.rows.values_mut().filter(|r| r.state == "missing") {
                row.state = "unknown";
            }
        }
        for id in self.duplicate {
            profile.findings.push(Finding::anomaly("package_duplicate",format!("Repeated entry or folder of the same version of add-on {id}. No precedence chosen.")));
        }
        let mut built_in = 0;
        for mut row in self.rows.into_values() {
            if row.state == "orphan"
                && (!self.readable
                    || self.invalid
                    || self.uncertain.contains(&row.id)
                    || self.outside.contains(&row.id))
            {
                row.state = "unattributed";
            }
            // A single unsafe claim keeps the whole record unsupported.
            if row.path.is_none() && row.entries.iter().all(|e| e.declared_path.is_some()) {
                row.state = if row.entries.iter().all(|e| e.location == Some(COMPONENT)) {
                    built_in += 1;
                    "built_in"
                } else {
                    profile.findings.push(Finding::anomaly(
                        "extension_outside_profile",
                        format!(
                            "{} · add-on folder outside the profile. Path recorded, files not read.",
                            row.id
                        ),
                    ));
                    "outside_profile"
                };
            }
            if !matches!(row.state, "matched" | "built_in" | "outside_profile") {
                profile.findings.push(Finding::anomaly(
                    "package_unconfirmed",
                    format!(
                        "{} · {}. The result applies to this copy only.",
                        row.id, row.state
                    ),
                ));
            }
            if row.state == "matched"
                && (row.declaration.is_none() || row.entries[0].recorded.is_none())
            {
                profile.findings.push(Finding::anomaly(
                    "permissions_incomplete",
                    format!(
                        "{} · unsupported format or incomplete read of MV3 permissions.",
                        row.id
                    ),
                ));
            }
            super::lifecycle::check(&row, &mut profile.findings);
            profile.packages.push(row);
        }
        if built_in > 0 {
            profile.findings.push(Finding::info(
                "package_built_in",
                format!("Browser components by the location field · {built_in}. An entry does not confirm origin, and folders outside the profile were not read."),
            ));
        }
        profile.findings.push(Finding::info("package_scope","Extensions · SHA-256 of the file list. Matching fields do not confirm a signature, installation or use.".into()));
    }

    fn visit(&mut self, root: &Path, budget: &mut Budget) -> Result<()> {
        let mut releases = BTreeSet::new();
        let mut complete = true;
        for (id, parent) in budget.children(root)? {
            if !valid_id(&id) {
                complete = false;
                continue;
            }
            for (name, path) in budget.children(&parent)? {
                let Some(v) = release(&name) else {
                    complete = false;
                    continue;
                };
                if !releases.insert((id.clone(), v.to_owned())) {
                    self.duplicate.insert(id.clone());
                }
                let key = format!("{id}/{name}");
                let row = self.rows.entry(key.clone()).or_insert_with(|| Package {
                    id: id.clone(),
                    path: Some(key),
                    ..Default::default()
                });
                row.state = match row.scan(&path, v, budget) {
                    Ok(state) => state,
                    Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        "denied"
                    }
                    Err(_) => "incomplete",
                };
                ensure(self.rows.len() <= MAX_PACKAGES, "Package limit")?;
            }
        }
        ensure(complete, "Incomplete list")
    }
}

struct Budget {
    remaining: usize,
    bytes: usize,
}
impl Budget {
    fn children(&mut self, path: &Path) -> Result<Vec<(String, PathBuf)>> {
        let mut list = Vec::new();
        for item in storage::entries(path)? {
            self.remaining = self
                .remaining
                .checked_sub(1)
                .ok_or_else(|| Error::Invalid("Entry limit".into()))?;
            let item = item?;
            let name = item
                .file_name()
                .into_string()
                .map_err(|_| Error::Invalid("File name".into()))?;
            list.push((name, item.path()));
        }
        list.sort_unstable();
        Ok(list)
    }
}

impl Package {
    fn scan(&mut self, dir: &Path, expected: &str, budget: &mut Budget) -> Result<&'static str> {
        let mut pending = vec![(dir.to_owned(), String::new(), 0)];
        let mut records = Vec::new();
        let mut manifest = None;
        while let Some((folder, prefix, depth)) = pending.pop() {
            ensure(depth <= 16, "Depth limit")?;
            for (name, path) in budget.children(&folder)? {
                let relative = format!("{prefix}{name}");
                if storage::metadata(&path)?.is_dir() {
                    pending.push((path, format!("{relative}/"), depth + 1));
                    continue;
                }
                let (size, digest) = if relative == "manifest.json" {
                    let bytes = storage::read(&path, MAX_MANIFEST.min(budget.bytes))?;
                    let digest = hash(&bytes);
                    self.manifest_sha256 = Some(digest.clone());
                    if bytes.iter().find(|c| !c.is_ascii_whitespace()) == Some(&b'{') {
                        manifest = serde_json::from_slice::<Manifest>(&bytes).ok();
                        if manifest.as_ref().is_some_and(|m| m.manifest_version == 3) {
                            self.declaration = serde_json::from_slice(&bytes).ok();
                        }
                    }
                    (bytes.len(), digest)
                } else {
                    storage::fingerprint(&path, budget.bytes)?
                };
                budget.bytes -= size;
                self.bytes += size;
                self.file_count += 1;
                // Do not export arbitrary filenames or contents.
                records.push(format!("{} {digest}\n", hash(relative.as_bytes())));
            }
        }
        records.sort_unstable();
        self.tree_sha256 = Some(hash(records.concat().as_bytes()));
        if self.manifest_sha256.is_none() {
            return Ok("manifest_missing");
        }
        let Some(m) = manifest.filter(|m| {
            !m.name.trim().is_empty() && matches!(m.manifest_version, 2 | 3) && version(&m.version)
        }) else {
            return Ok("manifest_invalid");
        };
        self.manifest_version = Some(m.manifest_version);
        self.version = Some(m.version);
        Ok(if self.entries.is_empty() {
            "orphan"
        } else if self.version.as_deref() != Some(expected)
            || self.entries.iter().any(|e| e.version != self.version)
        {
            "version_conflict"
        } else if self.entries.len() > 1 {
            "duplicate"
        } else {
            "matched"
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        evtx::sample::dir,
        web::profile::{Report, classify, tests::folder},
    };
    use std::fs;

    const ID: &str = "aaaabbbbccccddddeeeeffffgggghhhh";
    const MANIFEST: &str =
        r#"{"name":"LAB-OMIT","manifest_version":3,"version":"1.0","extra":"LAB-OMIT"}"#;
    fn prefs(path: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"extensions":{"settings":{(ID):{
            "manifest":{"version":"1.0"},"location":1,"path":path,"extra":"LAB-OMIT"
        }}}}))
        .unwrap()
    }

    #[test]
    fn tree_change_invalidates_report() {
        let root = dir("web18-tree");
        let p = folder(&root, "Profile");
        let package = folder(&root, &format!("Profile/Extensions/{ID}/1.0_0"));
        fs::write(p.join("Secure Preferences"), prefs(&format!("{ID}\\1.0_0"))).unwrap();
        fs::write(package.join("manifest.json"), MANIFEST).unwrap();
        fs::create_dir(package.join("assets")).unwrap();
        let data = package.join("assets/LAB-OMIT");
        fs::write(&data, b"x").unwrap();
        let read = || classify(std::slice::from_ref(&p)).unwrap();
        let r = read();
        let row = &r.profiles[0].packages[0];
        assert_eq!(r.state, "ok");
        assert_eq!(row.state, "matched");
        assert_eq!(row.entries[0].source, "Secure Preferences");
        assert_eq!(row.manifest_sha256, Some(hash(MANIFEST.as_bytes())));
        assert_eq!(row.file_count, 2);
        let page = root.0.join("page.html");
        let (sum, _) = r.report(&page, None).unwrap();
        assert!(!fs::read_to_string(&page).unwrap().contains("LAB-OMIT"));
        read().report(&page, Some(&sum)).unwrap();
        fs::write(data, b"y").unwrap();
        let changed = read();
        assert_ne!(row.tree_sha256, changed.profiles[0].packages[0].tree_sha256);
        assert!(changed.report(&page, Some(&sum)).is_err());
    }

    #[test]
    fn missing_duplicate_and_orphan_are_distinct() {
        let root = dir("web18-index");
        let a = folder(&root, "A");
        let b = folder(&root, "B");
        let data = prefs(&format!("{ID}/1.0_0"));
        for p in [&a, &b] {
            fs::write(p.join("Preferences"), &data).unwrap();
        }
        fs::write(b.join("Secure Preferences"), &data).unwrap();
        for n in 0..2 {
            let path = folder(&root, &format!("B/Extensions/{ID}/1.0_{n}"));
            fs::write(path.join("manifest.json"), MANIFEST).unwrap();
        }
        let r = classify(&[a, b.clone()]).unwrap();
        assert_eq!(r.state, "anomalies");
        assert_eq!(r.profiles[0].packages[0].state, "missing");
        let rows = &r.profiles[1].packages;
        assert_eq!(rows[0].state, "duplicate");
        assert_eq!(rows[0].entries.len(), 2);
        assert_eq!(rows[1].state, "orphan");
        fs::write(b.join("Preferences"), b"{").unwrap();
        assert_eq!(
            classify(&[b]).unwrap().profiles[0].packages[1].state,
            "unattributed"
        );
    }

    #[test]
    fn invalid_manifest_and_external_claim() {
        let root = dir("web18-invalid");
        let p = folder(&root, "Profile");
        let package = folder(&root, &format!("Profile/Extensions/{ID}/1.0_0"));
        let pref = p.join("Preferences");
        fs::write(&pref, prefs(&format!("{ID}/1.0_0"))).unwrap();
        let read = || classify(std::slice::from_ref(&p)).unwrap();
        assert_eq!(read().profiles[0].packages[0].state, "manifest_missing");
        for (text, state) in [
            (
                r#"{"manifest_version":3,"name":"x","version":"2","version":"1.0"}"#,
                "manifest_invalid",
            ),
            (r#"["1.0",3,"x"]"#, "manifest_invalid"),
            (
                r#"{"manifest_version":3,"name":"x","version":"2"}"#,
                "version_conflict",
            ),
        ] {
            fs::write(package.join("manifest.json"), text).unwrap();
            assert_eq!(read().profiles[0].packages[0].state, state);
        }
        fs::write(&pref, prefs("../LAB-OMIT")).unwrap();
        let r = read();
        assert_eq!(r.profiles[0].packages[0].state, "unsupported_path");
        assert!(!serde_json::to_string(&r).unwrap().contains("LAB-OMIT"));
        fs::write(
            &pref,
            br#"{"extensions":{"settings":{"id":[null,null,null,null]}}}"#,
        )
        .unwrap();
        assert_eq!(read().profiles[0].packages[0].state, "unattributed");
        let mut row = Package::default();
        assert!(
            row.scan(
                &package,
                "1.0",
                &mut Budget {
                    remaining: 1,
                    bytes: 2
                }
            )
            .is_err()
        );
        assert_eq!(row.tree_sha256, None);
    }

    #[test]
    fn declared_folders_outside_the_profile() {
        let root = dir("web18-outside");
        let p = folder(&root, "Profile");
        let entry = |path: &str, location: i64| serde_json::json!({"manifest":{"version":"1.0"},"location":location,"path":path});
        let read = |claims: &[(&str, serde_json::Value)]| {
            let rows: serde_json::Map<_, _> = claims
                .iter()
                .map(|(id, v)| (id.to_string(), v.clone()))
                .collect();
            let data = serde_json::json!({"extensions":{"settings":rows}});
            fs::write(p.join("Preferences"), data.to_string()).unwrap();
            classify(std::slice::from_ref(&p)).unwrap()
        };
        let codes =
            |r: &Report| -> Vec<_> { r.profiles[0].findings.iter().map(|f| f.code).collect() };
        // A component alone is not an anomaly of the package inventory.
        let path = r"C:\Program Files\LAB\1.0\resources\pdf";
        let r = read(&[(ID, entry(path, COMPONENT))]);
        let row = &r.profiles[0].packages[0];
        assert_eq!(row.state, "built_in");
        assert_eq!(row.path, None);
        assert_eq!(row.entries[0].declared_path.as_deref(), Some(path));
        assert!(
            r.summary()
                .contains("version in profile 1.0 · location 5\n")
        );
        assert!(codes(&r).contains(&"package_built_in"));
        assert!(!codes(&r).contains(&"package_unconfirmed"));
        // Any other location outside the profile stays visible.
        for path in [r"E:\dodatek", "e:/dodatek", r"\\serwer\udzial\dodatek"] {
            let r = read(&[(ID, entry(path, 8))]);
            assert_eq!(r.profiles[0].packages[0].state, "outside_profile", "{path}");
            assert!(codes(&r).contains(&"extension_outside_profile"));
        }
        // Device, relative, drive-relative and multi-line forms are omitted.
        for path in [
            r"\\?\C:\LAB-OMIT",
            r"\\.\LAB-OMIT",
            r"C:LAB-OMIT",
            r"\LAB-OMIT",
            "C:\\LAB-OMIT\nx",
            "",
        ] {
            let r = read(&[(ID, entry(path, COMPONENT))]);
            assert_eq!(
                r.profiles[0].packages[0].state, "unsupported_path",
                "{path}"
            );
            assert!(!serde_json::to_string(&r).unwrap().contains("LAB-OMIT"));
        }
        // One unsafe claim keeps the record unsupported.
        read(&[(ID, entry("../LAB-OMIT", 8))]);
        fs::rename(p.join("Preferences"), p.join("Secure Preferences")).unwrap();
        let r = read(&[(ID, entry(path, COMPONENT))]);
        assert_eq!(r.profiles[0].packages[0].state, "unsupported_path");
        fs::remove_file(p.join("Secure Preferences")).unwrap();
        // A same-id folder in the profile has no confirmed owner.
        let package = folder(&root, &format!("Profile/Extensions/{ID}/1.0_0"));
        fs::write(package.join("manifest.json"), MANIFEST).unwrap();
        let r = read(&[(ID, entry(r"E:\dodatek", 8))]);
        let states: Vec<_> = r.profiles[0].packages.iter().map(|p| p.state).collect();
        assert!(states.contains(&"outside_profile") && states.contains(&"unattributed"));
    }

    #[test]
    fn one_unsupported_record_does_not_hide_its_neighbour() {
        let root = dir("web18-each");
        let p = folder(&root, "Profile");
        let other = ID.replace('h', "p");
        let good = r#"{"path":"C:\\x","location":5,"disable_reasons":[],"active_permissions":{"api":["tabs"],"explicit_host":[],"manifest_permissions":[],"scriptable_host":[]}}"#;
        let bad = r#"{"path":"C:\\y","location":5,"disable_reasons":1,"active_permissions":1}"#;
        fs::write(
            p.join("Preferences"),
            format!(r#"{{"extensions":{{"settings":{{"{ID}":{good},"{other}":{bad}}}}}}}"#),
        )
        .unwrap();
        let r = classify(std::slice::from_ref(&p)).unwrap();
        let entry = |id: &str| {
            &r.profiles[0]
                .packages
                .iter()
                .find(|p| p.id == id)
                .unwrap()
                .entries[0]
        };
        assert!(entry(ID).lifecycle.is_some() && entry(ID).recorded.is_some());
        assert!(entry(&other).lifecycle.is_none() && entry(&other).recorded.is_none());
    }
}
