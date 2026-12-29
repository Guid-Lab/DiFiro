//! MAIL-11. Explicit extensions.json copy with a separate client declaration.
//! Toolkit layout only, not a client fingerprint. Sources and limits in testy/MAIL-11.
pub(super) mod timeline;
mod xpi;
use super::{VERSION, ensure, hash, storage};
use crate::{Error, Result, digest, web};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt::Write, path::Path};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    schema: String,
    client: String,
    version: String,
    profile_sha256: String,
    extensions_sha256: String,
    #[serde(
        default,
        deserialize_with = "xpi::request",
        skip_serializing_if = "Option::is_none"
    )]
    xpi: Option<xpi::Request>,
    #[serde(
        default,
        deserialize_with = "baseline_digest",
        skip_serializing_if = "Option::is_none"
    )]
    baseline_sha256: Option<String>,
}

pub(super) fn baseline_digest<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Deserialize)]
struct Database {
    addons: Vec<Entry>,
}

// Raw strings never enter the serializable model.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    id: String,
    version: String,
    location: String,
    #[serde(rename = "type")]
    kind: Kind,
    visible: bool,
    active: bool,
    user_disabled: bool,
    app_disabled: bool,
    soft_disabled: bool,
    // Clients write these only when set. Built-in add-ons have no dates.
    pending_uninstall: Option<bool>,
    install_date: Option<u64>,
    update_date: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Extension,
    Theme,
    Locale,
    Dictionary,
}

#[derive(Debug, Serialize)]
struct Row {
    index: usize,
    kind: Kind,
    id_sha256: String,
    version: String,
    location: &'static str,
    visible: bool,
    active: bool,
    user_disabled: bool,
    app_disabled: bool,
    soft_disabled: bool,
    // None: the copy has no value. This never means "no" or "never".
    pending_uninstall: Option<bool>,
    install_unix_ms: Option<u64>,
    update_unix_ms: Option<u64>,
    reversed_times: bool,
}

fn recorded<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(|| "not recorded".into(), |v| v.to_string())
}

#[derive(Debug, Serialize)]
pub struct Index {
    schema: &'static str,
    version: &'static str,
    pub(super) state: &'static str,
    source: String,
    sha256: String,
    observation_source: String,
    observation_sha256: String,
    observation: Observation,
    client_profile_sha256: String,
    writer_confirmed: bool,
    schema_version: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    recorded_locations: Option<RecordedLocations>,
    #[serde(skip_serializing_if = "Option::is_none")]
    package: Option<xpi::Comparison>,
    #[serde(skip_serializing_if = "Option::is_none")]
    legacy_package: Option<xpi::Legacy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    comparison: Option<xpi::Delta>,
    rows: Vec<Row>,
}

impl Index {
    pub(super) fn title(&self) -> &'static str {
        match self.observation.client.as_str() {
            "SeaMonkey" => "SeaMonkey · add-on entries in the profile copy",
            "Betterbird" => "Betterbird · add-on entries in the profile copy",
            "Thunderbird" => "Thunderbird · add-on entries in the profile copy",
            _ => "Add-on entries in the profile copy",
        }
    }

    pub(super) fn summary(&self) -> String {
        let o = &self.observation;
        let mut s = format!(
            "{} {} · profile declaration SHA-256 {}\nextensions.json · schema {} · entries {} · SHA-256 {}\nObservation SHA-256 {}\nClient and profile SHA-256 {}\nThe profile may be shared. The program that wrote the file was not determined.\nClient version, package presence, and use unconfirmed. Flags come from the copy. Time in ms since the Unix epoch.\n",
            o.client,
            o.version,
            o.profile_sha256,
            self.schema_version,
            self.rows.len(),
            self.sha256,
            self.observation_sha256,
            self.client_profile_sha256
        );
        if let Some(counts) = &self.recorded_locations {
            let _ = writeln!(
                s,
                "Profile entries (app-profile) {} · installation entries (app-global) {}. Folders were not checked. Missing entries do not rule out global add-ons.",
                counts.profile, counts.application
            );
        }
        if let Some(package) = &self.package {
            package.describe(&mut s);
        }
        if let Some(package) = &self.legacy_package {
            package.describe(&mut s);
        }
        if let Some(delta) = &self.comparison {
            delta.describe(&mut s);
        }
        for r in &self.rows {
            let _ = writeln!(
                s,
                "addons[{}] · {:?} {} · {} · ID SHA-256 {}\nVisible {} · active {} · disabled by user {} / application {} / softDisabled {} · pending uninstall {}\nInstalled {} · updated {}{}",
                r.index,
                r.kind,
                r.version,
                r.location,
                r.id_sha256,
                r.visible,
                r.active,
                r.user_disabled,
                r.app_disabled,
                r.soft_disabled,
                recorded(r.pending_uninstall),
                recorded(r.install_unix_ms),
                recorded(r.update_unix_ms),
                if r.reversed_times {
                    " · reversed times"
                } else {
                    ""
                }
            );
        }
        s
    }
}

pub(super) fn numeric_version(v: &str, min: usize) -> bool {
    (min..=4).contains(&v.split('.').count())
        && v.split('.')
            .all(|n| n.parse::<u16>().is_ok_and(|x| x.to_string() == n))
}

// Only the documented ESR label form (e.g. 140.13.0esr-bb25).
// This validates syntax, not the existence or compatibility of a release.
fn betterbird_version(version: &str) -> bool {
    version.split_once("esr-bb").is_some_and(|(base, build)| {
        base.split('.').count() == 3
            && numeric_version(base, 3)
            && build
                .parse::<u16>()
                .is_ok_and(|n| n > 0 && n.to_string() == build)
    })
}

// SeaMonkey 790b242e19ca13cf1ea2a53322afa46be021a4b7,
// XPIProvider.jsm (DB_SCHEMA and install locations), XPIProviderUtils.js.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    SeaMonkey,
    Toolkit,
}

impl Layout {
    // 24: source revision above. 25: listing written by SeaMonkey 2.53.25.
    fn supports(self, version: i64) -> bool {
        match self {
            Self::SeaMonkey => matches!(version, 24 | 25),
            Self::Toolkit => version == web::sources::FIREFOX_ADDONS_TESTED,
        }
    }
}

#[derive(Debug, Serialize)]
struct RecordedLocations {
    profile: usize,
    application: usize,
}

impl Observation {
    fn schemas(&self) -> Result<(&'static str, Layout)> {
        match (self.schema.as_str(), self.client.as_str()) {
            ("difiro.thunderbird-profile/1", "Thunderbird")
                if numeric_version(&self.version, 2) =>
            {
                Ok(("difiro.thunderbird-addons/1", Layout::Toolkit))
            }
            ("difiro.betterbird-profile/1", "Betterbird") if betterbird_version(&self.version) => {
                Ok(("difiro.betterbird-addons/1", Layout::Toolkit))
            }
            ("difiro.seamonkey-profile/1", "SeaMonkey")
                if self.version.starts_with("2.53.") && numeric_version(&self.version, 3) =>
            {
                Ok(("difiro.seamonkey-addons/1", Layout::SeaMonkey))
            }
            _ => Err(Error::Invalid(
                "Schema, client, or profile version does not match".into(),
            )),
        }
    }

    // Stable across version changes. Never merge clients based on a shared directory.
    fn client_profile_hash(&self) -> String {
        hash(
            format!(
                "difiro.mail-client-profile/1\n{}\n{}",
                self.client, self.profile_sha256
            )
            .as_bytes(),
        )
    }
}

fn scan(bytes: &[u8], layout: Layout) -> Result<(i64, Vec<Row>)> {
    let invalid = || Error::Invalid("Unsupported or ambiguous add-on list".into());
    // Shared WEB guard requires objects (serde structs also accept positional arrays).
    let (Some(version), Some(0..=256)) = web::addon_index(bytes).map_err(|_| invalid())? else {
        return Err(invalid());
    };
    if !layout.supports(version) {
        return Err(invalid());
    }
    let data: Database = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let mut keys = BTreeSet::new();
    let rows = data
        .addons
        .into_iter()
        .enumerate()
        .map(|(index, a)| {
            let location = match a.location.as_str() {
                "app-profile" => "app-profile",
                "app-global" => "app-global",
                _ if layout == Layout::SeaMonkey => return Err(invalid()),
                "app-builtin" => "app-builtin",
                "app-system-addons" => "app-system-addons",
                "app-system-profile" => "app-system-profile",
                "app-system-local" => "app-system-local",
                "app-builtin-addons" => "app-builtin-addons",
                "app-system-share" => "app-system-share",
                _ => return Err(invalid()),
            };
            let id_sha256 = hash(a.id.as_bytes());
            if !a.id.bytes().all(|b| b.is_ascii_graphic())
                || !numeric_version(&a.version, 1)
                || !keys.insert((location, id_sha256.clone()))
                || a.install_date.max(a.update_date) > Some(253_402_300_799_999)
            {
                return Err(invalid());
            }
            Ok(Row {
                index,
                kind: a.kind,
                id_sha256,
                version: a.version,
                location,
                visible: a.visible,
                active: a.active,
                user_disabled: a.user_disabled,
                app_disabled: a.app_disabled,
                soft_disabled: a.soft_disabled,
                pending_uninstall: a.pending_uninstall,
                install_unix_ms: a.install_date,
                update_unix_ms: a.update_date,
                reversed_times: a
                    .install_date
                    .zip(a.update_date)
                    .is_some_and(|(install, update)| update < install),
            })
        })
        .collect::<Result<_>>()?;
    Ok((version, rows))
}

pub(super) fn read(path: &Path, anchor: &str, record: &Path, sum: &str) -> Result<Index> {
    let mut current = read_one(path, Some(anchor), record, sum)?;
    if let Some(expected) = &current.observation.baseline_sha256 {
        let baseline = read_one(
            &path.with_file_name("baseline-extensions.json"),
            None,
            &path.with_file_name("baseline-profile.json"),
            expected,
        )?;
        current.comparison = Some(xpi::Delta::between(baseline, &current)?);
    }
    Ok(current)
}

// Only the primary observation can request a comparison. The baseline's
// index digest comes from its own independently pinned /2 observation.
fn read_one(path: &Path, anchor: Option<&str>, record: &Path, sum: &str) -> Result<Index> {
    let input = storage::input(record, 8192)?;
    let observation_source = input.canonical_path()?.display().to_string();
    let data = input.read()?;
    ensure(
        hash(&data) == sum,
        "Add-in observation checksum does not match",
    )?;
    let text = std::str::from_utf8(&data)
        .ok()
        .filter(|s| s.trim_start().starts_with('{'))
        .ok_or_else(|| Error::Invalid("A profile observation object is required".into()))?;
    let o: Observation = serde_json::from_str(text)
        .map_err(|_| Error::Invalid("Invalid profile observation".into()))?;
    let paired = o.baseline_sha256.is_some();
    if let Some(h) = &o.baseline_sha256 {
        ensure(
            anchor.is_some() && digest(h),
            "Invalid or nested base observation",
        )?;
    }
    let (schema, layout) = match (&o.xpi, paired, o.schema.as_str(), o.client.as_str()) {
        (None, false, _, _) => o.schemas()?,
        (Some(_), false, "difiro.thunderbird-profile/2", "Thunderbird")
            if numeric_version(&o.version, 2) =>
        {
            ("difiro.thunderbird-addons/2", Layout::Toolkit)
        }
        (Some(_), false, "difiro.betterbird-profile/2", "Betterbird")
            if betterbird_version(&o.version) =>
        {
            ("difiro.betterbird-addons/2", Layout::Toolkit)
        }
        (Some(_), false, "difiro.seamonkey-profile/2", "SeaMonkey")
            if anchor.is_some()
                && o.version.starts_with("2.53.")
                && numeric_version(&o.version, 3) =>
        {
            ("difiro.seamonkey-addons/2", Layout::SeaMonkey)
        }
        (Some(_), true, "difiro.thunderbird-profile/3", "Thunderbird")
            if numeric_version(&o.version, 2) =>
        {
            ("difiro.thunderbird-addons/3", Layout::Toolkit)
        }
        (Some(_), true, "difiro.betterbird-profile/3", "Betterbird")
            if betterbird_version(&o.version) =>
        {
            ("difiro.betterbird-addons/3", Layout::Toolkit)
        }
        _ => {
            return Err(Error::Invalid(
                "XPI comparison declaration does not match".into(),
            ));
        }
    };
    let package_name = if anchor.is_some() {
        "addon.xpi"
    } else {
        ensure(
            o.xpi.is_some(),
            "A base observation with an XPI is required",
        )?;
        "baseline-addon.xpi"
    };
    let anchor = anchor.unwrap_or(&o.extensions_sha256);
    ensure(
        digest(&o.profile_sha256)
            && o.profile_sha256 != hash(b"")
            && digest(anchor)
            && o.extensions_sha256 == anchor,
        "Different copy or invalid profile observation",
    )?;
    let input = storage::input(path, 8 * 1024 * 1024)?;
    let source = input.canonical_path()?.display().to_string();
    let bytes = input.read()?;
    ensure(
        hash(&bytes) == anchor,
        "extensions.json copy checksum does not match",
    )?;
    let (schema_version, rows) = scan(&bytes, layout)?;
    let copy = path.with_file_name(package_name);
    let (package, legacy_package) = match (&o.xpi, layout) {
        (None, _) => (None, None),
        (Some(req), Layout::SeaMonkey) => (None, Some(req.legacy(&copy, &rows)?)),
        (Some(req), Layout::Toolkit) => (Some(req.compare(&copy, &rows)?), None),
    };
    let recorded_locations = (layout == Layout::SeaMonkey).then(|| RecordedLocations {
        profile: rows.iter().filter(|r| r.location == "app-profile").count(),
        application: rows.iter().filter(|r| r.location == "app-global").count(),
    });
    Ok(Index {
        schema,
        version: VERSION,
        state: "incomplete",
        source,
        sha256: anchor.into(),
        observation_source,
        observation_sha256: sum.into(),
        client_profile_sha256: o.client_profile_hash(),
        writer_confirmed: false,
        observation: o,
        schema_version,
        recorded_locations,
        package,
        legacy_package,
        comparison: None,
        rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{evtx::sample::dir, interface::mail_headers};
    use serde_json::{Value, json};
    use std::fs;

    pub(super) fn sample() -> Value {
        json!({"schemaVersion":37,"addons":[{"type":"extension","version":"2.3","id":"HIDDEN@lab.invalid",
            "location":"app-profile","active":false,"visible":true,"userDisabled":true,
            "appDisabled":false,"softDisabled":false,"pendingUninstall":true,
            "installDate":1700000000000u64,"updateDate":1700000000001u64,
            "defaultLocale":{"name":"HIDDEN"},"path":"HIDDEN","sourceURI":"HIDDEN"}]})
    }

    #[test]
    fn separate_locations_and_states() {
        let mut v = sample();
        let mut second = v["addons"][0].clone();
        second["location"] = json!("app-builtin");
        second["type"] = json!("theme");
        second["updateDate"] = json!(12);
        v["addons"].as_array_mut().unwrap().push(second);
        let (_, rows) = scan(v.to_string().as_bytes(), Layout::Toolkit).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(
            rows[0].pending_uninstall == Some(true) && rows[0].user_disabled && !rows[0].active
        );
        assert_eq!(rows[0].id_sha256, hash(b"HIDDEN@lab.invalid"));
        assert_eq!(rows[0].id_sha256, rows[1].id_sha256);
        assert!(matches!(rows[1].kind, Kind::Theme) && rows[1].reversed_times);
        assert!(!serde_json::to_string(&rows).unwrap().contains("HIDDEN"));
        v["addons"][1]["location"] = json!("app-profile");
        assert!(scan(v.to_string().as_bytes(), Layout::Toolkit).is_err());
        v["addons"] = json!([]);
        assert!(
            scan(v.to_string().as_bytes(), Layout::Toolkit)
                .unwrap()
                .1
                .is_empty()
        );
    }

    // Shapes taken from listings written by Thunderbird 153.9.0 and SeaMonkey 2.53.25.
    #[test]
    fn absent_values_stay_unrecorded() {
        let mut v = sample();
        let item = v["addons"][0].as_object_mut().unwrap();
        item.remove("pendingUninstall");
        item.remove("updateDate");
        let mut builtin = v["addons"][0].clone();
        builtin["location"] = json!("app-builtin-addons");
        builtin.as_object_mut().unwrap().remove("installDate");
        v["addons"].as_array_mut().unwrap().push(builtin);
        let (_, rows) = scan(v.to_string().as_bytes(), Layout::Toolkit).unwrap();
        assert_eq!(rows[0].install_unix_ms, Some(1_700_000_000_000));
        assert!(rows.iter().all(|r| r.pending_uninstall.is_none()
            && r.update_unix_ms.is_none()
            && !r.reversed_times));
        assert_eq!(rows[1].install_unix_ms, None);
        assert_eq!(recorded(rows[1].install_unix_ms), "not recorded");
        let raw = serde_json::to_value(&rows).unwrap();
        assert!(raw[0]["pending_uninstall"].is_null() && raw[1]["install_unix_ms"].is_null());
        for (key, bad) in [
            ("pendingUninstall", json!(0)),
            ("installDate", json!("1")),
            ("updateDate", json!(253_402_300_800_000_u64)),
        ] {
            let mut other = v.clone();
            other["addons"][1][key] = bad;
            assert!(scan(other.to_string().as_bytes(), Layout::Toolkit).is_err());
        }
    }

    #[test]
    fn reject_ambiguous_extension_fields() {
        let v = sample();
        let s = v.to_string();
        for bad in [
            s.replace("\"active\":", r#""act\u0069ve":true,"active":"#),
            s.replace("\"addons\":", "\"addons\":[],\"addons\":"),
            s.replace("37", "38"),
            s.replace("\"active\":false,", ""),
            s[..s.len() - 1].to_owned(),
            r#"{"schemaVersion":37,"addons":[[]]}"#.into(),
            json!({"schemaVersion":37,"addons":vec![v["addons"][0].clone();257]}).to_string(),
        ] {
            assert!(scan(bad.as_bytes(), Layout::Toolkit).is_err());
        }
        for (k, val) in [
            ("active", json!(0)),
            ("userDisabled", json!(null)),
            ("installDate", json!(-1)),
            ("updateDate", json!(253402300800000u64)),
            ("version", json!("HIDDEN")),
            ("location", json!("HIDDEN")),
            ("id", json!("")),
            ("type", json!("attachment")),
        ] {
            let mut bad = v.clone();
            bad["addons"][0][k] = val;
            assert!(scan(bad.to_string().as_bytes(), Layout::Toolkit).is_err());
        }
    }

    #[test]
    fn seamonkey_layout_is_not_interchangeable() {
        let mut data = sample();
        let parse = |v: &Value, layout| scan(v.to_string().as_bytes(), layout);
        assert!(parse(&data, Layout::SeaMonkey).is_err());
        data["schemaVersion"] = json!(24);
        assert!(parse(&data, Layout::Toolkit).is_err());
        let mut global = data["addons"][0].clone();
        global["location"] = json!("app-global");
        data["addons"].as_array_mut().unwrap().push(global);
        assert_eq!(parse(&data, Layout::SeaMonkey).unwrap().1.len(), 2);
        for (version, accepted) in [(23, false), (25, true), (26, false), (24, true)] {
            data["schemaVersion"] = json!(version);
            let result = parse(&data, Layout::SeaMonkey);
            assert_eq!(result.is_ok(), accepted);
            assert!(result.is_err() || result.is_ok_and(|(v, _)| v == version));
        }
        for bad in [
            "app-profile",
            "app-builtin",
            "winreg-app-global",
            "APP-GLOBAL",
        ] {
            data["addons"][1]["location"] = json!(bad);
            assert!(parse(&data, Layout::SeaMonkey).is_err());
        }
        data["addons"] = json!([]);
        assert!(parse(&data, Layout::SeaMonkey).unwrap().1.is_empty());
        assert!(parse(&data, Layout::Toolkit).is_err());
    }

    #[test]
    fn seamonkey_reports_recorded_scopes_only() {
        let d = dir("mail-seamonkey-scopes");
        let file = d.0.join("extensions.json");
        let record = d.0.join("profile.json");
        let page = d.0.join("seamonkey.html");
        let mut data = sample();
        data["schemaVersion"] = json!(24);
        let mut global = data["addons"][0].clone();
        global["location"] = json!("app-global");
        global["version"] = json!("1.0");
        data["addons"].as_array_mut().unwrap().push(global);
        let run = |v: &Value, version: &str| {
            let bytes = serde_json::to_vec(v).unwrap();
            fs::write(&file, &bytes).unwrap();
            let anchor = hash(&bytes);
            let raw = serde_json::to_vec(&json!({"schema":"difiro.seamonkey-profile/1",
                "client":"SeaMonkey","version":version,"profile_sha256":hash(b"A"),"extensions_sha256":anchor})).unwrap();
            fs::write(&record, &raw).unwrap();
            read(&file, &anchor, &record, &hash(&raw))
        };
        for bad in ["2.53", "2.53.07", "2.54.7", "2.53.7b1", "140.13.0"] {
            assert!(run(&data, bad).is_err());
        }
        let index = run(&data, "2.53.7").unwrap();
        assert_eq!(index.schema, "difiro.seamonkey-addons/1");
        assert_eq!(index.schema_version, 24);
        assert_eq!(index.rows[0].id_sha256, index.rows[1].id_sha256);
        assert_ne!(index.rows[0].version, index.rows[1].version);
        assert!(!index.writer_confirmed);
        let report = super::super::Inspection::ProfileAddons(Box::new(index));
        let (sha, _) = report.report(&page, None, None).unwrap();
        let html = fs::read_to_string(&page).unwrap();
        assert!(html.contains("<h1>SeaMonkey") && html.contains("(app-global) 1"));
        assert!(!html.contains("HIDDEN"));
        data["addons"].as_array_mut().unwrap().remove(0);
        let only_global = run(&data, "2.53.7").unwrap();
        let counts = only_global.recorded_locations.as_ref().unwrap();
        assert_eq!((counts.profile, counts.application), (0, 1));
        assert!(
            super::super::Inspection::ProfileAddons(Box::new(only_global))
                .report(&page, Some(&sha), None)
                .is_err()
        );
        data["addons"] = json!([]);
        let empty = run(&data, "2.53.7.1").unwrap();
        assert_eq!(empty.state, "incomplete");
        assert!(empty.summary().contains("Missing entries do not rule out"));
    }

    #[test]
    fn betterbird_esr_labels_are_bounded() {
        for valid in ["140.13.0esr-bb25", "153.9.0esr-bb15"] {
            assert!(betterbird_version(valid));
        }
        for bad in [
            "140.13.0",
            "140.13esr-bb1",
            "140.13.0.1esr-bb1",
            "140.13.0esr-bb0",
            "140.13.0esr-bb01",
            "140.13.0esr-bb+1",
            "140.13.0esr-bb65536",
            "0140.13.0esr-bb1",
            "140.13.0esr-bb1 HIDDEN",
        ] {
            assert!(!betterbird_version(bad));
        }
    }

    #[test]
    fn shared_profile_keeps_client_observations_separate() {
        let d = dir("mail-shared-profile");
        let file = d.0.join("extensions.json");
        let record = d.0.join("profile.json");
        let page = d.0.join("betterbird.html");
        let bytes = serde_json::to_vec(&sample()).unwrap();
        fs::write(&file, &bytes).unwrap();
        let anchor = hash(&bytes);
        let run = |client: &str, schema: &str, version: &str, profile: &[u8]| {
            let raw =
                serde_json::to_vec(&json!({"schema":schema,"client":client,"version":version,
                "profile_sha256":hash(profile),"extensions_sha256":anchor}))
                .unwrap();
            fs::write(&record, &raw).unwrap();
            read(&file, &anchor, &record, &hash(&raw))
        };
        let bb = "difiro.betterbird-profile/1";
        let tb = "difiro.thunderbird-profile/1";
        let ver = "140.13.0esr-bb25";
        let b = run("Betterbird", bb, ver, b"A").unwrap();
        let t = run("Thunderbird", tb, "140.13.0", b"A").unwrap();
        assert_eq!(b.schema, "difiro.betterbird-addons/1");
        assert_eq!(b.sha256, t.sha256);
        assert_eq!(b.rows[0].id_sha256, t.rows[0].id_sha256);
        assert_eq!(b.observation.profile_sha256, t.observation.profile_sha256);
        assert_ne!(b.client_profile_sha256, t.client_profile_sha256);
        assert!(!b.writer_confirmed && !t.writer_confirmed);
        assert_eq!(
            b.client_profile_sha256,
            run("Betterbird", bb, "140.13.0esr-bb26", b"A")
                .unwrap()
                .client_profile_sha256
        );
        assert_ne!(
            b.client_profile_sha256,
            run("Betterbird", bb, ver, b"B")
                .unwrap()
                .client_profile_sha256
        );
        for (client, schema, version) in [
            ("Betterbird", tb, ver),
            ("Thunderbird", bb, "140.13.0"),
            ("SeaMonkey", bb, ver),
            ("Betterbird", bb, "140.13.0"),
        ] {
            assert!(run(client, schema, version, b"A").is_err());
        }
        let report = super::super::Inspection::ProfileAddons(Box::new(b));
        let (sha, _) = report.report(&page, None, None).unwrap();
        let html = fs::read_to_string(&page).unwrap();
        assert!(html.contains("<h1>Betterbird") && html.contains("The profile may be shared"));
        assert!(!html.contains("HIDDEN") && !html.contains("<h1>Thunderbird"));
        assert!(
            super::super::Inspection::ProfileAddons(Box::new(t))
                .report(&page, Some(&sha), None)
                .is_err()
        );
    }

    #[test]
    fn replay_binds_extensions_and_profile() {
        let d = dir("mail-thunderbird-addons");
        let file = d.0.join("extensions.json");
        let record = d.0.join("profile.json");
        let page = d.0.join("report.html");
        let data = sample().to_string();
        fs::write(&file, &data).unwrap();
        let anchor = hash(data.as_bytes());
        let mut ctx = json!({"schema":"difiro.thunderbird-profile/1","client":"Thunderbird","version":"142.0",
            "profile_sha256":hash(b"A"),"extensions_sha256":anchor});
        let run = |v: &Value| {
            let bytes = serde_json::to_vec(v).unwrap();
            fs::write(&record, &bytes).unwrap();
            mail_headers(&[
                "mail-headers".into(),
                file.display().to_string(),
                "--store".into(),
                anchor.clone(),
                record.display().to_string(),
                hash(&bytes),
            ])
        };
        let r = run(&ctx);
        assert_eq!(r.code, 6);
        let (sha, _) = r.result.unwrap().report(&page, None, None).unwrap();
        let html = fs::read_to_string(&page).unwrap();
        assert!(!html.contains("HIDDEN") && html.contains("addons[0]"));
        run(&ctx)
            .result
            .unwrap()
            .report(&page, Some(&sha), None)
            .unwrap();
        ctx["profile_sha256"] = json!(hash(b"B"));
        assert!(
            run(&ctx)
                .result
                .unwrap()
                .report(&page, Some(&sha), None)
                .is_err()
        );
        for (key, value) in [
            ("extra", json!("HIDDEN")),
            ("version", json!("01.0")),
            ("client", json!("Betterbird")),
            ("extensions_sha256", json!(hash(b"other"))),
            ("profile_sha256", json!(hash(b""))),
        ] {
            let mut bad = ctx.clone();
            bad[key] = value;
            assert_eq!(run(&bad).code, 4);
        }
        fs::write(&file, data.replace("2.3", "2.4")).unwrap();
        assert_eq!(run(&ctx).code, 4);
    }
}
