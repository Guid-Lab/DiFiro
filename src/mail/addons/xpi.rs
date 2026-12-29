//! MAIL-12. One independently anchored XPI copy per observation.
//! PKWARE APPNOTE 4.3.7/12/16, stored entries only. Never extract files.
mod rdf;
use super::{Index, Kind, Row, ensure, hash, numeric_version, storage};
use crate::{Error, Result, digest, evtx::crc32, web::packages::Object};
pub(super) use rdf::Legacy;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    path::Path,
};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    index: usize,
    sha256: String,
    #[serde(
        default,
        deserialize_with = "location",
        skip_serializing_if = "Option::is_none"
    )]
    declared_location: Option<String>,
}

fn location<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

// Omitted for MAIL-11. Explicit null and positional arrays are never observations.
pub(super) fn request<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Request>, D::Error> {
    Object::<Request>::deserialize(d).map(|Object(r)| Some(r))
}

#[derive(Debug, Serialize)]
pub(super) struct Comparison {
    pub(super) index: usize,
    source: String,
    sha256: String,
    manifest_offset: usize,
    manifest_bytes: usize,
    manifest_sha256: String,
    manifest_version: u32,
    id_sha256: String,
    version: String,
    id_matches: bool,
    version_matches: bool,
    required: Permissions,
    optional: Permissions,
    installation_confirmed: bool,
    usage_evidence: &'static str,
}

#[derive(Debug, Serialize)]
struct Permissions {
    mail: Vec<&'static str>,
    other_count: usize,
    // Preserve positions and allow later comparison without publishing URLs.
    hashes: Vec<String>,
}

const MAIL_NAMES: [&str; 3] = ["messagesRead", "messagesDelete", "accountsRead"];

impl Permissions {
    fn parse(list: Vec<String>, seen: &mut BTreeSet<String>) -> Option<Self> {
        if list.len() > 256 {
            return None;
        }
        let mut mail = Vec::new();
        let mut hashes = Vec::new();
        for p in list {
            if p.is_empty()
                || p.len() > 2048
                || p.chars().any(char::is_whitespace)
                || p.chars().any(char::is_control)
            {
                return None;
            }
            let h = hash(p.as_bytes());
            if !seen.insert(h.clone()) {
                return None;
            }
            hashes.push(h);
            if let Some(name) = MAIL_NAMES.into_iter().find(|&name| name == p) {
                mail.push(name);
            }
        }
        Some(Self {
            other_count: hashes.len() - mail.len(),
            mail,
            hashes,
        })
    }
}

impl Comparison {
    pub(super) fn describe(&self, s: &mut String) {
        let _ = writeln!(
            s,
            "addon.xpi copy · SHA-256 {} · compared with addons[{}]\nmanifest.json from byte {} · SHA-256 {} · MV{} · version {} · ID SHA-256 {}\nID match {} · version match {}\nDeclarations in the XPI, also where they differ from the entry. No data on granted access or use. Installation and signature not confirmed.",
            self.sha256,
            self.index,
            self.manifest_offset,
            self.manifest_sha256,
            self.manifest_version,
            self.version,
            self.id_sha256,
            self.id_matches,
            self.version_matches
        );
        for (label, p) in [("Required", &self.required), ("Optional", &self.optional)] {
            let _ = writeln!(
                s,
                "{label} · recognized {:?} · other {}",
                p.mail, p.other_count
            );
        }
    }
}

#[derive(Deserialize)]
struct Manifest {
    name: String,
    version: String,
    manifest_version: u32,
    #[serde(alias = "applications")]
    browser_specific_settings: Object<Settings>,
    #[serde(default)]
    permissions: Vec<String>,
    #[serde(default)]
    optional_permissions: Vec<String>,
}
#[derive(Deserialize)]
struct Settings {
    gecko: Object<Gecko>,
}
#[derive(Deserialize)]
struct Gecko {
    id: String,
}

fn parse(data: &[u8]) -> Option<(Manifest, Permissions, Permissions)> {
    let Object(mut m) = serde_json::from_slice::<Object<Manifest>>(data).ok()?;
    let id = &m.browser_specific_settings.0.gecko.0.id;
    if m.manifest_version != 2
        || m.name.trim().is_empty()
        || !numeric_version(&m.version, 1)
        || !(1..=256).contains(&id.len())
        || !id.bytes().all(|c| c.is_ascii_graphic())
    {
        return None;
    }
    let mut seen = BTreeSet::new();
    let required = Permissions::parse(std::mem::take(&mut m.permissions), &mut seen)?;
    let optional = Permissions::parse(std::mem::take(&mut m.optional_permissions), &mut seen)?;
    Some((m, required, optional))
}

impl Request {
    fn load(&self, path: &Path) -> Result<(String, String, Vec<u8>)> {
        ensure(digest(&self.sha256), "Invalid XPI checksum")?;
        let input = storage::input(path, 16 << 20)?;
        let source = input.canonical_path()?.display().to_string();
        let bytes = input.read()?;
        let sha256 = hash(&bytes);
        ensure(sha256 == self.sha256, "XPI copy checksum does not match")?;
        Ok((source, sha256, bytes))
    }

    pub(super) fn compare(&self, path: &Path, rows: &[Row]) -> Result<Comparison> {
        let row = rows
            .get(self.index)
            .filter(|r| matches!(r.kind, Kind::Extension) && r.location == "app-profile")
            .ok_or_else(|| Error::Invalid("A profile extension entry is required".into()))?;
        ensure(self.declared_location.is_none(), "Unexpected copy location")?;
        let (source, sha256, bytes) = self.load(path)?;
        let (manifest_offset, data) =
            manifest(&bytes).ok_or_else(|| Error::Invalid("Damaged or unsupported XPI".into()))?;
        let (m, required, optional) = parse(data)
            .ok_or_else(|| Error::Invalid("Invalid or unsupported XPI manifest".into()))?;
        let id_sha256 = hash(m.browser_specific_settings.0.gecko.0.id.as_bytes());
        Ok(Comparison {
            index: self.index,
            source,
            sha256,
            manifest_offset,
            manifest_bytes: data.len(),
            manifest_sha256: hash(data),
            manifest_version: m.manifest_version,
            id_matches: id_sha256 == row.id_sha256,
            version_matches: m.version == row.version,
            id_sha256,
            version: m.version,
            required,
            optional,
            installation_confirmed: false,
            usage_evidence: "not_supplied",
        })
    }
}

fn word(b: &[u8], i: usize) -> usize {
    u16::from_le_bytes([b[i], b[i + 1]]) as usize
}
fn long(b: &[u8], i: usize) -> usize {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as usize
}

// Fixed fields below are read only after checking the entire header.
// Require contiguous local records in directory order, no hidden prefix or gaps.
fn manifest(bytes: &[u8]) -> Option<(usize, &[u8])> {
    stored_manifest(bytes, b"manifest.json")
}

fn stored_manifest<'a>(bytes: &'a [u8], wanted: &[u8]) -> Option<(usize, &'a [u8])> {
    let end = bytes.len().checked_sub(22)?;
    let e = &bytes[end..];
    let count = word(e, 10);
    let start = long(e, 16);
    if long(e, 0) != 0x06054b50
        || long(e, 4) != 0
        || word(e, 8) != count
        || !(1..=512).contains(&count)
        || start.checked_add(long(e, 12))? != end
        || word(e, 20) != 0
    {
        return None;
    }
    let mut directory = &bytes[start..end];
    let mut offset = 0;
    let mut result = None;
    let mut names = BTreeSet::new();
    for _ in 0..count {
        let c = directory.get(..46)?;
        let local = bytes.get(offset..)?.get(..30)?;
        let n = word(c, 28);
        let len = long(c, 24);
        if long(c, 0) != 0x02014b50
            || long(local, 0) != 0x04034b50
            || long(c, 42) != offset
            || c[6..30] != local[4..28]
            || !matches!(word(c, 6), 10..=20)
            || !matches!(word(c, 8), 0 | 2048)
            || word(c, 10) != 0
            || long(c, 20) != len
            || word(local, 28) != 0
            || c[30..36] != [0; 6]
            || !(1..=255).contains(&n)
            || (long(c, 38) & 0x0410) != 0
            || !matches!(word(c, 40) & 0xf000, 0 | 0x8000)
        {
            return None;
        }
        let name = directory.get(46..46 + n)?;
        directory = &directory[46 + n..];
        offset += 30;
        if bytes.get(offset..offset + n)? != name
            || !name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(b))
            || name
                .split(|b| *b == b'/')
                .any(|p| p.is_empty() || p.ends_with(b"."))
            || !names.insert(name.to_ascii_lowercase())
        {
            return None;
        }
        offset += n;
        let next = offset.checked_add(len)?;
        let data = bytes.get(offset..next)?;
        if next > start || crc32(&[data]) as usize != long(c, 16) {
            return None;
        }
        // Reject competing roots and embedded WebExtensions, never infer priority.
        if name.eq_ignore_ascii_case(b"webextension/manifest.json")
            || ((name.eq_ignore_ascii_case(b"install.rdf")
                || name.eq_ignore_ascii_case(b"manifest.json"))
                && name != wanted)
        {
            return None;
        }
        if name == wanted {
            if len > 1 << 20 {
                return None;
            }
            result = Some((offset, data));
        }
        offset = next;
    }
    if offset != start || !directory.is_empty() {
        return None;
    }
    result
}

#[derive(Debug, Serialize)]
pub(super) struct Delta {
    pub(super) baseline: Box<Index>,
    changes: Vec<Change>,
    chronology_confirmed: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum List {
    Required,
    Optional,
}

#[derive(Debug, Serialize, Clone, Copy)]
struct Position {
    list: List,
    index: usize,
}

#[derive(Debug, Serialize)]
struct Change {
    sha256: String,
    mail: Option<&'static str>,
    baseline: Option<Position>,
    current: Option<Position>,
}

impl Comparison {
    fn positions(&self) -> impl Iterator<Item = (&str, Position)> {
        [
            (List::Required, &self.required),
            (List::Optional, &self.optional),
        ]
        .into_iter()
        .flat_map(|(list, p)| {
            p.hashes
                .iter()
                .enumerate()
                .map(move |(index, h)| (h.as_str(), Position { list, index }))
        })
    }
}

impl Delta {
    fn changes(a: &Comparison, b: &Comparison) -> Vec<Change> {
        // Rejecting duplicate declarations at parse time makes each side unique.
        let mut pairs = BTreeMap::<_, (Option<Position>, Option<Position>)>::new();
        for (h, p) in a.positions() {
            pairs.entry(h).or_default().0 = Some(p);
        }
        for (h, p) in b.positions() {
            pairs.entry(h).or_default().1 = Some(p);
        }
        let names = MAIL_NAMES.map(|name| (hash(name.as_bytes()), name));
        pairs
            .into_iter()
            .filter(|(_, (a, b))| a.map(|p| p.list) != b.map(|p| p.list))
            .map(|(h, (baseline, current))| Change {
                sha256: h.into(),
                mail: names
                    .iter()
                    .find(|(key, _)| key == h)
                    .map(|(_, name)| *name),
                baseline,
                current,
            })
            .collect()
    }

    pub(super) fn between(baseline: Index, current: &Index) -> Result<Self> {
        let (Some(a), Some(b)) = (&baseline.package, &current.package) else {
            return Err(Error::Invalid(
                "The comparison requires two XPI packages".into(),
            ));
        };
        ensure(
            baseline.client_profile_sha256 == current.client_profile_sha256
                && a.id_matches
                && b.id_matches
                && a.id_sha256 == b.id_sha256,
            "Different client, profile, or add-on ID declarations",
        )?;
        let changes = Self::changes(a, b);
        Ok(Self {
            baseline: Box::new(baseline),
            changes,
            chronology_confirmed: false,
        })
    }

    pub(super) fn describe(&self, s: &mut String) {
        fn label(p: Option<Position>) -> String {
            match p {
                None => "none".into(),
                Some(Position { list, index }) => format!(
                    "{}[{index}]",
                    match list {
                        List::Required => "permissions",
                        List::Optional => "optional_permissions",
                    }
                ),
            }
        }
        let base = &self.baseline;
        let _ = writeln!(
            s,
            "XPI declaration comparison · base → examined copy · differences {}\nThe order was specified by the operator. Chronology, update, and use were not determined.\nBase · {} {} · observation SHA-256 {} · list SHA-256 {}",
            self.changes.len(),
            base.observation.client,
            base.observation.version,
            base.observation_sha256,
            base.sha256
        );
        if let Some(a) = &base.package {
            let _ = writeln!(
                s,
                "Base · XPI SHA-256 {} · manifest.json from byte {} · SHA-256 {} · version {} · addons[{}] · version match {}",
                a.sha256,
                a.manifest_offset,
                a.manifest_sha256,
                a.version,
                a.index,
                a.version_matches
            );
        }
        for c in &self.changes {
            let _ = writeln!(
                s,
                "{} · SHA-256 {} · {} → {}",
                c.mail.unwrap_or("Other declaration"),
                c.sha256,
                label(c.baseline),
                label(c.current)
            );
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{evtx::sample::dir, interface::mail_headers};
    use serde_json::{Value, json};
    use std::fs;

    pub(in crate::mail::addons) const BODY: &str = r#"{"manifest_version":2,"name":"HIDDEN","version":"2.3","browser_specific_settings":{"gecko":{"id":"HIDDEN@lab.invalid"}},"permissions":["messagesRead","https://HIDDEN.invalid/*"],"optional_permissions":["messagesDelete"]}"#;

    fn zip(names: &[&str]) -> Vec<u8> {
        zip_body(names, BODY)
    }

    pub(in crate::mail::addons) fn zip_body(names: &[&str], body: &str) -> Vec<u8> {
        let mut b = Vec::new();
        let mut central = Vec::new();
        let len = body.len() as u32;
        for name in names {
            let at = b.len() as u32;
            b.extend_from_slice(b"PK\x03\x04");
            let mut fields = vec![20, 0, 0, 0, 0, 0, 0, 0, 33, 0];
            fields.extend(crc32(&[body.as_bytes()]).to_le_bytes());
            fields.extend(len.to_le_bytes().repeat(2));
            fields.extend((name.len() as u16).to_le_bytes());
            b.extend(&fields);
            b.extend([0; 2]);
            b.extend(name.as_bytes());
            b.extend(body.as_bytes());
            central.extend_from_slice(b"PK\x01\x02\x14\x00");
            central.extend(fields);
            central.extend([0; 12]);
            central.extend(at.to_le_bytes());
            central.extend(name.as_bytes());
        }
        let start = b.len() as u32;
        let size = central.len() as u32;
        b.extend(central);
        b.extend_from_slice(b"PK\x05\x06");
        b.extend([0; 4]);
        b.extend((names.len() as u16).to_le_bytes().repeat(2));
        b.extend(size.to_le_bytes());
        b.extend(start.to_le_bytes());
        b.extend([0; 2]);
        b
    }

    #[test]
    fn stored_records_and_bad_offsets() {
        let bytes = zip(&["icons/a.png", "manifest.json"]);
        let (offset, data) = manifest(&bytes).unwrap();
        assert_eq!(data, BODY.as_bytes());
        for i in 0..bytes.len() {
            assert!(manifest(&bytes[..i]).is_none())
        }
        for i in [
            0,
            6,
            8,
            14,
            18,
            22,
            26,
            28,
            30,
            44,
            offset,
            bytes.len() - 23,
            bytes.len() - 6,
        ] {
            let mut broken = bytes.clone();
            broken[i] ^= 1;
            assert!(manifest(&broken).is_none());
        }
        for other in [
            "manifest.json",
            "MANIFEST.JSON",
            "../a",
            "a\\b",
            "/a",
            "a//b",
            "a./b",
        ] {
            assert!(manifest(&zip(&[other, "manifest.json"])).is_none());
        }
        assert!(manifest(&zip(&["nested/manifest.json"])).is_none());
    }

    #[test]
    fn manifest_conflicts_and_redaction() {
        let (_, required, optional) = parse(BODY.as_bytes()).unwrap();
        assert_eq!(required.mail, ["messagesRead"]);
        assert_eq!(required.other_count, 1);
        assert_eq!(optional.mail, ["messagesDelete"]);
        for bad in [
            BODY.replace("messagesDelete", "messagesRead"),
            BODY.replace("2.3", "2.03"),
            BODY.replace("permissions\":", r#"permissi\u006fns":[],"permissions":"#),
            BODY.replace("\"gecko\":", "\"gecko\":[],\"gecko\":"),
            BODY.replace("\"name\":", r#""applications":{},"name":"#),
            BODY.replace("manifest_version\":2", "manifest_version\":3"),
            BODY.replace("messagesRead", " "),
        ] {
            assert!(parse(bad.as_bytes()).is_none())
        }
    }

    #[test]
    fn legacy_package_keeps_scopes_separate() {
        let d = dir("xpi-legacy");
        let file = d.0.join("extensions.json");
        let record = d.0.join("profile.json");
        let page = d.0.join("legacy.html");
        let xpi = d.0.join("addon.xpi");
        let mut db = super::super::tests::sample();
        db["schemaVersion"] = json!(24);
        let mut other = db["addons"][0].clone();
        other["location"] = json!("app-global");
        other["version"] = json!("2.4");
        db["addons"].as_array_mut().unwrap().push(other);
        let raw = db.to_string();
        let anchor = hash(raw.as_bytes());
        fs::write(&file, raw).unwrap();
        let rdf = r##"<RDF xmlns="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:em="http://www.mozilla.org/2004/em-rdf#"><Description about="urn:mozilla:install-manifest"><em:id>HIDDEN@lab.invalid</em:id><em:type>2</em:type><em:version>2.3</em:version><em:name>HIDDEN</em:name><em:bootstrap>false</em:bootstrap></Description></RDF>"##;
        let bytes = zip_body(&["install.rdf"], rdf);
        let mut ctx = json!({"schema":"difiro.seamonkey-profile/2","client":"SeaMonkey","version":"2.53.7",
            "profile_sha256":hash(b"A"),"extensions_sha256":anchor,"xpi":{"index":0,"sha256":hash(&bytes),"declared_location":"app-profile"}});
        let run = |v: &Value| {
            let text = v.to_string();
            fs::write(&record, &text).unwrap();
            mail_headers(&[
                "mail-headers".into(),
                file.display().to_string(),
                "--store".into(),
                anchor.clone(),
                record.display().to_string(),
                hash(text.as_bytes()),
            ])
        };
        assert_eq!(run(&ctx).code, 3);
        fs::write(&xpi, &bytes).unwrap();
        let good = run(&ctx);
        assert_eq!(good.code, 6);
        let r = good.result.unwrap();
        let j = serde_json::to_value(&r).unwrap();
        let p = &j["legacy_package"];
        assert_eq!(p["id_matches"], true);
        assert_eq!(p["version_matches"], true);
        assert_eq!(p["location_matches"], true);
        assert_eq!(p["bootstrap"], false);
        assert_eq!(p["mail_access"], "undetermined");
        assert_eq!(p["manifest_sha256"], hash(rdf.as_bytes()));
        assert!(j.get("package").is_none());
        let (sha, _) = r.report(&page, None, None).unwrap();
        let html = fs::read_to_string(&page).unwrap();
        assert!(!html.contains("HIDDEN") && html.contains("install.rdf"));
        ctx["xpi"]["index"] = json!(1);
        let second = run(&ctx).result.unwrap();
        let k = serde_json::to_value(&second).unwrap();
        assert_eq!(k["legacy_package"]["id_matches"], true);
        assert_eq!(k["legacy_package"]["version_matches"], false);
        assert_eq!(k["legacy_package"]["location_matches"], false);
        assert!(second.report(&page, Some(&sha), None).is_err());
        for v in [json!(null), json!("app-system"), json!("APP-PROFILE")] {
            ctx["xpi"]["declared_location"] = v;
            assert_eq!(run(&ctx).code, 4);
        }
        ctx["xpi"]["declared_location"] = json!("app-global");
        assert_eq!(run(&ctx).code, 6);
        for name in ["manifest.json", "Install.rdf", "webextension/manifest.json"] {
            let bad = zip_body(&["install.rdf", name], rdf);
            assert!(manifest(&bad).is_none());
            fs::write(&xpi, &bad).unwrap();
            ctx["xpi"]["sha256"] = json!(hash(&bad));
            assert_eq!(run(&ctx).code, 4);
        }
    }

    #[test]
    fn anchor_replay_and_scope() {
        let d = dir("xpi-claims");
        let file = d.0.join("extensions.json");
        let xpi = d.0.join("addon.xpi");
        let record = d.0.join("profile.json");
        let page = d.0.join("copy.html");
        let mut db = super::super::tests::sample();
        let mut other = db["addons"][0].clone();
        other["id"] = json!("other@lab.invalid");
        other["version"] = json!("2.4");
        db["addons"].as_array_mut().unwrap().push(other);
        let raw = db.to_string();
        let anchor = hash(raw.as_bytes());
        fs::write(&file, raw).unwrap();
        let bytes = zip(&["manifest.json"]);
        let mut ctx = json!({"schema":"difiro.thunderbird-profile/2","client":"Thunderbird","version":"140.13.0",
            "profile_sha256":hash(b"A"),"extensions_sha256":anchor,"xpi":{"index":0,"sha256":hash(&bytes)}});
        let run = |v: &Value| {
            let text = v.to_string();
            fs::write(&record, &text).unwrap();
            mail_headers(&[
                "mail-headers".into(),
                file.display().to_string(),
                "--store".into(),
                anchor.clone(),
                record.display().to_string(),
                hash(text.as_bytes()),
            ])
        };
        assert_eq!(run(&ctx).code, 3);
        fs::write(&xpi, &bytes).unwrap();
        let good = run(&ctx);
        assert_eq!(good.code, 6);
        let r = good.result.unwrap();
        let j = serde_json::to_value(&r).unwrap();
        assert_eq!(j["package"]["id_matches"], true);
        assert_eq!(j["package"]["version_matches"], true);
        assert_eq!(j["package"]["manifest_sha256"], hash(BODY.as_bytes()));
        let (sha, _) = r.report(&page, None, None).unwrap();
        let html = fs::read_to_string(&page).unwrap();
        assert!(!html.contains("HIDDEN") && html.contains("messagesRead"));
        run(&ctx)
            .result
            .unwrap()
            .report(&page, Some(&sha), None)
            .unwrap();
        for bad in [
            Value::Null,
            json!([0, hash(&bytes)]),
            json!({"index":2,"sha256":hash(&bytes)}),
        ] {
            let mut v = ctx.clone();
            v["xpi"] = bad;
            assert_eq!(run(&v).code, 4);
        }
        ctx["xpi"]["index"] = json!(1);
        let other = run(&ctx).result.unwrap();
        let k = serde_json::to_value(&other).unwrap();
        assert_eq!(k["package"]["id_matches"], false);
        assert_eq!(k["package"]["version_matches"], false);
        assert!(other.report(&page, Some(&sha), None).is_err());
        ctx["schema"] = json!("difiro.thunderbird-profile/1");
        assert_eq!(run(&ctx).code, 4);
        ctx["schema"] = json!("difiro.betterbird-profile/2");
        ctx["client"] = json!("Betterbird");
        ctx["version"] = json!("140.13.0esr-bb25");
        let bb = serde_json::to_value(run(&ctx).result.unwrap()).unwrap();
        assert_ne!(j["client_profile_sha256"], bb["client_profile_sha256"]);
        fs::write(&xpi, zip(&["manifest.json", "extra"])).unwrap();
        assert_eq!(run(&ctx).code, 4);
    }

    #[test]
    fn moves_additions_removals_and_reordering() {
        let d = dir("mail-xpi-diff");
        let file = d.0.join("addon.xpi");
        let (_, rows) = super::super::scan(
            super::super::tests::sample().to_string().as_bytes(),
            super::super::Layout::Toolkit,
        )
        .unwrap();
        let package = |required: &[&str], optional: &[&str]| {
            let mut v: Value = serde_json::from_str(BODY).unwrap();
            v["permissions"] = json!(required);
            v["optional_permissions"] = json!(optional);
            let bytes = zip_body(&["manifest.json"], &v.to_string());
            fs::write(&file, &bytes).unwrap();
            Request {
                declared_location: None,
                index: 0,
                sha256: hash(&bytes),
            }
            .compare(&file, &rows)
            .unwrap()
        };
        let a = package(
            &["messagesRead", "accountsRead", "HIDDEN"],
            &["messagesDelete"],
        );
        let reordered = package(
            &["HIDDEN", "accountsRead", "messagesRead"],
            &["messagesDelete"],
        );
        assert!(Delta::changes(&a, &reordered).is_empty());
        let b = package(
            &["accountsRead", "messagesDelete"],
            &["NEW", "messagesRead"],
        );
        let changes = Delta::changes(&a, &b);
        assert_eq!(changes.len(), 4);
        assert!(changes.windows(2).all(|p| p[0].sha256 < p[1].sha256));
        let find = |s: &str| {
            changes
                .iter()
                .find(|c| c.sha256 == hash(s.as_bytes()))
                .unwrap()
        };
        let read = find("messagesRead");
        assert_eq!(read.mail, Some("messagesRead"));
        assert_eq!(read.baseline.unwrap().list, List::Required);
        assert_eq!(read.current.unwrap().list, List::Optional);
        assert_eq!(read.current.unwrap().index, 1);
        assert_eq!(find("messagesDelete").current.unwrap().list, List::Required);
        assert!(find("NEW").baseline.is_none() && find("HIDDEN").current.is_none());
        assert!(!serde_json::to_string(&changes).unwrap().contains("HIDDEN"));
    }

    #[test]
    fn paired_observations_require_same_scope_and_replay_both() {
        let d = dir("mail-xpi-pair");
        let file = d.0.join("extensions.json");
        let record = d.0.join("profile.json");
        let page = d.0.join("pair.html");
        let base_record = d.0.join("baseline-profile.json");
        let base_file = d.0.join("baseline-extensions.json");
        let base_xpi = d.0.join("baseline-addon.xpi");
        let mut db = super::super::tests::sample();
        let raw = db.to_string();
        let anchor = hash(raw.as_bytes());
        fs::write(&file, &raw).unwrap();
        let mut other = db["addons"][0].clone();
        other["id"] = json!("second@lab.invalid");
        db["addons"].as_array_mut().unwrap().insert(0, other);
        let old = db.to_string();
        fs::write(&base_file, &old).unwrap();
        let bytes = zip(&["manifest.json"]);
        let changed = zip_body(
            &["manifest.json"],
            &BODY
                .replace("messagesDelete", "accountsRead")
                .replace("2.3", "2.4"),
        );
        fs::write(d.0.join("addon.xpi"), &changed).unwrap();
        let mut base = json!({"schema":"difiro.thunderbird-profile/2","version":"140.0","client":"Thunderbird","profile_sha256":hash(b"A"),"extensions_sha256":hash(old.as_bytes()),"xpi":{"index":1,"sha256":hash(&bytes)}});
        let mut current = json!({"schema":"difiro.thunderbird-profile/3","version":"141.0","client":"Thunderbird","profile_sha256":hash(b"A"),"extensions_sha256":anchor,"xpi":{"index":0,"sha256":hash(&changed)}});
        let run = |v: &Value| {
            let text = v.to_string();
            fs::write(&record, &text).unwrap();
            mail_headers(&[
                "mail-headers".into(),
                file.display().to_string(),
                "--store".into(),
                anchor.clone(),
                record.display().to_string(),
                hash(text.as_bytes()),
            ])
        };
        let pin = |v: &Value, b: &Value| {
            let text = b.to_string();
            fs::write(&base_record, &text).unwrap();
            let mut v = v.clone();
            v["baseline_sha256"] = json!(hash(text.as_bytes()));
            v
        };
        assert_eq!(run(&current).code, 4);
        current["baseline_sha256"] = Value::Null;
        assert_eq!(run(&current).code, 4);
        let pair = pin(&current, &base);
        assert_eq!(run(&pair).code, 3);
        fs::write(&base_xpi, &bytes).unwrap();
        let good = run(&pair);
        assert_eq!(good.code, 6);
        let r = good.result.unwrap();
        let j = serde_json::to_value(&r).unwrap();
        let delta = &j["comparison"];
        assert_eq!(delta["changes"].as_array().unwrap().len(), 2);
        assert_eq!(delta["baseline"]["package"]["index"], 1);
        assert_eq!(delta["baseline"]["package"]["version_matches"], true);
        assert_eq!(j["package"]["version_matches"], false);
        assert_eq!(delta["chronology_confirmed"], false);
        let (sha, _) = r.report(&page, None, None).unwrap();
        let html = fs::read_to_string(&page).unwrap();
        assert!(html.contains("differences 2") && !html.contains("HIDDEN"));
        run(&pair)
            .result
            .unwrap()
            .report(&page, Some(&sha), None)
            .unwrap();
        fs::write(&base_xpi, &changed).unwrap();
        assert_eq!(run(&pair).code, 4);
        fs::write(&base_xpi, &bytes).unwrap();
        fs::write(&base_file, &raw).unwrap();
        assert_eq!(run(&pair).code, 4);
        fs::write(&base_file, &old).unwrap();
        for (k, v) in [
            ("profile_sha256", json!(hash(b"B"))),
            ("baseline_sha256", json!(hash(b"A"))),
            ("xpi", json!({"index":0,"sha256":hash(&bytes)})),
        ] {
            let mut bad = base.clone();
            bad[k] = v;
            assert_eq!(run(&pin(&current, &bad)).code, 4);
        }
        let mut second = base.clone();
        let different = zip_body(
            &["manifest.json"],
            &BODY.replace("HIDDEN@lab", "second@lab"),
        );
        fs::write(&base_xpi, &different).unwrap();
        second["xpi"] = json!({"index":0,"sha256":hash(&different)});
        assert_eq!(run(&pin(&current, &second)).code, 4);
        fs::write(&base_xpi, &bytes).unwrap();
        base["version"] = json!("140.1");
        let renewed = pin(&current, &base);
        assert_eq!(run(&pair).code, 4);
        assert!(
            run(&renewed)
                .result
                .unwrap()
                .report(&page, Some(&sha), None)
                .is_err()
        );
        base["client"] = json!("Betterbird");
        base["version"] = json!("140.13.0esr-bb25");
        base["schema"] = json!("difiro.betterbird-profile/2");
        assert_eq!(run(&pin(&current, &base)).code, 4);
        current["client"] = base["client"].clone();
        current["version"] = base["version"].clone();
        current["schema"] = json!("difiro.betterbird-profile/3");
        assert_eq!(run(&pin(&current, &base)).code, 6);
    }
}
