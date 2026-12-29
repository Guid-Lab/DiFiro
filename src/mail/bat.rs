//! MAIL-11/12. The Bat! file hints only. Never load a plugin or infer its
//! registration from a file name, matching attachment or version resource.
use crate::{
    Error, Result, VERSION, digest, ensure, hash, library_version, storage, web::packages::Object,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Origin {
    LooseCopy,
    Attachment,
    PossibleRemnant,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    schema: String,
    client: String,
    version: String,
    profile_sha256: String,
    file_sha256: String,
    origin: Origin,
    #[serde(
        default,
        deserialize_with = "present_extension",
        skip_serializing_if = "Option::is_none"
    )]
    extension: Option<String>,
    #[serde(
        default,
        deserialize_with = "super::addons::baseline_digest",
        skip_serializing_if = "Option::is_none"
    )]
    baseline_sha256: Option<String>,
}

fn present_extension<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Clone, Debug, Serialize)]
pub struct Index {
    schema: &'static str,
    version: &'static str,
    pub(super) state: &'static str,
    source: String,
    sha256: String,
    bytes: usize,
    observation_source: String,
    observation_sha256: String,
    observation: Observation,
    client_profile_sha256: String,
    extension_hint: &'static str,
    fixed: Option<library_version::Fixed>,
    installation_confirmed: bool,
    profile_binding_confirmed: bool,
    execution_confirmed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    comparison: Option<Box<Comparison>>,
}

#[derive(Clone, Debug, Serialize)]
struct Comparison {
    baseline: Index,
    same_bytes: bool,
    file_version: VersionDelta,
    same_client_version: bool,
    same_declared_origin: bool,
    plugin_identity_confirmed: bool,
    chronology_confirmed: bool,
    access_confirmed: bool,
    use_confirmed: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum VersionDelta {
    Same,
    Different,
    CurrentOnly,
    BaselineOnly,
    AbsentBoth,
}

impl Comparison {
    fn between(baseline: Index, current: &Index) -> Result<Self> {
        ensure(
            baseline.client_profile_sha256 == current.client_profile_sha256
                && baseline.extension_hint == current.extension_hint,
            "Different The Bat! profile or file kind",
        )?;
        let file_version = match (&baseline.fixed, &current.fixed) {
            (None, None) => VersionDelta::AbsentBoth,
            (None, Some(_)) => VersionDelta::CurrentOnly,
            (Some(_), None) => VersionDelta::BaselineOnly,
            (Some(a), Some(b)) if a.file_version == b.file_version => VersionDelta::Same,
            _ => VersionDelta::Different,
        };
        Ok(Self {
            same_bytes: baseline.sha256 == current.sha256 && baseline.bytes == current.bytes,
            same_client_version: baseline.observation.version == current.observation.version,
            same_declared_origin: baseline.observation.origin == current.observation.origin,
            file_version,
            baseline,
            plugin_identity_confirmed: false,
            chronology_confirmed: false,
            access_confirmed: false,
            use_confirmed: false,
        })
    }

    fn summary(&self) -> String {
        let label = |same| if same { "match" } else { "differ" };
        let version = match self.file_version {
            VersionDelta::Same => "match",
            VersionDelta::Different => "differ",
            VersionDelta::CurrentOnly => "only in the examined copy",
            VersionDelta::BaselineOnly => "only in the reference",
            VersionDelta::AbsentBoth => "missing in both copies",
        };
        format!(
            "\nReference copy\n{}\nFile sizes and SHA-256 {} · file versions {} · client versions {} · origin declarations {}\nAdd-on identity, order in time, mail access, and use not determined.",
            self.baseline.summary(),
            label(self.same_bytes),
            version,
            label(self.same_client_version),
            label(self.same_declared_origin)
        )
    }
}

pub(super) const PREVIOUS: &str = "0.1.0-lab.374";
const TBP: &str = "TBP · anti-spam";

impl Index {
    pub(super) fn previous_report(&self, polish: bool) -> Option<Self> {
        if polish && self.extension_hint != TBP {
            return None;
        }
        let mut old = self.clone();
        old.version = PREVIOUS;
        if polish {
            old.extension_hint = "TBP · antyspam";
        }
        if let Some(pair) = &mut old.comparison {
            pair.baseline.version = PREVIOUS;
            pair.baseline.extension_hint = old.extension_hint;
        }
        Some(old)
    }

    pub(super) fn summary(&self) -> String {
        let origin = match self.observation.origin {
            Origin::LooseCopy => "loose copy",
            Origin::Attachment => "attachment",
            Origin::PossibleRemnant => "possible remnant",
        };
        let version = match &self.fixed {
            Some(v) => format!(
                "file version {} from byte {}",
                v.file_version, v.version_offset
            ),
            None => "no version resource".into(),
        };
        format!(
            "The Bat! · declared version {} · profile {}\nClient and profile SHA-256 {}\nDeclared source · {origin}\nHint from extension · {} · {version}\nFile SHA-256 {} · observation {}\nAdd-on identity, link with the profile, installation, state, and time of use not confirmed.{}",
            self.observation.version,
            self.observation.profile_sha256,
            self.client_profile_sha256,
            self.extension_hint,
            self.sha256,
            self.observation_sha256,
            self.comparison
                .as_deref()
                .map(Comparison::summary)
                .unwrap_or_default()
        )
    }
}

pub(super) fn hint(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?;
    if ext.eq_ignore_ascii_case("tbp") {
        Some(TBP)
    } else if ext.eq_ignore_ascii_case("bav") {
        Some("BAV · antivirus")
    } else {
        None
    }
}

pub(super) fn read(
    path: &Path,
    anchor: &str,
    record: &Path,
    sum: &str,
    extension_hint: &'static str,
) -> Result<Index> {
    let mut current = read_one(path, Some(anchor), record, sum, extension_hint)?;
    if let Some(expected) = &current.observation.baseline_sha256 {
        let name = match current.observation.extension.as_deref() {
            Some("tbp") => "baseline.tbp",
            Some("bav") => "baseline.bav",
            _ => return Err(Error::Invalid("Reference kind missing".into())),
        };
        ensure(
            !path
                .file_name()
                .is_some_and(|s| s.eq_ignore_ascii_case(name)),
            "The examined copy cannot be its own reference",
        )?;
        let reference = path.with_file_name(name);
        let baseline = read_one(
            &reference,
            None,
            &path.with_file_name("baseline-profile.json"),
            expected,
            extension_hint,
        )?;
        current.comparison = Some(Box::new(Comparison::between(baseline, &current)?));
    }
    Ok(current)
}

fn read_one(
    path: &Path,
    pinned: Option<&str>,
    record: &Path,
    sum: &str,
    extension_hint: &'static str,
) -> Result<Index> {
    let input = storage::input(record, 8192)?;
    let observation_source = input.canonical_path()?.display().to_string();
    let data = input.read()?;
    ensure(
        hash(&data) == sum,
        "Profile observation checksum does not match",
    )?;
    let Object(o): Object<Observation> = serde_json::from_slice(&data)
        .map_err(|_| Error::Invalid("Invalid The Bat! profile observation".into()))?;
    let schema = match (
        o.schema.as_str(),
        o.extension.as_deref(),
        o.baseline_sha256.as_deref(),
        pinned,
    ) {
        ("difiro.thebat-profile/1", None, None, Some(_)) => "difiro.thebat-file/1",
        ("difiro.thebat-profile/2", Some(ext @ ("tbp" | "bav")), link, _)
            if path
                .extension()
                .is_some_and(|s| s.eq_ignore_ascii_case(ext))
                && match (link, pinned) {
                    (Some(h), Some(_)) => digest(h),
                    (None, None) => true,
                    _ => false,
                } =>
        {
            "difiro.thebat-file/2"
        }
        _ => {
            return Err(Error::Invalid(
                "Invalid kind or link of The Bat! copy".into(),
            ));
        }
    };
    ensure(
        o.client == "The Bat!"
            && digest(&o.file_sha256)
            && pinned.is_none_or(|anchor| o.file_sha256 == anchor)
            && digest(&o.profile_sha256)
            && o.profile_sha256 != hash(b"")
            && (2..=4).contains(&o.version.split('.').count())
            && o.version
                .split('.')
                .all(|v| v.parse::<u16>().is_ok_and(|n| n.to_string() == v)),
        "Different client, profile, or file copy",
    )?;
    let input = storage::input(path, 16 * 1024 * 1024)?;
    let source = input.canonical_path()?.display().to_string();
    let bytes = input.read()?;
    ensure(
        hash(&bytes) == o.file_sha256,
        "File copy checksum does not match",
    )?;
    let fixed = library_version::fixed_version(&bytes)?;
    let client_profile_sha256 = hash(
        format!(
            "difiro.mail-client-profile/1\n{}\n{}",
            o.client, o.profile_sha256
        )
        .as_bytes(),
    );
    Ok(Index {
        schema,
        version: VERSION,
        state: "incomplete",
        source,
        sha256: o.file_sha256.clone(),
        bytes: bytes.len(),
        observation_source,
        observation_sha256: sum.into(),
        observation: o,
        client_profile_sha256,
        extension_hint,
        fixed,
        installation_confirmed: false,
        profile_binding_confirmed: false,
        execution_confirmed: false,
        comparison: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{evtx::sample::dir, interface::mail_headers};
    use serde_json::json;
    use std::fs;

    // One section with a version tree at file offset 512, no code.
    fn sample() -> Vec<u8> {
        let mut b = vec![0; 1024];
        b[..2].copy_from_slice(b"MZ");
        b[128..130].copy_from_slice(b"PE");
        for (off, value) in [
            (60, 128u32),
            (132, 0x18664),
            (148, 0x200200f0),
            (152, 0x20b),
            (212, 512),
            (260, 16),
            (280, 4096),
            (284, 512),
            (400, 512),
            (404, 4096),
            (408, 512),
            (412, 512),
            (528, 16),
            (532, 0x80000018),
            (552, 1),
            (556, 0x80000030),
            (576, 1033),
            (580, 72),
            (584, 4184),
            (588, 92),
            (600, 0x34005c),
            (640, 0xfeef04bd),
            (644, 0x10000),
            (648, 0x10002),
            (652, 0x30004),
        ] {
            b[off..off + 4].copy_from_slice(&value.to_le_bytes());
        }
        for off in [526, 550, 574] {
            b[off] = 1;
        }
        for (i, c) in b"VS_VERSION_INFO".iter().enumerate() {
            b[606 + i * 2] = *c;
        }
        b[800..806].copy_from_slice(b"HIDDEN");
        b
    }

    #[test]
    fn version_is_bounded_and_optional() {
        let mut data = sample();
        let v = library_version::fixed_version(&data).unwrap().unwrap();
        assert_eq!(
            (v.file_version.as_str(), v.version_offset),
            ("1.2.3.4", 648)
        );
        for n in 0..data.len() {
            assert!(library_version::fixed_version(&data[..n]).is_err());
        }
        for off in [0, 151, 532, 640] {
            let mut bad = data.clone();
            bad[off] ^= 0x20;
            assert!(library_version::fixed_version(&bad).is_err());
        }
        data[280..288].fill(0);
        assert!(library_version::fixed_version(&data).unwrap().is_none());
        assert_eq!(hint(Path::new("x.BaV")), Some("BAV · antivirus"));
        assert_eq!(hint(Path::new("x.tbp.eml")), None);
    }

    fn check_tbp_replay(result: &crate::mail::Inspection, page: &Path, count: usize) {
        let html = fs::read_to_string(page).unwrap();
        let json = serde_json::to_string(result).unwrap();
        assert_eq!(json.matches("TBP · anti-spam").count(), count);
        assert_eq!(html.matches("TBP · anti-spam").count(), count * 2);
        let copy = page.with_file_name("previous.html");
        let previous_json = json.replace(VERSION, PREVIOUS);
        let previous_digest = hash(previous_json.as_bytes());
        let previous = html
            .replace(VERSION, PREVIOUS)
            .replace(&hash(json.as_bytes()), &previous_digest);
        fs::write(&copy, &previous).unwrap();
        let previous_pin = hash(previous.as_bytes());
        assert_eq!(
            result.report(&copy, Some(&previous_pin), None).unwrap(),
            (previous_pin, previous_digest.clone())
        );
        let old_json = previous_json.replace("TBP · anti-spam", "TBP · antyspam");
        let digest = hash(old_json.as_bytes());
        let old = previous
            .replace("TBP · anti-spam", "TBP · antyspam")
            .replace(&previous_digest, &digest);
        let pin = hash(old.as_bytes());
        fs::write(&copy, &old).unwrap();
        assert_eq!(
            result.report(&copy, Some(&pin), None).unwrap(),
            (pin.clone(), digest)
        );
        assert!(result.report(page, Some(&pin), None).is_err());
        let mixed = old.replacen("TBP · antyspam", "TBP · anti-spam", 1);
        fs::write(&copy, &mixed).unwrap();
        for wrong in [pin, hash(mixed.as_bytes())] {
            assert!(result.report(&copy, Some(&wrong), None).is_err());
        }
    }

    #[test]
    fn file_role_and_profile_bound_to_report() {
        let lab = dir("mail11-bat");
        let file = lab.0.join("sample.TBP");
        let record = lab.0.join("profile.json");
        let page = lab.0.join("page.html");
        let data = sample();
        fs::write(&file, &data).unwrap();
        let anchor = hash(&data);
        let mut obs = json!({"schema":"difiro.thebat-profile/1","client":"The Bat!","version":"11.0","profile_sha256":hash(b"A"),"file_sha256":anchor,"origin":"loose_copy"});
        let run = |v: &serde_json::Value| {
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
        let r = run(&obs);
        assert_eq!(r.code, 6);
        let result = r.result.unwrap();
        let v = serde_json::to_value(&result).unwrap();
        assert_eq!(v["fixed"]["file_version"], "1.2.3.4");
        assert_eq!(v["extension_hint"], "TBP · anti-spam");
        assert_eq!(v["installation_confirmed"], false);
        let (sha, _) = result.report(&page, None, None).unwrap();
        assert!(!fs::read_to_string(&page).unwrap().contains("HIDDEN"));
        result.report(&page, Some(&sha), None).unwrap();
        check_tbp_replay(&result, &page, 1);
        for role in ["attachment", "possible_remnant"] {
            obs["origin"] = json!(role);
            let other = run(&obs).result.unwrap();
            assert!(other.report(&page, Some(&sha), None).is_err());
            assert_eq!(
                serde_json::to_value(other).unwrap()["execution_confirmed"],
                false
            );
        }
        obs["profile_sha256"] = json!(hash(b"B"));
        assert_ne!(
            serde_json::to_value(run(&obs).result.unwrap()).unwrap()["client_profile_sha256"],
            v["client_profile_sha256"]
        );
        for (field, val) in [
            ("origin", "installed"),
            ("extra", "HIDDEN"),
            ("client", "Spark"),
            ("version", "1.02"),
            ("file_sha256", "wrong"),
        ] {
            let mut bad = obs.clone();
            bad[field] = json!(val);
            assert_eq!(run(&bad).code, 4);
        }
        fs::write(&file, &data[..700]).unwrap();
        assert_eq!(run(&obs).code, 4);
    }

    #[test]
    fn tbp_and_bav_compare_versions_separately_from_content() {
        for ext in ["tbp", "bav"] {
            let lab = dir("mail12-versions");
            let file = lab.0.join(format!("copy.{ext}"));
            let reference = lab.0.join(format!("baseline.{ext}"));
            let record = lab.0.join("profile.json");
            let base_record = lab.0.join("baseline-profile.json");
            let a = sample();
            let mut other = a.clone();
            other[820] = 1;
            let mut updated = a.clone();
            updated[652] = 9;
            let mut missing = a.clone();
            missing[280..288].fill(0);
            for (first, second, expected) in [
                (&a, &a, "same"),
                (&a, &other, "same"),
                (&a, &updated, "different"),
                (&a, &missing, "baseline_only"),
                (&missing, &a, "current_only"),
                (&missing, &missing, "absent_both"),
            ] {
                fs::write(&reference, first).unwrap();
                fs::write(&file, second).unwrap();
                let base = json!({"schema":"difiro.thebat-profile/2","extension":ext,"client":"The Bat!","version":"11.0","profile_sha256":hash(b"A"),"file_sha256":hash(first),"origin":"attachment"});
                let mut current = base.clone();
                current["file_sha256"] = json!(hash(second));
                current["baseline_sha256"] = json!(save(&base_record, &base));
                current["origin"] = json!("loose_copy");
                current["version"] = json!("11.1");
                let r = read(
                    &file,
                    &hash(second),
                    &record,
                    &save(&record, &current),
                    hint(&file).unwrap(),
                )
                .unwrap();
                assert!(r.summary().contains(&hash(first)));
                let v = serde_json::to_value(r).unwrap();
                let c = &v["comparison"];
                assert_eq!(v["schema"], "difiro.thebat-file/2");
                assert_eq!(c["same_bytes"], first == second);
                assert_eq!(c["file_version"], expected);
                assert_eq!(c["same_client_version"], false);
                assert_eq!(c["same_declared_origin"], false);
                assert_eq!(c["access_confirmed"], false);
                assert_eq!(
                    c["baseline"]["observation_sha256"],
                    current["baseline_sha256"]
                );
            }
        }
    }

    fn save(path: &Path, doc: &serde_json::Value) -> String {
        let bytes = serde_json::to_vec(doc).unwrap();
        fs::write(path, &bytes).unwrap();
        hash(&bytes)
    }

    #[test]
    fn bat_pair_requires_bound_files_and_matching_scope() {
        let lab = dir("mail12-bat");
        let file = lab.0.join("copy.TBP");
        let reference = lab.0.join("baseline.tbp");
        let record = lab.0.join("profile.json");
        let base_record = lab.0.join("baseline-profile.json");
        let page = lab.0.join("page.html");
        let data = sample();
        fs::write(&file, &data).unwrap();
        fs::write(&reference, &data).unwrap();
        let base = json!({"schema":"difiro.thebat-profile/2","extension":"tbp","client":"The Bat!","version":"11.0","profile_sha256":hash(b"A"),"file_sha256":hash(&data),"origin":"attachment"});
        let mut current = base.clone();
        current["baseline_sha256"] = json!(save(&base_record, &base));
        let run = |doc: &serde_json::Value| {
            mail_headers(&[
                "mail-headers".into(),
                file.display().to_string(),
                "--store".into(),
                hash(&data),
                record.display().to_string(),
                save(&record, doc),
            ])
        };
        let r = run(&current);
        assert_eq!(r.code, 6);
        let result = r.result.unwrap();
        let (sha, _) = result.report(&page, None, None).unwrap();
        result.report(&page, Some(&sha), None).unwrap();
        check_tbp_replay(&result, &page, 2);
        assert!(!fs::read_to_string(&page).unwrap().contains("HIDDEN"));
        assert_eq!(run(&base).code, 4);
        assert!(
            read(
                &reference,
                &hash(&data),
                &record,
                &save(&record, &current),
                hint(&reference).unwrap()
            )
            .is_err()
        );
        for (k, v) in [
            ("extension", json!("bav")),
            ("profile_sha256", json!(hash(b"B"))),
            ("baseline_sha256", json!(null)),
            ("baseline_sha256", json!(hash(b"x"))),
            ("schema", json!("difiro.thebat-profile/1")),
            ("extension", json!(null)),
        ] {
            let mut bad = current.clone();
            bad[k] = v.clone();
            assert_eq!(run(&bad).code, 4);
            let mut bad_base = base.clone();
            bad_base[k] = v;
            bad = current.clone();
            bad["baseline_sha256"] = json!(save(&base_record, &bad_base));
            assert_eq!(run(&bad).code, 4);
            save(&base_record, &base);
        }
        let mut changed = base.clone();
        changed["origin"] = json!("possible_remnant");
        let mut new_doc = current.clone();
        new_doc["baseline_sha256"] = json!(save(&base_record, &changed));
        assert_eq!(run(&current).code, 4);
        assert!(
            run(&new_doc)
                .result
                .unwrap()
                .report(&page, Some(&sha), None)
                .is_err()
        );
        fs::write(&reference, b"broken").unwrap();
        assert_eq!(run(&new_doc).code, 4);
        fs::remove_file(&reference).unwrap();
        assert_eq!(run(&new_doc).code, 3);
    }
}
