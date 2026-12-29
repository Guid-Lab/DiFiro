//! WEB-21. Local comparisons on WEB-18–20 metadata only. Never run rule code.
use super::{
    lifecycle::index,
    packages::{Object, Package, valid_id},
    profile::Profile,
};
use crate::{Error, Result, ensure, hash, storage};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, path::Path};

const DEFAULT: &str = include_str!("extension-rules.json");
const INVALID: &str = "Invalid extension rule set.";
#[derive(Debug, Copy, Clone, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "snake_case")]
enum Rule {
    RequiredWebAdded,
    SameVersionChanged,
}

#[derive(Deserialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
struct Exception {
    rule: Rule,
    id: String,
    before: String,
    after: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    schema: String,
    version: u32,
    enabled: Vec<Rule>,
    exceptions: Vec<Object<Exception>>,
}

pub(super) struct Rules {
    spec: Spec,
    text: String,
    origin: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Review {
    origin: &'static str,
    version: u32,
    sha256: String,
    text: String,
    checks: Vec<Check>,
}

#[derive(Debug, Serialize)]
struct Check {
    rule: Rule,
    before: String,
    after: String,
    id: String,
    sources: Vec<String>,
    status: &'static str,
    basis: &'static str,
    exception_index: Option<usize>,
}

impl Rules {
    pub(super) fn load(file: Option<&Path>) -> Result<Self> {
        let (text, origin) = match file {
            None => (DEFAULT.to_owned(), "builtin"),
            Some(p) => (
                String::from_utf8(storage::read(p, 65536)?)
                    .map_err(|_| Error::Invalid(INVALID.into()))?,
                "file",
            ),
        };
        // Do not echo arbitrary JSON keys or rejected values in diagnostics.
        let Object(spec) = serde_json::from_str::<Object<Spec>>(&text)
            .map_err(|_| Error::Invalid(INVALID.into()))?;
        ensure(
            spec.schema == "difiro.extension-rules/1"
                && spec.version > 0
                && !spec.enabled.is_empty()
                && spec.enabled.iter().collect::<BTreeSet<_>>().len() == spec.enabled.len()
                && spec.exceptions.len() <= 128,
            INVALID,
        )?;
        let digest = |s: &str| {
            s.len() == 64
                && s.bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        };
        let mut seen = BTreeSet::new();
        for Object(e) in &spec.exceptions {
            ensure(
                spec.enabled.contains(&e.rule)
                    && valid_id(&e.id)
                    && digest(&e.before)
                    && digest(&e.after)
                    && e.before != e.after
                    && seen.insert(e),
                INVALID,
            )?;
        }
        Ok(Self { spec, text, origin })
    }

    pub(super) fn review(self, profiles: &[Profile]) -> Review {
        let mut checks = Vec::new();
        for (i, pair) in profiles.windows(2).enumerate() {
            let (a, b) = (&pair[0], &pair[1]);
            let (old, new) = (index(a), index(b));
            let mut sources = std::collections::BTreeMap::<&str, Vec<String>>::new();
            for (n, p) in pair.iter().enumerate() {
                for (j, pkg) in p.packages.iter().enumerate() {
                    sources
                        .entry(&pkg.id)
                        .or_default()
                        .push(format!("/profiles/{}/packages/{j}", i + n));
                }
            }
            for (id, links) in sources {
                for &rule in &self.spec.enabled {
                    let mut check = Check {
                        rule,
                        sources: links.clone(),
                        before: a.id.clone(),
                        after: b.id.clone(),
                        id: id.to_owned(),
                        status: "incomplete",
                        basis: "No unambiguous package match or consistent profile data.",
                        exception_index: None,
                    };
                    if let (Some(Some(x)), Some(Some(y))) = (old.get(id), new.get(id)) {
                        check.evaluate(x, y, &self.spec);
                    }
                    checks.push(check);
                }
            }
        }
        Review {
            origin: self.origin,
            version: self.spec.version,
            sha256: hash(self.text.as_bytes()),
            text: self.text,
            checks,
        }
    }
}

impl Check {
    fn evaluate(&mut self, a: &Package, b: &Package, spec: &Spec) {
        let (Some(before), Some(after)) = (&a.tree_sha256, &b.tree_sha256) else {
            self.basis = if a.path.is_none() || b.path.is_none() {
                "Add-on folder outside the profile. Files were not read."
            } else {
                "No file list checksum."
            };
            return;
        };
        let (hit, basis) = match self.rule {
            Rule::RequiredWebAdded => {
                let (Some(x), Some(y)) = (&a.declaration, &b.declaration) else {
                    self.basis = "No comparable MV3 declarations.";
                    return;
                };
                match (x.host_permissions.all_web(), y.host_permissions.all_web()) {
                    (false, true) => (
                        true,
                        "Only the second host_permissions declaration covers all HTTP and HTTPS sites.",
                    ),
                    (true, true) => (
                        false,
                        "Both host_permissions declarations cover all HTTP and HTTPS sites.",
                    ),
                    (_, false) => (
                        false,
                        "The second host_permissions declaration does not cover all HTTP and HTTPS sites.",
                    ),
                }
            }
            Rule::SameVersionChanged => {
                let (Some(x), Some(y)) = (&a.version, &b.version) else {
                    self.basis = "No manifest version.";
                    return;
                };
                if x != y {
                    (false, "Different manifest versions.")
                } else if before == after {
                    (false, "Matching versions and file list checksums.")
                } else {
                    (
                        true,
                        "Same manifest version and different file list checksums.",
                    )
                }
            }
        };
        self.basis = basis;
        self.status = if !hit {
            "no_match"
        } else if let Some(i) = spec.exceptions.iter().position(|Object(e)| {
            e.rule == self.rule && e.id == self.id && &e.before == before && &e.after == after
        }) {
            self.exception_index = Some(i);
            "excepted"
        } else {
            "match"
        };
    }
}

impl Review {
    pub(crate) fn digest(&self) -> &str {
        &self.sha256
    }

    pub(crate) fn describe(&self, lines: &mut Vec<String>) {
        lines.push(format!(
            "Extension rules · version {} · SHA-256 {}",
            self.version, self.sha256
        ));
        lines.push("Copies in input order. The result does not determine whether an add-on is harmful or was used. Sources are in the packages of both profiles by ID, in manifest.json and the file list.".into());
        if self.checks.is_empty() {
            lines.push(
                "No pair of copies with a recognized package identifier. Not assessed.".into(),
            );
        }
        for c in &self.checks {
            let rule = match c.rule {
                Rule::RequiredWebAdded => "Required site access",
                Rule::SameVersionChanged => "Change within the same version",
            };
            let status = match c.status {
                "match" => "hit".into(),
                "no_match" => "no match".into(),
                "excepted" => format!(
                    "exception no. {}",
                    c.exception_index.unwrap_or_default() + 1
                ),
                _ => "incomplete data".into(),
            };
            lines.push(format!(
                "{} → {} · {} · {rule} · {status} · {}",
                c.before, c.after, c.id, c.basis
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        evtx::sample::dir,
        interface::web_profile,
        web::profile::{classify, tests::folder},
    };
    use serde_json::json;
    use std::fs;

    const ID: &str = "aaaabbbbccccddddeeeeffffgggghhhh";
    fn sample(p: &Path, host: &str) {
        let path = format!("{ID}/1.0_0");
        let pkg = p.join("Extensions").join(&path);
        fs::create_dir_all(&pkg).unwrap();
        fs::write(pkg.join("manifest.json"),json!({"manifest_version":3,"name":"LAB-OMIT","version":"1.0","host_permissions":[host]}).to_string()).unwrap();
        fs::write(
            p.join("Secure Preferences"),
            json!({"extensions":{"settings":{(ID):{"path":path,"manifest":{"version":"1.0"}}}}})
                .to_string(),
        )
        .unwrap();
    }
    #[test]
    fn neutral_changed_and_incomplete() {
        let d = dir("web21");
        let paths = ["a", "b", "c", "d"].map(|s| folder(&d, s));
        sample(&paths[0], "https://example.test/*");
        sample(&paths[1], "https://example.test/*");
        sample(&paths[2], "<all_urls>");
        sample(&paths[3], "unrecognised");
        let r = classify(&paths).unwrap();
        let review = r.extension_rules.as_ref().unwrap();
        assert_eq!(review.sha256, hash(DEFAULT.as_bytes()));
        assert_eq!(
            review.checks.iter().map(|c| c.status).collect::<Vec<_>>(),
            [
                "no_match",
                "no_match",
                "match",
                "match",
                "incomplete",
                "match"
            ]
        );
        let v = serde_json::to_value(&r).unwrap();
        for c in &review.checks {
            for source in &c.sources {
                assert_eq!(v.pointer(source).unwrap()["id"], c.id);
            }
        }
        assert!(!v.to_string().contains("LAB-OMIT"));
        fs::remove_file(
            paths[2]
                .join("Extensions")
                .join(ID)
                .join("1.0_0/manifest.json"),
        )
        .unwrap();
        let r = classify(&paths).unwrap();
        assert!(
            r.extension_rules.unwrap().checks[2..]
                .iter()
                .all(|c| c.status == "incomplete" && c.exception_index.is_none())
        );
    }

    #[test]
    fn exception_binds_rule_id_and_ordered_trees() {
        let d = dir("web21-set");
        let paths = ["a", "b"].map(|s| folder(&d, s));
        sample(&paths[0], "https://example.test/*");
        sample(&paths[1], "<all_urls>");
        let r = classify(&paths).unwrap();
        let set = d.0.join("rules.json");
        let page = d.0.join("page.html");
        let mut spec: serde_json::Value = serde_json::from_str(DEFAULT).unwrap();
        spec["version"] = json!(7);
        spec["exceptions"] = json!([{"id":ID,"rule":"same_version_changed",
            "before":r.profiles[0].packages[0].tree_sha256,"after":r.profiles[1].packages[0].tree_sha256}]);
        let text = spec.to_string();
        fs::write(&set, &text).unwrap();
        let args = vec![
            "web-profile".to_string(),
            "--rules".into(),
            set.display().to_string(),
            paths[0].display().to_string(),
            paths[1].display().to_string(),
        ];
        let mut write = args.clone();
        write.extend(["--html".into(), page.display().to_string()]);
        let reply = web_profile(&write);
        assert_eq!(reply.code, 0);
        let review = reply.result.unwrap().extension_rules.unwrap();
        assert_eq!(review.text, text);
        assert_eq!(review.sha256, hash(text.as_bytes()));
        assert_eq!(review.checks[0].status, "match");
        assert_eq!(review.checks[1].status, "excepted");
        assert_eq!(review.checks[1].exception_index, Some(0));
        let sum = reply.report_sha256.unwrap();
        let mut check = args.clone();
        check.extend(["--check".into(), page.display().to_string(), sum.clone()]);
        assert_eq!(web_profile(&check).code, 0);
        fs::write(&set, format!("{text}\n")).unwrap();
        assert_eq!(web_profile(&check).status, "report_error");
        assert_eq!(hash(&fs::read(page).unwrap()), sum);
        let mut reverse = args.clone();
        reverse.swap(3, 4);
        let read = |a: &[String]| {
            web_profile(a)
                .result
                .unwrap()
                .extension_rules
                .unwrap()
                .checks
        };
        assert_eq!(read(&reverse)[1].status, "match");
        spec["exceptions"][0]["id"] = json!("a".repeat(32));
        fs::write(&set, spec.to_string()).unwrap();
        assert_eq!(read(&args)[1].status, "match");
        fs::write(&set, &text).unwrap();
        fs::write(
            paths[1].join("Extensions").join(ID).join("1.0_0/new.txt"),
            "X",
        )
        .unwrap();
        assert_eq!(read(&args)[1].status, "match");
    }

    #[test]
    fn invalid_set_never_falls_back() {
        let d = dir("web21-bad");
        let file = d.0.join("bad.json");
        for bad in [
            DEFAULT.replace("required_web_added", "LAB-OMIT"),
            DEFAULT.replace("required_web_added", "same_version_changed"),
            DEFAULT.replace("1,", "0,"),
            DEFAULT.replace("1,", "1,\"version\":2,"),
            DEFAULT.replace("[]", "[{}]"),
            DEFAULT.replace("[]", "[],\"LAB-OMIT\":true"),
            DEFAULT.replace("/1", "/2"),
            format!("{DEFAULT}{}", " ".repeat(65536)),
        ] {
            fs::write(&file, bad).unwrap();
            let reply = web_profile(&[
                "web-profile".into(),
                "--rules".into(),
                file.display().to_string(),
                d.0.display().to_string(),
            ]);
            assert_eq!(reply.code, 4);
            assert!(reply.result.is_none() && !reply.error.unwrap().contains("LAB-OMIT"));
        }
    }
}
