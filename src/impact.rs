//! CORE-06. Frozen declarations for lab.235. These describe planned work,
//! including skipped items, never measurements or proof of execution.
use crate::{Plan, modules};
use serde::{Deserialize, Serialize};

pub(crate) const FIRST: usize = 235;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Impact {
    profile: String,
    source_kind: String,
    permissions: String,
    duration_basis: String,
    space_basis: String,
    expected_changes: String,
}

impl Impact {
    fn new(profile: &str) -> Self {
        let local = crate::profile_origin(profile);
        let table = matches!(
            profile,
            crate::tcp4_list::LIVE
                | crate::tcp6_list::LIVE
                | crate::udp4_list::LIVE
                | crate::udp6_list::LIVE
        );
        let (permissions, duration, changes) = match local {
            Some(_) => (
                "Access to the local Windows API and writing to the destination. Account restrictions may narrow the result.",
                if table {
                    "Depends on the number of table entries, read attempts, and writing the copy."
                } else {
                    "Depends on system responses, writing, and checking the copy."
                },
                "System calls, processor and memory load, possible log entries. New files in the destination.",
            ),
            None => (
                "Reading the file and metadata and writing to the destination. Reading the permission list requires READ_CONTROL.",
                "Depends on size, read and write speed, retries, and checking the copy.",
                "Access time, cache, and logs may change. New files in the destination.",
            ),
        };
        Self {
            profile: profile.into(),
            source_kind: if local.is_some() { "win32" } else { "file" }.into(),
            permissions: permissions.into(),
            duration_basis: duration.into(),
            space_basis: "A copy of the size in the plan, plus the plan and manifest files. In a session, add shared metadata and a margin. Report is separate.".into(),
            expected_changes: changes.into(),
        }
    }

    pub(crate) fn for_plan(p: &Plan) -> Self {
        Self::new(&p.profile)
    }

    pub fn detail(&self) -> String {
        format!(
            "Permissions · {} Time · {} Space · {} Expected changes · {}",
            self.permissions, self.duration_basis, self.space_basis, self.expected_changes
        )
    }
}

pub(crate) fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Impact>, D::Error> {
    modules::object(d).map(Some)
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Planned {
    source_id: String,
    bytes: usize,
    #[serde(deserialize_with = "modules::object")]
    impact: Impact,
}

#[derive(Deserialize)]
struct Entry(#[serde(deserialize_with = "modules::object")] Planned);

pub(crate) fn list<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Vec<Planned>>, D::Error> {
    Vec::<Entry>::deserialize(d).map(|v| Some(v.into_iter().map(|x| x.0).collect()))
}

impl Planned {
    pub(crate) fn from_plans(plans: &[Plan]) -> Vec<Self> {
        plans
            .iter()
            .map(|p| Self {
                source_id: p.source_id.clone(),
                bytes: p.size,
                impact: Impact::for_plan(p),
            })
            .collect()
    }
    pub(crate) fn line(&self) -> String {
        format!(
            "{} · {} · {} B · {}",
            self.source_id,
            self.impact.profile,
            self.bytes,
            self.impact.detail()
        )
    }
}

#[derive(Serialize)]
pub struct CatalogItem {
    #[serde(flatten)]
    descriptor: &'static modules::Descriptor,
    impact: Impact,
}

impl CatalogItem {
    pub fn id(&self) -> &'static str {
        self.descriptor.id
    }

    pub fn requirements(&self) -> String {
        let d = self.descriptor;
        let scope = match d.scope {
            "local_lab" => "Local read in a Windows lab.",
            "synthetic" => "A file with synthetic data is required.",
            _ => "Check the module scope before use.",
        };
        let driver = if d.driver_required {
            "A driver is required. Module unavailable."
        } else {
            "No driver."
        };
        format!(
            "{} · {} · {}\n{scope} {driver}\n{}",
            d.id,
            d.name,
            d.format,
            self.impact.detail()
        )
    }

    pub(crate) fn require_only<'a>(
        &self,
        profiles: impl Iterator<Item = &'a str>,
    ) -> crate::Result<()> {
        let mut profiles = profiles.peekable();
        if self.descriptor.driver_required
            || profiles.peek().is_none()
            || !profiles.all(|id| id == self.id())
        {
            return Err(crate::Error::Invalid(format!(
                "Choose a plan that contains only module {}. {}",
                self.id(),
                self.requirements()
            )));
        }
        Ok(())
    }
}

pub fn catalog() -> Vec<CatalogItem> {
    modules::catalog()
        .into_iter()
        .map(|descriptor| CatalogItem {
            descriptor,
            impact: Impact::new(descriptor.id),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exclusive_catalog_selection_checks_the_whole_plan() {
        let mut seen = std::collections::BTreeSet::new();
        for item in catalog() {
            let id = item.id();
            assert!(!id.is_empty() && seen.insert(id));
            let info = item.requirements();
            for text in [
                id,
                item.descriptor.name,
                item.descriptor.format,
                &item.impact.permissions,
                &item.impact.expected_changes,
            ] {
                assert!(!text.is_empty() && info.contains(text));
            }
            assert!(item.require_only([id, id].into_iter()).is_ok());
            for other in [vec![], vec![id, "bad"], vec!["bad", id]] {
                assert!(
                    item.require_only(other.into_iter())
                        .unwrap_err()
                        .to_string()
                        .contains(&info)
                );
            }
        }
        let blocked = CatalogItem {
            descriptor: &modules::Descriptor {
                id: "blocked",
                name: "test",
                format: "test",
                structure: "",
                key_tree: "",
                driver_required: true,
                scope: "synthetic",
            },
            impact: Impact::new("blocked"),
        };
        assert!(blocked.require_only(["blocked"].into_iter()).is_err());
        assert!(blocked.requirements().contains("unavailable"));
    }

    #[test]
    fn declarations_are_complete_and_separate_live_from_imports() {
        let items = catalog();
        assert_eq!(items.len(), 69);
        let mut live = 0;
        for item in items {
            let d = item.impact;
            assert_eq!(d.profile, item.descriptor.id);
            let local = d.profile.starts_with("win32-");
            assert_eq!(d.source_kind, if local { "win32" } else { "file" });
            live += usize::from(local);
            for s in [
                &d.permissions,
                &d.duration_basis,
                &d.space_basis,
                &d.expected_changes,
            ] {
                assert!(!s.trim().is_empty());
                assert!(d.detail().contains(s));
            }
        }
        assert_eq!(live, 8);
    }
}

#[cfg(test)]
#[test]
fn rehashed_manifest_requires_the_correct_declaration_from_lab235() {
    use serde_json::{Value, json};
    use std::fs;
    let base = std::env::temp_dir().join(format!(
        "difiro-impact-{}-{}",
        std::process::id(),
        crate::now().unwrap()
    ));
    fs::create_dir(&base).unwrap();
    let src = base.join("data");
    let plan = base.join("plan.json");
    let out = base.join("out");
    fs::write(&src, b"test").unwrap();
    fs::write(
        &plan,
        serde_json::to_vec(&json!({"case_id":"lab","session":"s","operator":"test",
                "host":"lab","authority":"lab","source_id":"data","source_name":"data","size":4,
                "profile":modules::RAW}))
        .unwrap(),
    )
    .unwrap();
    crate::capture(&src, &plan, &out).unwrap();
    let file = out.join("manifest.json");
    let mut m: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    let check = |v: &Value| {
        let bytes = serde_json::to_vec(v).unwrap();
        fs::write(&file, &bytes).unwrap();
        crate::verify(&out, &crate::hash(&bytes))
    };
    check(&m).unwrap();
    let valid = m["impact"].clone();
    for change in [
        json!(null),
        json!([]),
        json!(false),
        json!({}),
        serde_json::to_value(Impact::new(crate::clock::LIVE)).unwrap(),
    ] {
        m["impact"] = change;
        assert!(check(&m).is_err());
    }
    m["impact"] = valid.clone();
    m["impact"]["permissions"] = json!("changed");
    assert!(check(&m).is_err());
    m.as_object_mut().unwrap().remove("impact");
    assert!(check(&m).is_err());
    m["version"] = json!("0.1.0-lab.234");
    check(&m).unwrap();
    m["impact"] = valid;
    assert!(check(&m).is_err());
    fs::remove_dir_all(&base).unwrap();
}
