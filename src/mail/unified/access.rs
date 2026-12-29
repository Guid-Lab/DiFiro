//! MAIL-12. Preserve exact declarations, without inferring effective access.
use super::{Index, Integration, Object, Result, ensure, hash};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

// Omission is different from an explicit empty array. Reject null and tuples.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Authorization {
    #[serde(default, deserialize_with = "permissions")]
    permissions: Permissions,
}
fn permissions<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Permissions, D::Error> {
    Object::<Permissions>::deserialize(d).map(|p| p.0)
}
pub(super) fn authorization<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Authorization, D::Error> {
    Object::<Authorization>::deserialize(d).map(|a| a.0)
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Permissions {
    #[serde(rename = "resourceSpecific", default, deserialize_with = "list")]
    entries: Option<Vec<Object<Raw>>>,
}
fn list<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Vec<Object<Raw>>>, D::Error> {
    Vec::deserialize(d).map(Some)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    name: String,
    #[serde(rename = "type")]
    kind: Kind,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
enum Kind {
    Delegated,
    Application,
}
#[derive(Debug, Serialize)]
pub(super) struct Access {
    pub(super) resource_specific: Option<Vec<Entry>>,
    grant_confirmed: bool,
    use_confirmed: bool,
}
#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub(super) struct Entry {
    index: usize,
    #[serde(rename = "type")]
    kind: Kind,
    name_sha256: String,
    outlook_name: Option<&'static str>,
}

impl Authorization {
    pub(super) fn inspect(self) -> Result<Access> {
        let mut access = Access {
            resource_specific: None,
            grant_confirmed: false,
            use_confirmed: false,
        };
        let Some(items) = self.permissions.entries else {
            return Ok(access);
        };
        ensure(items.len() <= 16, "Too many resourceSpecific declarations")?;
        let mut entries = Vec::<Entry>::new();
        for (index, Object(raw)) in items.into_iter().enumerate() {
            let name = raw.name.as_str();
            ensure(
                !name.is_empty()
                    && name.trim() == name
                    && name.chars().count() <= 128
                    && !name.chars().any(char::is_control),
                "Invalid permission name",
            )?;
            let name_sha256 = hash(name.as_bytes());
            ensure(
                !entries
                    .iter()
                    .any(|e| e.name_sha256 == name_sha256 && e.kind == raw.kind),
                "Repeated permission declaration",
            )?;
            let outlook_name = [
                "MailboxItem.Restricted.User",
                "MailboxItem.Read.User",
                "MailboxItem.ReadWrite.User",
                "Mailbox.ReadWrite.User",
                "Mailbox.AppendOnSend.User",
                "Mailbox.SharedFolder",
            ]
            .into_iter()
            .find(|&n| n == name);
            entries.push(Entry {
                index,
                kind: raw.kind,
                name_sha256,
                outlook_name,
            });
        }
        access.resource_specific = Some(entries);
        Ok(access)
    }
}
impl Entry {
    fn describe(&self) -> String {
        format!(
            "resourceSpecific[{}] · {:?} · {} · SHA-256 {}",
            self.index,
            self.kind,
            self.outlook_name.unwrap_or("other name"),
            self.name_sha256
        )
    }
}
impl Access {
    pub(super) fn summary(&self) -> String {
        let mut out =
            "authorization.permissions.resourceSpecific · declarations in the copy".to_owned();
        match &self.resource_specific {
            None => out.push_str(" · field missing"),
            Some(list) if list.is_empty() => out.push_str(" · empty list"),
            Some(list) => {
                for entry in list {
                    let _ = write!(out, "\n{}", entry.describe());
                }
            }
        }
        out.push_str("\nGranting and use of permissions not determined.");
        out
    }
}

#[derive(Debug, Serialize)]
pub(super) struct Comparison {
    baseline: Box<Index>,
    chronology_confirmed: bool,
    added: Vec<Entry>,
    removed: Vec<Entry>,
}

fn difference(a: &[Entry], b: &[Entry]) -> Vec<Entry> {
    a.iter()
        .filter(|x| {
            !b.iter()
                .any(|y| x.kind == y.kind && x.name_sha256 == y.name_sha256)
        })
        .cloned()
        .collect()
}
impl Comparison {
    pub(super) fn between(base: Index, current: &Index) -> Result<Self> {
        let (Integration::Outlook(a), Integration::Outlook(b)) =
            (&base.declaration, &current.declaration)
        else {
            return Err(crate::Error::Invalid(
                "Two Microsoft 365 manifests are required".into(),
            ));
        };
        ensure(
            a.id_sha256 == b.id_sha256
                && base.client_profile_sha256 == current.client_profile_sha256,
            "Different profile or add-in ID",
        )?;
        let (Some(left), Some(right)) = (&a.access.resource_specific, &b.access.resource_specific)
        else {
            return Err(crate::Error::Invalid(
                "No resourceSpecific list to compare".into(),
            ));
        };
        Ok(Self {
            added: difference(right, left),
            removed: difference(left, right),
            baseline: Box::new(base),
            chronology_confirmed: false,
        })
    }
    pub(super) fn summary(&self) -> String {
        let mut out = format!(
            "\nComparison baseline\n{}\nDeclaration differences from the baseline · added {} · removed {}. The order of the copies does not establish chronology.",
            self.baseline.summary(),
            self.added.len(),
            self.removed.len()
        );
        for (label, list) in [("Added", &self.added), ("Removed", &self.removed)] {
            for entry in list {
                let _ = write!(out, "\n{label} · {}", entry.describe());
            }
        }
        out
    }
}
