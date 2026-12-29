//! REP-05..07. Declarative intent only. Never dispatch commands from a profile.
use super::{LIMIT, Request};
use crate::{Error, Result, ensure, hash, storage};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub(crate) const MAX: usize = 16384;
const IDS: [&str; 3] = ["quick", "incident", "full"];
const NAMES: [&str; 3] = ["Quick assessment", "Incident response", "Full examination"];
const CATALOG: [(&str, &str); 27] = [
    ("system", "Read of system version and parameters"),
    ("clock", "Two reads of the local clock"),
    ("timezone", "Read of the time zone configuration"),
    ("processes", "List of running programs and identifiers"),
    (
        "connections",
        "Current TCP and UDP tables for IPv4 and IPv6",
    ),
    ("services", "Read of service configuration and state"),
    ("autorun", "Read of autostart locations and program paths"),
    ("prefetch", "Read of files with execution traces"),
    (
        "evtx_security",
        "Exporting the Security log requires access to security events",
    ),
    (
        "evtx_system",
        "Exporting the System log takes space on the medium",
    ),
    (
        "registry_system",
        "Read of selected system hives excluding SAM and SECURITY",
    ),
    ("registry_profiles", "Read of individual user settings"),
    (
        "evtx_other",
        "Exporting other available channels increases the session size",
    ),
    (
        "powershell",
        "Command history requires data protection and secret redaction",
    ),
    (
        "amcache",
        "Read of program information from the Amcache hive",
    ),
    ("srum", "Read of the resource usage database and its logs"),
    ("lnk", "Read of shortcuts with user names and paths"),
    ("jump_lists", "Recent document lists reveal file names"),
    ("usb", "Read of connected device identifiers"),
    (
        "browser_history",
        "Browsing history contains private addresses and requires protection",
    ),
    ("mft", "Read of metadata of the whole NTFS volume"),
    (
        "usn",
        "The change journal may contain names of deleted files",
    ),
    ("logfile", "The NTFS transaction log requires volume access"),
    (
        "ram",
        "A dump changes the memory state and requires a driver",
    ),
    (
        "vss",
        "Access to historical file versions from shadow copies",
    ),
    (
        "hiberfil",
        "A large hibernation file may contain private data",
    ),
    ("pagefile", "A large page file may contain private data"),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Definition {
    schema: String,
    revision: u32,
    default: String,
    profiles: [Level; 3],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Level {
    id: String,
    #[serde(default, deserialize_with = "present")]
    extends: Option<String>,
    add: Vec<String>,
}

// Missing is distinct from explicit null, also for historical session fields.
pub(super) fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}
#[derive(Serialize, Deserialize, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    profile: String,
    revision: u32,
    profile_sha256: String,
}
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Snapshot {
    identity: Identity,
    // Preserve whitespace, line endings and UTF-8 spelling exactly.
    definition: String,
    original_plan_sha256: String,
}
#[derive(Serialize, Debug)]
pub struct Scope {
    schema: &'static str,
    pub state: &'static str,
    profile: &'static str,
    name: &'static str,
    revision: u32,
    profile_sha256: String,
    inherits: &'static [&'static str],
    sources: Vec<Source>,
    #[serde(skip_serializing_if = "Option::is_none")]
    original_plan_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bound_plan_sha256: Option<String>,
}
#[derive(Serialize, Debug)]
struct Source {
    id: &'static str,
    added_by: &'static str,
    status: &'static str,
    reason: &'static str,
    impact: &'static str,
}
fn parse(raw: &[u8], choice: Option<&str>) -> Result<Scope> {
    ensure(raw.len() <= MAX, "Profile file too large")?;
    let d: Definition = serde_json::from_slice(raw)?;
    ensure(
        d.schema == "difiro.collection-profile/1" && d.revision > 0 && d.default == "incident",
        "Invalid version or default profile",
    )?;
    let selected = IDS
        .iter()
        .position(|&id| id == choice.unwrap_or(&d.default))
        .ok_or_else(|| Error::Invalid("Unknown profile".into()))?;
    let mut seen = [false; 27];
    let mut sources = Vec::new();
    for (i, p) in d.profiles.iter().enumerate() {
        ensure(
            p.id == IDS[i] && p.extends.as_deref() == IDS[..i].last().copied() && !p.add.is_empty(),
            "Invalid base or empty extension",
        )?;
        for key in &p.add {
            let n = CATALOG
                .iter()
                .position(|(id, _)| id == key)
                .ok_or_else(|| Error::Invalid("Unknown profile source".into()))?;
            let (id, impact) = CATALOG[n];
            // Later revisions can reorder or include a source earlier but
            // cannot weaken the operator's minimum scope at any level.
            ensure(
                !seen[n]
                    && n >= [0, 10, 20][i]
                    && (d.revision != 1 || (n == sources.len() && n < [10, 20, 27][i])),
                "Required scope repeated or changed",
            )?;
            seen[n] = true;
            let (status, reason) = if i > selected {
                ("omitted", "Outside the selected scope")
            } else if matches!(id, "system" | "clock" | "timezone" | "connections") {
                (
                    "available",
                    "Windows read available after adding to the execution plan",
                )
            } else if id == "ram" {
                (
                    "planned",
                    "No support for a signed driver for RAM acquisition",
                )
            } else {
                ("planned", "No automatic acquisition in the session")
            };
            sources.push(Source {
                id,
                added_by: IDS[i],
                status,
                reason,
                impact,
            });
        }
        ensure(
            seen[..[10, 20, 27][i]].iter().all(|v| *v),
            "Required profile sources missing",
        )?;
    }
    Ok(Scope {
        schema: "difiro.collection-scope/1",
        state: "plan_only",
        profile: IDS[selected],
        name: NAMES[selected],
        revision: d.revision,
        profile_sha256: hash(raw),
        inherits: &IDS[..selected],
        sources,
        original_plan_sha256: None,
        bound_plan_sha256: None,
    })
}
impl Scope {
    fn identity(&self) -> Identity {
        Identity {
            profile: self.profile.into(),
            revision: self.revision,
            profile_sha256: self.profile_sha256.clone(),
        }
    }
    pub fn summary(&self) -> String {
        let mut s = format!(
            "{} · {} · revision {}\nScope only. Execution depends on a separate list of actions. No confirmation of acquisition or completeness.\nCredential and account metadata only. No secrets, SAM, SECURITY or DPAPI decryption.\nProfiles SHA-256 · {}",
            self.name, self.profile, self.revision, self.profile_sha256
        );
        for id in self.inherits {
            s.push_str(&format!("\nInherits · {id}"));
        }
        if let Some(pin) = &self.original_plan_sha256 {
            s.push_str(&format!("\nOriginal plan SHA-256 · {pin}"));
        }
        if let Some(pin) = &self.bound_plan_sha256 {
            s.push_str(&format!("\nNew plan SHA-256 · {pin}"));
        }
        for row in &self.sources {
            let state = match row.status {
                "available" => "available",
                "planned" => "planned",
                _ => "skipped",
            };
            s.push_str(&format!(
                "\n{} · {} · {} · {} · {}",
                row.id, row.added_by, state, row.reason, row.impact
            ));
        }
        s
    }
}
impl Snapshot {
    pub(super) fn scope(&self) -> Result<Scope> {
        let mut s = parse(self.definition.as_bytes(), Some(&self.identity.profile))?;
        ensure(
            s.identity() == self.identity && crate::digest(&self.original_plan_sha256),
            "Inconsistent profile definition or checksum",
        )?;
        s.original_plan_sha256 = Some(self.original_plan_sha256.clone());
        Ok(s)
    }
}
impl Request {
    pub(super) fn scope(&self) -> Result<Option<Scope>> {
        self.collection.as_ref().map(Snapshot::scope).transpose()
    }
    pub(super) fn identity(&self) -> Result<Option<Identity>> {
        Ok(self.scope()?.map(|s| s.identity()))
    }
}

pub(crate) fn preview(
    path: &Path,
    choice: Option<&str>,
    bind: Option<(&str, &Path, &str, &Path)>,
) -> Result<Scope> {
    let raw = storage::read(path, MAX)?;
    let mut s = parse(&raw, choice)?;
    if let Some((pin, plan, expected, out)) = bind {
        ensure(
            pin.eq_ignore_ascii_case(&s.profile_sha256),
            "Profiles changed since the preview",
        )?;
        let original = storage::read(plan, LIMIT)?;
        let sum = hash(&original);
        ensure(sum.eq_ignore_ascii_case(expected), "Execution plan changed")?;
        let mut request = Request::parse(&original)?;
        ensure(
            request.collection.is_none(),
            "The plan already has a profile assigned",
        )?;
        request.collection = Some(Snapshot {
            identity: s.identity(),
            definition: String::from_utf8(raw)
                .map_err(|_| Error::Invalid("UTF-8 required".into()))?,
            original_plan_sha256: sum.clone(),
        });
        let bytes = serde_json::to_vec_pretty(&request)?;
        ensure(bytes.len() <= LIMIT, "Plan with profile too large")?;
        Request::parse(&bytes)?;
        storage::write_new(out, &bytes)?;
        s.original_plan_sha256 = Some(sum);
        s.bound_plan_sha256 = Some(hash(&bytes));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    const SAMPLE: &str = include_str!("../../rules/collection/profiles.json");
    #[test]
    fn quick_default_and_full_are_only_plans() {
        for (i, id) in IDS.iter().enumerate() {
            let s = parse(SAMPLE.as_bytes(), Some(id)).unwrap();
            assert_eq!(s.inherits, &IDS[..i]);
            assert_eq!(s.state, "plan_only");
            for (status, n) in [
                ("available", 4),
                ("planned", [6, 16, 23][i]),
                ("omitted", [17, 7, 0][i]),
            ] {
                assert_eq!(s.sources.iter().filter(|x| x.status == status).count(), n);
            }
            assert!(
                s.sources
                    .iter()
                    .all(|x| !x.reason.is_empty() && !x.impact.is_empty())
            );
            assert_eq!(
                s.sources[23].status,
                if i == 2 { "planned" } else { "omitted" }
            );
        }
        assert_eq!(parse(SAMPLE.as_bytes(), None).unwrap().profile, "incident");
        assert!(parse(SAMPLE.as_bytes(), Some("missing")).is_err());
    }
    #[test]
    fn strict_file_all_levels_even_for_quick() {
        for (from, to) in [
            ("profile/1", "profile/2"),
            ("\"revision\": 1", "\"revision\": 0"),
            ("\"revision\": 1", "\"revision\": 1, \"revision\": 2"),
            ("\"default\": \"incident\"", "\"default\": \"quick\""),
            ("\"system\", ", ""),
            ("\"clock\"", "\"system\""),
            ("\"extends\": \"quick\"", "\"extends\": \"full\""),
            ("\"id\": \"quick\"", "\"id\": \"quick\", \"extends\": null"),
            ("\"ram\"", "\"SAM\""),
            ("\"pagefile\"", "\"clock\""),
            ("\"id\": \"full\"", "\"id\": \"full\", \"available\": true"),
            ("\"add\"", "\"run\": \"test\", \"add\""),
            ("\"clock\", \"timezone\"", "\"timezone\", \"clock\""),
        ] {
            assert!(
                parse(SAMPLE.replace(from, to).as_bytes(), Some("quick")).is_err(),
                "{from}"
            );
        }
        assert!(parse(&vec![b' '; MAX + 1], None).is_err());
        assert!(parse(b"{", None).is_err());
    }
    #[test]
    fn revised_scope_can_extend_but_not_weaken_minima() {
        let mut d: Value = serde_json::from_str(SAMPLE).unwrap();
        let usb = d["profiles"][1]["add"].as_array_mut().unwrap().remove(8);
        d["profiles"][0]["add"].as_array_mut().unwrap().push(usb);
        let read = |d: &Value| parse(&serde_json::to_vec(d).unwrap(), Some("quick"));
        assert!(read(&d).is_err());
        d["revision"] = json!(2);
        assert_eq!(read(&d).unwrap().sources[10].status, "planned");
        d["profiles"][0]["add"][0] = json!("mft");
        d["profiles"][2]["add"][0] = json!("system");
        assert!(read(&d).is_err());
    }
}
