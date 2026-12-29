//! MEM-03. Memory profile (`difiro.mem-profile/1`): a versioned layout of
//! a process record together with the architecture and build it was made
//! for. A profile is used only when the image states the same
//! architecture, build and revision. A foreign profile, or an image that
//! does not state its build, never gives an accepted reading: the
//! comparison is reported and every command that needs the profile stops.
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::image::{Image, Source, System};
use super::layout::{self, Layout};
use super::{read_capped, refuse, text_ok};
use crate::{Result, hash};

pub const SCHEMA: &str = "difiro.mem-profile/1";
pub const CHECK_SCHEMA: &str = "difiro.mem-profile-check/1";
/// Largest profile or symbol file read (1 MiB).
pub const MAX_FILE: u64 = 1 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    schema: String,
    name: String,
    version: u32,
    synthetic: bool,
    system: System,
    process: Layout,
}

pub struct Profile {
    pub info: Info,
    pub system: System,
    pub process: Layout,
}

/// What identifies a profile or symbol file in a report.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Info {
    pub file: String,
    pub sha256: String,
    pub name: String,
    pub version: u32,
}

impl Profile {
    pub fn open(p: &Path) -> Result<Profile> {
        let raw = read_capped(p, MAX_FILE, "mem_profile_large")?;
        let m: RawProfile = serde_json::from_slice(&raw)
            .map_err(|e| refuse("mem_profile_schema", &e.to_string()))?;
        if m.schema != SCHEMA {
            return Err(refuse("mem_profile_schema", "schema"));
        }
        if !m.synthetic {
            return Err(refuse("mem_profile_not_synthetic", &m.name));
        }
        if !layout::label_ok(&m.name, m.version) || !text_ok(&m.system.arch) {
            return Err(refuse("mem_model_text", "name / version / system.arch"));
        }
        m.process.check()?;
        Ok(Profile {
            info: Info {
                file: p.to_string_lossy().into_owned(),
                sha256: hash(&raw),
                name: m.name,
                version: m.version,
            },
            system: m.system,
            process: m.process,
        })
    }
}

/// One compared property.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Compared {
    pub property: &'static str,
    pub profile: Option<String>,
    pub image: Option<String>,
    /// "equal", "different", "not_stated" (the image does not say) or
    /// "not_required" (the profile holds for every value).
    pub result: &'static str,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ProfileCheck {
    pub schema: &'static str,
    pub source: Source,
    pub profile: Info,
    /// "ok" when the profile may be used, else "rejected".
    pub state: &'static str,
    /// "compatible", "incompatible" or "unconfirmed".
    pub verdict: &'static str,
    pub compared: Vec<Compared>,
    pub reason: &'static str,
}

fn compared(property: &'static str, profile: Option<String>, image: Option<String>) -> Compared {
    let result = match (&profile, &image) {
        (None, _) => "not_required",
        (_, None) => "not_stated",
        (Some(a), Some(b)) if a == b => "equal",
        _ => "different",
    };
    Compared {
        property,
        profile,
        image,
        result,
    }
}

pub fn check_of(i: &Image, p: &Profile) -> ProfileCheck {
    let s = i.system.as_ref();
    let compared = vec![
        compared(
            "arch",
            Some(p.system.arch.clone()),
            s.map(|s| s.arch.clone()),
        ),
        compared(
            "build",
            Some(p.system.build.to_string()),
            s.map(|s| s.build.to_string()),
        ),
        compared(
            "revision",
            p.system.revision.map(|r| r.to_string()),
            s.and_then(|s| s.revision).map(|r| r.to_string()),
        ),
    ];
    let has = |r: &str| compared.iter().any(|c| c.result == r);
    let (verdict, reason) = if has("different") {
        (
            "incompatible",
            "The profile describes a different system than the image. Reading with this profile would give random fields, so DiFiro will not do it.",
        )
    } else if has("not_stated") {
        (
            "unconfirmed",
            "The image does not provide the data needed to check the profile. The match is unconfirmed, so DiFiro will not perform the read.",
        )
    } else {
        (
            "compatible",
            "The image architecture and build are the ones the profile was made for.",
        )
    };
    ProfileCheck {
        schema: CHECK_SCHEMA,
        source: Source::of(i),
        profile: p.info.clone(),
        state: if verdict == "compatible" {
            "ok"
        } else {
            "rejected"
        },
        verdict,
        compared,
        reason,
    }
}

pub fn check(image: &Path, profile: &Path) -> Result<ProfileCheck> {
    Ok(check_of(&Image::open(image)?, &Profile::open(profile)?))
}

/// Opens both files and stops unless the profile fits the image.
pub fn open_checked(image: &Path, profile: &Path) -> Result<(Image, Profile)> {
    let i = Image::open(image)?;
    let p = Profile::open(profile)?;
    let c = check_of(&i, &p);
    let detail = || {
        c.compared
            .iter()
            .filter(|x| ["different", "not_stated"].contains(&x.result))
            .map(|x| {
                format!(
                    "{}: profile {}, image {}",
                    x.property,
                    x.profile.as_deref().unwrap_or("–"),
                    x.image.as_deref().unwrap_or("no data")
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    match c.verdict {
        "compatible" => Ok((i, p)),
        "incompatible" => Err(refuse("mem_profile_mismatch", &detail())),
        _ => Err(refuse("mem_profile_unconfirmed", &detail())),
    }
}
