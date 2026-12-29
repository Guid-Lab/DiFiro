//! Bounds for a session, independent of source contents and allocation policy.
use super::{LIMIT, Request};
use crate::{Error, Result, ensure, storage};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::{io, path::Path};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileCost {
    profile: String,
    items: u64,
    payload_bytes: u64,
    required_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Allocation {
    shared_bytes: u64,
    profiles: Vec<ProfileCost>,
}

// An absent field is valid in historical indexes. Explicit null never is.
fn present<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Allocation>, D::Error> {
    Allocation::deserialize(d).map(Some)
}

const ITEM_METADATA: u64 = (2 * crate::JSON_LIMIT + LIMIT) as u64;
const ITEM_MARGIN: u64 = 5 * 65536;
const SHARED_MARGIN: u64 = 3 * 65536 + 2 * 1024 * 1024;

impl Allocation {
    fn planned(request: &Request, raw: usize) -> Self {
        // Request::parse caps payload at 1 TiB and the item count at 32.
        // Count empty files too. Charge the plan, index and base margin once.
        let mut totals = BTreeMap::new();
        for p in &request.plans {
            let (items, bytes) = totals.entry(&p.profile).or_insert((0u64, 0u64));
            *items += 1;
            *bytes += p.size as u64;
        }
        let profiles = totals
            .into_iter()
            .map(|(profile, (items, payload_bytes))| ProfileCost {
                profile: profile.clone(),
                items,
                payload_bytes,
                required_bytes: payload_bytes + items * (ITEM_METADATA + ITEM_MARGIN),
            })
            .collect();
        Self {
            shared_bytes: raw as u64 + LIMIT as u64 + SHARED_MARGIN,
            profiles,
        }
    }
    fn lines(&self) -> impl Iterator<Item = String> + '_ {
        std::iter::once(format!("Shared cost {} B", self.shared_bytes)).chain(
            self.profiles.iter().map(|p| {
                format!(
                    "{} · items {} · data {} B · with overhead {} B",
                    p.profile, p.items, p.payload_bytes, p.required_bytes
                )
            }),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    allocation: Option<Allocation>,
    policy: String,
    payload_bytes: u64,
    metadata_bytes: u64,
    margin_bytes: u64,
    required_bytes: u64,
    available_bytes: u64,
    #[serde(deserialize_with = "Option::deserialize")]
    limit_bytes: Option<u64>,
}

impl Budget {
    fn assess(
        request: &Request,
        raw: usize,
        measurement: io::Result<u64>,
        limit: Option<u64>,
    ) -> Result<Self> {
        // Request::parse already limits total data to 1 TiB and count to 32.
        ensure(raw <= LIMIT, "Session plan too large")?;
        let n = request.plans.len() as u64;
        let allocation = Allocation::planned(request, raw);
        let payload_bytes = allocation
            .profiles
            .iter()
            .map(|p| p.payload_bytes)
            .sum::<u64>();
        // Allow both a manifest and an error log if the last readback fails.
        let metadata_bytes = raw as u64 + LIMIT as u64 + n * ITEM_METADATA;
        // Allow for allocation rounding and directories, plus a working margin.
        let margin_bytes = SHARED_MARGIN + n * ITEM_MARGIN;
        let required_bytes = allocation.shared_bytes
            + allocation
                .profiles
                .iter()
                .map(|p| p.required_bytes)
                .sum::<u64>();
        ensure(
            required_bytes == payload_bytes + metadata_bytes + margin_bytes,
            "Inconsistent sum of profile costs",
        )?;
        let available_bytes = measurement.map_err(|e| Error::SpaceUnknown(e.to_string()))?;
        let b = Self {
            policy: "difiro.space/1".into(),
            allocation: Some(allocation),
            payload_bytes,
            metadata_bytes,
            margin_bytes,
            required_bytes,
            available_bytes,
            limit_bytes: limit,
        };
        if !b.sufficient() {
            return Err(Error::NoSpace(Box::new(b)));
        }
        Ok(b)
    }
    fn sufficient(&self) -> bool {
        self.available_bytes
            .min(self.limit_bytes.unwrap_or(u64::MAX))
            >= self.required_bytes
    }
    pub(crate) fn shortage_message(&self) -> String {
        format!("Budget too small. {}", self.detail())
    }
    pub(crate) fn detail(&self) -> String {
        format!(
            "Required {} B, available {} B, operator limit {}",
            self.required_bytes,
            self.available_bytes,
            self.limit_bytes
                .map_or_else(|| "no limit".into(), |v| format!("{v} B"))
        )
    }
    pub(super) fn lines(&self) -> impl Iterator<Item = String> + '_ {
        self.allocation.iter().flat_map(Allocation::lines)
    }
    pub(super) fn consistent(&self, request: &Request, raw: usize, revision: usize) -> Result<()> {
        ensure(
            Self::assess(request, raw, Ok(self.available_bytes), self.limit_bytes).is_ok_and(
                |mut b| {
                    if revision < 239 {
                        b.allocation = None;
                    }
                    b == *self
                },
            ),
            "Inconsistent session budget",
        )
    }
}

// Only unit tests may substitute a single disk reading on the current thread.
#[cfg(test)]
thread_local! {
    static NEXT: std::cell::Cell<Option<io::Result<u64>>> = const { std::cell::Cell::new(None) };
}

fn measure(parent: &Path) -> io::Result<u64> {
    #[cfg(test)]
    if let Some(reading) = NEXT.take() {
        return reading;
    }
    difiro_disk_space::available(parent)
}

pub(super) fn check(
    base: &Path,
    request: &Request,
    raw: usize,
    dir: &Path,
    limit: Option<u64>,
) -> Result<Budget> {
    #[cfg(windows)]
    storage::output_tree(dir, "item-0001/manifest.json")?;
    storage::directory(base)?;
    // Reject redirected planned sources before the first session write.
    // Missing leaves remain reportable as individual acquisition failures.
    #[cfg(windows)]
    for item in request.plans.iter().filter(|p| p.origin().is_none()) {
        storage::local(&base.join(&item.source_name))?;
    }
    let parent = dir
        .parent()
        .filter(|x| !x.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    ensure(dir.file_name().is_some(), "Target name missing")?;
    storage::directory(parent)?;
    let path = storage::canonical(parent)?;
    ensure(
        !path.starts_with(storage::canonical(base)?),
        "Output target is inside the source folder",
    )?;
    match storage::metadata(dir) {
        Ok(_) => return Err(io::Error::from(io::ErrorKind::AlreadyExists).into()),
        Err(Error::Io(e)) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    Budget::assess(request, raw, measure(&storage::local(parent)?), limit)
}

/// A preview is ephemeral. Do not copy its fields into a session index.
#[derive(Serialize)]
pub struct Preview {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collection: Option<super::scope::Scope>,
    #[serde(flatten)]
    budget: Budget,
    pub plan_sha256: String,
    pub items: Vec<PlannedFile>,
}

#[derive(Serialize)]
pub struct PlannedFile {
    pub impact: crate::impact::Impact,
    pub source_name: String,
    pub profile: String,
    pub size: usize,
}

impl Preview {
    pub(crate) fn shortage(&self) -> Option<String> {
        (!self.budget.sufficient()).then(|| self.budget.shortage_message())
    }
    pub fn detail(&self) -> String {
        self.budget.detail()
    }
    pub fn profile_costs(&self) -> impl Iterator<Item = String> + '_ {
        self.budget.lines()
    }
    pub fn breakdown(&self) -> (u64, u64, u64) {
        (
            self.budget.payload_bytes,
            self.budget.metadata_bytes,
            self.budget.margin_bytes,
        )
    }
}

pub(crate) fn preview_plan(
    base: &Path,
    plan: &Path,
    dir: &Path,
    limit: Option<u64>,
) -> Result<Preview> {
    let base = storage::local(base)?;
    let dir = storage::local(dir)?;
    let raw = storage::read(plan, LIMIT)?;
    let request = Request::parse(&raw)?;
    let budget = match check(&base, &request, raw.len(), &dir, limit) {
        Ok(b) => b,
        Err(Error::NoSpace(b)) => *b,
        Err(e) => return Err(e),
    };
    Ok(Preview {
        collection: request.scope()?,
        budget,
        plan_sha256: crate::hash(&raw),
        items: request
            .plans
            .into_iter()
            .map(|p| PlannedFile {
                impact: crate::impact::Impact::for_plan(&p),
                source_name: p.source_name,
                profile: p.profile,
                size: p.size,
            })
            .collect(),
    })
}

pub fn preview(base: &Path, plan: &Path, dir: &Path, limit: Option<u64>) -> Result<Budget> {
    let p = preview_plan(base, plan, dir, limit)?;
    if !p.budget.sufficient() {
        return Err(Error::NoSpace(Box::new(p.budget)));
    }
    Ok(p.budget)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan() -> String {
        let raw=br#"{"schema":"difiro.batch/1","plans":[{"case_id":"lab","session":"s","operator":"test","host":"lab","authority":"lab","source_id":"x","source_name":"x","size":65537,"profile":"PROFILE"}]}"#;
        std::str::from_utf8(raw)
            .unwrap()
            .replace("PROFILE", crate::modules::RAW)
    }
    #[test]
    fn checked_start_measures_again_before_creating_output() {
        use std::fs;
        let dir = std::env::temp_dir().join(format!(
            "difiro-budget-{}-{}",
            std::process::id(),
            crate::now().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        let base = dir.join("in");
        let file = dir.join("plan.json");
        let out = dir.join("out");
        fs::create_dir(&base).unwrap();
        fs::write(&file, plan()).unwrap();
        NEXT.set(Some(Ok(u64::MAX)));
        let p = preview_plan(&base, &file, &out, None).unwrap();
        assert!(p.shortage().is_none());
        let start =
            || super::super::collect_checked(&base, &file, &out, None, None, Some(&p.plan_sha256));
        NEXT.set(Some(Ok(p.budget.required_bytes - 1)));
        assert!(matches!(start(), Err(Error::NoSpace(_))));
        assert!(!out.exists());
        NEXT.set(Some(Err(io::ErrorKind::PermissionDenied.into())));
        assert!(matches!(start(), Err(Error::SpaceUnknown(_))));
        assert!(!out.exists());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn core10_sum_counts_empty_and_repeated_profiles_once_per_item() {
        let mut doc: serde_json::Value = serde_json::from_str(&plan()).unwrap();
        let mut empty = doc["plans"][0].clone();
        empty["size"] = 0.into();
        empty["source_id"] = "y".into();
        empty["source_name"] = "y".into();
        doc["plans"].as_array_mut().unwrap().push(empty);
        let raw = serde_json::to_vec(&doc).unwrap();
        let request = Request::parse(&raw).unwrap();
        let needed = raw.len() as u64 + 65537 + 851968 + 2949120;
        let assess = |disk, limit| Budget::assess(&request, raw.len(), Ok(disk), Some(limit));
        assert!(matches!(assess(needed - 1, needed), Err(Error::NoSpace(_))));
        assert!(matches!(assess(needed, needed - 1), Err(Error::NoSpace(_))));
        let mut b = assess(needed, needed).unwrap();
        assert_eq!(b.required_bytes, needed);
        let a = b.allocation.as_ref().unwrap();
        assert_eq!(a.profiles.len(), 1);
        assert_eq!(a.profiles[0].items, 2);
        assert_eq!(a.profiles[0].required_bytes, 65537 + 2 * 622592);
        assert!(b.consistent(&request, raw.len(), 238).is_err());
        b.allocation = None;
        assert!(b.consistent(&request, raw.len(), 239).is_err());
        b.consistent(&request, raw.len(), 238).unwrap();
    }
    fn trial(measured: io::Result<u64>, limit: Option<u64>) -> Result<Budget> {
        let raw = plan();
        Budget::assess(
            &Request::parse(raw.as_bytes()).unwrap(),
            raw.len(),
            measured,
            limit,
        )
    }
    #[test]
    fn exact_and_short() {
        let n = trial(Ok(u64::MAX), None).unwrap().required_bytes;
        assert!(trial(Ok(n), Some(n)).is_ok());
        assert!(matches!(trial(Ok(n - 1), None), Err(Error::NoSpace(_))));
        assert!(matches!(trial(Ok(n), Some(n - 1)), Err(Error::NoSpace(_))));
    }
    #[test]
    fn unavailable_is_not_zero() {
        assert!(matches!(
            trial(Err(io::ErrorKind::PermissionDenied.into()), None),
            Err(Error::SpaceUnknown(_))
        ));
        assert!(matches!(trial(Ok(0), None), Err(Error::NoSpace(_))));
    }
}
