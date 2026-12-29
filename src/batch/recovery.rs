//! CORE-09. Inventory of a closed, interrupted workspace. A snapshot is
//! deliberately not a Session and can never be registered or resumed.
use super::*;
use snapshot_report::measure;

#[derive(Serialize)]
pub struct Snapshot {
    schema: &'static str,
    scope: &'static str,
    plan_sha256: String,
    index_state: &'static str,
    index: Option<Stored>,
    originals: Option<Stored>,
    pub items: Vec<Item>,
}

#[derive(Serialize)]
pub struct Item {
    pub folder: String,
    id: String,
    profile: String,
    pub expected_bytes: usize,
    pub retained_bytes: Option<usize>,
    pub state: &'static str,
    files: Vec<Stored>,
}

fn index_state(raw: Option<&[u8]>) -> Result<&'static str> {
    match raw.map(serde_json::from_slice::<Index>) {
        None => Ok("missing"),
        Some(Err(e)) if e.is_eof() => Ok("unexpected_eof"),
        Some(Err(_)) => Ok("invalid"),
        Some(Ok(_)) => Err(Error::Invalid(
            "A readable index exists. Use the session check with an independent index checksum."
                .into(),
        )),
    }
}

fn inspect_item(path: &Path, plan: &Plan, files: &[Stored]) -> Result<&'static str> {
    let get = |name: &str| files.iter().find(|f| f.name == name);
    let Some(local) = get("plan.json") else {
        return Ok("missing_plan");
    };
    if local.sha256 != hash(&serde_json::to_vec_pretty(plan)?) {
        return Ok("invalid_plan");
    }
    if get("failure.json").is_some() {
        return Ok("failure_log_present");
    }
    let Some(copy) = get("source.bin") else {
        return Ok("missing_copy");
    };
    if copy.bytes < plan.size {
        return Ok("short_copy");
    }
    let Some(manifest) = get("manifest.json") else {
        return Ok("missing_manifest");
    };
    // This digest is local. Never promote it to an independent reference.
    match verify(path, &manifest.sha256) {
        Ok(r)
            if r.manifest.stream_sha256 == copy.sha256
                && r.manifest.plan_sha256 == local.sha256 =>
        {
            Ok("locally_consistent")
        }
        Ok(_) | Err(Error::Invalid(_)) => Ok("inconsistent"),
        Err(e) => Err(e),
    }
}

pub(crate) fn inspect(dir: &Path, anchor: &str) -> Result<Snapshot> {
    ensure(digest(anchor), "Independent plan SHA-256 required")?;
    #[cfg(windows)]
    let mut held = storage::Tree::hold(dir)?;
    let entries = names(dir, MAX_COUNT + 3)?;
    let plan = storage::read(&dir.join("batch.json"), LIMIT)?;
    ensure(hash(&plan) == anchor, "Plan checksum does not match")?;
    let request = Request::parse(&plan)?;
    let optional = |name: &str| {
        entries
            .iter()
            .any(|e| e == name)
            .then(|| storage::read(&dir.join(name), LIMIT))
            .transpose()
    };
    let raw = optional("index.json")?;
    let index_state = index_state(raw.as_deref())?;
    let originals = optional(crate::original::FILE)?;
    let mut items = Vec::new();
    let mut expected = BTreeSet::from([
        "batch.json".to_owned(),
        "index.json".into(),
        crate::original::FILE.into(),
    ]);
    for (i, p) in request.plans.iter().enumerate() {
        let folder = format!("item-{:04}", i + 1);
        expected.insert(folder.clone());
        let path = dir.join(&folder);
        let (state, files) = if entries.contains(&folder) {
            #[cfg(windows)]
            held.add(&path)?;
            let files = stored(&path, p)?;
            let state = inspect_item(&path, p, &files)?;
            (state, files)
        } else {
            ("missing_folder", Vec::new())
        };
        items.push(Item {
            folder,
            id: p.source_id.clone(),
            profile: p.profile.clone(),
            expected_bytes: p.size,
            retained_bytes: files
                .iter()
                .find(|f| f.name == "source.bin")
                .map(|f| f.bytes),
            state,
            files,
        });
    }
    ensure(
        entries.iter().all(|e| expected.contains(e)),
        "Foreign session element",
    )?;
    // Check the whole snapshot again, including items read before a large copy.
    for (row, p) in items.iter().zip(&request.plans) {
        if row.state != "missing_folder" {
            ensure(
                stored(&dir.join(&row.folder), p)? == row.files,
                "Files changed during the read",
            )?;
        }
    }
    ensure(
        storage::read(&dir.join("batch.json"), LIMIT)? == plan
            && optional("index.json")? == raw
            && optional(crate::original::FILE)? == originals
            && names(dir, MAX_COUNT + 3)? == entries,
        "Session changed during the read",
    )?;
    #[cfg(windows)]
    held.check()?;
    Ok(Snapshot {
        schema: "difiro.recovery/1",
        scope: "batch_incomplete",
        plan_sha256: anchor.into(),
        index_state,
        index: raw.as_deref().map(|b| measure("index.json", b)),
        originals: originals
            .as_deref()
            .map(|b| measure(crate::original::FILE, b)),
        items,
    })
}

impl Snapshot {
    pub fn summary(&self) -> String {
        use std::fmt::Write;
        let mut text = format!(
            "Session incomplete. Index state: {}.\nPlan SHA-256: {}\nA local match does not confirm origin or completeness.\n",
            self.index_state, self.plan_sha256
        );
        for row in &self.items {
            let count = row
                .retained_bytes
                .map_or_else(|| "none".into(), |n| n.to_string());
            writeln!(
                text,
                "{} · {} · {} · {}/{} B",
                row.folder, row.id, row.state, count, row.expected_bytes
            )
            .unwrap();
        }
        text
    }
}

impl snapshot_report::SnapshotReport for Snapshot {
    const TITLE: &'static str = "Session incomplete";
    const SCHEMA: &'static str = "difiro.recovery-report/1";
    const FIRST: usize = 238;
    fn summary(&self) -> String {
        self.summary()
    }
}

#[test]
fn core09_missing_short_and_invalid_index() {
    assert_eq!(index_state(None).unwrap(), "missing");
    for bytes in [b"".as_slice(), b"{", br#"{"schema":"difiro.batch/1","#] {
        assert_eq!(index_state(Some(bytes)).unwrap(), "unexpected_eof");
    }
    for bytes in [b"{}".as_slice(), b"null", b"bad"] {
        assert_eq!(index_state(Some(bytes)).unwrap(), "invalid");
    }
}
