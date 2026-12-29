//! CORE-08. A single immutable entry per session, kept outside the package.
//! Its digest must be retained independently by the operator. No signature.
use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    schema: String,
    case_id: String,
    session: String,
    index_sha256: String,
    plan_sha256: String,
    items: usize,
}

impl Entry {
    fn encode(r: &Session) -> Result<Vec<u8>> {
        ensure(
            r.index.stop.is_none() && r.failed == 0 && r.interrupted == 0 && r.skipped == 0,
            "An incomplete session cannot be registered",
        )?;
        let entry = Self {
            schema: "difiro.session-reference/1".into(),
            case_id: r.index.case_id.clone(),
            session: r.index.session.clone(),
            index_sha256: r.manifest_sha256.clone(),
            plan_sha256: r.index.plan_sha256.clone(),
            items: r.index.items.len(),
        };
        Ok(serde_json::to_vec(&entry)?)
    }

    fn decode(raw: &[u8], expected: &str) -> Result<Self> {
        ensure(
            digest(expected) && hash(raw) == expected,
            "Registry entry SHA-256 does not match",
        )?;
        let entry: Self = serde_json::from_slice(raw)?;
        ensure(
            entry.schema == "difiro.session-reference/1"
                && digest(&entry.index_sha256)
                && digest(&entry.plan_sha256)
                && (1..=MAX_COUNT).contains(&entry.items)
                && serde_json::to_vec(&entry)? == raw,
            "Invalid session registry entry",
        )?;
        Ok(entry)
    }
}

enum Action<'a> {
    Create(&'a str),
    Check(&'a str),
}

pub(crate) fn register(dir: &Path, index: &str, path: &Path) -> Result<Session> {
    ensure(digest(index), "Independent index SHA-256 required")?;
    external(dir, path, Action::Create(index))
}

pub(crate) fn review_with_entry(dir: &Path, anchor: &str) -> Result<Session> {
    match anchor.split_once('@') {
        None => review(dir, anchor),
        Some((sha, file)) => {
            ensure(digest(sha), "Independent registry entry SHA-256 required")?;
            external(dir, Path::new(file), Action::Check(sha))
        }
    }
}

fn external(dir: &Path, path: &Path, action: Action<'_>) -> Result<Session> {
    ensure(
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|s| s.ends_with(".ref.json") && s.len() > 9),
        "A name.ref.json file is required",
    )?;
    #[cfg(windows)]
    let (session, location) = {
        let session = storage::Tree::hold(dir)?;
        let location = storage::Tree::parent(path)?;
        location.require_outside(&session)?;
        (session, location)
    };
    ensure(
        !storage::canonical(provenance::parent(path))?.starts_with(storage::canonical(dir)?),
        "The registry must be outside the session",
    )?;

    let (mut r, sha) = match action {
        Action::Create(index) => {
            let r = review(dir, index)?;
            let raw = Entry::encode(&r)?;
            storage::write_new(path, &raw)?;
            storage::sync_dir(provenance::parent(path))?;
            (r, hash(&raw))
        }
        Action::Check(expected) => {
            let raw = storage::read(path, 8192)?;
            let entry = Entry::decode(&raw, expected)?;
            let r = review(dir, &entry.index_sha256)?;
            ensure(
                Entry::encode(&r)? == raw,
                "The registry entry does not match the session",
            )?;
            (r, expected.to_owned())
        }
    };
    ensure(
        hash(&storage::read(path, 8192)?) == sha,
        "Registry entry changed",
    )?;
    #[cfg(windows)]
    {
        session.check()?;
        location.check()?;
    }
    r.reference_sha256 = Some(sha);
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn core08_strict_entry_and_external_digest() {
        let entry = Entry {
            schema: "difiro.session-reference/1".into(),
            case_id: "lab".into(),
            session: "s".into(),
            index_sha256: hash(b"index"),
            plan_sha256: hash(b"plan"),
            items: 2,
        };
        let raw = serde_json::to_vec(&entry).unwrap();
        assert_eq!(Entry::decode(&raw, &hash(&raw)).unwrap().items, 2);
        assert!(Entry::decode(&raw, &hash(b"wrong")).is_err());
        let json = String::from_utf8(raw).unwrap();
        for bad in [
            format!("{json} "),
            json.replace("/1", "/2"),
            json.replace(":\"s\"", ":\"s\",\"other\":1"),
            json.replace(":\"s\"", ":\"s\",\"session\":\"s\""),
            json.replace(":2}", ":0}"),
            json.replace(":2}", ":33}"),
            json.replace(&entry.index_sha256, "wrong"),
            json.replace(&entry.plan_sha256, ""),
        ] {
            assert_ne!(bad, json);
            assert!(Entry::decode(bad.as_bytes(), &hash(bad.as_bytes())).is_err());
        }
    }
}
