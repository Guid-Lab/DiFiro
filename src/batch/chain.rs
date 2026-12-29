//! CHAIN-03. One immutable declaration for a complete session. An index
//! digest and a declaration record digest must be retained independently.
mod decision;
mod roles;
mod timing;
use super::*;
use snapshot_report::SnapshotReport;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Declaration {
    case_id: String,
    session: String,
    index_sha256: String,
    from: String,
    to: String,
    purpose: String,
    location: String,
    medium: String,
    occurred_unix_s: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Origin {
    version: String,
    program_sha256: String,
    recorded_unix_ns: u128,
    // Preserve the original UTF-8 bytes including whitespace.
    declaration_utf8: String,
}

#[derive(Serialize)]
struct Record {
    schema: &'static str,
    origin: Origin,
    declaration_sha256: String,
    event: Declaration,
    plan_sha256: String,
    originals_sha256: Option<String>,
    items: Vec<Row>,
}

#[derive(Serialize)]
pub struct History {
    pub record_sha256: String,
    session_scope: &'static str,
    state: &'static str,
    record: Record,
    entries: u8,
    holder: String,
    response_sha256: Option<String>,
    response: Option<decision::Decision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    roles: Option<roles::Comparison>,
    time: timing::Comparison,
    #[serde(skip)]
    pub(crate) retry: bool,
}

/// Only project records reconstructed by the session audit. No raw declarations
/// or paths from external input are needed by the timeline.
#[derive(Debug, Serialize)]
pub(crate) struct Handover {
    index_sha256: String,
    issue_sha256: String,
    response_sha256: Option<String>,
    state: &'static str,
    pub(crate) description: String,
    pub(crate) items: Vec<Anchor>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Anchor {
    pub(crate) source_id: String,
    pub(crate) folder: String,
    pub(crate) manifest_sha256: Option<String>,
    pub(crate) source_sha256: Option<String>,
    pub(crate) in_timeline: bool,
}

impl History {
    pub(crate) fn handover(self) -> Handover {
        Handover {
            description: self.summary(),
            index_sha256: self.record.event.index_sha256,
            issue_sha256: self.record_sha256,
            response_sha256: self.response_sha256,
            state: self.state,
            items: self
                .record
                .items
                .into_iter()
                .map(|row| {
                    let pin = |name| {
                        row.files
                            .iter()
                            .find(|f| f.name == name)
                            .map(|f| f.sha256.clone())
                    };
                    Anchor {
                        source_id: row.id,
                        folder: row.folder,
                        manifest_sha256: pin("manifest.json"),
                        source_sha256: pin("source.bin"),
                        in_timeline: false,
                    }
                })
                .collect(),
        }
    }

    fn pending(record: Record, record_sha256: String, session_scope: &'static str) -> Self {
        Self {
            record_sha256,
            session_scope,
            state: "pending",
            entries: 1,
            holder: record.event.from.clone(),
            record,
            response_sha256: None,
            response: None,
            roles: None,
            time: timing::Comparison::unreferenced(false),
            retry: false,
        }
    }
    pub fn description(&self) -> &'static str {
        match self.state {
            "accepted" => "receipt declared",
            "refused" => "receipt refused",
            _ => "awaiting receipt",
        }
    }
    pub(crate) fn status(&self) -> &'static str {
        match self.state {
            "accepted" => "handover_accepted",
            "refused" => "handover_refused",
            _ => "handover_pending",
        }
    }
    pub fn summary(&self) -> String {
        let e = &self.record.event;
        let files: usize = self.record.items.iter().map(|r| r.files.len()).sum();
        let response = match (&self.response, &self.response_sha256) {
            (Some(d), Some(sha)) => format!("{}\nResponse SHA-256 {sha}", d.detail()),
            _ => "No response in this folder.".into(),
        };
        let time = self.time.detail();
        let roles = self
            .roles
            .as_ref()
            .map(roles::Comparison::detail)
            .unwrap_or_default();
        format!(
            "Handover declaration · {}\nDeclared custodian · {} · entries {}\nCase {} · session {} · items {} · files in items {}\nFrom {} to {} · {} · {} · {}\nDeclared time (Unix seconds) {}\nSession check scope {}. Identity of the parties and time not independently confirmed.\nIndex SHA-256 {}\nEntry SHA-256 {}\n{response}{roles}{time}\nKeep the checksums independently of the session and entries.",
            self.description(),
            self.holder,
            self.entries,
            e.case_id,
            e.session,
            self.record.items.len(),
            files,
            e.from,
            e.to,
            e.purpose,
            e.location,
            e.medium,
            e.occurred_unix_s,
            self.session_scope,
            e.index_sha256,
            self.record_sha256
        )
    }
}
impl SnapshotReport for History {
    const TITLE: &'static str = "Session handover declaration";
    const SCHEMA: &'static str = "difiro.handover-report/3";
    const FIRST: usize = 243;
    fn summary(&self) -> String {
        self.summary()
    }
}

impl Origin {
    fn read(input: &Path) -> Result<Self> {
        Ok(Self {
            version: VERSION.into(),
            program_sha256: storage::program_hash()?,
            declaration_utf8: String::from_utf8(storage::read(input, crate::JSON_LIMIT)?)
                .map_err(|_| Error::Invalid("The declaration must be UTF-8".into()))?,
            recorded_unix_ns: now()?,
        })
    }
    fn bind(self, index: Index, sha: &str, operator: &str) -> Result<Record> {
        ensure(
            crate::lab_revision(&self.version)? >= 240
                && digest(&self.program_sha256)
                && self.declaration_utf8.len() <= crate::JSON_LIMIT,
            "Invalid declaration origin",
        )?;
        let event: Declaration = serde_json::from_str(&self.declaration_utf8)?;
        ensure(
            event.case_id == index.case_id
                && event.session == index.session
                && event.index_sha256 == sha
                && event.from == operator
                && event.from != event.to,
            "Case, session, index or handover parties do not match",
        )?;
        for s in [
            &event.from,
            &event.to,
            &event.purpose,
            &event.medium,
            &event.location,
        ] {
            ensure(crate::label(s) && s.trim() == s, "Invalid handover field")?;
        }
        let seconds = u128::from(event.occurred_unix_s);
        ensure(
            self.recorded_unix_ns >= index.finished_unix_ns
                && seconds > 0
                && (index.finished_unix_ns / 1_000_000_000..=self.recorded_unix_ns / 1_000_000_000)
                    .contains(&seconds),
            "Handover time outside the range of the session and the entry",
        )?;
        Ok(Record {
            schema: "difiro.handover/1",
            declaration_sha256: hash(self.declaration_utf8.as_bytes()),
            origin: self,
            event,
            plan_sha256: index.plan_sha256,
            originals_sha256: index.originals_sha256,
            items: index.items,
        })
    }
}

pub(crate) enum Action<'a> {
    Issue(&'a Path),
    Audit(&'a str, Option<&'a str>),
    Retry(&'a str, &'a Path),
    Respond(&'a str, &'a Path),
}

fn restore(bytes: &[u8], sha: &str) -> Result<Origin> {
    ensure(
        digest(sha) && hash(bytes) == sha,
        "Handover entry SHA-256 does not match",
    )?;
    // Only the origin is input. Regenerate every other field from the
    // declaration and the reviewed session, then compare the complete bytes.
    #[derive(Deserialize)]
    struct Header {
        origin: Origin,
    }
    Ok(serde_json::from_slice::<Header>(bytes)?.origin)
}

pub(crate) fn run(dir: &Path, sha: &str, path: &Path, action: Action<'_>) -> Result<History> {
    ensure(
        digest(sha)
            && path
                .file_name()
                .and_then(|p| p.to_str())
                .is_some_and(|p| p.ends_with(".chain.json") && p.len() > 11),
        "Index SHA-256 and a name.chain.json file required",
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
        "The entry must be outside the session",
    )?;
    let r = review(dir, sha)?;
    ensure(
        r.index.stop.is_none() && r.failed == 0 && r.interrupted == 0 && r.skipped == 0,
        "An incomplete session cannot be handed over",
    )?;
    let plan = storage::read(&dir.join("batch.json"), LIMIT)?;
    ensure(hash(&plan) == r.index.plan_sha256, "Session plan changed")?;
    let request = Request::parse(&plan)?;
    let origin = match action {
        Action::Issue(input) => Origin::read(input)?,
        Action::Retry(expected, _) | Action::Audit(expected, _) | Action::Respond(expected, _) => {
            restore(&storage::read(path, LIMIT)?, expected)?
        }
    };
    if let Action::Retry(_, input) = action {
        ensure(
            storage::read(input, crate::JSON_LIMIT)? == origin.declaration_utf8.as_bytes(),
            "Retry requires identical declaration bytes",
        )?;
    }
    let record = origin.bind(r.index, sha, &request.plans[0].operator)?;
    let raw = serde_json::to_vec(&record)?;
    ensure(raw.len() <= LIMIT, "Handover entry too large")?;
    let record_sha256 = hash(&raw);
    match action {
        Action::Issue(_) => {
            storage::write_new(path, &raw)?;
            storage::sync_dir(provenance::parent(path))?;
        }
        Action::Audit(expected, _) | Action::Retry(expected, _) | Action::Respond(expected, _) => {
            ensure(
                record_sha256 == expected,
                "Handover inventory or declaration does not match",
            )?
        }
    }
    ensure(storage::read(path, LIMIT)? == raw, "Handover entry changed")?;
    let mut history = History::pending(record, record_sha256, r.scope);
    history.retry = matches!(action, Action::Retry(..));
    history.resolve(path, action)?;
    ensure(
        storage::read(path, LIMIT)? == raw,
        "Handover changed during the response check",
    )?;
    #[cfg(windows)]
    {
        session.check()?;
        location.check()?;
    }
    Ok(history)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    pub(super) fn sample() -> (Index, Origin, String) {
        let row = |id| {
            json!({"id":format!("id-{id}"),"profile":"file-bytes-v1","folder":format!("item-{id:04}"),
            "files":[{"name":"source.bin","bytes":1,"sha256":hash(&[id])}],"error":null})
        };
        let index = json!({"schema":SCHEMA,"version":VERSION,"program_sha256":hash(b"p"),
            "plan_sha256":hash(b"plan"),"case_id":"c","session":"s","started_unix_ns":1,
            "finished_unix_ns":2_500_000_000u64,"items":[row(1),row(2)]});
        let raw = serde_json::to_vec(&index).unwrap();
        let sha = hash(&raw);
        let event = json!({"case_id":"c","session":"s","from":"lab","to":"B","index_sha256":sha,
            "purpose":"inspect","location":"lab","medium":"disk","occurred_unix_s":2});
        let origin = Origin {
            version: VERSION.into(),
            program_sha256: hash(b"p"),
            recorded_unix_ns: 3_000_000_000,
            declaration_utf8: format!(" {event}\r\n"),
        };
        (serde_json::from_slice(&raw).unwrap(), origin, sha)
    }

    #[test]
    fn chain03_reconstruct_exact_declaration_and_rows() {
        let (index, origin, sha) = sample();
        let original = origin.declaration_utf8.clone();
        let record = origin.bind(index, &sha, "lab").unwrap();
        assert_eq!(record.declaration_sha256, hash(original.as_bytes()));
        let raw = serde_json::to_vec(&record).unwrap();
        assert!(restore(&raw, &sha).is_err());
        let again = restore(&raw, &hash(&raw)).unwrap();
        assert_eq!(again.declaration_utf8, original);
        let (mut other, _, _) = sample();
        other.items[1].files[0].sha256 = hash(&[3]);
        let changed = again.bind(other, &sha, "lab").unwrap();
        assert_ne!(serde_json::to_vec(&changed).unwrap(), raw);
        let (index, _, _) = sample();
        let restored = restore(&raw, &hash(&raw))
            .unwrap()
            .bind(index, &sha, "lab")
            .unwrap();
        assert_eq!(serde_json::to_vec(&restored).unwrap(), raw);
    }

    #[test]
    fn chain03_wrong_binding_fields_and_times() {
        for (field, wrong) in [
            ("session", json!("S")),
            ("case_id", json!("other")),
            ("index_sha256", json!(hash(b"other"))),
            ("from", json!("other")),
            ("to", json!("lab")),
            ("to", json!(" B")),
            ("extra", json!(1)),
            ("purpose", json!("x\n")),
            ("location", json!("")),
            ("medium", json!(" ")),
            ("occurred_unix_s", json!(1)),
            ("occurred_unix_s", json!(4)),
        ] {
            let (index, mut origin, sha) = sample();
            let mut e: serde_json::Value = serde_json::from_str(&origin.declaration_utf8).unwrap();
            e[field] = wrong;
            origin.declaration_utf8 = e.to_string();
            assert!(origin.bind(index, &sha, "lab").is_err(), "{field}");
        }
        let (index, mut origin, sha) = sample();
        origin.recorded_unix_ns = 2_499_999_999;
        assert!(origin.bind(index, &sha, "lab").is_err());
    }
}
