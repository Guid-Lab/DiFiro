//! UI-28. Saves categories to a new session folder. Every category is read
//! again and stored as the report that the live view shows, with the original
//! files behind it and a manifest of SHA-256 checksums.
pub mod html;
pub mod originals;
pub mod place;
use crate::category::{self, Category};
use crate::grid::{Grid, Source};
use crate::{Error, Result, batch, digest, ensure, hash, storage};
use originals::Original;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

const LEGACY_SCHEMA: &str = "difiro.collection/1";
/// Without original files.
const REPORTS_SCHEMA: &str = "difiro.collection/2";
pub const SCHEMA: &str = "difiro.collection/3";
const PROFILE_FILE: &str = "categories.json";
const START: &str = "difiro.collection-start/1";
const RULES: &str = include_str!("../rules/collection/categories.json");
const INDEX: &str = "index.json";
const SESSION: &str = "session.json";
const REPORT: &str = "report.html";
/// One report or the index. Larger files are refused, not cut.
const MAX_FILE: usize = 512 << 20;
/// Collection does not start with less free space.
pub const MIN_FREE: u64 = 64 << 20;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleProfile {
    id: String,
    title: String,
    about: String,
    #[serde(default)]
    extends: Option<String>,
    add: Vec<String>,
    #[serde(default)]
    event_scope: Option<String>,
    #[serde(default)]
    planned: Vec<String>,
    #[serde(default)]
    originals: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rules {
    schema: String,
    revision: u32,
    default: String,
    profiles: Vec<RuleProfile>,
    administrator: Vec<String>,
    more_as_administrator: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Profile {
    pub id: String,
    pub title: String,
    pub about: String,
    pub default: bool,
    pub event_scope: Option<String>,
    pub planned: Vec<String>,
    /// Whether the original files are saved unless the operator decides otherwise.
    pub originals: bool,
    /// In the order of the window.
    pub categories: Vec<&'static str>,
}

fn rules() -> Result<Rules> {
    parse_rules(RULES.as_bytes())
}

fn parse_rules(data: &[u8]) -> Result<Rules> {
    let rules: Rules = serde_json::from_slice(data)?;
    ensure(
        rules.schema == "difiro.collection-categories/1",
        "Unknown schema of the collection profiles",
    )?;
    Ok(rules)
}

pub fn profile_title(id: &str) -> String {
    let known = profiles().unwrap_or_default();
    let found = known.into_iter().find(|p| p.id == id).map(|p| p.title);
    found.unwrap_or_else(|| "Custom selection".into())
}

/// Live categories, including those available only through a custom selection.
pub fn categories() -> impl Iterator<Item = &'static str> {
    category::CATEGORIES
        .iter()
        .map(|c| c.id)
        .filter(|id| category::readable(id) && !category::private(id))
}

pub fn profiles() -> Result<Vec<Profile>> {
    resolve(rules()?)
}

fn resolve(rules: Rules) -> Result<Vec<Profile>> {
    let mut done: Vec<Profile> = Vec::new();
    for p in rules.profiles {
        let mut ids: BTreeSet<String> = p.add.into_iter().collect();
        let mut planned = Vec::new();
        let mut originals = false;
        if let Some(base) = &p.extends {
            let base = done.iter().find(|d| d.id == *base);
            let base = base.ok_or_else(|| Error::Invalid("Unknown base profile".into()))?;
            planned.clone_from(&base.planned);
            originals = base.originals;
            ids.extend(base.categories.iter().map(|c| (*c).to_owned()));
        }
        planned.extend(p.planned);
        let event_scope = match p.id.as_str() {
            "quick" if rules.revision >= 2 => Some(crate::live::logs::TRIAGE),
            "incident" | "full" if rules.revision >= 3 => Some(crate::live::logs::REGISTERED),
            _ => None,
        };
        ensure(
            p.event_scope.as_deref() == event_scope
                && (p.event_scope.is_none() || ids.contains("events")),
            "Invalid event log scope",
        )?;
        let categories: Vec<_> = category::CATEGORIES
            .iter()
            .map(|c| c.id)
            .filter(|id| ids.contains(*id))
            .collect();
        ensure(
            categories.len() == ids.len(),
            "Unknown category in a profile",
        )?;
        done.push(Profile {
            default: p.id == rules.default,
            id: p.id,
            title: p.title,
            about: p.about,
            event_scope: p.event_scope,
            planned,
            originals: p.originals.unwrap_or(originals),
            categories,
        });
    }
    ensure(
        done.iter().filter(|p| p.default).count() == 1,
        "The collection profiles need one default",
    )?;
    Ok(done)
}

/// The rights that a category needs for a complete reading.
pub fn rights(id: &str) -> &'static str {
    let Ok(rules) = rules() else {
        return "Not checked";
    };
    let has = |list: &[String]| list.iter().any(|c| c == id);
    if has(&rules.administrator) {
        "Administrator"
    } else if has(&rules.more_as_administrator) {
        "Standard user, more as administrator"
    } else {
        "Standard user"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setup {
    pub case_id: String,
    pub operator: String,
    pub profile: String,
    pub categories: Vec<String>,
    /// The one folder, key or mail store to read of a category.
    pub scopes: BTreeMap<String, String>,
    /// Whether the files behind the categories are copied too.
    pub originals: bool,
    /// The session folder is made inside it.
    pub folder: PathBuf,
}

fn selection_problem(ids: &[String]) -> Option<&'static str> {
    if ids.is_empty() {
        return Some("Select at least one category.");
    }
    let mut seen = BTreeSet::new();
    if ids.iter().any(|id| !seen.insert(id)) {
        return Some("A category was selected more than once.");
    }
    None
}

impl Setup {
    /// Everything filled in. A person has to change nothing.
    pub fn suggested() -> Result<Self> {
        let profile = profiles()?.into_iter().find(|p| p.default);
        let profile = profile.ok_or_else(|| Error::Invalid("no default profile".into()))?;
        let ready = |id: &&str| category::readable(id);
        let ids = profile.categories.iter().filter(|id| ready(id));
        Ok(Self {
            case_id: place::case_id(),
            operator: place::operator(),
            categories: ids.map(|id| (*id).to_owned()).collect(),
            originals: profile.originals,
            profile: profile.id,
            scopes: BTreeMap::new(),
            folder: place::places()
                .into_iter()
                .next()
                .map(|p| p.folder)
                .unwrap_or_default(),
        })
    }

    /// The first thing that keeps the collection from starting.
    pub fn problem(&self) -> Option<&'static str> {
        if !crate::label(&self.case_id) {
            return Some("Enter a case.");
        }
        if !crate::label(&self.operator) {
            return Some("Enter an operator.");
        }
        if let Some(problem) = selection_problem(&self.categories) {
            return Some(problem);
        }
        if self.categories.iter().any(|id| category::private(id)) {
            return Some("Text from the memory of a program is never saved as evidence.");
        }
        if !self
            .categories
            .iter()
            .all(|id| categories().any(|c| c == id))
        {
            return Some("A selected category cannot be collected.");
        }
        let whole =
            |(id, scope): (&String, &String)| self.categories.contains(id) && !scope.is_empty();
        if !self.scopes.iter().all(whole) {
            return Some("A place was given for a category that is not selected.");
        }
        if !self.scopes.keys().all(|id| category::has_places(id)) {
            return Some("A selected category cannot be limited to a place.");
        }
        if ["handlesearch", "contentsearch"]
            .iter()
            .any(|id| self.categories.iter().any(|c| c == id) && !self.scopes.contains_key(*id))
        {
            return Some("Set the search in Scan first, then choose Save as evidence.");
        }
        if !self.folder.is_absolute() {
            return Some("Choose a folder with its full path.");
        }
        if self.folder.to_string_lossy().starts_with(r"\\") {
            return Some("Choose a folder on a drive of this computer.");
        }
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    Collected,
    #[serde(rename = "Partial result")]
    Partial,
    #[serde(rename = "Read failed")]
    Failed,
    #[serde(rename = "Not collected")]
    NotCollected,
}

impl State {
    pub fn title(self) -> &'static str {
        match self {
            Self::Collected => "Collected",
            Self::Partial => "Partial result",
            Self::Failed => "Read failed",
            Self::NotCollected => "Not collected",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    pub category: String,
    pub state: State,
    /// What was not read, or why nothing was read.
    pub detail: String,
    pub started_utc: Option<String>,
    pub finished_utc: Option<String>,
    pub file: Option<File>,
}

/// The facts known before the first reading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    pub schema: String,
    pub case_id: String,
    pub operator: String,
    pub session: String,
    pub computer: String,
    pub rights: String,
    pub profile: String,
    pub profile_revision: u32,
    pub profile_sha256: String,
    pub categories: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scopes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub planned: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub originals: bool,
    pub started_utc: String,
    pub program_version: String,
    pub program_sha256: String,
}

impl Start {
    /// The category with its place, as the readers take it.
    fn address(&self, id: &str) -> String {
        match self.scopes.get(id) {
            Some(scope) => format!("{id}:{scope}"),
            None => id.to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Index {
    pub schema: String,
    pub case_id: String,
    pub session: String,
    pub started_utc: String,
    pub finished_utc: String,
    pub stopped: bool,
    pub items: Vec<Item>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub originals: Vec<Original>,
    /// The start record, the report and, since version 2, the collection rules.
    pub files: Vec<File>,
}

impl Index {
    /// Whether nothing is missing.
    pub fn whole(&self, start: &Start) -> bool {
        let originals = self.originals.iter().map(|o| o.state);
        let mut states = self.items.iter().map(|i| i.state).chain(originals);
        start.planned.is_empty() && states.all(|s| s == State::Collected)
    }
}

/// Progress of a collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Folder(PathBuf),
    Listing(String),
    Copying(String, String, usize, usize),
    Bytes(usize, usize),
    Missing(String, usize),
    Reading(String),
    Writing(String),
    Saving,
    Verifying(usize, usize),
    Done(Item),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Outcome {
    pub state: &'static str,
    pub folder: PathBuf,
    /// Checksum of `index.json`. It also stands in a file beside the folder.
    pub manifest_sha256: String,
    pub checksum_file: PathBuf,
    pub index: Index,
}

/// Reads the station now.
pub fn collect(
    setup: &Setup,
    stop: &AtomicBool,
    progress: &mut dyn FnMut(Step),
) -> Result<Outcome> {
    let read = &crate::interface::live_report;
    collect_with(setup, stop, progress, read, &originals::list)
}

fn save(dir: &Path, name: &str, data: &[u8]) -> Result<File> {
    ensure(data.len() <= MAX_FILE, "The report is larger than 512 MiB")?;
    let path = dir.join(name);
    storage::write_new(&path, data)?;
    let (bytes, sha256) = storage::fingerprint(&path, MAX_FILE)?;
    ensure(
        bytes == data.len() && sha256 == hash(data),
        "The saved file differs from the reading",
    )?;
    Ok(File {
        name: name.to_owned(),
        bytes: bytes as u64,
        sha256,
    })
}

fn report_status(id: &str, report: &Value) -> Result<(State, String)> {
    let schema = format!("difiro.live-{id}/1");
    ensure(
        report["schema"] == schema,
        &format!("Expected {schema} in reports/{id}.json"),
    )?;
    let unread = report["unread"].as_array();
    if crate::live::page::find(id).is_some() {
        ensure(
            unread.is_some_and(|sources| {
                let state = if sources.is_empty() { "ok" } else { "partial" };
                report["state"] == state
                    && sources.iter().all(|source| {
                        ["table", "source", "error"]
                            .iter()
                            .all(|key| source[*key].is_string())
                    })
            }),
            &format!("Invalid state or unread sources in reports/{id}.json"),
        )?;
    }
    let list = unread.map_or(0, Vec::len);
    let limits = unread.map_or(0, |all| {
        all.iter()
            .filter(|u| crate::live::reading::is_row_limit(u))
            .count()
    });
    let detail = match (list - limits, report["state"].as_str()) {
        (0, _) if limits > 0 => return Ok((State::Partial, "Row limit reached".into())),
        (0, Some("ok")) => return Ok((State::Collected, String::new())),
        (0, _) => "Some values could not be read".into(),
        (1, _) => "1 source could not be read".into(),
        (n, _) => format!("{n} sources could not be read"),
    };
    let detail = if limits > 0 {
        format!("Row limit reached. {detail}")
    } else {
        detail
    };
    Ok((State::Partial, detail))
}

type Reader<'a> = &'a dyn Fn(&str) -> Result<Value>;
type Lister<'a> = &'a dyn Fn(&str) -> originals::Listing;

fn apply_profile(
    rules: Rules,
    id: &str,
    categories: &[String],
    scopes: &mut BTreeMap<String, String>,
) -> Result<Vec<String>> {
    if rules.revision >= 7 {
        for name in categories.iter().filter(|name| {
            matches!(
                name.as_str(),
                "handlesearch"
                    | "contentsearch"
                    | "memorycheck"
                    | "yaramemory"
                    | "filemeta"
                    | "yara"
                    | "carved"
            )
        }) {
            ensure(
                scopes.get(name).is_some_and(|s| !s.trim().is_empty()),
                "Missing scan scope",
            )?;
        }
    }
    if id == "custom" {
        return Ok(Vec::new());
    }
    let profile = resolve(rules)?
        .into_iter()
        .find(|p| p.id == id)
        .ok_or_else(|| Error::Invalid("Unknown collection profile".into()))?;
    ensure(
        profile
            .categories
            .iter()
            .copied()
            .filter(|id| category::readable(id))
            .eq(categories.iter().map(String::as_str)),
        "Categories do not match the selected profile",
    )?;
    if let Some(scope) = profile.event_scope {
        let selected = scopes
            .entry("events".into())
            .or_insert_with(|| scope.clone());
        if scope == crate::live::logs::REGISTERED {
            ensure(
                selected == &scope,
                "Use a custom selection for a single event log",
            )?;
        } else {
            ensure(
                matches!(
                    selected.as_str(),
                    crate::live::logs::TRIAGE | "Security" | "System"
                ),
                "Quick triage only reads Security and System events",
            )?;
        }
    }
    Ok(profile.planned)
}

fn scan_defaults(ids: &[String], scopes: &mut BTreeMap<String, String>) -> Result<()> {
    use crate::live::{disk::content, file, memcheck};
    let fixed = std::cell::OnceCell::new();
    let system = file::system_root()
        .to_string_lossy()
        .chars()
        .next()
        .filter(char::is_ascii_alphabetic)
        .unwrap_or('C')
        .to_ascii_uppercase();
    for id in ids {
        if scopes.contains_key(id) {
            continue;
        }
        let scope = match id.as_str() {
            "memorycheck" => memcheck::EVERY.to_owned(),
            "yaramemory" => format!("{}|{}", content::SHIPPED, memcheck::EVERY),
            "filemeta" | "yara" => {
                let roots = fixed.get_or_init(content::fixed_drives);
                if id == "filemeta" {
                    roots.clone()
                } else {
                    format!("{}|{roots}", content::SHIPPED)
                }
            }
            "carved" => format!("|{system}:|free|0"),
            "handlesearch" | "contentsearch" => {
                return Err(Error::Invalid(
                    "A search needs a name, text or bytes. Choose it in Scan first.".into(),
                ));
            }
            _ => continue,
        };
        scopes.insert(id.clone(), scope);
    }
    Ok(())
}

fn session_timeline(dir: &Path, items: &[Item]) -> Result<Value> {
    crate::live::analysis::saved_timeline(|id| {
        let file = items
            .iter()
            .find(|i| i.category == id)
            .and_then(|i| i.file.as_ref())
            .ok_or_else(|| Error::Invalid(format!("{id} was not collected")))?;
        let name = format!("reports/{id}.json");
        ensure(file.name == name, "Incorrect timeline source")?;
        let data = storage::read(&dir.join(&name), MAX_FILE)?;
        ensure(
            file.bytes == data.len() as u64 && file.sha256 == hash(&data),
            "Timeline source changed",
        )?;
        Ok(serde_json::from_slice(&data)?)
    })
}

fn collect_with(
    setup: &Setup,
    stop: &AtomicBool,
    progress: &mut dyn FnMut(Step),
    read: Reader<'_>,
    list: Lister<'_>,
) -> Result<Outcome> {
    if let Some(problem) = setup.problem() {
        return Err(Error::Invalid(problem.into()));
    }
    let definition = rules()?;
    let revision = definition.revision;
    let mut scopes = setup.scopes.clone();
    scan_defaults(&setup.categories, &mut scopes)?;
    let planned = apply_profile(definition, &setup.profile, &setup.categories, &mut scopes)?;
    fs::create_dir_all(&setup.folder)?;
    let folder = setup.folder.clone();
    storage::directory(&folder)?;
    if let Ok(free) = difiro_disk_space::available(&folder) {
        ensure(free >= MIN_FREE, "The folder has less than 64 MB free.")?;
    }
    let started = place::now();
    let (name, dir) = place::session(&folder, &started)?;
    progress(Step::Folder(dir.clone()));
    let start = Start {
        schema: START.into(),
        case_id: setup.case_id.clone(),
        operator: setup.operator.clone(),
        session: name.clone(),
        computer: category::computer(),
        rights: place::rights().into(),
        profile: setup.profile.clone(),
        profile_revision: revision,
        profile_sha256: hash(RULES.as_bytes()),
        categories: setup.categories.clone(),
        scopes,
        planned,
        originals: setup.originals,
        started_utc: started.clone(),
        program_version: crate::VERSION.into(),
        program_sha256: storage::program_hash()?,
    };
    let mut files = vec![save(&dir, SESSION, &serde_json::to_vec_pretty(&start)?)?];
    storage::new_dir(&dir.join("reports"))?;
    let mut items = Vec::new();
    let mut page = html::Page::new(&start);
    let mut copier = originals::Copier::new(&dir, stop);
    for id in &setup.categories {
        let mut item = Item {
            category: id.clone(),
            state: State::NotCollected,
            detail: originals::STOPPED.into(),
            started_utc: None,
            finished_utc: None,
            file: None,
        };
        let address = start.address(id);
        if start.originals && !stop.load(Ordering::Relaxed) {
            progress(Step::Listing(id.clone()));
            let before = copier.all.len();
            copier.take(id, list(&address), &mut |file, at, total, bytes| {
                if bytes {
                    progress(Step::Bytes(at, total));
                    return;
                }
                progress(Step::Copying(id.clone(), file.to_owned(), at, total));
            });
            let missing = copier.all[before..]
                .iter()
                .filter(|o| o.file.is_none())
                .count();
            if missing > 0 {
                progress(Step::Missing(id.clone(), missing));
            }
        }
        if !stop.load(Ordering::Relaxed) {
            progress(Step::Reading(id.clone()));
            item.started_utc = Some(place::now());
            let result = if id == "timeline"
                && start.categories.iter().any(|id| id == "system")
                && start.categories.last() == Some(id)
            {
                session_timeline(&dir, &items)
            } else {
                crate::live::scan::excluding(&dir, || copier.read(|| read(&address)))
            };
            match result {
                Ok(report) => {
                    progress(Step::Writing(id.clone()));
                    (item.state, item.detail) = report_status(id, &report)?;
                    let data = serde_json::to_vec(&report)?;
                    item.file = Some(save(&dir, &format!("reports/{id}.json"), &data)?);
                    page.category(id, &grids(&start, &address, &report)?);
                }
                Err(e) => {
                    item.state = State::Failed;
                    item.detail = e.to_string();
                }
            }
            item.finished_utc = Some(place::now());
        }
        progress(Step::Done(item.clone()));
        items.push(item);
    }
    progress(Step::Saving);
    let stopped = items.iter().any(|i| i.state == State::NotCollected);
    let finished_utc = place::now();
    let originals = copier.all;
    originals::sync(&dir, &originals)?;
    let html = page.finish(&items, &originals, &finished_utc, stopped);
    files.push(save(&dir, REPORT, html.as_bytes())?);
    files.push(save(&dir, PROFILE_FILE, RULES.as_bytes())?);
    storage::sync_dir(&dir.join("reports"))?;
    let index = Index {
        schema: SCHEMA.into(),
        case_id: start.case_id.clone(),
        session: name.clone(),
        started_utc: started,
        finished_utc,
        stopped,
        items,
        originals,
        files,
    };
    let manifest = save(&dir, INDEX, &serde_json::to_vec_pretty(&index)?)?.sha256;
    storage::sync_dir(&dir)?;
    let line = format!("{manifest}  {name}/{INDEX}\n");
    let checksum = save(&folder, &format!("{name}.sha256"), line.as_bytes())?.name;
    // The session counts as saved only after a second, independent reading.
    review_with(&dir, &manifest, &mut |n, total| {
        progress(Step::Verifying(n, total))
    })?;
    let whole = index.whole(&start);
    Ok(Outcome {
        state: if whole { "ok" } else { "partial" },
        checksum_file: folder.join(checksum),
        folder: dir,
        manifest_sha256: manifest,
        index,
    })
}

fn grids(start: &Start, id: &str, report: &Value) -> Result<Vec<Grid>> {
    let source = Source::Session {
        case_id: start.case_id.clone(),
        session: start.session.clone(),
        collected_utc: ["read_finished_utc", "finished_utc"]
            .iter()
            .find_map(|k| report[*k].as_str())
            .unwrap_or(&start.started_utc)
            .trim_end_matches(" UTC")
            .to_owned(),
    };
    crate::interface::report_grids(id, report, &source)
        .ok_or_else(|| Error::Invalid(format!("Unknown category: {id}")))
}

/// A session whose every file was read and compared with the manifest.
#[derive(Debug)]
pub struct Session {
    pub start: Start,
    pub index: Index,
    pub pages: Vec<(&'static Category, Vec<Grid>)>,
}

/// Whether the folder holds a session of this kind. Nothing is checked.
pub fn is_session(dir: &Path) -> bool {
    storage::read(&dir.join(INDEX), MAX_FILE)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .is_some_and(|v| {
            let known = [SCHEMA, REPORTS_SCHEMA, LEGACY_SCHEMA];
            known.iter().any(|s| v["schema"] == **s)
        })
}

/// `folders` are the folders of the original files.
fn listed(
    dir: &Path,
    under: &str,
    folders: &BTreeSet<String>,
    found: &mut BTreeSet<String>,
) -> Result<()> {
    // Joining an empty name adds a separator that the path check refuses.
    let place = match under {
        "" => dir.to_path_buf(),
        _ => dir.join(under),
    };
    for entry in storage::entries(&place)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let name = match under {
            "" => name,
            _ => format!("{under}/{name}"),
        };
        let inside = name == "reports" || folders.contains(&name);
        if inside {
            storage::directory(&dir.join(&name))?;
            listed(dir, &name, folders, found)?;
        } else {
            found.insert(name);
        }
    }
    Ok(())
}

/// Checks every file against the manifest and the manifest against `anchor`.
pub fn review(dir: &Path, anchor: &str) -> Result<Session> {
    review_with(dir, anchor, &mut |_, _| {})
}

fn review_with(
    dir: &Path,
    anchor: &str,
    progress: &mut dyn FnMut(usize, usize),
) -> Result<Session> {
    let anchor = anchor.trim().to_ascii_lowercase();
    ensure(
        digest(&anchor),
        "Enter the 64 characters of the SHA-256 checksum.",
    )?;
    storage::directory(dir)?;
    let raw = storage::read(&dir.join(INDEX), MAX_FILE)?;
    ensure(
        hash(&raw) == anchor,
        "The checksum does not match this session. index.json was changed, or the checksum belongs to another session.",
    )?;
    let index: Index = serde_json::from_slice(&raw)?;
    let (first, report, profile) = match (index.schema.as_str(), &index.files[..]) {
        (SCHEMA | REPORTS_SCHEMA, [first, report, profile]) => (first, report, Some(profile)),
        (LEGACY_SCHEMA, [first, report]) => (first, report, None),
        (SCHEMA | REPORTS_SCHEMA | LEGACY_SCHEMA, _) => {
            return Err(Error::Invalid(
                "The manifest does not list its files".into(),
            ));
        }
        _ => return Err(Error::Invalid("Unknown schema of the session".into())),
    };
    let total = index.files.len()
        + index.items.iter().filter(|i| i.file.is_some()).count()
        + index.originals.iter().filter(|o| o.file.is_some()).count();
    let mut checked = 0;
    progress(checked, total);
    let mut expected = BTreeSet::from([INDEX.to_owned()]);
    let mut check = |file: &File, name: &str| -> Result<Vec<u8>> {
        ensure(file.name == name, "Unexpected file name in the manifest")?;
        ensure(expected.insert(name.to_owned()), "A file is listed twice")?;
        let data = storage::read(&dir.join(name), MAX_FILE)
            .map_err(|e| Error::Invalid(format!("{name} could not be read: {e}")))?;
        let same = data.len() as u64 == file.bytes && hash(&data) == file.sha256;
        ensure(same, &format!("{name} was changed after the collection."))?;
        checked += 1;
        progress(checked, total);
        Ok(data)
    };
    let start: Start = serde_json::from_slice(&check(first, SESSION)?)?;
    if let Some(problem) = selection_problem(&start.categories) {
        return Err(Error::Invalid(problem.into()));
    }
    check(report, REPORT)?;
    if let Some(profile) = profile {
        let saved = parse_rules(&check(profile, PROFILE_FILE)?)?;
        ensure(
            profile.sha256 == start.profile_sha256 && saved.revision == start.profile_revision,
            "The saved profile rules do not match the start record",
        )?;
        if saved.revision >= 2 {
            let mut scopes = start.scopes.clone();
            let planned = apply_profile(saved, &start.profile, &start.categories, &mut scopes)?;
            ensure(
                scopes == start.scopes && planned == start.planned,
                "The saved profile scope does not match the start record",
            )?;
        }
    }
    ensure(
        start.schema == START
            && start.case_id == index.case_id
            && start.session == index.session
            && start.started_utc == index.started_utc
            && start
                .categories
                .iter()
                .eq(index.items.iter().map(|i| &i.category)),
        "The start record does not match the manifest",
    )?;
    ensure(
        index.stopped == index.items.iter().any(|i| i.state == State::NotCollected),
        "The stop flag does not match the categories in the manifest",
    )?;
    ensure(
        index.schema == SCHEMA || (!start.originals && index.originals.is_empty()),
        "This version of the session has no original files",
    )?;
    originals::check(
        &index.originals,
        start.originals,
        &start.categories,
        index.stopped,
    )?;
    let mut pages = Vec::new();
    for item in &index.items {
        let saved = matches!(item.state, State::Collected | State::Partial);
        ensure(
            saved == item.file.is_some() && batch::portable(&item.category),
            "The state of a category does not match its files",
        )?;
        let Some(file) = &item.file else { continue };
        let data = check(file, &format!("reports/{}.json", item.category))?;
        let report = serde_json::from_slice(&data)?;
        let (state, detail) = report_status(&item.category, &report)?;
        ensure(
            item.state == state && item.detail == detail,
            &format!(
                "The manifest entry for {} does not match its report",
                item.category
            ),
        )?;
        // A category of a later program version is checked but not shown.
        if let Some(c) = category::find(&item.category) {
            pages.push((c, grids(&start, &start.address(c.id), &report)?));
        }
    }
    // The copies can be larger than the memory, they are read in parts.
    for file in index.originals.iter().filter_map(|o| o.file.as_ref()) {
        let name = &file.name;
        ensure(expected.insert(name.clone()), "A file is listed twice")?;
        let (bytes, sha256) = storage::fingerprint(&dir.join(name), usize::MAX)
            .map_err(|e| Error::Invalid(format!("{name} could not be read: {e}")))?;
        let same = bytes as u64 == file.bytes && sha256 == file.sha256;
        ensure(same, &format!("{name} was changed after the collection."))?;
        checked += 1;
        progress(checked, total);
    }
    let names = index.originals.iter().filter_map(|o| o.file.as_ref());
    let folders = originals::folders_of(names.map(|f| &*f.name));
    let mut found = BTreeSet::new();
    listed(dir, "", &folders, &mut found)?;
    if let Some(extra) = found.difference(&expected).next() {
        return Err(Error::Invalid(format!(
            "{extra} is not part of the collection."
        )));
    }
    Ok(Session {
        start,
        index,
        pages,
    })
}

impl Session {
    /// "system" is the first table of a category, "system/volumes" a further one.
    pub fn grid(&self, id: &str) -> Option<Grid> {
        let (name, table) = id.split_once('/').unwrap_or((id, ""));
        let (_, grids) = self.pages.iter().find(|(c, _)| c.id == name)?;
        let hit = |g: &&Grid| table.is_empty() || g.id == table;
        grids.iter().find(hit).cloned()
    }
}

/// The checksum saved beside a session folder, with the file that holds it.
/// It helps with typing. It proves nothing when both were changed.
pub fn saved_checksum(dir: &Path) -> Option<(String, PathBuf)> {
    let name = dir.file_name()?.to_string_lossy().into_owned();
    let path = dir.with_file_name(format!("{name}.sha256"));
    let text = String::from_utf8(storage::read(&path, 4096).ok()?).ok()?;
    let word = text.split_whitespace().next()?.to_ascii_lowercase();
    digest(&word).then_some((word, path))
}

#[cfg(test)]
mod tests;
