//! Rule sets that the examiner keeps: added from a file, a folder or a ZIP,
//! with every version kept as it came. The sets of the program are in
//! `shipped`, their newer versions in `update`.
mod shipped;
mod update;

use super::source::{PART, Source};
use super::{facts, walk, zip};
use crate::evtx::crc32;
use crate::grid::spec::{self, Spec};
use crate::indicators;
use crate::live::page::{Tab, tab};
use crate::live::reading::{Reading, io};
use crate::signatures;
use crate::yara::{LONGEST, Rules, named};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};

pub use shipped::{SHIPPED, asked, has};
pub use update::{SOURCE, Updated, automatic, daily, set_automatic, state, update};

type Told<T> = std::result::Result<T, String>;

/// Describes one version of a set, in the package and in the store.
pub const MANIFEST: &str = "ruleset.json";
const STATE: &str = "versions.json";
const MANIFEST_SCHEMA: &str = "difiro.ruleset/1";
const STATE_SCHEMA: &str = "difiro.ruleset-versions/1";
const MOST_FILES: usize = 5_000;
const LONGEST_PATH: usize = 150;

pub const SETS: &[Tab] = &[
    tab(Spec {
        id: "rulesets",
        title: "Rule Sets",
        rows: "/tables/rulesets",
        key: &["/id"],
        fields: &[
            spec::text("Title", 240, "/title"),
            spec::text("Id", 160, "/id"),
            spec::text("Version", 120, "/version"),
            spec::text("State", 260, "/state"),
            spec::number("Rules", 70, "/rules"),
            spec::number("Signatures", 90, "/signatures"),
            spec::number("Files", 60, "/files"),
            spec::number("Versions", 70, "/versions"),
            spec::text("Date", 110, "/date"),
            spec::text("Source", 260, "/source"),
            spec::text("License", 140, "/license"),
            spec::text("Kept in", 420, "/folder"),
        ],
        sort: None,
    }),
    tab(Spec {
        id: "rulesetversions",
        title: "Versions",
        rows: "/tables/rulesetversions",
        key: &["/id", "/version"],
        fields: &[
            spec::text("Title", 240, "/title"),
            spec::text("Id", 160, "/id"),
            spec::text("Version", 120, "/version"),
            spec::yes("In use", 60, "/used"),
            spec::text("State", 260, "/state"),
            spec::text("Added", 164, "/added"),
            spec::text("Added from", 260, "/from"),
            spec::text("Package SHA-256", 460, "/package_sha256"),
            spec::text("Manifest SHA-256", 460, "/manifest_sha256"),
            spec::text("Kept in", 420, "/folder"),
        ],
        sort: None,
    }),
    tab(Spec {
        id: "rulesetfiles",
        title: "Files",
        rows: "/tables/rulesetfiles",
        key: &["/path"],
        fields: &[
            spec::text("Name", 220, "/name"),
            spec::text("Id", 160, "/id"),
            spec::text("Version", 120, "/version"),
            spec::number("Rules", 70, "/rules"),
            spec::number("Signatures", 90, "/signatures"),
            spec::text("State", 360, "/state"),
            spec::size("Size", 90, "/size"),
            spec::text("SHA-256", 460, "/sha256"),
            spec::text("Path", 420, "/path"),
        ],
        sort: None,
    }),
];

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    path: String,
    bytes: u64,
    sha256: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    id: String,
    title: String,
    version: String,
    #[serde(default)]
    date: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    license: String,
    files: Vec<Item>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Added {
    version: String,
    added: String,
    from: String,
    package_sha256: String,
    manifest_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct State {
    schema: String,
    active: String,
    versions: Vec<Added>,
}

/// What the examiner asked to add. Empty fields are filled in.
#[derive(Clone, Debug, Default)]
pub struct Wanted {
    pub path: String,
    pub name: String,
    pub version: String,
    pub source: String,
    /// The checksum that the author of the package published.
    pub sha256: String,
}

#[derive(Debug, Serialize)]
pub struct Done {
    pub id: String,
    pub title: String,
    pub version: String,
    /// False when the store already had this content.
    pub added: bool,
    /// The version in use before.
    pub before: String,
    pub files: usize,
    pub rules: usize,
    /// Files of the package that are not part of the set.
    pub left_out: usize,
    pub problems: Vec<String>,
    pub package_sha256: String,
    pub folder: PathBuf,
}

/// The files of a version, checked against its manifest.
pub struct Held {
    pub label: String,
    pub manifest_sha256: String,
    pub files: Vec<(PathBuf, Told<Vec<u8>>)>,
}

/// The folder beside the program.
pub fn store() -> PathBuf {
    let own = std::env::current_exe().unwrap_or_default();
    own.parent().unwrap_or(Path::new(".")).join("Rule sets")
}

fn sum(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn whole(path: &Path) -> Told<Vec<u8>> {
    Source::open(path).and_then(|mut s| s.whole())
}

/// A name that is safe as one part of a path in every Windows.
fn part_ok(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or_default().trim_end();
    let stem = stem.to_ascii_uppercase();
    let port = |kind: &str| {
        stem.strip_prefix(kind).is_some_and(|n| {
            n.chars().count() == 1 && !n.starts_with(|c: char| c.is_ascii_alphabetic())
        })
    };
    !part.is_empty()
        && !part.ends_with(['.', ' '])
        && !part.starts_with(' ')
        && !part
            .chars()
            .any(|c| c.is_control() || r#"<>:"/\|?*"#.contains(c))
        && !["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&stem.as_str())
        && !port("COM")
        && !port("LPT")
}

fn path_ok(path: &str) -> bool {
    path.chars().count() <= LONGEST_PATH && path.split('/').all(part_ok)
}

fn id_ok(id: &str) -> bool {
    id.len() <= 64
        && id.starts_with(|c: char| c.is_ascii_alphanumeric())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        && part_ok(id)
}

/// An identifier from a name that people write.
fn id_of(name: &str) -> String {
    let mut id = String::new();
    for c in name.trim().chars() {
        if c.is_ascii_alphanumeric() {
            id.push(c.to_ascii_lowercase());
        } else if !id.is_empty() && !id.ends_with('-') {
            id.push('-');
        }
        if id.len() == 60 {
            break;
        }
    }
    id.trim_end_matches('-').to_owned()
}

/// Files without rules that say under which terms the rules may be used.
fn legal(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default().to_lowercase();
    ["license", "licence", "copying", "notice"]
        .iter()
        .any(|word| name.starts_with(word))
}

fn parsed<T: DeserializeOwned>(data: &[u8]) -> Told<T> {
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    serde_json::from_slice(data)
        .map_err(|e| format!("not in the expected form, line {}: {e}", e.line()))
}

impl Manifest {
    fn read(data: &[u8]) -> Told<Self> {
        let mut m: Self = parsed(data).map_err(|e| format!("{MANIFEST} is {e}"))?;
        let bad = |why: &str| Err(format!("{MANIFEST}: {why}"));
        if m.schema != MANIFEST_SCHEMA {
            return bad(&format!("the schema is not {MANIFEST_SCHEMA}"));
        }
        if !id_ok(&m.id) || !id_ok(&m.version) {
            return bad(
                "the id and the version are 1 to 64 letters, digits, dots, hyphens and underscores",
            );
        }
        if m.title.trim().is_empty() || m.files.is_empty() || m.files.len() > MOST_FILES {
            return bad(&format!("it needs a title and 1 to {MOST_FILES} files"));
        }
        let mut seen = HashSet::new();
        for f in &mut m.files {
            f.sha256.make_ascii_lowercase();
            if !path_ok(&f.path) {
                return bad(&format!("the path {:?} is not allowed", f.path));
            }
            if !seen.insert(f.path.to_lowercase()) || f.path.eq_ignore_ascii_case(MANIFEST) {
                return bad(&format!("{} is listed twice", f.path));
            }
        }
        Ok(m)
    }

    /// Fails when a file is missing or is not the listed one.
    fn check(&self, list: &[Item]) -> Told<()> {
        for f in &self.files {
            let real = list.iter().find(|l| l.path == f.path);
            let real = real.ok_or_else(|| format!("{} is missing in the package.", f.path))?;
            if real.bytes != f.bytes || real.sha256 != f.sha256 {
                return Err(format!(
                    "{} is different from the checksum in {MANIFEST}. Nothing was added.",
                    f.path
                ));
            }
        }
        Ok(())
    }

    fn bytes(&self) -> Told<Vec<u8>> {
        serde_json::to_vec_pretty(self).map_err(|e| e.to_string())
    }
}

/// A package as it came.
struct Package {
    files: Vec<(String, Vec<u8>)>,
    manifest: Option<Vec<u8>>,
    left_out: usize,
    sha256: String,
}

fn checked_total(total: &mut usize, more: usize) -> Told<()> {
    *total += more;
    if *total > LONGEST {
        return Err(format!(
            "The files of the set are larger than {} MB together.",
            LONGEST >> 20
        ));
    }
    Ok(())
}

/// Whether a file belongs to a set. Without a manifest, those are rules and
/// their terms.
fn belongs(path: &str, manifest: Option<&Manifest>) -> bool {
    match manifest {
        Some(m) => m.files.iter().any(|f| f.path == path),
        None => named(Path::new(path)) || legal(path),
    }
}

fn from_folder(top: &Path) -> Told<Package> {
    let own = top.join(MANIFEST);
    let manifest = own.exists().then(|| whole(&own)).transpose()?;
    let list = manifest.as_deref().map(Manifest::read).transpose()?;
    let (mut files, mut left_out, mut total) = (Vec::new(), 0, 0);
    let (mut failed, mut problem) = (Vec::new(), None);
    walk(top, &mut failed, &mut |path, m| {
        let below = path.strip_prefix(top).unwrap_or(path);
        let name = below.to_string_lossy().replace('\\', "/");
        if manifest.is_some() && name == MANIFEST {
            return true;
        }
        if !belongs(&name, list.as_ref()) {
            left_out += 1;
            return true;
        }
        let data = checked_total(&mut total, m.len() as usize)
            .and_then(|()| whole(path).map_err(|e| format!("{name}: {e}")));
        match data {
            Ok(data) => files.push((name, data)),
            Err(e) => problem = Some(e),
        }
        problem.is_none() && files.len() <= MOST_FILES
    });
    if let Some((path, why)) = failed.into_iter().next() {
        return Err(format!("{path}: {why}"));
    }
    match problem {
        Some(why) => Err(why),
        None => Ok(Package {
            files,
            manifest,
            left_out,
            sha256: String::new(),
        }),
    }
}

fn from_zip(source: &mut Source) -> Told<Package> {
    let (mut entries, declared, _) = zip::list(source)?;
    if entries.len() as u64 != declared {
        return Err("the list of files in the archive is damaged".into());
    }
    entries.retain(|e| !e.name.ends_with('/'));
    // Archives of a repository keep all files in one folder.
    let first = entries.first().map(|e| e.name.clone()).unwrap_or_default();
    if let Some((top, _)) = first.split_once('/') {
        let top = format!("{top}/");
        if entries.iter().all(|e| e.name.starts_with(&top)) {
            for e in &mut entries {
                e.name.drain(..top.len());
            }
        }
    }
    let mut unpacked = |e: &zip::Entry| {
        let data = zip::unpack(source, e).map_err(|why| format!("{}: {why}", e.name))?;
        if data.len() as u64 != e.size || crc32(&[&data]) != e.crc {
            return Err(format!("{}: damaged in the archive", e.name));
        }
        Ok(data)
    };
    let manifest = entries
        .iter()
        .find(|e| e.name == MANIFEST)
        .map(&mut unpacked)
        .transpose()?;
    let list = manifest.as_deref().map(Manifest::read).transpose()?;
    let (mut files, mut left_out, mut total) = (Vec::new(), 0, 0);
    let mut seen = HashSet::new();
    for e in &entries {
        if !seen.insert(e.name.to_lowercase()) {
            return Err(format!("{} is in the archive twice", e.name));
        }
        if manifest.is_some() && e.name == MANIFEST {
            continue;
        }
        if !belongs(&e.name, list.as_ref()) {
            left_out += 1;
            continue;
        }
        checked_total(&mut total, e.size.min(PART as u64 + 1) as usize)?;
        files.push((e.name.clone(), unpacked(e)?));
        if files.len() > MOST_FILES {
            break;
        }
    }
    Ok(Package {
        files,
        manifest,
        left_out,
        sha256: String::new(),
    })
}

fn package(path: &Path, expected: &str) -> Told<Package> {
    let expected = expected.trim().to_lowercase();
    if path.is_dir() {
        if !expected.is_empty() {
            return Err("A folder has no checksum of its own. Leave the SHA-256 empty.".into());
        }
        return from_folder(path);
    }
    let mut source = Source::open(path)?;
    let mut hasher = Sha256::new();
    source.parts(|part| {
        hasher.update(part);
        true
    })?;
    let own = format!("{:x}", hasher.finalize());
    if !expected.is_empty() && expected != own {
        return Err(format!(
            "The SHA-256 of the file is different, so it was not added.\n\nExpected:\n{expected}\nThe file has:\n{own}"
        ));
    }
    let mut p = if source.at(0, 4)?.starts_with(b"PK\x03\x04") {
        from_zip(&mut source)?
    } else if named(path) {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        Package {
            files: vec![(name.into_owned(), source.whole()?)],
            manifest: None,
            left_out: 0,
            sha256: String::new(),
        }
    } else {
        return Err(
            "Choose a folder, a ZIP archive or a file with the extension yar, yara or json.".into(),
        );
    };
    p.sha256 = own;
    Ok(p)
}

fn listed(files: &[(String, Vec<u8>)]) -> Vec<Item> {
    let mut list: Vec<_> = files
        .iter()
        .map(|(path, data)| Item {
            path: path.clone(),
            bytes: data.len() as u64,
            sha256: sum(data),
        })
        .collect();
    list.sort_by(|a, b| a.path.cmp(&b.path));
    list
}

/// The rules in files of a set, and what is wrong with some of them.
fn compiled(files: &[(PathBuf, Told<Vec<u8>>)]) -> Rules {
    let rules = files.iter().filter(|(path, _)| named(path));
    Rules::new(rules.cloned().collect())
}

fn write_new(path: &Path, data: &[u8]) -> Told<()> {
    let bad = |e: std::io::Error| format!("{}: {}", path.display(), io(&e));
    let mut file = std::fs::File::create_new(path).map_err(bad)?;
    file.write_all(data)
        .and_then(|()| file.sync_all())
        .map_err(bad)
}

impl State {
    fn read(set: &Path) -> Told<Self> {
        let state: Self = parsed(&whole(&set.join(STATE))?)?;
        if state.schema != STATE_SCHEMA
            || !state.versions.iter().all(|v| id_ok(&v.version))
            || !state.versions.iter().any(|v| v.version == state.active)
        {
            return Err("not a list of versions that this program knows".into());
        }
        Ok(state)
    }

    /// The old list stays until the new one is complete.
    fn write(&self, set: &Path) -> Told<()> {
        let data = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let new = set.join(format!(".{STATE}-{}", std::process::id()));
        let done = write_new(&new, &data).and_then(|()| {
            std::fs::rename(&new, set.join(STATE)).map_err(|e| format!("{STATE}: {}", io(&e)))
        });
        if done.is_err() {
            let _ = std::fs::remove_file(&new);
        }
        done
    }

    fn added(&self, version: &str) -> Option<&Added> {
        self.versions.iter().find(|v| v.version == version)
    }
}

/// The checked manifest of a version, against the sum noted when it was added.
fn manifest(folder: &Path, noted: Option<&str>) -> Told<Manifest> {
    let data = whole(&folder.join(MANIFEST)).map_err(|e| format!("{MANIFEST}: {e}"))?;
    if noted.is_some_and(|noted| noted != sum(&data)) {
        return Err(format!("{MANIFEST} was changed after it was added"));
    }
    Manifest::read(&data)
}

fn held(folder: &Path, m: &Manifest) -> Held {
    let files = m.files.iter().map(|f| {
        let path = f.path.split('/').fold(folder.to_owned(), |p, s| p.join(s));
        let data = whole(&path).and_then(|data| {
            if data.len() as u64 == f.bytes && sum(&data) == f.sha256 {
                Ok(data)
            } else {
                Err("changed after it was added, not used".into())
            }
        });
        (path, data)
    });
    Held {
        label: format!("{} {}", m.title, m.version),
        manifest_sha256: String::new(),
        files: files.collect(),
    }
}

/// A set that cannot be read. Its file is listed with the reason.
fn broken(path: PathBuf, why: String) -> Held {
    Held {
        label: String::new(),
        manifest_sha256: String::new(),
        files: vec![(path, Err(why))],
    }
}

/// The names of the sets in a store.
fn ids(store: &Path) -> Told<Vec<String>> {
    let list = std::fs::read_dir(store).map_err(|e| io(&e))?;
    let mut ids: Vec<String> = list
        .flatten()
        .filter(|e| e.path().join(STATE).is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    ids.sort();
    Ok(ids)
}

fn version_at(folder: &Path, noted: Option<String>) -> Held {
    let mut held = match manifest(folder, noted.as_deref()) {
        Ok(m) => held(folder, &m),
        Err(why) => broken(folder.join(MANIFEST), why),
    };
    held.manifest_sha256 = noted.unwrap_or_default();
    held
}

/// The version in use of a set in a store.
fn in_use(set: &Path) -> Held {
    match State::read(set) {
        Ok(state) => {
            let noted = state.added(&state.active).map(|v| &v.manifest_sha256);
            version_at(&set.join(&state.active), noted.cloned())
        }
        Err(why) => broken(set.join(STATE), why),
    }
}

/// The sets behind a path: the rules of the program, a store, a set in it, or
/// a folder of one version. `None` when the path is none of these.
pub fn open(top: &Path) -> Option<Vec<Held>> {
    if let Some(id) = asked(top) {
        return Some(shipped::open(&store(), &id));
    }
    if top.join(STATE).is_file() {
        return Some(vec![in_use(top)]);
    }
    if top.join(MANIFEST).is_file() {
        // A version in a store has a noted sum, a package on its own has not.
        let state = top.parent().and_then(|p| State::read(p).ok());
        let own = top.file_name().unwrap_or_default().to_string_lossy();
        let noted = state.and_then(|s| Some(s.added(&own)?.manifest_sha256.clone()));
        return Some(vec![version_at(top, noted)]);
    }
    let ids = ids(top).ok().filter(|ids| !ids.is_empty())?;
    Some(ids.iter().map(|id| in_use(&top.join(id))).collect())
}

pub fn add(store: &Path, wanted: &Wanted) -> Told<Done> {
    add_at(store, wanted, &crate::category::now_utc())
}

fn add_at(store: &Path, wanted: &Wanted, now: &str) -> Told<Done> {
    let from = Path::new(wanted.path.trim());
    if wanted.path.trim().is_empty() {
        return Err("Choose a file, a folder or a ZIP archive with rules.".into());
    }
    let mut p = package(from, &wanted.sha256)?;
    if p.manifest.is_none() && p.files.len() > 1 {
        // Repositories keep settings of other programs in the same format.
        let all = p.files.len();
        p.files.retain(|(path, data)| {
            !path.to_lowercase().ends_with(".json")
                || String::from_utf8_lossy(data).contains(indicators::SCHEMA)
                || signatures::is(data)
        });
        p.left_out += all - p.files.len();
    }
    if p.files.is_empty() {
        return Err("There is no file with the extension yar, yara or json.".into());
    }
    if p.files.len() > MOST_FILES {
        return Err(format!("There are more than {MOST_FILES} files."));
    }
    let list = listed(&p.files);
    let own = p.manifest.as_deref().map(Manifest::read).transpose()?;
    let mut m = match own {
        Some(m) => {
            if [&wanted.name, &wanted.version, &wanted.source]
                .iter()
                .any(|v| !v.trim().is_empty())
            {
                return Err(format!(
                    "The package has a {MANIFEST} with its own name, version and source. Leave these fields empty."
                ));
            }
            m.check(&list)?;
            m
        }
        None => {
            let stem = if from.is_dir() {
                from.file_name()
            } else {
                from.file_stem()
            };
            let title = match wanted.name.trim() {
                "" => stem.unwrap_or_default().to_string_lossy().into_owned(),
                name => name.to_owned(),
            };
            let date = now.get(..10).unwrap_or(now).to_owned();
            let version = match wanted.version.trim() {
                "" => date.replace('-', "."),
                version => version.to_owned(),
            };
            let licence = p.files.iter().find(|(path, _)| legal(path));
            Manifest {
                schema: MANIFEST_SCHEMA.into(),
                id: id_of(&title),
                title,
                version,
                date,
                source: wanted.source.trim().to_owned(),
                license: licence.map(|(path, _)| path.clone()).unwrap_or_default(),
                files: list,
            }
        }
    };
    if !id_ok(&m.id) {
        return Err("Type a name with letters or digits.".into());
    }
    // The spelling in the store is the one that a set began with.
    let set = match ids(store) {
        Ok(ids) => ids.into_iter().find(|id| id.eq_ignore_ascii_case(&m.id)),
        Err(_) => None,
    };
    let id = set.unwrap_or_else(|| m.id.clone());
    let set = store.join(&id);
    let mut state = if set.join(STATE).exists() {
        State::read(&set).map_err(|e| format!("{}: {e}", set.join(STATE).display()))?
    } else {
        State {
            schema: STATE_SCHEMA.into(),
            active: String::new(),
            versions: Vec::new(),
        }
    };

    let rules = compiled(
        &p.files
            .iter()
            .map(|(path, data)| (path.into(), Ok(data.clone())))
            .collect::<Vec<_>>(),
    );
    let problems: Vec<_> = rules
        .files
        .iter()
        .filter_map(|f| Some(format!("{}: {}", f.path.display(), f.problem.as_ref()?)))
        .collect();
    if rules.count() + rules.signatures() == 0 {
        return Err(format!(
            "No rule can be used, so nothing was added. {}",
            problems.first().map(String::as_str).unwrap_or_default()
        ));
    }

    let same = |v: &Added| {
        manifest(&set.join(&v.version), Some(&v.manifest_sha256)).is_ok_and(|old| {
            let (mut a, mut b) = (old.files, m.files.clone());
            a.sort_by(|a, b| a.path.cmp(&b.path));
            b.sort_by(|a, b| a.path.cmp(&b.path));
            a == b
        })
    };
    let given = p.manifest.is_some() || !wanted.version.trim().is_empty();
    let known = |version: &str| {
        let mut all = state.versions.iter();
        all.find(|v| v.version.eq_ignore_ascii_case(version))
    };
    let there = match known(&m.version) {
        Some(old) if same(old) => Some(old.clone()),
        Some(old) if given => {
            return Err(format!(
                "{} {} is already here with other content. A changed set needs a new version.",
                m.title, old.version
            ));
        }
        _ if given => None,
        _ => state.versions.iter().find(|v| same(v)).cloned(),
    };
    let mut done = Done {
        id,
        title: m.title.clone(),
        version: m.version.clone(),
        added: there.is_none(),
        before: state.active.clone(),
        files: m.files.len(),
        rules: rules.count(),
        left_out: p.left_out,
        problems,
        package_sha256: p.sha256.clone(),
        folder: PathBuf::new(),
    };
    if let Some(old) = there {
        done.folder = set.join(&old.version);
        done.version = old.version;
        return Ok(done);
    }
    if !given {
        let day = m.version.clone();
        let mut n = 1;
        while known(&m.version).is_some() || set.join(&m.version).exists() {
            n += 1;
            m.version = format!("{day}-{n}");
        }
    }
    if !id_ok(&m.version) {
        return Err(
            "The version is 1 to 64 letters, digits, dots, hyphens and underscores, such as 2026.12.26.".into(),
        );
    }

    let folder = set.join(&m.version);
    if folder.exists() {
        return Err(format!(
            "The folder {} is there, but not in the list of versions. Move it to another place first.",
            folder.display()
        ));
    }
    let raw = match p.manifest {
        Some(raw) => raw,
        None => m.bytes()?,
    };
    std::fs::create_dir_all(&set).map_err(|e| {
        format!(
            "The folder {} cannot be written: {}. Choose another folder for the rule sets.",
            store.display(),
            io(&e)
        )
    })?;
    let new = set.join(format!(".new-{}", std::process::id()));
    let kept = keep(&new, &p.files, &raw).and_then(|()| {
        std::fs::rename(&new, &folder).map_err(|e| format!("{}: {}", folder.display(), io(&e)))
    });
    if let Err(why) = kept {
        let _ = std::fs::remove_dir_all(&new);
        let _ = std::fs::remove_dir(&set);
        return Err(why);
    }
    state.versions.push(Added {
        version: m.version.clone(),
        added: now.to_owned(),
        from: from.to_string_lossy().into_owned(),
        package_sha256: p.sha256,
        manifest_sha256: sum(&raw),
    });
    state.active = m.version.clone();
    if let Err(why) = state.write(&set) {
        let _ = std::fs::remove_dir_all(&folder);
        let _ = std::fs::remove_dir(&set);
        return Err(why);
    }
    done.version = m.version;
    done.folder = folder;
    Ok(done)
}

fn keep(folder: &Path, files: &[(String, Vec<u8>)], manifest: &[u8]) -> Told<()> {
    let made = |path: &Path| {
        std::fs::create_dir_all(path).map_err(|e| format!("{}: {}", path.display(), io(&e)))
    };
    std::fs::create_dir(folder).map_err(|e| format!("{}: {}", folder.display(), io(&e)))?;
    for (name, data) in files {
        if !path_ok(name) {
            return Err(format!("The file name {name:?} cannot be used in Windows."));
        }
        let path = name.split('/').fold(folder.to_owned(), |p, s| p.join(s));
        made(path.parent().unwrap_or(folder))?;
        write_new(&path, data)?;
    }
    write_new(&folder.join(MANIFEST), manifest)
}

/// Makes another version the one in use. Returns the version before.
pub fn choose(store: &Path, id: &str, version: &str) -> Told<String> {
    if !id_ok(id) || !id_ok(version) {
        return Err("There is no such rule set.".into());
    }
    let set = store.join(id);
    let mut state = State::read(&set).map_err(|e| format!("{}: {e}", set.join(STATE).display()))?;
    let added = state
        .added(version)
        .ok_or_else(|| format!("{id} has no version {version}."))?;
    let folder = set.join(version);
    let m = manifest(&folder, Some(&added.manifest_sha256))?;
    if let Some((path, Err(why))) = held(&folder, &m).files.iter().find(|(_, d)| d.is_err()) {
        return Err(format!("{}: {why}.", path.display()));
    }
    let before = std::mem::replace(&mut state.active, version.to_owned());
    state.write(&set)?;
    Ok(before)
}

/// The state of a set whose files are all as they were added.
fn ready(rules: &Rules) -> String {
    if rules.count() + rules.signatures() == 0 {
        return "No rule can be used".into();
    }
    match rules.files.iter().filter(|f| f.problem.is_some()).count() {
        0 => "Ready".into(),
        bad => format!("Ready, {} with an error", facts::many(bad as u64, "file")),
    }
}

/// The page of the rule sets: of a store, or without one also those of the
/// program.
pub fn sets(scope: &str) -> crate::Result<Value> {
    let store = match scope {
        "" => store(),
        folder => PathBuf::from(folder),
    };
    let own = store == self::store();
    let (sets, versions, files) = ("rulesets", "rulesetversions", "rulesetfiles");
    let mut r = Reading::new("rulesets");
    let (mut rows, mut older, mut list) = (Vec::new(), Vec::new(), Vec::new());
    let ids = if store.exists() {
        r.take(sets, store.to_string_lossy(), ids(&store))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    if own {
        r.note(
            sets,
            format!(
                "Scans use all these sets unless you choose other rules. A set of your own with the same id takes the place of the shipped one. {}",
                update::state(&store)
            ),
        );
    } else if ids.is_empty() {
        r.note(
            sets,
            format!(
                "There is no rule set in {}. Choose Rules, \"Add or update rule set\u{2026}\".",
                store.display()
            ),
        );
    }
    for id in ids {
        let set = store.join(&id);
        let Some(state) = r.take(sets, set.join(STATE).to_string_lossy(), State::read(&set)) else {
            rows.push(json!({
                "id": id, "state": "The list of versions cannot be read",
                "folder": set.to_string_lossy(),
            }));
            continue;
        };
        for v in state.versions.iter().rev() {
            let folder = set.join(&v.version);
            let used = v.version == state.active;
            let place = folder.to_string_lossy();
            let m = manifest(&folder, Some(&v.manifest_sha256));
            let (label, m) = match m {
                Ok(m) => {
                    let held = held(&folder, &m);
                    let place = place.clone();
                    let changed = held.files.iter().filter(|(_, d)| d.is_err()).count();
                    // Compiling all old versions again would take long.
                    let rules = used.then(|| compiled(&held.files));
                    let label = match (changed, &rules) {
                        (0, Some(rules)) => ready(rules),
                        (0, None) => "Unchanged".to_owned(),
                        (1, _) => "1 file changed after it was added".into(),
                        (n, _) => format!("{n} files changed after they were added"),
                    };
                    if used {
                        rows.push(json!({
                            "id": id, "title": m.title, "version": m.version, "state": label,
                            "rules": rules.as_ref().map(Rules::count),
                            "signatures": rules.as_ref().map(Rules::signatures), "files": m.files.len(),
                            "versions": state.versions.len(), "date": m.date, "source": m.source,
                            "license": m.license, "folder": place,
                        }));
                    }
                    for (item, (path, data)) in m.files.iter().zip(&held.files) {
                        let rule = rules
                            .as_ref()
                            .and_then(|r| r.files.iter().find(|f| f.path == *path));
                        let state = match (data, rule.and_then(|f| f.problem.clone())) {
                            (Err(why), _) => why.clone(),
                            (_, Some(why)) => why,
                            (_, None) if rule.is_some() => "Used".into(),
                            _ => "Unchanged".into(),
                        };
                        if used && state != "Used" && state != "Unchanged" {
                            r.unread(files, path.to_string_lossy(), &state);
                        }
                        list.push(json!({
                            "name": super::name(path), "id": id, "version": v.version,
                            "rules": rule.map(|f| f.count), "signatures": rule.map(|f| f.signatures),
                            "state": state, "size": item.bytes,
                            "sha256": item.sha256, "path": path.to_string_lossy(),
                        }));
                    }
                    (label, Some(m))
                }
                Err(why) => {
                    r.unread(versions, place.clone(), &why);
                    if used {
                        rows.push(json!({
                            "id": id, "version": v.version, "state": why,
                            "versions": state.versions.len(), "folder": place,
                        }));
                    }
                    (why, None)
                }
            };
            older.push(json!({
                "id": id, "title": m.map(|m| m.title), "version": v.version, "used": used,
                "state": label, "added": v.added, "from": v.from,
                "package_sha256": v.package_sha256, "manifest_sha256": v.manifest_sha256,
                "folder": place,
            }));
        }
    }
    if own {
        let mut shipped = [rows, older, list];
        shipped::rows(&mut r, &store, &mut shipped);
        [rows, older, list] = shipped;
    }
    r.note(
        versions,
        "A new version is put in use at once. The versions before it stay, choose \"Use this version\" to go back.",
    );
    r.table(sets, rows);
    r.table(versions, older);
    r.table(files, list);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::super::rules::{scan, task};
    use super::super::zip::tests::archive;
    use super::*;

    const NOW: &str = "2026-12-26 10:00:00";

    struct Lab(PathBuf);
    impl Lab {
        fn new(name: &str) -> Self {
            let id = std::process::id();
            let folder = std::env::temp_dir().join(format!("difiro-sets-{name}-{id}"));
            std::fs::create_dir_all(&folder).unwrap();
            Self(folder)
        }
        fn put(&self, name: &str, data: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, data).unwrap();
            path
        }
        fn store(&self) -> PathBuf {
            self.0.join("store")
        }
        fn add(&self, path: &Path, change: impl FnOnce(&mut Wanted)) -> Told<Done> {
            let mut wanted = Wanted {
                path: path.to_string_lossy().into_owned(),
                ..Wanted::default()
            };
            change(&mut wanted);
            add_at(&self.store(), &wanted, NOW)
        }
        fn page(&self) -> Value {
            sets(&self.store().to_string_lossy()).unwrap()
        }
        /// Names of everything in the store.
        fn all(&self) -> Vec<String> {
            let mut names = Vec::new();
            walk(&self.store(), &mut Vec::new(), &mut |path, _| {
                let below = path.strip_prefix(self.store()).unwrap();
                names.push(below.to_string_lossy().replace('\\', "/"));
                true
            });
            names.sort();
            names
        }
    }
    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn rule(name: &str) -> Vec<u8> {
        format!("rule {name} {{ strings: $a = \"{name}-marker\" condition: $a }}").into_bytes()
    }

    #[test]
    fn signatures_are_kept_like_rules() {
        let lab = Lab::new("signatures");
        let one = |id: &str, header: &str| json!({"id": id, "title": id, "extension": id, "header_text": header, "max_size": 9});
        let text = crate::signatures::tests::set(json!([one("abc", "ABC!")]));
        let path = lab.put("My Types.json", text.as_bytes());
        let done = lab.add(&path, |_| {}).unwrap();
        assert_eq!((done.id.as_str(), done.problems.len()), ("my-types", 0));
        let set = &lab.page()["tables"]["rulesets"][0];
        assert_eq!(set["state"], "Ready");
        let scope = format!("{}|x", lab.store().display());
        let request = super::super::super::carve::request(&scope).unwrap();
        assert_eq!(Path::new(request.set), lab.store());

        // A damaged signature is told, the rest of the set is used.
        let mut wrong = one("bad", "B");
        wrong["header"] = "zz".into();
        let text = crate::signatures::tests::set(json!([one("abc", "ABCD"), wrong]));
        std::fs::write(&path, text).unwrap();
        let done = lab.add(&path, |w| w.version = "2".into()).unwrap();
        assert_eq!(done.problems.len(), 1);
        assert_eq!(
            lab.page()["tables"]["rulesetversions"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        // Nothing to use at all.
        let kept = lab.all();
        let mut wrong = one("bad", "B");
        wrong["header"] = "zz".into();
        std::fs::write(&path, crate::signatures::tests::set(json!([wrong]))).unwrap();
        assert!(lab.add(&path, |w| w.version = "3".into()).is_err());
        assert_eq!(lab.all(), kept);
    }

    fn package(version: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
        let files: Vec<_> = files
            .iter()
            .map(|(path, data)| json!({"path": path, "bytes": data.len(), "sha256": sum(data)}))
            .collect();
        serde_json::to_vec(&json!({
            "schema": MANIFEST_SCHEMA, "id": "lab-set", "title": "Lab set", "version": version,
            "date": "2026-12-01", "source": "Synthetic", "license": "CC0-1.0", "files": files,
        }))
        .unwrap()
    }

    #[test]
    fn a_file_becomes_a_set_and_a_changed_file_a_new_version() {
        let lab = Lab::new("file");
        let file = lab.put("My Rules.yar", &rule("One"));
        let first = lab.add(&file, |_| ()).unwrap();
        assert_eq!(
            (first.id.as_str(), first.version.as_str(), first.added),
            ("my-rules", "2026.12.26", true)
        );
        assert!(!lab.add(&file, |_| ()).unwrap().added);

        lab.put("My Rules.yar", &rule("Two"));
        let second = lab.add(&file, |_| ()).unwrap();
        assert_eq!(
            (second.version.as_str(), second.before.as_str()),
            ("2026.12.26-2", "2026.12.26")
        );
        let refused = lab
            .add(&file, |w| w.version = "2026.12.26".into())
            .unwrap_err();
        assert!(refused.contains("needs a new version"), "{refused}");
        let named = lab.add(&file, |w| w.name = "MY rules".into()).unwrap();
        assert!(!named.added);

        let page = lab.page();
        let versions = page["tables"]["rulesetversions"].as_array().unwrap();
        assert_eq!(versions.len(), 2);
        assert_eq!(
            (&versions[0]["used"], &versions[1]["used"]),
            (&json!(true), &json!(false))
        );
        assert_eq!(page["tables"]["rulesets"][0]["state"], "Ready");
    }

    #[test]
    fn going_back_changes_the_rules_of_the_next_scan() {
        let lab = Lab::new("back");
        let file = lab.put("lab.yar", &rule("One"));
        lab.put("work/a.txt", b"One-marker Two-marker");
        lab.add(&file, |w| w.version = "1".into()).unwrap();
        lab.put("lab.yar", &rule("Two"));
        lab.add(&file, |w| w.version = "2".into()).unwrap();
        let store = lab.store();
        let found = |rules: &Path| {
            let scope = task(
                &rules.to_string_lossy(),
                &lab.0.join("work").to_string_lossy(),
            );
            let report = scan(&scope.unwrap()).unwrap();
            assert_eq!(report["tables"]["yarafiles"].as_array().unwrap().len(), 1);
            let used = &report["tables"]["yararules"][0];
            assert_eq!(used["set_sha256"].as_str().unwrap().len(), 64);
            (
                report["tables"]["yarafiles"][0]["rule"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
                used["set"].as_str().unwrap().to_owned(),
            )
        };
        assert_eq!(found(&store), ("Two".into(), "lab 2".into()));
        assert_eq!(choose(&store, "lab", "1").unwrap(), "2");
        assert_eq!(found(&store), ("One".into(), "lab 1".into()));
        assert_eq!(found(&store.join("lab")), ("One".into(), "lab 1".into()));
        assert_eq!(
            found(&store.join("lab").join("2")),
            ("Two".into(), "lab 2".into())
        );
        assert!(choose(&store, "lab", "3").is_err());
        assert!(choose(&store, "../store/lab", "2").is_err());
    }

    #[test]
    fn a_package_has_to_agree_with_its_manifest() {
        let lab = Lab::new("package");
        let (one, terms) = (rule("One"), b"Synthetic terms".as_slice());
        let files = [("rules/one.yar", one.as_slice()), ("LICENSE", terms)];
        let own = package("1.0", &files);
        let zip = |manifest: &[u8], one: &[u8]| {
            archive(
                &[
                    ("lab-main/ruleset.json", manifest),
                    ("lab-main/rules/one.yar", one),
                    ("lab-main/LICENSE", terms),
                    ("lab-main/build.py", b"left out"),
                ],
                0,
            )
        };
        let good = zip(&own, &one);
        let file = lab.put("a.zip", &good);
        let refused = lab.add(&file, |w| w.sha256 = "0".repeat(64)).unwrap_err();
        assert!(refused.contains("SHA-256 of the file is different"));
        assert!(lab.add(&file, |w| w.name = "Other".into()).is_err());
        let done = lab
            .add(&file, |w| w.sha256 = sum(&good).to_uppercase())
            .unwrap();
        assert_eq!(
            (done.id.as_str(), done.version.as_str()),
            ("lab-set", "1.0")
        );
        assert_eq!((done.files, done.rules, done.left_out), (2, 1, 1));
        assert_eq!(
            lab.all(),
            [
                "lab-set/1.0/LICENSE",
                "lab-set/1.0/rules/one.yar",
                "lab-set/1.0/ruleset.json",
                "lab-set/versions.json"
            ]
        );
        assert_eq!(std::fs::read(done.folder.join(MANIFEST)).unwrap(), own);

        let two = rule("Two");
        let wrong = lab.put("b.zip", &zip(&package("1.1", &files), &two));
        assert!(
            lab.add(&wrong, |_| ())
                .unwrap_err()
                .contains("different from the checksum")
        );
        let same = [("rules/one.yar", two.as_slice()), ("LICENSE", terms)];
        let same = lab.put("c.zip", &zip(&package("1.0", &same), &two));
        assert!(
            lab.add(&same, |_| ())
                .unwrap_err()
                .contains("needs a new version")
        );
        let missing = [("rules/none.yar", one.as_slice()), ("LICENSE", terms)];
        let missing = lab.put("d.zip", &zip(&package("1.2", &missing), &one));
        let refused = lab.add(&missing, |_| ()).unwrap_err();
        assert!(refused.contains("rules/none.yar is missing"), "{refused}");

        let mut damaged = good.clone();
        let at = damaged
            .windows(10)
            .position(|w| w == b"One-marker")
            .unwrap();
        damaged[at] = b'X';
        let damaged = lab.put("e.zip", &damaged);
        assert!(lab.add(&damaged, |_| ()).unwrap_err().contains("damaged"));

        // The folder of a version is a package too.
        let other = Lab::new("package-other");
        let again = other.add(&done.folder, |_| ()).unwrap();
        assert_eq!((again.id.as_str(), again.files), ("lab-set", 2));
        assert_eq!(
            lab.page()["tables"]["rulesetversions"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn names_that_leave_the_store_are_refused() {
        for bad in [
            "../a.yar",
            "/a.yar",
            "a//b.yar",
            "./a.yar",
            "C:/a.yar",
            "a.yar:x",
            "con.yar",
            "x/LPT1",
            "a.yar ",
            "a.",
            "COM\u{b9}.yar",
            "a\u{0}.yar",
        ] {
            assert!(!path_ok(bad), "{bad}");
            let lab = Lab::new("names");
            let one = rule("One");
            let file = lab.put("a.zip", &archive(&[(bad, &one), ("good.yar", &one)], 0));
            let done = lab.add(&file, |_| ());
            let held = lab.all();
            if bad.ends_with(".yar") {
                assert!(done.is_err(), "{bad}");
                assert_eq!(held, Vec::<String>::new(), "{bad}");
            } else {
                assert_eq!(held.len(), 3, "{bad}");
            }
        }
        for good in [
            "a.yar",
            "rules/a b.yar",
            "console.yar",
            "lpt/com10.yar",
            "zażółć.yar",
        ] {
            assert!(path_ok(good), "{good}");
        }
        let lab = Lab::new("twice");
        let one = rule("One");
        let file = lab.put("a.zip", &archive(&[("a.yar", &one), ("A.YAR", &one)], 0));
        assert!(lab.add(&file, |_| ()).unwrap_err().contains("twice"));
    }

    #[test]
    fn a_changed_rule_is_reported_and_not_used() {
        let lab = Lab::new("changed");
        lab.put("work/a.txt", b"One-marker Two-marker");
        lab.put("set/one.yar", &rule("One"));
        lab.put("set/two.yar", &rule("Two"));
        lab.put("set/package.json", b"{\"name\": \"other program\"}");
        let done = lab.add(&lab.0.join("set"), |_| ()).unwrap();
        assert_eq!((done.files, done.left_out), (2, 1));
        std::fs::write(done.folder.join("one.yar"), rule("Fake")).unwrap();
        std::fs::write(done.folder.join("extra.yar"), rule("Extra")).unwrap();

        let page = lab.page();
        assert_eq!(page["state"], "partial");
        let state = page["tables"]["rulesets"][0]["state"].as_str().unwrap();
        assert!(state.starts_with("1 file changed"), "{state}");
        let scope = task(
            &lab.store().to_string_lossy(),
            &lab.0.join("work").to_string_lossy(),
        );
        let report = scan(&scope.unwrap()).unwrap();
        let used = report["tables"]["yararules"].as_array().unwrap();
        assert_eq!(used.len(), 2);
        assert_eq!(
            (&used[0]["rules"], &used[1]["rules"]),
            (&json!(0), &json!(1))
        );
        assert_eq!(report["tables"]["yarafiles"].as_array().unwrap().len(), 1);
        assert_eq!(report["state"], "partial");

        std::fs::write(done.folder.join(MANIFEST), b"{}").unwrap();
        assert!(
            choose(&lab.store(), "set", &done.version)
                .unwrap_err()
                .contains("changed")
        );
        std::fs::write(lab.store().join("set").join(STATE), b"{}").unwrap();
        assert!(lab.add(&lab.0.join("set"), |_| ()).is_err());
        assert_eq!(
            lab.page()["tables"]["rulesets"].as_array().unwrap().len(),
            1
        );
    }

    #[test]
    fn a_set_without_a_usable_rule_is_not_kept() {
        let lab = Lab::new("none");
        let bad = lab.put("bad.yar", b"rule Broken { condition: unknown }");
        assert!(
            lab.add(&bad, |_| ())
                .unwrap_err()
                .contains("No rule can be used")
        );
        let text = lab.put("notes.txt", b"text");
        assert!(lab.add(&text, |_| ()).is_err());
        assert!(lab.add(Path::new(""), |_| ()).is_err());
        assert!(!lab.store().exists());
        let page = lab.page();
        assert_eq!(page["tables"]["rulesets"], json!([]));
        assert!(page["notes"].to_string().contains("There is no rule set"));
    }
}
