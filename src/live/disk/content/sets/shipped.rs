//! The rule sets inside the program, and newer versions of them that were
//! downloaded. They need no setting up and stay packed on the disk.
use super::super::source::Source;
use super::update::{self, Updates};
use super::*;

/// Stands for all rules at hand, in place of a file or a folder.
pub const SHIPPED: &str = "DiFiro rules";

const INDEX: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/rules/yara/index.json"
));

macro_rules! packages {
    ($($id:literal),* $(,)?) => {
        &[$(($id, include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"), "/rules/yara/packages/", $id, ".zip"
        )) as &[u8])),*]
    };
}

const PACKAGES: &[(&str, &[u8])] = packages![
    "difiro-starter",
    "difiro-file-types",
    "signature-base",
    "reversinglabs",
    "eset",
    "gcti",
    "bartblaze",
];

const INDEX_SCHEMA: &str = "difiro.ruleset-index/1";
const MOST_SETS: usize = 64;

/// One set in the list of the public repository.
#[derive(Clone, Debug, Deserialize)]
pub struct Listed {
    pub id: String,
    pub title: String,
    pub version: String,
    pub bytes: usize,
    pub sha256: String,
}

#[derive(Deserialize)]
struct Index {
    schema: String,
    sets: Vec<Listed>,
}

pub fn index(data: &[u8]) -> Told<Vec<Listed>> {
    let index: Index = parsed(data).map_err(|e| format!("the list of rule sets is {e}"))?;
    let mut seen = HashSet::new();
    let ok = index.schema == INDEX_SCHEMA
        && (1..=MOST_SETS).contains(&index.sets.len())
        && index
            .sets
            .iter()
            .all(|s| id_ok(&s.id) && id_ok(&s.version) && seen.insert(s.id.to_lowercase()));
    if !ok {
        return Err("the list of rule sets is not one that this program knows".into());
    }
    Ok(index.sets)
}

/// The sets inside the program.
pub fn own() -> Vec<Listed> {
    index(INDEX.as_bytes()).unwrap_or_default()
}

/// Whether version `a` is later than version `b`. Numbers count as numbers.
pub fn later(a: &str, b: &str) -> bool {
    let parts = |v: &str| {
        v.split(['.', '-', '_'])
            .map(|p| match p.parse::<u64>() {
                Ok(n) => (n, String::new()),
                Err(_) => (0, p.to_owned()),
            })
            .collect::<Vec<_>>()
    };
    parts(a) > parts(b)
}

/// One set, unpacked and checked.
pub struct Set {
    manifest: Manifest,
    manifest_sha256: String,
    package_sha256: String,
    files: Vec<(String, Vec<u8>)>,
    /// When it was downloaded. Empty for a set inside the program.
    added: String,
    /// Why a downloaded version is not used.
    problem: Option<String>,
}

pub fn unpacked(package: &[u8]) -> Told<Set> {
    let p = from_zip(&mut Source::bytes(package.to_vec()))?;
    let raw = p.manifest.ok_or(format!("{MANIFEST} is missing"))?;
    let manifest = Manifest::read(&raw)?;
    manifest.check(&listed(&p.files))?;
    Ok(Set {
        manifest,
        manifest_sha256: sum(&raw),
        package_sha256: sum(package),
        files: p.files,
        added: String::new(),
        problem: None,
    })
}

impl Set {
    pub fn is(&self, id: &str, version: &str) -> bool {
        self.manifest.id == id && self.manifest.version == version
    }

    pub fn downloaded(mut self, added: &str) -> Self {
        self.added = added.to_owned();
        self
    }

    pub fn usable(&self) -> bool {
        let files = self.files.iter();
        let rules = compiled(
            &files
                .map(|(path, data)| (path.into(), Ok(data.clone())))
                .collect::<Vec<_>>(),
        );
        rules.count() + rules.signatures() > 0
    }

    fn held(self) -> Held {
        let top = Path::new(SHIPPED).join(&self.manifest.id);
        let place = |path: &str| path.split('/').fold(top.clone(), |p, s| p.join(s));
        Held {
            label: format!("{} {}", self.manifest.title, self.manifest.version),
            manifest_sha256: self.manifest_sha256,
            files: self
                .files
                .into_iter()
                .map(|(path, data)| (place(&path), Ok(data)))
                .collect(),
        }
    }
}

/// The set that a name such as "DiFiro rules\eset" asks for, empty for all.
/// `None` for the path of a file or a folder.
pub fn asked(rules: &Path) -> Option<String> {
    let rules = rules.to_str()?;
    let (top, id) = rules.split_once(['/', '\\']).unwrap_or((rules, ""));
    top.eq_ignore_ascii_case(SHIPPED)
        .then(|| id.trim_end_matches(['/', '\\']).to_lowercase())
}

/// The latest version of each set, or of one set. Sets of the examiner with
/// the same id take their place, so these are left out.
pub fn latest(store: &Path, only: &str) -> Vec<Told<Set>> {
    let mine: HashSet<String> = ids(store)
        .unwrap_or_default()
        .iter()
        .map(|id| id.to_lowercase())
        .collect();
    let wanted = |id: &str| {
        let id = id.to_lowercase();
        (only.is_empty() || only == id) && !mine.contains(&id)
    };
    let updates = Updates::read(store).unwrap_or_default();
    let downloaded = |id: &str| updates.sets.iter().find(|s| s.id == id);
    let own = own();
    let mut all = Vec::new();
    for (id, package) in PACKAGES.iter().filter(|(id, _)| wanted(id)) {
        let version = own.iter().find(|s| s.id == *id).map(|s| s.version.as_str());
        let newer = downloaded(id).filter(|d| later(&d.version, version.unwrap_or_default()));
        let newer = newer.map(|d| update::open(store, d));
        all.push(match newer {
            Some(Ok(set)) => Ok(set),
            Some(Err(why)) => unpacked(package).map(|mut set| {
                set.problem = Some(why);
                set
            }),
            None => unpacked(package).map_err(|why| format!("{id}: {why}")),
        });
    }
    let known = |id: &str| PACKAGES.iter().any(|(own, _)| *own == id);
    for d in updates
        .sets
        .iter()
        .filter(|d| wanted(&d.id) && !known(&d.id))
    {
        all.push(update::open(store, d));
    }
    all
}

/// The rules at hand: the shipped sets and the sets of the examiner.
pub fn open(store: &Path, only: &str) -> Vec<Held> {
    let notes = update::notes(store);
    let told = |why: String| {
        let own = format!("{}: ", notes.display());
        broken(notes.clone(), why.strip_prefix(&own).unwrap_or(&why).into())
    };
    let mut all: Vec<Held> = Updates::read(store).err().map(told).into_iter().collect();
    for set in latest(store, only) {
        match set {
            Ok(mut set) => {
                let problem = set.problem.take();
                all.push(set.held());
                all.extend(problem.map(told));
            }
            Err(why) => all.push(told(why)),
        }
    }
    let mine = ids(store).unwrap_or_default();
    let mine = mine
        .iter()
        .filter(|id| only.is_empty() || id.to_lowercase() == only);
    all.extend(mine.map(|id| in_use(&store.join(id))));
    all
}

/// Whether there is a set with this id. An empty id stands for all sets.
pub fn has(store: &Path, only: &str) -> bool {
    let is = |id: &str| id.eq_ignore_ascii_case(only);
    only.is_empty()
        || PACKAGES.iter().any(|(id, _)| is(id))
        || ids(store).is_ok_and(|ids| ids.iter().any(|id| is(id)))
        || Updates::read(store).is_ok_and(|u| u.sets.iter().any(|s| is(&s.id)))
}

/// The rows of the shipped sets.
pub fn rows(r: &mut Reading, store: &Path, rows: &mut [Vec<Value>; 3]) {
    for set in latest(store, "") {
        let set = match set {
            Ok(set) => set,
            Err(why) => {
                r.unread("rulesets", SHIPPED, why);
                continue;
            }
        };
        let place = Path::new(SHIPPED).join(&set.manifest.id);
        let place = place.to_string_lossy().into_owned();
        if let Some(why) = &set.problem {
            r.unread("rulesets", place.clone(), why);
        }
        let (added, sum) = (set.added.clone(), set.package_sha256.clone());
        let (m, held) = (set.manifest.clone(), set.held());
        let rules = compiled(&held.files);
        let from = if added.is_empty() {
            "Part of the program"
        } else {
            update::SOURCE
        };
        let label = match added.get(..10) {
            None => format!("{}, part of the program", ready(&rules)),
            Some(day) => format!("{}, downloaded {day}", ready(&rules)),
        };
        rows[0].push(json!({
            "id": m.id, "title": m.title, "version": m.version, "state": label,
            "rules": rules.count(), "signatures": rules.signatures(),
            "files": m.files.len(), "versions": 1, "date": m.date, "source": m.source,
            "license": m.license, "folder": place,
        }));
        rows[1].push(json!({
            "id": m.id, "title": m.title, "version": m.version, "used": true,
            "state": label, "added": added, "from": from, "package_sha256": sum,
            "manifest_sha256": held.manifest_sha256, "folder": place,
        }));
        for (path, data) in &held.files {
            let rule = rules.files.iter().find(|f| f.path == *path);
            let state = match rule {
                Some(f) => f.problem.clone().unwrap_or("Used".into()),
                None => "Unchanged".into(),
            };
            let data = data.as_deref().unwrap_or_default();
            rows[2].push(json!({
                "name": super::super::name(path), "id": m.id, "version": m.version,
                "rules": rule.map(|f| f.count), "signatures": rule.map(|f| f.signatures),
                "state": state, "size": data.len(), "sha256": super::sum(data),
                "path": path.to_string_lossy(),
            }));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_listed_package_is_in_the_program() {
        let own = own();
        assert_eq!(
            own.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(),
            PACKAGES.iter().map(|(id, _)| *id).collect::<Vec<_>>()
        );
        for (s, (_, package)) in own.iter().zip(PACKAGES) {
            assert_eq!((s.bytes, s.sha256.clone()), (package.len(), sum(package)));
            let set = unpacked(package).unwrap();
            assert!(set.is(&s.id, &s.version), "{}", s.id);
            assert_eq!(set.manifest.title, s.title);
            assert!(!set.manifest.license.is_empty(), "{}", s.id);
        }
    }

    #[test]
    fn versions_are_compared_by_number() {
        for (a, b) in [
            ("1.0.1", "1.0.0"),
            ("1.10", "1.9"),
            ("2026.12.27", "2026.12.4"),
            ("2027.01.01", "2026.12.31"),
            ("1.0.0", "1.0"),
            ("1", ""),
        ] {
            assert!(later(a, b), "{a} {b}");
            assert!(!later(b, a), "{b} {a}");
        }
        assert!(!later("1.0", "1.0") && !later("2026.12.04", "2026.12.4"));
    }

    #[test]
    fn a_name_is_told_from_a_path() {
        let id = |s: &str| asked(Path::new(s));
        assert_eq!(id("DiFiro rules").as_deref(), Some(""));
        assert_eq!(id("difiro rules\\ESET\\").as_deref(), Some("eset"));
        assert_eq!(id("DiFiro rules/gcti").as_deref(), Some("gcti"));
        for path in ["", "rules", r".\DiFiro rules", "DiFiro rules.yar"] {
            assert_eq!(id(path), None, "{path}");
        }
        let nowhere = Path::new("/no/such/store");
        assert!(has(nowhere, "") && has(nowhere, "eset") && !has(nowhere, "nothing"));
    }

    #[test]
    fn a_list_of_another_kind_is_refused() {
        let list = |schema: &str, id: &str| {
            let one = json!({"id": id, "title": "T", "version": "1", "bytes": 1, "sha256": ""});
            index(&serde_json::to_vec(&json!({"schema": schema, "sets": [one]})).unwrap())
        };
        assert!(list(INDEX_SCHEMA, "a").is_ok());
        assert!(list("difiro.ruleset-index/2", "a").is_err());
        assert!(list(INDEX_SCHEMA, "../a").is_err());
        assert!(index(b"<html>").is_err());
    }
}
