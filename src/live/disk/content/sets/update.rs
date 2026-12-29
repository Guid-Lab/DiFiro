//! Newer versions of the shipped rule sets, from their public repository.
//! Only the names of these files are sent.
use super::shipped::{self, Listed, Set, later};
use super::*;
use crate::live::hashlookup::{Fetched, cause, refused};
use crate::live::win::http;

const SERVER: &str = "raw.githubusercontent.com";
const TOP: &str = "/Guid-Lab/difiro-rules/main/";
pub const SOURCE: &str = "https://github.com/Guid-Lab/difiro-rules";
const FOLDER: &str = "Updates";
const NOTES: &str = "updates.json";
const SCHEMA: &str = "difiro.ruleset-updates/1";
const LONGEST_INDEX: usize = 256 << 10;

/// One downloaded set.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Got {
    pub id: String,
    pub version: String,
    sha256: String,
    added: String,
}

impl Got {
    fn file(&self) -> String {
        format!("{}_{}.zip", self.id, self.version)
    }
}

/// What was downloaded, and whether the program looks for updates by itself.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Updates {
    schema: String,
    pub automatic: bool,
    pub checked: String,
    pub result: String,
    pub sets: Vec<Got>,
}

impl Default for Updates {
    fn default() -> Self {
        Self {
            schema: SCHEMA.into(),
            automatic: true,
            checked: String::new(),
            result: String::new(),
            sets: Vec::new(),
        }
    }
}

impl Updates {
    pub fn read(store: &Path) -> Told<Self> {
        let path = notes(store);
        if !path.exists() {
            return Ok(Self::default());
        }
        let bad = |why: String| format!("{}: {why}", path.display());
        let updates: Self = whole(&path).and_then(|data| parsed(&data)).map_err(bad)?;
        let ok = |s: &Got| id_ok(&s.id) && id_ok(&s.version);
        if updates.schema != SCHEMA || !updates.sets.iter().all(ok) {
            return Err(bad("not a list that this program knows".into()));
        }
        Ok(updates)
    }

    fn write(&self, store: &Path) -> Told<()> {
        let data = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        replace(&store.join(FOLDER), NOTES, &data)
    }
}

/// The list of the downloaded packages.
pub fn notes(store: &Path) -> PathBuf {
    store.join(FOLDER).join(NOTES)
}

/// The old file stays until the new one is complete.
fn replace(folder: &Path, name: &str, data: &[u8]) -> Told<()> {
    let bad = |e: std::io::Error| format!("{} cannot be written: {}", folder.display(), io(&e));
    std::fs::create_dir_all(folder).map_err(bad)?;
    let new = folder.join(format!(".{name}-{}", std::process::id()));
    let done =
        write_new(&new, data).and_then(|()| std::fs::rename(&new, folder.join(name)).map_err(bad));
    if done.is_err() {
        let _ = std::fs::remove_file(&new);
    }
    done
}

pub fn open(store: &Path, got: &Got) -> Told<Set> {
    let path = store.join(FOLDER).join(got.file());
    let bad = |why: String| format!("{}: {why}", path.display());
    let data = whole(&path).map_err(bad)?;
    if sum(&data) != got.sha256 {
        return Err(bad("changed after it was downloaded, not used".into()));
    }
    let set = shipped::unpacked(&data).map_err(bad)?;
    Ok(set.downloaded(&got.added))
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Newer {
    pub id: String,
    pub title: String,
    pub version: String,
    /// The version used until now, empty for a new set.
    pub before: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Updated {
    pub checked: String,
    pub updated: Vec<Newer>,
    /// Sets that were up to date.
    pub same: usize,
    pub problems: Vec<String>,
    pub folder: PathBuf,
}

impl Updated {
    /// The result in one sentence or two.
    pub fn told(&self) -> String {
        let mut text = if self.updated.is_empty() {
            match self.problems.is_empty() {
                true => "All rule sets are up to date.".to_owned(),
                false => "No rule set was updated.".to_owned(),
            }
        } else {
            let sets = self
                .updated
                .iter()
                .map(|s| format!("{} {}", s.title, s.version));
            format!("Updated: {}.", sets.collect::<Vec<_>>().join(", "))
        };
        for why in &self.problems {
            text.push_str(&format!(" {why}."));
        }
        text
    }
}

type Get<'a> = &'a dyn Fn(&str, usize) -> Fetched;

/// Asks the repository for newer versions, now.
pub fn update(store: &Path) -> Told<Updated> {
    let get = |path: &str, longest| http::get(SERVER, path, "Accept: */*\r\n", longest);
    update_at(store, &crate::category::now_utc(), &get)
}

fn update_at(store: &Path, now: &str, get: Get) -> Told<Updated> {
    // A damaged list says nothing about the choice of the examiner.
    let mut state = Updates::read(store).unwrap_or(Updates {
        automatic: false,
        ..Updates::default()
    });
    // Written first: nothing is asked for that could not be kept, and a check
    // that fails is not repeated on the same day.
    state.checked = now.to_owned();
    state.result = "The check did not end.".into();
    state.write(store)?;
    let before = state.sets.clone();
    let done = newer(store, &mut state, now, get);
    state.result = match &done {
        Ok(done) => done.told(),
        Err(why) => format!("{why}."),
    };
    // The choice can change while the packages come.
    state.automatic = Updates::read(store).map_or(state.automatic, |u| u.automatic);
    state.write(store)?;
    for old in before {
        if !state.sets.iter().any(|s| s.file() == old.file()) {
            let _ = std::fs::remove_file(store.join(FOLDER).join(old.file()));
        }
    }
    done
}

fn newer(store: &Path, state: &mut Updates, now: &str, get: Get) -> Told<Updated> {
    let list = fetched(get(&format!("{TOP}index.json"), LONGEST_INDEX))?;
    let list = shipped::index(&list)?;
    let own = shipped::own();
    let mut done = Updated {
        checked: now.to_owned(),
        updated: Vec::new(),
        same: 0,
        problems: Vec::new(),
        folder: store.join(FOLDER),
    };
    for s in list {
        let mut before = own
            .iter()
            .find(|o| o.id == s.id)
            .map(|o| o.version.clone())
            .unwrap_or_default();
        let got = state.sets.iter().find(|g| g.id == s.id);
        if let Some(got) = got.filter(|g| later(&g.version, &before) && open(store, g).is_ok()) {
            before = got.version.clone();
        }
        if !later(&s.version, &before) {
            done.same += 1;
            continue;
        }
        let answer = get(&format!("{TOP}packages/{}.zip", s.id), s.bytes.min(LONGEST));
        let offline = answer.is_err();
        let kept = fetched(answer).and_then(|data| {
            checked(&s, &data)?;
            let got = Got {
                id: s.id.clone(),
                version: s.version.clone(),
                sha256: sum(&data),
                added: now.to_owned(),
            };
            replace(&store.join(FOLDER), &got.file(), &data)?;
            Ok(got)
        });
        match kept {
            Ok(got) => {
                state.sets.retain(|g| g.id != s.id);
                state.sets.push(got);
                done.updated.push(Newer {
                    id: s.id,
                    title: s.title,
                    version: s.version,
                    before,
                });
            }
            Err(why) => done.problems.push(format!("{}: {why}", s.title)),
        }
        if offline {
            break;
        }
    }
    Ok(done)
}

fn fetched(answer: Fetched) -> Told<Vec<u8>> {
    match answer {
        Ok((200, data)) => Ok(data),
        Ok((status, _)) => Err(refused(status)),
        Err(http::NO_TLS) => {
            Err("this Windows cannot use TLS 1.2, which the download needs".into())
        }
        Err(code) => Err(cause(code)),
    }
}

/// Accepts a package only when it is the one in the list and its rules work.
fn checked(s: &Listed, data: &[u8]) -> Told<()> {
    if data.len() != s.bytes || !sum(data).eq_ignore_ascii_case(&s.sha256) {
        return Err(
            "the checksum is different from the list, not used. Right after a publication this passes in some minutes"
                .into(),
        );
    }
    let set = shipped::unpacked(data)?;
    if !set.is(&s.id, &s.version) {
        return Err("the package is another set or version than the list says".into());
    }
    if !set.usable() {
        return Err("no rule can be used".into());
    }
    Ok(())
}

/// Whether the program looks for updates by itself, once a day.
pub fn automatic(store: &Path) -> bool {
    Updates::read(store).is_ok_and(|u| u.automatic)
}

pub fn set_automatic(store: &Path, on: bool) -> Told<()> {
    let mut updates = Updates::read(store).unwrap_or_default();
    updates.automatic = on;
    updates.write(store)
}

/// The automatic check. `None` when it is off or was done today.
pub fn daily(store: &Path) -> Option<Told<Updated>> {
    let now = crate::category::now_utc();
    due(store, &now).then(|| update(store))
}

fn due(store: &Path, now: &str) -> bool {
    Updates::read(store).is_ok_and(|u| u.automatic && u.checked.get(..10) != now.get(..10))
}

/// When the last check was and what it found, for the page of the sets.
pub fn state(store: &Path) -> String {
    match Updates::read(store) {
        Err(why) => format!("{why}. Only the rules inside the program are used."),
        Ok(u) => {
            let how = match u.automatic {
                true => "The program looks for newer versions once a day, when its window opens.",
                false => "The automatic update is off.",
            };
            match u.checked.as_str() {
                "" => format!("{how} There was no check yet."),
                at => format!("{how} Last check {at} UTC: {}", u.result),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::zip::tests::archive;
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    const NOW: &str = "2027-01-04 08:00:00";

    struct Lab {
        store: PathBuf,
        files: HashMap<String, Vec<u8>>,
        asked: RefCell<Vec<String>>,
    }

    impl Lab {
        fn new(name: &str) -> Self {
            let id = std::process::id();
            Self {
                store: std::env::temp_dir().join(format!("difiro-update-{name}-{id}")),
                files: HashMap::new(),
                asked: RefCell::default(),
            }
        }
        /// Publishes sets: id, version, version in the package, rule file.
        fn publish(&mut self, sets: &[(&str, &str, &str, &str)]) {
            let mut list = Vec::new();
            for (id, version, inner, rule) in sets {
                let data = package(id, inner, rule);
                list.push(json!({"id": id, "title": id, "version": version,
                    "bytes": data.len(), "sha256": sum(&data)}));
                self.files.insert(format!("{TOP}packages/{id}.zip"), data);
            }
            let list = json!({"schema": "difiro.ruleset-index/1", "sets": list});
            let list = serde_json::to_vec(&list).unwrap();
            self.files.insert(format!("{TOP}index.json"), list);
        }
        fn update(&self, now: &str) -> Told<Updated> {
            self.asked.borrow_mut().clear();
            update_at(&self.store, now, &|path, longest| {
                self.asked.borrow_mut().push(path[TOP.len()..].to_owned());
                match self.files.get(path) {
                    Some(data) if data.len() > longest => Err(http::TOO_LONG),
                    Some(data) => Ok((200, data.clone())),
                    None => Ok((404, Vec::new())),
                }
            })
        }
        fn names(&self) -> Vec<String> {
            let list = std::fs::read_dir(self.store.join(FOLDER)).unwrap();
            let mut names: Vec<_> = list
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
        fn used(&self, id: &str) -> Held {
            let mut held = shipped::open(&self.store, id);
            assert_eq!(held.len(), 1);
            held.remove(0)
        }
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.store);
        }
    }

    fn package(id: &str, version: &str, rule: &str) -> Vec<u8> {
        let m = json!({"schema": MANIFEST_SCHEMA, "id": id, "title": id, "version": version,
            "license": "CC0-1.0",
            "files": [{"path": "a.yar", "bytes": rule.len(), "sha256": sum(rule.as_bytes())}]});
        let m = serde_json::to_vec(&m).unwrap();
        archive(&[("a.yar", rule.as_bytes()), (MANIFEST, &m)], 0)
    }

    const RULE: &str = "rule New { condition: true }";

    #[test]
    fn a_newer_version_takes_the_place_of_the_shipped_one() {
        let mut lab = Lab::new("newer");
        lab.publish(&[
            ("eset", "2099.1.2", "2099.1.2", RULE),
            ("gcti", "2000.1.1", "2000.1.1", RULE),
            ("fresh", "1", "1", RULE),
        ]);
        let done = lab.update(NOW).unwrap();
        assert_eq!((done.updated.len(), done.same), (2, 1));
        assert_eq!(done.problems, Vec::<String>::new());
        assert!(!done.updated[0].before.is_empty() && done.updated[1].before.is_empty());
        // An older version is not even asked for.
        let asked = ["index.json", "packages/eset.zip", "packages/fresh.zip"];
        assert_eq!(*lab.asked.borrow(), asked);
        assert_eq!(lab.used("eset").label, "eset 2099.1.2");
        assert_eq!(lab.used("fresh").files.len(), 1);
        assert_ne!(lab.used("gcti").label, "gcti 2000.1.1");
        assert!(shipped::has(&lab.store, "fresh"));
        assert_eq!(shipped::latest(&lab.store, "").len(), 8);

        // Nothing new, then the next version. The old package goes.
        let done = lab.update(NOW).unwrap();
        assert_eq!((done.updated.len(), done.same), (0, 3));
        assert_eq!(done.told(), "All rule sets are up to date.");
        lab.publish(&[("eset", "2099.1.10", "2099.1.10", RULE)]);
        assert_eq!(lab.update(NOW).unwrap().updated[0].before, "2099.1.2");
        assert_eq!(
            lab.names(),
            ["eset_2099.1.10.zip", "fresh_1.zip", "updates.json"]
        );
    }

    #[test]
    fn a_package_that_is_not_as_listed_is_not_used() {
        let mut lab = Lab::new("wrong");
        let shipped = lab.used("eset").label;
        lab.publish(&[
            ("eset", "2099.1.1", "2099.1.1", RULE),
            ("gcti", "2099.1.1", "2098.1.1", RULE),
            ("bartblaze", "2099.1.1", "2099.1.1", "rule Broken {"),
            ("reversinglabs", "2099.1.1", "2099.1.1", RULE),
        ]);
        let eset = format!("{TOP}packages/eset.zip");
        let mut data = lab.files[&eset].clone();
        data[40] ^= 1;
        lab.files.insert(eset, data);
        lab.files
            .remove(&format!("{TOP}packages/reversinglabs.zip"));
        let done = lab.update(NOW).unwrap();
        assert_eq!(done.updated, []);
        for (why, part) in done.problems.iter().zip([
            "eset: the checksum",
            "gcti: the package is another",
            "bartblaze: no rule",
            "reversinglabs: the service answered with HTTP 404",
        ]) {
            assert!(why.starts_with(part), "{why}");
        }
        assert_eq!(done.problems.len(), 4);
        assert_eq!(lab.names(), ["updates.json"]);
        assert_eq!(lab.used("eset").label, shipped);
    }

    #[test]
    fn a_changed_download_is_told_and_comes_again() {
        let mut lab = Lab::new("changed");
        let own = lab.used("eset").label;
        lab.publish(&[("eset", "2099.1.1", "2099.1.1", RULE)]);
        lab.update(NOW).unwrap();
        let path = lab.store.join(FOLDER).join("eset_2099.1.1.zip");
        std::fs::write(&path, b"PK").unwrap();
        // A scan uses the version of the program and says so.
        let held = shipped::open(&lab.store, "eset");
        assert_eq!((held.len(), &held[0].label), (2, &own));
        let (place, why) = &held[1].files[0];
        assert_eq!(*place, notes(&lab.store));
        assert!(why.as_ref().unwrap_err().contains("eset_2099.1.1.zip"));
        assert!(shipped::open(&lab.store, "gcti").len() == 1);
        let mut r = Reading::new("rulesets");
        let mut rows = [Vec::new(), Vec::new(), Vec::new()];
        shipped::rows(&mut r, &lab.store, &mut rows);
        assert_eq!((rows[0].len(), rows[1].len()), (7, 7));
        r.table("rulesets", Vec::new());
        let page = r.finish().unwrap().to_string();
        assert!(page.contains("changed after it was downloaded"), "{page}");

        assert_eq!(lab.update(NOW).unwrap().updated.len(), 1);
        assert_eq!(lab.used("eset").label, "eset 2099.1.1");
    }

    #[test]
    fn a_check_without_a_network_changes_nothing_and_waits_a_day() {
        let lab = Lab::new("offline");
        assert!(due(&lab.store, NOW));
        let why = update_at(&lab.store, NOW, &|_, _| Err(12007)).unwrap_err();
        assert!(why.contains("network"), "{why}");
        assert!(state(&lab.store).contains(&why));
        assert!(!due(&lab.store, "2027-01-04 23:59:59"));
        assert!(due(&lab.store, "2027-01-05 00:00:00"));
        set_automatic(&lab.store, false).unwrap();
        assert!(!automatic(&lab.store) && !due(&lab.store, "2027-01-05 00:00:00"));
        assert!(state(&lab.store).starts_with("The automatic update is off."));
        // An explicit check keeps the choice.
        let _ = update_at(&lab.store, NOW, &|_, _| Err(12029));
        assert!(!automatic(&lab.store));
        // So does a damaged list: it is not taken for a yes.
        std::fs::write(notes(&lab.store), b"{").unwrap();
        let held = shipped::open(&lab.store, "eset");
        assert_eq!((held.len(), held[0].files[0].1.is_err()), (2, true));
        assert!(!automatic(&lab.store) && !due(&lab.store, NOW));
        let _ = update_at(&lab.store, NOW, &|_, _| Err(12029));
        assert!(!automatic(&lab.store) && Updates::read(&lab.store).is_ok());
    }

    #[test]
    fn nothing_is_asked_when_nothing_can_be_kept() {
        let lab = Lab::new("closed");
        std::fs::create_dir_all(&lab.store).unwrap();
        std::fs::write(lab.store.join(FOLDER), b"a file").unwrap();
        let why = update_at(&lab.store, NOW, &|_, _| panic!("asked")).unwrap_err();
        assert!(why.contains("cannot be written"), "{why}");
        assert_eq!(shipped::latest(&lab.store, "eset").len(), 1);
    }

    #[test]
    fn a_set_of_the_examiner_stays_in_use() {
        let mut lab = Lab::new("own");
        lab.publish(&[("eset", "2099.1.1", "2099.1.1", RULE)]);
        lab.update(NOW).unwrap();
        let path = lab.store.join("mine.zip");
        std::fs::write(
            &path,
            package("ESET", "0.1", "rule Mine { condition: true }"),
        )
        .unwrap();
        let wanted = Wanted {
            path: path.to_string_lossy().into(),
            ..Wanted::default()
        };
        add_at(&lab.store, &wanted, NOW).unwrap();
        assert_eq!(lab.used("eset").label, "ESET 0.1");
        assert_eq!(shipped::latest(&lab.store, "").len(), 6);
        assert_eq!(shipped::open(&lab.store, "").len(), 7);
    }
}
