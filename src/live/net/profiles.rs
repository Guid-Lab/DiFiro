//! UI-27. Browser profile folders of an account and their files.
use super::{exists, under};
use crate::live::file::{User, list, read};
use crate::live::folders::personal;
use crate::sqlite::{READ_MAX, set};
use std::path::{Path, PathBuf};

const LOCAL: &str = "AppData/Local";
const ROAMING: &str = "AppData/Roaming";

/// Folders with the profiles of a Chromium browser, or with the profile.
const CHROMIUM: &[(&str, &str, &str)] = &[
    ("Chrome", LOCAL, "Google/Chrome/User Data"),
    ("Chrome Beta", LOCAL, "Google/Chrome Beta/User Data"),
    ("Chrome Dev", LOCAL, "Google/Chrome Dev/User Data"),
    ("Chrome Canary", LOCAL, "Google/Chrome SxS/User Data"),
    ("Edge", LOCAL, "Microsoft/Edge/User Data"),
    ("Edge Beta", LOCAL, "Microsoft/Edge Beta/User Data"),
    ("Edge Dev", LOCAL, "Microsoft/Edge Dev/User Data"),
    ("Edge Canary", LOCAL, "Microsoft/Edge SxS/User Data"),
    ("Chromium", LOCAL, "Chromium/User Data"),
    ("Brave", LOCAL, "BraveSoftware/Brave-Browser/User Data"),
    ("Vivaldi", LOCAL, "Vivaldi/User Data"),
    ("Yandex", LOCAL, "Yandex/YandexBrowser/User Data"),
    ("Avast Secure", LOCAL, "AVAST Software/Browser/User Data"),
    ("AVG Secure", LOCAL, "AVG/Browser/User Data"),
    ("Comodo Dragon", LOCAL, "Comodo/Dragon/User Data"),
    ("Opera", ROAMING, "Opera Software/Opera Stable"),
    ("Opera GX", ROAMING, "Opera Software/Opera GX Stable"),
    (
        "DuckDuckGo",
        LOCAL,
        "Packages/DuckDuckGo.DesktopBrowser_ya2fgkz3nks94/LocalState/EBWebView",
    ),
    (
        "DuckDuckGo",
        LOCAL,
        "Packages/DuckDuckGo.DesktopBrowser_ya2fgkz3nks94/LocalState/DDGWebView",
    ),
];

/// Folders with `profiles.ini` and `Profiles` of a Firefox browser.
const FIREFOX: &[(&str, &str, &str)] = &[
    ("Firefox", ROAMING, "Mozilla/Firefox"),
    (
        "Firefox",
        LOCAL,
        "Packages/Mozilla.Firefox_n80bbvh6b1yt2/LocalCache/Roaming/Mozilla/Firefox",
    ),
    ("LibreWolf", ROAMING, "librewolf"),
    ("Waterfox", ROAMING, "Waterfox"),
    ("Zen", ROAMING, "zen"),
    ("Pale Moon", ROAMING, "Moonchild Productions/Pale Moon"),
];

const TOR: &str = "Desktop/Tor Browser/Browser/TorBrowser/Data/Browser";

const THUNDERBIRD: &[(&str, &str, &str)] = &[
    ("Thunderbird", ROAMING, "Thunderbird"),
    (
        "Thunderbird",
        LOCAL,
        "Packages/MozillaThunderbird.MZLA_h5892qc0xkpca/LocalCache/Roaming/Thunderbird",
    ),
];

const INI_MAX: u64 = 1 << 20;

pub struct Profile {
    pub user: String,
    pub browser: &'static str,
    pub name: String,
    pub path: PathBuf,
    pub firefox: bool,
}

/// Folders that could not be listed go to `failed`.
type Failed = Vec<(String, String)>;

fn folders(path: &Path, failed: &mut Failed) -> Vec<(String, PathBuf)> {
    match list(path) {
        Ok(all) => all
            .into_iter()
            .filter(|e| e.path().is_dir())
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
            .collect(),
        Err(e) => {
            failed.push((path.display().to_string(), e));
            Vec::new()
        }
    }
}

fn has(path: &Path, files: &[&str]) -> bool {
    files.iter().any(|f| path.join(f).is_file())
}

fn chromium(user: &User, out: &mut Vec<Profile>, failed: &mut Failed) {
    for (browser, area, root) in CHROMIUM {
        let root = personal(&user.path, &format!("{area}/{root}"));
        let mut all = folders(&root, failed);
        // Opera keeps its first profile in the folder itself.
        all.insert(0, ("Default".into(), root));
        for (name, path) in all {
            if has(&path, &["Preferences", "History"]) {
                out.push(Profile {
                    user: user.name.clone(),
                    browser,
                    name,
                    path,
                    firefox: false,
                });
            }
        }
    }
}

/// Folders outside of `Profiles` that `profiles.ini` names.
fn elsewhere(root: &Path) -> Vec<PathBuf> {
    let Ok(ini) = read(&root.join("profiles.ini"), INI_MAX) else {
        return Vec::new();
    };
    let ini = String::from_utf8_lossy(&ini);
    let (mut out, mut path, mut relative) = (Vec::new(), None, true);
    for line in ini.lines().map(str::trim).chain(["["]) {
        if line.starts_with('[') {
            if let Some(p) = path.take().filter(|_| !relative) {
                out.push(PathBuf::from(p));
            }
            relative = true;
        } else if let Some(p) = line.strip_prefix("Path=") {
            path = Some(p.to_owned());
        } else if let Some(v) = line.strip_prefix("IsRelative=") {
            relative = v != "0";
        }
    }
    out
}

fn mozilla(
    user: &User,
    roots: &[(&'static str, &str, &str)],
    out: &mut Vec<Profile>,
    failed: &mut Failed,
) {
    let mut add = |browser, name: String, path: PathBuf| {
        if has(&path, &["prefs.js", "places.sqlite", "extensions.json"])
            && !out.iter().any(|p| p.path == path)
        {
            out.push(Profile {
                user: user.name.clone(),
                browser,
                name,
                path,
                firefox: true,
            });
        }
    };
    for (browser, area, root) in roots {
        let root = personal(&user.path, &format!("{area}/{root}"));
        for (name, path) in folders(&root.join("Profiles"), failed) {
            add(browser, name, path);
        }
        for path in elsewhere(&root) {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            add(browser, name.into_owned(), path.clone());
        }
    }
}

pub fn browsers(user: &User) -> (Vec<Profile>, Failed) {
    let (mut out, mut failed) = (Vec::new(), Vec::new());
    chromium(user, &mut out, &mut failed);
    mozilla(user, FIREFOX, &mut out, &mut failed);
    let tor = under(&user.path, TOR);
    for (name, path) in folders(&tor, &mut failed) {
        if has(&path, &["places.sqlite"]) {
            out.push(Profile {
                user: user.name.clone(),
                browser: "Tor Browser",
                name,
                path,
                firefox: true,
            });
        }
    }
    (out, failed)
}

pub fn thunderbird(user: &User) -> (Vec<Profile>, Failed) {
    let (mut out, mut failed) = (Vec::new(), Vec::new());
    mozilla(user, THUNDERBIRD, &mut out, &mut failed);
    (out, failed)
}

/// The bytes of a profile file. `None` when it is missing.
pub fn bytes(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, String> {
    match exists(path)? {
        Some(m) if m.is_file() => read(path, limit).map(Some),
        _ => Ok(None),
    }
}

/// A database with the changes that wait in its WAL file.
pub fn database(path: &Path) -> Result<Option<set::Loaded>, String> {
    let Some(main) = bytes(path, READ_MAX)? else {
        return Ok(None);
    };
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    let wal = bytes(Path::new(&wal), READ_MAX)
        .map_err(|e| format!("the write-ahead log: {e}"))?
        .unwrap_or_default();
    Ok(Some(set::from_bytes(
        &path.display().to_string(),
        main,
        wal,
    )))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::evtx::sample::dir;
    use std::fs;

    pub fn user(path: PathBuf) -> User {
        User {
            name: "anna".into(),
            sid: "S-1-5-21-1-2-3-1001".into(),
            path,
        }
    }

    #[test]
    fn profiles_of_both_families_are_found() {
        let d = dir("live-profiles");
        let home = d.0.as_path();
        let put = |rel: &str, body: &str| {
            let p = under(home, rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, body).unwrap();
        };
        let chrome = "AppData/Local/Google/Chrome/User Data";
        put(&format!("{chrome}/Default/Preferences"), "{}");
        put(&format!("{chrome}/Profile 1/History"), "");
        put(&format!("{chrome}/Crashpad/metadata"), "");
        put(
            "AppData/Roaming/Opera Software/Opera Stable/Preferences",
            "{}",
        );
        let firefox = "AppData/Roaming/Mozilla/Firefox";
        put(&format!("{firefox}/Profiles/a.default/prefs.js"), "");
        put("Else/b.work/places.sqlite", "");
        let ini = format!(
            "[Profile0]\nPath=Profiles/a.default\nIsRelative=1\n[Profile1]\nIsRelative=0\nPath={}\n",
            under(home, "Else/b.work").display()
        );
        put(&format!("{firefox}/profiles.ini"), &ini);
        let (all, failed) = browsers(&user(home.into()));
        assert!(failed.is_empty());
        let names: Vec<_> = all.iter().map(|p| (p.browser, p.name.as_str())).collect();
        assert_eq!(
            names,
            [
                ("Chrome", "Default"),
                ("Chrome", "Profile 1"),
                ("Opera", "Default"),
                ("Firefox", "a.default"),
                ("Firefox", "b.work"),
            ]
        );
        assert!(thunderbird(&user(home.into())).0.is_empty());
        assert!(browsers(&user(home.join("missing"))).0.is_empty());
    }

    #[test]
    fn a_missing_database_is_no_error() {
        let d = dir("live-database");
        assert!(database(&d.0.join("History")).unwrap().is_none());
        fs::write(d.0.join("History"), "no database").unwrap();
        let got = database(&d.0.join("History")).unwrap().unwrap();
        assert_eq!(got.report.state, "rejected");
        assert!(got.pager().is_none());
    }
}
