//! Folders of a user profile. Windows before Vista has no AppData and names
//! its folders in the language of the system.
use super::win::{Key, Root, expand, text};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const SHELL: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
const PROFILE: &str = r"%USERPROFILE%\";

/// Path since Vista, name in the registry, path of an English system before it.
/// A longer path stands before the one that holds it.
const OLD: &[(&str, &str, &str)] = &[
    (
        "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup",
        "Startup",
        "Start Menu/Programs/Startup",
    ),
    (
        "AppData/Roaming/Microsoft/Windows/Recent",
        "Recent",
        "Recent",
    ),
    ("AppData/Roaming", "AppData", "Application Data"),
    (
        "AppData/Local",
        "Local AppData",
        "Local Settings/Application Data",
    ),
    ("Documents", "Personal", "My Documents"),
];

/// Names chosen by the installed language, from the default profile. Empty
/// since Vista, where the registry holds the new names.
fn local() -> &'static BTreeMap<&'static str, String> {
    static NAMES: OnceLock<BTreeMap<&'static str, String>> = OnceLock::new();
    NAMES.get_or_init(|| {
        let Ok(key) = Key::open(Root::Users, &format!(r".DEFAULT\{SHELL}")) else {
            return BTreeMap::new();
        };
        let of = |name: &'static str| {
            let value = text(&key, name)?;
            let (start, rest) = value.split_at_checked(PROFILE.len())?;
            let own = start.eq_ignore_ascii_case(PROFILE) && !rest.is_empty();
            own.then(|| (name, rest.replace('\\', "/")))
        };
        before_vista_only(OLD.iter().filter_map(|o| of(o.1)).collect())
    })
}

fn before_vista_only(names: BTreeMap<&'static str, String>) -> BTreeMap<&'static str, String> {
    let new = |(path, name, _): &(&str, &str, &str)| {
        path.starts_with("AppData/")
            && names
                .get(name)
                .is_some_and(|n| n.to_ascii_lowercase().starts_with("appdata/"))
    };
    match OLD.iter().any(new) {
        true => BTreeMap::new(),
        false => names,
    }
}

fn before_vista(below: &str, names: &BTreeMap<&'static str, String>) -> String {
    for (new, name, english) in OLD {
        let Some(rest) = below.strip_prefix(new) else {
            continue;
        };
        if rest.is_empty() || rest.starts_with('/') {
            let old = names.get(name).map_or(*english, String::as_str);
            return format!("{old}{rest}");
        }
    }
    below.to_owned()
}

fn join(base: &Path, below: &str) -> PathBuf {
    below.split('/').fold(base.to_path_buf(), |p, n| p.join(n))
}

/// True when the profile keeps program data the way Windows XP did.
fn old(profile: &Path) -> bool {
    let missing = std::fs::symlink_metadata(profile.join("AppData"))
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    missing && join(profile, &before_vista("AppData/Roaming", local())).is_dir()
}

/// Is there a folder with program data in this profile.
pub fn has_data(profile: &Path) -> bool {
    profile.join("AppData").is_dir() || old(profile)
}

/// `below` as this profile names it. Parts are separated by "/".
pub fn relative(profile: &Path, below: &str) -> String {
    match old(profile) {
        true => before_vista(below, local()),
        false => below.to_owned(),
    }
}

/// A path below a profile, given with the names used since Vista.
pub fn personal(profile: &Path, below: &str) -> PathBuf {
    join(profile, &relative(profile, below))
}

/// The startup folder of all users.
pub fn common_startup() -> PathBuf {
    if let Some(data) = std::env::var_os("ProgramData") {
        return PathBuf::from(data).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
    }
    let key = Key::open(Root::LocalMachine, SHELL).ok();
    key.and_then(|k| text(&k, "Common Startup")).map_or_else(
        || expand(r"%ALLUSERSPROFILE%\Start Menu\Programs\Startup").into(),
        |t| expand(&t).into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::sample::dir;

    #[test]
    fn paths_follow_the_release_that_made_the_profile() {
        let d = dir("live-folders");
        let chrome = "AppData/Local/Google/Chrome";
        assert!(!has_data(&d.0));
        assert_eq!(relative(&d.0, chrome), chrome);
        std::fs::create_dir(join(&d.0, &before_vista("AppData/Roaming", local()))).unwrap();
        assert!(has_data(&d.0));
        assert!(relative(&d.0, chrome).ends_with("/Google/Chrome"));
        assert!(!relative(&d.0, chrome).starts_with("AppData"));
        std::fs::create_dir(d.0.join("AppData")).unwrap();
        assert!(has_data(&d.0));
        assert_eq!(relative(&d.0, chrome), chrome);
    }

    #[test]
    fn old_names_are_english_or_those_of_the_system() {
        let none = BTreeMap::new();
        for (new, old) in [
            (
                "AppData/Local/Google/Chrome",
                "Local Settings/Application Data/Google/Chrome",
            ),
            ("AppData/Roaming", "Application Data"),
            ("AppData/RoamingOther/x", "AppData/RoamingOther/x"),
            ("AppData/Roaming/Microsoft/Windows/Recent/x", "Recent/x"),
            (
                "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup",
                "Start Menu/Programs/Startup",
            ),
            (
                "Documents/Virtual Machines",
                "My Documents/Virtual Machines",
            ),
            ("VirtualBox VMs", "VirtualBox VMs"),
        ] {
            assert_eq!(before_vista(new, &none), old);
        }
        let polish = BTreeMap::from([("AppData", "Dane aplikacji".to_owned())]);
        assert_eq!(
            before_vista("AppData/Roaming/Mozilla", &polish),
            "Dane aplikacji/Mozilla"
        );
        assert_eq!(before_vista_only(polish.clone()), polish);
    }

    #[test]
    fn names_of_a_newer_system_do_not_describe_an_old_profile() {
        let newer = BTreeMap::from([
            ("AppData", "AppData/Roaming".to_owned()),
            ("Personal", "Documents".to_owned()),
        ]);
        assert!(before_vista_only(newer).is_empty());
    }
}
