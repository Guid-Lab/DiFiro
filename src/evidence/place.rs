//! UI-28. What the program can fill in by itself: where to save, the case,
//! the operator and the name of the session.
use crate::live::win;
use crate::{Error, Result, batch, storage};
use serde::Serialize;
use std::path::{Path, PathBuf};

const FIXED: u32 = 3;
const REMOVABLE: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Place {
    pub folder: PathBuf,
    pub about: String,
    pub free: Option<u64>,
    /// Saving there changes the computer under examination.
    pub examined: bool,
}

/// Sortable UTC with seven digits, also outside Windows.
pub fn now() -> String {
    const EPOCH: u64 = 116_444_736_000_000_000;
    let ticks = crate::now().map_or(0, |n| u64::try_from(n / 100).unwrap_or(0));
    crate::grid::clock(&crate::original::utc(EPOCH + ticks))
}

/// "2026-12-23 14:32:05 UTC" as "20261223-1432".
fn stamp(utc: &str) -> String {
    let digits: String = utc.chars().filter(char::is_ascii_digit).collect();
    match (digits.get(..8), digits.get(8..12)) {
        (Some(day), Some(time)) => format!("{day}-{time}"),
        _ => "session".into(),
    }
}

fn computer() -> String {
    let name = crate::station::Station::current().name;
    let word: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    match word.trim_matches('-') {
        _ if name == crate::station::UNKNOWN => "computer".into(),
        "" => "computer".into(),
        word => word.to_owned(),
    }
}

pub fn case_id() -> String {
    let stamp = stamp(&now());
    let day = stamp.split('-').next().unwrap_or_default();
    format!("{}-{day}", computer())
}

pub fn operator() -> String {
    ["USERNAME", "USER"]
        .iter()
        .find_map(|v| std::env::var(v).ok())
        .filter(|n| crate::label(n))
        .unwrap_or_else(|| "operator".into())
}

pub fn rights() -> &'static str {
    match crate::rights::Rights::current() {
        crate::rights::Rights::Administrator => "Administrator",
        crate::rights::Rights::Standard => "Standard user",
        crate::rights::Rights::Unknown => "Not checked",
    }
}

/// Makes a new folder. A second session in one minute gets a number.
pub(super) fn session(folder: &Path, utc: &str) -> Result<(String, PathBuf)> {
    let base = format!("{}-{}", computer(), stamp(utc));
    for n in 1..100 {
        let name = match n {
            1 => base.clone(),
            _ => format!("{base}-{n}"),
        };
        let dir = folder.join(&name);
        let used = |p: &Path| std::fs::symlink_metadata(p).is_ok();
        if !batch::portable(&name) || used(&dir) || used(&folder.join(format!("{name}.sha256"))) {
            continue;
        }
        storage::new_dir(&dir)?;
        return Ok((name, dir));
    }
    Err(Error::Invalid(
        "No free name for the session in this folder.".into(),
    ))
}

fn letter(path: &Path) -> Option<char> {
    let text = path.to_string_lossy();
    let mut chars = text.trim_start_matches(r"\\?\").chars();
    let letter = chars.next()?.to_ascii_uppercase();
    (letter.is_ascii_uppercase() && chars.next() == Some(':')).then_some(letter)
}

fn documents() -> PathBuf {
    let shell = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
    let known = win::Key::open(win::Root::CurrentUser, shell)
        .ok()
        .and_then(|key| win::text(&key, "Personal"))
        .map(|path| PathBuf::from(win::expand(&path)))
        .filter(|path| path.is_absolute());
    let home = || {
        ["USERPROFILE", "HOME"]
            .iter()
            .find_map(std::env::var_os)
            .map(|home| PathBuf::from(home).join("Documents"))
    };
    known.or_else(home).unwrap_or_default()
}

/// A folder may not exist yet. Its nearest parent answers.
fn known(path: &Path) -> Option<&Path> {
    path.ancestors().find(|p| p.is_dir())
}

/// What the program knows about a folder that a person chose.
pub fn about(folder: &Path) -> Place {
    let drives = win::drives();
    let drive = letter(folder).and_then(|l| drives.iter().find(|d| d.letter == l));
    let kind = drive.map_or(0, |d| d.kind);
    Place {
        folder: folder.to_owned(),
        about: match kind {
            REMOVABLE => "Removable drive",
            FIXED => "Drive of this computer",
            4 => "Network drive",
            5 => "Read-only disc",
            _ if folder.to_string_lossy().starts_with(r"\\") => "Network folder",
            _ => "Folder",
        }
        .into(),
        free: known(folder).and_then(|p| difiro_disk_space::available(p).ok()),
        examined: kind == FIXED,
    }
}

/// Where a session can be saved, the best place first: the drive the program
/// runs from, other removable drives, then the documents of the account.
pub fn places() -> Vec<Place> {
    let system = std::env::var_os("SystemDrive").and_then(|d| letter(Path::new(&d)));
    let own = std::env::current_exe().ok().and_then(|p| letter(&p));
    let drives = win::drives();
    let mut letters: Vec<char> = drives
        .iter()
        .filter(|d| d.space.is_ok() && Some(d.letter) != system)
        .filter(|d| d.kind == REMOVABLE || (d.kind == FIXED && Some(d.letter) == own))
        .map(|d| d.letter)
        .collect();
    letters.sort_by_key(|l| (Some(*l) != own, *l));
    let mut places: Vec<Place> = letters
        .into_iter()
        .map(|l| about(Path::new(&format!(r"{l}:\DiFiro"))))
        .collect();
    let documents = documents();
    if documents.is_absolute() {
        places.push(about(&documents.join("DiFiro")));
    }
    places
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_name_is_short_and_sortable() {
        assert_eq!(stamp("2026-12-23 14:32:05 UTC"), "20261223-1432");
        assert_eq!(stamp("Not available"), "session");
        assert_eq!(letter(Path::new(r"\\?\e:\DiFiro")), Some('E'));
        assert_eq!(letter(Path::new(r"\\server\share")), None);
        assert!(now().starts_with("20") && now().ends_with(" UTC"));
    }
}
