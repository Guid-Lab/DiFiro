//! UI-27. What people used the computer for: browsers, mail, cloud folders
//! and stored credentials of every account.
use super::file::{self, User};
use super::folders;
use super::reading::{Reading, io, windows};
use super::win::{Key, Root};
use serde_json::{Value, json};
use std::fs::Metadata;
use std::path::{Path, PathBuf};

pub mod accounts;
pub mod addins;
pub mod browsers;
pub mod cloud;
pub mod credentials;
pub mod extensions;
pub mod mail;
pub mod profiles;
pub mod vaults;

/// `relative` is written with `/`, the path gets the separator of the system.
pub(super) fn under(base: &Path, relative: &str) -> PathBuf {
    relative.split('/').fold(base.to_owned(), |p, s| p.join(s))
}

/// Accounts whose folder can be read. The others are named once.
pub(super) fn homes(r: &mut Reading, table: &str) -> Vec<User> {
    let mut users = file::users(r, table);
    users.retain(|u| {
        let got = file::list(&u.path).map(drop);
        r.take(table, u.path.display().to_string(), got).is_some()
    });
    users
}

pub(super) const REMOTE: &str = "on the network, not opened";

/// A path of another computer. A setting may name one, it is never opened.
pub(super) fn remote(path: &Path) -> bool {
    const DRIVE_REMOTE: u32 = 4;
    let text = path.display().to_string();
    match text.as_bytes() {
        [b'\\' | b'/', b'\\' | b'/', ..] => true,
        [letter, b':', ..] => super::win::drive_type(*letter).is_ok_and(|k| k == DRIVE_REMOTE),
        _ => false,
    }
}

/// Whether a folder or a file is there. Only a missing one is not an error.
pub(super) fn exists(path: &Path) -> Result<Option<std::fs::Metadata>, String> {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    if remote(path) {
        return Err(REMOTE.into());
    }
    match std::fs::metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if matches!(e.kind(), NotFound | NotADirectory) => Ok(None),
        Err(e) => Err(io(&e)),
    }
}

/// Files and folders of a folder. Links are left out.
pub(super) fn entries(r: &mut Reading, table: &str, folder: &Path) -> Vec<(PathBuf, Metadata)> {
    let got = file::list(folder);
    let all = r.take(table, folder.display().to_string(), got);
    let facts = |e: std::fs::DirEntry| {
        let path = e.path();
        let m = e.metadata().map_err(|why| io(&why));
        let m = r.take(table, path.display().to_string(), m)?;
        Some((path, m))
    };
    all.unwrap_or_default()
        .into_iter()
        .filter_map(facts)
        .filter(|(_, m)| !m.is_symlink())
        .collect()
}

/// Files and folders looked at below the usual folders of an account.
const ENTRIES: usize = 50_000;
const DEPTH: u32 = 6;

/// Everything below the folders where an account keeps its own files. `each`
/// also gets the name of the folder where the search began.
pub(super) fn documents(
    r: &mut Reading,
    table: &str,
    user: &User,
    mut each: impl FnMut(&mut Reading, &Path, &Metadata, &str),
) {
    let own = folders::relative(&user.path, "Documents");
    let mut folders = Vec::new();
    for (path, m) in entries(r, table, &user.path) {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let usual = ["Desktop", &own, "Downloads"].contains(&&*name);
        if m.is_dir() && (usual || name.starts_with("OneDrive")) {
            let name = name.into_owned();
            folders.push((path, name, 0));
        }
    }
    let mut seen = 0;
    while let Some((folder, from, depth)) = folders.pop() {
        for (path, m) in entries(r, table, &folder) {
            seen += 1;
            if seen > ENTRIES {
                let why = format!("more than {ENTRIES} files and folders, the rest is not listed");
                r.unread(table, user.path.display().to_string(), why);
                return;
            }
            each(r, &path, &m, &from);
            if m.is_dir() && depth < DEPTH && !cloud_only(attributes(&m)) {
                folders.push((path, from.clone(), depth + 1));
            }
        }
    }
}

/// `state` of a path that a setting names, with the size and times of what is there.
pub(super) fn place(r: &mut Reading, table: &str, path: &Path) -> Value {
    let failed = |state: &str, why: &str| {
        let not = unread(why);
        json!({ "state": state, "size": not, "modified": not, "created": not })
    };
    match exists(path) {
        Ok(Some(m)) => {
            let mut row = file::facts(&m);
            row["state"] = match cloud_only(attributes(&m)) {
                true => "Cloud only".into(),
                false => "Found".into(),
            };
            row
        }
        Ok(None) => json!({ "state": "Missing" }),
        Err(why) if why == REMOTE => failed("On the network", REMOTE),
        Err(why) => {
            r.unread(table, path.display().to_string(), &why);
            failed("Read failed", &why)
        }
    }
}

/// `in_progress` as `In progress`.
pub(super) fn label(code: &str) -> String {
    let text = code.replace('_', " ");
    let mut c = text.chars();
    c.next()
        .map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

pub(super) fn labels(codes: &[&str]) -> Vec<String> {
    codes.iter().map(|c| label(c)).collect()
}

/// Newest first by the text of a time column. Rows without a time go last.
pub(super) fn newest_first(rows: &mut [Value], at: &str) {
    rows.sort_by(|a, b| {
        let time = |v: &Value| v[at].as_str().map(str::to_owned);
        time(b).cmp(&time(a))
    });
}

/// Accounts with their part of the registry. Windows loads it at sign-in.
pub(super) fn signed_in(r: &mut Reading, table: &str) -> Vec<(User, Key)> {
    let users = file::users(r, table);
    let open = |u: User| {
        let got = Key::open(Root::Users, &u.sid).map_err(|e| match e {
            2 => "not signed in".to_owned(),
            e => windows(e),
        });
        let key = r.take(table, format!("Registry of {}", u.name), got)?;
        Some((u, key))
    };
    users.into_iter().filter_map(open).collect()
}

/// Every account without a readable registry is named, and nothing read is never silent.
#[cfg(test)]
pub(super) fn accounts_are_said(v: &Value, table: &'static str) -> bool {
    let mut r = Reading::new(table);
    let read = !signed_in(&mut r, table).is_empty();
    let said = v["unread"].as_array().unwrap();
    let expected = r.finish().unwrap()["unread"].as_array().unwrap().clone();
    (read || !expected.is_empty()) && expected.iter().all(|e| said.contains(e))
}

/// UTF-16 text of a binary registry value, up to its zero.
pub(super) fn wide(data: &[u8]) -> String {
    let units = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&b| u16::from_le_bytes(b))
        .take_while(|&u| u != 0);
    char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// A cell for a value that could not be read.
pub(super) fn unread(why: &str) -> Value {
    json!({ "state": "failed", "error": why })
}

pub(super) fn attributes(m: &std::fs::Metadata) -> u32 {
    #[cfg(windows)]
    {
        std::os::windows::fs::MetadataExt::file_attributes(m)
    }
    #[cfg(not(windows))]
    {
        let _ = m;
        0
    }
}

/// Reading the content would make a cloud program download the file: offline,
/// recall on open, recall on data access.
pub(super) const fn cloud_only(attributes: u32) -> bool {
    attributes & (0x1000 | 0x4_0000 | 0x40_0000) != 0
}
