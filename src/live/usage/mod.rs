//! UI-27. Execution and use: Prefetch, Amcache, SRUM, shortcuts, Jump Lists,
//! ShellBags and USB devices.
pub mod amcache;
pub mod jumplists;
pub mod lnk;
pub mod prefetch;
pub mod shellbags;
pub mod srum;
pub mod usb;

use super::file::{self, User};
use super::folders;
use super::reading::{self, Reading};
use crate::Error;
use serde_json::{Value, json};
use std::fs::{DirEntry, Metadata};
use std::path::{Path, PathBuf};

/// Shortcut and Jump List files of all users together.
const MAX_FILES: usize = 8192;

/// Facts of a row that have no column of their own.
#[derive(Default)]
struct Details(Vec<Value>);

impl Details {
    fn add(&mut self, name: &str, value: impl Into<Value>) {
        let value = value.into();
        if !value.is_null() && value != "" {
            self.0.push(json!({"name": name, "value": value}));
        }
    }
}

/// "size_over_limit" of a parser as words.
fn words(code: &str) -> String {
    code.replace('_', " ")
}

/// Why a parser refused the data. Its own sentence is not for the window.
fn refused(e: &Error) -> String {
    let Error::Invalid(text) = e else {
        return reading::failed(e);
    };
    let code = text.split_once('[').and_then(|(_, t)| t.split_once(']'));
    let code = code.map(|c| c.0).filter(|c| {
        c.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    });
    match code {
        Some(c) if !c.is_empty() => format!("damaged or unknown format: {}", words(c)),
        _ => "damaged or unknown format".into(),
    }
}

/// Codes of the anomalies that a parser found, or null.
fn anomalies<'a>(all: impl Iterator<Item = (&'a str, &'a str)>) -> Value {
    let mut codes: Vec<String> = Vec::new();
    for (kind, code) in all {
        let code = words(code);
        if kind == "anomaly" && !codes.contains(&code) {
            codes.push(code);
        }
    }
    if codes.is_empty() {
        Value::Null
    } else {
        format!("Read with anomalies: {}", codes.join(", ")).into()
    }
}

fn has_extension(path: &Path, extension: &str) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(extension))
}

/// One folder to look in, and whose it is.
struct Place {
    user: String,
    name: &'static str,
    path: PathBuf,
}

struct Found {
    user: String,
    folder: &'static str,
    entry: DirEntry,
}

impl Found {
    fn path(&self) -> String {
        self.entry.path().to_string_lossy().into_owned()
    }
}

fn recent(user: &User, name: &'static str, inner: &[&str]) -> Place {
    let recent = "AppData/Roaming/Microsoft/Windows/Recent";
    let mut path = folders::personal(&user.path, recent);
    path.extend(inner);
    let user = user.name.clone();
    Place { user, name, path }
}

fn older_than_8_without(path: &Path) -> bool {
    let missing =
        std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    missing && crate::category::windows_version().is_some_and(|(v, _)| (v.0, v.1) < (6, 2))
}

/// To open a file that is kept only in the cloud would download it.
fn in_cloud(m: &Metadata) -> bool {
    #[cfg(windows)]
    {
        const OFFLINE_OR_RECALL_ON_DATA_ACCESS: u32 = 0x0040_1000;
        std::os::windows::fs::MetadataExt::file_attributes(m) & OFFLINE_OR_RECALL_ON_DATA_ACCESS
            != 0
    }
    #[cfg(not(windows))]
    {
        let _ = m;
        false
    }
}

/// Files in the given folders. A user whose folder refuses is named once.
fn gather(r: &mut Reading, table: &str, places: Vec<Place>, extensions: &[&str]) -> Vec<Found> {
    let mut found = Vec::new();
    let mut refused: Vec<String> = Vec::new();
    let mut cloud = 0;
    for p in places {
        if refused.contains(&p.user) {
            continue;
        }
        let Some(all) = r.take(table, p.path.to_string_lossy(), file::list(&p.path)) else {
            refused.push(p.user);
            continue;
        };
        for entry in all {
            let path = entry.path();
            if !extensions.iter().any(|e| has_extension(&path, e)) {
                continue;
            }
            match entry.metadata() {
                Ok(m) if !m.is_file() => continue,
                Ok(m) if in_cloud(&m) => {
                    cloud += 1;
                    continue;
                }
                _ => {}
            }
            found.push(Found {
                user: p.user.clone(),
                folder: p.name,
                entry,
            });
        }
    }
    if cloud > 0 {
        let text = format!("{cloud} files are kept only in the cloud and were not opened.");
        r.note(table, text);
    }
    if found.len() > MAX_FILES {
        let text = format!("First {MAX_FILES} of {} files are read.", found.len());
        r.note(table, text);
        found.truncate(MAX_FILES);
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder of its own for one test.
    pub(super) struct Dir(pub std::path::PathBuf);
    impl Dir {
        pub fn new(name: &str) -> Self {
            let name = format!("difiro-usage-{name}-{}", std::process::id());
            let dir = std::env::temp_dir().join(name);
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_refusal_is_told_in_english() {
        let e = |t: &str| refused(&Error::Invalid(t.into()));
        assert_eq!(
            e("PF [size_zero]: zły"),
            "damaged or unknown format: size zero"
        );
        assert_eq!(e("REGF: zły plik"), "damaged or unknown format");
        assert_eq!(e("[Zły]"), "damaged or unknown format");
        assert_eq!(anomalies([("info", "a_b")].into_iter()), Value::Null);
        assert_eq!(
            anomalies([("anomaly", "a_b"), ("anomaly", "a_b")].into_iter()),
            "Read with anomalies: a b"
        );
    }
}
