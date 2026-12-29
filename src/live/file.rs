//! UI-27. Files, folders and accounts of the running system, read only.
use super::reading::{Reading, io, time, windows};
use super::win::{Key, Root, expand, text};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, DirEntry, Metadata};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const PROFILES: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

/// The folder of Windows, as in %SystemRoot%.
pub fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot").map_or_else(|| r"C:\Windows".into(), PathBuf::from)
}

/// A profile folder of a person, not of a service.
#[derive(Debug, Clone)]
pub struct User {
    pub name: String,
    pub sid: String,
    pub path: PathBuf,
}

/// Accounts with a profile on this computer.
pub fn users(r: &mut Reading, table: &str) -> Vec<User> {
    let place = format!(r"HKLM\{PROFILES}");
    let got = Key::open(Root::LocalMachine, PROFILES).and_then(|k| Ok((k.subkeys()?, k)));
    let Some((all, key)) = r.take(table, place, got.map_err(windows)) else {
        return Vec::new();
    };
    let mut users: Vec<_> = all
        .into_iter()
        .filter(|k| k.name.starts_with("S-1-5-21-") || k.name.starts_with("S-1-12-1-"))
        .filter_map(|k| {
            let path = expand(&text(&key.child(&k.name).ok()?, "ProfileImagePath")?);
            let name = path.rsplit('\\').next().unwrap_or(&path).to_owned();
            Some(User {
                name,
                sid: k.name,
                path: path.into(),
            })
        })
        .collect();
    users.sort_by_key(|u| u.name.to_lowercase());
    users
}

/// Entries of a folder by name. A missing folder has none.
pub fn list(folder: &Path) -> Result<Vec<DirEntry>, String> {
    let all = match fs::read_dir(folder) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        all => all.map_err(|e| io(&e))?,
    };
    let mut all = all.collect::<Result<Vec<_>, _>>().map_err(|e| io(&e))?;
    all.sort_by_key(|e| e.file_name().to_string_lossy().to_lowercase());
    Ok(all)
}

/// Copies of files that `read` takes instead of the files themselves.
#[derive(Default)]
struct Copies {
    of: HashMap<String, PathBuf>,
    used: BTreeSet<String>,
}

thread_local! {
    static COPIES: RefCell<Copies> = RefCell::default();
}

/// The name under which `with_copies` knows a file.
pub fn key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

/// Runs `work` with copies in place of their files, so that a result and the
/// saved file have the same bytes. Also returns the files whose copy was read.
pub fn with_copies<T>(
    of: HashMap<String, PathBuf>,
    work: impl FnOnce() -> T,
) -> (T, BTreeSet<String>) {
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            COPIES.take();
        }
    }
    COPIES.set(Copies {
        of,
        used: BTreeSet::new(),
    });
    let _clear = Clear;
    let done = work();
    (done, COPIES.take().used)
}

fn copied(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let copy = COPIES.with_borrow(|c| c.of.get(&key(path)).cloned())?;
    let mut data = Vec::new();
    let file = fs::File::open(copy).ok()?;
    file.take(limit + 1).read_to_end(&mut data).ok()?;
    COPIES.with_borrow_mut(|c| c.used.insert(key(path)));
    Some(data)
}

/// The whole file. One that Windows keeps open is read from its volume.
pub fn read(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let open = |path: &Path| -> std::io::Result<Vec<u8>> {
        let mut data = Vec::new();
        fs::File::open(path)?
            .take(limit + 1)
            .read_to_end(&mut data)?;
        Ok(data)
    };
    let data = match copied(path, limit).map_or_else(|| open(path), Ok) {
        Ok(data) => data,
        Err(e) if matches!(e.raw_os_error(), Some(5 | 32 | 33)) && cfg!(windows) => {
            super::volume::file(path, limit).map_err(|raw| match e.raw_os_error() {
                Some(5) => io(&e),
                _ => format!("{}, {raw}", io(&e)),
            })?
        }
        Err(e) => return Err(io(&e)),
    };
    if data.len() as u64 > limit {
        return Err(format!("larger than {} MB", limit >> 20));
    }
    Ok(data)
}

fn filetime(t: std::io::Result<SystemTime>) -> Value {
    let since = t.ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    since.map_or(Value::Null, |d| {
        time(116_444_736_000_000_000 + (d.as_nanos() / 100) as u64)
    })
}

/// size, created, modified, accessed.
pub fn facts(m: &Metadata) -> Value {
    json!({
        "size": m.is_file().then_some(m.len()),
        "created": filetime(m.created()),
        "modified": filetime(m.modified()),
        "accessed": filetime(m.accessed()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_folder_is_empty_and_a_large_file_is_refused() {
        let dir = std::env::temp_dir().join(format!("difiro-file-{}", std::process::id()));
        assert!(list(&dir).unwrap().is_empty());
        fs::create_dir_all(&dir).unwrap();
        let one = dir.join("b.bin");
        fs::write(&one, [1, 2, 3]).unwrap();
        fs::write(dir.join("A.bin"), []).unwrap();
        let names: Vec<_> = list(&dir).unwrap().iter().map(|e| e.file_name()).collect();
        assert_eq!(names, ["A.bin", "b.bin"]);
        assert_eq!(read(&one, 3).unwrap(), [1, 2, 3]);
        assert_eq!(read(&one, 2).unwrap_err(), "larger than 0 MB");
        assert!(read(&dir.join("none"), 2).is_err());
        let v = facts(&fs::metadata(&one).unwrap());
        assert_eq!(v["size"], 3);
        assert!(v["modified"].as_str().unwrap().ends_with('Z'));
        fs::remove_dir_all(&dir).unwrap();
    }
}
