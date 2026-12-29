//! Byte copies of the files behind the categories, with their own entries in
//! the manifest. The tables of a category are read from these copies where
//! the reader takes whole files.
use super::{File, MIN_FREE, State, place};
use crate::category;
use crate::live::disk::{self, content::source, usn};
use crate::live::reading::{Reading, io};
use crate::live::{file, folders, logs, net, usage, volume};
use crate::{Error, Result, ensure, storage};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, Metadata};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

pub const FOLDER: &str = "originals";
/// Copies whose own path would be too long, or whose name is taken.
const LONG: &str = "originals/long/";
/// The limits of Windows for a folder and for a file, with a small reserve.
const MAX_FOLDER: usize = 240;
const MAX_PATH: usize = 255;
pub const STOPPED: &str = "Stopped by the operator";
pub const WARNING: &str = "The original files are complete and nothing in them is hidden. They can hold passwords, for example in a logged command line or in the registry. The files that Windows and browsers keep for passwords, cookies and account hashes are never copied.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Method {
    #[serde(rename = "File copy")]
    File,
    #[serde(rename = "Raw volume read")]
    Volume,
}

impl Method {
    pub fn title(self) -> &'static str {
        match self {
            Self::File => "File copy",
            Self::Volume => "Raw volume read",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Original {
    /// The first category that needed the file.
    pub category: String,
    /// The full path on the examined computer.
    pub source: String,
    pub state: State,
    /// Why there is no copy, or what to know about it.
    pub detail: String,
    pub method: Option<Method>,
    /// The times of the source, taken before it was opened.
    pub created_utc: Option<String>,
    pub modified_utc: Option<String>,
    pub accessed_utc: Option<String>,
    pub copied_utc: Option<String>,
    /// Whether a table of the session was read from this copy.
    pub table: bool,
    pub file: Option<File>,
}

/// A file to copy. `source` is its path on the examined computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    pub source: String,
    pub path: PathBuf,
    /// A file of NTFS itself, which has no path for a program.
    pub hidden: bool,
}

/// What a category needs, and the places that could not be listed.
#[derive(Debug, Default)]
pub struct Listing {
    pub files: Vec<Wanted>,
    pub failed: Vec<(String, String)>,
}

impl Listing {
    fn hidden(&mut self, scope: &str, below: &str) {
        let Some(drive) = disk::drive(scope) else {
            return self.failed.push((scope.into(), "not a drive".into()));
        };
        let source = format!(r"{drive}\{below}");
        self.files.push(Wanted {
            path: PathBuf::from(&source),
            source,
            hidden: true,
        });
    }

    fn add(&mut self, path: PathBuf) {
        self.files.push(Wanted {
            source: path.to_string_lossy().into_owned(),
            path,
            hidden: false,
        });
    }

    /// Files that Windows does not have to keep.
    fn present(&mut self, all: impl IntoIterator<Item = PathBuf>) {
        for path in all {
            let missing = fs::symlink_metadata(&path)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
            if !missing {
                self.add(path);
            }
        }
    }

    fn folder(&mut self, folder: &Path, keep: impl Fn(&str) -> bool) {
        match file::list(folder) {
            Err(why) => self
                .failed
                .push((folder.to_string_lossy().into_owned(), why)),
            Ok(all) => {
                for entry in all {
                    let name = entry.file_name().to_string_lossy().to_lowercase();
                    if keep(&name) && entry.file_type().is_ok_and(|t| t.is_file()) {
                        self.add(entry.path());
                    }
                }
            }
        }
    }

    /// A registry hive with the changes that are not in it yet.
    fn hive(&mut self, path: &Path) {
        let with = |end| {
            let mut path = path.as_os_str().to_owned();
            path.push(end);
            PathBuf::from(path)
        };
        self.present(["", ".LOG", ".LOG1", ".LOG2"].map(with));
    }

    fn user_hives(&mut self, users: &[file::User]) {
        for u in users {
            self.hive(&u.path.join("NTUSER.DAT"));
            let classes = "AppData/Local/Microsoft/Windows/UsrClass.dat";
            self.hive(&folders::personal(&u.path, classes));
        }
    }
}

/// The original files of a category, given with its place.
pub fn list(address: &str) -> Listing {
    let (id, scope) = address.split_once(':').unwrap_or((address, ""));
    let mut out = Listing::default();
    let Some(id) = category::find(id).map(|c| c.id) else {
        return out;
    };
    let system = file::system_root().join("System32");
    // Windows shows a 32-bit program another folder under this name.
    let hidden = cfg!(target_pointer_width = "32")
        && std::env::var_os("PROCESSOR_ARCHITEW6432").is_some()
        && matches!(id, "events" | "srum" | "registry" | "usb");
    if hidden {
        let why = "the 32-bit program cannot open this folder, use the 64-bit program";
        out.failed
            .push((system.to_string_lossy().into_owned(), why.into()));
        return out;
    }
    let mut r = Reading::new(id);
    match id {
        "events" => events(&mut out, &system, scope),
        "prefetch" => {
            let folder = file::system_root().join("Prefetch");
            out.folder(&folder, |name| name.ends_with(".pf"));
        }
        "amcache" => {
            let folder = file::system_root().join(r"appcompat\Programs");
            out.hive(&folder.join("Amcache.hve"));
            // Windows 7 keeps this list of new programs instead of the hive.
            out.present([folder.join("RecentFileCache.bcf")]);
        }
        "srum" => out.folder(&system.join("sru"), |_| true),
        "lnk" => usage::lnk::files(&mut r)
            .into_iter()
            .for_each(|p| out.add(p)),
        "jumplists" => usage::jumplists::files(&mut r)
            .into_iter()
            .for_each(|p| out.add(p)),
        "registry" | "usb" => {
            for name in ["SYSTEM", "SOFTWARE"] {
                out.hive(&system.join("config").join(name));
            }
            if id == "registry" {
                out.hive(&system.join(r"config\DEFAULT"));
                out.user_hives(&file::users(&mut r, id));
            }
        }
        "shellbags" => out.user_hives(&file::users(&mut r, id)),
        "browsers" => browsers(&mut out, &file::users(&mut r, id)),
        "mft" => out.hidden(scope, "$MFT"),
        "usn" => out.hidden(scope, r"$Extend\$UsnJrnl:$J"),
        "logfile" => out.hidden(scope, "$LogFile"),
        _ => {}
    }
    if let Ok(report) = r.finish() {
        for u in report["unread"].as_array().into_iter().flatten() {
            let text = |key: &str| u[key].as_str().unwrap_or_default().to_owned();
            out.failed.push((text("source"), text("error")));
        }
    }
    out
}

/// The file of an event channel.
fn log(channel: &str) -> String {
    format!("{}.evtx", channel.replace('/', "%4"))
}

/// The logs of Windows XP, one file for each channel.
const CLASSIC: [(&str, &str); 3] = [
    ("Application", "AppEvent.Evt"),
    ("Security", "SecEvent.Evt"),
    ("System", "SysEvent.Evt"),
];

fn events(out: &mut Listing, system: &Path, scope: &str) {
    let folder = &system.join(r"winevt\Logs");
    let classic =
        fs::symlink_metadata(folder).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    if classic {
        let wanted = |channel: &str| match scope {
            "" | logs::REGISTERED => true,
            logs::TRIAGE => channel != "Application",
            one => channel == one,
        };
        let files = CLASSIC.iter().filter(|(channel, _)| wanted(channel));
        out.present(files.map(|(_, file)| system.join("config").join(file)));
        return;
    }
    match scope {
        "" | logs::REGISTERED => out.folder(folder, |name| name.ends_with(".evtx")),
        logs::TRIAGE => out.present(["Security", "System"].map(|c| folder.join(log(c)))),
        one => out.present([folder.join(log(one))]),
    }
}

fn browsers(out: &mut Listing, users: &[file::User]) {
    for user in users {
        let (profiles, failed) = net::profiles::browsers(user);
        out.failed.extend(failed);
        for p in profiles {
            let names: &[&str] = if p.firefox {
                &["places.sqlite", "places.sqlite-wal"]
            } else {
                &["History", "History-journal", "History-wal"]
            };
            out.present(names.iter().map(|n| p.path.join(n)));
        }
    }
}

fn units(path: &Path) -> usize {
    path.to_string_lossy().encode_utf16().count()
}

/// The place of a copy in the session, the same tree as on the drive.
pub fn name(source: &str) -> Option<String> {
    let (drive, parts) = volume::split(source)?;
    let mut parts: Vec<&str> = parts.collect();
    let last = parts.pop()?;
    // A stream is saved under its own name, beside the file that holds it.
    parts.push(last.split_once(':').map_or(last, |(_, stream)| stream));
    parts
        .iter()
        .all(|p| storage::windows_component(p).is_ok())
        .then(|| {
            format!(
                "{FOLDER}/{}/{}",
                drive.to_ascii_uppercase(),
                parts.join("/")
            )
        })
}

/// Whether the manifest may give this name to the copy of `source`.
pub fn named(source: &str, saved: &str) -> bool {
    let short = saved
        .strip_prefix(LONG)
        .is_some_and(|n| storage::windows_component(n).is_ok() && !n.contains(['/', '\\']));
    short || name(source).is_some_and(|n| n == saved)
}

struct Copy {
    file: File,
    method: Method,
    detail: String,
}

pub struct Copier<'a> {
    dir: &'a Path,
    stop: &'a AtomicBool,
    pub all: Vec<Original>,
    /// Sources and names in lower case, Windows does not tell them apart.
    taken: BTreeSet<String>,
    names: BTreeSet<String>,
    copies: HashMap<String, PathBuf>,
}

/// Windows can count no records at all in such a file, it goes by the header.
const OPEN_LOG: &str = "Windows had this log open. Event Viewer can show the copy as empty, older Windows as corrupted, although the records are in it";

fn text(s: impl Into<String>) -> Error {
    Error::Invalid(s.into())
}

impl<'a> Copier<'a> {
    pub fn new(dir: &'a Path, stop: &'a AtomicBool) -> Self {
        Self {
            dir,
            stop,
            all: Vec::new(),
            taken: BTreeSet::new(),
            names: BTreeSet::new(),
            copies: HashMap::new(),
        }
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Copies the files of one category. A file that fails stops nothing.
    pub fn take(
        &mut self,
        category: &str,
        listing: Listing,
        progress: &mut dyn FnMut(&str, usize, usize, bool),
    ) {
        let entry = |source: String, state, detail: String| Original {
            category: category.to_owned(),
            source,
            state,
            detail,
            method: None,
            created_utc: None,
            modified_utc: None,
            accessed_utc: None,
            copied_utc: None,
            table: false,
            file: None,
        };
        for (source, why) in listing.failed {
            self.all.push(entry(source, State::Failed, why));
        }
        let files: Vec<_> = listing
            .files
            .into_iter()
            .filter(|f| self.taken.insert(f.source.to_lowercase()))
            .collect();
        let total = files.len();
        for (index, wanted) in files.into_iter().enumerate() {
            let mut done = entry(wanted.source.clone(), State::NotCollected, STOPPED.into());
            if !self.stopped() {
                progress(&wanted.source, index, total, false);
                done.copied_utc = Some(place::now());
                let before = match wanted.hidden {
                    true => None,
                    false => fs::symlink_metadata(&wanted.path).ok(),
                };
                if let Some(m) = &before {
                    let facts = file::facts(m);
                    let time = |key: &str| facts[key].as_str().map(str::to_owned);
                    done.created_utc = time("created");
                    done.modified_utc = time("modified");
                    done.accessed_utc = time("accessed");
                }
                let mut bytes = |n: u64, size: u64| {
                    if total == 1 && size > 0 {
                        progress(&wanted.source, n as usize, size as usize, true);
                    }
                };
                match self.copy(&wanted, before.as_ref(), &mut bytes) {
                    Ok(copy) => {
                        done.state = State::Collected;
                        done.detail = copy.detail;
                        done.method = Some(copy.method);
                        if !wanted.hidden {
                            let saved = self.dir.join(&copy.file.name);
                            self.copies.insert(file::key(&wanted.path), saved);
                        }
                        done.file = Some(copy.file);
                    }
                    Err(_) if self.stopped() => done.copied_utc = None,
                    Err(e) => {
                        done.state = State::Failed;
                        done.detail = e.to_string();
                    }
                }
            }
            self.all.push(done);
        }
    }

    /// Reads a category from the copies made so far.
    pub fn read<T>(&mut self, work: impl FnOnce() -> T) -> T {
        let (done, used) = file::with_copies(self.copies.clone(), work);
        for o in &mut self.all {
            let read = |f: &File| {
                let saved = self.dir.join(&f.name);
                used.iter().any(|k| self.copies.get(k) == Some(&saved))
            };
            o.table |= !used.is_empty() && o.file.as_ref().is_some_and(read);
        }
        done
    }

    fn free_name(&mut self, source: &str) -> String {
        let fits = |name: &String| {
            let path = self.dir.join(name);
            units(&path) <= MAX_PATH && path.parent().is_some_and(|p| units(p) <= MAX_FOLDER)
        };
        let name = name(source).filter(fits);
        let name = name.filter(|n| !self.names.contains(&n.to_lowercase()));
        let name = name.unwrap_or_else(|| {
            let last = source.rsplit(['\\', '/', ':']).next().unwrap_or_default();
            let end = last.rsplit_once('.').map_or("", |(_, end)| end);
            let plain = !end.is_empty()
                && end.len() <= 32
                && end.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
            let end = if plain { end } else { "bin" };
            format!("{LONG}{:05}.{end}", self.names.len() + 1)
        });
        self.names.insert(name.to_lowercase());
        name
    }

    fn copy(
        &mut self,
        wanted: &Wanted,
        before: Option<&Metadata>,
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<Copy> {
        // Both paths are tested, no list of a category can get past this.
        let secret = source::secret(&wanted.path) || source::secret(Path::new(&wanted.source));
        ensure(!secret, source::WITHHELD)?;
        if let Some(why) = before.and_then(source::refused) {
            return Err(text(why));
        }
        let name = self.free_name(&wanted.source);
        let path = self.dir.join(&name);
        let made = folders_for(self.dir, &name)?;
        let done = self.fill(wanted, before, &path, progress);
        if done.is_err() {
            for folder in made.iter().rev() {
                let _ = fs::remove_dir(folder);
            }
        }
        let (bytes, sha256, method, mut detail) = done?;
        let log = [".evtx", ".evt"]
            .iter()
            .any(|end| name.to_lowercase().ends_with(end));
        if log && open_log(&path)? {
            if !detail.is_empty() {
                detail.push_str(". ");
            }
            detail.push_str(OPEN_LOG);
        }
        protect(&path);
        Ok(Copy {
            file: File {
                name,
                bytes,
                sha256,
            },
            method,
            detail,
        })
    }

    fn fill(
        &self,
        wanted: &Wanted,
        before: Option<&Metadata>,
        path: &Path,
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<(u64, String, Method, String)> {
        let opened = match wanted.hidden {
            true => None,
            false => match open(&wanted.path) {
                Ok(file) => Some(file),
                Err(e) if matches!(e.raw_os_error(), Some(5 | 32 | 33)) && cfg!(windows) => None,
                Err(e) => return Err(text(io(&e))),
            },
        };
        let Some(source) = opened else {
            return self.raw(wanted, path, progress);
        };
        let size = source.metadata()?.len();
        self.room(size)?;
        // A log can grow while it is read, the size at the start is the limit.
        let mut source = source.take(size);
        progress(0, size);
        let mut block = vec![0; volume::BLOCK];
        let (bytes, sha256) = storage::write_parts(path, &mut |out| {
            loop {
                ensure(!self.stopped(), STOPPED)?;
                match source.read(&mut block) {
                    Ok(0) => return Ok(()),
                    Ok(n) => {
                        out.write_all(&block[..n])?;
                        progress(size - source.limit(), size);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(text(io(&e))),
                }
            }
        })?;
        let after = fs::symlink_metadata(&wanted.path).ok();
        let facts = |m: &Metadata| (m.len(), m.modified().ok());
        let same = before.map(facts) == after.as_ref().map(facts) && bytes == size;
        let detail = if same {
            ""
        } else {
            "The file changed while it was copied"
        };
        Ok((bytes, sha256, Method::File, detail.into()))
    }

    /// From the clusters of the volume, also when Windows keeps the file open.
    fn raw(
        &self,
        wanted: &Wanted,
        path: &Path,
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<(u64, String, Method, String)> {
        let place = wanted.path.to_string_lossy();
        let (letter, parts) =
            volume::split(&place).ok_or_else(|| text("not a path on a local drive"))?;
        let parts: Vec<&str> = parts.collect();
        let mut volume = volume::open(&format!("{letter}:")).map_err(text)?;
        let mut done = self.stream(&mut volume, &parts, path, progress)?;
        if !wanted.hidden {
            done.3 = "In use by Windows. The copy has the state on the disk, without changes that Windows still kept in memory".into();
        }
        Ok(done)
    }

    fn stream<S: Read + std::io::Seek>(
        &self,
        volume: &mut volume::Volume<S>,
        parts: &[&str],
        path: &Path,
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<(u64, String, Method, String)> {
        let stream = volume.named(parts).map_err(text)?;
        // The journal keeps only its end, the rest is a hole of zeros that
        // can be longer than the drive.
        let start = match &*stream.name {
            "$J" => usn::start(volume, &stream).min(stream.size),
            _ => 0,
        };
        self.room(stream.size - start)?;
        progress(0, stream.size - start);
        let (bytes, sha256) = storage::write_parts(path, &mut |out: &mut dyn Write| {
            let mut at = start;
            while at < stream.size {
                ensure(!self.stopped(), STOPPED)?;
                let block = volume.read(&stream, at, volume::BLOCK).map_err(text)?;
                ensure(!block.is_empty(), "the file ended too early")?;
                out.write_all(&block)?;
                at += block.len() as u64;
                progress(at - start, stream.size - start);
            }
            Ok(())
        })?;
        let detail = match start {
            0 => String::new(),
            n => format!("The copy starts at byte {n}, everything before it is empty"),
        };
        Ok((bytes, sha256, Method::Volume, detail))
    }

    fn room(&self, size: u64) -> Result<()> {
        ensure(
            usize::try_from(size).is_ok(),
            "larger than 4 GB, use the 64-bit program",
        )?;
        let Ok(free) = difiro_disk_space::available(self.dir) else {
            return Ok(());
        };
        let need = size.saturating_add(MIN_FREE);
        ensure(
            free >= need,
            &format!(
                "not enough free space, {} MB are needed",
                need.div_ceil(1 << 20)
            ),
        )
    }
}

/// Windows 10 repairs a log that it opens and with that changes the copy. A
/// folder that keeps no such attribute is no reason to lose the copy.
fn protect(path: &Path) {
    if let Ok(m) = fs::metadata(path) {
        let mut rights = m.permissions();
        rights.set_readonly(true);
        let _ = fs::set_permissions(path, rights);
    }
}

/// Whether a copied event log carries the mark of a log that was not closed.
fn open_log(path: &Path) -> Result<bool> {
    let mut head = Vec::new();
    fs::File::open(path)?.take(128).read_to_end(&mut head)?;
    let marked = |sign: &[u8], at, flags: usize| {
        head.get(at..).is_some_and(|rest| rest.starts_with(sign))
            && head.get(flags).is_some_and(|f| f & 1 != 0)
    };
    Ok(marked(b"ElfFile\0", 0, 120) || marked(b"LfLe", 4, 36))
}

fn open(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    #[cfg(windows)]
    {
        const OPEN_NO_RECALL: u32 = 0x10_0000;
        std::os::windows::fs::OpenOptionsExt::custom_flags(&mut options, OPEN_NO_RECALL);
    }
    options.read(true).open(path)
}

/// Makes the missing folders of a copy and returns them.
fn folders_for(dir: &Path, name: &str) -> Result<Vec<PathBuf>> {
    let mut made = Vec::new();
    let mut place = dir.to_path_buf();
    let folders = name.rsplit_once('/').map_or("", |(folders, _)| folders);
    for part in folders.split('/') {
        place.push(part);
        match fs::symlink_metadata(&place) {
            Ok(_) => storage::directory(&place)?,
            Err(_) => {
                storage::new_dir(&place)?;
                made.push(place.clone());
            }
        }
    }
    Ok(made)
}

/// The folders that the copies need, for the test of the saved session.
pub fn folders_of<'a>(names: impl Iterator<Item = &'a str>) -> BTreeSet<String> {
    let mut all = BTreeSet::new();
    for name in names {
        let ends = name.match_indices('/').map(|(at, _)| at);
        all.extend(ends.map(|at| name[..at].to_owned()));
    }
    all
}

pub fn sync(dir: &Path, all: &[Original]) -> Result<()> {
    let names = all.iter().filter_map(|o| o.file.as_ref());
    for folder in folders_of(names.map(|f| &*f.name)) {
        storage::sync_dir(&dir.join(folder))?;
    }
    Ok(())
}

/// Copies, their bytes and the files without a copy.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Sum {
    pub copies: usize,
    pub bytes: u64,
    pub missing: usize,
}

pub fn sums(all: &[Original]) -> BTreeMap<&str, Sum> {
    let mut out = BTreeMap::<&str, Sum>::new();
    for o in all {
        let sum = out.entry(&o.category).or_default();
        match &o.file {
            Some(f) => {
                sum.copies += 1;
                sum.bytes += f.bytes;
            }
            None => sum.missing += 1,
        }
    }
    out
}

pub fn total(all: &[Original]) -> Sum {
    let mut out = Sum::default();
    for sum in sums(all).values() {
        out.copies += sum.copies;
        out.bytes += sum.bytes;
        out.missing += sum.missing;
    }
    out
}

/// The entries of the manifest, before the copies themselves are read.
pub fn check(all: &[Original], on: bool, categories: &[String], stopped: bool) -> Result<()> {
    ensure(
        on || all.is_empty(),
        "The manifest lists original files, the start record does not",
    )?;
    let mut seen = BTreeSet::new();
    for o in all {
        let copied = o.state == State::Collected;
        let sound = categories.contains(&o.category)
            && o.state != State::Partial
            && copied == o.file.is_some()
            && copied == o.method.is_some()
            && (copied || !o.table)
            && (o.state != State::NotCollected || stopped)
            && o.file.as_ref().is_none_or(|f| {
                named(&o.source, &f.name)
                    && !source::secret(Path::new(&o.source))
                    && seen.insert(o.source.to_lowercase())
            });
        ensure(
            sound,
            &format!("The manifest entry for {} is not valid", o.source),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
