//! DEL-06, DEL-07. Deleted files as new files, each with a description of
//! where its bytes came from.
use super::content::source::{WITHHELD, held, secret};
use super::deleted::{Bitmap, FREE, MAX_METADATA, REUSED, extents};
use super::scan::whole;
use crate::live::file;
use crate::live::reading::{io, time};
use crate::live::volume::{Attribute, BLOCK, DATA, ROOT, Record, Stream, Volume, u64_at};
use crate::raw::BinMetadata;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};

type Read1<T> = std::result::Result<T, String>;

/// The first real bytes of a file, searched for credentials.
pub(super) const HEAD: usize = 64 << 10;
const MAX_FILES: usize = 100_000;

const HOLE: &str = "Hole of a sparse file";
const UNWRITTEN: &str = "Never written, read as zeros";
pub(super) const UNREADABLE: &str = "Could not be read";
const DAMAGED: &str = "Could not be decompressed";
const WHERE: &str = "the new file has to be on another volume, or it can destroy deleted data";

/// A part of the new file: where it lay on the volume and what it is now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Part {
    pub at: u64,
    pub length: u64,
    pub place: Option<u64>,
    pub content: &'static str,
    /// The part was not recovered and the new file has zeros there.
    pub gap: bool,
}

#[derive(Debug, Serialize)]
pub struct Recovered {
    /// "ok", or "partial" when the new file has gaps.
    pub state: &'static str,
    pub program: String,
    pub read_utc: String,
    pub source: Value,
    pub name: Option<String>,
    pub path: Option<String>,
    pub size: u64,
    pub gap_bytes: u64,
    pub sha256: String,
    pub saved: String,
    pub description: String,
    pub note: &'static str,
    pub parts: Vec<Part>,
}

/// The file that describes a saved file.
pub fn description(to: &Path) -> PathBuf {
    let mut name = to.as_os_str().to_owned();
    name.push(".difiro.json");
    name.into()
}

/// The serial number of the volume that holds a file or folder.
#[cfg(windows)]
pub(super) fn serial(path: &Path) -> Read1<u32> {
    use std::os::windows::fs::OpenOptionsExt;
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    fs::OpenOptions::new()
        .access_mode(0)
        .custom_flags(BACKUP_SEMANTICS)
        .open(path)
        .and_then(|f| difiro_disk_space::file_id(&f))
        .map(|(volume, _)| volume as u32)
        .map_err(|e| format!("{}: {}", path.display(), io(&e)))
}
#[cfg(not(windows))]
pub(super) fn serial(_: &Path) -> Read1<u32> {
    Err("the volume of the new file is not known on this system".into())
}

pub(super) fn elsewhere(
    to: &Path,
    examined: u32,
    serial: impl Fn(&Path) -> Read1<u32>,
) -> Read1<()> {
    let folder = match to.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if serial(folder)? == examined {
        return Err(WHERE.into());
    }
    Ok(())
}

/// The new file while it is written. It is removed again unless it is kept.
pub(super) struct Output {
    path: PathBuf,
    file: File,
    sum: Sha256,
    head: Vec<u8>,
    pub parts: Vec<Part>,
    pub size: u64,
    kept: bool,
}

impl Output {
    pub fn new(to: &Path) -> Read1<Self> {
        Ok(Self {
            path: to.into(),
            file: File::create_new(to).map_err(|e| io(&e))?,
            sum: Sha256::new(),
            head: Vec::new(),
            parts: Vec::new(),
            size: 0,
            kept: false,
        })
    }

    fn write(&mut self, data: &[u8]) -> Read1<()> {
        self.file.write_all(data).map_err(|e| io(&e))?;
        self.sum.update(data);
        self.size += data.len() as u64;
        Ok(())
    }

    /// Real bytes. They are checked before they reach the disk.
    pub fn data(&mut self, data: &[u8]) -> Read1<()> {
        if self.head.len() < HEAD {
            let room = data.len().min(HEAD - self.head.len());
            self.head.extend(&data[..room]);
            if held(&self.head) {
                return Err(WITHHELD.into());
            }
        }
        self.write(data)
    }

    fn zeros(&mut self, mut length: u64) -> Read1<()> {
        let block = vec![0; length.min(BLOCK as u64) as usize];
        while length > 0 {
            let n = length.min(BLOCK as u64);
            self.write(&block[..n as usize])?;
            length -= n;
        }
        Ok(())
    }

    /// Notes what the last `length` bytes are.
    pub fn part(&mut self, length: u64, place: Option<u64>, content: &'static str, gap: bool) {
        if length == 0 {
            return;
        }
        let at = self.size - length;
        if let Some(last) = self.parts.last_mut() {
            let follows = match (last.place, place) {
                (Some(a), Some(b)) => a + last.length == b,
                (None, None) => true,
                _ => false,
            };
            if follows && last.content == content {
                last.length += length;
                return;
            }
        }
        self.parts.push(Part {
            at,
            length,
            place,
            content,
            gap,
        });
    }

    pub fn gap(&mut self, length: u64, place: Option<u64>, content: &'static str) -> Read1<()> {
        self.zeros(length)?;
        self.part(length, place, content, true);
        Ok(())
    }

    pub fn finish(&mut self) -> Read1<String> {
        self.file.sync_all().map_err(|e| io(&e))?;
        Ok(format!("{:x}", self.sum.finalize_reset()))
    }

    /// The description goes next to the file, and only both together stay.
    pub fn keep(mut self, about: &impl Serialize) -> Read1<()> {
        describe(&description(&self.path), about)?;
        self.kept = true;
        Ok(())
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        if !self.kept {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn describe(to: &Path, about: &impl Serialize) -> Read1<()> {
    let text = serde_json::to_vec_pretty(about).map_err(|e| e.to_string())?;
    let mut file = File::create_new(to).map_err(|e| format!("{}: {}", to.display(), io(&e)))?;
    let done = file.write_all(&text).and_then(|_| file.sync_all());
    done.map_err(|e| {
        let _ = fs::remove_file(to);
        io(&e)
    })
}

/// Clusters that were free when they were read. A cluster that fails is a gap.
fn free<S: Read + Seek>(
    v: &mut Volume<S>,
    out: &mut Output,
    mut place: u64,
    mut length: u64,
) -> Read1<()> {
    while length > 0 {
        let n = length.min(BLOCK as u64);
        if let Ok(data) = v.bytes(place, n as usize) {
            out.data(&data)?;
            out.part(n, Some(place), FREE, false);
        } else {
            let mut done = 0;
            while done < n {
                let one = (n - done).min(v.cluster);
                match v.bytes(place + done, one as usize) {
                    Ok(data) => {
                        out.data(&data)?;
                        out.part(one, Some(place + done), FREE, false);
                    }
                    Err(_) => out.gap(one, Some(place + done), UNREADABLE)?,
                }
                done += one;
            }
        }
        place += n;
        length -= n;
    }
    Ok(())
}

fn plain<S: Read + Seek>(
    v: &mut Volume<S>,
    s: &Stream,
    bitmap: &Bitmap,
    out: &mut Output,
) -> Read1<()> {
    for (at, place, length, content) in extents(s, v.cluster, bitmap) {
        let written = s.valid.saturating_sub(at).min(length);
        match (content, place) {
            (FREE, Some(place)) => free(v, out, place, written)?,
            (REUSED, _) => out.gap(written, place, REUSED)?,
            _ => {
                out.zeros(written)?;
                out.part(written, None, HOLE, false);
            }
        }
        out.zeros(length - written)?;
        out.part(length - written, None, UNWRITTEN, false);
    }
    Ok(())
}

/// Every unit of a compressed file is compressed alone and needs all of its
/// clusters.
fn compressed<S: Read + Seek>(
    v: &mut Volume<S>,
    s: &Stream,
    unit: u64,
    bitmap: &Bitmap,
    out: &mut Output,
) -> Read1<()> {
    let bytes = unit * v.cluster;
    if bytes > 16 << 20 {
        return Err("unknown layout of the compressed file".into());
    }
    let mut run = 0;
    let mut data = vec![0; bytes as usize];
    for vcn in (0..s.size.div_ceil(v.cluster)).step_by(unit as usize) {
        let at = vcn * v.cluster;
        let length = bytes.min(s.size - at);
        let written = s.valid.saturating_sub(at).min(length);
        let mut clusters = Vec::new();
        for c in vcn..vcn + unit {
            while s.runs.get(run).is_some_and(|r| r.vcn + r.clusters <= c) {
                run += 1;
            }
            let here = s.runs.get(run).filter(|r| r.vcn <= c);
            clusters.push(here.and_then(|r| Some(r.lcn? + (c - r.vcn))));
        }
        let real = clusters.iter().take_while(|c| c.is_some()).count();
        let place = clusters[0].map(|c| c * v.cluster);
        if real == 0 && clusters.iter().all(Option::is_none) {
            out.zeros(length)?;
            out.part(length, None, HOLE, false);
            continue;
        }
        if clusters[..real].iter().flatten().any(|c| bitmap.used(*c)) {
            out.gap(length, place, REUSED)?;
            continue;
        }
        let mut stored = Vec::new();
        let mut read = clusters[real..].iter().all(Option::is_none);
        for c in clusters[..real].iter().flatten() {
            match v.bytes(c * v.cluster, v.cluster as usize) {
                Ok(b) => stored.extend(b),
                Err(_) => read = false,
            }
        }
        if !read {
            out.gap(length, place, UNREADABLE)?;
            continue;
        }
        let content = if real as u64 == unit {
            &stored
        } else {
            data.fill(0);
            if crate::raw::lznt1_unit(&stored, &mut data).is_err() {
                out.gap(length, place, DAMAGED)?;
                continue;
            }
            &data
        };
        out.data(&content[..written as usize])?;
        out.part(written, place, FREE, false);
        out.zeros(length - written)?;
        out.part(length - written, None, UNWRITTEN, false);
    }
    Ok(())
}

/// The path of a deleted record, and whether every folder of it is known.
fn path<S: Read + Seek>(
    v: &mut Volume<S>,
    drive: &str,
    mut parent: (u64, u16),
    name: &str,
) -> (String, bool) {
    let mut parts = vec![name.to_owned()];
    let mut known = true;
    while parent.0 != ROOT {
        let last = parent.1.checked_add(1).unwrap_or(1);
        let folder = v.at(parent.0).ok().filter(|f| {
            f.directory && f.sequence == if f.in_use { parent.1 } else { last } && parts.len() < 256
        });
        let name = folder.and_then(|f| Attribute::names(&f).min_by_key(|n| n.namespace == 2));
        let Some(name) = name else {
            parts.push(format!("[entry {}-{}]", parent.0, parent.1));
            known = false;
            break;
        };
        parent = (name.parent.record, name.parent.sequence);
        parts.push(name.name);
    }
    if known {
        parts.push(drive.to_owned());
    }
    parts.reverse();
    (parts.join("\\"), known)
}

/// Whether a file held credentials by its old path. A path with a lost folder
/// is judged by the name alone.
fn withheld(path: &str, known: bool, name: &str) -> bool {
    secret(Path::new(path)) || !known && secret(Path::new(&format!(r"\config\{name}")))
}

fn deleted<S: Read + Seek>(v: &mut Volume<S>, entry: (u64, u16)) -> Read1<Record> {
    let r = v.at(entry.0)?;
    if r.sequence != entry.1 {
        return Err("the record belongs to another file now".into());
    }
    if r.in_use {
        return Err("the file is not deleted".into());
    }
    if r.base != 0 {
        return Err("the record is only a part of another record".into());
    }
    if r.directory {
        return Err("a folder has no content".into());
    }
    Ok(r)
}

fn main_name(all: &[Stream], stream: &str) -> Read1<Stream> {
    if stream.is_empty() && all.iter().any(|s| s.name == "WofCompressedData") {
        return Err(
            "compressed by Windows (WOF), its bytes are in the stream WofCompressedData".into(),
        );
    }
    let mut found = all.iter().filter(|s| s.name.eq_ignore_ascii_case(stream));
    found.next().cloned().ok_or_else(|| {
        if stream.is_empty() {
            "the record has no content".into()
        } else {
            format!("the record has no stream {stream}")
        }
    })
}

fn save_from<S: Read + Seek>(
    v: &mut Volume<S>,
    drive: &str,
    entry: (u64, u16),
    stream: &str,
    to: &Path,
    serial: impl Fn(&Path) -> Read1<u32>,
) -> Read1<Recovered> {
    let boot = v.bytes(0, 512)?;
    let volume = u64_at(&boot, 72).ok_or("the boot sector cannot be read")?;
    elsewhere(to, volume as u32, serial)?;
    let r = deleted(v, entry)?;
    let (more, complete) = whole(v, &r);
    if !complete {
        return Err("the attribute list cannot be read".into());
    }
    let all = || std::iter::once(&r).chain(&more);
    let name = all()
        .flat_map(Attribute::names)
        .min_by_key(|n| n.namespace == 2);
    let old = name.as_ref().map(|n| {
        let parent = (n.parent.record, n.parent.sequence);
        path(v, drive, parent, &n.name)
    });
    if let (Some(n), Some((path, known))) = (&name, &old)
        && withheld(path, *known, &n.name)
    {
        return Err(WITHHELD.into());
    }
    let s = main_name(&v.join(all(), DATA)?, stream)?;
    if s.encrypted() {
        return Err("the file is encrypted (EFS)".into());
    }
    if s.clusters().saturating_mul(v.cluster) > v.size {
        return Err("damaged list of clusters".into());
    }
    let place = v.record_place(r.number);
    let raw = place.and_then(|p| v.bytes(p, v.record).ok());
    let bitmap = Bitmap::read(v).map_err(|e| format!("$Bitmap: {e}"))?;
    let mut out = Output::new(to)?;
    if let Some(data) = &s.resident {
        out.data(data)?;
        out.part(s.size, None, "In the record", false);
    } else if let Some(unit) = s.compressed() {
        compressed(v, &s, unit, &bitmap, &mut out)?;
    } else {
        plain(v, &s, &bitmap, &mut out)?;
    }
    let gaps: u64 = out.parts.iter().filter(|p| p.gap).map(|p| p.length).sum();
    if gaps > 0 && !out.parts.iter().any(|p| p.content == FREE) {
        return Err("nothing is left, all clusters of the file are used by other files".into());
    }
    let changed = "the volume changed while the file was read, try again";
    let now = Bitmap::read(v).map_err(|e| format!("$Bitmap: {e}"))?;
    let real = s.runs.iter().filter_map(|r| Some((r.lcn?, r.clusters)));
    let taken = real
        .flat_map(|(lcn, n)| lcn..lcn.saturating_add(n))
        .any(|c| !bitmap.used(c) && now.used(c));
    if taken || deleted(v, entry).is_err() {
        return Err(changed.into());
    }
    let si = |at| time(r.standard().and_then(|b| u64_at(b, at)).unwrap_or(0));
    let sha256 = out.finish()?;
    let about = Recovered {
        state: if gaps == 0 { "ok" } else { "partial" },
        program: format!("DiFiro {}", crate::VERSION),
        read_utc: crate::category::now_utc(),
        source: json!({
            "kind": "deleted $MFT record", "volume": drive,
            "volume_serial": format!("{volume:016X}"),
            "cluster_bytes": v.cluster, "sector_bytes": v.sector,
            "entry": r.number, "sequence": r.sequence,
            "record_offset": place, "record_sha256": raw.map(|b| crate::hash(&b)),
            "extension_records": more.iter().map(|r| r.number).collect::<Vec<_>>(),
            "stream": s.name, "compressed": s.compressed().is_some(),
            "si_created": si(0), "si_modified": si(8), "si_mft_changed": si(16),
            "si_accessed": si(24),
        }),
        name: name.map(|n| n.name),
        path: old.map(|(path, _)| path),
        size: out.size,
        gap_bytes: gaps,
        sha256,
        saved: to.display().to_string(),
        description: description(to).display().to_string(),
        note: "Free clusters may have been written again since the deletion, so the content can differ from the deleted file. Gaps hold zeros that are not from the file.",
        parts: std::mem::take(&mut out.parts),
    };
    out.keep(&about)?;
    Ok(about)
}

/// Writes the content that a deleted $MFT record still points to into a new
/// file on another volume.
pub fn save(drive: &str, entry: (u64, u16), stream: &str, to: &Path) -> Read1<Recovered> {
    let drive = super::drive(drive).ok_or("not a local drive")?;
    let mut v = crate::live::volume::open(&drive)?;
    save_from(&mut v, &drive, entry, stream, to, serial)
}

/// An entry as the tables show it: "20-3".
pub fn entry(text: &str) -> Read1<(u64, u16)> {
    let both = text.split_once('-');
    both.and_then(|(n, s)| Some((n.parse().ok()?, s.parse().ok()?)))
        .ok_or_else(|| format!("not an entry and a sequence such as 20-3: {text}"))
}

/// One file of a saved Recycle Bin item.
#[derive(Debug, Serialize)]
pub struct Copied {
    /// The path below the item, empty for the item itself.
    pub path: String,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub modified_utc: Option<String>,
    /// Why the file was not saved.
    pub refused: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Recycled {
    pub state: &'static str,
    pub program: String,
    pub read_utc: String,
    pub source: String,
    pub original_path: Option<String>,
    pub deleted_utc: Option<String>,
    pub original_size: Option<u64>,
    /// What is wrong with the $I file.
    pub metadata: Option<String>,
    pub saved: String,
    pub description: String,
    pub note: &'static str,
    pub files: Vec<Copied>,
}

/// The $I file of a $R item: path, time and size before the deletion.
fn metadata(item: &Path) -> Read1<(String, Option<String>, u64)> {
    let name = item.file_name().unwrap_or_default().to_string_lossy();
    let pair = item.with_file_name(format!("$I{}", &name[2..]));
    let b = file::read(&pair, MAX_METADATA)?;
    match BinMetadata::read(&b) {
        BinMetadata::Decoded {
            original_bytes,
            deleted,
            original_path,
            ..
        } => Ok((
            original_path,
            deleted.utc,
            original_bytes.parse().map_err(|_| "damaged $I file")?,
        )),
        BinMetadata::UnknownVersion { version } => Err(format!("unknown version {version}")),
        BinMetadata::Invalid { .. } => Err("the $I file is damaged".into()),
    }
}

/// Whether the path names a $R item directly in the bin of a user.
fn in_bin(item: &Path) -> bool {
    let name = |p: &Path| {
        let name = p.file_name().unwrap_or_default();
        name.to_string_lossy().to_uppercase()
    };
    let bin = item.parent().and_then(Path::parent);
    name(item).starts_with("$R") && bin.is_some_and(|b| name(b) == "$RECYCLE.BIN")
}

fn copy(from: &Path, old: &Path, to: &Path) -> Copied {
    let mut row = Copied {
        path: String::new(),
        size: None,
        sha256: None,
        modified_utc: None,
        refused: None,
    };
    let mut one = || {
        let m = fs::symlink_metadata(from).map_err(|e| io(&e))?;
        row.size = Some(m.len());
        row.modified_utc = file::facts(&m)["modified"].as_str().map(Into::into);
        if let Some(why) = super::content::source::refused(&m) {
            return Err(why.into());
        }
        if secret(from) || secret(old) {
            return Err(WITHHELD.into());
        }
        let mut source = File::open(from).map_err(|e| io(&e))?;
        let mut out = Output::new(to)?;
        let mut data = vec![0; BLOCK];
        loop {
            match source.read(&mut data).map_err(|e| io(&e))? {
                0 => break,
                n => out.data(&data[..n])?,
            }
        }
        row.size = Some(out.size);
        row.sha256 = Some(out.finish()?);
        out.kept = true;
        Ok(())
    };
    row.refused = one().err();
    row
}

fn tree(item: &Path, old: &Path, to: &Path, files: &mut Vec<Copied>) {
    let mut open = vec![PathBuf::new()];
    while let Some(below) = open.pop() {
        let refused = |path: &Path, why: String| Copied {
            path: path.display().to_string(),
            size: None,
            sha256: None,
            modified_utc: None,
            refused: Some(why),
        };
        let made = if below.as_os_str().is_empty() {
            Ok(())
        } else {
            fs::create_dir(to.join(&below)).map_err(|e| io(&e))
        };
        let all = match made.and_then(|_| file::list(&item.join(&below))) {
            Ok(all) => all,
            Err(why) => {
                files.push(refused(&below, why));
                continue;
            }
        };
        for e in all {
            let path = below.join(e.file_name());
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                open.push(path);
            } else if files.len() == MAX_FILES {
                files.push(refused(&path, format!("only {MAX_FILES} files are saved")));
                return;
            } else {
                let mut row = copy(&e.path(), &old.join(&path), &to.join(&path));
                row.path = path.display().to_string();
                files.push(row);
            }
        }
    }
}

fn recycled_from(item: &Path, to: &Path, serial: impl Fn(&Path) -> Read1<u32>) -> Read1<Recycled> {
    if !in_bin(item) {
        return Err(
            r"not a $R item of a Recycle Bin, such as C:\$Recycle.Bin\SID\$RABCDEF.txt".into(),
        );
    }
    let folder = item.parent().unwrap_or(item);
    elsewhere(to, serial(folder)?, &serial)?;
    let m = fs::symlink_metadata(item).map_err(|e| io(&e))?;
    let (info, issue) = match metadata(item) {
        Ok(info) => (Some(info), None),
        Err(why) => (None, Some(why)),
    };
    let old = info.as_ref().map_or(item, |i| Path::new(&i.0));
    let about = description(to);
    if about.exists() {
        return Err(format!("{}: the file exists already", about.display()));
    }
    let mut files = Vec::new();
    if m.is_dir() && !m.is_symlink() {
        fs::create_dir(to).map_err(|e| io(&e))?;
        tree(item, old, to, &mut files);
    } else {
        let row = copy(item, old, to);
        if let Some(why) = row.refused {
            return Err(why);
        }
        files.push(row);
    }
    let whole = files.iter().all(|f| f.refused.is_none()) && issue.is_none();
    let result = Recycled {
        state: if whole { "ok" } else { "partial" },
        program: format!("DiFiro {}", crate::VERSION),
        read_utc: crate::category::now_utc(),
        source: item.display().to_string(),
        original_path: info.as_ref().map(|i| i.0.clone()),
        deleted_utc: info.as_ref().and_then(|i| i.1.clone()),
        original_size: info.as_ref().map(|i| i.2),
        metadata: issue,
        saved: to.display().to_string(),
        description: about.display().to_string(),
        note: "The content of the files is unchanged. The new files have new times and no attributes, permissions or alternate data streams of the old ones.",
        files,
    };
    describe(&about, &result)
        .map_err(|e| format!("the files were saved without a description: {e}"))?;
    Ok(result)
}

/// The $R item that a row of the Recycle Bin table names.
pub fn item(scope: &str, sid: &str, content: &str) -> Read1<PathBuf> {
    let drive = super::drive(scope).ok_or("not a local drive")?;
    Ok(PathBuf::from(format!(
        r"{drive}\$Recycle.Bin\{sid}\{content}"
    )))
}

/// Copies an item of the Recycle Bin, a file or a folder, to another volume.
pub fn recycled(item: &Path, to: &Path) -> Read1<Recycled> {
    recycled_from(item, to, serial)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::live::volume::image::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    pub struct Folder(pub PathBuf);
    impl Folder {
        pub fn new(name: &str) -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let name = format!("difiro-recover-{name}-{}-{n}", std::process::id());
            let path = std::env::temp_dir().join(name);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        pub fn names(&self) -> Vec<String> {
            let all = file::list(&self.0).unwrap();
            all.iter()
                .map(|e| e.file_name().to_string_lossy().into())
                .collect()
        }
    }
    impl Drop for Folder {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    /// A volume with the clusters 100 and 102 in use.
    fn blank() -> Image {
        let mut i = Image::blank();
        i.file(5, 3, &[standard(10), named(5, ".")]);
        let mut bits = [0; 32];
        bits[12] = 0b0101_0000;
        i.file(6, 1, &[named(5, "$Bitmap"), near(DATA, "", &bits)]);
        i
    }
    fn with(name: &str, data: Vec<u8>) -> Image {
        let mut i = blank();
        i.file(20, 0, &[standard(30), named(5, name), data]);
        i
    }
    fn save(i: Image, stream: &str, to: &Path) -> Read1<Recovered> {
        save_from(&mut i.volume(), "C:", (20, 3), stream, to, |_| Ok(1))
    }
    fn refused(i: Image, stream: &str) -> String {
        let dir = Folder::new("refused");
        let why = save(i, stream, &dir.0.join("new")).unwrap_err();
        assert!(dir.names().is_empty(), "{why}");
        why
    }

    #[test]
    fn a_typed_drive_is_one_letter() {
        use crate::live::disk::question;
        for text in ["d", "D:", r" d:\ "] {
            assert_eq!(question(text).unwrap(), "D:");
        }
        for text in ["", ":", "DD:", r"D:\Work", r"\\server\share", "1:"] {
            assert!(question(text).is_err(), "{text}");
        }
    }

    #[test]
    fn free_clusters_are_saved_and_reused_ones_are_gaps() {
        let runs = [(Some(100), 4), (None, 2), (Some(110), 1)];
        let mut data = far(DATA, "", 0, 7000, &runs);
        put(&mut data, 56, &6500u64.to_le_bytes());
        let mut i = with("old.txt", data);
        for (cluster, fill) in [(100, 9), (101, 1), (102, 9), (103, 3), (110, 4)] {
            i.cluster(cluster, &[fill; KB]);
        }
        let dir = Folder::new("free");
        let to = dir.0.join("new.txt");
        let r = save(i, "", &to).unwrap();
        let new = fs::read(&to).unwrap();
        let mut expected = vec![0; 7000];
        expected[KB..2 * KB].fill(1);
        expected[3 * KB..4 * KB].fill(3);
        expected[6 * KB..6500].fill(4);
        assert!(new == expected);
        assert_eq!((r.state, r.size, r.gap_bytes), ("partial", 7000, 2048));
        assert_eq!(r.sha256, crate::hash(&new));
        assert_eq!(r.path.as_deref(), Some(r"C:\old.txt"));
        let parts: Vec<_> = r.parts.iter().map(|p| (p.at, p.length, p.gap)).collect();
        assert_eq!(
            parts,
            [
                (0, 1024, true),
                (1024, 1024, false),
                (2048, 1024, true),
                (3072, 1024, false),
                (4096, 2048, false),
                (6144, 356, false),
                (6500, 500, false),
            ]
        );
        assert_eq!(r.parts[1].place, Some(101 * 1024));
        assert_eq!((r.parts[4].content, r.parts[6].content), (HOLE, UNWRITTEN));
        assert_eq!(r.source["record_offset"], (64 + 4) * 1024);

        let about: Value = serde_json::from_slice(&fs::read(description(&to)).unwrap()).unwrap();
        assert_eq!(about["sha256"], r.sha256);
        assert_eq!(about["parts"].as_array().unwrap().len(), 7);
    }

    #[test]
    fn a_small_file_comes_from_its_record() {
        let dir = Folder::new("small");
        let to = dir.0.join("new");
        let r = save(with("in", near(DATA, "", b"abc")), "", &to).unwrap();
        assert_eq!((r.state, fs::read(&to).unwrap()), ("ok", b"abc".to_vec()));
        assert_eq!(r.parts[0].place, None);
        assert!(save(with("in", near(DATA, "", b"new")), "", &to).is_err());
        assert_eq!(fs::read(&to).unwrap(), b"abc");
        // A file that cannot get its description is not kept.
        fs::remove_file(&to).unwrap();
        assert!(save(with("in", near(DATA, "", b"new")), "", &to).is_err());
        assert_eq!(dir.names(), ["new.difiro.json"]);
    }

    #[test]
    fn a_compressed_file_is_unpacked_by_its_units() {
        // A packed unit, a plain unit, a hole and a unit with a cluster in use.
        let runs = [
            (Some(110), 1),
            (None, 3),
            (Some(120), 4),
            (None, 4),
            (Some(102), 1),
            (None, 3),
        ];
        let mut data = far(DATA, "", 0, 16 * KB as u64, &runs);
        data[12] = 1;
        data[34] = 2;
        let mut i = with("packed", data);
        i.cluster(110, &[3, 0xb0, 2, b'a', 0xfc, 0x0f, 0, 0]);
        i.cluster(120, &[5; 4 * KB]);
        let dir = Folder::new("packed");
        let to = dir.0.join("new");
        let r = save(i, "", &to).unwrap();
        let expected = [[b'a'; 4096], [5; 4096], [0; 4096], [0; 4096]].concat();
        assert!(fs::read(&to).unwrap() == expected);
        let states: Vec<_> = r.parts.iter().map(|p| (p.content, p.gap)).collect();
        assert_eq!(
            states,
            [(FREE, false), (FREE, false), (HOLE, false), (REUSED, true)]
        );
        assert_eq!((r.gap_bytes, &r.source["compressed"]), (4096, &true.into()));
    }

    #[test]
    fn what_is_not_saved_has_a_reason() {
        let near = |name| with(name, near(DATA, "", b"abc"));
        assert!(refused(near("in"), "none").contains("no stream none"));
        let used = far(DATA, "", 0, 1000, &[(Some(100), 1)]);
        assert!(refused(with("old", used.clone()), "").contains("nothing is left"));
        let mut hidden = used;
        hidden[13] = 0x40;
        assert!(refused(with("old", hidden), "").contains("encrypted"));
        let large = far(DATA, "", 0, 1000, &[(Some(101), 900)]);
        assert!(refused(with("old", large), "").contains("damaged"));

        let dir = Folder::new("reason");
        let to = dir.0.join("new");
        let one = |entry, volume| {
            let mut v = near("in").volume();
            let r = save_from(&mut v, "C:", entry, "", &to, |_| Ok(volume));
            r.unwrap_err()
        };
        assert_eq!(one((20, 3), 0), WHERE);
        assert!(one((20, 4), 1).contains("another file"));
        assert!(one((6, 3), 1).contains("not deleted"));
        assert!(dir.names().is_empty());
        assert_eq!(entry("20-3").unwrap(), (20, 3));
        assert!(entry("20").is_err() && entry("20-70000").is_err());
    }

    #[test]
    fn credentials_are_withheld_by_name_and_by_content() {
        let mut i = blank();
        let lost = near(DATA, "", b"abc");
        i.file(20, 0, &[standard(30), named(40, "SAM"), lost]);
        assert_eq!(refused(i, ""), WITHHELD);
        let key = near(DATA, "", b"-----BEGIN RSA PRIVATE KEY-----");
        assert_eq!(refused(with("a.txt", key), ""), WITHHELD);
        let mut hive = vec![0; 112];
        put(&mut hive, 0, b"regf");
        put(&mut hive, 48, &wide(r"emRoot\System32\Config\SECURITY"));
        assert_eq!(refused(with("a.txt", near(DATA, "", &hive)), ""), WITHHELD);
    }

    fn info(path: &str, size: u64) -> Vec<u8> {
        let mut b = 2u64.to_le_bytes().to_vec();
        b.extend(size.to_le_bytes());
        b.extend(133_000_000_000_000_000u64.to_le_bytes());
        b.extend((path.len() as u32 + 1).to_le_bytes());
        b.extend(wide(path));
        b.extend([0, 0]);
        b
    }

    #[test]
    fn the_bin_gives_back_files_and_folders() {
        let dir = Folder::new("bin");
        let bin = dir.0.join("$Recycle.Bin").join("S-1-5-21-1");
        fs::create_dir_all(bin.join("$RDIR").join("in")).unwrap();
        for (name, data) in [
            ("$RAAAAAA.txt", b"abc".to_vec()),
            ("$IAAAAAA.txt", info(r"C:\a.txt", 3)),
            ("$RB.txt", b"x".to_vec()),
            ("$RC", b"x".to_vec()),
            ("$IC", info(r"C:\Windows\System32\config\SAM", 1)),
            ("$IDIR", info(r"C:\dir", 9)),
        ] {
            fs::write(bin.join(name), data).unwrap();
        }
        fs::write(bin.join("$RDIR").join("in").join("b.txt"), b"bcd").unwrap();
        fs::write(bin.join("$RDIR").join("k"), b"-----BEGIN PRIVATE KEY-----").unwrap();
        let new = dir.0.join("new");
        fs::create_dir(&new).unwrap();
        let other = |p: &Path| Ok(u32::from(p.ends_with("new")));
        let save = |item: &str, to: &str| recycled_from(&bin.join(item), &new.join(to), other);

        let r = save("$RAAAAAA.txt", "a.txt").unwrap();
        assert_eq!((r.state, r.original_size), ("ok", Some(3)));
        assert_eq!(r.original_path.as_deref(), Some(r"C:\a.txt"));
        assert_eq!(r.files[0].sha256, Some(crate::hash(b"abc")));
        assert!(r.deleted_utc.is_some() && r.files[0].modified_utc.is_some());
        assert_eq!(fs::read(new.join("a.txt")).unwrap(), b"abc");
        assert!(new.join("a.txt.difiro.json").exists());
        assert!(save("$RAAAAAA.txt", "a.txt").is_err());

        let r = save("$RB.txt", "b.txt").unwrap();
        assert!(r.state == "partial" && r.metadata.is_some());
        assert_eq!(save("$RC", "c").unwrap_err(), WITHHELD);
        assert!(save("$IC", "c").unwrap_err().contains("not a $R item"));
        assert!(!new.join("c").exists());

        let r = save("$RDIR", "dir").unwrap();
        assert_eq!((r.state, r.files.len()), ("partial", 2));
        let held = r.files.iter().find(|f| f.path == "k").unwrap();
        assert_eq!(held.refused.as_deref(), Some(WITHHELD));
        assert!(!new.join("dir").join("k").exists());
        let inside = new.join("dir").join("in").join("b.txt");
        assert_eq!(fs::read(inside).unwrap(), b"bcd");

        let same = recycled_from(&bin.join("$RAAAAAA.txt"), &new.join("d"), |_| Ok(1));
        assert_eq!(same.unwrap_err(), WHERE);
    }
}
