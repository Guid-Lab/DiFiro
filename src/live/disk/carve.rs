//! DEL-08 to DEL-10. Files found by their signatures in the free clusters of a
//! volume or in a raw image. The search writes nothing.
mod lost;
mod medium;

use super::content::source::{WITHHELD, held};
use super::content::{Kept, bytes, name};
use super::deleted::{FREE, REUSED};
use super::recover::{HEAD, Output, Recovered, UNREADABLE, description, elsewhere, serial};
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::page::{Tab, tab};
use crate::live::reading::{MAX_ROWS, Reading};
use crate::signatures::{self, End, Measured, Signature, structure};
use crate::{Error, Result};
use lost::Lost;
use medium::{Area, Medium, SECTOR};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek};
use std::path::Path;
use std::time::{Duration, Instant};

type Read1<T> = std::result::Result<T, String>;

const PIECE: u64 = 1 << 20;
/// Content of clusters whose state is not known.
const FOUND: &str = "Read from the place, no list of free clusters";
const NOTE: &str = "The file was found by its signature. Its name, its times and its owner are \
    not known, and it is taken to lie in one piece from its first cluster. Gaps are written as \
    zeros. A free cluster is no proof that the bytes are from one file.";

pub const CARVED: &[Tab] = &[
    tab(Spec {
        id: "carved",
        title: "Files Found",
        rows: "/tables/carved",
        key: &["/offset", "/signature"],
        fields: &[
            spec::number("Offset", 130, "/offset"),
            spec::text("Type", 170, "/title"),
            spec::text("Extension", 80, "/extension"),
            spec::size("Size", 100, "/size"),
            spec::text("End", 150, "/end"),
            spec::text("Clusters", 200, "/clusters"),
            spec::text("Structure", 260, "/structure"),
            spec::text("SHA-256", 250, "/sha256").or(Missing::NotCollected),
            spec::number("Inside File At", 120, "/inside").or(Missing::NotApplicable),
            spec::text("Saving", 220, "/saving"),
            spec::text("Signature", 170, "/signature").hidden(),
            spec::number("Clusters Used", 110, "/used")
                .or(Missing::NotApplicable)
                .hidden(),
            spec::number("Sector", 110, "/sector").hidden(),
            spec::number("Cluster", 110, "/cluster")
                .or(Missing::NotApplicable)
                .hidden(),
            spec::text("Area", 220, "/area").hidden(),
        ],
        sort: Some("Offset"),
    }),
    tab(Spec {
        id: "lostrecords",
        title: "Lost FILE Records",
        rows: "/tables/lostrecords",
        key: &["/offset"],
        fields: &[
            spec::number("Offset", 130, "/offset"),
            spec::number("Entry", 84, "/entry").or(Missing::NotCollected),
            spec::number("Sequence", 80, "/sequence"),
            spec::text("Name", 210, "/name").or(Missing::NotCollected),
            spec::text("Full Path", 320, "/path").or(Missing::NotCollected),
            spec::size("Size", 100, "/size").or(Missing::NotCollected),
            spec::text("Sector Check", 190, "/sectors"),
            spec::yes("In Use", 70, "/in_use"),
            spec::text("Type", 70, "/type").or(Missing::NotCollected),
            spec::text("Parent", 90, "/parent").or(Missing::NotCollected),
            spec::utc("SI Created", "/created").or(Missing::NotCollected),
            spec::utc("SI Modified", "/modified").or(Missing::NotCollected),
            spec::utc("SI MFT Changed", "/changed")
                .or(Missing::NotCollected)
                .hidden(),
            spec::utc("SI Accessed", "/accessed")
                .or(Missing::NotCollected)
                .hidden(),
            spec::text("Base Record", 100, "/base")
                .or(Missing::NotApplicable)
                .hidden(),
            spec::size("Record Size", 100, "/record").hidden(),
            spec::text("Record SHA-256", 250, "/sha256").hidden(),
            spec::text("Area", 220, "/area").hidden(),
        ],
        sort: Some("Offset"),
    }),
    tab(Spec {
        id: "carvedareas",
        title: "Areas Searched",
        rows: "/tables/carvedareas",
        key: &["/start"],
        fields: &[
            spec::text("Area", 300, "/what"),
            spec::number("Start", 130, "/start"),
            spec::size("Size", 110, "/size"),
            spec::number("Step (Bytes)", 110, "/block"),
            spec::size("Searched", 110, "/searched"),
            spec::size("Only Zeros", 110, "/zeros"),
            spec::size("In Use, Skipped", 120, "/skipped"),
            spec::text("State", 260, "/state"),
        ],
        sort: Some("Start"),
    }),
    tab(Spec {
        id: "carvedset",
        title: "Signatures Used",
        rows: "/tables/carvedset",
        key: &["/path"],
        fields: &[
            spec::text("Name", 220, "/name"),
            spec::text("Set", 150, "/id").or(Missing::NotCollected),
            spec::text("Version", 90, "/version").or(Missing::NotCollected),
            spec::number("Signatures", 90, "/signatures"),
            spec::text("State", 360, "/state"),
            spec::text("SHA-256", 460, "/sha256"),
            spec::text("Rule set", 220, "/set").or(Missing::NotApplicable),
            spec::text("Rule set manifest SHA-256", 460, "/set_sha256")
                .or(Missing::NotApplicable)
                .hidden(),
            spec::size("Size", 90, "/size").hidden(),
            spec::text("Path", 420, "/path").hidden(),
        ],
        sort: None,
    }),
];

struct Limits {
    rows: usize,
    bytes: u64,
    time: Duration,
}

const LIMITS: Limits = Limits {
    rows: MAX_ROWS,
    bytes: 64 << 30,
    time: Duration::from_secs(900),
};

/// "SET|PLACE|free or whole|OFFSET". An empty set is the one of the program.
#[derive(Debug, PartialEq)]
pub struct Request<'a> {
    pub set: &'a str,
    pub place: &'a str,
    /// Used clusters are searched too.
    pub whole: bool,
    /// Where an earlier search stopped.
    pub from: u64,
}

pub fn request(scope: &str) -> Read1<Request<'_>> {
    const FORM: &str = "a search is written as \"SET|PLACE|free|0\": a signature set or nothing, a drive or a raw image, free or whole, and the first offset";
    let parts: Vec<_> = scope.split('|').map(str::trim).collect();
    let (set, place, mode, from) = match parts[..] {
        [set, place] => (set, place, "free", "0"),
        [set, place, mode] => (set, place, mode, "0"),
        [set, place, mode, from] => (set, place, mode, from),
        _ => return Err(FORM.into()),
    };
    let from = number(from)
        .filter(|_| !place.is_empty() && matches!(mode, "free" | "whole"))
        .ok_or(FORM)?;
    Ok(Request {
        set,
        place,
        whole: mode == "whole",
        from,
    })
}

/// An offset such as 4096 or 0x1000.
pub fn number(text: &str) -> Option<u64> {
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// The scope of a search that the examiner asked for.
pub fn task(set: &str, place: &str, whole: bool, from: &str) -> Read1<String> {
    let place = place.trim();
    if place.is_empty() {
        return Err("Type a drive such as D: or the file of a raw image.".into());
    }
    let from = match from.trim() {
        "" => "0",
        text => text,
    };
    if number(from).is_none() {
        return Err("Type the first offset as a number of bytes, or leave 0.".into());
    }
    let set = set.trim();
    if !set.is_empty() && !Path::new(set).exists() {
        return Err(format!("{set} was not found."));
    }
    let mode = if whole { "whole" } else { "free" };
    let scope = format!("{set}|{place}|{mode}|{from}");
    request(&scope)?;
    Ok(scope)
}

struct Kind {
    /// "SET/SIGNATURE"
    id: String,
    set: Value,
    signature: Signature,
}

/// The signatures of the search, one row for every file with signatures, and
/// what could not be used.
struct Chosen {
    kinds: Vec<Kind>,
    rows: Vec<Value>,
    refused: Vec<(String, String)>,
}

impl Chosen {
    fn open(top: &str) -> Read1<Self> {
        let mut all = Self {
            kinds: Vec::new(),
            rows: Vec::new(),
            refused: Vec::new(),
        };
        if top.is_empty() {
            let own = ("Part of the program", signatures::BUILTIN);
            all.add(own.0, own.0, own.1, None);
        } else {
            let mut kept = Kept::load(Path::new(top));
            for f in kept.rules.files {
                let path = f.path.to_string_lossy();
                if signatures::is(f.text.as_bytes()) {
                    all.add(&path, &name(&f.path), &f.text, kept.from.remove(&f.path));
                } else if let Some(why) = f.problem {
                    all.refused.push((path.into(), why));
                }
            }
        }
        if all.kinds.is_empty() {
            let why = all
                .refused
                .first()
                .map_or("there is no file with signatures".into(), |(path, why)| {
                    format!("{path}: {why}")
                });
            return Err(format!("No signature can be used. {why}"));
        }
        Ok(all)
    }

    fn add(&mut self, path: &str, name: &str, text: &str, from: Option<(String, String)>) {
        let sum = format!("{:x}", Sha256::digest(text));
        let (label, manifest) = from.unzip();
        let mut row = json!({
            "path": path, "name": name, "signatures": 0, "sha256": sum, "size": text.len(),
            "set": label, "set_sha256": manifest, "text": text,
        });
        let read = signatures::read(text.as_bytes()).and_then(|s| {
            let prefix = format!("{}/", s.id);
            if self.kinds.iter().any(|k| k.id.starts_with(&prefix)) {
                return Err(format!("another file has the set {} too", s.id));
            }
            Ok(s)
        });
        let state = match read {
            Ok(s) => {
                row["id"] = s.id.as_str().into();
                row["version"] = s.version.as_str().into();
                row["signatures"] = s.signatures.len().into();
                let set = json!({"id": s.id, "version": s.version, "sha256": sum});
                let mut state = String::from("Used");
                for (id, why) in s.refused {
                    state += &format!(". {id} is refused: {why}");
                    self.refused.push((path.into(), format!("{id}: {why}")));
                }
                self.kinds.extend(s.signatures.into_iter().map(|one| Kind {
                    id: format!("{}/{}", s.id, one.id),
                    set: set.clone(),
                    signature: one,
                }));
                state
            }
            Err(why) => {
                self.refused.push((path.into(), why.clone()));
                why
            }
        };
        row["state"] = state.into();
        self.rows.push(row);
    }
}

/// The bytes of a file that starts at `start` and lies in one piece.
struct View<'a, S> {
    medium: &'a mut Medium<S>,
    area: &'a Area,
    start: u64,
    /// Clusters in use belong to other files and are read as zeros.
    hide: bool,
}

impl<S: Read + Seek> structure::Bytes for View<'_, S> {
    fn at(&mut self, at: u64, len: usize) -> Vec<u8> {
        let Some(first) = self.start.checked_add(at) else {
            return Vec::new();
        };
        let len = self.area.end.saturating_sub(first).min(len as u64);
        let mut data = self.medium.bytes(first, len as usize);
        let end = first + data.len() as u64;
        let mut next = first;
        while self.hide && next < end {
            let stop = self.area.same(next).min(end);
            if self.area.used(next) == Some(true) {
                data[(next - first) as usize..(stop - first) as usize].fill(0);
            }
            next = stop;
        }
        data
    }
}

/// A file as it is on the medium now.
struct File1 {
    measured: Measured,
    used: Option<(u64, u64)>,
    withheld: bool,
}

fn measure<S: Read + Seek>(m: &mut Medium<S>, area: &Area, at: u64, s: &Signature) -> File1 {
    let mut view = View {
        medium: m,
        area,
        start: at,
        hide: area.used(at) == Some(false),
    };
    let mut measured = signatures::measure(s, &mut view, area.end - at);
    if measured.end == End::Unknown && view.hide {
        // Nothing tells that the file goes on behind the clusters of another.
        measured.size = measured.size.min(area.same(at) - at);
    }
    let head = structure::Bytes::at(&mut view, 0, HEAD.min(measured.size as usize));
    File1 {
        used: area.count(at, at + measured.size),
        withheld: held(&head),
        measured,
    }
}

fn structure_text(m: &Measured) -> String {
    match &m.structure {
        None => "Not checked".into(),
        Some(Ok(())) => "Consistent".into(),
        Some(Err(why)) => format!("Not consistent: {why}"),
    }
}

const TAKEN: &str = "the first cluster is used by a file now";

struct Found {
    files: Vec<Value>,
    lost: Vec<Lost>,
    areas: Vec<Value>,
    /// Why the search ended early, and where.
    stop: Option<(String, u64)>,
}

fn zeros(data: &[u8]) -> bool {
    let (all, rest) = data.as_chunks::<16>();
    all.iter().all(|c| u128::from_ne_bytes(*c) == 0) && rest.iter().all(|b| *b == 0)
}

fn search<S: Read + Seek>(
    m: &mut Medium<S>,
    areas: &[Area],
    kinds: &[Kind],
    q: &Request,
    limits: &Limits,
) -> Found {
    let started = Instant::now();
    let late = |m: &Medium<S>, found: &Found| {
        if crate::live::scan::update(
            (m.read / PIECE) as usize,
            found.files.len() + found.lost.len(),
        ) {
            Some("Stopped by the operator".to_owned())
        } else if started.elapsed() > limits.time {
            Some(format!("Stopped after {} seconds", limits.time.as_secs()))
        } else if m.read > limits.bytes {
            Some(format!("Stopped after {}", bytes(limits.bytes)))
        } else if found.files.len().max(found.lost.len()) >= limits.rows {
            Some(format!("Stopped after {} results", limits.rows))
        } else {
            None
        }
    };
    let mut found = Found {
        files: Vec::new(),
        lost: Vec::new(),
        areas: Vec::new(),
        stop: None,
    };
    // Files with a known end that the search is inside of.
    let mut around: Vec<(u64, u64)> = Vec::new();
    for (number, area) in areas.iter().enumerate() {
        if q.from > 0 && q.from >= area.end {
            continue;
        }
        let block = area.block();
        let mut at = area.start + q.from.saturating_sub(area.start) / block * block;
        let (mut searched, mut empty, mut skipped) = (0, 0, 0);
        while at < area.end && found.stop.is_none() {
            let run = area.same(at);
            let used = area.used(at);
            if used == Some(true) && !q.whole {
                skipped += run - at;
                at = run;
                continue;
            }
            while at < run {
                found.stop = late(m, &found).map(|why| (why, at));
                if found.stop.is_some() {
                    break;
                }
                let len = (run - at).min(PIECE);
                let reach = signatures::REACH.max(lost::LARGEST) as u64;
                let data = m.bytes(at, (run - at).min(len + reach) as usize);
                let mut b = 0;
                while b < len {
                    let next = (b + block).min(len);
                    let here = &data[b as usize..];
                    if zeros(&here[..(next - b) as usize]) {
                        empty += next - b;
                        b = next;
                        continue;
                    }
                    for k in kinds.iter().filter(|k| k.signature.begins(here)) {
                        let row = finding(m, area, at + b, k, &around, started, limits);
                        if let (Some(size), true) = (row["size"].as_u64(), row["known"] == true) {
                            around.retain(|a| a.1 > at + b);
                            around.push((at + b, at + b + size));
                        }
                        found.files.push(row);
                    }
                    if used != Some(true) {
                        for r in (0..next - b).step_by(1024.min(block) as usize) {
                            let raw = &here[r as usize..];
                            if let Some(raw) = lost::size(raw).and_then(|n| raw.get(..n)) {
                                found.lost.push(Lost::read(at + b + r, number, raw));
                            }
                        }
                    }
                    b = next;
                }
                searched += len;
                at += len;
            }
        }
        let state = match (&area.clusters, &found.stop) {
            (_, Some((why, _))) => format!("{why}, not finished"),
            (Some(c), _) if c.bitmap.is_err() => {
                "Searched, the list of free clusters is not known".into()
            }
            _ => String::from("Searched"),
        };
        found.areas.push(json!({
            "what": area.what, "start": area.start, "size": area.end - area.start,
            "block": block, "searched": searched, "zeros": empty, "skipped": skipped,
            "state": state,
        }));
        if found.stop.is_some() {
            break;
        }
    }
    found
}

fn finding<S: Read + Seek>(
    m: &mut Medium<S>,
    area: &Area,
    at: u64,
    k: &Kind,
    around: &[(u64, u64)],
    started: Instant,
    limits: &Limits,
) -> Value {
    let f = measure(m, area, at, &k.signature);
    let known = f.measured.end != End::Unknown;
    let hide = area.used(at) == Some(false);
    let mut sum = None;
    if known && !f.withheld {
        let mut view = View {
            medium: m,
            area,
            start: at,
            hide,
        };
        let (mut h, mut done) = (Sha256::new(), 0);
        while done < f.measured.size && started.elapsed() <= limits.time {
            let n = (f.measured.size - done).min(PIECE);
            h.update(structure::Bytes::at(&mut view, done, n as usize));
            done += n;
        }
        sum = (done == f.measured.size).then(|| format!("{:x}", h.finalize()));
    }
    let clusters = match (&area.clusters, f.used, area.used(at)) {
        (None, ..) => "Not known, no NTFS volume".into(),
        (_, None, _) => "Not known".into(),
        (.., Some(true)) => "Used by a file".into(),
        (_, Some((_, 0)), _) => "All free now".into(),
        (_, Some((all, used)), _) => format!("{used} of {all} used by other files"),
    };
    let saving = if f.withheld {
        WITHHELD
    } else if area.used(at) == Some(true) {
        TAKEN
    } else if known {
        "Can be saved"
    } else {
        "Can be saved up to the size, the end is not known"
    };
    let inside = around.iter().rev().find(|a| a.0 < at && at < a.1);
    json!({
        "offset": at, "title": k.signature.title,
        "extension": f.measured.extension.unwrap_or(&k.signature.extension),
        "size": f.measured.size, "end": f.measured.end.text(), "known": known,
        "clusters": clusters, "used": f.used.map(|u| u.1),
        "structure": structure_text(&f.measured), "sha256": sum,
        "inside": inside.map(|a| a.0), "saving": saving, "signature": k.id,
        "sector": at / SECTOR,
        "cluster": area.clusters.as_ref().map(|c| (at - area.start) / c.size),
        "area": area.what,
    })
}

/// What Windows does with the clusters of deleted files on an SSD.
#[cfg(windows)]
fn trim() -> &'static str {
    use crate::live::win::{Key, Root, number};
    let key = Key::open(
        Root::LocalMachine,
        r"SYSTEM\CurrentControlSet\Control\FileSystem",
    );
    let set = key
        .ok()
        .and_then(|k| number(&k, "DisableDeleteNotification"));
    match set {
        Some(0) | None => {
            "Windows tells SSDs which clusters are free (TRIM), so the content of deleted files is usually gone there."
        }
        Some(_) => "TRIM is turned off in Windows now. It could have been on before.",
    }
}
#[cfg(not(windows))]
fn trim() -> &'static str {
    "The TRIM setting is not known on this system."
}

pub fn carved(scope: &str) -> Result<Value> {
    let mut r = Reading::new("carved");
    if scope.is_empty() {
        for t in ["carved", "lostrecords", "carvedareas", "carvedset"] {
            r.note(
                t,
                "Choose Scan, \"Search for deleted files\u{2026}\" to search the free clusters of a drive or a raw image.",
            );
            r.table(t, Vec::new());
        }
        return r.finish();
    }
    let q = request(scope).map_err(Error::Invalid)?;
    let chosen = Chosen::open(q.set).map_err(Error::Invalid)?;
    let (mut m, drive) = medium::open(q.place).map_err(Error::Invalid)?;
    if drive.is_some() {
        r.note("carvedareas", trim());
    }
    run(&mut r, &mut m, drive.is_some(), chosen, &q, &LIMITS)?;
    r.finish()
}

fn run<S: Read + Seek>(
    r: &mut Reading,
    m: &mut Medium<S>,
    live: bool,
    chosen: Chosen,
    q: &Request,
    limits: &Limits,
) -> Result<()> {
    if q.from > m.size {
        return Err(Error::Invalid(format!(
            "the first offset is behind the end, the place has {} bytes",
            m.size
        )));
    }
    let areas = m.areas();
    for a in &areas {
        if let Some(Err(why)) = a.clusters.as_ref().map(|c| &c.bitmap) {
            let why = format!("{NO_LIST}: {why}");
            if live {
                return Err(Error::Invalid(why));
            }
            r.unread("carved", a.what.as_str(), why);
        }
    }
    if live && areas.iter().all(|a| a.clusters.is_none()) {
        return Err(Error::Invalid(NO_LIST.into()));
    }
    for (path, why) in chosen.refused {
        r.unread("carvedset", path, why);
    }
    let found = search(m, &areas, &chosen.kinds, q, limits);
    if let Some((why, at)) = found.stop {
        for table in ["carved", "lostrecords"] {
            let why = format!("{why}. Search again from the offset {at} for the rest.");
            r.row_limit(table, why);
        }
    }
    if let Some(first) = m.bad.first() {
        let why = format!(
            "{} parts could not be read, the first at {first}. They were searched as zeros",
            m.bad.len()
        );
        r.unread("carved", q.place, why);
    }
    r.note(
        "carved",
        "Free clusters do not prove that all bytes are from one file, and files in several pieces are found only up to the first gap.",
    );
    if live {
        r.note(
            "carved",
            "The volume can change during the search. The state of the clusters is checked again when a file is saved.",
        );
    }
    r.note(
        "lostrecords",
        "Paths come only from other records found here with the same number and sequence. The current $MFT is not used and the content of the files is not read.",
    );
    let names: Vec<_> = areas.into_iter().map(|a| a.what).collect();
    r.table("carved", found.files);
    r.table("lostrecords", lost::rows(found.lost, &names));
    r.table("carvedareas", found.areas);
    r.table("carvedset", chosen.rows);
    Ok(())
}

/// One finding of a search.
pub struct Wanted<'a> {
    pub set: &'a str,
    pub place: &'a str,
    pub offset: u64,
    /// "SET/SIGNATURE"
    pub signature: &'a str,
    /// The sum in the list, when the end of the file is known.
    pub sha256: Option<&'a str>,
}

/// Saves one finding as a new file, with a description next to it.
pub fn save(w: &Wanted, to: &Path) -> Read1<Recovered> {
    let chosen = Chosen::open(w.set)?;
    let (mut m, drive) = medium::open(w.place)?;
    save_from(&mut m, &chosen.kinds, w, to, |area| {
        if drive.is_none() {
            return Ok(());
        }
        let volume = area.clusters.as_ref().ok_or(NO_LIST)?;
        volume.bitmap.as_ref().map_err(|_| NO_LIST)?;
        elsewhere(to, volume.serial as u32, serial)
    })
}

const NO_LIST: &str = "the list of free clusters could not be read";

type Runs = Vec<(u64, u64, Option<bool>)>;

fn runs(area: &Area, start: u64, end: u64) -> Runs {
    let mut all = Vec::new();
    let mut at = start;
    while at < end {
        let next = area.same(at).min(end);
        all.push((at, next, area.used(at)));
        at = next;
    }
    all
}

fn save_from<S: Read + Seek>(
    m: &mut Medium<S>,
    kinds: &[Kind],
    w: &Wanted,
    to: &Path,
    allowed: impl FnOnce(&Area) -> Read1<()>,
) -> Read1<Recovered> {
    let k = kinds
        .iter()
        .find(|k| k.id == w.signature)
        .ok_or_else(|| format!("the set has no signature {}", w.signature))?;
    let areas = m.areas();
    let at = w.offset;
    let area = areas
        .iter()
        .find(|a| (a.start..a.end).contains(&at))
        .ok_or("the offset is behind the end")?;
    let volume = area.clusters.as_ref().map(|c| c.serial);
    allowed(area)?;
    if !(at - area.start).is_multiple_of(area.block()) {
        return Err(format!(
            "files begin every {} bytes here, not at this offset",
            area.block()
        ));
    }
    if area.used(at) == Some(true) {
        return Err(TAKEN.into());
    }
    let first = m.bytes(at, (area.end - at).min(signatures::REACH as u64) as usize);
    if !k.signature.begins(&first) {
        return Err("the signature is not there any more, search again".into());
    }
    let f = measure(m, area, at, &k.signature);
    if f.withheld {
        return Err(WITHHELD.into());
    }
    let end = at + f.measured.size;
    let places = runs(area, at, end);
    let content = if area.used(at).is_some() { FREE } else { FOUND };
    let mut out = Output::new(to)?;
    for (start, stop, used) in &places {
        if *used == Some(true) {
            out.gap(stop - start, Some(*start), REUSED)?;
            continue;
        }
        let mut at = *start;
        while at < *stop {
            let n = (stop - at).min(PIECE);
            let data = m.bytes(at, n as usize);
            if m.failed(at, n) {
                for (i, one) in data.chunks(SECTOR as usize).enumerate() {
                    let place = at + i as u64 * SECTOR;
                    if m.failed(place, one.len() as u64) {
                        out.gap(one.len() as u64, Some(place), UNREADABLE)?;
                    } else {
                        out.data(one)?;
                        out.part(one.len() as u64, Some(place), content, false);
                    }
                }
            } else {
                out.data(&data)?;
                out.part(n, Some(at), content, false);
            }
            at += n;
        }
    }
    let again = m.areas();
    let same = again.iter().find(|a| a.start == area.start);
    if same.is_none_or(|a| a.end < end || runs(a, at, end) != places) {
        return Err("the volume changed while the file was read, try again".into());
    }
    let sha256 = out.finish()?;
    if w.sha256.is_some_and(|s| !s.eq_ignore_ascii_case(&sha256)) {
        return Err("the content is not the one in the list any more, search again".into());
    }
    let gaps: u64 = out.parts.iter().filter(|p| p.gap).map(|p| p.length).sum();
    let known = f.measured.end != End::Unknown;
    let about = Recovered {
        state: if gaps == 0 && known { "ok" } else { "partial" },
        program: format!("DiFiro {}", crate::VERSION),
        read_utc: crate::category::now_utc(),
        source: json!({
            "kind": "carved", "place": w.place, "area": area.what, "offset": at,
            "volume_serial": volume.map(|v| format!("{v:016X}")),
            "cluster_bytes": area.clusters.as_ref().map(|c| c.size),
            "sector_bytes": area.clusters.as_ref().map_or(SECTOR, |c| c.sector),
            "signature": k.id, "signature_set": k.set, "title": k.signature.title,
            "end": f.measured.end.text(), "structure": structure_text(&f.measured),
        }),
        name: None,
        path: None,
        size: out.size,
        gap_bytes: gaps,
        sha256,
        saved: to.to_string_lossy().into_owned(),
        description: description(to).to_string_lossy().into_owned(),
        note: NOTE,
        parts: std::mem::take(&mut out.parts),
    };
    out.keep(&about)?;
    Ok(about)
}

/// Writes the signatures of the program to a new file that can be edited and
/// added as a rule set.
pub fn export(to: &Path) -> Read1<()> {
    use std::io::Write;
    let io = crate::live::reading::io;
    let mut file = std::fs::File::create_new(to).map_err(|e| io(&e))?;
    let done = file
        .write_all(signatures::BUILTIN.as_bytes())
        .and_then(|_| file.sync_all());
    done.map_err(|e| {
        let _ = std::fs::remove_file(to);
        io(&e)
    })
}

#[cfg(test)]
mod tests;
