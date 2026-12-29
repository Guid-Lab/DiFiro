//! The content of one file or of a folder: what the file says about itself,
//! its bytes, its readable text, and a search for text or bytes.
mod facts;
mod image;
mod kind;
mod ole;
mod pdf;
mod pe;
mod read;
mod rules;
mod search;
mod sets;
pub(crate) mod source;
mod xml;
mod zip;

use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::file;
use crate::live::page::{Tab, tab};
use crate::live::reading::{MAX_ROWS, Reading, io};
use crate::live::win::Checker;
use facts::Facts;
pub(crate) use facts::{bytes, many};
use kind::Format;
pub(crate) use rules::{Kept, USED, at_hand, or_shipped};
pub use rules::{SCAN, scan, task};
pub(crate) use search::{AFTER, BEFORE, Form, Hit, LONGEST_PATTERN, around, wanted};
pub use search::{SEARCH, question, search};
use serde_json::{Value, json};
pub use sets::{
    Done as RulesAdded, SETS, SHIPPED, SOURCE as RULE_SOURCE, Updated as RulesUpdated,
    Wanted as RulesWanted, add as add_rules, automatic as rules_automatic, choose as choose_rules,
    daily as daily_update, set_automatic as set_rules_automatic, sets, state as rule_update_state,
    store as rule_store, update as update_rules,
};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use source::{Source, WITHHELD, secret};
use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_HASHED: u64 = 1 << 30;
pub const HEX_PART: usize = 64 << 10;
const TEXT_PART: usize = 16 << 20;
const SHORTEST: usize = 5;
const SHOWN: usize = 2_000;
const MAX_FILES: usize = 20_000;
const LONGEST: Duration = Duration::from_secs(120);
/// Files with a signature that Windows can check, besides programs.
const SIGNED: [&str; 11] = [
    "ps1", "psm1", "psd1", "msi", "msp", "cab", "cat", "vbs", "js", "wsf", "appx",
];

pub const METADATA: &[Tab] = &[tab(Spec {
    id: "metadata",
    title: "Metadata",
    rows: "/tables/metadata",
    key: &["/number"],
    fields: &[
        spec::text("Group", 150, "/group"),
        spec::text("Name", 190, "/name"),
        spec::text("Value", 620, "/value"),
    ],
    sort: None,
})];

pub const HEX: &[Tab] = &[tab(Spec {
    id: "hex",
    title: "Hex",
    rows: "/tables/hex",
    key: &["/offset"],
    fields: &[
        spec::text("Offset", 110, "/offset"),
        spec::text("Hex", 400, "/hex"),
        spec::text("Text", 160, "/text"),
    ],
    sort: None,
})];

pub const STRINGS: &[Tab] = &[tab(Spec {
    id: "strings",
    title: "Strings",
    rows: "/tables/strings",
    key: &["/offset", "/encoding"],
    fields: &[
        spec::text("Offset", 110, "/offset"),
        spec::text("Encoding", 90, "/encoding"),
        spec::number("Length", 70, "/length"),
        spec::text("Text", 700, "/text"),
    ],
    sort: None,
})];

pub const OVERVIEW: &[Tab] = &[tab(Spec {
    id: "filemeta",
    title: "File Metadata",
    rows: "/tables/filemeta",
    key: &["/path"],
    fields: &[
        spec::text("Name", 220, "/name"),
        spec::text("Content", 170, "/content"),
        spec::text("Extension", 90, "/extension").or(Missing::NotChecked),
        spec::text("Author", 130, "/author").or(Missing::None),
        spec::text("Last Saved By", 130, "/saved_by").or(Missing::None),
        spec::text("Application", 150, "/application").or(Missing::None),
        spec::text("Created in File", 170, "/created_in").or(Missing::None),
        spec::text("Modified in File", 170, "/modified_in").or(Missing::None),
        spec::text("Camera", 120, "/camera").or(Missing::None),
        spec::text("Position", 160, "/position").or(Missing::None),
        spec::text("Company", 130, "/company").or(Missing::None),
        spec::text("Signature", 110, "/signature").or(Missing::NotChecked),
        spec::text("Signer", 150, "/signer").or(Missing::None),
        spec::text("Downloaded From", 240, "/from").or(Missing::None),
        spec::size("Size", 90, "/size"),
        spec::utc("Modified", "/modified").hidden(),
        spec::utc("Created", "/created").hidden(),
        spec::hash("SHA-256", "/sha256")
            .or(Missing::NotChecked)
            .hidden(),
        spec::text("Path", 420, "/path").hidden(),
    ],
    sort: None,
})];

/// "0x200:C:\file" or "512:C:\file" is a place in the file. A drive letter is
/// never a digit, so everything else is the path.
fn place(scope: &str) -> (u64, &Path) {
    let cut = scope.split_once(':').and_then(|(at, path)| {
        let digit = at.starts_with(|c: char| c.is_ascii_digit());
        Some((number(at).ok().filter(|_| digit)?, Path::new(path)))
    });
    cut.unwrap_or((0, Path::new(scope)))
}

/// A byte count or an offset as a user types it.
pub fn number(text: &str) -> std::result::Result<u64, String> {
    let text = text.trim().replace([' ', '_'], "");
    let value = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse(),
    };
    value.map_err(|_| "Type a number such as 4096 or 0x1000.".into())
}

pub(super) fn name(path: &Path) -> String {
    let text = path.to_string_lossy();
    text.rsplit(['\\', '/'])
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// What the browser wrote next to a downloaded file.
fn zone(text: &str, f: &mut Facts) {
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let title = match key.trim().to_ascii_lowercase().as_str() {
            "zoneid" => {
                let zone = match value.trim() {
                    "0" => "0, this computer",
                    "1" => "1, local intranet",
                    "2" => "2, trusted sites",
                    "3" => "3, Internet",
                    "4" => "4, restricted sites",
                    other => other,
                };
                f.add("Download", "Zone", zone);
                continue;
            }
            "hosturl" => "Address",
            "referrerurl" => "Page",
            "hostipaddress" => "Server address",
            "lastwriterpackagefamilyname" => "Written by",
            "appzoneid" => "Zone of the application",
            _ => continue,
        };
        f.add("Download", title, value);
    }
}

fn downloaded(path: &Path, f: &mut Facts) {
    if !cfg!(windows) {
        return;
    }
    let mut stream = path.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    if let Ok(data) = file::read(Path::new(&stream), 64 << 10) {
        match data.as_slice() {
            [0xff, 0xfe, rest @ ..] => zone(&read::wide(rest), f),
            data => zone(&String::from_utf8_lossy(data), f),
        }
    }
}

fn signature(path: &Path, checker: &std::io::Result<Checker>, f: &mut Facts) {
    let checked = match checker {
        Ok(c) => c.check(&path.to_string_lossy()),
        Err(e) => return f.fail("Signature", io(e)),
    };
    match checked {
        Ok(s) => {
            let verdict = match s.verdict {
                Some(0) => "Valid".to_owned(),
                Some(code) => format!("Not valid (0x{code:08X})"),
                None => "Not signed".to_owned(),
            };
            f.add("Signature", "Result", verdict);
            f.some("Signature", "Signer", s.signer);
            f.some("Signature", "Catalog", s.catalog);
        }
        Err(e) => f.fail("Signature", io(&e)),
    }
}

fn sums(source: &mut Source, f: &mut Facts) {
    if source.size > MAX_HASHED {
        return f.fail(
            "SHA-256",
            format!("larger than {} MB, not computed", MAX_HASHED >> 20),
        );
    }
    let (mut sha256, mut sha1) = (Sha256::new(), Sha1::new());
    let read = source.parts(|part| {
        sha256.update(part);
        sha1.update(part);
        true
    });
    match read {
        Ok(()) => {
            f.add("File", "SHA-256", format!("{:x}", sha256.finalize()));
            f.add("File", "SHA-1", format!("{:x}", sha1.finalize()));
        }
        Err(why) => f.fail("SHA-256", why),
    }
}

/// The SHA-256 of a whole file of any size. A file that is only in the cloud
/// is not fetched for it.
pub fn sha256_of(path: &Path) -> std::result::Result<String, String> {
    let mut sum = Sha256::new();
    Source::open(path)?.parts(|part| {
        sum.update(part);
        true
    })?;
    Ok(format!("{:x}", sum.finalize()))
}

/// Everything that a file says about itself.
fn describe(path: &Path, checker: &std::io::Result<Checker>) -> std::result::Result<Facts, String> {
    let mut source = Source::open(path)?;
    let head = source.at(0, 4096)?;
    let kind = kind::of(&head);
    let name = name(path);
    let mut f = Facts::default();
    f.add("File", "Name", &name);
    f.add("File", "Size", facts::bytes(source.size));
    f.add("File", "Content", kind.name);
    let fits = kind::fits(&kind, &name).map(|yes| {
        if yes {
            "Fits the content"
        } else {
            "Does not fit the content"
        }
    });
    f.some("File", "Extension", fits);
    sums(&mut source, &mut f);
    downloaded(path, &mut f);
    if secret(path) {
        f.fail("Content", WITHHELD);
        return Ok(f);
    }
    let extension = name.rsplit_once('.').map(|(_, e)| e.to_lowercase());
    if kind.format == Format::Pe || extension.is_some_and(|e| SIGNED.contains(&e.as_str())) {
        signature(path, checker, &mut f);
    }
    let mut whole = |read: fn(&[u8], &mut Facts), f: &mut Facts| match source.whole() {
        Ok(data) => read(&data, f),
        Err(why) => f.fail("Content", why),
    };
    match kind.format {
        Format::Ole => whole(ole::read, &mut f),
        Format::Pdf => whole(pdf::read, &mut f),
        Format::Pe => pe::read(&mut source, &mut f),
        Format::Zip => zip::read(&mut source, &mut f),
        Format::Jpeg => image::jpeg(&mut source, &mut f),
        Format::Png => image::png(&mut source, &mut f),
        Format::Tiff => image::tiff(&mut source, &mut f),
        Format::Webp => image::webp(&mut source, &mut f),
        Format::Mp4 => image::mp4(&mut source, &mut f),
        Format::Other => {}
    }
    Ok(f)
}

/// The metadata of one file. The scope is its path.
pub fn metadata(scope: &str) -> Result<Value> {
    let table = "metadata";
    let mut r = Reading::new("metadata");
    let (_, path) = place(scope);
    if let Some(f) = r.take(table, scope, describe(path, &Checker::new())) {
        if f.left > 0 {
            r.row_limit(table, format!("{} more facts are not shown.", f.left));
        }
        for (group, why) in f.failed {
            r.unread(table, group, why);
        }
        r.table(table, f.rows);
    }
    r.finish()
}

/// The readable form of bytes: ASCII, and a dot for everything else.
fn ascii(bytes: &[u8]) -> String {
    let show = |&b: &u8| {
        if (32..127).contains(&b) {
            char::from(b)
        } else {
            '.'
        }
    };
    bytes.iter().map(show).collect()
}

fn pairs(bytes: &[u8]) -> String {
    let each: Vec<_> = bytes.iter().map(|b| format!("{b:02X}")).collect();
    each.join(" ")
}

fn offset(at: u64) -> String {
    format!("0x{at:08X}")
}

/// One part of a file for a table, and a note about where it ends.
fn part(r: &mut Reading, table: &str, scope: &str, len: usize) -> Option<(u64, Vec<u8>)> {
    let (at, path) = place(scope);
    let at = at & !15;
    if secret(path) {
        r.unread(table, path.to_string_lossy(), WITHHELD);
        return None;
    }
    let got = Source::open(path).and_then(|mut s| Ok((s.at(at, len)?, s.size)));
    let (data, size) = r.take(table, path.to_string_lossy(), got)?;
    let end = at + data.len() as u64;
    let all = facts::bytes(size);
    r.note(
        table,
        if data.is_empty() {
            format!("Nothing at {}. The file has {all}.", offset(at))
        } else if at == 0 && end >= size {
            format!("The whole file, {all}.")
        } else {
            format!(
                "{} to {} of {all}. The next part starts at {}.",
                offset(at),
                offset(end - 1),
                offset(end)
            )
        },
    );
    Some((at, data))
}

/// Bytes of one file. The scope is "PATH" or "OFFSET:PATH".
pub fn hex(scope: &str) -> Result<Value> {
    let mut r = Reading::new("hex");
    if let Some((from, data)) = part(&mut r, "hex", scope, HEX_PART) {
        let rows = data.chunks(16).enumerate().map(|(i, line)| {
            let at = from + 16 * i as u64;
            json!({"offset": offset(at), "hex": pairs(line), "text": ascii(line)})
        });
        r.table("hex", rows.collect());
    }
    r.finish()
}

pub(crate) struct Found {
    pub at: usize,
    pub encoding: &'static str,
    pub text: String,
}

/// Runs of at least `shortest` readable characters, in the order of their
/// place.
pub(crate) fn runs(b: &[u8], shortest: usize) -> Vec<Found> {
    let single = |c: u8| c == b'\t' || (32..127).contains(&c);
    let mut out = Vec::new();
    let mut last = Vec::new();
    let mut at = 0;
    while at < b.len() {
        let n = b[at..].iter().take_while(|&&c| single(c)).count();
        if n >= shortest {
            last.push(at + n - 1);
            let text = b[at..at + n].iter().map(|&c| char::from(c)).collect();
            out.push(Found {
                at,
                encoding: "ASCII",
                text,
            });
        }
        at += n + 1;
    }
    let pair = |at: usize| {
        let c = u16::from_le_bytes([*b.get(at)?, *b.get(at + 1)?]);
        let plain = c == 9 || (32..127).contains(&c);
        (plain || (0xa0..0x180).contains(&c))
            .then(|| (char::from_u32(c.into()).unwrap_or('.'), plain))
    };
    at = 0;
    while at + 1 < b.len() {
        // The last letter of an ASCII text and its zero are no UTF-16 letter.
        if last.binary_search(&at).is_ok() {
            at += 1;
            continue;
        }
        let (mut text, mut plain) = (String::new(), 0);
        let mut end = at;
        while let Some((c, is_plain)) = pair(end) {
            text.push(c);
            plain += usize::from(is_plain);
            end += 2;
        }
        let n = (end - at) / 2;
        // Random bytes seldom look like plain letters.
        if n >= shortest && plain * 3 >= n {
            out.push(Found {
                at,
                encoding: "UTF-16LE",
                text,
            });
        }
        // A rejected run is passed whole, or a picture would take hours.
        at = if n >= shortest { end } else { at + 1 };
    }
    out.sort_by_key(|f| f.at);
    out
}

/// Readable text of one file. The scope is "PATH" or "OFFSET:PATH".
pub fn strings(scope: &str) -> Result<Value> {
    let mut r = Reading::new("strings");
    if let Some((from, data)) = part(&mut r, "strings", scope, TEXT_PART) {
        let found = runs(&data, SHORTEST);
        if let Some(next) = found.get(MAX_ROWS) {
            let at = offset(from + next.at as u64);
            r.note(
                "strings",
                format!("The first {MAX_ROWS} strings are shown. The next one is at {at}."),
            );
        }
        let rows = found.iter().take(MAX_ROWS).map(|f| {
            let mut text: String = f.text.chars().take(SHOWN).collect();
            let length = f.text.chars().count();
            if length > SHOWN {
                text.push('…');
            }
            json!({
                "offset": offset(from + f.at as u64), "encoding": f.encoding,
                "length": length, "text": text,
            })
        });
        r.table("strings", rows.collect());
        r.note(
            "strings",
            format!("At least {SHORTEST} characters, ASCII and UTF-16 with Latin letters."),
        );
    }
    r.finish()
}

/// Copies a part of a file into a new file and gives its size and SHA-256.
pub fn save(
    path: &Path,
    at: u64,
    len: u64,
    to: &Path,
) -> std::result::Result<(u64, String), String> {
    use std::io::Write;
    if secret(path) {
        return Err(WITHHELD.into());
    }
    let mut source = Source::open(path)?;
    if len == 0 || at >= source.size {
        return Err(format!("nothing to save at {}", offset(at)));
    }
    let end = at.saturating_add(len).min(source.size);
    let mut file = std::fs::File::create_new(to).map_err(|e| io(&e))?;
    let mut sum = Sha256::new();
    let mut next = at;
    let mut copy = || {
        while next < end {
            let want = (end - next).min(1 << 20) as usize;
            let data = source
                .exact(next, want)
                .ok_or("the file could not be read to the end")?;
            file.write_all(&data).map_err(|e| io(&e))?;
            sum.update(&data);
            next += want as u64;
        }
        file.sync_all().map_err(|e| io(&e))
    };
    if let Err(why) = copy() {
        let _ = std::fs::remove_file(to);
        return Err(why);
    }
    Ok((end - at, format!("{:x}", sum.finalize())))
}

/// Calls `each` for all files below a folder, or for one file. Links are not
/// followed. It ends when `each` returns false.
fn walk(
    top: &Path,
    failed: &mut Vec<(String, String)>,
    each: &mut dyn FnMut(&Path, &Metadata) -> bool,
) {
    visit(vec![top.to_owned()], true, true, failed, each);
}

const FIXED: &str = "Fixed drives: ";

pub fn fixed_drives() -> String {
    let letters = crate::live::win::drives()
        .into_iter()
        .filter(|d| d.kind == 3)
        .map(|d| format!("{}:", d.letter))
        .collect::<Vec<_>>();
    format!(
        "{FIXED}{}",
        if letters.is_empty() {
            "none".into()
        } else {
            letters.join(", ")
        }
    )
}

pub fn target(place: &str, recursive: bool, hidden: bool) -> String {
    let mut out = String::new();
    if !recursive {
        out.push_str("Top level: ");
    }
    if !hidden {
        out.push_str("Visible only: ");
    }
    out.push_str(place);
    out
}

fn scan_files(
    top: &Path,
    failed: &mut Vec<(String, String)>,
    each: &mut dyn FnMut(&Path, &Metadata) -> bool,
) {
    let text = top.to_string_lossy();
    let (recursive, text) = text
        .strip_prefix("Top level: ")
        .map_or((true, text.as_ref()), |s| (false, s));
    let (hidden, text) = text
        .strip_prefix("Visible only: ")
        .map_or((true, text), |s| (false, s));
    let roots = if let Some(drives) = text.strip_prefix(FIXED) {
        let mut roots = Vec::new();
        let now = crate::live::win::drives();
        for drive in drives.split(", ") {
            let valid = drive.len() == 2
                && drive.ends_with(':')
                && now
                    .iter()
                    .any(|d| d.kind == 3 && drive.starts_with(d.letter));
            if valid {
                roots.push(PathBuf::from(format!(r"{drive}\")));
            } else {
                failed.push((drive.to_owned(), "Fixed drive unavailable".into()));
            }
        }
        roots
    } else {
        vec![PathBuf::from(text)]
    };
    visit(roots, recursive, hidden, failed, each)
}

fn visit(
    roots: Vec<PathBuf>,
    recursive: bool,
    hidden: bool,
    failed: &mut Vec<(String, String)>,
    each: &mut dyn FnMut(&Path, &Metadata) -> bool,
) {
    let mut open: Vec<_> = roots.into_iter().rev().map(|p| (p, true)).collect();
    while let Some((path, root)) = open.pop() {
        if crate::live::scan::stopped() {
            failed.push((path.display().to_string(), "Stopped by the operator".into()));
            return;
        }
        let mut bad = |e: &std::io::Error| failed.push((path.to_string_lossy().into(), io(e)));
        let m = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                bad(&e);
                continue;
            }
        };
        let attrs = source::attributes(&m);
        if m.is_symlink()
            || attrs & 0x400 != 0
            || (!hidden && !root && attrs & 2 != 0)
            || crate::live::scan::excluded(&path)
        {
            if root {
                failed.push((path.display().to_string(), "Excluded scan target".into()));
            }
            continue;
        }
        if !m.is_dir() {
            if source::refused(&m).is_none() && !each(&path, &m) {
                return;
            }
            continue;
        }
        if !recursive && !root {
            continue;
        }
        match std::fs::read_dir(&path) {
            Ok(list) => {
                let mut below = Vec::new();
                for entry in list {
                    match entry {
                        Ok(e) => below.push((e.path(), false)),
                        Err(e) => bad(&e),
                    }
                }
                below.sort_unstable_by(|a, b| b.cmp(a));
                open.append(&mut below);
            }
            Err(e) => bad(&e),
        }
    }
}

/// Failures of many files: the first of them by name, the rest as a number.
fn failures(r: &mut Reading, table: &str, failed: Vec<(String, String)>) {
    const NAMED: usize = 200;
    let more = failed.len().saturating_sub(NAMED);
    for (path, why) in failed.into_iter().take(NAMED) {
        r.unread(table, path, why);
    }
    if more > 0 {
        r.unread(table, format!("{more} more files"), "not read");
    }
}

/// The folder of a scope, the profiles of the users when it is empty.
fn folder(scope: &str) -> PathBuf {
    if !scope.is_empty() {
        return scope.into();
    }
    let root = file::system_root();
    let profiles = root.parent().unwrap_or(&root).join("Users");
    if profiles.is_dir() {
        profiles
    } else {
        root.parent()
            .unwrap_or(&root)
            .join("Documents and Settings")
    }
}

/// One row for every file below a folder.
pub fn overview(scope: &str) -> Result<Value> {
    let table = "filemeta";
    let mut r = Reading::new("filemeta");
    let (started, checker) = (Instant::now(), Checker::new());
    let (mut rows, mut failed, mut full) = (Vec::new(), Vec::new(), None);
    let mut unread = Vec::new();
    let top = folder(scope);
    scan_files(&top, &mut failed, &mut |path, m| {
        crate::live::scan::update(rows.len() + unread.len(), rows.len());
        if secret(path) {
            return true;
        }
        if rows.len() == MAX_FILES {
            full = Some(format!("The first {MAX_FILES} files are shown."));
        } else if started.elapsed() > LONGEST {
            let seconds = LONGEST.as_secs();
            full = Some(format!(
                "Stopped after {seconds} seconds, {} files.",
                rows.len()
            ));
        }
        if full.is_some() {
            return false;
        }
        match describe(path, &checker) {
            Ok(f) => rows.push(summary(path, m, &f)),
            Err(why) => unread.push((path.to_string_lossy().into_owned(), why)),
        }
        true
    });
    failed.append(&mut unread);
    if let Some(why) = full {
        r.row_limit(
            table,
            format!("{why} Choose a smaller folder for the rest."),
        );
    }
    r.note(
        table,
        format!(
            "Files below {}. Links and online-only files are left out.",
            top.display()
        ),
    );
    r.table(table, rows);
    failures(&mut r, table, failed);
    r.finish()
}

fn summary(path: &Path, m: &Metadata, f: &Facts) -> Value {
    let camera = [f.get(&["Camera maker"]), f.get(&["Camera model"])];
    let camera: Vec<_> = camera.into_iter().flatten().collect();
    let within = |group: &str, name: &str| {
        let row = f
            .rows
            .iter()
            .find(|r| r["group"] == group && r["name"] == name)?;
        row["value"].as_str()
    };
    let times = file::facts(m);
    json!({
        "path": path.to_string_lossy(), "name": name(path),
        "content": f.get(&["Content"]),
        "extension": within("File", "Extension").map(|v| if v.starts_with("Fits") { "Fits" } else { "Does not fit" }),
        "author": f.get(&["Author", "Artist"]),
        "saved_by": f.get(&["Last saved by"]),
        "application": f.get(&["Application", "Software", "PDF made by"]),
        "created_in": f.get(&["Created", "Taken", "Link time"]),
        "modified_in": f.get(&["Modified"]),
        "camera": (!camera.is_empty()).then(|| camera.join(" ")),
        "position": within("Position", "Coordinates"),
        "company": f.get(&["Company", "CompanyName"]),
        "signature": within("Signature", "Result"),
        "signer": within("Signature", "Signer"),
        "from": within("Download", "Address").or_else(|| within("Download", "Page")),
        "sha256": within("File", "SHA-256"),
        "size": times["size"], "modified": times["modified"], "created": times["created"],
    })
}

#[cfg(test)]
mod tests;
