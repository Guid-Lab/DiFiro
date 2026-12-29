//! AM. Amcache.hve copies: which layout the copy has (AM-01).
//!
//! Key names follow AmcacheParser (Eric Zimmerman, MIT) at revision
//! 3906001e500c80f7b33e2592d0054746dd34f4c1: the old layout keeps
//! `Root\File` and `Root\Programs` (AmcacheOld.cs), the new one the
//! `Root\Inventory*` keys (AmcacheNew.cs). A hive upgraded from Windows 8
//! can hold both (`HasOldFormatEntries` in AmcacheNew.cs). AmcacheDatabases.cs
//! states that from Windows 11 26H1 Inventory*.db files next to the hive
//! replace the Root keys; that is the source's claim, read here only as a
//! hint when a copy has no known key.
//!
//! The layout is a statement about the keys in the copy, not about what ran
//! on the machine. An unknown layout never gives a complete reply.
//!
//! AM-02 lists the old-layout entries `Root\File\{volume}\{file}` with every
//! value. AmcacheOld.cs skips an entry whose value 15 (FullPath) is empty;
//! here such an entry stays, with its key, and is marked. An entry is an
//! inventory record, not proof that the file ran.
//!
//! AM-03 lists the applications: `Root\Programs` (old layout,
//! AmcacheOld.cs) and `Root\InventoryApplication` (new layout,
//! AmcacheNew.cs). An entry without a publisher keeps its name and version;
//! an entry without a name stays with its key. An application record is an
//! inventory record, not proof of installation at a given time or of a run.
//!
//! AM-04 lists the file records of both layouts with their identifier as
//! written (old value 101, new FileId), its form, the SHA-1 part and its
//! scope: at most the first 31 457 280 bytes of the file, so a larger file is
//! covered only in part. The identifier is never taken for a SHA-256 of the
//! material; a new-layout value Sha256 is kept apart.
use super::cells::{self, Finding, MAX_FINDINGS};
use super::header::{self, Filetime};
use super::search::upper;
use super::{keys, values};
use crate::Result;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;

pub const SCHEMA: &str = "difiro.am-layout/1";
/// Keys of the old layout (Windows 8, 8.1 and early 10).
pub const OLD_KEYS: [&str; 2] = ["File", "Programs"];
/// Keys of the new layout read by AmcacheParser.
pub const NEW_KEYS: [&str; 7] = [
    "InventoryApplication",
    "InventoryApplicationFile",
    "InventoryApplicationShortcut",
    "InventoryDeviceContainer",
    "InventoryDevicePnp",
    "InventoryDriverBinary",
    "InventoryDriverPackage",
];
/// Names of other Root subkeys kept in the reply.
pub const MAX_OTHER: usize = 256;

/// One known key of either layout.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Known {
    /// Name as looked for, below Root.
    pub name: &'static str,
    /// old or new.
    pub family: &'static str,
    pub present: bool,
    /// Subkeys (entries) of the key; 0 when missing.
    pub entries: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_offset: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_written: Option<Filetime>,
}

/// A Root subkey that is not a known key.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Other {
    pub name: String,
    /// inventory (name begins with Inventory) or other.
    pub family: &'static str,
    pub entries: u64,
}

#[derive(Serialize, Debug)]
pub struct Layout {
    pub schema: &'static str,
    /// complete: the copy was read whole and its layout is known.
    pub state: &'static str,
    pub source: String,
    pub sha256: String,
    pub header_state: &'static str,
    pub header_last_written: Filetime,
    pub values_state: &'static str,
    /// Name of the root key of the copy, as written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_name: Option<String>,
    /// Whether the root key has a subkey named Root.
    pub root_key: bool,
    /// old, new, mixed (both, an upgraded hive) or unknown.
    pub layout: &'static str,
    /// Known keys present with at least one entry, by family.
    pub old_entries: u64,
    pub new_entries: u64,
    pub known: Vec<Known>,
    pub others_total: u64,
    pub others: Vec<Other>,
    pub findings: Vec<Finding>,
}

fn upcase(s: &str) -> String {
    upper(s).into_iter().collect()
}

fn note(f: &mut Vec<Finding>, kind: &'static str, code: &'static str, text: String) {
    if f.len() < MAX_FINDINGS {
        f.push(Finding {
            kind,
            code,
            offset: None,
            text,
        });
    }
}

/// The layout from the keys present: a family counts when at least one of
/// its keys exists, empty or not.
fn layout_of(old: bool, new: bool) -> &'static str {
    match (old, new) {
        (true, true) => "mixed",
        (true, false) => "old",
        (false, true) => "new",
        (false, false) => "unknown",
    }
}

/// Name of a key as written, or its escaped raw bytes.
fn key_name(k: &keys::Key) -> String {
    k.name.text.clone().unwrap_or_else(|| k.name.shown())
}

/// One copy read once: keys, values and the indexes the AM steps share.
pub(crate) struct Tree<'a> {
    bytes: &'a [u8],
    walk: cells::Walk,
    pub header_state: &'static str,
    pub header_last_written: Filetime,
    pub values_state: &'static str,
    keys: Vec<keys::Key>,
    kids: HashMap<u32, Vec<usize>>,
    values: Vec<values::Value>,
    vals: HashMap<u32, Vec<usize>>,
}

impl<'a> Tree<'a> {
    /// Not a hive: an error.
    pub(crate) fn read(bytes: &'a [u8], source: &str, sha256: &str) -> Result<Self> {
        let h = header::parse(bytes, bytes.len() as u64, source, sha256)?;
        let walk = cells::walk(bytes);
        let keys = keys::tree(bytes, h.state, &walk, source, sha256, true)
            .key_list
            .unwrap_or_default();
        let v = values::inspect(bytes, source, sha256, true)?;
        let values = v.value_list.unwrap_or_default();
        let mut kids: HashMap<u32, Vec<usize>> = HashMap::new();
        for (i, k) in keys.iter().enumerate() {
            if let Some(p) = k.parent {
                kids.entry(p).or_default().push(i);
            }
        }
        let mut vals: HashMap<u32, Vec<usize>> = HashMap::new();
        for (i, x) in values.iter().enumerate() {
            vals.entry(x.key).or_default().push(i);
        }
        Ok(Tree {
            bytes,
            walk,
            header_state: h.state,
            header_last_written: h.last_written,
            values_state: v.state,
            keys,
            kids,
            values,
            vals,
        })
    }
    fn top(&self) -> Option<&keys::Key> {
        self.keys.first().filter(|r| r.parent.is_none())
    }
    fn children(&self, off: u32) -> Vec<&keys::Key> {
        self.kids
            .get(&off)
            .map(|c| c.iter().map(|&i| &self.keys[i]).collect())
            .unwrap_or_default()
    }
    fn count(&self, off: u32) -> u64 {
        self.kids.get(&off).map_or(0, |c| c.len() as u64)
    }
    /// A subkey by name, without case.
    fn child(&self, off: u32, name: &str) -> Option<&keys::Key> {
        let want = upcase(name);
        self.children(off)
            .into_iter()
            .find(|c| c.name.text.as_deref().is_some_and(|n| upcase(n) == want))
    }
    fn root(&self) -> Option<&keys::Key> {
        self.top().and_then(|t| self.child(t.offset, "Root"))
    }
    fn last_written(&self, off: u32) -> Option<Filetime> {
        keys::key_node(self.bytes, &self.walk, off)
            .ok()
            .map(|d| Filetime::new(u64::from_le_bytes(d[4..12].try_into().expect("8 bytes"))))
    }
    fn values(&self, off: u32) -> Vec<&values::Value> {
        self.vals
            .get(&off)
            .map(|c| c.iter().map(|&i| &self.values[i]).collect())
            .unwrap_or_default()
    }
    fn whole(&self) -> bool {
        self.header_state == "clean" && self.values_state == "complete"
    }
}

/// Reads one copy in memory. Not a hive: an error.
pub fn layout_bytes(bytes: &[u8], source: &str, sha256: &str) -> Result<Layout> {
    Ok(layout_tree(
        &Tree::read(bytes, source, sha256)?,
        source,
        sha256,
    ))
}

fn layout_tree(t: &Tree, source: &str, sha256: &str) -> Layout {
    let mut findings = Vec::new();
    let root_name = t.top().map(key_name);
    let root = t.root();
    let subs: Vec<&keys::Key> = root.map(|r| t.children(r.offset)).unwrap_or_default();
    let mut known = Vec::new();
    for (family, names) in [("old", &OLD_KEYS[..]), ("new", &NEW_KEYS[..])] {
        for name in names {
            let key = root.and_then(|r| t.child(r.offset, name));
            known.push(Known {
                name,
                family,
                present: key.is_some(),
                entries: key.map_or(0, |c| t.count(c.offset)),
                key_offset: key.map(|c| c.offset),
                last_written: key.and_then(|c| t.last_written(c.offset)),
            });
        }
    }
    let known_names: Vec<String> = OLD_KEYS
        .iter()
        .chain(NEW_KEYS.iter())
        .map(|n| upcase(n))
        .collect();
    let mut others: Vec<Other> = subs
        .iter()
        .filter(|c| {
            c.name
                .text
                .as_deref()
                .is_none_or(|n| !known_names.contains(&upcase(n)))
        })
        .map(|c| {
            let name = key_name(c);
            Other {
                family: if upcase(&name).starts_with("INVENTORY") {
                    "inventory"
                } else {
                    "other"
                },
                entries: t.count(c.offset),
                name,
            }
        })
        .collect();
    others.sort_by_key(|a| upcase(&a.name));
    let others_total = others.len() as u64;
    others.truncate(MAX_OTHER);

    let has = |f: &str| known.iter().any(|x| x.family == f && x.present);
    let layout = layout_of(has("old"), has("new"));
    let sum = |f: &str| {
        known
            .iter()
            .filter(|x| x.family == f)
            .map(|x| x.entries)
            .sum::<u64>()
    };
    let (old_entries, new_entries) = (sum("old"), sum("new"));

    if root.is_none() {
        note(
            &mut findings,
            "anomaly",
            "root_missing",
            format!(
                "Copy {source}: root {} has no Root subkey; this does not look like Amcache.hve",
                root_name.as_deref().unwrap_or("(none)")
            ),
        );
    }
    match layout {
        "unknown" if root.is_some() => note(
            &mut findings,
            "anomaly",
            "layout_unknown",
            format!(
                "Copy {source}: Root key has no known keys of the old (File, Programs) or new (Inventory*) layout; other subkeys: {others_total}. According to AmcacheParser (AmcacheDatabases.cs), since Windows 11 26H1 the inventory may be in Inventory*.db files next to the hive; this was not checked"
            ),
        ),
        "mixed" => note(
            &mut findings,
            "info",
            "mixed_layout",
            format!(
                "Copy {source}: keys of both the old and new layout (entries: old {old_entries}, new {new_entries}); this happens after a system upgrade"
            ),
        ),
        _ => {}
    }
    if layout != "unknown" && old_entries + new_entries == 0 {
        note(
            &mut findings,
            "info",
            "no_entries",
            format!("Copy {source}: known keys without entries"),
        );
    }
    let inv = others.iter().filter(|o| o.family == "inventory").count();
    if inv > 0 {
        note(
            &mut findings,
            "info",
            "inventory_key_unread",
            format!(
                "Copy {source}: {inv} Inventory* keys not on the AmcacheParser list; names and entry counts given, contents not read"
            ),
        );
    }
    if t.header_state != "clean" {
        note(
            &mut findings,
            "anomaly",
            "hive_not_clean",
            format!(
                "Copy {source}: base block in state {}; the copy may not contain the latest changes (logs not applied)",
                t.header_state
            ),
        );
    }
    if t.values_state != "complete" {
        note(
            &mut findings,
            "anomaly",
            "source_incomplete",
            format!("Copy {source}: key or value tree read incompletely"),
        );
    }
    let whole = t.whole() && layout != "unknown";
    Layout {
        schema: SCHEMA,
        state: if whole { "complete" } else { "incomplete" },
        source: source.into(),
        sha256: sha256.into(),
        header_state: t.header_state,
        header_last_written: t.header_last_written.clone(),
        values_state: t.values_state,
        root_name,
        root_key: root.is_some(),
        layout,
        old_entries,
        new_entries,
        known,
        others_total,
        others,
        findings,
    }
}

/// Reads one copy from disk, only for reading.
pub fn layout(path: &Path) -> Result<Layout> {
    let l = super::load(path)?;
    layout_bytes(&l.bytes, &path.to_string_lossy(), &l.sha256)
}

// AM-02. Old layout: Root\File\{volume}\{file}.

pub const OLD_FILES_SCHEMA: &str = "difiro.am-old-files/1";
/// Rows kept in one reply; the rest are counted and hashed.
pub const MAX_ROWS: usize = 16384;

/// Value names of a Root\File entry are hexadecimal numbers
/// (AmcacheOld.cs reads them with `int.Parse(name, HexNumber)`). Labels and
/// whether the tool reads the data as text (false) or as a number (true)
/// follow the constants and the switch of that file.
const FILE_FIELDS: [(u32, &str, bool); 24] = [
    (0x0, "ProductName", false),
    (0x1, "CompanyName", false),
    (0x2, "FileVersionNumber", false),
    (0x3, "LanguageCode", true),
    (0x4, "SwitchBackContext", false),
    (0x5, "FileVersionString", false),
    (0x6, "FileSize", true),
    (0x7, "SizeOfImage", true),
    (0x8, "PEHeaderHash", false),
    (0x9, "PEHeaderChecksum", true),
    (0xa, "BinProductVersion", true),
    (0xb, "BinFileVersion", true),
    (0xc, "FileDescription", false),
    (0xd, "LinkerVersion", true),
    (0xf, "LinkDate", true),
    (0x10, "BinaryType", true),
    (0x11, "LastModified", true),
    (0x12, "Created", true),
    (0x15, "FullPath", false),
    (0x16, "IsLocal", true),
    (0x17, "LastModifiedStore", true),
    (0x100, "ProgramID", false),
    (0x101, "SHA1", false),
    (0x106, "GuessProgramID", true),
];

/// The label and the expected kind of a value name, if it is known.
fn file_field(name: &str) -> Option<(&'static str, bool)> {
    if name.is_empty() || name.len() > 8 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let n = u32::from_str_radix(name, 16).ok()?;
    FILE_FIELDS.iter().find(|f| f.0 == n).map(|f| (f.1, f.2))
}

/// One value of an entry, as read.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Field {
    /// Value name as written.
    pub id: String,
    /// Label after AmcacheOld.cs (AmcacheNew.cs for the new layout), or
    /// unknown.
    pub label: &'static str,
    pub type_name: &'static str,
    /// Whether the type matches the use in the source file (text or
    /// number); always true where the source reads any type as text.
    pub type_expected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// REG_MULTI_SZ strings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strings: Option<Vec<String>>,
    /// DWORD and QWORD in decimal, as text. Times (f, 11, 12, 17) are kept
    /// raw here; AM-07 decodes them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub number: Option<String>,
    /// Hex of the first bytes when the data is neither text nor a number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
    pub data_sha256: String,
}

/// One Root\File\{volume}\{file} key. Kept also without a full path.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct OldFile {
    pub volume: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume_last_written: Option<Filetime>,
    pub key: String,
    pub key_offset: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_written: Option<Filetime>,
    /// Value 15 as written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// full (drive, UNC or device path), partial (other text) or missing
    /// (no value 15, empty, or not text).
    pub path_state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub company_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_size: Option<String>,
    /// Value 100, the link to Root\Programs (AM-05).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program_id: Option<String>,
    /// Value 101 as written. Not a SHA-256 of the material; AM-04 states
    /// its scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha1_raw: Option<String>,
    pub fields: Vec<Field>,
}

#[derive(Serialize, Debug)]
pub struct OldFiles {
    pub schema: &'static str,
    /// complete: the copy was read whole, its layout is known and every
    /// entry is in the reply.
    pub state: &'static str,
    pub source: String,
    pub sha256: String,
    pub header_state: &'static str,
    pub header_last_written: Filetime,
    pub values_state: &'static str,
    /// As in am-layout.
    pub layout: &'static str,
    pub volumes: u64,
    pub total: u64,
    pub path_full: u64,
    pub path_partial: u64,
    pub path_missing: u64,
    /// SHA-256 of one line per entry, all entries, in reply order.
    pub rows_sha256: String,
    pub rows: Vec<OldFile>,
    pub findings: Vec<Finding>,
}

/// full, partial or missing.
fn path_state(p: Option<&str>) -> &'static str {
    let Some(p) = p.filter(|p| !p.is_empty()) else {
        return "missing";
    };
    let b = p.as_bytes();
    let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    let up = upcase(p);
    if drive || p.starts_with(r"\\") || up.starts_with(r"\DEVICE\") || p.starts_with(r"\??\") {
        "full"
    } else {
        "partial"
    }
}

/// What the source file reads a value as.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Want {
    Text,
    Number,
    /// Any type: the source reads the data as text whatever its type.
    Any,
}

fn file_want(name: &str) -> Option<(&'static str, Want)> {
    file_field(name).map(|(l, n)| (l, if n { Want::Number } else { Want::Text }))
}

fn field(v: &values::Value) -> Field {
    field_with(v, file_want)
}

fn field_with(v: &values::Value, known: fn(&str) -> Option<(&'static str, Want)>) -> Field {
    let id = v.name.text.clone().unwrap_or_else(|| v.name.shown());
    let known = v.name.text.as_deref().and_then(known);
    let text = v.decoded.text.clone();
    let strings = v.decoded.strings.clone();
    let number = v.decoded.number.clone();
    let type_expected = match known {
        Some((_, Want::Number)) => number.is_some(),
        Some((_, Want::Text)) => text.is_some(),
        _ => true,
    };
    Field {
        id,
        label: known.map_or("unknown", |k| k.0),
        type_name: v.type_name,
        type_expected,
        hex: (text.is_none() && number.is_none() && strings.is_none()).then(|| v.data_hex.clone()),
        text,
        strings,
        number,
        data_sha256: v.data_sha256.clone(),
    }
}

fn old_line(r: &OldFile) -> String {
    let mut s = format!(
        "{}\t{}\t{}\t{}",
        r.volume.escape_debug(),
        r.key.escape_debug(),
        r.key_offset,
        r.path_state
    );
    for f in &r.fields {
        s.push_str(&format!(
            "\t{}={}:{}",
            f.id.escape_debug(),
            f.type_name,
            f.text
                .as_deref()
                .or(f.number.as_deref())
                .map_or_else(|| f.data_sha256.clone(), |t| t.escape_debug().to_string())
        ));
    }
    s.push('\n');
    s
}

/// Reads the old-layout file entries of one copy in memory.
pub fn old_files_bytes(bytes: &[u8], source: &str, sha256: &str) -> Result<OldFiles> {
    let t = Tree::read(bytes, source, sha256)?;
    let l = layout_tree(&t, source, sha256);
    let mut findings: Vec<Finding> = l
        .findings
        .iter()
        .filter(|f| f.kind == "anomaly")
        .cloned()
        .collect();
    let file = t.root().and_then(|r| t.child(r.offset, "File"));
    let vols = file.map(|f| t.children(f.offset)).unwrap_or_default();
    let mut rows = Vec::new();
    for v in &vols {
        let volume = key_name(v);
        let volume_last_written = t.last_written(v.offset);
        for e in t.children(v.offset) {
            let mut fields: Vec<Field> = t.values(e.offset).into_iter().map(field).collect();
            fields.sort_by(|a, b| {
                let n = |f: &Field| u32::from_str_radix(&f.id, 16).unwrap_or(u32::MAX);
                (n(a), &a.id).cmp(&(n(b), &b.id))
            });
            let get = |label: &str| {
                fields
                    .iter()
                    .find(|f| f.label == label && f.type_expected)
                    .and_then(|f| f.text.clone().or_else(|| f.number.clone()))
            };
            let path = get("FullPath");
            rows.push(OldFile {
                volume: volume.clone(),
                volume_last_written: volume_last_written.clone(),
                key: key_name(e),
                key_offset: e.offset,
                last_written: t.last_written(e.offset),
                path_state: path_state(path.as_deref()),
                path,
                product_name: get("ProductName"),
                company_name: get("CompanyName"),
                file_version: get("FileVersionString"),
                file_size: get("FileSize"),
                program_id: get("ProgramID"),
                sha1_raw: get("SHA1"),
                fields,
            });
        }
    }
    rows.sort_by_key(|r| (upcase(&r.volume), upcase(&r.key), r.key_offset));
    let mut sha = Sha256::new();
    for r in &rows {
        sha.update(old_line(r).as_bytes());
    }
    let n = |s: &str| rows.iter().filter(|r| r.path_state == s).count() as u64;
    let (path_full, path_partial, path_missing) = (n("full"), n("partial"), n("missing"));
    let total = rows.len() as u64;
    if path_partial + path_missing > 0 {
        note(
            &mut findings,
            "info",
            "path_incomplete",
            format!(
                "Copy {source}: entries without a full path: {} (incomplete {path_partial}, missing {path_missing}); kept with their key and values. AmcacheParser skips entries with an empty value 15",
                path_partial + path_missing
            ),
        );
    }
    let unknown = rows
        .iter()
        .flat_map(|r| &r.fields)
        .filter(|f| f.label == "unknown")
        .count();
    if unknown > 0 {
        note(
            &mut findings,
            "info",
            "value_unknown",
            format!(
                "Copy {source}: values with names not on the AmcacheOld.cs list: {unknown}; given raw with the label unknown"
            ),
        );
    }
    let wrong = rows
        .iter()
        .flat_map(|r| &r.fields)
        .filter(|f| !f.type_expected)
        .count();
    if wrong > 0 {
        note(
            &mut findings,
            "info",
            "value_type",
            format!(
                "Copy {source}: values with a type different from AmcacheOld.cs: {wrong}; given raw, not assigned to entry fields"
            ),
        );
    }
    let loose = vols
        .iter()
        .filter(|v| !t.values(v.offset).is_empty())
        .count();
    if loose > 0 {
        note(
            &mut findings,
            "anomaly",
            "volume_values",
            format!(
                "Copy {source}: volume keys with values: {loose}; in the old layout only a file entry has values, these were not read"
            ),
        );
    }
    if file.is_none() && matches!(l.layout, "new") {
        note(
            &mut findings,
            "info",
            "no_old_layout",
            format!("Copy {source}: new layout, no Root\\File key; no old layout entries"),
        );
    }
    let cut = rows.len() > MAX_ROWS;
    if cut {
        note(
            &mut findings,
            "anomaly",
            "rows_cut",
            format!(
                "Copy {source}: entries {total}; the response has the first {MAX_ROWS}, the rows_sha256 checksum covers all"
            ),
        );
        rows.truncate(MAX_ROWS);
    }
    let whole = t.whole() && l.layout != "unknown" && !cut && loose == 0;
    Ok(OldFiles {
        schema: OLD_FILES_SCHEMA,
        state: if whole { "complete" } else { "incomplete" },
        source: source.into(),
        sha256: sha256.into(),
        header_state: t.header_state,
        header_last_written: t.header_last_written.clone(),
        values_state: t.values_state,
        layout: l.layout,
        volumes: vols.len() as u64,
        total,
        path_full,
        path_partial,
        path_missing,
        rows_sha256: format!("{:x}", sha.finalize()),
        rows,
        findings,
    })
}

/// Reads one copy from disk, only for reading.
pub fn old_files(path: &Path) -> Result<OldFiles> {
    let l = super::load(path)?;
    old_files_bytes(&l.bytes, &path.to_string_lossy(), &l.sha256)
}

// AM-03. Applications: Root\Programs (old) and Root\InventoryApplication (new).

pub const APPS_SCHEMA: &str = "difiro.am-apps/1";

/// Value names of a Root\Programs entry, after the switch of AmcacheOld.cs
/// (rev. 3906001e). The names are compared without case, as Windows does.
const PROGRAM_FIELDS: [(&str, &str, Want); 21] = [
    ("0", "ProgramName", Want::Text),
    ("1", "ProgramVersion", Want::Text),
    ("2", "VendorName", Want::Text),
    ("3", "LocaleID", Want::Any),
    ("5", "Dword5", Want::Number),
    ("6", "InstallSource", Want::Any),
    ("7", "UninstallKey", Want::Any),
    ("a", "EpochA", Want::Number),
    ("b", "EpochB", Want::Number),
    ("d", "PathList", Want::Any),
    ("f", "Guid", Want::Any),
    ("10", "Guid10", Want::Any),
    ("11", "UninstallGuid", Want::Any),
    ("12", "Guid12", Want::Any),
    ("13", "Dword13", Want::Number),
    ("14", "Dword14", Want::Number),
    ("15", "Dword15", Want::Number),
    ("16", "UnknownBytes", Want::Any),
    ("17", "Qword17", Want::Number),
    ("18", "Dword18", Want::Number),
    ("Files", "Files", Want::Any),
];

/// Value names of a Root\InventoryApplication entry read or listed as not
/// tracked by AmcacheNew.cs (rev. 3906001e). The source reads every one as
/// text, so no type is expected.
const APPLICATION_FIELDS: [&str; 41] = [
    "BundleManifestPath",
    "HiddenArp",
    "InboxModernApp",
    "InstallDate",
    "Language",
    "ManifestPath",
    "MsiPackageCode",
    "MsiProductCode",
    "Name",
    "OSVersionAtInstallTime",
    "PackageFullName",
    "ProgramId",
    "ProgramInstanceId",
    "Publisher",
    "RegistryKeyPath",
    "RootDirPath",
    "Source",
    "StoreAppType",
    "Type",
    "UninstallString",
    "Version",
    "InstallDateArpLastModified",
    "InstallDateMsi",
    "InstallDateFromLinkFile",
    "DriverVerVersion",
    "BusReportedDescription",
    "HWID",
    "COMPID",
    "STACKID",
    "UpperClassFilters",
    "UpperFilters",
    "LowerFilters",
    "BinFileVersion",
    "SentDetailedInv",
    "ProductName",
    "Provider",
    "Inf",
    "(default)",
    "MsiInstallDate",
    "UserSid",
    "Manufacturer",
];

fn program_want(name: &str) -> Option<(&'static str, Want)> {
    PROGRAM_FIELDS
        .iter()
        .find(|f| f.0.eq_ignore_ascii_case(name))
        .map(|f| (f.1, f.2))
}

fn application_want(name: &str) -> Option<(&'static str, Want)> {
    APPLICATION_FIELDS
        .iter()
        .find(|f| f.eq_ignore_ascii_case(name))
        .map(|f| (*f, Want::Any))
}

/// One application entry of either layout.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct App {
    /// old (Root\Programs) or new (Root\InventoryApplication).
    pub layout: &'static str,
    pub key: String,
    pub key_offset: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_written: Option<Filetime>,
    /// Old 0, new Name; none when missing, empty or of another type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Old 1, new Version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Old 2, new Publisher. Missing does not remove name or version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Old: the key name (AmcacheOld.cs links files by it); new: the value
    /// ProgramId, else the key name. AM-05 links files to it.
    pub program_id: String,
    /// Where program_id comes from: key or value.
    pub program_id_from: &'static str,
    pub fields: Vec<Field>,
}

#[derive(Serialize, Debug)]
pub struct Apps {
    pub schema: &'static str,
    /// complete: the copy was read whole, its layout is known and every
    /// application entry is in the reply.
    pub state: &'static str,
    pub source: String,
    pub sha256: String,
    pub header_state: &'static str,
    pub header_last_written: Filetime,
    pub values_state: &'static str,
    pub layout: &'static str,
    /// Root\Programs and Root\InventoryApplication present.
    pub programs_key: bool,
    pub application_key: bool,
    pub total: u64,
    pub old_total: u64,
    pub new_total: u64,
    pub no_name: u64,
    pub no_version: u64,
    pub no_publisher: u64,
    /// SHA-256 of one line per entry, all entries, in reply order.
    pub rows_sha256: String,
    pub rows: Vec<App>,
    pub findings: Vec<Finding>,
}

fn app_line(r: &App) -> String {
    let mut s = format!("{}\t{}\t{}", r.layout, r.key.escape_debug(), r.key_offset);
    for f in &r.fields {
        let shown = f
            .text
            .clone()
            .or_else(|| f.number.clone())
            .or_else(|| f.strings.as_ref().map(|v| v.join("\u{0}")))
            .map_or_else(|| f.data_sha256.clone(), |t| t.escape_debug().to_string());
        s.push_str(&format!(
            "\t{}={}:{}",
            f.id.escape_debug(),
            f.type_name,
            shown
        ));
    }
    s.push('\n');
    s
}

fn app_row(t: &Tree, e: &keys::Key, layout: &'static str) -> App {
    let known = if layout == "old" {
        program_want
    } else {
        application_want
    };
    let mut fields: Vec<Field> = t
        .values(e.offset)
        .into_iter()
        .map(|v| field_with(v, known))
        .collect();
    fields.sort_by_key(|f| upcase(&f.id));
    let get = |label: &str| {
        fields
            .iter()
            .find(|f| f.label == label && f.type_expected)
            .and_then(|f| f.text.clone().or_else(|| f.number.clone()))
            .filter(|v| !v.is_empty())
    };
    let (n, v, p) = if layout == "old" {
        ("ProgramName", "ProgramVersion", "VendorName")
    } else {
        ("Name", "Version", "Publisher")
    };
    let key = key_name(e);
    let value_id = (layout == "new").then(|| get("ProgramId")).flatten();
    App {
        layout,
        key_offset: e.offset,
        last_written: t.last_written(e.offset),
        name: get(n),
        version: get(v),
        publisher: get(p),
        program_id_from: if value_id.is_some() { "value" } else { "key" },
        program_id: value_id.unwrap_or_else(|| key.clone()),
        key,
        fields,
    }
}

/// Reads the application entries of one copy in memory.
pub fn apps_bytes(bytes: &[u8], source: &str, sha256: &str) -> Result<Apps> {
    let t = Tree::read(bytes, source, sha256)?;
    let l = layout_tree(&t, source, sha256);
    let mut findings: Vec<Finding> = l
        .findings
        .iter()
        .filter(|f| f.kind == "anomaly")
        .cloned()
        .collect();
    let root = t.root();
    let programs = root.and_then(|r| t.child(r.offset, "Programs"));
    let application = root.and_then(|r| t.child(r.offset, "InventoryApplication"));
    let mut rows = Vec::new();
    for (k, layout) in [(programs, "old"), (application, "new")] {
        if let Some(k) = k {
            rows.extend(
                t.children(k.offset)
                    .into_iter()
                    .map(|e| app_row(&t, e, layout)),
            );
        }
    }
    rows.sort_by_key(|r| (r.layout, upcase(&r.key), r.key_offset));
    let mut sha = Sha256::new();
    for r in &rows {
        sha.update(app_line(r).as_bytes());
    }
    let count = |f: fn(&App) -> bool| rows.iter().filter(|r| f(r)).count() as u64;
    let total = rows.len() as u64;
    let old_total = count(|r| r.layout == "old");
    let no_name = count(|r| r.name.is_none());
    let no_version = count(|r| r.version.is_none());
    let no_publisher = count(|r| r.publisher.is_none());
    if no_publisher > 0 {
        note(
            &mut findings,
            "info",
            "publisher_missing",
            format!(
                "Copy {source}: application entries without a publisher: {no_publisher}; name, version, and other values remain in the row"
            ),
        );
    }
    if no_name > 0 {
        note(
            &mut findings,
            "info",
            "name_missing",
            format!(
                "Copy {source}: application entries without a name: {no_name}; kept with their key and values"
            ),
        );
    }
    let unknown = rows
        .iter()
        .flat_map(|r| &r.fields)
        .filter(|f| f.label == "unknown")
        .count();
    if unknown > 0 {
        note(
            &mut findings,
            "info",
            "value_unknown",
            format!(
                "Copy {source}: values with names not on the AmcacheParser list: {unknown}; given raw with the label unknown"
            ),
        );
    }
    let wrong = rows
        .iter()
        .flat_map(|r| &r.fields)
        .filter(|f| !f.type_expected)
        .count();
    if wrong > 0 {
        note(
            &mut findings,
            "info",
            "value_type",
            format!(
                "Copy {source}: values with a type different from AmcacheOld.cs: {wrong}; given raw, not assigned to entry fields"
            ),
        );
    }
    if l.layout != "unknown" && programs.is_none() && application.is_none() {
        note(
            &mut findings,
            "info",
            "no_app_key",
            format!(
                "Copy {source}: layout {}, no Root\\Programs or Root\\InventoryApplication keys; no application list",
                l.layout
            ),
        );
    }
    let cut = rows.len() > MAX_ROWS;
    if cut {
        note(
            &mut findings,
            "anomaly",
            "rows_cut",
            format!(
                "Copy {source}: application entries {total}; the response has the first {MAX_ROWS}, the rows_sha256 checksum covers all"
            ),
        );
        rows.truncate(MAX_ROWS);
    }
    let whole = t.whole() && l.layout != "unknown" && !cut;
    Ok(Apps {
        schema: APPS_SCHEMA,
        state: if whole { "complete" } else { "incomplete" },
        source: source.into(),
        sha256: sha256.into(),
        header_state: t.header_state,
        header_last_written: t.header_last_written.clone(),
        values_state: t.values_state,
        layout: l.layout,
        programs_key: programs.is_some(),
        application_key: application.is_some(),
        total,
        old_total,
        new_total: total - old_total,
        no_name,
        no_version,
        no_publisher,
        rows_sha256: format!("{:x}", sha.finalize()),
        rows,
        findings,
    })
}

/// Reads one copy from disk, only for reading.
pub fn apps(path: &Path) -> Result<Apps> {
    let l = super::load(path)?;
    apps_bytes(&l.bytes, &path.to_string_lossy(), &l.sha256)
}

// AM-04. File records of both layouts and their identifiers.

pub const FILES_SCHEMA: &str = "difiro.am-files/1";
/// Bytes from the start of a file that the identifier covers at most:
/// NVISO (2022), Kaspersky Securelist (2025) and the Microsoft Incident
/// Response guidebook give 31 457 280 bytes; a smaller file is covered whole.
pub const ID_SCOPE_BYTES: u64 = 31_457_280;
/// The rule stated in every reply.
pub const ID_RULE: &str = "The Amcache file identifier (old layout: value 101, new: FileId) is 0000 followed by the SHA-1 of at most the first 31,457,280 bytes of the file (NVISO 2022, Kaspersky Securelist 2025, Microsoft IR). A larger file is covered only in that part; Windows does not always recalculate the value after the file changes. It is not the SHA-256 of the material or evidence of execution.";

/// Value names of a Root\InventoryApplicationFile entry read or listed as
/// not tracked by AmcacheNew.cs (rev. 3906001e). The source reads every one
/// as text.
const APPLICATION_FILE_FIELDS: [&str; 46] = [
    "BinaryType",
    "BinFileVersion",
    "BinProductVersion",
    "FileId",
    "IsOsComponent",
    "IsPeFile",
    "Language",
    "LinkDate",
    "LongPathHash",
    "LowerCaseLongPath",
    "Name",
    "ProductName",
    "ProductVersion",
    "ProgramId",
    "Publisher",
    "Size",
    "Usn",
    "OriginalFileName",
    "AppxPackageFullName",
    "AppxPackageRelativeId",
    "Description",
    "Version",
    "Sha256",
    "BusReportedDescription",
    "FileSize",
    "Model",
    "Manufacturer",
    "ParentId",
    "MatchingID",
    "ClassGuid",
    "DriverName",
    "Enumerator",
    "Service",
    "DeviceState",
    "InstallState",
    "DriverVerVersion",
    "DriverPackageStrongName",
    "DriverVerDate",
    "ContainerId",
    "HiddenArp",
    "Inf",
    "LowerFilters",
    "ProblemCode",
    "LocationPaths",
    "Provider",
    "Class",
];

fn application_file_want(name: &str) -> Option<(&'static str, Want)> {
    APPLICATION_FILE_FIELDS
        .iter()
        .find(|f| f.eq_ignore_ascii_case(name))
        .map(|f| (*f, Want::Any))
}

/// The identifier of one file record, kept as written.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct FileIdent {
    /// Value it comes from: 101 (old layout) or FileId (new layout).
    pub value: &'static str,
    /// Text as written; none when the value is missing or not text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<&'static str>,
    /// sha1 (0000 and 40 hex digits), no_prefix (40 hex digits only),
    /// malformed, empty, not_text or missing.
    pub form: &'static str,
    /// The 40 hex digits in lower case, for sha1 and no_prefix only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha1: Option<String>,
    /// whole_file (size known, at most ID_SCOPE_BYTES), first_bytes (larger
    /// file: only its first ID_SCOPE_BYTES), unknown_size or none (no SHA-1).
    pub scope: &'static str,
}

/// One file record of either layout.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct FileRecord {
    /// old (Root\File\{volume}\{file}) or new (Root\InventoryApplicationFile).
    pub layout: &'static str,
    /// Volume key of the old layout.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    pub key: String,
    pub key_offset: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_written: Option<Filetime>,
    /// Old value 15, new LowerCaseLongPath.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub path_state: &'static str,
    /// Old value 6 (number), new Size (decimal or 0x hex text), as written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    pub id: FileIdent,
    /// New-layout value Sha256 as written, if any; kept apart from the id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256_value: Option<String>,
    /// Old value 100, new ProgramId, as written; linked by AM-05.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program_id: Option<String>,
    pub fields: Vec<Field>,
}

#[derive(Serialize, Debug)]
pub struct Files {
    pub schema: &'static str,
    /// complete: the copy was read whole, its layout is known and every
    /// record is in the reply.
    pub state: &'static str,
    pub source: String,
    pub sha256: String,
    pub header_state: &'static str,
    pub header_last_written: Filetime,
    pub values_state: &'static str,
    pub layout: &'static str,
    pub id_rule: &'static str,
    pub id_scope_bytes: u64,
    pub total: u64,
    pub old_total: u64,
    pub new_total: u64,
    /// Records by identifier form.
    pub id_sha1: u64,
    pub id_no_prefix: u64,
    pub id_malformed: u64,
    pub id_absent: u64,
    /// Records with a SHA-1 by scope.
    pub scope_whole: u64,
    pub scope_first_bytes: u64,
    pub scope_unknown: u64,
    /// SHA-256 of one line per record, all records, in reply order.
    pub rows_sha256: String,
    pub rows: Vec<FileRecord>,
    pub findings: Vec<Finding>,
}

/// The form of an identifier and its SHA-1 part.
fn id_form(raw: &str) -> (&'static str, Option<String>) {
    let hex = |s: &str| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit());
    if raw.is_empty() {
        ("empty", None)
    } else if raw.len() == 44 && raw.starts_with("0000") && hex(&raw[4..]) {
        ("sha1", Some(raw[4..].to_ascii_lowercase()))
    } else if hex(raw) {
        ("no_prefix", Some(raw.to_ascii_lowercase()))
    } else {
        ("malformed", None)
    }
}

/// A size written as decimal or as 0x hex text (AmcacheNew.cs).
fn size_of(raw: &str) -> Option<u64> {
    match raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => raw.parse().ok(),
    }
}

fn scope_of(sha1: bool, size: Option<u64>) -> &'static str {
    match (sha1, size) {
        (false, _) => "none",
        (true, None) => "unknown_size",
        (true, Some(s)) if s <= ID_SCOPE_BYTES => "whole_file",
        (true, Some(_)) => "first_bytes",
    }
}

fn file_record(
    t: &Tree,
    e: &keys::Key,
    layout: &'static str,
    volume: Option<String>,
) -> FileRecord {
    let known = if layout == "old" {
        file_want
    } else {
        application_file_want
    };
    let mut fields: Vec<Field> = t
        .values(e.offset)
        .into_iter()
        .map(|v| field_with(v, known))
        .collect();
    if layout == "old" {
        fields.sort_by(|a, b| {
            let n = |f: &Field| u32::from_str_radix(&f.id, 16).unwrap_or(u32::MAX);
            (n(a), &a.id).cmp(&(n(b), &b.id))
        });
    } else {
        fields.sort_by_key(|f| upcase(&f.id));
    }
    let find = |label: &str| fields.iter().find(|f| f.label == label);
    let get = |label: &str| {
        find(label)
            .filter(|f| f.type_expected)
            .and_then(|f| f.text.clone().or_else(|| f.number.clone()))
    };
    let (path_l, size_l, id_l, prog_l) = if layout == "old" {
        ("FullPath", "FileSize", "SHA1", "ProgramID")
    } else {
        ("LowerCaseLongPath", "Size", "FileId", "ProgramId")
    };
    let path = get(path_l);
    let size_raw = get(size_l);
    let size = size_raw.as_deref().and_then(size_of);
    let idf = find(id_l);
    let (form, sha1) = match idf {
        None => ("missing", None),
        Some(f) => match &f.text {
            Some(s) => id_form(s),
            None => ("not_text", None),
        },
    };
    let id = FileIdent {
        value: if layout == "old" { "101" } else { "FileId" },
        raw: idf.and_then(|f| f.text.clone()),
        type_name: idf.map(|f| f.type_name),
        form,
        scope: scope_of(sha1.is_some(), size),
        sha1,
    };
    FileRecord {
        layout,
        volume,
        key: key_name(e),
        key_offset: e.offset,
        last_written: t.last_written(e.offset),
        path_state: path_state(path.as_deref()),
        path,
        size_raw,
        size,
        id,
        sha256_value: (layout == "new").then(|| get("Sha256")).flatten(),
        program_id: get(prog_l),
        fields,
    }
}

fn file_line(r: &FileRecord) -> String {
    let mut s = format!(
        "{}\t{}\t{}\t{}",
        r.layout,
        r.volume.as_deref().unwrap_or("").escape_debug(),
        r.key.escape_debug(),
        r.key_offset
    );
    for f in &r.fields {
        let shown = f
            .text
            .clone()
            .or_else(|| f.number.clone())
            .or_else(|| f.strings.as_ref().map(|v| v.join("\u{0}")))
            .map_or_else(|| f.data_sha256.clone(), |t| t.escape_debug().to_string());
        s.push_str(&format!(
            "\t{}={}:{}",
            f.id.escape_debug(),
            f.type_name,
            shown
        ));
    }
    s.push('\n');
    s
}

/// Reads the file records of both layouts of one copy in memory.
pub fn files_bytes(bytes: &[u8], source: &str, sha256: &str) -> Result<Files> {
    let t = Tree::read(bytes, source, sha256)?;
    let l = layout_tree(&t, source, sha256);
    let mut findings: Vec<Finding> = l
        .findings
        .iter()
        .filter(|f| f.kind == "anomaly")
        .cloned()
        .collect();
    let root = t.root();
    let file = root.and_then(|r| t.child(r.offset, "File"));
    let inv = root.and_then(|r| t.child(r.offset, "InventoryApplicationFile"));
    let mut rows = Vec::new();
    if let Some(f) = file {
        for v in t.children(f.offset) {
            let volume = key_name(v);
            for e in t.children(v.offset) {
                rows.push(file_record(&t, e, "old", Some(volume.clone())));
            }
        }
    }
    if let Some(f) = inv {
        for e in t.children(f.offset) {
            rows.push(file_record(&t, e, "new", None));
        }
    }
    rows.sort_by_key(|r| {
        (
            r.layout,
            r.volume.as_deref().map(upcase),
            upcase(&r.key),
            r.key_offset,
        )
    });
    let mut sha = Sha256::new();
    for r in &rows {
        sha.update(file_line(r).as_bytes());
    }
    let count = |f: &dyn Fn(&FileRecord) -> bool| rows.iter().filter(|r| f(r)).count() as u64;
    let total = rows.len() as u64;
    let old_total = count(&|r| r.layout == "old");
    let form = |x: &'static str| count(&|r| r.id.form == x);
    let (id_sha1, id_no_prefix, id_malformed) =
        (form("sha1"), form("no_prefix"), form("malformed"));
    let id_absent = total - id_sha1 - id_no_prefix - id_malformed;
    let scope = |x: &'static str| count(&|r| r.id.scope == x);
    let (scope_whole, scope_first_bytes, scope_unknown) = (
        scope("whole_file"),
        scope("first_bytes"),
        scope("unknown_size"),
    );
    if id_malformed + id_no_prefix > 0 {
        note(
            &mut findings,
            "anomaly",
            "id_form",
            format!(
                "Copy {source}: identifiers in a form other than 0000 and 40 hexadecimal digits: {} (no prefix {id_no_prefix}, other form {id_malformed}); kept raw",
                id_malformed + id_no_prefix
            ),
        );
    }
    if id_absent > 0 {
        note(
            &mut findings,
            "info",
            "id_missing",
            format!(
                "Copy {source}: records without an identifier (missing, empty, or not text): {id_absent}; kept with their key and values"
            ),
        );
    }
    if scope_first_bytes > 0 {
        note(
            &mut findings,
            "info",
            "id_partial",
            format!(
                "Copy {source}: files larger than {ID_SCOPE_BYTES} bytes: {scope_first_bytes}; their SHA-1 covers only the start of the file and will not match the checksum of the whole file"
            ),
        );
    }
    if scope_unknown > 0 {
        note(
            &mut findings,
            "info",
            "id_scope_unknown",
            format!(
                "Copy {source}: records with SHA-1 without a readable size: {scope_unknown}; checksum coverage unknown (whole file or first {ID_SCOPE_BYTES} bytes)"
            ),
        );
    }
    let sha256_values = count(&|r| r.sha256_value.is_some());
    if sha256_values > 0 {
        note(
            &mut findings,
            "info",
            "sha256_value",
            format!(
                "Copy {source}: records with a Sha256 value: {sha256_values}; given separately, not substituted for the identifier"
            ),
        );
    }
    let incomplete_paths = count(&|r| r.path_state != "full");
    if incomplete_paths > 0 {
        note(
            &mut findings,
            "info",
            "path_incomplete",
            format!(
                "Copy {source}: records without a full path: {incomplete_paths}; kept with their key and identifier"
            ),
        );
    }
    let unknown = rows
        .iter()
        .flat_map(|r| &r.fields)
        .filter(|f| f.label == "unknown")
        .count();
    if unknown > 0 {
        note(
            &mut findings,
            "info",
            "value_unknown",
            format!(
                "Copy {source}: values with names not on the AmcacheParser list: {unknown}; given raw with the label unknown"
            ),
        );
    }
    if l.layout != "unknown" && file.is_none() && inv.is_none() {
        note(
            &mut findings,
            "info",
            "no_file_key",
            format!(
                "Copy {source}: layout {}, no Root\\File or Root\\InventoryApplicationFile keys; no file records",
                l.layout
            ),
        );
    }
    let cut = rows.len() > MAX_ROWS;
    if cut {
        note(
            &mut findings,
            "anomaly",
            "rows_cut",
            format!(
                "Copy {source}: file records {total}; the response has the first {MAX_ROWS}, the rows_sha256 checksum covers all"
            ),
        );
        rows.truncate(MAX_ROWS);
    }
    let whole = t.whole() && l.layout != "unknown" && !cut;
    Ok(Files {
        schema: FILES_SCHEMA,
        state: if whole { "complete" } else { "incomplete" },
        source: source.into(),
        sha256: sha256.into(),
        header_state: t.header_state,
        header_last_written: t.header_last_written.clone(),
        values_state: t.values_state,
        layout: l.layout,
        id_rule: ID_RULE,
        id_scope_bytes: ID_SCOPE_BYTES,
        total,
        old_total,
        new_total: total - old_total,
        id_sha1,
        id_no_prefix,
        id_malformed,
        id_absent,
        scope_whole,
        scope_first_bytes,
        scope_unknown,
        rows_sha256: format!("{:x}", sha.finalize()),
        rows,
        findings,
    })
}

/// Reads one copy from disk, only for reading.
pub fn files(path: &Path) -> Result<Files> {
    let l = super::load(path)?;
    files_bytes(&l.bytes, &path.to_string_lossy(), &l.sha256)
}

// AM-05. Links of file records to application entries.

pub const LINKS_SCHEMA: &str = "difiro.am-links/1";

pub const LINK_RULE: &str = "A file is linked to an application only by an exactly equal ProgramID in the same layout (old: file value 100 and the Root\\Programs key name; new: ProgramId of the file and of the application), as in AmcacheParser. A file without such a ProgramID stays orphaned: neither the file name nor the path assigns an application. A path matching RootDirPath or the application's d list is information only.";

/// The application a file is linked to.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct LinkApp {
    pub key: String,
    pub key_offset: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    pub program_id_from: &'static str,
    /// New layout: RootDirPath.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    /// Old layout: value d.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_list: Option<Vec<String>>,
}

/// One file record and its application, if any.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Link {
    pub layout: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume: Option<String>,
    pub key: String,
    pub key_offset: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub path_state: &'static str,
    /// Identifier as written and its form (AM-04).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_raw: Option<String>,
    pub id_form: &'static str,
    /// ProgramID of the file as written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program_id: Option<String>,
    /// linked (one application with the same ProgramID), orphan (no such
    /// application), no_program_id (missing or empty), ambiguous (several
    /// applications) or case_only (equal only without case). Only linked
    /// has an application.
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app: Option<LinkApp>,
    /// Keys of the applications for ambiguous and case_only.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<String>,
    /// For linked files: inside_root, outside_root (new layout),
    /// in_path_list, not_in_path_list (old layout) or unknown; none otherwise.
    pub path_check: &'static str,
}

#[derive(Serialize, Debug)]
pub struct Links {
    pub schema: &'static str,
    /// complete: the copy was read whole, its layout is known and every file
    /// and application entry was compared.
    pub state: &'static str,
    pub source: String,
    pub sha256: String,
    pub header_state: &'static str,
    pub header_last_written: Filetime,
    pub values_state: &'static str,
    pub layout: &'static str,
    pub rule: &'static str,
    /// rows_sha256 of am-apps and am-files for the same copy.
    pub apps_sha256: String,
    pub files_sha256: String,
    pub apps_total: u64,
    pub files_total: u64,
    pub linked: u64,
    pub orphan: u64,
    pub no_program_id: u64,
    pub ambiguous: u64,
    pub case_only: u64,
    pub apps_with_files: u64,
    pub apps_without_files: u64,
    pub path_agrees: u64,
    pub path_differs: u64,
    pub path_unknown: u64,
    /// SHA-256 of one line per file, in reply order.
    pub rows_sha256: String,
    pub rows: Vec<Link>,
    pub findings: Vec<Finding>,
}

fn link_app(a: &App) -> LinkApp {
    let f = |label: &str| a.fields.iter().find(|f| f.label == label);
    LinkApp {
        key: a.key.clone(),
        key_offset: a.key_offset,
        name: a.name.clone(),
        version: a.version.clone(),
        publisher: a.publisher.clone(),
        program_id_from: a.program_id_from,
        root: (a.layout == "new")
            .then(|| f("RootDirPath").and_then(|f| f.text.clone()))
            .flatten()
            .filter(|s| !s.is_empty()),
        path_list: (a.layout == "old")
            .then(|| {
                f("PathList").and_then(|f| {
                    f.strings
                        .clone()
                        .or_else(|| f.text.clone().map(|t| vec![t]))
                })
            })
            .flatten()
            .map(|v| v.into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>())
            .filter(|v| !v.is_empty()),
    }
}

/// Whether a path is the folder or lies under it, without case.
fn under(path: &str, folder: &str) -> bool {
    let p = upcase(path);
    let d = upcase(folder.trim_end_matches('\\'));
    !d.is_empty() && (p == d || p.starts_with(&format!("{d}\\")))
}

fn path_check(path: Option<&str>, app: &LinkApp) -> &'static str {
    let Some(p) = path.filter(|p| !p.is_empty()) else {
        return "unknown";
    };
    if let Some(r) = &app.root {
        if under(p, r) {
            "inside_root"
        } else {
            "outside_root"
        }
    } else if let Some(l) = &app.path_list {
        if l.iter().any(|d| under(p, d)) {
            "in_path_list"
        } else {
            "not_in_path_list"
        }
    } else {
        "unknown"
    }
}

fn link_line(r: &Link) -> String {
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        r.layout,
        r.volume.as_deref().unwrap_or("").escape_debug(),
        r.key.escape_debug(),
        r.key_offset,
        r.program_id.as_deref().unwrap_or("").escape_debug(),
        r.state,
        r.app
            .as_ref()
            .map_or(String::new(), |a| a.key.escape_debug().to_string()),
        r.app.as_ref().map_or(0, |a| a.key_offset),
        r.path_check
    )
}

/// The file name without folder and extension, without case.
fn stem(path: &str) -> String {
    let n = path.rsplit(['\\', '/']).next().unwrap_or(path);
    upcase(n.rsplit_once('.').map_or(n, |(s, _)| s))
}

/// Links the file records of one copy in memory to its applications.
pub fn links_bytes(bytes: &[u8], source: &str, sha256: &str) -> Result<Links> {
    let apps = apps_bytes(bytes, source, sha256)?;
    let files = files_bytes(bytes, source, sha256)?;
    let mut findings: Vec<Finding> = Vec::new();
    for f in files.findings.iter().chain(&apps.findings) {
        if f.kind == "anomaly" && !findings.contains(f) {
            findings.push(f.clone());
        }
    }
    let mut used = vec![false; apps.rows.len()];
    let mut same_name = 0u64;
    let mut rows = Vec::with_capacity(files.rows.len());
    for r in &files.rows {
        let pid = r.program_id.as_deref().filter(|p| !p.is_empty());
        let same: Vec<usize> = (0..apps.rows.len())
            .filter(|&i| apps.rows[i].layout == r.layout)
            .collect();
        let (state, app, candidates) = match pid {
            None => ("no_program_id", None, Vec::new()),
            Some(p) => {
                let exact: Vec<usize> = same
                    .iter()
                    .copied()
                    .filter(|&i| apps.rows[i].program_id == p)
                    .collect();
                let keys = |v: &[usize]| v.iter().map(|&i| apps.rows[i].key.clone()).collect();
                if exact.len() == 1 {
                    used[exact[0]] = true;
                    ("linked", Some(link_app(&apps.rows[exact[0]])), Vec::new())
                } else if exact.len() > 1 {
                    ("ambiguous", None, keys(&exact))
                } else {
                    let loose: Vec<usize> = same
                        .iter()
                        .copied()
                        .filter(|&i| apps.rows[i].program_id.eq_ignore_ascii_case(p))
                        .collect();
                    if loose.is_empty() {
                        ("orphan", None, Vec::new())
                    } else {
                        ("case_only", None, keys(&loose))
                    }
                }
            }
        };
        if state != "linked"
            && let Some(p) = r.path.as_deref()
        {
            let s = stem(p);
            if !s.is_empty()
                && same
                    .iter()
                    .any(|&i| apps.rows[i].name.as_deref().map(upcase) == Some(s.clone()))
            {
                same_name += 1;
            }
        }
        let check = app
            .as_ref()
            .map_or("none", |a| path_check(r.path.as_deref(), a));
        rows.push(Link {
            layout: r.layout,
            volume: r.volume.clone(),
            key: r.key.clone(),
            key_offset: r.key_offset,
            path: r.path.clone(),
            path_state: r.path_state,
            id_raw: r.id.raw.clone(),
            id_form: r.id.form,
            program_id: r.program_id.clone(),
            state,
            app,
            candidates,
            path_check: check,
        });
    }
    let mut sha = Sha256::new();
    for r in &rows {
        sha.update(link_line(r).as_bytes());
    }
    let count = |f: &dyn Fn(&Link) -> bool| rows.iter().filter(|r| f(r)).count() as u64;
    let st = |x: &'static str| count(&|r| r.state == x);
    let (linked, orphan, no_program_id, ambiguous, case_only) = (
        st("linked"),
        st("orphan"),
        st("no_program_id"),
        st("ambiguous"),
        st("case_only"),
    );
    let pc = |a: &'static str, b: &'static str| count(&|r| r.path_check == a || r.path_check == b);
    let path_agrees = pc("inside_root", "in_path_list");
    let path_differs = pc("outside_root", "not_in_path_list");
    let path_unknown = pc("unknown", "unknown");
    let apps_with_files = used.iter().filter(|u| **u).count() as u64;
    let apps_total = apps.total;
    if orphan > 0 {
        note(
            &mut findings,
            "info",
            "orphan",
            format!(
                "Copy {source}: files with a ProgramID without an application: {orphan}; they stay orphaned, not assigned by name or path"
            ),
        );
    }
    if same_name > 0 {
        note(
            &mut findings,
            "info",
            "orphan_same_name",
            format!(
                "Copy {source}: unlinked files with a name equal to an application name: {same_name}; the name does not link them to the application"
            ),
        );
    }
    if no_program_id > 0 {
        note(
            &mut findings,
            "info",
            "no_program_id",
            format!(
                "Copy {source}: files without ProgramID (missing or empty): {no_program_id}; no application"
            ),
        );
    }
    if ambiguous > 0 {
        note(
            &mut findings,
            "anomaly",
            "ambiguous",
            format!(
                "Copy {source}: files whose ProgramID belongs to several applications: {ambiguous}; none selected, application keys given in the row"
            ),
        );
    }
    if case_only > 0 {
        note(
            &mut findings,
            "info",
            "case_only",
            format!(
                "Copy {source}: files whose ProgramID matches an application only case-insensitively: {case_only}; not linked, as in AmcacheParser"
            ),
        );
    }
    if path_differs > 0 {
        note(
            &mut findings,
            "info",
            "path_outside",
            format!(
                "Copy {source}: linked files outside RootDirPath or the application's d list: {path_differs}; the link remains because it follows from ProgramID"
            ),
        );
    }
    let whole = apps.state == "complete" && files.state == "complete";
    Ok(Links {
        schema: LINKS_SCHEMA,
        state: if whole { "complete" } else { "incomplete" },
        source: source.into(),
        sha256: sha256.into(),
        header_state: files.header_state,
        header_last_written: files.header_last_written.clone(),
        values_state: files.values_state,
        layout: files.layout,
        rule: LINK_RULE,
        apps_sha256: apps.rows_sha256.clone(),
        files_sha256: files.rows_sha256.clone(),
        apps_total,
        files_total: files.total,
        linked,
        orphan,
        no_program_id,
        ambiguous,
        case_only,
        apps_with_files,
        apps_without_files: apps.rows.len() as u64 - apps_with_files,
        path_agrees,
        path_differs,
        path_unknown,
        rows_sha256: format!("{:x}", sha.finalize()),
        rows,
        findings,
    })
}

/// Reads one copy from disk, only for reading.
pub fn links(path: &Path) -> Result<Links> {
    let l = super::load(path)?;
    links_bytes(&l.bytes, &path.to_string_lossy(), &l.sha256)
}

/// AM-06. Devices, driver files and driver packages of the new layout.
pub const DRIVERS_SCHEMA: &str = "difiro.am-drivers/1";
/// The rule stated in every reply.
pub const DRIVER_RULE: &str = "InventoryDriverPackage is an inventory of a package in the driver store, InventoryDriverBinary an inventory of a driver file, InventoryDevicePnp an inventory of a Plug and Play device. None of these records proves that a driver was loaded or active. IsActive, DriverInBox, DriverSigned, DriverIsKernelMode, DeviceState, and ProblemCode are kept raw, without interpretation. A device or file is linked to a package only by DriverPackageStrongName equal to the package key name (or its DriverPackageStrongName value), case-insensitive. Check the load state in other sources: services in the SYSTEM hive, driver load events.";

/// Value names of Root\InventoryDevicePnp read or listed by AmcacheNew.cs
/// (rev. 3906001e). The source reads every one as text.
const DEVICE_FIELDS: [&str; 36] = [
    "BusReportedDescription",
    "Class",
    "ClassGuid",
    "COMPID",
    "ContainerId",
    "Description",
    "DeviceState",
    "DriverId",
    "DriverName",
    "DriverPackageStrongName",
    "DriverVerDate",
    "DriverVerVersion",
    "Enumerator",
    "HWID",
    "Inf",
    "InstallState",
    "Manufacturer",
    "MatchingID",
    "Model",
    "ParentId",
    "ProblemCode",
    "Provider",
    "Service",
    "STACKID",
    "InstallDate",
    "FirstInstallDate",
    "ExtendedInfs",
    "UpperClassFilters",
    "LowerClassFilters",
    "UpperFilters",
    "LowerFilters",
    "DeviceInterfaceClasses",
    "LocationPaths",
    "(default)",
    "DeviceExtDriversFlightIds",
    "DeviceDriverFlightId",
];
/// Value names of Root\InventoryDriverBinary, as above.
const BINARY_FIELDS: [&str; 21] = [
    "DriverCheckSum",
    "DriverCompany",
    "DriverId",
    "DriverInBox",
    "DriverIsKernelMode",
    "DriverLastWriteTime",
    "DriverName",
    "DriverPackageStrongName",
    "DriverSigned",
    "DriverTimeStamp",
    "DriverType",
    "DriverVersion",
    "ImageSize",
    "Inf",
    "Product",
    "ProductVersion",
    "Service",
    "WdfVersion",
    "(default)",
    "COMPID",
    "HWID",
];
/// Value names of Root\InventoryDriverPackage, as above.
const PACKAGE_FIELDS: [&str; 17] = [
    "Class",
    "ClassGuid",
    "Date",
    "Directory",
    "DriverInBox",
    "Hwids",
    "Inf",
    "Provider",
    "SubmissionId",
    "SYSFILE",
    "Version",
    "DriverPackageStrongName",
    "FlightIds",
    "RecoveryIds",
    "IsActive",
    "LowerFilters",
    "Language",
];

fn want_in(list: &'static [&'static str], name: &str) -> Option<(&'static str, Want)> {
    let name = if name.is_empty() { "(default)" } else { name };
    list.iter()
        .find(|f| f.eq_ignore_ascii_case(name))
        .map(|f| (*f, Want::Any))
}
fn device_want(name: &str) -> Option<(&'static str, Want)> {
    want_in(&DEVICE_FIELDS, name)
}
fn binary_want(name: &str) -> Option<(&'static str, Want)> {
    want_in(&BINARY_FIELDS, name)
}
fn package_want(name: &str) -> Option<(&'static str, Want)> {
    want_in(&PACKAGE_FIELDS, name)
}

/// One device, driver file or driver package entry.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct DriverRow {
    /// device (InventoryDevicePnp), binary (InventoryDriverBinary) or
    /// package (InventoryDriverPackage).
    pub kind: &'static str,
    pub key: String,
    pub key_offset: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_written: Option<Filetime>,
    /// Device Description (else BusReportedDescription), file DriverName,
    /// package Inf.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// DriverPackageStrongName as written; for a package without the value,
    /// the key name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strong_name: Option<String>,
    /// value, key or none.
    pub strong_name_from: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inf: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// Provider, else Manufacturer (device) or DriverCompany (file).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// DriverVerVersion, DriverVersion or Version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Raw flags and states, never translated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_active_raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_box_raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_mode_raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_state_raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem_code_raw: Option<String>,
    /// DriverId as written (device and file).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub driver_id: Option<String>,
    /// sha1, no_prefix, malformed, empty, not_text or missing; none for a
    /// package.
    pub driver_id_form: &'static str,
    /// Device and file: in_inventory, case_only (equal only without case:
    /// still linked, as the rule says), not_in_inventory or no_strong_name.
    /// Package: package.
    pub package_state: &'static str,
    /// Key of the package found by the strong name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_key: Option<String>,
    /// For a package: entries of devices and files that name it.
    pub devices: u64,
    pub binaries: u64,
    pub fields: Vec<Field>,
}

#[derive(Serialize, Debug)]
pub struct Drivers {
    pub schema: &'static str,
    /// complete: the copy was read whole, its layout is known and every
    /// entry is in the reply.
    pub state: &'static str,
    pub source: String,
    pub sha256: String,
    pub header_state: &'static str,
    pub header_last_written: Filetime,
    pub values_state: &'static str,
    pub layout: &'static str,
    pub rule: &'static str,
    pub devices_total: u64,
    pub binaries_total: u64,
    pub packages_total: u64,
    /// Devices and files by package_state.
    pub in_inventory: u64,
    pub case_only: u64,
    pub not_in_inventory: u64,
    pub no_strong_name: u64,
    /// Packages that no device and no file names.
    pub packages_unused: u64,
    /// Packages with an IsActive value, kept raw.
    pub packages_is_active: u64,
    /// SHA-256 of one line per entry, all entries, in reply order.
    pub rows_sha256: String,
    pub rows: Vec<DriverRow>,
    pub findings: Vec<Finding>,
}

fn driver_row(t: &Tree, e: &keys::Key, kind: &'static str) -> DriverRow {
    let known = match kind {
        "device" => device_want,
        "binary" => binary_want,
        _ => package_want,
    };
    let mut fields: Vec<Field> = t
        .values(e.offset)
        .into_iter()
        .map(|v| field_with(v, known))
        .collect();
    fields.sort_by_key(|f| upcase(&f.id));
    let find = |label: &str| fields.iter().find(|f| f.label == label);
    let get = |label: &str| {
        find(label).and_then(|f| {
            f.text
                .clone()
                .or_else(|| f.number.clone())
                .or_else(|| f.strings.as_ref().map(|v| v.join(", ")))
        })
    };
    let first = |a: &str, b: &str| get(a).filter(|s| !s.is_empty()).or_else(|| get(b));
    let key = key_name(e);
    let value_strong = get("DriverPackageStrongName").filter(|s| !s.is_empty());
    let (strong_name, strong_name_from) = match (value_strong, kind) {
        (Some(s), _) => (Some(s), "value"),
        (None, "package") => (Some(key.clone()), "key"),
        (None, _) => (None, "none"),
    };
    let (name, provider, version) = match kind {
        "device" => (
            first("Description", "BusReportedDescription"),
            first("Provider", "Manufacturer"),
            get("DriverVerVersion"),
        ),
        "binary" => (
            get("DriverName"),
            get("DriverCompany"),
            get("DriverVersion"),
        ),
        _ => (get("Inf"), get("Provider"), get("Version")),
    };
    let idf = (kind != "package").then(|| find("DriverId")).flatten();
    let driver_id_form = match (kind, idf) {
        ("package", _) => "none",
        (_, None) => "missing",
        (_, Some(f)) => match &f.text {
            Some(s) => id_form(s).0,
            None => "not_text",
        },
    };
    DriverRow {
        kind,
        key,
        key_offset: e.offset,
        last_written: t.last_written(e.offset),
        name,
        strong_name,
        strong_name_from,
        inf: get("Inf"),
        service: get("Service"),
        provider,
        version,
        is_active_raw: get("IsActive"),
        in_box_raw: get("DriverInBox"),
        signed_raw: get("DriverSigned"),
        kernel_mode_raw: get("DriverIsKernelMode"),
        device_state_raw: get("DeviceState"),
        problem_code_raw: get("ProblemCode"),
        driver_id: idf.and_then(|f| f.text.clone()),
        driver_id_form,
        package_state: if kind == "package" {
            "package"
        } else {
            "no_strong_name"
        },
        package_key: None,
        devices: 0,
        binaries: 0,
        fields,
    }
}

fn driver_line(r: &DriverRow) -> String {
    let mut s = format!(
        "{}\t{}\t{}\t{}\t{}",
        r.kind,
        r.key.escape_debug(),
        r.key_offset,
        r.package_state,
        r.package_key.as_deref().unwrap_or("").escape_debug()
    );
    for f in &r.fields {
        let shown = f
            .text
            .clone()
            .or_else(|| f.number.clone())
            .or_else(|| f.strings.as_ref().map(|v| v.join("\u{0}")))
            .map_or_else(|| f.data_sha256.clone(), |t| t.escape_debug().to_string());
        s.push_str(&format!(
            "\t{}={}:{}",
            f.id.escape_debug(),
            f.type_name,
            shown
        ));
    }
    s.push('\n');
    s
}

/// Reads the device, driver file and driver package entries of one copy in
/// memory.
pub fn drivers_bytes(bytes: &[u8], source: &str, sha256: &str) -> Result<Drivers> {
    let t = Tree::read(bytes, source, sha256)?;
    let l = layout_tree(&t, source, sha256);
    let mut findings: Vec<Finding> = l
        .findings
        .iter()
        .filter(|f| f.kind == "anomaly")
        .cloned()
        .collect();
    let root = t.root();
    let mut rows = Vec::new();
    let mut present = false;
    for (key, kind) in [
        ("InventoryDevicePnp", "device"),
        ("InventoryDriverBinary", "binary"),
        ("InventoryDriverPackage", "package"),
    ] {
        if let Some(k) = root.and_then(|r| t.child(r.offset, key)) {
            present = true;
            for e in t.children(k.offset) {
                rows.push(driver_row(&t, e, kind));
            }
        }
    }
    // Packages by strong name: exact first, then without case.
    let packages: Vec<(String, String)> = rows
        .iter()
        .filter(|r| r.kind == "package")
        .filter_map(|r| r.strong_name.clone().map(|s| (s, r.key.clone())))
        .collect();
    let mut used: HashMap<String, (u64, u64)> = HashMap::new();
    for r in rows.iter_mut().filter(|r| r.kind != "package") {
        let Some(s) = r.strong_name.as_deref() else {
            continue;
        };
        let hit = packages
            .iter()
            .find(|p| p.0 == s)
            .map(|p| ("in_inventory", p))
            .or_else(|| {
                packages
                    .iter()
                    .find(|p| upcase(&p.0) == upcase(s))
                    .map(|p| ("case_only", p))
            });
        match hit {
            Some((state, p)) => {
                r.package_state = state;
                r.package_key = Some(p.1.clone());
                let u = used.entry(p.1.clone()).or_default();
                if r.kind == "device" {
                    u.0 += 1;
                } else {
                    u.1 += 1;
                }
            }
            None => r.package_state = "not_in_inventory",
        }
    }
    for r in rows.iter_mut().filter(|r| r.kind == "package") {
        if let Some(u) = used.get(&r.key) {
            (r.devices, r.binaries) = *u;
        }
    }
    rows.sort_by_key(|r| (r.kind, upcase(&r.key), r.key_offset));
    let mut sha = Sha256::new();
    for r in &rows {
        sha.update(driver_line(r).as_bytes());
    }
    let count = |f: &dyn Fn(&DriverRow) -> bool| rows.iter().filter(|r| f(r)).count() as u64;
    let kind = |k: &'static str| count(&|r| r.kind == k);
    let (devices_total, binaries_total, packages_total) =
        (kind("device"), kind("binary"), kind("package"));
    let state = |s: &'static str| count(&|r| r.package_state == s);
    let (in_inventory, case_only, not_in_inventory, no_strong_name) = (
        state("in_inventory"),
        state("case_only"),
        state("not_in_inventory"),
        state("no_strong_name"),
    );
    let packages_unused = count(&|r| r.kind == "package" && r.devices + r.binaries == 0);
    let packages_is_active = count(&|r| r.kind == "package" && r.is_active_raw.is_some());
    let total = rows.len() as u64;
    if total > 0 {
        note(
            &mut findings,
            "info",
            "inventory_only",
            format!(
                "Copy {source}: devices {devices_total}, driver files {binaries_total}, packages {packages_total}; these are inventory records, not evidence that a driver was loaded or active"
            ),
        );
    }
    if packages_is_active > 0 {
        note(
            &mut findings,
            "info",
            "is_active_raw",
            format!(
                "Copy {source}: packages with an IsActive value: {packages_is_active}; given raw. It does not prove that a driver from the package was loaded"
            ),
        );
    }
    if not_in_inventory > 0 {
        note(
            &mut findings,
            "info",
            "package_missing",
            format!(
                "Copy {source}: devices and files whose DriverPackageStrongName has no package in InventoryDriverPackage: {not_in_inventory}; no package added"
            ),
        );
    }
    if case_only > 0 {
        note(
            &mut findings,
            "info",
            "case_only",
            format!(
                "Copy {source}: package links equal only case-insensitively: {case_only}; marked separately"
            ),
        );
    }
    if no_strong_name > 0 {
        note(
            &mut findings,
            "info",
            "no_strong_name",
            format!(
                "Copy {source}: devices and files without DriverPackageStrongName: {no_strong_name}; not linked to a package"
            ),
        );
    }
    if packages_unused > 0 {
        note(
            &mut findings,
            "info",
            "package_unused",
            format!(
                "Copy {source}: packages not referenced by any device or file: {packages_unused}; they are still only in the driver store"
            ),
        );
    }
    let odd_ids = count(&|r| matches!(r.driver_id_form, "no_prefix" | "malformed"));
    if odd_ids > 0 {
        note(
            &mut findings,
            "anomaly",
            "driver_id_form",
            format!(
                "Copy {source}: DriverId values in a form other than 0000 and 40 hexadecimal digits: {odd_ids}; kept raw"
            ),
        );
    }
    let unknown = rows
        .iter()
        .flat_map(|r| &r.fields)
        .filter(|f| f.label == "unknown")
        .count();
    if unknown > 0 {
        note(
            &mut findings,
            "info",
            "value_unknown",
            format!(
                "Copy {source}: values with names not on the AmcacheParser list: {unknown}; given raw with the label unknown"
            ),
        );
    }
    if l.layout != "unknown" && !present {
        note(
            &mut findings,
            "info",
            "no_driver_key",
            format!(
                "Copy {source}: layout {}, no InventoryDevicePnp, InventoryDriverBinary, or InventoryDriverPackage keys; no driver records",
                l.layout
            ),
        );
    }
    let cut = rows.len() > MAX_ROWS;
    if cut {
        note(
            &mut findings,
            "anomaly",
            "rows_cut",
            format!(
                "Copy {source}: driver records {total}; the response has the first {MAX_ROWS}, the rows_sha256 checksum covers all"
            ),
        );
        rows.truncate(MAX_ROWS);
    }
    let whole = t.whole() && l.layout != "unknown" && !cut;
    Ok(Drivers {
        schema: DRIVERS_SCHEMA,
        state: if whole { "complete" } else { "incomplete" },
        source: source.into(),
        sha256: sha256.into(),
        header_state: t.header_state,
        header_last_written: t.header_last_written.clone(),
        values_state: t.values_state,
        layout: l.layout,
        rule: DRIVER_RULE,
        devices_total,
        binaries_total,
        packages_total,
        in_inventory,
        case_only,
        not_in_inventory,
        no_strong_name,
        packages_unused,
        packages_is_active,
        rows_sha256: format!("{:x}", sha.finalize()),
        rows,
        findings,
    })
}

/// Reads one copy from disk, only for reading.
pub fn drivers(path: &Path) -> Result<Drivers> {
    let l = super::load(path)?;
    drivers_bytes(&l.bytes, &path.to_string_lossy(), &l.sha256)
}

// AM-07. Times of every record: install, file, build and observation.

pub const TIMES_SCHEMA: &str = "difiro.am-times/1";

pub const TIME_RULE: &str = "Amcache records various times: installation (given by the installer or system), file write and creation (from the file system at inventory time), build (from the file header or INF), and observation (last write of the record key). None of them is an execution time. The key write time applies to the whole record, not to a single value. Text dates have no time zone; DiFiro does not convert them. An invalid date stays raw, with no substitute date.";

/// Seconds from 1601-01-01 to 1970-01-01.
const UNIX_FROM_1601: u64 = 11_644_473_600;

/// Time values by record kind: value name, label, meaning, encoding.
/// Encodings follow AmcacheOld.cs and AmcacheNew.cs (rev. 3906001e):
/// FromFileTime, FromUnixTimeSeconds and ParseDate. Old Root\File names
/// are hexadecimal numbers.
const TIME_VALUES: [(&str, &str, &str, &str, &str); 18] = [
    ("old_file", "f", "LinkDate", "build", "unix"),
    ("old_file", "11", "LastModified", "file_written", "filetime"),
    ("old_file", "12", "Created", "file_created", "filetime"),
    ("old_file", "17", "LastModifiedStore", "unclear", "filetime"),
    ("old_program", "a", "EpochA", "unclear", "unix"),
    ("old_program", "b", "EpochB", "unclear", "unix"),
    (
        "application",
        "InstallDate",
        "InstallDate",
        "install",
        "text",
    ),
    (
        "application",
        "InstallDateMsi",
        "InstallDateMsi",
        "install",
        "text",
    ),
    (
        "application",
        "MsiInstallDate",
        "MsiInstallDate",
        "install",
        "text",
    ),
    (
        "application",
        "InstallDateArpLastModified",
        "InstallDateArpLastModified",
        "install",
        "text",
    ),
    (
        "application",
        "InstallDateFromLinkFile",
        "InstallDateFromLinkFile",
        "install",
        "text",
    ),
    ("application_file", "LinkDate", "LinkDate", "build", "text"),
    ("device", "InstallDate", "InstallDate", "install", "text"),
    (
        "device",
        "FirstInstallDate",
        "FirstInstallDate",
        "install",
        "text",
    ),
    ("device", "DriverVerDate", "DriverVerDate", "build", "text"),
    (
        "binary",
        "DriverLastWriteTime",
        "DriverLastWriteTime",
        "file_written",
        "text",
    ),
    (
        "binary",
        "DriverTimeStamp",
        "DriverTimeStamp",
        "build",
        "unix",
    ),
    ("package", "Date", "Date", "build", "text"),
];

fn time_value(record: &str, name: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let same = |want: &str| {
        if record == "old_file" {
            name.len() <= 8
                && name.bytes().all(|b| b.is_ascii_hexdigit())
                && u32::from_str_radix(name, 16).ok() == u32::from_str_radix(want, 16).ok()
        } else {
            want.eq_ignore_ascii_case(name)
        }
    };
    TIME_VALUES
        .iter()
        .find(|t| t.0 == record && same(t.1))
        .map(|t| (t.2, t.3, t.4))
}

/// A text date as Amcache writes it: M/D/YYYY or YYYY-M-D, optionally
/// followed by one space and H:MM:SS. Returned without a zone; anything else
/// (an impossible day, 12-hour time, extra text) is None.
fn text_date(s: &str) -> Option<String> {
    let num = |x: &str, max: usize| -> Option<u32> {
        (!x.is_empty() && x.len() <= max && x.bytes().all(|b| b.is_ascii_digit()))
            .then(|| x.parse().ok())
            .flatten()
    };
    let (d, t) = match s.split_once(' ') {
        Some((d, t)) => (d, Some(t)),
        None => (s, None),
    };
    let (y, m, day) = if d.contains('/') {
        let p: Vec<&str> = d.split('/').collect();
        if p.len() != 3 || p[2].len() != 4 {
            return None;
        }
        (num(p[2], 4)?, num(p[0], 2)?, num(p[1], 2)?)
    } else {
        let p: Vec<&str> = d.split('-').collect();
        if p.len() != 3 || p[0].len() != 4 {
            return None;
        }
        (num(p[0], 4)?, num(p[1], 2)?, num(p[2], 2)?)
    };
    let (h, mi, se) = match t {
        None => (0, 0, 0),
        Some(t) => {
            let q: Vec<&str> = t.split(':').collect();
            if q.len() != 3 || q[1].len() != 2 || q[2].len() != 2 {
                return None;
            }
            (num(q[0], 2)?, num(q[1], 2)?, num(q[2], 2)?)
        }
    };
    let leap = y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400));
    let days = [
        31,
        28 + u32::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let ok = y >= 1
        && (1..=12).contains(&m)
        && day >= 1
        && day <= days[(m - 1) as usize]
        && h < 24
        && mi < 60
        && se < 60;
    ok.then(|| format!("{y:04}-{m:02}-{day:02}T{h:02}:{mi:02}:{se:02}"))
}

/// One time of one record.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct TimeRow {
    /// old_file, old_program, application, application_file, device,
    /// binary or package.
    pub record: &'static str,
    /// Entry key name; for old_file volume\file.
    pub key: String,
    pub key_offset: u32,
    /// Value name as written; empty for the key's last write.
    pub value: String,
    /// Label after AmcacheParser, or key_last_written.
    pub label: &'static str,
    /// install, file_written, file_created, build, observation or unclear.
    pub meaning: &'static str,
    /// filetime, unix, text or key.
    pub encoding: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_name: Option<&'static str>,
    /// Data as read (text, decimal number, strings, or hex).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
    /// ok, zero, empty or invalid. An invalid time has no date.
    pub state: &'static str,
    /// UTC with a Z for filetime, unix and key; as written, without a zone,
    /// for text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    /// UTC, unspecified or none.
    pub zone: &'static str,
}

#[derive(Serialize, Debug)]
pub struct Times {
    pub schema: &'static str,
    /// complete: the copy was read whole, its layout is known and every
    /// time is in the reply.
    pub state: &'static str,
    pub source: String,
    pub sha256: String,
    pub header_state: &'static str,
    pub header_last_written: Filetime,
    pub values_state: &'static str,
    pub layout: &'static str,
    pub rule: &'static str,
    /// Entry keys read; each has one observation row.
    pub records: u64,
    pub install: u64,
    pub file_written: u64,
    pub file_created: u64,
    pub build: u64,
    pub observation: u64,
    pub unclear: u64,
    pub ok: u64,
    pub zero: u64,
    pub empty: u64,
    pub invalid: u64,
    /// Text dates read without a zone.
    pub zone_unspecified: u64,
    /// SHA-256 of one line per time, all times, in reply order.
    pub rows_sha256: String,
    pub rows: Vec<TimeRow>,
    pub findings: Vec<Finding>,
}

fn decode_time(encoding: &str, f: &Field) -> (&'static str, Option<String>, &'static str) {
    let empty = f.text.as_deref() == Some("");
    if encoding == "text" {
        return match f.text.as_deref() {
            Some("") => ("empty", None, "none"),
            Some(s) => match text_date(s) {
                Some(t) => ("ok", Some(t), "unspecified"),
                None => ("invalid", None, "none"),
            },
            None => ("invalid", None, "none"),
        };
    }
    let n = f
        .number
        .as_deref()
        .or(f.text.as_deref())
        .and_then(|s| s.parse::<u64>().ok());
    let ticks = match (encoding, n) {
        (_, Some(0)) => return ("zero", None, "none"),
        ("unix", Some(n)) => n
            .checked_add(UNIX_FROM_1601)
            .and_then(|s| s.checked_mul(10_000_000)),
        (_, n) => n,
    };
    match ticks.map(crate::clock::utc) {
        Some(Ok(t)) => ("ok", Some(t), "UTC"),
        _ if empty => ("empty", None, "none"),
        _ => ("invalid", None, "none"),
    }
}

fn time_rows(t: &Tree, e: &keys::Key, record: &'static str, key: String) -> Vec<TimeRow> {
    let lw = t.last_written(e.offset);
    let (state, time) = match &lw {
        Some(f) if f.utc.is_some() => ("ok", f.utc.clone()),
        Some(f) if f.raw == "0" => ("zero", None),
        _ => ("invalid", None),
    };
    let mut rows = vec![TimeRow {
        record,
        key: key.clone(),
        key_offset: e.offset,
        value: String::new(),
        label: "key_last_written",
        meaning: "observation",
        encoding: "key",
        type_name: None,
        raw: lw.map(|f| f.raw),
        state,
        zone: if time.is_some() { "UTC" } else { "none" },
        time,
    }];
    for v in t.values(e.offset) {
        let Some(name) = v.name.text.as_deref() else {
            continue;
        };
        let Some((label, meaning, encoding)) = time_value(record, name) else {
            continue;
        };
        let f = field_with(v, |_| None);
        let (state, time, zone) = decode_time(encoding, &f);
        rows.push(TimeRow {
            record,
            key: key.clone(),
            key_offset: e.offset,
            value: f.id.clone(),
            label,
            meaning,
            encoding,
            type_name: Some(f.type_name),
            raw: f
                .text
                .clone()
                .or_else(|| f.number.clone())
                .or_else(|| f.strings.as_ref().map(|s| s.join("\u{0}")))
                .or_else(|| f.hex.clone()),
            state,
            time,
            zone,
        });
    }
    rows
}

fn time_line(r: &TimeRow) -> String {
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
        r.record,
        r.key.escape_debug(),
        r.key_offset,
        r.value.escape_debug(),
        r.encoding,
        r.type_name.unwrap_or(""),
        r.raw.as_deref().unwrap_or("").escape_debug(),
        r.state,
        r.time.as_deref().unwrap_or("")
    )
}

/// Reads the times of every entry of one copy in memory.
pub fn times_bytes(bytes: &[u8], source: &str, sha256: &str) -> Result<Times> {
    let t = Tree::read(bytes, source, sha256)?;
    let l = layout_tree(&t, source, sha256);
    let mut findings: Vec<Finding> = l
        .findings
        .iter()
        .filter(|f| f.kind == "anomaly")
        .cloned()
        .collect();
    let root = t.root();
    let sub = |name: &str| root.and_then(|r| t.child(r.offset, name));
    let mut rows = Vec::new();
    let mut records = 0u64;
    if let Some(f) = sub("File") {
        for v in t.children(f.offset) {
            let volume = key_name(v);
            for e in t.children(v.offset) {
                records += 1;
                let key = format!("{volume}\\{}", key_name(e));
                rows.extend(time_rows(&t, e, "old_file", key));
            }
        }
    }
    for (name, record) in [
        ("Programs", "old_program"),
        ("InventoryApplication", "application"),
        ("InventoryApplicationFile", "application_file"),
        ("InventoryDevicePnp", "device"),
        ("InventoryDriverBinary", "binary"),
        ("InventoryDriverPackage", "package"),
    ] {
        if let Some(k) = sub(name) {
            for e in t.children(k.offset) {
                records += 1;
                rows.extend(time_rows(&t, e, record, key_name(e)));
            }
        }
    }
    rows.sort_by_key(|r| (r.record, upcase(&r.key), r.key_offset, upcase(&r.value)));
    let mut sha = Sha256::new();
    for r in &rows {
        sha.update(time_line(r).as_bytes());
    }
    let count = |f: &dyn Fn(&TimeRow) -> bool| rows.iter().filter(|r| f(r)).count() as u64;
    let meaning = |m: &str| count(&|r| r.meaning == m);
    let state = |s: &str| count(&|r| r.state == s);
    let (install, file_written, file_created, build, observation, unclear) = (
        meaning("install"),
        meaning("file_written"),
        meaning("file_created"),
        meaning("build"),
        meaning("observation"),
        meaning("unclear"),
    );
    let (ok, zero, empty, invalid) = (state("ok"), state("zero"), state("empty"), state("invalid"));
    let zone_unspecified = count(&|r| r.zone == "unspecified");
    let total = rows.len() as u64;
    if records > 0 {
        note(
            &mut findings,
            "info",
            "time_kinds",
            format!(
                "Copy {source}: records {records}; times: installation {install}, file write {file_written}, file creation {file_created}, build {build}, observation (key write) {observation}, unconfirmed meaning {unclear}. These are different events; none is an execution"
            ),
        );
    }
    if invalid > 0 {
        note(
            &mut findings,
            "anomaly",
            "date_invalid",
            format!(
                "Copy {source}: time values not read as a date: {invalid}; left raw, with no substitute date"
            ),
        );
    }
    if zone_unspecified > 0 {
        note(
            &mut findings,
            "info",
            "zone_unspecified",
            format!(
                "Copy {source}: text dates without a time zone: {zone_unspecified}; given as recorded, not converted to UTC"
            ),
        );
    }
    if zero + empty > 0 {
        note(
            &mut findings,
            "info",
            "time_empty",
            format!("Copy {source}: time values equal to zero: {zero}, empty: {empty}; no date"),
        );
    }
    if unclear > 0 {
        note(
            &mut findings,
            "info",
            "meaning_unclear",
            format!(
                "Copy {source}: values of unconfirmed meaning (Root\\File 17, Root\\Programs a and b): {unclear}; decoded as in AmcacheParser, no event assigned"
            ),
        );
    }
    if l.layout != "unknown" && records == 0 {
        note(
            &mut findings,
            "info",
            "no_records",
            format!("Copy {source}: layout {}, no records with times", l.layout),
        );
    }
    let cut = rows.len() > MAX_ROWS;
    if cut {
        note(
            &mut findings,
            "anomaly",
            "rows_cut",
            format!(
                "Copy {source}: times {total}; the response has the first {MAX_ROWS}, the rows_sha256 checksum covers all"
            ),
        );
        rows.truncate(MAX_ROWS);
    }
    let whole = t.whole() && l.layout != "unknown" && !cut;
    Ok(Times {
        schema: TIMES_SCHEMA,
        state: if whole { "complete" } else { "incomplete" },
        source: source.into(),
        sha256: sha256.into(),
        header_state: t.header_state,
        header_last_written: t.header_last_written.clone(),
        values_state: t.values_state,
        layout: l.layout,
        rule: TIME_RULE,
        records,
        install,
        file_written,
        file_created,
        build,
        observation,
        unclear,
        ok,
        zero,
        empty,
        invalid,
        zone_unspecified,
        rows_sha256: format!("{:x}", sha.finalize()),
        rows,
        findings,
    })
}

/// Reads one copy from disk, only for reading.
pub fn times(path: &Path) -> Result<Times> {
    let l = super::load(path)?;
    times_bytes(&l.bytes, &path.to_string_lossy(), &l.sha256)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::Error;
    use crate::hive::apps::tests::{K, build, k, sz};

    /// An entry key with one value.
    pub(crate) fn entry(name: &'static str) -> K {
        K {
            name,
            vals: vec![("LowerCaseLongPath", 1, sz(r"c:\lab\a.exe"))],
            kids: Vec::new(),
        }
    }
    /// Amcache.hve with the given Root subkeys.
    pub(crate) fn hive(root: Vec<K>) -> Vec<u8> {
        build(k(
            "{11517B7C-E79D-4e20-961B-75A811715ADD}",
            vec![k("Root", root)],
        ))
    }
    pub(crate) fn new_hive() -> Vec<u8> {
        hive(vec![
            k(
                "InventoryApplicationFile",
                vec![entry("a.exe|1"), entry("b.exe|2")],
            ),
            k("InventoryApplication", vec![entry("0000app")]),
            k("InventoryDriverPackage", vec![]),
            k(
                "InventoryMiscellaneousMemorySlotArrayInfo",
                vec![entry("0")],
            ),
            k("DeviceCensus", vec![]),
        ])
    }
    pub(crate) fn old_hive() -> Vec<u8> {
        hive(vec![
            k("File", vec![k("{vol}", vec![entry("10000")])]),
            k("Programs", vec![entry("0000f4")]),
        ])
    }
    fn codes(l: &Layout) -> Vec<&'static str> {
        l.findings.iter().map(|f| f.code).collect()
    }
    fn known<'a>(l: &'a Layout, n: &str) -> &'a Known {
        l.known.iter().find(|x| x.name == n).unwrap()
    }

    #[test]
    fn new_layout_counts_entries_and_lists_other_keys() {
        let b = new_hive();
        let l = layout_bytes(&b, "Amcache.hve", "aa").unwrap();
        assert_eq!((l.state, l.layout), ("complete", "new"), "{:?}", l.findings);
        assert!(l.root_key);
        assert_eq!(
            l.root_name.as_deref(),
            Some("{11517B7C-E79D-4e20-961B-75A811715ADD}")
        );
        assert_eq!((l.old_entries, l.new_entries), (0, 3));
        assert_eq!(known(&l, "InventoryApplicationFile").entries, 2);
        assert!(known(&l, "InventoryApplicationFile").last_written.is_some());
        let pkg = known(&l, "InventoryDriverPackage");
        assert_eq!((pkg.present, pkg.entries), (true, 0));
        assert!(!known(&l, "File").present);
        assert!(!known(&l, "InventoryDevicePnp").present);
        assert_eq!(l.known.len(), 9);
        let o: Vec<_> = l
            .others
            .iter()
            .map(|o| (o.name.as_str(), o.family, o.entries))
            .collect();
        assert_eq!(
            o,
            [
                ("DeviceCensus", "other", 0),
                ("InventoryMiscellaneousMemorySlotArrayInfo", "inventory", 1)
            ]
        );
        assert_eq!(codes(&l), ["inventory_key_unread"]);
    }

    #[test]
    fn old_and_mixed_layouts() {
        let b = old_hive();
        let l = layout_bytes(&b, "Amcache-w8.hve", "bb").unwrap();
        assert_eq!((l.state, l.layout), ("complete", "old"));
        // Root\File counts volumes; their files are read by AM-02.
        assert_eq!((known(&l, "File").entries, l.old_entries), (1, 2));
        assert!(codes(&l).is_empty());

        let m = hive(vec![
            k("File", vec![]),
            k("InventoryApplicationFile", vec![entry("x")]),
        ]);
        let l = layout_bytes(&m, "mix.hve", "cc").unwrap();
        assert_eq!((l.state, l.layout), ("complete", "mixed"));
        assert_eq!(codes(&l), ["mixed_layout"]);

        let e = hive(vec![k("InventoryApplication", vec![])]);
        let l = layout_bytes(&e, "empty.hve", "dd").unwrap();
        assert_eq!((l.state, l.layout), ("complete", "new"));
        assert_eq!(codes(&l), ["no_entries"]);
    }

    #[test]
    fn unknown_layout_is_never_a_complete_reply() {
        // Root with foreign keys only.
        let f = hive(vec![k("Lab", vec![entry("x")])]);
        let l = layout_bytes(&f, "f.hve", "01").unwrap();
        assert_eq!((l.state, l.layout), ("incomplete", "unknown"));
        assert_eq!(codes(&l), ["layout_unknown"]);
        assert_eq!(l.others_total, 1);
        // Root without any subkey (as described for 26H1 by the source).
        let e = hive(vec![]);
        let l = layout_bytes(&e, "e.hve", "02").unwrap();
        assert_eq!((l.state, l.layout), ("incomplete", "unknown"));
        assert!(l.findings[0].text.contains("Inventory*.db"));
        // No Root key at all: another kind of hive.
        let s = crate::hive::apps::tests::software();
        let l = layout_bytes(&s, "SOFTWARE", "03").unwrap();
        assert_eq!(
            (l.state, l.layout, l.root_key),
            ("incomplete", "unknown", false)
        );
        assert_eq!(codes(&l), ["root_missing"]);
        // Inventory-like names outside the list do not make a layout.
        let i = hive(vec![k("InventoryLab", vec![entry("x")])]);
        let l = layout_bytes(&i, "i.hve", "04").unwrap();
        assert_eq!((l.state, l.layout), ("incomplete", "unknown"));
        assert_eq!(codes(&l), ["layout_unknown", "inventory_key_unread"]);
        // Not a hive at all.
        assert!(layout_bytes(&[0u8; 8192], "x.bin", "05").is_err());
    }

    #[test]
    fn names_are_matched_without_case() {
        let b = hive(vec![k("inventoryapplicationfile", vec![entry("x")])]);
        let l = layout_bytes(&b, "c.hve", "06").unwrap();
        assert_eq!(l.layout, "new");
        assert_eq!(known(&l, "InventoryApplicationFile").entries, 1);
        assert!(l.others.is_empty());
    }

    #[test]
    fn layouts_table() {
        assert_eq!(layout_of(true, true), "mixed");
        assert_eq!(layout_of(true, false), "old");
        assert_eq!(layout_of(false, true), "new");
        assert_eq!(layout_of(false, false), "unknown");
    }

    fn dword(n: u32) -> Vec<u8> {
        n.to_le_bytes().to_vec()
    }
    /// A Root\File entry with the given values.
    fn file_entry(name: &'static str, vals: Vec<(&'static str, u32, Vec<u8>)>) -> K {
        K {
            name,
            vals,
            kids: Vec::new(),
        }
    }
    /// Old layout: one volume with a full, a partial and a missing path,
    /// an unknown value name and a FileSize written as text.
    pub(crate) fn old_files_hive() -> Vec<u8> {
        hive(vec![
            k(
                "File",
                vec![k(
                    "{a0b1c2d3-0000-0000-0000-000000000001}",
                    vec![
                        file_entry(
                            "20000a",
                            vec![
                                ("15", 1, sz(r"C:\Lab\tool.exe")),
                                ("0", 1, sz("Lab Tool")),
                                ("1", 1, sz("Lab Co")),
                                ("5", 1, sz("1.2.3")),
                                ("6", 4, dword(4096)),
                                ("100", 1, sz("0000f4lab")),
                                ("101", 1, sz("0000da39a3ee5e6b4b0d3255bfef95601890afd80709")),
                                ("11", 11, 132_000_000_000_000_000u64.to_le_bytes().to_vec()),
                            ],
                        ),
                        file_entry(
                            "10000b",
                            vec![("15", 1, sz(r"Lab\part.exe")), ("6", 1, sz("12"))],
                        ),
                        file_entry("30000c", vec![("0", 1, sz("No Path")), ("zz", 1, sz("x"))]),
                        file_entry("40000d", vec![("15", 1, sz(""))]),
                    ],
                )],
            ),
            k("Programs", vec![entry("0000f4lab")]),
        ])
    }
    fn row<'a>(o: &'a OldFiles, key: &str) -> &'a OldFile {
        o.rows.iter().find(|r| r.key == key).unwrap()
    }

    #[test]
    fn old_entries_keep_partial_and_missing_paths() {
        let b = old_files_hive();
        let o = old_files_bytes(&b, "Amcache-w8.hve", "ee").unwrap();
        assert_eq!((o.state, o.layout), ("complete", "old"), "{:?}", o.findings);
        assert_eq!((o.volumes, o.total), (1, 4));
        assert_eq!((o.path_full, o.path_partial, o.path_missing), (1, 1, 2));
        let keys: Vec<_> = o.rows.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(keys, ["10000b", "20000a", "30000c", "40000d"]);

        let full = row(&o, "20000a");
        assert_eq!(full.path.as_deref(), Some(r"C:\Lab\tool.exe"));
        assert_eq!(full.path_state, "full");
        assert_eq!(full.product_name.as_deref(), Some("Lab Tool"));
        assert_eq!(full.company_name.as_deref(), Some("Lab Co"));
        assert_eq!(full.file_version.as_deref(), Some("1.2.3"));
        assert_eq!(full.file_size.as_deref(), Some("4096"));
        assert_eq!(full.program_id.as_deref(), Some("0000f4lab"));
        assert_eq!(
            full.sha1_raw.as_deref(),
            Some("0000da39a3ee5e6b4b0d3255bfef95601890afd80709")
        );
        assert!(full.last_written.is_some() && full.volume_last_written.is_some());
        // Fields in numeric order of their hex names; times stay raw.
        let ids: Vec<_> = full.fields.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, ["0", "1", "5", "6", "11", "15", "100", "101"]);
        let lm = full.fields.iter().find(|f| f.id == "11").unwrap();
        assert_eq!(
            (lm.label, lm.number.as_deref()),
            ("LastModified", Some("132000000000000000"))
        );

        // The key stays when the path is partial, missing or empty.
        let part = row(&o, "10000b");
        assert_eq!(part.path_state, "partial");
        assert_eq!(part.path.as_deref(), Some(r"Lab\part.exe"));
        // FileSize as text: kept raw, not taken as the size.
        assert_eq!(part.file_size, None);
        assert!(
            !part
                .fields
                .iter()
                .find(|f| f.id == "6")
                .unwrap()
                .type_expected
        );
        let none = row(&o, "30000c");
        assert_eq!((none.path_state, none.path.as_deref()), ("missing", None));
        assert_eq!(none.product_name.as_deref(), Some("No Path"));
        let zz = none.fields.iter().find(|f| f.id == "zz").unwrap();
        assert_eq!((zz.label, zz.text.as_deref()), ("unknown", Some("x")));
        assert_eq!(row(&o, "40000d").path_state, "missing");
        assert_eq!(
            codes_of(&o.findings),
            ["path_incomplete", "value_unknown", "value_type"]
        );
        assert!(o.findings[0].text.contains("AmcacheParser skips"));
    }

    fn codes_of(f: &[Finding]) -> Vec<&'static str> {
        f.iter().map(|f| f.code).collect()
    }

    #[test]
    fn old_rows_hash_is_stable_and_order_bound() {
        let b = old_files_hive();
        let a = old_files_bytes(&b, "a.hve", "01").unwrap();
        let again = old_files_bytes(&b, "a.hve", "01").unwrap();
        assert_eq!(a.rows_sha256, again.rows_sha256);
        let one = hive(vec![k(
            "File",
            vec![k(
                "{v}",
                vec![file_entry("1", vec![("15", 1, sz(r"C:\a"))])],
            )],
        )]);
        let other = hive(vec![k(
            "File",
            vec![k(
                "{v}",
                vec![file_entry("1", vec![("15", 1, sz(r"C:\b"))])],
            )],
        )]);
        let x = old_files_bytes(&one, "x", "02").unwrap();
        let y = old_files_bytes(&other, "x", "02").unwrap();
        assert_ne!(x.rows_sha256, y.rows_sha256);
    }

    #[test]
    fn new_and_unknown_layouts_have_no_old_rows() {
        let n = old_files_bytes(&new_hive(), "n.hve", "03").unwrap();
        assert_eq!((n.state, n.layout, n.total), ("complete", "new", 0));
        assert_eq!(codes_of(&n.findings), ["no_old_layout"]);
        let u = old_files_bytes(&hive(vec![]), "u.hve", "04").unwrap();
        assert_eq!((u.state, u.layout, u.total), ("incomplete", "unknown", 0));
        assert_eq!(codes_of(&u.findings), ["layout_unknown"]);
        // Values on a volume key: an anomaly, the reply is not complete.
        let v = hive(vec![k(
            "File",
            vec![K {
                name: "{v}",
                vals: vec![("15", 1, sz(r"C:\odd"))],
                kids: vec![file_entry("1", vec![("15", 1, sz(r"C:\a"))])],
            }],
        )]);
        let v = old_files_bytes(&v, "v.hve", "05").unwrap();
        assert_eq!((v.state, v.total), ("incomplete", 1));
        assert_eq!(codes_of(&v.findings), ["volume_values"]);
        assert!(old_files_bytes(&[0u8; 8192], "x.bin", "06").is_err());
    }

    #[test]
    fn path_states_and_field_names() {
        for (p, s) in [
            (Some(r"C:\a.exe"), "full"),
            (Some(r"z:\x"), "full"),
            (Some(r"\\srv\share\a.exe"), "full"),
            (Some(r"\\?\C:\a.exe"), "full"),
            (Some(r"\Device\HarddiskVolume2\a.exe"), "full"),
            (Some(r"\??\C:\a.exe"), "full"),
            (Some(r"a.exe"), "partial"),
            (Some(r"C:a.exe"), "partial"),
            (Some(r"\Windows\a.exe"), "partial"),
            (Some(""), "missing"),
            (None, "missing"),
        ] {
            assert_eq!(path_state(p), s, "{p:?}");
        }
        assert_eq!(file_field("15"), Some(("FullPath", false)));
        assert_eq!(file_field("0015"), Some(("FullPath", false)));
        assert_eq!(file_field("F"), Some(("LinkDate", true)));
        assert_eq!(file_field("e"), None);
        assert_eq!(file_field(""), None);
        assert_eq!(file_field("-1"), None);
        assert_eq!(file_field("123456789"), None);
    }

    /// Both application keys: an old entry without a publisher, an old one
    /// without a name, new ones without a publisher, with an empty one and
    /// with a ProgramId value that differs from the key.
    pub(crate) fn apps_hive() -> Vec<u8> {
        hive(vec![
            k("File", vec![]),
            k(
                "Programs",
                vec![
                    file_entry(
                        "0000f4lab",
                        vec![
                            ("0", 1, sz("Lab Suite")),
                            ("1", 1, sz("1.0")),
                            ("a", 4, dword(1_700_000_000)),
                        ],
                    ),
                    file_entry("0000nonm", vec![("2", 1, sz("Lab Co")), ("5", 1, sz("x"))]),
                ],
            ),
            k(
                "InventoryApplication",
                vec![
                    file_entry(
                        "0000nopub",
                        vec![
                            ("name", 1, sz("Lab Viewer")),
                            ("Version", 1, sz("2.0.1")),
                            ("ProgramId", 1, sz("0000nopub")),
                        ],
                    ),
                    file_entry(
                        "0000full",
                        vec![
                            ("Name", 1, sz("Full App")),
                            ("Version", 1, sz("3")),
                            ("PUBLISHER", 1, sz("Lab Co")),
                            ("ProgramId", 1, sz("0000fullX")),
                        ],
                    ),
                    file_entry(
                        "0000bare",
                        vec![
                            ("Name", 1, sz("Bare")),
                            ("Publisher", 1, sz("")),
                            ("LabExtra", 4, dword(7)),
                        ],
                    ),
                ],
            ),
        ])
    }
    fn app<'a>(a: &'a Apps, key: &str) -> &'a App {
        a.rows.iter().find(|r| r.key == key).unwrap()
    }

    #[test]
    fn missing_publisher_keeps_name_and_version() {
        let b = apps_hive();
        let a = apps_bytes(&b, "Amcache.hve", "ab").unwrap();
        assert_eq!(
            (a.state, a.layout),
            ("complete", "mixed"),
            "{:?}",
            a.findings
        );
        assert!(a.programs_key && a.application_key);
        assert_eq!((a.total, a.old_total, a.new_total), (5, 2, 3));
        assert_eq!((a.no_name, a.no_version, a.no_publisher), (1, 2, 3));
        let v = app(&a, "0000nopub");
        assert_eq!(
            (
                v.layout,
                v.name.as_deref(),
                v.version.as_deref(),
                v.publisher.as_deref()
            ),
            ("new", Some("Lab Viewer"), Some("2.0.1"), None)
        );
        // The value name is matched without case; the label is the source's.
        assert_eq!(
            v.fields.iter().find(|f| f.id == "name").unwrap().label,
            "Name"
        );
        let o = app(&a, "0000f4lab");
        assert_eq!(
            (
                o.name.as_deref(),
                o.version.as_deref(),
                o.publisher.as_deref()
            ),
            (Some("Lab Suite"), Some("1.0"), None)
        );
        assert!(o.last_written.is_some());
        let a_val = o.fields.iter().find(|f| f.id == "a").unwrap();
        assert_eq!(
            (a_val.label, a_val.number.as_deref(), a_val.type_expected),
            ("EpochA", Some("1700000000"), true)
        );
        // An entry without a name stays, with its key and its publisher.
        let n = app(&a, "0000nonm");
        assert_eq!(
            (n.name.as_deref(), n.publisher.as_deref()),
            (None, Some("Lab Co"))
        );
        let d5 = n.fields.iter().find(|f| f.id == "5").unwrap();
        assert_eq!(
            (d5.label, d5.type_expected, d5.text.as_deref()),
            ("Dword5", false, Some("x"))
        );
        // An empty publisher is no publisher; the raw value stays.
        let e = app(&a, "0000bare");
        assert_eq!(
            (
                e.name.as_deref(),
                e.publisher.as_deref(),
                e.version.as_deref()
            ),
            (Some("Bare"), None, None)
        );
        assert_eq!(
            e.fields
                .iter()
                .find(|f| f.id == "Publisher")
                .unwrap()
                .text
                .as_deref(),
            Some("")
        );
        assert_eq!(
            e.fields.iter().find(|f| f.id == "LabExtra").unwrap().label,
            "unknown"
        );
        assert_eq!(
            codes_of(&a.findings),
            [
                "publisher_missing",
                "name_missing",
                "value_unknown",
                "value_type"
            ]
        );
    }

    #[test]
    fn program_ids_and_rows_hash() {
        let a = apps_bytes(&apps_hive(), "a.hve", "01").unwrap();
        let f = app(&a, "0000full");
        assert_eq!(
            (f.program_id.as_str(), f.program_id_from),
            ("0000fullX", "value")
        );
        assert_eq!(f.publisher.as_deref(), Some("Lab Co"));
        let o = app(&a, "0000f4lab");
        assert_eq!(
            (o.program_id.as_str(), o.program_id_from),
            ("0000f4lab", "key")
        );
        let e = app(&a, "0000bare");
        assert_eq!(
            (e.program_id.as_str(), e.program_id_from),
            ("0000bare", "key")
        );
        // Rows: new before old, keys without case.
        let keys: Vec<_> = a.rows.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(
            keys,
            ["0000bare", "0000full", "0000nopub", "0000f4lab", "0000nonm"]
        );
        // The same copy gives the same hash; another name gives another one.
        // The key offset is part of each line, so the hash binds the rows to
        // this copy.
        let one = hive(vec![k(
            "InventoryApplication",
            vec![file_entry("0000a", vec![("Name", 1, sz("A"))])],
        )]);
        let other = hive(vec![k(
            "InventoryApplication",
            vec![file_entry("0000a", vec![("Name", 1, sz("B"))])],
        )]);
        let h = |b: &[u8]| apps_bytes(b, "h.hve", "02").unwrap().rows_sha256;
        assert_eq!(h(&one), h(&one));
        assert_eq!(h(&apps_hive()), a.rows_sha256);
        assert_ne!(h(&one), h(&other));
    }

    #[test]
    fn layouts_without_applications() {
        // Old layout without Root\Programs: complete, no rows, a note.
        let b = hive(vec![k("File", vec![])]);
        let a = apps_bytes(&b, "o.hve", "03").unwrap();
        assert_eq!((a.state, a.layout, a.total), ("complete", "old", 0));
        assert!(!a.programs_key && !a.application_key);
        assert_eq!(codes_of(&a.findings), ["no_app_key"]);
        // Unknown and empty layouts are never complete.
        for b in [hive(vec![]), hive(vec![k("Lab", vec![entry("x")])])] {
            let a = apps_bytes(&b, "u.hve", "04").unwrap();
            assert_eq!((a.state, a.layout, a.total), ("incomplete", "unknown", 0));
        }
        // New layout from AM-01: the one application entry is listed.
        let a = apps_bytes(&new_hive(), "n.hve", "05").unwrap();
        assert_eq!((a.state, a.total, a.no_name), ("complete", 1, 1));
        assert!(apps_bytes(&[0u8; 8192], "x.bin", "06").is_err());
    }

    const SHA1: &str = "da39a3ee5e6b4b0d3255bfef95601890afd80709";

    /// Both file keys: old records with a valid, an upper-case and no
    /// identifier; new records with a large file, an identifier without the
    /// prefix, a malformed, an empty and a binary one, and one without size.
    pub(crate) fn files_hive() -> Vec<u8> {
        let id = |s: &str| sz(&format!("0000{s}"));
        hive(vec![
            k(
                "File",
                vec![k(
                    "{v}",
                    vec![
                        file_entry(
                            "1",
                            vec![
                                ("15", 1, sz(r"C:\Lab\small.exe")),
                                ("6", 4, dword(4096)),
                                ("100", 1, sz("0000f4lab")),
                                ("101", 1, id(SHA1)),
                            ],
                        ),
                        file_entry(
                            "2",
                            vec![
                                ("15", 1, sz(r"C:\Lab\UPPER.exe")),
                                ("6", 4, dword(10)),
                                ("101", 1, id(&SHA1.to_uppercase())),
                            ],
                        ),
                        file_entry("3", vec![("15", 1, sz(r"C:\Lab\noid.exe"))]),
                    ],
                )],
            ),
            k(
                "InventoryApplicationFile",
                vec![
                    file_entry(
                        "big.exe|1",
                        vec![
                            ("LowerCaseLongPath", 1, sz(r"c:\lab\big.exe")),
                            ("FileId", 1, id(SHA1)),
                            ("Size", 1, sz("0x2000000")),
                            ("ProgramId", 1, sz("0000app")),
                            ("Sha256", 1, sz("ab12")),
                        ],
                    ),
                    file_entry(
                        "bare.exe|2",
                        vec![
                            ("LowerCaseLongPath", 1, sz(r"c:\lab\bare.exe")),
                            ("FileId", 1, sz(SHA1)),
                            ("Size", 1, sz("4096")),
                        ],
                    ),
                    file_entry(
                        "bad.exe|3",
                        vec![
                            ("LowerCaseLongPath", 1, sz(r"c:\lab\bad.exe")),
                            ("FileId", 1, sz("0000xyz")),
                        ],
                    ),
                    file_entry(
                        "empty.exe|4",
                        vec![("FileId", 1, sz("")), ("LabExtra", 4, dword(1))],
                    ),
                    file_entry(
                        "bin.exe|5",
                        vec![
                            ("LowerCaseLongPath", 1, sz(r"c:\lab\bin.exe")),
                            ("FileId", 3, vec![0xde, 0xad]),
                        ],
                    ),
                    file_entry(
                        "nosize.exe|6",
                        vec![
                            ("lowercaselongpath", 1, sz(r"c:\lab\nosize.exe")),
                            ("fileid", 1, id(SHA1)),
                        ],
                    ),
                ],
            ),
        ])
    }
    fn rec<'a>(f: &'a Files, key: &str) -> &'a FileRecord {
        f.rows.iter().find(|r| r.key == key).unwrap()
    }

    #[test]
    fn identifier_is_kept_with_scope_and_source() {
        let f = files_bytes(&files_hive(), "Amcache.hve", "ac").unwrap();
        assert_eq!(
            (f.state, f.layout),
            ("complete", "mixed"),
            "{:?}",
            f.findings
        );
        assert_eq!((f.total, f.old_total, f.new_total), (9, 3, 6));
        assert_eq!(
            (f.id_sha1, f.id_no_prefix, f.id_malformed, f.id_absent),
            (4, 1, 1, 3)
        );
        assert_eq!(
            (f.scope_whole, f.scope_first_bytes, f.scope_unknown),
            (3, 1, 1)
        );
        assert_eq!(f.id_scope_bytes, 31_457_280);
        assert!(f.id_rule.contains("not the SHA-256"));

        // Old layout: value 101, size from value 6.
        let s = rec(&f, "1");
        assert_eq!(s.volume.as_deref(), Some("{v}"));
        assert_eq!(
            (s.id.value, s.id.form, s.id.scope, s.id.type_name),
            ("101", "sha1", "whole_file", Some("REG_SZ"))
        );
        assert_eq!(s.id.raw.as_deref(), Some(&*format!("0000{SHA1}")));
        assert_eq!(s.id.sha1.as_deref(), Some(SHA1));
        assert_eq!(
            (s.size, s.program_id.as_deref()),
            (Some(4096), Some("0000f4lab"))
        );
        // Upper case: raw as written, SHA-1 part in lower case.
        let u = rec(&f, "2");
        assert_eq!(
            u.id.raw.as_deref(),
            Some(&*format!("0000{}", SHA1.to_uppercase()))
        );
        assert_eq!(u.id.sha1.as_deref(), Some(SHA1));
        let n = rec(&f, "3");
        assert_eq!(
            (n.id.form, n.id.scope, n.id.raw.as_deref(), n.path_state),
            ("missing", "none", None, "full")
        );

        // New layout: FileId, a 32 MiB file is covered in part.
        let b = rec(&f, "big.exe|1");
        assert_eq!(
            (b.layout, b.id.value, b.id.form, b.id.scope),
            ("new", "FileId", "sha1", "first_bytes")
        );
        assert_eq!(
            (b.size_raw.as_deref(), b.size),
            (Some("0x2000000"), Some(33_554_432))
        );
        // The Sha256 value stays apart from the identifier.
        assert_eq!(b.sha256_value.as_deref(), Some("ab12"));
        assert_eq!(b.id.sha1.as_deref(), Some(SHA1));
        assert_eq!(b.program_id.as_deref(), Some("0000app"));
        let np = rec(&f, "bare.exe|2");
        assert_eq!((np.id.form, np.id.scope), ("no_prefix", "whole_file"));
        assert_eq!(np.id.sha1.as_deref(), Some(SHA1));
        let bad = rec(&f, "bad.exe|3");
        assert_eq!(
            (bad.id.form, bad.id.raw.as_deref(), bad.id.sha1.as_deref()),
            ("malformed", Some("0000xyz"), None)
        );
        let e = rec(&f, "empty.exe|4");
        assert_eq!((e.id.form, e.path_state), ("empty", "missing"));
        let bin = rec(&f, "bin.exe|5");
        assert_eq!(
            (bin.id.form, bin.id.raw.as_deref(), bin.id.type_name),
            ("not_text", None, Some("REG_BINARY"))
        );
        // The raw bytes stay in the fields.
        let raw = bin.fields.iter().find(|x| x.id == "FileId").unwrap();
        assert!(raw.hex.as_deref().is_some_and(|h| h.starts_with("dead")));
        // Names without case; no size: scope unknown.
        let ns = rec(&f, "nosize.exe|6");
        assert_eq!((ns.id.form, ns.id.scope), ("sha1", "unknown_size"));
        assert_eq!(ns.path.as_deref(), Some(r"c:\lab\nosize.exe"));
        assert_eq!(
            codes_of(&f.findings),
            [
                "id_form",
                "id_missing",
                "id_partial",
                "id_scope_unknown",
                "sha256_value",
                "path_incomplete",
                "value_unknown"
            ]
        );
    }

    #[test]
    fn identifier_forms_sizes_and_scopes() {
        assert_eq!(id_form(&format!("0000{SHA1}")), ("sha1", Some(SHA1.into())));
        assert_eq!(id_form(SHA1), ("no_prefix", Some(SHA1.into())));
        assert_eq!(id_form(""), ("empty", None));
        for bad in [
            "0000",
            &format!("0001{SHA1}"),
            &format!("0000{SHA1}0"),
            &format!("0000{}g", &SHA1[..39]),
            &format!(" 0000{SHA1}"),
        ] {
            assert_eq!(id_form(bad), ("malformed", None), "{bad}");
        }
        assert_eq!(size_of("4096"), Some(4096));
        assert_eq!(size_of("0x10"), Some(16));
        assert_eq!(size_of("0X1e00000"), Some(31_457_280));
        assert_eq!(size_of("-1"), None);
        assert_eq!(size_of("0x"), None);
        assert_eq!(size_of("12 KB"), None);
        assert_eq!(scope_of(true, Some(ID_SCOPE_BYTES)), "whole_file");
        assert_eq!(scope_of(true, Some(ID_SCOPE_BYTES + 1)), "first_bytes");
        assert_eq!(scope_of(true, Some(0)), "whole_file");
        assert_eq!(scope_of(true, None), "unknown_size");
        assert_eq!(scope_of(false, Some(1)), "none");
    }

    #[test]
    fn file_records_hash_and_layouts() {
        let a = files_bytes(&files_hive(), "a.hve", "01").unwrap();
        assert_eq!(
            a.rows_sha256,
            files_bytes(&files_hive(), "b.hve", "02")
                .unwrap()
                .rows_sha256
        );
        // Old before... rows sorted by layout name: new first, then old.
        let keys: Vec<_> = a.rows.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "bad.exe|3",
                "bare.exe|2",
                "big.exe|1",
                "bin.exe|5",
                "empty.exe|4",
                "nosize.exe|6",
                "1",
                "2",
                "3"
            ]
        );
        let one = hive(vec![k(
            "InventoryApplicationFile",
            vec![file_entry(
                "a|1",
                vec![("FileId", 1, sz(&format!("0000{SHA1}")))],
            )],
        )]);
        let other = hive(vec![k(
            "InventoryApplicationFile",
            vec![file_entry(
                "a|1",
                vec![("FileId", 1, sz(&format!("0001{SHA1}")))],
            )],
        )]);
        let h = |b: &[u8]| files_bytes(b, "h", "03").unwrap().rows_sha256;
        assert_ne!(h(&one), h(&other));
        // AM-01 hive: two new records without an identifier.
        let n = files_bytes(&new_hive(), "n.hve", "04").unwrap();
        assert_eq!((n.state, n.total, n.id_absent), ("complete", 2, 2));
        // Known layout without file keys: a note, complete.
        let p = files_bytes(&hive(vec![k("Programs", vec![])]), "p.hve", "05").unwrap();
        assert_eq!((p.state, p.total), ("complete", 0));
        assert_eq!(codes_of(&p.findings), ["no_file_key"]);
        // Unknown layout: never complete. Not a hive: an error.
        let u = files_bytes(&hive(vec![]), "u.hve", "06").unwrap();
        assert_eq!((u.state, u.layout), ("incomplete", "unknown"));
        assert!(files_bytes(&[0u8; 8192], "x.bin", "07").is_err());
    }

    /// Both layouts with linked, orphaned, ambiguous, case-only and
    /// unlinked files; orphans carry the name of an application.
    pub(crate) fn links_hive() -> Vec<u8> {
        let e = file_entry;
        let new_app = |key: &'static str, name: &str, pid: &str| {
            e(key, vec![("Name", 1, sz(name)), ("ProgramId", 1, sz(pid))])
        };
        let mut viewer = new_app("0000app", "Viewer", "0000app");
        viewer
            .vals
            .push(("RootDirPath", 1, sz(r"C:\Program Files\Viewer\")));
        let file = |key: &'static str, path: &str, pid: Option<&str>| {
            let mut v = vec![("LowerCaseLongPath", 1, sz(path))];
            if let Some(p) = pid {
                v.push(("ProgramId", 1, sz(p)));
            }
            e(key, v)
        };
        let old = |key: &'static str, path: &str, pid: Option<&str>| {
            let mut v = vec![("15", 1, sz(path))];
            if let Some(p) = pid {
                v.push(("100", 1, sz(p)));
            }
            e(key, v)
        };
        hive(vec![
            k(
                "Programs",
                vec![e(
                    "0000f4lab",
                    vec![("0", 1, sz("Lab Tool")), ("d", 7, sz("C:\\Lab\0"))],
                )],
            ),
            k(
                "File",
                vec![k(
                    "{v}",
                    vec![
                        old("1", r"C:\Lab\small.exe", Some("0000f4lab")),
                        old("2", r"C:\Lab\case.exe", Some("0000F4LAB")),
                        old("3", r"C:\Lab\Lab Tool.exe", None),
                        old("4", r"C:\Other\x.exe", Some("0000gone")),
                        old("5", r"D:\elsewhere\y.exe", Some("0000f4lab")),
                    ],
                )],
            ),
            k(
                "InventoryApplication",
                vec![
                    viewer,
                    new_app("0000dupa", "Dup", "0000dup"),
                    new_app("0000dupb", "Dup", "0000dup"),
                    new_app("0000idle", "Idle", "0000idle"),
                ],
            ),
            k(
                "InventoryApplicationFile",
                vec![
                    file(
                        "viewer.exe|1",
                        r"c:\program files\viewer\viewer.exe",
                        Some("0000app"),
                    ),
                    file("viewer.exe|2", r"c:\temp\viewer.exe", Some("0000missing")),
                    file("dup.exe|3", r"c:\lab\dup.exe", Some("0000dup")),
                    file(
                        "out.exe|4",
                        r"c:\program files\viewer2\out.exe",
                        Some("0000app"),
                    ),
                    e("nopath.exe|5", vec![("ProgramId", 1, sz("0000app"))]),
                    file("empty.exe|6", r"c:\lab\empty.exe", Some("")),
                    file("cross.exe|7", r"c:\lab\cross.exe", Some("0000f4lab")),
                ],
            ),
        ])
    }

    fn link<'a>(l: &'a Links, layout: &str, key: &str) -> &'a Link {
        l.rows
            .iter()
            .find(|r| r.layout == layout && r.key == key)
            .unwrap()
    }

    #[test]
    fn orphan_never_inherits_an_application_by_name() {
        let l = links_bytes(&links_hive(), "l.hve", "01").unwrap();
        assert_eq!(
            (l.schema, l.state, l.layout),
            (LINKS_SCHEMA, "complete", "mixed")
        );
        assert_eq!(l.rule, LINK_RULE);
        assert_eq!((l.apps_total, l.files_total), (5, 12));
        assert_eq!(
            (
                l.linked,
                l.orphan,
                l.no_program_id,
                l.ambiguous,
                l.case_only
            ),
            (5, 3, 2, 1, 1)
        );
        assert_eq!((l.apps_with_files, l.apps_without_files), (2, 3));
        // The orphan named like the application Viewer stays without it.
        let o = link(&l, "new", "viewer.exe|2");
        assert_eq!((o.state, o.path_check), ("orphan", "none"));
        assert!(o.app.is_none() && o.candidates.is_empty());
        assert_eq!(o.program_id.as_deref(), Some("0000missing"));
        // So does the old file named like Lab Tool, without ProgramID.
        let n = link(&l, "old", "3");
        assert_eq!((n.state, n.app.is_none()), ("no_program_id", true));
        assert_eq!(link(&l, "new", "empty.exe|6").state, "no_program_id");
        // Layouts are not crossed: the old ProgramID gives no new link.
        assert_eq!(link(&l, "new", "cross.exe|7").state, "orphan");
        assert_eq!(link(&l, "old", "4").state, "orphan");
        let c = codes_of(&l.findings);
        for code in [
            "orphan",
            "orphan_same_name",
            "no_program_id",
            "ambiguous",
            "case_only",
            "path_outside",
        ] {
            assert!(c.contains(&code), "{code}: {c:?}");
        }
        let same = l.findings.iter().find(|f| f.code == "orphan_same_name");
        assert!(same.unwrap().text.contains(" 3;"));
    }

    #[test]
    fn links_by_exact_program_id_with_path_checks() {
        let l = links_bytes(&links_hive(), "l.hve", "01").unwrap();
        let v = link(&l, "new", "viewer.exe|1");
        assert_eq!((v.state, v.path_check), ("linked", "inside_root"));
        let a = v.app.as_ref().unwrap();
        assert_eq!(
            (a.key.as_str(), a.name.as_deref()),
            ("0000app", Some("Viewer"))
        );
        assert_eq!(a.program_id_from, "value");
        assert_eq!(a.root.as_deref(), Some(r"C:\Program Files\Viewer\"));
        // Folder boundary: viewer2 is not inside viewer.
        assert_eq!(link(&l, "new", "out.exe|4").path_check, "outside_root");
        let u = link(&l, "new", "nopath.exe|5");
        assert_eq!((u.state, u.path_check), ("linked", "unknown"));
        // Old layout: the key name is the ProgramID; value d is a list.
        let s = link(&l, "old", "1");
        assert_eq!((s.state, s.path_check), ("linked", "in_path_list"));
        let a = s.app.as_ref().unwrap();
        assert_eq!(
            (a.program_id_from, a.name.as_deref()),
            ("key", Some("Lab Tool"))
        );
        assert_eq!(a.path_list.as_deref(), Some(&[r"C:\Lab".to_string()][..]));
        assert_eq!(link(&l, "old", "5").path_check, "not_in_path_list");
        // Equal only without case: not linked, the key is a candidate.
        let c = link(&l, "old", "2");
        assert_eq!((c.state, c.app.is_none()), ("case_only", true));
        assert_eq!(c.candidates, ["0000f4lab"]);
        // Two applications with one ProgramID: none chosen.
        let d = link(&l, "new", "dup.exe|3");
        assert_eq!((d.state, d.app.is_none()), ("ambiguous", true));
        assert_eq!(d.candidates, ["0000dupa", "0000dupb"]);
        assert_eq!((l.path_agrees, l.path_differs, l.path_unknown), (2, 2, 1));
        // The hashes of am-apps and am-files for the same copy.
        let b = links_hive();
        assert_eq!(
            l.apps_sha256,
            apps_bytes(&b, "l.hve", "01").unwrap().rows_sha256
        );
        assert_eq!(
            l.files_sha256,
            files_bytes(&b, "l.hve", "01").unwrap().rows_sha256
        );
    }

    #[test]
    fn links_hash_and_incomplete_copies() {
        let h = |b: &[u8]| links_bytes(b, "l.hve", "01").unwrap().rows_sha256;
        assert_eq!(h(&links_hive()), h(&links_hive()));
        assert_ne!(h(&links_hive()), h(&files_hive()));
        // Files without any application entry: none is linked.
        let f = links_bytes(&files_hive(), "f.hve", "02").unwrap();
        assert_eq!((f.state, f.apps_total, f.linked), ("complete", 0, 0));
        assert_eq!(f.orphan + f.no_program_id, f.files_total);
        // Unknown layout: never complete. Not a hive: an error.
        let u = links_bytes(&hive(vec![]), "u.hve", "03").unwrap();
        assert_eq!((u.state, u.files_total, u.apps_total), ("incomplete", 0, 0));
        assert!(links_bytes(&[0u8; 8192], "x.bin", "04").is_err());
    }

    /// Packages, devices and driver files: linked, case-only, missing and
    /// without strong name; IsActive set; a malformed DriverId; a default
    /// and an unknown value.
    pub(crate) fn drivers_hive() -> Vec<u8> {
        let e = file_entry;
        let id = "0000da39a3ee5e6b4b0d3255bfef95601890afd80709";
        hive(vec![
            k("InventoryApplicationFile", vec![entry("a.exe|1")]),
            k(
                "InventoryDriverPackage",
                vec![
                    e(
                        "oem1.inf_amd64_aaa",
                        vec![
                            ("Inf", 1, sz("oem1.inf")),
                            ("Provider", 1, sz("Lab")),
                            ("Version", 1, sz("1.0.0.0")),
                            ("IsActive", 1, sz("1")),
                            ("DriverInBox", 1, sz("0")),
                        ],
                    ),
                    e("oem2.inf_amd64_bbb", vec![("Inf", 1, sz("oem2.inf"))]),
                    e(
                        "keyonly",
                        vec![("DriverPackageStrongName", 1, sz("pkgvalue_x"))],
                    ),
                ],
            ),
            k(
                "InventoryDevicePnp",
                vec![
                    e(
                        "dev1",
                        vec![
                            ("Description", 1, sz("Lab Device")),
                            ("DriverPackageStrongName", 1, sz("oem1.inf_amd64_aaa")),
                            ("DeviceState", 1, sz("96")),
                            ("ProblemCode", 1, sz("0")),
                            ("DriverId", 1, sz(id)),
                        ],
                    ),
                    e(
                        "dev2",
                        vec![("DriverPackageStrongName", 1, sz("OEM1.INF_AMD64_AAA"))],
                    ),
                    e(
                        "dev3",
                        vec![
                            ("BusReportedDescription", 1, sz("Bus Dev")),
                            ("", 1, sz("x")),
                            ("Zzz", 1, sz("y")),
                        ],
                    ),
                ],
            ),
            k(
                "InventoryDriverBinary",
                vec![
                    e(
                        "lab.sys|1",
                        vec![
                            ("DriverName", 1, sz("lab.sys")),
                            ("DriverPackageStrongName", 1, sz("pkgvalue_x")),
                            ("DriverId", 1, sz("bad")),
                            ("DriverSigned", 1, sz("1")),
                            ("DriverIsKernelMode", 1, sz("1")),
                            ("DriverInBox", 1, sz("0")),
                        ],
                    ),
                    e(
                        "gone.sys|2",
                        vec![("DriverPackageStrongName", 1, sz("oem9.inf_missing"))],
                    ),
                ],
            ),
        ])
    }

    fn drv<'a>(d: &'a Drivers, kind: &str, key: &str) -> &'a DriverRow {
        d.rows
            .iter()
            .find(|r| r.kind == kind && r.key == key)
            .unwrap()
    }

    #[test]
    fn package_record_does_not_prove_an_active_driver() {
        let d = drivers_bytes(&drivers_hive(), "d.hve", "01").unwrap();
        assert_eq!(
            (d.schema, d.state, d.layout),
            (DRIVERS_SCHEMA, "complete", "new")
        );
        assert_eq!(d.rule, DRIVER_RULE);
        assert!(
            d.rule
                .contains("None of these records proves that a driver was loaded or active")
        );
        assert_eq!(
            (d.devices_total, d.binaries_total, d.packages_total),
            (3, 2, 3)
        );
        // IsActive is kept raw and stated as no proof.
        let p = drv(&d, "package", "oem1.inf_amd64_aaa");
        assert_eq!(p.is_active_raw.as_deref(), Some("1"));
        assert_eq!(p.in_box_raw.as_deref(), Some("0"));
        assert_eq!((p.devices, p.binaries), (2, 0));
        assert_eq!((p.strong_name_from, p.package_state), ("key", "package"));
        assert_eq!(p.name.as_deref(), Some("oem1.inf"));
        assert_eq!(d.packages_is_active, 1);
        let f = d.findings.iter().find(|f| f.code == "is_active_raw");
        assert!(f.unwrap().text.contains("does not prove"));
        let c = codes_of(&d.findings);
        for code in [
            "inventory_only",
            "is_active_raw",
            "package_missing",
            "case_only",
            "no_strong_name",
            "package_unused",
            "driver_id_form",
            "value_unknown",
        ] {
            assert!(c.contains(&code), "{code}: {c:?}");
        }
        assert!(!c.contains(&"no_driver_key"));
    }

    #[test]
    fn devices_and_files_link_to_packages_by_strong_name() {
        let d = drivers_bytes(&drivers_hive(), "d.hve", "01").unwrap();
        let v = drv(&d, "device", "dev1");
        assert_eq!(
            (v.package_state, v.package_key.as_deref()),
            ("in_inventory", Some("oem1.inf_amd64_aaa"))
        );
        assert_eq!(
            (v.device_state_raw.as_deref(), v.problem_code_raw.as_deref()),
            (Some("96"), Some("0"))
        );
        assert_eq!(
            (v.driver_id_form, v.name.as_deref()),
            ("sha1", Some("Lab Device"))
        );
        let c = drv(&d, "device", "dev2");
        assert_eq!(c.package_state, "case_only");
        assert_eq!(c.package_key.as_deref(), Some("oem1.inf_amd64_aaa"));
        let n = drv(&d, "device", "dev3");
        assert_eq!(
            (n.package_state, n.strong_name_from, n.driver_id_form),
            ("no_strong_name", "none", "missing")
        );
        assert_eq!(n.name.as_deref(), Some("Bus Dev"));
        let labels: Vec<_> = n.fields.iter().map(|f| f.label).collect();
        assert!(labels.contains(&"(default)") && labels.contains(&"unknown"));
        // A package named by its DriverPackageStrongName value.
        let b = drv(&d, "binary", "lab.sys|1");
        assert_eq!(
            (b.package_state, b.package_key.as_deref()),
            ("in_inventory", Some("keyonly"))
        );
        assert_eq!(
            (b.signed_raw.as_deref(), b.kernel_mode_raw.as_deref()),
            (Some("1"), Some("1"))
        );
        assert_eq!(
            (b.driver_id_form, b.driver_id.as_deref()),
            ("malformed", Some("bad"))
        );
        assert_eq!(drv(&d, "package", "keyonly").strong_name_from, "value");
        assert_eq!((drv(&d, "package", "keyonly").binaries), 1);
        let g = drv(&d, "binary", "gone.sys|2");
        assert_eq!(
            (g.package_state, g.package_key.is_none()),
            ("not_in_inventory", true)
        );
        assert_eq!(
            (
                d.in_inventory,
                d.case_only,
                d.not_in_inventory,
                d.no_strong_name
            ),
            (2, 1, 1, 1)
        );
        assert_eq!(d.packages_unused, 1);
        assert_eq!(drv(&d, "package", "oem2.inf_amd64_bbb").devices, 0);
    }

    #[test]
    fn drivers_hash_and_other_layouts() {
        let h = |b: &[u8]| drivers_bytes(b, "d.hve", "01").unwrap().rows_sha256;
        assert_eq!(h(&drivers_hive()), h(&drivers_hive()));
        assert_ne!(h(&drivers_hive()), h(&new_hive()));
        // An empty package key: complete, no entries, no missing-key note.
        let n = drivers_bytes(&new_hive(), "n.hve", "02").unwrap();
        assert_eq!((n.state, n.packages_total), ("complete", 0));
        assert!(codes_of(&n.findings).is_empty());
        // Old layout has no driver keys: complete and said so.
        let o = drivers_bytes(&old_hive(), "o.hve", "03").unwrap();
        assert_eq!((o.state, o.layout, o.rows.len()), ("complete", "old", 0));
        assert_eq!(codes_of(&o.findings), ["no_driver_key"]);
        // Unknown layout: never complete. Not a hive: an error.
        let u = drivers_bytes(&hive(vec![]), "u.hve", "04").unwrap();
        assert_eq!(u.state, "incomplete");
        assert!(drivers_bytes(&[0u8; 8192], "x.bin", "05").is_err());
    }

    #[test]
    fn copy_on_disk_is_read_and_hashed() {
        let dir = std::env::temp_dir().join(format!("difiro-am01-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("Amcache.hve");
        std::fs::write(&p, new_hive()).unwrap();
        let ok = layout(&p);
        let gone = layout(&dir.join("none"));
        std::fs::remove_dir_all(&dir).unwrap();
        let ok = ok.unwrap();
        assert_eq!(ok.sha256, crate::hash(&new_hive()));
        assert_eq!(ok.layout, "new");
        assert!(matches!(gone, Err(Error::Io(_))));
    }

    fn qword(n: u64) -> Vec<u8> {
        n.to_le_bytes().to_vec()
    }
    /// One record of every kind with times: valid, zero, empty and invalid
    /// values, text dates without a zone, unix seconds and FILETIME.
    pub(crate) fn times_hive() -> Vec<u8> {
        let e = file_entry;
        hive(vec![
            k(
                "File",
                vec![k(
                    "{vol}",
                    vec![e(
                        "10000",
                        vec![
                            ("15", 1, sz(r"C:\Lab\tool.exe")),
                            ("f", 4, dword(1_600_000_000)),
                            ("11", 11, qword(132_000_000_000_000_000)),
                            ("12", 11, qword(0)),
                            ("17", 11, qword(132_000_000_000_000_000)),
                        ],
                    )],
                )],
            ),
            k(
                "Programs",
                vec![e(
                    "0000f4",
                    vec![("a", 4, dword(1_600_000_000)), ("b", 4, dword(0))],
                )],
            ),
            k(
                "InventoryApplication",
                vec![e(
                    "0000app",
                    vec![
                        ("Name", 1, sz("Lab App")),
                        ("InstallDate", 1, sz("04/12/2023 10:20:31")),
                        ("InstallDateMsi", 1, sz("")),
                        ("MsiInstallDate", 1, sz("53/16/2024")),
                    ],
                )],
            ),
            k(
                "InventoryApplicationFile",
                vec![e(
                    "a.exe|1",
                    vec![("LinkDate", 1, sz("13/45/2020 25:00:00"))],
                )],
            ),
            k(
                "InventoryDevicePnp",
                vec![e("dev1", vec![("DriverVerDate", 1, sz("06/21/2006"))])],
            ),
            k(
                "InventoryDriverBinary",
                vec![e(
                    "lab.sys|1",
                    vec![
                        ("DriverTimeStamp", 4, dword(1_600_000_000)),
                        ("DriverLastWriteTime", 1, sz("02/29/2024 01:02:03")),
                    ],
                )],
            ),
            k(
                "InventoryDriverPackage",
                vec![e(
                    "oem1.inf_amd64_aaa",
                    vec![("Inf", 1, sz("oem1.inf")), ("Date", 1, sz("2006-6-21"))],
                )],
            ),
        ])
    }

    fn tm<'a>(t: &'a Times, record: &str, value: &str) -> &'a TimeRow {
        t.rows
            .iter()
            .find(|r| r.record == record && r.value == value)
            .unwrap()
    }

    #[test]
    fn invalid_date_stays_raw_without_substitute() {
        let t = times_bytes(&times_hive(), "t.hve", "01").unwrap();
        assert_eq!((t.schema, t.state), (TIMES_SCHEMA, "complete"));
        assert_eq!(t.rule, TIME_RULE);
        let bad = tm(&t, "application", "MsiInstallDate");
        assert_eq!(
            (bad.state, bad.time.as_deref(), bad.raw.as_deref()),
            ("invalid", None, Some("53/16/2024"))
        );
        let link = tm(&t, "application_file", "LinkDate");
        assert_eq!(
            (link.state, link.time.is_none(), link.meaning),
            ("invalid", true, "build")
        );
        assert_eq!(link.raw.as_deref(), Some("13/45/2020 25:00:00"));
        let empty = tm(&t, "application", "InstallDateMsi");
        assert_eq!((empty.state, empty.time.as_deref()), ("empty", None));
        let zero = tm(&t, "old_file", "12");
        assert_eq!(
            (zero.state, zero.time.as_deref(), zero.raw.as_deref()),
            ("zero", None, Some("0"))
        );
        // The builder writes key times of zero: seven observation zeros.
        assert_eq!((t.invalid, t.zero, t.empty), (2, 9, 1));
        let f = t
            .findings
            .iter()
            .find(|f| f.code == "date_invalid")
            .unwrap();
        assert_eq!(f.kind, "anomaly");
        assert!(f.text.contains("with no substitute date"));
        // No row carries a date that was not read from the value.
        assert!(t.rows.iter().all(|r| r.time.is_some() == (r.state == "ok")));
    }

    #[test]
    fn install_write_build_and_observation_are_separate() {
        let t = times_bytes(&times_hive(), "t.hve", "01").unwrap();
        assert_eq!(t.records, 7);
        assert_eq!(
            (
                t.install,
                t.file_written,
                t.file_created,
                t.build,
                t.observation,
                t.unclear
            ),
            (3, 2, 1, 5, 7, 3)
        );
        assert_eq!((t.ok, t.zone_unspecified), (9, 4));
        assert_eq!(t.rows.len(), 21);
        // Text dates as written, without a zone.
        let i = tm(&t, "application", "InstallDate");
        assert_eq!(
            (i.meaning, i.time.as_deref(), i.zone),
            ("install", Some("2023-04-12T10:20:31"), "unspecified")
        );
        let w = tm(&t, "binary", "DriverLastWriteTime");
        assert_eq!(
            (w.meaning, w.time.as_deref()),
            ("file_written", Some("2024-02-29T01:02:03"))
        );
        let d = tm(&t, "device", "DriverVerDate");
        assert_eq!(d.time.as_deref(), Some("2006-06-21T00:00:00"));
        let p = tm(&t, "package", "Date");
        assert_eq!(
            (p.meaning, p.time.as_deref()),
            ("build", Some("2006-06-21T00:00:00"))
        );
        // Unix seconds and FILETIME in UTC.
        let s = tm(&t, "binary", "DriverTimeStamp");
        assert_eq!(
            (s.encoding, s.time.as_deref(), s.zone),
            ("unix", Some("2020-09-13T12:26:40.0000000Z"), "UTC")
        );
        let l = tm(&t, "old_file", "f");
        assert_eq!(
            (l.label, l.meaning, l.time.as_deref()),
            ("LinkDate", "build", Some("2020-09-13T12:26:40.0000000Z"))
        );
        assert_eq!(l.key, "{vol}\\10000");
        let m = tm(&t, "old_file", "11");
        assert_eq!(
            (m.meaning, m.time.as_deref()),
            ("file_written", Some("2019-04-17T18:40:00.0000000Z"))
        );
        assert_eq!(tm(&t, "old_file", "17").meaning, "unclear");
        assert_eq!(tm(&t, "old_program", "a").meaning, "unclear");
        // The full path (15) and other values are no times.
        assert!(!t.rows.iter().any(|r| r.value == "15" || r.value == "Inf"));
        // One observation row per record, from the key's last write.
        let obs: Vec<_> = t
            .rows
            .iter()
            .filter(|r| r.meaning == "observation")
            .collect();
        assert_eq!(obs.len(), 7);
        assert!(obs.iter().all(|r| r.value.is_empty()
            && r.encoding == "key"
            && (r.state, r.zone, r.raw.as_deref()) == ("zero", "none", Some("0"))));
        let c = codes_of(&t.findings);
        for code in [
            "time_kinds",
            "date_invalid",
            "zone_unspecified",
            "time_empty",
            "meaning_unclear",
        ] {
            assert!(c.contains(&code), "{code}: {c:?}");
        }
        let k = t.findings.iter().find(|f| f.code == "time_kinds").unwrap();
        assert!(k.text.contains("none is an execution"));
    }

    #[test]
    fn times_hash_and_other_layouts() {
        let h = |b: &[u8]| times_bytes(b, "t.hve", "01").unwrap().rows_sha256;
        assert_eq!(h(&times_hive()), h(&times_hive()));
        assert_ne!(h(&times_hive()), h(&new_hive()));
        // New layout without time values: observation rows only.
        let n = times_bytes(&new_hive(), "n.hve", "02").unwrap();
        // InventoryMiscellaneous* keys are not records with times here.
        assert_eq!((n.state, n.records, n.observation), ("complete", 3, 3));
        assert_eq!(n.rows.len(), 3);
        assert!(!codes_of(&n.findings).contains(&"date_invalid"));
        // Old layout.
        let o = times_bytes(&old_hive(), "o.hve", "03").unwrap();
        assert_eq!((o.state, o.layout, o.records), ("complete", "old", 2));
        // Known layout, no records: said so.
        let e = times_bytes(
            &hive(vec![k("InventoryApplication", vec![])]),
            "e.hve",
            "04",
        )
        .unwrap();
        assert_eq!((e.state, e.records), ("complete", 0));
        assert!(codes_of(&e.findings).contains(&"no_records"));
        // Unknown layout and not a hive.
        let u = times_bytes(&hive(vec![]), "u.hve", "05").unwrap();
        assert_eq!(u.state, "incomplete");
        assert!(times_bytes(&[0u8; 8192], "x.bin", "06").is_err());
    }

    /// Sets the last-write time of every allocated key cell.
    fn stamped(mut b: Vec<u8>, ft: u64) -> Vec<u8> {
        let mut i = 4096;
        while i + 16 <= b.len() {
            let size = i32::from_le_bytes(b[i..i + 4].try_into().unwrap());
            if &b[i..i + 4] == b"hbin" {
                i += 32;
                continue;
            }
            if size == 0 {
                break;
            }
            if size < 0 && &b[i + 4..i + 6] == b"nk" {
                b[i + 8..i + 16].copy_from_slice(&ft.to_le_bytes());
            }
            i += size.unsigned_abs() as usize;
        }
        b
    }

    #[test]
    fn observation_is_the_key_last_write_in_utc() {
        let b = stamped(times_hive(), 132_000_000_000_000_000);
        let t = times_bytes(&b, "t.hve", "01").unwrap();
        assert_eq!(t.state, "complete", "{:?}", t.findings);
        let obs: Vec<_> = t
            .rows
            .iter()
            .filter(|r| r.meaning == "observation")
            .collect();
        assert_eq!(obs.len(), 7);
        for r in obs {
            assert_eq!(
                (r.state, r.time.as_deref(), r.zone),
                ("ok", Some("2019-04-17T18:40:00.0000000Z"), "UTC")
            );
        }
        assert_eq!((t.ok, t.zero), (16, 2));
        // The key time changes the row hash; the value times do not move.
        let plain = times_bytes(&times_hive(), "t.hve", "01").unwrap();
        assert_ne!(t.rows_sha256, plain.rows_sha256);
        assert_eq!(
            tm(&t, "application", "InstallDate").time,
            tm(&plain, "application", "InstallDate").time
        );
    }

    #[test]
    fn text_dates_are_checked_against_the_calendar() {
        assert_eq!(
            text_date("02/29/2024").as_deref(),
            Some("2024-02-29T00:00:00")
        );
        assert_eq!(
            text_date("2000-2-29 23:59:59").as_deref(),
            Some("2000-02-29T23:59:59")
        );
        for bad in [
            "02/29/2023",
            "02/29/1900",
            "13/01/2024",
            "04/31/2024",
            "1/1/24",
            "01/01/2024 1:00:00 PM",
            "01/01/2024 24:00:00",
            "01/01/2024 10:60:00",
            "01/01/2024  10:00:00",
            "0000-01-01",
            "2024-01-01T10:00:00",
            "x",
            "",
        ] {
            assert_eq!(text_date(bad), None, "{bad}");
        }
        assert_eq!(time_value("old_file", "0f").map(|t| t.0), Some("LinkDate"));
        assert_eq!(time_value("old_file", "15"), None);
        assert_eq!(
            time_value("application", "installdate").map(|t| t.1),
            Some("install")
        );
        assert_eq!(time_value("device", "Date"), None);
    }
}
