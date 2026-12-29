//! DI-006bo. DFRN0011. Shell extensions registered in an offline copy of a registry hive.
//! An identifier gets a name only from its own CLSID key in the same copy. Nothing else names
//! it: an identifier without that key stays unknown, also when the Approved list describes it.
//! A registration is a setting. It is not evidence that the extension was ever loaded.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

pub const SHELLEX: &str = "run-shellex-lab-v1";
/// The source does not belong to this kind of hive copy. Not a Win32 code.
pub const OUT: u32 = 0xDF1F_0004;
pub const SOFTWARE: u32 = 1;
pub const USER_CLASSES: u32 = 2;
pub const MAX_REGISTRATIONS: usize = 8_192;
/// Key path of a registration, in UTF-16 units.
pub const MAX_PLACE: usize = 2_048;
/// Registry limit of a value name, in UTF-16 units. Key names are shorter.
pub const MAX_ENTRY: usize = 16_383;
/// DiFiro limit of one text value, in bytes.
pub const MAX_VALUE: usize = 64 << 10;

const START: usize = 112;
const REGISTRATION: usize = 36;
const COMPONENT: usize = 72;
/// The manifest limit is 16 KiB. Rows beyond the budget stay in source.bin.
const PREVIEW_BYTES: usize = 9 << 10;
const NOTE_BYTES: usize = 2 << 10;
/// Rows per group: DLL outside Windows, unknown identifier, gap, DLL without a directory, rest.
const QUOTAS: [usize; 5] = [12, 8, 4, 4, 24];
const MAX_PREVIEW: usize = 24;
const MAX_NOTES: usize = 8;
const NAME_PREVIEW: usize = 48;
const PATH_PREVIEW: usize = 64;
pub(super) const LOCATION: &str = "DFRN0011 · source.bin · FILETIME at 8 and 16, copy kind +24, results of seven sections from +28, REGF write counters +56 and +60, copy size +64, copy SHA-256 +72, registrations +104, identifiers +108. From 112, a registration: source +0, view +4, key write FILETIME +8, result +16, type +20, location characters +24, entry characters +28, value bytes +32, UTF-16LE texts +36. After registrations, an identifier: 16 GUID bytes in stored order, then the 64-bit and 32-bit views of 28 bytes each (CLSID key result, name result and type, InprocServer32 path result and type, name bytes, path bytes), UTF-16LE texts from +72.";
const SECTIONS: [&str; 7] = [
    "Approved list 64-bit",
    "Approved list 32-bit",
    "icon overlays 64-bit",
    "icon overlays 32-bit",
    "classes and shellex keys",
    "CLSID 64-bit",
    "CLSID 32-bit",
];
const APPROVED: u32 = 1;
const OVERLAY: u32 = 2;
const SINGLE: u32 = 3;
const CONTAINER: u32 = 4;
const UNREAD: u32 = 5;
pub(crate) struct ShellExtensions;

pub type Guid = [u8; 16];

/// `{8-4-4-4-12}` in hexadecimal and nothing else. One closing NUL is allowed.
pub fn guid(units: &[u16]) -> Option<Guid> {
    let units = units.strip_suffix(&[0]).unwrap_or(units);
    if units.len() != 38 || units[0] != u16::from(b'{') || units[37] != u16::from(b'}') {
        return None;
    }
    let (mut out, mut digits) = ([0u8; 16], 0);
    for (i, u) in units[1..37].iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if *u != u16::from(b'-') {
                return None;
            }
            continue;
        }
        let digit = char::from_u32(u32::from(*u))?.to_digit(16)? as u8;
        out[digits / 2] = out[digits / 2] << 4 | digit;
        digits += 1;
    }
    Some(out)
}
/// Identifiers of one registration, from the value and from the name. A source that keeps the
/// identifier in one place only never borrows it from the other one.
pub fn identifiers(source: u32, entry: &[u16], value: Option<&[u16]>) -> [Option<Guid>; 2] {
    let value = value.and_then(guid);
    match source {
        APPROVED => [None, guid(entry)],
        OVERLAY | SINGLE => [value, None],
        CONTAINER => [value, guid(entry).filter(|g| Some(*g) != value)],
        _ => [None, None],
    }
}
fn printed(g: &Guid) -> String {
    let mut out = String::from("{");
    for (i, b) in g.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push_str(&format!("{b:02X}"));
    }
    out + "}"
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Survey {
    #[serde(deserialize_with = "object")]
    interval: crate::clock::Interval,
    #[serde(deserialize_with = "object")]
    copy: HiveCopy,
    sections: Vec<Section>,
    registrations: usize,
    approved: usize,
    overlays: usize,
    handlers: usize,
    without_identifier: usize,
    identifiers: usize,
    named: usize,
    unnamed: usize,
    unknown: usize,
    outside_windows: usize,
    without_directory: usize,
    gaps: usize,
    shown: Vec<Row>,
    notes: Vec<NoteRow>,
}
/// The hive file that was read. DiFiro keeps its size and digest, not the file.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HiveCopy {
    kind: String,
    size: u64,
    sha256: String,
    sequence: [u32; 2],
}
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Section(#[serde(deserialize_with = "object")] Outcome);
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Outcome {
    name: String,
    code: u32,
    result: String,
    gap: bool,
}
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Row(#[serde(deserialize_with = "object")] Link);
/// One identifier with what its own CLSID key says.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Link {
    offset: usize,
    record_sha256: String,
    id: String,
    state: String,
    views: Vec<ViewRow>,
    /// Text of the Approved list. Never used as the name.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    approved: Option<String>,
    registrations: usize,
    place: String,
    marked: bool,
    shortened: bool,
    gap: bool,
}
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct ViewRow(#[serde(deserialize_with = "object")] Seen);
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Seen {
    bits: u32,
    name: String,
    name_state: String,
    dll: String,
    dll_state: String,
}
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct NoteRow(#[serde(deserialize_with = "object")] Note);
/// A registration that does not lead to exactly one identifier.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Note {
    offset: usize,
    record_sha256: String,
    place: String,
    reason: String,
    written_utc: String,
    gap: bool,
}
pub(super) fn read<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Box<Survey>>, D::Error> {
    object(d).map(Some)
}

impl Link {
    fn column(&self, f: fn(&Seen) -> (&str, &str)) -> String {
        let all: Vec<String> = self
            .views
            .iter()
            .map(|ViewRow(v)| {
                let (text, state) = f(v);
                if state == "text" {
                    format!("{} bit · {text}", v.bits)
                } else {
                    format!("{} bit · {state}", v.bits)
                }
            })
            .collect();
        if all.is_empty() {
            "—".into()
        } else {
            all.join(" | ")
        }
    }
    fn names(&self) -> String {
        self.column(|v| (&v.name, &v.name_state))
    }
    fn dlls(&self) -> String {
        self.column(|v| (&v.dll, &v.dll_state))
    }
    fn flags(&self) -> String {
        let mut out = String::new();
        for (on, text) in [
            (self.marked, " · marked characters"),
            (self.shortened, " · shortened preview"),
            (self.gap, " · gap"),
        ] {
            if on {
                out.push_str(text);
            }
        }
        out
    }
}
impl Survey {
    pub(super) fn heading(&self) -> String {
        format!(
            "Shell extensions · {} identifiers in {} registrations. Source · {}. Synthetic sample. Registration is not proof of loading. With a name from the CLSID key {} · CLSID key without a name {} · unknown in this copy {}. Registrations from the Approved list {} · icon overlays {} · shellex keys {} · without identifier {}. With a DLL outside the Windows folder {} · with a DLL without a folder {}. Gaps · {}. Preview {} of {}, the rest in source.bin.",
            self.identifiers,
            self.registrations,
            self.copy.kind,
            self.named,
            self.unnamed,
            self.unknown,
            self.approved,
            self.overlays,
            self.handlers,
            self.without_identifier,
            self.outside_windows,
            self.without_directory,
            self.gaps,
            self.shown.len(),
            self.identifiers
        )
    }
    pub(super) fn summary(&self) -> String {
        let c = &self.copy;
        let mut out = format!(
            "\nRegistry copy · {} B · SHA-256 {} · write counters {} and {}{}",
            c.size,
            c.sha256,
            c.sequence[0],
            c.sequence[1],
            if c.sequence[0] == c.sequence[1] {
                ""
            } else {
                " · differ, changes from transaction logs are missing · gap"
            }
        );
        for Section(s) in &self.sections {
            out.push_str(&format!("\n{} · {}", s.name, s.result));
        }
        for Row(l) in &self.shown {
            out.push_str(&format!(
                "\n{} · {} · name {} · DLL {} · description from Approved list {} · registrations {} · {}{} · byte {}",
                l.id,
                l.state,
                l.names(),
                l.dlls(),
                l.approved.as_deref().unwrap_or("—"),
                l.registrations,
                l.place,
                l.flags(),
                l.offset
            ));
        }
        for NoteRow(n) in &self.notes {
            out.push_str(&format!(
                "\nRegistration · {} · {} · key written {} · byte {}",
                n.place, n.reason, n.written_utc, n.offset
            ));
        }
        out
    }
    pub(super) fn html(&self) -> String {
        use crate::report::escape;
        let mut out = String::from(
            "<table><thead><tr><th>Byte</th><th>Identifier</th><th>State</th><th>Name from CLSID key</th><th>DLL from InprocServer32</th><th>Description from Approved list</th><th>Registrations</th><th>First location</th><th>Gap</th><th>Record SHA-256</th></tr></thead><tbody>",
        );
        for Row(l) in &self.shown {
            out.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                l.offset,
                escape(&l.id),
                escape(&l.state),
                escape(&l.names()),
                escape(&l.dlls()),
                escape(l.approved.as_deref().unwrap_or("—")),
                l.registrations,
                escape(&l.place),
                if l.gap { "yes" } else { "no" },
                escape(&l.record_sha256)
            ));
        }
        out.push_str("</tbody></table>");
        if !self.notes.is_empty() {
            out.push_str("<p>Registrations that do not point to a single identifier</p><table><thead><tr><th>Byte</th><th>Location</th><th>Reason</th><th>Key written UTC</th><th>Gap</th><th>Record SHA-256</th></tr></thead><tbody>");
            for NoteRow(n) in &self.notes {
                out.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    n.offset,
                    escape(&n.place),
                    escape(&n.reason),
                    escape(&n.written_utc),
                    if n.gap { "yes" } else { "no" },
                    escape(&n.record_sha256)
                ));
            }
            out.push_str("</tbody></table>");
        }
        out
    }
}

impl Module for ShellExtensions {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: SHELLEX,
            name: "Windows Autostart · shell extensions from a registry copy in the lab",
            format: "DFRN0011",
            structure: "run_list_v11",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }
    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name)
                && (START..=wide::MAX_FRAME).contains(&p.size),
            "Invalid shell extension read plan",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.ok_or_else(|| Error::Invalid("Shell extension read missing".into()))?;
        ensure(
            raw.len() == p.size,
            "Shell extension read size does not match the plan",
        )?;
        parse(raw).map(Inspection::Run)
    }
}

/// Reads the frame forward. No field is used before its bytes are checked.
struct Cursor<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(size).filter(|e| *e <= self.raw.len());
        let end = end.ok_or_else(|| Error::Invalid("Truncated shell extension read".into()))?;
        let out = &self.raw[self.at..end];
        self.at = end;
        Ok(out)
    }
    fn units(&mut self, count: usize) -> Result<Vec<u16>> {
        Ok(units(self.take(2 * count)?))
    }
}
fn units(raw: &[u8]) -> Vec<u16> {
    let pairs = raw.as_chunks::<2>().0.iter().copied();
    pairs.map(u16::from_le_bytes).collect()
}

/// Outcome of reading one text value.
struct Text {
    code: u32,
    kind: u32,
    raw: Vec<u8>,
}
impl Text {
    fn new(code: u32, kind: u32, raw: &[u8]) -> Result<Self> {
        ensure(
            raw.len() <= MAX_VALUE
                && (code == 0 || kind == 0)
                && (raw.is_empty() || code == 0 && matches!(kind, 1 | 2)),
            "Inconsistent shell extension value",
        )?;
        Ok(Self {
            code,
            kind,
            raw: raw.to_vec(),
        })
    }
    /// The whole text without one closing NUL. Nothing for other types and failed reads.
    fn units(&self) -> Option<Vec<u16>> {
        (self.code == 0 && matches!(self.kind, 1 | 2) && self.raw.len().is_multiple_of(2)).then(
            || {
                let mut all = units(&self.raw);
                if all.last() == Some(&0) {
                    all.pop();
                }
                all
            },
        )
    }
    fn state(&self) -> String {
        match (self.code, self.kind) {
            (0, 1 | 2) if !self.raw.len().is_multiple_of(2) => {
                "text with an odd number of bytes".into()
            }
            (0, 1 | 2) if self.units().is_some_and(|u| u.is_empty()) => "empty text".into(),
            (0, 1 | 2) => "text".into(),
            (0, t) => format!("other type, {}, content not saved", wide::type_name(t)),
            (2, _) => "no value".into(),
            (wide::LIMIT, _) => "value over the DiFiro limit".into(),
            (c, _) => format!("not read, code {c}"),
        }
    }
    /// The value exists, but this reading does not show its content.
    fn gap(&self) -> bool {
        !matches!(self.code, 0 | 2)
            || self.code == 0 && (!matches!(self.kind, 1 | 2) || !self.raw.len().is_multiple_of(2))
    }
}

struct Registration {
    offset: usize,
    sha256: String,
    source: u32,
    view: u32,
    written: u64,
    place: Vec<u16>,
    entry: Vec<u16>,
    value: Text,
    ids: [Option<Guid>; 2],
}
impl Registration {
    fn location(&self, limit: usize) -> wide::Shown {
        let mut all: Vec<(String, bool)> = match self.source {
            APPROVED | OVERLAY => SECTIONS
                [(self.source as usize - 1) * 2 + usize::from(self.view == 32)]
            .chars()
            .map(|c| (c.to_string(), false))
            .collect(),
            _ => wide::pieces(&self.place),
        };
        if self.source != UNREAD {
            all.push(("\\".into(), false));
            all.extend(wide::pieces(&self.entry));
        }
        wide::show(&all, limit)
    }
    /// Why this registration does not lead to exactly one identifier.
    fn reason(&self) -> Option<String> {
        if self.source == UNREAD {
            return Some(format!("key not read, code {}", self.value.code));
        }
        match self.ids {
            [Some(a), Some(b)] => Some(format!(
                "value points to {}, key name {}, no choice was made",
                printed(&a),
                printed(&b)
            )),
            [None, None] => Some(match self.source {
                APPROVED => "value name is not an identifier".into(),
                _ if self.value.state() == "text" => "value is not an identifier".into(),
                _ => format!("without identifier, {}", self.value.state()),
            }),
            _ => None,
        }
    }
    fn gap(&self) -> bool {
        self.source == UNREAD || self.value.gap() || matches!(self.ids, [Some(_), Some(_)])
    }
}
/// One identifier in one registry view.
struct View {
    bits: u32,
    key: u32,
    name: Text,
    dll: Text,
}
impl View {
    fn gap(&self) -> bool {
        !matches!(self.key, 0 | 2) || self.key == 0 && (self.name.gap() || self.dll.gap())
    }
    fn named(&self) -> bool {
        self.name.state() == "text"
    }
}
struct Component {
    offset: usize,
    sha256: String,
    id: Guid,
    views: [View; 2],
}
#[derive(Clone, Copy, PartialEq)]
enum Dll {
    Windows,
    Outside,
    Bare,
}
/// A text check for the order of rows, not a verdict. No path is opened or resolved.
fn dll(path: &[u16]) -> Dll {
    let quote = u16::from(b'"');
    let path = path.strip_prefix(&[quote]).unwrap_or(path);
    let separator = |u: &u16| *u == u16::from(b'\\') || *u == u16::from(b'/');
    if !path.iter().any(separator) {
        Dll::Bare
    } else if super::services::in_windows(path) {
        Dll::Windows
    } else {
        Dll::Outside
    }
}
impl Component {
    fn gap(&self) -> bool {
        self.views.iter().any(View::gap)
    }
    /// Both views answered that the key does not exist. Only then the identifier is unknown.
    fn unknown(&self) -> bool {
        self.views.iter().all(|v| v.key == 2)
    }
    fn named(&self) -> bool {
        self.views.iter().any(View::named)
    }
    fn unnamed(&self) -> bool {
        !self.named() && self.views.iter().any(|v| v.key == 0)
    }
    fn has(&self, kind: Dll) -> bool {
        self.views.iter().any(|v| {
            v.dll
                .units()
                .is_some_and(|u| !u.is_empty() && dll(&u) == kind)
        })
    }
    fn group(&self) -> usize {
        if self.has(Dll::Outside) {
            0
        } else if self.unknown() {
            1
        } else if self.gap() {
            2
        } else if self.has(Dll::Bare) {
            3
        } else {
            4
        }
    }
    fn state(&self) -> &'static str {
        if self.unknown() {
            "unknown in this copy, no name assigned"
        } else if self.named() {
            "name from the CLSID key"
        } else if self.unnamed() {
            "CLSID key without a name"
        } else {
            "CLSID key not read"
        }
    }
}

fn link(c: &Component, uses: &[&Registration]) -> Link {
    let (mut marked, mut shortened) = (false, false);
    let mut text = |t: &[u16], limit: usize| {
        let shown = wide::show(&wide::pieces(t), limit);
        marked |= shown.marked;
        shortened |= shown.shortened;
        shown.text
    };
    let mut views = Vec::new();
    for v in c.views.iter().filter(|v| v.key != 2) {
        let failed = (v.key != 0).then(|| format!("key not read, code {}", v.key));
        let state = |t: &Text| failed.clone().unwrap_or_else(|| t.state());
        views.push(ViewRow(Seen {
            bits: v.bits,
            name: text(&v.name.units().unwrap_or_default(), NAME_PREVIEW),
            name_state: state(&v.name),
            dll: text(&v.dll.units().unwrap_or_default(), PATH_PREVIEW),
            dll_state: state(&v.dll),
        }));
    }
    let approved = uses
        .iter()
        .find(|r| r.source == APPROVED)
        .map(|r| match r.value.units() {
            Some(u) if !u.is_empty() => text(&u, NAME_PREVIEW),
            _ => r.value.state(),
        });
    let place = uses
        .iter()
        .find(|r| r.source != APPROVED)
        .or(uses.first())
        .map(|r| r.location(PATH_PREVIEW));
    if let Some(p) = &place {
        marked |= p.marked;
        shortened |= p.shortened;
    }
    Link {
        offset: c.offset,
        record_sha256: c.sha256.clone(),
        id: printed(&c.id),
        state: c.state().into(),
        views,
        approved,
        registrations: uses.len(),
        place: place.map(|p| p.text).unwrap_or_default(),
        marked,
        shortened,
        gap: c.gap(),
    }
}

fn registration(c: &mut Cursor, kind: u32) -> Result<Registration> {
    let offset = c.at;
    let head = c.take(REGISTRATION)?;
    let word = |i: usize| wide::word(head, i);
    let (source, view) = (word(0), word(4));
    let written = u64::from_le_bytes(head[8..16].try_into().expect("FILETIME"));
    let sizes = [24, 28, 32].map(|i| word(i) as usize);
    ensure(
        sizes[0] <= MAX_PLACE && sizes[1] <= MAX_ENTRY && sizes[2] <= MAX_VALUE,
        "Shell extension text over the limit",
    )?;
    let (place, entry) = (c.units(sizes[0])?, c.units(sizes[1])?);
    let value = Text::new(word(16), word(20), c.take(sizes[2])?)?;
    let listed = kind == SOFTWARE && matches!(view, 32 | 64) && place.is_empty();
    let key = !entry.is_empty() && !entry.contains(&u16::from(b'\\'));
    ensure(
        match source {
            // An enumerated value exists, so it cannot be missing. Its name can be empty.
            APPROVED => listed && value.code != 2,
            OVERLAY => listed && key,
            SINGLE | CONTAINER => !place.is_empty() && key,
            UNREAD => !place.is_empty() && entry.is_empty() && !matches!(value.code, 0 | 2),
            _ => false,
        } && matches!(view, 0 | 32 | 64),
        "Unknown shell extension registration source",
    )?;
    let ids = identifiers(source, &entry, value.units().as_deref());
    Ok(Registration {
        offset,
        sha256: crate::hash(&c.raw[offset..c.at]),
        source,
        view,
        written,
        place,
        entry,
        value,
        ids,
    })
}
fn component(c: &mut Cursor) -> Result<Component> {
    let offset = c.at;
    let head = c.take(COMPONENT)?;
    let word = |i: usize| wide::word(head, i);
    let mut view = |at: usize, bits: u32| -> Result<View> {
        let sizes = [word(at + 20) as usize, word(at + 24) as usize];
        ensure(
            sizes.iter().all(|s| *s <= MAX_VALUE),
            "CLSID key text over the limit",
        )?;
        let out = View {
            bits,
            key: word(at),
            name: Text::new(word(at + 4), word(at + 8), c.take(sizes[0])?)?,
            dll: Text::new(word(at + 12), word(at + 16), c.take(sizes[1])?)?,
        };
        // A key that was not opened cannot have values.
        ensure(
            out.key == 0 || [&out.name, &out.dll].iter().all(|t| t.code == out.key),
            "Values without an open CLSID key",
        )?;
        Ok(out)
    };
    let views = [view(16, 64)?, view(44, 32)?];
    Ok(Component {
        offset,
        sha256: crate::hash(&c.raw[offset..c.at]),
        id: head[..16].try_into().expect("GUID"),
        views,
    })
}
fn section(kind: u32, i: usize, code: u32) -> Result<Outcome> {
    // Every Windows copy of SOFTWARE has the 64-bit lists and classes.
    let expected = kind == SOFTWARE && matches!(i, 0 | 2 | 4 | 5) || kind == USER_CLASSES && i == 4;
    ensure(
        (code == OUT) == (kind == USER_CLASSES && i < 4),
        "Section does not match the registry copy kind",
    )?;
    let (result, gap) = match code {
        0 => ("read to the end".to_string(), false),
        2 if expected => ("missing key that should exist · gap".into(), true),
        2 => ("key not found".into(), false),
        OUT => ("outside the scope of this copy".into(), false),
        wide::LIMIT => ("DiFiro limit, incomplete read · gap".into(), true),
        c => (format!("incomplete read, code {c} · gap"), true),
    };
    Ok(Outcome {
        name: SECTIONS[i].into(),
        code,
        result,
        gap,
    })
}
fn written(ticks: u64) -> String {
    if ticks == 0 {
        "not read".into()
    } else {
        crate::clock::utc(ticks).unwrap_or_else(|_| format!("out of range, {ticks}"))
    }
}

pub(super) fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        (START..=wide::MAX_FRAME).contains(&raw.len()) && raw.starts_with(b"DFRN0011"),
        "Invalid shell extension frame",
    )?;
    let interval = crate::clock::interval(&raw[8..24], "win32_lab_unconfirmed")?;
    let word = |i: usize| wide::word(raw, i);
    let kind = word(24);
    let label = match kind {
        SOFTWARE => "copy of the HKLM\\SOFTWARE hive",
        USER_CLASSES => "copy of the user classes, HKCU\\Software\\Classes",
        _ => return Err(Error::Invalid("Unknown registry copy kind".into())),
    };
    let codes: [u32; 7] = std::array::from_fn(|i| word(28 + 4 * i));
    let sections = (0..7)
        .map(|i| section(kind, i, codes[i]).map(Section))
        .collect::<Result<Vec<_>>>()?;
    let size = u64::from_le_bytes(raw[64..72].try_into().expect("QWORD"));
    let counts = [word(104) as usize, word(108) as usize];
    // A hive has a 4 KiB header and at least one 4 KiB bin.
    ensure(
        size >= 8 << 10 && counts[0] <= MAX_REGISTRATIONS && counts[1] <= 2 * counts[0],
        "Inconsistent shell extension header",
    )?;
    let mut c = Cursor { raw, at: START };
    let mut all = Vec::with_capacity(counts[0]);
    let mut seen = BTreeSet::new();
    for _ in 0..counts[0] {
        let r = registration(&mut c, kind)?;
        let section = match r.source {
            APPROVED => usize::from(r.view == 32),
            OVERLAY => 2 + usize::from(r.view == 32),
            _ => 4,
        };
        ensure(codes[section] != 2, "Registration from a missing key")?;
        ensure(
            seen.insert((r.source, r.view, r.place.clone(), r.entry.clone())),
            "Repeated shell extension registration",
        )?;
        all.push(r);
    }
    let mut components: Vec<Component> = Vec::with_capacity(counts[1]);
    for _ in 0..counts[1] {
        let one = component(&mut c)?;
        ensure(
            components.last().is_none_or(|last| last.id < one.id),
            "Identifiers out of order",
        )?;
        for (v, code) in one.views.iter().zip(&codes[5..]) {
            // Without the CLSID section nothing can be said about its keys.
            ensure(
                *code == 0 || v.key == *code,
                "CLSID key from an unread section",
            )?;
        }
        components.push(one);
    }
    ensure(c.at == raw.len(), "Extra shell extension data")?;
    let mut uses: BTreeMap<Guid, Vec<&Registration>> = BTreeMap::new();
    for r in &all {
        for id in r.ids.iter().flatten() {
            uses.entry(*id).or_default().push(r);
        }
    }
    ensure(
        uses.keys().copied().eq(components.iter().map(|c| c.id)),
        "Identifiers do not match registrations",
    )?;

    let sequence = [word(56), word(60)];
    let count = |f: fn(&Component) -> bool| components.iter().filter(|c| f(c)).count();
    let from = |f: fn(u32) -> bool| all.iter().filter(|r| f(r.source)).count();
    let mut survey = Survey {
        interval,
        copy: HiveCopy {
            kind: label.into(),
            size,
            sha256: raw[72..104].iter().map(|b| format!("{b:02x}")).collect(),
            sequence,
        },
        gaps: sections.iter().filter(|s| s.0.gap).count()
            + usize::from(sequence[0] != sequence[1])
            + all.iter().filter(|r| r.gap()).count()
            + count(Component::gap),
        sections,
        registrations: all.len(),
        approved: from(|s| s == APPROVED),
        overlays: from(|s| s == OVERLAY),
        handlers: from(|s| matches!(s, SINGLE | CONTAINER)),
        without_identifier: all
            .iter()
            .filter(|r| r.source != UNREAD && r.ids == [None, None])
            .count(),
        identifiers: components.len(),
        named: count(Component::named),
        unnamed: count(Component::unnamed),
        unknown: count(Component::unknown),
        outside_windows: count(|c| c.has(Dll::Outside)),
        without_directory: count(|c| c.has(Dll::Bare)),
        shown: Vec::new(),
        notes: Vec::new(),
    };
    let mut used = 0;
    'groups: for (group, quota) in QUOTAS.into_iter().enumerate() {
        for c in components.iter().filter(|c| c.group() == group).take(quota) {
            let row = Row(link(c, &uses[&c.id]));
            used += serde_json::to_vec(&row)?.len();
            if used > PREVIEW_BYTES || survey.shown.len() == MAX_PREVIEW {
                break 'groups;
            }
            survey.shown.push(row);
        }
    }
    // Gaps first, then the order of the frame.
    let mut notes: Vec<(&Registration, String)> = all
        .iter()
        .filter_map(|r| r.reason().map(|why| (r, why)))
        .collect();
    notes.sort_by_key(|(r, _)| !r.gap());
    used = 0;
    for (r, reason) in notes.into_iter().take(MAX_NOTES) {
        let row = NoteRow(Note {
            offset: r.offset,
            record_sha256: r.sha256.clone(),
            place: r.location(PATH_PREVIEW).text,
            reason,
            written_utc: written(r.written),
            gap: r.gap(),
        });
        used += serde_json::to_vec(&row)?.len();
        if used > NOTE_BYTES {
            break;
        }
        survey.notes.push(row);
    }
    Ok(Snapshot {
        schema: "difiro.run_list/11".into(),
        source_kind: "synthetic_unconfirmed".into(),
        records: Vec::new(),
        machine: None,
        profiles: None,
        startup: None,
        tasks: None,
        services: None,
        shellex: Some(Box::new(survey)),
        publisher: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KNOWN: &str = "{0A000000-D1F1-4000-8000-000000000001}";
    const UNKNOWN: &str = "{0B000000-D1F1-4000-8000-000000000002}";
    const OTHER: &str = "{0C000000-D1F1-4000-8000-000000000003}";

    #[derive(Clone)]
    struct R {
        source: u32,
        view: u32,
        code: u32,
        kind: u32,
        place: String,
        entry: String,
        value: Vec<u8>,
    }
    #[derive(Clone)]
    struct T(u32, u32, Vec<u8>);
    #[derive(Clone)]
    struct C(&'static str, [(u32, T, T); 2]);

    fn wide_bytes(t: &str) -> Vec<u8> {
        t.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
    fn text(t: &str) -> T {
        T(0, 1, wide_bytes(t))
    }
    fn absent() -> (u32, T, T) {
        (2, T(2, 0, vec![]), T(2, 0, vec![]))
    }
    fn reg(source: u32, view: u32, place: &str, entry: &str, value: &str) -> R {
        R {
            source,
            view,
            code: 0,
            kind: 1,
            place: place.into(),
            entry: entry.into(),
            value: wide_bytes(value),
        }
    }
    fn head(codes: [u32; 7], kind: u32) -> Vec<u8> {
        let mut raw = b"DFRN0011".to_vec();
        raw.extend(130_000_000_000_000_000u64.to_le_bytes());
        raw.extend(130_000_000_000_010_000u64.to_le_bytes());
        raw.extend(kind.to_le_bytes());
        raw.extend(codes.iter().flat_map(|c| c.to_le_bytes()));
        raw.extend([7u32, 7].iter().flat_map(|c| c.to_le_bytes()));
        raw.extend(81_920u64.to_le_bytes());
        raw.extend([0xAB; 32]);
        raw
    }
    fn frame(codes: [u32; 7], kind: u32, regs: &[R], comps: &[C]) -> Vec<u8> {
        let mut raw = head(codes, kind);
        raw.extend((regs.len() as u32).to_le_bytes());
        raw.extend((comps.len() as u32).to_le_bytes());
        let words = |raw: &mut Vec<u8>, all: &[u32]| {
            raw.extend(all.iter().flat_map(|v| v.to_le_bytes()));
        };
        for r in regs {
            words(&mut raw, &[r.source, r.view]);
            raw.extend(129_000_000_000_000_000u64.to_le_bytes());
            let n = |t: &str| t.encode_utf16().count() as u32;
            words(
                &mut raw,
                &[
                    r.code,
                    r.kind,
                    n(&r.place),
                    n(&r.entry),
                    r.value.len() as u32,
                ],
            );
            raw.extend(wide_bytes(&r.place));
            raw.extend(wide_bytes(&r.entry));
            raw.extend(&r.value);
        }
        for C(id, views) in comps {
            let id: Vec<u16> = id.encode_utf16().collect();
            raw.extend(guid(&id).unwrap());
            for (key, name, dll) in views {
                words(
                    &mut raw,
                    &[
                        *key,
                        name.0,
                        name.1,
                        dll.0,
                        dll.1,
                        name.2.len() as u32,
                        dll.2.len() as u32,
                    ],
                );
            }
            for (_, name, dll) in views {
                raw.extend(&name.2);
                raw.extend(&dll.2);
            }
        }
        raw
    }
    fn lab() -> (Vec<R>, Vec<C>) {
        let place = r"DiFiroLab.Test\shellex\ContextMenuHandlers";
        let regs = vec![
            reg(APPROVED, 64, "", UNKNOWN, "Opis z listy"),
            reg(APPROVED, 64, "", KNOWN, "Opis znanego"),
            reg(OVERLAY, 64, "", "   Nakładka", KNOWN),
            reg(CONTAINER, 0, place, "Łódź", UNKNOWN),
            reg(CONTAINER, 0, place, OTHER, "opis zamiast identyfikatora"),
            R {
                code: 2,
                kind: 0,
                ..reg(
                    SINGLE,
                    0,
                    r"DiFiroLab.Test\shellex",
                    "MayChangeDefaultMenu",
                    "",
                )
            },
        ];
        let comps = vec![
            C(
                KNOWN,
                [
                    (0, text("Atlas"), text(r"C:\Lab\atlas.dll")),
                    (0, text("Atlas 32"), text(r"C:\Windows\SysWOW64\a.dll")),
                ],
            ),
            C(UNKNOWN, [absent(), absent()]),
            C(OTHER, [(0, T(2, 0, vec![]), text("shell32.dll")), absent()]),
        ];
        (regs, comps)
    }
    fn build(regs: &[R], comps: &[C]) -> Vec<u8> {
        frame([0; 7], SOFTWARE, regs, comps)
    }
    fn survey(raw: &[u8]) -> Box<Survey> {
        parse(raw).unwrap().shellex.unwrap()
    }

    #[test]
    fn unknown_identifier_never_gets_a_name() {
        let (regs, comps) = lab();
        let raw = build(&regs, &comps);
        let snap = parse(&raw).unwrap();
        let s = snap.shellex.as_ref().unwrap();
        assert_eq!((s.registrations, s.identifiers, s.gaps), (6, 3, 0));
        assert_eq!((s.named, s.unnamed, s.unknown), (1, 1, 1));
        assert_eq!((s.approved, s.overlays, s.handlers), (2, 1, 3));
        assert_eq!(
            (s.without_identifier, s.outside_windows, s.without_directory),
            (1, 1, 1)
        );
        let l = &s.shown.iter().find(|r| r.0.id == UNKNOWN).unwrap().0;
        assert_eq!(l.state, "unknown in this copy, no name assigned");
        // The Approved description is shown, but as a description.
        assert!(l.views.is_empty() && l.names() == "—");
        assert_eq!(l.approved.as_deref(), Some("Opis z listy"));
        assert_eq!((l.registrations, l.gap), (2, false));
        assert_eq!(l.place, r"DiFiroLab.Test\shellex\ContextMenuHandlers\Łódź");
        let l = &s.shown.iter().find(|r| r.0.id == KNOWN).unwrap().0;
        assert_eq!(l.names(), "64 bit · Atlas | 32 bit · Atlas 32");
        assert_eq!(l.place, r"icon overlays 64-bit\   Nakładka");
        // The default value is not an identifier here, the key name is.
        let l = &s.shown.iter().find(|r| r.0.id == OTHER).unwrap().0;
        assert_eq!(l.state, "CLSID key without a name");
        assert_eq!(l.names(), "64 bit · no value");
        assert_eq!(s.notes[0].0.reason, "without identifier, no value");
        for Row(l) in &s.shown {
            assert!(
                l.record_sha256.len() == 64
                    && raw[l.offset..]
                        .starts_with(&guid(&l.id.encode_utf16().collect::<Vec<_>>()).unwrap())
            );
        }
        assert!(snap.summary().contains("not proof of loading"));
        assert!(snap.html().contains(UNKNOWN));
        let back: Snapshot = serde_json::from_slice(&serde_json::to_vec(&snap).unwrap()).unwrap();
        assert_eq!(back, snap);
    }

    #[test]
    fn rejects_truncation_and_trailing_data() {
        let (regs, comps) = lab();
        let mut raw = build(&regs, &comps);
        for end in 0..raw.len() {
            assert!(parse(&raw[..end]).is_err(), "{end}");
        }
        raw.push(0);
        assert!(parse(&raw).is_err());
    }

    #[test]
    fn identifiers_have_one_exact_form() {
        let id = |t: &str| guid(&t.encode_utf16().collect::<Vec<_>>());
        assert_eq!(id(KNOWN).map(|g| printed(&g)).as_deref(), Some(KNOWN));
        assert_eq!(id(&KNOWN.to_lowercase()), id(KNOWN));
        assert_eq!(id(&format!("{KNOWN}\0")), id(KNOWN));
        for bad in [
            String::new(),
            KNOWN[1..37].into(),
            format!(" {KNOWN}"),
            format!("{KNOWN} "),
            format!("{KNOWN}\0\0"),
            KNOWN.replace('-', "_"),
            KNOWN.replace("D1F1", "D1G1"),
            KNOWN.replace("D1F1", "D1F１"),
            KNOWN.replace("0A00", "+A00"),
            KNOWN.replace('{', "("),
        ] {
            assert!(id(&bad).is_none(), "{bad}");
        }
        // A name of an interface is not an identifier of the extension.
        let entry: Vec<u16> = OTHER.encode_utf16().collect();
        assert_eq!(identifiers(SINGLE, &entry, None), [None, None]);
        assert_eq!(identifiers(OVERLAY, &entry, None), [None, None]);
        assert_eq!(identifiers(CONTAINER, &entry, None), [None, id(OTHER)]);
        assert_eq!(
            identifiers(CONTAINER, &entry, Some(&entry)),
            [id(OTHER), None]
        );
        assert_eq!(identifiers(APPROVED, &entry, None), [None, id(OTHER)]);
    }

    #[test]
    fn gaps_are_counted_and_both_identifiers_stay() {
        let place = r"A\shellex\ContextMenuHandlers";
        let comps = vec![
            C(KNOWN, [absent(), absent()]),
            C(OTHER, [absent(), absent()]),
        ];
        let s = survey(&build(&[reg(CONTAINER, 0, place, OTHER, KNOWN)], &comps));
        assert_eq!((s.gaps, s.identifiers, s.unknown), (1, 2, 2));
        assert!(s.notes[0].0.gap && s.notes[0].0.reason.contains("no choice was made"));
        let one = |r: R| survey(&build(&[r], &[]));
        let base = reg(CONTAINER, 0, place, "Menu", "");
        for (code, kind, value, gaps, reason) in [
            (0, 1, vec![], 0, "without identifier, empty text"),
            (0, 1, wide_bytes("none"), 0, "value is not an identifier"),
            (
                0,
                4,
                vec![],
                1,
                "without identifier, other type, REG_DWORD, content not saved",
            ),
            (
                0,
                1,
                vec![65, 0, 66],
                1,
                "without identifier, text with an odd number of bytes",
            ),
            (5, 0, vec![], 1, "without identifier, not read, code 5"),
            (
                wide::LIMIT,
                0,
                vec![],
                1,
                "without identifier, value over the DiFiro limit",
            ),
        ] {
            let s = one(R {
                code,
                kind,
                value,
                ..base.clone()
            });
            assert_eq!((s.gaps, s.without_identifier), (gaps, 1), "{reason}");
            assert_eq!(s.notes[0].0.reason, reason);
        }
        let s = one(R {
            code: 5,
            kind: 0,
            ..reg(UNREAD, 64, r"CLSID\x\shellex", "", "")
        });
        assert_eq!((s.gaps, s.without_identifier), (1, 0));
        assert_eq!(s.notes[0].0.reason, "key not read, code 5");
        // A key that could not be opened is not an unknown identifier.
        let refused = (5, T(5, 0, vec![]), T(5, 0, vec![]));
        let s = survey(&build(
            &[reg(APPROVED, 32, "", KNOWN, "")],
            &[C(KNOWN, [refused, absent()])],
        ));
        assert_eq!((s.unknown, s.named, s.unnamed, s.gaps), (0, 0, 0, 1));
        assert_eq!(s.shown[0].0.state, "CLSID key not read");
        // Name of another type and a REGF copy that needs its logs.
        let odd = (0, T(0, 3, vec![]), T(2, 0, vec![]));
        let mut raw = build(
            &[reg(APPROVED, 32, "", KNOWN, "")],
            &[C(KNOWN, [absent(), odd])],
        );
        raw[60] = 8;
        let s = survey(&raw);
        assert_eq!((s.unnamed, s.gaps), (1, 2));
        assert!(
            s.summary()
                .contains("changes from transaction logs are missing")
        );
    }

    #[test]
    fn sections_follow_the_kind_of_copy() {
        let gaps =
            |codes, kind| parse(&frame(codes, kind, &[], &[])).map(|s| s.shellex.unwrap().gaps);
        assert_eq!(gaps([0; 7], SOFTWARE).unwrap(), 0);
        assert_eq!(gaps([0, 2, 0, 2, 0, 0, 2], SOFTWARE).unwrap(), 0);
        assert_eq!(gaps([2; 7], SOFTWARE).unwrap(), 4);
        assert_eq!(gaps([0, 0, 0, 5, wide::LIMIT, 0, 0], SOFTWARE).unwrap(), 2);
        assert_eq!(
            gaps([OUT, OUT, OUT, OUT, 0, 2, 2], USER_CLASSES).unwrap(),
            0
        );
        assert!(gaps([0; 7], USER_CLASSES).is_err());
        assert!(gaps([OUT, 0, 0, 0, 0, 0, 0], SOFTWARE).is_err());
        assert!(gaps([0, 0, 0, 0, OUT, 0, 0], SOFTWARE).is_err());
        assert!(gaps([0; 7], 3).is_err());
        let user = [OUT, OUT, OUT, OUT, 0, 0, 2];
        let menu = reg(CONTAINER, 0, r"A\shellex\B", "Menu", KNOWN);
        let known = C(KNOWN, [(0, text("A"), text(r"C:\a.dll")), absent()]);
        assert!(parse(&frame(user, USER_CLASSES, &[menu], &[known])).is_ok());
        let listed = reg(APPROVED, 64, "", "x", "y");
        assert!(parse(&frame(user, USER_CLASSES, &[listed], &[])).is_err());
    }

    #[test]
    fn contradictions_are_refused() {
        let (regs, comps) = lab();
        let refused = |regs: &[R], comps: &[C]| parse(&build(regs, comps)).is_err();
        assert!(!refused(&regs, &comps));
        // The identifier list has to be exactly what the registrations point at, in order.
        assert!(refused(&regs, &comps[..2]));
        assert!(refused(&regs[2..3], &comps));
        let mut other = comps.clone();
        other.swap(0, 1);
        assert!(refused(&regs, &other));
        let mut twice = comps.clone();
        twice.insert(1, comps[0].clone());
        assert!(refused(&regs, &twice));
        let mut doubled = regs.clone();
        doubled.push(regs[0].clone());
        assert!(refused(&doubled, &comps));
        // Values without a key, and data with a failed read or another type.
        let one = [reg(APPROVED, 64, "", KNOWN, "")];
        for bad in [
            (2, text("A"), T(2, 0, vec![])),
            (5, T(2, 0, vec![]), T(5, 0, vec![])),
            (0, T(5, 1, vec![]), T(2, 0, vec![])),
            (0, T(5, 0, wide_bytes("A")), T(2, 0, vec![])),
            (0, T(0, 4, wide_bytes("A")), T(2, 0, vec![])),
        ] {
            assert!(refused(&one, &[C(KNOWN, [bad, absent()])]));
        }
        type Change = fn(&mut R);
        let menu = reg(CONTAINER, 0, r"A\shellex\B", "Menu", "none");
        let bad: [Change; 11] = [
            |r| r.source = 0,
            |r| r.source = 6,
            |r| r.view = 16,
            |r| r.place = String::new(),
            |r| r.entry = String::new(),
            |r| r.entry = r"a\b".into(),
            |r| r.code = 5,
            |r| r.kind = 4,
            |r| r.source = APPROVED,
            |r| (r.source, r.entry) = (UNREAD, String::new()),
            |r| r.entry = "a".repeat(MAX_ENTRY + 1),
        ];
        for (i, change) in bad.iter().enumerate() {
            let mut r = menu.clone();
            change(&mut r);
            assert!(refused(&[r], &[]), "{i}");
        }
        let known = C(KNOWN, [(0, text("A"), absent().2), absent()]);
        for codes in [
            [2, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 5, 0],
            [0, 0, 0, 0, 0, 2, 0],
            [0, 0, 0, 0, 0, 0, 5],
        ] {
            assert!(parse(&frame(codes, SOFTWARE, &one, std::slice::from_ref(&known))).is_err());
        }
    }

    #[test]
    fn dll_check_is_only_text() {
        for (path, kind) in [
            (r"C:\Windows\System32\shell32.dll", Dll::Windows),
            (r"%SystemRoot%\system32\shell32.dll", Dll::Windows),
            ("\"C:\\Windows\\a.dll\"", Dll::Windows),
            (r"C:\Windows\..\Lab\a.dll", Dll::Outside),
            (r"C:\Program Files\Lab\a.dll", Dll::Outside),
            (r"\\host\a.dll", Dll::Outside),
            ("shell32.dll", Dll::Bare),
        ] {
            assert!(
                dll(&path.encode_utf16().collect::<Vec<_>>()) == kind,
                "{path}"
            );
        }
    }

    #[test]
    fn preview_fits_manifest_with_hostile_texts() {
        let id = |i: usize| -> &'static str {
            format!("{{{i:08X}-0000-0000-0000-000000000000}}").leak()
        };
        let dirty = "\u{202E}".repeat(200);
        let regs: Vec<R> = (0..MAX_REGISTRATIONS)
            .map(|i| {
                if i % 2 == 0 {
                    reg(APPROVED, 64, "", id(i), &dirty)
                } else {
                    reg(SINGLE, 0, &dirty, &format!("{i}{dirty}"), "none")
                }
            })
            .collect();
        let comps: Vec<C> = (0..MAX_REGISTRATIONS)
            .step_by(2)
            .map(|i| {
                let view = (0, text(&dirty), text(&format!(r"D:\{dirty}")));
                C(id(i), [view.clone(), view])
            })
            .collect();
        let raw = build(&regs, &comps);
        assert!(raw.len() <= wide::MAX_FRAME, "{}", raw.len());
        let snap = parse(&raw).unwrap();
        let s = snap.shellex.as_ref().unwrap();
        assert!(s.shown.len() >= 3 && !s.notes.is_empty());
        let size = serde_json::to_vec(&snap).unwrap().len();
        assert!(size <= 14 << 10, "{size}");
        let mut more = regs;
        more.push(reg(APPROVED, 32, "", "x", ""));
        assert!(parse(&build(&more, &comps)).is_err());
    }
}
