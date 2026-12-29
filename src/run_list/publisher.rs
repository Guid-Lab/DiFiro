//! DI-006bp. DFRN0012. Offline publisher check of files named by the operator.
//! The verdict is the one of the trust store of the examined station. Nothing is fetched.
//! A name from a rejected signature is a claim. Only an accepted signature confirms a publisher.
use super::*;

pub const PUBLISHER: &str = "run-publisher-lab-v1";
pub(super) const LOCATION: &str = "DFRN0012 · source.bin · FILETIME at 8 and 16, file count +24, trust provider flags +28. From 32, a file record: open +0, attributes +4, write FILETIME +8, size +16, read +24, embedded signature result +28, catalog state +32, catalog code +36, catalog result +40, signer source +44, signer code +48, path characters +52, name characters +56, catalog characters +60, file SHA-256 +64, certificate SHA-256 +96, certificate SHA-1 +128, steps performed +148, UTF-16LE texts from +152 in order path, name, catalog.";
const START: usize = 32;
const RECORD: usize = 152;
/// DiFiro limits. The probe refuses a longer list or path.
pub const MAX_FILES: usize = 12;
pub const MAX_PATH_UNITS: usize = 1024;
pub const MAX_SIGNER_UNITS: usize = 1024;
pub const MAX_CATALOG_UNITS: usize = 260;
/// A larger file is not hashed and not verified. The probe records `LIMIT`.
pub const MAX_FILE: u64 = 256 << 20;
/// WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE. Any other value is refused.
pub const PROVIDER_FLAGS: u32 = 0x1010;
/// Windows accepted the signature but gave no signer certificate. Not a Win32 code.
pub const NO_SIGNER: u32 = 0xDF1F_0005;
const MIN_PATH: usize = 4;
/// Bytes of one preview in the JSON manifest. The whole text stays in source.bin.
const PATH_BYTES: usize = 128;
const SIGNER_BYTES: usize = 96;
const CATALOG_BYTES: usize = 96;
const DIRECTORY: u32 = 0x10;
const REPARSE: u32 = 0x400;
const BAD_DIGEST: u32 = 0x8009_6010;
pub(crate) struct Publisher;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Survey {
    #[serde(deserialize_with = "object")]
    interval: crate::clock::Interval,
    provider_flags: u32,
    gaps: usize,
    files: Vec<Item>,
}
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Item(#[serde(deserialize_with = "object")] Found);
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Found {
    offset: usize,
    path: String,
    path_units: usize,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    signer: Option<String>,
    /// The whole name is shown and has no marked character.
    signer_exact: bool,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    catalog: Option<String>,
    marked: bool,
    shortened: bool,
    attributes: u32,
    size: u64,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    written_utc: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    file_sha256: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    cert_sha256: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    cert_sha1: Option<String>,
    state: String,
    open_code: u32,
    read_code: u32,
    steps: u32,
    embedded: u32,
    catalog_state: u32,
    catalog_code: u32,
    catalog_verdict: u32,
    signer_source: u32,
    signer_code: u32,
    record_sha256: String,
}
pub(super) fn read<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Box<Survey>>, D::Error> {
    object(d).map(Some)
}

fn code_name(code: u32) -> &'static str {
    match code {
        0x800B_0001 => "TRUST_E_PROVIDER_UNKNOWN",
        0x800B_0003 => "TRUST_E_SUBJECT_FORM_UNKNOWN",
        0x800B_0004 => "TRUST_E_SUBJECT_NOT_TRUSTED",
        0x800B_0100 => "TRUST_E_NOSIGNATURE",
        0x800B_0101 => "CERT_E_EXPIRED",
        0x800B_0109 => "CERT_E_UNTRUSTEDROOT",
        0x800B_010A => "CERT_E_CHAINING",
        0x800B_010B => "TRUST_E_FAIL",
        0x800B_010C => "CERT_E_REVOKED",
        0x800B_0110 => "CERT_E_WRONG_USAGE",
        0x800B_0111 => "TRUST_E_EXPLICIT_DISTRUST",
        BAD_DIGEST => "TRUST_E_BAD_DIGEST",
        _ => "code without a description in DiFiro",
    }
}
fn no_signature(code: u32) -> bool {
    matches!(code, 0x800B_0001 | 0x800B_0003 | 0x800B_0100)
}

impl Found {
    fn verified(&self) -> bool {
        matches!(
            self.state.as_str(),
            "verified_embedded" | "verified_catalog"
        )
    }
    /// The name by which this entry may leave a view. Only a confirmed, fully shown name.
    fn hideable(&self) -> Option<&str> {
        self.signer
            .as_deref()
            .filter(|s| self.verified() && self.signer_exact && !s.is_empty())
    }
    fn rejection(&self) -> u32 {
        if no_signature(self.embedded) {
            self.catalog_verdict
        } else {
            self.embedded
        }
    }
    fn reason(&self) -> String {
        match (self.open_code, self.read_code) {
            (5, _) => "access denied".into(),
            (32, _) => "file in use".into(),
            (o, _) if o != 0 => format!("open error · code {o}"),
            (_, NOT_FILE) => "reparse point, not followed".into(),
            (_, wide::LIMIT) => "file over the DiFiro limit".into(),
            (_, CHANGED) => "file changed during the check".into(),
            (_, r) if r != 0 => format!("read error · code {r}"),
            _ if self.signer_code == NO_SIGNER => "signature accepted, signer data missing".into(),
            _ => format!("catalog lookup error · code {}", self.catalog_code),
        }
    }
    fn status(&self) -> String {
        let code = |c: u32| format!("{} 0x{c:08X}", code_name(c));
        let mut out = match self.state.as_str() {
            "verified_embedded" => {
                "Publisher confirmed by Windows on this computer · embedded signature".into()
            }
            "verified_catalog" => {
                "Publisher confirmed by Windows on this computer · catalog".into()
            }
            "unsigned" => {
                "No embedded signature and not found in the catalogs of this computer".into()
            }
            "invalid" => format!(
                "Signature does not match the file content · {}",
                code(self.rejection())
            ),
            "untrusted" => format!(
                "Signature rejected · {} · name from certificate unconfirmed",
                code(self.rejection())
            ),
            "conflict" => format!(
                "Conflicting results · catalog confirms the content, embedded signature rejected · {}",
                code(self.embedded)
            ),
            "missing" => "File missing".into(),
            _ => format!("Not checked · {} · gap", self.reason()),
        };
        if self.catalog_state == 3 && self.state != "unchecked" {
            out.push_str(&format!(
                " · catalog lookup error · code {} · gap",
                self.catalog_code
            ));
        }
        if self.marked {
            out.push_str(" · marked characters");
        }
        if self.shortened {
            out.push_str(" · shortened preview, full text in source.bin");
        }
        out
    }
    fn signer_text(&self) -> &str {
        match self.signer.as_deref() {
            None => "—",
            Some("") => "(empty name)",
            Some(s) => s,
        }
    }
    fn line(&self) -> String {
        format!(
            "\nFile · {} · {} · publisher {} · {} B · byte {}{}",
            self.path,
            self.status(),
            self.signer_text(),
            self.size,
            self.offset,
            self.file_sha256
                .as_ref()
                .map(|h| format!(" · SHA-256 {h}"))
                .unwrap_or_default()
        )
    }
    fn row(&self) -> String {
        use crate::report::escape;
        let source = match (self.signer_source, self.catalog.as_deref()) {
            (1, _) => "embedded signature".to_owned(),
            (2, Some(c)) => format!("catalog {}", escape(c)),
            (_, Some(c)) => format!("none · catalog {}", escape(c)),
            _ => "—".into(),
        };
        format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>embedded 0x{:08X} · catalog {} / 0x{:08X} · steps {}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            self.offset,
            escape(&self.path),
            escape(&self.status()),
            escape(self.signer_text()),
            source,
            self.embedded,
            self.catalog_state,
            self.catalog_verdict,
            self.steps,
            self.size,
            self.written_utc.as_deref().unwrap_or("—"),
            self.file_sha256.as_deref().unwrap_or("—"),
            self.cert_sha256.as_deref().unwrap_or("—"),
            self.cert_sha1.as_deref().unwrap_or("—"),
        )
    }
}

const TABLE: &str = "<table><thead><tr><th>Byte</th><th>Path</th><th>State</th><th>Publisher · name from certificate</th><th>Signer source</th><th>Windows codes</th><th>Size (B)</th><th>Modified UTC</th><th>File SHA-256</th><th>Certificate SHA-256</th><th>Certificate SHA-1</th></tr></thead><tbody>";

impl Survey {
    fn count(&self, f: impl Fn(&Found) -> bool) -> usize {
        self.files.iter().filter(|Item(e)| f(e)).count()
    }
    pub(super) fn heading(&self) -> String {
        format!(
            "Offline publisher check · files {} · publisher confirmed {} · unsigned {} · signature rejected or conflicting {} · file missing {} · gaps {}. Synthetic sample. Result according to the trust store of the examined computer, without revocation checks and without network retrieval (flags 0x{:04X}). The publisher name is text from the certificate. The file list was provided by the operator.",
            self.files.len(),
            self.count(Found::verified),
            self.count(|e| e.state == "unsigned"),
            self.count(|e| matches!(e.state.as_str(), "invalid" | "untrusted" | "conflict")),
            self.count(|e| e.state == "missing"),
            self.gaps,
            self.provider_flags
        )
    }
    /// Positions that a view may hide. An unconfirmed or partly shown name never matches.
    pub(super) fn hidden(&self, wanted: impl Fn(&str) -> bool) -> (usize, Vec<usize>) {
        let hidden = self
            .files
            .iter()
            .enumerate()
            .filter(|(_, Item(e))| e.hideable().is_some_and(&wanted))
            .map(|(i, _)| i)
            .collect();
        (self.files.len(), hidden)
    }
    pub(super) fn summary(&self, hidden: &[usize]) -> String {
        let mut out = String::new();
        for (i, Item(e)) in self.files.iter().enumerate() {
            if !hidden.contains(&i) {
                out.push_str(&e.line());
            }
        }
        if !hidden.is_empty() {
            out.push_str(&format!(
                "\nHidden in view · {} · publisher confirmed · entries remain in the report and in source.bin",
                hidden.len()
            ));
        }
        out
    }
    pub(super) fn html(&self, hidden: &[usize]) -> String {
        let rows = |keep: bool| -> String {
            self.files
                .iter()
                .enumerate()
                .filter(|(i, _)| hidden.contains(i) == keep)
                .map(|(_, Item(e))| e.row())
                .collect()
        };
        let mut out = format!("{TABLE}{}</tbody></table>", rows(false));
        if !hidden.is_empty() {
            out.push_str(&format!(
                "<details><summary>Hidden in view · {} · publisher confirmed. Entries remain in the report.</summary>{TABLE}{}</tbody></table></details>",
                hidden.len(),
                rows(true)
            ));
        }
        out
    }
}

fn max_size() -> usize {
    START + MAX_FILES * (RECORD + 2 * (MAX_PATH_UNITS + MAX_SIGNER_UNITS + MAX_CATALOG_UNITS))
}
impl Module for Publisher {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PUBLISHER,
            name: "Windows Autostart · offline file publisher check in the lab",
            format: "DFRN0012",
            structure: "run_list_v12",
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
                && (START + RECORD + 2 * MIN_PATH..=max_size()).contains(&p.size),
            "Invalid publisher check plan",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.ok_or_else(|| Error::Invalid("Publisher check read missing".into()))?;
        ensure(
            raw.len() == p.size,
            "Publisher check read size does not match the plan",
        )?;
        parse(raw).map(Inspection::Run)
    }
}

fn units(raw: &[u8]) -> Vec<u16> {
    raw.as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect()
}

/// A preview bounded by its bytes in the JSON manifest.
fn clip(units: &[u16], bytes: usize) -> wide::Shown {
    let all = wide::pieces(units);
    let mut used = 0;
    let keep = all
        .iter()
        .take_while(|(text, _)| {
            used += text.len() + text.bytes().filter(|b| matches!(b, b'"' | b'\\')).count();
            used <= bytes
        })
        .count();
    wide::show(&all, keep)
}

struct Codes {
    open: u32,
    attributes: u32,
    read: u32,
    steps: u32,
    embedded: u32,
    catalog_state: u32,
    catalog_code: u32,
    catalog_verdict: u32,
    source: u32,
    signer: u32,
    size: u64,
    /// Written time, file hash, certificate hashes, signer text, catalog text.
    present: [bool; 5],
}

/// The state and whether it is a gap. Contradictory codes are refused, never guessed.
fn judge(c: &Codes) -> Result<(&'static str, bool)> {
    let bad = |text: &str| Err(Error::Invalid(text.into()));
    let [written, file, cert, signer_text, catalog_text] = c.present;
    if c.open != 0 {
        if c.attributes != 0
            || c.read != 0
            || c.steps != 0
            || c.embedded != 0
            || c.catalog_state != 0
            || c.catalog_code != 0
            || c.catalog_verdict != 0
            || c.source != 0
            || c.signer != 0
            || c.size != 0
            || c.present.contains(&true)
        {
            return bad("Data for an unopened file in the publisher check");
        }
        return Ok(if matches!(c.open, 2 | 3) {
            ("missing", false)
        } else {
            ("unchecked", true)
        });
    }
    if c.attributes & DIRECTORY != 0 || !written {
        return bad("Inconsistent file description in the publisher check");
    }
    let reparse = c.attributes & REPARSE != 0;
    if c.read != 0 {
        if c.steps != 0
            || c.embedded != 0
            || c.catalog_state != 0
            || c.catalog_code != 0
            || c.catalog_verdict != 0
            || c.source != 0
            || c.signer != 0
            || file
            || cert
            || signer_text
            || catalog_text
            || reparse != (c.read == NOT_FILE)
            || (c.read == wide::LIMIT) != (c.size > MAX_FILE)
        {
            return bad("Check result for an unread file");
        }
        return Ok(("unchecked", true));
    }
    if reparse || !file || c.size > MAX_FILE || c.steps & 1 == 0 || c.steps > 3 {
        return bad("Inconsistent file read in the publisher check");
    }
    let catalog_ran = c.steps == 3;
    let consistent = match (c.embedded, c.catalog_state) {
        (0, 0) | (1.., 1) => c.catalog_code == 0 && c.catalog_verdict == 0 && !catalog_ran,
        (1.., 2) => c.catalog_code == 0 && catalog_ran,
        (1.., 3) => c.catalog_code != 0 && c.catalog_verdict == 0 && !catalog_ran,
        _ => false,
    };
    if !consistent || catalog_text != catalog_ran {
        return bad("Inconsistent catalog result in the publisher check");
    }
    let by_catalog = catalog_ran && c.catalog_verdict == 0;
    let accepted = c.embedded == 0 || by_catalog;
    let signer_ok = match c.source {
        // An accepted signature names its own signer or none at all.
        0 => !cert && !signer_text && (c.signer == NO_SIGNER) == accepted && c.signer <= NO_SIGNER,
        1 => cert && c.signer == 0 && !by_catalog,
        2 => cert && c.signer == 0 && catalog_ran && c.embedded != 0,
        _ => false,
    };
    if !signer_ok || !matches!(c.signer, 0 | NO_SIGNER) {
        return bad("Inconsistent signer data in the publisher check");
    }
    let lookup_failed = c.catalog_state == 3;
    Ok(if c.embedded == 0 {
        if c.source == 1 {
            ("verified_embedded", false)
        } else {
            ("unchecked", true)
        }
    } else if by_catalog {
        if !no_signature(c.embedded) {
            ("conflict", false)
        } else if c.source == 2 {
            ("verified_catalog", false)
        } else {
            ("unchecked", true)
        }
    } else if no_signature(c.embedded) {
        match c.catalog_state {
            1 => ("unsigned", false),
            3 => ("unchecked", true),
            _ if c.catalog_verdict == BAD_DIGEST => ("invalid", false),
            _ => ("untrusted", false),
        }
    } else if c.embedded == BAD_DIGEST {
        ("invalid", lookup_failed)
    } else {
        ("untrusted", lookup_failed)
    })
}

pub(super) fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        (START + RECORD + 2 * MIN_PATH..=max_size()).contains(&raw.len())
            && raw.starts_with(b"DFRN0012"),
        "Invalid publisher check frame",
    )?;
    let interval = crate::clock::interval(&raw[8..24], "win32_lab_unconfirmed")?;
    let word = |i: usize| wide::word(raw, i);
    let quad = |i: usize| u64::from_le_bytes(raw[i..i + 8].try_into().expect("QWORD"));
    let count = word(24) as usize;
    ensure(
        (1..=MAX_FILES).contains(&count),
        "Publisher check file count out of range",
    )?;
    ensure(
        word(28) == PROVIDER_FLAGS,
        "Unexpected trust provider flags",
    )?;
    let mut at = START;
    let mut gaps = 0;
    let mut paths = std::collections::BTreeSet::new();
    let mut files = Vec::new();
    for _ in 0..count {
        let start = at;
        ensure(raw.len() - at >= RECORD, "Truncated publisher check record")?;
        let (path_units, signer_units, catalog_units) = (
            word(at + 52) as usize,
            word(at + 56) as usize,
            word(at + 60) as usize,
        );
        ensure(
            (MIN_PATH..=MAX_PATH_UNITS).contains(&path_units)
                && signer_units <= MAX_SIGNER_UNITS
                && catalog_units <= MAX_CATALOG_UNITS,
            "Publisher check text length out of range",
        )?;
        let text_at = at + RECORD;
        let signer_at = text_at + 2 * path_units;
        let catalog_at = signer_at + 2 * signer_units;
        let end = catalog_at + 2 * catalog_units;
        ensure(end <= raw.len(), "Truncated publisher check text")?;
        let wide_path = units(&raw[text_at..signer_at]);
        let wide_signer = units(&raw[signer_at..catalog_at]);
        let wide_catalog = units(&raw[catalog_at..end]);
        ensure(
            !wide_path.contains(&0) && !wide_signer.contains(&0) && !wide_catalog.contains(&0),
            "NUL character in publisher check text",
        )?;
        // A local drive path only. The probe refuses device, UNC and stream names.
        ensure(
            u8::try_from(wide_path[0]).is_ok_and(|b| b.is_ascii_alphabetic())
                && wide_path[1] == 0x3A
                && wide_path[2] == 0x5C
                && !wide_path[3..].contains(&0x3A),
            "Publisher check path out of range",
        )?;
        let key: String = wide::pieces(&wide_path).into_iter().map(|p| p.0).collect();
        ensure(
            paths.insert(key.to_uppercase()),
            "Repeated path in the publisher check",
        )?;
        let digest = |from: usize, size: usize| {
            let bytes = &raw[at + from..at + from + size];
            bytes
                .iter()
                .any(|&b| b != 0)
                .then(|| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
        };
        let (file_sha256, cert_sha256, cert_sha1) =
            (digest(64, 32), digest(96, 32), digest(128, 20));
        ensure(
            cert_sha256.is_some() == cert_sha1.is_some(),
            "Incomplete certificate checksum in the publisher check",
        )?;
        let written = quad(at + 8);
        let codes = Codes {
            open: word(at),
            attributes: word(at + 4),
            read: word(at + 24),
            steps: word(at + 148),
            embedded: word(at + 28),
            catalog_state: word(at + 32),
            catalog_code: word(at + 36),
            catalog_verdict: word(at + 40),
            source: word(at + 44),
            signer: word(at + 48),
            size: quad(at + 16),
            present: [
                written != 0,
                file_sha256.is_some(),
                cert_sha256.is_some(),
                signer_units != 0,
                catalog_units != 0,
            ],
        };
        let (state, gap) = judge(&codes)?;
        gaps += usize::from(gap);
        let path = clip(&wide_path, PATH_BYTES);
        let signer = (codes.source != 0).then(|| clip(&wide_signer, SIGNER_BYTES));
        // The file name of the catalog. Its whole path stays in source.bin.
        let catalog = (catalog_units != 0).then(|| {
            let name = wide_catalog
                .rsplit(|&u| u == 0x5C)
                .next()
                .unwrap_or_default();
            clip(name, CATALOG_BYTES)
        });
        let flag = |f: fn(&wide::Shown) -> bool| {
            f(&path) || signer.as_ref().is_some_and(f) || catalog.as_ref().is_some_and(f)
        };
        at = end;
        files.push(Item(Found {
            offset: start,
            path_units,
            signer_exact: signer.as_ref().is_some_and(|s| !s.marked && !s.shortened),
            marked: flag(|s| s.marked),
            shortened: flag(|s| s.shortened),
            path: path.text,
            signer: signer.map(|s| s.text),
            catalog: catalog.map(|s| s.text),
            attributes: codes.attributes,
            size: codes.size,
            written_utc: if written == 0 {
                None
            } else {
                Some(crate::clock::utc(written)?)
            },
            file_sha256,
            cert_sha256,
            cert_sha1,
            state: state.into(),
            open_code: codes.open,
            read_code: codes.read,
            steps: codes.steps,
            embedded: codes.embedded,
            catalog_state: codes.catalog_state,
            catalog_code: codes.catalog_code,
            catalog_verdict: codes.catalog_verdict,
            signer_source: codes.source,
            signer_code: codes.signer,
            // Binds every byte of the record, also the text beyond the preview.
            record_sha256: crate::hash(&raw[start..end]),
        }));
    }
    ensure(at == raw.len(), "Extra publisher check data")?;
    Ok(Snapshot {
        schema: "difiro.run_list/12".into(),
        source_kind: "synthetic_unconfirmed".into(),
        records: Vec::new(),
        machine: None,
        profiles: None,
        startup: None,
        tasks: None,
        services: None,
        shellex: None,
        publisher: Some(Box::new(Survey {
            interval,
            provider_flags: PROVIDER_FLAGS,
            gaps,
            files,
        })),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const NOSIG: u32 = 0x800B_0100;
    const UNTRUSTED_ROOT: u32 = 0x800B_0109;

    #[derive(Clone)]
    struct File {
        path: String,
        open: u32,
        attributes: u32,
        read: u32,
        steps: u32,
        embedded: u32,
        catalog: (u32, u32, u32),
        source: u32,
        signer_code: u32,
        size: u64,
        hashed: bool,
        signer: String,
        catalog_path: String,
    }

    fn file(path: &str) -> File {
        File {
            path: path.into(),
            open: 0,
            attributes: 0x20,
            read: 0,
            steps: 1,
            embedded: 0,
            catalog: (0, 0, 0),
            source: 1,
            signer_code: 0,
            size: 4096,
            hashed: true,
            signer: "Lab Publisher".into(),
            catalog_path: String::new(),
        }
    }
    fn by_catalog(path: &str, verdict: u32) -> File {
        File {
            steps: 3,
            embedded: NOSIG,
            catalog: (2, 0, verdict),
            source: 2,
            catalog_path:
                r"C:\Windows\System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\lab.cat".into(),
            ..file(path)
        }
    }
    fn unsigned(path: &str) -> File {
        File {
            embedded: NOSIG,
            catalog: (1, 0, 0),
            source: 0,
            signer: String::new(),
            ..file(path)
        }
    }
    fn unopened(path: &str, code: u32) -> File {
        File {
            open: code,
            attributes: 0,
            steps: 0,
            source: 0,
            size: 0,
            hashed: false,
            signer: String::new(),
            ..file(path)
        }
    }
    fn unread(path: &str, code: u32) -> File {
        File {
            read: code,
            steps: 0,
            source: 0,
            hashed: false,
            signer: String::new(),
            ..file(path)
        }
    }

    fn frame(files: &[File]) -> Vec<u8> {
        let mut raw = b"DFRN0012".to_vec();
        raw.extend(130_000_000_000_000_000u64.to_le_bytes());
        raw.extend(130_000_000_000_010_000u64.to_le_bytes());
        raw.extend((files.len() as u32).to_le_bytes());
        raw.extend(PROVIDER_FLAGS.to_le_bytes());
        for f in files {
            let wide =
                |t: &str| -> Vec<u8> { t.encode_utf16().flat_map(u16::to_le_bytes).collect() };
            let (path, signer, catalog) = (wide(&f.path), wide(&f.signer), wide(&f.catalog_path));
            raw.extend(f.open.to_le_bytes());
            raw.extend(f.attributes.to_le_bytes());
            raw.extend(
                if f.open == 0 {
                    130_000_000_000_000_000u64
                } else {
                    0
                }
                .to_le_bytes(),
            );
            raw.extend(f.size.to_le_bytes());
            for v in [
                f.read,
                f.embedded,
                f.catalog.0,
                f.catalog.1,
                f.catalog.2,
                f.source,
                f.signer_code,
                (path.len() / 2) as u32,
                (signer.len() / 2) as u32,
                (catalog.len() / 2) as u32,
            ] {
                raw.extend(v.to_le_bytes());
            }
            raw.extend([if f.hashed { 0xAB } else { 0 }; 32]);
            raw.extend([if f.source != 0 { 0xCD } else { 0 }; 32]);
            raw.extend([if f.source != 0 { 0xEF } else { 0 }; 20]);
            raw.extend(f.steps.to_le_bytes());
            raw.extend(path);
            raw.extend(signer);
            raw.extend(catalog);
        }
        raw
    }
    fn survey(files: &[File]) -> Box<Survey> {
        parse(&frame(files)).unwrap().publisher.unwrap()
    }
    fn states(files: &[File]) -> Vec<String> {
        survey(files)
            .files
            .iter()
            .map(|Item(e)| e.state.clone())
            .collect()
    }

    /// The synthetic laboratory frame, for the session tests of the view filter.
    pub(crate) fn lab_frame() -> Vec<u8> {
        frame(&lab())
    }

    fn lab() -> Vec<File> {
        vec![
            file(r"C:\lab\embedded.exe"),
            by_catalog(r"C:\lab\catalog.dll", 0),
            unsigned(r"C:\lab\plain.exe"),
            File {
                embedded: BAD_DIGEST,
                catalog: (1, 0, 0),
                ..file(r"C:\lab\tampered.exe")
            },
            File {
                embedded: UNTRUSTED_ROOT,
                catalog: (1, 0, 0),
                signer: "Microsoft Corporation".into(),
                ..file(r"C:\lab\selfsigned.exe")
            },
            unopened(r"C:\lab\missing.exe", 2),
            unopened(r"C:\lab\denied.exe", 5),
            unopened(r"C:\lab\busy.exe", 32),
            unread(r"C:\lab\locked.exe", 33),
        ]
    }

    #[test]
    fn states_follow_the_codes() {
        let s = survey(&lab());
        let got: Vec<&str> = s.files.iter().map(|Item(e)| e.state.as_str()).collect();
        assert_eq!(
            got,
            [
                "verified_embedded",
                "verified_catalog",
                "unsigned",
                "invalid",
                "untrusted",
                "missing",
                "unchecked",
                "unchecked",
                "unchecked"
            ]
        );
        assert_eq!(s.gaps, 3);
        let Item(catalog) = &s.files[1];
        assert_eq!(catalog.catalog.as_deref(), Some("lab.cat"));
        assert!(s.heading().contains("publisher confirmed 2 · unsigned 1 · signature rejected or conflicting 2 · file missing 1 · gaps 3"));
        let text = s.summary(&[]);
        assert!(text.contains("selfsigned.exe · Signature rejected · CERT_E_UNTRUSTEDROOT 0x800B0109 · name from certificate unconfirmed · publisher Microsoft Corporation"));
        assert!(text.contains("denied.exe · Not checked · access denied · gap"));
        assert!(text.contains("busy.exe · Not checked · file in use · gap"));
        assert!(text.contains("locked.exe · Not checked · read error · code 33 · gap"));
        // The same bytes give the same manifest and the manifest reads back unchanged.
        let snap = parse(&frame(&lab())).unwrap();
        let json = serde_json::to_vec(&snap).unwrap();
        assert_eq!(serde_json::from_slice::<Snapshot>(&json).unwrap(), snap);
    }

    #[test]
    fn rejected_signature_and_other_states() {
        let reparse = File {
            attributes: 0x420,
            ..unread(r"C:\lab\link.exe", NOT_FILE)
        };
        let large = File {
            size: MAX_FILE + 1,
            ..unread(r"C:\lab\large.bin", wide::LIMIT)
        };
        let conflict = File {
            embedded: UNTRUSTED_ROOT,
            ..by_catalog(r"C:\lab\conflict.dll", 0)
        };
        let nameless = File {
            source: 0,
            signer_code: NO_SIGNER,
            signer: String::new(),
            ..file(r"C:\lab\nameless.exe")
        };
        let lookup = File {
            embedded: NOSIG,
            catalog: (3, 1450, 0),
            source: 0,
            signer: String::new(),
            ..file(r"C:\lab\lookup.exe")
        };
        let rejected_and_lookup = File {
            embedded: UNTRUSTED_ROOT,
            catalog: (3, 1450, 0),
            ..file(r"C:\lab\both.exe")
        };
        let files = [
            reparse,
            large,
            conflict,
            nameless,
            lookup,
            rejected_and_lookup,
            by_catalog(r"C:\lab\catalog-bad.dll", BAD_DIGEST),
            by_catalog(r"C:\lab\catalog-root.dll", UNTRUSTED_ROOT),
        ];
        assert_eq!(
            states(&files),
            [
                "unchecked",
                "unchecked",
                "conflict",
                "unchecked",
                "unchecked",
                "untrusted",
                "invalid",
                "untrusted"
            ]
        );
        let s = survey(&files);
        assert_eq!(s.gaps, 5);
        let text = s.summary(&[]);
        for part in [
            "reparse point, not followed",
            "file over the DiFiro limit",
            "Conflicting results",
            "signature accepted, signer data missing",
            "catalog lookup error · code 1450",
            "both.exe · Signature rejected · CERT_E_UNTRUSTEDROOT 0x800B0109 · name from certificate unconfirmed · catalog lookup error · code 1450 · gap",
            "catalog-bad.dll · Signature does not match the file content · TRUST_E_BAD_DIGEST 0x80096010",
        ] {
            assert!(text.contains(part), "{part}");
        }
    }

    #[test]
    fn no_code_but_zero_confirms_a_publisher() {
        for code in (1..=0xFFu32)
            .chain([0x8000_0000, 0x8009_6010, 0x800B_0000, 0xDF1F_0005, u32::MAX])
            .chain((0..32).map(|bit| 1 << bit))
        {
            for f in [
                File {
                    embedded: code,
                    catalog: (1, 0, 0),
                    ..file(r"C:\lab\a.exe")
                },
                by_catalog(r"C:\lab\a.exe", code),
            ] {
                let state = &states(&[f])[0];
                assert!(!state.starts_with("verified"), "{code:08X} {state}");
            }
        }
    }

    #[test]
    fn only_confirmed_exact_names_can_be_hidden() {
        let marked = File {
            signer: "Lab\u{202E}Publisher".into(),
            ..file(r"C:\lab\marked.exe")
        };
        let long = File {
            signer: "L".repeat(SIGNER_BYTES + 1),
            ..file(r"C:\lab\long.exe")
        };
        let exact = File {
            signer: "L".repeat(SIGNER_BYTES),
            ..file(r"C:\lab\exact.exe")
        };
        let empty = File {
            signer: String::new(),
            ..file(r"C:\lab\empty.exe")
        };
        let conflict = File {
            embedded: UNTRUSTED_ROOT,
            ..by_catalog(r"C:\lab\conflict.dll", 0)
        };
        let mut files = lab();
        files.truncate(8);
        files.extend([marked, long, exact, empty]);
        let s = survey(&files);
        assert_eq!(s.hidden(|_| true), (12, vec![0, 1, 10]));
        assert_eq!(s.hidden(|n| n == "Microsoft Corporation"), (12, vec![]));
        assert_eq!(s.hidden(|n| n == "Lab Publisher"), (12, vec![0, 1]));
        assert_eq!(survey(&[conflict]).hidden(|_| true), (1, vec![]));
        // A hidden entry leaves the visible table only. Every entry stays in the report.
        let (_, hidden) = s.hidden(|_| true);
        let (full, view) = (s.html(&[]), s.html(&hidden));
        assert_eq!(full.matches("<tr><td>").count(), 12);
        assert_eq!(view.matches("<tr><td>").count(), 12);
        let (visible, kept) = view.split_once("<details>").unwrap();
        assert_eq!(visible.matches("<tr><td>").count(), 9);
        assert!(kept.contains("embedded.exe") && kept.contains("catalog.dll"));
        assert!(visible.contains("selfsigned.exe") && !visible.contains("embedded.exe"));
        assert!(!full.contains("<details>"));
        let text = s.summary(&hidden);
        assert!(!text.contains("embedded.exe") && text.contains("selfsigned.exe"));
        assert!(
            text.contains(
                "Hidden in view · 3 · publisher confirmed · entries remain in the report"
            )
        );
    }

    #[test]
    fn rejects_truncation_and_trailing_data() {
        let raw = frame(&lab());
        assert!(parse(&raw).is_ok());
        for end in 0..raw.len() {
            assert!(parse(&raw[..end]).is_err(), "{end}");
        }
        let mut more = raw.clone();
        more.push(0);
        assert!(parse(&more).is_err());
        let mut flags = raw.clone();
        flags[28] = 0;
        assert!(parse(&flags).is_err());
        let mut count = raw.clone();
        count[24] += 1;
        assert!(parse(&count).is_err());
        let mut magic = raw;
        magic[7] = b'1';
        assert!(parse(&magic).is_err());
        let mut twelve: Vec<File> = (0..MAX_FILES)
            .map(|i| file(&format!(r"C:\lab\{i}.exe")))
            .collect();
        assert!(parse(&frame(&twelve)).is_ok());
        twelve.push(file(r"C:\lab\more.exe"));
        assert!(parse(&frame(&twelve)).is_err());
        assert!(parse(&frame(&[])).is_err());
    }

    #[test]
    fn contradictions_are_refused() {
        let ok = file(r"C:\lab\a.exe");
        let bad = |f: File| {
            assert!(
                parse(&frame(std::slice::from_ref(&f))).is_err(),
                "{}",
                f.path
            )
        };
        assert!(parse(&frame(std::slice::from_ref(&ok))).is_ok());
        for path in [
            r"\\server\share\a.exe",
            r"\\?\C:\lab\a.exe",
            r"C:lab\a.exe",
            r"C:\lab\a.exe:stream",
            r"lab\a.exe",
            r"C:\",
        ] {
            bad(File {
                path: path.into(),
                ..ok.clone()
            });
        }
        assert!(parse(&frame(&[ok.clone(), file(r"c:\LAB\A.EXE")])).is_err());
        // Results without the step that produces them.
        bad(File {
            steps: 0,
            ..ok.clone()
        });
        bad(File {
            steps: 3,
            ..ok.clone()
        });
        bad(File {
            steps: 4,
            ..ok.clone()
        });
        bad(File {
            hashed: false,
            ..ok.clone()
        });
        bad(File {
            attributes: 0x10,
            ..ok.clone()
        });
        bad(File {
            attributes: 0x400,
            ..ok.clone()
        });
        bad(File {
            size: MAX_FILE + 1,
            ..ok.clone()
        });
        bad(File {
            source: 2,
            ..ok.clone()
        });
        bad(File {
            source: 3,
            ..ok.clone()
        });
        bad(File {
            source: 0,
            ..ok.clone()
        });
        bad(File {
            signer_code: NO_SIGNER,
            ..ok.clone()
        });
        bad(File {
            catalog: (1, 0, 0),
            ..ok.clone()
        });
        bad(File {
            catalog_path: r"C:\x.cat".into(),
            ..ok.clone()
        });
        // An accepted signature without a signer must say so.
        bad(File {
            source: 0,
            signer: String::new(),
            ..ok.clone()
        });
        bad(File {
            source: 0,
            signer_code: 7,
            signer: String::new(),
            ..ok.clone()
        });
        // No signature and no catalog result at all.
        bad(File {
            embedded: NOSIG,
            source: 0,
            signer: String::new(),
            ..ok.clone()
        });
        let cat = by_catalog(r"C:\lab\c.dll", 0);
        assert!(parse(&frame(std::slice::from_ref(&cat))).is_ok());
        bad(File {
            steps: 1,
            ..cat.clone()
        });
        bad(File {
            catalog_path: String::new(),
            ..cat.clone()
        });
        bad(File {
            catalog: (2, 5, 0),
            ..cat.clone()
        });
        bad(File {
            catalog: (1, 0, 0),
            ..cat.clone()
        });
        bad(File {
            catalog: (3, 5, 0),
            ..cat.clone()
        });
        bad(File {
            catalog: (4, 0, 0),
            ..cat.clone()
        });
        bad(File {
            source: 1,
            ..cat.clone()
        });
        bad(File {
            embedded: 0,
            ..cat.clone()
        });
        let plain = unsigned(r"C:\lab\p.exe");
        bad(File {
            signer_code: NO_SIGNER,
            ..plain.clone()
        });
        bad(File {
            catalog: (1, 0, 5),
            ..plain.clone()
        });
        bad(File {
            catalog: (1, 5, 0),
            ..plain.clone()
        });
        bad(File {
            catalog: (3, 0, 0),
            ..plain.clone()
        });
        bad(File {
            signer: "X".into(),
            ..plain.clone()
        });
        let gone = unopened(r"C:\lab\g.exe", 2);
        assert!(parse(&frame(std::slice::from_ref(&gone))).is_ok());
        bad(File {
            attributes: 0x20,
            ..gone.clone()
        });
        bad(File {
            size: 1,
            ..gone.clone()
        });
        bad(File {
            hashed: true,
            ..gone.clone()
        });
        bad(File {
            embedded: NOSIG,
            ..gone.clone()
        });
        bad(File {
            steps: 1,
            ..gone.clone()
        });
        let busy = unread(r"C:\lab\b.exe", 32);
        assert!(parse(&frame(std::slice::from_ref(&busy))).is_ok());
        bad(File {
            hashed: true,
            ..busy.clone()
        });
        bad(File {
            steps: 1,
            ..busy.clone()
        });
        bad(File {
            attributes: 0x420,
            ..busy.clone()
        });
        bad(File {
            size: MAX_FILE + 1,
            ..busy.clone()
        });
        bad(unread(r"C:\lab\b.exe", NOT_FILE));
        bad(unread(r"C:\lab\b.exe", wide::LIMIT));
        // NUL inside a text.
        let mut raw = frame(&[ok]);
        raw[START + RECORD + 8] = 0;
        raw[START + RECORD + 9] = 0;
        assert!(parse(&raw).is_err());
    }

    #[test]
    fn worst_case_fits_manifest_budget() {
        let files: Vec<File> = (0..MAX_FILES)
            .map(|i| File {
                path: format!(
                    r"C:\{}{}",
                    (b'a' + i as u8) as char,
                    "\u{202E}".repeat(MAX_PATH_UNITS - 4)
                ),
                signer: "\u{7F}".repeat(MAX_SIGNER_UNITS),
                size: MAX_FILE,
                attributes: 0xFFFF_FBEF,
                catalog_path: "\"".repeat(MAX_CATALOG_UNITS),
                embedded: u32::MAX,
                catalog: (2, 0, u32::MAX),
                steps: 3,
                source: 2,
                ..file("")
            })
            .collect();
        let raw = frame(&files);
        assert_eq!(raw.len(), max_size());
        let snap = parse(&raw).unwrap();
        let json = serde_json::to_vec(&snap).unwrap();
        assert!(json.len() <= 14 << 10, "{}", json.len());
        assert_eq!(serde_json::from_slice::<Snapshot>(&json).unwrap(), snap);
        let s = snap.publisher.unwrap();
        assert!(
            s.files
                .iter()
                .all(|Item(e)| e.marked && e.shortened && !e.signer_exact)
        );
        let mut over = raw;
        over.extend([0, 0]);
        assert!(parse(&over).is_err());
    }
}
