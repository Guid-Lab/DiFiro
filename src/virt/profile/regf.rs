//! Optional third input. A lab hive can contradict, never supply, a mode.
use super::*;

#[derive(Debug, Serialize)]
pub(super) struct Copy {
    pub path: String,
    pub sha256: String,
    pub bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import: Option<Import>,
    pub registrations: BTreeMap<String, Record>,
}
#[derive(Debug, Serialize)]
pub(super) struct Record {
    pub key_offset: u32,
    pub name: Field,
    pub flags: Field,
    pub filesystem_version: Field,
}
#[derive(Debug, Serialize)]
pub(super) struct Field {
    pub value_offset: Option<u32>,
    pub kind: Option<u32>,
    pub value: String,
}
impl Record {
    pub fn status(&self, pass: &Registration) -> &'static str {
        for v in [&self.name, &self.flags, &self.filesystem_version] {
            match v.value.as_str() {
                "-" => return "hive_missing_field",
                "!type" => return "hive_wrong_type",
                "!" => return "hive_invalid_value",
                _ => {}
            }
        }
        if self.name.value != pass.name
            || self.flags.value != pass.flags
            || self.filesystem_version.value != pass.filesystem_version
        {
            "hive_conflict"
        } else {
            "matching_hive"
        }
    }
}
impl Copy {
    pub fn read(path: &str, pin: &str, reference: Option<Source>) -> Result<Self> {
        let mut import = reference.map(Import::parse).transpose()?;
        let target = import.as_ref().map(|i| format!("{{{}}}", i.registration));
        let bytes = storage::read(Path::new(path), 1024 * 1024)?;
        let sha256 = hash(&bytes);
        ensure(
            sha256.eq_ignore_ascii_case(pin),
            "Different WSL copy SHA-256",
        )?;
        let mut registrations = BTreeMap::new();
        for entry in crate::hive::lxss::scan(&bytes, target.as_deref())
            .map_err(|why| Error::Invalid(format!("WSL REGF copy · {why}")))?
        {
            let id = normalize(&entry.name).ok_or_else(invalid)?;
            let [name, flags, fs, base, filename] = entry.fields;
            if let Some(i) = import.as_mut().filter(|i| i.registration == id) {
                i.base = check_string(base, &i.directory);
                i.name = check_string(filename, &i.filename);
            }
            let project = |text, field: Option<crate::hive::lxss::Field>| Field {
                value_offset: field.as_ref().map(|f| f.offset),
                kind: field.as_ref().map(|f| f.kind),
                value: value(text, field.map(|f| (f.kind, f.data)).ok_or(2)),
            };
            let row = Record {
                key_offset: entry.key,
                name: project(true, name),
                flags: project(false, flags),
                filesystem_version: project(false, fs),
            };
            ensure(
                registrations.insert(id, row).is_none(),
                "Repeated GUID in the WSL copy",
            )?;
        }
        Ok(Self {
            path: path.into(),
            sha256,
            bytes: bytes.len(),
            import,
            registrations,
        })
    }
}

// One independent measurement of a synthetic import. No path from either
// source is resolved. Unrecognised registry payloads stay out of the report.
#[derive(Debug, Serialize)]
pub(super) struct Import {
    pub source: Source,
    pub sid: String,
    pub registration: String,
    pub directory: String,
    pub filename: String,
    pub volume: String,
    pub folder: String,
    pub file: String,
    pub base: Comparison,
    pub name: Comparison,
}
#[derive(Debug, Serialize)]
pub(super) struct Comparison {
    pub status: &'static str,
    value_offset: Option<u32>,
    kind: Option<u32>,
}
fn check_string(field: Option<crate::hive::lxss::Field>, expected: &str) -> Comparison {
    let status = match &field {
        None => "missing",
        Some(f) if f.kind != 1 => "wrong_type",
        Some(f)
            if f.data.iter().copied().eq(expected
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)) =>
        {
            "equal"
        }
        _ => "different_bytes",
    };
    Comparison {
        status,
        value_offset: field.as_ref().map(|f| f.offset),
        kind: field.map(|f| f.kind),
    }
}
impl Import {
    fn parse(source: Source) -> Result<Self> {
        let mut lines = source.tsv.lines();
        ensure(
            header(&mut lines, "difiro.virt-wsl-import/1")? == "synthetic",
            "A lab measurement is required",
        )?;
        let [sid, id, dir, name, vol, folder, file] = lines
            .next()
            .ok_or_else(invalid)?
            .split('\t')
            .collect::<Vec<_>>()[..]
        else {
            return Err(invalid());
        };
        validate_sid(sid)?;
        let hex = |s: &str, n| {
            s.len() == n
                && s.bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                && s.bytes().any(|c| c != b'0')
        };
        let run = dir
            .strip_prefix(r"C:\Users\labtest\virt03-")
            .and_then(|s| s.strip_suffix(r"\disk-identity\Imported"))
            .ok_or_else(invalid)?;
        ensure(
            lines.next().is_none()
                && guid(id)
                && hex(run, 32)
                && hex(vol, 16)
                && hex(folder, 32)
                && hex(file, 32)
                && file != folder
                && matches!(name, "custom.vhdx" | "ext4.vhdx"),
            "Invalid WSL import measurement",
        )?;
        Ok(Self {
            sid: sid.into(),
            registration: id.to_ascii_lowercase(),
            directory: dir.into(),
            filename: name.into(),
            volume: vol.into(),
            folder: folder.into(),
            file: file.into(),
            source,
            base: check_string(None, ""),
            name: check_string(None, ""),
        })
    }
}
