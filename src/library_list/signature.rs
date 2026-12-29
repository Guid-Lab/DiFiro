//! DLL-08. Structural presence only. No trust store, catalog search or execution.
use super::pe::{self, dword, span, word};
use crate::{
    Plan, Result, ensure,
    modules::{Descriptor, Inspection, Module, object},
};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "library-signature-sample-v1";
pub(crate) struct LibrarySignature;

impl Module for LibrarySignature {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "Embedded DLL signature · lab copy",
            format: "PE",
            structure: "library_signature_v1",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }
    fn validate(&self, p: &Plan) -> Result<()> {
        super::version::LibraryVersion.validate(p)
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.unwrap_or_default();
        ensure(raw.len() == p.size, "DLL copy size does not match")?;
        let (state, reason, table, label) = match inspect_copy(raw) {
            Ok(Some(t)) => {
                let label = format!(
                    "Authenticode signature structure present · {} · WIN_CERTIFICATE from byte {} ({} B)",
                    t.format, t.offset, t.size
                );
                ("present", "embedded_signed_data", Some(Table(t)), label)
            }
            Ok(None) => (
                "absent",
                "empty_directory",
                None,
                "no embedded signature".into(),
            ),
            Err((reason, why)) => (
                "indeterminate",
                reason,
                None,
                format!("presence not determined · {why}"),
            ),
        };
        Ok(Inspection::LibrarySignature(Box::new(Snapshot {
            schema: "difiro.library_signature/1".into(),
            source_kind: "synthetic_unconfirmed".into(),
            copy_sha256: crate::hash(raw),
            state: state.into(),
            reason: reason.into(),
            table,
            trust: "unknown_offline".into(),
            summary: format!(
                "DLL signature · {label}. Synthetic sample. Trust not determined offline. Cryptography, publisher, and system catalog were not checked."
            ),
        })))
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    copy_sha256: String,
    state: String,
    reason: String,
    trust: String,
    #[serde(deserialize_with = "Option::deserialize")]
    table: Option<Table>,
    summary: String,
}
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Table(#[serde(deserialize_with = "object")] Fields);
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields {
    format: String,
    directory_offset: usize,
    offset: usize,
    size: usize,
    table_sha256: String,
}
impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        self.summary.clone()
    }
    pub(crate) fn html(&self) -> String {
        let detail = self.table.as_ref().map_or_else(String::new, |Table(t)| {
            format!(
                " · directory entry from {} · table SHA-256 <code>{}</code>",
                t.directory_offset, t.table_sha256
            )
        });
        format!(
            "<p>{}</p><p>source.bin · positions from zero · copy SHA-256 <code>{}</code>{detail}</p>",
            crate::report::escape(&self.summary),
            self.copy_sha256
        )
    }
}

type Issue = (&'static str, &'static str);
const IMAGE: Issue = ("invalid_pe", "invalid or incomplete DLL image");
const TABLE: Issue = ("invalid_table", "inconsistent certificate table boundaries");
const PROFILE_LIMIT: Issue = ("unsupported", "layout outside the profile");
const DER: Issue = (
    "unrecognized_signed_data",
    "full signature structure not recognized",
);

fn inspect_copy(raw: &[u8]) -> std::result::Result<Option<Fields>, Issue> {
    let h = pe::read(raw).map_err(|e| match e {
        pe::Error::Image => IMAGE,
        pe::Error::Unsupported => PROFILE_LIMIT,
    })?;
    let mut end = h.headers;
    for s in h.sections.as_chunks::<40>().0 {
        let start = dword(s, 20) as usize;
        let size = dword(s, 16) as usize;
        if size != 0 {
            if start < end || span(raw, start, size).is_none() {
                return Err(IMAGE);
            }
            end = start + size;
        }
    }
    if h.available < 5 || end == h.headers {
        return Err(PROFILE_LIMIT);
    }
    // IMAGE_DIRECTORY_ENTRY_SECURITY uses a file offset, never an RVA.
    let pos = h.dirs + 4 * 8;
    let offset = dword(h.opt, pos) as usize;
    let size = dword(h.opt, pos + 4) as usize;
    if (offset, size) == (0, 0) {
        // No "absent" verdict with unexplained trailing bytes.
        return if end == raw.len() {
            Ok(None)
        } else {
            Err(PROFILE_LIMIT)
        };
    }
    if offset < end
        || !offset.is_multiple_of(8)
        || size < 16
        || !size.is_multiple_of(8)
        || raw.len().checked_sub(offset) != Some(size)
    {
        return Err(TABLE);
    }
    let table = &raw[offset..];
    let length = dword(table, 0) as usize;
    if !(9..=size).contains(&length) {
        return Err(TABLE);
    }
    if length.next_multiple_of(8) != size || word(table, 4) != 0x200 || word(table, 6) != 2 {
        return Err(PROFILE_LIMIT);
    }
    let mut payload = &table[8..length];
    let body = take(&mut payload, 0x30).ok_or(DER)?;
    if payload.len() + size - length > 7
        || payload.iter().chain(&table[length..]).any(|&v| v != 0)
        || signed_data(body).is_none()
    {
        return Err(DER);
    }
    Ok(Some(Fields {
        format: h.format.into(),
        directory_offset: h.opt_offset + pos,
        offset,
        size,
        table_sha256: crate::hash(table),
    }))
}

// A single definite-length DER value. Bounded by its parent, no recursive walk.
fn take<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    let (&actual, rest) = input.split_first()?;
    if actual != tag {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 128 {
        (first as usize, rest)
    } else {
        let n = (first & 127) as usize;
        if !(1..=4).contains(&n) || *rest.first()? == 0 {
            return None;
        }
        let (digits, rest) = rest.split_at_checked(n)?;
        let len = digits.iter().fold(0usize, |x, &v| (x << 8) | v as usize);
        (len >= 128).then_some((len, rest))?
    };
    let (value, tail) = rest.split_at_checked(len)?;
    *input = tail;
    Some(value)
}

fn only(mut input: &[u8], tag: u8) -> Option<&[u8]> {
    let value = take(&mut input, tag)?;
    input.is_empty().then_some(value)
}

fn algorithm(input: &mut &[u8], oid: &[u8]) -> Option<()> {
    let mut seq = take(input, 0x30)?;
    (take(&mut seq, 6)? == oid && (seq.is_empty() || seq == [5, 0])).then_some(())
}

fn signed_data(mut content: &[u8]) -> Option<()> {
    const SHA256: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1];
    const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
    if take(&mut content, 6)? != [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2] {
        return None;
    }
    let mut signed = only(only(content, 0xa0)?, 0x30)?;
    if take(&mut signed, 2)? != [1] {
        return None;
    }
    let mut hashes = take(&mut signed, 0x31)?;
    algorithm(&mut hashes, SHA256)?;
    let mut info = take(&mut signed, 0x30)?;
    if !hashes.is_empty() || take(&mut info, 6)? != [0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 1, 4] {
        return None;
    }
    let mut spc = only(only(info, 0xa0)?, 0x30)?;
    let mut attr = take(&mut spc, 0x30)?;
    if take(&mut attr, 6)? != [0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 1, 15]
        || only(attr, 0x30)?.is_empty()
    {
        return None;
    }
    let mut digest = only(spc, 0x30)?;
    algorithm(&mut digest, SHA256)?;
    if only(digest, 4)?.len() != 32 {
        return None;
    }
    // Certificate internals and signed attributes are opaque, not authenticated.
    let certs = take(&mut signed, 0xa0)?;
    if only(certs, 0x30)?.is_empty() {
        return None;
    }
    let mut signer = only(only(signed, 0x31)?, 0x30)?;
    if take(&mut signer, 2)? != [1] {
        return None;
    }
    let mut id = take(&mut signer, 0x30)?;
    if take(&mut id, 0x30)?.is_empty() || only(id, 2)?.is_empty() {
        return None;
    }
    algorithm(&mut signer, SHA256)?;
    if take(&mut signer, 0xa0)?.is_empty() {
        return None;
    }
    algorithm(&mut signer, RSA)?;
    let value = take(&mut signer, 4)?;
    if signer.first() == Some(&0xa1) {
        take(&mut signer, 0xa1)?;
    }
    (signer.is_empty() && value.len() >= 128 && value.iter().any(|&x| x != 0)).then_some(())
}
