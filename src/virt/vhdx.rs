//! Limited laboratory pair, MS-VHDX v20240423 §§2.2, 2.6. No log replay,
//! allocation map traversal, payload interpretation or locator path resolution.
use super::*;
use crate::{
    evtx::{u16_at, u32_at, u64_at},
    lnk::header::guid,
};
use std::ops::Range;

pub(super) const SCOPE: &str = "difiro.virt-vhdx-scope/1";
const K: usize = 65536;
const M: usize = 1 << 20;
const BAT: &str = "2DC27766-F623-4200-9D64-115E9BFD4A08";
const META: &str = "8B7CA206-4790-4B9A-B8FE-575F050F886E";
const LOCATOR: &str = "B04AEFB7-D19E-4A81-B789-25B8E9445913";
const PARAM: &str = "CAA16737-FA36-4D43-B3B6-33F0AA44E76B";
const SIZE: &str = "2FA54224-CD1B-4876-B211-5DBED83BF4B8";
const ID: &str = "BECA12AB-B2E6-4523-93EF-C309E000C746";
const LOGICAL: &str = "8141BF1D-A96F-4709-BA47-F233A8FAAB5F";
const PHYSICAL: &str = "CDA348C7-445D-4471-9CC9-E9885251C556";
const PARENT: &str = "A8D35F2D-B30B-454D-ABF7-D3D84834AB0C";
const NO_PARENT: &str = "{00000000-0000-0000-0000-000000000000}";

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    scope: Source,
    scope_version: u32,
    base: Disk,
    child: Disk,
}
#[derive(Debug, Serialize)]
pub(super) struct Disk {
    path: String,
    sha256: String,
    file_bytes: usize,
    header_offset: usize,
    sequence: u64,
    file_write_guid: String,
    data_write_guid: String,
    metadata_offset: usize,
    virtual_bytes: u64,
    virtual_disk_id: String,
    logical_sector: u32,
    physical_sector: u32,
    block_size: u32,
    parent_linkage: Option<String>,
    /// Recorded only for native copies; the pinned pair needs no names.
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_file: Option<String>,
}
impl Disk {
    pub(super) fn path(&self) -> &str {
        &self.path
    }
    pub(super) fn sha256(&self) -> &str {
        &self.sha256
    }
    /// Identity and file name of the expected parent, if there is one.
    pub(super) fn parent(&self) -> Option<(&str, Option<&str>)> {
        self.parent_linkage
            .as_deref()
            .map(|id| (id, self.parent_file.as_deref()))
    }
    pub(super) fn written_as(&self, id: &str) -> bool {
        self.data_write_guid == id
    }
}
impl Report {
    pub(super) fn pair_identity(&self) -> (&str, &str, &str) {
        // compare() requires parent_linkage == base.data_write_guid.
        (
            &self.base.sha256,
            &self.child.sha256,
            &self.base.data_write_guid,
        )
    }

    pub(super) fn summary(&self) -> String {
        let mut lines = vec![
            format!(
                "VHDX · matching parent data write identifier · scope v{} · SHA-256 {}",
                self.scope_version, self.scope.sha256
            ),
            "This does not confirm the identity of a file or checkpoint, or disk use by a machine."
                .into(),
        ];
        for (label, d) in [("Base", &self.base), ("Differencing disk", &self.child)] {
            lines.push(format!(
                "{label} · capacity {} B · disk ID {} · data write {} · file write {} · SHA-256 {}",
                d.virtual_bytes, d.virtual_disk_id, d.data_write_guid, d.file_write_guid, d.sha256
            ));
        }
        lines.join("\r\n")
    }
}
fn crc(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for (i, &byte) in data.iter().enumerate() {
        if !(4..8).contains(&i) {
            c ^= byte as u32;
        }
        for _ in 0..8 {
            c = (c >> 1) ^ if c & 1 != 0 { 0x82f63b78 } else { 0 };
        }
    }
    !c
}
fn checked(data: &[u8], sig: &[u8; 4]) -> Result<()> {
    ensure(
        data.starts_with(sig) && u32_at(data, 4) == crc(data),
        "VHDX: signature or CRC-32C",
    )
}
#[derive(Default)]
struct Spans(Vec<Range<usize>>);
impl Spans {
    fn take<'a>(
        &mut self,
        b: &'a [u8],
        offset: u64,
        len: usize,
        minimum: usize,
        align: usize,
    ) -> Result<&'a [u8]> {
        let start = usize::try_from(offset).map_err(|_| invalid())?;
        let end = start.checked_add(len).ok_or_else(invalid)?;
        ensure(
            start >= minimum
                && len > 0
                && start.is_multiple_of(align)
                && len.is_multiple_of(align)
                && self.0.iter().all(|r| end <= r.start || start >= r.end),
            "VHDX: field position or overlap",
        )?;
        let v = b.get(start..end).ok_or_else(invalid)?;
        self.0.push(start..end);
        Ok(v)
    }
}
/// Parent write identity and its file name, taken from the relative path first.
fn linkage(b: &[u8]) -> Result<(String, Option<String>)> {
    ensure(
        b.len() >= 20 && guid(b) == LOCATOR && u16_at(b, 16) == 0,
        "VHDX: locator type",
    )?;
    let n = u16_at(b, 18) as usize;
    let first = 20 + 12 * n;
    ensure(
        (2..=5).contains(&n) && first <= b.len(),
        "VHDX: parent field count",
    )?;
    let mut spans = Spans::default();
    let mut keys = std::collections::BTreeSet::new();
    let mut id = None;
    let (mut relative, mut absolute) = (None, None);
    for row in b[20..first].as_chunks::<12>().0 {
        let mut field = |i: usize| {
            let bytes = spans.take(
                b,
                u32_at(row, 4 * i) as u64,
                u16_at(row, 8 + 2 * i) as usize,
                first,
                2,
            )?;
            let words = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_le_bytes);
            char::decode_utf16(words)
                .map(|c| c.ok().filter(|v| *v != '\0').ok_or_else(invalid))
                .collect::<Result<String>>()
        };
        let key = field(0)?;
        let value = field(1)?;
        match key.as_str() {
            "parent_linkage" => {
                let v = value
                    .strip_prefix('{')
                    .and_then(|v| v.strip_suffix('}'))
                    .filter(|v| profile::guid(v))
                    .ok_or_else(invalid)?;
                id = Some(v.to_ascii_uppercase());
            }
            // Windows 11 writes an all-zero second identity; a real one would
            // leave two candidate parents, outside this one-pair scope.
            "parent_linkage2" => ensure(value == NO_PARENT, "VHDX: second parent record")?,
            "relative_path" => relative = Some(value),
            "absolute_win32_path" => absolute = Some(value),
            "volume_path" => {}
            _ => return Err(invalid()),
        }
        ensure(keys.insert(key), "VHDX: repeated parent field")?;
    }
    let file = relative
        .or(absolute)
        .and_then(|v| v.rsplit(['\\', '/']).next().map(str::to_owned));
    Ok((id.ok_or_else(invalid)?, file))
}
/// `want` pins the role and capacity of a known pair. Without it the role comes
/// from the metadata table and any capacity up to the format limit is accepted.
pub(super) fn parse(
    b: &[u8],
    path: &str,
    sha256: String,
    want: Option<(bool, u64)>,
) -> Result<Disk> {
    ensure(
        b.len() >= M && b.starts_with(b"vhdxfile"),
        "VHDX: file signature",
    )?;
    // Stricter than recovery mode: require both copies in this clean fixture.
    for at in [K, 2 * K] {
        checked(&b[at..at + 4096], b"head")?;
    }
    let (a, z) = (u64_at(b, K + 8), u64_at(b, 2 * K + 8));
    ensure(a != z, "VHDX: ambiguous header")?;
    let header_offset = if a > z { K } else { 2 * K };
    let h = &b[header_offset..header_offset + 4096];
    let file_write_guid = guid(&h[16..]);
    let data_write_guid = guid(&h[32..]);
    ensure(
        profile::guid(&file_write_guid)
            && profile::guid(&data_write_guid)
            && h[48..66] == [0; 18]
            && u16_at(h, 66) == 1,
        "VHDX: missing identifier, active log or version",
    )?;
    let mut regions = Spans::default();
    regions.take(b, u64_at(h, 72), u32_at(h, 68) as usize, M, M)?;
    let table = &b[3 * K..4 * K];
    checked(table, b"regi")?;
    ensure(
        table == &b[4 * K..5 * K] && u32_at(table, 8) == 2,
        "VHDX: differing or nonstandard region tables",
    )?;
    let mut meta = None;
    let mut bat = false;
    for row in table[16..80].as_chunks::<32>().0 {
        let offset = u64_at(row, 16);
        let bytes = regions.take(b, offset, u32_at(row, 24) as usize, M, M)?;
        ensure(u32_at(row, 28) == 1, "VHDX: region flags")?;
        match guid(row).as_str() {
            BAT => bat = true,
            META => meta = Some((offset as usize, bytes)),
            _ => return Err(invalid()),
        }
    }
    let (metadata_offset, m) = meta.ok_or_else(invalid)?;
    let n = u16_at(m, 10) as usize;
    let child = n == 6;
    ensure(
        bat && m.starts_with(b"metadata")
            && (5..=6).contains(&n)
            && want.is_none_or(|(role, _)| role == child),
        "VHDX: missing BAT or invalid metadata table",
    )?;
    let mut items = BTreeMap::new();
    let mut ranges = Spans::default();
    for row in m[32..32 + 32 * n].as_chunks::<32>().0 {
        let key = guid(row);
        let len = u32_at(row, 20) as usize;
        let (flags, size) = match key.as_str() {
            PARAM => (4, 8),
            SIZE => (6, 8),
            ID => (6, 16),
            LOGICAL | PHYSICAL => (6, 4),
            PARENT if child => (4, len),
            _ => return Err(invalid()),
        };
        ensure(
            len == size && len <= M && u32_at(row, 24) == flags,
            "VHDX: metadata size or flags",
        )?;
        let value = ranges.take(m, u32_at(row, 16) as u64, len, K, 1)?;
        ensure(
            items.insert(key, value).is_none(),
            "VHDX: repeated metadata",
        )?;
    }
    // Exactly n distinct members of the closed set above are now present.
    let virtual_bytes = u64_at(items[SIZE], 0);
    let logical_sector = u32_at(items[LOGICAL], 0);
    let physical_sector = u32_at(items[PHYSICAL], 0);
    let block_size = u32_at(items[PARAM], 0);
    let virtual_disk_id = guid(items[ID]);
    let kind = u32_at(items[PARAM], 4);
    ensure(
        virtual_bytes > 0
            && virtual_bytes <= 64 << 40
            && virtual_bytes.is_multiple_of(512)
            && want.is_none_or(|(_, size)| size == virtual_bytes)
            && logical_sector == 512
            && physical_sector == 4096
            && profile::guid(&virtual_disk_id)
            && block_size.is_power_of_two()
            && (1 << 20..=1 << 28).contains(&block_size)
            // Fixed base disks set LeaveBlockAllocated; the pinned pair is dynamic.
            && (kind == if child { 2 } else { 0 } || want.is_none() && !child && kind == 1),
        "VHDX: parameters outside the pair range",
    )?;
    let (parent_linkage, parent_file) = items.get(PARENT).map(|v| linkage(v)).transpose()?.unzip();
    Ok(Disk {
        path: path.into(),
        sha256,
        file_bytes: b.len(),
        header_offset,
        sequence: a.max(z),
        file_write_guid,
        data_write_guid,
        metadata_offset,
        virtual_bytes,
        virtual_disk_id,
        logical_sector,
        physical_sector,
        block_size,
        parent_linkage,
        parent_file: parent_file.flatten().filter(|_| want.is_none()),
    })
}
pub(super) fn compare(base: (&str, &str), child: (&str, &str), scope: Source) -> Result<Report> {
    let mut lines = scope.tsv.lines();
    let scope_version = number::<u32>(header(&mut lines, SCOPE)?)?;
    let expected = number::<u64>(lines.next().ok_or_else(invalid)?)?;
    ensure(
        scope_version > 0
            && lines.next().is_none()
            && expected > 0
            && expected <= 64 * M as u64
            && expected.is_multiple_of(512),
        "VHDX: invalid capacity range",
    )?;
    let read = |(path, pin): (&str, &str), child| {
        let bytes = storage::read(Path::new(path), 80 * M)?;
        let sum = hash(&bytes);
        ensure(
            sum.eq_ignore_ascii_case(pin),
            "VHDX: different copy SHA-256",
        )?;
        parse(&bytes, path, sum, Some((child, expected)))
    };
    let base = read(base, false)?;
    let child = read(child, true)?;
    ensure(
        child.parent_linkage.as_ref() == Some(&base.data_write_guid)
            && child.data_write_guid != base.data_write_guid,
        "VHDX: different or ambiguous parent record",
    )?;
    Ok(Report {
        schema: "difiro.virt-vhdx/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        scope,
        scope_version,
        base,
        child,
    })
}

#[cfg(test)]
pub(super) mod tests;
