//! Native QCOW2 copies (v2 and v3) and the restricted QEMU process capture.
//! Layout: QEMU docs/interop/qcow2.rst, checked against `qemu-img info` 11.x.
//! QCOW2 has no disk identifier, so a link rests on the file name, the format
//! and the size only. Names from headers and processes are never opened.
use super::*;
mod process;
pub(crate) use process::collect;

pub(in crate::virt) const SCOPE: &str = "difiro.virt-qcow-native-scope/1";
const IMAGE_LIMIT: usize = 80 << 20;
const TEXT: usize = 1023;
const SNAPSHOTS: usize = 256;

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    link_basis: &'static str,
    scope: Source,
    scope_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    capture: Option<process::Capture>,
    images: Vec<Image>,
    rows: Vec<Link>,
    attachments: Vec<Attachment>,
    unattached_images: Vec<usize>,
    matches: usize,
}

#[derive(Debug, Serialize)]
struct Image {
    path: String,
    sha256: String,
    file_bytes: usize,
    qcow_version: u32,
    header_bytes: usize,
    cluster_bytes: u64,
    refcount_bits: u32,
    virtual_bytes: u64,
    encrypted: bool,
    dirty: bool,
    corrupt: bool,
    external_data: bool,
    // file_name, other or none. The text of "other" (json:, URL) is not copied.
    backing_kind: &'static str,
    backing_name: String,
    backing_format: String,
    snapshots: Vec<Snapshot>,
}

#[derive(Debug, Serialize)]
struct Snapshot {
    id: String,
    name: String,
    time_utc: String,
    vm_state_bytes: u64,
    disk_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
struct Link {
    image: usize,
    // Image positions from the given image down to its base.
    chain: Vec<usize>,
    reason: &'static str,
}

#[derive(Debug, Serialize)]
struct Attachment {
    process: usize,
    disk: usize,
    image: Option<usize>,
    chain: Vec<usize>,
    reason: &'static str,
}

fn u32_be(b: &[u8], at: usize) -> u32 {
    let mut v = [0; 4];
    v.copy_from_slice(&b[at..at + 4]);
    u32::from_be_bytes(v)
}

fn u64_be(b: &[u8], at: usize) -> u64 {
    let mut v = [0; 8];
    v.copy_from_slice(&b[at..at + 8]);
    u64::from_be_bytes(v)
}

fn bad() -> Error {
    Error::Invalid("QEMU: invalid or unsupported QCOW2 structure".into())
}

fn at(offset: u64, len: usize, b: &[u8]) -> Result<&[u8]> {
    let start = usize::try_from(offset).map_err(|_| bad())?;
    b.get(start..start.checked_add(len).ok_or_else(bad)?)
        .ok_or_else(bad)
}

fn text(b: &[u8]) -> Result<String> {
    let s = std::str::from_utf8(b).map_err(|_| bad())?;
    ensure(
        s.len() <= TEXT && !s.chars().any(char::is_control),
        "QEMU: invalid QCOW2 text",
    )?;
    Ok(s.into())
}

fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// A plain Windows path or name. Protocols, JSON and device names are refused.
fn plain(path: &str) -> bool {
    let rest = match path.as_bytes() {
        [d, b':', ..] if d.is_ascii_alphabetic() => &path[2..],
        _ => path,
    };
    !rest.contains([':', '{', '"', '|', '<', '>', '?', '*'])
        && !path.starts_with("\\\\.\\")
        && !file_name(path).is_empty()
        && path.len() <= TEXT
        && !path.chars().any(char::is_control)
}

fn is_image(b: &[u8]) -> bool {
    b.starts_with(b"QFI\xfb")
}

impl Image {
    fn read(b: &[u8], path: &str, sha256: String) -> Result<Self> {
        ensure(b.len() >= 512 && is_image(b), "QEMU: not a QCOW2")?;
        let version = u32_be(b, 4);
        ensure(matches!(version, 2 | 3), "QEMU: different QCOW2 version")?;
        let bits = u32_be(b, 20);
        ensure((9..=21).contains(&bits), "QEMU: invalid cluster size")?;
        let cluster = 1_u64 << bits;
        let (header, incompatible, order) = if version == 3 {
            (u32_be(b, 100) as usize, u64_be(b, 72), u32_be(b, 96))
        } else {
            (72, 0, 4)
        };
        let virtual_bytes = u64_be(b, 24);
        // Known incompatible bits: dirty, corrupt, external data,
        // compression type, extended L2.
        ensure(
            order <= 6
                && incompatible & !0x1f == 0
                && (version == 2 || (header >= 104 && header.is_multiple_of(8)))
                && header as u64 <= cluster
                && virtual_bytes > 0
                && virtual_bytes.is_multiple_of(512)
                && u64_be(b, 40).is_multiple_of(cluster)
                && u64_be(b, 48).is_multiple_of(cluster)
                && u64_be(b, 48) >= cluster,
            "QEMU: inconsistent QCOW2 header",
        )?;
        let (offset, size) = (u64_be(b, 8), u32_be(b, 16) as usize);
        ensure(
            (offset == 0) == (size == 0)
                && size <= TEXT
                && (offset == 0
                    || (offset >= header as u64 && offset.saturating_add(size as u64) <= cluster)),
            "QEMU: invalid parent name position",
        )?;
        let backing = text(at(offset, size, b)?)?;
        let (backing_kind, backing_name) = if backing.is_empty() {
            ("none", String::new())
        } else if plain(&backing) {
            ("file_name", backing)
        } else {
            ("other", String::new())
        };
        let end = if offset == 0 { cluster } else { offset };
        let backing_format = extensions(b, header as u64, end)?;
        ensure(
            backing_format.is_empty() || backing_kind != "none",
            "QEMU: parent format without a name",
        )?;
        Ok(Self {
            path: path.into(),
            sha256,
            file_bytes: b.len(),
            qcow_version: version,
            header_bytes: header,
            cluster_bytes: cluster,
            refcount_bits: 1 << order,
            virtual_bytes,
            encrypted: u32_be(b, 32) != 0,
            dirty: incompatible & 1 != 0,
            corrupt: incompatible & 2 != 0,
            external_data: incompatible & 4 != 0,
            backing_kind,
            backing_name,
            backing_format,
            snapshots: snapshots(b, version, cluster)?,
        })
    }
    fn base(&self) -> &str {
        file_name(&self.path)
    }
}

/// Only the backing format is kept. Other extensions are counted as opaque.
fn extensions(b: &[u8], mut next: u64, end: u64) -> Result<String> {
    let mut format = None;
    while next.checked_add(8).is_some_and(|n| n <= end) {
        let head = at(next, 8, b)?;
        let (kind, len) = (u32_be(head, 0), u32_be(head, 4) as usize);
        if kind == 0 {
            break;
        }
        ensure(
            next + 8 + len as u64 <= end,
            "QEMU: extension outside the header",
        )?;
        if kind == 0xe279_2aca {
            let value = text(at(next + 8, len, b)?)?;
            ensure(
                !value.is_empty()
                    && value.len() <= 16
                    && value
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                    && format.replace(value).is_none(),
                "QEMU: invalid parent format",
            )?;
        }
        next += 8 + (len as u64).next_multiple_of(8);
    }
    Ok(format.unwrap_or_default())
}

fn snapshots(b: &[u8], version: u32, cluster: u64) -> Result<Vec<Snapshot>> {
    let (count, mut next) = (u32_be(b, 60) as usize, u64_be(b, 64));
    ensure(
        count <= SNAPSHOTS && (count == 0 || (next >= cluster && next.is_multiple_of(cluster))),
        "QEMU: invalid snapshot table",
    )?;
    let mut out: Vec<Snapshot> = Vec::new();
    for _ in 0..count {
        let h = at(next, 40, b)?;
        let word = |o: usize| usize::from(u16::from_be_bytes([h[o], h[o + 1]]));
        let (id, name, extra) = (word(12), word(14), u32_be(h, 36) as usize);
        ensure(
            extra <= 1024 && (version == 2 || extra >= 16) && u32_be(h, 20) < 1_000_000_000,
            "QEMU: invalid snapshot entry",
        )?;
        let more = at(next + 40, extra, b)?;
        let start = next + 40 + extra as u64;
        let small = u64::from(u32_be(h, 32));
        let unix = u64::from(u32_be(h, 16));
        let ticks = (unix + 11_644_473_600) * 10_000_000 + u64::from(u32_be(h, 20)) / 100;
        let id_text = text(at(start, id, b)?)?;
        ensure(
            !id_text.is_empty() && out.iter().all(|s| s.id != id_text),
            "QEMU: repeated snapshot identifier",
        )?;
        out.push(Snapshot {
            id: id_text,
            name: text(at(start + id as u64, name, b)?)?,
            time_utc: crate::clock::utc(ticks)?,
            vm_state_bytes: if extra >= 8 { u64_be(more, 0) } else { small },
            disk_bytes: (extra >= 16).then(|| u64_be(more, 8)),
        });
        next = (start + (id + name) as u64).next_multiple_of(8);
    }
    Ok(out)
}

/// The position of the only image with this name.
fn named(images: &[Image], name: &str) -> std::result::Result<usize, &'static str> {
    let wanted = file_name(name).to_lowercase();
    let mut found = (0..images.len()).filter(|&i| images[i].base().to_lowercase() == wanted);
    match (found.next(), found.next()) {
        (Some(i), None) => Ok(i),
        (None, _) => Err("missing_image"),
        _ => Err("ambiguous_image"),
    }
}

fn chain(images: &[Image], start: usize) -> (Vec<usize>, &'static str) {
    let mut out = vec![start];
    loop {
        let image = &images[out[out.len() - 1]];
        match image.backing_kind {
            "none" if out.len() == 1 => return (out, "base_image"),
            "none" => return (out, "matching_chain"),
            "other" => return (out, "unsupported_parent"),
            _ => {}
        }
        let parent = match named(images, &image.backing_name) {
            Ok(i) => i,
            Err("missing_image") => return (out, "missing_parent"),
            Err(_) => return (out, "ambiguous_parent"),
        };
        if out.contains(&parent) {
            return (out, "cycle");
        }
        if !matches!(image.backing_format.as_str(), "" | "qcow2") {
            return (out, "different_parent_format");
        }
        out.push(parent);
    }
}

/// Files may come in any order; the content decides the role.
pub(in crate::virt) fn compare(files: &[(&str, &str)], scope: Source) -> Result<Report> {
    let (mut images, mut capture) = (Vec::<Image>::new(), None);
    for &(path, pin) in files {
        let bytes = storage::read(Path::new(path), IMAGE_LIMIT)?;
        let sha256 = hash(&bytes);
        ensure(
            sha256.eq_ignore_ascii_case(pin),
            "QEMU: different copy SHA-256",
        )?;
        if is_image(&bytes) {
            ensure(
                images.iter().all(|i| i.sha256 != sha256),
                "QEMU: two identical copies",
            )?;
            images.push(Image::read(&bytes, path, sha256)?);
            continue;
        }
        ensure(capture.is_none(), "QEMU: more than one process inventory")?;
        capture = Some(Source {
            path: path.into(),
            tsv: String::from_utf8(bytes).map_err(|_| bad())?,
            sha256,
        });
    }
    report(images, capture, scope)
}

fn report(images: Vec<Image>, capture: Option<Source>, scope: Source) -> Result<Report> {
    let (scope_version, values) = lab::scope(&scope, SCOPE, &["image", "process"])?;
    ensure(
        values.contains("image") || images.is_empty(),
        "The QEMU scope does not include images",
    )?;
    ensure(
        !images.is_empty() || capture.is_some(),
        "QEMU: no QCOW2 copies and process inventory",
    )?;
    let capture = capture
        .map(|source| process::Capture::decode(source, &scope))
        .transpose()?;
    let rows = (0..images.len())
        .map(|image| {
            let (chain, reason) = chain(&images, image);
            Link {
                image,
                chain,
                reason,
            }
        })
        .collect::<Vec<_>>();
    let mut attachments = Vec::new();
    if let Some(c) = &capture {
        for (process, disk, d) in c.disks() {
            let (image, chain, reason) = if !values.contains("process") {
                (None, Vec::new(), "outside_scope")
            } else if d.kind != "file_name" {
                (None, Vec::new(), "unsupported_disk")
            } else {
                match named(&images, &d.name) {
                    Err(e) => (None, Vec::new(), e),
                    Ok(_) if !matches!(d.format.as_str(), "" | "qcow2") => {
                        (None, Vec::new(), "different_format")
                    }
                    Ok(i) => (Some(i), rows[i].chain.clone(), "matching_name"),
                }
            };
            attachments.push(Attachment {
                process,
                disk,
                image,
                chain,
                reason,
            });
        }
    }
    let unattached_images = (0..images.len())
        .filter(|i| attachments.iter().all(|a| !a.chain.contains(i)))
        .collect();
    let matches = rows.iter().filter(|r| r.reason == "matching_chain").count()
        + attachments.iter().filter(|a| a.image.is_some()).count();
    Ok(Report {
        schema: "difiro.virt-qcow-native/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: if capture.as_ref().is_some_and(|c| c.stable() > 0) {
            "emulator_process_observed"
        } else {
            "not_established"
        },
        link_basis: "file_name_and_format",
        scope,
        scope_version,
        capture,
        images,
        rows,
        attachments,
        unattached_images,
        matches,
    })
}

impl Report {
    pub(in crate::virt) fn summary(&self) -> String {
        let mut lines = vec![
            format!(
                "QEMU · QCOW2 images {} · matching links {} · scope v{} · SHA-256 {}",
                self.images.len(),
                self.matches,
                self.scope_version,
                self.scope.sha256
            ),
            "QCOW2 does not record a disk identifier. The link is based on file name and format, without opening the referenced paths.".into(),
        ];
        if let Some(c) = &self.capture {
            c.describe(&mut lines);
        }
        for (i, image) in self.images.iter().enumerate() {
            lines.push(format!(
                "Image {} · {} · version {} · disk {} B · file {} B · parent {} · parent format {} · encrypted {} · not closed {} · damaged {} · {} · SHA-256 {}",
                i + 1,
                image.base(),
                image.qcow_version,
                image.virtual_bytes,
                image.file_bytes,
                match image.backing_kind {
                    "none" => "none",
                    "other" => "not a file, skipped",
                    _ => &image.backing_name,
                },
                or_none(&image.backing_format),
                yes(image.encrypted),
                yes(image.dirty),
                yes(image.corrupt),
                describe(self.rows[i].reason),
                image.sha256
            ));
            for s in &image.snapshots {
                lines.push(format!(
                    "Image snapshot {} · {} · {} · {} · memory state {} B",
                    i + 1,
                    s.id,
                    s.name,
                    s.time_utc,
                    s.vm_state_bytes
                ));
            }
        }
        for a in &self.attachments {
            lines.push(format!(
                "Process {} · disk {} · {}",
                a.process + 1,
                a.disk + 1,
                describe(a.reason)
            ));
        }
        for &i in &self.unattached_images {
            lines.push(format!("Image not linked to a process · {}", i + 1));
        }
        lines.join("\r\n")
    }
}

fn yes(v: bool) -> &'static str {
    if v { "yes" } else { "no" }
}

fn or_none(v: &str) -> &str {
    if v.is_empty() { "none" } else { v }
}

fn describe(reason: &str) -> &'static str {
    match reason {
        "base_image" => "Image without a parent",
        "matching_chain" => "Matching image chain",
        "matching_name" => "Matching image name in the process",
        "missing_parent" => "No copy of the parent image",
        "ambiguous_parent" => "Several copies with the parent image name",
        "different_parent_format" => "Parent image has a different format",
        "unsupported_parent" => "Parent is not a regular file",
        "missing_image" => "No copy of the image from the process",
        "ambiguous_image" => "Several copies with the same name",
        "different_format" => "Process specifies a different format",
        "unsupported_disk" => "Process disk is not a regular file",
        "cycle" => "Cycle",
        _ => "Out of scope",
    }
}

#[cfg(test)]
mod tests;
