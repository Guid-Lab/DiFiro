//! DLL-07. One synthetic DFLL observation paired explicitly with one offline DLL.
use super::pe::{self, dword, span};
use crate::{
    Plan, Result, ensure,
    modules::{Descriptor, Inspection, Module, object},
};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "library-base-sample-v1";
const COPY: usize = 8 + super::HEADER + super::WIDTH;
pub(crate) struct LibraryBase;

impl Module for LibraryBase {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "DLL base · observation and lab copy",
            format: "DFBA0001",
            structure: "library_base_v1",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }
    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            (COPY + 1..=COPY + 16 * 1024 * 1024).contains(&p.size)
                && p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name),
            "Required: a DLL observation and a copy up to 16 MiB with name and SHA-256 without REGF fields",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.unwrap_or_default();
        ensure(
            raw.len() == p.size && raw.starts_with(b"DFBA0001"),
            "Invalid DLL base comparison sample",
        )?;
        let list = super::parse(&raw[8..COPY])?;
        let entry = &list.records[0].0;
        let observed = u64::from_le_bytes(raw[36..44].try_into().unwrap());
        let copy = &raw[COPY..];
        let (state, label, image, delta) = match read_image(copy) {
            Ok(img) => {
                let (state, label, delta) = if img.size_bytes != entry.size_bytes {
                    ("size_mismatch", "different image sizes", None)
                } else if !observed.is_multiple_of(4096)
                    || (img.format == "PE32" && !fits32(observed, img.size_bytes))
                {
                    (
                        "invalid_observation",
                        "address outside the profile range",
                        None,
                    )
                } else {
                    let diff = i128::from(observed) - i128::from(img.preferred);
                    let (state, label) = if diff == 0 {
                        ("same", "addresses match")
                    } else {
                        ("different", "addresses differ")
                    };
                    (state, label, Some(diff.to_string()))
                };
                (state, label, Some(Image(img)), delta)
            }
            Err(pe::Error::Image) => ("invalid_pe", "invalid or incomplete DLL image", None, None),
            Err(pe::Error::Unsupported) => {
                ("unsupported", "format outside the profile", None, None)
            }
        };
        let preferred = image.as_ref().map_or_else(
            || "not determined".into(),
            |Image(v)| {
                format!(
                    "0x{:016X} · {} · {} B · ImageBase from byte {}",
                    v.preferred, v.format, v.size_bytes, v.source_offset
                )
            },
        );
        let difference = delta
            .as_ref()
            .map_or_else(|| "no comparison".into(), |d| format!("difference {d} B"));
        let summary = format!(
            "DLL base · {label} · {} · PID {} · observed {} · {} B · preferred {preferred} · {difference}. Synthetic sample. The difference may result from relocation. It is not an alert by itself. DLL identity and cause unconfirmed.",
            entry.name, list.pid, entry.base, entry.size_bytes
        );
        Ok(Inspection::LibraryBase(Box::new(Snapshot {
            schema: "difiro.library_base/1".into(),
            source_kind: "synthetic_unconfirmed".into(),
            record_sha256: crate::hash(&raw[8..COPY]),
            copy_sha256: crate::hash(copy),
            pid: list.pid,
            creation_filetime: list.creation_filetime,
            name: entry.name.clone(),
            observed: entry.base.clone(),
            observed_size: entry.size_bytes,
            image,
            state: state.into(),
            delta_bytes: delta,
            summary,
        })))
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    record_sha256: String,
    copy_sha256: String,
    pid: u32,
    #[serde(deserialize_with = "Option::deserialize")]
    creation_filetime: Option<String>,
    name: String,
    observed: String,
    observed_size: u32,
    #[serde(deserialize_with = "Option::deserialize")]
    image: Option<Image>,
    state: String,
    #[serde(deserialize_with = "Option::deserialize")]
    delta_bytes: Option<String>,
    summary: String,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Image(#[serde(deserialize_with = "object")] Fields);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields {
    format: String,
    source_offset: usize,
    size_bytes: u32,
    #[serde(with = "address")]
    preferred: u64,
}

// Fixed-width strings avoid loss of precision in JavaScript and JSON consumers.
mod address {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    pub fn serialize<S: Serializer>(value: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("0x{value:016X}"))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        let s = String::deserialize(d)?;
        s.strip_prefix("0x")
            .and_then(|v| u64::from_str_radix(v, 16).ok())
            .filter(|v| format!("0x{v:016X}") == s)
            .ok_or_else(|| D::Error::custom("Invalid DLL address"))
    }
}

impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        self.summary.clone()
    }
    pub(crate) fn html(&self) -> String {
        format!(
            "<p>{}</p><p>source.bin · from zero · DFLL0001 from 8 · address from 36 · process creation FILETIME {} · record SHA-256 <code>{}</code> · copy from {COPY} · copy SHA-256 <code>{}</code>. The difference is the observed address minus the preferred one.</p>",
            crate::report::escape(&self.summary),
            self.creation_filetime.as_deref().unwrap_or("none"),
            self.record_sha256,
            self.copy_sha256
        )
    }
}

fn fits32(base: u64, size: u32) -> bool {
    base.checked_add(u64::from(size) - 1)
        .is_some_and(|last| last <= u64::from(u32::MAX))
}

fn read_image(copy: &[u8]) -> std::result::Result<Fields, pe::Error> {
    use pe::Error::Image as Invalid;
    let h = pe::read(copy)?;
    let size = dword(h.opt, 56);
    let align = dword(h.opt, 32);
    let (offset, base) = if h.format == "PE32" {
        (28, u64::from(dword(h.opt, 28)))
    } else {
        (24, u64::from_le_bytes(h.opt[24..32].try_into().unwrap()))
    };
    if base == 0
        || !base.is_multiple_of(65536)
        || !align.is_power_of_two()
        || !size.is_multiple_of(align)
        || size as usize <= h.headers
        || base.checked_add(u64::from(size) - 1).is_none()
        || (h.format == "PE32" && !fits32(base, size))
    {
        return Err(Invalid);
    }
    for s in h.sections.as_chunks::<40>().0 {
        let start = dword(s, 20) as usize;
        let disk = dword(s, 16);
        let va = dword(s, 12);
        if (disk != 0 && (start < h.headers || span(copy, start, disk as usize).is_none()))
            || (va as usize) < h.headers
            || !va.is_multiple_of(align)
            || va
                .checked_add(disk.max(dword(s, 8)))
                .is_none_or(|end| end > size)
        {
            return Err(Invalid);
        }
    }
    Ok(Fields {
        format: h.format.into(),
        source_offset: COPY + h.opt_offset + offset,
        size_bytes: size,
        preferred: base,
    })
}
