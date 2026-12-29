//! RAW-01 to RAW-11. Only a supplied synthetic image. The operator specifies a byte
//! interval, not a sector number. Only IMG and DEL read the DFIMG001 table. No full NTFS validation.
mod boot;
mod file;
mod logfile;
pub use logfile::{LogFile, LogPage};
mod download;
mod paths;
pub use download::Comparison;
mod pairs;
pub use pairs::{Association, BinEntry, BinGroup, BinPairs};
mod recycle;
pub use recycle::BinMetadata;
mod deleted;
pub use deleted::{
    Content as FragmentContent, Fragment, RecoveryComparison, Sector as FragmentSector,
};
mod fault;
mod hib;
mod image;
pub use fault::{FaultMap, Outcome as FaultOutcome, Span as FaultSpan};
mod plan;
mod split;
pub use image::{ImageLayout, Region, RegionKind};
pub use plan::{PlannedPart, SegmentPlan};
pub use split::{PartDigest, SegmentSet};
mod rename;
pub(crate) mod usn;
mod vss;
pub use boot::RecordSize;
pub use file::{
    DirectoryIndex, EndWord, ExportRow, FileExport, FileName, FileSegment, Header, IndexEntry,
    IndexNode, Names, Protection, SdsEntry, StandardInfo, Times,
};
pub use hib::{Container, ContainerKind, HibernationScope, PagingBlock};
pub use paths::{Branch, Paths, SourceRecord, Step};
pub use rename::{Observation, Rename};
pub use usn::{Journal, UsnChange, UsnRecord, UsnRemainder};
pub use vss::{Catalog, PathGroup, PathSource, Snapshot, Version};
mod geometry;
mod lookup;
use crate::{Result, ensure, hash, report::escape, storage};
pub use geometry::{Geometry, Reference};
pub(crate) use lookup::Mode;
pub(crate) use lookup::unit as lznt1_unit;
pub use lookup::{
    AttributeList, Compressed, Entry, FileReference, Lookup, MissingRecord, Resident,
    ResidentStream, Run, Segment, SizeLayout, Sizes, Stream,
};
use serde::Serialize;
use std::path::Path;

pub const MAX_IMAGE: usize = 64 << 20;

#[derive(Debug, Serialize)]
pub struct Manifest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vss: Option<Catalog>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hib: Option<Container>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layout: Option<ImageLayout>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<SegmentPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segments: Option<SegmentSet>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fault: Option<FaultMap>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fragment: Option<Fragment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery: Option<RecoveryComparison>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bin_pairs: Option<BinPairs>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bin_metadata: Option<BinMetadata>,
    pub schema: &'static str,
    pub source: String,
    pub file_id: String,
    pub image_bytes: usize,
    pub image_sha256: String,
    pub offset_bytes: u64,
    pub length_bytes: u64,
    pub end_exclusive: u64,
    pub volume_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geometry: Option<Geometry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_size: Option<RecordSize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_segment: Option<FileSegment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export: Option<FileExport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub journal: Option<Journal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rename: Option<Rename>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logfile: Option<LogFile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paths: Option<Paths>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download: Option<Comparison>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lookup: Option<Lookup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regf: Option<RegfCheck>,
}

#[derive(Debug, Serialize)]
pub struct RegfCheck {
    pub profile: &'static str,
    pub root: &'static str,
    pub expected_sha256: String,
    pub layout: crate::regf::Layout,
}

impl RegfCheck {
    fn check(bytes: &[u8], expected: &str) -> Result<Self> {
        ensure(
            (8192..=16 << 20).contains(&bytes.len()) && bytes.len().is_multiple_of(4096),
            "RAW [regf_size] Size outside the REGF profile",
        )?;
        let actual = hash(bytes);
        ensure(
            actual.eq_ignore_ascii_case(expected),
            "RAW [regf_hash] Range checksum does not match",
        )?;
        // Never infer MFT from a marker. Require the complete REG-01 profile.
        let root = "LAB-ROOT";
        let layout = crate::regf::inspect(bytes, root, None).map_err(|e| {
            crate::Error::Invalid(format!(
                "RAW [regf_type] SHA-256 matches, REGF profile does not. {e}"
            ))
        })?;
        Ok(Self {
            profile: crate::modules::EMPTY,
            root,
            expected_sha256: actual,
            layout,
        })
    }
}

fn volume(image: &[u8], offset: u64, length: u64) -> Result<&[u8]> {
    ensure(length != 0, "RAW [empty_range] Length must be positive")?;
    let end = offset
        .checked_add(length)
        .ok_or_else(|| crate::Error::Invalid("RAW [overflow] Range end overflow".into()))?;
    ensure(
        end <= image.len() as u64,
        "RAW [outside_image] Range extends beyond the image",
    )?;
    // Both endpoints now fit usize, even on a narrower target.
    Ok(&image[offset as usize..end as usize])
}

impl Manifest {
    fn decode_sds(&mut self, image: &[u8], offset: u64, length: u64) -> Result<()> {
        ensure(
            length <= 262144,
            "MFT [sds_length] $SDS range exceeds 256 KiB",
        )?;
        let stream = volume(image, offset, length)?;
        ensure(
            offset >= self.end_exclusive || offset + length <= self.offset_bytes,
            "MFT [sds_overlap] FILE and $SDS ranges overlap",
        )?;
        self.file_segment = Some(FileSegment::check_sds(
            volume(image, self.offset_bytes, self.length_bytes)?,
            offset,
            stream,
        )?);
        self.schema = "difiro.mft-sds/1";
        Ok(())
    }

    fn inspect(
        source: &str,
        file_id: String,
        image: &[u8],
        offset: u64,
        length: u64,
        reference: Option<Reference>,
    ) -> Result<Self> {
        let partition = volume(image, offset, length)?;
        let geometry = reference
            .map(|r| Geometry::check(partition, offset, r))
            .transpose()?;
        Ok(Self {
            schema: if geometry.is_some() {
                "difiro.raw-geometry/1"
            } else {
                "difiro.raw-bounds/1"
            },
            geometry,
            vss: None,
            hib: None,
            layout: None,
            plan: None,
            segments: None,
            fault: None,
            fragment: None,
            recovery: None,
            bin_pairs: None,
            bin_metadata: None,
            record_size: None,
            file_segment: None,
            export: None,
            paths: None,
            download: None,
            journal: None,
            rename: None,
            logfile: None,
            lookup: None,
            regf: None,
            source: source.into(),
            file_id,
            image_bytes: image.len(),
            image_sha256: hash(image),
            offset_bytes: offset,
            length_bytes: length,
            end_exclusive: offset + length,
            volume_sha256: hash(partition),
        })
    }

    pub fn text(&self) -> String {
        let mut text = format!(
            "Lab image {} ({} B)\r\nFile identifier {}\r\nImage SHA-256 {}\r\nStart {} B · length {} B · exclusive end {} B\r\nRange SHA-256 {}\r\n{}",
            self.source,
            self.image_bytes,
            self.file_id,
            self.image_sha256,
            self.offset_bytes,
            self.length_bytes,
            self.end_exclusive,
            self.volume_sha256,
            self.geometry
                .as_ref()
                .map(|g| g.text(self.lookup.is_some() || self.record_size.is_some()))
                .unwrap_or_else(|| {
                    "Boundaries were provided by the operator. The file system was not checked."
                        .into()
                })
        );
        if let Some(c) = &self.recovery {
            text.push_str(&c.text());
        }
        if let Some(pairs) = &self.bin_pairs {
            text.push_str(&pairs.text());
        }
        if let Some(bin) = &self.bin_metadata {
            text.push_str(&bin.text());
        }
        if let Some(f) = &self.fragment {
            text.push_str(&f.text());
        }
        if let Some(fault) = &self.fault {
            text.push_str(&fault.text());
        }
        if let Some(layout) = &self.layout {
            text.push_str(&layout.text());
        }
        if let Some(plan) = &self.plan {
            text.push_str(&plan.text(self.segments.is_some()));
        }
        if let Some(set) = &self.segments {
            text.push_str(&set.text());
        }
        if let Some(hib) = &self.hib {
            text.push_str(&hib.text());
        }
        if let Some(vss) = &self.vss {
            text.push_str(&vss.text());
        }
        if let Some(e) = &self.export {
            text.push_str(&e.text());
        }
        if let Some(log) = &self.logfile {
            text.push_str(&log.text());
        }
        if let Some(r) = &self.rename {
            text.push_str(&r.text());
        }
        if let Some(j) = &self.journal {
            text.push_str(&j.text(self.schema == "difiro.mft-changes/1"));
        }
        if let Some(paths) = &self.paths {
            text.push_str(&paths.text());
        }
        if let Some(t) = &self.download {
            text.push_str(&t.text());
        }
        if let Some(segment) = &self.file_segment {
            text.push_str(&segment.text());
        }
        if let Some(size) = &self.record_size {
            text.push_str(&size.text());
        }
        if let Some(check) = &self.regf {
            text.push_str(&format!(
                "\r\nRange SHA-256 and profile {} match. Empty root {}.",
                check.profile, check.root
            ));
        }
        if let Some(found) = &self.lookup {
            text.push_str("\r\n");
            text.push_str(&found.text());
        }
        text
    }

    pub(crate) fn list(&self) -> Option<&AttributeList> {
        self.lookup.as_ref()?.attribute_list.as_ref()
    }
    pub(crate) fn compressed(&self) -> bool {
        self.lookup.as_ref().is_some_and(|l| l.compressed.is_some())
    }
    pub(crate) fn sparse(&self) -> bool {
        self.lookup
            .as_ref()
            .and_then(|l| l.stream.as_ref())
            .is_some_and(|s| s.hole_bytes.is_some())
    }
    pub(crate) fn has_sizes(&self) -> bool {
        self.lookup.as_ref().is_some_and(|l| l.sizes.is_some())
    }
    pub(crate) fn has_streams(&self) -> bool {
        self.lookup.as_ref().is_some_and(|l| l.streams.is_some())
    }
    pub(crate) fn has_runs(&self) -> bool {
        self.lookup.as_ref().is_some_and(|l| l.stream.is_some())
    }
    pub(crate) fn has_resident(&self) -> bool {
        self.lookup.as_ref().is_some_and(|l| l.resident.is_some())
    }
    pub(crate) fn reference_matched(&self) -> bool {
        self.lookup
            .as_ref()
            .is_some_and(|l| l.operator_reference.is_some())
    }

    fn page(&self) -> Result<(String, String)> {
        let json = serde_json::to_string(self)?;
        let digest = hash(json.as_bytes());
        let (step, title) = if self.recovery.is_some() {
            ("DEL-04", "Comparison of recovered data with the original")
        } else if self.bin_pairs.is_some() {
            ("DEL-02", "Links in the mock Recycle Bin")
        } else if self.bin_metadata.is_some() {
            ("DEL-01", "Recycle Bin metadata in the mock")
        } else if self.fragment.is_some() {
            ("DEL-03", "Fragment from a mock deleted file")
        } else if self.fault.is_some() {
            ("IMG-04", "Map of an incomplete mock read")
        } else if self.segments.as_ref().is_some_and(SegmentSet::interrupted) {
            ("IMG-05", "Interrupted mock write. Image incomplete")
        } else if self.segments.is_some() {
            ("IMG-03", "Image segments and reconstruction check")
        } else if self.plan.is_some() {
            ("IMG-02", "Image split plan and space reserve")
        } else if self.layout.is_some() {
            ("IMG-01", "Partitions and gaps in a lab image")
        } else if let Some(h) = &self.hib {
            match h.kind {
                ContainerKind::Hibernation => {
                    ("HIB-01 · HIB-02", "Type and range of a hibernation mock")
                }
                ContainerKind::Paging => (
                    "HIB-01 · HIB-03",
                    "Map of block descriptors in a mock page file",
                ),
            }
        } else if matches!(self.vss, Some(Catalog::Missing { .. })) {
            ("VSS-04", "Shadow copy lost during analysis")
        } else if matches!(self.vss, Some(Catalog::Compared { .. })) {
            ("VSS-03", "Comparison of file versions in shadow copies")
        } else if matches!(self.vss, Some(Catalog::Bound { .. })) {
            ("VSS-02", "Paths by shadow copy volume")
        } else if self.vss.is_some() {
            ("VSS-01", "List of lab shadow copies")
        } else if self.download.is_some() {
            ("TIME-05", "Chromium downloads, MFT, and Prefetch")
        } else if self.export.is_some() {
            ("MFT-15", "FILE header export")
        } else if self.schema == "difiro.mft-transactions/1" {
            ("MFT-14", "$LogFile transaction links")
        } else if self.logfile.is_some() {
            ("MFT-13", "$LogFile boundaries and pages")
        } else if self.rename.is_some() {
            ("MFT-12", "USN rename and FILE record")
        } else if self.schema == "difiro.mft-changes/1" {
            ("MFT-11", "Reasons and time of USN entries")
        } else if self.journal.is_some() {
            ("MFT-10", "USN record versions and boundaries")
        } else if self.has_sizes() {
            ("MFT-07", "Data length and occupied clusters")
        } else if self.paths.is_some() {
            ("MFT-06", "Paths and hard links in the MFT")
        } else if self.schema == "difiro.mft-sds/1" {
            ("MFT-09", "FILE security identifier and $SDS entry")
        } else if self.schema == "difiro.mft-i30/1" {
            ("MFT-08", "$I30 directory index and remnants")
        } else if self.schema == "difiro.mft-names/1" {
            ("MFT-05", "FILE_NAME names and parent references")
        } else if self.schema == "difiro.mft-times/1" {
            ("MFT-04", "STANDARD_INFORMATION times in a FILE record")
        } else if self.file_segment.is_some() {
            ("MFT-02 / MFT-03", "FILE record fixup and header check")
        } else if self.record_size.is_some() {
            ("MFT-01", "MFT record size from the boot sector")
        } else if self.regf.is_some() {
            ("RAW-11", "Range check against a REGF hive reference")
        } else if self.has_streams() {
            ("RAW-09", "Data streams in a file record")
        } else if self.list().is_some() {
            ("RAW-07", "File attribute list in an image")
        } else if self.compressed() {
            ("RAW-10", "Compressed data in an image")
        } else if self.sparse() {
            ("RAW-08", "Sparse file data and holes in an image")
        } else if self.has_runs() {
            ("RAW-06", "File cluster runs in an image")
        } else if self.has_resident() {
            ("RAW-05", "File data stored in an MFT record")
        } else if self.reference_matched() {
            ("RAW-04", "File reference in a synthetic MFT")
        } else if self.lookup.is_some() {
            ("RAW-03", "File path in a synthetic MFT")
        } else if self.geometry.is_some() {
            ("RAW-02", "NTFS test volume geometry")
        } else {
            ("RAW-01", "Test volume boundaries")
        };
        let html = format!(
            r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>DiFiro | {step}</title>
<style>body{{margin:3em auto;max-width:65rem;padding:0 1em;color:#173345;font:16px system-ui}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.55}}</style>
<h1>{title}</h1><p>DiFiro {} · {step}</p><pre>{}</pre>
<details><summary>Source manifest · SHA-256 {digest}</summary><pre id="manifest">{}</pre></details></html>"#,
            crate::VERSION,
            escape(&self.text()),
            escape(&json)
        );
        Ok((html, digest))
    }

    pub(crate) fn report(&self, path: &Path, anchor: Option<&str>) -> Result<(String, String)> {
        ensure(
            path.extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("html")),
            "An .html file is required",
        )?;
        let (page, digest) = self.page()?;
        let bytes = page.as_bytes();
        let sum = hash(bytes);
        if let Some(expected) = anchor {
            ensure(
                sum.eq_ignore_ascii_case(expected),
                "SHA-256 of the regenerated report does not match",
            )?;
            ensure(storage::read(path, bytes.len())? == bytes, "Changed report")?;
        } else {
            storage::write_new(path, bytes)?;
        }
        Ok((sum, digest))
    }
}

pub(crate) enum Analysis<'a> {
    Range,
    ImgLayout,
    ImgFault(u64),
    DelCompare,
    DelPairs,
    DelMetadata,
    DelFragment(u64),
    ImgPlan {
        segment: u64,
        reserve: u64,
        available: u64,
        stop_after: Option<u64>,
        split: Option<(&'a Path, bool)>,
    },
    HibInspect,
    VssList,
    VssPaths,
    VssVersions,
    Boot,
    File,
    Times,
    Names,
    Index,
    Usn,
    LogFile,
    Transactions,
    Export(usize),
    Changes,
    Rename(u64, u64),
    Sds(u64, u64),
    Paths(usize, FileReference),
    Download(usize, FileReference, &'a str, &'a str),
    Regf(&'a str),
    Lookup(&'a str, Mode),
}

pub(crate) fn read(
    source: &str,
    offset: u64,
    length: u64,
    reference: Option<Reference>,
    analysis: Analysis<'_>,
) -> Result<Manifest> {
    ensure(cfg!(windows), "RAW requires Windows")?;
    let path = Path::new(source);
    ensure(
        path.is_absolute()
            && path
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("img")),
        "Enter the full path to a local .img lab image",
    )?;
    let input = storage::input(path, MAX_IMAGE)?;
    let id = input.identity()?;
    let image = input.read()?;
    if let Analysis::HibInspect = analysis {
        hib::check_extent(image.len() as u64, offset, length)?;
    }
    let mut m = Manifest::inspect(source, id, &image, offset, length, reference)?;
    if let Analysis::ImgPlan {
        segment,
        reserve,
        available,
        stop_after,
        split,
    } = analysis
    {
        m.layout = Some(ImageLayout::read(&image, offset, length)?);
        let plan = SegmentPlan::new(length, segment, reserve, available)?;
        if let Some((path, check)) = split {
            m.segments = Some(SegmentSet::process(&image, &plan, path, check, stop_after)?);
            m.schema = if stop_after.is_some() {
                "difiro.img-stop/1"
            } else {
                "difiro.img-split/1"
            };
        } else {
            m.schema = "difiro.img-plan/1";
        }
        m.plan = Some(plan);
    } else if let Analysis::DelCompare = analysis {
        m.recovery = Some(RecoveryComparison::read(volume(&image, offset, length)?)?);
        m.schema = "difiro.del-compare/1";
    } else if let Analysis::DelPairs = analysis {
        m.bin_pairs = Some(BinPairs::read(volume(&image, offset, length)?));
        m.schema = "difiro.del-pairs/1";
    } else if let Analysis::DelMetadata = analysis {
        m.bin_metadata = Some(BinMetadata::read(volume(&image, offset, length)?));
        m.schema = "difiro.del-metadata/1";
    } else if let Analysis::DelFragment(mask) = analysis {
        m.fragment = Some(Fragment::read(&image, offset, length, mask)?);
        m.schema = "difiro.del-fragment/1";
    } else if let Analysis::ImgFault(lba) = analysis {
        // Validate the source, but never present the original layout as recovered.
        ImageLayout::read(&image, offset, length)?;
        m.fault = Some(FaultMap::simulate(&image, lba)?);
        m.schema = "difiro.img-fault/1";
    } else if let Analysis::ImgLayout = analysis {
        m.layout = Some(ImageLayout::read(&image, offset, length)?);
        m.schema = "difiro.img-layout/1";
    } else if let Analysis::HibInspect = analysis {
        m.hib = Some(Container::read(volume(&image, offset, length)?, offset)?);
        m.schema = "difiro.hib-inspect/1";
    } else if let Analysis::VssVersions = analysis {
        m.vss = Some(Catalog::compare(volume(&image, offset, length)?)?);
        m.schema = "difiro.vss-versions/1";
    } else if let Analysis::VssPaths = analysis {
        m.vss = Some(Catalog::bind(volume(&image, offset, length)?)?);
        m.schema = "difiro.vss-paths/1";
    } else if let Analysis::VssList = analysis {
        m.vss = Some(Catalog::read(volume(&image, offset, length)?)?);
        m.schema = "difiro.vss-list/1";
    } else if let Analysis::Export(size) = analysis {
        m.export = Some(FileExport::read(volume(&image, offset, length)?, size)?);
        m.schema = "difiro.mft-export/1";
    } else if let Analysis::Transactions = analysis {
        m.logfile = Some(LogFile::with_transactions(volume(&image, offset, length)?)?);
        m.schema = "difiro.mft-transactions/1";
    } else if let Analysis::LogFile = analysis {
        m.logfile = Some(LogFile::read(volume(&image, offset, length)?)?);
        m.schema = "difiro.mft-logfile/1";
    } else if let Analysis::Rename(start, len) = analysis {
        m.decode_rename(&image, start, len)?;
    } else if let Analysis::Changes = analysis {
        m.journal = Some(Journal::changes(volume(&image, offset, length)?));
        m.schema = "difiro.mft-changes/1";
    } else if let Analysis::Usn = analysis {
        m.journal = Some(Journal::read(volume(&image, offset, length)?));
        m.schema = "difiro.mft-usn/1";
    } else if let Analysis::Download(size, target, history, pf) = analysis {
        let paths = Paths::read(volume(&image, offset, length)?, size, target)?;
        m.download = Some(Comparison::read(&paths, history, pf)?);
        m.paths = Some(paths);
        m.schema = "difiro.time-download/1";
    } else if let Analysis::Paths(size, target) = analysis {
        m.paths = Some(Paths::read(volume(&image, offset, length)?, size, target)?);
        m.schema = "difiro.mft-paths/1";
    } else if let Analysis::Sds(start, len) = analysis {
        m.decode_sds(&image, start, len)?;
    } else if let Analysis::Index = analysis {
        m.file_segment = Some(FileSegment::check_index(volume(&image, offset, length)?)?);
        m.schema = "difiro.mft-i30/1";
    } else if let Analysis::Names = analysis {
        m.file_segment = Some(FileSegment::check_names(volume(&image, offset, length)?)?);
        m.schema = "difiro.mft-names/1";
    } else if let Analysis::Times = analysis {
        m.file_segment = Some(FileSegment::check_times(volume(&image, offset, length)?)?);
        m.schema = "difiro.mft-times/1";
    } else if let Analysis::File = analysis {
        m.file_segment = Some(FileSegment::check(volume(&image, offset, length)?)?);
        m.schema = "difiro.mft-file/1";
    } else if let Analysis::Boot = analysis {
        m.decode_boot(volume(&image, offset, length)?)?;
    } else if let Analysis::Regf(sha) = analysis {
        ensure(m.geometry.is_none(), "RAW [regf_mode] Mode conflict")?;
        m.regf = Some(RegfCheck::check(volume(&image, offset, length)?, sha)?);
        m.schema = "difiro.raw-regf/1";
    } else if let Analysis::Lookup(target, mode) = analysis {
        let geometry = m
            .geometry
            .as_ref()
            .ok_or_else(|| crate::Error::Invalid("MFT geometry missing".into()))?;
        m.lookup = Some(Lookup::find(
            volume(&image, offset, length)?,
            geometry,
            target,
            mode,
        )?);
        m.schema = if m.has_sizes() {
            "difiro.mft-sizes/1"
        } else if m.has_streams() {
            "difiro.raw-streams/1"
        } else if m.list().is_some() {
            "difiro.raw-list/1"
        } else if m.compressed() {
            "difiro.raw-compressed/1"
        } else if m.sparse() {
            "difiro.raw-sparse/1"
        } else if m.has_runs() {
            "difiro.raw-runs/1"
        } else if m.has_resident() {
            "difiro.raw-resident/1"
        } else if m.reference_matched() {
            "difiro.raw-reference/1"
        } else {
            "difiro.raw-path/1"
        };
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges_match_wider_arithmetic() {
        let image = [0, 1, 2, 3, 4, 5, 6, 7];
        for size in 0..=image.len() {
            for start in (0..=10).chain([u64::MAX - 1, u64::MAX]) {
                for len in (0..=10).chain([u64::MAX - 1, u64::MAX]) {
                    let result = volume(&image[..size], start, len);
                    let end = start as u128 + len as u128;
                    assert_eq!(result.is_ok(), len > 0 && end <= size as u128);
                    if let Ok(v) = result {
                        assert_eq!(v.len() as u64, len);
                        assert_eq!(v[0], start as u8);
                        assert_eq!(v[v.len() - 1], (end - 1) as u8);
                    }
                }
            }
        }
    }

    #[test]
    fn report_binds_whole_source_and_exact_range() {
        let parse = |b: &[u8], start| {
            Manifest::inspect("A&B.img", "lab".into(), b, start, 3, None).unwrap()
        };
        let a = parse(b"!abcabc?", 1);
        assert_eq!(
            a.volume_sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(a.end_exclusive, 4);
        let page = a.page().unwrap();
        assert!(page.0.contains("A&amp;B.img") && !page.0.contains("A&B.img"));
        assert_eq!(page.1, hash(&serde_json::to_vec(&a).unwrap()));
        for b in [parse(b"xabcabc?", 1), parse(b"!abcabc?", 4)] {
            assert_eq!(b.volume_sha256, a.volume_sha256);
            let other = b.page().unwrap();
            assert_ne!(other.0, page.0);
            assert_ne!(other.1, page.1);
        }
    }
}

#[cfg(test)]
mod regf_tests {
    use super::*;
    #[test]
    fn only_empty_lab_root_can_back_a_regf_report() {
        let mut b = vec![0u8; 8192];
        b[..4].copy_from_slice(b"regf");
        for (i, n) in [
            (4, 1u32),
            (8, 1),
            (20, 1),
            (24, 5),
            (32, 1),
            (36, 32),
            (40, 4096),
            (44, 1),
        ] {
            b[i..i + 4].copy_from_slice(&n.to_le_bytes());
        }
        let sum = (0..508)
            .step_by(4)
            .fold(0, |s, i| s ^ crate::regf::word(&b, i));
        b[508..512].copy_from_slice(&sum.to_le_bytes());
        b[4096..4100].copy_from_slice(b"hbin");
        b[4105] = 16;
        b[4128..4132].copy_from_slice(&(-88i32).to_le_bytes());
        b[4132..4135].copy_from_slice(b"nk,");
        for i in [20, 32, 36, 44, 48, 52] {
            b[4128 + i..4132 + i].fill(255);
        }
        b[4204] = 8;
        b[4208..4216].copy_from_slice(b"LAB-ROOT");
        b[4216..4220].copy_from_slice(&3976u32.to_le_bytes());
        let d = hash(&b);
        let mut m = Manifest::inspect("fixture.img", "lab".into(), &b, 0, 8192, None).unwrap();
        m.regf = Some(RegfCheck::check(&b, &d.to_uppercase()).unwrap());
        m.schema = "difiro.raw-regf/1";
        let page = m.page().unwrap().0;
        assert!(page.contains("RAW-11") && page.contains("LAB-ROOT") && page.contains(&d));
        for at in [0, 508, 4096, 4132, 4208, 4216] {
            b[at] ^= 1;
            assert!(RegfCheck::check(&b, &hash(&b)).is_err());
            b[at] ^= 1;
        }
    }
}
