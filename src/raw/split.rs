//! IMG-03 and IMG-05. Each file is the unmodified slice of a validated DFIMG001.
//! The report is published last. A check never creates or repairs files.
use super::{PlannedPart, SegmentPlan};
use crate::{Result, ensure, hash, storage};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(Debug, Serialize)]
pub struct SegmentSet {
    pub directory: String,
    #[serde(flatten)]
    outcome: Assembly,
    pub files: Vec<PartDigest>,
}

#[derive(Debug, Serialize)]
pub struct PartDigest {
    pub number: u64,
    pub name: String,
    pub sha256: String,
}

// Never label the hash of an interrupted write as the full image hash.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Assembly {
    Complete {
        reconstructed_sha256: String,
    },
    Interrupted {
        stopped_after: u64,
        prefix_bytes: u64,
        prefix_sha256: String,
        missing_bytes: u64,
    },
}

fn selected(plan: &SegmentPlan, stop_after: Option<u64>) -> Result<&[PlannedPart]> {
    ready(plan)?;
    let Some(n) = stop_after else {
        return Ok(&plan.parts);
    };
    ensure(
        n > 0 && n < plan.parts.len() as u64,
        "IMG [stop] Select a part count from 1 to the second to last in the plan",
    )?;
    Ok(&plan.parts[..n as usize])
}

fn name(part: &PlannedPart) -> String {
    format!("part-{:06}.bin", part.number)
}

fn ready(plan: &SegmentPlan) -> Result<()> {
    ensure(
        plan.shortfall_bytes == 0,
        "IMG [budget] Not enough space within the given limit for the image and reserve",
    )?;
    ensure(
        plan.parts.len() <= 4096,
        "IMG [count] Writing supports up to 4096 parts. Increase the segment size",
    )
}

fn reconstruct(
    image: &[u8],
    parts: &[PlannedPart],
    mut read: impl FnMut(&str, usize) -> Result<Vec<u8>>,
) -> Result<(String, Vec<PartDigest>)> {
    let mut whole = Sha256::new();
    let mut files = Vec::with_capacity(parts.len());
    let mut cursor = 0;
    for part in parts {
        let file = name(part);
        let bytes = read(&file, part.length_bytes as usize)?;
        let end = part.end_exclusive as usize;
        ensure(
            part.number == files.len() as u64 + 1
                && part.offset_bytes == cursor
                && bytes.len() as u64 == part.length_bytes
                && image.get(cursor as usize..end) == Some(bytes.as_slice()),
            &format!("IMG [content] Segment does not match {file}"),
        )?;
        whole.update(&bytes);
        files.push(PartDigest {
            number: part.number,
            name: file,
            sha256: hash(&bytes),
        });
        cursor = part.end_exclusive;
    }
    let sum = format!("{:x}", whole.finalize());
    ensure(
        cursor == image.len() as u64 && sum == hash(image),
        "IMG [whole] Reconstruction does not match",
    )?;
    Ok((sum, files))
}

impl SegmentSet {
    pub(super) fn process(
        image: &[u8],
        plan: &SegmentPlan,
        report: &Path,
        check: bool,
        stop_after: Option<u64>,
    ) -> Result<Self> {
        let parts = selected(plan, stop_after)?;
        let end = parts
            .last()
            .ok_or_else(|| crate::Error::Invalid("Empty IMG plan".into()))?
            .end_exclusive;
        ensure(
            if stop_after.is_some() {
                end < image.len() as u64
            } else {
                end == image.len() as u64
            },
            "IMG [extent] Plan end does not match",
        )?;
        let prefix = &image[..end as usize];
        ensure(
            report.is_absolute()
                && report
                    .extension()
                    .is_some_and(|x| x.eq_ignore_ascii_case("html")),
            "IMG [report] Enter the full path of the .html report",
        )?;
        let report = storage::local(report)?;
        let dir = report.with_extension("html.parts");
        if !check {
            ensure(!report.try_exists()?, "IMG [exists] Report already exists")?;
            storage::new_dir(&dir)?;
            for part in parts {
                let slice = &image[part.offset_bytes as usize..part.end_exclusive as usize];
                storage::write_new(&dir.join(name(part)), slice)?;
            }
        }
        let mut names = std::collections::BTreeSet::new();
        for entry in storage::entries(&dir)? {
            ensure(
                names.insert(entry?.file_name()),
                "IMG [duplicate] Repeated part name",
            )?;
            ensure(
                names.len() <= parts.len(),
                "IMG [extra] Extra files in the set",
            )?;
        }
        let (sum, files) = reconstruct(prefix, parts, |file, length| {
            ensure(
                names.remove(std::ffi::OsStr::new(file)),
                &format!("IMG [missing] Missing {file}"),
            )?;
            storage::read(&dir.join(file), length)
        })?;
        Ok(Self {
            directory: dir.display().to_string(),
            outcome: match stop_after {
                None => Assembly::Complete {
                    reconstructed_sha256: sum,
                },
                Some(n) => Assembly::Interrupted {
                    stopped_after: n,
                    prefix_bytes: end,
                    prefix_sha256: sum,
                    missing_bytes: image.len() as u64 - end,
                },
            },
            files,
        })
    }

    pub(crate) fn interrupted(&self) -> bool {
        matches!(self.outcome, Assembly::Interrupted { .. })
    }

    pub(super) fn text(&self) -> String {
        let mut out = format!("\r\nParts folder {}", self.directory);
        match &self.outcome {
            Assembly::Complete { reconstructed_sha256 } =>
                out.push_str(&format!("\r\nSHA-256 after reassembly {reconstructed_sha256}")),
            Assembly::Interrupted { stopped_after, prefix_bytes, prefix_sha256, missing_bytes } =>
                out.push_str(&format!("\r\nWriting interrupted. Part count: {stopped_after}. Written {prefix_bytes} B. Missing {missing_bytes} B from offset {prefix_bytes}.\r\nSHA-256 of the written part of the image {prefix_sha256}")),
        }
        for (i, part) in self.files.iter().enumerate() {
            if self.files.len() > 100 && i == 3 {
                out.push_str("\r\n… All checksums are in the manifest.");
            }
            if self.files.len() <= 100 || i < 3 || i + 1 == self.files.len() {
                out.push_str(&format!("\r\n{} · SHA-256 {}", part.name, part.sha256));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Vec<u8>, SegmentPlan) {
        let data = (0..6656).map(|i| (i / 512) as u8).collect();
        (data, SegmentPlan::new(6656, 2048, 1, 6657).unwrap())
    }

    #[test]
    fn exact_tail_and_ordered_bytes_define_digest() {
        let (data, plan) = fixture();
        let mut chunks = data.chunks(2048);
        let (sum, files) = reconstruct(&data, &plan.parts, |_, len| {
            let bytes = chunks.next().unwrap();
            assert_eq!(len, bytes.len());
            Ok(bytes.to_vec())
        })
        .unwrap();
        assert_eq!(sum, hash(&data));
        assert_eq!(files.len(), 4);
        for (i, file) in files.iter().enumerate() {
            assert_eq!(file.number as usize, i + 1);
            assert_eq!(file.name, format!("part-00000{}.bin", i + 1));
            assert_eq!(file.sha256, hash(data.chunks(2048).nth(i).unwrap()));
        }
    }

    #[test]
    fn reject_substitution_padding_shortening_and_read_error() {
        let (data, plan) = fixture();
        for bad in [vec![0; 512], vec![12; 511], vec![12; 513], vec![]] {
            let mut chunks = data.chunks(2048);
            assert!(
                reconstruct(&data, &plan.parts, |_, len| {
                    if len == 512 {
                        if bad.is_empty() {
                            return Err(std::io::Error::other("test").into());
                        }
                        return Ok(bad.clone());
                    }
                    Ok(chunks.next().unwrap().to_vec())
                })
                .is_err()
            );
        }
    }

    #[test]
    fn incomplete_or_unordered_plan_cannot_validate() {
        let (data, mut plan) = fixture();
        let verify = |p: &SegmentPlan| {
            let mut chunks = data.chunks(2048);
            reconstruct(&data, &p.parts, |_, _| Ok(chunks.next().unwrap().to_vec()))
        };
        plan.parts[1].number = 1;
        assert!(verify(&plan).is_err());
        plan.parts[1].number = 2;
        plan.parts.pop();
        assert!(verify(&plan).is_err());
    }

    #[test]
    fn stopped_prefix_never_verifies_as_a_whole() {
        let (data, plan) = fixture();
        for n in 1..4 {
            let parts = selected(&plan, Some(n)).unwrap();
            let end = n as usize * 2048;
            let mut chunks = data.chunks(2048);
            let (digest, files) = reconstruct(&data[..end], parts, |_, _| {
                Ok(chunks.next().unwrap().to_vec())
            })
            .unwrap();
            assert_eq!(files.len(), n as usize);
            assert_eq!(digest, hash(&data[..end]));
            let mut chunks = data.chunks(2048);
            assert!(reconstruct(&data, parts, |_, _| Ok(chunks.next().unwrap().to_vec())).is_err());
        }
        for n in [0, 4, 5, u64::MAX] {
            assert!(selected(&plan, Some(n)).is_err());
        }
    }

    #[test]
    fn swapped_or_reused_content_fails_even_with_expected_length() {
        let (data, plan) = fixture();
        let chunks: Vec<_> = data.chunks(2048).collect();
        for order in [[1, 0, 2, 3], [0, 0, 2, 3], [0, 2, 1, 3]] {
            let mut seq = order.into_iter();
            assert!(
                reconstruct(&data, &plan.parts, |_, _| Ok(
                    chunks[seq.next().unwrap()].to_vec()
                ))
                .is_err()
            );
        }
    }

    #[test]
    fn repeated_payload_is_valid_at_distinct_planned_positions() {
        let (mut data, plan) = fixture();
        data.copy_within(0..2048, 2048);
        let mut chunks = data.chunks(2048);
        let (_, files) = reconstruct(&data, &plan.parts, |_, _| {
            Ok(chunks.next().unwrap().to_vec())
        })
        .unwrap();
        assert_eq!(files[0].sha256, files[1].sha256);
        assert_ne!(files[0].name, files[1].name);
    }

    #[test]
    fn partial_manifest_has_no_full_reconstruction_digest() {
        let set = SegmentSet {
            directory: "test.html.parts".into(),
            outcome: Assembly::Interrupted {
                stopped_after: 1,
                prefix_bytes: 512,
                prefix_sha256: hash(&[0; 512]),
                missing_bytes: 1024,
            },
            files: vec![PartDigest {
                name: "part-000001.bin".into(),
                number: 1,
                sha256: hash(&[0; 512]),
            }],
        };
        let json = serde_json::to_value(&set).unwrap();
        assert_eq!(json["missing_bytes"], 1024);
        assert_eq!(json["prefix_sha256"], hash(&[0; 512]));
        assert!(json.get("reconstructed_sha256").is_none());
        assert!(set.interrupted());
        assert!(set.text().contains("Missing 1024 B from offset 512"));
        assert!(!set.text().contains("SHA-256 after reassembly"));
    }

    #[test]
    fn enforce_write_limits_before_output() {
        for (n, remaining, ok) in [(4096, 1, true), (4097, 1, false), (1, 0, false)] {
            let p = SegmentPlan::new(n * 512, 512, 1, n * 512 + remaining).unwrap();
            assert_eq!(ready(&p).is_ok(), ok);
        }
    }
}
