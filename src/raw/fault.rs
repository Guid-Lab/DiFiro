//! IMG-04. Simulate a second pass over an intact, validated DFIMG001.
//! The failed sector contributes neither data nor padding to any span.
use super::image::SECTOR;
use crate::{Result, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Serialize)]
pub struct FaultMap {
    pub simulated_failure_lba: u64,
    pub sector_bytes: usize,
    pub read_bytes: usize,
    pub missing_bytes: usize,
    pub spans: Vec<Span>,
}

#[derive(Debug, Serialize)]
pub struct Span {
    pub offset_bytes: usize,
    pub end_exclusive: usize,
    #[serde(flatten)]
    pub outcome: Outcome,
}

#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Outcome {
    Read { sha256: String },
    Missing { reason: &'static str },
}

impl FaultMap {
    pub(super) fn simulate(image: &[u8], failed: u64) -> Result<Self> {
        let (blocks, tail) = image.as_chunks::<SECTOR>();
        ensure(
            tail.is_empty() && failed < blocks.len() as u64,
            "IMG [lba] Select an existing 512 B sector, numbered from zero",
        )?;
        let read = |i: usize| {
            if i as u64 == failed {
                Err("simulated_read_error")
            } else {
                Ok(&blocks[i])
            }
        };
        let mut spans = Vec::with_capacity(3);
        let mut digest = Sha256::new();
        let mut start = 0;
        for i in 0..blocks.len() {
            match read(i) {
                Ok(bytes) => digest.update(bytes),
                Err(reason) => {
                    let offset = i * SECTOR;
                    if start < offset {
                        spans.push(Span::read(start, offset, std::mem::take(&mut digest)));
                    }
                    start = offset + SECTOR;
                    spans.push(Span {
                        offset_bytes: offset,
                        end_exclusive: start,
                        outcome: Outcome::Missing { reason },
                    });
                }
            }
        }
        if start < image.len() {
            spans.push(Span::read(start, image.len(), digest));
        }
        Ok(Self {
            simulated_failure_lba: failed,
            sector_bytes: SECTOR,
            read_bytes: image.len() - SECTOR,
            missing_bytes: SECTOR,
            spans,
        })
    }

    pub(super) fn text(&self) -> String {
        let mut out = format!(
            "\r\nIMG simulation · partial result. Sector {} error (from zero).\r\nRead {} B. Missing {} B. No zero filling.\r\nThe image and range checksums above apply to the full mock before the simulation.",
            self.simulated_failure_lba, self.read_bytes, self.missing_bytes
        );
        for span in &self.spans {
            let range = format!("[{}..{})", span.offset_bytes, span.end_exclusive);
            out.push_str(&match &span.outcome {
                Outcome::Read { sha256 } => format!("\r\nRead {range} · SHA-256 {sha256}"),
                Outcome::Missing { .. } => format!("\r\nMissing {range} · forced read error"),
            });
        }
        out
    }
}

impl Span {
    fn read(offset_bytes: usize, end_exclusive: usize, digest: Sha256) -> Self {
        Self {
            offset_bytes,
            end_exclusive,
            outcome: Outcome::Read {
                sha256: format!("{:x}", digest.finalize()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash;

    #[test]
    fn only_the_failed_sector_is_missing_even_at_edges() {
        let data: Vec<u8> = (0..13 * SECTOR).map(|i| (i / SECTOR) as u8).collect();
        for failed in 0..13 {
            let map = FaultMap::simulate(&data, failed).unwrap();
            assert_eq!((map.read_bytes, map.missing_bytes), (6144, 512));
            let mut cursor = 0;
            let mut missing = 0;
            for span in &map.spans {
                assert_eq!(cursor, span.offset_bytes);
                assert!(cursor < span.end_exclusive);
                match &span.outcome {
                    Outcome::Read { sha256 } => {
                        assert_eq!(*sha256, hash(&data[cursor..span.end_exclusive]))
                    }
                    Outcome::Missing { .. } => {
                        missing += 1;
                        assert_eq!(cursor, failed as usize * SECTOR);
                        assert_eq!(span.end_exclusive, cursor + SECTOR);
                    }
                }
                cursor = span.end_exclusive;
            }
            assert_eq!((cursor, missing), (data.len(), 1));
        }
    }

    #[test]
    fn zero_blocks_are_data_and_missing_has_no_digest() {
        let map = FaultMap::simulate(&[0; 1536], 1).unwrap();
        let spans = serde_json::to_value(&map.spans).unwrap();
        assert_eq!(spans[0]["sha256"], hash(&[0; 512]));
        assert_eq!(spans[2]["sha256"], spans[0]["sha256"]);
        assert_eq!(spans[1]["state"], "missing");
        assert!(spans[1].get("sha256").is_none());
        assert!(map.text().contains("Missing [512..1024)"));
    }

    #[test]
    fn missing_contents_cannot_affect_the_pass() {
        let mut bytes = [0; 2048];
        let before = FaultMap::simulate(&bytes, 1).unwrap().text();
        bytes[512..1024].fill(42);
        assert_eq!(before, FaultMap::simulate(&bytes, 1).unwrap().text());
        bytes[1024] = 1;
        assert_ne!(before, FaultMap::simulate(&bytes, 1).unwrap().text());
    }

    #[test]
    fn rejects_partial_or_nonexistent_blocks() {
        for (size, lba) in [(0, 0), (513, 0), (1024, 2), (1024, u64::MAX)] {
            assert!(FaultMap::simulate(&vec![0; size], lba).is_err());
        }
    }
}
