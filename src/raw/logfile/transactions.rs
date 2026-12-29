//! MFT-14. Correlate only after the entire linear stream passed MFT-13.
//! Markers concern the log only. We never infer a change on the volume.
use super::{Check, DATA, HEADER, LogFile, PAGE, dword, qword, restore, word};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Serialize)]
pub struct Transactions {
    pub chains: Vec<Chain>,
    pub issue: Option<&'static str>,
    pub error_offset: Option<usize>,
    pub durable_effect: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Chain {
    pub transaction_id: u32,
    pub records: Vec<Link>,
    pub commit_lsn: Option<String>,
    pub forgotten: bool,
}

#[derive(Debug, Serialize)]
pub struct Link {
    pub offset_in_range: usize,
    pub lsn: String,
    pub previous_lsn: String,
    pub redo: u16,
}

const PREPARE: u16 = 0x19;
const COMMIT: u16 = 0x1a;
const FORGET: u16 = 0x1b;

impl Transactions {
    fn link(&mut self, slots: &mut BTreeMap<u32, usize>, at: usize, rec: &[u8]) -> Check<()> {
        let id = dword(rec, 36);
        let prev = qword(rec, 8);
        let lsn = qword(rec, 0);
        if dword(rec, 32) != 1 || id < 24 || !(id - 24).is_multiple_of(40) {
            return Err("transaction_header");
        }
        // Only empty NTFS commands in this fixture profile. Do not treat
        // arbitrary bytes of a restart, undo or data record as a marker.
        let body = &rec[HEADER..];
        if body.len() != 32
            || qword(rec, 16) != 0
            || word(body, 2) != 0
            || !matches!(word(body, 4), 0 | 32)
            || word(body, 6) != 0
            || !matches!(word(body, 8), 0 | 32)
            || body[10..].iter().any(|&v| v != 0)
        {
            return Err("unsupported_payload");
        }
        let redo = word(body, 0);
        if !matches!(redo, 0 | PREPARE | COMMIT | FORGET) {
            return Err("unsupported_redo");
        }
        let index = match slots.get(&id) {
            Some(&i) => {
                let chain = &self.chains[i];
                let last = chain.records.last().unwrap();
                if prev == 0 || last.lsn != prev.to_string() {
                    return Err("previous_lsn");
                }
                if (last.redo == PREPARE && redo != COMMIT)
                    || (last.redo == COMMIT && redo != FORGET)
                {
                    return Err("marker_order");
                }
                i
            }
            None => {
                if prev != 0 {
                    return Err("orphan_lsn");
                }
                if matches!(redo, COMMIT | FORGET) {
                    return Err("isolated_marker");
                }
                let i = self.chains.len();
                slots.insert(id, i);
                self.chains.push(Chain {
                    transaction_id: id,
                    records: Vec::new(),
                    commit_lsn: None,
                    forgotten: false,
                });
                i
            }
        };
        let chain = &mut self.chains[index];
        if redo == COMMIT {
            chain.commit_lsn = Some(lsn.to_string());
        }
        if redo == FORGET {
            chain.forgotten = true;
            slots.remove(&id);
        }
        chain.records.push(Link {
            offset_in_range: at,
            lsn: lsn.to_string(),
            previous_lsn: prev.to_string(),
            redo,
        });
        Ok(())
    }

    fn trace(&mut self, log: &LogFile, bytes: &[u8]) -> Check<()> {
        if !log.complete() {
            return Err("unchecked_pages");
        }
        let mut slots = BTreeMap::new();
        // Page boundaries, alignment, lengths and unique LSNs were checked
        // against the same immutable bytes before this pass.
        for page in log.pages.iter().filter(|p| p.kind == "RCRD") {
            let start = page.offset_in_range;
            let data = restore(&bytes[start..start + PAGE], 40)?;
            let mut at = DATA;
            for _ in 0..page.records {
                let len = dword(&data, at + 24) as usize;
                self.error_offset = Some(start + at);
                self.link(&mut slots, start + at, &data[at..at + HEADER + len])?;
                at += HEADER + len.next_multiple_of(8);
            }
        }
        self.error_offset = None;
        if self.chains.is_empty() || self.chains.iter().any(|c| c.commit_lsn.is_none()) {
            return Err("missing_commit_marker");
        }
        Ok(())
    }

    pub(super) fn text(&self) -> String {
        let mut s = String::from(
            "\r\n$LogFile transactions · a commit marker does not confirm a durable effect.",
        );
        if let Some(issue) = self.issue {
            s.push_str(&format!("\r\nIncomplete links · {issue}"));
            if let Some(pos) = self.error_offset {
                s.push_str(&format!(" · +{pos} B, further entries skipped"));
            }
        }
        for c in &self.chains {
            s.push_str(&format!(
                "\r\nID {} · commit LSN {} · release {}",
                c.transaction_id,
                c.commit_lsn.as_deref().unwrap_or("none"),
                if c.forgotten { "yes" } else { "none" }
            ));
            for r in &c.records {
                s.push_str(&format!(
                    "\r\n+{} B · LSN {} · previous {} · operation {:#04x}",
                    r.offset_in_range, r.lsn, r.previous_lsn, r.redo
                ));
            }
        }
        s
    }
}

impl LogFile {
    pub(in crate::raw) fn with_transactions(bytes: &[u8]) -> crate::Result<Self> {
        let mut log = Self::read(bytes)?;
        let mut tx = Transactions {
            chains: Vec::new(),
            issue: None,
            error_offset: None,
            durable_effect: "not_established",
        };
        tx.issue = tx.trace(&log, bytes).err();
        log.transactions = Some(tx);
        Ok(log)
    }
}
