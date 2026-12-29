//! MFT-06. A contiguous synthetic MFT starting with slot zero. Follow only
//! FILE_NAME references. Never access a reconstructed name on the host.
use super::{FileReference, FileSegment};
use crate::{Result, ensure, hash};
use serde::Serialize;
use std::fmt::Write;

const ROOT: u64 = 5;
const MAX_DEPTH: usize = 32;
const MAX_EDGES: usize = 128;

#[derive(Debug, Serialize)]
pub struct Paths {
    pub record_bytes: usize,
    pub target: FileReference,
    pub records: Vec<SourceRecord>,
    pub branches: Vec<Branch>,
}

#[derive(Debug, Serialize)]
pub struct SourceRecord {
    pub slot: u64,
    pub offset_in_range: usize,
    pub sha256: String,
    pub restored_sha256: Option<String>,
    pub sequence: Option<u16>,
    pub issue: Option<&'static str>,
}

#[derive(Debug, Serialize, Clone)]
pub struct Step {
    pub slot: u64,
    pub attribute_offset: usize,
    pub instance: u16,
    pub namespace: u8,
    pub name: String,
    pub parent: FileReference,
}

#[derive(Debug, Serialize)]
pub struct Branch {
    // Leaf first. The terminal reference is the root or the failed hop.
    pub steps: Vec<Step>,
    pub terminal: FileReference,
    pub issue: Option<&'static str>,
    pub path: Option<String>,
    pub dos_alias: bool,
}

impl Paths {
    pub(super) fn read(table: &[u8], record_bytes: usize, target: FileReference) -> Result<Self> {
        ensure(
            matches!(record_bytes, 1024 | 4096) && table.len().is_multiple_of(record_bytes),
            "MFT [table] A run of whole 1024 or 4096 B records from offset zero is required",
        )?;
        ensure(
            target.sequence != 0 && target.record < (table.len() / record_bytes) as u64,
            "MFT [target] Record out of range or zero sequence",
        )?;
        let mut out = Self {
            record_bytes,
            target,
            records: vec![],
            branches: vec![],
        };
        let mut budget = MAX_EDGES;
        out.visit(table, target, &mut Vec::new(), &mut budget)?;
        ensure(
            out.text().encode_utf16().count() <= 24000,
            "MFT [paths] Path list too long",
        )?;
        Ok(out)
    }

    fn finish(&mut self, steps: &[Step], terminal: FileReference, issue: Option<&'static str>) {
        let path = issue.is_none().then(|| {
            let mut s = String::new();
            for step in steps.iter().rev() {
                s.push('\\');
                s.push_str(&step.name);
            }
            if s.is_empty() {
                s.push('\\');
            }
            s
        });
        self.branches.push(Branch {
            steps: steps.to_vec(),
            terminal,
            issue,
            path,
            dos_alias: steps.iter().any(|e| e.namespace == 2),
        });
    }

    fn visit(
        &mut self,
        table: &[u8],
        current: FileReference,
        steps: &mut Vec<Step>,
        budget: &mut usize,
    ) -> Result<()> {
        let slot = current.record;
        // Check before multiplying a 48-bit reference by a record size.
        if slot >= (table.len() / self.record_bytes) as u64 {
            self.finish(steps, current, Some("orphan"));
            return Ok(());
        }
        let offset = slot as usize * self.record_bytes;
        let raw = &table[offset..offset + self.record_bytes];
        let segment = FileSegment::check_names(raw).ok();
        let header = segment.as_ref().and_then(|s| s.header.as_ref());
        let names = segment.as_ref().and_then(|s| s.names.as_ref());
        let issue = match header {
            None if raw.iter().all(|&b| b == 0) => Some("orphan"),
            None => Some(
                segment
                    .as_ref()
                    .and_then(|s| s.issue)
                    .unwrap_or("invalid_record"),
            ),
            Some(h) if u64::from(h.record) != slot => Some("wrong_slot"),
            Some(h) if !h.in_use => Some("free_record"),
            Some(h) if (!steps.is_empty() || slot == ROOT) && !h.name_index => {
                Some("not_directory")
            }
            _ => names.and_then(|n| n.issue),
        };
        if !self.records.iter().any(|r| r.slot == slot) {
            self.records.push(SourceRecord {
                slot,
                offset_in_range: offset,
                sha256: hash(raw),
                restored_sha256: segment.as_ref().and_then(|s| s.restored_sha256.clone()),
                sequence: header.map(|h| h.sequence),
                issue,
            });
        }
        if let Some(reason) = issue {
            self.finish(steps, current, Some(reason));
            return Ok(());
        }
        if header.map(|h| h.sequence) != Some(current.sequence) {
            self.finish(steps, current, Some("sequence_mismatch"));
            return Ok(());
        }
        if steps.iter().any(|s| s.slot == slot) {
            self.finish(steps, current, Some("cycle"));
            return Ok(());
        }
        let Some(names) = names else {
            self.finish(steps, current, Some("missing_names"));
            return Ok(());
        };
        let entries = &names.entries;
        if slot == ROOT {
            let valid = matches!(&entries[..], [e] if e.name == "." && e.parent.record == ROOT
                && e.parent.sequence == current.sequence && e.namespace != 2);
            self.finish(steps, current, (!valid).then_some("invalid_root"));
            return Ok(());
        }
        if steps.len() >= MAX_DEPTH {
            self.finish(steps, current, Some("depth_limit"));
            return Ok(());
        }
        for (i, e) in entries.iter().enumerate() {
            // A shared ancestor is legitimate. Bound total work separately
            // from depth and refuse the entire report on excessive fan-out.
            ensure(*budget > 0, "MFT [paths] Limit of 128 references exceeded")?;
            *budget -= 1;
            steps.push(Step {
                slot,
                attribute_offset: e.attribute_offset,
                instance: e.instance,
                namespace: e.namespace,
                name: e.name.clone(),
                parent: e.parent,
            });
            if matches!(e.name.as_str(), "." | "..")
                || e.name.contains(['/', '\\', ':'])
                || e.name.chars().any(char::is_control)
            {
                self.finish(steps, e.parent, Some("unsafe_component"));
            } else if entries.iter().enumerate().any(|(j, n)| {
                j != i
                    && e.name == n.name
                    && e.parent.record == n.parent.record
                    && e.parent.sequence == n.parent.sequence
            }) {
                self.finish(steps, e.parent, Some("duplicate_entry"));
            } else {
                self.visit(table, e.parent, steps, budget)?;
            }
            steps.pop();
        }
        Ok(())
    }

    pub(crate) fn complete(&self) -> bool {
        !self.branches.is_empty() && self.branches.iter().all(|b| b.issue.is_none())
    }

    pub(super) fn text(&self) -> String {
        let mut s = format!(
            "\r\nMFT run from record 0 · {} B per record · target {} · sequence {}",
            self.record_bytes, self.target.record, self.target.sequence
        );
        for b in &self.branches {
            if let Some(path) = &b.path {
                let kind = if b.dos_alias { "DOS alias" } else { "Path" };
                write!(s, "\r\n{kind} {path}").unwrap();
            } else {
                let why = match b.issue {
                    Some("cycle") => "cycle",
                    Some("orphan") => "record missing",
                    Some("sequence_mismatch") => "different sequence",
                    Some("not_directory") => "name index missing",
                    Some("wrong_slot") => "record number does not match",
                    Some("free_record") => "free record",
                    Some("invalid_root") => "root directory does not match",
                    Some("unsafe_component") => "disallowed path component",
                    Some("duplicate_entry") => "repeated entry",
                    Some("depth_limit") => "depth limit",
                    _ => "incomplete or damaged record",
                };
                write!(s, "\r\nPath uncertain ({why})").unwrap();
            }
            for e in &b.steps {
                write!(s, " · {}#{}", e.slot, e.instance).unwrap();
            }
            write!(
                s,
                " · record {} / {}",
                b.terminal.record, b.terminal.sequence
            )
            .unwrap();
        }
        s.push_str("\r\nNames of one record may indicate hard links. A DOS alias does not mean a separate link. Directory indexes and file existence were not checked.");
        s
    }
}
