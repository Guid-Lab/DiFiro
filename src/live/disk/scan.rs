//! UI-27. One pass over the $MFT that keeps a limited number of records.
use crate::live::volume::{Attribute, ROOT, Record, Volume};
use std::collections::HashMap;
use std::io::{Read, Seek};

const MAX_FOLDERS: usize = 1 << 20;
const MAX_DAMAGED: usize = 1000;

pub struct Kept {
    changed: u64,
    /// The offset of the record on the volume.
    pub place: u64,
    pub record: Record,
    pub sha256: Option<String>,
}

struct Folder {
    sequence: u16,
    in_use: bool,
    parent: (u64, u16),
    name: String,
}

#[derive(Default)]
pub struct Pass {
    /// The records changed last come first.
    pub kept: Vec<Kept>,
    /// Base records that were wanted, kept or not.
    pub found: u64,
    /// Records that only hold more attributes of other records.
    pub parts: u64,
    pub damaged: u64,
    /// The numbers and the places of the first damaged records.
    pub broken: Vec<(u64, u64)>,
    folders: HashMap<u64, Folder>,
}

impl Pass {
    /// Read every record. Of the wanted ones only the `limit` with the newest
    /// time of the last MFT change stay in memory.
    pub fn new<S: Read + Seek>(
        v: &mut Volume<S>,
        limit: usize,
        hash: bool,
        wanted: impl Fn(&Record) -> bool,
    ) -> Result<Self, String> {
        let mut p = Self::default();
        let mut oldest = 0;
        v.scan(|number, place, raw| {
            let Some(record) = Record::parse(number, raw) else {
                if raw.starts_with(b"FILE") || raw.starts_with(b"BAAD") {
                    p.damaged += 1;
                    if p.broken.len() < MAX_DAMAGED {
                        p.broken.push((number, place));
                    }
                }
                return;
            };
            if record.base != 0 {
                p.parts += u64::from(record.in_use);
                return;
            }
            if record.directory && p.folders.len() < MAX_FOLDERS {
                p.folder(&record);
            }
            if !wanted(&record) {
                return;
            }
            p.found += 1;
            let changed = record.changed().unwrap_or(0);
            if changed < oldest {
                return;
            }
            p.kept.push(Kept {
                changed,
                place,
                sha256: hash.then(|| crate::hash(raw)),
                record,
            });
            if p.kept.len() > limit + limit / 2 {
                oldest = p.newest(limit);
            }
        })?;
        p.newest(limit);
        Ok(p)
    }

    fn newest(&mut self, limit: usize) -> u64 {
        self.kept
            .sort_by_key(|k| (std::cmp::Reverse(k.changed), k.record.number));
        self.kept.truncate(limit);
        self.kept.last().map_or(0, |k| k.changed)
    }

    fn folder(&mut self, r: &Record) {
        if let Some(n) = Attribute::names(r).min_by_key(|n| n.namespace == 2) {
            let folder = Folder {
                sequence: r.sequence,
                in_use: r.in_use,
                parent: (n.parent.record, n.parent.sequence),
                name: n.name,
            };
            self.folders.insert(r.number, folder);
        }
    }

    /// The path of a file in the folder `parent`. A folder that is gone stands
    /// in it as its record number.
    pub fn path(&self, drive: &str, mut parent: (u64, u16), name: &str) -> String {
        let mut parts = vec![name];
        let mut start = drive.to_owned();
        while parent.0 != ROOT {
            // The sequence grows when a record is freed.
            let same = |f: &&Folder| {
                let last = parent.1.checked_add(1).unwrap_or(1);
                f.sequence == if f.in_use { parent.1 } else { last }
            };
            match self.folders.get(&parent.0).filter(same) {
                Some(f) if parts.len() < 256 => {
                    parts.push(&f.name);
                    parent = f.parent;
                }
                _ => {
                    start = format!("[entry {}-{}]", parent.0, parent.1);
                    break;
                }
            }
        }
        parts.push(&start);
        parts.reverse();
        parts.join("\\")
    }
}

/// The base record with the records that belong to it. False when some of them
/// could not be read.
pub fn whole<S: Read + Seek>(v: &mut Volume<S>, base: &Record) -> (Vec<Record>, bool) {
    if !base.has_list() {
        return (Vec::new(), true);
    }
    v.extensions(base)
        .map_or((Vec::new(), false), |r| (r, true))
}
