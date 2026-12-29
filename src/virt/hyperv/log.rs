//! Shared reading of EVTX copies for the measured Hyper-V channels.
//! Only the identity of a record is checked here; each channel keeps its own
//! list of events and its own field layout.
use super::*;
use crate::evtx::{
    self,
    binxml::{Element, Node},
    system::SystemFields,
};
use std::{collections::BTreeMap, io::Read};

pub(super) const NS: &str = "http://schemas.microsoft.com/win/2004/08/events/event";
pub(super) const LIMIT: usize = 4096;

/// Reason and, for an event of the same provider without a reader, its number.
pub(super) type Skip = (&'static str, Option<u16>);
pub(super) const CONFLICT: Skip = ("identity_conflict", None);
pub(super) const GAP: Skip = ("metadata_invalid", None);

pub(super) struct Channel {
    pub(super) name: &'static str,
    pub(super) provider: &'static str,
    pub(super) guid: &'static str,
}

/// Number, time and a digest of the computer name of one record.
pub(super) struct Stamp {
    pub(super) record_id: u64,
    pub(super) time_utc: String,
    pub(super) computer_sha256: String,
}

pub(super) struct Header<'a> {
    pub(super) event: u16,
    system: &'a Element,
    fields: SystemFields,
    notes: bool,
}

pub(super) fn unique<'a>(e: &'a Element, name: &str) -> Option<&'a Element> {
    let mut found = e.children.iter().filter_map(|n| match n {
        Node::Element(c) if c.name == name => Some(c),
        _ => None,
    });
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

pub(super) fn scalar(e: &Element) -> Option<&str> {
    e.attributes.is_empty().then(|| content(e)).flatten()
}

pub(super) fn content(e: &Element) -> Option<&str> {
    match e.children.as_slice() {
        [Node::Text(t)] if !t.is_empty() && t.trim() == t && !t.chars().any(char::is_control) => {
            Some(t)
        }
        _ => None,
    }
}

impl Channel {
    pub(super) fn header<'a>(&self, root: &'a Element) -> std::result::Result<Header<'a>, Skip> {
        if root.name != "Event" || root.attributes.len() != 1 || root.attribute("xmlns") != Some(NS)
        {
            return Err(CONFLICT);
        }
        let system = unique(root, "System")
            .filter(|e| e.attributes.is_empty())
            .ok_or(CONFLICT)?;
        let plain = |name| unique(system, name).and_then(scalar);
        let (fields, notes) = SystemFields::read(root).ok_or(CONFLICT)?;
        if plain("Channel") != Some(self.name) {
            return Err(("other_channel", None));
        }
        let provider = unique(system, "Provider").ok_or(CONFLICT)?;
        if fields.provider.as_deref() != Some(self.provider) {
            return Err(("other_provider", None));
        }
        if provider.attributes.len() != 2
            || !provider.children.is_empty()
            || !fields
                .provider_guid
                .as_deref()
                .is_some_and(|g| g.eq_ignore_ascii_case(self.guid))
        {
            return Err(CONFLICT);
        }
        let event = fields.event_id.ok_or(GAP)?;
        if plain("EventID") != Some(event.to_string().as_str()) {
            return Err(GAP);
        }
        Ok(Header {
            event,
            system,
            fields,
            notes: !notes.is_empty(),
        })
    }
}

impl Header<'_> {
    pub(super) fn stamp(self, written: Option<&str>) -> std::result::Result<Stamp, Skip> {
        let plain = |name| unique(self.system, name).and_then(scalar);
        if plain("Version") != Some("0") {
            return Err(("unsupported_version", None));
        }
        let time = unique(self.system, "TimeCreated").ok_or(GAP)?;
        let number = self.fields.record_id.filter(|n| *n > 0).ok_or(GAP)?;
        let computer = plain("Computer").ok_or(GAP)?;
        if self.notes
            || time.attributes.len() != 1
            || !time.children.is_empty()
            || written.is_none()
            || self.fields.time_created.as_deref() != written
            || plain("EventRecordID") != Some(number.to_string().as_str())
        {
            return Err(GAP);
        }
        Ok(Stamp {
            record_id: number,
            computer_sha256: hash(computer.as_bytes()),
            time_utc: self.fields.time_created.ok_or(GAP)?,
        })
    }
}

/// One verified copy. `ids` holds every record number, also of skipped ones.
pub(super) struct Copy {
    pub(super) path: String,
    pub(super) sha256: String,
    pub(super) header_dirty: bool,
    pub(super) records: usize,
    pub(super) ids: BTreeSet<u64>,
    /// Records whose header number differs from EventRecordID. Windows gives
    /// new header numbers when it exports a channel; the event keeps its own.
    pub(super) renumbered: usize,
    pub(super) skipped: BTreeMap<&'static str, usize>,
    pub(super) other: BTreeMap<u16, usize>,
}

/// Reads one copy; `add` receives the file offset, the header number and what
/// `classify` accepted. `held` is the number of rows already kept.
pub(super) fn copy<T>(
    (path, pin): (&str, &str),
    held: usize,
    classify: impl Fn(&Element, Option<&str>) -> std::result::Result<T, Skip>,
    mut add: impl FnMut(u64, u64, T),
) -> Result<Copy> {
    let mut ids = BTreeSet::new();
    let mut skipped = BTreeMap::new();
    let mut other = BTreeMap::new();
    let (mut records, mut renumbered, mut kept) = (0usize, 0usize, held);
    let mut overflow = false;
    let scan = evtx::scan_with(Path::new(path), evtx::Keep::None, &mut |c, chunk, recs| {
        for r in recs {
            records += 1;
            if overflow {
                return;
            }
            let d = evtx::report::decode_record(c, chunk, r);
            let found = match d.nodes.as_deref() {
                Some([Node::Element(root)]) if d.error.is_none() && d.notes.is_empty() => {
                    if let Some(n) = SystemFields::read(root).and_then(|f| f.0.record_id) {
                        ids.insert(n);
                        renumbered += usize::from(n != r.id);
                    }
                    classify(root, r.written.utc.as_deref())
                }
                _ => Err(("undecoded", None)),
            };
            match found {
                Ok(_) if kept == LIMIT => overflow = true,
                Ok(v) => {
                    kept += 1;
                    add(r.offset, r.id, v);
                }
                Err((reason, event)) => {
                    *skipped.entry(reason).or_insert(0) += 1;
                    if let Some(event) = event {
                        *other.entry(event).or_insert(0) += 1;
                    }
                }
            }
        }
    })?;
    ensure(
        scan.sha256.eq_ignore_ascii_case(pin),
        "Different EVTX source SHA-256",
    )?;
    ensure(
        !overflow && scan.chunk_state() == "ok" && scan.record_state() == "ok",
        "Inconsistent EVTX copy or more than 4096 machine events",
    )?;
    Ok(Copy {
        path: scan.source,
        sha256: scan.sha256,
        header_dirty: scan.header.dirty,
        records,
        ids,
        renumbered,
        skipped,
        other,
    })
}

/// The archive and the current log may both hold a record. The same number
/// with other content is a conflict, neither copy is preferred.
pub(super) fn rotation<'a, K: Ord>(
    keys: impl Iterator<Item = K>,
    same: impl Fn(usize, usize) -> bool,
) -> Vec<&'a str> {
    let mut groups = BTreeMap::<K, Vec<usize>>::new();
    let mut count = 0;
    for (i, key) in keys.enumerate() {
        groups.entry(key).or_default().push(i);
        count += 1;
    }
    let mut states = vec!["single"; count];
    for group in groups.into_values().filter(|g| g.len() > 1) {
        let equal = group[1..].iter().all(|i| same(group[0], *i));
        for (n, i) in group.into_iter().enumerate() {
            states[i] = match (equal, n) {
                (false, _) => "record_conflict",
                (true, 0) => "retained",
                (true, _) => "repeat",
            };
        }
    }
    states
}

type Files<'a> = Vec<(&'a str, &'a str)>;

/// Files may come in any order; the signature decides the role. The readers
/// check the digest of the whole file afterwards.
pub(super) fn split<'a>(files: &[(&'a str, &'a str)]) -> Result<(Files<'a>, Files<'a>)> {
    let (mut logs, mut rest) = (vec![], vec![]);
    for &(path, pin) in files {
        let mut head = [0; 8];
        let log = std::fs::File::open(path)?.read_exact(&mut head).is_ok() && head == *b"ElfFile\0";
        if log { &mut logs } else { &mut rest }.push((path, pin));
    }
    ensure(
        !logs.is_empty() && !rest.is_empty(),
        "VMCX copies and EVTX copies are required together",
    )?;
    Ok((logs, rest))
}
