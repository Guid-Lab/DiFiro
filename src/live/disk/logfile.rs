//! UI-27. The transactions of the NTFS log, `$LogFile`. A record is taken only
//! from the place that its LSN names, so that no other data is read as one.
//! https://github.com/torvalds/linux/blob/master/fs/ntfs3/fslog.c
//! https://flatcap.github.io/linux-ntfs/ntfs/files/logfile.html
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::page::{Tab, tab};
use crate::live::reading::{MAX_ROWS, Reading};
use crate::live::volume::{BLOCK, DATA, Stream, Volume, restore, u16_at, u32_at, u64_at};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{Read, Seek};

/// The record of $LogFile.
const LOG: u64 = 2;
const HEADER: usize = 0x30;
/// Records held at once, the newest ones.
const MAX_RECORDS: usize = 2_000_000;
/// Restart pages and copies of the last pages take less than this.
const MAX_FRONT: u64 = 0x22 << 16;
const COMMIT: u16 = 0x1a;
const FORGET: u16 = 0x1b;

pub const LOGFILE: &[Tab] = &[
    tab(Spec {
        id: "transactions",
        title: "Transactions",
        rows: "/tables/transactions",
        key: &["/first"],
        fields: &[
            spec::text("Transaction", 110, "/transaction"),
            spec::text("State", 130, "/state"),
            spec::number("Records", 90, "/records"),
            spec::text("Operations", 420, "/operations"),
            spec::number("Commit LSN", 140, "/commit").or(Missing::None),
            spec::number("First LSN", 140, "/first").hidden(),
            spec::number("Last LSN", 140, "/last").hidden(),
            spec::text("Beginning", 130, "/beginning").hidden(),
        ],
        sort: None,
    }),
    tab(Spec {
        id: "records",
        title: "Records",
        rows: "/tables/records",
        key: &["/lsn"],
        fields: &[
            spec::number("LSN", 120, "/lsn"),
            spec::number("Previous LSN", 120, "/previous").or(Missing::None),
            spec::text("Redo Operation", 280, "/redo"),
            spec::text("Undo Operation", 280, "/undo"),
            spec::text("Transaction", 110, "/transaction"),
            spec::number("Transaction First LSN", 160, "/first"),
            spec::number("Log Offset", 120, "/offset").hidden(),
            spec::size("Data Length", 110, "/length").hidden(),
        ],
        sort: None,
    }),
    tab(Spec {
        id: "pages",
        title: "Pages",
        rows: "/tables/pages",
        key: &["/offset"],
        fields: &[
            spec::number("Page Offset", 120, "/offset"),
            spec::text("Page Kind", 130, "/kind"),
            spec::number("Last LSN", 140, "/last").or(Missing::NotApplicable),
            spec::text("Page Issue", 240, "/issue").or(Missing::None),
        ],
        sort: Some("Page Offset"),
    }),
];

const OPERATIONS: [&str; 0x23] = [
    "No operation",
    "Compensation log record",
    "Initialize file record",
    "Deallocate file record",
    "Write end of file record",
    "Create attribute",
    "Delete attribute",
    "Update resident value",
    "Update nonresident value",
    "Update mapping pairs",
    "Delete dirty clusters",
    "Set new attribute sizes",
    "Add index entry, root",
    "Delete index entry, root",
    "Add index entry, allocation",
    "Delete index entry, allocation",
    "Write end of index buffer",
    "Set index entry VCN, root",
    "Set index entry VCN, allocation",
    "Update file name, root",
    "Update file name, allocation",
    "Set bits in bitmap",
    "Clear bits in bitmap",
    "Hot fix",
    "End top level action",
    "Prepare transaction",
    "Commit transaction",
    "Forget transaction",
    "Open nonresident attribute",
    "Open attribute table dump",
    "Attribute names dump",
    "Dirty page table dump",
    "Transaction table dump",
    "Update record data, root",
    "Update record data, allocation",
];

fn operation(code: Option<u16>) -> String {
    let Some(code) = code else {
        return "Not read".into();
    };
    let known = OPERATIONS.get(usize::from(code));
    known.map_or_else(|| format!("Operation {code:#x}"), |o| (*o).to_owned())
}

struct Entry {
    lsn: u64,
    previous: u64,
    transaction: u32,
    length: u32,
    offset: u64,
    /// They follow the header, so that they can be on a page that is lost.
    redo: Option<u16>,
    undo: Option<u16>,
}

/// The layout of the log, from the newer one of its two restart pages.
#[derive(Clone, Copy)]
struct Layout {
    lsn: u64,
    /// The low bits of an LSN are the place in the log, in units of 8 bytes.
    place: u32,
    size: u64,
    page: usize,
    data: usize,
    /// The copies of the last pages, then the pages of the log.
    copies: u64,
    first: u64,
}

impl Layout {
    fn parse(page: &[u8]) -> Option<Self> {
        let area = page.get(usize::from(u16_at(page, 0x18)?)..)?;
        let system = u64::from(u32_at(page, 0x10)?);
        let size = u32_at(page, 0x14)? as usize;
        let major = u16_at(page, 0x1c)?;
        let sane = |n: usize| n.is_power_of_two() && (512..=1 << 16).contains(&n);
        let l = Self {
            lsn: u64_at(area, 0)?,
            place: 64u32.checked_sub(u32_at(area, 0x10)?)?,
            size: u64_at(area, 0x18)?,
            page: size,
            data: u16_at(area, 0x26)?.into(),
            copies: 2 * system,
            first: if major >= 2 {
                0x22 * size as u64
            } else {
                2 * (system + size as u64)
            },
        };
        let ok = sane(size)
            && sane(system as usize)
            && (1..=2).contains(&major)
            && (8..62).contains(&l.place)
            && (0x28..size / 2).contains(&l.data)
            && l.first < l.size;
        ok.then_some(l)
    }
    fn offset(&self, lsn: u64) -> u64 {
        (lsn & ((1 << self.place) - 1)) << 3
    }
}

#[derive(Default)]
struct Log {
    entries: Vec<Entry>,
    /// Records without a transaction, which the checkpoints write.
    checkpoints: u64,
    dropped: u64,
    pages: Vec<Value>,
    damaged: u64,
    /// The last record, when its operations stand on the next page.
    open: bool,
}

/// Restore a page of the log: its last LSN or what is wrong with it. A page
/// that was never written gives None.
fn page(b: &mut [u8]) -> Option<std::result::Result<u64, &'static str>> {
    if b.iter().all(|x| *x == 0xff) || b.iter().all(|x| *x == 0) {
        return None;
    }
    if !b.starts_with(b"RCRD") {
        return Some(Err("Unknown signature"));
    }
    if restore(b).is_none() {
        return Some(Err("Incomplete write"));
    }
    Some(u64_at(b, 0x20).ok_or("Too short"))
}

impl Log {
    fn page(&mut self, at: u64, kind: &str, state: std::result::Result<u64, &str>) {
        self.damaged += u64::from(state.is_err());
        self.pages.push(json!({
            "offset": at, "kind": kind, "last": state.ok(), "issue": state.err(),
        }));
    }

    /// The records of the restored page at `at` of the log.
    fn records(&mut self, l: &Layout, at: u64, b: &[u8]) {
        let codes = |p: usize| (u16_at(b, p), u16_at(b, p + 2));
        if std::mem::take(&mut self.open)
            && let Some(last) = self.entries.last_mut()
        {
            (last.redo, last.undo) = codes(l.data);
        }
        let mut p = l.data.next_multiple_of(8);
        while p + HEADER <= b.len() {
            let kind = u32_at(b, p + 0x20);
            let lsn = u64_at(b, p).unwrap_or(0);
            let length = u32_at(b, p + 0x18).unwrap_or(0);
            let here = lsn != 0 && l.offset(lsn) == at + p as u64;
            if !here || !matches!(kind, Some(1 | 2)) || u64::from(length) >= l.size {
                p += 8;
                continue;
            }
            let transaction = u32_at(b, p + 0x24).unwrap_or(0);
            p += HEADER;
            if kind == Some(2) || transaction == 0 {
                self.checkpoints += 1;
            } else {
                let (redo, undo) = codes(p);
                self.open = p >= b.len();
                self.entries.push(Entry {
                    lsn,
                    previous: u64_at(b, p + 8 - HEADER).unwrap_or(0),
                    transaction,
                    length,
                    offset: at + (p - HEADER) as u64,
                    redo,
                    undo,
                });
            }
            p = p.saturating_add((length as usize).next_multiple_of(8));
        }
    }

    fn newest(&mut self, limit: usize) {
        self.entries.sort_by_key(|e| std::cmp::Reverse(e.lsn));
        self.entries.dedup_by_key(|e| e.lsn);
        self.dropped += self.entries.len().saturating_sub(limit) as u64;
        self.entries.truncate(limit);
    }

    fn read<S: Read + Seek>(
        v: &mut Volume<S>,
        s: &Stream,
        limit: usize,
    ) -> std::result::Result<Self, String> {
        let mut log = Self::default();
        let front = v.read(s, 0, 2 << 16)?;
        let size = u32_at(&front, 0x10).unwrap_or(0) as usize;
        // The second restart page is found without the first one as well.
        let mut best: Option<Layout> = None;
        for step in [size, 4096] {
            for at in [0, step] {
                let Some(b) = front.get(at..at + step).filter(|b| b.len() >= 512) else {
                    continue;
                };
                let mut b = b.to_vec();
                if (b.starts_with(b"RSTR") || b.starts_with(b"CHKD")) && restore(&mut b).is_some() {
                    let l = Layout::parse(&b);
                    best = best.into_iter().chain(l).max_by_key(|l| l.lsn);
                }
            }
        }
        let l = best.ok_or("no valid restart page, the log is empty or damaged")?;
        if l.first > MAX_FRONT {
            return Err("the size of a log page is not supported".into());
        }
        let end = l.size.min(s.size);

        // A last page can be on the disk only as its copy.
        let front = v.read(s, 0, l.first as usize)?;
        let mut copies = HashMap::<u64, (u64, Vec<u8>)>::new();
        let mut at = l.copies;
        for b in front[(l.copies as usize).min(front.len())..].chunks_exact(l.page) {
            let mut b = b.to_vec();
            let state = page(&mut b);
            if let Some(state) = state {
                log.page(at, "Copy", state);
                // The place of the page in the log.
                let home = if l.first == 0x22 * l.page as u64 {
                    u32_at(&b, 0x3c).map(u64::from)
                } else {
                    u64_at(&b, 8)
                };
                if let (Ok(last), Some(home)) = (state, home)
                    && copies.get(&home).is_none_or(|c| c.0 < last)
                {
                    copies.insert(home, (last, b));
                }
            }
            at += l.page as u64;
        }

        let mut at = l.first;
        while at + l.page as u64 <= end {
            let part = v.read(s, at, (end - at).min(BLOCK as u64) as usize);
            let Ok(mut part) = part else {
                log.page(at, "Log", Err("Not read"));
                at += BLOCK as u64;
                continue;
            };
            for b in part.chunks_exact_mut(l.page) {
                let state = page(b);
                if let Some(state) = state {
                    log.page(at, "Log", state);
                }
                let last = state.and_then(std::result::Result::ok);
                match copies.remove(&at) {
                    Some((newer, copy)) if last.is_none_or(|last| last < newer) => {
                        log.records(&l, at, &copy);
                    }
                    _ if last.is_some() => log.records(&l, at, b),
                    _ => log.open = false,
                }
                at += l.page as u64;
            }
            if log.entries.len() > 2 * limit {
                log.newest(limit);
                log.open = false;
            }
        }
        log.newest(limit);
        Ok(log)
    }
}

/// The records of one transaction, as places in the list of the entries.
struct Chain {
    entries: Vec<usize>,
    commit: Option<u64>,
    ended: bool,
}

/// Follow the transactions. The slot number of one is used again after its end.
fn chains(entries: &[Entry]) -> Vec<Chain> {
    let mut all: Vec<Chain> = Vec::new();
    let mut open = HashMap::<u32, usize>::new();
    for (n, e) in entries.iter().enumerate().rev() {
        let known = open.get(&e.transaction).copied().filter(|c| {
            let last = all[*c].entries.last();
            last.is_some_and(|last| entries[*last].lsn == e.previous)
        });
        let at = known.unwrap_or_else(|| {
            all.push(Chain {
                entries: Vec::new(),
                commit: None,
                ended: false,
            });
            all.len() - 1
        });
        open.insert(e.transaction, at);
        let chain = &mut all[at];
        chain.entries.push(n);
        if e.redo == Some(COMMIT) {
            chain.commit = Some(e.lsn);
        }
        if e.redo == Some(FORGET) {
            chain.ended = true;
            open.remove(&e.transaction);
        }
    }
    all
}

fn tables<S: Read + Seek>(r: &mut Reading, v: &mut Volume<S>, limit: usize) {
    const TABLE: &str = "transactions";
    let log = v.at(LOG).and_then(|record| {
        let all = v.streams(&record, DATA)?;
        let main = all.iter().find(|s| s.name.is_empty());
        Log::read(v, main.ok_or("the file has no content")?, MAX_RECORDS)
    });
    let Some(log) = r.take(TABLE, "$LogFile", log) else {
        return;
    };
    let entries = &log.entries;
    let mut all = chains(entries);
    all.sort_by_key(|c| c.entries.last().copied());
    let found = all.len();
    all.truncate(limit);
    let (mut rows, mut records) = (Vec::new(), Vec::new());
    for c in &all {
        let (first, last) = (&entries[c.entries[0]], &entries[*c.entries.last().unwrap()]);
        let transaction = format!("{:#x}", first.transaction);
        let mut names = Vec::new();
        for n in &c.entries {
            let e = &entries[*n];
            if !names.contains(&e.redo) {
                names.push(e.redo);
            }
            // The newest records only; the list of the entries starts with them.
            if *n < limit {
                records.push((
                    *n,
                    json!({
                        "lsn": e.lsn, "previous": (e.previous != 0).then_some(e.previous),
                        "redo": operation(e.redo), "undo": operation(e.undo),
                        "transaction": transaction, "first": first.lsn,
                        "offset": e.offset, "length": e.length,
                    }),
                ));
            }
        }
        let names: Vec<_> = names.into_iter().map(operation).collect();
        rows.push(json!({
            "transaction": transaction,
            "state": match (c.commit, c.ended) {
                (Some(_), _) => "Committed",
                (None, true) => "Ended",
                (None, false) => "Not finished",
            },
            "records": c.entries.len(), "operations": names.join(", "),
            "commit": c.commit, "first": first.lsn, "last": last.lsn,
            "beginning": if first.previous == 0 { "In the log" } else { "Overwritten" },
        }));
    }
    records.sort_by_key(|r| r.0);
    r.note(
        TABLE,
        "Ended: the log has the end of the transaction, but no commit record. Not finished: the log has no end of it, which is normal for the newest ones.",
    );
    if found > limit {
        r.row_limit(
            TABLE,
            format!("The {limit} newest transactions are shown, of {found}."),
        );
    }
    if entries.len() > records.len() {
        r.row_limit(
            "records",
            format!(
                "The {} newest records are shown, of {}.",
                records.len(),
                entries.len()
            ),
        );
    }
    if log.dropped > 0 {
        r.row_limit(
            TABLE,
            format!("{} earliest records of the log are left out.", log.dropped),
        );
    }
    if log.checkpoints > 0 {
        r.note(
            TABLE,
            format!(
                "{} records belong to no transaction (checkpoints) and are left out.",
                log.checkpoints
            ),
        );
    }
    if log.damaged > 0 {
        r.note(TABLE, format!("Damaged pages: {}.", log.damaged));
    }
    r.table(TABLE, rows);
    r.table("records", records.into_iter().map(|r| r.1).collect());
    let mut pages = log.pages;
    if pages.len() > limit {
        // The damaged ones first.
        pages.sort_by_key(|p| p["issue"].is_null());
        r.row_limit(
            "pages",
            format!("{} intact pages are left out.", pages.len() - limit),
        );
        pages.truncate(limit);
    }
    r.table("pages", pages);
}

pub fn logfile(scope: &str) -> Result<Value> {
    let mut r = Reading::new("logfile");
    if let Some((_, mut v)) = super::volume(&mut r, "transactions", scope) {
        tables(&mut r, &mut v, MAX_ROWS);
    }
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::volume::image::*;

    const PAGE: usize = 4096;
    /// The bits of the place for a log of 28 KB.
    const PLACE: u32 = 12;

    fn lsn(turn: u64, offset: usize) -> u64 {
        turn << PLACE | offset as u64 >> 3
    }
    fn restart(current: u64, major: u16) -> Vec<u8> {
        let mut b = vec![0; PAGE];
        put(&mut b, 0, b"RSTR");
        put(&mut b, 0x10, &(PAGE as u32).to_le_bytes());
        put(&mut b, 0x14, &(PAGE as u32).to_le_bytes());
        put(&mut b, 0x18, &0x30u16.to_le_bytes());
        put(&mut b, 0x1c, &major.to_le_bytes());
        put(&mut b, 0x30, &current.to_le_bytes());
        put(&mut b, 0x40, &(64 - PLACE).to_le_bytes());
        put(&mut b, 0x48, &(7 * PAGE as u64).to_le_bytes());
        put(&mut b, 0x56, &0x40u16.to_le_bytes());
        protect(&mut b, 0x1e);
        b
    }
    /// A page with records: place, turn, previous LSN, transaction, operation.
    fn records(at: usize, last: u64, all: &[(usize, u64, u64, u32, u16)]) -> Vec<u8> {
        let mut b = vec![0; PAGE];
        put(&mut b, 0, b"RCRD");
        put(&mut b, 0x20, &last.to_le_bytes());
        for (p, turn, previous, transaction, redo) in all {
            put(&mut b, *p, &lsn(*turn, at + p).to_le_bytes());
            put(&mut b, p + 8, &previous.to_le_bytes());
            put(&mut b, p + 0x18, &16u32.to_le_bytes());
            put(&mut b, p + 0x20, &1u32.to_le_bytes());
            put(&mut b, p + 0x24, &transaction.to_le_bytes());
            if p + HEADER < PAGE {
                put(&mut b, p + HEADER, &redo.to_le_bytes());
            }
        }
        b
    }
    fn image(pages: &[(usize, Vec<u8>)]) -> Image {
        let mut i = Image::blank();
        let runs = far(DATA, "", 0, 7 * PAGE as u64, &[(Some(128), 28)]);
        i.file(2, 1, &[named(5, "$LogFile"), runs]);
        for (n, b) in pages {
            i.cluster(128 + 4 * n, b);
        }
        i
    }
    fn read(i: Image, limit: usize) -> Value {
        let mut r = Reading::new("logfile");
        tables(&mut r, &mut i.volume(), limit);
        r.finish().unwrap()
    }
    fn sealed(mut b: Vec<u8>) -> Vec<u8> {
        protect(&mut b, 0x28);
        b
    }

    fn sample() -> Vec<(usize, Vec<u8>)> {
        let (a, b) = (4 * PAGE, 5 * PAGE);
        let end = PAGE - HEADER;
        let first = records(
            a,
            lsn(3, a + end),
            &[
                (0x40, 3, 0, 0x18, 5),
                (0x80, 3, lsn(3, a + 0x40), 0x18, COMMIT),
                (0xc0, 3, lsn(3, a + 0x80), 0x18, FORGET),
                // The slot is used again.
                (0x100, 3, 0, 0x18, 11),
                (0x140, 3, 0, 0, 0x1f),
                (end, 3, lsn(3, a + 0x100), 0x18, 0),
            ],
        );
        let mut second = records(
            b,
            lsn(3, b + 0x90),
            &[
                (0x50, 3, lsn(2, a), 0x40, FORGET),
                (0x90, 3, lsn(3, a + end), 0x18, 9),
            ],
        );
        // The rest of the last record of the page before.
        put(&mut second, 0x40, &9u16.to_le_bytes());
        // Looks like a record, but its LSN names another place.
        put(&mut second, 0x200, &lsn(3, a).to_le_bytes());
        put(&mut second, 0x220, &1u32.to_le_bytes());
        vec![
            (0, restart(5, 1)),
            (1, restart(9, 1)),
            (4, sealed(first)),
            (5, sealed(second)),
        ]
    }

    #[test]
    fn records_form_transactions() {
        let v = read(image(&sample()), 100);
        let rows = v["tables"]["transactions"].as_array().unwrap();
        let of = |at: &str| -> Vec<_> { rows.iter().map(|r| r[at].clone()).collect() };
        assert_eq!(of("transaction"), ["0x18", "0x40", "0x18"]);
        assert_eq!(of("state"), ["Not finished", "Ended", "Committed"]);
        assert_eq!(of("records"), [3, 1, 3]);
        assert_eq!(of("beginning"), ["In the log", "Overwritten", "In the log"]);
        assert_eq!(
            rows[0]["operations"],
            "Set new attribute sizes, Update mapping pairs"
        );
        assert_eq!(rows[2]["commit"], lsn(3, 4 * PAGE + 0x80));
        let records = v["tables"]["records"].as_array().unwrap();
        assert_eq!(records.len(), 7);
        assert_eq!(records[0]["offset"], 5 * PAGE + 0x90);
        assert_eq!(v["tables"]["pages"].as_array().unwrap().len(), 2);
        assert!(v["notes"].to_string().contains("1 records belong to no"));
    }

    #[test]
    fn the_copy_of_a_page_replaces_a_damaged_one() {
        let mut pages = sample();
        let mut copy = records(5 * PAGE, lsn(3, 5 * PAGE + 0x50), &[]);
        let whole = pages[3].1.clone();
        copy[0x28..].copy_from_slice(&whole[0x28..]);
        put(&mut copy, 4, &whole[4..8]);
        put(&mut copy, 8, &(5 * PAGE as u64).to_le_bytes());
        pages.push((2, copy));
        pages[3].1[1022] ^= 1;
        let v = read(image(&pages), 2);
        assert_eq!(v["tables"]["transactions"].as_array().unwrap().len(), 2);
        assert_eq!(v["tables"]["records"].as_array().unwrap().len(), 2);
        assert_eq!(v["tables"]["pages"][0]["kind"], "Log");
        assert_eq!(v["tables"]["pages"][0]["issue"], "Incomplete write");
        assert_eq!(v["state"], "partial");
        assert!(
            v["unread"]
                .as_array()
                .unwrap()
                .iter()
                .any(|u| u["source"] == "Row limit")
        );
        assert!(v["unread"].to_string().contains("of 3."));
    }

    #[test]
    fn a_log_without_a_restart_page_is_unread() {
        let v = read(image(&[(0, vec![0xff; 7 * PAGE])]), 9);
        assert_eq!(v["unread"][0]["source"], "$LogFile");
        let v = read(Image::blank(), 9);
        assert_eq!(v["unread"][0]["source"], "$LogFile");
    }
}
