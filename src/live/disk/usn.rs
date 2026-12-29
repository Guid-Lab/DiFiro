//! UI-27. The newest records of the USN journal, `$Extend\$UsnJrnl:$J`.
//! The journal is a sparse file: only its end is still on the disk.
//! https://learn.microsoft.com/windows/win32/api/winioctl/ns-winioctl-usn_record_v3
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::page::{Tab, tab};
use crate::live::reading::{MAX_ROWS, Reading, time};
use crate::live::volume::{BLOCK, DATA, GONE, Stream, Volume, reference, u16_at, u64_at, utf16};
use crate::raw::usn::{UsnChange, frame, layout};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{Read, Seek};

/// A record never crosses a page.
const PAGE: usize = 4096;
const OLD_NAME: u32 = 0x1000;
const NEW_NAME: u32 = 0x2000;
const CLOSE: u32 = 0x8000_0000;

pub const USN: &[Tab] = &[
    tab(Spec {
        id: "changes",
        title: "Changes",
        rows: "/tables/changes",
        key: &["/usn"],
        fields: &[
            spec::utc("Update Time", "/time"),
            spec::text("Name", 230, "/name"),
            spec::list("Update Reasons", 330, "/reasons"),
            spec::number("Entry", 84, "/entry"),
            spec::number("Parent Entry", 96, "/parent"),
            spec::number("USN", 130, "/usn"),
            spec::number("Sequence", 80, "/sequence").hidden(),
            spec::number("Parent Sequence", 110, "/parent_sequence").hidden(),
            spec::number("Record Version", 110, "/version").hidden(),
        ],
        sort: Some("-USN"),
    }),
    tab(Spec {
        id: "renames",
        title: "Renames",
        rows: "/tables/renames",
        key: &["/usn"],
        fields: &[
            spec::utc("Update Time", "/time"),
            spec::text("Old Name", 280, "/old").or(Missing::NotCollected),
            spec::text("New Name", 280, "/name"),
            spec::number("Entry", 84, "/entry"),
            spec::number("Parent Entry", 96, "/parent"),
            spec::number("USN", 130, "/usn"),
        ],
        sort: Some("-Update Time"),
    }),
];

struct Event {
    usn: u64,
    time: u64,
    file: u64,
    parent: u64,
    version: u16,
    change: UsnChange,
    name: String,
}

/// What a page has besides its events.
#[derive(Default)]
struct Rest {
    damaged: usize,
    ranges: usize,
}

fn event(b: &[u8], major: u16) -> Option<Event> {
    // Version 3 has references of 16 bytes, NTFS uses the first half.
    let (parent, usn, name) = if major == 2 {
        (16, 24, 56)
    } else {
        (24, 40, 72)
    };
    let (length, at) = (u16_at(b, name)?.into(), usize::from(u16_at(b, name + 2)?));
    Some(Event {
        usn: u64_at(b, usn)?,
        time: u64_at(b, usn + 8)?,
        file: u64_at(b, 8)?,
        parent: u64_at(b, parent)?,
        version: major,
        change: UsnChange::decode(b, major),
        name: utf16(b.get(at..)?.get(..length)?),
    })
}

/// The events of one page. After the last one the page is empty.
fn page(place: u64, page: &[u8], rest: &mut Rest) -> Vec<Event> {
    let mut out = Vec::new();
    let mut at = 0;
    while page.get(at..at + 4).is_some_and(|n| n != [0; 4]) {
        let Ok(b) = frame(&page[at..]) else {
            rest.damaged += 1;
            break;
        };
        let (Some(major), Some(minor)) = (u16_at(b, 4), u16_at(b, 6)) else {
            rest.damaged += 1;
            break;
        };
        match (major, layout(b, major, minor)) {
            (4, None) => rest.ranges += 1,
            (_, None) => match event(b, major).filter(|e| e.usn == place + at as u64) {
                Some(e) => out.push(e),
                None => rest.damaged += 1,
            },
            _ => rest.damaged += 1,
        }
        at += b.len();
    }
    out
}

/// The newest events first, and whether the journal has more of them.
fn newest<S: Read + Seek>(
    v: &mut Volume<S>,
    journal: &Stream,
    limit: usize,
    rest: &mut Rest,
) -> std::result::Result<(Vec<Event>, bool), String> {
    let first = start(v, journal);
    let mut end = journal.size;
    let mut out = Vec::new();
    while end > first {
        let from = ((end - 1) / BLOCK as u64 * BLOCK as u64).max(first);
        let block = v.read(journal, from, (end - from) as usize)?;
        for (n, b) in block.chunks(PAGE).enumerate().rev() {
            let events = page(from + (n * PAGE) as u64, b, rest);
            out.extend(events.into_iter().rev());
            if out.len() > limit {
                out.truncate(limit);
                return Ok((out, true));
            }
        }
        end = from;
    }
    Ok((out, false))
}

/// The first whole page after the sparse beginning.
pub fn start<S>(v: &Volume<S>, journal: &Stream) -> u64 {
    let hole = journal.runs.iter().rfind(|r| r.lcn.is_none());
    let end = hole.map_or(0, |r| (r.vcn + r.clusters) * v.cluster);
    end.next_multiple_of(PAGE as u64)
}

fn renames(newest: &[Event]) -> Vec<Value> {
    let mut old = HashMap::new();
    let mut current = HashMap::<u64, &str>::new();
    let mut out = Vec::new();
    for e in newest.iter().rev() {
        let mask = e.change.reason_mask;
        if mask & NEW_NAME != 0 {
            let before = old.remove(&e.file).or(current.get(&e.file).copied());
            // The reason stays in every record until the file is closed.
            if current.insert(e.file, &e.name) != Some(&e.name) {
                out.push(json!({
                    "time": time(e.time), "old": before, "name": e.name, "usn": e.usn,
                    "entry": reference(e.file).0, "parent": reference(e.parent).0,
                }));
            }
        } else if mask & OLD_NAME != 0 {
            old.insert(e.file, e.name.as_str());
        }
        if mask & CLOSE != 0 {
            old.remove(&e.file);
            current.remove(&e.file);
        }
    }
    out.reverse();
    out
}

fn row(e: &Event) -> Value {
    let ((entry, sequence), (parent, parent_sequence)) = (reference(e.file), reference(e.parent));
    json!({
        "time": time(e.time), "name": e.name, "reasons": e.change.reasons, "usn": e.usn,
        "entry": entry, "sequence": sequence, "parent": parent,
        "parent_sequence": parent_sequence, "version": e.version,
    })
}

fn read<S: Read + Seek>(r: &mut Reading, v: &mut Volume<S>, limit: usize) {
    const TABLE: &str = "changes";
    let journal = v.find(["$Extend", "$UsnJrnl"].into_iter());
    if journal.as_ref().is_err_and(|e| e == GONE) {
        r.note(TABLE, "This volume has no USN journal.");
        return;
    }
    let got = journal.and_then(|file| {
        let all = v.streams(&file, DATA)?;
        let data = all.into_iter().find(|s| s.name == "$J");
        data.ok_or_else(|| "the journal has no data".into())
    });
    let Some(journal) = r.take(TABLE, r"$Extend\$UsnJrnl", got) else {
        return;
    };
    let mut rest = Rest::default();
    let got = newest(v, &journal, limit, &mut rest);
    let Some((events, more)) = r.take(TABLE, "$UsnJrnl:$J", got) else {
        return;
    };
    // The first page tells how far back the journal goes.
    let first = start(v, &journal);
    let oldest = v.read(&journal, first, PAGE).ok().and_then(|b| {
        let all = page(first, &b, &mut Rest::default());
        Some(all.first()?.time)
    });
    let text = |t: Option<u64>| {
        let text = t.map(crate::original::utc)?;
        Some(crate::grid::clock(&text))
    };
    let range = text(oldest.or(events.last().map(|e| e.time)));
    if let Some((from, to)) = range.zip(text(events.first().map(|e| e.time))) {
        r.note(
            TABLE,
            format!("The journal keeps a limited range: {from} to {to}."),
        );
    }
    if more {
        r.row_limit(TABLE, format!("The newest {limit} records are shown."));
        r.note(
            "renames",
            format!("Only the newest {limit} records were searched."),
        );
    }
    if rest.ranges > 0 {
        r.note(
            TABLE,
            format!(
                "{} records without a name and a time are left out.",
                rest.ranges
            ),
        );
    }
    if rest.damaged > 0 {
        r.note(
            TABLE,
            format!("{} damaged records are left out.", rest.damaged),
        );
    }
    r.table("renames", renames(&events));
    r.table(TABLE, events.iter().map(row).collect());
}

pub fn usn(scope: &str) -> Result<Value> {
    let mut r = Reading::new("usn");
    if let Some((_, mut v)) = super::volume(&mut r, "changes", scope) {
        read(&mut r, &mut v, MAX_ROWS);
    }
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::volume::image::*;

    const START: u64 = 64 * 1024;
    const TIME: u64 = 133_000_000_000_000_000;

    fn change(usn: u64, file: u64, mask: u32, name: &str, major: u16) -> Vec<u8> {
        let (fixed, at) = if major == 2 { (60, 24) } else { (76, 40) };
        let size = (fixed + 2 * name.len()).next_multiple_of(8);
        let mut b = vec![0; size];
        put(&mut b, 0, &(size as u32).to_le_bytes());
        put(&mut b, 4, &major.to_le_bytes());
        put(&mut b, 8, &link(file).to_le_bytes());
        put(
            &mut b,
            at - 8 * usize::from(major - 1),
            &link(5).to_le_bytes(),
        );
        put(&mut b, at, &usn.to_le_bytes());
        put(&mut b, at + 8, &(TIME + usn).to_le_bytes());
        put(&mut b, at + 16, &mask.to_le_bytes());
        put(&mut b, fixed - 4, &(2 * name.len() as u16).to_le_bytes());
        put(&mut b, fixed - 2, &(fixed as u16).to_le_bytes());
        put(&mut b, fixed, &wide(name));
        b
    }

    fn sample() -> Image {
        let mut i = Image::blank();
        i.file(5, 3, &[named(5, "."), folder(&[(11, "$Extend")])]);
        i.file(11, 3, &[named(5, "$Extend"), folder(&[(20, "$UsnJrnl")])]);
        // 64 KB of a hole, then two pages of four clusters.
        let runs = [(None, 64), (Some(100), 4), (Some(120), 4)];
        let j = far(DATA, "$J", 0, START + 5000, &runs);
        i.file(20, 1, &[named(11, "$UsnJrnl"), j]);
        let mut pages = [Vec::new(), Vec::new()];
        for (page, file, mask, name, major) in [
            (0, 30, NEW_NAME, "seen.txt", 2),
            (0, 31, OLD_NAME, "a.tmp", 2),
            (0, 31, NEW_NAME, "a.doc", 2),
            (1, 31, NEW_NAME | CLOSE, "a.doc", 3),
            (1, 32, 2, "log", 3),
        ] {
            let usn = START + page as u64 * 4096 + pages[page].len() as u64;
            pages[page].extend(change(usn, file, mask, name, major));
        }
        i.cluster(100, &pages[0]);
        i.cluster(120, &pages[1]);
        i
    }

    fn tables(image: Image, limit: usize) -> Value {
        let mut r = Reading::new("usn");
        read(&mut r, &mut image.volume(), limit);
        r.finish().unwrap()
    }

    #[test]
    fn the_newest_records_come_first() {
        let v = tables(sample(), 100);
        let rows = v["tables"]["changes"].as_array().unwrap();
        let names: Vec<_> = rows.iter().map(|r| r["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["log", "a.doc", "a.doc", "a.tmp", "seen.txt"]);
        assert_eq!(
            (&rows[0]["entry"], &rows[0]["parent"]),
            (&json!(32), &json!(5))
        );
        assert_eq!(rows[4]["usn"], START);
        let renames = v["tables"]["renames"].as_array().unwrap();
        assert_eq!(renames.len(), 2);
        assert_eq!(
            (&renames[0]["old"], &renames[0]["name"]),
            (&json!("a.tmp"), &json!("a.doc"))
        );
        assert_eq!(renames[1]["old"], Value::Null);
        assert_eq!(v["notes"].as_array().unwrap().len(), 1);
        assert_eq!(tables(sample(), 5)["state"], "ok");
        let v = tables(sample(), 2);
        assert_eq!(v["tables"]["changes"].as_array().unwrap().len(), 2);
        assert_eq!(v["state"], "partial");
        assert_eq!(v["unread"][0]["table"], "changes");
        assert_eq!(v["unread"][0]["source"], "Row limit");
        assert_eq!(v["notes"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn damage_and_absence_are_told() {
        let mut i = sample();
        i.cluster(120, &[9; 8]);
        let v = tables(i, 100);
        assert_eq!(v["tables"]["changes"].as_array().unwrap().len(), 3);
        assert!(v["notes"].to_string().contains("1 damaged"));
        let mut i = sample();
        i.file(11, 3, &[named(5, "$Extend"), folder(&[])]);
        let v = tables(i, 100);
        assert_eq!(v["state"], "ok");
        assert!(v["notes"].to_string().contains("no USN journal"));
    }
}
