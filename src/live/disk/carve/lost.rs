//! DEL-12. FILE records that lie outside of the files of a volume: in free
//! clusters or in a medium without a readable file system.
use crate::live::reading::time;
use crate::live::volume::{Attribute, DATA, ROOT, Record, u16_at, u32_at, u64_at};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub const LARGEST: usize = 4096;
const SECTOR: usize = 512;
const DEEPEST: usize = 256;

type Link = (u64, u16);

pub struct Lost {
    at: u64,
    area: usize,
    number: Option<u64>,
    sequence: u16,
    in_use: bool,
    directory: Option<bool>,
    parent: Option<Link>,
    name: Option<String>,
    row: Value,
}

/// The size that a record gives for itself, when it is one of the known.
pub fn size(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"FILE") {
        return None;
    }
    let size = u32_at(data, 28)? as usize;
    (size.is_power_of_two() && (1024..=LARGEST).contains(&size)).then_some(size)
}

/// Whether every sector ends with the number of the same write.
fn sectors(raw: &[u8]) -> Result<String, String> {
    let all = raw.len() / SECTOR;
    let list = u16_at(raw, 4).unwrap_or(0) as usize;
    let count = u16_at(raw, 6).unwrap_or(0) as usize;
    if count != all + 1 || list < 40 || list + 2 * count > SECTOR - 2 {
        return Err("The list of sector numbers is damaged".into());
    }
    let mark = &raw[list..list + 2];
    let torn: Vec<_> = (1..=all)
        .filter(|n| &raw[n * SECTOR - 2..n * SECTOR] != mark)
        .map(|n| n.to_string())
        .collect();
    if torn.is_empty() {
        return Ok(format!("All {all} sectors fit"));
    }
    let many = if torn.len() == 1 { "Sector" } else { "Sectors" };
    let not = if torn.len() == 1 { "does" } else { "do" };
    let torn = torn.join(", ");
    Err(format!("{many} {torn} of {all} {not} not fit"))
}

impl Lost {
    /// `raw` is the whole record. Nothing is told that lies in a sector which
    /// does not fit.
    pub fn read(at: u64, area: usize, raw: &[u8]) -> Self {
        let state = sectors(raw);
        let field = |at| u16_at(raw, at).unwrap_or(0);
        // Records of Windows 2000 have the list of sector numbers here.
        let number = (field(4) >= 48).then(|| u32_at(raw, 44).map(u64::from));
        let number = number.flatten();
        let record = state
            .is_ok()
            .then(|| Record::parse(number.unwrap_or(0), raw))
            .flatten();
        let names = record.iter().flat_map(Attribute::names);
        let name = names.min_by_key(|n| n.namespace == 2);
        let data = record.as_ref().and_then(|r| {
            let mut all = r.attributes().filter(|a| a.kind() == DATA);
            all.find(|a| a.name().is_empty())?.size()
        });
        let si = |at| {
            let value = record.as_ref().and_then(Record::standard);
            value.and_then(|b| u64_at(b, at)).map(time)
        };
        let base = u64_at(raw, 32).filter(|b| *b != 0);
        let link = |(n, s): Link| format!("{n}-{s}");
        let parent = name.as_ref().map(|n| {
            let p = &n.parent;
            (p.record, p.sequence)
        });
        let state = match (&state, &record) {
            (Ok(_), None) => "The sectors fit, but the header is damaged".into(),
            (Ok(state) | Err(state), _) => state.clone(),
        };
        let used = field(22) & 1 != 0;
        let row = json!({
            "offset": at, "entry": number, "sequence": field(16),
            "in_use": used, "sectors": state, "record": raw.len(),
            "type": record.as_ref().map(|r| if r.directory { "Folder" } else { "File" }),
            "name": name.as_ref().map(|n| &n.name),
            "parent": parent.map(link), "size": data,
            "created": si(0), "modified": si(8), "changed": si(16), "accessed": si(24),
            "base": base.map(|b| link((b & 0xFFFF_FFFF_FFFF, (b >> 48) as u16))),
            "sha256": format!("{:x}", Sha256::digest(raw)),
        });
        Self {
            at,
            area,
            number,
            sequence: field(16),
            in_use: used,
            directory: record.as_ref().map(|r| r.directory),
            parent,
            name: name.map(|n| n.name),
            row,
        }
    }

    /// The sequence that links to the record have. A freed record has the
    /// next one.
    fn linked(&self) -> u16 {
        match (self.in_use, self.sequence) {
            (true, n) => n,
            (false, 1) => u16::MAX,
            (false, n) => n.wrapping_sub(1),
        }
    }
}

/// The path from folder records that were found too. Every step needs the
/// number and the sequence of the folder.
fn path(l: &Lost, folders: &HashMap<(usize, Link), Vec<&Lost>>) -> Option<Value> {
    let mut names = vec![l.name.as_deref()?];
    let mut next = l.parent?;
    while next.0 != ROOT {
        let (n, s) = next;
        let missing = |why: &str| {
            let why = format!("the folder {n}-{s} {why}");
            Some(json!({"state": "not_found", "error": why}))
        };
        let Some(fit) = folders.get(&(l.area, next)) else {
            return missing("was not found");
        };
        let first = fit[0];
        let same = |f: &&Lost| f.name == first.name && f.parent == first.parent;
        if !fit.iter().all(same) {
            return missing("was found with different names");
        }
        names.push(first.name.as_deref()?);
        next = first.parent?;
        if names.len() > DEEPEST {
            return missing("is inside of itself");
        }
    }
    names.push("");
    names.reverse();
    Some(Value::from(names.join("\\")))
}

pub fn rows(lost: Vec<Lost>, areas: &[String]) -> Vec<Value> {
    let mut folders: HashMap<(usize, Link), Vec<&Lost>> = HashMap::new();
    for l in lost.iter().filter(|l| l.directory == Some(true)) {
        if let (Some(number), Some(_), Some(_)) = (l.number, &l.name, l.parent) {
            let link = (number, l.linked());
            folders.entry((l.area, link)).or_default().push(l);
        }
    }
    let paths: Vec<_> = lost.iter().map(|l| path(l, &folders)).collect();
    drop(folders);
    let told = lost.into_iter().zip(paths).map(|(l, path)| {
        let mut row = l.row;
        debug_assert_eq!(row["offset"], l.at);
        row["path"] = path.into();
        row["area"] = areas[l.area].as_str().into();
        row
    });
    told.collect()
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::live::volume::image::{named, near, put, record, standard};

    /// A record as it lies on a disk, with its own number.
    pub fn raw(number: u32, sequence: u16, flags: u16, attributes: &[Vec<u8>]) -> Vec<u8> {
        let mut b = record(flags, 0, attributes);
        b.resize(1024, 0);
        put(&mut b, 16, &sequence.to_le_bytes());
        put(&mut b, 28, &1024u32.to_le_bytes());
        put(&mut b, 44, &number.to_le_bytes());
        b
    }
    /// A name in a folder with the sequence.
    pub fn child(parent: u64, sequence: u16, name: &str) -> Vec<u8> {
        let mut a = named(parent, name);
        put(&mut a, 24 + 6, &sequence.to_le_bytes());
        a
    }
    fn told(records: &[(usize, Vec<u8>)]) -> Vec<Value> {
        let read = |(n, (area, b)): (usize, &(usize, Vec<u8>))| {
            assert_eq!(size(b), Some(1024));
            Lost::read(n as u64 * 1024, *area, b)
        };
        let all = records.iter().enumerate().map(read).collect();
        rows(all, &["A".into(), "B".into()])
    }

    #[test]
    fn a_path_needs_the_number_and_the_sequence_of_every_folder() {
        let file = |parent, sequence| {
            let more = [
                standard(50),
                child(parent, sequence, "a.txt"),
                near(DATA, "", b"abc"),
            ];
            raw(40, 7, 0, &more)
        };
        let docs = raw(30, 4, 2, &[child(31, 9, "Docs")]);
        let top = raw(31, 9, 3, &[child(5, 5, "Top")]);
        let rows = told(&[
            (0, file(30, 3)),
            (0, docs.clone()),
            (0, top),
            (0, file(30, 4)),
            (1, file(30, 3)),
            (1, docs.clone()),
            (1, file(5, 5)),
        ]);
        let path = |n: usize| match &rows[n]["path"] {
            Value::String(s) => s.clone(),
            v => v["error"].as_str().unwrap_or_default().to_owned(),
        };
        assert_eq!(path(0), r"\Top\Docs\a.txt");
        assert_eq!(path(1), r"\Top\Docs");
        assert_eq!(path(3), "the folder 30-4 was not found");
        assert_eq!(path(4), "the folder 31-9 was not found");
        assert_eq!(path(6), r"\a.txt");
        let r = &rows[0];
        assert_eq!((&r["entry"], &r["sequence"]), (&json!(40), &json!(7)));
        assert_eq!((&r["size"], &r["area"]), (&json!(3), &json!("A")));
        assert_eq!(r["sectors"], "All 2 sectors fit");
        assert_eq!((&r["type"], &r["parent"]), (&json!("File"), &json!("30-3")));

        let other = raw(30, 4, 2, &[child(5, 5, "Other")]);
        let rows = told(&[(0, file(30, 3)), (0, docs), (0, other)]);
        let why = rows[0]["path"]["error"].as_str().unwrap();
        assert_eq!(why, "the folder 30-3 was found with different names");
        let own = raw(30, 4, 2, &[child(30, 3, "Loop")]);
        let rows = told(&[(0, own)]);
        let why = rows[0]["path"]["error"].as_str().unwrap();
        assert_eq!(why, "the folder 30-3 is inside of itself");
    }

    #[test]
    fn a_torn_record_keeps_only_its_header() {
        let mut b = raw(40, 7, 0, &[child(5, 5, "a.txt")]);
        b[1023] ^= 1;
        let mut c = b.clone();
        c[511] ^= 1;
        let mut d = b.clone();
        d[6] = 9;
        let rows = told(&[(0, b), (0, c), (0, d)]);
        assert_eq!(rows[0]["sectors"], "Sector 2 of 2 does not fit");
        assert_eq!(rows[1]["sectors"], "Sectors 1, 2 of 2 do not fit");
        assert_eq!(rows[2]["sectors"], "The list of sector numbers is damaged");
        for r in &rows {
            assert_eq!((&r["entry"], &r["sequence"]), (&json!(40), &json!(7)));
            assert!(r["name"].is_null() && r["path"].is_null() && r["type"].is_null());
        }
        let mut bad = raw(1, 1, 0, &[]);
        bad[29] = 3;
        assert_eq!((size(&bad), size(b"FILE")), (None, None));
    }
}
