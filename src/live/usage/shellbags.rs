//! ShellBags: folders that Explorer showed, from the loaded user hives.
use super::lnk::fat;
use super::{Details, words};
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::hive::shellbags::items::ShellItem;
use crate::live::file;
use crate::live::page::{Tab, tab};
use crate::live::reading::{self, MAX_ROWS, Reading};
use crate::live::win::{Key, Root, Subkey, Value as Stored};
use crate::lnk::idlist::{self, entry_name};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};

const SHELL: &str = r"Software\Microsoft\Windows\Shell";
const MAX_DEPTH: usize = 32;
const MAX_KEYS: usize = 16_384;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;
const GONE: u32 = 2;
const DENIED: u32 = 5;

pub const TABS: &[Tab] = &[tab(Spec {
    id: "shellbags",
    title: "ShellBags",
    rows: "/tables/shellbags",
    key: &["/registry_key", "/value"],
    fields: &[
        spec::text("Name", 220, "/name"),
        spec::number("Order", 60, "/order"),
        spec::text("Type", 100, "/type"),
        spec::utc("Item Created", "/created"),
        spec::utc("Item Modified", "/modified"),
        spec::utc("Key Last Write", "/key_written"),
        spec::utc("Item Accessed", "/accessed").hidden(),
        spec::number("Node Slot", 90, "/node_slot").hidden(),
        spec::number("Depth", 70, "/depth").hidden(),
        spec::text("Full Path", 360, "/path").hidden(),
        spec::text("Positions", 120, "/positions").hidden(),
        spec::text("User", 120, "/user").hidden(),
        spec::text("Registry Key", 420, "/registry_key").hidden(),
        spec::number("Value", 70, "/value")
            .hidden()
            .or(Missing::NotApplicable),
        spec::text("Issue", 240, "/issue").hidden(),
    ],
    sort: Some("Order"),
})];

/// Folders that Explorer stores by an identifier of its own.
const FOLDERS: &[(&str, &str)] = &[
    ("20D04FE0-3AEA-1069-A2D8-08002B30309D", "This PC"),
    ("645FF040-5081-101B-9F08-00AA002F954E", "Recycle Bin"),
    ("F02C1A0D-BE21-4350-88B0-7367FC96EF3C", "Network"),
    ("26EE0668-A00A-44D7-9371-BEB064C98683", "Control Panel"),
    (
        "21EC2020-3AEA-1069-A2DD-08002B30309D",
        "All Control Panel Items",
    ),
    ("031E4825-7B94-4DC3-B131-E946B44C8DD5", "Libraries"),
    ("59031A47-3F72-44A7-89C5-5595FE6B30EE", "User's Files"),
    ("679F85CB-0220-4080-B29B-5540CC05AAB6", "Quick access"),
    ("F874310E-B6B7-47DC-BC84-B9E6B38F5903", "Home"),
    ("018D5C66-4533-4307-9B53-224DE2ED1FE6", "OneDrive"),
    ("B4BFCC3A-DB2C-424C-B029-7FE99A87C641", "Desktop"),
    ("D3162B92-9365-467A-956B-92703ACA08AF", "Documents"),
    ("088E3905-0323-4B02-9826-5D99428E115F", "Downloads"),
    ("3DFDF296-DBEC-4FB4-81D1-6A3438BCF4DE", "Music"),
    ("24AD3AD4-A569-4530-98E1-94E02F9416AA", "Pictures"),
    ("F86FA3AB-70D2-4FC7-9C99-FCBF05467F3A", "Videos"),
    ("0DB7E03F-FC29-4DC6-9020-FF41B59E513A", "3D Objects"),
];

fn folder(id: &str) -> String {
    let known = FOLDERS.iter().find(|(guid, _)| *guid == id);
    known.map_or_else(|| format!("{{{id}}}"), |(_, name)| (*name).into())
}

/// One BagMRU key as read.
struct Bag {
    written: u64,
    values: Vec<Stored>,
    children: Vec<Subkey>,
}

/// What an item says about itself. No name means that it was not understood.
struct Item {
    name: Option<String>,
    kind: &'static str,
    times: [Value; 3],
    issue: Option<String>,
    damaged: bool,
}

fn item(raw: &[u8]) -> Item {
    let read = ShellItem::read(raw, true);
    let none = json!({"state": "not_applicable"});
    let mut out = Item {
        name: None,
        kind: "Unknown item",
        times: [none.clone(), none.clone(), none.clone()],
        issue: read.issue.map(words),
        damaged: false,
    };
    if read.issue == Some("unsupported_class") {
        return other(raw, out);
    }
    out.kind = match read.kind {
        "directory" => "Folder",
        "volume" => "Drive",
        _ => "System folder",
    };
    out.name = read.name.or(read.folder_id.as_deref().map(folder));
    if let Some(t) = &read.times {
        // The newest block holds the times that Explorer uses.
        let ext = t.extensions.last();
        out.times = [
            fat(ext.map(|e| &e.created)),
            fat(Some(&t.modified)),
            fat(ext.map(|e| &e.accessed)),
        ];
    }
    out.damaged = out.name.is_none();
    out
}

/// Kinds that the ShellBags parser leaves out. A name is shown only where
/// the layout is documented.
fn other(raw: &[u8], mut out: Item) -> Item {
    let size = raw.first_chunk().map_or(0, |b| u16::from_le_bytes(*b));
    let Some(i) = raw.get(..usize::from(size)).and_then(idlist::single) else {
        return out;
    };
    let broken = i.findings.iter().find(|f| f.kind == "anomaly");
    match i.kind {
        "file_entry" => {
            out.kind = if i.flags.contains(&"directory") {
                "Folder"
            } else {
                "File"
            };
            out.name = entry_name(&i).map(String::from);
            let of = |get: fn(&idlist::Extension) -> Option<&idlist::FatTime>| {
                fat(i.extensions.iter().find_map(get))
            };
            out.times = [
                of(|e| e.created.as_ref()),
                fat(i.modified.as_ref()),
                of(|e| e.accessed.as_ref()),
            ];
            out.issue = broken.map(|f| words(f.code));
            out.damaged = out.name.is_none();
        }
        // 20 bytes hold an identifier, longer items something else.
        "volume" if size <= 22 && i.folder_id.is_some() => {
            out.kind = "System folder";
            out.name = i.folder_id.as_deref().map(folder);
            out.issue = None;
        }
        "network_location" => out.kind = "Network location",
        "control_panel" => out.kind = "Control Panel item",
        "uri" => out.kind = "Web address",
        _ => {}
    }
    out
}

/// Positions from the last opened, as far as the list can be read.
fn order(values: &[Stored]) -> std::result::Result<HashMap<u32, usize>, &'static str> {
    let list = values
        .iter()
        .find(|v| v.name.eq_ignore_ascii_case("MRUListEx"))
        .ok_or("order list is missing")?;
    let numbers = list.data.as_chunks::<4>().0.iter();
    let numbers = numbers.map(|b| u32::from_le_bytes(*b));
    let mut out = HashMap::new();
    let mut ended = false;
    for (at, number) in numbers.enumerate() {
        if number == u32::MAX {
            ended = true;
            break;
        }
        out.entry(number).or_insert(at);
    }
    if list.kind == REG_BINARY && ended {
        Ok(out)
    } else {
        Err("order list is damaged")
    }
}

/// "5", not "05" or "MRUListEx".
fn index(name: &str) -> Option<u32> {
    name.parse()
        .ok()
        .filter(|n: &u32| *n < u32::MAX && n.to_string() == name)
}

fn slot(values: &[Stored]) -> Option<u32> {
    let v = values
        .iter()
        .find(|v| v.name.eq_ignore_ascii_case("NodeSlot"))?;
    let raw = v.data.first_chunk().filter(|_| v.kind == REG_DWORD)?;
    Some(u32::from_le_bytes(*raw))
}

type Opener<'a> = dyn Fn(&str) -> std::result::Result<Bag, u32> + 'a;

/// One hive: the tree below BagMRU, parents before children. Returns the
/// code that Windows gave for the top key, if it could not be read.
fn walk(
    r: &mut Reading,
    rows: &mut Vec<Value>,
    user: &str,
    base: &str,
    open: &Opener,
) -> std::result::Result<(), u32> {
    let top = open("")?;
    let mut queue = VecDeque::from([(String::new(), String::new(), 0, top)]);
    let (mut keys, mut cut) = (1, false);
    while let Some((positions, parent, depth, bag)) = queue.pop_front() {
        let registry_key = format!(r"{base}\BagMRU{positions}");
        let order = order(&bag.values);
        for v in &bag.values {
            let Some(n) = index(&v.name) else { continue };
            if rows.len() >= MAX_ROWS {
                cut = true;
                break;
            }
            let here = format!(r"{positions}\{n}");
            let mut i = if v.kind == REG_BINARY && v.data.len() == v.size as usize {
                item(&v.data)
            } else {
                let mut i = item(&[]);
                i.issue = Some("value is not readable".into());
                i
            };
            let part = i.name.as_deref().unwrap_or("?").trim_end_matches('\\');
            let path = if parent.is_empty() {
                part.to_owned()
            } else {
                format!(r"{parent}\{part}")
            };
            let child = bag.children.iter().any(|k| k.name == v.name);
            let mut node_slot = json!({"state": "not_applicable"});
            if child && (keys >= MAX_KEYS || depth + 1 >= MAX_DEPTH) {
                cut = true;
                node_slot = json!({"state": "not_checked"});
            } else if child {
                keys += 1;
                match open(&here) {
                    Ok(bag) => {
                        node_slot = json!(slot(&bag.values));
                        queue.push_back((here.clone(), path.clone(), depth + 1, bag));
                    }
                    Err(code) => {
                        let why = reading::windows(code);
                        node_slot = json!({"state": why});
                        r.unread("shellbags", format!(r"{base}\BagMRU{here}"), why);
                    }
                }
            }
            let mut d = Details::default();
            let at = match &order {
                Ok(all) => all.get(&n).map_or(Value::Null, |at| json!(at)),
                Err(why) => json!({"state": why}),
            };
            if at == 0 {
                d.add("Order", "0, opened last in this folder");
            }
            d.add(
                "Key Last Write",
                "One time of the key, shared by all items in it",
            );
            let failed = json!({"state": "damaged"});
            let lost = if i.damaged {
                i.times = [failed.clone(), failed.clone(), failed.clone()];
                i.kind = "";
                failed
            } else {
                json!({"state": "not_checked"})
            };
            rows.push(json!({
                "user": user,
                "registry_key": registry_key,
                "value": n,
                "order": at,
                "name": i.name.map_or_else(|| lost.clone(), Value::from),
                "type": if i.kind.is_empty() { lost } else { i.kind.into() },
                "created": i.times[0],
                "modified": i.times[1],
                "accessed": i.times[2],
                "key_written": reading::time(bag.written),
                "node_slot": node_slot,
                "depth": depth,
                "path": path,
                "positions": here.trim_start_matches('\\'),
                "issue": i.issue,
                "details": d.0,
            }));
        }
    }
    if cut {
        let text = format!("The tree of {base} is larger than the limit and was read in part.");
        r.unread("shellbags", "Tree limit", text);
    }
    Ok(())
}

fn live(base: &str, inner: &str) -> std::result::Result<Bag, u32> {
    let key = Key::open(Root::Users, &format!(r"{base}\BagMRU{inner}"))?;
    Ok(Bag {
        written: key.info()?.2,
        values: key.values()?,
        children: key.subkeys()?,
    })
}

pub fn read(_: &str) -> Result<Value> {
    let mut r = Reading::new("shellbags");
    let mut rows = Vec::new();
    let mut absent = Vec::new();
    for u in file::users(&mut r, "shellbags") {
        match Key::open(Root::Users, &u.sid) {
            Err(GONE) => {
                absent.push(u.name);
                continue;
            }
            Err(code) => {
                let place = format!(r"HKU\{} ({})", u.sid, u.name);
                r.unread("shellbags", place, reading::windows(code));
                continue;
            }
            Ok(_) => {}
        }
        for hive in [
            format!(r"{}\{SHELL}", u.sid),
            format!(r"{}_Classes\Local Settings\{SHELL}", u.sid),
        ] {
            let base = format!(r"HKU\{hive}");
            let open = |inner: &str| live(&hive, inner);
            match walk(&mut r, &mut rows, &u.name, &base, &open) {
                Ok(()) | Err(GONE) => {}
                Err(code) => {
                    r.unread(
                        "shellbags",
                        format!(r"{base}\BagMRU"),
                        reading::windows(code),
                    );
                    if code == DENIED {
                        break;
                    }
                }
            }
        }
    }
    if !absent.is_empty() {
        let text = format!(
            "Not read, because the profile is not loaded: {}. Their NTUSER.DAT and UsrClass.dat can be opened as files.",
            absent.join(", ")
        );
        r.note("shellbags", text);
    }
    r.note(
        "shellbags",
        "Order counts from the last opened item of the same folder. Item times are those of the folder when Explorer stored it, to 2 seconds.",
    );
    r.table("shellbags", rows);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sized(mut v: Vec<u8>) -> Vec<u8> {
        let n = v.len() as u16;
        v[..2].copy_from_slice(&n.to_le_bytes());
        v.extend([0, 0]);
        v
    }
    fn entry(class: u8, name: &[u8]) -> Vec<u8> {
        let mut v = vec![0; 14];
        v[2] = class;
        // 2026-12-18 10:13:58
        v[8..12].copy_from_slice(&[0x92, 0x5d, 0xbd, 0x51]);
        v[12] = 16;
        v.extend(name);
        sized(v)
    }
    fn drive(name: &[u8]) -> Vec<u8> {
        let mut v = vec![0; 25];
        v[2] = 0x2f;
        v[3..3 + name.len()].copy_from_slice(name);
        sized(v)
    }
    fn computer() -> Vec<u8> {
        let mut v = vec![0, 0, 0x1f, 0x50];
        v.extend(0x20d0_4fe0u32.to_le_bytes());
        v.extend(0x3aeau16.to_le_bytes());
        v.extend(0x1069u16.to_le_bytes());
        v.extend([0xa2, 0xd8, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d]);
        sized(v)
    }
    fn value(name: &str, kind: u32, data: Vec<u8>) -> Stored {
        Stored {
            name: name.into(),
            kind,
            size: data.len() as u32,
            data,
        }
    }
    fn bag(items: Vec<Vec<u8>>, order: &[u32], children: &[&str]) -> Bag {
        let mut values: Vec<_> = items
            .into_iter()
            .enumerate()
            .map(|(i, d)| value(&i.to_string(), REG_BINARY, d))
            .collect();
        let list = order.iter().flat_map(|n| n.to_le_bytes()).collect();
        values.push(value("MRUListEx", REG_BINARY, list));
        values.push(value("NodeSlot", REG_DWORD, vec![142, 0, 0, 0]));
        let written = 134_421_480_000_000_000;
        let children = children.iter().map(|name| Subkey {
            name: (*name).into(),
            written,
        });
        Bag {
            written,
            values,
            children: children.collect(),
        }
    }

    #[test]
    fn the_tree_gives_paths_and_order() {
        const END: u32 = u32::MAX;
        let open = |at: &str| match at {
            "" => Ok(bag(
                vec![computer(), vec![9, 0, 0x31]],
                &[0, 1, END],
                &["0"],
            )),
            r"\0" => Ok(bag(vec![drive(b"G:\\")], &[0, END], &["0"])),
            r"\0\0" => Ok(bag(
                vec![
                    entry(0x31, b"Dane\0"),
                    entry(0x32, b"a.zip\0"),
                    sized(vec![0, 0, 0xc3, 1, 0xc5]),
                ],
                &[1, 0],
                &["0"],
            )),
            _ => Err(5),
        };
        let mut r = Reading::new("shellbags");
        let mut rows = Vec::new();
        walk(&mut r, &mut rows, "labtest", r"HKU\S\Shell", &open).unwrap();
        r.table("shellbags", rows);
        let v = r.finish().unwrap();
        let rows = v["tables"]["shellbags"].as_array().unwrap();
        assert_eq!(rows.len(), 6);
        assert_eq!(rows[0]["name"], "This PC");
        assert_eq!(rows[0]["node_slot"], 142);
        assert_eq!(rows[0]["order"], 0);
        assert_eq!(rows[1]["name"]["state"], "damaged");
        assert_eq!(rows[1]["order"], 1);
        assert_eq!(rows[2]["path"], r"This PC\G:");
        assert_eq!(rows[2]["type"], "Drive");
        assert_eq!(rows[3]["path"], r"This PC\G:\Dane");
        assert_eq!(rows[3]["positions"], r"0\0\0");
        assert_eq!(rows[3]["modified"], "2026-12-18T10:13:58Z");
        assert_eq!(rows[3]["order"]["state"], "order list is damaged");
        assert_eq!(rows[3]["node_slot"]["state"], "access denied");
        assert_eq!(rows[4]["type"], "File");
        assert_eq!(rows[4]["name"], "a.zip");
        assert_eq!(rows[5]["type"], "Network location");
        assert_eq!(rows[5]["name"]["state"], "not_checked");
        assert_eq!(v["state"], "partial");
    }

    #[test]
    fn a_tree_cut_short_is_partial() {
        let mut r = Reading::new("shellbags");
        let mut rows = vec![Value::Null; MAX_ROWS];
        let open = |_: &str| Ok(bag(vec![computer()], &[0, u32::MAX], &[]));
        walk(&mut r, &mut rows, "labtest", "Lab", &open).unwrap();
        assert_eq!(rows.len(), MAX_ROWS);
        let report = r.finish().unwrap();
        assert_eq!(report["state"], "partial");
        assert_eq!(report["unread"][0]["source"], "Tree limit");
    }

    #[test]
    fn a_missing_key_has_no_rows() {
        let mut r = Reading::new("shellbags");
        let mut rows = Vec::new();
        assert_eq!(walk(&mut r, &mut rows, "a", "b", &|_| Err(2)), Err(2));
        assert!(rows.is_empty());
        assert_eq!(
            (index("05"), index("5"), index("+5")),
            (None, Some(5), None)
        );
    }
}
