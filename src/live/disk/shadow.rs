//! UI-27. The shadow copies in the catalog that Windows keeps on the volume.
//! https://github.com/libyal/libvshadow/blob/main/documentation/Volume%20Shadow%20Snapshot%20(VSS)%20format.asciidoc
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::page::{Tab, tab};
use crate::live::reading::{Reading, time};
use crate::live::volume::{Volume, u16_at, u32_at, u64_at, utf16};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Seek};

const HEADER: u64 = 0x1e00;
const MAGIC: [u8; 16] = [
    0x6b, 0x87, 0x08, 0x38, 0x76, 0xc1, 0x48, 0x4e, 0xb7, 0xae, 0x04, 0x04, 0x6e, 0x6c, 0xc7, 0x52,
];
/// The kinds of the blocks.
const VOLUME: u32 = 1;
const CATALOG: u32 = 2;
const STORE: u32 = 4;
const BLOCK: usize = 0x4000;
const ENTRY: usize = 128;
/// Windows keeps up to 512 copies, which take 9 blocks.
const MAX_BLOCKS: usize = 256;

pub const SHADOW: &[Tab] = &[tab(Spec {
    id: "copies",
    title: "Copies",
    rows: "/tables/copies",
    key: &["/store"],
    fields: &[
        spec::utc("Created", "/created").or(Missing::NotCollected),
        spec::text("Shadow Copy ID", 290, "/id").or(Missing::NotCollected),
        spec::text("Volume ID", 290, "/volume"),
        spec::number("Offset", 140, "/offset").or(Missing::NotCollected),
        spec::text("Set ID", 290, "/set")
            .or(Missing::NotCollected)
            .hidden(),
        spec::text("Store ID", 290, "/store").hidden(),
        spec::text("Computer", 160, "/computer")
            .or(Missing::NotCollected)
            .hidden(),
        spec::list("Attributes", 300, "/attributes")
            .or(Missing::NotCollected)
            .hidden(),
        spec::size("Volume Size", 110, "/size")
            .or(Missing::NotCollected)
            .hidden(),
        spec::size("Allocated Size", 110, "/allocated")
            .or(Missing::NotCollected)
            .hidden(),
        spec::text("Storage Volume ID", 290, "/storage").hidden(),
    ],
    sort: Some("-Created"),
})];

const ATTRIBUTES: [(u32, &str); 18] = [
    (0x1, "Persistent"),
    (0x2, "No auto recovery"),
    (0x4, "Client accessible"),
    (0x8, "No auto release"),
    (0x10, "No writers"),
    (0x20, "Transportable"),
    (0x40, "Not surfaced"),
    (0x80, "Not transacted"),
    (0x1_0000, "Hardware assisted"),
    (0x2_0000, "Differential"),
    (0x4_0000, "Plex"),
    (0x8_0000, "Imported"),
    (0x10_0000, "Exposed locally"),
    (0x20_0000, "Exposed remotely"),
    (0x40_0000, "Auto recovered"),
    (0x80_0000, "Rollback recovery"),
    (0x100_0000, "Delayed post snapshot"),
    (0x200_0000, "TxF recovery"),
];

/// An ID as vssadmin shows it.
fn id(b: &[u8], at: usize) -> Option<String> {
    let id = crate::lnk::header::guid(b.get(at..at + 16)?);
    Some(format!("{{{}}}", id.to_lowercase()))
}

fn block(b: &[u8], kind: u32) -> bool {
    b.starts_with(&MAGIC) && u32_at(b, 20) == Some(kind)
}

/// The part of a row that stands in the first block of the store.
fn store(b: &[u8], row: &mut Value) -> std::result::Result<(), &'static str> {
    if !block(b, STORE) {
        return Err("not the header of a store");
    }
    let info = &b[ENTRY..];
    row["id"] = id(info, 16).into();
    row["set"] = id(info, 32).into();
    let bits = u32_at(info, 56).unwrap_or(0);
    let names = ATTRIBUTES.iter().filter(|a| bits & a.0 != 0);
    row["attributes"] = names.map(|a| a.1).collect();
    let length = u16_at(info, 64).unwrap_or(0);
    if let Some(name) = info.get(66..66 + usize::from(length)) {
        row["computer"] = utf16(name).into();
    }
    Ok(())
}

fn copies<S: Read + Seek>(r: &mut Reading, v: &mut Volume<S>) {
    const TABLE: &str = "copies";
    let Some(head) = r.take(TABLE, "Volume header", v.bytes(HEADER, 512)) else {
        return;
    };
    let mut next = u64_at(&head, 48).unwrap_or(0);
    if !block(&head, VOLUME) || next == 0 {
        r.note(TABLE, "The volume has no catalog of shadow copies.");
        r.table(TABLE, Vec::new());
        return;
    }
    let (volume, storage) = (id(&head, 64), id(&head, 80));
    if volume != storage {
        r.note(
            TABLE,
            "The shadow copies are kept on another volume and are read only in part.",
        );
    }
    let mut rows = BTreeMap::<String, Value>::new();
    let mut seen = Vec::new();
    while next != 0 {
        if seen.contains(&next) || seen.len() == MAX_BLOCKS {
            r.unread(TABLE, "Catalog", "the chain of its blocks has no end");
            break;
        }
        seen.push(next);
        let source = format!("Catalog block at {next:#x}");
        let Some(b) = r.take(TABLE, &*source, v.bytes(next, BLOCK)) else {
            break;
        };
        if !block(&b, CATALOG) {
            let why = if volume == storage {
                "damaged"
            } else {
                "the copies are kept on another volume"
            };
            r.unread(TABLE, source, why);
            break;
        }
        for e in b[ENTRY..].as_chunks::<ENTRY>().0 {
            let kind = u64_at(e, 0);
            let Some(store) = id(e, 16).filter(|_| matches!(kind, Some(2 | 3))) else {
                continue;
            };
            let row = rows
                .entry(store.clone())
                .or_insert_with(|| json!({"store": store, "volume": volume, "storage": storage}));
            if kind == Some(2) {
                row["size"] = u64_at(e, 8).into();
                row["created"] = time(u64_at(e, 48).unwrap_or(0));
            } else {
                row["offset"] = u64_at(e, 32).into();
                row["allocated"] = u64_at(e, 64).into();
            }
        }
        next = u64_at(&b, 40).unwrap_or(0);
    }
    for row in rows.values_mut().filter(|_| volume == storage) {
        let Some(at) = row["offset"].as_u64() else {
            continue;
        };
        let got = v.bytes(at, BLOCK);
        if let Err(why) = got.and_then(|b| store(&b, row).map_err(str::to_owned)) {
            for key in ["id", "set", "attributes", "computer"] {
                row[key] = json!({"state": "failed", "error": why});
            }
        }
    }
    r.table(TABLE, rows.into_values().collect());
}

pub fn shadow(scope: &str) -> Result<Value> {
    let mut r = Reading::new("shadow");
    if let Some((_, mut v)) = super::volume(&mut r, "copies", scope) {
        copies(&mut r, &mut v);
    }
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::volume::image::*;

    fn head(kind: u32, size: usize) -> Vec<u8> {
        let mut b = vec![0; size];
        put(&mut b, 0, &MAGIC);
        put(&mut b, 16, &1u32.to_le_bytes());
        put(&mut b, 20, &kind.to_le_bytes());
        b
    }
    fn header(catalog: u64) -> Vec<u8> {
        let mut b = head(VOLUME, 512);
        put(&mut b, 48, &catalog.to_le_bytes());
        put(&mut b, 64, &[1; 16]);
        put(&mut b, 80, &[1; 16]);
        let mut cluster = vec![0; 512];
        cluster.extend(b);
        cluster
    }
    /// The two entries of a copy.
    fn entries(b: &mut [u8], at: usize, name: u8, created: u64, place: u64) {
        put(b, at, &2u64.to_le_bytes());
        put(b, at + 8, &1000u64.to_le_bytes());
        put(b, at + 16, &[name; 16]);
        put(b, at + 48, &created.to_le_bytes());
        let at = at + ENTRY;
        put(b, at, &3u64.to_le_bytes());
        put(b, at + 16, &[name; 16]);
        put(b, at + 32, &place.to_le_bytes());
    }
    fn read(i: Image) -> Value {
        let mut r = Reading::new("shadow");
        copies(&mut r, &mut i.volume());
        r.finish().unwrap()
    }

    const TIME: u64 = 133_000_000_000_000_000;

    #[test]
    fn copies_come_from_the_whole_catalog() {
        let mut i = Image::blank();
        i.cluster(7, &header(100 * 1024));
        let mut a = head(CATALOG, BLOCK);
        put(&mut a, 40, &(120 * 1024u64).to_le_bytes());
        entries(&mut a, 256, 5, TIME, 140 * 1024);
        i.cluster(100, &a);
        let mut b = head(CATALOG, BLOCK);
        entries(&mut b, 128, 6, TIME, 160 * 1024);
        i.cluster(120, &b);
        let mut s = head(STORE, BLOCK);
        put(&mut s, 128 + 16, &[0xab; 16]);
        put(&mut s, 128 + 56, &0x2_0009u32.to_le_bytes());
        put(&mut s, 128 + 64, &6u16.to_le_bytes());
        put(&mut s, 128 + 66, &wide("LAB"));
        i.cluster(140, &s);
        let v = read(i);
        let rows = v["tables"]["copies"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["id"], "{abababab-abab-abab-abab-abababababab}");
        assert_eq!(rows[0]["created"], time(TIME));
        assert_eq!(rows[0]["computer"], "LAB");
        assert_eq!(
            rows[0]["attributes"],
            json!(["Persistent", "No auto release", "Differential"])
        );
        assert_eq!(rows[1]["id"]["state"], "failed");
        assert_eq!(rows[1]["offset"], 160 * 1024);
    }

    #[test]
    fn a_missing_or_broken_catalog_is_told() {
        let v = read(Image::blank());
        assert_eq!(v["tables"]["copies"], json!([]));
        assert_eq!(v["unread"], json!([]));
        let mut i = Image::blank();
        i.cluster(7, &header(100 * 1024));
        assert_eq!(read(i)["unread"][0]["error"], "damaged");
        let mut i = Image::blank();
        i.cluster(7, &header(100 * 1024));
        let mut a = head(CATALOG, BLOCK);
        put(&mut a, 40, &(100 * 1024u64).to_le_bytes());
        i.cluster(100, &a);
        assert_eq!(read(i)["unread"][0]["source"], "Catalog");
    }
}
