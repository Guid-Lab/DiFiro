//! UI-27. The Recycle Bin and the $MFT records of deleted files.
//! https://github.com/libyal/dtformats/blob/main/documentation/Windows%20Recycle.Bin%20file%20formats.asciidoc
use super::scan::{Kept, Pass, whole};
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::file;
use crate::live::page::{Tab, tab};
use crate::live::reading::{MAX_ROWS, Reading, io, time};
use crate::live::volume::{Attribute, DATA, Stream, Volume, u64_at};
use crate::live::win::cloud;
use crate::raw::BinMetadata;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::DirEntry;
use std::io::{Read, Seek};
use std::path::Path;

pub(super) const MAX_METADATA: u64 = 1 << 20;
const MAX_HASHED: u64 = 64 << 20;
const MAX_ALL_HASHED: u64 = 1 << 30;
const MAX_BITMAP: u64 = 256 << 20;
/// The record of $Bitmap.
const BITMAP: u64 = 6;

pub const DELETED: &[Tab] = &[
    tab(Spec {
        id: "recycle",
        title: "Recycle Bin",
        rows: "/tables/recycle",
        key: &["/sid", "/item"],
        fields: &[
            spec::text("Content File", 180, "/content").or(Missing::NotCollected),
            spec::text("Metadata File", 180, "/metadata").or(Missing::NotCollected),
            spec::text("Pairing", 160, "/pairing"),
            spec::size("Size", 100, "/size").or(Missing::NotApplicable),
            spec::text("SHA-256", 430, "/sha256").or(Missing::NotApplicable),
            spec::text("Original Path", 360, "/path")
                .or(Missing::NotCollected)
                .hidden(),
            spec::utc("Time Deleted", "/deleted")
                .or(Missing::NotCollected)
                .hidden(),
            spec::size("Original Size", 100, "/original_size")
                .or(Missing::NotCollected)
                .hidden(),
            spec::text("User", 120, "/user").hidden(),
            spec::text("SID", 330, "/sid").hidden(),
        ],
        sort: Some("Content File"),
    }),
    tab(Spec {
        id: "fragments",
        title: "Fragments",
        rows: "/tables/fragments",
        key: &["/entry"],
        fields: &[
            spec::text("Name", 210, "/name"),
            spec::size("Size", 100, "/size").or(Missing::NotApplicable),
            spec::size("Free Bytes", 124, "/free").or(Missing::NotApplicable),
            spec::size("Reused Bytes", 110, "/reused").or(Missing::NotApplicable),
            spec::number("Sectors", 80, "/sectors").or(Missing::NotApplicable),
            spec::number("Record Offset", 130, "/offset"),
            spec::text("Record SHA-256", 250, "/sha256"),
            spec::text("Type", 70, "/type").hidden(),
            spec::text("Full Path", 360, "/path").hidden(),
            spec::number("Entry", 84, "/entry").hidden(),
            spec::number("Sequence", 80, "/sequence").hidden(),
            spec::utc("SI Created", "/created").hidden(),
            spec::utc("SI Modified", "/modified").hidden(),
            spec::utc("SI MFT Changed", "/changed").hidden(),
            spec::utc("SI Accessed", "/accessed").hidden(),
        ],
        sort: Some("Record Offset"),
    }),
    tab(Spec {
        id: "extents",
        title: "Extents",
        rows: "/tables/extents",
        key: &["/entry", "/at"],
        fields: &[
            spec::text("Name", 210, "/name"),
            spec::number("Entry", 84, "/entry"),
            spec::number("File Offset", 110, "/at"),
            spec::number("Volume Offset", 140, "/place").or(Missing::NotApplicable),
            spec::number("Length", 110, "/length"),
            spec::text("Content", 190, "/content"),
        ],
        sort: Some("Entry"),
    }),
];

/// The two files of a deleted item: $R with the content, $I with the metadata.
#[derive(Default)]
struct Item {
    content: Option<DirEntry>,
    metadata: Option<DirEntry>,
}

pub(super) fn failed(why: impl Into<String>) -> Value {
    json!({"state": "failed", "error": why.into()})
}

/// The parts of a row that come from the $I file, and what is wrong with it.
fn metadata(e: &DirEntry, row: &mut Value) -> (Option<u64>, Option<&'static str>) {
    let (issue, why) = match file::read(&e.path(), MAX_METADATA) {
        Ok(b) => match BinMetadata::read(&b) {
            BinMetadata::Decoded {
                original_bytes,
                deleted,
                original_path,
                ..
            } => {
                let size = original_bytes.parse().ok();
                row["path"] = original_path.into();
                row["deleted"] = deleted.utc.into();
                row["original_size"] = size.into();
                return (size, None);
            }
            BinMetadata::UnknownVersion { version } => {
                ("unknown metadata", format!("unknown version {version}"))
            }
            BinMetadata::Invalid { .. } => {
                ("damaged metadata", "the $I file is damaged".to_string())
            }
        },
        Err(why) => ("metadata not read", why),
    };
    for key in ["path", "deleted", "original_size"] {
        row[key] = failed(&*why);
    }
    (None, Some(issue))
}

fn item(sid: &str, user: &str, id: &str, i: &Item, room: &mut u64) -> Value {
    let name = |e: &Option<DirEntry>| {
        let name = e.as_ref()?.file_name();
        Some(name.to_string_lossy().into_owned())
    };
    let mut row = json!({
        "sid": sid, "user": user, "item": id,
        "content": name(&i.content), "metadata": name(&i.metadata),
    });
    let (original, issue) = match &i.metadata {
        Some(e) => metadata(e, &mut row),
        None => (None, None),
    };
    let mut size = None;
    if let Some(e) = &i.content {
        match e.metadata() {
            Ok(m) if m.is_file() => {
                size = Some(m.len());
                row["size"] = m.len().into();
                let skip = m.len() > MAX_HASHED.min(*room) || cloud(&m);
                row["sha256"] = if skip {
                    json!({"state": "not_checked"})
                } else {
                    *room -= m.len();
                    match file::read(&e.path(), MAX_HASHED) {
                        Ok(b) => crate::hash(&b).into(),
                        Err(why) => failed(why),
                    }
                };
            }
            Ok(_) => {}
            Err(e) => {
                let why = io(&e);
                row["size"] = failed(&*why);
                row["sha256"] = failed(why);
            }
        }
    }
    let differs = original.zip(size).is_some_and(|(a, b)| a != b);
    row["pairing"] = match (&i.content, &i.metadata, issue) {
        (Some(_), None, _) => "Content only".into(),
        (None, Some(_), None) => "Metadata only".into(),
        (None, Some(_), Some(issue)) => format!("Metadata only, {issue}").into(),
        (_, _, Some(issue)) => format!("Paired, {issue}").into(),
        _ if differs => "Paired, size differs".into(),
        _ => "Paired".into(),
    };
    row
}

/// The bins of all users below `$Recycle.Bin`.
fn recycle(r: &mut Reading, bin: &Path, name: impl Fn(&str) -> Option<String>) {
    const TABLE: &str = "recycle";
    let folders = r.take(TABLE, bin.to_string_lossy(), file::list(bin));
    let mut rows = Vec::new();
    let mut room = MAX_ALL_HASHED;
    for folder in folders.into_iter().flatten() {
        if !folder.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let sid = folder.file_name().to_string_lossy().into_owned();
        let user = name(&sid).unwrap_or_else(|| sid.clone());
        let Some(all) = r.take(TABLE, format!("Bin of {user}"), file::list(&folder.path())) else {
            continue;
        };
        let mut items = BTreeMap::<String, Item>::new();
        for e in all {
            let name = e.file_name().to_string_lossy().to_uppercase();
            if let Some(id) = name.strip_prefix("$R") {
                items.entry(id.to_owned()).or_default().content = Some(e);
            } else if let Some(id) = name.strip_prefix("$I") {
                items.entry(id.to_owned()).or_default().metadata = Some(e);
            }
        }
        let one = |(id, i): (&String, &Item)| item(&sid, &user, id, i, &mut room);
        rows.extend(items.iter().map(one));
    }
    if rows.iter().any(|r| r["sha256"]["state"] == "not_checked") {
        r.note(
            TABLE,
            "The SHA-256 is left out for files over 64 MB, after 1 GB in all, and for files that are only in the cloud.",
        );
    }
    r.table(TABLE, rows);
}

/// Which clusters of the volume are in use now.
pub(super) struct Bitmap(Vec<u8>);

impl Bitmap {
    pub(super) fn read<S: Read + Seek>(v: &mut Volume<S>) -> std::result::Result<Self, String> {
        let record = v.at(BITMAP)?;
        let all = v.streams(&record, DATA)?;
        let main = all.iter().find(|s| s.name.is_empty());
        v.all(main.ok_or("the file has no content")?, MAX_BITMAP)
            .map(Self)
    }
    pub(super) fn used(&self, cluster: u64) -> bool {
        // A cluster outside of the volume holds nothing of the file.
        let byte = self.0.get((cluster / 8) as usize);
        byte.is_none_or(|b| b >> (cluster % 8) & 1 != 0)
    }
    /// The number of clusters from `first` that share its state, up to `end`.
    pub(super) fn same(&self, first: u64, end: u64) -> u64 {
        let state = self.used(first);
        let last = (first..end).find(|c| self.used(*c) != state);
        last.unwrap_or(end) - first
    }
}

pub(super) const FREE: &str = "In clusters free now";
pub(super) const REUSED: &str = "In clusters of another file";

/// Where the content of a stream lay: offset, place, length and state.
pub(super) fn extents(
    s: &Stream,
    cluster: u64,
    bitmap: &Bitmap,
) -> Vec<(u64, Option<u64>, u64, &'static str)> {
    if s.resident.is_some() {
        return vec![(0, None, s.size, "In the record")];
    }
    let mut out = Vec::new();
    for run in &s.runs {
        let mut done = 0;
        while done < run.clusters {
            let at = (run.vcn + done) * cluster;
            if at >= s.size {
                return out;
            }
            // Clusters behind the size belong to no byte of the file.
            let end = run.clusters.min((s.size.div_ceil(cluster)) - run.vcn);
            let (place, count, state) = match run.lcn {
                None => (None, end - done, "Hole of a sparse file"),
                Some(lcn) => {
                    let first = lcn + done;
                    let state = if bitmap.used(first) { REUSED } else { FREE };
                    let count = bitmap.same(first, lcn + end);
                    (Some(first * cluster), count, state)
                }
            };
            out.push((at, place, (count * cluster).min(s.size - at), state));
            done += count;
        }
    }
    out
}

fn fragment<S: Read + Seek>(
    v: &mut Volume<S>,
    pass: &Pass,
    drive: &str,
    bitmap: Option<&Bitmap>,
    k: &Kept,
) -> (Value, Vec<Value>) {
    let r = &k.record;
    let (more, complete) = whole(v, r);
    let all = || std::iter::once(r).chain(&more);
    let names = all().flat_map(Attribute::names);
    let name = names.min_by_key(|n| n.namespace == 2);
    let si = |at| time(r.standard().and_then(|b| u64_at(b, at)).unwrap_or(0));
    let mut row = json!({
        "entry": r.number, "sequence": r.sequence, "offset": k.place, "sha256": k.sha256,
        "name": name.as_ref().map(|n| &n.name),
        "path": name.as_ref().map(|n| {
            pass.path(drive, (n.parent.record, n.parent.sequence), &n.name)
        }),
        "type": if r.directory { "Folder" } else { "File" },
        "created": si(0), "modified": si(8), "changed": si(16), "accessed": si(24),
    });
    let streams = if complete {
        v.join(all(), DATA)
    } else {
        Err("the attribute list cannot be read".into())
    };
    let mut parts = Vec::new();
    match streams {
        Ok(streams) => {
            let Some(main) = streams.iter().find(|s| s.name.is_empty()) else {
                return (row, parts);
            };
            row["size"] = main.size.into();
            row["sectors"] = (main.clusters() * v.cluster / v.sector).into();
            let Some(bitmap) = bitmap else {
                row["free"] = failed("$Bitmap was not read");
                row["reused"] = failed("$Bitmap was not read");
                return (row, parts);
            };
            let all = extents(main, v.cluster, bitmap);
            let sum = |reused| -> u64 {
                let of = all.iter().filter(|e| (e.3 == REUSED) == reused);
                of.map(|e| e.2).sum()
            };
            (row["free"], row["reused"]) = (sum(false).into(), sum(true).into());
            parts.extend(all.iter().map(|(at, place, length, content)| {
                json!({
                    "name": row["name"], "entry": r.number, "at": at, "place": place,
                    "length": length, "content": content,
                })
            }));
        }
        Err(why) => {
            for key in ["size", "free", "reused", "sectors"] {
                row[key] = failed(&*why);
            }
        }
    }
    (row, parts)
}

fn fragments<S: Read + Seek>(r: &mut Reading, v: &mut Volume<S>, drive: &str, limit: usize) {
    const TABLE: &str = "fragments";
    let got = Pass::new(v, limit, true, |r| !r.in_use);
    let Some(pass) = r.take(TABLE, "$MFT", got) else {
        return;
    };
    let bitmap = r.take(TABLE, "$Bitmap", Bitmap::read(v));
    let (mut rows, mut extents) = (Vec::new(), Vec::new());
    let mut cut = 0;
    for k in &pass.kept {
        let (row, more) = fragment(v, &pass, drive, bitmap.as_ref(), k);
        rows.push(row);
        if cut == 0 && extents.len() + more.len() <= limit {
            extents.extend(more);
        } else {
            cut += more.len();
        }
    }
    r.note(
        TABLE,
        "Each row is an $MFT record that is not in use. Its content was not recovered. Free clusters may have been written again since the deletion.",
    );
    if pass.found > rows.len() as u64 {
        r.row_limit(
            TABLE,
            format!(
                "The {limit} records with the newest SI MFT Changed time are shown, of {}.",
                pass.found
            ),
        );
    }
    if pass.damaged > 0 {
        r.note(
            TABLE,
            format!("{} damaged records are left out.", pass.damaged),
        );
    }
    if cut > 0 {
        r.row_limit(
            "extents",
            format!("{cut} rows of the records changed earliest are left out."),
        );
    }
    r.table(TABLE, rows);
    r.table("extents", extents);
}

pub fn deleted(scope: &str) -> Result<Value> {
    let mut r = Reading::new("deleted");
    let Some(drive) = super::drive(scope) else {
        r.unread("recycle", scope, "not a local drive");
        return r.finish();
    };
    let users = file::users(&mut r, "recycle");
    let bin = format!(r"{drive}\$Recycle.Bin");
    recycle(&mut r, Path::new(&bin), |sid| {
        let user = users.iter().find(|u| u.sid == sid)?;
        Some(user.name.clone())
    });
    if let Some((drive, mut v)) = super::volume(&mut r, "fragments", scope) {
        fragments(&mut r, &mut v, &drive, MAX_ROWS);
    }
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::volume::image::*;
    use std::fs;

    fn info(path: &str, size: u64) -> Vec<u8> {
        let mut b = 2u64.to_le_bytes().to_vec();
        b.extend(size.to_le_bytes());
        b.extend(133_000_000_000_000_000u64.to_le_bytes());
        b.extend((path.len() as u32 + 1).to_le_bytes());
        b.extend(wide(path));
        b.extend([0, 0]);
        b
    }

    #[test]
    fn the_files_of_the_bin_are_paired() {
        let dir = std::env::temp_dir().join(format!("difiro-bin-{}", std::process::id()));
        let bin = dir.join("S-1-5-21-1");
        fs::create_dir_all(bin.join("$RDIR")).unwrap();
        for (name, data) in [
            ("$RAAAAAA.txt", b"abc".to_vec()),
            ("$IAAAAAA.txt", info(r"C:\a.txt", 3)),
            ("$RBBBBBB.txt", b"abcd".to_vec()),
            ("$IBBBBBB.txt", info(r"C:\b.txt", 3)),
            ("$RC.txt", Vec::new()),
            ("$ID.txt", vec![2, 0, 0, 0, 0, 0, 0, 0, 1]),
            ("$IDIR", info(r"C:\dir", 77)),
            ("desktop.ini", Vec::new()),
        ] {
            fs::write(bin.join(name), data).unwrap();
        }
        let mut r = Reading::new("deleted");
        recycle(&mut r, &dir, |_| Some("lab".into()));
        recycle(&mut r, &dir.join("none"), |_| None);
        let mut r = Reading::new("deleted");
        recycle(&mut r, &dir, |_| Some("lab".into()));
        fs::remove_dir_all(&dir).unwrap();
        let v = r.finish().unwrap();
        let rows = v["tables"]["recycle"].as_array().unwrap();
        let text = |at: &str| -> Vec<String> {
            let all = rows.iter().map(|r| r[at].as_str().unwrap_or("-").into());
            all.collect()
        };
        assert_eq!(
            text("pairing"),
            [
                "Paired",
                "Paired, size differs",
                "Content only",
                "Metadata only, damaged metadata",
                "Paired"
            ]
        );
        assert_eq!(
            text("path"),
            [r"C:\a.txt", r"C:\b.txt", "-", "-", r"C:\dir"]
        );
        assert!(rows[0]["sha256"].as_str().unwrap().starts_with("ba7816bf"));
        assert_eq!(rows[0]["deleted"], time(133_000_000_000_000_000));
        assert_eq!(
            (&rows[4]["size"], &rows[0]["user"]),
            (&Value::Null, &json!("lab"))
        );
        assert_eq!(v["state"], "ok");
    }

    fn sample() -> Image {
        let mut i = Image::blank();
        i.file(5, 3, &[standard(10), named(5, ".")]);
        // The clusters 100 and 102 are in use.
        let mut bits = [0; 32];
        bits[12] = 0b0101_0000;
        i.file(6, 1, &[named(5, "$Bitmap"), near(DATA, "", &bits)]);
        let runs = far(DATA, "", 0, 3500, &[(Some(100), 4), (None, 2)]);
        i.file(20, 0, &[standard(30), named(5, "old.txt"), runs]);
        i.file(
            21,
            0,
            &[standard(20), named(5, "in"), near(DATA, "", b"abc")],
        );
        i.file(22, 2, &[standard(20), named(5, "dir")]);
        i.file(23, 1, &[standard(90), named(5, "live")]);
        i
    }

    fn tables(image: Image, limit: usize) -> Value {
        let mut r = Reading::new("deleted");
        fragments(&mut r, &mut image.volume(), "C:", limit);
        r.finish().unwrap()
    }

    #[test]
    fn a_deleted_record_tells_which_clusters_are_free() {
        let v = tables(sample(), 100);
        let rows = v["tables"]["fragments"].as_array().unwrap();
        let entries: Vec<_> = rows.iter().map(|r| r["entry"].as_u64().unwrap()).collect();
        assert_eq!(entries, [20, 21, 22]);
        let old = &rows[0];
        // The last cluster of the file has 428 bytes of it.
        assert_eq!(
            [&old["size"], &old["free"], &old["reused"], &old["sectors"]],
            [&json!(3500), &json!(1024 + 428), &json!(2048), &json!(8)]
        );
        assert_eq!(old["path"], r"C:\old.txt");
        assert_eq!(old["offset"], (64 + 4) * 1024);
        assert_eq!(
            (&rows[1]["free"], &rows[2]["free"]),
            (&json!(3), &Value::Null)
        );
        let parts = v["tables"]["extents"].as_array().unwrap();
        let of = parts.iter().filter(|p| p["entry"] == 20);
        let states: Vec<_> = of.map(|p| p["content"].as_str().unwrap()).collect();
        assert_eq!(states, [REUSED, FREE, REUSED, FREE]);
        assert_eq!(parts[2]["place"], 102 * 1024);
    }

    #[test]
    fn the_limit_and_a_missing_bitmap_are_told() {
        let mut i = sample();
        i.slot(6, vec![0; KB]);
        let v = tables(i, 1);
        let rows = v["tables"]["fragments"].as_array().unwrap();
        assert_eq!((rows.len(), &rows[0]["entry"]), (1, &json!(20)));
        assert_eq!(rows[0]["free"]["state"], "failed");
        assert_eq!(v["unread"][0]["source"], "$Bitmap");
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
}
