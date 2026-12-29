//! UI-27. Records of the Master File Table with both sets of times.
//! https://flatcap.github.io/linux-ntfs/ntfs/concepts/file_record.html
use super::scan::{Kept, Pass, whole};
use crate::Result;
use crate::grid::Missing;
use crate::grid::spec::{self, Spec};
use crate::live::page::{Tab, tab};
use crate::live::reading::{MAX_ROWS, Reading, time};
use crate::live::volume::{Attribute, DATA, Volume, u32_at, u64_at};
use serde_json::{Value, json};
use std::io::{Read, Seek};

const TICKS: u64 = 10_000_000;
/// Values of a damaged record.
const VALUES: [&str; 20] = [
    "name",
    "in_use",
    "size",
    "si_created",
    "fn_created",
    "streams",
    "sequence",
    "parent",
    "path",
    "si_modified",
    "si_changed",
    "si_accessed",
    "fn_modified",
    "fn_changed",
    "fn_accessed",
    "allocated",
    "name_type",
    "fragmented",
    "security",
    "attributes",
];

pub const MFT: &[Tab] = &[
    tab(Spec {
        id: "records",
        title: "Records",
        rows: "/tables/records",
        key: &["/entry"],
        fields: &[
            spec::text("Name", 162, "/name"),
            spec::number("Entry", 76, "/entry"),
            spec::yes("In Use", 80, "/in_use"),
            spec::size("Size", 98, "/size").or(Missing::NotApplicable),
            spec::utc("SI Created", "/si_created"),
            spec::utc("FN Created", "/fn_created"),
            spec::number("Streams", 72, "/streams"),
            spec::number("Sequence", 80, "/sequence").hidden(),
            spec::number("Parent Entry", 96, "/parent").hidden(),
            spec::text("Full Path", 360, "/path").hidden(),
            spec::utc("SI Modified", "/si_modified").hidden(),
            spec::utc("SI MFT Changed", "/si_changed").hidden(),
            spec::utc("SI Accessed", "/si_accessed").hidden(),
            spec::utc("FN Modified", "/fn_modified").hidden(),
            spec::utc("FN MFT Changed", "/fn_changed").hidden(),
            spec::utc("FN Accessed", "/fn_accessed").hidden(),
            spec::size("Allocated Size", 110, "/allocated")
                .or(Missing::NotApplicable)
                .hidden(),
            spec::text("Name Type", 100, "/name_type").hidden(),
            spec::yes("Fragmented", 90, "/fragmented")
                .or(Missing::NotApplicable)
                .hidden(),
            spec::number("Security ID", 90, "/security").hidden(),
        ],
        sort: Some("Entry"),
    }),
    tab(Spec {
        id: "fragments",
        title: "Streams and fragments",
        rows: "/tables/fragments",
        key: &["/entry", "/stream", "/vcn"],
        fields: &[
            spec::text("Name", 200, "/name"),
            spec::number("Entry", 76, "/entry"),
            spec::text("Stream", 150, "/stream"),
            spec::size("Size", 90, "/size"),
            spec::number("VCN", 70, "/vcn").or(Missing::NotApplicable),
            spec::number("LCN", 100, "/lcn").or(Missing::NotApplicable),
            spec::number("Clusters", 80, "/clusters"),
        ],
        sort: Some("Entry"),
    }),
];

/// "45 days 8:24:38" between two times.
fn span(ticks: u64) -> String {
    let s = ticks / TICKS;
    let clock = format!("{}:{:02}:{:02}", s / 3600 % 24, s / 60 % 60, s % 60);
    match s / 86_400 {
        0 if s == 0 => "less than a second".into(),
        0 => clock,
        1 => format!("1 day {clock}"),
        d => format!("{d} days {clock}"),
    }
}

/// How the time of $STANDARD_INFORMATION differs from the one of $FILE_NAME.
fn difference(si: u64, name: u64) -> Option<String> {
    let way = match si.cmp(&name) {
        _ if si == 0 || name == 0 => return None,
        std::cmp::Ordering::Equal => return None,
        std::cmp::Ordering::Less => "earlier",
        std::cmp::Ordering::Greater => "later",
    };
    Some(format!(
        "$STANDARD_INFORMATION is {way} by {}",
        span(si.abs_diff(name))
    ))
}

/// The row of a record and the rows of its streams.
fn rows<S: Read + Seek>(
    v: &mut Volume<S>,
    pass: &Pass,
    drive: &str,
    k: &Kept,
) -> (Value, Vec<Value>) {
    let r = &k.record;
    let (more, complete) = whole(v, r);
    let all = || std::iter::once(r).chain(&more);
    let names = all().flat_map(Attribute::names);
    let name = names.min_by_key(|n| n.namespace == 2);
    let si = |at| r.standard().and_then(|b| u64_at(b, at)).unwrap_or(0);
    let of = |n: Option<&crate::raw::FileName>| {
        n.map_or([0; 4], |n| {
            [&n.created, &n.modified, &n.mft_changed, &n.accessed]
                .map(|t| t.raw.parse().unwrap_or(0))
        })
    };
    let (si, file) = ([si(0), si(8), si(16), si(24)], of(name.as_ref()));
    let mut row = json!({
        "entry": r.number, "sequence": r.sequence, "in_use": r.in_use,
        "name": name.as_ref().map(|n| &n.name),
        "name_type": name.as_ref().map(|n| n.namespace_label),
        "parent": name.as_ref().map(|n| n.parent.record),
        "path": name.as_ref().map(|n| {
            pass.path(drive, (n.parent.record, n.parent.sequence), &n.name)
        }),
        "si_created": time(si[0]), "si_modified": time(si[1]),
        "si_changed": time(si[2]), "si_accessed": time(si[3]),
        "fn_created": time(file[0]), "fn_modified": time(file[1]),
        "fn_changed": time(file[2]), "fn_accessed": time(file[3]),
        "security": r.standard().and_then(|b| u32_at(b, 52)),
    });
    let mut details = vec![
        json!({"name": "Volume Offset", "value": k.place}),
        json!({"name": "Record Use", "value": format!("{} of {} bytes", r.size(), v.record)}),
    ];
    let kinds = ["Created", "Modified", "MFT Changed", "Accessed"];
    for (n, kind) in kinds.iter().enumerate() {
        if let Some(text) = difference(si[n], file[n]) {
            details.push(json!({"name": format!("{kind} Difference"), "value": text}));
        }
    }
    row["details"] = details.into();
    let streams = if complete {
        v.join(all(), DATA)
    } else {
        Err("the attribute list cannot be read".into())
    };
    let mut fragments = Vec::new();
    match streams {
        Ok(streams) => {
            row["streams"] = streams.len().into();
            if let Some(main) = streams.iter().find(|s| s.name.is_empty()) {
                row["size"] = main.size.into();
                row["allocated"] = (main.clusters() * v.cluster).into();
                row["fragmented"] = (main.fragments() > 1).into();
            }
            for s in &streams {
                let stream = if s.name.is_empty() { "$DATA" } else { &s.name };
                let line = |vcn, lcn, clusters: u64| {
                    json!({
                        "name": row["name"], "entry": r.number, "stream": stream,
                        "size": s.size, "vcn": vcn, "lcn": lcn, "clusters": clusters,
                    })
                };
                if s.runs.is_empty() {
                    fragments.push(line(None, None, 0));
                }
                let runs = s.runs.iter();
                fragments.extend(runs.map(|r| line(Some(r.vcn), r.lcn, r.clusters)));
            }
        }
        Err(why) => {
            for key in ["streams", "size", "allocated", "fragmented"] {
                row[key] = failed(&why);
            }
        }
    }
    (row, fragments)
}

fn failed(why: &str) -> Value {
    json!({"state": "failed", "error": why})
}

fn read<S: Read + Seek>(r: &mut Reading, v: &mut Volume<S>, drive: &str, limit: usize) {
    const TABLE: &str = "records";
    let Some(pass) = r.take(TABLE, "$MFT", Pass::new(v, limit, false, |_| true)) else {
        return;
    };
    let mut records = Vec::new();
    let mut fragments = Vec::new();
    let mut cut = 0;
    for k in &pass.kept {
        let (row, more) = rows(v, &pass, drive, k);
        records.push(row);
        if cut == 0 && fragments.len() + more.len() <= limit {
            fragments.extend(more);
        } else {
            cut += more.len();
        }
    }
    let room = limit - records.len();
    records.extend(pass.broken.iter().take(room).map(|&(number, place)| {
        let mut row = json!({"entry": number, "details": [
            {"name": "Volume Offset", "value": place}
        ]});
        for key in VALUES {
            row[key] = failed("damaged record");
        }
        row
    }));
    if pass.found > pass.kept.len() as u64 {
        r.row_limit(
            TABLE,
            format!(
                "The {limit} records with the newest SI MFT Changed time are shown, of {}.",
                pass.found
            ),
        );
    }
    if pass.damaged > 0 {
        r.note(TABLE, format!("{} records are damaged.", pass.damaged));
    }
    if pass.parts > 0 {
        r.note(
            TABLE,
            format!(
                "{} further records hold only attributes of other records and have no row.",
                pass.parts
            ),
        );
    }
    if cut > 0 {
        r.row_limit(
            "fragments",
            format!("{cut} rows of the records changed earliest are left out."),
        );
    }
    r.note(
        "fragments",
        "A row without an LCN is stored in the record itself or is a hole of a sparse file.",
    );
    r.table(TABLE, records);
    r.table("fragments", fragments);
}

pub fn mft(scope: &str) -> Result<Value> {
    let mut r = Reading::new("mft");
    if let Some((drive, mut v)) = super::volume(&mut r, "records", scope) {
        read(&mut r, &mut v, &drive, MAX_ROWS);
    }
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::volume::image::*;

    fn sample() -> Image {
        let mut i = Image::blank();
        i.file(5, 3, &[standard(10), named(5, ".")]);
        i.file(20, 3, &[standard(20), named(5, "Docs")]);
        let runs = [(Some(100), 1), (None, 1), (Some(110), 1)];
        i.file(
            21,
            1,
            &[
                standard(864_000_000_000 + 40),
                named(20, "a.txt"),
                far(DATA, "", 0, 3000, &runs),
                near(DATA, "Zone.Identifier", b"zone"),
            ],
        );
        // The folder of this file has gone, its record has a newer sequence.
        i.file(
            22,
            0,
            &[standard(30), named(23, "b.tmp"), near(DATA, "", b"x")],
        );
        let mut broken = record(1, 0, &[named(20, "c")]);
        broken[510] = 99;
        i.slot(24, broken);
        i
    }

    fn tables(image: Image, limit: usize) -> Value {
        let mut r = Reading::new("mft");
        read(&mut r, &mut image.volume(), "D:", limit);
        r.finish().unwrap()
    }

    #[test]
    fn records_have_paths_times_and_streams() {
        let v = tables(sample(), 100);
        let rows = v["tables"]["records"].as_array().unwrap();
        let row = |n: u64| rows.iter().find(|r| r["entry"] == n).unwrap();
        let a = row(21);
        assert_eq!(a["path"], r"D:\Docs\a.txt");
        assert_eq!(
            [&a["size"], &a["allocated"], &a["streams"], &a["fragmented"]],
            [&json!(3000), &json!(2048), &json!(2), &json!(true)]
        );
        assert!(a["details"].to_string().contains("later by 1 day 0:00:00"));
        assert_eq!(row(20)["size"], Value::Null);
        assert_eq!(row(22)["path"], r"[entry 23-3]\b.tmp");
        assert_eq!(row(22)["in_use"], false);
        assert_eq!(row(24)["name"]["state"], "failed");
        // $MFT itself has its second part in another record.
        assert_eq!(row(0)["size"], 32 * 1024);
        assert!(v["notes"].to_string().contains("1 further records"));
        let parts = v["tables"]["fragments"].as_array().unwrap();
        assert_eq!(parts.iter().filter(|p| p["entry"] == 21).count(), 4);
    }

    #[test]
    fn the_records_changed_last_are_kept() {
        let v = tables(sample(), 2);
        let rows = v["tables"]["records"].as_array().unwrap();
        let numbers: Vec<_> = rows.iter().map(|r| r["entry"].as_u64().unwrap()).collect();
        assert_eq!(numbers, [21, 22]);
        assert_eq!(v["state"], "partial");
        assert!(
            v["unread"]
                .as_array()
                .unwrap()
                .iter()
                .any(|u| u["source"] == "Row limit")
        );
        assert!(v["unread"].to_string().contains("of 5."));
        assert!(v["unread"].to_string().contains("left out"));
    }
}
