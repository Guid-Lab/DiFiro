//! DLL-09. Search complete, bounded synthetic lists without merging process observations.
use crate::{
    Plan, Result, ensure,
    modules::{Descriptor, Inspection, Module, object},
    report::escape,
};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

pub const PROFILE: &str = "library-search-sample-v1";
pub(crate) struct LibrarySearch;
const PREFIX: usize = 140;
const MAX_LISTS: usize = 8;
const MAX_ENTRIES: usize = 16;

impl Module for LibrarySearch {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "DLL search · synthetic lists",
            format: "DFLS0001",
            structure: "library_search_v1",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }

    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name),
            "A DLL list set requires a name and SHA-256 without REGF fields",
        )?;
        let min = PREFIX + 2 * (super::HEADER + super::WIDTH);
        let max = PREFIX + MAX_LISTS * super::HEADER + MAX_ENTRIES * super::WIDTH;
        ensure(
            (min..=max).contains(&p.size),
            "DLL list set size outside the profile",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.unwrap_or_default();
        ensure(raw.len() == p.size, "DLL list set size does not match")?;
        Ok(Inspection::LibrarySearch(Box::new(search(raw)?)))
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    query: String,
    comparison: String,
    lists: Vec<List>,
    total_entries: usize,
    total_hits: usize,
    summary: String,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct List(#[serde(deserialize_with = "object")] ProcessList);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProcessList {
    offset: usize,
    sha256: String,
    pid: u32,
    #[serde(deserialize_with = "Option::deserialize")]
    creation_filetime: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    creation_utc: Option<String>,
    entries: usize,
    hits: Vec<Hit>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Hit(#[serde(deserialize_with = "object")] Match);

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Match {
    offset: usize,
    name: String,
    base: String,
    size_bytes: u32,
}

fn search(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        raw.len() >= PREFIX && raw.starts_with(b"DFLS0001"),
        "Invalid DLL search header",
    )?;
    let count = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    ensure(
        (2..=MAX_LISTS).contains(&count),
        "Wrong number of DLL lists",
    )?;
    let query = crate::process_list::image_name(&raw[12..PREFIX])?;
    ensure(
        query.len() > 4 && query.to_ascii_lowercase().ends_with(".dll"),
        "A full DLL name is required",
    )?;
    let mut offset = PREFIX;
    let mut lists = Vec::with_capacity(count);
    let mut total_entries = 0;
    let mut total_hits = 0;
    let mut details = String::new();
    for index in 1..=count {
        let rest = &raw[offset..];
        ensure(
            rest.len() >= super::HEADER,
            "Header of the next DLL list missing",
        )?;
        let entries = u32::from_le_bytes(rest[8..12].try_into().unwrap()) as usize;
        ensure(
            (1..=MAX_ENTRIES - total_entries).contains(&entries),
            "DLL record count outside the profile",
        )?;
        let len = super::HEADER + entries * super::WIDTH;
        ensure(rest.len() >= len, "Truncated DLL list")?;
        let bytes = &rest[..len];
        let list = super::parse(bytes)?;
        let mut hits = Vec::new();
        for super::Record(row) in list.records {
            if row.name.eq_ignore_ascii_case(&query) {
                hits.push(Hit(Match {
                    offset: offset + row.offset,
                    name: row.name,
                    base: row.base,
                    size_bytes: row.size_bytes,
                }));
            }
        }
        total_entries += entries;
        total_hits += hits.len();
        write!(
            details,
            "\nList {index} · byte {offset} · PID {} · FILETIME {} · hits {}/{}",
            list.pid,
            list.creation_filetime.as_deref().unwrap_or("unknown"),
            hits.len(),
            entries
        )
        .unwrap();
        for Hit(hit) in &hits {
            write!(
                details,
                "\n  {} · {} · byte {}",
                hit.name, hit.base, hit.offset
            )
            .unwrap();
        }
        lists.push(List(ProcessList {
            offset,
            sha256: crate::hash(bytes),
            pid: list.pid,
            creation_filetime: list.creation_filetime,
            creation_utc: list.creation_utc,
            entries,
            hits,
        }));
        offset += len;
    }
    ensure(offset == raw.len(), "Data after the last DLL list")?;
    let summary = format!(
        "DLL search · {query} · lists {count} · hits {total_hits}/{total_entries}. Synthetic sample. Full name, letter case ignored for ASCII only. Process identity and completeness unconfirmed. Zero hits applies only to these entries.{details}"
    );
    Ok(Snapshot {
        schema: "difiro.library_search/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        query,
        comparison: "full_name_ascii_case_insensitive".into(),
        lists,
        total_entries,
        total_hits,
        summary,
    })
}

impl Snapshot {
    pub(crate) fn summary(&self) -> String {
        self.summary.clone()
    }
    pub(crate) fn html(&self) -> String {
        let mut html = format!(
            "<p>{}</p><p>source.bin · bytes from zero · query from byte 12</p>",
            escape(self.summary.lines().next().unwrap_or_default())
        );
        for (i, List(list)) in self.lists.iter().enumerate() {
            write!(html,"<p><strong>List {} · byte {} · PID {} · FILETIME {} · {}</strong><br>SHA-256 <code>{}</code> · hits {}/{}</p>",
                i+1,list.offset,list.pid,list.creation_filetime.as_deref().unwrap_or("unknown"),
                list.creation_utc.as_deref().unwrap_or("no UTC time"),list.sha256,list.hits.len(),list.entries).unwrap();
            if !list.hits.is_empty() {
                html.push_str("<table><thead><tr><th>Entry byte</th><th>DLL name</th><th>Base</th><th>Size in B</th></tr></thead><tbody>");
                for Hit(hit) in &list.hits {
                    write!(
                        html,
                        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                        hit.offset,
                        escape(&hit.name),
                        hit.base,
                        hit.size_bytes
                    )
                    .unwrap();
                }
                html.push_str("</tbody></table>");
            }
        }
        html
    }
}

#[test]
fn rejects_partial_lists_and_unbounded_counts() {
    let mut raw = vec![0; PREFIX];
    raw[..8].copy_from_slice(b"DFLS0001");
    raw[8] = MAX_LISTS as u8;
    raw[12..22].copy_from_slice(b"a\0.\0d\0l\0l\0");
    let mut list = vec![0; super::HEADER + super::WIDTH * 2];
    list[..8].copy_from_slice(b"DFLL0001");
    list[8] = 2;
    list[12] = 7;
    for (n, row) in list[super::HEADER..]
        .as_chunks_mut::<{ super::WIDTH }>()
        .0
        .iter_mut()
        .enumerate()
    {
        row[0] = (n + 1) as u8;
        row[8] = 1;
        row[12..22].copy_from_slice(b"A\0.\0D\0L\0L\0");
    }
    for _ in 0..MAX_LISTS {
        raw.extend(&list);
    }
    let result = search(&raw).unwrap();
    assert_eq!(result.total_hits, MAX_ENTRIES);
    assert_eq!(result.lists.len(), MAX_LISTS);
    for end in 0..raw.len() {
        assert!(search(&raw[..end]).is_err());
    }
    for pos in std::iter::once(8).chain((0..MAX_LISTS).map(|i| PREFIX + i * list.len() + 8)) {
        for bad in [0u32, 1, 3, 17, u32::MAX] {
            let mut changed = raw.clone();
            changed[pos..pos + 4].copy_from_slice(&bad.to_le_bytes());
            assert!(search(&changed).is_err());
        }
    }
}
