//! WEB-17. Selected evidence from an offline WebCacheV01.dat. The
//! directory is a hint, never a browser ID. Neither URLs nor download
//! headers, filenames, arbitrary catalog strings or cookie values leave
//! the reader. No log replay. See the WEB-17 format and scope notes.
use super::{
    header, logs, page,
    record::{self, ColumnDef, Field},
    tables::{self, Catalog},
};
use crate::{Result, evtx::Finding};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub const FILE: &str = "WebCacheV01.dat";
const MAX_CONTAINERS: usize = 1024;
const MAX_ENTRIES: usize = 10000;

#[derive(Clone, Debug, Serialize)]
pub struct Entry {
    pub key: String,
    pub entry_id: String,
    pub accessed_filetime: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Container {
    pub container_id: u64,
    pub kind: &'static str,
    pub directory_hint: &'static str,
    pub state: &'static str,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct WebCache {
    pub file: &'static str,
    pub size: u64,
    pub sha256: String,
    pub sha256_after: String,
    pub unchanged: bool,
    pub state: &'static str,
    pub page_size: u32,
    pub ese_version: String,
    pub addons: &'static str,
    pub containers: Vec<Container>,
}

fn number(row: &[u8], col: &ColumnDef, large: bool) -> Option<u64> {
    let Field::Value(b) = record::field(row, col, large) else {
        return None;
    };
    let n = match (col.coltyp, b.len()) {
        (15, 8) => i64::from_le_bytes(b.try_into().ok()?).try_into().ok()?,
        (4, 4) => i32::from_le_bytes(b.try_into().ok()?).try_into().ok()?,
        (14, 4) => u32::from_le_bytes(b.try_into().ok()?) as u64,
        _ => return None,
    };
    (n != 0).then_some(n)
}

fn wide(row: &[u8], col: &ColumnDef, large: bool) -> Option<String> {
    if !matches!(col.coltyp, 10 | 12) {
        return None;
    }
    let Field::Value(b) = record::field(row, col, large) else {
        return None;
    };
    if b.len() > 4096 || !b.len().is_multiple_of(2) {
        return None;
    }
    let mut s = String::from_utf16(
        &b.as_chunks::<2>()
            .0
            .iter()
            .map(|p| super::u16_at(p, 0))
            .collect::<Vec<_>>(),
    )
    .ok()?;
    if s.ends_with('\0') {
        s.pop();
    }
    (!s.chars().any(char::is_control)).then_some(s)
}

fn hint(path: &str, kind: &str) -> &'static str {
    let p = path.trim_end_matches('\\').to_ascii_lowercase();
    let edge = r"\appdata\local\packages\microsoft.microsoftedge_8wekyb3d8bbwe\ac\";
    let common = r"\appdata\local\microsoft\windows";
    // IE 11 keeps its visit container in History\History.IE5, protected mode adds Low.
    let visits = [r"\history\history.ie5", r"\history\low\history.ie5"];
    if kind == "history"
        && visits.iter().any(|tail| {
            p.strip_suffix(tail)
                .is_some_and(|base| base.ends_with(common))
        })
    {
        return "ie-wininet";
    }
    if let Some((_, tail)) = p.split_once(edge) {
        // Edge 44 also keeps visits in numbered AppContainer folders such as AC\#!001.
        let visits = tail
            .strip_prefix("#!")
            .and_then(|rest| rest.split_once('\\'))
            .filter(|(id, _)| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
            .map_or(tail, |(_, rest)| rest);
        return match kind {
            "history" if visits == r"microsoftedge\history" => "edge-legacy",
            "iedownload" if tail == r"microsoftedge\user\default\downloadhistory" => "edge-legacy",
            _ => "unknown",
        };
    }
    let Some((parent, leaf)) = p.rsplit_once('\\') else {
        return "unknown";
    };
    match (kind, leaf) {
        ("history", "history" | "inethistory") | ("iedownload", "iedownloadhistory")
            if parent.ends_with(common) =>
        {
            "ie-wininet"
        }
        _ => "unknown",
    }
}

// Read only uniquely bound tables and columns. Discard partial walks.
fn scan(
    c: &mut Catalog,
    name: &str,
    names: [&str; 3],
    mut row: impl FnMut(&[u8], [&ColumnDef; 3]),
) -> Result<bool> {
    let mut matches = c
        .objects
        .iter()
        .filter(|o| o.kind == 1 && o.name.eq_ignore_ascii_case(name));
    let Some(t) = matches.next() else {
        return Ok(false);
    };
    if matches.next().is_some()
        || c.objects
            .iter()
            .filter(|o| o.kind == 1 && o.id == t.id)
            .count()
            != 1
    {
        return Ok(false);
    }
    let defs = tables::column_defs(&c.objects, t.id);
    if defs.windows(2).any(|w| w[0].id == w[1].id) {
        return Ok(false);
    }
    let [Some(a), Some(b), Some(d)] = names.map(|n| {
        let mut cols = defs.iter().filter(|col| col.name.eq_ignore_ascii_case(n));
        let one = cols.next()?;
        cols.next().is_none().then_some(one)
    }) else {
        return Ok(false);
    };
    let numeric = |col: &ColumnDef| matches!(col.coltyp, 4 | 14 | 15);
    if !numeric(a)
        || if name == "Containers" {
            !matches!(b.coltyp, 10 | 12) || !matches!(d.coltyp, 10 | 12)
        } else {
            !numeric(b) || d.coltyp != 15
        }
    {
        return Ok(false);
    }
    let mut flags = Vec::new();
    let tree = tables::walk(
        &mut c.db,
        name,
        t.coltyp_or_fdp,
        t.id,
        &mut flags,
        &mut |data| row(data, [a, b, d]),
    )?;
    Ok(tree.complete && !super::has_anomaly(&flags))
}

fn read(c: &mut Catalog, profile: &str, cache: &mut WebCache) -> Result<()> {
    let large = cache.page_size as usize > page::SMALL_MAX;
    let mut index = BTreeMap::new();
    let mut bad = false;
    let whole = scan(
        c,
        "Containers",
        ["ContainerId", "Name", "Directory"],
        |row, [id, name, dir]| {
            let (Some(id), Some(name)) = (number(row, id, large), wide(row, name, large)) else {
                bad = true;
                return;
            };
            let kind = match name.to_ascii_lowercase().as_str() {
                "history" => "history",
                "iedownload" => "iedownload",
                _ => "other",
            };
            let product = if kind == "other" {
                "unknown"
            } else {
                wide(row, dir, large).map_or("unknown", |d| hint(&d, kind))
            };
            if index.len() >= MAX_CONTAINERS || index.insert(id, (kind, product)).is_some() {
                bad = true
            }
        },
    )?;
    if !whole || bad {
        cache.state = "invalid_containers";
        return Ok(());
    }
    let mut remaining = MAX_ENTRIES;
    for (id, (kind, product)) in index {
        if kind == "other" {
            continue;
        }
        let mut group = Container {
            container_id: id,
            kind,
            directory_hint: product,
            state: "read",
            entries: Vec::new(),
        };
        let mut ids = BTreeSet::new();
        let table = format!("Container_{id}");
        let mut invalid = false;
        let mut over = false;
        let whole = scan(
            c,
            &table,
            ["EntryId", "ContainerId", "AccessedTime"],
            |row, [entry, owner, time]| {
                if group.entries.len() >= remaining {
                    over = true;
                    return;
                }
                let (Some(e), Some(t)) = (number(row, entry, large), number(row, time, large))
                else {
                    invalid = true;
                    return;
                };
                if number(row, owner, large) != Some(id) || !ids.insert(e) {
                    invalid = true;
                    return;
                }
                group.entries.push(Entry {
                    key: format!("{profile}/webcache/{table}/{e}"),
                    entry_id: e.to_string(),
                    accessed_filetime: t.to_string(),
                });
            },
        )?;
        if !whole || invalid || over {
            group.entries.clear();
            group.state = if over {
                "limit"
            } else if !whole {
                "unreadable_table"
            } else {
                "invalid_entries"
            };
        }
        remaining -= group.entries.len();
        cache.containers.push(group);
    }
    cache.state = if cache
        .containers
        .iter()
        .any(|g| g.state != "read" || g.directory_hint == "unknown")
        || ["history", "iedownload"]
            .iter()
            .any(|k| !cache.containers.iter().any(|g| g.kind == *k))
    {
        "partial"
    } else {
        "metadata_only"
    };
    Ok(())
}

pub(crate) fn inspect(path: &Path, profile: &str, findings: &mut Vec<Finding>) -> Result<WebCache> {
    let (sha256, size, head) = logs::hash_file(path, 2 * header::PAGE_MAX)?;
    let h = header::parse(&head);
    let mut cache = WebCache {
        file: FILE,
        sha256,
        size,
        state: "invalid_header",
        page_size: h.page_size,
        ese_version: h.format_version.clone(),
        addons: "not_assessed",
        ..Default::default()
    };
    if h.state_read == "ok" && h.page_size != 0 && size.is_multiple_of(h.page_size as u64) {
        let ps = h.page_size as usize;
        let mut flags = Vec::new();
        let shadow = header::shadow(&head, head.get(ps..).unwrap_or_default(), ps, &mut flags);
        if shadow.identical && shadow.checksum_ok {
            cache.state = "needs_logs";
            if h.state_code == 3 {
                let mut c = tables::read_catalog(path, &h, size, &mut flags)?;
                cache.state = "invalid_catalog";
                if c.tree.complete && !super::has_anomaly(&flags) {
                    read(&mut c, profile, &mut cache)?
                }
            }
        }
    }
    let (after, len, _) = logs::hash_file(path, 0)?;
    cache.unchanged = len == size && after == cache.sha256;
    cache.sha256_after = after;
    if !cache.unchanged {
        cache.state = "source_changed";
        cache.containers.clear();
    }
    if cache.state != "metadata_only" {
        findings.push(Finding::anomaly(
            "webcache_incomplete",
            format!(
                "WebCacheV01.dat · state {}. History and download metadata were not fully read.",
                cache.state
            ),
        ));
    }
    findings.push(Finding::info("webcache_scope","The folder is a clue. History may include local files and other WinINet programs. A download entry does not confirm completion. Add-ons and browser version are not assessed.".into()));
    Ok(cache)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ese::{
            record::build::record,
            sample::PAGE,
            tables::build::{catalog_row, file, leaf},
        },
        evtx::sample::dir,
        web::profile::{classify, tests::folder},
    };
    use std::fs;

    fn bytes(n: u64) -> (Vec<u8>, bool) {
        (n.to_le_bytes().to_vec(), false)
    }
    fn text(s: &str) -> Option<Vec<u8>> {
        Some(s.encode_utf16().flat_map(u16::to_le_bytes).collect())
    }
    fn fixture(edge: bool, duplicate: bool, wrong: bool) -> Vec<u8> {
        let mut cat = Vec::new();
        let mut pages = vec![Vec::new(); 8];
        let mut index = Vec::new();
        let base = if edge {
            r"C:\Users\lab\AppData\Local\Packages\Microsoft.MicrosoftEdge_8wekyb3d8bbwe\AC\MicrosoftEdge"
        } else {
            r"C:\Users\lab\AppData\Local\Microsoft\Windows"
        };
        for (page, id, table, cols) in [
            (
                5,
                10,
                "Containers",
                [
                    (1, 15, "ContainerId"),
                    (128, 10, "Name"),
                    (129, 10, "Directory"),
                    (130, 10, "Other"),
                ],
            ),
            (
                6,
                11,
                "Container_37",
                [
                    (1, 15, "EntryId"),
                    (2, 15, "ContainerId"),
                    (3, 15, "AccessedTime"),
                    (128, 10, "Url"),
                ],
            ),
            (
                7,
                12,
                "Container_51",
                [
                    (1, 15, "EntryId"),
                    (2, 15, "ContainerId"),
                    (3, 15, "AccessedTime"),
                    (128, 10, "ResponseHeaders"),
                ],
            ),
        ] {
            cat.push((catalog_row(id, 1, id, page, 0, table.as_bytes()), 0));
            for (fid, typ, n) in cols {
                cat.push((
                    catalog_row(
                        id,
                        2,
                        fid,
                        typ,
                        if typ == 15 { 8 } else { 255 },
                        n.as_bytes(),
                    ),
                    0,
                ))
            }
        }
        for (id, name, leaf_name, page) in [
            (37, "History", "History", 6),
            (
                51,
                "iedownload",
                if edge {
                    r"User\Default\DownloadHistory"
                } else {
                    "IEDownloadHistory"
                },
                7,
            ),
        ] {
            index.push((
                record(
                    &[bytes(id)],
                    &[
                        text(name),
                        text(&format!("{base}\\{leaf_name}\\")),
                        text("LAB-OMIT"),
                    ],
                    &[],
                ),
                0,
            ));
            let owner = if wrong && id == 37 { 51 } else { id };
            let entry = record(
                &[bytes(7), bytes(owner), bytes(134421238500000001)],
                &[text("LAB-OMIT")],
                &[],
            );
            pages[page] = leaf(page as u32, page as u32 + 5, true, &[(entry, 0)]);
        }
        if duplicate {
            index.push(index[0].clone());
        }
        index.push((record(&[bytes(80)], &[text("Cookies"), None, None], &[]), 0));
        pages[4] = leaf(4, 2, true, &cat);
        pages[5] = leaf(5, 10, true, &index);
        file(&pages)
    }

    #[test]
    fn legacy_sources_separate_and_redacted() {
        let d = dir("web17");
        let a = folder(&d, "a");
        let b = folder(&d, "b");
        let e = folder(&d, "Microsoft/Edge/User Data/Default");
        fs::write(a.join(FILE), fixture(false, false, false)).unwrap();
        fs::write(b.join(FILE), fixture(true, false, false)).unwrap();
        fs::write(
            e.join("History"),
            crate::web::visits::tests::profile_a().bytes(),
        )
        .unwrap();
        let paths = [a, b, e];
        let r = classify(&paths).unwrap();
        assert_eq!(r.state, "ok", "{r:?}");
        for (p, hint) in r.profiles.iter().zip(["ie-wininet", "edge-legacy"]) {
            let wc = p.webcache.as_ref().unwrap();
            assert!(wc.unchanged);
            assert_eq!(wc.containers.len(), 2);
            for (g, (id, kind)) in wc
                .containers
                .iter()
                .zip([(37, "history"), (51, "iedownload")])
            {
                assert_eq!((g.container_id, g.kind, g.directory_hint), (id, kind, hint));
                assert_eq!(
                    g.entries[0].key,
                    format!("{}/webcache/Container_{id}/7", p.id)
                );
                assert_eq!(g.entries[0].accessed_filetime, "134421238500000001");
            }
        }
        let ac = r"C:\Users\lab\AppData\Local\Packages\Microsoft.MicrosoftEdge_8wekyb3d8bbwe\AC";
        for (tail, kind, expected) in [
            (r"MicrosoftEdge\History\", "history", "edge-legacy"),
            (r"#!001\MicrosoftEdge\History\", "history", "edge-legacy"),
            (r"#!121\MicrosoftEdge\History\", "history", "edge-legacy"),
            (
                r"MicrosoftEdge\User\Default\DownloadHistory\",
                "iedownload",
                "edge-legacy",
            ),
            (r"MicrosoftEdge\History\", "iedownload", "unknown"),
            (r"MicrosoftEdge\User\Default\History\", "history", "unknown"),
            (
                r"#!001\MicrosoftEdge\User\Default\DownloadHistory\",
                "iedownload",
                "unknown",
            ),
            (r"#!\MicrosoftEdge\History\", "history", "unknown"),
            (r"#!0x1\MicrosoftEdge\History\", "history", "unknown"),
            (r"#!001\#!002\MicrosoftEdge\History\", "history", "unknown"),
            (r"MicrosoftEdge\History\Other\", "history", "unknown"),
        ] {
            assert_eq!(hint(&format!("{ac}\\{tail}"), kind), expected, "{tail}");
        }
        let other = ac.replace("_8wekyb3d8bbwe", "_other");
        assert_eq!(
            hint(&format!(r"{other}\MicrosoftEdge\History\"), "history"),
            "unknown"
        );
        assert_eq!(r.profiles[2].browser, "edge");
        assert!(r.profiles[2].webcache.is_none());
        let html = d.0.join("report.html");
        let (sum, _) = r.report(&html, None).unwrap();
        let page = fs::read_to_string(&html).unwrap();
        assert!(page.contains("edge-legacy") && !page.contains("LAB-OMIT"));
        fs::write(paths[0].join(FILE), fixture(false, false, true)).unwrap();
        assert!(classify(&paths).unwrap().report(&html, Some(&sum)).is_err());
    }

    #[test]
    fn ambiguous_directory_and_mixed_family() {
        let d = dir("web17mixed");
        let p = folder(&d, "Microsoft/Edge/User Data/Default");
        let mut data = fixture(true, false, false);
        let page = &mut data[6 * PAGE..7 * PAGE];
        let needle = text("DownloadHistory").unwrap();
        let pos = page
            .windows(needle.len())
            .position(|v| v == needle)
            .unwrap();
        page[pos] = b'X';
        super::page::build::seal(page, 5);
        fs::write(p.join(FILE), data).unwrap();
        fs::write(
            p.join("History"),
            crate::web::visits::tests::profile_a().bytes(),
        )
        .unwrap();
        let r = classify(&[p]).unwrap();
        let one = &r.profiles[0];
        assert_eq!(r.state, "anomalies");
        assert_eq!(one.family, "mixed");
        let wc = one.webcache.as_ref().unwrap();
        assert_eq!(wc.state, "partial");
        assert_eq!(wc.containers[0].directory_hint, "edge-legacy");
        assert_eq!(wc.containers[1].directory_hint, "unknown");
    }

    #[test]
    fn broken_links_and_pages() {
        let d = dir("web17bad");
        let mut corrupted = fixture(true, false, false);
        corrupted[7 * PAGE + 111] ^= 1;
        for (data, state) in [
            (vec![1, 2], "invalid_header"),
            (fixture(false, true, false), "invalid_containers"),
            (fixture(false, false, true), "partial"),
            (corrupted, "partial"),
        ] {
            fs::write(d.0.join(FILE), data).unwrap();
            let r = classify(std::slice::from_ref(&d.0)).unwrap();
            assert_eq!(r.state, "anomalies");
            let wc = r.profiles[0].webcache.as_ref().unwrap();
            assert_eq!(wc.state, state);
            if state == "partial" {
                assert!(wc.containers[0].entries.is_empty());
                assert_eq!(wc.containers[1].entries.len(), 1);
            } else {
                assert!(wc.containers.is_empty())
            }
        }
        assert_eq!(
            hint(
                r"C:\AppData\Local\Microsoft\Windows\IEDownloadHistory",
                "history"
            ),
            "unknown"
        );
        assert_eq!(
            hint(r"C:\AppData\Local\NotMicrosoft\Windows\History", "history"),
            "unknown"
        );
    }

    #[test]
    fn real_ie_history_folder() {
        let base = r"C:\Users\labtest\AppData\Local\Microsoft\Windows";
        for (tail, kind, expected) in [
            (r"History\History.IE5\", "history", "ie-wininet"),
            (r"History\Low\History.IE5\", "history", "ie-wininet"),
            (r"IEDownloadHistory\", "iedownload", "ie-wininet"),
            (r"History\History.IE5\", "iedownload", "unknown"),
            (r"History.IE5\", "history", "unknown"),
            (
                r"History\History.IE5\MSHist012026122220261223\",
                "history",
                "unknown",
            ),
            (r"Other\History\History.IE5\", "history", "unknown"),
        ] {
            assert_eq!(hint(&format!(r"{base}\{tail}"), kind), expected, "{tail}");
        }
    }
}
