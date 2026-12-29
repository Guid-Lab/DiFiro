//! UI-15. Table views of a checked session. No source is read again:
//! the rows are the records that review already bound to their source files.
use super::{Session, provenance::parent};
use crate::view::{
    ABSENT, AUTOSTART, CATALOG, CATEGORIES, CONNECTION_COLUMNS, CONNECTIONS, Catalog, Category,
    Connection, FILES, LIBRARIES, Member, OTHER, Origin, PROCESS_COLUMNS, PROCESSES, REGISTRY, Row,
    SCHEMA, SERVICES, SYSTEM, Source, TIME, Table,
};
use crate::{
    Result, clock, cpu_groups, edition, ensure, hash, hotfixes, ip_owner, ip_pair, library_base,
    library_binding, library_files, library_list, library_search, library_signature,
    library_version, library_visibility, library_x64, modules, offset, os_version, pid_reuse,
    process_counts, process_cpu, process_list, process_memory, process_observation,
    process_reference, run_list, service_list, storage, system_info, table_retry, tcp4_list,
    tcp6_list, timeline, timezone, udp4_list, udp6_list, uptime, volumes,
};
use std::path::Path;

/// The export lies beside the session, like a report, and never inside it.
pub(crate) fn target(dir: &Path, path: &Path) -> Result<()> {
    storage::local(path)?;
    let named = path
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|s| crate::label(s) && !s.contains(['\\', ':']));
    ensure(named, "Disallowed export name")?;
    ensure(
        dir.file_name().is_some()
            && storage::canonical(parent(path))? == storage::canonical(parent(dir))?
            && path.extension().is_some_and(|e| e == "tsv"),
        "An export next to the session with the .tsv extension is required",
    )
}

/// Never overwrites. Returns the SHA-256 of the written file.
pub(crate) fn save(dir: &Path, path: &Path, table: &Table) -> Result<String> {
    target(dir, path)?;
    let data = table.tsv();
    storage::write_new(path, data.as_bytes())?;
    storage::sync_dir(parent(path))?;
    Ok(hash(data.as_bytes()))
}

// Whole seconds are enough for a header. The exact value stays in the index.
fn started(unix_ns: u128) -> String {
    const EPOCH_TICKS: u128 = 116_444_736_000_000_000;
    u64::try_from(unix_ns / 100 + EPOCH_TICKS)
        .ok()
        .and_then(|ticks| crate::clock::utc(ticks / 10_000_000 * 10_000_000).ok())
        .map_or_else(
            || ABSENT.into(),
            |t| t.replace(".0000000Z", "").replace('T', " "),
        )
}

// Every profile that promises a TCP or UDP table.
const NETWORK: [&str; 9] = [
    tcp4_list::PROFILE,
    tcp4_list::MIB,
    tcp4_list::LIVE,
    tcp6_list::PROFILE,
    tcp6_list::LIVE,
    udp4_list::PROFILE,
    udp4_list::LIVE,
    udp6_list::PROFILE,
    udp6_list::LIVE,
];

/// UI-18. The category of a profile. Every profile of this version has one,
/// so `OTHER` only holds an item that no category claims.
pub(crate) fn category(profile: &str) -> &'static str {
    match profile {
        tcp4_list::PROFILE
        | tcp4_list::MIB
        | tcp4_list::LIVE
        | tcp6_list::PROFILE
        | tcp6_list::LIVE
        | udp4_list::PROFILE
        | udp4_list::LIVE
        | udp6_list::PROFILE
        | udp6_list::LIVE
        | ip_pair::PROFILE
        | ip_owner::PROFILE
        | table_retry::PROFILE => CONNECTIONS,
        process_list::PROFILE
        | process_list::TIMED
        | process_list::SNAPSHOT
        | process_list::CREATION
        | pid_reuse::PROFILE
        | process_observation::PROFILE
        | process_counts::PROFILE
        | process_cpu::PROFILE
        | process_memory::PROFILE
        | process_reference::PROFILE => PROCESSES,
        library_list::PROFILE
        | library_base::PROFILE
        | library_binding::PROFILE
        | library_files::PROFILE
        | library_search::PROFILE
        | library_signature::PROFILE
        | library_version::PROFILE
        | library_visibility::PROFILE
        | library_x64::PROFILE => LIBRARIES,
        service_list::PROFILE
        | service_list::UNICODE
        | service_list::PAGED
        | service_list::STATE
        | service_list::START
        | service_list::TEXT
        | service_list::GRAPH
        | service_list::LINK => SERVICES,
        system_info::PROFILE
        | system_info::LIVE
        | os_version::PROFILE
        | os_version::LIVE
        | edition::PROFILE
        | cpu_groups::PROFILE
        | volumes::PROFILE
        | hotfixes::PROFILE => SYSTEM,
        clock::PROFILE
        | clock::LIVE
        | timezone::PROFILE
        | timezone::LIVE
        | uptime::PROFILE
        | timeline::PROFILE
        | offset::PROFILE => TIME,
        run_list::PROFILE
        | run_list::KEYS
        | run_list::VIEWS
        | run_list::MACHINE
        | run_list::PROFILES
        | run_list::MACHINE_FULL
        | run_list::PROFILES_FULL
        | run_list::STARTUP
        | run_list::TASKS
        | run_list::SERVICES
        | run_list::SHELLEX
        | run_list::PUBLISHER => AUTOSTART,
        modules::RAW => FILES,
        modules::EMPTY | modules::SINGLE => REGISTRY,
        _ => OTHER,
    }
}

impl Session {
    /// UI-18. Categories of the checked index in the fixed order of the
    /// viewer. Every item is placed once, an empty category says so.
    pub fn catalog(&self) -> Catalog {
        let mut categories: Vec<Category> = CATEGORIES
            .iter()
            .map(|&(id, title, view, planned)| Category::new(id, title, view, planned))
            .collect();
        categories.push(Category::new(OTHER, "Other session elements", false, false));
        for row in &self.index.items {
            let id = category(&row.profile);
            if let Some(c) = categories.iter_mut().find(|c| c.id == id) {
                c.items.push(Member {
                    item: row.folder.clone(),
                    id: row.id.clone(),
                    profile: row.profile.clone(),
                });
            }
        }
        // The fallback is listed only when it holds an item.
        categories.retain(|c| c.id != OTHER || !c.items.is_empty());
        categories.iter_mut().for_each(Category::settle);
        Catalog {
            schema: CATALOG,
            session: self.origin(),
            items: self.index.items.len(),
            categories,
        }
    }

    /// Where and when the session was collected, from its checked index.
    pub(crate) fn origin(&self) -> Origin {
        Origin {
            case_id: self.index.case_id.clone(),
            session: self.index.session.clone(),
            version: self.index.version.clone(),
            started_utc: started(self.index.started_unix_ns),
            rights: self.index.rights.map_or(ABSENT, |r| r.detail()),
        }
    }

    /// Revisions up to `SWAPPED_SCOPES` stored scope IDs with swapped bytes.
    fn scoped(&self, mut rows: Vec<Connection>) -> Vec<Connection> {
        let old = crate::lab_revision(&self.index.version)
            .is_ok_and(|v| v <= crate::modules::SWAPPED_SCOPES);
        for r in rows.iter_mut().filter(|_| old) {
            r.local_scope = r.local_scope.swap_bytes();
            r.remote_scope = r.remote_scope.swap_bytes();
        }
        rows
    }

    /// UI-25. A category of the session in the table model of the live view.
    /// An item of this category that review could not read is named.
    pub fn grid(&self, id: &str) -> Option<crate::grid::Grid> {
        use crate::grid::{self, session};
        let (list, promised): (&str, &[&str]) = match id {
            "connections" => ("connections", &NETWORK),
            "processes" => ("processes", &LISTS),
            "modules" => ("modules", &[library_list::PROFILE]),
            "services" => ("services", &SERVICE_LISTS),
            _ => return None,
        };
        let value = |v: serde_json::Result<serde_json::Value>| v.unwrap_or_default();
        let (mut rows, mut unread) = (Vec::new(), Vec::new());
        let mut report = serde_json::json!({});
        for (row, obs) in self.index.items.iter().zip(&self.observations) {
            if !promised.contains(&row.profile.as_str()) {
                continue;
            }
            let Some(file) = row.files.iter().find(|f| f.name == "source.bin") else {
                unread.push(row.folder.clone());
                continue;
            };
            let from = session::Origin {
                item: &row.folder,
                profile: &row.profile,
                file: &file.name,
                sha256: &file.sha256,
            };
            let found = match id {
                "connections" => None
                    .or_else(|| obs.tcp4_list.as_ref().map(|s| s.rows()))
                    .or_else(|| obs.tcp6_list.as_ref().map(|s| self.scoped(s.rows())))
                    .or_else(|| obs.udp4_list.as_ref().map(|s| s.rows()))
                    .or_else(|| obs.udp6_list.as_ref().map(|s| self.scoped(s.rows())))
                    .map(|mut all| {
                        all.sort_by_key(|r| r.offset);
                        let all = all.into_iter();
                        all.map(|r| session::connection(r, &from)).collect()
                    }),
                "processes" => obs
                    .process_list
                    .as_ref()
                    .map(|s| session::processes(&value(serde_json::to_value(s)), &from)),
                "modules" => obs.library_list.as_ref().map(|s| {
                    let s = value(serde_json::to_value(s));
                    report["pid"] = s["pid"].clone();
                    report["started_filetime"] = s["creation_filetime"].clone();
                    session::modules(&s, &from)
                }),
                _ => obs
                    .service_list
                    .as_ref()
                    .map(|s| session::services(&value(serde_json::to_value(s)), &from)),
            };
            match found {
                Some(all) => rows.extend(all),
                None => unread.push(row.folder.clone()),
            }
        }
        report[list] = rows.into();
        let source = grid::Source::Session {
            case_id: self.index.case_id.clone(),
            session: self.index.session.clone(),
            collected_utc: started(self.index.started_unix_ns),
        };
        let claimed = |r: &super::Row| promised.contains(&r.profile.as_str());
        let mut grid = grid::catalog::grid(id, &report, source)?;
        if !self.index.items.iter().any(claimed) {
            grid.empty = grid::Missing::NotCollected;
        }
        grid.unread.extend(unread);
        Some(grid)
    }

    /// Connections of all TCP and UDP tables, in item order, then byte order.
    /// A planned table that review could not read is named, never skipped.
    pub fn connections(&self) -> Table {
        let mut table = Table {
            schema: SCHEMA,
            id: CONNECTIONS,
            title: "Connections",
            session: self.origin(),
            columns: CONNECTION_COLUMNS.to_vec(),
            rows: Vec::new(),
            sources: Vec::new(),
            total: 0,
            unread: Vec::new(),
            remarks: Vec::new(),
        };
        for (row, obs) in self.index.items.iter().zip(&self.observations) {
            let found: Option<(Vec<Connection>, &'static str)> = if let Some(s) = &obs.tcp4_list {
                Some((s.rows(), s.location()))
            } else if let Some(s) = &obs.tcp6_list {
                Some((self.scoped(s.rows()), s.location()))
            } else if let Some(s) = &obs.udp4_list {
                Some((s.rows(), s.location()))
            } else if let Some(s) = &obs.udp6_list {
                Some((self.scoped(s.rows()), s.location()))
            } else {
                None
            };
            let file = row.files.iter().find(|f| f.name == "source.bin");
            let (Some((mut records, location)), Some(file)) = (found, file) else {
                if NETWORK.contains(&row.profile.as_str()) {
                    table.unread.push(row.folder.clone());
                }
                continue;
            };
            records.sort_by_key(|r| r.offset);
            table.total += obs.ip_view.as_ref().map_or(records.len(), |v| v.total);
            let source = table.sources.len();
            table.sources.push(Source {
                item: row.folder.clone(),
                id: row.id.clone(),
                profile: row.profile.clone(),
                file: "source.bin",
                sha256: file.sha256.clone(),
                location,
            });
            table.rows.extend(records.into_iter().map(|r| Row {
                offset: r.offset,
                source,
                cells: r.cells(),
            }));
        }
        table
    }

    /// UI-19. Records of all process lists, in item order, then byte order.
    /// A filter keeps the parent status read from the whole list. A planned
    /// list that review could not read is named, never skipped.
    pub fn processes(&self) -> Table {
        let mut table = Table {
            schema: SCHEMA,
            id: PROCESSES,
            title: "Processes",
            session: self.origin(),
            columns: PROCESS_COLUMNS.to_vec(),
            rows: Vec::new(),
            sources: Vec::new(),
            total: 0,
            unread: Vec::new(),
            remarks: Vec::new(),
        };
        for (row, obs) in self.index.items.iter().zip(&self.observations) {
            let file = row.files.iter().find(|f| f.name == "source.bin");
            let (Some(list), Some(file)) = (&obs.process_list, file) else {
                if LISTS.contains(&row.profile.as_str()) {
                    table.unread.push(row.folder.clone());
                }
                continue;
            };
            let records = list.view_rows();
            table.total += obs
                .process_view
                .as_ref()
                .map_or(records.len(), |v| v.total());
            if let Some(end) = list.ending() {
                table.remarks.push(format!("{}: {end}", row.folder));
            }
            let source = table.sources.len();
            table.sources.push(Source {
                item: row.folder.clone(),
                id: row.id.clone(),
                profile: row.profile.clone(),
                file: "source.bin",
                sha256: file.sha256.clone(),
                location: list.locator(),
            });
            table
                .rows
                .extend(records.into_iter().map(|(offset, cells)| Row {
                    offset,
                    source,
                    cells,
                }));
        }
        table
    }
}

// Every profile that promises a list of process records.
const LISTS: [&str; 4] = [
    process_list::PROFILE,
    process_list::TIMED,
    process_list::SNAPSHOT,
    process_list::CREATION,
];

// Every profile that promises a service list.
const SERVICE_LISTS: [&str; 8] = [
    service_list::PROFILE,
    service_list::UNICODE,
    service_list::PAGED,
    service_list::STATE,
    service_list::START,
    service_list::TEXT,
    service_list::GRAPH,
    service_list::LINK,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_profile_of_this_version_has_a_category() {
        let all = modules::catalog();
        assert_eq!(all.len(), 69);
        for d in all {
            assert_ne!(category(d.id), OTHER, "{}", d.id);
        }
        assert_eq!(category("nieznany-profil-v9"), OTHER);
        assert_eq!(category(""), OTHER);
        // Exact strings only: neither case nor spacing finds a category.
        assert_eq!(category("TCP4-MIB-X64-SAMPLE-V1"), OTHER);
        assert_eq!(category(" file-bytes-v1"), OTHER);
    }
}
