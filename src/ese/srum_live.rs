//! UI-27. The SRUM tables of a running computer in one pass, from memory.
//! Windows keeps the database open: the newest rows may be only in its logs,
//! and nothing is replayed here.
use super::srum::{self, Resolver};
use super::srum_app::{self, AppRow, AppSummary};
use super::srum_energy::{self, Row, Summary};
use super::srum_net::{
    self, ConnectionRow, ConnectionSummary, Keep, Table, UsageRow, UsageSummary,
};
use super::tables::catalog_of;
use super::{header, page::SMALL_MAX};
use crate::evtx::Finding;
use crate::{Error, Result};
use std::io::Cursor;

pub struct Live {
    /// The database was closed properly.
    pub clean: bool,
    pub catalog_complete: bool,
    pub map_state: &'static str,
    pub usage: Table<UsageRow, UsageSummary>,
    pub connectivity: Table<ConnectionRow, ConnectionSummary>,
    pub resources: Table<AppRow, AppSummary>,
    pub energy: Table<Row, Summary>,
    pub notifications: Table<Row, Summary>,
    pub findings: Vec<Finding>,
}

/// The newest `rows` rows of every table.
pub fn read(bytes: Vec<u8>, rows: usize) -> Result<Live> {
    let h = header::parse(&bytes[..bytes.len().min(header::PAGE_MAX)]);
    if h.state_read == "rejected" {
        return Err(Error::Invalid("SR [header_rejected]".into()));
    }
    let mut findings = h.findings.clone();
    let f = &mut findings;
    let size = bytes.len() as u64;
    let mut c = catalog_of(Box::new(Cursor::new(bytes)), &h, size, f)?;
    let large = h.page_size as usize > SMALL_MAX;
    let (map, entries) = srum::read_map(&mut c, large, f)?;
    let res = Resolver::new(&entries, map.state);
    let keep = Keep::Last(rows);
    let (energy, push) = (srum_energy::ENERGY_TABLE, srum_energy::PUSH_TABLE);
    Ok(Live {
        clean: h.state_code == 3,
        catalog_complete: c.tree.complete,
        map_state: map.state,
        usage: srum_net::read_usage(&mut c, &res, large, keep, f)?,
        connectivity: srum_net::read_connectivity(&mut c, &res, large, keep, f)?,
        resources: srum_app::read_resources(&mut c, &res, large, keep, f)?,
        energy: srum_energy::read_table(&mut c, &res, large, keep, energy, srum_energy::ENERGY, f)?,
        notifications: srum_energy::read_table(
            &mut c,
            &res,
            large,
            keep,
            push,
            srum_energy::PUSH,
            f,
        )?,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_newest_rows_are_kept() {
        let bytes = || srum_net::build::bytes(&srum_net::build::standard());
        let all = read(bytes(), 100).unwrap();
        assert_eq!((all.usage.rows.len(), all.usage.rows_cut), (4, 0));
        assert_eq!(all.connectivity.rows.len(), 6);
        assert_eq!(all.resources.state, "missing");
        let two = read(bytes(), 1).unwrap();
        assert_eq!((two.usage.rows.len(), two.usage.rows_cut), (1, 3));
        assert_eq!(two.usage.rows[0].ids.auto_inc_id, Some(4));
        assert!(read(b"not a database".to_vec(), 1).is_err());
    }
}
