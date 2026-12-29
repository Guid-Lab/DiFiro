//! UI-27. Which tables a category shows and what reads them.
use super::disk::content;
use crate::grid::{Grid, Source, spec::Spec};
use crate::{Error, Result};
use serde_json::Value;

/// One table of a category, or the part of it that has `only` in a column.
pub struct Tab {
    pub spec: Spec,
    pub only: Option<(&'static str, &'static str, &'static str)>,
}

pub const fn tab(spec: Spec) -> Tab {
    Tab { spec, only: None }
}

pub struct Page {
    pub id: &'static str,
    pub tabs: &'static [Tab],
    /// The scope is a folder, a key or a volume. Empty means the beginning.
    pub read: fn(&str) -> Result<Value>,
}

/// Single items that open under a table. They are not categories.
const DETAILS: &[Page] = &[
    Page {
        id: "event",
        tabs: super::logs::EVENT,
        read: super::logs::event,
    },
    Page {
        id: "metadata",
        tabs: content::METADATA,
        read: content::metadata,
    },
    Page {
        id: "hex",
        tabs: content::HEX,
        read: content::hex,
    },
    Page {
        id: "strings",
        tabs: content::STRINGS,
        read: content::strings,
    },
    Page {
        id: "process",
        tabs: super::process::GENERAL,
        read: super::process::general,
    },
    Page {
        id: "assemblies",
        tabs: super::assemblies::ASSEMBLIES,
        read: super::assemblies::assemblies,
    },
    Page {
        id: "threads",
        tabs: super::process::THREADS,
        read: super::process::threads,
    },
    Page {
        id: "handles",
        tabs: super::process::HANDLES,
        read: super::process::handles,
    },
    Page {
        id: "memorymap",
        tabs: super::process::MEMORY,
        read: super::process::memory,
    },
    Page {
        id: "windows",
        tabs: super::process::WINDOWS,
        read: super::process::windows,
    },
    Page {
        id: "stacks",
        tabs: super::stacks::STACKS,
        read: super::stacks::stacks,
    },
    Page {
        id: "waits",
        tabs: super::waits::WAITS,
        read: super::waits::waits,
    },
    Page {
        id: "job",
        tabs: super::process_job::JOB,
        read: super::process_job::job,
    },
    Page {
        id: "environment",
        tabs: super::variables::ENVIRONMENT,
        read: super::variables::environment,
    },
    Page {
        id: "handlesearch",
        tabs: super::find::FIND,
        read: super::find::find,
    },
    Page {
        id: "memorycheck",
        tabs: super::memcheck::CHECK,
        read: super::memcheck::check,
    },
    Page {
        id: "yaramemory",
        tabs: super::memyara::SCAN,
        read: super::memyara::scan,
    },
    Page {
        id: "memorytext",
        tabs: super::memtext::TABS,
        read: super::memtext::search,
    },
    Page {
        id: "holders",
        tabs: super::process::HOLDERS,
        read: super::process::holders,
    },
];

pub const PAGES: &[Page] = &[
    Page {
        id: "timeline",
        tabs: super::analysis::TIMELINE,
        read: super::analysis::timeline,
    },
    Page {
        id: "events",
        tabs: super::logs::EVENTS,
        read: super::logs::events,
    },
    Page {
        id: "rules",
        tabs: super::logs::HITS,
        read: super::logs::hits,
    },
    Page {
        id: "powershell",
        tabs: super::logs::POWERSHELL,
        read: super::logs::powershell,
    },
    Page {
        id: "autostart",
        tabs: super::startup::AUTOSTART,
        read: super::startup::autostart,
    },
    Page {
        id: "registry",
        tabs: super::registry::REGISTRY,
        read: super::registry::registry,
    },
    Page {
        id: "system",
        tabs: super::host::SYSTEM,
        read: super::host::system,
    },
    Page {
        id: "time",
        tabs: super::host::TIME,
        read: super::host::time,
    },
    Page {
        id: "accounts",
        tabs: super::host::ACCOUNTS,
        read: super::host::accounts,
    },
    Page {
        id: "domain",
        tabs: super::domain::DOMAIN,
        read: super::domain::domain,
    },
    Page {
        id: "directory",
        tabs: super::directory::DIRECTORY,
        read: super::directory::directory,
    },
    Page {
        id: "directoryevents",
        tabs: super::directory_events::EVENTS,
        read: super::directory_events::events,
    },
    Page {
        id: "files",
        tabs: super::disk::files::FILES,
        read: super::disk::files::files,
    },
    Page {
        id: "filemeta",
        tabs: content::OVERVIEW,
        read: content::overview,
    },
    Page {
        id: "contentsearch",
        tabs: content::SEARCH,
        read: content::search,
    },
    Page {
        id: "yara",
        tabs: content::SCAN,
        read: content::scan,
    },
    Page {
        id: "rulesets",
        tabs: content::SETS,
        read: content::sets,
    },
    Page {
        id: "mft",
        tabs: super::disk::mft::MFT,
        read: super::disk::mft::mft,
    },
    Page {
        id: "usn",
        tabs: super::disk::usn::USN,
        read: super::disk::usn::usn,
    },
    Page {
        id: "logfile",
        tabs: super::disk::logfile::LOGFILE,
        read: super::disk::logfile::logfile,
    },
    Page {
        id: "shadow",
        tabs: super::disk::shadow::SHADOW,
        read: super::disk::shadow::shadow,
    },
    Page {
        id: "deleted",
        tabs: super::disk::deleted::DELETED,
        read: super::disk::deleted::deleted,
    },
    Page {
        id: "carved",
        tabs: super::disk::carve::CARVED,
        read: super::disk::carve::carved,
    },
    Page {
        id: "prefetch",
        tabs: super::usage::prefetch::TABS,
        read: super::usage::prefetch::read,
    },
    Page {
        id: "amcache",
        tabs: super::usage::amcache::TABS,
        read: super::usage::amcache::read,
    },
    Page {
        id: "srum",
        tabs: super::usage::srum::TABS,
        read: super::usage::srum::read,
    },
    Page {
        id: "lnk",
        tabs: super::usage::lnk::TABS,
        read: super::usage::lnk::read,
    },
    Page {
        id: "jumplists",
        tabs: super::usage::jumplists::TABS,
        read: super::usage::jumplists::read,
    },
    Page {
        id: "shellbags",
        tabs: super::usage::shellbags::TABS,
        read: super::usage::shellbags::read,
    },
    Page {
        id: "usb",
        tabs: super::usage::usb::TABS,
        read: super::usage::usb::read,
    },
    Page {
        id: "browsers",
        tabs: super::net::browsers::BROWSERS,
        read: super::net::browsers::browsers,
    },
    Page {
        id: "extensions",
        tabs: super::net::extensions::EXTENSIONS,
        read: super::net::extensions::extensions,
    },
    Page {
        id: "mail",
        tabs: super::net::mail::MAIL,
        read: super::net::mail::mail,
    },
    Page {
        id: "addins",
        tabs: super::net::addins::ADDINS,
        read: super::net::addins::addins,
    },
    Page {
        id: "cloud",
        tabs: super::net::cloud::CLOUD,
        read: super::net::cloud::cloud,
    },
    Page {
        id: "credentials",
        tabs: super::net::credentials::CREDENTIALS,
        read: super::net::credentials::credentials,
    },
    Page {
        id: "hyperv",
        tabs: super::machines::hyperv::HYPERV,
        read: super::machines::hyperv::hyperv,
    },
    Page {
        id: "wsl",
        tabs: super::machines::wsl::WSL,
        read: super::machines::wsl::wsl,
    },
    Page {
        id: "vdisks",
        tabs: super::machines::vdisks::VDISKS,
        read: super::machines::vdisks::vdisks,
    },
    Page {
        id: "virtualbox",
        tabs: super::machines::virtualbox::VIRTUALBOX,
        read: super::machines::virtualbox::virtualbox,
    },
];

pub fn find(id: &str) -> Option<&'static Page> {
    PAGES.iter().chain(DETAILS).find(|p| p.id == id)
}

impl Page {
    pub fn grids(&self, report: &Value, scope: &str, source: &Source) -> Vec<Grid> {
        // Tabs that show a part of one table share the work.
        let mut whole: Option<(&Spec, Grid)> = None;
        let mut out = Vec::new();
        for t in self.tabs {
            let same = |s: &Spec| s.id == t.spec.id && s.title == t.spec.title;
            if !whole.as_ref().is_some_and(|(s, _)| same(s)) {
                whole = Some((&t.spec, t.spec.page(report, source.clone())));
            }
            let Some((_, grid)) = &whole else { continue };
            let mut grid = match t.only {
                Some((column, value, _)) => {
                    grid.part(grid.column(column).unwrap_or_default(), value)
                }
                None => grid.clone(),
            };
            if let Some((.., title)) = t.only {
                grid.title = title;
            }
            grid.scope = scope.to_owned();
            out.push(grid);
        }
        if self.id == "events" && report["tables"]["channels"].is_array() {
            let mut inventory = super::logs::CHANNELS.page(report, source.clone());
            inventory.scope = scope.to_owned();
            out.push(inventory);
        }
        out
    }
}

/// "files:C:\Users" is the category and its scope.
pub fn split(id: &str) -> (&str, &str) {
    id.split_once(':').unwrap_or((id, ""))
}

pub fn report(id: &str) -> Result<Value> {
    let (name, scope) = split(id);
    let page = find(name).ok_or_else(|| Error::Invalid("no live view".into()))?;
    (page.read)(scope)
}

pub fn read(id: &str) -> Result<Vec<Grid>> {
    let (name, scope) = split(id);
    let page = find(name).ok_or_else(|| Error::Invalid("no live view".into()))?;
    let report = (page.read)(scope)?;
    let read = report["read_finished_utc"].as_str().unwrap_or_default();
    let read_utc = read.to_owned();
    Ok(page.grids(&report, scope, &Source::Live { read_utc }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn every_table_of_a_category_is_complete() {
        for page in PAGES {
            let c = crate::category::find(page.id).expect(page.id);
            let mut titles = BTreeSet::new();
            for t in page.tabs {
                let spec = &t.spec;
                let title = t.only.map_or(spec.title, |o| o.2);
                assert!(titles.insert(title), "{}: {title}", page.id);
                assert!(spec.rows.starts_with("/tables/"), "{}", page.id);
                assert!(!spec.key.is_empty(), "{}", page.id);
                let mut names = BTreeSet::new();
                for f in spec.fields {
                    let name = f.column.name;
                    assert!(names.insert(name), "{}: {name}", page.id);
                    assert!(name.is_ascii() && f.at.starts_with('/'), "{name}");
                }
                if let Some(sort) = spec.sort {
                    let sort = sort.trim_start_matches('-');
                    assert!(names.contains(sort), "{}: {sort}", page.id);
                }
                if let Some((column, ..)) = t.only {
                    assert!(names.contains(column), "{}: {column}", page.id);
                }
            }
            let first = page.tabs[0].spec.fields;
            for chip in c.chips {
                assert!(first.iter().any(|f| f.column.name == chip.column));
            }
        }
    }
}
