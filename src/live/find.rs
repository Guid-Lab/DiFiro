//! Search for a name in the handles, DLLs and mapped files of every process.
use super::page::{Tab, tab};
use super::process::{cause, handle_rows};
use super::reading::Reading;
use super::win::details::{self as api, Region};
use super::win::modules;
use crate::Result;
use crate::grid::spec::{self, Spec};
use crate::grid::{Column, Missing};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

const TABLE: &str = "handlesearch";
const LONGEST: usize = 512;
const LIMIT: Duration = Duration::from_secs(90);
const MAPPED_FILE: u32 = 0x4_0000;

pub const FIND: &[Tab] = &[tab(Spec {
    id: "handlesearch",
    title: "Handle Search",
    rows: "/tables/handlesearch",
    key: &["/pid", "/type", "/handle", "/address", "/name"],
    fields: &[
        spec::text("Process", 170, "/process").or(Missing::NotCollected),
        spec::number("PID", 70, "/pid"),
        spec::text("Type", 110, "/type"),
        spec::text("Name", 560, "/name"),
        spec::field(
            Column::new("Handle", 80).right(),
            "/handle",
            spec::Kind::Hex,
        )
        .or(Missing::NotApplicable),
        spec::field(
            Column::new("Address", 150).right(),
            "/address",
            spec::Kind::Hex,
        )
        .or(Missing::NotApplicable),
    ],
    sort: None,
})];

/// The words to find, or why they cannot be searched for.
pub fn question(text: &str) -> std::result::Result<String, String> {
    match text.trim() {
        "" => Err("Type a part of a name.".into()),
        t if t.chars().count() > LONGEST => {
            Err(format!("The text is longer than {LONGEST} characters."))
        }
        t => Ok(t.to_owned()),
    }
}

/// Processes that did not answer, by reason.
#[derive(Default)]
struct Silent(BTreeMap<String, Vec<String>>);

impl Silent {
    fn add(&mut self, code: u32, process: &str) {
        // The process ended since the list was read.
        if code != 87 {
            self.0
                .entry(cause(code))
                .or_default()
                .push(process.to_owned());
        }
    }
    fn tell(self, r: &mut Reading, what: &str) {
        for (why, list) in self.0 {
            let more = list.len().saturating_sub(5);
            let mut names = list[..list.len() - more].join(", ");
            if more != 0 {
                names.push_str(&format!(" and {more} more"));
            }
            r.unread(TABLE, format!("{what} of {names}"), why);
        }
    }
}

struct Words(String);

impl Words {
    fn fit(&self, name: &str) -> bool {
        name.to_lowercase().contains(&self.0)
    }
}

fn mapped<'a>(regions: &'a [Region], words: &Words) -> Vec<(u64, &'a str)> {
    let mut seen = BTreeSet::new();
    regions
        .iter()
        .filter(|m| m.kind == MAPPED_FILE)
        .filter_map(|m| Some((m.allocation, m.file.as_deref()?)))
        .filter(|(at, file)| words.fit(file) && seen.insert(*at))
        .collect()
}

pub fn find(scope: &str) -> Result<Value> {
    let mut r = Reading::new("handlesearch");
    if scope.is_empty() {
        r.note(
            TABLE,
            "Choose Scan, \"Find handle or DLL\u{2026}\" to search every process for a name.",
        );
        r.table(TABLE, Vec::new());
        return r.finish();
    }
    let words = Words(
        question(scope)
            .map_err(crate::Error::Invalid)?
            .to_lowercase(),
    );
    let started = Instant::now();
    let late = || started.elapsed() > LIMIT;
    let list = super::table()?;
    let names: BTreeMap<u32, String> = list.iter().map(|p| (p.pid, p.name.clone())).collect();
    let named = |pid| match names.get(&pid) {
        Some(name) => format!("{name} (PID {pid})"),
        None => format!("PID {pid}"),
    };
    let mut rows = Vec::new();
    let hits = std::cell::Cell::new(0);
    let mut row = |pid: u32, kind: &str, name: &str, handle: Option<&Value>, at: Option<u64>| {
        hits.set(hits.get() + 1);
        rows.push(json!({
            "process": names.get(&pid),
            "pid": pid,
            "type": kind,
            "name": name,
            "handle": handle,
            "address": at.map(|at| format!("0x{at:016X}")),
        }));
    };
    let mut stopped = false;

    let mut silent = Silent::default();
    let (mut unnamed, mut asked) = (0usize, 0usize);
    let all = api::all_handles(&mut |pid, got| {
        match got.and_then(|h| h.opened.map(|()| h)) {
            Err(code) => silent.add(code, &named(pid)),
            Ok(h) => {
                asked += h.rows.len();
                for v in handle_rows(&h, &names) {
                    match v["name"].as_str() {
                        Some(name) if words.fit(name) => {
                            let kind = v["type"].as_str().unwrap_or_default();
                            row(pid, kind, name, Some(&v["handle"]), None);
                        }
                        Some(_) => {}
                        None if v["name"].is_object()
                            && v["name"]["error"] != super::process::CLOSED =>
                        {
                            unnamed += 1;
                        }
                        None => {}
                    }
                }
            }
        }
        stopped = late() || super::scan::update(asked, hits.get());
        !stopped
    });
    if let Err(code) = all {
        r.unread(TABLE, "Handles", cause(code));
    }
    silent.tell(&mut r, "Handles");
    if unnamed != 0 {
        r.unread(
            TABLE,
            "Handle names",
            format!("{unnamed} of {asked} could not be read"),
        );
    }

    let own = std::process::id();
    let (mut no_modules, mut no_files) = (Silent::default(), Silent::default());
    for p in list.iter().filter(|p| p.pid != 0 && p.pid != own) {
        stopped |= late() || super::scan::stopped();
        if stopped {
            break;
        }
        match modules(p.pid).and_then(|(_, list)| list) {
            Err(code) => no_modules.add(code, &named(p.pid)),
            Ok(list) => {
                for m in list {
                    let name = if m.path.is_empty() { &m.name } else { &m.path };
                    if words.fit(name) {
                        row(p.pid, "DLL", name, None, Some(m.base));
                    }
                }
            }
        }
        match api::regions(p.pid) {
            Err(code) => no_files.add(code, &named(p.pid)),
            Ok((_, regions)) => {
                for (at, file) in mapped(&regions, &words) {
                    row(p.pid, "Mapped file", file, None, Some(at));
                }
            }
        }
    }
    no_modules.tell(&mut r, "DLLs");
    no_files.tell(&mut r, "Mapped files");
    if super::scan::stopped() {
        r.unread(TABLE, "Search", "Stopped by the operator");
    } else if stopped {
        r.unread(
            TABLE,
            "Search",
            format!("Stopped after {} seconds", LIMIT.as_secs()),
        );
    }
    r.table(TABLE, rows);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_or_too_long_question_is_refused() {
        assert_eq!(question("  a.dll ").unwrap(), "a.dll");
        assert!(question("  ").is_err());
        assert!(question(&"a".repeat(LONGEST + 1)).is_err());
        assert_eq!(find("").unwrap()["state"], "ok");
        assert!(find(" ").is_err());
    }

    #[test]
    fn a_mapped_file_is_listed_once_for_each_view() {
        let region = |allocation, kind, file: Option<&str>| Region {
            base: allocation,
            size: 4096,
            allocation,
            state: 0x1000,
            protect: 2,
            kind,
            file: file.map(str::to_owned),
        };
        let list = [
            region(0x1000, MAPPED_FILE, Some(r"C:\Work\Data.BIN")),
            region(0x1000, MAPPED_FILE, Some(r"C:\Work\Data.BIN")),
            region(0x9000, MAPPED_FILE, Some(r"C:\Work\Data.BIN")),
            region(0xA000, 0x100_0000, Some(r"C:\Work\data.bin")),
            region(0xB000, MAPPED_FILE, None),
        ];
        let words = Words("data.bin".into());
        assert_eq!(
            mapped(&list, &words),
            [(0x1000, r"C:\Work\Data.BIN"), (0x9000, r"C:\Work\Data.BIN")]
        );
    }

    #[test]
    fn processes_without_an_answer_are_counted_by_reason() {
        let mut silent = Silent::default();
        (1..=7).for_each(|n| silent.add(5, &format!("a{n}.exe")));
        silent.add(87, "ended.exe");
        let mut r = Reading::new("handlesearch");
        silent.tell(&mut r, "Handles");
        let report = r.finish().unwrap();
        let list = report["unread"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(
            list[0]["source"],
            "Handles of a1.exe, a2.exe, a3.exe, a4.exe, a5.exe and 2 more"
        );
    }
}
