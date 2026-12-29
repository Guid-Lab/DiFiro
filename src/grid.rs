//! UI-24, UI-25. One table model for the live view and for a session.
//! A category has the same columns, sorting, filter and export in both, and
//! the console and the window show the same cells.
pub mod catalog;
pub mod session;
pub mod spec;

use serde::Serialize;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

pub const SCHEMA: &str = "difiro.grid/1";

/// The only words for a value that is not there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Missing {
    NotCollected,
    NotChecked,
    ReadFailed,
    NotApplicable,
    None,
    NoEntries,
}

impl Missing {
    pub fn label(self) -> &'static str {
        match self {
            Self::NotCollected => "Not collected",
            Self::NotChecked => "Not checked",
            Self::ReadFailed => "Read failed",
            Self::NotApplicable => "Not applicable",
            Self::NoEntries => "No entries",
            Self::None => "None",
        }
    }
}

/// Sort position of a value. IPv4 addresses come before IPv6.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Number(u128),
    Address(bool, u128),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cell {
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing: Option<Missing>,
    /// Why the value is missing, such as a Win32 error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip)]
    key: Key,
}

impl Cell {
    pub fn text(text: impl Into<String>) -> Self {
        let text = text.into();
        Self {
            key: Key::Text(text.to_lowercase()),
            text,
            missing: None,
            reason: None,
        }
    }

    pub fn number(value: impl Into<u128>) -> Self {
        let value = value.into();
        Self::ranked(value.to_string(), value)
    }

    /// Text that sorts by a number, such as a size, a time or a duration.
    pub fn ranked(text: impl Into<String>, rank: impl Into<u128>) -> Self {
        Self {
            text: text.into(),
            missing: None,
            reason: None,
            key: Key::Number(rank.into()),
        }
    }

    pub fn address(text: impl Into<String>) -> Self {
        let mut cell = Self::text(text);
        let bare = cell.text.split('%').next().unwrap_or_default();
        if let Ok(ip) = bare.parse::<IpAddr>() {
            cell.key = match ip {
                IpAddr::V4(a) => Key::Address(false, u32::from(a).into()),
                IpAddr::V6(a) => Key::Address(true, a.into()),
            };
        }
        cell
    }

    pub fn missing(why: Missing) -> Self {
        Self {
            text: why.label().into(),
            missing: Some(why),
            reason: None,
            key: Key::Number(0),
        }
    }

    /// The text with the reason of a failure.
    pub fn explained(&self) -> String {
        match &self.reason {
            Some(why) => format!("{}: {why}", self.text),
            None => self.text.clone(),
        }
    }

    pub fn failed(reason: Option<String>) -> Self {
        Self {
            reason,
            ..Self::missing(Missing::ReadFailed)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Column {
    pub name: &'static str,
    /// Width in points at 100% scale.
    pub width: u16,
    pub right: bool,
    /// Shown until the user changes the columns.
    pub shown: bool,
    /// Changes all the time, so it never marks a row as changed.
    pub volatile: bool,
}

impl Column {
    pub const fn new(name: &'static str, width: u16) -> Self {
        Self {
            name,
            width,
            right: false,
            shown: true,
            volatile: false,
        }
    }
    pub const fn right(mut self) -> Self {
        self.right = true;
        self
    }
    pub const fn optional(mut self) -> Self {
        self.shown = false;
        self
    }
    pub const fn volatile(mut self) -> Self {
        self.volatile = true;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mark {
    Added,
    Changed,
    Closed,
}

impl Mark {
    pub fn sign(self) -> &'static str {
        match self {
            Self::Added => "+",
            Self::Changed => "\u{2260}",
            Self::Closed => "\u{2212}",
        }
    }
}

/// One line of the Properties or Provenance pane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Fact {
    pub name: String,
    pub value: String,
}

pub fn fact(name: impl Into<String>, value: impl Into<String>) -> Fact {
    Fact {
        name: name.into(),
        value: value.into(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Row {
    /// Stable identity of the row between two readings.
    pub key: String,
    /// Part of the source that this row was read from, such as `TCPv6`.
    #[serde(skip)]
    pub group: &'static str,
    pub depth: u16,
    /// The row only names the place of the rows below it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub heading: bool,
    pub cells: Vec<Cell>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<Fact>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<Fact>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mark: Option<Mark>,
}

impl Row {
    pub fn new(key: String, cells: Vec<Cell>) -> Self {
        Self {
            key,
            group: "",
            depth: 0,
            heading: false,
            cells,
            details: Vec::new(),
            provenance: Vec::new(),
            mark: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Source {
    Live {
        read_utc: String,
    },
    Session {
        case_id: String,
        session: String,
        collected_utc: String,
    },
}

impl Source {
    /// Always on screen and always in the export.
    pub fn caption(&self) -> String {
        match self {
            Self::Live { read_utc } => {
                format!("Live \u{b7} This system \u{b7} Read at {}", clock(read_utc))
            }
            Self::Session {
                case_id,
                session,
                collected_utc,
            } => format!(
                "Session \u{b7} Case {case_id} \u{b7} {session} \u{b7} Collected {collected_utc} UTC \u{b7} Hashes verified"
            ),
        }
    }

    /// The one line above every table of this source.
    pub fn warning(&self) -> &'static str {
        match self {
            Self::Live { .. } => "Live view is not evidence. Nothing is saved.",
            Self::Session { .. } => "State at collection time. Short-lived entries can be missing.",
        }
    }
}

/// `2026-12-23T14:32:05.1234567Z` as `2026-12-23 14:32:05 UTC`.
pub fn clock(utc: &str) -> String {
    let utc = utc.trim_end_matches(" UTC");
    let whole = utc.split('.').next().unwrap_or(utc).trim_end_matches('Z');
    format!("{} UTC", whole.replace('T', " "))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Grid {
    pub schema: &'static str,
    pub id: &'static str,
    pub title: &'static str,
    /// What the rows belong to, such as one process. Never compared across.
    #[serde(skip)]
    pub scope: String,
    pub source: Source,
    pub columns: Vec<Column>,
    /// Column sorted at first. None keeps the order of the source.
    #[serde(skip)]
    pub sort: Option<Sort>,
    /// Counters of the status bar.
    pub counts: Vec<(&'static str, usize)>,
    /// Sources that could not be read. Shown above the table.
    pub unread: Vec<String>,
    /// Limits of the reading. The rows shown are complete within them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// The details of a row hold only what is not in its columns.
    #[serde(skip)]
    pub brief: bool,
    /// Groups without a reading: their earlier rows are not closed.
    #[serde(skip)]
    pub silent: Vec<&'static str>,
    /// What an empty table means.
    pub empty: Missing,
    pub rows: Vec<Row>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Sort {
    pub column: usize,
    pub descending: bool,
}

/// A visible row. `dim` marks a parent kept only to hold the tree together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shown {
    pub row: usize,
    pub dim: bool,
    pub node: Node,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Node {
    #[default]
    Leaf,
    Open,
    Collapsed,
}

fn plain(row: usize) -> Shown {
    Shown {
        row,
        dim: false,
        node: Node::Leaf,
    }
}

impl Grid {
    pub fn new(id: &'static str, title: &'static str, source: Source, columns: &[Column]) -> Self {
        Self {
            schema: SCHEMA,
            id,
            title,
            scope: String::new(),
            source,
            columns: columns.to_vec(),
            sort: None,
            counts: Vec::new(),
            unread: Vec::new(),
            notes: Vec::new(),
            brief: false,
            silent: Vec::new(),
            empty: Missing::NoEntries,
            rows: Vec::new(),
        }
    }

    /// Every property of a row, with the reason of a missing one.
    pub fn facts(&self, row: &Row) -> Vec<Fact> {
        if !self.brief {
            return row.details.clone();
        }
        let of = |(c, cell): (&Column, &Cell)| fact(c.name, cell.explained());
        let own = self.columns.iter().zip(&row.cells).map(of);
        own.chain(row.details.iter().cloned()).collect()
    }

    /// Give repeated keys a number, so every row can be selected.
    pub fn settled(mut self) -> Self {
        let mut seen: HashMap<String, usize> = HashMap::new();
        for row in &mut self.rows {
            let n = seen.entry(row.key.clone()).or_default();
            *n += 1;
            if *n > 1 {
                row.key = format!("{}#{n}", row.key);
            }
        }
        self
    }

    /// "ok" when every source was read, else "partial".
    pub fn state(&self) -> &'static str {
        if self.unread.is_empty() {
            "ok"
        } else {
            "partial"
        }
    }

    /// Rows present in the source. A closed row is only a trace on screen.
    pub fn present(&self) -> usize {
        let gone = |r: &&Row| r.mark != Some(Mark::Closed);
        self.rows.iter().filter(gone).count()
    }

    pub fn marked(&self, mark: Mark) -> usize {
        self.rows.iter().filter(|r| r.mark == Some(mark)).count()
    }

    pub fn column(&self, name: &str) -> Option<usize> {
        let same = |c: &Column| c.name.eq_ignore_ascii_case(name);
        self.columns.iter().position(same)
    }

    /// Compare with the previous reading of the same table. Marks live for
    /// one refresh. A closed row keeps its place for that refresh.
    pub fn follow(mut self, before: &Grid) -> Self {
        let same = matches!(
            (&self.source, &before.source),
            (Source::Live { .. }, Source::Live { .. })
        ) && self.id == before.id
            && self.scope == before.scope
            && self.columns == before.columns;
        if !same {
            return self;
        }
        let old: HashMap<&str, &Row> = before
            .rows
            .iter()
            .filter(|r| r.mark != Some(Mark::Closed))
            .map(|r| (r.key.as_str(), r))
            .collect();
        for row in &mut self.rows {
            row.mark = match old.get(row.key.as_str()) {
                // A table read for the first time holds nothing new.
                None if before.silent.contains(&row.group) => None,
                None => Some(Mark::Added),
                Some(o) => {
                    let differs = |((c, a), b): ((&Column, &Cell), &Cell)| !c.volatile && a != b;
                    let mut pairs = self.columns.iter().zip(&row.cells).zip(&o.cells);
                    pairs.any(differs).then_some(Mark::Changed)
                }
            };
        }
        let now: HashSet<&str> = self.rows.iter().map(|r| r.key.as_str()).collect();
        let mut anchor = None;
        let mut gone: HashMap<Option<&str>, Vec<Row>> = HashMap::new();
        for row in &before.rows {
            if row.mark == Some(Mark::Closed) || self.silent.contains(&row.group) {
                continue;
            }
            if now.contains(row.key.as_str()) {
                anchor = Some(row.key.as_str());
            } else {
                let mark = Some(Mark::Closed);
                let row = Row {
                    mark,
                    ..row.clone()
                };
                gone.entry(anchor).or_default().push(row);
            }
        }
        if !gone.is_empty() {
            let mut rows = gone.remove(&None).unwrap_or_default();
            for row in &self.rows {
                let after = gone.remove(&Some(row.key.as_str()));
                rows.push(row.clone());
                rows.extend(after.into_iter().flatten());
            }
            self.rows = rows;
        }
        self
    }

    /// Rows without the headings between them.
    pub fn entries(&self) -> usize {
        self.rows.iter().filter(|r| !r.heading).count()
    }

    /// The rows on screen, in their order.
    pub fn shown(&self, look: &Look) -> Vec<Shown> {
        let needle = look.filter.trim().to_lowercase();
        let columns = look.columns(self);
        let hit = |row: &Row| {
            !row.heading
                && look
                    .only
                    .iter()
                    .all(|(c, values)| values.contains(&row.cells[*c].text))
                && (needle.is_empty()
                    || columns
                        .iter()
                        .any(|c| row.cells[*c].text.to_lowercase().contains(&needle)))
        };
        if let Some(sort) = look.sort {
            let all = (0..self.rows.len()).filter(|i| hit(&self.rows[*i]));
            let mut out: Vec<Shown> = all.map(plain).collect();
            out.sort_by(|a, b| {
                let cell = |s: &Shown| &self.rows[s.row].cells[sort.column];
                compare(cell(a), cell(b), sort.descending)
            });
            return out;
        }
        let narrowed = !needle.is_empty() || !look.only.is_empty();
        let mut out: Vec<Shown> = Vec::new();
        let mut parents: Vec<Shown> = Vec::new();
        let mut folded: Option<u16> = None;
        for (i, row) in self.rows.iter().enumerate() {
            if folded.is_some_and(|depth| row.depth > depth) {
                continue;
            }
            folded = None;
            let below = self.rows.get(i + 1).is_some_and(|r| r.depth > row.depth);
            // A filter opens every branch, else it would hide its own hits.
            let node = match below {
                false => Node::Leaf,
                true if !narrowed && look.collapsed.contains(&row.key) => {
                    folded = Some(row.depth);
                    Node::Collapsed
                }
                true => Node::Open,
            };
            parents.retain(|p| self.rows[p.row].depth < row.depth);
            let shown = Shown { node, ..plain(i) };
            // Parents of a hit stay visible, else the tree would lie.
            if hit(row) || row.heading && !narrowed {
                out.append(&mut parents);
                out.push(shown);
            } else {
                parents.push(Shown { dim: true, ..shown });
            }
        }
        out
    }

    /// Different values of a column with their number of rows, in order.
    pub fn values(&self, column: usize) -> Vec<(String, usize)> {
        let mut found: Vec<(&Cell, usize)> = Vec::new();
        for row in &self.rows {
            let cell = &row.cells[column];
            match found.iter_mut().find(|(c, _)| c.text == cell.text) {
                Some((_, n)) => *n += 1,
                None => found.push((cell, 1)),
            }
        }
        found.sort_by(|a, b| compare(a.0, b.0, false));
        found
            .into_iter()
            .map(|(c, n)| (c.text.clone(), n))
            .collect()
    }

    /// The rows of one group, such as the connections of a process.
    pub fn part(&self, column: usize, value: &str) -> Self {
        let mut part = self.clone();
        part.rows.retain(|r| r.cells[column].text == value);
        part.counts.clear();
        part
    }

    /// The visible rows and columns for a spreadsheet: UTF-8 with a byte
    /// order mark and CRLF. The source and its limits come first.
    pub fn tsv(&self, look: &Look) -> String {
        let columns = look.columns(self);
        let shown = self.shown(look);
        let mut lines = vec![
            vec![format!(
                "DiFiro {} \u{b7} {}",
                env!("CARGO_PKG_VERSION"),
                self.title
            )],
            vec![self.source.caption()],
            vec![self.source.warning().to_owned()],
        ];
        lines.extend(
            self.unread
                .iter()
                .map(|u| vec![format!("Read failed: {u}")]),
        );
        lines.extend(self.notes.iter().map(|n| vec![format!("Note: {n}")]));
        if !look.filter.trim().is_empty() {
            lines.push(vec![format!("Filter: {}", look.filter.trim())]);
        }
        for (column, values) in &look.only {
            let name = self.columns[*column].name;
            lines.push(vec![format!("Filter: {name}: {}", values.join(", "))]);
        }
        lines.push(vec![format!(
            "Rows: {} of {}",
            shown.iter().filter(|s| !self.rows[s.row].heading).count(),
            self.entries()
        )]);
        lines.push(Vec::new());
        lines.push(
            columns
                .iter()
                .map(|c| self.columns[*c].name.into())
                .collect(),
        );
        lines.extend(shown.iter().map(|s| {
            let cells = &self.rows[s.row].cells;
            columns.iter().map(|c| cells[*c].text.clone()).collect()
        }));
        let mut out = String::from("\u{feff}");
        for line in lines {
            let line: Vec<String> = line.iter().map(|c| crate::view::field(c)).collect();
            out.push_str(&line.join("\t"));
            out.push_str("\r\n");
        }
        out
    }
}

fn compare(a: &Cell, b: &Cell, descending: bool) -> Ordering {
    match (a.missing, b.missing) {
        (None, None) if descending => b.key.cmp(&a.key),
        (None, None) => a.key.cmp(&b.key),
        // A missing value is never the smallest or the largest.
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(_), Some(_)) => a.text.cmp(&b.text),
    }
}

/// How the user looks at a table. It survives every refresh.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Look {
    pub sort: Option<Sort>,
    pub filter: String,
    pub selected: Option<String>,
    /// Allowed values of a column. "Or" inside a column, "and" between them.
    pub only: Vec<(usize, Vec<String>)>,
    /// Keys of closed branches of a tree.
    pub collapsed: HashSet<String>,
    /// Columns chosen by the user, in the order of the table.
    pub chosen: Option<Vec<&'static str>>,
}

impl Look {
    pub fn of(grid: &Grid) -> Self {
        Self {
            sort: grid.sort,
            ..Self::default()
        }
    }

    pub fn columns(&self, grid: &Grid) -> Vec<usize> {
        let visible = |c: &Column| match &self.chosen {
            Some(names) => names.contains(&c.name),
            None => c.shown,
        };
        (0..grid.columns.len())
            .filter(|i| visible(&grid.columns[*i]))
            .collect()
    }

    /// A click on a header: ascending, descending, and for a tree back to
    /// the tree.
    pub fn click(&mut self, column: usize, tree: bool) {
        self.sort = match self.sort {
            Some(s) if s.column == column && s.descending && tree => None,
            Some(s) if s.column == column => Some(Sort {
                descending: !s.descending,
                ..s
            }),
            _ => Some(Sort {
                column,
                descending: false,
            }),
        };
    }

    pub fn position(&self, grid: &Grid, shown: &[Shown]) -> Option<usize> {
        let key = self.selected.as_deref()?;
        shown.iter().position(|s| grid.rows[s.row].key == key)
    }
}

/// First visible row after a refresh, so the table does not jump.
pub fn anchored(before: &[&str], top: usize, now: &[&str]) -> usize {
    let places: HashMap<&str, usize> = now.iter().enumerate().map(|(i, k)| (*k, i)).collect();
    let kept = before.iter().skip(top).find_map(|k| places.get(k));
    kept.copied()
        .unwrap_or(top)
        .min(now.len().saturating_sub(1))
}

/// When the next reading is due. A pause stops the readings, not the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pace {
    pub interval_ms: u64,
    pub paused: bool,
    last_ms: Option<u64>,
}

pub const INTERVALS_MS: [u64; 4] = [1_000, 2_000, 5_000, 10_000];

impl Default for Pace {
    fn default() -> Self {
        Self {
            interval_ms: 2_000,
            paused: false,
            last_ms: None,
        }
    }
}

impl Pace {
    pub fn due(&self, now_ms: u64) -> bool {
        let waited = |last| now_ms.saturating_sub(last) >= self.interval_ms;
        !self.paused && self.last_ms.is_none_or(waited)
    }

    /// The next reading is due at once, unless paused.
    pub fn hurry(&mut self) {
        self.last_ms = None;
    }

    /// Counted from the end of a reading: a slow one is never queued twice.
    pub fn read(&mut self, now_ms: u64) {
        self.last_ms = Some(now_ms);
    }
}

/// Depth and order of a process tree. `parent` is an index, already checked
/// against start times. Every node is returned exactly once.
pub(crate) fn tree(parents: &[Option<usize>]) -> Vec<(usize, u16)> {
    let mut children = vec![Vec::new(); parents.len()];
    let mut stack: Vec<(usize, u16)> = Vec::new();
    for (i, parent) in parents.iter().enumerate() {
        match parent {
            Some(p) if *p != i => children[*p].push(i),
            _ => stack.push((i, 0)),
        }
    }
    stack.reverse();
    let (mut out, mut seen) = (Vec::new(), vec![false; parents.len()]);
    let mut next = 0;
    loop {
        while let Some((i, depth)) = stack.pop() {
            if std::mem::replace(&mut seen[i], true) {
                continue;
            }
            out.push((i, depth));
            let below = children[i].iter().rev();
            stack.extend(below.map(|c| (*c, depth.saturating_add(1))));
        }
        // Only a cycle leaves a node behind. Its first member becomes a root.
        match (next..parents.len()).find(|i| !seen[*i]) {
            Some(i) => {
                stack.push((i, 0));
                next = i;
            }
            None => return out,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_reads_every_form_of_a_time() {
        for t in ["2026-12-23T14:32:05.12Z", "2026-12-23 14:32:05 UTC"] {
            assert_eq!(clock(t), "2026-12-23 14:32:05 UTC");
        }
    }

    const COLUMNS: [Column; 3] = [
        Column::new("Name", 100),
        Column::new("PID", 50).right(),
        Column::new("CPU", 50).right().volatile(),
    ];

    fn row(name: &str, pid: u32, cpu: u32) -> Row {
        Row::new(
            pid.to_string(),
            vec![Cell::text(name), Cell::number(pid), Cell::number(cpu)],
        )
    }

    fn grid(rows: Vec<Row>) -> Grid {
        let read_utc = "2026-12-23T14:32:05.1234567Z".into();
        let mut g = Grid::new("t", "Test", Source::Live { read_utc }, &COLUMNS);
        g.rows = rows;
        g.settled()
    }

    fn marks(g: &Grid) -> Vec<(String, Option<Mark>)> {
        g.rows.iter().map(|r| (r.key.clone(), r.mark)).collect()
    }

    fn keys<'a>(g: &'a Grid, look: &Look) -> Vec<&'a str> {
        let shown = g.shown(look);
        shown.iter().map(|s| g.rows[s.row].key.as_str()).collect()
    }

    #[test]
    fn marks_live_for_one_refresh_and_closed_rows_keep_their_place() {
        let first = grid(vec![row("a", 1, 1), row("b", 2, 1), row("c", 3, 1)]);
        assert!(first.rows.iter().all(|r| r.mark.is_none()));
        // CPU changes alone mark nothing, a new name does.
        let second = grid(vec![row("a", 1, 9), row("C", 3, 1), row("d", 4, 1)]).follow(&first);
        assert_eq!(
            marks(&second),
            [
                ("1".into(), None),
                ("2".into(), Some(Mark::Closed)),
                ("3".into(), Some(Mark::Changed)),
                ("4".into(), Some(Mark::Added)),
            ]
        );
        assert_eq!((second.present(), second.marked(Mark::Closed)), (3, 1));
        let third = grid(vec![row("a", 1, 9), row("C", 3, 1), row("d", 4, 1)]).follow(&second);
        assert!(third.rows.iter().all(|r| r.mark.is_none()));
        assert_eq!(third.rows.len(), 3);
        // Closed at the very top and with nothing left.
        let last = grid(vec![]).follow(&third);
        assert_eq!((last.present(), last.rows.len()), (0, 3));
        assert_eq!(last.rows[0].key, "1");
        // A row that comes back while its trace is on screen is new again.
        let back = grid(vec![row("a", 1, 9)]).follow(&last);
        assert_eq!(marks(&back), [("1".into(), Some(Mark::Added))]);
    }

    #[test]
    fn an_unread_group_closes_and_adds_nothing() {
        let with = |group, mut r: Row| {
            r.group = group;
            r
        };
        let first = grid(vec![with("A", row("a", 1, 1)), with("B", row("b", 2, 1))]);
        let mut second = grid(vec![with("A", row("a", 1, 1))]);
        second.silent = vec!["B"];
        let second = second.follow(&first);
        assert_eq!(marks(&second), [("1".into(), None)]);
        let third = grid(vec![with("A", row("a", 1, 1)), with("B", row("b", 2, 1))]);
        assert!(third.follow(&second).rows.iter().all(|r| r.mark.is_none()));
    }

    #[test]
    fn different_tables_are_never_compared() {
        let first = grid(vec![row("a", 1, 1)]);
        let mut other = grid(vec![row("b", 2, 1)]);
        other.scope = "88".into();
        assert_eq!(marks(&other.follow(&first)), [("2".into(), None)]);
    }

    #[test]
    fn repeated_keys_stay_apart() {
        let g = grid(vec![row("a", 1, 1), row("a", 1, 1), row("a", 1, 1)]);
        let k: Vec<_> = g.rows.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(k, ["1", "1#2", "1#3"]);
    }

    #[test]
    fn missing_values_sort_last_both_ways() {
        let mut none = row("x", 7, 1);
        none.cells[1] = Cell::failed(Some("Win32 error 5".into()));
        let g = grid(vec![none, row("b", 10, 1), row("a", 9, 1)]);
        let mut look = Look::default();
        assert_eq!(keys(&g, &look), ["7", "10", "9"]);
        look.click(1, false);
        assert_eq!(keys(&g, &look), ["9", "10", "7"]);
        look.click(1, false);
        assert_eq!(keys(&g, &look), ["10", "9", "7"]);
        look.click(1, false);
        assert!(!look.sort.unwrap().descending);
        look.click(1, true);
        look.click(1, true);
        assert_eq!(look.sort, None);
    }

    #[test]
    fn addresses_sort_by_value() {
        let mut a: Vec<Cell> = ["::1", "10.0.0.2", "fe80::1%4", "9.255.0.1", "10.0.0.10"]
            .map(Cell::address)
            .into();
        a.sort_by(|a, b| compare(a, b, false));
        let t: Vec<_> = a.iter().map(|c| c.text.as_str()).collect();
        assert_eq!(
            t,
            ["9.255.0.1", "10.0.0.2", "10.0.0.10", "::1", "fe80::1%4"]
        );
    }

    #[test]
    fn filter_keeps_the_parents_of_a_hit() {
        let mut rows = vec![
            row("root", 1, 1),
            row("mid", 2, 1),
            row("Leaf", 3, 1),
            row("other", 4, 1),
        ];
        (rows[1].depth, rows[2].depth) = (1, 2);
        let g = grid(rows);
        let mut look = Look {
            filter: " leaf ".into(),
            ..Look::default()
        };
        let dim: Vec<_> = g.shown(&look).iter().map(|s| (s.row, s.dim)).collect();
        assert_eq!(dim, [(0, true), (1, true), (2, false)]);
        look.click(0, true);
        assert_eq!(keys(&g, &look), ["3"]);
        // A hidden column is not searched.
        look.filter = "4".into();
        look.chosen = Some(vec!["Name"]);
        assert!(g.shown(&look).is_empty());
    }

    #[test]
    fn branches_close_and_values_narrow() {
        let mut rows = vec![
            row("root", 1, 1),
            row("mid", 2, 1),
            row("leaf", 3, 1),
            row("other", 4, 2),
        ];
        (rows[1].depth, rows[2].depth) = (1, 2);
        let g = grid(rows);
        let mut look = Look::default();
        look.collapsed.insert("1".into());
        let nodes: Vec<_> = g.shown(&look).iter().map(|s| (s.row, s.node)).collect();
        assert_eq!(nodes, [(0, Node::Collapsed), (3, Node::Leaf)]);
        look.filter = "leaf".into();
        let nodes: Vec<_> = g.shown(&look).iter().map(|s| (s.row, s.node)).collect();
        assert_eq!(nodes, [(0, Node::Open), (1, Node::Open), (2, Node::Leaf)]);
        look.filter.clear();
        look.only = vec![(0, vec!["other".into(), "leaf".into()])];
        assert_eq!(keys(&g, &look), ["1", "2", "3", "4"]);
        look.click(0, true);
        assert_eq!(keys(&g, &look), ["3", "4"]);
        assert_eq!(g.values(0).len(), 4);
        assert_eq!(g.part(0, "mid").rows.len(), 1);
    }

    #[test]
    fn selection_and_scroll_follow_the_row() {
        let first = grid(vec![row("a", 1, 1), row("b", 2, 1), row("c", 3, 1)]);
        let look = Look {
            selected: Some("3".into()),
            ..Look::default()
        };
        assert_eq!(look.position(&first, &first.shown(&look)), Some(2));
        let next = grid(vec![row("c", 3, 1)]);
        assert_eq!(look.position(&next, &next.shown(&look)), Some(0));
        assert_eq!(anchored(&["1", "2", "3"], 1, &["0", "1", "2", "3"]), 2);
        assert_eq!(anchored(&["1", "2", "3"], 1, &["1", "3"]), 1);
        assert_eq!(anchored(&["1", "2", "3"], 2, &["7"]), 0);
        assert_eq!(anchored(&[], 0, &[]), 0);
    }

    #[test]
    fn a_pause_stops_the_readings() {
        let mut p = Pace::default();
        assert!(p.due(0));
        p.read(100);
        assert!(!p.due(2_099));
        assert!(p.due(2_100));
        p.paused = true;
        assert!(!p.due(u64::MAX));
        p.paused = false;
        assert!(p.due(2_100));
    }

    #[test]
    fn tree_returns_every_node_once() {
        // 0 <- 1 <- 2, 3 is a root, 4 and 5 form a cycle, 6 points to itself.
        let t = tree(&[None, Some(0), Some(1), None, Some(5), Some(4), Some(6)]);
        let mut all: Vec<_> = t.iter().map(|n| n.0).collect();
        assert_eq!(&t[..4], [(0, 0), (1, 1), (2, 2), (3, 0)]);
        all.sort_unstable();
        assert_eq!(all, [0, 1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn export_names_its_source_and_disarms_formulas() {
        let mut g = grid(vec![row("=cmd\tx", 1, 1), row("b", 2, 1)]);
        g.unread = vec!["TCPv6, Win32 error 5".into()];
        g.notes = vec!["Stopped after 180 seconds".into()];
        let look = Look {
            filter: "cmd".into(),
            ..Look::default()
        };
        let t = g.tsv(&look);
        assert!(t.starts_with('\u{feff}'));
        assert!(t.contains("Live \u{b7} This system \u{b7} Read at 2026-12-23 14:32:05 UTC\r\n"));
        assert!(t.contains("Live view is not evidence. Nothing is saved.\r\n"));
        assert!(t.contains(
            "Read failed: TCPv6, Win32 error 5\r\nNote: Stopped after 180 seconds\r\nFilter: "
        ));
        assert!(t.contains("Rows: 1 of 2\r\n\r\nName\tPID\tCPU\r\n'=cmd x\t1\t1\r\n"));
    }
}
