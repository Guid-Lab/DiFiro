//! What the window shows, without any call to Windows. Every change of the
//! screen goes through here, so it is tested on any system.
use difiro::category::{self, CATEGORIES, Category, Pane, Refresh};
use difiro::grid::{Column, Fact, Grid, Look, Mark, Missing, Node, Pace, Row, Shown, Source, fact};
use difiro::live::disk::{carve, files::DRIVES};
use difiro::live::memcheck;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Start,
    Collect,
    Category(&'static str),
    Search,
}

pub fn selection_profile(
    profiles: &[difiro::evidence::Profile],
    selected: &[&str],
    only: Option<(&str, &str)>,
    requested: Option<&str>,
) -> usize {
    let matches = |p: &difiro::evidence::Profile| {
        requested.is_none_or(|id| id == p.id)
            && p.event_scope.as_deref().map(|scope| ("events", scope)) == only
            && p.categories
                .iter()
                .filter(|id| category::readable(id))
                .eq(selected)
    };
    profiles.iter().position(matches).unwrap_or(profiles.len())
}

/// Reveal the context first and the checked row last, even on a one-row page.
pub fn profile_rows(
    rows: &[&str],
    before: &[&str],
    now: &[&str],
    quick: bool,
) -> Option<(usize, usize)> {
    let checked = |id: &&str| now.contains(id);
    if quick {
        return Some((
            rows.iter().rposition(checked)?,
            rows.iter().position(checked)?,
        ));
    }
    let added = |id: &&str| checked(id) && !before.contains(id);
    if let Some(first) = rows.iter().position(added) {
        return Some((rows.iter().rposition(added)?, first));
    }
    let first = rows.iter().position(checked)?;
    let last = rows.iter().rposition(checked)?;
    let removed = |id: &&str| before.contains(id) && !checked(id);
    let Some(edge) = rows.iter().position(removed) else {
        return Some((last, first));
    };
    let anchor = if last < edge {
        first
    } else {
        rows[..edge].iter().rposition(checked).unwrap_or(first)
    };
    Some((edge, anchor))
}

/// The tables of one category from one source.
#[derive(Debug, Default)]
pub struct Shelf {
    menu_count: usize,
    pub grids: Vec<Grid>,
    pub looks: Vec<Look>,
    pub shown: Vec<Vec<Shown>>,
    pub tab: usize,
    /// Reason of the last failed reading. Older rows stay on screen.
    pub failed: Option<String>,
    pub chips: Vec<bool>,
    pub values: HashSet<String>,
    /// Open folder or key. Empty is the beginning.
    pub scope: String,
    /// Folder or key to select in the next reading.
    from: Option<String>,
    /// The scope changed and has no reading yet.
    moved: bool,
    /// Table asked for by name, until a reading has it.
    wanted: Option<String>,
}

impl Shelf {
    pub fn grid(&self) -> Option<&Grid> {
        self.grids.get(self.tab)
    }
    pub fn look(&self) -> Option<&Look> {
        self.looks.get(self.tab)
    }
    pub fn rows(&self) -> &[Shown] {
        self.shown.get(self.tab).map_or(&[], Vec::as_slice)
    }
    pub fn selected(&self) -> Option<&Row> {
        let (grid, look) = (self.grid()?, self.look()?);
        let key = look.selected.as_deref()?;
        grid.rows.iter().find(|r| r.key == key)
    }

    /// Takes a new reading. Order, filter and selection stay.
    fn accept(&mut self, grids: Vec<Grid>) {
        self.take(grids);
        self.find_wanted();
    }

    /// Rows of one place never stand under the name of another.
    fn fail(&mut self, why: String) {
        if self.moved {
            self.clear();
        }
        self.failed = Some(why);
    }

    fn clear(&mut self) {
        self.grids.clear();
        self.shown.clear();
        self.menu_count = 0;
    }

    fn find_wanted(&mut self) {
        let Some(wanted) = &self.wanted else { return };
        if let Some(tab) = self.grids.iter().position(|g| g.id == wanted) {
            self.tab = tab;
            self.wanted = None;
        }
    }

    fn take(&mut self, grids: Vec<Grid>) {
        // Related tabs can repeat entries from the main table.
        self.menu_count = grids
            .iter()
            .map(|g| {
                g.rows
                    .iter()
                    .filter(|r| !r.heading && r.mark != Some(Mark::Closed))
                    .count()
            })
            .find(|&n| n != 0)
            .unwrap_or_default();
        let mut old: Vec<_> = std::mem::take(&mut self.grids);
        let moved = std::mem::take(&mut self.moved) && old.is_empty();
        if moved || old.iter().zip(&grids).any(|(a, b)| a.scope != b.scope) {
            // Another folder: nothing in it is new or gone.
            old.clear();
            let from = self.from.take();
            for (look, grid) in self.looks.iter_mut().zip(&grids) {
                look.filter.clear();
                look.collapsed.clear();
                look.selected = from
                    .as_deref()
                    .and_then(|f| at_path(grid, f))
                    .or_else(|| grid.rows.first().map(|r| r.key.clone()));
            }
            if self.looks.len() == grids.len() {
                self.grids = grids;
                self.failed = None;
                return;
            }
        }
        for (i, grid) in grids.into_iter().enumerate() {
            let before = (i < old.len()).then(|| std::mem::replace(&mut old[i], grid.clone()));
            let same = |b: &Grid| b.columns == grid.columns && b.id == grid.id;
            if !before.as_ref().is_some_and(same) {
                self.looks.truncate(i);
                self.looks.push(Look::of(&grid));
            }
            let grid = match before {
                Some(before) => grid.follow(&before),
                None => grid,
            };
            self.grids.push(grid);
        }
        self.looks.truncate(self.grids.len());
        self.tab = self.tab.min(self.grids.len().saturating_sub(1));
        self.failed = None;
    }

    /// Puts the switches into the filter and lists the visible rows again.
    fn settle(&mut self, category: Option<&Category>) {
        if let (Some(category), Some(grid)) = (category, self.grids.get(self.tab)) {
            let only = restrictions(category, grid, &self.chips, &self.values);
            if let Some(look) = self.looks.get_mut(self.tab) {
                look.only = only;
            }
        }
        self.shown = self
            .grids
            .iter()
            .zip(&self.looks)
            .map(|(g, l)| g.shown(l))
            .collect();
    }
}

/// A deleted file that can be saved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Deleted {
    Record {
        scope: String,
        entry: (u64, u16),
        name: String,
    },
    Item {
        scope: String,
        sid: String,
        content: String,
        name: String,
    },
    /// A file found by its signature.
    Carved {
        set: String,
        place: String,
        offset: u64,
        signature: String,
        sha256: Option<String>,
        name: String,
    },
}

const NOT_SAVED: &str =
    "The session keeps the values under Properties. The full event was not saved.";
pub const NOT_EVENT: &str = "This row is not an event of a log. See Properties.";
const FILE_NOT_SAVED: &str = "The session keeps the values under Properties, not the file itself.";
const PROCESS_NOT_SAVED: &str =
    "The session keeps the values under Properties. The details of a process were not saved.";
pub const NOT_FILE: &str = "This row is not a file that can be read. See Properties.";
/// Categories that show one folder, key or mail store at a time.
const WALKED: [&str; 3] = ["files", "registry", "mail"];
/// Categories that are read at a place of their own.
const PLACED: [&str; 14] = [
    "directory",
    "directoryevents",
    "handlesearch",
    "memorycheck",
    "yaramemory",
    "memorytext",
    "files",
    "registry",
    "mail",
    "filemeta",
    "contentsearch",
    "yara",
    "rulesets",
    "carved",
];
/// A version of a rule set in the store.
#[derive(Debug, PartialEq)]
pub struct RuleSet {
    pub id: String,
    pub version: String,
    pub folder: Option<String>,
    /// Another version is in use.
    pub other: bool,
}

const OPENED: [&str; 5] = [
    "Folder",
    "Mount point",
    "Key",
    "Parent folder",
    "Parent key",
];

fn at_path(grid: &Grid, path: &str) -> Option<String> {
    let at = grid.column("Path").or_else(|| grid.column("Store"))?;
    let row = grid.rows.iter().find(|r| r.cells[at].text == path)?;
    Some(row.key.clone())
}

fn restrictions(
    category: &Category,
    grid: &Grid,
    chips: &[bool],
    values: &HashSet<String>,
) -> Vec<(usize, Vec<String>)> {
    let mut only: Vec<(usize, Vec<String>)> = Vec::new();
    let mut columns: Vec<&str> = category.chips.iter().map(|c| c.column).collect();
    columns.dedup();
    for name in columns {
        let Some(column) = grid.column(name) else {
            continue;
        };
        let of = || {
            let all = category.chips.iter().zip(chips);
            all.filter(|(c, _)| c.column == name)
        };
        // The switches as the category opens them restrict nothing.
        if of().all(|(c, on)| c.on == *on) {
            continue;
        }
        let pressed = of().filter(|(_, on)| **on).flat_map(|(c, _)| c.values);
        only.push((column, pressed.map(|v| (*v).to_owned()).collect()));
    }
    let menu = category.menu.and_then(|(_, name)| grid.column(name));
    if let (Some(column), false) = (menu, values.is_empty()) {
        let mut wanted: Vec<String> = values.iter().cloned().collect();
        wanted.sort();
        match only.iter_mut().find(|(c, _)| *c == column) {
            Some((_, list)) => list.retain(|v| wanted.contains(v)),
            None => only.push((column, wanted)),
        }
    }
    only
}

/// One line of the category list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub text: String,
    pub state: String,
    pub target: Target,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Group(&'static str),
    Category(&'static str),
}

/// What the reader has to read next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    generation: u64,
    pub background: bool,
    pub category: &'static str,
    /// Folder or key to read.
    pub scope: String,
    /// `modules:PID:START` or a category that the lower part shows.
    pub also: Option<String>,
    /// Only the lower part changed.
    pub only_also: bool,
}

/// What a reading brought back.
pub struct Read {
    pub page: Option<Result<Vec<Grid>, String>>,
    pub also: Option<Result<Grid, String>>,
}

/// The table in the lower part of the window.
#[derive(Debug, Default)]
pub struct Child {
    pub of: String,
    pub grid: Option<Grid>,
    pub look: Look,
    pub shown: Vec<Shown>,
    pub failed: Option<String>,
}

pub enum Opened {
    Live,
    Session {
        caption: String,
        /// Libraries of the one process that the session holds.
        modules: Option<Box<Grid>>,
    },
}

pub struct Model {
    pub place: Place,
    pub opened: Opened,
    pub rights: difiro::rights::Rights,
    pub pages: HashMap<&'static str, Shelf>,
    pub closed: HashSet<&'static str>,
    pub pace: Pace,
    pub comfortable: bool,
    pub pane: Pane,
    pub child: Child,
    pub busy: bool,
    loading: Option<&'static str>,
    generation: u64,
    back: Vec<(Place, String)>,
    forward: Vec<(Place, String)>,
    /// Row whose content the user shows from a byte of their choice.
    at: Option<(String, u64)>,
    /// A reading that the user asked for by hand.
    forced: Option<&'static str>,
    pub search: Shelf,
    pub searched: String,
    searched_scope: Vec<String>,
    /// Category and key behind each row of the search.
    hits: Vec<(&'static str, usize, String)>,
}

impl Model {
    pub fn new(rights: difiro::rights::Rights) -> Self {
        Self {
            place: Place::Start,
            opened: Opened::Live,
            rights,
            pages: HashMap::new(),
            closed: category::CLOSED.into_iter().collect(),
            pace: Pace::default(),
            comfortable: false,
            pane: Pane::Properties,
            child: Child::default(),
            busy: false,
            loading: None,
            generation: 0,
            back: Vec::new(),
            forward: Vec::new(),
            at: None,
            forced: None,
            search: Shelf::default(),
            searched: String::new(),
            searched_scope: Vec::new(),
            hits: Vec::new(),
        }
    }

    pub fn live(&self) -> bool {
        matches!(self.opened, Opened::Live)
    }

    pub fn category(&self) -> Option<&'static Category> {
        match self.place {
            Place::Category(id) => category::find(id),
            _ => None,
        }
    }

    pub fn shelf(&self) -> Option<&Shelf> {
        match self.place {
            Place::Start | Place::Collect => None,
            Place::Category(id) => self.pages.get(id),
            Place::Search => Some(&self.search),
        }
    }

    fn shelf_mut(&mut self) -> Option<&mut Shelf> {
        match self.place {
            Place::Start | Place::Collect => None,
            Place::Category(id) => self.pages.get_mut(id),
            Place::Search => Some(&mut self.search),
        }
    }

    /// Opens a place and remembers the one before it.
    pub fn go(&mut self, place: Place) {
        if place == self.place {
            return;
        }
        self.back.push(self.here());
        self.forward.clear();
        self.enter(place);
    }

    fn enter(&mut self, place: Place) {
        self.place = place;
        self.child = Child::default();
        let Some(category) = self.category() else {
            self.pane = Pane::Properties;
            return;
        };
        self.closed.remove(category.group);
        // Of the details of a process, a session keeps only the DLLs.
        let kept = |p: &&Pane| **p == Pane::Modules || p.of_process().is_none();
        self.pane = match self.live() {
            true => category.panes[0],
            false => *category
                .panes
                .iter()
                .find(kept)
                .unwrap_or(&Pane::Properties),
        };
        let shelf = self.pages.entry(category.id).or_default();
        if shelf.chips.len() != category.chips.len() {
            shelf.chips = category.chips.iter().map(|c| c.on).collect();
        }
        if self.live() && category.refresh == Refresh::Live {
            // A category that comes back on screen is read at once.
            self.pace.hurry();
        }
        self.settle_child();
    }

    pub fn here(&self) -> (Place, String) {
        let scope = self.shelf().map(|s| s.scope.clone());
        (self.place, scope.unwrap_or_default())
    }

    /// Path of the selected folder, key or mail store.
    pub fn folder(&self) -> Option<String> {
        let c = self.category().filter(|c| WALKED.contains(&c.id))?;
        if !self.live() {
            return None;
        }
        let shelf = self.pages.get(c.id)?;
        let (grid, row) = (shelf.grid()?, shelf.selected()?);
        let text = |name| Some(&row.cells[grid.column(name)?].text);
        if c.id == "mail" {
            let listed = grid.id == "stores" && shelf.scope.is_empty();
            return text("Store").filter(|_| listed).cloned();
        }
        let kind = text("Type")?.as_str();
        if !OPENED.contains(&kind) && !DRIVES.contains(&kind) {
            return None;
        }
        let path = &row.cells[grid.column("Path")?];
        Some(if path.missing.is_some() {
            String::new()
        } else {
            path.text.clone()
        })
    }

    /// The folder or key above the open one.
    pub fn above(&self) -> Option<String> {
        let c = self.category().filter(|c| WALKED.contains(&c.id))?;
        if !self.live() {
            return None;
        }
        let shelf = self.pages.get(c.id)?;
        let grid = shelf.grid().filter(|_| !shelf.scope.is_empty())?;
        if c.id == "mail" {
            return Some(String::new());
        }
        let up = grid.rows.iter().find(|r| r.cells[0].text == "..")?;
        let path = &up.cells[grid.column("Path")?];
        Some(match path.missing {
            Some(_) => String::new(),
            None => path.text.clone(),
        })
    }

    /// Opens a folder or a key.
    pub fn walk(&mut self, scope: String) {
        let here = self.here();
        if here.1 != scope {
            self.back.push(here);
            self.forward.clear();
            self.scope(scope);
        }
    }

    /// The open category as `ID[/TABLE][:SCOPE]`, as `start_at` reads it.
    pub fn address(&self) -> Option<String> {
        let id = self.category()?.id;
        let table = match self.shelf().filter(|s| s.tab != 0).and_then(Shelf::grid) {
            Some(grid) => format!("/{}", grid.id),
            None => String::new(),
        };
        Some(match self.here().1 {
            scope if scope.is_empty() => format!("{id}{table}"),
            scope => format!("{id}{table}:{scope}"),
        })
    }

    /// The line next to the title: the open place in words, or what the category holds.
    pub fn about(&self) -> String {
        let Some(category) = self.category() else {
            return String::new();
        };
        let (_, scope) = self.here();
        match (category.id, scope.rsplit_once('|')) {
            _ if scope.is_empty() => category.about.to_owned(),
            ("contentsearch", Some((query, folder))) => {
                let words = query.split_once(' ').map_or(query, |(_, words)| words);
                format!("\"{words}\" in {folder}")
            }
            ("handlesearch", _) => format!("\"{scope}\" in every process"),
            ("memorycheck", _) if scope == memcheck::EVERY => "Every process".into(),
            ("memorycheck", _) => {
                let pid = scope.split(':').next().unwrap_or_default();
                format!("Process {pid}")
            }
            ("yaramemory", Some((rules, memcheck::EVERY))) => {
                format!("Every process, rules from {rules}")
            }
            ("yaramemory", Some((rules, who))) => {
                let pid = who.split(':').next().unwrap_or_default();
                format!("Process {pid}, rules from {rules}")
            }
            ("memorytext", Some((query, who))) => {
                let pid = who.split(':').next().unwrap_or_default();
                match query.split_once(' ') {
                    Some(("all", length)) => {
                        format!("Process {pid}, every text from {length} characters")
                    }
                    Some((_, words)) => format!("\"{words}\" in process {pid}"),
                    None => format!("Process {pid}"),
                }
            }
            ("yara", Some((rules, folder))) => format!("{folder}, rules from {rules}"),
            ("carved", _) => match carve::request(&scope) {
                Ok(q) if q.whole => format!("{}, used clusters too", q.place),
                Ok(q) => format!("{}, used clusters left out", q.place),
                Err(_) => scope,
            },
            (id, _) if category::of_a_drive(id) => format!("{}, drive {scope}", category.about),
            _ => scope,
        }
    }

    /// The open category when it shows the structures of a drive.
    pub fn of_a_drive(&self) -> Option<&'static str> {
        let id = self.category().filter(|_| self.live())?.id;
        category::of_a_drive(id).then_some(id)
    }

    pub fn needs_target(&self) -> bool {
        self.live()
            && self
                .category()
                .is_some_and(|c| scan_command(c.id).is_some())
            && self.shelf().is_none_or(|s| s.scope.is_empty())
    }

    pub fn can_save(&self) -> bool {
        self.live()
            && !self.needs_target()
            && self
                .category()
                .is_some_and(|c| difiro::evidence::categories().any(|id| id == c.id))
    }

    pub fn start_at(&mut self, address: &str) {
        let (id, scope) = address.split_once(':').unwrap_or((address, ""));
        let (id, table) = id.split_once('/').unwrap_or((id, ""));
        let Some(category) = category::find(id) else {
            return;
        };
        self.go(Place::Category(category.id));
        if !scope.is_empty() && (PLACED.contains(&id) || category::of_a_drive(id)) {
            self.walk(scope.to_owned());
            // Asked for by name, so it is read again even when it is already open.
            self.refresh();
        }
        if !table.is_empty() {
            let shelf = self.pages.entry(category.id).or_default();
            shelf.wanted = Some(table.to_owned());
            shelf.find_wanted();
            self.settle();
        }
    }

    fn scope(&mut self, scope: String) {
        let Some(id) = self.category().map(|c| c.id) else {
            return;
        };
        let live = self.live();
        let shelf = self.pages.entry(id).or_default();
        if live && shelf.scope != scope {
            if id == "mail" {
                // The messages of an open store, or the list of stores.
                shelf.tab = usize::from(!scope.is_empty());
            }
            shelf.from = Some(std::mem::replace(&mut shelf.scope, scope));
            shelf.failed = None;
            shelf.moved = true;
            // A folder opens at once. A search can take minutes.
            if !WALKED.contains(&id) {
                shelf.clear();
            }
            self.forced = Some(id);
        }
    }

    pub fn step(&mut self, back: bool) {
        let from = if back {
            &mut self.back
        } else {
            &mut self.forward
        };
        if let Some((place, scope)) = from.pop() {
            let here = self.here();
            if back {
                self.forward.push(here);
            } else {
                self.back.push(here);
            }
            if place != self.place {
                self.enter(place);
            }
            self.scope(scope);
        }
    }

    pub fn can_step(&self, back: bool) -> bool {
        !if back { &self.back } else { &self.forward }.is_empty()
    }

    fn pending(&self, id: &str) -> bool {
        self.pages
            .get(id)
            .is_none_or(|s| s.grids.is_empty() && s.failed.is_none())
    }

    pub fn state(&self, c: &Category) -> String {
        if let Some(shelf) = self.pages.get(c.id) {
            if shelf.failed.is_some() {
                return Missing::ReadFailed.label().into();
            }
            if let Some(first) = shelf.grids.first() {
                if shelf.menu_count == 0 && first.empty != Missing::NoEntries {
                    return first.empty.label().into();
                }
                let partial = shelf.grids.iter().any(|g| !g.unread.is_empty());
                return format!("{}{}", shelf.menu_count, if partial { "*" } else { "" });
            }
        }
        match c.refresh {
            _ if !self.live() => "No data",
            _ if scan_command(c.id).is_some() => "Ready",
            Refresh::FromFile => "From file",
            _ if !category::readable(c.id) => "Choose set",
            _ => "…",
        }
        .into()
    }

    fn progress(&self) -> Option<(usize, usize)> {
        if !self.live() || !matches!(self.place, Place::Category(_) | Place::Search) {
            return None;
        }
        let mut total = 0;
        let mut pending = 0;
        for c in CATEGORIES
            .iter()
            .filter(|c| category::readable(c.id) && scan_command(c.id).is_none())
        {
            total += 1;
            pending += usize::from(self.pending(c.id));
        }
        Some((total - pending, total))
    }

    /// Keep a single slow read off the interactive queue. Never queue the whole
    /// catalog: the user may change source, pause or open a category directly.
    pub fn preload(&mut self) -> Option<Ask> {
        if self.busy
            || self.loading.is_some()
            || self.pace.paused
            || !self.live()
            || !matches!(self.place, Place::Category(_) | Place::Search)
        {
            return None;
        }
        let c = CATEGORIES
            .iter()
            .filter(|c| {
                self.pending(c.id) && category::readable(c.id) && scan_command(c.id).is_none()
            })
            .min_by_key(|c| match c.refresh {
                Refresh::Live => 0,
                Refresh::OnEntry => 1,
                _ => 2,
            })?;
        self.loading = Some(c.id);
        Some(Ask {
            generation: self.generation,
            background: true,
            category: c.id,
            scope: self
                .pages
                .get(c.id)
                .map(|s| s.scope.clone())
                .unwrap_or_default(),
            also: None,
            only_also: false,
        })
    }

    pub fn lines(&self) -> Vec<Line> {
        let mut out = Vec::new();
        for group in category::GROUPS {
            let of = || CATEGORIES.iter().filter(|c| c.group == group);
            let closed = self.closed.contains(group);
            let [open, shut] = signs();
            let sign = if closed { shut } else { open };
            out.push(Line {
                text: format!("{sign} {group}"),
                state: if closed {
                    of().count().to_string()
                } else {
                    String::new()
                },
                target: Target::Group(group),
            });
            if !closed {
                out.extend(of().map(|c| Line {
                    text: format!("     {}", c.title),
                    state: self.state(c),
                    target: Target::Category(c.id),
                }));
            }
        }
        out
    }

    pub fn toggle(&mut self, group: &'static str, close: Option<bool>) {
        let close = close.unwrap_or(!self.closed.contains(group));
        if close {
            self.closed.insert(group);
        } else {
            self.closed.remove(group);
        }
    }

    /// Lists the visible rows again after a change of the filter or order.
    pub fn settle(&mut self) {
        let category = self.category();
        if let Some(shelf) = self.shelf_mut() {
            shelf.settle(category);
        }
        self.settle_child();
    }

    /// Changes how the table is seen.
    pub fn look(&mut self, change: impl FnOnce(&mut Look, &Grid)) {
        if let Some(shelf) = self.shelf_mut() {
            let tab = shelf.tab;
            if let (Some(look), Some(grid)) = (shelf.looks.get_mut(tab), shelf.grids.get(tab)) {
                change(look, grid);
            }
        }
        self.settle();
    }

    pub fn is_tree(&self) -> bool {
        let grid = self.shelf().and_then(Shelf::grid);
        grid.is_some_and(|g| g.id == "processes" || g.rows.iter().any(|r| r.depth > 0))
    }

    pub fn switch(&mut self, chip: usize) {
        if let Some(on) = self.shelf_mut().and_then(|s| s.chips.get_mut(chip)) {
            *on = !*on;
        }
        self.settle();
    }

    pub fn allow(&mut self, value: Option<&str>) {
        if let Some(shelf) = self.shelf_mut() {
            match value {
                None => shelf.values.clear(),
                Some(v) if !shelf.values.remove(v) => {
                    shelf.values.insert(v.into());
                }
                Some(_) => {}
            }
        }
        self.settle();
    }

    /// Shows every row again.
    pub fn clear(&mut self) {
        let category = self.category();
        if let Some(shelf) = self.shelf_mut() {
            shelf.values.clear();
            if let Some(c) = category {
                shelf.chips = c.chips.iter().map(|c| c.on).collect();
            }
        }
        self.look(|look, _| look.filter.clear());
    }

    #[cfg(test)]
    pub fn filtered(&self) -> bool {
        let look = self.shelf().and_then(Shelf::look);
        look.is_some_and(|l| !l.filter.is_empty() || !l.only.is_empty())
    }

    pub fn select(&mut self, row: Option<usize>) {
        let key = self.shelf().and_then(|s| {
            let shown = s.rows().get(row?)?;
            Some(s.grid()?.rows[shown.row].key.clone())
        });
        if let Some(shelf) = self.shelf_mut() {
            let tab = shelf.tab;
            if let Some(look) = shelf.looks.get_mut(tab) {
                look.selected = key;
            }
        }
        self.settle_child();
    }

    /// Opens or closes a branch. False when there is nothing to do.
    pub fn branch(&mut self, open: bool) -> bool {
        let Some((key, node)) = self.shelf().and_then(|s| {
            let look = s.look().filter(|l| l.sort.is_none())?;
            let at = look.position(s.grid()?, s.rows())?;
            Some((look.selected.clone()?, s.rows()[at].node))
        }) else {
            return false;
        };
        let wanted = if open { Node::Collapsed } else { Node::Open };
        if node != wanted {
            return false;
        }
        self.look(|look, _| {
            if open {
                look.collapsed.remove(&key);
            } else {
                look.collapsed.insert(key);
            }
        });
        true
    }

    /// Opens every closed branch below the selected row.
    pub fn open_all_below(&mut self) {
        self.look(|look, grid| {
            let key = look.selected.as_deref();
            let Some(at) = grid.rows.iter().position(|r| Some(r.key.as_str()) == key) else {
                return;
            };
            let depth = grid.rows[at].depth;
            look.collapsed.remove(&grid.rows[at].key);
            for row in grid.rows[at + 1..].iter().take_while(|r| r.depth > depth) {
                look.collapsed.remove(&row.key);
            }
        });
    }

    /// A tab of a page, the next one or the one before.
    pub fn turn(&mut self, tab: usize) {
        if let Some(shelf) = self.shelf_mut().filter(|s| tab < s.grids.len()) {
            shelf.tab = tab;
            shelf.wanted = None;
        }
        self.settle();
    }

    // Lower part.

    pub fn show_pane(&mut self, pane: Pane) {
        self.pane = pane;
        self.settle_child();
    }

    /// PID and start time of the selected process.
    fn process(&self) -> Option<(String, String)> {
        let shelf = self.pages.get("processes")?;
        let fact = |name: &str| {
            let row = shelf.selected()?;
            let grid = shelf.grid()?;
            Some(row.cells[grid.column(name)?].text.clone())
        };
        let start = shelf.selected()?.key.split('|').nth(1).unwrap_or("");
        Some((fact("PID")?, start.to_owned()))
    }

    /// Name of the reading that the lower part needs.
    fn wanted(&self) -> Option<String> {
        match self.pane {
            Pane::EventData | Pane::Xml => return self.event(),
            pane if pane.of_file() => return self.content(),
            _ => {}
        }
        if self.place != Place::Category("processes") {
            return None;
        }
        let (pid, start) = self.process()?;
        if let Some(page) = self.pane.of_process() {
            let known = !start.is_empty() && start.bytes().all(|b| b.is_ascii_digit());
            return Some(match known {
                true => format!("{page}:{pid}:{start}"),
                false => format!("{page}:{pid}"),
            });
        }
        match self.pane {
            Pane::Connections => Some("connections".into()),
            Pane::Services => Some("services".into()),
            _ => None,
        }
    }

    /// PID and start time of the selected process of this system.
    pub fn running(&self) -> Option<(u32, Option<u64>)> {
        if !self.live() || self.place != Place::Category("processes") {
            return None;
        }
        let (pid, start) = self.process()?;
        Some((pid.parse().ok()?, start.parse().ok()))
    }

    /// Name of the reading of the selected event.
    fn event(&self) -> Option<String> {
        let (shelf, category) = (self.shelf()?, self.category()?);
        if !category.panes.contains(&self.pane) {
            return None;
        }
        let (row, grid) = (shelf.selected()?, shelf.grid()?);
        let text = |name: &str| {
            let cell = &row.cells[grid.column(name)?];
            cell.missing.is_none().then(|| cell.text.replace(',', ""))
        };
        let log = text("Log").or_else(|| text("Channel"))?;
        let table = match self.pane {
            Pane::Xml => "xml",
            _ => "data",
        };
        Some(format!("event/{table}:{log}:{}", text("Record ID")?))
    }

    /// The selected file and the byte that its content is shown from.
    pub fn file(&self) -> Option<(String, u64)> {
        let (shelf, category) = (self.shelf()?, self.category()?);
        if !category.panes.contains(&Pane::Hex) {
            return None;
        }
        let (row, grid) = (shelf.selected()?, shelf.grid()?);
        let text = |name: &str| {
            let cell = &row.cells[grid.column(name)?];
            cell.missing.is_none().then_some(cell.text.as_str())
        };
        if text("Type").is_some_and(|kind| kind != "File") {
            return None;
        }
        let path = text("Path")?.to_owned();
        let at = match &self.at {
            Some((key, at)) if *key == row.key => *at,
            _ => text("Offset")
                .and_then(|v| u64::from_str_radix(v.strip_prefix("0x")?, 16).ok())
                .unwrap_or(0),
        };
        Some((path, at & !15))
    }

    /// The selected deleted record or Recycle Bin item with content.
    pub fn deleted(&self) -> Option<Deleted> {
        self.category()
            .filter(|c| self.live() && matches!(c.id, "deleted" | "carved"))?;
        let shelf = self.shelf()?;
        let (row, grid) = (shelf.selected()?, shelf.grid()?);
        let text = |name: &str| {
            let cell = &row.cells[grid.column(name)?];
            cell.missing.is_none().then(|| cell.text.clone())
        };
        let number = |name| text(name).map(|t| t.replace(',', ""));
        let scope = shelf.scope.clone();
        if grid.id == "fragments" {
            let entry = number("Entry")?.parse().ok()?;
            return Some(Deleted::Record {
                scope,
                entry: (entry, number("Sequence")?.parse().ok()?),
                name: text("Name").unwrap_or_default(),
            });
        }
        if grid.id == "carved" {
            text("Saving").filter(|s| s.starts_with("Can be saved"))?;
            let q = carve::request(&scope).ok()?;
            let offset = number("Offset")?.parse().ok()?;
            let extension = text("Extension").filter(|e| !e.is_empty());
            return Some(Deleted::Carved {
                set: q.set.to_owned(),
                place: q.place.to_owned(),
                offset,
                signature: text("Signature")?,
                sha256: text("SHA-256"),
                name: format!("offset-{offset}.{}", extension.as_deref().unwrap_or("bin")),
            });
        }
        if grid.id != "recycle" {
            return None;
        }
        let content = text("Content File")?;
        let path = text("Original Path").unwrap_or_default();
        let name = path.rsplit('\\').next().filter(|n| !n.is_empty());
        Some(Deleted::Item {
            scope,
            sid: text("SID")?,
            name: name.unwrap_or(&content).to_owned(),
            content,
        })
    }

    /// The selected version of a rule set.
    pub fn rule_set(&self) -> Option<RuleSet> {
        self.category().filter(|c| c.id == "rulesets")?;
        let shelf = self.shelf()?;
        let (row, grid) = (shelf.selected()?, shelf.grid()?);
        let text = |name: &str| {
            let cell = &row.cells[grid.column(name)?];
            cell.missing.is_none().then(|| cell.text.clone())
        };
        Some(RuleSet {
            id: text("Id")?,
            version: text("Version")?,
            folder: text("Kept in"),
            other: text("In use").is_some_and(|used| used == "No"),
        })
    }

    /// Signature set and place that a search for deleted files begins with.
    pub fn place_of_deleted(&self) -> (String, String) {
        let Some(c) = self.category().filter(|_| self.live()) else {
            return Default::default();
        };
        let (_, scope) = self.here();
        if category::of_a_drive(c.id) {
            return (String::new(), scope);
        }
        match carve::request(&scope) {
            Ok(q) if c.id == "carved" => (q.set.to_owned(), q.place.to_owned()),
            _ => Default::default(),
        }
    }

    /// Folder or file that a search or a list of metadata begins with.
    pub fn place_of_files(&self) -> Option<String> {
        let c = self
            .category()
            .filter(|c| self.live() && c.panes.contains(&Pane::Hex))?;
        self.file().map(|(path, _)| path).or_else(|| {
            let folder = self.folder().filter(|f| !f.is_empty());
            folder.or_else(|| (c.id == "files").then(|| self.here().1))
        })
    }

    /// Shows the content of the selected file from another byte.
    pub fn show_from(&mut self, at: u64) {
        let Some(key) = self
            .shelf()
            .and_then(Shelf::selected)
            .map(|r| r.key.clone())
        else {
            return;
        };
        self.at = Some((key, at));
        if !matches!(self.pane, Pane::Hex | Pane::Strings) {
            self.pane = Pane::Hex;
        }
        self.child = Child::default();
        self.settle_child();
    }

    /// Name of the reading of the selected file.
    fn content(&self) -> Option<String> {
        let (path, at) = self.file()?;
        let page = match self.pane {
            Pane::Metadata => return Some(format!("metadata:{path}")),
            Pane::Holders => return Some(format!("holders:{path}")),
            Pane::Strings => "strings",
            _ => "hex",
        };
        Some(format!("{page}:0x{at:X}:{path}"))
    }

    /// Builds the table of the lower part from what is already read.
    fn settle_child(&mut self) {
        let wanted = self.wanted();
        let key = self
            .shelf()
            .and_then(Shelf::selected)
            .map(|r| r.key.clone());
        let of = format!("{:?} {}", self.pane, key.unwrap_or_default());
        if of != self.child.of {
            let look = Look::default();
            self.child = Child {
                of,
                look,
                ..Child::default()
            };
        }
        if let (Some(id), Opened::Session { modules, .. }) = (&wanted, &self.opened)
            && let Some(scope) = id.strip_prefix("modules:")
        {
            self.child.grid = modules.as_deref().cloned().filter(|g| g.scope == scope);
            return self.child.settle();
        }
        let id = match wanted.as_deref() {
            Some(id @ ("connections" | "services")) => id,
            Some(id) if id.starts_with("event/") && !self.live() => {
                self.child.failed = Some(NOT_SAVED.into());
                return self.child.settle();
            }
            Some(_) if self.pane.of_file() && !self.live() => {
                self.child.failed = Some(FILE_NOT_SAVED.into());
                return self.child.settle();
            }
            Some(_) if self.pane.of_process().is_some() && !self.live() => {
                self.child.failed = Some(PROCESS_NOT_SAVED.into());
                return self.child.settle();
            }
            None if self.pane.of_file() || matches!(self.pane, Pane::EventData | Pane::Xml) => {
                let some = self.shelf().and_then(Shelf::selected).is_some();
                let why = if self.pane.of_file() {
                    NOT_FILE
                } else {
                    NOT_EVENT
                };
                self.child.failed = some.then(|| why.into());
                return self.child.settle();
            }
            _ => return self.child.settle(),
        };
        let shelf = self.pages.get(id);
        let part = self.part(id);
        self.child.failed = match part {
            None => shelf.and_then(|s| s.failed.clone()),
            Some(_) => None,
        };
        self.child.grid = part;
        self.child.settle();
    }

    fn accept_child(&mut self, id: &str, read: Result<Grid, String>) {
        if self.wanted().as_deref() != Some(id) {
            return; // the user has already gone on
        }
        match read {
            Ok(grid) => {
                self.child.failed = None;
                self.child.grid = Some(match self.child.grid.take() {
                    Some(before) => grid.follow(&before),
                    None => grid,
                });
            }
            Err(why) => {
                self.child.failed = Some(why);
                self.child.grid = None;
            }
        }
        self.child.settle();
    }

    /// Facts of the selected row for the two plain panes.
    pub fn facts(&self) -> Vec<Fact> {
        let shelf = self.shelf();
        let Some(row) = shelf.and_then(Shelf::selected) else {
            return vec![fact(self.pane.title(), "Select a row.")];
        };
        if self.pane != Pane::Provenance {
            let grid = shelf.and_then(Shelf::grid);
            return grid.map(|g| g.facts(row)).unwrap_or_default();
        }
        let mut out = row.provenance.clone();
        if let Some(grid) = shelf.and_then(Shelf::grid) {
            out.insert(0, fact("Source", grid.source.caption()));
        }
        out
    }

    pub fn pane_title(&self, pane: Pane) -> String {
        let count = match pane {
            Pane::Properties | Pane::Provenance | Pane::EventData | Pane::Xml => None,
            Pane::General | Pane::Metadata | Pane::Hex => None,
            _ if pane == self.pane => self.child.grid.as_ref().map(Grid::present),
            Pane::Connections => self.part("connections").map(|g| g.present()),
            Pane::Services => self.part("services").map(|g| g.present()),
            _ => None,
        };
        match count {
            Some(n) => format!("{} ({n})", pane.title()),
            None => pane.title().into(),
        }
    }

    /// Rows of another category that belong to the selected process.
    fn part(&self, id: &str) -> Option<Grid> {
        let (pid, _) = self.process()?;
        let grid = self.pages.get(id).and_then(Shelf::grid)?;
        let column = grid.column(match id {
            "services" => "PID",
            _ => "Process ID",
        })?;
        Some(grid.part(column, &pid))
    }

    // Readings.

    /// Reads by hand. A pause does not stop it.
    pub fn refresh(&mut self) {
        if let Some(c) = self.category().filter(|_| self.live()) {
            self.forced = Some(c.id);
        }
    }

    /// The next reading, when one is due and none is running.
    pub fn next(&mut self, now_ms: u64) -> Option<Ask> {
        if self.busy || !self.live() {
            return None;
        }
        let c = self.category().filter(|c| category::readable(c.id))?;
        if self.needs_target() || self.loading == Some(c.id) {
            return None;
        }
        let never = self.pending(c.id);
        let due = match c.refresh {
            Refresh::Live => self.pace.due(now_ms),
            Refresh::OnEntry | Refresh::OnDemand => never,
            Refresh::FromFile => false,
        };
        let forced = self.forced.take_if(|id| *id == c.id).is_some();
        let also = self.wanted().filter(|id| self.loading != Some(id.as_str()));
        let empty = also.is_some() && self.child.grid.is_none() && self.child.failed.is_none();
        // Pause holds what refreshes by itself, not the event that was selected.
        let held = self.pace.paused && matches!(c.refresh, Refresh::Live);
        if !(due || forced || empty && !held) {
            return None;
        }
        self.busy = true;
        Some(Ask {
            generation: self.generation,
            background: false,
            category: c.id,
            scope: self
                .pages
                .get(c.id)
                .map_or(String::new(), |s| s.scope.clone()),
            also,
            only_also: !due && !forced,
        })
    }

    /// Takes the results of a finished reading.
    pub fn finish(&mut self, ask: &Ask, read: Read, now_ms: u64) {
        if ask.generation != self.generation || !self.live() {
            return;
        }
        if ask.background {
            self.loading = None;
        } else {
            self.busy = false;
        }
        let scope = self.pages.get(ask.category).map(|s| &s.scope);
        let asked = scope.is_none_or(|s| *s == ask.scope);
        if let Some(page) = read.page.filter(|_| asked) {
            self.accept(ask.category, page);
            if self.place == Place::Category(ask.category) {
                self.pace.read(now_ms);
            }
        }
        match (&ask.also, read.also) {
            (Some(id), Some(grid)) if id.contains(':') => self.accept_child(id, grid),
            (Some(id), Some(grid)) => {
                if let Some(c) = category::find(id) {
                    self.accept(c.id, grid.map(|g| vec![g]));
                }
            }
            _ => {}
        }
        self.settle_child();
    }

    fn accept(&mut self, id: &'static str, read: Result<Vec<Grid>, String>) {
        let category = category::find(id);
        let shelf = self.pages.entry(id).or_default();
        match read {
            Ok(grids) if grids.is_empty() => shelf.fail("The reader returned no table.".into()),
            Ok(grids) => {
                if shelf.chips.is_empty() {
                    let all = category.map_or(&[][..], |c| c.chips);
                    shelf.chips = all.iter().map(|c| c.on).collect();
                }
                shelf.accept(grids);
                shelf.settle(category);
            }
            Err(why) => shelf.fail(why),
        }
    }

    pub fn open_session(
        &mut self,
        caption: String,
        pages: Vec<(&'static str, Vec<Grid>)>,
        modules: Option<Grid>,
    ) {
        let first = pages.first().map(|p| p.0);
        self.leave_source();
        self.opened = Opened::Session {
            caption,
            modules: modules.map(Box::new),
        };
        for (id, grids) in pages {
            let scope = grids.first().map(|g| g.scope.clone());
            self.accept(id, Ok(grids));
            // The category of a session can hold one folder only.
            if let Some(shelf) = self.pages.get_mut(id) {
                shelf.scope = scope.unwrap_or_default();
            }
        }
        self.closed.clear();
        self.go(first.map_or(Place::Start, Place::Category));
    }

    pub fn open_live(&mut self) {
        if !self.live() || self.place == Place::Start {
            self.leave_source();
            self.closed = category::CLOSED.into_iter().collect();
        }
    }

    fn leave_source(&mut self) {
        self.generation += 1;
        self.loading = None;
        self.forced = None;
        self.busy = false;
        self.pace.paused = false;
        self.pages.clear();
        self.back.clear();
        self.forward.clear();
        self.search = Shelf::default();
        self.hits.clear();
        self.opened = Opened::Live;
        self.enter(Place::Start);
    }

    // Texts.

    pub fn source_text(&self, brief: bool) -> String {
        match &self.opened {
            Opened::Session { caption, .. } if brief => {
                let parts: Vec<_> = caption.split(" · ").take(2).collect();
                parts.join(" · ")
            }
            Opened::Session { caption, .. } => caption.clone(),
            Opened::Live => match self.shelf().and_then(Shelf::grid).map(|g| &g.source) {
                Some(Source::Live { read_utc }) if self.place != Place::Search => {
                    let time = difiro::grid::clock(read_utc);
                    let time = time.split_once(' ').map_or(time.as_str(), |t| t.1);
                    if brief {
                        format!("Live · {time}")
                    } else {
                        format!("Live · This system · Read at {time}")
                    }
                }
                _ if brief => "Live".into(),
                _ => "Live · This system".into(),
            },
        }
    }

    /// The line above the table.
    pub fn notice(&self) -> Message {
        let shelf = self.shelf();
        let message = |tone, parts| Message { tone, parts };
        if let Some(why) = shelf.and_then(|s| s.failed.as_ref()) {
            let mut parts = vec![format!("Read failed. {}", sentence(why))];
            if shelf.is_some_and(|s| !s.grids.is_empty()) {
                parts.push("The table shows the reading before it.".into());
            }
            return message(Tone::Failed, parts);
        }
        let grid = shelf.and_then(Shelf::grid);
        let limits = grid.map(limits).unwrap_or_default();
        if let Some(grid) = grid.filter(|g| !g.unread.is_empty()) {
            let mut parts: Vec<_> = grid.unread.iter().map(|u| gap(u)).collect();
            parts[0].insert_str(0, "Partial result. ");
            if self.live() && self.rights != difiro::rights::Rights::Administrator {
                parts.push("DiFiro does not run as administrator.".into());
            }
            parts.extend(limits);
            return message(Tone::Partial, parts);
        }
        if self.place == Place::Search {
            return message(Tone::Limits, self.searched_scope.clone());
        }
        let own = self.category().and_then(|c| c.notice).unwrap_or_default();
        let mut parts = sentences(own);
        parts.extend(limits);
        if !parts.is_empty() {
            return message(Tone::Limits, parts);
        }
        let usual = match grid {
            Some(grid) => grid.source.warning(),
            None => Source::Live {
                read_utc: String::new(),
            }
            .warning(),
        };
        message(Tone::Usual, sentences(usual))
    }

    /// Why the table is empty.
    pub fn empty_text(&self) -> String {
        let Some(c) = self.category() else {
            return "No match. Try a shorter text.".into();
        };
        let shelf = self.shelf();
        if self.needs_target() {
            return match c.id {
                "yara" => {
                    "Select Scan files to review the target and the preselected DiFiro rules."
                }
                "yaramemory" => "Select Scan memory to check running processes with DiFiro rules.",
                "memorycheck" => "Select Check memory to check all accessible processes.",
                "handlesearch" => "Select Find handle to enter a name or part of a name.",
                "contentsearch" => "Select Find in files to enter text or bytes.",
                "filemeta" => "Select List metadata to choose a file or folder.",
                _ => "Select Find deleted files to choose a drive or image.",
            }
            .into();
        }
        if let Some(grid) = shelf.and_then(Shelf::grid) {
            return if !grid.rows.is_empty() {
                "No row matches the filter.".into()
            } else if grid.unread.is_empty() {
                format!("{}.", grid.empty.label())
            } else {
                "No entries in what was read. The line above names what was not read.".into()
            };
        }
        if shelf.is_some_and(|s| s.failed.is_some()) {
            return "Read failed.".into();
        }
        match c.refresh {
            _ if !self.live() => "The session has no data for this category.".into(),
            Refresh::FromFile => format!("{}. Open a file to see it.", c.about),
            _ if !category::readable(c.id) && c.tool.is_some() => {
                format!(
                    "{}. Open the tool to choose the set and the files.",
                    c.about
                )
            }
            _ if !category::readable(c.id) => "This version has no live view of it yet.".into(),
            _ if self.pace.paused => "Paused. Select Refresh to read once.".into(),
            _ => "Reading…".into(),
        }
    }

    pub fn status(&self) -> String {
        let summary = self.table_status();
        if let Some((done, total)) = self.progress() {
            let action = if done == total {
                "Categories"
            } else if self.pace.paused {
                "Paused"
            } else {
                "Loading"
            };
            let note = if self
                .pages
                .values()
                .any(|s| s.grids.iter().any(|g| !g.unread.is_empty()))
            {
                "   |   * Partial"
            } else {
                ""
            };
            return format!("{action} {done}/{total}{note}   |   {summary}");
        }
        summary
    }

    fn table_status(&self) -> String {
        let Some(shelf) = self.shelf() else {
            return "Ready".into();
        };
        let Some(grid) = shelf.grid() else {
            return if self.busy || self.category().is_some_and(|c| self.loading == Some(c.id)) {
                "Reading…"
            } else {
                "Ready"
            }
            .into();
        };
        let mut parts: Vec<String> = Vec::new();
        parts.extend(grid.counts.iter().map(|(name, n)| format!("{name}: {n}")));
        if self.live() && self.place != Place::Search {
            for (mark, word) in [
                (Mark::Added, "new"),
                (
                    Mark::Closed,
                    if grid.id == "processes" {
                        "ended"
                    } else {
                        "closed"
                    },
                ),
                (Mark::Changed, "changed"),
            ] {
                parts.push(format!("{} {} {word}", mark.sign(), grid.marked(mark)));
            }
        }
        let entry = |s: &&difiro::grid::Shown| !s.dim && !grid.rows[s.row].heading;
        let shown = shelf.rows().iter().filter(entry).count();
        parts.push(format!("Hidden: {}", grid.entries().saturating_sub(shown)));
        if self.live() && self.notice().tone != Tone::Usual {
            parts.push("Live view, not evidence".into());
        }
        if self.pace.paused && self.live() {
            parts.push("Paused".into());
        }
        parts.join("   |   ")
    }

    // Search in every table that is already read.

    fn search_scope(&self) -> Vec<String> {
        let read = |c: &&Category| self.pages.get(c.id).is_some_and(|s| !s.grids.is_empty());
        let (yes, no): (Vec<_>, Vec<_>) = CATEGORIES.iter().partition(read);
        let names = |list: Vec<&Category>| {
            let names: Vec<_> = list.iter().map(|c| c.title).collect();
            names.join(", ")
        };
        if yes.is_empty() {
            return vec!["No category has been read yet.".into()];
        }
        let more = no.len();
        vec![
            format!("Searched: {}.", names(yes)),
            format!("Outside this search: {more} categories."),
        ]
    }

    pub fn find(&mut self, text: &str) {
        self.searched_scope = self.search_scope();
        self.searched = text.trim().to_owned();
        const COLUMNS: [Column; 4] = [
            Column::new("Category", 140),
            Column::new("Entry", 260),
            Column::new("Column", 150),
            Column::new("Match", 520),
        ];
        let source = Source::Live {
            read_utc: String::new(),
        };
        let mut found = Grid::new("search", "Search results", source, &COLUMNS);
        self.hits.clear();
        let needle = self.searched.to_lowercase();
        for c in CATEGORIES.iter().filter(|_| !needle.is_empty()) {
            let Some(shelf) = self.pages.get(c.id) else {
                continue;
            };
            for (tab, grid) in shelf.grids.iter().enumerate() {
                found.source = grid.source.clone();
                for row in &grid.rows {
                    let hit = |cell: &difiro::grid::Cell| {
                        cell.missing.is_none() && cell.text.to_lowercase().contains(&needle)
                    };
                    let Some(at) = row.cells.iter().position(hit) else {
                        continue;
                    };
                    let cells = [
                        c.title,
                        &row.cells[0].text,
                        grid.columns[at].name,
                        &row.cells[at].text,
                    ];
                    let cells = cells.map(difiro::grid::Cell::text).into();
                    let mut out = Row::new(format!("{}\t{tab}\t{}", c.id, row.key), cells);
                    out.details = grid.facts(row);
                    out.provenance = row.provenance.clone();
                    found.rows.push(out);
                    self.hits.push((c.id, tab, row.key.clone()));
                }
            }
        }
        found.counts = vec![("Matches", found.rows.len())];
        self.search.grids.clear();
        self.search.accept(vec![found]);
        self.search.settle(None);
        self.go(Place::Search);
        self.settle_child();
    }

    /// Goes from a search result to its row.
    pub fn follow_hit(&mut self) -> bool {
        let Some(key) = self.search.look().and_then(|l| l.selected.clone()) else {
            return false;
        };
        let same = |h: &&(&str, usize, String)| format!("{}\t{}\t{}", h.0, h.1, h.2) == key;
        let Some((id, tab, row)) = self.hits.iter().find(same).cloned() else {
            return false;
        };
        self.go(Place::Category(id));
        self.clear();
        self.turn(tab);
        self.look(|look, _| look.selected = Some(row));
        true
    }

    /// Other categories that say more about the selected row.
    pub fn related(&self) -> Vec<(String, &'static str, &'static str, String)> {
        let (Some(c), Some(shelf)) = (self.category(), self.shelf()) else {
            return Vec::new();
        };
        let cell = |name: &str| {
            let cell = &shelf.selected()?.cells[shelf.grid()?.column(name)?];
            cell.missing.is_none().then(|| cell.text.clone())
        };
        let mut out = Vec::new();
        let mut add = |text: &str, to, column, value: Option<String>| {
            if let Some(value) = value.filter(|v| !v.is_empty() && v != "0") {
                out.push((text.to_owned(), to, column, value));
            }
        };
        match c.id {
            "connections" => {
                add("Go to process", "processes", "PID", cell("Process ID"));
                add(
                    "Services of this process",
                    "services",
                    "PID",
                    cell("Process ID"),
                );
            }
            "processes" => {
                add(
                    "Connections of this process",
                    "connections",
                    "Process ID",
                    cell("PID"),
                );
                add("Services of this process", "services", "PID", cell("PID"));
                add("Parent process", "processes", "PID", cell("Parent PID"));
            }
            "services" | "handlesearch" | "memorycheck" | "yaramemory" => {
                add("Go to process", "processes", "PID", cell("PID"));
            }
            _ => {}
        }
        out
    }

    /// Opens a category at the first row with this value.
    pub fn jump(&mut self, to: &'static str, column: &str, value: &str) {
        self.go(Place::Category(to));
        self.clear();
        self.look(|look, grid| {
            let row = grid.column(column).and_then(|at| {
                let mut rows = grid.rows.iter();
                rows.find(|r| r.cells[at].text == value)
            });
            look.selected = row.map(|r| r.key.clone());
        });
    }
}

impl Child {
    fn settle(&mut self) {
        self.shown = match &self.grid {
            Some(grid) => {
                if self.look == Look::default() {
                    self.look = Look::of(grid);
                }
                grid.shown(&self.look)
            }
            None => Vec::new(),
        };
    }
}

static SIGNS: std::sync::OnceLock<[char; 2]> = std::sync::OnceLock::new();

/// The signs of an open and a closed branch.
pub fn signs() -> [char; 2] {
    *SIGNS.get().unwrap_or(&['▾', '▸'])
}

/// Chosen once, before the first text, from what the fonts can draw.
pub fn set_signs(signs: [char; 2]) {
    SIGNS.get_or_init(|| signs);
}

/// Text for the first column of a table, with the place in the tree.
pub fn branch_text(text: &str, depth: u16, node: Node, tree: bool) -> String {
    if !tree {
        return text.to_owned();
    }
    let [open, shut] = signs();
    let sign = match node {
        Node::Leaf => "    ".to_owned(),
        Node::Open => format!("{open} "),
        Node::Collapsed => format!("{shut} "),
    };
    format!("{}{sign}{text}", "     ".repeat(depth.into()))
}

/// What the reading left out, one sentence for each note.
fn limits(grid: &Grid) -> Vec<String> {
    grid.notes.iter().map(|n| sentence(n)).collect()
}

/// A row limit is told by its reason alone.
fn gap(unread: &str) -> String {
    let why = unread.strip_prefix("Row limit (");
    sentence(why.and_then(|s| s.strip_suffix(')')).unwrap_or(unread))
}

/// The sentences of a fixed text of this program.
fn sentences(text: &str) -> Vec<String> {
    let parts = text.split_inclusive(". ").map(|s| s.trim().to_owned());
    parts.filter(|s| !s.is_empty()).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// What the source of the table always means.
    Usual,
    /// What the table does not show or prove.
    Limits,
    Partial,
    Failed,
}

/// The line above the table: whole sentences, the most important one first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub tone: Tone,
    pub parts: Vec<String>,
}

impl Message {
    pub fn text(&self) -> String {
        self.parts.join(" ")
    }

    /// The sentences that fit, and whether something was left out. Only the
    /// first one is ever cut.
    pub fn fitted(&self, room: i32, more: i32, wide: impl Fn(&str) -> i32) -> (String, bool) {
        const GAP: &str = "   ";
        let whole = self.parts.join(GAP);
        if wide(&whole) <= room {
            return (whole, false);
        }
        let room = room - more;
        for n in (1..self.parts.len()).rev() {
            let some = self.parts[..n].join(GAP);
            if wide(&some) <= room {
                return (some, true);
            }
        }
        let first: Vec<char> = self
            .parts
            .first()
            .into_iter()
            .flat_map(|p| p.chars())
            .collect();
        let cut = |n: usize| {
            let text = String::from_iter(&first[..n]);
            format!("{}\u{2026}", text.trim_end())
        };
        let lengths: Vec<usize> = (0..first.len()).collect();
        let n = lengths.partition_point(|n| wide(&cut(*n)) <= room);
        (cut(n.saturating_sub(1)), true)
    }
}

pub fn sentence(text: &str) -> String {
    let text = text.trim_end_matches('.');
    let first = text.split(' ').next().unwrap_or_default();
    let word = first.len() > 1 && first.chars().all(|c| c.is_ascii_lowercase());
    match (word, text.split_at_checked(1)) {
        (true, Some((a, rest))) => format!("{}{rest}.", a.to_uppercase()),
        _ => format!("{text}."),
    }
}

pub fn scan_command(id: &str) -> Option<Command> {
    Some(match id {
        "yara" => Command::ScanFiles,
        "yaramemory" => Command::ScanEveryMemory,
        "memorycheck" => Command::CheckEveryMemory,
        "handlesearch" => Command::FindHandle,
        "contentsearch" => Command::FindInFiles,
        "filemeta" => Command::ListMetadata,
        "carved" => Command::SearchDeleted,
        _ => return None,
    })
}

/// Commands of the keyboard and the menus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Start,
    View,
    Collect,
    FullScan,
    StopScan,
    RuleSets,
    Open,
    Save,
    Export,
    Exit,
    Copy,
    CopyRow,
    Find,
    Refresh,
    Pause,
    Interval(usize),
    Columns,
    Comfortable,
    Properties,
    Provenance,
    GoTo,
    Search,
    Back,
    Forward,
    Keys,
    Rights,
    About,
    NextPart(bool),
    NextTab(bool),
    Administrator,
    OpenBelow,
    /// The folder or key above.
    Above,
    /// The same structures of another volume.
    AnotherDrive,
    /// The selected folder or key.
    Into,
    /// Text or bytes in the selected file, or in the files of a folder.
    FindInFiles,
    FindHandle,
    /// The selected process.
    CheckMemory,
    CheckEveryMemory,
    ScanMemory,
    ScanEveryMemory,
    ScanFiles,
    /// Files in free clusters, by their signatures.
    SearchDeleted,
    /// The signatures of the program as a file to edit.
    SaveSignatures,
    AddRules,
    /// The sets that come with the program, from their repository.
    UpdateRules,
    AutomaticRules,
    /// The selected version of a rule set.
    UseRules,
    ScanWithRules,
    ListMetadata,
    ShowFrom,
    SaveBytes,
    SaveDeleted,
    SaveProgram,
    ShowCommandLine,
    SaveMemory,
    FindMemoryText,
    /// The SHA-256 of a file, asked for at an outside service.
    LookUpHash,
    Integrations,
    RuleUpdates,
    ExpandGroups,
    Pane(Pane),
}

/// Where the keyboard is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Text,
    Categories,
    Table,
    Lower,
    Other,
}

/// The command of a key. Text fields keep their own keys.
pub fn command(key: u32, [ctrl, shift, alt]: [bool; 3], focus: Focus) -> Option<Command> {
    let letter = char::from_u32(key).filter(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
    Some(match (ctrl, shift, alt, letter, key) {
        (true, false, false, Some('1'), _) => Command::View,
        (true, false, false, Some('2'), _) => Command::Collect,
        (true, false, false, Some('O'), _) => Command::Open,
        (true, false, false, Some('F'), _) => Command::Find,
        (true, true, false, Some('F'), _) => Command::Search,
        (true, false, false, Some('G'), _) => Command::GoTo,
        (true, false, false, Some('C'), _) if focus == Focus::Table => Command::Copy,
        (true, true, false, Some('C'), _) if focus == Focus::Table => Command::CopyRow,
        (true, shift, false, None, 0x09) => Command::NextTab(!shift),
        (false, false, false, None, 0x74) => Command::Refresh,
        (false, shift, false, None, 0x75) => Command::NextPart(!shift),
        (false, false, false, None, 0x20) if focus == Focus::Table => Command::Pause,
        (false, false, false, None, 0x0d) if focus == Focus::Table => Command::Properties,
        (false, false, false, None, 0x08) if focus == Focus::Table => Command::Above,
        (false, false, true, None, 0x25) => Command::Back,
        (false, false, true, None, 0x27) => Command::Forward,
        _ => return None,
    })
}

#[cfg(test)]
#[path = "model_tests.rs"]
mod tests;

/// One command line for `CommandLineToArgvW`: each text stays one argument.
pub fn command_line(texts: &[String]) -> String {
    let mut line = String::new();
    for text in texts {
        if !line.is_empty() {
            line.push(' ');
        }
        line.push('"');
        let mut slashes = 0;
        for letter in text.chars() {
            match letter {
                '\\' => slashes += 1,
                '"' => {
                    line.extend(std::iter::repeat_n('\\', slashes + 1));
                    slashes = 0;
                }
                _ => slashes = 0,
            }
            line.push(letter);
        }
        line.extend(std::iter::repeat_n('\\', slashes));
        line.push('"');
    }
    line
}
