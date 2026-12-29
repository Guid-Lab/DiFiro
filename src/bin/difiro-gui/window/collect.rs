//! Collect evidence: setup, progress and result in one panel. Every field has
//! a value before the person touches it.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use difiro::category;
use difiro::evidence::{self, Outcome, Profile, Setup, State, Step, originals, place};
use difiro::rights::Rights;

use super::layout::{NARROW, Rect, px};
use super::model::{Command, profile_rows, selection_profile};
use super::progress::{Meter, Queue};
use super::view::{self, Job};
use super::win32::form::{self, checks, choice};
use super::win32::{self, Handle, WS_BORDER, WS_TABSTOP, Window};
use std::time::{Duration, Instant};

mod id {
    pub const PANEL: u16 = 200;
    pub const VIEW: u16 = 201;
    pub const COLLECT: u16 = 202;
    pub const NOTE: u16 = 203;
    pub const STEPS: u16 = 204;
    pub const FACTS: u16 = 207;
    pub const PROFILES: u16 = 210;
    pub const ABOUTS: u16 = 215;
    pub const LABELS: u16 = 220;
    pub const CASE: u16 = 223;
    pub const OPERATOR: u16 = 224;
    pub const FOLDER: u16 = 225;
    pub const BROWSE: u16 = 226;
    pub const WARNING: u16 = 227;
    pub const SCOPE: u16 = 228;
    pub const SUMMARY: u16 = 229;
    pub const START: u16 = 230;
    pub const ADMINISTRATOR: u16 = 231;
    pub const ORIGINALS: u16 = 232;
    pub const HEADING: u16 = 240;
    pub const TEXT: u16 = 241;
    pub const PROGRESS: u16 = 242;
    pub const TABLE: u16 = 243;
    pub const STOP: u16 = 244;
    pub const METER: u16 = 245;
    pub const MOVING: u16 = 246;
    pub const ESTIMATE: u16 = 247;
    pub const SAVED: u16 = 250;
    pub const SAVED_FOLDER: u16 = 252;
    pub const SAVED_SHA: u16 = 253;
    pub const COPY: u16 = 254;
    pub const OPEN_FOLDER: u16 = 255;
    pub const OPEN_REPORT: u16 = 256;
    pub const OPEN_SESSION: u16 = 257;
    pub const AGAIN: u16 = 258;
    pub const CHECKSUM: u16 = 259;
}

/// The profile name of a selection made by hand.
const CUSTOM: &str = "custom";
const WS_GROUP: u32 = 0x2_0000;
const YES: i32 = 6;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Setup,
    Collecting,
    Result,
}

enum Event {
    Step(Step),
    Count(usize, Option<usize>),
    End(Result<Outcome, String>),
}

pub struct Panel {
    /// The category to read in one place, and the place.
    only: RefCell<Option<(String, String)>>,
    window: Window,
    view: Window,
    collect: Window,
    note: Window,
    steps: [Window; 3],
    facts: Window,
    profiles: [Window; 4],
    abouts: [Window; 4],
    labels: [Window; 3],
    case: Window,
    operator: Window,
    folder: Window,
    browse: Window,
    originals: Window,
    warning: Window,
    scope: Window,
    summary: Window,
    start: Window,
    administrator: Window,
    heading: Window,
    text: Window,
    progress: Window,
    meter: Window,
    moving: Window,
    estimate: Window,
    clock: RefCell<Meter>,
    phase: Cell<&'static str>,
    queue: RefCell<Queue>,
    unit: Cell<&'static str>,

    table: Window,
    stop: Window,
    saved: [Window; 3],
    saved_folder: Window,
    saved_sha: Window,
    checksum: Window,
    copy: Window,
    open_folder: Window,
    open_report: Window,
    open_session: Window,
    again: Window,
    white: Handle,
    grey: Handle,
    line: Handle,
    chosen: Handle,
    accent: Handle,
    partial: Handle,
    stage: Cell<Stage>,
    filled: Cell<bool>,
    filling: Cell<bool>,
    closing: Cell<bool>,
    card: Cell<Rect>,
    elevated: bool,
    rules: Vec<Profile>,
    /// Categories in the order of the setup table.
    rows: Vec<&'static str>,
    places: RefCell<Vec<place::Place>>,
    reading: RefCell<Vec<String>>,
    ending: RefCell<Arc<AtomicBool>>,
    outcome: RefCell<Option<Outcome>>,
}

thread_local! {
    static PANEL: Cell<Option<&'static Panel>> = const { Cell::new(None) };
}

pub fn panel() -> Option<&'static Panel> {
    PANEL.get()
}

/// "212 GB", "9.4 GB", "820 KB".
fn human(bytes: u64) -> String {
    let mut size = bytes as f64;
    let mut unit = "bytes";
    for next in ["KB", "MB", "GB", "TB"] {
        if size < 1024.0 {
            break;
        }
        size /= 1024.0;
        unit = next;
    }
    if unit == "bytes" || size >= 10.0 {
        format!("{size:.0} {unit}")
    } else {
        format!("{size:.1} {unit}")
    }
}

fn free(place: &place::Place) -> String {
    place.free.map_or_else(
        || "free space not known".into(),
        |n| format!("{} free", human(n)),
    )
}

/// Creates the panel, hidden, as a child of the main window.
pub fn create(parent: Window) {
    const LINE: u32 = 0x4280;
    // SS_NOTIFY, so that a click on the explanation selects the profile.
    const CLICKED: u32 = LINE | 0x100;
    let w = form::panel(parent, id::PANEL, "Collect evidence", procedure);
    let button = |id, text: &str| win32::child(w, "Button", id, WS_TABSTOP, text);
    let toggle = |id, text: &str| win32::child(w, "Button", id, WS_TABSTOP | 0x1002, text);
    let line = |id, text: &str| win32::child(w, "Static", id, LINE, text);
    let edit = |id| win32::child(w, "Edit", id, WS_TABSTOP | WS_BORDER | 0x80, "");
    let shown = |id| win32::child(w, "Edit", id, WS_TABSTOP | 0x880, "");
    let rules = evidence::profiles().unwrap_or_default();
    let texts = |n: usize| {
        rules.get(n).map_or(
            (
                "Custom selection".to_owned(),
                "Only the categories ticked in the table".to_owned(),
            ),
            |p| {
                let ready = p.categories.iter().filter(|id| category::readable(id));
                let about = format!("{}  \u{b7}  {} categories", p.about, ready.count());
                (p.title.clone(), about)
            },
        )
    };
    let rows = evidence::categories().collect();
    let panel: &'static Panel = Box::leak(Box::new(Panel {
        window: w,
        view: toggle(id::VIEW, "View"),
        collect: toggle(id::COLLECT, "Collect"),
        note: line(
            id::NOTE,
            "Saves reports, original files and SHA-256 checksums to a new folder.",
        ),
        steps: [(0, "1  Setup"), (1, "2  Collection"), (2, "3  Result")]
            .map(|(n, text)| line(id::STEPS + n, text)),
        facts: win32::child(w, "Static", id::FACTS, 0x80, ""),
        profiles: [0, 1, 2, 3].map(|n: u16| {
            let group = if n == 0 { WS_GROUP | WS_TABSTOP } else { 0 };
            let text = texts(usize::from(n)).0;
            win32::child(w, "Button", id::PROFILES + n, 9 | group, &text)
        }),
        abouts: [0, 1, 2, 3].map(|n: u16| {
            let text = texts(usize::from(n)).1;
            win32::child(w, "Static", id::ABOUTS + n, CLICKED, &text)
        }),
        labels: [(0, "Case"), (1, "Operator"), (2, "Save to")]
            .map(|(n, text)| win32::child(w, "Static", id::LABELS + n, LINE | WS_GROUP, text)),
        case: edit(id::CASE),
        operator: edit(id::OPERATOR),
        folder: win32::child(w, "ComboBox", id::FOLDER, choice::STYLE, ""),
        browse: button(id::BROWSE, "Browse\u{2026}"),
        // BS_AUTOCHECKBOX
        originals: win32::child(
            w,
            "Button",
            id::ORIGINALS,
            WS_TABSTOP | WS_GROUP | 3,
            "Save the original files too. Nothing in them is hidden, they can contain passwords.",
        ),
        warning: line(id::WARNING, ""),
        scope: checks::new(w, id::SCOPE, "Categories to collect", true),
        summary: line(id::SUMMARY, ""),
        start: win32::child(w, "Button", id::START, WS_TABSTOP | 1, "Start collection"),
        administrator: button(id::ADMINISTRATOR, "Restart as administrator"),
        heading: line(id::HEADING, ""),
        text: line(id::TEXT, ""),
        progress: win32::child(
            w,
            "msctls_progress32",
            id::PROGRESS,
            0,
            "Finished categories",
        ),
        meter: win32::child(w, "msctls_progress32", id::METER, 0, "Current step"),
        moving: win32::child(
            w,
            "msctls_progress32",
            id::MOVING,
            8,
            "Current step, total unknown",
        ),
        estimate: line(id::ESTIMATE, ""),
        clock: RefCell::default(),
        queue: RefCell::default(),
        phase: Cell::new(""),
        unit: Cell::new("checked"),
        table: checks::new(w, id::TABLE, "Collection queue", false),
        stop: button(id::STOP, "Stop"),
        saved: [
            line(id::SAVED, "Folder"),
            line(id::SAVED + 1, "SHA-256 of index.json"),
            line(id::SAVED + 10, "Checksum file"),
        ],
        saved_folder: shown(id::SAVED_FOLDER),
        saved_sha: shown(id::SAVED_SHA),
        checksum: shown(id::CHECKSUM),
        copy: button(id::COPY, "Copy"),
        open_folder: button(id::OPEN_FOLDER, "Open folder"),
        open_report: button(id::OPEN_REPORT, "Open report"),
        open_session: button(id::OPEN_SESSION, "Open session"),
        again: button(id::AGAIN, "New collection"),
        white: win32::brush(0xff_ffff),
        grey: win32::brush(0xf3_f3f3),
        line: win32::brush(0xe0_e0e0),
        chosen: win32::brush(0xff_f5eb),
        accent: win32::brush(0xc0_6700),
        partial: win32::brush(0xca_f2ff),
        only: RefCell::default(),
        stage: Cell::new(Stage::Setup),
        filled: Cell::new(false),
        filling: Cell::new(false),
        closing: Cell::new(false),
        card: Cell::default(),
        elevated: Rights::current() == Rights::Administrator,
        rules,
        rows,
        places: RefCell::default(),
        reading: RefCell::default(),
        ending: RefCell::default(),
        outcome: RefCell::default(),
    }));
    win32::send(panel.collect, 0xf1, 1, 0);
    // The shield of Windows on the button that asks for consent.
    win32::send(panel.administrator, 0x160c, 0, 1);
    PANEL.set(Some(panel));
}

impl Panel {
    /// Covers the main window, or hides.
    pub fn cover(&self, parent: Window, on: bool) {
        let [w, h] = win32::client(parent);
        let rect = Rect { x: 0, y: 0, w, h };
        win32::place(self.window, if on { rect } else { Rect::default() });
    }

    pub fn dress(&self) {
        let Some(app) = view::app() else { return };
        let dpi = win32::dpi(self.window);
        let f = app.fonts.get();
        let set = |w: Window, font: Handle| {
            win32::send(w, win32::WM_SETFONT, font as usize, 1);
        };
        for w in [
            self.view,
            self.collect,
            self.note,
            self.facts,
            self.case,
            self.operator,
            self.folder,
            self.browse,
            self.originals,
            self.warning,
            self.summary,
            self.start,
            self.administrator,
            self.text,
            self.estimate,
            self.stop,
            self.saved_folder,
            self.saved_sha,
            self.checksum,
            self.copy,
            self.open_folder,
            self.open_report,
            self.open_session,
            self.again,
        ]
        .iter()
        .chain(&self.abouts)
        .chain(&self.labels)
        .chain(&self.saved)
        {
            set(*w, f.text);
        }
        for w in self.profiles {
            set(w, f.strong);
        }
        set(self.heading, f.title);
        set(self.text, f.strong);
        self.steps();
        for w in [self.case, self.operator] {
            let margin = px(4, dpi) as isize;
            win32::send(w, 0xd3, 3, margin << 16 | margin);
        }
        for w in [self.scope, self.table] {
            set(w, f.table);
            win32::list::row_height(w, px(22, dpi));
        }
        let wide = |list: &[(&'static str, i32, bool)]| -> Vec<(&'static str, i32, bool)> {
            list.iter().map(|(n, w, r)| (*n, px(*w, dpi), *r)).collect()
        };
        win32::list::columns(
            self.scope,
            &wide(&[
                ("Category", 200, false),
                ("Rights", 230, false),
                ("Availability", 200, false),
                ("Contents", 420, false),
            ]),
        );
        win32::list::columns(
            self.table,
            &wide(&[
                ("Category", 200, false),
                ("State", 145, false),
                ("Saved", 90, true),
                ("Read at (UTC)", 190, false),
                ("Details", 460, false),
            ]),
        );
    }

    /// The current step is bold.
    fn steps(&self) {
        let Some(app) = view::app() else { return };
        let f = app.fonts.get();
        for (n, step) in self.steps.iter().enumerate() {
            let font = if n == self.stage.get() as usize {
                f.strong
            } else {
                f.text
            };
            win32::send(*step, win32::WM_SETFONT, font as usize, 1);
        }
    }

    /// Shows the panel. The drives are read again, a new one may be there.
    pub fn full(&self) {
        if self.busy() {
            return;
        }
        self.stage.set(Stage::Setup);
        self.show();
        if let Some(at) = self.rules.iter().position(|p| p.id == "full") {
            self.choose(at);
            self.tell();
        }
    }

    pub fn show(&self) {
        if self.stage.get() == Stage::Setup {
            if self.filled.replace(true) {
                self.refresh();
            } else {
                self.fill();
            }
        }
        self.tell();
    }

    /// Ticks one category, for "Save as evidence".
    pub fn only(&self, address: &str) {
        if self.stage.get() == Stage::Collecting {
            return;
        }
        self.stage.set(Stage::Setup);
        self.show();
        let (category, scope) = address.split_once(':').unwrap_or((address, ""));
        let category = category.split_once('/').map_or(category, |(id, _)| id);
        self.tick(|id| id == category);
        self.narrow((!scope.is_empty()).then(|| (category.to_owned(), scope.to_owned())));
        self.follow(None);
        let _ = self.rows.iter().position(|id| *id == category).map(|row| {
            win32::list::see(self.scope, row);
        });
    }

    /// The choices of the person, for the same window with more rights.
    pub fn restored(&self) -> Vec<String> {
        if self.stage.get() != Stage::Setup {
            return Vec::new();
        }
        let setup = self.setup();
        let Some(folder) = setup.folder.to_str().map(str::to_owned) else {
            return Vec::new();
        };
        vec![
            setup.case_id,
            setup.operator,
            folder,
            setup.categories.join(","),
            setup
                .scopes
                .iter()
                .map(|(id, scope)| format!("{id}:{scope}"))
                .collect(),
            setup.profile,
            if setup.originals { "on" } else { "off" }.into(),
        ]
    }

    pub fn restore(&self, setup: &[String]) {
        let [case, operator, folder, categories, only, more @ ..] = setup else {
            return;
        };
        win32::set_text(self.case, case);
        win32::set_text(self.operator, operator);
        let before = self.ticked();
        self.tick(|id| categories.split(',').any(|c| c == id));
        let only = only.split_once(':');
        self.narrow(only.map(|(id, scope)| (id.to_owned(), scope.to_owned())));
        self.follow(more.first().map(String::as_str));
        if let Some(originals) = more.get(1) {
            self.keep_originals(originals == "on");
        }
        self.reveal(&before);
        let folder = Path::new(folder);
        if folder.is_absolute() && root(folder).exists() {
            self.save_to(folder);
        } else {
            self.offer(place::places(), None);
        }
    }

    fn fill(&self) {
        let Ok(setup) = Setup::suggested() else {
            return;
        };
        self.filling.set(true);
        win32::set_text(self.case, &setup.case_id);
        win32::set_text(self.operator, &setup.operator);
        checks::clear(self.scope);
        for (row, id) in self.rows.iter().enumerate() {
            let Some(category) = category::find(id) else {
                continue;
            };
            let rights = evidence::rights(id);
            let ready = category::readable(id);
            let availability = match rights {
                _ if !ready => "Not available yet",
                "Standard user" => "Ready",
                _ if self.elevated => "Ready",
                "Administrator" => "Needs administrator",
                _ => "Partial without administrator",
            };
            checks::add(
                self.scope,
                row,
                &[category.title, rights, availability, category.about],
            );
            checks::check(self.scope, row, ready.then_some(false));
        }
        self.filling.set(false);
        let at = self.rules.iter().position(|p| p.default).unwrap_or(0);
        self.choose(at);
        self.offer(place::places(), Some(&setup.folder));
    }

    fn tick(&self, wanted: impl Fn(&str) -> bool) {
        self.filling.set(true);
        for (row, id) in self.rows.iter().enumerate() {
            if category::readable(id) {
                checks::check(self.scope, row, Some(wanted(id)));
            }
        }
        self.filling.set(false);
    }

    /// Reads one category only in the place that was open. None reads each
    /// category as a whole.
    fn narrow(&self, only: Option<(String, String)>) {
        for (row, id) in self.rows.iter().enumerate() {
            let about = match *id {
                "memorycheck" => "Check all accessible processes for changed code",
                "yaramemory" => "DiFiro rules on all accessible processes",
                "filemeta" => "Metadata on local fixed drives",
                "yara" => "DiFiro rules on local fixed drives",
                "carved" => "File signatures in free space on the Windows drive",
                "handlesearch" | "contentsearch" => {
                    "Set a search in Scan first, then use Save as evidence"
                }
                _ => category::find(id).map_or("", |c| c.about),
            };
            match &only {
                Some((category, scope)) if category == id => {
                    checks::write(self.scope, row, 3, &format!("Only {scope}"));
                }
                _ => checks::write(self.scope, row, 3, about),
            }
        }
        *self.only.borrow_mut() = only;
    }

    fn keep_originals(&self, on: bool) {
        win32::send(self.originals, 0xf1, usize::from(on), 0);
    }

    fn mark(&self, at: usize) {
        for (n, radio) in self.profiles.iter().enumerate() {
            win32::send(*radio, 0xf1, usize::from(n == at), 0);
        }
        // The panel leaves its controls out when it paints.
        for part in self.profiles.iter().chain(&self.abouts) {
            win32::redraw(*part);
        }
        win32::redraw(self.window);
    }

    /// Selects a profile. The last one keeps the present ticks.
    fn choose(&self, at: usize) {
        let before = self.ticked();
        let profile = self.rules.get(at);
        if let Some(profile) = profile {
            self.narrow(profile.event_scope.clone().map(|s| ("events".into(), s)));
            self.tick(|id| profile.categories.contains(&id));
            self.keep_originals(profile.originals);
        }
        self.mark(at);
        self.sync();
        if profile.is_some() {
            self.reveal(&before);
        }
    }

    fn reveal(&self, before: &[&str]) {
        let quick = self
            .rules
            .get(self.marked())
            .is_some_and(|p| p.id == "quick");
        if let Some((context, checked)) = profile_rows(&self.rows, before, &self.ticked(), quick) {
            win32::list::see(self.scope, context);
            win32::list::see(self.scope, checked);
        }
    }

    fn ticked(&self) -> Vec<&'static str> {
        self.rows
            .iter()
            .enumerate()
            .filter(|(row, id)| category::readable(id) && checks::checked(self.scope, *row))
            .map(|(_, id)| *id)
            .collect()
    }

    fn marked(&self) -> usize {
        self.profiles
            .iter()
            .position(|w| win32::send(*w, 0xf0, 0, 0) == 1)
            .unwrap_or(self.rules.len())
    }

    fn follow(&self, requested: Option<&str>) {
        let only = self.only.borrow();
        let scope = only
            .as_ref()
            .map(|(id, value)| (id.as_str(), value.as_str()));
        let at = selection_profile(&self.rules, &self.ticked(), scope, requested);
        drop(only);
        self.mark(at);
        self.sync();
    }

    /// Reads the places to save to and keeps the chosen folder.
    pub fn refresh(&self) {
        if self.stage.get() != Stage::Setup || !self.filled.get() {
            return;
        }
        let kept = self.place().map(|p| p.folder);
        let added: Vec<PathBuf> = self
            .places
            .borrow()
            .iter()
            .map(|p| p.folder.clone())
            .collect();
        let mut places = place::places();
        // A folder that the person chose stays, a drive that left does not.
        for folder in added {
            let known = places.iter().any(|p| p.folder == folder);
            if !known && kept.as_ref() == Some(&folder) && root(&folder).exists() {
                places.push(place::about(&folder));
            }
        }
        self.offer(places, kept.as_deref());
    }

    fn offer(&self, places: Vec<place::Place>, chosen: Option<&Path>) {
        let at = destination(&places, chosen);
        let texts: Vec<String> = places
            .iter()
            .map(|p| format!("{}   ({}, {})", p.folder.display(), p.about, free(p)))
            .collect();
        *self.places.borrow_mut() = places;
        choice::set(self.folder, &texts, at);
        self.sync();
    }

    fn place(&self) -> Option<place::Place> {
        let at = choice::selected(self.folder)?;
        self.places.borrow().get(at).cloned()
    }

    fn browse(&self) {
        let start = self.place().map(|p| p.folder).unwrap_or_default();
        let start = start
            .ancestors()
            .find(|p| p.is_dir())
            .unwrap_or(Path::new(""))
            .to_owned();
        let title = "Choose where the session folder is made";
        let Some(folder) = form::pick_folder(self.window, title, &start) else {
            return;
        };
        self.save_to(&folder);
    }

    fn save_to(&self, folder: &Path) {
        let mut places = self.places.borrow().clone();
        if !places.iter().any(|p| p.folder == folder) {
            places.insert(0, place::about(folder));
        }
        self.offer(places, Some(folder));
    }

    fn setup(&self) -> Setup {
        let profile = self
            .rules
            .get(self.marked())
            .map_or_else(|| CUSTOM.to_owned(), |p| p.id.clone());
        let categories: Vec<String> = self.ticked().iter().map(|id| (*id).to_owned()).collect();
        let only = self.only.borrow().clone();
        Setup {
            scopes: only
                .into_iter()
                .filter(|(id, _)| categories.contains(id))
                .collect(),
            case_id: win32::text_of(self.case).trim().to_owned(),
            operator: win32::text_of(self.operator).trim().to_owned(),
            profile,
            categories,
            originals: win32::send(self.originals, 0xf0, 0, 0) == 1,
            folder: self.place().map(|p| p.folder).unwrap_or_default(),
        }
    }

    fn begin(&self) {
        if self.stage.get() != Stage::Setup {
            return;
        }
        let setup = self.setup();
        if let Some(problem) = setup.problem() {
            win32::message(self.window, problem, 0x30);
            win32::focus(match problem {
                p if p.contains("case") => self.case,
                p if p.contains("operator") => self.operator,
                p if p.contains("folder") => self.folder,
                _ => self.scope,
            });
            return;
        }
        if setup.profile == "full" {
            let names = setup
                .categories
                .iter()
                .map(|id| category::find(id).map_or(id.as_str(), |c| c.title))
                .collect::<Vec<_>>()
                .join("\r\n");
            let originals = if setup.originals {
                "On. Files may contain sensitive data."
            } else {
                "Off"
            };
            let summary = format!(
                "Save to: {}\r\nOriginal files: {originals}\r\n\r\n{} categories\r\n{names}",
                setup.folder.display(),
                setup.categories.len()
            );
            if !super::ask::confirm(
                self.window,
                "Review full examination",
                &summary,
                "Start collection",
            ) {
                return;
            }
        }
        checks::clear(self.table);
        self.queue.replace(Queue::new(setup.categories.len()));
        for (row, id) in setup.categories.iter().enumerate() {
            let title = category::find(id).map_or(id.as_str(), |c| c.title);
            checks::add(self.table, row, &[title, "o   Waiting", "", "", ""]);
        }
        win32::send(self.progress, 0x406, 0, setup.categories.len() as isize);
        win32::send(self.progress, 0x402, 0, 0);
        *self.reading.borrow_mut() = setup.categories.clone();
        *self.outcome.borrow_mut() = None;
        let stop = Arc::new(AtomicBool::new(false));
        *self.ending.borrow_mut() = Arc::clone(&stop);
        win32::send(self.meter, 0x406, 0, 1000);
        self.phase.set("");
        self.totals();
        self.phase("Preparing", "Preparing the session folder");

        win32::set_text(self.saved_folder, "");
        win32::set_text(self.saved_sha, "");
        win32::set_text(self.checksum, "");
        win32::set_text(self.stop, "&Stop");
        win32::enable(self.stop, true);
        self.enter(Stage::Collecting);
        self.refresh_meter();
        win32::focus(self.stop);
        let window = self.window as usize;
        std::thread::spawn(move || {
            let run = std::panic::AssertUnwindSafe(|| {
                let last = Cell::new(None::<Instant>);
                let observe = move |count, total| {
                    if count == 0
                        || last
                            .get()
                            .is_none_or(|t| t.elapsed() >= Duration::from_millis(300))
                    {
                        last.set(Some(Instant::now()));
                        win32::post(window, Event::Count(count, total));
                    }
                };
                difiro::live::scan::observe(observe, || {
                    let mut last_file = None::<Instant>;
                    evidence::collect(&setup, &stop, &mut |step| {
                        match step {
                            Step::Copying(_, _, n, total)
                            | Step::Bytes(n, total)
                            | Step::Verifying(n, total) => {
                                if n > 0
                                    && n < total
                                    && last_file
                                        .is_some_and(|t| t.elapsed() < Duration::from_millis(250))
                                {
                                    return;
                                }
                                last_file = Some(Instant::now());
                            }
                            _ => {}
                        }
                        win32::post(window, Event::Step(step));
                    })
                })
            });
            let end = match std::panic::catch_unwind(run) {
                Ok(result) => result.map_err(|e| e.to_string()),
                Err(_) => Err("The collection ended unexpectedly.".into()),
            };
            win32::post(window, Event::End(end));
        });
    }

    fn enter(&self, stage: Stage) {
        self.stage.set(stage);
        self.steps();
        self.tell();
        self.sync();
    }

    fn totals(&self) {
        let q = self.queue.borrow();
        let (done, good) = q.counts();
        win32::send(self.progress, 0x402, done, 0);
        win32::set_text(
            self.heading,
            &format!("{done} / {} finished   ·   {good} collected", q.rows.len()),
        );
    }

    fn phase(&self, phase: &'static str, text: &str) {
        if self.phase.replace(phase) != phase {
            self.clock.replace(Meter::default());
            self.refresh_meter();
        }
        win32::set_text(self.text, text);
    }

    fn refresh_meter(&self) {
        let now = Instant::now();
        let (pos, text) = {
            let m = self.clock.borrow();
            (m.position(), m.text(now))
        };
        if let Some(n) = pos {
            win32::send(self.meter, 0x402, n, 0);
        }
        if win32::text_of(self.estimate) != text {
            win32::set_text(self.estimate, &text);
        }
        if self.busy() && win32::visible(self.window) && win32::visible(self.meter) != pos.is_some()
        {
            self.arrange();
        }
    }

    fn measure(&self, n: usize, total: Option<usize>, unit: &'static str) {
        let first = self.clock.borrow().total.is_none() && total.is_some();
        self.clock
            .borrow_mut()
            .update(Instant::now(), n, total, unit);
        if first {
            self.refresh_meter();
        }
    }

    fn stage_label(&self, id: &str, phase: &'static str) {
        let title = category::find(id).map_or(id, |c| c.title);
        self.phase(phase, &format!("{phase}   ·   {title}"));
        if let Some(row) = self.row(id) {
            checks::write(self.table, row, 1, &format!(">   {phase}"));
        }
    }

    fn event(&self, event: Event) {
        match event {
            Event::Count(n, t) if self.phase.get() == "Reading" => {
                self.measure(n, t, self.unit.get())
            }
            Event::Count(..) => {}
            Event::Step(Step::Folder(folder)) => {
                win32::set_text(self.saved_folder, &folder.display().to_string())
            }
            Event::Step(Step::Listing(id)) => self.stage_label(&id, "Listing files"),
            Event::Step(Step::Copying(id, file, n, total)) => {
                if n == 0 {
                    self.stage_label(&id, "Copying");
                }
                if let Some(row) = self.row(&id) {
                    checks::write(self.table, row, 4, &file);
                }
                if total > 1 {
                    self.measure(n, Some(total), "files");
                }
            }
            Event::Step(Step::Bytes(n, total)) => self.measure(n, Some(total), "bytes"),
            Event::Step(Step::Missing(id, n)) => {
                if let Some(i) = self.row(&id) {
                    self.queue.borrow_mut().missing[i] = n;
                }
            }
            Event::Step(Step::Reading(id)) => {
                self.unit.set(match id.as_str() {
                    "memorycheck" | "yaramemory" => "processes",
                    "handlesearch" => "handles",
                    "carved" => "blocks",
                    _ => "files",
                });
                self.stage_label(&id, "Reading");
                if let Some(row) = self.row(&id) {
                    checks::write(self.table, row, 4, "");
                }
            }
            Event::Step(Step::Writing(id)) => self.stage_label(&id, "Writing report"),
            Event::Step(Step::Done(item)) => {
                if let Some(row) = self.row(&item.category) {
                    let state = self.queue.borrow_mut().finish(row, item.state);
                    let missing = self.queue.borrow().missing[row];
                    let label = match state {
                        State::Collected
                            if view::app()
                                .is_some_and(|a| win32::draws(a.fonts.get().table, "✓")) =>
                        {
                            "✓   Collected"
                        }
                        State::Collected => "[OK] Collected",
                        State::Partial => "!   Partial",
                        State::NotCollected => "-   Skipped",
                        State::Failed => "x   Failed",
                    };
                    let size = item.file.as_ref().map(|f| human(f.bytes));
                    let mut detail = item.detail;
                    if missing > 0 {
                        detail = format!("{missing} original files missing. {detail}");
                    }
                    for (n, text) in [
                        label,
                        size.as_deref().unwrap_or("None"),
                        item.finished_utc.as_deref().unwrap_or("Not collected"),
                        &detail,
                    ]
                    .iter()
                    .enumerate()
                    {
                        checks::write(self.table, row, n + 1, text);
                    }
                    self.totals();
                    self.phase.set("");
                }
            }
            Event::Step(Step::Saving) => {
                win32::enable(self.stop, false);
                win32::set_text(self.stop, "Stop");
                self.phase("Saving", "Saving session   ·   Report, index and checksums");
            }
            Event::Step(Step::Verifying(n, total)) => {
                if n == 0 {
                    self.phase(
                        "Verifying",
                        "Verifying saved session   ·   Checking files against the index",
                    );
                }
                self.measure(n, Some(total), "files");
            }
            Event::End(end) => self.end(end),
        }
    }

    fn row(&self, id: &str) -> Option<usize> {
        self.reading.borrow().iter().position(|c| c == id)
    }

    fn state_count(&self, state: State) -> usize {
        self.queue
            .borrow()
            .rows
            .iter()
            .filter(|s| **s == Some(state))
            .count()
    }

    fn end(&self, end: Result<Outcome, String>) {
        if self.closing.get()
            && let Some(app) = view::app()
        {
            win32::destroy(app.window);
            return;
        }
        let (heading, text) = match &end {
            Ok(outcome) => {
                let index = &outcome.index;
                let all = index.items.len();

                let (finished, complete) = self.queue.borrow().counts();
                let heading = if index.stopped {
                    "Collection stopped"
                } else if outcome.state == "ok" {
                    "Collection complete"
                } else {
                    "Collection complete, with gaps"
                };
                let mut text = format!(
                    "{finished}/{all} finished. {complete} collected, {} partial, {} skipped, {} failed. ",
                    self.state_count(State::Partial),
                    self.state_count(State::NotCollected),
                    self.state_count(State::Failed)
                );
                let files = originals::total(&index.originals);
                if files != originals::Sum::default() {
                    text += &format!("{} original files, {}", files.copies, human(files.bytes));
                    if files.missing > 0 {
                        text += &format!(", {} not copied", files.missing);
                    }
                    text += ". ";
                }
                (heading, text)
            }
            Err(error) => ("Collection failed", error.clone()),
        };
        win32::set_text(self.heading, heading);
        win32::set_text(self.text, &text);
        if let Ok(outcome) = &end {
            win32::set_text(self.saved_folder, &outcome.folder.display().to_string());
            win32::set_text(self.saved_sha, &outcome.manifest_sha256);
            win32::set_text(self.checksum, &outcome.checksum_file.display().to_string());
        } else {
            win32::set_text(self.saved_sha, "Not collected");
            let mut first = true;
            for (row, state) in self.queue.borrow().rows.iter().enumerate() {
                if state.is_none() {
                    checks::write(
                        self.table,
                        row,
                        1,
                        if first { "x   Failed" } else { "-   Skipped" },
                    );
                    checks::write(
                        self.table,
                        row,
                        4,
                        if first {
                            &text
                        } else {
                            "Collection ended early"
                        },
                    );
                    first = false;
                }
            }
        }
        let there = end.is_ok();
        for w in [
            self.copy,
            self.open_folder,
            self.open_report,
            self.open_session,
        ] {
            win32::enable(w, there);
        }
        *self.outcome.borrow_mut() = end.ok();
        self.enter(Stage::Result);
        if win32::visible(self.window) {
            win32::focus(if there { self.open_session } else { self.again });
        }
    }

    fn ask_stop(&self, question: &str) -> bool {
        let text = format!("{question}\n\nThe reports saved so far stay in the session folder.");
        // Yes and No, a warning, No is the default.
        let yes = win32::message(self.window, &text, 0x134) == YES;
        if yes && self.stage.get() == Stage::Collecting {
            self.ending.borrow().store(true, Ordering::Relaxed);
            win32::enable(self.stop, false);
            win32::set_text(self.stop, "Stopping…");
        }
        yes
    }

    pub fn busy(&self) -> bool {
        self.stage.get() == Stage::Collecting
    }

    /// Whether the program may close now. A collection ends first.
    pub fn may_close(&self) -> bool {
        if !self.busy() {
            return true;
        }
        if self.closing.get() {
            return false;
        }
        let yes = self.ask_stop("Stop the collection and close DiFiro?");
        // It can have ended while the question was open.
        if yes && !self.busy() {
            return true;
        }
        self.closing.set(yes);
        false
    }

    pub fn first(&self) -> Window {
        match self.stage.get() {
            Stage::Setup => self.start,
            Stage::Collecting => self.stop,
            Stage::Result if self.outcome.borrow().is_some() => self.open_session,
            Stage::Result => self.again,
        }
    }

    /// Enter must never start collection while choosing a folder or editing the form.
    pub fn enter_key(&self) {
        let focused = win32::focused();
        let buttons = [
            self.view,
            self.collect,
            self.browse,
            self.start,
            self.administrator,
            self.stop,
            self.copy,
            self.open_folder,
            self.open_report,
            self.open_session,
            self.again,
        ];
        if buttons.contains(&focused) {
            win32::send(focused, 0xf5, 0, 0);
        } else if focused == self.folder {
            choice::toggle(self.folder);
        } else if let Some(at) = self.profiles.iter().position(|w| *w == focused) {
            self.choose(at);
        }
    }

    pub fn typing(&self) -> bool {
        [self.case, self.operator].contains(&win32::focused())
    }

    /// The facts in the left column.
    pub fn tell(&self) {
        if self.busy() {
            self.refresh_meter();
        }
        let rights = if self.elevated {
            "Administrator"
        } else {
            "Standard user"
        };
        let text = format!(
            "Computer\n{}\n\nRights\n{rights}\n\nTime (UTC)\n{}",
            category::computer(),
            category::now_utc()
        );
        if win32::text_of(self.facts) != text {
            win32::set_text(self.facts, &text);
        }
    }

    fn sync(&self) {
        if self.stage.get() == Stage::Setup {
            let place = self.place();
            let setup = self.setup();
            let (count, all) = (setup.categories.len(), self.rows.len());
            let ready = self.rows.iter().filter(|id| category::readable(id)).count();
            let mut text = format!("{count} of {ready} selected");
            if ready < all {
                text += &format!(", {} unavailable", all - ready);
            }
            if let Some(place) = &place {
                text += &format!("  \u{b7}  {}", free(place));
            }
            win32::set_text(self.summary, &text);
            let problem = setup.problem();
            win32::enable(self.start, problem.is_none());
            let warning = match (&place, problem) {
                (None, _) => "Choose a destination from Save to or select Browse.",
                (_, Some(message)) => message,
                (Some(p), _) if p.examined => {
                    "Saving here changes the examined computer. Prefer a removable drive."
                }
                _ => "",
            };
            win32::set_text(self.warning, warning);
        }
        self.arrange();
    }

    pub fn arrange(&self) {
        let [w, h] = win32::client(self.window);
        let dpi = win32::dpi(self.window);
        let p = |n: i32| px(n, dpi);
        let side = if w >= p(NARROW) && h >= p(348) {
            p(208)
        } else {
            0
        };
        let left = side + p(16);
        let wide = (w - left - p(16)).max(0);
        let foot = h - p(48);
        let r = |x: i32, y: i32, w: i32, h: i32| Rect { x, y, w, h };
        let font = |control: Window| {
            let f = view::app().map_or(null_mut(), |a| a.fonts.get().text);
            win32::measure(self.window, f, &win32::text_of(control))
        };
        let mut at: Vec<(Window, Rect)> = vec![
            (self.view, r(p(8), p(8), p(64), p(28))),
            (self.collect, r(p(76), p(8), p(72), p(28))),
            (self.note, r(p(164), p(8), w - p(180), p(28))),
        ];
        if side > 0 {
            for (n, step) in self.steps.iter().enumerate() {
                at.push((*step, r(p(16), p(58 + 28 * n as i32), p(180), p(24))));
            }
            at.push((self.facts, r(p(16), h - p(172), p(180), p(160))));
        }
        let mut card = Rect::default();
        match self.stage.get() {
            Stage::Setup => {
                // A short window closes the rows up, so that the warning stays above the button.
                let short = foot < p(if wide < p(780) { 490 } else { 434 });
                let step = p(if short { 24 } else { 30 });
                let mut y = p(if short { 50 } else { 54 });
                let marked = self.marked();
                let names = self.profiles.iter().map(|w| font(*w)).max().unwrap_or(0) + p(48);
                let tall = p(if short { 20 } else { 24 });
                for n in 0..4 {
                    let row = if short {
                        let width = wide / 2;
                        r(left + width * (n % 2) as i32, y, width, step)
                    } else {
                        r(left, y, wide, step - p(2))
                    };
                    if n == marked {
                        card = row;
                    }
                    at.push((
                        self.profiles[n],
                        r(
                            row.x + p(8),
                            row.y + (row.h - tall) / 2,
                            names.min(row.w - p(8)),
                            tall,
                        ),
                    ));
                    if short {
                        if n % 2 == 1 {
                            y += step;
                        }
                        continue;
                    }
                    let x = left + p(8) + names;
                    at.push((
                        self.abouts[n],
                        r(x, row.y + (row.h - tall) / 2, left + wide - x - p(4), tall),
                    ));
                    y += step;
                }
                y += p(if short { 4 } else { 10 });
                let gap = p(12);
                let browse = font(self.browse) + p(28);
                let field = |at: &mut Vec<_>, n: usize, control: Window, x: i32, y: i32, w: i32| {
                    at.push((self.labels[n], r(x, y, w, p(18))));
                    // The height of a drop-down list includes its open part.
                    let tall = if n == 2 { p(240) } else { p(24) };
                    at.push((control, r(x, y + p(20), w, tall)));
                };
                let (case, operator) = if short {
                    (p(116), p(112))
                } else {
                    (p(200), p(150))
                };
                let one = short || wide >= p(780);
                let (x, w, row) = if one {
                    let x = left + case + operator + 2 * gap;
                    (x, wide - case - operator - 2 * gap, y)
                } else {
                    (left, wide, y + p(if short { 46 } else { 50 }))
                };
                let small = (wide - gap) / 2;
                let (case, operator) = if one {
                    (case, operator)
                } else {
                    (small, small)
                };
                field(&mut at, 0, self.case, left, y, case);
                field(&mut at, 1, self.operator, left + case + gap, y, operator);
                field(&mut at, 2, self.folder, x, row, w - browse - p(8));
                at.push((self.browse, r(x + w - browse, row + p(19), browse, p(26))));
                y = row + p(if short { 48 } else { 52 });
                at.push((self.originals, r(left, y, wide, p(24))));
                y += p(if short { 24 } else { 28 });
                if !win32::text_of(self.warning).is_empty() {
                    at.push((self.warning, r(left, y, wide, p(24))));
                    y += p(30);
                }
                if foot - y >= p(50) {
                    at.push((self.scope, r(left, y, wide, foot - y - p(8))));
                }
                let start = font(self.start) + p(40);
                let up = font(self.administrator) + p(52);
                let mut end = left + wide - start;
                at.push((self.start, r(end, foot + p(10), start, p(28))));
                if !self.elevated {
                    end -= up + p(8);
                    at.push((self.administrator, r(end, foot + p(10), up, p(28))));
                }
                at.push((
                    self.summary,
                    r(left, foot + p(10), end - left - p(12), p(28)),
                ));
            }
            Stage::Collecting => {
                let stop = p(104);
                let width = wide - stop - p(16);
                at.push((self.heading, r(left, p(50), width, p(29))));
                at.push((self.progress, r(left, p(83), width, p(11))));
                at.push((self.stop, r(left + wide - stop, p(58), stop, p(32))));
                at.push((self.text, r(left, p(103), wide, p(21))));
                at.push((self.estimate, r(left, p(125), wide, p(20))));
                let bar = if self.clock.borrow().position().is_some() {
                    self.meter
                } else {
                    self.moving
                };
                at.push((bar, r(left, p(150), wide, p(9))));
                at.push((self.table, r(left, p(170), wide, (h - p(182)).max(p(50)))));
            }
            Stage::Result => {
                at.push((self.heading, r(left, p(54), wide, p(30))));
                at.push((self.text, r(left, p(84), wide, p(22))));
                let label = font(self.saved[1]) + p(16);
                let copy = p(72);
                let rows = [
                    (0, self.saved_folder, 110),
                    (1, self.saved_sha, 134),
                    (2, self.checksum, 158),
                ];
                for (n, value, y) in rows {
                    at.push((self.saved[n], r(left, p(y), label, p(22))));
                    let w = wide - label - if n == 1 { copy + p(12) } else { 0 };
                    at.push((value, r(left + label, p(y + 3), w, p(18))));
                }
                at.push((self.copy, r(left + wide - copy, p(132), copy, p(26))));
                at.push((self.table, r(left, p(186), wide, foot - p(194))));
                let mut x = left + wide;
                for button in [
                    self.open_session,
                    self.open_report,
                    self.open_folder,
                    self.again,
                ] {
                    let w = font(button) + p(28);
                    x -= w;
                    at.push((button, r(x, foot + p(10), w, p(28))));
                    x -= p(8);
                }
            }
        }
        let animate = self.busy() && self.clock.borrow().position().is_none();
        win32::send(self.moving, 0x40a, usize::from(animate), 40);
        self.card.set(card);
        for control in self.controls() {
            let rect = at
                .iter()
                .find(|(w, _)| *w == control)
                .map_or(Rect::default(), |(_, r)| *r);
            win32::place(control, rect);
        }
        win32::redraw(self.window);
    }

    fn controls(&self) -> Vec<Window> {
        [
            self.view,
            self.collect,
            self.note,
            self.facts,
            self.case,
            self.operator,
            self.folder,
            self.browse,
            self.originals,
            self.warning,
            self.scope,
            self.summary,
            self.start,
            self.administrator,
            self.heading,
            self.text,
            self.progress,
            self.meter,
            self.moving,
            self.estimate,
            self.table,
            self.stop,
            self.saved_folder,
            self.saved_sha,
            self.checksum,
            self.copy,
            self.open_folder,
            self.open_report,
            self.open_session,
            self.again,
        ]
        .into_iter()
        .chain(self.steps)
        .chain(self.profiles)
        .chain(self.abouts)
        .chain(self.labels)
        .chain(self.saved)
        .collect()
    }

    fn paint(&self) {
        let [w, h] = win32::client(self.window);
        let dpi = win32::dpi(self.window);
        let p = |n: i32| px(n, dpi);
        let high = win32::high_contrast();
        let system = |n: i32| win32::brush(win32::system_color(n));
        let own = if high {
            vec![system(5), system(15), system(6), system(13)]
        } else {
            Vec::new()
        };
        let [white, grey, line, accent] = match own.as_slice() {
            [a, b, c, d] => [*a, *b, *c, *d],
            _ => [self.white, self.grey, self.line, self.accent],
        };
        let r = |x: i32, y: i32, w: i32, h: i32| Rect { x, y, w, h };
        let (top, foot) = (p(44), h - p(48));
        let side = if w >= p(NARROW) && h >= p(348) {
            p(208)
        } else {
            0
        };
        let mut parts = vec![
            (r(0, 0, w, h), white),
            (r(0, top - 1, w, 1), line),
            (r(side, foot, w - side, 1), line),
        ];
        if side > 0 {
            parts.push((r(0, top, side, h - top), grey));
            parts.push((r(side - 1, top, 1, h - top), line));
            let y = top + p(14 + 28 * self.stage.get() as i32);
            parts.push((r(0, y + p(4), p(3), p(16)), accent));
        }
        let card = self.card.get();
        if card.seen() {
            parts.push((card, accent));
            let inside = r(card.x + 1, card.y + 1, card.w - 2, card.h - 2);
            parts.push((inside, if high { white } else { self.chosen }));
        }
        win32::paint(self.window, &parts);
        for brush in own {
            win32::delete(brush);
        }
    }

    fn colour(&self, dc: Handle, control: Window) -> Option<isize> {
        if win32::high_contrast() {
            return None;
        }
        let marked = self.marked();
        let chosen =
            marked < 4 && (self.profiles[marked] == control || self.abouts[marked] == control);
        let (back, brush) = if chosen {
            (0xff_f5eb, self.chosen)
        } else if self.steps.contains(&control) || control == self.facts {
            (0xf3_f3f3, self.grey)
        } else if control == self.warning {
            (0xca_f2ff, self.partial)
        } else {
            (0xff_ffff, self.white)
        };
        let quiet = control == self.note
            || self.abouts.contains(&control)
            || self.labels.contains(&control)
            || self.saved.contains(&control);
        win32::ink(dc, if quiet { 0x50_5050 } else { 0 }, back);
        Some(brush as isize)
    }

    fn clicked(&self, id: u16, code: usize) {
        let Some(app) = view::app() else { return };
        let outcome = || {
            let outcome = self.outcome.borrow();
            outcome
                .as_ref()
                .map(|o| (o.folder.clone(), o.manifest_sha256.clone()))
        };
        let open = |path: &Path| {
            if let Err(error) = form::open_path(path) {
                let text = format!("{}\n\n{error}", path.display());
                win32::message(self.window, &text, 0x30);
            }
        };
        match (id, code) {
            (id::FOLDER, choice::CHANGED) => self.sync(),
            (id::CASE | id::OPERATOR, 0x300) if !self.filling.get() => self.sync(),
            (id::VIEW, 0) => app.run(Command::View),
            (id::BROWSE, 0) => self.browse(),
            (id::START, 0) => self.begin(),
            (id::ADMINISTRATOR, 0) => app.run(Command::Administrator),
            (id::STOP, 0) if self.busy() && !matches!(self.phase.get(), "Saving" | "Verifying") => {
                self.ask_stop("Stop the collection?");
            }
            (id::COPY, 0) => {
                if let Some((_, sha)) = outcome() {
                    win32::copy(self.window, &sha);
                }
            }
            (id::OPEN_FOLDER, 0) => {
                if let Some((folder, _)) = outcome() {
                    open(&folder);
                }
            }
            (id::OPEN_REPORT, 0) => {
                if let Some((folder, _)) = outcome() {
                    open(&folder.join("report.html"));
                }
            }
            (id::OPEN_SESSION, 0) => {
                if let Some((dir, anchor)) = outcome() {
                    app.opening.set(true);
                    let _ = app.jobs.send(Job::Open { dir, anchor });
                }
            }
            (id::AGAIN, 0) => {
                self.enter(Stage::Setup);
                self.refresh();
                win32::focus(self.start);
            }
            (n, 0) if (id::PROFILES..id::PROFILES + 4).contains(&n) => {
                self.choose(usize::from(n - id::PROFILES));
            }
            (n, 0) if (id::ABOUTS..id::ABOUTS + 4).contains(&n) => {
                let at = usize::from(n - id::ABOUTS);
                self.choose(at);
                win32::focus(self.profiles[at]);
            }
            _ => {}
        }
    }

    fn message(&self, id: u32, w: usize, l: isize) -> Option<isize> {
        match id {
            win32::WM_SIZE => self.arrange(),
            win32::WM_PAINT => self.paint(),
            win32::WM_SETFOCUS => win32::focus(self.first()),
            win32::WM_COMMAND => self.clicked((w & 0xffff) as u16, w >> 16),
            win32::WM_CTLCOLORSTATIC => return self.colour(w as Handle, l as Window),
            win32::WM_DONE => {
                // SAFETY: only the collection posts here, with this type.
                let event = unsafe { win32::take::<Event>(l) };
                self.event(*event);
            }
            win32::WM_NOTIFY => {
                // SAFETY: a list of this panel sends its notification.
                let change = unsafe { &*(l as *const win32::Listed) };
                if change.notice.from == self.scope
                    && change.notice.code == win32::list::ITEM_CHANGED
                    && !self.filling.get()
                    && checks::toggled(change)
                {
                    let row = change.item as usize;
                    let ready = |id: &&str| category::readable(id);
                    if !self.rows.get(row).is_some_and(ready) {
                        // A click gives a row without a check box one.
                        self.filling.set(true);
                        checks::check(self.scope, row, None);
                        self.filling.set(false);
                    }
                    self.follow(None);
                }
                return None;
            }
            _ => return None,
        }
        Some(0)
    }
}

fn destination(places: &[place::Place], chosen: Option<&Path>) -> Option<usize> {
    let path = chosen?;
    places.iter().position(|p| p.folder == path)
}

fn root(path: &Path) -> &Path {
    path.ancestors().last().unwrap_or(path)
}

unsafe extern "system" fn procedure(window: Window, id: u32, w: usize, l: isize) -> isize {
    PANEL
        .get()
        .and_then(|panel| panel.message(id, w, l))
        .unwrap_or_else(|| win32::default(window, id, w, l))
}

#[cfg(test)]
mod tests {
    use super::{Path, destination, human, place};

    #[test]
    fn a_missing_drive_never_redirects_evidence_to_the_first_folder() {
        let local = Path::new(r"C:\Documents\DiFiro");
        let external = Path::new(r"E:\DiFiro");
        let places = [local, external].map(|path| place::Place {
            folder: path.to_owned(),
            about: String::new(),
            free: None,
            examined: path == local,
        });
        assert_eq!(destination(&places, Some(external)), Some(1));
        assert_eq!(destination(&places[..1], Some(external)), None);
        assert_eq!(destination(&places, None), None);
        assert_eq!(destination(&places, Some(local)), Some(0));
    }

    #[test]
    fn sizes_read_as_in_explorer() {
        assert_eq!(human(820), "820 bytes");
        assert_eq!(human(9 * 1024 + 512), "9.5 KB");
        assert_eq!(human(212 << 30), "212 GB");
    }
}
