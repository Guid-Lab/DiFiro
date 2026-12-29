//! The window, its controls and its messages.
use super::{
    act::Act,
    layout::{Places, px},
    model::{
        Ask, Command, Focus, Line, Model, Place, Read, Target, Tone, branch_text, command,
        set_signs, signs,
    },
    sync::{Scope, Shape},
    win32::{
        self, Draw, DrawnItem, Edges, Handle, Listed, Message, Notice, WS_BORDER, WS_TABSTOP,
        Window, list, tabs,
    },
};
use difiro::{
    category::{self, Page},
    grid::{Fact, Grid, Look, Mark, Node, Shown},
    live::disk::content,
};
use std::{
    cell::{Cell, RefCell},
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
    process::ExitCode,
    ptr::null_mut,
    sync::{Arc, mpsc},
};

/// Control IDs. UI Automation shows them as AutomationId.
pub mod id {
    pub const HOME: u16 = 107;
    pub const OPEN: u16 = 108;
    pub const SCAN: u16 = 109;
    pub const VIEW: u16 = 100;
    pub const COLLECT: u16 = 101;
    pub const SOURCE: u16 = 102;
    pub const SEARCH: u16 = 103;
    pub const PAUSE: u16 = 104;
    pub const INTERVAL: u16 = 105;
    pub const SAVE: u16 = 106;
    pub const CATEGORIES: u16 = 110;
    pub const PLACE: u16 = 111;
    pub const TITLE: u16 = 112;
    pub const ABOUT: u16 = 113;
    pub const CHIPS: u16 = 120;
    pub const MENU: u16 = 130;
    pub const FILTERS: u16 = 131;
    pub const FILTER: u16 = 132;
    pub const COLUMNS: u16 = 133;
    pub const NOTICE: u16 = 140;
    pub const ACTION: u16 = 141;
    pub const TABS: u16 = 150;
    pub const TABLE: u16 = 151;
    pub const PANES: u16 = 152;
    pub const RELATED: u16 = 153;
    pub const LOWER: u16 = 154;
    pub const EMPTY: u16 = 155;
    pub const SCANNING: u16 = 162;
    pub const STATUS: u16 = 160;
    pub const RIGHTS: u16 = 161;
    pub const HEADING: u16 = 170;
    pub const CARDS: u16 = 171;
    pub const DROP: u16 = 174;
    pub const SYSTEM: u16 = 175;
    pub const LABELS: u16 = 176;
    pub const VALUES: u16 = 179;
    pub const LOGO: u16 = 182;
    pub const LAB: u16 = 183;
    pub const WARNING: u16 = 184;
    pub const ADMIN: u16 = 185;
    pub const TOOLS: u16 = 186;
}
const CARDS: [(&str, &str); 3] = [
    (
        "Inspect processes, files and logs without saving a session.",
        "Ctrl+1",
    ),
    (
        "Choose a profile and save a session with SHA-256 checksums.",
        "Ctrl+2",
    ),
    (
        "Verify a session or examine a file, disk image or memory image.",
        "Ctrl+O",
    ),
];

/// The symbols of a remark and of a problem, for the same fonts.
const REMARKS: [&str; 2] = ["\u{e946}", "\u{e7ba}"];
const OLDER_REMARKS: [&str; 2] = ["\u{2139}", "\u{26a0}"];
const GREY: u32 = 0x70_5a68;
const CHIPS: u16 = 6;

pub struct Controls {
    pub form: super::scanner::Form,
    pub home: Window,
    pub open: Window,
    pub scan: Window,
    pub view: Window,
    pub collect: Window,
    pub source: Window,
    pub search: Window,
    pub pause: Window,
    pub interval: Window,
    pub save: Window,
    pub categories: Window,
    pub place: Window,
    pub title: Window,
    pub about: Window,
    pub chips: Vec<Window>,
    pub menu: Window,
    pub filters: Window,
    pub filter: Window,
    pub columns: Window,
    pub notice: Window,
    pub action: Window,
    pub tabs: Window,
    pub table: Window,
    pub empty: Window,
    pub panes: Window,
    pub related: Window,
    pub lower: Window,
    pub scanning: Window,
    pub status: Window,
    pub rights: Window,
    pub heading: Window,
    pub logo: Window,
    pub lab: Window,
    pub warning: Window,
    pub tools: [Window; 2],
    pub cards: Vec<Window>,
    pub drop: Window,
    pub system: Window,
    pub labels: Vec<Window>,
    pub values: Vec<Window>,
}

impl Controls {
    fn new(w: Window) -> Self {
        // SS_NOPREFIX, one line with an ellipsis, centred vertically.
        const LINE: u32 = 0x4280;
        set_signs(win32::signs());
        let [down, _] = signs();
        let button = |id, text: &str| win32::child(w, "Button", id, WS_TABSTOP, text);
        let toggle = |id, text: &str| win32::child(w, "Button", id, WS_TABSTOP | 0x1002, text);
        let label = |id, style, text: &str| win32::child(w, "Static", id, style, text);
        let edit = |id| win32::child(w, "Edit", id, WS_TABSTOP | WS_BORDER | 0x80, "");
        let tab = |id, text: &str| win32::child(w, "SysTabControl32", id, WS_TABSTOP, text);
        Self {
            form: super::scanner::Form::new(w),
            cards: [
                ("View this system", 0xf),
                ("Collect evidence", 0xe),
                ("Open\u{2026}", 0xe),
            ]
            .iter()
            .zip(id::CARDS..)
            .map(|((text, kind), id)| win32::child(w, "Button", id, WS_TABSTOP | kind, text))
            .collect(),
            tools: [
                button(id::ADMIN, "Restart as administrator…"),
                button(id::TOOLS, "Other tools…"),
            ],
            home: button(id::HOME, "Start"),
            open: button(id::OPEN, "Open…"),
            scan: button(id::SCAN, &format!("Scan {down}")),
            view: button(id::VIEW, "Live"),
            collect: button(id::COLLECT, "Collect\u{2026}"),
            source: button(id::SOURCE, "Source"),
            search: edit(id::SEARCH),
            pause: toggle(id::PAUSE, "Pause"),
            interval: button(id::INTERVAL, "Refresh interval"),
            save: button(id::SAVE, "Save as evidence\u{2026}"),
            categories: list::new(w, id::CATEGORIES, "Categories", false),
            place: button(id::PLACE, "Category"),
            title: label(id::TITLE, LINE, ""),
            about: label(id::ABOUT, LINE, ""),
            chips: (0..CHIPS).map(|n| toggle(id::CHIPS + n, "")).collect(),
            menu: button(id::MENU, ""),
            filters: button(id::FILTERS, &format!("Filters {down}")),
            filter: edit(id::FILTER),
            columns: button(id::COLUMNS, "Columns\u{2026}"),
            // SS_NOTIFY | SS_OWNERDRAW
            notice: label(id::NOTICE, 0x10d, ""),
            action: button(id::ACTION, ""),
            tabs: tab(id::TABS, "Tables"),
            table: list::new(w, id::TABLE, "Table", true),
            empty: label(id::EMPTY, 0x81, ""),
            panes: tab(id::PANES, "Details"),
            related: button(id::RELATED, &format!("Related {down}")),
            lower: list::new(w, id::LOWER, "Details", true),
            scanning: win32::child(w, "msctls_progress32", id::SCANNING, 8, ""),
            status: label(id::STATUS, LINE, ""),
            rights: label(id::RIGHTS, LINE | 2, ""),
            heading: label(id::HEADING, LINE, "Start"),
            logo: label(id::LOGO, 0x0d, "DiFiro"),
            lab: label(id::LAB, LINE, "Laboratory build   /   Synthetic data only"),
            warning: label(id::WARNING, LINE, "Before you collect"),
            drop: label(
                id::DROP,
                LINE,
                "Live tools change the system. Save evidence on a separate drive.",
            ),
            system: label(id::SYSTEM, LINE, "Windows forensics"),
            labels: ["Computer and system", "Access", "Time"]
                .iter()
                .zip(id::LABELS..)
                .map(|(text, id)| label(id, 0x80, text))
                .collect(),
            values: (id::VALUES..id::VALUES + 3)
                .map(|id| label(id, if id == id::VALUES { 0x80 } else { 0x4080 }, ""))
                .collect(),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Fonts {
    pub text: Handle,
    pub strong: Handle,
    pub table: Handle,
    pub table_strong: Handle,
    pub fixed: Handle,
    pub title: Handle,
    pub heading: Handle,
    /// Null where no font of this release has them.
    remarks: Handle,
    remark_symbols: [&'static str; 2],
}

fn remarks(height: i32) -> (Handle, [&'static str; 2]) {
    for (font, signs) in [
        (win32::symbols(height), REMARKS),
        (win32::older_symbols(height), OLDER_REMARKS),
    ] {
        if win32::draws(font, &signs.concat()) {
            return (font, signs);
        }
        win32::delete(font);
    }
    (std::ptr::null_mut(), [""; 2])
}

impl Fonts {
    fn new(dpi: u32) -> Self {
        let (remarks, remark_symbols) = remarks(px(14, dpi));
        Self {
            text: win32::font(px(13, dpi), false),
            strong: win32::font(px(13, dpi), true),
            table: win32::font(px(12, dpi), false),
            table_strong: win32::font(px(12, dpi), true),
            fixed: win32::fixed_font(px(12, dpi)),
            title: win32::font(px(16, dpi), true),
            heading: win32::font(px(28, dpi), true),

            remarks,
            remark_symbols,
        }
    }
    fn free(self) {
        for font in [
            self.text,
            self.strong,
            self.table,
            self.table_strong,
            self.fixed,
            self.title,
            self.heading,
            self.remarks,
        ] {
            win32::delete(font);
        }
    }
}

#[derive(Clone, Copy)]
pub struct Brushes {
    pub white: Handle,
    pub grey: Handle,
    pub line: Handle,
    pub night: Handle,
    pub orange: Handle,
}

pub enum Job {
    Read(Ask, Option<Arc<difiro::live::scan::Progress>>),
    Open { dir: PathBuf, anchor: String },
}

pub type Session = (String, Vec<(&'static str, Vec<Grid>)>, Option<Grid>);

pub enum Done {
    Read(Ask, Read),
    Opened(PathBuf, String, Result<Session, String>),
    /// The end of work beside the window: the title, what is said when it
    /// failed, and the text or the cause.
    Ended(&'static str, &'static str, Result<String, String>),
    /// The daily check of the rule sets. What it found is on their page.
    RulesChecked,
    Hashed(Result<String, String>),
}

pub struct App {
    pub window: Window,
    pub c: Controls,
    pub model: RefCell<Model>,
    pub jobs: mpsc::Sender<Job>,
    background: mpsc::Sender<Job>,
    pub fonts: Cell<Fonts>,
    pub brushes: Brushes,
    /// Set while the program changes its own controls.
    pub filling: Cell<bool>,
    pub places: RefCell<Places>,
    pub lines: RefCell<Vec<Line>>,
    pub facts: RefCell<Vec<Fact>>,
    pub table: RefCell<Shape>,
    pub lower: RefCell<Shape>,
    /// Rows of the last view, to keep the scroll position.
    pub keys: RefCell<Vec<String>>,
    /// The rules of the last YARA scan.
    pub rules: RefCell<String>,
    /// The folder of the rule sets, when it is not the usual one.
    pub store: RefCell<Option<PathBuf>>,
    pub lower_points: Cell<i32>,
    drag: Cell<Option<(i32, i32)>>,
    pub act: Cell<Option<Act>>,
    pub scan: RefCell<Option<Arc<difiro::live::scan::Progress>>>,
    pub on_group: Cell<Option<&'static str>>,
    /// The table column that the user clicked last.
    pub cell: Cell<usize>,
    pub opening: Cell<bool>,
    /// Set while a deleted file is being saved.
    pub saving: Cell<bool>,
    /// The key of VirusTotal, only here.
    pub key: RefCell<String>,
    pub online: Cell<bool>,
    last_focus: Cell<Window>,
    /// The control that holds the focus while the table is hidden.
    pub parked: Cell<Window>,
    pub computer: String,
    second: Cell<u64>,
}

thread_local! {
    static APP: Cell<Option<&'static App>> = const { Cell::new(None) };
}

pub fn app() -> Option<&'static App> {
    APP.get()
}

fn work(job: Job) -> Done {
    match job {
        Job::Read(ask, progress) => {
            let page = (!ask.only_also).then(|| {
                let id = match ask.scope.as_str() {
                    "" => ask.category.to_owned(),
                    scope => format!("{}:{scope}", ask.category),
                };
                let read = || category::read(&id);
                progress
                    .map_or_else(read, |p| p.run(read))
                    .map(|p| p.grids)
                    .map_err(|e| e.to_string())
            });
            let also = ask
                .also
                .as_deref()
                .map(|id| difiro::interface::live_grid(id).map_err(|e| e.to_string()));
            Done::Read(ask, Read { page, also })
        }
        Job::Open { dir, anchor } => {
            if difiro::evidence::is_session(&dir) {
                let opened = difiro::evidence::review(&dir, &anchor)
                    .map(|session| {
                        let pages: Vec<_> = session
                            .pages
                            .into_iter()
                            .map(|(category, grids)| (category.id, grids))
                            .collect();
                        let caption = pages
                            .iter()
                            .find_map(|(_, grids)| grids.first())
                            .map(|g| g.source.caption())
                            .unwrap_or_default();
                        (caption, pages, None)
                    })
                    .map_err(|e| e.to_string());
                return Done::Opened(dir, anchor, opened);
            }
            let opened = difiro::batch::review(&dir, &anchor)
                .map(|session| {
                    let pages: Vec<_> = category::session_pages(&session)
                        .into_iter()
                        .map(|(id, Page { grids })| (id, grids))
                        .collect();
                    let caption = pages
                        .iter()
                        .find_map(|(_, grids)| grids.first())
                        .map(|g| g.source.caption())
                        .unwrap_or_default();
                    let modules = session.grid("modules").filter(|g| !g.rows.is_empty());
                    (caption, pages, modules)
                })
                .map_err(|e| e.to_string());
            Done::Opened(dir, anchor, opened)
        }
    }
}

fn worker(window: usize, jobs: mpsc::Receiver<Job>) {
    const STOPPED: &str = "The reading stopped because of a program error.";
    for job in jobs {
        let failed = match &job {
            Job::Read(ask, _) => Done::Read(
                ask.clone(),
                Read {
                    page: (!ask.only_also).then(|| Err(STOPPED.into())),
                    also: ask.also.is_some().then(|| Err(STOPPED.into())),
                },
            ),
            Job::Open { dir, anchor } => {
                Done::Opened(dir.clone(), anchor.clone(), Err(STOPPED.into()))
            }
        };
        let done = catch_unwind(AssertUnwindSafe(|| work(job))).unwrap_or(failed);
        win32::post(window, done);
    }
}

/// Opens the window and returns after it closed. The first argument is a
/// category as `ID[/TABLE][:SCOPE]`, or `collect` with the fields of
/// `Panel::restored`.
pub fn open(place: &[String]) -> ExitCode {
    let window = win32::main_window("DiFiro", procedure);
    if window.is_null() {
        win32::message(null_mut(), "The DiFiro window could not be opened.", 0x10);
        return ExitCode::from(4);
    }
    let (jobs, queue) = mpsc::channel();
    let (background, preload) = mpsc::channel();
    let address = window as usize;
    std::thread::spawn(move || worker(address, queue));
    std::thread::spawn(move || worker(address, preload));
    let app: &'static App = Box::leak(Box::new(App {
        window,
        c: Controls::new(window),
        model: RefCell::new(Model::new(difiro::rights::Rights::current())),
        jobs,
        background,
        fonts: Cell::new(Fonts::new(win32::dpi(window))),
        brushes: Brushes {
            white: win32::brush(0xff_ffff),
            grey: win32::brush(0xf6_eff4),
            line: win32::brush(0xde_d4da),
            night: win32::brush(0x2a_141d),
            orange: win32::brush(0x2e_76ff),
        },
        filling: Cell::new(false),
        places: RefCell::default(),
        lines: RefCell::default(),
        facts: RefCell::default(),
        table: RefCell::default(),
        lower: RefCell::default(),
        keys: RefCell::default(),
        rules: RefCell::default(),
        store: RefCell::default(),
        lower_points: Cell::new(226),
        drag: Cell::new(None),
        act: Cell::new(None),
        scan: RefCell::default(),
        on_group: Cell::new(None),
        cell: Cell::new(0),
        opening: Cell::new(false),
        saving: Cell::new(false),
        key: RefCell::default(),
        online: Cell::new(true),
        last_focus: Cell::new(null_mut()),
        parked: Cell::new(std::ptr::null_mut()),
        computer: category::computer(),
        second: Cell::new(0),
    }));
    APP.set(Some(app));
    win32::menu_bar(window, &app.menus());
    // Windows XP cuts the left edge of the hint, whatever the margin.
    let old = category::windows_version().is_some_and(|((major, ..), _)| major < 6);
    let lead = if old { "  " } else { "" };
    for (edit, cue) in [
        (app.c.search, "Search all categories  Ctrl+Shift+F"),
        (app.c.filter, "Filter  Ctrl+F"),
    ] {
        let cue = win32::wide(&format!("{lead}{cue}"));
        win32::send(edit, 0x1501, 1, cue.as_ptr() as isize);
    }
    for (card, (note, _)) in app.c.cards.iter().zip(CARDS) {
        win32::command_link(*card, note);
    }
    super::collect::create(window);
    app.dress();
    win32::centre(window, [1280, 800]);
    match place {
        [first, setup @ ..] if first == "collect" => {
            app.model.borrow_mut().go(Place::Collect);
            app.panel(|p| {
                p.show();
                p.restore(setup);
            });
        }
        [first, ..] => app.model.borrow_mut().start_at(first),
        [] => {}
    }
    app.sync(Scope::All);
    win32::accept_files(window);
    win32::show(window);
    app.tick();
    win32::timer(window, 250);
    std::thread::spawn(move || {
        if content::daily_update(&content::rule_store()).is_some() {
            win32::post(address, Done::RulesChecked);
        }
    });
    win32::pump(window, |message| app.key(message));
    ExitCode::SUCCESS
}

impl App {
    /// Fonts and row heights for the current scale.
    fn dress(&self) {
        let dpi = win32::dpi(self.window);
        let f = self.fonts.get();
        let c = &self.c;
        let set = |w: Window, font: Handle| {
            win32::send(w, win32::WM_SETFONT, font as usize, 1);
        };
        for w in [
            c.home, c.open, c.scan, c.view, c.collect, c.source, c.search, c.pause, c.interval,
            c.save, c.place, c.about, c.menu, c.filters, c.filter, c.columns, c.notice, c.action,
            c.tabs, c.empty, c.panes, c.related, c.status, c.rights, c.drop, c.lab,
        ]
        .iter()
        .chain(&c.chips)
        .chain(&c.cards)
        .chain(&c.tools)
        .chain(&c.labels)
        .chain(&c.values)
        .chain(&c.form.controls)
        {
            set(*w, f.text);
        }
        set(c.system, f.title);
        set(c.warning, f.strong);
        set(c.title, f.title);
        set(c.heading, f.heading);
        for w in [c.categories, c.table, c.lower] {
            set(w, f.table);
        }
        list::row_height(c.categories, px(26, dpi));
        self.row_heights();
        list::columns(
            c.categories,
            &[("Category", 10, false), ("State", 10, true)],
        );
        // Margins of the text fields.
        for w in [c.search, c.filter] {
            let margin = px(6, dpi) as isize;
            win32::send(w, 0xd3, 3, margin << 16 | margin);
        }
        *self.table.borrow_mut() = Shape::default();
        *self.lower.borrow_mut() = Shape::default();
        self.panel(|p| p.dress());
    }

    pub fn panel(&self, act: impl FnOnce(&super::collect::Panel)) {
        if let Some(panel) = super::collect::panel() {
            act(panel);
        }
    }

    pub fn collecting(&self) -> bool {
        self.model.borrow().place == Place::Collect
    }

    /// Closes the window, unless a collection has to end first.
    pub fn close(&self) {
        const STOP: &str = "Work in the background has not ended. Close DiFiro now? A file that is being saved stays incomplete.";
        // Yes and No, a warning, No is the default.
        if (self.saving.get() || self.scan.borrow().is_some())
            && win32::message(self.window, STOP, 0x134) != 6
        {
            return;
        }
        if super::collect::panel().is_none_or(|p| p.may_close()) {
            win32::destroy(self.window);
        }
    }

    pub fn row_heights(&self) {
        let points = if self.model.borrow().comfortable {
            28
        } else {
            22
        };
        let height = px(points, win32::dpi(self.window));
        list::row_height(self.c.table, height);
        list::row_height(self.c.lower, height);
    }

    /// Starts the next reading when one is due.
    pub fn tick(&self) {
        let Ok(mut model) = self.model.try_borrow_mut() else {
            return;
        };
        if self.opening.get() || self.scan.borrow().is_some() {
            return;
        }
        let ask = model.next(win32::now_ms());
        let background = model.preload();
        drop(model);
        if let Some(job) = background {
            let _ = self.background.send(Job::Read(job, None));
        }
        if let Some(ask) = ask {
            // The worker lives as long as the window.
            let running = !ask.only_also && super::model::scan_command(ask.category).is_some();
            let progress = running.then(|| Arc::new(difiro::live::scan::Progress::default()));
            if running {
                self.scan.replace(progress.clone());
                self.sync(Scope::Data);
            }
            let _ = self.jobs.send(Job::Read(ask, progress));
        }
    }

    fn timer(&self) {
        self.tick();
        let second = win32::now_ms() / 1000;
        if self.second.replace(second) != second {
            if self.at_start() {
                win32::set_text(self.c.values[2], &category::now_utc());
            } else if self.collecting() {
                self.panel(|p| p.tell());
            } else if let Some(scan) = self.scan.borrow().as_ref() {
                win32::set_text(self.c.status, &scan.status());
            }
        }
    }

    pub fn at_start(&self) -> bool {
        self.model.borrow().place == Place::Start
    }

    fn done(&self, done: Done) {
        match done {
            Done::Read(ask, read) => {
                if !ask.background
                    && !ask.only_also
                    && super::model::scan_command(ask.category).is_some()
                {
                    self.scan.take();
                }
                let mut model = self.model.borrow_mut();
                model.finish(&ask, read, win32::now_ms());
                let sidebar_only = ask.background
                    && model.place != Place::Category(ask.category)
                    && !matches!(
                        model.pane,
                        difiro::category::Pane::Connections | difiro::category::Pane::Services
                    );
                drop(model);
                if sidebar_only {
                    self.sync_counts();
                } else {
                    self.sync(Scope::Data);
                }
                self.tick();
            }
            Done::Opened(dir, anchor, result) => {
                self.opening.set(false);
                self.opened(&dir, &anchor, result);
            }
            Done::Ended(title, failed, end) => self.ended(title, failed, end),
            Done::RulesChecked => self.rules_changed(),
            Done::Hashed(sum) => self.confirm_lookup(sum),
        }
    }

    pub fn focus_kind(&self) -> Focus {
        let f = win32::focused();
        let c = &self.c;
        match f {
            _ if f == c.search || f == c.filter || c.form.input(f) => Focus::Text,
            _ if f == c.categories => Focus::Categories,
            _ if f == c.table => Focus::Table,
            _ if f == c.lower => Focus::Lower,
            _ => Focus::Other,
        }
    }

    /// The keys of the menu stay, the other keys belong to the panel.
    fn panel_key(&self, key: u32) -> bool {
        let Some(panel) = super::collect::panel() else {
            return false;
        };
        let held = [0x11, 0x10, 0x12].map(win32::held);
        if key == 0x0d && held == [false; 3] {
            panel.enter_key();
            return true;
        }
        let focus = if panel.typing() {
            Focus::Text
        } else {
            Focus::Other
        };
        let general = command(key, held, focus).filter(|c| {
            matches!(
                c,
                Command::View
                    | Command::Collect
                    | Command::Open
                    | Command::GoTo
                    | Command::Exit
                    | Command::Back
                    | Command::Forward
                    | Command::Keys
                    | Command::About
            )
        });
        if let Some(command) = general {
            self.run(command);
        }
        general.is_some()
    }

    /// Keys before the dialog keys of Windows. True when handled.
    fn key(&self, m: &Message) -> bool {
        if m.id != win32::WM_KEYDOWN && m.id != win32::WM_SYSKEYDOWN {
            return false;
        }
        let key = m.wparam as u32;
        if self.collecting() {
            return self.panel_key(key);
        }
        let focused = win32::focused();
        let c = &self.c;
        let focus = self.focus_kind();
        let held = [0x11, 0x10, 0x12].map(win32::held);
        let header = list::header(c.table);
        if held == [false; 3] {
            match key {
                0x0d => {
                    if c.form.input(focused) {
                        self.scan_button(super::scanner::RUN);
                    } else if c.form.controls.contains(&focused) {
                        win32::send(focused, 0xf5, 0, 0);
                    } else {
                        self.enter(focused, header, focus);
                    }
                    return true;
                }
                0x1b => {
                    if c.form.input(focused) {
                        win32::focus(c.categories);
                    } else if focus == Focus::Text {
                        win32::set_text(focused, "");
                        win32::focus(c.table);
                    }
                    return true;
                }
                0x20 | 0x25 | 0x27 if focus == Focus::Categories => {
                    let Some(group) = self.on_group.get() else {
                        return false;
                    };
                    let close = [(0x25, true), (0x27, false)]
                        .iter()
                        .find(|(k, _)| *k == key)
                        .map(|(_, close)| *close);
                    self.model.borrow_mut().toggle(group, close);
                    self.sync(Scope::All);
                    return true;
                }
                0x25 | 0x27 if focus == Focus::Table => {
                    let moved = self.model.borrow_mut().branch(key == 0x27);
                    if moved {
                        self.sync(Scope::Data);
                    }
                    return moved;
                }
                0x25 | 0x27 if focused == header => {
                    win32::send(header, m.id, m.wparam, m.lparam);
                    return true;
                }
                0x20 if focused == header => {
                    self.enter(focused, header, focus);
                    return true;
                }
                _ => {}
            }
        }
        match command(key, held, focus) {
            Some(command) => {
                self.run(command);
                true
            }
            None => false,
        }
    }

    fn enter(&self, focused: Window, header: Window, focus: Focus) {
        let c = &self.c;
        if focused == c.search {
            let text = win32::text_of(c.search);
            self.model.borrow_mut().find(&text);
            self.sync(Scope::All);
            win32::focus(c.table);
        } else if focused == c.filter {
            win32::focus(c.table);
        } else if focused == header {
            let column = win32::send(header, 0x121b, 0, 0);
            self.sort(usize::try_from(column).unwrap_or(0));
        } else if focus == Focus::Table {
            self.open_row();
        } else if focus == Focus::Categories {
            match self.on_group.get() {
                Some(group) => {
                    self.model.borrow_mut().toggle(group, None);
                    self.sync(Scope::All);
                }
                None => win32::focus(c.table),
            }
        } else if focused != c.lower && focused != c.tabs && focused != c.panes {
            win32::send(focused, 0xf5, 0, 0);
        }
    }

    /// Enter or a double click on a row.
    fn open_row(&self) {
        let searching = self.model.borrow().place == Place::Search;
        if searching {
            if self.model.borrow_mut().follow_hit() {
                self.sync(Scope::All);
                self.tick();
            }
        } else {
            let folder = self.model.borrow().folder();
            match folder {
                Some(path) => self.walk(path),
                None => self.run(Command::Properties),
            }
        }
    }

    pub fn walk(&self, path: String) {
        self.model.borrow_mut().walk(path);
        self.sync(Scope::All);
        self.tick();
    }

    pub fn sort(&self, column: usize) {
        if column == 0 {
            return;
        }
        let mut model = self.model.borrow_mut();
        let tree = model.is_tree();
        model.look(|look, grid| {
            if let Some(&at) = look.columns(grid).get(column - 1) {
                look.click(at, tree);
            }
        });
        drop(model);
        self.sync(Scope::Data);
        if let Some(row) = list::selected(self.c.table) {
            list::see(self.c.table, row);
        }
    }

    /// The node of a visible row and whether the point is on its sign.
    fn on_sign(&self, row: usize, x: i32) -> Option<bool> {
        let (node, prefix) = {
            let model = self.model.borrow();
            let tree = model.is_tree();
            let shelf = model.shelf()?;
            let shown = *shelf.rows().get(row)?;
            if shown.node == Node::Leaf {
                return None;
            }
            let depth = shelf.grid()?.rows.get(shown.row)?.depth;
            (shown.node, branch_text("", depth, shown.node, tree))
        };
        let mut area = [0i32; 4];
        win32::send(self.c.table, 0x100e, row, area.as_mut_ptr() as isize);
        let first = win32::send(self.c.table, 0x101d, 0, 0) as i32;
        let wide = win32::measure(self.window, self.fonts.get().table, &prefix);
        let from = area[0] + first;
        let slack = px(8, win32::dpi(self.window));
        (from..from + wide + slack)
            .contains(&x)
            .then_some(node == Node::Collapsed)
    }

    fn table_notice(&self, code: u32, l: isize) -> isize {
        // SAFETY: all codes below carry a list notice.
        let listed = || unsafe { *(l as *const Listed) };
        match code {
            list::ITEM_CHANGED => {
                let n = listed();
                if self.filling.get() || n.new_state & !n.old_state & 2 == 0 || n.item < 0 {
                    return 0;
                }
                self.model.borrow_mut().select(Some(n.item as usize));
                self.sync(Scope::Selection);
                self.tick();
            }
            list::HEADER_CLICK => self.sort(listed().sub_item.max(0) as usize),
            list::CLICK | list::DOUBLE_CLICK => {
                let n = listed();
                let Ok(row) = usize::try_from(n.item) else {
                    return 0;
                };
                self.cell.set((n.sub_item.max(1) - 1) as usize);
                if let Some(open) = self.on_sign(row, n.point[0]) {
                    let mut model = self.model.borrow_mut();
                    model.select(Some(row));
                    model.branch(open);
                    drop(model);
                    self.sync(Scope::Data);
                } else if code == list::DOUBLE_CLICK {
                    self.open_row();
                }
            }
            _ => {}
        }
        0
    }

    fn category_notice(&self, code: u32, l: isize) -> isize {
        // SAFETY: both codes carry a list notice.
        let listed = || unsafe { *(l as *const Listed) };
        let target = |row: i32| {
            let lines = self.lines.borrow();
            let line = usize::try_from(row).ok().and_then(|r| lines.get(r));
            line.map(|line| line.target)
        };
        match code {
            list::ITEM_CHANGED => {
                let n = listed();
                if self.filling.get() || n.new_state & !n.old_state & 2 == 0 {
                    return 0;
                }
                match target(n.item) {
                    Some(Target::Group(group)) => self.on_group.set(Some(group)),
                    Some(Target::Category(id)) => self.go(id),
                    None => {}
                }
            }
            list::CLICK => {
                if let Some(Target::Group(group)) = target(listed().item) {
                    self.on_group.set(Some(group));
                    self.model.borrow_mut().toggle(group, None);
                    self.sync(Scope::All);
                }
            }
            _ => {}
        }
        0
    }

    pub fn go(&self, category: &'static str) {
        self.on_group.set(None);
        self.cell.set(0);
        self.model.borrow_mut().go(Place::Category(category));
        self.sync(Scope::All);
        self.tick();
    }

    fn notify(&self, l: isize) -> isize {
        // SAFETY: WM_NOTIFY carries a structure that starts with a notice.
        let notice = unsafe { *(l as *const Notice) };
        let c = &self.c;
        let from = notice.from;
        let is_list = from == c.table || from == c.lower || from == c.categories;
        match notice.code {
            list::GET_TEXT if is_list => {
                // SAFETY: the code names an item request.
                unsafe { list::answer(l, |row, column| self.text(from, row, column)) };
                0
            }
            // A search by typing needs an answer: nothing found.
            LVN_FIND if is_list => -1,
            list::CUSTOM_DRAW if is_list => self.draw(from, l),
            list::CUSTOM_DRAW if self.c.cards.contains(&from) => {
                // SAFETY: the code names a drawing request of a button, which starts
                // with the same fields as the request of a list.
                let draw = unsafe { &*(l as *const Draw) };
                if draw.stage != 1 || win32::high_contrast() {
                    return 0;
                }
                self.card(from, draw.dc, draw.area, draw.state);
                4
            }
            code if from == c.table => self.table_notice(code, l),
            code if from == c.categories => self.category_notice(code, l),
            list::HEADER_CLICK if from == c.lower => {
                // SAFETY: the code names a list notice.
                let column = unsafe { (*(l as *const Listed)).sub_item }.max(0) as usize;
                let mut model = self.model.borrow_mut();
                let child = &mut model.child;
                if let (Some(grid), false) = (&child.grid, self.lower.borrow().facts)
                    && let Some(&at) = child.look.columns(grid).get(column)
                {
                    child.look.click(at, false);
                    child.shown = grid.shown(&child.look);
                }
                drop(model);
                self.sync(Scope::Selection);
                0
            }
            list::ITEM_CHANGED if from == c.lower && !self.filling.get() => {
                let mut model = self.model.borrow_mut();
                let row = list::selected(c.lower);
                let child = &mut model.child;
                if let (Some(grid), false) = (&child.grid, self.lower.borrow().facts) {
                    child.look.selected = row
                        .and_then(|r| child.shown.get(r))
                        .and_then(|s| grid.rows.get(s.row))
                        .map(|r| r.key.clone());
                }
                0
            }
            tabs::CHANGED if from == c.tabs => {
                self.cell.set(0);
                self.model.borrow_mut().turn(tabs::selected(c.tabs));
                self.sync(Scope::All);
                self.tick();
                0
            }
            tabs::CHANGED if from == c.panes => {
                let at = tabs::selected(c.panes);
                let mut model = self.model.borrow_mut();
                let pane = model.category().and_then(|c| c.panes.get(at).copied());
                if let Some(pane) = pane {
                    model.show_pane(pane);
                }
                drop(model);
                self.sync(Scope::Selection);
                self.tick();
                0
            }
            _ => 0,
        }
    }

    fn text(&self, from: Window, row: usize, column: usize) -> String {
        if from == self.c.categories {
            let lines = self.lines.borrow();
            return lines
                .get(row)
                .map_or_else(String::new, |line| match column {
                    0 => line.text.clone(),
                    _ => line.state.clone(),
                });
        }
        let Ok(model) = self.model.try_borrow() else {
            return String::new();
        };
        if from == self.c.lower {
            if self.lower.borrow().facts {
                let facts = self.facts.borrow();
                return facts.get(row).map_or_else(String::new, |f| match column {
                    0 => f.name.to_string(),
                    _ => f.value.to_string(),
                });
            }
            let child = &model.child;
            return child
                .grid
                .as_ref()
                .and_then(|g| cell(g, &child.look, &child.shown, row, column))
                .unwrap_or_default();
        }
        let Some((grid, look, shown)) = main_table(&model) else {
            return String::new();
        };
        let Some(line) = shown.get(row) else {
            return String::new();
        };
        let Some(record) = grid.rows.get(line.row) else {
            return String::new();
        };
        if column == 0 {
            return record.mark.map_or("", Mark::sign).to_string();
        }
        let text = cell(grid, look, shown, row, column - 1).unwrap_or_default();
        if column == 1 {
            branch_text(&text, record.depth, line.node, model.is_tree())
        } else {
            text
        }
    }

    fn draw(&self, from: Window, l: isize) -> isize {
        const ROW: u32 = 0x1_0001;
        const CELL: u32 = 0x3_0001;
        // SAFETY: the code names a drawing request of a list.
        let draw = unsafe { &mut *(l as *mut Draw) };
        if draw.stage == 1 {
            return 0x20;
        }
        if win32::high_contrast() {
            return 0;
        }
        if from == self.c.categories {
            let lines = self.lines.borrow();
            let Some(line) = lines.get(draw.item) else {
                return 0;
            };
            draw.back = 0xf6_eff4;
            let fonts = self.fonts.get();
            if draw.stage == ROW {
                let Target::Group(group) = line.target else {
                    return 0x20;
                };
                // The name of a group can use the whole row.
                let here = self.on_group.get() == Some(group);
                let area = list::row_area(from, draw.item).unwrap_or(draw.area);
                let back = if here { 0xde_edff } else { draw.back };
                win32::fill(draw.dc, area, back);
                let dpi = win32::dpi(self.window);
                let text = |font: Handle, text: &str| win32::measure(self.window, font, text);
                let y = area.top + (area.bottom - area.top - px(16, dpi)) / 2;
                let x = area.left + px(6, dpi);
                let right = area.right - px(8, dpi) - text(fonts.table, &line.state);
                win32::write(draw.dc, fonts.table_strong, 0, [x, y], area, &line.text);
                win32::write(draw.dc, fonts.table, GREY, [right, y], area, &line.state);
                return 4;
            }
            win32::select(draw.dc, fonts.table);
            draw.text = if draw.sub_item == 1 { GREY } else { 0 };
            return 2;
        }
        let Ok(model) = self.model.try_borrow() else {
            return 0;
        };
        let table = if from == self.c.table {
            main_table(&model)
        } else if self.lower.borrow().facts {
            None
        } else {
            let child = &model.child;
            child
                .grid
                .as_ref()
                .map(|g| (g, &child.look, child.shown.as_slice()))
        };
        let Some((grid, look, shown)) = table else {
            return 0;
        };
        let Some(line) = shown.get(draw.item) else {
            return 0;
        };
        let Some(row) = grid.rows.get(line.row) else {
            return 0;
        };
        let ink = if line.dim { GREY } else { 0 };
        if draw.stage == ROW && row.heading {
            // The place of the rows below can use the whole row.
            let area = list::row_area(from, draw.item).unwrap_or(draw.area);
            let here = list::selected(from) == Some(draw.item);
            win32::fill(draw.dc, area, if here { 0xde_edff } else { 0xf6_eff4 });
            let dpi = win32::dpi(self.window);
            let y = area.top + (area.bottom - area.top - px(16, dpi)) / 2;
            let x = area.left + px(24, dpi);
            let text = branch_text(&row.cells[0].text, 0, line.node, true);
            let font = self.fonts.get().table_strong;
            win32::write(draw.dc, font, ink, [x, y], area, &text);
            return 4;
        }
        draw.text = ink;
        draw.back = match row.mark {
            Some(Mark::Added) => 0xe9_f4e4,
            Some(Mark::Changed) => 0xff_f5ed,
            Some(Mark::Closed) => 0xe7_e7fc,
            None => 0xff_ffff,
        };
        if draw.stage == CELL {
            let skip = i32::from(from == self.c.table);
            let at = usize::try_from(draw.sub_item - skip)
                .ok()
                .and_then(|n| look.columns(grid).get(n).copied());
            if at.is_some_and(|at| row.cells[at].missing.is_some()) {
                draw.text = GREY;
            }
            let bytes = grid.title == "Hex" || at.is_some_and(|at| grid.columns[at].name == "Hex");
            let fonts = self.fonts.get();
            win32::select(draw.dc, if bytes { fonts.fixed } else { fonts.table });
            return 2;
        }
        0x20
    }

    /// A card of the first screen: symbol, name, note and shortcut.
    /// The state bits are the same in both kinds of drawing request.
    fn card(&self, from: Window, dc: Handle, area: Edges, state: u32) {
        let Some(n) = self.c.cards.iter().position(|w| *w == from) else {
            return;
        };
        const PRESSED: u32 = 1;
        const FOCUS: u32 = 0x10;
        const HOT: u32 = 0x40;
        let dpi = win32::dpi(self.window);
        let p = |points| px(points, dpi);
        let fonts = self.fonts.get();
        let focus = state & FOCUS != 0;
        let inside = |by: i32| Edges {
            left: area.left + by,
            top: area.top + by,
            right: area.right - by,
            bottom: area.bottom - by,
        };
        let [back, edge, sign, strong, quiet] = if win32::high_contrast() {
            // COLOR_WINDOW, COLOR_HIGHLIGHT and COLOR_WINDOWTEXT.
            let text = win32::system_color(8);
            let edge = if focus { win32::system_color(13) } else { text };
            [win32::system_color(5), edge, text, text, text]
        } else {
            let back = match state {
                s if s & PRESSED != 0 => 0xc8_deff,
                s if s & HOT != 0 || focus => 0xdc_ecff,
                _ => 0xff_ffff,
            };
            let edge = if focus { 0x00_3cb7 } else { 0xe2_d4dc };
            [
                back,
                edge,
                if focus { edge } else { 0x30_1924 },
                0x30_1924,
                GREY,
            ]
        };
        win32::fill(dc, area, edge);
        win32::fill(dc, inside(p(if focus { 2 } else { 1 })), back);
        let (note, key) = CARDS[n];
        let mid = (area.top + area.bottom) / 2;
        let x = area.left + p(22);
        let line = |points: &[[i32; 2]]| {
            let path: Vec<_> = points
                .iter()
                .map(|[a, b]| [x + p(*a), mid + p(*b + 14) - p(14)])
                .collect();
            win32::stroke(dc, p(2), sign, &path);
        };
        match n {
            0 => {
                line(&[[0, -12], [10, -12], [10, -4], [0, -4], [0, -12]]);
                line(&[[5, -4], [5, 10], [14, 10]]);
                line(&[[5, 1], [14, 1]]);
                for y in [-2, 7] {
                    line(&[[14, y], [26, y], [26, y + 6], [14, y + 6], [14, y]]);
                }
            }
            1 => {
                line(&[[13, -13], [13, 4]]);
                line(&[[6, -3], [13, 4], [20, -3]]);
                line(&[[1, 2], [1, 12], [25, 12], [25, 2]]);
            }
            _ => {
                line(&[
                    [1, -10],
                    [10, -10],
                    [14, -6],
                    [25, -6],
                    [25, 11],
                    [1, 11],
                    [1, -10],
                ]);
                line(&[[1, 0], [25, 0]]);
            }
        }
        let arrow = area.right - p(26);
        win32::stroke(
            dc,
            p(2),
            strong,
            &[
                [arrow, mid - p(4)],
                [arrow + p(4), mid],
                [arrow, mid + p(4)],
            ],
        );
        let text_x = area.left + p(68);
        let key_x = area.right - p(54) - win32::measure(self.window, fonts.text, key);
        let tall = area.bottom - area.top >= p(64);
        let y = mid - p(if tall { 22 } else { 10 });
        win32::write(
            dc,
            fonts.title,
            strong,
            [text_x, y],
            Edges {
                right: key_x - p(8),
                ..inside(p(2))
            },
            &win32::text_of(from),
        );
        win32::write(dc, fonts.text, quiet, [key_x, y + p(2)], inside(p(2)), key);
        if tall {
            win32::write(
                dc,
                fonts.text,
                quiet,
                [text_x, mid + p(5)],
                inside(p(2)),
                note,
            );
        }
    }

    /// The line above the table: quiet for a remark, tinted for a problem.
    fn remark(&self, dc: Handle, area: Edges) {
        let p = |points| px(points, win32::dpi(self.window));
        let fonts = self.fonts.get();
        let message = self.model.borrow().notice();
        let problem = matches!(message.tone, Tone::Partial | Tone::Failed);
        let [back, bar, sign, ink, link] = if win32::high_contrast() {
            // COLOR_WINDOW, COLOR_WINDOWTEXT and COLOR_HOTLIGHT.
            let text = win32::system_color(8);
            let link = win32::system_color(26);
            [win32::system_color(5), text, text, text, link]
        } else {
            match message.tone {
                Tone::Usual | Tone::Limits => {
                    [0xff_ffff, 0xff_ffff, 0x9a_6a3c, 0x50_5050, 0x00_3cb7]
                }
                Tone::Partial => [0xe1_f7ff, 0x00_9de0, 0x00_5c8f, 0x20_2020, 0x00_3cb7],
                Tone::Failed => [0xec_eefd, 0x1c_2bc4, 0x1c_2bc4, 0x20_2020, 0x00_3cb7],
            }
        };
        win32::fill(dc, area, back);
        let mut left = area.left;
        if problem {
            let right = area.left + p(3);
            win32::fill(dc, Edges { right, ..area }, bar);
            left += p(12);
        }
        let write = |font: Handle, ink: u32, x: i32, text: &str| {
            let [wide, line] = win32::extent(self.window, font, text);
            let y = (area.top + area.bottom - line) / 2;
            win32::write(dc, font, ink, [x, y], area, text);
            wide
        };
        if !fonts.remarks.is_null() {
            let symbol = fonts.remark_symbols[usize::from(problem)];
            left += write(fonts.remarks, sign, left, symbol) + p(7);
        }
        let wide = |text: &str| win32::measure(self.window, fonts.text, text);
        const MORE: &str = "Details";
        let more = wide(MORE) + p(14);
        let (text, cut) = message.fitted(area.right - p(8) - left, more, wide);
        left += write(fonts.text, ink, left, &text);
        if cut {
            write(fonts.text, link, left + p(14), MORE);
        }
    }

    fn splitter(&self, message: u32) -> Option<isize> {
        let [x, y] = win32::pointer(self.window);
        let bar = self.places.borrow().splitter;
        let inside = bar.seen() && (bar.x..bar.right()).contains(&x) && {
            (bar.y..bar.bottom()).contains(&y)
        };
        match (message, self.drag.get()) {
            (win32::WM_SETCURSOR, None) if inside => {
                win32::resize_pointer();
                Some(1)
            }
            (win32::WM_LBUTTONDOWN, None) if inside => {
                self.drag.set(Some((y, self.lower_points.get())));
                win32::capture(self.window, true);
                Some(0)
            }
            (win32::WM_MOUSEMOVE, Some((from, points))) => {
                let moved = (from - y) * 96 / win32::dpi(self.window) as i32;
                self.lower_points.set((points + moved).max(60));
                self.sync(Scope::Size);
                Some(0)
            }
            (win32::WM_LBUTTONUP, Some(_)) => {
                self.drag.set(None);
                win32::capture(self.window, false);
                Some(0)
            }
            _ => None,
        }
    }

    fn colour(&self, dc: Handle, control: Window) -> isize {
        let c = &self.c;
        if win32::high_contrast() {
            return win32::default(
                self.window,
                win32::WM_CTLCOLORSTATIC,
                dc as usize,
                control as isize,
            );
        }
        if control == c.system
            || c.values.contains(&control)
            || c.labels.contains(&control)
            || control == c.lab
        {
            let colour = if control == c.lab {
                0x2e_76ff
            } else if c.labels.contains(&control) {
                0xd5_b6c6
            } else {
                0xef_f8ff
            };
            win32::ink(dc, colour, win32::NIGHT);
            return self.brushes.night as isize;
        }
        let (back, brush) = if control == c.status || control == c.rights {
            (0xf6_eff4, self.brushes.grey)
        } else {
            (0xff_ffff, self.brushes.white)
        };
        let quiet = [c.about, c.drop, c.empty].contains(&control) || c.labels.contains(&control);
        win32::ink(dc, if quiet { GREY } else { 0x30_1924 }, back);
        brush as isize
    }

    fn message(&self, id: u32, w: usize, l: isize) -> Option<isize> {
        const WM_ACTIVATE: u32 = 0x06;
        match id {
            win32::WM_SIZE => {
                if w != 1 {
                    self.sync(Scope::Size);
                }
            }
            WM_ACTIVATE if w & 0xffff == 0 => {
                self.last_focus.set(win32::focused());
                return None;
            }
            win32::WM_SETFOCUS => {
                let last = self.last_focus.get();
                win32::focus(if !last.is_null() && win32::visible(last) {
                    last
                } else {
                    self.first()
                });
            }
            win32::WM_TIMER => self.timer(),
            win32::WM_DONE => {
                // SAFETY: only the worker posts this message, with this type.
                let done = unsafe { win32::take::<Done>(l) };
                self.done(*done);
            }
            win32::WM_NOTIFY => return Some(self.notify(l)),
            win32::WM_DRAWITEM => {
                // SAFETY: the message carries this structure.
                let draw = unsafe { &*(l as *const DrawnItem) };
                if draw.window == self.c.logo {
                    win32::logo(draw.dc, draw.area);
                } else if draw.window == self.c.notice {
                    self.remark(draw.dc, draw.area);
                } else {
                    self.card(draw.window, draw.dc, draw.area, draw.state);
                }
                return Some(1);
            }
            win32::WM_COMMAND => self.clicked((w & 0xffff) as u16, w >> 16, l as Window),
            win32::WM_INITMENUPOPUP => self.freshen(w as Handle),
            win32::WM_CONTEXTMENU => return self.context(w as Window, l),
            win32::WM_CTLCOLORSTATIC => return Some(self.colour(w as Handle, l as Window)),
            win32::WM_PAINT => self.paint(),
            win32::WM_SETCURSOR if l & 0xffff == 1 && w == self.window as usize => {
                return self.splitter(id);
            }
            win32::WM_LBUTTONDOWN | win32::WM_MOUSEMOVE | win32::WM_LBUTTONUP => {
                return self.splitter(id);
            }
            win32::WM_GETMINMAXINFO => {
                let dpi = win32::dpi(self.window);
                // SAFETY: MINMAXINFO holds five points.
                let sizes = unsafe { &mut *(l as *mut [i32; 10]) };
                (sizes[6], sizes[7]) = (px(640, dpi), px(400, dpi));
            }
            win32::WM_DPICHANGED => {
                let old = self.fonts.replace(Fonts::new((w & 0xffff) as u32));
                // SAFETY: the message carries the suggested rectangle.
                unsafe { win32::suggested(self.window, l) };
                self.dress();
                self.sync(Scope::All);
                old.free();
            }
            win32::WM_THEMECHANGED | win32::WM_SETTINGCHANGE => win32::redraw(self.window),
            win32::WM_DROPFILES => {
                if let Some(path) = win32::dropped(w) {
                    self.open(path);
                }
            }
            win32::WM_CLOSE => self.close(),
            // WM_DEVICECHANGE: a drive came or left.
            0x219 => {
                self.panel(|p| p.refresh());
                return None;
            }
            _ => return None,
        }
        Some(0)
    }
}

const LVN_FIND: u32 = -179i32 as u32;

/// Rows of the upper table: the category or the search.
pub fn main_table(model: &Model) -> Option<(&Grid, &Look, &[Shown])> {
    let shelf = model.shelf()?;
    Some((shelf.grid()?, shelf.look()?, shelf.rows()))
}

pub fn cell(
    grid: &Grid,
    look: &Look,
    shown: &[Shown],
    row: usize,
    column: usize,
) -> Option<String> {
    let at = *look.columns(grid).get(column)?;
    let row = grid.rows.get(shown.get(row)?.row)?;
    Some(row.cells.get(at)?.text.clone())
}

unsafe extern "system" fn procedure(window: Window, id: u32, w: usize, l: isize) -> isize {
    if id == win32::WM_DESTROY {
        APP.set(None);
        win32::quit();
        return 0;
    }
    APP.get()
        .and_then(|app| app.message(id, w, l))
        .unwrap_or_else(|| win32::default(window, id, w, l))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_font_draws_every_sign_of_the_labels() {
        for (height, bold) in [(12, false), (13, true), (16, true), (22, true)] {
            let font = win32::font(height, bold);
            assert!(win32::draws(font, "Open\u{2026} \u{b7} \u{2212} \u{2260}"));
            win32::delete(font);
        }
    }

    #[test]
    fn bytes_line_up_in_the_fixed_font() {
        let font = win32::fixed_font(12);
        let wide = |text: &str| win32::measure(std::ptr::null_mut(), font, text);
        assert_eq!(wide("11 11 .i"), wide("DD WW MM"));
        win32::delete(font);
    }

    #[test]
    fn branch_signs_have_glyphs_on_this_release() {
        let signs = String::from_iter(win32::signs());
        let fonts = [win32::font(12, false), win32::older_symbols(12)];
        assert!(fonts.iter().any(|f| win32::draws(*f, &signs)), "{signs}");
        fonts.into_iter().for_each(win32::delete);
    }

    #[test]
    fn a_card_shows_its_note_or_is_drawn_by_the_owner() {
        unsafe extern "system" {
            fn DestroyWindow(window: Window) -> i32;
            fn GetDesktopWindow() -> Window;
            fn GetWindowLongW(window: Window, index: i32) -> i32;
        }
        // SAFETY: a query; the desktop only serves as the parent.
        let card = win32::child(unsafe { GetDesktopWindow() }, "Button", 1, 0xe, "Card");
        assert!(!card.is_null());
        let link = win32::command_link(card, "Note");
        // SAFETY: the button of this test. -16 is GWL_STYLE.
        let kind = unsafe { GetWindowLongW(card, -16) } & 0xf;
        assert_eq!(kind, if link { 0xe } else { 0xb });
        // SAFETY: the button of this test, used last here.
        unsafe { DestroyWindow(card) };
    }
}
