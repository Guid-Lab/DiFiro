//! Menus and commands.
use super::{
    ask::{self, ANY, Browse, RULES, SIGNATURES},
    model::{Command, Deleted, Focus, Model, Place, sentence},
    sync::{Scope, rights_text},
    view::{App, Done, Job, id, main_table},
    win32::{self, Entry, Handle, Window, list},
};
use difiro::{
    category::{self, CATEGORIES, GROUPS, Opens, Pane},
    grid::INTERVALS_MS,
    live::{
        disk::carve, disk::content, disk::recover, hashlookup, memcheck, memdump, memtext, memyara,
        process,
    },
    rights::Rights,
};
use std::path::{Path, PathBuf};

/// The button next to the line above the table.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Act {
    Clear,
    Run(Command),
    Stop,
    Tool(&'static str),
    Elevate,
}

impl Act {
    pub fn text(self) -> &'static str {
        match self {
            Self::Clear => "Clear filter",
            Self::Stop => "Stop scan",
            Self::Run(command) => match command {
                Command::ScanFiles => "Scan files…",
                Command::ScanEveryMemory => "Scan memory…",
                Command::CheckEveryMemory => "Check memory",
                Command::FindHandle => "Find handle…",
                Command::FindInFiles => "Find in files…",
                Command::ListMetadata => "List metadata…",
                Command::SearchDeleted => "Find deleted files…",
                Command::UpdateRules => "Update rules",
                _ => "Run",
            },
            Self::Tool("indicators") => "Open tool\u{2026}",
            Self::Tool(_) => "Open file\u{2026}",
            Self::Elevate => "Restart as administrator\u{2026}",
        }
    }

    pub fn of(model: &Model) -> Option<Self> {
        let table = main_table(model);
        if let Some((grid, _, shown)) = table
            && shown.is_empty()
            && !grid.rows.is_empty()
        {
            return Some(Self::Clear);
        }
        let category = model.category()?;
        if !model.live() {
            return None;
        }
        if let Some(command) = super::model::scan_command(category.id) {
            return Some(Self::Run(command));
        }
        if category.id == "rulesets" {
            return Some(Self::Run(Command::UpdateRules));
        }
        let readable = category::readable(category.id);
        if let Some(tool) = category.tool.filter(|_| !readable) {
            return Some(Self::Tool(tool));
        }
        let child = model.child.failed.as_deref();
        let own = [super::model::NOT_EVENT, super::model::NOT_FILE];
        let refused = child.is_some_and(|why| !own.contains(&why))
            || table.is_some_and(|(grid, ..)| !grid.unread.is_empty())
            || model.shelf().is_some_and(|s| s.failed.is_some());
        (refused && model.rights != Rights::Administrator).then_some(Self::Elevate)
    }
}

const COMMANDS: &[(Command, &str)] = &[
    (Command::Start, "&Start"),
    (Command::FullScan, "&Full scan…"),
    (Command::StopScan, "S&top scan"),
    (Command::RuleSets, "&Rule sets"),
    (Command::View, "&View this system\tCtrl+1"),
    (Command::Collect, "&Collect evidence\u{2026}\tCtrl+2"),
    (Command::Open, "&Open\u{2026}\tCtrl+O"),
    (Command::Save, "Save as &evidence\u{2026}"),
    (Command::Export, "E&xport visible rows (TSV)\u{2026}"),
    (Command::Exit, "Exi&t\tAlt+F4"),
    (Command::Copy, "&Copy\tCtrl+C"),
    (Command::CopyRow, "Copy &row\tCtrl+Shift+C"),
    (Command::Find, "&Find\tCtrl+F"),
    (Command::FindInFiles, "Find &in files\u{2026}"),
    (Command::FindHandle, "Find &handle or DLL\u{2026}"),
    (Command::CheckMemory, "Check &memory"),
    (Command::CheckEveryMemory, "Check &memory of every process"),
    (Command::ScanMemory, "Scan memory with &YARA rules\u{2026}"),
    (Command::FindMemoryText, "Find te&xt in memory\u{2026}"),
    (Command::ShowCommandLine, "Show command &line\u{2026}"),
    (Command::SaveMemory, "Create memory &dump\u{2026}"),
    (Command::LookUpHash, "Look &up hash online\u{2026}"),
    (
        Command::ScanEveryMemory,
        "Scan memory with YARA r&ules\u{2026}",
    ),
    (Command::ScanFiles, "Scan files with &YARA rules\u{2026}"),
    (Command::SearchDeleted, "&Search for deleted files\u{2026}"),
    (Command::SaveSignatures, "Save built-in si&gnatures\u{2026}"),
    (Command::AddRules, "&Add or update rule set\u{2026}"),
    (Command::UpdateRules, "&Update shipped rules now"),
    (Command::AutomaticRules, "Update shipped rules da&ily"),
    (Command::UseRules, "&Use this version"),
    (Command::ScanWithRules, "Scan with this &set\u{2026}"),
    (Command::ListMetadata, "List file &metadata\u{2026}"),
    (Command::ShowFrom, "Go to &offset\u{2026}"),
    (Command::SaveBytes, "Save &bytes\u{2026}"),
    (Command::SaveDeleted, "Save &deleted file\u{2026}"),
    (Command::SaveProgram, "Save &program file\u{2026}"),
    (Command::Pane(Pane::General), "&General"),
    (Command::Pane(Pane::Modules), "&DLLs"),
    (Command::Pane(Pane::Assemblies), ".&NET modules"),
    (Command::Pane(Pane::Threads), "&Threads"),
    (Command::Pane(Pane::Stacks), "Stac&ks"),
    (Command::Pane(Pane::Waits), "W&ait chains"),
    (Command::Pane(Pane::Handles), "&Handles"),
    (Command::Pane(Pane::Memory), "&Memory"),
    (Command::Pane(Pane::Windows), "&Windows"),
    (Command::Pane(Pane::Job), "&Job"),
    (Command::Pane(Pane::Environment), "&Environment"),
    (Command::Pane(Pane::Connections), "&Connections"),
    (Command::Pane(Pane::Services), "&Services"),
    (Command::Pane(Pane::Holders), "&Used by"),
    (Command::Refresh, "&Refresh\tF5"),
    (Command::Pause, "&Pause\tSpace"),
    (Command::Interval(0), "&1 second"),
    (Command::Interval(1), "&2 seconds"),
    (Command::Interval(2), "&5 seconds"),
    (Command::Interval(3), "1&0 seconds"),
    (Command::Columns, "&Columns\u{2026}"),
    (Command::Comfortable, "Comfortable ro&ws"),
    (Command::Properties, "Proper&ties"),
    (Command::Provenance, "Pro&venance"),
    (Command::GoTo, "&Go to category\u{2026}\tCtrl+G"),
    (
        Command::Search,
        "&Search all categories\u{2026}\tCtrl+Shift+F",
    ),
    (Command::Back, "&Back\tAlt+Left"),
    (Command::Forward, "&Forward\tAlt+Right"),
    (Command::Keys, "&Keyboard shortcuts"),
    (Command::Rights, "What needs an &administrator"),
    (Command::About, "&About DiFiro"),
    (Command::OpenBelow, "&Expand all below"),
    (Command::Into, "&Open\tEnter"),
    (Command::Above, "&Up one level\tBackspace"),
    (Command::AnotherDrive, "Another &drive\u{2026}"),
    (Command::Administrator, "Restart as ad&ministrator\u{2026}"),
    (Command::Integrations, "&Integrations…"),
    (Command::RuleUpdates, "&Rule updates…"),
    (Command::ExpandGroups, "Expand all category &groups"),
];
const FIRST: u16 = 1000;
const FIRST_CATEGORY: u16 = 2000;
const VALUES: u16 = 3000;
const SWITCHES: u16 = 4000;
const SHOWN: u16 = 5000;
const LINKS: u16 = 6000;
const LIVE: u16 = 7000;
const TOOLS: u16 = 7001;

const KEYS: &str = "Alt+T\tSettings (I for Integrations, R for Rule updates)
Alt+A\tActions for the selection
Ctrl+1\tView this system
Ctrl+2\tCollect evidence
Ctrl+O\tOpen a session or a file
Ctrl+G\tGo to category
Ctrl+F\tFilter this table
Ctrl+Shift+F\tSearch all categories
Ctrl+C\tCopy the cell
Ctrl+Shift+C\tCopy the row
F5\tRefresh
Space\tPause or continue, in the table
Enter\tOpen the folder or key, or show properties
Backspace\tFolder or key above
Left, Right\tClose or open a branch
F6, Shift+F6\tNext or previous part of the window
Ctrl+Tab\tNext tab
Alt+Left, Alt+Right\tBack or forward
Shift+F10\tMenu of the row
Esc\tClear the filter";

fn entry(command: Command) -> Entry {
    let at = COMMANDS.iter().position(|(c, _)| *c == command);
    let at = at.expect("every menu command has a text");
    Entry::Item {
        id: FIRST + at as u16,
        text: COMMANDS[at].1.into(),
        checked: false,
        enabled: true,
    }
}

fn item(id: u16, text: impl Into<String>, checked: bool) -> Entry {
    // An ampersand in data is not a menu key.
    let text = text.into().replace('&', "&&");
    Entry::Item {
        id,
        text,
        checked,
        enabled: true,
    }
}

/// Text for a spreadsheet: a cell never starts a formula.
fn plain(text: &str) -> String {
    let text = text.replace(['\t', '\r', '\n'], " ");
    if text.starts_with(['=', '+', '-', '@']) {
        format!("'{text}")
    } else {
        text
    }
}

impl App {
    pub fn menus(&self) -> Vec<Entry> {
        use Command as C;
        let list = |commands: &[Option<Command>]| -> Vec<Entry> {
            commands
                .iter()
                .map(|c| c.map_or(Entry::Line, entry))
                .collect()
        };
        let mut view = list(&[Some(C::Refresh), Some(C::Pause)]);
        view.push(Entry::Menu("Refresh &interval".into(), self.intervals()));
        view.extend(list(&[
            None,
            Some(C::Columns),
            Some(C::Comfortable),
            Some(C::ExpandGroups),
            None,
            Some(C::Properties),
            Some(C::Provenance),
        ]));
        let mut go = list(&[
            Some(C::GoTo),
            Some(C::Search),
            None,
            Some(C::Back),
            Some(C::Forward),
            Some(C::Above),
            Some(C::AnotherDrive),
            None,
        ]);
        go.extend(GROUPS.iter().map(|group| {
            let of = CATEGORIES.iter().zip(FIRST_CATEGORY..);
            Entry::Menu(
                group.to_string(),
                of.filter(|(c, _)| c.group == *group)
                    .map(|(c, id)| item(id, c.title, false))
                    .collect(),
            )
        }));
        let mut file = list(&[
            Some(C::Start),
            Some(C::View),
            Some(C::Collect),
            Some(C::Open),
            None,
            Some(C::Save),
            Some(C::Export),
            None,
            Some(C::Administrator),
            None,
            Some(C::Exit),
        ]);
        file.insert(4, item(TOOLS, "Other tools\u{2026}", false));
        vec![
            Entry::Menu("&File".into(), file),
            Entry::Menu(
                "&Edit".into(),
                list(&[Some(C::Copy), Some(C::CopyRow), None, Some(C::Find)]),
            ),
            Entry::Menu(
                "&Actions".into(),
                list(&[
                    Some(C::Properties),
                    Some(C::Provenance),
                    Some(C::OpenBelow),
                    None,
                    Some(C::ShowFrom),
                    Some(C::SaveBytes),
                    Some(C::SaveDeleted),
                    Some(C::SaveProgram),
                    None,
                    Some(C::ShowCommandLine),
                    Some(C::SaveMemory),
                    Some(C::CheckMemory),
                    Some(C::ScanMemory),
                    Some(C::FindMemoryText),
                    None,
                    Some(C::LookUpHash),
                ]),
            ),
            Entry::Menu(
                "&Scan".into(),
                list(&[
                    Some(C::FullScan),
                    Some(C::StopScan),
                    None,
                    Some(C::ScanFiles),
                    Some(C::ScanEveryMemory),
                    Some(C::CheckEveryMemory),
                    Some(C::FindMemoryText),
                    None,
                    Some(C::FindInFiles),
                    Some(C::FindHandle),
                    Some(C::ListMetadata),
                    Some(C::SearchDeleted),
                ]),
            ),
            Entry::Menu(
                "&Rules".into(),
                list(&[
                    Some(C::RuleSets),
                    Some(C::AddRules),
                    Some(C::UpdateRules),
                    Some(C::AutomaticRules),
                    None,
                    Some(C::SaveSignatures),
                ]),
            ),
            Entry::Menu("&View".into(), view),
            Entry::Menu("&Go".into(), go),
            Entry::Menu(
                "Se&ttings".into(),
                list(&[Some(C::Integrations), Some(C::RuleUpdates)]),
            ),
            Entry::Menu(
                "&Help".into(),
                list(&[Some(C::Keys), Some(C::Rights), None, Some(C::About)]),
            ),
        ]
    }

    fn intervals(&self) -> Vec<Entry> {
        (0..INTERVALS_MS.len())
            .map(|n| entry(Command::Interval(n)))
            .collect()
    }

    /// Whether a command has a check mark and whether it can run now.
    fn state(&self, command: Command) -> (bool, bool) {
        let model = self.model.borrow();
        let start = model.place == Place::Start;
        let collect = model.place == Place::Collect;
        let live = model.live() && !start && !collect;
        let row = model.shelf().and_then(|s| s.selected()).is_some();
        let grid = main_table(&model).is_some();
        match command {
            Command::Start => (start, !start),
            Command::Collect => (collect, true),
            Command::FullScan => (
                false,
                self.scan.borrow().is_none() && !super::collect::panel().is_some_and(|p| p.busy()),
            ),
            Command::RuleSets => (
                false,
                model.live() && !super::collect::panel().is_some_and(|p| p.busy()),
            ),
            Command::StopScan => (false, self.scan.borrow().is_some()),
            Command::Save => (false, model.can_save()),
            Command::Export | Command::Columns | Command::Find => (false, grid),
            Command::Copy | Command::CopyRow => (false, row),
            Command::Properties | Command::Provenance => (false, row),
            Command::Refresh => (false, live && !model.busy),
            Command::Pause => (model.pace.paused, live),
            Command::Interval(n) => (INTERVALS_MS.get(n) == Some(&model.pace.interval_ms), true),
            Command::Comfortable => (model.comfortable, true),
            Command::Back => (false, model.can_step(true)),
            Command::Forward => (false, model.can_step(false)),
            Command::OpenBelow => (false, row && model.is_tree()),
            Command::Into => (false, model.folder().is_some()),
            Command::FindInFiles
            | Command::FindHandle
            | Command::CheckEveryMemory
            | Command::ScanEveryMemory
            | Command::ScanFiles
            | Command::SearchDeleted
            | Command::SaveSignatures
            | Command::AddRules
            | Command::ListMetadata => (
                false,
                model.live()
                    && !super::collect::panel().is_some_and(|p| p.busy())
                    && self.scan.borrow().is_none(),
            ),
            Command::UpdateRules => (false, !self.saving.get()),
            Command::AutomaticRules => (content::rules_automatic(&content::rule_store()), true),
            Command::UseRules => (false, live && model.rule_set().is_some_and(|s| s.other)),
            Command::ScanWithRules => {
                let set = model.rule_set();
                (false, live && set.is_some_and(|s| s.folder.is_some()))
            }
            Command::ShowFrom | Command::SaveBytes => (false, live && model.file().is_some()),
            Command::SaveDeleted => (false, !self.saving.get() && model.deleted().is_some()),
            Command::CheckMemory | Command::ScanMemory => (
                false,
                live && model.running().is_some() && self.scan.borrow().is_none(),
            ),
            Command::SaveProgram | Command::ShowCommandLine | Command::FindMemoryText => {
                (false, model.running().is_some())
            }
            Command::SaveMemory => (false, !self.saving.get() && model.running().is_some()),
            Command::LookUpHash => (false, self.online.get() && !self.saving.get()),
            Command::Integrations => (false, !self.saving.get()),
            Command::ExpandGroups => (false, !start && !collect),
            Command::Pane(pane) => {
                let has = |c: &category::Category| c.panes.contains(&pane);
                (false, row && live && model.category().is_some_and(has))
            }
            Command::Above => (false, model.above().is_some()),
            Command::AnotherDrive => (false, model.of_a_drive().is_some()),
            // A saved session reads the same with any rights.
            Command::Administrator => (
                false,
                model.rights != Rights::Administrator
                    && (model.live() || model.category().is_none()),
            ),
            _ => (false, true),
        }
    }

    pub fn freshen(&self, menu: Handle) {
        for ((command, _), id) in COMMANDS.iter().zip(FIRST..) {
            let (checked, enabled) = self.state(*command);
            win32::update_item(menu, id, checked, enabled);
        }
        let model = self.model.borrow();
        let here = model.category().map(|c| c.id);
        for (category, id) in CATEGORIES.iter().zip(FIRST_CATEGORY..) {
            let text = if matches!(model.place, Place::Category(_) | Place::Search) {
                format!("{}\t{}", category.title, model.state(category))
            } else {
                category.title.to_owned()
            };
            win32::category_item(menu, id, &text, here == Some(category.id));
        }
    }

    fn popup(&self, at: [i32; 2], entries: &[Entry]) {
        if let Some(id) = win32::choose(self.window, at, entries) {
            self.chosen(id);
        }
    }

    fn chosen(&self, id: u16) {
        let at = |first: u16| usize::from(id - first);
        match id {
            TOOLS.. => {
                self.start(&[Path::new("tools")]);
                return;
            }
            LIVE => {
                if !self.model.borrow().live() {
                    self.run(Command::View);
                }
                return;
            }
            LINKS.. => {
                let mut model = self.model.borrow_mut();
                if let Some((_, to, column, value)) = model.related().into_iter().nth(at(LINKS)) {
                    model.jump(to, column, &value);
                }
                drop(model);
                self.sync(Scope::All);
                self.tick();
                return;
            }
            SHOWN.. => {
                self.model.borrow_mut().look(|look, grid| {
                    let Some(name) = grid.columns.get(at(SHOWN)).map(|c| c.name) else {
                        return;
                    };
                    let now: Vec<_> = look
                        .columns(grid)
                        .into_iter()
                        .map(|n| grid.columns[n].name)
                        .collect();
                    let next = grid
                        .columns
                        .iter()
                        .map(|c| c.name)
                        .filter(|c| now.contains(c) != (*c == name))
                        .collect();
                    look.chosen = Some(next);
                });
            }
            SWITCHES.. => self.model.borrow_mut().switch(at(SWITCHES)),
            VALUES => self.model.borrow_mut().allow(None),
            value if value > VALUES => {
                let value = self.values().into_iter().nth(at(VALUES) - 1);
                if let Some((value, _)) = value {
                    self.model.borrow_mut().allow(Some(&value));
                }
            }
            FIRST_CATEGORY.. => {
                if let Some(category) = CATEGORIES.get(at(FIRST_CATEGORY)) {
                    self.go(category.id);
                }
                return;
            }
            FIRST.. => {
                if let Some((command, _)) = COMMANDS.get(at(FIRST)) {
                    self.run(*command);
                }
                return;
            }
            _ => return,
        }
        self.sync(Scope::Data);
    }

    /// Values of the column that has a menu, with their numbers of rows.
    fn values(&self) -> Vec<(String, usize)> {
        let model = self.model.borrow();
        let column = model.category().and_then(|c| c.menu).map(|(_, c)| c);
        main_table(&model)
            .and_then(|(grid, ..)| Some(grid.values(grid.column(column?)?)))
            .unwrap_or_default()
    }

    fn value_entries(&self) -> Vec<Entry> {
        let values = self.values();
        let model = self.model.borrow();
        let Some(shelf) = model.shelf() else {
            return Vec::new();
        };
        let mut entries = vec![item(VALUES, "All", shelf.values.is_empty()), Entry::Line];
        entries.extend(
            values
                .iter()
                .zip(VALUES + 1..SWITCHES)
                .map(|((v, n), id)| item(id, format!("{v}\t{n}"), shelf.values.contains(v))),
        );
        entries
    }

    fn column_entries(&self) -> Vec<Entry> {
        let model = self.model.borrow();
        let Some((grid, look, _)) = main_table(&model) else {
            return Vec::new();
        };
        let shown = look.columns(grid);
        grid.columns
            .iter()
            .enumerate()
            .map(|(n, column)| Entry::Item {
                id: SHOWN + n as u16,
                text: column.name.into(),
                checked: shown.contains(&n),
                enabled: n != 0,
            })
            .collect()
    }

    fn links(&self) -> Vec<Entry> {
        let model = self.model.borrow();
        let related = model.related();
        related
            .into_iter()
            .zip(LINKS..)
            .map(|((text, ..), id)| item(id, text, false))
            .collect()
    }

    /// WM_COMMAND from a menu or a control.
    pub fn clicked(&self, id: u16, code: usize, control: Window) {
        const EN_CHANGE: usize = 0x300;
        if control.is_null() {
            if id >= FIRST {
                self.chosen(id);
            }
            return;
        }
        if code == EN_CHANGE && id == id::FILTER && !self.filling.get() {
            let text = win32::text_of(control);
            self.model.borrow_mut().look(|look, _| look.filter = text);
            self.sync(Scope::Data);
            if let Some(row) = list::selected(self.c.table) {
                list::see(self.c.table, row);
            }
            return;
        }
        if code != 0 {
            return;
        }
        let below = win32::below(control);
        const LAST_CHIP: u16 = id::CHIPS + 9;
        match id {
            300..=315 => self.scan_button(id),
            id::ADMIN => self.run(Command::Administrator),
            id::TOOLS => self.chosen(TOOLS),
            id::HOME => self.run(Command::Start),
            id::OPEN => self.run(Command::Open),
            id::SCAN => {
                if let Some(Entry::Menu(_, items)) = self
                    .menus()
                    .into_iter()
                    .find(|e| matches!(e,Entry::Menu(s,_) if s=="&Scan"))
                {
                    self.popup(below, &items);
                }
            }
            id::VIEW => self.run(Command::View),
            id::COLLECT => self.run(Command::Collect),
            id::SOURCE => {
                let live = self.model.borrow().live();
                self.popup(
                    below,
                    &[
                        item(LIVE, "This system (live)", live),
                        Entry::Line,
                        entry(Command::Open),
                    ],
                );
            }
            id::PAUSE => self.run(Command::Pause),
            id::INTERVAL => {
                let now = self.model.borrow().pace.interval_ms;
                let mut entries = self.intervals();
                for (entry, ms) in entries.iter_mut().zip(INTERVALS_MS) {
                    if let Entry::Item { checked, .. } = entry {
                        *checked = ms == now;
                    }
                }
                self.popup(below, &entries);
            }
            id::SAVE => self.run(Command::Save),
            id::PLACE => self.run(Command::GoTo),
            id::CHIPS..=LAST_CHIP => {
                self.model.borrow_mut().switch(usize::from(id - id::CHIPS));
                self.sync(Scope::Data);
            }
            id::MENU => self.popup(below, &self.value_entries()),
            id::FILTERS => {
                let mut entries: Vec<Entry> = {
                    let model = self.model.borrow();
                    let chips = model.category().map_or(&[][..], |c| c.chips);
                    let on = |n: usize, chip: &category::Chip| {
                        model
                            .shelf()
                            .and_then(|s| s.chips.get(n).copied())
                            .unwrap_or(chip.on)
                    };
                    chips
                        .iter()
                        .enumerate()
                        .map(|(n, c)| item(SWITCHES + n as u16, c.label, on(n, c)))
                        .collect()
                };
                let menu = self.model.borrow().category().and_then(|c| c.menu);
                if let Some((name, _)) = menu {
                    entries.push(Entry::Menu(name.into(), self.value_entries()));
                }
                self.popup(below, &entries);
            }
            id::COLUMNS => self.popup(below, &self.column_entries()),
            id::NOTICE => {
                let model = self.model.borrow();
                let text = model.notice().parts.join("\n\n");
                let title = model.category().map_or("Search", |c| c.title);
                drop(model);
                ask::text(self.window, title, &text);
            }
            id::ACTION => match self.act.get() {
                Some(Act::Stop) => self.run(Command::StopScan),
                Some(Act::Run(cmd)) => {
                    if self.state(cmd).1 {
                        self.run(cmd);
                    }
                }
                Some(Act::Clear) => {
                    self.model.borrow_mut().clear();
                    self.sync(Scope::Data);
                }
                Some(Act::Tool(tool)) => self.start(&[Path::new(tool)]),
                Some(Act::Elevate) => self.run(Command::Administrator),
                None => {}
            },
            id::RELATED => self.popup(below, &self.links()),
            _ if id == id::CARDS => self.run(Command::View),
            _ if id == id::CARDS + 1 => self.run(Command::Collect),
            _ if id == id::CARDS + 2 => self.run(Command::Open),
            _ => {}
        }
    }

    pub fn context(&self, control: Window, l: isize) -> Option<isize> {
        let header = list::header(self.c.table);
        if control != self.c.table && control != header {
            return None;
        }
        let at = if l == -1 {
            win32::to_screen(control, [24, 24])
        } else {
            [i32::from(l as i16), i32::from((l >> 16) as i16)]
        };
        if control == header {
            self.popup(at, &self.column_entries());
            return Some(0);
        }
        if !self.state(Command::Copy).1 {
            return Some(0);
        }
        let mut entries = vec![
            entry(Command::Copy),
            entry(Command::CopyRow),
            Entry::Line,
            entry(Command::Properties),
        ];
        if self.state(Command::Into).1 {
            entries.splice(0..0, [entry(Command::Into), Entry::Line]);
        }
        if self.model.borrow().rule_set().is_some() {
            entries.push(Entry::Line);
            for command in [
                Command::UseRules,
                Command::ScanWithRules,
                Command::AddRules,
                Command::UpdateRules,
            ] {
                if self.state(command).1 {
                    entries.push(entry(command));
                }
            }
        }
        if self.state(Command::SaveProgram).1 {
            let of_process = [
                Pane::General,
                Pane::Modules,
                Pane::Assemblies,
                Pane::Threads,
                Pane::Stacks,
                Pane::Waits,
                Pane::Handles,
                Pane::Memory,
                Pane::Windows,
                Pane::Job,
                Pane::Environment,
                Pane::Connections,
                Pane::Services,
            ];
            let panes = of_process.map(|pane| entry(Command::Pane(pane)));
            entries.extend([
                Entry::Line,
                Entry::Menu("&Details".into(), panes.into()),
                entry(Command::SaveProgram),
                entry(Command::CheckMemory),
                entry(Command::ScanMemory),
                Entry::Line,
                entry(Command::ShowCommandLine),
                entry(Command::FindMemoryText),
                entry(Command::SaveMemory),
                entry(Command::LookUpHash),
            ]);
        }
        if self.state(Command::ShowFrom).1 {
            entries.extend([
                Entry::Line,
                entry(Command::ShowFrom),
                entry(Command::SaveBytes),
                entry(Command::LookUpHash),
                entry(Command::Pane(Pane::Holders)),
            ]);
        }
        if self.state(Command::SaveDeleted).1 {
            entries.extend([Entry::Line, entry(Command::SaveDeleted)]);
        }
        let selected = self.model.borrow().place_of_files();
        if let Some(path) = selected.filter(|p| !p.is_empty()) {
            let mut action = entry(Command::ScanFiles);
            if let Entry::Item { text, .. } = &mut action {
                *text = if self.model.borrow().file().is_some() {
                    "Scan file with YARA…"
                } else if Path::new(&path).parent().is_none() {
                    "Scan drive with YARA…"
                } else {
                    "Scan folder with YARA…"
                }
                .into();
            }
            entries.extend([
                Entry::Line,
                entry(Command::FindInFiles),
                action,
                entry(Command::ListMetadata),
            ]);
        }
        let links = self.links();
        if !links.is_empty() {
            entries.push(Entry::Menu("Related".into(), links));
        }
        if self.state(Command::OpenBelow).1 {
            entries.extend([Entry::Line, entry(Command::OpenBelow)]);
        }
        self.popup(at, &entries);
        Some(0)
    }

    /// Starts a second copy of the program for a separate screen.
    fn start(&self, arguments: &[&Path]) {
        if let Err(error) = win32::start_again(arguments) {
            self.report(&format!("The screen could not be opened.\n\n{error}"));
        }
    }

    pub(super) fn report(&self, text: &str) {
        win32::message(self.window, text, 0x30);
    }

    pub fn run(&self, command: Command) {
        match command {
            Command::Start => {
                self.model.borrow_mut().go(Place::Start);
                self.sync(Scope::All);
                win32::focus(self.first());
            }
            Command::View => {
                self.model.borrow_mut().open_live();
                self.go("processes");
                win32::focus(self.first());
            }
            Command::Save if !self.model.borrow().can_save() => {}
            Command::StopScan => {
                if let Some(p) = self.scan.borrow().as_ref() {
                    p.stop();
                }
            }
            Command::RuleSets => self.go("rulesets"),
            Command::FullScan | Command::Collect | Command::Save => {
                let address = self.model.borrow().address();
                self.model.borrow_mut().go(Place::Collect);
                self.panel(|p| match &address {
                    Some(id) if command == Command::Save => p.only(id),
                    _ if command == Command::FullScan => p.full(),
                    _ => p.show(),
                });
                self.sync(Scope::All);
                win32::focus(self.first());
            }
            Command::Open => {
                let filter = "Sessions and evidence files|index.json;*.lnk;*.automaticDestinations-ms;*.customDestinations-ms;*.eml;*.msg;*.mbox;*.pst;*.ost;*.raw;*.dd;*.img;*.dmp;*.mem;hiberfil.sys|All files|*.*";
                if let Some(path) = win32::open_file(self.window, filter) {
                    self.open(path);
                }
            }
            Command::Export => self.export(),
            Command::Exit => self.close(),
            Command::Copy | Command::CopyRow => self.copy(command == Command::CopyRow),
            Command::Find => {
                let filter = self.c.filter;
                win32::focus(if win32::visible(filter) {
                    filter
                } else {
                    self.first()
                });
                win32::send(filter, 0xb1, 0, -1);
            }
            Command::Refresh => {
                self.model.borrow_mut().refresh();
                self.tick();
                self.sync(Scope::Selection);
            }
            Command::Pause => {
                let mut model = self.model.borrow_mut();
                model.pace.paused = !model.pace.paused;
                drop(model);
                self.sync(Scope::Selection);
            }
            Command::Interval(n) => {
                if let Some(&ms) = INTERVALS_MS.get(n) {
                    self.model.borrow_mut().pace.interval_ms = ms;
                    self.sync(Scope::Selection);
                }
            }
            Command::Columns => {
                let button = self.c.columns;
                let control = if win32::visible(button) {
                    button
                } else {
                    self.first()
                };
                self.popup(win32::below(control), &self.column_entries());
            }
            Command::Comfortable => {
                let mut model = self.model.borrow_mut();
                model.comfortable = !model.comfortable;
                drop(model);
                self.row_heights();
                self.sync(Scope::Data);
            }
            Command::Properties | Command::Provenance => {
                let pane = if command == Command::Properties {
                    Pane::Properties
                } else {
                    Pane::Provenance
                };
                self.model.borrow_mut().show_pane(pane);
                self.sync(Scope::Selection);
                if win32::visible(self.c.lower) {
                    win32::focus(self.c.lower);
                } else {
                    let facts = self.model.borrow().facts();
                    let lines: Vec<String> = facts
                        .iter()
                        .map(|f| format!("{}: {}", f.name, f.value))
                        .collect();
                    ask::text(self.window, pane.title(), &lines.join("\r\n"));
                }
            }
            Command::GoTo => {
                let choices: Vec<ask::Choice> = {
                    let model = self.model.borrow();
                    CATEGORIES
                        .iter()
                        .map(|c| ask::Choice {
                            id: c.id,
                            name: c.title,
                            group: c.group,
                            state: model.state(c),
                        })
                        .collect()
                };
                if let Some(id) = ask::category(self.window, &choices) {
                    self.go(id);
                    win32::focus(self.first());
                }
            }
            Command::Search => {
                if !win32::visible(self.c.search) {
                    self.model.borrow_mut().go(Place::Search);
                    self.sync(Scope::All);
                }
                win32::focus(self.c.search);
                win32::send(self.c.search, 0xb1, 0, -1);
            }
            Command::Back | Command::Forward => {
                self.on_group.set(None);
                self.model.borrow_mut().step(command == Command::Back);
                self.sync(Scope::All);
                self.tick();
            }
            Command::Keys => ask::text(self.window, "Keyboard shortcuts", &lines(KEYS)),
            Command::Rights => {
                let rights = rights_text(self.model.borrow().rights);
                let text = format!(
                    "This window: {rights}.\n\n{}",
                    "DiFiro never asks for administrator rights by itself. Without them these parts can be incomplete:\n\n\u{2022} Processes, DLLs and services of other accounts and of the system\n\u{2022} The Security event log\n\u{2022} Files that Windows keeps open: Amcache, SRUM and registry hives\n\u{2022} Volumes read below the file system: MFT, USN journal and $LogFile\n\u{2022} Shadow copies\n\nTo read them, select File, Restart as administrator."
                );
                ask::text(self.window, "What needs an administrator", &lines(&text));
            }
            Command::About => ask::about(
                self.window,
                content::rules_automatic(&content::rule_store()),
            ),
            Command::NextPart(forward) => self.next_part(forward),
            Command::NextTab(forward) => self.next_tab(forward),
            Command::Administrator => {
                if super::collect::panel().is_some_and(|p| p.busy()) {
                    self.report("Wait until the collection ends, or stop it.");
                    return;
                }
                let mut place = vec!["window".to_owned()];
                if self.collecting() {
                    place.push("collect".into());
                    self.panel(|p| place.extend(p.restored()));
                } else {
                    place.extend(self.model.borrow().address());
                }
                match win32::run_as_administrator(&super::model::command_line(&place)) {
                    Ok(()) => win32::destroy(self.window),
                    // The user refused the consent prompt. The window stays.
                    Err(e) if e.raw_os_error() == Some(1223) => {}
                    Err(e) => self.report(&format!("DiFiro could not be restarted.\n\n{e}")),
                }
            }
            Command::Into | Command::Above => {
                let path = match command {
                    Command::Into => self.model.borrow().folder(),
                    _ => self.model.borrow().above(),
                };
                if let Some(path) = path {
                    self.walk(path);
                }
            }
            Command::OpenBelow => {
                self.model.borrow_mut().open_all_below();
                self.sync(Scope::Data);
            }
            Command::FindInFiles => self.find_in_files(),
            Command::FindHandle => self.find_handle(),
            Command::AnotherDrive => self.another_drive(),
            Command::CheckMemory => self.check_memory(),
            Command::CheckEveryMemory => {
                self.open_at("memorycheck", memcheck::EVERY.into());
            }
            Command::ScanFiles => {
                self.scan_files(self.last_rules());
            }
            Command::ScanMemory => {
                if let Some(who) = self.selected_process() {
                    let pid = who.split(':').next().unwrap_or_default();
                    self.scan_memory(&who, &format!("process {pid}"));
                }
            }
            Command::ScanEveryMemory => self.scan_memory(memcheck::EVERY, "every process"),
            Command::SearchDeleted => self.search_deleted(),
            Command::SaveSignatures => self.save_signatures(),
            Command::AddRules => self.add_rules(),
            Command::UpdateRules => {
                self.beside("Rule sets", "The rule sets were not updated.", || {
                    content::update_rules(&content::rule_store()).map(|done| done.told())
                })
            }
            Command::AutomaticRules => {
                let store = content::rule_store();
                let on = !content::rules_automatic(&store);
                match content::set_rules_automatic(&store, on) {
                    Ok(()) => self.rules_changed(),
                    Err(why) => {
                        self.report(&format!("The setting was not saved.\n\n{}", sentence(&why)))
                    }
                }
            }
            Command::UseRules => self.use_rules(),
            Command::ScanWithRules => {
                let set = self.model.borrow().rule_set();
                if let Some(folder) = set.and_then(|s| s.folder) {
                    self.scan_files(folder);
                }
            }
            Command::ListMetadata => {
                let place = self.model.borrow().place_of_files().unwrap_or_default();
                let answer = ask::lines(
                    self.window,
                    "List file metadata",
                    &[("&Folder or file:", &place, ANY)],
                    "Reads the author, camera, signer and origin of every file in the folder and below it.",
                    "List",
                    &|v| match v[0].as_str() {
                        "" => Err("Type a folder.".into()),
                        folder => Ok(folder.to_owned()),
                    },
                );
                if let Some(folder) = answer {
                    self.open_at("filemeta", folder);
                }
            }
            Command::ShowFrom => self.show_from(),
            Command::SaveBytes => self.save_bytes(),
            Command::SaveDeleted => self.save_deleted(),
            Command::SaveProgram => self.save_program(),
            Command::ShowCommandLine => self.show_command_line(),
            Command::FindMemoryText => self.find_memory_text(),
            Command::SaveMemory => self.save_memory(),
            Command::LookUpHash if self.online.get() && !self.saving.get() => self.look_up_hash(),
            Command::LookUpHash => {}
            Command::Integrations => {
                if self.saving.get() {
                    return;
                }
                let has_key = !self.key.borrow().is_empty();
                if let Some((on, change)) =
                    ask::integrations(self.window, self.online.get(), has_key)
                {
                    self.online.set(on);
                    match change {
                        ask::KeyChange::Keep => {}
                        ask::KeyChange::Remove => {
                            self.key.take();
                        }
                        ask::KeyChange::Replace(key) => {
                            self.key.replace(key);
                        }
                    }
                }
            }
            Command::RuleUpdates => {
                let store = content::rule_store();
                let on = content::rules_automatic(&store);
                if let Some(new) =
                    ask::rule_updates(self.window, on, &content::rule_update_state(&store))
                    && on != new
                {
                    match content::set_rules_automatic(&store, new) {
                        Ok(()) => self.rules_changed(),
                        Err(why) => self
                            .report(&format!("The setting was not saved.\n\n{}", sentence(&why))),
                    }
                }
            }
            Command::ExpandGroups => {
                self.model.borrow_mut().closed.clear();
                self.sync(Scope::All);
            }
            Command::Pane(pane) => {
                self.model.borrow_mut().show_pane(pane);
                self.sync(Scope::Selection);
                self.tick();
                if win32::visible(self.c.lower) {
                    win32::focus(self.c.lower);
                } else {
                    self.report("The details are shown below the table. Make the window higher.");
                }
            }
        }
    }

    /// Opens a category at a place of its own.
    pub(super) fn open_at(&self, id: &'static str, scope: String) {
        self.on_group.set(None);
        self.model.borrow_mut().start_at(&format!("{id}:{scope}"));
        self.sync(Scope::All);
        self.tick();
        win32::focus(self.first());
    }

    fn find_in_files(&self) {
        let place = self.model.borrow().place_of_files().unwrap_or_default();
        let scope = ask::lines(
            self.window,
            "Find in files",
            &[
                ("&Folder or file:", &place, ANY),
                ("&Text:", "", Browse::No),
                ("Or &bytes, such as 4D 5A ?? 00:", "", Browse::No),
            ],
            "Text is found in ASCII, UTF-8, UTF-16 and the Central European code pages, upper and lower case alike. Two question marks stand for any byte.",
            "Find",
            &|v| content::question(&v[0], &v[1], &v[2]),
        );
        if let Some(scope) = scope {
            self.open_at("contentsearch", scope);
        }
    }

    fn another_drive(&self) {
        let Some(id) = self.model.borrow().of_a_drive() else {
            return;
        };
        let scope = ask::lines(
            self.window,
            "Another drive",
            &[("&Drive:", "", Browse::No)],
            "A local NTFS drive of this system, such as D:. DiFiro shows the same structures of that drive.",
            "Show",
            &|v| difiro::live::disk::question(&v[0]),
        );
        if let Some(scope) = scope {
            self.open_at(id, scope);
        }
    }

    fn find_handle(&self) {
        let scope = ask::lines(
            self.window,
            "Find handle or DLL",
            &[("&Name or a part of it:", "", Browse::No)],
            "Every process is searched for open files, registry keys, mutexes and other named objects, loaded DLLs and mapped files. Upper and lower case are alike.",
            "Find",
            &|v| difiro::live::find::question(&v[0]),
        );
        if let Some(scope) = scope {
            self.open_at("handlesearch", scope);
        }
    }

    /// The folder of the rule sets on screen, or the one used last.
    fn store(&self) -> PathBuf {
        let model = self.model.borrow();
        let shown = model.category().is_some_and(|c| c.id == "rulesets");
        let scope = if shown { model.here().1 } else { String::new() };
        match scope {
            scope if !scope.is_empty() => scope.into(),
            _ => self
                .store
                .borrow()
                .clone()
                .unwrap_or_else(content::rule_store),
        }
    }

    fn last_rules(&self) -> String {
        let last = self.rules.borrow().clone();
        if last.is_empty() {
            self.kept_rules()
        } else {
            last
        }
    }

    /// The sets in the folder that the examiner chose, or those of the program.
    fn kept_rules(&self) -> String {
        let store = self.store();
        let any = std::fs::read_dir(&store).is_ok_and(|mut list| list.next().is_some());
        if any && store != content::rule_store() {
            store.to_string_lossy().into_owned()
        } else {
            content::SHIPPED.into()
        }
    }

    /// Reads the page of the rule sets again when it is on screen.
    pub fn rules_changed(&self) {
        let shown = {
            let mut model = self.model.borrow_mut();
            let shown = model.live() && model.category().is_some_and(|c| c.id == "rulesets");
            if shown {
                model.refresh();
            }
            shown
        };
        if shown {
            self.tick();
            self.sync(Scope::Selection);
        } else if self.at_start() {
            self.sync(Scope::Data);
        }
    }

    fn show_store(&self, store: PathBuf) {
        let scope = store.to_string_lossy().into_owned();
        *self.store.borrow_mut() = Some(store);
        self.open_at("rulesets", scope);
    }

    fn add_rules(&self) {
        let store = self.store();
        let answer = ask::lines(
            self.window,
            "Add or update rule set",
            &[
                (
                    "&File, folder or ZIP archive with rules:",
                    "",
                    Browse::Path("Rules and archives|*.yar;*.yara;*.json;*.zip"),
                ),
                ("&Name (empty: from the file):", "", Browse::No),
                ("&Version (empty: the date of today):", "", Browse::No),
                ("&Source, such as an author or an address:", "", Browse::No),
                (
                    "Published S&HA-256 of the file, if there is one:",
                    "",
                    Browse::No,
                ),
                ("&Keep in folder:", &store.to_string_lossy(), Browse::Folder),
            ],
            "For rules of your own. The sets that come with the program are updated separately. Every file is checked before it is added. The version before it stays, and you can go back to it.",
            "Add",
            &|v| {
                let wanted = content::RulesWanted {
                    path: v[0].clone(),
                    name: v[1].clone(),
                    version: v[2].clone(),
                    source: v[3].clone(),
                    sha256: v[4].clone(),
                };
                if v[5].is_empty() {
                    return Err("Choose the folder to keep the rule sets in.".into());
                }
                let store = PathBuf::from(&v[5]);
                win32::wait_pointer();
                Ok((content::add_rules(&store, &wanted)?, store))
            },
        );
        let Some((done, store)) = answer else {
            return;
        };
        self.show_store(store);
        let mut text = vec![if done.added {
            format!("{} {} was added and is in use.", done.title, done.version)
        } else {
            format!(
                "The store already has this content as {} {}. Nothing was changed.",
                done.title, done.version
            )
        }];
        if done.added && !done.before.is_empty() {
            text.push(format!("Version {} stays in the list.", done.before));
        }
        text.push(format!("Rules: {}. Files: {}.", done.rules, done.files));
        if done.left_out > 0 {
            text.push(format!(
                "Other files of the package, left out: {}.",
                done.left_out
            ));
        }
        if !done.package_sha256.is_empty() {
            text.push(format!("SHA-256 of the file:\r\n{}", done.package_sha256));
        }
        if !done.problems.is_empty() {
            text.push("Files with an error:".into());
            text.extend(done.problems.iter().cloned());
        }
        ask::text(self.window, "Rule set", &text.join("\r\n\r\n"));
    }

    fn use_rules(&self) {
        let store = self.store();
        let Some(set) = self.model.borrow().rule_set() else {
            return;
        };
        match content::choose_rules(&store, &set.id, &set.version) {
            Ok(_) => self.show_store(store),
            Err(why) => self.report(&format!("The version was not changed.\n\n{why}")),
        }
    }

    fn scan_files(&self, rules: String) {
        let place = self
            .model
            .borrow()
            .place_of_files()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(content::fixed_drives);
        let answer = ask::lines(
            self.window,
            "YARA file scan",
            &[
                ("&Target (fixed drives, folder or file):", &place, ANY),
                ("&Rules:", &rules, RULES),
                ("Include &subfolders", "1", Browse::Tick),
                ("Include &hidden files", "1", Browse::Tick),
            ],
            "DiFiro rules include the active sets. Use Rules to manage them. The scan skips links and online-only files. Results show any limits reached.",
            "Start scan",
            &|v| {
                if v[0].is_empty() {
                    return Err("Choose a scan target.".into());
                }
                let target = content::target(&v[0], !v[2].is_empty(), !v[3].is_empty());
                Ok((content::task(&v[1], &target)?, v[1].clone()))
            },
        );
        if let Some((scope, rules)) = answer {
            *self.rules.borrow_mut() = rules;
            self.open_at("yara", scope);
        }
    }

    fn search_deleted(&self) {
        let (set, place) = self.model.borrow().place_of_deleted();
        let answer = ask::lines(
            self.window,
            "Search for deleted files",
            &[
                (
                    "&Drive such as D:, or the file of a raw image:",
                    &place,
                    ANY,
                ),
                (
                    "&Signatures (empty: the set of the program):",
                    &set,
                    SIGNATURES,
                ),
                (
                    "First &offset, to go on after an earlier search:",
                    "0",
                    Browse::No,
                ),
                ("Search &used clusters too", "", Browse::Tick),
            ],
            "Files are found by their content, without their names. The search writes nothing. A large drive takes long, and on an SSD with TRIM the content is usually gone.",
            "Search",
            &|v| carve::task(&v[1], &v[0], !v[3].is_empty(), &v[2]),
        );
        if let Some(scope) = answer {
            self.open_at("carved", scope);
        }
    }

    fn save_signatures(&self) {
        let name = "signatures.json";
        let Some(to) = win32::save_file(self.window, "Signature sets|*.json", name) else {
            return;
        };
        match carve::export(&to) {
            Ok(()) => ask::text(
                self.window,
                "Saved signatures",
                &lines(&format!(
                    "The signatures of the program were saved to\n{}\n\nEdit the file, give the set another id and add it with \"Add or update rule set\u{2026}\".",
                    to.display()
                )),
            ),
            Err(why) => self.report(&format!(
                "The signatures were not saved.\n\n{}",
                sentence(&why)
            )),
        }
    }

    fn scan_memory(&self, who: &str, name: &str) {
        let answer = ask::lines(
            self.window,
            "Scan memory with YARA rules",
            &[("&Rules:", &self.last_rules(), RULES)],
            &format!(
                "Reads the memory of {name} and shows where a rule matches, not the content. The rules used are kept with the result."
            ),
            "Scan",
            &|v| Ok((memyara::task(&v[0], who)?, v[0].clone())),
        );
        if let Some((scope, rules)) = answer {
            *self.rules.borrow_mut() = rules;
            self.open_at("yaramemory", scope);
        }
    }

    fn show_from(&self) {
        let Some((path, at)) = self.model.borrow().file() else {
            return;
        };
        let next = at + content::HEX_PART as u64;
        let more = std::fs::metadata(&path).is_ok_and(|file| file.len() > next);
        let answer = ask::lines(
            self.window,
            "Go to offset",
            &[(
                "&Offset:",
                &format!("0x{:X}", if more { next } else { at }),
                Browse::No,
            )],
            "Decimal, or hexadecimal with 0x. The Hex tab shows 64 KB from here, the Strings tab 16 MB.",
            "Go",
            &|v| content::number(&v[0]),
        );
        if let Some(at) = answer {
            self.model.borrow_mut().show_from(at);
            self.sync(Scope::Selection);
            self.tick();
        }
    }

    fn save_bytes(&self) {
        let Some((path, at)) = self.model.borrow().file() else {
            return;
        };
        let answer = ask::lines(
            self.window,
            "Save bytes",
            &[
                ("&Offset:", &format!("0x{at:X}"), Browse::No),
                ("&Length:", "0x200", Browse::No),
            ],
            "Decimal, or hexadecimal with 0x. The bytes go to a new file, unchanged.",
            "Save\u{2026}",
            &|v| match (content::number(&v[0])?, content::number(&v[1])?) {
                (_, 0) => Err("The length is at least 1.".into()),
                both => Ok(both),
            },
        );
        let Some((at, len)) = answer else {
            return;
        };
        let name = Path::new(&path)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy();
        let name = format!("{name}-0x{at:X}.bin");
        let Some(to) = win32::save_file(self.window, "All files|*.*", &name) else {
            return;
        };
        match content::save(Path::new(&path), at, len, &to) {
            Ok((saved, sum)) => {
                let text = format!(
                    "{saved} bytes from 0x{at:X} of\n{path}\n\nwere saved to\n{}\n\nSHA-256\n{sum}",
                    to.display()
                );
                ask::text(self.window, "Saved bytes", &lines(&text));
            }
            Err(why) => self.report(&format!("The bytes were not saved.\n\n{why}")),
        }
    }

    /// Saves the selected deleted file on another drive, beside the window,
    /// because a large file takes long.
    fn save_deleted(&self) {
        let Some(deleted) = self.model.borrow().deleted() else {
            return;
        };
        let (Deleted::Record { name, .. }
        | Deleted::Item { name, .. }
        | Deleted::Carved { name, .. }) = &deleted;
        let stream = match &deleted {
            Deleted::Record { .. } => ask::lines(
                self.window,
                "Save deleted file",
                &[("&Stream:", "", Browse::No)],
                "Leave this empty for the main content. Save to another drive. Clusters that another file uses now become zeros. Free clusters may have been written again since the deletion.",
                "Save\u{2026}",
                &|v| Ok(v[0].clone()),
            ),
            _ => Some(String::new()),
        };
        let Some(stream) = stream else {
            return;
        };
        let name = name.replace(|c: char| c < ' ' || r#"<>:"/\|?*"#.contains(c), "_");
        let Some(to) = win32::save_file(self.window, "All files|*.*", &name) else {
            return;
        };
        self.beside(
            "Saved deleted file",
            "The deleted file was not saved.",
            move || saved_deleted(&deleted, &stream, &to),
        );
    }

    /// Work that takes long, on a thread of its own. One at a time.
    fn beside(
        &self,
        title: &'static str,
        failed: &'static str,
        work: impl FnOnce() -> Result<String, String> + Send + 'static,
    ) {
        self.saving.set(true);
        self.sync(Scope::Selection);
        let window = self.window as usize;
        std::thread::spawn(move || {
            let end = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
                .unwrap_or_else(|_| Err("The work ended unexpectedly.".into()));
            win32::post(window, Done::Ended(title, failed, end));
        });
    }

    pub fn ended(&self, title: &str, failed: &str, end: Result<String, String>) {
        self.saving.set(false);
        self.rules_changed();
        self.sync(Scope::Selection);
        match end {
            Ok(text) => ask::text(self.window, title, &lines(&text)),
            Err(why) => self.report(&format!("{failed}\n\n{}", sentence(&why))),
        }
    }

    fn show_command_line(&self) {
        let Some(who) = self.selected_process() else {
            return;
        };
        match memdump::command(&who) {
            Ok(c) => {
                let name = c.path.as_deref().unwrap_or("Path not known");
                let text = if c.text.is_empty() {
                    "(empty)"
                } else {
                    &c.text
                };
                let text = format!(
                    "{text}\n\nProcess {}\n{name}\n\n\
                     A command line can hold passwords. It is not saved as evidence.",
                    c.pid
                );
                ask::text(self.window, "Command line", &lines(&text));
            }
            Err(why) => self.report(&format!(
                "The command line was not read.\n\n{}",
                sentence(&why.to_string())
            )),
        }
    }

    fn find_memory_text(&self) {
        let Some(who) = self.selected_process() else {
            return;
        };
        let answer = ask::lines(
            self.window,
            "Find text in memory",
            &[
                ("&Text:", "", Browse::No),
                ("Or &bytes, such as 4D 5A ?? 00:", "", Browse::No),
                (
                    "Or every text with at least this many &characters:",
                    &memtext::USUAL.to_string(),
                    Browse::No,
                ),
            ],
            "Capital and small letters are the same. Memory can hold passwords and private text. The result is not saved as evidence.",
            "Find",
            &|v| memtext::question(&who, &v[0], &v[1], &v[2]),
        );
        if let Some(scope) = answer {
            self.open_at("memorytext", scope);
        }
    }

    /// The memory of the selected process as a new file.
    fn save_memory(&self) {
        let Some(who) = self.selected_process() else {
            return;
        };
        let pid = who.split(':').next().unwrap_or_default();
        let question = format!(
            "Create a memory dump of process {pid}?\n\n\
                 The file holds everything the program has in memory, also passwords, keys and private text. \
                 Keep it as safe as the computer itself.\n\n\
                 The program stands still while its memory is copied. The file can be several GB large. \
                 Save it to another drive."
        );
        // Yes and No, a warning, No is the default.
        if win32::message(self.window, &question, 0x134) != 6 {
            return;
        }
        let Some(to) = win32::save_file(
            self.window,
            "Memory dumps|*.dmp",
            &format!("process-{pid}.dmp"),
        ) else {
            return;
        };
        self.beside(
            "Saved memory dump",
            "The memory dump was not created.",
            move || {
                let d = memdump::save(&who, &to).map_err(|e| e.to_string())?;
                Ok(format!(
                    "The memory of process {}\n{}\n\nwas saved to\n{}\n\n{} bytes, {} dump\n\nSHA-256\n{}",
                    d.pid, d.path, d.saved, d.bytes, d.extent, d.sha256
                ))
            },
        );
    }

    /// The SHA-256 of the selected file or program, asked in outside services.
    fn look_up_hash(&self) {
        let chosen = {
            let model = self.model.borrow();
            let program = |(pid, start)| process::path_of(pid, start).ok();
            let file = model.file().map(|(path, _)| path);
            file.or_else(|| model.running().and_then(program))
        };
        let Some(what) = ask::lines(
            self.window,
            "Look up hash online",
            &[(
                "&File, or a SHA-256:",
                &chosen.unwrap_or_default(),
                ask::ONE,
            )],
            "Review the SHA-256 and recipients before sending. Change services in Settings > Integrations.",
            "Review",
            &|v| {
                if v[0].is_empty() {
                    Err("Choose a file or type a SHA-256.".into())
                } else {
                    Ok(v[0].clone())
                }
            },
        ) else {
            return;
        };
        self.saving.set(true);
        self.sync(Scope::Selection);
        let window = self.window as usize;
        std::thread::spawn(move || {
            let hash = std::panic::catch_unwind(|| hashlookup::prepare(&what))
                .map_err(|_| "Could not calculate the SHA-256.".to_owned())
                .and_then(|r| r.map(|(hash, _)| hash).map_err(|e| e.to_string()));
            win32::post(window, Done::Hashed(hash));
        });
    }

    pub(super) fn confirm_lookup(&self, result: Result<String, String>) {
        self.saving.set(false);
        self.sync(Scope::Selection);
        let sum = match result {
            Err(why) => return self.report(&format!("Nothing was sent.\n\n{}", sentence(&why))),
            Ok(sum) => sum,
        };
        if !self.online.get() {
            return;
        }
        let vt = if self.key.borrow().is_empty() {
            ""
        } else {
            "\r\nVirusTotal (www.virustotal.com) with your API key"
        };
        let body = format!(
            "SHA-256\r\n{sum}\r\n\r\nRecipients\r\nCIRCL (hashlookup.circl.lu){vt}\r\n\r\nThese services see your IP address and may log the hash. DiFiro does not send the file or its name."
        );
        if !ask::confirm(self.window, "Confirm hash lookup", &body, "&Send SHA-256") {
            return;
        }
        let key = self.key.borrow().clone();
        self.beside("Hash lookup", "The hash was not looked up.", move || {
            hashlookup::look(&sum, &key)
                .map(|found| hashlookup::report(&found))
                .map_err(|e| e.to_string())
        });
    }

    fn selected_process(&self) -> Option<String> {
        let (pid, start) = self.model.borrow().running()?;
        Some(match start {
            Some(start) => format!("{pid}:{start}"),
            None => pid.to_string(),
        })
    }

    fn check_memory(&self) {
        if let Some(scope) = self.selected_process() {
            self.open_at("memorycheck", scope);
        }
    }

    /// The program of the selected process, copied unchanged to a new file.
    fn save_program(&self) {
        let Some((pid, start)) = self.model.borrow().running() else {
            return;
        };
        let path = match process::path_of(pid, start) {
            Ok(path) => path,
            Err(why) => return self.report(&format!("The program was not saved.\n\n{why}")),
        };
        let name = path.rsplit(['\\', '/']).next().unwrap_or_default();
        let name = format!("{name}-{pid}.bin");
        let Some(to) = win32::save_file(self.window, "All files|*.*", &name) else {
            return;
        };
        match content::save(Path::new(&path), 0, u64::MAX, &to) {
            Ok((saved, sum)) => {
                let text = format!(
                    "{saved} bytes of\n{path}\n\nwere saved to\n{}\n\nSHA-256\n{sum}\n\n\
                     This is the file on the disk now, not the memory of process {pid}.",
                    to.display()
                );
                ask::text(self.window, "Saved program file", &lines(&text));
            }
            Err(why) => self.report(&format!("The program was not saved.\n\n{why}")),
        }
    }

    fn next_part(&self, forward: bool) {
        let c = &self.c;
        let header = list::header(c.table);
        let parts: Vec<Window> = [c.categories, c.filter, header, c.table, c.lower, c.search]
            .into_iter()
            .filter(|w| win32::visible(*w))
            .collect();
        if parts.is_empty() {
            return win32::focus(self.first());
        }
        let now = win32::focused();
        let n = parts.len();
        let at = parts.iter().position(|w| *w == now);
        let next = match (at, forward) {
            (Some(at), true) => (at + 1) % n,
            (Some(at), false) => (at + n - 1) % n,
            (None, _) => 0,
        };
        win32::focus(parts[next]);
    }

    fn next_tab(&self, forward: bool) {
        let step = |at: usize, n: usize| {
            if forward {
                (at + 1) % n
            } else {
                (at + n - 1) % n
            }
        };
        let lower = self.focus_kind() == Focus::Lower;
        let mut model = self.model.borrow_mut();
        let tabs = model.shelf().map_or((0, 0), |s| (s.tab, s.grids.len()));
        if tabs.1 > 1 && !lower {
            model.turn(step(tabs.0, tabs.1));
        } else {
            let panes = model.category().map_or(&[][..], |c| c.panes);
            if panes.is_empty() {
                return;
            }
            let at = panes.iter().position(|p| *p == model.pane).unwrap_or(0);
            model.show_pane(panes[step(at, panes.len())]);
        }
        drop(model);
        self.sync(Scope::All);
        self.tick();
    }

    fn copy(&self, row: bool) {
        let text = {
            let model = self.model.borrow();
            let Some((grid, look, _)) = main_table(&model) else {
                return;
            };
            let Some(record) = model.shelf().and_then(|s| s.selected()) else {
                return;
            };
            let columns = look.columns(grid);
            let cell = |at: &usize| record.cells[*at].text.as_str();
            if row {
                let cells: Vec<String> = columns.iter().map(|at| plain(cell(at))).collect();
                cells.join("\t")
            } else {
                let at = columns.get(self.cell.get()).or(columns.first());
                at.map_or("", cell).to_string()
            }
        };
        if !win32::copy(self.window, &text) {
            self.report("The text could not be copied. Another program uses the clipboard.");
        }
    }

    fn export(&self) {
        let (name, text) = {
            let model = self.model.borrow();
            let Some((grid, look, _)) = main_table(&model) else {
                return;
            };
            (
                format!("{}.tsv", grid.id.replace([':', '/'], "-")),
                grid.tsv(look),
            )
        };
        let filter = "Tab-separated values|*.tsv|All files|*.*";
        let Some(path) = win32::save_file(self.window, filter, &name) else {
            return;
        };
        if let Err(error) = std::fs::write(&path, text) {
            self.report(&format!(
                "{} could not be saved.\n\n{error}",
                path.display()
            ));
        }
    }

    /// Opens a session or a file that the user chose.
    pub fn open(&self, path: PathBuf) {
        match category::recognize(&path) {
            Opens::Session => {
                let dir = if path.is_dir() {
                    path
                } else {
                    path.parent().map(Path::to_path_buf).unwrap_or_default()
                };
                let folder = dir.display().to_string();
                if let Some(anchor) = ask::checksum(self.window, &folder) {
                    self.opening.set(true);
                    let _ = self.jobs.send(Job::Open { dir, anchor });
                    self.sync(Scope::Selection);
                }
            }
            Opens::Tool(tool @ ("lnk" | "jl" | "mail")) => self.start(&[Path::new(tool), &path]),
            Opens::Tool(tool @ ("directory" | "directoryevents")) => {
                self.open_at(tool, path.display().to_string());
            }
            Opens::Tool(tool) => self.start(&[Path::new(tool)]),
            Opens::Unknown => self.report(
                "DiFiro does not know this kind of file.\n\nOpen a session folder through its index.json, an LNK, Jump List, mail, disk image or memory image file, a copy of ntds.dit or a saved Security log.",
            ),
        }
    }

    pub fn opened(&self, dir: &Path, anchor: &str, result: Result<super::view::Session, String>) {
        match result {
            Ok((caption, pages, modules)) if !pages.is_empty() => {
                self.on_group.set(None);
                self.model
                    .borrow_mut()
                    .open_session(caption, pages, modules);
                self.sync(Scope::All);
                win32::focus(self.first());
            }
            Ok(_) => {
                // Sessions without a table in this window have their own screen.
                self.sync(Scope::Selection);
                self.start(&[Path::new("view"), dir, Path::new(anchor)]);
            }
            Err(error) => {
                self.sync(Scope::Selection);
                self.report(&format!("The session could not be opened.\n\n{error}"));
            }
        }
    }
}

fn saved_deleted(deleted: &Deleted, stream: &str, to: &Path) -> Result<String, String> {
    match deleted {
        Deleted::Record { scope, entry, .. } => {
            let r = recover::save(scope, *entry, stream, to)?;
            let gaps = match r.gap_bytes {
                0 => "no gaps".into(),
                gaps => format!("{gaps} of them were not recovered and are zeros"),
            };
            Ok(format!(
                "{} bytes, {gaps}\n\nDeleted file\n{}\nEntry {}-{}\n\nSaved to\n{}\n\nSHA-256\n{}\n\nOrigin of every part\n{}\n\n{}",
                r.size,
                r.path.or(r.name).unwrap_or_default(),
                entry.0,
                entry.1,
                r.saved,
                r.sha256,
                r.description,
                r.note
            ))
        }
        Deleted::Carved {
            set,
            place,
            offset,
            signature,
            sha256,
            ..
        } => {
            let wanted = carve::Wanted {
                set,
                place,
                offset: *offset,
                signature,
                sha256: sha256.as_deref(),
            };
            let r = carve::save(&wanted, to)?;
            let gaps = match r.gap_bytes {
                0 => "no gaps".into(),
                gaps => format!("{gaps} of them were not recovered and are zeros"),
            };
            let of = |name: &str| r.source[name].as_str().unwrap_or_default().to_owned();
            Ok(format!(
                "{} bytes, {gaps}\n\nFile found by its signature\n{}\nOffset {offset} of {place}\nEnd: {}\nStructure: {}\n\nSaved to\n{}\n\nSHA-256\n{}\n\nOrigin of every part\n{}\n\n{}",
                r.size,
                of("title"),
                of("end"),
                of("structure"),
                r.saved,
                r.sha256,
                r.description,
                r.note
            ))
        }
        Deleted::Item {
            scope,
            sid,
            content,
            ..
        } => {
            let r = recover::recycled(&recover::item(scope, sid, content)?, to)?;
            let refused =
                |f: &recover::Copied| Some(format!("{}: {}", f.path, f.refused.as_ref()?));
            let refused: Vec<String> = r.files.iter().filter_map(refused).collect();
            let mut text = format!(
                "Files saved: {}\nFiles not saved: {}\n\nDeleted item\n{}\n\nSaved to\n{}\n\nSizes and SHA-256\n{}\n\n{}",
                r.files.len() - refused.len(),
                refused.len(),
                r.original_path.unwrap_or(r.source),
                r.saved,
                r.description,
                r.note
            );
            if let Some(why) = r.metadata {
                text += &format!("\n\nMetadata: {why}");
            }
            if !refused.is_empty() {
                text += &format!("\n\nNot saved\n{}", refused.join("\n"));
            }
            Ok(text)
        }
    }
}

fn lines(text: &str) -> String {
    text.replace('\n', "\r\n")
}
