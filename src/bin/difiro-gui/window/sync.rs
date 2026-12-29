//! Copies the state of the model to the controls.
use super::{
    act::Act,
    layout::{Has, Places, Rect, Widths, arrange, px, start},
    model::{Model, Place, Target, signs},
    view::{App, main_table},
    win32::{self, Handle, Window, list, tabs},
};
use difiro::{
    category::{Pane, Refresh},
    grid::{Fact, anchored, fact},
    rights::Rights,
};

/// What changed since the last call.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    All,
    Data,
    Selection,
    Size,
}

/// The columns that a list shows now.
#[derive(Default)]
pub struct Shape {
    signature: String,
    /// Width of the last column before it takes the free space.
    last: i32,
    /// The list shows names and values, not a table.
    pub facts: bool,
}

struct Column {
    name: String,
    width: i32,
    right: bool,
    sorted: Option<bool>,
}

struct Table {
    signature: String,
    columns: Vec<Column>,
    rows: usize,
    selected: Option<usize>,
    facts: bool,
}

struct Face {
    place: String,
    about: String,
    source: String,
    brief: String,
    live: bool,
    paused: bool,
    interval: String,
    chips: Vec<(&'static str, bool)>,
    menu: Option<String>,
    notice: String,
    act: Option<Act>,
    tabs: Vec<String>,
    tab: usize,
    panes: Vec<String>,
    pane: usize,
    related: bool,
    status: String,
    rights: Rights,
    start: bool,
    filter: String,
    empty: String,
    table: Option<Table>,
    lower: Option<Table>,
    keys: Vec<String>,
}

pub fn rights_text(rights: Rights) -> &'static str {
    match rights {
        Rights::Administrator => "Elevated",
        Rights::Standard => "Not elevated",
        Rights::Unknown => "Rights unknown",
    }
}

impl App {
    fn face(&self) -> Face {
        let dpi = win32::dpi(self.window);
        let model = self.model.borrow();
        let category = model.category();
        let shelf = model.shelf();
        let search = model.place == Place::Search;
        let table = main_table(&model).map(|(grid, look, shown)| {
            let sorted = |at: usize| {
                look.sort
                    .as_ref()
                    .filter(|s| s.column == at)
                    .map(|s| s.descending)
            };
            let mut columns = vec![Column {
                name: String::new(),
                width: px(18, dpi),
                right: false,
                sorted: None,
            }];
            columns.extend(look.columns(grid).into_iter().map(|at| Column {
                name: grid.columns[at].name.into(),
                width: px(i32::from(grid.columns[at].width), dpi),
                right: grid.columns[at].right,
                sorted: sorted(at),
            }));
            Table {
                signature: format!("{}/{}/{:?}", grid.id, grid.scope, category.map(|c| c.id)),
                columns,
                rows: shown.len(),
                selected: look.position(grid, shown),
                facts: false,
            }
        });
        let panes = category.map_or(&[][..], |c| c.panes);
        let child = !matches!(model.pane, Pane::Properties | Pane::Provenance);
        let lower = (!panes.is_empty() && table.is_some()).then(|| {
            let child = child.then_some(&model.child);
            if let Some((grid, child)) = child.and_then(|c| c.grid.as_ref().map(|g| (g, c))) {
                let look = &child.look;
                return Table {
                    signature: grid.id.to_string(),
                    columns: look
                        .columns(grid)
                        .into_iter()
                        .map(|at| Column {
                            name: grid.columns[at].name.into(),
                            width: px(i32::from(grid.columns[at].width), dpi),
                            right: grid.columns[at].right,
                            sorted: look
                                .sort
                                .as_ref()
                                .filter(|s| s.column == at)
                                .map(|s| s.descending),
                        })
                        .collect(),
                    rows: child.shown.len(),
                    selected: look.position(grid, &child.shown),
                    facts: false,
                };
            }
            let column = |name: &str, width| Column {
                name: name.into(),
                width: px(width, dpi),
                right: false,
                sorted: None,
            };
            Table {
                signature: "facts".into(),
                columns: vec![column("Property", 180), column("Value", 400)],
                rows: 0,
                selected: None,
                facts: true,
            }
        });
        let facts: Vec<Fact> = match &lower {
            Some(table) if table.facts && child => {
                let state = match (&model.child.failed, shelf.and_then(|s| s.selected())) {
                    (Some(reason), _) => reason.clone(),
                    (None, None) => "Select a row.".into(),
                    (None, Some(_)) => "Reading\u{2026}".into(),
                };
                vec![fact(model.pane.title(), state)]
            }
            Some(table) if table.facts => model.facts(),
            _ => Vec::new(),
        };
        let lower = lower.map(|mut table| {
            if table.facts {
                table.rows = facts.len();
            }
            table
        });
        let [down, _] = signs();
        let pressed =
            |n: usize, on: bool| shelf.and_then(|s| s.chips.get(n).copied()).unwrap_or(on);
        let menu = category.and_then(|c| c.menu).map(|(name, _)| {
            let chosen = shelf.map_or(0, |s| s.values.len());
            match chosen {
                0 => format!("{name} {down}"),
                n => format!("{name} ({n}) {down}"),
            }
        });
        let keys = match (category.map(|c| c.refresh), main_table(&model)) {
            (Some(Refresh::Live), Some((grid, _, shown))) => shown
                .iter()
                .map(|line| grid.rows[line.row].key.clone())
                .collect(),
            _ => Vec::new(),
        };
        let face = Face {
            place: match category {
                Some(c) => c.title.into(),
                None if search => "Search results".into(),
                None => String::new(),
            },
            about: model.about(),
            source: format!("{} {down}", model.source_text(false)),
            brief: format!("{} {down}", model.source_text(true)),
            live: model.live(),
            paused: model.pace.paused,
            interval: format!("{} s {down}", model.pace.interval_ms / 1000),
            chips: category
                .map_or(&[][..], |c| c.chips)
                .iter()
                .enumerate()
                .map(|(n, chip)| (chip.label, pressed(n, chip.on)))
                .collect(),
            menu,
            notice: model.notice().text(),
            act: if self.scan.borrow().is_some() && model.live() {
                Some(Act::Stop)
            } else {
                Act::of(&model)
            },
            tabs: match shelf {
                Some(s) if s.grids.len() > 1 => {
                    s.grids.iter().map(|g| g.title.to_string()).collect()
                }
                _ => Vec::new(),
            },
            tab: shelf.map_or(0, |s| s.tab),
            panes: panes.iter().map(|p| model.pane_title(*p)).collect(),
            pane: panes.iter().position(|p| *p == model.pane).unwrap_or(0),
            related: !model.related().is_empty(),
            status: if self.opening.get() {
                "Checking the session\u{2026}".into()
            } else {
                self.status(&model)
            },
            rights: model.rights,
            start: model.place == Place::Start,
            filter: shelf
                .and_then(|s| s.look())
                .map_or_else(String::new, |l| l.filter.clone()),
            empty: if self.scan.borrow().is_some() && model.live() {
                "Scan in progress. Results will appear here when the scan ends.".into()
            } else {
                model.empty_text()
            },
            table,
            lower,
            keys,
        };
        let lines = model.lines();
        drop(model);
        *self.lines.borrow_mut() = lines;
        *self.facts.borrow_mut() = facts;
        face
    }

    /// Updates every control that the scope can change.
    pub fn sync(&self, scope: Scope) {
        let nested = self.filling.replace(true);
        let face = self.face();
        let previous = self.act.replace(face.act);
        if (previous == Some(Act::Stop)) != (face.act == Some(Act::Stop)) {
            win32::send(
                self.c.scanning,
                0x40a,
                usize::from(face.act == Some(Act::Stop)),
                45,
            );
        }
        if scope != Scope::Size {
            self.texts(&face);
        }
        self.arrange(&face);
        if scope != Scope::Size {
            self.fill_categories();
        }
        let places = self.places.borrow().clone();
        if let Some(table) = &face.table {
            let changed = self.shape(self.c.table, &self.table, table);
            if changed || matches!(scope, Scope::All | Scope::Data) {
                let top = list::top(self.c.table);
                list::count(self.c.table, table.rows);
                let before = self.keys.replace(face.keys);
                if changed {
                    list::scroll_to(self.c.table, 0, self.row_px());
                } else if !before.is_empty() {
                    let now = self.keys.borrow();
                    let old: Vec<&str> = before.iter().map(String::as_str).collect();
                    let new: Vec<&str> = now.iter().map(String::as_str).collect();
                    let row = anchored(&old, top, &new);
                    drop(now);
                    list::scroll_to(self.c.table, row, self.row_px());
                }
                list::select(self.c.table, table.selected);
            }
        }
        if let Some(table) = face.lower.as_ref().filter(|_| places.lower.seen()) {
            self.shape(self.c.lower, &self.lower, table);
            if scope != Scope::Size {
                list::count(self.c.lower, table.rows);
                list::select(self.c.lower, table.selected);
            }
        }
        self.filling.set(nested);
        self.keep_focus();
    }

    /// A hidden control cannot keep the focus. The table is hidden while a
    /// folder is read, and gets the focus back unless the user moved it.
    fn keep_focus(&self) {
        let focused = win32::focused();
        let parked = self.parked.replace(std::ptr::null_mut());
        if focused.is_null() || focused == self.window {
            return;
        }
        if focused == parked {
            if win32::visible(self.c.table) {
                win32::focus(self.c.table);
                return;
            }
            if win32::visible(focused) {
                self.parked.set(parked);
                return;
            }
        }
        if !win32::visible(focused) {
            let place = self.first();
            win32::focus(place);
            if focused == self.c.table {
                self.parked.set(place);
            }
        }
    }

    fn row_px(&self) -> i32 {
        let points = if self.model.borrow().comfortable {
            28
        } else {
            22
        };
        px(points, win32::dpi(self.window))
    }

    /// The control that gets the keyboard when no other one can have it.
    pub fn first(&self) -> Window {
        if let Some(panel) = super::collect::panel().filter(|_| self.collecting()) {
            panel.first()
        } else if self.at_start() {
            self.c.cards[0]
        } else if win32::visible(self.c.form.controls[1]) {
            self.c.form.controls[1]
        } else if win32::visible(self.c.table) {
            self.c.table
        } else if win32::visible(self.c.categories) {
            self.c.categories
        } else {
            self.c.place
        }
    }

    fn texts(&self, face: &Face) {
        let c = &self.c;
        win32::enable(c.save, self.model.borrow().can_save());
        for (w, text) in [
            (c.interval, face.interval.as_str()),
            (c.title, &face.place),
            (c.about, face.about.as_str()),
            (c.notice, &face.notice),
            (c.status, &face.status),
            (c.rights, rights_text(face.rights)),
            (c.empty, &face.empty),
            (c.filter, &face.filter),
            (c.menu, face.menu.as_deref().unwrap_or("")),
            (c.action, face.act.map_or("", Act::text)),
        ] {
            win32::set_text(w, text);
        }
        let [down, _] = signs();
        win32::set_text(c.place, &format!("{} {down}", face.place));
        let check = |w: Window, on: bool| {
            win32::send(w, 0xf1, usize::from(on), 0);
        };
        check(c.pause, face.paused);
        for (w, (label, on)) in c.chips.iter().zip(&face.chips) {
            win32::set_text(*w, label);
            check(*w, *on);
        }
        if face.start {
            if face.status == "Ready" {
                let automatic = difiro::live::disk::content::rules_automatic(
                    &difiro::live::disk::content::rule_store(),
                );
                win32::set_text(
                    c.status,
                    if automatic {
                        "Daily rule updates are on. Manage updates in Rules."
                    } else {
                        "Daily rule updates are off. Manage updates in Rules."
                    },
                );
            }
            win32::set_text(c.values[0], &self.computer);
            win32::set_text(c.values[1], rights_text(face.rights));
            win32::enable(c.tools[0], face.rights != Rights::Administrator);
            win32::set_text(c.values[2], &difiro::category::now_utc());
        }
        if !face.tabs.is_empty() {
            tabs::set(c.tabs, &face.tabs);
            tabs::select(c.tabs, face.tab);
        }
        if !face.panes.is_empty() {
            tabs::set(c.panes, &face.panes);
            tabs::select(c.panes, face.pane);
        }
        // The colour of the line follows its importance.
        win32::redraw(c.notice);
    }

    fn arrange(&self, face: &Face) {
        let c = &self.c;
        let dpi = win32::dpi(self.window);
        let size = win32::client(self.window);
        let mut all: Vec<(Window, Rect)> = Vec::new();
        let empty = Rect::default();
        let split = |status: Rect| {
            let right = px(120, dpi).min(status.w / 3);
            let pad = px(8, dpi);
            (
                Rect {
                    x: status.x + pad,
                    w: (status.w - right - 2 * pad).max(0),
                    ..status
                },
                Rect {
                    x: status.right() - right - pad,
                    w: right,
                    ..status
                },
            )
        };
        let s = start(size, dpi);
        let on = |r: Rect| if face.start { r } else { empty };
        all.push((c.heading, on(s.heading)));
        all.push((c.logo, on(s.logo)));
        all.push((c.lab, on(s.lab)));
        all.push((c.warning, on(s.warning)));
        all.extend(c.tools.into_iter().zip(s.tools.map(on)));
        all.extend(c.cards.iter().copied().zip(s.cards.map(on)));
        all.push((c.drop, on(s.drop)));
        all.push((c.system, on(s.about)));
        all.extend(c.labels.iter().copied().zip(s.labels.map(on)));
        all.extend(c.values.iter().copied().zip(s.values.map(on)));
        self.panel(|p| p.cover(self.window, self.collecting()));
        let p = if self.collecting() {
            Places::default()
        } else if face.start {
            Places {
                status: s.status,
                ..Places::default()
            }
        } else {
            let fonts = self.fonts.get();
            let text = |w: Window| win32::measure(self.window, fonts.text, &win32::text_of(w));
            let shown = |w: Window, on: bool| if on { text(w) } else { 0 };
            let widths = Widths {
                view: text(c.view),
                collect: text(c.collect),
                source: win32::measure(self.window, fonts.text, &face.source),
                brief: win32::measure(self.window, fonts.text, &face.brief),
                pause: text(c.pause),
                interval: text(c.interval),
                save: text(c.save),
                place: text(c.place),
                title: win32::measure(self.window, fonts.title, &face.place),
                chips: c
                    .chips
                    .iter()
                    .take(face.chips.len())
                    .map(|w| text(*w))
                    .collect(),
                menu: shown(c.menu, face.menu.is_some()),
                filters: text(c.filters),
                columns: text(c.columns),
                action: shown(c.action, face.act.is_some()),
                related: text(c.related),
            };
            let has = Has {
                live: face.live,
                menu: face.menu.is_some(),
                tabs: !face.tabs.is_empty(),
                action: face.act.is_some(),
                lower: face.lower.is_some(),
                related: face.related,
                lower_points: self.lower_points.get(),
            };
            arrange(size, dpi, &widths, has)
        };
        let form_id = {
            let model = self.model.borrow();
            model
                .category()
                .filter(|_| model.needs_target() && self.scan.borrow().is_none())
                .map(|cat| cat.id)
        };
        let setup = c.form.arrange(form_id, p.table, dpi);
        let (table, note) = match face.table.as_ref().map(|t| t.rows) {
            Some(0) => {
                // The column titles and the scroll bar below them.
                let head = px(28 + 18, dpi).min(p.table.h);
                (
                    Rect { h: head, ..p.table },
                    Rect {
                        y: p.table.y + head,
                        h: p.table.h - head,
                        ..p.table
                    },
                )
            }
            Some(_) => (p.table, empty),
            None => (empty, p.table),
        };
        // Free space above the text of an empty table.
        let gap = px(32, dpi).min(note.h / 3);
        let note = Rect {
            y: note.y + gap,
            h: (note.h - gap).max(0),
            ..note
        };
        let (mut status, rights) = split(p.status);
        let mut scanning = empty;
        if face.act == Some(Act::Stop) && status.w > px(390, dpi) && !face.start {
            let width = px(102, dpi);
            let height = px(8, dpi);
            scanning = Rect {
                x: status.x,
                y: status.y + (status.h - height) / 2,
                w: width,
                h: height,
            };
            status.x += width + px(8, dpi);
            status.w -= width + px(8, dpi);
        }
        // A field writes at its top edge, so its height follows the text.
        let field = |r: Rect| {
            let h = px(24, dpi).min(r.h);
            Rect {
                y: r.y + (r.h - h) / 2,
                h,
                ..r
            }
        };
        all.extend([
            (c.home, p.home),
            (c.open, p.open),
            (c.scan, p.scan),
            (c.view, p.view),
            (c.collect, p.collect),
            (c.source, p.source),
            (c.search, field(p.search)),
            (c.pause, p.pause),
            (c.interval, p.interval),
            (c.save, p.save),
            (c.categories, p.categories),
            (c.place, p.place),
            (c.title, p.title),
            (c.about, p.about),
            (c.menu, p.menu),
            (c.filters, if setup { empty } else { p.filters }),
            (c.filter, if setup { empty } else { field(p.filter) }),
            (c.columns, if setup { empty } else { p.columns }),
            (c.notice, p.notice),
            (c.action, if setup { empty } else { p.action }),
            (c.tabs, p.tabs),
            (c.table, table),
            (c.empty, if setup { empty } else { note }),
            (c.panes, p.panes),
            (c.related, p.related),
            (c.lower, p.lower),
            (c.scanning, scanning),
            (c.status, status),
            (c.rights, rights),
        ]);
        for (n, w) in c.chips.iter().enumerate() {
            all.push((*w, p.chips.get(n).copied().unwrap_or(empty)));
        }
        let source = if p.brief { &face.brief } else { &face.source };
        win32::set_text(c.source, source);
        let changed = *self.places.borrow() != p;
        *self.places.borrow_mut() = p;
        for (w, r) in all {
            win32::place(w, r);
        }
        if changed {
            // A label paints only what a move uncovers.
            for w in [c.title, c.about, c.notice, c.status, c.rights] {
                win32::redraw(w);
            }
            win32::redraw(self.window);
        }
    }

    fn status(&self, model: &Model) -> String {
        if let Some(scan) = self.scan.borrow().as_ref() {
            return scan.status();
        }
        let status = model.status();
        if self.saving.get() {
            return format!("Saving a deleted file\u{2026}   |   {status}");
        }
        status
    }

    pub fn sync_counts(&self) {
        let model = self.model.borrow();
        if !model.live() || !matches!(model.place, Place::Category(_) | Place::Search) {
            return;
        }
        *self.lines.borrow_mut() = model.lines();
        let status = self.status(&model);
        drop(model);
        win32::set_text(self.c.status, &status);
        win32::redraw(self.c.categories);
    }

    fn fill_categories(&self) {
        let c = &self.c;
        if !win32::visible(c.categories) {
            return;
        }
        let model = self.model.borrow();
        let here = model.category().map(|c| c.id);
        drop(model);
        let lines = self.lines.borrow();
        let row = lines.iter().position(|line| match line.target {
            Target::Group(g) => self.on_group.get() == Some(g),
            Target::Category(id) => self.on_group.get().is_none() && here == Some(id),
        });
        let rows = lines.len();
        let fonts = self.fonts.get();
        let state = lines
            .iter()
            .map(|l| win32::measure(self.window, fonts.table, &l.state))
            .max()
            .unwrap_or(0);
        drop(lines);
        list::count(c.categories, rows);
        list::select(c.categories, row);
        if let Some(row) = row {
            list::see(c.categories, row);
        }
        let wide = win32::client(c.categories)[0];
        let state = (state.max(win32::measure(self.window, fonts.table, "50000*"))
            + px(16, win32::dpi(self.window)))
        .min(wide / 2);
        list::set_width(c.categories, 1, state);
        list::set_width(c.categories, 0, (wide - state).max(0));
    }

    /// Rebuilds the columns when they differ. True when it did.
    fn shape(&self, w: Window, now: &std::cell::RefCell<Shape>, table: &Table) -> bool {
        let dpi = win32::dpi(self.window);
        let names: Vec<&str> = table.columns.iter().map(|c| c.name.as_str()).collect();
        let signature = format!("{}|{}|{dpi}", table.signature, names.join("|"));
        let changed = now.borrow().signature != signature;
        if changed {
            let columns: Vec<_> = table
                .columns
                .iter()
                .map(|c| (c.name.as_str(), c.width, c.right))
                .collect();
            // Rows ask for texts at once, so the shape changes first.
            *now.borrow_mut() = Shape {
                signature,
                last: table.columns.last().map_or(0, |c| c.width),
                facts: table.facts,
            };
            list::count(w, 0);
            list::columns(w, &columns);
        }
        for (n, column) in table.columns.iter().enumerate() {
            list::arrow(w, n, column.sorted);
        }
        if let Some(last) = table.columns.len().checked_sub(1) {
            let width = |n: usize| win32::send(w, 0x101d, n, 0) as i32;
            let used: i32 = (0..last).map(width).sum();
            let least = now.borrow().last;
            let fill = (win32::client(w)[0] - used).max(least);
            if fill != width(last) {
                list::set_width(w, last, fill);
            }
        }
        changed
    }

    /// The background and the lines between the parts.
    pub fn paint(&self) {
        let [w, h] = win32::client(self.window);
        let dpi = win32::dpi(self.window);
        let p = self.places.borrow().clone();
        let line = |x, y, w| Rect { x, y, w, h: 1 };
        let contrast = win32::high_contrast()
            .then(|| [5, 15, 6].map(|n| win32::brush(win32::system_color(n))));
        let [white, grey, rule]: [Handle; 3] =
            contrast.unwrap_or([self.brushes.white, self.brushes.grey, self.brushes.line]);
        let mut parts = vec![
            (Rect { x: 0, y: 0, w, h }, white),
            (
                Rect {
                    x: 0,
                    w,
                    ..p.status
                },
                grey,
            ),
            (line(0, p.status.y, w), rule),
        ];
        if self.at_start() {
            let top = start([w, h], dpi);
            if contrast.is_none() {
                parts.push((top.panel, self.brushes.night));
            }
            if top.rule.seen() {
                parts.push((top.rule, rule));
            }
        } else {
            if contrast.is_none() {
                parts.push((
                    Rect {
                        x: 0,
                        y: 0,
                        w,
                        h: px(44, dpi),
                    },
                    self.brushes.night,
                ));
                parts.push((
                    Rect {
                        x: 0,
                        y: px(44, dpi) - px(2, dpi),
                        w,
                        h: px(2, dpi),
                    },
                    self.brushes.orange,
                ));
            } else {
                parts.push((line(0, px(44, dpi) - 1, w), rule));
            }
            if p.splitter.seen() {
                parts.push((p.splitter, grey));
                parts.push((line(p.splitter.x, p.splitter.y, p.splitter.w), rule));
            }
            if p.categories.seen() {
                let r = p.categories;
                parts.push((
                    Rect {
                        x: r.right(),
                        y: r.y,
                        w: 1,
                        h: r.h,
                    },
                    rule,
                ));
            }
        }
        win32::paint(self.window, &parts);
        for brush in contrast.into_iter().flatten() {
            win32::delete(brush);
        }
    }
}
