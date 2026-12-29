//! Live scan setup uses the same scope builders as the context menu.
use super::{
    layout::{Rect, px},
    view::App,
    win32::{self, WS_BORDER, WS_TABSTOP, Window},
};
use difiro::live::{
    disk::{carve, content},
    memcheck, memyara,
};
use std::{cell::Cell, path::Path};

pub const FILE: u16 = 304;
pub const FOLDER: u16 = 305;
pub const RULE_FILE: u16 = 308;
pub const MANAGE: u16 = 309;
pub const RUN: u16 = 313;
pub const RESET: u16 = 314;

pub struct Form {
    pub controls: [Window; 16],
    pub current: Cell<&'static str>,
}

impl Form {
    pub fn new(parent: Window) -> Self {
        let controls = std::array::from_fn(|i| {
            let (class, style, text) = match i {
                1 | 3 | 7 => ("Edit", WS_TABSTOP | WS_BORDER | 0x80, ""),
                4 => ("Button", WS_TABSTOP, "File…"),
                5 => ("Button", WS_TABSTOP, "Folder…"),
                8 => ("Button", WS_TABSTOP, "Rules file…"),
                9 => ("Button", WS_TABSTOP, "Manage…"),
                10 | 11 => ("Button", WS_TABSTOP | 3, ""),
                13 => ("Button", WS_TABSTOP, "Start scan"),
                14 => ("Button", WS_TABSTOP, "Reset"),
                _ => ("Static", 0x80, ""),
            };
            win32::child(parent, class, 300 + i as u16, style, text)
        });
        Self {
            controls,
            current: Cell::new(""),
        }
    }

    pub fn input(&self, w: Window) -> bool {
        [1, 3, 7].iter().any(|&i| self.controls[i] == w)
    }

    fn defaults(&self, id: &'static str) {
        let c = self.controls;
        let (first, value, second, third, tip) = match id {
            "yara" => (
                "Target",
                content::fixed_drives(),
                "Rules",
                "",
                "Scans local files with the active rules. A match alone does not prove malicious activity.",
            ),
            "filemeta" => (
                "Target",
                content::fixed_drives(),
                "",
                "",
                "Reads author, camera, signature and origin. Links and online-only files are skipped.",
            ),
            "contentsearch" => (
                "Target",
                String::new(),
                "Text",
                "Or hex bytes",
                "Enter text or bytes, for example 4D 5A ?? 00. A double question mark matches one byte.",
            ),
            "handlesearch" => (
                "Name",
                String::new(),
                "",
                "",
                "Enter part of a file, registry key, mutex or DLL name. All running processes are searched.",
            ),
            "carved" => (
                "Drive or image",
                std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()),
                "Signatures",
                "Start offset",
                "Leave signatures empty for DiFiro defaults. Searches free space unless you include used clusters.",
            ),
            "yaramemory" => (
                "PID or all",
                memcheck::EVERY.into(),
                "Rules",
                "",
                "Checks accessible processes. Results contain rule matches and addresses. Protected processes may be skipped.",
            ),
            "memorycheck" => (
                "PID or all",
                memcheck::EVERY.into(),
                "",
                "",
                "Checks accessible processes for changes to executable memory. Enter a process ID or leave all.",
            ),
            _ => return,
        };
        let rules = matches!(id, "yara" | "yaramemory");
        for (i, s) in [
            (0, first),
            (1, value.as_str()),
            (2, second),
            (3, if rules { content::SHIPPED } else { "" }),
            (6, third),
            (7, if id == "carved" { "0" } else { "" }),
            (8, if rules { "Rules file…" } else { "Browse…" }),
            (
                10,
                if id == "carved" {
                    "Include used clusters"
                } else {
                    "Include subfolders"
                },
            ),
            (11, "Include hidden files"),
            (12, tip),
        ] {
            win32::set_text(c[i], s);
        }
        for i in [10, 11] {
            win32::send(c[i], 0xf1, usize::from(id != "carved"), 0);
        }
        self.current.set(id);
    }

    pub fn arrange(&self, id: Option<&'static str>, area: Rect, dpi: u32) -> bool {
        let p = |v| px(v, dpi);
        let mut slots = [Rect::default(); 16];
        let visible = id.filter(|_| area.w >= p(355) && area.h >= p(195));
        if let Some(id) = visible {
            if self.current.get() != id {
                self.defaults(id);
            }
            let rules = matches!(id, "yara" | "yaramemory");
            let files = matches!(id, "filemeta" | "yara" | "contentsearch");
            let options = files || id == "carved";
            let x = area.x + p(10);
            let mut y = area.y + p(6);
            let width = (area.w - p(20)).min(p(750));
            let h = p(27);
            let row = p(35);
            let rect = |x, y, w| Rect { x, y, w, h };
            let mut line = |label, edit, buttons: &[(usize, i32)]| {
                slots[label] = rect(x, y + p(5), p(99));
                let mut right = x + width;
                for &(i, w) in buttons.iter().rev() {
                    right -= p(w);
                    slots[i] = rect(right, y, p(w));
                    right -= p(5);
                }
                slots[edit] = rect(x + p(100), y, right - x - p(100));
                y += row;
            };
            line(
                0,
                1,
                if files {
                    &[(4, 55), (5, 69)]
                } else if id == "carved" {
                    &[(4, 65)]
                } else {
                    &[]
                },
            );
            if rules {
                line(2, 3, &[(8, 86), (9, 76)]);
            }
            if id == "contentsearch" || id == "carved" {
                line(2, 3, if id == "carved" { &[(8, 76)] } else { &[] });
                line(6, 7, &[]);
            }
            if options {
                slots[10] = rect(x, y, p(165));
                if files {
                    slots[11] = rect(x + p(168), y, p(157));
                }
                y += row;
            }
            slots[13] = rect(x, y, p(115));
            slots[14] = rect(x + p(125), y, p(75));
            y += row + p(4);
            if area.bottom() - y >= p(40) {
                slots[12] = Rect {
                    x,
                    y,
                    w: width,
                    h: area.bottom() - y,
                };
            }
        }
        for (c, r) in self.controls.into_iter().zip(slots) {
            win32::place(c, r);
        }
        visible.is_some()
    }

    fn scope(&self) -> Result<String, String> {
        let id = self.current.get();
        let [place, extra, third] =
            [1, 3, 7].map(|i| win32::text_of(self.controls[i]).trim().to_owned());
        if place.is_empty() {
            return Err("Enter a target or a name first.".into());
        }
        let tick = |i: usize| win32::send(self.controls[i], 0xf0, 0, 0) == 1;
        let target = content::target(&place, tick(10), tick(11));
        match id {
            "yara" => content::task(&extra, &target),
            "filemeta" => Ok(target),
            "contentsearch" => content::question(&target, &extra, &third),
            "handlesearch" => difiro::live::find::question(&place),
            "carved" => carve::task(&extra, &place, tick(10), &third),
            "yaramemory" => memyara::task(&extra, &place),
            "memorycheck"
                if place == memcheck::EVERY || place.parse::<u32>().is_ok_and(|pid| pid > 0) =>
            {
                Ok(place)
            }
            _ => Err("Enter a process ID or all.".into()),
        }
    }
}

impl App {
    pub fn scan_button(&self, button: u16) {
        let form = &self.c.form;
        let c = form.controls;
        let id = form.current.get();
        if self.scan.borrow().is_some()
            || !win32::visible(c[13])
            || !self.model.borrow().needs_target()
        {
            return;
        }
        match button {
            RUN => match form.scope() {
                Ok(scope) => {
                    if matches!(id, "yara" | "yaramemory") {
                        *self.rules.borrow_mut() = win32::text_of(c[3]);
                    }
                    self.open_at(id, scope)
                }
                Err(e) => self.report(&e),
            },
            RESET => {
                form.defaults(id);
                win32::focus(c[1]);
            }
            MANAGE => self.go("rulesets"),
            FILE | FOLDER | RULE_FILE => {
                let field = if button == RULE_FILE { c[3] } else { c[1] };
                let choice = match button {
                    FOLDER => win32::form::pick_folder(
                        self.window,
                        "Choose a scan folder",
                        Path::new(&win32::text_of(field)),
                    ),
                    RULE_FILE => win32::open_file(
                        self.window,
                        "Rules and signatures|*.yar;*.yara;*.json|All files|*.*",
                    ),
                    _ => win32::open_file(self.window, "All files|*.*"),
                };
                if let Some(path) = choice {
                    win32::set_text(field, &path.to_string_lossy());
                }
            }
            _ => {}
        }
    }
}
