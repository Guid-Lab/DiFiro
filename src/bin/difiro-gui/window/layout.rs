//! Places of the controls for a window size and a screen scale. Sizes are
//! given in points and turned into pixels here only.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    pub fn right(self) -> i32 {
        self.x + self.w
    }
    pub fn bottom(self) -> i32 {
        self.y + self.h
    }
    pub fn seen(self) -> bool {
        self.w > 0 && self.h > 0
    }
}

/// Points into pixels.
pub fn px(points: i32, dpi: u32) -> i32 {
    (points * dpi as i32 + 48) / 96
}

/// Text widths in pixels, measured with the font of the window.
#[derive(Debug, Clone, Default)]
pub struct Widths {
    pub view: i32,
    pub collect: i32,
    pub source: i32,
    /// The short text of the source, for a small window.
    pub brief: i32,
    pub pause: i32,
    pub interval: i32,
    pub save: i32,
    pub place: i32,
    pub title: i32,
    pub chips: Vec<i32>,
    pub menu: i32,
    pub filters: i32,
    pub columns: i32,
    pub action: i32,
    pub related: i32,
}

/// What this screen has.
#[derive(Debug, Clone, Copy, Default)]
pub struct Has {
    pub live: bool,
    pub menu: bool,
    pub tabs: bool,
    pub action: bool,
    pub lower: bool,
    pub related: bool,
    /// Height of the lower part in points, set by the splitter.
    pub lower_points: i32,
}

/// Empty rectangles are hidden controls.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Places {
    pub home: Rect,
    pub open: Rect,
    pub scan: Rect,
    pub view: Rect,
    pub collect: Rect,
    pub source: Rect,
    /// The source shows its short text.
    pub brief: bool,
    pub search: Rect,
    pub pause: Rect,
    pub interval: Rect,
    pub save: Rect,
    pub categories: Rect,
    /// Opens Go to category when the list has no room.
    pub place: Rect,
    pub title: Rect,
    pub about: Rect,
    pub chips: Vec<Rect>,
    pub menu: Rect,
    /// All switches in one menu when they have no room.
    pub filters: Rect,
    pub filter: Rect,
    pub columns: Rect,
    pub notice: Rect,
    pub action: Rect,
    pub tabs: Rect,
    pub table: Rect,
    pub splitter: Rect,
    pub panes: Rect,
    pub related: Rect,
    pub lower: Rect,
    pub status: Rect,
}

pub const NARROW: i32 = 900;

pub fn arrange([w, h]: [i32; 2], dpi: u32, text: &Widths, has: Has) -> Places {
    let p = |points| px(points, dpi);
    let points = w * 96 / dpi as i32;
    let (gap, pad, tall) = (p(8), p(12), p(28));
    let button = |x: i32, y: i32, width: i32| Rect {
        x,
        y,
        w: width + p(24),
        h: tall,
    };
    let mut out = Places::default();
    let status = p(24);
    out.status = Rect {
        x: 0,
        y: h - status,
        w,
        h: status,
    };

    // Toolbar: fixed parts from both ends, the search field takes the rest.
    let y = p(8);
    let wide = points >= 1060;
    out.home = button(pad, y, p(36));
    out.view = button(out.home.right(), y, text.view);
    out.collect = button(out.view.right(), y, text.collect);
    let mut right = w - pad;
    if has.live {
        out.save = button(0, y, text.save);
        out.save.x = right - out.save.w;
        right = out.save.x - gap;
        if points >= 720 {
            out.interval = button(0, y, text.interval);
            out.interval.x = right - out.interval.w;
            right = out.interval.x - gap;
        }
        out.pause = button(0, y, text.pause);
        out.pause.x = right - out.pause.w;
        right = out.pause.x - gap;
    }
    let mut left = out.collect.right() + p(13);
    if wide {
        out.open = button(out.collect.right(), y, p(45));
        out.scan = button(out.open.right() + gap, y, p(56));
        left = out.scan.right() + gap;
    }
    let room = (right - left).max(0);
    let spare = |text: i32| room - gap - text - p(24);
    out.brief = spare(text.source) < p(160);
    let source = if out.brief { text.brief } else { text.source };
    let search = match spare(source) {
        free if free >= p(120) => free.min(p(454)),
        _ => 0,
    };
    out.source = Rect {
        x: left,
        y,
        w: room.min(source + p(24)),
        h: tall,
    };
    if search > 0 {
        out.search = Rect {
            x: out.source.right() + gap,
            y,
            w: search,
            h: tall,
        };
    }

    // Category list.
    let top = p(44);
    let bottom = h - status;
    let narrow = points < NARROW;
    let left = if narrow {
        pad
    } else {
        out.categories = Rect {
            x: 0,
            y: top,
            w: p(236),
            h: bottom - top,
        };
        p(248)
    };
    let end = w - pad;

    // Header of the category. What has no room moves into the Filters menu.
    let y = p(50);
    let mut x = left;
    if narrow {
        out.place = button(x, y, text.place);
        x = out.place.right() + gap;
    } else {
        out.title = Rect {
            x,
            y,
            w: text.title + p(6),
            h: tall,
        };
        x = out.title.right() + gap;
    }
    out.columns = button(0, y, text.columns);
    out.columns.x = end - out.columns.w;
    let mut right = out.columns.x - gap;
    let switches = !text.chips.is_empty() || has.menu;
    let chips: i32 = text.chips.iter().map(|w| w + p(24) + gap).sum();
    let menu = if has.menu { text.menu + p(24) + gap } else { 0 };
    let filter = p(120);
    if switches && (narrow || right - x < chips + menu + filter) {
        out.filters = button(0, y, text.filters);
        right -= out.filters.w + gap;
        out.filters.x = right + gap;
        let room = (right - x).clamp(0, p(200));
        out.filter = Rect {
            x: right - room,
            y,
            w: room,
            h: tall,
        };
        right = out.filter.x - gap;
    } else {
        let room = (right - x - chips - menu).clamp(p(60), p(200));
        out.filter = Rect {
            x: right - room,
            y,
            w: room,
            h: tall,
        };
        right = out.filter.x - gap;
        if has.menu {
            out.menu = button(0, y, text.menu);
            out.menu.x = right - out.menu.w;
            right = out.menu.x - gap;
        }
        for width in text.chips.iter().rev() {
            let mut chip = button(0, y, *width);
            chip.x = right - chip.w;
            right = chip.x - gap;
            out.chips.insert(0, chip);
        }
    }
    if !narrow && right - x >= p(60) {
        out.about = Rect {
            x,
            y,
            w: right - x,
            h: tall,
        };
    }

    // Line above the table.
    let y = p(84);
    let line = p(26);
    let mut right = end;
    if has.action {
        out.action = button(0, y, text.action);
        out.action.h = line;
        out.action.x = (end - out.action.w).max(left);
        right = out.action.x - gap;
    }
    out.notice = Rect {
        x: left,
        y,
        w: (right - left).max(0),
        h: line,
    };
    let mut y = y + line + p(4);
    let edge = out.categories.right();
    let wide = w - edge;
    if has.tabs {
        out.tabs = Rect {
            x: left,
            y,
            w: end - left,
            h: p(26),
        };
        y += p(26);
    }

    // The table keeps at least half of the room.
    let lower = !narrow && has.lower && (h * 96 / dpi as i32) >= 420;
    let end_of_table = if lower {
        let most = (bottom - y) / 2;
        let height = p(has.lower_points).clamp(p(100).min(most), most);
        bottom - height
    } else {
        bottom
    };
    out.table = Rect {
        x: edge,
        y,
        w: wide,
        h: (end_of_table - y).max(0),
    };
    if lower {
        out.splitter = Rect {
            x: edge,
            y: end_of_table,
            w: wide,
            h: p(6),
        };
        let y = out.splitter.bottom();
        let mut right = end;
        if has.related {
            out.related = button(0, y, text.related);
            out.related.h = p(26);
            out.related.x = end - out.related.w;
            right = out.related.x - gap;
        }
        out.panes = Rect {
            x: left,
            y,
            w: right - left,
            h: p(26),
        };
        out.lower = Rect {
            x: edge,
            y: y + p(26),
            w: wide,
            h: bottom - y - p(26),
        };
    }
    out
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Start {
    pub panel: Rect,
    pub logo: Rect,
    pub heading: Rect,
    pub cards: [Rect; 3],
    pub drop: Rect,
    pub warning: Rect,
    pub rule: Rect,
    pub about: Rect,
    pub lab: Rect,
    pub tools: [Rect; 2],
    pub labels: [Rect; 3],
    pub values: [Rect; 3],
    pub status: Rect,
}

pub fn start([w, h]: [i32; 2], dpi: u32) -> Start {
    let p = |points| px(points, dpi);
    let room = h - p(26);
    let side = w >= p(940) && room >= p(466);
    let short = room < p(466);
    let panel = if side {
        Rect {
            x: 0,
            y: 0,
            w: (w * 32 / 100).min(p(460)),
            h: room,
        }
    } else {
        Rect {
            x: 0,
            y: 0,
            w,
            h: p(if short { 58 } else { 78 }),
        }
    };
    let mut out = Start {
        panel,
        status: Rect {
            x: 0,
            y: room,
            w,
            h: h - room,
        },
        ..Start::default()
    };
    if side {
        let inset = panel.w / 9;
        let width = panel.w - 2 * inset;
        let row = |y, h| Rect {
            x: inset,
            y,
            w: width,
            h,
        };
        let top = (room / 10).min(p(82));
        out.logo = row(top, p(58));
        out.about = row(top + p(78), p(30));
        out.rule = row(top + p(136), p(1));
        for i in 0..3 {
            let y = top + p(160 + i as i32 * 62);
            out.labels[i] = row(y, p(20));
            out.values[i] = row(y + p(20), p(if i == 0 { 40 } else { 22 }));
        }
        out.lab = row(room - p(68), p(48));
    } else {
        let pad = p(16);
        out.logo = Rect {
            x: pad,
            y: p(12),
            w: p(148),
            h: panel.h - p(24),
        };
        let x = out.logo.right() + pad;
        let line = |y| Rect {
            x,
            y,
            w: w - x - pad,
            h: p(20),
        };
        out.values[0] = line(panel.h / 2 - p(20));
        out.lab = line(panel.h / 2);
    }
    let left = if side { panel.w } else { 0 };
    let width = (w - left - p(if side { 84 } else { 32 })).min(p(700));
    let x = left + (w - left - width) / 2;
    let top = if side { 0 } else { panel.bottom() };
    let available = room - top;
    let gap = p(if short { 7 } else { 12 });
    let head = if side { p(60) } else { 0 };
    let foot = p(if short { 76 } else { 102 });
    let height =
        ((available - head - foot - gap * 2 - p(if short { 8 } else { 20 })) / 3).min(p(96));
    let mut y = top + (available - head - foot - gap * 2 - height * 3) / 2;
    let row = |y, h| Rect { x, y, w: width, h };
    if side {
        out.heading = row(y, p(44));
        y += head;
    }
    for card in &mut out.cards {
        *card = row(y, height);
        y += height + gap;
    }
    if !short {
        out.warning = row(y + p(4), p(22));
        y += p(26);
    }
    out.drop = row(y, p(21));
    let tools = row(y + p(30), p(32));
    out.tools[0] = Rect { w: p(206), ..tools };
    out.tools[1] = Rect {
        x: x + p(218),
        w: p(154),
        ..tools
    };
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn widths(dpi: u32) -> Widths {
        // Segoe UI 13 px is about 7 points a letter at most.
        let t = |text: &str| px(text.len() as i32 * 7, dpi);
        Widths {
            view: t("View"),
            collect: t("Collect"),
            source: t("Live - This system - Read at 14:32:05 UTC v"),
            brief: t("Live - 14:32:05 UTC v"),
            pause: t("Resume"),
            interval: t("10 seconds v"),
            save: t("Save as evidence..."),
            place: t("Connections v"),
            title: t("Connections"),
            chips: ["TCP v4", "TCP v6", "UDP v4", "UDP v6"].map(t).into(),
            menu: t("States v"),
            filters: t("Filters..."),
            columns: t("Columns..."),
            action: t("Restart as administrator..."),
            related: t("Related v"),
        }
    }

    fn all(p: &Places) -> Vec<Rect> {
        let mut all = vec![
            p.home,
            p.open,
            p.scan,
            p.view,
            p.collect,
            p.source,
            p.search,
            p.pause,
            p.interval,
            p.save,
            p.categories,
            p.place,
            p.title,
            p.about,
            p.menu,
            p.filters,
            p.filter,
            p.columns,
            p.notice,
            p.action,
            p.tabs,
            p.table,
            p.splitter,
            p.panes,
            p.related,
            p.lower,
            p.status,
        ];
        all.extend(&p.chips);
        all.retain(|r| r.seen());
        all
    }

    #[test]
    fn nothing_overlaps_from_100_to_200_percent() {
        let has = Has {
            live: true,
            menu: true,
            tabs: true,
            action: true,
            lower: true,
            related: true,
            lower_points: 226,
        };
        for dpi in [96, 120, 144, 168, 192] {
            for size in [
                [1280, 800],
                [1920, 1040],
                [1366, 728],
                [2560, 1400],
                [3840, 2100],
            ] {
                if size[0] * 96 / (dpi as i32) < 640 {
                    continue;
                }
                let places = arrange(size, dpi, &widths(dpi), has);
                let seen = all(&places);
                for (i, a) in seen.iter().enumerate() {
                    let inside = a.x >= 0 && a.right() <= size[0] && a.bottom() <= size[1];
                    assert!(inside, "{dpi} {size:?} {a:?}");
                    for b in &seen[i + 1..] {
                        let apart = a.right() <= b.x
                            || b.right() <= a.x
                            || a.bottom() <= b.y
                            || b.bottom() <= a.y;
                        assert!(apart, "{dpi} {size:?} {a:?} {b:?}");
                    }
                }
                assert!(places.filter.seen() && places.source.seen() && places.save.seen());
                assert!(places.table.h >= px(100, dpi), "{dpi} {size:?}");
            }
        }
    }

    #[test]
    fn small_live_windows_keep_the_route_back_to_start() {
        for dpi in [96, 120, 144, 192, 240] {
            for width in [600, 624, 640, 719, 720, 900, 1059, 1060] {
                let s = arrange(
                    [px(width, dpi), px(340, dpi)],
                    dpi,
                    &widths(dpi),
                    Has {
                        live: true,
                        ..Has::default()
                    },
                );
                let mut right = 0;
                for button in [s.home, s.view, s.collect, s.source, s.pause, s.save] {
                    assert!(
                        button.seen() && button.x >= right && button.right() <= px(width, dpi),
                        "{width} {dpi} {button:?}"
                    );
                    right = button.right();
                }
            }
        }
    }

    #[test]
    fn a_wide_window_follows_the_mockup() {
        let has = Has {
            live: true,
            menu: true,
            lower: true,
            lower_points: 226,
            ..Has::default()
        };
        let p = arrange([1280, 744], 96, &widths(96), has);
        assert_eq!((p.categories.w, p.categories.y), (236, 44));
        assert!(p.home.seen() && p.open.seen() && p.scan.seen());
        assert_eq!(p.chips.len(), 4);
        assert!(!p.filters.seen() && !p.place.seen());
        assert_eq!(p.lower.bottom(), p.status.y);
        let narrow = arrange([800, 600], 96, &widths(96), has);
        assert!(!narrow.categories.seen() && narrow.place.seen() && narrow.filters.seen());
        assert!(!narrow.lower.seen());
    }

    #[test]
    fn the_start_screen_fits_every_scale() {
        for dpi in [96, 120, 144, 168, 192, 240, 288] {
            for w in [600, 800, 939, 940, 1024, 1280, 1920] {
                for h in [312, 340, 480, 492, 550, 744, 1080] {
                    let size = [w, h].map(|v| px(v, dpi));
                    let s = start(size, dpi);
                    let mut seen: Vec<Rect> = vec![];
                    for r in [
                        s.logo, s.heading, s.warning, s.drop, s.about, s.lab, s.status,
                    ]
                    .into_iter()
                    .chain(s.cards)
                    .chain(s.labels)
                    .chain(s.values)
                    .chain(s.tools)
                    .filter(|r| r.seen())
                    {
                        assert!(
                            r.x >= 0 && r.y >= 0 && r.right() <= size[0] && r.bottom() <= size[1],
                            "{s:?}"
                        );
                        for other in &seen {
                            assert!(
                                r.right() <= other.x
                                    || r.x >= other.right()
                                    || r.bottom() <= other.y
                                    || r.y >= other.bottom(),
                                "{r:?} {other:?} {s:?}"
                            );
                        }
                        seen.push(r);
                    }
                    assert!(
                        s.cards
                            .iter()
                            .all(|r| r.h >= px(42, dpi) && r.w >= px(480, dpi))
                    );
                }
            }
        }
    }
}
