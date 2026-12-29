use super::*;
use difiro::grid::Cell;
use difiro::rights::Rights;

#[test]
fn restored_profiles_require_exact_categories_and_scope() {
    let profiles = difiro::evidence::profiles().unwrap();
    let custom = profiles.len();
    for (index, p) in profiles.iter().enumerate() {
        let scope = p.event_scope.as_deref().map(|s| ("events", s));
        let selected = p.categories.as_slice();
        let named = Some(p.id.as_str());
        let resolve = |ticks: &[&str], only, name| selection_profile(&profiles, ticks, only, name);
        assert_eq!(resolve(selected, scope, named), index);
        assert_eq!(resolve(selected, scope, None), index);
        assert_eq!(resolve(selected, scope, Some("custom")), custom);
        assert_eq!(resolve(selected, scope, Some("unknown")), custom);
        assert_eq!(
            resolve(selected, scope, Some(&profiles[(index + 1) % custom].id)),
            custom
        );
        assert_eq!(resolve(&selected[1..], scope, named), custom);
        assert_eq!(resolve(selected, None, named), custom);
        assert_eq!(resolve(selected, Some(("events", "System")), named), custom);
        assert_eq!(
            resolve(selected, Some(("files", "only here")), None),
            custom
        );
    }
}

#[test]
fn profile_changes_leave_a_checked_row_in_view() {
    let rows = ["system", "time", "registry", "files", "mft", "mail"];
    let quick = &rows[..2];
    let incident = ["system", "time", "registry", "mail"];
    assert_eq!(profile_rows(&rows, &rows, quick, false), Some((2, 0)));
    assert_eq!(profile_rows(&rows, &incident, quick, false), Some((2, 0)));
    assert_eq!(profile_rows(&rows, &rows, &incident, false), Some((3, 2)));
    assert_eq!(profile_rows(&rows, quick, &incident, false), Some((5, 2)));
    assert_eq!(profile_rows(&rows, &incident, &rows, false), Some((4, 3)));
    assert_eq!(profile_rows(&rows, quick, quick, false), Some((1, 0)));
    assert_eq!(profile_rows(&rows, &rows, &["mail"], false), Some((0, 5)));
    assert_eq!(profile_rows(&rows, &rows, &[], false), None);
}

#[test]
fn triage_keeps_the_first_row_visible_across_gaps() {
    let rows = [
        "system",
        "autostart",
        "registry",
        "events",
        "rules",
        "prefetch",
    ];
    let quick = ["system", "autostart", "events", "prefetch"];
    assert_eq!(profile_rows(&rows, &rows, &quick, true), Some((5, 0)));
    assert_eq!(profile_rows(&rows, &quick, &rows, false), Some((4, 2)));
}

const PROCESSES: [Column; 4] = [
    Column::new("Process", 262),
    Column::new("PID", 58),
    Column::new("CPU Time", 96),
    Column::new("Parent PID", 60),
];
const CONNECTIONS: [Column; 4] = [
    Column::new("Process Name", 176),
    Column::new("Process ID", 82),
    Column::new("Protocol", 74),
    Column::new("State", 112),
];

fn live(second: u32) -> Source {
    Source::Live {
        read_utc: format!("2026-12-23T14:32:{second:02}Z"),
    }
}

fn grid(
    id: &'static str,
    columns: &[Column],
    second: u32,
    rows: &[(&str, u16, [&str; 4])],
) -> Grid {
    let mut grid = Grid::new(id, id, live(second), columns);
    for (key, depth, cells) in rows {
        let mut row = Row::new((*key).into(), cells.map(Cell::text).into());
        row.depth = *depth;
        row.details = vec![fact("Key", (*key).to_owned())];
        grid.rows.push(row);
    }
    grid.counts = vec![("Rows", rows.len())];
    grid
}

fn processes(second: u32) -> Grid {
    let rows = [
        ("4|10", 0, ["System", "4", "0:00:01.000", "0"]),
        ("88|20", 1, ["smss.exe", "88", "0:00:00.100", "4"]),
        ("90|30", 2, ["csrss.exe", "90", "0:00:00.200", "88"]),
        ("700|40", 0, ["explorer.exe", "700", "0:00:09.000", "0"]),
    ];
    grid("processes", &PROCESSES, second, &rows)
}

fn connections(second: u32) -> Grid {
    let rows = [
        ("a", 0, ["explorer.exe", "700", "TCP", "Established"]),
        ("b", 0, ["System", "4", "TCP", "Listening"]),
        ("c", 0, ["System", "4", "TCPv6", "Listening"]),
        ("d", 0, ["explorer.exe", "700", "UDP", "Not applicable"]),
    ];
    grid("connections", &CONNECTIONS, second, &rows)
}

fn page(grid: Grid) -> Read {
    Read {
        page: Some(Ok(vec![grid])),
        also: None,
    }
}

/// A window that shows the processes once.
fn opened() -> Model {
    let mut m = Model::new(Rights::Administrator);
    m.go(Place::Category("processes"));
    let ask = m.next(0).unwrap();
    m.finish(&ask, page(processes(1)), 10);
    m
}

fn names(m: &Model) -> Vec<&str> {
    let shelf = m.shelf().unwrap();
    let grid = shelf.grid().unwrap();
    let name = |s: &Shown| grid.rows[s.row].cells[0].text.as_str();
    shelf.rows().iter().map(name).collect()
}

#[test]
fn a_category_is_read_when_it_opens_and_then_at_the_interval() {
    let mut m = Model::new(Rights::Administrator);
    assert!(m.next(0).is_none(), "the start screen reads nothing");
    m.go(Place::Category("processes"));
    assert_eq!(m.empty_text(), "Reading…");
    let ask = m.next(0).unwrap();
    assert!(m.next(5_000).is_none(), "one reading at a time");
    m.finish(&ask, page(processes(1)), 10);
    assert!(m.next(2_009).is_none());
    assert!(m.next(2_010).is_some());
    m.busy = false;
    m.pace.paused = true;
    assert!(m.next(60_000).is_none());
    m.refresh();
    assert!(m.next(60_000).is_some(), "Refresh reads once in a pause");
    m.busy = false;
    assert!(m.next(90_000).is_none());
}

#[test]
fn order_filter_and_selection_stay_after_a_reading() {
    let mut m = opened();
    m.look(|l, _| {
        l.filter = "exe".into();
        l.click(1, true);
    });
    m.select(Some(1));
    let before = m.shelf().unwrap().look().unwrap().clone();
    assert!(before.selected.is_some());
    let ask = m.next(9_000).unwrap();
    m.finish(&ask, page(processes(3)), 9_010);
    assert_eq!(m.shelf().unwrap().look().unwrap(), &before);
    assert_eq!(
        m.source_text(false),
        "Live · This system · Read at 14:32:03 UTC"
    );
}

#[test]
fn a_failed_reading_keeps_the_older_table_and_says_so() {
    let mut m = opened();
    let ask = m.next(9_000).unwrap();
    let failed = Read {
        page: Some(Err("Win32 error 5".into())),
        also: None,
    };
    m.finish(&ask, failed, 9_010);
    assert_eq!(names(&m).len(), 4);
    let message = m.notice();
    assert_eq!(message.tone, Tone::Failed);
    assert_eq!(message.parts[0], "Read failed. Win32 error 5.");
    assert!(message.parts[1].starts_with("The table shows"));
    assert!(m.status().contains("Live view, not evidence"));
    assert!(
        m.next(9_020).is_none(),
        "a failure waits for the interval too"
    );
}

#[test]
fn switches_add_up_and_the_menu_narrows() {
    let mut m = Model::new(Rights::Administrator);
    m.go(Place::Category("connections"));
    let ask = m.next(0).unwrap();
    m.finish(&ask, page(connections(1)), 1);
    assert_eq!(names(&m).len(), 4);
    assert!(!m.filtered());
    m.switch(0);
    assert_eq!(names(&m).len(), 2, "TCP v4 is hidden");
    m.allow(Some("Listening"));
    assert_eq!(names(&m), ["System"]);
    assert!(m.filtered() && m.status().contains("Hidden: 3"));
    m.clear();
    assert_eq!(names(&m).len(), 4);
}

#[test]
fn branches_answer_the_arrow_keys() {
    let mut m = opened();
    m.select(Some(0));
    assert!(m.branch(false));
    assert_eq!(names(&m), ["System", "explorer.exe"]);
    assert!(!m.branch(false), "already closed");
    assert!(m.branch(true));
    assert_eq!(names(&m).len(), 4);
    m.select(Some(1));
    m.branch(false);
    m.select(Some(0));
    m.open_all_below();
    assert_eq!(names(&m).len(), 4);
}

#[test]
fn the_lower_part_follows_the_selected_process() {
    let mut m = opened();
    m.select(Some(3));
    let ask = m.next(20).unwrap();
    assert!(ask.only_also);
    assert_eq!(ask.also.as_deref(), Some("process:700:40"));
    let refused = Read {
        page: None,
        also: Some(Err("Access denied".into())),
    };
    m.finish(&ask, refused, 21);
    assert_eq!(m.running(), Some((700, Some(40))));
    m.show_pane(Pane::Memory);
    assert_eq!(m.wanted().as_deref(), Some("memorymap:700:40"));
    m.show_pane(Pane::Assemblies);
    assert_eq!(m.wanted().as_deref(), Some("assemblies:700:40"));
    m.show_pane(Pane::Stacks);
    assert_eq!(m.wanted().as_deref(), Some("stacks:700:40"));
    m.show_pane(Pane::Waits);
    assert_eq!(m.wanted().as_deref(), Some("waits:700:40"));
    m.show_pane(Pane::Environment);
    assert_eq!(m.wanted().as_deref(), Some("environment:700:40"));
    m.show_pane(Pane::Modules);
    let ask = m.next(22).unwrap();
    assert_eq!(ask.also.as_deref(), Some("modules:700:40"));
    let modules = grid(
        "modules",
        &CONNECTIONS,
        1,
        &[("m", 0, ["ntdll.dll", "", "", ""])],
    );
    let late = modules.clone();
    let read = |g| Read {
        page: None,
        also: Some(Ok(g)),
    };
    m.finish(&ask, read(modules), 30);
    assert_eq!(m.pane_title(Pane::Modules), "DLLs (1)");
    assert!(m.next(40).is_none(), "read once until the next interval");

    // A result for a process that is no longer selected is dropped.
    m.select(Some(0));
    m.finish(&ask, read(late), 50);
    assert!(m.child.grid.is_none());

    m.show_pane(Pane::Connections);
    let ask = m.next(60).unwrap();
    assert_eq!(ask.also.as_deref(), Some("connections"));
    m.finish(&ask, read(connections(1)), 70);
    assert_eq!(m.pane_title(Pane::Connections), "Connections (2)");
}

#[test]
fn a_refused_lower_part_names_the_reason_and_is_not_repeated_at_once() {
    let mut m = opened();
    m.select(Some(0));
    let ask = m.next(20).unwrap();
    let read = Read {
        page: None,
        also: Some(Err("process 4 could not be opened, Win32 error 5".into())),
    };
    m.finish(&ask, read, 30);
    assert!(m.child.failed.as_deref().unwrap().ends_with("error 5"));
    assert!(m.next(40).is_none());
}

#[test]
fn back_and_forward_return_to_the_same_place() {
    let mut m = opened();
    m.go(Place::Category("connections"));
    assert!(m.can_step(true) && !m.can_step(false));
    m.step(true);
    assert_eq!(m.place, Place::Category("processes"));
    assert_eq!(names(&m).len(), 4);
    m.step(false);
    assert_eq!(m.place, Place::Category("connections"));
}

#[test]
fn every_category_is_listed_with_its_state() {
    let mut m = opened();
    assert!(m.closed.is_empty());
    let lines = m.lines();
    assert_eq!(lines.len(), CATEGORIES.len() + category::GROUPS.len());
    let state = |id| {
        let line = lines.iter().find(|l| l.target == Target::Category(id));
        line.unwrap().state.clone()
    };
    assert_eq!(state("processes"), "4");
    assert_eq!(state("connections"), "…");
    assert_eq!(state("disk"), "From file");
    assert!(
        lines
            .iter()
            .all(|l| matches!(l.target, Target::Group(_)) || !l.state.is_empty())
    );
    m.toggle("File system", Some(true));
    assert!(
        m.lines()
            .iter()
            .any(|l| l.text == "▸ File system" && l.state == "12")
    );
}

#[test]
fn search_covers_only_what_was_read() {
    let mut m = opened();
    m.find("csrss");
    assert_eq!(m.place, Place::Search);
    assert_eq!(names(&m), ["Processes"]);
    let text = m.notice().text();
    assert!(text.starts_with("Searched: Processes. Outside this search"));
    m.select(Some(0));
    assert!(m.follow_hit());
    assert_eq!(m.place, Place::Category("processes"));
    assert_eq!(m.shelf().unwrap().selected().unwrap().key, "90|30");
}

#[test]
fn related_leads_to_the_same_process() {
    let mut m = opened();
    m.go(Place::Category("connections"));
    let ask = m.next(1).unwrap();
    m.finish(&ask, page(connections(1)), 2);
    m.select(Some(0));
    let (_, to, column, value) = m.related().remove(0);
    m.jump(to, column, &value);
    assert_eq!(
        m.shelf().unwrap().selected().unwrap().cells[0].text,
        "explorer.exe"
    );
}

#[test]
fn a_session_replaces_the_live_data() {
    let mut m = opened();
    let mut stored = processes(1);
    stored.source = Source::Session {
        case_id: "C1".into(),
        session: "s1".into(),
        collected_utc: "2026-12-23 14:00".into(),
    };
    let pages = vec![("processes", vec![stored])];
    m.open_session("Session · C1".into(), pages, None);
    assert!(!m.live() && m.next(99_000).is_none());
    assert_eq!(
        m.notice().text(),
        "State at collection time. Short-lived entries can be missing."
    );
    assert!(!m.status().contains("new"));
    m.go(Place::Category("connections"));
    assert_eq!(m.empty_text(), "The session has no data for this category.");
    m.open_live();
    assert!(m.live() && m.pages.is_empty() && m.place == Place::Start);
}

#[test]
fn keys_work_only_where_they_are_expected() {
    let none = [false; 3];
    let ctrl = [true, false, false];
    assert_eq!(command(0x20, none, Focus::Table), Some(Command::Pause));
    assert_eq!(command(0x20, none, Focus::Text), None);
    assert_eq!(command(0x20, none, Focus::Other), None);
    assert_eq!(command('F' as u32, ctrl, Focus::Text), Some(Command::Find));
    assert_eq!(command('C' as u32, ctrl, Focus::Text), None);
    assert_eq!(
        command('F' as u32, [true, true, false], Focus::Table),
        Some(Command::Search)
    );
    assert_eq!(command(0x74, none, Focus::Text), Some(Command::Refresh));
    assert_eq!(
        command(0x25, [false, false, true], Focus::Table),
        Some(Command::Back)
    );
    assert_eq!(command(0x25, none, Focus::Table), None);
    assert_eq!(
        command(0x75, [false, true, false], Focus::Table),
        Some(Command::NextPart(false))
    );
}

#[test]
fn the_tree_is_drawn_with_text() {
    assert_eq!(branch_text("a", 0, Node::Open, true), "▾ a");
    assert_eq!(branch_text("a", 1, Node::Leaf, true), "         a");
    assert_eq!(branch_text("a", 1, Node::Leaf, false), "a");
}

#[test]
fn keys_open_one_inside_another_and_the_way_back_is_kept() {
    let keys = |scope: &str| {
        let rows: Vec<_> = [
            ("..", "Parent key", ""),
            ("Software", "Key", r"HKCU\Software"),
        ]
        .into_iter()
        .map(|(name, kind, path)| serde_json::json!({"name": name, "type": kind, "path": path}))
        .collect();
        let report = serde_json::json!({
            "schema": "difiro.live-registry/1", "tables": {"keys": rows},
            "unread": [], "notes": [],
        });
        let read_utc = String::new();
        let page = difiro::live::page::find("registry").unwrap();
        Read {
            page: Some(Ok(page.grids(&report, scope, &Source::Live { read_utc }))),
            also: None,
        }
    };
    let mut m = Model::new(Rights::Administrator);
    m.go(Place::Category("registry"));
    let ask = m.next(0).unwrap();
    assert_eq!(ask.scope, "");
    m.finish(&ask, keys(""), 1);
    m.select(Some(1));
    let inside = m.folder().unwrap();
    m.walk(inside);
    let ask = m.next(2).unwrap();
    assert_eq!(ask.scope, r"HKCU\Software");

    // The answer for a key that was left meanwhile is dropped.
    m.step(true);
    m.finish(&ask, keys(&ask.scope), 3);
    assert_eq!(m.shelf().unwrap().grid().unwrap().scope, "");
    let ask = m.next(4).unwrap();
    m.finish(&ask, keys(&ask.scope), 5);

    m.step(false);
    assert_eq!(m.shelf().unwrap().scope, r"HKCU\Software");
    let ask = m.next(6).unwrap();
    m.finish(&ask, keys(&ask.scope), 7);
    let shelf = m.shelf().unwrap();
    assert!(
        shelf
            .grid()
            .unwrap()
            .rows
            .iter()
            .all(|r| r.mark == Default::default())
    );
    assert_eq!(m.above().as_deref(), Some(""));
    assert_eq!(
        command(0x08, [false; 3], Focus::Table),
        Some(Command::Above)
    );
    assert_eq!(command(0x08, [false; 3], Focus::Text), None);
}

#[test]
fn a_mail_store_opens_on_its_messages_and_closes_to_the_list() {
    let page = difiro::live::page::find("mail").unwrap();
    let read = |scope: &str| {
        let report = serde_json::json!({
            "tables": {"stores": [{"path": r"C:\a.pst", "kind": "PST"}], "messages": [],
                "headers": [], "attachments": []},
            "unread": [], "notes": [],
        });
        let read_utc = String::new();
        Read {
            page: Some(Ok(page.grids(&report, scope, &Source::Live { read_utc }))),
            also: None,
        }
    };
    let mut m = Model::new(Rights::Standard);
    m.go(Place::Category("mail"));
    let ask = m.next(0).unwrap();
    m.finish(&ask, read(""), 1);
    assert_eq!(m.above(), None);
    m.select(Some(0));
    m.walk(m.folder().unwrap());
    let ask = m.next(2).unwrap();
    assert_eq!(ask.scope, r"C:\a.pst");
    m.finish(&ask, read(&ask.scope), 3);
    assert_eq!(m.shelf().unwrap().grid().unwrap().id, "messages");
    assert_eq!(m.address().as_deref(), Some(r"mail/messages:C:\a.pst"));
    let mut again = Model::new(Rights::Standard);
    again.start_at("mail/headers:C:\\a.pst");
    // The list of stores is read first and has the table too.
    let ask = again.next(0).unwrap();
    again.finish(&ask, read(&ask.scope), 1);
    assert_eq!(again.shelf().unwrap().grid().unwrap().id, "headers");
    assert_eq!(again.address().as_deref(), Some(r"mail/headers:C:\a.pst"));
    again.turn(0);
    again.start_at("mail/nothing");
    assert_eq!(again.shelf().unwrap().tab, 0);
    again.start_at("mail/attachments");
    assert_eq!(
        again.shelf().unwrap().grid().unwrap().id,
        "attachments",
        "an open page turns at once"
    );
    assert_eq!(m.folder(), None);
    m.walk(m.above().unwrap());
    let ask = m.next(4).unwrap();
    assert_eq!(ask.scope, "");
    m.finish(&ask, read(""), 5);
    assert_eq!(m.shelf().unwrap().grid().unwrap().id, "stores");
    assert_eq!(m.folder().as_deref(), Some(r"C:\a.pst"));
}

#[test]
fn a_restarted_window_opens_the_same_place() {
    let mut m = Model::new(Rights::Standard);
    assert_eq!(m.address(), None);
    m.go(Place::Category("files"));
    assert_eq!(m.address().as_deref(), Some("files"));
    m.walk(r"C:\Users\Jan Nowak".into());
    let address = m.address().unwrap();
    assert_eq!(address, r"files:C:\Users\Jan Nowak");

    let mut again = Model::new(Rights::Administrator);
    again.start_at(&address);
    assert_eq!(again.address(), m.address());
    assert_eq!(again.next(0).unwrap().scope, r"C:\Users\Jan Nowak");
    // Only a category with folders keeps a scope from outside.
    let mut other = Model::new(Rights::Administrator);
    other.start_at("processes:x");
    assert_eq!(other.address().as_deref(), Some("processes"));
    other.start_at("nothing");
    assert_eq!(other.address().as_deref(), Some("processes"));
}

#[test]
fn a_command_line_keeps_each_text() {
    let line =
        |texts: &[&str]| command_line(&texts.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>());
    assert_eq!(line(&["window", "files:C:\\"]), r#""window" "files:C:\\""#);
    assert_eq!(line(&["", r"C:\a b\c"]), r#""" "C:\a b\c""#);
    assert_eq!(line(&[r#"a\"b"#]), r#""a\\\"b""#);
}

#[test]
fn only_live_readings_offer_a_new_collection() {
    let mut m = Model::new(Rights::Standard);
    assert!(!m.can_save());
    for c in CATEGORIES {
        m.go(Place::Category(c.id));
        assert_eq!(
            m.can_save(),
            scan_command(c.id).is_none() && difiro::evidence::categories().any(|id| id == c.id),
            "{}",
            c.id
        );
    }
    m.go(Place::Collect);
    assert!(!m.can_save());
}

#[test]
fn preview_never_starts_a_scan_without_a_target() {
    let mut m = Model::new(Rights::Standard);
    assert!(m.preload().is_none());
    m.go(Place::Collect);
    assert!(m.preload().is_none());
    m.go(Place::Category("processes"));
    let first = m.next(0).unwrap();
    assert_eq!(first.category, "processes");
    assert!(m.preload().is_none());
    m.finish(&first, page(processes(1)), 10);
    assert_eq!(m.progress(), Some((1, 40)));
    let mut loaded = HashSet::from(["processes"]);
    while let Some(ask) = m.preload() {
        assert!(ask.background && ask.scope.is_empty() && ask.also.is_none());
        assert!(loaded.insert(ask.category), "duplicate {}", ask.category);
        assert!(m.preload().is_none());
        let data = match ask.category {
            "connections" => page(connections(1)),
            "services" => Read {
                page: Some(Err("Access denied".into())),
                also: None,
            },
            id => page(grid(id, &PROCESSES, 1, &[])),
        };
        m.finish(&ask, data, 500);
        assert_eq!(m.place, Place::Category("processes"));
    }
    assert_eq!(loaded.len(), 40);
    assert!(loaded.contains("mft") && loaded.contains("timeline"));
    assert_eq!(m.progress(), Some((40, 40)));
    assert!(m.status().starts_with("Categories 40/40"));
    assert_eq!(m.lines().len(), CATEGORIES.len() + category::GROUPS.len());
    for c in CATEGORIES {
        let expected = match c.id {
            "processes" | "connections" => "4",
            "services" => "Read failed",
            "disk" | "memory" | "hibernation" => "From file",
            "indicators" => "Choose set",
            id if scan_command(id).is_some() => "Ready",
            _ => "0",
        };
        assert_eq!(m.state(c), expected, "{}", c.id);
        assert_eq!(
            loaded.contains(c.id),
            category::readable(c.id) && scan_command(c.id).is_none()
        );
    }
    m.go(Place::Category("mft"));
    assert!(m.next(501).is_none());
    m.refresh();
    assert_eq!(m.next(502).unwrap().category, "mft");
}

#[test]
fn preload_preserves_refresh_and_does_not_duplicate_a_selected_reading() {
    let mut m = opened();
    let background = m.preload().unwrap();
    assert_eq!(background.category, "connections");
    let foreground = m.next(2010).unwrap();
    assert_eq!(foreground.category, "processes");
    m.finish(&background, page(connections(2)), 2020);
    assert!(m.busy);
    m.finish(&foreground, page(processes(2)), 2030);
    let next = m.preload().unwrap();
    m.go(Place::Category(next.category));
    assert!(m.next(5000).is_none());
    m.finish(&next, page(grid(next.category, &PROCESSES, 3, &[])), 5010);
    assert!(m.next(5011).is_none());
    m.pace.paused = true;
    assert!(m.preload().is_none());
    m.pace.paused = false;
    assert!(m.preload().is_some());
}

#[test]
fn late_results_never_cross_sources_or_overwrite_a_new_job() {
    let mut m = opened();
    let old = m.preload().unwrap();
    m.open_session("Session".into(), vec![("system", vec![processes(2)])], None);
    assert!(m.preload().is_none());
    m.finish(&old, page(connections(2)), 200);
    assert_eq!(m.pages.len(), 1);
    m.open_live();
    m.go(Place::Category("timeline"));
    let new = m.next(201).unwrap();
    assert_eq!(new.category, "timeline");
    m.finish(&old, page(connections(3)), 202);
    assert!(m.busy && !m.pages.contains_key("connections"));
    m.finish(&new, page(grid("timeline", &PROCESSES, 3, &[])), 203);
    assert!(!m.busy);
}

#[test]
fn menu_counts_do_not_include_headers_closed_rows_or_repeated_tabs() {
    let mut m = opened();
    let mut g = connections(2);
    g.rows[0].heading = true;
    g.rows[1].mark = Some(Mark::Closed);
    g.unread.push("Disk unavailable".into());
    m.accept("connections", Ok(vec![g.clone(), g]));
    let c = category::find("connections").unwrap();
    assert_eq!(m.state(c), "2*");
    m.go(Place::Category("connections"));
    m.look(|l, _| l.filter = "no match".into());
    assert_eq!(m.state(c), "2*");
    m.accept("connections", Err("Access denied".into()));
    assert_eq!(m.state(c), "Read failed");
    m.accept("system", Ok(Vec::new()));
    assert_eq!(m.state(category::find("system").unwrap()), "Read failed");
}

#[test]
fn a_row_limit_is_told_by_its_reason() {
    let mut m = opened();
    let mut g = connections(1);
    g.unread = vec!["Row limit (First 5 rows are shown.)".into(), "A: no".into()];
    m.accept("connections", Ok(vec![g]));
    m.go(Place::Category("connections"));
    let parts = m.notice().parts;
    assert_eq!(parts[0], "Partial result. First 5 rows are shown.");
    assert_eq!(parts[1], "A: no.");
}

#[test]
fn returning_from_start_reads_a_fresh_preview() {
    let mut m = opened();
    let pending = m.preload().unwrap();
    m.go(Place::Start);
    m.pace.paused = true;
    m.open_live();
    m.go(Place::Category("processes"));
    let first = m.next(10).unwrap();
    m.finish(&pending, page(connections(1)), 11);
    assert_eq!(m.progress(), Some((0, 40)));
    m.finish(&first, page(processes(2)), 12);
    assert_eq!(m.progress(), Some((1, 40)));
    assert_eq!(m.preload().unwrap().category, "connections");
}

#[test]
fn partial_and_missing_tables_are_never_reported_as_complete_zeroes() {
    let mut m = opened();
    let c = category::find("system").unwrap();
    let mut empty = grid("system", &PROCESSES, 1, &[]);
    empty.unread.push("Source unavailable".into());
    m.accept(c.id, Ok(vec![empty.clone()]));
    assert_eq!(m.state(c), "0*");
    assert!(m.status().contains("* Partial"));
    empty.empty = Missing::NotCollected;
    m.open_session("Session".into(), vec![(c.id, vec![empty])], None);
    assert_eq!(m.state(c), "Not collected");
}

fn files_page(id: &str, scope: &str, rows: serde_json::Value, table: &str) -> Read {
    let report = serde_json::json!({
        "schema": "test/1", "tables": {table: rows}, "unread": [], "notes": [],
    });
    let read_utc = String::new();
    let page = difiro::live::page::find(id).unwrap();
    Read {
        page: Some(Ok(page.grids(&report, scope, &Source::Live { read_utc }))),
        also: None,
    }
}

#[test]
fn a_file_shows_its_bytes_and_a_folder_does_not() {
    let mut m = Model::new(Rights::Administrator);
    m.start_at(r"files:C:\Work");
    let ask = m.next(0).unwrap();
    let rows = serde_json::json!([
        {"name": "sub", "type": "Folder", "path": r"C:\Work\sub"},
        {"name": "a.exe", "type": "File", "path": r"C:\Work\a.exe"},
    ]);
    m.finish(&ask, files_page("files", r"C:\Work", rows, "files"), 1);
    let at = |m: &Model, name: &str| names(m).iter().position(|n| *n == name).unwrap();

    m.select(Some(at(&m, "sub")));
    assert_eq!(m.file(), None);
    m.show_pane(Pane::Hex);
    assert_eq!(m.child.failed.as_deref(), Some(NOT_FILE));

    m.select(Some(at(&m, "a.exe")));
    assert_eq!(m.file(), Some((r"C:\Work\a.exe".into(), 0)));
    let ask = m.next(10).unwrap();
    assert_eq!(ask.also.as_deref(), Some(r"hex:0x0:C:\Work\a.exe"));
    let read = |m: &mut Model, ask: &Ask| {
        let failed = Read {
            page: None,
            also: Some(Err("Access denied".into())),
        };
        m.finish(ask, failed, 15);
    };
    read(&mut m, &ask);
    m.show_from(0x1234);
    let ask = m.next(20).unwrap();
    assert_eq!(ask.also.as_deref(), Some(r"hex:0x1230:C:\Work\a.exe"));
    read(&mut m, &ask);
    m.show_pane(Pane::Metadata);
    let ask = m.next(30).unwrap();
    assert_eq!(ask.also.as_deref(), Some(r"metadata:C:\Work\a.exe"));
    read(&mut m, &ask);
    assert_eq!(m.place_of_files().as_deref(), Some(r"C:\Work\a.exe"));
    m.show_pane(Pane::Holders);
    let ask = m.next(35).unwrap();
    assert_eq!(ask.also.as_deref(), Some(r"holders:C:\Work\a.exe"));
    read(&mut m, &ask);
    assert_eq!(m.running(), None);

    // The place belongs to the row it was chosen for.
    m.select(Some(at(&m, "sub")));
    m.select(Some(at(&m, "a.exe")));
    m.show_pane(Pane::Strings);
    let ask = m.next(40).unwrap();
    assert!(ask.also.unwrap().starts_with("strings:"));
}

#[test]
fn a_hit_opens_the_bytes_where_it_was_found() {
    let mut m = Model::new(Rights::Administrator);
    m.start_at(r"contentsearch:text key|C:\Work");
    let ask = m.next(0).unwrap();
    assert_eq!(
        (ask.category, ask.scope.as_str()),
        ("contentsearch", r"text key|C:\Work")
    );
    assert_eq!(m.about(), r#""key" in C:\Work"#);
    let rows = serde_json::json!([
        {"name": "a.txt", "path": r"C:\Work\a.txt", "offset": "0x00012345"},
    ]);
    m.finish(
        &ask,
        files_page(
            "contentsearch",
            r"text key|C:\Work",
            rows,
            difiro::live::disk::content::SEARCH[0].spec.id,
        ),
        1,
    );
    m.select(Some(0));
    m.show_pane(Pane::Hex);
    assert_eq!(m.file(), Some((r"C:\Work\a.txt".into(), 0x12340)));
}

#[test]
fn a_rule_match_opens_the_bytes_where_it_was_found() {
    let scope = r"C:\Rules|C:\Work";
    let mut m = Model::new(Rights::Administrator);
    m.start_at(&format!("yara:{scope}"));
    let ask = m.next(0).unwrap();
    assert_eq!((ask.category, ask.scope.as_str()), ("yara", scope));
    assert_eq!(m.about(), r"C:\Work, rules from C:\Rules");
    let rows = serde_json::json!([
        {"rule": "Lab", "name": "a.exe", "path": r"C:\Work\a.exe", "rulepath": r"C:\Rules\a.yar",
         "offset": "0x00000215"},
    ]);
    let table = difiro::live::disk::content::SCAN[0].spec.id;
    m.finish(&ask, files_page("yara", scope, rows, table), 1);
    m.select(Some(0));
    m.show_pane(Pane::Hex);
    assert_eq!(m.file(), Some((r"C:\Work\a.exe".into(), 0x210)));
    assert_eq!(m.place_of_files().as_deref(), Some(r"C:\Work\a.exe"));
}

#[test]
fn a_rule_match_in_memory_leads_to_the_process() {
    let scope = r"C:\Rules|4120:133000000000000000";
    let mut m = Model::new(Rights::Administrator);
    m.start_at(&format!("yaramemory:{scope}"));
    let ask = m.next(0).unwrap();
    assert_eq!((ask.category, ask.scope.as_str()), ("yaramemory", scope));
    assert_eq!(m.about(), r"Process 4120, rules from C:\Rules");
    let rows = serde_json::json!([
        {"process": "lab.exe", "pid": 4120, "rule": "Lab", "matches": 1, "rulepath": r"C:\Rules\a.yar",
         "address": "0x0000000000010120"},
    ]);
    let table = difiro::live::memyara::SCAN[0].spec.id;
    m.finish(&ask, files_page("yaramemory", scope, rows, table), 1);
    m.select(Some(0));
    assert_eq!(m.file(), None);
    let ways = m.related();
    assert!(ways.iter().any(|w| w.0 == "Go to process" && w.3 == "4120"));

    m.start_at(r"yaramemory:C:\Rules|all");
    assert_eq!(m.about(), r"Every process, rules from C:\Rules");
}

#[test]
fn text_in_memory_belongs_to_one_process() {
    let mut m = Model::new(Rights::Administrator);
    m.start_at("memorytext:text lab word|4120:133000000000000000");
    let ask = m.next(0).unwrap();
    assert_eq!(ask.category, "memorytext");
    assert_eq!(m.about(), "\"lab word\" in process 4120");
    m.start_at("memorytext:all 10|4120");
    assert_eq!(m.about(), "Process 4120, every text from 10 characters");
}

#[test]
fn rows_of_one_place_never_stand_under_another() {
    let refused = |m: &mut Model, at: u64| {
        let ask = m.next(at).unwrap();
        let read = Read {
            page: Some(Err("Refused".into())),
            also: None,
        };
        m.finish(&ask, read, at + 1);
        assert_eq!(m.notice().text(), "Read failed. Refused.");
        assert_eq!(m.empty_text(), "Read failed.");
    };
    let mut m = Model::new(Rights::Administrator);
    let one = "text lab|4120:133000000000000000";
    m.start_at(&format!("memorytext:{one}"));
    let ask = m.next(0).unwrap();
    let rows = serde_json::json!([{"address": "0x0000000000010120", "text": "lab"}]);
    let table = difiro::live::memtext::TABS[0].spec.id;
    m.finish(&ask, files_page("memorytext", one, rows, table), 1);
    assert_eq!(names(&m).len(), 1);
    m.start_at("memorytext:text lab|948:133000000000000000");
    assert!(m.shelf().unwrap().grid().is_none());
    assert_eq!(m.empty_text(), "Reading…");
    refused(&mut m, 2);

    let folder = |name: &str| serde_json::json!([{"name": name, "path": format!(r"C:\Lab\{name}"), "folder": true}]);
    m.start_at(r"files:C:\Lab");
    let ask = m.next(10).unwrap();
    m.finish(
        &ask,
        files_page("files", r"C:\Lab", folder("Closed"), "files"),
        11,
    );
    m.start_at(r"files:C:\Lab\Closed");
    assert_eq!(
        names(&m),
        ["Closed"],
        "a folder opens without a blank table"
    );
    refused(&mut m, 12);
    assert!(m.shelf().unwrap().grid().is_none());
    m.step(true);
    let ask = m.next(14).unwrap();
    m.finish(
        &ask,
        files_page("files", r"C:\Lab", folder("Closed"), "files"),
        15,
    );
    assert_eq!(names(&m), ["Closed"]);
}

#[test]
fn an_older_version_of_a_rule_set_can_be_put_in_use() {
    let scope = r"D:\Rule sets";
    let mut m = Model::new(Rights::Administrator);
    m.start_at(&format!("rulesets:{scope}"));
    let ask = m.next(0).unwrap();
    assert_eq!((ask.category, ask.scope.as_str()), ("rulesets", scope));
    let rows = serde_json::json!([
        {"id": "lab", "title": "Lab", "version": "1", "used": false, "folder": r"D:\Rule sets\lab\1"},
        {"id": "lab", "title": "Lab", "version": "2", "used": true, "folder": r"D:\Rule sets\lab\2"},
    ]);
    let table = difiro::live::disk::content::SETS[1].spec.id;
    m.finish(&ask, files_page("rulesets", scope, rows, table), 1);
    m.turn(1);
    assert_eq!(m.rule_set(), None);
    m.select(Some(0));
    let set = m.rule_set().unwrap();
    assert_eq!((set.version.as_str(), set.other), ("1", true));
    assert_eq!(set.folder.as_deref(), Some(r"D:\Rule sets\lab\1"));
    m.select(Some(1));
    assert!(!m.rule_set().unwrap().other);
    assert_eq!(m.file(), None);
    // After a new version was added, the same folder is read again.
    assert!(m.next(2).is_none());
    m.start_at(&format!("rulesets:{scope}"));
    let again = m.next(3).unwrap();
    assert_eq!(
        (again.category, again.scope.as_str(), again.only_also),
        ("rulesets", scope, false)
    );
}

#[test]
fn a_deleted_record_or_bin_item_can_be_saved_and_metadata_alone_cannot() {
    let report = serde_json::json!({
        "schema": "test/1", "unread": [], "notes": [],
        "tables": {
            "recycle": [
                {"sid": "S-1-5-21-1", "item": "AAAAAA.txt", "content": "$RAAAAAA.txt",
                 "path": r"C:\Work\a.txt"},
                {"sid": "S-1-5-21-1", "item": "BBBBBB.txt", "content": "$RBBBBBB.txt",
                 "path": null},
                {"sid": "S-1-5-21-1", "item": "CCCCCC.txt", "metadata": "$ICCCCCC.txt",
                 "path": r"C:\Work\c.txt"},
            ],
            "fragments": [{"entry": 12345, "sequence": 3, "name": "gone.txt", "offset": 0}],
            "extents": [],
        },
    });
    let read = || {
        let source = Source::Live {
            read_utc: String::new(),
        };
        let page = difiro::live::page::find("deleted").unwrap();
        Read {
            page: Some(Ok(page.grids(&report, "D:", &source))),
            also: None,
        }
    };
    let mut m = Model::new(Rights::Administrator);
    m.start_at("deleted:D:");
    assert_eq!(m.of_a_drive(), Some("deleted"));
    assert!(m.about().ends_with(", drive D:"));
    let ask = m.next(0).unwrap();
    assert_eq!(ask.scope, "D:");
    m.finish(&ask, read(), 1);
    let item = |m: &mut Model, row| {
        m.select(Some(row));
        m.deleted()
    };
    let bin = |content: &str, name: &str| {
        Some(Deleted::Item {
            scope: "D:".into(),
            sid: "S-1-5-21-1".into(),
            content: content.into(),
            name: name.into(),
        })
    };
    let all: Vec<_> = (0..3).map(|row| item(&mut m, row)).collect();
    assert_eq!(all.iter().filter(|i| i.is_none()).count(), 1);
    assert!(all.contains(&bin("$RAAAAAA.txt", "a.txt")));
    assert!(all.contains(&bin("$RBBBBBB.txt", "$RBBBBBB.txt")));

    m.turn(1);
    assert_eq!(
        item(&mut m, 0),
        Some(Deleted::Record {
            scope: "D:".into(),
            entry: (12345, 3),
            name: "gone.txt".into(),
        })
    );
    m.select(None);
    assert_eq!(m.deleted(), None);
}

#[test]
fn a_file_found_by_its_signature_can_be_saved() {
    let scope = r"C:\Sets\own.json|D:|free|4096";
    let read = || {
        let row = |offset: u64, saving: &str| {
            serde_json::json!({"offset": offset, "title": "PNG image", "extension": "png",
                "size": 64, "end": "Exact", "clusters": "Free", "structure": "Consistent",
                "sha256": "ab", "saving": saving, "signature": "difiro-common/png",
                "sector": 0, "area": "D:"})
        };
        let report = serde_json::json!({"read_utc": "2026-12-27T10:00:00Z", "tables":
            {"carved": [row(1_234_944, "Can be saved"), row(1_239_040, "Withheld")]}});
        let source = live(1);
        let page = difiro::live::page::find("carved").unwrap();
        Read {
            page: Some(Ok(page.grids(&report, "D:", &source))),
            also: None,
        }
    };
    let mut m = Model::new(Rights::Administrator);
    m.start_at(&format!("carved:{scope}"));
    assert_eq!(m.about(), "D:, used clusters left out");
    let place = (r"C:\Sets\own.json".to_owned(), "D:".to_owned());
    assert_eq!(m.place_of_deleted(), place);
    let ask = m.next(0).unwrap();
    assert_eq!((ask.category, ask.scope.as_str()), ("carved", scope));
    m.finish(&ask, read(), 1);
    m.select(Some(0));
    assert_eq!(
        m.deleted(),
        Some(Deleted::Carved {
            set: place.0,
            place: place.1,
            offset: 1_234_944,
            signature: "difiro-common/png".into(),
            sha256: Some("ab".into()),
            name: "offset-1234944.png".into(),
        })
    );
    m.select(Some(1));
    assert_eq!(m.deleted(), None);

    m.start_at("carved:|D:|whole|0");
    assert_eq!(m.about(), "D:, used clusters too");
    m.start_at("deleted:E:");
    assert_eq!(m.place_of_deleted(), (String::new(), "E:".into()));
}

#[test]
fn a_reason_is_shown_as_a_sentence() {
    for (text, shown) in [
        ("the folder is gone", "The folder is gone."),
        ("Win32 error 5.", "Win32 error 5."),
        ("bin-one.txt was not read", "bin-one.txt was not read."),
        ("$MFT is damaged", "$MFT is damaged."),
        ("", "."),
    ] {
        assert_eq!(sentence(text), shown);
    }
}

#[test]
fn the_message_keeps_whole_sentences() {
    let parts = ["One is short.", "Two is longer than one."].map(String::from);
    let message = Message {
        tone: Tone::Limits,
        parts: parts.to_vec(),
    };
    let wide = |text: &str| text.chars().count() as i32;
    let fitted = |room| message.fitted(room, 8, wide);
    let all = "One is short.   Two is longer than one.";
    assert_eq!(fitted(39), (all.into(), false));
    assert_eq!(fitted(38), ("One is short.".into(), true));
    assert_eq!(fitted(21), ("One is short.".into(), true));
    assert_eq!(fitted(20), ("One is shor\u{2026}".into(), true));
    assert_eq!(fitted(12), ("One\u{2026}".into(), true));
    assert_eq!(fitted(0), ("\u{2026}".into(), true));
}

#[test]
fn scans_require_a_target_in_live_view() {
    let mut m = Model::new(Rights::Standard);
    for id in [
        "handlesearch",
        "memorycheck",
        "yaramemory",
        "filemeta",
        "contentsearch",
        "yara",
        "carved",
    ] {
        m.go(Place::Category(id));
        assert!(m.needs_target() && !m.can_save(), "{id}");
        assert!(m.next(1).is_none());
        assert!(m.empty_text().starts_with("Select "));
    }
    m.start_at("memorycheck:all");
    assert_eq!(m.next(2).unwrap().scope, "all");
}

#[test]
fn session_opens_every_group_even_when_it_has_no_entries() {
    let mut m = opened();
    m.toggle("File system", Some(true));
    m.open_session("Synthetic".into(), vec![("system", Vec::new())], None);
    assert!(m.closed.is_empty());
    assert_eq!(m.lines().len(), CATEGORIES.len() + category::GROUPS.len());
    m.open_live();
    assert!(m.closed.is_empty());
}
