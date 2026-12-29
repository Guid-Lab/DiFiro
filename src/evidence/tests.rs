use super::*;
use serde_json::json;

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("difiro-evidence-{name}-{}", std::process::id()));
        fs::remove_dir_all(&path).ok();
        Self(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

fn setup(folder: &Folder, categories: &[&str]) -> Setup {
    Setup {
        case_id: "LAB-042".into(),
        operator: "operator-01".into(),
        profile: "custom".into(),
        categories: categories.iter().map(|c| (*c).to_owned()).collect(),
        scopes: BTreeMap::new(),
        folder: folder.0.join("DiFiro"),
        originals: false,
    }
}

fn nothing(_: &str) -> originals::Listing {
    originals::Listing::default()
}

/// A reading made for the test: two rows of "system", nothing else.
fn reading(id: &str) -> Result<Value> {
    if id == "accounts" {
        return Err(Error::Invalid("Access is denied.".into()));
    }
    let mut tables = serde_json::Map::new();
    let id = crate::live::page::split(id).0;
    let page = crate::live::page::find(id).expect(id);
    for tab in page.tabs {
        let name = tab.spec.rows.trim_start_matches("/tables/");
        let mut row = json!({});
        for field in tab.spec.fields {
            let key = field.at.trim_start_matches('/').split('/').next().unwrap();
            row[key] = json!("<b>value</b>");
        }
        tables.insert(name.into(), json!([row]));
    }
    let unread = match id {
        "time" => json!([{"table": "properties", "source": "Time service", "error": "Stopped"}]),
        _ => json!([]),
    };
    Ok(json!({
        "schema": format!("difiro.live-{id}/1"),
        "evidence": false,
        "read_started_utc": "2026-12-23 14:32:04 UTC",
        "read_finished_utc": "2026-12-23 14:32:05 UTC",
        "state": if id == "time" { "partial" } else { "ok" },
        "tables": tables,
        "unread": unread,
        "notes": [],
    }))
}

fn run(setup: &Setup, stop: &AtomicBool, seen: &mut Vec<Step>) -> Result<Outcome> {
    collect_with(setup, stop, &mut |s| seen.push(s), &reading, &nothing)
}

#[test]
fn every_profile_names_known_categories_and_grows() {
    let all = profiles().unwrap();
    let ids: Vec<_> = all.iter().map(|p| &*p.id).collect();
    assert_eq!(ids, ["quick", "incident", "full"]);
    assert_eq!(all.iter().find(|p| p.default).unwrap().id, "incident");
    for pair in all.windows(2) {
        assert!(
            pair[0]
                .categories
                .iter()
                .all(|c| pair[1].categories.contains(c))
        );
        // Selecting the wider profile ticks more boxes in the window.
        let ready = |p: &Profile| {
            p.categories
                .iter()
                .filter(|c| category::readable(c))
                .count()
        };
        assert!(ready(&pair[0]) < ready(&pair[1]));
    }
    let rules = rules().unwrap();
    for id in rules
        .administrator
        .iter()
        .chain(&rules.more_as_administrator)
    {
        assert!(category::find(id).is_some(), "{id}");
        assert!(all[2].categories.contains(&&**id), "{id}");
    }
}

#[test]
fn a_person_has_nothing_to_fill_in() {
    let s = Setup::suggested().unwrap();
    assert_eq!(s.problem(), None, "{s:?}");
    assert!(s.categories.iter().any(|c| c == "processes"));
    assert!(s.folder.ends_with("DiFiro"));
}

#[test]
fn a_session_holds_every_state_and_passes_its_check() {
    let folder = Folder::new("states");
    let mut seen = Vec::new();
    let go = AtomicBool::new(false);
    let done = run(
        &setup(&folder, &["system", "time", "accounts"]),
        &go,
        &mut seen,
    )
    .unwrap();
    assert_eq!(done.state, "partial");
    let states: Vec<_> = done.index.items.iter().map(|i| i.state).collect();
    assert_eq!(states, [State::Collected, State::Partial, State::Failed]);
    assert_eq!(done.index.items[1].detail, "1 source could not be read");
    assert_eq!(done.index.items[2].detail, "Access is denied.");
    assert!(!done.index.stopped);
    assert_eq!(
        seen.iter().filter(|s| matches!(s, Step::Done(_))).count(),
        3
    );
    let at = seen.iter().position(|s| matches!(s, Step::Saving)).unwrap();
    assert!(matches!(seen[at - 1], Step::Done(_)));
    assert_eq!(
        seen[at + 1..],
        (0..=5).map(|i| Step::Verifying(i, 5)).collect::<Vec<_>>()
    );
    let session = review(&done.folder, &done.manifest_sha256.to_uppercase()).unwrap();
    assert_eq!(session.pages.len(), 2);
    let grid = session.grid("system/volumes").unwrap();
    assert_eq!(grid.rows.len(), 1);
    assert!(grid.source.caption().contains("Case LAB-042"));
    assert!(session.grid("accounts").is_none());
    let (sum, file) = saved_checksum(&done.folder).unwrap();
    assert_eq!(
        (sum, file),
        (done.manifest_sha256.clone(), done.checksum_file.clone())
    );
    assert!(is_session(&done.folder));
    let html = fs::read_to_string(done.folder.join(REPORT)).unwrap();
    assert!(html.contains("&lt;b&gt;value") && !html.contains("<b>"));
    assert!(html.contains("Access is denied.") && html.contains("LAB-042"));
}

#[test]
fn any_change_of_a_session_is_refused() {
    let folder = Folder::new("changes");
    let go = AtomicBool::new(false);
    let set = setup(&folder, &["system", "time"]);
    let done = run(&set, &go, &mut Vec::new()).unwrap();
    let anchor = &done.manifest_sha256;
    let refused = |what: &str| {
        let e = review(&done.folder, anchor).unwrap_err().to_string();
        assert!(e.contains(what), "{what}: {e}");
    };
    review(&done.folder, anchor).unwrap();
    let extra = done.folder.join("reports/extra.txt");
    fs::write(&extra, b"x").unwrap();
    refused("reports/extra.txt is not part of the collection");
    fs::remove_file(&extra).unwrap();
    for name in ["reports/system.json", REPORT, SESSION, PROFILE_FILE] {
        let path = done.folder.join(name);
        let data = fs::read(&path).unwrap();
        let mut changed = data.clone();
        *changed.last_mut().unwrap() ^= 1;
        fs::write(&path, &changed).unwrap();
        refused(&format!("{name} was changed"));
        fs::remove_file(&path).unwrap();
        refused(&format!("{name} could not be read"));
        fs::write(&path, &data).unwrap();
    }
    review(&done.folder, anchor).unwrap();
    let index = done.folder.join(INDEX);
    let data = fs::read(&index).unwrap();
    fs::write(&index, [&data[..], b" "].concat()).unwrap();
    refused("The checksum does not match");
    fs::write(&index, data).unwrap();
    assert!(review(&done.folder, "abc").is_err());
}

#[test]
fn a_stop_keeps_the_part_that_was_read() {
    let folder = Folder::new("stop");
    let stop = AtomicBool::new(false);
    let set = setup(&folder, &["system", "time", "accounts"]);
    let done = collect_with(
        &set,
        &stop,
        &mut |s| {
            if matches!(s, Step::Done(_)) {
                stop.store(true, Ordering::Relaxed);
            }
        },
        &reading,
        &nothing,
    )
    .unwrap();
    let states: Vec<_> = done.index.items.iter().map(|i| i.state).collect();
    assert_eq!(
        states,
        [State::Collected, State::NotCollected, State::NotCollected]
    );
    assert!(done.index.stopped);
    let session = review(&done.folder, &done.manifest_sha256).unwrap();
    assert_eq!(session.pages.len(), 1);
}

#[test]
fn a_second_collection_never_touches_the_first() {
    let folder = Folder::new("second");
    let go = AtomicBool::new(false);
    let set = setup(&folder, &["system"]);
    let first = run(&set, &go, &mut Vec::new()).unwrap();
    let second = run(&set, &go, &mut Vec::new()).unwrap();
    assert_ne!(first.folder, second.folder);
    review(&first.folder, &first.manifest_sha256).unwrap();
    review(&second.folder, &second.manifest_sha256).unwrap();
    assert!(review(&first.folder, &second.manifest_sha256).is_err());
}

#[test]
fn an_unusable_setup_is_named_before_anything_is_written() {
    let folder = Folder::new("setup");
    let good = setup(&folder, &["system"]);
    let cases = [
        (
            Setup {
                case_id: " ".into(),
                ..good.clone()
            },
            "Enter a case.",
        ),
        (
            Setup {
                operator: String::new(),
                ..good.clone()
            },
            "Enter an operator.",
        ),
        (
            Setup {
                categories: vec![],
                ..good.clone()
            },
            "Select at least one category.",
        ),
        (
            setup(&folder, &["system", "time", "system"]),
            "A category was selected more than once.",
        ),
        (
            Setup {
                categories: vec!["disk".into()],
                ..good.clone()
            },
            "A selected category cannot be collected.",
        ),
        (
            Setup {
                folder: "DiFiro".into(),
                ..good.clone()
            },
            "Choose a folder with its full path.",
        ),
    ];
    for (setup, why) in cases {
        let e = run(&setup, &AtomicBool::new(false), &mut Vec::new()).unwrap_err();
        assert_eq!(e.to_string(), why);
    }
    assert!(!folder.0.exists());
}

#[test]
fn one_folder_of_a_category_is_named_in_the_session() {
    let folder = Folder::new("scope");
    let mut set = setup(&folder, &["system", "files"]);
    set.scopes.insert("mail".into(), "x".into());
    assert!(set.problem().unwrap().contains("not selected"));
    set.scopes = BTreeMap::from([("system".into(), "x".into())]);
    assert!(set.problem().unwrap().contains("limited to a place"));
    set.scopes = BTreeMap::from([("files".into(), r"C:\Users\<Jan>".into())]);
    let asked = std::cell::RefCell::new(Vec::new());
    let read = |id: &str| {
        asked.borrow_mut().push(id.to_owned());
        reading(id)
    };
    let done = collect_with(&set, &AtomicBool::new(false), &mut |_| (), &read, &nothing).unwrap();
    assert_eq!(*asked.borrow(), ["system", r"files:C:\Users\<Jan>"]);
    assert!(done.folder.join("reports/files.json").is_file());
    let session = review(&done.folder, &done.manifest_sha256).unwrap();
    assert_eq!(session.start.scopes, set.scopes);
    assert_eq!(session.grid("files").unwrap().scope, r"C:\Users\<Jan>");
    assert_eq!(session.grid("system").unwrap().scope, "");
    let html = fs::read_to_string(done.folder.join(REPORT)).unwrap();
    assert!(html.contains(r"Read only: C:\Users\&lt;Jan&gt;"));
}

#[test]
fn custom_selection_covers_live_sources_outside_the_profiles() {
    let choices = categories().collect::<Vec<_>>();
    let rules = profiles().unwrap();
    let extra: Vec<_> = choices
        .iter()
        .copied()
        .filter(|id| !rules.iter().any(|p| p.categories.contains(id)))
        .collect();
    assert_eq!(extra, ["handlesearch", "contentsearch"]);
    let folder = Folder::new("extra");
    let mut s = setup(&folder, &extra);
    assert!(s.problem().is_some());
    s.scopes.insert("handlesearch".into(), "Lab".into());
    s.scopes
        .insert("contentsearch".into(), r"text lab|C:\Lab".into());
    let result = run(&s, &AtomicBool::new(false), &mut Vec::new()).unwrap();
    let saved = review(&result.folder, &result.manifest_sha256).unwrap();
    for id in extra {
        assert!(saved.grid(id).is_some());
    }
    s.categories = vec!["event".into()];
    assert!(s.problem().is_some());
}

#[test]
fn texts_of_the_memory_are_never_collected() {
    assert!(!categories().any(|id| id == "memorytext"));
    let folder = Folder::new("memory-texts");
    let mut set = setup(&folder, &["system", "memorytext"]);
    set.scopes
        .insert("memorytext".into(), "text lab word|4120".into());
    assert!(set.problem().unwrap().contains("never saved"));
    let read = |id: &str| panic!("{id} was read");
    assert!(collect_with(&set, &AtomicBool::new(false), &mut |_| (), &read, &nothing).is_err());
    assert!(!set.folder.exists());
}

#[test]
fn profile_snapshot_is_mandatory_only_for_the_new_format() {
    let folder = Folder::new("profile-schema");
    let done = run(
        &setup(&folder, &["system"]),
        &AtomicBool::new(false),
        &mut Vec::new(),
    )
    .unwrap();
    let dir = &done.folder;
    let snapshot = dir.join(PROFILE_FILE);
    assert_eq!(fs::read(&snapshot).unwrap(), RULES.as_bytes());
    assert!(
        fs::read_to_string(dir.join(REPORT))
            .unwrap()
            .contains(PROFILE_FILE)
    );
    let write_index = |index: &Index| {
        let data = serde_json::to_vec(index).unwrap();
        fs::write(dir.join(INDEX), &data).unwrap();
        hash(&data)
    };
    let mut index = done.index;
    index.files.pop().unwrap();
    fs::remove_file(&snapshot).unwrap();
    assert!(review(dir, &write_index(&index)).is_err());
    index.schema = LEGACY_SCHEMA.into();
    let anchor = write_index(&index);
    assert!(is_session(dir));
    assert!(review(dir, &anchor).unwrap().grid("system").is_some());
    fs::write(snapshot, RULES).unwrap();
    assert!(review(dir, &anchor).is_err());
}

#[test]
fn profile_snapshot_is_checked_against_the_start_not_the_current_build() {
    let folder = Folder::new("profile-reference");
    let done = run(
        &setup(&folder, &["system"]),
        &AtomicBool::new(false),
        &mut Vec::new(),
    )
    .unwrap();
    let dir = &done.folder;
    let mut index = done.index;
    let mut start: Start = serde_json::from_slice(&fs::read(dir.join(SESSION)).unwrap()).unwrap();
    let mut rules: Value = serde_json::from_str(RULES).unwrap();
    rules["revision"] = json!(start.profile_revision + 1);
    let data = serde_json::to_vec(&rules).unwrap();
    fs::write(dir.join(PROFILE_FILE), &data).unwrap();
    let profile = index.files.last_mut().unwrap();
    assert_eq!(profile.name, PROFILE_FILE);
    profile.bytes = data.len() as u64;
    profile.sha256 = hash(&data);
    let verify = |start: &Start, index: &mut Index| {
        let bytes = serde_json::to_vec(start).unwrap();
        fs::write(dir.join(SESSION), &bytes).unwrap();
        index.files[0].sha256 = hash(&bytes);
        index.files[0].bytes = bytes.len() as u64;
        let manifest = serde_json::to_vec(index).unwrap();
        fs::write(dir.join(INDEX), &manifest).unwrap();
        review(dir, &hash(&manifest))
    };
    start.profile_revision += 1;
    assert!(verify(&start, &mut index).is_err());
    start.profile_sha256 = hash(&data);
    assert!(verify(&start, &mut index).is_ok());
    start.planned.push("Unexpected source".into());
    assert!(verify(&start, &mut index).is_err());
    start.planned.clear();
    start.profile_revision -= 1;
    assert!(verify(&start, &mut index).is_err());
}

#[test]
fn triage_records_the_channel_limit_and_refuses_a_wider_request() {
    let folder = Folder::new("triage");
    let mut s = setup(
        &folder,
        &[
            "system",
            "time",
            "processes",
            "connections",
            "services",
            "accounts",
            "domain",
            "autostart",
            "events",
            "prefetch",
        ],
    );
    s.profile = "quick".into();
    let go = AtomicBool::new(false);
    s.scopes.insert("events".into(), "Application".into());
    assert!(run(&s, &go, &mut vec![]).is_err());
    assert!(!s.folder.exists());
    s.scopes.clear();
    let read = |id: &str| {
        if id.starts_with("events") {
            assert_eq!(id, "events:Security + System");
            return reading(id);
        }
        Err(Error::Invalid("Synthetic read failure".into()))
    };
    let done = collect_with(&s, &go, &mut |_| (), &read, &nothing).unwrap();
    let saved = review(&done.folder, &done.manifest_sha256).unwrap();
    assert_eq!(saved.start.scopes["events"], "Security + System");
    assert!(saved.start.planned.is_empty());
    assert!(
        fs::read_to_string(done.folder.join(REPORT))
            .unwrap()
            .contains("Read only: Security + System")
    );
    s.scopes.insert("events".into(), "System".into());
    assert!(apply_profile(rules().unwrap(), &s.profile, &s.categories, &mut s.scopes).is_ok());
    assert_eq!(s.scopes["events"], "System");
    s.categories.pop();
    assert!(apply_profile(rules().unwrap(), &s.profile, &s.categories, &mut s.scopes).is_err());
}

#[test]
fn wider_profiles_show_planned_sources_without_reading_them() {
    let folder = Folder::new("planned");
    for p in profiles().unwrap().into_iter().skip(1) {
        assert_eq!(p.event_scope.as_deref(), Some("Registered channels"));
        assert_eq!(p.categories.len(), if p.default { 30 } else { 44 });
        let mut s = setup(&folder, &p.categories);
        s.profile = p.id;
        let read = |address: &str| {
            let (id, scope) = crate::live::page::split(address);
            assert_ne!(id, "timeline");
            match id {
                "memorycheck" => assert_eq!(scope, "all"),
                "yaramemory" => assert_eq!(scope, "DiFiro rules|all"),
                "yara" => assert!(scope.starts_with("DiFiro rules|Fixed drives: ")),
                "filemeta" => assert!(scope.starts_with("Fixed drives: ")),
                "carved" => assert!(scope.ends_with(":|free|0")),
                _ => {}
            }
            if id.starts_with("events") {
                assert_eq!(address, "events:Registered channels");
                return Ok(
                    json!({"schema":"difiro.live-events/1","state":"ok","tables":{"channels":[{"channel":"Lab","state":"Empty","read":0,"retained":0,"error":""}],"events":[]},"unread":[],"notes":[]}),
                );
            } else {
                assert!(p.categories.contains(&id));
            }
            Ok(
                json!({"schema":format!("difiro.live-{id}/1"),"state":"ok","tables":{},"unread":[],"notes":[]}),
            )
        };
        let done = collect_with(&s, &AtomicBool::new(false), &mut |_| (), &read, &nothing).unwrap();
        assert_eq!(done.state, if p.default { "ok" } else { "partial" });
        assert!(done.index.items.iter().all(|i| i.state == State::Collected));
        let saved = review(&done.folder, &done.manifest_sha256).unwrap();
        assert_eq!(saved.start.scopes["events"], "Registered channels");
        assert_eq!(saved.grid("events/channels").unwrap().entries(), 1);
        let want = match p.default {
            true => vec![],
            false => vec!["RAM (driver required)", "hiberfil.sys", "pagefile.sys"],
        };
        assert_eq!(saved.start.planned, want);
        let html = fs::read_to_string(done.folder.join(REPORT)).unwrap();
        let planned = format!("Planned, not collected: {}", want.join(", "));
        assert_eq!(html.contains(&planned), !want.is_empty());
        assert!(html.contains("Channel inventory"));
        assert!(html.contains("Read only: Registered channels"));
    }
}

#[test]
fn registered_scope_cannot_be_substituted_and_revision_two_stays_readable() {
    let mut previous = rules().unwrap();
    previous.revision = 2;
    for p in &mut previous.profiles[1..] {
        p.event_scope = None;
    }
    previous.profiles[1].planned = vec!["All EVTX channels".into()];
    let profile = profiles().unwrap().remove(1);
    let ids = profile
        .categories
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
    let mut scopes = BTreeMap::new();
    assert_eq!(
        apply_profile(previous, "incident", &ids, &mut scopes).unwrap(),
        ["All EVTX channels"]
    );
    assert!(scopes.is_empty());
    scopes.insert("events".into(), "System".into());
    assert!(apply_profile(rules().unwrap(), "incident", &ids, &mut scopes).is_err());
    let mut altered = rules().unwrap();
    altered.profiles[1].event_scope = None;
    assert!(resolve(altered).is_err());
}

#[test]
fn rehashed_manifest_cannot_hide_or_invent_gaps() {
    let folder = Folder::new("manifest-states");
    let done = run(
        &setup(&folder, &["system", "time", "accounts"]),
        &AtomicBool::new(false),
        &mut Vec::new(),
    )
    .unwrap();
    let verify = |index: &Index| {
        let data = serde_json::to_vec(index).unwrap();
        fs::write(done.folder.join(INDEX), &data).unwrap();
        review(&done.folder, &hash(&data))
    };
    let original = done.index;
    for (target, source) in [(0, 1), (1, 0)] {
        let mut changed = original.clone();
        changed.items[target].state = original.items[source].state;
        changed.items[target]
            .detail
            .clone_from(&original.items[source].detail);
        let error = verify(&changed).unwrap_err().to_string();
        assert!(error.contains("does not match its report"), "{error}");
    }
    let mut changed = original.clone();
    changed.items[1].detail.clear();
    assert!(verify(&changed).is_err());
    let mut changed = original.clone();
    changed.stopped = true;
    assert!(verify(&changed).is_err());
    let mut changed = original.clone();
    changed.items[2].state = State::NotCollected;
    assert!(verify(&changed).is_err());
    assert!(verify(&original).is_ok());
}

#[test]
fn empty_or_duplicate_selection_cannot_pass_as_a_saved_session() {
    let folder = Folder::new("selection");
    let done = run(
        &setup(&folder, &["accounts"]),
        &AtomicBool::new(false),
        &mut Vec::new(),
    )
    .unwrap();
    let dir = &done.folder;
    let mut start: Start = serde_json::from_slice(&fs::read(dir.join(SESSION)).unwrap()).unwrap();
    let mut index = done.index;
    for count in [2, 0] {
        start.categories = vec!["accounts".into(); count];
        index.items = vec![index.items[0].clone(); count];
        let bytes = serde_json::to_vec(&start).unwrap();
        fs::write(dir.join(SESSION), &bytes).unwrap();
        index.files[0].sha256 = hash(&bytes);
        index.files[0].bytes = bytes.len() as u64;
        let manifest = serde_json::to_vec(&index).unwrap();
        fs::write(dir.join(INDEX), &manifest).unwrap();
        let err = review(dir, &hash(&manifest)).unwrap_err();
        assert_eq!(
            err.to_string(),
            selection_problem(&start.categories).unwrap()
        );
    }
}

#[test]
fn the_report_must_belong_to_the_selected_category() {
    let folder = Folder::new("report-kind");
    let done = run(
        &setup(&folder, &["system"]),
        &AtomicBool::new(false),
        &mut Vec::new(),
    )
    .unwrap();
    let mut index = done.index;
    let mut missing = reading("system").unwrap();
    missing.as_object_mut().unwrap().remove("schema");
    let mut unknown = reading("system").unwrap();
    unknown["schema"] = json!("difiro.live-system/999");
    for report in [reading("files").unwrap(), missing, unknown] {
        let data = serde_json::to_vec(&report).unwrap();
        let file = index.items[0].file.as_mut().unwrap();
        fs::write(done.folder.join(&file.name), &data).unwrap();
        file.bytes = data.len() as u64;
        file.sha256 = hash(&data);
        let manifest = serde_json::to_vec(&index).unwrap();
        fs::write(done.folder.join(INDEX), &manifest).unwrap();
        let err = review(&done.folder, &hash(&manifest)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Expected difiro.live-system/1 in reports/system.json"
        );
    }
}

#[test]
fn the_reading_state_must_agree_with_the_unread_sources() {
    let folder = Folder::new("unread");
    let done = run(
        &setup(&folder, &["system"]),
        &AtomicBool::new(false),
        &mut Vec::new(),
    )
    .unwrap();
    let mut index = done.index;
    let gap = json!({"table": "properties", "source": "Lab", "error": "Denied"});
    for (state, unread) in [
        ("ok", None),
        ("ok", Some(json!(null))),
        ("ok", Some(json!(0))),
        ("ok", Some(json!([gap]))),
        ("partial", Some(json!([]))),
        ("partial", Some(json!([null]))),
        (
            "partial",
            Some(json!([{"table": "properties", "source": "Lab"}])),
        ),
        ("unknown", Some(json!([]))),
    ] {
        let mut report = reading("system").unwrap();
        report["state"] = json!(state);
        if let Some(value) = unread {
            report["unread"] = value;
        } else {
            report.as_object_mut().unwrap().remove("unread");
        }
        let data = serde_json::to_vec(&report).unwrap();
        let file = index.items[0].file.as_mut().unwrap();
        fs::write(done.folder.join(&file.name), &data).unwrap();
        file.bytes = data.len() as u64;
        file.sha256 = hash(&data);
        let manifest = serde_json::to_vec(&index).unwrap();
        fs::write(done.folder.join(INDEX), &manifest).unwrap();
        let err = review(&done.folder, &hash(&manifest)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Invalid state or unread sources in reports/system.json"
        );
        assert!(report_status("system", &report).is_err());
    }
    let report = json!({"schema":"difiro.live-services/1", "state":"partial", "unread":2});
    assert_eq!(
        report_status("services", &report).unwrap().0,
        State::Partial
    );
}

#[test]
fn the_row_limit_changes_the_collection_state_only_when_rows_are_omitted() {
    use crate::live::reading::{MAX_ROWS, Reading};

    for count in [MAX_ROWS, MAX_ROWS + 1] {
        let mut reading = Reading::new("files");
        reading.table("files", vec![json!({}); count]);
        let report = reading.finish().unwrap();
        assert_eq!(
            report["tables"]["files"].as_array().unwrap().len(),
            MAX_ROWS
        );
        let (state, detail) = report_status("files", &report).unwrap();
        if count == MAX_ROWS {
            assert_eq!(state, State::Collected);
            assert!(detail.is_empty());
        } else {
            assert_eq!(state, State::Partial);
            assert_eq!(detail, "Row limit reached");
            assert_eq!(report["unread"][0]["source"], "Row limit");
            assert_eq!(report["unread"][0]["table"], "files");
        }
    }
}

#[test]
fn the_table_limit_is_visible_in_the_session_and_cannot_be_hidden_in_the_manifest() {
    let folder = Folder::new("row-limit");
    let done = collect_with(
        &setup(&folder, &["system"]),
        &AtomicBool::new(false),
        &mut |_| (),
        &|_| {
            let mut r = crate::live::reading::Reading::new("system");
            r.row_limit("properties", "First 1 of 2 rows are shown.");
            r.table("properties", vec![json!({"name":"Lab"})]);
            r.unread("volumes", "Lab", "Denied");
            r.table("volumes", vec![]);
            r.table("hotfixes", vec![]);
            r.finish()
        },
        &nothing,
    )
    .unwrap();
    assert_eq!(done.state, "partial");
    let session = review(&done.folder, &done.manifest_sha256).unwrap();
    assert_eq!(session.grid("system").unwrap().state(), "partial");
    let html = fs::read_to_string(done.folder.join(REPORT)).unwrap();
    assert!(html.contains("Row limit (First 1 of 2 rows are shown.)"));
    let mut index = done.index;
    assert_eq!(
        index.items[0].detail,
        "Row limit reached. 1 source could not be read"
    );
    index.items[0].detail = "1 source could not be read".into();
    let data = serde_json::to_vec(&index).unwrap();
    fs::write(done.folder.join(INDEX), &data).unwrap();
    let error = review(&done.folder, &hash(&data)).unwrap_err();
    assert!(error.to_string().contains("does not match its report"));
}

#[test]
fn event_limit_is_distinct_from_unread_logs_and_legacy_sessions_still_open() {
    let notice = "Only the newest 50000 events were retained across the selected logs";
    for (legacy, denied, expected) in [
        (true, false, "1 source could not be read"),
        (true, true, "2 sources could not be read"),
        (false, false, "Row limit reached"),
        (false, true, "Row limit reached. 1 source could not be read"),
    ] {
        let folder = Folder::new("event-overflow");
        let done = collect_with(
            &setup(&folder, &["events"]),
            &AtomicBool::new(false),
            &mut |_| (),
            &|_| {
                let mut r = crate::live::reading::Reading::new("events");
                if denied {
                    r.unread("events", "Security", "access denied");
                }
                if legacy {
                    r.unread("events", "Remaining events", notice);
                } else {
                    r.row_limit("events", notice);
                }
                r.table("events", vec![json!({"log":"System","record":1})]);
                r.finish()
            },
            &nothing,
        )
        .unwrap();
        assert_eq!(done.state, "partial");
        assert_eq!(done.index.items[0].detail, expected);
        let saved = review(&done.folder, &done.manifest_sha256).unwrap();
        assert_eq!(saved.grid("events").unwrap().state(), "partial");
        let html = fs::read_to_string(done.folder.join(REPORT)).unwrap();
        assert!(html.contains(&format!("<td>{expected}<td>")));
        let source = if legacy {
            "Remaining events"
        } else {
            "Row limit"
        };
        assert!(html.contains(&format!("{source} ({notice})")));
        assert_eq!(html.contains("Security (access denied)"), denied);
    }
}

/// Collects two event logs of the test and a file that is missing.
fn with_originals(folder: &Folder) -> (Setup, Outcome) {
    let mut set = setup(folder, &["system", "events"]);
    set.originals = true;
    fs::create_dir_all(&folder.0).unwrap();
    let list = |address: &str| {
        let mut out = originals::Listing::default();
        if address.starts_with("events") {
            for name in ["Security", "System", "Missing"] {
                let path = folder.0.join(name);
                if name != "Missing" {
                    fs::write(&path, format!("<b>{name}</b>")).unwrap();
                }
                out.files.push(originals::Wanted {
                    source: format!(r"C:\Windows\System32\winevt\Logs\{name}.evtx"),
                    path,
                    hidden: false,
                });
            }
        }
        out
    };
    let read = |id: &str| {
        if id.starts_with("events") {
            let log = crate::live::file::read(&folder.0.join("Security"), 100).unwrap();
            assert_eq!(log, b"<b>Security</b>");
        }
        reading(id)
    };
    let done = collect_with(&set, &AtomicBool::new(false), &mut |_| (), &read, &list).unwrap();
    (set, done)
}

fn anchor(dir: &Path, index: &Index) -> String {
    let data = serde_json::to_vec(index).unwrap();
    fs::write(dir.join(INDEX), &data).unwrap();
    hash(&data)
}

#[test]
fn originals_are_part_of_the_session_and_of_its_check() {
    let folder = Folder::new("originals");
    let (_, done) = with_originals(&folder);
    assert_eq!(done.state, "partial");
    let dir = &done.folder;
    let session = review(dir, &done.manifest_sha256).unwrap();
    assert!(session.start.originals);
    assert!(!session.index.whole(&session.start));
    let all = &session.index.originals;
    assert_eq!(all.len(), 3);
    let state: Vec<_> = all.iter().map(|o| (o.state, o.table)).collect();
    use State::{Collected, Failed};
    assert_eq!(
        state,
        [(Collected, true), (Collected, false), (Failed, false)]
    );
    let html = fs::read_to_string(dir.join(REPORT)).unwrap();
    assert!(html.contains("Original files"));
    assert!(html.contains("They can hold passwords"));
    assert!(html.contains(r"winevt\Logs\Missing.evtx"));
    assert!(html.contains(&all[0].file.as_ref().unwrap().sha256));

    let saved = dir.join(&all[0].file.as_ref().unwrap().name);
    let good = fs::read(&saved).unwrap();
    let why = |anchor: &str| review(dir, anchor).unwrap_err().to_string();
    let sha = &done.manifest_sha256;
    // The copy is read-only, a file put in its place has no such attribute.
    fs::rename(&saved, dir.join("../good")).unwrap();
    fs::write(&saved, b"<b>Securitx</b>").unwrap();
    assert!(why(sha).contains("was changed after the collection"));
    fs::remove_file(&saved).unwrap();
    assert!(why(sha).contains("could not be read"));
    fs::write(&saved, &good).unwrap();
    assert!(review(dir, sha).is_ok());
    let extra = saved.with_file_name("Extra.evtx");
    fs::write(&extra, b"").unwrap();
    assert!(why(sha).contains("is not part of the collection"));
    fs::remove_file(&extra).unwrap();
    let extra = dir.join("originals/D");
    fs::create_dir(&extra).unwrap();
    assert!(review(dir, sha).is_err());
    fs::remove_dir(&extra).unwrap();

    let manifest = fs::read(dir.join(INDEX)).unwrap();
    // A manifest with a new checksum is still tested for its sense.
    let refused = |change: &dyn Fn(&mut Index)| {
        let mut index: Index = serde_json::from_value(json!(done.index)).unwrap();
        change(&mut index);
        assert!(review(dir, &anchor(dir, &index)).is_err());
    };
    refused(&|i| i.schema = REPORTS_SCHEMA.into());
    refused(&|i| drop(i.originals.remove(0)));
    refused(&|i| i.originals[2].state = Collected);
    refused(&|i| i.originals[0].source = r"C:\Windows\System32\config\SAM".into());
    refused(&|i| i.originals[0].category = "lnk".into());
    refused(&|i| i.originals[1] = i.originals[0].clone());
    refused(&|i| i.originals[0].file.as_mut().unwrap().name = "../Security".into());
    fs::write(dir.join(INDEX), &manifest).unwrap();
    assert!(review(dir, sha).is_ok());
}

#[test]
fn sessions_without_originals_open_in_both_formats() {
    let folder = Folder::new("originals-off");
    let set = setup(&folder, &["system"]);
    let read = |id: &str| reading(id);
    let list = |id: &str| panic!("{id} was listed");
    let done = collect_with(&set, &AtomicBool::new(false), &mut |_| (), &read, &list).unwrap();
    let dir = &done.folder;
    assert!(!dir.join(originals::FOLDER).exists());
    let start = fs::read_to_string(dir.join(SESSION)).unwrap();
    assert!(!start.contains("originals"));
    let session = review(dir, &done.manifest_sha256).unwrap();
    assert!(session.index.whole(&session.start));
    let mut index = done.index;
    index.schema = REPORTS_SCHEMA.into();
    assert!(review(dir, &anchor(dir, &index)).is_ok());
    assert!(is_session(dir));
}

#[test]
fn custom_scopes_survive_and_missing_scopes_are_refused_since_revision_seven() {
    let ids = vec![
        "yara".to_owned(),
        "filemeta".to_owned(),
        "carved".to_owned(),
    ];
    let mut scopes = BTreeMap::from([("yara".into(), r"DiFiro rules|D:\Lab".into())]);
    scan_defaults(&ids, &mut scopes).unwrap();
    assert_eq!(scopes["yara"], r"DiFiro rules|D:\Lab");
    assert!(apply_profile(rules().unwrap(), "custom", &ids, &mut scopes).is_ok());
    scopes.remove("filemeta");
    assert!(apply_profile(rules().unwrap(), "custom", &ids, &mut scopes).is_err());
    let mut previous = rules().unwrap();
    previous.revision = 6;
    assert!(apply_profile(previous, "custom", &ids, &mut scopes).is_ok());
}

#[test]
fn saved_timeline_reports_missing_and_modified_inputs() {
    let folder = Folder::new("saved-time");
    let done = run(
        &setup(&folder, &["system"]),
        &AtomicBool::new(false),
        &mut vec![],
    )
    .unwrap();
    let timeline = || {
        session_timeline(&done.folder, &done.index.items)
            .unwrap()
            .to_string()
    };
    let before = timeline();
    assert!(before.contains("was not collected"));
    assert!(!before.contains("Timeline source changed"));
    fs::write(done.folder.join("reports/system.json"), b"{}").unwrap();
    assert!(timeline().contains("Timeline source changed"));
}
