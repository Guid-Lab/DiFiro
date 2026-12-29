use super::*;
use crate::live::volume::DATA;
use crate::live::volume::image::{Image, far, folder, named as entry, near};

struct Place(PathBuf);

impl Place {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("difiro-originals-{name}-{}", std::process::id()));
        fs::remove_dir_all(&path).ok();
        fs::create_dir_all(path.join("session")).unwrap();
        Self(path)
    }

    fn session(&self) -> PathBuf {
        self.0.join("session")
    }

    fn wanted(&self, source: &str, name: &str, data: &[u8]) -> Wanted {
        let path = self.0.join(name);
        fs::write(&path, data).unwrap();
        Wanted {
            source: source.into(),
            path,
            hidden: false,
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).ok();
    }
}

fn of(files: Vec<Wanted>) -> Listing {
    Listing {
        files,
        failed: Vec::new(),
    }
}

fn go() -> AtomicBool {
    AtomicBool::new(false)
}

#[test]
fn a_file_is_copied_with_its_tree_times_and_checksum() {
    let place = Place::new("copy");
    let (dir, go) = (place.session(), go());
    let data: Vec<u8> = (0..3_000_001u32).map(|i| (i % 251) as u8).collect();
    let source = r"C:\Windows\System32\winevt\Logs\Lab%4Operational.evtx";
    let log = place.wanted(source, "log", &data);
    let mut again = log.clone();
    again.source = source.to_uppercase();
    let mut c = Copier::new(&dir, &go);
    let mut seen = Vec::new();
    let mut positions = Vec::new();
    c.take(
        "events",
        of(vec![log, again]),
        &mut |s, at, total, bytes| {
            if bytes {
                positions.push((at, total));
                return;
            }
            assert_eq!((at, total), (0, 1));
            seen.push(s.to_owned())
        },
    );
    assert_eq!(seen, [source]);
    assert_eq!(positions.first(), Some(&(0, data.len())));
    assert_eq!(positions.last(), Some(&(data.len(), data.len())));
    let [one] = &c.all[..] else { panic!() };
    assert_eq!((one.state, &*one.detail), (State::Collected, ""));
    assert_eq!(one.method, Some(Method::File));
    assert!(one.modified_utc.is_some() && one.copied_utc.is_some());
    let file = one.file.as_ref().unwrap();
    assert_eq!(
        file.name,
        "originals/C/Windows/System32/winevt/Logs/Lab%4Operational.evtx"
    );
    let saved = dir.join(&file.name);
    assert!(fs::read(&saved).unwrap() == data);
    assert!(fs::metadata(&saved).unwrap().permissions().readonly());
    assert_eq!(file.bytes, data.len() as u64);
    assert_eq!(file.sha256, crate::hash(&data));
    check(&c.all, true, &["events".into()], false).unwrap();
    sync(&dir, &c.all).unwrap();
}

/// The header of a log of Windows XP.
fn classic(flags: u32) -> Vec<u8> {
    let words = [48, 0x654c_664c, 1, 1, 48, 48, 1, 0, 65536, flags, 0, 48u32];
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

#[test]
fn windows_xp_keeps_its_logs_in_another_folder() {
    let place = Place::new("classic");
    let system = &place.0;
    fs::create_dir(system.join("config")).unwrap();
    for name in [
        "AppEvent.Evt",
        "SecEvent.Evt",
        "SysEvent.Evt",
        "SAM",
        "Other.Evt",
    ] {
        fs::write(system.join("config").join(name), classic(1)).unwrap();
    }
    let names = |scope: &str| {
        let mut out = Listing::default();
        events(&mut out, system, scope);
        assert!(out.failed.is_empty());
        let name = |w: &Wanted| w.path.file_name().unwrap().to_string_lossy().into_owned();
        out.files.iter().map(name).collect::<Vec<_>>().join(" ")
    };
    assert_eq!(names(""), "AppEvent.Evt SecEvent.Evt SysEvent.Evt");
    assert_eq!(names(logs::REGISTERED), names(""));
    assert_eq!(names(logs::TRIAGE), "SecEvent.Evt SysEvent.Evt");
    assert_eq!(names("System"), "SysEvent.Evt");
    assert_eq!(names("Setup"), "");
    // A newer Windows keeps none of them, a file left there is not its log.
    let logs = system.join(r"winevt\Logs");
    fs::create_dir_all(&logs).unwrap();
    fs::write(logs.join("System.evtx"), b"").unwrap();
    assert_eq!(names(""), "System.evtx");
    assert_eq!(names("Security"), "");
}

#[test]
fn a_log_that_was_open_is_told_and_copied_unchanged() {
    use crate::evtx::sample;
    let place = Place::new("open-log");
    let (dir, go) = (place.session(), go());
    let mut open = sample::file();
    open[..sample::file_header(2, 7, 1).len()].copy_from_slice(&sample::file_header(2, 7, 1));
    let logs = [
        ("closed.evtx", sample::file(), ""),
        ("open.EVTX", open.clone(), OPEN_LOG),
        ("open.txt", open.clone(), ""),
        ("OpenEvent.Evt", classic(1), OPEN_LOG),
        ("ClosedEvent.Evt", classic(8), ""),
        ("shortest.evt", classic(1)[..36].to_vec(), ""),
        ("short.evtx", open[..120].to_vec(), ""),
        ("empty.evtx", Vec::new(), ""),
    ];
    let mut c = Copier::new(&dir, &go);
    let wanted = |(name, data, _): &(&str, Vec<u8>, &str)| {
        place.wanted(&format!(r"C:\Logs\{name}"), name, data)
    };
    c.take(
        "events",
        of(logs.iter().map(wanted).collect()),
        &mut |_, _, _, _| (),
    );
    for (one, (name, data, detail)) in c.all.iter().zip(&logs) {
        assert_eq!(
            (one.state, &*one.detail),
            (State::Collected, *detail),
            "{name}"
        );
        let saved = dir.join(&one.file.as_ref().unwrap().name);
        assert!(fs::read(&saved).unwrap() == *data, "{name}");
    }
    let saved = dir.join(&c.all[1].file.as_ref().unwrap().name);
    let read = crate::evtx::report::records(&saved, false).unwrap();
    assert_eq!(read.record_count, 6);
}

#[test]
fn files_with_credentials_are_never_copied() {
    let place = Place::new("secret");
    let (dir, go) = (place.session(), go());
    let mut c = Copier::new(&dir, &go);
    let sources = [
        r"C:\Windows\System32\config\SAM",
        r"C:\Windows\System32\config\sam.LOG1",
        r"C:\Windows\System32\config\SECURITY",
        r"C:\Windows\NTDS\ntds.dit",
        r"C:\Users\Jan\AppData\Local\Google\Chrome\User Data\Default\Login Data",
        r"C:\Users\Jan\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies",
        r"C:\Users\Jan\AppData\Roaming\Mozilla\Firefox\Profiles\x\cookies.sqlite",
        r"C:\Users\Jan\AppData\Roaming\Mozilla\Firefox\Profiles\x\logins.json",
        r"C:\Users\Jan\AppData\Roaming\Mozilla\Firefox\Profiles\x\key4.db",
    ];
    let files = sources.map(|s| place.wanted(s, "file", b"never saved"));
    c.take("browsers", of(files.into()), &mut |_, _, _, _| ());
    assert_eq!(c.all.len(), sources.len());
    for o in &c.all {
        assert_eq!((o.state, &o.file), (State::Failed, &None), "{}", o.source);
        assert!(o.detail.contains(source::WITHHELD), "{}", o.detail);
    }
    assert!(!dir.join(FOLDER).exists());
    // Also not when a manifest claims it.
    for source in sources {
        let mut forged = c.all[0].clone();
        forged.source = source.into();
        forged.state = State::Collected;
        forged.method = Some(Method::File);
        forged.file = Some(File {
            name: name(source).unwrap(),
            bytes: 0,
            sha256: crate::hash(b""),
        });
        assert!(check(&[forged], true, &["browsers".into()], false).is_err());
    }
}

#[test]
fn one_failed_file_does_not_stop_the_others() {
    let place = Place::new("failed");
    let (dir, go) = (place.session(), go());
    let mut c = Copier::new(&dir, &go);
    let gone = Wanted {
        source: r"C:\Lab\gone.pf".into(),
        path: place.0.join("gone"),
        hidden: false,
    };
    let folder = Wanted {
        source: r"C:\Lab\folder.pf".into(),
        path: place.0.clone(),
        hidden: false,
    };
    let good = place.wanted(r"C:\Other\good.pf", "good", b"");
    let mut listing = of(vec![gone, folder, good]);
    listing.failed.push((r"C:\Closed".into(), "denied".into()));
    c.take("prefetch", listing, &mut |_, _, _, _| ());
    let states: Vec<_> = c.all.iter().map(|o| o.state).collect();
    use State::{Collected, Failed};
    assert_eq!(states, [Failed, Failed, Failed, Collected]);
    assert_eq!(c.all[0].detail, "denied");
    assert!(c.all[2].detail.contains("a folder"));
    // No empty folder is left behind for a file without a copy.
    assert!(!dir.join("originals/C/Lab").exists());
    check(&c.all, true, &["prefetch".into()], false).unwrap();
    let sum = total(&c.all);
    assert_eq!((sum.copies, sum.bytes, sum.missing), (1, 0, 3));
}

#[test]
fn a_stop_leaves_no_part_of_a_file() {
    let place = Place::new("stop");
    let (dir, stop) = (place.session(), go());
    let mut c = Copier::new(&dir, &stop);
    let files = ["a.pf", "b.pf", "c.pf"]
        .map(|n| place.wanted(&format!(r"C:\Lab\{n}"), n, &[7; 100]))
        .into();
    c.take("prefetch", of(files), &mut |s, _, _, bytes| {
        if bytes {
            return;
        }
        stop.store(s.ends_with("b.pf"), Ordering::Relaxed)
    });
    let states: Vec<_> = c.all.iter().map(|o| o.state).collect();
    use State::{Collected, NotCollected};
    assert_eq!(states, [Collected, NotCollected, NotCollected]);
    assert_eq!(c.all[1].detail, STOPPED);
    let left = fs::read_dir(dir.join("originals/C/Lab")).unwrap().count();
    assert_eq!(left, 1);
    let categories = ["prefetch".to_owned()];
    check(&c.all, true, &categories, true).unwrap();
    assert!(check(&c.all, true, &categories, false).is_err());
    assert!(check(&c.all, false, &categories, true).is_err());
    assert!(check(&c.all, true, &["lnk".into()], true).is_err());
}

#[test]
fn a_name_that_does_not_fit_gets_a_short_one() {
    let place = Place::new("long");
    let (dir, go) = (place.session(), go());
    let mut c = Copier::new(&dir, &go);
    let long = format!(r"C:\{}\{}\x.lnk", "a".repeat(120), "b".repeat(120));
    let sources = [
        long.as_str(),
        r"\\server\share\y.lnk",
        r"C:\Lab\bad.\z.lnk",
        r"C:\Lab\noend",
    ];
    let file = |i: usize| place.wanted(sources[i], &format!("file{i}"), sources[i].as_bytes());
    let files = [0, 1, 2, 3].map(file);
    c.take("lnk", of(files.into()), &mut |_, _, _, _| ());
    let names: Vec<_> = c
        .all
        .iter()
        .map(|o| &*o.file.as_ref().expect(&o.source).name)
        .collect();
    assert_eq!(
        names,
        [
            "originals/long/00001.lnk",
            "originals/long/00002.lnk",
            "originals/long/00003.lnk",
            "originals/C/Lab/noend"
        ]
    );
    for (o, source) in c.all.iter().zip(sources) {
        let saved = dir.join(&o.file.as_ref().unwrap().name);
        assert_eq!(fs::read(saved).unwrap(), source.as_bytes());
    }
    check(&c.all, true, &["lnk".into()], false).unwrap();
    for bad in [
        "originals/long/../x",
        "originals/long/a/b",
        r"originals/long/a\b",
        "originals/long/",
        "originals/C/Lab/other",
        "report.html",
    ] {
        assert!(!named(r"C:\Lab\noend", bad), "{bad}");
    }
}

#[test]
fn a_table_is_read_from_the_copy() {
    let place = Place::new("table");
    let (dir, go) = (place.session(), go());
    let mut c = Copier::new(&dir, &go);
    let used = place.wanted(r"C:\Lab\used.pf", "used", b"at the time of the copy");
    let other = place.wanted(r"C:\Lab\other.pf", "other", b"other");
    let path = used.path.clone();
    c.take("prefetch", of(vec![used, other]), &mut |_, _, _, _| ());
    fs::write(&path, b"changed later").unwrap();
    let read = |c: &mut Copier| c.read(|| file::read(&path, 1 << 20)).unwrap();
    assert_eq!(read(&mut c), b"at the time of the copy");
    assert_eq!(
        c.all.iter().map(|o| o.table).collect::<Vec<_>>(),
        [true, false]
    );
    // The copies are not used outside of the collection.
    assert_eq!(file::read(&path, 1 << 20).unwrap(), b"changed later");
}

fn volume() -> Image {
    let mut i = Image::blank();
    i.file(
        5,
        3,
        &[
            entry(5, "."),
            folder(&[(2, "$LogFile"), (11, "$Extend"), (22, "held")]),
        ],
    );
    let runs = [(Some(100), 2)];
    i.file(2, 1, &[entry(5, "$LogFile"), far(DATA, "", 0, 2000, &runs)]);
    i.cluster(100, &[3; 2048]);
    i.file(11, 3, &[entry(5, "$Extend"), folder(&[(20, "$UsnJrnl")])]);
    let j = far(DATA, "$J", 0, 65_536 + 1000, &[(None, 64), (Some(110), 1)]);
    i.file(20, 1, &[entry(11, "$UsnJrnl"), j]);
    i.cluster(110, &[4; 1000]);
    i.file(22, 1, &[entry(5, "held"), near(DATA, "", b"inside")]);
    i
}

#[test]
fn files_of_ntfs_are_copied_from_the_volume() {
    let place = Place::new("volume");
    let (dir, go) = (place.session(), go());
    let c = Copier::new(&dir, &go);
    let image = volume();
    let mft = [&image.0[..], &[]].concat();
    let mut v = image.volume();
    let mut copy = |parts: &[&str], name: &str| {
        let path = dir.join(name);
        let (bytes, sha256, method, detail) =
            c.stream(&mut v, parts, &path, &mut |_, _| {}).unwrap();
        let data = fs::read(path).unwrap();
        assert_eq!((data.len() as u64, method), (bytes, Method::Volume));
        assert_eq!(sha256, crate::hash(&data));
        (data, detail)
    };
    let (data, detail) = copy(&["$MFT"], "mft");
    assert_eq!((data.len(), &*detail), (32 * 1024, ""));
    assert!(data.starts_with(b"FILE"));
    let at = mft
        .windows(1024)
        .step_by(1024)
        .position(|w| w == &data[..1024]);
    assert!(at.is_some());
    assert_eq!(copy(&["$LogFile"], "log"), (vec![3; 2000], String::new()));
    assert_eq!(copy(&["held"], "held").0, b"inside");
    let (data, detail) = copy(&["$Extend", "$UsnJrnl:$J"], "j");
    assert!(data == [4; 1000]);
    assert!(detail.contains("starts at byte 65536"), "{detail}");
    let missing = c.stream(
        &mut v,
        &["$Extend", "none"],
        &dir.join("none"),
        &mut |_, _| {},
    );
    assert!(missing.is_err() && !dir.join("none").exists());
}

#[test]
fn every_category_with_originals_is_listed_without_a_panic() {
    assert_eq!(log("Lab/Operational"), "Lab%4Operational.evtx");
    for id in ["system", "accounts", "processes", "credentials", "nothing"] {
        let listing = list(id);
        assert!(
            listing.files.is_empty() && listing.failed.is_empty(),
            "{id}"
        );
    }
    for (id, want) in [
        ("mft:C:", r"C:\$MFT"),
        ("usn:c:", r"C:\$Extend\$UsnJrnl:$J"),
        ("logfile:C:", r"C:\$LogFile"),
    ] {
        let [file] = &list(id).files[..] else {
            panic!("{id}")
        };
        assert!(
            file.hidden && file.source.eq_ignore_ascii_case(want),
            "{file:?}"
        );
        assert!(name(&file.source).is_some());
    }
}

#[test]
fn a_hive_comes_with_its_transaction_logs() {
    let place = Place::new("hive");
    for end in ["", ".LOG1", ".LOG2", ".bak"] {
        fs::write(place.0.join(format!("NTUSER.DAT{end}")), end).unwrap();
    }
    let mut out = Listing::default();
    out.hive(&place.0.join("NTUSER.DAT"));
    let ends: Vec<_> = out
        .files
        .iter()
        .map(|w| w.source.rsplit("NTUSER.DAT").next().unwrap())
        .collect();
    assert_eq!(ends, ["", ".LOG1", ".LOG2"]);
}
