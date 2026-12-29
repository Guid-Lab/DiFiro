use super::collect::{expand, offline, unmeasured, write_profile};
use super::*;
use crate::evtx::sample;
use crate::hive::apps::tests::{K, build, k, sz};
use std::sync::atomic::{AtomicUsize, Ordering};

const A: &str = "S-1-5-21-1-2-3-1001";
const B: &str = "S-1-5-21-1-2-3-1002";
const ONE: &str = "{aaaaaaaa-2222-3333-4444-555555555555}";
const TWO: &str = "{bbbbbbbb-2222-3333-4444-555555555555}";
const SCOPE_TEXT: &str = "difiro.virt-wsl-native-scope/1\t1\nprofiles\nfolder\tC:\\lab\n";
const TIME: u64 = 134_111_111_111_111_111;
static NEXT: AtomicUsize = AtomicUsize::new(0);

fn src(s: &str) -> Source {
    Source {
        tsv: s.into(),
        path: "synthetic".into(),
        sha256: hash(s.as_bytes()),
    }
}
fn id(n: u32) -> String {
    format!("win-ext:{:016x}:{n:032x}", 7)
}
fn disk(n: u32) -> [String; 5] {
    [
        "measured".into(),
        "4096".into(),
        id(1),
        id(n),
        "vhdx".into(),
    ]
}
fn cells(name: &str, flags: &str, base: &str) -> [String; 6] {
    [
        &format!("={name}"),
        flags,
        "=2",
        "=1",
        &format!("={base}"),
        "missing",
    ]
    .map(String::from)
}
type Row = (String, u64, [String; 6]);
fn row(guid: &str, cells: [String; 6]) -> Row {
    (guid.into(), TIME, cells)
}

struct Lab {
    a: Vec<Row>,
    b: Vec<Row>,
    b_reading: [&'static str; 2],
    found: Vec<(String, [String; 5])>,
    rootfs: &'static str,
}
impl Lab {
    /// The same name in two profiles, one import elsewhere, one orphan disk.
    fn new() -> Self {
        Self {
            a: vec![row(
                ONE,
                cells("Lab", "=15", r"C:\Users\a\AppData\Local\wsl\one"),
            )],
            b: vec![row(TWO, cells("lab", "=15", r"\\?\C:\lab\two"))],
            b_reading: ["offline", "hive_file"],
            found: vec![
                (r"C:\lab\orphan\ext4.vhdx".into(), disk(9)),
                (r"C:\lab\two\ext4.vhdx".into(), disk(3)),
            ],
            rootfs: "missing",
        }
    }
    fn pass(&self, i: usize) -> String {
        let measure = |p: &str| match p {
            r"C:\Users\a\AppData\Local\wsl\one\ext4.vhdx" => disk(2),
            r"C:\lab\two\ext4.vhdx" => disk(3),
            _ => unmeasured("missing"),
        };
        let mut out = format!("pass\t{i}\tend\t259\t3\t2\n");
        let folder = |_: &str| self.rootfs.to_string();
        let live = [A, r"=C:\Users\a", "live", "registrations"];
        write_profile(&mut out, live, self.a.clone(), measure, folder);
        let [r, d] = self.b_reading;
        write_profile(
            &mut out,
            [B, r"=C:\Users\b", r, d],
            self.b.clone(),
            measure,
            folder,
        );
        out += &format!("search\t{A}\twsl\tcomplete\t1\nvhdx\t");
        out += r"C:\Users\a\AppData\Local\wsl\one\ext4.vhdx";
        out += &format!("\t{}\n", disk(2).join("\t"));
        out += &format!("search\t{A}\tPackages\tmissing\t0\n");
        out += &format!("search\t{B}\twsl\tmissing\t0\nsearch\t{B}\tPackages\tcomplete\t0\n");
        out += &format!("search\tscope\tC:\\lab\tcomplete\t{}\n", self.found.len());
        for (p, d) in &self.found {
            out += &format!("vhdx\t{p}\t{}\n", d.join("\t"));
        }
        out
    }
    fn json(&self) -> serde_json::Value {
        run(&[self.pass(1), self.pass(2)].concat()).unwrap()
    }
}
fn text(body: &str) -> String {
    format!(
        "{HEADER}\televated\n{VERSION}\t{}\t{}\t{TIME}\t{}\n{body}",
        hash(b"tool"),
        hash(SCOPE_TEXT.as_bytes()),
        TIME + 1
    )
}
fn run(body: &str) -> Result<serde_json::Value> {
    let r = decode(src(&text(body)), src(SCOPE_TEXT))?;
    assert!(!r.summary().contains("SECRET"));
    Ok(serde_json::to_value(r).unwrap())
}

#[test]
fn same_name_other_location_and_orphan_are_separate() {
    let j = Lab::new().json();
    assert_eq!(j["comparison"], "same");
    let d = &j["distributions"];
    assert_eq!(
        (&d[0]["wsl_version"], &d[1]["wsl_version"]),
        (&"wsl2".into(), &"wsl2".into())
    );
    assert_eq!(
        (&d[0]["location"], &d[1]["location"]),
        (&"default".into(), &"other".into())
    );
    assert_eq!(
        j["same_names"][0]["registrations"],
        serde_json::json!([[0, 0], [1, 0]])
    );
    let reasons: Vec<_> = j["disks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| &d["reason"])
        .collect();
    assert_eq!(reasons, ["registered", "unregistered", "registered"]);
    assert_eq!(j["disks"][2]["registration"], serde_json::json!([1, 0]));
    assert_eq!(
        (&j["state"], &j["vm_execution"]),
        (&"incomplete".into(), &"not_established".into())
    );
}

#[test]
fn an_unread_profile_leaves_orphans_open() {
    for (reading, rows) in [
        (["not_read", "error:32"], vec![]),
        (["offline_needs_logs", "hive_file"], Lab::new().b),
    ] {
        let mut lab = Lab::new();
        (lab.b_reading, lab.b) = (reading, rows);
        let j = lab.json();
        assert_eq!(j["comparison"], "partial");
        assert_eq!(j["disks"][1]["reason"], "undetermined");
        assert_eq!(j["distributions"][0]["wsl_version"], "wsl2");
        if let Some(d) = j["distributions"].get(1) {
            assert_eq!(d["basis"], "unstable_reading");
        }
    }
}

#[test]
fn version_needs_the_flag_and_no_conflict() {
    // flags, file system, state, base folder, rootfs -> version, basis
    let gone = r"C:\lab\gone";
    let two = r"C:\lab\two";
    for (flags, fs, state, base, rootfs, want) in [
        ("=7", "=2", "=1", gone, "directory", ["wsl1", "flags"]),
        ("=7", "=2", "=1", gone, "missing", ["wsl1", "flags"]),
        ("=15", "=2", "=1", gone, "missing", ["wsl2", "flags"]),
        (
            "=15",
            "=2",
            "=1",
            gone,
            "directory",
            ["uncertain", "conflicting_files"],
        ),
        (
            "=7",
            "=2",
            "=1",
            two,
            "missing",
            ["uncertain", "conflicting_files"],
        ),
        (
            "missing",
            "=2",
            "=1",
            two,
            "missing",
            ["uncertain", "missing_field"],
        ),
        (
            "=15",
            "wrong_type",
            "=1",
            two,
            "missing",
            ["uncertain", "missing_field"],
        ),
        (
            "=31",
            "=2",
            "=1",
            two,
            "missing",
            ["uncertain", "unknown_value"],
        ),
        (
            "=15",
            "=3",
            "=1",
            two,
            "missing",
            ["uncertain", "unknown_value"],
        ),
        (
            "=15",
            "=2",
            "=3",
            two,
            "missing",
            ["uncertain", "not_installed_state"],
        ),
        (
            "=15",
            "=2",
            "missing",
            two,
            "missing",
            ["uncertain", "not_installed_state"],
        ),
    ] {
        let mut lab = Lab::new();
        lab.rootfs = rootfs;
        let mut c = cells("x", flags, base);
        (c[2], c[3]) = (fs.into(), state.into());
        lab.b = vec![row(TWO, c)];
        let d = &lab.json()["distributions"][1];
        assert_eq!(
            [&d["wsl_version"], &d["basis"]],
            want,
            "{flags} {fs} {state} {rootfs}"
        );
    }
}

#[test]
fn unusable_paths_are_never_opened() {
    let open = |_: &str| -> [String; 5] { panic!("opened") };
    for (base, vhd, want) in [
        (r"=\\server\share\x", "missing", "not_local"),
        (r"=\\?\UNC\server\x", "missing", "not_local"),
        (r"=C:\a\..\b", "missing", "not_local"),
        ("missing", "missing", "unknown_path"),
        (r"=C:\a", r"=..\x.vhdx", "unknown_path"),
        (r"=C:\a", "wrong_type", "unknown_path"),
    ] {
        let mut c = cells("x", "=15", "C:\\a");
        (c[4], c[5]) = (base.into(), vhd.into());
        let mut out = String::new();
        let head = [A, "missing", "live", "registrations"];
        write_profile(&mut out, head, vec![row(ONE, c)], open, |_| {
            panic!("opened")
        });
        assert!(
            out.contains(&format!("\t{want}\t{want}\t-\t-\t-\t-\n")),
            "{out}"
        );
        Profile::read(&mut (1..).zip(out.lines())).unwrap();
    }
}

#[test]
fn a_change_between_passes_is_reported() {
    let (one, mut two) = (Lab::new(), Lab::new());
    two.b[0].1 += 1;
    let j = run(&[one.pass(1), two.pass(2)].concat()).unwrap();
    assert_eq!(j["comparison"], "changed");
    assert_eq!(j["distributions"][1]["basis"], "unstable_reading");
    assert_eq!(j["disks"][1]["reason"], "undetermined");
}

#[test]
fn damaged_inventories_are_refused() {
    let good = [Lab::new().pass(1), Lab::new().pass(2)].concat();
    run(&good).unwrap();
    for (from, to) in [
        ("pass\t2", "pass\t1"),
        ("end\t259", "end\t0"),
        ("=15", "=0x15"),
        ("registrations", "guess"),
        (A, "S-1-5-18"),
        (B, A),
        ("aaaaaaaa-", "bad-"),
        ("\tvhdx\n", "\tpassword\n"),
        ("complete\t2", "complete\t1"),
        ("complete\t2", "missing\t2"),
        ("C:\\lab\\orphan", "\\\\server\\x"),
    ] {
        assert!(good.contains(from), "{from}");
        assert!(run(&good.replacen(from, to, 1)).is_err(), "{from} -> {to}");
    }
    assert!(run(&(good.clone() + "x\n")).is_err());
    for scope in [
        SCOPE_TEXT.replace("profiles\n", ""),
        SCOPE_TEXT.replace("C:\\lab", "\\\\server\\lab"),
        SCOPE_TEXT.to_string() + "folder\tC:\\lab\n",
        SCOPE_TEXT.replace("/1\t1", "/1\t0"),
    ] {
        assert!(parse_scope(&src(&scope)).is_err(), "{scope}");
    }
    let rule = include_str!("../../../../rules/virt/wsl-native.tsv");
    assert_eq!(parse_scope(&src(rule)).unwrap().1.len(), 0);
}

fn hive(vals: Vec<(&'static str, u32, Vec<u8>)>) -> Vec<u8> {
    let entry = K {
        name: ONE,
        kids: vec![],
        vals,
    };
    let mut node = k("Lxss", vec![entry, k("AppxInstallerCache", vec![])]);
    for name in ["CurrentVersion", "Windows", "Microsoft", "Software", "Root"] {
        node = k(name, vec![node]);
    }
    build(node)
}

#[test]
fn a_closed_profile_hive_gives_the_same_rows() {
    let bytes = hive(vec![
        ("DistributionName", 1, sz("lab")),
        ("Flags", 4, 7u32.to_le_bytes().to_vec()),
        ("Version", 4, 2u32.to_le_bytes().to_vec()),
        ("State", 4, 1u32.to_le_bytes().to_vec()),
        ("BasePath", 1, sz(r"C:\old")),
        ("DefaultEnvironment", 7, sz("SECRET")),
    ]);
    let (reading, rows) = offline(&bytes).unwrap();
    assert_eq!((reading, rows.len()), ("offline", 2));
    let mut out = String::new();
    let head = [A, "missing", reading, "hive_file"];
    write_profile(
        &mut out,
        head,
        rows,
        |_| unmeasured("missing"),
        |_| "directory".into(),
    );
    assert!(!out.contains("SECRET"));
    let p = Profile::read(&mut (1..).zip(out.lines())).unwrap();
    assert_eq!((p.other_keys, p.registrations.len()), (1, 1));
    assert_eq!(p.registrations[0].version(), ("wsl1", "flags"));
    assert_eq!(offline(b"regf").unwrap_err(), "hive_header");
}

#[test]
fn profile_folder_variables() {
    let var = |n: &str| (n == "SystemDrive").then(|| "C:".to_string());
    assert_eq!(expand(r"%systemdrive%\Users\a", var), r"C:\Users\a");
    assert_eq!(expand(r"%OTHER%\a", var), r"%OTHER%\a");
    assert_eq!(expand(r"C:\Users\a", var), r"C:\Users\a");
}

#[test]
fn the_page_shows_the_inventory_and_refuses_a_changed_one() {
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = sample::dir(&format!("wsl-native-{n}"));
    let body = text(&[Lab::new().pass(1), Lab::new().pass(2)].concat());
    let list = sample::write(&dir, "a.tsv", body.as_bytes());
    let scope = sample::write(&dir, "s.tsv", SCOPE_TEXT.as_bytes());
    let page = dir.0.join("p.html");
    let args = [
        "virt-inventory",
        list.to_str().unwrap(),
        &hash(body.as_bytes()),
        scope.to_str().unwrap(),
        &hash(SCOPE_TEXT.as_bytes()),
        "--html",
        page.to_str().unwrap(),
    ]
    .map(String::from);
    let reply = crate::interface::virt_inventory(&args);
    assert!(page.exists(), "{}", reply.error.unwrap_or_default());
    let html = std::fs::read_to_string(&page).unwrap();
    assert!(html.contains("not registered in the profiles read"));
    let mut bad = args.clone();
    bad[2] = hash(b"other");
    bad[6] = dir.0.join("q.html").to_str().unwrap().into();
    crate::interface::virt_inventory(&bad);
    assert!(!dir.0.join("q.html").exists());
}
