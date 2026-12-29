use super::*;
use crate::{
    evtx::sample::{self, dir},
    interface::virt_inventory,
};

fn write(base: &crate::evtx::sample::Dir, name: &str, bytes: &[u8]) -> String {
    let path = sample::write(base, name, bytes);
    path.to_str().unwrap().into()
}

const RULES: &str = include_str!("../../../../rules/virt/vbox-native.tsv");
const VM: &str = "11111111-1111-4111-8111-111111111111";
const ONE: &str = "22222222-2222-4222-8222-222222222222";
const TWO: &str = "33333333-3333-4333-8333-333333333333";
const OTHER: &str = "44444444-4444-4444-8444-444444444444";
const A: &str = "a0000000-0000-4000-8000-000000000001";
const B: &str = "b0000000-0000-4000-8000-000000000002";
const C: &str = "c0000000-0000-4000-8000-000000000003";
const M1: &str = "d0000000-0000-4000-8000-000000000001";
const M2: &str = "d0000000-0000-4000-8000-000000000002";
const M3: &str = "d0000000-0000-4000-8000-000000000003";
const SECRET: &str = "KEYSTORE-CANARY-5512";

fn raw(id: &str) -> [u8; 16] {
    let hex = id.replace('-', "");
    let mut b = [0; 16];
    for (i, x) in b.iter_mut().enumerate() {
        *x = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    b[..4].reverse();
    b[4..6].reverse();
    b[6..8].reverse();
    b
}

fn vdi(own: (&str, &str), parent: Option<(&str, &str)>) -> Vec<u8> {
    let mut b = vec![0; 1024];
    let mut put = |at: usize, v: &[u8]| b[at..at + v.len()].copy_from_slice(v);
    put(0, b"<<< Oracle VirtualBox Disk Image >>>\n");
    for (at, v) in [
        (0x40, 0xbeda_107f_u32),
        (0x44, 0x0001_0001),
        (0x48, 400),
        (0x4c, if parent.is_some() { 4 } else { 1 }),
        (0x168, 512),
        (0x170, 64 << 20),
        (0x178, 1 << 20),
        (0x180, 64),
        (0x184, 1),
    ] {
        put(at, &v.to_le_bytes());
    }
    put(392, &raw(own.0));
    put(408, &raw(own.1));
    if let Some((create, modify)) = parent {
        put(424, &raw(create));
        put(440, &raw(modify));
    }
    b
}

fn hardware(disk: &str, extra: &str) -> String {
    let disks = if disk.is_empty() {
        String::new()
    } else {
        format!(
            r#"<StorageControllers><StorageController name="SATA" type="AHCI" PortCount="2">
<AttachedDevice type="HardDisk" port="0" device="0"><Image uuid="{{{disk}}}"/></AttachedDevice>
<AttachedDevice type="DVD" port="1" device="0"/></StorageController></StorageControllers>"#
        )
    };
    format!("<Hardware><Memory RAMSize=\"64\"/>{extra}{disks}</Hardware>")
}

const NETWORK: &str = r#"<Network><Adapter slot="0" enabled="true" MACAddress="080027000001"><DisabledModes><BridgedInterface name="old"/></DisabledModes><HostOnlyInterface name="vboxnet &amp; lab"/></Adapter><Adapter slot="1"/></Network><SharedFolders><SharedFolder name="share" hostPath="C:\lab" writable="true" autoMount="false"/></SharedFolders>"#;

fn root(version: &str, body: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<!-- lab -->\n<VirtualBox xmlns=\"http://www.virtualbox.org/\" version=\"{version}\">\n{body}\n</VirtualBox>\n"
    )
}

fn machine() -> String {
    let body = format!(
        r#"<Machine uuid="{{{VM}}}" name="lab-one" OSType="Other_64" currentSnapshot="{{{TWO}}}" snapshotFolder="Snapshots" lastStateChange="2026-12-22T03:51:05Z">
<Description>opis {SECRET}</Description>
<MediaRegistry><HardDisks><HardDisk uuid="{{{A}}}" location="one.vdi" format="VDI" type="Normal"><Property name="CRYPT/KeyStore" value="{SECRET}"/>
<HardDisk uuid="{{{B}}}" location="Snapshots/{{{B}}}.vdi" format="VDI"><HardDisk uuid="{{{C}}}" location="Snapshots/{{{C}}}.vdi" format="VDI"/></HardDisk>
</HardDisk></HardDisks></MediaRegistry>
<Snapshot uuid="{{{ONE}}}" name="snap-one" timeStamp="2026-12-22T03:50:41Z">{}
<Snapshots><Snapshot uuid="{{{TWO}}}" name="snap-two" timeStamp="2026-12-22T03:50:42Z">{}</Snapshot></Snapshots></Snapshot>
{}</Machine>"#,
        hardware(A, ""),
        hardware(B, ""),
        hardware(C, NETWORK),
    );
    root("1.19-windows", &body)
}

fn index() -> String {
    root(
        "1.12-windows",
        &format!(
            r#"<Global><MachineRegistry><MachineEntry uuid="{{{VM}}}" src="C:\lab\lab-one.vbox"/><MachineEntry uuid="{{{OTHER}}}" src="C:\lab\lab-two.vbox"/></MachineRegistry></Global>"#
        ),
    )
}

type Files = Vec<(&'static str, Vec<u8>)>;

fn set() -> Files {
    vec![
        ("VirtualBox.xml", index().into()),
        ("lab-one.vbox", machine().into()),
        ("one.vdi", vdi((A, M1), None)),
        ("two.vdi", vdi((B, M2), Some((A, M1)))),
        ("three.vdi", vdi((C, M3), Some((B, M2)))),
    ]
}

fn run_with(tag: &str, files: &Files, rules: &str) -> Result<Report> {
    let base = dir(&format!("vbox-native-{tag}"));
    let paths = files
        .iter()
        .map(|(n, b)| write(&base, n, b))
        .collect::<Vec<_>>();
    let sums = files.iter().map(|(_, b)| hash(b)).collect::<Vec<_>>();
    let list = paths
        .iter()
        .zip(&sums)
        .map(|(p, s)| (p.as_str(), s.as_str()))
        .collect::<Vec<_>>();
    let scope = write(&base, "scope.tsv", rules.as_bytes());
    compare(&list, Source::read(&scope, &hash(rules.as_bytes()))?)
}

fn run(tag: &str, files: &Files) -> Result<Report> {
    run_with(tag, files, RULES)
}

fn reasons(r: &Report) -> Vec<&'static str> {
    r.rows.iter().map(|r| r.reason).collect()
}

fn edited(at: usize, from: &str, to: &str) -> Files {
    let mut files = set();
    let text = String::from_utf8(files[at].1.clone()).unwrap();
    assert!(text.contains(from), "{from}");
    files[at].1 = text.replacen(from, to, 1).into();
    files
}

#[test]
fn vbox_native_chain() {
    let mut files = set();
    for turn in 0..files.len() {
        files.rotate_left(1);
        let r = run(&format!("chain-{turn}"), &files).unwrap();
        assert_eq!(
            reasons(&r),
            ["matching_chain", "matching_disk", "matching_chain"]
        );
        assert_eq!(r.matches, 3);
        assert_eq!(
            r.rows
                .iter()
                .map(|r| r.disk_chain.len())
                .collect::<Vec<_>>(),
            [3, 1, 2]
        );
        assert!(r.unreferenced_disks.is_empty());
        let found = r.registrations.iter().map(|r| r.reason);
        assert_eq!(found.collect::<Vec<_>>(), ["registered", "missing_machine"]);
        let m = &r.machines[0];
        assert_eq!(m.last_state_change.as_deref(), Some("2026-12-22T03:51:05Z"));
        assert_eq!(m.snapshots[1].parent.as_deref(), Some(ONE));
        assert!(m.media[0].encrypted && !m.media[1].encrypted);
        let a = &m.hardware.adapters;
        assert_eq!((a[0].mode, a[0].enabled), ("host_only", true));
        assert_eq!(a[0].network.as_deref(), Some("vboxnet & lab"));
        assert_eq!((a[1].mode, a[1].enabled), ("none", false));
        assert!(m.hardware.shared_folders[0].writable);
        let text = r.summary() + &serde_json::to_string(&r).unwrap();
        assert!(!text.contains(SECRET), "free text or key store copied");
        assert!(text.contains("snap-two · 2026-12-22T03:50:42Z"));
    }
}

#[test]
fn vbox_native_disks() {
    let mut cases: Vec<(&str, Files, [&str; 3])> = Vec::new();
    let mut add = |tag, files, want| cases.push((tag, files, want));
    let without = |n: &str| set().into_iter().filter(|f| f.0 != n).collect::<Files>();
    add(
        "no-base",
        without("one.vdi"),
        ["missing_parent", "missing_disk", "missing_parent"],
    );
    add(
        "no-live",
        without("three.vdi"),
        ["missing_disk", "matching_disk", "matching_chain"],
    );
    let mut f = set();
    f[2].1 = vdi((A, OTHER), None);
    add(
        "changed",
        f,
        ["changed_parent", "matching_disk", "changed_parent"],
    );
    let mut f = set();
    f[4].1 = vdi((C, M3), Some((A, M1)));
    add(
        "conflict",
        f,
        ["conflicting_parent", "matching_disk", "matching_chain"],
    );
    let mut f = set();
    f.push(("copy.vdi", vdi((A, M3), None)));
    add(
        "twice",
        f,
        ["ambiguous_disk", "ambiguous_disk", "ambiguous_disk"],
    );
    add(
        "stranger",
        edited(
            1,
            &format!("<Image uuid=\"{{{A}}}\"/>"),
            &format!("<Image uuid=\"{{{OTHER}}}\"/>"),
        ),
        [
            "matching_chain",
            "unregistered_disk",
            "parent_outside_snapshots",
        ],
    );
    add(
        "format",
        edited(
            1,
            "location=\"one.vdi\" format=\"VDI\"",
            "location=\"one.vmdk\" format=\"VMDK\"",
        ),
        ["unsupported_format"; 3],
    );
    add(
        "current",
        edited(
            1,
            &format!("currentSnapshot=\"{{{TWO}}}\""),
            &format!("currentSnapshot=\"{{{OTHER}}}\""),
        ),
        ["missing_snapshot", "matching_disk", "matching_chain"],
    );
    add(
        "older",
        edited(
            1,
            &format!("currentSnapshot=\"{{{TWO}}}\""),
            &format!("currentSnapshot=\"{{{ONE}}}\""),
        ),
        [
            "parent_outside_snapshots",
            "matching_disk",
            "matching_chain",
        ],
    );
    for (tag, files, want) in cases {
        assert_eq!(reasons(&run(tag, &files).unwrap()), want, "{tag}");
    }
    // A disk that no compared machine names stays unassigned.
    let mut f = set();
    f.push(("lost.vdi", vdi((OTHER, M3), None)));
    let r = run("lost", &f).unwrap();
    assert_eq!((r.matches, r.unreferenced_disks), (3, vec![3]));
}

#[test]
fn vbox_native_registry() {
    let find = |tag: &str, f: Files| {
        let r = run(tag, &f).unwrap();
        r.registrations.iter().map(|r| r.reason).collect::<Vec<_>>()
    };
    let mut f = set();
    f[1].0 = "renamed.vbox";
    assert_eq!(find("name", f), ["different_file_name", "missing_machine"]);
    assert_eq!(
        find("foreign", edited(0, VM, ONE)),
        ["missing_machine", "missing_machine", "unregistered_machine"]
    );
    let mut f = set();
    f.push((
        "clone.vbox",
        machine()
            .replace("name=\"lab-one\"", "name=\"clone\"")
            .into(),
    ));
    assert_eq!(find("clone", f), ["ambiguous_machine", "missing_machine"]);
    let f = set().split_off(1);
    assert!(find("none", f).is_empty());
}

#[test]
fn vbox_native_scope() {
    let head = "difiro.virt-vbox-native-scope/1\t7\n";
    let r = run_with("machine", &set(), &format!("{head}machine\n")).unwrap();
    assert_eq!((reasons(&r), r.matches), (vec!["outside_scope"; 3], 0));
    let r = run_with("disk", &set(), &format!("{head}machine\ndisk\n")).unwrap();
    assert_eq!(
        reasons(&r),
        ["matching_chain", "outside_scope", "outside_scope"]
    );
    for rules in [
        format!("{head}disk\n"),
        head.into(),
        format!("{head}machine\nhost\n"),
    ] {
        assert!(run_with("bad", &set(), &rules).is_err(), "{rules}");
    }
}

#[test]
fn vbox_native_xml_rejections() {
    let whole = machine();
    // Every cut inside the document must be refused, not partly read.
    for cut in (1..whole.trim_end().len()).step_by(7) {
        assert!(tree(&whole.as_bytes()[..cut]).is_none(), "{cut}");
    }
    let name = "name=\"lab-one\"";
    for (tag, from, to) in [
        (
            "dtd",
            "<!-- lab -->",
            "<!DOCTYPE VirtualBox SYSTEM \"file:///C:/x\">",
        ),
        ("entity", "lab-one", "&x;"),
        ("instruction", "<!-- lab -->", "<?run x?>"),
        ("control", "lab-one", "lab&#10;one"),
        ("attribute", name, "name=\"lab-one\" name=\"two\""),
        ("namespace", "www.virtualbox.org", "example.test"),
        ("version", "1.19-windows", "2.0-windows"),
        ("platform", "1.19-windows", "1.19-other"),
        ("uuid", VM, "1111"),
        ("time", "2026-12-22T03:51:05Z", "2026-13-22T03:51:05Z"),
        ("local time", "2026-12-22T03:50:41Z", "2026-12-22T03:50:41"),
        ("same snapshot", TWO, ONE),
        (
            "same disk",
            &format!("<HardDisk uuid=\"{{{B}}}"),
            &format!("<HardDisk uuid=\"{{{A}}}"),
        ),
        (
            "two modes",
            "<HostOnlyInterface",
            "<NAT/><HostOnlyInterface",
        ),
        ("flag", "writable=\"true\"", "writable=\"maybe\""),
        ("hardware", "<Hardware>", "<Hardware/><Hardware>"),
        ("tail", "</VirtualBox>", "</VirtualBox>x"),
        ("second root", "</VirtualBox>", "</VirtualBox><a/>"),
    ] {
        let files = if tag == "same snapshot" {
            edited(
                1,
                &format!("<Snapshot uuid=\"{{{TWO}"),
                &format!("<Snapshot uuid=\"{{{ONE}"),
            )
        } else {
            edited(1, from, to)
        };
        assert!(run("xml", &files).is_err(), "{tag}");
    }
    let deep = format!("{}{}", "<a>".repeat(DEPTH + 1), "</a>".repeat(DEPTH + 1));
    assert!(tree(deep.as_bytes()).is_none());
    let wide = format!("<a>{}</a>", "<b/>".repeat(NODES));
    assert!(tree(wide.as_bytes()).is_none());
    assert!(run("index only", &set().drain(..1).collect()).is_err());
    let mut twice = set();
    twice.push(("again.vdi", vdi((A, M1), None)));
    assert!(run("same copy", &twice).is_err());
}

#[test]
fn vbox_native_vdi_rejections() {
    let good = vdi((B, M2), Some((A, M1)));
    let copy = || Copy {
        path: "x".into(),
        sha256: String::new(),
        file_bytes: 0,
    };
    assert!(Vdi::read(&good, copy()).is_ok());
    for (at, value) in [
        (0x44, 0x0001_0002_u32),
        (0x48, 384),
        (0x4c, 1),
        (0x4c, 9),
        (0x168, 4096),
        (0x178, 0),
        (0x178, 3 << 20),
        (0x180, 63),
        (0x184, 65),
        (0x170, 0),
    ] {
        let mut b = good.clone();
        b[at..at + 4].copy_from_slice(&value.to_le_bytes());
        assert!(Vdi::read(&b, copy()).is_err(), "{at:x} {value}");
    }
    for at in [392, 408, 424] {
        let mut b = good.clone();
        b[at..at + 16].fill(0);
        assert!(Vdi::read(&b, copy()).is_err(), "{at}");
    }
    assert!(!is_vdi(&good[..511]));
}

#[test]
fn vbox_native_page() {
    let base = dir("vbox-native-page");
    let files = set();
    let paths = files
        .iter()
        .map(|(n, b)| write(&base, n, b))
        .collect::<Vec<_>>()
        .join("|");
    let sums = files.iter().map(|(_, b)| hash(b)).collect::<Vec<_>>();
    let scope = write(&base, "scope.tsv", RULES.as_bytes());
    let page = base.0.join("page.html").to_str().unwrap().to_owned();
    let mut args = ["virt-inventory", &paths, &sums.join("|"), &scope]
        .map(str::to_owned)
        .to_vec();
    args.extend([hash(RULES.as_bytes()), "--html".into(), page.clone()]);
    let done = virt_inventory(&args);
    assert!(done.report_error.is_none(), "{:?}", done.report_error);
    let html = std::fs::read_to_string(&page).unwrap();
    assert!(html.contains("difiro.virt-vbox-native/1") && !html.contains(SECRET));
    args[5] = "--check".into();
    args.push(hash(html.as_bytes()));
    assert!(virt_inventory(&args).report_error.is_none());
    let fake = html.replace("snap-two", "snap-too");
    std::fs::write(&page, &fake).unwrap();
    args[7] = hash(fake.as_bytes());
    assert!(virt_inventory(&args).report_error.is_some());
}

/// Copies of the shared lab set for the Windows part of the test.
#[test]
#[ignore = "writes a fixture for the Windows session"]
fn vbox_native_fixture() {
    let out = std::env::var("DIFIRO_VIRT_FIXTURE").unwrap();
    for (name, bytes) in set() {
        std::fs::write(Path::new(&out).join(name), bytes).unwrap();
    }
}
