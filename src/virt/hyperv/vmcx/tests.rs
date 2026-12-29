use super::*;
use crate::{
    evtx::sample::{dir, write},
    interface::virt_inventory,
    virt::vhdx::tests::linked,
};

const RULES: &str = include_str!("../../../../rules/virt/vmcx.tsv");
pub(in crate::virt) const VM: &str = "11111111-1111-4111-8111-111111111111";
pub(in crate::virt) const ONE: &str = "22222222-2222-4222-8222-222222222222";
pub(in crate::virt) const TWO: &str = "33333333-3333-4333-8333-333333333333";
const OTHER: &str = "44444444-4444-4444-8444-444444444444";
const SCSI: &str = "_89dcf23e-c86f-4a8d-8d67-8df0633837aa_/controller0/drive0";
const SECRET: &str = "SERIAL-CANARY-7731";
const A: &str = "A0000000-0000-4000-8000-000000000001";
const B: &str = "B0000000-0000-4000-8000-000000000002";
const C: &str = "C0000000-0000-4000-8000-000000000003";

enum V<'a> {
    T(&'a str),
    N(u64),
}

fn put(b: &mut [u8], at: usize, v: &[u8]) {
    b[at..at + v.len()].copy_from_slice(v);
}

fn seal(b: &mut [u8], at: usize) {
    put(b, at, &[0; 4]);
    let c = crc32(&[b]);
    put(b, at, &c.to_le_bytes());
}

/// Entry with slack after the value, as Windows leaves it.
fn entry(kind: u8, parent: (u16, u32), name: &str, data: &[u8]) -> Vec<u8> {
    let mut e = vec![0; 21];
    e[0] = kind;
    put(&mut e, 6, &parent.0.to_le_bytes());
    put(&mut e, 8, &parent.1.to_le_bytes());
    e[20] = name.len() as u8 + 1;
    e.extend(name.as_bytes());
    e.push(0);
    e.extend(data);
    let size = e.len() as u32 + 6;
    put(&mut e, 2, &size.to_le_bytes());
    seal(&mut e, 12);
    e.extend([0xEE; 6]);
    e
}

fn wide(s: &str) -> Vec<u8> {
    let mut v = s
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    v.extend([0, 0]);
    let mut out = (v.len() as u32).to_le_bytes().to_vec();
    out.extend(v);
    out
}

fn image(fields: &[(String, V)]) -> Vec<u8> {
    let mut b = vec![0; 0x3000 + 0x8000];
    for (at, seq) in [(0, 6u16), (PAGE, 7)] {
        let mut h = vec![0; 46];
        put(&mut h, 0, &MAGIC.to_le_bytes());
        put(&mut h, 8, &seq.to_le_bytes());
        put(&mut h, 10, &0x400u32.to_le_bytes());
        put(&mut h, 22, &0x1000u32.to_le_bytes());
        put(&mut h, 26, &0x3000u64.to_le_bytes());
        put(&mut h, 34, &0x8000u64.to_le_bytes());
        put(&mut h, 42, &0x1000u32.to_le_bytes());
        seal(&mut h, 4);
        put(&mut b, at, &h);
    }
    let mut log = vec![0; 34];
    put(&mut log, 0, &LOG.to_le_bytes());
    seal(&mut log, 4);
    put(&mut b, 0x3000, &log);
    put(&mut b, 0x3000 + 34, &[7; 64]); // stale, ignored
    // Nodes and values in one or more tables, filled in order.
    let mut tables: Vec<Vec<u8>> = vec![];
    let mut nodes = BTreeMap::<String, (u16, u32)>::new();
    let mut add = |path: &str, kind: u8, data: &[u8], nodes: &mut BTreeMap<_, _>| {
        let (up, name) = path.rsplit_once('/').unwrap_or(("", path));
        let parent = nodes.get(up).copied().unwrap_or((0, 0));
        let e = entry(kind, parent, name, data);
        if tables.last().is_none_or(|t| t.len() + e.len() + 21 > PAGE) {
            let mut t = vec![2, 0];
            t.extend((tables.len() as u16 + 1).to_le_bytes());
            t.extend([1, 0, 0, 0, 0, 0]);
            seal(&mut t, 6);
            tables.push(t);
        }
        let index = tables.len() as u16;
        let t = tables.last_mut().unwrap();
        let at = t.len() as u32;
        t.extend(e);
        nodes.insert(path.to_owned(), (index, at));
    };
    for (path, value) in fields {
        let path = format!("configuration/{path}");
        for (i, _) in path.match_indices('/') {
            if !nodes.contains_key(&path[..i]) {
                add(&path[..i], 9, &[0; 12], &mut nodes);
            }
        }
        match value {
            V::T(s) => add(&path, 6, &wide(s), &mut nodes),
            V::N(n) => add(&path, 3, &n.to_le_bytes(), &mut nodes),
        }
    }
    let mut table = vec![0; PAGE];
    put(&mut table, 0, &[1, 0, 0x11, 1]);
    put(&mut table, 4, &227u32.to_le_bytes());
    for i in 0..SLOTS {
        let slot = &mut table[8 + 18 * i..26 + 18 * i];
        if let Some(t) = tables.get_mut(i) {
            let mut free = vec![0; PAGE - t.len()];
            free[0] = 1;
            let size = free.len() as u32;
            put(&mut free, 2, &size.to_le_bytes());
            t.extend(free);
            slot[0] = 2;
            put(slot, 5, &(b.len() as u64).to_le_bytes());
            put(slot, 13, &(PAGE as u32).to_le_bytes());
            slot[17] = 1;
            b.extend(t.iter());
        }
        seal(slot, 1);
    }
    put(&mut b, OBJECTS, &table);
    b
}

fn fields<'a>(
    id: &'a str,
    parent: Option<&'a str>,
    disk: &'a str,
    list: Option<&[&'a str]>,
) -> Vec<(String, V<'a>)> {
    let mut v = vec![
        ("properties/global_id".into(), V::T(id)),
        ("properties/name".into(), V::T("lab-machine")),
        ("properties/version".into(), V::N(0xc00)),
        (
            "properties/type_id".into(),
            V::T(if list.is_some() {
                "Virtual Machines"
            } else {
                "Snapshots"
            }),
        ),
        ("settings/bios/bios_serial_number".into(), V::T(SECRET)),
        (format!("{SCSI}/pathname"), V::T(disk)),
        (format!("{SCSI}/type"), V::T("VHD")),
        (
            "_83f8638b-8dca-4152-9eda-2ca8b33039b4_/controller1/drive0/pathname".into(),
            V::T(""),
        ),
        (
            "_83f8638b-8dca-4152-9eda-2ca8b33039b4_/controller1/drive0/type".into(),
            V::T("ISO"),
        ),
    ];
    if let Some(p) = parent {
        v.push(("properties/parent_instance_id".into(), V::T(p)));
    }
    if let Some(list) = list {
        v.push((
            "global_settings/snapshots/list/size".into(),
            V::N(list.len() as u64),
        ));
        for (i, id) in list.iter().enumerate() {
            v.push((
                format!("global_settings/snapshots/list/node{i}/guid"),
                V::T(id),
            ));
        }
    }
    v
}

/// One object with its own checkpoints and network adapters.
pub(in crate::virt) fn object<'a>(
    id: &'a str,
    parent: Option<&'a str>,
    list: Option<&[&'a str]>,
    adapters: &[(&'a str, Option<&'a str>)],
) -> Vec<u8> {
    let mut v = fields(id, parent, BASE, list);
    for (i, (card, switch)) in adapters.iter().enumerate() {
        let node = format!("_{}_", card.to_ascii_lowercase());
        let device = format!("manifest/vdev{:03}", 14 + i);
        v.push((
            format!("{device}/device"),
            V::T("2fc216b0-d2e2-4967-9b6d-b8a5c9ca2778"),
        ));
        v.push((format!("{device}/instance"), V::T(card)));
        v.push((format!("{device}/name"), V::T("Synthetic Ethernet Port")));
        v.push((format!("{node}/MacAddress"), V::T(SECRET)));
        v.push((format!("{node}/SwitchName"), V::T(switch.unwrap_or(""))));
    }
    if adapters.len() > 1 {
        let device = "manifest/vdev099";
        v.push((
            format!("{device}/device"),
            V::T("83f8638b-8dca-4152-9eda-2ca8b33039b4"),
        ));
        v.push((format!("{device}/name"), V::T("Emulated Ethernet Port")));
    }
    image(&v)
}

/// A machine with one checkpoint, one disk and one adapter, or the checkpoint.
pub(crate) fn sample(checkpoint: bool) -> Vec<u8> {
    if checkpoint {
        object(ONE, None, None, &[])
    } else {
        object(VM, Some(ONE), Some(&[ONE]), &[(TWO, Some(ONE))])
    }
}

const BASE: &str = r"C:\Lab\Disk.vhdx";
const MID: &str = r"C:\Lab\Disk_1.avhdx";
const TOP: &str = r"C:\Lab\Disk_2.avhdx";

/// Machine → second checkpoint → first checkpoint, each on its own disk.
fn set() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "vm.vmcx",
            image(&fields(VM, Some(TWO), TOP, Some(&[ONE, TWO]))),
        ),
        ("one.vmcx", image(&fields(ONE, None, BASE, None))),
        ("two.vmcx", image(&fields(TWO, Some(ONE), MID, None))),
        ("Disk.vhdx", linked(A, None)),
        ("DISK_1.avhdx", linked(B, Some((A, "Disk.vhdx")))),
        ("Disk_2.avhdx", linked(C, Some((B, "Disk_1.avhdx")))),
    ]
}

fn run(name: &str, files: &[(&str, Vec<u8>)], rules: &str) -> Result<Report> {
    let root = dir(name);
    let paths = files
        .iter()
        .map(|(n, b)| (write(&root, n, b).display().to_string(), hash(b)))
        .collect::<Vec<_>>();
    let list = paths
        .iter()
        .map(|(p, h)| (p.as_str(), h.as_str()))
        .collect::<Vec<_>>();
    compare(&list, lab::src(rules))
}

fn reasons(r: &Report) -> Vec<(&str, &str, &str)> {
    r.rows
        .iter()
        .map(|l| (l.checkpoint.as_str(), l.disk.as_str(), l.reason))
        .collect()
}

#[test]
fn virt_vmcx_joins_machine_checkpoints_and_disks() {
    let r = run("vmcx-chain", &set(), RULES).unwrap();
    assert_eq!(
        reasons(&r),
        [
            ("", "Disk_2.avhdx", "matching_chain"),
            (ONE, "Disk.vhdx", "matching_disk"),
            (TWO, "Disk_1.avhdx", "matching_chain"),
        ]
    );
    assert!(r.rows.iter().all(|l| l.vm == VM));
    assert_eq!(r.matches, 3);
    assert_eq!(r.rows[0].disk_chain.len(), 3);
    let vm = &r.configs[0];
    assert_eq!((vm.kind, vm.sequence, vm.header_offset), ("vm", 7, PAGE));
    assert_eq!(vm.configuration_version, "12.0");
    assert_eq!(vm.checkpoints, [ONE, TWO]);
    assert!(!vm.file_name_matches_id);
    assert!(r.unreferenced_configs.is_empty() && r.unreferenced_disks.is_empty());
    let json = serde_json::to_string(&r).unwrap() + &r.summary();
    assert!(!json.contains(SECRET));
    assert!(json.contains("not_established"));
}

/// Measured in Windows: a differencing disk that was never written to repeats
/// the write identity of its parent.
#[test]
fn virt_vmcx_unwritten_children_share_an_identity() {
    let mut f = set();
    f[4].1 = linked(A, Some((A, "Disk.vhdx")));
    f[5].1 = linked(A, Some((A, "Disk_1.avhdx")));
    let r = run("vmcx-unwritten", &f, RULES).unwrap();
    assert_eq!((r.matches, r.rows[0].disk_chain.len()), (3, 3));
    f.remove(4);
    let r = run("vmcx-unwritten-gap", &f, RULES).unwrap();
    assert_eq!(r.rows[0].reason, "missing_parent");
    let copy = f[4].1.clone();
    f.push(("again.avhdx", copy));
    assert!(run("vmcx-twice", &f, RULES).is_err());
}

#[test]
fn virt_vmcx_names_gaps_and_foreign_files() {
    let without = |name: &str| {
        let mut f = set();
        f.retain(|(n, _)| *n != name);
        run("vmcx-gap", &f, RULES).unwrap()
    };
    let r = without("Disk.vhdx");
    assert_eq!(
        reasons(&r).iter().map(|v| v.2).collect::<Vec<_>>(),
        ["missing_parent", "missing_disk", "missing_parent"]
    );
    assert_eq!(r.matches, 0);
    let r = without("one.vmcx");
    assert_eq!(
        reasons(&r),
        [
            ("", "Disk_2.avhdx", "missing_parent_config"),
            (ONE, "", "missing_config"),
            (TWO, "Disk_1.avhdx", "missing_parent_config"),
        ]
    );
    let r = without("vm.vmcx");
    assert!(
        r.rows
            .iter()
            .all(|l| l.reason == "foreign_config" && l.vm.is_empty())
    );
    assert_eq!(r.unreferenced_configs, [0, 1]);

    // The right name with another identity does not continue the chain.
    let mut f = set();
    f[4].1 = linked(OTHER, Some((A, "Disk.vhdx")));
    f[5].1 = linked(C, Some((A, "Disk.vhdx")));
    let r = run("vmcx-foreign", &f, RULES).unwrap();
    assert_eq!(r.rows[0].reason, "foreign_disk");
    f[5].1 = linked(C, Some((B, "Disk_1.avhdx")));
    let r = run("vmcx-replaced", &f, RULES).unwrap();
    assert_eq!(r.rows[0].reason, "foreign_parent");
    let mut f = set();
    f.push(("Stray.vhdx", linked(OTHER, None)));
    f.push(("stray.vmcx", image(&fields(OTHER, None, BASE, None))));
    let r = run("vmcx-stray", &f, RULES).unwrap();
    assert_eq!(r.unreferenced_disks, [3]);
    assert_eq!(r.unreferenced_configs, [3]);
    assert_eq!(r.matches, 3);
    assert!(r.summary().contains("Stray.vhdx"));

    // One name on two paths is not guessed.
    let mut f = set();
    f.push((
        "second.vmcx",
        image(&fields(OTHER, None, r"D:\Else\disk.vhdx", Some(&[]))),
    ));
    let r = run("vmcx-same", &f, RULES).unwrap();
    assert_eq!(
        r.rows
            .iter()
            .filter(|l| l.reason == "ambiguous_disk_name")
            .count(),
        3 // both users of the name and the child of one of them
    );
    // A differencing disk without any checkpoint is reported, not matched.
    let f = [
        ("vm.vmcx", image(&fields(VM, None, MID, Some(&[])))),
        ("Disk.vhdx", linked(A, None)),
        ("Disk_1.avhdx", linked(B, Some((A, "Disk.vhdx")))),
    ];
    let r = run("vmcx-outside", &f, RULES).unwrap();
    assert_eq!(r.rows[0].reason, "parent_outside_checkpoints");
    // Parents that point at each other, or off the machine's own list.
    let f = [
        (
            "vm.vmcx",
            image(&fields(VM, Some(TWO), TOP, Some(&[ONE, TWO]))),
        ),
        ("one.vmcx", image(&fields(ONE, Some(TWO), BASE, None))),
        ("two.vmcx", image(&fields(TWO, Some(ONE), MID, None))),
    ];
    let r = run("vmcx-cycle", &f, RULES).unwrap();
    assert!(r.rows.iter().all(|l| l.reason == "cycle"));
    let f = [("vm.vmcx", image(&fields(VM, Some(TWO), TOP, Some(&[]))))];
    let r = run("vmcx-unlisted", &f, RULES).unwrap();
    assert_eq!(r.rows[0].reason, "unlisted_parent_config");
}

#[test]
fn virt_vmcx_scope_limits_the_comparison() {
    let head = "difiro.virt-vmcx-scope/1\t2\n";
    let r = run("vmcx-vm", &set(), &format!("{head}vm\n")).unwrap();
    assert!(
        r.rows
            .iter()
            .all(|l| l.reason == "outside_scope" || l.checkpoint.is_empty())
    );
    assert_eq!((r.scope_version, r.matches), (2, 0));
    for bad in ["disk\n", "vm\nvm\n", "vm\nserial\n", ""] {
        assert!(run("vmcx-bad", &set(), &format!("{head}{bad}")).is_err());
    }
}

#[test]
fn virt_vmcx_rejects_damage_and_unmeasured_layouts() {
    let good = image(&fields(VM, None, BASE, Some(&[])));
    assert!(open(&good).is_ok());
    let first = 0xb000; // first key table
    type Edit = fn(&mut Vec<u8>);
    let edits: [(&str, Edit); 14] = [
        ("header", |b| b[9] ^= 1),
        ("both sequences", |b| {
            let h = b[PAGE..PAGE + 46].to_vec();
            put(b, 0, &h);
        }),
        ("version", |b| {
            b[10] = 1;
            seal(&mut b[..46], 4);
        }),
        ("pending log", |b| {
            b[0x3008] = 1;
            seal(&mut b[0x3000..0x3022], 4);
        }),
        ("log crc", |b| b[0x3010] ^= 1),
        ("log over table", |b| {
            for at in [0, PAGE] {
                put(b, at + 26, &0x2000u64.to_le_bytes());
                seal(&mut b[at..at + 46], 4);
            }
        }),
        ("object crc", |b| b[OBJECTS + 8 + 5] ^= 1),
        ("file object", |b| {
            b[OBJECTS + 8] = 3;
            seal(&mut b[OBJECTS + 8..OBJECTS + 26], 1);
        }),
        ("object outside", |b| {
            put(b, OBJECTS + 13, &u64::MAX.to_le_bytes());
            seal(&mut b[OBJECTS + 8..OBJECTS + 26], 1);
        }),
        ("same object twice", |b| {
            let slot = b[OBJECTS + 8..OBJECTS + 26].to_vec();
            put(b, OBJECTS + 26, &slot);
        }),
        ("table crc", |b| b[0xb000 + 4] ^= 1),
        ("key crc", |b| b[0xb000 + 10 + 21] ^= 1),
        ("entry size", |b| put(b, 0xb000 + 12, &5u32.to_le_bytes())),
        ("truncated", |b| b.truncate(0xb800)),
    ];
    assert_eq!(good[first], 2);
    for (name, edit) in edits {
        let mut b = good.clone();
        edit(&mut b);
        assert!(open(&b).is_err(), "{name}");
    }
    assert!(open(&good[..100]).is_err());
    // Checkpoint files measured in Windows end inside the reserved log area.
    let mut short = good.clone();
    let end = short.len();
    short.extend_from_within(0x3000..0x3100);
    for at in [0, PAGE] {
        put(&mut short, at + 26, &(end as u64).to_le_bytes());
        seal(&mut short[at..at + 46], 4);
    }
    assert!(!open(&short).unwrap().log_area_complete);
    assert!(open(&good).unwrap().log_area_complete);
    assert!(open(&short[..end + 33]).is_err());
    // Slack after a value is not evidence and may change freely.
    let mut b = good.clone();
    let at = b.windows(6).position(|w| w == [0xEE; 6]).unwrap();
    b[at] = 0;
    assert!(open(&b).is_ok());
    let twice = |extra: (String, V<'static>)| {
        let mut f = fields(VM, None, BASE, Some(&[]));
        f.push(extra);
        image(&f)
    };
    assert!(open(&twice(("properties/name".into(), V::T("again")))).is_err());
    let config = |b: Vec<u8>| open(&b).and_then(|f| f.config("x.vmcx", String::new(), 0, None));
    let mut no_list = fields(VM, None, BASE, Some(&[]));
    no_list.retain(|(p, _)| !p.ends_with("list/size"));
    assert!(config(image(&no_list)).is_err());
    for (path, value) in [
        ("properties/global_id", V::T("not-an-identifier")),
        ("properties/type_id", V::T("Other")),
        ("properties/name", V::N(1)),
        ("properties/version", V::N(0x10000)),
    ] {
        let mut f = fields(VM, None, BASE, Some(&[]));
        f.retain(|(p, _)| p != path);
        f.push((path.into(), value));
        assert!(config(image(&f)).is_err(), "{path}");
    }
    // Two copies of one object are not chosen between.
    let mut f = set();
    f.push(("copy.vmcx", f[0].1.clone()));
    assert!(run("vmcx-copy", &f, RULES).is_err());
}

#[test]
fn virt_vmcx_cli_reports_and_rejects_changes() {
    let root = dir("vmcx-cli");
    let files = set();
    let paths = files
        .iter()
        .map(|(n, b)| write(&root, n, b).display().to_string())
        .collect::<Vec<_>>();
    let sums = files.iter().map(|(_, b)| hash(b)).collect::<Vec<_>>();
    let scope = write(&root, "scope.tsv", RULES.as_bytes())
        .display()
        .to_string();
    let mut args = vec![
        "virt-inventory".into(),
        paths.join("|"),
        sums.join("|"),
        scope.clone(),
        hash(RULES.as_bytes()),
        "--html".into(),
        root.0.join("report.html").display().to_string(),
    ];
    let r = virt_inventory(&args);
    assert_eq!(r.code, 6);
    let html = std::fs::read_to_string(&args[6]).unwrap();
    assert!(html.contains("matching_chain") && !html.contains(SECRET));
    args[5] = "--check".into();
    args.push(r.report_sha256.unwrap());
    assert_eq!(virt_inventory(&args).code, 6);
    for (path, (_, bytes)) in paths.iter().zip(&files) {
        let mut changed = bytes.clone();
        *changed.last_mut().unwrap() ^= 1;
        std::fs::write(path, changed).unwrap();
        assert_eq!(virt_inventory(&args).code, 4);
        std::fs::write(path, bytes).unwrap();
    }
    assert_eq!(virt_inventory(&args).code, 6);
    // More than four copies are accepted for this scope only.
    let five = |rules: &str| {
        let s = write(&root, "other.tsv", rules.as_bytes())
            .display()
            .to_string();
        virt_inventory(&[
            "virt-inventory".into(),
            paths.join("|"),
            sums.join("|"),
            s,
            hash(rules.as_bytes()),
        ])
        .code
    };
    assert_eq!(five(include_str!("../../../../rules/virt/vhdx.tsv")), 4);
    assert_eq!(five(include_str!("../../../../rules/virt/scope.tsv")), 4);
    assert_eq!(five(RULES), 6);
}
