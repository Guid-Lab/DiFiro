use super::*;
use crate::{
    evtx::sample::{self, dir},
    interface::virt_inventory,
};

const RULES: &str = include_str!("../../../../rules/virt/qcow-native.tsv");
const CLUSTER: usize = 65536;

struct Spec<'a> {
    version: u32,
    size: u64,
    backing: &'a str,
    format: &'a str,
    points: &'a [(&'a str, &'a str)],
}

const PLAIN: Spec = Spec {
    version: 3,
    size: 64 << 20,
    backing: "",
    format: "",
    points: &[],
};

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_be_bytes());
}

fn qcow(s: &Spec) -> Vec<u8> {
    let mut b = vec![0; 3 * CLUSTER];
    b[..4].copy_from_slice(b"QFI\xfb");
    put32(&mut b, 4, s.version);
    put32(&mut b, 20, 16);
    put64(&mut b, 24, s.size);
    put64(&mut b, 40, CLUSTER as u64);
    put64(&mut b, 48, CLUSTER as u64);
    let mut next = if s.version == 3 {
        put32(&mut b, 96, 4);
        put32(&mut b, 100, 104);
        104
    } else {
        72
    };
    if !s.format.is_empty() {
        put32(&mut b, next, 0xe279_2aca);
        put32(&mut b, next + 4, s.format.len() as u32);
        b[next + 8..next + 8 + s.format.len()].copy_from_slice(s.format.as_bytes());
        next += 8 + s.format.len().next_multiple_of(8);
    }
    next += 8;
    if !s.backing.is_empty() {
        put64(&mut b, 8, next as u64);
        put32(&mut b, 16, s.backing.len() as u32);
        b[next..next + s.backing.len()].copy_from_slice(s.backing.as_bytes());
    }
    if !s.points.is_empty() {
        put32(&mut b, 60, s.points.len() as u32);
        put64(&mut b, 64, 2 * CLUSTER as u64);
        let mut p = 2 * CLUSTER;
        for (id, name) in s.points {
            b[p + 12..p + 14].copy_from_slice(&(id.len() as u16).to_be_bytes());
            b[p + 14..p + 16].copy_from_slice(&(name.len() as u16).to_be_bytes());
            put32(&mut b, p + 16, 1_700_000_000);
            put32(&mut b, p + 20, 500);
            put32(&mut b, p + 36, 16);
            put64(&mut b, p + 48, s.size);
            b[p + 56..p + 56 + id.len()].copy_from_slice(id.as_bytes());
            let at = p + 56 + id.len();
            b[at..at + name.len()].copy_from_slice(name.as_bytes());
            p = (at + name.len()).next_multiple_of(8);
        }
    }
    b
}

fn child(backing: &str) -> Vec<u8> {
    qcow(&Spec {
        backing,
        format: "qcow2",
        ..PLAIN
    })
}

fn args(base: &sample::Dir, files: &[(&str, &[u8])]) -> Vec<String> {
    let path = |name: &str, bytes: &[u8]| {
        sample::write(base, name, bytes)
            .to_str()
            .unwrap()
            .to_owned()
    };
    let paths = files.iter().map(|(n, b)| path(n, b)).collect::<Vec<_>>();
    let sums = files.iter().map(|(_, b)| hash(b)).collect::<Vec<_>>();
    vec![
        "virt-inventory".into(),
        paths.join("|"),
        sums.join("|"),
        path("scope.tsv", RULES.as_bytes()),
        hash(RULES.as_bytes()),
    ]
}

fn review(files: &[(&str, &[u8])]) -> std::result::Result<Box<Report>, String> {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = dir(&format!("qcow-native-{n}"));
    let reply = virt_inventory(&args(&base, files));
    match reply.result {
        Some(crate::virt::Review::QemuNative(r)) => Ok(r),
        _ => Err(reply.error.unwrap_or_default()),
    }
}

#[test]
fn reads_both_versions_and_snapshots() {
    let new = qcow(&Spec {
        points: &[("1", "point-one"), ("2", "point-two")],
        ..PLAIN
    });
    let old = qcow(&Spec {
        version: 2,
        size: 32 << 20,
        ..PLAIN
    });
    let r = review(&[("new.qcow2", &new), ("old.qcow2", &old)]).unwrap();
    assert_eq!((r.images[0].qcow_version, r.images[1].qcow_version), (3, 2));
    assert_eq!(r.images[1].virtual_bytes, 32 << 20);
    let s = &r.images[0].snapshots;
    assert_eq!((s.len(), s[1].name.as_str()), (2, "point-two"));
    assert_eq!(s[0].time_utc, "2023-11-14T22:13:20.0000005Z");
    assert_eq!(s[0].disk_bytes, Some(64 << 20));
    assert_eq!(r.unattached_images, [0, 1]);
    assert_eq!(r.vm_execution, "not_established");
}

#[test]
fn links_names_without_opening_parents() {
    let base = qcow(&PLAIN);
    let good = review(&[("child.qcow2", &child("base.qcow2")), ("base.qcow2", &base)]).unwrap();
    assert_eq!(good.rows[0].chain, [0, 1]);
    assert_eq!(good.rows[0].reason, "matching_chain");
    for (files, reason) in [
        (vec![("c.qcow2", child("gone.qcow2"))], "missing_parent"),
        (
            vec![("c.qcow2", child("json:{\"x\":1}"))],
            "unsupported_parent",
        ),
        (vec![("c.qcow2", child("c.qcow2"))], "cycle"),
        (
            vec![("a.qcow2", child("b.qcow2")), ("b.qcow2", child("a.qcow2"))],
            "cycle",
        ),
    ] {
        let files = files
            .iter()
            .map(|(n, b)| (*n, b.as_slice()))
            .collect::<Vec<_>>();
        let r = review(&files).unwrap();
        assert_eq!(r.rows[0].reason, reason);
        assert_eq!(r.matches, 0, "{reason}");
        assert!(!r.summary().contains("json:"));
    }
}

#[test]
fn joins_process_disks_by_name_only() {
    let base = qcow(&PLAIN);
    let one =
        process_text("q -name lab -drive file=C:\\vm\\child.qcow2,format=qcow2 -hda gone.qcow2");
    let kid = child("base.qcow2");
    let files: [(&str, &[u8]); 3] = [
        ("base.qcow2", &base),
        ("process.tsv", one.as_bytes()),
        ("child.qcow2", &kid),
    ];
    let r = review(&files).unwrap();
    assert_eq!(r.vm_execution, "emulator_process_observed");
    assert_eq!(r.attachments[0].chain, [1, 0]);
    assert_eq!(r.attachments[1].reason, "missing_image");
    assert!(r.unattached_images.is_empty());
    let raw = process_text("q -drive file=child.qcow2,format=raw");
    let r = review(&[("p.tsv", raw.as_bytes()), files[0], files[2]]).unwrap();
    assert_eq!(r.attachments[0].reason, "different_format");
}

fn process_text(line: &str) -> String {
    super::process::tests::one(line)
}

#[test]
fn refuses_broken_copies() {
    let good = qcow(&Spec {
        backing: "base.qcow2",
        format: "qcow2",
        points: &[("1", "x")],
        ..PLAIN
    });
    review(&[("a.qcow2", &good)]).unwrap();
    type Edit = (&'static str, fn(&mut Vec<u8>));
    let edits: [Edit; 13] = [
        ("magic", |b| b[0] = 0),
        ("version", |b| put32(b, 4, 4)),
        ("cluster", |b| put32(b, 20, 40)),
        ("size", |b| put64(b, 24, 0)),
        ("unknown feature", |b| put64(b, 72, 1 << 9)),
        ("header", |b| put32(b, 100, 1 << 20)),
        ("backing end", |b| put32(b, 16, 70000)),
        ("backing place", |b| put64(b, 8, u64::MAX)),
        ("extension", |b| put32(b, 108, u32::MAX)),
        ("snapshots", |b| put32(b, 60, u32::MAX)),
        ("snapshot place", |b| put64(b, 64, u64::MAX - 65535)),
        ("snapshot count", |b| put32(b, 60, 2)),
        ("cut", |b| b.truncate(2 * CLUSTER + 20)),
    ];
    for (name, edit) in edits {
        let mut b = good.clone();
        edit(&mut b);
        assert!(review(&[("a.qcow2", &b)]).is_err(), "{name}");
    }
    let base = dir("qcow-pin");
    let mut a = args(&base, &[("a.qcow2", &good)]);
    a[2] = "0".repeat(64);
    assert!(virt_inventory(&a).result.is_none());
    assert!(review(&[("a.qcow2", &good), ("b.qcow2", &good)]).is_err());
}

/// Synthetic copies for the Windows run of the batch.
#[test]
#[ignore = "writes the VIRT-07 media fixture"]
fn qcow_native_fixture() {
    let out = std::path::PathBuf::from(std::env::var("DIFIRO_VIRT_FIXTURE").unwrap());
    for (name, bytes) in [
        ("cycle-a.qcow2", child("cycle-b.qcow2")),
        ("cycle-b.qcow2", child("cycle-a.qcow2")),
        ("orphan.qcow2", child("gone.qcow2")),
        ("json.qcow2", child("json:{\"file\":\"OMIT_SENTINEL\"}")),
    ] {
        std::fs::write(out.join(name), bytes).unwrap();
    }
}
