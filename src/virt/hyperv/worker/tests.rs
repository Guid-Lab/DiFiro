use super::*;
use crate::evtx::{
    binxml::build::{self, T::*, s16},
    sample::*,
};
use lab::src;

const RULE: &str = include_str!("../../../../rules/virt/worker.tsv");
const ALFA: &str = "35339B4C-CB22-4E19-9E92-6718C0F4CBD8";
const BETA: &str = "5C58A107-9092-46E7-A445-FF2FE32FBF02";
const BOX: &str = "5f3671bf-7cc9-4dd8-9010-c05940f51bde";
const MARKER: &str = "OMIT_SENTINEL";
const SEC: u64 = 10_000_000;

#[derive(Clone, Copy)]
struct Ev(u64, u16, u64, &'static str, &'static str);

/// Record, event, seconds, machine name, machine identifier.
fn cycle() -> Vec<Ev> {
    vec![
        Ev(39, 18609, 1, "alfa", ALFA),
        Ev(
            40,
            3086,
            1,
            "alfa",
            "{00350033-0033-0033-3900-420034004300}",
        ),
        Ev(41, 18500, 2, "alfa", ALFA),
        Ev(42, 18516, 4, "alfa", ALFA),
        Ev(43, 18518, 6, "alfa", ALFA),
        Ev(44, 18510, 10, "alfa", ALFA),
        Ev(45, 18596, 12, "alfa", ALFA),
        Ev(46, 18502, 14, "alfa", ALFA),
        Ev(47, 18500, 16, "beta", BETA),
        Ev(48, 18596, 20, BOX, "5F3671BF-7CC9-4DD8-9010-C05940F51BDE"),
    ]
}

fn copy(events: &[Ev], channel: &str, version: u8, guid0: u8) -> Vec<u8> {
    numbered(events, channel, version, guid0, |_, e| e.0)
}

/// `header` gives the record header number, the event keeps its own.
fn numbered(
    events: &[Ev],
    channel: &str,
    version: u8,
    guid0: u8,
    header: fn(u64, &Ev) -> u64,
) -> Vec<u8> {
    const T0: u64 = 134_420_544_000_000_000;
    let text = |name, i| E(name, vec![], vec![Sub(i, 1)]);
    let tree = E(
        "Event",
        vec![("xmlns", vec![Text(NS)])],
        vec![
            E(
                "System",
                vec![],
                vec![
                    E(
                        "Provider",
                        vec![("Name", vec![Text(PROVIDER)]), ("Guid", vec![Sub(0, 15)])],
                        vec![],
                    ),
                    E("EventID", vec![], vec![Sub(1, 6)]),
                    E("Version", vec![], vec![Sub(2, 4)]),
                    E(
                        "TimeCreated",
                        vec![("SystemTime", vec![Sub(3, 17)])],
                        vec![],
                    ),
                    E("EventRecordID", vec![], vec![Sub(4, 10)]),
                    text("Channel", 5),
                    text("Computer", 6),
                    E("Security", vec![("UserID", vec![Text(MARKER)])], vec![]),
                ],
            ),
            E(
                "UserData",
                vec![],
                vec![E(
                    "VmlEventLog",
                    vec![("xmlns", vec![Text(DATA_NS)])],
                    vec![text("VmName", 7), text("VmId", 8)],
                )],
            ),
        ],
    );
    let time = |s: u64| T0 + s * SEC;
    let items = (1..)
        .zip(events)
        .map(|(n, e)| {
            let guid = vec![
                guid0, 0xfa, 0xdd, 0x51, 0xc8, 0xd5, 0x03, 0x48, 0xbe, 0x4b, 0x2e, 0xcb, 0x71,
                0x55, 0x70, 0xfe,
            ];
            (
                header(n, e),
                vec![
                    (15, guid),
                    (6, e.1.to_le_bytes().to_vec()),
                    (4, vec![version]),
                    (17, time(e.2).to_le_bytes().to_vec()),
                    (10, e.0.to_le_bytes().to_vec()),
                    (1, s16(channel)),
                    (1, s16("LAB-VIRT")),
                    (1, s16(e.3)),
                    (1, s16(e.4)),
                ],
            )
        })
        .collect::<Vec<_>>();
    let mut records = build::records_tree(&items, &tree, None);
    for (r, e) in records.iter_mut().zip(events) {
        r.1[16..24].copy_from_slice(&time(e.2).to_le_bytes());
    }
    let mut file = file_header(1, records.last().map_or(1, |r| r.0 + 1), 0);
    file.extend(chunk_of(&records));
    file
}

fn plain(events: &[Ev]) -> Vec<u8> {
    copy(events, CHANNEL, 0, 0x29)
}

/// The same cycle with or without the compute service machine.
pub(in crate::virt) fn sample(compute: bool) -> Vec<u8> {
    let mut events = cycle();
    events.retain(|e| compute || e.3 != BOX);
    plain(&events)
}

#[test]
#[ignore = "prepare a new synthetic file for the VIRT Windows trial"]
fn worker_fixture() {
    use std::io::Write;
    let path = std::env::var_os("DIFIRO_VIRT_FIXTURE").unwrap();
    let mut f = std::fs::File::create_new(path).unwrap();
    f.write_all(&sample(true)).unwrap();
}

fn review(name: &str, copies: &[Vec<u8>], rule: &str) -> Result<Report> {
    let root = dir(&format!("virt-worker-{name}"));
    let files = copies
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let path = write(&root, &format!("{i}.evtx"), b).display().to_string();
            (path, hash(b))
        })
        .collect::<Vec<_>>();
    let refs = files
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect::<Vec<_>>();
    read(&refs, src(rule))
}

fn bounds(r: &Report, id: &str) -> Vec<(Option<usize>, Option<usize>, &'static str, bool)> {
    let m = r
        .machines
        .iter()
        .find(|m| m.vm_id.eq_ignore_ascii_case(id))
        .unwrap();
    m.runs
        .iter()
        .map(|r| (r.begin, r.end, r.boundaries, r.record_gap))
        .collect()
}

#[test]
fn worker_cycle() {
    let r = review("cycle", &[plain(&cycle())], RULE).unwrap();
    assert_eq!(
        r.rows.iter().map(|r| r.action).collect::<Vec<_>>(),
        [
            "start", "pause", "resume", "save", "restore", "stop", "start", "restore"
        ]
    );
    assert_eq!(
        r.inputs[0].other_worker_events,
        BTreeMap::from([(3086, 1), (18609, 1)])
    );
    assert_eq!(
        bounds(&r, ALFA),
        [
            (Some(1), Some(4), "both_in_copy", false),
            (Some(5), Some(6), "both_in_copy", false)
        ]
    );
    assert_eq!(bounds(&r, BETA), [(Some(7), None, "missing_end", false)]);
    assert_eq!(bounds(&r, BOX), [(Some(8), None, "missing_end", false)]);
    assert_eq!(
        r.machines.iter().map(|m| m.name_is_id).collect::<Vec<_>>(),
        [false, false, true]
    );
    assert_eq!(r.vm_execution, "host_start_recorded");
    assert_eq!(r.checkpoints, "not_recorded_in_channel");
    for text in [serde_json::to_string(&r).unwrap(), r.summary()] {
        for needle in [MARKER, "LAB-VIRT", "00350033"] {
            assert!(!text.contains(needle), "{needle}")
        }
    }
}

/// Windows numbers the record headers of an exported channel from 1.
#[test]
fn worker_exported_numbers() {
    let events = cycle();
    let export = numbered(&events, CHANNEL, 0, 0x29, |n, _| n);
    let own = review("own", &[plain(&events)], RULE).unwrap();
    let r = review("export", std::slice::from_ref(&export), RULE).unwrap();
    assert_eq!((own.inputs[0].renumbered, r.inputs[0].renumbered), (0, 10));
    assert_eq!(r.inputs[0].first_record_id, Some(39));
    assert_eq!(r.inputs[0].last_record_id, Some(48));
    assert_eq!(bounds(&r, ALFA), bounds(&own, ALFA));
    for (a, b) in r.rows.iter().zip(&own.rows) {
        assert_eq!((a.record_id, &a.time_utc), (b.record_id, &b.time_utc));
        assert_eq!(a.header_record_id + 38, a.record_id);
    }
    assert!(r.summary().contains("numbers assigned on export: 10"));
    assert!(!own.summary().contains("numbers assigned on export"));
    // The same record in the log and in its export is one record.
    let r = review("both", &[plain(&events[..6]), export], RULE).unwrap();
    assert_eq!(r.rows.iter().filter(|r| r.rotation == "repeat").count(), 4);
    assert!(r.rows.iter().all(|r| r.rotation != "record_conflict"));
}

/// Sequences measured on Windows 11: a guest that restarts and shuts down, a
/// reset from the host and one from inside the guest.
#[test]
fn worker_guest_ends_and_resets() {
    let events = [
        Ev(1, 18500, 1, "alfa", ALFA),
        Ev(2, 18514, 2, "alfa", ALFA),
        Ev(3, 18512, 3, "alfa", ALFA),
        Ev(4, 18508, 4, "alfa", ALFA),
        Ev(5, 18500, 5, BOX, BOX),
        Ev(6, 18515, 6, BOX, BOX),
        Ev(7, 18500, 7, "beta", BETA),
        Ev(8, 18504, 8, "beta", BETA),
    ];
    let r = review("guest", &[plain(&events)], RULE).unwrap();
    assert_eq!(
        r.rows.iter().map(|r| r.action).collect::<Vec<_>>(),
        [
            "start",
            "guest_reset",
            "reset",
            "guest_stop",
            "start",
            "guest_restart",
            "start"
        ]
    );
    assert_eq!(
        bounds(&r, ALFA),
        [(Some(1), Some(4), "both_in_copy", false)]
    );
    assert_eq!(bounds(&r, BOX), [(Some(5), Some(6), "both_in_copy", false)]);
    // The layout of 18504 was not measured, so the end stays unknown.
    assert_eq!(bounds(&r, BETA), [(Some(7), None, "missing_end", false)]);
    assert_eq!(
        r.inputs[0].other_worker_events,
        BTreeMap::from([(18504, 1)])
    );
    let old = "difiro.virt-worker-scope/1\t1\nstart\nrestore\npause\nresume\nsave\nstop\n";
    let r = review("guest-old", &[plain(&events)], old).unwrap();
    assert!(
        r.machines
            .iter()
            .all(|m| m.runs_state == "boundaries_outside_scope")
    );
}

#[test]
fn worker_rotation_and_conflict() {
    let all = cycle();
    // The archive and the current log overlap by two records.
    let r = review("rotation", &[plain(&all[..6]), plain(&all[4..])], RULE).unwrap();
    assert_eq!(
        r.rows.iter().map(|r| r.rotation).collect::<Vec<_>>(),
        [
            "single", "single", "retained", "retained", "repeat", "repeat", "single", "single",
            "single", "single"
        ]
    );
    assert_eq!(
        bounds(&r, ALFA),
        [
            (Some(1), Some(4), "both_in_copy", false),
            (Some(7), Some(8), "both_in_copy", false)
        ]
    );
    let mut changed = all[4..].to_vec();
    changed[1].2 += 1;
    let r = review("conflict", &[plain(&all[..6]), plain(&changed)], RULE).unwrap();
    assert_eq!(
        r.rows
            .iter()
            .filter(|r| r.rotation == "record_conflict")
            .count(),
        2
    );
    let m = &r.machines[0];
    assert_eq!(
        (m.vm_id.as_str(), m.runs_state, m.runs.len()),
        (ALFA, "record_conflict", 0)
    );
    let one = plain(&all);
    assert!(review("twice", &[one.clone(), one], RULE).is_err());
}

#[test]
fn worker_gaps_and_clock() {
    let mut events = vec![
        Ev(10, 18502, 5, "alfa", ALFA),
        Ev(11, 18500, 6, "alfa", ALFA),
        Ev(12, 18500, 9, "alfa", ALFA),
        Ev(20, 18502, 7, "alfa", ALFA),
    ];
    // One copy with missing numbers is refused, two copies show the gap.
    assert!(review("holes", &[plain(&events)], RULE).is_err());
    let copies = [plain(&events[..3]), plain(&events[3..])];
    let r = review("gaps", &copies, RULE).unwrap();
    assert_eq!(
        bounds(&r, ALFA),
        [
            (None, Some(1), "missing_begin", false),
            (Some(2), None, "missing_end", false),
            (Some(3), Some(4), "reversed", true)
        ]
    );
    assert_eq!(r.rows[3].clock, "earlier_than_previous_record");
    events.truncate(1);
    let r = review("no-start", &[plain(&events)], RULE).unwrap();
    assert_eq!(r.vm_execution, "not_established");
}

#[test]
fn worker_rejects_foreign_layouts() {
    let one = [Ev(1, 18500, 1, "alfa", ALFA)];
    for (bytes, reason) in [
        (copy(&one, "Security", 0, 0x29), "other_channel"),
        (copy(&one, CHANNEL, 1, 0x29), "unsupported_version"),
        (copy(&one, CHANNEL, 0, 0x28), "identity_conflict"),
        (
            plain(&[Ev(1, 18500, 1, "alfa", "{35339B4C}")]),
            "machine_id_invalid",
        ),
        (plain(&[Ev(1, 18500, 1, " alfa", ALFA)]), "metadata_invalid"),
    ] {
        let r = review(reason, &[bytes], RULE).unwrap();
        assert!(r.rows.is_empty() && r.machines.is_empty());
        assert_eq!(r.inputs[0].skipped, BTreeMap::from([(reason, 1)]));
        assert_eq!(r.vm_execution, "not_established");
    }
    let narrow = "difiro.virt-worker-scope/1\t2\nstart\n";
    let r = review("narrow", &[plain(&cycle())], narrow).unwrap();
    assert_eq!(r.rows.len(), 2);
    assert_eq!(r.inputs[0].skipped["outside_scope"], 6);
    assert!(
        r.machines
            .iter()
            .all(|m| m.runs_state == "boundaries_outside_scope" && m.runs.is_empty())
    );
    assert!(review("none", &[], RULE).is_err());
    for bad in [
        "difiro.virt-worker-scope/1\t2\nsnapshot\n",
        "difiro.virt-worker-scope/1\t2\n",
    ] {
        assert!(review("scope", &[plain(&cycle())], bad).is_err());
    }
}

#[test]
fn worker_page_integrity() {
    use crate::interface::virt_inventory;
    let root = dir("virt-worker-check");
    let mut bytes = plain(&cycle());
    let page = root.0.join("page.html");
    let mut args = vec![
        "virt-inventory".into(),
        write(&root, "input.evtx", &bytes).display().to_string(),
        hash(&bytes),
        write(&root, "worker.tsv", RULE.as_bytes())
            .display()
            .to_string(),
        hash(RULE.as_bytes()),
        "--html".into(),
        page.display().to_string(),
    ];
    let r = virt_inventory(&args);
    assert_eq!(r.code, 6);
    let text = std::fs::read_to_string(&page).unwrap();
    assert!(!text.contains(MARKER));
    args[5] = "--check".into();
    args.push(r.report_sha256.unwrap());
    assert_eq!(virt_inventory(&args).code, 6);
    for (from, to) in [("missing_end", "both_in_copy"), (ALFA, BETA)] {
        let fake = text.replace(from, to);
        assert_ne!(text, fake);
        std::fs::write(&page, &fake).unwrap();
        args[7] = hash(fake.as_bytes());
        assert!(virt_inventory(&args).report_error.is_some());
    }
    bytes[5000] ^= 1;
    std::fs::write(&args[1], &bytes).unwrap();
    assert_eq!(virt_inventory(&args).code, 4);
    args[2] = hash(&bytes);
    assert_eq!(virt_inventory(&args).code, 4);
}
