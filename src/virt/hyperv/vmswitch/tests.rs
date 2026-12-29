use super::*;
use crate::evtx::{
    binxml::build::{self, T, T::*, s16},
    sample::*,
};
use lab::src;
use vmcx::tests::{ONE, VM, object};

const RULE: &str = include_str!("../../../../rules/virt/vmswitch.tsv");
const CARD: &str = "22C9F949-CB48-4E25-8CFC-6BA8B75FD8F9";
const SPARE: &str = "1FB69A52-3C61-43C8-8930-894D879C9DB0";
const HOST: &str = "0D9BD4A1-6A3C-4F0C-9D55-0A6C6A1B7C11";
const LAN: &str = "06DFFDF5-0B1E-4B7B-9A77-6D7F6C0B9A01";
const NAT: &str = "1008A35B-52C5-4D9C-8E31-7C2F0B9D7E02";
const PORT: &str = "7A1C2E3F-1111-4222-8333-944445555666";
const NAME: &str = "OMIT_SENTINEL_NAME";
const MARKER: &str = "OMIT_SENTINEL_SID";

type Data = Vec<(&'static str, String)>;

#[derive(Clone)]
struct Ev {
    record: u64,
    second: u64,
    id: u16,
    data: Data,
}

fn pair(name: &'static str, value: &str) -> [(&'static str, String); 2] {
    let length = match name {
        "NicName" => "NicNameLen",
        "NicFName" => "NicFNameLen",
        "PortName" => "PortNameLen",
        "PortFName" => "PortFNameLen",
        "SwitchName" => "SwitchNameLen",
        _ => "SwitchFNameLen",
    };
    // Windows writes 1 for the empty port of a disconnection.
    let len = value.len().max(usize::from(name == "PortName"));
    [(length, len.to_string()), (name, value.to_owned())]
}

fn nic(vm: &str, card: &str) -> String {
    format!("{vm}--{card}")
}

fn on(record: u64, nic: &str, switch: &str) -> Ev {
    let data = [
        pair("NicName", nic),
        pair("NicFName", NAME),
        pair("PortName", PORT),
        pair("PortFName", ""),
        pair("SwitchName", switch),
        pair("SwitchFName", NAME),
    ];
    event(record, 232, data.concat())
}

fn off(record: u64, nic: &str, port: &str) -> Ev {
    let data = [pair("NicName", nic), pair("PortName", port)];
    event(record, 234, data.concat())
}

fn turn(record: u64, nic: &str, operation: &str) -> Ev {
    let mut data = [pair("NicName", nic), pair("NicFName", NAME)].concat();
    data.push(("Operation", operation.into()));
    data.push(("NicInstanceId", format!("{{{PORT}}}")));
    event(record, 233, data)
}

fn event(record: u64, id: u16, data: Data) -> Ev {
    Ev {
        record,
        second: record,
        id,
        data,
    }
}

/// One chunk for each record: every event number has its own template.
fn file(events: &[Ev], channel: &str, version: u8) -> Vec<u8> {
    let mut out = file_header(events.len() as u16, events.len() as u64 + 1, 0);
    for (n, e) in (1..).zip(events) {
        let mut values = vec![
            (15, lab_guid()),
            (6, e.id.to_le_bytes().to_vec()),
            (4, vec![version]),
            (17, time(e).to_le_bytes().to_vec()),
            (10, e.record.to_le_bytes().to_vec()),
            (1, s16(channel)),
            (1, s16("LAB-VIRT")),
        ];
        let data = e
            .data
            .iter()
            .map(|(name, value)| {
                let child = if value.is_empty() {
                    vec![]
                } else {
                    values.push((1, s16(value)));
                    vec![Sub(values.len() as u16 - 1, 1)]
                };
                E("Data", vec![("Name", vec![Text(name)])], child)
            })
            .collect::<Vec<T>>();
        let item = |name, i, kind| E(name, vec![], vec![Sub(i, kind)]);
        let system = vec![
            E(
                "Provider",
                vec![
                    ("Name", vec![Text(LOG.provider)]),
                    ("Guid", vec![Sub(0, 15)]),
                ],
                vec![],
            ),
            item("EventID", 1, 6),
            item("Version", 2, 4),
            E(
                "TimeCreated",
                vec![("SystemTime", vec![Sub(3, 17)])],
                vec![],
            ),
            item("EventRecordID", 4, 10),
            item("Channel", 5, 1),
            item("Computer", 6, 1),
            E("Security", vec![("UserID", vec![Text(MARKER)])], vec![]),
        ];
        let tree = E(
            "Event",
            vec![("xmlns", vec![Text(log::NS)])],
            vec![E("System", vec![], system), E("EventData", vec![], data)],
        );
        let mut records = build::records_tree(&[(n, values)], &tree, None);
        records[0].1[16..24].copy_from_slice(&time(e).to_le_bytes());
        out.extend(chunk_of(&records));
    }
    out
}

fn lab_guid() -> Vec<u8> {
    vec![
        0x66, 0x0d, 0xdc, 0x67, 0x95, 0x36, 0xc0, 0x47, 0x96, 0x42, 0x33, 0xf7, 0x6f, 0x7b, 0xd7,
        0xad,
    ]
}

fn time(e: &Ev) -> u64 {
    134_420_544_000_000_000 + e.second * 10_000_000
}

fn plain(events: &[Ev]) -> Vec<u8> {
    file(events, "System", 0)
}

fn machine() -> Vec<u8> {
    object(
        VM,
        None,
        Some(&[ONE]),
        &[(CARD, Some(LAN)), (SPARE, Some(NAT))],
    )
}

fn journey() -> Vec<Ev> {
    let vm = nic(VM, CARD);
    vec![
        on(10, HOST, NAT),
        turn(11, HOST, "7"),
        event(12, 67, vec![]),
        on(13, &vm, LAN),
        turn(14, &vm, "7"),
        turn(15, &vm, "8"),
        off(16, &vm, ""),
        on(17, &nic(ONE, CARD), LAN),
    ]
}

fn review(name: &str, copies: &[Vec<u8>], rule: &str) -> Result<Report> {
    let root = dir(&format!("virt-vmswitch-{name}"));
    let files = copies
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let path = write(&root, &format!("{i}.bin"), b).display().to_string();
            (path, hash(b))
        })
        .collect::<Vec<_>>();
    let refs = files
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect::<Vec<_>>();
    read(&refs, src(rule))
}

fn states(r: &Report) -> Vec<(&str, &'static str, &[usize])> {
    r.links
        .iter()
        .map(|l| (l.adapter_id.as_str(), l.state, l.rows.as_slice()))
        .collect()
}

#[test]
fn configuration_connection_and_traffic_stay_apart() {
    let r = review("journey", &[plain(&journey()), machine()], RULE).unwrap();
    assert_eq!(
        states(&r),
        [
            (CARD, "connection_recorded", &[3, 4, 5, 6][..]),
            (SPARE, "configured_only", &[][..]),
        ]
    );
    assert_eq!((r.state, r.traffic), ("incomplete", "not_established"));
    assert_eq!((r.nat, r.folders), ("not_in_sources", "not_in_sources"));
    assert_eq!(r.host_rows, [1, 2]);
    assert_eq!(r.rows_without_config, [7]);
    assert_eq!(r.rows[5].event.port_id, None);
    assert_eq!(r.rows[5].event.action, "disconnected");
    assert_eq!(r.inputs[0].skipped["other_event"], 1);
    assert_eq!(r.inputs[0].other_switch_events[&67], 1);
    assert_eq!(r.inputs[0].renumbered, 8);
    assert_eq!(r.configs[0].other_ethernet, 1);
    assert_eq!(r.shared_switches.len(), 1);
    assert_eq!(r.shared_switches[0].switch_id, LAN);
    assert_eq!(r.shared_switches[0].use_attribution, "not_possible");
    let json = serde_json::to_string(&r).unwrap() + &r.summary();
    for hidden in ["OMIT_SENTINEL", "SERIAL-CANARY", "LAB-VIRT"] {
        assert!(!json.contains(hidden), "{hidden}");
    }
}

#[test]
fn a_different_switch_or_only_an_operation_is_named() {
    let vm = nic(VM, CARD);
    let r = review("other", &[machine(), plain(&[on(1, &vm, NAT)])], RULE).unwrap();
    assert_eq!(states(&r)[0].1, "connection_to_other_switch_recorded");
    let r = review("only", &[machine(), plain(&[turn(1, &vm, "7")])], RULE).unwrap();
    assert_eq!(states(&r)[0].1, "only_operation_recorded");
    let narrow = "difiro.virt-vmswitch-scope/1\t1\nstarted\n";
    let r = review("scope", &[machine(), plain(&journey())], narrow).unwrap();
    assert_eq!(states(&r)[0].1, "connections_outside_scope");
    assert_eq!(r.rows.len(), 2);
    assert_eq!(r.inputs[0].skipped["outside_scope"], 5);
}

#[test]
fn a_checkpoint_file_does_not_lend_its_adapter() {
    let point = object(ONE, None, None, &[(CARD, Some(LAN))]);
    let r = review("point", &[point, plain(&journey())], RULE).unwrap();
    assert_eq!(states(&r)[0].1, "checkpoint_without_machine_id");
    assert_eq!(r.links[0].vm_id, "");
}

#[test]
fn copies_of_one_record_are_kept_and_conflicts_named() {
    let vm = nic(VM, CARD);
    let first = [on(1, &vm, LAN), off(2, &vm, "")];
    let later = [first[1].clone(), turn(3, &vm, "7")];
    let r = review("rotate", &[plain(&first), plain(&later), machine()], RULE).unwrap();
    let kept = r.rows.iter().map(|r| r.rotation).collect::<Vec<_>>();
    assert_eq!(kept, ["single", "retained", "repeat", "single"]);
    assert_eq!(states(&r)[0].1, "connection_recorded");
    let forged = [on(1, &vm, NAT), turn(3, &vm, "7")];
    let r = review(
        "conflict",
        &[plain(&first), plain(&forged), machine()],
        RULE,
    )
    .unwrap();
    assert_eq!(states(&r)[0].1, "record_conflict");
}

#[test]
fn unmeasured_layouts_are_skipped_with_a_reason() {
    let vm = nic(VM, CARD);
    let mut length = on(1, &vm, LAN);
    length.data[0].1 = "36".into();
    let mut order = on(2, &vm, LAN);
    order.data.swap(0, 1);
    let mut extra = turn(3, &vm, "7");
    extra.data.push(("Extra", "1".into()));
    let events = [
        length,
        order,
        extra,
        turn(4, &vm, "9"),
        on(5, "lab-adapter", LAN),
        on(6, &vm, ""),
    ];
    let r = review("layout", &[plain(&events), machine()], RULE).unwrap();
    assert_eq!(r.rows.len(), 0);
    let skipped = &r.inputs[0].skipped;
    assert_eq!(skipped["metadata_invalid"], 4);
    assert_eq!(skipped["other_operation"], 1);
    assert_eq!(skipped["identifier_invalid"], 1);
    let r = review(
        "version",
        &[file(&[on(1, &vm, LAN)], "System", 1), machine()],
        RULE,
    )
    .unwrap();
    assert_eq!(r.inputs[0].skipped["unsupported_version"], 1);
    let r = review(
        "channel",
        &[file(&[on(1, &vm, LAN)], "Security", 0), machine()],
        RULE,
    )
    .unwrap();
    assert_eq!(r.inputs[0].skipped["other_channel"], 1);
}

#[test]
fn wrong_sets_are_refused() {
    let log = plain(&journey());
    assert!(review("no-config", std::slice::from_ref(&log), RULE).is_err());
    assert!(review("no-log", &[machine()], RULE).is_err());
    assert!(review("twice", &[machine(), machine(), log.clone()], RULE).is_err());
    assert!(review("log-twice", &[machine(), log.clone(), log.clone()], RULE).is_err());
    let bad = "difiro.virt-vmswitch-scope/1\t1\ntraffic\n";
    assert!(review("rule", &[machine(), log.clone()], bad).is_err());
    let root = dir("virt-vmswitch-pin");
    let a = write(&root, "a.evtx", &log).display().to_string();
    let b = write(&root, "b.vmcx", &machine()).display().to_string();
    let (good, zero) = (hash(&machine()), "0".repeat(64));
    assert!(read(&[(&a, &zero), (&b, &good)], src(RULE)).is_err());
    assert!(read(&[(&a, &hash(&log)), (&b, &zero)], src(RULE)).is_err());
}
