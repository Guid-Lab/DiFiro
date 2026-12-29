use super::*;
use crate::evtx::{
    binxml::build::{self, T::*, s16},
    sample::*,
};
use lab::src;
const RULE: &str = include_str!("../../../rules/virt/audit.tsv");
const MARKER: &str = "OMIT_SENTINEL";

fn fixture(count: u64, broken: Option<u64>) -> Vec<u8> {
    let mut file = file_header(u16::from(count > 0), count + 1, 0);
    if count == 0 {
        return file;
    }
    let data = |name, idx| E("Data", vec![("Name", vec![Text(name)])], vec![Sub(idx, 1)]);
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
                        vec![("Name", vec![Sub(0, 1)]), ("Guid", vec![Sub(1, 15)])],
                        vec![],
                    ),
                    E("EventID", vec![], vec![Sub(2, 6)]),
                    E("Version", vec![], vec![Sub(3, 4)]),
                    E(
                        "TimeCreated",
                        vec![("SystemTime", vec![Sub(4, 17)])],
                        vec![],
                    ),
                    E("EventRecordID", vec![], vec![Sub(5, 10)]),
                    E("Channel", vec![], vec![Sub(6, 1)]),
                    E("Computer", vec![], vec![Sub(7, 1)]),
                ],
            ),
            E(
                "EventData",
                vec![],
                vec![
                    data("ProcessId", 8),
                    data("NewProcessName", 9),
                    data("CommandLine", 10),
                    data("NewProcessId", 11),
                ],
            ),
        ],
    );
    let items = (1..=count)
        .map(|id| {
            let mut guid = vec![
                0x25, 0x96, 0x84, 0x54, 0x78, 0x54, 0x94, 0x49, 0xa5, 0xba, 0x3e, 0x3b, 3, 0x28,
                0xc3, 0x0d,
            ];
            if id == 3 {
                guid[15] ^= 1
            }
            let image = match id {
                2 => WORKER,
                4 => r"C:\Other\WindowsSandbox.exe",
                _ => LAUNCHER,
            };
            let event: u16 = if id == 5 { 4689 } else { 4688 };
            (
                id,
                vec![
                    (
                        1,
                        s16(if id == 6 {
                            "Other"
                        } else {
                            evtx::accounts::PROVIDER
                        }),
                    ),
                    (15, guid),
                    (6, event.to_le_bytes().to_vec()),
                    (4, vec![if id == 7 { 1 } else { 2 }]),
                    (17, 134_420_544_000_000_000u64.to_le_bytes().to_vec()),
                    (10, (id + 900).to_le_bytes().to_vec()),
                    (1, s16(if id == 8 { "System" } else { "Security" })),
                    (1, s16("LAB-VIRT")),
                    (1, s16("0xff")),
                    (1, s16(image)),
                    (1, s16(MARKER)),
                    (1, s16(if id == 9 { "0x0" } else { "0x2bc" })),
                ],
            )
        })
        .collect::<Vec<_>>();
    file.extend(chunk_of(&build::records_tree(&items, &tree, broken)));
    file
}

#[test]
#[ignore = "prepare a new synthetic file for the VIRT Windows trial"]
fn audit_fixture() {
    use std::io::Write;
    let path = std::env::var_os("DIFIRO_VIRT_FIXTURE").unwrap();
    let mut f = std::fs::File::create_new(path).unwrap();
    f.write_all(&fixture(9, None)).unwrap();
}

#[test]
fn audit_records() {
    let root = dir("virt-audit");
    let bytes = fixture(9, None);
    let path = write(&root, "input.evtx", &bytes).display().to_string();
    let report = read(&path, &hash(&bytes), src(RULE)).unwrap();
    assert_eq!(
        report.rows.iter().map(|r| r.status).collect::<Vec<_>>(),
        [
            "sandbox_launcher",
            "shared_worker",
            "identity_conflict",
            "other_image",
            "other_event",
            "identity_conflict",
            "identity_conflict",
            "identity_conflict",
            "metadata_invalid"
        ]
    );
    for (i, row) in report.rows.iter().enumerate() {
        if i >= 2 {
            assert!(row.observation.is_none());
            continue;
        }
        let o = row.observation.as_ref().unwrap();
        assert_eq!(o.event_record_id, (901 + i).to_string());
        assert!(matches!(
            o.detail,
            Detail::Process {
                new_process_id: 700
            }
        ));
        assert_eq!(o.computer_sha256, hash(b"LAB-VIRT"));
    }
    for text in [serde_json::to_string(&report).unwrap(), report.summary()] {
        for needle in [MARKER, "LAB-VIRT", "WindowsSandbox.exe", "CommandLine"] {
            assert!(!text.contains(needle))
        }
    }
    let narrow = read(
        &path,
        &hash(&bytes),
        src(&RULE.replace("shared_worker\n", "")),
    )
    .unwrap();
    assert_eq!(narrow.rows[1].status, "outside_scope");
    assert!(narrow.rows[1].observation.is_none());
}

#[test]
fn audit_batch_page() {
    use crate::virt::hyperv::tests::{STORAGE_VERSION, storage_page};

    let root = dir("virt-audit-page");
    let bytes = fixture(9, None);
    let pin = "c3bf31efa0d33fd8b1a46a426db500a42247278ebc70888da68dffe68edc0925";
    assert_eq!(hash(&bytes), pin);
    let input = write(&root, "sample.evtx", &bytes).display().to_string();
    let mut report = read(
        &input,
        pin,
        Source {
            path: r"D:\virt-audit.tsv".into(),
            ..src(RULE)
        },
    )
    .unwrap();
    assert_eq!(report.input_path, input);
    // Replace only the temporary label and build version for New-ProcessAuditPage.
    report.input_path = r"C:\Users\labtest\lab-virt-24-42-audit.evtx".into();
    report.version = STORAGE_VERSION;
    assert_eq!(
        storage_page(&report, &report.summary()),
        "9ad57df17e7cb13065900087d8ccdc9ef4040afc2ffea37740ee9e2496dba738"
    );
}

// Independent complete page hashes from New-NetworkAuditPage (VIRT-09).
#[test]
fn network_audit_batch_pages() {
    use crate::virt::hyperv::tests::{STORAGE_VERSION, storage_page};

    let root = dir("virt-network-audit-pages");
    for (kind, bytes, rule, pin, page) in [
        (
            "share",
            share_bytes(),
            SHARE_RULE,
            "5615d3f2959073dcf620c00e696e7a385ee0a228216f6319e6c24a9c30d87c72",
            "d15a921949d092eda353a118006bd156fb1f41d84b6d385554aa80eacdf7e437",
        ),
        (
            "filter",
            filter_bytes(),
            FILTER_RULE,
            "fdedb1bb7b5e49fae58b6c6b376e5aee9ed5fba4ffb1885110ea8c6a2716828b",
            "814a09d11ab9b2b3cbfa88966545e478db3879d445dddf49aa6158d1c2fb084f",
        ),
    ] {
        assert_eq!(hash(&bytes), pin);
        let input = write(&root, &format!("{kind}.evtx"), &bytes)
            .display()
            .to_string();
        let mut report = read(
            &input,
            pin,
            Source {
                path: format!(r"D:\virt-{kind}.tsv"),
                ..src(rule)
            },
        )
        .unwrap();
        assert_eq!(report.input_path, input);
        report.input_path = format!(r"C:\Users\labtest\lab-virt-24-42-{kind}.evtx");
        report.version = STORAGE_VERSION;
        assert_eq!(storage_page(&report, &report.summary()), page, "{kind}");
    }
}

#[test]
fn audit_ambiguity() {
    let bytes = fixture(1, None);
    let c = &bytes[evtx::HEADER_BLOCK..];
    let (chunk, recs) = evtx::chunks::check(c, 0, evtx::HEADER_BLOCK as u64, 1);
    let d = evtx::report::decode_record(c, &chunk, &recs[0]);
    let root = evtx::binxml::root_element(d.nodes.as_ref().unwrap()).unwrap();
    let selected = BTreeSet::from(["sandbox_launcher"]);
    let status = |e: &Element| {
        classify(e, recs[0].written.utc.as_deref(), &selected, Kind::Process).unwrap_err()
    };
    for index in 0..2 {
        let mut x = root.clone();
        x.children.push(x.children[index].clone());
        assert!(matches!(
            status(&x),
            "identity_conflict" | "metadata_invalid"
        ));
        x.children.pop();
        let Node::Element(block) = &x.children[index] else {
            panic!()
        };
        for i in 0..block.children.len() {
            let mut y = x.clone();
            let Node::Element(b) = &mut y.children[index] else {
                panic!()
            };
            b.children.push(b.children[i].clone());
            assert!(matches!(
                status(&y),
                "identity_conflict" | "metadata_invalid"
            ));
        }
    }
    let mut x = root.clone();
    let Node::Element(s) = &mut x.children[0] else {
        panic!()
    };
    s.children
        .retain(|n| !matches!(n,Node::Element(e) if e.name=="Channel"));
    assert_eq!(status(&x), "channel_missing");
    assert_eq!(
        classify(root, None, &selected, Kind::Process).unwrap_err(),
        "metadata_invalid"
    );
}

#[test]
fn audit_limits() {
    let root = dir("virt-audit-limit");
    for (n, broken) in [(0, None), (64, Some(2)), (65, None)] {
        let bytes = fixture(n, broken);
        let path = write(&root, &format!("{n}.evtx"), &bytes)
            .display()
            .to_string();
        let result = read(&path, &hash(&bytes), src(RULE));
        if n > 64 {
            assert!(result.is_err());
            continue;
        }
        let r = result.unwrap();
        assert_eq!(r.rows.len(), n as usize);
        if n > 0 {
            assert_eq!(r.rows[1].status, "undecoded");
            assert_eq!(r.rows[2].status, "identity_conflict")
        }
    }
}

#[test]
fn audit_integrity() {
    integrity(fixture(9, None), RULE, "not_established");
}

#[test]
fn share_integrity() {
    integrity(share_bytes(), SHARE_RULE, "denied");
}

fn integrity(mut bytes: Vec<u8>, rule: &str, needle: &str) {
    use crate::interface::virt_inventory;
    let root = dir(&format!("virt-audit-check-{needle}"));

    let page = root.0.join("page.html");
    let mut args = vec![
        "virt-inventory".into(),
        write(&root, "input.evtx", &bytes).display().to_string(),
        hash(&bytes),
        write(&root, "audit.tsv", rule.as_bytes())
            .display()
            .to_string(),
        hash(rule.as_bytes()),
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
    let fake = text.replace(needle, "confirmed");
    assert_ne!(text, fake);
    std::fs::write(&page, &fake).unwrap();
    args[7] = hash(fake.as_bytes());
    assert!(virt_inventory(&args).report_error.is_some());
    bytes[5000] ^= 1;
    std::fs::write(&args[1], &bytes).unwrap();
    assert_eq!(virt_inventory(&args).code, 4);
    args[2] = hash(&bytes);
    assert!(read(&args[1], &args[2], src(rule)).is_err());
}

const SHARE_RULE: &str = include_str!("../../../rules/virt/share.tsv");
fn share_bytes() -> Vec<u8> {
    let mut file = file_header(3, 13, 0);
    for (group, event) in [5140u16, 5145, 4663].into_iter().enumerate() {
        let mut names = vec!["ObjectType", "SubjectLogonId", "AccessMask"];
        if event == 4663 {
            names.extend(["ObjectName", "HandleId"])
        } else {
            names.extend(["ShareName", "ShareLocalPath", "IpAddress"]);
            if event == 5145 {
                names.extend(["RelativeTargetName", "AccessReason"])
            }
        }
        let tree = security_tree(&names);
        let items = (0..4)
            .map(|pos| {
                let id = 1 + (group * 4 + pos) as u64;
                let mut guid = vec![
                    0x25, 0x96, 0x84, 0x54, 0x78, 0x54, 0x94, 0x49, 0xa5, 0xba, 0x3e, 0x3b, 3,
                    0x28, 0xc3, 0x0d,
                ];
                if id == 4 {
                    guid[0] ^= 1
                }
                let flags = 0x8000000000000000u64 | ([2u64, 1, 0, 3][pos] << 52);
                let mut vals = vec![
                    (1, s16(evtx::accounts::PROVIDER)),
                    (15, guid),
                    (6, event.to_le_bytes().to_vec()),
                    (4, vec![u8::from(event != 5145)]),
                    (17, 134_420_544_000_000_000u64.to_le_bytes().to_vec()),
                    (10, (id + 900).to_le_bytes().to_vec()),
                    (1, s16("Security")),
                    (1, s16("LAB-SHARE")),
                    (21, flags.to_le_bytes().to_vec()),
                ];
                for name in &names {
                    vals.push((
                        1,
                        s16(match *name {
                            "ObjectType" if id == 12 => "Key",
                            "ObjectType" => "File",
                            "SubjectLogonId" => "0x1234",
                            "AccessMask" => ["0x1", "0x100081", "0x6"][group],
                            "HandleId" => "0x1122",
                            "IpAddress" => "192.0.2.77",
                            _ => MARKER,
                        }),
                    ));
                }
                (id, vals)
            })
            .collect::<Vec<_>>();
        file.extend(chunk_of(&build::records_tree(&items, &tree, None)));
    }
    file
}

#[test]
#[ignore = "generate a synthetic share slice for the VIRT trial"]
fn share_fixture() {
    use std::io::Write;
    let path = std::env::var_os("DIFIRO_VIRT_FIXTURE").unwrap();
    std::fs::File::create_new(path)
        .unwrap()
        .write_all(&share_bytes())
        .unwrap();
}

#[test]
fn share_records() {
    let root = dir("virt-share");
    let bytes = share_bytes();
    let path = write(&root, "input.evtx", &bytes).display().to_string();
    let report = read(&path, &hash(&bytes), src(SHARE_RULE)).unwrap();
    assert_eq!(report.rows.len(), 12);
    for (i, r) in report.rows.iter().enumerate() {
        let group = i / 4;
        let expected = match i {
            3 => "identity_conflict",
            7 | 9 => "outcome_conflict",
            11 => "other_object",
            _ => share::ROLES[group],
        };
        assert_eq!(r.status, expected);
        if !share::ROLES.contains(&expected) {
            assert!(r.observation.is_none());
            continue;
        }
        let o = r.observation.as_ref().unwrap();
        let Detail::Access {
            event_id,
            event_version,
            access_mask,
            outcome,
        } = o.detail
        else {
            panic!()
        };
        assert_eq!(event_id, [5140, 5145, 4663][group]);
        assert_eq!(event_version, [1, 0, 1][group]);
        assert_eq!(access_mask, [1, 0x100081, 6][group]);
        assert_eq!(outcome, ["success", "denied", "unknown"][i % 4]);
    }
    for text in [serde_json::to_string(&report).unwrap(), report.summary()] {
        for needle in [
            MARKER,
            "192.0.2.77",
            "LAB-SHARE",
            "0x1234",
            "0x1122",
            "ShareLocalPath",
        ] {
            assert!(!text.contains(needle))
        }
    }
    let narrow = read(
        &path,
        &hash(&bytes),
        src("difiro.virt-share-scope/1\t2\nshare_access_check\n"),
    )
    .unwrap();
    assert_eq!(narrow.rows[0].status, "outside_scope");
    assert!(narrow.rows[0].observation.is_none());
    assert_eq!(narrow.rows[4].status, "share_access_check");
    assert!(
        read(&path, &hash(&bytes), src(RULE))
            .unwrap()
            .rows
            .iter()
            .all(|r| r.status == "other_event")
    );
}

#[test]
fn share_fields() {
    let bytes = share_bytes();
    for (group, event) in [5140, 5145, 4663].into_iter().enumerate() {
        let start = evtx::HEADER_BLOCK + group * evtx::CHUNK_SIZE;
        let c = &bytes[start..start + evtx::CHUNK_SIZE];
        let (chunk, recs) = evtx::chunks::check(c, group as _, start as u64, 3);
        let d = evtx::report::decode_record(c, &chunk, &recs[0]);
        let root = evtx::binxml::root_element(d.nodes.as_ref().unwrap()).unwrap();
        let sys = unique(root, "System").unwrap();
        let data = unique(root, "EventData").unwrap();
        for i in 0..data.children.len() {
            let mut copy = data.clone();
            copy.children.push(copy.children[i].clone());
            assert!(share::access(sys, &copy, event).is_err());
            copy.children.pop();
            let Node::Element(missing) = copy.children.remove(i) else {
                panic!()
            };
            assert_eq!(
                share::access(sys, &copy, event).is_ok(),
                missing.attribute("Name") == Some("IpAddress")
            );
        }
        for bad in ["0x0", "0x100000000", "0x+1", "1", "0x", "0x1 "] {
            let mut copy = data.clone();
            let Node::Element(mask) = &mut copy.children[2] else {
                panic!()
            };
            mask.children = vec![Node::Text(bad.into())];
            assert!(share::access(sys, &copy, event).is_err());
        }
        let mut s = sys.clone();
        let k = s.children.pop().unwrap();
        assert!(matches!(
            share::access(&s, data, event).unwrap().1,
            Detail::Access {
                outcome: "unknown",
                ..
            }
        ));
        s.children.extend([k.clone(), k]);
        assert!(share::access(&s, data, event).is_err());
    }
}

fn security_tree(names: &[&'static str]) -> build::T<'static> {
    E(
        "Event",
        vec![("xmlns", vec![Text(NS)])],
        vec![
            E(
                "System",
                vec![],
                vec![
                    E(
                        "Provider",
                        vec![("Name", vec![Sub(0, 1)]), ("Guid", vec![Sub(1, 15)])],
                        vec![],
                    ),
                    E("EventID", vec![], vec![Sub(2, 6)]),
                    E("Version", vec![], vec![Sub(3, 4)]),
                    E(
                        "TimeCreated",
                        vec![("SystemTime", vec![Sub(4, 17)])],
                        vec![],
                    ),
                    E("EventRecordID", vec![], vec![Sub(5, 10)]),
                    E("Channel", vec![], vec![Sub(6, 1)]),
                    E("Computer", vec![], vec![Sub(7, 1)]),
                    E("Keywords", vec![], vec![Sub(8, 21)]),
                ],
            ),
            E(
                "EventData",
                vec![],
                names
                    .iter()
                    .enumerate()
                    .map(|(i, name)| {
                        E(
                            "Data",
                            vec![("Name", vec![Text(name)])],
                            vec![Sub(9 + i as u16, 1)],
                        )
                    })
                    .collect(),
            ),
        ],
    )
}

const FILTER_RULE: &str = include_str!("../../../rules/virt/filter.tsv");

fn filter_bytes() -> Vec<u8> {
    let mut file = file_header(2, 13, 0);
    let tree = security_tree(&[
        "ProcessID",
        "Application",
        "Direction",
        "SourceAddress",
        "SourcePort",
        "DestAddress",
        "DestPort",
        "Protocol",
        "FilterRTID",
        "LayerName",
        "LayerRTID",
        "RemoteUserID",
        "RemoteMachineID",
    ]);
    for (group, event) in [5156u16, 5157].into_iter().enumerate() {
        let items = (0..6)
            .map(|pos| {
                let id = 1 + (6 * group + pos) as u64;
                let good = 2 - group as u64;
                let flags = 0x8000000000000000u64
                    | (match pos {
                        2 => 3 - good,
                        3 => 0,
                        _ => good,
                    } << 52);
                let mut values = vec![
                    (1, s16(evtx::accounts::PROVIDER)),
                    (
                        15,
                        vec![
                            0x25, 0x96, 0x84, 0x54, 0x78, 0x54, 0x94, 0x49, 0xa5, 0xba, 0x3e, 0x3b,
                            3, 0x28, 0xc3, 0x0d,
                        ],
                    ),
                    (6, event.to_le_bytes().to_vec()),
                    (4, vec![if pos == 4 { group as u8 * 2 } else { 1 }]),
                    (17, 134_420_544_000_000_000u64.to_le_bytes().to_vec()),
                    (10, (id + 900).to_le_bytes().to_vec()),
                    (1, s16("Security")),
                    (1, s16("LAB-FILTER")),
                    (21, flags.to_le_bytes().to_vec()),
                ];
                let (src, dst, protocol) = if pos == 1 {
                    ("2001:db8::11", "2001:db8::12", "17")
                } else {
                    ("192.0.2.81", "192.0.2.82", "6")
                };
                let port = if pos == 5 { "65536" } else { "41071" };
                for s in [
                    "4321", MARKER, "%%14592", src, port, dst, "443", protocol, "70123", "%%14610",
                    "44", MARKER, MARKER,
                ] {
                    values.push((1, s16(s)));
                }
                (id, values)
            })
            .collect::<Vec<_>>();
        file.extend(chunk_of(&build::records_tree(&items, &tree, None)));
    }
    file
}

#[test]
#[ignore = "generate synthetic WFP records for the VIRT trial"]
fn filter_fixture() {
    use std::io::Write;
    let path = std::env::var_os("DIFIRO_VIRT_FIXTURE").unwrap();
    std::fs::File::create_new(path)
        .unwrap()
        .write_all(&filter_bytes())
        .unwrap();
}

#[test]
fn filter_integrity() {
    integrity(filter_bytes(), FILTER_RULE, "filter_blocked");
}

#[test]
fn filter_records() {
    let root = dir("virt-filter");
    let bytes = filter_bytes();
    let path = write(&root, "input.evtx", &bytes).display().to_string();
    let report = read(&path, &hash(&bytes), src(FILTER_RULE)).unwrap();
    assert_eq!(report.rows.len(), 12);
    for (i, r) in report.rows.iter().enumerate() {
        let pos = i % 6;
        let label = ["filter_permitted", "filter_blocked"][i / 6];
        assert_eq!(
            r.status,
            [
                label,
                label,
                "outcome_conflict",
                "outcome_missing",
                "unsupported_version",
                "metadata_invalid"
            ][pos]
        );
        assert_eq!(r.observation.is_some(), pos < 2);
        if let Some(o) = &r.observation {
            assert!(
                matches!(o.detail, Detail::Filter{event_id,event_version:1,protocol} if event_id==5156+(i/6) as u16 && protocol==[6,17][pos])
            );
            assert_eq!(o.event_record_id, (901 + i).to_string());
            assert_eq!(o.computer_sha256, hash(b"LAB-FILTER"));
        }
    }
    for text in [report.summary(), serde_json::to_string(&report).unwrap()] {
        for needle in [
            MARKER,
            "LAB-FILTER",
            "192.0.2.",
            "2001:db8",
            "Application",
            "SourcePort",
            "RemoteUserID",
            "%%14592",
        ] {
            assert!(!text.contains(needle))
        }
    }
    let narrow = read(
        &path,
        &hash(&bytes),
        src("difiro.virt-filter-scope/1\t2\nfilter_blocked\n"),
    )
    .unwrap();
    assert_eq!(narrow.rows[0].status, "outside_scope");
    assert!(narrow.rows[0].observation.is_none());
    assert_eq!(narrow.rows[6].status, "filter_blocked");
    assert!(
        read(
            &path,
            &hash(&bytes),
            src(&FILTER_RULE.replace("filter_blocked", "share_access_check"))
        )
        .is_err()
    );
    let other = read(&path, &hash(&bytes), src(SHARE_RULE)).unwrap();
    assert!(other.rows.iter().all(|r| r.status == "other_event"));
}

#[test]
fn filter_fields() {
    let bytes = filter_bytes();
    let c = &bytes[evtx::HEADER_BLOCK..evtx::HEADER_BLOCK + evtx::CHUNK_SIZE];
    let (chunk, recs) = evtx::chunks::check(c, 0, evtx::HEADER_BLOCK as u64, 2);
    let d = evtx::report::decode_record(c, &chunk, &recs[0]);
    let root = evtx::binxml::root_element(d.nodes.as_ref().unwrap()).unwrap();
    let system = unique(root, "System").unwrap();
    let data = unique(root, "EventData").unwrap();
    for i in 0..11 {
        let mut copy = data.clone();
        let field = copy.children.remove(i);
        assert!(filter::decision(system, &copy, 5156).is_err());
        copy.children.extend([field.clone(), field]);
        assert!(filter::decision(system, &copy, 5156).is_err());
    }
    for (i, bad) in [
        (0, "+1"),
        (1, " "),
        (2, "14592"),
        (3, "bad"),
        (4, "-1"),
        (5, "::1"),
        (6, "65536"),
        (7, "256"),
        (7, "1"),
        (8, "18446744073709551616"),
        (9, "%%"),
        (10, "00"),
    ] {
        let mut copy = data.clone();
        let Node::Element(field) = &mut copy.children[i] else {
            panic!()
        };
        field.children = vec![Node::Text(bad.into())];
        assert!(filter::decision(system, &copy, 5156).is_err());
    }
    let mut sys = system.clone();
    let k = sys.children.pop().unwrap();
    assert_eq!(
        filter::decision(&sys, data, 5156).unwrap_err(),
        "outcome_missing"
    );
    sys.children.extend([k.clone(), k]);
    assert!(filter::decision(&sys, data, 5156).is_err());
}

#[test]
fn audit_namespace_conflicts() {
    for (bytes, kind, role) in [
        (share_bytes(), Kind::Share, "first_share_attempt"),
        (filter_bytes(), Kind::Filter, "filter_permitted"),
        (fixture(1, None), Kind::Process, "sandbox_launcher"),
    ] {
        let start = evtx::HEADER_BLOCK;
        let c = &bytes[start..start + evtx::CHUNK_SIZE];
        let (chunk, records) = evtx::chunks::check(c, 0, start as u64, 1);
        let decoded = evtx::report::decode_record(c, &chunk, &records[0]);
        let root = evtx::binxml::root_element(decoded.nodes.as_ref().unwrap()).unwrap();
        let selected = BTreeSet::from([role]);
        let evaluate = |e: &Element| {
            classify(e, records[0].written.utc.as_deref(), &selected, kind).map(|p| p.0)
        };
        assert_eq!(evaluate(root), Ok(role));
        for (field, reason) in [
            ("System", "identity_conflict"),
            ("Channel", "identity_conflict"),
            ("Computer", GAP),
            ("EventRecordID", GAP),
            ("EventData", GAP),
        ] {
            let mut changed = root.clone();
            let nodes = if matches!(field, "System" | "EventData") {
                &mut changed.children
            } else {
                let Node::Element(system) = &mut changed.children[0] else {
                    panic!()
                };
                &mut system.children
            };
            let target = nodes
                .iter_mut()
                .find_map(|n| match n {
                    Node::Element(e) if e.name == field => Some(e),
                    _ => None,
                })
                .unwrap();
            target.attributes.push(("xmlns".into(), "urn:other".into()));
            assert_eq!(evaluate(&changed), Err(reason), "{role} {field}");
        }
    }
}
