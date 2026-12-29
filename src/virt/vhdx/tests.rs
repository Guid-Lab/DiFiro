use super::*;
use crate::{
    evtx::sample::{dir, write},
    interface::virt_inventory,
};
const RULES: &[u8] = include_bytes!("../../../rules/virt/vhdx.tsv");
const CAP: u64 = 67108864;
const LINK: &str = "{12345678-9abc-def0-1122-334455667788}";
fn put(b: &mut [u8], i: usize, n: usize) {
    b[i..i + 4].copy_from_slice(&(n as u32).to_le_bytes());
}
fn uuid(s: &str) -> Vec<u8> {
    let mut v = u128::from_str_radix(&s.replace('-', ""), 16)
        .unwrap()
        .to_be_bytes();
    v[..4].reverse();
    v[4..6].reverse();
    v[6..8].reverse();
    v.to_vec()
}
fn seal(b: &mut [u8], i: usize, len: usize) {
    let c = crc(&b[i..i + len]);
    put(b, i + 4, c as usize);
}
fn fields(rows: &[(&str, &str)]) -> Vec<u8> {
    let mut v = uuid(LOCATOR);
    v.resize(20 + 12 * rows.len(), 0);
    v[18] = rows.len() as u8;
    for (i, (key, value)) in rows.iter().enumerate() {
        for (j, s) in [key, value].into_iter().enumerate() {
            let pos = 20 + i * 12;
            let off = v.len();
            put(&mut v, pos + j * 4, off);
            v[pos + 8 + j * 2] = (s.len() * 2) as u8;
            v.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
        }
    }
    v
}
fn locator() -> Vec<u8> {
    fields(&[
        ("relative_path", r"..\UNOPENED.vhdx"),
        ("parent_linkage", LINK),
    ])
}
/// A copy with chosen write identities, for tests that join it to VMCX files.
pub(in crate::virt) fn linked(own: &str, parent: Option<(&str, &str)>) -> Vec<u8> {
    let mut b = sample(parent.is_some());
    for at in [K, 2 * K] {
        b[at + 32..at + 48].copy_from_slice(&uuid(own));
        seal(&mut b, at, 4096);
    }
    if let Some((id, file)) = parent {
        let data = fields(&[
            ("parent_linkage", &format!("{{{id}}}")),
            ("relative_path", &format!(r".\{file}")),
        ]);
        // The locator is the sixth metadata item of the sample.
        put(&mut b, 2 * M + 32 + 5 * 32 + 20, data.len());
        let at = 2 * M + K + 5 * 4096;
        b[at..at + data.len()].copy_from_slice(&data);
    }
    b
}
// Sparse layout in memory. Payload and BAT contents are deliberately not modelled.
fn sample(child: bool) -> Vec<u8> {
    let mut b = vec![0; 4 * M];
    b[..8].copy_from_slice(b"vhdxfile");
    for at in [K, 2 * K] {
        b[at..at + 4].copy_from_slice(b"head");
        b[at + 8] = if at == K { 1 } else { 3 };
        b[at + 16] = 9;
        b[at + 32..at + 48].copy_from_slice(&uuid(&LINK[1..37]));
        if child || at == K {
            b[at + 32] = 5;
        }
        b[at + 66] = 1;
        put(&mut b, at + 68, M);
        put(&mut b, at + 72, M);
        seal(&mut b, at, 4096);
    }
    let t = &mut b[3 * K..4 * K];
    t[..4].copy_from_slice(b"regi");
    t[8] = 2;
    for (p, s, off) in [(16, META, 2 * M), (48, BAT, 3 * M)] {
        t[p..p + 16].copy_from_slice(&uuid(s));
        put(t, p + 16, off);
        put(t, p + 24, M);
        t[p + 28] = 1;
    }
    seal(t, 0, K);
    b.copy_within(3 * K..4 * K, 4 * K);
    let m = &mut b[2 * M..3 * M];
    m[..8].copy_from_slice(b"metadata");
    let mut fields = vec![
        (LOGICAL, 512u32.to_le_bytes().to_vec(), 6),
        (SIZE, CAP.to_le_bytes().to_vec(), 6),
        (
            PARAM,
            vec![0, 0, 16, 0, if child { 2 } else { 0 }, 0, 0, 0],
            4,
        ),
        (PHYSICAL, 4096u32.to_le_bytes().to_vec(), 6),
        (ID, vec![7; 16], 6),
    ];
    if child {
        fields.push((PARENT, locator(), 4));
    }
    m[10] = fields.len() as u8;
    for (i, (s, data, flag)) in fields.iter().enumerate() {
        let pos = 32 + i * 32;
        let offset = K + i * 4096;
        m[pos..pos + 16].copy_from_slice(&uuid(s));
        put(m, pos + 16, offset);
        put(m, pos + 20, data.len());
        m[pos + 24] = *flag;
        m[offset..offset + data.len()].copy_from_slice(data);
    }
    b
}
fn read(b: &[u8], child: bool) -> Result<Disk> {
    parse(b, "test", "".into(), Some((child, CAP)))
}
#[test]
fn selects_current_header() {
    assert_eq!(crc(&[0; 32]), 0x8a9136aa);
    let mut b = sample(false);
    let d = read(&b, false).unwrap();
    assert_eq!(d.header_offset, 2 * K);
    assert_eq!(d.data_write_guid, LINK[1..37].to_ascii_uppercase());
    assert_ne!(d.virtual_disk_id, d.data_write_guid);
    assert_ne!(d.file_write_guid, d.data_write_guid);
    b[K + 8] = 4;
    seal(&mut b, K, 4096);
    assert_eq!(read(&b, false).unwrap().header_offset, K);
    assert!(read(&b, true).is_err());
}
#[test]
fn rejects_broken_copies() {
    let b = sample(false);
    for end in [0, 8, K, 5 * K, M, 4 * M - 1] {
        assert!(read(&b[..end], false).is_err());
    }
    for i in [
        0,
        K + 4,
        2 * K + 7,
        3 * K + 16,
        4 * K + 16,
        2 * M + 10,
        2 * M + 56,
        2 * M + K + 4096,
        2 * M + K + 8192 + 4,
    ] {
        let mut v = b.clone();
        v[i] ^= 1;
        assert!(read(&v, false).is_err(), "{i}");
    }
    for (pos, value) in [(8, 1), (48, 1), (66, 2), (72, 2 * M)] {
        let mut v = b.clone();
        put(&mut v, 2 * K + pos, value);
        seal(&mut v, 2 * K, 4096);
        assert!(read(&v, false).is_err());
    }
    for offset in [0, M, 3 * M, usize::MAX] {
        let mut v = b.clone();
        put(&mut v, 3 * K + 32, offset);
        seal(&mut v, 3 * K, K);
        v.copy_within(3 * K..4 * K, 4 * K);
        assert!(read(&v, false).is_err());
    }
    for offset in [0, K, usize::MAX] {
        let mut v = b.clone();
        put(&mut v, 2 * M + 80, offset);
        assert!(read(&v, false).is_err());
    }
}
#[test]
fn rejects_ambiguous_locators() {
    let v = locator();
    assert_eq!(linkage(&v).unwrap().0, LINK[1..37].to_ascii_uppercase());
    for end in 0..v.len() {
        assert!(linkage(&v[..end]).is_err());
    }
    for (i, n) in [
        (0, 0),
        (18, 1),
        (20, 1),
        (24, 44),
        (28, 3),
        (44, 0),
        (45, 0xdc),
        (v.len() - 2, 0),
    ] {
        let mut bad = v.clone();
        bad[i] = n;
        assert!(linkage(&bad).is_err(), "{i}");
    }
}
#[test]
fn native_windows_locator() {
    // The locator that Windows 11 wrote for the lab pair in VM 112, byte for byte.
    let id = "{63093830-f850-4643-bd6c-cda3f06f8cd8}";
    let mut rows = [
        ("parent_linkage", id),
        (
            "absolute_win32_path",
            r"C:\Users\labtest\virt04-4f9e93a8c4e04989a7ffe2af7f75afe0\Parent.vhdx",
        ),
        ("relative_path", r".\Parent.vhdx"),
        (
            "volume_path",
            r"\\?\Volume{13ead1cd-37f4-4cb0-b5f2-7245cb00577a}\Users\labtest\virt04-4f9e93a8c4e04989a7ffe2af7f75afe0\Parent.vhdx",
        ),
        ("parent_linkage2", NO_PARENT),
    ];
    let native = fields(&rows);
    assert_eq!(
        hash(&native),
        "bcfd56dbb35bb803aeb32d9c80e3a3ec6608dc4679fd37bc3cd4fc1242af5fcf"
    );
    let (parent, file) = linkage(&native).unwrap();
    assert_eq!(parent, id[1..37].to_ascii_uppercase());
    assert_eq!(file.as_deref(), Some("Parent.vhdx"));
    assert!(linkage(&fields(&rows[1..])).is_err());
    for bad in [id, LINK, "", &NO_PARENT[1..37]] {
        rows[4].1 = bad;
        assert!(linkage(&fields(&rows)).is_err(), "{bad}");
    }
    rows[4].1 = NO_PARENT;
    for key in ["parent_linkage", "relative_path", "parent_linkage3"] {
        rows[4].0 = key;
        assert!(linkage(&fields(&rows)).is_err(), "{key}");
    }
    let six = [&rows[..4], &[("parent_linkage2", NO_PARENT); 2]].concat();
    assert!(linkage(&fields(&six)).is_err());
}
#[test]
fn pair_replay_and_substitution() {
    let root = dir("vhdx-pair");
    let mut b = sample(false);
    let c = sample(true);
    let base = write(&root, "base.vhdx", &b);
    let child = write(&root, "child.vhdx", &c);
    let scope = write(&root, "scope.tsv", RULES);
    let mut args = vec![
        "virt-inventory".into(),
        format!("{}|{}", base.display(), child.display()),
        format!("{}|{}", hash(&b), hash(&c)),
        scope.display().to_string(),
        hash(RULES),
        "--html".into(),
        root.0.join("pair.html").display().to_string(),
    ];
    let r = virt_inventory(&args);
    assert_eq!(r.code, 6);
    let html = std::fs::read_to_string(&args[6]).unwrap();
    assert!(html.contains("difiro.virt-vhdx/1") && !html.contains("UNOPENED"));
    args[5] = "--check".into();
    args.push(r.report_sha256.unwrap());
    assert_eq!(virt_inventory(&args).code, 6);
    let fake = html.replace(
        "matching parent data write identifier",
        "inny identyfikator",
    );
    std::fs::write(&args[6], &fake).unwrap();
    let mut altered = args.clone();
    altered[7] = hash(fake.as_bytes());
    assert_eq!(virt_inventory(&altered).code, 4);
    std::fs::write(&args[6], html).unwrap();
    b[2 * K + 32] ^= 1;
    seal(&mut b, 2 * K, 4096);
    read(&b, false).unwrap();
    std::fs::write(&base, &b).unwrap();
    args.truncate(5);
    assert_eq!(virt_inventory(&args).code, 4);
    args[2] = format!("{}|{}", hash(&b), hash(&c));
    assert_eq!(virt_inventory(&args).code, 4);
}

#[test]
fn mapped_checkpoint_replay() {
    let root = dir("hv-map");
    let (paths, pins) = pair_inputs(&root);
    let [a, b] = [pins[3].clone(), pins[4].clone()];
    let map = std::fs::read_to_string(&paths[2]).unwrap();
    let vm = VM;
    let p = POINT;
    let mut args = vec![
        "virt-inventory".into(),
        paths[..5].join("|"),
        pins[..5].join("|"),
        paths[5..].join("|"),
        pins[5..].join("|"),
        "--html".into(),
        root.0.join("pair.html").display().to_string(),
    ];
    assert!(Review::read_item(&args[1], &args[2], &args[3], &args[4], false).is_err());
    let reply = virt_inventory(&args);
    assert_eq!(reply.code, 6);
    let review = reply.result.unwrap();
    let result = serde_json::to_value(&review).unwrap();
    assert_eq!(
        result["link"],
        serde_json::json!({
            "vm":vm,"checkpoint":p,"vm_line":4,"checkpoint_line":2,"vm_config_line":2,"checkpoint_config_line":5,
            "base_line":6,"child_line":3,"base_mapping_line":2,"child_mapping_line":3,
            "base_sha256":a,"child_sha256":b,"parent_linkage":LINK[1..37].to_ascii_uppercase(),"reason":"matching_lab_pair"
        })
    );
    assert_eq!(result["mapping"]["tsv"], map);
    assert_eq!(result["disks"]["child"]["path"], paths[4]);
    assert!(review.summary().contains(
        "VM 4 · checkpoint 2 · configurations 2 and 5 · base 6 · child 3 · maps 2 and 3"
    ));
    args[5] = "--check".into();
    args.push(reply.report_sha256.unwrap());
    assert_eq!(virt_inventory(&args).code, 6);
    let html = std::fs::read_to_string(&args[6]).unwrap();
    assert!(!html.contains("UNOPENED"));
    for fake in [
        html.replace("VM 4 · checkpoint 2", "VM 4 · checkpoint 3"),
        html.replace("checkpoint_line", "checkpoint_fake"),
    ] {
        assert_ne!(html, fake);
        std::fs::write(&args[6], &fake).unwrap();
        args[7] = hash(fake.as_bytes());
        assert_eq!(virt_inventory(&args).code, 4);
    }
    args.truncate(5);
    for (tamper, code) in [
        (map.replace("Base.vhdx", "Other.vhdx"), 6),
        (map.replace(&a, &b), 4),
    ] {
        std::fs::write(&paths[2], &tamper).unwrap();
        assert_eq!(virt_inventory(&args).code, 4);
        args[2] = args[2].replace(&hash(map.as_bytes()), &hash(tamper.as_bytes()));
        let reply = virt_inventory(&args);
        assert_eq!(reply.code, code);
        if code == 6 {
            let r = serde_json::to_value(reply.result.unwrap()).unwrap();
            assert!(r["link"].is_null());
            assert_eq!(r["reason"], "different_vm_base");
        }
        args[2] = pins[..5].join("|");
    }
}

const VM: &str = "aaaaaaaa-2222-3333-4444-555555555555";
const POINT: &str = "cccccccc-2222-3333-4444-555555555555";
fn pair_inputs(root: &crate::evtx::sample::Dir) -> ([String; 7], [String; 7]) {
    let base = sample(false);
    let child = sample(true);
    let a = hash(&base);
    let b = hash(&child);
    let vm = VM;
    let p = POINT;
    let other = "bbbbbbbb-2222-3333-4444-555555555555";
    let objects = format!(
        "difiro.virt-hyperv-objects/1\tsynthetic\n{vm}\t{p}\tSnap.vmcx\tLeaf.avhdx\n{other}\t-\tBeta.vmcx\tOther.vhdx\n{vm}\t-\tAlpha.vmcx\tBase.vhdx\n"
    );
    let files = format!(
        "difiro.virt-hyperv-files/1\tsynthetic\nAlpha.vmcx\t{vm}\t-\nLeaf.avhdx\t{vm}\tBase.vhdx\nBeta.vmcx\t{other}\t-\nSnap.vmcx\t{p}\t-\nBase.vhdx\t{vm}\t-\nOther.vhdx\t{other}\t-\n"
    );
    let map = format!(
        "difiro.virt-hyperv-pair/1\tsynthetic\nbase\tBase.vhdx\t{a}\nchild\tLeaf.avhdx\t{b}\n"
    );
    let hv = include_bytes!("../../../rules/virt/hyperv.tsv");
    let inputs: [(&str, &[u8]); 7] = [
        ("objects", objects.as_bytes()),
        ("files", files.as_bytes()),
        ("mapping", map.as_bytes()),
        ("Parent.vhdx", &base),
        ("Renamed.avhdx", &child),
        ("hyperv", hv),
        ("vhdx", RULES),
    ];
    let paths = inputs.map(|(name, data)| write(root, name, data).display().to_string());
    let pins = inputs.map(|(_, data)| hash(data));
    (paths, pins)
}

fn common_inputs(root: &crate::evtx::sample::Dir) -> Vec<String> {
    settings_inputs(
        root,
        "11111111-2222-3333-4444-555555555555",
        "22222222-2222-3333-4444-555555555555",
    )
}

fn settings_inputs(root: &crate::evtx::sample::Dir, live: &str, snap: &str) -> Vec<String> {
    let (paths, pins) = pair_inputs(root);
    let ids = format!("difiro.virt-settings-map/1\tsynthetic\n{POINT}\t{snap}\n{VM}\t{live}\n");
    let rows = format!(
        "difiro.virt-settings/1\tsynthetic\n1\t{VM}\t{live}\tMicrosoft:Hyper-V:System:Realized\tAlpha.vmcx\t2\n2\t{VM}\t{snap}\tMicrosoft:Hyper-V:Snapshot:Realized\tSnap.vmcx\t-\n"
    );
    let scope = include_str!("../../../rules/virt/settings.tsv");
    let mut args = vec![
        "virt-inventory".into(),
        paths[..5].join("|"),
        pins[..5].join("|"),
        paths[5..].join("|"),
        pins[5..].join("|"),
    ];
    for (i, name, data) in [
        (1, "ids", ids.as_str()),
        (1, "settings", rows.as_str()),
        (3, "settings-scope", scope),
    ] {
        let bytes = data.as_bytes();
        args[i].push_str(&format!("|{}", write(root, name, bytes).display()));
        args[i + 1].push_str(&format!("|{}", hash(bytes)));
    }
    args
}

#[test]
fn common_inventory_replay() {
    let root = dir("hv-common");
    let mut args = common_inputs(&root);
    assert!(Review::read_item(&args[1], &args[2], &args[3], &args[4], false).is_err());
    args.extend([
        "--html".into(),
        root.0.join("common.html").display().to_string(),
    ]);
    let reply = virt_inventory(&args);
    assert_eq!(reply.code, 6);
    let r = serde_json::to_value(reply.result.unwrap()).unwrap();
    assert_eq!(r["reason"], "matching_lab_inventory");
    assert_eq!(r["pair"]["inventory"], r["settings"]["inventory"]);
    assert_eq!(
        r["link"],
        serde_json::json!({"current_line":2,"point_line":3,"current_mapping_line":3,"point_mapping_line":2})
    );
    args[5] = "--check".into();
    args.push(reply.report_sha256.unwrap());
    assert_eq!(virt_inventory(&args).code, 6);
    for i in [2, 4] {
        for pin in args[i].split('|') {
            let mut bad = args.clone();
            bad[i] = args[i].replacen(pin, &"0".repeat(64), 1);
            assert_eq!(virt_inventory(&bad).code, 4);
        }
    }
    let html = std::fs::read_to_string(&args[6]).unwrap();
    for token in [
        "Settings 2 · checkpoint 3",
        "current_mapping_line",
        "matching_lab_pair",
        "matching_lab_settings",
    ] {
        let fake = html.replace(token, "altered");
        assert_ne!(fake, html);
        std::fs::write(&args[6], &fake).unwrap();
        args[7] = hash(fake.as_bytes());
        assert_eq!(virt_inventory(&args).code, 4);
    }
}

#[test]
fn common_inventory_conflicts() {
    let root = dir("hv-conflicts");
    let args = common_inputs(&root);
    let paths = args[1].split('|').collect::<Vec<_>>();
    for (i, old, new, reason) in [
        (
            6,
            "Alpha.vmcx\t2",
            "Alpha.vmcx\t-",
            "different_settings_parent",
        ),
        (6, "Alpha.vmcx\t2", "Alpha.vmcx\t3", "missing_settings_link"),
        (6, "Snap.vmcx\t-", "Snap.vmcx\t2", "missing_settings_link"),
        (
            5,
            POINT,
            "dddddddd-2222-3333-4444-555555555555",
            "missing_settings_link",
        ),
        (2, "Base.vhdx", "Other.vhdx", "unresolved_pair"),
    ] {
        let original = std::fs::read_to_string(paths[i]).unwrap();
        let data = original.replace(old, new);
        assert_ne!(data, original);
        std::fs::write(paths[i], &data).unwrap();
        let mut bad = args.clone();
        bad[2] = args[2].replace(&hash(original.as_bytes()), &hash(data.as_bytes()));
        let r = virt_inventory(&bad);
        assert_eq!(r.code, 6);
        let r = serde_json::to_value(r.result.unwrap()).unwrap();
        assert_eq!(r["reason"], reason);
        assert!(r["link"].is_null());
        assert_eq!(r["pair"]["link"].is_null(), i == 2);
        std::fs::write(paths[i], original).unwrap();
    }
}

#[test]
fn common_inventory_same_guids_other_source() {
    let root = dir("hv-other");
    let args = common_inputs(&root);
    let split = |i: usize, idx: &[usize]| {
        let parts = args[i].split('|').collect::<Vec<_>>();
        idx.iter().map(|&j| parts[j]).collect::<Vec<_>>().join("|")
    };
    for (i, j) in [(1, 0), (1, 1), (3, 0)] {
        let Some(Review::HyperVPair(pair)) = virt_inventory(&[
            args[0].clone(),
            split(1, &[0, 1, 2, 3, 4]),
            split(2, &[0, 1, 2, 3, 4]),
            split(3, &[0, 1]),
            split(4, &[0, 1]),
        ])
        .result
        else {
            panic!()
        };
        let path = split(i, &[j]);
        let raw = std::fs::read_to_string(&path).unwrap();
        let changed = raw.replace('\n', "\r\n");
        assert_ne!(changed, raw);
        std::fs::write(&path, &changed).unwrap();
        let mut alt = [
            args[0].clone(),
            split(1, &[0, 1, 5, 6]),
            split(2, &[0, 1, 5, 6]),
            split(3, &[0, 2]),
            split(4, &[0, 2]),
        ];
        alt[i + 1] = alt[i + 1].replace(&hash(raw.as_bytes()), &hash(changed.as_bytes()));
        let Some(Review::Settings(settings)) = virt_inventory(&alt).result else {
            panic!()
        };
        assert!(hyperv::settings::join(*pair, *settings).is_err());
        std::fs::write(&path, raw).unwrap();
    }
}

fn copy_inputs(root: &crate::evtx::sample::Dir) -> Vec<String> {
    let mut args = common_inputs(root);
    let active = "DIFIRO-FIXTURE-ONLY-active..........";
    let point = "DIFIRO-FIXTURE-ONLY-checkpoint......";
    let catalog = format!(
        "difiro.virt-config-catalog/1\tsynthetic\ncheckpoint\t22222222-2222-3333-4444-555555555555\tcheckpoint\tSnap.vmcx\t36\t{}\ncurrent\t11111111-2222-3333-4444-555555555555\tactive\tAlpha.vmcx\t36\t{}\n",
        hash(point.as_bytes()),
        hash(active.as_bytes())
    );
    for d in ["active", "checkpoint", "foreign"] {
        std::fs::create_dir(root.0.join(d)).unwrap();
    }
    for (name, data) in [
        ("catalog.tsv", catalog.as_str()),
        ("active/Alpha.vmcx", active),
        ("checkpoint/Snap.vmcx", point),
    ] {
        let path = write(root, name, data.as_bytes());
        args[1].push_str(&format!("|{}", path.display()));
        args[2].push_str(&format!("|{}", hash(data.as_bytes())));
    }
    args
}

#[test]
fn config_copies_integrity() {
    let root = dir("hv-copy-integrity");
    let mut args = copy_inputs(&root);
    assert!(Review::read_item(&args[1], &args[2], &args[3], &args[4], false).is_err());
    args.extend([
        "--html".into(),
        root.0.join("copies.html").display().to_string(),
    ]);
    let reply = virt_inventory(&args);
    assert_eq!(reply.code, 6);
    let r = serde_json::to_value(reply.result.unwrap()).unwrap();
    assert_eq!(r["both_match"], true);
    for (i, s, m) in [(0, 2, 3), (1, 3, 2)] {
        let row = &r["rows"][i];
        assert_eq!(row["catalog_line"], m);
        assert_eq!(row["bytes"], 36);
        assert_eq!(row["link"]["mapping_line"], m);
        assert_eq!(row["link"]["settings_line"], s);
        assert_eq!(
            row["link"]["configuration"],
            r["common"]["settings"]["rows"][i]["configuration"]
        );
    }
    args[5] = "--check".into();
    args.push(reply.report_sha256.unwrap());
    assert_eq!(virt_inventory(&args).code, 6);
    for i in [2, 4] {
        for pin in args[i].split('|') {
            let mut bad = args.clone();
            bad[i] = args[i].replacen(pin, &"0".repeat(64), 1);
            assert_eq!(virt_inventory(&bad).code, 4);
        }
    }
    let html = std::fs::read_to_string(&args[6]).unwrap();
    for token in [
        "active/Alpha.vmcx",
        "catalog_line",
        "DIFIRO-FIXTURE-ONLY-active",
        "matching_lab_copy",
    ] {
        let fake = html.replacen(token, "altered", 1);
        assert_ne!(fake, html);
        std::fs::write(&args[6], &fake).unwrap();
        args[7] = hash(fake.as_bytes());
        assert_eq!(virt_inventory(&args).code, 4);
    }
}

#[test]
fn config_copies_conflicts() {
    let root = dir("hv-copy-conflicts");
    let args = copy_inputs(&root);
    let paths = args[1].split('|').collect::<Vec<_>>();
    let check = |bad: &[String], why: &str, other: bool| {
        let reply = virt_inventory(bad);
        assert_eq!(reply.code, 6);
        let r = serde_json::to_value(reply.result.unwrap()).unwrap();
        assert_eq!(r["both_match"], false);
        assert_eq!(r["rows"][0]["reason"], why);
        assert!(r["rows"][0]["link"].is_null());
        assert_eq!(r["rows"][1]["link"].is_object(), other);
    };
    let mut bad = args.clone();
    for i in [1, 2] {
        let mut items = args[i].split('|').collect::<Vec<_>>();
        items.swap(8, 9);
        bad[i] = items.join("|");
    }
    check(&bad, "different_copy_digest", false);
    let mut bad = args.clone();
    let foreign = write(
        &root,
        "foreign/Alpha.vmcx",
        b"DIFIRO-FIXTURE-ONLY-foreign.........",
    );
    bad[1] = args[1].replace(paths[8], foreign.to_str().unwrap());
    assert_eq!(virt_inventory(&bad).code, 4);
    let active = std::fs::read(paths[8]).unwrap();
    bad[2] = args[2].replace(&hash(&active), &hash(&std::fs::read(&foreign).unwrap()));
    check(&bad, "different_copy_digest", true);
    std::fs::write(foreign, active).unwrap();
    bad[2] = args[2].clone();
    check(&bad, "different_copy_location", true);
    for (i, old, new, why) in [
        (7, "11111111-", "99999999-", "different_copy_settings"),
        (6, "Alpha.vmcx\t2", "Alpha.vmcx\t-", "unresolved_inventory"),
    ] {
        let raw = std::fs::read_to_string(paths[i]).unwrap();
        let data = raw.replace(old, new);
        std::fs::write(paths[i], &data).unwrap();
        let mut bad = args.clone();
        bad[2] = args[2].replace(&hash(raw.as_bytes()), &hash(data.as_bytes()));
        check(&bad, why, i == 7);
        std::fs::write(paths[i], raw).unwrap();
    }
}

#[test]
fn config_copies_invalid() {
    let root = dir("hv-copy-invalid");
    let args = copy_inputs(&root);
    let paths = args[1].split('|').collect::<Vec<_>>();
    let raw = std::fs::read_to_string(paths[7]).unwrap();
    for data in [
        raw.replace("current", "checkpoint"),
        raw.replace("11111111-", "22222222-"),
        raw.replace("active", "../active"),
        raw.replace("36", "37"),
        raw.replace("synthetic", "live"),
        raw.lines().take(2).collect::<Vec<_>>().join("\n"),
    ] {
        std::fs::write(paths[7], &data).unwrap();
        let mut bad = args.clone();
        bad[2] = args[2].replace(&hash(raw.as_bytes()), &hash(data.as_bytes()));
        assert_eq!(virt_inventory(&bad).code, 4);
    }
    std::fs::write(paths[7], raw).unwrap();
    let pin = hash(&std::fs::read(paths[8]).unwrap());
    for bytes in [vec![0; 36], vec![65; 37], vec![255; 35]] {
        std::fs::write(paths[8], &bytes).unwrap();
        let mut bad = args.clone();
        bad[2] = args[2].replace(&pin, &hash(&bytes));
        assert_eq!(virt_inventory(&bad).code, 4);
    }
    std::fs::remove_file(paths[8]).unwrap();
    assert!(virt_inventory(&args).result.is_none());
}

const ACTIVE_LABEL: &str = "10000001-aaaa-bbbb-cccc-111111111111";
const POINT_LABEL: &str = "10000002-aaaa-bbbb-cccc-111111111111";
fn label_inputs(root: &crate::evtx::sample::Dir) -> Vec<String> {
    let mut args = settings_inputs(root, ACTIVE_LABEL, POINT_LABEL);
    for (name, rev) in [("active.bin", false), ("snap.bin", true)] {
        let bytes = hyperv::storage_layout::tests::fixture(rev);
        args[1].push_str(&format!("|{}", write(root, name, &bytes).display()));
        args[2].push_str(&format!("|{}", hash(&bytes)));
    }
    let rule = include_bytes!("../../../rules/virt/storage-layout.tsv");
    args[3].push_str(&format!("|{}", write(root, "layout.tsv", rule).display()));
    args[4].push_str(&format!("|{}", hash(rule)));
    args
}

#[test]
fn label_inventory_replay() {
    let root = dir("hv-labels");
    let mut args = label_inputs(&root);
    assert!(Review::read_item(&args[1], &args[2], &args[3], &args[4], false).is_err());
    args.extend([
        "--html".into(),
        root.0.join("labels.html").display().to_string(),
    ]);
    let reply = virt_inventory(&args);
    assert_eq!(reply.code, 6);
    let r = serde_json::to_value(reply.result.unwrap()).unwrap();
    assert_eq!(r["reason"], "matching_lab_labels");
    assert_eq!(
        r["link"],
        serde_json::json!({"current_line":2,"point_line":3,"current_mapping_line":3,"point_mapping_line":2})
    );
    assert_eq!(r["link"], r["common"]["link"]);
    for (role, id, pos) in [
        ("current", ACTIVE_LABEL, 12329),
        ("checkpoint", POINT_LABEL, 16425),
    ] {
        assert_eq!(r[role]["key"]["lab_id"], id);
        assert_eq!(r[role]["key"]["label_offset"], pos);
        assert!(r[role]["machine_id"].is_null());
    }
    args[5] = "--check".into();
    args.push(reply.report_sha256.unwrap());
    assert_eq!(virt_inventory(&args).code, 6);
    let html = std::fs::read_to_string(&args[6]).unwrap();
    for token in [
        "LabId · current 2",
        "matching_lab_labels",
        "16425",
        "current_mapping_line",
        ACTIVE_LABEL,
    ] {
        let fake = html.replacen(token, "altered", 1);
        assert_ne!(html, fake);
        std::fs::write(&args[6], &fake).unwrap();
        args[7] = hash(fake.as_bytes());
        assert_eq!(virt_inventory(&args).code, 4);
    }
}

#[test]
fn label_inventory_conflicts() {
    let root = dir("hv-label-conflicts");
    let args = label_inputs(&root);
    for (a, b, why) in [
        (8, 7, "conflicting_label"),
        (7, 7, "duplicate_label"),
        (8, 8, "duplicate_label"),
    ] {
        let mut bad = args.clone();
        for j in [1, 2] {
            let parts = args[j].split('|').collect::<Vec<_>>();
            bad[j] = [0, 1, 2, 3, 4, 5, 6, a, b].map(|i| parts[i]).join("|");
        }
        let r = serde_json::to_value(virt_inventory(&bad).result.unwrap()).unwrap();
        assert_eq!(r["reason"], why);
        assert!(r["link"].is_null());
        assert_eq!(r["common"]["reason"], "matching_lab_inventory");
    }
    for (i, old, new, why) in [
        (6, "Alpha.vmcx\t2", "Alpha.vmcx\t-", "unresolved_common"),
        (
            5,
            POINT,
            "dddddddd-2222-3333-4444-555555555555",
            "unresolved_common",
        ),
        (2, "Base.vhdx", "Other.vhdx", "unresolved_common"),
        (6, POINT_LABEL, ACTIVE_LABEL, "unresolved_common"),
    ] {
        let path = args[1].split('|').nth(i).unwrap();
        let data = std::fs::read_to_string(path).unwrap();
        let changed = data.replace(old, new);
        assert_ne!(data, changed);
        std::fs::write(path, &changed).unwrap();
        let mut bad = args.clone();
        bad[2] = args[2].replace(&hash(data.as_bytes()), &hash(changed.as_bytes()));
        let r = serde_json::to_value(virt_inventory(&bad).result.unwrap()).unwrap();
        assert_eq!(r["reason"], why);
        assert!(r["link"].is_null());
        assert_eq!(r["current"]["key"]["lab_id"], ACTIVE_LABEL);
        assert_eq!(r["checkpoint"]["key"]["lab_id"], POINT_LABEL);
        std::fs::write(path, data).unwrap();
    }
}

#[test]
fn label_inventory_limits() {
    let root = dir("hv-label-limits");
    let args = label_inputs(&root);
    for i in [2, 4] {
        for pin in args[i].split('|') {
            let mut bad = args.clone();
            bad[i] = args[i].replacen(pin, &"0".repeat(64), 1);
            assert_eq!(virt_inventory(&bad).code, 4);
        }
        let mut short = args.clone();
        for j in [i - 1, i] {
            short[j] = args[j].rsplit_once('|').unwrap().0.to_string();
        }
        assert!(!Review::valid(&short[1], &short[2], &short[3], &short[4]));
    }
    let mut bad = args.clone();
    for j in [3, 4] {
        let mut items = args[j].split('|').collect::<Vec<_>>();
        items.swap(2, 3);
        bad[j] = items.join("|");
    }
    assert_eq!(virt_inventory(&bad).code, 4);
}

// PowerShell reconstructs all five pages independently in the Windows lab.
// Keep the producer label fixed here. No path in the rendered model is opened.
#[test]
fn lab_pair_page_pins() {
    const LABEL: &str = "0.1.0-lab.369";
    const LAB: &str = r"C:\Users\labtest\virt04-00000000000000000000000000000001";
    const OUT: &str = r"C:\Users\labtest\lab-virt-24-42";
    let root = dir("hv-pins");
    let (paths, pins) = pair_inputs(&root);
    let source = |i: usize, name: &str| {
        let mut tsv = std::fs::read_to_string(&paths[i]).unwrap();
        let path = if i < 3 {
            tsv = tsv.replace('\n', "\r\n");
            format!(r"{OUT}\virt04-pair-{name}.tsv")
        } else {
            format!(r"D:\virt-{name}.tsv")
        };
        Source {
            path,
            sha256: hash(tsv.as_bytes()),
            tsv,
        }
    };
    let mut disks = compare(
        (&paths[3], &pins[3]),
        (&paths[4], &pins[4]),
        source(6, "vhdx"),
    )
    .unwrap();
    disks.version = LABEL;
    disks.base.path = format!(r"{LAB}\Parent.vhdx");
    disks.child.path = format!(r"{LAB}\Child.vhdx");
    let page_pin = |review: &Review| {
        let (html, _) = crate::report::derived_page(
            review,
            "Virtualization and WSL",
            review.state(),
            &review.summary(),
            LABEL,
        )
        .unwrap();
        hash(html.as_bytes())
    };
    let report = Review::Vhdx(Box::new(disks));
    assert_eq!(
        page_pin(&report),
        "8b946b87da2f0a1030f0ebb7fe10848f79f7fef18a2a52624f9a193cdc4e728e"
    );
    let Review::Vhdx(mut disks) = report else {
        unreachable!()
    };
    disks.child.path = format!(r"{LAB}\Renamed.avhdx");
    let inventory = hyperv::compare(
        source(0, "objects"),
        source(1, "files"),
        source(5, "hyperv"),
    )
    .unwrap();
    let mut pair = hyperv::pair::compare(inventory, source(2, "mapping"), *disks).unwrap();
    pair.pin_lab_version(LABEL);
    let report = Review::HyperVPair(Box::new(pair));
    assert_eq!(
        page_pin(&report),
        "1e2ef0602319b86c18fdd1598d11d2d1dd6dab293c246e6c745b11ef56be9e1c"
    );
    let Review::HyperVPair(pair) = report else {
        unreachable!()
    };
    let settings = hyperv::settings::tests::batch_settings(
        hyperv::compare(
            source(0, "objects"),
            source(1, "files"),
            source(5, "hyperv"),
        )
        .unwrap(),
    );
    let mut common = hyperv::settings::join(*pair, settings).unwrap();
    common.pin_lab_version(LABEL);
    let report = Review::Common(Box::new(common));
    let common_pin = page_pin(&report);
    let Review::Common(common) = report else {
        unreachable!()
    };
    let [current, point] = hyperv::storage_layout::tests::batch_reports(&root);
    let mut labels = hyperv::settings::labels(*common, current, point);
    labels.pin_lab_version(LABEL);
    let report = Review::Labels(Box::new(labels));
    let labels_pin = page_pin(&report);
    let Review::Labels(labels) = report else {
        unreachable!()
    };
    let [active, checkpoint] =
        [("active", "Alpha.vmcx"), ("checkpoint", "Snap.vmcx")].map(|(folder, name)| {
            std::fs::create_dir(root.0.join(folder)).unwrap();
            let data = format!("DIFIRO-FIXTURE-ONLY-{folder:.<16}");
            let path = write(&root, &format!("{folder}/{name}"), data.as_bytes());
            (path.display().to_string(), hash(data.as_bytes()))
        });
    let catalog = hyperv::settings::tests::batch_table(
        "catalog",
        format!(
            "difiro.virt-config-catalog/1\tsynthetic\ncheckpoint\t{POINT_LABEL}\tcheckpoint\tSnap.vmcx\t36\t{}\ncurrent\t{ACTIVE_LABEL}\tactive\tAlpha.vmcx\t36\t{}\n",
            checkpoint.1, active.1
        ),
    );
    let mut copies = hyperv::settings::copies::compare(
        labels.into_common(),
        catalog,
        [(&active.0, &active.1), (&checkpoint.0, &checkpoint.1)],
    )
    .unwrap();
    copies.pin_lab_paths(LABEL, LAB);
    let copies_pin = page_pin(&Review::Copies(Box::new(copies)));
    assert_eq!(
        [common_pin, labels_pin, copies_pin],
        [
            "f1016f9dd4dceefef40266911869bc153a9b6201242aa20cf61514556aec2ae7",
            "b38eb584b732d8562d5563976c54435de46e6dbc950228a7e879f139056da1e9",
            "4a8465bf64a15e1c357818b20ff08ecce6546ab402914e7adbda3152c1d454a0"
        ]
    );
}
