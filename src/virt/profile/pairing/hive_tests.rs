use super::*;
use crate::hive::apps::tests::{K, build, k, sz};
const ONE: &str = "{AAAAAAAA-2222-3333-4444-555555555555}";
const TWO: &str = "{bbbbbbbb-2222-3333-4444-555555555555}";
fn entry(id: &'static str) -> K {
    let (name, flags) = if id == ONE {
        ("One", 7u32)
    } else {
        ("Two", 15)
    };
    K {
        name: id,
        kids: vec![],
        vals: vec![
            ("Version", 4, 2u32.to_le_bytes().to_vec()),
            ("Other", 1, sz("DO_NOT_PROJECT")),
            ("Flags", 4, flags.to_le_bytes().to_vec()),
            ("DistributionName", 1, sz(name)),
        ],
    }
}
fn sample(entries: Vec<K>) -> Vec<u8> {
    let mut node = k("LXSS", entries);
    for name in ["CurrentVersion", "Windows", "Microsoft", "Software", "Root"] {
        node = k(name, vec![node]);
    }
    build(node)
}
fn run_copy(bytes: &[u8], cap: &str, list: &str, tag: &str) -> Result<serde_json::Value> {
    let root = dir(tag);
    let path = write(&root, "fixture.bin", bytes);
    let src = |s: &str| Source {
        tsv: s.into(),
        path: "fixture".into(),
        sha256: hash(s.as_bytes()),
    };
    let report = linked::with_hive(
        decode(src(cap), src(RULES))?,
        src(list),
        path.to_str().unwrap(),
        &hash(bytes),
    )?;
    Ok(serde_json::to_value(report).unwrap())
}
#[test]
fn positions_and_projections() {
    let bytes = sample(vec![entry(TWO), entry(ONE)]);
    let m = run_copy(&bytes, &profile(), &listing(), "regf-positions").unwrap();
    assert_eq!(m["uncertain"], 0);
    assert_eq!(m["hive"]["sha256"], hash(&bytes));
    assert_eq!(m["state"], "incomplete");
    assert!(!m.to_string().contains("DO_NOT_PROJECT"));
    for (i, id, name, flags) in [(0, A, "One", "7"), (1, B, "Two", "15")] {
        assert_eq!(m["rows"][i]["hive_status"], "matching_hive");
        let rec = &m["hive"]["registrations"][id];
        let offset = |n: &serde_json::Value| 4096 + 4 + n.as_u64().unwrap() as usize;
        assert!(bytes[offset(&rec["key_offset"])..].starts_with(b"nk"));
        for (f, n, t, v) in [
            ("flags", "Flags", 4, flags),
            ("name", "DistributionName", 1, name),
            ("filesystem_version", "Version", 4, "2"),
        ] {
            let at = offset(&rec[f]["value_offset"]);
            assert!(bytes[at..].starts_with(b"vk"));
            assert!(bytes[at + 20..].starts_with(n.as_bytes()));
            assert_eq!(rec[f]["kind"], t);
            assert_eq!(rec[f]["value"], v);
        }
    }
}
#[test]
fn gaps_conflicts_and_changes() {
    let run = |e: Vec<K>, a: String, b: String| run_copy(&sample(e), &a, &b, "regf-gaps").unwrap();
    for (i, kind, data, why) in [
        (0, 4, 1u32.to_le_bytes().to_vec(), "hive_conflict"),
        (2, 4, vec![7], "hive_invalid_value"),
        (2, 1, sz("7"), "hive_wrong_type"),
        (3, 1, sz("Other"), "hive_conflict"),
        (3, 1, vec![65, 0], "hive_invalid_value"),
        (3, 1, vec![], "hive_missing_field"),
    ] {
        let mut one = entry(ONE);
        if data.is_empty() {
            one.vals.remove(i);
        } else {
            one.vals[i].1 = kind;
            one.vals[i].2 = data;
        }
        let m = run(vec![one, entry(TWO)], profile(), listing());
        assert_eq!(m["rows"][0]["reason"], why);
        assert_eq!(m["rows"][1]["decision"], "wsl2");
        assert_eq!(m["uncertain"], 1);
    }
    let m = run(vec![entry(ONE)], profile(), listing());
    assert_eq!(m["rows"][1]["reason"], "hive_missing_registration");
    let pair = || vec![entry(ONE), entry(TWO)];
    let m = run(pair(), profile().replacen("Two", "Moved", 1), listing());
    assert_eq!(m["uncertain"], 2);
    assert_eq!(m["rows"][1]["reason"], "changed");
    let m = run(pair(), profile(), listing().lines().next().unwrap().into());
    assert_eq!(m["uncertain"], 2);
    assert_eq!(m["rows"][0]["reason"], "missing_listing");
    let m = run(
        pair(),
        profile().replace(B, "cccccccc-2222-3333-4444-555555555555"),
        listing().replace(B, "cccccccc-2222-3333-4444-555555555555"),
    );
    assert_eq!(m["rows"].as_array().unwrap().len(), 3);
    assert_eq!(m["rows"][1]["reason"], "missing_registration");
    assert_eq!(m["uncertain"], 2);
}
#[test]
fn broken_and_ambiguous() {
    let mut one = entry(ONE);
    one.vals.push(("fLaGs", 4, vec![0; 4]));
    let mut broken = sample(vec![entry(ONE)]);
    broken[4] ^= 1;
    for bytes in [
        broken,
        vec![0; 1024 * 1024 + 1],
        build(k("Root", vec![])),
        sample(vec![one]),
        sample(vec![entry(ONE), entry(ONE)]),
        sample(vec![entry("NotGuid")]),
    ] {
        assert!(run_copy(&bytes, &profile(), &listing(), "regf-broken").is_err());
    }
}
#[test]
fn disk_veto_and_report_integrity() {
    let root = dir("regf-joined");
    let mut files = vec![];
    let mut pins = vec![];
    for (name, data) in [
        ("p", profile()),
        ("l", listing()),
        ("r", locations()),
        ("d", FILES.into()),
        ("w", RULES.into()),
        ("s", DISKS.into()),
    ] {
        files.push(write(&root, name, data.as_bytes()).display().to_string());
        pins.push(hash(data.as_bytes()));
    }
    let mut two = entry(TWO);
    two.vals[2].2 = 7u32.to_le_bytes().to_vec();
    let bytes = sample(vec![entry(ONE), two]);
    let path = write(&root, "closed.bin", &bytes);
    let mut args = vec![
        "virt-inventory".into(),
        format!("{}|{}", files[..4].join("|"), path.display()),
        format!("{}|{}", pins[..4].join("|"), hash(&bytes)),
        files[4..].join("|"),
        pins[4..].join("|"),
        "--html".into(),
        root.0.join("closed.html").display().to_string(),
    ];
    let r = virt_inventory(&args);
    assert_eq!(r.code, 6, "{:?}", r.error);
    let m = serde_json::to_value(r.result.unwrap()).unwrap();
    assert_eq!(m["matches"], 0);
    assert_eq!(m["rows"][0]["reason"], "hive_conflict");
    args[5] = "--check".into();
    args.push(r.report_sha256.unwrap());
    assert_eq!(virt_inventory(&args).code, 6);
    let page = std::fs::read_to_string(&args[6]).unwrap();
    assert!(page.contains("REGF · hive_conflict"));
    let forged = page.replace("hive_conflict", "matching_hive");
    std::fs::write(&args[6], &forged).unwrap();
    args[7] = hash(forged.as_bytes());
    assert!(virt_inventory(&args).report_error.is_some());
    args.truncate(5);
    let good = sample(vec![entry(ONE), entry(TWO)]);
    std::fs::write(path, &good).unwrap();
    assert_eq!(virt_inventory(&args).code, 4);
    args[2] = args[2].replace(&hash(&bytes), &hash(&good));
    assert_eq!(
        serde_json::to_value(virt_inventory(&args).result.unwrap()).unwrap()["matches"],
        1
    );
}

const BASE: &str =
    r"C:\Users\labtest\virt03-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\disk-identity\Imported";
const VOL: &str = "0123456789abcdef";
const DIR_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FILE_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
fn reference() -> String {
    format!(
        "difiro.virt-wsl-import/1\tsynthetic\n{SID}\t{B}\t{BASE}\tcustom.vhdx\t{VOL}\t{DIR_ID}\t{FILE_ID}\n"
    )
}
fn imported() -> K {
    let mut two = entry(TWO);
    two.vals.extend([
        ("BasePath", 1, sz(BASE)),
        ("VhdFileName", 1, sz("custom.vhdx")),
    ]);
    two
}
fn evaluate_import(two: K, input: &str) -> Result<serde_json::Value> {
    let root = dir(&format!("regf-import-{:?}", std::thread::current().id()));
    let bytes = sample(vec![entry(ONE), two]);
    let path = write(&root, "fixture.bin", &bytes);
    let src = |s: &str| Source {
        tsv: s.into(),
        path: "lab".into(),
        sha256: hash(s.as_bytes()),
    };
    let p = linked::with_import(
        decode(src(&profile()), src(RULES))?,
        src(&listing()),
        path.to_str().unwrap(),
        &hash(&bytes),
        src(input),
    )?;
    let r = disks::compare(
        src(&format!(
            "difiro.virt-wsl-locations/1\tsynthetic\n{SID}\t{B}\tTwo\twsl2\t{VOL}\t{DIR_ID}\tcustom.vhdx\n"
        )),
        src(&format!(
            "difiro.virt-wsl-disks/1\tsynthetic\n{VOL}\t{DIR_ID}\tcustom.vhdx\t{FILE_ID}\n"
        )),
        src(&format!("difiro.virt-wsl-disk-scope/1\t2\n{VOL}\n")),
    )?;
    Ok(serde_json::to_value(disks::joined::Joined::new(p, r)).unwrap())
}
#[test]
fn import_fields_and_privacy() {
    let r = reference();
    let good = evaluate_import(imported(), &r).unwrap();
    let i = &good["profile"]["hive"]["import"];
    assert_eq!(i["source"]["sha256"], hash(r.as_bytes()));
    assert_eq!(good["matches"], 1);
    assert_eq!(good["station_link"], "not_established");
    assert_eq!(good["profile"]["listing_independence"], "not_established");
    for field in ["base", "name"] {
        assert_eq!(i[field]["kind"], 1);
        assert_eq!(i[field]["status"], "equal");
        assert!(i[field]["value_offset"].is_number());
    }
    let old = run_copy(
        &sample(vec![entry(ONE), imported()]),
        &profile(),
        &listing(),
        "regf-legacy",
    )
    .unwrap();
    assert!(old["hive"].get("import").is_none());
    for (index, kind, bytes, status) in [
        (
            4,
            1,
            sz(&BASE.replace("Imported", "ProfileA")),
            "different_bytes",
        ),
        (5, 1, sz("ext4.vhdx"), "different_bytes"),
        (4, 1, sz(r"\\DO_NOT_PROJECT\share"), "different_bytes"),
        (4, 2, sz(BASE), "wrong_type"),
        (5, 1, vec![1, 0, 2], "different_bytes"),
        (5, 1, vec![], "missing"),
    ] {
        let mut two = imported();
        if bytes.is_empty() {
            two.vals.remove(index);
        } else {
            two.vals[index].1 = kind;
            two.vals[index].2 = bytes;
        }
        let m = evaluate_import(two, &r).unwrap();
        assert_eq!(m["matches"], 0);
        assert_eq!(m["rows"][0]["reason"], "import_fields_unconfirmed");
        assert_eq!(
            m["profile"]["hive"]["import"][if index == 4 { "base" } else { "name" }]["status"],
            status
        );
        assert!(!m.to_string().contains("DO_NOT_PROJECT"));
    }
    let mut two = imported();
    two.vals.push(("basePATH", 1, sz(BASE)));
    assert!(evaluate_import(two, &r).is_err());
}
#[test]
fn import_wrong_owner_or_object() {
    let r = reference();
    for (from, to, why) in [
        (B, A, "import_registration_conflict"),
        ("1001", "1002", "import_registration_conflict"),
        (VOL, "0123456789abcdee", "import_identity_conflict"),
        (
            "\taaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "\tcccccccccccccccccccccccccccccccc",
            "import_identity_conflict",
        ),
        (
            FILE_ID,
            "cccccccccccccccccccccccccccccccc",
            "import_identity_conflict",
        ),
    ] {
        let m = evaluate_import(imported(), &r.replace(from, to)).unwrap();
        assert_eq!(m["matches"], 0);
        assert_eq!(m["rows"][0]["reason"], why);
    }
    for bad in [
        r.repeat(2),
        r.replace(BASE, r"\\outside\share"),
        r.replace("Imported", r"..\Imported"),
        r.replace("custom.vhdx", r"..\x.vhdx"),
        r.replace(FILE_ID, DIR_ID),
        r.replace(VOL, "0000000000000000"),
    ] {
        assert!(evaluate_import(imported(), &bad).is_err());
    }
}
#[test]
fn import_pins_and_replay() {
    let root = dir("regf-import-replay");
    let inputs=[
        profile().into_bytes(),listing().into_bytes(),
        format!("difiro.virt-wsl-locations/1\tsynthetic\n{SID}\t{B}\tTwo\twsl2\t{VOL}\t{DIR_ID}\tcustom.vhdx\n").into_bytes(),
        format!("difiro.virt-wsl-disks/1\tsynthetic\n{VOL}\t{DIR_ID}\tcustom.vhdx\t{FILE_ID}\n").into_bytes(),
        sample(vec![entry(ONE),imported()]),reference().into_bytes(),RULES.as_bytes().to_vec(),
        format!("difiro.virt-wsl-disk-scope/1\t2\n{VOL}\n").into_bytes()
    ];
    let paths: Vec<_> = inputs
        .iter()
        .enumerate()
        .map(|(i, b)| write(&root, &i.to_string(), b).display().to_string())
        .collect();
    let pins = inputs.each_ref().map(|b| hash(b));
    let mut args = vec![
        "virt-inventory".into(),
        paths[..6].join("|"),
        pins[..6].join("|"),
        paths[6..].join("|"),
        pins[6..].join("|"),
        "--html".into(),
        root.0.join("import.html").display().to_string(),
    ];
    let r = virt_inventory(&args);
    assert_eq!(r.code, 6, "{:?}", r.error);
    assert_eq!(
        serde_json::to_value(r.result.unwrap()).unwrap()["matches"],
        1
    );
    args[5] = "--check".into();
    args.push(r.report_sha256.unwrap());
    assert_eq!(virt_inventory(&args).code, 6);
    let html = std::fs::read_to_string(&args[6]).unwrap();
    assert!(html.contains("BasePath equal · VhdFileName equal"));
    // Swap only the recorded origins of the two identical Version DWORDs.
    let m = run_copy(&inputs[4], &profile(), &listing(), "regf-owner-replay").unwrap();
    let marker = |id: &str| {
        format!(
            "&quot;value_offset&quot;:{}",
            m["hive"]["registrations"][id]["filesystem_version"]["value_offset"]
        )
    };
    let (a, b) = (marker(A), marker(B));
    for field in [&a, &b] {
        assert_eq!(html.matches(field).count(), 1);
    }
    let forged = html
        .replace(&a, "SWAP_VK")
        .replace(&b, &a)
        .replace("SWAP_VK", &b);
    assert_ne!(html, forged);
    std::fs::write(&args[6], &forged).unwrap();
    let mut swapped = args.clone();
    swapped[7] = hash(forged.as_bytes());
    assert!(virt_inventory(&swapped).report_error.is_some());
    std::fs::write(&args[6], &html).unwrap();
    assert_eq!(virt_inventory(&args).code, 6);
    for pin in &pins {
        let mut bad = args.clone();
        for j in [2, 4] {
            bad[j] = bad[j].replace(pin, &"0".repeat(64));
        }
        assert_eq!(virt_inventory(&bad).code, 4);
    }
    let changed = reference().replace(FILE_ID, "cccccccccccccccccccccccccccccccc");
    std::fs::write(&paths[5], &changed).unwrap();
    args[2] = args[2].replace(&pins[5], &hash(changed.as_bytes()));
    assert!(virt_inventory(&args).report_error.is_some());
}

// Locate the value-list slots from the fixture's NK, not by scanning for VK tags.
fn slots(bytes: &[u8], key: usize) -> usize {
    let pos = 4100 + key + 40;
    4100 + u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize
}

#[test]
fn separate_value_lists() {
    let bytes = sample(vec![entry(ONE), imported()]);
    let scan = |b: &[u8]| crate::hive::lxss::scan(b, Some(TWO));
    let entries = scan(&bytes).unwrap();
    let list = |id| {
        let rec = entries.iter().find(|r| r.name == id).unwrap();
        slots(&bytes, rec.key as usize)
    };
    let (a, b) = (list(ONE), list(TWO));
    let slot = |i| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
    // Version is byte-identical. An unchanged copy must still distinguish the two owners.
    assert_ne!(slot(a), slot(b));
    let mut swapped = bytes.clone();
    swapped[a..a + 4].copy_from_slice(&bytes[b..b + 4]);
    swapped[b..b + 4].copy_from_slice(&bytes[a..a + 4]);
    let changed = scan(&swapped).unwrap();
    for (id, other) in [(ONE, b), (TWO, a)] {
        let rec = changed.iter().find(|r| r.name == id).unwrap();
        assert_eq!(rec.fields[2].as_ref().unwrap().offset, slot(other));
    }
    // Sharing a VK is invalid even when the second registration would ignore it.
    for (dst, src) in [
        (a + 4, a),
        (a, b),
        (a + 4, b + 4),
        (a + 4, b + 16),
        (a + 4, b + 20),
    ] {
        let mut bad = bytes.clone();
        bad[dst..dst + 4].copy_from_slice(&bytes[src..src + 4]);
        assert!(scan(&bad).is_err(), "shared slot {dst} <- {src}");
    }
    for at in [a, b, b + 16, b + 20] {
        let mut bad = bytes.clone();
        let vk = 4096 + slot(at) as usize;
        assert!(bad[vk + 3] >= 128);
        let size = i32::from_le_bytes(bad[vk..vk + 4].try_into().unwrap());
        bad[vk..vk + 4].copy_from_slice(&(-size).to_le_bytes());
        assert!(scan(&bad).is_err());
    }
}
