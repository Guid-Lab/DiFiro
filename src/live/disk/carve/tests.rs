use super::medium::tests::medium;
use super::*;
use crate::live::disk::recover::tests::Folder;
use crate::live::volume::DATA;
use crate::live::volume::image::{Image, named, near, put, standard};
use crate::signatures::structure::tests::samples;
use std::fs;

const KB: usize = 1024;

fn builtin() -> Chosen {
    Chosen::open("").unwrap()
}

fn told(data: Vec<u8>, scope: &str, limits: &Limits) -> Value {
    let q = request(scope).unwrap();
    let mut r = Reading::new("carved");
    run(&mut r, &mut medium(data), false, builtin(), &q, limits).unwrap();
    r.finish().unwrap()
}
fn rows<'a>(page: &'a Value, table: &str) -> &'a Vec<Value> {
    page["tables"][table].as_array().unwrap()
}
fn all(scope: &str, data: Vec<u8>) -> Value {
    told(data, scope, &LIMITS)
}
fn sum(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn sample(id: &str) -> Vec<u8> {
    let all = samples();
    all.into_iter().find(|s| s.0 == id).unwrap().2
}

/// A volume with `used` clusters, 1 KB each.
fn volume(used: &[usize]) -> Image {
    let mut i = Image::blank();
    let mut bits = [0u8; 32];
    for c in (0..40).chain(used.iter().copied()) {
        bits[c / 8] |= 1 << (c % 8);
    }
    i.file(6, 1, &[named(5, "$Bitmap"), near(DATA, "", &bits)]);
    i
}

#[test]
fn a_request_names_the_set_the_place_and_the_start() {
    let q = request(r"C:\rules|D:|whole|0x200").unwrap();
    assert_eq!(
        (q.set, q.place, q.whole, q.from),
        (r"C:\rules", "D:", true, 512)
    );
    let q = request("|a.dd").unwrap();
    assert_eq!((q.set, q.place, q.whole, q.from), ("", "a.dd", false, 0));
    for bad in ["a.dd", "||free|0", "|a|some|0", "|a|free|-1", "|a|free|0|1"] {
        assert!(request(bad).is_err(), "{bad}");
    }
    assert_eq!(task("", " D: ", true, " 4096 ").unwrap(), "|D:|whole|4096");
    assert_eq!(task("", "D:", false, "").unwrap(), "|D:|free|0");
    assert!(task("", "", false, "").is_err());
    assert!(task("", "D:", false, "x").is_err());
    assert!(task("/no/such/set", "D:", false, "").is_err());
}

#[test]
fn every_format_is_found_in_a_plain_image_with_its_sum() {
    let mut image = vec![0; 512];
    let mut want = Vec::new();
    for (id, extension, data) in samples() {
        want.push((
            image.len() as u64,
            format!("difiro-common/{id}"),
            extension,
            data.clone(),
        ));
        image.extend(data);
        image.resize((image.len() + 512).next_multiple_of(512), 0);
    }
    let before = sum(&image);
    let mut m = medium(image);
    let mut r = Reading::new("carved");
    let q = request("|x|free").unwrap();
    run(&mut r, &mut m, false, builtin(), &q, &LIMITS).unwrap();
    let size = m.size as usize;
    assert_eq!(sum(&m.bytes(0, size)), before);
    let page = r.finish().unwrap();
    let found = rows(&page, "carved");
    for (at, id, extension, data) in want {
        let f = found
            .iter()
            .find(|f| f["offset"] == at && f["signature"] == id.as_str())
            .unwrap_or_else(|| panic!("{id}"));
        assert_eq!(f["extension"], extension, "{id}");
        assert_eq!(f["size"], data.len(), "{id}");
        assert_eq!(f["sha256"], sum(&data).as_str(), "{id}");
        let kinds = &builtin().kinds;
        let kind = kinds.iter().find(|k| k.id == id).unwrap();
        let state = match &kind.signature.structure {
            Some(_) => "Consistent",
            None => "Not checked",
        };
        assert_eq!(f["structure"], state, "{id}");
        assert_eq!(f["clusters"], "Not known, no NTFS volume");
        assert_eq!(f["saving"], "Can be saved");
    }
    let area = &rows(&page, "carvedareas")[0];
    assert_eq!(area["what"], "Whole image, not NTFS");
    assert_eq!(
        (&area["block"], &area["searched"]),
        (&json!(512), &json!(size))
    );
    let set = &rows(&page, "carvedset")[0];
    assert_eq!(set["sha256"], sum(signatures::BUILTIN.as_bytes()).as_str());
    assert_eq!(
        (&set["signatures"], &set["state"]),
        (&json!(28), &json!("Used"))
    );
}

#[test]
fn clusters_structure_and_end_are_separate_results() {
    let png = sample("png");
    assert!(png.len() < KB);
    // A consistent file, a damaged one, one without its end and one in use.
    let mut i = volume(&[80, 90, 101]);
    i.cluster(50, &png);
    let mut bad = png.clone();
    bad[20] ^= 1;
    i.cluster(60, &bad);
    let mut cut = png[..40].to_vec();
    cut.resize(KB, 7);
    i.cluster(70, &cut);
    i.cluster(80, &png);
    let mut bmp = vec![9; 3 * KB];
    bmp[..54].copy_from_slice(&sample("bmp")[..54]);
    let page = all("|x|free", i.0.clone());
    let found = rows(&page, "carved");
    let at = |c: usize| {
        let mut all = found.iter().filter(|f| f["cluster"] == c);
        all.next()
    };
    let one = at(50).unwrap();
    assert_eq!(one["structure"], "Consistent");
    assert_eq!(
        (&one["clusters"], &one["used"]),
        (&json!("All free now"), &json!(0))
    );
    assert_eq!(one["sha256"], sum(&png).as_str());
    assert_eq!(
        (&one["offset"], &one["sector"]),
        (&json!(50 * KB), &json!(100))
    );
    let damaged = at(60).unwrap();
    assert!(
        damaged["structure"]
            .as_str()
            .unwrap()
            .starts_with("Not consistent: ")
    );
    let cut = at(70).unwrap();
    assert_eq!(
        (&cut["end"], &cut["sha256"]),
        (&json!("Not found"), &Value::Null)
    );
    // The size ends at the first cluster of another file.
    assert_eq!(cut["size"], 10 * KB);
    assert_eq!(at(80), None);
    let area = &rows(&page, "carvedareas")[0];
    assert_eq!(area["skipped"], 43 * KB);
    assert_eq!(area["searched"], (256 - 43) * KB);

    let page = all("|x|whole", i.0);
    let found = rows(&page, "carved");
    let used = found.iter().find(|f| f["cluster"] == 80).unwrap();
    assert_eq!(used["clusters"], "Used by a file");
    assert_eq!(used["structure"], "Consistent");
    assert_eq!(used["saving"], TAKEN);
}

#[test]
fn clusters_of_other_files_are_zeros_in_a_finding() {
    let mut wav = sample("riff-wave");
    let size = 3 * KB;
    wav.resize(size, 5);
    put(&mut wav, 4, &(size as u32 - 8).to_le_bytes());
    let data = wav.windows(4).position(|w| w == b"data").unwrap();
    put(
        &mut wav,
        data + 4,
        &((size - data - 8) as u32).to_le_bytes(),
    );
    let mut i = volume(&[51]);
    for (n, part) in wav.chunks(KB).enumerate() {
        i.cluster(50 + n, part);
    }
    let page = all("|x", i.0.clone());
    let f = &rows(&page, "carved")[0];
    assert_eq!(
        (&f["size"], &f["end"]),
        (&json!(size), &json!("Size in the header"))
    );
    assert_eq!(f["clusters"], "1 of 3 used by other files");
    wav[KB..2 * KB].fill(0);
    assert_eq!(f["sha256"], sum(&wav).as_str());

    let folder = Folder::new("carve");
    let to = folder.0.join("a.wav");
    let sha = f["sha256"].as_str();
    let w = Wanted {
        set: "",
        place: "x",
        offset: 50 * KB as u64,
        signature: "difiro-common/riff-wave",
        sha256: sha,
    };
    let kinds = builtin().kinds;
    let mut m = medium(i.0.clone());
    let done = save_from(&mut m, &kinds, &w, &to, |_| Ok(())).unwrap();
    assert_eq!(fs::read(&to).unwrap(), wav);
    assert_eq!((done.state, done.gap_bytes), ("partial", KB as u64));
    let parts: Vec<_> = done
        .parts
        .iter()
        .map(|p| (p.at, p.place, p.length, p.content))
        .collect();
    let kb = KB as u64;
    assert_eq!(
        parts,
        [
            (0, Some(50 * kb), kb, FREE),
            (kb, Some(51 * kb), kb, REUSED),
            (2 * kb, Some(52 * kb), kb, FREE),
        ]
    );
    let about: Value = serde_json::from_slice(&fs::read(description(&to)).unwrap()).unwrap();
    assert_eq!(about["source"]["signature_set"]["version"], "1.0.0");
    assert_eq!(about["source"]["offset"], 50 * KB);
    assert_eq!(folder.names().len(), 2);

    let refused = |w: &Wanted, data: Vec<u8>| {
        let to = folder.0.join("b.wav");
        let e = save_from(&mut medium(data), &kinds, w, &to, |_| Ok(()));
        assert_eq!(folder.names().len(), 2);
        e.err().unwrap()
    };
    let other = Wanted {
        sha256: Some("00"),
        ..w
    };
    assert!(refused(&other, i.0.clone()).contains("not the one in the list"));
    let off = Wanted {
        offset: 50 * kb + 512,
        ..w
    };
    assert!(refused(&off, i.0.clone()).contains("every 1024 bytes"));
    let gone = Wanted {
        offset: 60 * kb,
        ..w
    };
    assert!(refused(&gone, i.0.clone()).contains("not there any more"));
    let unknown = Wanted {
        signature: "difiro-common/none",
        ..w
    };
    assert!(refused(&unknown, i.0.clone()).contains("no signature"));
    let taken = Wanted {
        offset: 51 * kb,
        ..w
    };
    assert_eq!(refused(&taken, i.0.clone()), TAKEN);
    let e = save_from(&mut medium(i.0.clone()), &kinds, &w, &to, |_| Ok(()));
    assert!(e.is_err(), "an existing file is kept");
    assert_eq!(fs::read(&to).unwrap(), wav);
    let to = folder.0.join("c.wav");
    let e = save_from(&mut medium(i.0), &kinds, &w, &to, |_| Err("no".into()));
    assert_eq!((e.err().unwrap().as_str(), folder.names().len()), ("no", 2));
}

#[test]
fn files_with_credentials_are_listed_and_not_saved() {
    let hive = sample("regf");
    let mut i = volume(&[]);
    for (n, part) in hive.chunks(KB).enumerate() {
        i.cluster(50 + n, part);
    }
    let page = all("|x", i.0.clone());
    let f = rows(&page, "carved")
        .iter()
        .find(|f| f["signature"] == "difiro-common/regf")
        .unwrap();
    let kept = held(&hive[..hive.len().min(HEAD)]);
    assert_eq!(f["saving"] == WITHHELD, kept);
    assert_eq!(f["sha256"].is_null(), kept);
    let folder = Folder::new("carve-held");
    let w = Wanted {
        set: "",
        place: "x",
        offset: 50 * KB as u64,
        signature: "difiro-common/regf",
        sha256: None,
    };
    let to = folder.0.join("a");
    let e = save_from(&mut medium(i.0), &builtin().kinds, &w, &to, |_| Ok(()));
    assert_eq!(e.is_err(), kept);
    assert_eq!(folder.names().is_empty(), kept);
}

#[test]
fn a_search_that_stops_tells_where_to_go_on() {
    let png = sample("png");
    let mut i = volume(&[]);
    for c in [50, 60, 70] {
        i.cluster(c, &png);
    }
    let limits = Limits { rows: 1, ..LIMITS };
    let mut image = vec![0; 4 << 20];
    for at in [KB, 2 << 20, 3 << 20] {
        put(&mut image, at, &png);
    }
    let page = told(image.clone(), "|x", &limits);
    assert_eq!(page["state"], "partial");
    let found = |p: &Value| -> Vec<u64> {
        let all = rows(p, "carved").iter();
        all.map(|f| f["offset"].as_u64().unwrap()).collect()
    };
    assert_eq!(found(&page), [KB as u64]);
    let text = page["unread"].to_string();
    assert!(
        text.contains("from the offset 1048576 for the rest"),
        "{text}"
    );
    let rest = all("|x|free|1048576", image);
    assert_eq!(found(&rest), [2 << 20, 3 << 20]);
    let q = request("|x|free|99999999").unwrap();
    let mut r = Reading::new("carved");
    let e = run(&mut r, &mut medium(i.0), false, builtin(), &q, &LIMITS);
    assert!(e.is_err());
}

#[test]
fn records_come_from_free_clusters_only() {
    use super::lost::tests::{child, raw};
    let mut i = volume(&[61]);
    let more = [standard(50), child(30, 3, "a.txt"), near(DATA, "", b"abc")];
    i.cluster(60, &raw(40, 7, 0, &more));
    i.cluster(61, &raw(41, 7, 0, &more));
    i.cluster(62, &raw(30, 4, 2, &[child(5, 5, "Docs")]));
    let page = all("|x|whole", i.0);
    let lost: Vec<_> = rows(&page, "lostrecords")
        .iter()
        .map(|r| (r["entry"].as_u64().unwrap(), r["path"].as_str().unwrap()))
        .collect();
    assert_eq!(lost, [(40, r"\Docs\a.txt"), (30, r"\Docs")]);
}

#[test]
fn a_set_of_the_examiner_changes_the_result() {
    let folder = Folder::new("carve-set");
    let set = folder.0.join("mine.json");
    let text = signatures::tests::set(json!([
        {"id": "note", "title": "Note", "extension": "note", "header_text": "NOTE!", "max_size": 600},
        {"id": "bad", "title": "Bad", "extension": "bad", "header": "zz", "max_size": 600},
    ]));
    fs::write(&set, &text).unwrap();
    let chosen = Chosen::open(set.to_str().unwrap()).unwrap();
    let mut image = vec![0; 4 * KB];
    put(&mut image, KB, b"NOTE!");
    put(&mut image, 2 * KB, &sample("png"));
    let mut r = Reading::new("carved");
    let q = request("s|x").unwrap();
    run(&mut r, &mut medium(image), false, chosen, &q, &LIMITS).unwrap();
    let page = r.finish().unwrap();
    let found = rows(&page, "carved");
    assert_eq!(found.len(), 1);
    assert_eq!(
        (&found[0]["signature"], &found[0]["structure"]),
        (&json!("mine/note"), &json!("Not checked"))
    );
    let used = &rows(&page, "carvedset")[0];
    assert_eq!(
        (&used["version"], &used["signatures"]),
        (&json!("3"), &json!(1))
    );
    assert_eq!(
        (&used["sha256"], &used["text"]),
        (&json!(sum(text.as_bytes())), &json!(text))
    );
    assert!(used["state"].as_str().unwrap().contains("bad is refused: "));
    assert_eq!(page["state"], "partial");

    fs::write(folder.0.join("other.json"), &text).unwrap();
    let twice = Chosen::open(folder.0.to_str().unwrap()).unwrap();
    assert_eq!((twice.kinds.len(), twice.rows.len()), (1, 2));
    assert!(
        twice
            .refused
            .iter()
            .any(|r| r.1.contains("another file has the set"))
    );
    fs::write(&set, "{}").unwrap();
    let e = Chosen::open(set.to_str().unwrap()).err().unwrap();
    assert!(e.starts_with("No signature can be used. "), "{e}");

    let own = folder.0.join("own.json");
    export(&own).unwrap();
    assert_eq!(Chosen::open(own.to_str().unwrap()).unwrap().kinds.len(), 28);
    assert!(export(&own).is_err());
}

#[test]
fn packed_images_are_refused() {
    let folder = Folder::new("carve-open");
    let path = folder.0.join("a.e01");
    fs::write(&path, b"EVF\x09\x0D\x0A\xFF\x00rest").unwrap();
    let e = medium::open(path.to_str().unwrap()).err().unwrap();
    assert!(e.starts_with("an E01 image cannot be searched"), "{e}");
    fs::write(&path, vec![0; 700]).unwrap();
    let (m, drive) = medium::open(path.to_str().unwrap()).unwrap();
    assert_eq!((m.size, drive), (700, None));
    assert!(medium::open("no such file").is_err());
    assert!(medium::open(r"\\.\PhysicalDrive0").is_err());
}

#[test]
fn the_console_saves_a_finding_and_the_signatures() {
    use crate::interface::carved_save;
    let folder = Folder::new("carve-console");
    let path = |name: &str| folder.0.join(name).to_string_lossy().into_owned();
    let png = sample("png");
    let mut image = vec![0; 8 * KB];
    put(&mut image, KB, &png);
    std::fs::write(path("a.img"), &image).unwrap();
    let call = |words: &[&str]| {
        let words: Vec<String> = words.iter().map(|w| w.to_string()).collect();
        let reply = carved_save(&words);
        (reply.code, serde_json::to_value(&reply.result).unwrap())
    };
    let id = "difiro-common/png";
    let (from, set) = (path("a.img"), path("set.json"));
    let (code, saved) = call(&["carved-save", &from, "0x400", id, &path("a.png")]);
    assert_eq!((code, &saved["sha256"]), (0, &json!(sum(&png))));
    assert_eq!(std::fs::read(path("a.png")).unwrap(), png);

    assert_eq!(call(&["signatures-save", &set]).0, 0);
    assert_eq!(std::fs::read(&set).unwrap(), signatures::BUILTIN.as_bytes());
    assert_ne!(call(&["signatures-save", &set]).0, 0);
    let good = sum(&png);
    let b = path("b.png");
    let own = ["carved-save", &from, "1024", id, &b, "--set", &set];
    assert_eq!(call(&[&own[..], &["--sha256", &good]].concat()).0, 0);
    let c = path("c.png");
    let wrong = ["carved-save", &from, "1024", id, &c, "--sha256", "00"];
    assert_eq!(call(&wrong).0, 4);
    assert!(!Path::new(&c).exists());

    for bad in [
        &["carved-save", &from, "1024", id][..],
        &["carved-save", &from, "x", id, &c],
        &["carved-save", &from, "1024", id, &c, "--set"],
        &["carved-save", &from, "1024", id, &c, "--other", "x"],
        &["signatures-save"],
    ] {
        assert_eq!(call(bad).0, 64, "{bad:?}");
    }
}
