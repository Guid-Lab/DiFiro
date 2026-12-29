use super::*;

struct Folder(PathBuf);
impl Folder {
    fn new(name: &str) -> Self {
        let at = std::env::temp_dir().join(format!("difiro-content-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&at).unwrap();
        Self(at)
    }
    fn file(&self, name: &str, data: &[u8]) -> String {
        let at = self.0.join(name);
        std::fs::write(&at, data).unwrap();
        at.to_string_lossy().into_owned()
    }
}
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rows<'a>(report: &'a Value, table: &str) -> &'a [Value] {
    report["tables"][table]
        .as_array()
        .map_or(&[], Vec::as_slice)
}

#[test]
fn a_scope_can_begin_with_a_place() {
    assert_eq!(place(r"C:\a.bin"), (0, Path::new(r"C:\a.bin")));
    assert_eq!(place(r"0x200:C:\a.bin"), (512, Path::new(r"C:\a.bin")));
    assert_eq!(
        place(r"512:C:\a.bin:stream"),
        (512, Path::new(r"C:\a.bin:stream"))
    );
    assert_eq!(place(r"\\server\x"), (0, Path::new(r"\\server\x")));
    assert_eq!(place("/tmp/1:2"), (0, Path::new("/tmp/1:2")));
}

#[test]
fn metadata_names_the_content_and_the_sums() {
    let folder = Folder::new("metadata");
    let path = folder.file("invoice.pdf", &zip::tests::word());
    let report = metadata(&path).unwrap();
    let get = |name: &str| {
        let found = rows(&report, "metadata").iter().find(|r| r["name"] == name);
        found.map(|r| r["value"].as_str().unwrap().to_owned())
    };
    assert_eq!(get("Extension").unwrap(), "Does not fit the content");
    assert_eq!(get("SHA-256").unwrap().len(), 64);
    assert!(get("Author").is_some(), "{report:#}");

    let path = folder.file("Login Data", b"SQLite format 3\0lab-password");
    let report = metadata(&path).unwrap();
    assert!(report["unread"].to_string().contains(WITHHELD));
    assert!(!report.to_string().contains("lab-password"));
    assert!(
        metadata("/no/such/file").unwrap()["unread"]
            .to_string()
            .contains("not found")
    );
}

#[test]
fn hex_shows_one_part_and_names_the_next() {
    let folder = Folder::new("hex");
    let data: Vec<u8> = (0..HEX_PART + 20).map(|i| i as u8).collect();
    let path = folder.file("a.bin", &data);
    let report = hex(&path).unwrap();
    let first = rows(&report, "hex");
    assert_eq!(first.len(), HEX_PART / 16);
    assert_eq!(first[4]["offset"], "0x00000040");
    assert_eq!(
        first[4]["hex"],
        "40 41 42 43 44 45 46 47 48 49 4A 4B 4C 4D 4E 4F"
    );
    assert_eq!(first[4]["text"], "@ABCDEFGHIJKLMNO");
    assert!(report["notes"].to_string().contains("starts at 0x00010000"));
    let report = hex(&format!("0x10005:{path}")).unwrap();
    assert_eq!(rows(&report, "hex").len(), 2);
    assert_eq!(rows(&report, "hex")[1]["hex"], "10 11 12 13");
    let report = hex(&format!("99999999:{path}")).unwrap();
    assert!(report["notes"].to_string().contains("Nothing at"));
    let secret = folder.file("Cookies", b"lab-secret");
    for read in [hex, strings] {
        let report = read(&secret).unwrap();
        assert!(report["unread"].to_string().contains(WITHHELD));
        assert!(!report.to_string().contains("lab-secret"));
    }
}

#[test]
fn strings_have_their_encoding_and_place() {
    let folder = Folder::new("strings");
    let mut data = b"\0\x01four\0five5\0".to_vec();
    data.extend("Zażółć gęślą".encode_utf16().flat_map(u16::to_le_bytes));
    data.extend([0xff; 7]);
    data.extend("Odd place".encode_utf16().flat_map(u16::to_le_bytes));
    let report = strings(&folder.file("a.bin", &data)).unwrap();
    let found: Vec<_> = rows(&report, "strings")
        .iter()
        .map(|r| (r["encoding"].as_str().unwrap(), r["text"].as_str().unwrap()))
        .collect();
    assert_eq!(
        found,
        [
            ("ASCII", "five5"),
            ("UTF-16LE", "Zażółć gęślą"),
            ("UTF-16LE", "Odd place")
        ]
    );
}

#[test]
fn a_part_is_saved_with_its_sum() {
    let folder = Folder::new("save");
    let from = folder.file("a.bin", b"0123456789");
    let to = folder.0.join("part.bin");
    let (len, sum) = save(Path::new(&from), 2, 3, &to).unwrap();
    assert_eq!((len, sum), (3, format!("{:x}", Sha256::digest(b"234"))));
    assert_eq!(std::fs::read(&to).unwrap(), b"234");
    assert!(save(Path::new(&from), 0, 1, &to).is_err());
    let other = folder.0.join("other.bin");
    assert!(save(Path::new(&from), 10, 1, &other).is_err());
    let secret = folder.file("SAM.save.key4.db", b"x");
    assert!(save(Path::new(&secret), 0, 1, &other).is_ok());
    std::fs::remove_file(&other).unwrap();
    let secret = folder.file("key4.db", b"x");
    assert_eq!(
        save(Path::new(&secret), 0, 1, &other).unwrap_err(),
        WITHHELD
    );
    assert!(!other.exists());
}

#[test]
fn a_folder_has_one_row_for_every_file() {
    let folder = Folder::new("overview");
    std::fs::create_dir(folder.0.join("below")).unwrap();
    folder.file("report.docx", &zip::tests::word());
    folder.file("below/a.txt", b"text");
    let report = overview(&folder.0.to_string_lossy()).unwrap();
    let found = rows(&report, "filemeta");
    assert_eq!(found.len(), 2);
    let word = found.iter().find(|r| r["name"] == "report.docx").unwrap();
    assert_eq!(word["extension"], "Fits");
    assert!(
        word["author"].is_string() && word["saved_by"].is_string(),
        "{word}"
    );
}

#[test]
fn a_downloaded_file_names_its_source() {
    let mut f = Facts::default();
    zone(
        "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://lab.example/\r\nHostUrl=https://lab.example/a?b=c\r\n",
        &mut f,
    );
    assert_eq!(f.get(&["Zone"]), Some("3, Internet"));
    assert_eq!(f.get(&["Address"]), Some("https://lab.example/a?b=c"));
    assert_eq!(f.get(&["Page"]), Some("https://lab.example/"));
}

#[test]
fn a_question_is_text_or_bytes() {
    let ask = |folder, text, bytes| super::question(folder, text, bytes);
    assert_eq!(ask("C:\\W", "a|b", "").unwrap(), "text a|b|C:\\W");
    assert_eq!(ask("C:\\W", "", "4D ?? 5A").unwrap(), "hex 4D ?? 5A|C:\\W");
    for (folder, text, bytes) in [
        ("", "a", ""),
        ("C:\\W", "", ""),
        ("C:\\W", "a", "4D"),
        ("C:\\W", "", "4"),
        ("C:\\W", "", "??"),
        ("C:\\W", "", "zz"),
    ] {
        assert!(ask(folder, text, bytes).is_err(), "{folder} {text} {bytes}");
    }
}

#[test]
fn a_number_is_decimal_or_hexadecimal() {
    assert_eq!(super::number(" 4 096 "), Ok(4096));
    assert_eq!(super::number("0X1f"), Ok(31));
    for text in ["", "-1", "0x", "1f", "0x1_0000_0000_0000_0000"] {
        assert!(super::number(text).is_err(), "{text}");
    }
}

#[test]
fn a_picture_without_text_is_passed_quickly() {
    let began = std::time::Instant::now();
    assert!(super::runs(&[0xff, 0].repeat(1 << 20), 5).is_empty());
    assert!(began.elapsed().as_secs() < 20);
}

#[test]
fn scan_options_stop_and_session_exclusion_are_effective() {
    let lab = Folder::new("scope");
    lab.file("one.txt", b"DFIRO-UI52");
    let sub = lab.0.join("nested");
    std::fs::create_dir(&sub).unwrap();
    lab.file("nested/two.txt", b"DFIRO-UI52");
    let files = |recursive| {
        let mut files = Vec::new();
        let mut failures = Vec::new();
        let top = target(&lab.0.to_string_lossy(), recursive, true);
        scan_files(Path::new(&top), &mut failures, &mut |path, _| {
            files.push(path.to_owned());
            true
        });
        (files.len(), failures)
    };
    assert_eq!(files(true), (2, vec![]));
    assert_eq!(files(false), (1, vec![]));
    assert_eq!(
        crate::live::scan::excluding(&sub, || files(true)),
        (1, vec![])
    );
    let progress = std::sync::Arc::new(crate::live::scan::Progress::default());
    progress.stop();
    let (n, issues) = progress.run(|| files(true));
    assert_eq!(n, 0);
    assert!(issues[0].1.contains("Stopped"));
    assert_eq!(files(true), (2, vec![]));
}
