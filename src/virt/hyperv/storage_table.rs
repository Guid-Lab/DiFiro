//! Separate synthetic table fragment. Layout per Microsoft OpenVMM hvs_file,
//! 1f2e873791d61beb7ef701991090d85d914a4b12. Never dereference offsets.
use super::*;

pub(in crate::virt) const SCOPE: &str = "difiro.virt-storage-table-scope/1";
const ENTRY: usize = 18;
const SIZE: usize = 8 + 3 * ENTRY;

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    scope: Source,
    scope_version: u32,
    sample: Source,
    bytes: usize,
    entries: [Entry; 3],
    machine_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct Entry {
    pub(super) position: usize,
    pub(super) kind: u8,
    crc32: u32,
    pub(super) file_offset: u64,
    size: u32,
    flags: u8,
}

pub(super) fn parse(bytes: &[u8]) -> Result<[Entry; 3]> {
    ensure(
        bytes.len() == SIZE && bytes[..8] == [1, 0, 0x11, 1, 3, 0, 0, 0],
        "A 62-byte Hyper-V table with three slots is required",
    )?;
    let entry = |position: usize| -> Result<Entry> {
        let b = &bytes[position..position + ENTRY];
        let e = Entry {
            position,
            kind: b[0],
            crc32: u32::from_le_bytes(b[1..5].try_into().unwrap()),
            file_offset: u64::from_le_bytes(b[5..13].try_into().unwrap()),
            size: u32::from_le_bytes(b[13..17].try_into().unwrap()),
            flags: b[17],
        };
        ensure(
            e.crc32 == crate::evtx::crc32(&[&b[..1], &[0; 4], &b[5..]]),
            "CRC-32 of a Hyper-V table entry does not match",
        )?;
        Ok(e)
    };
    let entries = [entry(8)?, entry(26)?, entry(44)?];
    let [a, b, last] = &entries;
    for e in [a, b] {
        ensure(
            matches!((e.kind, e.flags), (2, 1) | (3, 0))
                && matches!(e.file_offset, 12288 | 16384)
                && e.size == 4096,
            "Entry outside the Hyper-V table",
        )?;
    }
    ensure(
        a.kind != b.kind && a.file_offset != b.file_offset,
        "Repeated Hyper-V object kind or slot",
    )?;
    ensure(
        (last.kind, last.file_offset, last.size, last.flags) == (0, 0, 0, 0),
        "An empty final slot in the Hyper-V table is required",
    )?;
    Ok(entries)
}

pub(in crate::virt) fn read(path: &str, pin: &str, scope: Source) -> Result<Report> {
    let (scope_version, _) = lab::scope(&scope, SCOPE, &["synthetic-62-v4"])?;
    let bytes = storage::read(Path::new(path), SIZE)?;
    let sha256 = hash(&bytes);
    ensure(
        sha256.eq_ignore_ascii_case(pin),
        "Different Hyper-V table SHA-256",
    )?;
    Ok(Report {
        schema: "difiro.virt-storage-table/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        scope,
        scope_version,
        sample: Source {
            path: path.into(),
            sha256,
            tsv: String::new(),
        },
        bytes: bytes.len(),
        entries: parse(&bytes)?,
        machine_id: None,
    })
}

impl Report {
    pub(in crate::virt) fn summary(&self) -> String {
        let [a, b, _] = &self.entries;
        let (key, file) = if a.kind == 2 { (a, b) } else { (b, a) };
        format!(
            "Hyper-V · 62 B table excerpt · scope v{}\nKey table {} · file object {} · 4096 B each\nEmpty final slot · CRC-32 matches for three entries\nObjects not read and machine not identified.\nSHA-256 {}",
            self.scope_version, key.file_offset, file.file_offset, self.sample.sha256
        )
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{
        evtx::sample::{dir, write},
        interface::virt_inventory,
    };
    const RULE: &str = include_str!("../../../rules/virt/storage-table.tsv");

    fn seal(b: &mut [u8]) {
        for row in b[8..].as_chunks_mut::<ENTRY>().0 {
            row[1..5].fill(0);
            let sum = crate::evtx::crc32(&[row]);
            row[1..5].copy_from_slice(&sum.to_le_bytes());
        }
    }

    pub(in crate::virt::hyperv) fn fixture(reverse: bool) -> [u8; 62] {
        let mut b = [0; 62];
        b[..4].copy_from_slice(&0x0111_0001_u32.to_le_bytes());
        b[4] = 3;
        b[8] = 2;
        b[25] = 1;
        b[26] = 3;
        b[14] = if reverse { 64 } else { 48 };
        b[32] = if reverse { 48 } else { 64 };
        b[22] = 16;
        b[40] = 16;
        seal(&mut b);
        b
    }

    #[test]
    fn table_layouts() {
        // Independent zlib.crc32 vectors.
        for (reverse, key, file, crc) in [
            (false, 12288, 16384, [1375270339, 3991401024, 1729875789]),
            (true, 16384, 12288, [1974629431, 3383587764, 1729875789]),
        ] {
            let entries = parse(&fixture(reverse)).unwrap();
            assert_eq!(entries.each_ref().map(|e| e.file_offset), [key, file, 0]);
            assert_eq!(entries.each_ref().map(|e| e.position), [8, 26, 44]);
            assert_eq!(entries.map(|e| e.crc32), crc);
        }
    }

    #[test]
    fn table_mutations() {
        for reverse in [false, true] {
            let bytes = fixture(reverse);
            for i in 0..bytes.len() {
                assert!(parse(&bytes[..i]).is_err());
                for bit in 0..8 {
                    let mut b = bytes;
                    b[i] ^= 1 << bit;
                    assert!(parse(&b).is_err(), "{i}:{bit}");
                    if i >= 8 && (1..=4).contains(&((i - 8) % 18)) {
                        continue;
                    }
                    seal(&mut b);
                    assert!(parse(&b).is_err(), "recomputed {i}:{bit}");
                }
            }
            for duplicate_kind in [true, false] {
                let mut b = bytes;
                if duplicate_kind {
                    b[26] = 2;
                    b[43] = 1;
                } else {
                    b.copy_within(13..21, 31);
                }
                seal(&mut b);
                assert!(parse(&b).is_err());
            }
        }
    }

    #[test]
    fn table_batch_pages() {
        use super::super::tests::{STORAGE_VERSION, storage_page};
        let root = dir("virt-table-pages");
        let mut pages = Vec::new();
        for bytes in [false, true].into_iter().map(fixture) {
            let name = format!("virt04-table-{}.bin", pages.len() + 1);
            let path = write(&root, &name, &bytes);
            let mut scope = lab::src(RULE);
            scope.path = r"D:\virt-storage-table.tsv".into();
            let mut report = read(path.to_str().unwrap(), &hash(&bytes), scope).unwrap();
            report.version = STORAGE_VERSION;
            report.sample.path = format!(r"C:\Users\labtest\lab-virt-24-42\{name}");
            pages.push(storage_page(&report, &report.summary()));
        }
        assert_eq!(
            hash(pages.concat().as_bytes()),
            "24d13c8a497f0a264eb90d3f3d25b307b00d6e37de643c5fd19eb5c31fb0c6e8",
            "{pages:?}"
        );
    }

    #[test]
    fn table_pins_and_replay() {
        let root = dir("virt-table");
        let bytes = fixture(false);
        let file = write(&root, "objects.bin", &bytes);
        let rule = write(&root, "scope.tsv", RULE.as_bytes());
        let page = root.0.join("report.html");
        let mut args = vec![
            "virt-inventory".into(),
            file.display().to_string(),
            hash(&bytes),
            rule.display().to_string(),
            hash(RULE.as_bytes()),
            "--html".into(),
            page.display().to_string(),
        ];
        let r = virt_inventory(&args);
        assert_eq!(r.code, 6);
        args[5] = "--check".into();
        args.push(r.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        for i in [2, 4, 7] {
            let mut wrong = args.clone();
            wrong[i] = "0".repeat(64);
            assert_eq!(virt_inventory(&wrong).code, 4);
        }
        assert!(Review::read_item(&args[1], &args[2], &args[3], &args[4], false).is_err());
        let other = fixture(true);
        std::fs::write(&file, other).unwrap();
        args[2] = hash(&other);
        assert!(virt_inventory(&args).report_error.is_some());
        std::fs::write(&file, bytes).unwrap();
        args[2] = hash(&bytes);
        let html = std::fs::read_to_string(&page).unwrap();
        for marker in ["1375270339", "12288", &args[2].clone()] {
            let fake = html.replace(marker, "tampered");
            assert_ne!(fake, html);
            std::fs::write(&page, &fake).unwrap();
            args[7] = hash(fake.as_bytes());
            assert!(virt_inventory(&args).report_error.is_some());
        }
        let wrong = include_str!("../../../rules/virt/storage.tsv");
        std::fs::write(&rule, wrong).unwrap();
        assert!(Review::read(&args[1], &args[2], &args[3], &hash(wrong.as_bytes())).is_err());
    }
}
