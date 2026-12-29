//! Only two synthetic layouts, never a native VMCX identity. Key table fields
//! per Microsoft OpenVMM hvs_file 1f2e873791d61beb7ef701991090d85d914a4b12.
use super::*;

pub(in crate::virt) const SCOPE: &str = "difiro.virt-storage-layout-scope/1";
const BLOCK: usize = 4096;
const TABLE: usize = 2 * BLOCK;
const LOG: usize = 5 * BLOCK;
const SIZE: usize = 6 * BLOCK;
const LABELS: [&str; 2] = [
    "10000001-aaaa-bbbb-cccc-111111111111",
    "10000002-aaaa-bbbb-cccc-111111111111",
];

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
    headers: [storage_sample::Header; 2],
    log_crc32: u32,
    pending: u32,
    capacity: u32,
    active_header: Option<usize>,
    entries: [storage_table::Entry; 3],
    key: LabKey,
    machine_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct LabKey {
    offset: usize,
    header_crc32: u32,
    entry_offset: usize,
    entry_crc32: u32,
    label_offset: usize,
    lab_id: String,
    free_bytes: usize,
}

fn key_block(b: &[u8], offset: usize, expected: &str) -> Result<LabKey> {
    let crc = |row: &[u8], pos: usize| -> Result<u32> {
        let sum = crate::evtx::crc32(&[&row[..pos], &[0; 4], &row[pos + 4..]]);
        ensure(
            row[pos..pos + 4] == sum.to_le_bytes(),
            "CRC-32 of the Hyper-V key table does not match",
        )?;
        Ok(sum)
    };
    let header_crc32 = crc(&b[..10], 6)?;
    ensure(
        b[..6] == [2, 0, 1, 0, 1, 0],
        "Invalid Hyper-V key table header",
    )?;
    let row = &b[10..57];
    let entry_crc32 = crc(row, 12)?;
    ensure(
        row[..12] == [7, 0, 47, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            && row[16..21] == [1, 0, 0, 0, 6]
            && &row[21..27] == b"LabId\0"
            && row[27..31] == 16u32.to_le_bytes(),
        "Invalid LabId entry",
    )?;
    let lab_id = crate::lnk::header::guid(&row[31..]).to_ascii_lowercase();
    ensure(
        lab_id == expected,
        "LabId label is foreign to the sample layout",
    )?;
    let free = &b[57..];
    ensure(
        free[..2] == [1, 0]
            && free[2..6] == (free.len() as u32).to_le_bytes()
            && free[6..].iter().all(|&x| x == 0),
        "Invalid free area of the key table",
    )?;
    Ok(LabKey {
        offset,
        header_crc32,
        entry_offset: offset + 10,
        entry_crc32,
        label_offset: offset + 41,
        lab_id,
        free_bytes: free.len(),
    })
}

fn parse(bytes: &[u8], sample: Source, scope: Source) -> Result<Report> {
    let (scope_version, allowed) = lab::scope(&scope, SCOPE, &LABELS)?;
    ensure(
        bytes.len() == SIZE,
        "A Hyper-V sample of 24576 bytes is required",
    )?;
    let headers = [
        storage_sample::slot(bytes, 0, LOG)?,
        storage_sample::slot(bytes, BLOCK, LOG)?,
    ];
    let (log_crc32, pending, capacity) = storage_sample::read_log(&bytes[LOG..])?;
    ensure(
        headers.each_ref().map(|h| h.sequence) == [256, 255] && pending == 0,
        "Different Hyper-V sample sequence",
    )?;
    let mut entries = storage_table::parse(&bytes[TABLE..TABLE + 62])?;
    for e in &mut entries {
        e.position += TABLE;
    }
    // The table parser already checked alignment, size, disjointness and kinds.
    ensure(
        entries[0].kind == 2 && bytes[TABLE + 62..3 * BLOCK].iter().all(|&x| x == 0),
        "Different Hyper-V object table layout",
    )?;
    let offset = entries[0].file_offset as usize;
    let file = entries[1].file_offset as usize;
    ensure(
        bytes[file..file + BLOCK].iter().all(|&x| x == 0),
        "Non-empty file object block",
    )?;
    let expected = if offset == 3 * BLOCK {
        LABELS[0]
    } else {
        LABELS[1]
    };
    ensure(allowed.contains(expected), "Label outside the sample range")?;
    let key = key_block(&bytes[offset..offset + BLOCK], offset, expected)?;
    Ok(Report {
        schema: "difiro.virt-storage-layout/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        scope,
        scope_version,
        sample,
        bytes: SIZE,
        headers,
        log_crc32,
        pending,
        capacity,
        active_header: None,
        entries,
        key,
        machine_id: None,
    })
}

pub(in crate::virt) fn read(path: &str, pin: &str, scope: Source) -> Result<Report> {
    let bytes = storage::read(Path::new(path), SIZE)?;
    let sha256 = hash(&bytes);
    ensure(
        sha256.eq_ignore_ascii_case(pin),
        "Different SHA-256 of the 24 KiB Hyper-V sample",
    )?;
    parse(
        &bytes,
        Source {
            path: path.into(),
            sha256,
            tsv: String::new(),
        },
        scope,
    )
}

impl Report {
    pub(super) fn label(&self) -> &str {
        &self.key.lab_id
    }

    pub(in crate::virt) fn summary(&self) -> String {
        format!(
            "Hyper-V · 24 KiB sample · scope v{}\nKey table {} · LabId {} at {}\nLog 20480 · CRC-32 matches · free {} B\nMachine not identified and active header not selected.\nSHA-256 {}",
            self.scope_version,
            self.key.offset,
            self.key.lab_id,
            self.key.label_offset,
            self.key.free_bytes,
            self.sample.sha256
        )
    }
}

#[cfg(test)]
pub(in crate::virt) mod tests {
    use super::*;
    use crate::{
        evtx::sample::{dir, write},
        interface::virt_inventory,
    };
    const RULE: &str = include_str!("../../../rules/virt/storage-layout.tsv");

    fn seal(b: &mut [u8], start: usize, len: usize, field: usize) {
        let at = start + field;
        b[at..at + 4].fill(0);
        let crc = crate::evtx::crc32(&[&b[start..start + len]]);
        b[at..at + 4].copy_from_slice(&crc.to_le_bytes());
    }

    pub(in crate::virt) fn fixture(reverse: bool) -> Vec<u8> {
        let mut b = storage_sample::tests::fixture(256, 255, 0);
        b.resize(SIZE, 0);
        b.copy_within(12288..16384, LOG);
        b[12288..LOG].fill(0);
        for h in [0, BLOCK] {
            b[h + 26..h + 34].copy_from_slice(&(LOG as u64).to_le_bytes());
            seal(&mut b, h, 46, 4);
        }
        b[TABLE..TABLE + 62].copy_from_slice(&storage_table::tests::fixture(reverse));
        let k = if reverse { 16384 } else { 12288 };
        b[k..k + 6].copy_from_slice(&[2, 0, 1, 0, 1, 0]);
        seal(&mut b, k, 10, 6);
        let at = k + 10;
        b[at] = 7;
        b[at + 2] = 47;
        b[at + 16] = 1;
        b[at + 20] = 6;
        b[at + 21..at + 26].copy_from_slice(b"LabId");
        b[at + 27] = 16;
        b[at + 31..at + 47].copy_from_slice(&[
            1 + u8::from(reverse),
            0,
            0,
            16,
            170,
            170,
            187,
            187,
            204,
            204,
            17,
            17,
            17,
            17,
            17,
            17,
        ]);
        seal(&mut b, at, 47, 12);
        b[at + 47] = 1;
        b[at + 49..at + 53].copy_from_slice(&4039u32.to_le_bytes());
        b
    }
    fn check(b: &[u8]) -> Result<Report> {
        parse(b, lab::src("sample"), lab::src(RULE))
    }

    #[test]
    fn layout_labels() {
        for (rev, k, crc, pin) in [
            (
                false,
                12288,
                228792233,
                "34dd9354854a2eb2ee88b54487c4a2af5dcc709432d923ce84f925539e42e07e",
            ),
            (
                true,
                16384,
                611033947,
                "f6e2a91c30dd255929a9c242d347c8abafdb56e92bb162b1292a9e0d4fdaf3e4",
            ),
        ] {
            let b = fixture(rev);
            assert_eq!(hash(&b), pin);
            let r = check(&b).unwrap();
            assert_eq!(r.key.lab_id, LABELS[usize::from(rev)]);
            assert_eq!((r.key.header_crc32, r.key.entry_crc32), (3767102320, crc));
            assert_eq!(r.key.label_offset, k + 41);
            assert_eq!(r.entries.map(|e| e.position), [8200, 8218, 8236]);
            assert!(r.machine_id.is_none() && r.active_header.is_none());
            let other = RULE.replace(&format!("{}\n", r.key.lab_id), "");
            assert!(parse(&b, lab::src("sample"), lab::src(&other)).is_err());
        }
    }
    #[test]
    fn layout_mutations() {
        for rev in [false, true] {
            let mut b = fixture(rev);
            let k = if rev { 16384 } else { 12288 };
            for at in 0..SIZE {
                b[at] ^= 1;
                assert!(check(&b).is_err(), "byte {at}");
                b[at] ^= 1;
            }
            for (at, len, pos) in [
                (0, 46, 4),
                (4096, 46, 4),
                (20480, 34, 4),
                (k, 10, 6),
                (k + 10, 47, 12),
            ] {
                for i in at..at + len {
                    if (at + pos..at + pos + 4).contains(&i) {
                        continue;
                    }
                    let mut bad = b.clone();
                    bad[i] ^= 1;
                    seal(&mut bad, at, len, pos);
                    assert!(check(&bad).is_err(), "resealed {i}");
                }
            }
            for label in [0, if rev { 1 } else { 2 }] {
                let mut bad = b.clone();
                if label == 0 {
                    bad[k + 41..k + 57].fill(0);
                } else {
                    bad[k + 41] = label;
                }
                seal(&mut bad, k + 10, 47, 12);
                assert!(check(&bad).is_err());
            }
            assert!(check(&b[..SIZE - 1]).is_err());
            b.push(0);
            assert!(check(&b).is_err());
        }
    }
    pub(in crate::virt) fn batch_reports(root: &crate::evtx::sample::Dir) -> [Report; 2] {
        [false, true].map(|reverse| {
            let bytes = fixture(reverse);
            let name = format!("virt04-layout-{}.bin", 1 + usize::from(reverse));
            let path = write(root, &name, &bytes);
            let mut scope = lab::src(RULE);
            scope.path = r"D:\virt-storage-layout.tsv".into();
            let mut report = read(path.to_str().unwrap(), &hash(&bytes), scope).unwrap();
            report.version = super::super::tests::STORAGE_VERSION;
            report.sample.path = format!(r"C:\Users\labtest\lab-virt-24-42\{name}");
            report
        })
    }

    #[test]
    fn layout_batch_pages() {
        use super::super::tests::storage_page;
        let pages = batch_reports(&dir("virt-layout-pages"))
            .map(|report| storage_page(&report, &report.summary()));
        assert_eq!(
            hash(pages.concat().as_bytes()),
            "e9eb1de695e883ace2479596ed762e2369d782da2ae4b078c1cee8d4de3b3fd8",
            "{pages:?}"
        );
    }

    #[test]
    fn layout_pins_and_replay() {
        let root = dir("virt-layout");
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
        std::fs::write(&file, &other).unwrap();
        args[2] = hash(&other);
        assert!(virt_inventory(&args).report_error.is_some());
        std::fs::write(&file, &bytes).unwrap();
        args[2] = hash(&bytes);
        let html = std::fs::read_to_string(&page).unwrap();
        for marker in ["228792233", LABELS[0], &args[2].clone()] {
            let fake = html.replace(marker, "tampered");
            assert_ne!(fake, html);
            std::fs::write(&page, &fake).unwrap();
            args[7] = hash(fake.as_bytes());
            assert!(virt_inventory(&args).report_error.is_some());
        }
        let wrong = include_str!("../../../rules/virt/storage-table.tsv");
        std::fs::write(&rule, wrong).unwrap();
        assert!(Review::read(&args[1], &args[2], &args[3], &hash(wrong.as_bytes())).is_err());
    }
}
