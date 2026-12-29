//! Closed synthetic layout only. Field definitions and CRC extents from
//! Microsoft OpenVMM support/hvs_file, 1f2e873791d61beb7ef701991090d85d914a4b12.
//! No object traversal, replay, selection of an authoritative copy or guest data.
use super::*;

pub(in crate::virt) const SCOPE: &str = "difiro.virt-storage-scope/1";
const BLOCK: usize = 4096;
const SIZE: usize = 4 * BLOCK;
const LOG: usize = 3 * BLOCK;
const HEADER_BYTES: usize = 46;
const LOG_BYTES: usize = 34;
const CAPACITY: u32 = ((BLOCK - LOG_BYTES) / 28) as u32;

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
    headers: [Header; 2],
    log_crc32: u32,
    pending: u32,
    capacity: u32,
    observation: &'static str,
    active_header: Option<usize>,
    machine_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct Header {
    offset: usize,
    crc32: u32,
    pub(super) sequence: u16,
    format_version: u32,
    log_offset: u64,
    log_size: u64,
}

// All offsets below are fixed within a length-checked block, never from input.
fn word(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn checksum(b: &[u8]) -> Result<u32> {
    let stored = word(b, 4);
    ensure(
        stored == crate::evtx::crc32(&[&b[..4], &[0; 4], &b[8..]]),
        "Hyper-V header CRC-32 mismatch",
    )?;
    Ok(stored)
}

pub(super) fn slot(bytes: &[u8], offset: usize, log_offset: usize) -> Result<Header> {
    let b = bytes
        .get(offset..)
        .and_then(|b| b.get(..BLOCK))
        .ok_or_else(|| crate::Error::Invalid("Truncated Hyper-V block".into()))?;
    let h = Header {
        offset,
        crc32: checksum(&b[..HEADER_BYTES])?,
        sequence: u16::from_le_bytes([b[8], b[9]]),
        format_version: word(b, 10),
        log_offset: u64::from_le_bytes(b[26..34].try_into().unwrap()),
        log_size: u64::from_le_bytes(b[34..42].try_into().unwrap()),
    };
    ensure(
        word(b, 0) == 0x0128_2014
            && h.format_version == 0x400
            && b[14..22] == [0; 8]
            && word(b, 22) == BLOCK as u32
            && h.log_offset == log_offset as u64
            && h.log_size == BLOCK as u64
            && word(b, 42) == BLOCK as u32
            && b[HEADER_BYTES..].iter().all(|&x| x == 0),
        "Header outside the Hyper-V sample",
    )?;
    Ok(h)
}

pub(in crate::virt) fn read(path: &str, pin: &str, scope: Source) -> Result<Report> {
    let (scope_version, _) = lab::scope(&scope, SCOPE, &["synthetic-16k-v4"])?;
    let bytes = storage::read(Path::new(path), SIZE)?;
    let sha256 = hash(&bytes);
    ensure(
        sha256.eq_ignore_ascii_case(pin),
        "Different SHA-256 of the Hyper-V sample",
    )?;
    parse(
        &bytes,
        Source {
            path: path.into(),
            sha256,
            tsv: String::new(),
        },
        scope,
        scope_version,
    )
}

pub(super) fn read_log(log: &[u8]) -> Result<(u32, u32, u32)> {
    ensure(log.len() == BLOCK, "Invalid Hyper-V log length")?;
    let log_crc32 = checksum(&log[..LOG_BYTES])?;
    let pending = word(log, 8);
    let capacity = word(log, 13);
    ensure(
        word(log, 0) == 0x0111_0003
            && log[12] == 0
            && capacity == CAPACITY
            && pending <= capacity
            && log[17..].iter().all(|&x| x == 0),
        "Log outside the Hyper-V sample",
    )?;
    Ok((log_crc32, pending, capacity))
}

fn parse(bytes: &[u8], sample: Source, scope: Source, scope_version: u32) -> Result<Report> {
    ensure(
        bytes.len() == SIZE,
        "A 16384-byte Hyper-V sample is required",
    )?;
    let headers = [slot(bytes, 0, LOG)?, slot(bytes, BLOCK, LOG)?];
    let table = &bytes[2 * BLOCK..LOG];
    ensure(
        word(table, 0) == 0x0111_0001 && table[4..].iter().all(|&x| x == 0),
        "An empty Hyper-V sample table is required",
    )?;
    let (log_crc32, pending, capacity) = read_log(&bytes[LOG..])?;
    let [a, b] = headers.each_ref().map(|h| h.sequence);
    let observation = match (pending, a.abs_diff(b)) {
        (1.., _) => "pending",
        (_, 0) => "tie",
        (_, 1) if a > b => "first_larger",
        (_, 1) => "second_larger",
        _ => "gap",
    };
    Ok(Report {
        schema: "difiro.virt-storage-sample/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        scope,
        scope_version,
        sample,
        bytes: bytes.len(),
        headers,
        log_crc32,
        pending,
        capacity,
        observation,
        active_header: None,
        machine_id: None,
    })
}

impl Report {
    pub(in crate::virt) fn summary(&self) -> String {
        let [a, b] = &self.headers;
        format!(
            "Hyper-V · 16 KiB sample · scope v{} · {}\nHeaders 0 and 4096 · format 0x0400 · numbers {} and {}\nLog 12288 · counter {}/{} · CRC-32 matches for three headers\nThe active header is not chosen, entries are not replayed and the machine is not identified.\nSHA-256 {}",
            self.scope_version,
            self.observation,
            a.sequence,
            b.sequence,
            self.pending,
            self.capacity,
            self.sample.sha256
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
    const RULE: &str = include_str!("../../../rules/virt/storage.tsv");

    fn put(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn seal(b: &mut [u8]) {
        for (start, n) in [(0, 46), (4096, 46), (12288, 34)] {
            put(b, start + 4, 0);
            let crc = crate::evtx::crc32(&[&b[start..start + n]]);
            put(b, start + 4, crc);
        }
    }
    pub(in crate::virt::hyperv) fn fixture(a: u16, b: u16, pending: u32) -> Vec<u8> {
        let mut bytes = vec![0; 16384];
        for (i, s) in [(0, a), (4096, b)] {
            for (p, v) in [
                (0, 0x01282014),
                (10, 1024),
                (22, 4096),
                (26, 12288),
                (34, 4096),
                (42, 4096),
            ] {
                put(&mut bytes, i + p, v);
            }
            bytes[i + 8..i + 10].copy_from_slice(&s.to_le_bytes());
        }
        for (p, v) in [
            (8192, 0x01110001),
            (12288, 0x01110003),
            (12296, pending),
            (12301, 145),
        ] {
            put(&mut bytes, p, v);
        }
        seal(&mut bytes);
        bytes
    }
    fn check(bytes: &[u8]) -> Result<Report> {
        parse(bytes, lab::src("sample"), lab::src(RULE), 1)
    }
    #[test]
    fn storage_sequences() {
        for (a, b, n, status) in [
            (256, 255, 0, "first_larger"),
            (255, 256, 0, "second_larger"),
            (256, 256, 0, "tie"),
            (0, 65535, 0, "gap"),
            (12, 10, 0, "gap"),
            (256, 255, 1, "pending"),
            (255, 256, 1, "pending"),
            (0, 0, 145, "pending"),
        ] {
            let r = check(&fixture(a, b, n)).unwrap();
            assert_eq!(r.observation, status);
            assert!(r.active_header.is_none() && r.machine_id.is_none());
        }
        // Independent zlib.crc32 vectors over 46, 46 and 34 bytes.
        let r = check(&fixture(256, 255, 1)).unwrap();
        assert_eq!(
            [r.headers[0].crc32, r.headers[1].crc32, r.log_crc32],
            [3281076791, 4049997500, 3473127076]
        );
    }
    #[test]
    fn storage_invalid_layout() {
        let bytes = fixture(256, 255, 0);
        for at in [
            0, 4096, 10, 4106, 33, 4129, 41, 4137, 8192, 12288, 14, 18, 22, 42, 46, 8196, 12300,
            12301, 12305, 16383,
        ] {
            let mut changed = bytes.clone();
            changed[at] ^= 2;
            seal(&mut changed);
            assert!(check(&changed).is_err(), "{at}");
        }
        assert!(check(&fixture(1, 2, 146)).is_err());
        for len in [0, 45, 4096, 8192, 12288, 16383] {
            assert!(check(&bytes[..len]).is_err());
        }
        for at in [4, 8, 4100, 4104, 12292, 12296] {
            let mut changed = bytes.clone();
            changed[at] ^= 1;
            assert!(check(&changed).unwrap_err().to_string().contains("CRC-32"));
        }
    }
    #[test]
    fn storage_batch_pages() {
        use super::super::tests::{STORAGE_VERSION, storage_page};
        let root = dir("virt-storage-pages");
        let mut pages = Vec::new();
        for bytes in [
            (256, 255, 0),
            (255, 256, 0),
            (256, 256, 0),
            (0, 65535, 0),
            (12, 10, 0),
            (256, 255, 1),
            (255, 256, 1),
        ]
        .into_iter()
        .map(|(a, b, p)| fixture(a, b, p))
        {
            let name = format!("virt04-storage-{}.bin", pages.len() + 1);
            let path = write(&root, &name, &bytes);
            let mut scope = lab::src(RULE);
            scope.path = r"D:\virt-storage.tsv".into();
            let mut report = read(path.to_str().unwrap(), &hash(&bytes), scope).unwrap();
            report.version = STORAGE_VERSION;
            report.sample.path = format!(r"C:\Users\labtest\lab-virt-24-42\{name}");
            pages.push(storage_page(&report, &report.summary()));
        }
        assert_eq!(
            hash(pages.concat().as_bytes()),
            "026184b10faac412b37bed8c42d2ecb5a9849a7cfee640f9f09a30cb379978dc",
            "{pages:?}"
        );
    }

    #[test]
    fn storage_pins_and_replay() {
        let root = dir("virt-storage");
        let bytes = fixture(256, 255, 0);
        let file = write(&root, "storage.bin", &bytes);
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
        for i in [2, 4] {
            let mut wrong = args.clone();
            wrong[i] = "0".repeat(64);
            assert_eq!(virt_inventory(&wrong).code, 4);
        }
        assert!(Review::read_item(&args[1], &args[2], &args[3], &args[4], false).is_err());
        let other = fixture(255, 256, 0);
        std::fs::write(&file, &other).unwrap();
        args[2] = hash(&other);
        assert!(virt_inventory(&args).report_error.is_some());
        std::fs::write(&file, &bytes).unwrap();
        args[2] = hash(&bytes);
        let html = std::fs::read_to_string(&page).unwrap();
        for marker in ["first_larger", "3281076791", &hash(&bytes)] {
            let fake = html.replace(marker, "tampered");
            assert_ne!(fake, html);
            std::fs::write(&page, &fake).unwrap();
            args[7] = hash(fake.as_bytes());
            assert!(virt_inventory(&args).report_error.is_some());
        }
    }
}
