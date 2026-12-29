//! MFT-13. Linear synthetic LFS 1.1 and 2.0 streams. Never replay a log,
//! select the "better" restart page, or search for a record after a gap.
mod transactions;
use super::file::{dword, word};
use crate::{ensure, hash};
use serde::Serialize;

const PAGE: usize = 4096;
const DATA: usize = 64;
const HEADER: usize = 48;
type Check<T> = Result<T, &'static str>;

#[derive(Debug, Serialize)]
pub struct LogFile {
    pub page_bytes: usize,
    pub version: Option<&'static str>,
    pub pages: Vec<LogPage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transactions: Option<transactions::Transactions>,
    pub issue: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct LogPage {
    pub offset_in_range: usize,
    pub length_bytes: usize,
    pub sha256: String,
    pub restored_sha256: Option<String>,
    pub kind: &'static str,
    pub first_lsn: Option<String>,
    pub last_lsn: Option<String>,
    pub next_offset: Option<usize>,
    pub records: usize,
    pub issue: Option<&'static str>,
}

fn qword(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

// Only called on complete pages. The original slice and its hash stay intact.
fn restore(b: &[u8], min: usize) -> Check<Vec<u8>> {
    let pos = word(b, 4) as usize;
    if !(min..=DATA - 18).contains(&pos) || !pos.is_multiple_of(2) || word(b, 6) != 9 {
        return Err("fixup_bounds");
    }
    let marker = word(b, pos);
    if matches!(marker, 0 | 0xffff) || (1..=8).any(|n| word(b, n * 512 - 2) != marker) {
        return Err("torn_page");
    }
    let mut copy = b.to_vec();
    for n in 1..=8 {
        copy[n * 512 - 2..n * 512].copy_from_slice(&b[pos + 2 * n..pos + 2 * n + 2]);
    }
    Ok(copy)
}

#[derive(Debug, PartialEq, Eq)]
struct Restart {
    version: &'static str,
    first_page: usize,
    current: u64,
    last_len: u32,
    offset_bits: u32,
    area: Vec<u8>,
}

fn restart(page: &mut LogPage, raw: &[u8], size: usize) -> Check<Restart> {
    if &raw[..4] != b"RSTR" {
        return Err("restart_signature");
    }
    let b = restore(raw, 30)?;
    page.restored_sha256 = Some(hash(&b));
    let (version, first_page) = match (word(&b, 28), word(&b, 26)) {
        (1, 1) => ("1.1", 4),
        (2, 0) => ("2.0", 34),
        _ => return Err("restart_version"),
    };
    if dword(&b, 16) != 4096 || dword(&b, 20) != 4096 || qword(&b, 8) != 0 {
        return Err("restart_geometry");
    }
    let at = word(&b, 24) as usize;
    if !(DATA..=PAGE - 160).contains(&at) || !at.is_multiple_of(8) {
        return Err("restart_offset");
    }
    let area = &b[at..at + 160];
    let client = &area[64..];
    if word(client, 16) != 0xffff
        || word(client, 18) != 0xffff
        || dword(client, 28) != 8
        || &client[32..40] != b"N\0T\0F\0S\0"
    {
        return Err("client_layout");
    }
    let offset_bits = size.ilog2() + 1 - 3;
    if word(area, 20) != 160
        || word(area, 22) != 64
        || word(area, 8) != 1
        || word(area, 10) != 0xffff
        || word(area, 12) != 0
        || word(area, 36) != 48
        || word(area, 38) != 64
    {
        return Err("restart_layout");
    }
    if qword(area, 24) != size as u64
        || dword(area, 16) != 64 - offset_bits
        || size < (first_page + 48) * PAGE
    {
        return Err("log_size");
    }
    let current = qword(area, 0);
    page.last_lsn = Some(current.to_string());
    Ok(Restart {
        version,
        first_page,
        current,
        last_len: dword(area, 32),
        offset_bits,
        area: area.to_vec(),
    })
}

#[derive(Default)]
struct Cursor {
    last: Option<(u64, u32)>,
    ended: bool,
    client_links: [bool; 2],
}

impl Cursor {
    fn visit(&mut self, page: &mut LogPage, raw: &[u8], r: &Restart) -> Check<()> {
        let start = page.offset_in_range;
        if raw.iter().all(|&b| b == 0xff) {
            page.kind = "fill_ff";
            if start >= r.first_page * PAGE {
                self.ended = true;
            }
            return Ok(());
        }
        if start < r.first_page * PAGE {
            return Err("occupied_tail_copy");
        }
        if self.ended {
            return Err("page_after_gap");
        }
        if &raw[..4] != b"RCRD" {
            return Err("record_signature");
        }
        page.kind = "RCRD";
        let b = restore(raw, 40)?;
        page.restored_sha256 = Some(hash(&b));
        if word(&b, 4) != 40
            || dword(&b, 16) != 1
            || word(&b, 20) != 1
            || word(&b, 22) != 1
            || (r.version == "2.0" && dword(&b, 60) != 0)
        {
            return Err("page_layout");
        }
        let next = word(&b, 24) as usize;
        page.next_offset = Some(next);
        if !(DATA + HEADER..=PAGE).contains(&next) || !next.is_multiple_of(8) {
            return Err("free_offset");
        }
        let mut at = DATA;
        let mut end = None;
        while at < next {
            if next - at < HEADER {
                return Err("short_header");
            }
            let rec = &b[at..next];
            let lsn = qword(rec, 0);
            let len = dword(rec, 24);
            if len as usize > rec.len() - HEADER
                || word(rec, 40) != 0
                || !matches!(dword(rec, 32), 1 | 2)
                || word(rec, 30) != 0
                || word(rec, 28) != word(&r.area, 84)
            {
                return Err("record_layout");
            }
            // Only a single generation, with every record confined to one page.
            let generation = r.current >> r.offset_bits;
            let expected = (generation << r.offset_bits) | ((start + at) as u64 >> 3);
            if generation == 0 || lsn != expected || lsn > r.current {
                return Err("record_lsn");
            }
            page.first_lsn.get_or_insert_with(|| lsn.to_string());
            page.last_lsn = Some(lsn.to_string());
            for (i, found) in self.client_links.iter_mut().enumerate() {
                let link = qword(&r.area, 64 + 8 * i);
                *found |= link == 0 || link == lsn;
            }
            page.records += 1;
            end = Some((lsn, len));
            at += HEADER + (len as usize).next_multiple_of(8);
        }
        let last = qword(&b, 32);
        if last != qword(&b, 8) || end.map(|x| x.0) != Some(last) {
            return Err("page_lsn");
        }
        self.last = end;
        Ok(())
    }
}

impl LogFile {
    pub(super) fn read(bytes: &[u8]) -> crate::Result<Self> {
        ensure(
            bytes.len() <= 128 * PAGE,
            "MFT [log_limit] At most 128 $LogFile pages",
        )?;
        let mut pages: Vec<_> = bytes
            .chunks(PAGE)
            .enumerate()
            .map(|(i, b)| LogPage {
                offset_in_range: i * PAGE,
                length_bytes: b.len(),
                sha256: hash(b),
                restored_sha256: None,
                kind: if i < 2 { "RSTR slot" } else { "unchecked" },
                first_lsn: None,
                last_lsn: None,
                records: 0,
                next_offset: None,
                issue: (b.len() != PAGE).then_some("short_page"),
            })
            .collect();
        let mut log = Self {
            page_bytes: PAGE,
            version: None,
            pages: Vec::new(),
            transactions: None,
            issue: None,
        };
        let mut roots = Vec::new();
        for (page, b) in pages.iter_mut().zip(bytes.as_chunks::<PAGE>().0).take(2) {
            match restart(page, b, bytes.len()) {
                Ok(root) => roots.push(root),
                Err(e) => page.issue = Some(e),
            }
        }
        log.issue = match roots.as_slice() {
            [a, b] if a == b => {
                log.version = Some(a.version);
                let mut cursor = Cursor::default();
                for (page, raw) in pages.iter_mut().zip(bytes.as_chunks::<PAGE>().0).skip(2) {
                    if let Err(e) = cursor.visit(page, raw, a) {
                        page.issue = Some(e);
                    }
                }
                if pages.iter().any(|p| p.issue.is_some()) {
                    Some("page_error")
                } else if cursor.last != Some((a.current, a.last_len)) {
                    Some("restart_end")
                } else if !cursor.client_links.iter().all(|v| *v) {
                    Some("client_lsn")
                } else {
                    None
                }
            }
            [_, _] => Some("restart_conflict"),
            _ => Some("missing_restart"),
        };
        log.pages = pages;
        Ok(log)
    }

    pub(crate) fn complete(&self) -> bool {
        self.issue.is_none()
    }
    pub(super) fn text(&self) -> String {
        let mut s = format!(
            "\r\n$LogFile · LFS {} · pages from the start of the range in bytes. No replay and no assessment of transaction effects.",
            self.version.unwrap_or("?")
        );
        if let Some(issue) = self.issue {
            s.push_str(&format!("\r\nUncertain log pages · {issue}"));
        }
        if let Some(tx) = &self.transactions {
            s.push_str(&tx.text());
        }
        for p in &self.pages {
            s.push_str(&format!(
                "\r\n+{} · {} B · {} · entries {} · LSN {} to {} · {}",
                p.offset_in_range,
                p.length_bytes,
                p.kind,
                p.records,
                p.first_lsn.as_deref().unwrap_or("?"),
                p.last_lsn.as_deref().unwrap_or("?"),
                p.issue.unwrap_or("")
            ));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put(b: &mut [u8], i: usize, v: u64) {
        b[i..i + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn sample(v2: bool) -> Vec<u8> {
        let mut b = vec![0xff; 96 * PAGE];
        let first = if v2 { 34 } else { 4 };
        let base = 0x2000_0000_0000_0000u64;
        let mut last = 0;
        for i in [first, first + 1, 0, 1] {
            let p = &mut b[i * PAGE..(i + 1) * PAGE];
            p.fill(0);
            let usa = if i < 2 { 32 } else { 40 };
            p[4] = usa;
            p[6] = 9;
            p[usa as usize] = 7;
            for k in 1..=8 {
                p[k * 512 - 2] = 7;
            }
            if i < 2 {
                p[..4].copy_from_slice(b"RSTR");
                p[17] = 16;
                p[21] = 16;
                p[24] = 64;
                p[26] = u8::from(!v2);
                p[28] = 1 + u8::from(v2);
                put(p, 64, last);
                p[72] = 1;
                p[74..76].fill(255);
                p[80] = 48;
                p[84] = 160;
                p[86] = 64;
                put(p, 88, 96 * 4096);
                p[96] = 32;
                p[100] = 48;
                p[102] = 64;
                p[144..148].fill(255);
                p[156] = 8;
                p[160..168].copy_from_slice(b"N\0T\0F\0S\0");
            } else {
                p[..4].copy_from_slice(b"RCRD");
                p[16] = 1;
                p[20] = 1;
                p[22] = 1;
                p[24] = 224;
                for pos in [64, 144] {
                    last = base + ((i * PAGE + pos) / 8) as u64;
                    put(p, pos, last);
                    p[pos + 24] = 32;
                    p[pos + 32] = 1;
                }
                put(p, 8, last);
                put(p, 32, last);
            }
        }
        b
    }

    #[test]
    fn both_layouts_multiple_records_and_exact_large_numbers() {
        for modern in [false, true] {
            let b = sample(modern);
            let log = LogFile::read(&b).unwrap();
            assert!(log.complete(), "{:?}", log.issue);
            let data = &log.pages[if modern { 34 } else { 4 }];
            assert_eq!(data.records, 2);
            assert_eq!(data.next_offset, Some(224));
            assert_eq!(
                log.pages[1].last_lsn,
                log.pages[if modern { 35 } else { 5 }].last_lsn
            );
            assert_eq!(
                data.first_lsn.as_ref().unwrap().parse::<u64>().unwrap(),
                (1 << 61) + data.offset_in_range as u64 / 8 + 8
            );
            assert_ne!(data.restored_sha256.as_ref(), Some(&data.sha256));
            assert_eq!(b, sample(modern));
        }
    }

    #[test]
    fn no_choice_between_conflicting_restarts_or_unbounded_reads() {
        let mut b = sample(true);
        b[PAGE + 64] ^= 1;
        let log = LogFile::read(&b).unwrap();
        assert_eq!(log.issue, Some("restart_conflict"));
        assert_eq!(log.pages[34].records, 0);
        for n in [0, 1, 4095, 4096, 4097, 8191, 8192, b.len() - 1] {
            let log = LogFile::read(&b[..n]).unwrap();
            assert!(!log.complete());
            assert_eq!(log.pages.iter().map(|p| p.length_bytes).sum::<usize>(), n);
        }
        assert!(LogFile::read(&vec![0; 128 * PAGE + 1]).is_err());
    }

    #[test]
    fn invalid_pages_keep_raw_hash_and_location() {
        for (page, pos, reason) in [
            (0, 0, "restart_signature"),
            (1, 4, "fixup_bounds"),
            (0, 24, "restart_offset"),
            (0, 25, "client_layout"),
            (0, 28, "restart_version"),
            (0, 80, "log_size"),
            (0, 100, "restart_layout"),
            (2, 1, "occupied_tail_copy"),
            (34, 0, "record_signature"),
            (34, 20, "page_layout"),
            (34, 24, "free_offset"),
            (34, 32, "page_lsn"),
            (35, 8, "page_lsn"),
            (34, 64, "record_lsn"),
            (34, 151, "record_lsn"),
            (34, 91, "record_layout"),
            (34, 104, "record_layout"),
            (35, 4095, "torn_page"),
        ] {
            let mut b = sample(true);
            b[page * PAGE + pos] ^= 1;
            let log = LogFile::read(&b).unwrap();
            assert!(!log.complete());
            let item = &log.pages[page];
            assert_eq!(item.issue, Some(reason), "{page} +{pos}");
            assert_eq!(item.sha256, hash(&b[page * PAGE..(page + 1) * PAGE]));
            if reason == "torn_page" {
                assert!(item.restored_sha256.is_none());
            }
        }
    }

    #[test]
    fn gaps_and_dangling_endpoints_are_incomplete() {
        let mut b = sample(false);
        for i in [0, PAGE] {
            b[i + 128] = 1;
        }
        assert_eq!(LogFile::read(&b).unwrap().issue, Some("client_lsn"));
        for i in [0, PAGE] {
            b[i + 96] = 33;
        }
        assert_eq!(LogFile::read(&b).unwrap().issue, Some("restart_end"));
        b[4 * PAGE..5 * PAGE].fill(255);
        let log = LogFile::read(&b).unwrap();
        assert_eq!(log.pages[5].issue, Some("page_after_gap"));
        assert!(log.text().contains("Uncertain log pages"));
    }

    const A: usize = 4 * PAGE + 64;
    const B: usize = A + 80;
    const C: usize = A + PAGE;
    const D: usize = C + 80;
    fn fixture() -> Vec<u8> {
        let mut b = sample(false);
        for (pos, id, op, previous) in [
            (A, 24, 0, 0),
            (B, 64, 25, 0),
            (C, 24, 26, A),
            (D, 64, 26, B),
        ] {
            b[pos + 36] = id;
            b[pos + 48] = op;
            if previous != 0 {
                let prev = qword(&b, previous);
                put(&mut b, pos + 8, prev);
            }
        }
        b
    }

    fn trace(b: &[u8]) -> transactions::Transactions {
        LogFile::with_transactions(b).unwrap().transactions.unwrap()
    }

    #[test]
    fn interleaved_links_cross_pages_without_claiming_effects() {
        let b = fixture();
        let t = trace(&b);
        assert_eq!(t.issue, None);
        assert_eq!(t.chains.len(), 2);
        for (c, start, end) in [(&t.chains[0], A, C), (&t.chains[1], B, D)] {
            assert_eq!(c.records.len(), 2);
            assert_eq!(c.records[0].offset_in_range, start);
            assert_eq!(c.records[1].previous_lsn, c.records[0].lsn);
            assert_eq!(c.commit_lsn, Some(qword(&b, end).to_string()));
        }
        assert_eq!(t.durable_effect, "not_established");
        assert!(
            !serde_json::to_string(&LogFile::read(&b).unwrap())
                .unwrap()
                .contains("transactions")
        );
    }

    #[test]
    fn torn_pages_and_broken_chains_never_confirm_links() {
        for prev in [
            0,
            qword(&fixture(), B),
            qword(&fixture(), C),
            qword(&fixture(), D),
            u64::MAX,
        ] {
            let mut b = fixture();
            put(&mut b, C + 8, prev);
            let t = trace(&b);
            assert_eq!(t.issue, Some("previous_lsn"));
            assert_eq!(t.error_offset, Some(C));
            assert!(t.chains.iter().all(|c| c.commit_lsn.is_none()));
        }
        let mut b = fixture();
        b[5 * PAGE + 510] ^= 1;
        let t = trace(&b);
        assert_eq!(t.issue, Some("unchecked_pages"));
        assert!(t.chains.is_empty());
    }

    #[test]
    fn interrupted_and_invalid_commands_are_not_commit_evidence() {
        for (pos, value, issue) in [
            (C + 48, 25, "missing_commit_marker"),
            (C + 48, 27, "missing_commit_marker"),
            (B + 48, 26, "isolated_marker"),
            (B + 8, 7, "orphan_lsn"),
            (D + 48, 25, "marker_order"),
            (C + 48, 99, "unsupported_redo"),
            (C + 36, 23, "transaction_header"),
            (C + 32, 2, "transaction_header"),
            (C + 16, 1, "unsupported_payload"),
            (C + 54, 1, "unsupported_payload"),
            (C + 24, 31, "unsupported_payload"),
        ] {
            let mut b = fixture();
            b[pos] = value;
            let t = trace(&b);
            assert_eq!(t.issue, Some(issue), "offset {pos}");
            assert_eq!(t.durable_effect, "not_established");
        }
    }

    #[test]
    fn reuse_after_forget_does_not_merge_transactions() {
        let mut b = fixture();
        for (pos, prev, op) in [(B, A, 26), (C, B, 27), (D, 0, 25)] {
            b[pos + 36] = 24;
            b[pos + 48] = op;
            let link = if prev == 0 { 0 } else { qword(&b, prev) };
            put(&mut b, pos + 8, link);
        }
        let t = trace(&b);
        assert_eq!(t.chains.len(), 2);
        assert!(t.chains[0].forgotten);
        assert_eq!(t.chains[1].commit_lsn, None);
        assert_eq!(t.issue, Some("missing_commit_marker"));
    }
}
