//! Generated physical memory images for the MEM and VOL checks. Nothing
//! here comes from a real computer: the pages, the page tables, the
//! kernel identity and the process records are all written by this file.
//! The Windows trial uses a second builder written separately.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::PAGE;

pub const KERNEL: u64 = 0xffff_f800_1000_0000;
pub const HEAD_RVA: u64 = 0x2040;
pub const DTB: u64 = 0x1000;
pub const GUID: &str = "00112233-4455-6677-8899-AABBCCDDEEFF";
/// 2026-01-01 00:00:00 UTC.
pub const T0: u64 = 134_116_992_000_000_000;
pub const SECOND: u64 = 10_000_000;

const PRESENT: u64 = 1;

/// Extra run of the manifest.
pub enum Extra {
    /// Points past the end of the file.
    Outside(u64, u64),
    /// Bytes appended to the file for an address given again.
    Bytes(u64, Vec<u8>),
}

pub struct Synth {
    pages: BTreeMap<u64, Vec<u8>>,
    next_table: u64,
    pub extra: Vec<Extra>,
    pub dtb: Option<u64>,
    pub kernel_base: Option<u64>,
    pub captured: Option<u64>,
    pub system: Option<Value>,
}

impl Default for Synth {
    fn default() -> Self {
        let mut s = Synth {
            pages: BTreeMap::new(),
            next_table: 0x2000,
            extra: Vec::new(),
            dtb: Some(DTB),
            kernel_base: Some(KERNEL),
            captured: Some(T0 + 3600 * SECOND),
            system: Some(json!({"arch": "x64", "build": 26100, "revision": 1})),
        };
        s.page(DTB);
        s
    }
}

impl Synth {
    pub fn page(&mut self, pa: u64) -> &mut Vec<u8> {
        self.pages
            .entry(pa & !(PAGE - 1))
            .or_insert_with(|| vec![0; PAGE as usize])
    }

    /// Takes the page out of the image: its address becomes a gap.
    pub fn drop_page(&mut self, pa: u64) {
        self.pages.remove(&(pa & !(PAGE - 1)));
    }

    pub fn write(&mut self, pa: u64, bytes: &[u8]) {
        for (n, b) in bytes.iter().enumerate() {
            let at = pa + n as u64;
            self.page(at)[(at % PAGE) as usize] = *b;
        }
    }

    pub fn u64_at(&mut self, pa: u64) -> u64 {
        let o = (pa % PAGE) as usize;
        u64::from_le_bytes(self.page(pa)[o..o + 8].try_into().unwrap())
    }

    /// Physical address of the entry of `va` at a level: 4 for the top
    /// table, 1 for the entry of a 4 KiB page. Missing tables are made.
    pub fn entry(&mut self, va: u64, level: u32) -> u64 {
        let mut table = DTB;
        for l in (1..=4u32).rev() {
            let at = table + (va >> (12 + 9 * (l - 1)) & 511) * 8;
            if l == level {
                return at;
            }
            if self.u64_at(at) == 0 {
                let t = self.next_table;
                self.next_table += PAGE;
                self.page(t);
                self.write(at, &(t | 3).to_le_bytes());
            }
            table = self.u64_at(at) & !0xfff;
        }
        unreachable!()
    }

    pub fn map(&mut self, va: u64, pa: u64) {
        let e = self.entry(va, 1);
        self.write(e, &(pa & !0xfff | PRESENT).to_le_bytes());
    }

    /// Writes through the page tables made by `map`.
    pub fn put(&mut self, va: u64, bytes: &[u8]) {
        for (n, b) in bytes.iter().enumerate() {
            let at = va + n as u64;
            let e = self.entry(at, 1);
            let pa = self.u64_at(e) & !0xfff | at & 0xfff;
            self.write(pa, &[*b]);
        }
    }

    /// CodeView record of a program database at a physical address.
    pub fn identity(&mut self, pa: u64, name: &str, guid: &str, age: u32) {
        let h: Vec<u8> = guid
            .replace('-', "")
            .as_bytes()
            .chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect();
        let order = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
        let mut b = b"RSDS".to_vec();
        b.extend(order.iter().map(|&i: &usize| h[i]));
        b.extend(age.to_le_bytes());
        b.extend(name.as_bytes());
        b.push(0);
        self.write(pa, &b);
    }

    /// Writes `NAME.json` and `NAME.raw`; gives the manifest path.
    pub fn save(&self, dir: &Path, name: &str) -> PathBuf {
        let mut data = Vec::new();
        let mut runs: Vec<(u64, u64, u64)> = Vec::new();
        for (pa, b) in &self.pages {
            let at = data.len() as u64;
            match runs.last_mut() {
                Some(r) if r.0 + r.1 == *pa => r.1 += PAGE,
                _ => runs.push((*pa, PAGE, at)),
            }
            data.extend(b);
        }
        for e in &self.extra {
            if let Extra::Bytes(pa, b) = e {
                runs.push((
                    *pa,
                    (b.len() as u64).div_ceil(PAGE) * PAGE,
                    data.len() as u64,
                ));
                data.extend(b);
            }
        }
        for e in &self.extra {
            if let Extra::Outside(pa, len) = e {
                let past = (data.len() as u64).div_ceil(PAGE) * PAGE;
                runs.push((*pa, *len, past));
            }
        }
        std::fs::write(dir.join(format!("{name}.raw")), &data).unwrap();
        let runs: Vec<Value> = runs
            .iter()
            .map(|r| json!({"pa": r.0, "length": r.1, "offset": r.2}))
            .collect();
        let m = json!({
            "schema": super::image::SCHEMA,
            "generator": "difiro synth 1",
            "synthetic": true,
            "page_size": PAGE,
            "image": {
                "file": format!("{name}.raw"),
                "size": data.len(),
                "sha256": crate::hash(&data),
            },
            "runs": runs,
            "captured_filetime": self.captured,
            "system": self.system,
            "dtb": self.dtb,
            "kernel_base": self.kernel_base,
        });
        save_json(dir, &format!("{name}.json"), &m)
    }
}

pub fn save_json(dir: &Path, name: &str, v: &Value) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, serde_json::to_vec_pretty(v).unwrap()).unwrap();
    p
}

/// Layout of the generated records, not of a Windows kernel.
pub fn layout() -> Value {
    json!({
        "tag": "DfPr", "alignment": 16, "size": 0x200,
        "fields": {
            "tag": {"offset": 0, "type": "tag"},
            "pid": {"offset": 0x10, "type": "u64"},
            "ppid": {"offset": 0x18, "type": "u64"},
            "links": {"offset": 0x20, "type": "list"},
            "created": {"offset": 0x30, "type": "filetime"},
            "exited": {"offset": 0x38, "type": "filetime"},
            "dtb": {"offset": 0x40, "type": "pa"},
            "name": {"offset": 0x50, "type": "ascii16"},
        }
    })
}

pub fn profile() -> Value {
    json!({
        "schema": super::profile::SCHEMA, "name": "lab-26100", "version": 1,
        "synthetic": true, "system": {"arch": "x64", "build": 26100, "revision": 1},
        "process": layout(),
    })
}

pub fn symbols() -> Value {
    json!({
        "schema": super::symbols::SCHEMA, "name": "lab-kernel", "version": 1,
        "synthetic": true, "kernel": {"pdb": "ntkrnlmp.pdb", "guid": GUID, "age": 1},
        "symbols": {"PsActiveProcessHead": HEAD_RVA},
        "process": layout(),
    })
}

/// Process of a scene.
#[derive(Clone)]
pub struct Proc {
    pub va: u64,
    pub pid: u64,
    pub ppid: u64,
    pub name: &'static str,
    pub created: u64,
    pub exited: u64,
}

/// Bytes of one record in the layout above.
pub fn record(p: &Proc, flink: u64, blink: u64) -> Vec<u8> {
    let mut b = vec![0u8; 0x200];
    b[..4].copy_from_slice(b"DfPr");
    for (at, v) in [
        (0x10, p.pid),
        (0x18, p.ppid),
        (0x20, flink),
        (0x28, blink),
        (0x30, p.created),
        (0x38, p.exited),
        (0x40, DTB),
    ] {
        b[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }
    b[0x50..0x50 + p.name.len()].copy_from_slice(p.name.as_bytes());
    b
}

pub fn pool(n: u64) -> u64 {
    0xffff_a000_0000_0000 + n * 0x1_0000
}

/// The standard scene: five listed processes, the last with a record
/// that crosses a page, and one exited process outside the list.
pub fn scene() -> (Synth, Vec<Proc>) {
    let p = |n: u64, off: u64, pid, ppid, name| Proc {
        va: pool(n) + off,
        pid,
        ppid,
        name,
        created: T0 + n * SECOND,
        exited: 0,
    };
    let listed = vec![
        p(1, 0x80, 4, 0, "System"),
        p(2, 0x80, 100, 4, "smss.exe"),
        p(3, 0x80, 200, 100, "csrss.exe"),
        p(4, 0x80, 300, 200, "lab.exe"),
        p(5, 0xfc0, 400, 300, "split.exe"),
    ];
    let mut gone = p(6, 0x80, 500, 300, "old.exe");
    gone.exited = T0 + 60 * SECOND;
    let mut s = Synth::default();
    for rva in [0, 0x1000, 0x2000] {
        s.map(KERNEL + rva, 0x10_0000 + rva);
    }
    s.identity(0x10_0100, "ntkrnlmp.pdb", GUID, 1);
    for n in 1..=6 {
        s.map(pool(n), 0x20_0000 + n * 0x2000);
        // The next virtual page lies elsewhere in physical memory.
        s.map(pool(n) + PAGE, 0x30_0000 + n * 0x2000);
        s.page(0x20_0000 + n * 0x2000);
        s.page(0x30_0000 + n * 0x2000);
    }
    let head = KERNEL + HEAD_RVA;
    let link = |i: usize| listed.get(i).map_or(head, |p: &Proc| p.va + 0x20);
    for (i, p) in listed.iter().enumerate() {
        let before = if i == 0 { head } else { link(i - 1) };
        s.put(p.va, &record(p, link(i + 1), before));
    }
    s.put(head, &link(0).to_le_bytes());
    s.put(head + 8, &link(listed.len() - 1).to_le_bytes());
    s.put(gone.va, &record(&gone, 0, 0));
    let mut all = listed;
    all.push(gone);
    (s, all)
}

#[cfg(test)]
mod tests {
    use super::super::image::{Image, map, view};
    use super::super::proclist::{self, list};
    use super::super::procview::{processes, times};
    use super::super::sample::{Dir, dir};
    use super::super::xlate::{self, addresses, dtb};
    use super::super::{export, interp, profile as prof, symbols as syms};
    use super::*;

    struct Files {
        d: Dir,
        profile: PathBuf,
        symbols: PathBuf,
    }

    fn files(tag: &str) -> Files {
        let d = dir(tag);
        Files {
            profile: save_json(&d.0, "profil.json", &profile()),
            symbols: save_json(&d.0, "symbole.json", &symbols()),
            d,
        }
    }

    fn err<T>(r: crate::Result<T>) -> String {
        r.err().expect("refused").to_string()
    }

    fn codes(f: &[crate::evtx::Finding]) -> Vec<&'static str> {
        f.iter().map(|x| x.code).collect()
    }

    #[test]
    fn map_accounts_for_gap_repeat_conflict_and_outside() {
        let d = dir("mem-map");
        let mut s = Synth::default();
        s.write(0x5000, &[1; 4096]);
        s.write(0x6000, &[2; 4096]);
        s.extra.push(Extra::Bytes(0x5000, vec![1; 4096]));
        s.extra.push(Extra::Bytes(0x6000, vec![3; 4096]));
        s.extra.push(Extra::Outside(0x9000, 0x2000));
        let r = map(&s.save(&d.0, "a")).unwrap();
        let got: Vec<_> = r
            .segments
            .iter()
            .map(|s| (s.pa, s.length, s.state, s.offset.is_some()))
            .collect();
        assert_eq!(
            got,
            [
                (0x1000, 0x1000, "data", true),
                (0x2000, 0x3000, "gap", false),
                (0x5000, 0x1000, "repeated", true),
                (0x6000, 0x1000, "conflict", false),
                (0x7000, 0x2000, "gap", false),
                (0x9000, 0x2000, "outside_image", false),
            ]
        );
        assert_eq!((r.state, r.sum_matches), ("partial", true));
        assert_eq!(r.bytes["span"], 0xa000);
        assert_eq!(
            codes(&r.findings),
            [
                "mem_map_outside",
                "mem_map_conflict",
                "mem_map_gap",
                "mem_map_repeated"
            ]
        );
        // Two pages next to each other: whole, nothing to report.
        let mut s = Synth::default();
        s.page(0x2000);
        let r = map(&s.save(&d.0, "b")).unwrap();
        assert_eq!((r.state, r.segments.len(), r.findings.len()), ("ok", 1, 0));
    }

    #[test]
    fn truncated_run_and_file_parts_are_separate() {
        let d = dir("mem-cut");
        let mut s = Synth::default();
        s.extra.push(Extra::Bytes(0x8000, vec![7; 5000]));
        let p = s.save(&d.0, "a");
        let r = map(&p).unwrap();
        assert_eq!((r.runs[1].state, r.runs[1].in_image), ("truncated", 5000));
        let last = r.segments.last().unwrap();
        assert_eq!((last.state, last.length), ("outside_image", 8192 - 5000));
        // The cut page is not scanned as a whole one.
        assert_eq!(Image::open(&p).unwrap().pages(), [0x1000, 0x8000]);
        // One place in the file under two addresses, one under none.
        let mut m: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        m["runs"] = json!([
            {"pa": 0x1000, "length": 4096, "offset": 0},
            {"pa": 0x3000, "length": 4096, "offset": 0},
        ]);
        let r = map(&save_json(&d.0, "b.json", &m)).unwrap();
        let parts: Vec<_> = r
            .file_parts
            .iter()
            .map(|p| (p.offset, p.length, p.state))
            .collect();
        assert_eq!(parts, [(0, 4096, "reused"), (4096, 5000, "unmapped")]);
    }

    #[test]
    fn view_across_a_gap_has_no_made_up_bytes() {
        let d = dir("mem-view");
        let mut s = Synth::default();
        s.write(0x4000, &[0xaa; 4096]);
        s.write(0x6000, &[0xbb; 4096]);
        let p = s.save(&d.0, "a");
        let r = view(&p, 0x4ff0, 0x1020).unwrap();
        let got: Vec<_> = r
            .pieces
            .iter()
            .map(|p| (p.part.pa, p.part.length, p.part.state, p.hex.clone()))
            .collect();
        assert_eq!(
            got,
            [
                (0x4ff0, 0x10, "data", Some("aa".repeat(16))),
                (0x5000, 0x1000, "gap", None),
                (0x6000, 0x10, "data", Some("bb".repeat(16))),
            ]
        );
        assert_eq!((r.bytes_present, r.bytes_missing), (0x20, 0x1000));
        assert_eq!((r.state, r.range_sha256), ("partial", None));
        let r = view(&p, 0x4000, 4096).unwrap();
        assert_eq!(r.range_sha256, Some(crate::hash(&[0xaa; 4096])));
        // Before the first and after the last run.
        let r = view(&p, 0, 0x7100).unwrap();
        assert_eq!(r.pieces.first().unwrap().part.state, "beyond");
        assert_eq!(r.pieces.last().unwrap().part.state, "beyond");
        assert_eq!(r.bytes_present + r.bytes_missing, 0x7100);
        assert!(err(view(&p, 0, 0)).contains("mem_view_range"));
        assert!(err(view(&p, 0, 65537)).contains("mem_view_range"));
        assert!(err(view(&p, u64::MAX, 2)).contains("mem_view_range"));
    }

    #[test]
    fn damaged_manifests_are_refused() {
        let d = dir("mem-bad");
        let p = Synth::default().save(&d.0, "a");
        let good: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        for (path, v, code) in [
            ("/schema", json!("x/1"), "mem_image_schema"),
            ("/synthetic", json!(false), "mem_image_not_synthetic"),
            ("/page_size", json!(8192), "mem_model_page_size"),
            ("/image/file", json!("..\\a.raw"), "mem_data_name"),
            ("/image/size", json!(1), "mem_data_size"),
            ("/image/sha256", json!("00"), "mem_data_sha256"),
            ("/runs", json!([]), "mem_image_runs"),
            ("/runs/0/pa", json!(1), "mem_image_run_alignment"),
            ("/runs/0/pa", json!(1u64 << 52), "mem_image_run_bounds"),
        ] {
            let mut m = good.clone();
            *m.pointer_mut(path).unwrap() = v;
            let e = err(map(&save_json(&d.0, "b.json", &m)));
            assert!(e.contains(code), "{path}: {e}");
        }
    }

    #[test]
    fn foreign_and_unconfirmed_profiles_give_no_reading() {
        let f = files("mem-prof");
        let (mut s, _) = scene();
        let p = s.save(&f.d.0, "a");
        assert_eq!(prof::check(&p, &f.profile).unwrap().verdict, "compatible");
        let mut other = profile();
        other["system"]["build"] = json!(22631);
        let other = save_json(&f.d.0, "obcy.json", &other);
        let c = prof::check(&p, &other).unwrap();
        assert_eq!((c.state, c.verdict), ("rejected", "incompatible"));
        for e in [
            err(processes(&p, &other)),
            err(times(&p, &other)),
            err(export::export(&p, &other, &f.d.0.join("e"))),
            err(interp::compare(&p, &other, &f.symbols)),
        ] {
            assert!(e.contains("mem_profile_mismatch"), "{e}");
        }
        assert!(!f.d.0.join("e").exists());
        s.system = None;
        let p = s.save(&f.d.0, "b");
        assert_eq!(prof::check(&p, &f.profile).unwrap().verdict, "unconfirmed");
        assert!(err(processes(&p, &f.profile)).contains("mem_profile_unconfirmed"));
        // Overlapping fields.
        let mut bad = profile();
        bad["process"]["fields"]["ppid"]["offset"] = json!(0x14);
        let bad = save_json(&f.d.0, "zly.json", &bad);
        assert!(err(prof::check(&p, &bad)).contains("mem_layout"));
    }

    #[test]
    fn processes_stay_tied_to_their_bytes() {
        let f = files("mem-procs");
        let (mut s, all) = scene();
        // The tag alone is not a process.
        s.write(0x40_0000, b"DfPr");
        let p = s.save(&f.d.0, "a");
        let raw = std::fs::read(f.d.0.join("a.raw")).unwrap();
        let r = processes(&p, &f.profile).unwrap();
        assert_eq!((r.counts["records"], r.counts["valid"]), (7, 5));
        assert_eq!((r.counts["partial"], r.counts["rejected"]), (1, 1));
        for x in r.records.iter().filter(|x| x.state != "rejected") {
            let q = all.iter().find(|q| Some(q.pid) == x.record.pid).unwrap();
            let at = x.file_offset as usize;
            assert_eq!(&raw[at..at + 4], b"DfPr");
            assert_eq!(raw[at + 0x10..at + 0x18], q.pid.to_le_bytes());
            assert_eq!(x.pa & 0xfff, q.va & 0xfff);
            if x.state == "valid" {
                assert_eq!(x.record.name.as_deref(), Some(q.name));
                let h = crate::hash(&raw[at..at + 0x200]);
                assert_eq!(x.record_sha256, Some(h));
            } else {
                assert_eq!(x.record.missing, ["name", "dtb"]);
                assert_eq!((x.record.name.as_ref(), x.bytes_in_page), (None, 0x40));
            }
        }
        // The same PID twice is a finding, not a merged record.
        s.write(0x40_0000, &record(&all[3], 0, 0));
        let r = processes(&s.save(&f.d.0, "b"), &f.profile).unwrap();
        assert_eq!(r.state, "anomalies");
        assert!(codes(&r.findings).contains(&"mem_pid_repeated"));
    }

    #[test]
    fn creation_is_not_observation() {
        let f = files("mem-times");
        let (mut s, all) = scene();
        let mut none = all[1].clone();
        (none.pid, none.created) = (600, 0);
        s.write(0x40_0000, &record(&none, 0, 0));
        let mut late = all[1].clone();
        (late.pid, late.created) = (700, T0 + 7200 * SECOND);
        s.write(0x40_1000, &record(&late, 0, 0));
        let r = times(&s.save(&f.d.0, "a"), &f.profile).unwrap();
        let by = |pid| r.processes.iter().find(|p| p.pid == Some(pid)).unwrap();
        let kinds = |pid| by(pid).events.iter().map(|e| e.kind).collect::<Vec<_>>();
        assert_eq!(kinds(300), ["created", "observed"]);
        assert_eq!(by(300).events[0].ticks, Some(T0 + 4 * SECOND));
        assert_eq!(by(300).events[1].ticks, Some(T0 + 3600 * SECOND));
        assert_eq!(by(300).age_ticks, Some(3596 * SECOND));
        assert_eq!(kinds(500), ["created", "exited", "observed"]);
        assert_eq!(
            (kinds(600), by(600).created_state),
            (vec!["observed"], "not_set")
        );
        assert_eq!((by(600).age_ticks, by(700).age_ticks), (None, None));
        assert!(codes(&r.findings).contains(&"mem_created_after_observed"));
        s.captured = None;
        let r = times(&s.save(&f.d.0, "b"), &f.profile).unwrap();
        assert!(codes(&r.findings).contains(&"mem_observed_missing"));
        assert!(
            r.processes
                .iter()
                .all(|p| p.events.last().unwrap().ticks.is_none())
        );
    }

    #[test]
    fn both_exports_have_the_same_records_and_gaps() {
        let f = files("mem-export");
        let (s, _) = scene();
        let p = s.save(&f.d.0, "a");
        let out = f.d.0.join("e");
        let r = export::export(&p, &f.profile, &out).unwrap();
        assert_eq!((r.records, r.table_records, r.json_records), (6, 6, 6));
        assert!(r.same);
        let by = |c| r.columns.iter().find(|x| x.column == c).unwrap();
        assert_eq!((by("name").table_missing, by("name").json_missing), (1, 1));
        assert_eq!(by("exited_utc").json_missing, 5);
        assert!(matches!(
            export::export(&p, &f.profile, &out),
            Err(crate::Error::Invalid(s)) if s.contains("mem_export_exists")
        ));
    }

    #[test]
    fn wrong_symbols_are_a_mismatch_not_an_empty_list() {
        let f = files("vol-sym");
        let (mut s, _) = scene();
        let p = s.save(&f.d.0, "a");
        assert_eq!(syms::check(&p, &f.symbols).unwrap().verdict, "match");
        for (k, v) in [
            ("age", json!(2)),
            ("guid", json!("10112233-4455-6677-8899-AABBCCDDEEFF")),
        ] {
            let mut m = symbols();
            m["kernel"][k] = v;
            let m = save_json(&f.d.0, "inne.json", &m);
            let c = syms::check(&p, &m).unwrap();
            assert_eq!((c.state, c.verdict), ("rejected", "mismatch"));
            assert_eq!(c.found[0].result, "other_version");
            assert!(err(list(&p, &m, &[])).contains("vol_symbols_mismatch"));
            assert!(err(interp::compare(&p, &f.profile, &m)).contains("vol_symbols_mismatch"));
        }
        let mut m = symbols();
        m["kernel"]["pdb"] = json!("ntkrpamp.pdb");
        let m = save_json(&f.d.0, "brak.json", &m);
        assert_eq!(syms::check(&p, &m).unwrap().verdict, "no_identity");
        assert!(err(list(&p, &m, &[])).contains("vol_symbols_no_identity"));
        // A second kernel in the image takes the certainty away.
        s.identity(0x10_1100, "ntkrnlmp.pdb", GUID, 7);
        let c = syms::check(&s.save(&f.d.0, "b"), &f.symbols).unwrap();
        assert_eq!((c.verdict, c.found.len()), ("mismatch", 2));
        // The end of the page cuts the name: not an identity.
        s.identity(0x10_1100, "\0", GUID, 7);
        s.page(0x10_1000)[0xff0..].copy_from_slice(b"RSDS\0\0\0\0\0\0\0\0\0\0\0\0");
        let c = syms::check(&s.save(&f.d.0, "c"), &f.symbols).unwrap();
        assert_eq!((c.verdict, c.found.len()), ("match", 1));
    }

    #[test]
    fn missing_dtb_is_a_lack_not_damage() {
        let f = files("vol-dtb");
        let (mut s, _) = scene();
        let r = dtb(&s.save(&f.d.0, "ok")).unwrap();
        assert_eq!((r.state, r.basis, r.tables_in_image), ("ok", "ok", 2));
        s.dtb = None;
        let p = s.save(&f.d.0, "none");
        let r = dtb(&p).unwrap();
        assert_eq!(
            (r.state, r.basis, r.detail),
            ("partial", "lack", "not_given")
        );
        assert!(r.image_usable && r.available.contains(&"mem-procs"));
        // The same file still gives its records.
        assert_eq!(processes(&p, &f.profile).unwrap().counts["records"], 6);
        let l = list(&p, &f.symbols, &[]).unwrap();
        assert_eq!((l.state, l.basis, l.complete), ("partial", "lack", false));
        assert!(codes(&l.findings).contains(&"vol_list_no_basis"));
        // Given by hand.
        let t = addresses(&p, &[KERNEL], Some(DTB)).unwrap();
        assert_eq!((t.state, t.dtb_origin), ("ok", "given"));
        // The page is not in the image.
        s.dtb = Some(0x7f_0000);
        let r = dtb(&s.save(&f.d.0, "gap")).unwrap();
        assert_eq!((r.basis, r.detail), ("lack", "page_missing"));
        // Present but no table: damage.
        s.dtb = Some(0x30_2000);
        let r = dtb(&s.save(&f.d.0, "bad")).unwrap();
        assert_eq!((r.basis, r.detail), ("damaged", "empty"));
        assert!(codes(&r.findings).contains(&"vol_dtb_damaged"));
        // A self-map is only a hint.
        s.write(DTB + 0x1ed * 8, &(DTB | 3).to_le_bytes());
        s.dtb = None;
        let r = dtb(&s.save(&f.d.0, "hint")).unwrap();
        assert_eq!((r.basis, r.candidates.len()), ("lack", 1));
        assert_eq!((r.candidates[0].pa, r.candidates[0].index), (DTB, 0x1ed));
    }

    #[test]
    fn translation_reports_the_page_or_what_is_missing() {
        let d = dir("vol-va");
        let (mut s, _) = scene();
        let (two_mb, one_gb) = (0xffff_b000_0020_0000, 0xffff_b000_4000_0000);
        let e = s.entry(two_mb, 2);
        s.write(e, &(0x20_0000u64 | 0x81).to_le_bytes());
        let e = s.entry(one_gb, 3);
        s.write(e, &(0x81u64).to_le_bytes());
        let soft = 0xffff_c000_0000_0000u64;
        for (n, v) in [0x5000u64 | 1 << 11, 0x5000 | 1 << 10, 0x5000, 0x7f_0001]
            .iter()
            .enumerate()
        {
            let e = s.entry(soft + n as u64 * PAGE, 1);
            s.write(e, &v.to_le_bytes());
        }
        let lost = 0xffff_d000_0000_0000u64;
        s.map(lost, 0x5000);
        let table = s.entry(lost, 1);
        s.drop_page(table);
        let p = s.save(&d.0, "a");
        let want = [
            (KERNEL + 0x123, "translated", Some(0x10_0123)),
            (two_mb + 0x2080, "translated", Some(0x20_2080)),
            (one_gb + 0x10_0100, "translated", Some(0x10_0100)),
            (soft, "transition", None),
            (soft + 0x1000, "prototype", None),
            (soft + 0x2000, "paged_out", None),
            (soft + 0x3004, "translated_gap", Some(0x7f_0004)),
            (soft + 0x4000, "not_present", None),
            (lost, "table_missing", None),
            (0x1000, "not_present", None),
            (0x0000_8000_0000_0000, "not_canonical", None),
        ];
        let vas: Vec<u64> = want.iter().map(|w| w.0).collect();
        let r = addresses(&p, &vas, None).unwrap();
        for (t, w) in r.addresses.iter().zip(want) {
            assert_eq!((t.va, t.state, t.pa), w);
            assert_eq!(t.file_offset.is_some(), t.state == "translated");
        }
        assert_eq!((r.state, r.translated, r.unresolved), ("partial", 3, 8));
        assert_eq!(r.addresses[1].page_size, Some(2 << 20));
        assert_eq!(r.addresses[2].page_size, Some(1 << 30));
        assert_eq!(r.addresses[0].levels.len(), 4);
        assert_eq!(r.addresses[8].levels.last().unwrap().value, None);
        assert!(err(addresses(&p, &[], None)).contains("vol_addresses"));
        // A read across two pages that are not neighbours.
        let i = Image::open(&p).unwrap();
        let b = xlate::read(&i, DTB, pool(5) + 0xfc0, 0x60).unwrap();
        assert_eq!(&b[0x50..0x59], b"split.exe");
        assert_eq!(xlate::read(&i, DTB, soft + 0x2ffc, 8), Err("paged_out"));
    }

    #[test]
    fn whole_list_has_parents_and_children() {
        let f = files("vol-list");
        let (s, all) = scene();
        let r = list(&s.save(&f.d.0, "a"), &f.symbols, &[]).unwrap();
        assert_eq!((r.state, r.complete, r.walks.len()), ("ok", true, 1));
        let pids: Vec<_> = r.processes.iter().map(|p| p.record.pid.unwrap()).collect();
        assert_eq!(pids, [4, 100, 200, 300, 400]);
        assert_eq!(r.processes[4].record.name.as_deref(), Some("split.exe"));
        assert_eq!(r.processes[0].parent, "none");
        assert_eq!(r.processes[1].children, [200]);
        assert_eq!(r.processes[3].parent_name.as_deref(), Some("csrss.exe"));
        assert_eq!(r.processes[3].va, all[3].va);
    }

    #[test]
    fn broken_links_and_cycles_end_with_a_bounded_result() {
        let f = files("vol-walk");
        let (_, all) = scene();
        let run = |change: &dyn Fn(&mut Synth), name: &str| {
            let (mut s, _) = scene();
            change(&mut s);
            list(&s.save(&f.d.0, name), &f.symbols, &[]).unwrap()
        };
        let walk = |r: &proclist::ListReport| {
            r.walks
                .iter()
                .map(|w| (w.direction, w.state, w.processes))
                .collect::<Vec<_>>()
        };
        // The page of the third process is not in the image.
        let r = run(&|s| s.drop_page(0x20_6000), "none");
        assert_eq!(
            walk(&r),
            [("forward", "broken", 2), ("backward", "broken", 2)]
        );
        assert_eq!(r.processes.len(), 4);
        assert_eq!(r.processes[2].found_by, ["backward"]);
        assert_eq!((r.state, r.complete), ("anomalies", false));
        assert_eq!(r.processes[2].parent, "unknown");
        assert_eq!(r.walks[0].stopped_at, Some(all[2].va + 0x20));
        // Back to the second process: a cycle past the head.
        let back = all[1].va + 0x20;
        let r = run(&|s| s.put(all[3].va + 0x20, &back.to_le_bytes()), "cycle");
        assert_eq!(
            walk(&r),
            [("forward", "cycle", 4), ("backward", "complete", 5)]
        );
        assert_eq!(r.processes.len(), 5);
        assert!(codes(&r.findings).contains(&"vol_list_cycle"));
        // Zero and a place that is not a record.
        for to in [0u64, KERNEL + 0x1000] {
            let r = run(&|s| s.put(all[0].va + 0x20, &to.to_le_bytes()), "zero");
            assert_eq!(walk(&r)[0], ("forward", "broken", 1));
        }
        // Forward whole, one link back wrong.
        let r = run(
            &|s| s.put(all[2].va + 0x28, &back.wrapping_sub(0x1_0000).to_le_bytes()),
            "backward",
        );
        assert!(r.complete);
        assert_eq!(codes(&r.findings), ["vol_list_back_link"]);
    }

    #[test]
    fn a_filter_keeps_the_context() {
        let f = files("vol-filter");
        let (mut s, all) = scene();
        let p = s.save(&f.d.0, "a");
        let r = list(&p, &f.symbols, &[300, 999]).unwrap();
        assert_eq!(r.processes.len(), 1);
        let c = &r.context;
        assert_eq!(
            (c.processes_total, c.processes_shown, c.processes_left_out),
            (5, 1, 4)
        );
        assert_eq!(c.pids_not_found, [999]);
        let rel: Vec<_> = c
            .related
            .iter()
            .map(|x| (x.pid.unwrap(), x.relation))
            .collect();
        assert_eq!(
            rel,
            [
                (200, "ancestor"),
                (100, "ancestor"),
                (4, "ancestor"),
                (400, "child")
            ]
        );
        assert!(!r.source.data_sha256.is_empty() && r.walks[0].processes == 5);
        // A parent younger than its child is a number used again.
        let mut young = all[2].clone();
        young.created = T0 + 100 * SECOND;
        s.put(young.va + 0x30, &young.created.to_le_bytes());
        let r = list(&s.save(&f.d.0, "b"), &f.symbols, &[300]).unwrap();
        assert_eq!(
            (r.processes[0].parent, r.context.related.len()),
            ("reused", 1)
        );
        // The parent is not on a whole list.
        s.put(all[3].va + 0x18, &777u64.to_le_bytes());
        let r = list(&s.save(&f.d.0, "c"), &f.symbols, &[300]).unwrap();
        assert_eq!(r.processes[0].parent, "missing");
    }

    #[test]
    fn differences_have_a_range_and_a_cause_or_stay_unexplained() {
        let f = files("vol-cmp");
        let (mut s, all) = scene();
        let r = interp::compare(&s.save(&f.d.0, "a"), &f.profile, &f.symbols).unwrap();
        assert_eq!((r.state, r.counts["both"]), ("partial", 4));
        let by = |r: &interp::InterpReport, pid| {
            r.items.iter().find(|x| x.pid == Some(pid)).unwrap().clone()
        };
        let x = by(&r, 400);
        assert_eq!((x.result, x.explained), ("different", Some(true)));
        assert_eq!(x.fields.len(), 2);
        assert_eq!((x.pa, x.length), (Some(0x20_afc0), 0x200));
        let x = by(&r, 500);
        assert_eq!((x.result, x.explained), ("scan_only", Some(true)));
        // Unlinked while running: no cause in the image.
        let (prev, next) = (all[1].va + 0x20, all[3].va + 0x20);
        s.put(prev, &next.to_le_bytes());
        s.put(next + 8, &prev.to_le_bytes());
        let r = interp::compare(&s.save(&f.d.0, "b"), &f.profile, &f.symbols).unwrap();
        let x = by(&r, 200);
        assert_eq!(
            (r.state, x.result, x.explained),
            ("anomalies", "scan_only", Some(false))
        );
        assert!(x.cause.unwrap().starts_with("unexplained") && x.file_offset.is_some());
        // Off the alignment of the scan.
        let (mut s, all) = scene();
        let mut q = all[3].clone();
        q.va = pool(4) + 0x488;
        s.put(q.va, &record(&q, all[4].va + 0x20, all[2].va + 0x20));
        s.put(all[3].va, &[0; 4]);
        s.put(all[2].va + 0x20, &(q.va + 0x20).to_le_bytes());
        s.put(all[4].va + 0x28, &(q.va + 0x20).to_le_bytes());
        let r = interp::compare(&s.save(&f.d.0, "c"), &f.profile, &f.symbols).unwrap();
        let x = by(&r, 300);
        assert_eq!((x.result, x.explained), ("list_only", Some(true)));
        // The two descriptions put a field in different places.
        let mut m = profile();
        m["process"]["fields"]["ppid"]["offset"] = json!(8);
        let m = save_json(&f.d.0, "inny.json", &m);
        let r = interp::compare(&f.d.0.join("a.json"), &m, &f.symbols).unwrap();
        let x = by(&r, 300);
        assert_eq!((x.result, x.explained), ("different", Some(true)));
        assert!(x.cause.unwrap().contains("described differently"));
    }
}
