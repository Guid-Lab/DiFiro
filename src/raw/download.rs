//! TIME-05. One laboratory C: volume. Compare observations, never infer
//! execution of downloaded content. Do not follow any path from evidence.
use super::{FileReference, Paths};
use crate::{
    Result, ensure, hash,
    prefetch::{self, info::Info},
    sqlite::set,
    storage,
    web::downloads::{self, Download, ProfileDownloads},
};
use serde::Serialize;
use std::{fmt::Write, path::Path};

#[derive(Debug, Serialize)]
pub struct Comparison {
    pub issue: Option<&'static str>,
    drive_assumption: &'static str,
    execution_of_download: &'static str,
    history: String,
    history_sha256: String,
    view: Option<&'static str>,
    companions: Vec<set::Companion>,
    prefetch: Option<Trace>,
    rows: Vec<Row>,
}

#[derive(Debug, Serialize)]
struct Trace {
    source: String,
    sha256: String,
    scca_sha256: String,
    executable: Option<String>,
    events: usize,
    slots: Vec<prefetch::times::Slot>,
}

#[derive(Debug, Serialize)]
struct Row {
    key: String,
    completion: &'static str,
    target: Option<String>,
    end_us: Option<String>,
    end_utc: Option<String>,
    branch: Option<usize>,
    metric_offset: Option<u64>,
    later_slots: Vec<usize>,
    reason: &'static str,
}

fn metric(info: &Info, target: FileReference, path: &str) -> Option<u64> {
    let leaf = path.rsplit('\\').next()?;
    if !info.executable.as_ref()?.eq_ignore_ascii_case(leaf) {
        return None;
    }
    let [v] = info.volumes.volumes.as_slice() else {
        return None;
    };
    let expected = format!("{}{path}", v.device_path.as_ref()?);
    let mut matching = info.refs.files.iter().filter(|f| {
        f.name
            .text
            .as_ref()
            .is_some_and(|s| s.eq_ignore_ascii_case(&expected))
    });
    let f = matching.next()?;
    let r = f.file_reference.as_ref()?;
    let link = info.volumes.links.get(f.index as usize)?;
    (matching.next().is_none()
        && r.mft_entry == target.record
        && r.sequence == target.sequence
        && link.file == f.index
        && link.volume == Some(v.index)
        && link.reference_listed == Some(true))
    .then_some(f.entry_offset)
}

impl Row {
    fn compare(d: &Download, p: &Paths, pf: Option<&Info>, issue: Option<&'static str>) -> Self {
        let mut row = Self {
            key: d.key.clone(),
            completion: d.completion,
            target: d.target_path.clone(),
            end_us: d.end_time.map(|t| t.to_string()),
            end_utc: d.end_time_utc.clone(),
            branch: None,
            metric_offset: None,
            later_slots: vec![],
            reason: "",
        };
        row.reason = row.evaluate(d, p, pf, issue);
        row
    }
    fn evaluate(
        &mut self,
        d: &Download,
        p: &Paths,
        pf: Option<&Info>,
        issue: Option<&'static str>,
    ) -> &'static str {
        if let Some(reason) = issue.filter(|r| *r != "no_prefetch") {
            return reason;
        }
        if d.completion != "complete" {
            return "unfinished";
        }
        let Some(end) = d
            .end_time
            .and_then(|us| u64::try_from(us).ok())
            .and_then(|u| u.checked_mul(10))
        else {
            return "invalid_end";
        };
        let Some(path) = d
            .target_path
            .as_deref()
            .and_then(|s| s.strip_prefix("C:"))
            .filter(|s| s.starts_with('\\'))
        else {
            return "outside_lab_drive";
        };
        let mut branches = p
            .branches
            .iter()
            .enumerate()
            .filter(|(_, b)| !b.dos_alias && b.path.as_deref() == Some(path));
        let Some((index, _)) = branches.next() else {
            return "no_matching_path";
        };
        if branches.next().is_some() {
            return "ambiguous_path";
        }
        self.branch = Some(index);
        let Some(info) = pf else { return "no_prefetch" };
        self.metric_offset = metric(info, p.target, path);
        if self.metric_offset.is_none() {
            return "no_matching_metric";
        }
        // Require a later microsecond, not just a later 100 ns tick.
        self.later_slots = info
            .run_times
            .slots
            .iter()
            .filter(|s| s.event && s.raw.parse::<u64>().is_ok_and(|t| t / 10 > end / 10))
            .map(|s| s.index)
            .collect();
        if self.later_slots.is_empty() {
            "no_later_slot"
        } else {
            "candidate"
        }
    }
}

impl Comparison {
    pub(super) fn read(paths: &Paths, history: &str, pf: &str) -> Result<Self> {
        let path = Path::new(history);
        ensure(
            path.is_absolute()
                && path
                    .file_name()
                    .is_some_and(|s| s.eq_ignore_ascii_case("History")),
            "Select a local copy of History",
        )?;
        let anchor = storage::fingerprint(path, super::MAX_IMAGE)?;
        let db = set::load(path)?;
        ensure(
            db.report.unchanged && anchor.1 == db.report.sha256,
            "History changed during the read",
        )?;
        let mut profile = ProfileDownloads::default();
        downloads::history_view("P1", &db, &mut profile)?;
        let info = if pf == "-" {
            None
        } else {
            let path = Path::new(pf);
            ensure(
                path.is_absolute()
                    && path
                        .extension()
                        .is_some_and(|s| s.eq_ignore_ascii_case("pf")),
                "Select a local copy of a .pf file or -",
            )?;
            let bytes = storage::read(path, super::MAX_IMAGE)?;
            let opened = prefetch::container::parse(
                &bytes,
                pf.into(),
                hash(&bytes),
                prefetch::MAX_DECOMPRESSED,
            )?;
            Some(prefetch::info::describe(opened))
        };
        ensure(
            profile.downloads.len() <= 128
                && profile.downloads.iter().all(|d| {
                    d.target_path
                        .as_ref()
                        .is_none_or(|s| s.len() <= 512 && !s.chars().any(char::is_control))
                }),
            "TIME-05 requires up to 128 downloads and paths up to 512 B without control characters",
        )?;
        let issue = if profile.findings.iter().any(|f| f.kind == "anomaly") {
            Some("history_anomaly")
        } else if !paths.complete() {
            Some("uncertain_paths")
        } else if let Some(i) = &info {
            (i.state != "ok" || i.run_times.state != "read" || i.refs.state != "read")
                .then_some("prefetch_anomaly")
        } else {
            Some("no_prefetch")
        };
        let rows = profile
            .downloads
            .iter()
            .map(|d| Row::compare(d, paths, info.as_ref(), issue))
            .collect();
        let prefetch = info.map(|i| Trace {
            source: i.source,
            sha256: i.sha256,
            scca_sha256: i.scca_sha256,
            executable: i.executable,
            events: i.run_times.events,
            slots: i.run_times.slots,
        });
        let result = Self {
            issue,
            drive_assumption: "C:",
            execution_of_download: "not_established",
            history: history.into(),
            history_sha256: db.report.sha256,
            view: profile.databases[0].view,
            companions: db.report.companions,
            prefetch,
            rows,
        };
        ensure(
            result.text().encode_utf16().count() <= 24000,
            "Comparison result too long",
        )?;
        Ok(result)
    }
    pub(super) fn text(&self) -> String {
        let mut s = format!(
            "\r\nChromium downloads · one C: volume assumed · {} entries\r\nHistory {} · SHA-256 {}",
            self.rows.len(),
            self.history,
            self.history_sha256
        );
        if let Some(p) = &self.prefetch {
            let _ = write!(
                s,
                "\r\nPrefetch {} · SHA-256 {} · PF events {}",
                p.source, p.sha256, p.events
            );
            for slot in &p.slots {
                if slot.event {
                    let _ = write!(
                        s,
                        "\r\nPF [{}] · SCCA +{} B · {}",
                        slot.index,
                        slot.file_offset,
                        slot.utc.as_deref().unwrap_or("?")
                    );
                }
            }
        }
        if let Some(reason) = self.issue {
            let _ = write!(s, "\r\nIncomplete comparison ({reason})");
        }
        for r in &self.rows {
            let _ = write!(
                s,
                "\r\n{} · {} · {} · end {} · {} · later PF times {}",
                r.key,
                r.target.as_deref().unwrap_or("?"),
                r.completion,
                r.end_utc.as_deref().unwrap_or("?"),
                match r.reason {
                    "candidate" => "possible link with PF",
                    "no_later_slot" => "no later PF time",
                    "no_matching_metric" => "no matching PF reference",
                    "unfinished" => "download not finished",
                    "no_matching_path" => "different MFT path",
                    "outside_lab_drive" => "outside the C: scope",
                    "no_prefetch" => "no PF provided",
                    _ => "comparison uncertain",
                },
                r.later_slots.len()
            );
        }
        s.push_str("\r\nA match of path, record, and sequence indicates a possible link. A download does not confirm that the downloaded content was run. Absence of a PF trace does not rule out execution.");
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        raw::Branch,
        sqlite::synth::Db,
        web::downloads::tests::{CHAINS, DOWNLOADS, Dl, chain, row},
        web::profile::tests::{META, meta},
    };
    const END: i64 = 13_442_050_799_000_000;
    const TARGET: &str = r"C:\North\same.exe";

    fn paths() -> Paths {
        let target = FileReference {
            record: 18,
            sequence: 20,
        };
        Paths {
            record_bytes: 1024,
            target,
            records: vec![],
            branches: vec![Branch {
                steps: vec![],
                terminal: target,
                issue: None,
                path: Some(TARGET[2..].into()),
                dos_alias: false,
            }],
        }
    }
    fn pf_bytes() -> Vec<u8> {
        let mut b = prefetch::info::tests::file("v26", "SAME.EXE", 2);
        let reference = ((20u64 << 48) | 18).to_le_bytes();
        let name = r"\V\North\same.exe";
        b[384..388].copy_from_slice(&(name.len() as u32).to_le_bytes());
        b[392..400].copy_from_slice(&reference);
        b[700..708].copy_from_slice(&reference);
        for (i, u) in name.encode_utf16().enumerate() {
            b[484 + 2 * i..486 + 2 * i].copy_from_slice(&u.to_le_bytes());
        }
        b
    }
    fn info() -> Info {
        let b = pf_bytes();
        let i = prefetch::info::describe(
            prefetch::container::parse(&b, "trial.pf".into(), hash(&b), prefetch::MAX_DECOMPRESSED)
                .unwrap(),
        );
        assert_eq!(i.state, "ok", "{:?}", i.findings);
        i
    }
    fn download() -> Download {
        Download {
            completion: "complete",
            target_path: Some(TARGET.into()),
            end_time: Some(END),
            ..Default::default()
        }
    }
    #[test]
    fn download_requires_a_counted_later_time_and_metric() {
        let mut pf = info();
        let d = download();
        let p = paths();
        let r = Row::compare(&d, &p, Some(&pf), None);
        assert_eq!(r.reason, "candidate");
        assert_eq!(r.metric_offset, Some(368));
        assert_eq!(r.later_slots, [0]);
        for delta in [0, 1, 9] {
            pf.run_times.slots[0].raw = (END * 10 + delta).to_string();
            assert_eq!(
                Row::compare(&d, &p, Some(&pf), None).reason,
                "no_later_slot"
            );
        }
        pf.run_times.slots[0].raw = (END * 10 + 10).to_string();
        pf.run_times.slots[0].event = false;
        assert!(Row::compare(&d, &p, Some(&pf), None).later_slots.is_empty());
    }
    #[test]
    fn absent_or_uncertain_inputs_never_add_events() {
        let d = download();
        let mut p = paths();
        let pf = info();
        let r = Row::compare(&d, &p, None, Some("no_prefetch"));
        assert_eq!((r.branch, r.reason), (Some(0), "no_prefetch"));
        assert!(r.later_slots.is_empty());
        for issue in ["uncertain_paths", "prefetch_anomaly", "history_anomaly"] {
            assert!(
                Row::compare(&d, &p, Some(&pf), Some(issue))
                    .branch
                    .is_none()
            );
        }
        p.branches[0].dos_alias = true;
        assert!(Row::compare(&d, &p, Some(&pf), None).branch.is_none());
        p.branches[0].dos_alias = false;
        p.target.sequence += 1;
        assert_eq!(
            Row::compare(&d, &p, Some(&pf), None).reason,
            "no_matching_metric"
        );
    }
    #[test]
    fn reject_other_folder_drive_incomplete_and_wrong_executable() {
        let mut pf = info();
        let p = paths();
        let mut d = download();
        for path in [r"C:\South\same.exe", r"D:\North\same.exe", r"same.exe"] {
            d.target_path = Some(path.into());
            assert!(Row::compare(&d, &p, Some(&pf), None).branch.is_none());
        }
        d = download();
        d.completion = "incomplete";
        assert_eq!(Row::compare(&d, &p, Some(&pf), None).reason, "unfinished");
        pf.executable = Some("OTHER.EXE".into());
        assert_eq!(
            Row::compare(&download(), &p, Some(&pf), None).reason,
            "no_matching_metric"
        );
    }
    #[test]
    fn time05_corpus() {
        let mut db = Db::new(4096);
        db.table("meta", META, meta(70));
        let base = Dl {
            id: 1,
            path: TARGET,
            final_path: TARGET,
            start: END - 1000,
            end: END,
            received: 100,
            total: 100,
            state: 1,
            danger: 0,
            interrupt: 0,
            hash: vec![],
            mime: "application/octet-stream",
        };
        let other = r"C:\South\same.exe";
        db.table(
            "downloads",
            DOWNLOADS,
            vec![
                row(&base),
                row(&Dl {
                    id: 2,
                    path: other,
                    final_path: other,
                    hash: vec![],
                    ..base
                }),
                row(&Dl {
                    id: 3,
                    state: 4,
                    end: 0,
                    interrupt: 20,
                    ..base
                }),
            ],
        );
        db.table(
            "downloads_url_chains",
            CHAINS,
            (1..=3)
                .map(|id| chain(id, id, 0, "https://lab.example/fixture"))
                .collect(),
        );
        let bytes = db.bytes();
        assert!(bytes.starts_with(b"SQLite format 3"));
        #[cfg(windows)]
        if let Some(dir) = std::env::var_os("DIFIRO_TIME05_FIXTURE") {
            let dir = Path::new(&dir);
            let path = dir.join("History");
            storage::write_new(&path, &bytes).unwrap();
            storage::write_new(&dir.join("trial.pf"), &pf_bytes()).unwrap();
            let cmp = Comparison::read(
                &paths(),
                path.to_str().unwrap(),
                dir.join("trial.pf").to_str().unwrap(),
            )
            .unwrap();
            assert_eq!(cmp.issue, None);
            assert_eq!(
                cmp.rows.iter().map(|r| r.reason).collect::<Vec<_>>(),
                ["candidate", "no_matching_path", "unfinished"]
            );
        }
    }
}
