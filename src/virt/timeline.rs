//! Two ordered synthetic exports. Keep every occurrence, even across rotation.
//! Never repair a clock or infer a stop from the next start.
use super::*;
use std::collections::BTreeSet;

pub(super) const SCOPE: &str = "difiro.virt-timeline-scope/1";
const ARCHIVE: &str = "difiro.virt-timeline-archive/1";
const CURRENT: &str = "difiro.virt-timeline-current/1";
const PLATFORMS: &[&str] = &["hyperv", "vmware", "virtualbox", "qemu", "sandbox", "wsl2"];

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    scope_version: u32,
    scope: Source,
    archive: Source,
    current: Source,
    rows: Vec<Event>,
    rotation_pairs: Vec<RotationPair>,
}

#[derive(Debug, Serialize)]
struct RotationPair {
    archive_line: usize,
    current_line: usize,
    action_equal: bool,
    time_equal: bool,
}

#[derive(Debug, Serialize)]
struct ClockWitness {
    segment: &'static str,
    line: usize,
    ticks_100ns: String,
}

#[derive(Debug, Serialize)]
struct Event {
    segment: &'static str,
    line: usize,
    source: String,
    platform: String,
    vm: u16,
    session: u16,
    record: u16,
    action: String,
    #[serde(skip)]
    ticks: u64,
    filetime: String,
    utc: String,
    rotation: &'static str,
    clock_regression: bool,
    clock_witness: Option<ClockWitness>,
    boundaries: &'static str,
}
impl Event {
    fn same_session(&self, b: &Self) -> bool {
        (self.vm, self.session, &self.platform, &self.source)
            == (b.vm, b.session, &b.platform, &b.source)
    }
}

fn read(
    s: &Source,
    segment: &'static str,
    schema: &str,
    kinds: &BTreeSet<&str>,
) -> Result<Vec<Event>> {
    let mut keys = BTreeSet::new();
    let mut rows = Vec::new();
    for (line, text) in lab::rows(s, schema)? {
        let [source, platform, vm, session, record, action, time] = text
            .split('\t')
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| invalid())?;
        ensure(
            matches!(source, "event" | "log")
                && kinds.contains(platform)
                && matches!(action, "start" | "stop" | "resume" | "snapshot"),
            "Invalid source, platform or event",
        )?;
        let (vm, session, record) = (lab::id(vm)?, lab::id(session)?, lab::id(record)?);
        ensure(
            keys.insert((source, platform, vm, session, record)),
            "Repeated record in the segment",
        )?;
        let ticks = number::<u64>(time)?;
        ensure(ticks > 0, "No event time")?;
        rows.push(Event {
            segment,
            line,
            source: source.into(),
            platform: platform.into(),
            vm,
            session,
            record,
            action: action.into(),
            ticks,
            filetime: time.into(),
            utc: crate::clock::utc(ticks)?,
            rotation: "single",
            clock_regression: false,
            clock_witness: None,
            boundaries: "",
        });
    }
    Ok(rows)
}

pub(super) fn compare(archive: Source, current: Source, scope: Source) -> Result<Report> {
    let (scope_version, kinds) = lab::scope(&scope, SCOPE, PLATFORMS)?;
    let mut rows = read(&archive, "archive", ARCHIVE, &kinds)?;
    let mut next = read(&current, "current", CURRENT, &kinds)?;
    // A key occurs at most once per segment. Archive order is independent
    // of both the current segment's order and the recorded timestamps.
    let mut rotation_pairs = Vec::new();
    for old in &mut rows {
        if let Some(item) = next
            .iter_mut()
            .find(|r| r.same_session(old) && r.record == old.record)
        {
            let action_equal = old.action == item.action;
            let time_equal = old.ticks == item.ticks;
            rotation_pairs.push(RotationPair {
                archive_line: old.line,
                current_line: item.line,
                action_equal,
                time_equal,
            });
            if action_equal && time_equal {
                old.rotation = "retained";
                item.rotation = "repeat";
            } else {
                old.rotation = "record_conflict";
                item.rotation = "record_conflict";
            }
        }
    }
    rows.extend(next);
    for i in 0..rows.len() {
        let r = &rows[i];
        let session = rows
            .iter()
            .enumerate()
            .filter(|(_, e)| e.same_session(r) && e.rotation != "repeat");
        let mut starts = Vec::new();
        let mut stops = Vec::new();
        let mut ambiguous = false;
        let mut peak: Option<&Event> = None;
        for (j, e) in session {
            ambiguous |= e.rotation == "record_conflict";
            if e.action == "start" {
                starts.push(j)
            }
            if e.action == "stop" {
                stops.push(j)
            }
            // Strict comparison retains the first occurrence of a tied maximum.
            // Repeated rows neither establish a peak nor receive a witness.
            if j < i && r.rotation != "repeat" && e.ticks > peak.unwrap_or(r).ticks {
                peak = Some(e);
            }
        }
        let status = match (starts.as_slice(), stops.as_slice()) {
            _ if ambiguous => "record_conflict",
            ([], []) => "missing_both",
            ([_], []) => "missing_stop",
            ([], [_]) => "missing_start",
            ([a], [b]) if a < b => "both_in_sample",
            ([_], [_]) => "reversed",
            _ => "multiple_boundaries",
        };
        let witness = peak.map(|e| ClockWitness {
            segment: e.segment,
            line: e.line,
            ticks_100ns: (e.ticks - r.ticks).to_string(),
        });
        rows[i].boundaries = status;
        rows[i].clock_regression = witness.is_some();
        rows[i].clock_witness = witness;
    }
    Ok(Report {
        schema: "difiro.virt-timeline/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        scope_version,
        scope,
        archive,
        current,
        rows,
        rotation_pairs,
    })
}

impl Report {
    pub(super) fn summary(&self) -> String {
        let mut lines=vec![format!("Chronology · synthetic sample · scope v{}",self.scope_version),
            "Recorded order in the sources. Session bounds are assessed separately for each source. No clock correction.".into()];
        for (role, s) in [
            ("Archive", &self.archive),
            ("Current", &self.current),
            ("Range", &self.scope),
        ] {
            lines.push(format!("{role} · {} · SHA-256 {}", s.path, s.sha256));
        }
        for r in &self.rows {
            let warning = match &r.clock_witness {
                Some(w) => format!(
                    " · time went back by {} × 100 ns relative to {} {}",
                    w.ticks_100ns, w.segment, w.line
                ),
                None => String::new(),
            };
            lines.push(format!(
                "{} {} · {} · {} · {} · {} · {} · {} VM {} session {} entry {}{}",
                r.segment,
                r.line,
                r.action,
                r.utc,
                r.rotation,
                r.boundaries,
                r.source,
                r.platform,
                r.vm,
                r.session,
                r.record,
                warning
            ));
        }
        lines.push(format!("Rotation pairs · {}", self.rotation_pairs.len()));
        let status = |equal| if equal { "matches" } else { "different" };
        for pair in &self.rotation_pairs {
            lines.push(format!(
                "Pair · archive {} · current {} · action {} · moment {}",
                pair.archive_line,
                pair.current_line,
                status(pair.action_equal),
                status(pair.time_equal)
            ));
        }
        lines.join("\n")
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use lab::src;
    const S: &str = include_str!("../../rules/virt/timeline.tsv");
    pub(in crate::virt) const A: &str = "difiro.virt-timeline-archive/1\tsynthetic\nevent\thyperv\t1\t1\t7\tstart\t116444736000000000\nevent\thyperv\t1\t1\t8\tsnapshot\t116444736000000002\nlog\thyperv\t1\t1\t7\tstart\t116444736000000000\n";
    pub(in crate::virt) const B: &str = "difiro.virt-timeline-current/1\tsynthetic\nevent\thyperv\t1\t1\t7\tstart\t116444736000000000\nevent\thyperv\t1\t1\t9\tresume\t116444736000000001\nevent\thyperv\t1\t1\t10\tstop\t116444736000000003\n";
    fn segment(name: &str, kind: &str, lines: &[&str]) -> Source {
        let mut text = format!("difiro.virt-timeline-{kind}/1\tsynthetic\r\n");
        for line in lines {
            let (entry, offset) = line.rsplit_once(' ').unwrap();
            let tick = 134_423_208_000_000_000u64 + offset.parse::<u64>().unwrap();
            text.push_str(&format!("{}\t{tick}\r\n", entry.replace(' ', "\t")));
        }
        Source {
            path: format!(r"C:\Users\labtest\lab-virt-24-42\virt10-{name}.tsv"),
            ..src(&text)
        }
    }

    #[test]
    fn timeline_batch_pages() {
        use crate::virt::hyperv::tests::{STORAGE_VERSION, storage_page};
        let archive = segment(
            "archive",
            "archive",
            &[
                "event hyperv 1 1 7 start 0",
                "event hyperv 1 1 8 snapshot 2",
                "log hyperv 1 1 7 start 0",
                "log vmware 1 1 7 start 3",
                "log virtualbox 2 1 1 stop 1",
                "event sandbox 1 1 7 start 7",
                "log qemu 3 2 7 resume 4",
                "event wsl2 5 1 1 start 5",
            ],
        );
        // SHA-256 of complete pages from the independent PowerShell ledger.
        for (i, pin) in [
            "1580fa5ca0d6953e163c61421f0970f9bc53b5336d30981747043e1fa931410c",
            "3b3fc80067d317d9cf498ebcdd94ed1963706e949725bf37e21032becd844876",
            "4e6e35458275f607d43788601588660ee6e31da51156249385c8632964f6ec34",
            "890b3095b11ffa1047fe80bb37b8617971565ebb158e0a2622c4b3137d254b62",
            "9674e6fb306d6f28709646d038c73dd0752d7015aff3777b910e98aed2e69d48",
            "3ec69d9d0d98128f52a2155f6baaa7efdc0c0ed13b4f83845e986423b6bbd6b1",
            "23d81c0316845baf17592837b92bd3f6708eda39b0eeb32bf91e8acb7804434d",
            "3cbf85e99b476861c69f7095b8e9952e63682993c40171ad67286b0f1cd72728",
            "86e1603ddf1466c845ef66c98d906d2c0269a7bfd4e973fb385a269e18013447",
        ]
        .iter()
        .enumerate()
        {
            let mut rows = vec![
                "event hyperv 1 1 7 start 0",
                "event hyperv 1 1 9 resume 1",
                "event hyperv 1 1 10 stop 3",
                "log vmware 1 1 7 start 4",
                "log virtualbox 2 1 2 start 2",
                "event sandbox 1 2 8 stop 9",
                "event wsl2 5 1 2 start 5",
                "log qemu 3 2 8 snapshot 4",
            ];
            let case = i + 1;
            match case {
                1 => (),
                2 => rows.extend([
                    "event hyperv 1 1 11 snapshot 3",
                    "event hyperv 1 1 12 snapshot 0",
                    "event hyperv 1 1 13 snapshot 1",
                    "event hyperv 1 1 14 snapshot 5",
                    "event hyperv 1 1 15 snapshot 4",
                ]),
                3 => {
                    rows[0] = "event hyperv 1 1 7 resume 0";
                    rows[3] = "log vmware 1 1 7 snapshot 4";
                }
                4 => rows.swap(0, 3),
                5 => rows[0] = "log hyperv 1 1 7 start 0",
                6 => rows[0] = "event qemu 1 1 7 start 0",
                7 => rows[0] = "event hyperv 8 1 7 start 0",
                8 => rows[0] = "event hyperv 1 3 7 start 0",
                9 => rows[0] = "event hyperv 1 1 12 start 0",
                _ => unreachable!(),
            }
            let name = match case {
                1 => "current".into(),
                2 => "extended".into(),
                _ => format!("rotation-{case}"),
            };
            let mut report = compare(
                archive.clone(),
                segment(&name, "current", &rows),
                Source {
                    path: r"D:\virt-timeline.tsv".into(),
                    ..src(S)
                },
            )
            .unwrap();
            report.version = STORAGE_VERSION;
            assert_eq!(
                storage_page(&report, &report.summary()),
                *pin,
                "case {case}"
            );
        }
    }

    #[test]
    fn timeline_rotation() {
        let r = compare(src(A), src(B), src(S)).unwrap();
        assert_eq!(r.rows.len(), 6);
        assert_eq!(r.rows[0].rotation, "retained");
        assert_eq!(r.rows[3].rotation, "repeat");
        assert_eq!(r.rows[2].boundaries, "missing_stop");
        assert_eq!(r.rows[5].boundaries, "both_in_sample");
        assert_eq!(r.rows[4].utc, "1970-01-01T00:00:00.0000001Z");
        assert_eq!(
            r.rows
                .iter()
                .map(|r| r.clock_regression)
                .collect::<Vec<_>>(),
            [false, false, false, false, true, false]
        );
        assert!(r.summary().contains("went back by"));
    }
    #[test]
    fn timeline_pair_order_and_flags() {
        let mut archive = format!("{ARCHIVE}\tsynthetic\n");
        let mut current = format!("{CURRENT}\tsynthetic\n");
        for (i, (action, time)) in [("start", 1), ("start", 2), ("resume", 1), ("resume", 2)]
            .into_iter()
            .enumerate()
        {
            let key = format!("log\tqemu\t1\t{}\t7", i + 1);
            archive.push_str(&format!("{key}\tstart\t1\n"));
            current.insert_str(
                current.find('\n').unwrap() + 1,
                &format!("{key}\t{action}\t{time}\n"),
            );
        }
        let report = compare(src(&archive), src(&current), src(S)).unwrap();
        let data = serde_json::to_value(&report).unwrap();
        let pairs = data["rotation_pairs"].as_array().unwrap();
        assert_eq!(pairs.len(), 4);
        for (i, pair) in pairs.iter().enumerate() {
            assert_eq!(
                *pair,
                serde_json::json!({
                    "archive_line":i+2, "current_line":5-i,
                    "action_equal":i<2, "time_equal":i%2==0
                })
            );
            let a = &report.rows[i];
            let b = &report.rows[7 - i];
            assert_eq!(a.session, b.session);
            assert_eq!(
                (a.rotation, b.rotation),
                if i == 0 {
                    ("retained", "repeat")
                } else {
                    ("record_conflict", "record_conflict")
                }
            );
            assert_eq!(
                a.boundaries,
                if i == 0 {
                    "missing_stop"
                } else {
                    "record_conflict"
                }
            );
        }
        let summary = report.summary();
        assert!(summary.contains(
            "Rotation pairs · 4\nPair · archive 2 · current 5 · action matches · moment matches"
        ));
        assert!(
            summary.ends_with("Pair · archive 5 · current 2 · action different · moment different")
        );
    }

    #[test]
    fn timeline_pair_identity() {
        let single = format!("{ARCHIVE}\tsynthetic\nevent\thyperv\t1\t1\t7\tstart\t1\n");
        for key in [
            "log hyperv 1 1 7",
            "event qemu 1 1 7",
            "event hyperv 2 1 7",
            "event hyperv 1 2 7",
            "event hyperv 1 1 8",
        ] {
            let current = format!(
                "{CURRENT}\tsynthetic\n{}\tstart\t1\n",
                key.replace(' ', "\t")
            );
            let report = compare(src(&single), src(&current), src(S)).unwrap();
            assert!(report.rows.iter().all(|e| e.rotation == "single"));
            assert!(report.summary().ends_with("Rotation pairs · 0"));
            assert_eq!(
                serde_json::to_value(report).unwrap()["rotation_pairs"],
                serde_json::json!([])
            );
        }
        let log = B.replace("event", "log");
        let r = compare(src(A), src(&log), src(S)).unwrap();
        assert_eq!(r.rotation_pairs.len(), 1);
        assert_eq!(r.rotation_pairs[0].archive_line, 4);
        for (a, b) in [
            (format!("{A}{}\n", A.lines().nth(1).unwrap()), B.into()),
            (A.into(), format!("{B}{}\n", B.lines().nth(1).unwrap())),
        ] {
            assert!(compare(src(&a), src(&b), src(S)).is_err());
        }
    }

    #[test]
    fn timeline_pair_limits() {
        let mut a = format!("{ARCHIVE}\tsynthetic\n");
        for i in 1..=64 {
            a.push_str(&format!("event\thyperv\t1\t1\t{i}\tsnapshot\t{i}\n"));
        }
        let b = a.replace(ARCHIVE, CURRENT);
        let r = compare(src(&a), src(&b), src(S)).unwrap();
        assert_eq!(r.rows.len(), 128);
        assert_eq!(r.rotation_pairs.len(), 64);
        assert_eq!(r.rotation_pairs[63].current_line, 65);
        let overflow = "event\thyperv\t1\t1\t65\tsnapshot\t65\n";
        assert!(compare(src(&(a.clone() + overflow)), src(&b), src(S)).is_err());
        assert!(compare(src(&a), src(&(b + overflow)), src(S)).is_err());
    }

    #[test]
    fn timeline_clock_peaks() {
        let mut current = B.to_string();
        for (id, offset) in [(11, 3), (12, 0), (13, 1), (14, 5), (15, 4)] {
            current.push_str(&format!(
                "event\thyperv\t1\t1\t{id}\tsnapshot\t11644473600000000{offset}\n"
            ));
        }
        let report = compare(src(A), src(&current), src(S)).unwrap();
        let rows = serde_json::to_value(&report).unwrap();
        for (i, row) in rows["rows"].as_array().unwrap().iter().enumerate() {
            let expected = match i {
                4 => Some(("archive", 3, "1")),
                7 => Some(("current", 4, "3")),
                8 => Some(("current", 4, "2")),
                10 => Some(("current", 8, "1")),
                _ => None,
            };
            assert_eq!(row["clock_regression"], expected.is_some());
            assert!(row.get("ticks").is_none());
            let witness = row.get("clock_witness").unwrap();
            if let Some((segment, line, delta)) = expected {
                assert_eq!(
                    *witness,
                    serde_json::json!({"segment":segment,"line":line,"ticks_100ns":delta})
                );
                assert!(
                    report
                        .summary()
                        .contains(&format!("by {delta} × 100 ns relative to {segment} {line}"))
                );
            } else {
                assert!(witness.is_null());
            }
        }
        assert_eq!(report.summary().matches("went back by").count(), 4);
    }

    #[test]
    fn timeline_clock_isolation() {
        for other in [
            "log\thyperv\t1\t1",
            "event\tsandbox\t1\t1",
            "event\thyperv\t2\t1",
            "event\thyperv\t1\t2",
        ] {
            let current = format!("{CURRENT}\tsynthetic\n{other}\t9\tstop\t1\n");
            let r = compare(src(A), src(&current), src(S)).unwrap();
            // The archive also contains a log row with a different peak.
            let w = &r.rows.last().unwrap().clock_witness;
            if other.starts_with("log") {
                assert_eq!(w.as_ref().unwrap().line, 4);
                assert_eq!(w.as_ref().unwrap().ticks_100ns, "116444735999999999");
            } else {
                assert!(w.is_none());
            }
        }
    }

    #[test]
    fn timeline_clock_conflict() {
        let current = format!("{CURRENT}\tsynthetic\nevent\thyperv\t1\t1\t8\tstop\t1\n");
        let r = compare(src(A), src(&current), src(S)).unwrap();
        let row = r.rows.last().unwrap();
        assert_eq!(row.boundaries, "record_conflict");
        assert_eq!(row.rotation, "record_conflict");
        let w = row.clock_witness.as_ref().unwrap();
        assert_eq!((w.segment, w.line), ("archive", 3));
        assert_eq!(w.ticks_100ns, "116444736000000001");
    }

    #[test]
    fn timeline_conflicts() {
        for changed in [
            B.replace("start", "stop"),
            B.replace("0000000\n", "0000001\n"),
        ] {
            let r = compare(src(A), src(&changed), src(S)).unwrap();
            assert_eq!(r.rows[0].rotation, "record_conflict");
            assert_eq!(r.rows[3].rotation, "record_conflict");
            assert_eq!(r.rows[5].boundaries, "record_conflict");
        }
        let r = compare(src(A), src(&B.replace("resume", "start")), src(S)).unwrap();
        assert_eq!(r.rows[0].boundaries, "multiple_boundaries");
        for changed in [
            B.replace("hyperv", "sandbox"),
            B.replace("\t1\t1\t", "\t2\t1\t"),
            B.replace("\t1\t1\t", "\t1\t2\t"),
        ] {
            let r = compare(src(A), src(&changed), src(S)).unwrap();
            assert_eq!(r.rows[0].boundaries, "missing_stop");
            assert_eq!(r.rows[3].rotation, "single");
        }
    }
    #[test]
    fn timeline_rejections() {
        for bad in [
            B.replace("event", "other"),
            B.replace("stop", "close"),
            B.replace("hyperv", "wsl1"),
            B.replace("resume", "resume\tCANARY_VIRT10"),
            B.replace("116444736000000001", "18446744073709551615"),
            B.replace("116444736000000001", "0"),
            B.replace("\t9\t", "\t7\t"),
            B.replace("\t9\t", "\t09\t"),
            B.replace("synthetic", "live"),
        ] {
            assert!(compare(src(A), src(&bad), src(S)).is_err());
        }
        assert!(compare(src(B), src(A), src(S)).is_err());
        assert!(compare(src(A), src(B), src(&S.replace("hyperv\n", ""))).is_err());
    }
    #[test]
    fn timeline_integrity() {
        lab::integrity("virt-timeline", [A, B, S], "missing_stop")
    }
}
