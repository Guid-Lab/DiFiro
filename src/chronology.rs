//! TIME. Read only anchored DiFiro byte packages. One declared observation per
//! JSON line. No search for paths or timestamps in arbitrary evidence.
use crate::batch::chain::{self, Action, Handover};
use crate::{Error, Result, VERSION, ensure, hash, storage};
use serde::{Deserialize, Serialize};
use std::{fmt::Write, path::Path};

const MAX_BYTES: usize = 1024 * 1024;
const MAX_ROWS: usize = 256;

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    pub(crate) state: &'static str,
    handover: Option<Handover>,
    packages: Vec<Package>,
    view: View,
    events: Vec<Event>,
    gaps: usize,
    without_zone: usize,
}

#[derive(Debug, Serialize)]
struct Package {
    manifest_sha256: String,
    case_id: String,
    host: String,
    session: String,
    source_id: String,
    source_name: String,
    source_sha256: String,
    bytes: usize,
}

#[derive(Debug, Serialize, PartialEq)]
struct Link {
    manifest_sha256: String,
    source_id: String,
    offset: usize,
    length: usize,
    sha256: String,
}
impl Package {
    fn link(&self, data: &[u8], offset: usize, length: usize) -> Result<Link> {
        let slice = offset
            .checked_add(length)
            .and_then(|end| data.get(offset..end))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::Invalid("Empty range or position outside the copy".into()))?;
        Ok(Link {
            manifest_sha256: self.manifest_sha256.clone(),
            source_id: self.source_id.clone(),
            offset,
            length,
            sha256: hash(slice),
        })
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Role {
    Event,
    Observed,
    Written,
    LoggingGap,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Unit {
    Filetime,
    UnixSeconds,
    Millis2001,
    LocalTicks,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Record {
    stream: String,
    id: String,
    role: Role,
    unit: Unit,
    // Preserve all digits across JSON consumers. end is inclusive in source units.
    start: String,
    end: String,
}
#[derive(Debug, Serialize)]
struct Event {
    record: Record,
    resolution_100ns: u64,
    earliest_utc: Option<String>,
    latest_utc: Option<String>,
    relation_to_previous: &'static str,
    links: Vec<Link>,
    #[serde(skip)]
    bounds: Option<(u64, u64)>,
}

fn stamp(unit: Unit, s: &str) -> Result<(u64, u64)> {
    let (base, scale): (i128, i128) = match unit {
        Unit::Filetime | Unit::LocalTicks => (0, 1),
        Unit::UnixSeconds => (116444736000000000, 10000000),
        Unit::Millis2001 => (126227808000000000, 10000),
    };
    let n = s
        .parse::<i64>()
        .map_err(|_| Error::Invalid("Invalid time format".into()))?;
    ensure(n.to_string() == s, "Ambiguous time format")?;
    let ticks = u64::try_from(base + i128::from(n) * scale)
        .map_err(|_| Error::Invalid("Time out of range".into()))?;
    Ok((ticks, scale as u64))
}

#[derive(Debug, Default, Serialize)]
struct View {
    filter: String,
    total: usize,
    visible: usize,
}

fn identifier(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}

#[derive(Debug, Default)]
pub(crate) struct Filter<'a> {
    text: &'a str,
    stream: Option<&'a str>,
    role: Option<Role>,
}

impl<'a> Filter<'a> {
    pub(crate) fn parse(text: &'a str) -> Option<Self> {
        let mut f = Self {
            text,
            ..Self::default()
        };
        for part in text.split(',') {
            match part.split_once('=')? {
                ("stream", id) if f.stream.is_none() && identifier(id) => f.stream = Some(id),
                ("role", value) if f.role.is_none() => {
                    f.role = Some(match value {
                        "event" => Role::Event,
                        "observed" => Role::Observed,
                        "written" => Role::Written,
                        "logging_gap" => Role::LoggingGap,
                        _ => return None,
                    });
                }
                _ => return None,
            }
        }
        Some(f)
    }
    fn matches(&self, record: &Record) -> bool {
        self.stream.is_none_or(|id| id == record.stream)
            && self.role.is_none_or(|role| role == record.role)
    }
}

impl Record {
    fn event(self, link: Link) -> Result<Event> {
        for id in [&self.id, &self.stream] {
            ensure(identifier(id), "Event and stream identifier required")?;
        }
        let (lo, res) = stamp(self.unit, &self.start)?;
        let (last, _) = stamp(self.unit, &self.end)?;
        ensure(lo <= last, "Reversed interval")?;
        let hi = last
            .checked_add(res - 1)
            .ok_or_else(|| Error::Invalid("Time overflow".into()))?;
        let (a, b) = (crate::clock::utc(lo)?, crate::clock::utc(hi)?);
        let known = self.unit != Unit::LocalTicks;
        Ok(Event {
            record: self,
            resolution_100ns: res,
            earliest_utc: known.then_some(a),
            latest_utc: known.then_some(b),
            relation_to_previous: "unknown",
            links: vec![link],
            bounds: known.then_some((lo, hi)),
        })
    }
}
fn relation(prev: &Event, next: &Event) -> &'static str {
    if prev.record.role != next.record.role || prev.record.role == Role::LoggingGap {
        return "unknown";
    }
    match (prev.bounds, next.bounds) {
        (Some((_, end)), Some((start, _))) if end < start => "after",
        (Some((start, _)), Some((_, end))) if end < start => "before",
        (Some(_), Some(_)) => "overlap",
        _ => "unknown",
    }
}

impl Report {
    fn new() -> Self {
        Self {
            schema: "difiro.chronology/2",
            version: VERSION,
            state: "source_unconfirmed",
            handover: None,
            packages: vec![],
            view: View::default(),
            events: vec![],
            gaps: 0,
            without_zone: 0,
        }
    }
    fn append(&mut self, p: Package, data: &[u8]) -> Result<()> {
        ensure(
            !data.is_empty()
                && data.len() <= MAX_BYTES
                && p.bytes == data.len()
                && hash(data) == p.source_sha256,
            "Source size or SHA-256 does not match",
        )?;
        if let Some(first) = self.packages.first() {
            ensure(
                first.case_id == p.case_id
                    && first.host == p.host
                    && first.manifest_sha256 != p.manifest_sha256,
                "Different case, computer or repeated package",
            )?;
        }
        let mut offset = 0;
        for (i, line) in data.split_inclusive(|&c| c == b'\n').enumerate() {
            ensure(i < MAX_ROWS, "More than 256 records per package")?;
            let raw = line.strip_suffix(b"\n").unwrap_or(line);
            let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
            let link = p.link(data, offset, raw.len())?;
            let record: Record = serde_json::from_slice(raw)?;
            offset += line.len();
            // Pair identical records one-to-one across different packages only.
            if let Some(prior) = self.events.iter_mut().find(|e| {
                e.record == record
                    && e.links.len() == 1
                    && e.links[0].manifest_sha256 != link.manifest_sha256
                    && e.links[0].sha256 == link.sha256
            }) {
                prior.links.push(link);
                continue;
            }
            let event = record.event(link)?;
            self.gaps += usize::from(event.record.role == Role::LoggingGap);
            self.without_zone += usize::from(event.bounds.is_none());
            self.events.push(event);
        }
        self.packages.push(p);
        Ok(())
    }
    // Only project after pairing records and auditing the entire handover.
    // Warning counts and package inventory always describe the full input.
    pub(crate) fn into_view(mut self, filter: Filter<'_>) -> Self {
        let total = self.events.len();
        self.events.retain(|e| filter.matches(&e.record));
        self.view = View {
            filter: filter.text.to_owned(),
            total,
            visible: self.events.len(),
        };
        let mut previous = None;
        for current in &mut self.events {
            current.relation_to_previous = previous.map_or("unknown", |p| relation(p, current));
            previous = Some(&*current);
        }
        self
    }
    pub(crate) fn attach(
        &mut self,
        session: &str,
        index: &str,
        entry: &str,
        issue: &str,
        response: Option<&str>,
    ) -> Result<()> {
        let response = response.map(str::to_ascii_lowercase);
        let audit = chain::run(
            Path::new(session),
            &index.to_ascii_lowercase(),
            Path::new(entry),
            Action::Audit(&issue.to_ascii_lowercase(), response.as_deref()),
        )?;
        let mut handover = audit.handover();
        for p in &self.packages {
            let item = handover
                .items
                .iter_mut()
                .find(|i| i.source_id == p.source_id)
                .ok_or_else(|| {
                    Error::Invalid("Source from outside the handed-over session".into())
                })?;
            ensure(
                !item.in_timeline
                    && item.manifest_sha256.as_ref() == Some(&p.manifest_sha256)
                    && item.source_sha256.as_ref() == Some(&p.source_sha256),
                "The package does not match the item in the handover index",
            )?;
            item.in_timeline = true;
        }
        self.handover = Some(handover);
        Ok(())
    }
    pub(crate) fn report(
        &self,
        inputs: &[(&str, &str)],
        path: &Path,
        anchor: Option<&str>,
    ) -> Result<(String, String)> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let target = storage::canonical(parent)?;
        #[cfg(windows)]
        let location = storage::Tree::parent(path)?;
        #[cfg(windows)]
        let mut guards = Vec::new();
        for &(dir, _) in inputs {
            let root = Path::new(dir);
            ensure(
                !target.starts_with(storage::canonical(root)?),
                "Save the report outside the evidence packages",
            )?;
            #[cfg(windows)]
            {
                let held = storage::Tree::hold(root)?;
                location.require_outside(&held)?;
                guards.push(held);
            }
        }
        let hashes = crate::report::derived(
            self,
            "Combined timeline",
            self.state,
            &self.summary(),
            path,
            anchor,
        )?;
        #[cfg(windows)]
        {
            location.check()?;
            for held in guards {
                held.check()?;
            }
        }
        Ok(hashes)
    }
    pub fn summary(&self) -> String {
        let filter = if self.view.filter.is_empty() {
            "none"
        } else {
            &self.view.filter
        };
        let mut s = format!(
            "Filter · {filter}\nVisible entries · {} of {} after merging repeats.\nAll material · logging gaps · {}. No time zone · {}.\nRead order. Matching bytes do not confirm the content.\nA logging break does not rule out activity.\n",
            self.view.visible, self.view.total, self.gaps, self.without_zone
        );
        if let Some(h) = &self.handover {
            let _ = writeln!(s, "{}", h.description);
            for item in &h.items {
                let mode = if item.in_timeline {
                    "in timeline"
                } else {
                    "outside timeline"
                };
                let _ = writeln!(s, "{} / {} · {mode}", item.folder, item.source_id);
            }
        } else {
            s.push_str("No handover entry specified. History not determined.\n");
        }
        for p in &self.packages {
            let _ = writeln!(
                s,
                "{} / {} / {} · {} · {} · {} B\nManifest {}\nSource SHA-256 {}",
                p.case_id,
                p.host,
                p.session,
                p.source_id,
                p.source_name,
                p.bytes,
                p.manifest_sha256,
                p.source_sha256
            );
        }
        for e in &self.events {
            let r = &e.record;
            let role = match r.role {
                Role::Event => "event",
                Role::Observed => "observation",
                Role::Written => "write",
                Role::LoggingGap => "logging gap",
            };
            let rel = match e.relation_to_previous {
                "after" => "later",
                "before" => "earlier",
                "overlap" => "intervals overlap",
                _ => "order not determined",
            };
            let _ = writeln!(
                s,
                "\n{} / {} · {role} · {:?} {} to {} · resolution {} × 100 ns",
                r.stream, r.id, r.unit, r.start, r.end, e.resolution_100ns
            );
            match (&e.earliest_utc, &e.latest_utc) {
                (Some(a), Some(b)) => {
                    let _ = writeln!(
                        s,
                        "{a} to {b} · relative to the previous visible entry · {rel}"
                    );
                }
                _ => s.push_str("No time zone. No UTC comparison.\n"),
            }
            for l in &e.links {
                let _ = writeln!(
                    s,
                    "{} · source.bin from {} B, length {} B · SHA-256 {}\nManifest {}",
                    l.source_id, l.offset, l.length, l.sha256, l.manifest_sha256
                );
            }
        }
        s
    }
}

pub(crate) fn inspect(inputs: &[(&str, &str)]) -> Result<Report> {
    ensure(
        (1..=2).contains(&inputs.len()),
        "Specify one or two packages",
    )?;
    let mut report = Report::new();
    for &(path, anchor) in inputs {
        let dir = Path::new(path);
        let payload = dir.join("source.bin");
        ensure(
            storage::metadata(&payload)?.len() <= MAX_BYTES as u64,
            "The copy exceeds 1 MiB",
        )?;
        let out = crate::verify(dir, &anchor.to_ascii_lowercase())?;
        ensure(out.plan.bytes_only(), "A file-bytes-v1 package is required")?;
        let plan = out.plan;
        let package = Package {
            manifest_sha256: out.manifest_sha256,
            case_id: plan.case_id,
            host: plan.host,
            session: plan.session,
            source_id: plan.source_id,
            source_name: plan.source_name,
            source_sha256: out.manifest.stream_sha256,
            bytes: plan.size,
        };
        report.append(package, &storage::read(&payload, MAX_BYTES)?)?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    const SAMPLE: &str =
        r#"{"stream":"log","id":"42","role":"event","unit":"unix_seconds","start":"0","end":"0"}"#;
    fn package(name: &str, data: &[u8]) -> Package {
        Package {
            manifest_sha256: hash(name.as_bytes()),
            case_id: "case".into(),
            host: "lab".into(),
            session: "s".into(),
            source_id: name.into(),
            source_name: "x".into(),
            source_sha256: hash(data),
            bytes: data.len(),
        }
    }
    fn observation(unit: Unit, a: i64, b: i64, role: Role) -> Result<Event> {
        let mut r: Record = serde_json::from_str(SAMPLE)?;
        r.unit = unit;
        r.role = role;
        r.start = a.to_string();
        r.end = b.to_string();
        r.event(package("a", b"X").link(b"X", 0, 1)?)
    }
    #[test]
    fn ranges_and_substitutions() {
        let data = format!("{SAMPLE}\r\n{SAMPLE}\n");
        let raw = data.as_bytes();
        let p = package("a", raw);
        for (pos, len) in [(0, 0), (raw.len(), 1), (usize::MAX, 2), (1, usize::MAX)] {
            assert!(p.link(raw, pos, len).is_err());
        }
        let mut r = Report::new();
        assert!(r.append(package("a", raw), &vec![0; raw.len()]).is_err());
        r.append(p, raw).unwrap();
        let l = &r.events[1].links[0];
        assert_eq!(
            (l.offset, l.length, l.sha256.clone()),
            (SAMPLE.len() + 2, SAMPLE.len(), hash(SAMPLE.as_bytes()))
        );
        let mut foreign = package("b", raw);
        foreign.host = "other".into();
        assert!(r.append(foreign, raw).is_err());
        assert!(r.append(package("a", raw), raw).is_err());
        for bad in [
            "".into(),
            "\n".into(),
            SAMPLE.replace("42", "<bad>"),
            SAMPLE.replace("{", r#"{"id":"other","#),
            format!("{SAMPLE}\n").repeat(MAX_ROWS + 1),
        ] {
            assert!(
                Report::new()
                    .append(package("b", bad.as_bytes()), bad.as_bytes())
                    .is_err()
            );
        }
    }
    #[test]
    fn epochs_and_missing_zone() {
        use Unit::*;
        for (unit, n, res) in [
            (Filetime, 116444736000000000, 1),
            (UnixSeconds, 0, 10000000),
            (Millis2001, -978307200000, 10000),
        ] {
            let e = observation(unit, n, n, Role::Event).unwrap();
            assert_eq!(
                e.earliest_utc.as_deref(),
                Some("1970-01-01T00:00:00.0000000Z")
            );
            assert_eq!(e.resolution_100ns, res);
        }
        let local = observation(LocalTicks, 1, 1, Role::Observed).unwrap();
        assert!(local.earliest_utc.is_none() && local.latest_utc.is_none());
        for n in [i64::MAX, i64::MIN] {
            assert!(observation(UnixSeconds, n, n, Role::Event).is_err());
        }
        assert!(stamp(Filetime, "+1").is_err());
    }
    #[test]
    fn closed_intervals() {
        let e = |a, b| observation(Unit::UnixSeconds, a, b, Role::Event).unwrap();
        assert_eq!(relation(&e(0, 1), &e(1, 2)), "overlap");
        assert_eq!(relation(&e(0, 0), &e(1, 1)), "after");
        assert_eq!(relation(&e(1, 1), &e(0, 0)), "before");
        assert_eq!(
            relation(
                &e(1, 1),
                &observation(Unit::Filetime, 0, 1, Role::Written).unwrap()
            ),
            "unknown"
        );
        assert!(observation(Unit::Filetime, 1, 0, Role::Event).is_err());
        assert_eq!(e(0, 0).latest_utc.unwrap(), "1970-01-01T00:00:00.9999999Z");
    }
    #[test]
    fn one_to_one_duplicates() {
        let mut r = Report::new();
        let a = format!("{SAMPLE}\n{SAMPLE}");
        let b = format!("{a}\n{SAMPLE}\n{}", SAMPLE.replace("event", "written"));
        for (id, rows) in [("a", a), ("b", b)] {
            r.append(package(id, rows.as_bytes()), rows.as_bytes())
                .unwrap();
        }
        assert_eq!(
            r.events.iter().map(|e| e.links.len()).collect::<Vec<_>>(),
            [2, 2, 1, 1]
        );
        assert_ne!(
            r.events[0].links[0].manifest_sha256,
            r.events[0].links[1].manifest_sha256
        );
    }
    #[test]
    fn gap_is_not_inactivity() {
        let s = format!(
            "{SAMPLE}\n{}\n{SAMPLE}",
            SAMPLE
                .replace("event", "logging_gap")
                .replace(r#""end":"0""#, r#""end":"5""#)
        );
        let mut r = Report::new();
        r.append(package("a", s.as_bytes()), s.as_bytes()).unwrap();
        assert_eq!(r.gaps, 1);
        let r = r.into_view(Filter::default());
        assert!(r.events.iter().all(|e| e.relation_to_previous == "unknown"));
        assert_eq!((r.view.total, r.view.visible), (3, 3));
        assert!(r.summary().contains("does not rule out activity"));
    }
    #[test]
    fn rep04_projection() {
        let local = SAMPLE
            .replace("unix_seconds", "local_ticks")
            .replace("event", "observed");
        let gap = SAMPLE.replace("event", "logging_gap");
        let lower = SAMPLE.replace("log", "Log");
        let last = SAMPLE.replace("\"0\"", "\"8\"");
        let rows = format!("{local}\r\n{SAMPLE}\r\n{gap}\r\n{lower}\r\n{last}");
        let mut r = Report::new();
        for name in ["a", "b"] {
            r.append(package(name, rows.as_bytes()), rows.as_bytes())
                .unwrap();
        }
        let r = r.into_view(Filter::parse("role=event,stream=log").unwrap());
        assert_eq!(
            (r.view.total, r.view.visible, r.gaps, r.without_zone),
            (5, 2, 1, 1)
        );
        assert_eq!(r.events[0].relation_to_previous, "unknown");
        assert_eq!(r.events[1].relation_to_previous, "after");
        assert_eq!(r.events[0].links[1].offset, local.len() + 2);
        assert!(r.events.iter().all(|e| e.links.len() == 2));
        let page = r.summary();
        assert!(page.contains("role=event,stream=log") && page.contains("2 of 5"));
        assert!(!page.contains("Log / 42"));
    }
    #[test]
    fn rep04_invalid_filter() {
        for text in [
            "",
            "stream=",
            "role=",
            "role=Event",
            "ROLE=event",
            "role=event,",
            ",role=event",
            "role=event,role=event",
            "stream=a,stream=b",
            "role=a=b",
            "stream=*",
            "id=x",
            "stream=x\n",
            "stream=a, role=event",
            "stream=<b>",
            &format!("stream={}", "A".repeat(65)),
        ] {
            let args = [
                "timeline".into(),
                "missing".into(),
                "0".repeat(64),
                "--filter".into(),
                text.into(),
            ];
            assert_eq!(crate::interface::chronology(&args).code, 64, "{text:?}");
        }
        for role in ["event", "observed", "written", "logging_gap"] {
            assert!(Filter::parse(&format!("role={role}")).is_some());
        }
    }
    #[test]
    fn replay_from_package() {
        let root = crate::evtx::sample::dir("time01-replay");
        let path = |s: &str| root.0.join(s);
        fs::write(path("source.jsonl"), SAMPLE).unwrap();
        fs::write(path("input.json"),serde_json::json!({"case_id":"TIME-01","session":"test","operator":"labtest","authority":"synthetic","host":"lab","source_id":"time","source_name":"source.jsonl","profile":"file-bytes-v1","size":SAMPLE.len()}).to_string()).unwrap();
        let out =
            crate::capture(&path("source.jsonl"), &path("input.json"), &path("package")).unwrap();
        let run = crate::interface::chronology;
        let mut a = vec![
            "timeline".into(),
            path("package").display().to_string(),
            out.manifest_sha256,
            "--html".into(),
            path("test.html").display().to_string(),
        ];
        let mut inside = a.clone();
        inside[4] = path("package/test.html").display().to_string();
        assert_eq!(run(&inside).status, "report_error");
        assert!(!path("package/test.html").exists());
        let r = run(&a);
        assert_eq!(r.code, 6, "{:?}", r.error);
        assert_eq!(
            r.report_manifest_sha256.unwrap(),
            hash(&serde_json::to_vec(&r.result.unwrap()).unwrap())
        );
        assert_eq!(run(&a).code, 4);
        a[3] = "--check".into();
        a.push(r.report_sha256.unwrap());
        assert_eq!(run(&a).code, 6);
        let mut same_hits = a.clone();
        same_hits.splice(3..3, ["--filter".into(), "role=event".into()]);
        assert_eq!(run(&same_hits).status, "report_error");
        let mut hidden = a[..3].to_vec();
        hidden.extend([
            "--filter".into(),
            "stream=Log".into(),
            "--html".into(),
            path("empty.html").display().to_string(),
        ]);
        let empty = run(&hidden);
        assert_eq!(empty.code, 6);
        let model = empty.result.unwrap();
        assert_eq!((model.view.total, model.view.visible), (1, 0));
        assert!(model.events.is_empty());
        hidden[5] = "--check".into();
        hidden.push(empty.report_sha256.unwrap());
        assert_eq!(run(&hidden).code, 6);
        hidden[4] = "role=written".into();
        assert_eq!(run(&hidden).status, "report_error");
        fs::write(path("test.html"), b"fake").unwrap();
        assert_eq!(run(&a).status, "report_error");
        a.truncate(3);
        fs::write(path("package/source.bin"), SAMPLE.replace("42", "43")).unwrap();
        assert_eq!(run(&a).code, 4);
        hidden.truncate(5);
        assert_eq!(run(&hidden).status, "rejected");
        a[2] = "0".repeat(64);
        assert_eq!(run(&a).code, 4);
    }
    #[test]
    fn rep03_audited_issue_and_substitution() {
        use serde_json::json;
        let root = crate::evtx::sample::dir("rep03");
        let p = |name: &str| root.0.join(name);
        let source = p("input");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("a.jsonl"), SAMPLE).unwrap();
        let plan = json!({"case_id":"case","session":"test","operator":"labtest","authority":"synthetic","host":"lab","source_id":"time","source_name":"a.jsonl","profile":"file-bytes-v1","size":SAMPLE.len()});
        fs::write(
            p("batch.json"),
            json!({"schema":"difiro.batch/1","plans":[plan.clone()]}).to_string(),
        )
        .unwrap();
        let dir = p("session");
        crate::batch::collect(&source, &p("batch.json"), &dir).unwrap();
        let index = hash(&fs::read(dir.join("index.json")).unwrap());
        let now = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        };
        fs::write(p("issue.json"),json!({"case_id":"case","session":"test","from":"labtest","to":"B","index_sha256":index,"purpose":"inspect","location":"lab","medium":"disk","occurred_unix_s":now()}).to_string()).unwrap();
        let entry = p("issue.chain.json");
        let issued = chain::run(&dir, &index, &entry, Action::Issue(&p("issue.json"))).unwrap();
        let package = dir.join("item-0001");
        let manifest = hash(&fs::read(package.join("manifest.json")).unwrap());
        let run = crate::interface::chronology;
        let mut args = vec![
            "timeline".into(),
            package.display().to_string(),
            manifest,
            "--chain".into(),
            dir.display().to_string(),
            index.clone(),
            entry.display().to_string(),
            issued.record_sha256.clone(),
        ];
        let r = run(&args);
        assert_eq!(r.code, 6, "{:?}", r.error);
        let result = r.result.unwrap();
        assert!(result.handover.unwrap().items[0].in_timeline);
        let mut forged = args.clone();
        forged[5] = "0".repeat(64);
        assert_eq!(run(&forged).code, 4);
        forged = args.clone();
        forged.extend(["--html".into(), dir.join("test.html").display().to_string()]);
        assert_eq!(run(&forged).status, "report_error");
        assert!(!dir.join("test.html").exists());
        fs::write(p("other.json"), plan.to_string()).unwrap();
        fs::write(p("a.jsonl"), SAMPLE.replace("42", "43")).unwrap();
        let foreign = crate::capture(&p("a.jsonl"), &p("other.json"), &p("other")).unwrap();
        forged = args.clone();
        forged[1] = p("other").display().to_string();
        forged[2] = foreign.manifest_sha256;
        assert_eq!(run(&forged).code, 4);
        fs::write(p("answer.json"),json!({"issue_sha256":issued.record_sha256,"recipient":"B","decision":"refuse","reason":"test","occurred_unix_s":now()}).to_string()).unwrap();
        chain::run(
            &dir,
            &index,
            &entry,
            Action::Respond(&issued.record_sha256, &p("answer.json")),
        )
        .unwrap();
        assert_eq!(run(&args).code, 4);
        let slot = p(&format!("{}.decision.json", issued.record_sha256));
        args.extend(["--response".into(), hash(&fs::read(&slot).unwrap())]);
        let result = run(&args).result.unwrap();
        assert!(result.summary().contains("receipt refused"));
        args.extend(["--filter".into(), "role=written".into()]);
        let empty = run(&args).result.unwrap();
        assert_eq!((empty.view.total, empty.view.visible), (1, 0));
        assert!(empty.handover.unwrap().items[0].in_timeline);
        fs::write(slot, b"{}").unwrap();
        assert_eq!(run(&args).code, 4);
    }
}
