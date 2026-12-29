//! DI-006bn. DFRN0010. Services that start with Windows, borrowed from the SVC section inside
//! the frame. This view parses only its own header. Records belong to service_list::live.
//! A start type is a setting. It is not evidence that the service ever ran.
use super::*;
use crate::service_list::{
    live::{self, Service},
    startup::Mode,
};

pub const SERVICES: &str = "run-services-lab-v1";
const START: usize = 40;
const NAME_PREVIEW: usize = 64;
const TEXT_PREVIEW: usize = 64;
/// The manifest limit is 16 KiB. Rows beyond the budget stay in source.bin.
const PREVIEW_BYTES: usize = 11 << 10;
const MAX_PREVIEW: usize = 24;
pub(super) const LOCATION: &str = "DFRN0010 · source.bin · FILETIME at 8 and 16, OpenSCManagerW result +24, enumeration end +28, SVC section bytes +32, elevation +36, SVC section from 40. Entry bytes are counted from the start of source.bin.";
pub(crate) struct Services;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Survey {
    #[serde(deserialize_with = "object")]
    interval: crate::clock::Interval,
    /// Rights of the probe. Without access the SCM leaves a service out and reports no error.
    view: String,
    open_code: u32,
    end_code: u32,
    #[serde(deserialize_with = "object")]
    source: Source,
    services: usize,
    starting: usize,
    automatic: usize,
    delayed: usize,
    delay_unknown: usize,
    manual: usize,
    disabled: usize,
    unread: usize,
    starting_running: usize,
    omitted: usize,
    outside_windows: usize,
    gaps: usize,
    shown: Vec<Row>,
}
/// The SVC section this view is made from. The whole list stays there.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    format: String,
    offset: usize,
    size: usize,
    sha256: String,
}
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Row(#[serde(deserialize_with = "object")] Link);
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Link {
    /// Link to the SVC record: position in source.bin and SHA-256 of the whole record.
    offset: usize,
    record_sha256: String,
    name: String,
    marked: bool,
    shortened: bool,
    startup: String,
    service_type: String,
    state: String,
    pid: u32,
    program: String,
    omitted: bool,
    gap: bool,
}
pub(super) fn read<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Box<Survey>>, D::Error> {
    object(d).map(Some)
}

fn program_text(l: &Link) -> &str {
    if l.program.is_empty() {
        "—"
    } else {
        &l.program
    }
}
impl Survey {
    pub(super) fn heading(&self) -> String {
        format!(
            "Startup services · {} of {} Win32 services · view {}. Synthetic sample. Startup type is not proof of execution. Automatic {} · delayed {} · delay unknown {}. Other, manual {} · disabled {} · configuration not read {}. Startup services running at the time of the read {} · with a program outside the Windows folder {}. Arguments omitted in services · {}. Gaps · {}. Preview {} of {}, the rest in source.bin.",
            self.starting,
            self.services,
            self.view,
            self.automatic,
            self.delayed,
            self.delay_unknown,
            self.manual,
            self.disabled,
            self.unread,
            self.starting_running,
            self.outside_windows,
            self.omitted,
            self.gaps,
            self.shown.len(),
            self.starting + self.unread
        )
    }
    pub(super) fn summary(&self) -> String {
        let s = &self.source;
        let mut out = format!(
            "\nSource · SVC section {} · byte {} · {} B · SHA-256 {} · open {} · end 0x{:08X}",
            s.format, s.offset, s.size, s.sha256, self.open_code, self.end_code
        );
        for Row(l) in &self.shown {
            out.push_str(&format!(
                "\n{} · {} · {} · {} · PID {} · program {}{}{} · SVC record byte {}",
                l.name,
                l.startup,
                l.service_type,
                l.state,
                l.pid,
                program_text(l),
                if l.omitted {
                    " · arguments omitted"
                } else {
                    ""
                },
                if l.gap { " · gap" } else { "" },
                l.offset
            ));
        }
        out
    }
    pub(super) fn html(&self) -> String {
        use crate::report::escape;
        let mut out = String::from(
            "<table><thead><tr><th>SVC record, byte</th><th>Service</th><th>Startup</th><th>Type</th><th>State at time of read</th><th>PID</th><th>Program</th><th>Arguments</th><th>Gap</th><th>SVC record SHA-256</th></tr></thead><tbody>",
        );
        for Row(l) in &self.shown {
            out.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                l.offset,
                escape(&l.name),
                escape(&l.startup),
                escape(&l.service_type),
                escape(&l.state),
                l.pid,
                escape(program_text(l)),
                if l.omitted { "omitted" } else { "none" },
                if l.gap { "yes" } else { "no" },
                escape(&l.record_sha256)
            ));
        }
        out.push_str("</tbody></table><p>");
        out.push_str(live::LOCATION);
        out.push_str("</p>");
        out
    }
}

impl Module for Services {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: SERVICES,
            name: "Windows Autostart · startup services linked with the SVC list in the lab",
            format: "DFRN0010",
            structure: "run_list_v10",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }
    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name)
                && (START..=wide::MAX_FRAME).contains(&p.size),
            "Invalid startup service read plan",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.ok_or_else(|| Error::Invalid("Startup service read missing".into()))?;
        ensure(
            raw.len() == p.size,
            "Startup service read size does not match the plan",
        )?;
        parse(raw).map(Inspection::Run)
    }
}

/// A text check for the order of rows, not a verdict. No path is opened or resolved.
pub(super) fn in_windows(program: &[u16]) -> bool {
    let text: String = wide::pieces(program).into_iter().map(|p| p.0).collect();
    let text = text.to_uppercase().replace('/', "\\");
    if text.contains("\\..") {
        return false;
    }
    let text = text.strip_prefix(r"\??\").unwrap_or(&text);
    let drive = text.split_once(':').is_some_and(|(drive, rest)| {
        drive.len() == 1
            && drive.as_bytes()[0].is_ascii_alphabetic()
            && rest.starts_with(r"\WINDOWS\")
    });
    drive
        || [
            r"%SYSTEMROOT%\",
            r"%WINDIR%\",
            r"\SYSTEMROOT\",
            r"SYSTEM32\",
        ]
        .iter()
        .any(|p| text.starts_with(p))
}

fn starts(s: &Service) -> bool {
    matches!(
        s.startup.mode(),
        Mode::Automatic | Mode::Delayed | Mode::AutoUnspecified
    )
}

fn link(s: &Service) -> Link {
    let name = wide::show(&wide::pieces(&s.name), NAME_PREVIEW);
    let program = wide::show(&wide::pieces(&s.program), TEXT_PREVIEW);
    Link {
        offset: s.offset,
        record_sha256: s.sha256.clone(),
        name: name.text,
        marked: name.marked || program.marked,
        shortened: name.shortened || program.shortened,
        startup: s.startup.label(),
        service_type: s.kind(),
        state: s.state().into(),
        pid: s.pid,
        program: program.text,
        omitted: s.omitted,
        gap: s.gap(),
    }
}

pub(super) fn parse(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        (START..=wide::MAX_FRAME).contains(&raw.len()) && raw.starts_with(b"DFRN0010"),
        "Invalid startup service frame",
    )?;
    let interval = crate::clock::interval(&raw[8..24], "win32_lab_unconfirmed")?;
    let word = |i: usize| wide::word(raw, i);
    let (open_code, end_code, size) = (word(24), word(28), word(32) as usize);
    let view = match word(36) {
        0 => "non-elevated account, some services may not be visible",
        1 => "elevated account",
        _ => {
            return Err(Error::Invalid(
                "Unknown privilege level of the service read".into(),
            ));
        }
    };
    ensure(
        size == raw.len() - START,
        "SVC section size does not match the frame",
    )?;
    let all = live::parse(&raw[START..], START)?;
    // A Windows station always has services. An empty finished list is not an answer.
    ensure(
        if open_code != 0 {
            end_code == 0 && all.is_empty()
        } else {
            end_code != 0 || !all.is_empty()
        },
        "Inconsistent startup service header",
    )?;
    let count = |f: fn(&Service) -> bool| all.iter().filter(|s| f(s)).count();
    let mode = |m: Mode| all.iter().filter(|s| s.startup.mode() == m).count();
    let outside = |s: &Service| starts(s) && !in_windows(&s.program);
    let mut survey = Survey {
        interval,
        view: view.into(),
        open_code,
        end_code,
        source: Source {
            format: live::FORMAT.into(),
            offset: START,
            size,
            sha256: crate::hash(&raw[START..]),
        },
        services: all.len(),
        starting: count(starts),
        automatic: mode(Mode::Automatic),
        delayed: mode(Mode::Delayed),
        delay_unknown: mode(Mode::AutoUnspecified),
        manual: mode(Mode::Manual),
        disabled: mode(Mode::Disabled),
        unread: mode(Mode::Unknown),
        starting_running: count(|s| starts(s) && s.running()),
        omitted: count(|s| s.omitted),
        outside_windows: all.iter().filter(|s| outside(s)).count(),
        gaps: count(Service::gap) + usize::from(open_code != 0) + usize::from(end_code != 0),
        shown: Vec::new(),
    };
    // Programs outside Windows first, then gaps, then the order of the section.
    let mut rows: Vec<&Service> = all
        .iter()
        .filter(|s| starts(s) || s.startup.mode() == Mode::Unknown)
        .collect();
    rows.sort_by_key(|s| (!outside(s), !s.gap()));
    let mut used = 0;
    for s in rows.into_iter().take(MAX_PREVIEW) {
        let row = Row(link(s));
        used += serde_json::to_vec(&row)?.len();
        if used > PREVIEW_BYTES {
            break;
        }
        survey.shown.push(row);
    }
    Ok(Snapshot {
        schema: "difiro.run_list/10".into(),
        source_kind: "synthetic_unconfirmed".into(),
        records: Vec::new(),
        machine: None,
        profiles: None,
        startup: None,
        tasks: None,
        services: Some(Box::new(survey)),
        shellex: None,
        publisher: None,
    })
}

/// SVC-09. The whole SCM read of one DFRN0010 frame, checked as in `parse`.
pub(crate) struct Scm {
    pub(crate) interval: crate::clock::Interval,
    pub(crate) elevated: bool,
    pub(crate) open_code: u32,
    pub(crate) end_code: u32,
    pub(crate) services: Vec<Service>,
}

/// SVC-09. Reads a DFRN0010 frame for a comparison with a registry copy. The frame passes
/// every check of the RUN-08 view first; nothing else is accepted.
pub(crate) fn scm(raw: &[u8]) -> Result<Scm> {
    let Some(s) = parse(raw)?.services else {
        return Err(Error::Invalid("Startup service read missing".into()));
    };
    Ok(Scm {
        interval: s.interval,
        elevated: wide::word(raw, 36) == 1,
        open_code: s.open_code,
        end_code: s.end_code,
        services: live::parse(&raw[START..], START)?,
    })
}

/// RUN-11. State and PID are left out, because they change without any change of the service.
pub(super) fn readout(raw: &[u8]) -> Result<compare::State> {
    let Some(s) = parse(raw)?.services else {
        return Err(Error::Invalid("Startup service read missing".into()));
    };
    let gap = match (s.open_code, s.end_code) {
        (0, 0) => None,
        (0, wide::LIMIT) => Some("DiFiro limit · gap".to_string()),
        (0, code) => Some(format!(
            "Service enumeration interrupted · code {code} · gap"
        )),
        (code, _) => Some(format!(
            "No access to the service manager · code {code} · gap"
        )),
    };
    let (mut services, mut instances) = (Vec::new(), Vec::new());
    for s in live::parse(&raw[START..], START)? {
        let label = s.startup.label();
        let unread = || compare::Value::Unread(label.clone());
        let read = s.startup.read();
        let kind = s.kind();
        let list = if s.instance() {
            &mut instances
        } else {
            &mut services
        };
        let fields = [
            (
                "Program",
                if read {
                    compare::Value::units(&s.program)
                } else {
                    unread()
                },
            ),
            (
                "Arguments",
                if read {
                    compare::Value::text(if s.omitted {
                        "present, content omitted"
                    } else {
                        "none"
                    })
                } else {
                    unread()
                },
            ),
            (
                "Startup",
                if s.startup.gap() {
                    unread()
                } else {
                    compare::Value::text(&label)
                },
            ),
            ("Type", compare::Value::text(&kind)),
        ];
        list.push(compare::Row {
            offset: s.offset,
            sha256: s.sha256,
            name: s.name,
            fields: fields
                .into_iter()
                .map(|(label, value)| compare::Field { label, value })
                .collect(),
            limited: s.omitted,
        });
    }
    let scope = |label: &str, rows| compare::Scope {
        label: label.into(),
        place: None,
        gap: gap.clone(),
        rows,
    };
    Ok(compare::State {
        interval: Some(s.interval),
        view: (wide::word(raw, 36) == 0)
            .then(|| "Read from a non-elevated account, some services may not be visible".into()),
        list_gap: None,
        scopes: vec![
            scope("Services", services),
            scope(
                "Per-user service instances (the name changes after each sign-in)",
                instances,
            ),
        ],
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[derive(Clone)]
    pub(crate) struct S {
        pub(crate) kind: u32,
        pub(crate) state: u32,
        pub(crate) pid: u32,
        /// Error and value of the start type, then of the delay flag.
        pub(crate) start: [u32; 4],
        pub(crate) cut: u32,
        pub(crate) name: String,
        pub(crate) program: String,
    }
    pub(crate) fn plain(name: &str, start: u32) -> S {
        S {
            kind: 0x10,
            state: 1,
            pid: 0,
            start: [0, start, 0, 0],
            cut: 0,
            name: name.into(),
            program: r"C:\Windows\System32\svchost.exe".into(),
        }
    }
    fn section(all: &[S]) -> Vec<u8> {
        let mut raw = live::FORMAT.as_bytes().to_vec();
        raw.extend((all.len() as u32).to_le_bytes());
        for s in all {
            let units = |t: &str| t.encode_utf16().count() as u32;
            let [a, b, c, d] = s.start;
            for v in [
                s.kind,
                s.state,
                s.pid,
                a,
                b,
                c,
                d,
                s.cut,
                units(&s.name),
                units(&s.program),
            ] {
                raw.extend(v.to_le_bytes());
            }
            for t in [&s.name, &s.program] {
                raw.extend(t.encode_utf16().flat_map(u16::to_le_bytes));
            }
        }
        raw
    }
    pub(crate) fn frame(codes: [u32; 2], all: &[S]) -> Vec<u8> {
        let section = section(all);
        let mut raw = b"DFRN0010".to_vec();
        raw.extend(130_000_000_000_000_000u64.to_le_bytes());
        raw.extend(130_000_000_000_010_000u64.to_le_bytes());
        for v in [codes[0], codes[1], section.len() as u32, 1] {
            raw.extend(v.to_le_bytes());
        }
        raw.extend(section);
        raw
    }
    fn lab() -> Vec<S> {
        let mut auto = plain("LabAuto", 2);
        (auto.kind, auto.state, auto.pid, auto.cut) = (0x20, 4, 77, 1);
        let mut late = plain("Łódź", 2);
        (late.start[3], late.program) = (1, r"C:\Program Files\Lab\atlas.exe".into());
        let mut half = plain("LabHalf", 2);
        half.start[2] = 5;
        let mut denied = plain("LabDenied", 0);
        (denied.start, denied.program) = ([5, 0, 5, 0], String::new());
        vec![
            auto,
            plain("LabManual", 3),
            late,
            plain("LabOff", 4),
            half,
            denied,
        ]
    }
    fn survey(raw: &[u8]) -> Box<Survey> {
        parse(raw).unwrap().services.unwrap()
    }

    #[test]
    fn compared_services_tell_disabled_from_unread() {
        use super::super::compare::tests::{compare, counts};
        let raw = |all: &[S]| frame([0, 0], all);
        let before = raw(&[plain("A", 2), plain("B", 2), plain("C", 3)]);
        let mut unread = plain("B", 0);
        (unread.start, unread.program) = ([5, 0, 5, 0], String::new());
        let c = compare(SERVICES, &before, &raw(&[plain("A", 4), unread]));
        assert_eq!(counts(&c), [1, 1, 0, 1, 0]);
        let text = c.summary();
        assert!(text.contains("A hidden entry looks the same here as a removed one"));
        assert!(text.contains("Changed · Services · A") && text.contains("disabled"));
        assert!(text.contains("Removed · Services · C"));
        assert!(text.contains("some data was not read"));
        let cut = frame([0, wide::LIMIT], &[plain("A", 2)]);
        assert_eq!(counts(&compare(SERVICES, &before, &cut)), [0, 0, 0, 2, 1]);
        let mut lower = raw(&[plain("A", 2)]);
        lower[36..40].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(counts(&compare(SERVICES, &before, &lower)), [0, 0, 0, 2, 1]);
    }

    #[test]
    fn rows_borrow_svc_records_and_link_to_them() {
        let raw = frame([0, 0], &lab());
        let snap = parse(&raw).unwrap();
        let s = snap.services.as_ref().unwrap();
        assert_eq!((s.services, s.starting, s.gaps), (6, 3, 2));
        assert_eq!((s.automatic, s.delayed, s.delay_unknown), (1, 1, 1));
        assert_eq!((s.manual, s.disabled, s.unread), (1, 1, 1));
        assert_eq!(
            (s.starting_running, s.omitted, s.outside_windows),
            (1, 1, 1)
        );
        assert_eq!(s.source.sha256, crate::hash(&raw[START..]));
        let names: Vec<&str> = s.shown.iter().map(|r| r.0.name.as_str()).collect();
        assert_eq!(names, ["Łódź", "LabHalf", "LabDenied", "LabAuto"]);
        assert_eq!(s.shown[0].0.startup, "automatic delayed");
        assert_eq!(s.shown[3].0.service_type, "shared process");
        // The link leads to exactly the record that SVC interpreted.
        let records = live::parse(&raw[START..], START).unwrap();
        for Row(l) in &s.shown {
            let i = records.iter().position(|r| r.offset == l.offset).unwrap();
            let end = records.get(i + 1).map_or(raw.len(), |r| r.offset);
            assert_eq!(l.record_sha256, crate::hash(&raw[l.offset..end]));
            assert_eq!(
                wide::pieces(&records[i].name)
                    .into_iter()
                    .map(|p| p.0)
                    .collect::<String>(),
                l.name
            );
        }
        let text = snap.summary();
        assert!(text.contains("Startup type is not proof of execution"));
        assert!(text.contains("SVC record byte"));
        assert!(snap.html().contains(&s.shown[0].0.record_sha256));
        let back: Snapshot = serde_json::from_slice(&serde_json::to_vec(&snap).unwrap()).unwrap();
        assert_eq!(back, snap);
    }

    #[test]
    fn rejects_truncation_and_trailing_data() {
        let raw = frame([0, 0], &lab());
        for end in 0..raw.len() {
            assert!(parse(&raw[..end]).is_err(), "{end}");
            if end >= START {
                // Also with a matching section size, so the SVC parser has to notice it.
                let mut cut = raw[..end].to_vec();
                cut[32..36].copy_from_slice(&((end - START) as u32).to_le_bytes());
                assert!(parse(&cut).is_err(), "{end}");
            }
        }
        let mut longer = raw;
        longer.push(0);
        assert!(parse(&longer).is_err());
        let size = (longer.len() - START) as u32;
        longer[32..36].copy_from_slice(&size.to_le_bytes());
        assert!(parse(&longer).is_err());
    }

    #[test]
    fn command_line_in_the_program_field_is_refused() {
        for bad in [r"C:\a.exe SEKRET", r#""C:\a.exe""#, "tool SEKRET"] {
            let mut s = plain("A", 2);
            s.program = bad.into();
            let e = parse(&frame([0, 0], &[s])).unwrap_err();
            assert!(!e.to_string().contains("SEKRET"));
        }
    }

    #[test]
    fn gaps_are_counted_and_contradictions_refused() {
        let one = |s: S| frame([0, 0], &[s]);
        // The PID contradicts the state: a gap, the record stays.
        for (state, pid, gaps) in [(1, 9, 1), (4, 0, 1), (4, 9, 0), (2, 0, 0), (5, 0, 0)] {
            let mut s = plain("A", 2);
            (s.state, s.pid) = (state, pid);
            assert_eq!(survey(&one(s)).gaps, gaps, "{state} {pid}");
        }
        // A broken enumeration keeps what was read. A refused SCM has nothing to keep.
        assert_eq!(survey(&frame([0, wide::LIMIT], &lab())).gaps, 3);
        assert_eq!(survey(&frame([0, 5], &[])).gaps, 1);
        assert_eq!(survey(&frame([5, 0], &[])).gaps, 1);
        for (codes, all) in [([0, 0], vec![]), ([5, 5], vec![]), ([5, 0], lab())] {
            assert!(parse(&frame(codes, &all)).is_err(), "{codes:?}");
        }
        // Both process bits together, as Windows 11 reports split svchost services.
        let mut both = plain("Both", 2);
        both.kind = 0xF0;
        let snap = parse(&frame([0, 0], &[both])).unwrap();
        let s = snap.services.as_ref().unwrap();
        assert_eq!(
            s.shown[0].0.service_type,
            "own and shared process, both markers, user service, session instance"
        );
        type Change = fn(&mut S);
        let bad: [Change; 17] = [
            |s| s.kind = 0,
            |s| s.kind = 0x1,
            |s| s.kind = 0x410,
            |s| s.state = 0,
            |s| s.state = 8,
            |s| s.start[1] = 1,
            |s| s.start[1] = 5,
            |s| s.start[0] = 5,
            |s| s.start[3] = 2,
            |s| (s.start[2], s.start[3]) = (5, 1),
            // The configuration was not read, yet there is a program.
            |s| s.start = [5, 0, 5, 0],
            |s| s.cut = 2,
            |s| s.name = String::new(),
            |s| s.name = r"a\b".into(),
            |s| s.name = "a/b".into(),
            |s| s.name = "a\0b".into(),
            |s| s.name = "a".repeat(live::MAX_NAME + 1),
        ];
        for (i, change) in bad.iter().enumerate() {
            let mut s = plain("A", 2);
            change(&mut s);
            assert!(parse(&one(s)).is_err(), "{i}");
        }
        let twice = frame([0, 0], &[plain("łab", 2), plain("ŁAB", 3)]);
        assert!(parse(&twice).is_err());
    }

    #[test]
    fn windows_directory_check_is_only_text() {
        for (path, inside) in [
            (r"C:\Windows\System32\svchost.exe", true),
            (r"c:/windows/system32/a.exe", true),
            (r"\??\C:\WINDOWS\a.exe", true),
            (r"%SystemRoot%\System32\a.exe", true),
            (r"system32\a.exe", true),
            (r"C:\Windows\..\Lab\a.exe", false),
            (r"C:\WindowsLab\a.exe", false),
            (r"C:\Lab\Windows\a.exe", false),
            (r"\\host\Windows\a.exe", false),
            ("", false),
        ] {
            let units: Vec<u16> = path.encode_utf16().collect();
            assert_eq!(in_windows(&units), inside, "{path}");
        }
    }

    #[test]
    fn preview_fits_manifest_and_prefers_programs_outside_windows() {
        let mut many: Vec<S> = (0..live::MAX_SERVICES - 1)
            .map(|i| {
                let mut s = plain(&format!("{i:04}{}", "\u{202E}".repeat(200)), 2);
                (s.kind, s.state, s.pid, s.cut) = (0x3F0, 5, u32::MAX, 1);
                s.start[2] = u32::MAX;
                s.program = format!(r"C:\Windows\{}", "\u{202E}".repeat(60));
                s
            })
            .collect();
        let mut last = plain("Ostatnia", 2);
        last.program = r"D:\Lab\atlas.exe".into();
        many.push(last);
        let snap = parse(&frame([0, 0], &many)).unwrap();
        let s = snap.services.as_ref().unwrap();
        assert_eq!(s.services, live::MAX_SERVICES);
        assert_eq!(s.shown[0].0.name, "Ostatnia");
        assert!(s.shown.len() > 4, "{}", s.shown.len());
        let size = serde_json::to_vec(&snap).unwrap().len();
        assert!(size <= 14 << 10, "{size}");
        many.push(plain("ZaDuzo", 2));
        assert!(parse(&frame([0, 0], &many)).is_err());
    }
}
