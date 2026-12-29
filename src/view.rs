//! UI-15. One table model for the console and the window. Cells are final
//! text, so neither interface formats values on its own. Derived only from a
//! session that passed offline review.
use serde::Serialize;

pub const SCHEMA: &str = "difiro.view/1";
/// The session holds no such field. Never a guess from other items.
pub const ABSENT: &str = "Not collected";
pub const NOT_APPLICABLE: &str = "Not applicable";
pub const NO_VALUE: &str = "None";
pub const CONNECTIONS: &str = "connections";
pub const CONNECTION_COLUMNS: [&str; 8] = [
    "Process",
    "PID",
    "Protocol",
    "State",
    "Local address",
    "Local port",
    "Remote address",
    "Remote port",
];
/// UI-19. One row per process record, in byte order of the source.
pub const PROCESS_COLUMNS: [&str; 6] = [
    "Process",
    "PID",
    "PPID",
    "Parent by PPID",
    "Created (UTC)",
    "PPID time relative to PID",
];

/// Columns of a table view. Unknown identifiers have no columns.
pub fn columns(id: &str) -> &'static [&'static str] {
    match id {
        CONNECTIONS => &CONNECTION_COLUMNS,
        PROCESSES => &PROCESS_COLUMNS,
        _ => &[],
    }
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Table {
    pub schema: &'static str,
    pub id: &'static str,
    pub title: &'static str,
    pub session: Origin,
    pub columns: Vec<&'static str>,
    pub rows: Vec<Row>,
    pub sources: Vec<Source>,
    /// Entries in the sources before any filter.
    pub total: usize,
    /// Planned sources of this view without a readable table.
    pub unread: Vec<String>,
    /// Facts of a source that limit the rows, such as an interrupted list.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub remarks: Vec<String>,
}

/// UI-18. Categories of the viewer, in the fixed order of the window.
pub const CATALOG: &str = "difiro.view-catalog/1";
pub const CATEGORY_COLUMNS: [&str; 3] = ["Category", "Items", "State"];
pub const PROCESSES: &str = "processes";
pub const LIBRARIES: &str = "libraries";
pub const SERVICES: &str = "services";
pub const SYSTEM: &str = "system";
pub const TIME: &str = "time";
pub const AUTOSTART: &str = "autostart";
pub const FILES: &str = "files";
pub const REGISTRY: &str = "registry";
pub const OTHER: &str = "other";
/// Identifier, title, table view of this version, planned only.
pub(crate) const CATEGORIES: [(&str, &str, bool, bool); 9] = [
    (CONNECTIONS, "Connections", true, false),
    (PROCESSES, "Processes", true, false),
    (LIBRARIES, "Libraries", false, false),
    (SERVICES, "Services", false, false),
    (SYSTEM, "System", false, false),
    (TIME, "Time", false, false),
    (AUTOSTART, "Autostart", false, false),
    (FILES, "Files from the plan", false, false),
    (REGISTRY, "Registry", false, true),
];

/// Every item of a checked session lies in exactly one category.
#[derive(Debug, PartialEq, Serialize)]
pub struct Catalog {
    pub schema: &'static str,
    pub session: Origin,
    /// Items in the checked index.
    pub items: usize,
    pub categories: Vec<Category>,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Category {
    pub id: &'static str,
    pub title: &'static str,
    /// A table of this category can be opened in this version.
    pub view: bool,
    /// Named in the plan of the product, not yet a module of this version.
    pub planned: bool,
    pub state: &'static str,
    pub items: Vec<Member>,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Member {
    pub item: String,
    pub id: String,
    pub profile: String,
}

impl Category {
    pub(crate) fn new(id: &'static str, title: &'static str, view: bool, planned: bool) -> Self {
        Self {
            id,
            title,
            view,
            planned,
            state: "",
            items: Vec::new(),
        }
    }

    // Set once all items are placed. An empty category is never a reading.
    pub(crate) fn settle(&mut self) {
        self.state = match (self.items.is_empty(), self.view, self.planned) {
            (true, _, true) => "Planned",
            (true, ..) => "Not in session",
            (false, true, _) => "View available",
            (false, false, true) => "In session · view planned",
            _ if self.id == OTHER => "In session · no view",
            _ => "In session · view in preparation",
        };
    }

    /// One line of the category list, identical in the console and the
    /// window. The cell is short enough for the narrow list; the full state
    /// stays in the status line and the catalog.
    pub fn cells(&self) -> Vec<String> {
        let short = match (self.items.is_empty(), self.view, self.planned) {
            (true, _, true) => "Planned",
            (true, ..) => "None",
            (false, true, _) => "Table",
            _ => "No table",
        };
        vec![
            self.title.into(),
            self.items.len().to_string(),
            short.into(),
        ]
    }

    /// Status line when the category has no table in this version. No row
    /// counter is shown, because no rows were read.
    pub fn status(&self) -> String {
        format!(
            "{} · Items in session: {} · {} · Rows not shown",
            self.title,
            self.items.len(),
            self.state
        )
    }

    /// The items of the category with their plan identifier and profile.
    pub fn members(&self) -> String {
        if self.items.is_empty() {
            return format!("The session contains no items in category {}.", self.title);
        }
        self.items
            .iter()
            .map(|m| format!("{} · {} · {}", m.item, m.id, m.profile))
            .collect::<Vec<_>>()
            .join("\r\n")
    }
}

impl Catalog {
    pub fn caption(&self) -> String {
        self.session.caption()
    }

    pub fn position(&self, id: &str) -> Option<usize> {
        self.categories.iter().position(|c| c.id == id)
    }

    pub fn status(&self) -> String {
        let filled = self
            .categories
            .iter()
            .filter(|c| !c.items.is_empty())
            .count();
        let views: Vec<_> = self
            .categories
            .iter()
            .filter(|c| c.view)
            .map(|c| c.title)
            .collect();
        format!(
            "Session items: {} · Categories with items: {} of {} · Table views: {}",
            self.items,
            filled,
            self.categories.len(),
            views.join(", ")
        )
    }
}

/// Which session the table was read from, as recorded in its checked index.
#[derive(Debug, Default, PartialEq, Serialize)]
pub struct Origin {
    pub case_id: String,
    pub session: String,
    pub version: String,
    pub started_utc: String,
    /// Rights of the collecting process. Absent in sessions of older versions.
    pub rights: &'static str,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Row {
    pub cells: Vec<String>,
    /// Index into `Table::sources`.
    pub source: usize,
    /// Byte position of the record in the source file.
    pub offset: usize,
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Source {
    pub item: String,
    pub id: String,
    pub profile: String,
    pub file: &'static str,
    pub sha256: String,
    pub location: &'static str,
}

/// Neutral record that every IP table module can produce.
pub(crate) struct Connection {
    pub offset: usize,
    pub protocol: &'static str,
    pub state: Option<String>,
    pub local: String,
    pub local_scope: u32,
    pub remote: Option<String>,
    pub remote_scope: u32,
    pub pid: Option<u32>,
}

// Decoders emit canonical IPv4:port or [IPv6]:port. A zone is shown the way
// Windows tools print it, only when it is set.
fn split(endpoint: &str, scope: u32) -> (String, String) {
    let (address, port) = endpoint.rsplit_once(':').unwrap_or((endpoint, ""));
    let address = address.trim_start_matches('[').trim_end_matches(']');
    let address = if scope == 0 {
        address.to_owned()
    } else {
        format!("{address}%{scope}")
    };
    (address, port.to_owned())
}

impl Connection {
    pub(crate) fn cells(self) -> Vec<String> {
        let (local, local_port) = split(&self.local, self.local_scope);
        let (remote, remote_port) = match &self.remote {
            Some(peer) => split(peer, self.remote_scope),
            None => (NOT_APPLICABLE.into(), NOT_APPLICABLE.into()),
        };
        vec![
            ABSENT.into(),
            self.pid.map_or_else(|| NO_VALUE.into(), |p| p.to_string()),
            self.protocol.into(),
            self.state.unwrap_or_else(|| NOT_APPLICABLE.into()),
            local,
            local_port,
            remote,
            remote_port,
        ]
    }
}

// A cell never spans lines or columns in the exported file. Leading formula
// characters are disarmed for spreadsheet programs.
pub(crate) fn field(cell: &str) -> String {
    let mut out: String = cell
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if out.starts_with(['=', '+', '-', '@']) {
        out.insert(0, '\'');
    }
    out
}

impl Origin {
    pub fn caption(&self) -> String {
        format!(
            "Case: {} · Session: {} · Collected: {} UTC · Rights during collection: {} · Collected with version: {}",
            self.case_id, self.session, self.started_utc, self.rights, self.version
        )
    }
}

impl Table {
    /// Fixed header of the view: the session, never the viewing computer.
    pub fn caption(&self) -> String {
        self.session.caption()
    }

    pub fn status(&self) -> String {
        let mut out = format!(
            "Visible: {} of {} · Hidden: {} · Sources: {}",
            self.rows.len(),
            self.total,
            self.total.saturating_sub(self.rows.len()),
            self.sources.len()
        );
        if !self.unread.is_empty() {
            out.push_str(&format!(" · Read failed: {}", self.unread.join(", ")));
        }
        for remark in &self.remarks {
            out.push_str(" · ");
            out.push_str(remark);
        }
        if self.total == 0 && self.unread.is_empty() {
            out.push_str(match (self.sources.is_empty(), self.id) {
                (false, _) => " · No entries",
                (true, PROCESSES) => " · The session contains no process lists",
                (true, _) => " · The session contains no connection tables",
            });
        }
        out
    }

    /// Where the selected row comes from, for the source pane and the console.
    pub fn origin(&self, row: usize) -> Option<String> {
        let r = self.rows.get(row)?;
        let s = self.sources.get(r.source)?;
        Some(format!(
            "{} · {} · {} · {}\r\nRecord position: byte {}\r\nSHA-256 of file {}: {}\r\n{}",
            s.item, s.id, s.profile, s.file, r.offset, s.file, s.sha256, s.location
        ))
    }

    /// UTF-8 with a byte order mark and CRLF, for Windows spreadsheet programs.
    pub fn tsv(&self) -> String {
        let mut out = String::from("\u{feff}");
        let mut line = |cells: &mut dyn Iterator<Item = String>| {
            out.push_str(&cells.collect::<Vec<_>>().join("\t"));
            out.push_str("\r\n");
        };
        line(
            &mut self
                .columns
                .iter()
                .copied()
                .chain(["Element", "Byte", "Source SHA-256"])
                .map(String::from),
        );
        for r in &self.rows {
            let s = &self.sources[r.source];
            line(&mut r.cells.iter().map(|c| field(c)).chain([
                field(&s.item),
                r.offset.to_string(),
                s.sha256.clone(),
            ]));
        }
        out
    }
}

/// Synthetic plan with one table of each sample profile, for tests of both
/// interfaces. Documentation addresses only. Returns the plan and its files.
#[doc(hidden)]
pub fn lab_plan() -> (Vec<u8>, [(&'static str, Vec<u8>); 4]) {
    fn table(rows: &[Vec<u8>]) -> Vec<u8> {
        let mut raw = (rows.len() as u32).to_le_bytes().to_vec();
        raw.extend(rows.concat());
        raw
    }
    let tcp4 = |state: u32, local: [u8; 4], port: u16, peer: [u8; 4], far: u16, pid: u32| {
        let mut row = state.to_le_bytes().to_vec();
        row.extend(local);
        row.extend(port.to_be_bytes());
        row.extend([0, 0]);
        row.extend(peer);
        row.extend(far.to_be_bytes());
        row.extend([0, 0]);
        row.extend(pid.to_le_bytes());
        row
    };
    let v6 = |last: u8| {
        let mut a = [0u8; 16];
        if last != 0 {
            (a[0], a[1], a[15]) = (0xfe, 0x80, last);
        }
        a
    };
    let end6 = |last: u8, scope: u32, port: u16| {
        let mut part = v6(last).to_vec();
        part.extend(scope.to_le_bytes());
        part.extend(port.to_be_bytes());
        part.extend([0, 0]);
        part
    };
    let tcp6 = |state: u32, local: Vec<u8>, peer: Vec<u8>, pid: u32| {
        let mut row = local;
        row.extend(peer);
        row.extend(state.to_le_bytes());
        row.extend(pid.to_le_bytes());
        row
    };
    let udp4 = |ip: [u8; 4], port: u16, pid: u32| {
        let mut row = ip.to_vec();
        row.extend(port.to_be_bytes());
        row.extend([0, 0]);
        row.extend(pid.to_le_bytes());
        row
    };
    let mut udp6 = end6(1, 7, 546);
    udp6.extend(1200u32.to_le_bytes());
    let files = [
        (
            crate::tcp4_list::MIB,
            table(&[
                tcp4(2, [0; 4], 135, [0; 4], 0, 964),
                tcp4(5, [192, 0, 2, 10], 49712, [198, 51, 100, 7], 443, 4321),
                tcp4(11, [192, 0, 2, 10], 49713, [198, 51, 100, 7], 80, 0),
            ]),
        ),
        (
            crate::tcp6_list::PROFILE,
            table(&[
                tcp6(2, end6(0, 0, 445), vec![0; 24], 4),
                tcp6(5, end6(1, 7, 49800), end6(2, 7, 5357), 4321),
            ]),
        ),
        (
            crate::udp4_list::PROFILE,
            table(&[udp4([0; 4], 5353, 1500), udp4([192, 0, 2, 10], 137, 4)]),
        ),
        (crate::udp6_list::PROFILE, table(&[udp6])),
    ];
    let plans: Vec<_> = files
        .iter()
        .enumerate()
        .map(|(i, (profile, raw))| {
            serde_json::json!({
                "case_id": "lab", "session": "widok", "operator": "test", "host": "lab",
                "authority": "lab", "source_id": format!("NET-{}", i + 1),
                "source_name": format!("tabela{}.bin", i + 1), "size": raw.len(),
                "sha256": crate::hash(raw), "profile": profile
            })
        })
        .collect();
    let plan = serde_json::json!({"schema": "difiro.batch/1", "plans": plans});
    (serde_json::to_vec(&plan).expect("plan"), files)
}

/// UI-19. Synthetic plan with two process lists: one without and one with
/// creation times. Polish letters check the encoding in both interfaces.
#[doc(hidden)]
pub fn lab_processes() -> (Vec<u8>, [(&'static str, Vec<u8>); 2]) {
    fn record(pid: u32, parent: u32, image: &str) -> Vec<u8> {
        let mut row = pid.to_le_bytes().to_vec();
        row.extend(parent.to_le_bytes());
        let mut name: Vec<u8> = image.encode_utf16().flat_map(u16::to_le_bytes).collect();
        name.resize(128, 0);
        row.extend(name);
        row
    }
    fn list(magic: &[u8; 8], rows: &[Vec<u8>]) -> Vec<u8> {
        let mut raw = magic.to_vec();
        raw.extend((rows.len() as u32).to_le_bytes());
        raw.extend(rows.concat());
        raw
    }
    let timed = |pid: u32, parent: u32, image: &str, ticks: Option<u64>| {
        let mut row = record(pid, parent, image);
        row.extend(u32::from(ticks.is_some()).to_le_bytes());
        row.extend(ticks.unwrap_or(0).to_le_bytes());
        row
    };
    // 2026-12-17 08:00:00 UTC and one second later, in FILETIME ticks.
    const T: u64 = 134_419_680_000_000_000;
    let files = [
        (
            crate::process_list::PROFILE,
            list(
                b"DFPL0001",
                &[
                    record(4, 0, "System"),
                    record(88, 4, "smss.exe"),
                    record(4321, 88, "Łódź-ćma.exe"),
                    record(500, 77, "Lab.exe"),
                ],
            ),
        ),
        (
            crate::process_list::TIMED,
            list(
                b"DFPL0002",
                &[
                    timed(600, 0, "Init.exe", Some(T)),
                    timed(700, 600, "Żuraw.exe", Some(T + 10_000_000)),
                    timed(800, 700, "Bez czasu.exe", None),
                ],
            ),
        ),
    ];
    let plans: Vec<_> = files
        .iter()
        .enumerate()
        .map(|(i, (profile, raw))| {
            serde_json::json!({
                "case_id": "lab", "session": "processes", "operator": "test", "host": "lab",
                "authority": "lab", "source_id": format!("PROC-{}", i + 1),
                "source_name": format!("procesy{}.bin", i + 1), "size": raw.len(),
                "sha256": crate::hash(raw), "profile": profile
            })
        })
        .collect();
    let plan = serde_json::json!({"schema": "difiro.batch/1", "plans": plans});
    (serde_json::to_vec(&plan).expect("plan"), files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_split_without_guessing() {
        assert_eq!(
            split("192.0.2.1:443", 0),
            ("192.0.2.1".into(), "443".into())
        );
        assert_eq!(split("[fe80::b]:53", 7), ("fe80::b%7".into(), "53".into()));
        assert_eq!(split("[::]:135", 0), ("::".into(), "135".into()));
        let listen = Connection {
            offset: 4,
            protocol: "TCP",
            state: Some("LISTEN".into()),
            local: "0.0.0.0:135".into(),
            local_scope: 0,
            remote: None,
            remote_scope: 0,
            pid: None,
        };
        assert_eq!(
            listen.cells(),
            [
                ABSENT,
                NO_VALUE,
                "TCP",
                "LISTEN",
                "0.0.0.0",
                "135",
                NOT_APPLICABLE,
                NOT_APPLICABLE
            ]
        );
    }

    #[test]
    fn export_keeps_one_record_per_line() {
        let table = Table {
            schema: SCHEMA,
            id: CONNECTIONS,
            title: "Connections",
            session: Origin {
                case_id: "S-1".into(),
                session: "A".into(),
                version: "0.1.0-lab.97".into(),
                started_utc: "2026-12-17 10:00:00".into(),
                rights: ABSENT,
            },
            columns: vec!["A", "B"],
            rows: vec![Row {
                cells: vec!["=1+1\tx".into(), "zażółć\r\n".into()],
                source: 0,
                offset: 28,
            }],
            sources: vec![Source {
                item: "item-0001".into(),
                id: "A".into(),
                profile: "p".into(),
                file: "source.bin",
                sha256: "0".repeat(64),
                location: "description",
            }],
            total: 3,
            unread: vec!["item-0002".into()],
            remarks: Vec::new(),
        };
        assert_eq!(
            table.tsv(),
            format!(
                "\u{feff}A\tB\tElement\tByte\tSource SHA-256\r\n'=1+1 x\tzażółć  \titem-0001\t28\t{}\r\n",
                "0".repeat(64)
            )
        );
        assert_eq!(
            table.status(),
            "Visible: 1 of 3 · Hidden: 2 · Sources: 1 · Read failed: item-0002"
        );
        assert_eq!(
            table.caption(),
            "Case: S-1 · Session: A · Collected: 2026-12-17 10:00:00 UTC · Rights during collection: Not collected · Collected with version: 0.1.0-lab.97"
        );
        assert!(table.origin(0).unwrap().contains("byte 28"));
        assert_eq!(table.origin(1), None);
    }
}
