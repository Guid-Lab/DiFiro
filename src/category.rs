//! The categories of the window and how each of them is read. The window and
//! `difiro table` share this list.
use crate::Result;
use crate::grid::{Grid, Missing};
use std::path::Path;

/// When a category is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refresh {
    /// Read again and again while it is on screen.
    Live,
    /// Read once on entering live view, then on request.
    OnEntry,
    /// Long readings run last unless selected. Some tools require input.
    OnDemand,
    /// Only from a file that the user names.
    FromFile,
}

/// Lower part of the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane {
    General,
    Modules,
    Assemblies,
    Threads,
    Stacks,
    Waits,
    Handles,
    Memory,
    Windows,
    Job,
    Environment,
    Connections,
    Services,
    EventData,
    Xml,
    Metadata,
    Hex,
    Strings,
    Holders,
    Properties,
    Provenance,
}

impl Pane {
    /// Whether it shows what is inside the selected file.
    pub fn of_file(self) -> bool {
        matches!(
            self,
            Self::Metadata | Self::Hex | Self::Strings | Self::Holders
        )
    }

    /// Reading that shows it for one process.
    pub fn of_process(self) -> Option<&'static str> {
        Some(match self {
            Self::General => "process",
            Self::Modules => "modules",
            Self::Assemblies => "assemblies",
            Self::Threads => "threads",
            Self::Stacks => "stacks",
            Self::Waits => "waits",
            Self::Handles => "handles",
            Self::Memory => "memorymap",
            Self::Windows => "windows",
            Self::Job => "job",
            Self::Environment => "environment",
            _ => return None,
        })
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Modules => "DLLs",
            Self::Assemblies => ".NET Modules",
            Self::Threads => "Threads",
            Self::Stacks => "Stacks",
            Self::Waits => "Wait Chains",
            Self::Handles => "Handles",
            Self::Memory => "Memory",
            Self::Windows => "Windows",
            Self::Job => "Job",
            Self::Environment => "Environment",
            Self::Connections => "Connections",
            Self::Services => "Services",
            Self::EventData => "Event Data",
            Self::Xml => "XML",
            Self::Metadata => "Metadata",
            Self::Hex => "Hex",
            Self::Strings => "Strings",
            Self::Holders => "Used By",
            Self::Properties => "Properties",
            Self::Provenance => "Provenance",
        }
    }
}

/// A switch above the table. The switches of one column add up. When `on` is
/// set, the switch starts pressed and releasing it hides its rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chip {
    pub label: &'static str,
    pub column: &'static str,
    pub values: &'static [&'static str],
    pub on: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Category {
    pub id: &'static str,
    pub title: &'static str,
    pub group: &'static str,
    pub about: &'static str,
    pub refresh: Refresh,
    /// Sentence shown above the table in place of the general one.
    pub notice: Option<&'static str>,
    pub chips: &'static [Chip],
    /// Column with a menu of its values, and the name of the menu.
    pub menu: Option<(&'static str, &'static str)>,
    pub panes: &'static [Pane],
    /// Screen for a single file, started with this word.
    pub tool: Option<&'static str>,
}

pub const GROUPS: [&str; 9] = [
    "System state",
    "Persistence",
    "Logs and commands",
    "Execution and use",
    "File system",
    "Internet and accounts",
    "Virtualization",
    "Memory",
    "Analysis",
];

/// Live view shows all category counts from the start.
pub const CLOSED: [&str; 0] = [];

const PLAIN: &[Pane] = &[Pane::Properties, Pane::Provenance];
const EVENT: &[Pane] = &[
    Pane::EventData,
    Pane::Xml,
    Pane::Properties,
    Pane::Provenance,
];

/// Rows that name one file.
const FILE: &[Pane] = &[
    Pane::Properties,
    Pane::Metadata,
    Pane::Hex,
    Pane::Strings,
    Pane::Holders,
    Pane::Provenance,
];

/// Rows that only sometimes are events.
const MIXED: &[Pane] = &[
    Pane::Properties,
    Pane::EventData,
    Pane::Xml,
    Pane::Provenance,
];

const fn category(
    id: &'static str,
    title: &'static str,
    group: usize,
    refresh: Refresh,
    about: &'static str,
) -> Category {
    Category {
        id,
        title,
        group: GROUPS[group],
        about,
        refresh,
        notice: None,
        chips: &[],
        menu: None,
        panes: PLAIN,
        tool: None,
    }
}

impl Category {
    const fn panes(mut self, panes: &'static [Pane]) -> Self {
        self.panes = panes;
        self
    }
    const fn notice(mut self, text: &'static str) -> Self {
        self.notice = Some(text);
        self
    }
    const fn chips(mut self, chips: &'static [Chip]) -> Self {
        self.chips = chips;
        self
    }
    const fn menu(mut self, name: &'static str, column: &'static str) -> Self {
        self.menu = Some((name, column));
        self
    }
    const fn tool(mut self, mode: &'static str) -> Self {
        self.tool = Some(mode);
        self
    }
}

const fn chip(
    label: &'static str,
    column: &'static str,
    values: &'static [&'static str],
    on: bool,
) -> Chip {
    Chip {
        label,
        column,
        values,
        on,
    }
}

const VENDORS: &[Chip] = &[
    chip("Windows", "Vendor", &["Windows"], true),
    chip("Microsoft", "Vendor", &["Microsoft"], true),
    chip("Other publishers", "Vendor", &["Other"], true),
];
const PROTOCOLS: &[Chip] = &[
    chip("TCP v4", "Protocol", &["TCP"], true),
    chip("TCP v6", "Protocol", &["TCPv6"], true),
    chip("UDP v4", "Protocol", &["UDP"], true),
    chip("UDP v6", "Protocol", &["UDPv6"], true),
];

const KINDS: &[Chip] = &[
    chip("Running", "State", &["Running"], false),
    chip(
        "Drivers",
        "Type",
        &[
            "Kernel driver",
            "File system driver",
            "Recognizer driver",
            "Adapter",
        ],
        false,
    ),
];

const RECORDS: &[Chip] = &[
    chip("In Use", "In Use", &["Yes"], false),
    chip("Not in Use", "In Use", &["No"], false),
];

use Refresh::{FromFile, Live, OnDemand, OnEntry};

pub const CATEGORIES: &[Category] = &[
    category(
        "system",
        "System",
        0,
        OnEntry,
        "Version, hardware, volumes and hotfixes",
    ),
    category("time", "Time", 0, OnEntry, "Clock, time zone and uptime")
        .notice("All views show UTC. Local time is shown only here."),
    Category {
        panes: &[
            Pane::General,
            Pane::Modules,
            Pane::Assemblies,
            Pane::Threads,
            Pane::Stacks,
            Pane::Waits,
            Pane::Handles,
            Pane::Memory,
            Pane::Windows,
            Pane::Job,
            Pane::Environment,
            Pane::Connections,
            Pane::Services,
            Pane::Properties,
            Pane::Provenance,
        ],
        ..category(
            "processes",
            "Processes",
            0,
            Live,
            "Process tree and loaded DLLs",
        )
    },
    category(
        "connections",
        "Connections",
        0,
        Live,
        "TCP and UDP endpoints",
    )
    .chips(PROTOCOLS)
    .menu("States", "State"),
    category("services", "Services", 0, Live, "Services and drivers")
        .chips(KINDS)
        .menu("Startup", "Startup"),
    category(
        "handlesearch",
        "Handle search",
        0,
        OnDemand,
        "Find a file, key, mutex or DLL in every process",
    )
    .notice("Handles of protected processes cannot be read.")
    .menu("Type", "Type"),
    category(
        "memorycheck",
        "Memory check",
        0,
        OnDemand,
        "Foreign or changed code in running programs",
    )
    .notice("A finding is not proof of an attack. Protected processes cannot be read.")
    .menu("Finding", "Finding"),
    category(
        "yaramemory",
        "YARA memory scan",
        0,
        OnDemand,
        "YARA rules on the memory of running programs",
    )
    .notice("A match shows that a rule fits, not that a program is malicious. The content of a match is not shown.")
    .menu("Rule", "Rule"),
    category(
        "memorytext",
        "Memory text",
        0,
        OnDemand,
        "Text in the memory of a running program",
    )
    .notice("Memory can hold passwords and private text. This is never saved as evidence.")
    .menu("Encoding", "Encoding"),
    category(
        "accounts",
        "Accounts",
        0,
        OnEntry,
        "Local accounts, groups and profiles",
    ),
    category(
        "domain",
        "Domain",
        0,
        OnEntry,
        "Domain membership, logon sessions, Kerberos tickets and Group Policy",
    )
    .notice("Read from this computer only. Tickets are shown as names and times, passwords and script parameters only as present."),
    category(
        "directory",
        "Active Directory",
        0,
        OnEntry,
        "Accounts, groups, policies, trusts and changes of a domain",
    )
    .notice("Read on a domain controller or from a copy of ntds.dit. Password hashes and keys are never read."),
    category(
        "autostart",
        "Autostart",
        1,
        OnEntry,
        "Programs that start with Windows",
    )
    .notice("An entry shows configuration, not that the program ran.")
    .chips(VENDORS),
    category(
        "registry",
        "Registry",
        1,
        OnEntry,
        "Keys and values of the running system",
    )
    .notice("Last Write belongs to the key, not to a single value."),
    category(
        "events",
        "Event logs",
        2,
        OnEntry,
        "Windows event logs, newest first",
    )
    .notice("A missing event does not prove that nothing happened.")
    .chips(&[
        chip("Errors", "Level", &["Critical", "Error"], false),
        chip("Warnings", "Level", &["Warning"], false),
        chip("Failed audits", "Level", &["Audit Failure"], false),
        chip("Last 24 hours", "Age", &["Last 24 hours"], false),
    ])
    .menu("Logs", "Log")
    .panes(EVENT),
    category(
        "directoryevents",
        "Domain Controller Events",
        2,
        OnEntry,
        "Sign-ins, account, group and directory changes recorded by a domain controller",
    )
    .notice("Read from the Security log of a domain controller or from a saved copy. A missing event does not prove that nothing happened: see Audit Policy.")
    .chips(&[chip("Failures", "Result", &["Failure"], false)]),
    category("rules", "Rule hits", 2, OnEntry, "Events that match a rule")
        .notice("A rule hit is an indicator, not proof. Open the event to check it.")
        .panes(EVENT),
    category(
        "powershell",
        "PowerShell",
        2,
        OnEntry,
        "Command history of the accounts",
    )
    .notice("A saved command does not prove that it ran or succeeded.")
    .panes(MIXED),
    category(
        "prefetch",
        "Prefetch",
        3,
        OnEntry,
        "Programs prepared by Windows for a faster start",
    )
    .notice("An entry does not show who started the program or why."),
    category(
        "amcache",
        "Amcache",
        3,
        OnEntry,
        "Programs and files known to Windows",
    )
    .notice(
        "An entry does not prove that a file was started. File ID is not the SHA-256 of the file.",
    )
    .menu("Volume", "Volume"),
    category(
        "srum",
        "SRUM",
        3,
        OnEntry,
        "Network and energy use per program",
    )
    .notice(
        "Values are totals per interval, usually one hour. They do not show where data was sent.",
    )
    .menu("User", "User"),
    category(
        "lnk",
        "LNK files",
        3,
        OnEntry,
        "Shortcuts that show opened files",
    )
    .tool("lnk")
    .notice("The target may have changed since the link was written.")
    .menu("Folder", "Folder")
    .chips(&[chip("Removable", "Drive Type", &["Removable"], false)]),
    category(
        "jumplists",
        "Jump Lists",
        3,
        OnEntry,
        "Recent items per program",
    )
    .tool("jl")
    .notice("An entry does not prove that a given person opened the file.")
    .menu("Application", "Application")
    .chips(&[chip("Pinned", "Pinned", &["Yes"], false)]),
    category(
        "shellbags",
        "ShellBags",
        3,
        OnEntry,
        "Folders seen in Explorer",
    )
    .tool("sb")
    .notice("Key Last Write is one time for the folder key. It is not the time of each subfolder.")
    .menu("User", "User"),
    category(
        "usb",
        "USB devices",
        3,
        OnEntry,
        "Devices that were connected",
    )
    .tool("usb")
    .notice("A connection does not prove that files were copied.")
    .menu("Kind", "Kind")
    .chips(&[chip("Connected", "Connected", &["Yes"], false)]),
    category(
        "files",
        "Files",
        4,
        OnEntry,
        "Folders, names, sizes and times",
    )
    .panes(FILE)
    .notice("Names, sizes and times. Opening a folder or a file can update its last access time."),
    category(
        "filemeta",
        "File metadata",
        4,
        OnDemand,
        "Author, camera, signer and origin written inside files",
    )
    .panes(FILE)
    .notice("Whoever writes a file can change what it says about itself.")
    .chips(&[
        chip("Valid signature", "Signature", &["Valid"], false),
        chip("Not signed", "Signature", &["Not signed"], false),
        chip(
            "Extension does not fit",
            "Extension",
            &["Does not fit"],
            false,
        ),
    ])
    .menu("Content", "Content"),
    category(
        "contentsearch",
        "Content search",
        4,
        OnDemand,
        "Text or bytes inside the files of a folder",
    )
    .panes(FILE)
    .notice("Compressed or encrypted text is not found.")
    .menu("Match", "Match"),
    category(
        "yara",
        "YARA scan",
        4,
        OnDemand,
        "YARA rules and indicators on the files of a folder",
    )
    .panes(FILE)
    .notice("A match shows that a rule fits, not that a file is malicious.")
    .menu("Rule", "Rule"),
    category(
        "rulesets",
        "Rule sets",
        4,
        OnDemand,
        "The YARA rules, indicators and file signatures that scans use",
    )
    .panes(FILE)
    .notice("These rules come with the program and are updated from github.com/Guid-Lab/difiro-rules. You can add your own.")
    .menu("State", "State"),
    category(
        "mft",
        "MFT",
        4,
        OnDemand,
        "Records of the Master File Table",
    )
    .notice("A difference between the two time sets is an indicator, not a finding.")
    .chips(RECORDS),
    category(
        "usn",
        "USN journal",
        4,
        OnEntry,
        "Changes of files on a volume",
    ),
    category(
        "logfile",
        "$LogFile",
        4,
        OnEntry,
        "Transactions of the NTFS log",
    )
    .notice("The log has a limited range and no time for each transaction.")
    .menu("State", "State"),
    category(
        "disk",
        "Disk image",
        4,
        FromFile,
        "Partitions and volumes of an image",
    )
    .tool("raw"),
    category(
        "shadow",
        "Shadow copies",
        4,
        OnEntry,
        "Earlier states of a volume",
    )
    .notice("Absence in a copy does not set the moment of deletion."),
    category(
        "deleted",
        "Deleted files",
        4,
        OnEntry,
        "Recycle Bin and deleted records",
    )
    .notice("The result may be incomplete or partly overwritten.")
    .menu("User", "User"),
    category(
        "carved",
        "Files by signature",
        4,
        OnDemand,
        "Deleted files found by their content, without a name",
    )
    .notice("Clusters, structure and end are separate results. None of them proves the whole file.")
    .menu("Type", "Type"),
    category(
        "browsers",
        "Browsers",
        5,
        OnEntry,
        "History, downloads, cookies and logins",
    )
    .notice("Cookies and saved logins are shown as metadata, without values.")
    .menu("Browsers", "Browser")
    .tool("web"),
    category("extensions", "Extensions", 5, OnEntry, "Browser extensions")
        .notice("A permission shows what an extension may do, not what it did.")
        .menu("Browsers", "Browser"),
    category(
        "mail",
        "Mail",
        5,
        OnEntry,
        "Mail stores and message headers",
    )
    .notice("A message header does not confirm the sender.")
    .menu("Kind", "Kind")
    .tool("mail"),
    category(
        "addins",
        "Mail add-ins",
        5,
        OnEntry,
        "Add-ins of Outlook and Thunderbird",
    )
    .notice("Installed does not mean used."),
    category(
        "cloud",
        "Cloud",
        5,
        OnEntry,
        "OneDrive, Google Drive and Dropbox",
    )
    .tool("cloud")
    .notice("A cloud-only file has no content in the material. DiFiro does not download it.")
    .menu("Availability", "Availability"),
    category(
        "credentials",
        "Credentials",
        5,
        OnEntry,
        "Stored credentials, without secrets",
    )
    .notice("Names, targets and times only. No password is read or decrypted.")
    .tool("cred")
    .menu("Source", "Source"),
    category(
        "hyperv",
        "Hyper-V",
        6,
        OnEntry,
        "Virtual machines and their starts",
    )
    .notice("A configuration or disk file does not prove that a machine ran.")
    .menu("Source", "Source")
    .tool("virt"),
    category("wsl", "WSL", 6, OnEntry, "Linux distributions")
        .notice("A registration does not prove use.")
        .menu("Account", "Account"),
    category(
        "vdisks",
        "Virtual disks",
        6,
        OnEntry,
        "VHD, VHDX, VDI and VMDK files",
    )
    .notice("A disk file does not prove that a machine ran.")
    .menu("Format", "Format"),
    category(
        "virtualbox",
        "VirtualBox",
        6,
        OnEntry,
        "Machines of VirtualBox",
    )
    .notice("A last state change is not a list of starts.")
    .menu("Account", "Account"),
    category(
        "memory",
        "Memory image",
        7,
        FromFile,
        "Processes and modules of a memory image",
    )
    .notice("A memory image is not one moment. Records can come from different times.")
    .tool("mem"),
    category(
        "hibernation",
        "Hibernation",
        7,
        FromFile,
        "Memory saved by sleep",
    )
    .tool("hh"),
    category(
        "timeline",
        "Timeline",
        8,
        OnDemand,
        "Events of many sources by time",
    )
    .menu("Source", "Source")
    .tool("timeline"),
    category(
        "indicators",
        "Indicators",
        8,
        OnDemand,
        "Matches of an indicator set",
    )
    .notice("A match is an indicator, not proof.")
    .tool("indicators"),
];

pub fn find(id: &str) -> Option<&'static Category> {
    CATEGORIES.iter().find(|c| c.id == id)
}

/// One reading of a category: a table, or several under tabs.
#[derive(Debug, Clone, Default)]
pub struct Page {
    pub grids: Vec<Grid>,
}

/// Categories with a live view.
pub fn readable(id: &str) -> bool {
    matches!(id, "connections" | "processes" | "services") || crate::live::page::find(id).is_some()
}

/// Shown only on the screen, never collected as evidence.
pub fn private(id: &str) -> bool {
    id == "memorytext"
}

/// Whether the reading of a category can start at a folder, a key, a log or a
/// drive.
pub fn has_places(id: &str) -> bool {
    matches!(
        id,
        "registry"
            | "events"
            | "files"
            | "filemeta"
            | "contentsearch"
            | "handlesearch"
            | "memorycheck"
            | "yaramemory"
            | "memorytext"
            | "yara"
            | "rulesets"
            | "carved"
            | "directory"
            | "directoryevents"
            | "mail"
    ) || of_a_drive(id)
}

/// Whether a category shows the structures of one NTFS drive.
pub fn of_a_drive(id: &str) -> bool {
    matches!(id, "mft" | "usn" | "logfile" | "shadow" | "deleted")
}

/// Reads a live category. Nothing is written.
pub fn read(id: &str) -> Result<Page> {
    match id {
        "connections" | "processes" | "services" => Ok(Page {
            grids: vec![crate::interface::live_grid(id)?],
        }),
        _ => crate::live::page::read(id).map(|grids| Page { grids }),
    }
}

/// Every category that a checked session can show.
pub fn session_pages(session: &crate::batch::Session) -> Vec<(&'static str, Page)> {
    let page = |c: &'static Category| {
        let grid = session.grid(c.id)?;
        let promised = grid.empty != Missing::NotCollected || !grid.rows.is_empty();
        promised.then(|| (c.id, Page { grids: vec![grid] }))
    };
    CATEGORIES.iter().filter_map(page).collect()
}

/// What a file or folder is, by its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opens {
    /// A session folder. The path names its `index.json`.
    Session,
    /// A screen for this kind of file.
    Tool(&'static str),
    Unknown,
}

pub fn recognize(path: &Path) -> Opens {
    let lower = |s: Option<&std::ffi::OsStr>| {
        s.map(|s| s.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default()
    };
    let name = lower(path.file_name());
    if name == "index.json" || path.join("index.json").is_file() {
        return Opens::Session;
    }
    if name == "hiberfil.sys" {
        return Opens::Tool("hh");
    }
    if name == "ntds.dit" {
        return Opens::Tool("directory");
    }
    Opens::Tool(match lower(path.extension()).as_str() {
        "lnk" => "lnk",
        "automaticdestinations-ms" | "customdestinations-ms" => "jl",
        "eml" | "msg" | "pst" | "ost" | "mbox" | "maildir" => "mail",
        "raw" | "dd" | "img" | "vhd" | "vhdx" | "vmdk" | "vdi" => "raw",
        "mem" | "dmp" | "vmem" => "mem",
        "evtx" if name.contains("security") => "directoryevents",
        _ => return Opens::Unknown,
    })
}

/// Major, minor and build number, and whether this is a server.
pub fn windows_version() -> Option<((u32, u32, u32), bool)> {
    let raw = crate::os_version::sample().ok()?;
    let word = |at: usize| Some(u32::from_le_bytes(raw.get(at..at + 4)?.try_into().ok()?));
    Some(((word(12)?, word(16)?, word(20)?), *raw.get(290)? != 1))
}

fn release((major, minor, build): (u32, u32, u32), server: bool) -> String {
    let name = match (major, minor, server) {
        (5, 1, _) => "Windows XP",
        (5, 2, true) => "Windows Server 2003",
        (5, 2, false) => "Windows XP x64",
        (6, 0, true) => "Windows Server 2008",
        (6, 0, false) => "Windows Vista",
        (6, 1, true) => "Windows Server 2008 R2",
        (6, 1, false) => "Windows 7",
        (6, 2, true) => "Windows Server 2012",
        (6, 2, false) => "Windows 8",
        (6, 3, true) => "Windows Server 2012 R2",
        (6, 3, false) => "Windows 8.1",
        (10, _, true) => match build {
            14393 => "Windows Server 2016",
            17763 => "Windows Server 2019",
            20348 => "Windows Server 2022",
            26100 => "Windows Server 2025",
            _ => "Windows Server",
        },
        (_, _, true) => "Windows Server",
        (10, _, _) if build >= 22000 => "Windows 11",
        _ => return format!("Windows {major}"),
    };
    name.into()
}

/// Name, Windows version and processor of this computer.
pub fn computer() -> String {
    let mut parts = vec![crate::station::Station::current().name];
    if let Some((version, server)) = windows_version() {
        let name = release(version, server);
        parts.push(format!("{name}, build {}", version.2));
    }
    if let Ok(system) = crate::system_info::sample() {
        let kind = match u16::from_le_bytes([system[8], system[9]]) {
            0 => "x86",
            9 => "x64",
            12 => "ARM64",
            _ => "other processor",
        };
        parts.push(kind.into());
    }
    parts.join(" \u{b7} ")
}

/// The time of this computer in UTC.
pub fn now_utc() -> String {
    #[cfg(windows)]
    return crate::grid::clock(&crate::original::utc(u64::from_le_bytes(
        difiro_disk_space::precise_filetime(),
    )));
    #[cfg(not(windows))]
    "Not available".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_category_has_a_place_and_an_explanation() {
        let mut ids: Vec<_> = CATEGORIES.iter().map(|c| c.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), CATEGORIES.len());
        for c in CATEGORIES {
            assert!(!c.about.is_empty() && c.about.is_ascii(), "{}", c.id);
            assert!(c.panes.ends_with(&[Pane::Provenance]), "{}", c.id);
            assert!(c.panes.contains(&Pane::Properties), "{}", c.id);
            for id in c.panes.iter().filter_map(|p| p.of_process()) {
                assert!(ids.binary_search(&id).is_err(), "{id} is also a category");
            }
            if c.refresh == FromFile {
                assert!(c.tool.is_some(), "{}", c.id);
            }
            for name in c.chips.iter().map(|x| x.column).chain(c.menu.map(|m| m.1)) {
                let fields = crate::grid::catalog::fields(c.id);
                assert!(fields.iter().any(|f| f.column.name == name), "{name}");
            }
        }
        // The list keeps the categories of a group together, in group order.
        let order: Vec<_> = CATEGORIES
            .iter()
            .map(|c| GROUPS.iter().position(|g| *g == c.group).unwrap())
            .collect();
        assert!(order.is_sorted());
        assert_eq!(order.last(), Some(&(GROUPS.len() - 1)));
    }

    #[test]
    fn a_version_number_gives_the_name_of_the_release() {
        for (version, server, name) in [
            ((5, 1, 2600), false, "Windows XP"),
            ((5, 2, 3790), true, "Windows Server 2003"),
            ((6, 0, 6002), true, "Windows Server 2008"),
            ((6, 1, 7601), false, "Windows 7"),
            ((6, 1, 7601), true, "Windows Server 2008 R2"),
            ((10, 0, 19045), false, "Windows 10"),
            ((10, 0, 22000), false, "Windows 11"),
            ((10, 0, 14393), true, "Windows Server 2016"),
            ((10, 0, 17763), true, "Windows Server 2019"),
            ((10, 0, 20348), true, "Windows Server 2022"),
            ((10, 0, 26100), true, "Windows Server 2025"),
            ((10, 0, 25398), true, "Windows Server"),
        ] {
            assert_eq!(release(version, server), name);
        }
    }

    #[test]
    fn files_open_by_their_kind() {
        let of = |p: &str| recognize(Path::new(p));
        assert_eq!(of("S1/index.json"), Opens::Session);
        assert_eq!(of("a/Raport.LNK"), Opens::Tool("lnk"));
        assert_eq!(of("9b9c.automaticDestinations-ms"), Opens::Tool("jl"));
        assert_eq!(of("hiberfil.sys"), Opens::Tool("hh"));
        assert_eq!(of("disk.dd"), Opens::Tool("raw"));
        assert_eq!(of("memory.vmem"), Opens::Tool("mem"));
        assert_eq!(of("ifm/ntds.dit"), Opens::Tool("directory"));
        assert_eq!(of("DC1-Security.evtx"), Opens::Tool("directoryevents"));
        assert_eq!(of("System.evtx"), Opens::Unknown);
        assert_eq!(of("notes.txt"), Opens::Unknown);
    }
}
