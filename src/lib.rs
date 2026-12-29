#![forbid(unsafe_code)]
pub mod ad;
pub mod batch;
pub mod clock;
pub mod cloud;
pub mod control;
pub mod cpu_groups;
pub mod cred;
pub mod custody;
pub mod edition;
pub mod ese;
pub mod evidence;
pub mod evtx;
pub mod hotfixes;
pub mod indicators;
pub mod interface;
mod ip_live;
pub mod ip_pair;
mod rule_metadata;
pub mod virt;
pub use process_list::owner as ip_owner;
pub use process_list::reuse as pid_reuse;
pub use process_observation::counts as process_counts;
pub use process_observation::cpu as process_cpu;
pub use process_observation::memory as process_memory;
pub use process_observation::reference as process_reference;
pub mod account_state;
pub mod jumplist;
mod legacy;
pub mod library_list;
pub mod live;
pub mod lnk;
pub mod local_accounts;
pub mod mem;
pub use library_list::base as library_base;
pub use library_list::binding as library_binding;
pub use library_list::files as library_files;
pub use library_list::search as library_search;
pub use library_list::signature as library_signature;
pub use library_list::version as library_version;
pub use library_list::visibility as library_visibility;
pub use library_list::x64 as library_x64;
pub mod category;
pub mod chronology;
pub mod grid;
pub mod hive;
pub mod impact;
pub mod mail;
pub mod modules;
pub mod offset;
pub mod original;
pub mod os_version;
pub mod prefetch;
pub mod process_list;
pub mod process_observation;
pub mod pshist;
pub mod raw;
mod regf;
pub mod report;
pub mod rights;
pub mod run_list;
pub mod service_list;
pub mod signatures;
pub mod sqlite;
pub mod station;
mod steady;
mod storage;
pub mod system_info;
pub mod table_retry;
pub mod tcp4_list;
pub mod tcp6_list;
pub mod timeline;
pub mod timezone;
mod tree;
pub mod tree_plan;
pub mod udp4_list;
pub mod udp6_list;
pub mod uptime;
pub mod view;
pub mod volumes;
pub mod web;
pub mod yara;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use storage::{read, write_new};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
// Reviewed releases only. A version bump must preserve its predecessor.
// The ordinal controls the exact historical schema and report capabilities.
const RELEASE_VERSIONS: &[&str] = &[
    "0.1.0-lab.1",
    "0.1.0-lab.2",
    "0.1.0-lab.3",
    "0.1.0-lab.4",
    "0.1.0-lab.5",
    "0.1.0-lab.6",
    "0.1.0-lab.7",
    "0.1.0-lab.8",
    "0.1.0-lab.9",
    "0.1.0-lab.10",
    "0.1.0-lab.11",
    "0.1.0-lab.12",
    "0.1.0-lab.13",
    "0.1.0-lab.14",
    "0.1.0-lab.15",
    "0.1.0-lab.16",
    "0.1.0-lab.17",
    "0.1.0-lab.18",
    "0.1.0-lab.19",
    "0.1.0-lab.20",
    "0.1.0-lab.21",
    "0.1.0-lab.22",
    "0.1.0-lab.23",
    "0.1.0-lab.24",
    "0.1.0-lab.25",
    "0.1.0-lab.26",
    "0.1.0-lab.27",
    "0.1.0-lab.28",
    "0.1.0-lab.29",
    "0.1.0-lab.30",
    "0.1.0-lab.31",
    "0.1.0-lab.32",
    "0.1.0-lab.33",
    "0.1.0-lab.34",
    "0.1.0-lab.35",
    "0.1.0-lab.36",
    "0.1.0-lab.37",
    "0.1.0-lab.38",
    "0.1.0-lab.39",
    "0.1.0-lab.40",
    "0.1.0-lab.41",
    "0.1.0-lab.42",
    "0.1.0-lab.43",
    "0.1.0-lab.44",
    "0.1.0-lab.45",
    "0.1.0-lab.46",
    "0.1.0-lab.47",
    "0.1.0-lab.48",
    "0.1.0-lab.49",
    "0.1.0-lab.50",
    "0.1.0-lab.51",
    "0.1.0-lab.52",
    "0.1.0-lab.53",
    "0.1.0-lab.54",
    "0.1.0-lab.55",
    "0.1.0-lab.56",
    "0.1.0-lab.57",
    "0.1.0-lab.58",
    "0.1.0-lab.59",
    "0.1.0-lab.60",
    "0.1.0-lab.61",
    "0.1.0-lab.62",
    "0.1.0-lab.63",
    "0.1.0-lab.64",
    "0.1.0-lab.65",
    "0.1.0-lab.66",
    "0.1.0-lab.67",
    "0.1.0-lab.68",
    "0.1.0-lab.69",
    "0.1.0-lab.70",
    "0.1.0-lab.71",
    "0.1.0-lab.72",
    "0.1.0-lab.73",
    "0.1.0-lab.74",
    "0.1.0-lab.75",
    "0.1.0-lab.76",
    "0.1.0-lab.77",
    "0.1.0-lab.78",
    "0.1.0-lab.79",
    "0.1.0-lab.80",
    "0.1.0-lab.81",
    "0.1.0-lab.82",
    "0.1.0-lab.83",
    "0.1.0-lab.84",
    "0.1.0-lab.85",
    "0.1.0-lab.86",
    "0.1.0-lab.87",
    "0.1.0-lab.88",
    "0.1.0-lab.89",
    "0.1.0-lab.90",
    "0.1.0-lab.91",
    "0.1.0-lab.92",
    "0.1.0-lab.93",
    "0.1.0-lab.94",
    "0.1.0-lab.95",
    "0.1.0-lab.96",
    "0.1.0-lab.97",
    "0.1.0-lab.98",
    "0.1.0-lab.99",
    "0.1.0-lab.100",
    "0.1.0-lab.101",
    "0.1.0-lab.102",
    "0.1.0-lab.103",
    "0.1.0-lab.104",
    "0.1.0-lab.105",
    "0.1.0-lab.106",
    "0.1.0-lab.107",
    "0.1.0-lab.108",
    "0.1.0-lab.109",
    "0.1.0-lab.110",
    "0.1.0-lab.111",
    "0.1.0-lab.112",
    "0.1.0-lab.113",
    "0.1.0-lab.114",
    "0.1.0-lab.115",
    "0.1.0-lab.116",
    "0.1.0-lab.117",
    "0.1.0-lab.118",
    "0.1.0-lab.119",
    "0.1.0-lab.120",
    "0.1.0-lab.121",
    "0.1.0-lab.122",
    "0.1.0-lab.123",
    "0.1.0-lab.124",
    "0.1.0-lab.125",
    "0.1.0-lab.126",
    "0.1.0-lab.127",
    "0.1.0-lab.128",
    "0.1.0-lab.129",
    "0.1.0-lab.130",
    "0.1.0-lab.131",
    "0.1.0-lab.132",
    "0.1.0-lab.133",
    "0.1.0-lab.134",
    "0.1.0-lab.135",
    "0.1.0-lab.136",
    "0.1.0-lab.137",
    "0.1.0-lab.138",
    "0.1.0-lab.139",
    "0.1.0-lab.140",
    "0.1.0-lab.141",
    "0.1.0-lab.142",
    "0.1.0-lab.143",
    "0.1.0-lab.144",
    "0.1.0-lab.145",
    "0.1.0-lab.146",
    "0.1.0-lab.147",
    "0.1.0-lab.148",
    "0.1.0-lab.149",
    "0.1.0-lab.150",
    "0.1.0-lab.151",
    "0.1.0-lab.152",
    "0.1.0-lab.153",
    "0.1.0-lab.154",
    "0.1.0-lab.155",
    "0.1.0-lab.156",
    "0.1.0-lab.157",
    "0.1.0-lab.158",
    "0.1.0-lab.159",
    "0.1.0-lab.160",
    "0.1.0-lab.161",
    "0.1.0-lab.162",
    "0.1.0-lab.163",
    "0.1.0-lab.164",
    "0.1.0-lab.165",
    "0.1.0-lab.166",
    "0.1.0-lab.167",
    "0.1.0-lab.168",
    "0.1.0-lab.169",
    "0.1.0-lab.170",
    "0.1.0-lab.171",
    "0.1.0-lab.172",
    "0.1.0-lab.173",
    "0.1.0-lab.174",
    "0.1.0-lab.175",
    "0.1.0-lab.176",
    "0.1.0-lab.177",
    "0.1.0-lab.178",
    "0.1.0-lab.179",
    "0.1.0-lab.180",
    "0.1.0-lab.181",
    "0.1.0-lab.182",
    "0.1.0-lab.183",
    "0.1.0-lab.184",
    "0.1.0-lab.185",
    "0.1.0-lab.186",
    "0.1.0-lab.187",
    "0.1.0-lab.188",
    "0.1.0-lab.189",
    "0.1.0-lab.190",
    "0.1.0-lab.191",
    "0.1.0-lab.192",
    "0.1.0-lab.193",
    "0.1.0-lab.194",
    "0.1.0-lab.195",
    "0.1.0-lab.196",
    "0.1.0-lab.197",
    "0.1.0-lab.198",
    "0.1.0-lab.199",
    "0.1.0-lab.200",
    "0.1.0-lab.201",
    "0.1.0-lab.202",
    "0.1.0-lab.203",
    "0.1.0-lab.204",
    "0.1.0-lab.205",
    "0.1.0-lab.206",
    "0.1.0-lab.207",
    "0.1.0-lab.208",
    "0.1.0-lab.209",
    "0.1.0-lab.210",
    "0.1.0-lab.211",
    "0.1.0-lab.212",
    "0.1.0-lab.213",
    "0.1.0-lab.214",
    "0.1.0-lab.215",
    "0.1.0-lab.216",
    "0.1.0-lab.217",
    "0.1.0-lab.218",
    "0.1.0-lab.219",
    "0.1.0-lab.220",
    "0.1.0-lab.221",
    "0.1.0-lab.222",
    "0.1.0-lab.223",
    "0.1.0-lab.224",
    "0.1.0-lab.225",
    "0.1.0-lab.226",
    "0.1.0-lab.227",
    "0.1.0-lab.228",
    "0.1.0-lab.229",
    "0.1.0-lab.230",
    "0.1.0-lab.231",
    "0.1.0-lab.232",
    "0.1.0-lab.233",
    "0.1.0-lab.234",
    "0.1.0-lab.235",
    "0.1.0-lab.236",
    "0.1.0-lab.237",
    "0.1.0-lab.238",
    "0.1.0-lab.239",
    "0.1.0-lab.240",
    "0.1.0-lab.241",
    "0.1.0-lab.242",
    "0.1.0-lab.243",
    "0.1.0-lab.244",
    "0.1.0-lab.245",
    "0.1.0-lab.246",
    "0.1.0-lab.247",
    "0.1.0-lab.248",
    "0.1.0-lab.249",
    "0.1.0-lab.250",
    "0.1.0-lab.251",
    "0.1.0-lab.252",
    "0.1.0-lab.253",
    "0.1.0-lab.254",
    "0.1.0-lab.255",
    "0.1.0-lab.256",
    "0.1.0-lab.257",
    "0.1.0-lab.258",
    "0.1.0-lab.259",
    "0.1.0-lab.260",
    "0.1.0-lab.261",
    "0.1.0-lab.262",
    "0.1.0-lab.263",
    "0.1.0-lab.264",
    "0.1.0-lab.265",
    "0.1.0-lab.266",
    "0.1.0-lab.267",
    "0.1.0-lab.268",
    "0.1.0-lab.269",
    "0.1.0-lab.270",
    "0.1.0-lab.271",
    "0.1.0-lab.272",
    "0.1.0-lab.273",
    "0.1.0-lab.274",
    "0.1.0-lab.275",
    "0.1.0-lab.276",
    "0.1.0-lab.277",
    "0.1.0-lab.278",
    "0.1.0-lab.279",
    "0.1.0-lab.280",
    "0.1.0-lab.281",
    "0.1.0-lab.282",
    "0.1.0-lab.283",
    "0.1.0-lab.284",
    "0.1.0-lab.285",
    "0.1.0-lab.286",
    "0.1.0-lab.287",
    "0.1.0-lab.288",
    "0.1.0-lab.289",
    "0.1.0-lab.290",
    "0.1.0-lab.291",
    "0.1.0-lab.292",
    "0.1.0-lab.293",
    "0.1.0-lab.294",
    "0.1.0-lab.295",
    "0.1.0-lab.296",
    "0.1.0-lab.297",
    "0.1.0-lab.298",
    "0.1.0-lab.299",
    "0.1.0-lab.300",
    "0.1.0-lab.301",
    "0.1.0-lab.302",
    "0.1.0-lab.303",
    "0.1.0-lab.304",
    "0.1.0-lab.305",
    "0.1.0-lab.306",
    "0.1.0-lab.307",
    "0.1.0-lab.308",
    "0.1.0-lab.309",
    "0.1.0-lab.310",
    "0.1.0-lab.311",
    "0.1.0-lab.312",
    "0.1.0-lab.313",
    "0.1.0-lab.314",
    "0.1.0-lab.315",
    "0.1.0-lab.316",
    "0.1.0-lab.317",
    "0.1.0-lab.318",
    "0.1.0-lab.319",
    "0.1.0-lab.320",
    "0.1.0-lab.321",
    "0.1.0-lab.322",
    "0.1.0-lab.323",
    "0.1.0-lab.324",
    "0.1.0-lab.325",
    "0.1.0-lab.326",
    "0.1.0-lab.327",
    "0.1.0-lab.328",
    "0.1.0-lab.329",
    "0.1.0-lab.330",
    "0.1.0-lab.331",
    "0.1.0-lab.332",
    "0.1.0-lab.333",
    "0.1.0-lab.334",
    "0.1.0-lab.335",
    "0.1.0-lab.336",
    "0.1.0-lab.337",
    "0.1.0-lab.338",
    "0.1.0-lab.339",
    "0.1.0-lab.340",
    "0.1.0-lab.341",
    "0.1.0-lab.342",
    "0.1.0-lab.343",
    "0.1.0-lab.344",
    "0.1.0-lab.345",
    "0.1.0-lab.346",
    "0.1.0-lab.347",
    "0.1.0-lab.348",
    "0.1.0-lab.349",
    "0.1.0-lab.350",
    "0.1.0-lab.351",
    "0.1.0-lab.352",
    "0.1.0-lab.353",
    "0.1.0-lab.354",
    "0.1.0-lab.355",
    "0.1.0-lab.356",
    "0.1.0-lab.357",
    "0.1.0-lab.358",
    "0.1.0-lab.359",
    "0.1.0-lab.360",
    "0.1.0-lab.361",
    "0.1.0-lab.362",
    "0.1.0-lab.363",
    "0.1.0-lab.364",
    "0.1.0-lab.365",
    "0.1.0-lab.366",
    "0.1.0-lab.367",
    "0.1.0-lab.368",
    "0.1.0-lab.369",
    "0.1.0-lab.370",
    "0.1.0-lab.371",
    "0.1.0-lab.372",
    "0.1.0-lab.373",
    "0.1.0-lab.374",
    "0.1.0-lab.375",
    "1.0.0",
];
/// First revision with the current report pages. The page of an older report is
/// checked against its recorded SHA-256 and is not drawn again.
const CURRENT_PAGES: usize = 374;
pub(crate) const PAGE_NOTE: &str = "This report was made by an older DiFiro. Its page matches the recorded SHA-256 and the record matches the evidence. The older page layout was not drawn again.";

fn lab_revision(version: &str) -> Result<usize> {
    RELEASE_VERSIONS
        .iter()
        .position(|v| *v == version)
        .map(|i| i + 1)
        .ok_or_else(|| Error::Invalid("Unsupported DiFiro version".into()))
}

#[test]
fn releases_are_explicit_and_contiguous() {
    assert_eq!(RELEASE_VERSIONS.last(), Some(&VERSION));
    for n in 1..=375 {
        assert_eq!(lab_revision(&format!("0.1.0-lab.{n}")).unwrap(), n);
    }
    assert_eq!(lab_revision("1.0.0").unwrap(), 376);
    for bad in [
        "1.0",
        "1.0.1",
        "1.0.0-alpha",
        "0.1.0-lab.376",
        "0.1.0-lab.0",
        "0.1.0-lab.011",
        "0.1.0-lab.999",
        "0.1.0-lab.11 ",
    ] {
        assert!(lab_revision(bad).is_err());
    }
}

const JSON_LIMIT: usize = 16384;

const SCHEMA: &str = "difiro.lab/1";
const FILES: [&str; 3] = ["manifest.json", "plan.json", "source.bin"];

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    SpaceUnknown(String),
    NoSpace(Box<batch::space::Budget>),
    Invalid(String),
    MissingAnchor,
    Stopped(batch::StopReason, batch::Prefix),
}
pub type Result<T> = std::result::Result<T, Error>;
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::Invalid(format!("JSON: {e}"))
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SpaceUnknown(e) => write!(f, "Free space on the destination not measured. {e}"),
            Self::NoSpace(b) => f.write_str(&b.shortage_message()),
            Self::Io(e) => write!(f, "Input or output error: {e}"),
            Self::Invalid(s) => f.write_str(s),
            Self::Stopped(..) => f.write_str(batch::INTERRUPTED),
            Self::MissingAnchor => f.write_str("Independent SHA-256 checksum missing"),
        }
    }
}
pub fn hash(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn ensure(ok: bool, msg: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(msg.into()))
    }
}
fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
fn label(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)
}
fn now() -> Result<u128> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid("Clock is before the UNIX epoch".into()))?
        .as_nanos())
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub case_id: String,
    pub session: String,
    pub operator: String,
    pub authority: String,
    pub host: String,
    pub source_id: String,
    pub source_name: String,
    pub profile: String,
    // Legacy REGF plans also represent "no control" with JSON null.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control: Option<tree::Control>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub root: Option<String>,
    pub size: usize,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub sha256: Option<String>,
}
// A missing field and an explicit null must not become interchangeable when
// the batch writer serializes each plan separately.
fn present<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}
fn profile_origin(id: &str) -> Option<&'static str> {
    match id {
        clock::LIVE => Some(clock::ORIGIN),
        udp6_list::LIVE => Some(udp6_list::ORIGIN),
        udp4_list::LIVE => Some(udp4_list::ORIGIN),
        tcp6_list::LIVE => Some(tcp6_list::ORIGIN),
        tcp4_list::LIVE => Some(tcp4_list::ORIGIN),
        os_version::LIVE => Some(os_version::ORIGIN),
        system_info::LIVE => Some(system_info::ORIGIN),
        timezone::LIVE => Some(timezone::ORIGIN),
        _ => None,
    }
}
impl Plan {
    fn bytes_only(&self) -> bool {
        self.profile == modules::RAW
    }
    fn is_clock(&self) -> bool {
        matches!(self.profile.as_str(), clock::PROFILE | clock::LIVE)
    }
    fn is_process_list(&self) -> bool {
        matches!(
            self.profile.as_str(),
            process_list::PROFILE
                | process_list::TIMED
                | process_list::SNAPSHOT
                | process_list::CREATION
        )
    }
    fn is_version(&self) -> bool {
        matches!(
            self.profile.as_str(),
            os_version::PROFILE | os_version::LIVE
        )
    }
    fn is_system(&self) -> bool {
        matches!(
            self.profile.as_str(),
            system_info::PROFILE | system_info::LIVE
        )
    }
    fn is_zone(&self) -> bool {
        matches!(self.profile.as_str(), timezone::PROFILE | timezone::LIVE)
    }
    fn origin(&self) -> Option<&'static str> {
        profile_origin(&self.profile)
    }
    fn is_run_list(&self) -> bool {
        matches!(
            self.profile.as_str(),
            run_list::PROFILE
                | run_list::KEYS
                | run_list::VIEWS
                | run_list::MACHINE
                | run_list::PROFILES
                | run_list::MACHINE_FULL
                | run_list::PROFILES_FULL
                | run_list::STARTUP
                | run_list::TASKS
                | run_list::SERVICES
                | run_list::SHELLEX
                | run_list::PUBLISHER
        )
    }
    fn is_service_list(&self) -> bool {
        matches!(
            self.profile.as_str(),
            service_list::PROFILE
                | service_list::UNICODE
                | service_list::PAGED
                | service_list::STATE
                | service_list::START
                | service_list::TEXT
                | service_list::GRAPH
                | service_list::LINK
        )
    }
    fn is_udp6(&self) -> bool {
        matches!(self.profile.as_str(), udp6_list::PROFILE | udp6_list::LIVE)
    }
    fn is_udp4(&self) -> bool {
        matches!(self.profile.as_str(), udp4_list::PROFILE | udp4_list::LIVE)
    }
    fn is_tcp6(&self) -> bool {
        matches!(self.profile.as_str(), tcp6_list::PROFILE | tcp6_list::LIVE)
    }
    fn is_tcp4(&self) -> bool {
        matches!(
            self.profile.as_str(),
            tcp4_list::PROFILE | tcp4_list::MIB | tcp4_list::LIVE
        )
    }
    fn supports_version(&self, version: &str) -> bool {
        let earliest = if self.profile == run_list::PUBLISHER {
            95
        } else if self.profile == run_list::SHELLEX {
            94
        } else if self.profile == run_list::SERVICES {
            93
        } else if self.profile == run_list::TASKS {
            91
        } else if self.profile == run_list::STARTUP {
            90
        } else if self.profile == run_list::MACHINE_FULL || self.profile == run_list::PROFILES_FULL
        {
            89
        } else if self.profile == run_list::PROFILES {
            88
        } else if self.profile == run_list::MACHINE {
            87
        } else if self.profile == run_list::VIEWS {
            86
        } else if self.profile == run_list::KEYS {
            85
        } else if self.profile == service_list::LINK {
            84
        } else if self.profile == service_list::GRAPH {
            83
        } else if self.profile == service_list::TEXT {
            82
        } else if self.profile == service_list::START {
            81
        } else if self.profile == service_list::STATE {
            80
        } else if self.profile == service_list::PAGED {
            79
        } else if self.profile == service_list::UNICODE {
            78
        } else if self.profile == library_search::PROFILE {
            77
        } else if self.profile == library_signature::PROFILE {
            76
        } else if self.profile == library_base::PROFILE {
            75
        } else if self.profile == library_version::PROFILE {
            74
        } else if self.profile == library_files::PROFILE {
            73
        } else if self.profile == library_visibility::PROFILE {
            72
        } else if self.profile == library_x64::PROFILE {
            71
        } else if self.profile == library_binding::PROFILE {
            70
        } else if self.profile == process_reference::PROFILE {
            69
        } else if self.profile == process_memory::PROFILE {
            68
        } else if self.profile == process_cpu::PROFILE {
            67
        } else if self.profile == process_counts::PROFILE {
            66
        } else if self.profile == pid_reuse::PROFILE {
            63
        } else if self.profile == ip_owner::PROFILE {
            62
        } else if self.profile == process_list::CREATION {
            61
        } else if self.profile == process_list::SNAPSHOT {
            60
        } else if self.profile == uptime::PROFILE {
            54
        } else if self.profile == volumes::PROFILE {
            55
        } else if self.profile == hotfixes::PROFILE {
            56
        } else if self.profile == offset::PROFILE {
            57
        } else if self.profile == process_observation::PROFILE {
            59
        } else if self.profile == timeline::PROFILE {
            58
        } else if self.profile == cpu_groups::PROFILE {
            53
        } else if self.profile == edition::PROFILE {
            52
        } else if self.profile == ip_pair::PROFILE {
            50
        } else if self.profile == udp6_list::LIVE {
            49
        } else if self.profile == udp4_list::LIVE {
            48
        } else if self.profile == tcp6_list::LIVE {
            47
        } else if self.profile == tcp4_list::LIVE {
            46
        } else if self.profile == table_retry::PROFILE {
            45
        } else if self.profile == tcp6_list::PROFILE {
            44
        } else if self.profile == udp6_list::PROFILE {
            43
        } else if self.profile == udp4_list::PROFILE {
            42
        } else if self.profile == tcp4_list::MIB {
            41
        } else if self.profile == tcp4_list::PROFILE {
            40
        } else if self.profile == run_list::PROFILE {
            39
        } else if self.profile == service_list::PROFILE {
            38
        } else if self.profile == library_list::PROFILE {
            37
        } else if self.profile == process_list::TIMED {
            36
        } else if self.is_process_list() {
            35
        } else if self.profile == os_version::LIVE {
            29
        } else if self.profile == os_version::PROFILE {
            28
        } else if self.profile == system_info::LIVE {
            27
        } else if self.profile == system_info::PROFILE {
            26
        } else if self.profile == timezone::LIVE {
            25
        } else if self.profile == timezone::PROFILE {
            24
        } else if self.profile == clock::LIVE {
            23
        } else if self.profile == clock::PROFILE {
            22
        } else if self.bytes_only() && !modules::RAW_LEGACY.contains(&self.size) {
            105
        } else if self.bytes_only() {
            5
        } else if self.profile == modules::EMPTY {
            1
        } else {
            2
        };
        lab_revision(version).is_ok_and(|v| v >= earliest)
    }
    fn readback(&self, input: storage::Input) -> Result<(String, modules::Inspection)> {
        let module = modules::resolve(&self.profile)?;
        let (len, actual, data) = if self.bytes_only() {
            let (len, actual) = input.fingerprint()?;
            (len, actual, None)
        } else {
            let data = input.read()?;
            (data.len(), hash(&data), Some(data))
        };
        ensure(len == self.size, "Copy length does not match")?;
        if let Some(expected) = &self.sha256 {
            ensure(
                *expected == actual,
                "Source SHA-256 does not match the plan",
            )?;
        }
        Ok((actual, module.inspect(self, data.as_deref())?))
    }
    fn parse(bytes: &[u8]) -> Result<Self> {
        let p: Self = serde_json::from_slice(bytes)?;
        for s in [
            &p.case_id,
            &p.session,
            &p.operator,
            &p.authority,
            &p.host,
            &p.source_id,
            &p.source_name,
        ] {
            ensure(label(s), "Missing or invalid label in the plan")?;
        }
        modules::resolve(&p.profile)?.validate(&p)?;
        Ok(p)
    }
}
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    schema: String,
    version: String,
    program_sha256: String,
    plan_sha256: String,
    source_path: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    source_mtime_unix_ns: Option<u128>,
    started_unix_ns: u128,
    finished_unix_ns: u128,
    file: String,
    bytes: usize,
    stream_sha256: String,
    readback_sha256: String,
    /// RC-10: failed reads of the original that were repeated, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    read_retries: Vec<storage::retry::ReadRetry>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "impact::present"
    )]
    impact: Option<impact::Impact>,
    layout: modules::Inspection,
}
impl Manifest {
    fn validate_clock(&self, plan: &Plan) -> Result<()> {
        if plan.profile == udp6_list::LIVE {
            ensure(
                matches!(&self.layout, modules::Inspection::Udp6(v) if v.within(self.started_unix_ns,self.finished_unix_ns)),
                "UDP IPv6 read outside the acquisition interval",
            )?;
        } else if plan.profile == udp4_list::LIVE {
            ensure(
                matches!(&self.layout, modules::Inspection::Udp4(v) if v.within(self.started_unix_ns,self.finished_unix_ns)),
                "UDP IPv4 read outside the acquisition interval",
            )?;
        } else if plan.profile == tcp6_list::LIVE {
            ensure(
                matches!(&self.layout, modules::Inspection::Tcp6(v) if v.within(self.started_unix_ns,self.finished_unix_ns)),
                "TCP IPv6 read outside the acquisition interval",
            )?;
        } else if plan.profile == tcp4_list::LIVE {
            ensure(
                matches!(&self.layout, modules::Inspection::Tcp4(v)
                if v.within(self.started_unix_ns, self.finished_unix_ns)),
                "TCP IPv4 read outside the acquisition interval",
            )?;
        } else if plan.profile == os_version::LIVE {
            ensure(
                matches!(&self.layout, modules::Inspection::Version(info)
                if info.within(self.started_unix_ns, self.finished_unix_ns)),
                "Version read outside the acquisition interval",
            )?;
        } else if plan.profile == system_info::LIVE {
            ensure(
                matches!(&self.layout, modules::Inspection::System(info)
                if info.within(self.started_unix_ns, self.finished_unix_ns)),
                "System read outside the acquisition interval",
            )?;
        } else if plan.profile == timezone::LIVE {
            ensure(
                matches!(&self.layout, modules::Inspection::Zone(zone)
                if zone.within(self.started_unix_ns, self.finished_unix_ns)),
                "Time zone read outside the acquisition interval",
            )?;
        } else if plan.profile == clock::LIVE {
            ensure(
                matches!(&self.layout, modules::Inspection::Clock(pair)
                if pair.within(self.started_unix_ns, self.finished_unix_ns)),
                "FILETIME reads outside the acquisition interval. The clock may have changed",
            )?;
        }
        Ok(())
    }
}
#[derive(Serialize, Debug)]
pub struct Outcome {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) process_tree: Option<process_list::Tree>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger: Option<custody::Ledger>,
    pub checks: Checks,
    pub scope: &'static str,
    pub manifest_sha256: String,
    /// RC-08: times and attributes of the original before and after the copy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original: Option<original::Pair>,
    /// RC-09: whether the security descriptor of the original was readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_security: Option<original::Security>,
    pub plan: Plan,
    pub manifest: Manifest,
}
/// Describes the checks actually completed. No global "verified" field.
#[derive(Serialize, Debug)]
pub struct Checks {
    pub inventory: &'static str,
    pub byte_integrity: &'static str,
    pub source_pattern: &'static str,
    pub format: &'static str,
    pub content: &'static str,
    pub structure: &'static str,
    pub reference: &'static str,
    pub source_identity: &'static str,
    pub key_tree: &'static str,
    pub custody: &'static str,
    pub time: &'static str,
}
fn inventory(dir: &Path) -> Result<()> {
    let mut list = storage::entries(dir)?
        .take(FILES.len() + 1)
        .map(|e| e.map(|x| x.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    list.sort();
    ensure(
        list.iter().eq(FILES.iter().map(std::ffi::OsStr::new)),
        "Package missing, excess, or not closed",
    )
}
enum Source<'a> {
    File(&'a Path),
    Clock(&'a mut clock::Reader<'a>),
    Udp6(&'a mut ip_live::Reader<'a>),
    Udp4(&'a mut ip_live::Reader<'a>),
    Tcp6(&'a mut ip_live::Reader<'a>),
    Tcp4(&'a mut ip_live::Reader<'a>),
    Version(&'a mut os_version::Reader<'a>),
    System(&'a mut system_info::Reader<'a>),
    Zone(&'a mut timezone::Reader<'a>),
}

fn stage(
    dir: &Path,
    source: &mut Source<'_>,
    raw: Vec<u8>,
    stop: &mut batch::CheckStop<'_>,
) -> Result<Outcome> {
    let start = now()?;
    ensure(raw.len() <= JSON_LIMIT, "Plan limit exceeded")?;
    let plan = Plan::parse(&raw)?;
    write_new(&dir.join("plan.json"), &raw)?;
    let payload = dir.join("source.bin");
    let mut original = None;
    let mut original_security = None;
    let mut read_retries = Vec::new();
    let (source_path, stream_sha256, mtime, written) = match source {
        Source::Clock(reader) => {
            ensure(plan.profile == clock::LIVE, "Invalid clock profile")?;
            let (digest, written) = storage::observe(&payload, *reader, 2, stop)?;
            (clock::ORIGIN.to_owned(), digest, None, written)
        }
        Source::Udp6(reader) => {
            ensure(plan.profile == udp6_list::LIVE, "Invalid UDP IPv6 profile")?;
            let (digest, written) = storage::observe(&payload, *reader, 1, stop)?;
            (udp6_list::ORIGIN.to_owned(), digest, None, written)
        }
        Source::Udp4(reader) => {
            ensure(plan.profile == udp4_list::LIVE, "Invalid UDP IPv4 profile")?;
            let (digest, written) = storage::observe(&payload, *reader, 1, stop)?;
            (udp4_list::ORIGIN.to_owned(), digest, None, written)
        }
        Source::Tcp6(reader) => {
            ensure(plan.profile == tcp6_list::LIVE, "Invalid TCP IPv6 profile")?;
            let (digest, written) = storage::observe(&payload, *reader, 1, stop)?;
            (tcp6_list::ORIGIN.to_owned(), digest, None, written)
        }
        Source::Tcp4(reader) => {
            ensure(plan.profile == tcp4_list::LIVE, "Invalid TCP IPv4 profile")?;
            let (digest, written) = storage::observe(&payload, *reader, 1, stop)?;
            (tcp4_list::ORIGIN.to_owned(), digest, None, written)
        }
        Source::Version(reader) => {
            ensure(plan.profile == os_version::LIVE, "Invalid version profile")?;
            let (digest, written) = storage::observe(&payload, *reader, 1, stop)?;
            (os_version::ORIGIN.to_owned(), digest, None, written)
        }
        Source::System(reader) => {
            ensure(plan.profile == system_info::LIVE, "Invalid system profile")?;
            let (digest, written) = storage::observe(&payload, *reader, 1, stop)?;
            (system_info::ORIGIN.to_owned(), digest, None, written)
        }
        Source::Zone(reader) => {
            ensure(plan.profile == timezone::LIVE, "Invalid time zone profile")?;
            let (digest, written) = storage::observe(&payload, *reader, 1, stop)?;
            (timezone::ORIGIN.to_owned(), digest, None, written)
        }
        Source::File(source) => {
            ensure(
                plan.origin().is_none(),
                "A live read requires a session plan. File not allowed",
            )?;
            ensure(
                source.file_name() == Some(std::ffi::OsStr::new(&plan.source_name)),
                "Source name does not match the plan",
            )?;
            let source = storage::input(source, plan.size)?;
            let source_path = source
                .canonical_path()?
                .into_os_string()
                .into_string()
                .map_err(|_| Error::Invalid("Path is not valid UTF-8".into()))?;
            ensure(
                source_path.len() <= 2048 && !source_path.chars().any(char::is_control),
                "Unsupported path",
            )?;
            let (digest, mtime, pair, security, written, retries) =
                storage::copy(source, &payload, plan.size, stop)?;
            read_retries = retries;
            ensure(
                pair.matches_unix_ns(mtime),
                "Original write time does not match FILE_BASIC_INFO",
            )?;
            original = Some(pair);
            original_security = Some(security);
            (source_path, digest, Some(mtime), written)
        }
    };
    let (readback_sha256, layout) = plan.readback(written)?;
    ensure(stream_sha256 == readback_sha256, "Mismatch after rereading")?;
    let program_sha256 = storage::program_hash()?;
    let manifest = Manifest {
        schema: SCHEMA.into(),
        version: VERSION.into(),
        program_sha256,
        plan_sha256: hash(&raw),
        source_path,
        source_mtime_unix_ns: mtime,
        started_unix_ns: start,
        finished_unix_ns: now()?,
        file: "source.bin".into(),
        bytes: plan.size,
        stream_sha256,
        readback_sha256,
        read_retries,
        impact: Some(impact::Impact::for_plan(&plan)),
        layout,
    };
    manifest.validate_clock(&plan)?;
    // TCP6 binds two 128-bit addresses and the complete remote field per row.
    // Avoid exceeding the existing readback limit with pretty-printed arrays.
    let encoded = if plan.is_tcp6()
        || matches!(
            plan.profile.as_str(),
            ip_pair::PROFILE
                | ip_owner::PROFILE
                | pid_reuse::PROFILE
                | library_search::PROFILE
                | service_list::UNICODE
                | service_list::PAGED
                | service_list::STATE
                | service_list::START
                | service_list::TEXT
                | service_list::GRAPH
                | service_list::LINK
                | run_list::KEYS
                | run_list::VIEWS
                | run_list::MACHINE
                | run_list::PROFILES
                | run_list::MACHINE_FULL
                | run_list::PROFILES_FULL
                | run_list::STARTUP
                | run_list::TASKS
                | run_list::SERVICES
                | run_list::SHELLEX
                | run_list::PUBLISHER
        ) {
        serde_json::to_vec(&manifest)?
    } else {
        serde_json::to_vec_pretty(&manifest)?
    };
    ensure(encoded.len() <= JSON_LIMIT, "File manifest is too large")?;
    write_new(&dir.join("manifest.json"), &encoded)?;
    storage::sync_dir(dir)?;
    let mut result = verify(dir, &hash(&encoded))?;
    result.scope = if plan.bytes_only() {
        "bytes_unanchored"
    } else {
        "copied_unanchored"
    };
    result.checks.reference = "local_only";
    result.original = original;
    result.original_security = original_security;
    Ok(result)
}
pub fn capture(source: &Path, plan: &Path, dir: &Path) -> Result<Outcome> {
    let source = storage::local(source)?;
    let plan = storage::local(plan)?;
    #[cfg(windows)]
    storage::output_tree(dir, "manifest.json")?;
    capture_input(Source::File(&source), &plan, dir, None, &mut || None)
}
fn capture_input(
    source: Source<'_>,
    plan: &Path,
    dir: &Path,
    input: Option<Vec<u8>>,
    stop: &mut batch::CheckStop<'_>,
) -> Result<Outcome> {
    #[cfg(windows)]
    let parent = storage::Tree::parent(dir)?;
    storage::new_dir(dir)?;
    #[cfg(windows)]
    let held = storage::Tree::hold(dir)?;
    #[cfg(windows)]
    parent.check()?;
    let result = capture_in_dir(source, plan, dir, input, stop);
    #[cfg(windows)]
    held.check()?;
    result
}

// The caller created the directory and retains its handle even on a failed item.
fn capture_in_dir(
    mut source: Source<'_>,
    plan: &Path,
    dir: &Path,
    input: Option<Vec<u8>>,
    stop: &mut batch::CheckStop<'_>,
) -> Result<Outcome> {
    let raw = input.map_or_else(|| read(plan, JSON_LIMIT), Ok);
    match raw.and_then(|data| stage(dir, &mut source, data, stop)) {
        Ok(x) => Ok(x),
        Err(e) => {
            #[cfg(all(test, target_os = "linux"))]
            batch::before_log();
            let failure = serde_json::json!({
                "state": if matches!(e, Error::Stopped(..)) { "interrupted" } else { "incomplete" },
                "version": VERSION,
                "error": e.to_string(),
                "source": match &source {
                    Source::File(path) => path.to_string_lossy(),
                    Source::Clock(_) => clock::ORIGIN.into(),
                    Source::Udp6(_) => udp6_list::ORIGIN.into(),
                    Source::Udp4(_) => udp4_list::ORIGIN.into(),
                    Source::Tcp6(_) => tcp6_list::ORIGIN.into(),
                    Source::Tcp4(_) => tcp4_list::ORIGIN.into(),
                    Source::Version(_) => os_version::ORIGIN.into(),
                    Source::System(_) => system_info::ORIGIN.into(),
                    Source::Zone(_) => timezone::ORIGIN.into(),
                },
                "plan": plan.to_string_lossy(),
                "unix_ns": now().ok().map(|n| n.to_string()),
                "retained_bytes": storage::metadata(&dir.join("source.bin")).ok().map(|m|m.len())
            });
            if let Err(log) = write_new(
                &dir.join("failure.json"),
                &serde_json::to_vec_pretty(&failure)?,
            ) {
                return Err(Error::Io(io::Error::other(format!(
                    "{e}. Log error: {log}"
                ))));
            }
            storage::sync_dir(dir)?;
            Err(e)
        }
    }
}
pub fn verify(dir: &Path, anchor: &str) -> Result<Outcome> {
    if anchor.is_empty() {
        return Err(Error::MissingAnchor);
    }
    ensure(digest(anchor), "Invalid reference checksum format")?;
    #[cfg(windows)]
    let held = storage::Tree::hold(dir)?;
    inventory(dir)?;
    let raw = read(&dir.join("manifest.json"), JSON_LIMIT)?;
    ensure(
        hash(&raw) == anchor,
        "Manifest replaced or reference checksum invalid",
    )?;
    let mut m: Manifest = serde_json::from_slice(&legacy::current(&raw))?;
    let raw_plan = read(&dir.join("plan.json"), JSON_LIMIT)?;
    ensure(hash(&raw_plan) == m.plan_sha256, "Plan changed")?;
    let plan = Plan::parse(&raw_plan)?;
    let live = plan.origin().is_some();
    let valid_source = if let Some(origin) = plan.origin() {
        m.source_path == origin && m.source_mtime_unix_ns.is_none()
    } else {
        source_matches(&m.source_path, &plan.source_name) && m.source_mtime_unix_ns.is_some()
    };
    ensure(m.schema == SCHEMA, "Unsupported package format")?;
    lab_revision(&m.version)?;
    ensure(
        valid_source
            && plan.supports_version(&m.version)
            && m.file == "source.bin"
            && digest(&m.program_sha256)
            && m.finished_unix_ns >= m.started_unix_ns
            && !m.source_path.trim().is_empty()
            && !m.source_path.chars().any(char::is_control),
        "Inconsistent manifest metadata",
    )?;
    ensure(m.bytes == plan.size, "Copy length does not match")?;
    ensure(
        (m.read_retries.is_empty()
            || (!live && lab_revision(&m.version)? >= lab_revision("0.1.0-lab.103")?))
            && storage::retry::valid(
                &m.read_retries,
                m.bytes,
                m.started_unix_ns,
                m.finished_unix_ns,
            ),
        "Inconsistent record of read retries",
    )?;
    ensure(
        m.impact
            == (lab_revision(&m.version)? >= impact::FIRST)
                .then(|| impact::Impact::for_plan(&plan)),
        "Impact declaration missing or inconsistent in the manifest",
    )?;
    let (actual, mut inspected) =
        plan.readback(storage::input(&dir.join("source.bin"), plan.size)?)?;
    if lab_revision(&m.version)? <= modules::SWAPPED_SCOPES {
        inspected.swap_scopes();
    }
    ensure(
        actual == m.stream_sha256 && actual == m.readback_sha256,
        "Copy SHA-256 does not match",
    )?;
    let described = if lab_revision(&m.version)? < CURRENT_PAGES {
        legacy::same(&m.layout, &inspected)?
    } else {
        inspected == m.layout
    };
    ensure(described, "Structure description discrepancy")?;
    m.layout = inspected;
    m.validate_clock(&plan)?;
    let raw_copy = plan.bytes_only();
    let descriptor = modules::resolve(&plan.profile)?.descriptor();
    inventory(dir)?;
    #[cfg(windows)]
    held.check()?;
    Ok(Outcome {
        process_tree: match &m.layout {
            modules::Inspection::Processes(p) => Some(p.tree()),
            _ => None,
        },
        ledger: None,
        checks: Checks {
            inventory: "exact",
            byte_integrity: if raw_copy || live {
                "matches_manifest_only"
            } else {
                "matches_plan_and_manifest"
            },
            source_pattern: if raw_copy || live {
                "absent"
            } else {
                "sha256_matched"
            },
            format: descriptor.format,
            content: if raw_copy {
                "not_examined"
            } else {
                "profile_subset_only"
            },
            structure: descriptor.structure,
            reference: "matches_supplied_hash",
            source_identity: "declared_only",
            key_tree: descriptor.key_tree,
            custody: "not_confirmed",
            time: "local_clock_unconfirmed",
        },
        scope: if plan.profile == uptime::PROFILE {
            "uptime_unconfirmed"
        } else if plan.profile == volumes::PROFILE {
            "volumes_unconfirmed"
        } else if plan.profile == hotfixes::PROFILE {
            "hotfixes_unconfirmed"
        } else if plan.profile == offset::PROFILE {
            "offset_unconfirmed"
        } else if plan.profile == process_observation::PROFILE {
            "process_observation_unconfirmed"
        } else if plan.profile == timeline::PROFILE {
            "timeline_unconfirmed"
        } else if plan.profile == cpu_groups::PROFILE {
            "cpu_groups_unconfirmed"
        } else if plan.profile == edition::PROFILE {
            "edition_unconfirmed"
        } else if plan.profile == library_search::PROFILE {
            "library_search_unconfirmed"
        } else if plan.profile == library_signature::PROFILE {
            "library_signature_unconfirmed"
        } else if plan.profile == library_base::PROFILE {
            "library_base_unconfirmed"
        } else if plan.profile == library_version::PROFILE {
            "library_version_unconfirmed"
        } else if plan.profile == library_files::PROFILE {
            "library_files_unconfirmed"
        } else if plan.profile == library_visibility::PROFILE {
            "library_visibility_unconfirmed"
        } else if plan.profile == library_x64::PROFILE {
            "library_x64_unconfirmed"
        } else if plan.profile == library_binding::PROFILE {
            "library_binding_unconfirmed"
        } else if plan.profile == process_reference::PROFILE {
            "process_reference_unconfirmed"
        } else if plan.profile == process_memory::PROFILE {
            "process_memory_unconfirmed"
        } else if plan.profile == process_cpu::PROFILE {
            "process_cpu_unconfirmed"
        } else if plan.profile == process_counts::PROFILE {
            "process_counts_unconfirmed"
        } else if plan.profile == pid_reuse::PROFILE {
            "pid_reuse_unconfirmed"
        } else if plan.profile == ip_owner::PROFILE {
            "ip_owner_unconfirmed"
        } else if plan.profile == ip_pair::PROFILE {
            "ip_pair_unconfirmed"
        } else if plan.profile == table_retry::PROFILE {
            "table_retry_unconfirmed"
        } else if plan.is_tcp6() {
            "tcp6_list_unconfirmed"
        } else if plan.is_udp6() {
            "udp6_list_unconfirmed"
        } else if plan.is_udp4() {
            "udp4_list_unconfirmed"
        } else if plan.is_tcp4() {
            "tcp4_list_unconfirmed"
        } else if plan.is_run_list() {
            "run_list_unconfirmed"
        } else if plan.is_service_list() {
            "service_list_unconfirmed"
        } else if plan.profile == library_list::PROFILE {
            "library_list_unconfirmed"
        } else if plan.is_process_list() {
            "process_list_unconfirmed"
        } else if plan.is_version() {
            "os_version_unconfirmed"
        } else if plan.is_system() {
            "system_info_unconfirmed"
        } else if plan.is_zone() {
            "timezone_unconfirmed"
        } else if plan.is_clock() {
            "clock_unconfirmed"
        } else if raw_copy {
            "bytes_only"
        } else {
            "matches_reference_only"
        },
        manifest_sha256: anchor.into(),
        original: None,
        original_security: None,
        plan,
        manifest: m,
    })
}

// Stored paths are descriptive. A verifier never opens the recorded path.
// Account for Windows drive and extended paths when checking a copy on Linux.
fn source_matches(path: &str, name: &str) -> bool {
    if path.starts_with('/') {
        return path.rsplit('/').next() == Some(name);
    }
    let b = path.as_bytes();
    (path.starts_with(r"\\")
        || (b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == 92))
        && path.rsplit(char::from(92)).next() == Some(name)
}
