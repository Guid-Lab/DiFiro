//! Windows sources of the live readings. Elsewhere every source answers
//! with an error, so the readings themselves stay the same code.
pub use difiro_disk_space::live_audit as audit;
pub use difiro_disk_space::live_details as details;
pub use difiro_disk_space::live_dump as dump;
pub use difiro_disk_space::live_environment::{self as variables, Names};
pub use difiro_disk_space::live_firmware as firmware;
pub use difiro_disk_space::live_http as http;
pub use difiro_disk_space::live_job as job;
pub use difiro_disk_space::live_ldap as ldap;
pub use difiro_disk_space::live_logons as logons;
pub use difiro_disk_space::live_memory::{Space, command_line};
pub use difiro_disk_space::live_stack as stack;
pub use difiro_disk_space::live_waits as waits;
#[cfg(windows)]
pub use difiro_disk_space::{
    devices::{Device, devices},
    drive_type,
    drives::{Drive, drives, memory, since_start},
    events,
    folder::{Entry, folder},
    live_modules::{Module, modules, names},
    live_processes::image,
    registry::{Key, Root, Subkey, Value, expand},
    system_library,
    trust::{Checker, Signature},
    uptime_source,
};

#[cfg(not(windows))]
pub use none::*;

/// Whether a file is only in the cloud, so that reading it would download it.
pub fn cloud(m: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    let attributes = std::os::windows::fs::MetadataExt::file_attributes(m);
    #[cfg(not(windows))]
    let attributes = u32::from(m.is_symlink());
    // Offline, recall on open and recall on data access.
    attributes & (0x1000 | 0x4_0000 | 0x40_0000) != 0
}

#[cfg(not(windows))]
mod none {
    const NO: u32 = 50;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Root {
        ClassesRoot,
        CurrentUser,
        LocalMachine,
        Users,
    }
    pub struct Key(());
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Value {
        pub name: String,
        pub kind: u32,
        pub data: Vec<u8>,
        pub size: u32,
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Subkey {
        pub name: String,
        pub written: u64,
    }
    impl Key {
        pub fn open(_: Root, _: &str) -> Result<Self, u32> {
            Err(NO)
        }
        pub fn open32(_: Root, _: &str) -> Result<Self, u32> {
            Err(NO)
        }
        pub fn child(&self, _: &str) -> Result<Self, u32> {
            Err(NO)
        }
        pub fn info(&self) -> Result<(u32, u32, u64), u32> {
            Err(NO)
        }
        pub fn subkeys(&self) -> Result<Vec<Subkey>, u32> {
            Err(NO)
        }
        pub fn values(&self) -> Result<Vec<Value>, u32> {
            Err(NO)
        }
        pub fn values_without(&self, _: impl Fn(&str) -> bool) -> Result<Vec<Value>, u32> {
            Err(NO)
        }
        pub fn value(&self, _: &str) -> Result<Option<Value>, u32> {
            Err(NO)
        }
    }
    pub fn expand(text: &str) -> String {
        text.to_owned()
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Device {
        pub id: String,
        pub connected: bool,
        pub description: Option<String>,
        pub friendly_name: Option<String>,
        pub manufacturer: Option<String>,
        pub service: Option<String>,
        pub class: Option<String>,
        pub location: Option<String>,
        pub installed: Option<u64>,
        pub first_installed: Option<u64>,
        pub last_arrival: Option<u64>,
        pub last_removal: Option<u64>,
    }
    pub fn devices(_: &str) -> Result<Vec<Device>, u32> {
        Err(NO)
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Drive {
        pub letter: char,
        pub kind: u32,
        pub volume: Result<(String, String, u32), u32>,
        pub space: Result<(u64, u64), u32>,
    }
    pub fn drives() -> Vec<Drive> {
        Vec::new()
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Entry {
        pub name: String,
        pub created: u64,
        pub accessed: u64,
        pub modified: u64,
        pub changed: u64,
        pub size: u64,
        pub attributes: u32,
        pub tag: Option<u32>,
        pub id: u64,
    }
    pub fn folder(_: &std::path::Path, _: usize) -> Result<(Vec<Entry>, bool), u32> {
        Err(NO)
    }
    pub fn drive_type(_: u8) -> std::io::Result<u32> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
    pub fn uptime_source() -> &'static str {
        "GetTickCount64"
    }
    pub fn since_start() -> u64 {
        0
    }
    pub struct Checker(());
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Signature {
        pub verdict: Option<u32>,
        pub signer: Option<String>,
        pub catalog: Option<String>,
    }
    impl Checker {
        pub fn new() -> std::io::Result<Self> {
            Err(std::io::ErrorKind::Unsupported.into())
        }
        pub fn check(&self, _: &str) -> std::io::Result<Signature> {
            Err(std::io::ErrorKind::Unsupported.into())
        }
    }
    pub struct Module {
        pub base: u64,
        pub size: u32,
        pub name: String,
        pub path: String,
    }
    pub fn modules(_: u32) -> Result<(u64, Result<Vec<Module>, u32>), u32> {
        Err(NO)
    }
    pub fn image(_: u32) -> Result<(u64, Result<String, u32>), u32> {
        Err(NO)
    }
    pub fn names(_: &str) -> Result<[Option<String>; 2], u32> {
        Err(NO)
    }
    pub fn memory() -> Option<u64> {
        None
    }

    pub mod events {
        use std::io;
        #[derive(Debug, Clone, Default, PartialEq, Eq)]
        pub struct Event {
            pub provider: String,
            pub event_id: u32,
            pub version: u32,
            pub level: u32,
            pub task: u32,
            pub opcode: u32,
            pub keywords: u64,
            pub time: u64,
            pub record: u64,
            pub pid: Option<u32>,
            pub tid: Option<u32>,
            pub channel: String,
            pub computer: String,
            pub user: Option<String>,
            pub data: Vec<String>,
        }
        fn no<T>() -> io::Result<T> {
            Err(io::ErrorKind::Unsupported.into())
        }
        pub fn registered(_: &mut Vec<String>) -> io::Result<()> {
            no()
        }
        pub fn newest(_: &str, _: &str, _: usize, _: bool) -> io::Result<Vec<Event>> {
            no()
        }
        pub fn xml(_: &str, _: &str) -> io::Result<Option<String>> {
            no()
        }
        pub fn each_document(_: &str, _: &str, _: impl FnMut(String) -> bool) -> io::Result<()> {
            no()
        }
        pub fn documents(_: &str, _: &str, _: usize) -> io::Result<Vec<String>> {
            no()
        }
    }
}

/// Text of a registry value: REG_SZ, REG_EXPAND_SZ as stored, numbers in
/// decimal, lists joined, the rest as hexadecimal bytes.
pub fn shown(v: &Value) -> String {
    let d = crate::hive::values::decode(v.kind, &v.data);
    if let Some(t) = d.text {
        return t;
    }
    if let Some(all) = d.strings {
        return all.join("; ");
    }
    if let Some(n) = d.number {
        return n;
    }
    const BYTES: usize = 64;
    let mut out: Vec<String> = v
        .data
        .iter()
        .take(BYTES)
        .map(|b| format!("{b:02x}"))
        .collect();
    if v.data.len() > BYTES {
        out.push(format!("… ({} bytes)", v.size));
    }
    out.join(" ")
}

pub fn text(key: &Key, name: &str) -> Option<String> {
    let v = key.value(name).ok()??;
    Some(shown(&v)).filter(|t| !t.is_empty())
}

pub fn number(key: &Key, name: &str) -> Option<u64> {
    text(key, name)?.parse().ok()
}
