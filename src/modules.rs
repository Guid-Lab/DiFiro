//! Built-in profiles. External plans select a descriptor, never executable code.
use crate::{Error, Plan, Result, ensure, regf, tree};
use serde::{Deserialize, Serialize};

// Derived struct deserialization also accepts positional arrays. The manifest
// requires named fields and rejects duplicates before comparing to the bytes.
pub(crate) fn object<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<T, D::Error> {
    struct Named<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Named<T> {
        type Value = T;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object with named fields")
        }

        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            map: M,
        ) -> std::result::Result<T, M::Error> {
            T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }
    d.deserialize_map(Named(std::marker::PhantomData))
}

// Keep historical REGF objects byte-compatible. Only the exact marker is
// permitted for the new profile. No generic "unknown" fallback.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(untagged)]
pub enum Inspection {
    Regf(regf::Layout),
    Bytes(ByteScope),
    Clock(#[serde(deserialize_with = "object")] crate::clock::Interval),
    LibrarySearch(#[serde(deserialize_with = "object")] Box<crate::library_search::Snapshot>),
    LibrarySignature(#[serde(deserialize_with = "object")] Box<crate::library_signature::Snapshot>),
    LibraryBase(#[serde(deserialize_with = "object")] Box<crate::library_base::Snapshot>),
    LibraryVersion(#[serde(deserialize_with = "object")] Box<crate::library_version::Snapshot>),
    LibraryFiles(#[serde(deserialize_with = "object")] Box<crate::library_files::Snapshot>),
    Visibility(#[serde(deserialize_with = "object")] Box<crate::library_visibility::Snapshot>),
    X64(#[serde(deserialize_with = "object")] Box<crate::library_x64::Snapshot>),
    Binding(#[serde(deserialize_with = "object")] Box<crate::library_binding::Snapshot>),
    Reference(#[serde(deserialize_with = "object")] Box<crate::process_reference::Snapshot>),
    Memory(#[serde(deserialize_with = "object")] Box<crate::process_memory::Snapshot>),
    Cpu(#[serde(deserialize_with = "object")] Box<crate::process_cpu::Snapshot>),
    Counts(#[serde(deserialize_with = "object")] Box<crate::process_counts::Snapshot>),
    Reuse(#[serde(deserialize_with = "object")] Box<crate::pid_reuse::Snapshot>),
    Owner(#[serde(deserialize_with = "object")] Box<crate::ip_owner::Snapshot>),
    Pair(#[serde(deserialize_with = "object")] Box<crate::ip_pair::Snapshot>),
    Edition(#[serde(deserialize_with = "object")] crate::edition::Snapshot),
    CpuGroups(#[serde(deserialize_with = "object")] crate::cpu_groups::Snapshot),
    Volumes(#[serde(deserialize_with = "object")] crate::volumes::Snapshot),
    Hotfixes(#[serde(deserialize_with = "object")] crate::hotfixes::Snapshot),
    Offset(#[serde(deserialize_with = "object")] crate::offset::Snapshot),
    ProcessObservation(#[serde(deserialize_with = "object")] crate::process_observation::Snapshot),
    Timeline(#[serde(deserialize_with = "object")] crate::timeline::Snapshot),
    Uptime(#[serde(deserialize_with = "object")] crate::uptime::Snapshot),
    Retry(#[serde(deserialize_with = "object")] crate::table_retry::Snapshot),
    Tcp6(#[serde(deserialize_with = "object")] crate::tcp6_list::Snapshot),
    Udp6(#[serde(deserialize_with = "object")] crate::udp6_list::Snapshot),
    Udp4(#[serde(deserialize_with = "object")] crate::udp4_list::Snapshot),
    Tcp4(#[serde(deserialize_with = "object")] crate::tcp4_list::Snapshot),
    Run(#[serde(deserialize_with = "object")] crate::run_list::Snapshot),
    Services(#[serde(deserialize_with = "object")] crate::service_list::Snapshot),
    Libraries(#[serde(deserialize_with = "object")] crate::library_list::Snapshot),
    Processes(#[serde(deserialize_with = "object")] crate::process_list::Snapshot),
    Version(#[serde(deserialize_with = "object")] crate::os_version::Snapshot),
    System(#[serde(deserialize_with = "object")] crate::system_info::Snapshot),
    Zone(#[serde(deserialize_with = "object")] crate::timezone::Snapshot),
}
/// Last revision that read IPv6 scope IDs in network order. Its manifests
/// keep the values as written, so a check must compare them the same way.
pub(crate) const SWAPPED_SCOPES: usize = 371;
impl Inspection {
    pub(crate) fn swap_scopes(&mut self) {
        match self {
            Self::Tcp6(s) => s.swap_scopes(),
            Self::Udp6(s) => s.swap_scopes(),
            Self::Pair(s) => s.swap_scopes(),
            Self::Owner(s) => s.swap_scopes(),
            _ => {}
        }
    }
}
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(rename_all = "snake_case", try_from = "String")]
pub enum ByteScope {
    BytesOnlyV1,
}
// Serde also accepts an externally tagged unit variant as an object.
// The manifest permits exactly one JSON string here.
impl TryFrom<String> for ByteScope {
    type Error = &'static str;
    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        match value.as_str() {
            "bytes_only_v1" => Ok(Self::BytesOnlyV1),
            _ => Err("Invalid byte check marker"),
        }
    }
}
pub const RAW: &str = "file-bytes-v1";
/// RC-12: largest bytes-only copy, from lab revision 105. Earlier revisions
/// accepted 1 B to 16 MiB. The copy is streamed in 64 KiB blocks, so memory
/// does not grow with the file. Free space is checked separately (RC-04).
pub const RAW_MAX: usize = limit(1 << 40);
/// A size limit that a 32-bit program lowers to what it can count: below
/// 4 GiB per file. A larger file is refused, never cut.
pub(crate) const fn limit(bytes: u64) -> usize {
    if bytes > usize::MAX as u64 {
        usize::MAX
    } else {
        bytes as usize
    }
}
/// RC-12: the range accepted before lab revision 105.
pub(crate) const RAW_LEGACY: std::ops::RangeInclusive<usize> = 1..=16 * 1024 * 1024;

#[derive(Serialize, Debug)]
pub struct Descriptor {
    pub id: &'static str,
    pub name: &'static str,
    pub format: &'static str,
    pub structure: &'static str,
    pub key_tree: &'static str,
    pub driver_required: bool,
    pub scope: &'static str,
}

pub trait Module: Sync {
    fn descriptor(&self) -> &'static Descriptor;
    fn validate(&self, plan: &Plan) -> Result<()>;
    fn inspect(&self, plan: &Plan, bytes: Option<&[u8]>) -> Result<Inspection>;
}

struct Hive(&'static Descriptor);
pub const EMPTY: &str = "regf-layout-v1";
pub(crate) const SINGLE: &str = "regf-dword-v1";
static EMPTY_HIVE: Hive = Hive(&Descriptor {
    id: EMPTY,
    name: "REGF · empty root",
    format: "REGF 1.5",
    structure: "empty_root_layout_only",
    key_tree: "not_examined",
    driver_required: false,
    scope: "synthetic",
});
static DWORD_HIVE: Hive = Hive(&Descriptor {
    id: SINGLE,
    name: "REGF · DWORD value",
    format: "REGF 1.5",
    structure: "one_dword_layout",
    key_tree: "one_path_matched",
    driver_required: false,
    scope: "synthetic",
});
struct Raw;
impl Module for Raw {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: RAW,
            name: "File · bytes only, no reference",
            format: "unknown",
            structure: "not_examined",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }
    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.root.is_none() && p.control.is_none() && p.sha256.is_none(),
            "A copy without a reference does not accept REGF fields or a source checksum",
        )?;
        // A 32-bit Plan cannot represent a size above RAW_MAX.
        #[cfg(target_pointer_width = "64")]
        ensure(p.size <= RAW_MAX, "Copy size not allowed")?;
        ensure(
            crate::batch::portable(&p.source_name),
            "File name not allowed",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        ensure(bytes.is_none(), "Inconsistent check mode")?;
        Ok(Inspection::Bytes(ByteScope::BytesOnlyV1))
    }
}
static MODULES: [&dyn Module; 69] = [
    &EMPTY_HIVE,
    &DWORD_HIVE,
    &Raw,
    &crate::clock::ClockPair,
    &crate::clock::LiveClock,
    &crate::timezone::ZoneSample,
    &crate::timezone::LiveZone,
    &crate::system_info::SystemSample,
    &crate::system_info::LiveSystem,
    &crate::os_version::VersionSample,
    &crate::os_version::LiveVersion,
    &crate::process_list::ProcessSample::Basic,
    &crate::process_list::ProcessSample::Timed,
    &crate::process_list::ProcessSample::Creation,
    &crate::process_list::SnapshotSample,
    &crate::library_list::LibrarySample,
    &crate::service_list::ServiceSample::Ascii,
    &crate::service_list::ServiceSample::Unicode,
    &crate::service_list::ServiceSample::Paged,
    &crate::service_list::ServiceSample::State,
    &crate::service_list::ServiceSample::Start,
    &crate::service_list::ServiceSample::Text,
    &crate::service_list::ServiceSample::Graph,
    &crate::service_list::ServiceSample::Link,
    &crate::run_list::RunSample::Legacy,
    &crate::run_list::RunSample::Keys,
    &crate::run_list::RunSample::Views,
    &crate::run_list::Machine::<false>,
    &crate::run_list::Profiles::<false>,
    &crate::run_list::Machine::<true>,
    &crate::run_list::Profiles::<true>,
    &crate::run_list::Startup,
    &crate::run_list::Tasks,
    &crate::run_list::Services,
    &crate::run_list::ShellExtensions,
    &crate::run_list::Publisher,
    &crate::tcp4_list::Tcp4Sample::<false>,
    &crate::tcp4_list::Tcp4Sample::<true>,
    &crate::tcp4_list::LocalTable,
    &crate::edition::EditionSample,
    &crate::cpu_groups::CpuGroups,
    &crate::volumes::Volumes,
    &crate::hotfixes::Hotfixes,
    &crate::offset::Offset,
    &crate::process_observation::ProcessObservation,
    &crate::timeline::Timeline,
    &crate::uptime::Uptime,
    &crate::library_search::LibrarySearch,
    &crate::library_signature::LibrarySignature,
    &crate::library_base::LibraryBase,
    &crate::library_version::LibraryVersion,
    &crate::library_files::LibraryFiles,
    &crate::library_visibility::Visibility,
    &crate::library_x64::X64,
    &crate::library_binding::Binding,
    &crate::process_reference::Reference,
    &crate::process_memory::Memory,
    &crate::process_cpu::Cpu,
    &crate::process_counts::Counts,
    &crate::pid_reuse::Reuse,
    &crate::ip_owner::Owner,
    &crate::ip_pair::Pair,
    &crate::table_retry::RetrySample,
    &crate::tcp6_list::Tcp6Sample,
    &crate::tcp6_list::LocalTable,
    &crate::udp6_list::Udp6Sample,
    &crate::udp6_list::LocalTable,
    &crate::udp4_list::Udp4Sample,
    &crate::udp4_list::LocalTable,
];

impl Module for Hive {
    fn descriptor(&self) -> &'static Descriptor {
        self.0
    }
    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.sha256.as_deref().is_some_and(crate::digest),
            "Plan SHA-256 missing or invalid",
        )?;
        let root = p.root.as_deref().unwrap_or_default();
        ensure(crate::label(root), "Root name missing or invalid")?;
        ensure(
            match (self.0.id, &p.control) {
                (EMPTY, None) => root.len() <= 255 && root.is_ascii(),
                (SINGLE, Some(c)) => [root, &c.subkey, &c.name]
                    .iter()
                    .all(|s| tree::component(s)),
                _ => false,
            },
            "Unsupported profile or root name",
        )?;
        ensure(
            (8192..=16 * 1024 * 1024).contains(&p.size) && p.size.is_multiple_of(4096),
            "Invalid plan size",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let data = bytes.ok_or_else(|| Error::Invalid("No REGF buffer".into()))?;
        regf::inspect(
            data,
            p.root.as_deref().unwrap_or_default(),
            p.control.as_ref(),
        )
        .map(Inspection::Regf)
    }
}
pub fn catalog() -> Vec<&'static Descriptor> {
    MODULES.iter().map(|m| m.descriptor()).collect()
}
pub(crate) fn resolve(id: &str) -> Result<&'static dyn Module> {
    MODULES
        .iter()
        .copied()
        .find(|m| m.descriptor().id == id)
        .ok_or_else(|| Error::Invalid("Unknown profile in the plan".into()))
}
