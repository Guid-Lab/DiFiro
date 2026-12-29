//! SR-09: the interface and the network profile of the SRUM network rows,
//! matched to the configuration in copies of the SYSTEM and SOFTWARE hives.
//!
//! Every distinct InterfaceLuid of the two network tables is decoded as a
//! NET_LUID: bits 0–23 reserved, 24–47 NetLuidIndex, 48–63 IfType
//! (Microsoft, ifdef.h, NET_LUID_LH). The SYSTEM copy gives the network
//! adapters: subkeys of ControlSet00N\Control\Class\{4D36E972-…} (the
//! control set from Select\Current) with NetLuidIndex, *IfType,
//! NetCfgInstanceId and DriverDesc; the connection name comes from
//! Control\Network\{4D36E972-…}\{NetCfgInstanceId}\Connection\Name. An
//! adapter matches when both NetLuidIndex and *IfType equal those of the
//! LUID. One match is "unique", several "ambiguous", none "missing"; an
//! adapter with the index but without a readable *IfType is only a
//! candidate ("unconfirmed" when it is the only one). Without a SYSTEM
//! copy the state is "not_checked". Nothing is matched by name or order.
//!
//! L2ProfileId 0 means no layer-2 profile ("none"). Any other value is
//! looked up as ProfileIndex of the WLAN profiles in the SOFTWARE copy:
//! Microsoft\WlanSvc\Interfaces\{interface}\Profiles\{profile}. When the
//! adapter of the row matched uniquely and has profiles under its own
//! interface GUID with that index, only those count ("narrowed"). The
//! profile name is metadata: the Description value of the MetaData subkey,
//! else the SSID from Channel Hints or Band Channel Hints (a 32-bit length
//! and that many bytes). Keys and profile XML files are never read.
//!
//! The registry layout follows Mark Baggett, srum-dump (GPL-3.0),
//! helpers.py, read 2026-12-18 as a description only (no code copied), and
//! the Microsoft documentation of the standardized INF keyword *IfType and
//! of NET_LUID. That NetLuidIndex in the class key equals the index in the
//! LUID is an assumption checked by the Windows trial against
//! Get-NetAdapter.
use super::record::Field;
use super::srum_net::{CONNECTIVITY_TABLE, Cols, Column, LONG, LONGLONG, USAGE_TABLE, field};
use super::tables::{Catalog, Tree, column_defs, read_catalog, walk};
use super::{has_anomaly, header, i32_at, logs, page::SMALL_MAX, u64_at};
use crate::evtx::Finding;
use crate::hive::{self, cells, keys, values};
use crate::{Error, Result};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

pub const SCHEMA: &str = "difiro.srum-iface/1";
/// Device setup class of network adapters.
pub const NET_CLASS: &str = "{4D36E972-E325-11CE-BFC1-08002BE10318}";
pub const WLAN_INTERFACES: &str = r"Microsoft\WlanSvc\Interfaces";
/// Distinct interfaces kept; further ones are only counted.
pub const MAX_INTERFACES: usize = 4096;
/// Distinct profile ids kept per interface.
pub const MAX_PROFILES: usize = 4096;
/// Longest SSID (IEEE 802.11).
pub const SSID_MAX: usize = 32;
const MAX_FINDINGS: usize = 1000;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;

/// One network table: how its rows carried the two interface columns.
#[derive(Serialize, Debug, Clone, Default)]
pub struct TableRead {
    pub table: Option<String>,
    pub objid: Option<u32>,
    /// "rows", "empty", "rows_partial", "unreadable", "missing" or
    /// "unknown", as in srum-net.
    pub state: &'static str,
    pub tree: Option<Tree>,
    pub columns: Vec<Column>,
    pub rows_total: u64,
    /// InterfaceLuid states: value, null, absent, no_column, unreadable.
    pub luid: BTreeMap<&'static str, u64>,
    /// L2ProfileId states, the same set.
    pub l2_profile_id: BTreeMap<&'static str, u64>,
}

/// A hive copy given to the command.
#[derive(Serialize, Debug, Clone, Default)]
pub struct HiveSource {
    /// SYSTEM or SOFTWARE.
    pub role: &'static str,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// complete (base block clean, keys and values read whole), incomplete,
    /// rejected (not a hive) or io_error.
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_state: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values_state: Option<&'static str>,
    /// SYSTEM: the control set read, from Select\Current.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_set: Option<String>,
    /// Path of the key read below the root, when it was found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Adapters or WLAN profiles found under it.
    pub items: u64,
}

/// A network adapter from the SYSTEM copy.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Adapter {
    /// Subkey name of the class key, e.g. 0001.
    pub key: String,
    pub net_luid_index: Option<u32>,
    pub if_type: Option<u32>,
    pub instance_id: Option<String>,
    pub description: Option<String>,
    pub connection_name: Option<String>,
}

/// A WLAN profile from the SOFTWARE copy.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct WlanProfile {
    pub interface_guid: String,
    pub profile_guid: String,
    pub profile_index: Option<u32>,
    pub name: Option<String>,
    /// The SSID bytes in hex, when the name came from channel hints.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_hex: Option<String>,
    /// description, channel_hints, band_channel_hints or none.
    pub name_source: &'static str,
}

/// One L2ProfileId seen on an interface.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct ProfileUse {
    pub l2_profile_id: i32,
    pub usage_rows: u64,
    pub connectivity_rows: u64,
    /// none (id 0), unique, ambiguous, missing or not_checked.
    pub state: &'static str,
    /// Only the profiles of the interface's own adapter were counted.
    pub narrowed: bool,
    pub candidates: Vec<WlanProfile>,
}

/// One distinct InterfaceLuid.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct Interface {
    pub luid: i64,
    pub luid_hex: String,
    pub if_type: u16,
    pub if_type_name: Option<&'static str>,
    pub net_luid_index: u32,
    /// Bits 0–23; zero in a LUID as Windows forms it.
    pub reserved: u32,
    pub usage_rows: u64,
    pub connectivity_rows: u64,
    /// unique, ambiguous, unconfirmed, missing or not_checked.
    pub adapter_state: &'static str,
    pub adapters: Vec<Adapter>,
    pub profiles: Vec<ProfileUse>,
    /// Distinct profile ids beyond `MAX_PROFILES`, counted only.
    pub profiles_cut: u64,
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub schema: &'static str,
    /// ok, partial, anomalies or rejected.
    pub state: &'static str,
    pub source: String,
    pub size: u64,
    pub sha256: String,
    pub sha256_after: String,
    pub unchanged: bool,
    pub db_state: &'static str,
    pub header_state: &'static str,
    pub catalog_complete: bool,
    pub usage: TableRead,
    pub connectivity: TableRead,
    pub system: Option<HiveSource>,
    pub software: Option<HiveSource>,
    pub adapters: Vec<Adapter>,
    pub wlan_profiles: Vec<WlanProfile>,
    pub interfaces: Vec<Interface>,
    pub interfaces_cut: u64,
    /// Interfaces per adapter state.
    pub adapter_states: BTreeMap<&'static str, u64>,
    /// Interface and profile id pairs per profile state.
    pub profile_states: BTreeMap<&'static str, u64>,
    pub findings: Vec<Finding>,
}

/// IfType names from the IANA ifType MIB for the types SRUM rows carry.
pub fn if_type_name(t: u16) -> Option<&'static str> {
    Some(match t {
        1 => "other",
        6 => "ethernetCsmacd",
        23 => "ppp",
        24 => "softwareLoopback",
        53 => "propVirtual",
        71 => "ieee80211",
        131 => "tunnel",
        144 => "ieee1394",
        237 => "ieee80216WMAN",
        243 => "wwanPP",
        244 => "wwanPP2",
        _ => return None,
    })
}

/// NET_LUID fields of a stored InterfaceLuid.
pub fn decode_luid(raw: i64) -> Interface {
    let v = raw as u64;
    let if_type = (v >> 48) as u16;
    Interface {
        luid: raw,
        luid_hex: format!("0x{v:016x}"),
        if_type,
        if_type_name: if_type_name(if_type),
        net_luid_index: ((v >> 24) & 0xff_ffff) as u32,
        reserved: (v & 0xff_ffff) as u32,
        ..Interface::default()
    }
}

fn push(f: &mut Vec<Finding>, x: Finding) {
    if f.len() < MAX_FINDINGS {
        f.push(x);
    }
}

fn state_of(f: Option<Field>, len: usize) -> std::result::Result<Vec<u8>, &'static str> {
    match f {
        None => Err("no_column"),
        Some(Field::Value(v)) if v.len() == len => Ok(v),
        Some(Field::Null) => Err("null"),
        Some(Field::Absent) => Err("absent"),
        Some(_) => Err("unreadable"),
    }
}

#[derive(Default)]
struct Seen {
    usage: u64,
    conn: u64,
    profiles: BTreeMap<i32, [u64; 2]>,
    profiles_cut: u64,
}

/// Reads InterfaceLuid and L2ProfileId of every row of one table.
fn read_table(
    c: &mut Catalog,
    name: &str,
    side: usize,
    large: bool,
    seen: &mut BTreeMap<i64, Seen>,
    cut: &mut u64,
    findings: &mut Vec<Finding>,
) -> Result<TableRead> {
    let (t, o) = super::srum_net::locate::<(), ()>(c, name, findings);
    let mut r = TableRead {
        table: t.table,
        objid: t.objid,
        state: t.state,
        ..TableRead::default()
    };
    let Some(o) = o else {
        return Ok(r);
    };
    let mut cols = Cols {
        defs: column_defs(&c.objects, o.id),
        table: &o.name,
        list: Vec::new(),
    };
    let luid = cols.get("InterfaceLuid", LONGLONG, findings);
    let l2 = cols.get("L2ProfileId", LONG, findings);
    r.columns = cols.list;
    let what = format!("Table {}", o.name);
    let tree = walk(
        &mut c.db,
        &what,
        o.coltyp_or_fdp,
        o.id,
        findings,
        &mut |b: &[u8]| {
            r.rows_total += 1;
            let id = match state_of(field(b, &l2, large), 4) {
                Ok(v) => {
                    *r.l2_profile_id.entry("value").or_default() += 1;
                    Some(i32_at(&v, 0))
                }
                Err(s) => {
                    *r.l2_profile_id.entry(s).or_default() += 1;
                    None
                }
            };
            let v = match state_of(field(b, &luid, large), 8) {
                Ok(v) => v,
                Err(s) => {
                    *r.luid.entry(s).or_default() += 1;
                    return;
                }
            };
            *r.luid.entry("value").or_default() += 1;
            let raw = u64_at(&v, 0) as i64;
            if !seen.contains_key(&raw) && seen.len() >= MAX_INTERFACES {
                *cut += 1;
                return;
            }
            let s = seen.entry(raw).or_default();
            if side == 0 {
                s.usage += 1;
            } else {
                s.conn += 1;
            }
            let Some(id) = id else {
                return;
            };
            if !s.profiles.contains_key(&id) && s.profiles.len() >= MAX_PROFILES {
                s.profiles_cut += 1;
                return;
            }
            s.profiles.entry(id).or_default()[side] += 1;
        },
    )?;
    r.state = super::srum::tree_state(&tree);
    r.tree = Some(tree);
    let missing: u64 = ["null", "absent", "no_column", "unreadable"]
        .iter()
        .filter_map(|s| r.luid.get(s))
        .sum();
    if missing > 0 {
        push(
            findings,
            Finding::info(
                "luid_missing_value",
                format!(
                    "Table {}: {missing} rows without a read InterfaceLuid; not assigned to any interface",
                    o.name
                ),
            ),
        );
    }
    if r.luid.get("unreadable").copied().unwrap_or(0)
        + r.l2_profile_id.get("unreadable").copied().unwrap_or(0)
        > 0
    {
        push(
            findings,
            Finding::anomaly(
                "interface_unreadable",
                format!(
                    "Table {}: InterfaceLuid or L2ProfileId stored in an unexpected form",
                    o.name
                ),
            ),
        );
    }
    Ok(r)
}

/// Keys and values of one hive copy, looked up by name without regard to
/// case.
struct View<'a> {
    children: HashMap<u32, Vec<&'a keys::Key>>,
    values: HashMap<u32, Vec<&'a values::Value>>,
    root: Option<u32>,
}

fn same(a: Option<&str>, b: &str) -> bool {
    a.is_some_and(|a| a.to_uppercase() == b.to_uppercase())
}

impl<'a> View<'a> {
    fn new(k: &'a keys::Keys, v: &'a values::Values) -> Self {
        let list = k.key_list.as_deref().unwrap_or_default();
        let mut children: HashMap<u32, Vec<&keys::Key>> = HashMap::new();
        for key in list {
            if let Some(p) = key.parent {
                children.entry(p).or_default().push(key);
            }
        }
        let mut values: HashMap<u32, Vec<&values::Value>> = HashMap::new();
        for x in v.value_list.as_deref().unwrap_or_default() {
            values.entry(x.key).or_default().push(x);
        }
        View {
            children,
            values,
            root: list
                .first()
                .filter(|r| r.parent.is_none())
                .map(|r| r.offset),
        }
    }
    fn subkeys(&self, key: u32) -> &[&'a keys::Key] {
        self.children
            .get(&key)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }
    fn child(&self, parent: u32, name: &str) -> Option<&'a keys::Key> {
        self.subkeys(parent)
            .iter()
            .copied()
            .find(|c| same(c.name.text.as_deref(), name))
    }
    fn path(&self, from: Option<u32>, path: &str) -> Option<&'a keys::Key> {
        let mut at = None;
        let mut parent = from?;
        for part in path.split('\\') {
            let k = self.child(parent, part)?;
            parent = k.offset;
            at = Some(k);
        }
        at
    }
    fn value(&self, key: u32, name: &str) -> Option<&'a values::Value> {
        self.values
            .get(&key)?
            .iter()
            .copied()
            .find(|x| same(x.name.text.as_deref(), name))
    }
}

fn key_name(k: &keys::Key) -> String {
    k.name.text.clone().unwrap_or_else(|| k.name.shown())
}

fn dword(v: &values::Value) -> Option<u32> {
    (v.data_type == REG_DWORD)
        .then(|| v.decoded.number.as_deref()?.parse().ok())
        .flatten()
}

fn text(v: &values::Value) -> Option<String> {
    matches!(v.data_type, REG_SZ | REG_EXPAND_SZ)
        .then(|| v.decoded.text.clone())
        .flatten()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    s.len()
        .is_multiple_of(2)
        .then(|| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
                .collect()
        })
        .flatten()
}

/// A typed value: None when absent, a value_type finding when the type
/// does not fit.
fn typed<T>(
    view: &View,
    key: u32,
    name: &str,
    at: &str,
    read: fn(&values::Value) -> Option<T>,
    findings: &mut Vec<Finding>,
) -> Option<T> {
    let x = view.value(key, name)?;
    let r = read(x);
    if r.is_none() {
        push(
            findings,
            Finding::anomaly(
                "value_type",
                format!(
                    "{at}\\{name}: type {} does not fit; value skipped",
                    x.type_name
                ),
            ),
        );
    }
    r
}

/// A hive copy read whole: header, key tree and values.
struct Hive {
    src: HiveSource,
    keys: keys::Keys,
    values: values::Values,
}

/// Why a values read is not complete: the state of the key tree, the
/// distinct anomaly codes among the listed findings (at most five) and the
/// number of findings counted past the limit.
fn incomplete_reason(v: &values::Values) -> String {
    let mut codes: Vec<&str> = Vec::new();
    for f in v.findings.iter().filter(|f| f.kind == "anomaly") {
        if !codes.contains(&f.code) {
            codes.push(f.code);
            if codes.len() == 5 {
                break;
            }
        }
    }
    let codes = if codes.is_empty() {
        "none".to_string()
    } else {
        codes.join(", ")
    };
    format!(
        "key tree {}, value anomalies: {codes}, notes over the limit {}",
        v.keys_state, v.findings_dropped
    )
}

fn open(
    role: &'static str,
    path: &Path,
    findings: &mut Vec<Finding>,
) -> std::result::Result<Hive, Box<HiveSource>> {
    let mut src = HiveSource {
        role,
        source: path.display().to_string(),
        ..HiveSource::default()
    };
    let read = || -> Result<Hive> {
        let l = hive::load(path)?;
        let source = path.display().to_string();
        let h = hive::header::parse(&l.bytes, l.bytes.len() as u64, &source, &l.sha256)?;
        let w = cells::walk(&l.bytes);
        let k = keys::tree(&l.bytes, h.state, &w, &source, &l.sha256, true);
        let v = values::inspect(&l.bytes, &source, &l.sha256, true)?;
        let whole = h.state == "clean" && v.state == "complete";
        Ok(Hive {
            src: HiveSource {
                role,
                source,
                sha256: Some(l.sha256),
                state: if whole { "complete" } else { "incomplete" },
                header_state: Some(h.state),
                values_state: Some(v.state),
                ..HiveSource::default()
            },
            keys: k,
            values: v,
        })
    };
    match read() {
        Ok(h) => {
            if h.src.header_state != Some("clean") {
                push(
                    findings,
                    Finding::anomaly(
                        "hive_not_clean",
                        format!(
                            "Copy {role}: base block in state {}; the copy may not contain the latest changes",
                            h.src.header_state.unwrap_or_default()
                        ),
                    ),
                );
            }
            if h.src.values_state != Some("complete") {
                push(
                    findings,
                    Finding::anomaly(
                        "source_incomplete",
                        format!(
                            "Copy {role}: the key or value tree was read incompletely ({})",
                            incomplete_reason(&h.values)
                        ),
                    ),
                );
            }
            Ok(h)
        }
        Err(e) => {
            src.state = if matches!(e, Error::Io(_)) {
                "io_error"
            } else {
                "rejected"
            };
            src.error = Some(e.to_string());
            push(
                findings,
                Finding::anomaly(
                    "hive_rejected",
                    format!("Copy {role} {}: {e}; matches not checked", src.source),
                ),
            );
            Err(Box::new(src))
        }
    }
}

/// Network adapters of the current control set of a SYSTEM copy.
fn adapters(h: &mut Hive, findings: &mut Vec<Finding>) -> Option<Vec<Adapter>> {
    let view = View::new(&h.keys, &h.values);
    let root = view.root;
    let current = root
        .and_then(|r| view.child(r, "Select"))
        .and_then(|s| typed(&view, s.offset, "Current", "Select", dword, findings));
    let Some(n) = current.filter(|c| (1..=999).contains(c)) else {
        push(
            findings,
            Finding::anomaly(
                "control_set_unknown",
                "SYSTEM copy: no Select\\Current of type REG_DWORD in range 1–999; unknown which control set was current".into(),
            ),
        );
        return None;
    };
    let set = format!("ControlSet{n:03}");
    h.src.control_set = Some(set.clone());
    let class_path = format!(r"{set}\Control\Class\{NET_CLASS}");
    let Some(class) = view.path(root, &class_path) else {
        push(
            findings,
            Finding::anomaly(
                "adapter_class_missing",
                format!("SYSTEM copy: no key {class_path}; this may not be a SYSTEM hive"),
            ),
        );
        return None;
    };
    h.src.key = Some(class_path.clone());
    let network = view.path(root, &format!(r"{set}\Control\Network\{NET_CLASS}"));
    let mut out = Vec::new();
    for k in view.subkeys(class.offset) {
        let name = key_name(k);
        // Instance subkeys are four digits; Properties and others are not
        // adapters.
        if name.len() != 4 || !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let at = format!("{class_path}\\{name}");
        let mut a = Adapter {
            net_luid_index: typed(&view, k.offset, "NetLuidIndex", &at, dword, findings),
            if_type: typed(&view, k.offset, "*IfType", &at, dword, findings),
            instance_id: typed(&view, k.offset, "NetCfgInstanceId", &at, text, findings),
            description: typed(&view, k.offset, "DriverDesc", &at, text, findings),
            key: name,
            connection_name: None,
        };
        if let (Some(net), Some(id)) = (network, &a.instance_id)
            && let Some(c) = view.path(Some(net.offset), &format!(r"{id}\Connection"))
        {
            let at = format!(r"{set}\Control\Network\{NET_CLASS}\{id}\Connection");
            a.connection_name = typed(&view, c.offset, "Name", &at, text, findings);
        }
        out.push(a);
    }
    h.src.items = out.len() as u64;
    Some(out)
}

/// The SSID of a channel hints value: a 32-bit length, then the bytes.
pub(crate) fn hint_ssid(raw: &[u8]) -> Option<Vec<u8>> {
    let n = u32::from_le_bytes(raw.get(..4)?.try_into().ok()?) as usize;
    (1..=SSID_MAX)
        .contains(&n)
        .then(|| raw.get(4..4 + n).map(<[u8]>::to_vec))
        .flatten()
}

/// WLAN profiles of a SOFTWARE copy.
fn wlan(h: &mut Hive, findings: &mut Vec<Finding>) -> Option<Vec<WlanProfile>> {
    let view = View::new(&h.keys, &h.values);
    let root = view.root;
    if root.and_then(|r| view.child(r, "Microsoft")).is_none() {
        push(
            findings,
            Finding::anomaly(
                "software_unexpected",
                "SOFTWARE copy: no Microsoft key in the root; this may not be a SOFTWARE hive"
                    .into(),
            ),
        );
        return None;
    }
    let Some(ifs) = view.path(root, WLAN_INTERFACES) else {
        push(
            findings,
            Finding::info(
                "wlan_missing",
                format!("SOFTWARE copy: no key {WLAN_INTERFACES}; no WLAN profiles to match"),
            ),
        );
        return Some(Vec::new());
    };
    h.src.key = Some(WLAN_INTERFACES.into());
    let mut out = Vec::new();
    for i in view.subkeys(ifs.offset) {
        let iname = key_name(i);
        let Some(profiles) = view.child(i.offset, "Profiles") else {
            continue;
        };
        for p in view.subkeys(profiles.offset) {
            let pname = key_name(p);
            let at = format!(r"{WLAN_INTERFACES}\{iname}\Profiles\{pname}");
            let mut w = WlanProfile {
                interface_guid: iname.clone(),
                profile_guid: pname.clone(),
                profile_index: typed(&view, p.offset, "ProfileIndex", &at, dword, findings),
                name_source: "none",
                ..WlanProfile::default()
            };
            if let Some(m) = view.child(p.offset, "MetaData") {
                let at = format!(r"{at}\MetaData");
                if let Some(d) = typed(&view, m.offset, "Description", &at, text, findings) {
                    (w.name, w.name_source) = (Some(d), "description");
                } else {
                    for (vname, src) in [
                        ("Channel Hints", "channel_hints"),
                        ("Band Channel Hints", "band_channel_hints"),
                    ] {
                        let Some(x) = view.value(m.offset, vname) else {
                            continue;
                        };
                        let ssid = (x.data_type == REG_BINARY)
                            .then(|| unhex(&x.data_hex))
                            .flatten()
                            .and_then(|raw| hint_ssid(&raw));
                        match ssid {
                            Some(s) => {
                                w.name = std::str::from_utf8(&s)
                                    .ok()
                                    .filter(|t| !t.chars().any(char::is_control))
                                    .map(str::to_string);
                                w.name_hex = Some(super::hex(&s));
                                w.name_source = src;
                                break;
                            }
                            None => push(
                                findings,
                                Finding::info(
                                    "hint_invalid",
                                    format!(
                                        "{at}\\{vname}: type {} or SSID length outside 1–{SSID_MAX} B; name not read",
                                        x.type_name
                                    ),
                                ),
                            ),
                        }
                    }
                }
            }
            out.push(w);
        }
    }
    h.src.items = out.len() as u64;
    Some(out)
}

fn guid_key(s: &str) -> String {
    s.trim_matches(|c| c == '{' || c == '}').to_uppercase()
}

fn adapter_match(i: &mut Interface, all: Option<&[Adapter]>) {
    let Some(all) = all else {
        i.adapter_state = "not_checked";
        return;
    };
    let index = |a: &&Adapter| a.net_luid_index == Some(i.net_luid_index);
    let full: Vec<Adapter> = all
        .iter()
        .filter(index)
        .filter(|a| a.if_type == Some(u32::from(i.if_type)))
        .cloned()
        .collect();
    let partial: Vec<Adapter> = all
        .iter()
        .filter(index)
        .filter(|a| a.if_type.is_none())
        .cloned()
        .collect();
    i.adapter_state = match (full.len(), partial.len()) {
        (0, 0) => "missing",
        (1, 0) => "unique",
        (0, 1) => "unconfirmed",
        _ => "ambiguous",
    };
    i.adapters = full.into_iter().chain(partial).collect();
}

fn profile_match(u: &mut ProfileUse, own: Option<&str>, all: Option<&[WlanProfile]>) {
    if u.l2_profile_id == 0 {
        u.state = "none";
        return;
    }
    let Some(all) = all else {
        u.state = "not_checked";
        return;
    };
    let id = u32::try_from(u.l2_profile_id).ok();
    let mut c: Vec<WlanProfile> = all
        .iter()
        .filter(|p| id.is_some() && p.profile_index == id)
        .cloned()
        .collect();
    if let Some(own) = own.map(guid_key) {
        let mine: Vec<_> = c
            .iter()
            .filter(|p| guid_key(&p.interface_guid) == own)
            .cloned()
            .collect();
        if !mine.is_empty() && mine.len() < c.len() {
            (c, u.narrowed) = (mine, true);
        }
    }
    u.state = match c.len() {
        0 => "missing",
        1 => "unique",
        _ => "ambiguous",
    };
    u.candidates = c;
}

fn partial(r: &Report) -> bool {
    let open = |t: &TableRead| {
        !matches!(t.state, "rows" | "empty") || t.columns.iter().any(|c| c.state == "missing")
    };
    let hive = |h: &Option<HiveSource>| h.as_ref().is_none_or(|h| h.state != "complete");
    open(&r.usage)
        || open(&r.connectivity)
        || hive(&r.system)
        || hive(&r.software)
        || r.interfaces_cut > 0
        || r.interfaces.iter().any(|i| i.profiles_cut > 0)
}

/// SR-09: every interface and profile of the SRUM network rows with its
/// match in the optional SYSTEM and SOFTWARE copies.
pub fn inspect(path: &Path, system: Option<&Path>, software: Option<&Path>) -> Result<Report> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(logs::not_file());
    }
    let (sha256, size, head) = logs::hash_file(path, header::PAGE_MAX)?;
    let h = header::parse(&head);
    let mut findings = h.findings.clone();
    let mut r = Report {
        schema: SCHEMA,
        state: "rejected",
        source: path.display().to_string(),
        size,
        sha256,
        sha256_after: String::new(),
        unchanged: false,
        db_state: h.state,
        header_state: h.state_read,
        catalog_complete: false,
        usage: TableRead::default(),
        connectivity: TableRead::default(),
        system: None,
        software: None,
        adapters: Vec::new(),
        wlan_profiles: Vec::new(),
        interfaces: Vec::new(),
        interfaces_cut: 0,
        adapter_states: BTreeMap::new(),
        profile_states: BTreeMap::new(),
        findings: Vec::new(),
    };
    let mut seen = BTreeMap::new();
    if h.state_read != "rejected" {
        let mut c = read_catalog(path, &h, size, &mut findings)?;
        r.catalog_complete = c.tree.complete;
        let large = h.page_size as usize > SMALL_MAX;
        let mut cut = 0;
        r.usage = read_table(
            &mut c,
            USAGE_TABLE,
            0,
            large,
            &mut seen,
            &mut cut,
            &mut findings,
        )?;
        r.connectivity = read_table(
            &mut c,
            CONNECTIVITY_TABLE,
            1,
            large,
            &mut seen,
            &mut cut,
            &mut findings,
        )?;
        r.interfaces_cut = cut;
    }
    let (after, size_after, _) = logs::hash_file(path, 0)?;
    r.unchanged = after == r.sha256 && size_after == size;
    r.sha256_after = after;
    if !r.unchanged {
        push(
            &mut findings,
            Finding::anomaly(
                "source_changed",
                format!(
                    "The database copy changed during the read ({} → {})",
                    r.sha256, r.sha256_after
                ),
            ),
        );
    }

    let adapters = system.map(|p| match open("SYSTEM", p, &mut findings) {
        Ok(mut hv) => {
            let a = adapters(&mut hv, &mut findings);
            (hv.src, a)
        }
        Err(src) => (*src, None),
    });
    let profiles = software.map(|p| match open("SOFTWARE", p, &mut findings) {
        Ok(mut hv) => {
            let w = wlan(&mut hv, &mut findings);
            (hv.src, w)
        }
        Err(src) => (*src, None),
    });
    let (sys_list, soft_list) = (
        adapters.as_ref().and_then(|a| a.1.as_deref()),
        profiles.as_ref().and_then(|p| p.1.as_deref()),
    );
    // A copy that was given but gave no list leaves the match unchecked;
    // so does a copy not given at all.
    for (luid, s) in &seen {
        let mut i = decode_luid(*luid);
        (i.usage_rows, i.connectivity_rows, i.profiles_cut) = (s.usage, s.conn, s.profiles_cut);
        adapter_match(&mut i, sys_list);
        let own = (i.adapter_state == "unique")
            .then(|| i.adapters[0].instance_id.clone())
            .flatten();
        for (id, [u, c]) in &s.profiles {
            let mut p = ProfileUse {
                l2_profile_id: *id,
                usage_rows: *u,
                connectivity_rows: *c,
                ..ProfileUse::default()
            };
            profile_match(&mut p, own.as_deref(), soft_list);
            *r.profile_states.entry(p.state).or_default() += 1;
            i.profiles.push(p);
        }
        *r.adapter_states.entry(i.adapter_state).or_default() += 1;
        if i.reserved != 0 {
            push(
                &mut findings,
                Finding::info(
                    "luid_reserved_bits",
                    format!(
                        "InterfaceLuid {} has nonzero reserved bits 0–23",
                        i.luid_hex
                    ),
                ),
            );
        }
        r.interfaces.push(i);
    }
    for (state, code, text) in [
        (
            "missing",
            "interface_unmatched",
            "without a network adapter in the SYSTEM copy",
        ),
        (
            "ambiguous",
            "interface_ambiguous",
            "with several matching adapters",
        ),
        (
            "unconfirmed",
            "interface_unconfirmed",
            "with an adapter without *IfType",
        ),
    ] {
        if let Some(n) = r.adapter_states.get(state) {
            push(
                &mut findings,
                Finding::info(code, format!("{n} interfaces {text}")),
            );
        }
    }
    for (state, code, text) in [
        (
            "missing",
            "profile_unmatched",
            "without a WLAN profile in the SOFTWARE copy",
        ),
        (
            "ambiguous",
            "profile_ambiguous",
            "with several matching WLAN profiles",
        ),
    ] {
        if let Some(n) = r.profile_states.get(state) {
            push(
                &mut findings,
                Finding::info(code, format!("{n} interface and L2ProfileId pairs {text}")),
            );
        }
    }
    if let Some((src, list)) = adapters {
        r.system = Some(src);
        r.adapters = list.unwrap_or_default();
    }
    if let Some((src, list)) = profiles {
        r.software = Some(src);
        r.wlan_profiles = list.unwrap_or_default();
    }
    if r.interfaces_cut > 0 {
        push(
            &mut findings,
            Finding::info(
                "interfaces_cut",
                format!(
                    "Over {MAX_INTERFACES} distinct InterfaceLuid; {} rows only counted",
                    r.interfaces_cut
                ),
            ),
        );
    }
    r.state = if h.state_read == "rejected" {
        "rejected"
    } else if has_anomaly(&findings) {
        "anomalies"
    } else if partial(&r) {
        "partial"
    } else {
        "ok"
    };
    r.findings = findings;
    Ok(r)
}

#[cfg(test)]
pub(crate) mod build {
    //! Synthetic SYSTEM and SOFTWARE copies with network adapters and WLAN
    //! profiles, and a SRUM database whose rows use them.
    use super::NET_CLASS;
    use crate::ese::record::build::record;
    use crate::ese::srum_net::build::{
        CONN_COLS, Fixed, STAMP, USAGE_COLS, database, date, l, ll, null,
    };
    use crate::hive::cells::NONE;
    use crate::hive::keys::tests::Build;
    use crate::hive::values::tests::{attach, inline, utf16, vk_cell};

    /// A key with its values (name, type, data) and subkeys.
    pub struct N {
        pub name: &'static str,
        pub vals: Vec<(&'static str, u32, Vec<u8>)>,
        pub kids: Vec<N>,
    }
    pub fn n(name: &'static str, vals: Vec<(&'static str, u32, Vec<u8>)>, kids: Vec<N>) -> N {
        N { name, vals, kids }
    }
    pub fn dw(name: &'static str, v: u32) -> (&'static str, u32, Vec<u8>) {
        (name, 4, v.to_le_bytes().to_vec())
    }
    pub fn sz(name: &'static str, s: &str) -> (&'static str, u32, Vec<u8>) {
        (name, 1, utf16(&format!("{s}\0")))
    }
    /// Channel hints: a 32-bit length, the SSID, then padding.
    pub fn hints(name: &'static str, len: u32, ssid: &[u8]) -> (&'static str, u32, Vec<u8>) {
        let mut d = len.to_le_bytes().to_vec();
        d.extend_from_slice(ssid);
        d.resize(40, 0);
        (name, 3, d)
    }

    fn put(t: &mut Build, parent: u32, k: &N) -> u32 {
        let at = t.nk_named(parent, k.kids.len() as u32, NONE, k.name.as_bytes(), true);
        let v: Vec<u32> = k
            .vals
            .iter()
            .map(|(name, ty, d)| {
                if d.len() <= 4 {
                    inline(t, name, *ty, d)
                } else {
                    vk_cell(t, name, *ty, d)
                }
            })
            .collect();
        if !v.is_empty() {
            attach(t, at, &v);
        }
        let kids: Vec<u32> = k.kids.iter().map(|c| put(t, at, c)).collect();
        if !kids.is_empty() {
            let l = t.list(b"lf", &kids);
            t.set(at, 28, l);
        }
        at
    }

    pub fn hive(root: N) -> Vec<u8> {
        let mut t = Build::new(16);
        put(&mut t, NONE, &root);
        t.done()
    }

    pub fn adapter(key: &'static str, index: u32, ty: Option<u32>, id: &str) -> N {
        let mut v = vec![dw("NetLuidIndex", index), sz("NetCfgInstanceId", id)];
        if let Some(ty) = ty {
            v.push(dw("*IfType", ty));
        }
        v.push(sz("DriverDesc", &format!("Lab adapter {key}")));
        n(key, v, vec![])
    }

    /// SYSTEM: Select\Current = `current`, ControlSet001 with the class
    /// key holding `adapters` and one connection name for {AAAA}.
    pub fn system(current: Option<u32>, adapters: Vec<N>) -> Vec<u8> {
        let select = n(
            "Select",
            current.map(|c| vec![dw("Current", c)]).unwrap_or_default(),
            vec![],
        );
        let mut class = adapters;
        class.push(n("Properties", vec![], vec![]));
        let control = n(
            "Control",
            vec![],
            vec![
                n("Class", vec![], vec![n(NET_CLASS, vec![], class)]),
                n(
                    "Network",
                    vec![],
                    vec![n(
                        NET_CLASS,
                        vec![],
                        vec![n(
                            "{AAAA}",
                            vec![],
                            vec![n("Connection", vec![sz("Name", "Ethernet Lab")], vec![])],
                        )],
                    )],
                ),
            ],
        );
        hive(n(
            "ROOT",
            vec![],
            vec![select, n("ControlSet001", vec![], vec![control])],
        ))
    }

    pub fn standard_adapters() -> Vec<N> {
        vec![
            adapter("0000", 1, Some(6), "{AAAA}"),
            adapter("0001", 2, Some(71), "{bbbb}"),
            adapter("0002", 3, Some(71), "{C1}"),
            adapter("0003", 3, Some(71), "{C2}"),
            adapter("0004", 5, None, "{EEEE}"),
        ]
    }

    pub fn profile(guid: &'static str, index: u32, meta: Option<N>) -> N {
        n(
            guid,
            vec![dw("ProfileIndex", index)],
            meta.into_iter().collect(),
        )
    }

    /// SOFTWARE: Microsoft\WlanSvc\Interfaces with {BBBB} (profiles 5, 9,
    /// 9) and {XXXX} (profile 5 with a bad hint), or without WlanSvc.
    pub fn software(wlan: bool) -> Vec<u8> {
        let ifs = n(
            "Interfaces",
            vec![],
            vec![
                n(
                    "{BBBB}",
                    vec![],
                    vec![n(
                        "Profiles",
                        vec![],
                        vec![
                            profile(
                                "{P1}",
                                5,
                                Some(n(
                                    "MetaData",
                                    vec![hints("Channel Hints", 6, b"LabNet")],
                                    vec![],
                                )),
                            ),
                            profile(
                                "{P2}",
                                9,
                                Some(n("MetaData", vec![sz("Description", "Lab Nine")], vec![])),
                            ),
                            profile("{P3}", 9, None),
                        ],
                    )],
                ),
                n(
                    "{XXXX}",
                    vec![],
                    vec![n(
                        "Profiles",
                        vec![],
                        vec![profile(
                            "{P4}",
                            5,
                            Some(n(
                                "MetaData",
                                vec![hints("Band Channel Hints", 64, b"x")],
                                vec![],
                            )),
                        )],
                    )],
                ),
            ],
        );
        let ms = if wlan {
            n("Microsoft", vec![], vec![n("WlanSvc", vec![], vec![ifs])])
        } else {
            n("Microsoft", vec![], vec![n("Windows", vec![], vec![])])
        };
        hive(n("ROOT", vec![], vec![ms]))
    }

    pub const fn luid(if_type: i64, index: i64) -> i64 {
        (if_type << 48) | (index << 24)
    }
    pub const A: i64 = luid(6, 1);
    pub const B: i64 = luid(71, 2);
    pub const C: i64 = luid(71, 3);
    pub const D: i64 = luid(71, 4);
    pub const E: i64 = luid(6, 5);

    /// Usage row; `luid` None leaves InterfaceLuid and what follows out.
    pub fn urow(id: i32, luid: Option<Fixed>, l2: Fixed) -> Vec<u8> {
        let mut f = vec![l(id), date(STAMP), l(1), l(3)];
        if let Some(x) = luid {
            f.extend([x, l2, l(0), ll(10), ll(20)]);
        }
        record(&f, &[], &[])
    }
    pub fn crow(id: i32, luid: Option<Fixed>, l2: Fixed) -> Vec<u8> {
        let mut f = vec![l(id), date(STAMP), l(2), l(4)];
        if let Some(x) = luid {
            f.extend([x, l2, l(60), ll(0), l(0)]);
        }
        record(&f, &[], &[])
    }

    pub fn standard_db() -> Vec<Vec<u8>> {
        let usage = vec![
            urow(1, Some(ll(A)), l(0)),
            urow(2, Some(ll(A)), null(4)),
            urow(3, Some(ll(B)), l(5)),
            urow(4, Some(ll(B)), l(7)),
            urow(5, Some(ll(B)), l(9)),
            urow(6, Some(ll(C)), l(5)),
            urow(7, Some(ll(E)), l(0)),
            urow(8, Some(null(8)), l(0)),
        ];
        let conn = vec![
            crow(1, Some(ll(B)), l(5)),
            crow(2, Some(ll(D)), l(0)),
            crow(3, None, l(0)),
        ];
        database(Some((USAGE_COLS, usage)), Some((CONN_COLS, conn)))
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;
    use crate::ese::sample;
    use crate::ese::srum_net::build::{CONN_COLS, bytes, database, l, ll};

    struct Files {
        _d: sample::Dir,
        db: std::path::PathBuf,
        system: std::path::PathBuf,
        software: std::path::PathBuf,
    }

    fn files(tag: &str, db: &[Vec<u8>], sys: &[u8], soft: &[u8]) -> Files {
        let d = sample::dir(tag);
        Files {
            db: sample::write(&d, "SRUDB.dat", &bytes(db)),
            system: sample::write(&d, "SYSTEM", sys),
            software: sample::write(&d, "SOFTWARE", soft),
            _d: d,
        }
    }

    fn codes(r: &Report) -> Vec<&str> {
        r.findings.iter().map(|f| f.code).collect()
    }

    fn iface(r: &Report, luid: i64) -> &Interface {
        r.interfaces.iter().find(|i| i.luid == luid).unwrap()
    }

    fn prof(i: &Interface, id: i32) -> &ProfileUse {
        i.profiles.iter().find(|p| p.l2_profile_id == id).unwrap()
    }

    fn standard(tag: &str) -> (Files, Report) {
        let f = files(
            tag,
            &standard_db(),
            &system(Some(1), standard_adapters()),
            &software(true),
        );
        let r = inspect(&f.db, Some(&f.system), Some(&f.software)).unwrap();
        (f, r)
    }

    #[test]
    fn luid_fields_follow_net_luid() {
        let i = decode_luid(crate::ese::srum_net::build::LUID);
        assert_eq!((i.if_type, i.net_luid_index, i.reserved), (6, 1, 0));
        assert_eq!(i.if_type_name, Some("ethernetCsmacd"));
        assert_eq!(i.luid_hex, "0x0006000001000000");
        let i = decode_luid(-1);
        assert_eq!(
            (i.if_type, i.net_luid_index, i.reserved),
            (0xffff, 0xff_ffff, 0xff_ffff)
        );
        assert_eq!(
            (i.if_type_name, i.luid_hex.as_str()),
            (None, "0xffffffffffffffff")
        );
        let i = decode_luid(luid(71, 0xab_cdef) | 7);
        assert_eq!(
            (i.if_type, i.net_luid_index, i.reserved),
            (71, 0xab_cdef, 7)
        );
        assert_eq!(i.if_type_name, Some("ieee80211"));
    }

    #[test]
    fn ssid_of_channel_hints_is_bounded() {
        let mut d = 6u32.to_le_bytes().to_vec();
        d.extend_from_slice(b"LabNet");
        assert_eq!(hint_ssid(&d).as_deref(), Some(&b"LabNet"[..]));
        assert_eq!(hint_ssid(&d[..9]), None, "fewer bytes than the length");
        assert_eq!(hint_ssid(&0u32.to_le_bytes()), None);
        let mut d = 33u32.to_le_bytes().to_vec();
        d.resize(40, b'a');
        assert_eq!(hint_ssid(&d), None, "longer than an SSID");
        assert_eq!(hint_ssid(&[1, 0]), None);
    }

    #[test]
    fn unique_ambiguous_and_missing_matches_are_told_apart() {
        let (_f, r) = standard("srum-iface");
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert!(r.unchanged && r.catalog_complete);
        assert_eq!((r.usage.rows_total, r.connectivity.rows_total), (8, 3));
        assert_eq!(r.usage.luid.get("value"), Some(&7));
        assert_eq!(r.usage.luid.get("null"), Some(&1));
        assert_eq!(r.connectivity.luid.get("absent"), Some(&1));
        assert_eq!(r.usage.l2_profile_id.get("null"), Some(&1));
        assert_eq!(r.interfaces.len(), 5);
        let sys = r.system.as_ref().unwrap();
        assert_eq!(sys.state, "complete");
        assert_eq!(sys.control_set.as_deref(), Some("ControlSet001"));
        assert_eq!(sys.items, 5, "Properties is not an adapter");
        assert_eq!(r.software.as_ref().unwrap().items, 4);

        let a = iface(&r, A);
        assert_eq!(
            (a.adapter_state, a.usage_rows, a.connectivity_rows),
            ("unique", 2, 0)
        );
        assert_eq!(a.adapters[0].key, "0000");
        assert_eq!(
            a.adapters[0].connection_name.as_deref(),
            Some("Ethernet Lab")
        );
        assert_eq!(
            a.adapters[0].description.as_deref(),
            Some("Lab adapter 0000")
        );
        assert_eq!(
            a.profiles.len(),
            1,
            "the NULL L2ProfileId row has no profile"
        );
        assert_eq!(prof(a, 0).state, "none");

        let b = iface(&r, B);
        assert_eq!(
            (b.adapter_state, b.usage_rows, b.connectivity_rows),
            ("unique", 3, 1)
        );
        assert_eq!(b.adapters[0].instance_id.as_deref(), Some("{bbbb}"));
        let p5 = prof(b, 5);
        assert_eq!((p5.state, p5.narrowed), ("unique", true));
        assert_eq!((p5.usage_rows, p5.connectivity_rows), (1, 1));
        let w = &p5.candidates[0];
        assert_eq!(
            (w.profile_guid.as_str(), w.name.as_deref()),
            ("{P1}", Some("LabNet"))
        );
        assert_eq!(
            (w.name_source, w.name_hex.as_deref()),
            ("channel_hints", Some("4c61624e6574"))
        );
        assert_eq!(
            (prof(b, 7).state, prof(b, 7).candidates.len()),
            ("missing", 0)
        );
        let p9 = prof(b, 9);
        assert_eq!(
            (p9.state, p9.narrowed, p9.candidates.len()),
            ("ambiguous", false, 2)
        );
        assert!(
            p9.candidates
                .iter()
                .any(|w| w.name.as_deref() == Some("Lab Nine") && w.name_source == "description")
        );
        assert!(
            p9.candidates
                .iter()
                .any(|w| w.name.is_none() && w.name_source == "none")
        );

        let c = iface(&r, C);
        assert_eq!((c.adapter_state, c.adapters.len()), ("ambiguous", 2));
        let p = prof(c, 5);
        assert_eq!(
            (p.state, p.narrowed, p.candidates.len()),
            ("ambiguous", false, 2)
        );

        let d = iface(&r, D);
        assert_eq!((d.adapter_state, d.adapters.len()), ("missing", 0));
        assert_eq!((d.usage_rows, d.connectivity_rows), (0, 1));
        assert_eq!(iface(&r, E).adapter_state, "unconfirmed");

        assert_eq!(r.adapter_states.get("unique"), Some(&2));
        assert_eq!(r.profile_states.get("ambiguous"), Some(&2));
        let c = codes(&r);
        for x in [
            "luid_missing_value",
            "interface_unmatched",
            "interface_ambiguous",
            "interface_unconfirmed",
            "profile_unmatched",
            "profile_ambiguous",
            "hint_invalid",
        ] {
            assert!(c.contains(&x), "{x}: {c:?}");
        }
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("\"schema\":\"difiro.srum-iface/1\""));
    }

    #[test]
    fn without_hive_copies_nothing_is_matched() {
        let (f, _) = standard("srum-iface-none");
        let r = inspect(&f.db, None, None).unwrap();
        assert_eq!(r.state, "partial", "{:?}", r.findings);
        assert!(r.system.is_none() && r.adapters.is_empty());
        assert!(
            r.interfaces
                .iter()
                .all(|i| i.adapter_state == "not_checked")
        );
        let b = iface(&r, B);
        assert_eq!(
            (prof(b, 5).state, prof(b, 5).narrowed),
            ("not_checked", false)
        );
        assert_eq!(prof(iface(&r, A), 0).state, "none");
        // SOFTWARE alone: profiles are matched, but not narrowed.
        let r = inspect(&f.db, None, Some(&f.software)).unwrap();
        let p = prof(iface(&r, B), 5);
        assert_eq!(
            (p.state, p.narrowed, p.candidates.len()),
            ("ambiguous", false, 2)
        );
    }

    #[test]
    fn unknown_control_set_and_swapped_copies_are_reported() {
        let f = files(
            "srum-iface-select",
            &standard_db(),
            &system(None, standard_adapters()),
            &software(false),
        );
        let r = inspect(&f.db, Some(&f.system), Some(&f.software)).unwrap();
        assert_eq!(r.state, "anomalies");
        let c = codes(&r);
        assert!(
            c.contains(&"control_set_unknown") && c.contains(&"wlan_missing"),
            "{c:?}"
        );
        assert!(
            r.interfaces
                .iter()
                .all(|i| i.adapter_state == "not_checked")
        );
        assert_eq!(
            prof(iface(&r, B), 5).state,
            "missing",
            "no WLAN profiles at all"
        );
        assert_eq!(r.system.as_ref().unwrap().control_set, None);

        let r = inspect(&f.db, Some(&f.software), Some(&f.system)).unwrap();
        let c = codes(&r);
        assert!(
            c.contains(&"control_set_unknown") && c.contains(&"software_unexpected"),
            "{c:?}"
        );
        let f = files(
            "srum-iface-swap",
            &standard_db(),
            &system(Some(1), standard_adapters()),
            &software(true),
        );
        let r = inspect(&f.db, Some(&f.software), Some(&f.system)).unwrap();
        let c = codes(&r);
        assert!(
            c.contains(&"control_set_unknown") && c.contains(&"software_unexpected"),
            "{c:?}"
        );
        // Select\Current pointing to a set that is not there.
        let f = files(
            "srum-iface-set2",
            &standard_db(),
            &system(Some(2), standard_adapters()),
            &software(true),
        );
        let r = inspect(&f.db, Some(&f.system), None).unwrap();
        assert!(codes(&r).contains(&"adapter_class_missing"));
        assert_eq!(
            r.system.as_ref().unwrap().control_set.as_deref(),
            Some("ControlSet002")
        );
    }

    #[test]
    fn wrong_value_types_and_foreign_files_are_refused() {
        let mut ad = standard_adapters();
        ad[1].vals[0] = sz("NetLuidIndex", "2");
        let f = files(
            "srum-iface-type",
            &standard_db(),
            &system(Some(1), ad),
            &[0u8; 8192],
        );
        let r = inspect(&f.db, Some(&f.system), Some(&f.software)).unwrap();
        assert_eq!(r.state, "anomalies");
        let c = codes(&r);
        assert!(
            c.contains(&"value_type") && c.contains(&"hive_rejected"),
            "{c:?}"
        );
        assert_eq!(
            iface(&r, B).adapter_state,
            "missing",
            "a REG_SZ index is not used"
        );
        let soft = r.software.as_ref().unwrap();
        assert_eq!((soft.state, soft.sha256.as_deref()), ("rejected", None));
        assert!(soft.error.is_some());
        assert!(r.interfaces.iter().all(|i| {
            i.profiles
                .iter()
                .all(|p| matches!(p.state, "none" | "not_checked"))
        }));

        let gone = f.db.with_file_name("none");
        let r = inspect(&f.db, Some(&gone), None).unwrap();
        assert_eq!(r.system.as_ref().unwrap().state, "io_error");

        let zero = sample::write(&f._d, "zero.dat", &[0u8; 9000]);
        let r = inspect(&zero, Some(&f.system), None).unwrap();
        assert_eq!(r.state, "rejected");
        assert!(r.interfaces.is_empty());
    }

    #[test]
    fn incomplete_copy_names_its_reason() {
        let b = crate::hive::values::tests::sample();
        let mut v = values::inspect(&b, "t", "00", false).unwrap();
        assert_eq!(
            incomplete_reason(&v),
            "key tree complete, value anomalies: none, notes over the limit 0"
        );
        let a = |code| cells::Finding {
            kind: "anomaly",
            code,
            offset: None,
            text: String::new(),
        };
        for c in ["a1", "a2", "a1", "a3", "a4", "a5", "a6"] {
            v.findings.push(a(c));
        }
        v.findings_dropped = 7;
        assert_eq!(
            incomplete_reason(&v),
            "key tree complete, value anomalies: a1, a2, a3, a4, a5, notes over the limit 7"
        );
    }

    #[test]
    fn a_missing_table_leaves_the_reply_partial() {
        let pages = database(None, Some((CONN_COLS, vec![crow(1, Some(ll(B)), l(5))])));
        let f = files(
            "srum-iface-table",
            &pages,
            &system(Some(1), standard_adapters()),
            &software(true),
        );
        let r = inspect(&f.db, Some(&f.system), Some(&f.software)).unwrap();
        assert_eq!(r.usage.state, "missing");
        assert_eq!(r.state, "partial", "{:?}", r.findings);
        let b = iface(&r, B);
        assert_eq!((b.usage_rows, b.connectivity_rows), (0, 1));
        assert_eq!(prof(b, 5).state, "unique");
    }
}
