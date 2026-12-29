//! RC-08. Metadata of each copied original, kept apart from the copies in
//! `originals.json`. Read from the open source handle before the first byte
//! and again after the final readback, so the list shows that the copy did
//! not change the original. The last access time is recorded, never hidden:
//! NTFS may update it for a read, so a change is reported, not refused.
//!
//! RC-09. The list also records whether the security descriptor (owner,
//! group, DACL) of the original could be read. A refused read is kept as
//! `denied` with the system code: no right to read the list is never shown
//! as an empty list. A null DACL (full access) and an empty DACL (no access)
//! are different states.
use crate::{Error, Result, ensure};
use serde::{Deserialize, Serialize};
use std::fs::File;

/// RC-08 form, accepted for sessions of revision 101 only.
pub const SCHEMA_V1: &str = "difiro.originals/1";
/// RC-09: every item carries `security`.
pub const SCHEMA: &str = "difiro.originals/2";
pub const FILE: &str = "originals.json";
/// FILETIME: 100 ns units since 1601-01-01 UTC, written as decimal text so
/// that no JSON reader rounds a value above 2^53.
pub const UNIT: &str = "filetime_utc_100ns";
const UNIX_EPOCH_FILETIME: u128 = 116_444_736_000_000_000;

mod decimal {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    pub fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        let s = String::deserialize(d)?;
        // Canonical digits only, so one value has one spelling.
        if s.is_empty() || s.len() > 20 || !s.bytes().all(|c| c.is_ascii_digit()) {
            return Err(D::Error::custom("FILETIME not in decimal notation"));
        }
        if s.len() > 1 && s.starts_with('0') {
            return Err(D::Error::custom("FILETIME with a leading zero"));
        }
        s.parse().map_err(D::Error::custom)
    }
}

mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    pub fn serialize<S: Serializer>(v: &u32, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("{v:08x}"))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
        let s = String::deserialize(d)?;
        if s.len() != 8 || !s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(D::Error::custom("Attributes not in hexadecimal notation"));
        }
        u32::from_str_radix(&s, 16).map_err(D::Error::custom)
    }
}

/// One FILE_BASIC_INFO reading of the original.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Times {
    #[serde(with = "decimal")]
    pub creation: u64,
    #[serde(with = "decimal")]
    pub last_write: u64,
    #[serde(with = "decimal")]
    pub change: u64,
    #[serde(with = "decimal")]
    pub last_access: u64,
    #[serde(with = "hex32")]
    pub attributes: u32,
}

impl Times {
    /// Fields that must stay equal after the copy, with their names.
    fn fixed(&self) -> [(&'static str, u64); 4] {
        [
            ("creation time", self.creation),
            ("write time", self.last_write),
            ("change time", self.change),
            ("attributes", u64::from(self.attributes)),
        ]
    }
}

/// Before and after reading of the same open original.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Pair {
    pub before: Times,
    pub after: Times,
    pub last_access_changed: bool,
}

impl Pair {
    /// Refuse a change of any time except the last access, or of attributes.
    pub fn compare(before: Times, after: Times) -> Result<Self> {
        let changed: Vec<String> = before
            .fixed()
            .iter()
            .zip(after.fixed())
            .filter(|(a, b)| a.1 != b.1)
            .map(|(a, b)| format!("{} {} → {}", a.0, a.1, b.1))
            .collect();
        ensure(
            changed.is_empty(),
            &format!(
                "Original metadata changed during copying: {}",
                changed.join(", ")
            ),
        )?;
        Ok(Self {
            before,
            after,
            last_access_changed: before.last_access != after.last_access,
        })
    }

    /// The manifest stores the write time as Unix nanoseconds. Both values
    /// come from Windows at 100 ns resolution and must name the same instant.
    /// Host unit tests read nanosecond Unix times, so only Windows demands
    /// whole FILETIME ticks.
    pub fn matches_unix_ns(&self, unix_ns: u128) -> bool {
        (!cfg!(windows) || unix_ns.is_multiple_of(100))
            && u128::from(self.before.last_write) == UNIX_EPOCH_FILETIME + unix_ns / 100
    }
}

/// One original in the list. The copy stays in `folder`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Original {
    pub folder: String,
    pub id: String,
    pub path: String,
    pub bytes: usize,
    #[serde(flatten)]
    pub pair: Pair,
    /// RC-09. Absent only in the RC-08 form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<Security>,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct List {
    pub schema: String,
    pub time_unit: String,
    pub items: Vec<Original>,
}

impl List {
    pub fn new(items: Vec<Original>) -> Self {
        Self {
            schema: SCHEMA.into(),
            time_unit: UNIT.into(),
            items,
        }
    }
    /// `security` says which form the session revision requires: the RC-09
    /// form with a security record per item, or the older RC-08 form.
    pub fn parse(raw: &[u8], security: bool) -> Result<Self> {
        let list: Self = serde_json::from_slice(raw)?;
        let schema = if security { SCHEMA } else { SCHEMA_V1 };
        ensure(
            list.schema == schema && list.time_unit == UNIT,
            "Unknown version of the original metadata list",
        )?;
        for item in &list.items {
            ensure(
                Pair::compare(item.pair.before, item.pair.after)? == item.pair,
                "Inconsistent comparison of original metadata",
            )?;
            match &item.security {
                Some(s) => ensure(
                    security && s.checked()? == *s,
                    "Inconsistent description of original permissions",
                )?,
                None => ensure(!security, "No description of original permissions")?,
            }
        }
        Ok(list)
    }

    /// Counts of read, denied and failed security records.
    pub fn security_counts(&self) -> Option<(usize, usize, usize)> {
        let mut counts = (0, 0, 0);
        for item in &self.items {
            match item.security.as_ref()?.state {
                State::Read => counts.0 += 1,
                State::Denied => counts.1 += 1,
                State::Error => counts.2 += 1,
            }
        }
        Some(counts)
    }
}

/// ERROR_ACCESS_DENIED: the DACL does not grant READ_CONTROL to the reader.
pub const ACCESS_DENIED: u32 = 5;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// The descriptor was read and is kept as bytes.
    Read,
    /// The system refused the read (code 5). Says nothing about the list.
    Denied,
    /// Any other failure, or a descriptor outside the documented format.
    Error,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Dacl {
    /// SE_DACL_PRESENT not set: no DACL, the object grants full access.
    Absent,
    /// DACL present with no list (null DACL): full access for everyone.
    Null,
    /// A list of access control entries. Zero entries deny all access.
    List,
}

/// Fields derived from the descriptor bytes. Recomputed when a list is read,
/// so a changed summary is refused.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub owner: Option<String>,
    pub group: Option<String>,
    pub dacl: Dacl,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aces: Option<u16>,
    /// SE_DACL_PROTECTED: entries are not inherited from the parent.
    pub protected: bool,
}

/// Security descriptor of the original: owner, group and DACL. The SACL is
/// not requested (it needs SeSecurityPrivilege).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Security {
    pub state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_error: Option<u32>,
    /// Self-relative descriptor as lowercase hex, exactly as returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<Summary>,
}

impl Security {
    /// Record of descriptor bytes. Bytes outside the format are an error
    /// state without a code, never a guessed list.
    pub fn from_bytes(sd: &[u8]) -> Self {
        match describe(sd) {
            Ok(summary) => Self {
                state: State::Read,
                os_error: None,
                descriptor: Some(sd.iter().map(|b| format!("{b:02x}")).collect()),
                summary: Some(summary),
            },
            Err(_) => Self::failed(None),
        }
    }

    pub fn failed(code: Option<u32>) -> Self {
        Self {
            state: if code == Some(ACCESS_DENIED) {
                State::Denied
            } else {
                State::Error
            },
            os_error: code,
            descriptor: None,
            summary: None,
        }
    }

    /// The record as it must be for its own bytes or code.
    fn checked(&self) -> Result<Self> {
        match (self.state, &self.descriptor) {
            (State::Read, Some(hex)) => {
                ensure(
                    self.os_error.is_none()
                        && hex.len() % 2 == 0
                        && hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')),
                    "Permission descriptor not in hexadecimal notation",
                )?;
                let bytes: Vec<u8> = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap_or(0))
                    .collect();
                let again = Self::from_bytes(&bytes);
                ensure(
                    again.state == State::Read,
                    "Malformed permission descriptor",
                )?;
                Ok(again)
            }
            (State::Read, None) => Err(Error::Invalid(
                "Permission descriptor read without bytes".into(),
            )),
            (_, Some(_)) => Err(Error::Invalid(
                "Descriptor bytes present for a failed read".into(),
            )),
            (State::Denied, None) => {
                ensure(
                    self.os_error == Some(ACCESS_DENIED),
                    "Access denied without code 5",
                )?;
                Ok(Self::failed(self.os_error))
            }
            (State::Error, None) => {
                ensure(
                    self.os_error != Some(ACCESS_DENIED),
                    "Code 5 recorded as a different error",
                )?;
                Ok(Self::failed(self.os_error))
            }
        }
    }

    /// Short text for people. Never calls a refused read an empty list.
    pub fn label(&self) -> String {
        match (self.state, &self.summary) {
            (State::Read, Some(s)) => {
                let list = match (s.dacl, s.aces) {
                    (Dacl::Absent, _) => "no DACL (full access)".to_owned(),
                    (Dacl::Null, _) => "empty DACL value (null DACL, full access)".to_owned(),
                    (Dacl::List, Some(0)) => {
                        "list without entries (0 ACE, access denied to everyone)".to_owned()
                    }
                    (Dacl::List, n) => format!("list: {} ACE", n.unwrap_or(0)),
                };
                format!(
                    "{list}{}",
                    if s.protected { ", no inheritance" } else { "" }
                )
            }
            (State::Denied, _) => {
                format!(
                    "no right to read the permission descriptor (code {ACCESS_DENIED}), list unknown"
                )
            }
            (_, _) => match self.os_error {
                Some(code) => {
                    format!("error reading the permission descriptor (code {code}), list unknown")
                }
                None => "malformed permission descriptor, list unknown".to_owned(),
            },
        }
    }
}

fn u16_at(b: &[u8], at: usize) -> Result<u16> {
    b.get(at..at + 2)
        .map(|x| u16::from_le_bytes([x[0], x[1]]))
        .ok_or_else(|| Error::Invalid("Permission descriptor too short".into()))
}
fn u32_at(b: &[u8], at: usize) -> Result<usize> {
    b.get(at..at + 4)
        .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as usize)
        .ok_or_else(|| Error::Invalid("Permission descriptor too short".into()))
}

/// SID at `at` as S-R-I-S... text, in the form used by SDDL.
fn sid(b: &[u8], at: usize) -> Result<Option<String>> {
    if at == 0 {
        return Ok(None);
    }
    let head = b
        .get(at..at + 8)
        .ok_or_else(|| Error::Invalid("SID outside the descriptor".into()))?;
    let count = usize::from(head[1]);
    ensure(head[0] == 1 && count <= 15, "Unknown SID version")?;
    let authority = head[2..8]
        .iter()
        .fold(0u64, |a, &x| (a << 8) | u64::from(x));
    let mut text = if authority >> 32 == 0 {
        format!("S-1-{authority}")
    } else {
        format!("S-1-0x{authority:012X}")
    };
    for i in 0..count {
        text.push_str(&format!("-{}", u32_at(b, at + 8 + 4 * i)?));
    }
    Ok(Some(text))
}

/// Pure reading of a self-relative SECURITY_DESCRIPTOR: header, owner and
/// group SIDs, and the DACL with its entry count. Every offset and length is
/// checked against the bytes.
pub fn describe(sd: &[u8]) -> Result<Summary> {
    const DACL_PRESENT: u16 = 0x0004;
    const DACL_PROTECTED: u16 = 0x1000;
    const SELF_RELATIVE: u16 = 0x8000;
    ensure(
        sd.len() >= 20 && sd[0] == 1,
        "Unknown permission descriptor header",
    )?;
    let control = u16_at(sd, 2)?;
    ensure(
        control & SELF_RELATIVE != 0,
        "Permission descriptor is not self-relative",
    )?;
    let owner = sid(sd, u32_at(sd, 4)?)?;
    let group = sid(sd, u32_at(sd, 8)?)?;
    let at = u32_at(sd, 16)?;
    let (dacl, aces) = if control & DACL_PRESENT == 0 {
        ensure(at == 0, "DACL without presence flag")?;
        (Dacl::Absent, None)
    } else if at == 0 {
        (Dacl::Null, None)
    } else {
        let revision = *sd
            .get(at)
            .ok_or_else(|| Error::Invalid("DACL outside the descriptor".into()))?;
        ensure(revision == 2 || revision == 4, "Unknown DACL version")?;
        let size = usize::from(u16_at(sd, at + 2)?);
        let count = u16_at(sd, at + 4)?;
        let end = at + size;
        ensure(size >= 8 && end <= sd.len(), "DACL outside the descriptor")?;
        let mut pos = at + 8;
        for _ in 0..count {
            ensure(pos + 4 <= end, "ACE entry outside the list")?;
            let ace = usize::from(u16_at(sd, pos + 2)?);
            ensure(ace >= 8 && pos + ace <= end, "ACE entry outside the list")?;
            pos += ace;
        }
        (Dacl::List, Some(count))
    };
    Ok(Summary {
        owner,
        group,
        dacl,
        aces,
        protected: control & DACL_PROTECTED != 0,
    })
}

/// RC-09. The descriptor of the open original, read once before the copy.
#[cfg(windows)]
pub(crate) fn security(file: &File) -> Result<Security> {
    Ok(match difiro_disk_space::security_descriptor(file) {
        Ok(sd) => Security::from_bytes(&sd),
        Err(e) => Security::failed(e.raw_os_error().map(|c| c as u32)),
    })
}

/// Host unit tests only: a fixed synthetic descriptor, never evidence.
#[cfg(all(not(windows), test))]
pub(crate) fn security(_: &File) -> Result<Security> {
    Ok(Security::from_bytes(&tests::descriptor(Some(1), true)))
}

#[cfg(all(not(windows), not(test)))]
pub(crate) fn security(_: &File) -> Result<Security> {
    Err(Error::Invalid(
        "Original permission descriptor requires Windows".into(),
    ))
}

#[cfg(any(windows, test))]
fn ticks(v: i64, what: &str) -> Result<u64> {
    u64::try_from(v).map_err(|_| Error::Invalid(format!("Negative FILETIME: {what}")))
}

/// FILE_BASIC_INFO from the handle the copy reads from.
#[cfg(windows)]
pub(crate) fn read(file: &File) -> Result<Times> {
    let b = difiro_disk_space::basic_info(file).map_err(|e| {
        Error::Io(std::io::Error::new(
            e.kind(),
            format!("FILE_BASIC_INFO: {e}"),
        ))
    })?;
    Ok(Times {
        creation: ticks(b.creation, "creation")?,
        last_write: ticks(b.last_write, "write")?,
        change: ticks(b.change, "change")?,
        last_access: ticks(b.last_access, "access")?,
        attributes: b.attributes,
    })
}

/// Host unit tests only. Not evidence: the record format is checked on
/// Windows with FILE_BASIC_INFO.
#[cfg(all(not(windows), test))]
pub(crate) fn read(file: &File) -> Result<Times> {
    use std::os::unix::fs::MetadataExt;
    let m = file.metadata()?;
    let ft = |s: i64, ns: i64| ticks(s * 10_000_000 + ns / 100 + 116_444_736_000_000_000, "test");
    Ok(Times {
        creation: ft(m.mtime(), m.mtime_nsec())?,
        last_write: ft(m.mtime(), m.mtime_nsec())?,
        change: ft(m.ctime(), m.ctime_nsec())?,
        last_access: ft(m.atime(), m.atime_nsec())?,
        attributes: 0x20,
    })
}

#[cfg(all(not(windows), not(test)))]
pub(crate) fn read(_: &File) -> Result<Times> {
    Err(Error::Invalid(
        "Original metadata list requires Windows".into(),
    ))
}

/// FILETIME as UTC text for people. The list keeps the exact number.
pub fn utc(ticks: u64) -> String {
    crate::clock::utc(ticks).unwrap_or_else(|_| format!("FILETIME {ticks}"))
}

/// Attribute letters in the order used by Windows Explorer and attrib.
pub fn attribute_names(a: u32) -> String {
    let names = [
        (0x1, "R"),
        (0x2, "H"),
        (0x4, "S"),
        (0x20, "A"),
        (0x80, "N"),
        (0x100, "T"),
        (0x200, "P"),
        (0x400, "L"),
        (0x800, "C"),
        (0x1000, "O"),
        (0x2000, "I"),
        (0x4000, "E"),
    ];
    let set: Vec<&str> = names
        .iter()
        .filter(|(bit, _)| a & bit != 0)
        .map(|(_, n)| *n)
        .collect();
    if set.is_empty() {
        format!("{a:08x}")
    } else {
        format!("{} ({a:08x})", set.join(""))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(last_access: u64) -> Times {
        Times {
            creation: 132_000_000_000_000_000,
            last_write: 132_000_000_010_000_000,
            change: 132_000_000_020_000_000,
            last_access,
            attributes: 0x21,
        }
    }

    #[test]
    fn unchanged_original_passes_and_access_is_reported() {
        let same = Pair::compare(t(5), t(5)).unwrap();
        assert!(!same.last_access_changed);
        let read = Pair::compare(t(5), t(6)).unwrap();
        assert!(read.last_access_changed);
        assert_eq!(read.after.last_access, 6);
    }

    #[test]
    fn every_fixed_field_is_refused_when_changed() {
        let fields: [fn(&mut Times); 4] = [
            |x| x.creation += 1,
            |x| x.last_write += 1,
            |x| x.change += 1,
            |x| x.attributes |= 0x2,
        ];
        for (i, change) in fields.iter().enumerate() {
            let mut after = t(5);
            change(&mut after);
            let e = Pair::compare(t(5), after).unwrap_err().to_string();
            assert!(e.contains("Original metadata changed"), "{i}: {e}");
        }
        let mut after = t(5);
        after.last_write += 1;
        after.attributes = 0x1;
        let e = Pair::compare(t(5), after).unwrap_err().to_string();
        assert!(
            e.contains("write time") && e.contains("attributes 33 → 1"),
            "{e}"
        );
    }

    #[test]
    fn list_round_trip_keeps_exact_filetime_text() {
        let pair = Pair::compare(t(u64::MAX), t(u64::MAX)).unwrap();
        let list = List::new(vec![Original {
            folder: "item-0001".into(),
            id: "a".into(),
            path: "C:\\x\\a.bin".into(),
            bytes: 3,
            pair,
            security: Some(Security::from_bytes(&descriptor(Some(2), false))),
        }]);
        let raw = serde_json::to_vec_pretty(&list).unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();
        assert!(text.contains("\"18446744073709551615\""), "{text}");
        assert!(text.contains("\"attributes\": \"00000021\""), "{text}");
        assert_eq!(List::parse(&raw, true).unwrap().items, list.items);
        assert!(List::parse(&raw, false).is_err());
    }

    #[test]
    fn forged_lists_are_refused() {
        let pair = Pair::compare(t(5), t(6)).unwrap();
        let list = List::new(vec![Original {
            folder: "item-0001".into(),
            id: "a".into(),
            path: "C:\\a".into(),
            bytes: 1,
            pair,
            security: Some(Security::from_bytes(&descriptor(Some(1), true))),
        }]);
        let good = serde_json::to_value(&list).unwrap();
        let cases: [fn(&mut serde_json::Value); 8] = [
            |v| v["schema"] = "difiro.originals/1".into(),
            |v| v["time_unit"] = "unix_ns".into(),
            |v| v["items"][0]["last_access_changed"] = false.into(),
            |v| v["items"][0]["after"]["change"] = "132000000020000001".into(),
            |v| v["items"][0]["before"]["creation"] = 132_000_000_000_000_000u64.into(),
            |v| v["items"][0]["before"]["creation"] = "0132000000000000000".into(),
            |v| v["items"][0]["before"]["attributes"] = "00000021 ".into(),
            |v| v["items"][0]["extra"] = 1.into(),
        ];
        for (i, forge) in cases.iter().enumerate() {
            let mut v = good.clone();
            forge(&mut v);
            assert!(
                List::parse(&serde_json::to_vec(&v).unwrap(), true).is_err(),
                "case {i}"
            );
        }
        assert!(List::parse(&serde_json::to_vec(&good).unwrap(), true).is_ok());
    }

    #[test]
    fn write_time_matches_manifest_instant() {
        let mut before = t(5);
        before.last_write = UNIX_EPOCH_FILETIME as u64 + 17_000_000_000_000_001;
        let pair = Pair::compare(before, before).unwrap();
        assert!(pair.matches_unix_ns(1_700_000_000_000_000_100));
        assert!(!pair.matches_unix_ns(1_700_000_000_000_000_200));
        assert_eq!(
            pair.matches_unix_ns(1_700_000_000_000_000_101),
            !cfg!(windows)
        );
    }

    // Windows only: FILE_BASIC_INFO against times and attributes set
    // through the documented std API, and a copy that leaves them unchanged.
    #[cfg(windows)]
    #[test]
    fn windows_reads_set_times_and_attributes_and_copy_keeps_them() {
        use std::os::windows::fs::{FileTimesExt, OpenOptionsExt};
        use std::time::{Duration, UNIX_EPOCH};
        let dir = std::env::temp_dir().join(format!("difiro-rc08-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("oryginal.bin");
        let ft = |d: Duration| (UNIX_EPOCH_FILETIME + d.as_nanos() / 100) as u64;
        let created = Duration::new(1_500_000_000, 123_456_700);
        let written = Duration::new(1_600_000_000, 765_432_100);
        let accessed = Duration::new(1_650_000_000, 0);
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .attributes(0x2) // FILE_ATTRIBUTE_HIDDEN
                .open(&path)
                .unwrap();
            std::io::Write::write_all(&mut f, &[7; 4099]).unwrap();
            f.set_times(
                std::fs::FileTimes::new()
                    .set_created(UNIX_EPOCH + created)
                    .set_modified(UNIX_EPOCH + written)
                    .set_accessed(UNIX_EPOCH + accessed),
            )
            .unwrap();
        }
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&path, perms).unwrap();
        let t = read(&File::open(&path).unwrap()).unwrap();
        assert_eq!((t.creation, t.last_write), (ft(created), ft(written)));
        assert_eq!(t.attributes & 0x3, 0x3, "{:08x}", t.attributes);
        assert!(t.change >= t.last_write);
        let dst = dir.join("kopia.bin");
        let input = crate::storage::input(&path, 4099).unwrap();
        let (_, mtime, pair, security, _, _) =
            crate::storage::copy(input, &dst, 4099, &mut || None).unwrap();
        assert_eq!(security.state, State::Read, "{security:?}");
        assert!(pair.matches_unix_ns(mtime));
        assert_eq!(pair.before.creation, ft(created));
        assert_eq!(pair.after.last_write, ft(written));
        assert_eq!(pair.before.attributes, pair.after.attributes);
        let after = read(&File::open(&path).unwrap()).unwrap();
        assert_eq!(
            (
                after.creation,
                after.last_write,
                after.change,
                after.attributes
            ),
            (t.creation, t.last_write, t.change, t.attributes)
        );
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        std::fs::set_permissions(&path, perms).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Synthetic self-relative descriptor: owner S-1-5-32-544, group S-1-5-18
    /// and either a null DACL (`None`) or a list of `n` allow entries.
    pub(super) fn descriptor(aces: Option<u16>, protected: bool) -> Vec<u8> {
        let mut control: u16 = 0x8000 | 0x0004;
        if protected {
            control |= 0x1000;
        }
        let dacl_at: u32 = if aces.is_some() { 48 } else { 0 };
        let mut sd = vec![1, 0];
        sd.extend(control.to_le_bytes());
        for at in [20u32, 36, 0, dacl_at] {
            sd.extend(at.to_le_bytes());
        }
        sd.extend([1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0]);
        let system = [1u8, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        sd.extend(system);
        if let Some(n) = aces {
            sd.extend([2, 0]);
            sd.extend((8 + 20 * n).to_le_bytes());
            sd.extend(n.to_le_bytes());
            sd.extend([0, 0]);
            for _ in 0..n {
                sd.extend([0, 0, 20, 0]);
                sd.extend(0x001f_01ffu32.to_le_bytes());
                sd.extend(system);
            }
        }
        sd
    }

    #[test]
    fn descriptor_states_are_kept_apart() {
        let null = describe(&descriptor(None, false)).unwrap();
        assert_eq!((null.dacl, null.aces), (Dacl::Null, None));
        assert_eq!(null.owner.as_deref(), Some("S-1-5-32-544"));
        assert_eq!(null.group.as_deref(), Some("S-1-5-18"));
        let empty = describe(&descriptor(Some(0), true)).unwrap();
        assert_eq!(
            (empty.dacl, empty.aces, empty.protected),
            (Dacl::List, Some(0), true)
        );
        let three = describe(&descriptor(Some(3), false)).unwrap();
        assert_eq!(
            (three.dacl, three.aces, three.protected),
            (Dacl::List, Some(3), false)
        );
        let mut absent = descriptor(None, false);
        absent[2] &= !0x04;
        assert_eq!(describe(&absent).unwrap().dacl, Dacl::Absent);
        let labels = [
            Security::from_bytes(&descriptor(None, false)).label(),
            Security::from_bytes(&descriptor(Some(0), false)).label(),
            Security::from_bytes(&descriptor(Some(3), true)).label(),
            Security::failed(Some(ACCESS_DENIED)).label(),
            Security::failed(Some(2)).label(),
        ];
        assert!(labels[0].contains("null DACL, full access"), "{labels:?}");
        assert!(labels[1].contains("0 ACE, access denied"), "{labels:?}");
        assert_eq!(labels[2], "list: 3 ACE, no inheritance");
        assert!(labels[3].contains("code 5") && labels[3].contains("list unknown"));
        assert!(!labels[3].contains("0 ACE") && !labels[3].contains("empty"));
        assert!(labels[4].contains("code 2"));
        assert_eq!(Security::failed(Some(ACCESS_DENIED)).state, State::Denied);
        assert_eq!(Security::failed(Some(1)).state, State::Error);
    }

    #[test]
    fn malformed_descriptors_are_errors_not_lists() {
        let good = descriptor(Some(2), false);
        let cases: [fn(&mut Vec<u8>); 9] = [
            |d| d.truncate(19),
            |d| d[0] = 2,
            |d| d[3] &= 0x7f,   // not self-relative
            |d| d[4] = 250,     // owner outside
            |d| d[21] = 16,     // SID with too many parts
            |d| d.truncate(60), // DACL cut
            |d| d[52] = 3,      // more ACEs than bytes
            |d| d[58] = 4,      // ACE shorter than its header and mask
            |d| d[48] = 9,      // unknown ACL revision
        ];
        for (i, cut) in cases.iter().enumerate() {
            let mut d = good.clone();
            cut(&mut d);
            assert!(describe(&d).is_err(), "case {i}");
            let s = Security::from_bytes(&d);
            assert_eq!(
                (s.state, s.os_error, &s.summary),
                (State::Error, None, &None)
            );
            assert!(s.label().contains("list unknown"));
        }
        assert!(describe(&good).is_ok());
    }

    #[test]
    fn forged_security_records_are_refused() {
        let pair = Pair::compare(t(5), t(5)).unwrap();
        let item = |security| Original {
            folder: "item-0001".into(),
            id: "a".into(),
            path: "C:\\a".into(),
            bytes: 1,
            pair,
            security,
        };
        let list = List::new(vec![
            item(Some(Security::from_bytes(&descriptor(Some(1), false)))),
            item(Some(Security::failed(Some(ACCESS_DENIED)))),
            item(Some(Security::failed(Some(32)))),
        ]);
        let good = serde_json::to_value(&list).unwrap();
        assert_eq!(
            good["items"][1]["security"],
            serde_json::json!({"state":"denied","os_error":5})
        );
        let parsed = List::parse(&serde_json::to_vec(&good).unwrap(), true).unwrap();
        assert_eq!(parsed.security_counts(), Some((1, 1, 1)));
        let cases: [fn(&mut serde_json::Value); 10] = [
            |v| v["items"][0]["security"]["summary"]["aces"] = 0.into(),
            |v| v["items"][0]["security"]["summary"]["dacl"] = "null".into(),
            |v| v["items"][0]["security"]["summary"]["owner"] = "S-1-1-0".into(),
            |v| v["items"][0]["security"]["descriptor"] = "01".into(),
            |v| v["items"][0]["security"]["descriptor"] = "0G".into(),
            |v| v["items"][1]["security"] = serde_json::json!({"state":"read","summary":{"owner":null,"group":null,"dacl":"list","aces":0,"protected":false}}),
            |v| v["items"][1]["security"]["os_error"] = 2.into(),
            |v| v["items"][2]["security"]["os_error"] = 5.into(),
            |v| v["items"][2]["security"]["descriptor"] = "00".into(),
            |v| {
                v["items"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("security")
                    .map(drop)
                    .unwrap()
            },
        ];
        for (i, forge) in cases.iter().enumerate() {
            let mut v = good.clone();
            forge(&mut v);
            assert!(
                List::parse(&serde_json::to_vec(&v).unwrap(), true).is_err(),
                "case {i}"
            );
        }
        // The RC-08 form: no security records, old schema name.
        let mut old = good.clone();
        old["schema"] = SCHEMA_V1.into();
        for i in 0..3 {
            old["items"][i].as_object_mut().unwrap().remove("security");
        }
        let v1 = List::parse(&serde_json::to_vec(&old).unwrap(), false).unwrap();
        assert_eq!(v1.security_counts(), None);
        assert!(List::parse(&serde_json::to_vec(&old).unwrap(), true).is_err());
    }

    // RC-09, Windows only. DACLs set through the lab helper (SDDL text and
    // SetFileSecurityW), then copied and recorded. The OWNER RIGHTS entry
    // grants the owner only data, attributes and SYNCHRONIZE: no READ_CONTROL.
    #[cfg(windows)]
    #[test]
    fn windows_security_states_and_copy_without_read_control() {
        let set = |path: &std::path::Path, sddl: &str| {
            difiro_disk_space::set_dacl_sddl(path, sddl).unwrap();
        };
        let dir = std::env::temp_dir().join(format!("difiro-rc09-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut seen = Vec::new();
        for (name, sddl) in [
            ("dziedziczona.bin", None),
            ("null-dacl.bin", Some("D:NO_ACCESS_CONTROL")),
            ("jeden-wpis.bin", Some("D:PAI(A;;FA;;;WD)")),
            ("bez-read-control.bin", Some("D:PAI(A;;0x100081;;;OW)")),
        ] {
            // OWNER RIGHTS came with Windows Vista.
            if name == "bez-read-control.bin"
                && crate::category::windows_version().is_some_and(|(v, _)| v.0 < 6)
            {
                continue;
            }
            let path = dir.join(name);
            std::fs::write(&path, [9u8; 777]).unwrap();
            if let Some(sddl) = sddl {
                set(&path, sddl);
            }
            if name == "bez-read-control.bin" {
                // GENERIC_READ asks for READ_CONTROL and FILE_READ_EA too:
                // the old way of opening the source is refused.
                let e = File::open(&path).unwrap_err();
                assert_eq!(e.raw_os_error(), Some(5), "{e}");
            }
            let input = crate::storage::input(&path, 777).unwrap();
            let dst = dir.join(format!("kopia-{name}"));
            let (_, _, _, security, _, _) =
                crate::storage::copy(input, &dst, 777, &mut || None).unwrap();
            assert_eq!(std::fs::read(&dst).unwrap(), [9u8; 777]);
            seen.push(security);
        }
        let s = &seen[0];
        let summary = s.summary.as_ref().unwrap();
        assert_eq!((s.state, summary.dacl), (State::Read, Dacl::List), "{s:?}");
        assert!(
            summary.aces.unwrap() >= 1 && summary.owner.is_some(),
            "{s:?}"
        );
        let null = seen[1].summary.as_ref().unwrap();
        assert_eq!(
            (seen[1].state, null.dacl, null.aces),
            (State::Read, Dacl::Null, None)
        );
        let one = seen[2].summary.as_ref().unwrap();
        assert_eq!((one.dacl, one.aces), (Dacl::List, Some(1)), "{:?}", seen[2]);
        if let Some(denied) = seen.get(3) {
            assert_eq!(
                (denied.state, denied.os_error, &denied.descriptor),
                (State::Denied, Some(ACCESS_DENIED), &None)
            );
            assert!(denied.label().contains("code 5"));
        }
        // Records survive the list round trip with their own bytes.
        let list = List::new(
            seen.iter()
                .enumerate()
                .map(|(i, s)| Original {
                    folder: format!("item-{i:04}"),
                    id: i.to_string(),
                    path: "C:\\x".into(),
                    bytes: 777,
                    pair: Pair::compare(t(1), t(1)).unwrap(),
                    security: Some(s.clone()),
                })
                .collect(),
        );
        let raw = serde_json::to_vec(&list).unwrap();
        assert_eq!(
            List::parse(&raw, true).unwrap().security_counts(),
            Some((3, seen.len() - 3, 0))
        );
        // Deleting goes through FILE_DELETE_CHILD of the folder.
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn readable_forms() {
        assert_eq!(attribute_names(0x21), "RA (00000021)");
        assert_eq!(attribute_names(0), "00000000");
        assert_eq!(
            utc(UNIX_EPOCH_FILETIME as u64),
            crate::clock::utc(UNIX_EPOCH_FILETIME as u64).unwrap()
        );
    }
}
