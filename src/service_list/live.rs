//! DI-006bn. DFSL0008. Win32 services read from the SCM of an isolated laboratory machine.
//! The only interpreter of these records. Views such as RUN-08 borrow the result.
use super::{OWN, SHARED, STATES, number, pid_status, startup::Startup};
use crate::{Error, Result, ensure, run_list::program};

pub(crate) const FORMAT: &str = "DFSL0008";
pub(crate) const LOCATION: &str = "DFSL0008 · service count +8, records from +12. Record: type +0, state +4, PID +8, configuration result +12, startup type +16, delay flag result +20, flag +24, omitted arguments +28, name characters +32, program characters +36, UTF-16LE name and program from +40.";
const HEADER: usize = 12;
const RECORD: usize = 40;
/// DiFiro limit. Reaching it is recorded by the probe as a gap.
pub const MAX_SERVICES: usize = 2048;
/// Documented limit of a service name.
pub const MAX_NAME: usize = 256;
/// QueryServiceConfigW returns at most 8 KiB.
pub const MAX_PROGRAM: usize = 4096;
/// Service type bits beside own and shared process, winnt.h. Drivers are out of scope.
const USER: u32 = 0x40;
const INSTANCE: u32 = 0x80;
const INTERACTIVE: u32 = 0x100;
const PACKAGE: u32 = 0x200;

pub(crate) struct Service {
    /// Position in source.bin, not in the section.
    pub(crate) offset: usize,
    pub(crate) sha256: String,
    service_type: u32,
    state: u32,
    pub(crate) pid: u32,
    pid_status: &'static str,
    pub(crate) startup: Startup,
    pub(crate) name: Vec<u16>,
    pub(crate) program: Vec<u16>,
    pub(crate) omitted: bool,
}
impl Service {
    pub(crate) fn running(&self) -> bool {
        self.state == 4
    }
    pub(crate) fn state(&self) -> &'static str {
        STATES[(self.state - 1) as usize]
    }
    /// A copy of a per-user service made for one sign-in session.
    pub(crate) fn instance(&self) -> bool {
        self.service_type & INSTANCE != 0
    }
    pub(crate) fn kind(&self) -> String {
        // Windows 11 sets both bits for shared services that it runs apart from each other.
        let mut out = String::from(match self.service_type & (OWN | SHARED) {
            OWN => "own process",
            SHARED => "shared process",
            _ => "own and shared process, both markers",
        });
        for (bit, text) in [
            (USER, ", user service"),
            (INSTANCE, ", session instance"),
            (INTERACTIVE, ", interactive"),
            (PACKAGE, ", from an app package"),
        ] {
            if self.service_type & bit != 0 {
                out.push_str(text);
            }
        }
        out
    }
    /// A failed part of the read, or a PID that contradicts the reported state.
    pub(crate) fn gap(&self) -> bool {
        self.startup.gap() || matches!(self.pid_status, "stopped_nonzero" | "active_zero")
    }
}

fn take<'a>(raw: &'a [u8], at: &mut usize, n: usize) -> Result<&'a [u8]> {
    ensure(n <= raw.len() - *at, "Truncated service list")?;
    *at += n;
    Ok(&raw[*at - n..*at])
}
fn text(raw: &[u8], at: &mut usize, units: usize, limit: usize) -> Result<Vec<u16>> {
    ensure(units <= limit, "Service text over the limit")?;
    let units: Vec<u16> = take(raw, at, 2 * units)?
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();
    ensure(!units.contains(&0), "NUL character in service text")?;
    Ok(units)
}

/// `base` is the position of the section in source.bin. The section must end with its last record.
pub(crate) fn parse(raw: &[u8], base: usize) -> Result<Vec<Service>> {
    ensure(
        raw.len() >= HEADER && raw.starts_with(FORMAT.as_bytes()),
        "Invalid service list section",
    )?;
    let count = number(&raw[8..12]) as usize;
    ensure(
        count <= MAX_SERVICES,
        "Too many services in the service list section",
    )?;
    let mut at = HEADER;
    let mut names = std::collections::BTreeSet::new();
    let mut all = Vec::with_capacity(count);
    for _ in 0..count {
        let start = at;
        let head = take(raw, &mut at, RECORD)?;
        let word = |i: usize| number(&head[i..i + 4]);
        let (service_type, state, pid) = (word(0), word(4), word(8));
        ensure(
            service_type & (OWN | SHARED) != 0
                && service_type & !(OWN | SHARED | USER | INSTANCE | INTERACTIVE | PACKAGE) == 0,
            "Service type outside the profile",
        )?;
        ensure((1..=7).contains(&state), "Unknown service state")?;
        let startup =
            Startup::from_words([word(12), word(16), word(20), word(24)], base + start + 12)?;
        let cut = word(28);
        ensure(cut <= 1, "Unknown service marker")?;
        let name = text(raw, &mut at, word(32) as usize, MAX_NAME)?;
        let path = text(raw, &mut at, word(36) as usize, MAX_PROGRAM)?;
        ensure(
            !name.is_empty() && !name.iter().any(|u| matches!(u, 0x2F | 0x5C)),
            "Invalid service name",
        )?;
        ensure(
            startup.read() || (path.is_empty() && cut == 0),
            "Configuration data for a failed service read",
        )?;
        // The probe must have cut the command line. A second pass changes nothing.
        ensure(
            program(&path) == (path.clone(), false),
            "Arguments in the service program field",
        )?;
        // SCM names ignore case. Unpaired surrogates stay distinct.
        let key: Vec<std::result::Result<String, u16>> = char::decode_utf16(name.iter().copied())
            .map(|c| {
                c.map(|c| c.to_uppercase().collect())
                    .map_err(|e| e.unpaired_surrogate())
            })
            .collect();
        ensure(names.insert(key), "Repeated service name")?;
        all.push(Service {
            offset: base + start,
            sha256: crate::hash(&raw[start..at]),
            service_type,
            state,
            pid,
            pid_status: pid_status(state, Some(pid), true),
            startup,
            name,
            program: path,
            omitted: cut == 1,
        });
    }
    if at != raw.len() {
        return Err(Error::Invalid("Extra service list data".into()));
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(count: u32, names: &[&[u16]]) -> Vec<u8> {
        let mut raw = FORMAT.as_bytes().to_vec();
        raw.extend(count.to_le_bytes());
        for n in names {
            for v in [0x10, 1, 0, 0, 3, 0, 0, 0, n.len() as u32, 0] {
                raw.extend(v.to_le_bytes());
            }
            raw.extend(n.iter().flat_map(|u| u.to_le_bytes()));
        }
        raw
    }

    #[test]
    fn count_offsets_and_unpaired_surrogates() {
        // Two different unpaired surrogates would be one name after a lossy conversion.
        let raw = section(2, &[&[0xD800], &[0xD801]]);
        let all = parse(&raw, 40).unwrap();
        assert_eq!((all[0].offset, all[1].offset), (52, 94));
        assert_eq!(all[1].sha256, crate::hash(&raw[54..]));
        assert!(!all[0].gap() && !all[0].running() && all[0].program.is_empty());
        for bad in [
            section(2, &[&[0xD800], &[0xD800]]),
            section(1, &[&[0xD800], &[0xD801]]),
            section(3, &[&[0xD800], &[0xD801]]),
            section(u32::MAX, &[]),
        ] {
            assert!(parse(&bad, 40).is_err());
        }
        assert!(parse(&section(0, &[]), 0).unwrap().is_empty());
    }
}
