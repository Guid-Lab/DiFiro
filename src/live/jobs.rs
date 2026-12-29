//! Scheduled tasks of Windows before Vista: `.job` files (MS-TSCH, 2.4).

/// The part of a task file with a fixed size.
const FIXED: usize = 68;
const TRIGGER: usize = 48;

#[derive(Debug, Default, PartialEq)]
pub struct Job {
    pub program: String,
    /// Can hold secrets. Never shown.
    pub parameters: String,
    pub author: String,
    pub comment: String,
    pub disabled: bool,
    pub hidden: bool,
    /// Clock of the computer as stored, without a time zone.
    pub last_run: Option<String>,
    pub exit_code: u32,
    pub triggers: Vec<String>,
}

fn word(data: &[u8], at: usize) -> Option<u16> {
    let bytes = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}

fn long(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// A length in characters with the final zero, then the text.
fn string(data: &[u8], at: &mut usize) -> Option<String> {
    let len = usize::from(word(data, *at)?) * 2;
    let from = *at + 2;
    let (units, _) = data.get(from..from + len)?.as_chunks::<2>();
    *at = from + len;
    let units: Vec<u16> = units
        .iter()
        .map(|u| u16::from_le_bytes(*u))
        .take_while(|u| *u != 0)
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn trigger(data: &[u8]) -> Option<String> {
    let kind = match long(data, 32)? {
        0 => "Once",
        1 => "Daily",
        2 => "Weekly",
        3 => "Monthly",
        4 => "Monthly by weekday",
        5 => "When idle",
        6 => "At system start",
        7 => "At logon",
        _ => "Unknown",
    };
    let mut out = kind.to_owned();
    if long(data, 32)? < 5 {
        let (hour, minute) = (word(data, 16)?, word(data, 18)?);
        out += &format!(" at {hour:02}:{minute:02}");
    }
    if long(data, 28)? & 4 != 0 {
        out += " (disabled)";
    }
    Some(out)
}

pub fn parse(data: &[u8]) -> Result<Job, String> {
    read(data).ok_or_else(|| "the task file is damaged".into())
}

fn read(data: &[u8]) -> Option<Job> {
    let mut at = usize::from(word(data, 20)?);
    let triggers = usize::from(word(data, 22)?);
    // Only file version 1 is defined.
    if data.len() < FIXED || word(data, 2)? != 1 || at < FIXED || triggers < at {
        return None;
    }
    let flags = long(data, 48)?;
    let clock = |n: usize| word(data, 52 + 2 * n);
    let ran = clock(0)? != 0;
    let mut job = Job {
        disabled: flags & 0x4 != 0,
        hidden: flags & 0x200 != 0,
        exit_code: long(data, 40)?,
        last_run: ran.then_some(format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            clock(0)?,
            clock(1)?,
            clock(3)?,
            clock(4)?,
            clock(5)?,
            clock(6)?
        )),
        program: string(data, &mut at)?,
        parameters: string(data, &mut at)?,
        ..Job::default()
    };
    string(data, &mut at)?;
    job.author = string(data, &mut at)?;
    job.comment = string(data, &mut at)?;
    let count = usize::from(word(data, triggers)?);
    let all = data.get(triggers + 2..)?.get(..count * TRIGGER)?;
    let (all, _) = all.as_chunks::<TRIGGER>();
    job.triggers = all.iter().map(|t| trigger(t)).collect::<Option<_>>()?;
    Some(job)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn sample() -> Vec<u8> {
        let mut d = vec![0u8; FIXED];
        let mut set = |at: usize, v: u16| d[at..at + 2].copy_from_slice(&v.to_le_bytes());
        set(0, 0x501);
        set(2, 1);
        set(20, 70);
        set(48, 0x204);
        for (n, v) in [2013, 10, 4, 31, 9, 5, 7, 0].into_iter().enumerate() {
            set(52 + 2 * n, v);
        }
        set(40, 3);
        d.extend([0, 0]);
        for text in [r"C:\lab\a b.exe", "/key secret", r"C:\lab", "anna", ""] {
            let units: Vec<u16> = text.encode_utf16().chain([0]).collect();
            let len = if text.is_empty() { 0 } else { units.len() };
            d.extend((len as u16).to_le_bytes());
            d.extend(units[..len].iter().flat_map(|u| u.to_le_bytes()));
        }
        // User data and reserved data, both empty.
        d.extend([0; 4]);
        let at = d.len() as u16;
        d[22..24].copy_from_slice(&at.to_le_bytes());
        d.extend(2u16.to_le_bytes());
        for (kind, flags) in [(2u32, 0u32), (7, 4)] {
            let mut t = [0u8; TRIGGER];
            t[0] = TRIGGER as u8;
            t[16] = 23;
            t[18] = 5;
            t[28..32].copy_from_slice(&flags.to_le_bytes());
            t[32..36].copy_from_slice(&kind.to_le_bytes());
            d.extend(t);
        }
        d
    }

    #[test]
    fn a_task_file_gives_its_program_state_and_triggers() {
        let job = parse(&sample()).unwrap();
        assert_eq!(job.program, r"C:\lab\a b.exe");
        assert_eq!((job.author.as_str(), job.comment.as_str()), ("anna", ""));
        assert!(job.disabled && job.hidden);
        assert_eq!(job.last_run.as_deref(), Some("2013-10-31 09:05:07"));
        assert_eq!(job.exit_code, 3);
        assert_eq!(job.triggers, ["Weekly at 23:05", "At logon (disabled)"]);
    }

    #[test]
    fn a_damaged_task_file_is_refused_without_a_panic() {
        let whole = sample();
        for len in 0..whole.len() {
            assert!(parse(&whole[..len]).is_err(), "{len}");
        }
        for at in 0..whole.len() {
            let mut one = whole.clone();
            one[at] = 0xFF;
            let _ = parse(&one);
        }
        let mut version = whole;
        version[2] = 2;
        assert!(parse(&version).is_err());
    }
}
