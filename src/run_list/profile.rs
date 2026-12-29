//! DFRN0005. User profiles from ProfileList and Run or RunOnce of each loaded hive.
//! A hive that is not loaded is a reported gap. The probe never loads or mounts it.
//! DFRN0007. The same survey with full names and data. Interrupted reads are gaps too.
use super::*;

pub const PROFILES: &str = "run-profile-lab-v1";
pub const PROFILES_FULL: &str = "run-profile-lab-v2";
pub(super) const FULL_LOCATION: &str = "DFRN0007 · source.bin · FILETIME at 8 and 16. ProfileList: open +24, end +28, subkeys +32, S-1-5-21 profiles +36. From 40, profile blocks of 156 B each: UTF-16LE SID +0, HKEY_USERS\\SID open +128, Run +132, RunOnce +144 (open, end, entries). Then variable-length entries in profile and query order.";
const MAX_FULL_PROFILES: usize = 16;
pub(super) const LOCATION: &str = "DFRN0005 · source.bin · FILETIME at 8 and 16. ProfileList: open +24, end +28, subkeys +32, S-1-5-21 profiles +36. From 40, profile blocks of 156 B each: UTF-16LE SID +0, HKEY_USERS\\SID open +128, Run +132, RunOnce +144 (open, end, entries). Then entries of 606 B each. Scope +0, type +4, length +8, UTF-16LE name +12, data +76, key +598, view +602.";
const START: usize = 40;
const BLOCK: usize = 156;
const MAX_PROFILES: usize = 8;
pub(crate) struct Profiles<const FULL: bool>;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Survey {
    #[serde(deserialize_with = "object")]
    interval: crate::clock::Interval,
    list_open_code: u32,
    list_end_code: u32,
    subkeys: usize,
    list_status: String,
    gaps: usize,
    profiles: Vec<Profile>,
}
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Profile(#[serde(deserialize_with = "object")] Hive);
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hive {
    offset: usize,
    sid: String,
    hive_open_code: u32,
    status: String,
    queries: [Query; 2],
}
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Query(#[serde(deserialize_with = "object")] Outcome);
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Outcome {
    offset: usize,
    key: String,
    open_code: u32,
    end_code: u32,
    count: usize,
    status: String,
}
pub(super) fn read<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Box<Survey>>, D::Error> {
    object(d).map(Some)
}
impl Survey {
    pub(super) fn gaps(&self) -> usize {
        self.gaps
    }
    pub(super) fn summary(&self) -> String {
        let mut out = format!(
            "\nProfileList · {} · open {} · end {} · subkeys {} · S-1-5-21 profiles {} · gaps {}",
            self.list_status,
            self.list_open_code,
            self.list_end_code,
            self.subkeys,
            self.profiles.len(),
            self.gaps
        );
        for Profile(p) in &self.profiles {
            out.push_str(&format!(
                "\nHKU · {} · {} · open {} · byte {}",
                p.sid, p.status, p.hive_open_code, p.offset
            ));
            for Query(q) in &p.queries {
                out.push_str(&format!(
                    "\nHKU · {} · {} · 64 bit · {} · entries {} · open {} · end {} · byte {}",
                    p.sid, q.key, q.status, q.count, q.open_code, q.end_code, q.offset
                ));
            }
        }
        out
    }
}
fn max_size() -> usize {
    START + MAX_PROFILES * BLOCK + MAX_ROWS * VIEWS_WIDTH
}
fn max_full_size() -> usize {
    wide::MAX_FRAME
}
impl<const FULL: bool> Module for Profiles<FULL> {
    fn descriptor(&self) -> &'static Descriptor {
        if FULL {
            return &Descriptor {
                id: PROFILES_FULL,
                name: "Windows Autostart · user profiles in the lab · full names and data",
                format: "DFRN0007",
                structure: "run_list_v7",
                key_tree: "not_applicable",
                driver_required: false,
                scope: "synthetic",
            };
        }
        &Descriptor {
            id: PROFILES,
            name: "Windows Autostart · user profiles in the lab",
            format: "DFRN0005",
            structure: "run_list_v5",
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
                && (START..=if FULL { max_full_size() } else { max_size() }).contains(&p.size),
            "Invalid profile read plan",
        )
    }
    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.ok_or_else(|| Error::Invalid("Profile read missing".into()))?;
        ensure(
            raw.len() == p.size,
            "Profile read size does not match the plan",
        )?;
        parse(raw, FULL).map(Inspection::Run)
    }
}

/// Exactly S-1-5-21-a-b-c-rid. Decimal DWORDs without leading zeros.
fn domain_sid(units: &[u8]) -> Result<String> {
    let mut wide = Vec::new();
    for pair in units.as_chunks::<2>().0 {
        wide.push(u16::from_le_bytes(*pair));
    }
    let end = wide.iter().position(|&u| u == 0).unwrap_or(wide.len());
    ensure(
        end < wide.len() && wide[end..].iter().all(|&u| u == 0),
        "Invalid profile SID",
    )?;
    let text =
        String::from_utf16(&wide[..end]).map_err(|_| Error::Invalid("Invalid SID".into()))?;
    let parts = text
        .strip_prefix("S-1-5-21-")
        .ok_or_else(|| Error::Invalid("SID outside the domain or local profile".into()))?
        .split('-')
        .collect::<Vec<_>>();
    ensure(
        parts.len() == 4
            && parts.iter().all(|p| {
                !p.is_empty()
                    && p.len() <= 10
                    && p.bytes().all(|b| b.is_ascii_digit())
                    && (p.len() == 1 || !p.starts_with('0'))
                    && p.parse::<u32>().is_ok()
            }),
        "Profile SID out of range",
    )?;
    Ok(text)
}

fn query_status(open: u32, end: u32, count: usize) -> Result<&'static str> {
    Ok(match (open, end, count) {
        (2, 0, 0) => "Key missing",
        (5, 0, 0) => "Access denied",
        (0, 259, 0) => "Empty key",
        (0, 259, _) => "Values read",
        (0, 5, _) => "Access denied during the read",
        (0, 234, _) => "Buffer exceeded",
        _ => {
            return Err(Error::Invalid(
                "Inconsistent or unsupported profile query result".into(),
            ));
        }
    })
}

fn parse(raw: &[u8], full: bool) -> Result<Snapshot> {
    let (limit, magic) = if full {
        (max_full_size(), b"DFRN0007")
    } else {
        (max_size(), b"DFRN0005")
    };
    ensure(
        (START..=limit).contains(&raw.len()) && raw.starts_with(magic),
        "Invalid profile frame",
    )?;
    let interval = crate::clock::interval(&raw[8..24], "win32_lab_unconfirmed")?;
    let word = |i: usize| u32::from_le_bytes(raw[i..i + 4].try_into().unwrap());
    let (list_open_code, list_end_code) = (word(24), word(28));
    let (subkeys, n) = (word(32) as usize, word(36) as usize);
    let mut gaps = 0;
    let unopened = list_end_code == 0 && subkeys == 0 && n == 0;
    let list_status = match (list_open_code, list_end_code) {
        (0, 259) => "Profile list read".into(),
        (2, 0) if unopened => "Profile list missing".into(),
        (5, 0) if unopened && !full => "Access denied to the profile list".into(),
        (5, 0) if unopened => "Access denied to the profile list · gap".into(),
        (o, 0) if full && unopened && o != 0 => {
            format!("Profile list open error · code {o} · gap")
        }
        (0, wide::LIMIT) if full => "Profile list · DiFiro limit · gap".into(),
        (0, e) if full && e != 0 => format!("Profile list interrupted · code {e} · gap"),
        _ => {
            return Err(Error::Invalid(
                "Inconsistent profile list read result".into(),
            ));
        }
    };
    if full && list_status.ends_with("gap") {
        gaps += 1;
    }
    let max_profiles = if full {
        MAX_FULL_PROFILES
    } else {
        MAX_PROFILES
    };
    ensure(
        n <= max_profiles && n <= subkeys && subkeys <= 4096,
        "Profile count out of range",
    )?;
    let mut at = START + n * BLOCK;
    ensure(at <= raw.len(), "Truncated profile blocks")?;
    let mut profiles = Vec::new();
    let mut rows = Vec::new();
    let mut sids = std::collections::BTreeSet::new();
    for i in 0..n {
        let offset = START + i * BLOCK;
        let sid = domain_sid(&raw[offset..offset + 128])?;
        ensure(
            sids.insert(sid.to_ascii_uppercase()),
            "Repeated profile SID",
        )?;
        let hive_open_code = word(offset + 128);
        let fields: Vec<u32> = (0..6).map(|j| word(offset + 132 + 4 * j)).collect();
        let status = match hive_open_code {
            0 => "Profile loaded".into(),
            2 => "Profile not loaded · gap · not mounted".into(),
            5 => "Access denied to the profile · gap".into(),
            c if full => format!("Profile open error · code {c} · gap"),
            _ => {
                return Err(Error::Invalid("Unsupported profile open result".into()));
            }
        };
        if hive_open_code != 0 {
            ensure(
                fields.iter().all(|&v| v == 0),
                "Query result for an unavailable profile",
            )?;
            gaps += 1;
        }
        let mut queries = Vec::new();
        let mut records = Vec::new();
        for (j, (id, key)) in [(1u32, "Run"), (2, "RunOnce")].into_iter().enumerate() {
            let q = offset + 132 + 12 * j;
            let (open_code, end_code, count) =
                (fields[3 * j], fields[3 * j + 1], fields[3 * j + 2] as usize);
            let status = if hive_open_code != 0 {
                "Not read".to_string()
            } else if full {
                let (status, gap) = wide::query_status(open_code, end_code, count)?;
                gaps += usize::from(gap);
                status
            } else {
                query_status(open_code, end_code, count)?.into()
            };
            let max_rows = if full { wide::MAX_ROWS } else { MAX_ROWS };
            ensure(
                count <= max_rows - rows.len() - records.len(),
                "Too many profile values",
            )?;
            if full {
                let mut names = Default::default();
                for _ in 0..count {
                    let (mut e, next) = wide::record(raw, at, (2, id, 64), &mut names)?;
                    e.sid = Some(sid.clone());
                    rows.push(Record(e));
                    at = next;
                }
            }
            for _ in 0..if full { 0 } else { count } {
                ensure(
                    at + VIEWS_WIDTH <= raw.len()
                        && word(at) == 2
                        && word(at + WIDTH) == id
                        && word(at + KEYS_WIDTH) == 64
                        && word(at + 8) > 0,
                    "Entry not from the profile read",
                )?;
                let mut row = raw[at..at + VIEWS_WIDTH].to_vec();
                row[12..76].fill(0);
                for (k, pair) in raw[at + 12..at + 76].as_chunks::<2>().0.iter().enumerate() {
                    ensure(
                        pair[1] == 0 && (k < 31 || pair[0] == 0),
                        "Name outside the profile range",
                    )?;
                    row[12 + k] = pair[0];
                }
                records.push((at, row));
                at += VIEWS_WIDTH;
            }
            queries.push(Query(Outcome {
                offset: q,
                key: key.into(),
                open_code,
                end_code,
                count,
                status,
            }));
        }
        if !records.is_empty() {
            let mut views = b"DFRN0003".to_vec();
            views.extend((records.len() as u32).to_le_bytes());
            let starts: Vec<usize> = records.iter().map(|(s, _)| *s).collect();
            views.extend(records.into_iter().flat_map(|(_, r)| r));
            for (Record(mut e), start) in RunSample::Views
                .parse(&views)?
                .records
                .into_iter()
                .zip(starts)
            {
                e.offset = start;
                e.hive = "HKU".into();
                e.sid = Some(sid.clone());
                rows.push(Record(e));
            }
        }
        profiles.push(Profile(Hive {
            offset,
            sid,
            hive_open_code,
            status,
            queries: queries.try_into().expect("two fixed queries"),
        }));
    }
    ensure(at == raw.len(), "Extra profile data")?;
    Ok(Snapshot {
        schema: if full {
            "difiro.run_list/7"
        } else {
            "difiro.run_list/5"
        }
        .into(),
        source_kind: "synthetic_unconfirmed".into(),
        records: rows,
        machine: None,
        profiles: Some(Box::new(Survey {
            interval,
            list_open_code,
            list_end_code,
            subkeys,
            list_status,
            gaps,
            profiles,
        })),
        startup: None,
        tasks: None,
        services: None,
        shellex: None,
        publisher: None,
    })
}

/// RUN-11. One scope for each profile and key. A profile outside a complete list is an answer.
pub(super) fn readout(raw: &[u8]) -> Result<compare::State> {
    let s = parse(raw, true)?;
    let Some(p) = s.profiles else {
        return Err(Error::Invalid("Profile read missing".into()));
    };
    let mut rows = s.records.iter();
    let mut scopes = Vec::new();
    for Profile(hive) in p.profiles {
        for Query(q) in hive.queries {
            scopes.push(compare::Scope {
                label: format!("{} · {}", hive.sid, q.key),
                place: None,
                gap: if hive.hive_open_code != 0 {
                    Some(hive.status.clone())
                } else {
                    compare::gap(&q.status)
                },
                rows: rows
                    .by_ref()
                    .take(q.count)
                    .map(|r| compare::registry_row(raw, &r.0))
                    .collect(),
            });
        }
    }
    Ok(compare::State {
        interval: Some(p.interval),
        view: None,
        list_gap: compare::gap(&p.list_status),
        scopes,
    })
}

#[test]
fn sid_shape() {
    let wide = |s: &str| {
        let mut b: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        b.resize(128, 0);
        b
    };
    assert!(domain_sid(&wide("S-1-5-21-1-2-3-1001")).is_ok());
    assert!(domain_sid(&wide("S-1-5-21-4294967295-0-3-500")).is_ok());
    for bad in [
        "S-1-5-18",
        "S-1-5-21-1-2-3",
        "S-1-5-21-1-2-3-4-5",
        "S-1-5-21-01-2-3-4",
        "S-1-5-21-4294967296-2-3-4",
        "S-1-5-21-1-2-3-",
        "s-1-5-21-1-2-3-4",
        "S-1-5-21-1-2-3-4_Classes",
        "S-1-5-21-+1-2-3-4",
        "",
    ] {
        assert!(domain_sid(&wide(bad)).is_err(), "{bad}");
    }
    let mut full = wide("S-1-5-21-1-2-3-4");
    full[126] = b'1';
    assert!(domain_sid(&full).is_err());
    let mut gap = wide("S-1-5-21-1-2-3-4");
    gap[60] = b'7';
    assert!(domain_sid(&gap).is_err());
}
