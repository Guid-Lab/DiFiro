//! DLL-02. Two process identity readings surrounding one untouched DFLL sample.
use super::*;
use crate::modules::object;

pub const PROFILE: &str = "library-binding-sample-v1";
const PREFIX: usize = 64;
pub(crate) struct Binding;

impl Module for Binding {
    fn descriptor(&self) -> &'static Descriptor {
        &Descriptor {
            id: PROFILE,
            name: "DLL libraries · PID and creation time comparison",
            format: "DFLB0001",
            structure: "library_binding_v1",
            key_tree: "not_applicable",
            driver_required: false,
            scope: "synthetic",
        }
    }

    fn validate(&self, p: &Plan) -> Result<()> {
        ensure(
            p.size.checked_sub(PREFIX).is_some_and(super::valid_size)
                && p.root.is_none()
                && p.control.is_none()
                && p.sha256.as_deref().is_some_and(crate::digest)
                && crate::batch::portable(&p.source_name),
            "A DFLB0001 frame with name and SHA-256 without REGF fields is required",
        )
    }

    fn inspect(&self, p: &Plan, bytes: Option<&[u8]>) -> Result<Inspection> {
        self.validate(p)?;
        let raw = bytes.unwrap_or_default();
        ensure(raw.len() == p.size, "DFLB0001 size differs from the plan")?;
        decode(raw).map(Box::new).map(Inspection::Binding)
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema: String,
    source_kind: String,
    #[serde(deserialize_with = "object")]
    before: Probe,
    #[serde(deserialize_with = "object")]
    after: Probe,
    observed_filetime: String,
    observed_utc: String,
    list_offset: usize,
    list_sha256: String,
    #[serde(deserialize_with = "object")]
    list: super::Snapshot,
    relation: Relation,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    pid: u32,
    win32: u32,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    creation_filetime: Option<String>,
    observed_filetime: String,
    observed_utc: String,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Relation {
    DifferentPid,
    CreationConflict,
    InvalidChronology,
    MissingTime,
    Candidate,
}

impl Relation {
    fn label(&self) -> &'static str {
        match self {
            Self::DifferentPid => "Different PIDs · no link",
            Self::CreationConflict => "Different creation times · possible PID reuse · no link",
            Self::InvalidChronology => "Inconsistent chronology · no link",
            Self::MissingTime => "Creation time missing · no link",
            Self::Candidate => "PID and creation time match · unconfirmed candidate",
        }
    }
}

fn wide(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("FILETIME"))
}

impl Probe {
    fn read(b: &[u8]) -> Result<Self> {
        let pid = u32::from_le_bytes(b[..4].try_into().unwrap());
        let win32 = u32::from_le_bytes(b[4..8].try_into().unwrap());
        let created = wide(&b[8..16]);
        let observed = wide(&b[16..24]);
        ensure(
            pid != 0 && (win32 == 0 || created == 0),
            "PID missing, or a value present despite a time error",
        )?;
        let creation_filetime = if win32 == 0 {
            crate::clock::utc(created)?;
            Some(created.to_string())
        } else {
            None
        };
        Ok(Self {
            pid,
            win32,
            creation_filetime,
            observed_filetime: observed.to_string(),
            observed_utc: crate::clock::utc(observed)?,
        })
    }

    fn label(&self) -> String {
        let creation = self.creation_filetime.as_ref().map_or_else(
            || format!("Win32 error {}", self.win32),
            |c| format!("FILETIME {c}"),
        );
        format!(
            "PID {} · creation {creation} · measurement {} · FILETIME {}",
            self.pid, self.observed_utc, self.observed_filetime
        )
    }
}

fn decode(raw: &[u8]) -> Result<Snapshot> {
    ensure(
        raw.len() >= PREFIX && raw.starts_with(b"DFLB0001"),
        "Invalid DFLB0001 header",
    )?;
    let observed = wide(&raw[8..16]);
    let before = Probe::read(&raw[16..40])?;
    let after = Probe::read(&raw[40..PREFIX])?;
    let payload = &raw[PREFIX..];
    let list = super::parse(payload)?;
    let times = [
        &before.creation_filetime,
        &list.creation_filetime,
        &after.creation_filetime,
    ];
    let mut known = times.iter().copied().flatten();
    let first = known.next();
    // Check disagreements even when one reading is absent. Never join on PID alone.
    let relation = if before.pid != list.pid || after.pid != list.pid {
        Relation::DifferentPid
    } else if known.any(|v| Some(v) != first) {
        Relation::CreationConflict
    } else if wide(&raw[32..40]) > observed
        || observed > wide(&raw[56..64])
        || wide(&raw[24..32]) > wide(&raw[32..40])
        || wide(&raw[48..56]) > wide(&raw[56..64])
        || wide(&payload[20..28]) > observed
    {
        Relation::InvalidChronology
    } else if times.iter().any(|t| t.is_none()) {
        Relation::MissingTime
    } else {
        Relation::Candidate
    };
    Ok(Snapshot {
        schema: "difiro.library_binding/1".into(),
        source_kind: "synthetic_unconfirmed".into(),
        before,
        after,
        observed_filetime: observed.to_string(),
        observed_utc: crate::clock::utc(observed)?,
        list_offset: PREFIX,
        list_sha256: crate::hash(payload),
        list,
        relation,
    })
}

impl Snapshot {
    fn heading(&self) -> String {
        format!(
            "DLL link · {}\nBefore · {}\nList · {} · FILETIME {}\nAfter · {}\nDFLB0001 · list SHA-256 {} · DFLL0001 positions counted from byte {} of source.bin",
            self.relation.label(),
            self.before.label(),
            self.observed_utc,
            self.observed_filetime,
            self.after.label(),
            self.list_sha256,
            self.list_offset
        )
    }
    pub(crate) fn summary(&self) -> String {
        format!("{}\n{}", self.heading(), self.list.summary())
    }
    pub(crate) fn html(&self) -> String {
        format!("<p>{}</p><p>List measurement +8, reads +16 and +40. In each read PID +0, error +4, creation +8, measurement +16.</p>{}",
            crate::report::escape(&self.heading()).replace('\n',"<br>"),
            self.list.render_html("DFLL0001 · positions relative to the start of the list (+64 in source.bin) · PID +12, timestamp +16, creation +20. Last address inclusive."))
    }
}

#[test]
fn rejects_every_cut_and_extra_byte() {
    let mut raw = vec![0; PREFIX + HEADER + WIDTH];
    raw[..8].copy_from_slice(b"DFLB0001");
    raw[16] = 88;
    raw[40] = 88;
    let dll = &mut raw[PREFIX..];
    dll[..8].copy_from_slice(b"DFLL0001");
    dll[8] = 1;
    dll[12] = 88;
    dll[16] = 1;
    dll[28] = 1;
    dll[36] = 1;
    dll[40..50].copy_from_slice(b"a\0.\0d\0l\0l\0");
    assert_eq!(decode(&raw).unwrap().relation, Relation::Candidate);
    for end in 0..raw.len() {
        assert!(decode(&raw[..end]).is_err());
    }
    raw.push(0);
    assert!(decode(&raw).is_err());
}
