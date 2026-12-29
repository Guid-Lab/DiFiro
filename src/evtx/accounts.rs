//! ACC-04: account changes from the Security log, in the "metadata without
//! secrets" mode. Events of provider Microsoft-Windows-Security-Auditing:
//! 4720 account created, 4722 enabled, 4724 password reset attempted,
//! 4726 deleted, 4732 member added to a security-enabled local group,
//! 4738 account changed. None of them carries a password or a hash; the
//! one free-form attribute that applications have used for their own data
//! (UserParameters) is never copied, only noted as changed.
//!
//! Field names: Microsoft Learn, "4720(S) A user account was created",
//! "4722(S)", "4724(S)", "4726(S)", "4732(S) A member was added to a
//! security-enabled local group", "4738(S) A user account was changed"
//! (learn.microsoft.com/previous-versions/windows/it-pro/windows-10/
//! security/threat-protection/auditing/event-47xx), Event XML examples;
//! to be checked against `Get-WinEvent` in the Windows trial.
//!
//! Every event is listed with its UTC time, record, the account SID and the
//! SID of the account that made the change. Accounts are keyed by computer
//! and SID (for 4732 the added member, with the group beside it), never by
//! name: a name can be reused by a new account with another SID.
use super::binxml::{self, Element};
use super::report::{FINDINGS_SHOWN, decode_record};
use super::scriptblock::event_data;
use super::system::SystemFields;
use super::{Finding, Keep, scan_with};
use crate::Result;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

pub const ACCOUNTS_SCHEMA: &str = "difiro.ev-accounts/1";
pub const PROVIDER: &str = "Microsoft-Windows-Security-Auditing";
/// Event numbers and the action each one records.
pub const EVENTS: [(u16, &str); 6] = [
    (4720, "created"),
    (4722, "enabled"),
    (4724, "password_reset"),
    (4726, "deleted"),
    (4732, "group_member_added"),
    (4738, "changed"),
];
/// Attributes of 4720 and 4738 kept as metadata when not "-".
pub const ATTRIBUTES: [&str; 17] = [
    "SamAccountName",
    "DisplayName",
    "UserPrincipalName",
    "HomeDirectory",
    "HomePath",
    "ScriptPath",
    "ProfilePath",
    "UserWorkstations",
    "PasswordLastSet",
    "AccountExpires",
    "PrimaryGroupId",
    "AllowedToDelegateTo",
    "OldUacValue",
    "NewUacValue",
    "UserAccountControl",
    "SidHistory",
    "LogonHours",
];
/// Attributes whose value is never copied, only noted as present.
pub const WITHHELD: [&str; 1] = ["UserParameters"];

pub fn action_of(event_id: u16) -> Option<&'static str> {
    EVENTS.iter().find(|(e, _)| *e == event_id).map(|(_, a)| *a)
}

pub fn action_text(action: &str) -> &'static str {
    match action {
        "created" => "account created",
        "enabled" => "account enabled",
        "password_reset" => "password reset attempt by another user",
        "deleted" => "account deleted",
        "group_member_added" => "added to a security-enabled local group",
        "changed" => "account changed",
        _ => "other",
    }
}

#[derive(Serialize, Debug, Clone)]
pub struct AccountEvent {
    /// Record number from the record header.
    pub record_id: u64,
    /// EventRecordID from the System element, the number Event Viewer shows;
    /// `wevtutil epl` renumbers record headers but keeps this one.
    pub event_record_id: Option<u64>,
    pub chunk: u64,
    /// Offset of the record in the file.
    pub offset: u64,
    pub event_id: u16,
    pub action: &'static str,
    /// TimeCreated/SystemTime as stored (UTC).
    pub time_created: Option<String>,
    pub computer: Option<String>,
    pub channel: Option<String>,
    pub version: Option<String>,
    /// The account changed; for 4732 the group.
    pub target_sid: Option<String>,
    pub target_name: Option<String>,
    pub target_domain: Option<String>,
    /// The account that made the change.
    pub subject_sid: Option<String>,
    pub subject_name: Option<String>,
    pub subject_domain: Option<String>,
    pub subject_logon_id: Option<String>,
    /// 4732: the account added to the group.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member_sid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privileges: Option<String>,
    /// 4720 and 4738: attributes other than "-".
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
    /// Attributes present but not copied.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub withheld: Vec<&'static str>,
    pub notes: Vec<&'static str>,
}

#[derive(Serialize, Debug)]
pub struct AccountAction {
    pub time_created: Option<String>,
    pub event_id: u16,
    pub action: &'static str,
    pub record_id: u64,
    pub event_record_id: Option<u64>,
    pub subject_sid: Option<String>,
    /// 4732: the group the account was added to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_sid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
}

#[derive(Serialize, Debug)]
pub struct Account {
    pub sid: String,
    pub computer: Option<String>,
    /// Names given for this SID, in order of first appearance.
    pub names: Vec<String>,
    pub first_time: Option<String>,
    pub last_time: Option<String>,
    pub created: bool,
    pub deleted: bool,
    /// The later of creation and deletion in the log: "created",
    /// "deleted" or None. Only what this log shows, not the live state.
    pub last_lifecycle: Option<&'static str>,
    /// Actions in time order (record number on equal times).
    pub actions: Vec<AccountAction>,
}

#[derive(Serialize, Debug)]
pub struct AccountsReport {
    pub schema: &'static str,
    pub source: String,
    pub sha256: String,
    pub size: u64,
    pub header_state: &'static str,
    pub chunks_read: bool,
    pub record_count: usize,
    /// Records without a readable event: they may have been changes.
    pub undecoded_records: usize,
    /// Account events of the Security auditing provider.
    pub account_events: usize,
    /// Events per number, all six always listed.
    pub per_event: BTreeMap<u16, usize>,
    /// The same numbers from other providers: not account changes.
    pub other_provider_events: usize,
    pub events: Vec<AccountEvent>,
    pub accounts: Vec<Account>,
    pub findings_total: usize,
    pub findings: Vec<Finding>,
    pub state: &'static str,
}

fn info_note(code: &str) -> bool {
    matches!(
        code,
        "account_channel_unexpected"
            | "account_version_unknown"
            | "account_value_withheld"
            | "account_other_provider"
    )
}

pub fn note_text(code: &str) -> &'static str {
    match code {
        "account_target_sid_missing" => "no target account SID",
        "account_member_sid_missing" => "no SID of the member added to the group",
        "account_sid_invalid" => "SID in an invalid form",
        "account_time_missing" => "no event time",
        "account_time_not_utc" => "event time not in UTC",
        "account_channel_unexpected" => "channel other than Security",
        "account_version_unknown" => "event version other than described (0)",
        "account_value_withheld" => "attribute changed, value not copied (no-secrets mode)",
        "account_other_provider" => {
            "same event number from another provider, not counted as an account change"
        }
        "account_records_undecoded" => {
            "records without a read event; they may have contained account changes"
        }
        _ => "other note",
    }
}

/// A field with a value: Windows writes "-" for none.
fn value(d: &HashMap<String, String>, name: &str) -> Option<String> {
    d.get(name)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "-")
        .map(str::to_string)
}

/// S-1-<revision>-<authority>(-<sub>)*, decimal numbers only.
pub fn sid_valid(s: &str) -> bool {
    let mut p = s.split('-');
    if !p.next().is_some_and(|x| x.eq_ignore_ascii_case("S")) {
        return false;
    }
    let rest: Vec<&str> = p.collect();
    rest.len() >= 2
        && rest.len() <= 17
        && rest[0] == "1"
        && rest
            .iter()
            .all(|x| !x.is_empty() && x.len() <= 20 && x.bytes().all(|b| b.is_ascii_digit()))
}

fn read_event(
    f: &SystemFields,
    root: &Element,
    event_id: u16,
    action: &'static str,
    r: &super::records::Record,
) -> AccountEvent {
    let d = event_data(root);
    let mut notes: Vec<&'static str> = Vec::new();
    let mut e = AccountEvent {
        record_id: r.id,
        event_record_id: f.record_id,
        chunk: r.chunk,
        offset: r.offset,
        event_id,
        action,
        time_created: f.time_created.clone(),
        computer: f.computer.clone(),
        channel: f.channel.clone(),
        version: f.version.clone(),
        target_sid: value(&d, "TargetSid"),
        target_name: value(&d, "TargetUserName"),
        target_domain: value(&d, "TargetDomainName"),
        subject_sid: value(&d, "SubjectUserSid"),
        subject_name: value(&d, "SubjectUserName"),
        subject_domain: value(&d, "SubjectDomainName"),
        subject_logon_id: value(&d, "SubjectLogonId"),
        member_sid: None,
        member_name: None,
        privileges: value(&d, "PrivilegeList"),
        attributes: BTreeMap::new(),
        withheld: Vec::new(),
        notes: Vec::new(),
    };
    if event_id == 4732 {
        e.member_sid = value(&d, "MemberSid");
        e.member_name = value(&d, "MemberName");
        if e.member_sid.is_none() {
            notes.push("account_member_sid_missing");
        }
    }
    if matches!(event_id, 4720 | 4738) {
        for a in ATTRIBUTES {
            if let Some(v) = value(&d, a) {
                e.attributes.insert(a.to_string(), v);
            }
        }
        for w in WITHHELD {
            if value(&d, w).is_some() {
                e.withheld.push(w);
                notes.push("account_value_withheld");
            }
        }
    }
    if e.target_sid.is_none() {
        notes.push("account_target_sid_missing");
    }
    let sids = [&e.target_sid, &e.subject_sid, &e.member_sid];
    if sids
        .iter()
        .any(|s| s.as_deref().is_some_and(|s| !sid_valid(s)))
    {
        notes.push("account_sid_invalid");
    }
    match &e.time_created {
        None => notes.push("account_time_missing"),
        Some(t) if !t.ends_with('Z') => notes.push("account_time_not_utc"),
        _ => {}
    }
    if !e
        .channel
        .as_deref()
        .is_some_and(|c| c.eq_ignore_ascii_case("Security"))
    {
        notes.push("account_channel_unexpected");
    }
    if e.version.as_deref().is_some_and(|v| v != "0") {
        notes.push("account_version_unknown");
    }
    e.notes = notes;
    e
}

fn event_finding(e: &AccountEvent, code: &'static str) -> Finding {
    let text = format!(
        "Record {} (offset {}, event {}): {}",
        e.record_id,
        e.offset,
        e.event_id,
        note_text(code)
    );
    if info_note(code) {
        Finding::info(code, text)
    } else {
        Finding::anomaly(code, text)
    }
}

fn accounts_of(events: &[AccountEvent]) -> Vec<Account> {
    let mut out: Vec<Account> = Vec::new();
    let mut index: HashMap<(String, String), usize> = HashMap::new();
    for e in events {
        let (sid, name) = if e.event_id == 4732 {
            (&e.member_sid, &e.member_name)
        } else {
            (&e.target_sid, &e.target_name)
        };
        let Some(sid) = sid else { continue };
        let key = (
            e.computer.clone().unwrap_or_default().to_lowercase(),
            sid.to_uppercase(),
        );
        let i = *index.entry(key).or_insert_with(|| {
            out.push(Account {
                sid: sid.clone(),
                computer: e.computer.clone(),
                names: Vec::new(),
                first_time: None,
                last_time: None,
                created: false,
                deleted: false,
                last_lifecycle: None,
                actions: Vec::new(),
            });
            out.len() - 1
        });
        let a = &mut out[i];
        if let Some(n) = name
            && !a.names.contains(n)
        {
            a.names.push(n.clone());
        }
        let group = e.event_id == 4732;
        a.actions.push(AccountAction {
            time_created: e.time_created.clone(),
            event_id: e.event_id,
            action: e.action,
            record_id: e.record_id,
            event_record_id: e.event_record_id,
            subject_sid: e.subject_sid.clone(),
            group_sid: if group { e.target_sid.clone() } else { None },
            group_name: if group { e.target_name.clone() } else { None },
        });
    }
    for a in &mut out {
        a.actions
            .sort_by(|x, y| (&x.time_created, x.record_id).cmp(&(&y.time_created, y.record_id)));
        let times: Vec<&String> = a
            .actions
            .iter()
            .filter_map(|x| x.time_created.as_ref())
            .collect();
        a.first_time = times.iter().min().map(|s| s.to_string());
        a.last_time = times.iter().max().map(|s| s.to_string());
        a.created = a.actions.iter().any(|x| x.action == "created");
        a.deleted = a.actions.iter().any(|x| x.action == "deleted");
        a.last_lifecycle = a
            .actions
            .iter()
            .rev()
            .find(|x| matches!(x.action, "created" | "deleted"))
            .map(|x| x.action);
    }
    out.sort_by(|x, y| {
        (&x.first_time, &x.computer, &x.sid).cmp(&(&y.first_time, &y.computer, &y.sid))
    });
    out
}

/// ACC-04 over one Security log copy. `all` lists every finding.
pub fn accounts(path: &Path, all: bool) -> Result<AccountsReport> {
    let (mut total, mut undecoded, mut other) = (0usize, 0usize, 0usize);
    let mut events: Vec<AccountEvent> = Vec::new();
    let s = scan_with(path, Keep::None, &mut |c, chunk, recs| {
        for r in recs {
            total += 1;
            let d = decode_record(c, chunk, r);
            let Some(root) = d.nodes.as_deref().and_then(binxml::root_element) else {
                undecoded += 1;
                continue;
            };
            let Some((f, _)) = SystemFields::read(root) else {
                undecoded += 1;
                continue;
            };
            let Some(id) = f.event_id else { continue };
            let Some(action) = action_of(id) else {
                continue;
            };
            if !f
                .provider
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(PROVIDER))
            {
                other += 1;
                continue;
            }
            events.push(read_event(&f, root, id, action, r));
        }
    })?;
    events.sort_by(|x, y| (&x.time_created, x.record_id).cmp(&(&y.time_created, y.record_id)));
    let mut findings = Vec::new();
    if undecoded > 0 {
        findings.push(Finding::anomaly(
            "account_records_undecoded",
            format!(
                "{undecoded} of {total}: {}",
                note_text("account_records_undecoded")
            ),
        ));
    }
    if other > 0 {
        findings.push(Finding::info(
            "account_other_provider",
            format!("{other}: {}", note_text("account_other_provider")),
        ));
    }
    for e in &events {
        for &n in &e.notes {
            findings.push(event_finding(e, n));
        }
    }
    let mut per_event: BTreeMap<u16, usize> = EVENTS.iter().map(|(e, _)| (*e, 0)).collect();
    for e in &events {
        *per_event.entry(e.event_id).or_default() += 1;
    }
    let accounts = accounts_of(&events);
    let anomalous = findings.iter().any(|f| f.kind == "anomaly");
    let findings_total = findings.len();
    if !all {
        findings.truncate(FINDINGS_SHOWN);
    }
    let record_state = s.record_state();
    let state = if record_state == "rejected" {
        "rejected"
    } else if record_state == "anomalies" || anomalous {
        "anomalies"
    } else {
        "ok"
    };
    Ok(AccountsReport {
        schema: ACCOUNTS_SCHEMA,
        header_state: s.header.state,
        chunks_read: s.chunks_read,
        record_count: total,
        undecoded_records: undecoded,
        account_events: events.len(),
        per_event,
        other_provider_events: other,
        events,
        accounts,
        findings_total,
        findings,
        source: s.source,
        sha256: s.sha256,
        size: s.size,
        state,
    })
}

#[cfg(test)]
pub(crate) mod build {
    //! Synthetic Security events: the sample event tree with every Data
    //! field of the six account events; a field an event does not have is
    //! a null substitution (empty), as "-" is read as no value.
    use super::super::binxml::build::{T, ev, event_tree, records_tree, s16, values};
    use super::{ATTRIBUTES, WITHHELD};

    /// Data fields in the order of the template.
    pub fn fields() -> Vec<&'static str> {
        let mut v = vec![
            "TargetUserName",
            "TargetDomainName",
            "TargetSid",
            "SubjectUserSid",
            "SubjectUserName",
            "SubjectDomainName",
            "SubjectLogonId",
            "PrivilegeList",
            "MemberName",
            "MemberSid",
        ];
        v.extend(ATTRIBUTES);
        v.extend(WITHHELD);
        v
    }

    pub fn acc_tree() -> T<'static> {
        use T::*;
        let T::E(name, attrs, mut children) = event_tree() else {
            unreachable!()
        };
        let data = fields()
            .into_iter()
            .enumerate()
            .map(|(i, n)| {
                E(
                    "Data",
                    vec![("Name", vec![Text(n)])],
                    vec![Sub(9 + i as u16, 0x01)],
                )
            })
            .collect();
        children[1] = E("EventData", vec![], data);
        E(name, attrs, children)
    }

    /// Binary SID from "S-1-a-b-...".
    pub fn sid_bin(s: &str) -> Vec<u8> {
        let p: Vec<u64> = s[2..].split('-').map(|x| x.parse().unwrap()).collect();
        let mut b = vec![p[0] as u8, (p.len() - 2) as u8];
        b.extend(&p[1].to_be_bytes()[2..]);
        for x in &p[2..] {
            b.extend((*x as u32).to_le_bytes());
        }
        b
    }

    /// One event: record, event id, minutes after the sample time, fields.
    pub struct A<'a> {
        pub record: u64,
        pub event_id: u16,
        pub minute: u64,
        pub provider: &'a str,
        pub channel: &'a str,
        pub computer: &'a str,
        pub fields: Vec<(&'a str, &'a str)>,
    }

    pub fn a<'a>(record: u64, event_id: u16, minute: u64, fields: &[(&'a str, &'a str)]) -> A<'a> {
        A {
            record,
            event_id,
            minute,
            provider: super::PROVIDER,
            channel: "Security",
            computer: "LAB-01",
            fields: fields.to_vec(),
        }
    }

    pub fn acc_values(x: &A) -> Vec<(u8, Vec<u8>)> {
        let mut e = ev(x.record);
        e.provider = Box::leak(x.provider.to_string().into_boxed_str());
        e.channel = Box::leak(x.channel.to_string().into_boxed_str());
        e.computer = Box::leak(x.computer.to_string().into_boxed_str());
        e.event_id = x.event_id;
        e.time += x.minute * 60 * 10_000_000;
        e.sid = None;
        let mut v = values(&e);
        v.pop();
        for f in fields() {
            match x.fields.iter().find(|(n, _)| *n == f) {
                None => v.push((0x00, Vec::new())),
                Some((n, val)) if n.ends_with("Sid") && super::sid_valid(val) => {
                    v.push((0x13, sid_bin(val)))
                }
                Some((n, val)) if *n == "SubjectLogonId" && val.starts_with("0x") => v.push((
                    0x15,
                    u64::from_str_radix(&val[2..], 16)
                        .unwrap()
                        .to_le_bytes()
                        .to_vec(),
                )),
                Some((_, val)) => v.push((0x01, s16(val))),
            }
        }
        v
    }

    pub fn acc_records(evs: &[A]) -> Vec<(u64, Vec<u8>)> {
        let items: Vec<(u64, super::super::binxml::build::Values)> =
            evs.iter().map(|x| (x.record, acc_values(x))).collect();
        records_tree(&items, &acc_tree(), None)
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;
    use crate::evtx::sample;

    const ADM: &str = "S-1-5-21-1111111111-2222222222-3333333333-500";
    const NEW: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    const REUSED: &str = "S-1-5-21-1111111111-2222222222-3333333333-1002";
    const ADMINS: &str = "S-1-5-32-544";

    fn subject() -> Vec<(&'static str, &'static str)> {
        vec![
            ("SubjectUserSid", ADM),
            ("SubjectUserName", "admin-lab"),
            ("SubjectDomainName", "LAB-01"),
            ("SubjectLogonId", "0x30dc2"),
        ]
    }

    fn target(sid: &'static str, name: &'static str) -> Vec<(&'static str, &'static str)> {
        let mut v = vec![
            ("TargetSid", sid),
            ("TargetUserName", name),
            ("TargetDomainName", "LAB-01"),
        ];
        v.extend(subject());
        v
    }

    /// The six events of one account's life, written as Windows does.
    fn life() -> Vec<A<'static>> {
        let mut created = target(NEW, "lab-konto");
        created.extend([
            ("PrivilegeList", "-"),
            ("SamAccountName", "lab-konto"),
            ("DisplayName", "%%1793"),
            ("PasswordLastSet", "%%1794"),
            ("PrimaryGroupId", "513"),
            ("OldUacValue", "0x0"),
            ("NewUacValue", "0x15"),
            ("UserParameters", "%%1793"),
            ("HomeDirectory", "-"),
        ]);
        let mut changed = target(NEW, "lab-konto");
        changed.extend([("DisplayName", "Konto Lab"), ("UserParameters", "-")]);
        let mut group = vec![
            ("MemberName", "-"),
            ("MemberSid", NEW),
            ("TargetSid", ADMINS),
            ("TargetUserName", "Administrators"),
            ("TargetDomainName", "Builtin"),
        ];
        group.extend(subject());
        vec![
            a(1, 4720, 0, &created),
            a(2, 4722, 0, &target(NEW, "lab-konto")),
            a(3, 4724, 1, &target(NEW, "lab-konto")),
            a(4, 4732, 2, &group),
            a(5, 4738, 3, &changed),
            a(6, 4726, 5, &target(NEW, "lab-konto")),
        ]
    }

    fn file(chunks: &[Vec<A>]) -> Vec<u8> {
        let last = chunks.iter().flatten().map(|x| x.record).max().unwrap();
        let mut f = sample::file_header(chunks.len() as u16, last + 1, 0);
        for c in chunks {
            f.extend(sample::chunk_of(&acc_records(c)));
        }
        f
    }

    #[test]
    fn six_events_mapped_with_utc_and_sid() {
        let d = sample::dir("acc-life");
        let path = sample::write(&d, "Security.evtx", &file(&[life()]));
        let r = accounts(&path, false).unwrap();
        assert_eq!(r.schema, ACCOUNTS_SCHEMA);
        assert_eq!((r.record_count, r.account_events), (6, 6));
        assert!(r.per_event.values().all(|&n| n == 1), "{:?}", r.per_event);
        let actions: Vec<_> = r.events.iter().map(|e| (e.event_id, e.action)).collect();
        assert_eq!(
            actions,
            vec![
                (4720, "created"),
                (4722, "enabled"),
                (4724, "password_reset"),
                (4732, "group_member_added"),
                (4738, "changed"),
                (4726, "deleted"),
            ]
        );
        let c = &r.events[0];
        assert_eq!(
            c.time_created.as_deref(),
            Some("2026-12-18T08:00:00.0000000Z")
        );
        assert_eq!(c.target_sid.as_deref(), Some(NEW));
        assert_eq!(c.target_name.as_deref(), Some("lab-konto"));
        assert_eq!(c.subject_sid.as_deref(), Some(ADM));
        assert_eq!(c.subject_logon_id.as_deref(), Some("0x30dc2"));
        assert_eq!(c.channel.as_deref(), Some("Security"));
        assert_eq!(c.privileges, None, "\"-\" is no value");
        assert_eq!(c.attributes["NewUacValue"], "0x15");
        assert_eq!(c.attributes["PrimaryGroupId"], "513");
        assert!(!c.attributes.contains_key("HomeDirectory"));
        assert!(!c.attributes.contains_key("UserParameters"));
        assert_eq!(c.withheld, vec!["UserParameters"]);
        assert_eq!(
            r.events[5].time_created.as_deref(),
            Some("2026-12-18T08:05:00.0000000Z")
        );
        let g = &r.events[3];
        assert_eq!(g.member_sid.as_deref(), Some(NEW));
        assert_eq!(g.target_sid.as_deref(), Some(ADMINS));
        assert_eq!(g.member_name, None);
        // The change with UserParameters "-" withholds nothing.
        assert!(r.events[4].withheld.is_empty());
        assert_eq!(r.events[4].attributes["DisplayName"], "Konto Lab");
        // Withheld value: an info only, the file stays ok.
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert_eq!(r.findings.len(), 1);
        assert_eq!(
            (r.findings[0].kind, r.findings[0].code),
            ("info", "account_value_withheld")
        );
        // One account, its whole life in order, the group beside 4732.
        assert_eq!(r.accounts.len(), 1);
        let acc = &r.accounts[0];
        assert_eq!(acc.sid, NEW);
        assert_eq!(acc.names, vec!["lab-konto"]);
        assert!(acc.created && acc.deleted);
        assert_eq!(acc.last_lifecycle, Some("deleted"));
        assert_eq!(acc.actions.len(), 6);
        assert_eq!(acc.actions[3].group_sid.as_deref(), Some(ADMINS));
        assert_eq!(acc.actions[3].group_name.as_deref(), Some("Administrators"));
        assert_eq!(
            acc.first_time.as_deref(),
            Some("2026-12-18T08:00:00.0000000Z")
        );
        assert_eq!(
            acc.last_time.as_deref(),
            Some("2026-12-18T08:05:00.0000000Z")
        );
    }

    #[test]
    fn no_secret_value_reaches_the_report() {
        let d = sample::dir("acc-secret");
        let mut changed = target(NEW, "lab-konto");
        changed.push(("UserParameters", "TAJNE-haslo-aplikacji"));
        let path = sample::write(&d, "a.evtx", &file(&[vec![a(1, 4738, 0, &changed)]]));
        let r = accounts(&path, true).unwrap();
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("TAJNE"), "withheld value copied");
        assert_eq!(r.events[0].withheld, vec!["UserParameters"]);
    }

    #[test]
    fn accounts_keyed_by_sid_not_name() {
        let d = sample::dir("acc-reuse");
        // The name comes back with a new SID: two accounts, never merged.
        let evs = vec![
            a(1, 4720, 0, &target(NEW, "lab-konto")),
            a(2, 4726, 1, &target(NEW, "lab-konto")),
            a(3, 4720, 2, &target(REUSED, "lab-konto")),
        ];
        let path = sample::write(&d, "a.evtx", &file(&[evs]));
        let r = accounts(&path, false).unwrap();
        assert_eq!(r.accounts.len(), 2);
        assert_eq!(r.accounts[0].sid, NEW);
        assert_eq!(r.accounts[0].last_lifecycle, Some("deleted"));
        assert_eq!(r.accounts[1].sid, REUSED);
        assert_eq!(r.accounts[1].last_lifecycle, Some("created"));
        assert!(!r.accounts[1].deleted);
    }

    #[test]
    fn events_ordered_by_time_across_chunks() {
        let d = sample::dir("acc-order");
        // The later chunk holds the earlier event.
        let first = vec![a(1, 4726, 9, &target(NEW, "lab-konto"))];
        let second = vec![a(2, 4720, 1, &target(NEW, "lab-konto"))];
        let path = sample::write(&d, "a.evtx", &file(&[first, second]));
        let r = accounts(&path, false).unwrap();
        let ids: Vec<_> = r.events.iter().map(|e| e.record_id).collect();
        assert_eq!(ids, vec![2, 1]);
        assert_eq!(r.accounts[0].last_lifecycle, Some("deleted"));
    }

    #[test]
    fn other_provider_and_other_events_are_not_changes() {
        let d = sample::dir("acc-other");
        let mut foreign = a(1, 4720, 0, &target(NEW, "x"));
        foreign.provider = "DiFiro-Lab";
        let logon = a(2, 4624, 0, &target(NEW, "x"));
        let path = sample::write(&d, "a.evtx", &file(&[vec![foreign, logon]]));
        let r = accounts(&path, false).unwrap();
        assert_eq!((r.record_count, r.account_events), (2, 0));
        assert_eq!(r.other_provider_events, 1);
        assert!(r.accounts.is_empty());
        assert_eq!(r.state, "ok");
        assert_eq!(r.findings[0].code, "account_other_provider");
        assert_eq!(r.findings[0].kind, "info");
    }

    #[test]
    fn missing_and_bad_sids_are_anomalies() {
        let d = sample::dir("acc-bad");
        let mut no_sid = target(NEW, "lab-konto");
        no_sid.retain(|(n, _)| *n != "TargetSid");
        let bad = target("S-1-5-x-12", "lab-konto");
        let mut group = vec![("TargetSid", ADMINS), ("TargetUserName", "Administrators")];
        group.extend(subject());
        let mut wrong_channel = a(4, 4722, 3, &target(NEW, "lab-konto"));
        wrong_channel.channel = "Application";
        let evs = vec![
            a(1, 4722, 0, &no_sid),
            a(2, 4724, 1, &bad),
            a(3, 4732, 2, &group),
            wrong_channel,
        ];
        let path = sample::write(&d, "a.evtx", &file(&[evs]));
        let r = accounts(&path, true).unwrap();
        assert_eq!(r.state, "anomalies");
        assert_eq!(r.events[0].notes, vec!["account_target_sid_missing"]);
        assert_eq!(r.events[1].notes, vec!["account_sid_invalid"]);
        assert_eq!(r.events[1].target_sid.as_deref(), Some("S-1-5-x-12"));
        assert_eq!(r.events[2].notes, vec!["account_member_sid_missing"]);
        assert_eq!(r.events[3].notes, vec!["account_channel_unexpected"]);
        let codes: Vec<_> = r.findings.iter().map(|f| (f.kind, f.code)).collect();
        assert!(codes.contains(&("info", "account_channel_unexpected")));
        assert!(codes.contains(&("anomaly", "account_sid_invalid")));
        // Events without an account SID are listed but give no account;
        // an invalid SID is kept as stored, with its anomaly.
        let sids: Vec<_> = r.accounts.iter().map(|a| a.sid.as_str()).collect();
        assert_eq!(sids, vec!["S-1-5-x-12", NEW]);
        assert_eq!(r.accounts[1].actions.len(), 1, "only the enabled one");
    }

    #[test]
    fn sid_form() {
        assert!(sid_valid(NEW) && sid_valid(ADMINS) && sid_valid("S-1-5-18"));
        for s in ["S-1", "S-2-5-18", "S-1-5--18", "X-1-5-18", "S-1-5-18a", ""] {
            assert!(!sid_valid(s), "{s}");
        }
        assert_eq!(
            sid_bin("S-1-5-18"),
            vec![1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]
        );
    }

    #[test]
    fn rejected_and_missing_files() {
        let d = sample::dir("acc-rej");
        let path = sample::write(&d, "a.evtx", b"nie EVTX");
        assert_eq!(accounts(&path, false).unwrap().state, "rejected");
        assert!(accounts(&d.0.join("brak.evtx"), false).is_err());
    }
}
