//! ACC-05. Live state of local accounts against the account events of a
//! Security log copy. Two separate sources, kept apart in the result:
//! the live state (ACC-01, `acc-live`, read now from SAM through the API)
//! and the log (ACC-04, `ev-accounts`, what Windows wrote when it
//! happened). An account deleted on this computer is seen only in the log
//! (event 4726) and is marked absent in the live state.
//!
//! Accounts are matched by SID, never by name: a local SID is not reused
//! (the RID grows), a name can be. A local account SID is
//! S-1-5-21-A-B-C-RID; the prefix without the RID names the computer and
//! is taken from the live accounts. Event SIDs with another prefix
//! (domain accounts, other computers, well-known SIDs) are not compared.
//!
//! The live state may come from this station (`--live-accounts`, Windows
//! only) or from a saved `acc-live` result (`--konta PLIK.json`), so the
//! comparison can be repeated later on the evidence alone. Metadata only:
//! neither source holds a password, hash or key.
use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::evtx::Finding;
use crate::evtx::accounts::{Account, AccountsReport as LogReport};
use crate::evtx::window::parse_instant;
use crate::hive::profiles::prefix;
use crate::{Error, Result};

pub const SCHEMA: &str = "difiro.acc-state/1";
pub const LIVE_SCHEMA: &str = crate::local_accounts::SCHEMA;
/// Largest saved `acc-live` result read (16 MiB).
pub const MAX_LIVE_FILE: u64 = 16 << 20;
const NOTE: &str = "Live state and the Security log are two separate sources. A deleted account is visible only in event 4726; it is absent from the state. An account missing from the state without a deletion event does not prove deletion: the log may have been overwritten or cleared. Compared by SID, not by name.";

/// One local account of the live state.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct LiveAccount {
    pub sid: String,
    pub name: String,
}

/// One local group of the live state; `members` None when unread.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct LiveGroup {
    pub sid: Option<String>,
    pub name: String,
    pub members: Option<Vec<String>>,
}

/// The live state as read by ACC-01, from this station or a saved result.
#[derive(Clone, Debug, PartialEq)]
pub struct Live {
    /// "live" (read now) or "file" (saved acc-live result).
    pub origin: &'static str,
    pub source: String,
    pub sha256: Option<String>,
    pub observed_utc: String,
    /// State of the acc-live reading: "ok" or "anomalies".
    pub state: String,
    pub accounts: Vec<LiveAccount>,
    pub groups: Vec<LiveGroup>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Membership {
    pub group_sid: Option<String>,
    pub group_name: Option<String>,
    pub time_created: Option<String>,
    pub record_id: u64,
    /// member, not_member (removed later or the account is gone),
    /// group_absent, members_unknown or group_unknown (event without SID).
    pub now: &'static str,
}

#[derive(Clone, Debug, Serialize)]
pub struct AccountState {
    pub sid: String,
    pub computer: Option<String>,
    /// Names given in the log for this SID.
    pub log_names: Vec<String>,
    /// Name of the live account with this SID.
    pub live_name: Option<String>,
    /// present, absent or not_compared (SID not of this computer).
    pub live: &'static str,
    pub created_in_log: bool,
    pub deleted_in_log: bool,
    pub last_lifecycle: Option<&'static str>,
    pub last_lifecycle_time: Option<String>,
    /// Record number from the EVTX record header of that event.
    pub last_lifecycle_record: Option<u64>,
    /// EventRecordID from the event's System element (the number Event
    /// Viewer and Get-WinEvent show). In an exported copy it can differ from
    /// the header number.
    pub last_lifecycle_event_record_id: Option<u64>,
    pub first_time: Option<String>,
    pub last_time: Option<String>,
    /// present, deleted_absent (only in the log, absent now),
    /// absent_without_deletion, deleted_but_present,
    /// deleted_after_live_read, created_after_live_read, not_local.
    pub verdict: &'static str,
    /// A live account with another SID has one of the log names now.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_now_held_by: Option<String>,
    pub memberships: Vec<Membership>,
}

#[derive(Clone, Debug, Serialize)]
pub struct StateReport {
    pub schema: &'static str,
    pub mode: &'static str,
    pub log_source: String,
    pub log_sha256: String,
    pub log_state: &'static str,
    pub log_account_events: usize,
    pub live_origin: &'static str,
    pub live_source: String,
    pub live_sha256: Option<String>,
    pub live_observed_utc: String,
    pub live_state: String,
    pub machine_prefixes: Vec<String>,
    pub log_computers: Vec<String>,
    pub accounts: Vec<AccountState>,
    /// Local accounts of the live state with no event in this log copy.
    pub live_only: Vec<LiveAccount>,
    pub counts: BTreeMap<&'static str, u64>,
    pub findings: Vec<Finding>,
    /// ok, incomplete (a source with anomalies or a contradiction) or
    /// rejected (the log copy was refused).
    pub state: &'static str,
    pub note: &'static str,
}

pub fn verdict_text(v: &str) -> &'static str {
    match v {
        "present" => "account is in the live state",
        "deleted_absent" => "account deleted: visible only in the event, absent from the state",
        "absent_without_deletion" => {
            "absent from the state, no deletion event in this copy of the log"
        }
        "deleted_but_present" => "contradiction: deletion event, but the SID is in the state",
        "deleted_after_live_read" => "deleted after the state was read (the state still shows it)",
        "created_after_live_read" => {
            "created after the state was read (the state does not show it yet)"
        }
        "not_local" => "SID from outside this computer, not compared",
        _ => "other result",
    }
}

pub fn code_text(code: &str) -> &'static str {
    match code {
        "acc_state_live_schema" => "the file is not acc-live output (difiro.acc-live/1)",
        "acc_state_live_field" => "a field is missing in the acc-live output",
        "acc_state_live_too_large" => "acc-live output larger than 16 MiB",
        "account_deleted_log_only" => "deleted account visible only in the event",
        "account_absent_without_deletion" => "account from the log absent, no deletion event",
        "account_deleted_but_present" => "deletion event, but the SID is in the live state",
        "account_after_live_read" => "event later than the state read",
        "account_name_reused" => "account name from the log now belongs to another SID",
        "account_membership_gone" => "membership from the log absent today",
        "machine_prefix_unknown" => "no computer SID prefix in the live state",
        "machine_prefix_many" => "local accounts with several SID prefixes",
        "log_not_ok" => "log read with deviations",
        "live_not_ok" => "live state read with deviations",
        "log_computers_many" => "events from several computers",
        _ => "unknown code",
    }
}

fn refuse(code: &str, detail: &str) -> Error {
    Error::Invalid(format!("ACC [{code}]: {detail}: {}", code_text(code)))
}

/// FILETIME ticks of an event or observation time; None when unreadable.
fn ticks(t: Option<&str>) -> Option<u64> {
    parse_instant(t?).ok().map(|(t, _)| t)
}

fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn membership_now(live: &Live, sid: &str, group_sid: Option<&str>) -> &'static str {
    let Some(g) = group_sid else {
        return "group_unknown";
    };
    let Some(group) = live
        .groups
        .iter()
        .find(|x| x.sid.as_deref().is_some_and(|s| same(s, g)))
    else {
        return "group_absent";
    };
    match &group.members {
        None => "members_unknown",
        Some(m) if m.iter().any(|x| same(x, sid)) => "member",
        Some(_) => "not_member",
    }
}

fn account_state(
    a: &Account,
    live: &Live,
    prefixes: &[String],
    observed: Option<u64>,
    findings: &mut Vec<Finding>,
) -> AccountState {
    let lifecycle = a
        .actions
        .iter()
        .rev()
        .find(|x| matches!(x.action, "created" | "deleted"));
    let mut s = AccountState {
        sid: a.sid.clone(),
        computer: a.computer.clone(),
        log_names: a.names.clone(),
        live_name: None,
        live: "not_compared",
        created_in_log: a.created,
        deleted_in_log: a.deleted,
        last_lifecycle: a.last_lifecycle,
        last_lifecycle_time: lifecycle.and_then(|x| x.time_created.clone()),
        last_lifecycle_record: lifecycle.map(|x| x.record_id),
        last_lifecycle_event_record_id: lifecycle.and_then(|x| x.event_record_id),
        first_time: a.first_time.clone(),
        last_time: a.last_time.clone(),
        verdict: "not_local",
        name_now_held_by: None,
        memberships: Vec::new(),
    };
    let local = a.sid.to_uppercase().starts_with("S-1-5-21-")
        && prefix(&a.sid).is_some_and(|p| prefixes.iter().any(|m| same(m, p)));
    if !local {
        return s;
    }
    let found = live.accounts.iter().find(|x| same(&x.sid, &a.sid));
    s.live = if found.is_some() { "present" } else { "absent" };
    s.live_name = found.map(|x| x.name.clone());
    let after = |t: Option<&String>| match (ticks(t.map(String::as_str)), observed) {
        (Some(t), Some(o)) => t > o,
        _ => false,
    };
    let at = format!(
        "{} ({})",
        a.sid,
        if a.names.is_empty() {
            "no name".to_string()
        } else {
            a.names.join(", ")
        }
    );
    let when = format!(
        "{}, record {}, EventRecordID {}",
        s.last_lifecycle_time.as_deref().unwrap_or("no time"),
        s.last_lifecycle_record
            .map_or("-".to_string(), |r| r.to_string()),
        s.last_lifecycle_event_record_id
            .map_or("-".to_string(), |r| r.to_string())
    );
    s.verdict = match (found.is_some(), a.last_lifecycle) {
        (true, Some("deleted")) if after(s.last_lifecycle_time.as_ref()) => {
            findings.push(Finding::info(
                "account_after_live_read",
                format!("Account {at}: deletion ({when}) is later than the state read"),
            ));
            "deleted_after_live_read"
        }
        (true, Some("deleted")) => {
            findings.push(Finding::anomaly(
                "account_deleted_but_present",
                format!(
                    "Account {at}: deletion event ({when}), but the SID is in the live state as {}",
                    s.live_name.as_deref().unwrap_or("-")
                ),
            ));
            "deleted_but_present"
        }
        (true, _) => "present",
        (false, Some("deleted")) => {
            findings.push(Finding::info(
                "account_deleted_log_only",
                format!(
                    "Account {at}: deleted according to event 4726 ({when}); absent from the live state"
                ),
            ));
            "deleted_absent"
        }
        (false, Some("created")) if after(s.last_lifecycle_time.as_ref()) => {
            findings.push(Finding::info(
                "account_after_live_read",
                format!("Account {at}: creation ({when}) is later than the state read"),
            ));
            "created_after_live_read"
        }
        (false, _) => {
            findings.push(Finding::info(
                "account_absent_without_deletion",
                format!(
                    "Account {at}: absent from the live state, and this copy of the log has no deletion event (it may have rolled out of the log)"
                ),
            ));
            "absent_without_deletion"
        }
    };
    if s.live == "absent" {
        let holder = live.accounts.iter().find(|x| {
            !same(&x.sid, &a.sid) && a.names.iter().any(|n| x.name.eq_ignore_ascii_case(n))
        });
        if let Some(h) = holder {
            s.name_now_held_by = Some(h.sid.clone());
            findings.push(Finding::info(
                "account_name_reused",
                format!(
                    "Name {} from the log (SID {}) now belongs to the account with SID {}",
                    h.name, a.sid, h.sid
                ),
            ));
        }
    }
    for x in a
        .actions
        .iter()
        .filter(|x| x.action == "group_member_added")
    {
        let now = membership_now(live, &a.sid, x.group_sid.as_deref());
        if now == "not_member" && s.live == "present" {
            findings.push(Finding::info(
                "account_membership_gone",
                format!(
                    "Account {at}: added to group {} (record {}), not a member today",
                    x.group_name.as_deref().unwrap_or("-"),
                    x.record_id
                ),
            ));
        }
        s.memberships.push(Membership {
            group_sid: x.group_sid.clone(),
            group_name: x.group_name.clone(),
            time_created: x.time_created.clone(),
            record_id: x.record_id,
            now,
        });
    }
    s
}

/// Compares the accounts of one Security log reading with one live state.
pub fn reconcile(log: &LogReport, live: &Live) -> StateReport {
    let mut findings: Vec<Finding> = Vec::new();
    let mut prefixes: Vec<String> = live
        .accounts
        .iter()
        .filter(|x| x.sid.to_uppercase().starts_with("S-1-5-21-"))
        .filter_map(|x| prefix(&x.sid).map(str::to_uppercase))
        .collect();
    prefixes.sort();
    prefixes.dedup();
    if prefixes.is_empty() {
        findings.push(Finding::anomaly(
            "machine_prefix_unknown",
            "No account in the live state has SID S-1-5-21-…; accounts of this computer cannot be identified in the log"
                .into(),
        ));
    } else if prefixes.len() > 1 {
        findings.push(Finding::anomaly(
            "machine_prefix_many",
            format!(
                "Local accounts have {} SID prefixes: {}",
                prefixes.len(),
                prefixes.join(", ")
            ),
        ));
    }
    if log.state != "ok" {
        findings.push(Finding::anomaly(
            "log_not_ok",
            format!(
                "Log: state {} ({} notes); the comparison result may be incomplete",
                log.state, log.findings_total
            ),
        ));
    }
    if live.state != "ok" {
        findings.push(Finding::anomaly(
            "live_not_ok",
            format!(
                "Live state: {}; the comparison result may be incomplete",
                live.state
            ),
        ));
    }
    let mut computers: Vec<String> = log
        .accounts
        .iter()
        .filter_map(|a| a.computer.clone())
        .collect();
    computers.sort_by_key(|c| c.to_lowercase());
    computers.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    if computers.len() > 1 {
        findings.push(Finding::info(
            "log_computers_many",
            format!("Account events from computers: {}", computers.join(", ")),
        ));
    }
    let observed = ticks(Some(&live.observed_utc));
    let accounts: Vec<AccountState> = log
        .accounts
        .iter()
        .map(|a| account_state(a, live, &prefixes, observed, &mut findings))
        .collect();
    let live_only: Vec<LiveAccount> = live
        .accounts
        .iter()
        .filter(|x| !log.accounts.iter().any(|a| same(&a.sid, &x.sid)))
        .cloned()
        .collect();
    let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    counts.insert("log_accounts", accounts.len() as u64);
    counts.insert("live_accounts", live.accounts.len() as u64);
    counts.insert("live_only", live_only.len() as u64);
    for v in [
        "present",
        "deleted_absent",
        "absent_without_deletion",
        "deleted_but_present",
        "deleted_after_live_read",
        "created_after_live_read",
        "not_local",
    ] {
        counts.insert(v, 0);
    }
    for s in &accounts {
        *counts.entry(s.verdict).or_insert(0) += 1;
    }
    let state = if log.state == "rejected" {
        "rejected"
    } else if findings.iter().any(|f| f.kind == "anomaly") {
        "incomplete"
    } else {
        "ok"
    };
    StateReport {
        schema: SCHEMA,
        mode: "metadata_only",
        log_source: log.source.clone(),
        log_sha256: log.sha256.clone(),
        log_state: log.state,
        log_account_events: log.account_events,
        live_origin: live.origin,
        live_source: live.source.clone(),
        live_sha256: live.sha256.clone(),
        live_observed_utc: live.observed_utc.clone(),
        live_state: live.state.clone(),
        machine_prefixes: prefixes,
        log_computers: computers,
        accounts,
        live_only,
        counts,
        findings,
        state,
        note: NOTE,
    }
}

impl Live {
    /// The live state read now on this station.
    pub fn from_report(r: &crate::local_accounts::AccountsReport) -> Self {
        Live {
            origin: "live",
            source: r.source.into(),
            sha256: None,
            observed_utc: r.observed_utc.clone(),
            state: r.state.into(),
            accounts: r
                .accounts
                .iter()
                .filter_map(|a| {
                    a.sid.clone().map(|sid| LiveAccount {
                        sid,
                        name: a.name.clone(),
                    })
                })
                .collect(),
            groups: r
                .groups
                .iter()
                .map(|g| LiveGroup {
                    sid: g.sid.clone(),
                    name: g.name.clone(),
                    members: g
                        .members
                        .as_ref()
                        .map(|m| m.iter().filter_map(|x| x.sid.clone()).collect()),
                })
                .collect(),
        }
    }

    /// A saved `acc-live` result: the reply (`{"result": …}`) or the bare
    /// report, schema difiro.acc-live/1.
    pub fn from_json(bytes: &[u8], source: &str) -> Result<Self> {
        let v: serde_json::Value = serde_json::from_slice(bytes)?;
        let r = match v.get("result") {
            Some(r) if r.is_object() => r,
            _ => &v,
        };
        if r.get("schema").and_then(|s| s.as_str()) != Some(LIVE_SCHEMA) {
            return Err(refuse("acc_state_live_schema", source));
        }
        let text = |o: &serde_json::Value, k: &str| -> Result<String> {
            o.get(k)
                .and_then(|x| x.as_str())
                .map(str::to_string)
                .ok_or_else(|| refuse("acc_state_live_field", k))
        };
        let opt =
            |o: &serde_json::Value, k: &str| o.get(k).and_then(|x| x.as_str()).map(str::to_string);
        let list = |k: &str| -> Result<&Vec<serde_json::Value>> {
            r.get(k)
                .and_then(|x| x.as_array())
                .ok_or_else(|| refuse("acc_state_live_field", k))
        };
        let mut accounts = Vec::new();
        for a in list("accounts")? {
            if let Some(sid) = opt(a, "sid") {
                accounts.push(LiveAccount {
                    sid,
                    name: text(a, "name")?,
                });
            }
        }
        let mut groups = Vec::new();
        for g in list("groups")? {
            let members = match g.get("members") {
                Some(serde_json::Value::Array(m)) => {
                    Some(m.iter().filter_map(|x| opt(x, "sid")).collect())
                }
                _ => None,
            };
            groups.push(LiveGroup {
                sid: opt(g, "sid"),
                name: text(g, "name")?,
                members,
            });
        }
        Ok(Live {
            origin: "file",
            source: source.into(),
            sha256: Some(format!("{:x}", Sha256::digest(bytes))),
            observed_utc: text(r, "observed_utc")?,
            state: text(r, "state")?,
            accounts,
            groups,
        })
    }
}

/// Where the live state comes from.
pub enum LiveFrom<'a> {
    /// Read now on this station (Windows only).
    Station,
    /// A saved acc-live result.
    File(&'a Path),
}

fn read_live_file(p: &Path) -> Result<Live> {
    let bytes = crate::steady::read(p, MAX_LIVE_FILE, "ACC")?;
    if bytes.len() as u64 > MAX_LIVE_FILE {
        return Err(refuse("acc_state_live_too_large", &p.to_string_lossy()));
    }
    Live::from_json(&bytes, &p.to_string_lossy())
}

/// ACC-05 over one Security log copy and one live state.
pub fn state(log: &Path, from: LiveFrom) -> Result<StateReport> {
    let live = match from {
        LiveFrom::Station => Live::from_report(&crate::local_accounts::report()?),
        LiveFrom::File(p) => read_live_file(p)?,
    };
    let l = crate::evtx::accounts::accounts(log, true)?;
    Ok(reconcile(&l, &live))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::accounts::AccountAction;

    const PC: &str = "S-1-5-21-1111111111-2222222222-3333333333";
    const ADMINS: &str = "S-1-5-32-544";

    fn act(action: &'static str, minute: u32, record: u64) -> AccountAction {
        AccountAction {
            time_created: Some(format!("2026-12-18T08:{minute:02}:00.0000000Z")),
            event_id: match action {
                "created" => 4720,
                "deleted" => 4726,
                "group_member_added" => 4732,
                _ => 4738,
            },
            action,
            record_id: record,
            event_record_id: Some(record),
            subject_sid: Some(format!("{PC}-500")),
            group_sid: (action == "group_member_added").then(|| ADMINS.to_string()),
            group_name: (action == "group_member_added").then(|| "Administrators".to_string()),
        }
    }

    fn account(sid: &str, name: &str, actions: Vec<AccountAction>) -> Account {
        let last = actions
            .iter()
            .rev()
            .find(|x| matches!(x.action, "created" | "deleted"))
            .map(|x| x.action);
        Account {
            sid: sid.into(),
            computer: Some("LAB-01".into()),
            names: vec![name.into()],
            first_time: actions.first().and_then(|x| x.time_created.clone()),
            last_time: actions.last().and_then(|x| x.time_created.clone()),
            created: actions.iter().any(|x| x.action == "created"),
            deleted: actions.iter().any(|x| x.action == "deleted"),
            last_lifecycle: last,
            actions,
        }
    }

    fn log(accounts: Vec<Account>) -> LogReport {
        LogReport {
            schema: crate::evtx::accounts::ACCOUNTS_SCHEMA,
            source: "Security.evtx".into(),
            sha256: "00".repeat(32),
            size: 69632,
            header_state: "ok",
            chunks_read: true,
            record_count: 10,
            undecoded_records: 0,
            account_events: 10,
            per_event: BTreeMap::new(),
            other_provider_events: 0,
            events: Vec::new(),
            accounts,
            findings_total: 0,
            findings: Vec::new(),
            state: "ok",
        }
    }

    fn live(accounts: &[(&str, &str)], admins: Option<&[&str]>) -> Live {
        Live {
            origin: "file",
            source: "acc-live.json".into(),
            sha256: None,
            observed_utc: "2026-12-18T09:00:00.0000000Z".into(),
            state: "ok".into(),
            accounts: accounts
                .iter()
                .map(|(s, n)| LiveAccount {
                    sid: (*s).into(),
                    name: (*n).into(),
                })
                .collect(),
            groups: vec![LiveGroup {
                sid: Some(ADMINS.into()),
                name: "Administrators".into(),
                members: admins.map(|m| m.iter().map(|s| s.to_string()).collect()),
            }],
        }
    }

    #[test]
    fn exported_copy_keeps_both_record_numbers() {
        // In a `wevtutil epl` copy the header number differs from EventRecordID.
        let gone = format!("{PC}-1025");
        let mut del = act("deleted", 5, 6664);
        del.event_record_id = Some(8911);
        let l = log(vec![account(
            &gone,
            "acctest2",
            vec![act("created", 1, 6650), del],
        )]);
        let v = live(&[(&format!("{PC}-500"), "Administrator")], None);
        let r = reconcile(&l, &v);
        let g = get(&r, &gone);
        assert_eq!(g.last_lifecycle, Some("deleted"));
        assert_eq!(g.last_lifecycle_record, Some(6664));
        assert_eq!(g.last_lifecycle_event_record_id, Some(8911));
        let j = serde_json::to_value(g).unwrap();
        assert_eq!(j["last_lifecycle_record"], 6664);
        assert_eq!(j["last_lifecycle_event_record_id"], 8911);
    }

    fn get<'a>(r: &'a StateReport, sid: &str) -> &'a AccountState {
        r.accounts.iter().find(|a| a.sid == sid).unwrap()
    }

    #[test]
    fn deleted_account_only_in_log_and_absent_in_state() {
        let gone = format!("{PC}-1002");
        let kept = format!("{PC}-1001");
        let l = log(vec![
            account(&kept, "acctest1", vec![act("created", 0, 1)]),
            account(
                &gone,
                "acctest2",
                vec![act("created", 1, 2), act("deleted", 5, 6)],
            ),
        ]);
        let v = live(
            &[(&format!("{PC}-500"), "Administrator"), (&kept, "acctest1")],
            Some(&[&format!("{PC}-500")]),
        );
        let r = reconcile(&l, &v);
        assert_eq!(r.schema, SCHEMA);
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        let g = get(&r, &gone);
        assert_eq!((g.live, g.verdict), ("absent", "deleted_absent"));
        assert_eq!(g.live_name, None);
        assert_eq!(g.log_names, vec!["acctest2"]);
        assert_eq!(
            g.last_lifecycle_time.as_deref(),
            Some("2026-12-18T08:05:00.0000000Z")
        );
        assert_eq!(g.last_lifecycle_record, Some(6));
        assert_eq!(g.last_lifecycle_event_record_id, Some(6));
        let k = get(&r, &kept);
        assert_eq!((k.live, k.verdict), ("present", "present"));
        assert_eq!(k.live_name.as_deref(), Some("acctest1"));
        assert_eq!(r.counts["deleted_absent"], 1);
        assert_eq!(r.counts["present"], 1);
        assert_eq!(r.live_only.len(), 1);
        assert_eq!(r.live_only[0].name, "Administrator");
        assert!(
            r.findings
                .iter()
                .any(|f| f.code == "account_deleted_log_only" && f.text.contains(&gone))
        );
        assert_eq!(r.machine_prefixes, vec![PC.to_string()]);
    }

    #[test]
    fn absent_without_deletion_is_not_called_deleted() {
        let sid = format!("{PC}-1003");
        let l = log(vec![account(&sid, "acctest3", vec![act("changed", 2, 3)])]);
        let r = reconcile(&l, &live(&[(&format!("{PC}-500"), "Administrator")], None));
        let a = get(&r, &sid);
        assert_eq!(a.verdict, "absent_without_deletion");
        assert!(!a.deleted_in_log);
        assert_eq!(r.state, "ok");
        assert!(
            r.findings
                .iter()
                .any(|f| f.code == "account_absent_without_deletion" && f.kind == "info")
        );
    }

    #[test]
    fn deletion_with_sid_present_is_a_contradiction_unless_later() {
        let sid = format!("{PC}-1004");
        let l = log(vec![account(
            &sid,
            "acctest4",
            vec![act("created", 0, 1), act("deleted", 3, 2)],
        )]);
        let mut v = live(&[(&sid, "acctest4")], None);
        let r = reconcile(&l, &v);
        assert_eq!(get(&r, &sid).verdict, "deleted_but_present");
        assert_eq!(r.state, "incomplete");
        v.observed_utc = "2026-12-18T08:02:00.0000000Z".into();
        let r = reconcile(&l, &v);
        assert_eq!(get(&r, &sid).verdict, "deleted_after_live_read");
        assert_eq!(r.state, "ok");
    }

    #[test]
    fn created_after_live_read_is_absent_without_alarm() {
        let sid = format!("{PC}-1005");
        let l = log(vec![account(&sid, "acctest5", vec![act("created", 30, 1)])]);
        let mut v = live(&[(&format!("{PC}-500"), "Administrator")], None);
        v.observed_utc = "2026-12-18T08:10:00.0000000Z".into();
        let r = reconcile(&l, &v);
        assert_eq!(get(&r, &sid).verdict, "created_after_live_read");
        assert_eq!(r.state, "ok");
    }

    #[test]
    fn name_reused_by_new_sid_is_matched_by_sid() {
        let old = format!("{PC}-1006");
        let new = format!("{PC}-1007");
        let l = log(vec![
            account(
                &old,
                "acctest1",
                vec![act("created", 0, 1), act("deleted", 1, 2)],
            ),
            account(&new, "acctest1", vec![act("created", 2, 3)]),
        ]);
        let r = reconcile(&l, &live(&[(&new, "ACCTEST1")], None));
        let o = get(&r, &old);
        assert_eq!(o.verdict, "deleted_absent");
        assert_eq!(o.name_now_held_by.as_deref(), Some(new.as_str()));
        assert_eq!(get(&r, &new).verdict, "present");
        assert!(r.findings.iter().any(|f| f.code == "account_name_reused"));
    }

    #[test]
    fn foreign_and_well_known_sids_not_compared() {
        let domain = "S-1-5-21-9-9-9-1104";
        let l = log(vec![
            account(domain, "dom-user", vec![act("group_member_added", 0, 1)]),
            account("S-1-5-32-545", "Users", vec![act("changed", 1, 2)]),
        ]);
        let r = reconcile(&l, &live(&[(&format!("{PC}-500"), "Administrator")], None));
        assert!(r.accounts.iter().all(|a| a.verdict == "not_local"));
        assert!(r.accounts.iter().all(|a| a.live == "not_compared"));
        assert_eq!(r.counts["not_local"], 2);
    }

    #[test]
    fn membership_now_from_live_groups() {
        let sid = format!("{PC}-1008");
        let l = log(vec![account(
            &sid,
            "acctest1",
            vec![act("created", 0, 1), act("group_member_added", 1, 2)],
        )]);
        let r = reconcile(&l, &live(&[(&sid, "acctest1")], Some(&[&sid])));
        assert_eq!(get(&r, &sid).memberships[0].now, "member");
        let r = reconcile(&l, &live(&[(&sid, "acctest1")], Some(&[])));
        assert_eq!(get(&r, &sid).memberships[0].now, "not_member");
        assert!(
            r.findings
                .iter()
                .any(|f| f.code == "account_membership_gone")
        );
        let r = reconcile(&l, &live(&[(&sid, "acctest1")], None));
        assert_eq!(get(&r, &sid).memberships[0].now, "members_unknown");
        let mut v = live(&[(&sid, "acctest1")], Some(&[]));
        v.groups.clear();
        let r = reconcile(&l, &v);
        assert_eq!(get(&r, &sid).memberships[0].now, "group_absent");
    }

    #[test]
    fn no_machine_prefix_or_bad_sources_make_it_incomplete() {
        let sid = format!("{PC}-1009");
        let l = log(vec![account(&sid, "acctest1", vec![act("created", 0, 1)])]);
        let r = reconcile(&l, &live(&[], None));
        assert_eq!(r.state, "incomplete");
        assert_eq!(get(&r, &sid).verdict, "not_local");
        assert!(
            r.findings
                .iter()
                .any(|f| f.code == "machine_prefix_unknown")
        );
        let mut v = live(&[(&sid, "acctest1")], None);
        v.state = "anomalies".into();
        assert_eq!(reconcile(&l, &v).state, "incomplete");
        let mut l2 = log(Vec::new());
        l2.state = "anomalies";
        assert_eq!(
            reconcile(&l2, &live(&[(&sid, "x")], None)).state,
            "incomplete"
        );
        l2.state = "rejected";
        assert_eq!(
            reconcile(&l2, &live(&[(&sid, "x")], None)).state,
            "rejected"
        );
        let v = live(&[(&sid, "a"), ("S-1-5-21-7-7-7-1001", "b")], None);
        let r = reconcile(&log(Vec::new()), &v);
        assert!(r.findings.iter().any(|f| f.code == "machine_prefix_many"));
    }

    #[test]
    fn saved_acc_live_reply_is_read_and_hashed() {
        let sid = format!("{PC}-1001");
        let body = serde_json::json!({
            "status": "ok", "code": 0,
            "result": {
                "schema": "difiro.acc-live/1",
                "observed_utc": "2026-12-18T09:00:00.0000000Z",
                "state": "ok",
                "accounts": [
                    {"name": "acctest1", "sid": sid},
                    {"name": "bez-sid", "sid": null}
                ],
                "groups": [
                    {"name": "Administrators", "sid": ADMINS,
                     "members": [{"sid": sid, "name": "LAB\\acctest1"}]},
                    {"name": "Zablokowana", "sid": "S-1-5-32-555", "members": null}
                ]
            }
        })
        .to_string();
        let v = Live::from_json(body.as_bytes(), "acc-live.json").unwrap();
        assert_eq!(v.origin, "file");
        assert_eq!(
            v.accounts,
            vec![LiveAccount {
                sid: sid.clone(),
                name: "acctest1".into()
            }]
        );
        assert_eq!(v.groups[0].members.as_deref(), Some(&[sid.clone()][..]));
        assert_eq!(v.groups[1].members, None);
        assert_eq!(
            v.sha256.as_deref(),
            Some(format!("{:x}", Sha256::digest(body.as_bytes())).as_str())
        );
        // The bare report is accepted too.
        let bare = serde_json::json!({
            "schema": "difiro.acc-live/1", "observed_utc": "x", "state": "ok",
            "accounts": [], "groups": []
        })
        .to_string();
        assert!(Live::from_json(bare.as_bytes(), "b").is_ok());
        for bad in [
            r#"{"schema":"difiro.acc-profiles/1"}"#,
            r#"{"result":{"schema":"difiro.acc-live/1","state":"ok","accounts":[],"groups":[]}}"#,
            r#"{"schema":"difiro.acc-live/1","observed_utc":"x","state":"ok","groups":[]}"#,
            "nie json",
        ] {
            assert!(Live::from_json(bad.as_bytes(), "zly").is_err(), "{bad}");
        }
    }

    #[test]
    fn whole_path_from_log_file_and_saved_state() {
        use crate::evtx::accounts::build::{a, acc_records};
        use crate::evtx::sample;
        let gone = format!("{PC}-1002");
        let kept = format!("{PC}-1001");
        let admin = format!("{PC}-500");
        let t = |sid: &str, name: &'static str| -> Vec<(String, String)> {
            [
                ("TargetSid", sid),
                ("TargetUserName", name),
                ("TargetDomainName", "LAB-01"),
                ("SubjectUserSid", admin.as_str()),
                ("SubjectUserName", "admin-lab"),
                ("SubjectDomainName", "LAB-01"),
                ("SubjectLogonId", "0x30dc2"),
            ]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
        };
        let (f1, f2, f3) = (
            t(&kept, "acctest1"),
            t(&gone, "acctest2"),
            t(&gone, "acctest2"),
        );
        fn refs(v: &[(String, String)]) -> Vec<(&str, &str)> {
            v.iter().map(|(k, x)| (k.as_str(), x.as_str())).collect()
        }
        let (r1, r2, r3) = (refs(&f1), refs(&f2), refs(&f3));
        let evs = vec![a(1, 4720, 0, &r1), a(2, 4720, 1, &r2), a(3, 4726, 4, &r3)];
        let mut f = sample::file_header(1, 4, 0);
        f.extend(sample::chunk_of(&acc_records(&evs)));
        let d = sample::dir("acc-state");
        let p = sample::write(&d, "Security.evtx", &f);
        let state_json = serde_json::json!({"result": {
            "schema": "difiro.acc-live/1",
            "observed_utc": "2026-12-18T09:00:00.0000000Z",
            "state": "ok",
            "accounts": [{"name": "acctest1", "sid": kept}],
            "groups": []
        }})
        .to_string();
        let sp = sample::write(&d, "acc-live.json", state_json.as_bytes());
        let r = state(&p, LiveFrom::File(&sp)).unwrap();
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert_eq!(r.log_account_events, 3);
        assert_eq!(get(&r, &gone).verdict, "deleted_absent");
        assert_eq!(get(&r, &kept).verdict, "present");
        assert_eq!(r.live_origin, "file");
        assert!(r.live_sha256.is_some());
        #[cfg(not(windows))]
        assert!(state(&p, LiveFrom::Station).is_err());
    }
}
