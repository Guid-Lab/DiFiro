//! ACC-01, ACC-02. Local accounts and local groups of the running Windows,
//! read live from the Security Accounts Manager through the network
//! management API, read only.
//!
//! Metadata only (user decision of 2026-12-18): names, SID, RID, flags,
//! times, counters, profile paths and group membership. No password, hash,
//! key or secret is asked for, no copy of SAM or SECURITY is made; the
//! password member of USER_INFO_3 and `usri3_parms` are never read.
//!
//! Last logon, logon count and password age come from the account API: they
//! are metadata kept by SAM, not proof that the account was used. Live state
//! and the Security log (ACC-04) are two separate sources.
//!
//! The pure part ([`report_with`]) works on [`Facts`] and is tested on the
//! build host; [`report`] gathers the facts in Windows and refuses elsewhere.
use std::collections::BTreeMap;

use serde::Serialize;

use crate::evtx::Finding;
use crate::{Error, Result};

pub const SCHEMA: &str = "difiro.acc-live/1";
pub const SOURCE: &str = "NetUserEnum (level 3), NetUserGetInfo (level 23), NetLocalGroupEnum (level 1), NetLocalGroupGetMembers (level 2), LookupAccountNameW";
/// SID of BUILTIN\Administrators; the group name is localized, the SID is not.
pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
const NOTE: &str = "Last logon, logon count, and password age come from the account API (SAM). They are metadata, not evidence of account use. Membership counts only direct membership in local groups.";

/// One account as the API gave it, without the password member and `parms`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct User {
    pub name: String,
    pub full_name: Option<String>,
    pub comment: Option<String>,
    pub usr_comment: Option<String>,
    pub flags: u32,
    pub privilege: u32,
    pub auth_flags: u32,
    pub password_age: u32,
    pub last_logon: u32,
    pub last_logoff: u32,
    pub acct_expires: u32,
    pub bad_pw_count: u32,
    pub num_logons: u32,
    pub user_id: u32,
    pub primary_group_id: u32,
    pub profile: Option<String>,
    pub home_dir: Option<String>,
    pub script_path: Option<String>,
    pub password_expired: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct UserFacts {
    pub user: User,
    /// SID bytes or a Windows error code.
    pub sid: std::result::Result<Vec<u8>, i32>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Member {
    pub sid: Option<Vec<u8>>,
    /// SID_NAME_USE.
    pub usage: i32,
    pub name: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct GroupFacts {
    pub name: String,
    pub comment: Option<String>,
    /// SID bytes and SID_NAME_USE, or a Windows error code.
    pub sid: std::result::Result<(Vec<u8>, i32), i32>,
    pub members: std::result::Result<Vec<Member>, i32>,
}

/// Everything the live API answered, with Windows error codes.
#[derive(Clone, Debug, PartialEq)]
pub struct Facts {
    pub users: std::result::Result<Vec<UserFacts>, i32>,
    pub groups: std::result::Result<Vec<GroupFacts>, i32>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AccountView {
    pub name: String,
    pub sid: Option<String>,
    /// usri3_user_id.
    pub rid: u32,
    /// Built-in role of a well-known RID (500, 501, 503, 504).
    pub well_known: Option<&'static str>,
    /// normal, temp_duplicate, interdomain_trust, workstation_trust,
    /// server_trust or unknown.
    pub account_type: &'static str,
    pub enabled: bool,
    pub locked: bool,
    pub flags_raw: u32,
    pub flags: Vec<String>,
    /// guest, user, admin (usri3_priv) or unknown.
    pub privilege: &'static str,
    /// Direct member of the group with SID S-1-5-32-544.
    pub administrator: bool,
    /// Local groups that list this SID directly.
    pub groups: Vec<String>,
    pub last_logon_utc: Option<String>,
    pub last_logoff_utc: Option<String>,
    /// None when the API says unknown (-1).
    pub logon_count: Option<u32>,
    pub bad_password_count: Option<u32>,
    pub password_age_seconds: u32,
    /// Derived: read time minus password age. None at age 0: Windows also reports 0 when no password was ever set.
    pub password_last_set_utc: Option<String>,
    pub password_expired: bool,
    /// None = never expires (TIMEQ_FOREVER).
    pub account_expires_utc: Option<String>,
    pub full_name: Option<String>,
    pub comment: Option<String>,
    pub user_comment: Option<String>,
    pub profile: Option<String>,
    pub home_dir: Option<String>,
    pub script_path: Option<String>,
    pub primary_group_rid: u32,
    pub auth_flags: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct MemberView {
    pub sid: Option<String>,
    pub sid_type: &'static str,
    /// `DOMAIN\name` from the API; None for a SID that no longer resolves.
    pub name: Option<String>,
    /// Local account with this SID, if any.
    pub local_account: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct GroupView {
    pub name: String,
    pub comment: Option<String>,
    pub sid: Option<String>,
    pub sid_type: &'static str,
    pub administrators: bool,
    /// None when the member list could not be read.
    pub members: Option<Vec<MemberView>>,
    pub members_error: Option<i32>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AccountsReport {
    pub schema: &'static str,
    pub source: &'static str,
    pub mode: &'static str,
    pub observed_utc: String,
    /// "ok" or "anomalies".
    pub state: &'static str,
    pub accounts: Vec<AccountView>,
    pub groups: Vec<GroupView>,
    pub counts: BTreeMap<&'static str, u64>,
    pub findings: Vec<Finding>,
    pub note: &'static str,
}

pub fn code_text(code: &str) -> &'static str {
    match code {
        "acc_windows_only" => "local accounts are read only on Windows",
        "acc_users_failed" => "could not read the account list",
        "acc_groups_failed" => "could not read the local group list",
        "acc_sid_unavailable" => "account SID missing",
        "acc_sid_rid_mismatch" => "RID from SID differs from usri3_user_id",
        "acc_duplicate" => "repeated account name or SID",
        "acc_group_sid_unavailable" => "group SID missing",
        "acc_group_members_failed" => "could not read group members",
        "acc_member_sid_missing" => "group member without SID",
        "acc_member_deleted" => "group member is a deleted account (only the SID remains)",
        "acc_admin_group_missing" => "group S-1-5-32-544 (Administrators) missing",
        "acc_metadata_only" => "account metadata only",
        _ => "unknown code",
    }
}

pub fn state_text(state: &str) -> &'static str {
    match state {
        "ok" => "no deviations",
        "anomalies" => "deviations, see notes",
        _ => "state unknown",
    }
}

fn refuse(code: &str, detail: &str) -> Error {
    Error::Invalid(format!("ACC [{code}]: {detail}: {}", code_text(code)))
}

/// SID bytes to the S-1-... text form; None for a malformed SID.
pub fn sid_string(b: &[u8]) -> Option<String> {
    let (&revision, &count) = (b.first()?, b.get(1)?);
    if revision != 1 || count > 15 || b.len() != 8 + 4 * usize::from(count) {
        return None;
    }
    let authority = b[2..8].iter().fold(0u64, |a, &x| a << 8 | u64::from(x));
    let mut s = if authority < 1 << 32 {
        format!("S-1-{authority}")
    } else {
        format!("S-1-0x{authority:012X}")
    };
    for c in b[8..].as_chunks::<4>().0 {
        s.push_str(&format!("-{}", u32::from_le_bytes(*c)));
    }
    Some(s)
}

fn last_sub_authority(sid: &str) -> Option<u32> {
    let (_, tail) = sid.rsplit_once('-')?;
    tail.parse().ok()
}

pub fn sid_type(usage: i32) -> &'static str {
    match usage {
        1 => "user",
        2 => "group",
        3 => "domain",
        4 => "alias",
        5 => "well_known_group",
        6 => "deleted_account",
        7 => "invalid",
        8 => "unknown",
        9 => "computer",
        10 => "label",
        11 => "logon_session",
        _ => "unknown",
    }
}

/// User account flags of lmaccess.h (UF_*), in bit order.
const FLAGS: [(u32, &str); 21] = [
    (0x1, "script"),
    (0x2, "account_disabled"),
    (0x8, "home_dir_required"),
    (0x10, "locked_out"),
    (0x20, "password_not_required"),
    (0x40, "password_cant_change"),
    (0x80, "encrypted_text_password_allowed"),
    (0x100, "temp_duplicate_account"),
    (0x200, "normal_account"),
    (0x800, "interdomain_trust_account"),
    (0x1000, "workstation_trust_account"),
    (0x2000, "server_trust_account"),
    (0x10000, "dont_expire_password"),
    (0x20000, "mns_logon_account"),
    (0x40000, "smartcard_required"),
    (0x80000, "trusted_for_delegation"),
    (0x100000, "not_delegated"),
    (0x200000, "use_des_key_only"),
    (0x400000, "dont_require_preauth"),
    (0x800000, "password_expired"),
    (0x1000000, "trusted_to_authenticate_for_delegation"),
];

pub fn flag_names(flags: u32) -> Vec<String> {
    let mut known = 0;
    let mut out = Vec::new();
    for (bit, name) in FLAGS {
        known |= bit;
        if flags & bit != 0 {
            out.push(name.to_string());
        }
    }
    if flags & !known != 0 {
        out.push(format!("unknown_0x{:08X}", flags & !known));
    }
    out
}

fn account_type(flags: u32) -> &'static str {
    match flags & 0x3B00 {
        0x200 => "normal",
        0x100 => "temp_duplicate",
        0x800 => "interdomain_trust",
        0x1000 => "workstation_trust",
        0x2000 => "server_trust",
        _ => "unknown",
    }
}

fn well_known(rid: u32) -> Option<&'static str> {
    match rid {
        500 => Some("administrator"),
        501 => Some("guest"),
        503 => Some("default_account"),
        504 => Some("wdag_utility_account"),
        _ => None,
    }
}

fn unix_utc(seconds: u64) -> String {
    crate::original::utc((seconds + 11_644_473_600) * 10_000_000)
}

/// Seconds since 1970 to text; 0 means never or unknown.
fn time_or_none(seconds: u32) -> Option<String> {
    (seconds != 0).then(|| unix_utc(u64::from(seconds)))
}

fn known(v: u32) -> Option<u32> {
    (v != u32::MAX).then_some(v)
}

/// Builds the report from facts read at `observed` (seconds since 1970).
pub fn report_with(facts: &Facts, observed: u64) -> AccountsReport {
    let mut findings = vec![Finding::info(
        "acc_metadata_only",
        "Metadata only: no passwords, password hashes, keys, or SAM copies. Last logon and password age are metadata, not evidence of account use."
            .into(),
    )];
    let mut accounts = Vec::new();
    let mut by_sid: BTreeMap<String, usize> = BTreeMap::new();
    let mut names: BTreeMap<String, usize> = BTreeMap::new();
    match &facts.users {
        Err(c) => findings.push(Finding::anomaly(
            "acc_users_failed",
            format!("NetUserEnum: Windows error {c}"),
        )),
        Ok(users) => {
            for f in users {
                let u = &f.user;
                let sid = match &f.sid {
                    Ok(b) => {
                        let s = sid_string(b);
                        if s.is_none() {
                            findings.push(Finding::anomaly(
                                "acc_sid_unavailable",
                                format!("{}: invalid SID", u.name),
                            ));
                        }
                        s
                    }
                    Err(c) => {
                        findings.push(Finding::anomaly(
                            "acc_sid_unavailable",
                            format!("{}: Windows error {c}", u.name),
                        ));
                        None
                    }
                };
                if let Some(s) = &sid
                    && last_sub_authority(s) != Some(u.user_id)
                {
                    findings.push(Finding::anomaly(
                        "acc_sid_rid_mismatch",
                        format!("{}: SID {s}, usri3_user_id {}", u.name, u.user_id),
                    ));
                }
                let index = accounts.len();
                if names.insert(u.name.to_lowercase(), index).is_some() {
                    findings.push(Finding::anomaly(
                        "acc_duplicate",
                        format!("name {} repeated", u.name),
                    ));
                }
                if let Some(s) = &sid
                    && by_sid.insert(s.clone(), index).is_some()
                {
                    findings.push(Finding::anomaly(
                        "acc_duplicate",
                        format!("SID {s} repeated ({})", u.name),
                    ));
                }
                let age = u64::from(u.password_age);
                accounts.push(AccountView {
                    name: u.name.clone(),
                    sid,
                    rid: u.user_id,
                    well_known: well_known(u.user_id),
                    account_type: account_type(u.flags),
                    enabled: u.flags & 0x2 == 0,
                    locked: u.flags & 0x10 != 0,
                    flags_raw: u.flags,
                    flags: flag_names(u.flags),
                    privilege: match u.privilege {
                        0 => "guest",
                        1 => "user",
                        2 => "admin",
                        _ => "unknown",
                    },
                    administrator: false,
                    groups: Vec::new(),
                    last_logon_utc: time_or_none(u.last_logon),
                    last_logoff_utc: time_or_none(u.last_logoff),
                    logon_count: known(u.num_logons),
                    bad_password_count: known(u.bad_pw_count),
                    password_age_seconds: u.password_age,
                    password_last_set_utc: (age > 0 && age <= observed)
                        .then(|| unix_utc(observed - age)),
                    password_expired: u.password_expired != 0,
                    account_expires_utc: if u.acct_expires == u32::MAX {
                        None
                    } else {
                        Some(unix_utc(u64::from(u.acct_expires)))
                    },
                    full_name: u.full_name.clone(),
                    comment: u.comment.clone(),
                    user_comment: u.usr_comment.clone(),
                    profile: u.profile.clone(),
                    home_dir: u.home_dir.clone(),
                    script_path: u.script_path.clone(),
                    primary_group_rid: u.primary_group_id,
                    auth_flags: u.auth_flags,
                });
            }
        }
    }
    let mut groups = Vec::new();
    let (mut members_total, mut deleted) = (0u64, 0u64);
    match &facts.groups {
        Err(c) => findings.push(Finding::anomaly(
            "acc_groups_failed",
            format!("NetLocalGroupEnum: Windows error {c}"),
        )),
        Ok(list) => {
            for g in list {
                let (sid, usage) = match &g.sid {
                    Ok((b, usage)) => (sid_string(b), *usage),
                    Err(_) => (None, 0),
                };
                if sid.is_none() {
                    let why = match &g.sid {
                        Err(c) => format!("Windows error {c}"),
                        Ok(_) => "invalid SID".into(),
                    };
                    findings.push(Finding::anomaly(
                        "acc_group_sid_unavailable",
                        format!("{}: {why}", g.name),
                    ));
                }
                let administrators = sid.as_deref() == Some(ADMINISTRATORS_SID);
                let (members, members_error) = match &g.members {
                    Err(c) => {
                        findings.push(Finding::anomaly(
                            "acc_group_members_failed",
                            format!("{}: Windows error {c}", g.name),
                        ));
                        (None, Some(*c))
                    }
                    Ok(list) => {
                        let mut out = Vec::new();
                        for m in list {
                            members_total += 1;
                            let msid = m.sid.as_deref().and_then(sid_string);
                            let local = msid.as_ref().and_then(|s| by_sid.get(s).copied());
                            if let Some(i) = local {
                                accounts[i].groups.push(g.name.clone());
                                accounts[i].administrator |= administrators;
                            }
                            if msid.is_none() {
                                findings.push(Finding::anomaly(
                                    "acc_member_sid_missing",
                                    format!(
                                        "{}: member {} without SID",
                                        g.name,
                                        m.name.as_deref().unwrap_or("-")
                                    ),
                                ));
                            }
                            if m.usage == 6 {
                                deleted += 1;
                                findings.push(Finding::info(
                                    "acc_member_deleted",
                                    format!(
                                        "{}: SID {} belongs to a deleted account",
                                        g.name,
                                        msid.as_deref().unwrap_or("-")
                                    ),
                                ));
                            }
                            out.push(MemberView {
                                sid: msid,
                                sid_type: sid_type(m.usage),
                                name: m.name.clone(),
                                local_account: local.map(|i| accounts[i].name.clone()),
                            });
                        }
                        (Some(out), None)
                    }
                };
                groups.push(GroupView {
                    name: g.name.clone(),
                    comment: g.comment.clone(),
                    sid,
                    sid_type: sid_type(usage),
                    administrators,
                    members,
                    members_error,
                });
            }
            if !groups.iter().any(|g| g.administrators) {
                findings.push(Finding::anomaly(
                    "acc_admin_group_missing",
                    format!("no local group has SID {ADMINISTRATORS_SID}"),
                ));
            }
        }
    }
    let count = |f: &dyn Fn(&AccountView) -> bool| accounts.iter().filter(|a| f(a)).count() as u64;
    let counts = BTreeMap::from([
        ("accounts", accounts.len() as u64),
        ("enabled", count(&|a| a.enabled)),
        ("disabled", count(&|a| !a.enabled)),
        ("administrators", count(&|a| a.administrator)),
        ("groups", groups.len() as u64),
        ("members", members_total),
        ("deleted_members", deleted),
    ]);
    let state = if findings.iter().any(|f| f.kind == "anomaly") {
        "anomalies"
    } else {
        "ok"
    };
    AccountsReport {
        schema: SCHEMA,
        source: SOURCE,
        mode: "metadata_only",
        observed_utc: unix_utc(observed),
        state,
        accounts,
        groups,
        counts,
        findings,
        note: NOTE,
    }
}

/// ACC-01, ACC-02: local accounts and groups of this Windows, read live.
pub fn report() -> Result<AccountsReport> {
    #[cfg(not(windows))]
    {
        Err(refuse("acc_windows_only", std::env::consts::OS))
    }
    #[cfg(windows)]
    {
        let observed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| refuse("acc_users_failed", "clock before 1970"))?
            .as_secs();
        Ok(report_with(&live(), observed))
    }
}

#[cfg(windows)]
fn live() -> Facts {
    use difiro_disk_space as ds;
    let code = |e: std::io::Error| e.raw_os_error().unwrap_or(-1);
    let users = ds::users().map_err(code).map(|list| {
        list.into_iter()
            .map(|u| UserFacts {
                sid: ds::user_sid(&u.name).map_err(code),
                user: User {
                    name: u.name,
                    full_name: u.full_name,
                    comment: u.comment,
                    usr_comment: u.usr_comment,
                    flags: u.flags,
                    privilege: u.privilege,
                    auth_flags: u.auth_flags,
                    password_age: u.password_age,
                    last_logon: u.last_logon,
                    last_logoff: u.last_logoff,
                    acct_expires: u.acct_expires,
                    bad_pw_count: u.bad_pw_count,
                    num_logons: u.num_logons,
                    user_id: u.user_id,
                    primary_group_id: u.primary_group_id,
                    profile: u.profile,
                    home_dir: u.home_dir,
                    script_path: u.script_path,
                    password_expired: u.password_expired,
                },
            })
            .collect()
    });
    let groups = ds::local_groups().map_err(code).map(|list| {
        list.into_iter()
            .map(|(name, comment)| GroupFacts {
                sid: ds::account_sid(&name).map_err(code),
                members: ds::group_members(&name).map_err(code).map(|m| {
                    m.into_iter()
                        .map(|x| Member {
                            sid: x.sid,
                            usage: x.usage,
                            name: x.name,
                        })
                        .collect()
                }),
                name,
                comment,
            })
            .collect()
    });
    Facts { users, groups }
}

/// Synthetic facts: the built-in Administrator (disabled), a local admin
/// `labtest`, a plain user, the Administrators group under a localized name
/// with a deleted member, and Users.
#[cfg(test)]
pub(crate) fn sample() -> Facts {
    let sid = |rid: u32| {
        let mut b = vec![1u8, 5, 0, 0, 0, 0, 0, 5];
        for x in [21u32, 111, 222, 333, rid] {
            b.extend(x.to_le_bytes());
        }
        b
    };
    let user = |name: &str, rid: u32, flags: u32| User {
        name: name.into(),
        flags,
        privilege: 1,
        user_id: rid,
        primary_group_id: 513,
        acct_expires: u32::MAX,
        num_logons: 0,
        ..User::default()
    };
    let mut admin = user("Administrator", 500, 0x203);
    admin.privilege = 2;
    let mut lab = user("labtest", 1001, 0x10221);
    lab.privilege = 2;
    lab.last_logon = 1_797_600_000;
    lab.num_logons = 12;
    lab.password_age = 86_400;
    lab.bad_pw_count = 1;
    lab.profile = None;
    let mut plain = user("acctest2", 1002, 0x201);
    plain.bad_pw_count = u32::MAX;
    plain.num_logons = u32::MAX;
    plain.acct_expires = 1_800_000_000;
    let member = |b: Vec<u8>, usage: i32, name: Option<&str>| Member {
        sid: Some(b),
        usage,
        name: name.map(Into::into),
    };
    Facts {
        users: Ok(vec![
            UserFacts {
                user: admin,
                sid: Ok(sid(500)),
            },
            UserFacts {
                user: lab,
                sid: Ok(sid(1001)),
            },
            UserFacts {
                user: plain,
                sid: Ok(sid(1002)),
            },
        ]),
        groups: Ok(vec![
            GroupFacts {
                name: "Administrators".into(),
                comment: Some("Full control".into()),
                sid: Ok((vec![1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0], 4)),
                members: Ok(vec![
                    member(sid(500), 1, Some("LAB\\Administrator")),
                    member(sid(1001), 1, Some("LAB\\labtest")),
                    member(sid(1003), 6, None),
                ]),
            },
            GroupFacts {
                name: "Users".into(),
                comment: None,
                sid: Ok((vec![1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 33, 2, 0, 0], 4)),
                members: Ok(vec![member(sid(1002), 1, Some("LAB\\acctest2"))]),
            },
        ]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OBSERVED: u64 = 1_797_800_000;

    fn codes(r: &AccountsReport) -> Vec<&'static str> {
        r.findings.iter().map(|f| f.code).collect()
    }

    #[test]
    fn sid_text_form() {
        let admins = [1u8, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
        assert_eq!(sid_string(&admins).unwrap(), "S-1-5-32-544");
        assert_eq!(sid_string(&[1, 0, 0, 0, 0, 0, 0, 1]).unwrap(), "S-1-1");
        let big = [1u8, 1, 0x12, 0, 0, 0, 0, 1, 7, 0, 0, 0];
        assert_eq!(sid_string(&big).unwrap(), "S-1-0x120000000001-7");
        assert_eq!(sid_string(&admins[..15]), None, "length");
        let mut wrong = admins;
        wrong[0] = 2;
        assert_eq!(sid_string(&wrong), None, "revision");
        let mut many = vec![1u8, 16, 0, 0, 0, 0, 0, 5];
        many.extend([0u8; 64]);
        assert_eq!(sid_string(&many), None, "more than 15 sub-authorities");
        assert_eq!(sid_string(&[]), None);
    }

    #[test]
    fn flags_and_types() {
        assert_eq!(
            flag_names(0x10223),
            [
                "script",
                "account_disabled",
                "password_not_required",
                "normal_account",
                "dont_expire_password"
            ]
        );
        assert_eq!(
            flag_names(0x4000_0200),
            ["normal_account", "unknown_0x40000000"]
        );
        assert_eq!(account_type(0x201), "normal");
        assert_eq!(account_type(0x1000), "workstation_trust");
        assert_eq!(account_type(0x300), "unknown");
        assert_eq!(sid_type(6), "deleted_account");
        assert_eq!(sid_type(42), "unknown");
    }

    #[test]
    fn accounts_and_groups_of_the_sample() {
        let r = report_with(&sample(), OBSERVED);
        assert_eq!(r.schema, SCHEMA);
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        let a = &r.accounts[0];
        assert_eq!(a.sid.as_deref(), Some("S-1-5-21-111-222-333-500"));
        assert_eq!((a.rid, a.well_known), (500, Some("administrator")));
        assert!(!a.enabled && a.administrator);
        assert_eq!(a.account_type, "normal");
        assert_eq!(a.last_logon_utc, None);
        assert_eq!(a.account_expires_utc, None);
        let lab = &r.accounts[1];
        assert!(lab.enabled && lab.administrator && !lab.locked);
        assert_eq!(lab.privilege, "admin");
        assert_eq!(lab.groups, ["Administrators"]);
        assert_eq!(lab.logon_count, Some(12));
        assert_eq!(lab.bad_password_count, Some(1));
        assert_eq!(
            lab.last_logon_utc.as_deref(),
            Some("2026-12-18T13:20:00.0000000Z")
        );
        assert_eq!(lab.password_age_seconds, 86_400);
        assert_eq!(
            lab.password_last_set_utc.as_deref(),
            Some("2026-12-19T20:53:20.0000000Z")
        );
        assert!(lab.flags.contains(&"dont_expire_password".to_string()));
        let plain = &r.accounts[2];
        assert!(!plain.administrator);
        assert_eq!(plain.groups, ["Users"]);
        assert_eq!((plain.logon_count, plain.bad_password_count), (None, None));
        assert_eq!(
            plain.account_expires_utc.as_deref(),
            Some("2027-01-15T08:00:00.0000000Z")
        );
        let g = &r.groups[0];
        assert!(g.administrators && g.sid_type == "alias");
        let m = g.members.as_ref().unwrap();
        assert_eq!(m[1].local_account.as_deref(), Some("labtest"));
        assert_eq!(m[2].sid_type, "deleted_account");
        assert_eq!(m[2].local_account, None);
        assert!(!r.groups[1].administrators);
        assert_eq!(r.counts["accounts"], 3);
        assert_eq!(r.counts["administrators"], 2);
        assert_eq!(r.counts["disabled"], 1);
        assert_eq!(r.counts["deleted_members"], 1);
        assert_eq!(r.counts["members"], 4);
        assert!(codes(&r).contains(&"acc_member_deleted"));
        assert!(codes(&r).contains(&"acc_metadata_only"));
    }

    /// The report never carries a secret field, whatever the API had.
    #[test]
    fn no_secret_fields() {
        fn keys(v: &serde_json::Value, out: &mut Vec<String>) {
            match v {
                serde_json::Value::Object(m) => {
                    for (k, x) in m {
                        out.push(k.clone());
                        keys(x, out);
                    }
                }
                serde_json::Value::Array(a) => a.iter().for_each(|x| keys(x, out)),
                _ => {}
            }
        }
        let v = serde_json::to_value(report_with(&sample(), OBSERVED)).unwrap();
        let mut all = Vec::new();
        keys(&v, &mut all);
        for k in &all {
            let k = k.to_lowercase();
            assert!(
                ![
                    "password", "parms", "hash", "nt_hash", "lm_hash", "key", "secret"
                ]
                .contains(&k.as_str()),
                "{k}"
            );
            assert!(!k.contains("hash") && !k.contains("secret"), "{k}");
        }
        assert!(all.iter().any(|k| k == "password_age_seconds"));
    }

    /// Administrators are found by SID, not by the (localized) name.
    #[test]
    fn administrators_by_sid_not_by_name() {
        let mut f = sample();
        let groups = f.groups.as_mut().unwrap();
        groups[1].name = "Administrators".into();
        groups[0].sid = Ok((vec![1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 33, 2, 0, 0], 4));
        let r = report_with(&f, OBSERVED);
        assert!(r.groups.iter().all(|g| !g.administrators));
        assert!(r.accounts.iter().all(|a| !a.administrator));
        assert!(codes(&r).contains(&"acc_admin_group_missing"));
        assert_eq!(r.state, "anomalies");
    }

    #[test]
    fn errors_are_reported_not_hidden() {
        let r = report_with(
            &Facts {
                users: Err(5),
                groups: Err(2221),
            },
            OBSERVED,
        );
        assert_eq!(r.state, "anomalies");
        assert!(r.accounts.is_empty() && r.groups.is_empty());
        assert!(codes(&r).contains(&"acc_users_failed"));
        assert!(codes(&r).contains(&"acc_groups_failed"));
        assert!(!codes(&r).contains(&"acc_admin_group_missing"));

        let mut f = sample();
        f.users.as_mut().unwrap()[2].sid = Err(1332);
        f.users.as_mut().unwrap()[1].user.user_id = 1005;
        let g = f.groups.as_mut().unwrap();
        g[1].members = Err(2220);
        g[0].members.as_mut().unwrap()[0].sid = None;
        let r = report_with(&f, OBSERVED);
        for c in [
            "acc_sid_unavailable",
            "acc_sid_rid_mismatch",
            "acc_group_members_failed",
            "acc_member_sid_missing",
        ] {
            assert!(codes(&r).contains(&c), "{c}");
        }
        assert_eq!(r.accounts[2].sid, None);
        assert_eq!(r.groups[1].members_error, Some(2220));
        assert!(r.groups[1].members.is_none());
        assert!(
            !r.accounts[0].administrator,
            "member without SID not matched"
        );
    }

    #[test]
    fn duplicates_and_odd_times() {
        let mut f = sample();
        let users = f.users.as_mut().unwrap();
        let mut copy = users[1].clone();
        copy.user.name = "LABTEST".into();
        users.push(copy);
        users[0].user.password_age = u32::MAX;
        let r = report_with(&f, OBSERVED);
        assert_eq!(
            r.findings
                .iter()
                .filter(|f| f.code == "acc_duplicate")
                .count(),
            2
        );
        assert_eq!(r.accounts[0].password_last_set_utc, None, "age > read time");
    }

    #[test]
    fn password_never_set_has_no_date() {
        let mut f = sample();
        let users = f.users.as_mut().unwrap();
        users[0].user.password_age = 0;
        users[1].user.password_age = 1;
        let r = report_with(&f, OBSERVED);
        assert_eq!(r.accounts[0].password_age_seconds, 0);
        assert_eq!(r.accounts[0].password_last_set_utc, None);
        assert_eq!(
            r.accounts[1].password_last_set_utc,
            Some(unix_utc(OBSERVED - 1))
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn refused_outside_windows() {
        match report() {
            Err(Error::Invalid(m)) => assert!(m.contains("acc_windows_only"), "{m}"),
            other => panic!("{other:?}"),
        }
    }

    /// Runs in Windows only (VM trial): the accounts of the lab machine.
    #[cfg(windows)]
    #[test]
    fn live_accounts_of_this_machine() {
        let r = report().unwrap();
        assert!(r.accounts.iter().any(|a| a.rid == 500 && a.sid.is_some()));
        let admins = r.groups.iter().find(|g| g.administrators).unwrap();
        assert!(admins.members.is_some());
        let me = std::env::var("USERNAME").unwrap();
        let mine = r
            .accounts
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(&me))
            .unwrap();
        assert!(mine.enabled && mine.administrator, "{mine:?}");
        assert!(mine.sid.as_deref().unwrap().starts_with("S-1-5-21-"));
        assert!(!r.findings.iter().any(|f| f.code == "acc_users_failed"));
    }
}
