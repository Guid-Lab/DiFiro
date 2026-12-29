//! AD-04. What the Security log of a domain controller tells about sign-ins,
//! accounts, groups and the directory, and which of it the audit policy leaves
//! out. Reads this computer or a saved copy of the log.
use super::domain::{encryption, role_name};
use super::logs::{channel_error, channels, xml};
use super::page::{Tab, tab};
use super::reading::{MAX_ROWS, Reading, failed, windows};
use super::win::events::each_document;
use super::win::{audit, logons};
use crate::Result;
use crate::evtx::accounts::PROVIDER;
use crate::evtx::{
    Keep,
    binxml::{self, Element},
    report::decode_record,
    scan_with,
    system::SystemFields,
};
use crate::grid::spec::{self, Field, Spec};
use crate::pshist::redact::{self, RedactSet};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

const SIGN_INS: &str = "dc-authentication";
const ACCOUNTS: &str = "dc-accounts";
const GROUPS: &str = "dc-groups";
const CHANGES: &str = "dc-changes";
const ACCESS: &str = "dc-access";
const POLICY: &str = "dc-audit";
const FROM_LOG: [&str; 5] = [SIGN_INS, ACCOUNTS, GROUPS, CHANGES, ACCESS];
const LOG_PROVIDER: &str = "Microsoft-Windows-Eventlog";
const AUDIT_FAILURE: u64 = 1 << 52;
const LONGEST: usize = 1000;

const fn table(
    id: &'static str,
    title: &'static str,
    rows: &'static str,
    fields: &'static [Field],
) -> Tab {
    tab(Spec {
        id,
        title,
        rows,
        key: &["/computer", "/record"],
        fields,
        sort: Some("-Time"),
    })
}

pub const EVENTS: &[Tab] = &[
    table(
        SIGN_INS,
        "Authentication",
        "/tables/dc-authentication",
        &[
            spec::utc("Time", "/time"),
            spec::number("Event ID", 72, "/event_id"),
            spec::text("Action", 230, "/action"),
            spec::text("Result", 80, "/result"),
            spec::text("Account", 190, "/account"),
            spec::text("Domain", 130, "/domain"),
            spec::text("Service", 200, "/service"),
            spec::text("Encryption", 120, "/encryption"),
            spec::text("Address", 160, "/address"),
            spec::number("Port", 65, "/port"),
            spec::text("Workstation", 140, "/workstation"),
            spec::text("Reason", 280, "/reason"),
            spec::text("Status", 100, "/status"),
            spec::text("Pre-authentication", 180, "/pre_authentication"),
            spec::text("Certificate Issuer", 200, "/issuer"),
            spec::text("Certificate Thumbprint", 260, "/thumbprint").hidden(),
            spec::text("Ticket Options", 110, "/options").hidden(),
            spec::text("Passed Through", 200, "/transited").hidden(),
            spec::text("Account SID", 340, "/sid"),
            spec::text("Service SID", 340, "/service_sid").hidden(),
            spec::number("Record ID", 90, "/record"),
            spec::text("Computer", 200, "/computer"),
        ],
    ),
    table(
        ACCOUNTS,
        "Account Changes",
        "/tables/dc-accounts",
        &[
            spec::utc("Time", "/time"),
            spec::number("Event ID", 72, "/event_id"),
            spec::text("Action", 250, "/action"),
            spec::text("Result", 80, "/result"),
            spec::text("Account", 200, "/account"),
            spec::text("Changed By", 200, "/by"),
            spec::list("Details", 420, "/details"),
            spec::list("Flags Set", 240, "/flags_set"),
            spec::list("Flags Cleared", 240, "/flags_cleared"),
            spec::text("Account SID", 340, "/sid"),
            spec::text("Changed By SID", 340, "/by_sid").hidden(),
            spec::text("Logon ID", 100, "/logon"),
            spec::number("Record ID", 90, "/record"),
            spec::text("Computer", 200, "/computer"),
        ],
    ),
    table(
        GROUPS,
        "Group Changes",
        "/tables/dc-groups",
        &[
            spec::utc("Time", "/time"),
            spec::number("Event ID", 72, "/event_id"),
            spec::text("Action", 150, "/action"),
            spec::text("Result", 80, "/result").hidden(),
            spec::text("Group", 230, "/group"),
            spec::text("Kind", 170, "/kind"),
            spec::text("Member", 380, "/member"),
            spec::text("Changed By", 200, "/by"),
            spec::list("Details", 260, "/details"),
            spec::text("Member SID", 340, "/member_sid"),
            spec::text("Group SID", 340, "/sid"),
            spec::text("Changed By SID", 340, "/by_sid").hidden(),
            spec::text("Logon ID", 100, "/logon"),
            spec::number("Record ID", 90, "/record"),
            spec::text("Computer", 200, "/computer"),
        ],
    ),
    table(
        CHANGES,
        "Directory Changes",
        "/tables/dc-changes",
        &[
            spec::utc("Time", "/time"),
            spec::number("Event ID", 72, "/event_id"),
            spec::text("Action", 210, "/action"),
            spec::text("Result", 80, "/result").hidden(),
            spec::text("Object", 420, "/object"),
            spec::text("Class", 150, "/class"),
            spec::text("Attribute", 200, "/attribute"),
            spec::text("Value", 320, "/value"),
            spec::text("New Location", 360, "/moved_to"),
            spec::text("Changed By", 200, "/by"),
            spec::list("Details", 360, "/details"),
            spec::text("Changed By SID", 340, "/by_sid").hidden(),
            spec::text("Logon ID", 100, "/logon"),
            spec::text("Object GUID", 290, "/guid").hidden(),
            spec::text("Operation ID", 290, "/operation").hidden(),
            spec::number("Record ID", 90, "/record"),
            spec::text("Computer", 200, "/computer"),
        ],
    ),
    table(
        ACCESS,
        "Access and Replication",
        "/tables/dc-access",
        &[
            spec::utc("Time", "/time"),
            spec::number("Event ID", 72, "/event_id"),
            spec::text("Action", 230, "/action"),
            spec::text("Result", 80, "/result"),
            spec::text("Account", 200, "/by"),
            spec::list("Rights", 340, "/rights"),
            spec::list("Access", 200, "/access"),
            spec::text("Object Type", 200, "/class"),
            spec::text("Object", 340, "/object"),
            spec::yes("Reads All Changes", 130, "/reads_all"),
            spec::list("Details", 360, "/details"),
            spec::text("Account SID", 340, "/by_sid"),
            spec::text("Logon ID", 100, "/logon"),
            spec::number("Record ID", 90, "/record"),
            spec::text("Computer", 200, "/computer"),
        ],
    ),
    tab(Spec {
        id: POLICY,
        title: "Audit Policy",
        rows: "/tables/dc-audit",
        key: &["/subcategory"],
        fields: &[
            spec::text("Subcategory", 270, "/subcategory"),
            spec::text("Setting", 150, "/setting"),
            spec::text("State", 110, "/state"),
            spec::number("Events Read", 95, "/found"),
            spec::text("What May Be Missing", 460, "/missing"),
            spec::text("Event IDs", 420, "/events"),
        ],
        sort: None,
    }),
];

struct Subcategory {
    name: &'static str,
    /// First part of the GUID, the rest is the same for all of them.
    id: u32,
    failures: bool,
    holds: &'static str,
    events: &'static [u16],
}

const fn subcategory(
    name: &'static str,
    id: u32,
    failures: bool,
    holds: &'static str,
    events: &'static [u16],
) -> Subcategory {
    Subcategory {
        name,
        id,
        failures,
        holds,
        events,
    }
}

const SUBCATEGORIES: [Subcategory; 13] = [
    subcategory(
        "Kerberos Authentication Service",
        0x0cce_9242,
        true,
        "ticket requests at sign-in",
        &[4768, 4771, 4772],
    ),
    subcategory(
        "Kerberos Service Ticket Operations",
        0x0cce_9240,
        true,
        "requests for service tickets",
        &[4769, 4770, 4773],
    ),
    subcategory(
        "Credential Validation",
        0x0cce_923f,
        true,
        "NTLM sign-ins",
        &[4776],
    ),
    subcategory(
        "User Account Management",
        0x0cce_9235,
        true,
        "changes of user accounts",
        &[
            4720, 4722, 4723, 4724, 4725, 4726, 4738, 4740, 4765, 4766, 4767, 4780, 4781, 4794,
        ],
    ),
    subcategory(
        "Computer Account Management",
        0x0cce_9236,
        false,
        "changes of computer accounts",
        &[4741, 4742, 4743],
    ),
    subcategory(
        "Other Account Management Events",
        0x0cce_923a,
        false,
        "reads of password hashes by a migration",
        &[4782],
    ),
    subcategory(
        "Security Group Management",
        0x0cce_9237,
        false,
        "changes of security groups",
        &[
            4727, 4728, 4729, 4730, 4731, 4732, 4733, 4734, 4735, 4737, 4754, 4755, 4756, 4757,
            4758, 4764,
        ],
    ),
    subcategory(
        "Distribution Group Management",
        0x0cce_9238,
        false,
        "changes of distribution groups",
        &[
            4744, 4745, 4746, 4747, 4748, 4749, 4750, 4751, 4752, 4753, 4759, 4760, 4761, 4762,
            4763,
        ],
    ),
    subcategory(
        "Directory Service Changes",
        0x0cce_923c,
        false,
        "changes of directory objects",
        &[5136, 5137, 5138, 5139, 5141],
    ),
    subcategory(
        "Directory Service Access",
        0x0cce_923b,
        false,
        "access to directory objects, also requests to replicate secrets",
        &[4662],
    ),
    subcategory(
        "Detailed Directory Service Replication",
        0x0cce_923e,
        false,
        "replication partners added or removed",
        &[4928, 4929, 4930, 4931],
    ),
    subcategory(
        "Authentication Policy Change",
        0x0cce_9230,
        false,
        "changes of trusts, domain and Kerberos policy",
        &[4706, 4707, 4713, 4716, 4739],
    ),
    subcategory(
        "Audit Policy Change",
        0x0cce_922f,
        false,
        "changes of the audit policy",
        &[4719],
    ),
];
const LOG_CLEARED: u16 = 1102;

fn table_of(id: u16) -> Option<&'static str> {
    Some(match id {
        4768..=4773 | 4776 => SIGN_INS,
        4720 | 4722..=4726 | 4738 | 4740..=4743 | 4765..=4767 | 4780..=4782 | 4794 => ACCOUNTS,
        4727..=4735 | 4737 | 4744..=4764 => GROUPS,
        LOG_CLEARED | 4706 | 4707 | 4713 | 4716 | 4719 | 4739 | 5136..=5139 | 5141 => CHANGES,
        4662 | 4928..=4931 => ACCESS,
        _ => return None,
    })
}

fn action(id: u16) -> &'static str {
    match id {
        1102 => "Security log cleared",
        4662 => "Object accessed",
        4706 => "Trust created",
        4707 => "Trust removed",
        4713 => "Kerberos policy changed",
        4716 => "Trust changed",
        4719 => "Audit policy changed",
        4720 => "User account created",
        4722 => "Account enabled",
        4723 => "Password change by the account",
        4724 => "Password reset by another account",
        4725 => "Account disabled",
        4726 => "User account deleted",
        4738 => "User account changed",
        4739 => "Domain policy changed",
        4740 => "Account locked out",
        4741 => "Computer account created",
        4742 => "Computer account changed",
        4743 => "Computer account deleted",
        4765 => "SID history added",
        4766 => "Adding SID history failed",
        4767 => "Account unlocked",
        4768 => "Sign-in ticket requested",
        4769 => "Service ticket requested",
        4770 => "Service ticket renewed",
        4771 => "Pre-authentication failed",
        4772 => "Sign-in ticket request failed",
        4773 => "Service ticket request failed",
        4776 => "NTLM sign-in checked",
        4780 => "Permissions of an admin account reset",
        4781 => "Account renamed",
        4782 => "Password hash of an account read",
        4794 => "Restore mode password set",
        4928 => "Replication source added",
        4929 => "Replication source removed",
        4930 => "Replication source changed",
        4931 => "Replication destination changed",
        4764 => "Kind changed",
        4727 | 4731 | 4744 | 4749 | 4754 | 4759 => "Group created",
        4728 | 4732 | 4746 | 4751 | 4756 | 4761 => "Member added",
        4729 | 4733 | 4747 | 4752 | 4757 | 4762 => "Member removed",
        4730 | 4734 | 4748 | 4753 | 4758 | 4763 => "Group deleted",
        4735 | 4737 | 4745 | 4750 | 4755 | 4760 => "Group changed",
        5136 => "Attribute changed",
        5137 => "Object created",
        5138 => "Object restored",
        5139 => "Object moved",
        5141 => "Object deleted",
        _ => "",
    }
}

fn group_kind(id: u16) -> Option<&'static str> {
    Some(match id {
        4727..=4730 | 4737 => "Global security",
        4731..=4735 => "Domain local security",
        4744..=4748 => "Domain local distribution",
        4749..=4753 => "Global distribution",
        4754..=4758 => "Universal security",
        4759..=4763 => "Universal distribution",
        _ => return None,
    })
}

fn kerberos_reason(status: u32) -> Option<&'static str> {
    Some(match status {
        0x06 => "The account does not exist",
        0x07 => "The service does not exist",
        0x09 => "The account or service has no key",
        0x0c => "Not allowed by policy: time or workstation",
        0x0d => "The ticket options are not allowed",
        0x0e => "The encryption type is not supported",
        0x10 => "No way to sign in with a certificate or smart card",
        0x12 => "The account is disabled, expired, locked or out of its hours",
        0x17 => "The password has expired",
        0x18 => "Wrong password",
        0x19 => "Pre-authentication is required",
        0x1b => "The service allows only user-to-user tickets",
        0x1f => "The integrity check failed",
        0x20 => "The ticket has expired",
        0x22 => "The request is a replay",
        0x25 => "The clocks differ too much",
        0x29 => "The message was modified",
        0x3c => "Generic error",
        0x3e => "The certificate is not trusted",
        _ => return None,
    })
}

fn logon_reason(status: u32) -> Option<&'static str> {
    Some(match status {
        0xc000_0064 => "The account does not exist",
        0xc000_006a => "Wrong password",
        0xc000_006d => "Wrong account name or password",
        0xc000_006e => "Account restriction",
        0xc000_006f => "Outside of the allowed hours",
        0xc000_0070 => "Not allowed from this workstation",
        0xc000_0071 => "The password has expired",
        0xc000_0072 => "The account is disabled",
        0xc000_0193 => "The account has expired",
        0xc000_0224 => "The password must be changed",
        0xc000_0234 => "The account is locked",
        _ => return None,
    })
}

fn pre_authentication(kind: &str) -> String {
    match kind {
        "0" => "None".into(),
        "2" => "Password (timestamp)".into(),
        "15" | "16" | "17" => "Certificate or smart card".into(),
        "138" => "Password, protected (FAST)".into(),
        other => format!("Type {other}"),
    }
}

/// USER_ACCOUNT_* of ntsam.h, which these events hold instead of the
/// userAccountControl of the directory.
const FLAGS: [&str; 19] = [
    "Disabled",
    "Home folder required",
    "Password not required",
    "Temporary duplicate account",
    "Normal account",
    "Cluster logon account",
    "Domain trust account",
    "Workstation or server account",
    "Domain controller account",
    "Password never expires",
    "Locked",
    "Reversible password",
    "Smart card required",
    "Trusted for delegation",
    "Cannot be delegated",
    "DES keys only",
    "Pre-authentication not required",
    "Password expired",
    "Trusted to delegate any protocol",
];

const RIGHTS: &[(&str, &str)] = &[
    (
        "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
        "Replicating Directory Changes",
    ),
    (ALL_CHANGES, "Replicating Directory Changes All"),
    (
        "89e95b76-444d-4c62-991a-0facbeda640c",
        "Replicating Directory Changes In Filtered Set",
    ),
    (
        "1131f6ab-9c07-11d1-f79f-00c04fc2dcd2",
        "Replication Synchronization",
    ),
    (
        "1131f6ac-9c07-11d1-f79f-00c04fc2dcd2",
        "Manage Replication Topology",
    ),
    ("00299570-246d-11d0-a768-00aa006e0529", "Reset Password"),
    ("ab721a53-1e2f-11d0-9819-00aa0040529b", "Change Password"),
];
/// Lets the caller read password hashes through replication.
const ALL_CHANGES: &str = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2";

const CLASSES: &[(&str, &str)] = &[
    ("19195a5b-6da0-11d0-afd3-00c04fd930c9", "domainDNS"),
    ("bf967aba-0de6-11d0-a285-00aa003049e2", "user"),
    ("bf967a86-0de6-11d0-a285-00aa003049e2", "computer"),
    ("bf967a9c-0de6-11d0-a285-00aa003049e2", "group"),
    ("bf967aa5-0de6-11d0-a285-00aa003049e2", "organizationalUnit"),
    (
        "f30e3bc2-9ff0-11d1-b603-0000f80367c1",
        "groupPolicyContainer",
    ),
];

const ACCESS_BITS: [(u32, &str); 13] = [
    (0x1, "Create child"),
    (0x2, "Delete child"),
    (0x4, "List contents"),
    (0x8, "Validated write"),
    (0x10, "Read property"),
    (0x20, "Write property"),
    (0x40, "Delete tree"),
    (0x80, "List object"),
    (0x100, "Extended right"),
    (0x1_0000, "Delete"),
    (0x2_0000, "Read permissions"),
    (0x4_0000, "Change permissions"),
    (0x8_0000, "Change owner"),
];

struct Entry {
    id: u16,
    time: Option<String>,
    record: Option<u64>,
    computer: Option<String>,
    failed: bool,
    data: Vec<(String, String)>,
}

impl Entry {
    /// An event of this category, or nothing for any other one.
    fn read(root: &Element) -> Option<(&'static str, Self)> {
        let (f, _) = SystemFields::read(root)?;
        let id = f.event_id?;
        let table = table_of(id)?;
        let from = if id == LOG_CLEARED {
            LOG_PROVIDER
        } else {
            PROVIDER
        };
        if !f.provider.as_deref()?.eq_ignore_ascii_case(from) {
            return None;
        }
        let keywords = f.keywords.as_deref().and_then(number).unwrap_or(0);
        Some((
            table,
            Self {
                id,
                time: f.time_created,
                record: f.record_id,
                computer: f.computer,
                failed: keywords & AUDIT_FAILURE != 0,
                data: xml::data(root),
            },
        ))
    }

    /// A value that is set. Windows writes a dash or %%1793 for the others.
    fn get(&self, name: &str) -> Option<&str> {
        self.data
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.trim())
            .filter(|v| !matches!(*v, "" | "-" | "%%1793"))
    }

    fn number(&self, name: &str) -> Option<u32> {
        self.get(name)
            .and_then(number)
            .and_then(|n| u32::try_from(n).ok())
    }

    /// `DOMAIN\name` of the account in two values.
    fn who(&self, name: &str, domain: &str) -> Option<String> {
        let name = self.get(name)?;
        Some(match self.get(domain) {
            Some(d) => format!(r"{d}\{name}"),
            None => name.to_owned(),
        })
    }

    /// The other values, for people to read.
    fn details(&self, names: &[&str], set: &RedactSet) -> Vec<String> {
        names
            .iter()
            .filter_map(|n| Some(format!("{n}: {}", shown(n, self.get(n)?, set))))
            .collect()
    }

    fn row(&self, table: &str, set: &RedactSet) -> Value {
        let mut row = match table {
            SIGN_INS => self.sign_in(),
            ACCOUNTS => self.account(set),
            GROUPS => self.group(set),
            ACCESS => self.access(set),
            _ => self.change(set),
        };
        if row["action"].is_null() {
            row["action"] = action(self.id).into();
        }
        if row["result"].is_null() {
            row["result"] = outcome(self.failed).into();
        }
        if table != SIGN_INS {
            row["by"] = self.who("SubjectUserName", "SubjectDomainName").into();
            row["by_sid"] = self.get("SubjectUserSid").into();
            row["logon"] = self.get("SubjectLogonId").into();
        }
        row["time"] = self.time.clone().into();
        row["event_id"] = self.id.into();
        row["record"] = self.record.into();
        row["computer"] = self.computer.clone().into();
        row
    }

    fn sign_in(&self) -> Value {
        let ntlm = self.id == 4776;
        let status = self.number("Status");
        let reason = status.filter(|s| *s != 0).map(|s| {
            let known = if ntlm {
                logon_reason(s)
            } else {
                kerberos_reason(s)
            };
            known.unwrap_or("Another reason, see Status").to_owned()
        });
        let kind = self
            .number("TicketEncryptionType")
            .filter(|k| *k != u32::MAX)
            .map(|k| encryption(k.cast_signed()));
        json!({
            "result": outcome(self.failed || reason.is_some()),
            "account": self.get("TargetUserName"),
            "domain": self.get("TargetDomainName"),
            "service": self.get("ServiceName").or(self.get("PackageName")),
            "encryption": kind,
            "address": self.get("IpAddress").map(address),
            "port": self.number("IpPort").filter(|p| *p != 0),
            "workstation": self.get("Workstation"),
            "reason": reason,
            "status": self.get("Status"),
            "pre_authentication": self.get("PreAuthType").map(pre_authentication),
            "issuer": self.get("CertIssuerName"),
            "thumbprint": self.get("CertThumbprint"),
            "options": self.get("TicketOptions"),
            "transited": self.get("TransmittedServices").or(self.get("TransitedServices")),
            "sid": self.get("TargetSid"),
            "service_sid": self.get("ServiceSid"),
        })
    }

    fn account(&self, set: &RedactSet) -> Value {
        const CHANGED: &[&str] = &[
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
            "SidHistory",
            "DnsHostName",
            "ServicePrincipalNames",
            "SourceUserName",
            "SourceSid",
            "Workstation",
            "Status",
        ];
        let mut details = self.details(CHANGED, set);
        if self.get("UserParameters").is_some() {
            details.push("UserParameters: Present, not shown".into());
        }
        let mut account = self.who("TargetUserName", "TargetDomainName");
        if self.id == 4740 {
            // The event holds the computer of the sign-ins in the domain field.
            account = self.get("TargetUserName").map(str::to_owned);
            details.extend(
                self.get("TargetDomainName")
                    .map(|c| format!("Caller computer: {c}")),
            );
        }
        if self.id == 4781 {
            account = self.who("NewTargetUserName", "TargetDomainName");
            details.extend(
                self.get("OldTargetUserName")
                    .map(|n| format!("Old name: {n}")),
            );
        }
        let new = self.number("NewUacValue");
        let old = self.number("OldUacValue");
        let flags = |on: Option<u32>, off: Option<u32>| {
            let bits = on.unwrap_or(0) & !off.unwrap_or(0);
            named(&FLAGS, bits)
        };
        json!({
            "account": account,
            "details": details,
            "flags_set": flags(new, old),
            "flags_cleared": flags(old, new),
            "sid": self.get("TargetSid"),
        })
    }

    fn group(&self, set: &RedactSet) -> Value {
        json!({
            "group": self.who("TargetUserName", "TargetDomainName"),
            "kind": group_kind(self.id),
            "member": self.get("MemberName"),
            "member_sid": self.get("MemberSid"),
            "sid": self.get("TargetSid"),
            "details": self.details(&["GroupTypeChange", "SamAccountName", "SidHistory"], set),
        })
    }

    fn change(&self, set: &RedactSet) -> Value {
        let attribute = self.get("AttributeLDAPDisplayName");
        let action = match (self.id, self.get("OperationType")) {
            (5136, Some("%%14674")) => "Attribute value added",
            (5136, Some("%%14675")) => "Attribute value removed",
            _ => action(self.id),
        };
        let mut details = self.details(
            &[
                "TdoType",
                "TdoDirection",
                "TdoAttributes",
                "SidFilteringEnabled",
                "KerberosPolicyChange",
                "DomainPolicyChanged",
                "MinPasswordAge",
                "MaxPasswordAge",
                "ForceLogoff",
                "LockoutThreshold",
                "LockoutObservationWindow",
                "LockoutDuration",
                "PasswordProperties",
                "MinPasswordLength",
                "PasswordHistoryLength",
                "MachineAccountQuota",
                "MixedDomainMode",
                "DomainBehaviorVersion",
                "DomainSid",
            ],
            set,
        );
        if self.get("TreeDelete") == Some("%%14678") {
            details.push("Deleted with everything below it".into());
        }
        if self.get("DSType") == Some("%%14677") {
            details.push("Not the domain: AD Lightweight Directory Services".into());
        }
        if self.id == 4719 {
            let guid = self.get("SubcategoryGuid").unwrap_or_default();
            details.push(format!("Subcategory: {}", subcategory_name(guid)));
            let what = self.get("AuditPolicyChanges").unwrap_or_default();
            for (code, text) in [
                ("%%8448", "Success is no longer recorded"),
                ("%%8449", "Success is recorded now"),
                ("%%8450", "Failure is no longer recorded"),
                ("%%8451", "Failure is recorded now"),
            ] {
                if what.contains(code) {
                    details.push(text.into());
                }
            }
        }
        json!({
            "action": action,
            "object": self.get("ObjectDN").or(self.get("OldObjectDN")).or(self.get("DomainName")),
            "class": self.get("ObjectClass"),
            "attribute": attribute,
            "value": self.get("AttributeValue").map(|v| shown(attribute.unwrap_or_default(), v, set)),
            "moved_to": self.get("NewObjectDN"),
            "guid": self.get("ObjectGUID"),
            "operation": self.get("OpCorrelationID"),
            "details": details,
        })
    }

    fn access(&self, set: &RedactSet) -> Value {
        let details = self.details(
            &[
                "DestinationDRA",
                "SourceDRA",
                "SourceAddr",
                "Options",
                "StatusCode",
            ],
            set,
        );
        if self.id != 4662 {
            return json!({"object": self.get("NamingContext"), "details": details});
        }
        let class = self.get("ObjectType").map(bare);
        let mut rights: Vec<String> = Vec::new();
        let mut reads_all = false;
        for part in self.get("Properties").unwrap_or_default().split('{') {
            let Some((id, _)) = part.split_once('}') else {
                continue;
            };
            let id = id.to_ascii_lowercase();
            // The list ends with the class of the object itself.
            if class.as_deref() == Some(id.as_str()) {
                continue;
            }
            reads_all |= id == ALL_CHANGES;
            let name = known(RIGHTS, &id).map_or(id, str::to_owned);
            if !rights.contains(&name) {
                rights.push(name);
            }
        }
        let mask = self.number("AccessMask").unwrap_or(0);
        let access: Vec<&str> = ACCESS_BITS
            .iter()
            .filter(|(bit, _)| mask & bit != 0)
            .map(|(_, name)| *name)
            .collect();
        json!({
            "rights": rights,
            "access": access,
            "class": class.map(|c| known(CLASSES, &c).map_or(c, str::to_owned)),
            "object": self.get("ObjectName").map(|n| if n.starts_with("%{") { bare(n) } else { n.to_owned() }),
            "reads_all": reads_all,
            "details": details,
        })
    }
}

fn outcome(failed: bool) -> &'static str {
    if failed { "Failure" } else { "Success" }
}

fn number(text: &str) -> Option<u64> {
    let text = text.trim();
    match text.strip_prefix("0x").or(text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// An IPv4 address as such, also when Windows wrote it as IPv6.
fn address(text: &str) -> &str {
    text.strip_prefix("::ffff:").unwrap_or(text)
}

/// The GUID of `%{…}` without the signs around it.
fn bare(text: &str) -> String {
    text.trim_matches(['%', '{', '}']).to_ascii_lowercase()
}

fn known(names: &[(&str, &'static str)], id: &str) -> Option<&'static str> {
    names.iter().find(|(g, _)| *g == id).map(|(_, n)| *n)
}

fn named(names: &[&'static str], bits: u32) -> Vec<&'static str> {
    names
        .iter()
        .enumerate()
        .filter(|(i, _)| bits & (1 << i) != 0)
        .map(|(_, n)| *n)
        .collect()
}

fn subcategory_name(guid: &str) -> String {
    let id = bare(guid);
    SUBCATEGORIES
        .iter()
        .find(|s| id.starts_with(&format!("{:08x}-", s.id)))
        .map_or(id, |s| s.name.to_owned())
}

/// Attributes that hold a password, a hash or a key, and not only facts
/// about one.
fn secret(attribute: &str) -> bool {
    let name = attribute.to_ascii_lowercase();
    let facts = [
        "lastset",
        "age",
        "length",
        "count",
        "precedence",
        "interval",
        "properties",
        "expirationtime",
        "enabled",
    ];
    let holds = [
        "pwd",
        "password",
        "credential",
        "secret",
        "trustauth",
        "pek",
        "privatekey",
        "currentvalue",
        "priorvalue",
        "initialauth",
        "keypackage",
        "rootkey",
        "pkcs12",
        "ownerinformation",
        "userparameters",
    ];
    holds.iter().any(|h| name.contains(h)) && !facts.iter().any(|f| name.ends_with(f))
}

fn shown(name: &str, value: &str, set: &RedactSet) -> String {
    if secret(name) || set.hit(value).is_some() {
        return xml::WITHHELD.into();
    }
    match value {
        "%%14672" => return "Binary value".into(),
        "%%1794" => return "Never".into(),
        _ => {}
    }
    let mut out: String = value.chars().take(LONGEST).collect();
    if out.len() < value.len() {
        out.push('…');
    }
    out
}

/// Rows of every table, newest first, and how many events there were.
#[derive(Default)]
struct Found {
    rows: BTreeMap<&'static str, Vec<Value>>,
    counts: HashMap<u16, u64>,
    cut: Vec<&'static str>,
    undecoded: u64,
    failed_names: bool,
}

impl Found {
    fn add(&mut self, root: &Element, set: &RedactSet) -> Option<&'static str> {
        let (table, e) = Entry::read(root)?;
        *self.counts.entry(e.id).or_default() += 1;
        let row = e.row(table, set);
        self.failed_names |= table == SIGN_INS && row["result"] == "Failure";
        let rows = self.rows.entry(table).or_default();
        rows.push(row);
        if rows.len() >= 2 * MAX_ROWS {
            self.trim(table);
        }
        Some(table)
    }

    fn trim(&mut self, table: &'static str) {
        let Some(rows) = self.rows.get_mut(table) else {
            return;
        };
        let key = |r: &Value| (r["time"].as_str().map(str::to_owned), r["record"].as_u64());
        rows.sort_by_cached_key(|r| std::cmp::Reverse(key(r)));
        if rows.len() > MAX_ROWS {
            rows.truncate(MAX_ROWS);
            self.cut(table);
        }
    }

    fn cut(&mut self, table: &'static str) {
        if !self.cut.contains(&table) {
            self.cut.push(table);
        }
    }

    fn join(&mut self, other: Self) {
        for (table, mut rows) in other.rows {
            self.rows.entry(table).or_default().append(&mut rows);
        }
        for (id, n) in other.counts {
            *self.counts.entry(id).or_default() += n;
        }
        for table in other.cut {
            self.cut(table);
        }
        self.undecoded += other.undecoded;
        self.failed_names |= other.failed_names;
    }

    fn show(&mut self, r: &mut Reading) {
        for table in FROM_LOG {
            self.trim(table);
            if self.cut.contains(&table) {
                r.row_limit(
                    table,
                    format!("Only the newest {MAX_ROWS} events are shown."),
                );
            }
            r.table(table, self.rows.remove(table).unwrap_or_default());
        }
        if self.failed_names {
            r.note(
                SIGN_INS,
                "The account name of a failed sign-in can be a password that was typed in the wrong field.",
            );
        }
        r.note(
            CHANGES,
            "Changes of an object are recorded only when its permissions ask for auditing (SACL).",
        );
        r.note(
            ACCESS,
            "Access to an object is recorded only when its permissions ask for auditing (SACL). Domain controllers use Replicating Directory Changes All in their normal work.",
        );
    }
}

/// Settings in the order of `SUBCATEGORIES`, or nothing when they are not known.
fn policy(settings: Option<&[audit::Setting]>, counts: &HashMap<u16, u64>) -> Vec<Value> {
    SUBCATEGORIES
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let found: u64 = s.events.iter().filter_map(|e| counts.get(e)).sum();
            let ids: Vec<String> = s.events.iter().map(u16::to_string).collect();
            let set = settings.and_then(|all| all.get(i));
            let (setting, state, missing) = match set {
                None => ("Unknown", "Unknown", None),
                Some(set) => {
                    let setting = match (set.success, set.failure) {
                        (true, true) => "Success and Failure",
                        (true, false) => "Success",
                        (false, true) => "Failure",
                        (false, false) => "No Auditing",
                    };
                    let what = match (set.success, set.failure || !s.failures) {
                        (true, true) => None,
                        (false, false) => Some(""),
                        (false, true) => Some("Successful "),
                        (true, false) => Some("Failed "),
                    };
                    let state = if what.is_some() {
                        "Possible gap"
                    } else {
                        "Recorded"
                    };
                    (setting, state, what)
                }
            };
            json!({
                "subcategory": s.name,
                "setting": setting,
                "state": state,
                "found": found,
                "missing": missing.map(|w| sentence(w, s.holds)),
                "events": ids.join(", "),
            })
        })
        .collect()
}

fn sentence(start: &str, rest: &str) -> String {
    let mut text = format!("{start}{rest}");
    if let Some(first) = text.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    text
}

/// The GUID of a subcategory in the byte order of the system.
fn guid(id: u32) -> [u8; 16] {
    let mut out = [
        0, 0, 0, 0, 0xae, 0x69, 0xd9, 0x11, 0xbe, 0xd3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30,
    ];
    out[..4].copy_from_slice(&id.to_le_bytes());
    out
}

/// One query for at most 20 events, as Windows 7 takes no longer ones.
fn queries() -> Vec<String> {
    let mut by_table: BTreeMap<&str, Vec<u16>> = BTreeMap::new();
    let all = SUBCATEGORIES.iter().flat_map(|s| s.events).copied();
    for id in all.chain([LOG_CLEARED]) {
        if let Some(t) = table_of(id) {
            by_table.entry(t).or_default().push(id);
        }
    }
    by_table
        .values()
        .flat_map(|ids| ids.chunks(20))
        .map(|ids| {
            let ids: Vec<String> = ids.iter().map(|id| format!("EventID={id}")).collect();
            format!("*[System[({})]]", ids.join(" or "))
        })
        .collect()
}

pub fn events(scope: &str) -> Result<Value> {
    if scope.is_empty() {
        live()
    } else {
        copy(Path::new(scope))
    }
}

fn live() -> Result<Value> {
    let set = redact::load(None)?;
    let mut r = Reading::new("directoryevents");
    if let Some(role) = r.take(
        POLICY,
        "Role of this computer",
        logons::role().map_err(windows),
    ) && !matches!(role.role, 4 | 5)
    {
        r.note(
            SIGN_INS,
            format!(
                "This computer is not a domain controller ({}). Its log holds only its own local events. A saved Security log of a domain controller can be opened here.",
                role_name(role.role)
            ),
        );
    }
    let queries = queries();
    let names: Vec<&str> = queries.iter().map(String::as_str).collect();
    let got = channels(&names, |query| {
        let mut found = Found::default();
        let mut read = 0usize;
        let mut table = None;
        each_document("Security", query, |document| {
            if read >= MAX_ROWS {
                if let Some(t) = table {
                    found.cut(t);
                }
                return false;
            }
            read += 1;
            match xml::parse(&document) {
                Ok(root) => table = found.add(&root, &set).or(table),
                Err(_) => found.undecoded += 1,
            }
            true
        })?;
        Ok(found)
    });
    let mut all = Found::default();
    let mut refused = false;
    for (_, one) in got {
        match one {
            Ok(one) => all.join(one),
            // One refusal of the log is enough for all of its parts.
            Err(_) if refused => {}
            Err(e) => {
                refused = true;
                channel_error(&mut r, &FROM_LOG, "Security", &e);
            }
        }
    }
    if all.undecoded > 0 {
        r.unread(
            SIGN_INS,
            "Security",
            format!("{} events could not be decoded", all.undecoded),
        );
    }
    let ids = SUBCATEGORIES.each_ref().map(|s| guid(s.id));
    let settings = r.take(
        POLICY,
        "Audit policy",
        audit::settings(&ids).map_err(windows),
    );
    r.table(POLICY, policy(settings.as_deref(), &all.counts));
    r.note(
        POLICY,
        "The policy of this moment. It may have been different when an event happened: see Audit policy changed in Directory Changes.",
    );
    all.show(&mut r);
    r.finish()
}

fn copy(path: &Path) -> Result<Value> {
    let set = redact::load(None)?;
    let mut r = Reading::new("directoryevents");
    let shown = path.display().to_string();
    let mut found = Found::default();
    let mut total = 0u64;
    let got = scan_with(path, Keep::None, &mut |c, chunk, records| {
        for record in records {
            total += 1;
            let d = decode_record(c, chunk, record);
            match d.nodes.as_deref().and_then(binxml::root_element) {
                Some(root) => {
                    found.add(root, &set);
                }
                None => found.undecoded += 1,
            }
        }
    });
    match got {
        Err(e) => {
            for t in FROM_LOG {
                r.unread(t, &shown, failed(&e));
            }
        }
        Ok(s) => {
            r.note(
                SIGN_INS,
                format!("{shown}: {total} events, SHA-256 {}", s.sha256),
            );
            let state = s.record_state();
            if state != "ok" {
                let why = if state == "rejected" {
                    "This is not a readable event log"
                } else {
                    "The log has damaged or missing parts, some events may be absent"
                };
                for t in FROM_LOG {
                    r.unread(t, &shown, why);
                }
            }
            if found.undecoded > 0 {
                let why = format!("{} of {total} events could not be decoded", found.undecoded);
                for t in FROM_LOG {
                    r.unread(t, &shown, &why);
                }
            }
        }
    }
    r.table(POLICY, policy(None, &found.counts));
    r.note(
        POLICY,
        "A saved log does not hold the audit policy. Subcategories without events may have been switched off.",
    );
    found.show(&mut r);
    r.finish()
}

#[cfg(test)]
mod tests;
