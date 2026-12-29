//! AD-05 to AD-08. Rows of the directory tables, the same for a domain
//! controller and for a copy of `ntds.dit`.
use super::{Link, Object, guid};
use crate::live::reading::time;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

const DISABLED: i64 = 0x2;
const ACCOUNT: &[(i64, &str)] = &[
    (0x2, "Disabled"),
    (0x8, "Home folder required"),
    (0x20, "Password not required"),
    (0x40, "Password cannot be changed"),
    (0x80, "Reversible password storage"),
    (0x800, "Interdomain trust account"),
    (0x1000, "Workstation or server account"),
    (0x2000, "Domain controller account"),
    (0x1_0000, "Password never expires"),
    (0x2_0000, "MNS logon account"),
    (0x4_0000, "Smart card required"),
    (0x8_0000, "Trusted for delegation"),
    (0x10_0000, "Cannot be delegated"),
    (0x20_0000, "DES keys only"),
    (0x40_0000, "No Kerberos pre-authentication"),
    (0x100_0000, "Protocol transition"),
    (0x400_0000, "Read-only domain controller"),
];
const ENCRYPTION: &[(i64, &str)] = &[
    (0x1, "DES-CBC-CRC"),
    (0x2, "DES-CBC-MD5"),
    (0x4, "RC4-HMAC"),
    (0x8, "AES-128"),
    (0x10, "AES-256"),
    (0x20, "AES-256 session keys"),
    (0x1_0000, "FAST"),
    (0x2_0000, "Compound identity"),
    (0x4_0000, "Claims"),
    (0x8_0000, "Resource SID compression disabled"),
];
const TRUST: &[(i64, &str)] = &[
    (0x1, "Non-transitive"),
    (0x2, "Windows 2000 and later only"),
    (0x4, "SID filtering (quarantined)"),
    (0x8, "Forest trust"),
    (0x10, "Selective authentication"),
    (0x20, "Within the forest"),
    (0x40, "Treated as external"),
    (0x80, "Uses RC4"),
    (0x200, "No delegation of tickets"),
    (0x400, "Privileged identity management"),
    (0x800, "Delegation of tickets allowed"),
];
const TEMPLATE_NAME: &[(i64, &str)] = &[
    (0x1, "Subject given in the request"),
    (0x8, "Subject of the old certificate on renewal"),
    (0x1_0000, "Alternative name given in the request"),
    (0x40_0000, "Alternative name: domain DNS name"),
    (0x80_0000, "Alternative name: SPN"),
    (0x100_0000, "Alternative name: directory GUID"),
    (0x200_0000, "Alternative name: UPN"),
    (0x400_0000, "Alternative name: email"),
    (0x800_0000, "Alternative name: DNS name"),
    (0x1000_0000, "Subject: DNS name"),
    (0x2000_0000, "Subject: email"),
    (0x4000_0000, "Subject: common name"),
    (0x8000_0000, "Subject: directory path"),
];
const TEMPLATE_ENROLL: &[(i64, &str)] = &[
    (0x1, "S/MIME capabilities included"),
    (0x2, "Manager approval required"),
    (0x4, "Published to the KRA container"),
    (0x8, "Published to the directory"),
    (
        0x10,
        "No automatic enrollment while a certificate is present",
    ),
    (0x20, "Automatic enrollment"),
    (0x40, "Approved by the previous certificate"),
    (0x100, "User interaction required"),
    (0x400, "Invalid certificates removed"),
    (0x800, "Enrollment on behalf of others"),
    (0x1000, "No revocation information in the certificate"),
    (0x2000, "Same key reused when the token is full"),
    (0x8_0000, "No security extension (SID)"),
];
const TEMPLATE_KEY: &[(i64, &str)] = &[
    (0x1, "Private key archived"),
    (0x10, "Private key exportable"),
    (0x20, "Strong key protection required"),
    (0x40, "Alternate signature algorithm"),
    (0x80, "Same key on renewal required"),
    (0x100, "Legacy provider"),
    (0x2000, "Key attestation required"),
];
const USAGE: &[(&str, &str)] = &[
    ("1.3.6.1.4.1.311.10.12.1", "Any application policy"),
    ("1.3.6.1.4.1.311.10.3.1", "Trust list signing"),
    ("1.3.6.1.4.1.311.10.3.11", "Key recovery"),
    ("1.3.6.1.4.1.311.10.3.4", "Encrypting File System"),
    ("1.3.6.1.4.1.311.10.3.4.1", "File recovery"),
    ("1.3.6.1.4.1.311.20.2.1", "Certificate request agent"),
    ("1.3.6.1.4.1.311.20.2.2", "Smart card logon"),
    (
        "1.3.6.1.4.1.311.21.19",
        "Directory service email replication",
    ),
    ("1.3.6.1.4.1.311.21.5", "Private key archival"),
    ("1.3.6.1.5.2.3.4", "PKINIT client authentication"),
    ("1.3.6.1.5.2.3.5", "KDC authentication"),
    ("1.3.6.1.5.5.7.3.1", "Server authentication"),
    ("1.3.6.1.5.5.7.3.2", "Client authentication"),
    ("1.3.6.1.5.5.7.3.3", "Code signing"),
    ("1.3.6.1.5.5.7.3.4", "Secure email"),
    ("1.3.6.1.5.5.7.3.8", "Time stamping"),
    ("1.3.6.1.5.5.7.3.9", "OCSP signing"),
    ("1.3.6.1.5.5.8.2.2", "IP security IKE intermediate"),
    ("2.5.29.37.0", "Any purpose"),
];
/// Groups that give control over the domain, by the end of their SID.
const PRIVILEGED: &[u32] = &[
    498, 512, 516, 517, 518, 519, 520, 521, 526, 527, 544, 548, 549, 550, 551, 552, 557, 569, 578,
];

/// Version numbers of a policy: (computer, user).
pub fn versions(number: i64) -> (i64, i64) {
    let n = number as u32;
    (i64::from(n & 0xffff), i64::from(n >> 16))
}

/// Policies found in SYSVOL: version number by upper-case `{GUID}`, `None`
/// when a folder has no readable `gpt.ini`.
pub type Sysvol = BTreeMap<String, Option<i64>>;

pub struct Directory<'a> {
    objects: &'a [Object],
    names: HashMap<String, usize>,
    sids: HashMap<String, usize>,
    /// The object of the domain itself.
    domain: Option<usize>,
}

fn bits(value: Option<i64>, table: &[(i64, &str)]) -> Vec<String> {
    let mut rest = i64::from(value.unwrap_or(0) as u32);
    let mut out = Vec::new();
    for (bit, name) in table {
        if rest & bit != 0 {
            rest &= !bit;
            out.push((*name).to_owned());
        }
    }
    if rest != 0 {
        out.push(format!("0x{rest:X}"));
    }
    out
}

fn some(v: Option<String>) -> Value {
    v.filter(|t| !t.is_empty()).map_or(Value::Null, Value::from)
}

/// A FILETIME attribute; 0 and "never" give no time.
fn moment(o: &Object, name: &str) -> Value {
    time(o.number(name).unwrap_or(0).max(0) as u64)
}

fn created(o: &Object) -> Value {
    time(o.time("whenCreated").unwrap_or(0))
}

fn changed(o: &Object) -> Value {
    time(o.time("whenChanged").unwrap_or(0))
}

fn written(o: &Object, attribute: &str) -> Value {
    time(o.changed(attribute).map_or(0, |c| c.time))
}

/// A policy period, stored as a negative number of 100 ns units.
fn period(v: Option<i64>) -> Value {
    match v {
        None => Value::Null,
        Some(i64::MIN) => "Never".into(),
        Some(n) => {
            let s = n.unsigned_abs() / super::SECOND;
            let parts = [
                (s / 86_400, "day"),
                (s % 86_400 / 3600, "hour"),
                (s % 3600 / 60, "minute"),
                (s % 60, "second"),
            ];
            let text: Vec<String> = parts
                .iter()
                .filter(|(n, _)| *n > 0)
                .map(|(n, unit)| format!("{n} {unit}{}", if *n == 1 { "" } else { "s" }))
                .collect();
            if text.is_empty() {
                "0".into()
            } else {
                text.join(" ").into()
            }
        }
    }
}

/// First name of a distinguished name, without its escapes.
pub fn first_name(dn: &str) -> String {
    let part = split(dn).0;
    let text = part.split_once('=').map_or(part, |(_, v)| v);
    let mut out: Vec<u8> = Vec::with_capacity(text.len());
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let hex = |at: usize| b.get(at).and_then(|c| (*c as char).to_digit(16));
        match (b[i], hex(i + 1), hex(i + 2)) {
            (b'\\', Some(high), Some(low)) => {
                out.push((high * 16 + low) as u8);
                i += 3;
            }
            (b'\\', ..) if i + 1 < b.len() => {
                out.push(b[i + 1]);
                i += 2;
            }
            _ => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The first part of a distinguished name and the name of the parent.
fn split(dn: &str) -> (&str, &str) {
    let mut escaped = false;
    for (i, c) in dn.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            ',' => return (&dn[..i], &dn[i + 1..]),
            _ => {}
        }
    }
    (dn, "")
}

/// SIDs a security descriptor allows anything to.
pub fn allowed(sd: &[u8]) -> Option<Vec<String>> {
    let u16_at = |at: usize| Some(u16::from_le_bytes(sd.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at: usize| Some(u32::from_le_bytes(sd.get(at..at + 4)?.try_into().ok()?));
    if *sd.first()? != 1 {
        return None;
    }
    let list = u32_at(16)? as usize;
    if list == 0 {
        return Some(Vec::new());
    }
    let mut at = list.checked_add(8)?;
    let mut out = Vec::new();
    for _ in 0..u16_at(list.checked_add(4)?)? {
        let size = usize::from(u16_at(at.checked_add(2)?)?);
        let ace = sd.get(at..at.checked_add(size)?).filter(|a| a.len() >= 8)?;
        let sid = match ace[0] {
            0 | 9 => 8,
            5 | 11 => {
                let parts = ace.get(8..12)?[0];
                12 + 16 * usize::from(parts & 1) + 16 * usize::from(parts >> 1 & 1)
            }
            _ => 0,
        };
        if sid != 0 {
            let b = ace.get(sid..)?;
            let long = 8 + 4 * usize::from(*b.get(1)?);
            let sid = crate::local_accounts::sid_string(b.get(..long)?)?;
            if !out.contains(&sid) {
                out.push(sid);
            }
        }
        at += size;
    }
    Some(out)
}

fn well_known(sid: &str) -> Option<&'static str> {
    Some(match sid {
        "S-1-1-0" => "Everyone",
        "S-1-5-4" => "INTERACTIVE",
        "S-1-5-7" => "ANONYMOUS LOGON",
        "S-1-5-9" => "ENTERPRISE DOMAIN CONTROLLERS",
        "S-1-5-11" => "Authenticated Users",
        "S-1-5-17" => "IUSR",
        "S-1-5-18" => "SYSTEM",
        "S-1-5-19" => "LOCAL SERVICE",
        "S-1-5-20" => "NETWORK SERVICE",
        _ => return None,
    })
}

fn level(n: i64) -> String {
    match n {
        0 => "Windows 2000".into(),
        1 => "Windows Server 2003 interim".into(),
        2 => "Windows Server 2003".into(),
        3 => "Windows Server 2008".into(),
        4 => "Windows Server 2008 R2".into(),
        5 => "Windows Server 2012".into(),
        6 => "Windows Server 2012 R2".into(),
        7 => "Windows Server 2016".into(),
        10 => "Windows Server 2025".into(),
        n => format!("Level {n}"),
    }
}

/// One link of `gPLink`: name of the policy and its flags, last applied
/// first.
fn policy_links(text: &str) -> Vec<(String, i64)> {
    let mut out: Vec<(String, i64)> = text
        .split('[')
        .filter_map(|part| {
            let part = part.split(']').next()?;
            let (path, flags) = part.rsplit_once(';')?;
            let dn = path.split_once("//").map_or(path, |(_, dn)| dn);
            Some((dn.to_owned(), flags.trim().parse().unwrap_or(0)))
        })
        .collect();
    out.reverse();
    out
}

impl<'a> Directory<'a> {
    pub fn new(objects: &'a [Object]) -> Self {
        let mut names = HashMap::new();
        let mut sids = HashMap::new();
        for (i, o) in objects.iter().enumerate() {
            names.insert(o.dn.to_lowercase(), i);
            if let Some(sid) = o.sid("objectSid")
                && !o.flag("isDeleted")
            {
                sids.entry(sid).or_insert(i);
            }
        }
        let domain = objects.iter().position(|o| {
            o.is("domainDNS") && o.bytes("objectSid").is_some() && !o.flag("isDeleted")
        });
        Self {
            objects,
            names,
            sids,
            domain,
        }
    }

    fn live(&self) -> impl Iterator<Item = &'a Object> {
        self.objects.iter().filter(|o| !o.flag("isDeleted"))
    }

    fn by_name(&self, dn: &str) -> Option<&'a Object> {
        self.names
            .get(&dn.to_lowercase())
            .map(|i| &self.objects[*i])
    }

    fn by_sid(&self, sid: &str) -> Option<&'a Object> {
        self.sids.get(sid).map(|i| &self.objects[*i])
    }

    /// Name people know an object by.
    fn label(&self, o: &Object) -> String {
        if o.is("foreignSecurityPrincipal")
            && let Some(name) = o.sid("objectSid").and_then(|s| well_known(&s))
        {
            return name.into();
        }
        o.text("sAMAccountName")
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| first_name(&o.dn))
    }

    fn label_dn(&self, dn: &str) -> String {
        self.by_name(dn)
            .map_or_else(|| first_name(dn), |o| self.label(o))
    }

    fn label_sid(&self, sid: &str) -> String {
        self.by_sid(sid).map_or_else(
            || well_known(sid).map_or_else(|| sid.to_owned(), Into::into),
            |o| self.label(o),
        )
    }

    /// DNS name of the domain.
    pub fn dns_name(&self) -> Option<String> {
        let dn = &self.objects[self.domain?].dn;
        let parts: Vec<&str> = dn
            .split(',')
            .map(|p| p.split_once('=').map_or(p, |(_, v)| v))
            .collect();
        Some(parts.join("."))
    }

    fn domain_sid(&self) -> Option<String> {
        self.objects[self.domain?].sid("objectSid")
    }

    fn primary(&self, o: &Object) -> Option<&'a Object> {
        let sid = o.sid("objectSid")?;
        let (domain, _) = sid.rsplit_once('-')?;
        self.by_sid(&format!("{domain}-{}", o.number("primaryGroupID")?))
    }

    /// Facts about the domain: name, value, attribute they come from.
    pub fn facts(&self) -> Vec<(&'static str, Value, &'static str)> {
        let mut out = Vec::new();
        let mut add = |name, v: Value, from| {
            if !v.is_null() {
                out.push((name, v, from));
            }
        };
        let Some(domain) = self.domain.map(|i| &self.objects[i]) else {
            return out;
        };
        let reference = self.live().find(|o| {
            o.is("crossRef")
                && o.text("nCName")
                    .is_some_and(|n| n.eq_ignore_ascii_case(&domain.dn))
        });
        let forest = self.live().find(|o| o.is("crossRefContainer"));
        let service = self.live().find(|o| o.is("nTDSService"));
        add("Domain", some(self.dns_name()), "Distinguished name");
        add(
            "NetBIOS name",
            some(reference.and_then(|o| o.text("nETBIOSName"))),
            "nETBIOSName",
        );
        add("Domain SID", some(self.domain_sid()), "objectSid");
        add("Domain created", created(domain), "whenCreated");
        let mode = |o: Option<&Object>| {
            some(o.map(|o| level(o.number("msDS-Behavior-Version").unwrap_or(0))))
        };
        add("Domain level", mode(Some(domain)), "msDS-Behavior-Version");
        add("Forest level", mode(forest), "msDS-Behavior-Version");
        add(
            "Machine account quota",
            domain
                .number("ms-DS-MachineAccountQuota")
                .map_or(Value::Null, |n| n.to_string().into()),
            "ms-DS-MachineAccountQuota",
        );
        if let Some(k) = domain
            .sid("objectSid")
            .and_then(|s| self.by_sid(&format!("{s}-502")))
        {
            add("krbtgt password set", moment(k, "pwdLastSet"), "pwdLastSet");
            add(
                "krbtgt password writes",
                k.changed("unicodePwd")
                    .map_or(Value::Null, |c| c.version.to_string().into()),
                "Replication metadata",
            );
        }
        add(
            "Deleted object lifetime",
            service.map_or(Value::Null, |o| match o.number("tombstoneLifetime") {
                Some(n) => format!("{n} days").into(),
                None => "60 days (default)".into(),
            }),
            "tombstoneLifetime",
        );
        add(
            "Recycle Bin",
            forest.map_or(Value::Null, |o| {
                if o.linked("msDS-EnabledFeature").any(|l| {
                    l.target
                        .to_lowercase()
                        .starts_with("cn=recycle bin feature,")
                }) {
                    "Enabled".into()
                } else {
                    "Not enabled".into()
                }
            }),
            "msDS-EnabledFeature",
        );
        add(
            "Directory heuristics",
            some(service.and_then(|o| o.text("dSHeuristics"))),
            "dSHeuristics",
        );
        for (name, class) in [
            ("Users", "user"),
            ("Computers", "computer"),
            ("Groups", "group"),
            ("Policies", "groupPolicyContainer"),
            ("Trusts", "trustedDomain"),
        ] {
            let n = self
                .live()
                .filter(|o| match class {
                    "user" => o.is(class) && !is_machine(o),
                    "computer" => is_machine(o),
                    _ => o.is(class),
                })
                .count();
            add(name, n.to_string().into(), "Objects read");
        }
        out
    }

    /// Every table but the domain facts, by name.
    pub fn tables(&self, sysvol: Option<&Sysvol>) -> Vec<(&'static str, Vec<Value>)> {
        vec![
            ("ad-users", self.accounts(false)),
            ("ad-computers", self.accounts(true)),
            ("ad-groups", self.groups()),
            ("ad-privileged", self.privileged()),
            ("ad-memberships", self.memberships()),
            ("ad-delegation", self.delegation()),
            ("ad-passwords", self.passwords()),
            ("ad-trusts", self.trusts()),
            ("ad-policies", self.policies(sysvol)),
            ("ad-links", self.links()),
            ("ad-templates", self.templates()),
            ("ad-authorities", self.authorities()),
            ("ad-dns", self.zones()),
            ("ad-changes", self.changes()),
            ("ad-deleted", self.deleted()),
        ]
    }

    fn accounts(&self, machines: bool) -> Vec<Value> {
        self.live()
            .filter(|o| o.is("user") && is_machine(o) == machines)
            .map(|o| self.account(o))
            .collect()
    }

    fn account(&self, o: &Object) -> Value {
        let uac = o.number("userAccountControl");
        let mut options = bits(uac.map(|u| u & !0x210), ACCOUNT);
        // Windows ignores the request when the password never expires.
        if o.number("pwdLastSet") == Some(0) && uac.is_some_and(|u| u & 0x1_0000 == 0) {
            options.push("Password change required at next logon".into());
        }
        let history: Vec<String> = o
            .values("sIDHistory")
            .iter()
            .filter_map(|b| crate::local_accounts::sid_string(b))
            .collect();
        let keys = o.linked("msDS-KeyCredentialLink").count();
        json!({
            "account": self.label(o),
            "name": some(o.text("displayName")),
            "class": o.class(),
            "enabled": uac.map(|u| u & DISABLED == 0),
            "options": options,
            "password_set": moment(o, "pwdLastSet"),
            "password_writes": o.changed("unicodePwd").map(|c| c.version),
            "last_logon": moment(o, "lastLogon"),
            "last_logon_replicated": moment(o, "lastLogonTimestamp"),
            "logons": o.number("logonCount"),
            "expires": moment(o, "accountExpires"),
            "bad_passwords": o.number("badPwdCount"),
            "bad_password": moment(o, "badPasswordTime"),
            "locked": moment(o, "lockoutTime"),
            "admin_count": o.number("adminCount").unwrap_or(0) > 0,
            "primary_group": self.primary(o).map_or_else(
                || o.number("primaryGroupID").map(|n| n.to_string()),
                |g| Some(self.label(g)),
            ),
            "services": o.texts("servicePrincipalName"),
            "encryption": bits(o.number("msDS-SupportedEncryptionTypes"), ENCRYPTION),
            "sid_history": history,
            "key_credentials": keys > 0,
            "upn": some(o.text("userPrincipalName")),
            "description": some(o.text("description")),
            "dns_name": some(o.text("dNSHostName")),
            "system": some(o.text("operatingSystem")),
            "system_version": some(o.text("operatingSystemVersion")),
            "role": machine_role(o),
            "created": created(o),
            "changed": changed(o),
            "sid": o.sid("objectSid"),
            "dn": o.dn,
        })
    }

    fn groups(&self) -> Vec<Value> {
        self.live()
            .filter(|o| o.is("group"))
            .map(|o| {
                let kind = o.number("groupType").unwrap_or(0) as u32;
                let scope = match kind {
                    k if k & 2 != 0 => "Global",
                    k if k & 4 != 0 => "Domain Local",
                    k if k & 8 != 0 => "Universal",
                    _ => "Unknown",
                };
                json!({
                    "group": self.label(o),
                    "scope": scope,
                    "category": if kind & 0x8000_0000 != 0 { "Security" } else { "Distribution" },
                    "built_in": kind & 1 != 0,
                    "members": o.linked("member").count(),
                    "admin_count": o.number("adminCount").unwrap_or(0) > 0,
                    "manager": o.linked("managedBy").next().map(|l| self.label_dn(&l.target)),
                    "description": some(o.text("description")),
                    "created": created(o),
                    "changed": changed(o),
                    "sid": o.sid("objectSid"),
                    "dn": o.dn,
                })
            })
            .collect()
    }

    /// Accounts by the group that is their primary one.
    fn by_primary(&self) -> HashMap<&'a str, Vec<&'a Object>> {
        let mut out: HashMap<&str, Vec<&Object>> = HashMap::new();
        for o in self.live().filter(|o| o.is("user")) {
            if let Some(g) = self.primary(o) {
                out.entry(g.dn.as_str()).or_default().push(o);
            }
        }
        out
    }

    fn privileged(&self) -> Vec<Value> {
        let primary = self.by_primary();
        let own = self.domain_sid();
        let mut out = Vec::new();
        for top in self.live().filter(|o| o.is("group")) {
            let known = o_rid(top).is_some_and(|(domain, rid)| {
                PRIVILEGED.contains(&rid) && (domain == "S-1-5-32" || Some(&domain) == own.as_ref())
            });
            if !known && !self.label(top).eq_ignore_ascii_case("DnsAdmins") {
                continue;
            }
            let mut seen = HashSet::from([top.dn.to_lowercase()]);
            let mut queue = VecDeque::from([(top, self.label(top))]);
            while let Some((group, path)) = queue.pop_front() {
                let linked = group
                    .linked("member")
                    .map(|l| (l.target.as_str(), "Member"));
                let by_id = primary
                    .get(group.dn.as_str())
                    .into_iter()
                    .flatten()
                    .map(|o| (o.dn.as_str(), "Primary group"));
                for (dn, how) in linked.chain(by_id) {
                    if !seen.insert(dn.to_lowercase()) {
                        continue;
                    }
                    let found = self.by_name(dn);
                    if let Some(g) = found.filter(|o| o.is("group")) {
                        queue.push_back((g, format!("{path} > {}", self.label(g))));
                        continue;
                    }
                    let uac = found.and_then(|o| o.number("userAccountControl"));
                    out.push(json!({
                        "group": self.label(top),
                        "account": self.label_dn(dn),
                        "class": found.map(Object::class),
                        "direct": group.dn == top.dn,
                        "path": path,
                        "how": how,
                        "enabled": uac.map(|u| u & DISABLED == 0),
                        "password_set": found.map(|o| moment(o, "pwdLastSet")),
                        "last_logon": found.map(|o| moment(o, "lastLogonTimestamp")),
                        "sid": found.and_then(|o| o.sid("objectSid")),
                        "group_sid": top.sid("objectSid"),
                        "dn": dn,
                    }));
                }
            }
        }
        out
    }

    fn membership(&self, group: &Object, member: &str, link: Option<&Link>) -> Value {
        let found = self.by_name(member);
        json!({
            "group": self.label(group),
            "member": self.label_dn(member),
            "class": found.map(Object::class),
            "state": match link {
                Some(l) if l.removed != 0 => "Removed",
                Some(_) => "Member",
                None => "Primary group",
            },
            "added": time(link.map_or(0, |l| l.created)),
            "removed": time(link.map_or(0, |l| l.removed)),
            "changed": time(link.map_or(0, |l| l.changed)),
            "version": link.map(|l| l.version).filter(|v| *v > 0),
            "group_sid": group.sid("objectSid"),
            "sid": found.and_then(|o| o.sid("objectSid")),
            "group_dn": group.dn,
            "dn": member,
        })
    }

    fn memberships(&self) -> Vec<Value> {
        let primary = self.by_primary();
        let mut out = Vec::new();
        for g in self.live().filter(|o| o.is("group")) {
            for l in g
                .links
                .iter()
                .filter(|l| l.attribute.eq_ignore_ascii_case("member"))
            {
                out.push(self.membership(g, &l.target, Some(l)));
            }
            for o in primary.get(g.dn.as_str()).into_iter().flatten() {
                out.push(self.membership(g, &o.dn, None));
            }
        }
        out
    }

    fn delegation(&self) -> Vec<Value> {
        let mut out = Vec::new();
        // `from` holds the right. For a right given on the resource that is another account.
        let mut add = |from: Option<&Object>, sid: Option<String>, kind, to: &str, note: &str| {
            let name = sid.as_deref().map(|s| self.label_sid(s));
            out.push(json!({
                "account": from.map(|o| self.label(o)).or(name),
                "kind": kind,
                "to": to,
                "note": some(Some(note.into())),
                "enabled": from
                    .and_then(|o| o.number("userAccountControl"))
                    .map(|u| u & DISABLED == 0),
                "class": from.map(Object::class),
                "sid": sid,
                "dn": from.map(|o| &o.dn),
            }));
        };
        for o in self.live().filter(|o| o.is("user")) {
            let uac = o.number("userAccountControl").unwrap_or(0);
            let sid = o.sid("objectSid");
            if uac & 0x8_0000 != 0 {
                let note = if uac & 0x2000 != 0 {
                    "Expected for a domain controller"
                } else {
                    ""
                };
                add(Some(o), sid.clone(), "Unconstrained", "Any service", note);
            }
            let kind = if uac & 0x100_0000 != 0 {
                "Constrained, any protocol"
            } else {
                "Constrained, Kerberos only"
            };
            let services = o.texts("msDS-AllowedToDelegateTo");
            if services.is_empty() && uac & 0x100_0000 != 0 {
                add(Some(o), sid.clone(), kind, "No service listed", "");
            }
            for s in services {
                add(Some(o), sid.clone(), kind, &s, "");
            }
            if let Some(sd) = o.bytes("msDS-AllowedToActOnBehalfOfOtherIdentity") {
                let (me, kind) = (self.label(o), "Resource-based");
                match allowed(sd) {
                    Some(all) => {
                        for who in all {
                            add(self.by_sid(&who), Some(who), kind, &me, "");
                        }
                    }
                    None => add(None, None, kind, &me, "Descriptor not readable"),
                }
            }
        }
        out
    }

    fn passwords(&self) -> Vec<Value> {
        let row =
            |o: &Object, name: String, to: Vec<String>, names: [&str; 9], flags: Option<i64>| {
                let n = |i: usize| o.number(names[i]);
                let on = |i: usize, bit: i64| match flags {
                    Some(f) => f & bit != 0,
                    None => o.flag(names[i]),
                };
                json!({
                    "policy": name,
                    "applies": to,
                    "precedence": n(0),
                    "length": n(1),
                    "history": n(2),
                    "complexity": on(7, 1),
                    "reversible": on(8, 16),
                    "max_age": period(n(3)),
                    "min_age": period(n(4)),
                    "threshold": n(5),
                    "duration": match o.number(names[6]) {
                        Some(0 | i64::MIN) => "Until an administrator unlocks".into(),
                        n => period(n),
                    },
                    "window": period(o.number(if flags.is_some() {
                        "lockOutObservationWindow"
                    } else {
                        "msDS-LockoutObservationWindow"
                    })),
                    "changed": changed(o),
                    "dn": o.dn,
                })
            };
        let mut out = Vec::new();
        if let Some(o) = self.domain.map(|i| &self.objects[i]) {
            out.push(row(
                o,
                "Domain policy".into(),
                vec!["Every account without its own policy".into()],
                [
                    "",
                    "minPwdLength",
                    "pwdHistoryLength",
                    "maxPwdAge",
                    "minPwdAge",
                    "lockoutThreshold",
                    "lockoutDuration",
                    "",
                    "",
                ],
                Some(o.number("pwdProperties").unwrap_or(0)),
            ));
        }
        for o in self.live().filter(|o| o.is("msDS-PasswordSettings")) {
            let to = o
                .linked("msDS-PSOAppliesTo")
                .map(|l| self.label_dn(&l.target))
                .collect();
            out.push(row(
                o,
                first_name(&o.dn),
                to,
                [
                    "msDS-PasswordSettingsPrecedence",
                    "msDS-MinimumPasswordLength",
                    "msDS-PasswordHistoryLength",
                    "msDS-MaximumPasswordAge",
                    "msDS-MinimumPasswordAge",
                    "msDS-LockoutThreshold",
                    "msDS-LockoutDuration",
                    "msDS-PasswordComplexityEnabled",
                    "msDS-PasswordReversibleEncryptionEnabled",
                ],
                None,
            ));
        }
        out
    }

    fn trusts(&self) -> Vec<Value> {
        self.live()
            .filter(|o| o.is("trustedDomain"))
            .map(|o| {
                let direction = match o.number("trustDirection") {
                    Some(0) => "Disabled",
                    Some(1) => "Inbound",
                    Some(2) => "Outbound",
                    Some(3) => "Two-way",
                    _ => "Unknown",
                };
                let kind = match o.number("trustType") {
                    Some(1) => "Windows NT domain".into(),
                    Some(2) => "Active Directory domain".into(),
                    Some(3) => "Kerberos realm (not Windows)".into(),
                    Some(4) => "DCE realm".into(),
                    Some(5) => "Microsoft Entra ID".into(),
                    n => format!("Type {}", n.unwrap_or(0)),
                };
                json!({
                    "partner": some(o.text("trustPartner")),
                    "flat": some(o.text("flatName")),
                    "direction": direction,
                    "kind": kind,
                    "attributes": bits(o.number("trustAttributes"), TRUST),
                    "encryption": bits(o.number("msDS-SupportedEncryptionTypes"), ENCRYPTION),
                    "sid": o.sid("securityIdentifier"),
                    "incoming_key": written(o, "trustAuthIncoming"),
                    "outgoing_key": written(o, "trustAuthOutgoing"),
                    "created": created(o),
                    "changed": changed(o),
                    "dn": o.dn,
                })
            })
            .collect()
    }

    /// Every link of a policy: (place, link flags, order, policy name).
    fn linked(&self) -> Vec<(&'a Object, i64, usize, String)> {
        self.live()
            .filter_map(|o| Some((o, o.text("gPLink")?)))
            .flat_map(|(o, text)| {
                policy_links(&text)
                    .into_iter()
                    .enumerate()
                    .map(move |(i, (dn, flags))| (o, flags, i + 1, dn))
            })
            .collect()
    }

    fn policies(&self, sysvol: Option<&Sysvol>) -> Vec<Value> {
        let mut used: HashMap<String, usize> = HashMap::new();
        for (_, _, _, dn) in self.linked() {
            *used.entry(dn.to_lowercase()).or_default() += 1;
        }
        let filters: HashMap<String, String> = self
            .live()
            .filter(|o| o.is("msWMI-Som"))
            .filter_map(|o| Some((o.text("msWMI-ID")?.to_uppercase(), o.text("msWMI-Name")?)))
            .collect();
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for o in self.live().filter(|o| o.is("groupPolicyContainer")) {
            let id = first_name(&o.dn).to_uppercase();
            let here = o.number("versionNumber").unwrap_or(0);
            let there = sysvol.map(|s| s.get(&id).copied());
            let (state, files) = match there {
                None => ("SYSVOL not available", None),
                Some(None) => ("No folder in SYSVOL", None),
                Some(Some(None)) => ("Version file not readable", None),
                Some(Some(Some(v))) if v as u32 == here as u32 => ("Same version", Some(v)),
                Some(Some(Some(v))) => ("Versions differ", Some(v)),
            };
            let filter = o.text("gPCWQLFilter").map(|f| {
                let id = f.split(';').nth(1).unwrap_or(&f).to_uppercase();
                filters.get(&id).cloned().unwrap_or(id)
            });
            let status = match o.number("flags").unwrap_or(0) & 3 {
                0 => "Enabled",
                1 => "User settings disabled",
                2 => "Computer settings disabled",
                _ => "Disabled",
            };
            out.push(json!({
                "policy": some(o.text("displayName")),
                "status": status,
                "links": used.get(&o.dn.to_lowercase()).copied().unwrap_or(0),
                "computer": versions(here).0,
                "computer_sysvol": files.map(|v| versions(v).0),
                "user": versions(here).1,
                "user_sysvol": files.map(|v| versions(v).1),
                "state": state,
                "filter": some(filter),
                "path": some(o.text("gPCFileSysPath")),
                "created": created(o),
                "changed": changed(o),
                "id": id,
                "dn": o.dn,
            }));
            seen.insert(id);
        }
        for (id, version) in sysvol.into_iter().flatten() {
            if !seen.contains(id) {
                out.push(json!({
                    "state": "No object in the directory",
                    "computer_sysvol": version.map(|v| versions(v).0),
                    "user_sysvol": version.map(|v| versions(v).1),
                    "id": id,
                }));
            }
        }
        out
    }

    fn links(&self) -> Vec<Value> {
        let mut out: Vec<Value> = self
            .linked()
            .into_iter()
            .map(|(o, flags, order, dn)| {
                let policy = self.by_name(&dn);
                json!({
                    "place": self.place(o),
                    "kind": place_kind(o),
                    "order": order,
                    "policy": policy.and_then(|p| p.text("displayName")),
                    "enabled": flags & 1 == 0,
                    "enforced": flags & 2 != 0,
                    "blocked": o.number("gPOptions").unwrap_or(0) & 1 != 0,
                    "state": if policy.is_some() { "Policy found" } else { "Policy missing" },
                    "changed": written(o, "gPLink"),
                    "id": first_name(&dn).to_uppercase(),
                    "dn": o.dn,
                })
            })
            .collect();
        for o in self.live() {
            if o.number("gPOptions").unwrap_or(0) & 1 != 0
                && o.text("gPLink").is_none_or(|t| policy_links(&t).is_empty())
            {
                out.push(json!({
                    "place": self.place(o),
                    "kind": place_kind(o),
                    "blocked": true,
                    "state": "No policy linked",
                    "changed": written(o, "gPOptions"),
                    "id": "",
                    "dn": o.dn,
                }));
            }
        }
        out
    }

    fn place(&self, o: &Object) -> String {
        if o.is("domainDNS") {
            o.dn.split(',')
                .map(|p| p.split_once('=').map_or(p, |(_, v)| v))
                .collect::<Vec<_>>()
                .join(".")
        } else {
            first_name(&o.dn)
        }
    }

    fn templates(&self) -> Vec<Value> {
        let mut by: HashMap<String, Vec<String>> = HashMap::new();
        for a in self.live().filter(|o| o.is("pKIEnrollmentService")) {
            for t in a.texts("certificateTemplates") {
                by.entry(t.to_lowercase())
                    .or_default()
                    .push(first_name(&a.dn));
            }
        }
        let usage = |o: &Object, name: &str| -> Vec<String> {
            o.texts(name)
                .into_iter()
                .map(|id| {
                    USAGE
                        .iter()
                        .find(|(oid, _)| *oid == id)
                        .map_or(id, |(_, n)| (*n).to_owned())
                })
                .collect()
        };
        self.live()
            .filter(|o| o.is("pKICertificateTemplate"))
            .map(|o| {
                let name = first_name(&o.dn);
                json!({
                    "title": some(o.text("displayName")),
                    "authorities": by.get(&name.to_lowercase()).cloned().unwrap_or_default(),
                    "usage": usage(o, "pKIExtendedKeyUsage"),
                    "policies": usage(o, "msPKI-Certificate-Application-Policy"),
                    "subject": bits(o.number("msPKI-Certificate-Name-Flag"), TEMPLATE_NAME),
                    "enrollment": bits(o.number("msPKI-Enrollment-Flag"), TEMPLATE_ENROLL),
                    "key": bits(o.number("msPKI-Private-Key-Flag").map(|f| f & 0xffff), TEMPLATE_KEY),
                    "signatures": o.number("msPKI-RA-Signature"),
                    "version": o.number("msPKI-Template-Schema-Version").unwrap_or(1),
                    "created": created(o),
                    "changed": changed(o),
                    "oid": some(o.text("msPKI-Cert-Template-OID")),
                    "name": name,
                    "dn": o.dn,
                })
            })
            .collect()
    }

    fn authorities(&self) -> Vec<Value> {
        self.live()
            .filter(|o| o.is("pKIEnrollmentService"))
            .map(|o| {
                json!({
                    "authority": first_name(&o.dn),
                    "host": some(o.text("dNSHostName")),
                    "templates": o.texts("certificateTemplates"),
                    "created": created(o),
                    "changed": changed(o),
                    "dn": o.dn,
                })
            })
            .collect()
    }

    fn zones(&self) -> Vec<Value> {
        self.objects
            .iter()
            .filter(|o| o.is("dnsZone"))
            .map(|o| {
                let name = first_name(&o.dn);
                let deleted = o.flag("isDeleted");
                let parent = split(split(&o.dn).1).1;
                let partition = if deleted {
                    "Deleted objects".into()
                } else if parent.to_lowercase().starts_with("cn=system,") {
                    "Domain".into()
                } else {
                    first_name(parent)
                };
                json!({
                    "zone": name.split('\n').next(),
                    "partition": partition,
                    "deleted": deleted,
                    "created": created(o),
                    "changed": changed(o),
                    "dn": o.dn,
                })
            })
            .collect()
    }

    fn changes(&self) -> Vec<Value> {
        let mut all: Vec<(&Object, &super::Change)> = self
            .objects
            .iter()
            .flat_map(|o| o.changes.iter().map(move |c| (o, c)))
            .collect();
        // Windows dates the deletion of "Deleted Objects" in the year 9999.
        const FAR: u64 = 2_334_000_000_000_000_000;
        let key = |c: &super::Change| (c.time < FAR, c.time, c.usn);
        all.sort_by_key(|(_, c)| std::cmp::Reverse(key(c)));
        all.into_iter()
            .take(crate::live::reading::MAX_ROWS + 1)
            .map(|(o, c)| {
                json!({
                    "time": time(c.time),
                    "object": self.label(o).split('\n').next(),
                    "class": o.class(),
                    "attribute": c.attribute,
                    "version": c.version,
                    "usn": c.usn,
                    "origin": c.origin,
                    "dn": o.dn,
                })
            })
            .collect()
    }

    fn deleted(&self) -> Vec<Value> {
        self.objects
            .iter()
            .filter(|o| {
                o.flag("isDeleted") && !o.dn.to_lowercase().starts_with("cn=deleted objects,")
            })
            .map(|o| {
                json!({
                    "name": first_name(&o.dn).split('\n').next(),
                    "class": o.class(),
                    "account": some(o.text("sAMAccountName")),
                    "deleted": written(o, "isDeleted"),
                    "recycled": o.flag("isRecycled"),
                    "parent": some(o.text("lastKnownParent")),
                    "created": created(o),
                    "changed": changed(o),
                    "sid": o.sid("objectSid"),
                    "guid": o.bytes("objectGUID").and_then(guid),
                    "dn": o.dn,
                })
            })
            .collect()
    }
}

/// Service accounts managed by the domain are computers by class only.
fn is_machine(o: &Object) -> bool {
    o.is("computer")
        && ![
            "msDS-ManagedServiceAccount",
            "msDS-GroupManagedServiceAccount",
            "msDS-DelegatedManagedServiceAccount",
        ]
        .iter()
        .any(|c| o.is(c))
}

fn machine_role(o: &Object) -> Option<&'static str> {
    let uac = o.number("userAccountControl")?;
    is_machine(o).then_some(match uac {
        u if u & 0x2000 != 0 => "Domain controller",
        u if u & 0x400_0000 != 0 => "Read-only domain controller",
        _ => "Member",
    })
}

fn o_rid(o: &Object) -> Option<(String, u32)> {
    let sid = o.sid("objectSid")?;
    let (domain, rid) = sid.rsplit_once('-')?;
    Some((domain.to_owned(), rid.parse().ok()?))
}

fn place_kind(o: &Object) -> &'static str {
    if o.is("domainDNS") {
        "Domain"
    } else if o.is("site") {
        "Site"
    } else {
        "Organizational unit"
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Change, SECOND, build};
    use super::*;

    fn sid(last: u32) -> Vec<u8> {
        build::sid(&[21, 1, 2, 3, last])
    }

    fn object(dn: &str, classes: &[&str], all: &[(&str, &str)]) -> Object {
        let mut o = Object {
            dn: format!("{dn}DC=lab,DC=test"),
            classes: classes.iter().map(|c| c.to_string()).collect(),
            ..Object::default()
        };
        for (name, value) in all {
            let all = o.attributes.entry(name.to_lowercase()).or_default();
            all.push(value.as_bytes().to_vec());
        }
        o
    }

    fn with_sid(mut o: Object, last: u32) -> Object {
        o.attributes.insert("objectsid".into(), vec![sid(last)]);
        o
    }

    fn link(o: &mut Object, attribute: &str, target: &str, removed: u64) {
        o.links.push(Link {
            attribute: attribute.into(),
            target: format!("{target}DC=lab,DC=test"),
            created: 5 * SECOND,
            removed,
            changed: 6 * SECOND,
            version: 1,
        });
    }

    fn domain() -> Object {
        let mut o = object(
            "",
            &["top", "domain", "domainDNS"],
            &[
                ("minPwdLength", "12"),
                ("maxPwdAge", "-77760000000000"),
                ("minPwdAge", "-864000000000"),
                ("lockoutThreshold", "3"),
                ("lockoutDuration", "-9223372036854775808"),
                ("lockOutObservationWindow", "-18000000000"),
                ("pwdProperties", "17"),
                (
                    "gPLink",
                    "[LDAP://cn={A},cn=policies,cn=system,DC=lab,DC=test;0]\
                     [LDAP://cn={B},cn=policies,cn=system,DC=lab,DC=test;3]\
                     [LDAP://cn={GONE},cn=policies,cn=system,DC=lab,DC=test;0]",
                ),
            ],
        );
        o.attributes
            .insert("objectsid".into(), vec![build::sid(&[21, 1, 2, 3])]);
        o
    }

    const USER: &[&str] = &["top", "person", "organizationalPerson", "user"];

    fn account(dn: &str, name: &str, rid: u32, uac: &str, primary: &str) -> Object {
        let all = [
            ("sAMAccountName", name),
            ("userAccountControl", uac),
            ("primaryGroupID", primary),
        ];
        with_sid(object(dn, USER, &all), rid)
    }

    fn group(dn: &str, name: &str, rid: u32) -> Object {
        let all = [("sAMAccountName", name), ("groupType", "-2147483646")];
        with_sid(object(dn, &["top", "group"], &all), rid)
    }

    fn table(objects: &[Object], sysvol: Option<&Sysvol>, id: &str) -> Vec<Value> {
        let all = Directory::new(objects).tables(sysvol);
        all.into_iter().find(|(i, _)| *i == id).unwrap().1
    }

    #[test]
    fn nested_and_primary_members_of_privileged_groups_are_found_once() {
        let mut admins = group("CN=Domain Admins,", "Domain Admins", 512);
        link(&mut admins, "member", "CN=Inner,", 0);
        link(&mut admins, "member", "CN=Old,", 9 * SECOND);
        let mut inner = group("CN=Inner,", "Inner", 1200);
        link(&mut inner, "member", "CN=Doe\\, Jane,", 0);
        // A circle must not run forever.
        link(&mut inner, "member", "CN=Domain Admins,", 0);
        let all = [
            domain(),
            admins,
            inner,
            account("CN=Doe\\, Jane,", "jane", 1101, "512", "513"),
            account("CN=Hidden,", "hidden", 1102, "514", "512"),
            account("CN=Old,", "old", 1103, "512", "513"),
        ];
        let rows = table(&all, None, "ad-privileged");
        let seen: Vec<_> = rows
            .iter()
            .map(|r| (r["account"].as_str().unwrap(), r["path"].as_str().unwrap()))
            .collect();
        assert_eq!(
            seen,
            [
                ("hidden", "Domain Admins"),
                ("jane", "Domain Admins > Inner")
            ]
        );
        assert_eq!(
            (&rows[0]["how"], &rows[0]["enabled"]),
            (&json!("Primary group"), &json!(false))
        );
        assert_eq!(
            (&rows[1]["direct"], &rows[1]["enabled"]),
            (&json!(false), &json!(true))
        );
        let rows = table(&all, None, "ad-memberships");
        let old = rows.iter().find(|r| r["member"] == "old").unwrap();
        assert_eq!(old["state"], "Removed");
        assert!(old["removed"].is_string());
    }

    #[test]
    fn password_rules_are_shown_as_people_read_them() {
        let rows = table(&[domain()], None, "ad-passwords");
        assert_eq!(rows.len(), 1);
        let p = &rows[0];
        assert_eq!((&p["length"], &p["threshold"]), (&json!(12), &json!(3)));
        assert_eq!(
            (&p["max_age"], &p["min_age"]),
            (&json!("90 days"), &json!("1 day"))
        );
        assert_eq!(p["window"], "30 minutes");
        assert_eq!(p["duration"], "Until an administrator unlocks");
        assert_eq!(
            (&p["complexity"], &p["reversible"]),
            (&json!(true), &json!(true))
        );
    }

    #[test]
    fn a_password_that_never_expires_need_not_be_changed() {
        let mut must = account("CN=A,", "a", 1101, "512", "513");
        let mut never = account("CN=B,", "b", 1102, "66048", "513");
        for o in [&mut must, &mut never] {
            o.attributes
                .insert("pwdlastset".into(), vec![b"0".to_vec()]);
        }
        let rows = table(&[domain(), must, never], None, "ad-users");
        let options = |i: usize| rows[i]["options"].to_string();
        assert!(options(0).contains("next logon"));
        assert!(!options(1).contains("next logon"));
        assert!(options(1).contains("never expires"));
    }

    #[test]
    fn policies_are_compared_with_sysvol() {
        let policy = |id: &str, name: &str, version: &str| {
            let all = [("displayName", name), ("versionNumber", version)];
            object(
                &format!("CN={{{id}}},CN=Policies,CN=System,"),
                &["top", "container", "groupPolicyContainer"],
                &all,
            )
        };
        let all = [
            domain(),
            policy("A", "Same", "131075"),
            policy("B", "Other", "1"),
            policy("C", "No folder", "0"),
            policy("D", "Damaged", "0"),
        ];
        let sysvol = Sysvol::from([
            ("{A}".into(), Some(131_075)),
            ("{B}".into(), Some(9)),
            ("{D}".into(), None),
            ("{E}".into(), Some(65_536)),
        ]);
        let rows = table(&all, Some(&sysvol), "ad-policies");
        let states: Vec<_> = rows.iter().map(|r| r["state"].as_str().unwrap()).collect();
        assert_eq!(
            states,
            [
                "Same version",
                "Versions differ",
                "No folder in SYSVOL",
                "Version file not readable",
                "No object in the directory",
            ]
        );
        assert_eq!(
            (&rows[0]["user"], &rows[0]["computer"]),
            (&json!(2), &json!(3))
        );
        assert_eq!(
            (&rows[1]["computer"], &rows[1]["computer_sysvol"]),
            (&json!(1), &json!(9))
        );
        assert_eq!(
            (&rows[0]["links"], &rows[2]["links"]),
            (&json!(1), &json!(0))
        );
        let rows = table(&all, None, "ad-policies");
        assert!(rows.iter().all(|r| r["state"] == "SYSVOL not available"));

        let rows = table(&all, None, "ad-links");
        let seen: Vec<_> = rows
            .iter()
            .map(|r| (r["id"].as_str().unwrap(), r["order"].as_u64().unwrap()))
            .collect();
        assert_eq!(seen, [("{GONE}", 1), ("{B}", 2), ("{A}", 3)]);
        assert_eq!(rows[0]["state"], "Policy missing");
        assert_eq!(
            (&rows[1]["enabled"], &rows[1]["enforced"]),
            (&json!(false), &json!(true))
        );
    }

    #[test]
    fn trusts_show_when_keys_changed_but_never_the_keys() {
        let mut o = object(
            "CN=partner.test,CN=System,",
            &["top", "leaf", "trustedDomain"],
            &[
                ("trustPartner", "partner.test"),
                ("trustDirection", "2"),
                ("trustType", "2"),
                ("trustAttributes", "4"),
                ("trustAuthOutgoing", "LabPlantedKey"),
            ],
        );
        o.changes.push(Change {
            attribute: "trustAuthOutgoing".into(),
            version: 1,
            time: 134_428_146_330_000_000,
            usn: 7,
            origin: String::new(),
        });
        let rows = table(&[domain(), o], None, "ad-trusts");
        assert_eq!(rows[0]["direction"], "Outbound");
        assert_eq!(rows[0]["kind"], "Active Directory domain");
        assert_eq!(
            rows[0]["attributes"],
            json!(["SID filtering (quarantined)"])
        );
        assert!(rows[0]["outgoing_key"].is_string() && rows[0]["incoming_key"].is_null());
        assert!(!rows[0].to_string().contains("LabPlantedKey"));
    }

    #[test]
    fn delegation_lists_every_kind_and_a_damaged_descriptor() {
        let mut web = account("CN=web,", "web", 1101, "16777728", "513");
        web.attributes.insert(
            "msds-allowedtodelegateto".into(),
            vec![b"cifs/srv".to_vec()],
        );
        let mut target = account("CN=T,", "T$", 1102, "528384", "515");
        let name = "msds-allowedtoactonbehalfofotheridentity";
        target
            .attributes
            .insert(name.into(), vec![build::descriptor(&sid(1101))]);
        let mut damaged = account("CN=D,", "D$", 1103, "4096", "515");
        let mut cut = build::descriptor(&sid(1101));
        cut.truncate(30);
        damaged.attributes.insert(name.into(), vec![cut]);
        let rows = table(&[domain(), web, target, damaged], None, "ad-delegation");
        let seen: Vec<_> = rows
            .iter()
            .map(|r| {
                let t = |n: &str| r[n].as_str().unwrap_or_default().to_owned();
                (t("account"), t("kind"), t("to"), t("note"))
            })
            .collect();
        let row = |a: &str, k: &str, t: &str, n: &str| {
            (a.to_owned(), k.to_owned(), t.to_owned(), n.to_owned())
        };
        assert_eq!(
            seen,
            [
                row("web", "Constrained, any protocol", "cifs/srv", ""),
                row("T$", "Unconstrained", "Any service", ""),
                row("web", "Resource-based", "T$", ""),
                row("", "Resource-based", "D$", "Descriptor not readable"),
            ]
        );
        let given = &rows[2];
        assert_eq!(given["dn"], rows[0]["dn"]);
        assert_eq!(
            (&given["enabled"], &rows[3]["enabled"]),
            (&json!(true), &Value::Null)
        );
    }

    #[test]
    fn changes_start_with_the_newest_and_end_with_the_far_future() {
        let mut o = account("CN=A,", "a", 1101, "512", "513");
        for (n, time) in [("first", 1), ("far", 265_040_000_000), ("last", 2)] {
            o.changes.push(Change {
                attribute: n.into(),
                version: 1,
                time: time * SECOND,
                usn: 1,
                origin: String::new(),
            });
        }
        let rows = table(&[domain(), o], None, "ad-changes");
        let names: Vec<_> = rows
            .iter()
            .map(|r| r["attribute"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["last", "first", "far"]);
    }

    #[test]
    fn names_and_descriptors() {
        assert_eq!(
            first_name("CN=Doe\\, Jane\\0ADEL:1,DC=x"),
            "Doe, Jane\nDEL:1"
        );
        assert_eq!(first_name("CN=\\"), "\\");
        assert_eq!(split("CN=a\\,b,OU=c,DC=x"), ("CN=a\\,b", "OU=c,DC=x"));
        let sd = build::descriptor(&sid(7));
        assert_eq!(allowed(&sd), Some(vec!["S-1-5-21-1-2-3-7".into()]));
        for n in 0..sd.len() {
            assert!(allowed(&sd[..n]).is_none_or(|a| a.is_empty()), "{n}");
        }
        assert!(policy_links("[;][x][LDAP://]").iter().all(|(_, f)| *f == 0));
    }
}
