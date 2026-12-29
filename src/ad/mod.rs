//! Active Directory: one model of the directory, filled from a domain
//! controller (LDAP on this computer) or from a copy of `ntds.dit`.
//! Passwords, password hashes and keys are never asked for.
pub mod ldap;
pub mod tables;

use std::collections::BTreeMap;

/// Attributes read from either source, by their LDAP names.
pub const WANTED: &[&str] = &[
    "accountExpires",
    "adminCount",
    "badPasswordTime",
    "badPwdCount",
    "certificateTemplates",
    "dc",
    "description",
    "displayName",
    "dNSHostName",
    "dSHeuristics",
    "flags",
    "flatName",
    "gPCFileSysPath",
    "gPCWQLFilter",
    "gPLink",
    "gPOptions",
    "groupType",
    "isDeleted",
    "isRecycled",
    "lastKnownParent",
    "lastLogon",
    "lastLogonTimestamp",
    "lockoutDuration",
    "lockOutObservationWindow",
    "lockoutThreshold",
    "lockoutTime",
    "logonCount",
    "maxPwdAge",
    "minPwdAge",
    "minPwdLength",
    "ms-DS-MachineAccountQuota",
    "msDS-AllowedToActOnBehalfOfOtherIdentity",
    "msDS-AllowedToDelegateTo",
    "msDS-Behavior-Version",
    "msDS-LockoutDuration",
    "msDS-LockoutObservationWindow",
    "msDS-LockoutThreshold",
    "msDS-MaximumPasswordAge",
    "msDS-MinimumPasswordAge",
    "msDS-MinimumPasswordLength",
    "msDS-PasswordComplexityEnabled",
    "msDS-PasswordHistoryLength",
    "msDS-PasswordReversibleEncryptionEnabled",
    "msDS-PasswordSettingsPrecedence",
    "msDS-SupportedEncryptionTypes",
    "msPKI-Cert-Template-OID",
    "msPKI-Certificate-Application-Policy",
    "msPKI-Certificate-Name-Flag",
    "msPKI-Enrollment-Flag",
    "msPKI-Private-Key-Flag",
    "msPKI-RA-Signature",
    "msPKI-Template-Schema-Version",
    "msWMI-ID",
    "msWMI-Name",
    "nCName",
    "nETBIOSName",
    "objectClass",
    "objectGUID",
    "objectSid",
    "operatingSystem",
    "operatingSystemVersion",
    "pKIExtendedKeyUsage",
    "primaryGroupID",
    "pwdHistoryLength",
    "pwdLastSet",
    "pwdProperties",
    "sAMAccountName",
    "securityIdentifier",
    "servicePrincipalName",
    "sIDHistory",
    "tombstoneLifetime",
    "trustAttributes",
    "trustDirection",
    "trustPartner",
    "trustType",
    "userAccountControl",
    "userPrincipalName",
    "versionNumber",
    "whenChanged",
    "whenCreated",
];

/// Attributes whose values are links to other objects. Of a key credential
/// only its presence is kept.
pub const LINKS: &[&str] = &[
    "managedBy",
    "member",
    "msDS-EnabledFeature",
    "msDS-KeyCredentialLink",
    "msDS-PSOAppliesTo",
];

/// Classes the tables are made of. Deleted objects are kept whatever their
/// class.
pub const CLASSES: &[&str] = &[
    "crossRef",
    "crossRefContainer",
    "dnsZone",
    "domainDNS",
    "foreignSecurityPrincipal",
    "group",
    "groupPolicyContainer",
    "msDS-PasswordSettings",
    "msWMI-Som",
    "nTDSService",
    "organizationalUnit",
    "pKICertificateTemplate",
    "pKIEnrollmentService",
    "site",
    "trustedDomain",
    "user",
];

/// The container whose permissions Windows copies to every protected account.
/// It has no class of its own, so it is kept by its name.
pub const PROTECTION: &str = "AdminSDHolder";

/// Attributes that hold passwords, hashes or keys. Only the time of their
/// last change is ever shown.
#[cfg(test)]
pub const SECRET: &[&str] = &[
    "currentValue",
    "dBCSPwd",
    "initialAuthIncoming",
    "initialAuthOutgoing",
    "lmPwdHistory",
    "ms-Mcs-AdmPwd",
    "msDS-ManagedPassword",
    "msDS-ManagedPasswordId",
    "msFVE-KeyPackage",
    "msFVE-RecoveryPassword",
    "msLAPS-EncryptedPassword",
    "msLAPS-EncryptedPasswordHistory",
    "msLAPS-Password",
    "ntPwdHistory",
    "pekList",
    "priorValue",
    "supplementalCredentials",
    "trustAuthIncoming",
    "trustAuthOutgoing",
    "unicodePwd",
    "unixUserPassword",
    "userPassword",
];

/// When an attribute was last written, from its replication metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub attribute: String,
    pub version: u32,
    pub time: u64,
    pub usn: i64,
    /// The domain controller where the change was made (invocation ID).
    pub origin: String,
}

/// One value of a linked attribute, also after it was removed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Link {
    pub attribute: String,
    pub target: String,
    pub created: u64,
    /// 0 while the link is in place.
    pub removed: u64,
    pub changed: u64,
    pub version: u32,
}

#[derive(Debug, Clone, Default)]
pub struct Object {
    pub dn: String,
    /// The most general class first, as LDAP gives them.
    pub classes: Vec<String>,
    /// Values in their LDAP form under lower-case names.
    pub attributes: BTreeMap<String, Vec<Vec<u8>>>,
    pub changes: Vec<Change>,
    pub links: Vec<Link>,
}

impl Object {
    pub fn is(&self, class: &str) -> bool {
        self.classes.iter().any(|c| c.eq_ignore_ascii_case(class))
    }

    pub fn class(&self) -> &str {
        self.classes.last().map_or("", String::as_str)
    }

    pub fn values(&self, name: &str) -> &[Vec<u8>] {
        self.attributes
            .get(&name.to_ascii_lowercase())
            .map_or(&[], Vec::as_slice)
    }

    pub fn bytes(&self, name: &str) -> Option<&[u8]> {
        self.values(name).first().map(Vec::as_slice)
    }

    pub fn texts(&self, name: &str) -> Vec<String> {
        self.values(name)
            .iter()
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .collect()
    }

    pub fn text(&self, name: &str) -> Option<String> {
        self.bytes(name)
            .map(|v| String::from_utf8_lossy(v).into_owned())
    }

    pub fn number(&self, name: &str) -> Option<i64> {
        std::str::from_utf8(self.bytes(name)?).ok()?.parse().ok()
    }

    pub fn flag(&self, name: &str) -> bool {
        self.bytes(name) == Some(b"TRUE")
    }

    pub fn sid(&self, name: &str) -> Option<String> {
        crate::local_accounts::sid_string(self.bytes(name)?)
    }

    /// A time attribute (`20261227031033.0Z`) as FILETIME.
    pub fn time(&self, name: &str) -> Option<u64> {
        generalized(self.bytes(name)?)
    }

    pub fn changed(&self, attribute: &str) -> Option<&Change> {
        self.changes
            .iter()
            .find(|c| c.attribute.eq_ignore_ascii_case(attribute))
    }

    /// Current targets of a linked attribute.
    pub fn linked<'a>(&'a self, attribute: &'a str) -> impl Iterator<Item = &'a Link> {
        self.links
            .iter()
            .filter(move |l| l.removed == 0 && l.attribute.eq_ignore_ascii_case(attribute))
    }
}

pub const SECOND: u64 = 10_000_000;

fn days(year: i64, month: i64, day: i64) -> i64 {
    // Days since 1601-01-01 in the proleptic Gregorian calendar.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let of_era = y - era * 400;
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 584_694
}

/// `YYYYMMDDHHMMSS.0Z` as FILETIME.
pub fn generalized(b: &[u8]) -> Option<u64> {
    let digits = b.get(..14)?;
    if !digits.iter().all(u8::is_ascii_digit) || b.last() != Some(&b'Z') {
        return None;
    }
    let n = |from: usize, to: usize| {
        digits[from..to]
            .iter()
            .fold(0i64, |a, d| a * 10 + i64::from(d - b'0'))
    };
    let (month, day) = (n(4, 6), n(6, 8));
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let seconds = days(n(0, 4), month, day) * 86_400 + n(8, 10) * 3600 + n(10, 12) * 60 + n(12, 14);
    u64::try_from(seconds).ok()?.checked_mul(SECOND)
}

/// Text of a name inside a distinguished name, escaped as LDAP does.
pub fn escape(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let last = name.chars().count().saturating_sub(1);
    for (i, c) in name.chars().enumerate() {
        match c {
            '\n' => out.push_str("\\0A"),
            '\r' => out.push_str("\\0D"),
            '\0' => out.push_str("\\00"),
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=' => {
                out.push('\\');
                out.push(c);
            }
            ' ' if i == 0 || i == last => out.push_str("\\ "),
            '#' if i == 0 => out.push_str("\\#"),
            c => out.push(c),
        }
    }
    out
}

/// A GUID in its text form from the 16 bytes Windows stores.
pub fn guid(b: &[u8]) -> Option<String> {
    let b: &[u8; 16] = b.try_into().ok()?;
    Some(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    ))
}

#[cfg(test)]
pub(crate) mod build {
    pub fn sid(parts: &[u32]) -> Vec<u8> {
        let mut out = vec![1, parts.len() as u8, 0, 0, 0, 0, 0, 5];
        out.extend(parts.iter().flat_map(|p| p.to_le_bytes()));
        out
    }

    /// A self-relative security descriptor that allows one SID everything.
    pub fn descriptor(sid: &[u8]) -> Vec<u8> {
        let ace = 8 + sid.len() as u16;
        let mut out = vec![1, 0, 4, 0x80];
        for at in [0u32, 0, 0, 20] {
            out.extend(at.to_le_bytes());
        }
        out.extend([2, 0]);
        out.extend((8 + ace).to_le_bytes());
        out.extend([1, 0, 0, 0, 0, 0]);
        out.extend(ace.to_le_bytes());
        out.extend(0x000f_01ffu32.to_le_bytes());
        out.extend(sid);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_secret_is_ever_asked_for() {
        for s in SECRET {
            assert!(
                !WANTED
                    .iter()
                    .chain(LINKS)
                    .any(|w| w.eq_ignore_ascii_case(s))
            );
        }
    }

    #[test]
    fn times_names_and_guids() {
        assert_eq!(generalized(b"16010101000001.0Z"), Some(SECOND));
        assert_eq!(
            generalized(b"20261227031033.0Z"),
            Some(134_428_146_330_000_000)
        );
        assert_eq!(generalized(b"20261327031033.0Z"), None);
        assert_eq!(generalized(b"2026"), None);
        assert_eq!(escape("Doe, Jane"), "Doe\\, Jane");
        assert_eq!(escape("x\nDEL:1"), "x\\0ADEL:1");
        assert_eq!(escape(" #a "), "\\ #a\\ ");
        assert_eq!(
            guid(&[
                0x33, 0x22, 0x11, 0, 0x55, 0x44, 0x77, 0x66, 8, 9, 10, 11, 12, 13, 14, 15
            ])
            .as_deref(),
            Some("00112233-4455-6677-0809-0a0b0c0d0e0f")
        );
    }
}
