//! Package declarations only. Both observations are pinned, order is supplied by the caller.
use super::{Error, FOUNDATION, Index, Integration, RESTRICTED, Result, Serialize, UAP, ensure};
use std::fmt::Write;

#[derive(Debug, Serialize, Clone)]
pub(super) struct Capability {
    pub(super) name: &'static str,
    namespace: &'static str,
    offset: u64,
}

impl Capability {
    pub(super) fn new(uri: &[u8], name: &str, offset: u64) -> Option<Self> {
        // Only published names, never arbitrary values from an untrusted file.
        let (namespace, allowed): (_, &[&'static str]) = match uri {
            FOUNDATION => (
                "foundation",
                &[
                    "internetClient",
                    "internetClientServer",
                    "privateNetworkClientServer",
                    "allJoyn",
                    "codeGeneration",
                ],
            ),
            UAP => (
                "uap",
                &[
                    "documentsLibrary",
                    "picturesLibrary",
                    "videosLibrary",
                    "musicLibrary",
                    "enterpriseAuthentication",
                    "sharedUserCertificates",
                    "userAccountInformation",
                    "removableStorage",
                    "appointments",
                    "contacts",
                    "phoneCall",
                    "blockedChatMessages",
                    "objects3D",
                    "voipCall",
                    "chat",
                ],
            ),
            RESTRICTED => ("restricted", &["runFullTrust", "unvirtualizedResources"]),
            _ => return None,
        };
        Some(Self {
            name: allowed.iter().find(|&&n| n == name)?,
            namespace,
            offset,
        })
    }
}

#[derive(Debug, Serialize)]
pub(in crate::mail::unified) struct Comparison {
    baseline: Index,
    added: Vec<Capability>,
    removed: Vec<Capability>,
    chronology_confirmed: bool,
    access_confirmed: bool,
    usage_confirmed: bool,
}

impl Comparison {
    pub(in crate::mail::unified) fn between(base: Index, current: &Index) -> Result<Self> {
        fn extract(i: &Index) -> Option<(&super::Protocol, &super::Metadata)> {
            match &i.declaration {
                Integration::Appx(d) => d.metadata.as_ref().map(|m| (d, m)),
                _ => None,
            }
        }
        let Some(((a, left), (b, right))) = extract(&base).zip(extract(current)) else {
            return Err(Error::Invalid(
                "Two package declarations are required".into(),
            ));
        };
        ensure(
            base.client_profile_sha256 == current.client_profile_sha256
                && left.publisher_sha256 == right.publisher_sha256
                && a.application_id_sha256 == b.application_id_sha256,
            "Different client, profile, publisher or mailto application ID",
        )?;
        let difference = |x: &[Capability], y: &[Capability]| {
            x.iter()
                .filter(|c| {
                    !y.iter()
                        .any(|d| d.name == c.name && d.namespace == c.namespace)
                })
                .cloned()
                .collect()
        };
        Ok(Self {
            added: difference(&right.capabilities, &left.capabilities),
            removed: difference(&left.capabilities, &right.capabilities),
            baseline: base,
            chronology_confirmed: false,
            access_confirmed: false,
            usage_confirmed: false,
        })
    }

    /// Lists unchanged declarations too, so "0 added, 0 removed" never hides what was compared.
    pub(in crate::mail::unified) fn summary(&self, current: &Index) -> String {
        let declared: &[Capability] = match &current.declaration {
            Integration::Appx(d) => d.metadata.as_ref().map_or(&[], |m| &m.capabilities),
            _ => &[],
        };
        let is_added = |c: &&Capability| {
            self.added
                .iter()
                .any(|a| a.name == c.name && a.namespace == c.namespace)
        };
        let unchanged: Vec<_> = declared.iter().filter(|c| !is_added(c)).cloned().collect();
        let mut text = format!(
            "\nBaseline · version {} · copy SHA-256 {} · observation {}\nWhole package declarations · added {} · removed {} · unchanged {}",
            self.baseline.observation.version,
            self.baseline.sha256,
            self.baseline.observation_sha256,
            self.added.len(),
            self.removed.len(),
            unchanged.len()
        );
        for (label, list) in [("+", &self.added), ("-", &self.removed), ("=", &unchanged)] {
            for c in list {
                let _ = write!(
                    text,
                    "\n{label} {} · {} · byte position {}",
                    c.namespace, c.name, c.offset
                );
            }
        }
        text.push_str(
            "\nOrder in time, publisher authenticity, mailbox access and use not determined.",
        );
        text
    }
}
