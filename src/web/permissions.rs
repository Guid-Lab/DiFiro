//! WEB-19. MV3 declarations and Chromium extension_prefs.cc (revision
//! in sources.rs). Only export known API labels and aggregate web scope.
//! Nothing here establishes effective access, execution or chronology.
use super::{
    packages::{Object, Package},
    profile::{Profile, Report},
};
use crate::evtx::Finding;
use serde::{
    Deserialize, Serialize,
    de::{Error, SeqAccess, Visitor},
};
use std::{collections::BTreeSet, fmt};

#[derive(Default, Debug, Clone, Serialize)]
pub struct Hosts {
    pub count: usize,
    pub all_http: bool,
    pub all_https: bool,
    pub all_urls: bool,
}
impl Hosts {
    pub(super) fn all_web(&self) -> bool {
        self.all_http && self.all_https
    }
    fn label(&self) -> &'static str {
        match (self.all_http, self.all_https) {
            (true, true) if self.all_urls => "<all_urls>",
            (true, true) => "all HTTP and HTTPS sites",
            (true, false) => "all HTTP sites",
            (false, true) => "all HTTPS sites",
            _ if self.count == 0 => "no patterns",
            _ => "selected sites",
        }
    }
}

// Limit while reading, before allocation of a whole list. Reject unknown
// syntax rather than mistaking a partial list for a narrow permission set.
trait List: Default {
    fn add(&mut self, value: &str) -> bool;
}
impl List for Hosts {
    fn add(&mut self, value: &str) -> bool {
        self.count += 1;
        if value == "<all_urls>" {
            self.all_urls = true;
            self.all_http = true;
            self.all_https = true;
            return true;
        }
        let Some((scheme, rest)) = value.split_once("://") else {
            return false;
        };
        if !matches!(scheme, "*" | "http" | "https") {
            return false;
        }
        let Some(host) = rest.strip_suffix("/*") else {
            return false;
        };
        if host == "*" {
            self.all_http |= scheme != "https";
            self.all_https |= scheme != "http";
            return true;
        }
        let name = host.strip_prefix("*.").unwrap_or(host);
        name.len() <= 253
            && name.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    }
}
#[derive(Default, Debug, Clone, Serialize)]
pub struct Apis(BTreeSet<String>);
impl List for Apis {
    fn add(&mut self, value: &str) -> bool {
        matches!(
            value,
            "activeTab"
                | "alarms"
                | "bookmarks"
                | "browsingData"
                | "clipboardRead"
                | "clipboardWrite"
                | "contextMenus"
                | "cookies"
                | "debugger"
                | "declarativeNetRequest"
                | "downloads"
                | "history"
                | "management"
                | "nativeMessaging"
                | "notifications"
                | "proxy"
                | "scripting"
                | "sessions"
                | "storage"
                | "tabs"
                | "unlimitedStorage"
                | "webNavigation"
                | "webRequest"
        ) && self.0.insert(value.to_owned())
    }
}
fn list<'de, D: serde::Deserializer<'de>, T: List>(d: D) -> Result<T, D::Error> {
    struct Read<T>(T);
    impl<'de, T: List> Visitor<'de> for Read<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("permission list")
        }
        fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<T, A::Error> {
            let mut n = 0;
            while let Some(value) = seq.next_element::<String>()? {
                n += 1;
                if n > 256 || !self.0.add(&value) {
                    return Err(A::Error::custom("unsupported permissions"));
                }
            }
            Ok(self.0)
        }
    }
    d.deserialize_seq(Read(T::default()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Declaration {
    #[serde(default, deserialize_with = "list")]
    pub permissions: Apis,
    #[serde(default, deserialize_with = "list")]
    pub optional_permissions: Apis,
    #[serde(default, deserialize_with = "list")]
    pub host_permissions: Hosts,
    #[serde(default, deserialize_with = "list")]
    pub optional_host_permissions: Hosts,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Set {
    #[serde(default, deserialize_with = "list")]
    pub api: Apis,
    #[serde(default, deserialize_with = "list")]
    pub explicit_host: Hosts,
    #[serde(default, deserialize_with = "list")]
    pub scriptable_host: Hosts,
}
fn object<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Set>, D::Error> {
    Object::<Set>::deserialize(d).map(|x| Some(x.0))
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Recorded {
    #[serde(default, deserialize_with = "object")]
    pub active_permissions: Option<Set>,
    #[serde(default, deserialize_with = "object")]
    pub granted_permissions: Option<Set>,
    #[serde(default, deserialize_with = "object")]
    pub runtime_granted_permissions: Option<Set>,
    pub withholding_permissions: Option<bool>,
}

pub(super) fn describe(row: &Package, lines: &mut Vec<String>) {
    if row.state != "matched" {
        return;
    }
    if row.manifest_version != Some(3) {
        lines.push("Permission comparison requires an MV3 manifest.".into());
        return;
    }
    if let Some(d) = &row.declaration {
        for (label, api, hosts) in [
            ("Declared", &d.permissions, &d.host_permissions),
            (
                "Optional",
                &d.optional_permissions,
                &d.optional_host_permissions,
            ),
        ] {
            lines.push(format!(
                "{label} · API {:?} · {} ({})",
                api.0,
                hosts.label(),
                hosts.count
            ));
        }
    }
    if let Some(r) = row.entries.first().and_then(|e| e.recorded.as_ref()) {
        for (label, set) in [
            ("Requested in the profile", &r.active_permissions),
            ("Recorded consents", &r.granted_permissions),
            ("Granted at runtime", &r.runtime_granted_permissions),
        ] {
            if let Some(s) = set {
                lines.push(format!(
                    "{label} · API {:?} · hosts {} · scripts {}",
                    s.api.0,
                    s.explicit_host.label(),
                    s.scriptable_host.label()
                ));
            }
        }
        if ![&r.granted_permissions, &r.runtime_granted_permissions]
            .into_iter()
            .flatten()
            .any(|set| {
                !set.api.0.is_empty()
                    || set.explicit_host.count > 0
                    || set.scriptable_host.count > 0
            })
        {
            lines.push("No consent data in the examined fields.".into());
        }
        if let Some(v) = r.withholding_permissions {
            lines.push(format!(
                "Site permissions withheld · {}",
                if v { "yes" } else { "no" }
            ));
        }
    }
    lines.push(
        "MV3 scope without content_scripts rules. Entries do not prove effective access or use."
            .into(),
    );
}

fn comparable(p: &Profile) -> impl Iterator<Item = (&str, &Declaration)> {
    let uncertain = p
        .findings
        .iter()
        .any(|f| f.kind == "anomaly" && f.code.starts_with("package_"));
    p.packages
        .iter()
        .filter(move |r| !uncertain && r.state == "matched")
        .filter_map(|r| Some((r.id.as_str(), r.declaration.as_ref()?)))
}
pub(super) fn compare(report: &mut Report) {
    for pair in report.profiles.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        let prior: std::collections::BTreeMap<_, _> = comparable(a).collect();
        for (id, after) in comparable(b) {
            let Some(before) = prior.get(id) else {
                continue;
            };
            for (field, old, new) in [
                (
                    "host_permissions",
                    &before.host_permissions,
                    &after.host_permissions,
                ),
                (
                    "optional_host_permissions",
                    &before.optional_host_permissions,
                    &after.optional_host_permissions,
                ),
            ] {
                if !old.all_web() && new.all_web() {
                    report.findings.push(Finding::info("all_web_added",format!("{} → {} · {} · {field} · the second declaration additionally covers the full HTTP and HTTPS range. Input order does not confirm chronology or profile identity.",a.id,b.id,id)));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        evtx::sample::dir,
        web::profile::{classify, tests::folder},
    };
    use serde_json::json;
    use std::fs;

    const ID: &str = "aaaabbbbccccddddeeeeffffgggghhhh";

    #[test]
    fn permission_scope_is_not_consent() {
        let root = dir("web19-scope");
        let a = folder(&root, "A");
        let b = folder(&root, "B");
        let wide = folder(&root, &format!("B/Extensions/{ID}/1.0_0"));
        let narrow = folder(&root, &format!("A/Extensions/{ID}/1.0_0"));
        let mut prefs = json!({"extensions":{"settings":{(ID):{
            "manifest":{"version":"1.0"},"path":format!("{ID}/1.0_0"),
            "active_permissions":{"api":["tabs"],"explicit_host":["<all_urls>"]},
            "withholding_permissions":true
        }}}});
        let mut manifest = json!({"name":"LAB-OMIT","manifest_version":3,"version":"1.0",
            "permissions":["tabs"],"optional_permissions":["storage"],
            "host_permissions":["https://*.lab.example/*"]});
        fs::write(narrow.join("manifest.json"), manifest.to_string()).unwrap();
        manifest["host_permissions"] = json!(["*://*/*"]);
        manifest["optional_host_permissions"] = json!(["<all_urls>"]);
        fs::write(wide.join("manifest.json"), manifest.to_string()).unwrap();
        fs::write(b.join("Preferences"), prefs.to_string()).unwrap();
        let entry = &mut prefs["extensions"]["settings"][ID];
        entry["granted_permissions"] =
            json!({"api":["tabs"],"explicit_host":["https://lab.example/*"]});
        entry["runtime_granted_permissions"] =
            json!({"api":["storage"],"scriptable_host":["https://*/*"]});
        fs::write(a.join("Preferences"), prefs.to_string()).unwrap();
        let paths = [a, b];
        let r = classify(&paths).unwrap();
        assert_eq!(r.state, "ok");
        assert_eq!(
            r.findings
                .iter()
                .filter(|f| f.code == "all_web_added")
                .count(),
            2
        );
        let rec = r.profiles[0].packages[0].entries[0]
            .recorded
            .as_ref()
            .unwrap();
        assert!(
            rec.granted_permissions
                .as_ref()
                .unwrap()
                .api
                .0
                .contains("tabs")
        );
        assert!(
            !rec.granted_permissions
                .as_ref()
                .unwrap()
                .explicit_host
                .all_web()
        );
        assert!(
            rec.runtime_granted_permissions
                .as_ref()
                .unwrap()
                .scriptable_host
                .all_https
        );
        let row = &r.profiles[1].packages[0];
        let d = row.declaration.as_ref().unwrap();
        assert!(d.host_permissions.all_web() && d.optional_host_permissions.all_urls);
        assert!(
            d.optional_permissions.0.contains("storage") && !d.permissions.0.contains("storage")
        );
        let rec = row.entries[0].recorded.as_ref().unwrap();
        assert_eq!(rec.withholding_permissions, Some(true));
        assert!(
            rec.active_permissions
                .as_ref()
                .unwrap()
                .explicit_host
                .all_web()
        );
        assert!(rec.granted_permissions.is_none() && rec.runtime_granted_permissions.is_none());
        let page = root.0.join("permissions.html");
        let (sum, _) = r.report(&page, None).unwrap();
        let html = fs::read_to_string(&page).unwrap();
        assert!(
            html.contains("No consent data")
                && !html.contains("LAB-OMIT")
                && !html.contains("lab.example")
        );
        let reversed = classify(&[paths[1].clone(), paths[0].clone()]).unwrap();
        assert!(!reversed.summary().contains("all_web_added"));
        fs::write(paths[1].join("Preferences"), prefs.to_string()).unwrap();
        assert!(classify(&paths).unwrap().report(&page, Some(&sum)).is_err());
        fs::write(paths[1].join("Secure Preferences"), prefs.to_string()).unwrap();
        assert!(
            !classify(&paths)
                .unwrap()
                .summary()
                .contains("all_web_added")
        );
        fs::write(
            narrow.join("manifest.json"),
            r#"{"name":"x","manifest_version":3,"version":"1.0","permissions":null}"#,
        )
        .unwrap();
        let bad = classify(&paths[..1]).unwrap();
        assert_eq!(bad.state, "anomalies");
        assert_eq!(bad.profiles[0].packages[0].state, "matched");
        assert!(bad.summary().contains("permissions_incomplete"));
    }

    #[test]
    fn rejects_ambiguous_or_unrecognised_fields() {
        for data in [
            r#"{"host_permissions":["https://*/*?LAB-OMIT"]}"#,
            r#"{"host_permissions":["*://*.example/*"],"host_permissi\u006fns":[]}"#,
            r#"{"permissions":["tabs","tabs"]}"#,
            r#"{"optional_permissions":["LAB-OMIT"]}"#,
            r#"{"permissions":{}}"#,
            r#"{"optional_host_permissions":["*://**/*"]}"#,
        ] {
            assert!(serde_json::from_str::<Declaration>(data).is_err());
        }
        let too_many = json!({"host_permissions":vec!["<all_urls>";257]});
        assert!(serde_json::from_value::<Declaration>(too_many).is_err());
        for data in [
            r#"{"granted_permissions":[]}"#,
            r#"{"granted_permissions":null}"#,
            r#"{"granted_permissions":{"api":[],"api":["tabs"]}}"#,
            r#"{"runtime_granted_permissions":{"explicit_host":[false]}}"#,
            r#"{"withholding_permissions":"false"}"#,
        ] {
            assert!(serde_json::from_str::<Recorded>(data).is_err());
        }
        let d: Declaration =
            serde_json::from_value(json!({"host_permissions":["http://*/*","https://*/*"]}))
                .unwrap();
        assert!(d.host_permissions.all_web() && !d.host_permissions.all_urls);
    }
}
