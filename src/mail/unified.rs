//! MAIL-11. Bind offline Microsoft 365 and AppX declarations to profile observations.
//! A declaration is neither a registration nor evidence of execution.
mod access;
mod appx;
use super::{VERSION, addons::numeric_version, ensure, hash, storage};
use crate::{Error, Result, digest, web::packages::Object};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    schema: String,
    client: String,
    version: String,
    profile_sha256: String,
    manifest_sha256: String,
    #[serde(
        default,
        deserialize_with = "super::addons::baseline_digest",
        skip_serializing_if = "Option::is_none"
    )]
    baseline_sha256: Option<String>,
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(rename = "manifestVersion")]
    manifest_version: String,
    version: String,
    id: String,
    name: Object<Name>,
    extensions: [Object<Extension>; 1],
    #[serde(default, deserialize_with = "access::authorization")]
    authorization: access::Authorization,
}
#[derive(Deserialize)]
struct Name {
    short: String,
    full: String,
}
#[derive(Deserialize)]
struct Extension {
    requirements: Object<Requirements>,
}
#[derive(Deserialize)]
struct Requirements {
    scopes: [String; 1],
}

#[derive(Debug, Serialize)]
struct Declaration {
    manifest_version: String,
    app_version: String,
    id_sha256: String,
    short_name_sha256: String,
    full_name_sha256: String,
    scope: String,
    access: access::Access,
}

fn scan(bytes: &[u8]) -> Result<Declaration> {
    let Object(m): Object<Manifest> = serde_json::from_slice(bytes)
        .map_err(|_| Error::Invalid("Ambiguous or unsupported Microsoft 365 manifest".into()))?;
    let [Object(extension)] = m.extensions;
    let [scope] = extension.requirements.0.scopes;
    let guid = m.id.len() == 36
        && m.id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
        && m.id != "00000000-0000-0000-0000-000000000000";
    let name = m.name.0;
    let label = |s: &str, limit| {
        !s.trim().is_empty() && s.chars().count() <= limit && !s.chars().any(char::is_control)
    };
    ensure(
        m.manifest_version == "1.19"
            && scope == "mail"
            && guid
            && numeric_version(&m.version, 3)
            && m.version.split('.').count() == 3
            && label(&name.short, 30)
            && label(&name.full, 100),
        "A 1.19 manifest with ID, version, names and a single mail scope is required",
    )?;
    Ok(Declaration {
        manifest_version: m.manifest_version,
        app_version: m.version,
        id_sha256: hash(m.id.to_ascii_lowercase().as_bytes()),
        short_name_sha256: hash(name.short.as_bytes()),
        full_name_sha256: hash(name.full.as_bytes()),
        scope,
        access: m.authorization.inspect()?,
    })
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Integration {
    Outlook(Declaration),
    Appx(appx::Protocol),
    Installer(appx::Bundle),
}

#[derive(Debug, Serialize)]
pub struct Index {
    schema: &'static str,
    version: &'static str,
    pub(super) state: &'static str,
    source: String,
    sha256: String,
    observation_source: String,
    observation_sha256: String,
    observation: Observation,
    client_profile_sha256: String,
    declaration: Integration,
    #[serde(skip_serializing_if = "Option::is_none")]
    comparison: Option<access::Comparison>,
    #[serde(skip_serializing_if = "Option::is_none")]
    package_comparison: Option<Box<appx::Comparison>>,
    installation_confirmed: bool,
    profile_binding_confirmed: bool,
}

impl Index {
    pub(super) fn title(&self) -> &'static str {
        match self.declaration {
            Integration::Outlook(_) => {
                "New Outlook · declaration in a copy of the Microsoft 365 manifest"
            }
            Integration::Installer(_) => "eM Client 11 · MSIX installer description",
            Integration::Appx(_) if self.observation.client == appx::EM => {
                "eM Client 11 · mailto handler declaration in a copy of AppxManifest.xml"
            }
            Integration::Appx(_) => {
                "Windows Mail · mailto handler declaration in a copy of AppxManifest.xml"
            }
        }
    }
    pub(super) fn summary(&self) -> String {
        let d = match &self.declaration {
            Integration::Outlook(d) => d,
            Integration::Installer(d) => {
                return format!(
                    "{}\nPackage {} · version {} · profile SHA-256 {}\nClient and profile SHA-256 {}\nMainBundle · byte position {}\nCopy SHA-256 {} · observation {}\nThe description may be left over from a download or be an attachment. Integration, installation, assignment to the profile, time and use are unconfirmed.",
                    self.title(),
                    self.observation.client,
                    self.observation.version,
                    self.observation.profile_sha256,
                    self.client_profile_sha256,
                    d.bundle_offset,
                    self.sha256,
                    self.observation_sha256
                );
            }
            Integration::Appx(d) => {
                return format!(
                    "{}\nPackage {} · version {} · profile SHA-256 {}\nClient and profile SHA-256 {}\nApplication · ID SHA-256 {} · windows.protocol · mailto · byte position {}\nCopy SHA-256 {} · observation {}\nSystem integration declaration. The copy may be a leftover or an attachment. Installation, assignment to the profile, default selection, time and use are unconfirmed.{}",
                    self.title(),
                    self.observation.client,
                    d.package_version,
                    self.observation.profile_sha256,
                    self.client_profile_sha256,
                    d.application_id_sha256,
                    d.protocol_offset,
                    self.sha256,
                    self.observation_sha256,
                    self.package_comparison
                        .as_ref()
                        .map(|c| c.summary(self))
                        .unwrap_or_default()
                );
            }
        };
        format!(
            "{}\nDeclared client version {} · profile SHA-256 {}\nClient and profile SHA-256 {}\nmanifest.json {} · app version {} · ID SHA-256 {}\nShort name SHA-256 {} · full name {}\nextensions[0].requirements.scopes[0] = {}\n{}\nCopy SHA-256 {} · observation {}\nOnly selected fields were checked. The copy may be an attachment or a leftover. Assignment to the profile, installation, state, time and use are unconfirmed.{}",
            self.title(),
            self.observation.version,
            self.observation.profile_sha256,
            self.client_profile_sha256,
            d.manifest_version,
            d.app_version,
            d.id_sha256,
            d.short_name_sha256,
            d.full_name_sha256,
            d.scope,
            d.access.summary(),
            self.sha256,
            self.observation_sha256,
            self.comparison
                .as_ref()
                .map(access::Comparison::summary)
                .unwrap_or_default()
        )
    }
}

pub(super) fn read(path: &Path, anchor: &str, record: &Path, sum: &str) -> Result<Index> {
    let mut current = read_one(path, Some(anchor), record, sum)?;
    if let Some(expected) = &current.observation.baseline_sha256 {
        let package = matches!(current.declaration, Integration::Appx(_));
        let base = read_one(
            &path.with_file_name(if package {
                "baseline-AppxManifest.xml"
            } else {
                "baseline-manifest.json"
            }),
            None,
            &path.with_file_name("baseline-profile.json"),
            expected,
        )?;
        if package {
            current.package_comparison = Some(Box::new(appx::Comparison::between(base, &current)?));
        } else {
            current.comparison = Some(access::Comparison::between(base, &current)?);
        }
    }
    Ok(current)
}

fn read_one(path: &Path, pinned: Option<&str>, record: &Path, sum: &str) -> Result<Index> {
    let input = storage::input(record, 8192)?;
    let observation_source = input.canonical_path()?.display().to_string();
    let data = input.read()?;
    ensure(
        hash(&data) == sum,
        "Profile observation checksum does not match",
    )?;
    let Object(o): Object<Observation> = serde_json::from_slice(&data)
        .map_err(|_| Error::Invalid("Invalid mail profile observation".into()))?;
    let anchor = pinned.unwrap_or(&o.manifest_sha256);
    let paired = o.baseline_sha256.is_some();
    let appx_manifest = path.file_name().is_some_and(|s| {
        s.eq_ignore_ascii_case("AppxManifest.xml")
            || (pinned.is_none() && s.eq_ignore_ascii_case("baseline-AppxManifest.xml"))
    });
    let installer = path
        .file_name()
        .is_some_and(|s| s.eq_ignore_ascii_case("emclient.appinstaller"));
    if let Some(h) = &o.baseline_sha256 {
        ensure(
            !installer && pinned.is_some() && digest(h),
            "Invalid or nested base observation",
        )?;
    }
    let package_pair = appx_manifest && (paired || pinned.is_none());
    let (schema, profile, client) = if package_pair {
        if o.client == appx::EM {
            (
                "difiro.emclient-protocol/2",
                "difiro.emclient-profile/2",
                appx::EM,
            )
        } else {
            (
                "difiro.windows-mail-protocol/2",
                "difiro.windows-mail-profile/2",
                appx::PACKAGE,
            )
        }
    } else if installer || (appx_manifest && o.client == appx::EM) {
        (
            if installer {
                "difiro.emclient-installer/1"
            } else {
                "difiro.emclient-protocol/1"
            },
            "difiro.emclient-profile/1",
            appx::EM,
        )
    } else if appx_manifest {
        (
            "difiro.windows-mail-protocol/1",
            "difiro.windows-mail-profile/1",
            appx::PACKAGE,
        )
    } else if paired {
        (
            "difiro.new-outlook-manifest/2",
            "difiro.new-outlook-profile/2",
            "Microsoft.OutlookForWindows",
        )
    } else {
        (
            "difiro.new-outlook-manifest/1",
            "difiro.new-outlook-profile/1",
            "Microsoft.OutlookForWindows",
        )
    };
    ensure(
        o.schema == profile
            && o.client == client
            && numeric_version(&o.version, 4)
            && digest(&o.profile_sha256)
            && o.profile_sha256 != hash(b"")
            && o.manifest_sha256 == anchor,
        "Different client, profile or manifest copy",
    )?;
    let input = storage::input(path, 1024 * 1024)?;
    let source = input.canonical_path()?.display().to_string();
    let bytes = input.read()?;
    ensure(
        hash(&bytes) == anchor,
        "Checksum of the manifest copy does not match",
    )?;
    let declaration = if installer {
        Integration::Installer(appx::installer(&bytes, &o.version)?)
    } else if appx_manifest {
        Integration::Appx(appx::scan(&bytes, &o.version, client, package_pair)?)
    } else {
        Integration::Outlook(scan(&bytes)?)
    };
    Ok(Index {
        schema,
        version: VERSION,
        state: "incomplete",
        source,
        sha256: anchor.into(),
        observation_source,
        observation_sha256: sum.into(),
        client_profile_sha256: hash(
            format!(
                "difiro.mail-client-profile/1\n{}\n{}",
                o.client, o.profile_sha256
            )
            .as_bytes(),
        ),
        observation: o,
        declaration,
        comparison: None,
        package_comparison: None,
        installation_confirmed: false,
        profile_binding_confirmed: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{evtx::sample::dir, interface::mail_headers};
    use serde_json::{Value, json};
    use std::fs;

    fn sample() -> Value {
        json!({"manifestVersion":"1.19","version":"2.3.4","id":"BF000000-0001-4002-8003-000000000004",
            "name":{"short":"HIDDEN","full":"HIDDEN app"},"extensions":[{"requirements":{"scopes":["mail"]},
            "runtimes":[{"code":{"page":"https://example.invalid/HIDDEN"}}]}]})
    }

    #[test]
    fn mail_scope_is_explicit_and_unambiguous() {
        let parse = |v: &Value| scan(v.to_string().as_bytes());
        let mut v = sample();
        let a = parse(&v).unwrap();
        assert_eq!(a.id_sha256, hash(b"bf000000-0001-4002-8003-000000000004"));
        v["id"] = json!("bf000000-0001-4002-8003-000000000005");
        let b = parse(&v).unwrap();
        assert_eq!(a.short_name_sha256, b.short_name_sha256);
        assert_ne!(a.id_sha256, b.id_sha256);
        for (ptr, bad) in [
            ("/extensions/0/requirements/scopes", json!(["workbook"])),
            ("/extensions/0/requirements/scopes", json!(["mail", "mail"])),
            ("/extensions/0/requirements", json!([["mail"]])),
            ("/name", json!(["short", "full"])),
            ("/name/short", json!("a".repeat(31))),
            ("/extensions", json!([])),
            ("/version", json!("2.03.4")),
            ("/manifestVersion", json!("1.20")),
            ("/id", json!("00000000-0000-0000-0000-000000000000")),
            ("/id", json!("bf000000:0001-4002-8003-000000000004")),
        ] {
            let mut other = v.clone();
            *other.pointer_mut(ptr).unwrap() = bad;
            assert!(parse(&other).is_err(), "{ptr}");
        }
        let text = v.to_string();
        for field in ["scopes", "id", "name", "requirements"] {
            let key = format!("\"{field}\":");
            assert!(scan(text.replace(&key, &format!("{key}null,{key}")).as_bytes()).is_err());
        }
    }

    #[test]
    fn unified_copy_is_not_an_installation() {
        let dir = dir("mail-unified");
        let file = dir.0.join("manifest.json");
        let record = dir.0.join("profile.json");
        let page = dir.0.join("report.html");
        let data = sample().to_string();
        fs::write(&file, &data).unwrap();
        let anchor = hash(data.as_bytes());
        let mut obs = json!({"schema":"difiro.new-outlook-profile/1","client":"Microsoft.OutlookForWindows",
            "version":"1.2.3.4","profile_sha256":hash(b"A"),"manifest_sha256":anchor});
        let run = |v: &Value| {
            let bytes = serde_json::to_vec(v).unwrap();
            fs::write(&record, &bytes).unwrap();
            mail_headers(&[
                "mail-headers".into(),
                file.display().to_string(),
                "--store".into(),
                anchor.clone(),
                record.display().to_string(),
                hash(&bytes),
            ])
        };
        let r = run(&obs);
        assert_eq!(r.code, 6);
        let copy = r.result.unwrap();
        let (sha, _) = copy.report(&page, None, None).unwrap();
        let html = fs::read_to_string(&page).unwrap();
        assert!(
            html.contains("scopes[0] = mail")
                && !html.contains("HIDDEN")
                && !html.contains("BF000000")
        );
        copy.report(&page, Some(&sha), None).unwrap();
        obs["profile_sha256"] = json!(hash(b"B"));
        assert!(
            run(&obs)
                .result
                .unwrap()
                .report(&page, Some(&sha), None)
                .is_err()
        );
        for (key, value) in [
            ("client", json!("microsoft.windowscommunicationsapps")),
            ("version", json!("1.2.3")),
            ("profile_sha256", json!(hash(b""))),
            ("manifest_sha256", json!(hash(b"other"))),
            ("extra", json!(true)),
        ] {
            let mut other = obs.clone();
            other[key] = value;
            assert_eq!(run(&other).code, 4);
        }
        fs::write(&file, format!("{data} ")).unwrap();
        assert_eq!(run(&obs).code, 4);
    }
    fn with_list(items: Value) -> Value {
        let mut v = sample();
        v["authorization"] = json!({"permissions":{"resourceSpecific":items}});
        v
    }

    #[test]
    fn resource_specific_requires_unambiguous_entries() {
        let parse = |v: &Value| scan(v.to_string().as_bytes());
        let item = json!({"name":"MailboxItem.Read.User","type":"Delegated"});
        assert!(parse(&sample()).unwrap().access.resource_specific.is_none());
        assert!(
            parse(&with_list(json!([])))
                .unwrap()
                .access
                .resource_specific
                .unwrap()
                .is_empty()
        );
        for bad in [
            Value::Null,
            json!({}),
            json!([item, item]),
            json!([["name", "Application"]]),
            json!([{"name":"Mailbox.SharedFolder"}]),
            json!([{"name":"abc","type":"delegated"}]),
            json!([{"name":"a".repeat(129),"type":"Application"}]),
            json!([{"name":" x","type":"Application"}]),
            json!([{"name":"x","type":"Application","extra":true}]),
        ] {
            assert!(parse(&with_list(bad)).is_err());
        }
        let mut v = with_list(json!([item]));
        let text = v.to_string();
        for field in [
            "authorization",
            "permissions",
            "resourceSpecific",
            "type",
            "name",
        ] {
            let key = format!("\"{field}\":");
            assert!(scan(text.replace(&key, &format!("{key}null,{key}")).as_bytes()).is_err());
        }
        for bad in [
            json!({"permissions":null}),
            json!({"permissions":[[]]}),
            json!([]),
            Value::Null,
        ] {
            v["authorization"] = bad;
            assert!(parse(&v).is_err());
        }
        let mut list: Vec<_> = (0..17)
            .map(|i| json!({"name":format!("HIDDEN{i}"),"type":"Application"}))
            .collect();
        assert!(parse(&with_list(json!(list))).is_err());
        list.pop();
        let d = parse(&with_list(json!(list))).unwrap();
        assert_eq!(d.access.resource_specific.as_ref().unwrap().len(), 16);
        assert!(!serde_json::to_string(&d).unwrap().contains("HIDDEN"));
    }

    #[test]
    fn outlook_comparison_pins_both_observations() {
        let dir = dir("mail-outlook-access");
        let file = dir.0.join("manifest.json");
        let profile = dir.0.join("profile.json");
        let baseline = dir.0.join("baseline-manifest.json");
        let record = dir.0.join("baseline-profile.json");
        let page = dir.0.join("report.html");
        let entry = |name: &str, kind: &str| json!({"name":name,"type":kind});
        let read = entry("MailboxItem.Read.User", "Delegated");
        let extra = entry("Mailbox.SharedFolder", "Delegated");
        let current = with_list(json!([extra, read, entry("HIDDEN", "Delegated")])).to_string();
        fs::write(&file, &current).unwrap();
        let anchor = hash(current.as_bytes());
        let obs = json!({"schema":"difiro.new-outlook-profile/1","client":"Microsoft.OutlookForWindows",
            "version":"1.0.0.0","profile_sha256":hash(b"A"),"manifest_sha256":anchor});
        let mut request = obs.clone();
        request["schema"] = json!("difiro.new-outlook-profile/2");
        let run = |v: &Value| {
            let text = v.to_string();
            fs::write(&profile, &text).unwrap();
            mail_headers(&[
                "mail-headers".into(),
                file.display().to_string(),
                "--store".into(),
                anchor.clone(),
                profile.display().to_string(),
                hash(text.as_bytes()),
            ])
        };
        let pin = |v: &Value, base: &Value| {
            let mut observed = v.clone();
            let raw = base.to_string();
            observed["manifest_sha256"] = json!(hash(raw.as_bytes()));
            fs::write(&baseline, raw).unwrap();
            let data = observed.to_string();
            fs::write(&record, &data).unwrap();
            let mut req = request.clone();
            req["baseline_sha256"] = json!(hash(data.as_bytes()));
            req
        };
        assert_eq!(run(&request).code, 4);
        let mut base = with_list(json!([read, extra, entry("HIDDEN", "Application")]));
        let pair = pin(&obs, &base);
        let result = run(&pair);
        assert_eq!(result.code, 6);
        let r = result.result.unwrap();
        let j = serde_json::to_value(&r).unwrap();
        let delta = &j["comparison"];
        for (key, kind) in [("added", "Delegated"), ("removed", "Application")] {
            assert_eq!(delta[key].as_array().unwrap().len(), 1);
            assert_eq!(delta[key][0]["type"], kind);
            assert_eq!(delta[key][0]["index"], 2);
            assert_eq!(delta[key][0]["name_sha256"], hash(b"HIDDEN"));
        }
        assert_eq!(delta["chronology_confirmed"], false);
        assert_eq!(j["declaration"]["access"]["use_confirmed"], false);
        assert!(!j.to_string().contains("HIDDEN"));
        let (sha, _) = r.report(&page, None, None).unwrap();
        let html = fs::read_to_string(&page).unwrap();
        assert!(
            html.contains("Mailbox.SharedFolder")
                && html.contains("added 1")
                && !html.contains("HIDDEN")
        );
        run(&pair)
            .result
            .unwrap()
            .report(&page, Some(&sha), None)
            .unwrap();
        fs::write(&record, "{}").unwrap();
        assert_eq!(run(&pair).code, 4);
        pin(&obs, &base);
        fs::write(&baseline, &current).unwrap();
        assert_eq!(run(&pair).code, 4);
        fs::remove_file(&baseline).unwrap();
        assert_eq!(run(&pair).code, 3);
        assert_eq!(run(&pin(&pair, &base)).code, 4);
        let mut wrong = obs.clone();
        wrong["profile_sha256"] = json!(hash(b"B"));
        assert_eq!(run(&pin(&wrong, &base)).code, 4);
        assert_eq!(run(&pin(&obs, &sample())).code, 4);
        base["id"] = json!("bf000000-0001-4002-8003-000000000005");
        assert_eq!(run(&pin(&obs, &base)).code, 4);
        let changed = pin(&obs, &with_list(json!([])));
        assert!(
            run(&changed)
                .result
                .unwrap()
                .report(&page, Some(&sha), None)
                .is_err()
        );
    }
}
