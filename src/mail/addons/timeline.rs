//! MAIL-13. Rebuild MAIL-12 and WEB-21 from copies. Never read a path
//! from the observation or import a precomputed finding as evidence.
use super::{Index, Result, VERSION, digest, ensure, hash, storage, web};
use crate::{Error, web::packages::Object};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt::Write,
    path::{Path, PathBuf},
};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    extensions_sha256: String,
    observation_sha256: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Session {
    schema: String,
    rules_sha256: String,
    browser_copies: usize,
    web_manifest_sha256: String,
    #[serde(deserialize_with = "pair")]
    thunderbird: Pair,
    #[serde(deserialize_with = "pair")]
    betterbird: Pair,
}

fn pair<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Pair, D::Error> {
    Object::<Pair>::deserialize(d).map(|p| p.0)
}

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    chronology_confirmed: bool,
    pub(in crate::mail) root: PathBuf,
    observation_source: String,
    observation_sha256: String,
    session: Session,
    web: web::profile::Report,
    mail: [Index; 2],
    equal_ids: Vec<Overlap>,
}

// Indices are local to each source. Equality of ID text is never a link
// between installations, users or events. Group references, not events.
#[derive(Debug, Serialize, Default)]
struct Overlap {
    id_sha256: String,
    browser_sources: Vec<String>,
    mail_sources: Vec<MailSource>,
}

#[derive(Debug, Serialize)]
struct MailSource {
    row: String,
    selected_for_xpi: bool,
}

fn overlaps(web: &web::profile::Report, mail: &[Index]) -> Vec<Overlap> {
    let mut ids = BTreeMap::<String, Overlap>::new();
    for (i, p) in web.profiles.iter().enumerate() {
        for (j, pkg) in p.packages.iter().enumerate() {
            let id_sha256 = hash(pkg.id.as_bytes());
            ids.entry(id_sha256.clone())
                .or_insert_with(|| Overlap {
                    id_sha256,
                    ..Default::default()
                })
                .browser_sources
                .push(format!("/web/profiles/{i}/packages/{j}"));
        }
    }
    for (i, index) in mail.iter().enumerate() {
        let Some(pair) = &index.comparison else {
            continue;
        };
        for (side, copy) in [
            ("/comparison/baseline", pair.baseline.as_ref()),
            ("", index),
        ] {
            for row in &copy.rows {
                if let Some(group) = ids.get_mut(&row.id_sha256) {
                    group.mail_sources.push(MailSource {
                        row: format!("/mail/{i}{side}/rows/{}", row.index),
                        selected_for_xpi: copy
                            .package
                            .as_ref()
                            .is_some_and(|p| p.index == row.index),
                    });
                }
            }
        }
    }
    ids.into_values()
        .filter(|v| !v.mail_sources.is_empty())
        .collect()
}

fn client(root: &Path, name: &str, pin: &Pair) -> Result<Index> {
    ensure(
        digest(&pin.extensions_sha256) && digest(&pin.observation_sha256),
        "Invalid mail pair checksums",
    )?;
    let dir = root.join(name);
    storage::directory(&dir)?;
    let index = super::read(
        &dir.join("extensions.json"),
        &pin.extensions_sha256,
        &dir.join("profile.json"),
        &pin.observation_sha256,
    )?;
    ensure(
        index.observation.client == name && index.comparison.is_some(),
        "No XPI pair for the right client",
    )?;
    Ok(index)
}

fn browser_dirs(root: &Path, count: usize) -> Result<Vec<PathBuf>> {
    ensure(
        (2..=8).contains(&count),
        "Two to eight browser profile copies are required",
    )?;
    (1..=count)
        .map(|i| {
            let mut dir = root.join(format!("browser-{i}"));
            storage::directory(&dir)?;
            for component in ["Google", "Chrome", "User Data", "Default"] {
                dir.push(component);
                storage::directory(&dir)?;
            }
            Ok(dir)
        })
        .collect()
}

pub(in crate::mail) fn read(path: &Path, anchor: &str, record: &Path, sum: &str) -> Result<Report> {
    let input = storage::input(record, 8192)?;
    let observation_source = input.canonical_path()?.display().to_string();
    let data = input.read()?;
    ensure(hash(&data) == sum, "Summary checksum does not match")?;
    let Object(session) = serde_json::from_slice::<Object<Session>>(&data)
        .map_err(|_| Error::Invalid("Invalid add-on summary declaration".into()))?;
    ensure(
        session.schema == "difiro.addon-session/1"
            && session.rules_sha256 == anchor
            && digest(&session.web_manifest_sha256),
        "Declaration or rules checksum does not match",
    )?;
    let root = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    storage::directory(root)?;
    let dirs = browser_dirs(root, session.browser_copies)?;
    let web = web::profile::classify_with_rules(&dirs, Some(path), None)?;
    ensure(
        web.extension_rules
            .as_ref()
            .is_some_and(|r| r.digest() == anchor)
            && hash(&serde_json::to_vec(&web)?) == session.web_manifest_sha256,
        "Rules or the result of reconstructing browser profiles changed",
    )?;
    ensure(
        web.profiles.iter().all(|p| p.browser == "chrome")
            && web
                .profiles
                .windows(2)
                .any(|p| !p[0].packages.is_empty() && !p[1].packages.is_empty()),
        "Adjacent browser extension lists missing",
    )?;
    let mail = [
        client(root, "Thunderbird", &session.thunderbird)?,
        client(root, "Betterbird", &session.betterbird)?,
    ];
    let equal_ids = overlaps(&web, &mail);
    Ok(Report {
        schema: "difiro.addon-timeline/1",
        version: VERSION,
        state: "incomplete",
        chronology_confirmed: false,
        root: root.into(),
        observation_source,
        observation_sha256: sum.into(),
        session,
        web,
        mail,
        equal_ids,
    })
}

impl Report {
    pub(in crate::mail) fn summary(&self) -> String {
        let mut s = format!(
            "Separate observation timelines · no common chronology. Matching IDs do not confirm a common installation.\nSummary SHA-256 {}\nChrome · hint from the path · manifest SHA-256 {}\n",
            self.observation_sha256, self.session.web_manifest_sha256
        );
        for p in &self.web.profiles {
            let _ = writeln!(
                s,
                "{} · {} · packages {}",
                p.id,
                p.profile_name,
                p.packages.len()
            );
        }
        if let Some(review) = &self.web.extension_rules {
            let mut lines = Vec::new();
            review.describe(&mut lines);
            s.push_str(&lines.join("\n"));
        }
        let _ = writeln!(
            s,
            "\nShared ID checksums in lists · {}. Browser rules apply only to its copy.",
            self.equal_ids.len()
        );
        for v in &self.equal_ids {
            let _ = writeln!(
                s,
                "ID SHA-256 {} · browser {:?}",
                v.id_sha256, v.browser_sources
            );
            for item in &v.mail_sources {
                let _ = writeln!(
                    s,
                    "{} · {}",
                    item.row,
                    if item.selected_for_xpi {
                        "selected for XPI"
                    } else {
                        "no XPI assignment"
                    }
                );
            }
        }
        for (i, index) in self.mail.iter().enumerate() {
            let _ = writeln!(s, "\n/mail/{i} · {}", index.summary());
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::super::xpi::tests::{BODY, zip_body};
    use super::*;
    use crate::{evtx::sample::dir, interface::mail_headers};
    use serde_json::{Value, json};
    use std::fs;

    const ID: &str = "aaaabbbbccccddddeeeeffffgggghhhh";
    fn mail(root: &Path, client: &str, version: &str) -> Value {
        let d = root.join(client);
        fs::create_dir(&d).unwrap();
        let mut db = super::super::tests::sample();
        let mut second = db["addons"][0].clone();
        second["id"] = json!(ID);
        db["addons"].as_array_mut().unwrap().push(second);
        let mut pin = json!({});
        for (prefix, rev, body) in [
            ("baseline-", 2, BODY.to_owned()),
            ("", 3, BODY.replace("messagesDelete", "accountsRead")),
        ] {
            let package = zip_body(&["manifest.json"], &body);
            let raw = db.to_string();
            fs::write(d.join(format!("{prefix}extensions.json")), &raw).unwrap();
            fs::write(d.join(format!("{prefix}addon.xpi")), &package).unwrap();
            let mut profile = json!({"schema":format!("difiro.{}-profile/{rev}",client.to_lowercase()),"client":client,"version":version,"profile_sha256":hash(b"same"),"extensions_sha256":hash(raw.as_bytes()),"xpi":{"index":0,"sha256":hash(&package)}});
            if rev == 3 {
                profile["baseline_sha256"] = pin["observation_sha256"].clone();
            }
            let data = profile.to_string();
            fs::write(d.join(format!("{prefix}profile.json")), &data).unwrap();
            pin = json!({"extensions_sha256":hash(raw.as_bytes()),"observation_sha256":hash(data.as_bytes())});
        }
        pin
    }

    #[test]
    fn separate_inventory_ids_and_replay_all_sources() {
        let d = dir("timeline");
        let root = d.0.join("copies");
        let rules = root.join("addon-rules.json");
        let session = d.0.join("session.json");
        let page = d.0.join("report.html");
        let spec = include_str!("../../web/extension-rules.json");
        for (n, host) in [(1, "https://example.test/*"), (2, "<all_urls>")] {
            let p = root.join(format!("browser-{n}/Google/Chrome/User Data/Default"));
            let rel = format!("{ID}/1.0_0");
            let pkg = p.join("Extensions").join(&rel);
            fs::create_dir_all(&pkg).unwrap();
            fs::write(pkg.join("manifest.json"),json!({"manifest_version":3,"name":"LAB-OMIT","version":"1.0","host_permissions":[host]}).to_string()).unwrap();
            fs::write(
                p.join("Secure Preferences"),
                json!({"extensions":{"settings":{(ID):{"path":rel,"manifest":{"version":"1.0"}}}}})
                    .to_string(),
            )
            .unwrap();
        }
        fs::write(&rules, spec).unwrap();
        let web =
            web::profile::classify_with_rules(&browser_dirs(&root, 2).unwrap(), Some(&rules), None)
                .unwrap();
        let pin = json!({"schema":"difiro.addon-session/1","browser_copies":2,"web_manifest_sha256":hash(&serde_json::to_vec(&web).unwrap()),"rules_sha256":hash(spec.as_bytes()),"thunderbird":mail(&root,"Thunderbird","140.0"),"betterbird":mail(&root,"Betterbird","140.13.0esr-bb25")});
        let run = |value: &Value, tail: &[&str]| {
            let raw = value.to_string();
            fs::write(&session, &raw).unwrap();
            let mut args = vec![
                "mail-headers".to_string(),
                rules.display().to_string(),
                "--store".into(),
                hash(spec.as_bytes()),
                session.display().to_string(),
                hash(raw.as_bytes()),
            ];
            args.extend(tail.iter().map(|s| s.to_string()));
            mail_headers(&args)
        };
        let res = run(&pin, &["--html", page.to_str().unwrap()]);
        assert_eq!(res.code, 6);
        let v = serde_json::to_value(res.result.unwrap()).unwrap();
        assert_eq!(v["web"]["extension_rules"]["checks"][0]["status"], "match");
        assert_eq!(v["chronology_confirmed"], false);
        assert_ne!(
            v["mail"][0]["client_profile_sha256"],
            v["mail"][1]["client_profile_sha256"]
        );
        let group = &v["equal_ids"][0];
        assert_eq!(group["id_sha256"], hash(ID.as_bytes()));
        assert_eq!(group["mail_sources"].as_array().unwrap().len(), 4);
        for m in group["mail_sources"].as_array().unwrap() {
            assert_eq!(m["selected_for_xpi"], false);
            assert_eq!(v.pointer(m["row"].as_str().unwrap()).unwrap()["index"], 1);
        }
        for b in group["browser_sources"].as_array().unwrap() {
            assert_eq!(v.pointer(b.as_str().unwrap()).unwrap()["id"], ID);
        }
        let html = fs::read_to_string(&page).unwrap();
        assert!(
            html.contains("no XPI assignment")
                && !html.contains("HIDDEN")
                && !html.contains("LAB-OMIT")
        );
        let sum = res.report_sha256.unwrap();
        let check = ["--check", page.to_str().unwrap(), &sum];
        assert_eq!(run(&pin, &check).code, 6);
        assert_eq!(
            run(&pin, &["--html", root.join("bad.html").to_str().unwrap()]).code,
            4
        );
        assert!(!root.join("bad.html").exists());
        for (key, bad) in [
            ("browser_copies", json!(1)),
            ("web_manifest_sha256", json!(hash(b"bad"))),
            ("thunderbird", pin["betterbird"].clone()),
            ("betterbird", json!(null)),
            ("unknown", json!("HIDDEN")),
        ] {
            let mut altered = pin.clone();
            altered[key] = bad;
            assert_eq!(run(&altered, &[]).code, 4);
        }
        for path in [
            rules.clone(),
            root.join("Betterbird/addon.xpi"),
            root.join("Thunderbird/baseline-profile.json"),
            root.join("browser-1/Google/Chrome/User Data/Default/Secure Preferences"),
            page.clone(),
        ] {
            let mut raw = fs::read(&path).unwrap();
            raw.push(b' ');
            fs::write(&path, &raw).unwrap();
            assert_eq!(run(&pin, &check).code, 4);
            raw.pop();
            fs::write(&path, &raw).unwrap();
        }
        fs::remove_file(root.join("Betterbird/baseline-addon.xpi")).unwrap();
        assert_eq!(run(&pin, &[]).status, "missing_copy");
    }
}
