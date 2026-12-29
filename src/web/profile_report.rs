//! WEB-13. Recreate the page from the same ordered copies, including
//! warnings. A match does not authenticate the browser or a live capture.
use super::profile::Report;
use crate::{Result, VERSION, ensure, hash, report::escape, storage};
use std::path::Path;

impl Report {
    pub fn summary(&self) -> String {
        let mut lines = Vec::new();
        if let Some(map) = &self.webmail_rules {
            lines.push(format!(
                "Webmail · map {} · SHA-256 {}",
                map.version, map.sha256
            ));
            lines.push("A host match in history does not confirm a sign-in, a sent message or user activity. History may be imported or synced.".into());
        }
        for p in &self.profiles {
            lines.push(format!("{} · {} · {}", p.id, p.profile_name, p.path));
            lines.push(format!(
                "Path hint · {}  |  Family by files · {}",
                p.browser, p.family
            ));
            if p.creation_version_state != "no_preferences" {
                let hint = match p.creation_version_state {
                    "declared" => p.creation_version.as_deref().unwrap_or("none"),
                    "missing" => "field missing",
                    "default" => "default value, version unknown",
                    "too_large" => "size limit exceeded",
                    _ => "invalid data",
                };
                lines.push(format!(
                    "Version at profile creation · {hint} · Preferences /profile/created_by_version"
                ));
                lines.push(
                    "The entry does not confirm the current program version or channel.".into(),
                );
            } else if matches!(p.family, "chromium" | "mixed") {
                lines.push("Version at profile creation unknown. No Preferences file.".into());
            }
            if let Some(cache) = &p.webcache {
                lines.push(format!(
                    "{} · ESE {} · {} · SHA-256 {}",
                    cache.file, cache.ese_version, cache.state, cache.sha256
                ));
                for g in &cache.containers {
                    let label = if g.kind == "history" {
                        "History"
                    } else {
                        "Downloads"
                    };
                    lines.push(format!(
                        "{label} · Container_{} · hint {} · {} · entries in result {}",
                        g.container_id,
                        g.directory_hint,
                        g.state,
                        g.entries.len()
                    ));
                }
            }
            let h = p.databases.iter().find(|d| d.file == "History");
            if h.is_some() || !matches!(p.family, "firefox" | "webcache") {
                lines.push(match h {
                    Some(db) => format!(
                        "History · {} · schema {} · SHA-256 {}",
                        if db.chromium_history_layout == Some(true) {
                            "layout matches the Chromium subset"
                        } else {
                            "layout unconfirmed"
                        },
                        db.schema_version
                            .map_or_else(|| "unknown".into(), |v| v.to_string()),
                        db.sha256
                    ),
                    None => "No History file in the copy".into(),
                });
            }
            if let Some(db) = p.databases.iter().find(|d| d.file == "places.sqlite") {
                let schema = db
                    .user_version
                    .map_or_else(|| "unknown".into(), |v| v.to_string());
                lines.push(format!(
                    "places.sqlite · schema {schema} · SHA-256 {}",
                    db.sha256
                ));
                lines.push(format!(
                    "Places visit layout · {}",
                    if db.places_visits_layout == Some(true) {
                        "matches the Firefox subset"
                    } else {
                        "unconfirmed"
                    }
                ));
                lines.push(format!(
                    "Download annotation tables · {}",
                    match db.places_annotations_layout {
                        Some(true) => "match the Firefox subset",
                        Some(false) => "unconfirmed",
                        None => "presence of tables and download count not determined",
                    }
                ));
            }
            if let Some(db) = h {
                lines.push(format!(
                    "Download table layout · {}",
                    match db.chromium_downloads_layout {
                        Some(true) => "matches the Chromium subset",
                        Some(false) => "unconfirmed",
                        None => "presence of tables and download count not determined",
                    }
                ));
            }
            for db in &p.databases {
                if let Some(review) = &db.webmail {
                    lines.push(format!(
                        "{} · visit records {} · matches {} · incomplete {}",
                        db.file,
                        review.examined,
                        review.traces.len(),
                        review.incomplete
                    ));
                    for t in &review.traces {
                        let how = if t.redirect {
                            "redirect"
                        } else {
                            "no redirect flag"
                        };
                        let blocked = if t.blocked { " · blocked" } else { "" };
                        lines.push(format!(
                            "{} · {} · {}{} · {} · {}",
                            t.service, t.time_utc, how, blocked, t.visit, t.address
                        ));
                    }
                }
            }
            for package in &p.packages {
                lines.push(format!(
                    "Add-on · {} · {} · {} · manifest version {} · list SHA-256 {}",
                    package.id,
                    match package.state {
                        "built_in" => "built_in (browser component)",
                        "outside_profile" => "outside_profile (folder outside the profile)",
                        state => state,
                    },
                    package
                        .path
                        .as_deref()
                        .or_else(|| package.entries.first()?.declared_path.as_deref())
                        .unwrap_or("no path"),
                    package.version.as_deref().unwrap_or("not determined"),
                    package.tree_sha256.as_deref().unwrap_or("none")
                ));
                super::permissions::describe(package, &mut lines);
                for entry in &package.entries {
                    super::lifecycle::describe(entry, &mut lines);
                    lines.push(format!(
                        "{} · version in profile {} · location {}",
                        entry.source,
                        entry.version.as_deref().unwrap_or("not determined"),
                        entry
                            .location
                            .map_or_else(|| "not determined".into(), |v| v.to_string())
                    ));
                }
            }
            for file in &p.files {
                if file.file == "extensions.json" {
                    let count = file
                        .extension_entries
                        .map_or_else(|| "not determined".into(), |v| v.to_string());
                    let schema = file
                        .addons_schema
                        .map_or_else(|| "unknown".into(), |v| v.to_string());
                    lines.push(format!(
                        "extensions.json · schema {schema} · number of addons entries · {count}"
                    ));
                    if let Some(digest) = &file.sha256 {
                        lines.push(format!("SHA-256 · {digest}"));
                    }
                }
                if matches!(file.file, "Preferences" | "Secure Preferences") {
                    let count = file
                        .extension_entries
                        .map_or_else(|| "not determined".into(), |n| n.to_string());
                    lines.push(format!(
                        "{} · number of keys in extensions.settings · {count}",
                        file.file
                    ));
                    if let Some(digest) = &file.sha256 {
                        lines.push(format!("{} · SHA-256 {digest}", file.file));
                    }
                }
            }
            lines.extend(
                p.findings
                    .iter()
                    .map(|f| format!("{} · {}", f.code, f.text)),
            );
            lines.push(String::new());
        }
        lines.extend(
            self.findings
                .iter()
                .map(|f| format!("{} · {}", f.code, f.text)),
        );
        if let Some(review) = &self.extension_rules {
            review.describe(&mut lines);
        }
        lines.join("\n")
    }

    pub(crate) fn report(&self, path: &Path, anchor: Option<&str>) -> Result<(String, String)> {
        ensure(
            path.extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("html")),
            "An .html file is required",
        )?;
        let json = serde_json::to_string(self)?;
        let digest = hash(json.as_bytes());
        let state = if self.state == "ok" {
            "Read with no anomalies reported"
        } else {
            "Anomalies or gaps detected"
        };
        let page = format!(
            r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>DiFiro | Browser profiles</title>
<style>body{{margin:3em auto;max-width:65rem;padding:0 1em;color:#173345;font:16px system-ui}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.55}}summary{{cursor:pointer}}</style>
<h1>Browser profiles</h1><p>DiFiro {VERSION} · {state}</p>
<p>The path and database structure do not confirm brand, version or channel. The report check covers recorded metadata and checksums. It does not cover the content of skipped stores.</p>
<pre>{}</pre><details><summary>Manifest · SHA-256 {digest}</summary><pre id="manifest">{}</pre></details></html>"#,
            escape(&self.summary()),
            escape(&json)
        );
        let bytes = page.as_bytes();
        let sum = hash(bytes);
        if let Some(expected) = anchor {
            ensure(
                sum.eq_ignore_ascii_case(expected),
                "Checksum of the reproduced profile report does not match",
            )?;
            ensure(
                storage::read(path, bytes.len())? == bytes,
                "Profile report differs from the reproduced one",
            )?;
        } else {
            storage::write_new(path, bytes)?;
        }
        Ok((sum, digest))
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        evtx::sample::dir,
        interface::web_profile,
        web::{
            profile::tests::folder,
            visits::tests::{profile_a, profile_b},
        },
    };
    use std::fs;

    #[test]
    fn creation_hint_tracks_only_the_selected_source() {
        let root = dir("web13-version");
        let p = folder(&root, "Unknown/Default");
        let prefs = p.join("Preferences");
        let out = root.0.join("version.html");
        let data = br#"{"profile":{"created_by_version":"162.0.8226.0"},"extra":"TEST-PRIVATE"}"#;
        fs::write(&prefs, data).unwrap();
        let read = || crate::web::profile::classify(std::slice::from_ref(&p)).unwrap();
        let r = read();
        let one = &r.profiles[0];
        assert_eq!(one.browser, "unknown");
        assert_eq!(one.creation_version.as_deref(), Some("162.0.8226.0"));
        assert_eq!(one.files[0].sha256, Some(crate::hash(data)));
        assert!(
            r.summary()
                .contains(&format!("\nPreferences · SHA-256 {}\n", crate::hash(data)))
        );
        let (sum, _) = r.report(&out, None).unwrap();
        let page = fs::read_to_string(&out).unwrap();
        assert!(page.contains("162.0.8226.0") && !page.contains("TEST-PRIVATE"));
        fs::write(&prefs, [&data[..], b" "].concat()).unwrap();
        assert!(read().report(&out, Some(&sum)).is_err());
        fs::write(
            &prefs,
            br#"{"profile":{"created_by_version":"TEST-PRIVATE"}}"#,
        )
        .unwrap();
        let bad = read();
        assert_eq!(bad.state, "anomalies");
        assert!(
            !serde_json::to_string(&bad)
                .unwrap()
                .contains("TEST-PRIVATE")
        );
        assert!(bad.profiles[0].creation_version.is_none());
    }

    #[test]
    fn report_checks_both_source_and_page() {
        let root = dir("web13-report");
        let p = folder(&root, "Google/Chrome/User Data/A&B");
        let h = p.join("History");
        fs::write(&h, profile_a().bytes()).unwrap();
        let out = root.0.join("report.html");
        let save = [
            "web-profile".into(),
            p.display().to_string(),
            "--html".into(),
            out.display().to_string(),
        ];
        let r = web_profile(&save);
        assert_eq!(r.code, 0, "{:?}", r.report_error);
        let page = fs::read_to_string(&out).unwrap();
        assert!(page.contains("A&amp;B") && !page.contains("SEKRET-A"));
        assert!(page.contains(&r.report_manifest_sha256.unwrap()));
        assert_eq!(web_profile(&save).code, 4);
        let mut check = save.to_vec();
        check[2] = "--check".into();
        check.push("0".repeat(64));
        assert_eq!(web_profile(&check).code, 4);
        check[4] = r.report_sha256.unwrap();
        assert_eq!(web_profile(&check).code, 0);
        fs::write(&out, page.replace("A&amp;B", "C&amp;D")).unwrap();
        assert_eq!(web_profile(&check).code, 4);
        fs::write(&out, page).unwrap();
        fs::write(&h, profile_b().bytes()).unwrap();
        assert_eq!(web_profile(&check).code, 4);
    }
}
