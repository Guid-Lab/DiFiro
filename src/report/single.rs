//! REP-02. A detached, externally pinned record for one verified package.
//! The replay program can differ from the generator (CLI vs GUI).
use super::{render, sibling};
use crate::{Result, VERSION, digest, ensure, hash, lab_revision, now, storage, verify};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// First release that wrote this record.
const FIRST: usize = 297;
const PAGE_LIMIT: usize = 16 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyReport {
    schema: String,
    pub scope: String,
    pub case_id: String,
    pub session: String,
    pub source_id: String,
    pub profile: String,
    pub manifest_sha256: String,
    pub plan_sha256: String,
    pub file: String,
    pub bytes: usize,
    pub source_sha256: String,
    pub collector_version: String,
    pub collector_sha256: String,
    pub generator_version: String,
    pub generator_sha256: String,
    // Preserve integer nanoseconds in consumers with floating-point JSON numbers.
    pub checked_unix_ns: String,
    pub html_sha256: String,
}

impl CopyReport {
    pub(crate) fn process(
        dir: &Path,
        reference: &str,
        page: &Path,
        pin: Option<&str>,
    ) -> Result<(Self, String)> {
        #[cfg(windows)]
        let (package, destination) = {
            let package = storage::Tree::hold(dir)?;
            let destination = storage::Tree::parent(page)?;
            destination.require_outside(&package)?;
            (package, destination)
        };
        sibling(page, dir, None)?;
        let index = page.with_extension("html.json");
        let (version, program, ns, original) = if let Some(expected) = pin {
            let raw = storage::read(&index, 16 * 1024)?;
            ensure(
                hash(&raw).eq_ignore_ascii_case(expected),
                "Report record checksum does not match",
            )?;
            let saved: Self = serde_json::from_slice(&raw)?;
            ensure(
                lab_revision(&saved.generator_version)? >= FIRST,
                "Generator version predates copy reports",
            )?;
            ensure(
                digest(&saved.generator_sha256),
                "Invalid generator checksum",
            )?;
            let time = saved
                .checked_unix_ns
                .parse::<u128>()
                .map_err(|_| crate::Error::Invalid("Invalid check time".into()))?;
            (
                saved.generator_version,
                saved.generator_sha256,
                time,
                Some(raw),
            )
        } else {
            ensure(
                !storage::local(&index)?.try_exists()? && !storage::local(page)?.try_exists()?,
                "Report or report record already exists",
            )?;
            (VERSION.to_owned(), storage::program_hash()?, now()?, None)
        };
        let x = verify(dir, reference)?;
        let older = lab_revision(&version)? < crate::CURRENT_PAGES;
        let html = if older {
            let kept = String::from_utf8(storage::read(page, PAGE_LIMIT)?)
                .map_err(|_| crate::Error::Invalid("The report page is not UTF-8".into()))?;
            ensure(
                kept.contains(&format!("DiFiro {version} ·")),
                "The report page names another program version",
            )?;
            kept
        } else {
            render(Ok(&x), reference, false, &program, ns, &version)?
        };
        let record = Self {
            schema: "difiro.copy-report/1".into(),
            scope: x.scope.into(),
            case_id: x.plan.case_id,
            session: x.plan.session,
            source_id: x.plan.source_id,
            profile: x.plan.profile,
            manifest_sha256: x.manifest_sha256,
            plan_sha256: x.manifest.plan_sha256,
            file: x.manifest.file,
            bytes: x.manifest.bytes,
            source_sha256: x.manifest.readback_sha256,
            collector_version: x.manifest.version,
            collector_sha256: x.manifest.program_sha256,
            generator_version: version,
            generator_sha256: program,
            checked_unix_ns: ns.to_string(),
            html_sha256: hash(html.as_bytes()),
        };
        let bytes = serde_json::to_vec(&record)?;
        ensure(bytes.len() <= 16 * 1024, "Report record limit exceeded")?;
        if let Some(raw) = original {
            ensure(
                raw == bytes,
                "Report record does not match the regenerated report",
            )?;
            ensure(
                storage::read(page, html.len())? == html.as_bytes(),
                "Changed HTML report",
            )?;
        } else {
            // Publish the index last. A partial write never yields an anchor.
            storage::write_new(page, html.as_bytes())?;
            storage::write_new(&index, &bytes)?;
        }
        #[cfg(windows)]
        {
            package.check()?;
            destination.check()?;
        }
        Ok((record, hash(&bytes)))
    }

    /// States the limit of the check for a page made before the current layout.
    pub fn page_note(&self) -> Option<&'static str> {
        lab_revision(&self.generator_version)
            .is_ok_and(|v| v < crate::CURRENT_PAGES)
            .then_some(crate::PAGE_NOTE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interface::copy_report as run;
    use std::fs;

    #[test]
    fn offline_label() {
        let root = crate::evtx::sample::dir("rep08");
        let p = |name: &str| root.0.join(name);
        let label = r#"Zażółć & "plik" 'A' <b id="rep08">text only</b> </dd><em>próba</em> &lt; Ω"#;
        let expected = r#"Zażółć &amp; &quot;plik&quot; &#39;A&#39; &lt;b id=&quot;rep08&quot;&gt;text only&lt;/b&gt; &lt;/dd&gt;&lt;em&gt;próba&lt;/em&gt; &amp;lt; Ω"#;
        let plan = serde_json::json!({
            "case_id":label,"session":"test","operator":"labtest","authority":"synthetic",
            "host":"lab","source_id":"rep08","source_name":"test.bin","profile":"file-bytes-v1","size":256
        });
        fs::write(p("test.bin"), (0..=255u8).collect::<Vec<_>>()).unwrap();
        fs::write(p("plan"), plan.to_string()).unwrap();
        let package = p("copy");
        let manifest = crate::capture(&p("test.bin"), &p("plan"), &package)
            .unwrap()
            .manifest_sha256;
        let page = p("r.html");
        let make = |pin| CopyReport::process(&package, &manifest, &page, pin);
        let (report, pin) = make(None).unwrap();
        assert_eq!(report.case_id, label);
        let html = fs::read_to_string(&page).unwrap();
        assert_eq!(
            html.matches(&format!("<dt>Case</dt><dd>{expected}</dd>"))
                .count(),
            1
        );
        assert!(html.contains("default-src 'none'"));
        assert!(!html.contains("<em>") && !html.contains("<b id="));
        assert_eq!(report.html_sha256, hash(html.as_bytes()));
        assert_eq!(make(Some(&pin)).unwrap().1, pin);
        for changed in [
            html.replace(expected, label),
            html.replace("&amp;lt;", "&lt;"),
            html.replace("default-src 'none'", "default-src *"),
        ] {
            assert_ne!(html, changed);
            fs::write(&page, changed).unwrap();
            assert!(make(Some(&pin)).is_err());
        }
    }

    #[test]
    fn replay_and_substitution() {
        let root = crate::evtx::sample::dir("rep02");
        let p = |name: &str| root.0.join(name);
        let sample: Vec<u8> = (0..=255).collect();
        fs::write(p("test.bin"), &sample).unwrap();
        fs::write(p("plan"),serde_json::json!({"case_id":"REP","session":"test","operator":"labtest","authority":"synthetic","host":"lab","source_id":"rep02","source_name":"test.bin","profile":"file-bytes-v1","size":sample.len()}).to_string()).unwrap();
        let package = |dir: &str| {
            crate::capture(&p("test.bin"), &p("plan"), &p(dir))
                .unwrap()
                .manifest_sha256
        };
        let mut a = vec![
            "copy-report".into(),
            p("copy").display().to_string(),
            package("copy"),
            "--html".into(),
            p("copy/r.html").display().to_string(),
        ];
        fs::write(p("test.bin"), vec![1; 256]).unwrap();
        assert_eq!(run(&a).code, 4);
        assert!(!p("copy/r.html").exists());
        a[4] = p("r.html").display().to_string();
        let index = p("r.html.json");
        fs::write(&index, b"occupied").unwrap();
        assert_eq!(run(&a).code, 4);
        assert!(!p("r.html").exists());
        fs::remove_file(&index).unwrap();
        let r = run(&a);
        assert_eq!(r.code, 6, "{:?}", r.error);
        assert_eq!(run(&a).code, 4);
        let m = r.result.unwrap();
        assert_eq!(m.source_sha256, hash(&sample));
        assert_eq!(m.scope, "bytes_only");
        assert_eq!(m.generator_version, VERSION);
        let html = fs::read_to_string(p("r.html")).unwrap();
        let raw = fs::read(&index).unwrap();
        assert_eq!(m.html_sha256, hash(html.as_bytes()));
        assert!(html.contains(&m.checked_unix_ns) && html.contains(crate::report::BYTE_NOTICE));
        a[3] = "--check".into();
        assert_eq!(run(&a).code, 64);
        a.push(r.report_manifest_sha256.unwrap());
        assert_eq!(a[5], hash(&raw));
        assert_eq!(run(&a).code, 6);
        for (field, fake) in [
            ("generator_version", "unknown"),
            ("generator_sha256", &"0".repeat(64)),
            ("checked_unix_ns", "1"),
            ("collector_sha256", &"1".repeat(64)),
            ("plan_sha256", &"f".repeat(64)),
            ("source_sha256", &"2".repeat(64)),
        ] {
            let mut changed = serde_json::to_value(&m).unwrap();
            changed[field] = fake.into();
            let changed: CopyReport = serde_json::from_value(changed).unwrap();
            let bytes = serde_json::to_vec(&changed).unwrap();
            fs::write(&index, &bytes).unwrap();
            assert_eq!(run(&a).code, 4);
            let mut forged = a.clone();
            forged[5] = hash(&bytes);
            assert_eq!(run(&forged).code, 4, "{field}");
        }
        // A report of an earlier release is replayed with its own number.
        let mut earlier = serde_json::to_value(&m).unwrap();
        let footer =
            |v: &str| html.replace(&format!("DiFiro {VERSION} ·"), &format!("DiFiro {v} ·"));
        let page = footer("0.1.0-lab.297");
        assert_ne!(page, html);
        let mut replay = |version: &str, page: &str| {
            earlier["generator_version"] = version.into();
            earlier["html_sha256"] = hash(page.as_bytes()).into();
            let record: CopyReport = serde_json::from_value(earlier.clone()).unwrap();
            let bytes = serde_json::to_vec(&record).unwrap();
            fs::write(&index, &bytes).unwrap();
            fs::write(p("r.html"), page).unwrap();
            let mut b = a.clone();
            b[5] = hash(&bytes);
            let r = run(&b);
            // The recorded sum still binds the page of an earlier release.
            fs::write(p("r.html"), page.replacen("<h1>", "<h2>", 1)).unwrap();
            assert_eq!(run(&b).code, 4);
            (r.code, r.error.unwrap_or_default())
        };
        assert_eq!(replay("0.1.0-lab.297", &page).0, 6);
        assert_eq!(replay("0.1.0-lab.298", &page).0, 4);
        for (version, reason) in [
            ("0.1.0-lab.296", "Generator version predates copy reports"),
            ("0.1.0-lab.999", "Unsupported DiFiro version"),
            ("9.0.0", "Unsupported DiFiro version"),
        ] {
            let (code, error) = replay(version, &footer(version));
            assert_eq!(code, 4);
            assert!(error.contains(reason), "{version}: {error}");
        }
        fs::write(p("r.html"), &html).unwrap();
        fs::write(&index, raw).unwrap();
        let mut other = a.clone();
        other[1] = p("other").display().to_string();
        other[2] = package("other");
        assert_eq!(run(&other).code, 4);
        assert_eq!(run(&a).code, 6);
        fs::write(p("r.html"), html.replacen("<h1>", "<h2>", 1)).unwrap();
        assert_eq!(run(&a).code, 4);
        fs::write(p("r.html"), html).unwrap();
        fs::write(p("copy/source.bin"), vec![1; 256]).unwrap();
        assert_eq!(run(&a).code, 4);
    }
}
