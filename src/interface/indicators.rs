//! Inspect an offline definition. The fingerprint covers the supplied bytes,
//! not the re-serialized rules. A successful check says nothing about files.
use super::{Reply, ev_reply, usage_reply};
use crate::{
    Result,
    indicators::{self, Kind},
    storage,
};
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Serialize)]
pub struct Inspection {
    pub schema: &'static str,
    pub definition_schema: &'static str,
    pub id: String,
    pub version: String,
    pub license_source: String,
    pub bytes: usize,
    pub sha256: String,
    pub threshold: u8,
    pub rules: usize,
    pub rule_ids: Vec<String>,
    pub names: usize,
    pub texts: usize,
    pub hashes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<Revision>,
}

#[derive(Debug, Serialize)]
pub struct Revision {
    pub previous_sha256: String,
    pub previous_version: String,
    pub changed_rule: String,
}

impl Inspection {
    fn from_checked(c: &indicators::Checked<'_>) -> Self {
        let count = |kind| c.rules().filter(|r| r.kind == kind).count();
        Self {
            schema: "difiro.indicator-check/1",
            definition_schema: indicators::SCHEMA,
            id: c.id().into(),
            version: c.version().into(),
            license_source: c.license_source().into(),
            bytes: c.original().len(),
            sha256: c.sha256().into(),
            threshold: c.threshold(),
            rules: c.rules().len(),
            rule_ids: c.rules().map(|r| r.id.clone()).collect(),
            names: count(Kind::Name),
            texts: count(Kind::Text),
            hashes: count(Kind::Sha256),
            revision: None,
        }
    }

    pub fn summary(&self) -> String {
        let prefix = self
            .revision
            .as_ref()
            .map(|rev| {
                format!(
                    "Changed rule {} · previous version {} · SHA-256 {}\n",
                    rev.changed_rule, rev.previous_version, rev.previous_sha256
                )
            })
            .unwrap_or_default();
        format!(
            "{prefix}Rule set {} · version {} · {}\nLicense source according to the author · {}\nSize · {} B\nSHA-256 · {}\nThreshold · {}\nRules · {} (name {}, text {}, SHA-256 {})\nOnly the format was checked. Usage rights and files against the rules were not assessed.\nRule identifiers · {}",
            self.id,
            self.version,
            self.definition_schema,
            self.license_source,
            self.bytes,
            self.sha256,
            self.threshold,
            self.rules,
            self.names,
            self.texts,
            self.hashes,
            self.rule_ids.join(", ")
        )
    }
}

fn inspect(file: &Path) -> Result<Inspection> {
    let raw = storage::read(file, indicators::MAX_BYTES)?;
    Ok(Inspection::from_checked(&indicators::check(&raw)?))
}

fn valid(s: &str) -> bool {
    !s.trim().is_empty() && !s.starts_with("--") && !s.chars().any(char::is_control)
}

fn edit(
    file: &Path,
    pin: &str,
    version: &str,
    id: &str,
    value: &str,
    out: &Path,
) -> Result<Inspection> {
    let raw = storage::read(file, indicators::MAX_BYTES)?;
    let source = indicators::check(&raw)?;
    crate::ensure(
        source.sha256().eq_ignore_ascii_case(pin),
        "Source rule set checksum differs",
    )?;
    let revision = Revision {
        previous_sha256: source.sha256().into(),
        previous_version: source.version().into(),
        changed_rule: id.into(),
    };
    let bytes = indicators::revise(source, version, id, value)?;
    let mut result = Inspection::from_checked(&indicators::check(&bytes)?);
    result.revision = Some(revision);
    storage::write_new(out, &bytes)?;
    Ok(result)
}

pub fn indicator_edit(args: &[String]) -> Reply<Inspection> {
    const USAGE: &str = "indicator-edit RULES.json SHA256 VERSION RULE_ID VALUE NEW.json";
    let [cmd, file, pin, version, id, value, out] = args else {
        return usage_reply(USAGE);
    };
    if cmd != "indicator-edit"
        || !valid(file)
        || !valid(out)
        || !crate::digest(&pin.to_ascii_lowercase())
    {
        return usage_reply(USAGE);
    }
    ev_reply(
        USAGE,
        Some(edit(
            Path::new(file),
            pin,
            version,
            id,
            value,
            Path::new(out),
        )),
        |_| "ok",
    )
}

pub fn indicator_check(args: &[String]) -> Reply<Inspection> {
    const USAGE: &str = "indicator-check RULES.json [--html NEW.html | --check REPORT.html SHA256]";
    let [cmd, file, tail @ ..] = args else {
        return usage_reply(USAGE);
    };
    if cmd != "indicator-check" || !valid(file) {
        return usage_reply(USAGE);
    }
    let Some(html) = report_args(tail) else {
        return usage_reply(USAGE);
    };
    let mut r = ev_reply(USAGE, Some(inspect(Path::new(file))), |_| "ok");
    if let (Some((path, pin)), Some(s)) = (html, &r.result) {
        let report = crate::report::derived(
            s,
            "Indicator rule set format",
            "syntax check",
            &s.summary(),
            Path::new(path),
            pin,
        );
        attach_report(&mut r, report);
    }
    r
}

type ReportArgs<'a> = Option<(&'a str, Option<&'a str>)>;
fn report_args(tail: &[String]) -> Option<ReportArgs<'_>> {
    Some(match tail {
        [] => None,
        [flag, path] if flag == "--html" && valid(path) => Some((path.as_str(), None)),
        [flag, path, pin]
            if flag == "--check" && valid(path) && crate::digest(&pin.to_ascii_lowercase()) =>
        {
            Some((path.as_str(), Some(pin.as_str())))
        }
        _ => return None,
    })
}

fn attach_report<T>(r: &mut Reply<T>, report: Result<(String, String)>) {
    match report {
        Ok((page, manifest)) => {
            r.report_sha256 = Some(page);
            r.report_manifest_sha256 = Some(manifest);
        }
        Err(e) => {
            r.status = "report_error";
            r.code = if matches!(e, crate::Error::Io(_)) {
                3
            } else {
                4
            };
            r.report_error = Some(e.to_string());
        }
    }
}

pub use indicators::archive::Archive;

pub fn indicator_archive(args: &[String]) -> Reply<Archive> {
    const USAGE: &str = "indicator-save RULES.json EXCEPTIONS.json NEW_FOLDER | indicator-restore FOLDER MANIFEST_SHA256";
    let result = match args {
        [cmd, file, exc, out]
            if cmd == "indicator-save" && valid(file) && valid(exc) && valid(out) =>
        {
            indicators::archive::save(Path::new(file), Path::new(exc), Path::new(out))
        }
        [cmd, dir, pin]
            if cmd == "indicator-restore"
                && valid(dir)
                && crate::digest(&pin.to_ascii_lowercase()) =>
        {
            indicators::archive::restore(Path::new(dir), pin)
        }
        _ => return usage_reply(USAGE),
    };
    ev_reply(USAGE, Some(result), |_| "ok")
}

pub use indicators::compare::Comparison;

pub fn indicator_compare(args: &[String]) -> Reply<Comparison> {
    const USAGE: &str = "indicator-compare PACKAGE MANIFEST_SHA256 COPY [--html NEW.html | --check REPORT.html SHA256]";
    let [cmd, dir, pin, file, tail @ ..] = args else {
        return usage_reply(USAGE);
    };
    if cmd != "indicator-compare"
        || !valid(dir)
        || !valid(file)
        || !crate::digest(&pin.to_ascii_lowercase())
    {
        return usage_reply(USAGE);
    }
    let Some(html) = report_args(tail) else {
        return usage_reply(USAGE);
    };
    let dir = Path::new(dir);
    let mut r = ev_reply(
        USAGE,
        Some(indicators::compare::compare(dir, pin, Path::new(file))),
        |_| "ok",
    );
    copy_report(
        &mut r,
        html,
        dir,
        "Name and checksum comparison",
        Comparison::summary,
    );
    r
}

pub use indicators::text::{Outcome as TextOutcome, Reason as TextReason, TextComparison};
pub fn indicator_text(args: &[String]) -> Reply<TextComparison> {
    const USAGE: &str = "indicator-text PACKAGE MANIFEST_SHA256 COPY RULE_ID [--buffer-bytes N] [--html NEW.html | --check REPORT.html SHA256]";
    let [cmd, dir, pin, file, id, tail @ ..] = args else {
        return usage_reply(USAGE);
    };
    if cmd != "indicator-text"
        || !valid(dir)
        || !valid(file)
        || !valid(id)
        || !crate::digest(&pin.to_ascii_lowercase())
    {
        return usage_reply(USAGE);
    }
    let Some((limit, html)) = scan_args(tail) else {
        return usage_reply(USAGE);
    };
    let dir = Path::new(dir);
    let mut r = ev_reply(
        USAGE,
        Some(indicators::text::compare(
            dir,
            pin,
            Path::new(file),
            id,
            limit,
        )),
        TextComparison::status,
    );
    scan_report(
        &mut r,
        html,
        dir,
        file,
        "Text comparison",
        TextComparison::summary,
    );
    r
}

pub use indicators::score::{
    Accounting, Filter as ScoreFilter, Hit, Outcome as ScoreOutcome, Score,
};

pub fn indicator_score(args: &[String]) -> Reply<Score> {
    const USAGE: &str = "indicator-score PACKAGE MANIFEST_SHA256 COPY [--at-unix SECONDS] [--buffer-bytes N] [--html NEW.html | --check REPORT.html SHA256]";
    let [cmd, dir, pin, file, tail @ ..] = args else {
        return usage_reply(USAGE);
    };
    if cmd != "indicator-score"
        || !valid(dir)
        || !valid(file)
        || !crate::digest(&pin.to_ascii_lowercase())
    {
        return usage_reply(USAGE);
    }
    let (at, tail) = match tail {
        [flag, value, rest @ ..] if flag == "--at-unix" => {
            let Some(t) = unix_time(value) else {
                return usage_reply(USAGE);
            };
            (Some(t), rest)
        }
        _ => (None, tail),
    };
    let Some((limit, html)) = scan_args(tail) else {
        return usage_reply(USAGE);
    };
    let dir = Path::new(dir);
    let mut r = ev_reply(
        USAGE,
        Some(indicators::score::score(
            dir,
            pin,
            Path::new(file),
            limit,
            at,
        )),
        Score::status,
    );
    scan_report(
        &mut r,
        html,
        dir,
        file,
        if at.is_some() {
            "Copy score with exceptions"
        } else {
            "Copy score before exceptions"
        },
        Score::summary,
    );
    r
}

fn unix_time(value: &str) -> Option<u64> {
    value
        .parse::<u64>()
        .ok()
        .filter(|n| *n < 253_402_300_800 && value == n.to_string())
}

pub fn indicator_account(args: &[String]) -> Reply<Accounting> {
    const USAGE: &str = "indicator-account PACKAGE MANIFEST_SHA256 INVENTORY.json --at-unix SECONDS [--buffer-bytes N] [--html NEW.html | --check REPORT.html SHA256]";
    let [cmd, dir, pin, file, flag, value, tail @ ..] = args else {
        return usage_reply(USAGE);
    };
    if cmd != "indicator-account"
        || flag != "--at-unix"
        || !valid(dir)
        || !valid(file)
        || !crate::digest(&pin.to_ascii_lowercase())
    {
        return usage_reply(USAGE);
    }
    let (Some(at), Some((limit, html))) = (unix_time(value), scan_args(tail)) else {
        return usage_reply(USAGE);
    };
    let dir = Path::new(dir);
    let list = Path::new(file);
    let run = || {
        if let Some((path, _)) = html {
            // A missing entry must stay missing even when its name ends in .html.
            crate::ensure(
                report_parent(Path::new(path))? != report_parent(list)?,
                "Save the report outside the inventory folder",
            )?;
        }
        indicators::score::account(dir, pin, list, limit, at)
    };
    let mut r = ev_reply(USAGE, Some(run()), Accounting::status);
    copy_report(
        &mut r,
        html,
        dir,
        "Copy inventory accounting",
        Accounting::summary,
    );
    r
}

fn report_parent(path: &Path) -> Result<std::path::PathBuf> {
    let path = storage::local(path)?;
    storage::canonical(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )
}

fn scan_args(tail: &[String]) -> Option<(usize, ReportArgs<'_>)> {
    let max = indicators::text::MAX_BUFFER;
    let (limit, tail) = match tail {
        [flag, value, rest @ ..] if flag == "--buffer-bytes" => {
            let n = value
                .parse::<usize>()
                .ok()
                .filter(|n| (1..=max).contains(n) && value == &n.to_string())?;
            (n, rest)
        }
        _ => (max, tail),
    };
    Some((limit, report_args(tail)?))
}

fn scan_report<T: Serialize>(
    r: &mut Reply<T>,
    html: ReportArgs<'_>,
    dir: &Path,
    file: &str,
    title: &str,
    summary: fn(&T) -> String,
) {
    // Never create a report at the path of a missing input.
    if r.code == 6 && matches!(html, Some((_, None))) && storage::metadata(Path::new(file)).is_err()
    {
        attach_report(
            r,
            Err(crate::Error::Invalid(
                "No available copy to link the report to".into(),
            )),
        );
        return;
    }
    copy_report(r, html, dir, title, summary);
}

fn copy_report<T: Serialize>(
    r: &mut Reply<T>,
    html: ReportArgs<'_>,
    dir: &Path,
    title: &str,
    summary: fn(&T) -> String,
) {
    if let (Some((path, anchor)), Some(model)) = (html, &r.result) {
        let path = Path::new(path);
        let write_or_check = || {
            crate::ensure(
                report_parent(path)? != storage::canonical(dir)?,
                "Save the report outside the definitions package",
            )?;
            crate::report::derived(model, title, "local copy", &summary(model), path, anchor)
        };
        let report = write_or_check();
        attach_report(r, report);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};
    const SAMPLE: &str = include_str!("../../rules/indicators/sample.json");
    struct Lab(PathBuf);
    impl Lab {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "difiro-{tag}-{}-{}",
                std::process::id(),
                crate::now().unwrap()
            ));
            storage::new_dir(&path).unwrap();
            Self(path)
        }
        fn path(&self, name: &str) -> String {
            self.0.join(name).into_os_string().into_string().unwrap()
        }
    }
    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn report_is_bound_to_exact_input_and_keeps_literals_out() {
        let lab = Lab::new("indicator-check");
        let file = lab.path("set.json");
        let page = lab.path("report.html");
        let raw = SAMPLE.replace("Synthetic", "<b>Synthetic</b>");
        fs::write(&file, &raw).unwrap();
        let run = |tail: &[&str]| {
            let mut args = vec!["indicator-check".into(), file.clone()];
            args.extend(tail.iter().map(|s| s.to_string()));
            indicator_check(&args)
        };
        assert_eq!(run(&[]).code, 0);
        assert!(!Path::new(&page).exists());
        let reply = run(&["--html", &page]);
        assert_eq!(reply.code, 0);
        let s = reply.result.unwrap();
        assert_eq!((s.rules, s.names, s.texts, s.hashes), (3, 1, 1, 1));
        assert_eq!(s.rule_ids, ["lab-name", "lab-text", "lab-digest"]);
        assert_eq!(s.bytes, raw.len());
        assert_eq!(s.sha256, crate::hash(raw.as_bytes()));
        let html = fs::read_to_string(&page).unwrap();
        assert!(html.contains("&lt;b&gt;Synthetic"));
        assert!(!html.contains("<b>Synthetic") && !html.contains("próbka.txt"));
        assert!(html.contains(&reply.report_manifest_sha256.unwrap()));
        let pin = reply.report_sha256.unwrap();
        assert_eq!(pin, crate::hash(html.as_bytes()));
        let verify = || run(&["--check", &page, &pin]).code;
        assert_eq!(verify(), 0);
        assert_ne!(run(&["--html", &page]).code, 0);
        assert_eq!(run(&["--check", &page, &"0".repeat(64)]).code, 4);
        fs::write(&file, format!("{raw} ")).unwrap();
        assert_eq!(verify(), 4);
        fs::write(&file, raw).unwrap();
        fs::write(&page, html.replacen("DiFiro", "XxFiro", 1)).unwrap();
        assert_eq!(verify(), 4);
    }

    #[test]
    fn reject_before_output_and_bound_file_size() {
        let lab = Lab::new("indicator-limit");
        let file = lab.path("set.json");
        let page = lab.path("never.html");
        let mut args = vec![
            "indicator-check".into(),
            file.clone(),
            "--html".into(),
            page.clone(),
        ];
        for input in [
            b"{}".to_vec(),
            vec![b' '; indicators::MAX_BYTES + 1],
            vec![0xff],
        ] {
            fs::write(&file, input).unwrap();
            let reply = indicator_check(&args);
            assert_eq!(reply.code, 4);
            assert!(reply.result.is_none() && reply.report_sha256.is_none());
            assert!(!Path::new(&page).exists());
        }
        args.push("extra".into());
        assert_eq!(indicator_check(&args).code, 64);
        args[2] = "--check".into();
        assert_eq!(indicator_check(&args).code, 64);
        assert_eq!(indicator_check(&args[..1]).code, 64);
    }

    #[test]
    fn versioned_edit_pins_source_and_never_replaces_files() {
        let lab = Lab::new("indicator-edit");
        let file = lab.path("source.json");
        let out = lab.path("new.json");
        fs::write(&file, SAMPLE).unwrap();
        let pin = crate::hash(SAMPLE.as_bytes());
        let change = |sha: &str, v: &str, id: &str, value: &str, path: &str| {
            indicator_edit(&["indicator-edit", &file, sha, v, id, value, path].map(str::to_owned))
        };
        for (sha, v, id, val) in [
            ("0".repeat(64).as_str(), "1.0.1", "lab-name", "new.txt"),
            (&pin, "1.0.0", "lab-text", "xyz"),
            (&pin, "0.9.9", "lab-text", "xyz"),
            (&pin, "1.00.1", "lab-text", "xyz"),
            (&pin, "1.0.1", "unknown", "xyz"),
            (&pin, "1.0.1", "lab-text", "abc"),
            (&pin, "1.0.1", "lab-name", "a/b"),
            (&pin, "1.0.1", "lab-digest", "bad"),
        ] {
            let r = change(sha, v, id, val, &out);
            assert_eq!(r.code, 4);
            assert!(r.result.is_none() && !Path::new(&out).exists());
        }
        let good = |p: &str| change(&pin, "1.0.10", "lab-text", "nowa próba", p);
        assert_ne!(good(&file).code, 0);
        let edited = good(&out).result.unwrap();
        let rev = edited.revision.unwrap();
        assert_eq!(rev.previous_sha256, pin);
        assert_eq!(rev.changed_rule, "lab-text");
        assert_eq!(rev.previous_version, "1.0.0");
        assert_ne!(good(&out).code, 0);
        let raw = fs::read(&out).unwrap();
        assert_eq!(edited.sha256, crate::hash(&raw));
        let current = indicators::check(&raw).unwrap();
        assert_eq!(current.version(), "1.0.10");
        assert_eq!(current.rules().nth(1).unwrap().value, "nowa próba");
        assert_eq!(fs::read(&file).unwrap(), SAMPLE.as_bytes());
        assert!(indicators::revise(current, "1.0.9", "lab-text", "x").is_err());
    }
    #[test]
    fn edit_refuses_collision_before_write() {
        let lab = Lab::new("indicator-conflict");
        let file = lab.path("source.json");
        let out = lab.path("new.json");
        let raw = SAMPLE.replace("name\",\"value", "text\",\"value");
        fs::write(&file, &raw).unwrap();
        let pin = crate::hash(raw.as_bytes());
        assert!(indicators::check(raw.as_bytes()).is_ok());
        let r = indicator_edit(
            &[
                "indicator-edit",
                &file,
                &pin,
                "2.0.0",
                "lab-name",
                "abc",
                &out,
            ]
            .map(str::to_owned),
        );
        assert_eq!(r.code, 4);
        assert!(!Path::new(&out).exists());
        assert_eq!(fs::read(&file).unwrap(), raw.as_bytes());
    }

    #[test]
    fn archive_survives_source_changes_and_rejects_replacement() {
        let lab = Lab::new("indicator-archive");
        let file = lab.path("set.json");
        let exc = lab.path("exc.json");
        let dir = lab.path("archive");
        let member = |name: &str| Path::new(&dir).join(name);
        let original = include_str!("../../rules/indicators/exceptions.json");
        fs::write(&file, SAMPLE).unwrap();
        fs::write(&exc, format!("{original} \r\n")).unwrap();
        let save = || indicator_archive(&["indicator-save", &file, &exc, &dir].map(str::to_owned));
        let load =
            |sum: &str| indicator_archive(&["indicator-restore", &dir, sum].map(str::to_owned));
        let result = save().result.unwrap();
        assert_eq!(save().code, 3);
        let index = member("manifest.json");
        let bytes = fs::read(&index).unwrap();
        let pin = crate::hash(&bytes);
        let model = serde_json::to_value(&result).unwrap();
        assert_eq!(model["manifest_sha256"], pin);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            model["manifest"]
        );
        assert_eq!(
            fs::read(member("exceptions.json")).unwrap(),
            fs::read(&exc).unwrap()
        );
        assert_eq!(fs::read(member("rules.json")).unwrap(), SAMPLE.as_bytes());
        let page = fs::read_to_string(member("report.html")).unwrap();
        assert!(!page.contains("Known laboratory") && !page.contains("próbka.txt"));
        fs::write(&file, SAMPLE.replace("60", "61")).unwrap();
        fs::write(&exc, "{}").unwrap();
        assert_eq!(
            load(&pin.to_uppercase()).result.unwrap().summary(),
            result.summary()
        );
        assert_eq!(load("").code, 64);
        assert_eq!(load(&"0".repeat(64)).code, 4);
        for name in [
            "rules.json",
            "exceptions.json",
            "report.html",
            "manifest.json",
        ] {
            let path = member(name);
            let old = fs::read(&path).unwrap();
            let mut new = old.clone();
            new.push(b' ');
            fs::write(&path, &new).unwrap();
            assert_eq!(load(&pin).code, 4, "{name}");
            if name == "manifest.json" {
                assert_eq!(load(&crate::hash(&new)).code, 4);
            }
            fs::remove_file(&path).unwrap();
            assert_eq!(load(&pin).code, 4);
            fs::write(&path, &old).unwrap();
            assert_eq!(load(&pin).code, 0);
        }
        fs::write(member("extra"), "").unwrap();
        assert_eq!(load(&pin).code, 4);
    }

    #[test]
    fn archive_rejects_invalid_exceptions_before_creating_directory() {
        let lab = Lab::new("indicator-refuse");
        let file = lab.path("set.json");
        let exc = lab.path("exc.json");
        let dir = lab.path("archive");
        fs::write(&file, SAMPLE).unwrap();
        fs::write(&exc, b"{}").unwrap();
        let args = ["indicator-save", &file, &exc, &dir].map(str::to_owned);
        assert_eq!(indicator_archive(&args[..3]).code, 64);
        assert_eq!(indicator_archive(&args).code, 4);
        assert!(!Path::new(&dir).exists());
    }
    #[test]
    fn separate_names_from_hashes_and_bind_comparison_report() {
        let lab = Lab::new("indicator-compare");
        let dir = lab.path("archive");
        let set = lab.path("rules.json");
        let exc = lab.path("exc.json");
        fs::write(&set, SAMPLE).unwrap();
        fs::write(
            &exc,
            include_bytes!("../../rules/indicators/exceptions.json"),
        )
        .unwrap();
        let package = indicator_archive(&["indicator-save", &set, &exc, &dir].map(str::to_owned))
            .result
            .unwrap();
        let pin = serde_json::to_value(package).unwrap()["manifest_sha256"]
            .as_str()
            .unwrap()
            .to_string();
        let check = |file: &str, tail: &[&str]| {
            let mut args = vec![
                "indicator-compare".to_string(),
                dir.clone(),
                pin.clone(),
                file.to_string(),
            ];
            args.extend(tail.iter().map(|s| s.to_string()));
            indicator_compare(&args)
        };
        let page = lab.path("report.html");
        let name = lab.path("próbka.txt");
        fs::write(&name, b"abc").unwrap();
        let first = check(&name, &["--html", &page]);
        assert_eq!(first.code, 0);
        let matches = first.result.unwrap();
        assert_eq!(matches.name_match.as_deref(), Some("lab-name"));
        assert_eq!(matches.hash_match.as_deref(), Some("lab-digest"));
        assert_eq!(
            (
                matches.names_checked,
                matches.hashes_checked,
                matches.texts_out_of_scope
            ),
            (1, 1, 1)
        );
        let p = first.report_sha256.unwrap();
        let verify = |path| check(path, &["--check", &page, &p]).code;
        assert_eq!(verify(&name), 0);
        let alias = lab.path("PRÓBKA-2.txt");
        fs::write(&alias, b"abc").unwrap();
        let renamed = check(&alias, &[]).result.unwrap();
        assert!(renamed.name_match.is_none());
        assert_eq!(renamed.hash_match, matches.hash_match);
        assert_eq!(verify(&alias), 4);
        fs::write(&name, b"abd").unwrap();
        let replaced = check(&name, &[]).result.unwrap();
        assert!(replaced.hash_match.is_none());
        assert_eq!(replaced.name_match, matches.name_match);
        assert_eq!(verify(&name), 4);
        let inside = Path::new(&dir).join("unwanted.html");
        assert_eq!(check(&name, &["--html", inside.to_str().unwrap()]).code, 4);
        assert!(!inside.exists());
        fs::write(&alias, b"").unwrap();
        let empty = check(&alias, &[]).result.unwrap();
        assert_eq!(empty.bytes, 0);
        assert!(empty.name_match.is_none() && empty.hash_match.is_none());
        fs::File::create(&alias)
            .unwrap()
            .set_len(indicators::compare::MAX_COPY as u64 + 1)
            .unwrap();
        assert_eq!(check(&alias, &[]).code, 4);
        assert!(check(&lab.path("missing.txt"), &[]).result.is_none());
        fs::write(Path::new(&dir).join("exceptions.json"), b"{}").unwrap();
        assert_eq!(check(&name, &[]).code, 4);
    }

    #[test]
    fn text_report_binds_whole_copy_and_exact_rule() {
        let lab = Lab::new("indicator-text");
        let dir = lab.path("archive");
        let set = lab.path("rules.json");
        let exc = lab.path("exc.json");
        let file = lab.path("sample.bin");
        let page = lab.path("test.html");
        let literal = "żółć";
        let raw = SAMPLE.replace("\"abc\"", &format!("\"{literal}\""));
        fs::write(&set, &raw).unwrap();
        fs::write(
            &exc,
            include_str!("../../rules/indicators/exceptions.json").replace(
                &crate::hash(SAMPLE.as_bytes()),
                &crate::hash(raw.as_bytes()),
            ),
        )
        .unwrap();
        let package = indicator_archive(&["indicator-save", &set, &exc, &dir].map(str::to_owned))
            .result
            .unwrap();
        let pin = serde_json::to_value(package).unwrap()["manifest_sha256"]
            .as_str()
            .unwrap()
            .to_owned();
        let run = |id: &str, tail: &[&str]| {
            let mut args = ["indicator-text", &dir, &pin, &file, id]
                .map(str::to_owned)
                .to_vec();
            args.extend(tail.iter().map(|s| s.to_string()));
            indicator_text(&args)
        };
        let check = |tail: &[&str]| run("lab-text", tail);
        assert_eq!(check(&[]).status, "not_checked");
        let mut data = vec![0xff; 65535];
        data.extend(literal.repeat(2).as_bytes());
        fs::write(&file, &data).unwrap();
        for bad in ["missing", "lab-name", "lab-digest"] {
            assert_eq!(run(bad, &["--html", &page]).code, 4);
            assert!(!Path::new(&page).exists());
        }
        assert_eq!(check(&["--check", &page]).code, 64);
        let reply = check(&["--html", &page]);
        let m = reply.result.unwrap();
        let TextOutcome::Checked {
            copy_sha256,
            first_offset: Some(65535),
            ..
        } = m.outcome
        else {
            panic!()
        };
        assert_eq!(m.pattern_bytes, literal.len());
        assert_eq!(copy_sha256, crate::hash(&data));
        let html = fs::read_to_string(&page).unwrap();
        assert!(!html.contains(literal));
        let digest = reply.report_sha256.unwrap();
        let verify = || check(&["--check", &page, &digest]).code;
        assert_eq!(verify(), 0);
        *data.last_mut().unwrap() = 0;
        fs::write(&file, &data).unwrap();
        assert!(matches!(
            check(&[]).result.unwrap().outcome,
            TextOutcome::Checked {
                first_offset: Some(65535),
                ..
            }
        ));
        assert_eq!(verify(), 4);
        fs::write(&file, []).unwrap();
        assert!(matches!(
            check(&[]).result.unwrap().outcome,
            TextOutcome::Checked {
                first_offset: None,
                ..
            }
        ));
    }

    #[test]
    fn text_budget_and_read_errors_never_claim_absence() {
        let lab = Lab::new("indicator-text-budget");
        let dir = lab.path("archive");
        let set = lab.path("rules.json");
        let exc = lab.path("exc.json");
        let file = lab.path("copy.html");
        let page = lab.path("limit.html");
        fs::write(&set, SAMPLE).unwrap();
        fs::write(
            &exc,
            include_bytes!("../../rules/indicators/exceptions.json"),
        )
        .unwrap();
        let package = indicator_archive(&["indicator-save", &set, &exc, &dir].map(str::to_owned))
            .result
            .unwrap();
        let pin = serde_json::to_value(package).unwrap()["manifest_sha256"]
            .as_str()
            .unwrap()
            .to_owned();
        let run = |value: &str, tail: &[&str]| {
            let mut args = [
                "indicator-text",
                &dir,
                &pin,
                &file,
                "lab-text",
                "--buffer-bytes",
                value,
            ]
            .map(str::to_owned)
            .to_vec();
            args.extend(tail.iter().map(|s| s.to_string()));
            indicator_text(&args)
        };
        for bad in ["0", "-1", "1x", "01", "9999999999999999999999999", "73729"] {
            assert_eq!(run(bad, &[]).code, 64);
        }
        let need = 65536 + 3 * size_of::<usize>();
        let full = need.to_string();
        let short = (need - 1).to_string();
        let missing = run(&full, &[]);
        assert_eq!(missing.code, 6);
        assert!(matches!(
            missing.result.unwrap().outcome,
            TextOutcome::NotChecked {
                reason: TextReason::ReadError,
                unchecked_bytes: None
            }
        ));
        assert_ne!(run(&full, &["--html", &file]).code, 0);
        assert!(!Path::new(&file).exists());
        fs::write(&file, b"abc").unwrap();
        let skip = run(&short, &["--html", &page]);
        assert_eq!(skip.code, 6);
        let model = skip.result.unwrap();
        assert_eq!(model.buffer_required, need);
        assert!(matches!(
            model.outcome,
            TextOutcome::NotChecked {
                reason: TextReason::BufferLimit,
                unchecked_bytes: Some(3)
            }
        ));
        let html = fs::read_to_string(&page).unwrap();
        assert!(html.contains("Not checked"));
        for absent in ["copy_sha256", "first_offset", "no match"] {
            assert!(!html.contains(absent));
        }
        let digest = skip.report_sha256.unwrap();
        let check = ["--check", &page, &digest];
        assert_eq!(run(&short, &check).code, 6);
        assert_eq!(run(&full, &check).code, 4);
        assert_eq!(run(&full, &[]).code, 0);
        fs::File::create(&file)
            .unwrap()
            .set_len(indicators::compare::MAX_COPY as u64 + 1)
            .unwrap();
        assert!(matches!(
            run(&full, &[]).result.unwrap().outcome,
            TextOutcome::NotChecked {
                reason: TextReason::SizeLimit,
                ..
            }
        ));
    }
    fn score_fixture(lab: &Lab, raw: &str) -> Vec<String> {
        let dir = lab.path("archive");
        let set = lab.path("rules.json");
        let exc = lab.path("exc.json");
        fs::write(&set, raw).unwrap();
        fs::write(
            &exc,
            include_str!("../../rules/indicators/exceptions.json").replace(
                &crate::hash(SAMPLE.as_bytes()),
                &crate::hash(raw.as_bytes()),
            ),
        )
        .unwrap();
        assert_eq!(
            indicator_archive(&["indicator-save", &set, &exc, &dir].map(str::to_owned)).code,
            0
        );
        let pin = crate::hash(&fs::read(Path::new(&dir).join("manifest.json")).unwrap());
        vec!["indicator-score".into(), dir, pin, lab.path("próbka.txt")]
    }

    #[test]
    fn score_pins_source_object_and_first_ranges() {
        let lab = Lab::new("score");
        let args = score_fixture(&lab, SAMPLE);
        let file = &args[3];
        let page = lab.path("score.html");
        fs::write(file, b"abc").unwrap();
        let run = |tail: &[&str]| {
            let mut a = args.clone();
            a.extend(tail.iter().map(|s| s.to_string()));
            indicator_score(&a)
        };
        let report = run(&["--html", &page]);
        let sha = report.report_sha256.unwrap();
        let verify = || run(&["--check", &page, &sha]).code;
        let model = report.result.unwrap();
        assert_eq!(model.version, "1.0.0");
        assert_eq!(model.rules_sha256, crate::hash(SAMPLE.as_bytes()));
        let ScoreOutcome::Checked {
            hits,
            score,
            reached,
            ..
        } = model.outcome
        else {
            panic!()
        };
        assert_eq!(score, 120);
        assert!(reached);
        assert_eq!(
            hits.iter()
                .map(|h| (h.id.as_str(), h.start, h.end))
                .collect::<Vec<_>>(),
            [
                ("lab-name", None, None),
                ("lab-text", Some(0), Some(3)),
                ("lab-digest", Some(0), Some(3))
            ]
        );
        assert_eq!(verify(), 0);
        fs::rename(file, lab.path("old")).unwrap();
        fs::write(file, b"abc").unwrap();
        assert_eq!(verify(), 4);
        fs::write(file, b"Xabcabc").unwrap();
        let ScoreOutcome::Checked {
            hits,
            score,
            reached,
            ..
        } = run(&[]).result.unwrap().outcome
        else {
            panic!()
        };
        assert_eq!(
            (score, reached, hits.len(), hits[1].start, hits[1].end),
            (60, true, 2, Some(1), Some(4))
        );
        fs::write(file, b"ABC").unwrap();
        assert!(matches!(
            run(&[]).result.unwrap().outcome,
            ScoreOutcome::Checked {
                score: 20,
                reached: false,
                ..
            }
        ));
        assert_eq!(run(&["--buffer-bytes", "00"]).code, 64);
    }

    #[test]
    fn score_combines_tables_before_any_decision() {
        let lab = Lab::new("score-tables");
        let mut raw: serde_json::Value = serde_json::from_str(SAMPLE).unwrap();
        for (id, value) in [("miss", "abcd"), ("overlap", "bcż"), ("suffix", "ż")] {
            raw["rules"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({"id":id,"kind":"text","value":value,"weight":100}));
        }
        let mut args = score_fixture(&lab, &raw.to_string());
        assert_eq!(indicator_score(&args).code, 6);
        let n = storage::STREAM_BUFFER;
        let data = [vec![0; n - 2], "abcżabcż".as_bytes().to_vec()].concat();
        fs::write(&args[3], &data).unwrap();
        let required = n + 13 * size_of::<usize>();
        args.extend(["--buffer-bytes".into(), (required - 1).to_string()]);
        let skipped = indicator_score(&args);
        assert_eq!(skipped.code, 6);
        let model = serde_json::to_value(skipped.result.unwrap()).unwrap();
        assert_eq!(model["reason"], "buffer_limit");
        for key in ["hits", "score", "reached", "copy_sha256"] {
            assert!(model.get(key).is_none())
        }
        *args.last_mut().unwrap() = required.to_string();
        let ScoreOutcome::Checked {
            hits,
            score,
            copy_sha256,
            ..
        } = indicator_score(&args).result.unwrap().outcome
        else {
            panic!()
        };
        assert_eq!(score, 260);
        assert_eq!(copy_sha256, crate::hash(&data));
        assert_eq!(
            hits.iter().map(|h| (h.start, h.end)).collect::<Vec<_>>(),
            [
                (None, None),
                (Some(n - 2), Some(n + 1)),
                (Some(n - 1), Some(n + 3)),
                (Some(n + 1), Some(n + 3))
            ]
        );
    }

    #[test]
    fn exceptions_keep_history_and_bind_time() {
        let lab = Lab::new("score-exceptions");
        let base = score_fixture(&lab, SAMPLE);
        let file = &base[3];
        fs::write(file, b"abc").unwrap();
        let run = |t: &str, tail: &[&str]| {
            let mut args = base.clone();
            args.extend(["--at-unix".into(), t.into()]);
            args.extend(tail.iter().map(|s| s.to_string()));
            indicator_score(&args)
        };
        for bad in [
            "-1",
            "+1",
            "00",
            "1.5",
            "253402300800",
            "18446744073709551616",
        ] {
            assert_eq!(run(bad, &[]).code, 64);
        }
        let start = "1767225600";
        for (t, active) in [
            ("0", false),
            ("1767225599", false),
            (start, true),
            ("1798761599", true),
            ("1798761600", false),
            ("253402300799", false),
        ] {
            let m = run(t, &[]).result.unwrap();
            let ScoreOutcome::Checked { hits, score, .. } = m.outcome else {
                panic!()
            };
            assert_eq!(score, 120);
            assert_eq!(hits.len(), 3);
            let f = m.filter.unwrap();
            assert_eq!(f.at_unix.to_string(), t);
            assert_eq!(f.score, if active { 80 } else { 120 });
            assert_eq!(f.kept.len() + f.suppressed.len(), 3);
            assert_eq!(f.suppressed.len(), usize::from(active));
            if active {
                assert_eq!(f.suppressed, ["lab-text"])
            }
        }
        let page = lab.path("filtered.html");
        let sha = run(start, &["--html", &page]).report_sha256.unwrap();
        let check = ["--check", page.as_str(), sha.as_str()];
        assert_eq!(run(start, &check).code, 0);
        assert_eq!(run("1767225601", &check).code, 4);
        assert!(
            !fs::read_to_string(&page)
                .unwrap()
                .contains("Known laboratory sample")
        );
        let skipped = run(start, &["--buffer-bytes", "1"]);
        assert_eq!(skipped.code, 6);
        assert!(skipped.result.unwrap().filter.is_none());
        fs::write(file, b"abcabc").unwrap();
        let f = run(start, &[]).result.unwrap().filter.unwrap();
        assert!(f.suppressed.is_empty());
        assert_eq!(f.score, 60);
        assert!(f.reached);
        let ex = Path::new(&base[1]).join("exceptions.json");
        fs::write(ex, b"{}").unwrap();
        assert_eq!(run(start, &[]).code, 4);
    }

    #[cfg(windows)]
    #[test]
    fn accounting_directory_is_not_a_missing_copy() {
        let lab = Lab::new("account-directory");
        let mut args = score_fixture(&lab, SAMPLE);
        let list = lab.path("list.json");
        let folder = lab.path("folder");
        fs::create_dir(&folder).unwrap();
        fs::write(&list, r#"["folder"]"#).unwrap();
        args[0] = "indicator-account".into();
        args[3] = list;
        args.extend(["--at-unix".into(), "1767225600".into()]);
        let outcome = || {
            let r = indicator_account(&args);
            assert_eq!(r.code, 6);
            let mut m = r.result.unwrap();
            assert_eq!((m.checked, m.skipped, m.hits, m.rows.len()), (0, 1, 0, 1));
            let row = m.rows.pop().unwrap();
            assert!(row.filter.is_none());
            match row.outcome {
                ScoreOutcome::NotChecked {
                    reason,
                    unchecked_bytes: None,
                } => reason,
                other => panic!("unexpected outcome: {other:?}"),
            }
        };
        assert!(matches!(outcome(), TextReason::RejectedInput));
        fs::remove_dir(&folder).unwrap();
        assert!(matches!(outcome(), TextReason::ReadError));
    }

    #[test]
    fn accounting_preserves_gaps_and_binds_list() {
        let lab = Lab::new("accounting");
        let mut args = score_fixture(&lab, SAMPLE);
        fs::write(&args[3], b"abc").unwrap();
        fs::write(lab.path("second.bin"), b"abcabc").unwrap();
        fs::create_dir(lab.path("folder")).unwrap();
        let list = lab.path("list.json");
        let raw = r#"["próbka.txt","missing.html","folder","second.bin"]"#;
        fs::write(&list, raw).unwrap();
        args[0] = "indicator-account".into();
        args[3] = list.clone();
        assert_eq!(indicator_account(&args).code, 64);
        args.extend(["--at-unix".into(), "1767225600".into()]);
        let run = |tail: &[&str]| {
            let mut a = args.clone();
            a.extend(tail.iter().map(|s| s.to_string()));
            indicator_account(&a)
        };
        let missing = lab.path("missing.html");
        assert_eq!(run(&["--html", &missing]).code, 4);
        assert!(!Path::new(&missing).exists());
        fs::create_dir(lab.path("out")).unwrap();
        let page = lab.path("out/report.html");
        let r = run(&["--html", &page]);
        assert_eq!(r.code, 6);
        let m = r.result.unwrap();
        assert_eq!(m.list_sha256, crate::hash(raw.as_bytes()));
        assert_eq!(m.list_json, raw);
        assert_eq!(
            (m.checked, m.skipped, m.hits, m.visible, m.priority),
            (2, 2, 4, 3, 1)
        );
        assert_eq!(m.rows.len(), 4);
        assert_eq!(m.rows[3].file_name, "second.bin");
        assert!(matches!(
            m.rows[1].outcome,
            ScoreOutcome::NotChecked {
                reason: TextReason::ReadError,
                ..
            }
        ));
        assert!(matches!(
            m.rows[2].outcome,
            ScoreOutcome::NotChecked {
                reason: TextReason::RejectedInput,
                ..
            }
        ));
        let sum = r.report_sha256.unwrap();
        let check = ["--check", page.as_str(), sum.as_str()];
        assert_eq!(run(&check).code, 6);
        fs::write(&list, format!("{raw} ")).unwrap();
        assert_eq!(run(&check).code, 4);
        fs::write(&list, raw).unwrap();
        fs::write(&missing, b"").unwrap();
        assert_eq!(run(&check).code, 4);
        fs::write(&list, r#"["missing.html"]"#).unwrap();
        let r = run(&[]);
        assert_eq!(r.code, 0);
        assert_eq!(r.result.unwrap().hits, 0);
        let r = run(&["--buffer-bytes", "1"]);
        assert_eq!(r.code, 6);
        let m = r.result.unwrap();
        assert_eq!((m.skipped, m.checked, m.hits), (1, 0, 0));
    }

    #[test]
    fn accounting_refuses_ambiguous_names_and_excess() {
        let lab = Lab::new("accounting-refusal");
        let mut args = score_fixture(&lab, SAMPLE);
        let list = lab.path("list.json");
        args[0] = "indicator-account".into();
        args[3] = list.clone();
        args.extend(["--at-unix".into(), "0".into()]);
        for bad in [
            r#"[]"#,
            r#"["NUL"]"#,
            r#"["x","X"]"#,
            r#"["../x"]"#,
            r#"["..\\x"]"#,
            r#"["C:x"]"#,
            r#"["LIST.json"]"#,
            r#"["*.txt"]"#,
            r#"["x",1]"#,
        ] {
            fs::write(&list, bad).unwrap();
            assert_eq!(indicator_account(&args).code, 4, "{bad}");
        }
        let names: Vec<_> = (0..17).map(|i| format!("x{i}")).collect();
        fs::write(&list, serde_json::to_vec(&names).unwrap()).unwrap();
        assert_eq!(indicator_account(&args).code, 4);
        fs::write(&list, serde_json::to_vec(&names[..16]).unwrap()).unwrap();
        assert_eq!(indicator_account(&args).result.unwrap().skipped, 16);
        fs::write(&list, format!(r#"["x"]{}"#, " ".repeat(16380))).unwrap();
        assert_eq!(indicator_account(&args).code, 4);
    }
}
