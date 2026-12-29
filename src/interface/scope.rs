use super::{Reply, ev_reply, usage_reply};
use crate::batch::scope::{Scope, preview};
use std::path::Path;

pub fn scope(args: &[String]) -> Reply<Scope> {
    const USAGE: &str = "scope PROFILE.json [quick|incident|full] [--html NEW.html | --check REPORT.html SHA256 | --bind PROFILES_SHA256 PLAN PLAN_SHA256 NEW_PLAN]";
    let [cmd, file, tail @ ..] = args else {
        return usage_reply(USAGE);
    };
    let valid = |p: &String| {
        !p.trim().is_empty() && !p.starts_with("--") && !p.chars().any(char::is_control)
    };
    let digest = |s: &String| crate::digest(&s.to_ascii_lowercase());
    if cmd != "scope" || !valid(file) {
        return usage_reply(USAGE);
    }
    let (choice, tail) = match tail {
        [id, rest @ ..] if matches!(id.as_str(), "quick" | "incident" | "full") => {
            (Some(id.as_str()), rest)
        }
        _ => (None, tail),
    };
    let (bind, html) = match tail {
        [] => (None, None),
        [flag, path] if flag == "--html" && valid(path) => (None, Some((path, None))),
        [flag, path, sha] if flag == "--check" && valid(path) && digest(sha) => {
            (None, Some((path, Some(sha.as_str()))))
        }
        [flag, pin, plan, expected, out]
            if flag == "--bind" && digest(pin) && valid(plan) && digest(expected) && valid(out) =>
        {
            (
                Some((
                    pin.as_str(),
                    Path::new(plan),
                    expected.as_str(),
                    Path::new(out),
                )),
                None,
            )
        }
        _ => return usage_reply(USAGE),
    };
    let mut r = ev_reply(USAGE, Some(preview(Path::new(file), choice, bind)), |s| {
        s.state
    });
    if let (Some((path, anchor)), Some(s)) = (html, &r.result) {
        match crate::report::derived(
            s,
            "Collection profile",
            s.state,
            &s.summary(),
            Path::new(path),
            anchor,
        ) {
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
    r
}

#[test]
fn preview_and_html_pin_selection_and_exact_input() {
    use std::fs;
    struct Lab(std::path::PathBuf);
    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let dir = std::env::temp_dir().join(format!(
        "difiro-scope-{}-{}",
        std::process::id(),
        crate::now().unwrap()
    ));
    crate::storage::new_dir(&dir).unwrap();
    let lab = Lab(dir);
    let source = lab.0.join("profile.json");
    let raw = include_str!("../../rules/collection/profiles.json");
    fs::write(&source, raw).unwrap();
    let page = lab.0.join("scope.html");
    let path = page.to_str().unwrap();
    let run = |tail: &[&str]| {
        let mut a = vec!["scope".to_owned(), source.to_str().unwrap().to_owned()];
        a.extend(tail.iter().map(|x| x.to_string()));
        scope(&a)
    };
    for bad in [
        &["unknown"][..],
        &["quick", "incident"],
        &["--bind", "bad"],
        &["--html", "--check"],
        &["--check", path, "no"],
    ] {
        assert_eq!(run(bad).code, 64);
    }
    assert_eq!(run(&[]).code, 6);
    assert!(!page.exists());
    let first = run(&["--html", path]);
    assert_eq!(first.code, 6);
    let sha = first.report_sha256.unwrap();
    assert_eq!(crate::hash(&fs::read(&page).unwrap()), sha);
    assert_eq!(run(&["incident", "--check", path, &sha]).code, 6);
    assert_eq!(run(&["quick", "--check", path, &sha]).code, 4);
    assert_ne!(run(&["--html", path]).code, 6);
    fs::write(&source, format!("{raw} ")).unwrap();
    assert_eq!(run(&["--check", path, &sha]).code, 4);
    fs::write(&source, raw).unwrap();
    fs::write(&page, "modified").unwrap();
    assert_eq!(run(&["--check", path, &sha]).code, 4);
}
