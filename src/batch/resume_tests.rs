// RC-11: resume a stopped session in a new directory. Synthetic files only.
use super::*;
use serde_json::json;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;

const SIZE: usize = 131073;

struct Lab {
    tmp: PathBuf,
    base: PathBuf,
    out: PathBuf,
    anchor: String,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.tmp);
    }
}

/// Three files a, b, c of SIZE bytes, stopped at poll number `trigger`.
/// Trigger 7 interrupts b after 65536 bytes, 5 stops between a and b.
fn stopped(trigger: usize, tag: &str) -> Lab {
    let tmp = std::env::temp_dir().join(format!(
        "difiro-resume-{tag}-{}-{}",
        std::process::id(),
        now().unwrap()
    ));
    storage::new_dir(&tmp).unwrap();
    let (base, out, plan) = (tmp.join("in"), tmp.join("out"), tmp.join("request.json"));
    storage::new_dir(&base).unwrap();
    let plans: Vec<_> = ["a", "b", "c"]
        .into_iter()
        .map(|name| {
            fs::write(base.join(name), vec![42; SIZE]).unwrap();
            json!({"case_id":"lab","session":"s","operator":"test","host":"lab",
                "authority":"lab","source_id":name,"source_name":name,"size":SIZE,
                "profile":modules::RAW})
        })
        .collect();
    fs::write(
        &plan,
        serde_json::to_vec(&json!({"schema":SCHEMA,"plans":plans})).unwrap(),
    )
    .unwrap();
    let mut calls = 0;
    let r = collect_until(&base, &plan, &out, None, None, &mut || {
        calls += 1;
        (calls == trigger).then_some(StopReason::MarkerPresent)
    })
    .unwrap();
    assert_eq!(r.scope == "batch_stopped", trigger != usize::MAX);
    let anchor = r.manifest_sha256;
    Lab {
        tmp,
        base,
        out,
        anchor,
    }
}

fn snapshot(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut all = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                all.push((p.clone(), fs::read(&p).unwrap()));
            }
        }
    }
    all.sort();
    all
}

fn resume_into(lab: &Lab, name: &str) -> (PathBuf, Result<Session>) {
    let next = lab.tmp.join(name);
    let r = resume(&lab.out, &lab.anchor, &lab.base, &next, None, None);
    (next, r)
}

fn message(r: Result<Session>) -> String {
    match r {
        Ok(_) => panic!("resume accepted"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn resume_after_prefix_stop_copies_the_rest_and_links_back() {
    let lab = stopped(7, "ok");
    let before = snapshot(&lab.out);
    let stop = review(&lab.out, &lab.anchor).unwrap();
    let prefix = stop.index.stop.as_ref().unwrap().prefix.clone().unwrap();
    assert_eq!(prefix.bytes, 65536);
    assert!(prefix.source_identity.is_some());
    let (next, r) = resume_into(&lab, "next");
    let r = r.unwrap();
    assert_eq!(r.resume_check, Some("linked_to_previous_session"));
    assert_eq!(r.scope, "batch_unanchored");
    assert_eq!((r.bytes_only, r.failed, r.interrupted), (2, 0, 0));
    let resume = r.index.resume.as_ref().unwrap();
    assert_eq!((resume.first_item, resume.previous_items), (2, 3));
    assert_eq!(resume.prefix.as_ref(), Some(&prefix));
    assert_eq!(
        fs::read(next.join("item-0001/source.bin")).unwrap(),
        vec![42; SIZE]
    );
    // The previous session stays byte for byte and still passes review.
    assert_eq!(snapshot(&lab.out), before);
    review(&lab.out, &lab.anchor).unwrap();
    // Review works offline. The link needs both anchors.
    let anchor = r.manifest_sha256.clone();
    fs::rename(&lab.base, lab.tmp.join("offline")).unwrap();
    assert!(review(&next, &anchor).unwrap().resume_check.is_none());
    let linked = check_resume(&next, &anchor, &lab.out, &lab.anchor).unwrap();
    assert_eq!(linked.resume_check, Some("linked_to_previous_session"));
    assert!(check_resume(&next, &anchor, &lab.out, &"0".repeat(64)).is_err());
    assert!(check_resume(&lab.out, &lab.anchor, &next, &anchor).is_err());
    let page = render(&linked, &"0".repeat(64), 1, VERSION).unwrap();
    assert!(page.contains("Session resume"));
    assert!(page.contains("Link to the previous session checked"));
}

#[test]
fn resume_rejects_changed_prefix_and_writes_nothing() {
    let lab = stopped(7, "prefix");
    let before = snapshot(&lab.out);
    // Same file object and size, one changed byte inside the kept prefix.
    let mut f = fs::OpenOptions::new()
        .write(true)
        .open(lab.base.join("b"))
        .unwrap();
    f.seek(SeekFrom::Start(100)).unwrap();
    f.write_all(&[41]).unwrap();
    drop(f);
    let (next, r) = resume_into(&lab, "next");
    assert!(message(r).contains("File prefix does not match"));
    assert!(!next.exists());
    assert_eq!(snapshot(&lab.out), before);
    review(&lab.out, &lab.anchor).unwrap();
}

#[test]
fn resume_accepts_a_change_after_the_prefix_only_in_the_new_copy() {
    let lab = stopped(7, "tail");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .open(lab.base.join("b"))
        .unwrap();
    f.seek(SeekFrom::Start(70000)).unwrap();
    f.write_all(&[7]).unwrap();
    drop(f);
    let (next, r) = resume_into(&lab, "next");
    r.unwrap();
    let data = fs::read(next.join("item-0001/source.bin")).unwrap();
    assert_eq!((data[100], data[70000]), (42, 7));
}

#[test]
fn resume_rejects_foreign_identity_with_equal_content() {
    let lab = stopped(7, "identity");
    let before = snapshot(&lab.out);
    // Both objects exist at once, so the replacement gets a new identifier.
    fs::write(lab.base.join("b.new"), vec![42; SIZE]).unwrap();
    fs::rename(lab.base.join("b.new"), lab.base.join("b")).unwrap();
    let (next, r) = resume_into(&lab, "next");
    assert!(message(r).contains("Different file identity"));
    assert!(!next.exists());
    assert_eq!(snapshot(&lab.out), before);
}

#[test]
fn resume_rejects_changed_size() {
    let lab = stopped(7, "size");
    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(lab.base.join("b"))
        .unwrap();
    f.write_all(&[42]).unwrap();
    drop(f);
    let (next, r) = resume_into(&lab, "next");
    assert!(message(r).contains("File size changed"));
    assert!(!next.exists());
}

#[test]
fn resume_between_files_has_no_prefix() {
    let lab = stopped(5, "between");
    let (next, r) = resume_into(&lab, "next");
    let r = r.unwrap();
    let resume = r.index.resume.as_ref().unwrap();
    assert_eq!((resume.first_item, resume.prefix.is_none()), (2, true));
    check_resume(&next, &r.manifest_sha256, &lab.out, &lab.anchor).unwrap();
}

#[test]
fn resume_refuses_finished_complete_and_nested_sessions() {
    let lab = stopped(13, "last");
    let (next, r) = resume_into(&lab, "next");
    assert!(message(r).contains("No items to resume"));
    assert!(!next.exists());

    let lab = stopped(usize::MAX, "complete");
    let (next, r) = resume_into(&lab, "next");
    assert!(message(r).contains("Only a stopped session"));
    assert!(!next.exists());

    let lab = stopped(7, "nested");
    let inside = lab.out.join("item-0001").join("next");
    let r = resume(&lab.out, &lab.anchor, &lab.base, &inside, None, None);
    assert!(message(r).contains("inside the previous session"));
    assert!(!inside.exists());

    let r = resume(
        &lab.out,
        &"0".repeat(64),
        &lab.base,
        &lab.tmp.join("x"),
        None,
        None,
    );
    assert!(r.is_err());
    assert!(!lab.tmp.join("x").exists());
}

#[test]
fn forged_resume_fields_are_rejected() {
    let lab = stopped(7, "forged");
    let (next, r) = resume_into(&lab, "next");
    let r = r.unwrap();
    let index = next.join("index.json");
    let write = |v: &serde_json::Value| {
        let forged = serde_json::to_vec(v).unwrap();
        fs::write(&index, &forged).unwrap();
        hash(&forged)
    };
    let base = serde_json::to_value(&r.index).unwrap();
    // Inconsistent on its own.
    for (k, x) in [
        ("first_item", json!(1)),
        ("first_item", json!(0)),
        ("previous_items", json!(2)),
        ("previous_index_sha256", json!("x")),
    ] {
        let mut v = base.clone();
        v["resume"][k] = x;
        assert!(review(&next, &write(&v)).is_err(), "{k}");
    }
    let mut v = base.clone();
    v["resume"]["prefix"]["stream_sha256"] = json!("1".repeat(64));
    assert!(review(&next, &write(&v)).is_err());
    // Consistent on its own, but not with the previous session.
    let mut v = base.clone();
    v["resume"]["first_item"] = json!(3);
    v["resume"]["previous_items"] = json!(4);
    let sha = write(&v);
    review(&next, &sha).unwrap();
    assert!(
        check_resume(&next, &sha, &lab.out, &lab.anchor)
            .unwrap_err()
            .to_string()
            .contains("Resume plan does not match")
    );
    let mut v = base.clone();
    v["resume"]["prefix"] = serde_json::Value::Null;
    let sha = write(&v);
    review(&next, &sha).unwrap();
    assert!(check_resume(&next, &sha, &lab.out, &lab.anchor).is_err());
    // A resume link cannot be attached to an older revision.
    let mut v = base.clone();
    v["version"] = json!("0.1.0-lab.103");
    v["budget"].as_object_mut().unwrap().remove("allocation");
    v.as_object_mut().unwrap().remove("planned_impacts");
    assert!(review(&next, &write(&v)).is_err());
    fs::write(&index, serde_json::to_vec_pretty(&r.index).unwrap()).unwrap();
    check_resume(&next, &r.manifest_sha256, &lab.out, &lab.anchor).unwrap();
}

#[test]
fn stopped_index_needs_identity_from_revision_104() {
    let lab = stopped(7, "identity-gate");
    let index = lab.out.join("index.json");
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&index).unwrap()).unwrap();
    v["stop"]["prefix"]
        .as_object_mut()
        .unwrap()
        .remove("source_identity");
    let forged = serde_json::to_vec(&v).unwrap();
    fs::write(&index, &forged).unwrap();
    assert!(review(&lab.out, &hash(&forged)).is_err());
}

#[test]
fn scope_survives_resume_and_rejects_substitutions() {
    let lab = stopped(5, "scope");
    assert!(review(&lab.out, &lab.anchor).unwrap().collection.is_none());
    let path = |name: &str| lab.tmp.join(name);
    let definition = include_str!("../../rules/collection/profiles.json").replace('\n', "\r\n");
    let file = path("scope.json");
    fs::write(&file, &definition).unwrap();
    let original = path("request.json");
    let source = hash(&fs::read(&original).unwrap());
    let plan = path("bound.json");
    let pin = hash(definition.as_bytes());
    let bind =
        |p: &str, q: &str| scope::preview(&file, Some("full"), Some((p, &original, q, &plan)));
    assert!(bind(&source, &source).is_err() && bind(&pin, &pin).is_err() && !plan.exists());
    let result = bind(&pin, &source).unwrap();
    assert!(bind(&pin, &source).is_err());
    let out = path("stopped");
    fs::write(&file, b"{}").unwrap();
    let mut calls = 0;
    let r = collect_until(
        &lab.base,
        &plan,
        &out,
        None,
        result.bound_plan_sha256.as_deref(),
        &mut || {
            calls += 1;
            (calls == 5).then_some(StopReason::WindowRequest)
        },
    )
    .unwrap();
    assert!(r.limited());
    let full = path("resumed");
    let next = resume(&out, &r.manifest_sha256, &lab.base, &full, None, None).unwrap();
    let verified = check_resume(&full, &next.manifest_sha256, &out, &r.manifest_sha256).unwrap();
    assert_eq!(verified.collection.as_ref().unwrap().state, "plan_only");
    assert!(
        render(&verified, &pin, now().unwrap(), VERSION)
            .unwrap()
            .contains(&pin)
    );
    let raw = fs::read(full.join("batch.json")).unwrap();
    let mut modified: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(modified["collection"]["definition"], definition);
    modified["collection"]["definition"] = json!(definition.trim_end());
    assert!(Request::parse(&serde_json::to_vec(&modified).unwrap()).is_err());
    let index = full.join("index.json");
    let original: serde_json::Value = serde_json::from_slice(&fs::read(&index).unwrap()).unwrap();
    for change in ["remove", "profile", "version", "null"] {
        let mut altered = original.clone();
        match change {
            "remove" => {
                altered.as_object_mut().unwrap().remove("collection");
            }
            "profile" => altered["collection"]["profile"] = json!("quick"),
            "version" => altered["version"] = json!("0.1.0-lab.298"),
            _ => altered["collection"] = json!(null),
        }
        let bytes = serde_json::to_vec(&altered).unwrap();
        fs::write(&index, &bytes).unwrap();
        assert!(review(&full, &hash(&bytes)).is_err());
    }
}
