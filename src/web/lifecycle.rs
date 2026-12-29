//! WEB-20. Compare recorded metadata in input order. See the Chromium
//! revision in sources.rs. Never infer execution, removal or effective policy.
use super::{
    EPOCH_CHROMIUM,
    cookies::{Coded, Time},
    packages::{Entry, Package},
    profile::{Profile, Report},
    sources::{location_label, reason_label},
};
use crate::evtx::Finding;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{Error, SeqAccess, Visitor},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Lifecycle {
    #[serde(default, deserialize_with = "timestamp")]
    pub first_install_time: Option<Time>,
    #[serde(default, deserialize_with = "timestamp")]
    pub last_update_time: Option<Time>,
    /// None denotes an absent field. An explicit empty list has distinct meaning.
    #[serde(default, deserialize_with = "reasons")]
    pub disable_reasons: Option<Vec<Coded>>,
    /// Written up to the revisions that still keep Extension::State, with
    /// disable_reasons only for a disabled extension. Later ones omit it.
    #[serde(default, deserialize_with = "legacy")]
    pub state: Option<i64>,
}

fn timestamp<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Time>, D::Error> {
    let s = String::deserialize(d)?;
    let raw = s.parse::<i64>().map_err(D::Error::custom)?;
    let t = Time::new(raw, "us", EPOCH_CHROMIUM);
    if raw.to_string() != s || t.utc.is_none() {
        return Err(D::Error::custom("invalid Chromium time"));
    }
    Ok(Some(t))
}

fn legacy<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
    i64::deserialize(d).map(Some)
}

fn reasons<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<Coded>>, D::Error> {
    struct Reasons;
    impl<'de> Visitor<'de> for Reasons {
        type Value = Vec<Coded>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("Chromium disable reasons")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Vec<Coded>, A::Error> {
            let mut seen = BTreeSet::new();
            while let Some(n) = list.next_element::<i64>()? {
                if matches!(reason_label(n), "unknown" | "unlisted") || !seen.insert(n) {
                    return Err(A::Error::custom("unknown or duplicate disable reason"));
                }
            }
            Ok(seen
                .into_iter()
                .map(|raw| Coded {
                    raw,
                    label: reason_label(raw),
                })
                .collect())
        }
    }
    d.deserialize_seq(Reasons).map(Some)
}

impl Lifecycle {
    /// SetExtensionEnabled in Chromium 134 stores state 1 and removes the
    /// list. SetExtensionDisabled stores state 0 and never an empty list.
    fn older_format_ok(&self) -> bool {
        match (self.state, self.disable_reasons.as_deref()) {
            (None, _) | (Some(1), None) | (Some(0), None) => true,
            (Some(0), Some(list)) => !list.is_empty(),
            _ => false,
        }
    }
    fn reasons(&self) -> Option<&[Coded]> {
        match self.disable_reasons.as_deref() {
            None if self.state == Some(1) => Some(&[]),
            list => list,
        }
    }
}

fn invalid(e: &Entry) -> bool {
    let Some(l) = &e.lifecycle else { return true };
    !l.older_format_ok()
        || e.location
            .is_some_and(|v| matches!(location_label(v), "unknown" | "invalid"))
        || matches!((&l.first_install_time,&l.last_update_time),(Some(i),Some(u)) if u.raw<i.raw)
}

pub(super) fn check(p: &Package, findings: &mut Vec<Finding>) {
    for e in &p.entries {
        if invalid(e) {
            findings.push(Finding::anomaly("lifecycle_invalid",format!("{} · {} · conflicting times, unsupported format or invalid entry data. Change comparison skipped.",p.id,e.source)));
        }
    }
}

pub(super) fn describe(e: &Entry, lines: &mut Vec<String>) {
    let Some(l) = &e.lifecycle else { return };
    let date = |t: &Option<Time>| {
        t.as_ref()
            .and_then(|v| v.utc.clone())
            .unwrap_or_else(|| "no data".into())
    };
    let state = match l.disable_reasons.as_deref() {
        None if l.state == Some(1) => "older state record · enabled".into(),
        None if l.state == Some(0) => "older state record · disabled, no reason".into(),
        None => "no data on disabling".into(),
        Some([]) => "empty list of disable reasons".into(),
        Some(rs) => format!(
            "recorded disable reasons · {}",
            rs.iter().map(|r| r.label).collect::<Vec<_>>().join(", ")
        ),
    };
    let source = match e.location {
        Some(7 | 9) => "trace of installation by administrator policy",
        Some(v) => location_label(v),
        None => "source not determined",
    };
    lines.push(format!(
        "{} · first installed {} · last updated {} · {state} · {source}",
        e.source,
        date(&l.first_install_time),
        date(&l.last_update_time)
    ));
}

pub(super) fn index(p: &Profile) -> BTreeMap<&str, Option<&Package>> {
    let incomplete = p.family != "chromium"
        || p.findings.iter().any(|f| {
            f.kind == "anomaly"
                && (f.code.starts_with("package_")
                    || matches!(
                        f.code,
                        "extension_index_invalid"
                            | "preferences_not_file"
                            | "preferences_too_large"
                    ))
        });
    let mut rows = BTreeMap::new();
    for row in &p.packages {
        let valid = !incomplete
            && matches!(row.state, "matched" | "built_in" | "outside_profile")
            && row.entries.len() == 1
            && !invalid(&row.entries[0]);
        rows.entry(row.id.as_str())
            .and_modify(|v| *v = None)
            .or_insert(valid.then_some(row));
    }
    rows
}

pub(super) fn compare(r: &mut Report) {
    for pair in r.profiles.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        let (old, new) = (index(a), index(b));
        let ids: BTreeSet<_> = old.keys().chain(new.keys()).copied().collect();
        if ids.is_empty() {
            continue;
        }
        let pair_id = format!("{} → {}", a.id, b.id);
        r.findings.push(Finding::info("lifecycle_scope",format!("{pair_id} · input order. Profile identity and chronology unconfirmed. Records do not prove use or that policies are in force.")));
        for id in ids {
            let mut note = |code, text: &str| {
                r.findings
                    .push(Finding::info(code, format!("{pair_id} · {id} · {text}")))
            };
            let (left, right) = match (old.get(id), new.get(id)) {
                (Some(Some(x)), Some(Some(y))) => (*x, *y),
                (Some(Some(_)), None) => {
                    note(
                        "only_first",
                        "Match only in the first copy. Absence from the second does not confirm removal.",
                    );
                    continue;
                }
                (None, Some(Some(_))) => {
                    note(
                        "only_second",
                        "Match only in the second copy. Installation between the copies unconfirmed.",
                    );
                    continue;
                }
                _ => {
                    note(
                        "lifecycle_unresolved",
                        "Incomplete or ambiguous data. No conclusion on installation or removal.",
                    );
                    continue;
                }
            };
            let (x, y) = (&left.entries[0], &right.entries[0]);
            let (Some(u), Some(v)) = (&x.lifecycle, &y.lifecycle) else {
                continue;
            };
            // Outside the profile only the cached manifest version is known.
            let version = |p: &Package, e: &Entry| p.version.clone().or(e.version.clone());
            if version(left, x) != version(right, y) {
                note("version_changed", "Different package version.")
            }
            if let (Some(i), Some(j)) = (&left.tree_sha256, &right.tree_sha256)
                && i != j
            {
                note("tree_changed", "Different package list checksum.")
            }
            // A browser update moves its own components. Only report others.
            if [left, right].iter().any(|p| p.state == "outside_profile")
                && x.declared_path != y.declared_path
            {
                note(
                    "path_changed",
                    "Different recorded path of an add-on outside the profile.",
                );
            }
            if let (Some(i), Some(j)) = (&u.first_install_time, &v.first_install_time)
                && i != j
            {
                note(
                    "installation_changed",
                    "Different first installation time. Continuity of installation not determined.",
                );
            }
            if let (Some(i), Some(j)) = (&u.last_update_time, &v.last_update_time)
                && i != j
            {
                note("update_changed", "Different last update time.");
            }
            if let (Some(i), Some(j)) = (u.reasons(), v.reasons())
                && i != j
            {
                match (i.is_empty(), j.is_empty()) {
                    (true, false) => note(
                        "disable_recorded",
                        "Disable reasons appeared in the second copy.",
                    ),
                    (false, true) => note(
                        "disable_cleared",
                        "The list of disable reasons is empty in the second copy.",
                    ),
                    _ => note("disable_changed", "Different set of disable reasons."),
                }
            }
            if let (Some(i), Some(j)) = (x.location, y.location)
                && i != j
            {
                match (i, j) {
                    (7 | 9, 7 | 9) => {
                        note("policy_changed", "Different policy installation source.")
                    }
                    (_, 7 | 9) => note(
                        "policy_added",
                        "A trace of policy installation appeared in the second copy.",
                    ),
                    (7 | 9, _) => note(
                        "policy_absent",
                        "Only the first copy indicates installation by policy.",
                    ),
                    _ => note("location_changed", "Different installation source."),
                }
            }
            if [x, y].iter().any(|e| e.location.is_none())
                || [u, v].iter().any(|l| {
                    l.first_install_time.is_none()
                        || l.last_update_time.is_none()
                        || l.reasons().is_none()
                })
            {
                note(
                    "lifecycle_partial",
                    "Not all fields were available in both copies. Only common fields were compared.",
                );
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
    use std::{fs, path::Path};
    const ID: &str = "aaaabbbbccccddddeeeeffffgggghhhh";
    const OTHER: &str = "ppppbbbbccccddddeeeeffffgggghhhh";

    fn sample(dir: &Path, id: &str, version: &str, location: i64, reasons: &str) {
        let path = format!("{id}/{version}_0");
        let pkg = dir.join("Extensions").join(&path);
        fs::create_dir_all(&pkg).unwrap();
        fs::write(
            pkg.join("manifest.json"),
            json!({"name":"LAB-OMIT","manifest_version":3,"version":version}).to_string(),
        )
        .unwrap();
        let data = json!({"extensions":{"settings":{(id):{
            "manifest":{"version":version},"path":path,"location":location,
            "first_install_time":"13300000000000000",
            "last_update_time":if version=="1.0"{"13300000000000000"}else{"13300000000000001"},
            "disable_reasons":serde_json::from_str::<serde_json::Value>(reasons).unwrap(),
            "private":"LAB-OMIT"
        }}}});
        fs::write(dir.join("Secure Preferences"), data.to_string()).unwrap();
    }

    fn codes(r: &Report) -> Vec<&'static str> {
        r.findings.iter().map(|f| f.code).collect()
    }

    #[test]
    fn changes_follow_input_order() {
        let root = dir("web20-order");
        let paths = [folder(&root, "A"), folder(&root, "B")];
        sample(&paths[0], ID, "1.0", 1, "[]");
        sample(&paths[1], ID, "2.0", 7, "[65536,2]");
        let r = classify(&paths).unwrap();
        assert_eq!(r.state, "ok");
        assert_eq!(
            codes(&r),
            [
                "lifecycle_scope",
                "version_changed",
                "tree_changed",
                "update_changed",
                "disable_recorded",
                "policy_added"
            ]
        );
        let page = root.0.join("report.html");
        let (sum, _) = r.report(&page, None).unwrap();
        let html = fs::read_to_string(&page).unwrap();
        assert!(html.contains("blocked_by_policy") && !html.contains("LAB-OMIT"));
        let reverse = classify(&[paths[1].clone(), paths[0].clone()]).unwrap();
        assert!(
            codes(&reverse).contains(&"disable_cleared")
                && codes(&reverse).contains(&"policy_absent")
        );
        assert!(reverse.report(&page, Some(&sum)).is_err());
        sample(&paths[0], ID, "1.0", 9, "[2,65536]");
        let r = classify(&paths).unwrap();
        assert!(codes(&r).contains(&"policy_changed") && !codes(&r).contains(&"disable_changed"));
        assert!(r.report(&page, Some(&sum)).is_err());
        assert_eq!(fs::read_to_string(&page).unwrap(), html);
    }

    #[test]
    fn same_name_or_gap_is_not_removal() {
        let root = dir("web20-gap");
        let paths = [folder(&root, "A"), folder(&root, "B"), folder(&root, "C")];
        sample(&paths[0], ID, "1.0", 1, "[]");
        sample(&paths[1], OTHER, "2.0", 9, "[1]");
        fs::write(paths[2].join("Preferences"), "{").unwrap();
        let r = classify(&paths).unwrap();
        assert_eq!(r.state, "anomalies");
        assert_eq!(
            codes(&r),
            [
                "lifecycle_scope",
                "only_first",
                "only_second",
                "lifecycle_scope",
                "only_first"
            ]
        );
        assert!(r.summary().contains("does not confirm removal"));
        sample(&paths[1], ID, "2.0", 9, "[1]");
        let r = classify(&paths).unwrap();
        assert!(
            codes(&r).contains(&"lifecycle_unresolved") && !codes(&r).contains(&"policy_added")
        );
    }

    #[test]
    fn partial_conflicting_and_invalid_records() {
        let root = dir("web20-conflict");
        let paths = [folder(&root, "A"), folder(&root, "B")];
        sample(&paths[0], ID, "1.0", 1, "[]");
        sample(&paths[1], ID, "1.0", 9, "[1]");
        let file = paths[1].join("Secure Preferences");
        let original = fs::read_to_string(&file).unwrap();
        let change = |field: &str, replacement: &str| {
            let changed = original.replace(field, replacement);
            assert_ne!(original, changed);
            fs::write(&file, changed).unwrap();
            classify(&paths).unwrap()
        };
        let r = change("13300000000000000", "13300000000000002");
        assert!(codes(&r).contains(&"installation_changed"));
        let r = change("disable_reasons", "omitted");
        assert!(
            codes(&r).contains(&"lifecycle_partial") && !codes(&r).contains(&"disable_recorded")
        );
        for (field, replacement) in [
            ("[1]", "[1,1]"),
            ("[1]", "[3]"),
            ("[1]", "null"),
            ("[1]", "1"),
            ("[1]", r#"[],"disable_reasons":[1]"#),
            ("[1]", r#"[],"state":1"#),
            ("13300000000000000", "0"),
            ("13300000000000000", "9223372036854775807"),
            (
                r#""last_update_time":"13300000000000000""#,
                r#""last_update_time":"13299999999999999""#,
            ),
            (r#""location":9"#, r#""location":777"#),
        ] {
            let r = change(field, replacement);
            assert_eq!(r.state, "anomalies", "{replacement}");
            assert_eq!(r.profiles[1].packages[0].state, "matched");
            assert!(
                r.profiles[1]
                    .findings
                    .iter()
                    .any(|f| f.code == "lifecycle_invalid")
            );
            assert_eq!(codes(&r), ["lifecycle_scope", "lifecycle_unresolved"]);
        }
    }

    fn outside(dir: &Path, rows: &[(&str, &str, i64, &str)]) {
        let rows: serde_json::Map<_, _> = rows
            .iter()
            .map(|(id, path, location, state)| {
                let mut v = json!({"path":path,"location":location,"manifest":{"version":"1.0"},
                    "first_install_time":"13300000000000000","last_update_time":"13300000000000000"});
                let extra: serde_json::Value = serde_json::from_str(state).unwrap();
                v.as_object_mut()
                    .unwrap()
                    .extend(extra.as_object().unwrap().clone());
                (id.to_string(), v)
            })
            .collect();
        fs::write(
            dir.join("Preferences"),
            json!({"extensions":{"settings":rows}}).to_string(),
        )
        .unwrap();
    }

    #[test]
    fn older_state_format_and_folders_outside_the_profile() {
        let root = dir("web20-older");
        let paths = [folder(&root, "A"), folder(&root, "B")];
        let run = |a: &str, b: &str, x: &str, y: &str| {
            outside(
                &paths[0],
                &[(ID, r"C:\app\1\pdf", 5, r#"{"state":1}"#), (OTHER, x, 8, a)],
            );
            outside(
                &paths[1],
                &[(ID, r"C:\app\2\pdf", 5, r#"{"state":1}"#), (OTHER, y, 8, b)],
            );
            classify(&paths).unwrap()
        };
        let on = r#"{"state":1}"#;
        let off = r#"{"state":0,"disable_reasons":[1]}"#;
        // Browser components do not block the comparison, nor does their move.
        let r = run(on, on, r"E:\x", r"E:\x");
        assert_eq!(codes(&r), ["lifecycle_scope"]);
        assert!(codes(&run(on, off, r"E:\x", r"E:\x")).contains(&"disable_recorded"));
        assert!(codes(&run(off, on, r"E:\x", r"E:\x")).contains(&"disable_cleared"));
        assert!(codes(&run(on, "{\"disable_reasons\":[]}", r"E:\x", r"E:\x")).len() == 1);
        assert_eq!(
            codes(&run(on, on, r"E:\x", r"E:\y")),
            ["lifecycle_scope", "path_changed"]
        );
        // Disabled without a recorded reason stays an open question.
        assert!(codes(&run(on, r#"{"state":0}"#, r"E:\x", r"E:\x")).contains(&"lifecycle_partial"));
        for bad in [
            r#"{"state":1,"disable_reasons":[1]}"#,
            r#"{"state":0,"disable_reasons":[]}"#,
            r#"{"state":2}"#,
            r#"{"state":"1"}"#,
        ] {
            let r = run(on, bad, r"E:\x", r"E:\x");
            assert!(codes(&r).contains(&"lifecycle_unresolved"), "{bad}");
            let hits = r.profiles[1]
                .findings
                .iter()
                .filter(|f| f.code == "lifecycle_invalid");
            assert_eq!(hits.count(), 1, "{bad}");
        }
    }
}
