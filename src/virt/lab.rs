//! Closed projections for synthetic VIRT comparisons.
use super::*;
use std::collections::BTreeSet;

pub(super) fn scope<'a>(
    source: &'a Source,
    schema: &str,
    allowed: &[&str],
) -> Result<(u32, BTreeSet<&'a str>)> {
    let mut lines = source.tsv.lines();
    let version = number::<u32>(header(&mut lines, schema)?)?;
    let mut values = BTreeSet::new();
    ensure(
        version > 0
            && lines.all(|s| allowed.contains(&s) && values.insert(s))
            && !values.is_empty(),
        "Invalid VIRT sample scope",
    )?;
    Ok((version, values))
}

pub(super) fn rows<'a>(
    source: &'a Source,
    schema: &str,
) -> Result<impl Iterator<Item = (usize, &'a str)>> {
    let mut lines = source.tsv.lines();
    ensure(
        header(&mut lines, schema)? == "synthetic" && (1..=64).contains(&lines.clone().count()),
        "A VIRT lab list of 1 to 64 items is required",
    )?;
    Ok((2..).zip(lines))
}

pub(super) fn id(s: &str) -> Result<u16> {
    let id = number(s)?;
    ensure(
        (1..=9999).contains(&id),
        "Invalid number in the VIRT sample",
    )?;
    Ok(id)
}

#[cfg(test)]
pub(super) fn src(s: &str) -> Source {
    Source {
        path: "lab".into(),
        tsv: s.into(),
        sha256: hash(s.as_bytes()),
    }
}

#[cfg(test)]
pub(super) fn integrity(name: &str, inputs: [&str; 3], marker: &str) {
    use crate::{
        evtx::sample::{dir, write},
        interface::virt_inventory,
    };
    let root = dir(name);
    let [a, b, s] = [
        ("first.tsv", inputs[0]),
        ("second.tsv", inputs[1]),
        ("scope.tsv", inputs[2]),
    ]
    .map(|(n, t)| write(&root, n, t.as_bytes()).display().to_string());
    let [x, y, z] = inputs.map(|v| hash(v.as_bytes()));
    let mut args = vec![
        "virt-inventory".into(),
        format!("{a}|{b}"),
        format!("{x}|{y}"),
        s.clone(),
        z,
        "--html".into(),
        root.0.join("report.html").display().to_string(),
    ];
    let r = virt_inventory(&args);
    assert_eq!(r.code, 6);
    let html = std::fs::read_to_string(&args[6]).unwrap();
    assert!(html.contains(marker));
    args[5] = "--check".into();
    args.push(r.report_sha256.unwrap());
    assert_eq!(virt_inventory(&args).code, 6);
    for (p, t) in [a, b, s].into_iter().zip(inputs) {
        let changed = t.replace('\n', "\r\n");
        std::fs::write(&p, &changed).unwrap();
        assert_eq!(virt_inventory(&args).code, 4);
        let mut alt = args.clone();
        for i in [2, 4] {
            alt[i] = alt[i].replace(&hash(t.as_bytes()), &hash(changed.as_bytes()));
        }
        assert!(virt_inventory(&alt).report_error.is_some());
        std::fs::write(p, t).unwrap();
    }
    let fake = html.replace(marker, "tampered");
    std::fs::write(&args[6], &fake).unwrap();
    args[7] = hash(fake.as_bytes());
    assert!(virt_inventory(&args).report_error.is_some());
}

#[cfg(test)]
pub(super) fn joined_integrity(name: &str, data: &[String], markers: [&str; 3]) {
    let split = data.len() - 2;
    use crate::{
        evtx::sample::{dir, write},
        interface::virt_inventory,
    };
    let root = dir(name);
    let page = root.0.join("report.html");
    let paths = data
        .iter()
        .enumerate()
        .map(|(i, s)| {
            write(&root, &format!("{i}.tsv"), s.as_bytes())
                .display()
                .to_string()
        })
        .collect::<Vec<_>>();
    let pins = data.iter().map(|s| hash(s.as_bytes())).collect::<Vec<_>>();
    let mut args = vec![
        "virt-inventory".into(),
        paths[..split].join("|"),
        pins[..split].join("|"),
        paths[split..].join("|"),
        pins[split..].join("|"),
        "--html".into(),
        page.display().to_string(),
    ];
    let reply = virt_inventory(&args);
    assert_eq!(reply.code, 6);
    args[5] = "--check".into();
    args.push(reply.report_sha256.unwrap());
    assert_eq!(virt_inventory(&args).code, 6);
    for (i, pin) in pins.iter().enumerate() {
        let mut wrong = args.clone();
        let slot = if i < split { 2 } else { 4 };
        wrong[slot] = wrong[slot].replace(pin, &"0".repeat(64));
        assert_eq!(virt_inventory(&wrong).code, 4);
    }
    let text = std::fs::read_to_string(&page).unwrap();
    for marker in markers {
        let fake = text.replace(marker, "tampered");
        assert_ne!(fake, text);
        std::fs::write(&page, &fake).unwrap();
        args[7] = hash(fake.as_bytes());
        assert!(virt_inventory(&args).report_error.is_some());
    }
}
