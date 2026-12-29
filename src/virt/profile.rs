//! Two bounded projections of the same HKCU64 view, never two independent sources.
use super::*;

pub(crate) mod linked;
pub(super) mod native;
mod regf;
pub(super) const HEADER: &str = "difiro.virt-wsl-profile/1";
pub(super) const MAX_BYTES: usize = 24576;

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    scope_version: u32,
    scope: Source,
    inventory: Source,
    account: String,
    origin: Origin,
    profile: String,
    comparison: &'static str,
    passes: [Pass; 2],
}
#[derive(Debug, Serialize)]
struct Pass {
    stage: String,
    code: u32,
    rows: Vec<Registration>,
}
#[derive(Debug, Serialize)]
struct Registration {
    source_line: usize,
    registration: String,
    name: String,
    flags: String,
    filesystem_version: String,
}

impl Registration {
    fn has_error(&self, mark: &str) -> bool {
        self.name == mark || self.flags == mark || self.filesystem_version == mark
    }
}

pub(super) fn guid(id: &str) -> bool {
    id.len() == 36
        && id != "00000000-0000-0000-0000-000000000000"
        && id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn normalize(id: &str) -> Option<String> {
    let id = id.strip_prefix('{')?.strip_suffix('}')?;
    guid(id).then(|| id.to_ascii_lowercase())
}

fn value(text: bool, raw: std::result::Result<(u32, Vec<u8>), u32>) -> String {
    let (kind, data) = match raw {
        Err(2) => return "-".into(),
        Err(e) => return format!("!error:{e}"),
        Ok(v) => v,
    };
    if kind != if text { 1 } else { 4 } {
        return "!type".into();
    }
    if !text {
        return match <[u8; 4]>::try_from(data) {
            Ok(b) => u32::from_le_bytes(b).to_string(),
            Err(_) => "!".into(),
        };
    }
    let (units, tail) = data.as_chunks::<2>();
    if !tail.is_empty() || units.last() != Some(&[0, 0]) {
        return "!".into();
    }
    let name: Vec<_> = units[..units.len() - 1]
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();
    String::from_utf16(&name)
        .ok()
        .filter(|s| wsl::identifier(s))
        .unwrap_or_else(|| "!".into())
}

#[cfg(windows)]
fn scan() -> String {
    use std::collections::BTreeSet;
    let mut ids = BTreeSet::new();
    let mut rows = BTreeMap::new();
    let (stage, code) = difiro_disk_space::uninstall::lxss::visit(
        |id| normalize(id).is_some_and(|id| ids.insert(id)),
        |id, [name, flags, fs]| {
            if let Some(key) = normalize(id) {
                rows.insert(
                    key,
                    format!(
                        "{}\t{}\t{}",
                        value(true, name),
                        value(false, flags),
                        value(false, fs)
                    ),
                );
            }
        },
    );
    let mut s = format!("{stage}\t{code}\t{}\n", rows.len());
    for (id, fields) in rows {
        s.push_str(&format!("{id}\t{fields}\n"))
    }
    s
}

#[cfg(windows)]
pub(crate) fn collect(path: &str, scope: &str, pin: &str) -> Result<Report> {
    let scope = Stage::Scope.check(Source::read(scope, pin))?;
    wsl::parse(&scope)?;
    let (source, tool) = observe(path, &scope, HEADER, MAX_BYTES, || {
        let user = difiro_disk_space::profile_sid()?;
        let sid = crate::local_accounts::sid_string(&user).ok_or_else(invalid)?;
        let first = scan();
        let second = scan();
        ensure(
            difiro_disk_space::profile_sid()? == user,
            "Profile changed during the WSL inventory",
        )?;
        Ok(format!("HKCU64\t{sid}\n{first}{second}"))
    })?;
    let report = decode(source, scope)?;
    write_observation(&report.inventory, &tool)?;
    Ok(report)
}
#[cfg(not(windows))]
pub(crate) fn collect(_: &str, _: &str, _: &str) -> Result<Report> {
    Err(Error::Invalid("Acquisition requires Windows".into()))
}

fn gap(v: &str) -> bool {
    matches!(v, "-" | "!" | "!type")
        || v.strip_prefix("!error:")
            .is_some_and(|c| number::<u32>(c).is_ok_and(|n| !matches!(n, 0 | 2)))
}
fn pass(lines: &mut std::str::Lines<'_>, line: &mut usize) -> Result<Pass> {
    let fields = lines
        .next()
        .ok_or_else(invalid)?
        .split('\t')
        .collect::<Vec<_>>();
    let [stage, c, n] = fields[..] else {
        return Err(invalid());
    };
    let code = number(c)?;
    let n = number::<usize>(n)?;
    ensure(
        n <= 64
            && match stage {
                "end" => code == 259,
                "root" => code != 0 && n == 0,
                "child" => code != 0 && n < 64,
                "enum" => code != 0 && code != 259,
                "invalid" => code == 0 && n < 64,
                "limit" => code == 0 && n == 64,
                _ => false,
            },
        "Invalid WSL inventory state",
    )?;
    *line += 1;
    let mut rows = Vec::<Registration>::new();
    for _ in 0..n {
        let fields = lines
            .next()
            .ok_or_else(invalid)?
            .split('\t')
            .collect::<Vec<_>>();
        let [id, name, flags, fs] = fields[..] else {
            return Err(invalid());
        };
        ensure(
            guid(id)
                && id == id.to_ascii_lowercase()
                && rows.last().is_none_or(|r| r.registration.as_str() < id)
                && (gap(name) || wsl::identifier(name))
                && [flags, fs]
                    .iter()
                    .all(|v| gap(v) || number::<u32>(v).is_ok()),
            "Invalid WSL profile entry",
        )?;
        *line += 1;
        rows.push(Registration {
            source_line: *line,
            registration: id.into(),
            name: name.into(),
            flags: flags.into(),
            filesystem_version: fs.into(),
        });
    }
    Ok(Pass {
        stage: stage.into(),
        code,
        rows,
    })
}

pub(super) fn validate_sid(profile: &str) -> Result<()> {
    let ids = profile
        .strip_prefix("S-1-5-21-")
        .ok_or_else(invalid)?
        .split('-')
        .collect::<Vec<_>>();
    ensure(
        ids.len() == 4 && ids.iter().all(|s| number::<u32>(s).is_ok()),
        "Expected the profile user's SID",
    )
}

pub(super) fn decode(inventory: Source, scope: Source) -> Result<Report> {
    let (scope_version, _) = wsl::parse(&scope)?;
    let mut lines = inventory.tsv.lines();
    let (account, origin) = provenance(&mut lines, HEADER, &scope, 325)?;
    let profile = header(&mut lines, "HKCU64")?.to_owned();
    validate_sid(&profile)?;
    let mut line = 3;
    let start = lines.clone();
    let a = pass(&mut lines, &mut line)?;
    let second = lines.clone();
    let b = pass(&mut lines, &mut line)?;
    ensure(lines.next().is_none(), "Excess WSL data")?;
    let comparison = if !start.take(a.rows.len() + 1).eq(second)
        || (a.stage == "child" && matches!(a.code, 2 | 3))
        || a.code == 1018
        || a.rows.iter().any(|r| r.has_error("!error:1018"))
    {
        "changed"
    } else if a.code == 5 || a.rows.iter().any(|r| r.has_error("!error:5")) {
        "denied"
    } else if a.stage == "root" && matches!(a.code, 2 | 3) {
        "root_missing"
    } else if a.stage != "end"
        || a.rows
            .iter()
            .any(|r| gap(&r.name) || gap(&r.flags) || gap(&r.filesystem_version))
    {
        "partial"
    } else if origin.ended_filetime < origin.started_filetime {
        "clock_reversed"
    } else {
        "matching_projection"
    };
    Ok(Report {
        schema: HEADER,
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        scope_version,
        scope,
        inventory,
        account,
        origin,
        profile,
        comparison,
        passes: [a, b],
    })
}

impl Report {
    pub fn summary(&self) -> String {
        let mut s = format!(
            "WSL · HKCU64 · {} · {}\n{} · UTC from {} to {}\nInventory SHA-256 · {}\nTwo reads of the same source. WSL mode and start unconfirmed.",
            self.profile,
            self.comparison,
            self.account,
            self.origin.started_utc,
            self.origin.ended_utc,
            self.inventory.sha256
        );
        for (i, p) in self.passes.iter().enumerate() {
            s.push_str(&format!(
                "\nRead {} · {} {} · entries {}",
                i + 1,
                p.stage,
                p.code,
                p.rows.len()
            ));
            for r in &p.rows {
                s.push_str(&format!(
                    "\n{} · {} · {} · Flags {} · file system version {}",
                    r.source_line, r.registration, r.name, r.flags, r.filesystem_version
                ))
            }
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        evtx::sample::{dir, write},
        interface::virt_inventory,
    };
    const RULES: &str = include_str!("../../rules/virt/wsl.tsv");
    const ONE: &str = "end\t259\t1\nabcdef01-2222-3333-4444-555555555555\tLab\t7\t2\n";
    fn source(tsv: &str) -> Source {
        Source {
            path: "lab.tsv".into(),
            tsv: tsv.into(),
            sha256: hash(tsv.as_bytes()),
        }
    }
    fn sample(a: &str, b: &str) -> String {
        format!(
            "{HEADER}\tnot_elevated\n{VERSION}\t{}\t{}\t10\t20\nHKCU64\tS-1-5-21-1-2-3-1001\n{a}{b}",
            hash(b"tool"),
            hash(RULES.as_bytes())
        )
    }
    fn run(s: &str) -> Result<Report> {
        decode(source(s), source(RULES))
    }
    #[test]
    fn bounded_fields_and_ids() {
        let text = |s: &str| {
            value(
                true,
                Ok((1, s.encode_utf16().flat_map(u16::to_le_bytes).collect())),
            )
        };
        assert_eq!(text("Lab\0"), "Lab");
        assert_eq!(text(&format!("{}\0", "a".repeat(64))), "a".repeat(64));
        for v in [
            "Lab",
            "Lab\0hidden\0",
            "../disk\0",
            "a\tb\0",
            "\0",
            &format!("{}\0", "a".repeat(65)),
        ] {
            assert_eq!(text(v), "!")
        }
        for raw in [vec![0], vec![0, 216, 0, 0], vec![0, 0, 0]] {
            assert_eq!(value(true, Ok((1, raw))), "!")
        }
        assert_eq!(value(true, Ok((2, vec![]))), "!type");
        assert_eq!(value(false, Ok((4, vec![255; 4]))), "4294967295");
        assert_eq!(value(false, Ok((4, vec![0; 5]))), "!");
        assert_eq!(value(false, Err(2)), "-");
        assert_eq!(value(true, Err(5)), "!error:5");
        assert_eq!(value(true, Err(234)), "!error:234");
        assert_eq!(
            normalize("{ABCDEF01-2222-3333-4444-555555555555}").unwrap(),
            "abcdef01-2222-3333-4444-555555555555"
        );
        for bad in [
            "{00000000-0000-0000-0000-000000000000}",
            "{..\\disk}",
            "abcdef01-2222-3333-4444-555555555555",
            "{abcdef01-2222-3333-4444-55555555555/}",
        ] {
            assert!(normalize(bad).is_none())
        }
    }

    #[test]
    fn profile_coverage_and_change() {
        for (stage, state) in [
            ("root\t2\t0\n", "root_missing"),
            ("root\t5\t0\n", "denied"),
            ("child\t2\t0\n", "changed"),
            ("end\t259\t0\n", "matching_projection"),
            ("enum\t234\t0\n", "partial"),
            ("invalid\t0\t0\n", "partial"),
            (ONE, "matching_projection"),
        ] {
            let r = run(&sample(stage, stage)).unwrap();
            assert_eq!(r.comparison, state);
            assert_eq!(r.state, "incomplete");
            assert_eq!(r.vm_execution, "not_established");
        }
        for (v, c) in [
            ("!type", "partial"),
            ("-", "partial"),
            ("!error:5", "denied"),
            ("!error:1018", "changed"),
            ("!error:234", "partial"),
        ] {
            let line = ONE.replace("\t7\t", &format!("\t{v}\t"));
            assert_eq!(run(&sample(&line, &line)).unwrap().comparison, c);
        }
        let r = run(&sample(ONE, &ONE.replace("\t7\t", "\t15\t"))).unwrap();
        assert_eq!(r.comparison, "changed");
        assert_eq!(r.passes[0].rows[0].source_line, 5);
        assert_eq!(r.passes[1].rows[0].source_line, 7);
        assert_eq!(r.passes[1].rows[0].flags, "15");
        assert_eq!(
            run(&sample(ONE, ONE).replace("\t10\t20", "\t20\t10"))
                .unwrap()
                .comparison,
            "clock_reversed"
        );
    }

    #[test]
    fn rejects_invalid_profile_and_rows() {
        let ok = sample(ONE, ONE);
        let row = ONE.lines().nth(1).unwrap();
        for bad in [
            ok.replace("HKCU64", "HKLM64"),
            ok.replace("1001", "01"),
            ok.replace("1001", "4294967296"),
            ok.replace(VERSION, "0.1.0-lab.324"),
            ok.replace("Lab", "..\\Lab"),
            ok.replace("Lab", "!error:2"),
            ok.replace("abcdef", "ABCDEF"),
            ok.replace("\t7\t", "\t07\t"),
            ok.replace("end\t259", "root\t2"),
            ok.replace("end\t259\t1", "limit\t0\t1"),
            sample("end\t259\t65\n", ONE),
            sample(ONE, ""),
            sample(&format!("end\t259\t2\n{row}\n{row}\n"), ONE),
            format!("{ok}extra\n"),
        ] {
            assert!(run(&bad).is_err(), "{bad}");
        }
        let mut full = "limit\t0\t64\n".to_string();
        for i in 1..=64 {
            full.push_str(&format!(
                "{i:08x}-2222-3333-4444-555555555555\t{}\t4294967295\t4294967295\n",
                "x".repeat(64)
            ))
        }
        let text = sample(&full, &full);
        assert!(text.len() > LIMIT && text.len() <= MAX_BYTES);
        assert_eq!(run(&text).unwrap().comparison, "partial");
    }

    #[test]
    fn profile_pins_and_html() {
        let root = dir("virt-profile-page");
        let text = sample(ONE, ONE);
        let [input, rules] = [("in", text.as_str()), ("scope", RULES)]
            .map(|(n, t)| write(&root, n, t.as_bytes()).display().to_string());
        let mut args = vec![
            "virt-inventory".into(),
            input,
            hash(text.as_bytes()),
            rules,
            hash(RULES.as_bytes()),
            "--html".into(),
            root.0.join("profile.html").display().to_string(),
        ];
        let r = virt_inventory(&args);
        assert_eq!(r.code, 6);
        let page = std::fs::read_to_string(&args[6]).unwrap();
        assert!(
            page.contains("Flags 7")
                && page.contains(HEADER)
                && page.contains("matching_projection")
        );
        args[5] = "--check".into();
        args.push(r.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        for i in [2, 4, 7] {
            let mut bad = args.clone();
            bad[i] = "0".repeat(64);
            assert_eq!(virt_inventory(&bad).code, 4)
        }
        let fake = page.replace("Flags 7", "Flags 15");
        args[6] = write(&root, "fake.html", fake.as_bytes())
            .display()
            .to_string();
        args[7] = hash(fake.as_bytes());
        assert_eq!(virt_inventory(&args).code, 4);
    }
}

#[cfg(test)]
mod pairing {
    mod hive_tests;
    use super::*;
    use crate::{
        evtx::sample::{dir, write},
        interface::virt_inventory,
    };
    const RULES: &str = include_str!("../../rules/virt/wsl.tsv");
    const SID: &str = "S-1-5-21-1-2-3-1001";
    const A: &str = "aaaaaaaa-2222-3333-4444-555555555555";
    const B: &str = "bbbbbbbb-2222-3333-4444-555555555555";
    fn profile() -> String {
        let pass = format!("end\t259\t2\n{A}\tOne\t7\t2\n{B}\tTwo\t15\t2\n");
        format!(
            "{HEADER}\tnot_elevated\n0.1.0-lab.325\t{}\t{}\t10\t20\nHKCU64\t{SID}\n{pass}{pass}",
            hash(b"tool"),
            hash(RULES.as_bytes())
        )
    }
    fn listing() -> String {
        format!("difiro.virt-wsl-lab/1\t{SID}\n{B}\tTwo\t2\n{A}\tOne\t1\n")
    }
    fn run(a: &str, b: &str) -> Result<serde_json::Value> {
        let src = |s: &str| Source {
            path: "fixture".into(),
            sha256: hash(s.as_bytes()),
            tsv: s.into(),
        };
        let r = linked::compare(decode(src(a), src(RULES))?, src(b))?;
        let model = serde_json::to_value(r).unwrap();
        assert_eq!(model["listing_independence"], "not_established");
        Ok(model)
    }

    #[test]
    fn registration_lines_and_gaps() {
        let a = profile();
        let b = listing();
        let m = run(&a, &b).unwrap();
        assert_eq!(m["uncertain"], 0);
        assert_eq!(m["state"], "incomplete");
        assert_eq!(m["station_link"], "not_established");
        for (i, mode, lines, line) in [(0, "wsl1", [5, 8], 3), (1, "wsl2", [6, 9], 2)] {
            let r = &m["rows"][i];
            assert_eq!(r["decision"], mode);
            assert_eq!(r["pass_lines"], serde_json::json!(lines));
            assert_eq!(r["listed"]["source_line"], line);
        }
        let no_a = b.replace(A, "cccccccc-2222-3333-4444-555555555555");
        let m = run(&a, &no_a).unwrap();
        assert_eq!(m["uncertain"], 2);
        assert_eq!(m["rows"][0]["reason"], "missing_listing");
        assert_eq!(m["rows"][2]["reason"], "missing_registration");
        assert_eq!(m["rows"][2]["pass_lines"], serde_json::json!([null, null]));
        let empty = b.lines().next().unwrap();
        assert_eq!(run(&a, empty).unwrap()["uncertain"], 2);
    }

    #[test]
    fn no_match_after_change() {
        for (a, why) in [
            (profile().replacen("One", "Other", 1), "changed"),
            (profile().replacen("\t7\t", "\t15\t", 1), "changed"),
            (profile().replace("\t7\t", "\t-\t"), "partial"),
            (profile().replace("\t7\t", "\t!error:5\t"), "denied"),
            (profile().replace("\t10\t20", "\t21\t20"), "clock_reversed"),
        ] {
            let m = run(&a, &listing()).unwrap();
            assert_eq!(m["uncertain"], 2);
            assert_eq!(m["rows"][1]["reason"], why);
        }
        let a = profile()
            .replacen("end\t259\t2", "end\t259\t1", 1)
            .replacen(&format!("{A}\tOne\t7\t2\n"), "", 1);
        let m = run(&a, &listing()).unwrap();
        assert_eq!(m["rows"][0]["pass_lines"], serde_json::json!([null, 7]));
        assert_eq!(m["rows"][0]["reason"], "changed");
    }

    #[test]
    fn mismatches_and_invalid_listing() {
        for (b, why) in [
            (listing().replace("1001", "1002"), "profile_mismatch"),
            (listing().replace("One", "one"), "name_mismatch"),
            (listing().replace("Two", "ONE"), "ambiguous_name"),
            (listing().replace("One\t1", "One\t2"), "version_conflict"),
            (
                listing().replace("One\t1", "One\t-"),
                "missing_listing_version",
            ),
        ] {
            let m = run(&profile(), &b).unwrap();
            assert_eq!(m["rows"][0]["decision"], "uncertain");
            assert_eq!(m["rows"][0]["reason"], why);
        }
        for b in [
            listing().replace(B, A),
            listing().replace(A, &A.to_uppercase()),
            listing().replace("1001", "0001"),
            listing().replace("One", "../x"),
            listing().replace("One\t1", "One\t01"),
            listing().replace("lab/1", "list/1"),
        ] {
            assert!(run(&profile(), &b).is_err());
        }
        let mut b = format!("difiro.virt-wsl-lab/1\t{SID}\n");
        for i in 1..=64 {
            b.push_str(&format!("{i:08x}-2222-3333-4444-555555555555\tX{i}\t1\n"));
        }
        assert_eq!(run(&profile(), &b).unwrap()["uncertain"], 66);
        assert!(run(&profile(), &format!("{b}{A}\tOne\t1\n")).is_err());
    }

    fn reject_promoted_listing(args: &[String], page: &str, digest: &str) {
        use crate::report::escape;
        let field = r#""listing_independence":"not_established""#;
        let label = "WSL list independence · not_established";
        let json = page
            .split_once(r#"<pre id="manifest">"#)
            .unwrap()
            .1
            .split_once("</pre>")
            .unwrap()
            .0;
        assert_eq!(json.matches(&escape(field)).count(), 1);
        assert_eq!(page.matches(label).count(), 1);
        // Work from the serialized model, including non-ASCII and escaped paths.
        let model = virt_inventory(&args[..5]).result.unwrap();
        let data = serde_json::to_string(&model).unwrap();
        assert_eq!(hash(data.as_bytes()), digest);
        for replacement in [
            r#""listing_independence":"established""#,
            r#""listing_independence":true"#,
        ] {
            let altered = data.replace(field, replacement);
            let fake = page
                .replace(&escape(&data), &escape(&altered))
                .replace(digest, &hash(altered.as_bytes()))
                .replace(label, "WSL list independence · established");
            assert!(fake.contains(&escape(replacement)));
            let mut verify = args.to_owned();
            verify[7] = hash(fake.as_bytes());
            std::fs::write(&args[6], fake).unwrap();
            assert_eq!(virt_inventory(&verify).code, 4);
        }
        std::fs::write(&args[6], page).unwrap();
        assert_eq!(virt_inventory(args).code, 6);
    }

    #[test]
    fn linked_report_pins() {
        let root = dir("virt-linked-report");
        let [(a, p), (b, q), (s, t)] = [
            ("profile", profile()),
            ("lab", listing()),
            ("scope", RULES.into()),
        ]
        .map(|(n, v)| {
            (
                write(&root, n, v.as_bytes()).display().to_string(),
                hash(v.as_bytes()),
            )
        });
        let mut args = vec![
            "virt-inventory".into(),
            format!("{a}|{b}"),
            format!("{p}|{q}"),
            s,
            t,
            "--html".into(),
            root.0.join("pair.html").display().to_string(),
        ];
        let r = virt_inventory(&args);
        assert_eq!(r.code, 6);
        let page = std::fs::read_to_string(&args[6]).unwrap();
        for required in [
            "difiro.virt-wsl-linked/1",
            &p,
            &q,
            "read 1 · 5",
            "read 2 · 8",
            "list 3",
            "wsl1 · matching_lab_sources",
        ] {
            assert!(page.contains(required), "{required}");
        }
        args[5] = "--check".into();
        args.push(r.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        reject_promoted_listing(&args, &page, &r.report_manifest_sha256.unwrap());
        for pin in [&p, &q] {
            let mut bad = args.clone();
            bad[2] = bad[2].replace(pin, &"0".repeat(64));
            assert_eq!(virt_inventory(&bad).code, 4);
        }
        let changed = listing().replace("One\t1", "One\t2");
        std::fs::write(b, &changed).unwrap();
        args[2] = format!("{p}|{}", hash(changed.as_bytes()));
        assert!(virt_inventory(&args).report_error.is_some());
    }
    const DISKS: &str = include_str!("../../rules/virt/disks.tsv");
    const FILES: &str = "difiro.virt-wsl-disks/1\tsynthetic\nVolA\tImport\tcustom.vhdx\tF1\nVolA\tLegacy\text4.vhdx\tF2\nVolB\tImport\tcustom.vhdx\tF1\n";
    fn locations() -> String {
        format!(
            "difiro.virt-wsl-locations/1\tsynthetic\n{SID}\t{B}\tTwo\twsl2\tVolB\tImport\tcustom.vhdx\n{SID}\t{A}\tOne\twsl2\tVolA\tLegacy\text4.vhdx\nS-1-5-21-1-2-3-1002\t{B}\tTwo\twsl2\tVolA\tImport\tcustom.vhdx\n"
        )
    }
    fn join(inputs: [&str; 6]) -> serde_json::Value {
        let [a, b, c, d, s, t] = inputs.map(|v| Source {
            tsv: v.into(),
            path: "lab".into(),
            sha256: hash(v.as_bytes()),
        });
        let p = linked::compare(decode(a, s).unwrap(), b).unwrap();
        let sample = disks::compare(c, d, t).unwrap();
        let model = serde_json::to_value(disks::joined::Joined::new(p, sample)).unwrap();
        assert_eq!(model["profile"]["listing_independence"], "not_established");
        model
    }
    // Regression pins of the English pages. The wording changed in lab.374.
    #[test]
    fn supplemental_wsl_reports() {
        let src = |path: &str, text: &str| Source {
            path: path.into(),
            sha256: hash(text.as_bytes()),
            tsv: text.into(),
        };
        let check = |json: String, summary: String, pins: [&str; 2]| {
            let normalized = json.replace(
                &format!(r#""version":"{VERSION}""#),
                r#""version":"0.1.0-lab.370""#,
            );
            assert_eq!(hash(normalized.as_bytes()), pins[0]);
            assert_eq!(hash(summary.as_bytes()), pins[1]);
        };
        let cap = profile().replace(&hash(b"tool"), &"a".repeat(64));
        let pair = |root: &str, a: &str, b: &str| {
            let c = decode(
                src(&format!(r"{root}\{a}.tsv"), &cap),
                src(r"D:\virt-wsl.tsv", RULES),
            )
            .unwrap();
            linked::compare(c, src(&format!(r"{root}\{b}.tsv"), &listing())).unwrap()
        };
        let root = r"C:\Users\labtest\lab-virt-24-42";
        let p = pair(root, "virt02-synthetic-profile", "virt02-synthetic-lab");
        check(
            serde_json::to_string(&p).unwrap(),
            p.summary(),
            [
                "fcee23e5082a4cafef5f9d0bb6b036ebd27b905bab8c9196d160dabd4ea956c5",
                "2e8fbe7d9f2a52cc4a6ba41f40df4cc2cb5b21e1619cc3094b123b619c57bd37",
            ],
        );
        let joined = |folder: &str| {
            let table = |tag: &str, text: &str| {
                src(
                    &format!(r"{folder}\virt03-linked-{tag}.tsv"),
                    &text.replace('\n', "\r\n"),
                )
            };
            let sample = disks::compare(
                table("locations", &locations()),
                table("disks", FILES),
                src(r"D:\virt-disks.tsv", DISKS),
            )
            .unwrap();
            disks::joined::Joined::new(
                pair(folder, "virt03-linked-capture", "virt03-linked-list"),
                sample,
            )
        };
        let d = joined(root);
        check(
            serde_json::to_string(&d).unwrap(),
            d.summary(),
            [
                "06cdd14412c46926c7fd8567853b303a11a0bb4bfbb3bf24ccbaa1ae09d62513",
                "0b810a193944d94d3dc9a2dafcc680f35b6510a2c561da4166bb37fa4050615d",
            ],
        );
        let other = joined(r"C:\Users\labtest\lab-virt-42-24");
        assert_ne!(other.summary(), d.summary());
        assert_ne!(
            serde_json::to_vec(&other).unwrap(),
            serde_json::to_vec(&d).unwrap()
        );
    }

    #[test]
    fn disk_identity_and_evidence() {
        let m = join([
            &profile(),
            &listing(),
            &locations().replace(B, &B.to_uppercase()),
            FILES,
            RULES,
            DISKS,
        ]);
        assert_eq!(m["matches"], 1);
        assert_eq!(m["without_location"], serde_json::json!([]));
        for (i, d, lines, l, decision, reason) in [
            (0, 4, [6, 9], 2, "wsl2", "matching_lab_location"),
            (1, 3, [5, 8], 3, "wsl1", "mode_conflict"),
            (2, 2, [0, 0], 0, "uncertain", "profile_mismatch"),
        ] {
            let r = &m["rows"][i];
            assert_eq!(r["reason"], reason);
            assert_eq!(r["disk_line"], d);
            assert_eq!(r["evidence"]["pass_lines"], serde_json::json!(lines));
            assert_eq!(r["evidence"]["listing_line"], l);
            assert_eq!(r["evidence"]["decision"], decision);
        }
    }

    #[test]
    fn disk_claim_is_never_enough() {
        for (a, b, c, reason) in [
            (
                profile().replacen("One", "Other", 1),
                listing(),
                locations(),
                "changed",
            ),
            (
                profile().replace("\t7\t", "\t!error:5\t"),
                listing(),
                locations(),
                "denied",
            ),
            (
                profile(),
                listing().replace("1001", "1002"),
                locations(),
                "profile_mismatch",
            ),
            (
                profile(),
                listing().replace("Two\t2", "Two\t1"),
                locations(),
                "version_conflict",
            ),
            (
                profile(),
                listing().lines().next().unwrap().into(),
                locations(),
                "missing_listing",
            ),
            (
                profile(),
                listing(),
                locations().replace("Two", "one"),
                "name_mismatch",
            ),
            (
                profile(),
                listing(),
                locations().replace("wsl2", "uncertain"),
                "uncertain_mode",
            ),
            (
                profile(),
                listing(),
                locations().replace(B, "cccccccc-2222-3333-4444-555555555555"),
                "unknown_registration",
            ),
        ] {
            let m = join([&a, &b, &c, FILES, RULES, DISKS]);
            assert_eq!(m["matches"], 0);
            assert_eq!(m["rows"][0]["reason"], reason);
        }
    }
    #[test]
    fn disk_scopes_and_unpaired_rows() {
        let restricted = RULES.replace("wsl2\n", "");
        let pinned = profile().replace(&hash(RULES.as_bytes()), &hash(restricted.as_bytes()));
        let m = join([&pinned, &listing(), &locations(), FILES, &restricted, DISKS]);
        assert_eq!(m["matches"], 0);
        assert_eq!(m["rows"][0]["evidence"]["reason"], "outside_scope");
        let m = join([
            &profile(),
            &listing(),
            &locations(),
            FILES,
            RULES,
            &DISKS.replace("VolB\n", ""),
        ]);
        assert_eq!(m["matches"], 0);
        assert_eq!(m["rows"][0]["disk_line"], 0);
        assert_eq!(m["rows"][3]["reason"], "outside_scope");
        assert!(m["rows"][3]["evidence"].is_null());
        let c = locations().lines().take(2).collect::<Vec<_>>().join("\n");
        let m = join([
            &profile(),
            &listing(),
            &c,
            &FILES.replace("VolB", "VolC"),
            RULES,
            DISKS,
        ]);
        assert_eq!(
            m["without_location"],
            serde_json::json!([{"profile":SID,"registration":A}])
        );
        assert_eq!(m["rows"][0]["reason"], "missing_disk");
        assert_eq!(m["rows"].as_array().unwrap().len(), 4);
    }
    #[test]
    fn disk_six_pins_and_html() {
        let root = dir("virt-six");
        let contents = [
            profile(),
            listing(),
            locations(),
            FILES.into(),
            RULES.into(),
            DISKS.into(),
        ];
        let files = std::array::from_fn::<_, 6, _>(|i| {
            write(&root, &format!("s{i}"), contents[i].as_bytes())
                .display()
                .to_string()
        });
        let pins = contents.each_ref().map(|s| hash(s.as_bytes()));
        let mut args = vec![
            "virt-inventory".into(),
            files[..4].join("|"),
            pins[..4].join("|"),
            files[4..].join("|"),
            pins[4..].join("|"),
            "--html".into(),
            root.0.join("report.html").display().to_string(),
        ];
        let reply = virt_inventory(&args);
        assert_eq!(reply.code, 6);
        let html = std::fs::read_to_string(&args[6]).unwrap();
        assert!(
            html.contains("2 ↔ 4 · matching_lab_location")
                && html.contains("reads 6 and 9 · list 2")
        );
        args[5] = "--check".into();
        args.push(reply.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        reject_promoted_listing(&args, &html, &reply.report_manifest_sha256.unwrap());
        for i in 0..6 {
            let changed = contents[i].replace('\n', "\r\n");
            std::fs::write(&files[i], &changed).unwrap();
            assert_eq!(virt_inventory(&args).code, 4);
            let mut alt = args.clone();
            let j = if i < 4 { 2 } else { 4 };
            alt[j] = alt[j].replace(&pins[i], &hash(changed.as_bytes()));
            assert_eq!(virt_inventory(&alt).code, 4);
            std::fs::write(&files[i], &contents[i]).unwrap();
        }
        let fake = html.replace("mode_conflict", "matching_lab_location");
        std::fs::write(&args[6], &fake).unwrap();
        args[7] = hash(fake.as_bytes());
        assert!(virt_inventory(&args).report_error.is_some());
    }
}
