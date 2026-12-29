//! VIRT-02. Two pinned lab projections, never live WSL commands.
//! Microsoft/WSL 36f874dfc8f52c4f9c95875a6e09f0f6bd5e7d3c:
//! wslservice.idl and LxssUserSession.cpp. Version describes the filesystem.
use super::*;

pub(super) const SCOPE: &str = "difiro.virt-wsl-scope/1";
const VM_MODE: u32 = 8;
const KNOWN_FLAGS: u32 = 15;

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    scope_version: u32,
    scope: Source,
    registrations: Source,
    listing: Source,
    rows: Vec<Decision>,
    uncertain: usize,
}

#[derive(Debug, Serialize)]
struct Entry {
    line: usize,
    profile: String,
    name: String,
    // Laboratory registration ID, not a path.
    registration: String,
    value: String,
}

#[derive(Debug, Serialize)]
struct Decision {
    id: String,
    observed: Entry,
    listed: Entry,
    filesystem_version: String,
    disk_hint: String,
    decision: &'static str,
    reason: &'static str,
}

pub(super) fn identifier(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn entry(line: usize, fields: &[&str]) -> Result<(String, Entry)> {
    let [id, profile, name, registration, value] = *fields else {
        return Err(invalid());
    };
    ensure(
        [id, profile, name, registration]
            .into_iter()
            .all(identifier),
        "Invalid WSL identifier",
    )?;
    check_value(value)?;
    Ok((
        id.into(),
        Entry {
            line,
            profile: profile.into(),
            name: name.into(),
            registration: registration.into(),
            value: value.into(),
        },
    ))
}

fn check_value(value: &str) -> Result<()> {
    if !matches!(value, "-" | "denied" | "wrong-type") {
        number::<u32>(value)?;
    }
    Ok(())
}

fn decide(a: &Entry, b: &Entry, fs: &str, modes: &[&str]) -> (&'static str, &'static str) {
    let unknown = "uncertain";
    if a.profile != b.profile {
        return (unknown, "profile_mismatch");
    }
    if a.name != b.name {
        return (unknown, "name_mismatch");
    }
    if a.registration != b.registration {
        return (unknown, "registration_mismatch");
    }
    mode(&a.value, &b.value, fs, modes)
}

pub(super) fn mode(
    flags: &str,
    listed: &str,
    fs: &str,
    modes: &[&str],
) -> (&'static str, &'static str) {
    let unknown = "uncertain";
    for v in [flags, listed, fs] {
        match v {
            "denied" => return (unknown, "access_denied"),
            "wrong-type" => return (unknown, "wrong_type"),
            _ => (),
        }
    }
    if flags == "-" {
        return (unknown, "missing_flags");
    }
    if listed == "-" {
        return (unknown, "missing_listing_version");
    }
    if fs == "-" {
        return (unknown, "missing_filesystem_version");
    }
    if !matches!(fs, "1" | "2") {
        return (unknown, "unsupported_filesystem");
    }
    let Ok(flags) = flags.parse::<u32>() else {
        return (unknown, "invalid_flags");
    };
    if flags & !KNOWN_FLAGS != 0 {
        return (unknown, "unknown_flags");
    }
    if !matches!(listed, "1" | "2") {
        return (unknown, "unsupported_version");
    }
    let (version, mode) = if flags & VM_MODE != 0 {
        ("2", "wsl2")
    } else {
        ("1", "wsl1")
    };
    if version != listed {
        return (unknown, "version_conflict");
    }
    if !modes.contains(&mode) {
        return (unknown, "outside_scope");
    }
    (mode, "matching_lab_sources")
}

pub(super) fn parse(scope: &Source) -> Result<(u32, Vec<&str>)> {
    let mut rules = scope.tsv.lines();
    let scope_version = number::<u32>(header(&mut rules, SCOPE)?)?;
    let modes: Vec<_> = rules.collect();
    ensure(
        scope_version > 0 && matches!(modes.as_slice(), ["wsl1"] | ["wsl2"] | ["wsl1", "wsl2"]),
        "Invalid WSL scope",
    )?;
    Ok((scope_version, modes))
}

pub(super) fn compare(registrations: Source, listing: Source, scope: Source) -> Result<Report> {
    let (scope_version, modes) = parse(&scope)?;
    ensure(registrations.tsv.len() <= LIMIT, "WSL sample too large")?;
    let mut left = registrations.tsv.lines();
    let mut right = listing.tsv.lines();
    ensure(
        header(&mut left, "difiro.virt-wsl-registration/1")? == "synthetic"
            && header(&mut right, "difiro.virt-wsl-list/1")? == "synthetic",
        "WSL samples are required",
    )?;
    let mut by_id = BTreeMap::new();
    for (i, s) in right.enumerate() {
        let (id, e) = entry(i + 2, &s.split('\t').collect::<Vec<_>>())?;
        ensure(by_id.insert(id, e).is_none(), "Repeated WSL case")?;
    }
    let mut rows = Vec::new();
    for (i, s) in left.enumerate() {
        let fields: Vec<_> = s.split('\t').collect();
        let [base @ .., fs, hint] = fields.as_slice() else {
            return Err(invalid());
        };
        let (id, observed) = entry(i + 2, base)?;
        check_value(fs)?;
        ensure(
            matches!(*hint, "present" | "absent" | "unknown"),
            "Invalid WSL hint",
        )?;
        let listed = by_id.remove(&id).ok_or_else(invalid)?;
        let (decision, reason) = decide(&observed, &listed, fs, &modes);
        rows.push(Decision {
            id,
            observed,
            listed,
            filesystem_version: (*fs).into(),
            disk_hint: (*hint).into(),
            decision,
            reason,
        });
    }
    ensure(
        !rows.is_empty() && by_id.is_empty(),
        "Incomplete WSL sample pairs",
    )?;
    let uncertain = rows.iter().filter(|r| r.decision == "uncertain").count();
    Ok(Report {
        schema: "difiro.virt-wsl/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        scope_version,
        scope,
        registrations,
        listing,
        rows,
        uncertain,
    })
}

impl Report {
    pub(super) fn summary(&self) -> String {
        let mut lines = vec![
            format!(
                "WSL · synthetic samples · scope v{} · uncertain {} of {}",
                self.scope_version,
                self.uncertain,
                self.rows.len()
            ),
            "Start and origin from one computer not confirmed.".into(),
        ];
        for (role, s) in [
            ("Registrations", &self.registrations),
            ("List", &self.listing),
            ("Range", &self.scope),
        ] {
            lines.push(format!("{role} · {} · SHA-256 {}", s.path, s.sha256));
        }
        for r in &self.rows {
            let a = &r.observed;
            let b = &r.listed;
            lines.push(format!(
                "{} · {} · {} · {} / {} / {} (row {}) ↔ {} / {} / {} (row {})",
                r.id,
                r.decision,
                r.reason,
                a.profile,
                a.name,
                a.registration,
                a.line,
                b.profile,
                b.name,
                b.registration,
                b.line
            ));
        }
        lines.join("\n")
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{
        evtx::sample::{dir, write},
        interface::virt_inventory,
    };
    const RULES: &str = include_str!("../../rules/virt/wsl.tsv");
    pub(in crate::virt) const A: &str = "difiro.virt-wsl-registration/1\tsynthetic\nx\tA\tLab\tD1\t7\t2\tpresent\ny\tB\tLab\tD2\t15\t2\tabsent\n";
    pub(in crate::virt) const B: &str =
        "difiro.virt-wsl-list/1\tsynthetic\ny\tB\tLab\tD2\t2\nx\tA\tLab\tD1\t1\n";

    // Independent copy of the 19 VIRT-02 Windows cases. Listing order differs
    // deliberately so that an accidental join by row number breaks the page.
    pub(in crate::virt) fn batch_page(root: &str, version: &'static str) -> (String, String) {
        let cases = [
            ("one", "7", "2", "absent", "A", "Lab", "D1", "1"),
            ("one-disk", "0", "2", "present", "A", "Lab", "D1", "1"),
            ("two", "15", "2", "absent", "A", "Lab", "D1", "2"),
            ("two-disk", "8", "2", "present", "A", "Lab", "D1", "2"),
            ("no-field", "-", "2", "absent", "A", "Lab", "D1", "1"),
            ("no-list", "7", "2", "absent", "A", "Lab", "D1", "-"),
            ("no-version", "-", "2", "absent", "A", "Lab", "D1", "-"),
            ("conflict", "7", "2", "absent", "A", "Lab", "D1", "2"),
            ("reverse", "15", "2", "present", "A", "Lab", "D1", "1"),
            ("profile", "7", "2", "absent", "B", "Lab", "D1", "1"),
            ("name", "7", "2", "absent", "A", "Lab2", "D1", "1"),
            ("future", "16", "2", "absent", "A", "Lab", "D1", "3"),
            ("denied", "7", "2", "unknown", "A", "Lab", "D1", "denied"),
            ("fs-missing", "7", "-", "absent", "A", "Lab", "D1", "1"),
            ("other-id", "7", "2", "absent", "A", "Lab", "D2", "1"),
            (
                "flags-type",
                "wrong-type",
                "2",
                "absent",
                "A",
                "Lab",
                "D1",
                "1",
            ),
            (
                "flags-denied",
                "denied",
                "2",
                "absent",
                "A",
                "Lab",
                "D1",
                "1",
            ),
            ("future-list", "7", "2", "absent", "A", "Lab", "D1", "3"),
            ("fs-legacy", "7", "0", "absent", "A", "Lab", "D1", "1"),
        ];
        let mut left = String::from("difiro.virt-wsl-registration/1\tsynthetic\r\n");
        let mut right = String::from("difiro.virt-wsl-list/1\tsynthetic\r\n");
        for (id, flags, fs, hint, ..) in cases {
            left.push_str(&format!("{id}\tA\tLab\tD1\t{flags}\t{fs}\t{hint}\r\n"));
        }
        for (id, _, _, _, profile, name, reg, mode) in cases.into_iter().rev() {
            right.push_str(&format!("{id}\t{profile}\t{name}\t{reg}\t{mode}\r\n"));
        }
        let input = |path: String, tsv: String| Source {
            path,
            sha256: hash(tsv.as_bytes()),
            tsv,
        };
        let mut report = compare(
            input(format!(r"{root}\virt02-registration.tsv"), left),
            input(format!(r"{root}\virt02-list.tsv"), right),
            input(r"D:\virt-wsl.tsv".into(), RULES.into()),
        )
        .unwrap();
        assert_eq!((report.rows.len(), report.uncertain), (19, 15));
        report.version = version;
        crate::report::derived_page(
            &report,
            "Virtualization and WSL",
            report.state,
            &report.summary(),
            version,
        )
        .unwrap()
    }

    fn run(a: &str, b: &str, s: &str) -> Result<Report> {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root = dir(&format!("wsl-sample-{n}"));
        let files = [("a", a), ("b", b), ("s", s)].map(|(n, t)| {
            (
                write(&root, n, t.as_bytes()).display().to_string(),
                hash(t.as_bytes()),
            )
        });
        let [(a, p), (b, q), (s, r)] = files;
        compare(
            Source::read(&a, &p)?,
            Source::read(&b, &q)?,
            Source::read(&s, &r)?,
        )
    }

    #[test]
    fn flags_not_filesystem_or_disk() {
        let r = run(A, B, RULES).unwrap();
        assert_eq!(r.uncertain, 0);
        assert_eq!(r.rows[0].decision, "wsl1");
        assert_eq!(r.rows[0].listed.line, 3);
        assert_eq!(r.rows[1].decision, "wsl2");
        assert_eq!(r.rows[1].observed.profile, "B");
        for bits in 0..=15 {
            let mode = if bits < 8 { "wsl1" } else { "wsl2" };
            let r = run(
                &A.replace("7", &bits.to_string()),
                &B.replace("D1\t1", if bits < 8 { "D1\t1" } else { "D1\t2" }),
                RULES,
            )
            .unwrap();
            assert_eq!(r.rows[0].decision, mode);
        }
        let r = run(A, B, "difiro.virt-wsl-scope/1\t2\nwsl1\n").unwrap();
        assert_eq!(r.rows[1].reason, "outside_scope");
    }

    #[test]
    fn uncertainty_preserves_reason() {
        for (old, new, why) in [
            ("7", "-", "missing_flags"),
            ("7", "16", "unknown_flags"),
            ("7", "denied", "access_denied"),
            ("7", "wrong-type", "wrong_type"),
            ("7", "8", "version_conflict"),
            ("D1", "D2", "registration_mismatch"),
            ("\tA\t", "\ta\t", "profile_mismatch"),
            ("Lab", "lab", "name_mismatch"),
            ("2\tpresent", "-\tpresent", "missing_filesystem_version"),
            ("2\tpresent", "3\tpresent", "unsupported_filesystem"),
        ] {
            let r = run(&A.replacen(old, new, 1), B, RULES).unwrap();
            assert_eq!(r.uncertain, 1);
            assert_eq!(r.rows[0].reason, why);
        }
        for (new, why) in [
            ("-", "missing_listing_version"),
            ("3", "unsupported_version"),
            ("denied", "access_denied"),
        ] {
            let r = run(A, &B.replace("D1\t1", &format!("D1\t{new}")), RULES).unwrap();
            assert_eq!(r.rows[0].reason, why);
        }
    }

    #[test]
    fn refuses_ambiguous_pairs_and_paths() {
        for bad in ["07", "4294967296", "-1", "1\t0", ""] {
            assert!(run(&A.replace("7", bad), B, RULES).is_err());
        }
        for bad in [
            "../other",
            "C:\\Lab",
            "file:stream",
            "<b>",
            "\\\\server",
            "",
        ] {
            assert!(run(A, &B.replace("Lab", bad), RULES).is_err());
        }
        for bad in [
            B.replace("x\t", "y\t"),
            B.replace("x\t", "z\t"),
            B.lines().take(2).collect::<Vec<_>>().join("\n"),
            B.replace("synthetic", "live"),
        ] {
            assert!(run(A, &bad, RULES).is_err());
        }
        assert!(run(B, A, RULES).is_err());
        assert!(run(&A.replace("x\t", "y\t"), B, RULES).is_err());
        assert!(run(A, B, &RULES.replace("wsl2", "wsl1")).is_err());
    }

    #[test]
    fn pinned_pair_and_report() {
        let root = dir("virt-wsl-page");
        let [a, b, s] = [("a", A), ("b", B), ("s", RULES)]
            .map(|(n, t)| write(&root, n, t.as_bytes()).display().to_string());
        let mut args = vec![
            "virt-inventory".into(),
            format!("{a}|{b}"),
            format!("{}|{}", hash(A.as_bytes()), hash(B.as_bytes())),
            s,
            hash(RULES.as_bytes()),
            "--html".into(),
            root.0.join("wsl.html").display().to_string(),
        ];
        let r = virt_inventory(&args);
        assert_eq!(r.code, 6);
        let page = std::fs::read_to_string(&args[6]).unwrap();
        assert!(page.contains("x · wsl1") && page.contains("difiro.virt-wsl/1"));
        args[5] = "--check".into();
        args.push(r.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        for i in [2, 4] {
            let mut bad = args.clone();
            bad[i] = bad[i].replace(
                &hash(if i == 4 {
                    RULES.as_bytes()
                } else {
                    B.as_bytes()
                }),
                &"0".repeat(64),
            );
            assert_eq!(virt_inventory(&bad).code, 4);
        }
        std::fs::write(&a, A.replace("7", "8")).unwrap();
        assert_eq!(virt_inventory(&args).code, 4);
        args[2] = args[2].replace(&hash(A.as_bytes()), &hash(A.replace("7", "8").as_bytes()));
        assert!(virt_inventory(&args).report_error.is_some());
    }
}
