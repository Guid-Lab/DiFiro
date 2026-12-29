//! Synthetic catalogs and optional two-field snippet. Never follow embedded references.
use super::*;
use std::collections::BTreeSet;

pub(super) const SCOPE: &str = "difiro.virt-vmware-scope/1";
const CONFIGS: &str = "difiro.virt-vmware-configs/1";
const HISTORY: &str = "difiro.virt-vmware-history/1";

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    scope_version: u32,
    scope: Source,
    configs: Source,
    history: Source,
    rows: Vec<Comparison>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fragment: Option<Fragment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<Origin>,
}

#[derive(Debug, Serialize)]
struct Comparison {
    identity: String,
    config_line: usize,
    history_line: usize,
    clone_source_line: usize,
    reason: &'static str,
}
struct Record<'a> {
    line: usize,
    product: &'a str,
    config: &'a str,
    disk: &'a str,
    directory: &'a str,
    parent: Option<&'a str>,
}

fn product(s: &str) -> bool {
    matches!(s, "workstation" | "player")
}
fn identity(s: &str) -> bool {
    (1..=16).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

type Catalog<'a> = BTreeMap<&'a str, Record<'a>>;
fn catalog(source: &Source, history: bool) -> Result<Catalog<'_>> {
    let mut lines = source.tsv.lines();
    ensure(
        header(&mut lines, if history { HISTORY } else { CONFIGS })? == "synthetic",
        "A VMware lab list is required",
    )?;
    let mut records = BTreeMap::new();
    for (i, line) in lines.enumerate() {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [kind, id, config, disk, directory, rest @ ..] = fields.as_slice() else {
            return Err(invalid());
        };
        let parent = match (history, rest) {
            (false, []) | (true, ["-"]) => None,
            (true, [p]) if identity(p) => Some(*p),
            _ => return Err(invalid()),
        };
        ensure(
            product(kind)
                && identity(id)
                && wsl::identifier(config)
                && config.ends_with(".vmx")
                && wsl::identifier(disk)
                && disk.ends_with(".vmdk")
                && wsl::identifier(directory),
            "Invalid VMware label",
        )?;
        let row = Record {
            line: i + 2,
            product: kind,
            config,
            disk,
            directory,
            parent,
        };
        ensure(
            records.insert(*id, row).is_none(),
            "Repeated VMware identifier",
        )?;
    }
    Ok(records)
}

fn check_parents(configs: &Catalog, history: &Catalog) -> Result<()> {
    for &id in history.keys() {
        let mut current = id;
        let mut seen = BTreeSet::new();
        while let Some(h) = history.get(current) {
            let Some(parent) = h.parent else { break };
            let source = configs.get(parent).ok_or_else(invalid)?;
            ensure(
                seen.insert(current) && source.product == h.product,
                "Cycle or foreign VMware clone source",
            )?;
            current = parent;
        }
    }
    Ok(())
}

fn ambiguous(catalog: &Catalog, row: &Record) -> bool {
    catalog.values().any(|other| {
        other.line != row.line
            && other.directory.eq_ignore_ascii_case(row.directory)
            && other.config.eq_ignore_ascii_case(row.config)
    })
}

#[derive(Debug, Serialize)]
struct Fragment {
    selection: Source,
    selection_version: u32,
    source: Source,
    identity: String,
    config_line: usize,
    present_line: usize,
    disk_line: usize,
    disk: String,
    status: &'static str,
    comparison: &'static str,
    history_line: usize,
    history_comparison: &'static str,
}

fn disk_label(value: &str) -> bool {
    value.strip_suffix(".vmdk").is_some_and(|name| {
        (1..=16).contains(&name.len())
            && name.as_bytes()[0].is_ascii_alphabetic()
            && name.bytes().all(|c| c.is_ascii_alphanumeric())
    })
}

fn inspect_fragment(
    source: Source,
    selection: Source,
    configs: &Catalog,
    history: &Catalog,
    rows: &[Comparison],
) -> Result<Fragment> {
    let mut lines = selection.tsv.lines();
    let selection_version = number::<u32>(header(&mut lines, "difiro.virt-vmx-selection/1")?)?;
    let fields = lines
        .next()
        .ok_or_else(invalid)?
        .split('\t')
        .collect::<Vec<_>>();
    let [kind, id, name] = fields[..] else {
        return Err(invalid());
    };
    let config = configs.get(id).ok_or_else(invalid)?;
    let row = rows.iter().find(|r| r.identity == id).ok_or_else(invalid)?;
    ensure(
        selection_version > 0
            && lines.next().is_none()
            && kind == config.product
            && name == config.config
            && !matches!(
                row.reason,
                "outside_scope" | "ambiguous_config" | "ambiguous_history" | "product_conflict"
            ),
        "Ambiguous or mismatched VMX configuration selection",
    )?;
    let mut present = None;
    let mut present_line = 0;
    let mut disk_line = 0;
    let mut disk = "-";
    for (i, line) in source.tsv.lines().enumerate() {
        let (field, value) = line.split_once(" = \"").ok_or_else(invalid)?;
        let value = value.strip_suffix('"').ok_or_else(invalid)?;
        match field {
            "scsi0:0.present" if present.is_none() && matches!(value, "TRUE" | "FALSE") => {
                present = Some(value == "TRUE");
                present_line = i + 1;
            }
            "scsi0:0.fileName" if disk_line == 0 && disk_label(value) => {
                disk = value;
                disk_line = i + 1;
            }
            _ => return Err(invalid()),
        }
    }
    let status = match (disk_line, present) {
        (0, None) => return Err(invalid()),
        (0, _) => "missing_disk",
        (_, None) => "unknown_presence",
        (_, Some(false)) => "disabled",
        (_, Some(true)) => "declared",
    };
    let compare_label = |reference: &str| {
        if disk_line == 0 {
            "no_label"
        } else if disk == reference {
            "same_label"
        } else {
            "label_conflict"
        }
    };
    Ok(Fragment {
        selection_version,
        identity: id.into(),
        config_line: config.line,
        present_line,
        disk_line,
        disk: disk.into(),
        status,
        comparison: compare_label(config.disk),
        history_line: row.history_line,
        history_comparison: history
            .get(id)
            .map_or("no_history", |r| compare_label(r.disk)),
        selection,
        source,
    })
}

// DiFiro's lab projection, never a parser for raw VMware logs.
#[derive(Debug, Serialize)]
struct Origin {
    source: Source,
    product_origin: &'static str,
    rows: Vec<Declaration>,
}

#[derive(Debug, Serialize)]
struct Declaration {
    identity: String,
    source_line: usize,
    history_line: usize,
    declared: String,
    history_product: String,
    comparison: &'static str,
}

fn inspect_origin(source: Source, history: &Catalog, kinds: &BTreeSet<&str>) -> Result<Origin> {
    let mut lines = source.tsv.lines();
    ensure(
        header(&mut lines, "difiro.virt-vmware-origin/1")? == "synthetic",
        "A VMware metadata sample is required",
    )?;
    let mut seen = BTreeSet::new();
    let mut rows = Vec::new();
    for (index, line) in lines.enumerate() {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [id, "vmware.log", "17.6.1", "24319023", declared] = fields[..] else {
            return Err(invalid());
        };
        let h = history.get(id).ok_or_else(invalid)?;
        ensure(
            seen.insert(id) && (declared == "-" || product(declared)),
            "Invalid VMware product declaration",
        )?;
        let comparison = match declared {
            "-" => "undeclared",
            p if p != h.product => "product_conflict",
            p if !kinds.contains(p) => "outside_scope",
            _ => "same_declaration",
        };
        rows.push(Declaration {
            identity: id.into(),
            source_line: index + 2,
            history_line: h.line,
            declared: declared.into(),
            history_product: h.product.into(),
            comparison,
        });
    }
    ensure(
        !rows.is_empty() && rows.len() == history.len(),
        "Incomplete VMware metadata list",
    )?;
    Ok(Origin {
        source,
        product_origin: "unresolved",
        rows,
    })
}

pub(super) fn compare_origin(
    configs: Source,
    history: Source,
    scope: Source,
    source: Source,
) -> Result<Report> {
    compare_inputs(configs, history, scope, None, Some(source))
}

pub(super) fn compare(
    configs: Source,
    history: Source,
    scope: Source,
    snippet: Option<(Source, Source)>,
) -> Result<Report> {
    compare_inputs(configs, history, scope, snippet, None)
}

fn compare_inputs(
    configs: Source,
    history: Source,
    scope: Source,
    snippet: Option<(Source, Source)>,
    metadata: Option<Source>,
) -> Result<Report> {
    let mut lines = scope.tsv.lines();
    let scope_version = number::<u32>(header(&mut lines, SCOPE)?)?;
    let mut kinds = BTreeSet::new();
    ensure(
        scope_version > 0 && lines.all(|s| product(s) && kinds.insert(s)) && !kinds.is_empty(),
        "Invalid VMware scope",
    )?;
    let c = catalog(&configs, false)?;
    let h = catalog(&history, true)?;
    ensure(
        !c.is_empty() || !h.is_empty(),
        "Both VMware lists are missing",
    )?;
    check_parents(&c, &h)?;
    let ids = c.keys().chain(h.keys()).copied().collect::<BTreeSet<_>>();
    let mut rows = Vec::new();
    for id in ids {
        let a = c.get(id);
        let b = h.get(id);
        let parent = b.and_then(|r| r.parent).and_then(|p| c.get(p));
        // A narrower scope cannot convert an existing conflict into a match.
        let reason = match (a, b) {
            (Some(x), Some(y)) if x.product != y.product => "product_conflict",
            (Some(x), _) if ambiguous(&c, x) => "ambiguous_config",
            (_, Some(y)) if ambiguous(&h, y) => "ambiguous_history",
            _ if a.or(b).is_some_and(|r| !kinds.contains(r.product)) => "outside_scope",
            (None, _) => "history_only",
            (_, None) => "no_history",
            (Some(x), Some(y)) if x.config != y.config => "config_changed",
            (Some(x), Some(y)) if x.disk != y.disk => "disk_changed",
            (Some(x), Some(y)) if x.directory != y.directory => "location_changed",
            _ if parent.is_some_and(|p| ambiguous(&c, p)) => "ambiguous_clone_source",
            _ if parent.is_some() => "declared_clone",
            _ => "matching_lab_reference",
        };
        rows.push(Comparison {
            identity: id.to_owned(),
            config_line: a.map_or(0, |r| r.line),
            history_line: b.map_or(0, |r| r.line),
            clone_source_line: parent.map_or(0, |r| r.line),
            reason,
        });
    }
    let fragment = snippet
        .map(|(source, selection)| inspect_fragment(source, selection, &c, &h, &rows))
        .transpose()?;
    let origin = metadata
        .map(|source| inspect_origin(source, &h, &kinds))
        .transpose()?;
    Ok(Report {
        schema: if origin.is_some() {
            "difiro.virt-vmware/4"
        } else if fragment.is_some() {
            "difiro.virt-vmware/3"
        } else {
            "difiro.virt-vmware/1"
        },
        fragment,
        origin,
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        scope_version,
        scope,
        configs,
        history,
        rows,
    })
}

impl Report {
    pub(super) fn summary(&self) -> String {
        let mut lines = vec![
            format!("VMware · synthetic sample · scope v{}", self.scope_version),
            "A directory change does not explain the cause. Start unconfirmed. Zero means no row."
                .into(),
        ];
        for (role, s) in [
            ("Configurations", &self.configs),
            ("History", &self.history),
            ("Range", &self.scope),
        ] {
            lines.push(format!("{role} · {} · SHA-256 {}", s.path, s.sha256));
        }
        if let Some(f) = &self.fragment {
            lines.push(format!(
                "Selection v{} · {} · SHA-256 {}",
                f.selection_version, f.selection.path, f.selection.sha256
            ));
            lines.push(format!(
                "VMX excerpt · {} · SHA-256 {}",
                f.source.path, f.source.sha256
            ));
            lines.push(format!(
                "scsi0:0 · {} · inventory {} · present {} · fileName {} · {} · {} · {}",
                f.identity,
                f.config_line,
                f.present_line,
                f.disk_line,
                f.disk,
                f.status,
                f.comparison
            ));
            lines.push(format!(
                "VMX label · inventory {} · {} · history {} · {}",
                f.config_line, f.comparison, f.history_line, f.history_comparison
            ));
            lines.push("Only labels were compared. Disk attachment unconfirmed.".into());
        }
        if let Some(o) = &self.origin {
            lines.push(format!(
                "Metadata · {} · SHA-256 {}",
                o.source.path, o.source.sha256
            ));
            lines.push("vmware.log · 17.6.1 · 24319023 · origin unresolved. Only declarations were compared.".into());
            for r in &o.rows {
                lines.push(format!(
                    "Metadata {} · {} · {} · history {} · {} · {}",
                    r.source_line,
                    r.identity,
                    r.declared,
                    r.history_line,
                    r.history_product,
                    r.comparison
                ));
            }
        }
        for r in &self.rows {
            lines.push(format!(
                "VMX {} · history {} · {} · {} · clone source {}",
                r.config_line, r.history_line, r.reason, r.identity, r.clone_source_line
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
    const S: &str = include_str!("../../rules/virt/vmware.tsv");
    pub(in crate::virt) const C: &str = "difiro.virt-vmware-configs/1\tsynthetic\nworkstation\tA\tA.vmx\tOne.vmdk\tLab1\nplayer\tB\tA.vmx\tOne.vmdk\tLab2\nworkstation\tC\tClone.vmx\tOther.vmdk\tLab3\n";
    pub(in crate::virt) const H: &str = "difiro.virt-vmware-history/1\tsynthetic\nplayer\tB\tA.vmx\tOne.vmdk\tOld\t-\nworkstation\tC\tClone.vmx\tOther.vmdk\tLab3\tA\nworkstation\tA\tA.vmx\tOne.vmdk\tLab1\t-\n";
    fn run(a: &str, b: &str, s: &str) -> Result<Report> {
        let src = |t: &str| Source {
            tsv: t.into(),
            path: "lab".into(),
            sha256: hash(t.as_bytes()),
        };
        compare(src(a), src(b), src(s), None)
    }
    const ORIGIN: &str = "difiro.virt-vmware-origin/1\tsynthetic\nA\tvmware.log\t17.6.1\t24319023\t-\nC\tvmware.log\t17.6.1\t24319023\tplayer\nB\tvmware.log\t17.6.1\t24319023\tworkstation\n";
    fn origins(data: &str, scope: &str) -> Result<Report> {
        let src = |s: &str| Source {
            tsv: s.into(),
            path: "lab".into(),
            sha256: hash(s.as_bytes()),
        };
        compare_origin(src(C), src(H), src(scope), src(data))
    }
    #[test]
    fn vmware_shared_build() {
        for scope in [
            S.to_string(),
            S.replace("player\n", ""),
            S.replace("workstation\n", ""),
        ] {
            let report = origins(ORIGIN, &scope).unwrap();
            let origin = report.origin.unwrap();
            assert_eq!(origin.product_origin, "unresolved");
            assert_eq!(
                origin
                    .rows
                    .iter()
                    .map(|r| (r.source_line, r.history_line, r.comparison))
                    .collect::<Vec<_>>(),
                [
                    (2, 4, "undeclared"),
                    (3, 3, "product_conflict"),
                    (4, 2, "product_conflict")
                ]
            );
        }
        let same = ORIGIN.replace("24319023\tworkstation", "24319023\tplayer");
        for (scope, expected) in [
            (S.to_string(), "same_declaration"),
            (S.replace("player\n", ""), "outside_scope"),
        ] {
            let m = origins(&same, &scope).unwrap();
            assert_eq!(
                m.rows[1].reason,
                if scope == S {
                    "location_changed"
                } else {
                    "outside_scope"
                }
            );
            assert_eq!(m.origin.unwrap().rows[2].comparison, expected);
        }
    }

    #[test]
    fn vmware_origin_rejections() {
        for bad in [
            ORIGIN.replace("synthetic", "live"),
            ORIGIN.replace("vmware.log", "../vmware.log"),
            ORIGIN.replace("17.6.1", "17.6.10"),
            ORIGIN.replace("24319023", "024319023"),
            ORIGIN.replace("player", "Player"),
            ORIGIN.replace("A\t", "B\t"),
            ORIGIN.replace("A\t", "Z\t"),
            ORIGIN.replace("\t-", "\t-\textra"),
            ORIGIN.lines().take(3).collect::<Vec<_>>().join("\n"),
        ] {
            assert!(origins(&bad, S).is_err());
        }
    }

    #[test]
    fn vmware_origin_replay() {
        let root = dir("virt-vmware-origin");
        let [a, b, o, s] = [("a", C), ("b", H), ("o", ORIGIN), ("s", S)]
            .map(|(n, t)| write(&root, n, t.as_bytes()).display().to_string());
        let mut args = vec![
            "virt-inventory".into(),
            format!("{a}|{b}|{o}"),
            [C, H, ORIGIN].map(|s| hash(s.as_bytes())).join("|"),
            s,
            hash(S.as_bytes()),
            "--html".into(),
            root.0.join("origin.html").display().to_string(),
        ];
        let reply = virt_inventory(&args);
        assert_eq!(reply.code, 6);
        args[5] = "--check".into();
        args.push(reply.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        let html = std::fs::read_to_string(&args[6]).unwrap();
        for fake in [
            html.replace("unresolved", "confirmed"),
            html.replace("unresolved", "potwierdzone"),
        ] {
            assert_ne!(fake, html);
            std::fs::write(&args[6], &fake).unwrap();
            let mut forged = args.clone();
            forged[7] = hash(fake.as_bytes());
            assert!(virt_inventory(&forged).report_error.is_some());
        }
        std::fs::write(&args[6], html).unwrap();
        let other = ORIGIN.replace("\t-", "\tworkstation");
        std::fs::write(o, &other).unwrap();
        assert_eq!(virt_inventory(&args).code, 4);
        args[2] = args[2].replace(&hash(ORIGIN.as_bytes()), &hash(other.as_bytes()));
        assert!(virt_inventory(&args).report_error.is_some());
    }

    #[test]
    fn vmware_pairs() {
        let m = run(C, H, S).unwrap();
        let outcomes = m
            .rows
            .iter()
            .map(|r| (r.config_line, r.history_line, r.clone_source_line, r.reason))
            .collect::<Vec<_>>();
        assert_eq!(
            outcomes,
            [
                (2, 4, 0, "matching_lab_reference"),
                (3, 2, 0, "location_changed"),
                (4, 3, 2, "declared_clone")
            ]
        );
        let m = run(C, &H.replace("\tB\t", "\tZ\t"), S).unwrap();
        assert_eq!(m.rows[1].reason, "no_history");
        assert_eq!(m.rows[3].reason, "history_only");
        assert_eq!(m.rows[3].config_line, 0);
        let m = run(C, H, &S.replace("player\n", "")).unwrap();
        assert_eq!(m.rows[1].reason, "outside_scope");
    }
    #[test]
    fn vmware_conflicts() {
        let limited = S.replace("player\n", "");
        let m = run(C, &H.replace("player", "workstation"), &limited).unwrap();
        assert_eq!(m.rows[1].reason, "product_conflict");
        let m = run(&C.replace("Lab2", "lab1"), H, &limited).unwrap();
        assert_eq!(m.rows[0].reason, "ambiguous_config");
        assert_eq!(m.rows[1].reason, "ambiguous_config");
        assert_eq!(m.rows[2].reason, "ambiguous_clone_source");
        for (old, new, why) in [
            ("Old", "Lab1", "ambiguous_history"),
            ("One", "Two", "disk_changed"),
            ("A.vmx", "Renamed.vmx", "config_changed"),
        ] {
            let m = run(C, &H.replace(old, new), S).unwrap();
            assert_eq!(m.rows[0].reason, why);
        }
    }
    #[test]
    fn vmware_rejections() {
        for bad in [
            format!("{H}{}\n", H.lines().nth(1).unwrap()),
            H.replace("Lab1\t-", "Lab1\tC"),
            H.replace("Lab3\tA", "Lab3\tZ"),
            H.replace("Lab3\tA", "Lab3\tB"),
            H.replace("Lab3\tA", "Lab3\tC"),
            H.replace("Lab3", "Lab3\textra"),
            H.replace("synthetic", "live"),
        ] {
            assert!(run(C, &bad, S).is_err());
        }
        for bad in [
            C.replace("Lab3", "../Lab3"),
            C.replace("Clone.vmx", "x.vmdk"),
            C.replace("A.vmx", "D:A.vmx"),
            C.replace("\tB\t", "\tA\t"),
            C.replace("player", "other"),
            C.replace("One.vmdk", "One.bin"),
        ] {
            assert!(run(&bad, H, S).is_err());
        }
        for bad in [
            S.replace("\t1", "\t0"),
            format!("{S}player\n"),
            format!("{S}other\n"),
            "difiro.virt-vmware-scope/1\t1".to_string(),
        ] {
            assert!(run(C, H, &bad).is_err());
        }
    }
    #[test]
    fn vmware_pins_and_report() {
        let root = dir("virt-vmware");
        let o = C.to_owned();
        let f = H.to_owned();
        let [a, b, s] = [("a", o.as_str()), ("b", f.as_str()), ("s", S)]
            .map(|(n, t)| write(&root, n, t.as_bytes()).display().to_string());
        let mut args = vec![
            "virt-inventory".into(),
            format!("{a}|{b}"),
            format!("{}|{}", hash(o.as_bytes()), hash(f.as_bytes())),
            s.clone(),
            hash(S.as_bytes()),
            "--html".into(),
            root.0.join("report.html").display().to_string(),
        ];
        let r = virt_inventory(&args);
        assert_eq!(r.code, 6);
        let html = std::fs::read_to_string(&args[6]).unwrap();
        assert!(html.contains("matching_lab_reference") && html.contains("difiro.virt-vmware/1"));
        args[5] = "--check".into();
        args.push(r.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        for (p, t) in [(a, o.as_str()), (b, f.as_str()), (s, S)] {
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
        let fake = html.replace("matching_lab_reference", "history_only");
        std::fs::write(&args[6], &fake).unwrap();
        args[7] = hash(fake.as_bytes());
        assert!(virt_inventory(&args).report_error.is_some());
    }
    const PICK: &str = include_str!("../../rules/virt/vmx.tsv");
    const ON: &str = "scsi0:0.present = \"TRUE\"";
    const DISK: &str = "scsi0:0.fileName = \"Disk.vmdk\"";
    const ALT: &str = "scsi0:0.fileName = \"Copy.vmdk\"";
    fn fragment(input: &str, pick: &str, c: &str, h: &str, scope: &str) -> Result<Fragment> {
        let src = |s: &str| Source {
            tsv: s.into(),
            path: "lab".into(),
            sha256: hash(s.as_bytes()),
        };
        compare(src(c), src(h), src(scope), Some((src(input), src(pick))))?
            .fragment
            .ok_or_else(invalid)
    }
    fn configs() -> String {
        C.replace("One.vmdk", "Disk.vmdk")
            .replace("A.vmx", "Alpha.vmx")
    }
    fn sample(input: &str) -> Result<Fragment> {
        fragment(input, PICK, &configs(), H, S)
    }

    #[test]
    fn vmx_labels() {
        let off = ON.replace("TRUE", "FALSE");
        for (text, state, disk, fl, pl, relation) in [
            (
                format!("{ON}\r\n{DISK}\r\n"),
                "declared",
                "Disk.vmdk",
                2,
                1,
                "same_label",
            ),
            (
                format!("{ALT}\n{ON}"),
                "declared",
                "Copy.vmdk",
                1,
                2,
                "label_conflict",
            ),
            (
                format!("{DISK}\n{off}"),
                "disabled",
                "Disk.vmdk",
                1,
                2,
                "same_label",
            ),
            (ON.into(), "missing_disk", "-", 0, 1, "no_label"),
            (
                DISK.into(),
                "unknown_presence",
                "Disk.vmdk",
                1,
                0,
                "same_label",
            ),
        ] {
            let f = sample(&text).unwrap();
            assert_eq!(
                (
                    f.status,
                    f.disk.as_str(),
                    f.disk_line,
                    f.present_line,
                    f.comparison
                ),
                (state, disk, fl, pl, relation)
            );
            assert_eq!(
                (f.config_line, f.identity.as_str(), f.selection_version),
                (2, "A", 1)
            );
            assert_eq!(f.source.tsv, text);
        }
    }

    #[test]
    fn vmx_closed_fields() {
        for bad in [
            format!("{ON}\n{}\n{DISK}", ON.replace("TRUE", "FALSE")),
            format!("{ON}\n{DISK}\n{ALT}"),
            format!("{ON}\n{}", DISK.replace("Disk", r"..\Disk")),
            format!(
                "{ON}\n{}",
                DISK.replace("Disk", r"\\example.invalid\test\a")
            ),
            format!("{ON}\n{}", DISK.trim_end_matches('"')),
            format!("{ON}\n{DISK}\nunsupported = \"LAB_MARKER\""),
            "".into(),
            format!("\n{ON}"),
            format!("{ON}\n{ON}"),
            ON.replace("TRUE", "true"),
            DISK.replace("Disk", ""),
            DISK.replace("Disk", "0lab"),
            DISK.replace("Disk", "A1234567890123456"),
            DISK.replace("Disk", "D:Disk"),
            DISK.replace("Disk", "A\"B"),
            DISK.replace("0:0", "0:1"),
        ] {
            assert!(sample(&bad).is_err());
        }
        assert!(sample(&DISK.replace("Disk", "A123456789012345")).is_ok());
    }
    #[test]
    fn vmx_selection() {
        let c = configs();
        let player = PICK.replace("workstation\tA", "player\tB");
        let f = fragment(DISK, &player, &c, H, S).unwrap();
        assert_eq!((f.config_line, f.comparison), (3, "same_label"));
        for bad in [
            PICK.replace("\t1", "\t0"),
            PICK.replace("Alpha", "Beta"),
            PICK.replace("workstation", "player"),
            PICK.replace("\tA\t", "\tX\t"),
            format!("{PICK}workstation\tA\tAlpha.vmx\n"),
        ] {
            assert!(fragment(DISK, &bad, &c, H, S).is_err());
        }
        assert!(fragment(DISK, &player, &c, H, &S.replace("player\n", "")).is_err());
        assert!(fragment(DISK, &player, &c, &H.replace("player", "workstation"), S).is_err());
        assert!(fragment(DISK, PICK, &c.replace("Lab2", "lab1"), H, S).is_err());
        assert!(fragment(DISK, PICK, &c, &H.replace("Old", "Lab1"), S).is_err());
    }

    #[test]
    fn vmx_history_independent_labels() {
        let c = configs();
        let h = H.replace("One.vmdk", "Copy.vmdk");
        for (text, expected, historical) in [
            (DISK, "same_label", "label_conflict"),
            (ALT, "label_conflict", "same_label"),
            (ON, "no_label", "no_label"),
            (
                r#"scsi0:0.fileName = "Third.vmdk""#,
                "label_conflict",
                "label_conflict",
            ),
        ] {
            let f = fragment(text, PICK, &c, &h, S).unwrap();
            assert_eq!((f.config_line, f.history_line), (2, 4));
            assert_eq!((f.comparison, f.history_comparison), (expected, historical));
        }
        let changed = h.replace("Copy.vmdk", "Disk.vmdk");
        let f = fragment(DISK, PICK, &c, &changed, S).unwrap();
        assert_eq!(
            (f.comparison, f.history_comparison),
            ("same_label", "same_label")
        );
        let player = PICK.replace("workstation\tA", "player\tB");
        let f = fragment(ALT, &player, &c, &h, S).unwrap();
        assert_eq!((f.history_line, f.history_comparison), (2, "same_label"));
    }

    #[test]
    fn vmx_history_absent_and_reordered() {
        let c = configs();
        let h = H.lines().take(2).collect::<Vec<_>>().join("\n");
        for text in [ON, DISK] {
            let f = fragment(text, PICK, &c, &h, S).unwrap();
            assert_eq!((f.history_line, f.history_comparison), (0, "no_history"));
            assert_eq!(
                f.comparison,
                if text == ON { "no_label" } else { "same_label" }
            );
        }
        let moved = format!(
            "{h}\n{}\n",
            H.lines().last().unwrap().replace("One", "Disk")
        );
        let f = fragment(DISK, PICK, &c, &moved, S).unwrap();
        assert_eq!((f.history_line, f.history_comparison), (3, "same_label"));
    }

    // Independent PowerShell fixture: Get-VmxLabFiles. All paths are inert labels.
    #[test]
    fn vmx_batch_pages() {
        const LABEL: &str = "0.1.0-lab.369";
        const OUT: &str = r"C:\Users\labtest\lab-virt-24-42";
        const LAB: &str = r"C:\Users\labtest\virt05-11223344556677889900112233445566";
        let source = |path: &str, text: &str| Source {
            path: path.into(),
            sha256: hash(text.as_bytes()),
            tsv: text.into(),
        };
        let configs = [
            "difiro.virt-vmware-configs/1\tsynthetic",
            "workstation\tA\tAlpha.vmx\tDisk.vmdk\tLab1",
            "player\tB\tAlpha.vmx\tDisk.vmdk\tLab2",
            "workstation\tC\tClone.vmx\tCopy.vmdk\tLab3",
            "player\tD\tCopy.vmx\tOther.vmdk\tLab4",
            "workstation\tE\tSame.vmx\tBase.vmdk\tLab5",
            "workstation\tF\tSame.vmx\tBase.vmdk\tLab5",
            "player\tG\tEmpty.vmx\tEmpty.vmdk\tLab6",
            "player\tH\tNext.vmx\tAfter.vmdk\tLab7",
            "",
        ]
        .join("\r\n");
        let history = [
            "difiro.virt-vmware-history/1\tsynthetic",
            "player\tB\tAlpha.vmx\tDisk.vmdk\tEarlier\t-",
            "workstation\tA\tAlpha.vmx\tDisk.vmdk\tLab1\t-",
            "workstation\tC\tClone.vmx\tCopy.vmdk\tLab3\tA",
            "workstation\tD\tCopy.vmx\tOther.vmdk\tLab4\t-",
            "player\tH\tNext.vmx\tBefore.vmdk\tLab7\t-",
            "player\tZ\tAlpha.vmx\tDisk.vmdk\tLab2\t-",
            "workstation\tE\tSame.vmx\tBase.vmdk\tLab5\t-",
            "",
        ]
        .join("\r\n");
        let projection = [
            "difiro.virt-vmware-origin/1\tsynthetic",
            "A\tvmware.log\t17.6.1\t24319023\t-",
            "B\tvmware.log\t17.6.1\t24319023\t-",
            "H\tvmware.log\t17.6.1\t24319023\tworkstation",
            "C\tvmware.log\t17.6.1\t24319023\tplayer",
            "D\tvmware.log\t17.6.1\t24319023\tworkstation",
            "Z\tvmware.log\t17.6.1\t24319023\tplayer",
            "E\tvmware.log\t17.6.1\t24319023\tworkstation",
            "",
        ]
        .join("\r\n");
        let mut r = compare_origin(
            source(&format!(r"{OUT}\virt05-configs.tsv"), &configs),
            source(&format!(r"{OUT}\virt05-history.tsv"), &history),
            source(r"D:\virt-vmware.tsv", S),
            source(&format!(r"{OUT}\virt05-origin.tsv"), &projection),
        )
        .unwrap();
        r.version = "0.1.0-lab.370";
        let (page, _) = crate::report::derived_page(
            &r,
            "Virtualization and WSL",
            r.state,
            &r.summary(),
            r.version,
        )
        .unwrap();
        assert_eq!(
            hash(page.as_bytes()),
            "0d82f00d1a6aebeedab476959b4cdcd78f4fdd335df34789b94db8e8b57db07d"
        );
        let mut pages = Vec::new();
        for (choice, disk, current, previous) in [
            (
                "workstation\tA\tAlpha.vmx",
                "Disk",
                "same_label",
                "same_label",
            ),
            (
                "workstation\tC\tClone.vmx",
                "Disk",
                "label_conflict",
                "label_conflict",
            ),
            ("player\tB\tAlpha.vmx", "Disk", "same_label", "same_label"),
            ("player\tG\tEmpty.vmx", "Empty", "same_label", "no_history"),
            (
                "player\tH\tNext.vmx",
                "After",
                "same_label",
                "label_conflict",
            ),
            (
                "player\tH\tNext.vmx",
                "Before",
                "label_conflict",
                "same_label",
            ),
            (
                "player\tH\tNext.vmx",
                "Other",
                "label_conflict",
                "label_conflict",
            ),
        ] {
            let i = pages.len() + 1;
            let pick = format!("difiro.virt-vmx-selection/1\t3\r\n{choice}\r\n");
            let snippet =
                format!("scsi0:0.present = \"TRUE\"\r\nscsi0:0.fileName = \"{disk}.vmdk\"\r\n");
            let mut r = compare(
                source(&format!(r"{OUT}\virt05-configs.tsv"), &configs),
                source(&format!(r"{OUT}\virt05-history.tsv"), &history),
                source(r"D:\virt-vmware.tsv", S),
                Some((
                    source(&format!(r"{LAB}\disk-{i}.txt"), &snippet),
                    source(&format!(r"{LAB}\choice-{i}.tsv"), &pick),
                )),
            )
            .unwrap();
            let f = r.fragment.as_ref().unwrap();
            assert_eq!(
                (f.comparison, f.history_comparison),
                (current, previous),
                "{choice} {disk}"
            );
            r.version = LABEL;
            let (page, _) = crate::report::derived_page(
                &r,
                "Virtualization and WSL",
                r.state,
                &r.summary(),
                LABEL,
            )
            .unwrap();
            pages.push(hash(page.as_bytes()));
        }
        assert_eq!(pages.len(), 7);
        assert_eq!(
            hash(pages.concat().as_bytes()),
            "2e39fb545b19b9f424e34e439648b45ea3c2633247bf416d164b42bca05fbf5d",
            "{pages:?}"
        );
    }

    #[test]
    fn vmx_replay() {
        let root = dir("virt-vmx");
        let c = configs();
        let text = format!("{ON}\n{DISK}\n");
        let items = [
            ("configs", c.as_str()),
            ("history", H),
            ("snippet", text.as_str()),
            ("scope", S),
            ("selection", PICK),
        ];
        let paths = items.map(|(n, t)| write(&root, n, t.as_bytes()).display().to_string());
        let pins = items.map(|(_, t)| hash(t.as_bytes()));
        let mut args = vec![
            "virt-inventory".into(),
            paths[..3].join("|"),
            pins[..3].join("|"),
            paths[3..].join("|"),
            pins[3..].join("|"),
            "--html".into(),
            root.0.join("vmx.html").display().to_string(),
        ];
        let r = virt_inventory(&args);
        assert_eq!(r.code, 6);
        let html = std::fs::read_to_string(&args[6]).unwrap();
        assert!(html.contains("difiro.virt-vmware/3") && html.contains("same_label"));
        args[5] = "--check".into();
        args.push(r.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        for i in 0..5 {
            let old = items[i].1;
            let changed = old.replace('\n', "\r\n");
            std::fs::write(&paths[i], &changed).unwrap();
            assert_eq!(virt_inventory(&args).code, 4);
            let mut alt = args.clone();
            let index = if i < 3 { 2 } else { 4 };
            alt[index] = alt[index].replace(&pins[i], &hash(changed.as_bytes()));
            assert_eq!(virt_inventory(&alt[..5]).code, 6);
            assert!(virt_inventory(&alt).report_error.is_some());
            std::fs::write(&paths[i], old).unwrap();
        }
        for i in [1, 3] {
            let mut alt = args.clone();
            for s in &mut alt[i..=i + 1] {
                s.truncate(s.rfind('|').unwrap());
            }
            assert_eq!(virt_inventory(&alt[..5]).code, 4);
        }
        for (before, after) in [
            ("history 4 · label_conflict", "history 4 · same_label"),
            ("history 4 · label_conflict", "history 2 · label_conflict"),
            (
                "&quot;history_comparison&quot;:&quot;label_conflict&quot;",
                "&quot;history_comparison&quot;:&quot;same_label&quot;",
            ),
        ] {
            let fake = html.replacen(before, after, 1);
            assert_ne!(fake, html, "{before}");
            std::fs::write(&args[6], &fake).unwrap();
            args[7] = hash(fake.as_bytes());
            assert!(virt_inventory(&args).report_error.is_some());
        }
        let fake = html.replace("same_label", "label_conflict");
        std::fs::write(&args[6], &fake).unwrap();
        args[7] = hash(fake.as_bytes());
        assert!(virt_inventory(&args).report_error.is_some());
    }
}
