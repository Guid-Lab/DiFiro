//! Offline, synthetic Hyper-V relationships. All labels are opaque, never paths.
use super::*;
use std::collections::BTreeSet;
pub(super) mod history;
mod log;
pub(super) mod pair;
pub(super) mod settings;
pub(super) mod storage_layout;
pub(super) mod storage_sample;
pub(super) mod storage_table;
pub(super) mod transition;
pub(super) mod vmcx;
pub(super) mod vmswitch;
pub(super) mod worker;

pub(super) const SCOPE: &str = "difiro.virt-hyperv-scope/1";

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    scope_version: u32,
    scope: Source,
    objects: Source,
    files: Source,
    rows: Vec<Link>,
    unreferenced: Vec<usize>,
    matches: usize,
}

#[derive(Debug, Clone, Serialize)]
struct Link {
    object_line: usize,
    vm_line: usize,
    config_line: usize,
    disk_lines: Vec<usize>,
    vm: String,
    checkpoint: String,
    config: String,
    disk: String,
    reason: &'static str,
}

struct File<'a> {
    line: usize,
    owner: &'a str,
    parent: &'a str,
}

fn disk(label: &str) -> bool {
    wsl::identifier(label) && (label.ends_with(".vhdx") || label.ends_with(".avhdx"))
}

fn catalog(source: &Source) -> Result<BTreeMap<&str, File<'_>>> {
    let mut lines = source.tsv.lines();
    ensure(
        header(&mut lines, "difiro.virt-hyperv-files/1")? == "synthetic",
        "A Hyper-V lab list is required",
    )?;
    let mut files = BTreeMap::new();
    let mut names = BTreeSet::new();
    for (i, line) in lines.enumerate() {
        let [name, owner, parent] = line.split('\t').collect::<Vec<_>>()[..] else {
            return Err(invalid());
        };
        ensure(
            profile::guid(owner)
                && wsl::identifier(name)
                && names.insert(name.to_ascii_lowercase()),
            "Invalid or repeated Hyper-V file label",
        )?;
        ensure(
            if name.ends_with(".avhdx") {
                parent == "-" || disk(parent)
            } else {
                (name.ends_with(".vhdx") || name.ends_with(".vmcx")) && parent == "-"
            },
            "Invalid type or parent of a Hyper-V file",
        )?;
        files.insert(
            name,
            File {
                line: i + 2,
                owner,
                parent,
            },
        );
    }
    ensure(!files.is_empty(), "No Hyper-V file list")?;
    Ok(files)
}

fn trace(row: &mut Link, files: &BTreeMap<&str, File<'_>>) -> &'static str {
    let mut current = row.disk.as_str();
    let mut seen = BTreeSet::new();
    loop {
        if !seen.insert(current) {
            return "cycle";
        }
        let Some(file) = files.get(current) else {
            return if row.disk_lines.is_empty() {
                "missing_disk"
            } else {
                "missing_parent"
            };
        };
        row.disk_lines.push(file.line);
        if !file.owner.eq_ignore_ascii_case(&row.vm) {
            return "foreign_disk";
        }
        if current.ends_with(".vhdx") {
            return "matching_lab_chain";
        }
        current = file.parent;
    }
}

pub(super) fn compare(objects: Source, files: Source, scope: Source) -> Result<Report> {
    let mut lines = scope.tsv.lines();
    let scope_version = number::<u32>(header(&mut lines, SCOPE)?)?;
    let mut kinds = BTreeSet::new();
    ensure(
        scope_version > 0
            && lines.all(|s| matches!(s, "vm" | "checkpoint") && kinds.insert(s))
            && kinds.contains("vm"),
        "The Hyper-V scope requires machines",
    )?;
    let catalog = catalog(&files)?;
    let mut lines = objects.tsv.lines();
    ensure(
        header(&mut lines, "difiro.virt-hyperv-objects/1")? == "synthetic",
        "A Hyper-V lab inventory is required",
    )?;
    let mut rows = Vec::new();
    let mut vms = BTreeMap::new();
    let mut ids = BTreeSet::new();
    let mut configs = BTreeSet::new();
    for (i, line) in lines.enumerate() {
        let [vm, checkpoint, config, leaf] = line.split('\t').collect::<Vec<_>>()[..] else {
            return Err(invalid());
        };
        ensure(
            profile::guid(vm)
                && (checkpoint == "-"
                    || (profile::guid(checkpoint) && !vm.eq_ignore_ascii_case(checkpoint)))
                && wsl::identifier(config)
                && config.ends_with(".vmcx")
                && disk(leaf),
            "Invalid Hyper-V object",
        )?;
        let id = if checkpoint == "-" {
            vms.insert(vm.to_ascii_lowercase(), i + 2);
            vm
        } else {
            checkpoint
        };
        ensure(
            ids.insert(id.to_ascii_lowercase()) && configs.insert(config.to_ascii_lowercase()),
            "Repeated Hyper-V object or configuration",
        )?;
        rows.push(Link {
            object_line: i + 2,
            vm_line: 0,
            config_line: 0,
            disk_lines: Vec::new(),
            vm: vm.into(),
            checkpoint: checkpoint.into(),
            config: config.into(),
            disk: leaf.into(),
            reason: "outside_scope",
        });
    }
    ensure(!rows.is_empty(), "Empty Hyper-V object inventory")?;
    let mut unused: BTreeSet<_> = catalog.values().map(|f| f.line).collect();
    for row in &mut rows {
        let checkpoint = row.checkpoint != "-";
        if checkpoint && !kinds.contains("checkpoint") {
            continue;
        }
        row.vm_line = vms.get(&row.vm.to_ascii_lowercase()).copied().unwrap_or(0);
        let config = catalog.get(row.config.as_str());
        row.config_line = config.map_or(0, |f| f.line);
        let disk_result = trace(row, &catalog);
        unused.remove(&row.config_line);
        for n in &row.disk_lines {
            unused.remove(n);
        }
        let id = if checkpoint { &row.checkpoint } else { &row.vm };
        row.reason = match config {
            _ if row.vm_line == 0 => "missing_vm",
            None => "missing_config",
            Some(c) if !c.owner.eq_ignore_ascii_case(id) => "foreign_config",
            _ => disk_result,
        };
    }
    // A readable checkpoint alone cannot resolve a conflicting VM configuration.
    let valid_vms: BTreeSet<_> = rows
        .iter()
        .filter(|r| r.checkpoint == "-" && r.reason == "matching_lab_chain")
        .map(|r| r.object_line)
        .collect();
    for r in &mut rows {
        if r.checkpoint != "-"
            && r.reason == "matching_lab_chain"
            && !valid_vms.contains(&r.vm_line)
        {
            r.reason = "unresolved_vm";
        }
    }
    let matches = rows
        .iter()
        .filter(|r| r.reason == "matching_lab_chain")
        .count();
    Ok(Report {
        schema: "difiro.virt-hyperv/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        scope_version,
        scope,
        objects,
        files,
        rows,
        unreferenced: unused.into_iter().collect(),
        matches,
    })
}

impl Report {
    pub(super) fn summary(&self) -> String {
        let mut lines = vec![
            format!(
                "Hyper-V · synthetic sample · scope v{} · matching chains {}",
                self.scope_version, self.matches
            ),
            "Start unconfirmed. Numbers refer to rows in the inventories. Zero means no link."
                .into(),
        ];
        for (role, s) in [
            ("Objects", &self.objects),
            ("Files", &self.files),
            ("Range", &self.scope),
        ] {
            lines.push(format!("{role} · {} · SHA-256 {}", s.path, s.sha256));
        }
        for r in &self.rows {
            lines.push(format!(
                "Object {} · {} · VM {} · {} · checkpoint {} · {} ({}) · {} · disks {:?}",
                r.object_line,
                r.reason,
                r.vm_line,
                r.vm,
                r.checkpoint,
                r.config,
                r.config_line,
                r.disk,
                r.disk_lines
            ));
        }
        lines.push(format!(
            "Files with no reference in the scope · {:?}",
            self.unreferenced
        ));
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
    const A: &str = "aaaaaaaa-2222-3333-4444-555555555555";
    const C: &str = "cccccccc-2222-3333-4444-555555555555";
    const S: &str = include_str!("../../rules/virt/hyperv.tsv");
    pub(in crate::virt) fn objects() -> String {
        format!(
            "difiro.virt-hyperv-objects/1\tsynthetic\n{A}\t{C}\tSnap.vmcx\tLeaf.avhdx\n{A}\t-\tAlpha.vmcx\tBase.vhdx\n"
        )
    }
    pub(in crate::virt) fn files() -> String {
        format!(
            "difiro.virt-hyperv-files/1\tsynthetic\nLeaf.avhdx\t{A}\tMid.avhdx\nBase.vhdx\t{A}\t-\nAlpha.vmcx\t{A}\t-\nMid.avhdx\t{A}\tBase.vhdx\nSnap.vmcx\t{C}\t-\nOther.vhdx\t{A}\t-\n"
        )
    }
    fn run(a: &str, b: &str, s: &str) -> Result<Report> {
        let src = |t: &str| Source {
            tsv: t.into(),
            path: "lab".into(),
            sha256: hash(t.as_bytes()),
        };
        compare(src(a), src(b), src(s))
    }
    // Fixed labels match the independent PowerShell fixtures, never real paths.
    pub(in crate::virt) const STORAGE_VERSION: &str = "0.1.0-lab.369";

    pub(in crate::virt) fn storage_page<T: Serialize>(report: &T, summary: &str) -> String {
        let (page, _) = crate::report::derived_page(
            report,
            "Virtualization and WSL",
            "incomplete",
            summary,
            STORAGE_VERSION,
        )
        .unwrap();
        hash(page.as_bytes())
    }

    #[test]
    fn hyperv_chain_and_scope() {
        let m = run(&objects(), &files().replace(A, &A.to_uppercase()), S).unwrap();
        assert_eq!(m.matches, 2);
        let snap = &m.rows[0];
        assert_eq!(
            (snap.object_line, snap.vm_line, snap.config_line),
            (2, 3, 6)
        );
        assert_eq!(snap.disk_lines, [2, 5, 3]);
        assert_eq!(m.unreferenced, [7]);
        let m = run(&objects(), &files(), &S.replace("checkpoint\n", "")).unwrap();
        assert_eq!(m.matches, 1);
        assert_eq!(m.rows[0].reason, "outside_scope");
        assert_eq!(m.unreferenced, [2, 5, 6, 7]);
    }

    #[test]
    fn hyperv_broken_edges() {
        for (old, new, why) in [
            ("\tMid.avhdx", "\tGone.avhdx", "missing_parent"),
            ("\tMid.avhdx", "\t-", "missing_parent"),
            ("\tBase.vhdx", "\tLeaf.avhdx", "cycle"),
            ("\tMid.avhdx", "\tLeaf.avhdx", "cycle"),
            ("Leaf.avhdx\t", "X.avhdx\t", "missing_disk"),
            ("Snap.vmcx", "X.vmcx", "missing_config"),
            (C, A, "foreign_config"),
            ("Mid.avhdx\taaaaaaaa", "Mid.avhdx\tbbbbbbbb", "foreign_disk"),
            ("Alpha.vmcx", "Other.vmcx", "unresolved_vm"),
        ] {
            let m = run(&objects(), &files().replace(old, new), S).unwrap();
            assert_eq!(m.rows[0].reason, why);
        }
        let no_vm = objects().lines().take(2).collect::<Vec<_>>().join("\n");
        assert_eq!(
            run(&no_vm, &files(), S).unwrap().rows[0].reason,
            "missing_vm"
        );
    }
    #[test]
    fn hyperv_invalid_tables() {
        for s in [
            S.replace("\t1", "\t0"),
            S.replace("vm\n", ""),
            format!("{S}vm\n"),
            format!("{S}foreign\n"),
        ] {
            assert!(run(&objects(), &files(), &s).is_err());
        }
        for f in [
            files().replace("Other", "BASE"),
            files().replace("Mid", "../Mid"),
            files().replace("Base.vhdx", "Base.txt"),
            files().replace("synthetic", "live"),
            files().replace("\t-\n", "\tX.vhdx\n"),
        ] {
            assert!(run(&objects(), &f, S).is_err());
        }
        for o in [
            objects().replace(C, A),
            objects().replace("Snap", "alpha"),
            objects().replace("Leaf.avhdx", "X:Leaf.avhdx"),
            objects().replace(C, "bad"),
        ] {
            assert!(run(&o, &files(), S).is_err());
        }
    }

    #[test]
    fn hyperv_pins_and_report() {
        let root = dir("virt-hyperv");
        let o = objects();
        let f = files();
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
        assert!(html.contains("matching_lab_chain") && html.contains("difiro.virt-hyperv/1"));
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
        let fake = html.replace("matching_lab_chain", "missing_disk");
        std::fs::write(&args[6], &fake).unwrap();
        args[7] = hash(fake.as_bytes());
        assert!(virt_inventory(&args).report_error.is_some());
    }
}
