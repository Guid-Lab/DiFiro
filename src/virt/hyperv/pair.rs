//! Two independently checked reports and an explicit, synthetic label-to-copy map.
//! Only the caller supplies paths. Neither catalog labels nor locators are opened.
use super::*;

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    pub(super) inventory: super::Report,
    mapping: Source,
    disks: vhdx::Report,
    reason: &'static str,
    pub(super) link: Option<PairLink>,
}

#[derive(Debug, Serialize)]
pub(super) struct PairLink {
    pub(super) vm: String,
    pub(super) checkpoint: String,
    pub(super) vm_line: usize,
    pub(super) checkpoint_line: usize,
    vm_config_line: usize,
    checkpoint_config_line: usize,
    base_line: usize,
    child_line: usize,
    base_mapping_line: usize,
    child_mapping_line: usize,
    base_sha256: String,
    child_sha256: String,
    parent_linkage: String,
    reason: &'static str,
}

fn labels<'a>(map: &'a Source, base: &str, child: &str) -> Result<(&'a str, &'a str)> {
    let mut lines = map.tsv.lines();
    ensure(
        header(&mut lines, "difiro.virt-hyperv-pair/1")? == "synthetic",
        "A Hyper-V lab map is required",
    )?;
    let mut row = |role: &str, suffix: &str, sum: &str| {
        let line = lines.next().ok_or_else(invalid)?;
        let [kind, label, digest] = line.split('\t').collect::<Vec<_>>()[..] else {
            return Err(invalid());
        };
        ensure(
            kind == role && wsl::identifier(label) && label.ends_with(suffix) && digest == sum,
            "Hyper-V: role, label or copy checksum does not match",
        )?;
        Ok(label)
    };
    let a = row("base", ".vhdx", base)?;
    let b = row("child", ".avhdx", child)?;
    ensure(lines.next().is_none(), "Excess Hyper-V assignment")?;
    Ok((a, b))
}

fn resolve<'a>(
    rows: &'a [Link],
    base: &str,
    child: &str,
) -> std::result::Result<(&'a Link, &'a Link), &'static str> {
    let mut claims = rows.iter().filter(|r| r.disk == child);
    let point = claims.next().ok_or("missing_checkpoint")?;
    if claims.next().is_some() {
        return Err("ambiguous_child");
    }
    if point.checkpoint == "-" {
        return Err("missing_checkpoint");
    }
    if point.reason != "matching_lab_chain" {
        return Err(point.reason);
    }
    let vm = rows
        .iter()
        .find(|r| r.object_line == point.vm_line && r.checkpoint == "-")
        .ok_or("missing_vm")?;
    if vm.disk != base {
        return Err("different_vm_base");
    }
    let [base_line] = vm.disk_lines[..] else {
        return Err("unexpected_vm_chain");
    };
    // A longer valid chain does not establish a direct parent relationship.
    if !matches!(point.disk_lines[..], [_,parent] if parent == base_line) {
        return Err("different_parent");
    }
    Ok((vm, point))
}

pub(in crate::virt) fn compare(
    inventory: super::Report,
    mapping: Source,
    disks: vhdx::Report,
) -> Result<Report> {
    let (a, b, parent) = disks.pair_identity();
    let (base, child) = labels(&mapping, a, b)?;
    let (reason, link) = match resolve(&inventory.rows, base, child) {
        Err(reason) => (reason, None),
        Ok((vm, point)) => {
            let reason = "matching_lab_pair";
            (
                reason,
                Some(PairLink {
                    vm: vm.vm.clone(),
                    checkpoint: point.checkpoint.clone(),
                    vm_line: vm.object_line,
                    checkpoint_line: point.object_line,
                    vm_config_line: vm.config_line,
                    checkpoint_config_line: point.config_line,
                    base_line: vm.disk_lines[0],
                    child_line: point.disk_lines[0],
                    base_mapping_line: 2,
                    child_mapping_line: 3,
                    base_sha256: a.into(),
                    child_sha256: b.into(),
                    parent_linkage: parent.into(),
                    reason,
                }),
            )
        }
    };
    Ok(Report {
        schema: "difiro.virt-hyperv-pair-report/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        inventory,
        mapping,
        disks,
        reason,
        link,
    })
}

impl Report {
    // The disk report already has the fixture version when the pair is built.
    #[cfg(test)]
    pub(in crate::virt) fn pin_lab_version(&mut self, version: &'static str) {
        self.version = version;
        self.inventory.version = version;
    }

    pub(in crate::virt) fn summary(&self) -> String {
        let mut lines = vec![
            format!(
                "Hyper-V · copy pair · {} · synthetic declaration",
                self.reason
            ),
            "VMCX content and checkpoint creation unconfirmed.".into(),
            format!(
                "Map · {} · SHA-256 {}",
                self.mapping.path, self.mapping.sha256
            ),
        ];
        if let Some(r) = &self.link {
            lines.push(format!(
                "VM {} · checkpoint {} · configurations {} and {} · base {} · child {} · maps {} and {}",
                r.vm_line,
                r.checkpoint_line,
                r.vm_config_line,
                r.checkpoint_config_line,
                r.base_line,
                r.child_line,
                r.base_mapping_line,
                r.child_mapping_line
            ));
            lines.push(format!("Parent record · {}", r.parent_linkage));
        }
        lines.push(self.inventory.summary());
        lines.push(self.disks.summary().replace("\r\n", "\n"));
        lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const VM: &str = "aaaaaaaa-2222-3333-4444-555555555555";
    const P: &str = "cccccccc-2222-3333-4444-555555555555";
    const ALT: &str = "dddddddd-2222-3333-4444-555555555555";
    fn source(text: &str) -> Source {
        Source {
            path: "test".into(),
            tsv: text.into(),
            sha256: hash(text.as_bytes()),
        }
    }

    #[test]
    fn rejects_invalid_mapping() {
        let a = "1".repeat(64);
        let b = "2".repeat(64);
        let map = format!(
            "difiro.virt-hyperv-pair/1\tsynthetic\nbase\tBase.vhdx\t{a}\nchild\tLeaf.avhdx\t{b}\n"
        );
        assert_eq!(
            labels(&source(&map), &a, &b).unwrap(),
            ("Base.vhdx", "Leaf.avhdx")
        );
        for bad in [
            map.replace("synthetic", "other"),
            map.replace("child", "base"),
            map.replace(&a, &b),
            map.replace(&b, &a),
            map.replace("Leaf", "../Leaf"),
            map.replace("Base", "C:\\Base"),
            map.replace("avhdx", "vhdx"),
            map.replace("Base.vhdx", "Base.avhdx"),
            format!("{map}child\tX.avhdx\t{b}\n"),
            map.lines().take(2).collect::<Vec<_>>().join("\n"),
        ] {
            assert!(labels(&source(&bad), &a, &b).is_err())
        }
    }

    #[test]
    fn rejects_uncertain_links() {
        let objects = hyperv::tests::objects();
        let chain = hyperv::tests::files();
        let files = chain.replacen("Mid.avhdx", "Base.vhdx", 1);
        let scope = include_str!("../../../rules/virt/hyperv.tsv");
        let reason = |o: &str, f: &str, s: &str| {
            let r = hyperv::compare(source(o), source(f), source(s)).unwrap();
            resolve(&r.rows, "Base.vhdx", "Leaf.avhdx").unwrap_err()
        };
        assert_eq!(reason(&objects, &chain, scope), "different_parent");
        assert_eq!(
            reason(
                &objects,
                &files.replacen("Base.vhdx", "Other.vhdx", 1),
                scope
            ),
            "different_parent"
        );
        assert_eq!(
            reason(&objects, &files.replacen(VM, ALT, 1), scope),
            "foreign_disk"
        );
        assert_eq!(
            reason(&objects, &files.replace(P, ALT), scope),
            "foreign_config"
        );
        assert_eq!(
            reason(&objects, &files, &scope.replace("checkpoint\n", "")),
            "outside_scope"
        );
        assert_eq!(
            reason(&objects.replace("Base.vhdx", "Other.vhdx"), &files, scope),
            "different_vm_base"
        );
        assert_eq!(
            reason(&objects.replace("Leaf.avhdx", "Mid.avhdx"), &files, scope),
            "missing_checkpoint"
        );
        assert_eq!(
            reason(
                &format!("{objects}{VM}\t{ALT}\tSecond.vmcx\tLeaf.avhdx\n"),
                &format!("{files}Second.vmcx\t{ALT}\t-\n"),
                scope
            ),
            "ambiguous_child"
        );
    }
}
