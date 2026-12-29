//! Closed synthetic projection of Msvm_VirtualSystemSettingData (Learn 6c0db431).
//! Instance and Parent are lab aliases. Only the separate map declares which
//! inventory object owns a ConfigurationID. Never resolve a WMI or file path.
use super::*;
pub(in crate::virt) mod copies;

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    inventory: super::Report,
    mapping: Source,
    settings: Source,
    scope: Source,
    scope_version: u32,
    rows: Vec<Row>,
}

#[derive(Debug, Serialize)]
struct Row {
    line: usize,
    instance: u16,
    vm: String,
    configuration: String,
    kind: &'static str,
    file: String,
    parent: Option<u16>,
    ancestors: Vec<usize>,
    mapping_line: Option<usize>,
    object_line: Option<usize>,
    reason: &'static str,
}

fn parse(settings: &Source) -> Result<Vec<Row>> {
    let mut seen = BTreeSet::new();
    let mut rows = Vec::new();
    for (line, text) in lab::rows(settings, "difiro.virt-settings/1")? {
        let [alias, vm, id, ty, file, parent] = text.split('\t').collect::<Vec<_>>()[..] else {
            return Err(invalid());
        };
        let instance = lab::id(alias)?;
        ensure(
            seen.insert(instance)
                && profile::guid(vm)
                && profile::guid(id)
                && wsl::identifier(file)
                && file.ends_with(".vmcx"),
            "Invalid or repeated Hyper-V settings",
        )?;
        let kind = match ty.strip_prefix("Microsoft:Hyper-V:") {
            Some("System:Realized") => "current",
            Some("Snapshot:Realized") => "checkpoint",
            Some("Snapshot:Recovery") => "recovery",
            Some(
                "System:Planned"
                | "Snapshot:Planned"
                | "Snapshot:Missing"
                | "Snapshot:Replica:Standard"
                | "Snapshot:Replica:ApplicationConsistent"
                | "Snapshot:Replica:PlannedFailover",
            ) => "unsupported",
            _ => return Err(invalid()),
        };
        rows.push(Row {
            line,
            instance,
            vm: vm.to_ascii_lowercase(),
            configuration: id.to_ascii_lowercase(),
            kind,
            file: file.into(),
            parent: if parent == "-" {
                None
            } else {
                Some(lab::id(parent)?)
            },
            ancestors: Vec::new(),
            mapping_line: None,
            object_line: None,
            reason: "unresolved",
        });
    }
    Ok(rows)
}

fn parent_chain(start: &Row, rows: &[Row]) -> (Vec<usize>, Option<&'static str>) {
    let mut seen = BTreeSet::from([start.instance]);
    let mut lines = Vec::new();
    let mut next = start.parent;
    let mut unresolved = false;
    while let Some(id) = next {
        if !seen.insert(id) {
            return (lines, Some("settings_cycle"));
        }
        let Some(p) = rows.iter().find(|r| r.instance == id) else {
            return (lines, Some("missing_settings_parent"));
        };
        lines.push(p.line);
        if p.vm != start.vm {
            return (lines, Some("foreign_settings_parent"));
        }
        if p.kind != "checkpoint" {
            return (lines, Some("wrong_parent_kind"));
        }
        unresolved |= p.object_line.is_none();
        next = p.parent;
    }
    (lines, unresolved.then_some("unresolved_settings_parent"))
}

pub(in crate::virt) fn compare(
    inventory: super::Report,
    mapping: Source,
    settings: Source,
    scope: Source,
) -> Result<Report> {
    let (scope_version, selected) = lab::scope(
        &scope,
        "difiro.virt-settings-scope/1",
        &["current", "checkpoint"],
    )?;
    let mut ids = BTreeMap::new();
    let mut objects = BTreeSet::new();
    for (line, text) in lab::rows(&mapping, "difiro.virt-settings-map/1")? {
        let Some((object, config)) = text.split_once('\t') else {
            return Err(invalid());
        };
        ensure(
            profile::guid(object)
                && profile::guid(config)
                && objects.insert(object.to_ascii_lowercase())
                && ids
                    .insert(config.to_ascii_lowercase(), (line, object))
                    .is_none(),
            "Ambiguous Hyper-V settings map",
        )?;
    }
    let mut rows = parse(&settings)?;
    // Detect collisions even with observations excluded by the current scope.
    for i in 0..rows.len() {
        let a = &rows[i];
        let collision = rows.iter().any(|b| {
            a.instance != b.instance
                && (a.configuration == b.configuration || a.file.eq_ignore_ascii_case(&b.file))
        });
        let r = &mut rows[i];
        if !selected.contains(r.kind) {
            r.reason = "outside_scope";
            continue;
        }
        if collision {
            r.reason = "ambiguous_settings";
            continue;
        }
        let Some(&(line, id)) = ids.get(&r.configuration) else {
            r.reason = "unknown_configuration";
            continue;
        };
        r.mapping_line = Some(line);
        let link = inventory.rows.iter().find(|l| {
            let object = if l.checkpoint == "-" {
                &l.vm
            } else {
                &l.checkpoint
            };
            object.eq_ignore_ascii_case(id)
        });
        r.reason = match link {
            None => "unknown_object",
            Some(l) if !l.vm.eq_ignore_ascii_case(&r.vm) => "foreign_vm",
            Some(l) if (l.checkpoint == "-") != (r.kind == "current") => "wrong_object_kind",
            Some(l) if l.config != r.file => "foreign_file",
            Some(l) if l.reason != "matching_lab_chain" => "unresolved_object",
            Some(l) => {
                r.object_line = Some(l.object_line);
                "matching_lab_settings"
            }
        };
    }
    // Evaluate against the same immutable direct matches regardless of row order.
    let chains = rows
        .iter()
        .map(|r| parent_chain(r, &rows))
        .collect::<Vec<_>>();
    for (r, (lines, error)) in rows.iter_mut().zip(chains) {
        r.ancestors = lines;
        if r.object_line.is_some()
            && let Some(reason) = error
        {
            r.object_line = None;
            r.reason = reason;
        }
    }
    Ok(Report {
        schema: "difiro.virt-settings-report/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        inventory,
        mapping,
        settings,
        scope,
        scope_version,
        rows,
    })
}

impl Report {
    pub(in crate::virt) fn summary(&self) -> String {
        let mut s = format!(
            "Hyper-V · synthetic settings v{} · start and VMCX content unconfirmed.\n",
            self.scope_version
        );
        for r in &self.rows {
            s.push_str(&format!(
                "VSSD {} · {} · {} · VM {} · configuration {} · {} · parent rows {:?}\n",
                r.line, r.kind, r.reason, r.vm, r.configuration, r.file, r.ancestors
            ));
        }
        s
    }
}

/// Both partial results are preserved even when attribution fails.
#[derive(Debug, Serialize)]
pub struct Common {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    reason: &'static str,
    link: Option<CommonLink>,
    pair: pair::Report,
    settings: Report,
}

#[derive(Debug, Clone, Serialize)]
struct CommonLink {
    current_line: usize,
    point_line: usize,
    current_mapping_line: usize,
    point_mapping_line: usize,
}

fn relate(
    settings: &Report,
    pair: &pair::PairLink,
) -> std::result::Result<CommonLink, &'static str> {
    let lookup = |object, kind, id: &str| {
        let mut rows = settings
            .rows
            .iter()
            .filter(|r| r.object_line == Some(object));
        let row = rows.next().ok_or("missing_settings_link")?;
        if rows.next().is_some()
            || row.kind != kind
            || row.reason != "matching_lab_settings"
            || !row.vm.eq_ignore_ascii_case(&pair.vm)
        {
            return Err("conflicting_settings_link");
        }
        let line = row.mapping_line.ok_or("missing_mapping")?;
        let expected = format!("{id}\t{}", row.configuration);
        if line < 2
            || !settings
                .mapping
                .tsv
                .lines()
                .nth(line - 1)
                .is_some_and(|s| s.eq_ignore_ascii_case(&expected))
        {
            return Err("conflicting_mapping");
        }
        Ok((row, line))
    };
    let (vm, current_mapping_line) = lookup(pair.vm_line, "current", &pair.vm)?;
    let (point, point_mapping_line) = lookup(pair.checkpoint_line, "checkpoint", &pair.checkpoint)?;
    if vm.parent != Some(point.instance)
        || vm.ancestors != [point.line]
        || point.parent.is_some()
        || !point.ancestors.is_empty()
    {
        return Err("different_settings_parent");
    }
    Ok(CommonLink {
        current_line: vm.line,
        point_line: point.line,
        current_mapping_line,
        point_mapping_line,
    })
}

pub(in crate::virt) fn join(pair: pair::Report, settings: Report) -> Result<Common> {
    let a = &pair.inventory;
    let b = &settings.inventory;
    for (x, y) in [
        (&a.objects, &b.objects),
        (&a.files, &b.files),
        (&a.scope, &b.scope),
    ] {
        ensure(
            x.sha256 == y.sha256 && x.tsv == y.tsv,
            "Different Hyper-V inventories",
        )?;
    }
    let (reason, link) = match pair
        .link
        .as_ref()
        .ok_or("unresolved_pair")
        .and_then(|p| relate(&settings, p))
    {
        Ok(link) => ("matching_lab_inventory", Some(link)),
        Err(reason) => (reason, None),
    };
    Ok(Common {
        schema: "difiro.virt-hyperv-common/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        reason,
        link,
        pair,
        settings,
    })
}

impl Common {
    #[cfg(test)]
    pub(in crate::virt) fn pin_lab_version(&mut self, version: &'static str) {
        self.version = version;
        self.settings.version = version;
        self.settings.inventory.version = version;
    }

    pub(in crate::virt) fn summary(&self) -> String {
        let mut s = format!(
            "Hyper-V · common inventory · {} · lab data only\n",
            self.reason
        );
        if let Some(link) = &self.link {
            s.push_str(&format!(
                "Settings {} · checkpoint {} · ID maps {} and {}\n",
                link.current_line,
                link.point_line,
                link.current_mapping_line,
                link.point_mapping_line
            ));
        }
        s.push_str(&self.pair.summary());
        s.push('\n');
        s.push_str(&self.settings.summary());
        s
    }
}

/// These are lab labels in operator-specified order. Neither label identifies
/// a VM. Only extend the exact two rows proved by the common inventory.
#[derive(Debug, Serialize)]
pub struct Labels {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    reason: &'static str,
    link: Option<CommonLink>,
    common: Common,
    current: storage_layout::Report,
    checkpoint: storage_layout::Report,
}

fn bind_labels(
    common: &Common,
    current: &str,
    checkpoint: &str,
) -> std::result::Result<CommonLink, &'static str> {
    let link = common.link.as_ref().ok_or("unresolved_common")?;
    if current == checkpoint {
        return Err("duplicate_label");
    }
    let find = |id: &str, line| {
        let mut rows = common
            .settings
            .rows
            .iter()
            .filter(|row| row.configuration == id);
        let row = rows.next().ok_or("missing_label")?;
        if rows.next().is_some() || row.line != line {
            return Err("conflicting_label");
        }
        Ok(row)
    };
    // join() already checked owner, parent, roles, ancestors and both map
    // entries. Do not select another pair of settings even if locally valid.
    let a = find(current, link.current_line)?;
    let b = find(checkpoint, link.point_line)?;
    if a.vm == current
        || a.vm == checkpoint
        || a.object_line == b.object_line
        || link.current_mapping_line == link.point_mapping_line
    {
        return Err("ambiguous_label");
    }
    Ok(link.clone())
}

pub(in crate::virt) fn labels(
    common: Common,
    current: storage_layout::Report,
    checkpoint: storage_layout::Report,
) -> Labels {
    let (reason, link) = match bind_labels(&common, current.label(), checkpoint.label()) {
        Ok(link) => ("matching_lab_labels", Some(link)),
        Err(reason) => (reason, None),
    };
    Labels {
        schema: "difiro.virt-hyperv-labels/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        reason,
        link,
        common,
        current,
        checkpoint,
    }
}

impl Labels {
    #[cfg(test)]
    pub(in crate::virt) fn pin_lab_version(&mut self, version: &'static str) {
        self.version = version;
    }

    #[cfg(test)]
    pub(in crate::virt) fn into_common(self) -> Common {
        self.common
    }

    pub(in crate::virt) fn summary(&self) -> String {
        let mut text = format!("Hyper-V · lab labels · {}\n", self.reason);
        if let Some(link) = &self.link {
            text.push_str(&format!(
                "LabId · current {} · checkpoint {} · maps {} and {}\n",
                link.current_line,
                link.point_line,
                link.current_mapping_line,
                link.point_mapping_line
            ));
        } else {
            text.push_str("Labels are not linked to the inventory.\n");
        }
        format!(
            "{text}Input 8 · {}\nInput 9 · {}\n{}",
            self.current.summary(),
            self.checkpoint.summary(),
            self.common.summary()
        )
    }
}

#[cfg(test)]
pub(in crate::virt) mod tests {
    use super::super::tests::{files, objects};
    use super::*;
    use lab::src;
    const BASE: &str = include_str!("../../../rules/virt/hyperv.tsv");
    const RULE: &str = include_str!("../../../rules/virt/settings.tsv");
    const VM: &str = "AAAAAAAA-2222-3333-4444-555555555555";
    const CP: &str = "cccccccc-2222-3333-4444-555555555555";
    const LIVE: &str = "11111111-2222-3333-4444-555555555555";
    const SNAP: &str = "22222222-2222-3333-4444-555555555555";
    use super::super::tests::{STORAGE_VERSION, storage_page};

    pub(in crate::virt) fn batch_table(name: &str, data: String) -> Source {
        const OUT: &str = r"C:\Users\labtest\lab-virt-24-42";
        Source {
            path: format!(r"{OUT}\virt04-{name}.tsv"),
            ..src(&data.replace('\n', "\r\n"))
        }
    }

    pub(in crate::virt) fn batch_settings(inventory: super::super::Report) -> Report {
        let vm = VM.to_ascii_lowercase();
        let [live, snap, recovery, beta, lost] =
            [1, 2, 3, 4, 5].map(|i| format!("1000000{i}-aaaa-bbbb-cccc-111111111111"));
        let other = "bbbbbbbb-2222-3333-4444-555555555555";
        let missing = "dddddddd-2222-3333-4444-555555555555";
        let mapping = format!(
            "difiro.virt-settings-map/1\tsynthetic\n{CP}\t{snap}\n{vm}\t{live}\n{other}\t{beta}\n{missing}\t{lost}\n"
        );
        let rows = format!(
            "difiro.virt-settings/1\tsynthetic\n\
        11\t{}\t{live}\tMicrosoft:Hyper-V:System:Realized\tAlpha.vmcx\t22\n\
        22\t{vm}\t{}\tMicrosoft:Hyper-V:Snapshot:Realized\tSnap.vmcx\t-\n\
        33\t{vm}\t{recovery}\tMicrosoft:Hyper-V:Snapshot:Recovery\tRecovery.vmcx\t22\n\
        44\t{other}\t{beta}\tMicrosoft:Hyper-V:System:Realized\tBeta.vmcx\t-\n\
        55\t{vm}\t{lost}\tMicrosoft:Hyper-V:Snapshot:Realized\tLost.vmcx\t-\n",
            VM.to_ascii_uppercase(),
            snap.to_ascii_uppercase()
        );
        let mut report = compare(
            inventory,
            batch_table("ids", mapping),
            batch_table("settings", rows),
            Source {
                path: r"D:\virt-settings.tsv".into(),
                ..src(RULE)
            },
        )
        .unwrap();
        report.version = STORAGE_VERSION;
        report.inventory.version = STORAGE_VERSION;
        report
    }

    pub(in crate::virt::hyperv) fn batch_inventory() -> super::super::Report {
        let a = VM.to_ascii_lowercase();
        let b = "bbbbbbbb-2222-3333-4444-555555555555";
        let d = "dddddddd-2222-3333-4444-555555555555";
        let e = "eeeeeeee-2222-3333-4444-555555555555";
        let objects = batch_table(
            "objects",
            format!(
                "difiro.virt-hyperv-objects/1\tsynthetic\n\
            {a}\t-\tAlpha.vmcx\tBase.vhdx\n\
            {a}\t{CP}\tSnap.vmcx\tLeaf.avhdx\n\
            {a}\t{d}\tLost.vmcx\tLost.avhdx\n\
            {b}\t-\tBeta.vmcx\tBeta.vhdx\n\
            {a}\t{e}\tLoop.vmcx\tLoop.avhdx\n"
            ),
        );
        let files = batch_table(
            "files",
            format!(
                "difiro.virt-hyperv-files/1\tsynthetic\n\
            Leaf.avhdx\t{a}\tMid.avhdx\nBase.vhdx\t{a}\t-\nAlpha.vmcx\t{a}\t-\n\
            Mid.avhdx\t{a}\tBase.vhdx\nSnap.vmcx\t{CP}\t-\nLost.avhdx\t{a}\tGone.vhdx\n\
            Lost.vmcx\t{d}\t-\nBeta.vmcx\t{a}\t-\nBeta.vhdx\t{b}\t-\n\
            Loop.vmcx\t{e}\t-\nLoop.avhdx\t{a}\tBack.avhdx\nBack.avhdx\t{a}\tLoop.avhdx\nOther.vhdx\t{b}\t-\n"
            ),
        );
        let scope = Source {
            path: r"D:\virt-hyperv.tsv".into(),
            ..src(BASE)
        };
        let mut inventory = super::super::compare(objects, files, scope).unwrap();
        inventory.version = STORAGE_VERSION;
        inventory
    }

    #[test]
    fn settings_inventory_pages() {
        let report = batch_settings(batch_inventory());
        let inventory = &report.inventory;
        assert_eq!(inventory.unreferenced, [14]);
        assert_eq!(inventory.matches, 2);
        assert_eq!(
            report
                .rows
                .iter()
                .map(|r| r.object_line)
                .collect::<Vec<_>>(),
            [Some(2), Some(3), None, None, None]
        );
        assert_eq!(
            storage_page(inventory, &inventory.summary()),
            "462208fa7826397526dce6470172de9d4b7f03b6eedb1bd04a409c1c63c6fe48"
        );
        assert_eq!(
            storage_page(&report, &report.summary()),
            "082c5cb7d8284f0aafcf0a1ddd932b391960b29e50522397b182792ffca95ebd"
        );
    }

    fn ids() -> String {
        format!("difiro.virt-settings-map/1\tsynthetic\n{CP}\t{SNAP}\n{VM}\t{LIVE}\n")
    }
    fn sample() -> String {
        format!(
            "difiro.virt-settings/1\tsynthetic\n1\t{VM}\t{LIVE}\tMicrosoft:Hyper-V:System:Realized\tAlpha.vmcx\t2\n2\t{VM}\t{SNAP}\tMicrosoft:Hyper-V:Snapshot:Realized\tSnap.vmcx\t-\n"
        )
    }
    fn run(mapping: &str, data: &str, rule: &str) -> Result<Report> {
        compare(
            super::super::compare(src(&objects()), src(&files()), src(BASE))?,
            src(mapping),
            src(data),
            src(rule),
        )
    }
    #[test]
    fn settings_identity() {
        let data = sample();
        let r = run(&ids(), &data, RULE).unwrap();
        assert_eq!(r.rows[0].object_line, Some(3));
        assert_eq!(r.rows[0].mapping_line, Some(3));
        assert_eq!(r.rows[0].ancestors, [3]);
        assert_eq!(r.rows[1].object_line, Some(2));
        assert_ne!(r.rows[0].configuration, r.rows[0].vm);
        let rev = format!(
            "{}\n{}\n{}\n",
            data.lines().next().unwrap(),
            data.lines().nth(2).unwrap(),
            data.lines().nth(1).unwrap()
        );
        let r = run(&ids(), &rev, RULE).unwrap();
        assert_eq!(r.rows[1].ancestors, [2]);
        assert_eq!(r.rows[1].object_line, Some(3));
        let r = run(&ids(), &data, &RULE.replace("checkpoint\n", "")).unwrap();
        assert_eq!(r.rows[0].reason, "unresolved_settings_parent");
        assert_eq!(r.rows[1].reason, "outside_scope");
    }
    #[test]
    fn settings_edges() {
        let s = sample();
        for (data, why, parent) in [
            (
                s.replace("vmcx\t-", "vmcx\t2"),
                "settings_cycle",
                "settings_cycle",
            ),
            (
                s.replace("vmcx\t-", "vmcx\t9"),
                "missing_settings_parent",
                "missing_settings_parent",
            ),
            (
                s.replace(&format!("2\t{VM}\t"), &format!("2\t{CP}\t")),
                "foreign_settings_parent",
                "foreign_vm",
            ),
            (
                s.replace("Snap.vmcx", "Other.vmcx"),
                "unresolved_settings_parent",
                "foreign_file",
            ),
            (
                s.replace("Snap.vmcx", "ALPHA.vmcx"),
                "ambiguous_settings",
                "ambiguous_settings",
            ),
            (
                s.replace(SNAP, LIVE),
                "ambiguous_settings",
                "ambiguous_settings",
            ),
            (
                s.replace(SNAP, CP),
                "unresolved_settings_parent",
                "unknown_configuration",
            ),
            (
                s.replace("Snapshot:Realized", "Snapshot:Recovery"),
                "wrong_parent_kind",
                "outside_scope",
            ),
            (
                s.replace("Snapshot:Realized", "Snapshot:Replica:Standard"),
                "wrong_parent_kind",
                "outside_scope",
            ),
            (
                s.replace("Snapshot:Realized", "System:Realized"),
                "wrong_parent_kind",
                "wrong_object_kind",
            ),
        ] {
            let r = run(&ids(), &data, RULE).unwrap();
            assert_eq!((r.rows[0].reason, r.rows[1].reason), (why, parent));
            assert!(r.rows.iter().all(|r| r.object_line.is_none()));
        }
    }
    #[test]
    fn settings_reject_invalid() {
        let s = sample();
        for broken in [
            s.replace("\n2\t", "\n1\t"),
            s.replace("Alpha.vmcx", "../Alpha.vmcx"),
            s.replace("Snap.vmcx", r"\\host\Snap.vmcx"),
            s.replace("Realized", "Other"),
            s.replace("vmcx\t-", "vmcx\t02"),
            s.replace(VM, "bad"),
            s.replace("synthetic", "live"),
            s.replace(LIVE, "-"),
        ] {
            assert!(run(&ids(), &broken, RULE).is_err());
        }
        for bad in [
            ids().replace(SNAP, LIVE),
            ids().replace(CP, &VM.to_ascii_lowercase()),
            ids().replace(LIVE, "?"),
        ] {
            assert!(run(&bad, &s, RULE).is_err());
        }
        assert!(run(&ids(), &s, &RULE.replace("current", "recovery")).is_err());
    }
    #[test]
    fn settings_integrity() {
        lab::joined_integrity(
            "virt-settings",
            &[
                objects(),
                files(),
                ids(),
                sample(),
                BASE.into(),
                RULE.into(),
            ],
            ["matching_lab_settings", LIVE, "not_established"],
        );
    }
}
