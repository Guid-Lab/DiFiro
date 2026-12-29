//! Only operator-supplied paths. A collector hash does not identify a workstation.
use super::*;
use std::collections::BTreeSet;

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum Review {
    Set(Box<set::Report>),
    Single(Box<Inventory>),
    Combined(Box<Combined>),
    Profile(Box<profile::Report>),
    DiskId(Box<disk_id::Report>),
    Linked(Box<profile::linked::Report>),
    Wsl(Box<wsl::Report>),
    Disks(Box<disks::Report>),
    Vhdx(Box<vhdx::Report>),
    HyperV(Box<hyperv::Report>),
    Settings(Box<hyperv::settings::Report>),
    StorageSample(Box<hyperv::storage_sample::Report>),
    StorageTable(Box<hyperv::storage_table::Report>),
    StorageLayout(Box<hyperv::storage_layout::Report>),
    Labels(Box<hyperv::settings::Labels>),
    Copies(Box<hyperv::settings::copies::Report>),
    Common(Box<hyperv::settings::Common>),
    Transition(Box<hyperv::transition::Report>),
    Vmcx(Box<hyperv::vmcx::Report>),
    Worker(Box<hyperv::worker::Report>),
    VmSwitch(Box<hyperv::vmswitch::Report>),
    VmHistory(Box<hyperv::history::Report>),
    HyperVPair(Box<hyperv::pair::Report>),
    Sandbox(Box<sandbox::Report>),
    SandboxPair(Box<sandbox::Pair>),
    SandboxLaunch(Box<sandbox::launch::Launch>),
    Qemu(Box<qemu::Report>),
    QemuNative(Box<qemu::native::Report>),
    WslNative(Box<profile::native::Report>),
    VirtualBox(Box<virtualbox::Report>),
    VirtualBoxNative(Box<virtualbox::native::Report>),
    Vmware(Box<vmware::Report>),
    Audit(Box<audit::Report>),
    Timeline(Box<timeline::Report>),
    Network(Box<network::Report>),
    Joined(Box<disks::joined::Joined>),
}

#[derive(Debug, Serialize)]
pub struct Combined {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    station_link: &'static str,
    vm_execution: &'static str,
    scope: Source,
    scope_version: u32,
    gaps: usize,
    rows: Vec<Coverage>,
    observations: Vec<Inventory>,
    separate_history: Option<Inventory>,
}

#[derive(Debug, Serialize)]
struct Coverage {
    #[serde(flatten)]
    row: Row,
    observation_index: Option<usize>,
    history_scope_line: Option<usize>,
}

impl Review {
    /// The scope decides between the VIRT-01 process list and QEMU details.
    pub(crate) fn process(path: &str, scope: &str, pin: &str) -> Result<Self> {
        if Source::read(scope, pin).is_ok_and(|s| s.tsv.starts_with(qemu::native::SCOPE)) {
            return qemu::native::collect(path, scope, pin)
                .map(Box::new)
                .map(Self::QemuNative);
        }
        process::collect(path, scope, pin)
            .map(Box::new)
            .map(Self::Single)
    }

    /// The scope decides between the current profile and every local profile.
    pub(crate) fn profile(path: &str, scope: &str, pin: &str) -> Result<Self> {
        if Source::read(scope, pin).is_ok_and(|s| s.tsv.starts_with(profile::native::SCOPE)) {
            return profile::native::collect(path, scope, pin)
                .map(Box::new)
                .map(Self::WslNative);
        }
        profile::collect(path, scope, pin)
            .map(Box::new)
            .map(Self::Profile)
    }

    pub(crate) fn valid(files: &str, pins: &str, scopes: &str, sums: &str) -> bool {
        let n = files.split('|').count();
        let m = scopes.split('|').count();
        matches!((n, m), (1..=8, 1) | (2..=6, 2) | (7 | 10, 3) | (9, 4))
            && pins.split('|').count() == n
            && sums.split('|').count() == m
            && [files, scopes].iter().all(|list| {
                list.split('|')
                    .all(|s| crate::label(s) && !s.starts_with("--"))
            })
            && [pins, sums].iter().all(|list| {
                list.split('|')
                    .all(|s| crate::digest(&s.to_ascii_lowercase()))
            })
    }

    pub(crate) fn read(files: &str, pins: &str, scopes: &str, sums: &str) -> Result<Self> {
        ensure(
            Self::valid(files, pins, scopes, sums),
            "VIRT lists do not match",
        )?;
        Self::read_item(files, pins, scopes, sums, true)
    }

    pub(super) fn read_item(
        files: &str,
        pins: &str,
        scopes: &str,
        sums: &str,
        allow_set: bool,
    ) -> Result<Self> {
        let mut sources = files.split('|').zip(pins.split('|')).collect::<Vec<_>>();
        let mut rules = scopes.split('|').zip(sums.split('|'));
        let (path, pin) = rules.next().ok_or_else(invalid)?;
        let scope = Source::read(path, pin)?;
        // Only native copies need more than four files for one scope.
        ensure(
            sources.len() <= 4
                || rules.clone().next().is_some()
                || scope.tsv.starts_with(hyperv::vmcx::SCOPE)
                || scope.tsv.starts_with(hyperv::vmswitch::SCOPE)
                || scope.tsv.starts_with(virtualbox::native::SCOPE)
                || scope.tsv.starts_with(qemu::native::SCOPE),
            "Too many files for one VIRT scope",
        )?;
        // The third scope is reserved for joining the two Hyper-V projections.
        if rules.clone().count() >= 2 {
            ensure(
                allow_set && scope.tsv.starts_with(hyperv::SCOPE),
                "A separate Hyper-V inventory is required",
            )?;
            let [
                (a, p),
                (b, q),
                (m, r),
                base,
                child,
                (ids, s),
                (rows, t),
                ref rest @ ..,
            ] = sources[..]
            else {
                return Err(invalid());
            };
            let (disk_rule, digest) = rules.next().ok_or_else(invalid)?;
            let (setting_rule, pin) = rules.next().ok_or_else(invalid)?;
            let inventory = hyperv::compare(Source::read(a, p)?, Source::read(b, q)?, scope)?;
            let settings = hyperv::settings::compare(
                inventory.clone(),
                Source::read(ids, s)?,
                Source::read(rows, t)?,
                Source::read(setting_rule, pin)?,
            )?;
            let disks = vhdx::compare(base, child, Source::read(disk_rule, digest)?)?;
            let pair = hyperv::pair::compare(inventory, Source::read(m, r)?, disks)?;
            let common = hyperv::settings::join(pair, settings)?;
            if let Some((path, pin)) = rules.next() {
                let [active, point] = rest else {
                    return Err(invalid());
                };
                let layout_scope = Source::read(path, pin)?;
                let current =
                    hyperv::storage_layout::read(active.0, active.1, layout_scope.clone())?;
                let checkpoint = hyperv::storage_layout::read(point.0, point.1, layout_scope)?;
                return Ok(Self::Labels(Box::new(hyperv::settings::labels(
                    common, current, checkpoint,
                ))));
            }
            return match rest {
                [] => Ok(Self::Common(Box::new(common))),
                [(catalog, pin), active, point] => hyperv::settings::copies::compare(
                    common,
                    Source::read(catalog, pin)?,
                    [*active, *point],
                )
                .map(Box::new)
                .map(Self::Copies),
                _ => Err(invalid()),
            };
        }
        if scope.tsv.starts_with(hyperv::storage_sample::SCOPE) {
            ensure(
                allow_set && sources.len() == 1 && rules.next().is_none(),
                "A separate Hyper-V header sample and one scope are required",
            )?;
            return hyperv::storage_sample::read(files, pins, scope)
                .map(Box::new)
                .map(Self::StorageSample);
        }
        if scope.tsv.starts_with(hyperv::storage_table::SCOPE) {
            ensure(
                allow_set && sources.len() == 1 && rules.next().is_none(),
                "A separate Hyper-V object table and one scope are required",
            )?;
            return hyperv::storage_table::read(files, pins, scope)
                .map(Box::new)
                .map(Self::StorageTable);
        }
        if scope.tsv.starts_with(hyperv::storage_layout::SCOPE) {
            ensure(
                allow_set && sources.len() == 1 && rules.next().is_none(),
                "A separate 24 KiB Hyper-V sample and one scope are required",
            )?;
            return hyperv::storage_layout::read(files, pins, scope)
                .map(Box::new)
                .map(Self::StorageLayout);
        }
        if scope.tsv.starts_with(disk_id::SCOPE) {
            ensure(
                rules.next().is_none() && sources.len() <= 2,
                "One scope and one or two disk measurements",
            )?;
            let inputs = sources
                .into_iter()
                .map(|(f, p)| Source::read(f, p))
                .collect::<Result<Vec<_>>>()?;
            return disk_id::compare(inputs, scope)
                .map(Box::new)
                .map(Self::DiskId);
        }
        if scope.tsv.starts_with(set::SCOPE) {
            ensure(
                allow_set && sources.len() == 1 && rules.next().is_none(),
                "One VIRT set without nesting",
            )?;
            return set::compare(Source::read(files, pins)?, scope)
                .map(Box::new)
                .map(Self::Set);
        }
        if scope.tsv.starts_with(qemu::SCOPE) {
            ensure(rules.next().is_none(), "One QEMU scope")?;
            let [(a, p), (b, q), (c, r), extra @ ..] = sources.as_slice() else {
                return Err(invalid());
            };
            let observation = match extra {
                [] => None,
                [(path, pin)] if allow_set => Some(Source::bounded(path, pin, 256)?),
                _ => return Err(invalid()),
            };
            return qemu::compare(
                Source::read(a, p)?,
                Source::read(b, q)?,
                Source::bounded(c, r, qemu::MAX_BYTES)?,
                observation,
                scope,
            )
            .map(Box::new)
            .map(Self::Qemu);
        }
        if scope.tsv.starts_with(virtualbox::SCOPE) {
            ensure(rules.next().is_none(), "One VirtualBox scope")?;
            let [(a, p), (b, q), (c, r), extra @ ..] = sources.as_slice() else {
                return Err(invalid());
            };
            let prefix = match extra {
                [] => None,
                [input] if allow_set => Some(*input),
                _ => return Err(invalid()),
            };
            return virtualbox::compare(
                Source::bounded(a, p, virtualbox::MAX_XML)?,
                Source::bounded(b, q, virtualbox::MAX_XML)?,
                Source::read(c, r)?,
                scope,
                prefix,
            )
            .map(Box::new)
            .map(Self::VirtualBox);
        }
        if scope.tsv.starts_with(vmware::SCOPE) {
            let [(a, p), (b, q), rest @ ..] = sources.as_slice() else {
                return Err(invalid());
            };
            let fragment = match (rest, rules.next()) {
                ([(f, r)], None) if allow_set => {
                    return vmware::compare_origin(
                        Source::read(a, p)?,
                        Source::read(b, q)?,
                        scope,
                        Source::bounded(f, r, 4096)?,
                    )
                    .map(Box::new)
                    .map(Self::Vmware);
                }
                ([], None) => None,
                ([(f, r)], Some((selection, pin))) if allow_set => {
                    Some((Source::bounded(f, r, 128)?, Source::read(selection, pin)?))
                }
                _ => return Err(invalid()),
            };
            return vmware::compare(Source::read(a, p)?, Source::read(b, q)?, scope, fragment)
                .map(Box::new)
                .map(Self::Vmware);
        }
        if scope.tsv.starts_with(audit::SCOPE)
            || scope.tsv.starts_with(audit::SHARE)
            || scope.tsv.starts_with(audit::FILTER)
        {
            ensure(
                allow_set && sources.len() == 1 && rules.next().is_none(),
                "One EVTX excerpt and one scope",
            )?;
            return audit::read(files, pins, scope)
                .map(Box::new)
                .map(Self::Audit);
        }
        if scope.tsv.starts_with(timeline::SCOPE) {
            ensure(rules.next().is_none(), "One chronology scope")?;
            let [(a, p), (b, q)] = sources.as_slice() else {
                return Err(invalid());
            };
            return timeline::compare(Source::read(a, p)?, Source::read(b, q)?, scope)
                .map(Box::new)
                .map(Self::Timeline);
        }
        if scope.tsv.starts_with(network::SCOPE) {
            ensure(rules.next().is_none(), "One network scope")?;
            let [(a, p), (b, q)] = sources.as_slice() else {
                return Err(invalid());
            };
            return network::compare(Source::read(a, p)?, Source::read(b, q)?, scope)
                .map(Box::new)
                .map(Self::Network);
        }
        if scope.tsv.starts_with(hyperv::vmcx::SCOPE) {
            if let Some((path, pin)) = rules.next() {
                ensure(
                    allow_set && rules.next().is_none(),
                    "VMCX files with a Worker log only as a separate measurement with two scopes",
                )?;
                return hyperv::history::read(&sources, scope, Source::read(path, pin)?)
                    .map(Box::new)
                    .map(Self::VmHistory);
            }
            ensure(
                allow_set && rules.next().is_none(),
                "VMCX files only as a separate measurement with one scope",
            )?;
            return hyperv::vmcx::compare(&sources, scope)
                .map(Box::new)
                .map(Self::Vmcx);
        }
        if scope.tsv.starts_with(virtualbox::native::SCOPE) {
            ensure(
                allow_set && rules.next().is_none(),
                "VirtualBox files only as a separate measurement with one scope",
            )?;
            return virtualbox::native::compare(&sources, scope)
                .map(Box::new)
                .map(Self::VirtualBoxNative);
        }
        if scope.tsv.starts_with(profile::native::SCOPE) {
            ensure(
                allow_set && rules.next().is_none() && sources.len() == 1,
                "WSL profile inventory only separately, with one scope",
            )?;
            let (path, pin) = sources[0];
            return profile::native::decode(Source::read(path, pin)?, scope)
                .map(Box::new)
                .map(Self::WslNative);
        }
        if scope.tsv.starts_with(qemu::native::SCOPE) {
            ensure(
                allow_set && rules.next().is_none(),
                "QEMU files only as a separate measurement with one scope",
            )?;
            return qemu::native::compare(&sources, scope)
                .map(Box::new)
                .map(Self::QemuNative);
        }
        if scope.tsv.starts_with(hyperv::worker::SCOPE) {
            ensure(
                allow_set && rules.next().is_none(),
                "Worker log only as a separate measurement with one scope",
            )?;
            return hyperv::worker::read(&sources, scope)
                .map(Box::new)
                .map(Self::Worker);
        }
        if scope.tsv.starts_with(hyperv::vmswitch::SCOPE) {
            ensure(
                allow_set && rules.next().is_none(),
                "Switch events only as a separate measurement with one scope",
            )?;
            return hyperv::vmswitch::read(&sources, scope)
                .map(Box::new)
                .map(Self::VmSwitch);
        }
        if scope.tsv.starts_with(vhdx::SCOPE) {
            let [base, child] = sources[..] else {
                return Err(invalid());
            };
            ensure(
                allow_set && rules.next().is_none(),
                "VHDX pair only as a separate measurement with one scope",
            )?;
            return vhdx::compare(base, child, scope)
                .map(Box::new)
                .map(Self::Vhdx);
        }
        if scope.tsv.starts_with(hyperv::SCOPE) {
            if let Some((selection, pin)) = rules.next() {
                ensure(
                    allow_set && rules.next().is_none(),
                    "Hyper-V linkage only outside a set",
                )?;
                let [(a, p), (b, q), (m, r), ref tail @ ..] = sources[..] else {
                    return Err(invalid());
                };
                let inventory = hyperv::compare(Source::read(a, p)?, Source::read(b, q)?, scope)?;
                let selection = Source::read(selection, pin)?;
                if tail.is_empty() {
                    return hyperv::transition::compare(inventory, Source::read(m, r)?, selection)
                        .map(Box::new)
                        .map(Self::Transition);
                }
                if let [(path, pin)] = tail {
                    return hyperv::settings::compare(
                        inventory,
                        Source::read(m, r)?,
                        Source::read(path, pin)?,
                        selection,
                    )
                    .map(Box::new)
                    .map(Self::Settings);
                }
                let [base, child] = tail else {
                    return Err(invalid());
                };
                let mapping = Source::read(m, r)?;
                let disks = vhdx::compare(*base, *child, selection)?;
                return hyperv::pair::compare(inventory, mapping, disks)
                    .map(Box::new)
                    .map(Self::HyperVPair);
            }
            let [(a, p), (b, q)] = sources.as_slice() else {
                return Err(invalid());
            };
            return hyperv::compare(Source::read(a, p)?, Source::read(b, q)?, scope)
                .map(Box::new)
                .map(Self::HyperV);
        }
        if scope.tsv.starts_with(disks::SCOPE) {
            ensure(rules.next().is_none(), "One WSL disk scope")?;
            let [(a, p), (b, q)] = sources.as_slice() else {
                return Err(invalid());
            };
            return disks::compare(Source::read(a, p)?, Source::read(b, q)?, scope)
                .map(Box::new)
                .map(Self::Disks);
        }
        if scope.tsv.starts_with(sandbox::SCOPE) {
            let read = |&(file, pin): &(&str, &str)| Source::bounded(file, pin, 65536);
            if let Some((path, pin)) = rules.next() {
                ensure(
                    allow_set && rules.next().is_none(),
                    "Sandbox with a Worker log only as a separate measurement with two scopes",
                )?;
                let [one, logs @ ..] = sources.as_slice() else {
                    return Err(invalid());
                };
                let configuration = sandbox::inspect(read(one)?, scope)?;
                let log = hyperv::worker::read(logs, Source::read(path, pin)?)?;
                return Ok(Self::SandboxLaunch(Box::new(sandbox::launch::read(
                    configuration,
                    log,
                ))));
            }
            return match sources.as_slice() {
                [one] => sandbox::inspect(read(one)?, scope)
                    .map(Box::new)
                    .map(Self::Sandbox),
                [a, b] if allow_set => sandbox::compare(read(a)?, read(b)?, scope)
                    .map(Box::new)
                    .map(Self::SandboxPair),
                _ => Err(invalid()),
            };
        }
        if !files.contains('|') {
            if scope.tsv.starts_with(wsl::SCOPE) {
                return profile::decode(Source::bounded(files, pins, profile::MAX_BYTES)?, scope)
                    .map(Box::new)
                    .map(Self::Profile);
            }
            return inspect_scoped(files, pins, scope)
                .map(Box::new)
                .map(Self::Single);
        }
        if scope.tsv.starts_with(wsl::SCOPE) {
            if let Some((disk_path, disk_pin)) = rules.next() {
                let [(a, p), (b, q), (c, r), (d, t), rest @ ..] = sources.as_slice() else {
                    return Err(invalid());
                };
                let profile = profile::decode(Source::bounded(a, p, profile::MAX_BYTES)?, scope)?;
                let listing = Source::read(b, q)?;
                let linked = match rest {
                    [] => profile::linked::compare(profile, listing)?,
                    [(path, pin)] if allow_set => {
                        profile::linked::with_hive(profile, listing, path, pin)?
                    }
                    [(path, pin), (reference, sum)] if allow_set => profile::linked::with_import(
                        profile,
                        listing,
                        path,
                        pin,
                        Source::bounded(reference, sum, 1024)?,
                    )?,
                    _ => return Err(invalid()),
                };
                let sample = disks::compare(
                    Source::read(c, r)?,
                    Source::read(d, t)?,
                    Source::read(disk_path, disk_pin)?,
                )?;
                return Ok(Self::Joined(Box::new(disks::joined::Joined::new(
                    linked, sample,
                ))));
            }
            if let [(a, p), (b, q), (path, pin)] = sources.as_slice() {
                ensure(allow_set, "REGF copy only in a separate WSL comparison")?;
                let profile = profile::decode(Source::bounded(a, p, profile::MAX_BYTES)?, scope)?;
                return profile::linked::with_hive(profile, Source::read(b, q)?, path, pin)
                    .map(Box::new)
                    .map(Self::Linked);
            }
            let [(a, p), (b, q)] = sources.as_slice() else {
                return Err(invalid());
            };
            let first = Source::bounded(a, p, profile::MAX_BYTES)?;
            let listing = Source::read(b, q)?;
            if first.tsv.starts_with(profile::HEADER) {
                return profile::linked::compare(profile::decode(first, scope)?, listing)
                    .map(Box::new)
                    .map(Self::Linked);
            }
            return wsl::compare(first, listing, scope)
                .map(Box::new)
                .map(Self::Wsl);
        }
        let (scope_version, rows) = parse_scope(&scope)?;
        let mut rows: Vec<_> = rows
            .into_iter()
            .map(|row| Coverage {
                row,
                observation_index: None,
                history_scope_line: None,
            })
            .collect();
        let history = rules.next().map(|pair| (sources.pop(), pair));
        let mut observations = Vec::new();
        let mut seen = BTreeSet::new();
        let mut collector = None;
        for (i, (path, pin)) in sources.into_iter().enumerate() {
            let item = project(Source::read(path, pin)?, scope.clone())?;
            let (kind, origin) = item.local_origin()?;
            ensure(seen.insert(kind), "Repeated VIRT inventory kind")?;
            let id = (&origin.collector_version, &origin.collector_sha256);
            let first = collector.get_or_insert_with(|| (id.0.clone(), id.1.clone()));
            ensure(
                id == (&first.0, &first.1),
                "Different VIRT collector versions or checksums",
            )?;
            for r in item.rows.iter().filter(|r| r.source_line.is_some()) {
                let c = slot(&mut rows, r)?;
                ensure(c.observation_index.is_none(), "Repeated VIRT observation")?;
                c.observation_index = Some(i);
                c.row.source_line = r.source_line;
                c.row.source_line_end = r.source_line_end;
                c.row.state.clone_from(&r.state);
            }
            observations.push(item);
        }
        let separate_history = if let Some((file, (path, pin))) = history {
            let (input, sum) = file.ok_or_else(invalid)?;
            let comparison = clients::inspect(input, sum, Source::read(path, pin)?)?;
            for r in &comparison.rows {
                let c = slot(&mut rows, r)?;
                // No session binding. Even a perfect match cannot fill a station gap.
                c.history_scope_line = Some(r.scope_line);
            }
            Some(comparison)
        } else {
            None
        };
        let gaps = rows.iter().filter(|c| is_gap(&c.row.state)).count();
        Ok(Self::Combined(Box::new(Combined {
            schema: "difiro.virt-combined/1",
            version: VERSION,
            state: "incomplete",
            station_link: "not_established",
            vm_execution: "not_established",
            scope,
            scope_version,
            gaps,
            rows,
            observations,
            separate_history,
        })))
    }
    pub(crate) fn state(&self) -> &'static str {
        match self {
            Self::Single(r) => r.state,
            Self::Combined(r) => r.state,
            Self::Set(_)
            | Self::DiskId(_)
            | Self::Profile(_)
            | Self::Wsl(_)
            | Self::Linked(_)
            | Self::Disks(_)
            | Self::Qemu(_)
            | Self::VirtualBox(_)
            | Self::VirtualBoxNative(_)
            | Self::QemuNative(_)
            | Self::WslNative(_)
            | Self::Vmware(_)
            | Self::Audit(_)
            | Self::Timeline(_)
            | Self::Network(_)
            | Self::SandboxPair(_)
            | Self::SandboxLaunch(_)
            | Self::Sandbox(_)
            | Self::Vhdx(_)
            | Self::HyperV(_)
            | Self::StorageSample(_)
            | Self::StorageTable(_)
            | Self::StorageLayout(_)
            | Self::Labels(_)
            | Self::Copies(_)
            | Self::Common(_)
            | Self::Settings(_)
            | Self::Transition(_)
            | Self::Vmcx(_)
            | Self::Worker(_)
            | Self::VmSwitch(_)
            | Self::VmHistory(_)
            | Self::HyperVPair(_)
            | Self::Joined(_) => "incomplete",
        }
    }
    pub fn summary(&self) -> String {
        match self {
            Self::Set(r) => r.summary(),
            Self::Single(r) => r.summary(),
            Self::Combined(r) => r.summary(),
            Self::DiskId(r) => r.summary(),
            Self::Profile(r) => r.summary(),
            Self::Linked(r) => r.summary(),
            Self::Wsl(r) => r.summary(),
            Self::Disks(r) => r.summary(),
            Self::Vhdx(r) => r.summary(),
            Self::HyperV(r) => r.summary(),
            Self::StorageSample(r) => r.summary(),
            Self::StorageTable(r) => r.summary(),
            Self::StorageLayout(r) => r.summary(),
            Self::Labels(r) => r.summary(),
            Self::Copies(r) => r.summary(),
            Self::Common(r) => r.summary(),
            Self::Settings(r) => r.summary(),
            Self::Transition(r) => r.summary(),
            Self::Vmcx(r) => r.summary(),
            Self::VirtualBoxNative(r) => r.summary(),
            Self::QemuNative(r) => r.summary(),
            Self::WslNative(r) => r.summary(),
            Self::Worker(r) => r.summary(),
            Self::VmSwitch(r) => r.summary(),
            Self::VmHistory(r) => r.summary(),
            Self::HyperVPair(r) => r.summary(),
            Self::SandboxPair(r) => r.summary(),
            Self::SandboxLaunch(r) => r.summary(),
            Self::Sandbox(r) => r.summary(),
            Self::Qemu(r) => r.summary(),
            Self::VirtualBox(r) => r.summary(),
            Self::Vmware(r) => r.summary(),
            Self::Audit(r) => r.summary(),
            Self::Timeline(r) => r.summary(),
            Self::Network(r) => r.summary(),
            Self::Joined(r) => r.summary(),
        }
    }
}

fn slot<'a>(rows: &'a mut [Coverage], row: &Row) -> Result<&'a mut Coverage> {
    rows.iter_mut()
        .find(|c| c.row.kind == row.kind && c.row.signal == row.signal)
        .ok_or_else(invalid)
}

impl Inventory {
    fn local_origin(&self) -> Result<(&'static str, &Origin)> {
        if let Some(obs) = &self.service_observation {
            return Ok((service::HEADER, &obs.origin));
        }
        if let Some(obs) = &self.feature_observation {
            return Ok((features::HEADER, &obs.origin));
        }
        if let Some(obs) = &self.process_observation {
            return Ok((process::HEADER, &obs.origin));
        }
        if let Some(obs) = &self.program_observation
            && self.inventory.tsv.starts_with(programs::HEADER)
        {
            return Ok((programs::HEADER, &obs.origin));
        }
        Err(Error::Invalid(
            "The set requires Windows inventories and program schema /2".into(),
        ))
    }
}

impl Combined {
    fn summary(&self) -> String {
        let mut lines = vec![
            format!(
                "Windows inventories · scope v{} · gaps {} of {}",
                self.scope_version,
                self.gaps,
                self.rows.len()
            ),
            "A common computer or a machine start is not confirmed. Scope SHA-256 · ".to_owned()
                + &self.scope.sha256,
        ];
        for c in &self.rows {
            let mut line = c.row.summary();
            if let Some(i) = c.observation_index {
                line.push_str(&format!(" · inventory {}", i + 1));
            } else if c.history_scope_line.is_some() {
                line.push_str(" · separate History comparison");
            }
            lines.push(line);
        }
        for (i, item) in self.observations.iter().enumerate() {
            let (_, origin) = item.local_origin().expect("checked local origin");
            lines.push(format!("Inventory {} · {} · {} · {}\nUTC from {} to {}{}\nInventory SHA-256 · {}\nCollector SHA-256 · {}",i+1,item.inventory.path,origin.collector_version,item.account,origin.started_utc,origin.ended_utc,if origin.started_filetime>origin.ended_filetime {" · clock moved back"} else {""},item.inventory.sha256,origin.collector_sha256));
        }
        if let Some(item) = &self.separate_history {
            lines.push(
                "Separate History copy not linked to the computer. It does not fill gaps in the inventories."
                    .into(),
            );
            lines.push(item.summary());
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
    const SCOPE: &str = include_str!("../../rules/virt/scope.tsv");

    fn record(schema: &str, body: &str) -> String {
        format!(
            "difiro.virt-{schema}\televated\n{VERSION}\t{}\t{}\t11\t22\n{body}",
            hash(b"tool"),
            hash(SCOPE.as_bytes())
        )
    }

    pub(in crate::virt) fn local() -> [String; 4] {
        let mut programs = String::from(
            "HKLM64\tend\t259\nHKLM32\tend\t259\nHKCU64\tend\t259\nHKCU32\tend\t259\n",
        );
        for key in SCOPE
            .lines()
            .filter(|s| s.starts_with("program\t") || s.starts_with("guest\t"))
        {
            programs.push_str(&format!(
                "{key}\t{}\t0\t0\t0\t0\t0\t0\t0\n",
                u8::from(key == "guest\tvmware-tools")
            ));
        }
        let features = format!(
            "dism\texit\t0\t{}\t{}\nfeature\twsl\tMicrosoft-Windows-Subsystem-Linux\tEnabled\nfeature\thyper-v\tMicrosoft-Hyper-V\tDisabled\nfeature\tshared-virtualization\tVirtualMachinePlatform\tEnabled\nfeature\tsandbox\tContainers-DisposableClientVM\tnot_listed\n",
            hash(b"out"),
            hash(b"")
        );
        [
            record(
                "process/1",
                "qemu1\tnext\t18\t1\t0\t0\nqemu2\tnext\t18\t1\t0\t0\n",
            ),
            record("service/1", "service\thyper-v\tvmms\t0\t1060\n"),
            record("programs/2", &programs),
            record("features/1", &features).replace("\televated", "\tnot_elevated"),
        ]
    }

    #[test]
    fn coverage_by_pair_and_replay() {
        let root = dir("virt-coverage");
        let scope = write(&root, "scope.tsv", SCOPE.as_bytes());
        let mut samples = local();
        let paths: Vec<_> = samples
            .iter()
            .enumerate()
            .map(|(i, s)| {
                write(&root, &format!("{i}.tsv"), s.as_bytes())
                    .display()
                    .to_string()
            })
            .collect();
        let pins = |items: &[String]| {
            items
                .iter()
                .map(|s| hash(s.as_bytes()))
                .collect::<Vec<_>>()
                .join("|")
        };
        let mut args = vec![
            "virt-inventory".into(),
            paths.join("|"),
            pins(&samples),
            scope.display().to_string(),
            hash(SCOPE.as_bytes()),
            "--html".into(),
            root.0.join("combined.html").display().to_string(),
        ];
        let reply = virt_inventory(&args);
        assert_eq!(reply.code, 6, "{:?}", reply.error);
        let Review::Combined(c) = reply.result.unwrap() else {
            panic!()
        };
        assert_eq!((c.rows.len(), c.gaps), (14, 2));
        assert_eq!(c.rows[1].row.state, "disabled");
        assert_eq!(c.rows[8].row.state, "absent");
        assert_eq!(c.rows[7].row.state, "no_name_match");
        assert_eq!(c.rows[9].row.state, "image_match");
        assert_eq!(c.rows[9].row.source_line_end, Some(4));
        assert_eq!(c.rows[10].row.state, "name_match");
        assert_eq!(c.rows[10].observation_index, Some(2));
        assert_eq!(c.observations[3].account, "not_elevated");
        assert_eq!(c.station_link, "not_established");
        assert_eq!(
            hash(&serde_json::to_vec(&c).unwrap()),
            reply.report_manifest_sha256.unwrap()
        );
        args[5] = "--check".into();
        args.push(reply.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        samples[0] = samples[0].replace("qemu2\tnext\t18\t1", "qemu2\tnext\t18\t0");
        std::fs::write(&paths[0], &samples[0]).unwrap();
        assert_eq!(virt_inventory(&args).status, "rejected");
        args[2] = pins(&samples);
        assert_eq!(virt_inventory(&args).status, "report_error");
        args.truncate(5);
        samples[1] = samples[1].replace("\t1060", "\t5");
        std::fs::write(&paths[1], &samples[1]).unwrap();
        args[1] = paths[..3].join("|");
        args[2] = pins(&samples[..3]);
        let Some(Review::Combined(c)) = virt_inventory(&args).result else {
            panic!()
        };
        assert_eq!(c.gaps, 8);
        assert_eq!(c.rows[8].row.state, "denied");
        assert_eq!(c.rows[9].row.state, "changed");
        assert!(c.rows[..4].iter().all(|c| c.observation_index.is_none()));
    }

    #[test]
    fn batch_inventory_page_pins() {
        const LABEL: &str = "0.1.0-lab.369";
        const OUT: &str = r"C:\Users\labtest\lab-virt-24-42";
        let root = dir("virt-batch-pins");
        let clients = include_str!("../../rules/virt/clients.tsv");
        let scopes = format!(
            "{}|{}",
            write(&root, "scope.tsv", SCOPE.as_bytes()).display(),
            write(&root, "clients.tsv", clients.as_bytes()).display()
        );
        let sums = format!("{}|{}", hash(SCOPE.as_bytes()), hash(clients.as_bytes()));
        let mut pages = Vec::new();
        for missing in [false, true] {
            let mut paths = Vec::new();
            let mut pins = Vec::new();
            let tags = ["process", "service", "programs", "features"];
            for (record, tag) in local().iter().zip(tags) {
                let tsv = record
                    .replace(VERSION, LABEL)
                    .replace("not_elevated", "elevated");
                paths.push(
                    write(&root, &format!("virt01-{tag}.tsv"), tsv.as_bytes())
                        .display()
                        .to_string(),
                );
                pins.push(hash(tsv.as_bytes()));
            }
            let db = clients::tests::batch_history(missing);
            paths.push(write(&root, "History", &db).display().to_string());
            pins.push(hash(&db));
            let Review::Combined(mut c) =
                Review::read(&paths.join("|"), &pins.join("|"), &scopes, &sums).unwrap()
            else {
                panic!()
            };
            assert_eq!(c.gaps, 2);
            assert_eq!(c.rows[9].row.source_line_end, Some(4));
            for (i, r) in c.rows[12..].iter().enumerate() {
                assert_eq!(r.row.state, "unreported");
                assert_eq!(r.observation_index, None);
                assert_eq!(r.history_scope_line, Some(i + 2));
            }
            // Normalize only the producer label and lab paths, never the input digests.
            c.version = LABEL;
            c.scope.path = r"D:\virt-scope.tsv".into();
            for (item, tag) in c.observations.iter_mut().zip(tags) {
                item.version = LABEL;
                item.scope.path.clone_from(&c.scope.path);
                item.inventory.path = format!(r"{OUT}\virt01-{tag}.tsv");
            }
            let h = c.separate_history.as_mut().unwrap();
            assert_eq!(h.gaps, if missing { 2 } else { 0 });
            h.version = LABEL;
            h.scope.path = r"D:\virt-clients.tsv".into();
            h.inventory.path = format!(r"{OUT}\replay\History");
            let (page, _) = crate::report::derived_page(
                &c,
                "Virtualization and WSL",
                c.state,
                &c.summary(),
                LABEL,
            )
            .unwrap();
            pages.push(hash(page.as_bytes()));
        }
        assert_eq!(
            pages,
            [
                "400abcbd3dd3fc311b2f6277de5b7ef96413d925934f59a1579ecd492d73bf64",
                "d9a11233bad6531c476479a9e0be0faf97d38f338f5cd52596d3493f5af1a553"
            ]
        );
    }

    #[test]
    fn reject_mixed_records() {
        let root = dir("virt-mixed");
        let scope = write(&root, "scope.tsv", SCOPE.as_bytes());
        let [process, service, programs, _] = local();
        let file = write(&root, "service.tsv", service.as_bytes());
        let legacy = programs
            .split("guest\t")
            .next()
            .unwrap()
            .replace("programs/2", "programs/1")
            .replace(VERSION, "0.1.0-lab.320");
        for data in [
            service.clone(),
            service.replace("1060", "5"),
            "difiro.virt-synthetic/1\tadmin\n".to_string(),
            process.replace(VERSION, "0.1.0-lab.321"),
            process.replace(&hash(b"tool"), &hash(b"other")),
            process.replace(&hash(SCOPE.as_bytes()), &hash(b"other")),
            legacy,
        ] {
            let path = write(&root, "other.tsv", data.as_bytes());
            let mut args = vec![
                "virt-inventory".into(),
                format!("{}|{}", file.display(), path.display()),
                format!("{}|{}", hash(service.as_bytes()), hash(data.as_bytes())),
                scope.display().to_string(),
                hash(SCOPE.as_bytes()),
            ];
            assert_eq!(virt_inventory(&args).status, "rejected");
            args[2] = hash(data.as_bytes());
            assert_eq!(virt_inventory(&args).code, 64);
        }
    }
}
