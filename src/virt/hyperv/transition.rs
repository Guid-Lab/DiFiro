//! Synthetic Msvm_ComputerSystem.RequestStateChange observations. Never invoke WMI.
//! Microsoft Learn hyperv_v2/requeststatechange-msvm-computersystem, revision 6c0db431.
//! A return code describes the call only. No inference from timestamps, filenames or PIDs.
use super::*;

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    inventory: super::Report,
    requests: Source,
    scope: Source,
    scope_version: u32,
    rows: Vec<Row>,
}

#[derive(Debug, Serialize)]
struct Row {
    line: usize,
    record: u16,
    utc: String,
    vm: String,
    request: &'static str,
    result: &'static str,
    association: &'static str,
    vm_line: Option<usize>,
}

fn associate(inventory: &super::Report, vm: &str) -> (&'static str, Option<usize>) {
    for link in &inventory.rows {
        if link.checkpoint.eq_ignore_ascii_case(vm) {
            return ("checkpoint_id", None);
        }
        if link.checkpoint == "-" && link.vm.eq_ignore_ascii_case(vm) {
            return if link.reason == "matching_lab_chain" {
                ("matching_lab_vm", Some(link.object_line))
            } else {
                ("unresolved_vm", None)
            };
        }
    }
    ("unknown_vm", None)
}

pub(in crate::virt) fn compare(
    inventory: super::Report,
    requests: Source,
    scope: Source,
) -> Result<Report> {
    let (scope_version, selected) = lab::scope(
        &scope,
        "difiro.virt-transition-scope/1",
        &["enable", "disable"],
    )?;
    let mut ids = BTreeSet::new();
    let mut rows = Vec::new();
    for (line, text) in lab::rows(&requests, "difiro.virt-transition/1")? {
        let [id, time, vm, state, code] = text.split('\t').collect::<Vec<_>>()[..] else {
            return Err(invalid());
        };
        let record = lab::id(id)?;
        let ticks = number::<u64>(time)?;
        ensure(
            ticks > 0 && profile::guid(vm) && ids.insert(record),
            "Invalid time, VM identifier or repeated entry",
        )?;
        let request = match state {
            "2" => "enable",
            "3" => "disable",
            _ => return Err(invalid()),
        };
        let outcome = match code {
            "-" => "request_only",
            "0" => "method_completed",
            "4096" => "async_started",
            "32769" => "access_denied",
            _ => {
                number::<u32>(code)?;
                "unclassified_return"
            }
        };
        let (result, (association, vm_line)) = if selected.contains(request) {
            (outcome, associate(&inventory, vm))
        } else {
            ("outside_scope", ("outside_scope", None))
        };
        rows.push(Row {
            line,
            record,
            utc: crate::clock::utc(ticks)?,
            vm: vm.to_ascii_lowercase(),
            request,
            result,
            association,
            vm_line,
        });
    }
    Ok(Report {
        schema: "difiro.virt-transition-report/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        inventory,
        requests,
        scope,
        scope_version,
        rows,
    })
}

impl Report {
    pub(in crate::virt) fn summary(&self) -> String {
        let mut s = format!(
            "Hyper-V · synthetic RequestStateChange sample · scope v{}\nThe call result does not confirm a guest start or disk use.\n",
            self.scope_version
        );
        for r in &self.rows {
            let vm = r.vm_line.map_or_else(|| "-".into(), |n| n.to_string());
            s.push_str(&format!(
                "{} · entry {} · {} · {} · {} · {} · {} · VM row {}\n",
                r.line, r.record, r.utc, r.vm, r.request, r.result, r.association, vm
            ));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{files, objects};
    use super::*;
    use lab::src;
    const BASE: &str = include_str!("../../../rules/virt/hyperv.tsv");
    const RULE: &str = include_str!("../../../rules/virt/transition.tsv");
    const HDR: &str = "difiro.virt-transition/1\tsynthetic\n";
    const VM: &str = "AAAAAAAA-2222-3333-4444-555555555555";
    #[test]
    fn transition_batch_page() {
        use super::super::settings::tests::{batch_inventory, batch_table};
        use super::super::tests::{STORAGE_VERSION, storage_page};
        let mut text = String::from("difiro.virt-transition/1\tsynthetic\n");
        for (i, (prefix, state, code)) in [
            ("A", 2, "-"),
            ("A", 2, "4096"),
            ("A", 2, "32769"),
            ("A", 3, "0"),
            ("B", 2, "0"),
            ("C", 2, "0"),
            ("F", 2, "0"),
            ("A", 2, "4294967295"),
        ]
        .iter()
        .enumerate()
        {
            let id = i + 1;
            let tick = 134_423_208_000_000_000u64 + id as u64;
            text.push_str(&format!(
                "{id}\t{tick}\t{}-2222-3333-4444-555555555555\t{state}\t{code}\n",
                prefix.repeat(8)
            ));
        }
        let mut report = compare(
            batch_inventory(),
            batch_table("requests", text),
            Source {
                path: r"D:\virt-transition.tsv".into(),
                ..src(RULE)
            },
        )
        .unwrap();
        report.version = STORAGE_VERSION;
        assert_eq!(report.rows.len(), 8);
        assert_eq!(
            report.rows.iter().map(|r| r.vm_line).collect::<Vec<_>>(),
            [
                Some(2),
                Some(2),
                Some(2),
                Some(2),
                None,
                None,
                None,
                Some(2)
            ]
        );
        assert_eq!(
            storage_page(&report, &report.summary()),
            "8e9533df899b8a9dda96ceea4e2728440cc6e7417cbc81b5f0682d3c3f59af4f"
        );
    }

    fn row(id: u16, code: &str) -> String {
        format!("{id}\t134420544000000000\t{VM}\t2\t{code}\n")
    }
    fn run(text: &str, rule: &str, files: &str) -> Result<Report> {
        compare(
            super::super::compare(src(&objects()), src(files), src(BASE))?,
            src(text),
            src(rule),
        )
    }
    #[test]
    fn transition_outcomes() {
        let mut s = HDR.to_owned();
        for (i, c) in ["-", "0", "4096", "32769", "4294967295"].iter().enumerate() {
            s += &row(i as u16 + 1, c);
        }
        let r = run(&s, RULE, &files()).unwrap();
        assert_eq!(
            r.rows.iter().map(|r| r.result).collect::<Vec<_>>(),
            [
                "request_only",
                "method_completed",
                "async_started",
                "access_denied",
                "unclassified_return"
            ]
        );
        assert!(
            r.rows
                .iter()
                .all(|r| r.vm_line == Some(3) && r.association == "matching_lab_vm")
        );
        assert_eq!(r.vm_execution, "not_established");
        let narrow = run(&s, &RULE.replace("\nenable\n", "\n"), &files()).unwrap();
        assert!(
            narrow
                .rows
                .iter()
                .all(|r| r.vm_line.is_none() && r.result == "outside_scope")
        );
    }
    #[test]
    fn transition_identity() {
        let s = format!("{HDR}{}", row(1, "0"));
        for (text, table, want) in [
            (s.replace("AAAAAAAA", "cccccccc"), files(), "checkpoint_id"),
            (s.replace("AAAAAAAA", "bbbbbbbb"), files(), "unknown_vm"),
            (
                s,
                files().replace("Alpha.vmcx", "Absent.vmcx"),
                "unresolved_vm",
            ),
        ] {
            let r = run(&text, RULE, &table).unwrap();
            assert_eq!(r.rows[0].association, want);
            assert!(r.rows[0].vm_line.is_none());
        }
    }
    #[test]
    fn transition_limits() {
        let mut s = HDR.to_owned();
        for i in 1..=64 {
            s += &row(i, "0");
        }
        assert_eq!(run(&s, RULE, &files()).unwrap().rows.len(), 64);
        s += &row(65, "0");
        assert!(run(&s, RULE, &files()).is_err());
        let a = row(1, "0");
        for bad in [
            String::new(),
            a.repeat(2),
            a.replace(VM, "00000000-0000-0000-0000-000000000000"),
            a.replace("\t2\t", "\t4\t"),
            a.replace("134420544000000000", "0"),
            row(1, "00"),
            row(1, "4294967296"),
            row(1, "-\tOMIT_SENTINEL"),
        ] {
            assert!(run(&format!("{HDR}{bad}"), RULE, &files()).is_err());
        }
        for rule in [
            BASE,
            &format!("{RULE}enable\n"),
            &RULE.replace("disable", "other"),
        ] {
            assert!(run(&format!("{HDR}{a}"), rule, &files()).is_err());
        }
    }
    #[test]
    fn transition_integrity() {
        let data = [
            objects(),
            files(),
            format!("{HDR}{}", row(1, "4096")),
            BASE.into(),
            RULE.into(),
        ];
        lab::joined_integrity(
            "virt-transition",
            &data,
            ["async_started", "matching_lab_vm", "not_established"],
        );
    }
}
