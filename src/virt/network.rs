//! An IP address can contradict a match, never establish one.
use super::*;
use std::collections::BTreeSet;

pub(super) const SCOPE: &str = "difiro.virt-network-scope/1";
const CONFIG: &str = "difiro.virt-network-config/1";
const EVENTS: &str = "difiro.virt-network-events/1";

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    scope_version: u32,
    scope: Source,
    config: Source,
    events: Source,
    rows: Vec<Observation>,
    balance: Balance,
    coverage: Vec<Coverage>,
    unconfirmed: Vec<usize>,
}

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
struct Balance {
    matched_ok: Vec<usize>,
    matched_denied: Vec<usize>,
    unattributed_ok: Vec<usize>,
    unattributed_denied: Vec<usize>,
}

#[derive(Debug, Default, Serialize, PartialEq, Eq)]
struct Coverage {
    config_line: usize,
    observed: Vec<usize>,
    denied: Vec<usize>,
    address_conflicts: Vec<usize>,
    unresolved: Vec<usize>,
}

#[derive(Debug, Serialize)]
struct Observation {
    event_line: usize,
    candidates: Vec<usize>,
    config_line: usize,
    outcome: String,
    assessment: &'static str,
}

struct Object<'a> {
    kind: &'a str,
    id: u16,
    vm: Option<u16>,
    address: &'a str,
}
fn object<'a>(fields: [&'a str; 4], kinds: &BTreeSet<&str>, event: bool) -> Result<Object<'a>> {
    let [kind, id, vm, address] = fields;
    ensure(kinds.contains(kind), "Object kind out of scope")?;
    let id = lab::id(id)?;
    let vm = if event && vm == "-" {
        None
    } else {
        Some(lab::id(vm)?)
    };
    let valid = if kind == "adapter" {
        matches!(
            address.strip_prefix("192.0.2.").map(str::as_bytes),
            Some([b'1'..=b'9'])
        )
    } else {
        address == "-"
    };
    ensure(valid, "Invalid address in the sample")?;
    Ok(Object {
        kind,
        id,
        vm,
        address,
    })
}

pub(super) fn compare(config: Source, events: Source, scope: Source) -> Result<Report> {
    let (scope_version, kinds) =
        lab::scope(&scope, SCOPE, &["adapter", "switch", "nat", "folder"])?;
    let mut keys = BTreeSet::new();
    let mut objects = BTreeMap::new();
    for (line, text) in lab::rows(&config, CONFIG)? {
        let fields = text
            .split('\t')
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| invalid())?;
        let o = object(fields, &kinds, false)?;
        ensure(
            keys.insert((o.kind, o.id, o.vm)),
            "Repeated object configuration",
        )?;
        objects.insert(line, o);
    }
    // lab::rows numbers data lines consecutively starting at 2.
    let mut coverage: Vec<_> = objects
        .keys()
        .map(|&config_line| Coverage {
            config_line,
            ..Coverage::default()
        })
        .collect();
    let mut rows = Vec::new();
    let mut balance = Balance::default();
    for (event_line, text) in lab::rows(&events, EVENTS)? {
        let [kind, id, vm, ip, outcome] = text
            .split('\t')
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| invalid())?;
        ensure(matches!(outcome, "ok" | "denied"), "Unknown event outcome")?;
        let e = object([kind, id, vm, ip], &kinds, true)?;
        let candidates = objects
            .iter()
            .filter(|(_, o)| o.kind == e.kind && o.id == e.id)
            .map(|(&line, _)| line)
            .collect::<Vec<_>>();
        let exact = candidates
            .iter()
            .copied()
            .find(|line| objects[line].vm == e.vm);
        let assessment = match exact {
            None if candidates.is_empty() => "unknown_object",
            None if e.vm.is_some() => "owner_conflict",
            None if candidates.len() > 1 => "shared_object",
            None => "missing_vm",
            Some(line) if objects[&line].address != e.address => "address_conflict",
            Some(_) if outcome == "denied" => "denied",
            Some(_) => "observed_in_sample",
        };
        if let Some(line) = exact {
            let item = &mut coverage[line - 2];
            match assessment {
                "address_conflict" => item.address_conflicts.push(event_line),
                "denied" => item.denied.push(event_line),
                "observed_in_sample" => item.observed.push(event_line),
                _ => return Err(invalid()),
            }
        } else {
            for &line in &candidates {
                coverage[line - 2].unresolved.push(event_line);
            }
        }
        // Count the source row once even when it has zero or many candidates.
        let bucket = match (assessment, outcome) {
            ("observed_in_sample", "ok") => &mut balance.matched_ok,
            ("denied", "denied") => &mut balance.matched_denied,
            (_, "ok") => &mut balance.unattributed_ok,
            (_, "denied") => &mut balance.unattributed_denied,
            _ => return Err(invalid()),
        };
        bucket.push(event_line);
        rows.push(Observation {
            event_line,
            candidates,
            config_line: exact.unwrap_or(0),
            outcome: outcome.into(),
            assessment,
        });
    }
    let unconfirmed = coverage
        .iter()
        .filter(|item| item.observed.is_empty())
        .map(|item| item.config_line)
        .collect();
    Ok(Report {
        schema: "difiro.virt-network/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        scope_version,
        scope,
        config,
        events,
        rows,
        balance,
        coverage,
        unconfirmed,
    })
}

impl Report {
    pub(super) fn summary(&self) -> String {
        let mut lines=vec![format!("Network and folders · synthetic sample · scope v{}",self.scope_version),
            "An address does not identify a machine. 0 means no match. No trace does not rule out use.".into()];
        for (role, s) in [
            ("Configurations", &self.config),
            ("Events", &self.events),
            ("Range", &self.scope),
        ] {
            lines.push(format!("{role} · {} · SHA-256 {}", s.path, s.sha256));
        }
        lines.push(format!(
            "Event rows · counted once · total {}",
            self.rows.len()
        ));
        let b = &self.balance;
        for (label, list) in [
            ("Matched · ok", &b.matched_ok),
            ("Matched · access denied", &b.matched_denied),
            ("Unassigned · ok", &b.unattributed_ok),
            ("Unassigned · access denied", &b.unattributed_denied),
        ] {
            lines.push(format!("{label} · {} · {list:?}", list.len()));
        }
        for r in &self.rows {
            lines.push(format!(
                "Event {} · configuration {} · {} · {} · possible {:?}",
                r.event_line, r.config_line, r.assessment, r.outcome, r.candidates
            ));
        }
        lines.push("Event numbers by configuration. Unresolved ones may appear under several configurations.".into());
        for c in &self.coverage {
            lines.push(format!(
                "Configuration {} · use {:?} · access denials {:?} · address conflicts {:?} · unresolved {:?}",
                c.config_line, c.observed, c.denied, c.address_conflicts, c.unresolved
            ));
        }
        lines.push(format!("Use unconfirmed {:?}", self.unconfirmed));
        lines.join("\n")
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use lab::src;
    const S: &str = include_str!("../../rules/virt/network.tsv");
    pub(in crate::virt) const C: &str = "difiro.virt-network-config/1\tsynthetic\nadapter\t1\t11\t192.0.2.1\nadapter\t1\t12\t192.0.2.2\nadapter\t2\t13\t192.0.2.1\nswitch\t1\t11\t-\nswitch\t1\t12\t-\nnat\t1\t11\t-\nfolder\t1\t11\t-\nfolder\t2\t13\t-\n";
    pub(in crate::virt) const E: &str = "difiro.virt-network-events/1\tsynthetic\nadapter\t1\t-\t192.0.2.2\tok\nadapter\t2\t-\t192.0.2.1\tok\nadapter\t1\t11\t192.0.2.1\tok\nadapter\t1\t12\t192.0.2.1\tok\nadapter\t2\t11\t192.0.2.1\tok\nswitch\t1\t12\t-\tok\nswitch\t1\t-\t-\tok\nnat\t1\t11\t-\tdenied\nnat\t2\t13\t-\tok\nfolder\t1\t11\t-\tdenied\nfolder\t2\t13\t-\tok\nfolder\t2\t-\t-\tok\nfolder\t2\t13\t-\tok\n";
    #[test]
    fn network_pairs() {
        let r = compare(src(C), src(E), src(S)).unwrap();
        assert_eq!(r.unconfirmed, [3, 4, 5, 7, 8]);
        assert_eq!(r.rows[0].candidates, [2, 3]);
        assert!(r.rows[8].candidates.is_empty());
        assert_eq!(
            r.rows
                .iter()
                .map(|o| (o.config_line, o.assessment))
                .collect::<Vec<_>>(),
            [
                (0, "shared_object"),
                (0, "missing_vm"),
                (2, "observed_in_sample"),
                (3, "address_conflict"),
                (0, "owner_conflict"),
                (6, "observed_in_sample"),
                (0, "shared_object"),
                (7, "denied"),
                (0, "unknown_object"),
                (8, "denied"),
                (9, "observed_in_sample"),
                (0, "missing_vm"),
                (9, "observed_in_sample")
            ]
        );
        assert!(r.summary().contains("Event 14 · configuration 9"));
    }
    #[test]
    fn network_coverage() {
        let r = compare(src(C), src(E), src(S)).unwrap();
        type Lists<'a> = (&'a [usize], &'a [usize], &'a [usize], &'a [usize]);
        let expected: [Lists; 8] = [
            (&[4], &[], &[], &[2]),
            (&[], &[], &[5], &[2]),
            (&[], &[], &[], &[3, 6]),
            (&[], &[], &[], &[8]),
            (&[7], &[], &[], &[8]),
            (&[], &[9], &[], &[]),
            (&[], &[11], &[], &[]),
            (&[12, 14], &[], &[], &[13]),
        ];
        assert_eq!(r.coverage.len(), expected.len());
        for (i, (a, b, c, d)) in expected.into_iter().enumerate() {
            let row = &r.coverage[i];
            assert_eq!(row.config_line, i + 2);
            assert_eq!(row.observed, a);
            assert_eq!(row.denied, b);
            assert_eq!(row.address_conflicts, c);
            assert_eq!(row.unresolved, d);
            assert_eq!(r.unconfirmed.contains(&row.config_line), a.is_empty());
        }
        assert!(r.summary().contains("Configuration 9 · use [12, 14] · access denials [] · address conflicts [] · unresolved [13]"));
    }

    #[test]
    fn network_mixed() {
        let config = format!("{C}folder\t3\t11\t-\n");
        let events = format!("{E}nat\t1\t11\t-\tok\n");
        let r = compare(src(&config), src(&events), src(S)).unwrap();
        assert_eq!(r.coverage[5].denied, [9]);
        assert_eq!(r.coverage[5].observed, [15]);
        assert_eq!(
            r.coverage[8],
            Coverage {
                config_line: 10,
                ..Coverage::default()
            }
        );
        assert_eq!(r.unconfirmed, [3, 4, 5, 8, 10]);
        let changed = events.replace("12\t192.0.2.1\tok", "12\t192.0.2.1\tdenied");
        let other = compare(src(&config), src(&changed), src(S)).unwrap();
        assert_eq!(other.rows[3].outcome, "denied");
        assert_eq!(other.coverage, r.coverage);
    }

    #[test]
    fn network_balance() {
        let base = compare(src(C), src(E), src(S)).unwrap();
        let other = vec![2, 3, 5, 6, 8, 10, 13];
        let expected = Balance {
            matched_ok: vec![4, 7, 12, 14],
            matched_denied: vec![9, 11],
            unattributed_ok: other.clone(),
            unattributed_denied: vec![],
        };
        assert_eq!(base.balance, expected);
        assert!(
            base.summary()
                .contains("Unassigned · access denied · 0 · []")
        );
        let mut events = String::new();
        for (i, line) in E.lines().enumerate() {
            if other.contains(&(i + 1)) {
                events.push_str(&line.replace("\tok", "\tdenied"));
            } else {
                events.push_str(line);
            }
            events.push('\n');
        }
        let mixed = compare(src(C), src(&events), src(S)).unwrap();
        assert_eq!(mixed.coverage, base.coverage);
        assert_eq!(
            mixed.balance,
            Balance {
                unattributed_ok: vec![],
                unattributed_denied: other.clone(),
                ..expected
            }
        );
        let denied = compare(src(C), src(&E.replace("\tok", "\tdenied")), src(S)).unwrap();
        assert_eq!(
            denied.balance,
            Balance {
                matched_denied: vec![4, 7, 9, 11, 12, 14],
                unattributed_denied: other,
                ..Balance::default()
            }
        );
    }

    #[test]
    fn network_balance_shared() {
        let events = format!(
            "{EVENTS}\tsynthetic\n{}",
            "adapter\t1\t-\t192.0.2.2\tok\n".repeat(64)
        );
        for n in [1, 2, 64] {
            let config = format!(
                "{CONFIG}\tsynthetic\n{}",
                (1..=n)
                    .map(|vm| format!("adapter\t1\t{vm}\t192.0.2.2\n"))
                    .collect::<String>()
            );
            let r = compare(src(&config), src(&events), src(S)).unwrap();
            assert_eq!(
                r.balance,
                Balance {
                    unattributed_ok: (2..=65).collect(),
                    ..Balance::default()
                }
            );
            assert_eq!(
                r.coverage.iter().map(|c| c.unresolved.len()).sum::<usize>(),
                n * 64
            );
        }
        assert_eq!(
            compare(src(C), src(&events), src(S))
                .unwrap()
                .balance
                .unattributed_ok,
            (2..=65).collect::<Vec<_>>()
        );
    }

    #[test]
    fn network_shared_limit() {
        let mut config = format!("{CONFIG}\tsynthetic\n");
        for vm in 1..=64 {
            config.push_str(&format!("folder\t1\t{vm}\t-\n"));
        }
        let events = format!(
            "{EVENTS}\tsynthetic\n{}",
            "folder\t1\t-\t-\tok\n".repeat(64)
        );
        let r = compare(src(&config), src(&events), src(S)).unwrap();
        let all: Vec<_> = (2..=65).collect();
        assert_eq!(r.unconfirmed, all);
        assert!(
            r.coverage
                .iter()
                .all(|c| c.unresolved == all && c.observed.is_empty())
        );
    }

    #[test]
    fn network_conflicts() {
        let r = compare(src(C), src(&E.replace("\tok", "\tdenied")), src(S)).unwrap();
        assert_eq!(r.unconfirmed.len(), 8);
        assert!(r.rows.iter().all(|o| o.outcome == "denied"));
        assert_eq!(r.rows[3].assessment, "address_conflict");
        assert_eq!(r.rows[4].assessment, "owner_conflict");
    }
    #[test]
    fn network_rejections() {
        for bad in [
            "adapter\t1\t11\t192.0.2.9",
            "folder\t1\t1\tC:\\x",
            "nat\t1\t-\t-",
            "adapter\t1\t1\t192.0.2.10",
            "adapter\t0\t1\t192.0.2.1",
            "NAT\t1\t1\t-",
            "nat\t1\t01\t-",
            "folder\t1\t10000\t-",
        ] {
            assert!(compare(src(&format!("{C}{bad}")), src(E), src(S)).is_err());
        }
        for bad in [
            "nat\t1\t-\t-\tok\tCANARY_VIRT09",
            "nat\t1\t-\t-\tunknown",
            "folder\t1\t-\t192.0.2.1\tok",
            "adapter\t1\t11\t-\tok",
            "switch\t10000\t11\t-\tok",
        ] {
            assert!(compare(src(C), src(&format!("{E}{bad}")), src(S)).is_err());
        }
        for bad in [
            S.replace("folder\n", ""),
            S.replace("\t1", "\t0"),
            format!("{S}switch\n"),
            format!("{S}other\n"),
        ] {
            assert!(compare(src(C), src(E), src(&bad)).is_err());
        }
        assert!(compare(src(E), src(C), src(S)).is_err());
        let header = format!("{EVENTS}\tsynthetic\n");
        for n in [0, 1, 64, 65] {
            let events = header.clone() + &"folder\t1\t-\t-\tok\n".repeat(n);
            assert_eq!(
                compare(src(C), src(&events), src(S)).is_ok(),
                matches!(n, 1 | 64)
            );
        }
    }
    #[test]
    fn network_integrity() {
        lab::integrity("virt-network", [C, E, S], "observed_in_sample")
    }
}
