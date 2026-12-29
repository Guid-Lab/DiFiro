//! VIRT-01: selected DisplayName tallies only. HKCU Software is shared.
use super::*;

pub(super) const LEGACY: &str = "difiro.virt-programs/1";
pub(super) const HEADER: &str = "difiro.virt-programs/2";
const VIEWS: [&str; 4] = ["HKLM64", "HKLM32", "HKCU64", "HKCU32"];

#[derive(Debug, Serialize, PartialEq)]
struct View {
    name: &'static str,
    stage: String,
    code: u32,
}
impl View {
    fn complete(&self) -> bool {
        matches!(
            (self.stage.as_str(), self.code),
            ("end", 259) | ("root", 2 | 3)
        )
    }
}
#[derive(Debug, Serialize)]
pub(super) struct Observation {
    #[serde(flatten)]
    pub(super) origin: Origin,
    views: Vec<View>,
}
impl Observation {
    pub(super) fn title(&self, account: &str) -> String {
        let mode = if account == "elevated" {
            "elevated process"
        } else {
            "process not elevated"
        };
        let clock = if self.origin.started_filetime > self.origin.ended_filetime {
            " · clock moved back"
        } else {
            ""
        };
        let views = self
            .views
            .iter()
            .map(|v| format!("{} {} {}", v.name, v.stage, v.code))
            .collect::<Vec<_>>()
            .join(" · ");
        format!(
            "Windows · {mode} · Uninstall · DisplayName{clock}\nUTC from {} to {}\n{views}\nName matches only. Views of the current profile are counted together. A name does not confirm installation.",
            self.origin.started_utc, self.origin.ended_utc
        )
    }
}

#[cfg(any(windows, test))]
fn matches_name(signal: &str, name: &str) -> (u32, u32) {
    let name = name.to_ascii_lowercase();
    // Classify a guest label even when the scope excludes that row.
    // It must never become evidence of a similarly named host product.
    let additions = [
        "oracle virtualbox guest additions",
        "oracle vm virtualbox guest additions",
        "virtualbox guest additions",
    ];
    if matches!(signal, "virtualbox" | "virtualbox-additions") {
        let guest = additions
            .iter()
            .any(|prefix| name.trim().starts_with(prefix));
        if signal == "virtualbox-additions" {
            let exact = name == "oracle virtualbox guest additions 7.1.10";
            return (u32::from(exact), u32::from(guest && !exact));
        }
        if guest {
            return (0, 0);
        }
    }
    let aliases: &[&str] = match signal {
        "workstation" => &["vmware workstation", "vmware workstation pro"],
        "player" => &["vmware workstation player", "vmware player"],
        "virtualbox" => &["oracle virtualbox", "oracle vm virtualbox", "virtualbox"],
        "qemu" => &["qemu"],
        "vmware-tools" => &["vmware tools"],
        _ => unreachable!(),
    };
    if aliases.contains(&name.as_str()) {
        return (1, 0);
    }
    // Never attribute a Player label to Workstation, even with a suffix.
    if signal == "workstation" && name.trim().starts_with("vmware workstation player") {
        return (0, 0);
    }
    let similar = aliases.iter().any(|prefix| name.trim().starts_with(prefix));
    (0, u32::from(similar))
}

#[cfg(any(windows, test))]
fn record(
    rows: &[Row],
    mut read: impl FnMut(usize, &mut dyn FnMut(&str)) -> (&'static str, u32),
) -> String {
    let mut programs: Vec<_> = rows
        .iter()
        .filter(|r| matches!(r.kind.as_str(), "program" | "guest"))
        .map(|r| (r, String::new()))
        .collect();
    let mut body = String::new();
    for (i, view) in VIEWS.iter().enumerate() {
        let mut counts = vec![(0u32, 0u32); programs.len()];
        let (stage, code) = read(i, &mut |name| {
            for ((row, _), (exact, similar)) in programs.iter().zip(&mut counts) {
                let (a, b) = matches_name(&row.signal, name);
                *exact += a;
                *similar += b;
            }
        });
        body.push_str(&format!("{view}\t{stage}\t{code}\n"));
        for ((_, line), (exact, similar)) in programs.iter_mut().zip(counts) {
            line.push_str(&format!("\t{exact}\t{similar}"));
        }
    }
    for (row, line) in programs {
        body.push_str(&format!("{}\t{}{line}\n", row.kind, row.signal))
    }
    body
}

pub(super) fn decode(
    text: &str,
    scope: &Source,
    rows: &mut [Row],
) -> Result<(String, Observation)> {
    let mut lines = text.lines();
    // Legacy counts cannot be split retrospectively. They have no raw labels.
    let legacy = text.starts_with(LEGACY);
    let (account, origin) = if legacy {
        let pair = provenance(&mut lines, LEGACY, scope, 319)?;
        ensure(
            crate::lab_revision(&pair.1.collector_version)? < 321,
            "Program inventory version does not match",
        )?;
        pair
    } else {
        provenance(&mut lines, HEADER, scope, 321)?
    };
    let mut views = Vec::new();
    for name in VIEWS {
        let fields = lines
            .next()
            .ok_or_else(invalid)?
            .split('\t')
            .collect::<Vec<_>>();
        let [key, stage, raw] = fields[..] else {
            return Err(invalid());
        };
        let code = number(raw)?;
        let valid = match stage {
            "end" => code == 259,
            "root" | "child" => code != 0,
            "enum" => code != 0 && code != 259,
            "query" => code != 0 && code != 2,
            "invalid" | "limit" => code == 0,
            _ => false,
        };
        ensure(key == name && valid, "Invalid registry view or read code")?;
        views.push(View {
            name,
            stage: stage.into(),
            code,
        });
    }
    let mut totals = [0; 4];
    for (i, r) in rows
        .iter_mut()
        .filter(|r| r.kind == "program" || (!legacy && r.kind == "guest"))
        .enumerate()
    {
        let mut f = lines.next().ok_or_else(invalid)?.split('\t');
        ensure(
            f.next() == Some(&r.kind) && f.next() == Some(&r.signal),
            "Different program scope",
        )?;
        let mut counts = [(0u32, 0u32); 4];
        for (j, pair) in counts.iter_mut().enumerate() {
            *pair = (
                number(f.next().ok_or_else(invalid)?)?,
                number(f.next().ok_or_else(invalid)?)?,
            );
            let max = if views[j].stage == "root" { 0 } else { 16384 };
            ensure(pair.0 <= max && pair.1 <= max, "Count out of range")?;
            totals[j] += pair.0 + pair.1;
            ensure(totals[j] <= max, "Total out of range")?;
        }
        ensure(f.next().is_none(), "Excess registration fields")?;
        r.source_line = Some(i + 7);
        let shared = counts[2] == counts[3]
            && views[2].stage == views[3].stage
            && views[2].code == views[3].code;
        let hits: u32 = counts[..3].iter().map(|c| c.0).sum();
        r.state = if views.iter().any(|v| v.code == 5) {
            "denied"
        } else if !shared || !views.iter().all(View::complete) {
            "partial"
        } else if hits > 1 || counts.iter().any(|c| c.1 > 0) {
            "ambiguous"
        } else if hits == 1 {
            "name_match"
        } else {
            "no_name_match"
        }
        .into();
    }
    ensure(lines.next().is_none(), "Excess registration data")?;
    Ok((account, Observation { origin, views }))
}

#[cfg(windows)]
pub(crate) fn collect(path: &str, scope: &str, pin: &str) -> Result<Inventory> {
    let scope = Stage::Scope.check(Source::read(scope, pin))?;
    let (_, rows) = parse_scope(&scope)?;
    capture(path, scope, HEADER, || {
        Ok(record(&rows, |i, callback| {
            difiro_disk_space::uninstall::visit(i >= 2, i % 2 == 1, callback)
        }))
    })
}
#[cfg(not(windows))]
pub(crate) fn collect(_: &str, _: &str, _: &str) -> Result<Inventory> {
    Err(Error::Invalid("Acquisition requires Windows".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    const SCOPE: &str = include_str!("../../rules/virt/scope.tsv");
    fn source(tsv: &str) -> Source {
        Source {
            path: "test.tsv".into(),
            tsv: tsv.into(),
            sha256: hash(tsv.as_bytes()),
        }
    }
    fn sample(scope: &str) -> String {
        let rules = source(scope);
        let body = record(&parse_scope(&rules).unwrap().1, |i, emit| {
            match i {
                0 => {
                    emit("VMware Workstation Player");
                    emit("QEMU helper PRIVATE");
                    emit("Other PRIVATE");
                }
                1 => return ("root", 2),
                _ => emit("Oracle VM VirtualBox"),
            }
            ("end", 259)
        });
        format!(
            "{HEADER}\tnot_elevated\n{VERSION}\t{}\t{}\t22\t11\n{body}",
            hash(b"tool"),
            rules.sha256
        )
    }
    #[test]
    fn program_views_and_scope() {
        let text = sample(SCOPE);
        assert!(!text.contains("PRIVATE"));
        let r = project(source(&text), source(SCOPE)).unwrap();
        assert_eq!(r.gaps, 9);
        assert!(r.summary().contains("clock moved back"));
        for (i, key) in ["no_name_match", "name_match", "name_match", "ambiguous"]
            .iter()
            .enumerate()
        {
            assert_eq!(r.rows[i + 4].state, *key);
            assert_eq!(r.rows[i + 4].source_line, Some(i + 7));
        }
        let narrow = SCOPE.replace("program\tplayer\n", "");
        let text = sample(&narrow);
        assert!(!text.contains("player"));
        assert_eq!(project(source(&text), source(&narrow)).unwrap().gaps, 9);
        assert_eq!(
            matches_name("workstation", "VMware Workstation Pro"),
            (1, 0)
        );
        assert_eq!(matches_name("qemu", "qEmU"), (1, 0));
        assert_eq!(
            matches_name("workstation", " VMware Workstation Player "),
            (0, 0)
        );
        assert_eq!(matches_name("virtualbox", "Oracle VirtualBox 7.1"), (0, 1));
    }
    #[test]
    fn coverage_loss_and_duplicates() {
        let text = sample(SCOPE);
        for (stage, state) in [
            ("root\t5", "denied"),
            ("child\t2", "partial"),
            ("query\t234", "partial"),
            ("enum\t5", "denied"),
            ("invalid\t0", "partial"),
            ("limit\t0", "partial"),
        ] {
            let r = project(source(&text.replace("root\t2", stage)), source(SCOPE)).unwrap();
            assert_eq!(r.gaps, 14);
            assert!(
                r.rows[4..8]
                    .iter()
                    .chain(&r.rows[10..12])
                    .all(|row| row.state == state)
            );
        }
        for (counts, state) in [("1\t0\t0\t0", "partial"), ("1\t0\t1\t0", "ambiguous")] {
            let other = text.replace(
                "player\t1\t0\t0\t0\t0\t0\t0\t0",
                &format!("player\t1\t0\t0\t0\t{counts}"),
            );
            assert_eq!(
                project(source(&other), source(SCOPE)).unwrap().rows[5].state,
                state
            );
        }
    }
    #[test]
    fn guest_labels_and_collisions() {
        let check = |scope: &str, labels: &[&str]| {
            let rules = source(scope);
            let body = record(&parse_scope(&rules).unwrap().1, |i, emit| {
                if i == 0 {
                    for label in labels {
                        emit(label);
                    }
                }
                ("end", 259)
            });
            assert!(!body.contains("PRIVATE"));
            let tsv = format!(
                "{HEADER}\televated\n{VERSION}\t{}\t{}\t11\t22\n{body}",
                hash(b"tool"),
                rules.sha256
            );
            project(source(&tsv), rules).unwrap()
        };
        let vbox = "Oracle VirtualBox Guest Additions 7.1.10";
        let r = check(SCOPE, &[vbox, "VMware Tools"]);
        assert_eq!(r.gaps, 8);
        assert_eq!(r.rows[6].state, "no_name_match");
        for (i, row) in r.rows[10..12].iter().enumerate() {
            assert_eq!(row.state, "name_match");
            assert_eq!(row.source_line, Some(11 + i));
        }
        let r = check(
            SCOPE,
            &[vbox, vbox, "Oracle VirtualBox", "VMware Tools PRIVATE"],
        );
        assert_eq!(r.rows[6].state, "name_match");
        assert!(r.rows[10..12].iter().all(|r| r.state == "ambiguous"));
        for label in [
            " Oracle VM VirtualBox Guest Additions ",
            "VirtualBox Guest Additions",
            "Oracle VirtualBox Guest Additions 7.1.100",
        ] {
            let r = check(SCOPE, &[label]);
            assert_eq!(r.rows[6].state, "no_name_match");
            assert_eq!(r.rows[11].state, "ambiguous");
        }
        let r = check(&SCOPE.replace("guest\tvirtualbox-additions\n", ""), &[vbox]);
        assert_eq!(r.rows[6].state, "no_name_match");
        assert!(!r.inventory.tsv.contains("virtualbox-additions"));
    }
    #[test]
    fn legacy_program_counts_keep_original_scope() {
        let text = sample(SCOPE);
        let old = text.lines().take(10).collect::<Vec<_>>().join("\n") + "\n";
        let legacy = old
            .replace(HEADER, LEGACY)
            .replace(VERSION, "0.1.0-lab.320")
            .replace("virtualbox\t0\t0", "virtualbox\t0\t1");
        let r = project(source(&legacy), source(SCOPE)).unwrap();
        assert_eq!(r.rows[6].state, "ambiguous");
        assert!(
            r.rows[10..12]
                .iter()
                .all(|r| r.state == "unreported" && r.source_line.is_none())
        );
        for bad in [
            old.clone(),
            old.replace(HEADER, LEGACY),
            text.replace(VERSION, "0.1.0-lab.320"),
            text.replace("guest", "program"),
            text.replace("vmware-tools", "virtualbox-additions"),
            format!("{legacy}guest\tvmware-tools\n"),
        ] {
            assert!(project(source(&bad), source(SCOPE)).is_err());
        }
    }
    #[test]
    fn reject_program_forgery() {
        let text = sample(SCOPE);
        for bad in [
            text.replace(VERSION, "0.1.0-lab.318"),
            text.replace("HKCU32", "HKCU64"),
            text.replace("end\t259", "end\t0"),
            text.replace("player\t1", "player\t16385"),
            text.replace("player\t1", "player\t16384"),
            text.replace("player\t1\t0\t0", "player\t1\t0\t1"),
            text.replace("player", "qemu"),
            text.replace("root\t2", "query\t2"),
            text.lines().take(9).collect::<Vec<_>>().join("\n"),
            format!("{text}extra"),
        ] {
            assert!(project(source(&bad), source(SCOPE)).is_err());
        }
        assert!(project(source(&text), source(&SCOPE.replace("/1\t1", "/1\t2"))).is_err());
    }
}
