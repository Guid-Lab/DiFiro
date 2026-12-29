//! VIRT-01. Compare two bounded samples, retaining counts only.
use super::*;

pub(super) const HEADER: &str = "difiro.virt-process/1";

#[derive(Debug, Serialize, Default, PartialEq)]
struct Counts {
    x86_64: u32,
    aarch64: u32,
    other_prefix: u32,
}
impl Counts {
    #[cfg(any(windows, test))]
    fn observe(&mut self, name: &str) {
        if name.eq_ignore_ascii_case("qemu-system-x86_64.exe") {
            self.x86_64 += 1;
        } else if name.eq_ignore_ascii_case("qemu-system-aarch64.exe") {
            self.aarch64 += 1;
        } else if name
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("qemu-"))
        {
            self.other_prefix += 1;
        }
    }
}
#[derive(Debug, Serialize)]
struct Sample {
    stage: String,
    code: u32,
    counts: Counts,
}
impl Sample {
    fn parse(line: &str, index: &str) -> Result<Self> {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [tag, stage, code, x, a, other] = fields[..] else {
            return Err(invalid());
        };
        let code = number(code)?;
        let counts = Counts {
            x86_64: number(x)?,
            aarch64: number(a)?,
            other_prefix: number(other)?,
        };
        let total =
            u64::from(counts.x86_64) + u64::from(counts.aarch64) + u64::from(counts.other_prefix);
        let valid = match stage {
            "snapshot" | "first" => total == 0,
            "next" => total <= 65536,
            "invalid" => code == 0 && total < 65536,
            "limit" => code == 0 && total <= 65536,
            _ => false,
        };
        ensure(tag == index && valid, "Inconsistent VIRT snapshot")?;
        Ok(Self {
            stage: stage.into(),
            code,
            counts,
        })
    }
    fn complete(&self) -> bool {
        self.stage == "next" && self.code == 18
    }
}
#[derive(Debug, Serialize)]
pub(super) struct Observation {
    #[serde(flatten)]
    pub(super) origin: Origin,
    samples: [Sample; 2],
}
impl Observation {
    fn state(&self) -> &'static str {
        let [a, b] = &self.samples;
        if self.samples.iter().any(|s| s.code == 5) {
            "denied"
        } else if self.samples.iter().any(|s| s.code == 995) {
            "interrupted"
        } else if self
            .samples
            .iter()
            .any(|s| matches!(s.stage.as_str(), "snapshot" | "first"))
        {
            "error"
        } else if !a.complete()
            || !b.complete()
            || self.origin.started_filetime > self.origin.ended_filetime
        {
            "partial"
        } else if a.counts != b.counts {
            "changed"
        } else if a.counts.other_prefix > 0 {
            "other_prefix"
        } else if a.counts.x86_64 + a.counts.aarch64 > 0 {
            "image_match"
        } else {
            "no_image_match"
        }
    }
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
        let mut title = format!(
            "Windows · {mode} · Tool Help{clock}\nUTC from {} to {}\nNames qemu-system-x86_64.exe and qemu-system-aarch64.exe. Matching counts do not confirm process continuity.",
            self.origin.started_utc, self.origin.ended_utc
        );
        for (i, s) in self.samples.iter().enumerate() {
            title.push_str(&format!(
                "\nSnapshot {} · {} {} · x86_64 {} · aarch64 {} · other qemu- {}",
                i + 1,
                s.stage,
                s.code,
                s.counts.x86_64,
                s.counts.aarch64,
                s.counts.other_prefix
            ));
        }
        title
    }
}
fn selected(rows: &[Row]) -> Result<usize> {
    rows.iter()
        .position(|r| r.kind == "process" && r.signal == "qemu")
        .ok_or_else(invalid)
}
pub(super) fn decode(tsv: &str, scope: &Source, rows: &mut [Row]) -> Result<(String, Observation)> {
    let mut lines = tsv.lines();
    let (account, origin) = provenance(&mut lines, HEADER, scope, 320)?;
    let samples = [
        Sample::parse(lines.next().ok_or_else(invalid)?, "qemu1")?,
        Sample::parse(lines.next().ok_or_else(invalid)?, "qemu2")?,
    ];
    ensure(lines.next().is_none(), "Excess process data")?;
    let obs = Observation { origin, samples };
    let i = selected(rows)?;
    rows[i].source_line = Some(3);
    rows[i].source_line_end = Some(4);
    rows[i].state = obs.state().into();
    Ok((account, obs))
}
#[cfg(any(windows, test))]
fn record(mut visit: impl FnMut(&mut dyn FnMut(&str)) -> (&'static str, u32)) -> String {
    let mut body = String::new();
    for i in 1..=2 {
        let mut n = Counts::default();
        let (stage, code) = visit(&mut |name| n.observe(name));
        body.push_str(&format!(
            "qemu{i}\t{stage}\t{code}\t{}\t{}\t{}\n",
            n.x86_64, n.aarch64, n.other_prefix
        ));
    }
    body
}
#[cfg(windows)]
pub(crate) fn collect(path: &str, scope: &str, pin: &str) -> Result<Inventory> {
    let scope = Stage::Scope.check(Source::read(scope, pin))?;
    selected(&parse_scope(&scope)?.1)?;
    capture(path, scope, HEADER, || {
        Ok(record(difiro_disk_space::process_names::visit))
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
    fn sample(body: &str, scope: &str) -> Result<Inventory> {
        let rules = source(scope);
        let text = format!(
            "{HEADER}\tnot_elevated\n{VERSION}\t{}\t{}\t130000000000000000\t130000000000000001\n{body}",
            "a".repeat(64),
            rules.sha256
        );
        project(source(&text), rules)
    }
    #[test]
    fn restricted_names_and_scope() {
        let text = record(|emit| {
            for name in [
                "other_PRIVATE",
                "Xqemu-system-x86_64.exe",
                "QEMU-SYSTEM-X86_64.Exe",
                "qemu-system-aarch64.exe",
                "qemu-system-aarch64.exe",
            ] {
                emit(name);
            }
            ("next", 18)
        });
        assert!(!text.contains("PRIVATE"));
        assert!(text.contains("next\t18\t1\t2\t0"));
        let r = sample(&text, SCOPE).unwrap();
        assert_eq!(r.gaps, 13);
        assert_eq!(r.rows[9].state, "image_match");
        assert_eq!(r.rows[9].source_line_end, Some(4));
        assert_eq!(r.vm_execution, "not_established");
        assert!(r.summary().contains("Tool Help"));
        assert!(sample(&text, &SCOPE.replace("process\tqemu", "process\twsl")).is_err());
        let near = record(|emit| {
            emit("qemu-system-x86_64.exe.old");
            emit("QEMU-helper_PRIVATE");
            ("next", 18)
        });
        assert!(!near.contains("PRIVATE"));
        assert_eq!(sample(&near, SCOPE).unwrap().rows[9].state, "other_prefix");
    }
    #[test]
    fn termination_and_changes() {
        for (stage, code, state) in [
            ("snapshot", 5, "denied"),
            ("first", 18, "error"),
            ("first", 87, "error"),
            ("next", 995, "interrupted"),
            ("next", 299, "partial"),
            ("limit", 0, "partial"),
            ("invalid", 0, "partial"),
            ("next", 18, "no_image_match"),
        ] {
            let r = sample(&record(|_| (stage, code)), SCOPE).unwrap();
            assert_eq!(r.rows[9].state, state);
            assert_eq!(r.gaps, if state == "no_image_match" { 13 } else { 14 });
        }
        let mut first = true;
        let text = record(|emit| {
            emit(if first {
                "qemu-system-aarch64.exe"
            } else {
                "qemu-system-x86_64.exe"
            });
            first = false;
            ("next", 18)
        });
        let r = sample(&text, SCOPE).unwrap();
        assert_eq!(r.rows[9].state, "changed");
        assert_eq!(r.gaps, 14);
        assert_eq!(
            sample(&text.replace("next\t18", "next\t5"), SCOPE)
                .unwrap()
                .rows[9]
                .state,
            "denied"
        );
    }
    #[test]
    fn reject_snapshot_forgery() {
        let text = record(|emit| {
            emit("qemu-system-x86_64.exe");
            ("next", 18)
        });
        for bad in [
            text.replace("qemu2", "qemu1"),
            text.replace("next", "first"),
            text.replace("next", "snapshot"),
            text.replace("next", "end"),
            text.replace("next", "limit"),
            text.replace("\t1\t", "\t4294967295\t"),
            text.replace("\t1\t", "\t01\t"),
            text.replace("\t1\t0", "\t65536\t1"),
            format!("{text}PRIVATE"),
            text.lines().next().unwrap().into(),
        ] {
            assert!(sample(&bad, SCOPE).is_err(), "{bad}");
        }
    }
}
