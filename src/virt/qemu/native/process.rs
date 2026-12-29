//! QEMU processes with the machine name and disk file names only. The command
//! line can hold passwords, so neither it nor its other options are kept.
use super::*;

pub(in crate::virt) const HEADER: &str = "difiro.virt-qemu-process/1";
const PROCESSES: usize = 32;
const DISKS: usize = 32;

#[derive(Debug, Serialize)]
pub(super) struct Capture {
    source: Source,
    account: String,
    origin: Origin,
    comparison: &'static str,
    passes: [Pass; 2],
}

#[derive(Debug, PartialEq, Serialize)]
struct Pass {
    stage: String,
    code: u32,
    processes: Vec<Process>,
}

#[derive(Debug, PartialEq, Serialize)]
struct Process {
    pid: u32,
    created_filetime: u64,
    created_utc: String,
    image: String,
    // Zero, or the Windows error that hid the command line.
    code: u32,
    name: String,
    disks: Vec<Disk>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub(super) struct Disk {
    option: String,
    pub kind: String,
    pub format: String,
    pub name: String,
}

fn emulator(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.strip_prefix("qemu-system-")
        .and_then(|n| n.strip_suffix(".exe"))
        .is_some_and(|n| {
            (1..=32).contains(&n.len())
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
}

/// Split as CommandLineToArgvW does. The program name comes first.
#[cfg(any(windows, test))]
fn split(line: &str) -> Vec<String> {
    let (mut out, mut chars) = (Vec::new(), line.chars().peekable());
    let mut first = String::new();
    let quoted = chars.next_if_eq(&'"').is_some();
    for c in chars.by_ref() {
        if (quoted && c == '"') || (!quoted && matches!(c, ' ' | '\t')) {
            break;
        }
        first.push(c);
    }
    out.push(first);
    loop {
        while chars.next_if(|c| matches!(c, ' ' | '\t')).is_some() {}
        if chars.peek().is_none() {
            return out;
        }
        let (mut arg, mut inside) = (String::new(), false);
        while let Some(&c) = chars.peek() {
            if !inside && matches!(c, ' ' | '\t') {
                break;
            }
            let mut slashes = 0;
            while chars.next_if_eq(&'\\').is_some() {
                slashes += 1;
            }
            if chars.peek() == Some(&'"') {
                arg.extend(std::iter::repeat_n('\\', slashes / 2));
                chars.next();
                if slashes % 2 == 1 || (inside && chars.next_if_eq(&'"').is_some()) {
                    arg.push('"');
                } else {
                    inside = !inside;
                }
            } else if slashes > 0 {
                arg.extend(std::iter::repeat_n('\\', slashes));
            } else {
                arg.push(c);
                chars.next();
            }
        }
        out.push(arg);
    }
}

/// QEMU option list: a doubled comma stands for one comma in a value.
#[cfg(any(windows, test))]
fn options(value: &str) -> Vec<(String, String)> {
    let mut parts = vec![String::new()];
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c == ',' && chars.next_if_eq(&',').is_none() {
            parts.push(String::new());
        } else if let Some(last) = parts.last_mut() {
            last.push(c);
        }
    }
    parts
        .into_iter()
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (k.into(), v.into()),
            None => (String::new(), p),
        })
        .collect()
}

#[cfg(any(windows, test))]
fn disk(option: &str, format: Option<&str>, path: Option<&str>) -> Disk {
    let format = format
        .filter(|f| f.len() <= 16 && f.bytes().all(|b| b.is_ascii_alphanumeric()))
        .unwrap_or_default();
    // Only a base name of a plain file is kept.
    let name = path.filter(|p| plain(p)).map(file_name);
    Disk {
        option: option.into(),
        kind: if name.is_some() { "file_name" } else { "other" }.into(),
        format: format.into(),
        name: name.unwrap_or_default().into(),
    }
}

/// The machine name and the disks named by the options that open images.
#[cfg(any(windows, test))]
fn select(line: &str) -> (String, Vec<Disk>) {
    let args = split(line);
    let (mut name, mut disks) = (String::new(), Vec::new());
    let mut it = args.iter().skip(1);
    while let Some(arg) = it.next() {
        let Some(option) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
            continue;
        };
        if !matches!(
            option,
            "name" | "drive" | "blockdev" | "hda" | "hdb" | "hdc" | "hdd" | "cdrom"
        ) {
            continue;
        }
        let Some(value) = it.next() else { break };
        if matches!(option, "hda" | "hdb" | "hdc" | "hdd" | "cdrom") {
            disks.push(disk(option, None, Some(value)));
            continue;
        }
        let list = options(value);
        let find = |key: &str| {
            list.iter()
                .rev()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str())
        };
        if option == "name" {
            let first = list.first().filter(|(k, _)| k.is_empty());
            name = find("guest")
                .or(first.map(|(_, v)| v.as_str()))
                .filter(|n| n.len() <= 128 && !n.chars().any(char::is_control))
                .unwrap_or_default()
                .into();
        } else if option == "drive" {
            disks.push(disk(
                option,
                find("format"),
                find("file").or(find("file.filename")),
            ));
        } else if let Some(path) = find("filename").or(find("file.filename")) {
            disks.push(disk(
                option,
                find("driver").filter(|d| *d != "file"),
                Some(path),
            ));
        } else {
            // JSON, a node that points to another node, or a network disk.
            disks.push(disk(option, find("driver"), None));
        }
    }
    (name, disks)
}

impl Pass {
    fn complete(&self) -> bool {
        self.stage == "next" && self.code == 18
    }
}

#[cfg(any(windows, test))]
fn field(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

fn value(s: &str) -> String {
    if s == "-" { String::new() } else { s.into() }
}

#[cfg(any(windows, test))]
fn write_pass(
    index: usize,
    (stage, code): (&str, u32),
    processes: &[(u32, u64, String, std::result::Result<String, u32>)],
) -> String {
    let mut out = format!("pass\t{index}\t{stage}\t{code}\t{}\n", processes.len());
    for (pid, created, image, command) in processes {
        let (code, (name, mut disks)) = match command {
            Ok(line) => (0, select(line)),
            Err(e) => ((*e).max(1), Default::default()),
        };
        disks.truncate(DISKS);
        out.push_str(&format!(
            "process\t{pid}\t{created}\t{}\t{code}\t{}\t{}\n",
            image.to_ascii_lowercase(),
            disks.len(),
            field(&name)
        ));
        for d in disks {
            out.push_str(&format!(
                "disk\t{}\t{}\t{}\t{}\n",
                d.option,
                d.kind,
                field(&d.format),
                field(&d.name)
            ));
        }
    }
    out
}

fn read_pass(lines: &mut std::str::Lines<'_>, index: &str) -> Result<Pass> {
    fn next<'a, const N: usize>(
        lines: &mut std::str::Lines<'a>,
        label: &str,
    ) -> Result<[&'a str; N]> {
        let parts = lines
            .next()
            .ok_or_else(invalid)?
            .split('\t')
            .collect::<Vec<_>>();
        let row: [&str; N] = parts.try_into().map_err(|_| invalid())?;
        ensure(
            row[0] == label,
            "QEMU: different row in the process inventory",
        )?;
        Ok(row)
    }
    let [_, i, stage, code, count] = next::<5>(lines, "pass")?;
    let (code, count) = (number::<u32>(code)?, number::<usize>(count)?);
    ensure(
        i == index
            && match stage {
                "snapshot" | "first" => count == 0 && code != 0,
                "next" => code != 0,
                "limit" | "invalid" => code == 0,
                _ => false,
            }
            && count <= PROCESSES,
        "QEMU: invalid process read",
    )?;
    let mut processes: Vec<Process> = Vec::new();
    for _ in 0..count {
        let [_, pid, created, image, code, disks, name] = next::<7>(lines, "process")?;
        let (pid, created_filetime) = (number::<u32>(pid)?, number::<u64>(created)?);
        let (code, count) = (number::<u32>(code)?, number::<usize>(disks)?);
        ensure(
            pid > 0
                && processes.iter().all(|p| p.pid != pid)
                && emulator(image)
                && image == image.to_ascii_lowercase()
                && (created_filetime > 0 || code != 0)
                && (code == 0 || (count == 0 && name == "-"))
                && count <= DISKS
                && name.len() <= 128
                && !name.chars().any(char::is_control),
            "QEMU: invalid process entry",
        )?;
        let mut disks = Vec::new();
        for _ in 0..count {
            let [_, option, kind, format, file] = next::<5>(lines, "disk")?;
            ensure(
                matches!(
                    option,
                    "drive" | "blockdev" | "hda" | "hdb" | "hdc" | "hdd" | "cdrom"
                ) && match kind {
                    "file_name" => file != "-" && plain(file) && file_name(file) == file,
                    "other" => file == "-",
                    _ => false,
                } && (format == "-"
                    || (format.len() <= 16 && format.bytes().all(|b| b.is_ascii_alphanumeric()))),
                "QEMU: invalid process disk entry",
            )?;
            disks.push(Disk {
                option: option.into(),
                kind: kind.into(),
                format: value(format),
                name: value(file),
            });
        }
        processes.push(Process {
            pid,
            created_filetime,
            created_utc: if created_filetime == 0 {
                String::new()
            } else {
                crate::clock::utc(created_filetime)?
            },
            image: image.into(),
            code,
            name: value(name),
            disks,
        });
    }
    Ok(Pass {
        stage: stage.into(),
        code,
        processes,
    })
}

impl Capture {
    pub fn decode(source: Source, scope: &Source) -> Result<Self> {
        let mut lines = source.tsv.lines();
        let (account, origin) = provenance(&mut lines, HEADER, scope, 371)?;
        let passes = [read_pass(&mut lines, "1")?, read_pass(&mut lines, "2")?];
        ensure(lines.next().is_none(), "QEMU: excess process data")?;
        let comparison = if !passes.iter().all(Pass::complete) {
            "partial"
        } else if passes[0].processes != passes[1].processes {
            "changed"
        } else if passes[0].processes.iter().any(|p| p.code != 0) {
            "denied"
        } else {
            "same"
        };
        drop(lines);
        Ok(Self {
            source,
            account,
            origin,
            comparison,
            passes,
        })
    }
    /// Processes seen unchanged in both passes.
    fn both(&self) -> impl Iterator<Item = (usize, &Process)> {
        let second = &self.passes[1].processes;
        self.passes[0]
            .processes
            .iter()
            .enumerate()
            .filter(move |(_, p)| second.contains(p))
    }
    pub fn stable(&self) -> usize {
        self.both().count()
    }
    pub fn disks(&self) -> impl Iterator<Item = (usize, usize, &Disk)> {
        self.both()
            .flat_map(|(i, p)| p.disks.iter().enumerate().map(move |(j, d)| (i, j, d)))
    }
    pub fn describe(&self, lines: &mut Vec<String>) {
        lines.push(format!(
            "Process inventory · {} · UTC from {} to {} · {} · SHA-256 {}",
            if self.account == "elevated" {
                "elevated process"
            } else {
                "process not elevated"
            },
            self.origin.started_utc,
            self.origin.ended_utc,
            match self.comparison {
                "same" => "two matching reads",
                "changed" => "changed between reads",
                "denied" => "access denied for some processes",
                _ => "incomplete read",
            },
            self.source.sha256
        ));
        for (i, p) in self.passes[0].processes.iter().enumerate() {
            lines.push(format!(
                "Process {} · PID {} · {} · start {} · machine {} · disks {}{}",
                i + 1,
                p.pid,
                p.image,
                or_none(&p.created_utc),
                or_none(&p.name),
                p.disks.len(),
                if p.code == 0 {
                    String::new()
                } else {
                    format!(" · read error {}", p.code)
                }
            ));
        }
    }
}

#[cfg(windows)]
pub(crate) fn collect(path: &str, scope: &str, pin: &str) -> Result<super::Report> {
    use difiro_disk_space::process_names::command_lines;
    let scope = Stage::Scope.check(Source::read(scope, pin))?;
    let (_, values) = lab::scope(&scope, SCOPE, &["image", "process"])?;
    ensure(
        values.contains("process"),
        "The QEMU scope does not include processes",
    )?;
    let (source, tool) = crate::virt::observe(path, &scope, HEADER, 256 << 10, || {
        Ok((1..=2)
            .map(|i| {
                let (rows, stage, code) = command_lines(emulator, PROCESSES);
                let rows = rows
                    .into_iter()
                    .map(|p| (p.pid, p.created, p.name, p.command))
                    .collect::<Vec<_>>();
                write_pass(i, (stage, code), &rows)
            })
            .collect())
    })?;
    let report = super::report(Vec::new(), Some(source), scope)?;
    if let Some(c) = &report.capture {
        write_observation(&c.source, &tool)?;
    }
    Ok(report)
}

#[cfg(not(windows))]
pub(crate) fn collect(_: &str, _: &str, _: &str) -> Result<super::Report> {
    Err(Error::Invalid("Acquisition requires Windows".into()))
}

#[cfg(test)]
#[path = "process_tests.rs"]
pub(super) mod tests;
