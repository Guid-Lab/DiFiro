//! Read registrations and file metadata. WSL is never started.
use super::*;
#[cfg(windows)]
use difiro_disk_space::uninstall::lxss;
#[cfg(windows)]
use std::path::Path;

#[cfg(windows)]
const ENTRIES: usize = 4096;
#[cfg(windows)]
const HIVE: u64 = 256 << 20;
type Cells = [String; 6];
type Row = (String, u64, Cells);

fn text(kinds: &[u32], kind: u32, data: &[u8]) -> String {
    if !kinds.contains(&kind) {
        return "wrong_type".into();
    }
    let units: Vec<_> = data
        .chunks(2)
        .map(|c| u16::from_le_bytes([c[0], *c.get(1).unwrap_or(&0)]))
        .collect();
    let units = units.strip_suffix(&[0]).unwrap_or(&units);
    match String::from_utf16(units) {
        Ok(s)
            if data.len().is_multiple_of(2)
                && !s.is_empty()
                && s.len() <= TEXT
                && !s.chars().any(char::is_control) =>
        {
            format!("={s}")
        }
        _ => "malformed".into(),
    }
}

fn cell(position: usize, kind: u32, data: &[u8]) -> String {
    if !(1..=3).contains(&position) {
        return text(&[1], kind, data);
    }
    match <[u8; 4]>::try_from(data) {
        _ if kind != 4 => "wrong_type".into(),
        Ok(b) => format!("={}", u32::from_le_bytes(b)),
        Err(_) => "malformed".into(),
    }
}

/// Registrations of a user hive that Windows has not loaded.
pub(super) fn offline(bytes: &[u8]) -> std::result::Result<(&'static str, Vec<Row>), &'static str> {
    let (state, rows) = crate::hive::lxss::native(bytes).map_err(|e| match e {
        "header" => "hive_header",
        "registration_limit" => e,
        _ => "hive_structure",
    })?;
    let rows = rows
        .into_iter()
        .map(|(written, e)| {
            let mut fields = e.fields.into_iter().enumerate();
            let cells = std::array::from_fn(|_| match fields.next() {
                Some((i, Some(f))) => cell(i, f.kind, &f.data),
                _ => "missing".into(),
            });
            (e.name, written, cells)
        })
        .collect();
    let reading = match state {
        "clean" => "offline",
        _ => "offline_needs_logs",
    };
    Ok((reading, rows))
}

/// The disk file and the rootfs folder of a registration, or why they are unknown.
pub(super) fn places(cells: &Cells) -> std::result::Result<(String, String), &'static str> {
    let base = cells[4].strip_prefix('=').ok_or("unknown_path")?;
    let base = trim(base).trim_end_matches('\\');
    if !local(base) {
        return Err("not_local");
    }
    let file = match cells[5].as_str() {
        "missing" => "ext4.vhdx",
        s => s.strip_prefix('=').ok_or("unknown_path")?,
    };
    let disk = format!("{base}\\{file}");
    if file.contains('\\') || !local(&disk) {
        return Err("unknown_path");
    }
    Ok((disk, format!("{base}\\rootfs")))
}

pub(super) fn write_profile(
    out: &mut String,
    [sid, path, reading, detail]: [&str; 4],
    rows: Vec<Row>,
    measure: impl Fn(&str) -> [String; 5],
    folder: impl Fn(&str) -> String,
) {
    use std::fmt::Write;
    let all = rows.len();
    let mut rows: Vec<_> = rows
        .into_iter()
        .filter_map(|(name, written, cells)| Some((normalize(&name)?, written, cells)))
        .collect();
    rows.sort();
    let other = all - rows.len();
    let _ = writeln!(
        out,
        "profile\t{sid}\t{path}\t{reading}\t{detail}\t{other}\t{}",
        rows.len()
    );
    for (name, written, cells) in rows {
        let (disk, rootfs) = match places(&cells) {
            Ok((disk, rootfs)) => (measure(&disk), folder(&rootfs)),
            Err(e) => (unmeasured(e), e.into()),
        };
        let _ = writeln!(
            out,
            "distribution\t{name}\t{written}\t{}\t{rootfs}\t{}",
            cells.join("\t"),
            disk.join("\t")
        );
    }
}

pub(super) fn unmeasured(status: &str) -> [String; 5] {
    [status, "-", "-", "-", "-"].map(String::from)
}

#[cfg(windows)]
fn status(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(2 | 3) => "missing".into(),
        Some(n) if n > 0 => format!("error:{n}"),
        _ => "error:1".into(),
    }
}

#[cfg(windows)]
fn failure(e: &Error) -> String {
    match e {
        Error::Io(e) => status(e),
        _ => "error:1".into(),
    }
}

/// Attributes and eight bytes. The file may be in use.
#[cfg(windows)]
fn measure(path: &str) -> [String; 5] {
    use std::io::Read;
    let path = Path::new(path);
    if crate::storage::local(path).is_err() {
        return unmeasured("not_local");
    }
    let bytes = match std::fs::metadata(path) {
        Ok(m) if m.is_file() => m.len(),
        Ok(_) => return unmeasured("not_file"),
        Err(e) => return unmeasured(&status(&e)),
    };
    let (folder, file) = match crate::storage::attribute_ids(path) {
        Ok(ids) => ids,
        Err(e) => return unmeasured(&failure(&e)),
    };
    let mut start = Vec::new();
    let signature = match std::fs::File::open(path).and_then(|f| f.take(8).read_to_end(&mut start))
    {
        Ok(_) if start == b"vhdxfile" => "vhdx".into(),
        Ok(_) => "other".into(),
        Err(e) => format!("error:{}", e.raw_os_error().unwrap_or(1).max(1)),
    };
    [
        "measured".into(),
        bytes.to_string(),
        folder,
        file,
        signature,
    ]
}

#[cfg(windows)]
fn folder(path: &str) -> String {
    let path = Path::new(path);
    if crate::storage::local(path).is_err() {
        return "not_local".into();
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => "directory".into(),
        Ok(_) => "other".into(),
        Err(e) => status(&e),
    }
}

/// Disk files below a folder. `only` limits the second level to one name.
#[cfg(windows)]
struct Walk {
    left: usize,
    only: Option<&'static str>,
    status: Option<String>,
    files: Vec<String>,
}

#[cfg(windows)]
impl Walk {
    fn fail(&mut self, status: String) {
        self.status.get_or_insert(status);
    }
    fn visit(&mut self, dir: &Path, level: usize, depth: usize) {
        use std::os::windows::fs::MetadataExt;
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if level > 0 && status(&e) == "missing" => return,
            Err(e) => return self.fail(status(&e)),
        };
        for entry in entries {
            if self.left == 0 || self.files.len() == FOUND {
                return self.fail("limit".into());
            }
            self.left -= 1;
            let (path, meta) = match entry.and_then(|e| Ok((e.path(), e.metadata()?))) {
                Ok(e) => e,
                Err(e) => {
                    self.fail(format!("error:{}", e.raw_os_error().unwrap_or(1).max(1)));
                    continue;
                }
            };
            if meta.is_dir() {
                // Never follow a link or a mount point.
                if level < depth && meta.file_attributes() & 0x400 == 0 {
                    match self.only {
                        Some(name) if level == 0 => {
                            self.visit(&path.join(name), level + 2, depth);
                        }
                        _ => self.visit(&path, level + 1, depth),
                    }
                }
            } else if path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("vhdx"))
            {
                match path.to_str() {
                    Some(p) if local(p) => self.files.push(p.into()),
                    // No Unicode form, or a name longer than the inventory accepts.
                    _ => self.fail("error:1113".into()),
                }
            }
        }
    }
}

#[cfg(windows)]
fn search(out: &mut String, [owner, label]: [&str; 2], root: Option<&str>, depth: usize) {
    use std::fmt::Write;
    let mut walk = Walk {
        left: ENTRIES,
        only: (label == "Packages").then_some("LocalState"),
        status: None,
        files: Vec::new(),
    };
    match root {
        None => walk.fail("unknown_path".into()),
        Some(r) if !local(r) || crate::storage::local(Path::new(r)).is_err() => {
            walk.fail("not_local".into());
        }
        Some(r) => walk.visit(Path::new(r), 0, depth),
    }
    walk.files.sort();
    let status = walk.status.as_deref().unwrap_or("complete");
    let _ = writeln!(
        out,
        "search\t{owner}\t{label}\t{status}\t{}",
        walk.files.len()
    );
    for path in walk.files {
        let _ = writeln!(out, "vhdx\t{path}\t{}", measure(&path).join("\t"));
    }
}

pub(super) fn expand(path: &str, var: impl Fn(&str) -> Option<String>) -> String {
    let (name, rest) = match path.strip_prefix('%').and_then(|p| p.split_once('%')) {
        Some(p) => p,
        None => return path.into(),
    };
    match ["SystemDrive", "SystemRoot"]
        .iter()
        .find(|n| n.eq_ignore_ascii_case(name))
        .and_then(|n| var(n))
    {
        Some(value) => format!("{value}{rest}"),
        None => path.into(),
    }
}

#[cfg(windows)]
fn read_hive(home: &str) -> std::result::Result<(&'static str, Vec<Row>), String> {
    use std::io::Read;
    let path = format!("{home}\\NTUSER.DAT");
    if !local(&path) || crate::storage::local(Path::new(&path)).is_err() {
        return Err("unknown_path".into());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .and_then(|f| f.take(HIVE + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("error:{}", e.raw_os_error().unwrap_or(1).max(1)))?;
    if bytes.len() as u64 > HIVE {
        return Err("hive_structure".into());
    }
    offline(&bytes).map_err(String::from)
}

#[cfg(windows)]
fn pass(index: usize, folders: &[&str]) -> String {
    let (rows, stage, code) = lxss::profiles();
    let all = rows.len();
    let mut rows: Vec<_> = rows.into_iter().filter(|r| user(&r.name)).collect();
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    let mut out = format!(
        "pass\t{index}\t{stage}\t{code}\t{}\t{}\n",
        all - rows.len(),
        rows.len()
    );
    let mut homes = Vec::new();
    for row in rows {
        let [path] = row.fields;
        let path = match path {
            Ok((kind, data)) => match text(&[1, 2], kind, &data).strip_prefix('=') {
                Some(p) => format!("={}", expand(p, |n| std::env::var(n).ok())),
                None => text(&[1, 2], kind, &data),
            },
            Err(2) => "missing".into(),
            Err(n) => format!("error:{}", n.max(1)),
        };
        let home = path.strip_prefix('=').map(String::from);
        let sid = row.name;
        let live = |rows: Vec<lxss::Row<6>>| {
            rows.into_iter()
                .map(|r| {
                    let mut fields = r.fields.into_iter().enumerate();
                    let cells = std::array::from_fn(|_| match fields.next() {
                        Some((i, Ok((kind, data)))) => cell(i, kind, &data),
                        Some((_, Err(n))) if n != 2 => format!("error:{}", n.max(1)),
                        _ => "missing".into(),
                    });
                    (r.name, r.written, cells)
                })
                .collect::<Vec<Row>>()
        };
        let (reading, detail, rows) = match lxss::loaded(&sid) {
            (_, "hive", 2) => match home.as_deref().map(read_hive) {
                None => ("not_read", "unknown_path".into(), Vec::new()),
                Some(Ok((reading, rows))) => (reading, "hive_file".into(), rows),
                Some(Err(e)) => ("not_read", e, Vec::new()),
            },
            (_, "root", 2) => ("live", "no_registrations".into(), Vec::new()),
            (rows, "end", _) => ("live", "registrations".into(), live(rows)),
            (rows, "limit", _) => ("not_read", "registration_limit".into(), live(rows)),
            (rows, "invalid", _) => ("not_read", "invalid_name".into(), live(rows)),
            (rows, _, n) => ("not_read", format!("error:{}", n.max(1)), live(rows)),
        };
        write_profile(
            &mut out,
            [&sid, &path, reading, &detail],
            rows,
            measure,
            folder,
        );
        homes.push((sid, home));
    }
    for (sid, home) in &homes {
        for (label, depth) in [("wsl", 1), ("Packages", 2)] {
            let root = home
                .as_ref()
                .map(|h| format!("{h}\\AppData\\Local\\{label}"));
            search(&mut out, [sid, label], root.as_deref(), depth);
        }
    }
    for f in folders {
        search(&mut out, ["scope", f], Some(f), 3);
    }
    out
}

#[cfg(windows)]
pub(crate) fn collect(path: &str, scope: &str, pin: &str) -> Result<Report> {
    let scope = Stage::Scope.check(Source::read(scope, pin))?;
    let (_, folders) = parse_scope(&scope)?;
    let (source, tool) = crate::virt::observe(path, &scope, HEADER, LIMIT, || {
        Ok((1..=2).map(|i| pass(i, &folders)).collect())
    })?;
    drop(folders);
    let report = decode(source, scope)?;
    write_observation(&report.source, &tool)?;
    Ok(report)
}
