//! WSL registrations of every local profile with their disk files, without
//! starting WSL. Value names and flag bits: microsoft/WSL (MIT),
//! DistributionRegistration.h and wslservice.idl.
use super::*;
#[cfg(any(windows, test))]
mod collect;
#[cfg(windows)]
pub(crate) use collect::collect;

pub(in crate::virt) const SCOPE: &str = "difiro.virt-wsl-native-scope/1";
pub(in crate::virt) const HEADER: &str = "difiro.virt-wsl-native/1";
pub(super) const TEXT: usize = 1023;
const PROFILES: usize = 64;
const DISTRIBUTIONS: usize = 64;
const FOLDERS: usize = 8;
const FOUND: usize = 256;
const VM_MODE: u32 = 8;
const KNOWN_FLAGS: u32 = 15;

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    scope: Source,
    scope_version: u32,
    source: Source,
    account: String,
    origin: Origin,
    comparison: &'static str,
    passes: [Pass; 2],
    // From the first pass. Only two equal and complete passes give a version.
    distributions: Vec<Assessment>,
    same_names: Vec<SameName>,
    disks: Vec<Finding>,
}

#[derive(Debug, PartialEq, Serialize)]
pub(super) struct Pass {
    stage: String,
    code: u32,
    other_profile_keys: usize,
    profiles: Vec<Profile>,
    searches: Vec<Search>,
}

#[derive(Debug, PartialEq, Serialize)]
struct Profile {
    sid: String,
    path: Value,
    // live, offline, offline_needs_logs or not_read.
    reading: String,
    detail: String,
    // Lxss subkeys that are not registrations.
    other_keys: usize,
    registrations: Vec<Registration>,
}

#[derive(Debug, PartialEq, Serialize)]
struct Registration {
    source_line: usize,
    registration: String,
    written_filetime: u64,
    written_utc: String,
    name: Value,
    flags: Value,
    filesystem_version: Value,
    install_state: Value,
    base_path: Value,
    vhd_file: Value,
    rootfs: String,
    disk: Disk,
}

/// "value" has the text. "missing", "wrong_type", "malformed" and "error:N" do not.
#[derive(Debug, Clone, PartialEq, Serialize)]
struct Value {
    status: String,
    text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
struct Disk {
    // measured, missing, not_file, not_local, unknown_path or error:N.
    status: String,
    bytes: Option<u64>,
    folder_id: String,
    file_id: String,
    // vhdx, other, or error:N. A running distribution keeps its disk locked.
    signature: String,
}

#[derive(Debug, PartialEq, Serialize)]
struct Search {
    // A profile SID or "scope".
    owner: String,
    folder: String,
    status: String,
    files: Vec<Found>,
}

#[derive(Debug, PartialEq, Serialize)]
struct Found {
    source_line: usize,
    path: String,
    disk: Disk,
}

#[derive(Debug, Serialize)]
struct Assessment {
    profile: usize,
    registration: usize,
    wsl_version: &'static str,
    basis: &'static str,
    location: &'static str,
}

#[derive(Debug, Serialize)]
struct SameName {
    name: String,
    // Positions: profile, registration.
    registrations: Vec<[usize; 2]>,
}

#[derive(Debug, Serialize)]
struct Finding {
    search: usize,
    file: usize,
    registration: Option<[usize; 2]>,
    reason: &'static str,
}

fn bad() -> Error {
    Error::Invalid("WSL: invalid profile inventory format".into())
}

/// Scope: "profiles" and up to eight folders to search for disk files.
pub(super) fn parse_scope(source: &Source) -> Result<(u32, Vec<&str>)> {
    let mut lines = source.tsv.lines();
    let version = number::<u32>(header(&mut lines, SCOPE)?)?;
    let mut folders = Vec::new();
    ensure(
        version > 0
            && lines.next() == Some("profiles")
            && lines.all(|l| {
                l.strip_prefix("folder\t").is_some_and(|p| {
                    let new = local(p) && !folders.contains(&p);
                    folders.push(p);
                    new
                })
            })
            && folders.len() <= FOLDERS,
        "Invalid native WSL inventory scope",
    )?;
    Ok((version, folders))
}

/// An absolute path on a drive letter. Network and device paths are never opened.
pub(super) fn local(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() > 3
        && b.len() <= TEXT
        && b[0].is_ascii_alphabetic()
        && &b[1..3] == b":\\"
        && !path[3..].contains([':', '/', '"', '|', '<', '>', '?', '*'])
        && !path[3..].split('\\').any(|s| matches!(s, "" | "." | ".."))
        && !path.chars().any(char::is_control)
}

/// Local, domain and cloud accounts. System and service profiles are only counted.
pub(super) fn user(sid: &str) -> bool {
    use crate::hive::profiles::{kind, sid_like};
    sid_like(sid) && matches!(kind(sid), "account" | "cloud")
}

pub(super) fn trim(path: &str) -> &str {
    path.strip_prefix(r"\\?\").unwrap_or(path)
}

fn error(s: &str) -> bool {
    s.strip_prefix("error:")
        .is_some_and(|n| number::<u32>(n).is_ok_and(|n| n > 0))
}

fn row<'a, const N: usize>(
    lines: &mut impl Iterator<Item = (usize, &'a str)>,
    label: &str,
) -> Result<(usize, [&'a str; N])> {
    let (at, line) = lines.next().ok_or_else(bad)?;
    let parts: Vec<_> = line.split('\t').collect();
    let row: [&str; N] = parts.try_into().map_err(|_| bad())?;
    ensure(
        row[0] == label,
        "WSL: different row in the profile inventory",
    )?;
    Ok((at, row))
}

impl Value {
    fn read(s: &str, is_number: bool) -> Result<Self> {
        let (status, text) = match s.strip_prefix('=') {
            Some(t) => ("value", t),
            None => (s, ""),
        };
        ensure(
            match status {
                "value" if is_number => number::<u32>(text).is_ok(),
                "value" => {
                    !text.is_empty() && text.len() <= TEXT && !text.chars().any(char::is_control)
                }
                s => matches!(s, "missing" | "wrong_type" | "malformed") || error(s),
            },
            "WSL: invalid registration value",
        )?;
        Ok(Self {
            status: status.into(),
            text: text.into(),
        })
    }
    fn get(&self) -> Option<&str> {
        (self.status == "value").then_some(self.text.as_str())
    }
    fn number(&self) -> Option<u32> {
        self.get()?.parse().ok()
    }
    fn show(&self) -> &str {
        self.get().unwrap_or(match self.status.as_str() {
            "missing" => "none",
            "wrong_type" => "different type",
            "malformed" => "invalid record",
            s => s,
        })
    }
}

impl Disk {
    fn read([status, bytes, folder, file, signature]: [&str; 5]) -> Result<Self> {
        let measured = status == "measured";
        ensure(
            if measured {
                number::<u64>(bytes).is_ok()
                    && super::super::disk_id::volume(folder)?
                        == super::super::disk_id::volume(file)?
                    && folder != file
                    && (matches!(signature, "vhdx" | "other") || error(signature))
            } else {
                (matches!(
                    status,
                    "missing" | "not_file" | "not_local" | "unknown_path"
                ) || error(status))
                    && [bytes, folder, file, signature] == ["-"; 4]
            },
            "WSL: invalid disk file measurement",
        )?;
        let text = |s: &str| if measured { s.into() } else { String::new() };
        Ok(Self {
            status: status.into(),
            bytes: measured.then(|| number(bytes)).transpose()?,
            folder_id: text(folder),
            file_id: text(file),
            signature: text(signature),
        })
    }
    fn measured(&self) -> bool {
        self.status == "measured"
    }
}

impl Pass {
    fn read<'a>(
        lines: &mut impl Iterator<Item = (usize, &'a str)>,
        index: &str,
        folders: &[&str],
    ) -> Result<Self> {
        let (_, [_, i, stage, code, other, count]) = row::<6>(lines, "pass")?;
        let (code, count) = (number::<u32>(code)?, number::<usize>(count)?);
        ensure(
            i == index
                && match stage {
                    "root" => code != 0 && count == 0,
                    "end" => code == 259,
                    "enum" => code != 0,
                    "limit" | "invalid" => code == 0,
                    _ => false,
                }
                && count <= PROFILES,
            "WSL: invalid profile list read",
        )?;
        let mut profiles: Vec<Profile> = Vec::new();
        for _ in 0..count {
            let profile = Profile::read(lines)?;
            ensure(
                profiles.iter().all(|p| p.sid != profile.sid),
                "WSL: repeated profile",
            )?;
            profiles.push(profile);
        }
        let mut searches = Vec::new();
        for p in &profiles {
            for folder in ["wsl", "Packages"] {
                searches.push(Search::read(lines, &p.sid, folder)?);
            }
        }
        for folder in folders {
            searches.push(Search::read(lines, "scope", folder)?);
        }
        Ok(Self {
            stage: stage.into(),
            code,
            other_profile_keys: number(other)?,
            profiles,
            searches,
        })
    }
    /// Every profile was read to the end from a hive without pending changes.
    fn complete(&self) -> bool {
        self.stage == "end"
            && self
                .profiles
                .iter()
                .all(|p| matches!(p.reading.as_str(), "live" | "offline"))
    }
    fn registrations(&self) -> impl Iterator<Item = ([usize; 2], &Profile, &Registration)> {
        self.profiles.iter().enumerate().flat_map(|(i, p)| {
            p.registrations
                .iter()
                .enumerate()
                .map(move |(j, r)| ([i, j], p, r))
        })
    }
}

impl Profile {
    fn read<'a>(lines: &mut impl Iterator<Item = (usize, &'a str)>) -> Result<Self> {
        let (_, [_, sid, path, reading, detail, other, count]) = row::<7>(lines, "profile")?;
        let count = number::<usize>(count)?;
        ensure(user(sid), "WSL: invalid profile identifier")?;
        ensure(
            match reading {
                "live" => matches!(detail, "registrations" | "no_registrations"),
                "offline" | "offline_needs_logs" => detail == "hive_file",
                "not_read" => {
                    error(detail)
                        || matches!(
                            detail,
                            "unknown_path"
                                | "hive_header"
                                | "hive_structure"
                                | "registration_limit"
                                | "invalid_name"
                        )
                }
                _ => false,
            } && (count == 0 || !matches!(detail, "no_registrations" | "unknown_path"))
                && count <= DISTRIBUTIONS,
            "WSL: invalid profile read",
        )?;
        let mut registrations: Vec<Registration> = Vec::new();
        for _ in 0..count {
            let r = Registration::read(lines)?;
            ensure(
                registrations
                    .iter()
                    .all(|o| o.registration != r.registration),
                "WSL: repeated registration",
            )?;
            registrations.push(r);
        }
        Ok(Self {
            sid: sid.into(),
            path: Value::read(path, false)?,
            reading: reading.into(),
            detail: detail.into(),
            other_keys: number(other)?,
            registrations,
        })
    }
}

impl Registration {
    fn read<'a>(lines: &mut impl Iterator<Item = (usize, &'a str)>) -> Result<Self> {
        let (source_line, r) = row::<15>(lines, "distribution")?;
        let [
            _,
            id,
            written,
            name,
            flags,
            fs,
            state,
            base,
            vhd,
            rootfs,
            disk @ ..,
        ] = r;
        let written_filetime = number::<u64>(written)?;
        ensure(
            guid(id)
                && id == id.to_ascii_lowercase()
                && (matches!(
                    rootfs,
                    "directory" | "missing" | "other" | "not_local" | "unknown_path"
                ) || error(rootfs)),
            "WSL: invalid registration",
        )?;
        Ok(Self {
            source_line,
            registration: id.into(),
            written_filetime,
            written_utc: if written_filetime == 0 {
                String::new()
            } else {
                crate::clock::utc(written_filetime)?
            },
            name: Value::read(name, false)?,
            flags: Value::read(flags, true)?,
            filesystem_version: Value::read(fs, true)?,
            install_state: Value::read(state, true)?,
            base_path: Value::read(base, false)?,
            vhd_file: Value::read(vhd, false)?,
            rootfs: rootfs.into(),
            disk: Disk::read(disk)?,
        })
    }

    /// The flag decides. A missing disk file alone never does.
    fn version(&self) -> (&'static str, &'static str) {
        let (Some(flags), Some(fs)) = (self.flags.number(), self.filesystem_version.number())
        else {
            return ("uncertain", "missing_field");
        };
        if flags & !KNOWN_FLAGS != 0 || fs > 2 {
            return ("uncertain", "unknown_value");
        }
        if self.install_state.number() != Some(1) {
            return ("uncertain", "not_installed_state");
        }
        let (disk, root) = (&self.disk, self.rootfs.as_str());
        match flags & VM_MODE != 0 {
            true if root == "directory" && !disk.measured() => ("uncertain", "conflicting_files"),
            false if disk.measured() && root != "directory" => ("uncertain", "conflicting_files"),
            true => ("wsl2", "flags"),
            false => ("wsl1", "flags"),
        }
    }

    fn location(&self, profile: &Profile) -> &'static str {
        let (Some(base), Some(home)) = (self.base_path.get(), profile.path.get()) else {
            return "unknown";
        };
        let base = trim(base).to_lowercase();
        let home = format!("{}\\appdata\\local\\", home.to_lowercase());
        match base.strip_prefix(&home) {
            Some(rest) if rest.starts_with("wsl\\") || rest.starts_with("packages\\") => "default",
            _ => "other",
        }
    }
}

impl Search {
    fn read<'a>(
        lines: &mut impl Iterator<Item = (usize, &'a str)>,
        owner: &str,
        folder: &str,
    ) -> Result<Self> {
        let (_, [_, o, f, status, count]) = row::<5>(lines, "search")?;
        let count = number::<usize>(count)?;
        ensure(
            o == owner
                && f == folder
                && (matches!(
                    status,
                    "complete" | "missing" | "limit" | "not_local" | "unknown_path"
                ) || error(status))
                && (count == 0 || !matches!(status, "missing" | "not_local" | "unknown_path"))
                && count <= FOUND,
            "WSL: invalid disk file search",
        )?;
        let mut files: Vec<Found> = Vec::new();
        for _ in 0..count {
            let (source_line, [_, path, disk @ ..]) = row::<7>(lines, "vhdx")?;
            ensure(
                local(path)
                    && path.to_ascii_lowercase().ends_with(".vhdx")
                    && files.iter().all(|f| f.path != path),
                "WSL: invalid disk file path",
            )?;
            files.push(Found {
                source_line,
                path: path.into(),
                disk: Disk::read(disk)?,
            });
        }
        Ok(Self {
            owner: owner.into(),
            folder: folder.into(),
            status: status.into(),
            files,
        })
    }
}

pub(in crate::virt) fn decode(source: Source, scope: Source) -> Result<Report> {
    ensure(
        source.tsv.len() <= LIMIT,
        "WSL: profile inventory too large",
    )?;
    let (scope_version, folders) = parse_scope(&scope)?;
    let mut head = source.tsv.lines();
    let (account, origin) = provenance(&mut head, HEADER, &scope, 371)?;
    let mut lines = (3..).zip(head);
    let passes = [
        Pass::read(&mut lines, "1", &folders)?,
        Pass::read(&mut lines, "2", &folders)?,
    ];
    ensure(lines.next().is_none(), "WSL: excess inventory data")?;
    drop(lines);
    let comparison = if !passes.iter().all(Pass::complete) {
        "partial"
    } else if passes[0].same(&passes[1]) {
        "same"
    } else {
        "changed"
    };
    let first = &passes[0];
    let mut names: BTreeMap<String, Vec<[usize; 2]>> = BTreeMap::new();
    let mut distributions = Vec::new();
    for (at, profile, r) in first.registrations() {
        if let Some(name) = r.name.get() {
            names.entry(name.to_lowercase()).or_default().push(at);
        }
        let stable = matches!(profile.reading.as_str(), "live" | "offline")
            && passes[1]
                .registrations()
                .any(|(_, p, o)| p.sid == profile.sid && r.same(o));
        let (wsl_version, basis) = if stable {
            r.version()
        } else {
            ("uncertain", "unstable_reading")
        };
        distributions.push(Assessment {
            profile: at[0],
            registration: at[1],
            wsl_version,
            basis,
            location: r.location(profile),
        });
    }
    let same_names = names
        .into_iter()
        .filter(|(_, r)| r.len() > 1)
        .map(|(name, registrations)| SameName {
            name,
            registrations,
        })
        .collect();
    // Without the place of every registered disk, no file is called unregistered.
    let known = comparison == "same"
        && first
            .registrations()
            .all(|(_, _, r)| r.disk.measured() || r.disk.status == "missing");
    let mut disks = Vec::new();
    for (search, s) in first.searches.iter().enumerate() {
        for (file, f) in s.files.iter().enumerate() {
            let registration = first
                .registrations()
                .find(|(_, _, r)| f.disk.measured() && r.disk.file_id == f.disk.file_id)
                .map(|(at, ..)| at);
            let reason = match registration {
                Some(_) => "registered",
                None if !f.disk.measured() => "not_measured",
                None if f.disk.signature == "other" => "not_vhdx",
                None if known => "unregistered",
                None => "undetermined",
            };
            disks.push(Finding {
                search,
                file,
                registration,
                reason,
            });
        }
    }
    Ok(Report {
        schema: "difiro.virt-wsl-native-report/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        scope,
        scope_version,
        source,
        account,
        origin,
        comparison,
        passes,
        distributions,
        same_names,
        disks,
    })
}

pub(super) const LIMIT: usize = 512 << 10;

impl Report {
    pub(in crate::virt) fn summary(&self) -> String {
        let first = &self.passes[0];
        let mut lines = vec![
            format!(
                "WSL · profiles {} · registrations {} · disk files {} · {} · scope v{} · SHA-256 {}",
                first.profiles.len(),
                self.distributions.len(),
                self.disks.len(),
                match self.comparison {
                    "same" => "two matching reads",
                    "changed" => "changed between reads",
                    _ => "incomplete read",
                },
                self.scope_version,
                self.scope.sha256
            ),
            format!(
                "Registry and file read without starting WSL · {} · UTC from {} to {} · SHA-256 {}",
                if self.account == "elevated" {
                    "elevated process"
                } else {
                    "process not elevated"
                },
                self.origin.started_utc,
                self.origin.ended_utc,
                self.source.sha256
            ),
        ];
        for (i, p) in first.profiles.iter().enumerate() {
            lines.push(format!(
                "Profile {} · {} · {} · {} · registrations {}",
                i + 1,
                p.sid,
                p.path.show(),
                match p.reading.as_str() {
                    "live" => "loaded registry".into(),
                    "offline" => "profile registry file".into(),
                    "offline_needs_logs" =>
                        "profile registry file, some changes only in transaction logs".into(),
                    _ => format!("not read, {}", p.detail),
                },
                p.registrations.len()
            ));
        }
        for d in &self.distributions {
            let r = &first.profiles[d.profile].registrations[d.registration];
            lines.push(format!(
                "Distribution {} · profile {} · {} · {} · folder {} ({}) · disk {}{} · entry changed {}",
                r.name.show(),
                d.profile + 1,
                r.registration,
                match (d.wsl_version, d.basis) {
                    ("wsl1", _) => "WSL 1",
                    ("wsl2", _) => "WSL 2",
                    (_, "missing_field") => "version uncertain, field missing",
                    (_, "conflicting_files") => "version uncertain, files contradict the entry",
                    (_, "not_installed_state") => "version uncertain, installation not finished",
                    (_, "unstable_reading") => "version uncertain, read uncertain",
                    _ => "version uncertain, unknown value",
                },
                r.base_path.show(),
                match d.location {
                    "default" => "default location",
                    "other" => "other location",
                    _ => "location not determined",
                },
                match r.disk.status.as_str() {
                    "measured" => "present",
                    "missing" => "file missing",
                    _ => "not measured",
                },
                r.disk
                    .bytes
                    .map(|n| format!(" {n} B"))
                    .unwrap_or_default(),
                if r.written_utc.is_empty() {
                    "unknown"
                } else {
                    &r.written_utc
                }
            ));
        }
        for s in &self.same_names {
            lines.push(format!(
                "Same name {} · separate registrations {}",
                s.name,
                s.registrations.len()
            ));
        }
        for d in &self.disks {
            let f = &first.searches[d.search].files[d.file];
            lines.push(format!(
                "File {} · {}",
                f.path,
                match d.reason {
                    "registered" => "disk of a registered distribution",
                    "unregistered" => "not registered in the profiles read",
                    "not_vhdx" => "not a VHDX",
                    "not_measured" => "not measured",
                    _ => "link not determined",
                }
            ));
        }
        for s in first
            .searches
            .iter()
            .filter(|s| !matches!(s.status.as_str(), "complete" | "missing"))
        {
            lines.push(format!(
                "Search incomplete · {} · {} · {}",
                s.owner, s.folder, s.status
            ));
        }
        lines.join("\r\n")
    }
}

impl Registration {
    /// Equal apart from the line and the size, which grows while WSL works.
    fn same(&self, o: &Self) -> bool {
        self.registration == o.registration
            && self.written_filetime == o.written_filetime
            && [
                &self.name,
                &self.flags,
                &self.filesystem_version,
                &self.install_state,
                &self.base_path,
                &self.vhd_file,
            ] == [
                &o.name,
                &o.flags,
                &o.filesystem_version,
                &o.install_state,
                &o.base_path,
                &o.vhd_file,
            ]
            && self.rootfs == o.rootfs
            && self.disk.status == o.disk.status
            && self.disk.file_id == o.disk.file_id
    }
}

impl Pass {
    fn same(&self, o: &Self) -> bool {
        self.profiles.len() == o.profiles.len()
            && self.profiles.iter().zip(&o.profiles).all(|(a, b)| {
                (&a.sid, &a.path, &a.reading) == (&b.sid, &b.path, &b.reading)
                    && a.registrations.len() == b.registrations.len()
                    && a.registrations
                        .iter()
                        .zip(&b.registrations)
                        .all(|(a, b)| a.same(b))
            })
            && self.searches.iter().zip(&o.searches).all(|(a, b)| {
                a.status == b.status
                    && a.files.len() == b.files.len()
                    && a.files
                        .iter()
                        .zip(&b.files)
                        .all(|(a, b)| a.path == b.path && a.disk.file_id == b.disk.file_id)
            })
    }
}

#[cfg(not(windows))]
pub(crate) fn collect(_: &str, _: &str, _: &str) -> Result<Report> {
    Err(Error::Invalid("Acquisition requires Windows".into()))
}

#[cfg(test)]
mod tests;
