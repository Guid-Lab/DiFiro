//! VIRT-03. Synthetic identifiers only. No path inference or disk access.
pub(super) mod joined;
use super::*;
use std::collections::BTreeSet;

pub(super) const SCOPE: &str = "difiro.virt-wsl-disk-scope/1";

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    scope_version: u32,
    scope: Source,
    registrations: Source,
    disks: Source,
    rows: Vec<Association>,
    matches: usize,
}

#[derive(Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct Location {
    volume: String,
    folder_id: String,
    filename: String,
}

impl Location {
    fn parse(volume: &str, folder: &str, file: &str) -> Result<Self> {
        ensure(
            wsl::identifier(volume)
                && wsl::identifier(folder)
                && wsl::identifier(file)
                && file
                    .rsplit_once('.')
                    .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("vhdx")),
            "Invalid WSL disk location label",
        )?;
        Ok(Self {
            volume: volume.into(),
            folder_id: folder.into(),
            filename: file.into(),
        })
    }
}

#[derive(Debug, Serialize)]
struct Association {
    registration_line: usize,
    disk_line: usize,
    profile: String,
    registration: String,
    name: String,
    mode: String,
    #[serde(flatten)]
    location: Location,
    file_id: String,
    reason: &'static str,
}

fn volumes(scope: &Source) -> Result<(u32, BTreeSet<&str>)> {
    let mut lines = scope.tsv.lines();
    let version = number::<u32>(header(&mut lines, SCOPE)?)?;
    let mut selected = BTreeSet::new();
    ensure(
        version > 0
            && lines.all(|s| wsl::identifier(s) && selected.insert(s))
            && !selected.is_empty(),
        "Invalid WSL volume scope",
    )?;
    Ok((version, selected))
}

fn disk_index(disks: &Source) -> Result<BTreeMap<Location, (usize, &str)>> {
    let mut lines = disks.tsv.lines();
    ensure(
        header(&mut lines, "difiro.virt-wsl-disks/1")? == "synthetic",
        "A WSL disk sample is required",
    )?;
    let mut by_location = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for (i, line) in lines.enumerate() {
        let [v, f, n, id] = line.split('\t').collect::<Vec<_>>()[..] else {
            return Err(invalid());
        };
        let location = Location::parse(v, f, n)?;
        ensure(
            wsl::identifier(id) && ids.insert((v, id)),
            "Invalid or repeated disk identifier on the volume",
        )?;
        ensure(
            by_location.insert(location, (i + 2, id)).is_none(),
            "Ambiguous WSL disk location",
        )?;
    }
    ensure(!by_location.is_empty(), "Empty WSL disk sample")?;
    Ok(by_location)
}

pub(super) fn compare(registrations: Source, disks: Source, scope: Source) -> Result<Report> {
    let (scope_version, selected) = volumes(&scope)?;
    let mut index = disk_index(&disks)?;
    let mut lines = registrations.tsv.lines();
    ensure(
        header(&mut lines, "difiro.virt-wsl-locations/1")? == "synthetic",
        "A WSL location sample is required",
    )?;
    let mut keys = BTreeSet::new();
    let mut targets = BTreeSet::new();
    let mut rows = Vec::new();
    for (i, line) in lines.enumerate() {
        let [sid, guid, name, mode, v, f, n] = line.split('\t').collect::<Vec<_>>()[..] else {
            return Err(invalid());
        };
        profile::validate_sid(sid)?;
        ensure(
            profile::guid(guid) && keys.insert((sid, guid.to_ascii_lowercase())),
            "Invalid or repeated WSL registration in the profile",
        )?;
        ensure(
            wsl::identifier(name) && matches!(mode, "wsl1" | "wsl2" | "uncertain"),
            "Invalid WSL name or mode",
        )?;
        let location = Location::parse(v, f, n)?;
        ensure(
            targets.insert((v, f, n)),
            "Several registrations point to the same location",
        )?;
        // Never consume an excluded disk. Both excluded inputs retain their own line.
        let (disk_line, file_id, reason) = if !selected.contains(v) {
            (0, "-", "outside_scope")
        } else if let Some((line, id)) = index.remove(&location) {
            let reason = match mode {
                "wsl2" => "matching_lab_location",
                "wsl1" => "mode_conflict",
                _ => "uncertain_mode",
            };
            (line, id, reason)
        } else {
            (0, "-", "missing_disk")
        };
        rows.push(Association {
            registration_line: i + 2,
            disk_line,
            profile: sid.into(),
            registration: guid.into(),
            name: name.into(),
            mode: mode.into(),
            location,
            file_id: file_id.into(),
            reason,
        });
    }
    ensure(!rows.is_empty(), "Empty WSL location sample")?;
    for (location, (disk_line, id)) in index {
        let reason = if selected.contains(location.volume.as_str()) {
            "unlinked_disk"
        } else {
            "outside_scope"
        };
        rows.push(Association {
            registration_line: 0,
            disk_line,
            profile: "-".into(),
            registration: "-".into(),
            name: "-".into(),
            mode: "-".into(),
            location,
            file_id: id.into(),
            reason,
        });
    }
    let matches = rows
        .iter()
        .filter(|r| r.reason == "matching_lab_location")
        .count();
    Ok(Report {
        schema: "difiro.virt-wsl-disk-links/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        scope_version,
        scope,
        registrations,
        disks,
        rows,
        matches,
    })
}

impl Report {
    pub(super) fn summary(&self) -> String {
        let mut lines = vec![
            format!("WSL disks · synthetic samples · scope v{} · matching WSL 2 locations · {}", self.scope_version, self.matches),
            "Mode is as stated in the sample. A missing assignment applies to the list only. Disk start and content unconfirmed. Row 0 means no pair.".into()
        ];
        for (role, s) in [
            ("Locations", &self.registrations),
            ("Disks", &self.disks),
            ("Range", &self.scope),
        ] {
            lines.push(format!("{role} · {} · SHA-256 {}", s.path, s.sha256));
        }
        for r in &self.rows {
            let l = &r.location;
            lines.push(format!(
                "{} ↔ {} · {} · {} · {} · {} · {} · {} / {} / {} · ID {}",
                r.registration_line,
                r.disk_line,
                r.reason,
                r.profile,
                r.registration,
                r.name,
                r.mode,
                l.volume,
                l.folder_id,
                l.filename,
                r.file_id
            ));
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
    const RULES: &str = include_str!("../../rules/virt/disks.tsv");
    pub(in crate::virt) const A: &str = "difiro.virt-wsl-locations/1\tsynthetic\nS-1-5-21-1-2-3-1001\ta1111111-2222-3333-4444-555555555555\tLab\twsl2\tVolA\tFolder1\text4.vhdx\nS-1-5-21-1-2-3-1002\ta1111111-2222-3333-4444-555555555555\tLab\twsl2\tVolB\tFolder1\tcustom.vhdx\n";
    pub(in crate::virt) const B: &str = "difiro.virt-wsl-disks/1\tsynthetic\nVolB\tFolder1\tcustom.vhdx\tF1\nVolB\tFolder1\text4.vhdx\tF2\nVolA\tFolder1\text4.vhdx\tF1\n";
    pub(in crate::virt) fn batch_page(root: &str, version: &'static str) -> (String, String) {
        let input = |path: String, text: &str| Source {
            path,
            sha256: hash(text.as_bytes()),
            tsv: text.into(),
        };
        let mut a = String::from("difiro.virt-wsl-locations/1\tsynthetic\r\n");
        for (i, (sid, name, mode, volume, folder, file)) in [
            (1, "Lab", "wsl2", "VolA", 1, "ext4"),
            (2, "Lab", "wsl2", "VolB", 1, "custom"),
            (1, "Legacy", "wsl1", "VolA", 2, "ext4"),
            (2, "Missing", "wsl2", "VolA", 3, "other"),
            (1, "Conflict", "uncertain", "VolA", 4, "ext4"),
        ]
        .into_iter()
        .enumerate()
        {
            let guid = (i + 1).to_string().repeat(8);
            a.push_str(&format!("S-1-5-21-1-2-3-100{sid}\t{guid}-2222-3333-4444-555555555555\t{name}\t{mode}\t{volume}\tFolder{folder}\t{file}.vhdx\r\n"));
        }
        let b = concat!(
            "difiro.virt-wsl-disks/1\tsynthetic\r\n",
            "VolB\tFolder1\tcustom.vhdx\tF1\r\nVolA\tFolder9\text4.vhdx\tF9\r\n",
            "VolA\tFolder2\text4.vhdx\tF2\r\nVolA\tFolder1\text4.vhdx\tF1\r\n",
            "VolB\tFolder1\text4.vhdx\tF3\r\nVolA\tFolder4\text4.vhdx\tF4\r\n"
        );
        let mut report = compare(
            input(format!(r"{root}\virt03-locations.tsv"), &a),
            input(format!(r"{root}\virt03-disks.tsv"), b),
            input(r"D:\virt-disks.tsv".into(), RULES),
        )
        .unwrap();
        assert_eq!((report.rows.len(), report.matches), (7, 2));
        report.version = version;
        crate::report::derived_page(
            &report,
            "Virtualization and WSL",
            report.state,
            &report.summary(),
            version,
        )
        .unwrap()
    }
    fn run(a: &str, b: &str, s: &str) -> Result<Report> {
        let source = |text: &str| Source {
            tsv: text.into(),
            path: "lab".into(),
            sha256: hash(text.as_bytes()),
        };
        compare(source(a), source(b), source(s))
    }

    #[test]
    fn exact_locations_and_coverage() {
        let r = run(A, B, RULES).unwrap();
        assert_eq!((r.matches, r.rows.len()), (2, 3));
        assert_eq!(
            r.rows
                .iter()
                .map(|r| (r.registration_line, r.disk_line, r.file_id.as_str()))
                .collect::<Vec<_>>(),
            [(2, 4, "F1"), (3, 2, "F1"), (0, 3, "F2")]
        );
        assert_eq!(r.rows[2].reason, "unlinked_disk");
        for (old, new) in [
            ("VolA", "VolC"),
            ("Folder1", "Folder2"),
            ("ext4.vhdx", "EXT4.vhdx"),
        ] {
            // Include the third volume so this tests identity, not filtering.
            let r = run(A, &B.replace(old, new), &format!("{RULES}VolC\n")).unwrap();
            assert_eq!(r.rows[0].reason, "missing_disk");
            assert_eq!((r.rows[0].disk_line, r.rows[0].file_id.as_str()), (0, "-"));
            assert_eq!(
                r.rows
                    .iter()
                    .filter(|r| r.reason == "unlinked_disk")
                    .count(),
                if old == "Folder1" { 3 } else { 2 }
            );
        }
    }

    #[test]
    fn mode_and_scope_do_not_invent_links() {
        let r = run(
            &A.replacen("wsl2", "wsl1", 1).replace("wsl2", "uncertain"),
            B,
            RULES,
        )
        .unwrap();
        assert_eq!(r.matches, 0);
        assert_eq!(r.rows[0].reason, "mode_conflict");
        assert_eq!(r.rows[1].reason, "uncertain_mode");
        let s = "difiro.virt-wsl-disk-scope/1\t2\nVolA\n";
        let r = run(A, B, s).unwrap();
        assert_eq!((r.scope_version, r.matches, r.rows.len()), (2, 1, 4));
        assert_eq!(r.rows[1].disk_line, 0);
        assert!(r.rows[1..].iter().all(|r| r.reason == "outside_scope"));
        for bad in [
            format!("{s}VolA\n"),
            s.replace("\t2", "\t0"),
            s.replace("VolA", "../"),
            s.replace("VolA\n", ""),
        ] {
            assert!(run(A, B, &bad).is_err());
        }
    }

    #[test]
    fn reject_collisions_and_invalid_labels() {
        for bad in [
            A.replace("1002\ta", "1001\tA"),
            A.replace("VolB\tFolder1\tcustom", "VolA\tFolder1\text4"),
            A.replace("1002", "01"),
            A.replace("a111", "Z111"),
            A.replace("wsl2", "2"),
            A.replace("Lab\t", ""),
            A.replace("synthetic", "live"),
        ] {
            assert!(run(&bad, B, RULES).is_err());
        }
        for bad in [
            B.replace("F2", "F1"),
            B.replace("custom", "ext4"),
            B.replace("F1", ""),
            B.replace("synthetic", "live"),
        ] {
            assert!(run(A, &bad, RULES).is_err());
        }
        for bad in [
            "",
            "..\\x.vhdx",
            "\\\\host\\x.vhdx",
            "ext4.vhdx:x",
            "x.vhdx.tmp",
            "a\tb.vhdx",
            "<a>.vhdx",
        ] {
            assert!(run(&A.replace("custom.vhdx", bad), B, RULES).is_err());
            assert!(run(A, &B.replace("custom.vhdx", bad), RULES).is_err());
        }
        assert!(run(B, A, RULES).is_err());
    }

    #[test]
    fn disk_report_integrity() {
        let root = dir("virt-disks-page");
        let [a, b, s] = [("a", A), ("b", B), ("s", RULES)]
            .map(|(n, t)| write(&root, n, t.as_bytes()).display().to_string());
        let mut args = vec![
            "virt-inventory".into(),
            format!("{a}|{b}"),
            format!("{}|{}", hash(A.as_bytes()), hash(B.as_bytes())),
            s.clone(),
            hash(RULES.as_bytes()),
            "--html".into(),
            root.0.join("disks.html").display().to_string(),
        ];
        let r = virt_inventory(&args);
        assert_eq!(r.code, 6);
        let page = std::fs::read_to_string(&args[6]).unwrap();
        assert!(
            page.contains("2 ↔ 4 · matching_lab_location")
                && page.contains("difiro.virt-wsl-disk-links/1")
        );
        args[5] = "--check".into();
        args.push(r.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        for (path, original) in [(a, A), (b, B), (s, RULES)] {
            let changed = original.replace("VolA", "VolC");
            std::fs::write(&path, &changed).unwrap();
            assert_eq!(virt_inventory(&args).code, 4);
            let mut altered = args.clone();
            for i in [2, 4] {
                altered[i] =
                    altered[i].replace(&hash(original.as_bytes()), &hash(changed.as_bytes()));
            }
            assert!(virt_inventory(&altered).report_error.is_some());
            std::fs::write(path, original).unwrap();
        }
        let fake = page.replace("matching_lab_location", "missing_disk");
        std::fs::write(&args[6], &fake).unwrap();
        args[7] = hash(fake.as_bytes());
        assert!(virt_inventory(&args).report_error.is_some());
    }
}
