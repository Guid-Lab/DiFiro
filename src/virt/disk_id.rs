//! VIRT-03. A supplied filename is a label, never a path for offline replay.
use super::*;

pub(super) const SCOPE: &str = "difiro.virt-disk-id-scope/1";
const HEADER: &str = "difiro.virt-disk-id/1";

#[derive(Debug, Serialize)]
pub struct Report {
    schema: &'static str,
    version: &'static str,
    state: &'static str,
    vm_execution: &'static str,
    station_link: &'static str,
    scope_version: u32,
    scope: Source,
    observations: Vec<Observation>,
    comparison: Option<Comparison>,
}
#[derive(Debug, Serialize)]
struct Observation {
    inventory: Source,
    account: String,
    origin: Origin,
    folder: String,
    filename: String,
    file: String,
}
#[derive(Debug, Serialize)]
struct Comparison {
    volume_equal: bool,
    folder_equal: bool,
    filename_equal: bool,
    file_equal: bool,
}

fn policy(scope: &Source) -> Result<(u32, &str)> {
    let mut lines = scope.tsv.lines();
    let version = number::<u32>(header(&mut lines, SCOPE)?)?;
    let mode = lines.next().ok_or_else(invalid)?;
    ensure(
        version > 0 && matches!(mode, "vhdx" | "ext4.vhdx") && lines.next().is_none(),
        "Unknown VHDX measurement scope",
    )?;
    Ok((version, mode))
}
fn name(value: &str, mode: &str) -> Result<()> {
    storage::windows_component(value)?;
    ensure(
        !value.contains(['\\', '/'])
            && value
                .rsplit_once('.')
                .is_some_and(|(stem, ext)| !stem.is_empty() && ext.eq_ignore_ascii_case("vhdx"))
            && (mode == "vhdx" || value.eq_ignore_ascii_case(mode)),
        "Name outside the VHDX scope",
    )
}
pub(super) fn volume(id: &str) -> Result<&str> {
    let (vol, index) = id
        .strip_prefix("win-ext:")
        .and_then(|s| s.split_once(':'))
        .ok_or_else(invalid)?;
    for (field, n) in [(vol, 16), (index, 32)] {
        ensure(
            field.len() == n
                && field
                    .bytes()
                    .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
                && field.bytes().any(|c| c != b'0'),
            "Invalid FileIdInfo identifier",
        )?;
    }
    Ok(vol)
}
fn decode(inventory: Source, scope: &Source, mode: &str) -> Result<Observation> {
    let mut lines = inventory.tsv.lines();
    let (account, origin) = provenance(&mut lines, HEADER, scope, 336)?;
    ensure(
        origin.ended_filetime >= origin.started_filetime,
        "Measurement time went backward",
    )?;
    let [folder, filename, file] = lines
        .next()
        .ok_or_else(invalid)?
        .split('\t')
        .collect::<Vec<_>>()[..]
    else {
        return Err(invalid());
    };
    name(filename, mode)?;
    ensure(
        lines.next().is_none() && folder != file && volume(folder)? == volume(file)?,
        "Conflicting folder and file identifiers",
    )?;
    Ok(Observation {
        folder: folder.into(),
        filename: filename.into(),
        file: file.into(),
        inventory,
        account,
        origin,
    })
}
pub(super) fn compare(inputs: Vec<Source>, scope: Source) -> Result<Report> {
    let (scope_version, mode) = policy(&scope)?;
    let observations = inputs
        .into_iter()
        .map(|s| decode(s, &scope, mode))
        .collect::<Result<Vec<_>>>()?;
    let comparison = match observations.as_slice() {
        [_] => None,
        [a, b] => {
            ensure(
                a.inventory.sha256 != b.inventory.sha256,
                "Repeated disk measurement",
            )?;
            Some(Comparison {
                volume_equal: volume(&a.file)? == volume(&b.file)?,
                folder_equal: a.folder == b.folder,
                filename_equal: a.filename == b.filename,
                file_equal: a.file == b.file,
            })
        }
        _ => return Err(invalid()),
    };
    Ok(Report {
        schema: "difiro.virt-disk-id-report/1",
        version: VERSION,
        state: "incomplete",
        vm_execution: "not_established",
        station_link: "not_established",
        scope_version,
        scope,
        observations,
        comparison,
    })
}
impl Report {
    pub(super) fn summary(&self) -> String {
        let mut lines = vec![format!(
            "VHDX · scope v{} · attributes only. Computer, format and link to WSL unconfirmed.",
            self.scope_version
        )];
        for r in &self.observations {
            lines.push(format!(
                "{} · folder {} · file {}\nInventory SHA-256 · {}",
                r.filename, r.folder, r.file, r.inventory.sha256
            ));
        }
        if let Some(c) = &self.comparison {
            let value = |v| if v { "yes" } else { "no" };
            lines.push(format!(
                "Match · volume {} · folder ID {} · name {} · file ID {}",
                value(c.volume_equal),
                value(c.folder_equal),
                value(c.filename_equal),
                value(c.file_equal)
            ));
        }
        lines.join("\n")
    }
}

#[cfg(windows)]
pub(crate) fn collect(disk: &str, path: &str, rules: &str, pin: &str) -> Result<Report> {
    let scope = Stage::Scope.check(Source::read(rules, pin))?;
    let (_, mode) = policy(&scope)?;
    let filename = disk.rsplit(['\\', '/']).next().ok_or_else(invalid)?;
    name(filename, mode)?;
    let (inventory, tool) = observe(path, &scope, HEADER, LIMIT, || {
        let (folder, file) = storage::attribute_ids(Path::new(disk))?;
        Ok(format!("{folder}\t{filename}\t{file}\n"))
    })?;
    let report = compare(vec![inventory], scope)?;
    write_observation(&report.observations[0].inventory, &tool)?;
    Ok(report)
}
#[cfg(not(windows))]
pub(crate) fn collect(_: &str, _: &str, _: &str, _: &str) -> Result<Report> {
    Err(Error::Invalid("Measurement requires Windows".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        evtx::sample::{dir, write},
        interface::virt_inventory,
    };
    const RULES: &str = include_str!("../../rules/virt/disk-id.tsv");
    fn source(text: &str) -> Source {
        Source {
            path: "sample.tsv".into(),
            tsv: text.into(),
            sha256: hash(text.as_bytes()),
        }
    }
    fn sample(v: u64, f: u128, n: &str, id: u128) -> String {
        format!(
            "{HEADER}\tnot_elevated\n{VERSION}\t{}\t{}\t134000000000000000\t134000000000000010\nwin-ext:{v:016x}:{f:032x}\t{n}\twin-ext:{v:016x}:{id:032x}\n",
            "1".repeat(64),
            source(RULES).sha256
        )
    }
    #[test]
    fn separate_volume_folder_name_and_id() {
        let a = sample(1, 2, "ext4.vhdx", 3);
        for (b, expected) in [
            (sample(1, 2, "previous.vhdx", 3), [true, true, false, true]),
            (sample(1, 2, "ext4.vhdx", 4), [true, true, true, false]),
            (sample(1, 5, "ext4.vhdx", 6), [true, false, true, false]),
            (sample(2, 2, "ext4.vhdx", 3), [false, false, true, false]),
        ] {
            let r = compare(vec![source(&a), source(&b)], source(RULES)).unwrap();
            let c = r.comparison.unwrap();
            assert_eq!(
                [
                    c.volume_equal,
                    c.folder_equal,
                    c.filename_equal,
                    c.file_equal
                ],
                expected
            );
        }
        assert!(compare(vec![source(&a), source(&a)], source(RULES)).is_err());
    }
    #[test]
    fn reject_invalid_observations() {
        let a = sample(1, 2, "ext4.vhdx", 3);
        for bad in [
            sample(0, 2, "ext4.vhdx", 3),
            sample(1, 0, "ext4.vhdx", 3),
            sample(1, 2, "ext4.vhdx", 0),
            sample(1, 2, "ext4.vhdx", 2),
            a.replace("win-ext", "win-cdfs"),
            a.replacen("0001:", "0002:", 1),
            a.replace("0003\n", "003\n"),
            a.replace("0003\n", "000Z\n"),
            a.replace(VERSION, "0.1.0-lab.335"),
            a.replace("134000000000000010", "133000000000000010"),
            format!("{a}extra\n"),
            a.replace(&source(RULES).sha256, &"a".repeat(64)),
        ] {
            assert!(compare(vec![source(&bad)], source(RULES)).is_err(), "{bad}");
        }
        for bad in [
            r"..\ext4.vhdx",
            "a/b.vhdx",
            "NUL.vhdx",
            "x:y.vhdx",
            ".vhdx",
            "ext4.vhdx.exe",
            "x\tq.vhdx",
        ] {
            assert!(compare(vec![source(&sample(1, 2, bad, 3))], source(RULES)).is_err());
        }
    }
    #[test]
    fn restrict_disk_scope() {
        let s = source(&format!("{SCOPE}\t2\next4.vhdx\n"));
        for (n, pass) in [("Ext4.VHDX", true), ("other.vhdx", false)] {
            let text = sample(1, 2, n, 3).replace(&source(RULES).sha256, &s.sha256);
            assert_eq!(compare(vec![source(&text)], s.clone()).is_ok(), pass);
        }
        for bad in [
            RULES.replace("\t1", "\t0"),
            format!("{RULES}vhdx\n"),
            RULES.replace("vhdx", "all"),
        ] {
            assert!(policy(&source(&bad)).is_err());
        }
    }
    #[test]
    fn disk_identity_integrity() {
        let root = dir("disk-identity");
        let a = sample(1, 2, "ext4.vhdx", 3);
        let b = sample(1, 2, "ext4.vhdx", 4);
        let [first, second, scope] = [
            ("a.tsv", a.as_str()),
            ("b.tsv", b.as_str()),
            ("scope.tsv", RULES),
        ]
        .map(|(n, t)| write(&root, n, t.as_bytes()).display().to_string());
        let mut args = vec![
            "virt-inventory".into(),
            format!("{first}|{second}"),
            format!("{}|{}", source(&a).sha256, source(&b).sha256),
            scope,
            source(RULES).sha256,
            "--html".into(),
            root.0.join("report.html").display().to_string(),
        ];
        let r = virt_inventory(&args);
        assert_eq!(r.code, 6);
        let page = std::fs::read_to_string(&args[6]).unwrap();
        assert!(page.contains("file ID no") && page.contains("difiro.virt-disk-id-report/1"));
        args[5] = "--check".into();
        args.push(r.report_sha256.unwrap());
        assert_eq!(virt_inventory(&args).code, 6);
        let fake = page.replace("file ID no", "file ID yes");
        std::fs::write(&args[6], &fake).unwrap();
        let mut altered = args.clone();
        altered[7] = hash(fake.as_bytes());
        assert_eq!(virt_inventory(&altered).code, 4);
        std::fs::write(&args[6], page).unwrap();
        let c = sample(1, 2, "moved.vhdx", 3);
        std::fs::write(second, &c).unwrap();
        assert_eq!(virt_inventory(&args).code, 4);
        args[2] = args[2].replace(&source(&b).sha256, &source(&c).sha256);
        assert!(virt_inventory(&args).report_error.is_some());
    }
}
