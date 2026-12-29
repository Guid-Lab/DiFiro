//! Project only the selected names and states from the local DISM list.
//! Never persist arbitrary command output or pass user strings to DISM.
use super::*;

pub(super) const HEADER: &str = "difiro.virt-features/1";
fn name(signal: &str) -> Result<&'static str> {
    match signal {
        "wsl" => Ok("Microsoft-Windows-Subsystem-Linux"),
        "hyper-v" => Ok("Microsoft-Hyper-V"),
        "shared-virtualization" => Ok("VirtualMachinePlatform"),
        "sandbox" => Ok("Containers-DisposableClientVM"),
        _ => Err(invalid()),
    }
}

fn state(raw: &str) -> Result<&'static str> {
    match raw {
        "Enabled" => Ok("enabled"),
        "Disabled" => Ok("disabled"),
        "Enable Pending" | "EnablePending" => Ok("enable_pending"),
        "Disable Pending" | "DisablePending" => Ok("disable_pending"),
        "Disabled with Payload Removed" => Ok("removed"),
        _ => Err(invalid()),
    }
}

#[derive(Debug, Serialize)]
pub(super) struct Observation {
    #[serde(flatten)]
    pub(super) origin: Origin,
    stage: String,
    code: u32,
    stdout_sha256: Option<String>,
    stderr_sha256: Option<String>,
}

impl Observation {
    pub(super) fn title(&self, account: &str) -> String {
        let privilege = if account == "elevated" {
            "elevated process"
        } else {
            "process not elevated"
        };
        let clock = if self.origin.started_filetime > self.origin.ended_filetime {
            " · clock moved back"
        } else {
            ""
        };
        format!(
            "Windows · {privilege} · DISM {} {}{clock}\nUTC from {} to {}\nState of the optional feature in the current system",
            self.stage, self.code, self.origin.started_utc, self.origin.ended_utc
        )
    }
}

pub(super) fn decode(
    text: &str,
    scope: &Source,
    rows: &mut [Row],
) -> Result<(String, Observation)> {
    let mut lines = text.lines();
    let (account, origin) = provenance(&mut lines, HEADER, scope, 318)?;
    let fields = lines
        .next()
        .ok_or_else(invalid)?
        .split('\t')
        .collect::<Vec<_>>();
    let ["dism", stage, value, out, err] = fields[..] else {
        return Err(invalid());
    };
    let code = number::<u32>(value)?;
    let (stdout_sha256, stderr_sha256) = match stage {
        "start" if code != 0 && out == "-" && err == "-" => (None, None),
        "exit" | "parse" if crate::digest(out) && crate::digest(err) => {
            (Some(out.into()), Some(err.into()))
        }
        _ => return Err(invalid()),
    };
    let failed = match (stage, code) {
        ("exit", 0) if err == hash(b"") && out != hash(b"") => None,
        ("exit", 0) => return Err(invalid()),
        ("parse", 0) => Some("partial"),
        ("parse", _) => return Err(invalid()),
        (_, 5 | 740 | 0x80070005 | 0x800702e4) => Some("denied"),
        ("start", 2 | 3) => Some("unavailable"),
        _ => Some("error"),
    };
    for (i, row) in rows.iter_mut().filter(|r| r.kind == "feature").enumerate() {
        let fields = lines
            .next()
            .ok_or_else(invalid)?
            .split('\t')
            .collect::<Vec<_>>();
        let ["feature", signal, actual, raw] = fields[..] else {
            return Err(invalid());
        };
        ensure(
            row.signal == signal && actual == name(signal)?,
            "Windows feature does not match",
        )?;
        row.state = match (failed, raw) {
            (Some(reason), "-") => reason,
            (Some(_), _) => return Err(invalid()),
            (None, "not_listed") => "not_listed",
            (None, raw) => state(raw)?,
        }
        .into();
        row.source_line = Some(i + 4);
    }
    ensure(lines.next().is_none(), "Excess DISM data")?;
    Ok((
        account,
        Observation {
            origin,
            stage: stage.into(),
            code,
            stdout_sha256,
            stderr_sha256,
        },
    ))
}

#[cfg(any(windows, test))]
fn parse_list(bytes: &[u8]) -> Result<BTreeMap<String, &str>> {
    ensure(
        bytes.len() <= 4 * 1024 * 1024 && bytes.is_ascii() && !bytes.contains(&0),
        "Unsupported DISM list",
    )?;
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .peekable();
    while let Some(&line) = lines.peek() {
        if line.starts_with("Feature Name") {
            break;
        }
        ensure(
            !line.starts_with("State")
                && !line.contains("successfully")
                && (!line.contains(':')
                    || ["Version", "Image Version", "Features listing for package"]
                        .iter()
                        .any(|key| line.split_once(':').is_some_and(|(k, _)| k.trim() == *key))),
            "Incomplete DISM header",
        )?;
        lines.next();
    }
    let mut entries = BTreeMap::new();
    while let Some(line) = lines.next() {
        if line == "The operation completed successfully."
            && !entries.is_empty()
            && lines.next().is_none()
        {
            return Ok(entries);
        }
        let (key, feature) = line.split_once(':').ok_or_else(invalid)?;
        let feature = feature.trim();
        ensure(
            key.trim() == "Feature Name"
                && !feature.is_empty()
                && !entries.contains_key(&feature.to_ascii_lowercase()),
            "Invalid name in the DISM list",
        )?;
        let (key, value) = lines
            .next()
            .and_then(|s| s.split_once(':'))
            .ok_or_else(invalid)?;
        ensure(key.trim() == "State", "Invalid state in the DISM list")?;
        state(value.trim())?;
        entries.insert(feature.to_ascii_lowercase(), value.trim());
    }
    Err(invalid())
}

#[cfg(any(windows, test))]
fn record(rows: &[Row], output: std::result::Result<(u32, &[u8], &[u8]), u32>) -> Result<String> {
    let mut list = None;
    let mut body = match output {
        Err(code) => format!("dism\tstart\t{code}\t-\t-\n"),
        Ok((code, out, err)) => {
            if code == 0 && err.is_empty() {
                list = parse_list(out).ok();
            }
            let stage = if code == 0 && list.is_none() {
                "parse"
            } else {
                "exit"
            };
            format!("dism\t{stage}\t{code}\t{}\t{}\n", hash(out), hash(err))
        }
    };
    for row in rows.iter().filter(|r| r.kind == "feature") {
        let signal = &row.signal;
        let feature = name(signal)?;
        let raw = match &list {
            Some(m) => m
                .get(&feature.to_ascii_lowercase())
                .copied()
                .unwrap_or("not_listed"),
            None => "-",
        };
        body.push_str(&format!("feature\t{signal}\t{feature}\t{raw}\n"));
    }
    Ok(body)
}

#[cfg(windows)]
pub(crate) fn collect(path: &str, scope: &str, pin: &str) -> Result<Inventory> {
    use std::{os::windows::process::CommandExt, process::Command};
    let scope = Stage::Scope.check(Source::read(scope, pin))?;
    let (_, rows) = parse_scope(&scope)?;
    capture(path, scope, HEADER, || {
        let exe = difiro_disk_space::system_dism()?;
        let output = Command::new(&exe)
            .current_dir(exe.parent().ok_or_else(invalid)?)
            .args(["/English", "/Online", "/Get-Features", "/Format:List"])
            .creation_flags(0x08000000) // CREATE_NO_WINDOW
            .output();
        match output {
            Ok(o) => record(
                &rows,
                Ok((
                    o.status.code().ok_or_else(invalid)? as u32,
                    &o.stdout,
                    &o.stderr,
                )),
            ),
            Err(e) => record(&rows, Err(e.raw_os_error().ok_or(e)? as u32)),
        }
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
    const LIST: &str = "Features listing for package : Lab\r\n\r\nFeature Name : VirtualMachinePlatform\r\nState : Enable Pending\r\n\r\nFeature Name : Microsoft-Hyper-V\r\nState : Disabled\r\nFeature Name : LAB_ONLY\r\nState : Enabled\r\nFeature Name : Microsoft-Windows-Subsystem-Linux\r\nState : Enabled\r\nThe operation completed successfully.\r\n";

    fn source(tsv: &str) -> Source {
        Source {
            path: "test.tsv".into(),
            tsv: tsv.into(),
            sha256: hash(tsv.as_bytes()),
        }
    }

    fn sample(scope: &str, output: std::result::Result<(u32, &[u8], &[u8]), u32>) -> String {
        let rules = source(scope);
        let body = record(&parse_scope(&rules).unwrap().1, output).unwrap();
        format!(
            "{HEADER}\televated\n{VERSION}\t{}\t{}\t22\t11\n{body}",
            hash(b"tool"),
            rules.sha256
        )
    }

    #[test]
    fn selected_states_and_provenance() {
        let text = sample(SCOPE, Ok((0, LIST.as_bytes(), b"")));
        assert!(!text.contains("LAB_ONLY"));
        let r = project(source(&text), source(SCOPE)).unwrap();
        assert_eq!(r.gaps, 10);
        assert!(r.summary().contains("clock moved back"));
        assert_eq!(
            r.feature_observation.unwrap().stdout_sha256,
            Some(hash(LIST.as_bytes()))
        );
        for (i, key) in ["enabled", "disabled", "enable_pending", "not_listed"]
            .iter()
            .enumerate()
        {
            assert_eq!(r.rows[i].state, *key);
            assert_eq!(r.rows[i].source_line, Some(4 + i));
        }
        let narrow = SCOPE
            .replace("feature\twsl\n", "")
            .replace("feature\tsandbox\n", "");
        let other = LIST
            .replace("Enable Pending", "DisablePending")
            .replace("Disabled", "Disabled with Payload Removed");
        let text = sample(&narrow, Ok((0, other.as_bytes(), b"")));
        assert!(!text.contains("Subsystem-Linux"));
        let r = project(source(&text), source(&narrow)).unwrap();
        assert_eq!(r.rows[0].state, "removed");
        assert_eq!(r.rows[1].state, "disable_pending");
        assert_eq!(r.gaps, 10);
    }

    #[test]
    fn reject_feature_forgery() {
        let text = sample(SCOPE, Ok((0, LIST.as_bytes(), b"")));
        for bad in [
            text.replace(VERSION, "0.1.0-lab.317"),
            text.replace("Microsoft-Hyper-V", "Microsoft-Hyper-V-All"),
            text.replace("exit\t0", "exit\t740"),
            text.replace("exit\t0", "parse\t0"),
            text.replace(&hash(b""), &hash(b"unexpected")),
            text.replace("Enabled", "broken"),
            text.replace("feature\twsl", "feature\thyper-v"),
            text.lines().take(6).collect::<Vec<_>>().join("\n"),
            format!("{text}feature\twsl\n"),
        ] {
            assert!(project(source(&bad), source(SCOPE)).is_err());
        }
        assert!(project(source(&text), source(&SCOPE.replace("/1\t1", "/1\t2"))).is_err());
    }

    #[test]
    fn dism_failures_never_imply_absence() {
        for (result, expected) in [
            (Err(2), "unavailable"),
            (Err(5), "denied"),
            (Err(87), "error"),
            (Ok((740, LIST.as_bytes(), b"LAB_ONLY".as_slice())), "denied"),
            (Ok((87, b"", b"")), "error"),
            (Ok((0, b"", b"")), "partial"),
            (Ok((0, LIST.as_bytes(), b"warning")), "partial"),
        ] {
            let text = sample(SCOPE, result);
            assert!(!text.contains("LAB_ONLY"));
            let r = project(source(&text), source(SCOPE)).unwrap();
            assert_eq!(r.gaps, 14);
            assert!(r.rows[..4].iter().all(|row| row.state == expected));
        }
        for bad in [
            LIST.replace("Enabled", "Unknown"),
            LIST.replace("LAB_ONLY", "microsoft-hyper-v"),
            LIST.replace("State : Enabled", ""),
            LIST.replace("The operation completed successfully.", ""),
            LIST.replace("Feature Name", "Name"),
            format!("{LIST}extra"),
            format!("{LIST}\0"),
        ] {
            assert!(parse_list(bad.as_bytes()).is_err());
        }
    }
}
