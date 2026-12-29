#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

#[cfg(any(windows, test))]
mod derivative;
#[cfg(windows)]
mod dialog;
#[cfg(any(windows, test))]
mod window;

// Without arguments the start screen asks for Collect or View. `collect`
// opens the collection form at once, `view` the read-only View.
#[cfg(windows)]
fn main() -> std::process::ExitCode {
    dialog::dispatch(
        std::env::args_os()
            .skip(1)
            .map(|a| a.into_string().ok())
            .collect(),
    )
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("The DiFiro window requires Windows.");
    std::process::ExitCode::from(64)
}

#[cfg(any(windows, test))]
fn command(name: &str, [base, plan, target, limit]: [String; 4]) -> Vec<String> {
    let mut args = vec![name.to_owned(), base, plan, target];
    if !limit.is_empty() {
        args.extend(["--limit-bytes".into(), limit]);
    }
    args
}

#[cfg(any(windows, test))]
fn evaluate(fields: [String; 4], module: Option<&str>) -> (String, String, Option<String>) {
    use std::fmt::Write;
    let mut args = command("preflight", fields);
    if let Some(id) = module {
        args.extend(["--only-module".into(), id.into()]);
    }
    let reply = difiro::interface::preflight(&args);
    let mut reference = None;
    let summary = match reply.code {
        0 => "The estimate fits within the budget",
        8 => "Not enough space or limit too low",
        9 => "Cannot determine free space",
        3 => "File or folder access failed",
        _ => "Input data rejected",
    };
    let title = format!("{summary}   ·   {}   ·   code {}", reply.status, reply.code);
    let mut body = summary_lines(&reply.error.unwrap_or_default());
    if let Some(p) = reply.result {
        if body.is_empty() {
            body = p.detail();
        }
        if let Some(c) = &p.collection {
            write!(body, "\r\n{}", c.summary().replace('\n', "\r\n")).unwrap();
        }
        let (data, metadata, margin) = p.breakdown();
        write!(body, "\r\nData {data} B   ·   Metadata {metadata} B   ·   Reserve {margin} B\r\n\r\nPlan SHA-256\r\n{}\r\n\r\nItems in the plan  {}", p.plan_sha256, p.items.len()).unwrap();
        for line in p.profile_costs() {
            write!(body, "\r\n{line}").unwrap();
        }
        if reply.code == 0 {
            reference = Some(p.plan_sha256);
        }
        if p.items
            .iter()
            .any(|item| item.profile == difiro::clock::LIVE)
        {
            body.push_str("\r\nAfter start, the local Windows clock is read twice.");
        }
        if p.items
            .iter()
            .any(|item| item.profile == difiro::timezone::LIVE)
        {
            body.push_str("\r\nAfter start, the Windows time zone and two clock values are read.");
        }
        if p.items
            .iter()
            .any(|item| item.profile == difiro::system_info::LIVE)
        {
            body.push_str("\r\nAfter start, the Windows architecture, the number of processors in the group and two clock values are read.");
        }
        if p.items
            .iter()
            .any(|item| item.profile == difiro::os_version::LIVE)
        {
            body.push_str("\r\nAfter start, the Windows version (RtlGetVersion) and two clock values are read.");
        }
        if p.items
            .iter()
            .any(|item| item.profile == difiro::tcp4_list::LIVE)
        {
            body.push_str("\r\nIsolated lab only. Read of the local TCP IPv4 table with PIDs and the Windows clock.");
        }
        if p.items
            .iter()
            .any(|item| item.profile == difiro::udp6_list::LIVE)
        {
            body.push_str("\r\nIsolated lab only. Read of the local UDP IPv6 table with PIDs and the Windows clock.");
        }
        if p.items
            .iter()
            .any(|item| item.profile == difiro::udp4_list::LIVE)
        {
            body.push_str("\r\nIsolated lab only. Read of the local UDP IPv4 table with PIDs and the Windows clock.");
        }
        if p.items
            .iter()
            .any(|item| item.profile == difiro::tcp6_list::LIVE)
        {
            body.push_str("\r\nIsolated lab only. Read of the local TCP IPv6 table with PIDs and the Windows clock.");
        }
        for (i, item) in p.items.iter().enumerate() {
            write!(
                body,
                "\r\n{:02}.  {}   ·   {} B   ·   {}\r\nPlanned impact · {}",
                i + 1,
                item.source_name,
                item.size,
                item.profile,
                item.impact.detail()
            )
            .unwrap();
        }
    }
    (title, body, reference)
}

#[cfg(windows)]
fn collect(
    fields: [String; 4],
    reference: String,
    requested: &mut dyn FnMut() -> bool,
) -> (u8, String, String) {
    let mut args = command("collect", fields);
    args.extend(["--plan-sha256".into(), reference.clone()]);
    let reply = difiro::interface::window_session(&args, requested);
    let summary = match reply.code {
        2 if reply.result.is_some() => "Session saved, unconfirmed",
        5 => "Session incomplete",
        7 => "Session stopped",
        8 => "Not enough space or limit too low",
        9 => "Cannot determine free space",
        _ => "Session write not confirmed",
    };
    let title = format!("{summary}   ·   {}   ·   code {}", reply.status, reply.code);
    let body = match reply.result {
        Some(r) => format!(
            "{}Keep the index SHA-256 outside the session and check the result offline.\r\n{}\r\n\r\nPlan SHA-256 from the preview\r\n{reference}",
            counts(&r),
            r.manifest_sha256
        ),
        None => reply.error.unwrap_or_else(|| "No result".into()),
    };
    (reply.code, title, body)
}

#[cfg(any(windows, test))]
fn summary_lines(summary: &str) -> String {
    // A multiline Win32 EDIT needs CRLF for each logical record.
    summary.replace("\r\n", "\n").replace('\n', "\r\n")
}

#[cfg(any(windows, test))]
fn counts(r: &difiro::batch::Session) -> String {
    let fragment = r
        .interrupted_prefix()
        .map_or_else(String::new, |(size, total, sha)| {
            format!("Fragment  {size} of {total} B   ·   SHA-256\r\n{sha}\r\n")
        });
    let mut text = r
        .rights_warning()
        .map_or_else(String::new, |warning| format!("WARNING. {warning}\r\n"));
    text += &format!(
        "Compared with reference  {}   ·   Bytes only  {}   ·   Errors  {}\r\nInterrupted  {}   ·   Not started  {}\r\n{fragment}",
        r.matched, r.bytes_only, r.failed, r.interrupted, r.skipped
    );
    if let Some(scope) = &r.collection {
        text += &summary_lines(&scope.summary());
        text += "\r\n";
    }
    if let Some(line) = r.originals_summary() {
        text += &line;
        text += "\r\n";
    }
    for line in r.planned_impacts() {
        text += &format!("Planned impact · {line}\r\n");
    }
    for short in &r.short_observations {
        use std::fmt::Write;
        write!(
            text,
            "{}  {} SHA-256\r\n{}\r\n",
            short.item_id,
            short.summary(),
            short.sha256
        )
        .unwrap();
    }
    for (folder, summary) in r
        .clock_summaries()
        .chain(r.timezone_summaries())
        .chain(r.system_summaries())
        .chain(r.version_summaries())
        .chain(r.process_summaries())
        .chain(r.comparison_summaries())
    {
        use std::fmt::Write;
        write!(text, "{folder}  {}\r\n", summary_lines(&summary)).unwrap();
    }
    text
}

#[cfg(any(windows, test))]
fn chain_result(args: &[String]) -> (u8, String, String) {
    let reply = difiro::interface::chain(args);
    let Some(history) = reply.result else {
        return (
            reply.code,
            "Handover operation not confirmed".into(),
            reply.error.unwrap_or_default(),
        );
    };
    let mut body = summary_lines(&history.summary());
    let title =
        if let (Some(html), Some(receipt)) = (reply.report_sha256, reply.report_manifest_sha256) {
            body.push_str(&format!(
                "\r\nHTML SHA-256 {html}\r\nReport record SHA-256 {receipt}"
            ));
            if let Some(note) = reply.report_note {
                body.push_str(&format!("\r\n{note}"));
            }
            if args.len() >= 8 && args[args.len() - 3] == "--check" {
                "Report and report record match the history"
            } else {
                "Handover report saved"
            }
        } else if reply.status == "handover_retry" {
            "Repeated without a new entry"
        } else if args[0] == "chain-respond" {
            "Response saved"
        } else if args[0] == "chain-issue" {
            "Handover declaration saved"
        } else {
            "Inventory matches the handover entry"
        };
    (
        reply.code,
        format!("{title} · {} · code {}", history.description(), reply.code),
        body,
    )
}

#[cfg(any(windows, test))]
fn review(
    [dir, anchor]: [String; 2],
    output: Option<String>,
    filter: String,
) -> (u8, String, String) {
    use std::fmt::Write;
    // The read-only action never reads the output field. An empty field for
    // an explicit export must still reach the core as a fourth argument.
    if anchor.starts_with("case:") || anchor.starts_with("html:") {
        return derivative::review(dir, &anchor, output, filter);
    }
    if let Some(value) = anchor.strip_prefix("chain:") {
        let fields = value.split(':').collect::<Vec<_>>();
        let mut args = match fields.as_slice() {
            [index, record, op @ ("reply" | "retry")] => {
                let Some(path) = output else {
                    return (
                        64,
                        "Response not saved".into(),
                        "Select Save file. In the save field, give the existing handover entry."
                            .into(),
                    );
                };
                let cmd = if *op == "reply" {
                    "chain-respond"
                } else {
                    "chain-retry"
                };
                return chain_result(&[
                    cmd.into(),
                    dir,
                    (*index).into(),
                    path,
                    (*record).into(),
                    filter,
                ]);
            }
            [index, record, rest @ ..] => {
                let mut paths = filter.split('|');
                let entry = paths.next().unwrap_or_default();
                let mut args = vec![
                    "chain-audit".into(),
                    dir,
                    (*index).into(),
                    entry.into(),
                    (*record).into(),
                ];
                let mut tail = rest;
                if let [response, more @ ..] = tail
                    && !matches!(*response, "roles" | "time" | "check")
                {
                    args.extend(["--response".into(), (*response).into()]);
                    tail = more;
                }
                for option in ["roles", "time", "check"] {
                    if let [key, sha, more @ ..] = tail
                        && *key == option
                    {
                        if option == "check" && output.is_some() {
                            return (
                                64,
                                "Report not saved".into(),
                                "Checking an existing report requires the Check offline button."
                                    .into(),
                            );
                        }
                        let Some(file) = paths.next().filter(|s| !s.is_empty()) else {
                            return (64, "Reference file missing".into(),
                                    "In the filter, give ENTRY.chain.json and further paths separated by |.".into());
                        };
                        args.extend([format!("--{option}"), file.into(), (*sha).into()]);
                        tail = more;
                    }
                }
                if !tail.is_empty() || paths.next().is_some() {
                    return (
                        64,
                        "Invalid handover checksums or paths".into(),
                        String::new(),
                    );
                }
                args
            }
            [index] => {
                let Some(path) = output else {
                    return (
                        64,
                        "Declaration not saved".into(),
                        "The check requires chain:SHA_INDEX:SHA_ENTRY and the entry path in the filter."
                            .into(),
                    );
                };
                return chain_result(&["chain-issue".into(), dir, (*index).into(), filter, path]);
            }
            _ => {
                return (64, "Invalid handover checksum field".into(), String::new());
            }
        };
        if let Some(path) = output {
            args.extend(["--html".into(), path]);
        }
        return chain_result(&args);
    }
    if let Some(plan) = anchor.strip_prefix("plan:") {
        if !filter.is_empty() {
            return (
                64,
                "Clear the filter".into(),
                "The state read covers the whole plan.".into(),
            );
        }
        let mut args = vec!["recover".into(), dir, plan.to_owned()];
        if let Some(path) = output {
            args.extend(["--html".into(), path]);
        }
        let reply = difiro::interface::recover(&args);
        let Some(snapshot) = reply.result else {
            return (
                reply.code,
                "State or report write not confirmed".into(),
                reply.error.unwrap_or_default(),
            );
        };
        let mut body = summary_lines(&snapshot.summary());
        if let (Some(html), Some(receipt)) = (reply.report_sha256, reply.report_manifest_sha256) {
            write!(
                body,
                "\r\nHTML SHA-256\r\n{html}\r\nReport record SHA-256\r\n{receipt}"
            )
            .unwrap();
            if let Some(note) = reply.report_note {
                write!(body, "\r\n{note}").unwrap();
            }
        }
        return (
            reply.code,
            "Session incomplete · state read · code 5".into(),
            body,
        );
    }
    let writing = output.is_some();
    let registering = output.as_ref().is_some_and(|s| s.ends_with(".ref.json"));
    if registering && !filter.is_empty() {
        return (
            64,
            "Entry not saved".into(),
            "Clear the filter. The entry covers the whole session.".into(),
        );
    }
    let command = if registering { "register" } else { "review" };
    let mut args = vec![command.into(), dir, anchor];
    args.extend(output);
    if !filter.is_empty() {
        args.extend(["--filter".into(), filter]);
    }
    let reply = difiro::interface::session(&args);
    let code = reply
        .result
        .as_ref()
        .map_or(reply.code, difiro::interface::session_code);
    let summary = match code {
        0 => "Matches reference within the scope of the plan",
        2 => "Reference checksum missing",
        3 => "Session read failed",
        5 => "Session incomplete",
        6 => "Limited content check",
        7 => "Session stopped",
        _ => "Session consistency not confirmed",
    };
    let headline = match (writing, &reply.result, &reply.report_error) {
        (false, _, _) => summary,
        (true, None, _) if registering => "Entry write not confirmed",
        (true, Some(_), _) if registering => "Registry entry saved",
        (true, None, _) => "Report not created",
        (true, Some(_), Some(_)) => "Report write failed",
        _ => "HTML and report record saved",
    };
    let title = format!(
        "{headline}   ·   {}   ·   code {}",
        reply.status, reply.code
    );
    let body = match reply.result {
        Some(r) => {
            let mut detail = format!(
                "{}Index SHA-256 matches the given checksum\r\n{}\r\nThe origin of the checksum needs separate confirmation.",
                counts(&r),
                r.manifest_sha256
            );
            if let Some(sha) = &r.reference_sha256 {
                detail = format!(
                    "{summary}\r\nRegistry entry SHA-256\r\n{sha}\r\nKeep the checksum independently of the entry and the session.\r\nIndex SHA-256\r\n{}\r\n{}",
                    r.manifest_sha256,
                    counts(&r)
                );
            }
            if writing && !registering {
                let report = match (
                    reply.report_error,
                    reply.report_sha256,
                    reply.report_manifest_sha256,
                ) {
                    (None, Some(html), Some(receipt)) => format!(
                        "HTML SHA-256\r\n{html}\r\n.html.json report record SHA-256\r\n{receipt}\r\nKeep both checksums outside the report folder."
                    ),
                    (Some(e), _, _) => format!(
                        "File pair not confirmed. Check whether a partial write remains.\r\n{e}"
                    ),
                    _ => return (3, "Report checksums missing".into(), detail),
                };
                detail = format!(
                    "Session check   ·   {summary}   ·   {}   ·   code {code}\r\n{report}\r\n\r\n{detail}",
                    r.scope
                );
            }
            for (folder, message) in r.item_errors() {
                // Don't let embedded controls hide or forge subsequent rows.
                let text: String = message.chars().take(160).collect();
                let suffix = if text.len() < message.len() {
                    " … [truncated]"
                } else {
                    ""
                };
                write!(detail, "\r\n{folder}  {text:?}{suffix}").unwrap();
            }
            detail
        }
        None => reply.error.unwrap_or_else(|| "No result".into()),
    };
    (reply.code, title, body)
}

#[cfg(test)]
mod tests {
    #[test]
    fn separate_records_in_win32_edit() {
        assert_eq!(
            super::summary_lines("TCP\nState\r\nLISTEN\nLISTEN"),
            "TCP\r\nState\r\nLISTEN\r\nLISTEN"
        );
    }

    #[test]
    fn offline_review_requires_an_explicit_reference() {
        for (reference, code, error) in [
            (String::new(), 2, "Independent SHA-256 checksum missing"),
            ("A".repeat(64), 4, "Invalid index SHA-256"),
            ("0".repeat(64) + " ", 4, "Invalid index SHA-256"),
            ("0".repeat(63), 4, "Invalid index SHA-256"),
        ] {
            let (got, title, body) =
                super::review(["no-session".into(), reference], None, String::new());
            assert_eq!(got, code);
            assert!(title.ends_with(&format!("code {code}")));
            assert_eq!(body, error);
        }
    }

    #[test]
    fn report_requires_a_checked_session_and_never_claims_a_write_on_rejection() {
        for (reference, code) in [(String::new(), 2), ("z".repeat(64), 4)] {
            let (got, title, body) = super::review(
                ["no-session".into(), reference],
                Some("report.html".into()),
                String::new(),
            );
            assert_eq!(got, code);
            assert!(title.starts_with("Report not created"));
            assert!(!body.contains("HTML SHA-256"));
        }
    }

    #[test]
    fn invalid_limit_cannot_be_ignored() {
        for limit in ["-3", " ", "2.0", "18446744073709551616"] {
            let (title, detail, reference) =
                super::evaluate([".".into(), "x".into(), "y".into(), limit.into()], None);
            assert!(reference.is_none());
            assert!(title.ends_with("rejected   ·   code 4"));
            assert_eq!(detail, "Invalid or repeated option");
        }
    }

    #[cfg(windows)]
    #[test]
    fn core10_window_refuses_short_limit_before_write() {
        use std::fs;
        let temp = std::env::temp_dir().join(format!("difiro-core10-{}", std::process::id()));
        fs::create_dir(&temp).unwrap();
        let base = temp.join("input");
        fs::create_dir(&base).unwrap();
        let file = temp.join("plan.json");
        let out = temp.join("session");
        let plans:Vec<_>=["x","y"].into_iter().map(|name| {
            fs::write(base.join(name),[7;4]).unwrap();
            serde_json::json!({"case_id":"lab","session":"s","operator":"test","host":"lab","authority":"lab",
                "source_id":name,"source_name":name,"size":4,"profile":"file-bytes-v1"})
        }).collect();
        let plan =
            serde_json::to_vec(&serde_json::json!({"schema":"difiro.batch/1","plans":plans}))
                .unwrap();
        fs::write(&file, &plan).unwrap();
        let need = plan.len() + 851968 + 2949120 + 8;
        let fields = |limit: usize| {
            [
                base.display().to_string(),
                file.display().to_string(),
                out.display().to_string(),
                limit.to_string(),
            ]
        };
        let (title, details, anchor) = super::evaluate(fields(need - 1), None);
        assert!(title.ends_with("code 8") && anchor.is_none());
        assert!(details.contains("file-bytes-v1 · items 2 · data 8 B · with overhead 1245192 B"));
        let (title, details, anchor) = super::evaluate(fields(need), Some("regf-layout-v1"));
        assert!(title.ends_with("code 4") && anchor.is_none() && details.contains("Permissions"));
        let (_, _, anchor) = super::evaluate(fields(need), Some("file-bytes-v1"));
        assert_eq!(anchor, Some(difiro::hash(&plan)));
        assert_eq!(
            super::collect(fields(need - 1), anchor.unwrap(), &mut || false).0,
            8
        );
        assert!(!out.exists());
        fs::remove_dir_all(&temp).unwrap();
    }

    // RC-08. The window's own review shows the line about the list of original
    // metadata (originals.json). Real NTFS files, read through FILE_BASIC_INFO.
    #[cfg(windows)]
    #[test]
    fn window_review_shows_original_metadata() {
        window_lab(false, false, false, false);
    }

    #[cfg(windows)]
    #[test]
    fn core07_window_keeps_directories_until_collection_ends() {
        window_lab(true, false, false, false);
    }

    #[cfg(windows)]
    #[test]
    fn core08_window_register_review_and_reject() {
        window_lab(false, true, false, false);
    }

    #[cfg(windows)]
    #[test]
    fn core09_window_inventory_only() {
        window_lab(false, false, true, false);
    }

    #[cfg(windows)]
    #[test]
    fn chain03_window_issue_and_audit() {
        window_lab(false, false, false, true);
    }

    #[cfg(windows)]
    fn window_lab(
        check_directories: bool,
        check_entry: bool,
        check_recovery: bool,
        check_chain: bool,
    ) {
        use std::fs;
        let temp = std::env::temp_dir().join(format!(
            "difiro-oryginaly-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let base = temp.join("źródło");
        fs::create_dir_all(&base).unwrap();
        let plans: Vec<_> = ["a.bin", "b lodz.bin"]
            .into_iter()
            .map(|name| {
                fs::write(base.join(name), vec![7; 4099]).unwrap();
                serde_json::json!({"case_id":"lab","session":"rc08","operator":"test","host":"lab",
                    "authority":"lab","source_id":name,"source_name":name,"size":4099,
                    "profile":"file-bytes-v1"})
            })
            .collect();
        let plan =
            serde_json::to_vec(&serde_json::json!({"schema":"difiro.batch/1","plans":plans}))
                .unwrap();
        let file = temp.join("plan.json");
        fs::write(&file, &plan).unwrap();
        let dir = temp.join("sesja");
        let text = |p: &std::path::Path| p.to_str().unwrap().to_owned();
        if check_directories {
            // CORE-07: attempt ordinary moves between two items with the actual
            // sharing policy. The forced replacement is a separate library test.
            let second = temp.join("session");
            let mut tried = false;
            let (code, title, detail) = super::collect(
                [text(&base), text(&file), text(&second), String::new()],
                difiro::hash(&plan),
                &mut || {
                    let item = second.join("item-0001");
                    if !tried && item.join("manifest.json").is_file() {
                        assert!(!second.join("item-0002").exists());
                        for folder in [&base, &item, &second] {
                            let err = fs::rename(folder, temp.join("moved")).unwrap_err();
                            assert!(matches!(err.raw_os_error(), Some(5 | 32)), "{err}");
                        }
                        tried = true;
                    }
                    false
                },
            );
            assert!(tried);
            assert_eq!(code, 2, "{title} {detail}");
            // No directory handle may outlive collection. A portable copy can
            // be reviewed again under a new name with the original reference.
            let moved = temp.join("offline");
            fs::rename(&second, &moved).unwrap();
            let reference = difiro::hash(&fs::read(moved.join("index.json")).unwrap());
            let (code, _, _) =
                super::review([text(&moved), reference.clone()], None, String::new());
            assert_eq!(code, 6);
            let replacement = moved.join("item-0001");
            fs::rename(&replacement, temp.join("original")).unwrap();
            fs::create_dir(&replacement).unwrap();
            let report = temp.join("invalid.html");
            let (code, title, _) = super::review(
                [text(&moved), reference],
                Some(text(&report)),
                String::new(),
            );
            assert_ne!(code, 0);
            assert!(title.starts_with("Report not created"));
            assert!(!report.exists());
            fs::remove_dir_all(&temp).unwrap();
            return;
        }
        let collected = difiro::interface::session(&[
            "collect".into(),
            text(&base),
            text(&file),
            text(&dir),
            "--plan-sha256".into(),
            difiro::hash(&plan),
        ]);
        let r = collected.result.unwrap();
        assert_eq!(r.failed, 0);
        if check_chain {
            let path = temp.join("wydanie.chain.json");
            let input = temp.join("deklaracja.json");
            let html = temp.join("wydanie.html");
            let issue = [text(&dir), format!("chain:{}", r.manifest_sha256)];
            let seconds = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let event = serde_json::json!({"case_id":"lab","session":"rc08","index_sha256":r.manifest_sha256,
                "from":"test","to":"LabB","purpose":"próba","location":"lab","medium":"kopie","occurred_unix_s":seconds});
            fs::write(&input, serde_json::to_vec(&event).unwrap()).unwrap();
            assert_eq!(super::review(issue.clone(), None, text(&input)).0, 64);
            assert!(!path.exists());
            let (code, title, body) = super::review(issue, Some(text(&path)), text(&input));
            assert_eq!(code, 6, "{title} {body}");
            let sha = difiro::hash(&fs::read(&path).unwrap());
            assert!(body.contains(&sha) && body.contains("LabB"));
            let audit = [text(&dir), format!("chain:{}:{sha}", r.manifest_sha256)];
            let (code, title, body) = super::review(audit.clone(), Some(text(&html)), text(&path));
            assert_eq!(code, 6, "{title} {body}");
            assert!(body.contains(&difiro::hash(&fs::read(&html).unwrap())));
            let action = |op: &str| {
                [
                    text(&dir),
                    format!("chain:{}:{sha}:{op}", r.manifest_sha256),
                ]
            };
            let receipt = html.with_extension("html.json");
            let pin = difiro::hash(&fs::read(&receipt).unwrap());
            let check = action(&format!("check:{pin}"));
            let pair = format!("{}|{}", text(&path), text(&html));
            let (code, title, detail) = super::review(check.clone(), None, pair.clone());
            assert_eq!(code, 6, "{title} {detail}");
            assert!(
                title.starts_with("Report and report record match the history")
                    && detail.contains(&pin)
            );
            let warning = "The older page layout was not drawn again.";
            assert!(!detail.contains(warning));
            let original = fs::read_to_string(&receipt).unwrap();
            let older = original.replacen(difiro::VERSION, "0.1.0-lab.373", 1);
            fs::write(&receipt, &older).unwrap();
            let old_pin = difiro::hash(older.as_bytes());
            let legacy = action(&format!("check:{old_pin}"));
            let (code, _, body) = super::review(legacy, None, pair.clone());
            assert_eq!(code, 6, "{body}");
            assert!(body.contains(warning) && body.contains(&old_pin));
            let (code, _, body) = super::review(check.clone(), None, pair.clone());
            assert_eq!(code, 4);
            assert!(!body.contains(warning));
            fs::write(&receipt, original).unwrap();
            assert_eq!(super::review(check.clone(), None, text(&path)).0, 64);
            assert_eq!(
                super::review(check.clone(), Some(text(&html)), pair.clone()).0,
                64
            );
            assert_eq!(
                super::review(action(&format!("check:{sha}")), None, pair.clone()).0,
                4
            );
            let write = |op: &str| super::review(action(op), Some(text(&path)), text(&input));
            assert_eq!(write("retry").0, 6);
            let decision = serde_json::json!({"issue_sha256":sha,"recipient":"LabB","decision":"refuse",
                "reason":"lab","occurred_unix_s":seconds});
            fs::write(&input, serde_json::to_vec(&decision).unwrap()).unwrap();
            assert_eq!(super::review(action("reply"), None, text(&input)).0, 64);
            let (code, title, body) = write("reply");
            assert_eq!(code, 6, "{title} {body}");
            assert!(
                title.contains("refused") && body.contains("Declared custodian · test · entries 2")
            );
            assert!(write("reply").1.contains("Repeated"));
            assert_eq!(super::review(check, None, pair).0, 4);
            assert_eq!(super::review(audit.clone(), None, text(&path)).0, 4);
            let slot = temp.join(format!("{sha}.decision.json"));
            let reference = difiro::hash(&fs::read(slot).unwrap());
            let (code, _, body) = super::review(action(&reference), None, text(&path));
            assert_eq!(code, 6);
            assert!(body.contains(&reference));
            let roles = serde_json::json!({"schema":"difiro.lab-roles/1","issue_sha256":sha,
                "issuer_id":"a","recipient_id":"b","principals":[
                    {"id":"a","name":"test","role":"issuer"},
                    {"id":"b","name":"LabB","role":"recipient"}]});
            let file = temp.join("roles.json");
            let bytes = serde_json::to_vec(&roles).unwrap();
            fs::write(&file, &bytes).unwrap();
            let anchors = action(&format!("{reference}:roles:{}", difiro::hash(&bytes)));
            let fields = format!("{}|{}", text(&path), text(&file));
            assert_eq!(super::review(anchors.clone(), None, text(&path)).0, 64);
            let (code, _, body) = super::review(anchors.clone(), None, fields.clone());
            assert_eq!(code, 6);
            assert!(
                body.contains("Roles match the lab list · releasing a · recipient b")
                    && body.contains("refused")
            );
            let time = serde_json::json!({"schema":"difiro.lab-time/1","issue_sha256":sha,
                "response_sha256":reference,"decision":{"start_unix_s":seconds,"end_unix_s":seconds}});
            let clock = temp.join("time.json");
            let raw = serde_json::to_vec(&time).unwrap();
            fs::write(&clock, &raw).unwrap();
            let both = action(&format!(
                "{reference}:roles:{}:time:{}",
                difiro::hash(&bytes),
                difiro::hash(&raw)
            ));
            assert_eq!(super::review(both.clone(), None, fields.clone()).0, 64);
            let (code, _, body) =
                super::review(both.clone(), None, format!("{fields}|{}", text(&clock)));
            assert_eq!(code, 6);
            assert!(
                body.contains("Roles match the lab list · releasing a · recipient b")
                    && body.contains("no reference · decision time · within the interval")
            );
            let paths = format!("{fields}|{}", text(&clock));
            let page = temp.join("decision.html");
            assert_eq!(
                super::review(both.clone(), Some(text(&page)), paths.clone()).0,
                6
            );
            let sha = difiro::hash(&fs::read(page.with_extension("html.json")).unwrap());
            let request = [text(&dir), format!("{}:check:{sha}", both[1])];
            let paths = format!("{paths}|{}", text(&page));
            assert_eq!(super::review(request.clone(), None, paths.clone()).0, 6);
            fs::write(&page, b"fake").unwrap();
            assert_eq!(super::review(request, None, paths).0, 4);
            assert_eq!(fs::read(page).unwrap(), b"fake");
            fs::write(&file, b"{}").unwrap();
            assert_eq!(super::review(anchors, None, fields).0, 4);
            fs::write(&path, b"{}").unwrap();
            assert_eq!(super::review(audit, None, text(&path)).0, 4);
        }
        if check_entry {
            let path = temp.join("wpis@1.ref.json");
            let input = [text(&dir), r.manifest_sha256.clone()];
            let (code, _, _) = super::review(input.clone(), Some(text(&path)), "pid=1".into());
            assert_eq!(code, 64);
            assert!(!path.exists());
            let (code, title, body) = super::review(input, Some(text(&path)), String::new());
            let sha = difiro::hash(&fs::read(&path).unwrap());
            assert_eq!(code, 6);
            assert!(title.contains("Registry entry saved") && body.contains(&sha));
            let anchor = format!("{sha}@{}", text(&path));
            let (code, _, body) = super::review([text(&dir), anchor.clone()], None, String::new());
            assert_eq!(code, 6);
            assert!(body.contains(&sha) && body.contains(&r.manifest_sha256));
            fs::write(&path, b"{}").unwrap();
            let html = temp.join("odmowa.html");
            let (code, title, _) =
                super::review([text(&dir), anchor], Some(text(&html)), String::new());
            assert_eq!(code, 4);
            assert!(title.contains("Report not created") && !html.exists());
        }
        let line = "Original metadata (originals.json) · files: 2 · creation, write and change times and attributes unchanged after copy";
        assert!(super::counts(&r).contains(line), "{}", super::counts(&r));
        let (_, title, body) =
            super::review([text(&dir), r.manifest_sha256.clone()], None, String::new());
        println!("{title}\n{body}");
        assert!(body.contains(line), "{body}");
        // RC-09: both originals have a readable inherited DACL.
        let security = "permissions description: read 2, no read right 0, failed 0";
        assert!(
            super::counts(&r).contains(security),
            "{}",
            super::counts(&r)
        );
        assert!(body.contains(security), "{body}");
        if check_recovery {
            let input = [text(&dir), format!("plan:{}", difiro::hash(&plan))];
            assert_eq!(super::review(input.clone(), None, String::new()).0, 4);
            fs::remove_file(dir.join("index.json")).unwrap();
            let html = temp.join("stan.html");
            let (code, title, body) = super::review(input.clone(), None, String::new());
            assert_eq!(code, 5);
            assert!(
                title.contains("incomplete") && body.matches("locally_consistent").count() == 2
            );
            let (code, _, body) = super::review(input.clone(), Some(text(&html)), String::new());
            assert_eq!(code, 5);
            assert!(body.contains(&difiro::hash(&fs::read(html).unwrap())));
            assert!(!dir.join("index.json").exists());
            assert_eq!(super::review(input, None, "pid=1".into()).0, 64);
        }
        fs::remove_dir_all(&temp).unwrap();
    }
}
