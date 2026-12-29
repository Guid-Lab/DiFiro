//! UI-13. Only an explicit export action may create a file. The report
//! verifier always runs through the same command and result as the CLI.
use super::{counts, summary_lines};

pub(super) const HELP: &str = "File and report record check\r\nEnter html:SHA_INDEX:SHA_RECORD or case:SHA_INDEX:SHA_RECORD. In the filter field, give the path of the .html or .jsonld report next to the session. Select Check offline.\r\n\r\nCASE export\r\nEnter case:SHA_INDEX and clear the filter. Give a new .jsonld file next to the session and select Save file. Keep the report record checksum outside the report folder.";

pub(super) fn review(
    dir: String,
    anchor: &str,
    output: Option<String>,
    filter: String,
) -> (u8, String, String) {
    let invalid = || {
        (
            64,
            "Check the fields and the selected action   ·   code 64".into(),
            HELP.into(),
        )
    };
    let Some((kind, value)) = anchor.split_once(':') else {
        return invalid();
    };
    let (cmd, index, path, receipt) = match (kind, output) {
        ("case", Some(path)) if !value.contains(':') && filter.is_empty() && !path.is_empty() => {
            ("export-case", value, path, None)
        }
        ("case" | "html", None) if !filter.is_empty() => {
            // A registry reference for HTML can contain a Windows drive letter.
            let Some((index, pin)) = value.rsplit_once(':') else {
                return invalid();
            };
            (
                if kind == "case" {
                    "check-case"
                } else {
                    "check-report"
                },
                index,
                filter,
                Some(pin),
            )
        }
        _ => return invalid(),
    };
    let mut args = vec![cmd.into(), dir, index.to_owned(), path];
    if let Some(sha) = receipt {
        args.push(sha.into());
    }
    let reply = difiro::interface::session(&args);
    let status = |title: &str| format!("{title}   ·   {}   ·   code {}", reply.status, reply.code);
    let Some(session) = reply.result else {
        return (
            reply.code,
            status("Origin not confirmed"),
            summary_lines(&reply.error.unwrap_or_default()),
        );
    };
    let mut body = format!(
        "Session · {} · code {}\r\nIndex SHA-256\r\n{}\r\n{}",
        session.scope,
        difiro::interface::session_code(&session),
        session.manifest_sha256,
        counts(&session)
    );
    match (
        reply.report_error,
        reply.report_sha256,
        reply.report_manifest_sha256,
    ) {
        (None, Some(sha), Some(pin)) => {
            let action = if receipt.is_some() {
                "File and report record match the session"
            } else {
                "CASE and report record saved"
            };
            body = format!("File SHA-256\r\n{sha}\r\nReport record SHA-256\r\n{pin}\r\n{body}");
            if let Some(note) = reply.report_note {
                body.insert_str(0, &format!("{note}\r\n"));
            }
            if receipt.is_none() {
                body.push_str(
                    "\r\nKeep the .jsonld.json report record checksum outside the report folder.",
                );
            }
            (reply.code, status(action), body)
        }
        (Some(e), _, _) => (
            reply.code,
            status("Writing of the file pair not confirmed"),
            format!("{}\r\n{body}", summary_lines(&e)),
        ),
        _ => (3, "Both checksums missing   ·   code 3".into(), body),
    }
}

#[cfg(all(test, windows))]
mod tests {
    use crate::review;
    use std::fs;
    #[test]
    fn report_pair_checks_both_files_and_keeps_scope() {
        let root = std::env::temp_dir().join(format!(
            "difiro-ui13-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let base = root.join("input");
        fs::create_dir(&base).unwrap();
        fs::write(base.join("x"), b"test").unwrap();
        let plan = root.join("plan.json");
        let raw=br#"{"schema":"difiro.batch/1","plans":[{"case_id":"lab","session":"s","operator":"test","host":"lab","authority":"lab","source_id":"x","source_name":"x","size":4,"profile":"file-bytes-v1"}]}"#;
        fs::write(&plan, raw).unwrap();
        let path = |p: &std::path::Path| p.to_str().unwrap().to_string();
        let dir = path(&root.join("session"));
        let session = difiro::interface::session(&[
            "collect".into(),
            path(&base),
            path(&plan),
            dir.clone(),
            "--plan-sha256".into(),
            difiro::hash(raw),
        ])
        .result
        .unwrap();
        assert_eq!(session.failed, 0);
        let index = session.manifest_sha256;
        for (kind, ext) in [("html", "html"), ("case", "jsonld")] {
            let report = path(&root.join(format!("próba.{ext}")));
            let sidecar = format!("{report}.json");
            let save = || {
                review(
                    [
                        dir.clone(),
                        if kind == "case" {
                            format!("case:{index}")
                        } else {
                            index.clone()
                        },
                    ],
                    Some(report.clone()),
                    String::new(),
                )
            };
            let (code, title, body) = save();
            assert_eq!(code, 6, "{title} {body}");
            let bytes = fs::read(&report).unwrap();
            let receipt = fs::read(&sidecar).unwrap();
            let pin = difiro::hash(&receipt);
            let fields = [dir.clone(), format!("{kind}:{index}:{pin}")];
            let check = || review(fields.clone(), None, report.clone());
            assert!(body.contains(&pin));
            assert_eq!(save().0, 3);
            assert_eq!(
                review(fields.clone(), Some(report.clone()), report.clone()).0,
                64
            );
            let (code, title, body) = check();
            assert_eq!(code, 6, "{title} {body}");
            assert!(
                body.contains(&pin)
                    && body.contains(&difiro::hash(&bytes))
                    && body.contains(&index)
            );
            for (file, original) in [(&report, &bytes), (&sidecar, &receipt)] {
                let mut changed = original.clone();
                changed[0] ^= 1;
                fs::write(file, &changed).unwrap();
                let (code, title, body) = check();
                assert_eq!(code, 4, "{title} {body}");
                assert!(!body.contains(&pin));
                assert_eq!(fs::read(file).unwrap(), changed);
                fs::write(file, original).unwrap();
                assert_eq!(check().0, 6);
            }
        }
        fs::remove_dir_all(root).unwrap();
    }
}
