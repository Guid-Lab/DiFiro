use super::{Reply, ev_reply, usage_reply};
use crate::chronology::{Filter, Report, inspect};
use std::path::Path;

pub fn chronology(a: &[String]) -> Reply<Report> {
    const USAGE: &str = "timeline PACKAGE MANIFEST_SHA256 [--with PACKAGE MANIFEST_SHA256] [--chain SESSION INDEX_SHA ENTRY.chain.json ENTRY_SHA [--response RESPONSE_SHA]] [--filter stream=NAME,role=ROLE] [--html NEW.html | --check REPORT.html REPORT_SHA256]";
    let [cmd, path, sum, tail @ ..] = a else {
        return usage_reply(USAGE);
    };
    let valid = |p: &String| {
        !p.trim().is_empty() && !p.starts_with("--") && !p.chars().any(char::is_control)
    };
    let digest = |s: &String| crate::digest(&s.to_ascii_lowercase());
    if cmd != "timeline" || !valid(path) || !digest(sum) {
        return usage_reply(USAGE);
    }
    let mut inputs = vec![(path.as_str(), sum.as_str())];
    let tail = match tail {
        [flag, other, anchor, rest @ ..] if flag == "--with" && valid(other) && digest(anchor) => {
            inputs.push((other, anchor));
            rest
        }
        _ => tail,
    };
    let (chain, tail) = match tail {
        [flag, dir, index, entry, issue, rest @ ..]
            if flag == "--chain"
                && valid(dir)
                && digest(index)
                && valid(entry)
                && digest(issue) =>
        {
            let (response, rest) = match rest {
                [flag, sha, more @ ..] if flag == "--response" && digest(sha) => {
                    (Some(sha.as_str()), more)
                }
                _ => (None, rest),
            };
            (Some((dir, index, entry, issue, response)), rest)
        }
        _ => (None, tail),
    };
    let (filter, tail) = match tail {
        [flag, text, rest @ ..] if flag == "--filter" => {
            let Some(filter) = Filter::parse(text) else {
                return usage_reply(USAGE);
            };
            (filter, rest)
        }
        _ => (Filter::default(), tail),
    };
    let output = match tail {
        [] => None,
        [flag, p] if flag == "--html" && valid(p) => Some((p, None)),
        [flag, p, s] if flag == "--check" && valid(p) && digest(s) => Some((p, Some(s.as_str()))),
        _ => return usage_reply(USAGE),
    };
    let result = inspect(&inputs).and_then(|mut report| {
        if let Some((dir, index, entry, issue, response)) = chain {
            report.attach(dir, index, entry, issue, response)?;
            inputs.push((dir, index));
        }
        Ok(report.into_view(filter))
    });
    let mut reply = ev_reply(USAGE, Some(result), |r| r.state);
    if let (Some((path, anchor)), Some(result)) = (output, reply.result.as_ref()) {
        match result.report(&inputs, Path::new(path), anchor) {
            Ok((page, manifest)) => {
                reply.report_sha256 = Some(page);
                reply.report_manifest_sha256 = Some(manifest);
            }
            Err(e) => {
                reply.status = "report_error";
                reply.code = 4;
                reply.report_error = Some(e.to_string());
            }
        }
    }
    reply
}
