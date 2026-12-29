//! Shared ShellBags command for the native form and the CLI.
use super::{Reply, usage_reply};
use crate::hive::shellbags::{self, Manifest};
use std::path::Path;

pub const USAGE: &str = "(sb-sources | sb-mru | sb-tree | sb-items | sb-slots | sb-paths | sb-times) PROFILE NTUSER_COPY USRCLASS_COPY [--html NEW.html | --check REPORT.html REPORT_SHA256]";

pub fn sources(a: &[String]) -> Reply<Manifest> {
    let mut reply = usage_reply(USAGE);
    let [cmd, profile, nt, uc, tail @ ..] = a else {
        return reply;
    };
    if !matches!(
        cmd.as_str(),
        "sb-sources" | "sb-mru" | "sb-tree" | "sb-items" | "sb-slots" | "sb-paths" | "sb-times"
    ) || a
        .iter()
        .skip(1)
        .take(3)
        .any(|s| s.trim().is_empty() || s.starts_with("--") || s.chars().any(char::is_control))
    {
        return reply;
    }
    let report = match tail {
        [] => None,
        [flag, out] if flag == "--html" => Some((out, None)),
        [flag, out, sha]
            if flag == "--check"
                && sha.len() == 64
                && sha.bytes().all(|c| c.is_ascii_hexdigit()) =>
        {
            Some((out, Some(sha.as_str())))
        }
        _ => return reply,
    };
    if report.is_some_and(|(path, _)| {
        path.starts_with("--") || path.trim().is_empty() || path.chars().any(char::is_control)
    }) {
        return reply;
    }
    let mode = match cmd.as_str() {
        "sb-times" => shellbags::Mode::Times,
        "sb-paths" => shellbags::Mode::Paths,
        "sb-slots" => shellbags::Mode::Slots,
        "sb-items" => shellbags::Mode::Items,
        "sb-tree" => shellbags::Mode::Tree,
        "sb-mru" => shellbags::Mode::Mru,
        _ => shellbags::Mode::Sources,
    };
    let result = shellbags::read(profile, nt, uc, mode);
    reply.error = None;
    reply.status = result.state;
    reply.code = if result.state == "complete" { 0 } else { 6 };
    if let Some((path, anchor)) = report {
        match result.report(Path::new(path), anchor) {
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
    reply.result = Some(result);
    reply
}

pub fn headline(r: &Reply<Manifest>) -> &'static str {
    match r.code {
        0 if r
            .result
            .as_ref()
            .is_some_and(|m| m.schema == "difiro.sb-times/1") =>
        {
            "Key and item times read. They do not indicate visit time."
        }
        0 if r
            .result
            .as_ref()
            .is_some_and(|m| m.schema == "difiro.sb-paths/1") =>
        {
            "BagMRU paths reconstructed. Check the profile assignment."
        }
        0 if r
            .result
            .as_ref()
            .is_some_and(|m| m.schema == "difiro.sb-slots/1") =>
        {
            "NodeSlot linked to Bags. Check the profile assignment."
        }
        0 if r
            .result
            .as_ref()
            .is_some_and(|m| m.schema == "difiro.sb-items/1") =>
        {
            "BagMRU items read. Check the profile assignment."
        }
        0 if r
            .result
            .as_ref()
            .is_some_and(|m| m.schema == "difiro.sb-tree/1") =>
        {
            "Both BagMRU trees read. Check the profile assignment."
        }
        0 if r
            .result
            .as_ref()
            .is_some_and(|m| m.schema == "difiro.sb-mru/1") =>
        {
            "Both MRUListEx lists read. Check the profile assignment."
        }
        0 => "Both keys found in both copies. Check the profile assignment.",
        6 => "Partial result. Check the status of each copy and key.",
        4 => "Report error. The copy read result remains available.",
        _ => "Provide a profile and two paths to registry copies.",
    }
}

pub fn text(r: &Reply<Manifest>) -> String {
    let Some(m) = &r.result else {
        return r.error.clone().unwrap_or_default();
    };
    let mut out = m.text();
    if let Some(e) = &r.report_error {
        out.push_str(&format!("\r\nReport error: {e}"));
    }
    if let (Some(h), Some(j)) = (&r.report_sha256, &r.report_manifest_sha256) {
        out.push_str(&format!("\r\nReport SHA-256: {h}\r\nManifest SHA-256: {j}"));
    }
    out
}
