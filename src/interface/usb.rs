//! Offline USBSTOR view used by CLI and the native dialog.
use super::{Reply, usage_reply};
use crate::hive::usb::{self, Manifest};
use std::path::Path;

pub const USAGE: &str = "((usb-instances | usb-times | usb-volumes) SYSTEM_COPY | usb-profile SYSTEM_COPY NTUSER_COPY | usb-traces SYSTEM_COPY EVTX_OR_- LNK_OR_- | usb-timeline SYSTEM_COPY NTUSER_COPY JL_FILE LNK_FILE) [--html NEW.html | --check REPORT.html REPORT_SHA256]";
pub fn instances(a: &[String]) -> Reply<Manifest> {
    let mut reply = usage_reply(USAGE);
    let [cmd, system, tail @ ..] = a else {
        return reply;
    };
    let (timeline, tail) = if cmd == "usb-timeline" {
        let [nt, list, link, rest @ ..] = tail else {
            return reply;
        };
        if [system, nt, list, link].iter().any(|p| {
            p.as_str() == "-"
                || p.trim().is_empty()
                || p.starts_with("--")
                || p.chars().any(char::is_control)
        }) {
            return reply;
        }
        (Some((nt, list, link)), rest)
    } else {
        (None, tail)
    };
    let (traces, tail) = if cmd == "usb-traces" {
        let [ev, lnk, rest @ ..] = tail else {
            return reply;
        };
        if (ev == "-" && lnk == "-")
            || [ev, lnk].iter().any(|p| {
                p.trim().is_empty() || p.starts_with("--") || p.chars().any(char::is_control)
            })
        {
            return reply;
        }
        (Some((ev, lnk)), rest)
    } else {
        (None, tail)
    };
    let (profile, tail) = if cmd == "usb-profile" {
        let [path, rest @ ..] = tail else {
            return reply;
        };
        if path.trim().is_empty() || path.starts_with("--") || path.chars().any(char::is_control) {
            return reply;
        }
        (Some(path), rest)
    } else {
        (None, tail)
    };
    let view = match cmd.as_str() {
        "usb-instances" => usb::View::Instances,
        "usb-times" => usb::View::Times,
        "usb-volumes" | "usb-profile" | "usb-traces" | "usb-timeline" => usb::View::Volumes,
        _ => return reply,
    };
    if system.trim().is_empty() || system.starts_with("--") || system.chars().any(char::is_control)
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
    let mut result = usb::read(system, view);
    if let Some((nt, list, link)) = timeline {
        result.timeline(nt, list, link);
    }
    if let Some((ev, lnk)) = traces {
        result.correlate(ev, lnk);
    }
    if let Some(path) = profile {
        result.compare_profile(path);
    }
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
        0 if r.result.as_ref().is_some_and(|m| m.timeline.is_some()) => {
            "Volume names compared across both registry hives, Jump Lists, and LNK."
        }
        0 if r.result.as_ref().is_some_and(|m| m.traces.is_some()) => {
            "Volume names compared in SYSTEM, EVTX, and LNK."
        }
        0 if r.result.as_ref().is_some_and(|m| m.profile.is_some()) => {
            "Volume names compared. The user was not determined."
        }
        0 if r.result.as_ref().is_some_and(|m| m.mounts.is_some()) => {
            "Volume names linked to drive letters in this SYSTEM copy."
        }
        0 if r.result.as_ref().is_some_and(Manifest::with_times) => {
            "USBSTOR property times read in UTC."
        }
        0 => "USBSTOR instances read from the selected control set.",
        6 => "Partial result. Check the sources and the gaps noted on entries.",
        4 => "Could not save or confirm the report.",
        _ => "Check the source and report fields.",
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
