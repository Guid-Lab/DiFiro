//! EV-01: plan of what a collection will take from live channels in one
//! time window, before anything is copied.
//!
//! For every named channel the Event Log service is asked three things,
//! read only: the channel settings (EvtOpenChannelConfig), the counters of
//! its log (EvtOpenLog, EvtGetLogInfo) and how many events fall into the
//! window (EvtQuery with an XPath filter on System/TimeCreated/@SystemTime,
//! events counted and closed at once, no event content is read).
//!
//! Every channel gets exactly one state, so "no such channel", "access
//! denied" and "nothing in the window" are never mixed up:
//! - `planned`: the window holds events;
//! - `window_empty`: the channel has events, none in the window;
//! - `channel_empty`: the channel has no events at all;
//! - `channel_missing`: the service does not know the channel (15007);
//! - `access_denied`: the service refused this account (5);
//! - `failed`: any other error, with the Windows code.
//!
//! The window is the one of EV-10 (`start <= t < end`, RFC 3339 with a
//! zone). A wrong window or a wrong channel list is refused before the
//! service is asked anything.
use super::Finding;
use super::window::{self, Bound, CLOSURE, TIME_FIELD};
use crate::{Error, Result};
use serde::Serialize;
use std::collections::BTreeMap;

pub const PLAN_SCHEMA: &str = "difiro.ev-plan/1";
/// Counting stops here; the plan then says "at least".
pub const COUNT_CAP: u64 = 1_000_000;
pub const MAX_CHANNELS: usize = 64;
/// Longest channel name accepted (characters).
pub const MAX_NAME: usize = 255;
pub const ERROR_ACCESS_DENIED: i32 = 5;
pub const ERROR_EVT_INVALID_QUERY: i32 = 15001;
pub const ERROR_EVT_CHANNEL_NOT_FOUND: i32 = 15007;

/// Channel settings as reported by the service.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Config {
    pub enabled: Option<bool>,
    pub channel_type: Option<u32>,
    pub classic: Option<bool>,
    pub max_size: Option<u64>,
    pub log_file_path: Option<String>,
}

/// Counters of the log behind a channel.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Counters {
    pub records: Option<u64>,
    pub oldest_record: Option<u64>,
    pub file_size: Option<u64>,
}

/// What the service answered about one channel; errors are Windows codes.
#[derive(Debug, Clone, PartialEq)]
pub struct Facts {
    pub config: std::result::Result<Config, i32>,
    pub log: std::result::Result<Counters, i32>,
    /// Events in the window and whether counting stopped at the cap.
    pub window: std::result::Result<(u64, bool), i32>,
}

/// One failed call to the service.
#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct ApiError {
    /// "config", "log" or "query".
    pub step: &'static str,
    pub code: i32,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct ChannelPlan {
    pub channel: String,
    pub state: &'static str,
    pub enabled: Option<bool>,
    /// Admin, Operational, Analytic, Debug, or the number when unknown.
    pub channel_type: Option<String>,
    pub classic: Option<bool>,
    pub max_size: Option<u64>,
    /// As configured, environment variables not expanded.
    pub log_file_path: Option<String>,
    pub records: Option<u64>,
    pub oldest_record: Option<u64>,
    pub file_size: Option<u64>,
    pub in_window: Option<u64>,
    /// True when counting stopped at `count_cap`: `in_window` is a minimum.
    pub count_capped: bool,
    pub errors: Vec<ApiError>,
    pub findings: Vec<Finding>,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct PlanReport {
    pub schema: &'static str,
    pub state: &'static str,
    pub source: &'static str,
    pub start: Bound,
    pub end: Bound,
    pub closure: &'static str,
    pub time_field: &'static str,
    /// The XPath filter sent to EvtQuery for every channel.
    pub query: String,
    /// "milliseconds" or "100ns" (see `plan_time_precision_unconfirmed`).
    pub query_precision: &'static str,
    pub count_cap: u64,
    pub channels: Vec<ChannelPlan>,
    /// Channels per state.
    pub counts: BTreeMap<&'static str, usize>,
    pub events_planned: u64,
    pub findings: Vec<Finding>,
}

pub fn code_text(code: &str) -> &'static str {
    match code {
        "plan_no_channels" => "no channel specified",
        "plan_too_many_channels" => "too many channels in one plan",
        "plan_channel_name" => "channel name is empty, too long, or contains control characters",
        "plan_channel_is_path" => {
            "this is a file path, not a channel name; .evtx copies are read by the ev-* commands"
        }
        "plan_channel_duplicate" => "the same channel was specified twice (case-insensitive)",
        "plan_windows_only" => "the channel plan works only on Windows (Event Log service)",
        "plan_time_precision_unconfirmed" => {
            "window boundary has a fraction finer than 1 ms; the documentation does not confirm that the XPath filter compares 7 digits"
        }
        "plan_channel_disabled" => "channel is disabled; new events are not written",
        "plan_config_unavailable" => "channel settings could not be read",
        "plan_log_info_unavailable" => "log counters could not be read",
        "plan_count_capped" => {
            "counting stopped at the limit; the window has at least this many events"
        }
        "plan_query_invalid" => "the service rejected the XPath filter of the window",
        "plan_query_failed" => "query for events in the window failed",
        "plan_window_before_oldest" => {
            "the log has events, none in the window; older ones may have been overwritten"
        }
        _ => "other note",
    }
}

pub fn state_text(state: &str) -> &'static str {
    match state {
        "planned" => "ready to collect, the window has events",
        "window_empty" => "empty window, the channel has events outside the window",
        "channel_empty" => "empty channel, no events",
        "channel_missing" => "channel not found",
        "access_denied" => "access denied",
        "failed" => "service error",
        _ => "unknown state",
    }
}

fn refuse(code: &str, detail: &str) -> Error {
    Error::Invalid(format!("EV [{code}]: {detail}: {}", code_text(code)))
}

/// Refuses a channel list the service should never see.
pub fn check_channels(channels: &[String]) -> Result<()> {
    if channels.is_empty() {
        return Err(refuse("plan_no_channels", "0"));
    }
    if channels.len() > MAX_CHANNELS {
        return Err(refuse(
            "plan_too_many_channels",
            &format!("{} > {MAX_CHANNELS}", channels.len()),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for c in channels {
        if c.trim().is_empty()
            || c.trim() != c
            || c.chars().count() > MAX_NAME
            || c.chars().any(char::is_control)
        {
            return Err(refuse("plan_channel_name", &format!("{c:?}")));
        }
        let lower = c.to_lowercase();
        if c.contains('\\') || lower.ends_with(".evtx") {
            return Err(refuse("plan_channel_is_path", c));
        }
        if !seen.insert(lower) {
            return Err(refuse("plan_channel_duplicate", c));
        }
    }
    Ok(())
}

/// The XPath filter of the window and its precision. Event Viewer writes
/// three fraction digits; seven are used only when the window needs them.
pub fn query(start: &Bound, end: &Bound) -> (String, &'static str) {
    let ms = start.ticks.is_multiple_of(10_000) && end.ticks.is_multiple_of(10_000);
    let text = |b: &Bound| {
        if ms {
            format!("{}Z", &b.utc[..23])
        } else {
            b.utc.clone()
        }
    };
    (
        format!(
            "*[System[TimeCreated[@SystemTime>='{}' and @SystemTime<'{}']]]",
            text(start),
            text(end)
        ),
        if ms { "milliseconds" } else { "100ns" },
    )
}

fn channel_type(t: u32) -> String {
    match t {
        0 => "Admin".into(),
        1 => "Operational".into(),
        2 => "Analytic".into(),
        3 => "Debug".into(),
        n => n.to_string(),
    }
}

/// One state for one channel from what the service answered.
pub fn classify(channel: &str, facts: &Facts) -> ChannelPlan {
    let mut errors = Vec::new();
    for (step, r) in [
        ("config", facts.config.as_ref().err()),
        ("log", facts.log.as_ref().err()),
        ("query", facts.window.as_ref().err()),
    ] {
        if let Some(&code) = r {
            errors.push(ApiError { step, code });
        }
    }
    let any = |c: i32| errors.iter().any(|e| e.code == c);
    let config = facts.config.clone().unwrap_or_default();
    let log = facts.log.clone().unwrap_or_default();
    let mut findings = Vec::new();
    let (in_window, count_capped) = match facts.window {
        Ok((n, capped)) => (Some(n), capped),
        Err(_) => (None, false),
    };
    let state = if any(ERROR_EVT_CHANNEL_NOT_FOUND) {
        "channel_missing"
    } else if any(ERROR_ACCESS_DENIED) {
        "access_denied"
    } else if let Err(code) = facts.window {
        let c = if code == ERROR_EVT_INVALID_QUERY {
            "plan_query_invalid"
        } else {
            "plan_query_failed"
        };
        findings.push(Finding::anomaly(
            c,
            format!("{} (Windows code {code})", code_text(c)),
        ));
        "failed"
    } else if in_window == Some(0) {
        if log.records == Some(0) {
            "channel_empty"
        } else {
            if log.records.is_some_and(|n| n > 0) {
                findings.push(Finding::info(
                    "plan_window_before_oldest",
                    code_text("plan_window_before_oldest").into(),
                ));
            }
            "window_empty"
        }
    } else {
        "planned"
    };
    let reachable = !matches!(state, "channel_missing" | "access_denied");
    if config.enabled == Some(false) {
        findings.push(Finding::info(
            "plan_channel_disabled",
            code_text("plan_channel_disabled").into(),
        ));
    }
    if reachable {
        if let Err(code) = facts.config {
            findings.push(Finding::info(
                "plan_config_unavailable",
                format!(
                    "{} (Windows code {code})",
                    code_text("plan_config_unavailable")
                ),
            ));
        }
        if let Err(code) = facts.log {
            findings.push(Finding::info(
                "plan_log_info_unavailable",
                format!(
                    "{} (Windows code {code})",
                    code_text("plan_log_info_unavailable")
                ),
            ));
        }
    }
    if count_capped {
        findings.push(Finding::info(
            "plan_count_capped",
            format!("{} ({COUNT_CAP})", code_text("plan_count_capped")),
        ));
    }
    ChannelPlan {
        channel: channel.into(),
        state,
        enabled: config.enabled,
        channel_type: config.channel_type.map(channel_type),
        classic: config.classic,
        max_size: config.max_size,
        log_file_path: config.log_file_path,
        records: log.records,
        oldest_record: log.oldest_record,
        file_size: log.file_size,
        in_window,
        count_capped,
        errors,
        findings,
    }
}

/// Signature of the service: channel, XPath filter, cap.
pub type Probe<'a> = dyn FnMut(&str, &str, u64) -> Facts + 'a;

/// The plan with the service answers given by `probe`.
pub fn plan_with(
    start: &str,
    end: &str,
    channels: &[String],
    probe: &mut Probe,
) -> Result<PlanReport> {
    let (s, e) = window::window(start, end)?;
    check_channels(channels)?;
    let (q, precision) = query(&s, &e);
    let mut findings = Vec::new();
    if precision != "milliseconds" {
        findings.push(Finding::info(
            "plan_time_precision_unconfirmed",
            code_text("plan_time_precision_unconfirmed").into(),
        ));
    }
    let plans: Vec<ChannelPlan> = channels
        .iter()
        .map(|c| classify(c, &probe(c, &q, COUNT_CAP)))
        .collect();
    let mut counts = BTreeMap::new();
    for p in &plans {
        *counts.entry(p.state).or_insert(0) += 1;
    }
    let ok = plans
        .iter()
        .all(|p| matches!(p.state, "planned" | "window_empty" | "channel_empty"));
    Ok(PlanReport {
        schema: PLAN_SCHEMA,
        state: if ok { "ok" } else { "anomalies" },
        source: "Windows Event Log (wevtapi), live channels, read-only",
        start: s,
        end: e,
        closure: CLOSURE,
        time_field: TIME_FIELD,
        query: q,
        query_precision: precision,
        count_cap: COUNT_CAP,
        events_planned: plans.iter().filter_map(|p| p.in_window).sum(),
        channels: plans,
        counts,
        findings,
    })
}

#[cfg(windows)]
fn live(channel: &str, query: &str, cap: u64) -> Facts {
    use difiro_disk_space as ds;
    let code = |e: std::io::Error| e.raw_os_error().unwrap_or(-1);
    Facts {
        config: ds::channel_config(channel)
            .map(|c| Config {
                enabled: c.enabled,
                channel_type: c.channel_type,
                classic: c.classic,
                max_size: c.max_size,
                log_file_path: c.log_file_path,
            })
            .map_err(code),
        log: ds::log_info(channel)
            .map(|l| Counters {
                records: l.records,
                oldest_record: l.oldest_record,
                file_size: l.file_size,
            })
            .map_err(code),
        window: ds::count(channel, query, cap).map_err(code),
    }
}

/// The plan for live channels of this computer.
pub fn plan(start: &str, end: &str, channels: &[String]) -> Result<PlanReport> {
    #[cfg(windows)]
    {
        plan_with(start, end, channels, &mut live)
    }
    #[cfg(not(windows))]
    {
        window::window(start, end)?;
        check_channels(channels)?;
        Err(refuse("plan_windows_only", std::env::consts::OS))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn facts(records: u64, n: u64) -> Facts {
        Facts {
            config: Ok(Config {
                enabled: Some(true),
                channel_type: Some(0),
                classic: Some(true),
                max_size: Some(20 << 20),
                log_file_path: Some(r"%SystemRoot%\System32\Winevt\Logs\Application.evtx".into()),
            }),
            log: Ok(Counters {
                records: Some(records),
                oldest_record: Some(1),
                file_size: Some(1 << 20),
            }),
            window: Ok((n, false)),
        }
    }

    fn err(code: i32) -> Facts {
        Facts {
            config: Err(code),
            log: Err(code),
            window: Err(code),
        }
    }

    const S: &str = "2026-12-18T08:00:00+01:00";
    const E: &str = "2026-12-18T09:00:00Z";

    #[test]
    fn missing_denied_and_empty_window_have_distinct_states() {
        let mut probe = |c: &str, q: &str, cap: u64| {
            assert_eq!(cap, COUNT_CAP);
            assert_eq!(
                q,
                "*[System[TimeCreated[@SystemTime>='2026-12-18T07:00:00.000Z' and @SystemTime<'2026-12-18T09:00:00.000Z']]]"
            );
            match c {
                "Application" => facts(50, 7),
                "System" => facts(50, 0),
                "Empty" => facts(0, 0),
                "None" => err(ERROR_EVT_CHANNEL_NOT_FOUND),
                "Security" => Facts {
                    config: facts(1, 1).config,
                    log: Err(ERROR_ACCESS_DENIED),
                    window: Err(ERROR_ACCESS_DENIED),
                },
                _ => Facts {
                    window: Err(ERROR_EVT_INVALID_QUERY),
                    ..facts(5, 0)
                },
            }
        };
        let r = plan_with(
            S,
            E,
            &names(&["Application", "System", "Empty", "None", "Security", "Inny"]),
            &mut probe,
        )
        .unwrap();
        let states: Vec<_> = r.channels.iter().map(|c| c.state).collect();
        assert_eq!(
            states,
            [
                "planned",
                "window_empty",
                "channel_empty",
                "channel_missing",
                "access_denied",
                "failed"
            ]
        );
        assert_eq!(r.state, "anomalies");
        assert_eq!(r.events_planned, 7);
        assert_eq!(r.query_precision, "milliseconds");
        assert!(r.findings.is_empty());
        assert_eq!(r.counts.values().sum::<usize>(), 6);
        assert_eq!(r.channels[0].channel_type.as_deref(), Some("Admin"));
        assert!(
            r.channels[1]
                .findings
                .iter()
                .any(|f| f.code == "plan_window_before_oldest")
        );
        assert_eq!(
            r.channels[4].errors,
            [
                ApiError {
                    step: "log",
                    code: 5
                },
                ApiError {
                    step: "query",
                    code: 5
                }
            ]
        );
        // A denied or missing channel gets no "unavailable" notes on top.
        assert!(r.channels[3].findings.is_empty());
        assert!(r.channels[4].findings.is_empty());
        assert_eq!(r.channels[5].findings[0].code, "plan_query_invalid");
        assert_eq!(r.channels[5].findings[0].kind, "anomaly");
    }

    #[test]
    fn reachable_channels_only_give_ok() {
        let r = plan_with(S, E, &names(&["Application", "System"]), &mut |c, _, _| {
            if c == "System" {
                facts(9, 0)
            } else {
                facts(9, 9)
            }
        })
        .unwrap();
        assert_eq!(r.state, "ok");
        let j = serde_json::to_value(&r).unwrap();
        assert_eq!(j["schema"], PLAN_SCHEMA);
        assert_eq!(j["start"]["filetime"], "134420508000000000");
        assert_eq!(j["closure"], "start_inclusive_end_exclusive");
        assert_eq!(j["counts"]["planned"], 1);
        assert_eq!(j["counts"]["window_empty"], 1);
    }

    #[test]
    fn notes_for_disabled_capped_and_partial_answers() {
        let mut f = facts(3_000_000, COUNT_CAP);
        f.window = Ok((COUNT_CAP, true));
        if let Ok(c) = &mut f.config {
            c.enabled = Some(false);
        }
        let p = classify("Big", &f);
        assert_eq!(p.state, "planned");
        assert!(p.count_capped);
        let codes: Vec<_> = p.findings.iter().map(|x| x.code).collect();
        assert_eq!(codes, ["plan_channel_disabled", "plan_count_capped"]);
        let p = classify(
            "Part",
            &Facts {
                config: Err(1),
                log: Err(2),
                window: Ok((4, false)),
            },
        );
        assert_eq!(p.state, "planned");
        let codes: Vec<_> = p.findings.iter().map(|x| x.code).collect();
        assert_eq!(
            codes,
            ["plan_config_unavailable", "plan_log_info_unavailable"]
        );
        // Unknown record count and nothing in the window: not "channel_empty".
        let p = classify(
            "Bez",
            &Facts {
                log: Err(2),
                window: Ok((0, false)),
                ..facts(0, 0)
            },
        );
        assert_eq!(p.state, "window_empty");
        let p = classify("Inny", &err(1460));
        assert_eq!(p.state, "failed");
        assert_eq!(p.findings[0].code, "plan_query_failed");
        assert_eq!(p.errors.len(), 3);
    }

    #[test]
    fn sub_millisecond_window_uses_seven_digits_and_says_so() {
        let r = plan_with(
            "2026-12-18T08:00:00.0000001Z",
            E,
            &names(&["Application"]),
            &mut |_, q, _| {
                assert!(q.contains("@SystemTime>='2026-12-18T08:00:00.0000001Z'"));
                assert!(q.contains("@SystemTime<'2026-12-18T09:00:00.0000000Z'"));
                facts(1, 1)
            },
        )
        .unwrap();
        assert_eq!(r.query_precision, "100ns");
        assert_eq!(r.findings[0].code, "plan_time_precision_unconfirmed");
        assert_eq!(r.state, "ok");
    }

    #[test]
    fn wrong_window_or_channels_are_refused_before_the_service() {
        let mut never = |_: &str, _: &str, _: u64| -> Facts { panic!("service asked") };
        let msg = |r: Result<PlanReport>| match r {
            Err(Error::Invalid(m)) => m,
            other => panic!("{other:?}"),
        };
        let one = names(&["Application"]);
        assert!(msg(plan_with(E, S, &one, &mut never)).contains("window_reversed"));
        assert!(
            msg(plan_with("2026-12-18T08:00:00", E, &one, &mut never))
                .contains("window_zone_missing")
        );
        for (list, code) in [
            (names(&[]), "plan_no_channels"),
            (names(&[""]), "plan_channel_name"),
            (names(&[" Application"]), "plan_channel_name"),
            (names(&["App\u{0}"]), "plan_channel_name"),
            (names(&["App\nX"]), "plan_channel_name"),
            (names(&[&"a".repeat(MAX_NAME + 1)]), "plan_channel_name"),
            (
                names(&[r"C:\Windows\System32\winevt\Logs\System.evtx"]),
                "plan_channel_is_path",
            ),
            (names(&["kopia.EVTX"]), "plan_channel_is_path"),
            (names(&["System", "system"]), "plan_channel_duplicate"),
            (
                (0..=MAX_CHANNELS).map(|i| format!("K{i}")).collect(),
                "plan_too_many_channels",
            ),
        ] {
            let m = msg(plan_with(S, E, &list, &mut never));
            assert!(m.contains(code), "{m}");
        }
        // Slash is allowed: real channel names use it.
        assert!(check_channels(&names(&["Microsoft-Windows-PowerShell/Operational"])).is_ok());
        assert!(check_channels(&names(&[&"a".repeat(MAX_NAME)])).is_ok());
    }

    #[cfg(not(windows))]
    #[test]
    fn other_systems_refuse_after_checking_the_arguments() {
        let m = match plan(S, E, &names(&["Application"])) {
            Err(Error::Invalid(m)) => m,
            other => panic!("{other:?}"),
        };
        assert!(m.contains("plan_windows_only"));
        assert!(matches!(
            plan(E, S, &names(&["Application"])),
            Err(Error::Invalid(m)) if m.contains("window_reversed")
        ));
    }

    /// Runs in Windows only (VM trial): real channels of the lab machine.
    #[cfg(windows)]
    #[test]
    fn live_channels_of_this_machine() {
        let r = plan(
            "1601-01-02T00:00:00Z",
            "1601-01-03T00:00:00Z",
            &names(&["Application", "DiFiro-Brak-Kanalu/Test"]),
        )
        .unwrap();
        assert_eq!(r.channels[0].state, "window_empty");
        assert!(r.channels[0].records.is_some_and(|n| n > 0));
        assert_eq!(r.channels[0].in_window, Some(0));
        assert_eq!(r.channels[1].state, "channel_missing");
        assert_eq!(r.state, "anomalies");
        let r = plan(
            "2000-01-01T00:00:00Z",
            "9999-01-01T00:00:00Z",
            &names(&["Application", "System"]),
        )
        .unwrap();
        for c in &r.channels {
            assert_eq!(c.state, "planned", "{c:?}");
            // The whole history is in this window. The count runs after
            // the counters, so an event written in between may add to it.
            assert!(c.in_window.unwrap() >= c.records.unwrap(), "{c:?}");
        }
    }
}
