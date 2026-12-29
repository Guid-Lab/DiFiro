//! PS-04. A PSReadLine history file set against the script blocks of
//! PowerShell event 4104 (PS-03) from one or more EVTX copies.
//!
//! The two sources keep different things: the history file keeps the text
//! of commands in the order they were written and no time; event 4104 keeps
//! the text of script blocks with a time, but only when script block logging
//! was on or PowerShell judged the block suspicious. A shared text is a
//! candidate link, never a proof that a line of the history and an event are
//! the same run of a command. The rule of this module: commands and blocks
//! with the same text are put in one group; a group is a single candidate
//! only when exactly one command and exactly one block share the text.
//! Otherwise no pair is drawn and no time is given to any command of the
//! group. Nothing here is ever run.

use super::history::{self, HistoryReport};
use crate::Result;
use crate::evtx::Finding;
use crate::evtx::scriptblock::{self, ScriptBlocksReport};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

pub const LINK_SCHEMA: &str = "difiro.ps-link/1";

pub const LIMITATIONS: &[&str] = &[
    "The same text in history and in a 4104 event is a candidate link, not proof that it is the same execution.",
    "When the same text occurs more than once on either side, no pair is indicated and no time is assigned to the history command.",
    "A 4104 event is created only when script block logging is on or for blocks PowerShell considers suspicious; a missing event does not mean the command was not run.",
    "PSReadLine does not write commands it considers sensitive; a command missing from history does not mean it was not typed.",
    "Only complete 4104 blocks are compared; incomplete or contradictory blocks may hide further candidates.",
    "Texts are compared exactly, and then after replacing CR LF with LF and trimming trailing spaces, tabs and newline characters; other differences in form keep texts apart.",
    "Command contents are not executed; they are shown as text.",
];

#[derive(Debug, Serialize)]
pub struct HistoryRef {
    pub source: String,
    pub sha256: String,
    pub state: &'static str,
    pub host_name: Option<String>,
    pub command_count: usize,
    /// Commands left out of the comparison: cut continuation at the end.
    pub not_compared: usize,
}

#[derive(Debug, Serialize)]
pub struct ChannelRef {
    pub source: String,
    pub sha256: String,
    pub state: &'static str,
    pub blocks_total: usize,
    pub complete: usize,
    /// Blocks not complete: incomplete or conflicting, not compared.
    pub not_compared: usize,
}

/// One script block that shares a text with the history.
#[derive(Debug, Serialize)]
pub struct BlockRef {
    /// Index into `channels`.
    pub channel: usize,
    pub script_block_id: String,
    pub computer: Option<String>,
    pub first_time: Option<String>,
    pub event_record_ids: Vec<Option<u64>>,
    pub text_sha256: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Group {
    /// From 1.
    pub index: usize,
    /// SHA-256 of the compared text after normalisation.
    pub text_sha256: String,
    /// "single": one command and one block; "ambiguous": more on a side.
    pub relation: &'static str,
    /// "exact" when every member has the same text byte for byte,
    /// "normalized" when only the normalised texts agree.
    pub matched_by: &'static str,
    /// Indices of the history commands, in the order of the file.
    pub history_commands: Vec<usize>,
    pub blocks: Vec<BlockRef>,
    /// A single candidate's time, given only for relation "single" and only
    /// as the time of the event, not of the history line.
    pub candidate_time: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CommandLink {
    pub index: usize,
    pub first_line: usize,
    pub last_line: usize,
    pub sha256: String,
    /// "single", "ambiguous", "history_only" or "not_compared".
    pub relation: &'static str,
    /// Index of the group, when there is one.
    pub group: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct LinkReport {
    pub schema: &'static str,
    /// "ok" or "anomalies": an input with anomalies makes the link uncertain.
    pub state: &'static str,
    pub history: HistoryRef,
    pub channels: Vec<ChannelRef>,
    /// "none": no time is given to history commands.
    pub history_time_basis: &'static str,
    pub groups_total: usize,
    pub single: usize,
    pub ambiguous: usize,
    /// History commands whose text no complete block has.
    pub history_only: usize,
    /// Complete blocks whose text no history command has.
    pub channel_only: usize,
    /// Pairs of single candidates whose event times run against the order
    /// of the history file.
    pub order_conflicts: usize,
    pub groups: Vec<Group>,
    pub commands: Vec<CommandLink>,
    pub findings: Vec<Finding>,
    pub limitations: &'static [&'static str],
}

fn sha(s: &str) -> String {
    format!("{:x}", Sha256::digest(s.as_bytes()))
}

/// CR LF as LF, trailing spaces, tabs and line breaks dropped.
pub fn normalize(s: &str) -> String {
    s.replace("\r\n", "\n")
        .trim_end_matches([' ', '\t', '\n', '\r'])
        .to_string()
}

/// Pairs of positions in `seq` (ordered by history index) whose times run
/// backwards. Times are compared only when both have the same length, the
/// form the EVTX reader writes (ISO 8601 UTC with seven fraction digits).
pub fn order_conflicts(seq: &[(usize, Option<&str>)]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut last: Option<(usize, &str)> = None;
    for &(i, t) in seq {
        let Some(t) = t else { continue };
        if let Some((li, lt)) = last
            && lt.len() == t.len()
            && t < lt
        {
            out.push((li, i));
        }
        last = Some((i, t));
    }
    out
}

struct Side<'a> {
    commands: Vec<&'a history::Command>,
    blocks: Vec<(usize, &'a scriptblock::Block)>,
}

/// PS-04 over reports already made.
pub fn link_reports(h: &HistoryReport, channels: &[ScriptBlocksReport]) -> LinkReport {
    let mut groups: BTreeMap<String, Side> = BTreeMap::new();
    let mut commands = Vec::new();
    let mut not_compared_h = 0;
    for c in &h.commands {
        if !c.complete {
            not_compared_h += 1;
            continue;
        }
        let side = groups.entry(normalize(&c.text)).or_insert(Side {
            commands: vec![],
            blocks: vec![],
        });
        side.commands.push(c);
    }
    let mut channel_only = 0;
    let mut refs = Vec::new();
    for (ci, r) in channels.iter().enumerate() {
        for b in &r.blocks {
            let Some(text) = b.text.as_deref().filter(|_| b.state == "complete") else {
                continue;
            };
            match groups.get_mut(&normalize(text)) {
                Some(side) => side.blocks.push((ci, b)),
                None => channel_only += 1,
            }
        }
        refs.push(ChannelRef {
            source: r.source.clone(),
            sha256: r.sha256.clone(),
            state: r.state,
            blocks_total: r.blocks_total,
            complete: r.complete,
            not_compared: r.blocks_total - r.complete,
        });
    }

    let mut relation_of: BTreeMap<usize, (&'static str, Option<usize>)> = BTreeMap::new();
    let mut out_groups = Vec::new();
    let (mut single, mut ambiguous, mut history_only) = (0, 0, 0);
    let mut sorted: Vec<(String, Side)> = groups.into_iter().collect();
    // Groups in the order of their first history command.
    sorted.sort_by_key(|(_, s)| s.commands.first().map(|c| c.index));
    for (norm, side) in sorted {
        if side.blocks.is_empty() {
            for c in &side.commands {
                history_only += 1;
                relation_of.insert(c.index, ("history_only", None));
            }
            continue;
        }
        let index = out_groups.len() + 1;
        let is_single = side.commands.len() == 1 && side.blocks.len() == 1;
        let relation = if is_single { "single" } else { "ambiguous" };
        if is_single {
            single += 1;
        } else {
            ambiguous += 1;
        }
        let first = side.commands[0].text.as_str();
        let exact = side.commands.iter().all(|c| c.text == first)
            && side
                .blocks
                .iter()
                .all(|(_, b)| b.text.as_deref() == Some(first));
        for c in &side.commands {
            relation_of.insert(c.index, (relation, Some(index)));
        }
        let blocks: Vec<BlockRef> = side
            .blocks
            .iter()
            .map(|(ci, b)| BlockRef {
                channel: *ci,
                script_block_id: b.script_block_id.clone(),
                computer: b.computer.clone(),
                first_time: b.first_time.clone(),
                event_record_ids: b.event_record_ids.clone(),
                text_sha256: b.text_sha256.clone(),
            })
            .collect();
        out_groups.push(Group {
            index,
            text_sha256: sha(&norm),
            relation,
            matched_by: if exact { "exact" } else { "normalized" },
            history_commands: side.commands.iter().map(|c| c.index).collect(),
            candidate_time: if is_single {
                blocks[0].first_time.clone()
            } else {
                None
            },
            blocks,
        });
    }

    for c in &h.commands {
        let (relation, group) = relation_of
            .get(&c.index)
            .copied()
            .unwrap_or(("not_compared", None));
        commands.push(CommandLink {
            index: c.index,
            first_line: c.first_line,
            last_line: c.last_line,
            sha256: c.sha256.clone(),
            relation,
            group,
        });
    }

    let mut findings = Vec::new();
    if h.state != "ok" {
        findings.push(Finding::anomaly(
            "history_anomalies",
            format!(
                "History {} has deviations; links describe the state of the copy.",
                h.source
            ),
        ));
    }
    for r in channels {
        if r.state != "ok" {
            findings.push(Finding::anomaly(
                "channel_anomalies",
                format!(
                    "Copy {} has deviations ({} incomplete or conflicting blocks not compared).",
                    r.source,
                    r.blocks_total - r.complete
                ),
            ));
        }
    }
    for g in out_groups.iter().filter(|g| g.relation == "ambiguous") {
        findings.push(Finding::info(
            "same_text_not_paired",
            format!(
                "Group {}: {} history commands ({}) and {} 4104 blocks with the same text; no pair or time indicated.",
                g.index,
                g.history_commands.len(),
                g.history_commands
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                g.blocks.len()
            ),
        ));
    }
    for g in out_groups.iter().filter(|g| g.matched_by == "normalized") {
        findings.push(Finding::info(
            "matched_after_normalization",
            format!(
                "Group {}: texts match only after normalizing line endings and trailing whitespace.",
                g.index
            ),
        ));
    }
    let seq: Vec<(usize, Option<&str>)> = out_groups
        .iter()
        .filter(|g| g.relation == "single")
        .map(|g| (g.history_commands[0], g.candidate_time.as_deref()))
        .collect();
    let mut seq = seq;
    seq.sort_by_key(|x| x.0);
    let conflicts = order_conflicts(&seq);
    for (a, b) in &conflicts {
        findings.push(Finding::info(
            "order_differs",
            format!(
                "Command {b} follows command {a} in history, but its only 4104 candidate has an earlier time; one of the candidates may belong to a different execution."
            ),
        ));
    }
    if not_compared_h > 0 {
        findings.push(Finding::info(
            "history_not_compared",
            format!("{not_compared_h} history commands without a closed continuation were left out of the comparison."),
        ));
    }

    let anomalies = h.state != "ok" || channels.iter().any(|r| r.state != "ok");
    LinkReport {
        schema: LINK_SCHEMA,
        state: if anomalies { "anomalies" } else { "ok" },
        history: HistoryRef {
            source: h.source.clone(),
            sha256: h.sha256.clone(),
            state: h.state,
            host_name: h.host_name.clone(),
            command_count: h.command_count,
            not_compared: not_compared_h,
        },
        channels: refs,
        history_time_basis: "none",
        groups_total: out_groups.len(),
        single,
        ambiguous,
        history_only,
        channel_only,
        order_conflicts: conflicts.len(),
        groups: out_groups,
        commands,
        findings,
        limitations: LIMITATIONS,
    }
}

/// PS-04 over a history copy and one or more EVTX copies.
pub fn link(history_path: &Path, evtx: &[&Path]) -> Result<LinkReport> {
    let h = history::history(history_path, false)?;
    let mut channels = Vec::new();
    for p in evtx {
        channels.push(scriptblock::scriptblocks(p, false)?);
    }
    let mut r = link_reports(&h, &channels);
    if channels.iter().any(|c| c.state == "rejected") {
        r.state = "anomalies";
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::sample;
    use crate::evtx::scriptblock::build::{P, ps_records};

    const A: &str = "6f1c4bb2-1f0e-4f43-9b2a-3c0d8a5e7b11";
    const B: &str = "0a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d";
    const C: &str = "11111111-2222-4333-8444-555555555555";
    const D: &str = "99999999-8888-4777-8666-555555555555";

    fn p<'a>(record: u64, id: &'a str, text: &'a str) -> P<'a> {
        P {
            record,
            computer: "LAB-01",
            id,
            number: 1,
            total: 1,
            text,
            path: "",
        }
    }

    fn evtx(parts: &[P]) -> Vec<u8> {
        let mut f = sample::file_header(1, parts.len() as u64 + 1, 0);
        f.extend(sample::chunk_of(&ps_records(parts)));
        f
    }

    fn hist(text: &str) -> HistoryReport {
        history::describe(Path::new("ConsoleHost_history.txt"), text.as_bytes(), false)
    }

    #[test]
    fn identical_texts_without_time_are_not_paired() {
        let d = sample::dir("ps-link-same");
        // The same command twice in the history and twice in the channel.
        let ev = sample::write(
            &d,
            "ps.evtx",
            &evtx(&[
                p(1, A, "Get-Process"),
                p(2, B, "Get-Process"),
                p(3, C, "Get-Date"),
            ]),
        );
        let h = d.0.join("ConsoleHost_history.txt");
        std::fs::write(
            &h,
            "Get-Process\r\nGet-Date\r\nGet-Process\r\nGet-Service\r\n",
        )
        .unwrap();
        let r = link(&h, &[ev.as_path()]).unwrap();
        assert_eq!(r.schema, LINK_SCHEMA);
        assert_eq!(r.state, "ok", "{:?}", r.findings);
        assert_eq!(r.history_time_basis, "none");
        assert_eq!((r.groups_total, r.single, r.ambiguous), (2, 1, 1));
        assert_eq!((r.history_only, r.channel_only), (1, 0));
        let g = &r.groups[0];
        assert_eq!(g.relation, "ambiguous");
        assert_eq!(g.history_commands, vec![1, 3]);
        assert_eq!(g.blocks.len(), 2);
        assert_eq!(g.candidate_time, None, "no time for an ambiguous group");
        assert_eq!(g.text_sha256, sha("Get-Process"));
        assert_eq!(g.matched_by, "exact");
        let s = &r.groups[1];
        assert_eq!(
            (s.relation, s.history_commands.clone()),
            ("single", vec![2])
        );
        assert_eq!(s.blocks[0].script_block_id, C);
        assert!(s.candidate_time.is_some());
        let rel: Vec<_> = r.commands.iter().map(|c| c.relation).collect();
        assert_eq!(rel, ["ambiguous", "single", "ambiguous", "history_only"]);
        assert_eq!(r.commands[0].group, Some(1));
        assert_eq!(r.commands[3].group, None);
        assert!(r.findings.iter().any(|f| f.code == "same_text_not_paired"));
    }

    #[test]
    fn one_side_repeated_is_still_ambiguous() {
        // Two history lines, one block: neither line gets the block.
        let h = hist("Get-Item C:\\lab\nGet-Item C:\\lab\n");
        let d = sample::dir("ps-link-one");
        let ev = sample::write(&d, "a.evtx", &evtx(&[p(1, A, "Get-Item C:\\lab")]));
        let c = scriptblock::scriptblocks(&ev, false).unwrap();
        let r = link_reports(&h, &[c]);
        assert_eq!((r.single, r.ambiguous), (0, 1));
        assert!(r.commands.iter().all(|c| c.relation == "ambiguous"));
        assert_eq!(r.groups[0].candidate_time, None);
        // One history line, the same block in two channel copies.
        let h = hist("Get-Item C:\\lab\n");
        let c1 = scriptblock::scriptblocks(&ev, false).unwrap();
        let c2 = scriptblock::scriptblocks(&ev, false).unwrap();
        let r = link_reports(&h, &[c1, c2]);
        assert_eq!((r.single, r.ambiguous), (0, 1));
        assert_eq!(r.groups[0].blocks.len(), 2);
        assert_eq!(
            (r.groups[0].blocks[0].channel, r.groups[0].blocks[1].channel),
            (0, 1)
        );
    }

    #[test]
    fn multiline_command_matches_after_line_ending_normalisation() {
        let h = hist("Get-ChildItem `\r\n  -Recurse\r\nGet-Date\r\n");
        assert_eq!(h.commands[0].text, "Get-ChildItem \n  -Recurse");
        let d = sample::dir("ps-link-norm");
        let ev = sample::write(
            &d,
            "a.evtx",
            &evtx(&[
                p(1, A, "Get-ChildItem \r\n  -Recurse\r\n"),
                p(2, B, "Get-Date"),
                p(3, D, "Write-Output 'tylko w kanale'"),
            ]),
        );
        let r = link_reports(&h, &[scriptblock::scriptblocks(&ev, false).unwrap()]);
        assert_eq!((r.single, r.ambiguous, r.channel_only), (2, 0, 1));
        assert_eq!(r.groups[0].matched_by, "normalized");
        assert_eq!(r.groups[1].matched_by, "exact");
        assert!(
            r.findings
                .iter()
                .any(|f| f.code == "matched_after_normalization")
        );
        assert_eq!(r.order_conflicts, 0);
    }

    #[test]
    fn cut_continuation_is_not_compared() {
        let h = hist("Get-Date\nGet-ChildItem `\n");
        let d = sample::dir("ps-link-cut");
        let ev = sample::write(&d, "a.evtx", &evtx(&[p(1, A, "Get-ChildItem ")]));
        let r = link_reports(&h, &[scriptblock::scriptblocks(&ev, false).unwrap()]);
        assert_eq!(r.history.not_compared, 1);
        assert_eq!(r.commands[1].relation, "not_compared");
        assert_eq!(r.state, "anomalies", "history has a cut continuation");
        assert!(r.findings.iter().any(|f| f.code == "history_anomalies"));
        assert!(r.findings.iter().any(|f| f.code == "history_not_compared"));
    }

    #[test]
    fn incomplete_block_is_not_compared_and_marks_the_channel() {
        let h = hist("Get-Date\n");
        let d = sample::dir("ps-link-inc");
        let mut part = p(1, A, "Get-Date");
        part.total = 2;
        let ev = sample::write(&d, "a.evtx", &evtx(&[part]));
        let c = scriptblock::scriptblocks(&ev, false).unwrap();
        assert_eq!(c.incomplete, 1);
        let r = link_reports(&h, &[c]);
        assert_eq!((r.single, r.history_only), (0, 1));
        assert_eq!(r.channels[0].not_compared, 1);
        assert_eq!(r.state, "anomalies");
    }

    #[test]
    fn order_conflicts_are_found_between_single_candidates() {
        let t1 = "2026-12-18T08:00:00.0000000Z";
        let t2 = "2026-12-18T09:00:00.0000000Z";
        assert!(order_conflicts(&[(1, Some(t1)), (2, Some(t2))]).is_empty());
        assert!(order_conflicts(&[(1, Some(t1)), (2, Some(t1))]).is_empty());
        assert_eq!(
            order_conflicts(&[(1, Some(t2)), (4, Some(t1))]),
            vec![(1, 4)]
        );
        assert!(order_conflicts(&[(1, Some(t2)), (2, None), (3, Some(t2))]).is_empty());
        // A time in another form is not compared.
        assert!(order_conflicts(&[(1, Some(t2)), (2, Some("2026-12-18"))]).is_empty());
    }

    #[test]
    fn missing_files_are_errors() {
        let d = sample::dir("ps-link-miss");
        let h = d.0.join("brak.txt");
        assert!(link(&h, &[]).is_err());
        std::fs::write(&h, "Get-Date\n").unwrap();
        let ev = d.0.join("brak.evtx");
        assert!(link(&h, &[ev.as_path()]).is_err());
        let r = link(&h, &[]).unwrap();
        assert_eq!((r.history_only, r.groups_total), (1, 0));
    }
}
