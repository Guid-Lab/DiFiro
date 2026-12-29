use super::*;
use crate::live::page;

const LOGON: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>4688</EventID><Version>2</Version><Level>0</Level><Task>13312</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime='2026-12-20T10:00:00.1234567Z'/><EventRecordID>77</EventRecordID><Correlation/><Execution ProcessID='4' ThreadID='8'/><Channel>Security</Channel><Computer>LAB</Computer><Security/></System><EventData><Data Name='NewProcessName'>C:\a &amp; b.exe</Data><Data Name='CommandLine'>tool --key abc</Data><Data Name='Empty'></Data></EventData></Event>"#;

fn block(id: &str, number: u32, total: u32, text: &str, record: u64) -> String {
    format!(
        "<Event><System><Provider Name='Microsoft-Windows-PowerShell'/><EventID>4104</EventID><TimeCreated SystemTime='2026-12-20T10:00:0{number}Z'/><EventRecordID>{record}</EventRecordID><Channel>{POWERSHELL_LOG}</Channel><Computer>LAB</Computer><Security UserID='S-1-5-21-1'/></System><EventData><Data Name='MessageNumber'>{number}</Data><Data Name='MessageTotal'>{total}</Data><Data Name='ScriptBlockText'>{text}</Data><Data Name='ScriptBlockId'>{{{id}}}</Data><Data Name='Path'></Data></EventData></Event>"
    )
}

#[test]
fn an_event_shows_its_data_without_the_command_line() {
    let report = describe(LOGON).unwrap();
    let data = &report["tables"]["data"];
    assert_eq!(data[0]["name"], "NewProcessName");
    assert_eq!(data[0]["value"], r"C:\a & b.exe");
    assert_eq!(data[1]["value"], xml::COMMAND);
    assert_eq!(data[2]["value"], "");
    let text = report.to_string();
    assert!(!text.contains("--key abc"), "{text}");
    let lines = report["tables"]["xml"].as_array().unwrap();
    assert!(lines[0]["text"].as_str().unwrap().starts_with("<Event"));
    let lines: Vec<&str> = lines.iter().filter_map(|l| l["text"].as_str()).collect();
    assert!(lines.contains(&"    <EventID>4688</EventID>"), "{lines:?}");
    assert!(lines.iter().any(|l| l.contains("a &amp; b.exe")));
    assert_eq!(lines.last(), Some(&"</Event>"));
    let page = page::find("event").unwrap();
    assert_eq!(page.tabs.len(), 2);
}

#[test]
fn broken_xml_is_an_error() {
    for bad in ["", "<a>", "text", "<a></b>"] {
        assert!(xml::parse(bad).is_err(), "{bad}");
    }
    assert!(event("System").is_err());
    assert!(event("System:x").is_err());
}

#[test]
fn the_built_in_rules_find_a_matching_event() {
    let set = ev_rules::parse("built-in", RULES).unwrap();
    let cleared = LOGON
        .replace(
            "Microsoft-Windows-Security-Auditing",
            "Microsoft-Windows-Eventlog",
        )
        .replace("4688", "1102");
    let mut out = Checked::default();
    check(&set, &cleared, &mut out, MAX_ROWS);
    check(&set, LOGON, &mut out, MAX_ROWS);
    check(&set, "<a>", &mut out, MAX_ROWS);
    assert_eq!((out.events, out.unread), (3, 1));
    assert_eq!(out.hits.len(), 1, "{:?}", out.hits);
    assert_eq!(out.hits[0]["record"], 77);
}

#[test]
fn script_blocks_join_their_parts() {
    let mut all = Blocks::new();
    for (n, text) in [(2, "World'"), (1, "Write 'Hello ")] {
        assert!(
            part(
                &mut all,
                &block("AB", n, 2, text, 10 + u64::from(n)),
                MAX_ROWS
            )
            .is_some()
        );
    }
    assert!(part(&mut all, &block("CD", 1, 3, "x", 20), MAX_ROWS).is_some());
    assert!(part(&mut all, LOGON, MAX_ROWS).is_none());
    let whole = &all[&("ab".to_owned(), "LAB".to_owned())];
    assert_eq!(whole.text(), "Write 'Hello World'");
    assert_eq!((whole.missing(), whole.record), (0, 11));
    assert_eq!(all[&("cd".to_owned(), "LAB".to_owned())].missing(), 2);
    assert!(part(&mut all, &block("AB", 1, 2, "other", 30), MAX_ROWS).is_some());
    assert!(all[&("ab".to_owned(), "LAB".to_owned())].conflict);
}

#[test]
fn triage_opens_only_the_two_named_channels() {
    assert_eq!(event_channels(TRIAGE), ["Security", "System"]);
    assert_eq!(event_channels("Application"), ["Application"]);
    assert!(event_channels("").starts_with(MAIN));
    assert!(event_channels("").contains(&POWERSHELL_LOG));
}

fn selected_limit(limit: usize) -> Value {
    json!({"table":"events","source":"Row limit","limit":true,
        "error":format!("Only the newest {limit} events were retained across the selected logs")})
}

#[test]
fn triage_distinguishes_an_exact_fit_from_truncation() {
    let read = |name: &str, n: usize| {
        assert_eq!(n, 3);
        let times = match name {
            "Security" => vec![7, 3],
            "System" => vec![9],
            _ => unreachable!(),
        };
        Ok(times
            .into_iter()
            .map(|time| Event {
                channel: name.into(),
                time,
                record: time,
                ..Event::default()
            })
            .collect())
    };
    let exact = selected_events("Security", 2, read).unwrap();
    assert_eq!(exact["state"], "ok");
    assert_eq!(exact["unread"], json!([]));
    let combined = selected_events(TRIAGE, 2, read).unwrap();
    assert_eq!(combined["state"], "partial");
    assert_eq!(combined["unread"].as_array().unwrap().len(), 1);
    assert_eq!(combined["unread"][0], selected_limit(2));
    let rows = combined["tables"]["events"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["record"], 9);
    assert_eq!(rows[1]["record"], 7);
}

#[test]
fn triage_keeps_access_denial_separate_from_a_full_system_log() {
    let report = selected_events(TRIAGE, 2, |name, n| match name {
        "Security" => Err(IoError::from_raw_os_error(5)),
        "System" => Ok(vec![Event::default(); n]),
        _ => unreachable!(),
    })
    .unwrap();
    assert_eq!(report["state"], "partial");
    assert_eq!(report["unread"].as_array().unwrap().len(), 2);
    assert_eq!(report["unread"][0]["source"], "Security");
    assert_eq!(report["unread"][0]["error"], "access denied");
    assert_eq!(report["unread"][1], selected_limit(2));
    assert_eq!(report["tables"]["events"].as_array().unwrap().len(), 2);
}

#[test]
fn registered_channels_keep_empty_unread_and_limited_separate() {
    let list = |names: &mut Vec<String>| {
        names.extend(["A", "B", "C", "D", "E"].map(str::to_string));
        Ok(())
    };
    let read = |name: &str, n: usize| {
        assert_eq!(n, 3);
        let times = match name {
            "A" => vec![7, 4, 3],
            "B" => vec![8, 7],
            "C" => vec![],
            "D" => return Err(IoError::from_raw_os_error(5)),
            "E" => vec![11],
            _ => unreachable!(),
        };
        Ok(times
            .into_iter()
            .map(|time| Event {
                channel: name.into(),
                record: time,
                time,
                data: vec!["synthetic payload".into()],
                ..Event::default()
            })
            .collect())
    };
    let v = registered_events(list, read, 2).unwrap();
    assert_eq!(v["state"], "partial");
    assert_eq!(v["unread"].as_array().unwrap().len(), 2);
    assert_eq!(v["unread"][0]["source"], "D");
    assert_eq!(
        v["unread"][1],
        json!({
            "table":"events","source":"Row limit","limit":true,
            "error":"Only 2 event headers retained across all channels"
        })
    );
    assert!(!v.to_string().contains("synthetic payload"));
    let logs = &v["tables"]["channels"];
    assert_eq!(logs[0]["state"], "Limited");
    assert_eq!(logs[0]["retained"], 0);
    assert_eq!(logs[1]["retained"], 1);
    assert_eq!(logs[2]["state"], "Empty");
    assert_eq!(logs[3]["state"], "Unread");
    assert_eq!(logs[3]["error"], "access denied");
    assert_eq!(logs[4]["state"], "Read");
    assert_eq!(v["tables"]["events"][0]["log"], "E");
    assert_eq!(v["tables"]["events"][0]["queried_channel"], "E");
    assert_eq!(v["tables"]["events"][1]["log"], "B");
    let grids = page::find("events").unwrap().grids(
        &v,
        REGISTERED,
        &crate::grid::Source::Live {
            read_utc: String::new(),
        },
    );
    assert_eq!(grids.last().unwrap().entries(), 5);
}

#[test]
fn channel_enumeration_is_required_and_an_exact_fit_is_complete() {
    let read = |_: &str, _: usize| Ok(vec![Event::default(); 2]);
    for names in [vec![], vec!["A", "A"]] {
        let v = registered_events(
            |out| {
                out.extend(names.iter().map(|s| s.to_string()));
                Ok(())
            },
            read,
            2,
        )
        .unwrap();
        assert_eq!(v["state"], "partial");
    }
    let partial = registered_events(
        |out| {
            out.push("A".into());
            Err(IoError::from_raw_os_error(5))
        },
        read,
        2,
    )
    .unwrap();
    assert_eq!(partial["state"], "partial");
    assert_eq!(partial["tables"]["channels"][0]["state"], "Read");
    let exact = registered_events(
        |out| {
            out.push("A".into());
            Ok(())
        },
        read,
        2,
    )
    .unwrap();
    assert_eq!(exact["state"], "ok");
    assert_eq!(exact["unread"], json!([]));
    assert_eq!(exact["tables"]["channels"][0]["retained"], 2);
}

#[test]
fn hit_limit_preserves_totals_across_channels() {
    let set = ev_rules::parse("built-in", RULES).unwrap();
    let cleared = LOGON
        .replace(
            "Microsoft-Windows-Security-Auditing",
            "Microsoft-Windows-Eventlog",
        )
        .replace("4688", "1102");
    for (a, b) in [(2, 0), (3, 0), (2, 1), (3, 2)] {
        let mut done = Vec::new();
        for (name, n) in [("A", a), ("B", b)] {
            let mut out = Checked::default();
            for _ in 0..n {
                check(&set, &cleared, &mut out, 2);
            }
            assert_eq!(out.hits.len(), n.min(2));
            done.push((name.into(), Ok(out)));
        }
        let v = hit_report(&set, done, 2).unwrap();
        let hits = &v["tables"]["hits"];
        assert_eq!(hits.as_array().unwrap().len(), 2);
        let rule = v["tables"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["rule"] == hits[0]["rule"])
            .unwrap();
        assert_eq!(rule["hits"], a + b);
        assert_eq!(rule["checked"], a + b);
        if a + b == 2 {
            assert_eq!(v["state"], "ok");
        } else {
            assert_eq!(v["state"], "partial");
            assert_eq!(v["unread"].as_array().unwrap().len(), 1);
            assert_eq!(v["unread"][0]["table"], "hits");
            assert_eq!(v["unread"][0]["limit"], true);
            assert_eq!(
                v["unread"][0]["error"],
                format!("Showing 2 of {} rule hits.", a + b)
            );
        }
    }
}

#[test]
fn block_limit_counts_ids_and_keeps_parts_at_the_boundary() {
    for overflow in [false, true] {
        let mut r = Reading::new("powershell");
        let (blocks, complete) = read_blocks(&mut r, 1, |visit| {
            assert!(visit(block("A", 2, 2, "B", 3)));
            assert!(visit(block("A", 1, 2, "A", 2)));
            if overflow {
                assert!(!visit(block("B", 1, 1, "C", 1)));
            }
            Ok(())
        });
        assert_eq!(complete, !overflow);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks.values().next().unwrap().text(), "AB");
        let v = r.finish().unwrap();
        if overflow {
            assert_eq!(v["state"], "partial");
            assert_eq!(v["unread"][0]["table"], "blocks");
            assert_eq!(v["unread"][0]["limit"], true);
        } else {
            assert_eq!(v["state"], "ok");
        }
    }
}

#[test]
fn damaged_or_unread_blocks_prevent_time_attribution() {
    for documents in [
        vec![block("A", 1, 2, "A", 2)],
        vec![block("A", 1, 1, "A", 2), block("A", 1, 1, "B", 1)],
        vec![block("A", 1, 1, "A", 2), "<bad>".to_owned()],
        vec![block("A", 0, 1, "A", 2)],
        vec![block("A", 2, 1, "A", 2)],
        vec![block("", 1, 1, "A", 2)],
        vec![],
    ] {
        let mut r = Reading::new("powershell");
        let (_, complete) = read_blocks(&mut r, 1, |visit| {
            if documents.is_empty() {
                return Err(IoError::from_raw_os_error(5));
            }
            for doc in documents {
                assert!(visit(doc));
            }
            Ok(())
        });
        assert!(!complete);
        let v = r.finish().unwrap();
        assert_eq!(v["state"], "partial");
        assert_eq!(v["unread"][0]["source"], POWERSHELL_LOG);
        assert!(v["unread"][0]["limit"].is_null());
    }
}

#[test]
fn the_channel_inventory_limit_does_not_count_as_an_unread_log() {
    let report = registered_events(
        |out| {
            out.extend((0..=MAX_ROWS).map(|i| format!("Lab-{i:05}")));
            Ok(())
        },
        |_, _| Ok(Vec::new()),
        2,
    )
    .unwrap();
    assert_eq!(report["state"], "partial");
    assert_eq!(
        report["tables"]["channels"].as_array().unwrap().len(),
        MAX_ROWS
    );
    assert_eq!(
        report["unread"],
        json!([{
            "table":"channels","source":"Row limit","limit":true,
            "error":format!("First {MAX_ROWS} of {} registered channels queried.", MAX_ROWS + 1)
        }])
    );
}
