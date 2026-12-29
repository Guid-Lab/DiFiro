//! Synthetic Linux child. Limit only the second sample, optionally the log too.
use super::*;
use crate::clock;
use std::cell::Cell;

thread_local! {
    pub(crate) static NEXT: Cell<Option<[u8; 8]>> = const { Cell::new(None) };
}

#[test]
fn second_reading() {
    let mode = std::env::var("DIFIRO_TEST_CLOCK_PIPE").ok();
    let driven = mode.is_some();
    let stop = !driven || mode.as_deref() == Some("stop");
    let broken_log = mode.as_deref() == Some("truncated-log");
    let root = if driven {
        std::path::PathBuf::from("trial")
    } else {
        std::env::temp_dir().join(format!(
            "difiro-clock-write-{}-{}",
            std::process::id(),
            now().unwrap()
        ))
    };
    storage::new_dir(&root).unwrap();
    let base = root.join("inputs");
    storage::new_dir(&base).unwrap();
    let plan = root.join("request.json");
    let out = root.join("session");
    let p = serde_json::json!({"schema":SCHEMA,"plans":[{
        "case_id":"SYNTHETIC","session":"write","operator":"test","host":"lab",
        "authority":"synthetic only","source_id":"CLOCK","source_name":clock::API,
        "size":16,"profile":clock::LIVE
    }]});
    storage::write_new(&plan, &serde_json::to_vec(&p).unwrap()).unwrap();
    let [first, second] =
        [133_801_632_000_000_000u64, 133_801_632_012_345_678].map(u64::to_le_bytes);
    let expected = [first, second].concat();
    storage::write_new(&root.join("expected.bin"), &expected).unwrap();
    let item = out.join("item-0001");
    let payload = item.join("source.bin");
    let mut calls = 0;
    let result = collect_until(&base, &plan, &out, None, None, &mut || {
        calls += 1;
        match calls {
            2 => NEXT.set(Some(first)),
            3 => {
                assert!(NEXT.get().is_none());
                assert_eq!(fs::read(&payload).unwrap(), first);
                if stop {
                    return Some(StopReason::WindowRequest);
                }
                NEXT.set(Some(second));
                RESTORE_BEFORE_LOG.set(!broken_log);
                checkpoint("limit");
            }
            4 if broken_log => checkpoint("restore"),
            _ => {}
        }
        None
    });
    assert_eq!(calls, if stop { 3 } else { 4 });
    assert!(NEXT.get().is_none() && !RESTORE_BEFORE_LOG.get());
    let saved = fs::read(&payload).unwrap();
    assert!(expected.starts_with(&saved) && (8..16).contains(&saved.len()));
    assert!(!item.join("manifest.json").exists());
    if broken_log {
        assert!(result.is_err());
        return;
    }
    let r = result.unwrap();
    assert_eq!((r.matched, r.clock_unconfirmed), (0, 0));
    assert!(r.clock_summaries().next().is_none());
    if stop {
        assert_eq!(r.scope, "batch_stopped");
        assert_eq!((r.failed, r.interrupted), (0, 1));
        assert_eq!(saved, first);
        assert_eq!(r.interrupted_prefix(), Some((8, 16, hash(&first).as_str())));
    } else {
        assert_eq!(r.scope, "batch_incomplete");
        assert_eq!((r.failed, r.interrupted), (1, 0));
    }
    if !driven {
        fs::remove_dir_all(root).unwrap();
    }
}
