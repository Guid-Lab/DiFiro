//! RC-10. Bounded repeated reads of a copied original.
//! Only transient read errors are repeated. Before each repeat the source
//! identity, size and write time are checked again. Any change ends the
//! attempt. Every failed read is recorded in order with its cause.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::io;
use std::time::Duration;

/// At most this many repeated reads per copy, counted over both passes.
pub(crate) const LIMIT: usize = 3;
const DELAY_MS: [u64; LIMIT] = [50, 100, 200];

/// One failed read of the original. `attempt` starts at 1 and gives the order.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReadRetry {
    pub attempt: usize,
    /// "copy" for the copy pass, "verify" for the second SHA-256 pass.
    pub pass: String,
    pub offset: usize,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub os_code: Option<i32>,
    pub cause: String,
    pub unix_ns: u128,
}

/// Windows ERROR_LOCK_VIOLATION (33): another handle holds a byte-range lock.
/// A timeout or a would-block result is also temporary. Everything else,
/// including device and access errors, ends the copy at once.
pub(crate) fn transient(e: &io::Error) -> bool {
    #[cfg(windows)]
    if e.raw_os_error() == Some(33) {
        return true;
    }
    matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

pub(crate) struct Retries {
    pub(crate) log: Vec<ReadRetry>,
    pause: fn(Duration),
}

impl Default for Retries {
    fn default() -> Self {
        Self {
            log: Vec::new(),
            pause: std::thread::sleep,
        }
    }
}

impl Retries {
    #[cfg(test)]
    pub(crate) fn without_pause() -> Self {
        Self {
            log: Vec::new(),
            pause: |_| {},
        }
    }

    fn summary(&self) -> String {
        self.log
            .iter()
            .map(|r| {
                let code = r.os_code.map_or_else(|| "none".into(), |c| c.to_string());
                format!(
                    "{}. {} byte {} code {}: {}",
                    r.attempt, r.pass, r.offset, code, r.cause
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Record a failed read at `offset`. Return Ok when the caller may read
    /// again, after the pause and a successful `unchanged` check.
    pub(crate) fn after(
        &mut self,
        error: io::Error,
        offset: usize,
        pass: &str,
        unchanged: &mut dyn FnMut() -> Result<()>,
    ) -> Result<()> {
        if !transient(&error) {
            return Err(error.into());
        }
        let attempt = self.log.len() + 1;
        self.log.push(ReadRetry {
            attempt,
            pass: pass.into(),
            offset,
            os_code: error.raw_os_error(),
            cause: error.to_string(),
            unix_ns: crate::now()?,
        });
        if attempt > LIMIT {
            return Err(Error::Invalid(format!(
                "Source read failed after {LIMIT} retries. Attempts: {}",
                self.summary()
            )));
        }
        (self.pause)(Duration::from_millis(DELAY_MS[attempt - 1]));
        unchanged().map_err(|e| {
            Error::Invalid(format!(
                "Source changed before read retry {attempt}: {e}. Attempts: {}",
                self.summary()
            ))
        })
    }
}

/// Checks a list read back from a manifest.
pub(crate) fn valid(log: &[ReadRetry], bytes: usize, start: u128, end: u128) -> bool {
    log.len() <= LIMIT
        && log.iter().enumerate().all(|(i, r)| {
            r.attempt == i + 1
                && matches!(r.pass.as_str(), "copy" | "verify")
                && r.offset <= bytes
                && (start..=end).contains(&r.unix_ns)
                && !r.cause.is_empty()
                && r.cause.len() <= 512
                && !r.cause.chars().any(char::is_control)
        })
        && log.windows(2).all(|w| {
            w[0].unix_ns <= w[1].unix_ns && (w[0].pass != "verify" || w[1].pass == "verify")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn busy() -> io::Error {
        io::ErrorKind::WouldBlock.into()
    }

    #[test]
    fn transient_errors_are_repeated_in_order() {
        let mut r = Retries::without_pause();
        let mut checks = 0;
        let mut ok = || {
            checks += 1;
            Ok(())
        };
        r.after(busy(), 0, "copy", &mut ok).unwrap();
        r.after(busy(), 65536, "copy", &mut ok).unwrap();
        assert_eq!(checks, 2);
        assert_eq!(
            r.log
                .iter()
                .map(|x| (x.attempt, x.offset))
                .collect::<Vec<_>>(),
            [(1, 0), (2, 65536)]
        );
    }

    #[test]
    fn limit_ends_the_copy_and_keeps_every_cause() {
        let mut r = Retries::without_pause();
        let mut ok = || Ok(());
        for _ in 0..LIMIT {
            r.after(busy(), 7, "copy", &mut ok).unwrap();
        }
        let e = r.after(busy(), 7, "copy", &mut ok).unwrap_err().to_string();
        assert!(e.contains("after 3 retries"), "{e}");
        assert!(e.contains("1. copy") && e.contains("4. copy"), "{e}");
        assert_eq!(r.log.len(), LIMIT + 1);
    }

    #[test]
    fn source_change_stops_before_the_next_read() {
        let mut r = Retries::without_pause();
        let mut changed = || Err(Error::Invalid("metadata changed".into()));
        let e = r.after(busy(), 3, "copy", &mut changed).unwrap_err();
        assert!(
            e.to_string()
                .starts_with("Source changed before read retry 1")
        );
        assert_eq!(r.log.len(), 1);
    }

    #[test]
    fn other_errors_are_not_repeated() {
        let mut r = Retries::without_pause();
        let mut ok = || panic!("no check expected");
        let e = r.after(io::Error::other("dysk"), 0, "copy", &mut ok);
        assert!(matches!(e, Err(Error::Io(_))));
        assert!(r.log.is_empty());
    }

    #[test]
    fn manifest_list_must_be_ordered_and_bounded() {
        let item = |attempt, pass: &str, unix_ns| ReadRetry {
            attempt,
            pass: pass.into(),
            offset: 0,
            os_code: Some(33),
            cause: "blokada".into(),
            unix_ns,
        };
        assert!(valid(&[], 0, 1, 2));
        assert!(valid(&[item(1, "copy", 5), item(2, "verify", 6)], 0, 1, 9));
        assert!(!valid(&[item(2, "copy", 5)], 0, 1, 9));
        assert!(!valid(&[item(1, "verify", 5), item(2, "copy", 6)], 0, 1, 9));
        assert!(!valid(&[item(1, "copy", 50)], 0, 1, 9));
        assert!(!valid(&[item(1, "inny", 5)], 0, 1, 9));
        let mut far = item(1, "copy", 5);
        far.offset = 11;
        assert!(!valid(&[far], 10, 1, 9));
        let four: Vec<_> = (1..=4).map(|i| item(i, "copy", 5)).collect();
        assert!(!valid(&four, 0, 1, 9));
    }
}

#[cfg(test)]
mod manifest_tests {
    use serde_json::{Value, json};
    use std::fs;

    #[test]
    fn manifest_retries_are_anchored_and_checked() {
        let tmp = std::env::temp_dir().join(format!(
            "difiro-rc10-manifest-{}-{}",
            std::process::id(),
            crate::now().unwrap()
        ));
        fs::create_dir(&tmp).unwrap();
        let (src, plan, out) = (tmp.join("a"), tmp.join("plan.json"), tmp.join("out"));
        fs::write(&src, [1u8; 10]).unwrap();
        fs::write(
            &plan,
            serde_json::to_vec(&json!({"case_id":"lab","session":"s","operator":"test",
                "host":"lab","authority":"lab","source_id":"a","source_name":"a","size":10,
                "profile":crate::modules::RAW}))
            .unwrap(),
        )
        .unwrap();
        let first = crate::capture(&src, &plan, &out).unwrap();
        assert!(first.manifest.read_retries.is_empty());
        let raw = fs::read(out.join("manifest.json")).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("read_retries"));
        let base: Value = serde_json::from_slice(&raw).unwrap();
        let start = base["started_unix_ns"].as_u64().unwrap();
        let entry = json!({"attempt":1,"pass":"copy","offset":0,"os_code":33,
            "cause":"blokada zakresu","unix_ns":start});
        let check = |edit: &dyn Fn(&mut Value)| {
            let mut v = base.clone();
            edit(&mut v);
            let bytes = serde_json::to_vec(&v).unwrap();
            fs::remove_file(out.join("manifest.json")).unwrap();
            fs::write(out.join("manifest.json"), &bytes).unwrap();
            crate::verify(&out, &crate::hash(&bytes)).map(|_| ())
        };
        for (key, value, why) in [
            ("version", "0.1.0-lab.999", "Unsupported DiFiro version"),
            ("version", "9.0.0", "Unsupported DiFiro version"),
            ("schema", "difiro.lab/2", "Unsupported package format"),
        ] {
            let e = check(&|v: &mut Value| v[key] = json!(value)).unwrap_err();
            assert!(e.to_string().contains(why), "{e}");
        }
        let with = |list: Value| move |v: &mut Value| v["read_retries"] = list.clone();
        check(&with(json!([entry.clone()]))).unwrap();
        let mut second = entry.clone();
        second["attempt"] = json!(2);
        let e = check(&with(json!([second]))).unwrap_err().to_string();
        assert!(e.contains("read retries"), "{e}");
        let mut extra = entry.clone();
        extra["note"] = json!("x");
        assert!(check(&with(json!([extra]))).is_err());
        let mut missing = entry.clone();
        missing.as_object_mut().unwrap().remove("os_code");
        assert!(check(&with(json!([missing]))).is_err());
        let old = entry.clone();
        let e = check(&move |v: &mut Value| {
            v["read_retries"] = json!([old.clone()]);
            v["version"] = json!("0.1.0-lab.102");
            v.as_object_mut().unwrap().remove("impact");
        })
        .unwrap_err()
        .to_string();
        assert!(e.contains("read retries"), "{e}");
        check(&|_| {}).unwrap();
        fs::remove_dir_all(tmp).unwrap();
    }
}
