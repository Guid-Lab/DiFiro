//! UI-49. What outside services know about a file, asked by its SHA-256 when
//! the user wants it. Only the SHA-256 is sent, never a file, a name or a
//! path. CIRCL hashlookup needs no key; VirusTotal is asked only with the key
//! of the user, which is neither written nor shown.
use super::disk::content::{bytes, sha256_of};
use super::refuse;
use super::win::http;
use crate::Result;
use serde::Serialize;
use serde_json::Value;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const LONGEST_ANSWER: usize = 16 << 20;
/// Names of a file that are shown.
const LONGEST_NAME: usize = 300;

/// Status and body, or a Windows error code.
pub type Fetched = std::result::Result<(u32, Vec<u8>), u32>;

#[derive(Debug, Serialize)]
pub struct Looked {
    pub sha256: String,
    /// The file that was hashed on this computer. It is not sent.
    pub file: Option<String>,
    /// Seconds since 1970, UTC.
    pub asked_at: u64,
    pub answers: Vec<Answer>,
    /// A page with more, for a browser on any computer.
    pub page: String,
}

impl Looked {
    pub fn state(&self) -> &'static str {
        if self.answers.iter().all(|a| a.error.is_none()) {
            "ok"
        } else {
            "incomplete"
        }
    }
}

#[derive(Debug, Default, Serialize, PartialEq)]
pub struct Answer {
    pub service: &'static str,
    pub server: &'static str,
    /// Empty when the service gave no usable answer.
    pub known: Option<bool>,
    pub facts: Facts,
    pub error: Option<String>,
}

type Facts = Vec<(&'static str, String)>;

struct Service {
    name: &'static str,
    server: &'static str,
    path: &'static str,
    facts: fn(&Value) -> Option<Facts>,
}

const CIRCL: Service = Service {
    name: "CIRCL hashlookup",
    server: "hashlookup.circl.lu",
    path: "/lookup/sha256/",
    facts: circl,
};
const VIRUSTOTAL: Service = Service {
    name: "VirusTotal",
    server: "www.virustotal.com",
    path: "/api/v3/files/",
    facts: virustotal,
};

fn sum(what: &str) -> Option<String> {
    let what = what.trim();
    (what.len() == 64 && what.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| what.to_ascii_lowercase())
}

/// Says what is wrong with a key before anything is sent.
pub fn key_problem(key: &str) -> Option<&'static str> {
    let fits = key.len() <= 256 && key.bytes().all(|b| b.is_ascii_alphanumeric());
    (!fits).then_some("A VirusTotal API key has only letters and digits.")
}

/// Resolve the digest locally before asking the operator for consent.
pub fn prepare(what: &str) -> Result<(String, Option<String>)> {
    let (sha256, file) = match sum(what) {
        Some(sum) => (sum, None),
        None if what.trim().is_empty() => return Err(refuse("a SHA-256 or a file is needed")),
        None => (
            sha256_of(Path::new(what.trim())).map_err(|e| refuse(&e))?,
            Some(what.trim().to_owned()),
        ),
    };
    Ok((sha256, file))
}

/// Asks about a SHA-256, or about the file at a path.
pub fn look(what: &str, key: &str) -> Result<Looked> {
    ask(what, key, http::get)
}

fn ask(what: &str, key: &str, get: impl Fn(&str, &str, &str, usize) -> Fetched) -> Result<Looked> {
    let key = key.trim();
    if let Some(why) = key_problem(key) {
        return Err(refuse(why));
    }
    let (sha256, file) = prepare(what)?;
    let one = |service: &Service, headers: &str| {
        let path = format!("{}{sha256}", service.path);
        answer(service, get(service.server, &path, headers, LONGEST_ANSWER))
    };
    let accept = "Accept: application/json\r\n";
    let mut answers = vec![one(&CIRCL, accept)];
    if !key.is_empty() {
        answers.push(one(&VIRUSTOTAL, &format!("{accept}x-apikey: {key}\r\n")));
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    Ok(Looked {
        page: format!("https://www.virustotal.com/gui/file/{sha256}"),
        sha256,
        file,
        asked_at: now.map_or(0, |t| t.as_secs()),
        answers,
    })
}

fn answer(service: &Service, got: Fetched) -> Answer {
    let mut out = Answer {
        service: service.name,
        server: service.server,
        ..Answer::default()
    };
    match got {
        Ok((200, body)) => {
            let facts = serde_json::from_slice::<Value>(&body).ok();
            match facts.as_ref().and_then(service.facts) {
                Some(facts) => (out.known, out.facts) = (Some(true), facts),
                None => out.error = Some("the answer could not be read".into()),
            }
        }
        // A proxy or a sign-in page also answers with 404, in HTML.
        Ok((404, body)) if serde_json::from_slice::<Value>(&body).is_ok_and(|v| v.is_object()) => {
            out.known = Some(false);
        }
        Ok((status, _)) => out.error = Some(refused(status)),
        Err(code) => out.error = Some(cause(code)),
    }
    out
}

pub(super) fn refused(status: u32) -> String {
    match status {
        401 | 403 => format!("the service refused the key or the request (HTTP {status})"),
        407 => "the proxy asks for a sign-in (HTTP 407)".into(),
        429 => "too many questions for now (HTTP 429)".into(),
        300..=399 => format!("the service sent the program elsewhere (HTTP {status})"),
        _ => format!("the service answered with HTTP {status}"),
    }
}

pub(super) fn cause(code: u32) -> String {
    match code {
        http::NO_TLS => {
            "this Windows cannot use TLS 1.2, which the service needs. Look the SHA-256 up on another computer"
                .into()
        }
        http::TOO_LONG => "the answer is too long".into(),
        12002 => "no answer in time".into(),
        12007 => "the name of the server was not found. Is this computer on a network?".into(),
        12029 => "no connection to the server".into(),
        12030 => "the connection was closed".into(),
        12037 | 12038 | 12044 | 12045 | 12157 | 12169 | 12170 | 12175 | 12179 => {
            format!("no secure connection, or its certificate is not trusted (error {code})")
        }
        code => format!("Windows error {code}"),
    }
}

/// Text of a service, cut and without control characters.
fn text(v: &Value) -> Option<String> {
    let text = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    let text: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(LONGEST_NAME)
        .collect();
    let text = text.trim().to_owned();
    (!text.is_empty()).then_some(text)
}

fn chosen(v: &Value, names: &[(&'static str, &str)]) -> Facts {
    names
        .iter()
        .filter_map(|(name, at)| Some((*name, text(v.pointer(at)?)?)))
        .collect()
}

fn circl(v: &Value) -> Option<Facts> {
    v.get("SHA-256").or_else(|| v.get("SHA-1"))?;
    let mut out = chosen(
        v,
        &[
            ("Listed as malicious by", "/KnownMalicious"),
            ("Trust, 0 to 100", "/hashlookup:trust"),
            ("Name", "/FileName"),
            ("Product", "/ProductCode/ProductName"),
            ("Product version", "/ProductCode/ProductVersion"),
            ("Source", "/source"),
            ("Database", "/db"),
        ],
    );
    let size = v.get("FileSize").and_then(text);
    if let Some(size) = size.and_then(|s| s.parse().ok()) {
        out.push(("Size", bytes(size)));
    }
    Some(out)
}

fn virustotal(v: &Value) -> Option<Facts> {
    let file = v.pointer("/data/attributes")?;
    let stats = file.get("last_analysis_stats")?.as_object()?;
    let count = |name: &str| stats.get(name).and_then(Value::as_u64).unwrap_or(0);
    let bad = count("malicious");
    let asked = bad + count("suspicious") + count("undetected") + count("harmless");
    let mut out = vec![
        ("Detected by", format!("{bad} of {asked} engines")),
        ("Suspicious for", format!("{} engines", count("suspicious"))),
    ];
    let time = |name: &str| {
        let seconds = file.get(name)?.as_u64()?;
        super::reading::time(
            seconds
                .checked_add(11_644_473_600)?
                .checked_mul(10_000_000)?,
        )
        .as_str()
        .map(str::to_owned)
    };
    out.extend(time("last_analysis_date").map(|t| ("Last check", t)));
    out.extend(time("first_submission_date").map(|t| ("First seen", t)));
    out.extend(chosen(
        file,
        &[
            (
                "Suggested name of the threat",
                "/popular_threat_classification/suggested_threat_label",
            ),
            ("Name", "/meaningful_name"),
            ("Type", "/type_description"),
        ],
    ));
    Some(out)
}

/// The answers for a person.
pub fn report(looked: &Looked) -> String {
    let mut out = format!("SHA-256\n{}\n", looked.sha256);
    if let Some(file) = &looked.file {
        out += &format!("of {file}\n");
    }
    for a in &looked.answers {
        out += &format!("\n{} ({})\n", a.service, a.server);
        out += &match (&a.error, a.known) {
            (Some(why), _) => {
                let stop = if why.ends_with(['.', '?']) { "" } else { "." };
                format!("No answer: {why}{stop}\n")
            }
            (None, Some(true)) => "The service knows this file.\n".into(),
            (None, _) => {
                "The service does not know this file. This says nothing about it.\n".into()
            }
        };
        for (name, value) in &a.facts {
            out += &format!("{name}: {value}\n");
        }
    }
    out += &format!(
        "\nNo answer proves that a file is safe or harmful.\n\n\
         More in a browser, also on another computer:\n{}\n\n\
         CIRCL hashlookup data: CC BY, https://www.circl.lu/services/hashlookup/",
        looked.page
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const SUM: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    /// Shortened answers in the published form of the services.
    const KNOWN: &str = r#"{"FileName":"eicar.com","FileSize":"68","KnownMalicious":"malshare.com",
        "SHA-256":"275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F",
        "ProductCode":{"ProductName":"Lab\u0007 set","ProductVersion":"1"},"db":"nsrl_legacy",
        "source":"RDS_2025.03.1_android.db","hashlookup:trust":100}"#;
    const REPORT: &str = r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":3,"suspicious":1,
        "undetected":60,"harmless":0,"timeout":2,"type-unsupported":9},"last_analysis_date":1592141610,
        "meaningful_name":"lab.exe","type_description":"Win32 EXE"}}}"#;

    fn fact<'a>(a: &'a Answer, name: &str) -> Option<&'a str> {
        let found = a.facts.iter().find(|(n, _)| *n == name);
        found.map(|(_, v)| v.as_str())
    }

    #[test]
    fn without_a_key_only_the_open_service_gets_the_sum() {
        let sent = RefCell::new(Vec::new());
        let got = ask(&SUM.to_uppercase(), "", |server, path, headers, _| {
            sent.borrow_mut()
                .push(format!("{server}{path} {}", headers.trim()));
            Ok((200, KNOWN.into()))
        })
        .unwrap();
        assert_eq!(
            sent.into_inner(),
            [format!(
                "hashlookup.circl.lu/lookup/sha256/{SUM} Accept: application/json"
            )]
        );
        assert_eq!((got.state(), got.answers.len()), ("ok", 1));
        let a = &got.answers[0];
        assert_eq!(a.known, Some(true));
        assert_eq!(fact(a, "Listed as malicious by"), Some("malshare.com"));
        assert_eq!(fact(a, "Trust, 0 to 100"), Some("100"));
        assert_eq!(fact(a, "Product"), Some("Lab  set"));
    }

    #[test]
    fn a_key_goes_only_to_its_own_service_and_not_into_the_result() {
        let sent = RefCell::new(Vec::new());
        let got = ask(SUM, " abc123 ", |server, _, headers, _| {
            sent.borrow_mut()
                .push((server.to_owned(), headers.contains("x-apikey: abc123\r\n")));
            Ok((
                200,
                if server == CIRCL.server {
                    KNOWN
                } else {
                    REPORT
                }
                .into(),
            ))
        })
        .unwrap();
        assert_eq!(
            sent.into_inner(),
            [
                (CIRCL.server.to_owned(), false),
                (VIRUSTOTAL.server.to_owned(), true)
            ]
        );
        let a = &got.answers[1];
        assert_eq!(fact(a, "Detected by"), Some("3 of 64 engines"));
        assert_eq!(fact(a, "Type"), Some("Win32 EXE"));
        assert!(fact(a, "Last check").unwrap().starts_with("2020-06-14"));
        assert!(!serde_json::to_string(&got).unwrap().contains("abc123"));
        assert!(!report(&got).contains("abc123"));
    }

    #[test]
    fn an_unknown_file_differs_from_no_answer() {
        let one = |fetched: Fetched| {
            let got = ask(SUM, "", |_, _, _, _| fetched.clone()).unwrap();
            (
                got.state(),
                got.answers[0].known,
                got.answers[0].error.is_some(),
            )
        };
        let none = br#"{"message":"Non existing SHA-256"}"#.to_vec();
        assert_eq!(one(Ok((404, none))), ("ok", Some(false), false));
        for bad in [
            Ok((404, b"<html>".to_vec())),
            Ok((200, b"<html>".to_vec())),
            Ok((200, b"{}".to_vec())),
            Ok((302, Vec::new())),
            Ok((429, Vec::new())),
            Err(12007),
            Err(12175),
            Err(http::NO_TLS),
        ] {
            assert_eq!(one(bad), ("incomplete", None, true));
        }
    }

    #[test]
    fn nothing_is_sent_for_a_wrong_key_or_a_missing_file() {
        let never = |_: &str, _: &str, _: &str, _: usize| -> Fetched { panic!("sent") };
        assert!(ask(SUM, "a\r\nHost: x", never).is_err());
        assert!(ask("", "", never).is_err());
        assert!(ask("no-such-file-of-the-lab", "", never).is_err());
    }

    #[test]
    fn a_file_is_hashed_here() {
        let path = std::env::temp_dir().join(format!("difiro-lookup-{}", std::process::id()));
        std::fs::write(&path, b"abc").unwrap();
        let got = ask(&path.to_string_lossy(), "", |_, asked, _, _| {
            assert!(
                asked.ends_with("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            );
            Ok((404, b"{}".to_vec()))
        });
        std::fs::remove_file(&path).unwrap();
        assert!(got.unwrap().file.is_some());
    }
}
