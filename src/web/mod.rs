//! Browser artefacts (batch WEB). Every SQLite database is read through the
//! WEB-02 reader (`sqlite::set::load`), so rows come from exactly the bytes
//! whose SHA-256 the report gives, in the newest committed view.
//!
//! Profiles are numbered P1, P2, … in the order the folders were given.
//! Every record key starts with the profile ID (`P1/history/visits/7`), so
//! two profiles with the same row IDs never mix.
//!
//! Mode "metadata without secrets" (user decision 2026-12-18): values of
//! query or fragment parameters that commonly carry credentials, and the
//! password part of a URL, are replaced with [`MASK`]; the names of the
//! replaced parameters stay in the record.
use crate::evtx::Finding;
use crate::sqlite::{self, Pager, SchemaEntry, TableRows, Value, set};
use std::path::Path;

pub mod canary;
pub mod columns;
pub mod cookies;
#[cfg(test)]
mod corpus;
pub mod downloads;
pub mod extension_rules;
pub mod firefox;
pub mod firefox_dl;
pub mod lifecycle;
pub mod link;
pub mod logins;
pub mod packages;
pub mod permissions;
pub mod profile;
mod profile_report;
mod profile_version;
pub(crate) use profile_version::addon_index;
pub mod secret_sums;
pub mod sources;
pub mod visits;
pub mod webmail;

pub(crate) fn cell<'a>(t: &TableRows, row: &'a [Value], name: &str) -> Option<&'a Value> {
    t.col(name).and_then(|i| row.get(i))
}

pub(crate) fn int(t: &TableRows, row: &[Value], name: &str) -> Option<i64> {
    cell(t, row, name).and_then(Value::as_i64)
}

pub(crate) fn text(t: &TableRows, row: &[Value], name: &str) -> Option<String> {
    cell(t, row, name)
        .and_then(Value::as_text)
        .map(str::to_owned)
}

/// Damage and short-record notes of one table.
pub(crate) fn damage(name: &str, t: &TableRows, f: &mut Vec<Finding>) {
    if !t.errors.is_empty() {
        f.push(Finding::anomaly(
            "table_damage",
            format!(
                "Table {name}: {} tree or record errors; rows are a lower bound",
                t.errors.len()
            ),
        ));
    }
    if t.short_rows > 0 {
        f.push(Finding::info(
            "short_rows",
            format!(
                "Table {name}: {} records shorter than declared (columns added later), missing values as NULL",
                t.short_rows
            ),
        ));
    }
}

/// A Chromium History copy opened through WEB-02, newest committed view.
pub(crate) struct History<'a> {
    pub view: &'static str,
    pub pager: Pager<'a>,
    pub enc: &'static str,
    pub entries: Vec<SchemaEntry>,
    pub version: Option<i64>,
}

impl History<'_> {
    pub fn table(&self, name: &str) -> Option<TableRows> {
        sqlite::read_table(&self.pager, self.enc, &self.entries, name)
    }
}

/// Opens the newest view of a loaded copy and notes database state and
/// schema damage under `label`. `None` for a rejected copy.
pub(crate) fn open_db<'a>(
    l: &'a set::Loaded,
    label: &str,
    f: &mut Vec<Finding>,
) -> Option<History<'a>> {
    let r = &l.report;
    if r.state != "ok" {
        let codes: Vec<_> = r.findings.iter().map(|x| x.code).collect();
        f.push(Finding::anomaly(
            "db_anomalies",
            format!("{label}: WEB-02 read “{}” ({})", r.state, codes.join(", ")),
        ));
    }
    let Some((view, pager)) = l.pager() else {
        f.push(Finding::anomaly(
            "db_rejected",
            format!("{label}: copy rejected by WEB-02, no view to read"),
        ));
        return None;
    };
    let enc = r.header.as_ref().map_or("utf-8", |h| h.text_encoding);
    let (entries, errs) = sqlite::schema(&pager, enc);
    if !errs.is_empty() {
        f.push(Finding::anomaly(
            "schema_damage",
            format!("{label}: {} schema errors", errs.len()),
        ));
    }
    Some(History {
        view,
        pager,
        enc,
        entries,
        version: None,
    })
}

/// Notes a schema version newer than the tested one or a missing version.
pub(crate) fn check_version(label: &str, version: Option<i64>, tested: i64, f: &mut Vec<Finding>) {
    match version {
        Some(v) if v > tested => f.push(Finding::anomaly(
            "schema_newer",
            format!(
                "{label}: schema version {v} is newer than the tested {tested}; columns read by name"
            ),
        )),
        None => f.push(Finding::anomaly(
            "schema_version_missing",
            format!("{label}: no recorded schema version"),
        )),
        _ => {}
    }
}

/// Opens the view of a loaded History copy and notes database state,
/// schema damage and schema version. `None` for a rejected copy.
pub(crate) fn open_history<'a>(l: &'a set::Loaded, f: &mut Vec<Finding>) -> Option<History<'a>> {
    let mut h = open_db(l, "History", f)?;
    let (version, _) = profile::meta_versions(&h.pager, h.enc, &h.entries);
    check_version("History", version, profile::CHROMIUM_HISTORY_TESTED, f);
    h.version = version;
    Some(h)
}

/// Firefox schema version: SQLite header user_version, 0 when unset.
pub(crate) fn user_version(l: &set::Loaded) -> Option<i64> {
    l.report
        .header
        .as_ref()
        .map(|h| i64::from(h.user_version))
        .filter(|&v| v > 0)
}

/// Replacement for a value left out under "metadata without secrets".
pub const MASK: &str = "[redacted]";

/// Parameter names whose values are left out of URLs (lower case). Names
/// that contain "token", "password" or "secret" are left out as well.
pub const SECRET_PARAMS: &[&str] = &[
    "access_token",
    "id_token",
    "refresh_token",
    "code",
    "token",
    "password",
    "passwd",
    "pwd",
    "pass",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "key",
    "sig",
    "signature",
    "auth",
    "authorization",
    "session",
    "sessionid",
    "session_id",
    "sid",
    "jwt",
    "otp",
    "ticket",
    "samlresponse",
    "samlrequest",
    "assertion",
    "x-amz-signature",
    "x-amz-credential",
    "x-amz-security-token",
    "x-goog-signature",
    "x-goog-credential",
];

fn secret_name(n: &str) -> bool {
    let l = n.to_ascii_lowercase();
    SECRET_PARAMS.contains(&l.as_str())
        || l.contains("token")
        || l.contains("password")
        || l.contains("secret")
}

fn redact_pairs(s: &str, names: &mut Vec<String>) -> String {
    s.split('&')
        .map(|p| match p.split_once('=') {
            Some((n, v)) if !v.is_empty() && secret_name(n) => {
                names.push(n.to_owned());
                format!("{n}={MASK}")
            }
            _ => p.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// The URL with secret-bearing values replaced, and the names replaced
/// ("userinfo:password" for the password part of the authority).
pub fn redact_url(u: &str) -> (String, Vec<String>) {
    let mut names = Vec::new();
    let (rest, frag) = match u.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (u, None),
    };
    let (base, query) = match rest.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    let mut out = base.to_owned();
    if let Some(i) = out.find("://") {
        let start = i + 3;
        let end = out[start..].find('/').map_or(out.len(), |j| start + j);
        let auth = out[start..end].to_owned();
        if let Some(at) = auth.rfind('@') {
            let user = &auth[..at];
            if let Some(c) = user.find(':') {
                let host = &auth[at + 1..];
                out.replace_range(start..end, &format!("{}:{MASK}@{host}", &user[..c]));
                names.push("userinfo:password".into());
            }
        }
    }
    if let Some(q) = query {
        out.push('?');
        out.push_str(&redact_pairs(q, &mut names));
    }
    if let Some(f) = frag {
        out.push('#');
        if f.contains('=') {
            out.push_str(&redact_pairs(f, &mut names));
        } else {
            out.push_str(f);
        }
    }
    (out, names)
}

/// Epoch of Chromium times: microseconds since this instant (UTC).
pub const EPOCH_CHROMIUM: &str = "1601-01-01T00:00:00Z";
/// Epoch of Firefox PRTime: microseconds since this instant (UTC).
pub const EPOCH_UNIX: &str = "1970-01-01T00:00:00Z";
/// 100 ns ticks from 1601-01-01 to 1970-01-01.
const UNIX_TICKS: u64 = 116_444_736_000_000_000;

/// Chromium time (microseconds since 1601-01-01 UTC) as UTC text; `None`
/// for zero, negative or out-of-range values.
pub fn chromium_utc(us: i64) -> Option<String> {
    let us = u64::try_from(us).ok().filter(|&u| u > 0)?;
    crate::clock::utc(us.checked_mul(10)?).ok()
}

/// Firefox PRTime (microseconds since 1970-01-01 UTC) as UTC text; `None`
/// for zero, negative or out-of-range values.
pub fn prtime_utc(us: i64) -> Option<String> {
    let us = u64::try_from(us).ok().filter(|&u| u > 0)?;
    crate::clock::utc(us.checked_mul(10)?.checked_add(UNIX_TICKS)?).ok()
}

fn segments(p: &Path) -> Vec<String> {
    p.to_string_lossy()
        .split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Release 0.185.2.0 left `urls` and `visits` empty after real browsing in
/// the lab. Its own `browser-v1.db` has no SQLite header.
pub(crate) const DDG_HISTORY: &str = "In the tested DuckDuckGo 0.185.2.0 release, the History file held downloads but no visits although pages were opened. The application also has its own browser-v1.db database without a readable SQLite header, which DiFiro does not read. No visits does not prove no browsing.";

/// A path hint only. Match complete parent components, never a substring
/// in a case name or a profile name. Ignore the examiner's outer folders.
pub fn browser_of(p: &Path) -> &'static str {
    let mut parts = segments(p);
    let leaf = parts.pop().unwrap_or_default().to_ascii_lowercase();
    for part in &mut parts {
        part.make_ascii_lowercase();
    }
    let parents: Vec<_> = parts.iter().map(String::as_str).collect();
    let standard = leaf == "default"
        || leaf.strip_prefix("profile ").is_some_and(|id| {
            !id.starts_with('0')
                && id.bytes().all(|b| b.is_ascii_digit())
                && id.parse::<u32>().is_ok()
        });
    match parents.as_slice() {
        [.., "yandex", "yandexbrowser", "user data"] if standard => "yandex",
        [.., "avast software", "browser", "user data"] if standard => "avast-secure",
        [.., "avg", "browser", "user data"] if standard => "avg-secure",
        [.., "comodo", "dragon", "user data"] if standard => "comodo-dragon",
        // Only the older packaged EBWebView layout. A generic WebView
        // directory identifies neither DuckDuckGo nor a browser profile.
        [
            ..,
            "packages",
            "duckduckgo.desktopbrowser_ya2fgkz3nks94",
            "localstate",
            "ebwebview",
        ] if leaf == "default" => "duckduckgo-webview2",
        // Confirmed on release 0.185.2.0, which replaced EBWebView.
        [
            ..,
            "packages",
            "duckduckgo.desktopbrowser_ya2fgkz3nks94",
            "localstate",
            "ddgwebview",
        ] if leaf == "default" => "duckduckgo-cef",
        [.., "google", "chrome", "user data"] => "chrome",
        [.., "google", "chrome beta", "user data"] => "chrome-beta",
        [.., "google", "chrome dev", "user data"] => "chrome-dev",
        [.., "google", "chrome sxs", "user data"] => "chrome-canary",
        [.., "microsoft", "edge", "user data"] => "edge",
        [.., "chromium", "user data"] => "chromium",
        [.., "bravesoftware", "brave-browser", "user data"] => "brave",
        [.., "vivaldi", "user data"] => "vivaldi",
        // Opera can keep History directly in the product directory or in
        // Default. Never infer the edition from "Opera Software" alone.
        [.., "opera software"] => match leaf.as_str() {
            "opera stable" => "opera",
            "opera gx stable" => "opera-gx",
            _ => "unknown",
        },
        [.., "opera software", "opera stable"] if leaf == "default" => "opera",
        [.., "opera software", "opera gx stable"] if leaf == "default" => "opera-gx",
        [.., "mozilla", "firefox", "profiles"] => "firefox",
        [.., "librewolf", "profiles"] => "librewolf",
        [.., "waterfox", "profiles"] => "waterfox",
        [.., "zen", "profiles"] => "zen",
        [.., "moonchild productions", "pale moon", "profiles"] => "pale-moon",
        [.., "torbrowser", "data", "browser"] if leaf == "profile.default" => "tor-browser",
        [.., "thunderbird", "profiles"] => "thunderbird",
        _ => "unknown",
    }
}

/// Account folder name after `Users`, when the path has one. The `Users` nearest to the
/// profile wins (`Users\<konto>\AppData` first, else the last `Users`), so a copy of a
/// profile tree kept under the examiner's own `C:\Users\<konto>` names the copied account.
pub fn user_of(p: &Path) -> Option<String> {
    let s = segments(p);
    let users = |i: &usize| s[*i].eq_ignore_ascii_case("users") && i + 1 < s.len();
    let i = (0..s.len())
        .rev()
        .filter(users)
        .find(|i| {
            s.get(i + 2)
                .is_some_and(|a| a.eq_ignore_ascii_case("appdata"))
        })
        .or_else(|| (0..s.len()).rev().find(users))?;
    s.get(i + 1).cloned()
}

/// Last folder of the path (Default, Profile 1, xxxx.default-release).
pub fn profile_name(p: &Path) -> String {
    segments(p).pop().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_keeps_names_and_hides_values() {
        let (u, n) = redact_url(
            "https://a.example/cb?state=x&code=SEKRET1&lang=pl#access_token=SEKRET2&t=1",
        );
        assert_eq!(
            u,
            "https://a.example/cb?state=x&code=[redacted]&lang=pl#access_token=[redacted]&t=1"
        );
        assert_eq!(n, ["code", "access_token"]);
        let (u, n) = redact_url("ftp://jan:SEKRET3@host.example/plik?x=1");
        assert_eq!(u, "ftp://jan:[redacted]@host.example/plik?x=1");
        assert_eq!(n, ["userinfo:password"]);
        let (u, n) = redact_url("https://b.example/?My_Token=SEKRET4&AWS=1&X-Amz-Signature=ab");
        assert!(!u.contains("SEKRET4") && !u.contains("=ab"), "{u}");
        assert_eq!(n, ["My_Token", "X-Amz-Signature"]);
        let plain = "https://c.example/a/b?q=kot#sekcja";
        assert_eq!(redact_url(plain), (plain.to_owned(), vec![]));
        assert_eq!(
            redact_url("https://d.example/?code="),
            ("https://d.example/?code=".into(), vec![])
        );
        assert_eq!(redact_url("https://jan@e.example/").1, Vec::<String>::new());
    }

    #[test]
    fn chromium_time_and_path_parts() {
        // 2026-12-19T03:17:30Z = 13 442 123 850 s after 1601-01-01.
        assert_eq!(
            chromium_utc(13_442_123_850_000_000).as_deref(),
            Some("2026-12-19T03:17:30.0000000Z")
        );
        assert_eq!(
            chromium_utc(13_442_123_850_123_456).as_deref(),
            Some("2026-12-19T03:17:30.1234560Z")
        );
        assert_eq!(chromium_utc(0), None);
        assert_eq!(chromium_utc(-5), None);
        assert_eq!(chromium_utc(i64::MAX), None);
        // The same reference instant in the other epoch gives the same text.
        let unix_us = 13_442_123_850_000_000 - 11_644_473_600_000_000;
        assert_eq!(unix_us, 1_797_650_250_000_000);
        assert_eq!(prtime_utc(unix_us), chromium_utc(13_442_123_850_000_000));
        assert_eq!(
            prtime_utc(1).as_deref(),
            Some("1970-01-01T00:00:00.0000010Z")
        );
        assert_eq!(prtime_utc(0), None);
        assert_eq!(prtime_utc(-1), None);
        assert_eq!(prtime_utc(i64::MAX), None);
        let p = Path::new(r"C:\Users\Jan\AppData\Local\Microsoft\Edge\User Data\Profile 2");
        assert_eq!(browser_of(p), "edge");
        assert_eq!(user_of(p).as_deref(), Some("Jan"));
        assert_eq!(profile_name(p), "Profile 2");
        let f =
            Path::new("/x/Users/ola/AppData/Roaming/Mozilla/Firefox/Profiles/ab.default-release");
        assert_eq!(browser_of(f), "firefox");
        assert_eq!(browser_of(Path::new("/kopia/Default")), "unknown");
        assert_eq!(user_of(Path::new("/kopia/Default")), None);
        // Kopia drzewa profilu w folderze badacza: konto z kopii, nie badacza.
        let k = Path::new(
            r"C:\Users\labtest\AppData\Local\Temp\d\Users\jan\AppData\Local\Google\Chrome\User Data\Default",
        );
        assert_eq!(user_of(k).as_deref(), Some("jan"));
        let k2 = Path::new(r"C:\Users\labtest\sprawa\Users\ola\Profil");
        assert_eq!(user_of(k2).as_deref(), Some("ola"));
        assert_eq!(user_of(Path::new(r"C:\dane\Users")), None);
    }
}
