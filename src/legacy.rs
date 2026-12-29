//! Fixed phrases that builds before lab.374 stored in Polish. A saved package
//! repeats them in fields that the check derives again, so they are read as the
//! current wording. The files and their checksums stay as they were recorded.
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

const FIELDS: [&str; 9] = [
    "error",
    "status",
    "list_status",
    "product_class",
    "permissions",
    "duration_basis",
    "space_basis",
    "expected_changes",
    "reason",
];

const PHRASES: &[(&str, &str)] = &[
    ("Przerwano kopiowanie", "Copying interrupted"),
    (
        "Nie rozpoczęto po zatrzymaniu sesji",
        "Not started after the session was stopped",
    ),
    (
        "Dostęp do lokalnego API Windows i zapis w celu. Ograniczenia konta mogą zawęzić wynik.",
        "Access to the local Windows API and writing to the destination. Account restrictions may narrow the result.",
    ),
    (
        "Zależy od liczby wpisów tabeli, prób odczytu i zapisu kopii.",
        "Depends on the number of table entries, read attempts, and writing the copy.",
    ),
    (
        "Zależy od odpowiedzi systemu, zapisu i kontroli kopii.",
        "Depends on system responses, writing, and checking the copy.",
    ),
    (
        "Wywołania systemowe, obciążenie procesora i pamięci, możliwy zapis w dziennikach. Nowe pliki w celu.",
        "System calls, processor and memory load, possible log entries. New files in the destination.",
    ),
    (
        "Odczyt pliku i metadanych oraz zapis w celu. Odczyt listy uprawnień wymaga READ_CONTROL.",
        "Reading the file and metadata and writing to the destination. Reading the permission list requires READ_CONTROL.",
    ),
    (
        "Zależy od rozmiaru, szybkości odczytu i zapisu, ponowień oraz kontroli kopii.",
        "Depends on size, read and write speed, retries, and checking the copy.",
    ),
    (
        "Możliwa zmiana czasu dostępu, pamięci podręcznej i dzienników. Nowe pliki w celu.",
        "Access time, cache, and logs may change. New files in the destination.",
    ),
    (
        "Kopia o rozmiarze z planu oraz pliki planu i manifestu. W sesji dolicz metadane wspólne i zapas. Raport osobno.",
        "A copy of the size in the plan, plus the plan and manifest files. In a session, add shared metadata and a margin. Report is separate.",
    ),
    ("stacja robocza", "workstation"),
    ("kontroler domeny", "domain controller"),
    ("serwer", "server"),
    ("Brak klucza", "Key missing"),
    ("Odmowa dostępu", "Access denied"),
    ("Pusty klucz", "Empty key"),
    ("Odczytano wartości", "Values read"),
    ("Odmowa podczas odczytu", "Access denied during the read"),
    ("Przekroczony bufor", "Buffer exceeded"),
    ("Nie odczytano", "Not read"),
    ("Odczytano listę profili", "Profile list read"),
    ("Brak listy profili", "Profile list missing"),
    (
        "Odmowa dostępu do listy profili",
        "Access denied to the profile list",
    ),
    (
        "Odmowa dostępu do listy profili · luka",
        "Access denied to the profile list · gap",
    ),
    (
        "Lista profili · limit DiFiro · luka",
        "Profile list · DiFiro limit · gap",
    ),
    ("Profil załadowany", "Profile loaded"),
    (
        "Profil niezaładowany · luka · nie montowano",
        "Profile not loaded · gap · not mounted",
    ),
    (
        "Odmowa dostępu do profilu · luka",
        "Access denied to the profile · gap",
    ),
    ("Brak wskazania", "No reference"),
    ("Odwołanie do siebie", "Self-reference"),
    ("Brak rodzica na liście", "Parent not on the list"),
    (
        "Konflikt czasu · późniejszy rodzic",
        "Time conflict · later parent",
    ),
    ("Cykl · pominięto połączenie", "Cycle · link skipped"),
    ("Kandydat wg PPID", "Candidate by PPID"),
];

/// Phrases with a number between two fixed parts.
const CODED: &[([&str; 2], [&str; 2])] = &[
    (
        ["Błąd otwarcia listy profili · kod ", " · luka"],
        ["Profile list open error · code ", " · gap"],
    ),
    (
        ["Przerwana lista profili · kod ", " · luka"],
        ["Profile list interrupted · code ", " · gap"],
    ),
    (
        ["Błąd otwarcia profilu · kod ", " · luka"],
        ["Profile open error · code ", " · gap"],
    ),
];

#[derive(Deserialize)]
struct Head {
    #[serde(default)]
    version: Option<String>,
}

fn phrase(text: &str) -> Option<Cow<'static, str>> {
    if let Some((_, now)) = PHRASES.iter().find(|(old, _)| *old == text) {
        return Some(Cow::Borrowed(now));
    }
    CODED.iter().find_map(|(old, now)| {
        let code = text.strip_prefix(old[0])?.strip_suffix(old[1])?;
        (!code.is_empty() && code.bytes().all(|b| b.is_ascii_digit()))
            .then(|| Cow::Owned(format!("{}{code}{}", now[0], now[1])))
    })
}

/// JSON of an older package with its fixed phrases in the current wording.
pub(crate) fn current(raw: &[u8]) -> Cow<'_, [u8]> {
    let older = serde_json::from_slice::<Head>(raw)
        .ok()
        .and_then(|h| h.version)
        .and_then(|v| crate::lab_revision(&v).ok())
        .is_some_and(|v| v < crate::CURRENT_PAGES);
    match std::str::from_utf8(raw) {
        Ok(text) if older => Cow::Owned(rewrite(text, false).into_bytes()),
        _ => Cow::Borrowed(raw),
    }
}

/// The recorded facts of an older package without their wording. `summary` only
/// retells the other fields of its record.
pub(crate) fn plain(raw: &[u8]) -> Option<String> {
    std::str::from_utf8(raw).ok().map(|t| rewrite(t, true))
}

pub(crate) fn same<T: Serialize>(saved: &T, derived: &T) -> crate::Result<bool> {
    Ok(plain(&serde_json::to_vec(saved)?) == plain(&serde_json::to_vec(derived)?))
}

fn rewrite(text: &str, facts: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut field = "";
    while let Some(start) = rest.find('"') {
        let body = &rest[start + 1..];
        let mut escaped = false;
        let Some(end) = body.bytes().position(|b| {
            let last = b == b'"' && !escaped;
            escaped = b == b'\\' && !escaped;
            last
        }) else {
            break;
        };
        let (value, after) = (&body[..end], &body[end + 1..]);
        out.push_str(&rest[..=start]);
        if after.trim_start().starts_with(':') {
            field = value;
            out.push_str(value);
        } else if facts && field == "summary" {
            field = "";
        } else {
            let now = FIELDS.contains(&field).then(|| phrase(value)).flatten();
            out.push_str(now.as_deref().unwrap_or(value));
            field = "";
        }
        out.push('"');
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_fixed_phrases_of_older_packages_change() {
        let old = r#"{"version":"0.1.0-lab.373","error":"Przerwano kopiowanie","case_id":"serwer",
"layout":{"product_class":"serwer","status":"Błąd otwarcia profilu · kod 1450 · luka","name":"a\\\"serwer"}}"#;
        let now = String::from_utf8(current(old.as_bytes()).into_owned()).unwrap();
        assert_eq!(
            now,
            r#"{"version":"0.1.0-lab.373","error":"Copying interrupted","case_id":"serwer",
"layout":{"product_class":"server","status":"Profile open error · code 1450 · gap","name":"a\\\"serwer"}}"#
        );
        let new = old.replace("lab.373", "lab.374");
        assert_eq!(&*current(new.as_bytes()), new.as_bytes());
        for other in [r#"{"error":"Przerwano kopiowanie"}"#, "not json"] {
            assert_eq!(&*current(other.as_bytes()), other.as_bytes());
        }
        let facts = |s: &str| plain(s.as_bytes()).unwrap();
        assert_eq!(
            facts(r#"{"summary":"Baza","pid":88,"reason":"Kandydat wg PPID"}"#),
            facts(r#"{"summary":"Base","pid":88,"reason":"Candidate by PPID"}"#)
        );
        assert_ne!(
            facts(r#"{"summary":"a","pid":88}"#),
            facts(r#"{"summary":"a","pid":89}"#)
        );
        assert!(phrase("Błąd otwarcia profilu · kod x · luka").is_none());
    }
}
