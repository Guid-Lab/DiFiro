//! Creation hint and extension index from local preference copies.
//! Chromium 848a3597aa37af670985da04334bd55d89b8b5c2, chrome/common/pref_names.h
//! and chrome/browser/profiles/chrome_version_service.cc. No vendor code.
use serde::de::{Deserialize, Deserializer, Error, IgnoredAny, MapAccess, Visitor};
use std::fmt;
use std::marker::PhantomData;

trait Field {
    const NAME: &'static str;
}
struct Profile;
impl Field for Profile {
    const NAME: &'static str = "profile";
}
struct Created;
impl Field for Created {
    const NAME: &'static str = "created_by_version";
}

// Accept objects only, reject repeated keys on the selected path (including
// escaped spellings), and skip unrelated preferences without retaining them.
struct Pick<F, T>(Option<T>, PhantomData<F>);
impl<'de, F: Field, T: Deserialize<'de>> Visitor<'de> for Pick<F, T> {
    type Value = Self;
    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("object")
    }
    fn visit_map<A: MapAccess<'de>>(mut self, mut fields: A) -> Result<Self, A::Error> {
        while let Some(key) = fields.next_key::<String>()? {
            if key == F::NAME {
                if self.0.is_some() {
                    return Err(A::Error::duplicate_field(F::NAME));
                }
                self.0 = Some(fields.next_value()?);
            } else {
                fields.next_value::<IgnoredAny>()?;
            }
        }
        Ok(self)
    }
}
impl<'de, F: Field, T: Deserialize<'de>> Deserialize<'de> for Pick<F, T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_map(Self(None, PhantomData))
    }
}

pub(super) fn parse(bytes: &[u8]) -> (&'static str, Option<String>) {
    type Preferences = Pick<Profile, Pick<Created, String>>;
    let Ok(json) = std::str::from_utf8(bytes) else {
        return ("invalid", None);
    };
    let Ok(data) = serde_json::from_str::<Preferences>(json) else {
        return ("invalid", None);
    };
    let Some(value) = data.0.and_then(|group| group.0) else {
        return ("missing", None);
    };
    if value == "1.0.0.0" {
        return ("default", None);
    }
    let mut parts = value.split('.');
    for i in 0..4 {
        let Some(part) = parts.next() else {
            return ("invalid", None);
        };
        if !part.bytes().all(|c| c.is_ascii_digit())
            || part.parse::<u32>().is_err()
            || (part.starts_with('0') && (i == 0 || part.len() > 1))
        {
            return ("invalid", None);
        }
    }
    if parts.next().is_some() {
        return ("invalid", None);
    }
    ("declared", Some(value))
}

struct Extensions;
struct Settings;
impl Field for Extensions {
    const NAME: &'static str = "extensions";
}
impl Field for Settings {
    const NAME: &'static str = "settings";
}

struct Count(usize);
impl<'de> Deserialize<'de> for Count {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Index;
        impl<'de> Visitor<'de> for Index {
            type Value = Count;
            fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.write_str("extension index")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Count, A::Error> {
                let mut ids = std::collections::BTreeSet::new();
                while let Some(id) = entries.next_key::<String>()? {
                    if ids.len() >= super::sources::ROWS_MAX
                        || id.is_empty()
                        || id.chars().count() > 64
                        || !ids.insert(id)
                    {
                        return Err(A::Error::custom("invalid or ambiguous extension index"));
                    }
                    // Count keys only. WEB-12 separately checks the entry values.
                    entries.next_value::<IgnoredAny>()?;
                }
                Ok(Count(ids.len()))
            }
        }
        d.deserialize_map(Index)
    }
}

pub(super) fn extension_count(bytes: &[u8]) -> Result<Option<usize>, serde_json::Error> {
    type Prefs = Pick<Extensions, Pick<Settings, Count>>;
    let json = std::str::from_utf8(bytes).map_err(serde_json::Error::custom)?;
    let data = serde_json::from_str::<Prefs>(json)?;
    Ok(data.0.and_then(|group| group.0).map(|c| c.0))
}

// Firefox 2161b67e58b2690b3e1697004a1fffe44f13d2c0, XPIDatabase.sys.mjs.
// Use positions, not IDs, as record keys. Distinct locations can share IDs.
// Non-object rows remain recoverable in WEB-12, but invalidate the count.
struct Addons;
impl Field for Addons {
    const NAME: &'static str = "addons";
}
struct Schema;
impl Field for Schema {
    const NAME: &'static str = "schemaVersion";
}

struct Id;
impl Field for Id {
    const NAME: &'static str = "id";
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Addon {
    Entry(Pick<Id, String>),
    Other(serde_json::Value),
}

struct Rows(Option<usize>);
impl<'de> Visitor<'de> for Rows {
    type Value = Self;
    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("addons array")
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self, A::Error> {
        let mut valid = true;
        let mut count = 0;
        while let Some(row) = seq.next_element::<Addon>()? {
            count += 1;
            if count > super::sources::ROWS_MAX {
                return Err(A::Error::custom("addon limit"));
            }
            match row {
                Addon::Entry(Pick(Some(id), _))
                    if !id.trim().is_empty() && id.chars().count() <= 256 => {}
                Addon::Other(v) if !v.is_object() => valid = false,
                _ => return Err(A::Error::custom("missing or ambiguous addon id")),
            }
        }
        Ok(Rows(valid.then_some(count)))
    }
}
impl<'de> Deserialize<'de> for Rows {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_seq(Rows(None))
    }
}
pub(crate) fn addon_index(bytes: &[u8]) -> Result<(Option<i64>, Option<usize>), serde_json::Error> {
    let json = std::str::from_utf8(bytes).map_err(serde_json::Error::custom)?;
    let v = serde_json::from_str::<Pick<Schema, i64>>(json)?.0;
    if v.is_some_and(|n| n <= 0) {
        return Err(serde_json::Error::custom("invalid schema"));
    }
    let count = serde_json::from_str::<Pick<Addons, Rows>>(json)?
        .0
        .and_then(|rows| rows.0);
    Ok((v, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extension_keys_require_utf8_and_bounded_ids() {
        assert!(extension_count(b"{\"extra\":\"\xff\"}").is_err());
        for key in ["".to_owned(), "x".repeat(65)] {
            let prefs = serde_json::json!({"extensions":{"settings":{(key):{}}}});
            assert!(extension_count(prefs.to_string().as_bytes()).is_err());
        }
    }

    #[test]
    fn only_unambiguous_creation_hints() {
        assert_eq!(parse(b"{\"other\":\"\xff\"}"), ("invalid", None));
        for s in [
            r#"{"profile":{"created_by_version":"161.0.8219.4","created_by_\u0076ersion":"160.0.8195.45"}}"#,
            r#"{"profile":{},"profile":{}}"#,
            r#"{"profile":[]}"#,
            "[]",
            "{",
            "{}{}",
            r#"{"profile":{"created_by_version":null}}"#,
            r#"{"profile":{"created_by_version":162}}"#,
        ] {
            assert_eq!(parse(s.as_bytes()), ("invalid", None));
        }
        for v in [
            "",
            "0.0.0.0",
            "1.2.3",
            "1.2.3.4.5",
            "2.0.+2.3",
            "2.00.3.4",
            "2.0.4294967296.0",
            "162.0.1.2 CANARY",
        ] {
            let b = serde_json::to_vec(&serde_json::json!({"profile":{"created_by_version":v}}))
                .unwrap();
            assert_eq!(parse(&b), ("invalid", None));
        }
        assert_eq!(
            parse(br#"{"profile":{"created_by_version":"1.0.0.0"}}"#),
            ("default", None)
        );
        assert_eq!(
            parse(br#"{"profile":{},"created_by_version":"160.0.8195.45"}"#),
            ("missing", None)
        );
    }
}
