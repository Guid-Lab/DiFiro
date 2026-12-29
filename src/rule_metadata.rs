/// Longest version text.
pub const MAX_VERSION: usize = 32;
/// Longest id of a set or a query.
pub const MAX_ID: usize = 64;
/// MAJOR.MINOR.PATCH, decimal, no leading zeros, nothing more.
pub(crate) fn version_ok(v: &str) -> bool {
    v.len() <= MAX_VERSION
        && v.split('.').count() == 3
        && v.split('.').all(|p| {
            !p.is_empty()
                && p.len() <= 9
                && p.bytes().all(|b| b.is_ascii_digit())
                && (p.len() == 1 || !p.starts_with('0'))
        })
}

/// Letters, digits, `.`, `_` and `-`, starting with a letter or digit.
pub(crate) fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID
        && id.starts_with(|c: char| c.is_ascii_alphanumeric())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}
