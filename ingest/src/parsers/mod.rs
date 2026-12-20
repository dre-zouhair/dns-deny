pub mod adblock;
pub mod gravity_db;
pub mod hosts;
pub mod plain;
pub mod regex_list;

pub(crate) const MAX_REGEX_COMPILED_BYTES: usize = 1024 * 1024;

/// Validates a DNS regex using the same case-insensitive mode used by `filter::RegexFilter`
/// and a bounded compile size limit, rejecting match-all patterns that match `""`.
pub(crate) fn is_valid_dns_regex(pattern: &str) -> bool {
    regex::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(MAX_REGEX_COMPILED_BYTES)
        .build()
        .is_ok_and(|re| !re.is_match(""))
}
