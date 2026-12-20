//! Shared, dependency-light types for describing filter rules and
//! normalizing domain names.
//!
//! Kept separate from ingestion so type-only consumers avoid parser and SQLite dependencies.

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RuleAction {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RuleType {
    Exact,
    Regex,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FilterRule {
    pub pattern: String,
    pub action: RuleAction,
    pub rule_type: RuleType,
}

/// Normalizes a domain name: trims whitespace, strips at most one trailing dot,
/// validates strict DNS syntax (rejecting wildcards, empty/leading/trailing labels,
/// illegal characters, labels >63 bytes, and total length >253 bytes), lowercases,
/// and converts internationalized domain names (IDN) to punycode/ascii.
pub fn normalize_domain(domain: &str) -> Option<String> {
    let domain = domain.trim();
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    if domain.is_empty() || domain.starts_with('.') || domain.ends_with('.') {
        return None;
    }

    // Reject wildcards, whitespace, control characters, and rule/URI delimiters before IDNA.
    if domain.bytes().any(|b| {
        b <= b' '
            || b == 0x7f
            || matches!(
                b,
                b'*' | b'/' | b'\\' | b':' | b'|' | b'?' | b'#' | b'@' | b'%' | b'$' | b'^'
            )
    }) {
        return None;
    }

    let ascii = idna::domain_to_ascii(domain).ok()?.to_ascii_lowercase();
    if ascii.is_empty() || ascii.len() > 253 {
        return None;
    }

    for label in ascii.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
    }

    Some(ascii)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_domain_trims_case_and_trailing_dot() {
        assert_eq!(
            normalize_domain("  Example.COM.  "),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn test_normalize_domain_rejects_empty() {
        assert_eq!(normalize_domain("   ."), None);
        assert_eq!(normalize_domain(""), None);
        assert_eq!(normalize_domain("   "), None);
    }

    #[test]
    fn test_normalize_domain_converts_idn_to_punycode() {
        let result = normalize_domain("münchen.de").unwrap();
        assert!(
            result.starts_with("xn--"),
            "expected punycode, got {result}"
        );
    }

    #[test]
    fn test_normalize_domain_allows_underscores() {
        assert_eq!(
            normalize_domain("_dmarc.Example.COM"),
            Some("_dmarc.example.com".to_string())
        );
    }

    #[test]
    fn test_normalize_domain_rejects_invalid_syntax_and_lengths() {
        for bad in [
            "*.example.com",
            "sub.*.example.com",
            ".example.com",
            "example..com",
            "example.com..",
            "example.com/path",
            "example.com:8080",
            "example.com|end",
            "example com",
            "example\tcom",
            "example\u{00a0}com",
            "bad$char.com",
            "bad^char.com",
        ] {
            assert_eq!(
                normalize_domain(bad),
                None,
                "expected {bad:?} to be rejected"
            );
        }

        let label_63 = format!("{}.com", "a".repeat(63));
        assert!(normalize_domain(&label_63).is_some());
        let label_64 = format!("{}.com", "a".repeat(64));
        assert_eq!(normalize_domain(&label_64), None);

        // 4 labels of 63 chars + 3 dots = 255 bytes (> 253)
        let too_long = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        );
        assert!(too_long.len() > 253);
        assert_eq!(normalize_domain(&too_long), None);

        // Exact 253 bytes: 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253
        let max_len = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(max_len.len(), 253);
        assert!(normalize_domain(&max_len).is_some());
    }
}
