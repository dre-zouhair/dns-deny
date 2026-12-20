use hickory_proto::rr::Name;
use regex::{RegexSet, RegexSetBuilder};

pub const MAX_REGEX_SET_BYTES: usize = 10 * 1024 * 1024;
const MAX_REGEX_SETS: usize = 8;

pub struct RegexFilter {
    allow_set: Vec<RegexSet>,
    deny_set: Vec<RegexSet>,
}

impl RegexFilter {
    /// A filter with no allow or deny patterns.
    pub fn empty() -> Self {
        Self {
            allow_set: Vec::new(),
            deny_set: Vec::new(),
        }
    }

    pub fn new(allow_patterns: &[String], deny_patterns: &[String]) -> Result<Self, regex::Error> {
        // Split oversized sets rather than disabling unrelated valid rules.
        fn compile(
            patterns: &[String],
            output: &mut Vec<RegexSet>,
            remaining: &mut usize,
        ) -> Result<(), regex::Error> {
            if patterns.is_empty() {
                return Ok(());
            }
            if *remaining == 0 {
                return Err(regex::Error::CompiledTooBig(MAX_REGEX_SET_BYTES));
            }
            match RegexSetBuilder::new(patterns)
                .case_insensitive(true)
                .size_limit(MAX_REGEX_SET_BYTES)
                .build()
            {
                Ok(set) => {
                    output.push(set);
                    *remaining -= 1;
                    Ok(())
                }
                Err(error @ regex::Error::Syntax(_)) => Err(error),
                Err(error) if patterns.len() == 1 => Err(error),
                Err(_) => {
                    let middle = patterns.len() / 2;
                    compile(&patterns[..middle], output, remaining)?;
                    compile(&patterns[middle..], output, remaining)
                }
            }
        }
        let mut allow_set = Vec::new();
        let mut deny_set = Vec::new();
        // Compile the smaller side first with up to half the budget when both are
        // non-empty, rolling unused slots over to the larger side so neither starves.
        let both = !allow_patterns.is_empty() && !deny_patterns.is_empty();
        let first_budget = if both {
            MAX_REGEX_SETS / 2
        } else {
            MAX_REGEX_SETS
        };
        if allow_patterns.len() <= deny_patterns.len() {
            let mut allow_remaining = first_budget;
            compile(allow_patterns, &mut allow_set, &mut allow_remaining)?;
            let mut deny_remaining = (MAX_REGEX_SETS - first_budget) + allow_remaining;
            compile(deny_patterns, &mut deny_set, &mut deny_remaining)?;
        } else {
            let mut deny_remaining = first_budget;
            compile(deny_patterns, &mut deny_set, &mut deny_remaining)?;
            let mut allow_remaining = (MAX_REGEX_SETS - first_budget) + deny_remaining;
            compile(allow_patterns, &mut allow_set, &mut allow_remaining)?;
        }
        Ok(Self {
            allow_set,
            deny_set,
        })
    }

    /// Strips the FQDN trailing dot so `$`-anchored blocklist patterns match.
    /// Lowercases directly into one String without cloning the Name.
    pub fn name_str(name: &Name) -> String {
        let mut s = name.to_string();
        s.make_ascii_lowercase();
        if s.ends_with('.') {
            s.truncate(s.len() - 1);
        }
        s
    }

    /// Formats an ASCII DNS name lowercased without a trailing dot into `buf`,
    /// avoiding heap allocation on the hot path. Returns `None` if a label
    /// contains special bytes that require `Display` escaping or exceeds `buf`.
    pub fn format_name_stack<'a>(name: &Name, buf: &'a mut [u8; 255]) -> Option<&'a str> {
        let mut pos = 0;
        for (i, label) in name.iter().enumerate() {
            if i > 0 {
                if pos >= buf.len() {
                    return None;
                }
                buf[pos] = b'.';
                pos += 1;
            }
            if label.len() > buf.len() - pos {
                return None;
            }
            for &b in label {
                if !matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_') {
                    return None;
                }
                buf[pos] = b.to_ascii_lowercase();
                pos += 1;
            }
        }
        std::str::from_utf8(&buf[..pos]).ok()
    }

    pub(crate) fn with_name_str<R>(name: &Name, f: impl FnOnce(&str) -> R) -> R {
        let mut buf = [0u8; 255];
        if let Some(s) = Self::format_name_stack(name, &mut buf) {
            f(s)
        } else {
            f(&Self::name_str(name))
        }
    }

    pub fn has_allow(&self) -> bool {
        !self.allow_set.is_empty()
    }

    pub fn has_deny(&self) -> bool {
        !self.deny_set.is_empty()
    }

    /// True when no patterns are loaded in either direction, so callers can
    /// skip building the query string entirely.
    pub fn is_empty(&self) -> bool {
        self.allow_set.is_empty() && self.deny_set.is_empty()
    }

    /// Accepts a preformatted name so checking both directions needs only one allocation.
    pub fn check_allow_str(&self, name_str: &str) -> bool {
        self.allow_set.iter().any(|allow| allow.is_match(name_str))
    }

    pub fn check_deny_str(&self, name_str: &str) -> bool {
        self.deny_set.iter().any(|deny| deny.is_match(name_str))
    }

    pub fn check_allow(&self, name: &Name) -> bool {
        !self.allow_set.is_empty() && Self::with_name_str(name, |s| self.check_allow_str(s))
    }

    pub fn check_deny(&self, name: &Name) -> bool {
        !self.deny_set.is_empty() && Self::with_name_str(name, |s| self.check_deny_str(s))
    }

    pub fn check(&self, name: &Name) -> Option<bool> {
        if self.is_empty() {
            return None;
        }

        Self::with_name_str(name, |name_str| {
            if self.check_allow_str(name_str) {
                return Some(true);
            }
            if self.check_deny_str(name_str) {
                return Some(false);
            }
            None
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_dollar_anchored_pattern_matches_fqdn_query() {
        let filter = RegexFilter::new(&[], &[r"\.doubleclick\.net$".to_string()]).unwrap();
        let name = Name::from_str("ad.doubleclick.net.").unwrap();
        assert!(name.is_fqdn());
        assert!(filter.check_deny(&name));
    }

    #[test]
    fn test_uppercase_pattern_matches_lowercase_query() {
        let filter = RegexFilter::new(&[], &[r"^Ads\.".to_string()]).unwrap();
        let name = Name::from_str("ads.example.com.").unwrap();
        assert!(filter.check_deny(&name));
    }

    #[test]
    fn test_syntax_error_returns_syntax_variant_immediately() {
        let err = RegexFilter::new(&["^ok$".to_string()], &["(unclosed".to_string()]);
        assert!(matches!(err, Err(regex::Error::Syntax(_))));
    }

    #[test]
    fn test_format_name_stack_lowercases_and_strips_trailing_dot() {
        let name = Name::from_str("Ads.Example_1.COM.").unwrap();
        let mut buf = [0u8; 255];
        assert_eq!(
            RegexFilter::format_name_stack(&name, &mut buf),
            Some("ads.example_1.com")
        );
    }
}
