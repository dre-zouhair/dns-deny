use crate::{FilterRule, RuleAction, RuleType};

pub fn parse(content: &str, default_action: RuleAction) -> Vec<FilterRule> {
    parse_limited(content, default_action, usize::MAX).expect("unlimited parser")
}

pub fn parse_limited(
    content: &str,
    default_action: RuleAction,
    max_rules: usize,
) -> Result<Vec<FilterRule>, crate::IngestError> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut rules = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }

        if super::is_valid_dns_regex(line) {
            if rules.len() >= max_rules {
                return Err(crate::IngestError::LimitExceeded("source rule count"));
            }
            rules.push(FilterRule {
                pattern: line.to_string(),
                action: default_action,
                rule_type: RuleType::Regex,
            });
        }
    }
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rejects_match_all_regexes() {
        let rules = parse(
            "@@||example.com^\n.*\n^\n(foo|)\n^ads\\.example\\.com$\n",
            RuleAction::Deny,
        );
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].pattern, r"^ads\.example\.com$");
    }

    #[test]
    fn test_rejects_oversized_regex() {
        // Case-insensitive compilation of large bounded repetitions blows past 1 MiB.
        let huge = "a{1000}b{1000}c{1000}".repeat(5);
        assert!(parse(&huge, RuleAction::Deny).is_empty());
    }
}
