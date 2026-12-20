use crate::{FilterRule, RuleAction, RuleType, normalize_domain};

pub fn parse(content: &str) -> Vec<FilterRule> {
    parse_limited(content, usize::MAX).expect("unlimited parser")
}

pub fn parse_limited(
    content: &str,
    max_rules: usize,
) -> Result<Vec<FilterRule>, crate::IngestError> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut rules = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('!') {
            continue;
        }

        let mut is_allow = false;
        let domain_part;

        if let Some(stripped) = line.strip_prefix("@@||") {
            is_allow = true;
            domain_part = stripped;
        } else if let Some(stripped) = line.strip_prefix("||") {
            domain_part = stripped;
        } else {
            continue;
        }

        // DNS has no referring page, resource type, or party context. Never
        // broaden a contextual browser exception into a global DNS allow.
        // `important` changes priority, not scope; all other unsupported
        // modifiers (including badfilter) must leave the rule unapplied.
        if let Some((_, options)) = domain_part.split_once('$')
            && !options.split(',').all(|option| option == "important")
        {
            continue;
        }

        // Adblock rules may omit '^'; '$' still terminates the domain before options.
        // If '^' is present, only empty, an end-anchor '|', or '$' options may follow
        // (never URL paths, wildcards, or :port suffixes that would broaden the rule).
        let domain = if let Some((dom, rest)) = domain_part.split_once('^') {
            let rest = rest.strip_prefix('|').unwrap_or(rest);
            if !rest.is_empty() && !rest.starts_with('$') {
                continue;
            }
            dom
        } else if let Some((dom, _)) = domain_part.split_once('$') {
            dom.strip_suffix('|').unwrap_or(dom)
        } else {
            domain_part.strip_suffix('|').unwrap_or(domain_part)
        };

        // Reject path/element-selector/port/anchor rules — not pure domain rules.
        if domain.contains(['/', '*', '#', ':', '|']) {
            continue;
        }

        if let Some(normalized) = normalize_domain(domain) {
            if rules.len() >= max_rules {
                return Err(crate::IngestError::LimitExceeded("source rule count"));
            }
            rules.push(FilterRule {
                pattern: normalized,
                action: if is_allow {
                    RuleAction::Allow
                } else {
                    RuleAction::Deny
                },
                rule_type: RuleType::Exact,
            });
        }
    }
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contextual_exceptions_and_badfilter_are_never_broadened() {
        let rules = parse(
            "||tracker.example^\n@@||tracker.example^$domain=trusted.example\n@@||tracker.example^$third-party\n@@||tracker.example^$badfilter\n||unrelated.example^$script\n",
        );
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].pattern, "tracker.example");
        assert_eq!(rules[0].action, RuleAction::Deny);
        let rules = parse("@@||trusted.example^\n");
        assert_eq!(rules[0].action, RuleAction::Allow);
    }

    #[test]
    fn test_caret_less_rule_is_not_dropped() {
        let rules = parse("||example.com\n");
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].pattern, "example.com");
        assert_eq!(rules[0].action, RuleAction::Deny);
    }

    #[test]
    fn test_option_separator_without_caret_is_not_dropped() {
        let rules = parse("||example.com$important\n");
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].pattern, "example.com");
    }

    #[test]
    fn test_caret_terminated_rule_still_works() {
        let rules = parse("||example.com^\n");
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].pattern, "example.com");
    }

    #[test]
    fn test_allowlist_prefix_still_works() {
        let rules = parse("@@||example.com\n");
        assert_eq!(rules.len(), 1, "{rules:?}");
        assert_eq!(rules[0].action, RuleAction::Allow);
    }

    #[test]
    fn test_path_and_element_rules_are_rejected() {
        let rules = parse("||example.com/path\n||example.com/*\nexample.com##.ad-banner\n");
        assert!(rules.is_empty(), "{rules:?}");
    }

    #[test]
    fn test_trailing_after_caret_and_ports_are_rejected() {
        let rules = parse(
            "||example.com^/ads.js\n\
             ||example.com^*\n\
             ||example.com^:8080\n\
             ||example.com:8080^\n\
             ||example.com:8080\n\
             ||example.com^|extra\n\
             ||ok-end.example.com^|\n\
             ||ok-end-opt.example.com^|$important\n\
             ||ok-opt.example.com^$important\n\
             ||ok-caretless-end.example.com|\n",
        );
        let patterns: Vec<&str> = rules.iter().map(|r| r.pattern.as_str()).collect();
        assert_eq!(
            patterns,
            vec![
                "ok-end.example.com",
                "ok-end-opt.example.com",
                "ok-opt.example.com",
                "ok-caretless-end.example.com",
            ]
        );
    }
}
