use crate::{FilterRule, RuleAction, RuleType, normalize_domain};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn is_sinkhole_ip(token: &str) -> bool {
    matches!(token, "0.0.0.0" | "127.0.0.1" | "::" | "::1")
        || matches!(
            token.parse::<IpAddr>(),
            Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED | Ipv4Addr::LOCALHOST)
                | IpAddr::V6(Ipv6Addr::UNSPECIFIED | Ipv6Addr::LOCALHOST))
        )
}

fn is_special_hostname(host: &str) -> bool {
    matches!(
        host,
        "localhost" | "localhost.localdomain" | "local" | "broadcasthost"
    ) || host.starts_with("ip6-")
}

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
        let mut line = line.trim();
        if let Some(pos) = line.find('#') {
            line = line[..pos].trim();
        }
        if line.is_empty() {
            continue;
        }

        let mut tokens = line.split_whitespace();
        let Some(ip_token) = tokens.next() else {
            continue;
        };
        if !is_sinkhole_ip(ip_token) {
            continue;
        }

        for token in tokens {
            let Some(normalized) = normalize_domain(token) else {
                continue;
            };
            if is_special_hostname(&normalized) {
                continue;
            }
            if rules.len() >= max_rules {
                return Err(crate::IngestError::LimitExceeded("source rule count"));
            }
            rules.push(FilterRule {
                pattern: normalized,
                action: default_action,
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
    fn test_accepts_only_sinkhole_ips_and_skips_special_hostnames() {
        let input = "\
            0.0.0.0 ad1.example.com localhost LOCALHOST.LOCALDOMAIN local broadcasthost\n\
            127.0.0.1 ad2.example.com IP6-LOCALHOST ip6-allnodes\n\
            :: ad3.example.com\n\
            ::1 ad4.example.com\n\
            0:0:0:0:0:0:0:1 ad5.example.com\n\
            127.0.1.1 my-machine.local\n\
            192.168.1.10 nas.home\n\
            8.8.8.8 dns.google\n\
            0.0.0.0\n\
            ::1 Local.\n\
        ";
        let rules = parse(input, RuleAction::Deny);
        let patterns: Vec<&str> = rules.iter().map(|r| r.pattern.as_str()).collect();
        assert_eq!(
            patterns,
            vec![
                "ad1.example.com",
                "ad2.example.com",
                "ad3.example.com",
                "ad4.example.com",
                "ad5.example.com",
            ]
        );
    }
}
