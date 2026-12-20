#[derive(Debug, Clone)]
pub struct BlockedService {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub wildcards: &'static [&'static str],
}

pub static BLOCKED_SERVICES: &[BlockedService] = &[
    BlockedService {
        id: "tiktok",
        name: "TikTok",
        description: "TikTok short-form video application",
        wildcards: &[
            "tiktok.com",
            "tiktokv.com",
            "tiktokcdn.com",
            "tiktokcdn-us.com",
            "tiktokcdn-eu.com",
            "byteoversea.com",
            "ibytedtos.com",
            "ttwstatic.com",
            "muscdn.com",
            "musical.ly",
        ],
    },
    BlockedService {
        id: "youtube",
        name: "YouTube",
        description: "YouTube video platform and services",
        wildcards: &[
            "youtube.com",
            "youtube-nocookie.com",
            "youtubekids.com",
            "youtubeeducation.com",
            "youtubei.googleapis.com",
            "ytimg.com",
            "ytimg.l.google.com",
            "youtube.l.google.com",
            "ytstatic.l.google.com",
            "googlevideo.com",
            "youtu.be",
        ],
    },
    BlockedService {
        id: "facebook",
        name: "Facebook & Instagram",
        description: "Facebook, Instagram, and Messenger portals",
        wildcards: &[
            "facebook.com",
            "facebook.net",
            "fb.com",
            "fb.me",
            "fbcdn.net",
            "fbsbx.com",
            "messenger.com",
            "instagram.com",
            "cdninstagram.com",
            "ig.me",
            "threads.net",
            "threads.com",
            "m.me",
        ],
    },
    BlockedService {
        id: "steam",
        name: "Steam",
        description: "Steam gaming store, community, and downloads",
        wildcards: &[
            "steampowered.com",
            "steamcommunity.com",
            "steamgames.com",
            "steamusercontent.com",
            "steamcontent.com",
            "steamstatic.com",
            "valvecorp.com",
        ],
    },
    BlockedService {
        id: "fortnite",
        name: "Fortnite",
        description: "Fortnite game and Epic Games services",
        wildcards: &["fortnite.com", "epicgames.com", "unrealengine.com"],
    },
    BlockedService {
        id: "roblox",
        name: "Roblox",
        description: "Roblox gaming and creation platform",
        wildcards: &["roblox.com", "rbxcdn.com"],
    },
];

/// Indexed lookup: service ids are resolved on every DNS query.
static SERVICES_BY_ID: std::sync::LazyLock<
    std::collections::HashMap<&'static str, &'static BlockedService>,
> = std::sync::LazyLock::new(|| BLOCKED_SERVICES.iter().map(|s| (s.id, s)).collect());

pub fn service_by_id(id: &str) -> Option<&'static BlockedService> {
    SERVICES_BY_ID.get(id).copied()
}

/// Normalizes a custom service wildcard entry by trimming whitespace, an
/// optional leading `*.`, and trailing dots, lowercasing ASCII.
pub fn normalize_wildcard(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_prefix = trimmed.strip_prefix("*.").unwrap_or(trimmed);
    without_prefix.trim_end_matches('.').to_ascii_lowercase()
}

/// Validates a custom service wildcard pattern as a non-empty domain suffix.
pub fn validate_wildcard(raw: &str) -> Result<String, String> {
    let normalized = normalize_wildcard(raw);
    if normalized.is_empty() {
        return Err("wildcard must not be empty".to_string());
    }
    if normalized.contains('*')
        || normalized.contains('/')
        || normalized.chars().any(char::is_whitespace)
    {
        return Err(format!("invalid service wildcard '{raw}'"));
    }
    if normalized.len() > 253 {
        return Err(format!("service wildcard '{raw}' exceeds 253 characters"));
    }
    for label in normalized.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("invalid service wildcard '{raw}'"));
        }
    }
    Ok(normalized)
}

/// Matches a parsed DNS `Name` against a domain wildcard suffix without
/// allocating a `String`.
pub fn name_matches_wildcard(name: &hickory_proto::rr::Name, wildcard: &str) -> bool {
    let trimmed = wildcard.trim();
    let w = trimmed
        .strip_prefix("*.")
        .unwrap_or(trimmed)
        .trim_end_matches('.');
    if w.is_empty() {
        return false;
    }
    let mut name_labels = name.iter().rev();
    for w_label in w.rsplit('.') {
        let Some(n_label) = name_labels.next() else {
            return false;
        };
        if !n_label.eq_ignore_ascii_case(w_label.as_bytes()) {
            return false;
        }
    }
    true
}

/// Matches an exact domain or subdomain without allocations. Domain names
/// arrive as ASCII/punycode, so ASCII case comparison is sufficient.
pub fn is_domain_in_wildcard(domain: &str, wildcard: &str) -> bool {
    let d = domain.trim_end_matches('.');
    let w = wildcard
        .trim()
        .strip_prefix("*.")
        .unwrap_or(wildcard.trim())
        .trim_end_matches('.');

    if w.is_empty() {
        return false;
    }

    if d.eq_ignore_ascii_case(w) {
        return true;
    }

    // Match only at a label boundary: "notexample.com" is not under "example.com".
    d.len() > w.len()
        && d.as_bytes()[d.len() - w.len() - 1] == b'.'
        && d[d.len() - w.len()..].eq_ignore_ascii_case(w)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exact_and_subdomain_match() {
        assert!(is_domain_in_wildcard("tiktok.com", "tiktok.com"));
        assert!(is_domain_in_wildcard("www.tiktok.com", "tiktok.com"));
        assert!(is_domain_in_wildcard("a.b.tiktok.com", "tiktok.com"));
    }

    #[test]
    fn test_trailing_dot_is_ignored_on_both_sides() {
        assert!(is_domain_in_wildcard("www.tiktok.com.", "tiktok.com"));
        assert!(is_domain_in_wildcard("tiktok.com.", "tiktok.com."));
    }

    #[test]
    fn test_case_insensitive() {
        assert!(is_domain_in_wildcard("WWW.TikTok.COM", "tiktok.com"));
        assert!(is_domain_in_wildcard("www.tiktok.com", "TikTok.Com"));
    }

    #[test]
    fn test_label_boundary_is_respected() {
        // A textual suffix alone must not match across a label boundary.
        assert!(!is_domain_in_wildcard("nottiktok.com", "tiktok.com"));
        assert!(!is_domain_in_wildcard("eviltiktok.com", "tiktok.com"));
    }

    #[test]
    fn test_non_matches() {
        assert!(!is_domain_in_wildcard("example.com", "tiktok.com"));
        // Shorter than the wildcard: must not panic on the index arithmetic.
        assert!(!is_domain_in_wildcard("com", "tiktok.com"));
        assert!(!is_domain_in_wildcard("", "tiktok.com"));
    }

    #[test]
    fn test_service_by_id_matches_linear_scan() {
        for svc in BLOCKED_SERVICES {
            assert_eq!(service_by_id(svc.id).map(|s| s.id), Some(svc.id));
        }
        assert!(service_by_id("not-a-service").is_none());
    }

    #[test]
    fn test_added_domains_and_wildcard_validation() {
        assert!(
            service_by_id("youtube")
                .unwrap()
                .wildcards
                .contains(&"youtube-nocookie.com")
        );
        assert!(
            service_by_id("facebook")
                .unwrap()
                .wildcards
                .contains(&"messenger.com")
        );
        assert!(
            service_by_id("facebook")
                .unwrap()
                .wildcards
                .contains(&"threads.net")
        );
        assert_eq!(normalize_wildcard(" *.Example.COM. "), "example.com");
        assert_eq!(validate_wildcard("*.Example.COM.").unwrap(), "example.com");
        assert!(validate_wildcard("").is_err());
        assert!(validate_wildcard("*").is_err());
        assert!(validate_wildcard("foo.*.example.com").is_err());
        assert!(validate_wildcard("https://example.com").is_err());
        assert!(validate_wildcard("bad label.com").is_err());

        let name = hickory_proto::rr::Name::from_ascii("Sub.Example.COM.").unwrap();
        assert!(name_matches_wildcard(&name, "*.example.com"));
        assert!(name_matches_wildcard(&name, "example.com."));
        assert!(!name_matches_wildcard(&name, "other.com"));
        assert!(!name_matches_wildcard(&name, "ple.com"));
    }
}
