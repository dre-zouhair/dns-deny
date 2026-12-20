use hickory_proto::rr::Name;
use std::str::FromStr;
use std::sync::LazyLock;

pub struct SafeSearchMapping {
    pub pattern: &'static str,
    pub target: &'static str,
}

pub static MAPPINGS: &[SafeSearchMapping] = &[
    // Google global and regional ccTLDs (keep non-search subdomains like mail.google.com untouched)
    SafeSearchMapping {
        pattern: "google.com.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.com.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "images.google.com.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.co.uk.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.co.uk.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.ca.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.ca.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.com.au.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.com.au.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.de.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.de.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.fr.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.fr.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.es.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.es.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.it.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.it.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.nl.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.nl.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.be.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.be.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.ch.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.ch.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.at.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.at.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.ie.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.ie.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.se.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.se.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.no.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.no.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.dk.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.dk.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.fi.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.fi.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.pl.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.pl.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.pt.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.pt.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.co.jp.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.co.jp.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.co.in.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.co.in.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.com.br.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.com.br.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.com.mx.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.com.mx.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.co.nz.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.co.nz.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.co.za.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.co.za.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.co.kr.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.co.kr.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.com.sg.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.com.sg.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.com.hk.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.com.hk.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "google.com.tw.",
        target: "forcesafesearch.google.com.",
    },
    SafeSearchMapping {
        pattern: "www.google.com.tw.",
        target: "forcesafesearch.google.com.",
    },
    // YouTube
    SafeSearchMapping {
        pattern: "youtube.com.",
        target: "restrict.youtube.com.",
    },
    SafeSearchMapping {
        pattern: "www.youtube.com.",
        target: "restrict.youtube.com.",
    },
    SafeSearchMapping {
        pattern: "m.youtube.com.",
        target: "restrict.youtube.com.",
    },
    SafeSearchMapping {
        pattern: "music.youtube.com.",
        target: "restrict.youtube.com.",
    },
    SafeSearchMapping {
        pattern: "tv.youtube.com.",
        target: "restrict.youtube.com.",
    },
    SafeSearchMapping {
        pattern: "youtube-nocookie.com.",
        target: "restrict.youtube.com.",
    },
    SafeSearchMapping {
        pattern: "www.youtube-nocookie.com.",
        target: "restrict.youtube.com.",
    },
    // Bing
    SafeSearchMapping {
        pattern: "bing.com.",
        target: "strict.bing.com.",
    },
    SafeSearchMapping {
        pattern: "www.bing.com.",
        target: "strict.bing.com.",
    },
    SafeSearchMapping {
        pattern: "www2.bing.com.",
        target: "strict.bing.com.",
    },
    SafeSearchMapping {
        pattern: "www3.bing.com.",
        target: "strict.bing.com.",
    },
    SafeSearchMapping {
        pattern: "cn.bing.com.",
        target: "strict.bing.com.",
    },
    SafeSearchMapping {
        pattern: "global.bing.com.",
        target: "strict.bing.com.",
    },
];

static PARSED_MAPPINGS: LazyLock<Vec<(Name, Name)>> = LazyLock::new(|| {
    MAPPINGS
        .iter()
        .filter_map(|mapping| {
            let pattern = Name::from_str(mapping.pattern).ok()?;
            let target = Name::from_str(mapping.target).ok()?;
            Some((pattern, target))
        })
        .collect()
});

/// Returns the target for explicitly listed Google/YouTube/Bing names,
/// including bare domains. Unrelated subdomains must not be rewritten.
pub fn get_safesearch_target(domain: &Name) -> Option<Name> {
    if domain.is_fqdn() {
        return PARSED_MAPPINGS
            .iter()
            .find(|(pattern, _)| pattern == domain)
            .map(|(_, target)| target.clone());
    }
    let mut normalized = domain.clone();
    normalized.set_fqdn(true);
    PARSED_MAPPINGS
        .iter()
        .find(|(pattern, _)| pattern == &normalized)
        .map(|(_, target)| target.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bare_domain_is_rewritten() {
        let target = get_safesearch_target(&Name::from_str("google.com.").unwrap());
        assert_eq!(
            target,
            Some(Name::from_str("forcesafesearch.google.com.").unwrap())
        );

        let target = get_safesearch_target(&Name::from_str("youtube.com.").unwrap());
        assert_eq!(
            target,
            Some(Name::from_str("restrict.youtube.com.").unwrap())
        );

        let target = get_safesearch_target(&Name::from_str("bing.com.").unwrap());
        assert_eq!(target, Some(Name::from_str("strict.bing.com.").unwrap()));
    }

    #[test]
    fn test_www_subdomain_is_rewritten() {
        let target = get_safesearch_target(&Name::from_str("www.google.com.").unwrap());
        assert_eq!(
            target,
            Some(Name::from_str("forcesafesearch.google.com.").unwrap())
        );
    }

    #[test]
    fn test_expanded_hosts_and_case_insensitivity() {
        let google_target = Some(Name::from_str("forcesafesearch.google.com.").unwrap());
        let yt_target = Some(Name::from_str("restrict.youtube.com.").unwrap());
        let bing_target = Some(Name::from_str("strict.bing.com.").unwrap());

        assert_eq!(
            get_safesearch_target(&Name::from_str("WWW.Google.Co.UK.").unwrap()),
            google_target
        );
        assert_eq!(
            get_safesearch_target(&Name::from_str("images.google.com.").unwrap()),
            google_target
        );
        assert_eq!(
            get_safesearch_target(&Name::from_str("google.de").unwrap()),
            google_target
        );
        assert_eq!(
            get_safesearch_target(&Name::from_str("music.youtube.com.").unwrap()),
            yt_target
        );
        assert_eq!(
            get_safesearch_target(&Name::from_str("tv.youtube.com.").unwrap()),
            yt_target
        );
        assert_eq!(
            get_safesearch_target(&Name::from_str("global.bing.com.").unwrap()),
            bing_target
        );
    }

    #[test]
    fn test_unrelated_subdomain_is_not_rewritten() {
        assert_eq!(
            get_safesearch_target(&Name::from_str("mail.google.com.").unwrap()),
            None
        );
        assert_eq!(
            get_safesearch_target(&Name::from_str("example.com.").unwrap()),
            None
        );
    }
}
