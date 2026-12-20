use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DomainVerdict {
    Normal,
    Suspicious,
    Malicious,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreResult {
    pub domain: String,
    pub score: f64,
    pub entropy: f64,
    pub digit_ratio: f64,
    pub hyphen_ratio: f64,
    pub subdomain_depth: usize,
    pub verdict: DomainVerdict,
}

pub struct DomainScorer {
    pub suspicious_threshold: f64,
    pub malicious_threshold: f64,
}

impl Default for DomainScorer {
    fn default() -> Self {
        Self {
            suspicious_threshold: 0.70,
            malicious_threshold: 0.85,
        }
    }
}

/// Returns true for common two-label public suffixes so registrable-label
/// extraction scores the real domain label instead of `co`/`com`/`github`.
fn is_multi_part_suffix(sld: &str, tld: &str) -> bool {
    matches!(
        (sld, tld),
        ("co" | "org" | "ac" | "gov" | "me" | "net", "uk")
            | ("com" | "net" | "org" | "edu" | "gov", "au")
            | ("co" | "ne" | "or" | "ac" | "go", "jp")
            | ("com" | "org" | "net" | "gov", "br")
            | ("com" | "org" | "net" | "gov" | "edu", "cn")
            | ("co" | "org" | "net", "nz")
            | ("co" | "org" | "net" | "gov", "in")
            | ("co" | "org" | "net", "za")
            | ("co" | "or" | "ne", "kr")
            | ("com" | "org" | "net", "mx")
            | ("com" | "org" | "net", "sg")
            | ("com" | "org" | "net", "hk")
            | ("com" | "org" | "net", "tw")
            | ("com" | "org" | "net", "tr")
            | ("com" | "org" | "net", "ar")
            | ("com" | "org" | "net", "eg")
            | ("com" | "org" | "net", "pl")
            | ("co" | "org" | "net", "il")
            | ("co" | "or" | "web", "id")
            | ("co" | "or" | "in", "th")
            | ("github" | "gitlab", "io")
            | ("pages" | "workers", "dev")
            | ("netlify" | "vercel", "app")
            | ("blogspot", "com")
    )
}

/// Extracts `(registrable_label, subdomain_depth)` without allocating a `Vec`.
fn extract_main_label(domain: &str) -> (&str, usize) {
    let mut parts = domain.rsplit('.');
    let last = parts.next().unwrap_or("");
    let Some(second) = parts.next() else {
        return (last, 0);
    };
    let Some(third) = parts.next() else {
        return (second, 0);
    };
    let extra = parts.count();
    let label_count = 3 + extra;
    if is_multi_part_suffix(second, last) {
        (third, label_count - 3)
    } else {
        (second, label_count - 2)
    }
}

/// Decodes a Punycode (`xn--`) label so legitimate IDNs are scored on their
/// Unicode characters instead of their ASCII-compatible encoding. Invalid
/// Punycode is returned unchanged so malformed labels still accrue risk.
fn decode_idn_label(label: &str) -> Cow<'_, str> {
    if !label.starts_with("xn--") {
        return Cow::Borrowed(label);
    }
    let (decoded, res) = idna::domain_to_unicode(label);
    if res.is_ok() {
        Cow::Owned(decoded)
    } else {
        Cow::Borrowed(label)
    }
}

impl DomainScorer {
    /// Creates a scorer with validated thresholds in `[0.0, 1.0]`.
    /// Non-finite values fall back to defaults, and inverted thresholds clamp
    /// `malicious_threshold` up to `suspicious_threshold`.
    pub fn new(suspicious_threshold: f64, malicious_threshold: f64) -> Self {
        let defaults = Self::default();
        let suspicious = if suspicious_threshold.is_finite() {
            suspicious_threshold.clamp(0.0, 1.0)
        } else {
            tracing::warn!(
                "Invalid suspicious_threshold {}; falling back to {}",
                suspicious_threshold,
                defaults.suspicious_threshold
            );
            defaults.suspicious_threshold
        };
        let malicious = if malicious_threshold.is_finite() {
            malicious_threshold.clamp(0.0, 1.0)
        } else {
            tracing::warn!(
                "Invalid malicious_threshold {}; falling back to {}",
                malicious_threshold,
                defaults.malicious_threshold
            );
            defaults.malicious_threshold
        };
        let malicious = if suspicious > malicious {
            tracing::warn!(
                "Inverted scoring thresholds (suspicious={} > malicious={}); raising malicious to {}",
                suspicious,
                malicious,
                suspicious
            );
            suspicious
        } else {
            malicious
        };
        Self {
            suspicious_threshold: suspicious,
            malicious_threshold: malicious,
        }
    }

    /// Calculates Shannon entropy of a string: H(X) = - sum(P(x) * log2(P(x)))
    pub fn calculate_entropy(s: &str) -> f64 {
        if s.is_empty() {
            return 0.0;
        }

        if s.is_ascii() {
            let mut frequencies = [0u32; 128];
            for &byte in s.as_bytes() {
                frequencies[byte as usize] += 1;
            }
            let len = s.len() as f64;
            let mut entropy = 0.0;
            for count in frequencies {
                if count > 0 {
                    let p = count as f64 / len;
                    entropy -= p * p.log2();
                }
            }
            return entropy;
        }

        let mut frequencies: HashMap<char, u32> = HashMap::new();
        let mut len = 0usize;
        for ch in s.chars() {
            *frequencies.entry(ch).or_insert(0) += 1;
            len += 1;
        }

        let len = len as f64;
        let mut entropy = 0.0;
        for count in frequencies.into_values() {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }

        entropy
    }

    /// Ratio of numeric digits to character count, matching the entropy denominator
    /// even for multibyte input.
    pub fn calculate_digit_ratio(s: &str) -> f64 {
        if s.is_empty() {
            return 0.0;
        }
        let len = s.chars().count() as f64;
        let digits = s.chars().filter(|c| c.is_ascii_digit()).count();
        digits as f64 / len
    }

    /// Calculates ratio of hyphens to total character length (char count,
    /// see `calculate_digit_ratio`).
    pub fn calculate_hyphen_ratio(s: &str) -> f64 {
        if s.is_empty() {
            return 0.0;
        }
        let len = s.chars().count() as f64;
        let hyphens = s.chars().filter(|c| *c == '-').count();
        hyphens as f64 / len
    }

    /// Evaluates a domain name and returns a heuristic score result
    pub fn score_domain(&self, domain: &str) -> ScoreResult {
        let trimmed = domain.trim_end_matches('.');
        let clean_domain: Cow<'_, str> =
            if trimmed.is_ascii() && !trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
                Cow::Borrowed(trimmed)
            } else {
                Cow::Owned(trimmed.to_lowercase())
            };

        let (raw_main_label, subdomain_depth) = extract_main_label(clean_domain.as_ref());
        // Score only the registrable label: subdomains must not dilute a DGA
        // label or inflate the score of a legitimate host.
        let main_part = decode_idn_label(raw_main_label);

        let entropy = Self::calculate_entropy(main_part.as_ref());
        let (main_part_len, digits, hyphens) =
            main_part
                .chars()
                .fold((0usize, 0usize, 0usize), |(len, d, h), ch| {
                    (
                        len + 1,
                        d + usize::from(ch.is_ascii_digit()),
                        h + usize::from(ch == '-'),
                    )
                });
        let (digit_ratio, hyphen_ratio) = if main_part_len == 0 {
            (0.0, 0.0)
        } else {
            let denom = main_part_len as f64;
            (digits as f64 / denom, hyphens as f64 / denom)
        };

        // Entropy above 3.0 contributes to risk score (English text is ~2.5-3.0)
        let entropy_score = if entropy > 3.0 {
            ((entropy - 3.0) / 1.5).min(1.0) * 0.50
        } else {
            0.0
        };

        let digit_score = (digit_ratio * 3.0).min(1.0) * 0.35;
        let hyphen_score = (hyphen_ratio * 4.0).min(1.0) * 0.25;

        let length_penalty = if main_part_len > 18 {
            ((main_part_len - 18) as f64 / 20.0).min(1.0) * 0.20
        } else {
            0.0
        };

        let combined_score = (entropy_score + digit_score + hyphen_score + length_penalty).min(1.0);
        let rounded_score = (combined_score * 100.0).round() / 100.0;

        let verdict = if rounded_score >= self.malicious_threshold {
            DomainVerdict::Malicious
        } else if rounded_score >= self.suspicious_threshold {
            DomainVerdict::Suspicious
        } else {
            DomainVerdict::Normal
        };

        ScoreResult {
            domain: clean_domain.into_owned(),
            score: rounded_score,
            entropy: (entropy * 100.0).round() / 100.0,
            digit_ratio: (digit_ratio * 100.0).round() / 100.0,
            hyphen_ratio: (hyphen_ratio * 100.0).round() / 100.0,
            subdomain_depth,
            verdict,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_legitimate_domains_are_normal() {
        let scorer = DomainScorer::default();

        let google = scorer.score_domain("google.com");
        assert_eq!(google.verdict, DomainVerdict::Normal);
        assert!(google.score < 0.50);

        let github = scorer.score_domain("github.com");
        assert_eq!(github.verdict, DomainVerdict::Normal);

        let wikipedia = scorer.score_domain("wikipedia.org");
        assert_eq!(wikipedia.verdict, DomainVerdict::Normal);
    }

    #[test]
    fn test_dga_suspicious_domain() {
        let scorer = DomainScorer::default();

        let dga = scorer.score_domain("x89qzk-71a-99m-w1m8928173491-dga.biz");
        assert!(dga.score >= 0.70);
        assert!(
            dga.verdict == DomainVerdict::Suspicious || dga.verdict == DomainVerdict::Malicious
        );
    }

    #[test]
    fn test_main_part_is_only_second_level_label() {
        let scorer = DomainScorer::default();

        // Subdomains must not add a length or entropy penalty to "github".
        let legit = scorer.score_domain("cdn.assets.static.github.com");
        assert_eq!(legit.verdict, DomainVerdict::Normal);

        // Normal-looking subdomains must not dilute the DGA label.
        let bare = scorer.score_domain("x89qzk-71a-99m-w1m8928173491-dga.biz");
        let buried = scorer.score_domain("www.mail.x89qzk-71a-99m-w1m8928173491-dga.biz");
        assert_eq!(bare.score, buried.score);
        assert!(buried.score >= 0.70);
    }

    #[test]
    fn test_multi_part_public_suffixes() {
        let scorer = DomainScorer::default();

        let (label, depth) = extract_main_label("www.bbc.co.uk");
        assert_eq!(label, "bbc");
        assert_eq!(depth, 1);

        let (label, depth) = extract_main_label("docs.myproject.github.io");
        assert_eq!(label, "myproject");
        assert_eq!(depth, 1);

        let (label, depth) = extract_main_label("co.uk");
        assert_eq!(label, "co");
        assert_eq!(depth, 0);

        let dga_uk = scorer.score_domain("x89qzk-71a-99m-w1m8928173491-dga.co.uk");
        let dga_com = scorer.score_domain("x89qzk-71a-99m-w1m8928173491-dga.com");
        assert_eq!(dga_uk.score, dga_com.score);
        assert_eq!(dga_uk.subdomain_depth, 0);
        assert!(dga_uk.score >= 0.70);

        let legit_au = scorer.score_domain("news.abc.net.au");
        assert_eq!(legit_au.verdict, DomainVerdict::Normal);
        assert_eq!(legit_au.subdomain_depth, 1);
    }

    #[test]
    fn test_punycode_idn_is_decoded_before_scoring() {
        let scorer = DomainScorer::default();

        let puny = scorer.score_domain("xn--mnchen-3ya.de");
        let unicode = scorer.score_domain("münchen.de");
        assert_eq!(puny.domain, "xn--mnchen-3ya.de");
        assert_eq!(puny.verdict, DomainVerdict::Normal);
        assert_eq!(puny.score, unicode.score);
        assert_eq!(puny.entropy, unicode.entropy);
        assert_eq!(puny.digit_ratio, 0.0);
        assert_eq!(puny.hyphen_ratio, 0.0);

        // Invalid Punycode stays raw instead of silently bypassing scoring.
        assert_eq!(decode_idn_label("xn--!!!"), Cow::Borrowed("xn--!!!"));
    }

    #[test]
    fn test_threshold_validation_and_rounding_consistency() {
        let nan_scorer = DomainScorer::new(f64::NAN, f64::INFINITY);
        assert_eq!(nan_scorer.suspicious_threshold, 0.70);
        assert_eq!(nan_scorer.malicious_threshold, 0.85);

        let clamped = DomainScorer::new(-0.5, 1.5);
        assert_eq!(clamped.suspicious_threshold, 0.0);
        assert_eq!(clamped.malicious_threshold, 1.0);

        let inverted = DomainScorer::new(0.9, 0.5);
        assert_eq!(inverted.suspicious_threshold, 0.9);
        assert_eq!(inverted.malicious_threshold, 0.9);

        // Rounded score must match threshold comparisons.
        let sample = DomainScorer::default().score_domain("ab12cd.com");
        let boundary_scorer = DomainScorer::new(sample.score, 1.0);
        let checked = boundary_scorer.score_domain("ab12cd.com");
        assert_eq!(checked.verdict, DomainVerdict::Suspicious);
    }

    #[test]
    fn test_entropy_calculation() {
        let entropy_empty = DomainScorer::calculate_entropy("");
        assert_eq!(entropy_empty, 0.0);

        let entropy_simple = DomainScorer::calculate_entropy("aaaa");
        assert_eq!(entropy_simple, 0.0);

        let entropy_rand = DomainScorer::calculate_entropy("abcdefgh");
        assert!(entropy_rand > 2.9);

        // Non-ASCII 4 distinct chars must match ASCII 4 distinct chars (log2(4) = 2.0).
        let entropy_unicode = DomainScorer::calculate_entropy("äöüß");
        assert!((entropy_unicode - 2.0).abs() < 1e-12);
    }
}
