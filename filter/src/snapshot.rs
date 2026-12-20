use crate::exact::ExactFilter;
use crate::regex_set::RegexFilter;
use crate::trie::SubdomainTrie;
use hickory_proto::rr::Name;

pub struct FilterSnapshot {
    pub exact: ExactFilter,
    pub trie: SubdomainTrie,
    pub regex: RegexFilter,
}

impl FilterSnapshot {
    pub fn new(exact: ExactFilter, trie: SubdomainTrie, regex: RegexFilter) -> Self {
        Self { exact, trie, regex }
    }

    pub fn check(&self, name: &Name) -> Option<bool> {
        // Allows take precedence across all tiers, including a broad trie allow
        // paired with an exact deny from a different list.
        if self.exact.check_allow(name) || self.trie.check_allow(name) {
            return Some(true);
        }

        let has_allow_regex = self.regex.has_allow();
        let has_deny_regex = self.regex.has_deny();

        if !has_allow_regex && (self.exact.check_deny(name) || self.trie.check_deny(name)) {
            return Some(false);
        }

        if has_allow_regex || has_deny_regex {
            return RegexFilter::with_name_str(name, |regex_name| {
                if has_allow_regex && self.regex.check_allow_str(regex_name) {
                    return Some(true);
                }
                if self.exact.check_deny(name)
                    || self.trie.check_deny(name)
                    || (has_deny_regex && self.regex.check_deny_str(regex_name))
                {
                    return Some(false);
                }
                None
            });
        }

        None
    }
}
