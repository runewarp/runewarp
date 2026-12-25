use std::borrow::Borrow;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicHostnameError {
    Empty,
    TooLong,
    EmptyLabel,
    LabelTooLong,
    InvalidCharacter,
    LeadingOrTrailingHyphen,
    Wildcard,
    InvalidWildcard,
    WildcardParentTooShort,
    IpLiteral,
    RawUnicode,
    /// A single-label name such as `localhost`. Public hostnames need at least two labels;
    /// Relay hostnames do not.
    NotFullyQualified,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PublicHostname(String);

impl PublicHostname {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A concrete name a Visitor sent (SNI or HTTP `Host`), checked for syntax only. It may be
    /// a single label, so the Relay can still recognize a single-label Relay hostname and
    /// answer any other single-label name as unknown: no configured grant has fewer than two
    /// labels, so such a name never routes.
    pub(crate) fn from_visitor(value: &str) -> Result<Self, PublicHostnameError> {
        validate_public_hostname(value).map(Self)
    }
}

impl AsRef<str> for PublicHostname {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for PublicHostname {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for PublicHostname {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for PublicHostname {
    type Err = PublicHostnameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        validate_fully_qualified_public_hostname(value).map(Self)
    }
}

impl TryFrom<&str> for PublicHostname {
    type Error = PublicHostnameError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl TryFrom<String> for PublicHostname {
    type Error = PublicHostnameError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_from(value.as_str())
    }
}

impl From<PublicHostname> for String {
    fn from(value: PublicHostname) -> Self {
        value.0
    }
}

/// One configured **Public hostname** grant: an exact hostname or a single-label wildcard.
///
/// `*.parent.example` matches exactly one leftmost label under `parent.example`, never
/// `parent.example` itself and never deeper names. Concrete names such as SNI stay
/// [`PublicHostname`]; only configuration accepts patterns.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PublicHostnamePattern {
    Exact(PublicHostname),
    /// Holds the parent: `*.preview.example.com` stores `preview.example.com`.
    Wildcard(PublicHostname),
}

/// Longest wildcard parent whose shortest child (`x.` + parent) still fits 253 bytes.
const MAX_WILDCARD_PARENT_LEN: usize = 251;

impl PublicHostnamePattern {
    pub fn is_wildcard(&self) -> bool {
        matches!(self, Self::Wildcard(_))
    }

    /// Whether this is an exact entry for `hostname`; wildcards never name one hostname.
    pub(crate) fn is_exactly(&self, hostname: &str) -> bool {
        matches!(self, Self::Exact(exact) if exact.as_str() == hostname)
    }

    /// Whether the concrete `hostname` falls under this grant.
    pub fn matches(&self, hostname: &PublicHostname) -> bool {
        match self {
            Self::Exact(exact) => exact == hostname,
            Self::Wildcard(parent) => {
                wildcard_parent_of(hostname.as_str()) == Some(parent.as_str())
            }
        }
    }
}

impl From<PublicHostname> for PublicHostnamePattern {
    fn from(value: PublicHostname) -> Self {
        Self::Exact(value)
    }
}

impl fmt::Display for PublicHostnamePattern {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(hostname) => formatter.write_str(hostname.as_str()),
            Self::Wildcard(parent) => write!(formatter, "*.{parent}"),
        }
    }
}

impl FromStr for PublicHostnamePattern {
    type Err = PublicHostnameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let normalized = normalize_public_hostname(value);
        if !normalized.contains('*') {
            return validate_fully_qualified_public_hostname(&normalized)
                .map(|hostname| Self::Exact(PublicHostname(hostname)));
        }
        let Some(parent) = normalized.strip_prefix("*.") else {
            return Err(PublicHostnameError::InvalidWildcard);
        };
        if parent.is_empty() || parent.contains('*') {
            return Err(PublicHostnameError::InvalidWildcard);
        }
        let parent = validate_public_hostname(parent)?;
        if !parent.contains('.') {
            return Err(PublicHostnameError::WildcardParentTooShort);
        }
        if parent.len() > MAX_WILDCARD_PARENT_LEN {
            return Err(PublicHostnameError::TooLong);
        }
        Ok(Self::Wildcard(PublicHostname(parent)))
    }
}

impl TryFrom<&str> for PublicHostnamePattern {
    type Error = PublicHostnameError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl TryFrom<String> for PublicHostnamePattern {
    type Error = PublicHostnameError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_from(value.as_str())
    }
}

/// The parent a single-label wildcard must name to cover `hostname`.
fn wildcard_parent_of(hostname: &str) -> Option<&str> {
    hostname.split_once('.').map(|(_, parent)| parent)
}

/// Routing map from configured [`PublicHostnamePattern`]s to values.
///
/// Lookup by concrete hostname tries the exact entry first, then the wildcard naming the
/// hostname's parent, without allocating. Identical patterns collide; an exact entry under a
/// wildcard does not, and wins at lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PublicHostnameMap<T> {
    exact: HashMap<PublicHostname, T>,
    wildcard_parents: HashMap<PublicHostname, T>,
}

impl<T> Default for PublicHostnameMap<T> {
    fn default() -> Self {
        Self {
            exact: HashMap::new(),
            wildcard_parents: HashMap::new(),
        }
    }
}

impl<T> PublicHostnameMap<T> {
    /// Adds `pattern`, or hands it back when an identical pattern is already present.
    pub(crate) fn insert(
        &mut self,
        pattern: PublicHostnamePattern,
        value: T,
    ) -> Result<(), PublicHostnamePattern> {
        let (map, key) = match &pattern {
            PublicHostnamePattern::Exact(hostname) => (&mut self.exact, hostname),
            PublicHostnamePattern::Wildcard(parent) => (&mut self.wildcard_parents, parent),
        };
        match map.entry(key.clone()) {
            Entry::Occupied(_) => Err(pattern),
            Entry::Vacant(entry) => {
                entry.insert(value);
                Ok(())
            }
        }
    }

    /// Value for a concrete, normalized hostname: the exact entry first, then the wildcard.
    pub(crate) fn get(&self, hostname: &str) -> Option<&T> {
        self.exact.get(hostname).or_else(|| {
            wildcard_parent_of(hostname).and_then(|parent| self.wildcard_parents.get(parent))
        })
    }

    /// Configured patterns with their values, in no particular order.
    pub(crate) fn entries(&self) -> impl Iterator<Item = (PublicHostnamePattern, &T)> + '_ {
        let exact = self
            .exact
            .iter()
            .map(|(hostname, value)| (PublicHostnamePattern::Exact(hostname.clone()), value));
        let wildcards = self
            .wildcard_parents
            .iter()
            .map(|(parent, value)| (PublicHostnamePattern::Wildcard(parent.clone()), value));
        exact.chain(wildcards)
    }

    /// Configured patterns, in no particular order.
    pub(crate) fn patterns(&self) -> impl Iterator<Item = PublicHostnamePattern> + '_ {
        let exact = self.exact.keys().cloned().map(PublicHostnamePattern::Exact);
        let wildcards = self
            .wildcard_parents
            .keys()
            .cloned()
            .map(PublicHostnamePattern::Wildcard);
        exact.chain(wildcards)
    }
}

pub type RelayHostnameError = PublicHostnameError;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RelayHostname(String);

impl RelayHostname {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for RelayHostname {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for RelayHostname {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for RelayHostname {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for RelayHostname {
    type Err = RelayHostnameError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        validate_public_hostname(value).map(Self)
    }
}

impl TryFrom<&str> for RelayHostname {
    type Error = RelayHostnameError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl TryFrom<String> for RelayHostname {
    type Error = RelayHostnameError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_from(value.as_str())
    }
}

impl From<RelayHostname> for String {
    fn from(value: RelayHostname) -> Self {
        value.0
    }
}

pub(crate) fn normalize_public_hostname(hostname: &str) -> String {
    hostname.trim_end_matches('.').to_ascii_lowercase()
}

impl fmt::Display for PublicHostnameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("hostname must not be empty"),
            Self::TooLong => formatter.write_str("hostname must be 253 bytes or shorter"),
            Self::EmptyLabel => formatter.write_str("hostname labels must not be empty"),
            Self::LabelTooLong => {
                formatter.write_str("hostname labels must be 63 bytes or shorter")
            }
            Self::InvalidCharacter => formatter.write_str(
                "hostname must contain only lowercase ASCII letters, digits, dots, and hyphens",
            ),
            Self::LeadingOrTrailingHyphen => {
                formatter.write_str("hostname labels must not start or end with a hyphen")
            }
            Self::Wildcard => formatter.write_str("wildcard hostnames are not supported"),
            Self::InvalidWildcard => formatter
                .write_str("wildcards must be a single leftmost `*` label, as in `*.example.com`"),
            Self::WildcardParentTooShort => {
                formatter.write_str("wildcards must cover a parent of at least two labels")
            }
            Self::IpLiteral => formatter.write_str("IP literals are not supported"),
            Self::RawUnicode => formatter.write_str("raw Unicode hostnames are not supported"),
            Self::NotFullyQualified => formatter
                .write_str("Public hostnames must be fully qualified (at least two labels)"),
        }
    }
}

/// [`validate_public_hostname`] plus the Public hostname rule of at least two labels, which
/// [`RelayHostname`] skips so Relay addresses such as `localhost` keep working.
fn validate_fully_qualified_public_hostname(hostname: &str) -> Result<String, PublicHostnameError> {
    let hostname = validate_public_hostname(hostname)?;
    if !hostname.contains('.') {
        return Err(PublicHostnameError::NotFullyQualified);
    }
    Ok(hostname)
}

pub(crate) fn validate_public_hostname(hostname: &str) -> Result<String, PublicHostnameError> {
    let normalized = normalize_public_hostname(hostname);
    if normalized.is_empty() {
        return Err(PublicHostnameError::Empty);
    }
    if !normalized.is_ascii() {
        return Err(PublicHostnameError::RawUnicode);
    }
    if normalized.contains('*') {
        return Err(PublicHostnameError::Wildcard);
    }
    if normalized.parse::<IpAddr>().is_ok() {
        return Err(PublicHostnameError::IpLiteral);
    }
    if normalized.len() > 253 {
        return Err(PublicHostnameError::TooLong);
    }

    for label in normalized.split('.') {
        if label.is_empty() {
            return Err(PublicHostnameError::EmptyLabel);
        }
        if label.len() > 63 {
            return Err(PublicHostnameError::LabelTooLong);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(PublicHostnameError::LeadingOrTrailingHyphen);
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(PublicHostnameError::InvalidCharacter);
        }
    }

    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        PublicHostname, PublicHostnameError, RelayHostname, normalize_public_hostname,
        validate_public_hostname,
    };

    #[test]
    fn lowercases_public_hostnames() {
        assert_eq!(
            normalize_public_hostname("App.Example.Test"),
            "app.example.test"
        );
    }

    #[test]
    fn strips_all_trailing_dots_from_public_hostnames() {
        assert_eq!(
            normalize_public_hostname("app.example.test..."),
            "app.example.test"
        );
        assert_eq!(normalize_public_hostname(".."), "");
    }

    #[test]
    fn accepts_punycode_a_labels() {
        assert_eq!(
            validate_public_hostname("XN--BCHER-KVA.example").unwrap(),
            "xn--bcher-kva.example"
        );
    }

    #[test]
    fn rejects_raw_unicode_hostnames() {
        assert_eq!(
            validate_public_hostname("bücher.example").unwrap_err(),
            PublicHostnameError::RawUnicode
        );
    }

    #[test]
    fn rejects_wildcard_hostnames() {
        assert_eq!(
            validate_public_hostname("*.example.test").unwrap_err(),
            PublicHostnameError::Wildcard
        );
    }

    #[test]
    fn rejects_ip_literals() {
        assert_eq!(
            validate_public_hostname("127.0.0.1").unwrap_err(),
            PublicHostnameError::IpLiteral
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn normalization_is_idempotent(hostname in ".*") {
            let normalized = normalize_public_hostname(&hostname);
            prop_assert_eq!(normalize_public_hostname(&normalized), normalized);
        }

        #[test]
        fn validated_hostnames_remain_in_canonical_form(hostname in ".*") {
            if let Ok(validated) = validate_public_hostname(&hostname) {
                prop_assert_eq!(normalize_public_hostname(&validated), validated.clone());
                prop_assert_eq!(validate_public_hostname(&validated), Ok(validated.clone()));
                let typed = RelayHostname::try_from(validated.as_str()).unwrap();
                prop_assert_eq!(typed.as_str(), validated.as_str());
                if validated.contains('.') {
                    let typed = PublicHostname::try_from(validated.as_str()).unwrap();
                    prop_assert_eq!(typed.as_str(), validated);
                }
            }
        }
    }

    #[test]
    fn public_hostnames_must_be_fully_qualified() {
        for value in ["localhost", "App.", "xn--bcher-kva"] {
            assert_eq!(
                PublicHostname::try_from(value).unwrap_err(),
                PublicHostnameError::NotFullyQualified,
                "{value}"
            );
        }
        assert_eq!(
            PublicHostnameError::NotFullyQualified.to_string(),
            "Public hostnames must be fully qualified (at least two labels)"
        );
        assert_eq!(
            PublicHostname::try_from("app.test").unwrap().as_str(),
            "app.test"
        );
    }

    #[test]
    fn relay_hostnames_accept_single_labels() {
        assert_eq!(
            RelayHostname::try_from("LocalHost.").unwrap().as_str(),
            "localhost"
        );
    }

    #[test]
    fn hostnames_implement_from_str() {
        assert_eq!(
            "App.Example.Test."
                .parse::<PublicHostname>()
                .unwrap()
                .as_str(),
            "app.example.test"
        );
        assert_eq!(
            "localhost".parse::<PublicHostname>().unwrap_err(),
            PublicHostnameError::NotFullyQualified
        );
        assert_eq!(
            "LocalHost.".parse::<RelayHostname>().unwrap().as_str(),
            "localhost"
        );
        assert_eq!(
            "127.0.0.1".parse::<RelayHostname>().unwrap_err(),
            PublicHostnameError::IpLiteral
        );
    }
}

#[cfg(test)]
mod pattern_tests {
    use proptest::prelude::*;

    use super::{PublicHostname, PublicHostnameError, PublicHostnameMap, PublicHostnamePattern};

    fn hostname(value: &str) -> PublicHostname {
        PublicHostname::try_from(value).unwrap()
    }

    fn pattern(value: &str) -> PublicHostnamePattern {
        PublicHostnamePattern::try_from(value).unwrap()
    }

    #[test]
    fn parses_and_normalizes_single_label_wildcards() {
        let parsed = pattern("*.Preview.XN--BCHER-KVA.example.");

        assert_eq!(
            parsed,
            PublicHostnamePattern::Wildcard(hostname("preview.xn--bcher-kva.example"))
        );
        assert_eq!(parsed.to_string(), "*.preview.xn--bcher-kva.example");
    }

    #[test]
    fn rejects_malformed_wildcards() {
        for value in [
            "*",
            "*.",
            "**.example.test",
            "a*.example.test",
            "*a.example.test",
            "a.*.example.test",
            "app.example.*",
            "*.*.example.test",
        ] {
            assert_eq!(
                PublicHostnamePattern::try_from(value).unwrap_err(),
                PublicHostnameError::InvalidWildcard,
                "{value}"
            );
        }
    }

    #[test]
    fn rejects_wildcards_over_a_single_label_parent() {
        assert_eq!(
            PublicHostnamePattern::try_from("*.com").unwrap_err(),
            PublicHostnameError::WildcardParentTooShort
        );
    }

    #[test]
    fn patterns_implement_from_str() {
        assert_eq!(
            "*.Preview.Example.Test."
                .parse::<PublicHostnamePattern>()
                .unwrap(),
            PublicHostnamePattern::Wildcard(hostname("preview.example.test"))
        );
        assert_eq!(
            "*.com".parse::<PublicHostnamePattern>().unwrap_err(),
            PublicHostnameError::WildcardParentTooShort
        );
    }

    #[test]
    fn rejects_wildcard_parents_whose_children_cannot_fit() {
        let label = "a".repeat(63);
        let parent = format!("{label}.{label}.{label}.{}", "b".repeat(59));
        assert_eq!(parent.len(), 251);
        assert!(PublicHostnamePattern::try_from(format!("*.{parent}").as_str()).is_ok());

        let too_long = format!("{label}.{label}.{label}.{}", "b".repeat(60));
        assert_eq!(
            PublicHostnamePattern::try_from(format!("*.{too_long}").as_str()).unwrap_err(),
            PublicHostnameError::TooLong
        );
    }

    #[test]
    fn wildcard_parent_errors_surface_as_hostname_errors() {
        assert_eq!(
            PublicHostnamePattern::try_from("*.bücher.example").unwrap_err(),
            PublicHostnameError::RawUnicode
        );
        assert_eq!(
            PublicHostnamePattern::try_from("*.-bad.example").unwrap_err(),
            PublicHostnameError::LeadingOrTrailingHyphen
        );
    }

    #[test]
    fn wildcards_match_exactly_one_leftmost_label() {
        let wildcard = pattern("*.preview.example.test");

        assert!(wildcard.matches(&hostname("a.preview.example.test")));
        assert!(!wildcard.matches(&hostname("preview.example.test")));
        assert!(!wildcard.matches(&hostname("a.b.preview.example.test")));
        assert!(!wildcard.matches(&hostname("a.other.example.test")));
        assert!(pattern("app.example.test").matches(&hostname("app.example.test")));
        assert!(!pattern("app.example.test").matches(&hostname("x.app.example.test")));
    }

    #[test]
    fn map_prefers_exact_entries_over_wildcards() {
        let mut map = PublicHostnameMap::default();
        map.insert(pattern("*.example.test"), "wildcard").unwrap();
        map.insert(pattern("carve.example.test"), "exact").unwrap();

        assert_eq!(map.get("carve.example.test"), Some(&"exact"));
        assert_eq!(map.get("other.example.test"), Some(&"wildcard"));
        assert_eq!(map.get("example.test"), None);
        assert_eq!(map.get("a.b.example.test"), None);
    }

    #[test]
    fn map_rejects_identical_patterns_but_allows_exact_entries_under_wildcards() {
        let mut map = PublicHostnameMap::default();
        map.insert(pattern("*.example.test"), 0).unwrap();
        map.insert(pattern("app.example.test"), 0).unwrap();

        assert_eq!(
            map.insert(pattern("*.Example.Test."), 1).unwrap_err(),
            pattern("*.example.test")
        );
        assert_eq!(
            map.insert(pattern("app.example.test"), 1).unwrap_err(),
            pattern("app.example.test")
        );
        assert_eq!(map.get("x.example.test"), Some(&0));
    }

    #[test]
    fn map_iterates_configured_patterns() {
        let mut map = PublicHostnameMap::default();
        map.insert(pattern("*.example.test"), ()).unwrap();
        map.insert(pattern("app.example.test"), ()).unwrap();

        let mut patterns = map.patterns().map(|p| p.to_string()).collect::<Vec<_>>();
        patterns.sort();
        assert_eq!(patterns, ["*.example.test", "app.example.test"]);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn hostname_shaped_patterns_parse_and_round_trip_through_display(
            value in "(\\*\\.)?[A-Za-z0-9]{1,10}(\\.[A-Za-z0-9]{1,10}){1,3}\\.?"
        ) {
            let parsed = PublicHostnamePattern::try_from(value.as_str());
            prop_assert!(parsed.is_ok(), "{value}: {parsed:?}");
            let parsed = parsed.unwrap();
            prop_assert_eq!(parsed.is_wildcard(), value.starts_with("*."));
            prop_assert_eq!(parsed.to_string(), value.trim_end_matches('.').to_ascii_lowercase());
            prop_assert_eq!(PublicHostnamePattern::try_from(parsed.to_string().as_str()), Ok(parsed));
        }

        #[test]
        fn wildcard_matches_any_valid_single_label_child(label in "[a-z0-9]{1,20}") {
            let child = hostname(&format!("{label}.preview.example.test"));
            prop_assert!(pattern("*.preview.example.test").matches(&child));
        }
    }
}
