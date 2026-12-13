//! A snapshot of the `RUNEWARP_*` environment, read once at process start.
//!
//! Preparation takes the snapshot as a value, so tests inject variables without touching the
//! process environment. An empty variable counts as unset, so Compose `${VAR}` interpolation
//! of an unset variable never overrides the file.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;

use super::keys::ConfigRole;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigEnvironment {
    variables: BTreeMap<String, String>,
}

/// A variable in a role's namespace that names no key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownVariable {
    pub name: String,
    /// The closest known variable, when one is close enough to be a likely typo.
    pub suggestion: Option<String>,
}

const ALL_PREFIX: &str = "RUNEWARP_";

/// Variables the repository already uses for builds, benchmarks and tests. They are never
/// config keys, so they are skipped rather than reported as unknown.
const RESERVED_PREFIXES: &[&str] = &[
    "RUNEWARP_BENCH_",
    "RUNEWARP_BUILD_",
    "RUNEWARP_BURST_",
    "RUNEWARP_DOCKER_",
    "RUNEWARP_TEST_",
];
const RESERVED_NAMES: &[&str] = &[
    "RUNEWARP_CLI_VERSION",
    "RUNEWARP_GIT_COMMIT",
    "RUNEWARP_IMAGE",
    "RUNEWARP_REPO_ROOT",
];
/// Test harnesses mark child processes with `RUNEWARP_*_CHILD`.
const RESERVED_SUFFIX: &str = "_CHILD";

impl ConfigEnvironment {
    /// Reads the current process's variables in `role`'s namespace, skipping reserved build,
    /// bench and test variables. A variable there whose name or value is not UTF-8 is an error
    /// naming it; variables outside the namespace are never decoded.
    pub fn from_process(role: ConfigRole) -> Result<Self, String> {
        Self::from_os_variables(role, std::env::vars_os())
    }

    fn from_os_variables(
        role: ConfigRole,
        variables: impl IntoIterator<Item = (OsString, OsString)>,
    ) -> Result<Self, String> {
        let mut selected = BTreeMap::new();
        for (name, value) in variables {
            let lossy_name = name.to_string_lossy();
            if !in_namespace(role, &lossy_name) || is_reserved(&lossy_name) {
                continue;
            }
            let Some(name) = name.to_str() else {
                return Err(format!(
                    "environment variable {lossy_name} has a name that is not valid UTF-8"
                ));
            };
            let value = value
                .into_string()
                .map_err(|_| format!("environment variable {name} is not valid UTF-8"))?;
            selected.insert(name.to_owned(), value);
        }
        Ok(Self {
            variables: selected,
        })
    }

    /// Builds a snapshot from explicit pairs, for tests and embedders.
    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self {
            variables: pairs
                .into_iter()
                .map(|(name, value)| (name.into(), value.into()))
                .collect(),
        }
    }

    /// Adds or replaces one variable.
    pub fn with(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.variables.insert(name.into(), value.into());
        self
    }

    /// A variable's value, or `None` when it is unset or empty.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.variables
            .get(name)
            .map(String::as_str)
            .filter(|value| !value.is_empty())
    }

    /// The snapshot without the variables `drop` picks.
    #[cfg(test)]
    pub(crate) fn without(mut self, drop: impl Fn(&str) -> bool) -> Self {
        self.variables.retain(|name, _| !drop(name));
        self
    }

    /// The role's `-c` mirror (`RUNEWARP_CONFIG` or `RUNEWARP_RELAY_CONFIG`), resolved against
    /// the working directory.
    pub fn config_path(&self, role: ConfigRole) -> Option<PathBuf> {
        self.get(role.config_env_var()).map(PathBuf::from)
    }

    /// Non-empty variables in `role`'s namespace that name no key, sorted by name.
    pub fn unknown_variables(&self, role: ConfigRole) -> Vec<UnknownVariable> {
        let known = known_variables(role);
        self.variables
            .iter()
            .filter(|(_, value)| !value.is_empty())
            .map(|(name, _)| name)
            .filter(|name| in_namespace(role, name) && !is_reserved(name))
            .filter(|name| !known.iter().any(|known| known == *name))
            .map(|name| UnknownVariable {
                name: name.clone(),
                suggestion: suggest(name, &known),
            })
            .collect()
    }
}

/// Every variable `role` reads: its keys, its compact items and its config-path variable.
pub fn known_variables(role: ConfigRole) -> Vec<String> {
    let mut known = role
        .keys()
        .iter()
        .map(|key| key.env_var(role))
        .collect::<Vec<_>>();
    known.extend(role.tables().iter().map(|table| table.env_var(role)));
    known.push(role.config_env_var().to_owned());
    known
}

/// Endpoint: `RUNEWARP_*` except `RUNEWARP_RELAY_*`. Relay: `RUNEWARP_RELAY_*`.
fn in_namespace(role: ConfigRole, name: &str) -> bool {
    let relay = ConfigRole::Relay.env_prefix();
    match role {
        ConfigRole::Endpoint => name.starts_with(ALL_PREFIX) && !name.starts_with(relay),
        ConfigRole::Relay => name.starts_with(relay),
        #[cfg(test)]
        ConfigRole::SharedEndpoint => in_namespace(ConfigRole::Endpoint, name),
        #[cfg(test)]
        ConfigRole::SharedRelay => in_namespace(ConfigRole::Relay, name),
    }
}

fn is_reserved(name: &str) -> bool {
    RESERVED_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
        || RESERVED_NAMES.contains(&name)
        || name.ends_with(RESERVED_SUFFIX)
}

/// The closest known name within two edits, plus one more per eight characters after
/// `RUNEWARP_`, so long names tolerate a little more.
fn suggest(name: &str, known: &[String]) -> Option<String> {
    let limit = 2 + name.len().saturating_sub(ALL_PREFIX.len()) / 8;
    known
        .iter()
        .map(|candidate| (edit_distance(name, candidate), candidate))
        .filter(|(distance, _)| *distance <= limit)
        .min_by_key(|(distance, _)| *distance)
        .map(|(_, candidate)| candidate.clone())
}

fn edit_distance(left: &str, right: &str) -> usize {
    let right = right.as_bytes();
    let mut previous = (0..=right.len()).collect::<Vec<_>>();
    for (row, left_byte) in left.bytes().enumerate() {
        let mut current = vec![row + 1; right.len() + 1];
        for (column, right_byte) in right.iter().enumerate() {
            let substitution = previous[column] + usize::from(left_byte != *right_byte);
            current[column + 1] = substitution
                .min(previous[column + 1] + 1)
                .min(current[column] + 1);
        }
        previous = current;
    }
    previous[right.len()]
}

#[cfg(test)]
mod tests {
    use super::{ConfigEnvironment, UnknownVariable, edit_distance};
    use crate::config::keys::ConfigRole;

    #[cfg(unix)]
    #[test]
    fn the_process_read_decodes_only_the_role_namespace() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let invalid = || OsString::from_vec(vec![0xff]);
        let variables = [
            (
                OsString::from("RUNEWARP_LOG_LEVEL"),
                OsString::from("debug"),
            ),
            (OsString::from("RUNEWARP_RELAY_HOSTNAME"), invalid()),
            (OsString::from("RUNEWARP_BENCH_RUN"), invalid()),
            (OsString::from("PATH"), invalid()),
        ];

        let endpoint =
            ConfigEnvironment::from_os_variables(ConfigRole::Endpoint, variables.clone())
                .expect("other namespaces are skipped");
        assert_eq!(endpoint.get("RUNEWARP_LOG_LEVEL"), Some("debug"));
        assert_eq!(endpoint.get("RUNEWARP_RELAY_HOSTNAME"), None);

        assert_eq!(
            ConfigEnvironment::from_os_variables(ConfigRole::Relay, variables),
            Err("environment variable RUNEWARP_RELAY_HOSTNAME is not valid UTF-8".to_owned())
        );
    }

    #[test]
    fn empty_variables_count_as_unset() {
        let environment = ConfigEnvironment::from_pairs([("RUNEWARP_RELAYS", "")]);
        assert_eq!(environment.get("RUNEWARP_RELAYS"), None);
        assert!(
            environment
                .unknown_variables(ConfigRole::Endpoint)
                .is_empty()
        );
    }

    #[test]
    fn unknown_variables_are_scoped_to_the_role_and_suggest_close_names() {
        let environment = ConfigEnvironment::from_pairs([
            ("RUNEWARP_RELAY", "a"),
            ("RUNEWARP_LOG_LEVLE", "debug"),
            ("RUNEWARP_RELAY_HOSTNAM", "relay.example.test"),
            ("RUNEWARP_RELAYS", "relay.example.test"),
            ("RUNEWARP_RELAY_HOSTNAME", "relay.example.test"),
            ("RUNEWARP_TOTALLY_DIFFERENT_THING", "x"),
        ]);

        assert_eq!(
            environment.unknown_variables(ConfigRole::Endpoint),
            vec![
                UnknownVariable {
                    name: "RUNEWARP_LOG_LEVLE".to_owned(),
                    suggestion: Some("RUNEWARP_LOG_LEVEL".to_owned()),
                },
                UnknownVariable {
                    name: "RUNEWARP_RELAY".to_owned(),
                    suggestion: Some("RUNEWARP_RELAYS".to_owned()),
                },
                UnknownVariable {
                    name: "RUNEWARP_TOTALLY_DIFFERENT_THING".to_owned(),
                    suggestion: None,
                },
            ]
        );
        assert_eq!(
            environment.unknown_variables(ConfigRole::Relay),
            vec![UnknownVariable {
                name: "RUNEWARP_RELAY_HOSTNAM".to_owned(),
                suggestion: Some("RUNEWARP_RELAY_HOSTNAME".to_owned()),
            }]
        );
    }

    #[test]
    fn reserved_build_bench_and_test_variables_are_skipped() {
        let environment = ConfigEnvironment::from_pairs([
            ("RUNEWARP_BENCH_ROLE", "relay"),
            ("RUNEWARP_TEST_SEED_CERTIFICATE", "x"),
            ("RUNEWARP_BUILD_COMMIT", "abc"),
            ("RUNEWARP_CLI_VERSION", "0.4.0"),
            ("RUNEWARP_TRACE_TEST_CHILD", "1"),
            ("RUNEWARP_RELAY_HOSTNAME_LOG_TEST_CHILD", "1"),
            ("RUNEWARP_CONFIG", "config.toml"),
            ("RUNEWARP_RELAY_CONFIG", "relay.toml"),
        ]);
        assert!(
            environment
                .unknown_variables(ConfigRole::Endpoint)
                .is_empty()
        );
        assert!(environment.unknown_variables(ConfigRole::Relay).is_empty());
    }

    #[test]
    fn edit_distance_counts_insertions_deletions_and_substitutions() {
        assert_eq!(edit_distance("kitten", "sitting"), 3);
        assert_eq!(edit_distance("", "abc"), 3);
        assert_eq!(edit_distance("same", "same"), 0);
    }
}
