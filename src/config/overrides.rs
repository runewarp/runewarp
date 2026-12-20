//! Layers flag and environment values onto a role's config document.
//!
//! Precedence per key is flag > environment > file > default. Values are checked against
//! their [`KeyKind`] first, so a bad value is reported with the flag or variable and the value
//! instead of as a file parse error. Paths resolve against the working directory. A list
//! replaces the file's list for that key. The `[acme]` switch adds or removes the table, and
//! any `acme.*` key also makes it present.

use std::collections::BTreeMap;
use std::path::PathBuf;

use super::ConfigErrorDetail;
use super::compact_item::split_items;
use super::environment::{ConfigEnvironment, UnknownVariable};
use super::keys::{ConfigKey, ConfigRole, ItemTable, KeyKind};

/// Flag values keyed by TOML key (`relays`, `acme.email`), as given on the command line. A
/// switch holds `true` (`--acme`) or `false` (`--no-acme`).
pub type ConfigFlags = BTreeMap<&'static str, String>;

/// What flags and the environment changed, for startup logs. Holds key and variable names
/// only, never values.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigOverrideReport {
    /// File lists that a flag or variable replaced, in key-table order.
    pub replaced_file_lists: Vec<ReplacedList>,
    /// Keys whose value came from the environment, in key-table order.
    pub environment_keys: Vec<EnvironmentKey>,
    /// Variables in the role's namespace that name no key.
    pub unknown_environment: Vec<UnknownVariable>,
    /// An identity key created at its default path on this start.
    pub created_identity_key: Option<CreatedIdentityKey>,
}

impl ConfigOverrideReport {
    /// The replaced list keys, such as `["relays", "service"]`.
    pub fn replaced_keys(&self) -> Vec<&'static str> {
        self.replaced_file_lists
            .iter()
            .map(|list| list.key)
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplacedList {
    pub key: &'static str,
    /// The flag (`--relays`) or variable (`RUNEWARP_RELAYS`) that replaced it.
    pub source: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentKey {
    /// The TOML key, or `config` for the config-path variable.
    pub key: &'static str,
    pub variable: String,
    /// Whether the selected config file also set this key.
    pub shadows_file: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedIdentityKey {
    pub path: PathBuf,
    /// The new identity's fingerprint (`rw1...`).
    pub identity: String,
}

/// A flag or variable's key and how to name it in an error, such as `--relays "a,b"`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OverrideSource {
    pub(crate) key: &'static str,
    pub(crate) label: String,
}

pub(crate) struct AppliedOverrides {
    pub(crate) report: ConfigOverrideReport,
    pub(crate) sources: Vec<OverrideSource>,
    pub(crate) messages: Vec<String>,
}

#[derive(Clone, Debug)]
enum Source {
    Environment(String),
    Flag,
}

#[derive(Clone, Debug)]
struct Entry {
    key: &'static ConfigKey,
    source: Source,
    label: String,
    value: toml::Value,
}

/// Applies `environment` then `flags` to `document` for `role`.
pub(crate) fn apply_overrides(
    role: ConfigRole,
    document: &mut toml::Table,
    flags: &ConfigFlags,
    environment: &ConfigEnvironment,
) -> AppliedOverrides {
    let mut flag_messages = Vec::new();
    let mut flag_layer = Vec::new();
    for (name, raw) in flags {
        let Some(key) = role.key(name) else {
            flag_messages.push(format!(
                "--{} is not a {} key",
                name.replace('.', "-"),
                role.log_label()
            ));
            continue;
        };
        let label = flag_label(key, raw);
        let converted = if raw.is_empty() {
            Err("a value is required".to_owned())
        } else {
            convert(key, raw)
        };
        match converted {
            Ok(value) => flag_layer.push(Entry {
                key,
                source: Source::Flag,
                label,
                value,
            }),
            Err(reason) => flag_messages.push(format!("{label}: {reason}")),
        }
    }

    let mut messages = Vec::new();
    let mut environment_layer = Vec::new();
    // A flag wins outright, so its key's variable is neither checked nor reported.
    for key in role
        .keys()
        .iter()
        .filter(|key| !flag_layer.iter().any(|entry| entry.key.key == key.key))
    {
        let variable = key.env_var(role);
        if let Some(raw) = environment.get(&variable) {
            let label = format!("{variable}={raw:?}");
            match convert(key, raw) {
                Ok(value) => environment_layer.push(Entry {
                    key,
                    source: Source::Environment(variable),
                    label,
                    value,
                }),
                Err(reason) => messages.push(format!("{label}: {reason}")),
            }
        }
    }

    messages.append(&mut flag_messages);
    let layers = [environment_layer, flag_layer];
    report_switch_conflicts(&layers, &mut messages);

    let file_keys = role
        .keys()
        .iter()
        .filter(|key| file_has(document, key))
        .map(|key| key.key)
        .collect::<Vec<_>>();
    let mut winners: BTreeMap<&'static str, &Entry> = BTreeMap::new();
    for entry in layers.iter().flatten() {
        apply(document, entry);
        winners.insert(entry.key.key, entry);
    }

    let mut report = ConfigOverrideReport {
        unknown_environment: environment.unknown_variables(role),
        ..ConfigOverrideReport::default()
    };
    let mut sources = Vec::new();
    for key in role.keys() {
        let Some(entry) = winners.get(key.key) else {
            continue;
        };
        // A higher source switched this key's table off, or a higher source's table key turned
        // this switch back on, so the entry has no effect.
        let removed_by_switch = key
            .table()
            .is_some_and(|table| !document.contains_key(table));
        let switch_overridden = key.kind == KeyKind::Switch
            && entry.value == toml::Value::Boolean(false)
            && document.contains_key(key.key);
        if removed_by_switch || switch_overridden {
            continue;
        }
        let in_file = file_keys.contains(&key.key);
        if key.kind == KeyKind::List && in_file {
            report.replaced_file_lists.push(ReplacedList {
                key: key.key,
                source: match &entry.source {
                    Source::Environment(variable) => variable.clone(),
                    Source::Flag => format!("--{}", key.flag()),
                },
            });
        }
        if let Source::Environment(variable) = &entry.source {
            report.environment_keys.push(EnvironmentKey {
                key: key.key,
                variable: variable.clone(),
                shadows_file: in_file,
            });
        }
        sources.push(OverrideSource {
            key: key.key,
            label: entry.label.clone(),
        });
    }

    AppliedOverrides {
        report,
        sources,
        messages,
    }
}

/// One compact item and how to name it in an error, such as `--tunnel "ITEM"` or
/// `RUNEWARP_RELAY_TUNNELS item "ITEM"`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LabeledItem {
    pub(crate) item: String,
    pub(crate) label: String,
}

/// The table-array items that replace the file's `[[service]]` or `[[tunnel]]` list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ItemsOverride {
    pub(crate) items: Vec<LabeledItem>,
    replaced: Option<ReplacedList>,
    environment_key: Option<EnvironmentKey>,
}

impl ItemsOverride {
    /// Adds this override's replace-with-log and environment entries to `report`.
    pub(crate) fn record(&self, report: &mut ConfigOverrideReport) {
        report.replaced_file_lists.extend(self.replaced.clone());
        report.environment_keys.extend(self.environment_key.clone());
    }
}

/// Picks the items of one of `role`'s table arrays: repeated flags, else the plural variable's
/// whitespace-separated items, else none (the file's list stands). An override removes the
/// file's list from `document` before any check, so a shadowed list is never validated.
pub(crate) fn take_items_override(
    role: ConfigRole,
    table: &'static ItemTable,
    document: &mut toml::Table,
    flags: &[String],
    environment: &ConfigEnvironment,
    error_detail: ConfigErrorDetail,
) -> Option<ItemsOverride> {
    let variable = table.env_var(role);
    let (items, source) = if !flags.is_empty() {
        (flag_items(table, flags, error_detail), Source::Flag)
    } else {
        let items = environment_items(&variable, environment, error_detail);
        if items.is_empty() {
            return None;
        }
        (items, Source::Environment(variable))
    };
    let in_file = document.remove(table.key).is_some();
    let source_name = match &source {
        Source::Environment(variable) => variable.clone(),
        Source::Flag => format!("--{}", table.flag()),
    };
    Some(ItemsOverride {
        items,
        replaced: in_file.then_some(ReplacedList {
            key: table.key,
            source: source_name,
        }),
        environment_key: match source {
            Source::Environment(variable) => Some(EnvironmentKey {
                key: table.key,
                variable,
                shadows_file: in_file,
            }),
            Source::Flag => None,
        },
    })
}

/// `table`'s repeated flag, one item each.
pub(crate) fn flag_items(
    table: &ItemTable,
    flags: &[String],
    error_detail: ConfigErrorDetail,
) -> Vec<LabeledItem> {
    flags
        .iter()
        .enumerate()
        .map(|(index, item)| LabeledItem {
            item: item.clone(),
            label: match error_detail {
                ConfigErrorDetail::Detailed => format!("--{} {item:?}", table.flag()),
                ConfigErrorDetail::Redacted => format!("--{} item {}", table.flag(), index + 1),
            },
        })
        .collect()
}

/// The whitespace-separated items of `variable`; none when it is unset.
pub(crate) fn environment_items(
    variable: &str,
    environment: &ConfigEnvironment,
    error_detail: ConfigErrorDetail,
) -> Vec<LabeledItem> {
    split_items(environment.get(variable).unwrap_or_default())
        .into_iter()
        .enumerate()
        .map(|(index, item)| LabeledItem {
            label: match error_detail {
                ConfigErrorDetail::Detailed => format!("{variable} item {item:?}"),
                ConfigErrorDetail::Redacted => format!("{variable} item {}", index + 1),
            },
            item,
        })
        .collect()
}

fn flag_label(key: &ConfigKey, raw: &str) -> String {
    match (key.kind, raw) {
        (KeyKind::Switch, "true") => format!("--{}", key.flag()),
        (KeyKind::Switch, "false") => format!("--{}", key.negated_flag()),
        _ => format!("--{} {raw:?}", key.flag()),
    }
}

/// A switch turned off conflicts with its table's keys given in the same source, since those
/// would otherwise silently do nothing. A higher source's key re-creates the table, and a lower
/// source's key is overridden.
fn report_switch_conflicts(layers: &[Vec<Entry>; 2], messages: &mut Vec<String>) {
    for layer in layers {
        for switch in layer.iter().filter(|entry| {
            entry.key.kind == KeyKind::Switch && entry.value == toml::Value::Boolean(false)
        }) {
            for entry in layer
                .iter()
                .filter(|entry| entry.key.table() == Some(switch.key.key))
            {
                messages.push(format!(
                    "{} conflicts with {}: it removes [{}]",
                    switch.label, entry.label, switch.key.key
                ));
            }
        }
    }
}

fn file_has(document: &toml::Table, key: &ConfigKey) -> bool {
    match key.key.split_once('.') {
        Some((table, name)) => document
            .get(table)
            .and_then(toml::Value::as_table)
            .is_some_and(|table| table.contains_key(name)),
        None => document.contains_key(key.key),
    }
}

fn apply(document: &mut toml::Table, entry: &Entry) {
    let key = entry.key;
    match (key.kind, key.key.split_once('.')) {
        (KeyKind::Switch, _) => {
            if entry.value == toml::Value::Boolean(true) {
                document
                    .entry(key.key)
                    .or_insert_with(|| toml::Value::Table(toml::Table::new()));
            } else {
                document.remove(key.key);
            }
        }
        (_, Some((table, name))) => {
            let table = document
                .entry(table)
                .or_insert_with(|| toml::Value::Table(toml::Table::new()));
            // A file that set `acme` to a non-table already fails to parse; leave it as is.
            if let Some(table) = table.as_table_mut() {
                table.insert(name.to_owned(), entry.value.clone());
            }
        }
        (_, None) => {
            document.insert(key.key.to_owned(), entry.value.clone());
        }
    }
}

/// Checks `raw` against `key`'s kind. The error is the reason alone.
fn convert(key: &ConfigKey, raw: &str) -> Result<toml::Value, String> {
    match key.kind {
        KeyKind::Text => Ok(toml::Value::String(raw.to_owned())),
        KeyKind::Path => std::path::absolute(raw)
            .map_err(|error| format!("cannot resolve the path: {error}"))
            .and_then(|path| {
                path.into_os_string()
                    .into_string()
                    .map_err(|_| "the path is not valid UTF-8".to_owned())
            })
            .map(toml::Value::String),
        KeyKind::List => {
            let items = raw.split(',').map(str::trim).collect::<Vec<_>>();
            if items.iter().any(|item| item.is_empty()) {
                return Err("empty item between commas".to_owned());
            }
            Ok(toml::Value::Array(
                items
                    .into_iter()
                    .map(|item| toml::Value::String(item.to_owned()))
                    .collect(),
            ))
        }
        KeyKind::Unsigned => raw
            .parse::<u64>()
            .ok()
            .and_then(|value| i64::try_from(value).ok())
            .map(toml::Value::Integer)
            .ok_or_else(|| "expected a non-negative integer".to_owned()),
        KeyKind::Integer => raw
            .parse::<i64>()
            .map(toml::Value::Integer)
            .map_err(|_| "expected an integer".to_owned()),
        KeyKind::Float => raw
            .parse::<f64>()
            .ok()
            .filter(|value| value.is_finite())
            .map(toml::Value::Float)
            .ok_or_else(|| "expected a number".to_owned()),
        KeyKind::Choice(choices) => {
            if choices.contains(&raw) {
                Ok(toml::Value::String(raw.to_owned()))
            } else {
                Err(format!("expected one of {}", choices.join(", ")))
            }
        }
        KeyKind::Switch => match raw {
            "true" => Ok(toml::Value::Boolean(true)),
            "false" => Ok(toml::Value::Boolean(false)),
            _ => Err("expected true or false".to_owned()),
        },
    }
}

/// Appends the flag or variable and its value to each message that names an overridden key
/// before its first `:`, so validation errors point at the source that set the value.
pub(crate) fn annotate_messages(messages: &mut [String], sources: &[OverrideSource]) {
    for message in messages.iter_mut() {
        let head = message.split(':').next().unwrap_or_default();
        let labels = sources
            .iter()
            .filter(|source| names_key(head, source.key))
            .map(|source| source.label.as_str())
            .collect::<Vec<_>>();
        if !labels.is_empty() {
            message.push_str(&format!(" (from {})", labels.join(", ")));
        }
    }
}

/// Whether `text` contains `key` as a whole token, so `hostname` does not match `hostnames`
/// and `acme` does not match `acme.email`.
fn names_key(text: &str, key: &str) -> bool {
    let is_part = |character: char| character.is_ascii_alphanumeric() || "-._".contains(character);
    text.match_indices(key).any(|(index, _)| {
        let before = text[..index].chars().next_back();
        let after = text[index + key.len()..].chars().next();
        !before.is_some_and(is_part) && !after.is_some_and(is_part)
    })
}

#[cfg(test)]
mod tests {
    use super::{ConfigFlags, OverrideSource, annotate_messages, apply_overrides};
    use crate::config::environment::ConfigEnvironment;
    use crate::config::keys::ConfigRole;

    fn document(text: &str) -> toml::Table {
        toml::from_str(text).expect("test document")
    }

    fn flags(pairs: &[(&'static str, &str)]) -> ConfigFlags {
        pairs
            .iter()
            .map(|(key, value)| (*key, (*value).to_owned()))
            .collect()
    }

    #[test]
    fn flags_beat_environment_and_environment_beats_the_file() {
        let mut document = document("log-level = \"warn\"\nlog-format = \"text\"\n");
        let applied = apply_overrides(
            ConfigRole::Endpoint,
            &mut document,
            &flags(&[("log-format", "json")]),
            &ConfigEnvironment::from_pairs([
                ("RUNEWARP_LOG_LEVEL", "debug"),
                ("RUNEWARP_LOG_FORMAT", "text"),
            ]),
        );

        assert!(applied.messages.is_empty(), "{:?}", applied.messages);
        assert_eq!(document["log-level"].as_str(), Some("debug"));
        assert_eq!(document["log-format"].as_str(), Some("json"));
        let keys = applied
            .report
            .environment_keys
            .iter()
            .map(|key| (key.key, key.variable.as_str(), key.shadows_file))
            .collect::<Vec<_>>();
        assert_eq!(keys, vec![("log-level", "RUNEWARP_LOG_LEVEL", true)]);
    }

    #[test]
    fn lists_replace_the_file_list_and_report_the_source() {
        let mut document = document("metrics-listeners = [\"127.0.0.1:9100\"]\n");
        let applied = apply_overrides(
            ConfigRole::Endpoint,
            &mut document,
            &flags(&[("relays", "a.example.test,b.example.test")]),
            &ConfigEnvironment::from_pairs([(
                "RUNEWARP_METRICS_LISTENERS",
                "127.0.0.1:9200, [::1]:9200",
            )]),
        );

        assert!(applied.messages.is_empty(), "{:?}", applied.messages);
        assert_eq!(
            document["metrics-listeners"],
            toml::Value::Array(vec!["127.0.0.1:9200".into(), "[::1]:9200".into()])
        );
        assert_eq!(
            document["relays"],
            toml::Value::Array(vec!["a.example.test".into(), "b.example.test".into()])
        );
        let replaced = applied
            .report
            .replaced_file_lists
            .iter()
            .map(|list| (list.key, list.source.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            replaced,
            vec![("metrics-listeners", "RUNEWARP_METRICS_LISTENERS")]
        );
    }

    #[test]
    fn values_are_checked_by_kind_and_errors_name_the_source_and_value() {
        let mut document = toml::Table::new();
        let applied = apply_overrides(
            ConfigRole::Relay,
            &mut document,
            &flags(&[("http-redirect-https-port", "https"), ("log-level", "")]),
            &ConfigEnvironment::from_pairs([
                ("RUNEWARP_RELAY_TRACE_SAMPLE_RATIO", "half"),
                ("RUNEWARP_RELAY_LOG_FORMAT", "yaml"),
                ("RUNEWARP_RELAY_VISITOR_LISTENERS", "0.0.0.0:443,,[::]:443"),
                ("RUNEWARP_RELAY_ACME", "yes"),
            ]),
        );

        assert_eq!(
            applied.messages,
            vec![
                "RUNEWARP_RELAY_ACME=\"yes\": expected true or false",
                "RUNEWARP_RELAY_VISITOR_LISTENERS=\"0.0.0.0:443,,[::]:443\": empty item between commas",
                "RUNEWARP_RELAY_LOG_FORMAT=\"yaml\": expected one of text, json",
                "RUNEWARP_RELAY_TRACE_SAMPLE_RATIO=\"half\": expected a number",
                "--http-redirect-https-port \"https\": expected an integer",
                "--log-level \"\": a value is required",
            ]
        );
        assert!(document.is_empty());
    }

    #[test]
    fn unsigned_values_reject_negative_numbers() {
        let mut document = toml::Table::new();
        let applied = apply_overrides(
            ConfigRole::Endpoint,
            &mut document,
            &flags(&[("max-visitor-streams", "-1")]),
            &ConfigEnvironment::default(),
        );
        assert_eq!(
            applied.messages,
            vec!["--max-visitor-streams \"-1\": expected a non-negative integer"]
        );
    }

    #[test]
    fn paths_resolve_against_the_working_directory() -> std::io::Result<()> {
        let mut document = document("ca-file = \"file-relative.crt\"\n");
        let applied = apply_overrides(
            ConfigRole::Endpoint,
            &mut document,
            &ConfigFlags::new(),
            &ConfigEnvironment::from_pairs([("RUNEWARP_CA_FILE", "certs/ca.crt")]),
        );
        assert!(applied.messages.is_empty());
        let expected = std::env::current_dir()?.join("certs/ca.crt");
        assert_eq!(document["ca-file"].as_str(), expected.to_str());
        Ok(())
    }

    #[test]
    fn acme_keys_imply_the_table_and_the_switch_adds_or_removes_it() {
        let mut keys_only = toml::Table::new();
        let applied = apply_overrides(
            ConfigRole::Endpoint,
            &mut keys_only,
            &ConfigFlags::new(),
            &ConfigEnvironment::from_pairs([("RUNEWARP_ACME_EMAIL", "ops@example.test")]),
        );
        assert!(applied.messages.is_empty());
        assert_eq!(
            keys_only["acme"]["email"].as_str(),
            Some("ops@example.test")
        );

        let mut switched_on = toml::Table::new();
        apply_overrides(
            ConfigRole::Relay,
            &mut switched_on,
            &ConfigFlags::new(),
            &ConfigEnvironment::from_pairs([("RUNEWARP_RELAY_ACME", "true")]),
        );
        assert_eq!(switched_on["acme"], toml::Value::Table(toml::Table::new()));

        let mut file_acme = document("[acme]\nemail = \"ops@example.test\"\n");
        let applied = apply_overrides(
            ConfigRole::Endpoint,
            &mut file_acme,
            &ConfigFlags::new(),
            &ConfigEnvironment::from_pairs([("RUNEWARP_ACME", "false")]),
        );
        assert!(applied.messages.is_empty());
        assert!(!file_acme.contains_key("acme"));
        assert!(applied.report.environment_keys[0].shadows_file);

        // A higher source's --no-acme beats lower-source acme keys.
        let mut flag_off = toml::Table::new();
        let applied = apply_overrides(
            ConfigRole::Endpoint,
            &mut flag_off,
            &flags(&[("acme", "false")]),
            &ConfigEnvironment::from_pairs([("RUNEWARP_ACME_EMAIL", "ops@example.test")]),
        );
        assert!(applied.messages.is_empty(), "{:?}", applied.messages);
        assert!(!flag_off.contains_key("acme"));
    }

    #[test]
    fn switching_acme_off_conflicts_with_acme_keys_in_the_same_source() {
        let mut document = toml::Table::new();
        let applied = apply_overrides(
            ConfigRole::Endpoint,
            &mut document,
            &ConfigFlags::new(),
            &ConfigEnvironment::from_pairs([
                ("RUNEWARP_ACME", "false"),
                ("RUNEWARP_ACME_EMAIL", "ops@example.test"),
            ]),
        );
        assert_eq!(
            applied.messages,
            vec![
                "RUNEWARP_ACME=\"false\" conflicts with RUNEWARP_ACME_EMAIL=\"ops@example.test\": it removes [acme]"
            ]
        );

        let applied = apply_overrides(
            ConfigRole::Relay,
            &mut toml::Table::new(),
            &flags(&[("acme", "false"), ("acme.email", "ops@example.test")]),
            &ConfigEnvironment::default(),
        );
        assert_eq!(
            applied.messages,
            vec!["--no-acme conflicts with --acme-email \"ops@example.test\": it removes [acme]"]
        );
    }

    #[test]
    fn higher_sources_beat_a_lower_acme_switch() {
        // A flag-level acme key makes [acme] present over RUNEWARP_ACME=false.
        let mut keys_over_switch = toml::Table::new();
        let applied = apply_overrides(
            ConfigRole::Endpoint,
            &mut keys_over_switch,
            &flags(&[("acme.state-dir", "/var/lib/acme")]),
            &ConfigEnvironment::from_pairs([("RUNEWARP_ACME", "false")]),
        );
        assert!(applied.messages.is_empty(), "{:?}", applied.messages);
        assert_eq!(
            keys_over_switch["acme"]["state-dir"].as_str(),
            Some("/var/lib/acme")
        );

        // --acme overrides RUNEWARP_ACME=false, so its own acme keys do not conflict.
        let mut switch_over_switch = toml::Table::new();
        let applied = apply_overrides(
            ConfigRole::Endpoint,
            &mut switch_over_switch,
            &flags(&[("acme", "true"), ("acme.email", "ops@example.test")]),
            &ConfigEnvironment::from_pairs([("RUNEWARP_ACME", "false")]),
        );
        assert!(applied.messages.is_empty(), "{:?}", applied.messages);
        assert_eq!(
            switch_over_switch["acme"]["email"].as_str(),
            Some("ops@example.test")
        );
    }

    #[test]
    fn keys_removed_by_a_higher_switch_are_not_reported() {
        let mut document = document("[acme]\nemail = \"file@example.test\"\n");
        let applied = apply_overrides(
            ConfigRole::Endpoint,
            &mut document,
            &flags(&[("acme", "false")]),
            &ConfigEnvironment::from_pairs([("RUNEWARP_ACME_EMAIL", "ops@example.test")]),
        );
        assert!(applied.messages.is_empty(), "{:?}", applied.messages);
        assert!(!document.contains_key("acme"));
        assert!(applied.report.environment_keys.is_empty());
        assert!(
            applied
                .sources
                .iter()
                .all(|source| source.key != "acme.email")
        );
    }

    #[test]
    fn a_flag_hides_an_invalid_variable_for_the_same_key() {
        let mut document = toml::Table::new();
        let applied = apply_overrides(
            ConfigRole::Endpoint,
            &mut document,
            &flags(&[("log-format", "json")]),
            &ConfigEnvironment::from_pairs([("RUNEWARP_LOG_FORMAT", "yaml")]),
        );
        assert!(applied.messages.is_empty(), "{:?}", applied.messages);
        assert_eq!(document["log-format"].as_str(), Some("json"));
    }

    #[test]
    fn each_role_reads_only_its_own_namespace() {
        let environment = ConfigEnvironment::from_pairs([
            ("RUNEWARP_RELAY_HOSTNAME", "relay.example.test"),
            ("RUNEWARP_RELAY_LOG_LEVEL", "debug"),
            ("RUNEWARP_LOG_LEVEL", "warn"),
            ("RUNEWARP_RELAYS", "relay.example.test"),
        ]);

        let mut endpoint = toml::Table::new();
        let applied = apply_overrides(
            ConfigRole::Endpoint,
            &mut endpoint,
            &ConfigFlags::new(),
            &environment,
        );
        assert!(applied.report.unknown_environment.is_empty());
        assert_eq!(endpoint["log-level"].as_str(), Some("warn"));
        assert!(!endpoint.contains_key("hostname"));

        let mut relay = toml::Table::new();
        let applied = apply_overrides(
            ConfigRole::Relay,
            &mut relay,
            &ConfigFlags::new(),
            &environment,
        );
        assert!(applied.report.unknown_environment.is_empty());
        assert_eq!(relay["log-level"].as_str(), Some("debug"));
        assert_eq!(relay["hostname"].as_str(), Some("relay.example.test"));
        assert!(!relay.contains_key("relays"));
    }

    #[test]
    fn annotations_name_the_source_of_keys_in_the_message_head() {
        let sources = vec![
            OverrideSource {
                key: "relays",
                label: "--relays \"a\"".to_owned(),
            },
            OverrideSource {
                key: "hostname",
                label: "RUNEWARP_RELAY_HOSTNAME=\"bad host\"".to_owned(),
            },
            OverrideSource {
                key: "acme",
                label: "--acme".to_owned(),
            },
        ];
        let mut messages = vec![
            "relays and control are mutually exclusive".to_owned(),
            "relays[0] is invalid: relays: nope".to_owned(),
            "hostname is invalid: bad".to_owned(),
            "tunnel[0].hostnames must not be empty".to_owned(),
            "acme.email must not be empty".to_owned(),
            "[acme] and cert-file/key-file are mutually exclusive".to_owned(),
        ];
        annotate_messages(&mut messages, &sources);
        assert_eq!(
            messages,
            vec![
                "relays and control are mutually exclusive (from --relays \"a\")",
                "relays[0] is invalid: relays: nope (from --relays \"a\")",
                "hostname is invalid: bad (from RUNEWARP_RELAY_HOSTNAME=\"bad host\")",
                "tunnel[0].hostnames must not be empty",
                "acme.email must not be empty",
                "[acme] and cert-file/key-file are mutually exclusive (from --acme)",
            ]
        );
    }
}
