//! The one table of scalar and scalar-list config keys for each role.
//!
//! Each entry is a TOML key (`relays`, `acme.email`). Its flag, environment variable and
//! `--help` group are derived from it, and the docs key reference is checked against it, so
//! the file, CLI and environment spellings cannot drift. Arrays of tables (`[[service]]`,
//! `[[tunnel]]`) use the compact item grammar instead; each role has one [`ItemTable`] that
//! names its repeatable flag, its plural variable and its option keys.

/// Which role reads a key: `runewarp run` (Endpoint) or `runewarp relay` (Relay).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigRole {
    Endpoint,
    Relay,
    /// [`Endpoint`](Self::Endpoint) with peers: Services they reach, `[[forward]]` and `[peers]`.
    #[cfg(test)]
    SharedEndpoint,
    /// [`Relay`](Self::Relay) with caller grants and the Visitor TCP PROXY keys.
    #[cfg(test)]
    SharedRelay,
}

impl ConfigRole {
    /// Every environment variable of this role starts with this prefix.
    pub const fn env_prefix(self) -> &'static str {
        match self {
            Self::Endpoint => "RUNEWARP_",
            Self::Relay => "RUNEWARP_RELAY_",
            #[cfg(test)]
            Self::SharedEndpoint => Self::Endpoint.env_prefix(),
            #[cfg(test)]
            Self::SharedRelay => Self::Relay.env_prefix(),
        }
    }

    /// The variable that mirrors `-c` / `--config` for this role.
    pub const fn config_env_var(self) -> &'static str {
        match self {
            Self::Endpoint => "RUNEWARP_CONFIG",
            Self::Relay => "RUNEWARP_RELAY_CONFIG",
            #[cfg(test)]
            Self::SharedEndpoint => Self::Endpoint.config_env_var(),
            #[cfg(test)]
            Self::SharedRelay => Self::Relay.config_env_var(),
        }
    }

    /// This role's key table.
    pub const fn keys(self) -> &'static [ConfigKey] {
        match self {
            Self::Endpoint => ENDPOINT_KEYS,
            Self::Relay => RELAY_KEYS,
            #[cfg(test)]
            Self::SharedEndpoint => ENDPOINT_KEYS,
            #[cfg(test)]
            Self::SharedRelay => shared::RELAY_KEYS,
        }
    }

    /// The prefix of this role's config log lines, such as `endpoint config`.
    pub const fn log_label(self) -> &'static str {
        match self {
            Self::Endpoint => "endpoint config",
            Self::Relay => "relay config",
            #[cfg(test)]
            Self::SharedEndpoint => Self::Endpoint.log_label(),
            #[cfg(test)]
            Self::SharedRelay => Self::Relay.log_label(),
        }
    }

    /// Finds a key by its TOML spelling, such as `acme.email`.
    pub fn key(self, name: &str) -> Option<&'static ConfigKey> {
        self.keys().iter().find(|key| key.key == name)
    }

    /// This role's array of tables: `[[service]]` or `[[tunnel]]`.
    pub const fn items(self) -> &'static ItemTable {
        match self {
            Self::Endpoint => &SERVICE_ITEMS,
            Self::Relay => &TUNNEL_ITEMS,
            #[cfg(test)]
            Self::SharedEndpoint => &shared::SERVICE_ITEMS,
            #[cfg(test)]
            Self::SharedRelay => &shared::TUNNEL_ITEMS,
        }
    }

    /// Every table this role writes as compact items.
    pub(crate) fn tables(self) -> Vec<&'static ItemTable> {
        match self {
            #[cfg(test)]
            Self::SharedEndpoint => vec![self.items(), &FORWARD_ITEMS, &PEER_ITEMS],
            _ => vec![self.items()],
        }
    }

    /// The Relay keys that require and trust a Visitor PROXY header.
    pub(crate) const fn visitor_proxy_keys(self) -> (&'static str, &'static str) {
        match self {
            #[cfg(test)]
            Self::SharedRelay => (
                "visitor-tcp-proxy-protocol",
                "visitor-tcp-proxy-trusted-networks",
            ),
            _ => ("visitor-proxy-protocol", "visitor-proxy-trusted-networks"),
        }
    }

    /// The Service key that sends a PROXY header to the Local backend.
    pub(crate) const fn service_proxy_key(self) -> &'static str {
        match self {
            #[cfg(test)]
            Self::SharedEndpoint => "visitor-tcp-proxy-protocol",
            _ => "proxy-protocol",
        }
    }
}

/// How a compact item option's value is read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ItemOptionKind {
    /// A string kept as given; paths stay relative to the working directory.
    Text,
    /// `true` or `false`.
    Bool,
    /// A list continued by following pieces without `=`. An empty value is an empty list.
    List,
}

/// One `,key=value` option of a compact item, named after its table key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ItemOption {
    pub key: &'static str,
    pub kind: ItemOptionKind,
}

/// An array of tables mirrored by a repeatable flag and one plural variable whose items are
/// separated by whitespace or newlines. Each item uses the compact grammar.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ItemTable {
    /// The TOML table name and flag, such as `service`.
    pub key: &'static str,
    /// Every key of one table, in docs order: the item's leading lists, then its options.
    pub fields: &'static [&'static str],
    /// The keys written as `,key=value` options.
    pub options: &'static [ItemOption],
    pub group: KeyGroup,
    /// The flag's value placeholder in `--help`.
    pub value_name: &'static str,
    /// One line of `--help` text.
    pub help: &'static str,
}

impl ItemTable {
    /// The repeatable flag without its leading dashes, such as `service`.
    pub fn flag(&self) -> &'static str {
        self.key
    }

    /// The plural variable for `role`, such as `RUNEWARP_SERVICES`.
    pub fn env_var(&self, role: ConfigRole) -> String {
        format!("{}{}S", role.env_prefix(), self.key.to_ascii_uppercase())
    }
}

const SERVICE_ITEMS: ItemTable = ItemTable {
    key: "service",
    fields: &[
        "visitor-hostnames",
        "backend",
        "visitor-tls",
        "proxy-protocol",
        "cert-file",
        "key-file",
    ],
    options: &[
        ItemOption {
            key: "visitor-tls",
            kind: ItemOptionKind::Text,
        },
        ItemOption {
            key: "proxy-protocol",
            kind: ItemOptionKind::Text,
        },
        ItemOption {
            key: "cert-file",
            kind: ItemOptionKind::Text,
        },
        ItemOption {
            key: "key-file",
            kind: ItemOptionKind::Text,
        },
    ],
    group: KeyGroup::Routing,
    value_name: "HOST[,HOST...]=TARGET[,key=value...]",
    help: "Add a Service; repeat for more. Replaces every [[service]] in config.toml",
};

const TUNNEL_ITEMS: ItemTable = ItemTable {
    key: "tunnel",
    fields: &[
        "visitor-hostnames",
        "allow-hosts",
        "http-redirect",
        "visitor-networks",
    ],
    options: &[
        ItemOption {
            key: "http-redirect",
            kind: ItemOptionKind::Bool,
        },
        ItemOption {
            key: "visitor-networks",
            kind: ItemOptionKind::List,
        },
    ],
    group: KeyGroup::Routing,
    value_name: "HOST[,HOST...]=IDENTITY[,IDENTITY...][,key=value...]",
    help: "Authorize a Tunnel; repeat for more. Replaces every [[tunnel]] in relay.toml",
};

#[cfg(test)]
pub(crate) use shared::{FORWARD_ITEMS, PEER_ITEMS};

/// The tables of the contract with peers.
#[cfg(test)]
mod shared {
    use super::{ConfigKey, ItemOption, ItemOptionKind, ItemTable, KeyGroup, KeyKind, key};

    const fn option(key: &'static str, kind: ItemOptionKind) -> ItemOption {
        ItemOption { key, kind }
    }

    pub(super) const SERVICE_ITEMS: ItemTable = ItemTable {
        key: "service",
        fields: &[
            "visitor-hostnames",
            "backend",
            "name",
            "allow-peers",
            "visitor-tls",
            "visitor-tcp-proxy-protocol",
            "cert-file",
            "key-file",
        ],
        options: &[
            option("name", ItemOptionKind::Text),
            option("allow-peers", ItemOptionKind::List),
            option("visitor-tls", ItemOptionKind::Text),
            option("visitor-tcp-proxy-protocol", ItemOptionKind::Text),
            option("cert-file", ItemOptionKind::Text),
            option("key-file", ItemOptionKind::Text),
        ],
        group: KeyGroup::Routing,
        value_name: "[HOST[,HOST...]=]TARGET[,TARGET][,key=value...]",
        help: "Add a Service; repeat for more. Replaces every [[service]] in config.toml",
    };

    pub(crate) const FORWARD_ITEMS: ItemTable = ItemTable {
        key: "forward",
        fields: &["listen", "target"],
        options: &[],
        group: KeyGroup::Routing,
        value_name: "LISTEN[,LISTEN]=PEER/SERVICE",
        help: "Add a Forward; repeat for more. Replaces every [[forward]] in config.toml",
    };

    /// `[peers]` is one table of names, so its flag and variable merge by name instead of
    /// replacing it.
    pub(crate) const PEER_ITEMS: ItemTable = ItemTable {
        key: "peer",
        fields: &[],
        options: &[],
        group: KeyGroup::Trust,
        value_name: "NAME=IDENTITY",
        help: "Name a peer's key; repeat for more. Replaces that name in config.toml's [peers]",
    };

    pub(super) const TUNNEL_ITEMS: ItemTable = ItemTable {
        key: "tunnel",
        fields: &[
            "visitor-hostnames",
            "allow-hosts",
            "allow-peers",
            "http-redirect",
            "visitor-networks",
        ],
        options: &[
            option("allow-peers", ItemOptionKind::List),
            option("http-redirect", ItemOptionKind::Bool),
            option("visitor-networks", ItemOptionKind::List),
        ],
        group: KeyGroup::Routing,
        value_name: "[HOST[,HOST...]=]IDENTITY[,IDENTITY...][,key=value...]",
        help: "Authorize a Tunnel; repeat for more. Replaces every [[tunnel]] in relay.toml",
    };

    /// Where the two Visitor PROXY keys sit in [`super::RELAY_KEYS`].
    const VISITOR_PROXY: usize = 16;

    pub(super) const RELAY_KEYS: &[ConfigKey] = &{
        let mut keys = [super::CONTROL; super::RELAY_KEYS.len()];
        let mut index = 0;
        while index < keys.len() {
            keys[index] = super::RELAY_KEYS[index];
            index += 1;
        }
        keys[VISITOR_PROXY] = key(
            "visitor-tcp-proxy-protocol",
            KeyKind::Text,
            KeyGroup::Listeners,
            "VERSION",
            "Require PROXY protocol (v2) on every Visitor TCP connection",
        );
        keys[VISITOR_PROXY + 1] = key(
            "visitor-tcp-proxy-trusted-networks",
            KeyKind::List,
            KeyGroup::Listeners,
            "CIDR[,...]",
            "Networks allowed to send Visitor PROXY protocol headers",
        );
        keys
    };
}

/// How a flag or environment value is read before it joins the config.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyKind {
    /// A string kept as given.
    Text,
    /// A path, resolved against the working directory.
    Path,
    /// A comma-separated list of strings.
    List,
    /// A non-negative integer.
    Unsigned,
    /// A signed integer.
    Integer,
    /// A floating-point number.
    Float,
    /// One of a fixed set of strings.
    Choice(&'static [&'static str]),
    /// An optional table's presence: `--x` / `--no-x`, or `true` / `false`.
    Switch,
}

/// The `--help` heading a flag is listed under.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyGroup {
    Routing,
    Trust,
    Certificates,
    Acme,
    Listeners,
    Observability,
    Runtime,
}

impl KeyGroup {
    pub const fn heading(self) -> &'static str {
        match self {
            Self::Routing => "Routing",
            Self::Trust => "Trust and identity",
            Self::Certificates => "Relay certificate",
            Self::Acme => "ACME",
            Self::Listeners => "Listeners",
            Self::Observability => "Observability",
            Self::Runtime => "Runtime",
        }
    }
}

/// One scalar or scalar-list config key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigKey {
    /// The TOML key; a nested key joins its table with `.`, such as `acme.email`.
    pub key: &'static str,
    pub kind: KeyKind,
    pub group: KeyGroup,
    /// The flag's value placeholder in `--help`.
    pub value_name: &'static str,
    /// One line of `--help` text.
    pub help: &'static str,
}

impl ConfigKey {
    /// The flag without its leading dashes: the TOML key with `.` replaced by `-`.
    pub fn flag(&self) -> String {
        self.key.replace('.', "-")
    }

    /// The switch's negating flag, such as `no-acme`.
    pub fn negated_flag(&self) -> String {
        format!("no-{}", self.flag())
    }

    /// The environment variable for `role`: its prefix plus the flag in upper snake case.
    pub fn env_var(&self, role: ConfigRole) -> String {
        format!(
            "{}{}",
            role.env_prefix(),
            self.flag().replace('-', "_").to_ascii_uppercase()
        )
    }

    /// The table a nested key belongs to, such as `acme` for `acme.email`.
    pub fn table(&self) -> Option<&'static str> {
        self.key.split_once('.').map(|(table, _)| table)
    }
}

const LOG_LEVELS: &[&str] = &["off", "error", "warn", "info", "debug", "trace"];
const LOG_FORMATS: &[&str] = &["text", "json"];

const fn key(
    key: &'static str,
    kind: KeyKind,
    group: KeyGroup,
    value_name: &'static str,
    help: &'static str,
) -> ConfigKey {
    ConfigKey {
        key,
        kind,
        group,
        value_name,
        help,
    }
}

const LOG_LEVEL: ConfigKey = key(
    "log-level",
    KeyKind::Choice(LOG_LEVELS),
    KeyGroup::Observability,
    "LEVEL",
    "Runtime stderr log level: off, error, warn, info, debug or trace",
);
const LOG_FORMAT: ConfigKey = key(
    "log-format",
    KeyKind::Choice(LOG_FORMATS),
    KeyGroup::Observability,
    "FORMAT",
    "Runtime stderr log format: text or json",
);
const OTLP_TRACES_ENDPOINT: ConfigKey = key(
    "otlp-traces-endpoint",
    KeyKind::Text,
    KeyGroup::Observability,
    "URL",
    "OTLP/HTTP URL to export trace spans to",
);
const TRACE_SAMPLE_RATIO: ConfigKey = key(
    "trace-sample-ratio",
    KeyKind::Float,
    KeyGroup::Observability,
    "RATIO",
    "Parent-based trace sampling ratio in 0.0..=1.0",
);
const METRICS_LISTENERS: ConfigKey = key(
    "metrics-listeners",
    KeyKind::List,
    KeyGroup::Observability,
    "IP:PORT[,...]",
    "Prometheus metrics listener addresses",
);
const CONTROL: ConfigKey = key(
    "control",
    KeyKind::Text,
    KeyGroup::Routing,
    "HOSTNAME[:PORT]",
    "Control address; enables Managed mode",
);
const CA_FILE: ConfigKey = key(
    "ca-file",
    KeyKind::Path,
    KeyGroup::Trust,
    "PATH",
    "PEM bundle selecting Exclusive CA trust instead of system roots",
);
const GRACEFUL_SHUTDOWN_DURATION: ConfigKey = key(
    "graceful-shutdown-duration",
    KeyKind::Text,
    KeyGroup::Runtime,
    "DURATION",
    "Graceful shutdown drain window, such as 60s",
);
const ACME: ConfigKey = key(
    "acme",
    KeyKind::Switch,
    KeyGroup::Acme,
    "",
    "Enable ACME as if the config file had an [acme] table (--no-acme removes it). Registers an \
     account with the ACME CA (Let's Encrypt by default, accepting its terms); issued hostnames \
     appear in public Certificate Transparency logs",
);
const ACME_EMAIL: ConfigKey = key(
    "acme.email",
    KeyKind::Text,
    KeyGroup::Acme,
    "EMAIL",
    "ACME account contact email; omitted registers no contact",
);
const ACME_DIRECTORY: ConfigKey = key(
    "acme.directory",
    KeyKind::Text,
    KeyGroup::Acme,
    "URL",
    "ACME directory URL; defaults to Let's Encrypt production",
);
const ACME_DIRECTORY_CA_FILE: ConfigKey = key(
    "acme.directory-ca-file",
    KeyKind::Path,
    KeyGroup::Acme,
    "PATH",
    "PEM bundle trusted for the ACME directory's TLS",
);
const ACME_STATE_DIR: ConfigKey = key(
    "acme.state-dir",
    KeyKind::Path,
    KeyGroup::Acme,
    "PATH",
    "ACME account and certificate state directory",
);

/// `config.toml` keys read by `runewarp run`.
pub const ENDPOINT_KEYS: &[ConfigKey] = &[
    key(
        "relays",
        KeyKind::List,
        KeyGroup::Routing,
        "HOSTNAME[:PORT][,...]",
        "Relay addresses; mutually exclusive with control",
    ),
    CONTROL,
    CA_FILE,
    key(
        "identity-key",
        KeyKind::Path,
        KeyGroup::Trust,
        "PATH",
        "Endpoint identity key file",
    ),
    ACME,
    ACME_EMAIL,
    ACME_DIRECTORY,
    ACME_DIRECTORY_CA_FILE,
    ACME_STATE_DIR,
    LOG_LEVEL,
    LOG_FORMAT,
    OTLP_TRACES_ENDPOINT,
    TRACE_SAMPLE_RATIO,
    METRICS_LISTENERS,
    key(
        "max-visitor-streams",
        KeyKind::Unsigned,
        KeyGroup::Runtime,
        "COUNT",
        "Shared Visitor stream budget, 256 to 1048576",
    ),
    GRACEFUL_SHUTDOWN_DURATION,
];

/// `relay.toml` keys read by `runewarp relay`.
pub const RELAY_KEYS: &[ConfigKey] = &[
    key(
        "hostname",
        KeyKind::Text,
        KeyGroup::Routing,
        "HOSTNAME",
        "Relay hostname identifying this Relay",
    ),
    CONTROL,
    CA_FILE,
    key(
        "identity-key",
        KeyKind::Path,
        KeyGroup::Trust,
        "PATH",
        "Relay identity key file (Managed mode)",
    ),
    key(
        "cert-file",
        KeyKind::Path,
        KeyGroup::Certificates,
        "PATH",
        "Relay TLS certificate PEM file",
    ),
    key(
        "key-file",
        KeyKind::Path,
        KeyGroup::Certificates,
        "PATH",
        "Relay TLS private key PEM file",
    ),
    ACME,
    ACME_EMAIL,
    ACME_DIRECTORY,
    ACME_DIRECTORY_CA_FILE,
    ACME_STATE_DIR,
    key(
        "visitor-listeners",
        KeyKind::List,
        KeyGroup::Listeners,
        "IP:PORT[,...]",
        "Visitor TLS listener addresses",
    ),
    key(
        "tunnel-listeners",
        KeyKind::List,
        KeyGroup::Listeners,
        "IP:PORT[,...]",
        "Tunnel (UDP) listener addresses",
    ),
    key(
        "readiness-listeners",
        KeyKind::List,
        KeyGroup::Listeners,
        "IP:PORT[,...]",
        "Readiness probe listener addresses",
    ),
    key(
        "http-redirect-listeners",
        KeyKind::List,
        KeyGroup::Listeners,
        "IP:PORT[,...]",
        "Plaintext HTTP-to-HTTPS redirect listener addresses",
    ),
    key(
        "http-redirect-https-port",
        KeyKind::Integer,
        KeyGroup::Listeners,
        "PORT",
        "HTTPS port written into redirect Location values",
    ),
    key(
        "visitor-proxy-protocol",
        KeyKind::Text,
        KeyGroup::Listeners,
        "VERSION",
        "Require PROXY protocol (v2) on every Visitor connection",
    ),
    key(
        "visitor-proxy-trusted-networks",
        KeyKind::List,
        KeyGroup::Listeners,
        "CIDR[,...]",
        "Networks allowed to send Visitor PROXY protocol headers",
    ),
    LOG_LEVEL,
    LOG_FORMAT,
    OTLP_TRACES_ENDPOINT,
    TRACE_SAMPLE_RATIO,
    METRICS_LISTENERS,
    GRACEFUL_SHUTDOWN_DURATION,
];

#[cfg(test)]
mod tests {
    use super::{ConfigRole, KeyKind};

    const ROLES: [ConfigRole; 4] = [
        ConfigRole::Endpoint,
        ConfigRole::Relay,
        ConfigRole::SharedEndpoint,
        ConfigRole::SharedRelay,
    ];

    #[test]
    fn the_contract_with_peers_only_renames_the_visitor_proxy_keys() {
        let names = |role: ConfigRole| role.keys().iter().map(|key| key.key).collect::<Vec<_>>();
        assert_eq!(
            names(ConfigRole::SharedEndpoint),
            names(ConfigRole::Endpoint)
        );
        let renamed: Vec<_> = names(ConfigRole::Relay)
            .into_iter()
            .map(|name| match name {
                "visitor-proxy-protocol" => "visitor-tcp-proxy-protocol",
                "visitor-proxy-trusted-networks" => "visitor-tcp-proxy-trusted-networks",
                name => name,
            })
            .collect();
        assert_eq!(names(ConfigRole::SharedRelay), renamed);
        let variables: Vec<_> = ConfigRole::SharedEndpoint
            .tables()
            .iter()
            .map(|table| (table.flag(), table.env_var(ConfigRole::SharedEndpoint)))
            .collect();
        assert_eq!(
            variables,
            [
                ("service", "RUNEWARP_SERVICES".to_owned()),
                ("forward", "RUNEWARP_FORWARDS".to_owned()),
                ("peer", "RUNEWARP_PEERS".to_owned()),
            ]
        );
    }

    #[test]
    fn flags_and_variables_follow_the_naming_rule() {
        let endpoint = ConfigRole::Endpoint;
        let relay = ConfigRole::Relay;
        let email = endpoint.key("acme.email").expect("acme.email");
        assert_eq!(email.flag(), "acme-email");
        assert_eq!(email.env_var(endpoint), "RUNEWARP_ACME_EMAIL");
        assert_eq!(email.env_var(relay), "RUNEWARP_RELAY_ACME_EMAIL");
        let relays = endpoint.key("relays").expect("relays");
        assert_eq!(relays.env_var(endpoint), "RUNEWARP_RELAYS");
        let hostname = relay.key("hostname").expect("hostname");
        assert_eq!(hostname.env_var(relay), "RUNEWARP_RELAY_HOSTNAME");
        let acme = endpoint.key("acme").expect("acme");
        assert_eq!(acme.negated_flag(), "no-acme");
        assert_eq!(acme.env_var(relay), "RUNEWARP_RELAY_ACME");
    }

    #[test]
    fn table_arrays_take_a_repeatable_flag_and_one_plural_variable() {
        let services = ConfigRole::Endpoint.items();
        assert_eq!(services.flag(), "service");
        assert_eq!(services.env_var(ConfigRole::Endpoint), "RUNEWARP_SERVICES");
        let tunnels = ConfigRole::Relay.items();
        assert_eq!(tunnels.flag(), "tunnel");
        assert_eq!(tunnels.env_var(ConfigRole::Relay), "RUNEWARP_RELAY_TUNNELS");
        for role in ROLES {
            let items = role.items();
            for option in items.options {
                assert!(items.fields.contains(&option.key), "{}", option.key);
            }
            assert!(
                role.keys()
                    .iter()
                    .all(|key| key.flag() != items.flag()
                        && key.env_var(role) != items.env_var(role)),
                "{role:?}"
            );
        }
    }

    #[test]
    fn endpoint_keys_never_start_with_relay() {
        for key in ConfigRole::Endpoint.keys() {
            assert!(!key.key.starts_with("relay-"), "{}", key.key);
            assert!(
                !key.env_var(ConfigRole::Endpoint)
                    .starts_with(ConfigRole::Relay.env_prefix()),
                "{}",
                key.key
            );
        }
    }

    #[test]
    fn root_keys_never_start_with_a_table_name_and_dash() {
        for role in ROLES {
            let tables = role
                .keys()
                .iter()
                .filter_map(|key| key.table())
                .collect::<Vec<_>>();
            for key in role.keys().iter().filter(|key| key.table().is_none()) {
                for table in &tables {
                    assert!(
                        !key.key.starts_with(&format!("{table}-")),
                        "{} would collide with [{table}] keys",
                        key.key
                    );
                }
            }
        }
    }

    #[test]
    fn keys_are_unique_and_flags_and_variables_do_not_collide() {
        for role in ROLES {
            let mut flags = Vec::new();
            for key in role.keys() {
                flags.push(key.flag());
                if key.kind == KeyKind::Switch {
                    flags.push(key.negated_flag());
                }
            }
            let mut unique = flags.clone();
            unique.sort();
            unique.dedup();
            assert_eq!(unique.len(), flags.len(), "{role:?}: {flags:?}");
            assert!(!flags.iter().any(|flag| flag == "config"), "{role:?}");
            let config_var = role.config_env_var();
            assert!(
                !role
                    .keys()
                    .iter()
                    .any(|key| key.env_var(role) == config_var),
                "{role:?}"
            );
        }
    }

    #[test]
    fn list_keys_are_plural_and_nested_keys_have_a_switch() {
        for role in ROLES {
            for key in role.keys() {
                if key.kind == KeyKind::List {
                    assert!(key.key.ends_with('s'), "{}", key.key);
                }
                if let Some(table) = key.table() {
                    assert_eq!(
                        role.key(table).map(|switch| switch.kind),
                        Some(KeyKind::Switch),
                        "{}",
                        key.key
                    );
                }
            }
        }
    }
}
