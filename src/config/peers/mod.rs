//! Config for peers: `[peers]` pins, `[[forward]]`, what a Service offers peers and whom a Relay
//! Tunnel lets call. `runewarp run` takes all of it. `runewarp connect` takes only the pins and
//! one destination, and neither hosts nor listens.
//!
//! Nothing here resolves a name by DNS, and no warning names an alias or a key.

#[cfg(test)]
pub(crate) mod relay_tests;
#[cfg(test)]
pub(crate) mod tests;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::Deserialize;

use super::compact_item::{ItemShape, parse_compact_item};
use super::endpoint::EndpointRuntimeArgs;
use super::keys::{ConfigRole, FORWARD_ITEMS, PEER_ITEMS};
use super::overrides::{
    EnvironmentKey, ItemsOverride, LabeledItem, environment_items, flag_items, take_items_override,
};
use super::preparation::endpoint::{PreparedEndpointConfig, PreparedEndpointServiceConfig};
use super::preparation::relay::PreparedRelayTunnelConfig;
use super::service_target::{ByTransport, parse_backends, parse_listens};
use super::{
    ConfigErrorDetail, ItemFields, LogLevel, MAX_ENDPOINT_SERVICES, RawUrls, ValidatedRelayTunnel,
    take_star, validate_endpoint_identity_list, validate_prepared_relay_tunnel,
};

pub(crate) const IDLE_ENDPOINT_WARNING: &str =
    "no Services or Forwards are configured; Endpoint is idle";
use crate::EndpointIdentity;
use crate::endpoint::peer::{
    INVALID_SERVICE_NAME, PeerName, ServiceConfig, TargetName, valid_alias, valid_name,
};
use crate::listener_socket::ListenerBindTarget;
use crate::relay::authorization::{MAX_CALLERS_PER_RELAY, MAX_CALLERS_PER_TUNNEL};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) enum EndpointCommand {
    #[default]
    Run,
    /// Carry one TCP connection over stdio to this `PEER/SERVICE`.
    Connect(String),
}

/// What an Endpoint offers peers and reaches on them, ready for the runtime. The default has no
/// pins, peer Services, Forwards or call.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EndpointPeers {
    /// Local names, sorted.
    pub(crate) pins: Vec<(String, EndpointIdentity)>,
    /// The Services peers may reach. Those for Visitors are in [`super::EndpointConfig::services`].
    pub(crate) services: Vec<ServiceConfig>,
    pub(crate) forwards: Vec<ForwardConfig>,
    /// The destination of `runewarp connect`.
    pub(crate) call: Option<TargetName>,
    /// Lines for the startup log. They count Forwards in config order, and never hold a name, a key
    /// or an address.
    pub(crate) warnings: Vec<String>,
}

impl EndpointPeers {
    /// The peer each Forward names.
    pub(crate) fn names(&self) -> Vec<PeerName> {
        self.forwards
            .iter()
            .map(|forward| forward.target.peer.clone())
            .collect()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ForwardConfig {
    pub(crate) tcp: Option<Listen>,
    pub(crate) udp: Option<Listen>,
    pub(crate) target: TargetName,
}

impl ForwardConfig {
    fn listens(&self) -> impl Iterator<Item = (&'static str, Listen)> {
        let tcp = self.tcp.map(|listen| ("tcp", listen));
        tcp.into_iter()
            .chain(self.udp.map(|listen| ("udp", listen)))
    }
}

/// Where one transport of a Forward listens.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Listen {
    /// `localhost` or no host: both loopback addresses.
    Loopback(u16),
    Address(SocketAddr),
}

impl Listen {
    /// Every address to bind. All must bind, except that a host without IPv6 may skip the one
    /// nobody wrote.
    pub(crate) fn addresses(&self) -> Vec<ListenerBindTarget> {
        match *self {
            Self::Loopback(port) => vec![
                ListenerBindTarget::explicit((Ipv4Addr::LOCALHOST, port).into()),
                ListenerBindTarget::implicit_default((Ipv6Addr::LOCALHOST, port).into()),
            ],
            Self::Address(address) => vec![ListenerBindTarget::explicit(address)],
        }
    }

    fn is_loopback(&self) -> bool {
        match self {
            Self::Loopback(_) => true,
            Self::Address(address) => address.ip().is_loopback(),
        }
    }
}

impl fmt::Display for Listen {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Loopback(port) => write!(formatter, "localhost:{port}"),
            Self::Address(address) => address.fmt(formatter),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct RawForwardConfig {
    pub(crate) listen: Option<RawUrls>,
    pub(crate) target: Option<String>,
}

/// Every source's part of [`EndpointPeers`] in one place, before validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PreparedPeers {
    command: EndpointCommand,
    pins: BTreeMap<String, PreparedPin>,
    forwards: Vec<PreparedForward>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PreparedPin {
    key: String,
    item_label: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PreparedForward {
    listen: Option<RawUrls>,
    target: Option<String>,
    item_label: Option<String>,
}

/// Reports unknown `[[forward]]` fields, and returns `endpoint` without the tables that only
/// `role` knows.
pub(super) fn known_tables(
    role: ConfigRole,
    endpoint: &toml::Table,
    error_detail: ConfigErrorDetail,
    messages: &mut Vec<String>,
) -> toml::Table {
    let mut endpoint = endpoint.clone();
    debug_assert_eq!(role, ConfigRole::Endpoint);
    endpoint.remove("peers");
    let forwards = endpoint.remove(FORWARD_ITEMS.key);
    for forward in forwards.iter().filter_map(toml::Value::as_array).flatten() {
        if let Some(forward) = forward.as_table() {
            super::push_unknown_table_fields_in(
                "[[forward]]",
                forward,
                FORWARD_ITEMS.fields,
                error_detail,
                messages,
            );
        }
    }
    endpoint
}

/// The flags and environment of the contract with peers, taken before anything checks the file.
pub(super) struct Layer {
    command: EndpointCommand,
    pins: MergedPins,
    forwards: Option<ItemsOverride>,
    messages: Vec<String>,
    error_detail: ConfigErrorDetail,
}

impl Layer {
    /// Merge pins into `document` and take what replaces or shadows the rest of it. Returns the
    /// arguments left for the ordinary keys and Services.
    pub(super) fn take(
        document: &mut toml::Table,
        runtime: &EndpointRuntimeArgs,
        error_detail: ConfigErrorDetail,
    ) -> (EndpointRuntimeArgs, Self) {
        let mut runtime = runtime.clone();
        let command = match runtime.call.take() {
            Some(target) => EndpointCommand::Connect(target),
            None => EndpointCommand::Run,
        };
        let mut messages = Vec::new();
        if matches!(command, EndpointCommand::Connect(_)) {
            keep_call_inputs(document, &mut runtime, &mut messages);
        }
        let peers = std::mem::take(&mut runtime.peers);
        let pins = merge_pins(document, &peers, &runtime, error_detail, &mut messages);
        let forwards = take_items_override(
            runtime.role(),
            &FORWARD_ITEMS,
            document,
            &std::mem::take(&mut runtime.forwards),
            &runtime.environment,
            error_detail,
        );
        let layer = Self {
            command,
            pins,
            forwards,
            messages,
            error_detail,
        };
        (runtime, layer)
    }

    /// Default stderr log level when neither file, environment nor flag sets `log-level`.
    pub(super) fn default_log_level(&self) -> LogLevel {
        match self.command {
            EndpointCommand::Run => LogLevel::Info,
            EndpointCommand::Connect(_) => LogLevel::Error,
        }
    }

    /// Complete `prepared` with what the file had left after [`Self::take`].
    pub(super) fn apply(
        mut self,
        prepared: &mut PreparedEndpointConfig,
        pins: BTreeMap<String, String>,
        forwards: Vec<RawForwardConfig>,
    ) {
        let forwards = match self.forwards {
            Some(replacing) => {
                replacing.record(&mut prepared.overrides);
                let items = replacing.items.into_iter();
                items
                    .filter_map(|item| forward_item(item, self.error_detail, &mut self.messages))
                    .collect()
            }
            None => forwards
                .into_iter()
                .map(|forward| PreparedForward {
                    listen: forward.listen,
                    target: forward.target,
                    item_label: None,
                })
                .collect(),
        };
        let pins = pins
            .into_iter()
            .map(|(name, key)| {
                let item_label = self.pins.labels.remove(&name);
                (name, PreparedPin { key, item_label })
            })
            .collect();
        prepared.peers = Some(PreparedPeers {
            command: self.command,
            pins,
            forwards,
        });
        prepared
            .overrides
            .environment_keys
            .extend(self.pins.environment_key);
        prepared.extra_messages.append(&mut self.messages);
    }
}

/// A call shares the daemon's config but hosts and binds nothing, so whatever only the daemon
/// needs is never read.
fn keep_call_inputs(
    document: &mut toml::Table,
    runtime: &mut EndpointRuntimeArgs,
    messages: &mut Vec<String>,
) {
    const DAEMON_ONLY: [&str; 4] = ["service", "forward", "acme", "metrics-listeners"];
    let daemon_only =
        |key: &str| DAEMON_ONLY.contains(&key.split_once('.').map_or(key, |(table, _)| table));
    document.retain(|key, _| !daemon_only(key));
    for flag in runtime.flags.keys().filter(|key| daemon_only(key)) {
        messages.push(format!("--{} is for runewarp run", flag.replace('.', "-")));
    }
    runtime.flags.retain(|key, _| !daemon_only(key));
    let role = runtime.role();
    let keys = role.keys().iter().filter(|key| daemon_only(key.key));
    let tables = role.tables().into_iter();
    let variables: HashSet<String> = keys
        .map(|key| key.env_var(role))
        .chain(
            tables
                .filter(|table| daemon_only(table.key))
                .map(|table| table.env_var(role)),
        )
        .collect();
    let environment = std::mem::take(&mut runtime.environment);
    runtime.environment = environment.without(|name| variables.contains(name));
}

/// Where the pins that no file decides came from.
struct MergedPins {
    /// How to name the item behind each one.
    labels: HashMap<String, String>,
    /// For the startup log, when the variable decides any of them.
    environment_key: Option<EnvironmentKey>,
}

/// Write each pin of the environment and then of the flags over the file's.
fn merge_pins(
    document: &mut toml::Table,
    flags: &[String],
    runtime: &EndpointRuntimeArgs,
    error_detail: ConfigErrorDetail,
    messages: &mut Vec<String>,
) -> MergedPins {
    let variable = PEER_ITEMS.env_var(runtime.role());
    let from_variable = environment_items(&variable, &runtime.environment, error_detail);
    let layers = [
        (from_variable, variable.as_str()),
        (flag_items(&PEER_ITEMS, flags, error_detail), "--peer"),
    ];
    let mut labels = HashMap::new();
    // Each pin the variable decides, and whether the file has that name too.
    let mut decided = HashMap::new();
    for (items, source) in layers {
        let mut seen = HashSet::new();
        for (index, LabeledItem { item, label }) in items.into_iter().enumerate() {
            let position = index + 1;
            let (name, key) = match single_pair(&item, PEER_SHAPE) {
                Ok((mut names, key)) if names.len() == 1 => (names.remove(0), key),
                Ok(_) => {
                    messages.push(format!("{label}: expected {}", PEER_SHAPE.usage));
                    continue;
                }
                Err(error) => {
                    let message = match error_detail {
                        ConfigErrorDetail::Detailed => format!("{label}: {error}"),
                        ConfigErrorDetail::Redacted => format!("{label}: invalid peer entry"),
                    };
                    messages.push(message);
                    continue;
                }
            };
            if !seen.insert(name.clone()) {
                let message = match error_detail {
                    ConfigErrorDetail::Detailed => format!("{source} {name}: given twice"),
                    ConfigErrorDetail::Redacted => {
                        format!("{source} item {position}: given twice")
                    }
                };
                messages.push(message);
                continue;
            }
            let pins = document
                .entry("peers")
                .or_insert_with(|| toml::Value::Table(toml::Table::new()));
            // A file that set `peers` to a non-table already fails to parse; leave it as is.
            if let Some(pins) = pins.as_table_mut() {
                let replaced = pins.insert(name.clone(), toml::Value::String(key));
                if source == variable {
                    decided.insert(name.clone(), replaced.is_some());
                } else {
                    decided.remove(&name);
                }
                labels.insert(name, label);
            }
        }
    }
    let shadows_file = decided.values().any(|in_file| *in_file);
    MergedPins {
        labels,
        environment_key: (!decided.is_empty()).then_some(EnvironmentKey {
            key: "peers",
            variable,
            shadows_file,
        }),
    }
}

const PEER_SHAPE: ItemShape = ItemShape {
    usage: "NAME=IDENTITY",
    name: "peer name",
    value: "identity",
};

const FORWARD_SHAPE: ItemShape = ItemShape {
    usage: "LISTEN[,LISTEN]=PEER/SERVICE",
    name: "listen",
    value: "target",
};

/// An item that is names and one value, without options.
fn single_pair(item: &str, shape: ItemShape) -> Result<(Vec<String>, String), String> {
    let parsed = parse_compact_item(item, &[], shape)?;
    let [value] =
        <[String; 1]>::try_from(parsed.values).map_err(|_| format!("expected {}", shape.usage))?;
    Ok((parsed.names, value))
}

fn forward_item(
    LabeledItem { item, label }: LabeledItem,
    error_detail: ConfigErrorDetail,
    messages: &mut Vec<String>,
) -> Option<PreparedForward> {
    match single_pair(&item, FORWARD_SHAPE) {
        Ok((listens, target)) => Some(PreparedForward {
            listen: Some(RawUrls::Many(listens)),
            target: Some(target),
            item_label: Some(label),
        }),
        Err(error) => {
            let message = match error_detail {
                ConfigErrorDetail::Detailed => format!("{label}: {error}"),
                ConfigErrorDetail::Redacted => format!("{label}: invalid forward entry"),
            };
            messages.push(message);
            None
        }
    }
}

/// Validates Service names, uniqueness and the 256 limit when loading without peer or CLI context.
pub(super) fn validate_visitor_services_only(
    services: Vec<PreparedEndpointServiceConfig>,
    error_detail: ConfigErrorDetail,
    messages: &mut Vec<String>,
) -> (Vec<PreparedEndpointServiceConfig>, EndpointPeers) {
    let mut peers = EndpointPeers::default();
    check_service_count(&services, messages);
    let mut names = HashSet::new();
    for (index, service) in services.iter().enumerate() {
        check_service_name(
            index,
            service.name.as_deref(),
            service.item_label.as_deref(),
            &mut names,
            error_detail,
            messages,
        );
    }
    if services.is_empty() && messages.is_empty() {
        peers.warnings.push(IDLE_ENDPOINT_WARNING.to_owned());
    }
    (services, peers)
}

fn check_service_count(services: &[PreparedEndpointServiceConfig], messages: &mut Vec<String>) {
    if services.len() > MAX_ENDPOINT_SERVICES {
        messages.push(format!(
            "at most {MAX_ENDPOINT_SERVICES} Services may be configured (found {})",
            services.len()
        ));
    }
}

fn check_service_name(
    index: usize,
    name: Option<&str>,
    item_label: Option<&str>,
    seen: &mut HashSet<String>,
    error_detail: ConfigErrorDetail,
    messages: &mut Vec<String>,
) {
    let position = index + 1;
    let fields = ItemFields {
        table: "service",
        item_label,
    };
    let subject = match (item_label, error_detail) {
        (Some(label), _) => format!("{label}: name"),
        (None, ConfigErrorDetail::Detailed) => {
            format!("Service {position} (service[{index}].name)")
        }
        (None, ConfigErrorDetail::Redacted) => format!("Service {position} name"),
    };
    let Some(name) = name else {
        let remedy = match (item_label, error_detail) {
            (Some(_), _) => "add ,name=<name>",
            (None, ConfigErrorDetail::Detailed) => "set name = \"<name>\"",
            (None, ConfigErrorDetail::Redacted) => "set name",
        };
        messages.push(format!(
            "{subject} is required; {remedy} ({INVALID_SERVICE_NAME})"
        ));
        return;
    };
    if !valid_name(name) {
        messages.push(format!("{subject} is invalid: {INVALID_SERVICE_NAME}"));
        return;
    }
    if !seen.insert(name.to_owned()) {
        let message = match error_detail {
            ConfigErrorDetail::Detailed => {
                format!(
                    "{} `{name}` is used by another Service",
                    fields.field("name")
                )
            }
            ConfigErrorDetail::Redacted => match item_label {
                Some(_) => format!("{} is used by another Service", fields.field("name")),
                None => format!("Service {position} name is used by another Service"),
            },
        };
        messages.push(message);
    }
}

pub(super) struct PeerValidationOptions {
    pub(super) managed: bool,
    pub(super) acme_present: bool,
    pub(super) check_service_tls_material: bool,
    pub(super) error_detail: ConfigErrorDetail,
}

/// Validates everything peers add. Returns the Services left for Visitors, by their TCP backend,
/// for the ordinary checks.
pub(super) fn validate(
    prepared: PreparedPeers,
    services: Vec<PreparedEndpointServiceConfig>,
    options: PeerValidationOptions,
    managed_services: &mut BTreeMap<String, super::ManagedServiceConfig>,
    messages: &mut Vec<String>,
) -> (Vec<PreparedEndpointServiceConfig>, EndpointPeers) {
    let PeerValidationOptions {
        managed,
        acme_present,
        check_service_tls_material,
        error_detail,
    } = options;
    let PreparedPeers {
        command,
        pins,
        forwards,
    } = prepared;
    let known: HashSet<String> = pins.keys().cloned().collect();
    let mut peers = EndpointPeers {
        pins: pins
            .into_iter()
            .enumerate()
            .filter_map(|(index, (name, pin))| {
                validate_pin(index + 1, name, pin, error_detail, messages)
            })
            .collect(),
        ..EndpointPeers::default()
    };
    if let EndpointCommand::Connect(target) = command {
        match TargetName::parse(&target) {
            Ok(target) => {
                if let Some(alias) = unpinned(&target, &known).filter(|_| !managed) {
                    let message = match error_detail {
                        ConfigErrorDetail::Detailed => {
                            format!("connect target is invalid: `{alias}` is not in [peers]")
                        }
                        ConfigErrorDetail::Redacted => {
                            "connect target is invalid: a peer alias is not in [peers]".to_owned()
                        }
                    };
                    messages.push(message);
                }
                peers.call = Some(target);
            }
            Err(error) => messages.push(format!("connect target is invalid: {error}")),
        }
        return (Vec::new(), peers);
    }
    check_service_count(&services, messages);

    let mut visitors = Vec::new();
    let mut names = HashSet::new();
    for (index, service) in services.into_iter().enumerate() {
        check_service_name(
            index,
            service.name.as_deref(),
            service.item_label.as_deref(),
            &mut names,
            error_detail,
            messages,
        );
        let (visitor, offered) = validate_service(
            service,
            &known,
            managed,
            acme_present,
            check_service_tls_material,
            managed_services,
            error_detail,
            messages,
        );
        visitors.extend(visitor);
        if let Some(offered) = offered {
            peers.services.push(offered);
        }
    }

    let mut bound = HashSet::new();
    for (index, forward) in forwards.into_iter().enumerate() {
        let position = index + 1;
        let Some(forward) = validate_forward(position, forward, &mut bound, error_detail, messages)
        else {
            continue;
        };
        for (transport, listen) in forward.listens() {
            if !listen.is_loopback() {
                peers.warnings.push(format!(
                    "Forward {position} listens for {transport} beyond loopback: whoever can reach it acts with this Endpoint's rights"
                ));
            }
        }
        // Persistent Forwards resolve only literal `rw1` keys and local `[peers]` in both modes.
        if unpinned(&forward.target, &known).is_some() {
            peers.warnings.push(format!(
                "Forward {position} carries nothing until [peers] has its target's name"
            ));
        }
        peers.forwards.push(forward);
    }
    if visitors.is_empty()
        && managed_services.is_empty()
        && peers.services.is_empty()
        && peers.forwards.is_empty()
    {
        peers.warnings.push(IDLE_ENDPOINT_WARNING.to_owned());
    }
    (visitors, peers)
}

fn validate_pin(
    position: usize,
    name: String,
    pin: PreparedPin,
    error_detail: ConfigErrorDetail,
    messages: &mut Vec<String>,
) -> Option<(String, EndpointIdentity)> {
    let subject = pin.item_label.unwrap_or_else(|| match error_detail {
        ConfigErrorDetail::Detailed => format!("peers.{name}"),
        ConfigErrorDetail::Redacted => format!("peers entry {position}"),
    });
    if !valid_alias(&name) {
        let message = match error_detail {
            ConfigErrorDetail::Detailed => format!(
                "{subject}: `{name}` is not a valid peer name; use 1-63 lowercase letters, digits or interior hyphens, not starting with `rw1`"
            ),
            ConfigErrorDetail::Redacted => format!(
                "{subject}: invalid peer name; use 1-63 lowercase letters, digits or interior hyphens, not starting with `rw1`"
            ),
        };
        messages.push(message);
        return None;
    }
    match pin.key.parse() {
        Ok(key) => Some((name, key)),
        Err(error) => {
            messages.push(format!("{subject}: {error}"));
            None
        }
    }
}

fn unpinned<'a>(target: &'a TargetName, known: &HashSet<String>) -> Option<&'a str> {
    match &target.peer {
        PeerName::Alias(alias) if !known.contains(alias) => Some(alias),
        _ => None,
    }
}

/// Validates the half of a Service that peers see. Returns the half for Visitors, if it has one.
#[allow(clippy::too_many_arguments)]
fn validate_service(
    service: PreparedEndpointServiceConfig,
    known: &HashSet<String>,
    managed: bool,
    acme_present: bool,
    check_service_tls_material: bool,
    managed_services: &mut BTreeMap<String, super::ManagedServiceConfig>,
    error_detail: ConfigErrorDetail,
    messages: &mut Vec<String>,
) -> (Option<PreparedEndpointServiceConfig>, Option<ServiceConfig>) {
    let label = service.item_label.clone();
    let fields = ItemFields {
        table: "service",
        item_label: label.as_deref(),
    };
    let before = messages.len();
    let for_visitors = service.visitor_hostnames.is_some();
    let allow_peers = fields.sibling("allow-peers");
    if !for_visitors && !service.managed_hostnames && service.allow_peers.is_none() {
        messages.push(shape_message(&fields));
    }
    let proxy_key = ConfigRole::Endpoint.service_proxy_key();
    if service.proxy_protocol.is_some() && service.allow_peers.is_some() {
        messages.push(format!(
            "{} cannot be combined with {allow_peers}",
            fields.field(proxy_key)
        ));
    }
    if !for_visitors && !service.managed_hostnames {
        for (key, set) in [
            ("visitor-tls", service.visitor_tls.is_some()),
            ("cert-file", service.cert_file.is_some()),
            ("key-file", service.key_file.is_some()),
        ] {
            if set {
                messages.push(requires_hostnames(&fields, key));
            }
        }
    }

    let backends = match &service.backend {
        Some(backend) => parse_backends(backend.all()).map_err(|error| match error_detail {
            ConfigErrorDetail::Detailed => format!(" {error}"),
            ConfigErrorDetail::Redacted => " is invalid".to_owned(),
        }),
        None => Err(" is required".to_owned()),
    };
    let backends = backends.and_then(|backends| {
        if backends.udp.is_some() && service.allow_peers.is_none() {
            return Err(format!(" udp:// requires {allow_peers}"));
        }
        Ok(backends)
    });
    let backends = match backends {
        Ok(backends) => {
            if for_visitors && backends.tcp.is_none() {
                messages.push(format!(
                    "{} needs a tcp:// backend",
                    fields.field("visitor-hostnames")
                ));
            }
            Some(backends)
        }
        Err(error) => {
            messages.push(format!("{}{error}", fields.field("backend")));
            None
        }
    };
    if service.managed_hostnames {
        let key = fields.field("managed-hostnames");
        if !managed {
            messages.push(format!("{key} requires Managed mode"));
        }
        if service.proxy_protocol.is_some() && service.allow_peers.is_none() {
            messages.push(requires_hostnames(&fields, proxy_key));
        }
        if for_visitors {
            messages.push(format!("{key} cannot be combined with visitor-hostnames"));
        }
        let tls_mode = if for_visitors {
            None
        } else {
            match service.visitor_tls.as_deref() {
                None | Some("passthrough") => Some(super::EndpointTlsMode::Passthrough),
                Some("terminate") => Some(super::EndpointTlsMode::Terminate),
                Some(_) => {
                    messages.push(format!(
                        "{} must be \"passthrough\" or \"terminate\"",
                        fields.field("visitor-tls")
                    ));
                    None
                }
            }
        };
        let mut cert_valid = true;
        let mut certificate = None;
        if !for_visitors {
            match (service.cert_file.clone(), service.key_file.clone()) {
                (Some(_), None) | (None, Some(_)) => {
                    messages.push(format!(
                        "{} and {} must both be set or both omitted",
                        fields.field("cert-file"),
                        fields.sibling("key-file")
                    ));
                    cert_valid = false;
                }
                (Some(cert_file), Some(key_file)) => {
                    if tls_mode != Some(super::EndpointTlsMode::Terminate) {
                        messages.push(format!(
                            "{} and {} are allowed only with visitor-tls = \"terminate\"",
                            fields.field("cert-file"),
                            fields.sibling("key-file")
                        ));
                        cert_valid = false;
                    } else {
                        let cert_file = super::validate_existing_file(
                            &fields.field("cert-file"),
                            cert_file,
                            messages,
                        );
                        let key_file = super::validate_existing_file(
                            &fields.field("key-file"),
                            key_file,
                            messages,
                        );
                        match (cert_file, key_file) {
                            (Some(cert_file), Some(key_file)) if !check_service_tls_material => {
                                certificate = Some(super::ServiceCertificateFiles {
                                    cert_file,
                                    key_file,
                                });
                            }
                            (Some(cert_file), Some(key_file)) => {
                                if let Err(error) = crate::tls_material::validate_leaf_tls_material(
                                    &cert_file,
                                    &key_file,
                                    &[] as &[&str],
                                ) {
                                    messages.push(fields.item_message(
                                        &format!("Service TLS material is invalid: {error}"),
                                        &format!("Service TLS material is invalid: {error}"),
                                    ));
                                    cert_valid = false;
                                } else {
                                    certificate = Some(super::ServiceCertificateFiles {
                                        cert_file,
                                        key_file,
                                    });
                                }
                            }
                            _ => {
                                cert_valid = false;
                            }
                        }
                    }
                }
                (None, None) if tls_mode == Some(super::EndpointTlsMode::Terminate) => {
                    if !acme_present {
                        messages.push(format!(
                            "{} = \"terminate\" with {key} requires {} and {}, or [acme] / --acme",
                            fields.field("visitor-tls"),
                            fields.sibling("cert-file"),
                            fields.sibling("key-file")
                        ));
                        cert_valid = false;
                    }
                }
                (None, None) => {}
            }
        }
        if let Some(backends) = &backends {
            match (&service.name, &backends.tcp, tls_mode) {
                (Some(name), Some(tcp), Some(tls_mode)) if cert_valid => {
                    managed_services.insert(
                        name.clone(),
                        super::ManagedServiceConfig {
                            backend_address: tcp.clone(),
                            tls_mode,
                            certificate,
                        },
                    );
                }
                (_, None, _) => messages.push(format!("{key} needs a tcp:// backend")),
                _ => {}
            }
        }
    }
    let allow = service
        .allow_peers
        .as_ref()
        .map(|callers| validate_callers(&fields, callers, known, error_detail, messages));

    let offered = match (&service.name, allow, &backends) {
        (Some(name), Some(allow), Some(ByTransport { tcp, udp }))
            if valid_name(name) && messages.len() == before =>
        {
            Some(ServiceConfig {
                name: name.clone(),
                tcp: tcp.clone(),
                udp: udp.clone(),
                allow,
            })
        }
        _ => None,
    };
    // The Visitor checks still report their own errors beside an error above.
    let visitor = for_visitors.then(|| {
        let tcp = backends.and_then(|backends| backends.tcp);
        PreparedEndpointServiceConfig {
            backend: Some(RawUrls::One(match tcp {
                Some(address) => format!("tcp://{address}"),
                // Already reported; this stands in so that nothing is reported twice.
                None => "tcp://unknown:1".to_owned(),
            })),
            ..service
        }
    });
    (visitor, offered)
}

fn shape_message(fields: &ItemFields<'_>) -> String {
    let reason = "needs visitor-hostnames, allow-peers or both";
    fields.item_message(&format!("{}[] {reason}", fields.table), reason)
}

fn requires_hostnames(fields: &ItemFields<'_>, key: &str) -> String {
    format!(
        "{} requires {}",
        fields.field(key),
        fields.sibling("visitor-hostnames")
    )
}

/// The peers a Service admits: `None` for `["*"]`, whomever the Relay admits.
fn validate_callers(
    fields: &ItemFields<'_>,
    callers: &[String],
    known: &HashSet<String>,
    error_detail: ConfigErrorDetail,
    messages: &mut Vec<String>,
) -> Option<Vec<PeerName>> {
    let field = fields.field("allow-peers");
    if callers.iter().any(|caller| caller == "*") {
        if callers.len() > 1 {
            messages.push(format!("{field}: `*` must be the only entry"));
        }
        return None;
    }
    let mut allowed = Vec::with_capacity(callers.len());
    for caller in callers {
        match PeerName::parse(caller) {
            Ok(PeerName::Alias(alias)) if !known.contains(&alias) => {
                let message = match error_detail {
                    ConfigErrorDetail::Detailed => format!("{field}: `{alias}` is not in [peers]"),
                    ConfigErrorDetail::Redacted => {
                        format!("{field}: a peer alias is not in [peers]")
                    }
                };
                messages.push(message);
            }
            Ok(peer) if allowed.contains(&peer) => {}
            Ok(peer) => allowed.push(peer),
            Err(error) => messages.push(format!("{field} is invalid: {error}")),
        }
    }
    Some(allowed)
}

/// Validates one Forward. `bound` holds every address that earlier ones bind.
fn validate_forward(
    position: usize,
    forward: PreparedForward,
    bound: &mut HashSet<(&'static str, SocketAddr)>,
    error_detail: ConfigErrorDetail,
    messages: &mut Vec<String>,
) -> Option<ForwardConfig> {
    let fields = ItemFields {
        table: "forward",
        item_label: forward.item_label.as_deref(),
    };
    let listen = match (error_detail, forward.item_label.as_deref()) {
        (ConfigErrorDetail::Redacted, None) => format!("Forward {position} listen"),
        _ => fields.field("listen"),
    };
    let target_field = match (error_detail, forward.item_label.as_deref()) {
        (ConfigErrorDetail::Redacted, None) => format!("Forward {position} target"),
        _ => fields.field("target"),
    };
    let listens = match forward
        .listen
        .as_ref()
        .map(|urls| parse_listens(urls.all()))
    {
        Some(Ok(listens)) => Some(listens),
        Some(Err(error)) => {
            let message = match error_detail {
                ConfigErrorDetail::Detailed => format!("{listen} {error}"),
                ConfigErrorDetail::Redacted => format!("{listen} is invalid"),
            };
            messages.push(message);
            None
        }
        None => {
            messages.push(format!("{listen} is required"));
            None
        }
    };
    let target = match forward.target.as_deref().map(TargetName::parse) {
        Some(Ok(target)) => Some(target),
        Some(Err(error)) => {
            messages.push(format!("{target_field} is invalid: {error}"));
            None
        }
        None => {
            messages.push(format!("{target_field} is required"));
            None
        }
    };
    let ByTransport { tcp, udp } = listens?;
    let forward = ForwardConfig {
        tcp,
        udp,
        target: target?,
    };
    for (transport, listens) in forward.listens() {
        for ListenerBindTarget { address, .. } in listens.addresses() {
            if !bound.insert((transport, address)) {
                let message = match error_detail {
                    ConfigErrorDetail::Detailed => format!(
                        "{listen}: another Forward already listens on {transport}://{address}"
                    ),
                    ConfigErrorDetail::Redacted => {
                        format!("{listen} duplicates another Forward's {transport} address")
                    }
                };
                messages.push(message);
            }
        }
    }
    Some(forward)
}

/// Validates a Relay Tunnel that may serve Visitors, peers or both.
pub(super) fn validate_tunnel(
    tunnel: PreparedRelayTunnelConfig,
    http_redirect_enabled: bool,
    messages: &mut Vec<String>,
) -> ValidatedRelayTunnel {
    let label = tunnel.item_label.clone();
    let fields = ItemFields {
        table: "tunnel",
        item_label: label.as_deref(),
    };
    if tunnel.visitor_hostnames.is_none() {
        if tunnel.allow_peers.is_none() {
            messages.push(shape_message(&fields));
        }
        for (key, set) in [
            ("http-redirect", tunnel.http_redirect.is_some()),
            ("visitor-networks", tunnel.visitor_networks.is_some()),
        ] {
            if set {
                messages.push(requires_hostnames(&fields, key));
            }
        }
    }
    let field = fields.field("allow-peers");
    let (callers, _) = take_star(
        &field,
        tunnel.allow_peers.clone(),
        "a Relay admits only the caller keys it lists",
        messages,
    );
    let callers = callers.map(|callers| {
        if callers.is_empty() {
            return Vec::new();
        }
        let mut seen = HashSet::new();
        let mut callers = validate_endpoint_identity_list(&field, callers, messages);
        callers.retain(|caller| seen.insert(caller.clone()));
        if callers.len() > MAX_CALLERS_PER_TUNNEL {
            messages.push(format!(
                "{field} must contain at most {MAX_CALLERS_PER_TUNNEL} distinct identities"
            ));
        }
        callers
    });
    ValidatedRelayTunnel {
        callers,
        ..validate_prepared_relay_tunnel(tunnel, false, http_redirect_enabled, messages)
    }
}

/// Bounds the callers of all Tunnels together.
pub(super) fn validate_caller_total(tunnels: &[ValidatedRelayTunnel], messages: &mut Vec<String>) {
    let total: usize = tunnels
        .iter()
        .filter_map(|tunnel| tunnel.callers.as_ref())
        .map(Vec::len)
        .sum();
    if total > MAX_CALLERS_PER_RELAY {
        messages.push(format!(
            "allow-peers must grant at most {MAX_CALLERS_PER_RELAY} callers across all Relay Tunnels"
        ));
    }
}

impl super::RelayConfig {
    /// Each Tunnel with the callers it admits, as the Relay's index takes them. A Tunnel without
    /// an entry in `callers` admits none.
    pub(crate) fn tunnel_policies(
        &self,
    ) -> Vec<(
        super::RelayTunnelConfig,
        crate::relay::authorization::PeerPolicy,
    )> {
        let callers = self.callers.iter().cloned().chain(std::iter::repeat(None));
        self.tunnels.iter().cloned().zip(callers).collect()
    }
}

/// The variables that a Relay of the earlier contract read its Visitor PROXY trust from. Another
/// unknown variable only warns, but ignoring one of these could leave a Relay trusting, or not
/// trusting, senders against its operator's intent.
pub(super) fn reject_retired_variables(
    environment: &super::ConfigEnvironment,
    messages: &mut Vec<String>,
) {
    for (retired, now) in super::keys::RETIRED_VISITOR_PROXY_VARIABLES {
        if environment.get(retired).is_some() {
            messages.push(format!("{retired} is no longer read; use {now}"));
        }
    }
}
