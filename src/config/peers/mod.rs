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
    ItemFields, RawUrls, ValidatedRelayTunnel, take_star, validate_endpoint_identity_list,
    validate_prepared_relay_tunnel,
};
use crate::EndpointIdentity;
use crate::endpoint::peer::{
    INVALID_SERVICE_NAME, PeerName, ServiceConfig, TargetName, valid_alias, valid_name,
};
use crate::listener_socket::ListenerBindTarget;
use crate::relay::authorization::{MAX_CALLERS_PER_RELAY, MAX_CALLERS_PER_TUNNEL};

/// What the contract with peers adds to the command line.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct SharedArgs {
    pub(crate) command: EndpointCommand,
    /// `--forward` items. When any are given they replace the file's `[[forward]]` list.
    pub(crate) forwards: Vec<String>,
    /// `--peer` items, merged by name over `RUNEWARP_PEERS` and the file's `[peers]`.
    pub(crate) peers: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) enum EndpointCommand {
    #[default]
    Run,
    /// Carry one TCP connection over stdio to this `PEER/SERVICE`.
    Connect(String),
}

/// What an Endpoint offers peers and reaches on them, ready for the runtime.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct EndpointPeers {
    /// Local names, sorted.
    pub(crate) pins: Vec<(String, EndpointIdentity)>,
    /// The Services peers may reach. Those for Visitors are in [`super::EndpointConfig::services`].
    pub(crate) services: Vec<ServiceConfig>,
    pub(crate) forwards: Vec<ForwardConfig>,
    /// The destination of `runewarp connect`.
    pub(crate) call: Option<TargetName>,
    /// Lines for the startup log. They never hold an alias or a key.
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
    /// Whether `forwards` came from items, whose own errors are already reported.
    forwards_from_items: bool,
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
    messages: &mut Vec<String>,
) -> toml::Table {
    let mut endpoint = endpoint.clone();
    if role == ConfigRole::SharedEndpoint {
        endpoint.remove("peers");
        let forwards = endpoint.remove(FORWARD_ITEMS.key);
        for forward in forwards.iter().filter_map(toml::Value::as_array).flatten() {
            if let Some(forward) = forward.as_table() {
                super::push_unknown_table_fields(forward, FORWARD_ITEMS.fields, messages);
            }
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
}

impl Layer {
    /// Merge pins into `document` and take what replaces or shadows the rest of it. Returns the
    /// arguments left for the ordinary keys and Services.
    pub(super) fn take(
        document: &mut toml::Table,
        runtime: &EndpointRuntimeArgs,
    ) -> (EndpointRuntimeArgs, Option<Self>) {
        let mut runtime = runtime.clone();
        let Some(shared) = runtime.shared.clone() else {
            return (runtime, None);
        };
        let mut messages = Vec::new();
        if matches!(shared.command, EndpointCommand::Connect(_)) {
            keep_call_inputs(document, &mut runtime, &mut messages);
        }
        let pins = merge_pins(document, &shared.peers, &runtime, &mut messages);
        let forwards = take_items_override(
            runtime.role(),
            &FORWARD_ITEMS,
            document,
            &shared.forwards,
            &runtime.environment,
        );
        let layer = Self {
            command: shared.command,
            pins,
            forwards,
            messages,
        };
        (runtime, Some(layer))
    }

    /// What a config without a file still lacks, given whether it has Services.
    pub(super) fn missing(&self, has_services: bool) -> Option<&'static str> {
        let hosts_or_listens = has_services || self.forwards.is_some();
        (self.command == EndpointCommand::Run && !hosts_or_listens).then_some(
            "--service or --forward (or RUNEWARP_SERVICES or RUNEWARP_FORWARDS) is required when no endpoint config is selected",
        )
    }

    /// Complete `prepared` with what the file had left after [`Self::take`].
    pub(super) fn apply(
        mut self,
        prepared: &mut PreparedEndpointConfig,
        pins: BTreeMap<String, String>,
        forwards: Vec<RawForwardConfig>,
    ) {
        prepared.role = ConfigRole::SharedEndpoint;
        let forwards_from_items = self.forwards.is_some();
        let forwards = match self.forwards {
            Some(replacing) => {
                replacing.record(&mut prepared.overrides);
                let items = replacing.items.into_iter();
                items
                    .filter_map(|item| forward_item(item, &mut self.messages))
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
            forwards_from_items,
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
    messages: &mut Vec<String>,
) -> MergedPins {
    let variable = PEER_ITEMS.env_var(runtime.role());
    let from_variable = environment_items(&variable, &runtime.environment);
    let layers = [
        (from_variable, variable.as_str()),
        (flag_items(&PEER_ITEMS, flags), "--peer"),
    ];
    let mut labels = HashMap::new();
    // Each pin the variable decides, and whether the file has that name too.
    let mut decided = HashMap::new();
    for (items, source) in layers {
        let mut seen = HashSet::new();
        for LabeledItem { item, label } in items {
            let (name, key) = match single_pair(&item, PEER_SHAPE) {
                Ok((mut names, key)) if names.len() == 1 => (names.remove(0), key),
                Ok(_) => {
                    messages.push(format!("{label}: expected {}", PEER_SHAPE.usage));
                    continue;
                }
                Err(error) => {
                    messages.push(format!("{label}: {error}"));
                    continue;
                }
            };
            if !seen.insert(name.clone()) {
                messages.push(format!("{source} {name}: given twice"));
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
    messages: &mut Vec<String>,
) -> Option<PreparedForward> {
    match single_pair(&item, FORWARD_SHAPE) {
        Ok((listens, target)) => Some(PreparedForward {
            listen: Some(RawUrls::Many(listens)),
            target: Some(target),
            item_label: Some(label),
        }),
        Err(error) => {
            messages.push(format!("{label}: {error}"));
            None
        }
    }
}

/// Validates everything peers add. Returns the Services left for Visitors, by their TCP backend,
/// for the ordinary checks.
pub(super) fn validate(
    prepared: PreparedPeers,
    services: Vec<PreparedEndpointServiceConfig>,
    services_from_items: bool,
    managed: bool,
    messages: &mut Vec<String>,
) -> (Vec<PreparedEndpointServiceConfig>, EndpointPeers) {
    let PreparedPeers {
        command,
        pins,
        forwards,
        forwards_from_items,
    } = prepared;
    let known: HashSet<String> = pins.keys().cloned().collect();
    let mut peers = EndpointPeers {
        pins: pins
            .into_iter()
            .filter_map(|(name, pin)| validate_pin(name, pin, messages))
            .collect(),
        ..EndpointPeers::default()
    };
    if let EndpointCommand::Connect(target) = command {
        match TargetName::parse(&target) {
            Ok(target) => {
                if let Some(alias) = unpinned(&target, &known).filter(|_| !managed) {
                    messages.push(format!(
                        "connect target is invalid: `{alias}` is not in [peers]"
                    ));
                }
                peers.call = Some(target);
            }
            Err(error) => messages.push(format!("connect target is invalid: {error}")),
        }
        return (Vec::new(), peers);
    }
    let from_items = services_from_items || forwards_from_items;
    if services.is_empty() && forwards.is_empty() && !from_items {
        messages.push("at least one [[service]] or [[forward]] entry is required".to_owned());
    }

    let mut visitors = Vec::new();
    let mut names = HashSet::new();
    for service in services {
        let item_label = service.item_label.clone();
        let (visitor, offered) = validate_service(service, &known, messages);
        visitors.extend(visitor);
        let Some(offered) = offered else { continue };
        if !names.insert(offered.name.clone()) {
            let fields = ItemFields {
                table: "service",
                item_label: item_label.as_deref(),
            };
            messages.push(format!(
                "{} `{}` is used by another Service",
                fields.field("name"),
                offered.name
            ));
        }
        peers.services.push(offered);
    }

    let mut bound = HashSet::new();
    for forward in forwards {
        let Some(forward) = validate_forward(forward, &mut bound, messages) else {
            continue;
        };
        for (transport, listen) in forward.listens() {
            if !listen.is_loopback() {
                peers.warnings.push(format!(
                    "a Forward listens on {transport}://{listen}, which is not a loopback address: whoever can reach it acts with this Endpoint's rights"
                ));
            }
        }
        // Control's directory may still name it, and a later pin always can.
        if !managed
            && unpinned(&forward.target, &known).is_some()
            && let Some((transport, listen)) = forward.listens().next()
        {
            peers.warnings.push(format!(
                "the Forward on {transport}://{listen} carries nothing until [peers] has its target's name"
            ));
        }
        peers.forwards.push(forward);
    }
    (visitors, peers)
}

fn validate_pin(
    name: String,
    pin: PreparedPin,
    messages: &mut Vec<String>,
) -> Option<(String, EndpointIdentity)> {
    let subject = pin.item_label.unwrap_or_else(|| format!("peers.{name}"));
    if !valid_alias(&name) {
        messages.push(format!(
            "{subject}: `{name}` is not a valid peer name; use 1-63 lowercase letters, digits or interior hyphens, not starting with `rw1`"
        ));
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
fn validate_service(
    service: PreparedEndpointServiceConfig,
    known: &HashSet<String>,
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
    match (&service.allow_peers, &service.name) {
        (None, _) if !for_visitors => {
            messages.push(shape_message(&fields));
        }
        (Some(_), None) => messages.push(format!(
            "{} is required with {allow_peers}",
            fields.field("name")
        )),
        (None, Some(_)) => {
            messages.push(format!("{} requires {allow_peers}", fields.field("name")));
        }
        (Some(_), Some(name)) if !valid_name(name) => messages.push(format!(
            "{} is invalid: {INVALID_SERVICE_NAME}",
            fields.field("name")
        )),
        _ => {}
    }
    let proxy_key = ConfigRole::SharedEndpoint.service_proxy_key();
    if service.proxy_protocol.is_some() && service.allow_peers.is_some() {
        messages.push(format!(
            "{} cannot be combined with {allow_peers}",
            fields.field(proxy_key)
        ));
    }
    if !for_visitors {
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
        Some(backend) => parse_backends(backend.all()).map_err(|error| format!(" {error}")),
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
    let allow = service
        .allow_peers
        .as_ref()
        .map(|callers| validate_callers(&fields, callers, known, messages));

    let offered = match (&service.name, allow, &backends) {
        (Some(name), Some(allow), Some(ByTransport { tcp, udp })) if messages.len() == before => {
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
                messages.push(format!("{field}: `{alias}` is not in [peers]"));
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
    forward: PreparedForward,
    bound: &mut HashSet<(&'static str, SocketAddr)>,
    messages: &mut Vec<String>,
) -> Option<ForwardConfig> {
    let fields = ItemFields {
        table: "forward",
        item_label: forward.item_label.as_deref(),
    };
    let listen = fields.field("listen");
    let listens = match forward
        .listen
        .as_ref()
        .map(|urls| parse_listens(urls.all()))
    {
        Some(Ok(listens)) => Some(listens),
        Some(Err(error)) => {
            messages.push(format!("{listen} {error}"));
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
            messages.push(format!("{} is invalid: {error}", fields.field("target")));
            None
        }
        None => {
            messages.push(format!("{} is required", fields.field("target")));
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
                messages.push(format!(
                    "{listen}: another Forward already listens on {transport}://{address}"
                ));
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
    /// Each Tunnel with the callers it admits, as the Relay's index takes them.
    pub(crate) fn shared_tunnels(
        &self,
    ) -> Vec<(
        super::RelayTunnelConfig,
        crate::relay::authorization::PeerPolicy,
    )> {
        let callers = self.callers.iter().cloned();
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
    let names = |role: ConfigRole| {
        let (protocol, trusted) = role.visitor_proxy_keys();
        [protocol, trusted].map(|key| {
            let key = role.key(key).expect("a PROXY key is in its role's table");
            key.env_var(role)
        })
    };
    let replacements = names(ConfigRole::SharedRelay);
    for (retired, now) in names(ConfigRole::Relay).iter().zip(replacements) {
        if environment.get(retired).is_some() {
            messages.push(format!("{retired} is no longer read; use {now}"));
        }
    }
}
