//! One `--tunnel` or `RUNEWARP_RELAY_TUNNELS` item:
//! `HOST[,HOST...]=IDENTITY[,IDENTITY...][,key=value...]` in the
//! [compact grammar](super::compact_item). The names are `visitor-hostnames`, the values
//! `allow-hosts`, and options are other `[[tunnel]]` keys.

use super::compact_item::{ItemShape, OptionValue, parse_compact_item};
use super::keys::ConfigRole;

/// One item split into `[[tunnel]]` keys, before validation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TunnelItem {
    pub(crate) visitor_hostnames: Vec<String>,
    pub(crate) allow_hosts: Vec<String>,
    pub(crate) http_redirect: Option<bool>,
    pub(crate) visitor_networks: Option<Vec<String>>,
    pub(crate) visitor_protocols: Option<Vec<String>>,
}

const SHAPE: ItemShape = ItemShape {
    usage: "HOST[,HOST...]=IDENTITY[,IDENTITY...]",
    name: "hostname",
    value: "identity",
};

/// Splits one item. The error is the reason alone; callers name the flag or variable and item.
pub(crate) fn parse_tunnel_item(item: &str) -> Result<TunnelItem, String> {
    let parsed = parse_compact_item(item, ConfigRole::Relay.items().options, SHAPE)?;
    let list = |key| match parsed.option(key) {
        Some(OptionValue::List(values)) => Some(values.clone()),
        _ => None,
    };
    Ok(TunnelItem {
        http_redirect: match parsed.option("http-redirect") {
            Some(OptionValue::Bool(value)) => Some(*value),
            _ => None,
        },
        visitor_networks: list("visitor-networks"),
        visitor_protocols: list("visitor-protocols"),
        visitor_hostnames: parsed.names,
        allow_hosts: parsed.values,
    })
}
