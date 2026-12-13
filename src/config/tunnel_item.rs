//! One `--tunnel` or `RUNEWARP_RELAY_TUNNELS` item:
//! `HOST[,HOST...]=IDENTITY[,IDENTITY...][,key=value...]` in the
//! [compact grammar](super::compact_item). The names are `visitor-hostnames`, the values
//! `allow-hosts`, and options are other `[[tunnel]]` keys.

use super::compact_item::{CompactItem, ItemShape, OptionValue, parse_compact_item};
use super::keys::ConfigRole;

/// One item split into `[[tunnel]]` keys, before validation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TunnelItem {
    pub(crate) visitor_hostnames: Option<Vec<String>>,
    pub(crate) allow_hosts: Vec<String>,
    #[cfg(test)]
    pub(crate) allow_peers: Option<Vec<String>>,
    pub(crate) http_redirect: Option<bool>,
    pub(crate) visitor_networks: Option<Vec<String>>,
}

const SHAPE: ItemShape = ItemShape {
    usage: "HOST[,HOST...]=IDENTITY[,IDENTITY...]",
    name: "hostname",
    value: "identity",
};

/// Splits one item. The error is the reason alone; callers name the flag or variable and item.
pub(crate) fn parse_tunnel_item(role: ConfigRole, item: &str) -> Result<TunnelItem, String> {
    let options = role.items().options;
    #[cfg(test)]
    if role == ConfigRole::SharedRelay {
        // A key first means no hostnames: a Tunnel for peers alone.
        let first = item.split([',', '=']).next().unwrap_or_default();
        if crate::endpoint::peer::looks_like_key(first) {
            return super::compact_item::parse_unnamed_item(item, options).map(tunnel);
        }
    }
    parse_compact_item(item, options, SHAPE).map(tunnel)
}

fn tunnel(parsed: CompactItem) -> TunnelItem {
    TunnelItem {
        #[cfg(test)]
        allow_peers: parsed.list("allow-peers"),
        http_redirect: match parsed.option("http-redirect") {
            Some(OptionValue::Bool(value)) => Some(*value),
            _ => None,
        },
        visitor_networks: parsed.list("visitor-networks"),
        visitor_hostnames: (!parsed.names.is_empty()).then_some(parsed.names),
        allow_hosts: parsed.values,
    }
}
