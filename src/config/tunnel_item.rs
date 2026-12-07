//! One `--tunnel` or `RUNEWARP_RELAY_TUNNELS` item: `HOST[,HOST...]=RWID[,RWID...][,key=value...]`
//! in the [compact grammar](super::compact_item). Options are `[[tunnel]]` keys.

use super::compact_item::{ItemShape, Names, OptionValue, parse_compact_item};
use super::keys::ConfigRole;

/// One item split into `[[tunnel]]` keys, before validation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TunnelItem {
    pub(crate) hostnames: Vec<String>,
    pub(crate) authorized_identities: Vec<String>,
    pub(crate) http_redirect: Option<bool>,
    pub(crate) visitor_networks: Option<Vec<String>>,
}

const SHAPE: ItemShape = ItemShape {
    usage: "HOST[,HOST...]=RWID[,RWID...]",
    name: "hostname",
    value: "identity",
};

/// Splits one item. The error is the reason alone; callers name the flag or variable and item.
pub(crate) fn parse_tunnel_item(item: &str) -> Result<TunnelItem, String> {
    let parsed = parse_compact_item(
        item,
        Names::Required,
        ConfigRole::Relay.items().options,
        SHAPE,
    )?;
    Ok(TunnelItem {
        http_redirect: match parsed.option("http-redirect") {
            Some(OptionValue::Bool(value)) => Some(*value),
            _ => None,
        },
        visitor_networks: match parsed.option("visitor-networks") {
            Some(OptionValue::List(values)) => Some(values.clone()),
            _ => None,
        },
        hostnames: parsed.names.unwrap_or_default(),
        authorized_identities: parsed.values,
    })
}
