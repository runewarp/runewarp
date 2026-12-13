//! One `--service` or `RUNEWARP_SERVICES` item: `HOST[,HOST...]=TARGET[,key=value...]` in the
//! [compact grammar](super::compact_item). The names are `visitor-hostnames`, where `*` is the
//! Catch-all Service. Options are `[[service]]` keys. The target list is reserved for a future
//! Service serving one hostname over several transports.

use std::path::PathBuf;

use super::RawUrls;
use super::compact_item::{CompactItem, ItemShape, OptionValue, parse_compact_item};
use super::keys::ConfigRole;

/// One item split into `[[service]]` keys, before validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServiceItem {
    pub(crate) visitor_hostnames: Option<Vec<String>>,
    pub(crate) backend: RawUrls,
    #[cfg(test)]
    pub(crate) name: Option<String>,
    #[cfg(test)]
    pub(crate) allow_peers: Option<Vec<String>>,
    pub(crate) visitor_tls: Option<String>,
    pub(crate) proxy_protocol: Option<String>,
    pub(crate) cert_file: Option<PathBuf>,
    pub(crate) key_file: Option<PathBuf>,
}

const SHAPE: ItemShape = ItemShape {
    usage: "HOST[,HOST...]=TARGET",
    name: "hostname",
    value: "target",
};

/// Splits one item. The error is the reason alone; callers name the flag or variable and item.
pub(crate) fn parse_service_item(role: ConfigRole, item: &str) -> Result<ServiceItem, String> {
    #[cfg(test)]
    if role == ConfigRole::SharedEndpoint {
        // A URL first means no hostnames: a Service for peers alone.
        let first = item.split([',', '=']).next().unwrap_or_default();
        let parsed = if first.contains("://") {
            super::compact_item::parse_unnamed_item(item, role.items().options)?
        } else {
            parse_named(role, item)?
        };
        let backend = RawUrls::Many(parsed.values.clone());
        return Ok(service(role, parsed, backend));
    }
    let parsed = parse_named(role, item)?;
    let [backend] = <[String; 1]>::try_from(parsed.values.clone())
        .map_err(|_| "target lists are reserved for future use; give one target".to_owned())?;
    Ok(service(role, parsed, RawUrls::One(backend)))
}

fn parse_named(role: ConfigRole, item: &str) -> Result<CompactItem, String> {
    // A bare target, alone or before options, puts the target where the hostnames belong.
    let names = item.split_once('=').map_or(item, |(names, _)| names);
    if names.contains("://") {
        return Err(format!(
            "expected {}; use `*=` for a Catch-all",
            SHAPE.usage
        ));
    }
    parse_compact_item(item, role.items().options, SHAPE)
}

fn service(role: ConfigRole, parsed: CompactItem, backend: RawUrls) -> ServiceItem {
    let text = |key| match parsed.option(key) {
        Some(OptionValue::Text(value)) => Some(value.clone()),
        _ => None,
    };
    ServiceItem {
        backend,
        #[cfg(test)]
        name: text("name"),
        #[cfg(test)]
        allow_peers: parsed.list("allow-peers"),
        visitor_tls: text("visitor-tls"),
        proxy_protocol: text(role.service_proxy_key()),
        cert_file: text("cert-file").map(PathBuf::from),
        key_file: text("key-file").map(PathBuf::from),
        visitor_hostnames: (!parsed.names.is_empty()).then_some(parsed.names),
    }
}
