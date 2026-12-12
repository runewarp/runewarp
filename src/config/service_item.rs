//! One `--service` or `RUNEWARP_SERVICES` item: `HOST[,HOST...]=TARGET[,key=value...]` in the
//! [compact grammar](super::compact_item). The names are `visitor-hostnames`, where `*` is the
//! Catch-all Service. Options are `[[service]]` keys. The target list is reserved for a future
//! Service serving one hostname over several transports.

use std::path::PathBuf;

use super::compact_item::{ItemShape, OptionValue, parse_compact_item};
use super::keys::ConfigRole;

/// One item split into `[[service]]` keys, before validation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ServiceItem {
    pub(crate) visitor_hostnames: Vec<String>,
    pub(crate) backend: String,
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
pub(crate) fn parse_service_item(item: &str) -> Result<ServiceItem, String> {
    // A bare target, alone or before options, puts the target where the hostnames belong.
    let names = item.split_once('=').map_or(item, |(names, _)| names);
    if names.contains("://") {
        return Err(format!(
            "expected {}; use `*=` for a Catch-all",
            SHAPE.usage
        ));
    }
    let parsed = parse_compact_item(item, ConfigRole::Endpoint.items().options, SHAPE)?;
    let [backend] = <[String; 1]>::try_from(parsed.values.clone())
        .map_err(|_| "target lists are reserved for future use; give one target".to_owned())?;
    let text = |key| match parsed.option(key) {
        Some(OptionValue::Text(value)) => Some(value.clone()),
        _ => None,
    };
    Ok(ServiceItem {
        visitor_hostnames: parsed.names.clone(),
        backend,
        visitor_tls: text("visitor-tls"),
        proxy_protocol: text("proxy-protocol"),
        cert_file: text("cert-file").map(PathBuf::from),
        key_file: text("key-file").map(PathBuf::from),
    })
}
