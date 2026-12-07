//! The compact `--service [HOST[,HOST...]=]TARGET[,key=value...]` grammar.
//!
//! Commas are the only separator. A piece without `=` continues the list before it (the
//! hostnames, or the target, whose lists are reserved); a piece with `=` starts an option.
//! Options are `[[service]]` keys; none of them is a list yet, so a stray piece after one is
//! an error. Values cannot contain `,`, `=` or whitespace, and `?`/`&` are not accepted.

use std::path::PathBuf;

/// One `--service` item split into `[[service]]` keys, before validation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ServiceItem {
    pub(crate) hostnames: Option<Vec<String>>,
    pub(crate) backend: String,
    pub(crate) proxy_protocol: Option<String>,
    pub(crate) cert_file: Option<PathBuf>,
    pub(crate) key_file: Option<PathBuf>,
}

const OPTIONS: &str = "proxy-protocol, cert-file or key-file";

/// Splits one item. The error is the reason alone; callers name the flag and value.
pub(crate) fn parse_service_item(item: &str) -> Result<ServiceItem, String> {
    if item.chars().any(char::is_whitespace) {
        return Err("values cannot contain whitespace".to_owned());
    }
    if item.contains(['?', '&']) {
        return Err("`?` and `&` are not accepted; add options as ,key=value".to_owned());
    }
    let pieces = item.split(',').collect::<Vec<_>>();
    if pieces.iter().any(|piece| piece.is_empty()) {
        return Err("empty piece between commas".to_owned());
    }

    let (hostnames, backend, options) = if !pieces[0].contains('=') && pieces[0].contains("://") {
        (None, pieces[0], &pieces[1..])
    } else {
        let Some((index, last_hostname, backend)) =
            pieces.iter().enumerate().find_map(|(index, piece)| {
                piece
                    .split_once('=')
                    .map(|(hostname, backend)| (index, hostname, backend))
            })
        else {
            return Err("expected [HOST[,HOST...]=]TARGET".to_owned());
        };
        if last_hostname.is_empty() {
            return Err("empty hostname before `=`".to_owned());
        }
        if backend.is_empty() {
            return Err("missing target after `=`".to_owned());
        }
        let mut hostnames = pieces[..index]
            .iter()
            .map(|&hostname| hostname.to_owned())
            .collect::<Vec<_>>();
        hostnames.push(last_hostname.to_owned());
        (Some(hostnames), backend, &pieces[index + 1..])
    };

    let mut service = ServiceItem {
        hostnames,
        backend: backend.to_owned(),
        ..ServiceItem::default()
    };
    let mut previous_option = None;
    for piece in options {
        let Some((key, value)) = piece.split_once('=') else {
            return Err(match previous_option {
                None => "target lists are reserved for future use; give one target".to_owned(),
                Some(option) => {
                    format!("stray `{piece}` after option `{option}`, which takes one value")
                }
            });
        };
        if value.contains('=') {
            return Err(format!("option values cannot contain `=`: `{piece}`"));
        }
        match key {
            "proxy-protocol" => set_once(&mut service.proxy_protocol, key, value.to_owned())?,
            "cert-file" => set_once(&mut service.cert_file, key, PathBuf::from(value))?,
            "key-file" => set_once(&mut service.key_file, key, PathBuf::from(value))?,
            _ => return Err(format!("unknown option `{key}`; expected {OPTIONS}")),
        }
        previous_option = Some(key);
    }
    Ok(service)
}

fn set_once<T>(slot: &mut Option<T>, key: &str, value: T) -> Result<(), String> {
    if slot.replace(value).is_some() {
        return Err(format!("option `{key}` is given twice"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{ServiceItem, parse_service_item};

    #[test]
    fn splits_hostnames_target_and_options() {
        assert_eq!(
            parse_service_item(
                "a.example.test,b.example.test=tcp://h:80,cert-file=c.pem,key-file=k.pem"
            ),
            Ok(ServiceItem {
                hostnames: Some(vec![
                    "a.example.test".to_owned(),
                    "b.example.test".to_owned()
                ]),
                backend: "tcp://h:80".to_owned(),
                proxy_protocol: None,
                cert_file: Some(PathBuf::from("c.pem")),
                key_file: Some(PathBuf::from("k.pem")),
            })
        );
        assert_eq!(
            parse_service_item("tls://h:443,proxy-protocol="),
            Ok(ServiceItem {
                hostnames: None,
                backend: "tls://h:443".to_owned(),
                proxy_protocol: Some(String::new()),
                ..ServiceItem::default()
            })
        );
    }
}
