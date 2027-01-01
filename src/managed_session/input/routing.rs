//! One recipient's complete Visitor routing policy. Keep the certificate source on the route
//! so the two decisions cannot be replaced separately.

use super::{
    InputError, ManagedSessionLimitKind, ManagedSessionLimits, is_object, limit_exceeded, present,
};
use crate::{PublicHostnamePattern, endpoint::peer::valid_name};
use serde::Deserialize;
use serde_json::value::RawValue;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EndpointRouting {
    Local,
    AssignmentOnly(Vec<HostnameAssignment>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostnameAssignment {
    pub hostname: PublicHostnamePattern,
    pub service: String,
    pub certificate_source: CertificateSource,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CertificateSource {
    Supplied,
    Acme,
    Provider { wildcard: PublicHostnamePattern },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Routing<'a> {
    policy: String,
    #[serde(default, borrow, deserialize_with = "present")]
    assignments: Option<Vec<&'a RawValue>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Assignment {
    hostname: String,
    service: String,
    certificate_source: String,
    #[serde(default, deserialize_with = "present")]
    provider_wildcard: Option<String>,
}

pub(super) fn parse(
    raw: Option<&RawValue>,
    limits: &ManagedSessionLimits,
) -> Result<EndpointRouting, InputError> {
    let invalid = || InputError::InvalidShape("invalid or missing routing policy".into());
    let raw = raw.filter(|r| is_object(r.get())).ok_or_else(invalid)?;
    let routing: Routing = serde_json::from_str(raw.get()).map_err(|_| invalid())?;
    let rows = match (routing.policy.as_str(), routing.assignments) {
        ("local", None) => return Ok(EndpointRouting::Local),
        ("assignment_only", Some(rows)) => rows,
        _ => return Err(invalid()),
    };
    for (kind, max) in [
        (
            ManagedSessionLimitKind::PublicHostnamesPerTunnel,
            limits.max_public_hostnames_per_tunnel,
        ),
        (
            ManagedSessionLimitKind::PublicHostnamesTotal,
            limits.max_public_hostnames_total,
        ),
    ] {
        if rows.len() > max {
            return Err(limit_exceeded(kind, rows.len(), max));
        }
    }
    let mut assignments = Vec::with_capacity(rows.len());
    for (index, row) in rows.into_iter().enumerate() {
        let invalid =
            || InputError::InvalidShape(format!("routing.assignments[{index}] is invalid"));
        if !is_object(row.get()) {
            return Err(invalid());
        }
        let row: Assignment = serde_json::from_str(row.get()).map_err(|_| invalid())?;
        if !valid_name(&row.service) {
            return Err(invalid());
        }
        let hostname: PublicHostnamePattern = row.hostname.parse().map_err(|_| invalid())?;
        let certificate_source = match (
            row.certificate_source.as_str(),
            row.provider_wildcard,
            &hostname,
        ) {
            ("supplied", None, _) => CertificateSource::Supplied,
            ("acme", None, PublicHostnamePattern::Exact(_)) => CertificateSource::Acme,
            ("provider", Some(pattern), PublicHostnamePattern::Exact(name)) => {
                let wildcard: PublicHostnamePattern = pattern.parse().map_err(|_| invalid())?;
                if !wildcard.is_wildcard() || !wildcard.matches(name) {
                    return Err(invalid());
                }
                CertificateSource::Provider { wildcard }
            }
            _ => return Err(invalid()),
        };
        assignments.push(HostnameAssignment {
            hostname,
            service: row.service,
            certificate_source,
        });
    }
    // Unlike local rules, assignments allow no exact carve-outs under a wildcard.
    let mut seen = std::collections::HashSet::new();
    let mut parents = std::collections::HashSet::new();
    for assignment in &assignments {
        if !seen.insert(&assignment.hostname) {
            return Err(InputError::InvalidShape(
                "duplicate hostname assignment".into(),
            ));
        }
        if let PublicHostnamePattern::Wildcard(parent) = &assignment.hostname {
            parents.insert(parent.as_str());
        }
    }
    for assignment in &assignments {
        if let PublicHostnamePattern::Exact(name) = &assignment.hostname
            && let Some((_, parent)) = name.as_str().split_once('.')
            && parents.contains(parent)
        {
            return Err(InputError::InvalidShape(
                "overlapping hostname assignments".into(),
            ));
        }
    }
    Ok(EndpointRouting::AssignmentOnly(assignments))
}
