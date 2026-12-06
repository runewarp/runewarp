//! Proves that an Endpoint `ca-file` can hold a self-signed Relay certificate directly.
//!
//! The Endpoint builds Exclusive CA trust from every certificate in its `ca-file` and verifies the
//! Relay with rustls' `WebPkiServerVerifier`. A self-signed end-entity certificate used as its own
//! root must verify for its hostname, a CA certificate presented as the end entity must not, and a
//! different hostname must not.

use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, Error, RootCertStore};
use std::sync::Arc;
use time::macros::datetime;

const RELAY_HOSTNAME: &str = "relay.example.com";

fn self_signed_relay_certificate(is_ca: IsCa) -> CertificateDer<'static> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::new(vec![RELAY_HOSTNAME.to_owned()]).unwrap();
    params.is_ca = is_ca;
    params.not_before = datetime!(2026-01-01 0:00 UTC);
    params.not_after = datetime!(9999-12-31 23:59:59 UTC);
    params.self_signed(&key).unwrap().der().clone()
}

fn verify(certificate: &CertificateDer<'static>, hostname: &str) -> Result<(), Error> {
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let verifier = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .build()
    .unwrap();
    verifier
        .verify_server_cert(
            certificate,
            &[],
            &ServerName::try_from(hostname.to_owned()).unwrap(),
            &[],
            UnixTime::now(),
        )
        .map(|_| ())
}

#[test]
fn self_signed_relay_certificate_without_basic_constraints_verifies_as_its_own_root() {
    let certificate = self_signed_relay_certificate(IsCa::NoCa);

    assert_eq!(verify(&certificate, RELAY_HOSTNAME), Ok(()));
}

#[test]
fn self_signed_relay_certificate_with_ca_false_verifies_as_its_own_root() {
    let certificate = self_signed_relay_certificate(IsCa::ExplicitNoCa);

    assert_eq!(verify(&certificate, RELAY_HOSTNAME), Ok(()));
}

#[test]
fn self_signed_ca_certificate_is_rejected_as_relay_certificate() {
    let certificate = self_signed_relay_certificate(IsCa::Ca(BasicConstraints::Unconstrained));

    let error = verify(&certificate, RELAY_HOSTNAME).unwrap_err();

    assert!(
        matches!(error, Error::InvalidCertificate(CertificateError::Other(_)))
            && format!("{error:?}").contains("CaUsedAsEndEntity"),
        "unexpected error: {error:?}"
    );
}

#[test]
fn self_signed_relay_certificate_is_rejected_for_another_hostname() {
    let certificate = self_signed_relay_certificate(IsCa::NoCa);

    let error = verify(&certificate, "other.example.com").unwrap_err();

    assert!(
        matches!(
            error,
            Error::InvalidCertificate(CertificateError::NotValidForName)
                | Error::InvalidCertificate(CertificateError::NotValidForNameContext { .. })
        ),
        "unexpected error: {error:?}"
    );
}
