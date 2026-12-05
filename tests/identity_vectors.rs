//! Shared identity text vectors in `tests/fixtures/identity/vectors.json`.
//!
//! Other implementations copy the same file, so every parser agrees on the canonical form and on
//! the error kind for each invalid value.

use std::process::{Command, Stdio};

use runewarp::{
    EndpointIdentity, IdentityKey, ParseEndpointIdentityError, ParseRelayIdentityError,
    RelayIdentity, endpoint_identity_from_certificate_der,
};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    private_key_pem: String,
    spki_der_hex: String,
    identity: String,
    certificates_pem: Vec<String>,
    invalid: Vec<InvalidVector>,
}

#[derive(Deserialize)]
struct InvalidVector {
    name: String,
    value: String,
    error: String,
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!("fixtures/identity/vectors.json")).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn endpoint_error_kind(error: &ParseEndpointIdentityError) -> &'static str {
    match error {
        ParseEndpointIdentityError::LegacyBareHex(_) => "legacy_bare_hex",
        ParseEndpointIdentityError::MissingPrefix => "missing_prefix",
        ParseEndpointIdentityError::WrongLength => "wrong_length",
        ParseEndpointIdentityError::InvalidHex => "invalid_hex",
    }
}

fn relay_error_kind(error: &ParseRelayIdentityError) -> &'static str {
    match error {
        ParseRelayIdentityError::LegacyBareHex(_) => "legacy_bare_hex",
        ParseRelayIdentityError::MissingPrefix => "missing_prefix",
        ParseRelayIdentityError::WrongLength => "wrong_length",
        ParseRelayIdentityError::InvalidHex => "invalid_hex",
    }
}

#[test]
fn the_vector_key_has_the_vector_spki_and_identity_for_both_roles() {
    let vectors = vectors();
    let key = IdentityKey::from_pem(&vectors.private_key_pem).unwrap();

    assert_eq!(hex(key.subject_public_key_info()), vectors.spki_der_hex);
    assert_eq!(key.endpoint_identity().to_string(), vectors.identity);
    assert_eq!(key.relay_identity().to_string(), vectors.identity);
}

#[test]
fn the_canonical_identity_round_trips_for_both_roles() {
    let vectors = vectors();

    let endpoint = vectors.identity.parse::<EndpointIdentity>().unwrap();
    let relay = vectors.identity.parse::<RelayIdentity>().unwrap();

    assert_eq!(endpoint.to_string(), vectors.identity);
    assert_eq!(relay.to_string(), vectors.identity);
    assert_eq!(endpoint.as_bytes(), relay.as_bytes());
}

#[test]
fn every_certificate_for_the_vector_key_has_the_vector_identity() {
    let vectors = vectors();
    assert_eq!(vectors.certificates_pem.len(), 2);

    for pem in &vectors.certificates_pem {
        let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        let identity = endpoint_identity_from_certificate_der(&der).unwrap();
        assert_eq!(identity.to_string(), vectors.identity);
    }
}

#[test]
fn invalid_values_fail_with_the_vector_error_for_both_roles() {
    for vector in vectors().invalid {
        let endpoint = vector
            .value
            .parse::<EndpointIdentity>()
            .expect_err(&vector.name);
        let relay = vector
            .value
            .parse::<RelayIdentity>()
            .expect_err(&vector.name);

        assert_eq!(
            endpoint_error_kind(&endpoint),
            vector.error,
            "{}",
            vector.name
        );
        assert_eq!(relay_error_kind(&relay), vector.error, "{}", vector.name);
    }
}

#[test]
fn legacy_bare_hex_fails_with_a_hint_showing_the_canonical_spelling() {
    let vectors = vectors();
    let bare_hex = vectors.identity.strip_prefix("rwid_").unwrap();

    let endpoint = bare_hex.parse::<EndpointIdentity>().unwrap_err();
    let relay = bare_hex.parse::<RelayIdentity>().unwrap_err();

    assert!(
        endpoint.to_string().contains(&vectors.identity),
        "{endpoint}"
    );
    assert!(relay.to_string().contains(&vectors.identity), "{relay}");
}

#[test]
fn the_documented_openssl_recipe_prints_no_pin_for_an_unreadable_key() {
    let directory = tempfile::tempdir().unwrap();

    // The documented script form. A bare pipeline would still print `rwid_` and the digest of
    // empty input, so the script must stop before it uses the value.
    let output = Command::new("bash")
        .arg("-c")
        .arg(
            r#"set -eo pipefail
pin=$(openssl pkey -in "$1" -pubout -outform DER | openssl dgst -sha256 -r | awk '{print "rwid_" $1}')
echo "$pin""#,
        )
        .arg("bash")
        .arg(directory.path().join("missing.key"))
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .expect("bash and openssl must be installed to check the documented fingerprint recipe");

    assert!(!output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "");
}

#[test]
fn the_documented_openssl_recipe_produces_the_vector_identity() {
    let vectors = vectors();
    let directory = tempfile::tempdir().unwrap();
    let key_path = directory.path().join("identity.key");
    std::fs::write(&key_path, &vectors.private_key_pem).unwrap();

    // The exact one-liner from docs/usage.md and docs/configuration.md.
    let shell = Command::new("sh")
        .arg("-c")
        .arg(
            r#"openssl pkey -in "$1" -pubout -outform DER | openssl dgst -sha256 -r | awk '{print "rwid_" $1}'"#,
        )
        .arg("sh")
        .arg(&key_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .expect("sh and openssl must be installed to check the documented fingerprint recipe");
    let output = shell.wait_with_output().unwrap();

    assert!(output.status.success(), "openssl recipe failed");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("{}\n", vectors.identity)
    );
}
