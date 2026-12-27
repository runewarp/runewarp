use std::fs;
use std::path::Path;
use std::process::Command as ProcessCommand;

use assert_cmd::Command;
use rcgen::{KeyPair, PKCS_ED25519, PublicKeyData};
use runewarp::IdentityKey;
use sha2::{Digest, Sha256};
use tempfile::tempdir;

mod common;

fn runewarp(directory: &Path) -> Command {
    let mut command = Command::cargo_bin("runewarp").unwrap();
    command.current_dir(directory);
    command
}

fn stdout_of(command: &mut Command) -> String {
    let assert = command.assert().success();
    String::from_utf8(assert.get_output().stdout.clone()).unwrap()
}

fn stderr_of_failure(command: &mut Command) -> String {
    let assert = command.assert().failure();
    String::from_utf8(assert.get_output().stderr.clone()).unwrap()
}

fn fingerprint_of(path: &Path) -> String {
    IdentityKey::read(path)
        .unwrap()
        .endpoint_identity()
        .to_string()
}

/// The fingerprint derived outside Core: SHA-256 over the DER SubjectPublicKeyInfo of the key as
/// rcgen reads it, written as `rw1` Bech32m by the `bech32` crate.
fn independent_fingerprint(path: &Path) -> String {
    let key = KeyPair::from_pem(&fs::read_to_string(path).unwrap()).unwrap();
    common::identity_text(&Sha256::digest(key.subject_public_key_info()).into())
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn init_writes_only_an_owner_only_key_and_prints_its_fingerprint() {
    let tempdir = tempdir().unwrap();

    let stdout = stdout_of(runewarp(tempdir.path()).args([
        "identity",
        "init",
        "--identity-key",
        "identity/identity.key",
    ]));

    let key_path = tempdir.path().join("identity/identity.key");
    let entries = fs::read_dir(tempdir.path().join("identity"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(entries, ["identity.key"]);
    #[cfg(unix)]
    assert_eq!(mode_of(&key_path), 0o600);
    let fingerprint = fingerprint_of(&key_path);
    assert_eq!(
        stdout,
        format!(
            "Endpoint identity initialized: {fingerprint}\nIdentity key: identity/identity.key\n"
        )
    );
}

#[test]
fn init_uses_the_xdg_default_key_path_when_key_is_omitted() {
    let tempdir = tempdir().unwrap();
    let xdg_config_home = tempdir.path().join("xdg-config");
    let xdg_data_home = tempdir.path().join("xdg-data");
    fs::create_dir_all(xdg_config_home.join("runewarp")).unwrap();

    runewarp(tempdir.path())
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", &xdg_data_home)
        .args(["identity", "init"])
        .assert()
        .success();

    assert!(xdg_data_home.join("runewarp/identity.key").is_file());
}

#[test]
fn init_uses_the_configured_identity_key_with_global_config_flag() {
    let tempdir = tempdir().unwrap();
    fs::write(
        tempdir.path().join("custom.toml"),
        "identity-key = \"configured/identity.key\"\n",
    )
    .unwrap();

    runewarp(tempdir.path())
        .args(["identity", "init", "--config", "custom.toml"])
        .assert()
        .success();
    let first = fs::read(tempdir.path().join("configured/identity.key")).unwrap();
    runewarp(tempdir.path())
        .args(["--config", "custom.toml", "identity", "init"])
        .assert()
        .success();
    runewarp(tempdir.path())
        .args(["identity", "--config", "custom.toml", "init"])
        .assert()
        .success();

    assert_eq!(
        fs::read(tempdir.path().join("configured/identity.key")).unwrap(),
        first
    );
}

#[test]
fn init_leaves_an_existing_valid_key_unchanged() {
    let tempdir = tempdir().unwrap();
    let key_path = tempdir.path().join("identity.key");
    // A released (v0.2.0) P-256 PKCS#8 key keeps its identity.
    let released = KeyPair::generate().unwrap().serialize_pem();
    fs::write(&key_path, &released).unwrap();

    let stdout = stdout_of(runewarp(tempdir.path()).args([
        "identity",
        "init",
        "--identity-key",
        "identity.key",
    ]));

    assert_eq!(fs::read_to_string(&key_path).unwrap(), released);
    assert!(stdout.starts_with(&format!(
        "Endpoint identity already exists: {}",
        fingerprint_of(&key_path)
    )));
}

#[test]
fn init_refuses_to_overwrite_an_invalid_key() {
    let tempdir = tempdir().unwrap();
    let key_path = tempdir.path().join("identity.key");
    fs::write(&key_path, "not a key").unwrap();

    let stderr = stderr_of_failure(runewarp(tempdir.path()).args([
        "identity",
        "init",
        "--identity-key",
        "identity.key",
    ]));

    assert!(
        stderr.contains("refusing to overwrite existing identity key"),
        "{stderr}"
    );
    assert_eq!(fs::read_to_string(&key_path).unwrap(), "not a key");
}

#[test]
fn show_prints_the_independently_derived_fingerprint() {
    let tempdir = tempdir().unwrap();
    runewarp(tempdir.path())
        .args(["identity", "init", "--identity-key", "identity.key"])
        .assert()
        .success();

    let stdout = stdout_of(runewarp(tempdir.path()).args([
        "identity",
        "show",
        "--identity-key",
        "identity.key",
    ]));

    assert_eq!(
        stdout,
        format!(
            "{}\n",
            independent_fingerprint(&tempdir.path().join("identity.key"))
        )
    );
}

#[test]
fn show_json_supports_offline_full_identity_inspection() {
    use base64::Engine as _;

    let tempdir = tempdir().unwrap();
    let key_path = tempdir.path().join("identity.key");
    runewarp(tempdir.path())
        .args(["identity", "init", "--identity-key", "identity.key"])
        .assert()
        .success();

    let stdout = stdout_of(runewarp(tempdir.path()).args([
        "identity",
        "show",
        "--identity-key",
        "identity.key",
        "--json",
    ]));

    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let expected_identity = independent_fingerprint(&key_path);
    let loaded = IdentityKey::read(&key_path).unwrap();
    let expected_spki_b64 =
        base64::engine::general_purpose::STANDARD.encode(loaded.subject_public_key_info());

    assert_eq!(
        parsed["identity"].as_str(),
        Some(expected_identity.as_str())
    );
    assert_eq!(
        parsed["comparison_fingerprint"].as_str(),
        Some(loaded.endpoint_identity().comparison_fingerprint().as_str())
    );
    assert_eq!(parsed["algorithm"].as_str(), Some("ECDSA P-256"));
    assert_eq!(
        parsed["public_key_spki_b64"].as_str(),
        Some(expected_spki_b64.as_str())
    );
    assert_eq!(parsed["identity_key_path"].as_str(), Some("identity.key"));
    assert!(!stdout.contains("BEGIN PRIVATE KEY"));
}

#[test]
fn rotate_installs_a_new_owner_only_key_and_prints_its_fingerprint() {
    let tempdir = tempdir().unwrap();
    let key_path = tempdir.path().join("identity.key");
    runewarp(tempdir.path())
        .args(["identity", "init", "--identity-key", "identity.key"])
        .assert()
        .success();
    let before = fingerprint_of(&key_path);

    let stdout = stdout_of(runewarp(tempdir.path()).args([
        "identity",
        "rotate",
        "--identity-key",
        "identity.key",
    ]));

    let after = fingerprint_of(&key_path);
    assert_ne!(before, after);
    assert_eq!(
        stdout,
        format!("Endpoint identity rotated: {after}\nIdentity key: identity.key\n")
    );
    #[cfg(unix)]
    assert_eq!(mode_of(&key_path), 0o600);
    let leftovers = fs::read_dir(tempdir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(leftovers, ["identity.key"]);
}

#[test]
fn rotate_replaces_an_unsupported_ed25519_key() {
    let tempdir = tempdir().unwrap();
    let key_path = tempdir.path().join("identity.key");
    fs::write(
        &key_path,
        KeyPair::generate_for(&PKCS_ED25519)
            .unwrap()
            .serialize_pem(),
    )
    .unwrap();

    let show = stderr_of_failure(runewarp(tempdir.path()).args([
        "identity",
        "show",
        "--identity-key",
        "identity.key",
    ]));
    assert!(show.contains("runewarp identity rotate"), "{show}");

    runewarp(tempdir.path())
        .args(["identity", "rotate", "--identity-key", "identity.key"])
        .assert()
        .success();

    IdentityKey::read(&key_path).unwrap();
}

#[test]
fn rotate_requires_an_existing_key() {
    let tempdir = tempdir().unwrap();

    let stderr = stderr_of_failure(runewarp(tempdir.path()).args([
        "identity",
        "rotate",
        "--identity-key",
        "identity.key",
    ]));

    assert!(stderr.contains("runewarp identity init"), "{stderr}");
    assert!(!tempdir.path().join("identity.key").exists());
}

#[test]
fn identity_commands_reject_run_runtime_flags_natively() {
    let tempdir = tempdir().unwrap();

    for flag in ["--relays", "--service", "--control", "--ca-file"] {
        let stderr =
            stderr_of_failure(runewarp(tempdir.path()).args(["identity", flag, "value", "init"]));
        assert!(
            stderr.contains(&format!("unexpected argument '{flag}'")),
            "{stderr}"
        );
    }
}

#[test]
fn managed_configs_require_an_explicit_key_for_init_and_rotate() {
    let tempdir = tempdir().unwrap();
    fs::write(
        tempdir.path().join("managed.toml"),
        "control = \"control.example.test\"\n",
    )
    .unwrap();

    let stderr = stderr_of_failure(runewarp(tempdir.path()).args([
        "identity",
        "--config",
        "managed.toml",
        "init",
    ]));
    runewarp(tempdir.path())
        .args([
            "identity",
            "--config",
            "managed.toml",
            "init",
            "--identity-key",
            "identity.key",
        ])
        .assert()
        .success();

    assert!(
        stderr.contains(
            "not supported in managed mode without --identity-key or RUNEWARP_IDENTITY_KEY"
        )
    );
    assert!(tempdir.path().join("identity.key").is_file());
}

#[cfg(unix)]
#[test]
fn init_and_rotate_create_owner_only_keys_under_a_restrictive_umask() {
    let tempdir = tempdir().unwrap();
    let binary = assert_cmd::cargo::cargo_bin("runewarp");
    for subcommand in ["init", "rotate"] {
        let status = ProcessCommand::new("sh")
            .current_dir(tempdir.path())
            .arg("-c")
            .arg("umask 0777 && exec \"$0\" identity \"$1\" --identity-key identity.key")
            .arg(&binary)
            .arg(subcommand)
            .status()
            .unwrap();

        assert!(
            status.success(),
            "`{subcommand}` must succeed under umask 0777"
        );
        assert_eq!(mode_of(&tempdir.path().join("identity.key")), 0o600);
        IdentityKey::read(&tempdir.path().join("identity.key")).unwrap();
    }
}
