use std::fs;
use std::path::Path;
use std::process::Command as ProcessCommand;

use assert_cmd::Command;
use rcgen::{KeyPair, PKCS_ED25519};
use runewarp::IdentityKey;
use tempfile::tempdir;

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

/// The documented operator recipe: `rwid_` and the SHA-256 over the DER SubjectPublicKeyInfo.
fn openssl_fingerprint(path: &Path) -> String {
    let public_key = ProcessCommand::new("openssl")
        .args(["pkey", "-in"])
        .arg(path)
        .args(["-pubout", "-outform", "DER"])
        .output()
        .expect("openssl must be installed to check the documented fingerprint recipe");
    assert!(public_key.status.success(), "openssl pkey failed");
    let mut digest = ProcessCommand::new("openssl")
        .args(["dgst", "-sha256", "-r"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(digest.stdin.as_mut().unwrap(), &public_key.stdout).unwrap();
    let output = digest.wait_with_output().unwrap();
    let digest = String::from_utf8(output.stdout)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    format!("rwid_{digest}")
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
fn legacy_certificate_and_fingerprint_files_are_ignored() {
    let tempdir = tempdir().unwrap();
    let identity = tempdir.path().join("identity");
    fs::create_dir(&identity).unwrap();
    fs::write(
        identity.join("identity.key"),
        IdentityKey::generate().unwrap().to_pem(),
    )
    .unwrap();
    fs::write(identity.join("client.crt"), "stale certificate").unwrap();
    fs::write(identity.join("client-identity.txt"), "stale fingerprint").unwrap();

    let show = stdout_of(runewarp(tempdir.path()).args([
        "identity",
        "show",
        "--identity-key",
        "identity/identity.key",
    ]));
    runewarp(tempdir.path())
        .args([
            "identity",
            "init",
            "--identity-key",
            "identity/identity.key",
        ])
        .assert()
        .success();

    assert_eq!(show.trim(), fingerprint_of(&identity.join("identity.key")));
    assert_eq!(
        fs::read_to_string(identity.join("client.crt")).unwrap(),
        "stale certificate"
    );
    assert_eq!(
        fs::read_to_string(identity.join("client-identity.txt")).unwrap(),
        "stale fingerprint"
    );
}

#[test]
fn show_prints_the_fingerprint_from_the_openssl_recipe() {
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
            openssl_fingerprint(&tempdir.path().join("identity.key"))
        )
    );
}

#[test]
fn show_explains_how_to_convert_a_sec1_key() {
    let tempdir = tempdir().unwrap();
    fs::write(
        tempdir.path().join("identity.key"),
        "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIA==\n-----END EC PRIVATE KEY-----\n",
    )
    .unwrap();

    let stderr = stderr_of_failure(runewarp(tempdir.path()).args([
        "identity",
        "show",
        "--identity-key",
        "identity.key",
    ]));

    assert!(stderr.contains("openssl pkcs8 -topk8 -nocrypt"), "{stderr}");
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
fn renew_is_rejected_as_an_unknown_subcommand() {
    let tempdir = tempdir().unwrap();

    let stderr = stderr_of_failure(runewarp(tempdir.path()).args([
        "identity",
        "renew",
        "--identity-key",
        "identity.key",
    ]));

    assert!(stderr.contains("unrecognized subcommand"));
    assert!(stderr.contains("renew"));
}

#[test]
fn init_help_shows_the_key_flag_and_dir_is_rejected() {
    let tempdir = tempdir().unwrap();

    let help = stdout_of(runewarp(tempdir.path()).args(["identity", "init", "--help"]));
    let stderr = stderr_of_failure(runewarp(tempdir.path()).args([
        "identity",
        "init",
        "--dir",
        "endpoint-identity",
    ]));

    assert!(help.contains("--identity-key <PATH>"));
    assert!(help.contains("runewarp identity init --identity-key ./identity.key"));
    assert!(stderr.contains("unexpected argument '--dir'"));
}

#[test]
fn identity_help_keeps_runewarp_branding_and_the_config_flag() {
    let tempdir = tempdir().unwrap();

    let group = stdout_of(runewarp(tempdir.path()).args(["identity", "--help"]));
    let show = stdout_of(runewarp(tempdir.path()).args(["identity", "show", "--help"]));

    assert!(group.contains("--config"));
    assert!(show.starts_with("Runewarp Endpoint Identity"));
    assert!(show.contains("runewarp identity show"));
    assert!(!show.contains("Config defaults:"));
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
