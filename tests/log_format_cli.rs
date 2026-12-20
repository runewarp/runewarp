use std::fs;
use std::net::TcpListener;
use std::path::Path;

use assert_cmd::Command;
use serde_json::Value;
use tempfile::tempdir;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Writes an Endpoint config that passes validation and installs logging, then fails during
/// startup when creating the defaulted `[acme]` state directory under a blocked `XDG_STATE_HOME`.
fn write_failing_endpoint_config(dir: &Path, log_format: Option<&str>) {
    Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(dir)
        .args([
            "identity",
            "init",
            "--identity-key",
            "endpoint-identity/identity.key",
        ])
        .assert()
        .success();
    fs::write(dir.join("blocked-state-home"), "not a directory").unwrap();
    let log_format = log_format
        .map(|format| format!("log-format = \"{format}\"\n"))
        .unwrap_or_default();
    fs::write(
        dir.join("config.toml"),
        format!(
            r#"{log_format}relays = ["localhost"]
identity-key = "endpoint-identity/identity.key"

[acme]
email = "admin@example.test"

[[service]]
name = "svc-1"
visitor-hostnames = ["app.example.test"]
backend = "tcp://127.0.0.1:8080"
visitor-tls = "terminate"
"#
        ),
    )
    .unwrap();
}

fn run_failing_endpoint(dir: &Path, extra_args: &[&str]) -> String {
    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(dir)
        .env("XDG_STATE_HOME", dir.join("blocked-state-home"))
        .args(["run", "--config", "config.toml"])
        .args(extra_args)
        .assert()
        .failure();
    String::from_utf8(assert.get_output().stderr.clone()).unwrap()
}

/// Asserts every line is a JSON envelope and each `(level, message prefix)` appears.
fn assert_json_lines(stderr: &str, expected_messages: &[(&str, &str)]) {
    let lines = stderr
        .lines()
        .map(|line| {
            serde_json::from_str::<Value>(line)
                .unwrap_or_else(|error| panic!("line is not JSON ({error}): {line}"))
        })
        .collect::<Vec<_>>();
    assert!(!lines.is_empty(), "expected JSON log lines");
    for line in &lines {
        let object = line.as_object().expect("each line must be a JSON object");
        let timestamp = object["timestamp"].as_str().expect("timestamp string");
        assert!(OffsetDateTime::parse(timestamp, &Rfc3339).is_ok());
        assert!(timestamp.ends_with('Z'));
        assert!(object["level"].is_string());
        assert!(object["message"].is_string());
        assert!(!object.contains_key("target"));
        assert!(!object.contains_key("fields"));
    }
    for (level, message) in expected_messages {
        assert!(
            lines.iter().any(|line| line["level"] == *level
                && line["message"]
                    .as_str()
                    .is_some_and(|text| text.starts_with(message))),
            "missing {level} {message:?} in {stderr}"
        );
    }
}

#[test]
fn endpoint_text_log_format_is_the_default() {
    let tempdir = tempdir().unwrap();
    write_failing_endpoint_config(tempdir.path(), None);

    let stderr = run_failing_endpoint(tempdir.path(), &[]);

    let lines = stderr.lines().collect::<Vec<_>>();
    assert!(!lines.is_empty());
    for line in &lines {
        let (timestamp, rest) = line.split_once(' ').expect("timestamp separator");
        assert!(OffsetDateTime::parse(timestamp, &Rfc3339).is_ok());
        assert!(!line.starts_with('{'));
        assert!(
            ["  INFO ", "  WARN ", " ERROR ", " DEBUG ", " TRACE "]
                .iter()
                .any(|level| format!(" {rest}").starts_with(level)),
            "unexpected text envelope: {line}"
        );
    }
    assert!(
        stderr.contains(" ERROR failed to create acme.state-dir directory "),
        "{stderr}"
    );
}

#[test]
fn endpoint_json_log_format_from_config_emits_one_object_per_line() {
    let tempdir = tempdir().unwrap();
    write_failing_endpoint_config(tempdir.path(), Some("json"));

    let stderr = run_failing_endpoint(tempdir.path(), &[]);

    assert_json_lines(
        &stderr,
        &[("ERROR", "failed to create acme.state-dir directory ")],
    );
}

#[test]
fn endpoint_log_format_flag_overrides_config() {
    let tempdir = tempdir().unwrap();
    write_failing_endpoint_config(tempdir.path(), Some("text"));

    let stderr = run_failing_endpoint(tempdir.path(), &["--log-format", "json"]);

    assert_json_lines(
        &stderr,
        &[("ERROR", "failed to create acme.state-dir directory ")],
    );
}

#[test]
fn invalid_log_format_in_config_is_rejected() {
    let tempdir = tempdir().unwrap();
    write_failing_endpoint_config(tempdir.path(), Some("yaml"));

    let stderr = run_failing_endpoint(tempdir.path(), &[]);

    assert!(
        stderr.contains("failed to parse endpoint config in config.toml"),
        "{stderr}"
    );
    assert!(!stderr.contains("failed to create acme.state-dir"));
}

#[test]
fn relay_json_log_format_from_flag_logs_bind_failure_as_json() {
    let tempdir = tempdir().unwrap();
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_address = occupied.local_addr().unwrap();
    Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .args([
            "relay",
            "cert",
            "--hostname",
            "tunnel.example.test",
            "--cert-file",
            "relay.crt",
            "--key-file",
            "relay.key",
        ])
        .assert()
        .success();
    fs::write(
        tempdir.path().join("relay.toml"),
        format!(
            r#"
hostname = "tunnel.example.test"
cert-file = "relay.crt"
key-file = "relay.key"
visitor-listeners = ["{occupied_address}"]
tunnel-listeners = ["127.0.0.1:0"]

[[tunnel]]
visitor-hostnames = ["app.example.test"]
allow-hosts = ["rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md"]
"#
        ),
    )
    .unwrap();

    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .current_dir(tempdir.path())
        .env_remove("RUNEWARP_RELAY_HOSTNAME")
        .env("XDG_DATA_HOME", tempdir.path().join("xdg-data"))
        .args(["relay", "--config", "relay.toml", "--log-format", "json"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert_json_lines(&stderr, &[]);
    assert!(
        stderr.contains(&occupied_address.to_string()),
        "bind failure should name the address: {stderr}"
    );
    drop(occupied);
}

#[test]
fn log_format_flag_is_rejected_for_identity_subcommands() {
    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .args(["identity", "--log-format", "json", "show"])
        .assert()
        .failure();

    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();
    assert!(
        stderr.contains("unexpected argument '--log-format'"),
        "{stderr}"
    );
}
