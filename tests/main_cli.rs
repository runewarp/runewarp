use assert_cmd::Command;

#[test]
fn no_args_prints_the_top_level_help() {
    let assert = Command::cargo_bin("runewarp").unwrap().assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();

    assert!(stdout.contains("Public ingress. Private by design."));
    assert!(stdout.contains("Usage:"));
    assert!(stdout.contains("run"));
    assert!(stdout.contains("identity"));
    assert!(stdout.contains("relay"));
}

#[test]
fn top_level_version_prints_the_cli_version_string() -> Result<(), Box<dyn std::error::Error>> {
    let assert = Command::cargo_bin("runewarp")?
        .arg("--version")
        .assert()
        .success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone())?;

    assert_eq!(
        stdout,
        format!("runewarp {}\n", env!("RUNEWARP_CLI_VERSION"))
    );
    Ok(())
}

#[test]
fn unknown_command_is_rejected_with_cli_usage() {
    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .arg("warp")
        .assert()
        .failure();
    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();

    assert!(stderr.contains("unrecognized subcommand 'warp'"));
    assert!(stderr.contains("Usage:"));
    assert!(stderr.contains("For more information, try '--help'."));
}

#[test]
fn config_flag_without_subcommand_is_rejected() {
    let assert = Command::cargo_bin("runewarp")
        .unwrap()
        .args(["--config", "config.toml"])
        .assert()
        .failure();
    let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();

    assert!(stderr.contains("requires a subcommand") || stderr.contains("Usage:"));
}

#[test]
fn run_and_relay_help_name_every_item_option() {
    let help = |args: &[&str]| {
        let assert = Command::cargo_bin("runewarp")
            .unwrap()
            .args(args)
            .assert()
            .success();
        String::from_utf8(assert.get_output().stdout.clone()).unwrap()
    };

    let run = help(&["run", "--help"]);
    for option in [
        "name",
        "allow-peers",
        "visitor-tls",
        "visitor-tcp-proxy-protocol",
        "cert-file",
        "key-file",
    ] {
        assert!(run.contains(option), "run --help lacks {option}");
    }
    assert!(!run.contains(" proxy-protocol"), "{run}");

    let relay = help(&["relay", "--help"]);
    for option in ["allow-peers", "http-redirect", "visitor-networks"] {
        assert!(relay.contains(option), "relay --help lacks {option}");
    }
}
