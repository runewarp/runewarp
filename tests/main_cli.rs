use assert_cmd::Command;

#[test]
fn no_args_prints_the_top_level_help() {
    let assert = Command::cargo_bin("runewarp").unwrap().assert().success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();

    assert!(stdout.contains("Public ingress. Private by design."));
    assert!(stdout.contains("Usage:"));
    assert!(stdout.contains("run"));
    assert!(!stdout.contains("serve"));
    assert!(stdout.contains("identity"));
    assert!(stdout.contains("relay"));
}

#[test]
fn top_level_help_identifies_runewarp_in_the_product_line() -> Result<(), Box<dyn std::error::Error>>
{
    let assert = Command::cargo_bin("runewarp")?
        .arg("--help")
        .assert()
        .success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone())?;

    assert!(stdout.starts_with("Runewarp: Public ingress. Private by design."));
    Ok(())
}

#[test]
fn top_level_help_drops_the_config_defaults_footer() -> Result<(), Box<dyn std::error::Error>> {
    let assert = Command::cargo_bin("runewarp")?
        .arg("--help")
        .assert()
        .success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone())?;

    assert!(!stdout.contains("Config defaults:"));
    Ok(())
}

#[test]
fn help_subcommand_prints_the_top_level_help() -> Result<(), Box<dyn std::error::Error>> {
    let assert = Command::cargo_bin("runewarp")?
        .arg("help")
        .assert()
        .success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone())?;

    assert!(stdout.starts_with("Runewarp: Public ingress. Private by design."));
    assert!(stdout.contains("Usage: runewarp [OPTIONS] <COMMAND>"));
    Ok(())
}

#[test]
fn top_level_help_describes_the_main_entry_points() -> Result<(), Box<dyn std::error::Error>> {
    let assert = Command::cargo_bin("runewarp")?
        .arg("--help")
        .assert()
        .success();
    let stdout = String::from_utf8(assert.get_output().stdout.clone())?;

    assert!(stdout.contains("run       Run the Endpoint runtime"));
    assert!(stdout.contains("identity  Manage Endpoint identity"));
    assert!(stdout.contains("relay     Operate the Relay runtime and setup commands"));
    assert!(stdout.contains("-c, --config <PATH>"));
    Ok(())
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
fn short_version_flag_matches_the_long_form() -> Result<(), Box<dyn std::error::Error>> {
    let assert = Command::cargo_bin("runewarp")?.arg("-V").assert().success();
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
fn removed_v02_subcommands_are_rejected_without_aliases_or_hints() {
    for legacy in ["server", "client", "keygen"] {
        let assert = Command::cargo_bin("runewarp")
            .unwrap()
            .arg(legacy)
            .assert()
            .failure();
        let stderr = String::from_utf8(assert.get_output().stderr.clone()).unwrap();

        assert!(
            stderr.contains(&format!("unrecognized subcommand '{legacy}'")),
            "expected unknown subcommand error for `{legacy}`, got: {stderr}"
        );
    }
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
