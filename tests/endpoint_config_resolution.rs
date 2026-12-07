use std::error::Error;
use std::fs;

use rcgen::generate_simple_self_signed;
use runewarp::{
    EndpointConfigResolutionDefaults, EndpointConfigResolutionError, EndpointRuntimeArgs, LogLevel,
    RelayTrust, SelectedEndpointConfig, resolve_selected_endpoint_config,
};
use tempfile::tempdir;

#[test]
fn effective_static_endpoint_address_lists_are_limited_across_config_and_cli_paths()
-> Result<(), Box<dyn Error>> {
    let directory = tempdir()?;
    let identity_key = directory.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;
    let config_path = directory.path().join("config.toml");
    fs::write(&config_path, "relays = [\"configured.example.test\"]\n")?;
    let defaults = EndpointConfigResolutionDefaults { identity_key };
    for selected in [
        SelectedEndpointConfig::None,
        SelectedEndpointConfig::Explicit(config_path.clone()),
        SelectedEndpointConfig::Discovered(config_path),
    ] {
        for count in [256, 257] {
            let runtime = EndpointRuntimeArgs {
                relay_addresses: (0..count)
                    .map(|index| format!("Edge-{index}.Example.Test."))
                    .collect(),
                backend_address: Some("localhost:8443".to_owned()),
                control_address: None,
                ca_file: None,
                log_format: None,
                acme: false,
            };
            match resolve_selected_endpoint_config(selected.clone(), &runtime, &defaults) {
                Ok(config) if count == 256 => {
                    assert_eq!(config.relay_addresses.len(), 256);
                    assert_eq!(
                        config.relay_addresses[255].hostname().as_str(),
                        "edge-255.example.test"
                    );
                }
                Ok(_) => panic!("{selected:?} must reject 257 effective static Relay addresses"),
                Err(error) if count == 257 => {
                    let messages = error
                        .validation_messages()
                        .expect("an effective list exceeding the cap is a validation error");
                    assert!(
                        messages.iter().any(|message| message.contains("relays")
                            && message.contains("at most 256")
                            && message.contains("static")),
                        "{selected:?}: {error}"
                    );
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(())
}

#[test]
fn runtime_relay_overrides_replace_invalid_file_lists_before_validation()
-> Result<(), Box<dyn Error>> {
    let directory = tempdir()?;
    let identity_key = directory.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;
    let path = directory.path().join("config.toml");
    let defaults = EndpointConfigResolutionDefaults { identity_key };
    let oversized = (0..257)
        .map(|index| format!("\"edge-{index}.example.test\""))
        .collect::<Vec<_>>()
        .join(",");
    for list in [
        "[]".to_owned(),
        r#"["invalid/address"]"#.to_owned(),
        format!("[{oversized}]"),
    ] {
        fs::write(&path, format!("relays = {list}\n"))?;
        for addresses in [
            vec!["Primary.Example.Test.".to_owned()],
            vec![
                "Primary.Example.Test.".to_owned(),
                "backup.example.test:9443".to_owned(),
            ],
        ] {
            let config = resolve_selected_endpoint_config(
                SelectedEndpointConfig::Explicit(path.clone()),
                &EndpointRuntimeArgs {
                    relay_addresses: addresses.clone(),
                    backend_address: Some("localhost:8443".to_owned()),
                    control_address: None,
                    ca_file: None,
                    log_format: None,
                    acme: false,
                },
                &defaults,
            )?;
            assert_eq!(config.relay_addresses.len(), addresses.len());
            assert_eq!(
                config.relay_addresses[0].hostname().as_str(),
                "primary.example.test"
            );
            if addresses.len() == 2 {
                assert_eq!(config.relay_addresses[1].port(), 9443);
            }
        }
    }
    Ok(())
}

#[test]
fn cli_only_resolution_uses_defaults_and_supports_ca_file() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;
    let ca_path = tempdir.path().join("relay.crt");
    let cert = generate_simple_self_signed(vec!["tunnel.example.test".to_owned()])?;
    fs::write(&ca_path, cert.cert.pem())?;

    let settings = resolve_selected_endpoint_config(
        SelectedEndpointConfig::None,
        &EndpointRuntimeArgs {
            relay_addresses: vec!["Tunnel.Example.Test.".to_owned()],
            backend_address: Some("localhost:8443".to_owned()),
            control_address: None,
            ca_file: Some(ca_path.clone()),
            log_format: None,
            acme: false,
        },
        &EndpointConfigResolutionDefaults {
            identity_key: identity_key.clone(),
        },
    )?;

    assert_eq!(settings.relay_hostname.as_str(), "tunnel.example.test");
    assert_eq!(settings.relay_port, 443);
    assert_eq!(settings.log_level, LogLevel::Info);
    assert_eq!(settings.relay_trust, RelayTrust::CaFile(ca_path));
    assert_eq!(settings.identity_key, identity_key);
    assert_eq!(settings.services.len(), 1);
    assert_eq!(settings.services[0].public_hostnames, None);
    assert_eq!(settings.services[0].backend_address, "localhost:8443");
    Ok(())
}

#[test]
fn cli_only_resolution_requires_backend_without_a_selected_config() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;

    let error = resolve_selected_endpoint_config(
        SelectedEndpointConfig::None,
        &EndpointRuntimeArgs {
            relay_addresses: vec!["tunnel.example.test".to_owned()],
            backend_address: None,
            control_address: None,
            ca_file: None,
            log_format: None,
            acme: false,
        },
        &EndpointConfigResolutionDefaults { identity_key },
    )
    .expect_err("expected backend validation error");

    match error {
        EndpointConfigResolutionError::Validation {
            path: None,
            messages,
        } => {
            assert_eq!(messages.len(), 1);
            assert_eq!(
                messages[0],
                "--backend is required when no endpoint config is selected"
            );
        }
        other => panic!("expected a CLI-only validation error, got {other}"),
    }

    Ok(())
}

#[test]
fn cli_only_resolution_accepts_repeated_relay_flags_without_a_selected_config()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;

    let settings = resolve_selected_endpoint_config(
        SelectedEndpointConfig::None,
        &EndpointRuntimeArgs {
            relay_addresses: vec![
                "Tunnel.Example.Test.".to_owned(),
                "backup.example.test:9443".to_owned(),
            ],
            backend_address: Some("localhost:8443".to_owned()),
            control_address: None,
            ca_file: None,
            log_format: None,
            acme: false,
        },
        &EndpointConfigResolutionDefaults { identity_key },
    )?;

    assert_eq!(settings.relay_addresses.len(), 2);
    assert_eq!(
        settings.relay_addresses[0].hostname().as_str(),
        "tunnel.example.test"
    );
    assert_eq!(settings.relay_addresses[0].port(), 443);
    assert_eq!(
        settings.relay_addresses[1].hostname().as_str(),
        "backup.example.test"
    );
    assert_eq!(settings.relay_addresses[1].port(), 9443);
    Ok(())
}

#[test]
fn selected_config_rejects_relay_only_keys_under_hard_break() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;
    fs::write(
        tempdir.path().join("config.toml"),
        "hostname = \"tunnel.example.test\"\n",
    )?;

    let error = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(tempdir.path().join("config.toml")),
        &EndpointRuntimeArgs {
            relay_addresses: vec!["tunnel.example.test:9443".to_owned()],
            backend_address: Some("backend.internal:443".to_owned()),
            control_address: None,
            ca_file: None,
            log_format: None,
            acme: false,
        },
        &EndpointConfigResolutionDefaults { identity_key },
    )
    .expect_err("Relay-only key in config.toml must be rejected");
    assert!(
        error.to_string().contains("unknown field `hostname`"),
        "{error}"
    );
    Ok(())
}

#[test]
fn relay_runtime_flag_overrides_a_selected_config_before_validation() -> Result<(), Box<dyn Error>>
{
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;
    fs::write(tempdir.path().join("config.toml"), "log-level = \"off\"\n")?;

    let settings = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(tempdir.path().join("config.toml")),
        &EndpointRuntimeArgs {
            relay_addresses: vec!["Tunnel.Example.Test.".to_owned()],
            backend_address: Some("backend.internal:443".to_owned()),
            control_address: None,
            ca_file: None,
            log_format: None,
            acme: false,
        },
        &EndpointConfigResolutionDefaults { identity_key },
    )?;

    assert_eq!(settings.relay_hostname.as_str(), "tunnel.example.test");
    assert_eq!(settings.relay_port, 443);
    assert_eq!(settings.log_level, LogLevel::Off);
    assert_eq!(settings.services.len(), 1);
    assert_eq!(settings.services[0].public_hostnames, None);
    assert_eq!(settings.services[0].backend_address, "backend.internal:443");
    Ok(())
}

#[test]
fn relay_runtime_flag_rescues_an_invalid_selected_config_value() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;
    fs::write(
        tempdir.path().join("config.toml"),
        "log-level = \"off\"\nrelays = [\"127.0.0.1:443\"]\n",
    )?;

    let settings = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(tempdir.path().join("config.toml")),
        &EndpointRuntimeArgs {
            relay_addresses: vec!["Tunnel.Example.Test.".to_owned()],
            backend_address: Some("backend.internal:443".to_owned()),
            control_address: None,
            ca_file: None,
            log_format: None,
            acme: false,
        },
        &EndpointConfigResolutionDefaults { identity_key },
    )?;

    assert_eq!(settings.relay_hostname.as_str(), "tunnel.example.test");
    assert_eq!(settings.relay_port, 443);
    assert_eq!(settings.log_level, LogLevel::Off);
    Ok(())
}

#[test]
fn backend_runtime_flag_is_rejected_when_selected_config_already_has_service_blocks()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
relays = ["tunnel.example.test"]

[[service]]
backend = "backend.internal:443"
"#,
    )?;

    let error = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(tempdir.path().join("config.toml")),
        &EndpointRuntimeArgs {
            relay_addresses: Vec::new(),
            backend_address: Some("override.internal:8443".to_owned()),
            control_address: None,
            ca_file: None,
            log_format: None,
            acme: false,
        },
        &EndpointConfigResolutionDefaults { identity_key },
    )
    .expect_err("expected backend conflict");

    let messages = error
        .validation_messages()
        .expect("selected config validation messages");
    assert_eq!(messages.len(), 1);
    assert_eq!(
        messages[0],
        "--backend may be used only when the selected config contributes no [[service]] blocks"
    );
    Ok(())
}

#[test]
fn malformed_selected_service_blocks_are_not_masked_by_backend_runtime_flags()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
relays = ["tunnel.example.test"]

[[service]]
hostnames = ["app.example.test"]
"#,
    )?;

    let error = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(tempdir.path().join("config.toml")),
        &EndpointRuntimeArgs {
            relay_addresses: Vec::new(),
            backend_address: Some("override.internal:8443".to_owned()),
            control_address: None,
            ca_file: None,
            log_format: None,
            acme: false,
        },
        &EndpointConfigResolutionDefaults { identity_key },
    )
    .expect_err("expected malformed service validation");

    let messages = error
        .validation_messages()
        .expect("selected config validation messages");
    assert!(
        messages.contains(
            &"--backend may be used only when the selected config contributes no [[service]] blocks"
                .to_owned()
        )
    );
    assert!(messages.contains(&"service[].backend is required".to_owned()));
    Ok(())
}

#[test]
fn cli_only_resolution_rejects_ip_literal_relay_addresses() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;

    let error = resolve_selected_endpoint_config(
        SelectedEndpointConfig::None,
        &EndpointRuntimeArgs {
            relay_addresses: vec!["127.0.0.1:443".to_owned()],
            backend_address: Some("backend.internal:443".to_owned()),
            control_address: None,
            ca_file: None,
            log_format: None,
            acme: false,
        },
        &EndpointConfigResolutionDefaults { identity_key },
    )
    .expect_err("expected IP literal validation");

    let messages = error
        .validation_messages()
        .expect("CLI-only validation messages");
    assert!(
        messages
            .iter()
            .any(|m| m.contains("relays") && m.contains("IP literals are not supported")),
        "{messages:?}"
    );
    Ok(())
}

#[test]
fn cli_ca_file_overrides_toml_ca_file_and_validates_bundle() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;
    let good_ca = tempdir.path().join("good-ca.pem");
    let cert = generate_simple_self_signed(vec!["tunnel.example.test".to_owned()])?;
    fs::write(&good_ca, cert.cert.pem())?;
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
relays = ["tunnel.example.test"]
ca-file = "missing-in-toml.pem"

[[service]]
backend = "backend.internal:443"
"#,
    )?;

    let settings = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(tempdir.path().join("config.toml")),
        &EndpointRuntimeArgs {
            relay_addresses: Vec::new(),
            backend_address: None,
            control_address: None,
            ca_file: Some(good_ca.clone()),
            log_format: None,
            acme: false,
        },
        &EndpointConfigResolutionDefaults { identity_key },
    )?;

    assert_eq!(settings.relay_trust, RelayTrust::CaFile(good_ca));
    Ok(())
}

fn write_identity_material(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, runewarp::IdentityKey::generate()?.to_pem())?;
    Ok(())
}

#[test]
fn acme_switch_enables_default_acme_and_keeps_a_configured_acme_table() -> Result<(), Box<dyn Error>>
{
    let directory = tempdir()?;
    let identity_key = directory.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;
    fs::create_dir(directory.path().join("acme-state"))?;
    let defaults = EndpointConfigResolutionDefaults { identity_key };
    let runtime = |acme| EndpointRuntimeArgs {
        relay_addresses: vec!["tunnel.example.test".to_owned()],
        backend_address: Some("localhost:8443".to_owned()),
        acme,
        ..EndpointRuntimeArgs::default()
    };
    let plain = directory.path().join("plain.toml");
    fs::write(&plain, "")?;
    let configured = directory.path().join("configured.toml");
    fs::write(
        &configured,
        r#"
[acme]
email = "ops@example.test"
directory = "https://acme.example.test/dir"
state-dir = "acme-state"
"#,
    )?;

    // Without a file or with a file lacking [acme], --acme enables it with defaults.
    for selected in [
        SelectedEndpointConfig::None,
        SelectedEndpointConfig::Explicit(plain.clone()),
    ] {
        let config = resolve_selected_endpoint_config(selected.clone(), &runtime(true), &defaults)?;
        let acme = config.acme.expect("--acme enables [acme]");
        assert_eq!(acme.email, None, "{selected:?}");
        assert_eq!(
            acme.directory, "https://acme-v02.api.letsencrypt.org/directory",
            "{selected:?}"
        );
        assert_eq!(acme.directory_ca_file, None, "{selected:?}");
        assert!(acme.state_directory_was_defaulted, "{selected:?}");

        // ACME is never implied.
        let config = resolve_selected_endpoint_config(selected, &runtime(false), &defaults)?;
        assert_eq!(config.acme, None);
    }

    // A configured [acme] is kept as written.
    let config = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(configured),
        &runtime(true),
        &defaults,
    )?;
    let acme = config.acme.expect("[acme] is configured");
    assert_eq!(acme.email.as_deref(), Some("ops@example.test"));
    assert_eq!(acme.directory, "https://acme.example.test/dir");
    assert_eq!(acme.state_directory, directory.path().join("acme-state"));
    Ok(())
}
