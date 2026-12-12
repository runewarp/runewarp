use std::error::Error;
use std::fs;

use rcgen::generate_simple_self_signed;
use runewarp::{
    EndpointConfigResolutionDefaults, EndpointConfigResolutionError, EndpointRuntimeArgs,
    EndpointTlsMode, LogLevel, RelayTrust, SelectedEndpointConfig,
    resolve_selected_endpoint_config,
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
            let runtime = EndpointRuntimeArgs::default()
                .service("*=tcp://localhost:8443".to_owned())
                .flag(
                    "relays",
                    (0..count)
                        .map(|index| format!("Edge-{index}.Example.Test."))
                        .collect::<Vec<_>>()
                        .join(","),
                );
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
                &EndpointRuntimeArgs::default()
                    .service("*=tcp://localhost:8443".to_owned())
                    .flag("relays", addresses.clone().join(",")),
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
        &EndpointRuntimeArgs::default()
            .service("*=tcp://localhost:8443".to_owned())
            .flag("relays", "Tunnel.Example.Test.")
            .flag("ca-file", ca_path.clone().display().to_string()),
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
    assert_eq!(
        settings.services[0].tcp_backend.as_deref(),
        Some("localhost:8443")
    );
    Ok(())
}

#[test]
fn cli_only_resolution_requires_a_service_without_a_selected_config() -> Result<(), Box<dyn Error>>
{
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;

    let error = resolve_selected_endpoint_config(
        SelectedEndpointConfig::None,
        &EndpointRuntimeArgs::default().flag("relays", "tunnel.example.test"),
        &EndpointConfigResolutionDefaults { identity_key },
    )
    .expect_err("expected a missing --service validation error");

    match error {
        EndpointConfigResolutionError::Validation {
            path: None,
            messages,
        } => {
            assert_eq!(
                messages,
                vec!["--service or RUNEWARP_SERVICES is required when no endpoint config is selected".to_owned()]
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
        &EndpointRuntimeArgs::default()
            .service("*=tcp://localhost:8443".to_owned())
            .flag("relays", "Tunnel.Example.Test.,backup.example.test:9443"),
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
        &EndpointRuntimeArgs::default()
            .service("*=tcp://backend.internal:443".to_owned())
            .flag("relays", "tunnel.example.test:9443"),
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
        &EndpointRuntimeArgs::default()
            .service("*=tcp://backend.internal:443".to_owned())
            .flag("relays", "Tunnel.Example.Test."),
        &EndpointConfigResolutionDefaults { identity_key },
    )?;

    assert_eq!(settings.relay_hostname.as_str(), "tunnel.example.test");
    assert_eq!(settings.relay_port, 443);
    assert_eq!(settings.log_level, LogLevel::Off);
    assert_eq!(settings.services.len(), 1);
    assert_eq!(settings.services[0].public_hostnames, None);
    assert_eq!(
        settings.services[0].tcp_backend.as_deref(),
        Some("backend.internal:443")
    );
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
        &EndpointRuntimeArgs::default()
            .service("*=tcp://backend.internal:443".to_owned())
            .flag("relays", "Tunnel.Example.Test."),
        &EndpointConfigResolutionDefaults { identity_key },
    )?;

    assert_eq!(settings.relay_hostname.as_str(), "tunnel.example.test");
    assert_eq!(settings.relay_port, 443);
    assert_eq!(settings.log_level, LogLevel::Off);
    Ok(())
}

#[test]
fn service_flags_replace_the_selected_config_services_before_validation()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;
    fs::write(
        tempdir.path().join("config.toml"),
        r#"
relays = ["tunnel.example.test"]

[[service]]
visitor-hostnames = ["file.example.test"]
backend = "tcp://backend.internal:443"

[[service]]
visitor-hostnames = ["broken.example.test"]
backend = 443
tls-mode = false
"#,
    )?;

    let settings = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(tempdir.path().join("config.toml")),
        &EndpointRuntimeArgs::default().service("*=tcp://override.internal:8443".to_owned()),
        &EndpointConfigResolutionDefaults { identity_key },
    )?;

    assert_eq!(settings.services.len(), 1);
    assert_eq!(settings.services[0].public_hostnames, None);
    assert_eq!(
        settings.services[0].tcp_backend.as_deref(),
        Some("override.internal:8443")
    );
    assert_eq!(settings.overrides.replaced_keys(), vec!["service"]);
    Ok(())
}

#[test]
fn relays_flag_replacing_the_file_list_is_recorded_for_the_startup_log()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;
    fs::write(
        tempdir.path().join("config.toml"),
        "relays = [\"file.example.test\"]\n\n[[service]]\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://127.0.0.1:443\"\n",
    )?;
    let resolve = |services: Vec<String>| {
        resolve_selected_endpoint_config(
            SelectedEndpointConfig::Explicit(tempdir.path().join("config.toml")),
            &EndpointRuntimeArgs {
                services,
                ..EndpointRuntimeArgs::default()
            }
            .flag("relays", "flag.example.test"),
            &EndpointConfigResolutionDefaults {
                identity_key: identity_key.clone(),
            },
        )
    };

    assert_eq!(
        resolve(Vec::new())?.overrides.replaced_keys(),
        vec!["relays"]
    );
    assert_eq!(
        resolve(vec!["*=tcp://127.0.0.1:8443".to_owned()])?
            .overrides
            .replaced_keys(),
        vec!["relays", "service"]
    );
    Ok(())
}

#[test]
fn service_flags_without_file_services_replace_nothing() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;
    fs::write(
        tempdir.path().join("config.toml"),
        "relays = [\"tunnel.example.test\"]\n",
    )?;

    let settings = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(tempdir.path().join("config.toml")),
        &EndpointRuntimeArgs::default().service("*=tcp://override.internal:8443".to_owned()),
        &EndpointConfigResolutionDefaults { identity_key },
    )?;

    assert_eq!(settings.services.len(), 1);
    assert!(settings.overrides.replaced_file_lists.is_empty());
    Ok(())
}

#[test]
fn cli_only_resolution_rejects_ip_literal_relay_addresses() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;

    let error = resolve_selected_endpoint_config(
        SelectedEndpointConfig::None,
        &EndpointRuntimeArgs::default()
            .service("*=tcp://backend.internal:443".to_owned())
            .flag("relays", "127.0.0.1:443"),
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
visitor-hostnames = ["*"]
backend = "tcp://backend.internal:443"
"#,
    )?;

    let settings = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(tempdir.path().join("config.toml")),
        &EndpointRuntimeArgs::default().flag("ca-file", good_ca.clone().display().to_string()),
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
    let runtime = |acme| {
        let runtime = EndpointRuntimeArgs::default()
            .service("*=tcp://localhost:8443".to_owned())
            .flag("relays", "tunnel.example.test");
        if acme {
            runtime.flag("acme", "true")
        } else {
            runtime
        }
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

/// Resolves a CLI-only Static Endpoint with `--service` items and optional `--acme`.
fn resolve_service_flags(
    services: &[&str],
    acme: bool,
) -> Result<runewarp::EndpointConfig, String> {
    let tempdir = tempdir().map_err(|error| error.to_string())?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key).map_err(|error| error.to_string())?;
    resolve_selected_endpoint_config(
        SelectedEndpointConfig::None,
        &{
            let runtime = EndpointRuntimeArgs {
                services: services.iter().map(|&item| item.to_owned()).collect(),
                ..EndpointRuntimeArgs::default()
            }
            .flag("relays", "tunnel.example.test");
            if acme {
                runtime.flag("acme", "true")
            } else {
                runtime
            }
        },
        &EndpointConfigResolutionDefaults { identity_key },
    )
    .map_err(|error| error.to_string())
}

fn hostnames(service: &runewarp::ServiceConfig) -> Vec<String> {
    service
        .public_hostnames
        .iter()
        .flatten()
        .map(ToString::to_string)
        .collect()
}

#[test]
fn service_flags_create_terminate_and_passthrough_services() -> Result<(), Box<dyn Error>> {
    let settings = resolve_service_flags(
        &[
            "jellyfin.example.test=tcp://127.0.0.1:8096,visitor-tls=terminate",
            "NAS.example.test,files.example.test=tcp://nas.internal:5001,proxy-protocol=v2",
        ],
        true,
    )?;

    assert_eq!(settings.services.len(), 2);
    let jellyfin = &settings.services[0];
    assert_eq!(hostnames(jellyfin), vec!["jellyfin.example.test"]);
    assert_eq!(jellyfin.tls_mode, EndpointTlsMode::Terminate);
    assert_eq!(jellyfin.tcp_backend.as_deref(), Some("127.0.0.1:8096"));
    assert_eq!(jellyfin.proxy_protocol, None);
    assert_eq!(jellyfin.certificate, None);
    let nas = &settings.services[1];
    assert_eq!(
        hostnames(nas),
        vec!["nas.example.test", "files.example.test"]
    );
    assert_eq!(nas.tls_mode, EndpointTlsMode::Passthrough);
    assert_eq!(nas.tcp_backend.as_deref(), Some("nas.internal:5001"));
    assert_eq!(nas.proxy_protocol, Some(runewarp::ProxyProtocolVersion::V2));
    assert!(settings.acme.is_some());
    Ok(())
}

#[test]
fn service_flag_star_is_the_passthrough_catch_all() -> Result<(), Box<dyn Error>> {
    let settings = resolve_service_flags(&["*=tcp://127.0.0.1:8443"], false)?;
    assert_eq!(settings.services.len(), 1);
    assert_eq!(settings.services[0].public_hostnames, None);
    assert_eq!(settings.services[0].tls_mode, EndpointTlsMode::Passthrough);

    for (item, expected) in [
        (
            "*=tcp://127.0.0.1:8096,visitor-tls=terminate",
            "visitor-tls = \"terminate\" needs named visitor-hostnames",
        ),
        (
            "*,app.example.test=tcp://127.0.0.1:8443",
            "visitor-hostnames: `*` must be the only visitor hostname",
        ),
        (
            "tcp://127.0.0.1:8443",
            "expected HOST[,HOST...]=TARGET; use `*=` for a Catch-all",
        ),
        (
            "tcp://127.0.0.1:8443,proxy-protocol=v2",
            "expected HOST[,HOST...]=TARGET; use `*=` for a Catch-all",
        ),
    ] {
        let error = resolve_service_flags(&[item], true).unwrap_err();
        assert!(
            error.contains(&format!("--service \"{item}\": {expected}")),
            "{item}: {error}"
        );
    }

    let settings = resolve_service_flags(
        &[
            "*=tcp://127.0.0.1:8443",
            "app.example.test=tcp://127.0.0.1:9443",
        ],
        false,
    )?;
    assert_eq!(settings.services.len(), 2);
    assert_eq!(settings.services[0].public_hostnames, None);

    let error = resolve_service_flags(
        &[
            "*=tcp://127.0.0.1:8443",
            "app.example.test=tcp://127.0.0.1:9443",
            "*=tcp://127.0.0.1:7443",
        ],
        false,
    )
    .unwrap_err();
    assert!(
        error.contains("--service \"*=tcp://127.0.0.1:7443\": `*` makes a second Catch-all Service; only one Service may use `*`"),
        "{error}"
    );
    assert!(!error.contains("\"*=tcp://127.0.0.1:8443\""), "{error}");
    Ok(())
}

#[test]
fn service_flag_visitor_tls_selects_the_tls_mode() -> Result<(), Box<dyn Error>> {
    let settings = resolve_service_flags(
        &[
            "app.example.test=tcp://127.0.0.1:8443",
            "api.example.test=tcp://127.0.0.1:9443,visitor-tls=passthrough",
            "web.example.test=tcp://127.0.0.1:8080,visitor-tls=terminate",
        ],
        true,
    )?;
    let modes = settings
        .services
        .iter()
        .map(|service| service.tls_mode.clone())
        .collect::<Vec<_>>();
    assert_eq!(
        modes,
        [
            EndpointTlsMode::Passthrough,
            EndpointTlsMode::Passthrough,
            EndpointTlsMode::Terminate,
        ]
    );

    let error = resolve_service_flags(
        &["app.example.test=tcp://127.0.0.1:8443,visitor-tls=off"],
        true,
    )
    .unwrap_err();
    assert!(
        error.contains("visitor-tls must be \"passthrough\" or \"terminate\""),
        "{error}"
    );
    Ok(())
}

#[test]
fn service_flag_continues_the_backend_list_with_each_target() -> Result<(), Box<dyn Error>> {
    let settings = resolve_service_flags(
        &[
            "app.example.test=tcp://127.0.0.1:8443,udp://127.0.0.1:8443,visitor-quic=passthrough",
            "*=udp://127.0.0.1:9443,visitor-quic=passthrough",
        ],
        false,
    )?;
    let targets: Vec<_> = settings
        .services
        .iter()
        .map(|service| {
            (
                service.tcp_backend.as_deref(),
                service.quic_backend.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        targets,
        [
            (Some("127.0.0.1:8443"), Some("127.0.0.1:8443")),
            (None, Some("127.0.0.1:9443")),
        ]
    );
    Ok(())
}

#[test]
fn service_flag_terminate_needs_certificate_files_or_acme() -> Result<(), Box<dyn Error>> {
    let error = resolve_service_flags(
        &["app.example.test=tcp://127.0.0.1:8096,visitor-tls=terminate"],
        false,
    )
    .unwrap_err();
    assert!(
        error.contains("--service \"app.example.test=tcp://127.0.0.1:8096,visitor-tls=terminate\": needs a certificate: set its cert-file and key-file, or enable ACME with [acme] or --acme to issue one"),
        "{error}"
    );

    let error = resolve_service_flags(
        &["*.example.test=tcp://127.0.0.1:8096,visitor-tls=terminate"],
        true,
    )
    .unwrap_err();
    assert!(
        error.contains("--service \"*.example.test=tcp://127.0.0.1:8096,visitor-tls=terminate\": a wildcard in visitor-hostnames needs its own cert-file and key-file; Endpoint ACME issues exact hostnames only"),
        "{error}"
    );
    Ok(())
}

#[test]
fn service_flag_certificate_paths_resolve_against_the_working_directory()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let cert = generate_simple_self_signed(vec!["app.example.test".to_owned()])?;
    let cert_file = tempdir.path().join("app.crt");
    let key_file = tempdir.path().join("app.key");
    fs::write(&cert_file, cert.cert.pem())?;
    fs::write(&key_file, cert.signing_key.serialize_pem())?;

    let item = format!(
        "app.example.test=tcp://127.0.0.1:8096,visitor-tls=terminate,cert-file={},key-file={}",
        cert_file.display(),
        key_file.display()
    );
    let settings = resolve_service_flags(&[&item], false)?;
    assert_eq!(
        settings.services[0].certificate,
        Some(runewarp::ServiceCertificateFiles {
            cert_file,
            key_file
        })
    );

    // A relative path is not resolved against a selected config's directory.
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;
    let config_path = tempdir.path().join("config.toml");
    fs::write(&config_path, "relays = [\"tunnel.example.test\"]\n")?;
    let error = resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(config_path),
        &EndpointRuntimeArgs::default().service(
            "app.example.test=tcp://127.0.0.1:8096,visitor-tls=terminate,cert-file=app.crt,key-file=app.key".to_owned(),
        ),
        &EndpointConfigResolutionDefaults { identity_key },
    )
    .expect_err("app.crt is not in the working directory");
    let error = error.to_string();
    assert!(
        error.contains("cert-file file not found: app.crt"),
        "{error}"
    );
    Ok(())
}

#[test]
fn service_flag_compact_grammar_errors_name_the_flag_and_value() {
    for (item, expected) in [
        ("app.example.test", "expected HOST[,HOST...]=TARGET"),
        ("=tcp://127.0.0.1:443", "empty hostname"),
        ("app.example.test=", "missing target after `=`"),
        (
            "app.example.test,,api.example.test=tcp://127.0.0.1:443",
            "empty piece",
        ),
        ("app.example.test=tcp://127.0.0.1:443,", "empty piece"),
        (
            "app.example.test=tcp://127.0.0.1:443,proxy-protocol=v2,extra",
            "stray `extra` after option `proxy-protocol`, which takes one value",
        ),
        (
            "app.example.test=tcp://127.0.0.1:443,tcp://127.0.0.1:444",
            "backend has more than one tcp:// target",
        ),
        (
            "app.example.test=udp://127.0.0.1:443",
            "needs visitor-quic = \"passthrough\"",
        ),
        (
            "app.example.test=tcp://127.0.0.1:443?proxy-protocol=v2",
            "`?` is not accepted; add options as ,key=value",
        ),
        (
            "app.example.test=tcp://127.0.0.1:443,proxy-protocol=v2&x=y",
            "`&` is not accepted",
        ),
        (
            "app.example.test=tcp://127.0.0.1:443,cert-file=a=b",
            "option values cannot contain `=`",
        ),
        (
            "app.example.test=tcp://127.0.0.1:443,colour=red",
            "unknown option `colour`; expected one of visitor-tls, visitor-quic, proxy-protocol, cert-file, key-file",
        ),
        (
            "app.example.test=tcp://127.0.0.1:443,proxy-protocol=v2,proxy-protocol=v2",
            "option `proxy-protocol` is given twice",
        ),
        (
            "app.example.test=tcp://127.0.0.1:443, proxy-protocol=v2",
            "whitespace",
        ),
        (
            "app.example.test=tcp://127.0.0.1:80,visitor-tls=terminate,cert-file={a}.crt,key-file=a.key",
            "`{` is not accepted",
        ),
        (
            "app.example.test=tcp://127.0.0.1:+443",
            "invalid port `+443`",
        ),
        (
            "app.example.test=http://127.0.0.1:8096",
            "use tcp://HOST:PORT",
        ),
        (
            "app.example.test=tcp://127.0.0.1:443,proxy-protocol=v1",
            "proxy-protocol must be \"v2\"",
        ),
        // An empty value is kept as given, so the key's own validation reports it.
        (
            "app.example.test=tcp://127.0.0.1:443,proxy-protocol=",
            "proxy-protocol must be \"v2\"",
        ),
        (
            "app.example.test=tcp://127.0.0.1:443,cert-file=app.crt",
            "cert-file and key-file must both be set or both omitted",
        ),
        (
            "bad..host.example.test=tcp://127.0.0.1:443",
            "quote wildcard hostnames in the shell, e.g. '*.example.com'",
        ),
    ] {
        let error = resolve_service_flags(&[item], true).unwrap_err();
        assert!(
            error.contains(&format!("--service \"{item}\": ")) && error.contains(expected),
            "{item}: {error}"
        );
    }
}

#[test]
fn service_flags_reject_duplicate_normalized_hostnames() {
    let error = resolve_service_flags(
        &[
            "App.Example.Test=tcp://127.0.0.1:443",
            "app.example.test.=tcp://127.0.0.1:444",
        ],
        false,
    )
    .unwrap_err();
    assert!(
        error.contains(
            "--service \"app.example.test.=tcp://127.0.0.1:444\": hostname app.example.test is already used by another Service"
        ),
        "{error}"
    );
}

#[test]
fn service_flags_and_acme_work_in_managed_mode() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("endpoint-identity/identity.key");
    write_identity_material(&identity_key)?;
    let runtime = |acme| {
        let runtime = EndpointRuntimeArgs::default()
            .service("app.example.test=tcp://127.0.0.1:8096,visitor-tls=terminate".to_owned())
            .flag("control", "control.example.test");
        if acme {
            runtime.flag("acme", "true")
        } else {
            runtime
        }
    };
    let defaults = EndpointConfigResolutionDefaults { identity_key };

    let settings =
        resolve_selected_endpoint_config(SelectedEndpointConfig::None, &runtime(true), &defaults)?;
    assert!(settings.control.is_some());
    assert!(settings.acme.is_some());
    assert_eq!(settings.services[0].tls_mode, EndpointTlsMode::Terminate);

    let error =
        resolve_selected_endpoint_config(SelectedEndpointConfig::None, &runtime(false), &defaults)
            .expect_err("tcp:// without certificate files needs --acme");
    assert!(error.to_string().contains("--acme"), "{error}");
    Ok(())
}
