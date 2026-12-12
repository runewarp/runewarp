//! Every scalar and list key from flags and the environment, through the preparation entry
//! points. The environment is injected, so these tests never touch the process environment.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use runewarp::{
    ConfigEnvironment, ConfigRole, EndpointConfigResolutionDefaults, EndpointConfigResolutionError,
    EndpointRuntimeArgs, LogFormat, LogLevel, RelayRuntimeArgs, SelectedEndpointConfig,
    SelectedRelayConfig, VisitorProtocols, generate_self_signed_relay_certificate,
    is_managed_selected_endpoint_config, resolve_endpoint_identity_key_path,
    resolve_relay_cert_file, resolve_relay_cert_hostname, resolve_relay_config_from_cli,
    resolve_relay_key_file, resolve_selected_endpoint_config, resolve_selected_relay_config,
};
use tempfile::tempdir;

const RWID: &str = "rw1qqgjyv6y24n80zye42aueh0wluqpzg3ng32kvaugnx4thnxaamlsct38md";
const RWID_B: &str = "rw1hwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwas85eqv0";
const RWID_C: &str = "rw1enxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxqjshrs3";

fn write_identity_key(path: &Path) -> Result<(), Box<dyn Error>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, runewarp::IdentityKey::generate()?.to_pem())?;
    Ok(())
}

/// A Static Endpoint config with an existing identity key, written into `directory`.
fn endpoint_config(directory: &Path, extra: &str) -> Result<PathBuf, Box<dyn Error>> {
    write_identity_key(&directory.join("identity.key"))?;
    let path = directory.join("config.toml");
    fs::write(
        &path,
        format!(
            "identity-key = \"identity.key\"\nrelays = [\"file.example.test\"]\nlog-level = \"warn\"\n{extra}\n[[service]]\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://127.0.0.1:8443\"\n"
        ),
    )?;
    Ok(path)
}

fn resolve_endpoint(
    path: &Path,
    runtime: EndpointRuntimeArgs,
) -> Result<runewarp::EndpointConfig, EndpointConfigResolutionError> {
    resolve_selected_endpoint_config(
        SelectedEndpointConfig::Explicit(path.to_path_buf()),
        &runtime,
        &EndpointConfigResolutionDefaults {
            identity_key: path.with_file_name("unused-default.key"),
        },
    )
}

fn messages(error: &EndpointConfigResolutionError) -> Vec<String> {
    error
        .validation_messages()
        .map(<[String]>::to_vec)
        .unwrap_or_else(|| vec![error.to_string()])
}

/// A Static Relay config with self-signed material, written into `directory`.
fn relay_config(directory: &Path, extra: &str) -> Result<PathBuf, Box<dyn Error>> {
    let hostname = runewarp::RelayHostname::try_from("relay.example.test")
        .map_err(|error| format!("{error:?}"))?;
    generate_self_signed_relay_certificate(
        &directory.join("relay.crt"),
        &directory.join("relay.key"),
        &hostname,
    )?;
    let path = directory.join("relay.toml");
    fs::write(
        &path,
        format!(
            "hostname = \"relay.example.test\"\ncert-file = \"relay.crt\"\nkey-file = \"relay.key\"\nlog-level = \"warn\"\n{extra}\n[[tunnel]]\nvisitor-hostnames = [\"app.example.test\"]\nallow-hosts = [\"{RWID}\"]\n"
        ),
    )?;
    Ok(path)
}

#[test]
fn endpoint_scalar_precedence_is_flag_then_environment_then_file() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = endpoint_config(tempdir.path(), "log-format = \"text\"")?;

    let file = resolve_endpoint(&path, EndpointRuntimeArgs::default())?;
    assert_eq!(file.log_level, LogLevel::Warn);
    assert!(file.overrides.environment_keys.is_empty());

    let environment = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default()
            .env("RUNEWARP_LOG_LEVEL", "debug")
            .env("RUNEWARP_LOG_FORMAT", "json")
            .env("RUNEWARP_GRACEFUL_SHUTDOWN_DURATION", "5s"),
    )?;
    assert_eq!(environment.log_level, LogLevel::Debug);
    assert_eq!(environment.log_format, LogFormat::Json);
    assert_eq!(
        environment.graceful_shutdown_duration,
        std::time::Duration::from_secs(5)
    );
    let shadowed = environment
        .overrides
        .environment_keys
        .iter()
        .filter(|key| key.shadows_file)
        .map(|key| key.key)
        .collect::<Vec<_>>();
    assert_eq!(shadowed, vec!["log-level", "log-format"]);

    let flag = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default()
            .env("RUNEWARP_LOG_LEVEL", "debug")
            .flag("log-level", "error"),
    )?;
    assert_eq!(flag.log_level, LogLevel::Error);
    assert!(flag.overrides.environment_keys.is_empty());
    Ok(())
}

#[test]
fn endpoint_lists_from_flags_or_environment_replace_the_file_list() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = endpoint_config(tempdir.path(), "metrics-listeners = [\"127.0.0.1:9100\"]")?;

    let config = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default()
            .env("RUNEWARP_RELAYS", "env-a.example.test,env-b.example.test")
            .flag("metrics-listeners", "127.0.0.1:9200,127.0.0.1:9201"),
    )?;

    let relays = config
        .relay_addresses
        .iter()
        .map(|address| address.hostname().as_str().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(relays, vec!["env-a.example.test", "env-b.example.test"]);
    assert_eq!(config.metrics_bind_addresses.len(), 2);
    let replaced = config
        .overrides
        .replaced_file_lists
        .iter()
        .map(|list| (list.key, list.source.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        replaced,
        vec![
            ("relays", "RUNEWARP_RELAYS"),
            ("metrics-listeners", "--metrics-listeners")
        ]
    );
    Ok(())
}

#[test]
fn endpoint_table_keys_imply_acme_and_the_switch_removes_it() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = endpoint_config(tempdir.path(), "")?;
    let state_dir = tempdir.path().join("acme-state");
    fs::create_dir(&state_dir)?;

    let config = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default()
            .env("RUNEWARP_ACME_EMAIL", "ops@example.test")
            .flag("acme.state-dir", state_dir.display().to_string()),
    )?;
    let acme = config.acme.expect("acme.* keys make [acme] present");
    assert_eq!(acme.email.as_deref(), Some("ops@example.test"));
    assert_eq!(acme.state_directory, state_dir);

    let file_acme_directory = tempdir.path().join("file-acme");
    fs::create_dir(&file_acme_directory)?;
    let with_file_acme = endpoint_config(&file_acme_directory, "[acme]\n")?;
    let removed = resolve_endpoint(
        &with_file_acme,
        EndpointRuntimeArgs::default().flag("acme", "false"),
    )?;
    assert!(removed.acme.is_none());
    let removed = resolve_endpoint(
        &with_file_acme,
        EndpointRuntimeArgs::default().env("RUNEWARP_ACME", "false"),
    )?;
    assert!(removed.acme.is_none());

    let enabled = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default().env("RUNEWARP_ACME", "true"),
    )?;
    assert!(enabled.acme.is_some());

    let error = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default().env("RUNEWARP_ACME", "on"),
    )
    .expect_err("switch values are true or false");
    assert!(
        messages(&error).contains(&"RUNEWARP_ACME=\"on\": expected true or false".to_owned()),
        "{error}"
    );

    // A higher source's acme key makes [acme] present again over RUNEWARP_ACME=false.
    let reenabled = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default()
            .env("RUNEWARP_ACME", "false")
            .flag("acme.email", "ops@example.test"),
    )?;
    let acme = reenabled.acme.expect("--acme-email enables acme");
    assert_eq!(acme.email.as_deref(), Some("ops@example.test"));
    assert!(reenabled.overrides.environment_keys.is_empty());
    Ok(())
}

#[test]
fn relays_and_control_exclusion_is_checked_after_merging() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = endpoint_config(tempdir.path(), "")?;

    let error = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default().env("RUNEWARP_CONTROL", "control.example.test"),
    )
    .expect_err("file relays plus env control");
    assert!(
        messages(&error).contains(
            &"relays and control are mutually exclusive (from RUNEWARP_CONTROL=\"control.example.test\")"
                .to_owned()
        ),
        "{error}"
    );

    let managed = tempdir.path().join("managed.toml");
    fs::write(
        &managed,
        "identity-key = \"identity.key\"\ncontrol = \"control.example.test\"\n\n[[service]]\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://127.0.0.1:8443\"\n",
    )?;
    let error = resolve_endpoint(
        &managed,
        EndpointRuntimeArgs::default().flag("relays", "relay.example.test"),
    )
    .expect_err("flag relays plus file control");
    assert!(
        messages(&error).contains(
            &"relays and control are mutually exclusive (from --relays \"relay.example.test\")"
                .to_owned()
        ),
        "{error}"
    );
    Ok(())
}

#[test]
fn errors_name_the_flag_or_variable_and_its_value() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = endpoint_config(tempdir.path(), "")?;

    let error = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default()
            .env("RUNEWARP_MAX_VISITOR_STREAMS", "10")
            .flag("trace-sample-ratio", "lots")
            .flag("metrics-listeners", "localhost:9100"),
    )
    .expect_err("invalid values");
    let messages = messages(&error);
    assert!(
        messages.contains(&"--trace-sample-ratio \"lots\": expected a number".to_owned()),
        "{messages:?}"
    );
    assert!(
        messages.iter().any(
            |message| message.starts_with("max-visitor-streams must be between")
                && message.ends_with("(from RUNEWARP_MAX_VISITOR_STREAMS=\"10\")")
        ),
        "{messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|message| message.starts_with("metrics-listeners")
                && message.ends_with("(from --metrics-listeners \"localhost:9100\")")),
        "{messages:?}"
    );
    Ok(())
}

#[test]
fn empty_variables_are_unset_and_unknown_ones_are_reported_with_a_hint()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = endpoint_config(tempdir.path(), "")?;

    let config = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default()
            .env("RUNEWARP_LOG_LEVEL", "")
            .env("RUNEWARP_RELAYS", "")
            .env("RUNEWARP_LOG_LEVLE", "debug")
            .env("RUNEWARP_BENCH_ROLE", "relay")
            .env("RUNEWARP_RELAY_HOSTNAM", "relay.example.test"),
    )?;

    assert_eq!(config.log_level, LogLevel::Warn);
    assert_eq!(
        config.relay_addresses[0].hostname().as_str(),
        "file.example.test"
    );
    assert!(config.overrides.environment_keys.is_empty());
    let unknown = config
        .overrides
        .unknown_environment
        .iter()
        .map(|variable| (variable.name.as_str(), variable.suggestion.as_deref()))
        .collect::<Vec<_>>();
    assert_eq!(
        unknown,
        vec![("RUNEWARP_LOG_LEVLE", Some("RUNEWARP_LOG_LEVEL"))]
    );
    Ok(())
}

#[test]
fn roles_read_only_their_own_namespace() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let endpoint_path = endpoint_config(tempdir.path(), "")?;
    let relay_path = relay_config(tempdir.path(), "")?;
    let environment = ConfigEnvironment::from_pairs([
        ("RUNEWARP_LOG_LEVEL", "debug"),
        ("RUNEWARP_RELAY_LOG_LEVEL", "error"),
        ("RUNEWARP_RELAY_HOSTNAME", "env-relay.example.test"),
    ]);

    let endpoint = resolve_endpoint(
        &endpoint_path,
        EndpointRuntimeArgs {
            environment: environment.clone(),
            ..EndpointRuntimeArgs::default()
        },
    )?;
    assert_eq!(endpoint.log_level, LogLevel::Debug);
    assert!(endpoint.overrides.unknown_environment.is_empty());

    let relay = resolve_relay_config_from_cli(
        Some(relay_path),
        RelayRuntimeArgs {
            environment,
            ..RelayRuntimeArgs::default()
        }
        .flag("hostname", "relay.example.test"),
    )?;
    assert_eq!(relay.log_level, LogLevel::Error);
    assert!(relay.overrides.unknown_environment.is_empty());
    Ok(())
}

#[test]
fn relay_keys_layer_flags_over_environment_over_relay_toml() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = relay_config(tempdir.path(), "visitor-listeners = [\"127.0.0.1:8443\"]")?;

    let relay = resolve_relay_config_from_cli(
        Some(path.clone()),
        RelayRuntimeArgs::default()
            .env(
                "RUNEWARP_RELAY_VISITOR_LISTENERS",
                "127.0.0.1:9443,127.0.0.1:9444",
            )
            .env("RUNEWARP_RELAY_HTTP_REDIRECT_LISTENERS", "127.0.0.1:8080")
            .flag("http-redirect-https-port", "8443")
            .env("RUNEWARP_RELAY_HTTP_REDIRECT_HTTPS_PORT", "9443"),
    )?;
    assert_eq!(relay.visitor_bind_addresses.len(), 2);
    assert_eq!(relay.http_redirect_https_port, 8443);
    assert_eq!(relay.overrides.replaced_keys(), vec!["visitor-listeners"]);

    let error = resolve_relay_config_from_cli(
        Some(path),
        RelayRuntimeArgs::default().env("RUNEWARP_RELAY_HOSTNAME", "bad host"),
    )
    .expect_err("invalid hostname from the environment");
    let message = error.to_string();
    assert!(
        message.contains("(from RUNEWARP_RELAY_HOSTNAME=\"bad host\")"),
        "{message}"
    );
    Ok(())
}

#[test]
fn relay_acme_switch_conflicts_with_manual_files_and_no_acme_wins() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = relay_config(tempdir.path(), "")?;

    let error = resolve_relay_config_from_cli(
        Some(path.clone()),
        RelayRuntimeArgs::default().env("RUNEWARP_RELAY_ACME", "true"),
    )
    .expect_err("[acme] stays exclusive with cert-file/key-file");
    assert!(
        error
            .to_string()
            .contains("[acme] and cert-file/key-file are mutually exclusive (from RUNEWARP_RELAY_ACME=\"true\")"),
        "{error}"
    );

    let relay = resolve_relay_config_from_cli(
        Some(path),
        RelayRuntimeArgs::default()
            .env("RUNEWARP_RELAY_ACME", "true")
            .flag("acme", "false"),
    )?;
    assert!(matches!(
        relay.certificate,
        runewarp::RelayCertificateConfig::Manual { .. }
    ));
    Ok(())
}

#[test]
fn endpoint_identity_key_is_created_only_at_the_default_path() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = tempdir.path().join("config.toml");
    fs::write(
        &path,
        "relays = [\"relay.example.test\"]\n\n[[service]]\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://127.0.0.1:8443\"\n",
    )?;
    let default_key = tempdir.path().join("xdg-data/runewarp/identity.key");
    let defaults = EndpointConfigResolutionDefaults {
        identity_key: default_key.clone(),
    };
    let resolve = |runtime: EndpointRuntimeArgs| {
        resolve_selected_endpoint_config(
            SelectedEndpointConfig::Explicit(path.clone()),
            &runtime,
            &defaults,
        )
    };

    // An explicit path from a flag or the environment that does not exist stays an error.
    for runtime in [
        EndpointRuntimeArgs::default().flag("identity-key", "typo.key"),
        EndpointRuntimeArgs::default().env("RUNEWARP_IDENTITY_KEY", "typo.key"),
    ] {
        let error = resolve(runtime).expect_err("explicit missing identity key");
        assert!(
            messages(&error)
                .iter()
                .any(|message| message.starts_with("identity-key file not found")),
            "{error}"
        );
    }
    assert!(!default_key.exists());

    // Other validation errors leave the default path untouched.
    resolve(EndpointRuntimeArgs::default().flag("log-level", "loud"))
        .expect_err("invalid log level");
    assert!(!default_key.exists());

    let config = resolve(EndpointRuntimeArgs::default())?;
    let created = config
        .overrides
        .created_identity_key
        .expect("created at the default path");
    assert_eq!(created.path, default_key);
    let identity = runewarp::IdentityKey::read(&default_key)?.endpoint_identity();
    assert_eq!(created.identity, identity.to_string());

    let again = resolve(EndpointRuntimeArgs::default())?;
    assert!(again.overrides.created_identity_key.is_none());
    Ok(())
}

#[test]
fn identity_commands_resolve_the_key_and_managed_guard_through_flag_environment_file()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = tempdir.path().join("config.toml");
    fs::write(&path, "identity-key = \"file.key\"\n")?;
    let none = ConfigEnvironment::default();
    let environment = ConfigEnvironment::from_pairs([("RUNEWARP_IDENTITY_KEY", "env.key")]);

    assert_eq!(
        resolve_endpoint_identity_key_path(Some(path.clone()), None, &none)?,
        tempdir.path().join("file.key")
    );
    assert_eq!(
        resolve_endpoint_identity_key_path(Some(path.clone()), None, &environment)?,
        std::path::absolute("env.key")?
    );
    assert_eq!(
        resolve_endpoint_identity_key_path(
            Some(path.clone()),
            Some(PathBuf::from("flag.key")),
            &environment
        )?,
        PathBuf::from("flag.key")
    );
    // RUNEWARP_CONFIG mirrors --config.
    let config_environment =
        ConfigEnvironment::from_pairs([("RUNEWARP_CONFIG", path.display().to_string())]);
    assert_eq!(
        resolve_endpoint_identity_key_path(None, None, &config_environment)?,
        tempdir.path().join("file.key")
    );

    assert!(!is_managed_selected_endpoint_config(
        Some(path.clone()),
        &none
    )?);
    assert!(is_managed_selected_endpoint_config(
        Some(path),
        &ConfigEnvironment::from_pairs([("RUNEWARP_CONTROL", "control.example.test")])
    )?);
    Ok(())
}

#[test]
fn relay_cert_resolves_hostname_and_paths_through_flag_environment_file()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = tempdir.path().join("relay.toml");
    fs::write(
        &path,
        "hostname = \"file.example.test\"\ncert-file = \"file.crt\"\nkey-file = \"file.key\"\n",
    )?;
    let none = ConfigEnvironment::default();
    let environment = ConfigEnvironment::from_pairs([
        ("RUNEWARP_RELAY_HOSTNAME", "env.example.test"),
        ("RUNEWARP_RELAY_CERT_FILE", "env.crt"),
        ("RUNEWARP_RELAY_KEY_FILE", "env.key"),
        // The Endpoint namespace is ignored by `relay cert`.
        ("RUNEWARP_HOSTNAME", "endpoint.example.test"),
    ]);

    assert_eq!(
        resolve_relay_cert_hostname(Some(path.clone()), None, &none)?.as_str(),
        "file.example.test"
    );
    assert_eq!(
        resolve_relay_cert_hostname(Some(path.clone()), None, &environment)?.as_str(),
        "env.example.test"
    );
    assert_eq!(
        resolve_relay_cert_hostname(
            Some(path.clone()),
            Some("flag.example.test".to_owned()),
            &environment
        )?
        .as_str(),
        "flag.example.test"
    );
    assert_eq!(
        resolve_relay_cert_file(Some(path.clone()), None, &none)?,
        tempdir.path().join("file.crt")
    );
    assert_eq!(
        resolve_relay_cert_file(Some(path.clone()), None, &environment)?,
        std::path::absolute("env.crt")?
    );
    assert_eq!(
        resolve_relay_key_file(Some(path.clone()), None, &environment)?,
        std::path::absolute("env.key")?
    );
    assert_eq!(
        resolve_relay_key_file(Some(path), Some(PathBuf::from("flag.key")), &environment)?,
        PathBuf::from("flag.key")
    );

    let error = resolve_relay_cert_hostname(
        None,
        None,
        &ConfigEnvironment::from_pairs([("RUNEWARP_RELAY_HOSTNAME", "bad host")]),
    )
    .expect_err("invalid env hostname");
    assert!(
        error
            .to_string()
            .ends_with("(from RUNEWARP_RELAY_HOSTNAME=\"bad host\")"),
        "{error}"
    );
    Ok(())
}

fn replaced(overrides: &runewarp::ConfigOverrideReport) -> Vec<(&'static str, String)> {
    overrides
        .replaced_file_lists
        .iter()
        .map(|list| (list.key, list.source.clone()))
        .collect()
}

fn environment_keys(
    overrides: &runewarp::ConfigOverrideReport,
) -> Vec<(&'static str, String, bool)> {
    overrides
        .environment_keys
        .iter()
        .map(|key| (key.key, key.variable.clone(), key.shadows_file))
        .collect()
}

fn tunnel_hostnames(relay: &runewarp::RelayConfig) -> Vec<Vec<String>> {
    relay
        .tunnels
        .iter()
        .map(|tunnel| {
            tunnel
                .public_hostnames
                .iter()
                .map(ToString::to_string)
                .collect()
        })
        .collect()
}

fn service_hostnames(endpoint: &runewarp::EndpointConfig) -> Vec<Vec<String>> {
    endpoint
        .services
        .iter()
        .map(|service| {
            service
                .public_hostnames
                .iter()
                .flatten()
                .map(ToString::to_string)
                .collect()
        })
        .collect()
}

#[test]
fn relay_tunnels_from_environment_replace_the_file_and_flags_beat_the_environment()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = relay_config(tempdir.path(), "")?;
    let environment = format!(
        "\n  env.example.test={RWID_B}\n  www.example.test,api.example.test={RWID_C},http-redirect=false\n"
    );

    let relay = resolve_relay_config_from_cli(
        Some(path.clone()),
        RelayRuntimeArgs::default()
            .env("RUNEWARP_RELAY_TUNNELS", environment.clone())
            .env("RUNEWARP_RELAY_HTTP_REDIRECT_LISTENERS", "127.0.0.1:8080"),
    )?;
    assert_eq!(
        tunnel_hostnames(&relay),
        vec![
            vec!["env.example.test".to_owned()],
            vec!["www.example.test".to_owned(), "api.example.test".to_owned()],
        ]
    );
    assert!(relay.tunnels[0].http_redirect);
    assert!(!relay.tunnels[1].http_redirect);
    assert_eq!(
        replaced(&relay.overrides),
        vec![("tunnel", "RUNEWARP_RELAY_TUNNELS".to_owned())]
    );
    assert!(environment_keys(&relay.overrides).contains(&(
        "tunnel",
        "RUNEWARP_RELAY_TUNNELS".to_owned(),
        true
    )));

    let relay = resolve_relay_config_from_cli(
        Some(path),
        RelayRuntimeArgs::default()
            .env("RUNEWARP_RELAY_TUNNELS", environment)
            .tunnel(format!("flag.example.test={RWID_B},{RWID_C}")),
    )?;
    assert_eq!(
        tunnel_hostnames(&relay),
        vec![vec!["flag.example.test".to_owned()]]
    );
    assert_eq!(relay.tunnels[0].authorized_endpoint_identities.len(), 2);
    assert_eq!(
        replaced(&relay.overrides),
        vec![("tunnel", "--tunnel".to_owned())]
    );
    assert!(
        environment_keys(&relay.overrides)
            .iter()
            .all(|(key, _, _)| *key != "tunnel")
    );
    Ok(())
}

#[test]
fn empty_table_array_variables_are_unset() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let relay = resolve_relay_config_from_cli(
        Some(relay_config(tempdir.path(), "")?),
        RelayRuntimeArgs::default().env("RUNEWARP_RELAY_TUNNELS", ""),
    )?;
    assert_eq!(
        tunnel_hostnames(&relay),
        vec![vec!["app.example.test".to_owned()]]
    );
    assert!(relay.overrides.replaced_file_lists.is_empty());

    let endpoint = resolve_endpoint(
        &endpoint_config(tempdir.path(), "")?,
        EndpointRuntimeArgs::default().env("RUNEWARP_SERVICES", ""),
    )?;
    assert_eq!(endpoint.services.len(), 1);
    assert!(endpoint.overrides.replaced_file_lists.is_empty());
    Ok(())
}

#[test]
fn a_static_relay_starts_from_flags_alone_without_relay_toml() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let hostname = runewarp::RelayHostname::try_from("relay.example.test")
        .map_err(|error| format!("{error:?}"))?;
    let cert_file = tempdir.path().join("relay.crt");
    let key_file = tempdir.path().join("relay.key");
    generate_self_signed_relay_certificate(&cert_file, &key_file, &hostname)?;
    let runtime = RelayRuntimeArgs::default()
        .flag("hostname", "relay.example.test")
        .flag("cert-file", cert_file.to_string_lossy())
        .env("RUNEWARP_RELAY_KEY_FILE", key_file.to_string_lossy());

    let relay = resolve_selected_relay_config(
        SelectedRelayConfig::None,
        runtime.clone().tunnel(format!("*.example.test={RWID}")),
    )?;
    assert_eq!(relay.hostname.as_str(), "relay.example.test");
    assert_eq!(
        tunnel_hostnames(&relay),
        vec![vec!["*.example.test".to_owned()]]
    );

    let error = resolve_selected_relay_config(SelectedRelayConfig::None, runtime)
        .expect_err("a Static Relay needs Tunnels");
    assert_eq!(
        error.to_string(),
        "invalid relay config:\n- --tunnel or RUNEWARP_RELAY_TUNNELS is required when no relay config is selected"
    );
    Ok(())
}

#[test]
fn tunnel_errors_name_the_flag_or_variable_and_the_item() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = relay_config(tempdir.path(), "")?;
    for (item, expected) in [
        (
            "app.example.test",
            "expected HOST[,HOST...]=IDENTITY[,IDENTITY...]",
        ),
        ("=rw1x", "empty hostname before `=`"),
        ("app.example.test=", "missing identity after `=`"),
        (
            "app.example.test=rw1bad",
            "allow-hosts contains invalid identity `rw1bad`",
        ),
        (
            &format!("app.example.test={RWID},http-redirect=maybe"),
            "option `http-redirect` expects true or false",
        ),
        (
            &format!("app.example.test={RWID},http-redirect=true"),
            "http-redirect requires http-redirect-listeners",
        ),
        (
            &format!("app.example.test={RWID},colour=red"),
            "unknown option `colour`; expected one of http-redirect",
        ),
        (
            &format!("bad..host.example.test={RWID}"),
            "quote wildcard hostnames in the shell",
        ),
        (
            "app.example.test=*",
            "allow-hosts must not contain `*`: hosting identities must be explicit",
        ),
        (
            &format!("*={RWID}"),
            "visitor-hostnames must not contain `*`: `*` grants nothing on the Relay",
        ),
    ] {
        let error = resolve_relay_config_from_cli(
            Some(path.clone()),
            RelayRuntimeArgs::default().tunnel(item),
        )
        .expect_err(item)
        .to_string();
        assert!(
            error.contains(&format!("--tunnel \"{item}\": ")) && error.contains(expected),
            "{item}: {error}"
        );
    }

    let error = resolve_relay_config_from_cli(
        Some(path),
        RelayRuntimeArgs::default().env(
            "RUNEWARP_RELAY_TUNNELS",
            format!("a.example.test={RWID} b.example.test={RWID}"),
        ),
    )
    .expect_err("duplicate identity")
    .to_string();
    assert!(
        error.contains(&format!(
            "RUNEWARP_RELAY_TUNNELS item \"b.example.test={RWID}\": identity {RWID} is already authorized by another Tunnel"
        )),
        "{error}"
    );
    Ok(())
}

#[test]
fn endpoint_services_from_environment_take_target_lists_and_visitor_quic()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = endpoint_config(tempdir.path(), "")?;
    let endpoint = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default().env(
            "RUNEWARP_SERVICES",
            "app.example.test=tcp://127.0.0.1:8443,udp://127.0.0.1:8443,visitor-quic=passthrough\n*=udp://[::1]:443,visitor-quic=passthrough",
        ),
    )?;
    assert_eq!(
        endpoint
            .services
            .iter()
            .map(|service| (
                service.tcp_backend.as_deref(),
                service.quic_backend.as_deref()
            ))
            .collect::<Vec<_>>(),
        [
            (Some("127.0.0.1:8443"), Some("127.0.0.1:8443")),
            (None, Some("[::1]:443")),
        ]
    );

    let item =
        "app.example.test=udp://127.0.0.1:443,visitor-tls=passthrough,visitor-quic=passthrough";
    let error = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default().env("RUNEWARP_SERVICES", item),
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains(&format!(
            "RUNEWARP_SERVICES item \"{item}\": visitor-tls needs a tcp:// target in backend"
        )),
        "{error}"
    );
    Ok(())
}

#[test]
fn endpoint_services_from_environment_parse_multi_line_values_and_flags_win()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = endpoint_config(tempdir.path(), "")?;
    let environment = "app.example.test=tcp://127.0.0.1:8443\n\n  api.example.test,www.example.test=tcp://127.0.0.1:9443,proxy-protocol=v2 ";

    let endpoint = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default().env("RUNEWARP_SERVICES", environment),
    )?;
    assert_eq!(
        service_hostnames(&endpoint),
        vec![
            vec!["app.example.test".to_owned()],
            vec!["api.example.test".to_owned(), "www.example.test".to_owned()],
        ]
    );
    assert_eq!(
        replaced(&endpoint.overrides),
        vec![("service", "RUNEWARP_SERVICES".to_owned())]
    );
    assert!(environment_keys(&endpoint.overrides).contains(&(
        "service",
        "RUNEWARP_SERVICES".to_owned(),
        true
    )));

    let endpoint = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default()
            .env("RUNEWARP_SERVICES", environment)
            .service("flag.example.test=tcp://127.0.0.1:7443"),
    )?;
    assert_eq!(
        service_hostnames(&endpoint),
        vec![vec!["flag.example.test".to_owned()]]
    );
    assert_eq!(
        replaced(&endpoint.overrides),
        vec![("service", "--service".to_owned())]
    );

    let error = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default()
            .env("RUNEWARP_SERVICES", "app.example.test=http://127.0.0.1:80"),
    )
    .expect_err("http:// is rejected");
    assert!(
        messages(&error).iter().any(|message| message
            .starts_with("RUNEWARP_SERVICES item \"app.example.test=http://127.0.0.1:80\": ")
            && message.contains("use tcp://HOST:PORT")),
        "{error}"
    );
    Ok(())
}

#[test]
fn an_endpoint_starts_from_the_environment_alone() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("identity.key");
    write_identity_key(&identity_key)?;
    let endpoint = resolve_selected_endpoint_config(
        SelectedEndpointConfig::None,
        &EndpointRuntimeArgs::default()
            .env("RUNEWARP_RELAYS", "relay.example.test")
            .env("RUNEWARP_SERVICES", "*=tcp://127.0.0.1:8443"),
        &EndpointConfigResolutionDefaults { identity_key },
    )?;
    assert_eq!(endpoint.services.len(), 1);
    assert!(endpoint.overrides.replaced_file_lists.is_empty());
    assert!(environment_keys(&endpoint.overrides).contains(&(
        "service",
        "RUNEWARP_SERVICES".to_owned(),
        false
    )));
    Ok(())
}

#[test]
fn environment_services_allow_one_catch_all_beside_named_services() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = endpoint_config(tempdir.path(), "")?;

    let endpoint = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default().env(
            "RUNEWARP_SERVICES",
            "*=tcp://127.0.0.1:8443\napp.example.test=tcp://127.0.0.1:9443",
        ),
    )?;
    assert_eq!(endpoint.services.len(), 2);
    assert_eq!(endpoint.services[0].public_hostnames, None);

    let error = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default().env(
            "RUNEWARP_SERVICES",
            "*=tcp://127.0.0.1:8443\n*=tcp://127.0.0.1:7443",
        ),
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("RUNEWARP_SERVICES item \"*=tcp://127.0.0.1:7443\": `*` makes a second Catch-all Service; only one Service may use `*`"),
        "{error}"
    );
    Ok(())
}

#[test]
fn table_array_variables_are_known_to_their_role_only() -> Result<(), Box<dyn Error>> {
    let environment = ConfigEnvironment::from_pairs([
        ("RUNEWARP_SERVICES", "*=tcp://127.0.0.1:8443"),
        ("RUNEWARP_RELAY_TUNNELS", "a=b"),
        ("RUNEWARP_TUNNELS", "a=b"),
    ]);
    let endpoint_unknown = environment
        .unknown_variables(ConfigRole::Endpoint)
        .into_iter()
        .map(|variable| variable.name)
        .collect::<Vec<_>>();
    assert_eq!(endpoint_unknown, vec!["RUNEWARP_TUNNELS"]);
    assert!(environment.unknown_variables(ConfigRole::Relay).is_empty());
    Ok(())
}

#[test]
fn managed_relay_tunnel_errors_name_the_flag_or_variable() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let identity_key = tempdir.path().join("relay-identity.key");
    write_identity_key(&identity_key)?;
    let runtime = RelayRuntimeArgs::default()
        .flag("hostname", "relay.example.test")
        .flag("control", "control.example.test")
        .flag("identity-key", identity_key.to_string_lossy());

    let error = resolve_selected_relay_config(
        SelectedRelayConfig::None,
        runtime.clone().tunnel(format!("app.example.test={RWID}")),
    )
    .expect_err("Managed mode forbids Tunnels")
    .to_string();
    assert!(
        error.contains(&format!(
            "--tunnel \"app.example.test={RWID}\": Tunnels may not be configured in managed mode"
        )),
        "{error}"
    );
    assert!(!error.contains("[[tunnel]]"), "{error}");

    let error = resolve_selected_relay_config(
        SelectedRelayConfig::None,
        runtime.env("RUNEWARP_RELAY_TUNNELS", format!("app.example.test={RWID}")),
    )
    .expect_err("Managed mode forbids Tunnels")
    .to_string();
    assert!(
        error.contains(&format!(
            "RUNEWARP_RELAY_TUNNELS item \"app.example.test={RWID}\": Tunnels may not be configured in managed mode"
        )),
        "{error}"
    );
    Ok(())
}

const NOT_FULLY_QUALIFIED: &str = "Public hostnames must be fully qualified (at least two labels)";

#[test]
fn single_label_public_hostnames_are_rejected_from_every_source() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = endpoint_config(tempdir.path(), "")?;
    let toml = tempdir.path().join("single-label.toml");
    fs::write(
        &toml,
        "identity-key = \"identity.key\"\nrelays = [\"relay.example.test\"]\n\n[[service]]\nvisitor-hostnames = [\"app\"]\nbackend = \"tcp://127.0.0.1:8443\"\n",
    )?;
    let error =
        resolve_endpoint(&toml, EndpointRuntimeArgs::default()).expect_err("[[service]] hostnames");
    assert!(
        messages(&error).contains(&format!(
            "service[].visitor-hostnames contains invalid hostname `app`: {NOT_FULLY_QUALIFIED}"
        )),
        "{error}"
    );

    for (runtime, label) in [
        (
            EndpointRuntimeArgs::default().service("app=tcp://127.0.0.1:8443"),
            "--service \"app=tcp://127.0.0.1:8443\"",
        ),
        (
            EndpointRuntimeArgs::default().env("RUNEWARP_SERVICES", "app=tcp://127.0.0.1:8443"),
            "RUNEWARP_SERVICES item \"app=tcp://127.0.0.1:8443\"",
        ),
    ] {
        let error = resolve_endpoint(&path, runtime).expect_err(label);
        assert!(
            messages(&error)
                .iter()
                .any(|message| message.starts_with(&format!(
                    "{label}: visitor-hostnames contains invalid hostname `app`: {NOT_FULLY_QUALIFIED}"
                ))),
            "{error}"
        );
    }

    let relay_path = relay_config(tempdir.path(), "")?;
    let relay_toml = tempdir.path().join("single-label-relay.toml");
    fs::write(
        &relay_toml,
        fs::read_to_string(&relay_path)?.replace("\"app.example.test\"", "\"app\""),
    )?;
    let error = resolve_relay_config_from_cli(Some(relay_toml), RelayRuntimeArgs::default())
        .expect_err("[[tunnel]] hostnames")
        .to_string();
    assert!(
        error.contains(&format!(
            "tunnel[].visitor-hostnames contains invalid hostname `app`: {NOT_FULLY_QUALIFIED}"
        )),
        "{error}"
    );

    let item = format!("app={RWID}");
    for (runtime, label) in [
        (
            RelayRuntimeArgs::default().tunnel(&item),
            format!("--tunnel \"{item}\""),
        ),
        (
            RelayRuntimeArgs::default().env("RUNEWARP_RELAY_TUNNELS", &item),
            format!("RUNEWARP_RELAY_TUNNELS item \"{item}\""),
        ),
    ] {
        let error = resolve_relay_config_from_cli(Some(relay_path.clone()), runtime)
            .expect_err(&label)
            .to_string();
        assert!(
            error.contains(&format!(
                "{label}: visitor-hostnames contains invalid hostname `app`: {NOT_FULLY_QUALIFIED}"
            )),
            "{error}"
        );
    }
    Ok(())
}

#[test]
fn relay_addresses_still_accept_single_label_hostnames() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = endpoint_config(tempdir.path(), "")?;
    let endpoint = resolve_endpoint(
        &path,
        EndpointRuntimeArgs::default().flag("relays", "localhost"),
    )?;
    assert_eq!(endpoint.services.len(), 1);

    let managed = tempdir.path().join("managed.toml");
    fs::write(
        &managed,
        "identity-key = \"identity.key\"\ncontrol = \"localhost\"\n\n[[service]]\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://127.0.0.1:8443\"\n",
    )?;
    resolve_endpoint(&managed, EndpointRuntimeArgs::default())?;

    let hostname =
        runewarp::RelayHostname::try_from("localhost").map_err(|error| format!("{error:?}"))?;
    let cert_file = tempdir.path().join("localhost.crt");
    let key_file = tempdir.path().join("localhost.key");
    generate_self_signed_relay_certificate(&cert_file, &key_file, &hostname)?;
    let relay = resolve_selected_relay_config(
        SelectedRelayConfig::None,
        RelayRuntimeArgs::default()
            .flag("hostname", "localhost")
            .flag("cert-file", cert_file.to_string_lossy())
            .flag("key-file", key_file.to_string_lossy())
            .tunnel(format!("app.example.test={RWID}")),
    )?;
    assert_eq!(relay.hostname.as_str(), "localhost");
    Ok(())
}

#[test]
fn tunnel_visitor_networks_from_flags_and_env_supports_omitted_empty_list_ordering_and_precedence()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = relay_config(
        tempdir.path(),
        "http-redirect-listeners = [\"127.0.0.1:8080\"]\n",
    )?;

    // Omitted -> None, empty -> Some([]), list followed by another option -> both parsed.
    let from_flag = resolve_relay_config_from_cli(
        Some(path.clone()),
        RelayRuntimeArgs::default()
            .tunnel(format!("open.example.test={RWID}"))
            .tunnel(format!("closed.example.test={RWID_B},visitor-networks="))
            .tunnel(format!(
                "scoped.example.test={RWID_C},visitor-networks=203.0.113.0/24,2001:db8::/32,http-redirect=false"
            )),
    )?;
    assert_eq!(from_flag.tunnels.len(), 3);
    assert_eq!(from_flag.tunnels[0].visitor_networks, None);
    assert_eq!(from_flag.tunnels[1].visitor_networks, Some(Vec::new()));
    assert_eq!(
        from_flag.tunnels[2].visitor_networks,
        Some(vec!["203.0.113.0/24".parse()?, "2001:db8::/32".parse()?,])
    );
    assert!(!from_flag.tunnels[2].http_redirect);

    // RUNEWARP_RELAY_TUNNELS works the same way and replaces the file list.
    let from_env = resolve_relay_config_from_cli(
        Some(path.clone()),
        RelayRuntimeArgs::default().env(
            "RUNEWARP_RELAY_TUNNELS",
            format!(
                "env.example.test={RWID},visitor-networks=198.51.100.0/24,http-redirect=false\nclosed.example.test={RWID_B},visitor-networks="
            ),
        ),
    )?;
    assert_eq!(from_env.tunnels.len(), 2);
    assert_eq!(
        from_env.tunnels[0].visitor_networks,
        Some(vec!["198.51.100.0/24".parse()?])
    );
    assert!(!from_env.tunnels[0].http_redirect);
    assert_eq!(from_env.tunnels[1].visitor_networks, Some(Vec::new()));

    // Flag beats env, which beats file.
    let flag_beats_env = resolve_relay_config_from_cli(
        Some(path),
        RelayRuntimeArgs::default()
            .env(
                "RUNEWARP_RELAY_TUNNELS",
                format!("env.example.test={RWID},visitor-networks=198.51.100.0/24"),
            )
            .tunnel(format!(
                "flag.example.test={RWID_B},visitor-networks=203.0.113.0/24"
            )),
    )?;
    assert_eq!(flag_beats_env.tunnels.len(), 1);
    assert_eq!(
        flag_beats_env.tunnels[0].visitor_networks,
        Some(vec!["203.0.113.0/24".parse()?])
    );
    Ok(())
}

#[test]
fn tunnel_visitor_networks_validation_errors_name_flag_or_variable_and_item()
-> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = relay_config(tempdir.path(), "")?;

    let bare_v4 = format!("app.example.test={RWID},visitor-networks=203.0.113.42");
    let mapped = format!("app.example.test={RWID},visitor-networks=::ffff:203.0.113.0/120");
    for (item, expected) in [
        (&bare_v4, &["203.0.113.42", "/32"][..]),
        (&mapped, &["::ffff:203.0.113.0/120", "IPv4-mapped"][..]),
    ] {
        for (runtime, label) in [
            (
                RelayRuntimeArgs::default().tunnel(item),
                format!("--tunnel \"{item}\""),
            ),
            (
                RelayRuntimeArgs::default().env("RUNEWARP_RELAY_TUNNELS", item),
                format!("RUNEWARP_RELAY_TUNNELS item \"{item}\""),
            ),
        ] {
            let error = resolve_relay_config_from_cli(Some(path.clone()), runtime)
                .expect_err(&label)
                .to_string();
            assert!(error.contains(&label), "missing `{label}` in `{error}`");
            assert!(
                error.contains("visitor-networks"),
                "missing field name in `{error}`"
            );
            for needle in expected {
                assert!(error.contains(needle), "missing `{needle}` in `{error}`");
            }
        }
    }
    Ok(())
}

#[test]
fn tunnel_visitor_protocols_come_from_flags_and_the_environment() -> Result<(), Box<dyn Error>> {
    let tempdir = tempdir()?;
    let path = relay_config(tempdir.path(), "")?;
    let items = [
        format!("app.example.test={RWID}"),
        format!("both.example.test={RWID_B},visitor-protocols=tls,quic"),
        format!("quic.example.test={RWID_C},visitor-protocols=quic,visitor-networks=10.0.0.0/8"),
    ];
    let expected = [
        VisitorProtocols::Tls,
        VisitorProtocols::TlsAndQuic,
        VisitorProtocols::Quic,
    ];

    let flags = items
        .iter()
        .fold(RelayRuntimeArgs::default(), |args, item| args.tunnel(item));
    let environment = RelayRuntimeArgs::default().env("RUNEWARP_RELAY_TUNNELS", items.join("\n"));
    for runtime in [flags, environment] {
        let config = resolve_relay_config_from_cli(Some(path.clone()), runtime)?;
        assert_eq!(
            config
                .tunnels
                .iter()
                .map(|tunnel| tunnel.visitor_protocols)
                .collect::<Vec<_>>(),
            expected
        );
    }

    for (value, reason) in [
        ("", "visitor-protocols must not be empty"),
        (
            "tls,h3",
            "visitor-protocols entry `h3` must be \"tls\" or \"quic\"",
        ),
        (
            "quic,quic",
            "visitor-protocols entry `quic` must not repeat an earlier entry",
        ),
    ] {
        let item = format!("app.example.test={RWID},visitor-protocols={value}");
        for (runtime, label) in [
            (
                RelayRuntimeArgs::default().tunnel(&item),
                format!("--tunnel \"{item}\""),
            ),
            (
                RelayRuntimeArgs::default().env("RUNEWARP_RELAY_TUNNELS", &item),
                format!("RUNEWARP_RELAY_TUNNELS item \"{item}\""),
            ),
        ] {
            let error = resolve_relay_config_from_cli(Some(path.clone()), runtime)
                .expect_err(&label)
                .to_string();
            assert!(error.contains(&format!("{label}: {reason}")), "{error}");
        }
    }
    Ok(())
}
