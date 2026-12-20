//! Span export and log correlation through real in-process Relay and Endpoint runtimes.
use crate::capacity_benchmark::{address, client_hello, connect_visitor, setup};
use crate::runtime_log::test_support::{JsonLogs, ids};
use crate::trace_export::OUTCOME;
use crate::trace_export::test_support::{CapturedSpans, assert_safe_attributes, attribute};
use std::error::Error;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

#[tokio::test]
async fn runtimes_export_handshake_connect_and_visitor_spans() -> Result<(), Box<dyn Error>> {
    if !crate::trace_export::test_support::isolated(
        module_path!(),
        "runtimes_export_handshake_connect_and_visitor_spans",
    ) {
        return Ok(());
    }
    // The Relay mints its generation before trace export starts, as `runewarp relay` does.
    let generation = crate::RelayRuntimeGeneration::generate();
    let captured = CapturedSpans::with_role(1.0, crate::TraceRole::Relay(generation));
    let logs = JsonLogs::install(captured.provider());
    let directory = tempfile::tempdir()?;
    setup(directory.path())?;
    let identity = crate::IdentityKey::read(&directory.path().join(crate::IDENTITY_KEY_FILENAME))?
        .endpoint_identity()
        .to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let backend_address = listener.local_addr()?;
    let backend = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut read, mut write) = socket.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    let tunnel_bind = tokio::net::lookup_host(("localhost", 0))
        .await?
        .next()
        .ok_or("localhost has no address")?;
    let mut relay_settings = crate::load_relay_config(&directory.path().join("relay.toml"))?;
    relay_settings.transport_key_file = directory.path().join("relay-transport.key");
    let relay =
        crate::RelayRuntime::prepare(&relay_settings, address(0), tunnel_bind, generation).await?;
    let public = relay.visitor_addr()?;
    let port = relay.tunnel_addr()?.port();
    let shutdown = relay.shutdown();
    let relay = tokio::spawn(relay.run());
    let config_path = directory.path().join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            "relays = [\"localhost:{port}\"]\nca-file = \"cert/relay.crt\"\nidentity-key = \"identity.key\"\n\n[[service]]\nname = \"default\"\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://{backend_address}\"\n"
        ),
    )?;
    let settings = crate::load_endpoint_config(&config_path)?;
    let runtime = crate::EndpointRuntime::prepare(&settings, tunnel_bind).await?;
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let endpoint = runtime.run(async {
        let _ = stopped.await;
        Ok(crate::ShutdownMode::Fast)
    });
    tokio::pin!(endpoint);

    let deadline = Instant::now() + Duration::from_secs(10);
    let ready = async {
        loop {
            if let Ok(Ok((socket, _, _))) = tokio::time::timeout(
                Duration::from_millis(500),
                connect_visitor(public, client_hello()?, 0),
            )
            .await
            {
                return Ok::<_, Box<dyn Error>>(socket);
            }
            if Instant::now() > deadline {
                return Err("runtime readiness deadline".into());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let visitor = tokio::select! {
        visitor = ready => visitor?,
        result = &mut endpoint => return Err(format!("Endpoint exited early: {result:?}").into()),
    };

    // The echoing Visitor is still open, so every span below ended before Visitor close.
    let spans = captured.finished();
    let outcome = |name: &str| {
        spans
            .iter()
            .filter(|span| span.name == name)
            .filter_map(|span| attribute(span, OUTCOME))
            .collect::<Vec<_>>()
    };
    assert!(outcome("tunnel_connection.handshake").contains(&"accepted".to_owned()));
    assert!(outcome("endpoint.tunnel_connect").contains(&"connected".to_owned()));
    assert!(outcome("visitor").contains(&"placed".to_owned()));
    assert!(outcome("endpoint.visitor").contains(&"connected".to_owned()));
    let handshake = spans
        .iter()
        .find(|span| span.name == "tunnel_connection.handshake")
        .ok_or("handshake span")?;
    // The resource tags every exported span with the generation, children included.
    assert_eq!(
        attribute(handshake, "runewarp.relay_generation"),
        Some(generation.to_string())
    );
    assert_eq!(
        captured.resource_attribute("service.instance.id"),
        Some(generation.to_string())
    );
    // Lines logged during each span's work carry its IDs.
    for (text, name, outcome) in [
        (
            "relay tunnel connection accepted",
            "tunnel_connection.handshake",
            "accepted",
        ),
        (
            "endpoint tunnel connection connecting",
            "endpoint.tunnel_connect",
            "connected",
        ),
        (
            "endpoint tunnel connection connected",
            "endpoint.tunnel_connect",
            "connected",
        ),
        ("relay route forwarded", "visitor", "placed"),
    ] {
        let lines = logs.containing(text);
        assert!(!lines.is_empty(), "no {text:?} line in {:?}", logs.lines());
        for line in lines {
            let span = spans
                .iter()
                .find(|span| Some(crate::trace_export::test_support::ids(span)) == ids(&line))
                .ok_or_else(|| format!("{text:?} line has no exported span's IDs: {line}"))?;
            assert_eq!(span.name, name, "{line}");
            assert_eq!(attribute(span, OUTCOME).as_deref(), Some(outcome), "{line}");
        }
    }
    for child in ["intake", "route", "stream_open"] {
        assert!(
            spans.iter().any(|span| span.name == child),
            "missing {child} span"
        );
    }
    // Successful work leaves every span's status unset.
    for span in &spans {
        assert_eq!(
            span.status,
            opentelemetry::trace::Status::Unset,
            "{}",
            span.name
        );
    }
    let mut exported_names: Vec<&str> = spans.iter().map(|span| span.name.as_ref()).collect();
    exported_names.sort_unstable();
    exported_names.dedup();
    assert_eq!(
        exported_names,
        [
            "endpoint.tunnel_connect",
            "endpoint.visitor",
            "intake",
            "route",
            "stream_open",
            "tunnel_connection.handshake",
            "visitor",
        ]
    );
    assert_safe_attributes(
        &spans,
        &[
            "localhost",
            "127.0.0.1",
            "app.example.test",
            identity.trim(),
            &backend_address.port().to_string(),
            &port.to_string(),
        ],
    );

    drop(visitor);
    let _ = stop.send(());
    shutdown.begin_fast();
    tokio::time::timeout(Duration::from_secs(5), endpoint).await??;
    tokio::time::timeout(Duration::from_secs(5), relay).await???;
    backend.abort();
    Ok(())
}

#[tokio::test]
async fn tunnel_failures_set_error_status_and_unauthorized_attempts_do_not()
-> Result<(), Box<dyn Error>> {
    if !crate::trace_export::test_support::isolated(
        module_path!(),
        "tunnel_failures_set_error_status_and_unauthorized_attempts_do_not",
    ) {
        return Ok(());
    }
    let generation = crate::RelayRuntimeGeneration::generate();
    let captured = CapturedSpans::with_role(1.0, crate::TraceRole::Relay(generation));
    let _trace = captured.set_default();
    let directory = tempfile::tempdir()?;
    setup(directory.path())?;
    // A second setup supplies a CA the Relay's certificate does not chain to, and an identity
    // the Relay does not authorize.
    let other = tempfile::tempdir()?;
    setup(other.path())?;
    let tunnel_bind = tokio::net::lookup_host(("localhost", 0))
        .await?
        .next()
        .ok_or("localhost has no address")?;
    let mut relay_settings = crate::load_relay_config(&directory.path().join("relay.toml"))?;
    relay_settings.transport_key_file = directory.path().join("relay-transport.key");
    let relay =
        crate::RelayRuntime::prepare(&relay_settings, address(0), tunnel_bind, generation).await?;
    let port = relay.tunnel_addr()?.port();
    let shutdown = relay.shutdown();
    let relay = tokio::spawn(relay.run());

    for (ca, identity, handshake, attempt) in [
        // The Endpoint rejects the Relay's certificate: a genuine handshake failure.
        (
            other.path().join("cert/relay.crt"),
            directory.path().join(crate::IDENTITY_KEY_FILENAME),
            "handshake_failed",
            "failed",
        ),
        // The Relay refuses an unknown identity: an expected answer, not a failure.
        (
            directory.path().join("cert/relay.crt"),
            other.path().join(crate::IDENTITY_KEY_FILENAME),
            "unauthorized",
            "unauthorized",
        ),
    ] {
        let config_path = directory.path().join("config.toml");
        std::fs::write(
            &config_path,
            format!(
                "relays = [\"localhost:{port}\"]\nca-file = {ca:?}\nidentity-key = {identity:?}\n\n[[service]]\nname = \"default\"\nvisitor-hostnames = [\"*\"]\nbackend = \"tcp://127.0.0.1:9\"\n"
            ),
        )?;
        let settings = crate::load_endpoint_config(&config_path)?;
        let runtime = crate::EndpointRuntime::prepare(&settings, tunnel_bind).await?;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let endpoint = runtime.run(async {
            let _ = stopped.await;
            Ok(crate::ShutdownMode::Fast)
        });
        tokio::pin!(endpoint);
        let finished = |name: &str, outcome: &str| {
            captured.finished().into_iter().find(|span| {
                span.name == name && attribute(span, OUTCOME).as_deref() == Some(outcome)
            })
        };
        // Dual-stack dialing tries every address `localhost` resolves to; an unbound sibling
        // family runs until the overall handshake budget expires.
        let deadline = Instant::now() + crate::HANDSHAKE_TIMEOUT + Duration::from_secs(5);
        let spans = async {
            loop {
                if let (Some(handshake_span), Some(attempt_span)) = (
                    finished("tunnel_connection.handshake", handshake),
                    finished("endpoint.tunnel_connect", attempt),
                ) {
                    return Ok::<_, Box<dyn Error>>((handshake_span, attempt_span));
                }
                if Instant::now() > deadline {
                    return Err(format!(
                        "no {handshake}/{attempt} spans in {:?}",
                        captured.names()
                    )
                    .into());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let (handshake_span, attempt_span) = tokio::select! {
            spans = spans => spans?,
            result = &mut endpoint => {
                return Err(format!("Endpoint exited early: {result:?}").into())
            }
        };
        let expected = if handshake == "handshake_failed" {
            opentelemetry::trace::Status::error("")
        } else {
            opentelemetry::trace::Status::Unset
        };
        assert_eq!(handshake_span.status, expected, "{handshake}");
        assert_eq!(attempt_span.status, expected, "{attempt}");
        let _ = stop.send(());
        tokio::time::timeout(Duration::from_secs(5), endpoint).await??;
    }

    shutdown.begin_fast();
    tokio::time::timeout(Duration::from_secs(5), relay).await???;
    Ok(())
}
