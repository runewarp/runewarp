//! Scheduled first attempts through one public listener. See scripts/benchmark-visitor-fairness.
use super::*;
use serde_json::json;
use tokio::time::{sleep, sleep_until};

const PROBES: usize = 1000;

async fn window(directory: &Path, target: SocketAddr, phase: &str) -> Result<(), Box<dyn Error>> {
    let routes = [hello_for("a.example.test")?, hello_for("b.example.test")?];
    let mut tasks = tokio::task::JoinSet::new();
    write_json(&directory.join("phase"), json!(phase))?;
    let start = Instant::now();
    for i in 0..PROBES {
        let due = start + Duration::from_millis(5 * i as u64);
        sleep_until(due.into()).await;
        for (route, hello) in routes.iter().enumerate() {
            let hello = hello.clone();
            tasks.spawn(async move {
                let delay = due.elapsed().as_secs_f64() * 1000.;
                let outcome = attempt(target, hello, 2 * i + route)
                    .await
                    .map(|(_, ms, _)| ms);
                json!({"route":route,"index":i,"delay_ms":delay,"ttfb_ms":outcome})
            });
        }
    }
    let mut results = Vec::new();
    while let Some(result) = tasks.join_next().await {
        results.push(result?);
    }
    write_json(&directory.join("phase"), json!("between"))?;
    write_json(&directory.join(format!("{phase}.json")), json!(results))
}

pub(super) async fn run(directory: &Path) -> Result<(), Box<dyn Error>> {
    let target = std::env::var("RUNEWARP_BENCH_TARGETS")?.parse()?;
    let holds: usize = std::env::var("RUNEWARP_BENCH_COUNT")?.parse()?;
    let rate: usize = std::env::var("RUNEWARP_BENCH_WAITERS_PER_SECOND")?.parse()?;
    let mut held = Vec::new();
    for name in ["a.example.test", "b.example.test"] {
        held.push(attempt(target, hello_for(name)?, usize::MAX).await?.0);
    }
    window(directory, target, "idle").await?;
    let busy = hello_for("busy.example.test")?;
    let mut load = Vec::new();
    for i in 0..holds {
        load.push(attempt(target, busy.clone(), i).await?.0);
        sleep(Duration::from_millis(1)).await;
    }

    // Keep every busy handler occupied until the last waiter reaches its deadline.
    let mut waiters = tokio::task::JoinSet::new();
    let start = Instant::now();
    let pressure = async {
        for i in 0..rate * 20 {
            let due = start + Duration::from_secs_f64(i as f64 / rate as f64);
            sleep_until(due.into()).await;
            let hello = busy.clone();
            waiters.spawn(async move {
                let delay = due.elapsed().as_secs_f64() * 1000.;
                let outcome = attempt(target, hello, holds + i).await.map(|(_, ms, _)| ms);
                json!({"delay_ms":delay,"ttfb_ms":outcome})
            });
        }
        std::future::pending::<()>().await
    };
    let loaded = async {
        if rate > 0 {
            sleep(Duration::from_millis(5200)).await;
        }
        window(directory, target, "loaded").await
    };
    tokio::select! {
        () = pressure => unreachable!(),
        result = loaded => result?,
    }
    for socket in &mut held {
        tokio::time::timeout(Duration::from_secs(8), async {
            socket.write_all(b"alive").await?;
            let mut echo = [0; 5];
            socket.read_exact(&mut echo).await?;
            assert_eq!(&echo, b"alive");
            Ok::<_, std::io::Error>(())
        })
        .await??;
    }
    let mut results = Vec::new();
    while let Some(result) = waiters.join_next().await {
        results.push(result?);
    }
    write_json(&directory.join("waiters.json"), json!(results))?;
    drop(load);
    sleep(Duration::from_secs(1)).await;
    window(directory, target, "recovery").await
}
