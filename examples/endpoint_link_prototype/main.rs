//! PROTOTYPE (#464), throwaway: forward mode over a tunnelled Endpoint link.
//!
//! Subcommands (configured by environment variables; see `lab/lab.rb`):
//! - `keygen PATH`: write a P-256 identity key and print its identity.
//! - `relay`: lab Relay (`RELAY_KEY`, `LISTEN`, `ALLOW`, `RESET_KEY`, `MISROUTE`).
//! - `endpoint`: lab Endpoint (`KEY`, `RELAYS`, `RELAY_ID`, `SERVICES`, `SERVICE_ALLOW`,
//!   `FORWARDS`, `DIRECT_LISTEN`, `DIRECT_PEER`).
//! - `backend`, `probe`, `udpmax`, `once`, `recovery`: lab traffic.

mod bench;
mod common;
mod endpoint;
mod relay;
mod vsock;

#[tokio::main]
async fn main() -> Result<(), common::Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let key = runewarp::IdentityKey::generate()?;
            std::fs::write(&args[1], key.to_pem())?;
            println!("{}", common::id_text(key.endpoint_identity().as_bytes()));
            Ok(())
        }
        Some("relay") => relay::run().await,
        Some("endpoint") => endpoint::run().await,
        Some("backend") => bench::backend().await,
        Some("probe") => bench::probe(&args[1..]).await,
        Some("udpmax") => bench::udpmax(&args[1..]).await,
        Some("once") => bench::once(&args[1..]).await,
        Some("recovery") => bench::recovery(&args[1..]).await,
        _ => Err("usage: endpoint_link_prototype keygen|relay|endpoint|backend|probe|udpmax|once|recovery".into()),
    }
}
