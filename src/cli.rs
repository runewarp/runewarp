use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// CLI spelling of [`runewarp::LogFormat`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum LogFormatArg {
    Text,
    Json,
}

impl From<LogFormatArg> for runewarp::LogFormat {
    fn from(format: LogFormatArg) -> Self {
        match format {
            LogFormatArg::Text => Self::Text,
            LogFormatArg::Json => Self::Json,
        }
    }
}

const TOP_LEVEL_EXAMPLES: &str = "\
Examples:
  runewarp serve
  runewarp identity init
  runewarp relay
  runewarp relay cert --hostname tunnel.example.com";

const SERVE_EXAMPLES: &str = "\
Examples:
  runewarp serve
  runewarp serve --relay tunnel.example.com --backend 127.0.0.1:443
  runewarp serve --relay tunnel-a.example.com --relay tunnel-b.example.com --backend 127.0.0.1:443";

const IDENTITY_EXAMPLES: &str = "\
Examples:
  runewarp identity init
  runewarp identity show";

const IDENTITY_LEAF_EXAMPLES: &str = "\
Examples:
  runewarp identity init --key ./identity.key
  runewarp identity show";

const RELAY_EXAMPLES: &str = "\
Examples:
  runewarp relay
  runewarp relay cert --hostname tunnel.example.com";

const RELAY_CERT_EXAMPLES: &str = "\
Examples:
  runewarp relay cert --hostname tunnel.example.com
  runewarp relay cert --hostname tunnel.example.com --cert-file ./relay.crt --key-file ./relay.key";

const SERVE_HEADER: &str = "Runewarp Endpoint";
const IDENTITY_HEADER: &str = "Runewarp Endpoint Identity";
const RELAY_HEADER: &str = "Runewarp Relay";
const RELAY_CERT_HEADER: &str = "Runewarp Relay Certificate";

#[derive(Debug, Parser)]
#[command(
    name = "runewarp",
    version = env!("RUNEWARP_CLI_VERSION"),
    about = "Runewarp: Public ingress. Private by design.",
    long_about = None,
    subcommand_required = true,
    after_help = TOP_LEVEL_EXAMPLES
)]
pub struct Cli {
    /// Use an explicit config file instead of the default config path
    /// (config.toml for serve/identity, relay.toml for relay).
    #[arg(short = 'c', long, value_name = "PATH", global = true)]
    pub config: Option<PathBuf>,
    #[command(subcommand)]
    pub command: TopLevelCommand,
}

#[derive(Debug, Subcommand)]
pub enum TopLevelCommand {
    /// Run the Endpoint runtime.
    Serve(ServeArgs),
    /// Manage Endpoint identity.
    Identity(EndpointIdentityArgs),
    /// Operate the Relay runtime and setup commands.
    Relay(RelayArgs),
}

#[derive(Debug, Args)]
#[command(
    about = "Run the Endpoint runtime",
    long_about = None,
    before_help = SERVE_HEADER,
    after_help = SERVE_EXAMPLES
)]
pub struct ServeArgs {
    /// Override configured Relay addresses. Repeatable; mutually exclusive with --control.
    #[arg(long = "relay", value_name = "HOSTNAME[:PORT]")]
    pub relays: Vec<String>,
    /// Supply a catch-all local backend address when config.toml has no [[service]] blocks.
    #[arg(long = "backend", value_name = "ADDRESS")]
    pub backend: Option<String>,
    /// Override the Control address and enable Managed mode. Mutually exclusive with --relay.
    #[arg(long = "control", value_name = "HOSTNAME[:PORT]")]
    pub control: Option<String>,
    /// Override ca-file to select Exclusive CA trust for Relays and Control.
    #[arg(long = "ca-file", value_name = "PATH")]
    pub ca_file: Option<PathBuf>,
    /// Override the runtime stderr log format. Beats log-format from config.
    #[arg(long, value_enum, value_name = "FORMAT")]
    pub log_format: Option<LogFormatArg>,
    /// Enable ACME as if config.toml had an empty [acme] table. A configured [acme] is kept.
    #[arg(long)]
    pub acme: bool,
}

#[derive(Debug, Args)]
#[command(
    about = "Manage Endpoint identity",
    long_about = None,
    before_help = IDENTITY_HEADER,
    subcommand_required = true,
    arg_required_else_help = true,
    after_help = IDENTITY_EXAMPLES
)]
pub struct EndpointIdentityArgs {
    #[command(subcommand)]
    pub command: EndpointIdentitySubcommand,
}

#[derive(Debug, Subcommand)]
pub enum EndpointIdentitySubcommand {
    /// Initialize Endpoint identity.
    Init(EndpointIdentityKeyArgs),
    /// Show the Endpoint identity fingerprint.
    Show(EndpointIdentityKeyArgs),
    /// Rotate Endpoint identity.
    Rotate(EndpointIdentityKeyArgs),
}

#[derive(Debug, Args)]
#[command(before_help = IDENTITY_HEADER, after_help = IDENTITY_LEAF_EXAMPLES)]
pub struct EndpointIdentityKeyArgs {
    /// Read and write the Endpoint identity key at this path.
    #[arg(long = "key", value_name = "PATH")]
    pub key: Option<PathBuf>,
}

#[derive(Debug, Args)]
#[command(
    about = "Operate the Relay runtime and setup commands",
    long_about = None,
    before_help = RELAY_HEADER,
    after_help = RELAY_EXAMPLES
)]
pub struct RelayArgs {
    /// Override the Relay hostname for `runewarp relay`. Beats
    /// RUNEWARP_RELAY_HOSTNAME and hostname from relay.toml.
    #[arg(long, value_name = "HOSTNAME")]
    pub hostname: Option<String>,
    /// Override the Control address for `runewarp relay`. Enables Managed mode.
    #[arg(long = "control", value_name = "HOSTNAME[:PORT]")]
    pub control: Option<String>,
    /// Override ca-file for `runewarp relay` to select Exclusive CA trust for Control.
    #[arg(long = "ca-file", value_name = "PATH")]
    pub ca_file: Option<PathBuf>,
    /// Override the runtime stderr log format. Beats log-format from relay.toml.
    #[arg(long, value_enum, value_name = "FORMAT")]
    pub log_format: Option<LogFormatArg>,
    /// Enable ACME for `runewarp relay` as if relay.toml had an empty [acme] table. A
    /// configured [acme] is kept.
    #[arg(long)]
    pub acme: bool,
    #[command(subcommand)]
    pub command: Option<RelaySubcommand>,
}

#[derive(Debug, Subcommand)]
pub enum RelaySubcommand {
    /// Generate a self-signed Relay certificate and private key.
    Cert(RelayCertArgs),
}

#[derive(Debug, Args)]
#[command(
    about = "Generate a self-signed Relay certificate and private key",
    long_about = None,
    before_help = RELAY_CERT_HEADER,
    after_help = RELAY_CERT_EXAMPLES
)]
pub struct RelayCertArgs {
    /// Use this Relay hostname as the certificate's sole SAN. Beats
    /// RUNEWARP_RELAY_HOSTNAME and hostname from relay.toml.
    #[arg(long, value_name = "HOSTNAME")]
    pub hostname: Option<String>,
    /// Write the self-signed certificate PEM to this path.
    #[arg(long = "cert-file", value_name = "PATH")]
    pub cert_file: Option<PathBuf>,
    /// Write the private key PEM to this path.
    #[arg(long = "key-file", value_name = "PATH")]
    pub key_file: Option<PathBuf>,
}
