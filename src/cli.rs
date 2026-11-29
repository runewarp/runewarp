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
  runewarp server
  runewarp client";

const RELAY_EXAMPLES: &str = "\
Examples:
  runewarp server
  runewarp server cert init --hostname tunnel.example.com";

const RELAY_CERT_EXAMPLES: &str = "\
Examples:
  runewarp server cert init --hostname tunnel.example.com
  runewarp server cert renew";

const ENDPOINT_EXAMPLES: &str = "\
Examples:
  runewarp client
  runewarp client --server-address tunnel.example.com --backend-address 127.0.0.1:443
  runewarp client --server-address tunnel-a.example.com --server-address tunnel-b.example.com --backend-address 127.0.0.1:443";

const ENDPOINT_IDENTITY_EXAMPLES: &str = "\
Examples:
  runewarp client identity init
  runewarp client identity show";

const ENDPOINT_IDENTITY_LEAF_EXAMPLES: &str = "\
Examples:
  runewarp client identity init --key ./client.key
  runewarp client identity show";

const SERVICE_CERT_EXAMPLES: &str = "\
Examples:
  runewarp client public-cert init --hostname app.example.com
  runewarp client public-cert renew --hostname app.example.com";

const SERVICE_CERT_ROTATE_CA_EXAMPLES: &str = "\
Examples:
  runewarp client public-cert rotate-ca
  runewarp client -c client.toml public-cert rotate-ca";

const RELAY_HEADER: &str = "Runewarp Server";
const RELAY_CERT_HEADER: &str = "Runewarp Server Certificates";
const ENDPOINT_HEADER: &str = "Runewarp Client";
const ENDPOINT_IDENTITY_HEADER: &str = "Runewarp Client Identity";
const SERVICE_CERT_HEADER: &str = "Runewarp Public Hostname Certificates";

#[derive(Debug, Parser)]
#[command(
    name = "runewarp",
    version = env!("RUNEWARP_CLI_VERSION"),
    about = "Runewarp: Public ingress. Private by design.",
    long_about = None,
    after_help = TOP_LEVEL_EXAMPLES
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<TopLevelCommand>,
}

#[derive(Debug, Subcommand)]
pub enum TopLevelCommand {
    /// Operate the Server runtime and setup commands.
    #[command(name = "server")]
    Relay(RelayArgs),
    /// Operate the Client runtime and setup commands.
    #[command(name = "client")]
    Endpoint(EndpointArgs),
}

#[derive(Debug, Args)]
#[command(
    about = "Operate the Server runtime and setup commands",
    long_about = None,
    before_help = RELAY_HEADER,
    after_help = RELAY_EXAMPLES
)]
pub struct RelayArgs {
    /// Use an explicit config file instead of the default Runewarp config path.
    #[arg(short = 'c', long, value_name = "PATH", global = true)]
    pub config: Option<PathBuf>,
    /// Override the Server hostname for the runtime Server command. Beats
    /// RUNEWARP_SERVER_HOSTNAME and server.hostname from config.
    #[arg(long, value_name = "HOSTNAME")]
    pub hostname: Option<String>,
    /// Override the Control endpoint for the runtime Server command. Enables managed mode.
    #[arg(long, value_name = "HOSTNAME[:PORT]")]
    pub control_address: Option<String>,
    /// Override the runtime stderr log format. Beats log-format from config.
    #[arg(long, value_enum, value_name = "FORMAT")]
    pub log_format: Option<LogFormatArg>,
    #[command(subcommand)]
    pub command: Option<RelaySubcommand>,
}

#[derive(Debug, Subcommand)]
pub enum RelaySubcommand {
    /// Manage Server certificates.
    Cert(RelayCertArgs),
}

#[derive(Debug, Args)]
#[command(
    about = "Manage Server certificates",
    long_about = None,
    before_help = RELAY_CERT_HEADER,
    subcommand_required = true,
    arg_required_else_help = true,
    after_help = RELAY_CERT_EXAMPLES
)]
pub struct RelayCertArgs {
    #[command(subcommand)]
    pub command: RelayCertSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum RelayCertSubcommand {
    /// Initialize Server certificates.
    Init(RelayCertInitArgs),
    /// Renew Server certificates.
    Renew(RelayCertDirArgs),
    /// Rotate the Server CA.
    RotateCa(RelayCertInitArgs),
}

#[derive(Debug, Args)]
#[command(before_help = RELAY_CERT_HEADER, after_help = RELAY_CERT_EXAMPLES)]
pub struct RelayCertInitArgs {
    /// Write certificate material into this directory.
    #[arg(long = "dir", value_name = "DIR")]
    pub dir: Option<PathBuf>,
    /// Use this Server hostname instead of reading
    /// RUNEWARP_SERVER_HOSTNAME or server.hostname from config.
    #[arg(long, value_name = "HOSTNAME")]
    pub hostname: Option<String>,
}

#[derive(Debug, Args)]
#[command(before_help = RELAY_CERT_HEADER, after_help = RELAY_CERT_EXAMPLES)]
pub struct RelayCertDirArgs {
    /// Read and write certificate material in this directory.
    #[arg(long = "dir", value_name = "DIR")]
    pub dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
#[command(
    about = "Operate the Client runtime and setup commands",
    long_about = None,
    before_help = ENDPOINT_HEADER,
    after_help = ENDPOINT_EXAMPLES
)]
pub struct EndpointArgs {
    /// Use an explicit config file instead of the default Runewarp config path.
    #[arg(short = 'c', long, value_name = "PATH", global = true)]
    pub config: Option<PathBuf>,
    /// Override the configured Server address for the runtime Client command.
    #[arg(long = "server-address", value_name = "HOSTNAME[:PORT]")]
    pub relay_address: Vec<String>,
    /// Supply a catch-all backend address for the runtime Client command.
    #[arg(long, value_name = "ADDRESS")]
    pub backend_address: Option<String>,
    /// Override the Control endpoint for the runtime Client command. Enables managed mode.
    #[arg(long, value_name = "HOSTNAME[:PORT]")]
    pub control_address: Option<String>,
    /// Override the runtime stderr log format. Beats log-format from config.
    #[arg(long, value_enum, value_name = "FORMAT")]
    pub log_format: Option<LogFormatArg>,
    #[command(subcommand)]
    pub command: Option<EndpointSubcommand>,
}

#[derive(Debug, Subcommand)]
pub enum EndpointSubcommand {
    /// Manage Client identity.
    Identity(EndpointIdentityArgs),
    /// Manage Public hostname certificates.
    #[command(name = "public-cert")]
    ServiceCert(ServiceCertArgs),
}

#[derive(Debug, Args)]
#[command(
    about = "Manage Public hostname certificates",
    long_about = None,
    before_help = SERVICE_CERT_HEADER,
    subcommand_required = true,
    arg_required_else_help = true,
    after_help = SERVICE_CERT_EXAMPLES
)]
pub struct ServiceCertArgs {
    #[command(subcommand)]
    pub command: ServiceCertSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum ServiceCertSubcommand {
    /// Initialize Public hostname certificates.
    Init(ServiceCertInitArgs),
    /// Renew Public hostname certificates.
    Renew(ServiceCertRenewArgs),
    /// Rotate the Public hostname CA.
    RotateCa(ServiceCertDirArgs),
}

#[derive(Debug, Args)]
#[command(before_help = SERVICE_CERT_HEADER, after_help = SERVICE_CERT_EXAMPLES)]
pub struct ServiceCertInitArgs {
    /// Write Public hostname certificate material into this directory.
    #[arg(long = "dir", value_name = "DIR")]
    pub dir: Option<PathBuf>,
    /// Issue a certificate for this Public hostname.
    #[arg(long, value_name = "HOSTNAME")]
    pub hostname: Option<String>,
}

#[derive(Debug, Args)]
#[command(before_help = SERVICE_CERT_HEADER, after_help = SERVICE_CERT_EXAMPLES)]
pub struct ServiceCertRenewArgs {
    /// Read and write Public hostname certificate material in this directory.
    #[arg(long = "dir", value_name = "DIR")]
    pub dir: Option<PathBuf>,
    /// Hostname whose leaf certificate should be renewed. When omitted, all
    /// terminating hostnames from the config file are renewed.
    #[arg(long, value_name = "HOSTNAME")]
    pub hostname: Option<String>,
}

#[derive(Debug, Args)]
#[command(before_help = SERVICE_CERT_HEADER, after_help = SERVICE_CERT_ROTATE_CA_EXAMPLES)]
pub struct ServiceCertDirArgs {
    /// Read and write Public hostname certificate material in this directory.
    #[arg(long = "dir", value_name = "DIR")]
    pub dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
#[command(
    about = "Manage Client identity",
    long_about = None,
    before_help = ENDPOINT_IDENTITY_HEADER,
    subcommand_required = true,
    arg_required_else_help = true,
    after_help = ENDPOINT_IDENTITY_EXAMPLES
)]
pub struct EndpointIdentityArgs {
    #[command(subcommand)]
    pub command: EndpointIdentitySubcommand,
}

#[derive(Debug, Subcommand)]
pub enum EndpointIdentitySubcommand {
    /// Initialize Client identity.
    Init(EndpointIdentityKeyArgs),
    /// Rotate Client identity.
    Rotate(EndpointIdentityKeyArgs),
    /// Show the Client identity fingerprint.
    Show(EndpointIdentityKeyArgs),
}

#[derive(Debug, Args)]
#[command(before_help = ENDPOINT_IDENTITY_HEADER, after_help = ENDPOINT_IDENTITY_LEAF_EXAMPLES)]
pub struct EndpointIdentityKeyArgs {
    /// Read and write the Client identity key at this path.
    #[arg(long = "key", value_name = "PATH")]
    pub key: Option<PathBuf>,
}
