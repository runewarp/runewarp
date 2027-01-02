use std::path::PathBuf;

use std::marker::PhantomData;

use clap::{Arg, ArgAction, ArgMatches, Args, Command, FromArgMatches, Parser, Subcommand};
use runewarp::config::KeyKind;
use runewarp::config::keys::{FORWARD_ITEMS, PEER_ITEMS};
use runewarp::{ConfigFlags, ConfigRole};

const TOP_LEVEL_EXAMPLES: &str = "\
Examples:
  runewarp run
  runewarp connect home/ssh
  runewarp identity init
  runewarp relay
  runewarp relay cert --hostname tunnel.example.com";

const RUN_EXAMPLES: &str = "\
Examples:
  runewarp run
  runewarp run --relays relay.example.com --acme \\
    --service app.example.com=tcp://127.0.0.1:8080,name=app,visitor-tls=terminate
  runewarp run --relays relay-a.example.com,relay-b.example.com \\
    --service nas.example.com=tcp://127.0.0.1:5001,name=nas \\
    --service 'wiki.example.com,docs.example.com=tcp://127.0.0.1:3000,name=wiki,visitor-tls=terminate,cert-file=wiki.crt,key-file=wiki.key'
  runewarp run --relays relay.example.com --service '*=tcp://127.0.0.1:443,name=default'
  RUNEWARP_RELAYS=relay.example.com RUNEWARP_SERVICES='*=tcp://127.0.0.1:443,name=default' runewarp run

--service takes HOST[,HOST...]=TARGET[,TARGET][,key=value...]. The hostnames are
visitor-hostnames and TARGET is tcp://HOST:PORT, plus udp://HOST:PORT for a Service peers use.
Every Service requires a unique name (1-63 lowercase ASCII letters, digits or interior hyphens),
including the Catch-all Service, whether it serves Visitors, peers or both.
Options are [[service]] keys: name, allow-peers, managed-hostnames,
visitor-tls (passthrough, the default, or
terminate: Runewarp terminates TLS and forwards plaintext TCP), visitor-tcp-proxy-protocol,
cert-file, key-file. '*=TARGET,name=NAME' is the Catch-all Service: at most one, passthrough only,
receiving hostnames no other item matches. Quote * and wildcard hostnames, e.g. '*.example.com'.
A URL first omits local hostnames. Use managed-hostnames=true in Managed mode to opt into
assignment without opening a route, or allow-peers for private access, for example
'tcp://127.0.0.1:22,name=ssh,allow-peers=laptop'.
RUNEWARP_SERVICES takes the same items separated by spaces or newlines.

--forward takes LISTEN[,LISTEN]=PEER/SERVICE: a local tcp:// or udp:// listener (localhost by
default) that reaches a peer's Service. --peer takes NAME=IDENTITY and names a peer's key.
RUNEWARP_FORWARDS and RUNEWARP_PEERS take the same items separated by spaces or newlines.

Every flag except --service, --forward and --peer is a config.toml key: nested keys join with -, lists take one
comma-separated value, and --x/--no-x set a switch. Each also reads RUNEWARP_<KEY> (upper snake
case); RUNEWARP_CONFIG mirrors --config. Precedence: flag, environment, config file, default.";

const IDENTITY_EXAMPLES: &str = "\
Examples:
  runewarp identity init
  runewarp identity show";

const IDENTITY_LEAF_EXAMPLES: &str = "\
Examples:
  runewarp identity init --identity-key ./identity.key
  runewarp identity show

--identity-key beats RUNEWARP_IDENTITY_KEY, which beats identity-key in config.toml.";

const RELAY_EXAMPLES: &str = "\
Examples:
  runewarp relay
  runewarp relay --hostname tunnel.example.com --acme \\
    --tunnel \"app.example.com,api.example.com=$ENDPOINT\"
  runewarp relay --hostname tunnel.example.com --acme --http-redirect-listeners 0.0.0.0:80 \\
    --tunnel \"*.preview.example.com=$ENDPOINT_A,$ENDPOINT_B,http-redirect=false\"
  runewarp relay cert --hostname tunnel.example.com

--tunnel takes HOST[,HOST...]=IDENTITY[,IDENTITY...][,key=value...]: the Public hostnames
(visitor-hostnames), then the authorized Endpoint identities (allow-hosts, from runewarp identity
show). Options are [[tunnel]] keys: allow-peers, http-redirect, visitor-networks. An item that
starts with an identity admits peers only and needs allow-peers:
\"$ENDPOINT,allow-peers=$CALLER\". Quote wildcard hostnames, e.g. '*.example.com'.
RUNEWARP_RELAY_TUNNELS takes the same items separated by spaces or newlines.

Every other flag is a relay.toml key: nested keys join with -, lists take one comma-separated
value, and --x/--no-x set a switch. Each also reads RUNEWARP_RELAY_<KEY> (upper snake case);
RUNEWARP_RELAY_CONFIG mirrors --config. Precedence: flag, environment, relay.toml, default.";

const RELAY_CERT_EXAMPLES: &str = "\
Examples:
  runewarp relay cert --hostname tunnel.example.com
  runewarp relay cert --hostname tunnel.example.com --cert-file ./relay.crt --key-file ./relay.key

Each flag beats its RUNEWARP_RELAY_* variable, which beats the key in relay.toml.";

const RUN_HEADER: &str = "Runewarp Endpoint";
const CLOUD_HEADER: &str = "Managed Runewarp";
const IDENTITY_HEADER: &str = "Runewarp Endpoint Identity";
const RELAY_HEADER: &str = "Runewarp Relay";
const RELAY_CERT_HEADER: &str = "Runewarp Relay Certificate";

const CLOUD_EXAMPLES: &str = "\
Examples:
  runewarp cloud login
  runewarp cloud login --enroll
  runewarp cloud enroll --identity-key ~/.local/share/runewarp/identity.key
  runewarp cloud status
  runewarp cloud account show --json
  runewarp cloud domain list
  runewarp cloud domain add app.example.com
  runewarp cloud domain show <DOMAIN_ID> --json
  runewarp cloud domain verify <DOMAIN_ID>
  runewarp cloud domain release <DOMAIN_ID> --expected-version <VERSION>
  runewarp cloud endpoint list
  runewarp cloud endpoint show <ID> --json
  runewarp cloud endpoint rename <ID> <NAME> --expected-version <VERSION>
  runewarp cloud endpoint retire <ID>
  runewarp cloud gateway list
  runewarp cloud gateway create --endpoint <ENDPOINT_ID> --name <NAME>
  runewarp cloud gateway show <GATEWAY_ID> --json
  runewarp cloud gateway rename <GATEWAY_ID> <NAME> --expected-version <VERSION>
  runewarp cloud gateway publish <SERVICE>
  runewarp cloud gateway publish <SERVICE> --hostname photos.example.com --http-redirect false
  runewarp cloud gateway unpublish photos.example.com
  runewarp cloud gateway target <GATEWAY_ID> --endpoint <ENDPOINT_ID>
  runewarp cloud gateway suspend <GATEWAY_ID>
  runewarp cloud gateway resume <GATEWAY_ID>
  runewarp cloud gateway delete <GATEWAY_ID> --expected-version <VERSION>
  runewarp cloud grant list
  runewarp cloud grant create --caller <CALLER_ID> --host <HOST_ID>
  runewarp cloud grant revoke <GRANT_ID>
  runewarp cloud session list
  runewarp cloud session revoke <ID>
  runewarp cloud logout
  runewarp cloud logout --all

--cloud beats RUNEWARP_CLOUD, which defaults to cloud.runewarp.com.";

const DOMAIN_EXAMPLES: &str = "\
Examples:
  runewarp cloud domain list
  runewarp cloud domain list --json
  runewarp cloud domain add app.example.com
  runewarp cloud domain add '*.apps.example.com'
  runewarp cloud domain show <DOMAIN_ID>
  runewarp cloud domain show <DOMAIN_ID> --json
  runewarp cloud domain verify <DOMAIN_ID>
  runewarp cloud domain release <DOMAIN_ID> --expected-version <VERSION>

Runewarp displays the direct DNS TXT proof records (in a dedicated TXT namespace, plus a separate
wildcard-parent TXT proof for single-label wildcards) and alias/CNAME destination returned by the
management server without editing your DNS or local config. A single-label wildcard
(`*.parent.example`) covers one leftmost label under `parent.example`, never the parent itself or
deeper labels. DNS proof alone cannot transfer ownership from another Account and never publishes
or reactivates a hostname. Release requires interactive confirmation and recent verification (run
`runewarp cloud login` and retry if prompted), and binds to the original immutable claim ID and
expected version. --cloud beats RUNEWARP_CLOUD, which defaults to cloud.runewarp.com.";

const GATEWAY_EXAMPLES: &str = "\
Examples:
  runewarp cloud gateway list
  runewarp cloud gateway list --json
  runewarp cloud gateway create --endpoint <ENDPOINT_ID> --name public-edge
  runewarp cloud gateway create --endpoint <ENDPOINT_ID> --request-id <REQUEST_ID>
  runewarp cloud gateway show <GATEWAY_ID>
  runewarp cloud gateway show <GATEWAY_ID> --json
  runewarp cloud gateway rename <GATEWAY_ID> <NAME> --expected-version <VERSION>
  runewarp cloud gateway publish photos
  runewarp cloud gateway publish photos --hostname photos.example.com
  runewarp cloud gateway publish apps --hostname '*.apps.example.com' --http-redirect false
  runewarp cloud gateway unpublish photos.example.com
  runewarp cloud gateway unpublish '*.apps.example.com' --gateway <GATEWAY_ID>
  runewarp cloud gateway target <GATEWAY_ID> --endpoint <ENDPOINT_ID>
  runewarp cloud gateway suspend <GATEWAY_ID>
  runewarp cloud gateway resume <GATEWAY_ID>
  runewarp cloud gateway delete <GATEWAY_ID> --expected-version <VERSION>

Creating a Gateway selects an enrolled Endpoint explicitly (never inferred from the local machine)
and publishes no Service. Publishing, withdrawing, moving (`target`), suspending, resuming, and
deleting require interactive Unix terminal confirmation (delete requires typing the exact current
display name) and never edit local config or private Caller grants. Move, resume, and delete check
recent verification (run `runewarp cloud login` and retry if prompted); interrupted moves or
resumes never schedule automatic activation. --cloud beats RUNEWARP_CLOUD, which defaults to
cloud.runewarp.com.";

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
    /// Use an explicit config file instead of the default config path (config.toml for
    /// run/identity, relay.toml for relay). Beats RUNEWARP_CONFIG / RUNEWARP_RELAY_CONFIG.
    #[arg(short = 'c', long, value_name = "PATH", global = true)]
    pub config: Option<PathBuf>,
    #[command(subcommand)]
    pub command: TopLevelCommand,
}

#[derive(Debug, Subcommand)]
pub enum TopLevelCommand {
    /// Run the Endpoint runtime.
    Run(RunArgs),
    /// Sign in to and manage sessions for managed Runewarp.
    Cloud(CloudArgs),
    /// Carry one TCP connection to a peer's Service on stdin and stdout.
    Connect(ConnectArgs),
    /// Manage Endpoint identity.
    Identity(EndpointIdentityArgs),
    /// Operate the Relay runtime and setup commands.
    Relay(RelayArgs),
}

#[derive(Debug, Args)]
#[command(
    about = "Run the Endpoint runtime",
    long_about = None,
    before_help = RUN_HEADER,
    after_help = RUN_EXAMPLES
)]
pub struct RunArgs {
    #[arg(
        long = ConfigRole::Endpoint.items().flag(),
        value_name = ConfigRole::Endpoint.items().value_name,
        help = ConfigRole::Endpoint.items().help,
        help_heading = ConfigRole::Endpoint.items().group.heading()
    )]
    pub services: Vec<String>,
    #[arg(
        long = FORWARD_ITEMS.flag(),
        value_name = FORWARD_ITEMS.value_name,
        help = FORWARD_ITEMS.help,
        help_heading = FORWARD_ITEMS.group.heading()
    )]
    pub forwards: Vec<String>,
    #[arg(
        long = PEER_ITEMS.flag(),
        value_name = PEER_ITEMS.value_name,
        help = PEER_ITEMS.help,
        help_heading = PEER_ITEMS.group.heading()
    )]
    pub peers: Vec<String>,
    #[command(flatten)]
    pub keys: KeyFlags<EndpointKeys>,
}

const CONNECT_EXAMPLES: &str = "\
Examples:
  runewarp connect home/ssh
  ssh -o ProxyCommand='runewarp connect home/ssh' home
  runewarp connect --peer home=rw1... --relays relay.example.com home/ssh

connect reads config.toml and the RUNEWARP_* environment like run, but hosts nothing and binds
no listener: [[service]], [[forward]], [acme] and metrics-listeners are ignored there, and their
flags are refused. It writes only the connection's bytes to stdout and exits nonzero on failure.";

#[derive(Debug, Args)]
#[command(
    about = "Carry one TCP connection to a peer's Service on stdin and stdout",
    long_about = None,
    before_help = RUN_HEADER,
    after_help = CONNECT_EXAMPLES
)]
pub struct ConnectArgs {
    /// The peer and its Service, such as home/ssh. PEER is a name from [peers] or Control's
    /// directory, or an Endpoint identity.
    #[arg(value_name = "PEER/SERVICE")]
    pub target: String,
    #[arg(
        long = PEER_ITEMS.flag(),
        value_name = PEER_ITEMS.value_name,
        help = PEER_ITEMS.help,
        help_heading = PEER_ITEMS.group.heading()
    )]
    pub peers: Vec<String>,
    #[command(flatten)]
    pub keys: KeyFlags<EndpointKeys>,
}

/// A role whose key table becomes flags.
pub trait KeyTable {
    const ROLE: ConfigRole;
}

#[derive(Clone, Debug)]
pub struct EndpointKeys;

impl KeyTable for EndpointKeys {
    const ROLE: ConfigRole = ConfigRole::Endpoint;
}

#[derive(Clone, Debug)]
pub struct RelayKeys;

impl KeyTable for RelayKeys {
    const ROLE: ConfigRole = ConfigRole::Relay;
}

/// One flag per key in a role's table, grouped under `--help` headings. Values stay raw;
/// preparation checks them and names the flag and value in any error.
#[derive(Clone, Debug)]
pub struct KeyFlags<T> {
    pub values: ConfigFlags,
    table: PhantomData<T>,
}

impl<T: KeyTable> KeyFlags<T> {
    /// The flags that were given, as `--name`.
    pub fn given(&self) -> Vec<String> {
        self.values
            .iter()
            .filter_map(|(key, value)| T::ROLE.key(key).map(|key| (key, value)))
            .map(|(key, value)| match (key.kind, value.as_str()) {
                (KeyKind::Switch, "false") => format!("--{}", key.negated_flag()),
                _ => format!("--{}", key.flag()),
            })
            .collect()
    }
}

impl<T: KeyTable> Args for KeyFlags<T> {
    fn augment_args(mut command: Command) -> Command {
        for key in T::ROLE.keys() {
            let heading = key.group.heading();
            if key.kind == KeyKind::Switch {
                command = command
                    .arg(
                        Arg::new(key.flag())
                            .long(key.flag())
                            .action(ArgAction::SetTrue)
                            .help(key.help)
                            .help_heading(heading),
                    )
                    .arg(
                        Arg::new(key.negated_flag())
                            .long(key.negated_flag())
                            .action(ArgAction::SetTrue)
                            .conflicts_with(key.flag())
                            .help(format!(
                                "Remove [{}] even if the config file has it",
                                key.key
                            ))
                            .help_heading(heading),
                    );
            } else {
                command = command.arg(
                    Arg::new(key.flag())
                        .long(key.flag())
                        .value_name(key.value_name)
                        .action(ArgAction::Set)
                        .help(key.help)
                        .help_heading(heading),
                );
            }
        }
        command
    }

    fn augment_args_for_update(command: Command) -> Command {
        Self::augment_args(command)
    }
}

impl<T: KeyTable> FromArgMatches for KeyFlags<T> {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        let mut flags = Self {
            values: ConfigFlags::new(),
            table: PhantomData,
        };
        flags.update_from_arg_matches(matches)?;
        Ok(flags)
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        for key in T::ROLE.keys() {
            if key.kind == KeyKind::Switch {
                if matches.get_flag(&key.flag()) {
                    self.values.insert(key.key, "true".to_owned());
                } else if matches.get_flag(&key.negated_flag()) {
                    self.values.insert(key.key, "false".to_owned());
                }
            } else if let Some(value) = matches.get_one::<String>(&key.flag()) {
                self.values.insert(key.key, value.clone());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Args)]
#[command(
    about = "Sign in to and manage sessions for managed Runewarp",
    long_about = None,
    before_help = CLOUD_HEADER,
    subcommand_required = true,
    arg_required_else_help = true,
    after_help = CLOUD_EXAMPLES
)]
pub struct CloudArgs {
    /// Management origin in `host[:port]` form (must be `cloud.<suffix>`). Beats RUNEWARP_CLOUD;
    /// defaults to cloud.runewarp.com.
    #[arg(long, value_name = "HOST[:PORT]", global = true)]
    pub cloud: Option<String>,
    #[command(subcommand)]
    pub command: CloudSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum CloudSubcommand {
    /// Sign in to managed Runewarp using OAuth device authorization.
    Login(CloudLoginArgs),
    /// Enroll an existing Endpoint identity key using proof of possession without storing a human token.
    Enroll(CloudEnrollArgs),
    /// Check local and live sign-in status for the management origin.
    Status(CloudJsonArgs),
    /// Inspect the signed-in account and user identity.
    Account(CloudAccountArgs),
    /// Request, inspect, verify, and explicitly release customer Domain claims.
    Domain(CloudDomainArgs),
    /// Inspect, rename, and retire enrolled Endpoints.
    Endpoint(CloudEndpointArgs),
    /// Create, inspect, rename, publish, and withdraw hostnames on persistent public ingress Gateways.
    Gateway(CloudGatewayArgs),
    /// Inspect, create, and revoke directional Caller grants between enrolled Endpoints.
    Grant(CloudGrantArgs),
    /// Inspect and revoke management sessions.
    Session(CloudSessionArgs),
    /// Sign out of the current management session, or all sessions with --all.
    Logout(CloudLogoutArgs),
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = CLOUD_EXAMPLES)]
pub struct CloudLoginArgs {
    /// Run a separate Endpoint enrollment step after login succeeds (login stays intact if enrollment fails).
    #[arg(long)]
    pub enroll: bool,
    /// Existing Endpoint identity key path to enroll when --enroll is set.
    #[arg(long = "identity-key", value_name = "PATH", requires = "enroll")]
    pub identity_key: Option<PathBuf>,
    /// Installation name to request when --enroll is set.
    #[arg(long, value_name = "NAME", requires = "enroll")]
    pub name: Option<String>,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = CLOUD_EXAMPLES)]
pub struct CloudEnrollArgs {
    /// Existing Endpoint identity key path to enroll. Beats RUNEWARP_IDENTITY_KEY and identity-key
    /// in config.toml. Never creates or rotates a key.
    #[arg(long = "identity-key", value_name = "PATH")]
    pub identity_key: Option<PathBuf>,
    /// Installation name to request (prompted interactively with an editable default when omitted).
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Emit the verified enrollment result as a single secret-free JSON object on stdout (prompts go
    /// to stderr).
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = CLOUD_EXAMPLES)]
pub struct CloudJsonArgs {
    /// Emit a single secret-free JSON value on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(
    about = "Inspect the signed-in account and user identity",
    long_about = None,
    before_help = CLOUD_HEADER,
    subcommand_required = true,
    arg_required_else_help = true,
    after_help = CLOUD_EXAMPLES
)]
pub struct CloudAccountArgs {
    #[command(subcommand)]
    pub command: CloudAccountSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum CloudAccountSubcommand {
    /// Show the current Account and User identity.
    Show(CloudJsonArgs),
}

#[derive(Debug, Args)]
#[command(
    about = "Request, inspect, verify, and explicitly release customer Domain claims",
    long_about = None,
    before_help = CLOUD_HEADER,
    subcommand_required = true,
    arg_required_else_help = true,
    after_help = DOMAIN_EXAMPLES
)]
pub struct CloudDomainArgs {
    #[command(subcommand)]
    pub command: CloudDomainSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum CloudDomainSubcommand {
    /// Request a customer Domain claim and display the DNS TXT proof records returned by the server.
    Add(CloudDomainAddArgs),
    /// List customer Domain claims for the signed-in account.
    List(CloudJsonArgs),
    /// Show canonical owner, DNS records, and proof/attachment/certificate/routing states for one claim.
    Show(CloudDomainShowArgs),
    /// Trigger server-side DNS verification for a Domain claim (does not publish any hostname).
    Verify(CloudDomainVerifyArgs),
    /// Explicitly release a customer Domain claim by immutable ID after interactive confirmation.
    Release(CloudDomainReleaseArgs),
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = DOMAIN_EXAMPLES)]
pub struct CloudDomainAddArgs {
    /// Customer domain name or single-label wildcard (`*.parent.example`) to claim.
    #[arg(value_name = "DOMAIN")]
    pub domain: String,
    /// Optional stable request ID (Idempotency-Key) to reuse the original request identity on retry.
    #[arg(long = "request-id", value_name = "ID")]
    pub request_id: Option<String>,
    /// Emit the created or reused Domain claim as a single secret-free JSON value on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = DOMAIN_EXAMPLES)]
pub struct CloudDomainShowArgs {
    /// Immutable Domain claim ID.
    #[arg(value_name = "ID")]
    pub id: String,
    /// Emit a single secret-free JSON value on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = DOMAIN_EXAMPLES)]
pub struct CloudDomainVerifyArgs {
    /// Immutable Domain claim ID to verify.
    #[arg(value_name = "ID")]
    pub id: String,
    /// Emit the verified Domain claim as a single secret-free JSON value on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = DOMAIN_EXAMPLES)]
pub struct CloudDomainReleaseArgs {
    /// Immutable Domain claim ID to release.
    #[arg(value_name = "ID")]
    pub id: String,
    /// Optional expected current version of the Domain claim to verify before prompting and releasing.
    #[arg(long = "expected-version", value_name = "VERSION")]
    pub expected_version: Option<u64>,
    /// Optional stable request ID (Idempotency-Key) to preserve original request identity on retry.
    #[arg(long = "request-id", value_name = "ID")]
    pub request_id: Option<String>,
    /// Emit the released Domain claim as a single secret-free JSON value on stdout (prompts go to
    /// stderr).
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(
    about = "Inspect, rename, and retire enrolled Endpoints",
    long_about = None,
    before_help = CLOUD_HEADER,
    subcommand_required = true,
    arg_required_else_help = true,
    after_help = CLOUD_EXAMPLES
)]
pub struct CloudEndpointArgs {
    #[command(subcommand)]
    pub command: CloudEndpointSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum CloudEndpointSubcommand {
    /// List enrolled Endpoints for the signed-in account.
    List(CloudJsonArgs),
    /// Show details, full fingerprint, and a copyable local Peer entry for one enrolled Endpoint.
    Show(CloudEndpointShowArgs),
    /// Rename an enrolled Endpoint by immutable ID with an expected version.
    Rename(CloudEndpointRenameArgs),
    /// Permanently retire an enrolled Endpoint by immutable ID after interactive confirmation.
    Retire(CloudEndpointRetireArgs),
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = CLOUD_EXAMPLES)]
pub struct CloudEndpointShowArgs {
    /// Immutable enrolled Endpoint ID.
    #[arg(value_name = "ID")]
    pub id: String,
    /// Emit a single secret-free JSON value on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = CLOUD_EXAMPLES)]
pub struct CloudEndpointRenameArgs {
    /// Immutable enrolled Endpoint ID.
    #[arg(value_name = "ID")]
    pub id: String,
    /// New display name for the Endpoint.
    #[arg(value_name = "NAME")]
    pub name: String,
    /// Expected current version of the Endpoint for optimistic concurrency.
    #[arg(long = "expected-version", value_name = "VERSION")]
    pub expected_version: u64,
    /// Emit the updated Endpoint as a single secret-free JSON value on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = CLOUD_EXAMPLES)]
pub struct CloudEndpointRetireArgs {
    /// Immutable enrolled Endpoint ID to retire.
    #[arg(value_name = "ID")]
    pub id: String,
    /// Optional expected current version to verify before prompting and retiring.
    #[arg(long = "expected-version", value_name = "VERSION")]
    pub expected_version: Option<u64>,
    /// Emit the retired Endpoint as a single secret-free JSON value on stdout (prompts go to
    /// stderr).
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(
    about = "Create, inspect, rename, publish, withdraw, move, suspend, resume, and delete persistent public ingress Gateways",
    long_about = None,
    before_help = CLOUD_HEADER,
    subcommand_required = true,
    arg_required_else_help = true,
    after_help = GATEWAY_EXAMPLES
)]
pub struct CloudGatewayArgs {
    #[command(subcommand)]
    pub command: CloudGatewaySubcommand,
}

#[derive(Debug, Subcommand)]
pub enum CloudGatewaySubcommand {
    /// Create a persistent public ingress Gateway targeting an explicitly selected enrolled Endpoint.
    Create(CloudGatewayCreateArgs),
    /// List persistent public ingress Gateways for the signed-in account.
    List(CloudJsonArgs),
    /// Show details, state, stable address, and target Endpoint identity for one Gateway.
    Show(CloudGatewayShowArgs),
    /// Rename a Gateway by immutable ID with an expected version while preserving its stable address.
    Rename(CloudGatewayRenameArgs),
    /// Publish one hostname (provider name, custom hostname, or single-label wildcard) for an opted-in Service.
    Publish(CloudGatewayPublishArgs),
    /// Withdraw one assigned hostname or literal wildcard pattern by immutable assignment ID.
    Unpublish(CloudGatewayUnpublishArgs),
    /// Move a Gateway to a different enrolled Endpoint while keeping its stable public address.
    Target(CloudGatewayTargetArgs),
    /// Suspend public ingress on a Gateway without changing private calls or private Caller grants.
    Suspend(CloudGatewaySuspendArgs),
    /// Resume public ingress on a suspended Gateway (requires recent verification).
    Resume(CloudGatewayResumeArgs),
    /// Permanently delete a Gateway by immutable ID, expected version, and exact display name.
    Delete(CloudGatewayDeleteArgs),
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = GATEWAY_EXAMPLES)]
pub struct CloudGatewayCreateArgs {
    /// Immutable enrolled Endpoint ID that will receive traffic (never inferred from this machine).
    #[arg(long, value_name = "ID")]
    pub endpoint: String,
    /// Optional display name for the Gateway.
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Optional expected current version of the selected Endpoint for optimistic concurrency.
    #[arg(long = "endpoint-version", value_name = "VERSION")]
    pub endpoint_version: Option<u64>,
    /// Optional stable request ID (Idempotency-Key) to reuse an existing allocation on retry.
    #[arg(long = "request-id", value_name = "ID")]
    pub request_id: Option<String>,
    /// Emit the created or reused Gateway as a single secret-free JSON value on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = GATEWAY_EXAMPLES)]
pub struct CloudGatewayShowArgs {
    /// Immutable Gateway ID.
    #[arg(value_name = "ID")]
    pub id: String,
    /// Emit a single secret-free JSON value on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = GATEWAY_EXAMPLES)]
pub struct CloudGatewayRenameArgs {
    /// Immutable Gateway ID.
    #[arg(value_name = "ID")]
    pub id: String,
    /// New display name for the Gateway.
    #[arg(value_name = "NAME")]
    pub name: String,
    /// Expected current version of the Gateway for optimistic concurrency.
    #[arg(long = "expected-version", value_name = "VERSION")]
    pub expected_version: u64,
    /// Emit the updated Gateway as a single secret-free JSON value on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = GATEWAY_EXAMPLES)]
pub struct CloudGatewayPublishArgs {
    /// Opted-in Service name on the Gateway's target Endpoint.
    #[arg(value_name = "SERVICE")]
    pub service: String,
    /// Optional Gateway ID (auto-selected when the account has a sole Gateway; required when multiple exist).
    #[arg(long, value_name = "ID")]
    pub gateway: Option<String>,
    /// Optional explicit customer hostname or single-label wildcard (omit to publish the provider hostname).
    #[arg(long, value_name = "HOSTNAME")]
    pub hostname: Option<String>,
    /// Whether HTTP requests on port 80 redirect to HTTPS for this hostname.
    #[arg(
        long = "http-redirect",
        value_name = "BOOL",
        default_value_t = true,
        action = ArgAction::Set
    )]
    pub http_redirect: bool,
    /// Optional stable request ID (Idempotency-Key) to reuse the original request identity on retry.
    #[arg(long = "request-id", value_name = "ID")]
    pub request_id: Option<String>,
    /// Emit the published assignment as a single secret-free JSON value on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = GATEWAY_EXAMPLES)]
pub struct CloudGatewayUnpublishArgs {
    /// Exact assigned hostname or literal single-label wildcard pattern to withdraw.
    #[arg(value_name = "HOSTNAME")]
    pub hostname: String,
    /// Optional Gateway ID (auto-selected when the account has a sole Gateway; required when multiple exist).
    #[arg(long, value_name = "ID")]
    pub gateway: Option<String>,
    /// Optional immutable assignment ID to bind a manual retry without replaying against a replacement.
    #[arg(long = "assignment-id", value_name = "ID")]
    pub assignment_id: Option<String>,
    /// Optional stable request ID (Idempotency-Key) to reuse the original request identity on retry.
    #[arg(long = "request-id", value_name = "ID")]
    pub request_id: Option<String>,
    /// Emit the withdrawal result as a single secret-free JSON value on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = GATEWAY_EXAMPLES)]
pub struct CloudGatewayTargetArgs {
    /// Immutable Gateway ID to move.
    #[arg(value_name = "ID")]
    pub id: String,
    /// Immutable enrolled Endpoint ID that will become the new target (never inferred locally).
    #[arg(long, value_name = "ID")]
    pub endpoint: String,
    /// Optional expected current version of the Gateway for optimistic concurrency.
    #[arg(long = "expected-version", value_name = "VERSION")]
    pub expected_version: Option<u64>,
    /// Optional expected current version of the new target Endpoint for optimistic concurrency.
    #[arg(long = "endpoint-version", value_name = "VERSION")]
    pub endpoint_version: Option<u64>,
    /// Optional stable request ID (Idempotency-Key) to reuse the original request identity on retry.
    #[arg(long = "request-id", value_name = "ID")]
    pub request_id: Option<String>,
    /// Emit the move result as a single secret-free JSON value on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = GATEWAY_EXAMPLES)]
pub struct CloudGatewaySuspendArgs {
    /// Immutable Gateway ID to suspend.
    #[arg(value_name = "ID")]
    pub id: String,
    /// Optional expected current version of the Gateway for optimistic concurrency.
    #[arg(long = "expected-version", value_name = "VERSION")]
    pub expected_version: Option<u64>,
    /// Optional stable request ID (Idempotency-Key) to reuse the original request identity on retry.
    #[arg(long = "request-id", value_name = "ID")]
    pub request_id: Option<String>,
    /// Emit the suspension result as a single secret-free JSON value on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = GATEWAY_EXAMPLES)]
pub struct CloudGatewayResumeArgs {
    /// Immutable Gateway ID to resume.
    #[arg(value_name = "ID")]
    pub id: String,
    /// Optional expected current version of the Gateway for optimistic concurrency.
    #[arg(long = "expected-version", value_name = "VERSION")]
    pub expected_version: Option<u64>,
    /// Optional stable request ID (Idempotency-Key) to reuse the original request identity on retry.
    #[arg(long = "request-id", value_name = "ID")]
    pub request_id: Option<String>,
    /// Emit the resume result as a single secret-free JSON value on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = GATEWAY_EXAMPLES)]
pub struct CloudGatewayDeleteArgs {
    /// Immutable Gateway ID to delete.
    #[arg(value_name = "ID")]
    pub id: String,
    /// Optional expected current version of the Gateway for optimistic concurrency.
    #[arg(long = "expected-version", value_name = "VERSION")]
    pub expected_version: Option<u64>,
    /// Optional stable request ID (Idempotency-Key) to reuse the original request identity on retry.
    #[arg(long = "request-id", value_name = "ID")]
    pub request_id: Option<String>,
    /// Emit the deletion result as a single secret-free JSON value on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(
    about = "Inspect, create, and revoke directional Caller grants between enrolled Endpoints",
    long_about = None,
    before_help = CLOUD_HEADER,
    subcommand_required = true,
    arg_required_else_help = true,
    after_help = CLOUD_EXAMPLES
)]
pub struct CloudGrantArgs {
    #[command(subcommand)]
    pub command: CloudGrantSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum CloudGrantSubcommand {
    /// List directional Caller grants for the signed-in account.
    List(CloudGrantListArgs),
    /// Create a directional Caller grant allowing one caller Endpoint to open links to one host Endpoint.
    Create(CloudGrantCreateArgs),
    /// Revoke a directional Caller grant by immutable ID after interactive confirmation.
    Revoke(CloudGrantRevokeArgs),
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = CLOUD_EXAMPLES)]
pub struct CloudGrantListArgs {
    /// Filter by immutable caller Endpoint ID.
    #[arg(long, value_name = "ID")]
    pub caller: Option<String>,
    /// Filter by immutable host Endpoint ID.
    #[arg(long, value_name = "ID")]
    pub host: Option<String>,
    /// Emit a single secret-free JSON value on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = CLOUD_EXAMPLES)]
pub struct CloudGrantCreateArgs {
    /// Immutable caller Endpoint ID that will be allowed to initiate links.
    #[arg(long, value_name = "ID")]
    pub caller: String,
    /// Immutable host Endpoint ID that will receive links from the caller.
    #[arg(long, value_name = "ID")]
    pub host: String,
    /// Optional expected current version of the caller Endpoint for optimistic concurrency.
    #[arg(long = "caller-version", value_name = "VERSION")]
    pub caller_version: Option<u64>,
    /// Optional expected current version of the host Endpoint for optimistic concurrency.
    #[arg(long = "host-version", value_name = "VERSION")]
    pub host_version: Option<u64>,
    /// Optional stable request ID (Idempotency-Key) to preserve original request identity on retry.
    #[arg(long = "request-id", value_name = "ID")]
    pub request_id: Option<String>,
    /// Emit the created or regranted Caller grant as a single secret-free JSON value on stdout
    /// (prompts go to stderr).
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = CLOUD_EXAMPLES)]
pub struct CloudGrantRevokeArgs {
    /// Immutable Caller grant ID to revoke.
    #[arg(value_name = "ID")]
    pub id: String,
    /// Optional expected current version of the grant to verify before prompting and revoking.
    #[arg(long = "expected-version", value_name = "VERSION")]
    pub expected_version: Option<u64>,
    /// Optional stable request ID (Idempotency-Key) to preserve original request identity on retry.
    #[arg(long = "request-id", value_name = "ID")]
    pub request_id: Option<String>,
    /// Emit the revoked Caller grant as a single secret-free JSON value on stdout (prompts go to
    /// stderr).
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(
    about = "Inspect and revoke management sessions",
    long_about = None,
    before_help = CLOUD_HEADER,
    subcommand_required = true,
    arg_required_else_help = true,
    after_help = CLOUD_EXAMPLES
)]
pub struct CloudSessionArgs {
    #[command(subcommand)]
    pub command: CloudSessionSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum CloudSessionSubcommand {
    /// List active management sessions.
    List(CloudJsonArgs),
    /// Revoke a management session by ID.
    Revoke(CloudSessionRevokeArgs),
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = CLOUD_EXAMPLES)]
pub struct CloudSessionRevokeArgs {
    /// Stable management session ID to revoke.
    #[arg(value_name = "ID")]
    pub id: String,
}

#[derive(Debug, Args)]
#[command(before_help = CLOUD_HEADER, after_help = CLOUD_EXAMPLES)]
pub struct CloudLogoutArgs {
    /// Revoke all management sessions instead of only the current session.
    #[arg(long)]
    pub all: bool,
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
    Show(EndpointIdentityShowArgs),
    /// Rotate Endpoint identity.
    Rotate(EndpointIdentityKeyArgs),
}

#[derive(Debug, Args)]
#[command(before_help = IDENTITY_HEADER, after_help = IDENTITY_LEAF_EXAMPLES)]
pub struct EndpointIdentityKeyArgs {
    /// Read and write the Endpoint identity key at this path. Beats RUNEWARP_IDENTITY_KEY and
    /// identity-key in config.toml.
    #[arg(long = "identity-key", value_name = "PATH")]
    pub identity_key: Option<PathBuf>,
}

#[derive(Debug, Args)]
#[command(before_help = IDENTITY_HEADER, after_help = IDENTITY_LEAF_EXAMPLES)]
pub struct EndpointIdentityShowArgs {
    /// Read the Endpoint identity key at this path. Beats RUNEWARP_IDENTITY_KEY and identity-key
    /// in config.toml.
    #[arg(long = "identity-key", value_name = "PATH")]
    pub identity_key: Option<PathBuf>,
    /// Emit offline full identity details as one secret-free JSON object on stdout.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(
    about = "Operate the Relay runtime and setup commands",
    long_about = None,
    before_help = RELAY_HEADER,
    after_help = RELAY_EXAMPLES
)]
pub struct RelayArgs {
    #[arg(
        long = ConfigRole::Relay.items().flag(),
        value_name = ConfigRole::Relay.items().value_name,
        help = ConfigRole::Relay.items().help,
        help_heading = ConfigRole::Relay.items().group.heading()
    )]
    pub tunnels: Vec<String>,
    #[command(flatten)]
    pub keys: KeyFlags<RelayKeys>,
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
    /// Write the self-signed certificate PEM to this path. Beats RUNEWARP_RELAY_CERT_FILE and
    /// cert-file from relay.toml.
    #[arg(long = "cert-file", value_name = "PATH")]
    pub cert_file: Option<PathBuf>,
    /// Write the private key PEM to this path. Beats RUNEWARP_RELAY_KEY_FILE and key-file
    /// from relay.toml.
    #[arg(long = "key-file", value_name = "PATH")]
    pub key_file: Option<PathBuf>,
}
