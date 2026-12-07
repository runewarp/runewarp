use std::path::PathBuf;

pub use super::preparation::relay::{RelayRuntimeArgs, SelectedRelayConfig};
pub use super::{
    ConfigFileError, RelayCertificateConfig, RelayConfig, RelayConfigResolutionError,
    RelayTunnelConfig, load_relay_config, resolve_relay_cert_file,
    resolve_relay_cert_file_from_config, resolve_relay_cert_hostname,
    resolve_relay_hostname_from_config, resolve_relay_key_file, resolve_relay_key_file_from_config,
    resolve_selected_relay_config,
};

pub fn resolve_relay_config_from_cli(
    config: Option<PathBuf>,
    runtime: RelayRuntimeArgs,
) -> Result<RelayConfig, RelayConfigResolutionError> {
    super::resolve_relay_config_from_cli(config, runtime)
}
