//! Loads a Relay config for a test that starts the Relay in its own process.

use std::path::Path;

use runewarp::{ConfigFileError, RelayConfig};

/// [`runewarp::load_relay_config`], with the transport keys beside the config file rather than in
/// the data directory of whoever runs the tests.
pub fn load_relay_config(path: &Path) -> Result<RelayConfig, ConfigFileError> {
    let mut config = runewarp::load_relay_config(path)?;
    config.transport_key_file = path.with_file_name("relay-transport.key");
    Ok(config)
}
