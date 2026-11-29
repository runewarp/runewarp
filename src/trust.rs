use std::path::PathBuf;

/// Trust roots used when authenticating a Relay Tunnel listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayTrust {
    System,
    CaFile(PathBuf),
}

/// Trust roots used when authenticating the Control API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlTrust {
    System,
    CaFile(PathBuf),
}

impl From<RelayTrust> for ControlTrust {
    fn from(trust: RelayTrust) -> Self {
        match trust {
            RelayTrust::System => Self::System,
            RelayTrust::CaFile(path) => Self::CaFile(path),
        }
    }
}
