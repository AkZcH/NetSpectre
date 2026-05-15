use tracing_subscriber::EnvFilter;

use crate::error::{NetSpectreError, Result};

pub fn init(verbose: bool) -> Result<()> {
    let default_filter = if verbose {
        "netspectre=debug"
    } else {
        "netspectre=info"
    };

    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(default_filter))
        .map_err(|err| NetSpectreError::Telemetry(err.to_string()))?;

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .try_init()
        .map_err(|err| NetSpectreError::Telemetry(err.to_string()))
}
