use thiserror::Error;

pub type Result<T> = std::result::Result<T, NetSpectreError>;

#[derive(Debug, Error)]
pub enum NetSpectreError {
    #[error("feature is not implemented yet: {0}")]
    NotImplemented(&'static str),

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("PCAP error: {0}")]
    PcapFile(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[cfg(feature = "live-capture")]
    #[error("packet capture error: {0}")]
    Pcap(#[from] pcap::Error),

    #[error("logging setup failed: {0}")]
    Telemetry(String),
}
