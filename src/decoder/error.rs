use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DecodeError {
    #[error("{layer} header is truncated: needed at least {needed} bytes, got {actual}")]
    Truncated {
        layer: &'static str,
        needed: usize,
        actual: usize,
    },

    #[error("invalid IPv4 version: {0}")]
    InvalidIpv4Version(u8),

    #[error("invalid IPv4 header length: {0} bytes")]
    InvalidIpv4HeaderLength(usize),

    #[error("invalid IPv4 total length: {0} bytes")]
    InvalidIpv4TotalLength(usize),

    #[error("IPv4 fragments are not decoded yet")]
    Ipv4Fragmented,

    #[error("invalid IPv6 version: {0}")]
    InvalidIpv6Version(u8),

    #[error("invalid TCP header length: {0} bytes")]
    InvalidTcpHeaderLength(usize),

    #[error("invalid UDP length: {0} bytes")]
    InvalidUdpLength(usize),
}

pub type DecodeResult<T> = Result<T, DecodeError>;

pub(crate) fn require_len(layer: &'static str, data: &[u8], needed: usize) -> DecodeResult<()> {
    if data.len() < needed {
        return Err(DecodeError::Truncated {
            layer,
            needed,
            actual: data.len(),
        });
    }

    Ok(())
}
