use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Packet<'a> {
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    pub protocol: IpProtocol,
    pub ttl: u8,
    pub header_len: usize,
    pub total_len: usize,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpProtocol {
    Icmp,
    Tcp,
    Udp,
    Other(u8),
}

use super::error::{require_len, DecodeError, DecodeResult};
use super::util::read_u16;

pub const IPV4_MIN_HEADER_LEN: usize = 20;

pub fn decode(data: &[u8]) -> DecodeResult<Ipv4Packet<'_>> {
    require_len("IPv4", data, IPV4_MIN_HEADER_LEN)?;

    let version = data[0] >> 4;
    if version != 4 {
        return Err(DecodeError::InvalidIpv4Version(version));
    }

    let header_len = usize::from(data[0] & 0x0f) * 4;
    if header_len < IPV4_MIN_HEADER_LEN {
        return Err(DecodeError::InvalidIpv4HeaderLength(header_len));
    }
    require_len("IPv4", data, header_len)?;

    let total_len = usize::from(read_u16(data, 2));
    if total_len < header_len {
        return Err(DecodeError::InvalidIpv4TotalLength(total_len));
    }
    require_len("IPv4 payload", data, total_len)?;

    let flags_fragment = read_u16(data, 6);
    let more_fragments = (flags_fragment & 0x2000) != 0;
    let fragment_offset = flags_fragment & 0x1fff;
    if more_fragments || fragment_offset != 0 {
        return Err(DecodeError::Ipv4Fragmented);
    }

    Ok(Ipv4Packet {
        source: Ipv4Addr::new(data[12], data[13], data[14], data[15]),
        destination: Ipv4Addr::new(data[16], data[17], data[18], data[19]),
        protocol: IpProtocol::from(data[9]),
        ttl: data[8],
        header_len,
        total_len,
        payload: &data[header_len..total_len],
    })
}

impl From<u8> for IpProtocol {
    fn from(value: u8) -> Self {
        match value {
            1 | 58 => Self::Icmp,
            6 => Self::Tcp,
            17 => Self::Udp,
            other => Self::Other(other),
        }
    }
}

impl IpProtocol {
    pub fn number(self) -> u8 {
        match self {
            Self::Icmp => 1,
            Self::Tcp => 6,
            Self::Udp => 17,
            Self::Other(value) => value,
        }
    }
}
