use std::net::Ipv6Addr;

use super::ipv4::IpProtocol;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Packet<'a> {
    pub source: Ipv6Addr,
    pub destination: Ipv6Addr,
    pub next_header: IpProtocol,
    pub hop_limit: u8,
    pub payload_len: usize,
    pub payload: &'a [u8],
}

use super::error::{require_len, DecodeError, DecodeResult};
use super::util::read_u16;

pub const IPV6_HEADER_LEN: usize = 40;

pub fn decode(data: &[u8]) -> DecodeResult<Ipv6Packet<'_>> {
    require_len("IPv6", data, IPV6_HEADER_LEN)?;

    let version = data[0] >> 4;
    if version != 6 {
        return Err(DecodeError::InvalidIpv6Version(version));
    }

    let payload_len = usize::from(read_u16(data, 4));
    require_len("IPv6 payload", data, IPV6_HEADER_LEN + payload_len)?;

    Ok(Ipv6Packet {
        source: Ipv6Addr::from(read_array::<16>(data, 8)),
        destination: Ipv6Addr::from(read_array::<16>(data, 24)),
        next_header: IpProtocol::from(data[6]),
        hop_limit: data[7],
        payload_len,
        payload: &data[IPV6_HEADER_LEN..IPV6_HEADER_LEN + payload_len],
    })
}

fn read_array<const N: usize>(data: &[u8], offset: usize) -> [u8; N] {
    data[offset..offset + N]
        .try_into()
        .expect("validated fixed-size field")
}
