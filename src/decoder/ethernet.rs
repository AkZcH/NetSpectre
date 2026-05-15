use crate::models::address::MacAddress;

use super::error::{require_len, DecodeResult};
use super::util::read_u16;

pub const ETHERNET_HEADER_LEN: usize = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthernetFrame<'a> {
    pub source: MacAddress,
    pub destination: MacAddress,
    pub ether_type: EtherType,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtherType {
    Ipv4,
    Ipv6,
    Arp,
    Other(u16),
}

pub fn decode(data: &[u8]) -> DecodeResult<EthernetFrame<'_>> {
    require_len("Ethernet", data, ETHERNET_HEADER_LEN)?;

    let destination = MacAddress(data[0..6].try_into().expect("validated MAC length"));
    let source = MacAddress(data[6..12].try_into().expect("validated MAC length"));
    let ether_type = EtherType::from(read_u16(data, 12));

    Ok(EthernetFrame {
        source,
        destination,
        ether_type,
        payload: &data[ETHERNET_HEADER_LEN..],
    })
}

impl From<u16> for EtherType {
    fn from(value: u16) -> Self {
        match value {
            0x0800 => Self::Ipv4,
            0x86DD => Self::Ipv6,
            0x0806 => Self::Arp,
            other => Self::Other(other),
        }
    }
}
