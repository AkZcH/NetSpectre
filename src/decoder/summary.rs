use std::fmt;
use std::net::IpAddr;

use super::event::decode_ethernet_packet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketSummary {
    pub network: NetworkKind,
    pub transport: Option<TransportKind>,
    pub source: Option<Endpoint>,
    pub destination: Option<Endpoint>,
    pub captured_len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkKind {
    Ipv4,
    Ipv6,
    Arp,
    Other(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportKind {
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub address: IpAddr,
    pub port: Option<u16>,
}

pub fn summarize_ethernet_packet(data: &[u8]) -> Option<PacketSummary> {
    decode_ethernet_packet(data)
        .ok()
        .flatten()
        .map(|decoded| decoded.summary)
}

impl fmt::Display for PacketSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}]", self.network)?;
        if let Some(transport) = self.transport {
            write!(f, "[{transport}]")?;
        }

        match (&self.source, &self.destination) {
            (Some(source), Some(destination)) => {
                write!(f, "\n{source} -> {destination}")?;
            }
            _ => {
                write!(f, "\n{} bytes captured", self.captured_len)?;
            }
        }

        Ok(())
    }
}

impl fmt::Display for NetworkKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4 => write!(f, "IPv4"),
            Self::Ipv6 => write!(f, "IPv6"),
            Self::Arp => write!(f, "ARP"),
            Self::Other(value) => write!(f, "EtherType 0x{value:04x}"),
        }
    }
}

impl fmt::Display for TransportKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => write!(f, "TCP"),
            Self::Udp => write!(f, "UDP"),
            Self::Icmp => write!(f, "ICMP"),
            Self::Other(value) => write!(f, "Protocol {value}"),
        }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.port {
            Some(port) => write!(f, "{}:{port}", self.address),
            None => write!(f, "{}", self.address),
        }
    }
}
