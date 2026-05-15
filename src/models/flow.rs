use std::cmp::Ordering;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::protocol::TransportProtocol;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Endpoint {
    pub address: IpAddr,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlowKey {
    pub lower: Endpoint,
    pub upper: Endpoint,
    pub protocol: TransportProtocol,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowDirection {
    LowerToUpper,
    UpperToLower,
}

impl FlowKey {
    pub fn canonical(
        source: Endpoint,
        destination: Endpoint,
        protocol: TransportProtocol,
    ) -> (Self, FlowDirection) {
        match source.cmp(&destination) {
            Ordering::Less | Ordering::Equal => (
                Self {
                    lower: source,
                    upper: destination,
                    protocol,
                },
                FlowDirection::LowerToUpper,
            ),
            Ordering::Greater => (
                Self {
                    lower: destination,
                    upper: source,
                    protocol,
                },
                FlowDirection::UpperToLower,
            ),
        }
    }
}
