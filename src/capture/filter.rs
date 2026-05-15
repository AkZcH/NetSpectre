use std::collections::HashSet;
use std::net::IpAddr;

use crate::cli::FilterArgs;
use crate::decoder::summary::{PacketSummary, TransportKind};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterSpec {
    transports: HashSet<TransportKind>,
    ports: HashSet<u16>,
    hosts: HashSet<IpAddr>,
}

impl FilterSpec {
    pub fn from_args(args: &FilterArgs) -> Self {
        let mut transports = HashSet::new();
        if args.tcp {
            transports.insert(TransportKind::Tcp);
        }
        if args.udp {
            transports.insert(TransportKind::Udp);
        }
        if args.icmp {
            transports.insert(TransportKind::Icmp);
        }

        Self {
            transports,
            ports: args.port.iter().copied().collect(),
            hosts: args.host.iter().copied().collect(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.transports.is_empty() && self.ports.is_empty() && self.hosts.is_empty()
    }

    pub fn matches(&self, summary: &PacketSummary) -> bool {
        if self.is_empty() {
            return true;
        }

        self.matches_transport(summary) && self.matches_port(summary) && self.matches_host(summary)
    }

    fn matches_transport(&self, summary: &PacketSummary) -> bool {
        self.transports.is_empty()
            || summary
                .transport
                .is_some_and(|transport| self.transports.contains(&transport))
    }

    fn matches_port(&self, summary: &PacketSummary) -> bool {
        self.ports.is_empty()
            || endpoint_port_matches(summary.source.as_ref(), &self.ports)
            || endpoint_port_matches(summary.destination.as_ref(), &self.ports)
    }

    fn matches_host(&self, summary: &PacketSummary) -> bool {
        self.hosts.is_empty()
            || endpoint_host_matches(summary.source.as_ref(), &self.hosts)
            || endpoint_host_matches(summary.destination.as_ref(), &self.hosts)
    }
}

fn endpoint_port_matches(
    endpoint: Option<&crate::decoder::summary::Endpoint>,
    ports: &HashSet<u16>,
) -> bool {
    endpoint
        .and_then(|endpoint| endpoint.port)
        .is_some_and(|port| ports.contains(&port))
}

fn endpoint_host_matches(
    endpoint: Option<&crate::decoder::summary::Endpoint>,
    hosts: &HashSet<IpAddr>,
) -> bool {
    endpoint.is_some_and(|endpoint| hosts.contains(&endpoint.address))
}
