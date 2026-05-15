use std::collections::HashMap;
use std::time::{Duration, SystemTime};

use crate::decoder::summary::{Endpoint as SummaryEndpoint, PacketSummary, TransportKind};
use crate::decoder::transport::TcpFlags;
use crate::models::flow::{Endpoint, FlowDirection, FlowKey};
use crate::models::protocol::TransportProtocol;

use super::tcp::{TcpState, TcpTracker};

#[derive(Debug, Default)]
pub struct SessionTable {
    flows: HashMap<FlowKey, FlowState>,
}

#[derive(Debug, Clone)]
pub struct FlowState {
    pub key: FlowKey,
    pub packets: u64,
    pub bytes: u64,
    pub first_seen: SystemTime,
    pub last_seen: SystemTime,
    pub tcp: Option<TcpTracker>,
    pub lower_to_upper_packets: u64,
    pub upper_to_lower_packets: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct PacketObservation {
    pub timestamp: SystemTime,
    pub bytes: usize,
    pub tcp_flags: Option<TcpFlags>,
}

impl SessionTable {
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub fn update(
        &mut self,
        summary: &PacketSummary,
        observation: PacketObservation,
    ) -> Option<&FlowState> {
        let (key, direction) = flow_key_from_summary(summary)?;
        let state = self.flows.entry(key.clone()).or_insert_with(|| FlowState {
            key,
            packets: 0,
            bytes: 0,
            first_seen: observation.timestamp,
            last_seen: observation.timestamp,
            tcp: (summary.transport == Some(TransportKind::Tcp)).then(TcpTracker::default),
            lower_to_upper_packets: 0,
            upper_to_lower_packets: 0,
        });

        state.packets += 1;
        state.bytes += observation.bytes as u64;
        state.last_seen = observation.timestamp;
        match direction {
            FlowDirection::LowerToUpper => state.lower_to_upper_packets += 1,
            FlowDirection::UpperToLower => state.upper_to_lower_packets += 1,
        }

        if let (Some(tracker), Some(flags)) = (&mut state.tcp, observation.tcp_flags) {
            tracker.observe(direction, flags);
        }

        Some(state)
    }

    pub fn get(&self, key: &FlowKey) -> Option<&FlowState> {
        self.flows.get(key)
    }

    pub fn active_flows(&self) -> usize {
        self.flows
            .values()
            .filter(|flow| flow.tcp.map(|tcp| tcp.state) != Some(TcpState::Closed))
            .count()
    }

    pub fn cleanup_idle(&mut self, now: SystemTime, idle: Duration) -> usize {
        let before = self.flows.len();
        self.flows.retain(|_, flow| {
            now.duration_since(flow.last_seen)
                .map(|age| age <= idle)
                .unwrap_or(true)
        });
        before - self.flows.len()
    }

    pub fn flows(&self) -> impl Iterator<Item = &FlowState> {
        self.flows.values()
    }
}

fn flow_key_from_summary(summary: &PacketSummary) -> Option<(FlowKey, FlowDirection)> {
    let source = endpoint_from_summary(summary.source.as_ref()?)?;
    let destination = endpoint_from_summary(summary.destination.as_ref()?)?;
    let protocol = transport_protocol(summary.transport?)?;
    Some(FlowKey::canonical(source, destination, protocol))
}

fn endpoint_from_summary(endpoint: &SummaryEndpoint) -> Option<Endpoint> {
    Some(Endpoint {
        address: endpoint.address,
        port: endpoint.port?,
    })
}

fn transport_protocol(transport: TransportKind) -> Option<TransportProtocol> {
    Some(match transport {
        TransportKind::Tcp => TransportProtocol::Tcp,
        TransportKind::Udp => TransportProtocol::Udp,
        TransportKind::Icmp => TransportProtocol::Icmp,
        TransportKind::Other(value) => TransportProtocol::Other(value),
    })
}
