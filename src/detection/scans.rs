use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use crate::models::flow::FlowDirection;
use crate::models::protocol::TransportProtocol;
use crate::session::table::{FlowState, SessionTable};
use crate::session::tcp::TcpState;

use super::alert::Alert;
use super::rules::DetectionRules;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanSignal {
    SynWithoutCompletion,
    MultipleDestinationPorts,
}

pub fn detect_scans(sessions: &SessionTable, rules: &DetectionRules) -> Vec<Alert> {
    let mut alerts = Vec::new();

    if rules.enable_syn_scan {
        alerts.extend(detect_syn_scans(sessions, rules.syn_scan_threshold));
    }

    if rules.enable_port_scan {
        alerts.extend(detect_port_scans(sessions, rules.port_scan_threshold));
    }

    alerts
}

fn detect_syn_scans(sessions: &SessionTable, threshold: usize) -> Vec<Alert> {
    if threshold == 0 {
        return Vec::new();
    }

    let mut counts: HashMap<IpAddr, usize> = HashMap::new();
    for flow in sessions.flows() {
        if flow.key.protocol != TransportProtocol::Tcp {
            continue;
        }

        let Some(tcp) = flow.tcp else {
            continue;
        };

        if matches!(tcp.state, TcpState::SynSeen | TcpState::SynAckSeen) {
            let source = likely_source(flow);
            *counts.entry(source).or_default() += 1;
        }
    }

    counts
        .into_iter()
        .filter(|(_, count)| *count >= threshold)
        .map(|(source, count)| Alert {
            kind: "syn-scan".to_string(),
            detail: format!("{source} has {count} incomplete TCP handshakes"),
        })
        .collect()
}

fn detect_port_scans(sessions: &SessionTable, threshold: usize) -> Vec<Alert> {
    if threshold == 0 {
        return Vec::new();
    }

    let mut ports_by_source: HashMap<IpAddr, HashSet<u16>> = HashMap::new();
    for flow in sessions.flows() {
        if flow.key.protocol != TransportProtocol::Tcp {
            continue;
        }

        let source = likely_source(flow);
        let destination_port = likely_destination_port(flow);
        ports_by_source
            .entry(source)
            .or_default()
            .insert(destination_port);
    }

    ports_by_source
        .into_iter()
        .filter(|(_, ports)| ports.len() >= threshold)
        .map(|(source, ports)| Alert {
            kind: "port-scan".to_string(),
            detail: format!(
                "{source} contacted {} distinct TCP destination ports",
                ports.len()
            ),
        })
        .collect()
}

fn likely_source(flow: &FlowState) -> IpAddr {
    if let Some(direction) = flow.tcp.and_then(|tcp| tcp.initiator()) {
        return endpoint_for_direction(flow, direction).address;
    }

    if flow.lower_to_upper_packets >= flow.upper_to_lower_packets {
        flow.key.lower.address
    } else {
        flow.key.upper.address
    }
}

fn likely_destination_port(flow: &FlowState) -> u16 {
    if let Some(direction) = flow.tcp.and_then(|tcp| tcp.initiator()) {
        return endpoint_for_opposite_direction(flow, direction).port;
    }

    if flow.lower_to_upper_packets >= flow.upper_to_lower_packets {
        flow.key.upper.port
    } else {
        flow.key.lower.port
    }
}

fn endpoint_for_direction(
    flow: &FlowState,
    direction: FlowDirection,
) -> &crate::models::flow::Endpoint {
    match direction {
        FlowDirection::LowerToUpper => &flow.key.lower,
        FlowDirection::UpperToLower => &flow.key.upper,
    }
}

fn endpoint_for_opposite_direction(
    flow: &FlowState,
    direction: FlowDirection,
) -> &crate::models::flow::Endpoint {
    match direction {
        FlowDirection::LowerToUpper => &flow.key.upper,
        FlowDirection::UpperToLower => &flow.key.lower,
    }
}
