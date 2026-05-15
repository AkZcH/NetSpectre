use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, UNIX_EPOCH};

use packet_analyzer_rust::decoder::summary::{
    Endpoint as SummaryEndpoint, NetworkKind, PacketSummary, TransportKind,
};
use packet_analyzer_rust::decoder::transport::TcpFlags;
use packet_analyzer_rust::detection::rules::DetectionRules;
use packet_analyzer_rust::detection::scans::detect_scans;
use packet_analyzer_rust::session::table::{PacketObservation, SessionTable};

#[test]
fn detects_syn_scan_from_incomplete_handshakes() {
    let mut sessions = SessionTable::default();

    for port in 80..85 {
        sessions.update(
            &tcp_summary(ip(192, 168, 1, 10), 51000 + port, ip(10, 0, 0, 5), port),
            observation(TcpFlags::SYN, u64::from(port)),
        );
    }

    let alerts = detect_scans(
        &sessions,
        &DetectionRules {
            syn_scan_threshold: 5,
            port_scan_threshold: 10,
            ..DetectionRules::default()
        },
    );

    assert!(alerts.iter().any(|alert| alert.kind == "syn-scan"));
    assert!(alerts
        .iter()
        .any(|alert| alert.detail.contains("192.168.1.10")));
}

#[test]
fn established_handshake_does_not_trigger_syn_scan() {
    let mut sessions = SessionTable::default();
    let client = ip(192, 168, 1, 10);
    let server = ip(10, 0, 0, 5);

    sessions.update(
        &tcp_summary(client, 51000, server, 443),
        observation(TcpFlags::SYN, 0),
    );
    sessions.update(
        &tcp_summary(server, 443, client, 51000),
        observation(TcpFlags::SYN | TcpFlags::ACK, 1),
    );
    sessions.update(
        &tcp_summary(client, 51000, server, 443),
        observation(TcpFlags::ACK, 2),
    );

    let alerts = detect_scans(
        &sessions,
        &DetectionRules {
            syn_scan_threshold: 1,
            port_scan_threshold: 10,
            ..DetectionRules::default()
        },
    );

    assert!(!alerts.iter().any(|alert| alert.kind == "syn-scan"));
}

#[test]
fn detects_port_scan_from_distinct_destination_ports() {
    let mut sessions = SessionTable::default();
    let client = ip(192, 168, 1, 10);
    let server = ip(10, 0, 0, 5);

    for port in [22, 80, 443, 8080] {
        sessions.update(
            &tcp_summary(client, 52000 + port, server, port),
            observation(TcpFlags::SYN, u64::from(port)),
        );
    }

    let alerts = detect_scans(
        &sessions,
        &DetectionRules {
            syn_scan_threshold: 10,
            port_scan_threshold: 4,
            ..DetectionRules::default()
        },
    );

    assert!(alerts.iter().any(|alert| alert.kind == "port-scan"));
    assert!(alerts
        .iter()
        .any(|alert| alert.detail.contains("4 distinct TCP destination ports")));
}

fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn tcp_summary(
    source: IpAddr,
    source_port: u16,
    destination: IpAddr,
    destination_port: u16,
) -> PacketSummary {
    PacketSummary {
        network: NetworkKind::Ipv4,
        transport: Some(TransportKind::Tcp),
        source: Some(SummaryEndpoint {
            address: source,
            port: Some(source_port),
        }),
        destination: Some(SummaryEndpoint {
            address: destination,
            port: Some(destination_port),
        }),
        captured_len: 54,
    }
}

fn observation(flags: u8, seconds: u64) -> PacketObservation {
    PacketObservation {
        timestamp: UNIX_EPOCH + Duration::from_secs(seconds),
        bytes: 54,
        tcp_flags: Some(TcpFlags { bits: flags }),
    }
}
