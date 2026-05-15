use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, UNIX_EPOCH};

use packet_analyzer_rust::decoder::summary::{
    Endpoint as SummaryEndpoint, NetworkKind, PacketSummary, TransportKind,
};
use packet_analyzer_rust::decoder::transport::TcpFlags;
use packet_analyzer_rust::models::flow::{Endpoint, FlowDirection, FlowKey};
use packet_analyzer_rust::models::protocol::TransportProtocol;
use packet_analyzer_rust::session::table::{PacketObservation, SessionTable};
use packet_analyzer_rust::session::tcp::TcpState;

#[test]
fn canonical_flow_key_matches_reverse_direction() {
    let a = endpoint(192, 168, 1, 10, 50000);
    let b = endpoint(10, 0, 0, 5, 443);

    let (forward, forward_dir) = FlowKey::canonical(a.clone(), b.clone(), TransportProtocol::Tcp);
    let (reverse, reverse_dir) = FlowKey::canonical(b, a, TransportProtocol::Tcp);

    assert_eq!(forward, reverse);
    assert_eq!(forward_dir, FlowDirection::UpperToLower);
    assert_eq!(reverse_dir, FlowDirection::LowerToUpper);
}

#[test]
fn session_table_tracks_bidirectional_packets_as_one_flow() {
    let mut table = SessionTable::default();
    let first = tcp_summary(192, 168, 1, 10, 50000, 10, 0, 0, 5, 443);
    let second = tcp_summary(10, 0, 0, 5, 443, 192, 168, 1, 10, 50000);

    table.update(&first, observation(TcpFlags::SYN, 0));
    table.update(&second, observation(TcpFlags::SYN | TcpFlags::ACK, 1));

    assert_eq!(table.len(), 1);
    let state = table
        .update(&first, observation(TcpFlags::ACK, 2))
        .expect("flow state");

    assert_eq!(state.packets, 3);
    assert_eq!(state.bytes, 162);
    assert_eq!(state.tcp.unwrap().state, TcpState::Established);
}

#[test]
fn cleanup_removes_idle_flows() {
    let mut table = SessionTable::default();
    let summary = tcp_summary(192, 168, 1, 10, 50000, 10, 0, 0, 5, 443);

    table.update(&summary, observation(TcpFlags::SYN, 0));
    let removed = table.cleanup_idle(
        UNIX_EPOCH + Duration::from_secs(60),
        Duration::from_secs(30),
    );

    assert_eq!(removed, 1);
    assert!(table.is_empty());
}

fn endpoint(a: u8, b: u8, c: u8, d: u8, port: u16) -> Endpoint {
    Endpoint {
        address: IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
        port,
    }
}

#[allow(clippy::too_many_arguments)]
fn tcp_summary(
    src_a: u8,
    src_b: u8,
    src_c: u8,
    src_d: u8,
    src_port: u16,
    dst_a: u8,
    dst_b: u8,
    dst_c: u8,
    dst_d: u8,
    dst_port: u16,
) -> PacketSummary {
    PacketSummary {
        network: NetworkKind::Ipv4,
        transport: Some(TransportKind::Tcp),
        source: Some(SummaryEndpoint {
            address: IpAddr::V4(Ipv4Addr::new(src_a, src_b, src_c, src_d)),
            port: Some(src_port),
        }),
        destination: Some(SummaryEndpoint {
            address: IpAddr::V4(Ipv4Addr::new(dst_a, dst_b, dst_c, dst_d)),
            port: Some(dst_port),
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
