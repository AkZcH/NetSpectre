use std::net::{IpAddr, Ipv4Addr};

use packet_analyzer_rust::decoder::summary::{Endpoint, NetworkKind, PacketSummary, TransportKind};
use packet_analyzer_rust::stats::engine::TrafficStats;

#[test]
fn aggregates_protocol_counts_and_bytes() {
    let mut stats = TrafficStats::default();

    stats.observe_decoded(&summary(TransportKind::Tcp, 443, 50), true);
    stats.observe_decoded(&summary(TransportKind::Udp, 53, 60), false);
    stats.observe_malformed(12);

    let summary = stats.summary();
    assert_eq!(summary.total_packets, 3);
    assert_eq!(summary.total_bytes, 122);
    assert_eq!(summary.decoded_packets, 2);
    assert_eq!(summary.displayed_packets, 1);
    assert_eq!(summary.malformed_packets, 1);
    assert_eq!(summary.tcp_packets, 1);
    assert_eq!(summary.udp_packets, 1);
}

#[test]
fn ranks_top_talkers_by_count() {
    let mut stats = TrafficStats::default();
    let first = summary(TransportKind::Tcp, 443, 50);
    let second = summary(TransportKind::Udp, 53, 60);

    stats.observe_decoded(&first, true);
    stats.observe_decoded(&first, true);
    stats.observe_decoded(&second, true);

    let summary = stats.summary();
    assert_eq!(summary.top_talkers[0].count, 2);
    assert!(summary.top_talkers[0].item.contains(":443"));
}

fn summary(transport: TransportKind, src_port: u16, bytes: usize) -> PacketSummary {
    PacketSummary {
        network: NetworkKind::Ipv4,
        transport: Some(transport),
        source: Some(Endpoint {
            address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            port: Some(src_port),
        }),
        destination: Some(Endpoint {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            port: Some(50000),
        }),
        captured_len: bytes,
    }
}
