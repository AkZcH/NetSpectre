use std::net::{IpAddr, Ipv4Addr};

use packet_analyzer_rust::capture::filter::FilterSpec;
use packet_analyzer_rust::cli::FilterArgs;
use packet_analyzer_rust::decoder::summary::{Endpoint, NetworkKind, PacketSummary, TransportKind};

#[test]
fn empty_filter_matches_everything() {
    let filter = FilterSpec::default();
    assert!(filter.matches(&tcp_summary()));
}

#[test]
fn protocol_filter_matches_selected_transport() {
    let filter = FilterSpec::from_args(&FilterArgs {
        tcp: true,
        ..FilterArgs::default()
    });

    assert!(filter.matches(&tcp_summary()));
    assert!(!filter.matches(&udp_summary()));
}

#[test]
fn repeated_protocol_filters_are_or() {
    let filter = FilterSpec::from_args(&FilterArgs {
        tcp: true,
        udp: true,
        ..FilterArgs::default()
    });

    assert!(filter.matches(&tcp_summary()));
    assert!(filter.matches(&udp_summary()));
}

#[test]
fn different_filter_categories_are_and() {
    let filter = FilterSpec::from_args(&FilterArgs {
        tcp: true,
        port: vec![53],
        ..FilterArgs::default()
    });

    assert!(!filter.matches(&tcp_summary()));
    assert!(!filter.matches(&udp_summary()));
}

#[test]
fn port_filter_checks_both_endpoints() {
    let filter = FilterSpec::from_args(&FilterArgs {
        port: vec![443],
        ..FilterArgs::default()
    });

    assert!(filter.matches(&tcp_summary()));
}

#[test]
fn host_filter_checks_both_endpoints() {
    let filter = FilterSpec::from_args(&FilterArgs {
        host: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
        ..FilterArgs::default()
    });

    assert!(filter.matches(&tcp_summary()));
}

fn tcp_summary() -> PacketSummary {
    summary(TransportKind::Tcp, 192, 168, 1, 10, 443, 10, 0, 0, 5, 51234)
}

fn udp_summary() -> PacketSummary {
    summary(TransportKind::Udp, 192, 168, 1, 10, 5353, 10, 0, 0, 5, 53)
}

#[allow(clippy::too_many_arguments)]
fn summary(
    transport: TransportKind,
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
        transport: Some(transport),
        source: Some(Endpoint {
            address: IpAddr::V4(Ipv4Addr::new(src_a, src_b, src_c, src_d)),
            port: Some(src_port),
        }),
        destination: Some(Endpoint {
            address: IpAddr::V4(Ipv4Addr::new(dst_a, dst_b, dst_c, dst_d)),
            port: Some(dst_port),
        }),
        captured_len: 54,
    }
}
