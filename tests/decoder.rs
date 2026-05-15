use packet_analyzer_rust::decoder::error::DecodeError;
use packet_analyzer_rust::decoder::{ethernet, icmp, ipv4, ipv6, summary, transport};

#[test]
fn decodes_ethernet_ipv4_tcp_packet() {
    let packet = ethernet_ipv4_tcp_packet();
    let frame = ethernet::decode(&packet).expect("ethernet frame");
    assert_eq!(frame.source.to_string(), "00:11:22:33:44:55");
    assert_eq!(frame.destination.to_string(), "aa:bb:cc:dd:ee:ff");
    assert_eq!(frame.ether_type, ethernet::EtherType::Ipv4);

    let ip = ipv4::decode(frame.payload).expect("ipv4 packet");
    assert_eq!(ip.source.to_string(), "192.168.1.10");
    assert_eq!(ip.destination.to_string(), "10.0.0.5");
    assert_eq!(ip.protocol, ipv4::IpProtocol::Tcp);
    assert_eq!(ip.ttl, 64);

    let tcp = transport::decode_tcp(ip.payload).expect("tcp segment");
    assert_eq!(tcp.source_port, 443);
    assert_eq!(tcp.destination_port, 51234);
    assert!(tcp.flags.contains(transport::TcpFlags::SYN));
}

#[test]
fn summarizes_ipv4_tcp_packet() {
    let packet = ethernet_ipv4_tcp_packet();
    let decoded = summary::summarize_ethernet_packet(&packet).expect("summary");

    assert_eq!(decoded.network, summary::NetworkKind::Ipv4);
    assert_eq!(decoded.transport, Some(summary::TransportKind::Tcp));
    assert_eq!(decoded.source.unwrap().to_string(), "192.168.1.10:443");
    assert_eq!(decoded.destination.unwrap().to_string(), "10.0.0.5:51234");
}

#[test]
fn rejects_truncated_ethernet() {
    let err = ethernet::decode(&[0u8; 8]).expect_err("truncated ethernet");
    assert_eq!(
        err,
        DecodeError::Truncated {
            layer: "Ethernet",
            needed: 14,
            actual: 8,
        }
    );
}

#[test]
fn rejects_invalid_ipv4_header_length() {
    let mut data = [0u8; 20];
    data[0] = 0x44;

    let err = ipv4::decode(&data).expect_err("invalid IHL");
    assert_eq!(err, DecodeError::InvalidIpv4HeaderLength(16));
}

#[test]
fn rejects_ipv4_fragments_for_now() {
    let mut data = minimal_ipv4_header(6, 20);
    data[6] = 0x20;

    let err = ipv4::decode(&data).expect_err("fragmented IPv4");
    assert_eq!(err, DecodeError::Ipv4Fragmented);
}

#[test]
fn decodes_ipv6_udp_packet() {
    let packet = ipv6_udp_packet();
    let ip = ipv6::decode(&packet).expect("ipv6 packet");
    assert_eq!(ip.source.to_string(), "2001:db8::1");
    assert_eq!(ip.destination.to_string(), "2001:db8::2");
    assert_eq!(ip.next_header, ipv4::IpProtocol::Udp);

    let udp = transport::decode_udp(ip.payload).expect("udp datagram");
    assert_eq!(udp.source_port, 5353);
    assert_eq!(udp.destination_port, 53);
}

#[test]
fn rejects_short_tcp_header_length() {
    let mut data = [0u8; 20];
    data[12] = 4 << 4;

    let err = transport::decode_tcp(&data).expect_err("short TCP header length");
    assert_eq!(err, DecodeError::InvalidTcpHeaderLength(16));
}

#[test]
fn rejects_invalid_udp_length() {
    let mut data = [0u8; 8];
    data[4..6].copy_from_slice(&7u16.to_be_bytes());

    let err = transport::decode_udp(&data).expect_err("invalid UDP length");
    assert_eq!(err, DecodeError::InvalidUdpLength(7));
}

#[test]
fn decodes_icmp_packet() {
    let data = [8, 0, 0x12, 0x34, 1, 2, 3, 4];
    let packet = icmp::decode(&data).expect("icmp packet");

    assert_eq!(packet.kind, 8);
    assert_eq!(packet.code, 0);
    assert_eq!(packet.checksum, 0x1234);
    assert_eq!(packet.payload, &[1, 2, 3, 4]);
}

fn ethernet_ipv4_tcp_packet() -> Vec<u8> {
    let mut packet = Vec::new();
    packet.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    packet.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    packet.extend_from_slice(&0x0800u16.to_be_bytes());
    packet.extend_from_slice(&minimal_ipv4_header(6, 40));
    packet.extend_from_slice(&443u16.to_be_bytes());
    packet.extend_from_slice(&51234u16.to_be_bytes());
    packet.extend_from_slice(&1u32.to_be_bytes());
    packet.extend_from_slice(&0u32.to_be_bytes());
    packet.extend_from_slice(&[5 << 4, transport::TcpFlags::SYN]);
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet
}

fn minimal_ipv4_header(protocol: u8, total_len: u16) -> Vec<u8> {
    vec![
        0x45,
        0x00,
        (total_len >> 8) as u8,
        total_len as u8,
        0x00,
        0x01,
        0x00,
        0x00,
        64,
        protocol,
        0x00,
        0x00,
        192,
        168,
        1,
        10,
        10,
        0,
        0,
        5,
    ]
}

fn ipv6_udp_packet() -> Vec<u8> {
    let mut packet = Vec::new();
    packet.extend_from_slice(&[0x60, 0, 0, 0]);
    packet.extend_from_slice(&8u16.to_be_bytes());
    packet.push(17);
    packet.push(64);
    packet.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    packet.extend_from_slice(&[0; 11]);
    packet.push(1);
    packet.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    packet.extend_from_slice(&[0; 11]);
    packet.push(2);
    packet.extend_from_slice(&5353u16.to_be_bytes());
    packet.extend_from_slice(&53u16.to_be_bytes());
    packet.extend_from_slice(&8u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet
}
