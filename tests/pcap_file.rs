use std::io::Cursor;

use packet_analyzer_rust::capture::pcap_file::{PcapEndianness, PcapReader, TimestampResolution};

#[test]
fn reads_little_endian_pcap_packet() {
    let bytes = little_endian_pcap(vec![ethernet_ipv4_udp_packet()]);
    let mut reader = PcapReader::new(Cursor::new(bytes)).expect("pcap reader");

    let header = reader.header();
    assert_eq!(header.endianness, PcapEndianness::Little);
    assert_eq!(
        header.timestamp_resolution,
        TimestampResolution::Microseconds
    );
    assert_eq!(header.version_major, 2);
    assert_eq!(header.version_minor, 4);
    assert_eq!(header.snaplen, 65_535);
    assert_eq!(header.network, 1);

    let packet = reader
        .next_packet()
        .expect("packet read")
        .expect("one packet");
    assert_eq!(packet.ts_sec, 1_700_000_000);
    assert_eq!(packet.captured_len as usize, packet.data.len());
    assert!(reader.next_packet().expect("eof").is_none());
}

#[test]
fn rejects_unknown_magic() {
    let err = match PcapReader::new(Cursor::new([0u8; 24])) {
        Ok(_) => panic!("expected bad magic error"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("unsupported PCAP magic"));
}

#[test]
fn rejects_packet_larger_than_snaplen() {
    let mut bytes = little_endian_header(4, 1);
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&8u32.to_le_bytes());
    bytes.extend_from_slice(&8u32.to_le_bytes());
    bytes.extend_from_slice(&[0u8; 8]);

    let mut reader = PcapReader::new(Cursor::new(bytes)).expect("pcap reader");
    let err = reader.next_packet().expect_err("snaplen violation");
    assert!(err.to_string().contains("exceeds snaplen"));
}

fn little_endian_pcap(packets: Vec<Vec<u8>>) -> Vec<u8> {
    let mut bytes = little_endian_header(65_535, 1);
    for packet in packets {
        bytes.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        bytes.extend_from_slice(&123_456u32.to_le_bytes());
        bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&packet);
    }
    bytes
}

fn little_endian_header(snaplen: u32, network: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&4u16.to_le_bytes());
    bytes.extend_from_slice(&0i32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&snaplen.to_le_bytes());
    bytes.extend_from_slice(&network.to_le_bytes());
    bytes
}

fn ethernet_ipv4_udp_packet() -> Vec<u8> {
    let mut packet = Vec::new();
    packet.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    packet.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    packet.extend_from_slice(&0x0800u16.to_be_bytes());
    packet.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 64, 17, 0x00, 0x00, 192, 168, 1, 10, 10, 0,
        0, 5,
    ]);
    packet.extend_from_slice(&5353u16.to_be_bytes());
    packet.extend_from_slice(&53u16.to_be_bytes());
    packet.extend_from_slice(&8u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet
}
