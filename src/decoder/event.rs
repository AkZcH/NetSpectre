use std::net::IpAddr;

use super::error::DecodeResult;
use super::ethernet::{self, EtherType};
use super::icmp;
use super::ipv4::{self, IpProtocol};
use super::ipv6;
use super::summary::{Endpoint, NetworkKind, PacketSummary, TransportKind};
use super::transport::{self, TcpFlags};
use crate::parser::{dns, http, tls, ApplicationInsight};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedPacket {
    pub summary: PacketSummary,
    pub tcp_flags: Option<TcpFlags>,
    pub application: Vec<ApplicationInsight>,
}

pub fn decode_ethernet_packet(data: &[u8]) -> DecodeResult<Option<DecodedPacket>> {
    let ethernet = ethernet::decode(data)?;

    let decoded = match ethernet.ether_type {
        EtherType::Ipv4 => Some(decode_ipv4(ethernet.payload, data.len())?),
        EtherType::Ipv6 => Some(decode_ipv6(ethernet.payload, data.len())?),
        EtherType::Arp => Some(DecodedPacket {
            summary: PacketSummary {
                network: NetworkKind::Arp,
                transport: None,
                source: None,
                destination: None,
                captured_len: data.len(),
            },
            tcp_flags: None,
            application: Vec::new(),
        }),
        EtherType::Other(value) => Some(DecodedPacket {
            summary: PacketSummary {
                network: NetworkKind::Other(value),
                transport: None,
                source: None,
                destination: None,
                captured_len: data.len(),
            },
            tcp_flags: None,
            application: Vec::new(),
        }),
    };

    Ok(decoded)
}

fn decode_ipv4(data: &[u8], captured_len: usize) -> DecodeResult<DecodedPacket> {
    let packet = ipv4::decode(data)?;
    decode_transport(
        packet.payload,
        packet.protocol,
        NetworkKind::Ipv4,
        IpAddr::V4(packet.source),
        IpAddr::V4(packet.destination),
        captured_len,
    )
}

fn decode_ipv6(data: &[u8], captured_len: usize) -> DecodeResult<DecodedPacket> {
    let packet = ipv6::decode(data)?;
    decode_transport(
        packet.payload,
        packet.next_header,
        NetworkKind::Ipv6,
        IpAddr::V6(packet.source),
        IpAddr::V6(packet.destination),
        captured_len,
    )
}

fn decode_transport(
    payload: &[u8],
    protocol: IpProtocol,
    network: NetworkKind,
    source: IpAddr,
    destination: IpAddr,
    captured_len: usize,
) -> DecodeResult<DecodedPacket> {
    let mut tcp_flags = None;
    let mut application = Vec::new();
    let (transport, source_port, destination_port) = match protocol {
        IpProtocol::Tcp => {
            let tcp = transport::decode_tcp(payload)?;
            tcp_flags = Some(tcp.flags);
            application.extend(analyze_tcp_payload(
                tcp.source_port,
                tcp.destination_port,
                tcp.payload,
            ));
            (
                TransportKind::Tcp,
                Some(tcp.source_port),
                Some(tcp.destination_port),
            )
        }
        IpProtocol::Udp => {
            let udp = transport::decode_udp(payload)?;
            application.extend(analyze_udp_payload(
                udp.source_port,
                udp.destination_port,
                udp.payload,
            ));
            (
                TransportKind::Udp,
                Some(udp.source_port),
                Some(udp.destination_port),
            )
        }
        IpProtocol::Icmp => {
            icmp::decode(payload)?;
            (TransportKind::Icmp, None, None)
        }
        IpProtocol::Other(value) => (TransportKind::Other(value), None, None),
    };

    Ok(DecodedPacket {
        summary: PacketSummary {
            network,
            transport: Some(transport),
            source: Some(Endpoint {
                address: source,
                port: source_port,
            }),
            destination: Some(Endpoint {
                address: destination,
                port: destination_port,
            }),
            captured_len,
        },
        tcp_flags,
        application,
    })
}

fn analyze_tcp_payload(
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Vec<ApplicationInsight> {
    let mut insights = Vec::new();

    if source_port == 80 || destination_port == 80 {
        if let Some(request) = http::parse_request(payload) {
            if let Some(host) = request.host {
                insights.push(ApplicationInsight::HttpHost {
                    method: request.method,
                    host,
                });
            }
        }
    }

    if source_port == 443 || destination_port == 443 {
        if let Some(client_hello) = tls::parse_client_hello(payload) {
            if let Some(server_name) = client_hello.server_name {
                insights.push(ApplicationInsight::TlsSni(server_name));
            }
        }
    }

    insights
}

fn analyze_udp_payload(
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Vec<ApplicationInsight> {
    if source_port == 53 || destination_port == 53 {
        if let Some(query) = dns::parse_query(payload) {
            return vec![ApplicationInsight::DnsQuery(query.name)];
        }
    }

    Vec::new()
}
