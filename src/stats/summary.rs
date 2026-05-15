use serde::Serialize;

use super::topk::RankedItem;

#[derive(Debug, Default, Serialize)]
pub struct TrafficSummary {
    pub total_packets: u64,
    pub total_bytes: u64,
    pub decoded_packets: u64,
    pub malformed_packets: u64,
    pub displayed_packets: u64,
    pub tcp_packets: u64,
    pub udp_packets: u64,
    pub icmp_packets: u64,
    pub other_packets: u64,
    pub top_talkers: Vec<RankedItem<String>>,
}
