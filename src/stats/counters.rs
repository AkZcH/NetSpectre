#[derive(Debug, Default, Clone)]
pub struct PacketCounters {
    pub total_packets: u64,
    pub total_bytes: u64,
    pub decoded_packets: u64,
    pub malformed_packets: u64,
}
