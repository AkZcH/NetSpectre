use std::collections::HashMap;

use crate::decoder::summary::{PacketSummary, TransportKind};

use super::counters::PacketCounters;
use super::summary::TrafficSummary;
use super::topk;

#[derive(Debug, Default)]
pub struct TrafficStats {
    counters: PacketCounters,
    displayed_packets: u64,
    tcp_packets: u64,
    udp_packets: u64,
    icmp_packets: u64,
    other_packets: u64,
    top_talkers: HashMap<String, u64>,
}

impl TrafficStats {
    pub fn observe_decoded(&mut self, summary: &PacketSummary, displayed: bool) {
        self.counters.total_packets += 1;
        self.counters.total_bytes += summary.captured_len as u64;
        self.counters.decoded_packets += 1;
        if displayed {
            self.displayed_packets += 1;
        }

        match summary.transport {
            Some(TransportKind::Tcp) => self.tcp_packets += 1,
            Some(TransportKind::Udp) => self.udp_packets += 1,
            Some(TransportKind::Icmp) => self.icmp_packets += 1,
            Some(TransportKind::Other(_)) | None => self.other_packets += 1,
        }

        if let Some(key) = talker_key(summary) {
            *self.top_talkers.entry(key).or_default() += 1;
        }
    }

    pub fn observe_malformed(&mut self, bytes: usize) {
        self.counters.total_packets += 1;
        self.counters.total_bytes += bytes as u64;
        self.counters.malformed_packets += 1;
    }

    pub fn summary(&self) -> TrafficSummary {
        TrafficSummary {
            total_packets: self.counters.total_packets,
            total_bytes: self.counters.total_bytes,
            decoded_packets: self.counters.decoded_packets,
            malformed_packets: self.counters.malformed_packets,
            displayed_packets: self.displayed_packets,
            tcp_packets: self.tcp_packets,
            udp_packets: self.udp_packets,
            icmp_packets: self.icmp_packets,
            other_packets: self.other_packets,
            top_talkers: topk::top_n(&self.top_talkers, 5),
        }
    }

    pub fn print_report(&self) {
        let summary = self.summary();
        println!("\nTraffic Summary");
        println!("  packets: {}", summary.total_packets);
        println!("  displayed: {}", summary.displayed_packets);
        println!("  bytes: {}", summary.total_bytes);
        println!("  decoded: {}", summary.decoded_packets);
        println!("  malformed: {}", summary.malformed_packets);
        println!(
            "  protocols: TCP={} UDP={} ICMP={} Other={}",
            summary.tcp_packets, summary.udp_packets, summary.icmp_packets, summary.other_packets
        );

        if !summary.top_talkers.is_empty() {
            println!("  top talkers:");
            for item in summary.top_talkers {
                println!("    {} packets  {}", item.count, item.item);
            }
        }
    }
}

fn talker_key(summary: &PacketSummary) -> Option<String> {
    let source = summary.source.as_ref()?;
    let destination = summary.destination.as_ref()?;
    Some(format!("{source} -> {destination}"))
}
