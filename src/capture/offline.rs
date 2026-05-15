use crate::cli::ReadArgs;
use std::time::{Duration, UNIX_EPOCH};

use crate::decoder::event::decode_ethernet_packet;
use crate::detection::rules::DetectionRules;
use crate::detection::scans::detect_scans;
use crate::error::{NetSpectreError, Result};
use crate::session::table::{PacketObservation, SessionTable};
use crate::stats::engine::TrafficStats;

use super::filter::FilterSpec;
use super::pcap_file::PcapReader;
use super::replay_pipeline::{self, ReplayPipelineConfig};

pub fn run(args: ReadArgs) -> Result<()> {
    tracing::info!(input = %args.input.display(), count = args.count, "offline read requested");
    if args.concurrent {
        replay_pipeline::run(ReplayPipelineConfig {
            input: args.input,
            count: args.count,
            workers: args.workers,
            queue_size: args.queue_size,
            filters: FilterSpec::from_args(&args.filters),
        })?;
        return Ok(());
    }

    let mut reader = PcapReader::open(&args.input)?;
    let filters = FilterSpec::from_args(&args.filters);
    let header = reader.header();
    if header.network != 1 {
        return Err(NetSpectreError::PcapFile(format!(
            "unsupported PCAP link type {}; only Ethernet/linktype 1 is supported",
            header.network
        )));
    }

    println!(
        "Reading {} (pcap {}.{}, snaplen {}, linktype {})",
        args.input.display(),
        header.version_major,
        header.version_minor,
        header.snaplen,
        header.network
    );

    let mut seen = 0usize;
    let mut displayed = 0usize;
    let mut malformed = 0usize;
    let mut sessions = SessionTable::default();
    let mut stats = TrafficStats::default();
    while let Some(packet) = reader.next_packet()? {
        if args.count != 0 && seen >= args.count {
            break;
        }

        seen += 1;
        match decode_ethernet_packet(&packet.data).ok().flatten() {
            Some(decoded) if filters.matches(&decoded.summary) => {
                stats.observe_decoded(&decoded.summary, true);
                sessions.update(
                    &decoded.summary,
                    PacketObservation {
                        timestamp: UNIX_EPOCH
                            + Duration::new(packet.ts_sec as u64, packet.ts_fraction * 1_000),
                        bytes: packet.data.len(),
                        tcp_flags: decoded.tcp_flags,
                    },
                );
                displayed += 1;
                println!("#{seen} {}", decoded.summary);
                for insight in decoded.application {
                    println!("  {insight}");
                }
            }
            Some(decoded) => {
                stats.observe_decoded(&decoded.summary, false);
                sessions.update(
                    &decoded.summary,
                    PacketObservation {
                        timestamp: UNIX_EPOCH
                            + Duration::new(packet.ts_sec as u64, packet.ts_fraction * 1_000),
                        bytes: packet.data.len(),
                        tcp_flags: decoded.tcp_flags,
                    },
                );
            }
            None => {
                malformed += 1;
                stats.observe_malformed(packet.captured_len as usize);
                println!(
                    "#{seen} [Malformed]\n{} bytes captured",
                    packet.captured_len
                );
            }
        }
    }

    println!(
        "Summary: {seen} packets read, {displayed} displayed, {malformed} malformed, {} flows tracked, {} active",
        sessions.len(),
        sessions.active_flows()
    );
    stats.print_report();
    let alerts = detect_scans(&sessions, &DetectionRules::default());
    if !alerts.is_empty() {
        println!("\nAlerts");
        for alert in alerts {
            println!("  [{}] {}", alert.kind, alert.detail);
        }
    }
    Ok(())
}
