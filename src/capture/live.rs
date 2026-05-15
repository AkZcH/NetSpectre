use crate::cli::CaptureArgs;
use crate::error::Result;

#[cfg(feature = "live-capture")]
pub fn run(args: CaptureArgs) -> Result<()> {
    use std::time::SystemTime;

    use crate::detection::rules::DetectionRules;
    use crate::detection::scans::detect_scans;
    use crate::session::table::{PacketObservation, SessionTable};
    use crate::stats::engine::TrafficStats;

    tracing::info!(interface = %args.interface, count = args.count, "live capture requested");
    let filters = crate::capture::filter::FilterSpec::from_args(&args.filters);

    let device = pcap::Device::list()?
        .into_iter()
        .find(|device| device.name == args.interface)
        .unwrap_or(pcap::Device {
            name: args.interface,
            desc: None,
            addresses: Vec::new(),
            flags: pcap::DeviceFlags::empty(),
        });

    let mut capture = pcap::Capture::from_device(device)?
        .promisc(true)
        .snaplen(65_535)
        .timeout(1_000)
        .open()?;

    println!("Listening on {:?}", capture.get_datalink());

    let mut seen = 0usize;
    let mut displayed = 0usize;
    let mut malformed = 0usize;
    let mut sessions = SessionTable::default();
    let mut stats = TrafficStats::default();
    loop {
        if args.count != 0 && seen >= args.count {
            break;
        }

        match capture.next_packet() {
            Ok(packet) => {
                seen += 1;
                match crate::decoder::event::decode_ethernet_packet(packet.data)
                    .ok()
                    .flatten()
                {
                    Some(decoded) => {
                        let should_display = filters.matches(&decoded.summary);
                        stats.observe_decoded(&decoded.summary, should_display);
                        sessions.update(
                            &decoded.summary,
                            PacketObservation {
                                timestamp: SystemTime::now(),
                                bytes: packet.data.len(),
                                tcp_flags: decoded.tcp_flags,
                            },
                        );

                        if should_display {
                            displayed += 1;
                            println!("#{seen} {}", decoded.summary);
                            for insight in decoded.application {
                                println!("  {insight}");
                            }
                        }
                    }
                    None => {
                        malformed += 1;
                        stats.observe_malformed(packet.data.len());
                        println!("#{seen} [Malformed]\n{} bytes captured", packet.data.len());
                    }
                }
            }
            Err(pcap::Error::TimeoutExpired) => continue,
            Err(err) => return Err(err.into()),
        }
    }

    println!(
        "Summary: {seen} packets captured, {displayed} displayed, {malformed} malformed, {} flows tracked, {} active",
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

#[cfg(not(feature = "live-capture"))]
pub fn run(args: CaptureArgs) -> Result<()> {
    tracing::info!(interface = %args.interface, count = args.count, "live capture requested");
    Err(crate::error::NetSpectreError::InvalidConfig(
        "live capture support is disabled; rebuild with --features live-capture and install the Npcap SDK/libpcap development files".to_string(),
    ))
}
