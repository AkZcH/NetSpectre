use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;

use crate::decoder::event::decode_ethernet_packet;
use crate::error::{NetSpectreError, Result};

use super::filter::FilterSpec;
use super::pcap_file::PcapReader;

#[derive(Debug, Clone)]
pub struct ReplayPipelineConfig {
    pub input: PathBuf,
    pub count: usize,
    pub workers: usize,
    pub queue_size: usize,
    pub filters: FilterSpec,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplayStats {
    pub read: usize,
    pub displayed: usize,
    pub malformed: usize,
}

#[derive(Debug)]
struct WorkPacket {
    index: usize,
    captured_len: u32,
    data: Vec<u8>,
}

#[derive(Debug)]
struct OutputEvent {
    index: usize,
    action: OutputAction,
}

#[derive(Debug, PartialEq, Eq)]
enum OutputAction {
    Display(String),
    Malformed(u32),
    Filtered,
}

pub fn run(config: ReplayPipelineConfig) -> Result<ReplayStats> {
    validate_config(&config)?;

    let reader = PcapReader::open(&config.input)?;
    let header = reader.header();
    if header.network != 1 {
        return Err(NetSpectreError::PcapFile(format!(
            "unsupported PCAP link type {}; only Ethernet/linktype 1 is supported",
            header.network
        )));
    }

    println!(
        "Reading {} (pcap {}.{}, snaplen {}, linktype {})",
        config.input.display(),
        header.version_major,
        header.version_minor,
        header.snaplen,
        header.network
    );
    println!(
        "Concurrent replay: {} workers, queue size {}",
        config.workers, config.queue_size
    );

    let (output_tx, output_rx) = mpsc::sync_channel(config.queue_size);
    let mut worker_senders = Vec::with_capacity(config.workers);
    let mut worker_handles = Vec::with_capacity(config.workers);

    for _ in 0..config.workers {
        let (work_tx, work_rx) = mpsc::sync_channel(config.queue_size);
        worker_senders.push(work_tx);
        worker_handles.push(spawn_worker(
            work_rx,
            output_tx.clone(),
            config.filters.clone(),
        ));
    }
    drop(output_tx);

    let reader_count = config.count;
    let reader_handle = thread::spawn(move || read_packets(reader, reader_count, worker_senders));

    let mut stats = collect_output(output_rx);

    let read = reader_handle
        .join()
        .map_err(|_| NetSpectreError::InvalidConfig("reader thread panicked".to_string()))??;
    stats.read = read;

    for handle in worker_handles {
        handle
            .join()
            .map_err(|_| NetSpectreError::InvalidConfig("worker thread panicked".to_string()))?;
    }

    println!(
        "Summary: {} packets read, {} displayed, {} malformed",
        stats.read, stats.displayed, stats.malformed
    );
    Ok(stats)
}

fn validate_config(config: &ReplayPipelineConfig) -> Result<()> {
    if config.workers == 0 {
        return Err(NetSpectreError::InvalidConfig(
            "workers must be greater than zero".to_string(),
        ));
    }
    if config.queue_size == 0 {
        return Err(NetSpectreError::InvalidConfig(
            "queue size must be greater than zero".to_string(),
        ));
    }
    Ok(())
}

fn read_packets<R: std::io::Read>(
    mut reader: PcapReader<R>,
    count: usize,
    worker_senders: Vec<SyncSender<WorkPacket>>,
) -> Result<usize> {
    let mut seen = 0usize;

    while let Some(packet) = reader.next_packet()? {
        if count != 0 && seen >= count {
            break;
        }

        seen += 1;
        let target = (seen - 1) % worker_senders.len();
        let work = WorkPacket {
            index: seen,
            captured_len: packet.captured_len,
            data: packet.data,
        };

        worker_senders[target].send(work).map_err(|_| {
            NetSpectreError::InvalidConfig("worker queue closed unexpectedly".to_string())
        })?;
    }

    Ok(seen)
}

fn spawn_worker(
    work_rx: Receiver<WorkPacket>,
    output_tx: SyncSender<OutputEvent>,
    filters: FilterSpec,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        while let Ok(packet) = work_rx.recv() {
            let action = classify_packet(packet.captured_len, &packet.data, &filters);
            if output_tx
                .send(OutputEvent {
                    index: packet.index,
                    action,
                })
                .is_err()
            {
                break;
            }
        }
    })
}

fn classify_packet(captured_len: u32, data: &[u8], filters: &FilterSpec) -> OutputAction {
    match decode_ethernet_packet(data).ok().flatten() {
        Some(decoded) if filters.matches(&decoded.summary) => {
            let mut output = decoded.summary.to_string();
            for insight in decoded.application {
                output.push('\n');
                output.push_str("  ");
                output.push_str(&insight.to_string());
            }
            OutputAction::Display(output)
        }
        Some(_) => OutputAction::Filtered,
        None => OutputAction::Malformed(captured_len),
    }
}

fn collect_output(output_rx: Receiver<OutputEvent>) -> ReplayStats {
    let mut stats = ReplayStats::default();
    let mut pending = BTreeMap::new();
    let mut next_index = 1usize;

    while let Ok(event) = output_rx.recv() {
        pending.insert(event.index, event.action);
        drain_ready(&mut pending, &mut next_index, &mut stats);
    }

    drain_ready(&mut pending, &mut next_index, &mut stats);
    stats
}

fn drain_ready(
    pending: &mut BTreeMap<usize, OutputAction>,
    next_index: &mut usize,
    stats: &mut ReplayStats,
) {
    while let Some(action) = pending.remove(next_index) {
        match action {
            OutputAction::Display(summary) => {
                stats.displayed += 1;
                println!("#{} {summary}", *next_index);
            }
            OutputAction::Malformed(captured_len) => {
                stats.malformed += 1;
                println!(
                    "#{} [Malformed]\n{captured_len} bytes captured",
                    *next_index
                );
            }
            OutputAction::Filtered => {}
        }
        *next_index += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::{drain_ready, OutputAction, ReplayStats};
    use std::collections::BTreeMap;

    #[test]
    fn drains_ordered_events_after_gap_is_filled() {
        let mut pending = BTreeMap::new();
        let mut next = 1usize;
        let mut stats = ReplayStats::default();

        pending.insert(2, OutputAction::Display("second".to_string()));
        drain_ready(&mut pending, &mut next, &mut stats);
        assert_eq!(next, 1);
        assert_eq!(stats.displayed, 0);

        pending.insert(1, OutputAction::Filtered);
        drain_ready(&mut pending, &mut next, &mut stats);
        assert_eq!(next, 3);
        assert_eq!(stats.displayed, 1);
        assert!(pending.is_empty());
    }

    #[test]
    fn malformed_events_increment_malformed_count() {
        let mut pending = BTreeMap::new();
        let mut next = 1usize;
        let mut stats = ReplayStats::default();

        pending.insert(1, OutputAction::Malformed(42));
        drain_ready(&mut pending, &mut next, &mut stats);
        assert_eq!(stats.malformed, 1);
    }
}
