use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use crate::capture::pcap_file::{
    PcapEndianness, PcapGlobalHeader, PcapPacket, PcapReader, TimestampResolution,
};
use crate::cli::{AnalyzeArgs, DpiArgs};
use crate::decoder::event::{decode_ethernet_packet, DecodedPacket};
use crate::decoder::summary::{PacketSummary, TransportKind};
use crate::error::{NetSpectreError, Result};
use crate::parser::ApplicationInsight;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum AppType {
    Unknown,
    Http,
    Https,
    Dns,
    Tls,
    Quic,
    Google,
    Facebook,
    Youtube,
    Twitter,
    Instagram,
    Netflix,
    Amazon,
    Microsoft,
    Apple,
    Whatsapp,
    Telegram,
    Tiktok,
    Spotify,
    Zoom,
    Discord,
    Github,
    Cloudflare,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    src: IpAddr,
    dst: IpAddr,
    src_port: u16,
    dst_port: u16,
    protocol: TransportKind,
}

#[derive(Debug)]
struct FlowState {
    blocked: bool,
    app: AppType,
    sni: Option<String>,
}

impl Default for FlowState {
    fn default() -> Self {
        Self {
            blocked: false,
            app: AppType::Unknown,
            sni: None,
        }
    }
}

#[derive(Debug, Default)]
struct Rules {
    ips: HashSet<IpAddr>,
    apps: HashSet<AppType>,
    domains: Vec<String>,
}

#[derive(Debug, Default)]
struct DpiStats {
    total_packets: usize,
    total_bytes: usize,
    forwarded: usize,
    dropped: usize,
    tcp: usize,
    udp: usize,
    other: usize,
    app_counts: BTreeMap<AppType, usize>,
    domains: BTreeMap<String, AppType>,
    lb_counts: Vec<usize>,
    fp_counts: Vec<usize>,
}

pub fn run_analyze(args: AnalyzeArgs) -> Result<()> {
    println!("====================================");
    println!("     Packet Analyzer v1.0 (Rust)");
    println!("====================================\n");

    let mut reader = PcapReader::open(&args.input)?;
    let header = reader.header();
    validate_ethernet_header(header)?;
    println!("Opened PCAP file: {}", args.input.display());
    println!(
        "  Version: {}.{}",
        header.version_major, header.version_minor
    );
    println!("  Snaplen: {} bytes", header.snaplen);
    println!("  Link type: {} (Ethernet)", header.network);
    println!("\n--- Reading packets ---");

    let mut packet_count = 0usize;
    let mut parse_errors = 0usize;
    while let Some(packet) = reader.next_packet()? {
        if let Some(max) = args.max_packets {
            if packet_count >= max {
                println!("\n(Stopped after {max} packets)");
                break;
            }
        }
        packet_count += 1;
        match ParsedCompatPacket::parse(&packet) {
            Some(parsed) => print_packet_summary(&parsed, packet_count),
            None => {
                parse_errors += 1;
                eprintln!("Warning: Failed to parse packet #{packet_count}");
            }
        }
    }

    println!("\n====================================");
    println!("Summary:");
    println!("  Total packets read:  {packet_count}");
    println!("  Parse errors:        {parse_errors}");
    println!("====================================");
    Ok(())
}

pub fn run_dpi(args: DpiArgs) -> Result<()> {
    let mut reader = PcapReader::open(&args.input)?;
    let header = reader.header();
    validate_ethernet_header(header)?;

    let lbs = args.lbs.max(1);
    let fps = args.fps.max(1);
    let total_fps = lbs * fps;
    let mut rules = Rules::default();
    rules.ips.extend(args.block_ip);
    for app in &args.block_app {
        if let Some(app_type) = app_from_name(app) {
            println!("[Rules] Blocked app: {}", app_type.as_str());
            rules.apps.insert(app_type);
        } else {
            eprintln!("[Rules] Unknown app: {app}");
        }
    }
    for domain in &args.block_domain {
        println!("[Rules] Blocked domain: {domain}");
        rules.domains.push(normalize_domain_rule(domain));
    }
    if let Some(path) = &args.rules {
        load_rules(path, &mut rules)?;
    }
    for ip in &rules.ips {
        println!("[Rules] Blocked IP: {ip}");
    }

    println!("\nDPI ENGINE v2.0 (Rust)");
    println!("Load Balancers: {lbs}    FPs per LB: {fps}    Total FPs: {total_fps}");
    println!("[DPIEngine] Processing: {}", args.input.display());
    println!("[DPIEngine] Output to:  {}", args.output.display());

    let mut writer = PcapWriter::create(&args.output, header)?;
    let mut flows: HashMap<FlowKey, FlowState> = HashMap::new();
    let mut stats = DpiStats {
        lb_counts: vec![0; lbs],
        fp_counts: vec![0; total_fps],
        ..DpiStats::default()
    };

    while let Some(packet) = reader.next_packet()? {
        if let Some(decoded) = decode_ethernet_packet(&packet.data).ok().flatten() {
            if let Some(flow_key) = flow_key(&decoded.summary) {
                let hash = hash_flow(&flow_key);
                stats.lb_counts[hash % lbs] += 1;
                stats.fp_counts[hash % total_fps] += 1;
                process_dpi_packet(
                    packet,
                    decoded,
                    flow_key,
                    &rules,
                    &mut flows,
                    &mut stats,
                    &mut writer,
                )?;
            } else {
                stats.other += 1;
            }
        } else {
            stats.other += 1;
        }
    }

    writer.flush()?;
    print_dpi_report(&stats, &rules);
    println!("\nProcessing complete!");
    println!("Output written to: {}", args.output.display());
    Ok(())
}

fn process_dpi_packet(
    packet: PcapPacket,
    decoded: DecodedPacket,
    flow_key: FlowKey,
    rules: &Rules,
    flows: &mut HashMap<FlowKey, FlowState>,
    stats: &mut DpiStats,
    writer: &mut PcapWriter,
) -> Result<()> {
    stats.total_packets += 1;
    stats.total_bytes += packet.data.len();
    match flow_key.protocol {
        TransportKind::Tcp => stats.tcp += 1,
        TransportKind::Udp => stats.udp += 1,
        _ => stats.other += 1,
    }

    let detected = detect_app(&decoded);
    let (app, domain) = detected.unwrap_or_else(|| (port_app(&flow_key), None));
    let flow = flows.entry(flow_key.clone()).or_default();
    if flow.app == AppType::Unknown || app != AppType::Unknown {
        flow.app = app;
    }
    if let Some(domain) = domain {
        flow.sni = Some(domain.clone());
        stats.domains.insert(domain, app);
    }

    if rules.ips.contains(&flow_key.src)
        || rules.apps.contains(&flow.app)
        || flow
            .sni
            .as_ref()
            .is_some_and(|domain| domain_blocked(domain, &rules.domains))
    {
        flow.blocked = true;
    }

    *stats.app_counts.entry(flow.app).or_insert(0) += 1;
    if flow.blocked {
        stats.dropped += 1;
    } else {
        stats.forwarded += 1;
        writer.write_packet(&packet)?;
    }

    Ok(())
}

fn validate_ethernet_header(header: PcapGlobalHeader) -> Result<()> {
    if header.network != 1 {
        return Err(NetSpectreError::PcapFile(format!(
            "unsupported PCAP link type {}; only Ethernet/linktype 1 is supported",
            header.network
        )));
    }
    Ok(())
}

fn flow_key(summary: &PacketSummary) -> Option<FlowKey> {
    let src = summary.source.as_ref()?;
    let dst = summary.destination.as_ref()?;
    let protocol = summary.transport?;
    Some(FlowKey {
        src: src.address,
        dst: dst.address,
        src_port: src.port.unwrap_or(0),
        dst_port: dst.port.unwrap_or(0),
        protocol,
    })
}

fn hash_flow(flow: &FlowKey) -> usize {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    flow.hash(&mut hasher);
    hasher.finish() as usize
}

fn detect_app(decoded: &DecodedPacket) -> Option<(AppType, Option<String>)> {
    for insight in &decoded.application {
        match insight {
            ApplicationInsight::TlsSni(name) => {
                return Some((
                    domain_to_app_type(name).unwrap_or(AppType::Https),
                    Some(name.clone()),
                ))
            }
            ApplicationInsight::HttpHost { host, .. } => {
                return Some((
                    domain_to_app_type(host).unwrap_or(AppType::Http),
                    Some(host.clone()),
                ))
            }
            ApplicationInsight::DnsQuery(name) => {
                return Some((
                    domain_to_app_type(name).unwrap_or(AppType::Dns),
                    Some(name.clone()),
                ))
            }
        }
    }
    None
}

fn port_app(flow: &FlowKey) -> AppType {
    match (flow.protocol, flow.src_port, flow.dst_port) {
        (TransportKind::Tcp, 80, _) | (TransportKind::Tcp, _, 80) => AppType::Http,
        (TransportKind::Tcp, 443, _) | (TransportKind::Tcp, _, 443) => AppType::Https,
        (TransportKind::Udp, 443, _) | (TransportKind::Udp, _, 443) => AppType::Quic,
        (TransportKind::Udp, 53, _) | (TransportKind::Udp, _, 53) => AppType::Dns,
        _ => AppType::Unknown,
    }
}

fn domain_blocked(domain: &str, rules: &[String]) -> bool {
    let domain = domain.to_ascii_lowercase();
    rules.iter().any(|rule| domain.contains(rule))
}

fn normalize_domain_rule(rule: &str) -> String {
    rule.trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .to_ascii_lowercase()
}

fn load_rules(path: &Path, rules: &mut Rules) -> Result<()> {
    let contents = fs::read_to_string(path)?;
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else { continue };
        let Some(value) = parts.next() else { continue };
        match kind.to_ascii_lowercase().as_str() {
            "ip" | "block-ip" => {
                if let Ok(ip) = value.parse() {
                    rules.ips.insert(ip);
                }
            }
            "app" | "block-app" => {
                if let Some(app) = app_from_name(value) {
                    rules.apps.insert(app);
                }
            }
            "domain" | "block-domain" => rules.domains.push(normalize_domain_rule(value)),
            _ => {}
        }
    }
    Ok(())
}

fn print_dpi_report(stats: &DpiStats, rules: &Rules) {
    println!("\nPROCESSING REPORT");
    println!("  Total Packets: {}", stats.total_packets);
    println!("  Total Bytes:   {}", stats.total_bytes);
    println!("  TCP Packets:   {}", stats.tcp);
    println!("  UDP Packets:   {}", stats.udp);
    println!("  Other Packets: {}", stats.other);
    println!("  Forwarded:     {}", stats.forwarded);
    println!("  Dropped:       {}", stats.dropped);
    if stats.total_packets > 0 {
        println!(
            "  Drop Rate:     {:.2}%",
            100.0 * stats.dropped as f64 / stats.total_packets as f64
        );
    }
    println!("\nTHREAD STATISTICS");
    for (idx, count) in stats.lb_counts.iter().enumerate() {
        println!("  LB{idx} dispatched: {count}");
    }
    for (idx, count) in stats.fp_counts.iter().enumerate() {
        println!("  FP{idx} processed:  {count}");
    }
    println!("\nAPPLICATION BREAKDOWN");
    for (app, count) in &stats.app_counts {
        let blocked = if rules.apps.contains(app) {
            " (BLOCKED)"
        } else {
            ""
        };
        println!("  {:<14} {:>8}{blocked}", app.as_str(), count);
    }
    if !stats.domains.is_empty() {
        println!("\n[Detected Domains/SNIs]");
        for (domain, app) in &stats.domains {
            println!("  - {domain} -> {}", app.as_str());
        }
    }
}

fn app_from_name(name: &str) -> Option<AppType> {
    let normalized: String = name
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    Some(match normalized.as_str() {
        "unknown" => AppType::Unknown,
        "http" => AppType::Http,
        "https" => AppType::Https,
        "dns" => AppType::Dns,
        "tls" => AppType::Tls,
        "quic" => AppType::Quic,
        "google" => AppType::Google,
        "facebook" => AppType::Facebook,
        "youtube" => AppType::Youtube,
        "twitter" | "x" | "twitterx" => AppType::Twitter,
        "instagram" => AppType::Instagram,
        "netflix" => AppType::Netflix,
        "amazon" => AppType::Amazon,
        "microsoft" => AppType::Microsoft,
        "apple" => AppType::Apple,
        "whatsapp" => AppType::Whatsapp,
        "telegram" => AppType::Telegram,
        "tiktok" => AppType::Tiktok,
        "spotify" => AppType::Spotify,
        "zoom" => AppType::Zoom,
        "discord" => AppType::Discord,
        "github" => AppType::Github,
        "cloudflare" => AppType::Cloudflare,
        _ => return None,
    })
}

fn domain_to_app_type(sni: &str) -> Option<AppType> {
    let sni = sni.to_ascii_lowercase();
    if contains_any(&sni, &["youtube", "ytimg", "youtu.be", "yt3.ggpht"]) {
        Some(AppType::Youtube)
    } else if contains_any(&sni, &["google", "gstatic", "googleapis", "ggpht", "gvt1"]) {
        Some(AppType::Google)
    } else if contains_any(&sni, &["facebook", "fbcdn", "fb.com", "fbsbx", "meta.com"]) {
        Some(AppType::Facebook)
    } else if contains_any(&sni, &["instagram", "cdninstagram"]) {
        Some(AppType::Instagram)
    } else if contains_any(&sni, &["whatsapp", "wa.me"]) {
        Some(AppType::Whatsapp)
    } else if contains_any(&sni, &["twitter", "twimg"])
        || domain_is(&sni, "x.com")
        || domain_is(&sni, "t.co")
    {
        Some(AppType::Twitter)
    } else if contains_any(&sni, &["netflix", "nflxvideo", "nflximg"]) {
        Some(AppType::Netflix)
    } else if contains_any(&sni, &["amazon", "amazonaws", "cloudfront", "aws"]) {
        Some(AppType::Amazon)
    } else if contains_any(
        &sni,
        &[
            "microsoft",
            "msn.com",
            "office",
            "azure",
            "live.com",
            "outlook",
            "bing",
        ],
    ) {
        Some(AppType::Microsoft)
    } else if contains_any(&sni, &["apple", "icloud", "mzstatic", "itunes"]) {
        Some(AppType::Apple)
    } else if contains_any(&sni, &["telegram", "t.me"]) {
        Some(AppType::Telegram)
    } else if contains_any(&sni, &["tiktok", "tiktokcdn", "musical.ly", "bytedance"]) {
        Some(AppType::Tiktok)
    } else if contains_any(&sni, &["spotify", "scdn.co"]) {
        Some(AppType::Spotify)
    } else if sni.contains("zoom") {
        Some(AppType::Zoom)
    } else if contains_any(&sni, &["discord", "discordapp"]) {
        Some(AppType::Discord)
    } else if contains_any(&sni, &["github", "githubusercontent"]) {
        Some(AppType::Github)
    } else if contains_any(&sni, &["cloudflare", "cf-"]) {
        Some(AppType::Cloudflare)
    } else {
        None
    }
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn domain_is(domain: &str, suffix: &str) -> bool {
    domain == suffix || domain.ends_with(&format!(".{suffix}"))
}

impl AppType {
    fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
            Self::Dns => "DNS",
            Self::Tls => "TLS",
            Self::Quic => "QUIC",
            Self::Google => "Google",
            Self::Facebook => "Facebook",
            Self::Youtube => "YouTube",
            Self::Twitter => "Twitter/X",
            Self::Instagram => "Instagram",
            Self::Netflix => "Netflix",
            Self::Amazon => "Amazon",
            Self::Microsoft => "Microsoft",
            Self::Apple => "Apple",
            Self::Whatsapp => "WhatsApp",
            Self::Telegram => "Telegram",
            Self::Tiktok => "TikTok",
            Self::Spotify => "Spotify",
            Self::Zoom => "Zoom",
            Self::Discord => "Discord",
            Self::Github => "GitHub",
            Self::Cloudflare => "Cloudflare",
        }
    }
}

#[derive(Debug)]
struct ParsedCompatPacket {
    ts_sec: u32,
    ts_usec: u32,
    src_mac: String,
    dst_mac: String,
    ether_type: u16,
    src_ip: Option<Ipv4Addr>,
    dst_ip: Option<Ipv4Addr>,
    protocol: Option<u8>,
    ttl: Option<u8>,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    seq: Option<u32>,
    ack: Option<u32>,
    tcp_flags: Option<u8>,
    payload: Vec<u8>,
}

impl ParsedCompatPacket {
    fn parse(packet: &PcapPacket) -> Option<Self> {
        let data = &packet.data;
        if data.len() < 14 {
            return None;
        }
        let dst_mac = mac_to_string(&data[0..6]);
        let src_mac = mac_to_string(&data[6..12]);
        let ether_type = u16::from_be_bytes([data[12], data[13]]);
        let mut parsed = Self {
            ts_sec: packet.ts_sec,
            ts_usec: packet.ts_fraction,
            src_mac,
            dst_mac,
            ether_type,
            src_ip: None,
            dst_ip: None,
            protocol: None,
            ttl: None,
            src_port: None,
            dst_port: None,
            seq: None,
            ack: None,
            tcp_flags: None,
            payload: Vec::new(),
        };
        if ether_type != 0x0800 {
            return Some(parsed);
        }
        if data.len() < 34 {
            return None;
        }
        let ihl = usize::from(data[14] & 0x0f) * 4;
        if ihl < 20 || data.len() < 14 + ihl {
            return None;
        }
        parsed.ttl = Some(data[22]);
        parsed.protocol = Some(data[23]);
        parsed.src_ip = Some(Ipv4Addr::new(data[26], data[27], data[28], data[29]));
        parsed.dst_ip = Some(Ipv4Addr::new(data[30], data[31], data[32], data[33]));
        let transport = 14 + ihl;
        match data[23] {
            6 => {
                if data.len() < transport + 20 {
                    return None;
                }
                parsed.src_port = Some(u16::from_be_bytes([data[transport], data[transport + 1]]));
                parsed.dst_port = Some(u16::from_be_bytes([
                    data[transport + 2],
                    data[transport + 3],
                ]));
                parsed.seq = Some(u32::from_be_bytes([
                    data[transport + 4],
                    data[transport + 5],
                    data[transport + 6],
                    data[transport + 7],
                ]));
                parsed.ack = Some(u32::from_be_bytes([
                    data[transport + 8],
                    data[transport + 9],
                    data[transport + 10],
                    data[transport + 11],
                ]));
                let tcp_header_len = usize::from(data[transport + 12] >> 4) * 4;
                if tcp_header_len < 20 || data.len() < transport + tcp_header_len {
                    return None;
                }
                parsed.tcp_flags = Some(data[transport + 13]);
                parsed.payload = data[transport + tcp_header_len..].to_vec();
            }
            17 => {
                if data.len() < transport + 8 {
                    return None;
                }
                parsed.src_port = Some(u16::from_be_bytes([data[transport], data[transport + 1]]));
                parsed.dst_port = Some(u16::from_be_bytes([
                    data[transport + 2],
                    data[transport + 3],
                ]));
                parsed.payload = data[transport + 8..].to_vec();
            }
            _ => {}
        }
        Some(parsed)
    }
}

fn print_packet_summary(pkt: &ParsedCompatPacket, packet_num: usize) {
    let timestamp = UNIX_EPOCH + Duration::new(pkt.ts_sec as u64, pkt.ts_usec * 1_000);
    println!("\n========== Packet #{packet_num} ==========");
    println!("Time: {timestamp:?}");
    println!("\n[Ethernet]");
    println!("  Source MAC:      {}", pkt.src_mac);
    println!("  Destination MAC: {}", pkt.dst_mac);
    println!(
        "  EtherType:       0x{:04x}{}",
        pkt.ether_type,
        ether_type_name(pkt.ether_type)
    );
    if let (Some(src), Some(dst), Some(protocol), Some(ttl)) =
        (pkt.src_ip, pkt.dst_ip, pkt.protocol, pkt.ttl)
    {
        println!("\n[IPv4]");
        println!("  Source IP:      {src}");
        println!("  Destination IP: {dst}");
        println!("  Protocol:       {}", protocol_name(protocol));
        println!("  TTL:            {ttl}");
    }
    if pkt.protocol == Some(6) {
        println!("\n[TCP]");
        println!("  Source Port:      {}", pkt.src_port.unwrap_or_default());
        println!("  Destination Port: {}", pkt.dst_port.unwrap_or_default());
        println!("  Sequence Number:  {}", pkt.seq.unwrap_or_default());
        println!("  Ack Number:       {}", pkt.ack.unwrap_or_default());
        println!(
            "  Flags:            {}",
            tcp_flags(pkt.tcp_flags.unwrap_or_default())
        );
    } else if pkt.protocol == Some(17) {
        println!("\n[UDP]");
        println!("  Source Port:      {}", pkt.src_port.unwrap_or_default());
        println!("  Destination Port: {}", pkt.dst_port.unwrap_or_default());
    }
    if !pkt.payload.is_empty() {
        print!(
            "\n[Payload]\n  Length: {} bytes\n  Preview: ",
            pkt.payload.len()
        );
        for byte in pkt.payload.iter().take(32) {
            print!("{byte:02x} ");
        }
        if pkt.payload.len() > 32 {
            print!("...");
        }
        println!();
    }
}

fn mac_to_string(mac: &[u8]) -> String {
    mac.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn ether_type_name(value: u16) -> &'static str {
    match value {
        0x0800 => " (IPv4)",
        0x86dd => " (IPv6)",
        0x0806 => " (ARP)",
        _ => "",
    }
}

fn protocol_name(value: u8) -> String {
    match value {
        1 => "ICMP".to_owned(),
        6 => "TCP".to_owned(),
        17 => "UDP".to_owned(),
        _ => format!("Unknown({value})"),
    }
}

fn tcp_flags(flags: u8) -> String {
    let mut names = Vec::new();
    if flags & 0x02 != 0 {
        names.push("SYN");
    }
    if flags & 0x10 != 0 {
        names.push("ACK");
    }
    if flags & 0x01 != 0 {
        names.push("FIN");
    }
    if flags & 0x04 != 0 {
        names.push("RST");
    }
    if flags & 0x08 != 0 {
        names.push("PSH");
    }
    if flags & 0x20 != 0 {
        names.push("URG");
    }
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(" ")
    }
}

struct PcapWriter {
    writer: BufWriter<File>,
    endianness: PcapEndianness,
}

impl PcapWriter {
    fn create(path: &Path, header: PcapGlobalHeader) -> Result<Self> {
        let mut writer = BufWriter::new(File::create(path)?);
        let magic = match (header.endianness, header.timestamp_resolution) {
            (PcapEndianness::Little, TimestampResolution::Microseconds) => {
                0xa1b2c3d4u32.to_le_bytes()
            }
            (PcapEndianness::Big, TimestampResolution::Microseconds) => 0xa1b2c3d4u32.to_be_bytes(),
            (PcapEndianness::Little, TimestampResolution::Nanoseconds) => {
                0xa1b23c4du32.to_le_bytes()
            }
            (PcapEndianness::Big, TimestampResolution::Nanoseconds) => 0xa1b23c4du32.to_be_bytes(),
        };
        writer.write_all(&magic)?;
        write_u16(&mut writer, header.version_major, header.endianness)?;
        write_u16(&mut writer, header.version_minor, header.endianness)?;
        write_u32(&mut writer, 0, header.endianness)?;
        write_u32(&mut writer, 0, header.endianness)?;
        write_u32(&mut writer, header.snaplen, header.endianness)?;
        write_u32(&mut writer, header.network, header.endianness)?;
        Ok(Self {
            writer,
            endianness: header.endianness,
        })
    }

    fn write_packet(&mut self, packet: &PcapPacket) -> Result<()> {
        write_u32(&mut self.writer, packet.ts_sec, self.endianness)?;
        write_u32(&mut self.writer, packet.ts_fraction, self.endianness)?;
        write_u32(&mut self.writer, packet.data.len() as u32, self.endianness)?;
        write_u32(&mut self.writer, packet.original_len, self.endianness)?;
        self.writer.write_all(&packet.data)?;
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        self.writer.flush()?;
        Ok(())
    }
}

fn write_u16(
    writer: &mut impl Write,
    value: u16,
    endianness: PcapEndianness,
) -> std::io::Result<()> {
    match endianness {
        PcapEndianness::Little => writer.write_all(&value.to_le_bytes()),
        PcapEndianness::Big => writer.write_all(&value.to_be_bytes()),
    }
}

fn write_u32(
    writer: &mut impl Write,
    value: u32,
    endianness: PcapEndianness,
) -> std::io::Result<()> {
    match endianness {
        PcapEndianness::Little => writer.write_all(&value.to_le_bytes()),
        PcapEndianness::Big => writer.write_all(&value.to_be_bytes()),
    }
}
