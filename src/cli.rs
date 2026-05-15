use std::net::IpAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "netspectre")]
#[command(about = "Packet analyzer and traffic inspection engine")]
#[command(version)]
pub struct Cli {
    #[arg(short, long, global = true, help = "Enable verbose logs")]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    #[command(about = "List capture interfaces")]
    Interfaces,

    #[command(about = "Capture packets from a live interface")]
    Capture(CaptureArgs),

    #[command(about = "Read packets from an offline PCAP file")]
    Read(ReadArgs),

    #[command(about = "Packet_analyzer-compatible packet summary output")]
    Analyze(AnalyzeArgs),

    #[command(about = "Packet_analyzer-compatible DPI filtering engine")]
    Dpi(DpiArgs),
}

#[derive(Debug, Args)]
pub struct AnalyzeArgs {
    #[arg(help = "Input PCAP file")]
    pub input: PathBuf,

    #[arg(help = "Maximum packets to display; omit for unlimited")]
    pub max_packets: Option<usize>,
}

#[derive(Debug, Args)]
pub struct DpiArgs {
    #[arg(help = "Input PCAP file")]
    pub input: PathBuf,

    #[arg(help = "Output PCAP file")]
    pub output: PathBuf,

    #[arg(
        long = "block-ip",
        value_name = "IP",
        help = "Block packets from source IP"
    )]
    pub block_ip: Vec<IpAddr>,

    #[arg(
        long = "block-app",
        value_name = "APP",
        help = "Block application by name"
    )]
    pub block_app: Vec<String>,

    #[arg(
        long = "block-domain",
        value_name = "DOMAIN",
        help = "Block domain substring or wildcard"
    )]
    pub block_domain: Vec<String>,

    #[arg(
        long = "rules",
        value_name = "FILE",
        help = "Load blocking rules from file"
    )]
    pub rules: Option<PathBuf>,

    #[arg(
        long = "lbs",
        default_value_t = 2,
        help = "Number of load balancer shards"
    )]
    pub lbs: usize,

    #[arg(
        long = "fps",
        default_value_t = 2,
        help = "Fast-path shards per load balancer"
    )]
    pub fps: usize,
}

#[derive(Debug, Args)]
pub struct CaptureArgs {
    #[arg(short, long, help = "Interface name or device identifier")]
    pub interface: String,

    #[arg(
        short,
        long,
        default_value_t = 0,
        help = "Maximum packets to capture; 0 means unlimited"
    )]
    pub count: usize,

    #[command(flatten)]
    pub filters: FilterArgs,
}

#[derive(Debug, Args)]
pub struct ReadArgs {
    #[arg(help = "Input PCAP file")]
    pub input: PathBuf,

    #[arg(
        short,
        long,
        default_value_t = 0,
        help = "Maximum packets to read; 0 means unlimited"
    )]
    pub count: usize,

    #[command(flatten)]
    pub filters: FilterArgs,

    #[arg(long, help = "Use bounded worker pipeline for offline replay")]
    pub concurrent: bool,

    #[arg(long, default_value_t = 4, help = "Worker count for concurrent replay")]
    pub workers: usize,

    #[arg(
        long,
        default_value_t = 1024,
        help = "Per-stage bounded queue capacity for concurrent replay"
    )]
    pub queue_size: usize,
}

#[derive(Debug, Args, Clone, Default)]
pub struct FilterArgs {
    #[arg(long, help = "Show only TCP packets")]
    pub tcp: bool,

    #[arg(long, help = "Show only UDP packets")]
    pub udp: bool,

    #[arg(long, help = "Show only ICMP packets")]
    pub icmp: bool,

    #[arg(
        long,
        value_name = "PORT",
        help = "Show packets with source or destination port"
    )]
    pub port: Vec<u16>,

    #[arg(
        long,
        value_name = "IP",
        help = "Show packets with source or destination host"
    )]
    pub host: Vec<IpAddr>,
}

impl Cli {
    pub fn parse_args() -> Self {
        Self::parse()
    }
}
