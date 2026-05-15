use clap::Parser;
use packet_analyzer_rust::cli::{Cli, Command};

#[test]
fn parses_interfaces_command() {
    let cli = Cli::parse_from(["packet_analyzer_rust", "interfaces"]);
    assert!(matches!(cli.command, Command::Interfaces));
}

#[test]
fn parses_read_command_with_count() {
    let cli = Cli::parse_from([
        "packet_analyzer_rust",
        "read",
        "sample.pcap",
        "--count",
        "10",
        "--tcp",
        "--port",
        "443",
        "--host",
        "8.8.8.8",
        "--concurrent",
        "--workers",
        "2",
        "--queue-size",
        "16",
    ]);
    match cli.command {
        Command::Read(args) => {
            assert_eq!(args.input.to_string_lossy(), "sample.pcap");
            assert_eq!(args.count, 10);
            assert!(args.filters.tcp);
            assert_eq!(args.filters.port, vec![443]);
            assert_eq!(args.filters.host[0].to_string(), "8.8.8.8");
            assert!(args.concurrent);
            assert_eq!(args.workers, 2);
            assert_eq!(args.queue_size, 16);
        }
        _ => panic!("expected read command"),
    }
}
