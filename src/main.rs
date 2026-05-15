use packet_analyzer_rust::cli::{Cli, Command};
use packet_analyzer_rust::error::Result;
use packet_analyzer_rust::utils::telemetry;

fn main() -> Result<()> {
    let cli = Cli::parse_args();
    telemetry::init(cli.verbose)?;

    tracing::debug!(?cli, "parsed command line arguments");

    match cli.command {
        Command::Interfaces => packet_analyzer_rust::capture::list_interfaces(),
        Command::Capture(args) => packet_analyzer_rust::capture::run_live_capture(args),
        Command::Read(args) => packet_analyzer_rust::capture::run_offline_read(args),
        Command::Analyze(args) => packet_analyzer_rust::compat::run_analyze(args),
        Command::Dpi(args) => packet_analyzer_rust::compat::run_dpi(args),
    }
}
