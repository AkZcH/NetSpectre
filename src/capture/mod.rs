pub mod device;
pub mod filter;
pub mod live;
pub mod offline;
pub mod pcap_file;
pub mod replay_pipeline;

use crate::cli::{CaptureArgs, ReadArgs};
use crate::error::Result;

pub fn list_interfaces() -> Result<()> {
    device::list_interfaces()
}

pub fn run_live_capture(args: CaptureArgs) -> Result<()> {
    live::run(args)
}

pub fn run_offline_read(args: ReadArgs) -> Result<()> {
    offline::run(args)
}
