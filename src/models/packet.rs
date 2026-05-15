use std::time::SystemTime;

#[derive(Debug, Clone)]
pub struct CapturedPacket {
    pub timestamp: SystemTime,
    pub original_len: usize,
    pub data: Vec<u8>,
}
