#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IcmpPacket<'a> {
    pub kind: u8,
    pub code: u8,
    pub checksum: u16,
    pub payload: &'a [u8],
}

use super::error::{require_len, DecodeResult};
use super::util::read_u16;

pub const ICMP_HEADER_LEN: usize = 4;

pub fn decode(data: &[u8]) -> DecodeResult<IcmpPacket<'_>> {
    require_len("ICMP", data, ICMP_HEADER_LEN)?;

    Ok(IcmpPacket {
        kind: data[0],
        code: data[1],
        checksum: read_u16(data, 2),
        payload: &data[ICMP_HEADER_LEN..],
    })
}
