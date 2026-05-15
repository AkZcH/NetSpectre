#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSegment<'a> {
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence_number: u32,
    pub acknowledgement_number: u32,
    pub flags: TcpFlags,
    pub header_len: usize,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpDatagram<'a> {
    pub source_port: u16,
    pub destination_port: u16,
    pub length: u16,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpFlags {
    pub bits: u8,
}

use super::error::{require_len, DecodeError, DecodeResult};
use super::util::{read_u16, read_u32};

pub const TCP_MIN_HEADER_LEN: usize = 20;
pub const UDP_HEADER_LEN: usize = 8;

pub fn decode_tcp(data: &[u8]) -> DecodeResult<TcpSegment<'_>> {
    require_len("TCP", data, TCP_MIN_HEADER_LEN)?;

    let header_len = usize::from(data[12] >> 4) * 4;
    if header_len < TCP_MIN_HEADER_LEN {
        return Err(DecodeError::InvalidTcpHeaderLength(header_len));
    }
    require_len("TCP", data, header_len)?;

    Ok(TcpSegment {
        source_port: read_u16(data, 0),
        destination_port: read_u16(data, 2),
        sequence_number: read_u32(data, 4),
        acknowledgement_number: read_u32(data, 8),
        flags: TcpFlags { bits: data[13] },
        header_len,
        payload: &data[header_len..],
    })
}

pub fn decode_udp(data: &[u8]) -> DecodeResult<UdpDatagram<'_>> {
    require_len("UDP", data, UDP_HEADER_LEN)?;

    let length = usize::from(read_u16(data, 4));
    if length < UDP_HEADER_LEN {
        return Err(DecodeError::InvalidUdpLength(length));
    }
    require_len("UDP payload", data, length)?;

    Ok(UdpDatagram {
        source_port: read_u16(data, 0),
        destination_port: read_u16(data, 2),
        length: length as u16,
        payload: &data[UDP_HEADER_LEN..length],
    })
}

impl TcpFlags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;

    pub fn contains(self, flag: u8) -> bool {
        self.bits & flag != 0
    }
}
