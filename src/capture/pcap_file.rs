use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;

use crate::error::{NetSpectreError, Result};

const GLOBAL_HEADER_LEN: usize = 24;
const PACKET_HEADER_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcapEndianness {
    Little,
    Big,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampResolution {
    Microseconds,
    Nanoseconds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcapGlobalHeader {
    pub endianness: PcapEndianness,
    pub timestamp_resolution: TimestampResolution,
    pub version_major: u16,
    pub version_minor: u16,
    pub snaplen: u32,
    pub network: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcapPacket {
    pub ts_sec: u32,
    pub ts_fraction: u32,
    pub captured_len: u32,
    pub original_len: u32,
    pub data: Vec<u8>,
}

pub struct PcapReader<R> {
    reader: R,
    header: PcapGlobalHeader,
}

impl PcapReader<BufReader<File>> {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let file = File::open(path)?;
        Self::new(BufReader::new(file))
    }
}

impl<R: Read> PcapReader<R> {
    pub fn new(mut reader: R) -> Result<Self> {
        let mut raw_header = [0u8; GLOBAL_HEADER_LEN];
        reader.read_exact(&mut raw_header)?;
        let header = parse_global_header(&raw_header)?;

        Ok(Self { reader, header })
    }

    pub fn header(&self) -> PcapGlobalHeader {
        self.header
    }

    pub fn next_packet(&mut self) -> Result<Option<PcapPacket>> {
        let mut raw_header = [0u8; PACKET_HEADER_LEN];
        match self.reader.read_exact(&mut raw_header) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(err) => return Err(err.into()),
        }

        let ts_sec = read_u32(&raw_header, 0, self.header.endianness);
        let ts_fraction = read_u32(&raw_header, 4, self.header.endianness);
        let captured_len = read_u32(&raw_header, 8, self.header.endianness);
        let original_len = read_u32(&raw_header, 12, self.header.endianness);

        if captured_len > self.header.snaplen {
            return Err(NetSpectreError::PcapFile(format!(
                "captured packet length {captured_len} exceeds snaplen {}",
                self.header.snaplen
            )));
        }

        let mut data = vec![0u8; captured_len as usize];
        self.reader.read_exact(&mut data)?;

        Ok(Some(PcapPacket {
            ts_sec,
            ts_fraction,
            captured_len,
            original_len,
            data,
        }))
    }
}

fn parse_global_header(data: &[u8; GLOBAL_HEADER_LEN]) -> Result<PcapGlobalHeader> {
    let (endianness, timestamp_resolution) = match data[0..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => (PcapEndianness::Little, TimestampResolution::Microseconds),
        [0xa1, 0xb2, 0xc3, 0xd4] => (PcapEndianness::Big, TimestampResolution::Microseconds),
        [0x4d, 0x3c, 0xb2, 0xa1] => (PcapEndianness::Little, TimestampResolution::Nanoseconds),
        [0xa1, 0xb2, 0x3c, 0x4d] => (PcapEndianness::Big, TimestampResolution::Nanoseconds),
        _ => {
            return Err(NetSpectreError::PcapFile(format!(
                "unsupported PCAP magic {:02x}{:02x}{:02x}{:02x}",
                data[0], data[1], data[2], data[3]
            )));
        }
    };

    Ok(PcapGlobalHeader {
        endianness,
        timestamp_resolution,
        version_major: read_u16(data, 4, endianness),
        version_minor: read_u16(data, 6, endianness),
        snaplen: read_u32(data, 16, endianness),
        network: read_u32(data, 20, endianness),
    })
}

fn read_u16(data: &[u8], offset: usize, endianness: PcapEndianness) -> u16 {
    let bytes = [data[offset], data[offset + 1]];
    match endianness {
        PcapEndianness::Little => u16::from_le_bytes(bytes),
        PcapEndianness::Big => u16::from_be_bytes(bytes),
    }
}

fn read_u32(data: &[u8], offset: usize, endianness: PcapEndianness) -> u32 {
    let bytes = [
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ];
    match endianness {
        PcapEndianness::Little => u32::from_le_bytes(bytes),
        PcapEndianness::Big => u32::from_be_bytes(bytes),
    }
}
