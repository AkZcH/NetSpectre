#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientHello {
    pub server_name: Option<String>,
}

const TLS_HANDSHAKE: u8 = 0x16;
const CLIENT_HELLO: u8 = 0x01;
const SNI_EXTENSION: u16 = 0x0000;
const HOST_NAME: u8 = 0x00;

pub fn parse_client_hello(payload: &[u8]) -> Option<TlsClientHello> {
    if payload.len() < 9 || payload[0] != TLS_HANDSHAKE || payload[5] != CLIENT_HELLO {
        return None;
    }

    let record_len = usize::from(read_u16(payload, 3)?);
    if payload.len() < 5 + record_len {
        return None;
    }

    let handshake_len = read_u24(payload, 6)? as usize;
    if handshake_len + 4 > record_len {
        return None;
    }

    let mut offset = 9;
    offset += 2;
    offset += 32;

    let session_len = usize::from(*payload.get(offset)?);
    offset += 1 + session_len;

    let cipher_len = usize::from(read_u16(payload, offset)?);
    offset += 2 + cipher_len;

    let compression_len = usize::from(*payload.get(offset)?);
    offset += 1 + compression_len;

    let extensions_len = usize::from(read_u16(payload, offset)?);
    offset += 2;
    let extensions_end = offset.checked_add(extensions_len)?;
    if extensions_end > payload.len() {
        return None;
    }

    let server_name = parse_extensions(payload, offset, extensions_end)?;
    Some(TlsClientHello { server_name })
}

fn parse_extensions(payload: &[u8], mut offset: usize, end: usize) -> Option<Option<String>> {
    while offset + 4 <= end {
        let extension_type = read_u16(payload, offset)?;
        let extension_len = usize::from(read_u16(payload, offset + 2)?);
        offset += 4;

        let extension_end = offset.checked_add(extension_len)?;
        if extension_end > end {
            return None;
        }

        if extension_type == SNI_EXTENSION {
            return Some(parse_sni_extension(payload, offset, extension_end));
        }

        offset = extension_end;
    }

    Some(None)
}

fn parse_sni_extension(payload: &[u8], offset: usize, end: usize) -> Option<String> {
    let list_len = usize::from(read_u16(payload, offset)?);
    let mut cursor = offset + 2;
    let list_end = cursor.checked_add(list_len)?;
    if list_end > end {
        return None;
    }

    while cursor + 3 <= list_end {
        let name_type = *payload.get(cursor)?;
        let name_len = usize::from(read_u16(payload, cursor + 1)?);
        cursor += 3;

        let name_end = cursor.checked_add(name_len)?;
        if name_end > list_end {
            return None;
        }

        if name_type == HOST_NAME {
            return std::str::from_utf8(payload.get(cursor..name_end)?)
                .ok()
                .map(ToOwned::to_owned);
        }

        cursor = name_end;
    }

    None
}

fn read_u16(payload: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *payload.get(offset)?,
        *payload.get(offset + 1)?,
    ]))
}

fn read_u24(payload: &[u8], offset: usize) -> Option<u32> {
    Some(
        (u32::from(*payload.get(offset)?) << 16)
            | (u32::from(*payload.get(offset + 1)?) << 8)
            | u32::from(*payload.get(offset + 2)?),
    )
}
