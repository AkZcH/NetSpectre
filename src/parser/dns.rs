#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    pub name: String,
}

pub fn parse_query(payload: &[u8]) -> Option<DnsQuery> {
    if payload.len() < 12 {
        return None;
    }

    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let is_response = (flags & 0x8000) != 0;
    if is_response {
        return None;
    }

    let question_count = u16::from_be_bytes([payload[4], payload[5]]);
    if question_count == 0 {
        return None;
    }

    let (name, _) = parse_name(payload, 12, 0)?;
    Some(DnsQuery { name })
}

fn parse_name(payload: &[u8], mut offset: usize, depth: u8) -> Option<(String, usize)> {
    if depth > 8 {
        return None;
    }

    let mut labels = Vec::new();
    let mut consumed = 0usize;
    let mut jumped = false;

    loop {
        let length = *payload.get(offset)?;

        if length == 0 {
            if !jumped {
                consumed += 1;
            }
            break;
        }

        if length & 0xc0 == 0xc0 {
            let second = *payload.get(offset + 1)?;
            let pointer = usize::from(u16::from_be_bytes([length & 0x3f, second]));
            let (suffix, _) = parse_name(payload, pointer, depth + 1)?;
            labels.push(suffix);
            if !jumped {
                consumed += 2;
            }
            break;
        }

        if length > 63 {
            return None;
        }

        offset += 1;
        let end = offset + usize::from(length);
        let label = payload.get(offset..end)?;
        let label = std::str::from_utf8(label).ok()?;
        labels.push(label.to_string());

        if !jumped {
            consumed += 1 + usize::from(length);
        }
        offset = end;
        jumped = false;
    }

    if labels.is_empty() {
        return None;
    }

    Some((labels.join("."), consumed))
}
