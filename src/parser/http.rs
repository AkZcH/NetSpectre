#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub host: Option<String>,
    pub method: String,
}

pub fn parse_request(payload: &[u8]) -> Option<HttpRequest> {
    let text = std::str::from_utf8(payload).ok()?;
    let header_end = text.find("\r\n\r\n").or_else(|| text.find("\n\n"))?;
    let headers = &text[..header_end];

    let mut lines = headers.lines();
    let request_line = lines.next()?;
    let method = request_line.split_whitespace().next()?.to_string();
    if !is_http_method(&method) {
        return None;
    }

    let host = lines.find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("host")
            .then(|| strip_optional_port(value.trim()).to_string())
    });

    Some(HttpRequest { host, method })
}

fn is_http_method(method: &str) -> bool {
    matches!(
        method,
        "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "OPTIONS" | "PATCH" | "CONNECT" | "TRACE"
    )
}

fn strip_optional_port(host: &str) -> &str {
    if host.starts_with('[') {
        return host;
    }

    host.split_once(':')
        .map(|(hostname, _)| hostname)
        .unwrap_or(host)
}
