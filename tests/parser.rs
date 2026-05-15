use packet_analyzer_rust::parser::{dns, http, tls};

#[test]
fn parses_dns_query_name() {
    let query = dns::parse_query(&dns_query("www.example.com")).expect("dns query");
    assert_eq!(query.name, "www.example.com");
}

#[test]
fn ignores_dns_responses() {
    let mut payload = dns_query("www.example.com");
    payload[2] = 0x80;
    assert!(dns::parse_query(&payload).is_none());
}

#[test]
fn parses_http_host_header() {
    let payload = b"GET / HTTP/1.1\r\nHost: example.com:80\r\nUser-Agent: test\r\n\r\n";
    let request = http::parse_request(payload).expect("http request");

    assert_eq!(request.method, "GET");
    assert_eq!(request.host.as_deref(), Some("example.com"));
}

#[test]
fn parses_tls_client_hello_sni() {
    let hello = tls_client_hello("github.com");
    let parsed = tls::parse_client_hello(&hello).expect("client hello");

    assert_eq!(parsed.server_name.as_deref(), Some("github.com"));
}

#[test]
fn rejects_truncated_tls_client_hello() {
    let hello = tls_client_hello("github.com");
    assert!(tls::parse_client_hello(&hello[..10]).is_none());
}

fn dns_query(name: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&0x1234u16.to_be_bytes());
    payload.extend_from_slice(&0x0100u16.to_be_bytes());
    payload.extend_from_slice(&1u16.to_be_bytes());
    payload.extend_from_slice(&0u16.to_be_bytes());
    payload.extend_from_slice(&0u16.to_be_bytes());
    payload.extend_from_slice(&0u16.to_be_bytes());

    for label in name.split('.') {
        payload.push(label.len() as u8);
        payload.extend_from_slice(label.as_bytes());
    }
    payload.push(0);
    payload.extend_from_slice(&1u16.to_be_bytes());
    payload.extend_from_slice(&1u16.to_be_bytes());
    payload
}

fn tls_client_hello(server_name: &str) -> Vec<u8> {
    let server_name = server_name.as_bytes();

    let mut sni_data = Vec::new();
    let sni_entry_len = 1 + 2 + server_name.len();
    sni_data.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
    sni_data.push(0);
    sni_data.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
    sni_data.extend_from_slice(server_name);

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni_data);

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(1);
    let len = body.len() as u32;
    handshake.push(((len >> 16) & 0xff) as u8);
    handshake.push(((len >> 8) & 0xff) as u8);
    handshake.push((len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    let mut record = Vec::new();
    record.push(0x16);
    record.extend_from_slice(&0x0301u16.to_be_bytes());
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}
