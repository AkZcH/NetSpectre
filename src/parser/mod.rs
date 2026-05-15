pub mod dns;
pub mod http;
pub mod tls;

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplicationInsight {
    DnsQuery(String),
    HttpHost { method: String, host: String },
    TlsSni(String),
}

impl fmt::Display for ApplicationInsight {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DnsQuery(name) => write!(f, "[DNS] query {name}"),
            Self::HttpHost { method, host } => write!(f, "[HTTP] {method} host {host}"),
            Self::TlsSni(name) => write!(f, "[TLS] SNI {name}"),
        }
    }
}
