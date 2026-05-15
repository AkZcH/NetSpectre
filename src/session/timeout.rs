use std::time::Duration;

#[derive(Debug, Clone, Copy)]
pub struct SessionTimeouts {
    pub tcp_idle: Duration,
    pub udp_idle: Duration,
}

impl Default for SessionTimeouts {
    fn default() -> Self {
        Self {
            tcp_idle: Duration::from_secs(300),
            udp_idle: Duration::from_secs(60),
        }
    }
}
