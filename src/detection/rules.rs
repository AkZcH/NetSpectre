#[derive(Debug, Clone)]
pub struct DetectionRules {
    pub enable_syn_scan: bool,
    pub enable_port_scan: bool,
    pub syn_scan_threshold: usize,
    pub port_scan_threshold: usize,
}

impl Default for DetectionRules {
    fn default() -> Self {
        Self {
            enable_syn_scan: true,
            enable_port_scan: true,
            syn_scan_threshold: 5,
            port_scan_threshold: 5,
        }
    }
}
