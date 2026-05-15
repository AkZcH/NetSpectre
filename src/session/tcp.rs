use crate::decoder::transport::TcpFlags;
use crate::models::flow::FlowDirection;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    New,
    SynSeen,
    SynAckSeen,
    Established,
    Closing,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpTracker {
    pub state: TcpState,
    initiator: Option<FlowDirection>,
}

impl Default for TcpTracker {
    fn default() -> Self {
        Self {
            state: TcpState::New,
            initiator: None,
        }
    }
}

impl TcpTracker {
    pub fn initiator(&self) -> Option<FlowDirection> {
        self.initiator
    }

    pub fn observe(&mut self, direction: FlowDirection, flags: TcpFlags) {
        if flags.contains(TcpFlags::RST) {
            self.state = TcpState::Closed;
            return;
        }

        if flags.contains(TcpFlags::FIN) {
            self.state = TcpState::Closing;
            return;
        }

        let has_syn = flags.contains(TcpFlags::SYN);
        let has_ack = flags.contains(TcpFlags::ACK);

        match self.state {
            TcpState::New if has_syn && !has_ack => {
                self.initiator = Some(direction);
                self.state = TcpState::SynSeen;
            }
            TcpState::SynSeen if has_syn && has_ack => {
                self.state = TcpState::SynAckSeen;
            }
            TcpState::SynAckSeen if has_ack && !has_syn => {
                self.state = TcpState::Established;
            }
            TcpState::Closing if has_ack => {
                self.state = TcpState::Closed;
            }
            _ => {}
        }
    }
}
