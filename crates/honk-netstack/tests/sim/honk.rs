//! honk-netstack host. honk is always the active opener; a smoltcp listener plays the server.

use super::app::{Driver, Plan, Role, StreamError, StreamIo};
use super::engine::{Host, epoch};
use super::smol::Family;
use honk_netstack::{Config, CongestionControl, FlowId, Stack, StreamError as NsError, TcpState};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

pub struct HonkTcp {
    pub stack: Stack,
}

impl HonkTcp {
    pub fn new(family: Family, buffer: usize) -> Self {
        Self::at(
            family.address(Role::Client).into(),
            buffer,
            epoch(),
            CongestionControl::Cubic,
        )
    }

    /// A client stack whose source address is `local`.
    pub fn at(local: IpAddr, buffer: usize, now: Instant, cc: CongestionControl) -> Self {
        let mut cfg = Config::new([7; 32]);
        cfg.congestion_control = cc;
        match local {
            IpAddr::V4(a) => cfg.local_v4 = Some(a),
            IpAddr::V6(a) => cfg.local_v6 = Some(a),
        }
        cfg.tcp_rcv_buf_max = buffer;
        cfg.tcp_snd_buf_max = buffer;
        HonkTcp {
            stack: Stack::new(cfg, now),
        }
    }

    pub fn close_all(&mut self, ids: impl IntoIterator<Item = FlowId>) {
        for id in ids {
            self.stack.tcp_close(id);
        }
    }
}

impl StreamIo for HonkTcp {
    type Id = FlowId;

    fn connected(&self, id: FlowId) -> bool {
        !matches!(
            self.stack.tcp_state(id),
            None | Some(TcpState::SynSent | TcpState::SynReceived)
        )
    }

    fn read(&mut self, id: FlowId, out: &mut [u8]) -> Result<usize, StreamError> {
        self.stack.tcp_read(id, out).map_err(map_err)
    }

    fn write(&mut self, id: FlowId, data: &[u8]) -> Result<usize, StreamError> {
        self.stack.tcp_write(id, data).map_err(map_err)
    }

    fn shutdown(&mut self, id: FlowId) -> Result<(), StreamError> {
        self.stack.tcp_shutdown(id).map_err(map_err)
    }
}

fn map_err(e: NsError) -> StreamError {
    match e {
        NsError::WouldBlock => StreamError::WouldBlock,
        NsError::Closed => StreamError::Closed,
        _ => StreamError::Reset,
    }
}

pub struct HonkHost {
    pub io: HonkTcp,
    pub app: Driver<FlowId>,
    app_indices: HashMap<FlowId, usize>,
}

impl HonkHost {
    pub fn new(family: Family, buffer: usize, plan: Plan) -> Self {
        Self::with_cc(family, buffer, plan, CongestionControl::Cubic)
    }

    pub fn with_cc(family: Family, buffer: usize, plan: Plan, cc: CongestionControl) -> Self {
        let server: IpAddr = family.address(Role::Server).into();
        Self::at_with_cc(
            family.address(Role::Client).into(),
            server,
            buffer,
            plan,
            epoch(),
            cc,
        )
    }

    /// A client at `local` that dials `server:8000+i` for each flow `i`.
    pub fn at(local: IpAddr, server: IpAddr, buffer: usize, plan: Plan, now: Instant) -> Self {
        Self::at_with_cc(local, server, buffer, plan, now, CongestionControl::Cubic)
    }

    pub fn at_with_cc(
        local: IpAddr,
        server: IpAddr,
        buffer: usize,
        plan: Plan,
        now: Instant,
        cc: CongestionControl,
    ) -> Self {
        Self::connect(HonkTcp::at(local, buffer, now, cc), server, plan, now)
    }

    pub fn connect(mut io: HonkTcp, server: IpAddr, plan: Plan, now: Instant) -> Self {
        let ids: Vec<_> = (0..plan.flows)
            .map(|i| {
                let remote = SocketAddr::new(server, 8000 + u16::try_from(i).unwrap());
                io.stack.tcp_connect(now, remote).expect("connect")
            })
            .collect();
        let app_indices = ids.iter().enumerate().map(|(i, &id)| (id, i)).collect();
        let app = Driver::new(plan, Role::Client, ids, now);
        HonkHost {
            io,
            app,
            app_indices,
        }
    }

    pub fn close_all(&mut self) {
        let ids: Vec<_> = self.app.flows.iter().map(|f| f.id).collect();
        self.io.close_all(ids);
    }
}

impl Host for HonkHost {
    fn receive(&mut self, now: Instant, packet: &[u8]) {
        self.io.stack.receive(now, packet);
    }

    fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<usize> {
        self.io.stack.poll_transmit(now, out)
    }

    fn poll_timeout(&self) -> Option<Instant> {
        self.io.stack.poll_timeout()
    }

    fn handle_timeout(&mut self, now: Instant) {
        self.io.stack.handle_timeout(now);
    }

    fn poll_app(&mut self, now: Instant) {
        while let Some((id, _ready)) = self.io.stack.poll_event() {
            self.app.poll_flow(self.app_indices[&id], &mut self.io, now);
        }
        self.io.stack.take_tx_wakeup();
    }
}
