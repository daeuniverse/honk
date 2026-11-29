//! Inert twin of connection observation for builds without `native-api`: the
//! recorder is zero-sized and every hook folds away.

use std::{net::SocketAddr, sync::Arc};

use honk_config::types::DialMode;
use honk_outbound::runtime::flow_observation::FlowObserver;

use super::{handoff::HandoffResult, routing::RoutingDecision};
use crate::observe::{Observation, flows::FlowGuard};

#[derive(Debug)]
pub(in crate::control) struct PacketRouteSlot;

const _: () = assert!(size_of::<PacketRouteSlot>() == 0);

impl PacketRouteSlot {
    pub(in crate::control) const ABSENT: Self = Self;
}

#[derive(Debug, Default)]
pub(super) struct RouteTraceSlot;

const _: () = assert!(size_of::<RouteTraceSlot>() == 0);

impl RouteTraceSlot {
    #[inline]
    pub(super) fn kernel() -> Self {
        Self
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn retained_bytes(&self) -> usize {
        0
    }
}

#[derive(Clone, Default)]
pub(in crate::control) struct ConnectionObservation;

const _: () = assert!(size_of::<ConnectionObservation>() == 0);

impl ConnectionObservation {
    #[inline]
    pub(in crate::control) fn begin(
        _native: Option<&Observation>,
        _network: crate::observe::vocab::Network,
        _source: SocketAddr,
        _destination: SocketAddr,
    ) -> Self {
        Self
    }

    #[inline]
    pub(in crate::control) fn begin_in(
        _native: Option<&Observation>,
        _network: crate::observe::vocab::Network,
        _source: SocketAddr,
        _destination: SocketAddr,
    ) -> std::io::Result<Self> {
        Ok(Self)
    }

    #[inline]
    pub(in crate::control) fn flow(&self) -> Option<&Arc<FlowGuard>> {
        None
    }

    #[inline]
    pub(in crate::control) fn observer(
        &self,
        _generation: impl FnOnce() -> u64,
        _purpose: &'static str,
    ) -> Option<FlowObserver> {
        None
    }

    #[inline]
    pub(super) fn selection_observer(&self) -> Option<FlowObserver> {
        None
    }

    #[inline]
    pub(super) fn observe_tcp_plan(
        &mut self,
        _observer: Option<&FlowObserver>,
        build: impl FnOnce() -> crate::control::reload::ResolvedScorePlan,
    ) -> crate::control::reload::ResolvedScorePlan {
        build()
    }

    #[inline]
    pub(super) fn routing_started(&self) {}

    #[inline]
    pub(super) fn take_flow(&mut self) -> Option<Arc<FlowGuard>> {
        None
    }

    #[inline]
    pub(in crate::control) fn packet_facts(
        &mut self,
        _process: crate::control::netstack::ProcessMeta,
        _dscp: u8,
        _mark: Option<u32>,
    ) {
    }

    #[inline]
    pub(super) fn handoff(&mut self, _handoff: Option<&mut HandoffResult>, _expected: bool) {}

    #[inline]
    pub(in crate::control) fn packet_route(&mut self, _slot: PacketRouteSlot) {}

    #[inline]
    pub(super) fn tcp_sniffed(
        &self,
        _sniff: &crate::sniffing::SniffResult,
        _handoff: Option<&HandoffResult>,
    ) {
    }

    #[inline]
    pub(super) fn udp_sniffed(&self, _domain: Option<&str>, _handoff: Option<&HandoffResult>) {}

    #[inline]
    pub(super) fn routed(&mut self, _decision: &mut RoutingDecision) {}

    #[inline]
    pub(super) fn mode_applied(&mut self, _outbound: &str) {}

    #[inline]
    pub(super) fn tcp_dial_mode(
        &self,
        _configured: DialMode,
        _sniff: &crate::sniffing::SniffResult,
        _verification: &'static str,
        _candidates: &[honk_outbound::group::OwnedTarget],
        _domain: Option<&str>,
    ) {
    }

    #[inline]
    pub(super) fn udp_dial_mode(
        &self,
        _configured: DialMode,
        _domain: Option<&str>,
        _verification: &'static str,
        _selected: Option<(&honk_outbound::group::OwnedTarget, Option<&str>)>,
    ) {
    }

    #[inline]
    pub(in crate::control) fn finish(
        &self,
        _state: crate::observe::vocab::ConnectionState,
        _reason: &'static str,
    ) {
    }

    #[inline]
    pub(super) fn first_response(
        &self,
        previous: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Option<Arc<dyn Fn() + Send + Sync>> {
        previous
    }

    #[cfg(target_os = "linux")]
    #[inline]
    pub(super) fn tcp_first_response(&self) {}

    #[inline]
    pub(super) fn udp_preparing(&self) {}
}
