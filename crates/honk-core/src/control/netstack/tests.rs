use super::*;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use honk_netstack::wire::{self, tcp};
use honk_netstack::{ExcludeSet, Mode};
use tokio::io::{AsyncRead, AsyncWrite};

#[cfg(packet_datapath)]
thread_local! {
    pub(crate) static TX_BATCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(target_os = "linux")]
mod bare;
mod driven;
mod host;
#[cfg(target_os = "linux")]
mod local_tun;
mod offload;
mod progress;
#[cfg(target_os = "linux")]
mod realm;

#[cfg(target_os = "linux")]
impl PacketScope {
    pub(in crate::control) fn begin_local_shutdown_for_test(&self) {
        let mut parked = self.0.inner.lock();
        assert!(parked.active().is_none() && !parked.closing);
        self.0
            .local
            .get()
            .unwrap()
            .begin_shutdown(&mut parked, false);
    }

    pub(crate) fn physical_fixture(
        cfg: Config,
        budget: Arc<MemoryBudget>,
        limits: RuntimeLimits,
        now: Instant,
    ) -> io::Result<(Self, PacketOwner)> {
        let size = usize::from(cfg.mtu.max(1280));
        Self::new_partition(
            cfg,
            budget,
            limits,
            now,
            TxCaps::NONE,
            size,
            ScopeId::allocate().unwrap(),
            0,
            1,
            None,
            true,
            true,
            None,
        )
    }

    pub(crate) fn receive_physical_fixture(
        &self,
        peers: &Arc<crate::xdp::worker::PeerAuthority>,
        packet: &[u8],
        path: crate::xdp::ReturnPath,
        now: Instant,
    ) -> Option<impl Drop + use<>> {
        let (_, _, work) = self
            .receive_realm_timed(
                &PhysicalPacket::parse(packet),
                now,
                now,
                &mut None,
                true,
                |src, pending| peers.retain(self.scope(), src, path, now, pending),
            )
            .unwrap();
        self.after_receive();
        work
    }
}

pub(crate) fn config() -> Config {
    let mut cfg = Config::new([37; 32]);
    cfg.mode = Mode::Transparent {
        exclude: ExcludeSet::default(),
    };
    cfg.mtu = 1280;
    cfg.max_flows = 8;
    cfg.memory_limit = 2 << 20;
    cfg.tcp_rcv_buf_max = 4096;
    cfg.tcp_snd_buf_max = 8192;
    cfg
}

pub(crate) fn limits() -> RuntimeLimits {
    RuntimeLimits {
        max_slots: 8,
        control_frames: 1,
        bulk_frames: 1,
        max_waiters: 4,
    }
}

pub(crate) fn runtime(now: Instant) -> (PacketScope, PacketOwner, Arc<MemoryBudget>) {
    let budget = MemoryBudget::new(32 << 20);
    let (scope, owner) = PacketScope::new(config(), Arc::clone(&budget), limits(), now).unwrap();
    (scope, owner, budget)
}

#[cfg(packet_datapath)]
fn tso_runtime(now: Instant) -> (PacketScope, PacketOwner, Arc<MemoryBudget>) {
    let budget = MemoryBudget::new(32 << 20);
    let caps = TxCaps {
        tso4: true,
        tso6: true,
        ..TxCaps::NONE
    };
    let (scope, owner) =
        PacketScope::new_with_output(config(), budget.clone(), limits(), now, caps, 65535).unwrap();
    scope.prepare_endpoint(None).unwrap();
    scope.open_admission_if(|| true).unwrap();
    (scope, owner, budget)
}

#[cfg(packet_datapath)]
fn bulk(
    driver: &mut PacketDriver,
    at: Instant,
    mut emit: impl FnMut(&[u8], &[&[u8]], Transmit) -> io::Result<()>,
) -> io::Result<TunOutput> {
    for _ in 0..BATCH {
        match driver.write_tun(at, TxClass::Bulk, &mut emit)? {
            TunOutput::Progress => continue,
            out => return Ok(out),
        }
    }
    panic!("exhausted the bulk maintenance budget")
}

fn assert_plain_frame_charge(inner: &Inner, budget: &MemoryBudget, expected_payload: usize) {
    let payload: usize = inner
        .frames
        .iter()
        .map(|frame| frame.as_ref().unwrap().len())
        .sum();
    assert_eq!(payload, expected_payload);
    let arrays = size_of_val(inner.frames.as_ref())
        + size_of_val(inner.output_peers.as_ref())
        + size_of_val(inner.queue.as_ref())
        + size_of_val(inner.slots.as_ref())
        + (inner.slots.len() - inner.frames.len()) * size_of::<Option<(FlowId, usize)>>()
        + inner.slots.len() * 4 * (size_of::<(FlowId, usize)>() + 1)
        + Sources::bytes(inner.slots.len()).unwrap();
    #[cfg(target_os = "linux")]
    let arrays = arrays + size_of_val(inner.physical.tables.quotes.as_ref());
    assert_eq!(inner._storage.bytes(), payload + arrays);
    assert!(budget.used() >= inner._storage.bytes());
}

fn frame_backing(inner: &Inner) -> Vec<(usize, usize)> {
    inner
        .frames
        .iter()
        .map(|frame| {
            let bytes = frame.as_ref().expect("original CPU frame backing");
            (bytes.as_ptr() as usize, bytes.len())
        })
        .collect()
}

fn initial_frame_storage(
    scope: &PacketScope,
    limits: RuntimeLimits,
) -> (Vec<(usize, usize)>, usize, usize) {
    let frame_size = usize::from(config().mtu);
    let layout = ScopeFrameLayout::new(limits, frame_size, 0, 1, false).unwrap();
    let inner = scope.0.protocol().unwrap();
    let backing = frame_backing(&inner);
    assert_eq!(backing.len(), limits.control_frames + limits.bulk_frames);
    assert!(backing.iter().all(|&(_, len)| len == frame_size));
    let payload_bytes = backing.iter().map(|&(_, len)| len).sum::<usize>();
    let storage_bytes = payload_bytes + layout.metadata_bytes;
    assert_eq!(inner._storage.bytes(), storage_bytes);
    let fixed_bytes = storage_bytes + inner.ledger.charged_bytes() + scope.0._metadata.bytes();
    assert_eq!(
        scope.0.budget.used(),
        fixed_bytes + inner.stack.as_ref().unwrap().overhead_reserved()
    );
    (backing, storage_bytes, fixed_bytes)
}

fn context() -> Context<'static> {
    Context::from_waker(Waker::noop())
}

fn output(scope: &PacketScope) -> OutputLease {
    match scope.poll_output(&mut context()) {
        Poll::Ready(Some(output)) => output,
        other => panic!("missing actual stack output: {other:?}"),
    }
}

fn segment(client: SocketAddr, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    segment_with_options(client, seq, ack, flags, payload, tcp::Options::default())
}

pub(super) fn segment_with_options(
    client: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
    options: tcp::Options,
) -> Vec<u8> {
    let dst: SocketAddr = if client.is_ipv6() {
        "[2001:db8::9]:443"
    } else {
        "203.0.113.9:443"
    }
    .parse()
    .unwrap();
    let mut bytes = vec![0; payload.len() + 100];
    let n = tcp::emit_packet(
        &mut bytes,
        client.ip(),
        dst.ip(),
        &tcp::Header {
            src_port: client.port(),
            dst_port: dst.port(),
            seq,
            ack,
            flags,
            window: 60000,
            urgent: 0,
            options,
        },
        [payload, &[]],
    )
    .unwrap();
    bytes.truncate(n);
    bytes
}

fn decode(output: &OutputLease) -> (tcp::Header, Vec<u8>) {
    decode_packet(output.packet())
}

pub(super) fn decode_packet(packet: &[u8]) -> (tcp::Header, Vec<u8>) {
    let ip = wire::parse_ip(packet).unwrap();
    assert_eq!(ip.proto, wire::PROTO_TCP);
    let tcp = &packet[ip.payload];
    assert!(tcp::verify_checksum(ip.src, ip.dst, tcp));
    let (header, offset) = tcp::parse(tcp).unwrap();
    (header, tcp[offset..].to_vec())
}

fn materialized(
    driver: &mut PacketDriver,
    now: Instant,
    class: TxClass,
    packet: &mut [u8],
) -> DirectOutput {
    let MaterializedOutput::Packet(output) = driver.materialize_into(now, class, packet).unwrap()
    else {
        panic!("expected actual direct stack output");
    };
    #[cfg(target_os = "linux")]
    assert_eq!(
        output.destination,
        wire::packet_addresses(&packet[..output.l3_len]).unwrap().1
    );
    assert_eq!(output.owner.class(), class);
    assert!(output.owner.cpu_bytes(output.l3_len).is_none());
    output
}

#[cfg(target_os = "linux")]
#[test]
fn refused_tcp_outputs_target_the_wire_destination_after_slot_removal() {
    let now = Instant::now();
    let client: SocketAddr = "192.0.2.3:44000".parse().unwrap();
    for how in [
        honk_netstack::Refuse::Rst,
        honk_netstack::Refuse::IcmpAdminProhibited,
    ] {
        for generated in [false, true] {
            let (scope, owner, _) = runtime(now);
            let id = scope
                .0
                .with_silent(|inner| {
                    let stack = inner.stack.as_mut().unwrap();
                    assert_eq!(
                        stack.receive(now, &segment(client, 77, 0, tcp::SYN, &[])),
                        Rx::Consumed
                    );
                    let id = stack.poll_accept().unwrap().id;
                    stack.tcp_refuse(id, how);
                    assert_eq!(inner.slot_index(id), None);
                    id
                })
                .unwrap();
            if generated {
                let mut driver = owner.hand_off();
                let mut frame = [0; 1280];
                let output = materialized(&mut driver, now, TxClass::Control, &mut frame);
                assert_eq!(output.owner.flow_id(), Some(id));
                assert_eq!(
                    wire::packet_addresses(&frame[..output.l3_len]).unwrap().1,
                    client.ip()
                );
            } else {
                scope.drive(now);
                let output = output(&scope);
                assert_eq!(output.flow_id(), Some(id));
                let dst = wire::packet_addresses(output.packet()).unwrap().1;
                let inner = scope.0.protocol().unwrap();
                assert_eq!(
                    inner.output_peers[inner.index(output.owner.queued.unwrap().lease)],
                    Some(dst)
                );
                assert_eq!(dst, client.ip());
            }
        }
    }
}

pub(crate) fn handshake(
    scope: &PacketScope,
    now: Instant,
    client: SocketAddr,
    seq: u32,
) -> (FlowIo, u32) {
    handshake_with_class(scope, now, client, seq, TxClass::Control)
}

fn handshake_with_class(
    scope: &PacketScope,
    now: Instant,
    client: SocketAddr,
    seq: u32,
    class: TxClass,
) -> (FlowIo, u32) {
    assert_eq!(
        scope.receive(&segment(client, seq, 0, tcp::SYN, &[]), now),
        Rx::Consumed,
        "SYN from {client}"
    );
    let (syn, io) = scope.poll_accept().expect("new passive TCP flow");
    assert_eq!(syn.client, client);
    assert_eq!(syn.original_dst, "203.0.113.9:443".parse().unwrap());
    assert_eq!(syn.dscp, 0);
    assert_eq!(io.scope(), scope.scope());
    assert_eq!(io.local_addr(), syn.original_dst);
    assert_eq!(io.peer_addr(), client);
    assert_eq!(io.dscp(), syn.dscp);
    scope.drive(now);
    let reply = output(scope);
    assert_eq!(reply.flow_id(), Some(syn.id));
    assert_eq!(reply.class(), class);
    let (header, payload) = decode(&reply);
    assert_eq!(header.flags & (tcp::SYN | tcp::ACK), tcp::SYN | tcp::ACK);
    assert_eq!(header.ack, seq + 1);
    assert!(payload.is_empty());
    let server_seq = header.seq.wrapping_add(1);
    reply.release();
    assert_eq!(
        scope.receive(&segment(client, seq + 1, server_seq, tcp::ACK, &[]), now),
        Rx::Consumed
    );
    (io, server_seq)
}

fn assert_shared_slots(scope: &PacketScope, ids: &[FlowId]) {
    let inner = scope.0.protocol().unwrap();
    inner.assert_slot_index();
    assert_eq!(inner.slot_index.len(), ids.len());
    for &id in ids {
        assert!(inner.slot_index(id).is_some());
    }
    #[cfg(target_os = "linux")]
    {
        assert!(inner.local_peers.is_none());
        assert!(inner.protocol.local_pending.is_empty());
    }
}

#[test]
fn slot_index_direct_accept_without_realm_credit_survives_abort() {
    let now = Instant::now();
    let (scope, owner, budget) = runtime(now);
    {
        let inner = scope.0.protocol().unwrap();
        assert!(inner.custody.resources.is_none());
        assert!(inner.half_open.is_empty());
        assert_eq!(inner.slot_index.max_slots(), limits().max_slots);
    }
    let client = "10.0.0.2:40000".parse().unwrap();
    assert_eq!(
        scope.receive(&segment(client, 100, 0, tcp::SYN, &[]), now),
        Rx::Consumed
    );
    assert_shared_slots(&scope, &[]);
    let (syn, io) = scope.poll_accept().unwrap();
    assert_shared_slots(&scope, &[syn.id]);
    scope.drive(now);
    let synack = output(&scope);
    assert_eq!(synack.flow_id(), Some(syn.id));
    scope.shutdown(true);
    drop(io);
    assert_shared_slots(&scope, &[syn.id]);
    synack.release();
    assert_shared_slots(&scope, &[]);
    drop((scope, owner));
    assert_eq!(budget.used(), 0);
}

fn accept_reused_slot(
    scope: &PacketScope,
    client: SocketAddr,
    old: FlowId,
    later: Instant,
) -> (SynInfo, FlowIo) {
    let syn = segment(client, 900, 0, tcp::SYN, &[]);
    assert_eq!(scope.receive(&syn, later), Rx::Consumed);
    let (syn, next) = scope.poll_accept().unwrap();
    assert_eq!(old.index(), syn.id.index());
    assert_ne!(old, syn.id);
    assert_shared_slots(scope, &[old, syn.id]);
    (syn, next)
}

#[test]
fn slot_index_shared_time_wait_and_out_of_order_completions() {
    for old_first in [true, false] {
        let budget = MemoryBudget::new(32 << 20);
        let now = Instant::now();
        let limits = RuntimeLimits {
            max_slots: 1,
            control_frames: 2,
            ..limits()
        };
        let (scope, owner) = PacketScope::new(config(), Arc::clone(&budget), limits, now).unwrap();
        let client = "10.0.0.2:40000".parse().unwrap();
        let (mut flow, _) = handshake(&scope, now, client, 100);
        let old = flow.flow_id();
        let retired = Arc::new(AtomicUsize::new(0));
        let fired = Arc::clone(&retired);
        flow.set_retirement_callback(move || {
            fired.fetch_add(1, Ordering::SeqCst);
        })
        .unwrap();
        let ack = export_final_ack(&scope, &mut flow, now);
        drop(flow);
        scope.drive(now);
        assert_eq!(scope.stats().unwrap().timewait_entries, 1);
        assert_shared_slots(&scope, &[old]);
        let later = now + Duration::from_secs(61);
        scope.drive(later);
        assert_eq!(scope.stats().unwrap().timewait_entries, 0);
        assert_shared_slots(&scope, &[old]);
        let (syn, next) = accept_reused_slot(&scope, client, old, later);
        scope.drive(later);
        let synack = output(&scope);
        assert_eq!(synack.flow_id(), Some(syn.id));
        let check = |old_live: bool, new_outputs: usize| {
            let inner = scope.0.protocol().unwrap();
            inner.assert_slot_index();
            assert_eq!(inner.slot_index.active(&old), None);
            assert_eq!(inner.slot_index.is_alias(&old), old_live);
            assert_eq!(inner.slot_index(old).is_some(), old_live);
            assert_eq!(retired.load(Ordering::SeqCst), usize::from(!old_live));
            let &i = inner.slot_index.active(&syn.id).unwrap();
            assert_eq!(inner.slots[i].as_ref().unwrap().outputs, new_outputs);
            if let Some(j) = inner.slot_index(old) {
                assert_ne!(i, j);
                assert_eq!(inner.slots[j].as_ref().unwrap().outputs, 1);
            }
        };
        check(true, 1);
        if old_first {
            ack.release();
            check(false, 1);
            synack.release();
        } else {
            synack.release();
            check(true, 0);
            ack.release();
        }
        check(false, 0);
        assert_shared_slots(&scope, &[syn.id]);
        scope.shutdown(true);
        drop(next);
        assert_shared_slots(&scope, &[]);
        drop((scope, owner));
        assert_eq!(budget.used(), 0);
    }
}

#[test]
fn slot_index_callback_can_reenter_accept_and_displace_its_own_generation() {
    let now = Instant::now();
    let (scope, owner, budget) = runtime(now);
    let client = "10.0.0.2:40000".parse().unwrap();
    let (mut flow, _) = handshake(&scope, now, client, 100);
    let old = flow.flow_id();
    let later = now + Duration::from_secs(61);
    let callback = scope.clone();
    let successor = Arc::new(Mutex::new(None));
    let result = Arc::clone(&successor);
    flow.set_retirement_callback(move || {
        assert!(callback.0.inner.try_lock().is_some());
        assert_shared_slots(&callback, &[old]);
        let (syn, next) = accept_reused_slot(&callback, client, old, later);
        let inner = callback.0.protocol().unwrap();
        let index = inner.slot_index(old).unwrap();
        assert!(inner.slots[index].as_ref().unwrap().retiring);
        assert!(inner.slot_index.is_alias(&old));
        assert!(inner.slot_index.active(&syn.id).is_some());
        drop(inner);
        *result.lock() = Some(next);
    })
    .unwrap();
    let ack = export_final_ack(&scope, &mut flow, now);
    drop(flow);
    scope.drive(later);
    assert!(successor.lock().is_none());
    ack.release();
    let next = successor.lock().take().unwrap();
    assert_shared_slots(&scope, &[next.flow_id()]);
    assert_eq!(scope.0.protocol().unwrap().slot_index(old), None);
    scope.drive(later);
    let synack = output(&scope);
    assert_eq!(synack.flow_id(), Some(next.flow_id()));
    synack.release();
    scope.shutdown(true);
    drop(next);
    assert_shared_slots(&scope, &[]);
    drop((scope, owner));
    assert_eq!(budget.used(), 0);
}

#[test]
fn host_process_is_bound_only_to_the_new_flow_id() {
    let now = Instant::now();
    let (scope, _owner, _) = runtime(now);
    let first = "192.0.2.1:40000".parse().unwrap();
    let other = "192.0.2.1:40001".parse().unwrap();
    let metadata = |pid| ProcessMeta::test_gateway(pid, "");
    let receive = |client, result: Option<io::Result<ProcessMeta>>| {
        let syn = segment(client, 100, 0, tcp::SYN, &[]);
        scope
            .0
            .with(|inner| {
                let (rx, report) =
                    inner.receive_checked(&syn, RxMeta::VERIFY, now, now, None, |_| true);
                inner
                    .bind_host_process(rx, report, |_, source| {
                        assert_eq!(source.src, client);
                        result.expect("retransmitted SYN performed another lookup")
                    })
                    .0
            })
            .unwrap()
    };
    assert_eq!(
        receive(first, Some(Err(io::ErrorKind::WouldBlock.into()))),
        Rx::Dropped(DropReason::Stale)
    );
    assert!(scope.poll_accept().is_none());
    assert_eq!(receive(other, Some(Ok(metadata(42)))), Rx::Consumed);
    assert_eq!(receive(first, Some(Ok(metadata(19)))), Rx::Consumed);
    assert_eq!(receive(other, None), Rx::Consumed);
    let mut flows = [
        scope.poll_accept().unwrap().1,
        scope.poll_accept().unwrap().1,
    ];
    flows.sort_by_key(FlowIo::peer_addr);
    assert_eq!(flows[0].peer_addr(), first);
    assert_eq!(flows[0].process(), Some(metadata(19)));
    assert_eq!(flows[1].process(), Some(metadata(42)));
    assert!(flows.iter().all(|flow| flow.packet_source().is_none()));
}

#[test]
fn flow_io_retains_the_first_admitted_syn_dscp_for_both_families() {
    for client in ["10.0.0.2:40000", "[fd00::2]:40000"] {
        let client: SocketAddr = client.parse().unwrap();
        for dscp in [0, 46] {
            let now = Instant::now();
            let (scope, _owner, _) = runtime(now);
            let mut first = segment(client, 100, 0, tcp::SYN, &[]);
            let mut retry = first.clone();
            for (packet, value) in [(&mut first, dscp), (&mut retry, 46 - dscp)] {
                let traffic_class = value << 2 | 3;
                if client.is_ipv6() {
                    packet[0] = 0x60 | traffic_class >> 4;
                    packet[1] = traffic_class << 4;
                } else {
                    packet[1] = traffic_class;
                    packet[10..12].fill(0);
                    let checksum = wire::checksum::checksum(&packet[..20]);
                    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
                }
            }
            let mut forged = retry.clone();
            forged[wire::ip_header_len(client.is_ipv6()) + 16] ^= 1;
            assert_eq!(
                scope.receive(&forged, now),
                Rx::Dropped(DropReason::Checksum)
            );
            assert!(scope.poll_accept().is_none());
            assert_eq!(scope.receive(&first, now), Rx::Consumed);
            assert_eq!(scope.receive(&retry, now), Rx::Consumed);
            assert_eq!(
                scope.receive(&forged, now),
                Rx::Dropped(DropReason::Checksum)
            );
            let (syn, io) = scope.poll_accept().unwrap();
            assert_eq!((syn.client, syn.dscp, io.dscp()), (client, dscp, dscp));
            assert_eq!(scope.receive(&retry, now), Rx::Consumed);
            assert_eq!(
                scope.receive(&forged, now),
                Rx::Dropped(DropReason::Checksum)
            );
            assert_eq!(io.dscp(), dscp);
            assert!(scope.poll_accept().is_none());
            scope.drive(now);
            let reply = output(&scope);
            assert_eq!(decode(&reply).0.flags, tcp::SYN | tcp::ACK);
            assert_eq!(wire::parse_ip(reply.packet()).unwrap().dscp, 0);
        }
    }
}

#[test]
fn constructor_shares_the_supplied_ceiling_and_refunds_partial_failure() {
    let now = Instant::now();
    let (scope, owner, budget) = runtime(now);
    assert!(Arc::ptr_eq(&scope.budget(), &budget));
    let required = budget.used();
    assert!(required > 3 * 1280);
    drop(owner);
    drop(scope);
    assert_eq!(budget.used(), 0);

    let shared = MemoryBudget::new(required * 2 - 1);
    let (first, owner) = PacketScope::new(config(), Arc::clone(&shared), limits(), now).unwrap();
    assert_eq!(shared.used(), required);
    assert!(PacketScope::new(config(), Arc::clone(&shared), limits(), now).is_err());
    assert_eq!(shared.used(), required);
    drop(owner);
    drop(first);
    assert_eq!(shared.used(), 0);
}

#[test]
fn closed_admission_keeps_established_reads_writes_and_original_addresses() {
    let now = Instant::now();
    let (scope, _owner, _) = runtime(now);
    let client = "10.0.0.2:40000".parse().unwrap();
    let (mut io, server_seq) = handshake(&scope, now, client, 100);
    scope.close_admission();
    let stranger = "10.0.0.3:40001".parse().unwrap();
    assert!(matches!(
        scope.receive(&segment(stranger, 200, 0, tcp::SYN, &[]), now),
        Rx::Dropped(_)
    ));
    assert!(scope.poll_accept().is_none());
    assert_eq!(
        scope.receive(&segment(client, 101, server_seq, tcp::ACK, b"hello"), now),
        Rx::Consumed
    );
    let mut bytes = [0; 5];
    let mut read = tokio::io::ReadBuf::new(&mut bytes);
    assert!(matches!(
        std::pin::Pin::new(&mut io).poll_read(&mut context(), &mut read),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(read.filled(), b"hello");
    assert!(matches!(
        std::pin::Pin::new(&mut io).poll_write(&mut context(), b"world"),
        Poll::Ready(Ok(5))
    ));
    scope.drive(now + Duration::from_millis(50));
    let reply = loop {
        let packet = output(&scope);
        if !decode(&packet).1.is_empty() {
            break packet;
        }
        packet.release();
    };
    assert_eq!(decode(&reply).1, b"world");
    let ip = wire::parse_ip(reply.packet()).unwrap();
    assert_eq!(ip.src, io.local_addr().ip());
    assert_eq!(ip.dst, io.peer_addr().ip());
}

#[cfg(target_os = "linux")]
#[test]
fn split_remote_requires_open_attachment() {
    use honk_netstack::StreamError;

    let now = Instant::now();
    let (scope, _owner, _) = runtime(now);
    let (mut flow, _) = handshake(&scope, now, "10.0.0.2:40000".parse().unwrap(), 100);
    let Err(error) = flow.split_remote_mut() else {
        panic!("an open stream without a remote attachment must be stale");
    };
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    let cause = error.get_ref().unwrap().downcast_ref::<StreamError>();
    assert_eq!(cause, Some(&StreamError::Stale));

    flow.abort();
    let Err(error) = flow.split_remote_mut() else {
        panic!("a closed stream must reject the split");
    };
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
}

#[test]
fn mixed_direct_cpu_batch_retains_original_flows_through_reuse_and_close() {
    let now = Instant::now();
    let client = "10.0.0.2:40000".parse().unwrap();
    let mut runtimes = Vec::new();
    let mut outputs = Vec::new();
    for _ in 0..2 {
        let budget = MemoryBudget::new(32 << 20);
        let frame_limits = RuntimeLimits {
            control_frames: 2,
            bulk_frames: 2,
            ..limits()
        };
        let (scope, owner) =
            PacketScope::new(config(), Arc::clone(&budget), frame_limits, now).unwrap();
        let frame_storage = initial_frame_storage(&scope, frame_limits);
        let (mut io, server_seq) = handshake(&scope, now, client, 100);
        let old = io.flow_id();
        let retired = Arc::new(AtomicUsize::new(0));
        let callback_scope = scope.clone();
        let observed = Arc::clone(&retired);
        let callback = move || {
            assert!(callback_scope.0.inner.try_lock().is_some());
            let _ = callback_scope.stats();
            observed.fetch_add(1, Ordering::SeqCst);
        };
        let callback_bytes = std::mem::size_of_val(&callback);
        let before_install = budget.used();
        io.set_retirement_callback(callback).unwrap();
        assert_eq!(budget.used(), before_install + callback_bytes);
        assert!(matches!(
            std::pin::Pin::new(&mut io).poll_write(&mut context(), b"cpu-old"),
            Poll::Ready(Ok(7))
        ));
        scope.drive(now);
        let cpu = output(&scope);
        let cpu_bytes = cpu.packet().to_vec();
        let cpu = cpu.into_owner();
        assert_eq!(decode_packet(&cpu_bytes).1, b"cpu-old");
        let mut driver = owner.hand_off();
        assert!(matches!(
            std::pin::Pin::new(&mut io).poll_write(&mut context(), b"direct-old"),
            Poll::Ready(Ok(10))
        ));
        driver.begin_turn(now);
        let mut packet = [0; 1280];
        let direct = materialized(&mut driver, now, TxClass::Bulk, &mut packet);
        assert_eq!(direct.owner.flow_id(), Some(old));
        assert_eq!(decode_packet(&packet[..direct.l3_len]).1, b"direct-old");
        assert_eq!(cpu.cpu_bytes(cpu_bytes.len()).unwrap(), cpu_bytes);
        assert_eq!(
            scope.receive(&segment(client, 101, server_seq, tcp::ACK, b"data"), now),
            Rx::Consumed
        );
        let ack_time = now + Duration::from_millis(50);
        driver.begin_turn(ack_time);
        let mut control_packet = [0; 1280];
        let ack = materialized(&mut driver, ack_time, TxClass::Control, &mut control_packet);
        assert_eq!(decode_packet(&control_packet[..ack.l3_len]).0.ack, 105);
        drop(ack);
        io.abort();
        drop(io);
        driver.begin_turn(ack_time);
        let reset = materialized(&mut driver, ack_time, TxClass::Control, &mut control_packet);
        assert_eq!(reset.owner.flow_id(), Some(old));
        assert_ne!(
            decode_packet(&control_packet[..reset.l3_len]).0.flags & tcp::RST,
            0
        );
        driver.finish_turn(&mut context(), ack_time);
        assert_eq!(retired.load(Ordering::SeqCst), 0);
        assert!(scope.retains_tcp(client, "203.0.113.9:443".parse().unwrap()));
        assert_eq!(
            scope.receive(&segment(client, 900, 0, tcp::SYN, &[]), ack_time),
            Rx::Consumed
        );
        let (_, new_io) = scope.poll_accept().unwrap();
        assert_ne!(new_io.flow_id(), old);
        driver.begin_turn(ack_time);
        let mut new_packet = [0; 1280];
        let new_synack = materialized(&mut driver, ack_time, TxClass::Control, &mut new_packet);
        assert_eq!(new_synack.owner.flow_id(), Some(new_io.flow_id()));
        let frames = [packet, control_packet, new_packet];
        scope.shutdown(false);
        let after_retirement = budget.used() - callback_bytes;
        outputs.extend([cpu, direct.owner, reset.owner]);
        runtimes.push((
            scope,
            owner,
            driver,
            new_io,
            new_synack,
            retired,
            old,
            frame_storage,
            (budget, after_retirement),
            frames,
        ));
    }
    assert_eq!(runtimes[0].6, runtimes[1].6, "FlowIds are Stack-local");
    assert_ne!(runtimes[0].0.scope(), runtimes[1].0.scope());
    let mut batch: [Option<&mut OutputOwner>; 6] = std::array::from_fn(|_| None);
    for (cell, output) in batch.iter_mut().zip(&mut outputs) {
        *cell = Some(output);
    }
    batch.swap(1, 4);
    OutputOwner::release_batch(&mut batch);
    assert!(batch.iter().all(Option::is_none));
    assert!(outputs.iter().all(|output| output.queued.is_none()));
    drop(outputs);
    for (
        scope,
        owner,
        mut driver,
        new_io,
        new_synack,
        retired,
        old,
        (backing, storage_bytes, fixed_bytes),
        (budget, after_retirement),
        _frames,
    ) in runtimes
    {
        assert_eq!(retired.load(Ordering::SeqCst), 1);
        assert_eq!(budget.used(), after_retirement);
        {
            let inner = scope.0.protocol().unwrap();
            assert!(!inner.slots.iter().flatten().any(|slot| slot.id == old));
            let current = inner
                .slots
                .iter()
                .flatten()
                .find(|slot| slot.id == new_io.flow_id())
                .unwrap();
            assert_eq!(
                current.outputs, 1,
                "old returns cannot debit the reused tuple"
            );
            assert_eq!(inner.ledger.outstanding_tx().count(), 1);
            assert_eq!(inner.output_peers.iter().flatten().count(), 1);
            assert_eq!(frame_backing(&inner), backing);
            assert_eq!(inner._storage.bytes(), storage_bytes);
            assert_plain_frame_charge(&inner, &budget, 4 * 1280);
        }
        scope.shutdown(true);
        assert_eq!(budget.used(), fixed_bytes);
        drop(new_io);
        driver.finish_turn(&mut context(), now);
        assert!(!scope.0.inner.lock().finished);
        drop(new_synack);
        driver.finish_turn(&mut context(), now);
        assert!(scope.0.inner.lock().finished);
        assert!(scope.0.inner.lock().rights == Rights::Returned);
        assert_eq!(retired.load(Ordering::SeqCst), 1);
        assert_eq!(budget.used(), fixed_bytes);
        drop((driver, owner, scope));
        assert_eq!(budget.used(), 0);
    }
}

#[tokio::test]
async fn class_batch_exports_bounded_wrapped_bulk_without_consuming_control() {
    let now = Instant::now();
    let budget = MemoryBudget::new(32 << 20);
    let mut limits = limits();
    limits.bulk_frames = 3;
    let (scope, _owner) = PacketScope::new(config(), budget, limits, now).unwrap();
    let client = "10.0.0.2:40000".parse().unwrap();
    let (mut io, server_seq) = handshake(&scope, now, client, 100);
    let sender = scope.datagram_sender("203.0.113.9:53".parse().unwrap());
    for _ in 0..2 {
        sender.send_to(b"prime", client).await.unwrap();
        output(&scope).release();
    }
    assert_eq!(scope.0.protocol().unwrap().head, 3);
    for (index, payload) in [
        b"first".as_slice(),
        b"second".as_slice(),
        b"third".as_slice(),
    ]
    .into_iter()
    .enumerate()
    {
        assert!(matches!(
            std::pin::Pin::new(&mut io).poll_write(&mut context(), payload),
            Poll::Ready(Ok(n)) if n == payload.len()
        ));
        scope.drive(now + Duration::from_millis(index as u64));
    }
    assert_eq!(
        scope.receive(&segment(client, 101, server_seq, tcp::ACK, b"data"), now),
        Rx::Consumed
    );
    scope.drive(now + Duration::from_millis(50));
    let mut bulk: [Option<OutputLease>; 3] = std::array::from_fn(|_| None);
    assert_eq!(
        scope.poll_outputs_class(&mut context(), TxClass::Bulk, &mut bulk[..2]),
        Poll::Ready(Some(2))
    );
    assert!(bulk[2].is_none());
    for (output, payload) in bulk[..2]
        .iter()
        .zip([b"first".as_slice(), b"second".as_slice()])
    {
        let output = output.as_ref().unwrap();
        assert_eq!(output.class(), TxClass::Bulk);
        assert_eq!(output.flow_id(), Some(io.flow_id()));
        assert_eq!(decode(output).1, payload);
    }
    let Poll::Ready(Some(ack)) = scope.poll_output_class(&mut context(), TxClass::Control) else {
        panic!("control output stranded behind wrapped bulk");
    };
    assert_eq!(decode(&ack).0.ack, 105);
    assert!(
        scope
            .poll_output_class(&mut context(), TxClass::Control)
            .is_pending()
    );
    OutputLease::release_batch(&mut bulk.each_mut().map(Option::as_mut));
    drop(bulk);
    let last = output(&scope);
    assert_eq!(decode(&last).1, b"third");
    last.release();
    assert!(scope.poll_output(&mut context()).is_pending());
}

struct Wakes {
    scope: PacketScope,
    count: AtomicUsize,
}

impl std::task::Wake for Wakes {
    fn wake(self: Arc<Self>) {
        assert!(
            self.scope.0.inner.try_lock().is_some(),
            "wake under scope lock"
        );
        self.count.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn shutdown_waits_for_handshake_connected_readiness_before_emitting_fin() {
    let now = Instant::now();
    let (scope, _owner, _) = runtime(now);
    let client = "10.0.0.2:40000".parse().unwrap();
    assert_eq!(
        scope.receive(&segment(client, 100, 0, tcp::SYN, &[]), now),
        Rx::Consumed
    );
    let (_, mut io) = scope.poll_accept().unwrap();
    scope.drive(now);
    let synack = output(&scope);
    let header = decode(&synack).0;
    assert_eq!(header.flags, tcp::SYN | tcp::ACK);
    let server_seq = header.seq.wrapping_add(1);
    synack.release();

    let wakes = Arc::new(Wakes {
        scope: scope.clone(),
        count: AtomicUsize::new(0),
    });
    let waker = Waker::from(Arc::clone(&wakes));
    let mut cx = Context::from_waker(&waker);
    assert!(
        std::pin::Pin::new(&mut io)
            .poll_shutdown(&mut cx)
            .is_pending()
    );
    assert_eq!(wakes.count.load(Ordering::SeqCst), 0);
    scope.drive(now);
    assert!(scope.poll_output(&mut context()).is_pending());
    assert_eq!(
        scope.receive(&segment(client, 101, server_seq, tcp::ACK, &[]), now),
        Rx::Consumed
    );
    assert_eq!(wakes.count.load(Ordering::SeqCst), 1);
    assert!(matches!(
        std::pin::Pin::new(&mut io).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    scope.drive(now);
    let fin = output(&scope);
    let (header, payload) = decode(&fin);
    assert_eq!(header.flags, tcp::FIN | tcp::ACK);
    assert_eq!(header.seq, server_seq);
    assert_eq!(header.ack, 101);
    assert!(payload.is_empty());
}

#[test]
fn flush_is_a_noop_until_scope_abort_discards_queued_output() {
    for owner_drop in [false, true] {
        let now = Instant::now();
        let (scope, owner, _) = runtime(now);
        let mut owner = Some(owner);
        let (mut io, _) = handshake(&scope, now, "10.0.0.2:40000".parse().unwrap(), 100);
        assert!(matches!(
            std::pin::Pin::new(&mut io).poll_write(&mut context(), b"unacknowledged"),
            Poll::Ready(Ok(14))
        ));
        scope.drive(now);
        assert_eq!(scope.0.protocol().unwrap().queued, 1);
        assert!(matches!(
            std::pin::Pin::new(&mut io).poll_flush(&mut context()),
            Poll::Ready(Ok(()))
        ));
        scope.shutdown(false);
        assert!(matches!(
            std::pin::Pin::new(&mut io).poll_flush(&mut context()),
            Poll::Ready(Ok(()))
        ));
        if owner_drop {
            drop(owner.take());
        } else {
            scope.shutdown(true);
        }
        assert_eq!(scope.0.protocol().unwrap().queued, 0);
        assert!(matches!(
            std::pin::Pin::new(&mut io).poll_flush(&mut context()),
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionAborted
        ));
    }
}

fn flush_with_scope_locked(
    scope: &PacketScope,
    flow: &mut FlowIo,
    timeout: Duration,
) -> (bool, Poll<io::Result<()>>) {
    let (started, entered) = std::sync::mpsc::sync_channel(0);
    let (sent, result) = std::sync::mpsc::channel();
    std::thread::scope(|threads| {
        let guard = scope.0.inner.lock();
        threads.spawn(move || {
            started.send(()).unwrap();
            sent.send(std::pin::Pin::new(flow).poll_flush(&mut context()))
                .unwrap();
        });
        entered.recv().unwrap();
        let early = result.recv_timeout(timeout);
        drop(guard);
        match early {
            Ok(poll) => (true, poll),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => (false, result.recv().unwrap()),
            Err(error) => panic!("flush thread exited: {error}"),
        }
    })
}

#[test]
fn ordinary_flush_completes_under_the_held_scope_lock() {
    let now = Instant::now();
    let (scope, _owner, _) = runtime(now);
    let (mut flow, _) = handshake(&scope, now, "10.0.0.2:40000".parse().unwrap(), 100);
    let (early, poll) = flush_with_scope_locked(&scope, &mut flow, Duration::from_secs(2));
    assert!(early, "ordinary flush waited for the scope lock");
    assert!(matches!(poll, Poll::Ready(Ok(()))));
    flow.abort();
    assert!(
        matches!(std::pin::Pin::new(&mut flow).poll_flush(&mut context()), Poll::Ready(Err(e)) if e.kind()==closed().kind())
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn auxiliary_flush_waits_for_the_binding_transaction_and_observes_pause() {
    let (scope, owner) =
        auxiliary_scope(1420, CongestionControl::Cubic, &MemoryBudget::new(4 << 20)).unwrap();
    let mut driver = owner.hand_off();
    driver.resume_auxiliary(1420, || true).unwrap();
    let (mut flow, _) = handshake(
        &scope,
        Instant::now(),
        "192.0.2.4:40000".parse().unwrap(),
        1,
    );
    let (early, poll) = flush_with_scope_locked(&scope, &mut flow, Duration::from_millis(50));
    assert!(!early, "auxiliary flush bypassed the binding lock");
    assert!(matches!(poll, Poll::Ready(Ok(()))));
    driver.begin_auxiliary_pause().unwrap();
    assert!(
        matches!(std::pin::Pin::new(&mut flow).poll_flush(&mut context()), Poll::Ready(Err(e)) if e.kind()==closed().kind())
    );
    drop(flow);
    driver.drain_auxiliary().await.unwrap();
}

fn export_final_ack(scope: &PacketScope, io: &mut FlowIo, now: Instant) -> OutputLease {
    let client = io.peer_addr();
    assert!(matches!(
        std::pin::Pin::new(&mut *io).poll_shutdown(&mut context()),
        Poll::Ready(Ok(()))
    ));
    scope.drive(now);
    let fin = output(scope);
    let (header, _) = decode(&fin);
    assert_ne!(header.flags & tcp::FIN, 0);
    let ack = header.seq.wrapping_add(1);
    fin.release();
    assert_eq!(
        scope.receive(&segment(client, 101, ack, tcp::FIN | tcp::ACK, &[]), now),
        Rx::Consumed
    );
    scope.drive(now);
    let final_ack = output(scope);
    assert_eq!(final_ack.flow_id(), Some(io.flow_id()));
    final_ack
}

#[cfg(target_os = "linux")]
#[test]
fn auxiliary_short_connections_share_one_timewait_window() -> anyhow::Result<()> {
    for limit in [CAPTURE_MEMORY, 512 << 20] {
        let root = MemoryBudget::new(limit);
        let (scope, owner) = auxiliary_scope(1420, CongestionControl::Cubic, &root)?;
        let mut driver = owner.hand_off();
        driver.resume_auxiliary(1420, || true)?;
        let now = Instant::now();
        let mut ports = 40000..40128;
        // Fill the old slab with compact entries before the next burst of SYNs.
        for batch in [16, 16, 32, 32, 32] {
            let flows: Vec<_> = ports
                .by_ref()
                .take(batch)
                .map(|port| {
                    let client = ([192, 0, 2, 1], port).into();
                    let class = scope.0.protocol().unwrap().next_tx;
                    handshake_with_class(&scope, now, client, 100, class).0
                })
                .collect();
            assert_eq!(scope.stats().unwrap().flows as usize, batch);
            for mut flow in flows {
                export_final_ack(&scope, &mut flow, now).release();
            }
            scope.drive(now);
            assert_eq!(scope.stats().unwrap().timewait_entries, 128 - ports.len());
        }
        scope.drive(now + Duration::from_secs(59));
        let stats = scope.stats().unwrap();
        assert_eq!(stats.flows, 0);
        assert_eq!(stats.timewait_entries, 128);
        assert_eq!(stats.drops[DropReason::Capacity as usize], 0);
        scope.drive(now + Duration::from_secs(61));
        assert_eq!(scope.stats().unwrap().timewait_entries, 0);
    }
    Ok(())
}

#[test]
fn compact_timewait_and_exported_final_ack_both_gate_retirement() {
    let now = Instant::now();
    let (scope, _owner, _) = runtime(now);
    let client = "10.0.0.2:40000".parse().unwrap();
    let (mut io, _) = handshake(&scope, now, client, 100);
    let retired = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&retired);
    io.set_retirement_callback(move || {
        observed.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
    let final_ack = export_final_ack(&scope, &mut io, now);
    let retiring = io.retire();
    let mut retiring = pin!(retiring);
    assert!(retiring.as_mut().poll(&mut context()).is_pending());
    scope.drive(now);
    scope.drive(now + Duration::from_secs(59));
    assert!(retiring.as_mut().poll(&mut context()).is_pending());
    scope.drive(now + Duration::from_secs(61));
    assert_eq!(retired.load(Ordering::SeqCst), 0);
    assert!(retiring.as_mut().poll(&mut context()).is_pending());
    final_ack.release();
    assert_eq!(retired.load(Ordering::SeqCst), 1);
    assert!(matches!(
        retiring.as_mut().poll(&mut context()),
        Poll::Ready(Ok(()))
    ));
}

#[test]
fn retirement_wait_only_wakes_after_exact_timewait_and_output_completion() {
    let now = Instant::now();
    let (scope, owner) = PacketScope::new(
        config(),
        MemoryBudget::new(32 << 20),
        RuntimeLimits {
            // The final ACK stays exported while the other flow sends data.
            bulk_frames: 2,
            ..limits()
        },
        now,
    )
    .unwrap();
    let client = "10.0.0.2:40000".parse().unwrap();
    let other_client = "10.0.0.2:40001".parse().unwrap();
    let (mut io, _) = handshake(&scope, now, client, 100);
    let (mut other, server) = handshake_with_class(&scope, now, other_client, 100, TxClass::Bulk);
    let other_id = other.flow_id();
    let mut first = io.retirement();
    let mut second = io.retirement();
    let mut cancelled = io.retirement();
    let final_ack = export_final_ack(&scope, &mut io, now);
    drop(io);
    let mut driver = owner.hand_off();
    let counts = [(); 5].map(|()| {
        Arc::new(Wakes {
            scope: scope.clone(),
            count: AtomicUsize::new(0),
        })
    });
    let [device, old, current, sibling, cancel] =
        counts.each_ref().map(|c| Waker::from(Arc::clone(c)));
    let counts = || counts.each_ref().map(|c| c.count.load(Ordering::SeqCst));
    let mut device_cx = Context::from_waker(&device);
    driver.service(&mut device_cx, now);
    assert_eq!(scope.stats().unwrap().timewait_entries, 1);

    let mut first = pin!(first.wait());
    let mut second = pin!(second.wait());
    assert!(
        first
            .as_mut()
            .poll(&mut Context::from_waker(&old))
            .is_pending()
    );
    assert_eq!(
        counts()[0],
        0,
        "retirement registration woke the packet driver before exact completion"
    );
    assert!(
        first
            .as_mut()
            .poll(&mut Context::from_waker(&current))
            .is_pending()
    );
    assert!(
        second
            .as_mut()
            .poll(&mut Context::from_waker(&sibling))
            .is_pending()
    );
    {
        let mut waiting = pin!(cancelled.wait());
        assert!(
            waiting
                .as_mut()
                .poll(&mut Context::from_waker(&cancel))
                .is_pending()
        );
    }
    assert_eq!(
        counts(),
        [0; 5],
        "retirement repoll or cancellation notified the driver"
    );
    driver.finish_turn(&mut device_cx, now);
    assert!(
        driver.fallback.is_none(),
        "retirement armed a readiness timer"
    );

    assert!(matches!(
        std::pin::Pin::new(&mut other).poll_write(&mut context(), b"other"),
        Poll::Ready(Ok(5))
    ));
    driver.service(&mut device_cx, now);
    let mut bulk = output(&scope);
    assert_eq!(bulk.flow_id(), Some(other_id));
    assert_eq!(decode(&bulk).1, b"other");
    OutputLease::release_batch(&mut [Some(&mut bulk)]);
    assert_eq!(
        scope.receive(&segment(other_client, 101, server, tcp::RST, &[]), now),
        Rx::Consumed
    );
    drop(other);
    driver.service(&mut device_cx, now);
    assert!(scope.0.protocol().unwrap().slot(other_id).is_none());
    driver.service(&mut device_cx, now + Duration::from_secs(59));
    assert_eq!(scope.stats().unwrap().timewait_entries, 1);
    driver.service(&mut device_cx, now + Duration::from_secs(61));
    assert_eq!(scope.stats().unwrap().timewait_entries, 0);
    assert_eq!(
        &counts()[1..],
        &[0; 4],
        "retirement woke before its final output returned"
    );
    final_ack.release();
    assert_eq!(&counts()[1..], &[0, 1, 1, 0]);
    assert!(matches!(
        first.as_mut().poll(&mut context()),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        second.as_mut().poll(&mut context()),
        Poll::Ready(Ok(()))
    ));
}

fn counted_waker(scope: &PacketScope) -> (Arc<Wakes>, Waker) {
    let count = Arc::new(Wakes {
        scope: scope.clone(),
        count: AtomicUsize::new(0),
    });
    let waker = Waker::from(Arc::clone(&count));
    (count, waker)
}

fn poll_with<F: Future>(future: std::pin::Pin<&mut F>, waker: &Waker) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(waker))
}

#[tokio::test]
async fn primary_retirement_wait_never_starves_credit_waiters_or_hits_capacity() {
    let now = Instant::now();
    let budget = MemoryBudget::new(32 << 20);
    let n = limits().max_slots;
    {
        let (scope, _owner) = PacketScope::new(
            config(),
            Arc::clone(&budget),
            RuntimeLimits {
                control_frames: n + 1,
                max_waiters: 1,
                ..limits()
            },
            now,
        )
        .unwrap();
        let client = SocketAddr::from(([10, 0, 0, 2], 40000));
        let sender = scope.datagram_sender("203.0.113.9:53".parse().unwrap());
        sender.send_to(b"held", client).await.unwrap();
        let held = output(&scope);
        let mut credit = pin!(sender.send_to(b"next", client));
        assert!(credit.as_mut().poll(&mut context()).is_pending());

        let (mut flows, acks): (Vec<_>, Vec<_>) = (0..n)
            .map(|i| {
                let client = SocketAddr::from((client.ip(), client.port() + i as u16));
                let (mut flow, _) = handshake(&scope, now, client, 100);
                let ack = export_final_ack(&scope, &mut flow, now);
                (flow, ack)
            })
            .unzip();
        let wakes: Vec<_> = (0..n).map(|_| counted_waker(&scope)).collect();
        let mut waits: Vec<_> = flows.iter_mut().map(|f| Box::pin(f.retire())).collect();
        for (wait, (_, wake)) in waits.iter_mut().zip(&wakes) {
            let result = poll_with(wait.as_mut(), wake);
            assert!(
                result.is_pending(),
                "primary retirement with full UDP waiter table: {result:?}"
            );
        }
        scope.drive(now);
        assert_eq!(scope.stats().unwrap().timewait_entries, n);
        scope.drive(now + Duration::from_secs(61));
        for (i, ack) in acks.into_iter().enumerate() {
            ack.release();
            for (j, (count, _)) in wakes.iter().enumerate() {
                assert_eq!(count.count.load(Ordering::SeqCst), usize::from(j <= i));
            }
            assert!(matches!(
                waits[i].as_mut().poll(&mut context()),
                Poll::Ready(Ok(()))
            ));
        }
        held.release();
        assert_eq!(credit.await.unwrap(), 4);
        assert!(output(&scope).packet().ends_with(b"next"));
    }
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn overflow_sibling_retirement_wait_retains_credit_cell_until_observed() {
    for abort in [false, true] {
        let now = Instant::now();
        let (scope, _owner) = PacketScope::new(
            config(),
            MemoryBudget::new(32 << 20),
            RuntimeLimits {
                max_waiters: 1,
                ..limits()
            },
            now,
        )
        .unwrap();
        let client = "10.0.0.2:40000".parse().unwrap();
        let (io, server) = handshake(&scope, now, client, 100);
        let id = io.flow_id();
        let mut primary = io.retirement();
        let mut primary = pin!(primary.wait());
        assert!(primary.as_mut().poll(&mut context()).is_pending());
        let mut retirement = io.retirement();
        let mut retiring = pin!(retirement.wait());
        assert!(retiring.as_mut().poll(&mut context()).is_pending());
        assert_eq!(
            scope.receive(&segment(client, 101, server, tcp::RST, &[]), now),
            Rx::Consumed
        );
        drop(io);
        scope.drive(now);
        assert!(matches!(
            primary.as_mut().poll(&mut context()),
            Poll::Ready(Ok(()))
        ));
        let (successor, _) = handshake_with_class(&scope, now, client, 200, TxClass::Bulk);
        assert_ne!(id, successor.flow_id());

        let sender = scope.datagram_sender("203.0.113.9:53".parse().unwrap());
        sender.send_to(b"held", client).await.unwrap();
        let held = output(&scope);
        let mut refused = pin!(sender.send_to(b"refused", client));
        assert!(
            matches!(refused.as_mut().poll(&mut context()), Poll::Ready(Err(error))
            if error.kind() == io::ErrorKind::OutOfMemory)
        );
        assert!(matches!(
            retiring.as_mut().poll(&mut context()),
            Poll::Ready(Ok(()))
        ));

        let wakes = Arc::new(Wakes {
            scope: scope.clone(),
            count: AtomicUsize::new(0),
        });
        let waker = Waker::from(Arc::clone(&wakes));
        let mut credit = pin!(sender.send_to(b"blocked", client));
        assert!(
            credit
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        scope.shutdown(abort);
        assert_eq!(wakes.count.load(Ordering::SeqCst), 1);
        assert!(
            matches!(credit.as_mut().poll(&mut context()), Poll::Ready(Err(error))
            if error.kind() == io::ErrorKind::ConnectionAborted)
        );
        held.release();
    }
}

#[test]
fn primary_retirement_cancel_is_silent_and_preserves_overflow_sibling() {
    let now = Instant::now();
    let (scope, owner, _) = runtime(now);
    let (flow, _) = handshake(&scope, now, "10.0.0.2:40000".parse().unwrap(), 100);
    let (mut a, mut b) = (flow.retirement(), flow.retirement());
    let (mut primary, mut sibling) = (Box::pin(a.wait()), pin!(b.wait()));
    let (original, wake_a) = counted_waker(&scope);
    let (other, wake_b) = counted_waker(&scope);
    let (device, wake_device) = counted_waker(&scope);
    let mut driver = owner.hand_off();
    driver.service(&mut Context::from_waker(&wake_device), now);
    assert!(poll_with(primary.as_mut(), &wake_a).is_pending());
    assert!(poll_with(sibling.as_mut(), &wake_b).is_pending());
    drop(primary);
    assert_eq!(device.count.load(Ordering::SeqCst), 0);
    assert!(
        scope
            .0
            .protocol()
            .unwrap()
            .slot(flow.flow_id())
            .unwrap()
            .retire
            .is_none()
    );
    scope.shutdown(true);
    drop(flow);
    assert_eq!(original.count.load(Ordering::SeqCst), 0);
    assert_eq!(other.count.load(Ordering::SeqCst), 1);
    assert!(matches!(
        sibling.as_mut().poll(&mut context()),
        Poll::Ready(Ok(()))
    ));
}

#[test]
fn overflow_retirement_repoll_after_primary_cancel_does_not_leak_waiter_cell() {
    let now = Instant::now();
    let (scope, _owner, _) = runtime(now);
    let (flow, _) = handshake(&scope, now, "10.0.0.2:40000".parse().unwrap(), 100);
    let (mut a, mut b) = (flow.retirement(), flow.retirement());
    let (mut primary, mut sibling) = (Box::pin(a.wait()), pin!(b.wait()));
    let (old, old_wake) = counted_waker(&scope);
    let (current, current_wake) = counted_waker(&scope);
    assert!(primary.as_mut().poll(&mut context()).is_pending());
    assert!(poll_with(sibling.as_mut(), &old_wake).is_pending());
    drop(primary);
    assert!(poll_with(sibling.as_mut(), &current_wake).is_pending());
    let mut replacement = flow.retirement();
    let mut replacement = pin!(replacement.wait());
    assert!(replacement.as_mut().poll(&mut context()).is_pending());
    assert_eq!(scope.0.protocol().unwrap().retire_waiters, 1);
    scope.shutdown(true);
    drop(flow);
    assert_eq!(old.count.load(Ordering::SeqCst), 0);
    assert_eq!(current.count.load(Ordering::SeqCst), 1);
    assert!(matches!(
        sibling.as_mut().poll(&mut context()),
        Poll::Ready(Ok(()))
    ));
    let inner = scope.0.protocol().unwrap();
    assert!(inner.waiters.iter().all(Option::is_none));
    assert_eq!(inner.retire_waiters, 0);
}

#[cfg(target_os = "linux")]
#[test]
fn overflow_retirement_drop_and_completion_wake_auxiliary_pause_drain() {
    use std::sync::mpsc;
    let (done, result) = mpsc::channel();
    // A synchronous reentrant mutex deadlock cannot be interrupted by a Tokio timer.
    let worker = std::thread::spawn(move || {
        for cancel in [false, true] {
            let (scope, owner) =
                auxiliary_scope(1420, CongestionControl::Cubic, &MemoryBudget::new(4 << 20))
                    .unwrap();
            let mut driver = owner.hand_off();
            driver.resume_auxiliary(1420, || true).unwrap();
            let (flow, _) = handshake(
                &scope,
                Instant::now(),
                "192.0.2.4:40000".parse().unwrap(),
                100,
            );
            let (mut a, mut b) = (flow.retirement(), flow.retirement());
            let (mut primary, mut overflow) = (pin!(a.wait()), Box::pin(b.wait()));
            assert!(primary.as_mut().poll(&mut context()).is_pending());
            assert!(overflow.as_mut().poll(&mut context()).is_pending());
            driver.begin_auxiliary_pause().unwrap();
            drop(flow);
            assert!(matches!(
                primary.as_mut().poll(&mut context()),
                Poll::Ready(Ok(()))
            ));
            let (resumed, waker) = counted_waker(&scope);
            let mut drain = pin!(driver.drain_auxiliary());
            assert!(poll_with(drain.as_mut(), &waker).is_pending());
            let before = resumed.count.load(Ordering::SeqCst);
            if !cancel {
                assert!(matches!(
                    overflow.as_mut().poll(&mut context()),
                    Poll::Ready(Ok(()))
                ));
            }
            drop(overflow);
            assert!(
                resumed.count.load(Ordering::SeqCst) > before,
                "overflow release did not wake auxiliary pause drain (cancel={cancel})"
            );
            assert!(matches!(
                poll_with(drain.as_mut(), &waker),
                Poll::Ready(Ok(()))
            ));
        }
        done.send(()).unwrap();
    });
    assert_ne!(
        result.recv_timeout(Duration::from_secs(1)),
        Err(mpsc::RecvTimeoutError::Timeout),
        "retirement deadlocked during auxiliary pause"
    );
    worker.join().unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn stale_primary_retirement_token_survives_slot_reuse_and_rebind() {
    let (scope, owner) =
        auxiliary_scope(1420, CongestionControl::Cubic, &MemoryBudget::new(4 << 20)).unwrap();
    let mut driver = owner.hand_off();
    let client = "192.0.2.4:40000".parse().unwrap();
    driver.resume_auxiliary(1420, || true).unwrap();
    let (old, _) = handshake(&scope, Instant::now(), client, 1);
    let id = old.flow_id();
    let slot_token = || {
        let inner = scope.0.protocol().unwrap();
        let i = inner.slot_index(id).unwrap();
        (
            i,
            inner.slots[i].as_ref().unwrap().retire.as_ref().unwrap().0,
        )
    };
    let mut a = old.retirement();
    let mut stale = Box::pin(a.wait());
    assert!(stale.as_mut().poll(&mut context()).is_pending());
    let (index, token) = slot_token();
    driver.begin_auxiliary_pause().unwrap();
    drop(old);
    driver.drain_auxiliary().await.unwrap();
    driver.resume_auxiliary(1500, || true).unwrap();
    let (new, _) = handshake(&scope, Instant::now(), client, 2);
    assert_eq!(id, new.flow_id());
    let mut b = new.retirement();
    let mut successor = pin!(b.wait());
    let (current, waker) = counted_waker(&scope);
    assert!(poll_with(successor.as_mut(), &waker).is_pending());
    let (new_index, new_token) = slot_token();
    assert_eq!(index, new_index);
    assert_ne!(token, new_token);
    drop(stale);
    driver.begin_auxiliary_pause().unwrap();
    drop(new);
    assert_eq!(current.count.load(Ordering::SeqCst), 1);
    assert!(matches!(
        successor.as_mut().poll(&mut context()),
        Poll::Ready(Ok(()))
    ));
}

#[test]
fn reentrant_waker_drop_on_retirement_repoll_and_cancel_does_not_deadlock() {
    struct Probe {
        scope: PacketScope,
        drops: Arc<AtomicUsize>,
    }
    impl std::task::Wake for Probe {
        fn wake(self: Arc<Self>) {
            panic!("registration or cancellation woke a retirement observer");
        }
    }
    impl Drop for Probe {
        fn drop(&mut self) {
            assert!(
                self.scope.0.inner.try_lock().is_some(),
                "retirement waker dropped under scope lock"
            );
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }
    let now = Instant::now();
    let (scope, _owner, _) = runtime(now);
    let (flow, _) = handshake(&scope, now, "10.0.0.2:40000".parse().unwrap(), 100);
    let (mut a, mut b) = (flow.retirement(), flow.retirement());
    let mut waits = [Box::pin(a.wait()), Box::pin(b.wait())];
    let drops = Arc::new(AtomicUsize::new(0));
    for expected in [0, 2] {
        for wait in &mut waits {
            let waker = Waker::from(Arc::new(Probe {
                scope: scope.clone(),
                drops: Arc::clone(&drops),
            }));
            assert!(poll_with(wait.as_mut(), &waker).is_pending());
        }
        assert_eq!(drops.load(Ordering::SeqCst), expected);
    }
    drop(waits);
    assert_eq!(drops.load(Ordering::SeqCst), 4);
}

#[test]
fn abort_drains_closed_flows_during_reentrant_callback() {
    let now = Instant::now();
    let (scope, _owner, _) = runtime(now);
    let accept = |port| {
        let client = SocketAddr::from(([10, 0, 0, 2], port));
        assert_eq!(
            scope.receive(&segment(client, 100, 0, tcp::SYN, &[]), now),
            Rx::Consumed
        );
        scope.poll_accept().unwrap().1
    };
    let mut first = accept(40000);
    let mut second = accept(40001);
    let retired = Arc::new(AtomicUsize::new(0));
    let callback_scope = scope.clone();
    let first_retired = Arc::clone(&retired);
    first
        .set_retirement_callback(move || {
            assert_eq!(first_retired.fetch_add(1, Ordering::SeqCst), 0);
            assert!(callback_scope.poll_accept().is_none());
            assert_eq!(first_retired.load(Ordering::SeqCst), 2);
        })
        .unwrap();
    let second_retired = Arc::clone(&retired);
    second
        .set_retirement_callback(move || {
            assert_eq!(second_retired.fetch_add(1, Ordering::SeqCst), 1);
        })
        .unwrap();

    drop((first, second));
    assert_eq!(retired.load(Ordering::SeqCst), 0);
    scope.shutdown(true);
    assert_eq!(retired.load(Ordering::SeqCst), 2);
    assert!(scope.is_protocol_quiescent());
}

#[test]
fn repeated_writer_polls_cancel_and_reuse_the_same_slot() {
    let now = Instant::now();
    let (scope, _owner, _) = runtime(now);
    let client = "10.0.0.2:40000".parse().unwrap();
    let mut old = None;
    for seq in [100, 200] {
        scope.receive(&segment(client, seq, 0, tcp::SYN, &[]), now);
        let (_, mut io) = scope.poll_accept().unwrap();
        let index = scope
            .0
            .protocol()
            .unwrap()
            .slot_index(io.flow_id())
            .unwrap();
        if let Some((previous, retired)) = &old {
            assert_eq!(index, *previous);
            FlowRetirement::abort(retired);
        }
        for _ in 0..2 {
            assert!(
                std::pin::Pin::new(&mut io)
                    .poll_shutdown(&mut context())
                    .is_pending()
            );
            assert_eq!(scope.0.protocol().unwrap().tx_waiters, 1);
        }
        let retired = io.retirement();
        if seq == 100 {
            retired.abort();
        }
        drop(io);
        assert_eq!(scope.0.protocol().unwrap().tx_waiters, 0);
        scope.drive(now);
        while let Poll::Ready(Some(out)) = scope.poll_output(&mut context()) {
            out.release();
        }
        old = Some((index, retired));
    }
}

#[test]
fn abort_wakes_both_directions_of_every_flow_after_a_stream_waker_panics() {
    use std::sync::atomic::AtomicBool;

    struct Sleeper {
        notified: AtomicUsize,
        scope: PacketScope,
        first: Arc<AtomicBool>,
    }
    impl std::task::Wake for Sleeper {
        fn wake(self: Arc<Self>) {
            assert!(
                self.scope.0.inner.try_lock().is_some(),
                "terminal wake under scope lock"
            );
            self.notified.fetch_add(1, Ordering::SeqCst);
            if !self.first.swap(true, Ordering::SeqCst) {
                panic!("first terminal wake");
            }
        }
    }

    const FLOWS: usize = 33;
    let now = Instant::now();
    let mut cfg = config();
    cfg.max_flows = FLOWS as u32;
    let (scope, _owner) = PacketScope::new(
        cfg,
        MemoryBudget::new(32 << 20),
        RuntimeLimits {
            max_slots: FLOWS,
            ..limits()
        },
        now,
    )
    .unwrap();
    let first = Arc::new(AtomicBool::new(false));
    let sleeper = |first| {
        Arc::new(Sleeper {
            notified: AtomicUsize::new(0),
            scope: scope.clone(),
            first,
        })
    };
    let sleepers: Vec<_> = (0..2 * FLOWS)
        .map(|_| sleeper(Arc::clone(&first)))
        .collect();
    let mut flows = Vec::new();
    for (index, pair) in sleepers.as_chunks::<2>().0.iter().enumerate() {
        let client = SocketAddr::from(([10, 0, 0, 2], 40000 + index as u16));
        assert_eq!(
            scope.receive(&segment(client, 100, 0, tcp::SYN, &[]), now),
            Rx::Consumed
        );
        let (_, mut io) = scope.poll_accept().unwrap();
        let mut byte = [0];
        let mut buf = tokio::io::ReadBuf::new(&mut byte);
        let reader = Waker::from(Arc::clone(&pair[0]));
        let writer = Waker::from(Arc::clone(&pair[1]));
        let mut io_pin = std::pin::Pin::new(&mut io);
        assert!(
            io_pin
                .as_mut()
                .poll_read(&mut Context::from_waker(&reader), &mut buf)
                .is_pending()
        );
        assert!(
            io_pin
                .poll_shutdown(&mut Context::from_waker(&writer))
                .is_pending()
        );
        flows.push(io);
    }
    let waiter = sleeper(Arc::new(AtomicBool::new(false)));
    let output = sleeper(Arc::new(AtomicBool::new(false)));
    let mut retirement = flows[0].retirement();
    let sibling = sleeper(Arc::new(AtomicBool::new(true)));
    let mut sibling_retirement = flows[0].retirement();
    {
        let mut waiting = pin!(retirement.wait());
        let waker = Waker::from(Arc::clone(&waiter));
        assert!(
            waiting
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        let mut sibling_wait = pin!(sibling_retirement.wait());
        let sibling_waker = Waker::from(Arc::clone(&sibling));
        assert!(
            sibling_wait
                .as_mut()
                .poll(&mut Context::from_waker(&sibling_waker))
                .is_pending()
        );
        let waker = Waker::from(Arc::clone(&output));
        assert!(
            scope
                .poll_output(&mut Context::from_waker(&waker))
                .is_pending()
        );
        let panic = catch_unwind(AssertUnwindSafe(|| scope.shutdown(true))).unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"first terminal wake"));
        assert_eq!(scope.0.protocol().unwrap().tx_waiters, 0);
        assert!(
            sleepers
                .iter()
                .all(|sleeper| sleeper.notified.load(Ordering::SeqCst) == 1)
        );
        assert_eq!(waiter.notified.load(Ordering::SeqCst), 0);
        assert_eq!(output.notified.load(Ordering::SeqCst), 1);
        scope.shutdown(true);
        assert_eq!(waiter.notified.load(Ordering::SeqCst), 0);
        assert_eq!(output.notified.load(Ordering::SeqCst), 1);
        assert!(
            sleepers
                .iter()
                .all(|sleeper| sleeper.notified.load(Ordering::SeqCst) == 1)
        );
        assert_eq!(sibling.notified.load(Ordering::SeqCst), 0);
        let panic = catch_unwind(AssertUnwindSafe(|| drop(flows.remove(0)))).unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"first terminal wake"));
        assert_eq!(waiter.notified.load(Ordering::SeqCst), 1);
        assert_eq!(sibling.notified.load(Ordering::SeqCst), 1);
        assert!(matches!(
            waiting.as_mut().poll(&mut context()),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            sibling_wait.as_mut().poll(&mut context()),
            Poll::Ready(Ok(()))
        ));
    }
    drop(flows);
    assert!(scope.is_protocol_quiescent());
}

#[tokio::test]
async fn datagram_credit_wait_is_cancel_safe_and_fragment_payload_is_accepted_once() {
    let now = Instant::now();
    let (scope, owner, budget) = runtime(now);
    let source = "203.0.113.9:53".parse().unwrap();
    let client = "10.0.0.2:40000".parse().unwrap();
    let sender = scope.datagram_sender(source);
    assert_eq!(sender.send_to(b"first", client).await.unwrap(), 5);
    let held = output(&scope);
    assert!(scope.retains_source(client.ip()));
    let original_bytes = held.packet().to_vec();
    {
        let blocked = sender.send_to(b"cancelled", client);
        let mut blocked = pin!(blocked);
        assert!(blocked.as_mut().poll(&mut context()).is_pending());
    }
    assert!(
        scope
            .0
            .protocol()
            .unwrap()
            .waiters
            .iter()
            .all(Option::is_none)
    );
    assert_eq!(held.packet(), original_bytes);
    held.release();
    assert!(!scope.retains_source(client.ip()));
    let payload = vec![73; 4000];
    let before = budget.used();
    assert_eq!(
        sender.send_to(&payload, client).await.unwrap(),
        payload.len()
    );
    assert!(budget.used() > before);
    assert!(scope.retains_source(client.ip()));
    let receiver_budget = MemoryBudget::new(32 << 20);
    let (receiver, receiver_owner) =
        PacketScope::new(config(), receiver_budget, limits(), now).unwrap();
    let mut completed = 0;
    for _ in 0..8 {
        scope.drive(now);
        let packet = match scope.poll_output(&mut context()) {
            Poll::Ready(Some(packet)) => packet,
            Poll::Pending => break,
            Poll::Ready(None) => panic!("scope closed unexpectedly"),
        };
        assert!(scope.retains_source(client.ip()));
        if let Rx::TransparentOwned {
            src,
            dst,
            dscp,
            packet: owned,
            payload: range,
        } = receiver.receive(packet.packet(), now)
        {
            assert_eq!(src, source);
            assert_eq!(dst, client);
            assert_eq!(dscp, 0);
            assert_eq!(&owned[range], payload);
            completed += 1;
        }
        packet.release();
        if completed == 0 {
            assert!(scope.retains_source(client.ip()));
        }
    }
    assert_eq!(completed, 1);
    assert!(!scope.retains_source(client.ip()));
    scope.shutdown(true);
    receiver.shutdown(true);
    owner.run().await;
    receiver_owner.run().await;
}

#[tokio::test]
async fn joined_abort_disposes_only_queued_packets_and_waits_for_real_consumers() {
    let now = Instant::now();
    let budget = MemoryBudget::new(32 << 20);
    let (scope, owner) = PacketScope::new(
        config(),
        Arc::clone(&budget),
        RuntimeLimits {
            bulk_frames: 2,
            ..limits()
        },
        now,
    )
    .unwrap();
    let baseline = budget.used();
    let sender = scope.datagram_sender("203.0.113.9:53".parse().unwrap());
    sender
        .send_to(b"held", "10.0.0.2:40000".parse().unwrap())
        .await
        .unwrap();
    let held = output(&scope);
    let bytes = held.packet().to_vec();
    sender
        .send_to(b"queued", "10.0.0.2:40000".parse().unwrap())
        .await
        .unwrap();
    let mut owners = tokio::task::JoinSet::new();
    owners.spawn(owner.run());
    scope.shutdown(true);
    tokio::task::yield_now().await;
    assert_eq!(
        scope.0.protocol().unwrap().queued,
        0,
        "abort disposes unexported CPU outputs"
    );
    assert!(
        owners.try_join_next().is_none(),
        "owner must wait for the consumer lease"
    );
    assert_eq!(held.packet(), bytes);
    assert!(budget.used() >= 3 * 1280);
    assert!(budget.used() <= baseline);
    drop(sender);
    drop(scope);
    assert!(
        budget.used() > 0,
        "exported bytes retain their storage charge"
    );
    held.release();
    owners.join_next().await.unwrap().unwrap();
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn owner_cancellation_keeps_callback_until_application_and_lease_release() {
    let now = Instant::now();
    let (scope, owner, budget) = runtime(now);
    let (mut io, _) = handshake(&scope, now, "10.0.0.2:40000".parse().unwrap(), 100);
    let retired = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&retired);
    io.set_retirement_callback(move || {
        observed.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
    assert!(matches!(
        std::pin::Pin::new(&mut io).poll_write(&mut context(), b"held"),
        Poll::Ready(Ok(4))
    ));
    scope.drive(now);
    let held = output(&scope);
    drop(owner);
    assert_eq!(retired.load(Ordering::SeqCst), 0);
    drop(io);
    assert_eq!(retired.load(Ordering::SeqCst), 0);
    drop(scope);
    assert!(budget.used() > 0);
    held.release();
    assert_eq!(retired.load(Ordering::SeqCst), 1);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn fixed_waiter_capacity_refuses_without_serializing_or_replaying_payload() {
    let now = Instant::now();
    let budget = MemoryBudget::new(32 << 20);
    let (scope, owner) = PacketScope::new(
        config(),
        budget,
        RuntimeLimits {
            max_waiters: 1,
            ..limits()
        },
        now,
    )
    .unwrap();
    let sender = scope.datagram_sender("203.0.113.9:53".parse().unwrap());
    let client = "10.0.0.2:40000".parse().unwrap();
    sender.send_to(b"first", client).await.unwrap();
    let held = output(&scope);
    let next = sender.send_to(b"next", client);
    let mut next = pin!(next);
    assert!(next.as_mut().poll(&mut context()).is_pending());
    let refused = sender.send_to(b"refused", client);
    let mut refused = pin!(refused);
    assert!(
        matches!(refused.as_mut().poll(&mut context()), Poll::Ready(Err(error))
        if error.kind() == io::ErrorKind::OutOfMemory)
    );
    assert_eq!(scope.stats().unwrap().tx_packets, 1);
    held.release();
    assert!(matches!(
        next.as_mut().poll(&mut context()),
        Poll::Ready(Ok(4))
    ));
    assert_eq!(scope.stats().unwrap().tx_packets, 2);
    output(&scope).release();
    scope.drive(now);
    assert!(scope.poll_output(&mut context()).is_pending());
    scope.shutdown(true);
    owner.run().await;
}

#[tokio::test]
async fn joined_owner_drives_real_synack_retransmission_without_new_ingress() {
    let now = Instant::now();
    let (scope, owner, _) = runtime(now);
    let client = "10.0.0.2:40000".parse().unwrap();
    assert_eq!(
        scope.receive(&segment(client, 100, 0, tcp::SYN, &[]), now),
        Rx::Consumed
    );
    let (_, io) = scope.poll_accept().unwrap();
    let mut owners = tokio::task::JoinSet::new();
    owners.spawn(owner.run());
    let initial = tokio::time::timeout(Duration::from_secs(3), scope.next_output())
        .await
        .unwrap()
        .unwrap();
    let initial_header = decode(&initial).0;
    initial.release();
    let retransmit = tokio::time::timeout(Duration::from_secs(3), scope.next_output())
        .await
        .unwrap()
        .unwrap();
    let header = decode(&retransmit).0;
    assert_eq!(header.seq, initial_header.seq);
    assert_eq!(header.ack, initial_header.ack);
    assert_eq!(header.flags & (tcp::SYN | tcp::ACK), tcp::SYN | tcp::ACK);
    scope.shutdown(true);
    drop(io);
    retransmit.release();
    owners.join_next().await.unwrap().unwrap();
}

#[tokio::test]
async fn owner_join_and_retirement_wait_include_in_progress_core_callback() {
    let now = Instant::now();
    let (scope, owner, _) = runtime(now);
    let (mut io, _) = handshake(&scope, now, "10.0.0.2:40000".parse().unwrap(), 100);
    let mut retirement = io.retirement();
    let (entered, observed) = std::sync::mpsc::sync_channel(1);
    let (finish, continued) = std::sync::mpsc::sync_channel(1);
    io.set_retirement_callback(move || {
        entered.send(()).unwrap();
        continued.recv().unwrap();
    })
    .unwrap();
    assert!(matches!(
        std::pin::Pin::new(&mut io).poll_write(&mut context(), b"held"),
        Poll::Ready(Ok(4))
    ));
    scope.drive(now);
    let held = output(&scope);
    let mut owners = tokio::task::JoinSet::new();
    owners.spawn(owner.run());
    scope.shutdown(true);
    drop(io);
    let consumer = std::thread::spawn(move || held.release());
    observed.recv().unwrap();
    tokio::task::yield_now().await;
    assert!(owners.try_join_next().is_none());
    {
        let waiting = retirement.wait();
        let mut waiting = pin!(waiting);
        assert!(waiting.as_mut().poll(&mut context()).is_pending());
    }
    finish.send(()).unwrap();
    consumer.join().unwrap();
    retirement.wait().await.unwrap();
    owners.join_next().await.unwrap().unwrap();
}

#[test]
fn validated_source_callback_holds_the_output_mutex_before_control_output() {
    let now = Instant::now();
    let (scope, _owner, _) = runtime(now);
    let client: SocketAddr = "10.0.0.2:40000".parse().unwrap();
    let mut observed = None;
    let (rx, receipt) = scope.receive_with_source(
        &segment(client, 100, 700, tcp::ACK, &[]),
        now,
        false,
        |source, _| {
            assert!(
                scope.0.inner.try_lock().is_none(),
                "an output consumer must not pass the receipt callback"
            );
            observed = Some(source);
            true
        },
    );
    let expected = honk_netstack::ValidatedSource {
        src: client,
        dst: "203.0.113.9:443".parse().unwrap(),
        protocol: wire::PROTO_TCP,
        tcp_flags: Some(tcp::ACK),
    };
    assert_eq!(observed, Some(expected));
    assert_eq!(receipt.source, Some(expected));
    assert!(!receipt.qualified_rx);
    assert_eq!(
        rx,
        Rx::Dropped(DropReason::NoFlow),
        "receipt is not accepted-child or handshake evidence"
    );
    scope.drive(now);
    let reset = output(&scope);
    assert_eq!(decode(&reset).0.flags, tcp::RST);
    reset.release();
}

#[test]
fn receive_qualification_requires_original_flow_marker_and_protocol_acceptance() {
    let now = Instant::now();
    let (scope, _owner, _) = runtime(now);
    let client: SocketAddr = "10.0.0.2:40000".parse().unwrap();
    let syn = segment(client, 100, 0, tcp::SYN, &[]);
    let (_, received) = scope.receive_with_source(&syn, now, false, |_, _| true);
    assert!(received.source.is_some());
    assert!(!received.qualified_rx, "new asynchronous SYN has no winner");
    let (_, received) = scope.receive_with_source(&syn, now, false, |_, _| true);
    assert!(
        !received.qualified_rx,
        "gated retransmission is not accepted input"
    );
    let (_, flow) = scope.poll_accept().unwrap();
    scope.drive(now);
    let reply = output(&scope);
    let server = decode(&reply).0.seq.wrapping_add(1);
    reply.release();
    let ack = segment(client, 101, server, tcp::ACK, &[]);
    assert!(
        !scope
            .receive_with_source(&ack, now, false, |_, _| true)
            .1
            .qualified_rx
    );
    flow.mark_rx_admitted();
    assert!(
        scope
            .receive_with_source(&ack, now, false, |_, _| true)
            .1
            .qualified_rx
    );
    let refused = scope.receive_with_source(&ack, now, false, |_, _| false).1;
    assert!(refused.source.is_some());
    assert!(!refused.qualified_rx);
    for input in [
        segment(client, 101, server.wrapping_add(1), tcp::ACK, &[]),
        segment(client, 101, server, tcp::SYN | tcp::ACK, &[]),
        segment(client, 102, server, tcp::RST | tcp::ACK, &[]),
        segment(client, 99, server, tcp::ACK, &[]),
    ] {
        let received = scope.receive_with_source(&input, now, false, |_, _| true).1;
        assert!(received.source.is_some());
        assert!(!received.qualified_rx);
    }
    let other: SocketAddr = "10.0.0.3:40001".parse().unwrap();
    let (_, new) = scope.receive_with_source(
        &segment(other, 200, 0, tcp::SYN, &[]),
        now,
        false,
        |_, _| true,
    );
    assert!(
        !new.qualified_rx,
        "a different marked flow cannot credit a new SYN"
    );
    assert!(
        scope
            .receive_with_source(
                &segment(client, 101, server, tcp::RST, &[]),
                now,
                false,
                |_, _| true
            )
            .1
            .qualified_rx
    );
    assert!(
        !scope
            .receive_with_source(&ack, now, false, |_, _| true)
            .1
            .qualified_rx
    );
}

#[test]
fn stale_or_closing_flow_marker_does_not_admit_another_incarnation() {
    let now = Instant::now();
    let (scope, _owner, _) = runtime(now);
    let client = "10.0.0.2:40000".parse().unwrap();
    let (mut old, _) = handshake(&scope, now, client, 100);
    old.abort();
    scope.drive(now);
    while let Poll::Ready(Some(output)) = scope.poll_output(&mut context()) {
        output.release();
    }
    scope.drive(now);
    let (new, server) = handshake(&scope, now, client, 200);
    assert_ne!(old.flow_id(), new.flow_id());
    old.mark_rx_admitted();
    let ack = segment(client, 201, server, tcp::ACK, &[]);
    assert!(
        !scope
            .receive_with_source(&ack, now, false, |_, _| true)
            .1
            .qualified_rx
    );
    scope.shutdown(false);
    new.mark_rx_admitted();
    assert!(
        !scope
            .receive_with_source(&ack, now, false, |_, _| true)
            .1
            .qualified_rx
    );
}

#[cfg(all(feature = "embedded", packet_datapath))]
#[tokio::test]
async fn bare_tun_scales_protocol_slots_not_live_floors() {
    for (mib, mtu, slots, live) in [
        (12, 1280, 448, 128),
        (24, 1500, 896, 256),
        (32, 9000, 1193, 341),
    ] {
        let budget = MemoryBudget::new(mib << 20);
        let (scope, owner) = PacketScope::bare_tun(mtu, &budget).unwrap();
        assert_eq!(scope.0.device.configured_slots, slots);
        assert_eq!(scope.live_tcp_limit(), live);
        let bulk = if usize::from(mtu) > 4096 { 16 } else { 64 };
        assert_eq!(scope.prepare_endpoint(None).unwrap(), slots + 32 + bulk);
        owner.shutdown().await;
        drop(scope);
        assert_eq!(budget.used(), 0);
    }
    let tiny = MemoryBudget::new(128 << 10);
    let error = PacketScope::bare_tun(1500, &tiny).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
    assert_eq!(tiny.used(), 0);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn mobile_budget_funds_the_configured_stack_share() {
    for realms in 1..=64 {
        assert_eq!(
            super::realm::flow_limits(CAPTURE_MEMORY, realms),
            ((4096 / realms).min(1024), 256)
        );
    }
    for cc in [CongestionControl::Bbr, CongestionControl::Cubic] {
        for (mib, stack_mib, expected_slots, waiters) in [(24, 12, 256, 64), (32, 16, 341, 85)] {
            let budget = MemoryBudget::new(mib << 20);
            let (scope, owner) =
                capture_scope_with_output(1500, 1, 64, 1500, TxCaps::NONE, cc, &budget)
                    .expect("mobile capture must fit without a desktop-sized reservation");
            let slots = scope.0.device.configured_slots;
            assert_eq!(
                (slots, scope.0.protocol().unwrap().waiters.len()),
                (expected_slots, waiters)
            );
            let mut expected = Config::new([3; 32]);
            expected.mode = Mode::Transparent {
                exclude: Default::default(),
            };
            expected.mtu = 1500;
            expected.max_flows = slots as u32;
            expected.memory_limit = stack_mib << 20;
            expected.congestion_control = cc;
            expected.shared_budget = Some(MemoryBudget::new(mib << 20));
            let reference = Stack::new_accounted(expected, Instant::now(), slots).unwrap();
            assert_eq!(
                scope
                    .0
                    .protocol()
                    .unwrap()
                    .stack
                    .as_ref()
                    .unwrap()
                    .overhead_reserved(),
                reference.overhead_reserved()
            );
            owner.shutdown().await;
            drop(scope);
            assert_eq!(budget.used(), 0);
        }
    }
    let tiny = MemoryBudget::new(128 << 10);
    let err = capture_scope_with_output(
        1500,
        1,
        64,
        1500,
        TxCaps::NONE,
        CongestionControl::Cubic,
        &tiny,
    )
    .err()
    .expect("unfunded packet stack accepted");
    assert_eq!(
        err.downcast_ref::<io::Error>().unwrap().kind(),
        io::ErrorKind::OutOfMemory
    );
    assert_eq!(tiny.used(), 0);
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
#[tokio::test]
async fn capture_limits_scale_across_realms_and_workers() -> anyhow::Result<()> {
    use super::realm::flow_limits;
    use stats_alloc::{INSTRUMENTED_SYSTEM, Region};
    if crate::test_support::run_exact_in_child(
        "HONK_CAPTURE_LIMITS_CHILD",
        "control::netstack::tests::capture_limits_scale_across_realms_and_workers",
    ) {
        return Ok(());
    }
    for realms in 1..=64 {
        for mib in 0..=384 {
            let bytes = mib << 20;
            let slots = (bytes / 2 / realms / (48 << 10)).min(1024);
            let waiters = (bytes / (1536 << 10)).max(slots / 4).min(256);
            assert_eq!(flow_limits(bytes, realms), (slots, waiters));
        }
        let mut previous = flow_limits(CAPTURE_MEMORY, realms);
        for gib in [1, 2, 4] {
            let budget = MemoryBudget::new(gib << 30);
            let (slots, waiters) = flow_limits(budget.limit(), realms);
            assert!(slots > previous.0 && slots <= 4096 && slots * realms <= 16_384);
            assert!(waiters > previous.1 && waiters <= 1024);
            previous = (slots, waiters);
            for workers in 1..=4 {
                let region = Region::new(&INSTRUMENTED_SYSTEM);
                let (realm, owners) = capture_realm_for_workers(
                    1500,
                    realms,
                    256,
                    workers,
                    1,
                    true,
                    crate::xdp::InterfaceRole::Lan,
                    TxCaps::NONE,
                    CongestionControl::Cubic,
                    &budget,
                )?;
                let stats = region.change();
                let idle = stats.bytes_allocated - stats.bytes_deallocated;
                let mut counts = (0, 0);
                for scope in realm.owners() {
                    counts.0 += scope.0.device.configured_slots;
                    counts.1 += scope.0.protocol().unwrap().waiters.len();
                }
                assert_eq!(counts, (slots, waiters));
                assert!(idle < 8 << 20, "idle={idle}");
                if [1, 64].contains(&realms) && [1, 4].contains(&workers) {
                    println!(
                        "XDP_IDLE gib={gib} realms={realms} workers={workers} slots={slots} waiters={waiters} heap={idle} debit={}",
                        budget.used()
                    );
                }
                for owner in owners {
                    owner.shutdown().await;
                }
                drop(realm);
                assert_eq!(budget.used(), 0);
            }
            let (scope, owner) = capture_scope_with_output(
                1500,
                realms,
                128,
                65535,
                TxCaps::NONE,
                CongestionControl::Cubic,
                &budget,
            )?;
            assert_eq!(scope.0.device.configured_slots, slots);
            assert_eq!(scope.0.protocol().unwrap().waiters.len(), waiters);
            owner.shutdown().await;
            drop(scope);
            assert_eq!(budget.used(), 0);
        }
    }
    Ok(())
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
#[tokio::test]
async fn auxiliary_capture_grant_survives_stack_rebuild() -> anyhow::Result<()> {
    use stats_alloc::{INSTRUMENTED_SYSTEM, Region};
    if crate::test_support::run_exact_in_child(
        "HONK_AUX_GRANT_CHILD",
        "control::netstack::tests::auxiliary_capture_grant_survives_stack_rebuild",
    ) {
        return Ok(());
    }
    for (mib, slots, live, pool_kib, frames) in [
        (4, 128, 32, 512, 8),
        (32, 128, 32, 512, 8),
        (384, 128, 32, 512, 8),
        (512, 170, 45, 928, 9),
        (2048, 682, 191, 5600, 31),
        (4096, 1024, 272, 8192, 45),
    ] {
        let root = MemoryBudget::new(mib << 20);
        let region = Region::new(&INSTRUMENTED_SYSTEM);
        let (scope, owner) = auxiliary_scope(1500, CongestionControl::Cubic, &root)?;
        let stats = region.change();
        let idle = stats.bytes_allocated - stats.bytes_deallocated;
        let child = scope.auxiliary_budget().unwrap();
        assert_eq!(root.used(), (root.limit() / 96).clamp(4 << 20, 32 << 20));
        assert_eq!(scope.0.device.configured_slots, slots);
        assert!(idle < 4 << 20);
        println!(
            "AUX_IDLE mib={mib} slots={slots} frames={frames} heap={idle} child_debit={} root_grant={}",
            child.used(),
            root.used()
        );
        let mut driver = owner.hand_off();
        for mtu in [1500, 1280, 1420, 9000] {
            driver.resume_auxiliary(mtu, || true)?;
            let mut cfg = auxiliary::config(mtu, CongestionControl::Cubic, child)?;
            assert_eq!(cfg.max_flows as usize, live);
            assert_eq!(cfg.memory_limit, pool_kib << 10);
            let charged = child.used();
            assert!(charged + cfg.memory_limit + cfg.fragment_limits.max_bytes <= child.limit());
            cfg.shared_budget = Some(MemoryBudget::new(child.limit()));
            let expected = Stack::new_accounted(cfg, Instant::now(), slots)?;
            assert!(live * expected.passive_floor_bytes() + (224 << 10) <= pool_kib << 10);
            {
                let inner = scope.0.protocol().unwrap();
                inner.assert_slot_index();
                assert_eq!(inner.slot_index.max_slots(), slots);
                assert_eq!(inner.frames.len(), frames);
                assert_eq!(inner.waiters.len(), slots * 2);
                assert_eq!(
                    inner.stack.as_ref().unwrap().overhead_reserved(),
                    expected.overhead_reserved()
                );
            }
            driver.begin_auxiliary_pause()?;
            driver.drain_auxiliary().await?;
            assert_eq!(child.used() + expected.overhead_reserved(), charged);
        }
        drop(driver);
        owner.reclaim().await;
        owner.shutdown().await;
        drop(scope);
        assert_eq!(root.used(), 0);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tun_xdp_and_auxiliary_wire_congestion_control_across_budgets_rebinds_and_live_tcp()
-> anyhow::Result<()> {
    use CongestionControl::{Bbr, Cubic};
    use tokio::io::AsyncWriteExt as _;
    fn overhead(scope: &PacketScope) -> usize {
        let p = scope.0.protocol().unwrap();
        p.stack.as_ref().unwrap().overhead_reserved()
    }
    fn budgets(bytes: usize) -> (Arc<MemoryBudget>, Arc<MemoryBudget>) {
        (MemoryBudget::new(bytes), MemoryBudget::new(bytes))
    }
    async fn shutdown_all(owners: Vec<PacketOwner>) {
        for owner in owners {
            owner.shutdown().await;
        }
    }
    async fn assert_live_cc(scope: &PacketScope, bbr: bool) {
        let now = Instant::now();
        let client: SocketAddr = "192.0.2.42:51000".parse().unwrap();
        let (mut io, server_seq) = handshake(scope, now, client, 1_000);
        let flow = io.flow_id();
        io.write_all(&[0xab; 4096]).await.unwrap();
        let t1 = now + Duration::from_millis(10);
        scope.drive(t1);
        let mut ack_seq = server_seq;
        while let Poll::Ready(Some(pkt)) = scope.poll_output(&mut context()) {
            let ip = wire::parse_ip(pkt.packet()).unwrap();
            assert_eq!(ip.proto, wire::PROTO_TCP);
            let tcp_bytes = &pkt.packet()[ip.payload];
            let (hdr, off) = tcp::parse(tcp_bytes).unwrap();
            ack_seq = ack_seq.max(hdr.seq.wrapping_add((tcp_bytes.len() - off) as u32));
            pkt.release();
        }
        assert_ne!(ack_seq, server_seq, "expected transmitted TCP payload");
        let ack = segment(client, 1_001, ack_seq, tcp::ACK, &[]);
        assert_eq!(
            scope.receive(&ack, t1 + Duration::from_millis(20)),
            Rx::Consumed
        );
        let p = scope.0.protocol().unwrap();
        let stats = p.stack.as_ref().unwrap().tcp_stats(flow).unwrap();
        drop((p, io));
        assert_eq!(stats.estimated_bw.is_some(), bbr, "{stats:?}");
        if bbr {
            assert!(stats.estimated_bw.is_some_and(|bw| bw > 0), "{stats:?}");
            assert!(stats.pacing_rate.is_some_and(|r| r > 0) && stats.ssthresh == u32::MAX);
        }
    }
    // 1. TUN multi-queue (capture_tun_realm): 64..=1024 MiB x 1..=8 queues + live TCP.
    for mib in [64usize, 128, 256, 384, 1024] {
        for queues in [1, 2, 4, 8] {
            let (cb, bb) = budgets(mib << 20);
            let (cr, co) = capture_tun_realm(1500, queues, TxCaps::ALL, Cubic, &cb)?;
            let (br, bo) = capture_tun_realm(1500, queues, TxCaps::ALL, Bbr, &bb)?;
            for (cs, bs) in cr.owners().iter().zip(br.owners()) {
                assert!(overhead(bs) > overhead(cs), "TUN {mib} MiB {queues}q");
            }
            drop((cr, co, br, bo));
            assert_eq!((cb.used(), bb.used()), (0, 0));
        }
    }
    let b = MemoryBudget::new(CAPTURE_MEMORY);
    let (realm, owners) = capture_tun_realm(1500, 2, TxCaps::NONE, Bbr, &b)?;
    assert_live_cc(realm.owner(0).unwrap(), true).await;
    shutdown_all(owners).await;
    drop(realm);
    assert_eq!(b.used(), 0);
    // 2. TUN single-queue / host_facts (capture_scope_with_output): overhead + live TCP.
    let single = |caps, cc, b: &Arc<MemoryBudget>| {
        capture_scope_with_output(1500, 2, 128, u16::MAX as usize, caps, cc, b)
    };
    for caps in [TxCaps::ALL, TxCaps::NONE] {
        let (cb, bb) = budgets(CAPTURE_MEMORY);
        let (cs, co) = single(caps, Cubic, &cb)?;
        let (bs, bo) = single(caps, Bbr, &bb)?;
        assert!(overhead(&bs) > overhead(&cs));
        if caps == TxCaps::NONE {
            assert_live_cc(&cs, false).await;
            assert_live_cc(&bs, true).await;
        }
        shutdown_all(vec![co, bo]).await;
        drop((cs, bs));
        assert_eq!((cb.used(), bb.used()), (0, 0));
    }
    // 3. XDP primary realm (capture_realm_for_workers) across 1..=4 workers + live TCP.
    let role = crate::xdp::InterfaceRole::Lan;
    for workers in [1, 2, 4] {
        let (cb, bb) = budgets(CAPTURE_MEMORY);
        let (cr, co) = capture_realm_for_workers(
            1500,
            1,
            256,
            workers,
            1,
            true,
            role,
            TxCaps::NONE,
            Cubic,
            &cb,
        )?;
        let (br, bo) = capture_realm_for_workers(
            1500,
            1,
            256,
            workers,
            1,
            true,
            role,
            TxCaps::NONE,
            Bbr,
            &bb,
        )?;
        for (cs, bs) in cr.owners().iter().zip(br.owners()) {
            assert!(overhead(bs) > overhead(cs), "XDP {workers}w");
        }
        if workers == 1 {
            assert_live_cc(cr.owner(0).unwrap(), false).await;
            assert_live_cc(br.owner(0).unwrap(), true).await;
        }
        shutdown_all(co).await;
        shutdown_all(bo).await;
        drop((cr, br));
        assert_eq!((cb.used(), bb.used()), (0, 0));
    }
    // 4. XDP auxiliary scope (L3 LAN & Host) across 32..=4096 MiB + MTU rebind + live TCP.
    for mib in [32usize, 384, 512, 2048, 4096] {
        let (cr, br) = budgets(mib << 20);
        let (cs, co) = auxiliary_scope(1500, Cubic, &cr)?;
        let (bs, bo) = auxiliary_scope(1500, Bbr, &br)?;
        let (mut cd, mut bd) = (co.hand_off(), bo.hand_off());
        for mtu in [1500u32, 1280, 1420, 9000] {
            cd.resume_auxiliary(mtu, || true)?;
            bd.resume_auxiliary(mtu, || true)?;
            assert!(overhead(&bs) > overhead(&cs), "aux {mib} MiB mtu={mtu}");
            if mib == 32 && mtu == 1420 {
                assert_live_cc(&cs, false).await;
                assert_live_cc(&bs, true).await;
            }
            for d in [&mut cd, &mut bd] {
                d.begin_auxiliary_pause()?;
                d.drain_auxiliary().await?;
            }
        }
        drop((cd, bd));
        for o in [co, bo] {
            o.reclaim().await;
            o.shutdown().await;
        }
        drop((cs, bs));
        assert_eq!((cr.used(), br.used()), (0, 0));
    }
    Ok(())
}

#[cfg(packet_datapath)]
impl PacketDriver {
    pub(crate) fn write_tun(
        &mut self,
        now: Instant,
        class: TxClass,
        mut emit: impl FnMut(&[u8], &[&[u8]], Transmit) -> io::Result<()>,
    ) -> io::Result<TunOutput> {
        self.tun_writer()
            .write_tun(now, class, |header, parts, tx| {
                emit(header, parts, tx)?;
                Ok(true)
            })
    }
}
