use super::*;
use std::{
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines},
    process::{Child, ChildStdin, ChildStdout, Command},
};

mod adaptive;
pub(super) mod gateway;

const PEER: &str = r#"
import contextlib, ctypes, os, socket, struct, sys, time

home = os.open('/proc/self/ns/net', os.O_RDONLY)
@contextlib.contextmanager
def namespace(name):
    target = os.open('/run/netns/' + name, os.O_RDONLY)
    try:
        os.setns(target, 0)
        yield
    finally:
        os.setns(home, 0)
        os.close(target)

with namespace('client'):
    client = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    client.bind(('c0', 0))
    # The UDP pump must not fill the TCP witness queue with local transmissions.
    client.setsockopt(263, 23, 1)
    # Nor with incoming pump replies: keep only IPv4 TCP from 198.51.100.2, the only frames reply() reads.
    witness = ctypes.create_string_buffer(b''.join(struct.pack('HBBI', *insn) for insn in (
        (0x28, 0, 0, 12), (0x15, 0, 5, 0x0800), (0x30, 0, 0, 23), (0x15, 0, 3, 6),
        (0x20, 0, 0, 26), (0x15, 0, 1, 0xc6336402), (0x06, 0, 0, 0x40000), (0x06, 0, 0, 0))))
    client.setsockopt(socket.SOL_SOCKET, 26, struct.pack('HL', 8, ctypes.addressof(witness)))
    transmit = {}
    if sys.argv[1] == 'steer':
        # The kernel can cache the TX queue per socket.
        for label, priority in [('router', 0), ('config', 1)]:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
            sock.bind(('c0', 0))
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_PRIORITY, priority)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
            transmit[label] = sock
with namespace('server'):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(('198.51.100.2', 18084))
    listener.listen(2)
    cold_peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cold_peer.bind(('198.51.100.2', 18085))
for sock in (client, listener, cold_peer, *transmit.values()):
    sock.settimeout(8)
os.close(home)

def checksum(data):
    data += b'\0' * (len(data) % 2)
    value = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return (~value) & 65535

def send(protocol, body, source='192.0.2.99'):
    source, destination = socket.inet_aton(source), socket.inet_aton('198.51.100.2')
    pseudo = source + destination + struct.pack('!BBH', 0, protocol, len(body))
    offset = 16 if protocol == 6 else 6
    body = body[:offset] + struct.pack('!H', checksum(pseudo + body) or 65535) + body[offset + 2:]
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(body), 1234, 0, 64, protocol, 0, source, destination)
    ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    sender = transmit[label] if transmit else client
    sender.send(bytes.fromhex('0200000000100200000000200800') + ip + body)

def backlog_drops():
    with open('/proc/net/softnet_stat') as stat:
        return sum(int(line.split()[1], 16) for line in stat)

def receive(sock, protocol, source, destination, deadline=None):
    deadline = time.monotonic() + 8 if deadline is None else deadline
    observed = 0
    backlog = backlog_drops()
    while True:
        try:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError('matching packet deadline')
            sock.settimeout(left)
            packet, peer = sock.recvfrom(65535)
            observed += 1
        except TimeoutError as error:
            packets, dropped = struct.unpack('=II', sock.getsockopt(263, 6, 8))
            raise RuntimeError(('packet witness timeout', protocol, source, destination,
                                'observed', observed, 'socket_packets', packets,
                                'socket_drops', dropped, 'backlog_drops', backlog_drops() - backlog)) from error
        if peer[2] == 4 or packet[12:14] != b'\x08\x00':
            continue
        ip = packet[14:]
        if len(ip) < 20 or ip[9] != protocol or ip[12:16] != socket.inet_aton(source) or ip[16:20] != socket.inet_aton(destination):
            continue
        length, = struct.unpack_from('!H', ip, 2)
        header = (ip[0] & 15) * 4
        assert checksum(ip[:header]) == 0
        body = ip[header:length]
        assert checksum(ip[12:20] + struct.pack('!BBH', 0, protocol, len(body)) + body) == 0
        return ip[:length], body

def tcp(flags, payload=b''):
    send(6, struct.pack('!HHIIBBHHH', port, 18084, sequence, acknowledgment, 5 << 4, flags, 60000, 0, 0) + payload)

def reply():
    deadline = time.monotonic() + 8
    while True:
        _, body = receive(client, 6, '198.51.100.2', '192.0.2.99', deadline)
        source, destination, seq, ack, offset, flags, _, _, _ = struct.unpack('!HHIIBBHHH', body[:20])
        if (source, destination) != (18084, port):
            continue
        assert not flags & 4, ('unexpected reset', flags)
        return seq, ack, flags, body[(offset >> 4) * 4:]

def exact(sock, expected):
    received = b''
    while len(received) < len(expected):
        chunk = sock.recv(len(expected) - len(received))
        assert chunk, ('early application EOF', received, expected)
        received += chunk
    assert received == expected, (received, expected)

print('READY', flush=True)
connection = None
connections = 0
for line in sys.stdin:
    command, label = line.strip().split()
    if command == 'CONNECT':
        connections += 1
        port = 41084 if label == 'router' else 41085 if label == 'config' else 42000 + connections
        sequence, acknowledgment = 100 if label == 'router' else 10000 if label == 'config' else connections * 20000, 0
        tcp(2)
        print(label + ': SYN sent', file=sys.stderr, flush=True)
        seq, ack, flags, payload = reply()
        assert (ack, flags, payload) == (sequence + 1, 18, b'')
        print(label + ': SYN-ACK received', file=sys.stderr, flush=True)
        sequence += 1
        acknowledgment = (seq + 1) & 0xffffffff
        tcp(16)
        connection, address = listener.accept()
        connection.settimeout(8)
        assert address[0] == '10.77.0.1', ('not the actual Endpoint dial', address)
        print(label + ': upstream accepted', file=sys.stderr, flush=True)
        warm = ('prime/' + label).encode()
        connection.sendall(warm)
        print(label + ': warm payload sent', file=sys.stderr, flush=True)
        while True:
            seq, ack, flags, payload = reply()
            if payload:
                break
        assert seq == acknowledgment and ack == sequence and payload == warm
        acknowledgment = (seq + len(warm)) & 0xffffffff
        tcp(16)
        print('CONNECTED ' + label, flush=True)
    elif command == 'COLD':
        payload = ('cold/' + label).encode()
        send(17, struct.pack('!HHHH', port + 10, 18085, 8 + len(payload), 0) + payload, '192.0.2.2')
        print('COLD ' + label, flush=True)
    elif command == 'APP':
        request, response = ('request/' + label).encode(), ('response/' + label).encode()
        tcp(24, request)
        sequence += len(request)
        exact(connection, request)
        connection.sendall(response)
        while True:
            first = reply()
            if first[3]:
                break
        assert first[0] == acknowledgment and first[1] == sequence and first[3] == response, first
        print('APP ' + label, flush=True)
    elif command == 'RETRANSMIT':
        while True:
            repeated = reply()
            if repeated[3]:
                break
        assert repeated == first, ('not the identical unacknowledged response', first, repeated)
        acknowledgment = (first[0] + len(first[3])) & 0xffffffff
        tcp(16)
        print('RETRANSMITTED ' + label, flush=True)
    elif command == 'CLOSE':
        connection.shutdown(socket.SHUT_WR)
        while True:
            seq, ack, flags, payload = reply()
            if flags & 1:
                break
        assert seq == acknowledgment and ack == sequence and not payload
        acknowledgment = (seq + 1) & 0xffffffff
        tcp(17)
        sequence += 1
        while True:
            _, ack, flags, payload = reply()
            if ack == sequence:
                break
        assert flags == 16 and not payload
        assert connection.recv(1) == b'', 'client FIN did not reach the real application'
        connection.close()
        connection = None
        print('CLOSED ' + label, flush=True)
    elif command == 'DELIVERED':
        data, remote = cold_peer.recvfrom(1024)
        assert remote[0]=='10.77.0.1' and data==('cold/'+label).encode(), (remote,data)
        print('DELIVERED '+label, flush=True)
    elif command == 'STOP':
        assert connection is None
        for sock in (client, listener, cold_peer, *transmit.values()):
            sock.close()
        print('STOPPED ' + label, flush=True)
        break
    else:
        raise AssertionError(command)
else:
    raise AssertionError('peer owner disappeared before STOP')
"#;

struct Peer {
    child: Child,
    input: ChildStdin,
    output: Lines<BufReader<ChildStdout>>,
}

impl Peer {
    fn spawn(steer_queues: bool) -> anyhow::Result<Self> {
        let mut child = Command::new("python3")
            .args(["-u", "-c", PEER])
            .arg(if steer_queues { "steer" } else { "default" })
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()?;
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap()).lines();
        Ok(Self {
            child,
            input,
            output,
        })
    }

    async fn command(&mut self, command: &str, label: &str) -> anyhow::Result<()> {
        self.input
            .write_all(format!("{command} {label}\n").as_bytes())
            .await?;
        Ok(())
    }

    async fn expect(&mut self, expected: &str) -> anyhow::Result<()> {
        let actual = self.output.next_line().await?;
        ensure!(
            actual.as_deref() == Some(expected),
            "peer expected {expected:?}, got {actual:?}"
        );
        Ok(())
    }
}

fn guarded_pin_root() -> PathBuf {
    assert!(
        std::fs::read_to_string("/proc/cmdline")
            .unwrap()
            .contains("virtme.")
    );
    let current = std::fs::metadata("/proc/self/ns/net").unwrap().ino();
    assert_ne!(current, std::fs::metadata("/proc/1/ns/net").unwrap().ino());
    assert_ne!(
        current.to_string(),
        std::env::var("HONK_XDP_PARENT_NETNS").unwrap()
    );
    assert_eq!(current, std::fs::metadata("/run/netns/dut").unwrap().ino());
    for (name, mac) in [("dut0", "02:00:00:00:00:10"), ("dut1", "02:00:00:00:00:11")] {
        assert_eq!(
            std::fs::read_to_string(format!("/sys/class/net/{name}/address"))
                .unwrap()
                .trim(),
            mac
        );
    }
    PathBuf::from(std::env::var_os("HONK_XDP_PIN_ROOT").unwrap()).join("driven-runtime")
}

async fn start_runtime(
    plane: ControlPlane,
    config: &Config,
    artifacts: &Path,
    admission: Arc<AtomicBool>,
    pname_support: crate::ebpf::PnameSupportCell,
    defer_gateway: bool,
) -> anyhow::Result<(Runtime, PacketEndpointOwner)> {
    let (polling_publication, process_polling) =
        plane.polling_runtime().expect("explicit XDP fixture");
    let shutdown = plane.shutdown_intent();
    let backend = plane.policy_backend_handle();
    let active_plan = plane.active_routing_plan_handle();
    let diagnostics_generation = plane.diagnostics_handle();
    let prepared = prepare(&plane, config, Arc::clone(&admission), CapturePoll::Driven).await?;
    let PreparedRuntime {
        devices,
        topology,
        capture_plan,
        gateway,
        gateway_maps,
        zones,
        local_addresses,
        local_memory,
        kernel_memory,
        realm_scopes,
        auxiliary,
        dns_bind,
        standalone_dns_scope,
        source_support,
        plan_memory,
        realms: plans,
        scope_pairs: scopes,
        workers,
        inboxes,
        memory,
        staging,
        links,
        polling_prefix,
        polling_budget,
        diagnostics,
        ..
    } = prepared;
    ensure!(
        !defer_gateway || auxiliary.is_empty(),
        "deferred physical-only fixture cannot activate auxiliary TUNs"
    );
    plane.stats_handle().install_xdp(Arc::clone(&diagnostics));
    let (endpoints, mut owner, mut drivers) =
        PacketEndpoints::start_driven(plane, scopes, 64, dns_bind, standalone_dns_scope).await?;
    let mut realm_sets: Vec<Vec<Realm>> = (0..workers.workers)
        .map(|_| Vec::with_capacity(plans.len()))
        .collect();
    for (device, link, scope) in plans {
        for (worker_index, owned) in realm_sets.iter_mut().enumerate() {
            let Some(index) = drivers
                .iter()
                .position(|driver| driver.scope() == scope && driver.worker() == worker_index)
            else {
                continue;
            };
            let members: Vec<usize> = workers
                .placements()
                .iter()
                .filter(|placement| placement.realm.scope() == scope)
                .map(|placement| placement.device)
                .collect();
            let generated = (members.len() == 1)
                .then(|| generated_layout(link, false))
                .flatten();
            let realm = Realm {
                realm_id: *realm_scopes
                    .iter()
                    .find(|(_, value)| **value == scope)
                    .expect("prepared scope realm")
                    .0,
                members,
                device,
                link,
                generated,
                reply_header: None,
                driver: drivers.swap_remove(index),
                pending: [None, None],
            };
            owned.push(realm);
        }
    }
    let (primary, remote_realms) = realm_sets.split_first_mut().unwrap();
    let realms = std::mem::take(primary);
    let mut inboxes = inboxes.into_iter();
    let inbox = inboxes.next().unwrap();
    let mut runtime = Runtime {
        devices,
        topology,
        topology_readable: false,
        capture_plan: Some(capture_plan),
        capture_plan_memory: Some(plan_memory),
        topology_lost: false,
        gateway,
        gateway_maps,
        zones,
        links,
        local_addresses,
        local_memory: Some(local_memory),
        _kernel_memory: kernel_memory,
        realm_scopes,
        hold_collector: HoldCollector,
        admission,
        pname_support,
        realms,
        workers,
        secondaries: Vec::with_capacity(remote_realms.len()),
        inbox,
        endpoints,
        staging,
        closing: false,
        finished: false,
        pressure: Pressure::new(Instant::now()),
        diagnostics,
        gateway_maintenance_checked: Instant::now(),
        link_check_at: Instant::now() + LINK_CHECK_INTERVAL,
        polling: AdaptivePoll::new(polling_publication, process_polling),
        polling_prefix,
        polling_budget,
        polling_affinity: None,
        qualified_rx: 0,
        qualification_unavailable: false,
        rx_device: 0,
        rx_queue: 0,
        tx_realm: 0,
        tx_class: 0,
        round_cut_short: false,
        policy_recheck: false,
        context_recheck: false,
        context_revision: 0,
        _memory: Some(memory),
    };
    let startup = async {
        runtime.prepare_local_workers(remote_realms)?;
        poll_fn(|cx| Poll::Ready(runtime.arm_local_workers(cx))).await?;
        let aux_startup =
            runtime.start_auxiliary(auxiliary, &mut drivers, &tokio::runtime::Handle::current());
        assert!(drivers.is_empty());
        let grants = runtime.start_workers(inboxes, &shutdown)?;
        runtime.workers.ready(0);
        let readiness = Arc::clone(&runtime.workers);
        let timer = None;
        tokio::pin!(timer);
        wait_capture_startup(
            &readiness,
            true,
            &shutdown,
            |cx| owner.poll_ready(cx),
            |cx| runtime.poll_scopes(cx, timer.as_mut(), remote_realms),
        )
        .await?;
        for device in &mut runtime.devices {
            let id = device.publish_programs(
                &runtime.gateway,
                runtime.topology.get_ref().ipv4_broadcasts(),
            )?;
            std::fs::write(
                artifacts.join(format!("driven-runtime.{}.data-id", device.info.name)),
                id.to_string(),
            )?;
        }
        let topology = runtime.admit_final_topology()?;
        ensure!(topology.ipv4_broadcasts() == runtime.topology.get_ref().ipv4_broadcasts());
        runtime.topology = CapturePoll::Driven.wrap(topology)?;
        if !defer_gateway {
            let publisher = &runtime.gateway;
            let mut backend = backend.write().await;
            let plan = active_plan.read().plan.clone();
            publisher.prepare_start(&plan)?;
            backend.install_gateway(Some(Arc::clone(publisher)))?;
            publisher.commit();
        }
        let zero_copy = config
            .datapath
            .as_ref()
            .context("XDP configuration missing")?
            .effective_xsk_mode()
            == XskMode::ZeroCopy;
        for device in &runtime.devices {
            device.info.validate_current()?;
            for queue in &device.queues {
                ensure!(
                    queue.io.get_ref().zerocopy() == zero_copy,
                    "actual AF_XDP mode differs from configuration on {} queue {}",
                    device.info.name,
                    queue.id
                );
            }
        }
        current_topology(
            &mut runtime.topology,
            &runtime.gateway,
            &mut runtime.topology_lost,
        )?;
        runtime.capture_plan.take();
        runtime.capture_plan_memory.take();
        runtime.rebuild_polling_context();
        *runtime.pname_support.write() = source_support;
        runtime.grant_workers(grants, remote_realms).await?;
        if defer_gateway {
            return Ok(());
        }
        let direct = config
            .datapath
            .as_ref()
            .and_then(|datapath| datapath.direct);
        {
            let publisher = &runtime.gateway;
            let mut backend = backend.write().await;
            runtime.activate_capture(&shutdown, direct)?;
            backend.activate_gateway_start(
                publisher,
                active_plan.read().plan.fingerprint,
                diagnostics_generation.read().generation,
            )?;
            publisher.validate_programs(|programs| {
                for &(ifindex, id) in programs {
                    if let Some(device) = runtime
                        .devices
                        .iter()
                        .find(|device| device.info.ifindex == ifindex)
                    {
                        std::fs::write(
                            artifacts.join(format!("driven-runtime.{}.data-id", device.info.name)),
                            id.to_string(),
                        )?;
                    }
                }
                Ok(())
            })?;
        }
        runtime.activate_auxiliary(aux_startup, &shutdown).await?;
        runtime.diagnostics.lifecycle(Lifecycle::Active);
        Ok(())
    }
    .await;
    if let Err(error) = startup {
        // A failed grant may leave drivers with the coordinator. The parked owners
        // need those rights back before their supervisor can finish.
        drop(realm_sets);
        drop(drivers);
        let mut failure = Some(error);
        if !runtime.workers.was_activated() {
            fold_capture_result(
                &mut failure,
                worker::Worker::stop_and_join(
                    &runtime.workers,
                    &mut runtime.secondaries,
                    &mut runtime.devices,
                    true,
                )
                .await,
            );
        }
        fold_capture_result(&mut failure, runtime.close_capture(&backend).await);
        fold_capture_result(
            &mut failure,
            finish_after_capture_close(&mut runtime, &mut owner, &shutdown, &backend).await,
        );
        if !runtime.finished {
            // A terminal I/O failure is not proof that the supervisor or device returned its owners.
            std::mem::forget((runtime, owner));
        }
        return Err(failure.unwrap());
    }
    Ok((runtime, owner))
}

async fn finish_after_capture_close(
    runtime: &mut Runtime,
    owner: &mut PacketEndpointOwner,
    shutdown: &crate::control::ShutdownIntent,
    backend: &tokio::sync::RwLock<Box<dyn crate::ebpf::PolicyBackend>>,
) -> anyhow::Result<()> {
    let mut failure = None;
    let started = Instant::now();
    let mut warned = false;
    let _plane = if owner.is_joined() {
        None
    } else {
        let timer = None;
        let notification = runtime.polling.notification();
        tokio::pin!(timer, notification);
        let joined = join_endpoints(
            owner,
            |cx| runtime.poll_service(cx, shutdown, timer.as_mut(), notification.as_mut()),
            started,
            &mut warned,
        )
        .await;
        joined_plane(joined.flatten(), &mut failure)
    };
    if let Some(tasks) = runtime.workers.auxiliary.get() {
        fold_capture_result(&mut failure, tasks.join().await);
    }
    fold_capture_result(
        &mut failure,
        drain_transmit(|| runtime.complete_physical_tx(None), started, &mut warned)
            .await
            .map_err(Into::into),
    );
    let joined = worker::Worker::stop_and_join(
        &runtime.workers,
        &mut runtime.secondaries,
        &mut runtime.devices,
        false,
    )
    .await;
    fold_capture_result(&mut failure, joined);
    if !owner.is_joined()
        || !runtime.secondaries.is_empty()
        || !runtime.ports_ready_for_backend_teardown()
    {
        return Err(failure
            .unwrap_or_else(|| anyhow::anyhow!("XDP fixture did not regain terminal ownership")));
    }
    while runtime.inbox.recv().await.is_some() {}
    for device in &mut runtime.devices {
        assert!(honk_xsk::xdp_absent(device.info.ifindex)?);
        for queue in device.queues.drain(..) {
            let mut port = queue.io.into_inner();
            assert_eq!(port.counters().submitted, port.counters().completed);
            port.close_socket();
        }
        device.vlan_offload.restore()?;
    }
    backend.write().await.cleanup().await?;
    runtime.finished = true;
    failure.map_or(Ok(()), Err)
}

async fn drive_until<T>(
    runtime: &mut Runtime,
    owner: &mut PacketEndpointOwner,
    shutdown: &crate::control::ShutdownIntent,
    event: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    let timer = None;
    let notification = runtime.polling.notification();
    tokio::pin!(event, timer, notification);
    loop {
        tokio::select! {
            result=&mut event=>return result,
            joined=owner_step(runtime,owner,shutdown,timer.as_mut(),notification.as_mut())=>ensure!(joined?.is_none(),"real endpoint supervisor ended before capture close"),
        }
    }
}

#[tokio::test]
#[ignore = "requires the daemon smoke's private disposable-VM namespace and real AF_XDP"]
async fn policy_publication_keeps_real_endpoint_app_timer_and_close_owned() -> anyhow::Result<()> {
    publication_owned_case(1).await
}

#[tokio::test]
#[ignore = "requires the daemon smoke's private disposable-VM namespace, two physical RX queues and two allowed CPUs"]
async fn two_worker_publication_keeps_real_endpoint_app_timer_and_close_owned() -> anyhow::Result<()>
{
    publication_owned_case(2).await
}

async fn publication_owned_case(workers: u8) -> anyhow::Result<()> {
    let _ = guarded_pin_root();
    let artifacts = PathBuf::from(std::env::var_os("HONK_XDP_ARTIFACT_ROOT").unwrap());
    let mut peer = Peer::spawn(workers == 2)?;
    let result = tokio::time::timeout(Duration::from_secs(45), async {
        peer.expect("READY").await?;
        let mut config = honk_config::parser::parse_dae_config(
            "global { dial_mode: ip\n nfqueue_enable: false\n so_mark_from_dae: 0x100 }\n\
             dns { bind: '' }\n\
             datapath { backend: xdp\n direct: endpoint\n xsk_mode: copy\n interface { dut0: lan\n dut1: wan } }\n\
             routing { dport(18084,18085) -> packet-proof\n fallback: block }",
        )?;
        config.datapath.as_mut().unwrap().workers = Some(workers);
        config.ensure_builtin_nodes();
        config.global.tcp_check_url.clear();
        config.global.udp_check_dns = Some(vec!["127.0.0.1:9".into()]);
        config.global.preconnect_node_count = 0;
        config.global.udp_warm_node_count = 0;
        config.global.store_subscribe = false;
        config.global.check_interval_secs = 3600;
        config.groups.push(honk_config::group::Group {
            name: "packet-proof".into(),
            nodes: vec![honk_config::config::DIRECT_NODE_ID],
            ..Default::default()
        });
        config.validate_assembled()?;
        let resolver = crate::dns::DnsResolver::new(&config.dns)?;
        let forwarder = resolver.forwarder();
        let admission = Arc::new(AtomicBool::new(false));
        let pname_support = Arc::new(parking_lot::RwLock::new(crate::ebpf::PnameSupport::Unavailable));
        let mut plane = ControlPlane::new(
            config.clone(),
            Box::new(crate::ebpf::userspace::UserspaceBackend::new(
                Arc::clone(&admission), Arc::clone(&pname_support),
            )),
            crate::routing::Router::from_config(&config.routing)?,
            Arc::new(honk_outbound::proxy::ProxyRegistry::default_resolver()?),
            resolver,
            forwarder,
        )?;
        plane.set_mode_state(Arc::new(parking_lot::RwLock::new(crate::mode::ModeState::new("Rule", "direct"))));
        plane.start_datapath_flags_coordinator()?;
        let router = plane.traffic_router();
        let publication = plane.config_handle();
        let backend = plane.policy_backend_handle();
        let shutdown = plane.shutdown_intent();
        let (mut runtime, mut owner) =
            start_runtime(plane, &config, &artifacts, admission, pname_support, false).await?;
        let timer=None;tokio::pin!(timer);
        for (label, port) in [("router", 41084), ("config", 41085)] {
            peer.command("CONNECT", label).await?;
            drive_until(&mut runtime, &mut owner, &shutdown, peer.expect(&format!("CONNECTED {label}"))).await?;
            let client = SocketAddr::from(([192, 0, 2, 99], port));
            let destination = SocketAddr::from(([198, 51, 100, 2], 18084));
            let mut retained_owners = runtime
                .workers
                .placements()
                .iter()
                .find(|placement| runtime.devices[placement.device].info.name == "dut0")
                .context("missing real LAN Endpoint realm")?
                .realm
                .owners()
                .iter()
                .filter(|scope| scope.retains_tcp(client, destination));
            let actual_owner = retained_owners
                .next()
                .with_context(|| {
                    format!("{label}: no Endpoint owner retained {client} -> {destination}")
                })?
                .worker();
            assert!(
                retained_owners.next().is_none(),
                "{label}: multiple Endpoint owners retained {client} -> {destination}"
            );
            let expected_owner = usize::from(workers == 2 && label == "config");
            assert_eq!(
                actual_owner, expected_owner,
                "{label}: wrong Endpoint owner for {client} -> {destination}"
            );
            let control = if actual_owner == 0 {
                runtime.polling.test_control()
            } else {
                runtime.secondaries[actual_owner - 1].test_control()
            };
            let router_writer = if label == "router" { Some(router.write().await) } else { None };
            let config_writer = if label == "config" { Some(publication.write().await) } else { None };
            peer.command("COLD",label).await?;
            drive_until(&mut runtime,&mut owner,&shutdown,peer.expect(&format!("COLD {label}"))).await?;
            let active = async {
                let waits_before = control.driver_timer_waits();
                peer.command("APP", label).await?;
                peer.expect(&format!("APP {label}")).await?;
                peer.command("RETRANSMIT", label).await?;
                peer.expect(&format!("RETRANSMITTED {label}")).await?;
                let waits_after = control.driver_timer_waits();
                assert!(
                    waits_after > waits_before,
                    "{label}: owner {actual_owner} driver timer waits did not increase ({waits_before} -> {waits_after}) during the held exchange"
                );
                println!(
                    "\nheld-stream-timer label={label} owner={actual_owner} before={waits_before} after={waits_after}"
                );
                peer.command("CLOSE", label).await?;
                peer.expect(&format!("CLOSED {label}")).await
            };
            drive_until(&mut runtime, &mut owner, &shutdown, active).await?;
            drop((router_writer, config_writer));
            peer.command("DELIVERED", label).await?;
            drive_until(&mut runtime, &mut owner, &shutdown, peer.expect(&format!("DELIVERED {label}"))).await?;
        }
        timer.set(None);
        runtime.close_capture(&backend).await?;
        let wakeups = |runtime: &Runtime| runtime.devices.iter().flat_map(|device| &device.queues).map(|queue| {
            let counters = queue.io.get_ref().counters();
            (counters.rx_kicks, counters.tx_kicks)
        }).collect::<Vec<_>>();
        let after_detach = wakeups(&runtime);
        peer.command("STOP", "owned").await?;
        peer.expect("STOPPED owned").await?;
        let mut warned = false;
        let notification = runtime.polling.notification();
        tokio::pin!(notification);
        let (_plane, result) = join_endpoints(
            &mut owner,
            |cx| runtime.poll_service(cx, &shutdown, timer.as_mut(), notification.as_mut()),
            Instant::now(),
            &mut warned,
        ).await??;
        result?;
        drain_transmit(
            || runtime.complete_physical_tx(None),
            Instant::now(),
            &mut warned,
        ).await?;
        worker::Worker::stop_and_join(&runtime.workers, &mut runtime.secondaries, &mut runtime.devices, false).await?;
        assert_eq!(wakeups(&runtime), after_detach, "physical wakeup after detach");
        for device in &mut runtime.devices {
            assert!(honk_xsk::xdp_absent(device.info.ifindex)?);
            for queue in device.queues.drain(..) {
                let mut port = queue.io.into_inner();
                assert_eq!(port.counters().submitted, port.counters().completed);
                assert!(port.close().ready_for_backend_teardown());
                port.close_socket();
            }
            device.vlan_offload.restore()?;
        }
        backend.write().await.cleanup().await?;
        runtime.finished = true;
        println!("real AF_XDP Endpoint app bytes, identical timer retransmission, close and post-publication Endpoint delivery: router/config PASS");
        Ok::<(), anyhow::Error>(())
    }).await;
    if !result.as_ref().is_ok_and(|result| result.is_ok()) {
        let _ = peer.child.kill().await;
    }
    let status = peer.child.wait().await?;
    result.context("real AF_XDP app/timer/close work starved behind policy publication")??;
    ensure!(status.success(), "the owned real peer failed");
    Ok(())
}
