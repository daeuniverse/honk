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
) -> anyhow::Result<(Coordinator, PacketEndpointOwner)> {
    let backend = plane.policy_backend_handle();
    let plan = plane.active_routing_plan_handle();
    let generation = plane.published();
    let prepared = prepare(&plane, config, admission.clone()).await?;
    let zero_copy = config
        .datapath
        .as_ref()
        .and_then(|d| d.xdp())
        .context("XDP configuration missing")?
        .effective_xsk()
        == XskMode::ZeroCopy;
    let (mut reclaimed, result) = coordinator::CaptureInput {
        plane,
        prepared,
        admission,
        pname_support,
    }
    .start(&mut None)
    .await;
    let (mut runtime, mut owner) = result?;
    let startup = async {
        ensure!(
            !defer_gateway || runtime.aux_startup.is_empty(),
            "deferred physical-only fixture cannot activate auxiliary TUNs"
        );
        runtime
            .startup(
                &mut owner,
                &mut reclaimed,
                &backend,
                &plan,
                &generation,
                defer_gateway,
            )
            .await?;
        let actual = owner_queues(&runtime.workers).await?;
        for device in &runtime.devices {
            device.info.validate_current()?;
            for id in &device.info.queues {
                ensure!(
                    actual.iter().any(|q| q.device == device.info.name
                        && q.id == *id
                        && q.zero_copy == zero_copy),
                    "actual AF_XDP mode/queue differs on {} queue {}",
                    device.info.name,
                    id
                );
            }
        }
        runtime.gateway.validate_programs(|programs| {
            for &(idx, id) in programs {
                if let Some(d) = runtime.devices.iter().find(|d| d.info.ifindex == idx) {
                    std::fs::write(
                        artifacts.join(format!("driven-runtime.{}.data-id", d.info.name)),
                        id.to_string(),
                    )?;
                }
            }
            Ok(())
        })?;
        anyhow::Ok(())
    }
    .await;
    if let Err(error) = startup {
        let mut failure = Some(error);
        fold_capture_result(&mut failure, runtime.close_capture(&backend).await);
        fold_capture_result(
            &mut failure,
            finish_after_capture_close(&mut runtime, &mut owner, &backend).await,
        );
        if !runtime.finished {
            std::mem::forget((runtime, owner));
        }
        return Err(failure.unwrap());
    }
    Ok((runtime, owner))
}

async fn owner_queues(workers: &worker::Shared) -> anyhow::Result<Vec<polling::testing::Queue>> {
    let mut queues = vec![];
    for id in 0..usize::from(workers.workers) {
        queues.extend(workers.test_control(id).request_snapshot().await?.queues);
    }
    queues.sort_by(|a, b| (&a.device, a.id).cmp(&(&b.device, b.id)));
    Ok(queues)
}

async fn finish_after_capture_close(
    runtime: &mut Coordinator,
    owner: &mut PacketEndpointOwner,
    backend: &Backend,
) -> anyhow::Result<()> {
    let mut failure = None;
    if !owner.is_joined() {
        let joined = runtime.join_endpoints(owner).await?;
        joined_plane(joined, &mut failure);
    }
    for d in &runtime.devices {
        ensure!(honk_xsk::xdp_absent(d.info.ifindex)?);
    }
    fold_capture_result(&mut failure, runtime.finish(backend).await);
    for q in owner_queues(&runtime.workers).await? {
        ensure!(
            q.counters.submitted == q.counters.completed,
            "real CQ did not drain"
        );
    }
    failure.map_or(Ok(()), Err)
}

async fn drive_until<T>(
    runtime: &mut Coordinator,
    owner: &mut PacketEndpointOwner,
    shutdown: &crate::control::ShutdownIntent,
    event: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    tokio::select! { result=event=>result, joined=runtime.run_active(owner,shutdown)=>{ joined?; anyhow::bail!("real capture ended before fixture event") } }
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
             datapath { xdp { xsk: copy\n lan: dut0\n wan: dut1 } }\n\
             routing { dport(18084,18085) -> packet-proof\n fallback: block }",
        )?;
        config.datapath.as_mut().unwrap().xdp_mut().unwrap().workers = Some(workers);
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
        let router = plane.pause_routing_for_test();
        let publication = router.clone();
        let backend = plane.policy_backend_handle();
        let shutdown = plane.shutdown_intent();
        let (mut runtime, mut owner) =
            start_runtime(plane, &config, &artifacts, admission, pname_support, false).await?;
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
            let control = runtime.workers.test_control(actual_owner).clone();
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
        runtime.close_capture(&backend).await?;
        let after_detach = owner_queues(&runtime.workers).await?;
        peer.command("STOP", "owned").await?;
        peer.expect("STOPPED owned").await?;
        finish_after_capture_close(&mut runtime,&mut owner,&backend).await?;
        let wakeups = |qs:Vec<polling::testing::Queue>| qs.into_iter().map(|q| (q.device,q.id,q.counters.rx_kicks,q.counters.tx_kicks)).collect::<Vec<_>>();
        assert_eq!(wakeups(owner_queues(&runtime.workers).await?),wakeups(after_detach),"physical wakeup after detach");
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
