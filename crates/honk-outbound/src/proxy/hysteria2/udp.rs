use super::*;
use crate::proxy::{
    AtomicDatagrams, BatchSendError, PacketSend, PacketSlots, RecvUdpFuture, SendUdpFuture,
};

crate::proxy::packet::quic_datagrams!(
    pub(super) Hy2UdpTransport, Hy2ConnState, u32, "hysteria2", MAX_UDP_SIZE,
    wire::udp_header_len, fragment_udp_message, |self| !self.state.udp_disabled,
    addr: String, target_domain_len: Option<usize>
);

impl Hy2UdpTransport {
    fn cleanup(&self) {}
    fn target_domain(&self) -> Option<&str> {
        self.target_domain_len.map(|len| &self.addr[..len])
    }

    fn with_address<T>(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        f: impl FnOnce(wire::UdpAddress<'_>) -> T,
    ) -> io::Result<T> {
        if target == self.target && domain == self.target_domain() {
            return Ok(f([&self.addr, ""]));
        }
        let mut suffix = [0u8; 64];
        let mut cursor = io::Cursor::new(suffix.as_mut_slice());
        if domain.is_some() {
            write!(cursor, ":{}", target.port())?;
        } else {
            write!(cursor, "{target}")?;
        }
        let len = cursor.position() as usize;
        let host = domain.unwrap_or_default();
        if host.len().saturating_add(len) > MAX_ADDRESS_LENGTH as usize {
            return Err(crate::proxy::PacketRejection::InvalidSize.into());
        }
        Ok(f([
            host,
            std::str::from_utf8(&suffix[..len]).expect("ASCII address"),
        ]))
    }

    fn frames(
        &self,
        target: SocketAddr,
        target_domain: Option<&str>,
        data: &[u8],
    ) -> io::Result<crate::quic::DatagramFrames> {
        if data.len() > MAX_UDP_SIZE {
            return Err(crate::proxy::PacketRejection::InvalidSize.into());
        }
        let max = self.state.conn.max_datagram_size().ok_or_else(|| {
            let cause = self.state.conn.close_reason().map_or(
                crate::quic::SendDatagramError::UnsupportedByPeer,
                crate::quic::SendDatagramError::from,
            );
            self.state
                .path_health
                .carrier_fault
                .classify_io_error(io::Error::other(cause))
        })?;
        self.with_address(target, target_domain, |addr| {
            let id = self.next_packet();
            fragment_udp_message(self.session_id, id, addr, data, max).map_err(io::Error::other)
        })?
    }

    pub fn send_to<'a>(
        &'a self,
        target: SocketAddr,
        target_domain: Option<&str>,
        data: &[u8],
        admitted: Option<&'a AtomicBool>,
        current: crate::proxy::PacketAuthority<'a>,
    ) -> SendUdpFuture<'a> {
        let result = self.frames(target, target_domain, data);
        match result {
            Ok(frames) => frames.send(
                &self.state.conn,
                &self.state.path_health,
                admitted,
                self.request_observer.as_ref(),
                current,
            ),
            Err(e) => SendUdpFuture::stateful(std::future::ready(Err(e))),
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn borrowed_addresses_bound_the_whole_wire_name() {
    use super::tests::{TEST_PASSWORD, start_server, test_node};
    if crate::bootstrap::run_global_test_in_child(
        "proxy::hysteria2::udp::borrowed_addresses_bound_the_whole_wire_name",
    ) {
        return;
    }
    let server = start_server(TEST_PASSWORD).await;
    let handler = Hysteria2Handler::new();
    let client = handler
        .build_client(&test_node(server.port(), TEST_PASSWORD), None)
        .await
        .unwrap();
    let target = "127.0.0.1:443".parse().unwrap();
    let udp = handler
        .udp_transport_via_client(
            client,
            target,
            Some("default.test"),
            Duration::from_secs(5),
            false,
        )
        .await
        .unwrap();
    // The server shares this current-thread runtime; join the independent client reactor first.
    assert!(udp.state.conn.shutdown(Duration::from_secs(5)).await);
    let other = "[2001:db8::1%23]:65535".parse().unwrap();
    for (addr, domain, expected) in [
        (target, Some("default.test"), "default.test:443"),
        (target, None, "127.0.0.1:443"),
        (other, None, "[2001:db8::1%23]:65535"),
        (other, Some("default.test"), "default.test:65535"),
    ] {
        let region = stats_alloc::Region::new(crate::test_support::ALLOCATOR);
        udp.with_address(addr, domain, |parts| {
            let frame = wire::encode_udp_message(1, 2, 0, 1, parts, b"p");
            assert_eq!(&frame[9..frame.len() - 1], expected.as_bytes());
        })
        .unwrap();
        let delta = region.change();
        assert_eq!((delta.allocations, delta.reallocations), (1, 0));
    }
    for n in [63, 64, 2048, 2049] {
        let name = "x".repeat(n - 6);
        let result = udp.with_address(other, Some(&name), |parts| {
            assert_eq!(parts[0].as_ptr(), name.as_ptr());
            assert_eq!(parts[1], ":65535");
            let header = 8 + if n == 63 { 1 } else { 2 } + n;
            assert_eq!(wire::udp_header_len(parts), header);
            let mut frames = fragment_udp_message(1, 2, parts, b"xyz", header + 2).unwrap();
            let fragments = frames.as_mut_slice();
            assert_eq!(fragments.len(), 2);
            for frame in fragments {
                assert_eq!(
                    wire::decode_udp_message(frame.clone()).unwrap().addr,
                    crate::proxy::addr::SocksAddr::Domain(name.clone(), 65535)
                );
            }
        });
        assert_eq!(result.is_ok(), n <= 2048);
    }
}
