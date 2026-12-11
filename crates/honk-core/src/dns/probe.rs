use honk_dns::wire::build_dns_query;

/// DNS health probe query: one A question for google.com with a random
/// transaction id, so a stale or foreign answer cannot pass validation.
pub fn dns_probe_query() -> Vec<u8> {
    let mut query = build_dns_query("google.com", 1);
    query[..2].copy_from_slice(&rand::random::<u16>().to_be_bytes());
    query
}

/// Accept only a successful answer to exactly `query` (id and question).
pub fn validate_dns_probe_response(query: &[u8], response: &[u8]) -> anyhow::Result<()> {
    anyhow::ensure!(
        response.get(..2) == query.get(..2),
        "DNS response transaction mismatch"
    );
    let context = honk_dns::query::QueryContext::parse_with_profile(
        query,
        honk_dns::query::IngressProfile::Tcp,
    )?;
    anyhow::ensure!(
        {
            honk_dns::response::ResponseTemplate::check(&context, response)?;
            honk_dns::response::response_rcode(response)?
        } == 0,
        "DNS response reports failure"
    );
    Ok(())
}

/// One validated DNS probe exchange through a UDP relay; the answer must
/// come from the relay's own address.
pub async fn udp_dns_probe(
    transport: &dyn honk_outbound::proxy::PacketTransport,
) -> anyhow::Result<honk_outbound::alive::ProbeMeasurement> {
    udp_dns_probe_exchange(transport, UdpProbeSend::Ordinary).await
}

pub(crate) enum UdpProbeSend<'a> {
    Ordinary,
    NativeRecovery(&'a (dyn Fn() -> bool + Send + Sync)),
    ComposedRecovery(&'a (dyn Fn() -> bool + Send + Sync)),
}

impl<'a> UdpProbeSend<'a> {
    pub(crate) fn recovery(
        dial: honk_outbound::proxy::DialRef<'_>,
        terminal: uuid::Uuid,
        current: &'a (dyn Fn() -> bool + Send + Sync),
    ) -> Self {
        match dial {
            honk_outbound::proxy::DialRef::Node(id) if id == terminal => {
                Self::NativeRecovery(current)
            }
            _ => Self::ComposedRecovery(current),
        }
    }
}

pub(crate) async fn udp_dns_probe_exchange(
    transport: &dyn honk_outbound::proxy::PacketTransport,
    send: UdpProbeSend<'_>,
) -> anyhow::Result<honk_outbound::alive::ProbeMeasurement> {
    let query = dns_probe_query();
    let start = std::time::Instant::now();
    match send {
        UdpProbeSend::Ordinary => transport.send_packet_confirmed(&query).await?,
        UdpProbeSend::ComposedRecovery(current) => {
            transport.send_packet_checked(&query, current).await?
        }
        UdpProbeSend::NativeRecovery(current) => {
            let mut pending = std::pin::pin!(transport.send_packet_confirmed(&query));
            // A private probe may drop its send just as on timeout. A native
            // writer already holding the frame retains custody of that one send.
            std::future::poll_fn(|cx| {
                if !current() {
                    return std::task::Poll::Ready(Err(
                        honk_outbound::proxy::PacketRejection::Cancelled.into(),
                    ));
                }
                pending.as_mut().poll(cx)
            })
            .await?;
        }
    }
    let mut response = vec![0; 65535];
    let (length, source) = transport.recv_packet(&mut response).await?;
    let relay = transport.relay_addr();
    anyhow::ensure!(
        source.ip().to_canonical() == relay.ip().to_canonical() && source.port() == relay.port(),
        "DNS response peer mismatch"
    );
    validate_dns_probe_response(&query, &response[..length])?;
    Ok(honk_outbound::alive::ProbeMeasurement {
        latency: start.elapsed(),
        observed_at: std::time::SystemTime::now(),
    })
}
