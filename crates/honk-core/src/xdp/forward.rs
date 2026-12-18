use super::*;

fn output_frame(l2_len: usize, l3_len: usize, csum: honk_netstack::TxCsum) -> TxFrame {
    TxFrame {
        len: l2_len + l3_len,
        l2_len,
        csum,
    }
}

pub(super) fn generated_layout(link: LogicalLink, registered: bool) -> Option<(usize, usize)> {
    let l2_len = 14usize.checked_add(4usize.checked_mul(usize::from(link.path.vlan_count))?)?;
    let max_length = l2_len.checked_add(usize::try_from(link.mtu.max(1280)).ok()?)?;
    (max_length <= FRAME_SIZE
        && (!registered || honk_xsk::tx_metadata_fits(link.mtu.max(1280), l2_len)))
    .then_some((l2_len, max_length))
}

impl TxEdges {
    // A blocked singleton may be selected again. Only the initial export is an emission.
    fn cpu_path(
        &mut self,
        output: &OutputLease,
        pending: Option<ReturnPath>,
    ) -> Option<ReturnPath> {
        if pending.is_some() {
            return pending;
        }
        self.emitted = self.emitted.saturating_add(1);
        let path = output.peer_hold().and_then(|hold| hold.path());
        if path.is_none() {
            self.missing_peer_disposed = self.missing_peer_disposed.saturating_add(1);
        }
        path
    }
}

impl Realm {
    pub(super) fn poll_outputs(
        &mut self,
        cx: &mut Context<'_>,
        class: TxClass,
        capacity: usize,
        outputs: &mut [Option<OutputLease>],
    ) -> (Poll<Option<usize>>, Option<ReturnPath>) {
        assert!(!outputs.is_empty() && outputs.len() <= BATCH);
        assert!(
            outputs.iter().all(Option::is_none),
            "empty output destination"
        );
        let class_index = match class {
            TxClass::Control => 0,
            TxClass::Bulk => 1,
        };
        if let Some((output, path)) = self.pending[class_index].take() {
            outputs[0] = Some(output);
            return (Poll::Ready(Some(1)), Some(path));
        }
        let count = outputs.len().min(capacity.max(1));
        (
            self.driver
                .poll_outputs_class(cx, class, &mut outputs[..count]),
            None,
        )
    }

    pub(super) fn output_header(
        &mut self,
        path: ReturnPath,
        physical_ifindex: u32,
        ipv6: bool,
    ) -> io::Result<honk_datapath::l2::EthernetHeader> {
        let single = self.members.len() == 1;
        if single
            && let Some((saved, ifindex, family, header)) = self.reply_header
            && saved == path
            && ifindex == physical_ifindex
            && family == ipv6
        {
            return Ok(header);
        }
        let header = self.validated_output_header(path, physical_ifindex, ipv6)?;
        if single {
            self.reply_header = Some((path, physical_ifindex, ipv6, header));
        }
        Ok(header)
    }

    fn validated_output_header(
        &self,
        path: ReturnPath,
        physical_ifindex: u32,
        ipv6: bool,
    ) -> io::Result<honk_datapath::l2::EthernetHeader> {
        if path.realm != self.realm_id
            || !self.members.contains(&path.device)
            || (self.members.len() == 1 && physical_ifindex != self.link.path.physical_ifindex)
            || path.vlan_count != self.link.path.vlan_count
            || path.vlan_proto != self.link.path.vlan_proto
            || !path
                .vlan_tci
                .iter()
                .zip(self.link.path.vlan_tci)
                .all(|(peer, configured)| peer & 0x0fff == configured & 0x0fff)
        {
            return Err(io::Error::other(
                "Endpoint reply changed its admitted L2 identity",
            ));
        }
        return_header(path, self.link.mac, physical_ifindex, ipv6)
    }

    pub(super) fn transmit_cpu_outputs(
        &mut self,
        port: &mut Port<Retained>,
        class: TxClass,
        physical_ifindex: u32,
        pending_path: Option<ReturnPath>,
        edges: &mut TxEdges,
        outputs: &mut [Option<OutputLease>],
    ) -> io::Result<bool> {
        let singleton = outputs.len() == 1;
        for output in outputs {
            let output = output.take().expect("selected Endpoint output");
            let Some(path) = edges.cpu_path(&output, pending_path) else {
                continue;
            };
            let header =
                self.output_header(path, physical_ifindex, output.packet()[0] >> 4 == 6)?;
            let tx = output.transmit();
            let frame = output_frame(header.len(), tx.len, tx.csum);
            if singleton && !port.tx_packet_credit(class, frame.len) {
                edges.port_would_block = edges.port_would_block.saturating_add(1);
                self.pending[usize::from(class == TxClass::Bulk)] = Some((output, path));
                return Ok(false);
            }
            port.transmit_with(class, frame, output.into_owner(), |owner, target| {
                let packet = owner
                    .cpu_bytes(tx.len)
                    .ok_or_else(|| io::Error::other("missing Endpoint CPU packet"))?;
                fill_output(target, &header, packet)
            })?;
        }
        Ok(true)
    }

    pub(super) fn udp_reply_scope(&self) -> Option<PacketScope> {
        self.generated?;
        if self.pending[1].is_some() {
            return None;
        }
        self.driver.pending_udp_scope()
    }

    pub(super) fn generate_udp_head(
        &mut self,
        batch: &mut crate::control::netstack::local::ReplyBatch<'_>,
        ifindex: u32,
        frame: &mut [u8],
        publish: impl FnOnce(TxFrame, Retained) -> io::Result<()>,
    ) -> io::Result<bool> {
        let (l2_len, max_length) = self.generated.expect("single-frame physical realm");
        let (header, len) = match batch
            .head(&self.driver)
            .and_then(|(path, ipv6, len)| Ok((self.output_header(path, ifindex, ipv6)?, len)))
        {
            Ok(pair) => pair,
            Err(error) => {
                batch.reject(error);
                return Ok(false);
            }
        };
        if frame.len() != max_length || header.len() != l2_len {
            return Err(io::Error::other("UDP reply frame extent changed"));
        }
        if len > self.link.mtu as usize || len > max_length - l2_len {
            batch.emit(&mut self.driver, None, |_, _| unreachable!("CPU output"))?;
            return Ok(false);
        }
        let (l2, l3) = frame.split_at_mut(l2_len);
        batch.emit(&mut self.driver, Some(l3), |tx, owner| {
            l2.copy_from_slice(&header);
            publish(output_frame(l2_len, tx.len, tx.csum), owner)
        })
    }

    pub(super) fn transmit_udp_replies(
        &mut self,
        port: &mut Port<Retained>,
        ifindex: u32,
        limit: usize,
        edges: &mut TxEdges,
    ) -> io::Result<(usize, bool)> {
        let Some(scope) = self.udp_reply_scope() else {
            return Ok((0, false));
        };
        let (_, max_length) = self.generated.expect("eligible reply scope");
        scope.with_udp_replies(limit, |batch| {
            let want = batch.queued();
            if want == 0 {
                return Ok((0, false));
            }
            let result =
                port.transmit_published_burst(TxClass::Bulk, max_length, want, |frames, sink| {
                    let mut sent = 0;
                    for frame in frames {
                        if !self.generate_udp_head(batch, ifindex, frame, |n, owner| {
                            edges.emitted = edges.emitted.saturating_add(1);
                            sink.publish(n, owner)
                        })? {
                            break;
                        }
                        sent += 1;
                    }
                    Ok(sent)
                });
            match result {
                Ok(sent) => Ok((sent, false)),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok((0, true)),
                Err(error) => Err(error),
            }
        })
    }

    pub(super) fn generate_output(
        &mut self,
        now: Instant,
        class: TxClass,
        physical_ifindex: u32,
        frame: &mut [u8],
        attempt: &mut GeneratedAttempt,
        edges: &mut TxEdges,
    ) -> io::Result<Option<(TxFrame, Retained)>> {
        let Some((l2_len, max_length)) = self.generated else {
            return Ok(None);
        };
        let class_index = match class {
            TxClass::Control => 0,
            TxClass::Bulk => 1,
        };
        if self.pending[class_index].is_some() {
            return Ok(None);
        }
        if frame.len() != max_length {
            return Err(io::Error::other("invalid generated Endpoint reservation"));
        }
        let (l2, l3) = frame.split_at_mut(l2_len);
        let output = match self.driver.materialize_into(now, class, l3)? {
            MaterializedOutput::ScopeCreditExhausted => {
                edges.scope_credit_exhausted = edges.scope_credit_exhausted.saturating_add(1);
                return Ok(None);
            }
            MaterializedOutput::Idle => {
                edges.idle = edges.idle.saturating_add(1);
                return Ok(None);
            }
            MaterializedOutput::Closed => {
                *attempt = GeneratedAttempt::Closed;
                return Ok(None);
            }
            MaterializedOutput::CpuQueuePending => {
                *attempt = GeneratedAttempt::CpuQueuePending;
                return Ok(None);
            }
            MaterializedOutput::Packet(output) => output,
        };
        *attempt = GeneratedAttempt::Emitted;
        edges.emitted = edges.emitted.saturating_add(1);
        let owner = output.owner;
        let Some(path) = output.path else {
            edges.missing_peer_disposed = edges.missing_peer_disposed.saturating_add(1);
            return Ok(None);
        };
        let header = self.output_header(path, physical_ifindex, output.ipv6)?;
        if header.len() != l2_len {
            return Err(io::Error::other("generated Endpoint header length changed"));
        }
        l2.copy_from_slice(&header);
        Ok(Some((
            output_frame(l2_len, output.l3_len, output.csum),
            owner,
        )))
    }
}

enum OutputBatch {
    Ready(usize, bool),
    Blocked(usize),
}

fn service_output_batches(
    mut next: impl FnMut(usize) -> anyhow::Result<OutputBatch>,
) -> anyhow::Result<(usize, bool)> {
    let mut considered = 0;
    while considered < BATCH {
        match next(BATCH - considered)? {
            OutputBatch::Blocked(count) => return Ok((considered + count, true)),
            OutputBatch::Ready(0, _) => break,
            OutputBatch::Ready(count, more) => {
                considered += count;
                if !more {
                    break;
                }
            }
        }
    }
    Ok((considered, false))
}

// Keep the CPU output lease array off the receive/CQ turn's stack.
#[inline(never)]
pub(super) fn service_class_output(
    realm: &mut Realm,
    port: &mut Port<Retained>,
    cx: &mut Context<'_>,
    now: Instant,
    (class, edges): (TxClass, &mut TxEdges),
    ifindex: u32,
    endpoints: &PacketEndpoints,
) -> anyhow::Result<(usize, bool)> {
    let class_index = usize::from(class == TxClass::Bulk);
    let mut outputs = None;
    service_output_batches(|remaining| {
        let mut no_credit = false;
        if let Some((_, max_length)) = realm.generated
            && realm.pending[class_index].is_none()
        {
            if class == TxClass::Bulk {
                let (sent, blocked) =
                    realm.transmit_udp_replies(port, ifindex, remaining, edges)?;
                if blocked {
                    return Ok(OutputBatch::Blocked(sent));
                }
                if sent != 0 {
                    return Ok(OutputBatch::Ready(sent, true));
                }
            }
            if class == TxClass::Bulk
                && remaining >= 2
                && let Some(target) = realm.driver.bulk_target(now)
            {
                let header = realm.output_header(target.path, ifindex, target.address.is_ipv6())?;
                if header.len() != realm.generated.unwrap().0 {
                    return Err(io::Error::other("generated Endpoint header length changed").into());
                }
                match port.transmit_generated_burst(
                    class,
                    max_length,
                    remaining.min(target.demand),
                    |frames, sink| {
                        let mut heads: [&mut [u8]; BATCH] = std::array::from_fn(|_| &mut [][..]);
                        let mut bodies: [&mut [u8]; BATCH] = std::array::from_fn(|_| &mut [][..]);
                        let count = frames.len();
                        for (i, frame) in frames.iter_mut().enumerate() {
                            (heads[i], bodies[i]) = frame.split_at_mut(header.len());
                        }
                        realm.driver.materialize_burst_into(
                            now,
                            target,
                            &mut bodies[..count],
                            |i, tx, owner| {
                                edges.emitted = edges.emitted.saturating_add(1);
                                heads[i].copy_from_slice(&header);
                                sink.publish(output_frame(header.len(), tx.len, tx.csum), owner)
                            },
                        )
                    },
                ) {
                    Ok(0) => {} // Reduced credit or a deferred front still permits a scalar pull.
                    Ok(count) => return Ok(OutputBatch::Ready(count, true)),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => no_credit = true,
                    Err(error) => return Err(error.into()),
                }
            }
            if !no_credit {
                let mut attempt = GeneratedAttempt::Idle;
                match port.transmit_generated(class, max_length, |frame| {
                    realm.generate_output(now, class, ifindex, frame, &mut attempt, edges)
                }) {
                    Ok(_) => match attempt {
                        GeneratedAttempt::Emitted => return Ok(OutputBatch::Ready(1, true)),
                        GeneratedAttempt::Idle => return Ok(OutputBatch::Ready(0, false)),
                        GeneratedAttempt::Closed => {
                            ensure!(
                                endpoints.is_closing(),
                                "XDP packet scope ended before endpoint close"
                            );
                            return Ok(OutputBatch::Ready(0, false));
                        }
                        GeneratedAttempt::CpuQueuePending => {}
                    },
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => no_credit = true,
                    Err(error) => return Err(error.into()),
                }
            }
        }
        // A conservative zero still needs a singleton check for the oldest CPU packet.
        let capacity = port.tx_packet_capacity(class)?;
        let outputs = outputs.get_or_insert_with(|| std::array::from_fn::<_, BATCH, _>(|_| None));
        let (selected, pending_path) =
            realm.poll_outputs(cx, class, capacity, &mut outputs[..remaining]);
        let count = match selected {
            Poll::Ready(Some(count)) => count,
            Poll::Ready(None) if !endpoints.is_closing() => {
                anyhow::bail!("XDP packet scope ended before endpoint close");
            }
            _ if no_credit => return Ok(OutputBatch::Blocked(0)),
            _ => return Ok(OutputBatch::Ready(0, false)),
        };
        if !realm.transmit_cpu_outputs(
            port,
            class,
            ifindex,
            pending_path,
            edges,
            &mut outputs[..count],
        )? {
            return Ok(OutputBatch::Blocked(0));
        }
        Ok(OutputBatch::Ready(count, true))
    })
}

pub(super) fn finish_transmit<T>(
    work: anyhow::Result<T>,
    kick: io::Result<()>,
) -> anyhow::Result<T> {
    match (work, kick) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(error.into()),
        (Err(work), Err(kick)) => Err(work.context(kick).context("TX wakeup also failed")),
    }
}

pub(super) fn service_member_output(
    realm: &mut Realm,
    cx: &mut Context<'_>,
    endpoints: &PacketEndpoints,
    class: TxClass,
    edges: &mut TxEdges,
    mut submit: impl FnMut(
        &Realm,
        TxClass,
        ReturnPath,
        OutputLease,
        &mut TxEdges,
    ) -> io::Result<Option<OutputLease>>,
) -> anyhow::Result<(usize, bool)> {
    let index = usize::from(class == TxClass::Bulk);
    service_output_batches(|_| {
        let mut outputs = [None];
        let (selected, retained_path) = realm.poll_outputs(cx, class, 1, &mut outputs);
        match selected {
            Poll::Ready(Some(1)) => {}
            Poll::Ready(None) if !endpoints.is_closing() => {
                anyhow::bail!("XDP packet scope ended before endpoint close")
            }
            _ => return Ok(OutputBatch::Ready(0, false)),
        }
        let output = outputs[0].take().expect("one selected Endpoint output");
        if let Some(path) = edges.cpu_path(&output, retained_path)
            && let Some(output) = submit(realm, class, path, output, edges)?
        {
            realm.pending[index] = Some((output, path));
            return Ok(OutputBatch::Blocked(0));
        }
        Ok(OutputBatch::Ready(1, true))
    })
}

pub(super) fn submit_member_output(
    realm: &Realm,
    port: &mut Port<Retained>,
    ifindex: u32,
    class: TxClass,
    path: ReturnPath,
    output: OutputLease,
) -> io::Result<Option<OutputLease>> {
    let header = realm.validated_output_header(path, ifindex, output.packet()[0] >> 4 == 6)?;
    let tx = output.transmit();
    let frame = output_frame(header.len(), tx.len, tx.csum);
    if !port.tx_packet_credit(class, frame.len) {
        return Ok(Some(output));
    }
    port.transmit_with(class, frame, output.into_owner(), |owner, target| {
        fill_output(
            target,
            &header,
            owner
                .cpu_bytes(tx.len)
                .ok_or_else(|| io::Error::other("missing Endpoint CPU packet"))?,
        )
    })?;
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_stack_burst_does_not_probe_the_device_twice() {
        let now = Instant::now();
        let mut cfg = honk_netstack::Config::new([31; 32]);
        cfg.local_v4 = Some("192.0.2.1".parse().unwrap());
        let mut stack = honk_netstack::Stack::new(cfg, now);
        stack
            .tcp_connect(now, "192.0.2.2:80".parse().unwrap())
            .unwrap();
        let mut storage = [[0u8; 1500]; 4];
        let mut calls = 0;
        let (count, blocked) = service_output_batches(|remaining| {
            calls += 1;
            let mut frames = storage.each_mut().map(|p| &mut p[..]);
            let limit = frames.len().min(remaining);
            let (n, stop) = stack.poll_transmit_burst(
                now,
                honk_netstack::TxCaps::NONE,
                false,
                &mut frames[..limit],
                |_, _, _, _| true,
            );
            assert!(matches!(
                stop,
                honk_netstack::BurstStop::Idle | honk_netstack::BurstStop::Deferred
            ));
            Ok(OutputBatch::Ready(
                n,
                matches!(stop, honk_netstack::BurstStop::Limit),
            ))
        })
        .unwrap();
        assert_eq!((count, blocked), (1, false));
        assert_eq!(calls, 1, "partial burst probed the device again");
    }
}
