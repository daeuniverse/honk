//! Framing and bounded packet turns; device setup and capture authority remain with the owner.
pub(crate) use super::worker::*;
use crate::control::{netstack::PacketDriver, packet_endpoint::PacketEndpoints};
use honk_netstack::{Csum, GsoKind, GsoRx, RxMeta, Transmit, TxCsum, wire};
use std::{
    io,
    os::fd::{AsRawFd, RawFd},
    pin::Pin,
    task::{Context, Poll},
    time::Instant,
};
use tokio::io::unix::AsyncFd;
pub(super) const GSO_UDP_L4: u8 = 5;
pub(crate) const MAX_IP_BYTES: usize = 40 + u16::MAX as usize;
pub(crate) const TX_CAPS: honk_netstack::TxCaps = honk_netstack::TxCaps {
    tso4: true,
    tso6: true,
    ..honk_netstack::TxCaps::NONE
};
pub(crate) const RX_BYTES: usize = VNET_BYTES + MAX_IP_BYTES + 1;
pub(super) fn ready_again<T>(ready: Poll<io::Result<T>>) -> io::Result<bool> {
    match ready {
        Poll::Pending => Ok(false),
        Poll::Ready(result) => result.map(|_| true),
    }
}

pub(crate) fn admit_packet(
    endpoints: &PacketEndpoints,
    scope: honk_datapath::ScopeId,
    packet: &[u8],
    meta: RxMeta,
    ingress: Instant,
    on_source: impl FnMut(honk_netstack::ValidatedSource, bool) -> bool,
) -> anyhow::Result<()> {
    admit_result(
        endpoints.receive_with_meta_source(scope, packet, meta, ingress, false, on_source),
        endpoints,
    )
}

pub(super) fn finish_turn_drivers(
    drivers: &mut [PacketDriver],
    cx: &mut Context<'_>,
    now: Instant,
    result: anyhow::Result<bool>,
    outputs_deferred: bool,
) -> anyhow::Result<bool> {
    // No materialization after the output pass: overdue work retains its next-turn deadline.
    let mut rescan = false;
    for driver in drivers {
        if let Ok(more) = result {
            rescan |= driver.finish_tun_turn(cx, now, more || rescan, outputs_deferred);
        } else {
            driver.finish_turn(cx, Instant::now());
        }
    }
    result.map(|more| more || rescan)
}

#[cfg(test)]
pub(crate) fn service_turn(
    drivers: &mut [PacketDriver],
    cx: &mut Context<'_>,
    now: Instant,
    io: impl FnOnce(&mut [PacketDriver], &mut Context<'_>) -> anyhow::Result<bool>,
) -> anyhow::Result<bool> {
    drivers.iter_mut().for_each(|d| d.begin_turn(now));
    let result = io(drivers, cx);
    finish_turn_drivers(drivers, cx, now, result, false)
}

/// A ready None means another bounded turn. Pending already has a wake
/// source; at budget exhaustion Tokio registers the continuation itself.
pub(crate) fn poll_turns<T>(
    cx: &mut Context<'_>,
    mut turn: impl FnMut(&mut Context<'_>) -> Poll<Option<T>>,
) -> Poll<T> {
    loop {
        if let Some(done) = std::task::ready!(turn(cx)) {
            return Poll::Ready(done);
        }
        std::task::ready!(tokio::task::coop::poll_proceed(cx)).made_progress();
    }
}

pub(super) fn poll_outputs<T: AsRawFd>(
    io: &AsyncFd<T>,
    drivers: &mut [PacketDriver],
    first_group: &mut usize,
    pressure_retry: Option<(&mut Option<Instant>, &mut u8)>,
    cx: &mut Context<'_>,
    now: Instant,
    open: impl Fn() -> bool,
) -> io::Result<bool> {
    let mut ready = None;
    let result = write_output_turn::<true>(
        drivers,
        first_group,
        pressure_retry,
        now,
        &open,
        |header, parts, tx| {
            if ready.is_none() {
                // Probe writability only when the scope actually has output.
                ready = match io.poll_write_ready(cx) {
                    Poll::Ready(result) => Some(result?),
                    Poll::Pending => return Err(io::ErrorKind::WouldBlock.into()),
                };
            }
            ready
                .as_mut()
                .expect("polled TUN write readiness")
                .try_io(|inner| {
                    write_packet_iov::<true>(inner.get_ref().as_raw_fd(), header, parts, tx)
                })
                .unwrap_or_else(|_| Err(io::ErrorKind::WouldBlock.into()))
        },
    );
    match result {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            if !open() {
                return Ok(true);
            }
            if ready.is_none() {
                // The probe already registered this task with the reactor.
                return Ok(false);
            }
            // try_io cleared the stale edge on EAGAIN. Register and recheck before parking.
            ready_again(io.poll_write_ready(cx))
        }
        result => result,
    }
}

pub(crate) fn decode_record(record: &[u8]) -> Option<(&[u8], RxMeta)> {
    decode_record_with_uso(record, false)
}

pub(super) fn decode_record_with_uso(record: &[u8], uso: bool) -> Option<(&[u8], RxMeta)> {
    if record.len() >= RX_BYTES {
        return None;
    }
    let (header, packet) = record.split_at_checked(VNET_BYTES)?;
    if (!uso && header[1] == GSO_UDP_L4) || !exact_record(packet) {
        return None;
    }
    Some((packet, vnet_meta(header.try_into().ok()?, packet)?))
}

pub(super) fn vnet_meta(header: &[u8; VNET_BYTES], packet: &[u8]) -> Option<RxMeta> {
    let field = |offset| u16::from_le_bytes([header[offset], header[offset + 1]]);
    let hdr_len = usize::from(field(2));
    let size = field(4);
    let start = field(6);
    let offset = field(8);
    let csum = match header[0] {
        0 => Csum::Verify,
        1 => Csum::Partial { start, offset },
        2 => Csum::Valid,
        _ => return None,
    };
    if header[0] != 1 && (start != 0 || offset != 0) {
        return None;
    }
    let gso = match header[1] {
        0 if size == 0 && hdr_len == 0 => None,
        1 if packet.first()? >> 4 == 4 && size != 0 && size != u16::MAX => Some(GsoRx {
            kind: GsoKind::Tcp,
            size,
        }),
        4 if packet.first()? >> 4 == 6 && size != 0 && size != u16::MAX => Some(GsoRx {
            kind: GsoKind::Tcp,
            size,
        }),
        GSO_UDP_L4 if size != 0 && size != u16::MAX => Some(GsoRx {
            kind: GsoKind::UdpL4,
            size,
        }),
        _ => return None,
    };
    if header[0] == 1 || gso.is_some() {
        let ip = wire::parse_ip(packet).ok()?;
        let l4 = packet.get(ip.payload.clone())?;
        let (header_end, checksum_offset) = match ip.proto {
            wire::PROTO_TCP if header[1] != GSO_UDP_L4 => {
                (ip.payload.start + wire::tcp::parse(l4).ok()?.1, 16)
            }
            wire::PROTO_UDP if gso.is_none() || header[1] == GSO_UDP_L4 => {
                let (_, _, payload) = wire::udp::parse(l4).ok()?;
                if gso.is_some() && payload.end != l4.len() {
                    return None;
                }
                (ip.payload.start + 8, 6)
            }
            _ => return None,
        };
        if header[0] == 1
            && (usize::from(start) != ip.payload.start
                || offset != checksum_offset
                || usize::from(start) + usize::from(offset) + 2 > header_end)
        {
            return None;
        }
        // Linux reports skb_headlen, which can include linear payload after the headers.
        if gso.is_some() && (hdr_len < header_end || hdr_len > packet.len()) {
            return None;
        }
    }
    Some(RxMeta { csum, gso })
}

pub(super) fn vnet_header(packet: &[u8], transmit: Transmit) -> io::Result<[u8; VNET_BYTES]> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid TUN transmit metadata");
    if transmit.len != packet.len() {
        return Err(invalid());
    }
    if transmit.gso.is_some_and(|gso| gso.kind == GsoKind::UdpL4) {
        return vnet_header_iov(packet, packet.len(), transmit);
    }
    let mut header = [0; VNET_BYTES];
    if let TxCsum::Partial { start, offset } = transmit.csum {
        header[0] = 1;
        header[6..8].copy_from_slice(&start.to_le_bytes());
        header[8..10].copy_from_slice(&offset.to_le_bytes());
    }
    if let Some(gso) = transmit.gso {
        if gso.kind != GsoKind::Tcp || transmit.csum == TxCsum::Full {
            return Err(invalid());
        }
        header[1] = match packet.first().map(|byte| byte >> 4) {
            Some(4) => 1,
            Some(6) => 4,
            _ => return Err(invalid()),
        };
        header[2..4].copy_from_slice(&gso.hdr_len.to_le_bytes());
        header[4..6].copy_from_slice(&gso.size.to_le_bytes());
    }
    vnet_meta(&header, packet).ok_or_else(invalid)?;
    Ok(header)
}

pub(super) fn vnet_header_iov(
    hdr: &[u8],
    total_len: usize,
    transmit: Transmit,
) -> io::Result<[u8; VNET_BYTES]> {
    if transmit.len != total_len || hdr.len() > total_len || !exact_record_len(hdr, total_len) {
        return Err(invalid_transmit());
    }
    let mut header = [0; VNET_BYTES];
    let ipv6 = hdr[0] >> 4 == 6;
    let ip = if ipv6 {
        wire::ipv6::parse_prefix(hdr, total_len)
    } else {
        wire::ipv4::parse_prefix(hdr, total_len)
    };
    let ip = match ip {
        Ok(ip) => ip,
        Err(wire::ParseError::Fragment)
            if transmit.csum == TxCsum::Full
                && transmit.gso.is_none()
                && valid_fragment(hdr, total_len, ipv6) =>
        {
            return Ok(header);
        }
        Err(_) => return Err(invalid_transmit()),
    };
    let start = ip.payload.start;
    let l4 = hdr.get(start..).ok_or_else(invalid_transmit)?;
    let (l4_header_len, checksum_offset) = match ip.proto {
        wire::PROTO_TCP => {
            let len = usize::from(*l4.get(12).ok_or_else(invalid_transmit)? >> 4) * 4;
            if !(20..=l4.len()).contains(&len) {
                return Err(invalid_transmit());
            }
            (len, 16)
        }
        wire::PROTO_UDP => {
            let (_, _, payload) =
                wire::udp::parse_prefix(l4, ip.payload.len()).map_err(|_| invalid_transmit())?;
            if payload.end != ip.payload.len() {
                return Err(invalid_transmit());
            }
            (payload.start, 6)
        }
        wire::PROTO_ICMP | wire::PROTO_ICMPV6
            if (ip.proto == wire::PROTO_ICMPV6) == ipv6
                && l4.len() >= 8
                && transmit.csum == TxCsum::Full
                && transmit.gso.is_none() =>
        {
            return Ok(header);
        }
        _ => return Err(invalid_transmit()),
    };
    if let TxCsum::Partial {
        start: csum_start,
        offset,
    } = transmit.csum
    {
        if usize::from(csum_start) != start || offset != checksum_offset {
            return Err(invalid_transmit());
        }
        header[0] = 1;
        header[6..8].copy_from_slice(&csum_start.to_le_bytes());
        header[8..10].copy_from_slice(&offset.to_le_bytes());
    }
    if let Some(gso) = transmit.gso {
        let header_end = start + l4_header_len;
        if transmit.csum == TxCsum::Full
            || usize::from(gso.hdr_len) != header_end
            || gso.size == 0
            || usize::from(gso.size) >= total_len - header_end
        {
            return Err(invalid_transmit());
        }
        header[1] = match (ip.proto, gso.kind) {
            (wire::PROTO_TCP, GsoKind::Tcp) => {
                if ipv6 {
                    4
                } else {
                    1
                }
            }
            (wire::PROTO_UDP, GsoKind::UdpL4)
                if total_len <= usize::from(u16::MAX)
                    && (total_len - header_end).div_ceil(usize::from(gso.size))
                        <= honk_netstack::MAX_USO_TX =>
            {
                GSO_UDP_L4
            }
            _ => return Err(invalid_transmit()),
        };
        header[2..4].copy_from_slice(&gso.hdr_len.to_le_bytes());
        header[4..6].copy_from_slice(&gso.size.to_le_bytes());
    }
    Ok(header)
}

// The prefix parser verified the network/extension headers up to fragmentation.
fn valid_fragment(hdr: &[u8], total_len: usize, ipv6: bool) -> bool {
    let (head, offset, more, max_len) = if ipv6 {
        let mut next = hdr[6];
        let mut at = wire::ipv6::HEADER_LEN;
        while next != 44 {
            next = hdr[at];
            at += (usize::from(hdr[at + 1]) + 1) * 8;
        }
        let Some(fragment) = hdr.get(at..at + 8) else {
            return false;
        };
        let bits = u16::from_be_bytes([fragment[2], fragment[3]]);
        if fragment[1] != 0 || bits & 6 != 0 {
            return false;
        }
        (
            at + 8,
            usize::from(bits & 0xfff8),
            bits & 1 != 0,
            usize::from(u16::MAX) - (at - wire::ipv6::HEADER_LEN),
        )
    } else {
        let ihl = usize::from(hdr[0] & 0x0f) * 4;
        let bits = u16::from_be_bytes([hdr[6], hdr[7]]);
        if bits & 0xc000 != 0 {
            return false;
        }
        (
            ihl,
            usize::from(bits & 0x1fff) * 8,
            bits & 0x2000 != 0,
            usize::from(u16::MAX) - ihl,
        )
    };
    let data_len = total_len - head;
    data_len != 0 && (!more || data_len.is_multiple_of(8)) && offset + data_len <= max_len
}

pub(super) fn write_packet(
    fd: RawFd,
    header: &[u8; VNET_BYTES],
    packet: &[u8],
) -> io::Result<usize> {
    // SAFETY: both vectors borrow readable slices through this call.
    unsafe { write_vectors(fd, &[io_vector(header), io_vector(packet)]) }
}

#[cfg(test)]
thread_local! { static TCP_SCATTER_HEADERS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

pub(super) fn scatter_vnet_header(
    hdr: &[u8],
    len: usize,
    tx: Transmit,
) -> io::Result<[u8; VNET_BYTES]> {
    let reference = || vnet_header_iov(hdr, len, tx);
    // Queued records arrive whole; a TCP ring loan has a flow owner and separate payload.
    if tx.flow.is_none() || hdr.len() >= len {
        return reference();
    }
    let (start, tso_type) = match hdr.first().map(|b| b >> 4) {
        Some(4) if hdr.get(9) == Some(&wire::PROTO_TCP) && hdr[6] & !0x40 == 0 && hdr[7] == 0 => {
            let ihl = usize::from(hdr[0] & 15) * 4;
            if ihl < wire::ipv4::HEADER_LEN
                || hdr
                    .get(..ihl)
                    .is_none_or(|ip| wire::checksum::checksum(ip) != 0)
            {
                return Err(invalid_transmit());
            }
            (ihl, 1)
        }
        Some(6) if hdr.get(6) == Some(&wire::PROTO_TCP) => (wire::ipv6::HEADER_LEN, 4),
        _ => return reference(),
    };
    if len != tx.len || !exact_record_len(hdr, len) {
        return Err(invalid_transmit());
    }
    let tcp_len = usize::from(*hdr.get(start + 12).ok_or_else(invalid_transmit)? >> 4) * 4;
    if tcp_len < 20 || start + tcp_len > hdr.len() {
        return Err(invalid_transmit());
    }
    if start + tcp_len != hdr.len() {
        return reference();
    }

    let mut vnet = [0; VNET_BYTES];
    if let TxCsum::Partial { start: at, offset } = tx.csum {
        if usize::from(at) != start || offset != 16 {
            return Err(invalid_transmit());
        }
        vnet[0] = 1;
        vnet[6..8].copy_from_slice(&at.to_le_bytes());
        vnet[8..10].copy_from_slice(&offset.to_le_bytes());
    }
    if let Some(gso) = tx.gso {
        if gso.kind != GsoKind::Tcp
            || tx.csum == TxCsum::Full
            || usize::from(gso.hdr_len) != hdr.len()
            || gso.size == 0
            || usize::from(gso.size) >= len - hdr.len()
        {
            return Err(invalid_transmit());
        }
        vnet[1] = tso_type;
        vnet[2..4].copy_from_slice(&gso.hdr_len.to_le_bytes());
        vnet[4..6].copy_from_slice(&gso.size.to_le_bytes());
    }
    debug_assert_eq!(vnet, reference().expect("validated TCP scatter header"));
    #[cfg(test)]
    TCP_SCATTER_HEADERS.set(TCP_SCATTER_HEADERS.get() + 1);
    Ok(vnet)
}

#[cfg(test)]
thread_local! {
    static RESETS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) fn poll_deadline(
    mut timer: Pin<&mut Option<tokio::time::Sleep>>,
    deadline: Option<Instant>,
    now: Instant,
    cx: &mut Context<'_>,
) -> Poll<()> {
    let Some(deadline) = deadline else {
        timer.set(None);
        return Poll::Pending;
    };
    if deadline <= now {
        return Poll::Ready(());
    }
    let deadline = tokio::time::Instant::from_std(deadline);
    if let Some(mut sleep) = timer.as_mut().as_pin_mut() {
        // A superseded short timer must not wake the owner. Even when the
        // target is unchanged, poll below to register the current task.
        if sleep.deadline() != deadline {
            #[cfg(test)]
            RESETS.update(|n| n + 1);
            sleep.as_mut().reset(deadline);
        }
    } else {
        timer.set(Some(tokio::time::sleep_until(deadline)));
    }
    timer.as_pin_mut().unwrap().poll(cx)
}

#[cfg(test)]
mod tests;
