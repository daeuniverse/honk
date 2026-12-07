use super::*;
use crate::quic::{BbrVariant, parse_bbr_variant};

fn controller(rate_bps: u64) -> Box<dyn Controller> {
    Arc::new(BrutalConfig::from_bps(rate_bps)).build(Instant::now(), 1200)
}

#[test]
fn window_is_twice_rate_times_rtt() {
    assert_eq!(controller(100_000_000).window(), 8_325_000);
}

#[test]
fn bdp_divides_before_u64_clamp() {
    let mut brutal = Brutal::new(Instant::now(), 1200, Rate::Fixed(1_000_000_000_000_000));
    brutal.rtt = Duration::from_secs(1);
    assert_eq!(brutal.window(), 2_000_000_000_000_000);
}

#[test]
fn loss_never_shrinks_window() {
    let mut cc = controller(50_000_000);
    let before = cc.window();
    cc.on_congestion_event(Instant::now(), Instant::now(), true, 12000);
    cc.on_congestion_event(Instant::now(), Instant::now(), false, 0);
    assert_eq!(cc.window(), before);
}

#[test]
fn pacer_runs_at_configured_rate_in_bytes() {
    let metrics = controller(20_000_000).metrics();
    assert_eq!(metrics.pacer_rate, Some(2_500_000));
    assert_eq!(metrics.pacing_rate, Some(20_000_000));
}

#[test]
fn delivery_requires_fifty_samples_and_expires_them_after_five_seconds() {
    let now = Instant::now();
    let mut delivery = Delivery::new(now);
    for pn in 0..49 {
        delivery.sent(pn, Duration::from_millis(20));
        delivery.record(now, pn, pn < 45);
    }
    assert_eq!(delivery.pacing_rate(1000), 1000);
    delivery.sent(49, Duration::from_millis(20));
    delivery.record(now, 49, false);
    assert_eq!(delivery.pacing_rate(1000), 1111);
    delivery.advance(now + Duration::from_secs(5));
    assert_eq!(delivery.pacing_rate(1000), 1000);
}

#[test]
fn pacer_caps_loss_compensation_and_excludes_untracked_packets() {
    let now = Instant::now();
    let mut cc = Brutal::new(now, 1200, Rate::Fixed(1000));
    for pn in 0..50 {
        cc.on_packet_sent(now, 1200, pn, SpaceId::Data);
        cc.delivery.record(now, pn, true);
    }
    cc.on_packet_sent(now, 1252, 50, SpaceId::Data);
    cc.on_packet_sent(now, 1200, 51, SpaceId::Handshake);
    for pn in [0, 50, 51, 52] {
        cc.on_packet_lost(now, 1200, pn, SpaceId::Data);
    }
    cc.on_congestion_event(now, now, false, 0);
    cc.on_end_acks(now, 0, false, None);
    assert_eq!(cc.metrics().pacer_rate, Some(1000));

    for pn in 53..78 {
        cc.on_packet_sent(now, 1200, pn, SpaceId::Data);
        cc.on_packet_lost(now, 1200, pn, SpaceId::Data);
    }
    cc.on_congestion_event(now, now, false, 1200 * 25);
    assert_eq!(cc.metrics().pacer_rate, Some(1250));
    assert_eq!(cc.metrics().pacing_rate, Some(10_000));
}

#[test]
fn bounded_tracking_keeps_outstanding_feedback_across_a_ring_wrap() {
    let now = Instant::now();
    let rtt = Duration::from_millis(400);
    let mut delivery = Delivery::new(now);
    let capacity = PACKET_WORDS as u64 * u64::BITS as u64;
    for pn in 0..capacity + 50 {
        delivery.sent(pn, rtt);
    }
    for pn in 0..50 {
        delivery.record(now + rtt, pn, pn < 40);
    }
    assert_eq!(delivery.pacing_rate(1000), 1250);
}

#[test]
fn bbr_variant_accepts_only_v1_and_v3() {
    for (value, expected) in [
        ("v1", Some(BbrVariant::V1)),
        ("V3", Some(BbrVariant::V3)),
        (" v3 ", Some(BbrVariant::V3)),
        ("v2", None),
        ("bbr3", None),
        ("", None),
    ] {
        assert_eq!(parse_bbr_variant(value), expected, "{value:?}");
    }
}
