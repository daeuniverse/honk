use super::*;

mod driven_kernel;
mod retention;

pub(super) const RX_LEDGER_DIAGNOSTIC: &str = "WrongState op=rx_ready addr=0x121 phase=Free rx_c=1 fill_p=2 fill_c=2 tx_p=0 cq_c=0 submitted=0 completed=0 batch_start=0 batch_pos=1 seg_pos=0 rx_c_shared=0 rx_p_live=2 omitted=0 descs=[(0,0x120,60,0),(1,0x121,61,0)]";

#[test]
fn primary_queue_fault_preserves_rx_prefix_and_concurrent_packet_failure() {
    for also_failed in [false, true] {
        let error = queue_error(
            "RX",
            0,
            "member-a",
            17,
            6,
            io::Error::new(io::ErrorKind::InvalidData, RX_LEDGER_DIAGNOSTIC),
            also_failed.then(|| anyhow::anyhow!("packet delivery failed")),
        );
        let error = finish_transmit::<usize>(Err(error), Ok(())).unwrap_err();
        let mut terminal = None;
        fold_capture_result(&mut terminal, Err(error));
        let error = terminal.unwrap();
        let identity = "XDP RX worker=0 dev=member-a ifindex=17 qid=6";
        let expected = if also_failed {
            format!("{identity}: RX also failed: {RX_LEDGER_DIAGNOSTIC}: packet delivery failed")
        } else {
            format!("{identity}: {RX_LEDGER_DIAGNOSTIC}")
        };
        assert_eq!(format!("{error:#}"), expected);
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
    }
    let cq = queue_error(
        "CQ",
        0,
        "member-a",
        17,
        6,
        io::Error::from_raw_os_error(libc::EIO),
        None,
    );
    assert_eq!(
        cq.to_string(),
        "XDP CQ worker=0 dev=member-a ifindex=17 qid=6"
    );
    assert_eq!(
        cq.downcast_ref::<io::Error>().unwrap().raw_os_error(),
        Some(libc::EIO)
    );
}

#[tokio::test(start_paused = true)]
async fn closing_cq_fault_identifies_its_queue_without_kicking_or_acknowledging() {
    let cq_fault = |worker, dev, ifindex, qid| {
        drain_queue_tx(
            worker,
            dev,
            ifindex,
            qid,
            Err(io::Error::from_raw_os_error(libc::EIO)),
            (5, 2),
            || panic!("kick after invalid CQ"),
        )
        .map(|(_, pending)| pending)
    };
    let start = tokio::time::Instant::now().into_std();
    let deadline = start + DETACH_BUDGET;
    let primary = || cq_fault(0, "lan-a", 19, 6);
    for error in [
        drain_before_detach(deadline, primary, std::future::ready(Ok(())))
            .await
            .unwrap()
            .unwrap_err(),
        cq_fault(0, "lan-a", 19, 6).unwrap_err(),
    ] {
        assert_eq!(
            error.to_string(),
            "XDP CQ worker=0 dev=lan-a ifindex=19 qid=6"
        );
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
            Some(libc::EIO)
        );
    }
    let (workers, _inboxes) = worker::Shared::new(
        2,
        128,
        2,
        &MemoryBudget::new(32 << 20),
        Arc::new(true.into()),
    )
    .unwrap();
    workers.quiesce(0..2, deadline);
    workers.failed(1, cq_fault(1, "wan-b", 23, 7).unwrap_err());
    let error = drain_before_detach(
        deadline,
        || Ok(false),
        poll_fn(|cx| workers.poll_quiesced(cx, 0..2)),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "XDP CQ worker=1 dev=wan-b ifindex=23 qid=7: {}",
            io::Error::from_raw_os_error(libc::EIO)
        )
    );
    assert_eq!(workers.unquiesced_workers(0..2), [0, 1]);
}

#[test]
fn closing_tx_kick_fault_identifies_its_queue() {
    let error = drain_queue_tx(1, "wan-b", 23, 7, Ok(1), (5, 2), || {
        Err(io::Error::from_raw_os_error(libc::ENETDOWN))
    })
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        "XDP TX-kick worker=1 dev=wan-b ifindex=23 qid=7"
    );
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
        Some(libc::ENETDOWN)
    );
}

#[test]
fn bond_realm_workers_fit_every_member() {
    assert_eq!(realm_worker_count(2, [1, 2].into_iter()), 1);
    assert_eq!(realm_worker_count(4, [4, 1].into_iter()), 1);
    assert_eq!(realm_worker_count(4, [4, 3].into_iter()), 3);
}

#[test]
fn direct_relay_requires_matching_physical_owners_and_one_endpoint_member() {
    for workers in 1..=4 {
        assert!(direct_relay_eligible(
            workers,
            usize::from(workers),
            1,
            true
        ));
    }
    for (workers, owners, members, physical) in [
        (1, 1, 1, false),
        (2, 2, 1, false),
        (2, 1, 1, true),
        (1, 2, 1, true),
        (2, 3, 1, true),
        (4, 3, 1, true),
        (5, 5, 1, true),
        (8, 8, 1, true),
        (0, 0, 1, true),
        (2, 2, 2, true),
        (1, 1, 0, true),
    ] {
        assert!(!direct_relay_eligible(workers, owners, members, physical));
    }
}

#[test]
fn scope_bulk_ladder_requires_one_fast_single_frame_member() {
    let mut info = member(4074, vec![0]);
    for (speed, expected) in [
        (None, 256),
        (Some(2499), 256),
        (Some(2500), 448),
        (Some(10000), 448),
    ] {
        info.speed_mbps = speed;
        assert_eq!(config::scope_bulk_target(&info, 1, 1), expected);
        assert_eq!(config::scope_bulk_target(&info, 2, 1), 256);
        assert_eq!(config::scope_bulk_target(&info, 1, 2), 256);
    }
    // A 10 Gbps veth uses shared custody, not the local relay profile.
    info.physical_member = false;
    assert_eq!(config::scope_bulk_target(&info, 1, 1), 448);
    for mtu in [4075, 9000, u32::MAX] {
        info.mtu = mtu;
        assert_eq!(config::scope_bulk_target(&info, 1, 1), 128);
    }
}

#[test]
fn rx_capacity_preserves_small_budget_and_many_queue_admission() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let sizing =
        |mtu, queues| queue_sizing(mtu, queues, budget.limit(), budget.limit() - budget.used());
    let umem = |mtu, queues| sizing(mtu, queues).0.umem_bytes().unwrap();
    let base = 3 * 1024 * 1024;
    let (wide, scope_bulk) = sizing(1500, 8);
    wide.validate().unwrap();
    assert_eq!(
        (wide.control_frames, wide.bulk_frames, scope_bulk),
        (32, 480, 256)
    );
    assert_eq!(wide.ring_size, 1024);
    assert!(wide.rx_frames > 256 && wide.umem_bytes().unwrap() > base);
    assert_eq!(umem(9000, 1), 2 * 1024 * 1024);
    assert_eq!(umem(1500, 0), base);
    assert_eq!(umem(1500, 9), base);
    for queues in [1, 8] {
        let cutoff = CAPTURE_MEMORY / 2 + queues * 2 * wide.umem_bytes().unwrap();
        assert_eq!(
            queue_sizing(4074, queues, CAPTURE_MEMORY, cutoff - 1)
                .0
                .rx_frames,
            256
        );
        assert_eq!(
            queue_sizing(4074, queues, CAPTURE_MEMORY, cutoff)
                .0
                .rx_frames,
            wide.rx_frames
        );
        assert_eq!(
            queue_sizing(4074, queues, CAPTURE_MEMORY, cutoff + 1)
                .0
                .rx_frames,
            wide.rx_frames
        );
        assert_eq!(
            queue_sizing(4075, queues, CAPTURE_MEMORY, cutoff + 1)
                .0
                .ring_size,
            256
        );
    }
    let _other_owners = budget.reserve(CAPTURE_MEMORY - base).unwrap();
    let constrained = sizing(1500, 1).0;
    assert_eq!((constrained.rx_frames, constrained.ring_size), (256, 512));
    assert!(budget.reserve(wide.umem_bytes().unwrap()).is_none());
    let _port = budget.reserve(constrained.umem_bytes().unwrap()).unwrap();
    assert_eq!(budget.used(), budget.limit());
}

#[test]
fn eight_queue_single_gateway_keeps_wide_rx_with_all_auxiliary_fifos() -> anyhow::Result<()> {
    use crate::control::netstack::auxiliary_scope;

    for limit in [
        Some(CAPTURE_MEMORY),
        usize::try_from(2u64 << 30).ok(),
        usize::try_from(4u64 << 30).ok(),
    ]
    .into_iter()
    .flatten()
    {
        let budget = MemoryBudget::new(limit);
        let scopes = (0..12)
            .map(|_| auxiliary_scope(1500, honk_netstack::CongestionControl::Cubic, &budget))
            .collect::<anyhow::Result<Vec<_>>>()?;
        assert_eq!(budget.used(), 12 * (limit / 96).clamp(4 << 20, 32 << 20));
        let fifos = ["up0", "up1", "up2", "up3"]
            .into_iter()
            .map(|name| tcx_aux::reserve_host_fifo_budget(&budget, 4, name))
            .collect::<anyhow::Result<Vec<_>>>()?;
        // Representative resident GatewayMaps, HostIdentity and startup metadata, not a kernel measurement.
        let fixed = budget.reserve(40 << 20).unwrap();
        let info = member(1500, (0..8).collect());
        let (realm, owners) = capture_realm_for_workers(
            1500,
            1,
            256,
            4,
            1,
            false,
            InterfaceRole::Lan,
            honk_netstack::TxCaps::NONE,
            honk_netstack::CongestionControl::Cubic,
            &budget,
        )?;
        let plan = config::fleet_ports(
            std::iter::once(&info),
            4,
            None,
            true,
            budget.limit(),
            budget.limit() - budget.used(),
            &port_geometry(),
        )?;
        let port = plan[0].queue(0);
        assert_eq!(
            (port.rx_frames, port.ring_size),
            (512, 1024),
            "four Host FIFOs, twelve auxiliary scopes and 40 MiB fixed overhead: {} bytes charged",
            budget.used()
        );
        assert!(budget.limit() - budget.used() >= limit / 2 + (64 << 20));
        drop((owners, realm, fixed, fifos, scopes));
        assert_eq!(budget.used(), 0);
    }
    Ok(())
}

pub(super) fn port_geometry() -> honk_xsk::PortBudget {
    let offset = || libc::xdp_ring_offset {
        producer: 0,
        consumer: 4,
        flags: 8,
        desc: 128,
    };
    honk_xsk::PortBudget::from_offsets(libc::xdp_mmap_offsets {
        rx: offset(),
        tx: offset(),
        fr: offset(),
        cr: offset(),
    })
    .unwrap()
}

pub(super) fn member(mtu: u32, queues: Vec<u32>) -> DeviceInfo {
    DeviceInfo {
        name: "member".into(),
        ifindex: 2,
        upper_ifindices: vec![],
        queues,
        mtu,
        mac: [2; 6],
        xdp_features: 3 | 8 | 32,
        zerocopy_max_segments: 18,
        vlan_metadata: true,
        tx_checksum: true,
        physical_member: true,
        speed_mbps: None,
        direct_relay_physical: false,
    }
}

#[test]
fn fleet_jumbo_tier_and_tx_ids_match_worker_split() {
    let geometry = port_geometry();
    let select = |infos: &[DeviceInfo], limit, available| {
        config::fleet_ports(
            infos.iter(),
            4,
            None,
            infos.len() == 1,
            limit,
            available,
            &geometry,
        )
    };
    let cutoff = |n| {
        let tx = PortConfig {
            rx_frames: n,
            control_frames: 32,
            bulk_frames: 224,
            ring_size: n as u32,
        };
        let configs = || {
            std::iter::repeat_n(tx, 8)
                .chain(std::iter::repeat_n(PortConfig::rx_only(n, n as u32), 24))
        };
        let (mut lo, mut hi) = (0, CAPTURE_MEMORY / 2);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if geometry.fits::<Retained>(configs(), mid).unwrap() {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        lo
    };
    let (wide, narrow) = (cutoff(512), cutoff(256));
    assert!(wide > 88 << 20 && narrow > 48 << 20);
    let fleet = [
        member(9000, (0..16).collect()),
        member(9000, (0..16).collect()),
    ];
    for mib in [256u64, 384, 2048, 4096] {
        let Ok(limit) = usize::try_from(mib << 20) else {
            continue;
        };
        let half = limit / 2;
        let cutoff = half + (64 << 20);
        assert_eq!(queue_sizing(1500, 8, limit, cutoff - 1).0.rx_frames, 256);
        assert_eq!(queue_sizing(1500, 8, limit, cutoff).0.rx_frames, 512);
        for (available, tier) in [
            (limit, 512),
            (half + wide, 512),
            (half + wide - 1, 256),
            (half + narrow, 256),
        ] {
            let plans = select(&fleet, limit, available).unwrap();
            for (info, plan) in fleet.iter().zip(plans) {
                for &id in &info.queues {
                    let c = plan.queue(id);
                    assert_eq!((c.rx_frames, c.ring_size as usize), (tier, tier));
                    assert_eq!(
                        (c.control_frames, c.bulk_frames),
                        if id < 4 { (32, 224) } else { (0, 0) }
                    );
                }
            }
        }
        assert_eq!(
            select(&fleet, limit, half + narrow - 1)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::OutOfMemory
        );
    }
    for short in [1, 2, 4] {
        let fleet = [
            member(1500, (0..4).collect()),
            member(9000, (0..short).collect()),
        ];
        let plans = select(&fleet, CAPTURE_MEMORY, CAPTURE_MEMORY).unwrap();
        for (info, plan) in fleet.iter().zip(&plans) {
            for &id in &info.queues {
                assert!(
                    plan.queue(id).tx_enabled(),
                    "omitted TX for {id} of {short}"
                );
            }
        }
        assert_eq!(
            (plans[0].queue(0).rx_frames, plans[0].queue(0).ring_size),
            (256, 512)
        );
        assert_eq!(plans[1].queue(0).ring_size, 512);
    }
    for ids in [(0..8).collect(), vec![5, 1, 7, 0, 3, 6, 2, 4]] {
        let fleet = [member(1500, ids)];
        let plans = select(&fleet, CAPTURE_MEMORY, CAPTURE_MEMORY).unwrap();
        for worker in 0..4 {
            let mut group = fleet[0]
                .queues
                .iter()
                .copied()
                .filter(|&id| worker::queue_owner(id, 4) == worker);
            let first = plans[0].queue(group.next().unwrap());
            assert_eq!(
                (
                    first.rx_frames,
                    first.control_frames,
                    first.bulk_frames,
                    first.ring_size
                ),
                (512, 32, 480, 1024)
            );
            assert!(group.all(|id| !plans[0].queue(id).tx_enabled()));
        }
    }
}

#[test]
fn diagnostics_and_context_describe_each_queue_in_order() {
    let base = device_sizing(1500).0;
    let authority = CaptureAuthority {
        namespace_cookie: 17,
        attachment_generation: 3,
        scope: 5,
        config_generation: 1,
        ifindex: 7,
        reserved: 0,
    };
    let configs = [base, PortConfig::rx_only(512, 1024)];
    let diag = diagnostics(
        configs.len(),
        1,
        &MemoryBudget::new(1 << 20),
        configs
            .into_iter()
            .enumerate()
            .map(|(id, c)| (&authority, id as u32, true, c)),
    )
    .unwrap();
    let wire = serde_json::json!(crate::stats::read::XdpWire(diag, true));
    let mut observed = ContextDigest::default();
    let mut expected = ContextDigest::default();
    for (id, (c, values)) in configs
        .into_iter()
        .zip([[256u64, 32, 480, 512], [512, 0, 0, 1024]])
        .enumerate()
    {
        let row = &wire["queues"][id];
        assert_eq!(row["queue_id"], id);
        assert_eq!(
            row["frames"],
            serde_json::json!({"rx":values[0], "control":values[1], "bulk":values[2]})
        );
        assert_eq!(row["ring_capacity"], values[3]);
        observed.queue(id as u32, true, c);
        for field in [id as u64, 1].into_iter().chain(values) {
            expected.number(field);
        }
    }
    assert_eq!(observed.finish(), expected.finish());
}

#[tokio::test]
async fn stacked_host_auxiliary_and_bond_owners_leave_room_for_live_udp() -> anyhow::Result<()> {
    use crate::control::netstack::{PacketRealmPlan, auxiliary_scope};
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (_shared, _inboxes) = worker::Shared::new(4, 1554, 8, &budget, Arc::new(false.into()))?;
    let (realm, owners) = capture_realm_for_workers(
        1500,
        1,
        256,
        4,
        2,
        false,
        InterfaceRole::Lan,
        honk_netstack::TxCaps::NONE,
        honk_netstack::CongestionControl::Cubic,
        &budget,
    )?;
    assert!(realm.tracks_tcp() && !realm.local_eligible());
    let mut scopes = vec![PacketRealmPlan::from((realm, owners))];
    for _ in 0..12 {
        scopes
            .push(auxiliary_scope(1500, honk_netstack::CongestionControl::Cubic, &budget)?.into());
    }
    let _fifos = ["up0", "up1", "up2", "up3"]
        .map(|name| tcx_aux::reserve_host_fifo_budget(&budget, 4, name).unwrap());
    let plane = crate::control::tests::support::control_plane(Config::default());
    assert_eq!(
        plane.packet_udp_capacity(CAPTURE_MEMORY, CAPTURE_MEMORY - budget.used()),
        1024
    );
    let (endpoints, mut supervisor, mut drivers) =
        PacketEndpoints::start_driven(plane, scopes, 1024, None, ScopeId::HOST).await?;
    poll_fn(|cx| {
        for d in &mut drivers {
            d.service(cx, Instant::now());
        }
        supervisor.poll_ready(cx)
    })
    .await?;
    let used = budget.used();
    println!("PACKET_STACKED_STATIC_BYTES={used}");
    assert!(used <= 175 << 20);
    assert!(CAPTURE_MEMORY - used > 96 << 20);
    endpoints.close();
    let (_, joined) = poll_fn(|cx| {
        for d in &mut drivers {
            d.service(cx, Instant::now());
        }
        supervisor.poll_join_plane(cx)
    })
    .await?;
    joined
}

#[test]
fn readonly_admission_reports_nonzero_gateway_time_offset() {
    assert!(gateway_time_namespace_issue(Ok(None)).is_none());
    assert!(gateway_time_namespace_issue(Ok(Some(0))).is_none());
    for offset in [-1_000_000_000, 1_000_000_000] {
        let (reason, details) = gateway_time_namespace_issue(Ok(Some(offset))).unwrap();
        let summary = admission_failure(&[(reason, "namespace".into(), details)], 0);
        assert!(summary.contains("reason=time_namespace_offset device=namespace"));
        assert!(summary.contains(&format!("{offset} ns")));
    }
}

#[test]
fn readonly_admission_reports_foreign_xdp_and_mode_failure_together() {
    let info = DeviceInfo {
        name: "eth-test".into(),
        ifindex: 1,
        upper_ifindices: Vec::new(),
        queues: vec![0],
        mtu: 9000,
        mac: [2; 6],
        xdp_features: 3,
        zerocopy_max_segments: 0,
        vlan_metadata: false,
        tx_checksum: false,
        physical_member: true,
        speed_mbps: None,
        direct_relay_physical: true,
    };
    let issues: Vec<_> = member_admission_issues(
        &info,
        device_sizing(info.mtu).0,
        false,
        Some(BindMode::ZeroCopy),
        METADATA_LEN,
        Ok(false),
    )
    .into_iter()
    .flatten()
    .map(|(reason, details)| (reason, info.name.clone(), details))
    .collect();
    let summary = admission_failure(&issues, 0);
    assert_eq!(issues.len(), 2);
    assert!(summary.contains("reason=xsk_mode device=eth-test"));
    assert!(summary.contains("reason=foreign_xdp device=eth-test"));
}

#[test]
fn readonly_layout_failure_marks_dependent_checks_not_checked() {
    let issues: Vec<_> = layout_admission_issues(&io::Error::other("injected layout failure"))
        .into_iter()
        .map(|(reason, details)| (reason, "capture".into(), details))
        .collect();
    let summary = admission_failure(&issues, 0);
    assert!(summary.contains("reason=capture_layout device=capture: injected layout failure"));
    assert!(summary.contains("reason=NOT_CHECKED device=capture"));
    assert!(summary.contains("depend on capture_layout"));
    assert!(!summary.contains("reason=xsk_mode"));
    assert!(!summary.contains("reason=foreign_xdp"));
}

#[tokio::test(start_paused = true)]
async fn xsk_withdrawal_leaves_a_full_worker_and_cq_drain_window() {
    use tokio::time::{Instant as Clock, advance, sleep};

    let start = Clock::now();
    let window = physical_drain_window(async |unregister_deadline| {
        assert_eq!(unregister_deadline, (start + DETACH_BUDGET).into_std());
        advance(Duration::from_millis(24)).await;
        for _ in 0..32 {
            advance(Duration::from_millis(3)).await;
        }
        Ok(())
    })
    .await
    .unwrap();
    let deadline = window.deadline();
    let withdrawn = Clock::now();
    assert_eq!(withdrawn - start, DETACH_BUDGET + Duration::from_millis(20));
    drain_before_detach(
        deadline,
        || Ok(withdrawn.elapsed() < Duration::from_millis(95)),
        async {
            sleep(Duration::from_millis(97)).await;
            Ok(())
        },
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(deadline, (withdrawn + DETACH_BUDGET).into_std());
}

#[tokio::test(start_paused = true)]
async fn failed_withdrawal_does_not_issue_a_drain_window() {
    let failure =
        physical_drain_window(async |_| Err(io::Error::from_raw_os_error(libc::EBUSY).into()))
            .await
            .unwrap_err();
    assert_eq!(
        failure.downcast_ref::<io::Error>().unwrap().raw_os_error(),
        Some(libc::EBUSY)
    );
}

#[tokio::test(start_paused = true)]
async fn stalled_worker_cannot_extend_the_physical_detach_budget() {
    let window = physical_drain_window(async |_| {
        tokio::time::advance(Duration::from_millis(17)).await;
        Ok(())
    })
    .await
    .unwrap();
    let (workers, _inboxes) = worker::Shared::new(
        2,
        128,
        2,
        &MemoryBudget::new(CAPTURE_MEMORY),
        Arc::new(false.into()),
    )
    .unwrap();
    let deadline = window.deadline();
    workers.quiesce(0..2, deadline);
    let mut waiting = std::pin::pin!(drain_before_detach(
        deadline,
        || Ok(false),
        poll_fn(|cx| workers.poll_quiesced(cx, 0..2))
    ));
    assert!(futures::poll!(&mut waiting).is_pending());
    tokio::time::advance(DETACH_BUDGET + Duration::from_millis(9)).await;
    let error = window.timeout(
        waiting.await.unwrap_err(),
        &workers,
        0..2,
        [("lan", 0, (7, 7)), ("wan", 2, (0, 0))],
    );
    assert!(
        error
            .downcast_ref::<tokio::time::error::Elapsed>()
            .is_some()
    );
    assert_eq!(
        error.to_string(),
        format!(
            "physical XDP transmit/worker quiescence timed out before detach: withdraw_ms=17 drain_ms={} unquiesced_workers=[0, 1] rollback_queues=[lan/q0(submitted=7,completed=7,debt=0), wan/q2(submitted=0,completed=0,debt=0)]",
            DETACH_BUDGET.as_millis() + 9
        )
    );
}

#[tokio::test(start_paused = true)]
async fn pending_tx_cannot_extend_the_worker_deadline() {
    let window = physical_drain_window(async |_| Ok(())).await.unwrap();
    let (workers, _inboxes) = worker::Shared::new(
        1,
        128,
        1,
        &MemoryBudget::new(CAPTURE_MEMORY),
        Arc::new(false.into()),
    )
    .unwrap();
    let elapsed = drain_before_detach(window.deadline(), || Ok(true), std::future::ready(Ok(())))
        .await
        .unwrap_err();
    let error = window.timeout(elapsed, &workers, 0..0, [("lan", 3, (9, 6))]);
    assert!(
        error
            .downcast_ref::<tokio::time::error::Elapsed>()
            .is_some()
    );
    assert!(error.to_string().ends_with(
        "unquiesced_workers=[] rollback_queues=[lan/q3(submitted=9,completed=6,debt=3)]"
    ));
}

#[test]
fn capture_close_folds_later_errors_without_losing_original_cause() {
    let mut failure = None;
    fold_capture_result(
        &mut failure,
        Err(io::Error::from_raw_os_error(libc::EPERM).into()),
    );
    fold_capture_result(&mut failure, Ok(()));
    for stage in ["XSK withdrawal", "private seal", "post-guard grace"] {
        fold_capture_result(&mut failure, Err(anyhow::anyhow!(stage)));
    }
    let error = failure.unwrap();
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
        Some(libc::EPERM)
    );
    let message = format!("{error:#}");
    for stage in ["XSK withdrawal", "private seal", "post-guard grace"] {
        assert!(message.contains(stage));
    }
}

#[test]
fn pressure_deadline_ends_after_the_recovery_sample() {
    let start = Instant::now();
    let mut pressure = Pressure::new(start);
    assert_eq!(pressure.next_deadline(), None);
    pressure.counters.capture_rejected = 1;
    assert_eq!(
        pressure.next_deadline(),
        None,
        "diagnostics do not drive polling"
    );
    pressure.counters.refused = true;
    assert_eq!(
        pressure.next_deadline(),
        Some(start + Duration::from_secs(1))
    );
    assert!(!pressure.sample(
        start + Duration::from_secs(1) - Duration::from_nanos(1),
        0,
        || 0
    ));
    assert_eq!(pressure.checked, start);
    assert!(pressure.counters.refused);
    assert!(pressure.sample(start + Duration::from_secs(1), 0, || 0));
    assert!(!pressure.sample(start + Duration::from_secs(1), 0, || 0));
    assert!(pressure.active);
    assert_eq!(
        pressure.next_deadline(),
        Some(start + Duration::from_secs(2))
    );
    assert!(pressure.sample(start + Duration::from_secs(2), 0, || 0));
    assert!(!pressure.active);
    assert_eq!(pressure.next_deadline(), None);
}

#[test]
fn qinq_realms_share_capacity_and_release_their_complete_budget() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let scopes: Vec<_> = (0..6)
        .map(|_| capture_scope(1500, 6, 256, &budget).unwrap())
        .collect();
    drop(scopes);
    assert_eq!(budget.used(), 0);
}

#[test]
fn sg_l3_and_vlan_output_keep_exact_bytes() {
    let path = ReturnPath {
        realm: 1,
        device: 0,
        mac: [2; 6],
        vlan_tci: [0xa00c, 34],
        vlan_proto: [0x88a8, 0x8100],
        vlan_count: 2,
    };
    let header = return_header(path, [4; 6], 2, true).unwrap();
    let length = header.len();
    assert_eq!(length, 22);
    assert_eq!(
        &header[12..],
        &[0x88, 0xa8, 0xa0, 12, 0x81, 0, 0, 34, 0x86, 0xdd]
    );
    let payload = [7u8; 9000];
    let mut a = [0; 4096];
    let mut b = [0; 4096];
    let mut c = [0; 830];
    fill_output(&mut [&mut a, &mut b, &mut c], &header, &payload).unwrap();
    let packet = DecodedPacket {
        frame_len: length + payload.len(),
        l3_offset: length,
        l3_len: payload.len(),
        source_mac: [4; 6],
        destination_mac: [2; 6],
        ether_type: 0x86dd,
        vlan_tci: path.vlan_tci,
        vlan_proto: path.vlan_proto,
        vlan_count: 2,
        inline_vlan_count: 2,
    };
    let mut slices = [&[][..]; 18];
    let segments = [&a[..], &b[..], &c[..]];
    let count = l3_segments(&segments, packet, &mut slices).unwrap();
    let view = PacketView::new(&slices[..count]).unwrap();
    assert_eq!(view.len(), payload.len());
    view.visit(0..view.len(), |bytes| {
        assert!(bytes.iter().all(|byte| *byte == 7))
    })
    .unwrap();
    assert!(fill_output(&mut [&mut a[..8]], &header, &payload).is_err());
}

#[tokio::test]
async fn cleared_stale_readiness_arms_the_next_wake() {
    let (reader, writer) = std::os::unix::net::UnixDatagram::pair().unwrap();
    reader.set_nonblocking(true).unwrap();
    writer.set_nonblocking(true).unwrap();
    let watch = crate::control::direct_io::epoll::register_readable(
        reader.as_fd().try_clone_to_owned().unwrap(),
    )
    .unwrap();
    writer.send(b"drained").unwrap();
    watch.readable().await.unwrap().clear_ready();
    assert_eq!(reader.recv(&mut [0; 16]).unwrap(), 7);
    assert_eq!(
        reader.recv(&mut [0; 16]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let (armed, waiting) = tokio::sync::oneshot::channel();
    let worker = tokio::spawn(async move {
        let mut next = std::pin::pin!(watch.readable());
        assert!(futures::poll!(&mut next).is_pending());
        armed.send(()).unwrap();
        next.await.unwrap().clear_ready();
        let mut bytes = [0; 4];
        assert_eq!(reader.recv(&mut bytes).unwrap(), 4);
        assert_eq!(&bytes, b"next");
    });
    waiting.await.unwrap();
    writer.send(b"next").unwrap();
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .expect("the next packet must wake the owner parked after an empty pass")
        .unwrap();
}

#[tokio::test]
async fn closing_fences_while_maintenance_is_inflight() {
    let root = MemoryBudget::new(CAPTURE_MEMORY);
    let gate = Arc::new(AtomicBool::new(true));
    let (workers, _) = worker::Shared::new(1, 128, 0, &root, gate.clone()).unwrap();
    let shutdown = Arc::new(crate::control::ShutdownIntent::default());
    assert!(
        workers
            .auxiliary
            .set(aux_tasks::AuxTasks::reserve(1, &root, shutdown.clone()).unwrap())
            .is_ok()
    );
    let (release, held) = std::sync::mpsc::channel();
    let (entered, started) = tokio::sync::oneshot::channel();
    let mut job = tokio::task::spawn_blocking(move || {
        entered.send(()).unwrap();
        held.recv().unwrap();
    });
    started.await.unwrap();
    let dns = AtomicBool::new(true);
    let mut close = std::pin::pin!(coordinator::fence_and_reclaim(
        &workers,
        || dns.store(false, Ordering::SeqCst),
        Some(&mut job)
    ));
    assert!(futures::poll!(&mut close).is_pending());
    let sealed = shutdown.requested()
        && workers.is_closing()
        && !gate.load(Ordering::SeqCst)
        && !dns.load(Ordering::SeqCst);
    release.send(()).unwrap();
    close.await.unwrap().unwrap();
    assert!(sealed, "close must fence before waiting for maintenance");
}

#[test]
fn standby_failure_preserves_link_evidence() {
    let mut lost = false;
    let mut abandon = false;
    let error = coordinator::standby_identity(Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "revoked link identity",
    )))
    .expect_err("standby check must fail")
    .apply(&mut lost, || abandon = true);
    assert!(lost && abandon, "link loss must abandon restoration");
    assert_eq!(
        error.downcast_ref::<&str>().copied(),
        Some(STANDBY_LINK_CHECK)
    );
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn gateway_zone_revalidation_failure_preserves_context_and_notrack() {
    let budget = MemoryBudget::new(8 << 20);
    let diagnostics = Diagnostics::new(&budget, 1, 0, std::iter::empty()).unwrap();
    coordinator::gateway_zone_revalidation(Ok(()), false, &diagnostics).unwrap();
    assert!(!diagnostics.notrack_observed());
    let message = "nonzero or unproven nft CT zone";
    let failure = io::Error::new(io::ErrorKind::InvalidData, message);
    let error = coordinator::gateway_zone_revalidation(Err(failure), true, &diagnostics)
        .expect_err("zone failure must propagate");
    let mut lost = false;
    let mut abandon = false;
    let error = MaintenanceError::from(error).apply(&mut lost, || abandon = true);
    assert!(
        !lost && !abandon,
        "zone failure must remain Fatal rather than TopologyLost"
    );
    assert_eq!(
        error.downcast_ref::<&str>().copied(),
        Some(coordinator::GATEWAY_ZONE_REVALIDATION)
    );
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().to_string(),
        message
    );
    let status = serde_json::json!(crate::stats::read::XdpWire(diagnostics, false));
    assert_eq!(status["notrack_observed"], true);
}

#[test]
fn host_only_has_no_packet_owners_and_preserves_wire() {
    let make = |budget: &Arc<MemoryBudget>| {
        config::physical_owners(&[], 1, METADATA_LEN, budget, Arc::new(false.into()))
    };
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (workers, inboxes) = make(&budget).unwrap();
    assert!(
        workers.workers == 0 && inboxes.is_empty(),
        "Host-only capture created a physical owner"
    );
    assert_eq!(
        workers.combined_polling_context(),
        Err("context_unavailable")
    );
    let bytes = budget.used();
    workers.assert_host_charge(bytes);
    drop(workers);
    assert_eq!(budget.used(), 0);
    assert!(make(&MemoryBudget::new(bytes - 1)).is_err());
    let (exact, _) = make(&MemoryBudget::new(bytes)).unwrap();
    let diag = diagnostics(0, exact.diag_workers(), &budget, std::iter::empty())
        .expect("Host-only wire must retain the singleton diagnostic dimension");
    let data = serde_json::json!(crate::stats::read::XdpWire(diag, true));
    assert_eq!(data["queue_count"], 0);
    assert_eq!(data["cross_worker_handoffs"], "0");
    assert_eq!(data["handoffs"].as_array().unwrap().len(), 2);
}

#[test]
fn direct_udp_sample_is_owner_local_allocation_free_and_not_a_delta() {
    use crate::control::udp_endpoint::direct::DirectUdpCounters;
    let name = "xdp::tests::direct_udp_sample_is_owner_local_allocation_free_and_not_a_delta";
    if crate::test_support::run_exact_in_child("HONK_XDP_EDGE_CHILD", name) {
        return;
    }
    let budget = MemoryBudget::new(1 << 20);
    let diag = Diagnostics::new(&budget, 2, 0, std::iter::empty()).unwrap();
    let rows = [
        DirectUdpCounters {
            send_batches: 2,
            submitted_packets: 4,
            gso_batches: 1,
            gso_packets: 3,
            retry_1ms_eagain: 1,
            retry_1ms_ebusy: 0,
            retry_skipped: 1,
        },
        DirectUdpCounters {
            send_batches: 1,
            submitted_packets: 2,
            gso_batches: 1,
            gso_packets: 2,
            retry_1ms_eagain: 0,
            retry_1ms_ebusy: 1,
            retry_skipped: 2,
        },
    ];
    let sample = |owner, counters: &[DirectUdpCounters]| {
        sample_queues(
            owner,
            std::iter::empty(),
            &diag,
            WorkerEdges::default(),
            counters.iter().copied(),
        );
    };
    let region = stats_alloc::Region::new(&stats_alloc::INSTRUMENTED_SYSTEM);
    for _ in 0..2 {
        sample(0, &[]);
        sample(1, &rows);
    }
    let delta = region.change();
    assert_eq!((delta.allocations, delta.reallocations), (0, 0));
    let data = serde_json::json!(crate::stats::read::XdpWire(diag, true));
    assert!(data["worker_edges"][0]["direct_udp"].is_null());
    assert_eq!(
        data["worker_edges"][1]["direct_udp"],
        serde_json::json!({
            "send_batches":"3", "submitted_packets":"6", "gso_batches":"2", "gso_packets":"5",
            "retry_1ms_eagain":"1", "retry_1ms_ebusy":"1", "retry_skipped":"3",
        })
    );
}
