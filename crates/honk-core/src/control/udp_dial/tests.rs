use super::*;
use honk_config::node::Node;
use std::sync::atomic::{AtomicUsize, Ordering};

fn candidate(name: &str) -> Node {
    let mut node = Node {
        name: name.into(),
        address: format!("{name}.example"),
        port: 9,
        outbound: honk_config::node::OutboundConfig::from_protocol(
            honk_config::types::NodeProtocol::Socks5,
        ),
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}

#[tokio::test(start_paused = true)]
async fn udp_preparation_deadline_drains_pending_candidate() {
    let permits = Arc::new(tokio::sync::Semaphore::new(1));
    let acquired = Arc::new(tokio::sync::Notify::new());
    let errors = Arc::new(AtomicUsize::new(0));
    let stats = Arc::new(StatsManager::new());
    let callbacks = UdpStaggerCallbacks {
        on_stop: |_| {},
        on_discard: |_, _| {},
        allows_target: |_: &Node| true,
        is_eligible: |_: &Node| true,
        on_dial_error: {
            let errors = errors.clone();
            move |_: &Node, _: &anyhow::Error| {
                errors.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        },
        stats: stats.clone(),
    };
    let deadline = tokio::time::Instant::now() + Duration::from_millis(10);
    let task = {
        let permits = Arc::clone(&permits);
        let acquired = Arc::clone(&acquired);
        tokio::spawn(async move {
            let prepare = async |_: usize, _: &Node| {
                let _permit = Arc::clone(&permits).acquire_owned().await.unwrap();
                acquired.notify_one();
                std::future::pending::<anyhow::Result<()>>().await
            };
            let rows = [candidate("pending")];
            prepare_udp_plan(
                SelectionPlanMode::Authoritative,
                &rows,
                deadline,
                prepare,
                callbacks,
            )
            .await
        })
    };

    acquired.notified().await;
    assert_eq!(
        permits.available_permits(),
        0,
        "preparation acquired its permit"
    );
    tokio::time::advance(Duration::from_millis(10)).await;
    let result = tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .expect("UDP preparation must enforce its own deadline")
        .expect("preparation task must not panic");
    assert!(result.unwrap().is_none());
    assert_eq!(permits.available_permits(), 1);
    assert_eq!(errors.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn udp_preparation_deadline_prevents_future_stagger_start() {
    let starts = Arc::new(AtomicUsize::new(0));
    let errors = Arc::new(AtomicUsize::new(0));
    let stats = Arc::new(StatsManager::new());
    let callbacks = UdpStaggerCallbacks {
        on_stop: |_| {},
        on_discard: |_, _| {},
        allows_target: |_: &Node| true,
        is_eligible: |_: &Node| true,
        on_dial_error: {
            let errors = errors.clone();
            move |_: &Node, _: &anyhow::Error| {
                errors.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        },
        stats: stats.clone(),
    };
    let deadline = tokio::time::Instant::now() + Duration::from_millis(20);
    let task = {
        let starts = Arc::clone(&starts);
        tokio::spawn(async move {
            let prepare = async |_: usize, _: &Node| {
                starts.fetch_add(1, Ordering::SeqCst);
                Err::<(), _>(anyhow::anyhow!("scripted dial error"))
            };
            let rows = [candidate("first"), candidate("after-deadline")];
            prepare_udp_plan(
                SelectionPlanMode::ColdUrlTest,
                &rows,
                deadline,
                prepare,
                callbacks,
            )
            .await
        })
    };

    tokio::task::yield_now().await;
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_millis(20)).await;
    assert!(task.await.unwrap().unwrap().is_none());
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    assert_eq!(errors.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn udp_preparation_deadline_drains_three_pending_candidates() {
    let permits = Arc::new(tokio::sync::Semaphore::new(3));
    let starts = Arc::new(AtomicUsize::new(0));
    let stats = Arc::new(StatsManager::new());
    let callbacks = UdpStaggerCallbacks {
        on_stop: |_| {},
        on_discard: |_, _| {},
        allows_target: |_: &Node| true,
        is_eligible: |_: &Node| true,
        on_dial_error: |_: &Node, _: &anyhow::Error| panic!("cancellation is health-neutral"),
        stats: stats.clone(),
    };
    let deadline = tokio::time::Instant::now() + Duration::from_millis(100);
    let task = {
        let permits = Arc::clone(&permits);
        let starts = Arc::clone(&starts);
        tokio::spawn(async move {
            let prepare = async |_: usize, _: &Node| {
                let _permit = permits.clone().acquire_owned().await.unwrap();
                starts.fetch_add(1, Ordering::SeqCst);
                std::future::pending::<anyhow::Result<()>>().await
            };
            let rows = [
                candidate("first"),
                candidate("second"),
                candidate("third"),
                candidate("never-started"),
            ];
            prepare_udp_plan(
                SelectionPlanMode::ColdUrlTest,
                &rows,
                deadline,
                prepare,
                callbacks,
            )
            .await
        })
    };

    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(30)).await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(50)).await;
    tokio::task::yield_now().await;
    assert_eq!(starts.load(Ordering::SeqCst), 3);
    assert_eq!(permits.available_permits(), 0);
    tokio::time::advance(Duration::from_millis(20)).await;

    assert!(
        tokio::time::timeout(Duration::from_secs(30), task)
            .await
            .expect("all pending preparations must stop at the deadline")
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(starts.load(Ordering::SeqCst), 3);
    assert_eq!(permits.available_permits(), 3);
    assert_eq!(stats.udp_snapshot().stagger_cancellations, 3);
}

#[tokio::test(start_paused = true)]
async fn udp_policy_preflight_does_not_prepare_or_report_failure() {
    let starts = Arc::new(AtomicUsize::new(0));
    let errors = Arc::new(AtomicUsize::new(0));
    let prepare = async |_: usize, _: &Node| {
        starts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let stats = Arc::new(StatsManager::new());
    let callbacks = UdpStaggerCallbacks {
        on_stop: |_| {},
        on_discard: |_, _| {},
        allows_target: |_: &Node| false,
        is_eligible: |_: &Node| true,
        on_dial_error: {
            let errors = errors.clone();
            move |_: &Node, _: &anyhow::Error| {
                errors.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        },
        stats: stats.clone(),
    };

    let error = prepare_udp_plan(
        SelectionPlanMode::ColdUrlTest,
        &[candidate("rejected"), candidate("fallback")],
        tokio::time::Instant::now() + Duration::from_secs(1),
        prepare,
        callbacks,
    )
    .await
    .unwrap_err();

    assert!(honk_outbound::proxy::is_packet_rejection(&error));
    assert_eq!(starts.load(Ordering::SeqCst), 0);
    assert_eq!(errors.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn completed_udp_policy_rejection_does_not_fail_over_or_report_failure() {
    let starts = Arc::new(AtomicUsize::new(0));
    let errors = Arc::new(AtomicUsize::new(0));
    let prepare = async |index: usize, _: &Node| {
        starts.fetch_add(1, Ordering::SeqCst);
        if index == 0 {
            Err(honk_outbound::proxy::PacketRejection::Policy.into())
        } else {
            Ok(())
        }
    };
    let stats = Arc::new(StatsManager::new());
    let callbacks = UdpStaggerCallbacks {
        on_stop: |_| {},
        on_discard: |_, _| {},
        allows_target: |_: &Node| true,
        is_eligible: |_: &Node| true,
        on_dial_error: {
            let errors = errors.clone();
            move |_: &Node, _: &anyhow::Error| {
                errors.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        },
        stats: stats.clone(),
    };

    let error = prepare_udp_plan(
        SelectionPlanMode::ColdUrlTest,
        &[candidate("rejected"), candidate("fallback")],
        tokio::time::Instant::now() + Duration::from_secs(1),
        prepare,
        callbacks,
    )
    .await
    .unwrap_err();

    assert!(honk_outbound::proxy::is_packet_rejection(&error));
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    assert_eq!(errors.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn local_capability_failure_can_select_the_sibling() {
    let plan = prepare_udp_plan(
        SelectionPlanMode::ColdUrlTest,
        &[candidate("unsupported"), candidate("supported")],
        tokio::time::Instant::now() + Duration::from_secs(2),
        async |i, _: &Node| {
            if i == 0 {
                Err(honk_outbound::fault::LocalRefusal::Capability.into())
            } else {
                Ok("ready")
            }
        },
        UdpStaggerCallbacks {
            on_stop: |_| {},
            on_discard: |_, _| {},
            allows_target: |_: &Node| true,
            is_eligible: |_: &Node| true,
            on_dial_error: |_: &Node, e: &anyhow::Error| {
                assert!(honk_outbound::fault::is_local_refusal(e.as_ref()))
            },
            stats: Arc::new(StatsManager::new()),
        },
    )
    .await
    .unwrap();
    assert_eq!(plan, Some((1, "ready")));
}

#[tokio::test(start_paused = true)]
async fn unscheduled_policy_denial_does_not_veto_an_earlier_winner() {
    let prepare = async |index: usize, _: &Node| {
        assert_eq!(index, 0, "the later candidate must not start");
        tokio::time::sleep(Duration::from_millis(1)).await;
        Ok(())
    };
    let stats = Arc::new(StatsManager::new());
    let callbacks = UdpStaggerCallbacks {
        on_stop: |_| {},
        on_discard: |_, _| {},
        allows_target: |node: &Node| node.name != "later-denied",
        is_eligible: |_: &Node| true,
        on_dial_error: |_: &Node, _: &anyhow::Error| panic!("no candidate failed"),
        stats: stats.clone(),
    };
    let winner = prepare_udp_plan(
        SelectionPlanMode::ColdUrlTest,
        &[candidate("allowed"), candidate("later-denied")],
        tokio::time::Instant::now() + Duration::from_secs(1),
        prepare,
        callbacks,
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(winner.0, 0, "allowed row must win");
}

#[tokio::test(start_paused = true)]
async fn udp_disabled_capability_falls_back_but_explicit_policy_is_terminal() {
    use crate::control::tests::support::{UdpTestHandler, UdpTestMode};
    use honk_config::node::{OutboundConfig, Udp443Policy, VlessConfig, VlessMultiplex};
    use honk_outbound::proxy::{ProtocolEntry, ProxyRegistry};

    for policy_rejected in [false, true] {
        let mut first = candidate("vless");
        first.outbound = OutboundConfig::Vless(VlessConfig {
            uuid: Some("00000000-0000-4000-8000-000000000001".into()),
            network: (!policy_rejected).then(|| "tcp".into()),
            multiplex: VlessMultiplex::xray(8, -1, Udp443Policy::Reject),
            ..Default::default()
        });
        first.id = first.derive_id();
        let second = candidate("fallback");
        let dials = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(UdpTestHandler {
            mode: UdpTestMode::CountDialAndSend {
                dials: dials.clone(),
                sends: Arc::new(AtomicUsize::new(0)),
            },
        });
        let mut registry = ProxyRegistry::new();
        for node in [&first, &second] {
            registry.register(
                ProtocolEntry::new(node.protocol(), handler.clone()).with_packet(handler.clone()),
            );
        }
        let registry = Arc::new(registry);
        let generation = Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(&[
                first.clone(),
                second.clone(),
            ])
            .unwrap(),
        );
        let target = "127.0.0.1:443".parse().unwrap();
        let prepare = async |_: usize, node: &Node| {
            registry
                .dial_udp_transport_speculative(
                    generation.clone(),
                    node.id,
                    target,
                    None,
                    Duration::from_secs(1),
                )
                .await?;
            Ok(())
        };
        let errors = Arc::new(AtomicUsize::new(0));
        let stats = Arc::new(StatsManager::new());
        let callbacks = UdpStaggerCallbacks {
            on_stop: |_| {},
            on_discard: |_, _| {},
            allows_target: |node: &Node| honk_outbound::descriptor::udp_target_allowed(node, 443),
            is_eligible: |_: &Node| true,
            on_dial_error: {
                let errors = errors.clone();
                move |_: &Node, _: &anyhow::Error| {
                    errors.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            },
            stats: stats.clone(),
        };
        let result = prepare_udp_plan(
            SelectionPlanMode::ColdUrlTest,
            &[first, second],
            tokio::time::Instant::now() + Duration::from_secs(1),
            prepare,
            callbacks,
        )
        .await;
        if policy_rejected {
            assert!(honk_outbound::proxy::is_packet_rejection(
                &result.unwrap_err()
            ));
            assert_eq!(errors.load(Ordering::SeqCst), 0);
            assert_eq!(dials.load(Ordering::SeqCst), 0);
        } else {
            assert_eq!(result.unwrap().unwrap().0, 1, "fallback row must win");
            assert_eq!(errors.load(Ordering::SeqCst), 1);
            assert_eq!(dials.load(Ordering::SeqCst), 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn unpolled_loser_is_cancelled_without_vetoing_ready_winner() {
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let release = Arc::new(parking_lot::Mutex::new(Some(release)));
    let released = Arc::new(parking_lot::Mutex::new(Some(released)));
    let loser_polls = Arc::new(AtomicUsize::new(0));
    let stats = Arc::new(StatsManager::new());
    let callbacks = UdpStaggerCallbacks {
        on_stop: |_| {},
        on_discard: |_, _| {},
        allows_target: move |node: &Node| {
            if node.name == "loser" {
                let _ = release.lock().take().unwrap().send(());
            }
            true
        },
        is_eligible: |_: &Node| true,
        on_dial_error: |_: &Node, _: &anyhow::Error| panic!("cancellation is health-neutral"),
        stats: stats.clone(),
    };
    let task = {
        let loser_polls = Arc::clone(&loser_polls);
        tokio::spawn(async move {
            let prepare = async |index: usize, _: &Node| {
                if index == 0 {
                    let released = released.lock().take().unwrap();
                    released.await.unwrap();
                    Ok(())
                } else {
                    loser_polls.fetch_add(1, Ordering::SeqCst);
                    Err(honk_outbound::proxy::PacketRejection::Capacity.into())
                }
            };
            let rows = [candidate("winner"), candidate("loser")];
            prepare_udp_plan(
                SelectionPlanMode::ColdUrlTest,
                &rows,
                tokio::time::Instant::now() + Duration::from_secs(1),
                prepare,
                callbacks,
            )
            .await
        })
    };

    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(30)).await;
    let winner = task.await.unwrap().unwrap().unwrap();

    assert_eq!(winner.0, 0, "unpolled loser cannot replace the winner");
    assert_eq!(loser_polls.load(Ordering::SeqCst), 0);
    assert_eq!(stats.udp_snapshot().stagger_cancellations, 1);
}

#[tokio::test(start_paused = true)]
async fn udp_winner_crossing_deadline_is_explicitly_discarded() {
    use std::cell::Cell;
    let discarded = Cell::new(None);
    let stopped = Cell::new(None);
    let callbacks = UdpStaggerCallbacks {
        allows_target: |_: &()| true,
        is_eligible: |_: &()| true,
        on_dial_error: |_: &(), _: &anyhow::Error| unreachable!(),
        on_stop: |expired| stopped.set(Some(expired)),
        on_discard: |value, expired| discarded.set(Some((value, expired))),
        stats: Arc::new(StatsManager::new()),
    };
    let deadline = tokio::time::Instant::now() + Duration::from_millis(5);
    let winner = prepare_udp_plan(
        SelectionPlanMode::Authoritative,
        &[()],
        deadline,
        |_, _| async {
            // Advance the clock in the same poll that returns the prepared value.
            let mut advance = std::pin::pin!(tokio::time::advance(Duration::from_millis(10)));
            assert!(futures::poll!(&mut advance).is_pending());
            Ok(7)
        },
        callbacks,
    )
    .await
    .unwrap();
    assert!(winner.is_none());
    assert_eq!(stopped.get(), Some(false));
    assert_eq!(
        discarded.get(),
        Some((7, true)),
        "late winner lost its deadline settlement"
    );
}

#[tokio::test(start_paused = true)]
async fn udp_ready_loser_is_neutral_during_drain_or_after_losing_eligibility() {
    use std::cell::Cell;
    for drain in [false, true] {
        let release = tokio::sync::Notify::new();
        let eligible = Cell::new(true);
        let discarded = Cell::new(None);
        let callbacks = UdpStaggerCallbacks {
            allows_target: |_: &usize| true,
            is_eligible: |i: &usize| *i != 0 || eligible.get(),
            on_dial_error: |_: &usize, _: &anyhow::Error| unreachable!(),
            on_stop: |expired: bool| {
                assert!(!expired);
                release.notify_one();
            },
            on_discard: |i, expired| assert_eq!(discarded.replace(Some((i, expired))), None),
            stats: Arc::new(StatsManager::new()),
        };
        let prepare = async |i: usize, _: &usize| {
            if i == 0 {
                if drain {
                    release.notified().await;
                } else {
                    eligible.set(false);
                }
            }
            Ok(i)
        };
        let winner = prepare_udp_plan(
            SelectionPlanMode::ColdUrlTest,
            &[0, 1],
            tokio::time::Instant::now() + Duration::from_secs(1),
            prepare,
            callbacks,
        )
        .await
        .unwrap();
        assert_eq!(winner, Some((1, 1)));
        assert_eq!(discarded.get(), Some((0, false)), "drain={drain}");
    }
}
