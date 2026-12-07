use super::*;
use crate::control::{ControlCommand, ReloadOutcome};
use std::task::Poll;

pub(in crate::control) fn reload(
    config: honk_config::Config,
) -> (
    ControlCommand,
    tokio::sync::oneshot::Receiver<crate::control::ReloadReply>,
) {
    let (result, reply) = tokio::sync::oneshot::channel();
    (
        ControlCommand::ReloadConfig {
            request_id: 81,
            config: Box::new(config),
            diagnostics: Vec::new(),
            sources: None,
            expected_group_revision: None,
            result,
        },
        reply,
    )
}

#[tokio::test]
async fn normal_close_preserves_an_active_reload_result_but_fatal_close_is_indeterminate() {
    tokio::time::timeout(Duration::from_secs(15), async {
        for fatal in [false, true] {
            let budget = MemoryBudget::new(32 << 20);
            let (scope, scope_owner) = scope(&budget);
            let (plane, _health) = xdp_plane("Rule", "block").await;
            let config = plane.published();
            let router = plane.policy_backend_handle();
            let commands = plane.command_sender();
            let shutdown = plane.shutdown_intent();
            let mut candidate = (*config.load().config).clone();
            candidate.global.connect_timeout_ms += 1;
            let expected = candidate.global.connect_timeout_ms;
            let (endpoints, mut owner) = PacketEndpoints::new(plane, vec![(scope.clone(), scope_owner)], 1).await.unwrap();
            scope.datagram_sender("198.51.100.1:53".parse().unwrap()).send_to(b"retained", "192.0.2.1:41000".parse().unwrap()).await.unwrap();
            let output = scope.next_output().await.unwrap();
            let held_router = router.write().await;
            let (command, reply) = reload(candidate);
            commands.send(command).await.unwrap();
            while commands.capacity() != commands.max_capacity() { tokio::task::yield_now().await; }
            let (queued, queued_reply) = reload((*config.load().config).clone());
            commands.send(queued).await.unwrap();
            let (merge_result, merge_reply) = tokio::sync::oneshot::channel();
            commands.send(ControlCommand::MergeSubscription {
                subscription_id: uuid::Uuid::new_v4(), revision: 1, nodes: Vec::new(),
                diagnostics: Vec::new(), result: merge_result,
            }).await.unwrap();
            if fatal {
                let mut warned = false;
                let mut failed = Box::pin(crate::xdp::join_endpoints(&mut owner,
                    |_| Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "invalid CQ").into())), Instant::now(), &mut warned));
                assert!(futures::poll!(&mut failed).is_pending());
                assert!(reply.await.is_err());
                assert!(queued_reply.await.is_err());
                assert!(merge_reply.await.is_err());
                assert!(failed.await.is_err());
                assert!(!owner.task.as_ref().unwrap().is_finished());
                drop(held_router);
            } else {
                let waiting = Arc::clone(&shutdown);
                let (armed, registered) = tokio::sync::oneshot::channel();
                let capture = tokio::spawn(async move {
                    let stopping = waiting.wait();
                    tokio::pin!(stopping);
                    assert!(futures::poll!(&mut stopping).is_pending());
                    armed.send(()).unwrap();
                    stopping.await;
                });
                registered.await.unwrap();
                endpoints.close();
                tokio::time::timeout(Duration::from_secs(1), capture)
                    .await.expect("direct close wakes the capture wait before the blocked reload can finish")
                    .unwrap();
                assert!(scope.next_output().await.is_none());
                assert!(!owner.task.as_ref().unwrap().is_finished());
                let mut reply = Box::pin(reply);
                assert!(futures::poll!(&mut reply).is_pending());
                drop(held_router);
                assert!(matches!(reply.await.unwrap().outcome, ReloadOutcome::Committed { .. }));
                assert_eq!(queued_reply.await.unwrap().outcome, ReloadOutcome::Rejected);
                assert_eq!(merge_reply.await.unwrap().outcome, ReloadOutcome::Rejected);
            }
            while config.load().config.global.connect_timeout_ms != expected { tokio::task::yield_now().await; }
            assert!(output.packet().ends_with(b"retained"));
            output.release();
            endpoints.shutdown().await.unwrap();
            owner.run().await.unwrap();
        }
    }).await.expect("fatal acknowledgement detachment must retain the real commit while normal close forwards it");
}

#[tokio::test]
async fn supervisor_panic_releases_command_waiters_without_claiming_clean_quiescence() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let budget = MemoryBudget::new(32 << 20);
        let (scope, scope_owner) = scope(&budget);
        let (plane, _health) = xdp_plane("Rule", "block").await;
        let commands = plane.command_sender();
        let mut candidate = (*plane.published.load().config.clone()).clone();
        candidate.global.connect_timeout_ms += 1;
        *plane.pre_dns_publication_hook.lock() = Some(Box::new(|_| panic!("command owner failure")));
        let (endpoints, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), scope_owner)], 1).await.unwrap();
        scope.datagram_sender("198.51.100.1:53".parse().unwrap()).send_to(b"retained", "192.0.2.1:41000".parse().unwrap()).await.unwrap();
        let output = scope.next_output().await.unwrap();
        let (command, reply) = reload(candidate);
        commands.send(command).await.unwrap();
        assert!(reply.await.is_err());
        assert!(owner.fail_control().await.is_err());
        let error = owner.join_plane().await.err().expect("actual supervisor panic must reach the join");
        assert!(error.downcast_ref::<tokio::task::JoinError>().is_some_and(|error| error.is_panic()));
        assert!(output.packet().ends_with(b"retained"));
        output.release();
        drop(endpoints);
    }).await.expect("panic must fail the independent command completion guard rather than strand fatal shutdown");
}
