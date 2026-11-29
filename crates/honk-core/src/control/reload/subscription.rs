use super::*;
use crate::config_diagnostics::DiagnosticUpdate;

/// Build the config produced by merging one subscription's freshly fetched
/// nodes. A non-empty result replaces the previous node set for
/// `subscription_id`; an empty result leaves the current config untouched.
/// Explicit membership follows matching provider chains before stale IDs are
/// pruned and filters are recomputed. Other providers and static nodes retain
/// their declarations. Re-merging the same subscription is idempotent.
pub(in crate::control) fn config_with_subscription_nodes(
    current: &Config,
    subscription_id: uuid::Uuid,
    mut nodes: Vec<Node>,
) -> Result<Config, honk_config::error::DetailedConfigError> {
    if nodes.is_empty() {
        return Ok(current.clone());
    }
    let has_incoming_chain = nodes.iter().any(|node| node.chain_hops().is_some());
    if has_incoming_chain {
        // Current declarations have unique bound IDs. An exact duplicate in
        // the new provider body will also fail the assembled ID check.
        let prior_chains: std::collections::HashMap<_, _> = current
            .nodes
            .iter()
            .filter(|node| node.subscription_id == Some(subscription_id))
            .filter_map(|node| Some(((node.name.as_str(), node.chain_hops()?), node.id)))
            .collect();
        for node in &mut nodes {
            if let Some(hops) = node.chain_hops() {
                // Only the admitted provider snapshot can supply membership aliases.
                node.id = prior_chains
                    .get(&(node.name.as_str(), hops))
                    .copied()
                    .unwrap_or_default();
            }
        }
    }
    let mut config = current.clone();
    let mut preserve_membership =
        has_incoming_chain || config.groups.iter().any(|group| group.exit.is_some());
    config.nodes.retain(|node| {
        // Removing the last chain still has explicit chain memberships to prune.
        preserve_membership = preserve_membership || node.chain_hops().is_some();
        node.subscription_id != Some(subscription_id)
    });
    config.nodes.extend(nodes);
    config.assemble(|groups, nodes, subscriptions| {
        let live: std::collections::HashSet<_> = nodes.iter().map(|node| node.id).collect();
        for group in &mut *groups {
            group.nodes.retain(|id| live.contains(id));
        }
        if preserve_membership {
            honk_config::parser::resolve_programmatic_groups(groups, nodes, subscriptions);
        } else {
            honk_config::parser::resolve_group_filters(groups, nodes, subscriptions);
        }
    })
}
fn subscription_provenance_error(index: usize) -> honk_config::error::DetailedConfigError {
    let ordinal = index + 1;
    let source = honk_config::diagnostic::DiagnosticSources::new(None).root();
    let mut error = honk_config::error::DetailedConfigError::new(
        honk_config::error::ErrorCategory::Validation,
        "invalid-subscription-provenance",
        source,
        honk_config::diagnostic::SettingPath::new("nodes").index(ordinal),
        "subscription node provenance does not match the authorized provider",
    );
    error.diagnostic.value = honk_config::diagnostic::SafeValue::Ordinal(ordinal);
    error.diagnostic.entry_index = Some(ordinal);
    error
}

impl ControlPlane {
    async fn merge_subscription_nodes_locked(
        &self,
        subscription_id: uuid::Uuid,
        mut nodes: Vec<Node>,
        mut diagnostics: Vec<honk_config::diagnostic::DetailedDiagnostic>,
        drain: &DrainTracker,
    ) -> Result<ReloadOutcome, honk_config::error::DetailedConfigError> {
        honk_config::node::validate_partial_node_collection(&nodes)?;
        if let Some(index) = nodes.iter().position(|node| {
            node.subscription_id
                .is_some_and(|provider| provider != subscription_id)
        }) {
            return Err(subscription_provenance_error(index));
        }
        for node in &mut nodes {
            if node.subscription_id.is_none() {
                node.subscription_id = Some(subscription_id);
            }
        }
        let config_guard = self.config.read().await;
        let current = Arc::clone(&config_guard);
        crate::subscription::drop_nodes_published_elsewhere(
            &current.nodes,
            &current.subscriptions,
            subscription_id,
            &mut nodes,
        );
        if nodes.is_empty() {
            return Ok(ReloadOutcome::Noop {
                generation: self
                    .dns_controller
                    .runtime_provider()
                    .current_generation()
                    .get(),
            });
        }
        let incoming_len = nodes.len();
        let mut new_config = config_with_subscription_nodes(&current, subscription_id, nodes)?;
        if let Some(subscription) = current
            .subscriptions
            .iter()
            .find(|subscription| subscription.id == subscription_id)
        {
            crate::config_diagnostics::declare_provider_diagnostics(subscription, &mut diagnostics);
        }
        let diagnostic_update = DiagnosticUpdate::ReplaceProvider {
            id: subscription_id,
            diagnostics,
        };
        let candidate_start = new_config.nodes.len() - incoming_len;
        if subscription_nodes_unchanged(
            &current,
            subscription_id,
            &mut new_config.nodes[candidate_start..],
        ) {
            drop(config_guard);
            let _config = self.config.write().await;
            self.diagnostics.write().buckets.apply(diagnostic_update);
            debug!(
                subscription_id = %subscription_id,
                "subscription unchanged; skipping runtime rebuild"
            );
            return Ok(ReloadOutcome::Noop {
                generation: self.diagnostics.read().generation,
            });
        }
        drop(config_guard);
        crate::dns::ecs::resolve_client_subnet(&mut new_config.dns).await;
        self.apply_resolved_runtime_config_locked(
            new_config,
            drain,
            diagnostic_update,
            None,
            #[cfg(feature = "native-api")]
            None,
        )
        .await
    }

    pub(in crate::control) async fn merge_authorized_subscription_nodes_with_drain(
        &self,
        subscription_id: uuid::Uuid,
        revision: u64,
        authorizations: &crate::subscription::SubscriptionAuthorizations,
        nodes: Vec<Node>,
        diagnostics: Vec<honk_config::diagnostic::DetailedDiagnostic>,
        drain: &DrainTracker,
    ) -> Result<ReloadOutcome, honk_config::error::DetailedConfigError> {
        let _reload = self.reload_lock.lock().await;
        if !authorizations.authorizes(subscription_id, revision) {
            debug!(
                %subscription_id,
                revision,
                "discarding stale subscription refresh"
            );
            return Ok(ReloadOutcome::Rejected);
        }
        self.merge_subscription_nodes_locked(subscription_id, nodes, diagnostics, drain)
            .await
    }

    /// Publish a programmatic provider candidate and its diagnostics.
    /// An empty node set leaves active nodes and diagnostics untouched.
    pub async fn merge_subscription_nodes(
        &self,
        subscription_id: uuid::Uuid,
        nodes: Vec<Node>,
        diagnostics: Vec<honk_config::diagnostic::DetailedDiagnostic>,
    ) {
        let drain = Arc::clone(&self.drain_tracker);
        let _reload = self.reload_lock.lock().await;
        if let Err(error) = self
            .merge_subscription_nodes_locked(subscription_id, nodes, diagnostics, &drain)
            .await
        {
            crate::report_runtime_admission_error(&error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subscription_node(subscription_id: uuid::Uuid) -> Node {
        let mut node = Node {
            name: "node".into(),
            outbound: honk_config::node::OutboundConfig::from_protocol(
                honk_config::types::NodeProtocol::Socks5,
            ),
            address: "127.0.0.1:1080".into(),
            subscription_id: Some(subscription_id),
            ..Default::default()
        };
        node.id = node.derive_id();
        node
    }

    #[test]
    fn effective_subscription_state_ignores_parse_timestamps_only() {
        let subscription_id = uuid::Uuid::new_v4();
        let node = subscription_node(subscription_id);
        let mut current = Config::default();
        current.nodes.push(node.clone());

        let mut reparsed = node.clone();
        reparsed.created_at += chrono::Duration::seconds(1);
        reparsed.updated_at += chrono::Duration::seconds(1);
        assert!(subscription_nodes_unchanged(
            &current,
            subscription_id,
            &mut [reparsed.clone()]
        ));

        reparsed.address = "127.0.0.1:1081".into();
        assert!(!subscription_nodes_unchanged(
            &current,
            subscription_id,
            &mut [reparsed]
        ));
    }

    #[test]
    fn effective_subscription_state_detects_membership_and_order_changes() {
        let subscription_id = uuid::Uuid::new_v4();
        let first = subscription_node(subscription_id);
        let mut second = subscription_node(subscription_id);
        second.name = "second".into();
        second.address = "127.0.0.1:1081".into();
        second.id = second.derive_id();
        let mut current = Config::default();
        current.nodes.extend([first.clone(), second.clone()]);

        assert!(subscription_nodes_unchanged(
            &current,
            subscription_id,
            &mut [first.clone(), second.clone()]
        ));
        assert!(!subscription_nodes_unchanged(
            &current,
            subscription_id,
            &mut [second.clone(), first.clone()]
        ));
        assert!(!subscription_nodes_unchanged(
            &current,
            subscription_id,
            &mut [first]
        ));
    }

    #[tokio::test]
    async fn invalid_ech_subscription_entry_does_not_block_healthy_sibling_publication() {
        use honk_config::subscription::Subscription;
        use honk_config::types::SubscriptionType;

        let valid_ech = crate::test_support::VALID_ECH_CONFIG_B64;
        let healthy_uri = format!("trojan://secret@good.example:443?ech={valid_ech}#healthy");
        let healthy_clash = format!(
            "  - {{name: healthy, type: trojan, server: good.example, port: 443, password: secret, ech-opts: {{enable: true, config: '{valid_ech}'}}}}"
        );

        for bad_ech in ["not!base64", "AA=="] {
            let bad_uri = format!("trojan://secret@bad.example:443?ech={bad_ech}#bad");
            let bad_clash = format!(
                "  - {{name: bad, type: trojan, server: bad.example, port: 443, password: secret, ech-opts: {{enable: true, config: '{bad_ech}'}}}}"
            );

            for (sub_type, bad_first, body) in [
                (
                    SubscriptionType::Simple,
                    true,
                    format!("{bad_uri}\n{healthy_uri}\n"),
                ),
                (
                    SubscriptionType::Simple,
                    false,
                    format!("{healthy_uri}\n{bad_uri}\n"),
                ),
                (
                    SubscriptionType::Clash,
                    true,
                    format!("proxies:\n{bad_clash}\n{healthy_clash}\n"),
                ),
                (
                    SubscriptionType::Clash,
                    false,
                    format!("proxies:\n{healthy_clash}\n{bad_clash}\n"),
                ),
            ] {
                let sub = Subscription {
                    id: uuid::Uuid::new_v4(),
                    name: "ech-provider".into(),
                    url: "https://example.invalid/ech".into(),
                    sub_type,
                    ..Default::default()
                };
                let mut config = Config {
                    subscriptions: vec![sub.clone()],
                    groups: vec![Group {
                        name: "proxy".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                };
                config.ensure_builtin_nodes();
                config.global.nfqueue_enable = false;
                let cp = crate::control::tests::support::control_plane(config);
                let before_generation = cp
                    .dns_controller
                    .runtime_provider()
                    .current_generation()
                    .get();

                let mut diagnostics = Vec::new();
                let nodes = crate::subscription::parse_subscription_content_with_diagnostics(
                    &sub,
                    &body,
                    &mut diagnostics,
                )
                .unwrap();
                assert_eq!(
                    nodes
                        .iter()
                        .map(|node| node.name.as_str())
                        .collect::<Vec<_>>(),
                    ["healthy"],
                    "bad_ech={bad_ech} bad_first={bad_first}"
                );
                assert_eq!(diagnostics.len(), 1);
                assert_eq!(diagnostics[0].code, "malformed-subscription-entry");
                assert_eq!(
                    diagnostics[0].entry_index,
                    Some(if bad_first { 1 } else { 2 })
                );

                cp.merge_subscription_nodes(sub.id, nodes, diagnostics)
                    .await;

                let after_generation = cp
                    .dns_controller
                    .runtime_provider()
                    .current_generation()
                    .get();
                assert!(
                    after_generation > before_generation,
                    "bad_ech={bad_ech} bad_first={bad_first}"
                );
                let config_handle = cp.config_handle();
                let active = config_handle.read().await;
                let active_sub_nodes: Vec<_> = active
                    .nodes
                    .iter()
                    .filter(|node| node.subscription_id == Some(sub.id))
                    .map(|node| node.name.as_str())
                    .collect();
                assert_eq!(active_sub_nodes, ["healthy"]);
                let retained = cp.diagnostics.read();
                let provider_diags = retained
                    .buckets
                    .providers
                    .iter()
                    .find(|(id, _)| *id == sub.id)
                    .map(|(_, rows)| rows.as_slice())
                    .unwrap_or_default();
                assert_eq!(provider_diags.len(), 1);
                assert_eq!(provider_diags[0].code, "malformed-subscription-entry");
            }
        }
    }
}
