use super::*;

enum StartupNodes {
    Published(usize),
    Rejected,
    Unrestored,
}

impl SupervisorState {
    pub(super) async fn prepare_startup_for(
        &mut self,
        config: &mut Config,
        static_diagnostics: Vec<honk_config::diagnostic::DetailedDiagnostic>,
        active: bool,
    ) -> DiagnosticBuckets {
        let mut startup_diagnostics = DiagnosticBuckets {
            static_diagnostics,
            providers: Vec::new(),
        };
        let mut requires_network = HashSet::new();
        for subscription in config.subscriptions.iter().filter(|s| s.enabled) {
            let Some(store) = self.store.as_ref() else {
                requires_network.insert(subscription.id);
                continue;
            };
            let mut diagnostics = Vec::new();
            match store.load_parsed(subscription, &mut diagnostics).await {
                Ok(Some(nodes)) => {
                    honk_config::diagnostic::report_detailed_diagnostics(&diagnostics);
                    let count = match self.add_startup_nodes(
                        &mut config.nodes,
                        &config.groups,
                        &config.subscriptions,
                        subscription,
                        nodes,
                        true,
                        SubscriptionUserinfo::default(),
                    ) {
                        StartupNodes::Published(count) => count,
                        StartupNodes::Rejected => continue,
                        StartupNodes::Unrestored => {
                            requires_network.insert(subscription.id);
                            continue;
                        }
                    };
                    crate::config_diagnostics::declare_provider_diagnostics(
                        subscription,
                        &mut diagnostics,
                    );
                    startup_diagnostics.replace_provider(subscription.id, diagnostics);
                    info!(
                        subscription = %subscription.name,
                        nodes = count,
                        "Restored subscription"
                    );
                }
                Ok(None) => {
                    requires_network.insert(subscription.id);
                }
                Err(error) => {
                    honk_config::diagnostic::report_detailed_diagnostics(&diagnostics);
                    warn!(
                        subscription = %subscription.name,
                        %error,
                        "Failed to restore subscription"
                    );
                    requires_network.insert(subscription.id);
                    self.observations
                        .loads
                        .write()
                        .get_mut(&subscription.id)
                        .unwrap()
                        .load
                        .error = Some("cache_load_failed");
                }
            }
        }
        if !active {
            return startup_diagnostics;
        }
        self.auto_schedule_active = true;
        for id in config
            .subscriptions
            .iter()
            .filter(|s| s.enabled)
            .map(|s| s.id)
        {
            self.schedule(id);
        }
        if !self.observations.auto_update.load(Ordering::Acquire) {
            return startup_diagnostics;
        }

        // Routing starts after this, so routed first fetches stay queued for
        // it and do not hold startup; direct ones get the grace period.
        let (direct, routed): (VecDeque<_>, VecDeque<_>) = std::mem::take(&mut self.pending)
            .into_iter()
            .partition(|id| {
                super::super::route::direct(&self.providers[id].authorized.subscription)
            });
        self.pending = direct;
        requires_network.retain(|id| !routed.contains(id));
        if !routed.is_empty() {
            info!(
                pending = routed.len(),
                "Subscriptions fetched through routing wait for it to start"
            );
        }
        let startup_limit = if config.experimental.native_api.enabled {
            MAX_ACTIVE_FETCHES
        } else {
            usize::MAX
        };
        let deadline = tokio::time::sleep(Duration::from_secs(5));
        tokio::pin!(deadline);
        let mut received = 0usize;
        loop {
            self.start_pending(startup_limit);
            if requires_network.is_empty() {
                break;
            }
            tokio::select! {
                result = self.fetches.join_next_with_id() => match result {
                    Some(Ok((task, completion))) => {
                        self.fetch_ids.remove(&task);
                        self.take_flight(completion.authorized.subscription.id);
                        received += 1;
                        let FetchCompletion {
                            authorized,
                            result,
                            diagnostics,
                        } = completion;
                        let subscription = authorized.subscription;
                        match result {
                            Some(Ok((nodes, userinfo))) => {
                                if let StartupNodes::Published(count) = self.add_startup_nodes(
                                    &mut config.nodes,
                                    &config.groups,
                                    &config.subscriptions,
                                    &subscription,
                                    nodes,
                                    false,
                                    userinfo,
                                ) {
                                    startup_diagnostics
                                        .replace_provider(subscription.id, diagnostics);
                                    info!(
                                        subscription = %subscription.name,
                                        nodes = count,
                                        "Subscription body accepted; startup publication pending"
                                    );
                                }
                            }
                            Some(Err(error)) => {
                                self.fail_startup_load(
                                    subscription.id,
                                    super::super::failure_code(&error),
                                    super::super::failure_stage(&error),
                                );
                                warn!(subscription = %subscription.name, %error, "Failed to fetch subscription");
                            }
                            None => {}
                        }
                        requires_network.remove(&subscription.id);
                    }
                    Some(Err(error)) => {
                        if let Some(id) = self.fetch_ids.remove(&error.id()) {
                            self.take_flight(id);
                            requires_network.remove(&id);
                            self.fail_startup_load(id, "fetch_failed", None);
                        }
                        tracing::error!(%error, "Subscription startup task failed");
                    }
                    None => break,
                },
                _ = &mut deadline => {
                    info!(
                        received,
                        total = self.providers.len(),
                        "Subscription fetch deadline reached; starting control plane"
                    );
                    break;
                }
            }
        }
        self.pending.extend(routed);
        if !self.fetches.is_empty() {
            info!(
                pending = self.fetches.len(),
                "Subscriptions still refreshing in background"
            );
        }
        startup_diagnostics
    }

    /// Replaces the provider's nodes, less those named like a group or already
    /// published by another provider, unless one of the remaining IDs is already
    /// taken, which a runtime publication would reject as well. The check runs
    /// before removal, so a rejection keeps the nodes accepted earlier.
    #[allow(clippy::too_many_arguments)]
    fn add_startup_nodes(
        &mut self,
        current: &mut Vec<Node>,
        groups: &[Group],
        subscriptions: &[Subscription],
        subscription: &Subscription,
        parsed: ParsedSubscription,
        cached: bool,
        userinfo: SubscriptionUserinfo,
    ) -> StartupNodes {
        let ParsedSubscription { mut nodes, format } = parsed;
        let dropped_group_names =
            super::drop_nodes_named_like_groups(groups, &subscription.name, &mut nodes);
        super::drop_nodes_published_elsewhere(current, subscriptions, subscription.id, &mut nodes);
        if cached && dropped_group_names > 0 && nodes.is_empty() {
            return StartupNodes::Unrestored;
        }
        let mut ids: HashSet<_> = current
            .iter()
            .filter(|node| {
                node.chain_hops().is_none() && node.subscription_id != Some(subscription.id)
            })
            .map(|node| node.id)
            .collect();
        let mut observations = self.observations.loads.write();
        let load = &mut observations.get_mut(&subscription.id).unwrap().load;
        if nodes
            .iter()
            .filter(|node| node.chain_hops().is_none())
            .any(|node| !ids.insert(node.id))
        {
            warn!(
                subscription = %subscription.name,
                "Subscription node ID duplicates another node; provider rejected"
            );
            load.error = Some("publication_rejected");
            load.rejection = Some("duplicate-node-id");
            load.fetch = None;
            return StartupNodes::Rejected;
        }
        let count = if nodes.is_empty() {
            current
                .iter()
                .filter(|node| node.subscription_id == Some(subscription.id))
                .count()
        } else {
            let count = nodes.len();
            current.retain(|node| node.subscription_id != Some(subscription.id));
            current.extend(nodes);
            count
        };
        self.providers
            .get_mut(&subscription.id)
            .unwrap()
            .needs_first_fetch = false;
        *load = ProviderLoad {
            updated_at: Some(SystemTime::now()),
            userinfo,
            format: Some(format),
            cached,
            error: None,
            rejection: None,
            fetch: None,
            refresh: load.refresh,
        };
        StartupNodes::Published(count)
    }

    fn fail_startup_load(
        &mut self,
        id: uuid::Uuid,
        error: &'static str,
        fetch: Option<super::super::route::FetchFailure>,
    ) {
        {
            let mut observations = self.observations.loads.write();
            let load = &mut observations.get_mut(&id).unwrap().load;
            load.error = Some(error);
            load.rejection = None;
            load.fetch = fetch;
        }
        if let Some(provider) = self.providers.get_mut(&id) {
            provider.finished(Instant::now(), Some(error));
        }
    }
}
