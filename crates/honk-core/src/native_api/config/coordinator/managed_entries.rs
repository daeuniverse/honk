use super::*;
use crate::native_api::management::{Completion, Mutation, NodeSource};

impl Worker {
    pub(super) async fn manage(
        &mut self,
        mutation: Mutation,
        catalog: &crate::observe::catalog::Catalog,
        group_manager: &honk_outbound::group::SharedGroupManager,
        alive_set: &honk_outbound::alive::AliveDialerSet,
    ) -> Result<Completion, ApiError> {
        self.service.manage_admission()?;
        let active = self.active.read().await.clone();
        let accepted = self
            .service
            .sources
            .accepted
            .read()
            .clone()
            .ok_or_else(management::unsupported)?;
        if let Some(reason) = self.service.source_refusal(&accepted, 0) {
            return Err(management::unsupported().with_reason(reason));
        }
        let main = &accepted.update.sources[0];
        let mut edited_provider = None;
        use honk_config::parser::source_edit::{
            SubscriptionEdit, append_chain_node_source, append_node_source,
            append_subscription_source, edit_subscription_source, remove_chain_node_source,
            remove_node_source, remove_subscription_source,
        };
        let content = match &mutation {
            Mutation::CreateNode { name, source } => {
                if active.nodes.iter().any(|node| &node.name == name) {
                    return Err(management::conflict());
                }
                let (field, edit) = match source {
                    NodeSource::Link(link) => ("link", append_node_source(main, name, link)),
                    NodeSource::Hops(hops) => ("hops", append_chain_node_source(main, name, hops)),
                };
                edit.map_err(|error| {
                    management::unsupported_value(
                        error
                            .reason
                            .unwrap_or("The main source cannot hold this node declaration"),
                        json!({"resource":"/nodes","fields":["name",field]}),
                    )
                })?
            }
            Mutation::CreateProvider(input) => {
                if active
                    .subscriptions
                    .iter()
                    .any(|subscription| subscription.name == input.name)
                {
                    return Err(management::conflict());
                }
                append_subscription_source(main, &input.name, &input.url, &input.options())
                    .map_err(|error| {
                        management::unsupported_value(
                            error.reason.unwrap_or(
                                "The main source cannot hold this provider name, URL or user agent",
                            ),
                            json!({"resource":"/providers","fields":["name","url","user_agent"]}),
                        )
                    })?
            }
            Mutation::DeleteNode(id) => {
                let node = uuid::Uuid::parse_str(id)
                    .ok()
                    .and_then(|id| active.nodes.iter().find(|node| node.id == id));
                let Some(node) = node else {
                    return Ok(Completion::Deleted(0));
                };
                if node.subscription_id.is_some()
                    || matches!(
                        node.protocol(),
                        honk_config::types::NodeProtocol::Direct
                            | honk_config::types::NodeProtocol::Block
                    )
                {
                    return Err(management::unsupported());
                }
                let content = match node.chain_hops() {
                    Some(hops) => remove_chain_node_source(main, &node.name, hops),
                    None => remove_node_source(main, node.id),
                }
                .map_err(|_| management::unsupported())?
                .ok_or_else(management::unsupported)?;
                let identity = catalog.snapshot();
                let groups: Vec<_> = active
                    .groups
                    .iter()
                    .filter(|group| {
                        group.final_outbound.as_ref() == Some(&node.name)
                            || group.exit.as_ref() == Some(&node.name)
                    })
                    .filter_map(|group| identity.groups.get(&group.name))
                    .collect();
                let chains: Vec<_> = active
                    .nodes
                    .iter()
                    .filter(|chain| {
                        chain
                            .resolved_chain_hops()
                            .is_some_and(|hops| hops.contains(&node.id))
                    })
                    .map(|chain| chain.id)
                    .collect();
                if !groups.is_empty() || !chains.is_empty() {
                    return Err(management::referenced(&groups, &chains));
                }
                content
            }
            Mutation::DeleteProvider(id) | Mutation::EditProvider { id, .. } => {
                if id == "inline" {
                    return Err(management::unsupported());
                }
                let subscription = uuid::Uuid::parse_str(id).ok().and_then(|id| {
                    active
                        .subscriptions
                        .iter()
                        .find(|subscription| subscription.id == id)
                });
                let Some(subscription) = subscription else {
                    if matches!(mutation, Mutation::EditProvider { .. }) {
                        return Err(crate::native_api::providers::not_found());
                    }
                    return Ok(Completion::Deleted(0));
                };
                if active.subscriptions.iter().any(|other| {
                    other.id != subscription.id
                        && crate::subscription::same_subscription_fetch_identity(
                            other,
                            subscription,
                        )
                }) {
                    return Err(management::unsupported());
                }
                if !(subscription.url.starts_with("http://")
                    || subscription.url.starts_with("https://"))
                {
                    return Err(management::unsupported());
                }
                if let Mutation::EditProvider { patch, .. } = &mutation {
                    if patch.name.as_ref().is_some_and(|name| {
                        active
                            .subscriptions
                            .iter()
                            .any(|other| other.id != subscription.id && &other.name == name)
                    }) {
                        return Err(management::conflict());
                    }
                    let options = SubscriptionEdit {
                        name: patch.name.as_deref(),
                        user_agent: patch.user_agent.as_ref().map(Option::as_deref),
                        update_interval: patch.update_interval,
                        cache: patch.cache,
                    };
                    let (content, target) =
                        edit_subscription_source(main, subscription, &active.assets, &options)
                            .map_err(|_| {
                                management::unsupported_value(
                                    "Provider declaration cannot be updated with these values",
                                    json!({"resource":"/providers","fields":["name","user_agent","update_interval","cache"]}),
                                )
                            })?
                            .ok_or_else(management::unsupported)?;
                    if active.subscriptions.iter().any(|other| {
                        other.id != subscription.id
                            && crate::subscription::same_subscription_fetch_identity(other, &target)
                    }) {
                        return Err(management::unsupported_value(
                            "Another subscription already uses this URL and user agent",
                            json!({"resource":"/providers","fields":["user_agent"]}),
                        ));
                    }
                    let had_replaced_nodes = !crate::subscription::same_subscription_fetch_identity(
                        subscription,
                        &target,
                    ) && active
                        .nodes
                        .iter()
                        .any(|node| node.subscription_id == Some(subscription.id));
                    edited_provider = Some((target, had_replaced_nodes));
                    content
                } else {
                    remove_subscription_source(main, subscription, &active.assets)
                        .map_err(|_| management::unsupported())?
                        .ok_or_else(management::unsupported)?
                }
            }
        };
        drop(active);
        let (candidate, sources, diagnostics, committed) = self
            .prepare_replace(
                &accepted.ids[&main.path],
                content,
                Precondition::Internal {
                    sha256: accepted.hashes[0].clone(),
                    revision: accepted.revision.clone(),
                },
                match &mutation {
                    Mutation::CreateProvider(input) => Some(input.name.clone()),
                    _ => None,
                },
                self.service.principal(),
            )
            .await?;
        let created = match &mutation {
            Mutation::CreateNode { name, .. } => candidate
                .nodes
                .iter()
                .find(|node| &node.name == name && node.subscription_id.is_none())
                .map(|node| ("nodes", node.id)),
            Mutation::CreateProvider(input) => candidate
                .subscriptions
                .iter()
                .find(|subscription| subscription.name == input.name)
                .map(|subscription| ("providers", subscription.id)),
            _ => None,
        };
        let deferred = created
            .filter(|(collection, _)| *collection == "providers")
            .map(|(_, id)| id);
        self.begin_record(&committed);
        let completion = self
            .activation
            .activate(ActivationRequest {
                candidate,
                sources: Some(sources),
                diagnostics,
                expected_group_revision: Some(accepted.revision),
                deferred_provider: deferred,
            })
            .await;
        let stored = self
            .record(committed, &completion)
            .await
            .map_err(|mut details| {
                details["stage"] = json!(completion::record_failure(&completion).0);
                unavailable().with_details(details)
            })?;
        completion
            .map_err(|failure| failure.management_error(stored, &self.service.instance_id))?;
        if mutation.deleting() {
            return Ok(Completion::Deleted(1));
        }
        let unavailable_resource = || {
            management::activation_error(
                "resource_unavailable",
                Some(true),
                Some(true),
                Some(true),
                None,
            )
        };
        // Capture under the publication barrier before the queue can delete this resource.
        let active = self.active.read().await;
        let edited = edited_provider.as_ref().and_then(|(target, _)| {
            active
                .subscriptions
                .iter()
                .find(|row| {
                    row.name == target.name
                        && crate::subscription::same_subscription_fetch_identity(row, target)
                })
                .map(|row| ("providers", row.id))
        });
        let (collection, id) = edited.or(created).ok_or_else(unavailable_resource)?;
        let value = if collection == "nodes" {
            let secrets = self.service.secrets_with(&active);
            super::super::super::catalog::node_value(
                &active,
                &catalog.snapshot(),
                &group_manager.read(),
                alive_set,
                id,
                &secrets,
            )
        } else {
            super::super::super::providers::provider_value(
                &active,
                Some(&self.subscriptions),
                id,
                Some(&self.service),
                |name| super::super::super::geodata::group_id(catalog, name),
            )
        }
        .ok_or_else(unavailable_resource)?;
        if let Some((_, had_replaced_nodes)) = edited_provider {
            let nodes_cleared = had_replaced_nodes && value["node_count"] == 0;
            return Ok(Completion::EditedProvider {
                value,
                nodes_cleared,
            });
        }
        Ok(Completion::Created {
            collection,
            id,
            value,
        })
    }
}
