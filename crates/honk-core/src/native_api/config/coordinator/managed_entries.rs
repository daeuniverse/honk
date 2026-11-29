use super::*;
use crate::native_api::management::{Completion, Mutation, NodeSource};
use honk_config::parser::source_edit::{
    SubscriptionEdit, append_chain_node_source, append_node_source, append_subscription_source,
    edit_subscription_source, remove_chain_node_source, remove_node_source,
    remove_subscription_source,
};
use honk_config::subscription::Subscription;

enum Plan {
    AlreadyDeleted,
    Apply(PlannedEdit),
}

struct PlannedEdit {
    content: String,
    outcome: PlannedOutcome,
}

enum PlannedOutcome {
    CreateNode {
        name: String,
    },
    CreateProvider {
        name: String,
    },
    EditProvider {
        target: Box<Subscription>,
        had_replaced_nodes: bool,
    },
    Delete,
}

enum PreparedOutcome {
    CreateNode(Option<uuid::Uuid>),
    CreateProvider(Option<uuid::Uuid>),
    EditProvider {
        target: Box<Subscription>,
        had_replaced_nodes: bool,
    },
    Delete,
}

impl PlannedOutcome {
    fn new_provider(&self) -> Option<String> {
        match self {
            Self::CreateProvider { name } => Some(name.clone()),
            Self::CreateNode { .. } | Self::EditProvider { .. } | Self::Delete => None,
        }
    }

    fn resolve(self, candidate: &Config) -> PreparedOutcome {
        match self {
            Self::CreateNode { name } => PreparedOutcome::CreateNode(
                candidate
                    .nodes
                    .iter()
                    .find(|node| node.name == name && node.subscription_id.is_none())
                    .map(|node| node.id),
            ),
            Self::CreateProvider { name } => PreparedOutcome::CreateProvider(
                candidate
                    .subscriptions
                    .iter()
                    .find(|subscription| subscription.name == name)
                    .map(|subscription| subscription.id),
            ),
            Self::EditProvider {
                target,
                had_replaced_nodes,
            } => PreparedOutcome::EditProvider {
                target,
                had_replaced_nodes,
            },
            Self::Delete => PreparedOutcome::Delete,
        }
    }
}

impl PreparedOutcome {
    fn deferred_provider(&self) -> Option<uuid::Uuid> {
        match *self {
            Self::CreateProvider(id) => id,
            Self::CreateNode(_) | Self::EditProvider { .. } | Self::Delete => None,
        }
    }
}

fn plan_manage(
    active: &Config,
    main: &SourceSnapshot,
    catalog: &crate::observe::catalog::Catalog,
    mutation: Mutation,
) -> Result<Plan, ApiError> {
    let edit = match mutation {
        Mutation::CreateNode { name, source } => {
            if active.nodes.iter().any(|node| node.name == name) {
                return Err(management::conflict());
            }
            let (field, edit) = match &source {
                NodeSource::Link(link) => ("link", append_node_source(main, &name, link)),
                NodeSource::Hops(hops) => ("hops", append_chain_node_source(main, &name, hops)),
            };
            let content = edit.map_err(|error| {
                management::unsupported_value(
                    error
                        .reason
                        .unwrap_or("The main source cannot hold this node declaration"),
                    json!({"resource":"/nodes","fields":["name",field]}),
                )
            })?;
            PlannedEdit {
                content,
                outcome: PlannedOutcome::CreateNode { name },
            }
        }
        Mutation::CreateProvider(input) => {
            if active
                .subscriptions
                .iter()
                .any(|subscription| subscription.name == input.name)
            {
                return Err(management::conflict());
            }
            let content =
                append_subscription_source(main, &input.name, &input.url, &input.options())
                    .map_err(|error| {
                        management::unsupported_value(
                            error.reason.unwrap_or(
                                "The main source cannot hold this provider name, URL or user agent",
                            ),
                            json!({"resource":"/providers","fields":["name","url","user_agent"]}),
                        )
                    })?;
            PlannedEdit {
                content,
                outcome: PlannedOutcome::CreateProvider { name: input.name },
            }
        }
        Mutation::DeleteNode(id) => {
            let Some(node) = uuid::Uuid::parse_str(&id)
                .ok()
                .and_then(|id| active.nodes.iter().find(|node| node.id == id))
            else {
                return Ok(Plan::AlreadyDeleted);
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
            PlannedEdit {
                content,
                outcome: PlannedOutcome::Delete,
            }
        }
        Mutation::DeleteProvider(id) => {
            let Some(subscription) = editable_subscription(active, &id)? else {
                return Ok(Plan::AlreadyDeleted);
            };
            let content = remove_subscription_source(main, subscription, &active.assets)
                .map_err(|_| management::unsupported())?
                .ok_or_else(management::unsupported)?;
            PlannedEdit {
                content,
                outcome: PlannedOutcome::Delete,
            }
        }
        Mutation::EditProvider { id, patch } => {
            let Some(subscription) = editable_subscription(active, &id)? else {
                return Err(crate::native_api::providers::not_found());
            };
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
            let had_replaced_nodes =
                !crate::subscription::same_subscription_fetch_identity(subscription, &target)
                    && active
                        .nodes
                        .iter()
                        .any(|node| node.subscription_id == Some(subscription.id));
            PlannedEdit {
                content,
                outcome: PlannedOutcome::EditProvider {
                    target: Box::new(target),
                    had_replaced_nodes,
                },
            }
        }
    };
    Ok(Plan::Apply(edit))
}

fn editable_subscription<'a>(
    active: &'a Config,
    id: &str,
) -> Result<Option<&'a Subscription>, ApiError> {
    if id == "inline" {
        return Err(management::unsupported());
    }
    let Some(subscription) = uuid::Uuid::parse_str(id).ok().and_then(|id| {
        active
            .subscriptions
            .iter()
            .find(|subscription| subscription.id == id)
    }) else {
        return Ok(None);
    };
    if active.subscriptions.iter().any(|other| {
        other.id != subscription.id
            && crate::subscription::same_subscription_fetch_identity(other, subscription)
    }) {
        return Err(management::unsupported());
    }
    if !(subscription.url.starts_with("http://") || subscription.url.starts_with("https://")) {
        return Err(management::unsupported());
    }
    Ok(Some(subscription))
}

fn unavailable_resource() -> ApiError {
    management::activation_error(
        "resource_unavailable",
        Some(true),
        Some(true),
        Some(true),
        None,
    )
}

impl Worker {
    pub(super) async fn manage(
        &mut self,
        mutation: Mutation,
        catalog: &crate::observe::catalog::Catalog,
        group_manager: &honk_outbound::group::SharedGroupManager,
        alive_set: &honk_outbound::alive::AliveDialerSet,
    ) -> Result<Completion, ApiError> {
        let active = self.active.read().await.clone();
        let accepted = self.service.manage_admission()?;
        let edit = match plan_manage(&active, &accepted.update.sources[0], catalog, mutation)? {
            Plan::AlreadyDeleted => return Ok(Completion::Deleted(0)),
            Plan::Apply(edit) => edit,
        };
        drop(active);
        self.activate_managed(accepted, edit, catalog, group_manager, alive_set)
            .await
    }

    async fn activate_managed(
        &mut self,
        accepted: Accepted,
        edit: PlannedEdit,
        catalog: &crate::observe::catalog::Catalog,
        group_manager: &honk_outbound::group::SharedGroupManager,
        alive_set: &honk_outbound::alive::AliveDialerSet,
    ) -> Result<Completion, ApiError> {
        let main = &accepted.update.sources[0];
        let (candidate, sources, diagnostics, committed) = self
            .prepare_replace(
                &accepted.ids[&main.path],
                edit.content,
                Precondition::Internal {
                    sha256: accepted.hashes[0].clone(),
                    revision: accepted.revision.clone(),
                },
                edit.outcome.new_provider(),
                self.service.principal(),
            )
            .await?;
        let prepared = edit.outcome.resolve(&candidate);
        let deferred = prepared.deferred_provider();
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
        self.project_managed(prepared, catalog, group_manager, alive_set)
            .await
    }

    fn project_provider(
        &self,
        active: &Config,
        id: uuid::Uuid,
        catalog: &crate::observe::catalog::Catalog,
    ) -> Result<Value, ApiError> {
        super::super::super::providers::provider_value(
            active,
            Some(&self.subscriptions),
            id,
            Some(&self.service),
            |name| super::super::super::geodata::group_id(catalog, name),
        )
        .ok_or_else(unavailable_resource)
    }

    async fn project_managed(
        &self,
        outcome: PreparedOutcome,
        catalog: &crate::observe::catalog::Catalog,
        group_manager: &honk_outbound::group::SharedGroupManager,
        alive_set: &honk_outbound::alive::AliveDialerSet,
    ) -> Result<Completion, ApiError> {
        match outcome {
            PreparedOutcome::Delete => Ok(Completion::Deleted(1)),
            PreparedOutcome::CreateNode(id) => {
                // Capture under the publication barrier before the queue can delete this resource.
                let active = self.active.read().await;
                let id = id.ok_or_else(unavailable_resource)?;
                let secrets = self.service.secrets_with(&active);
                let value = super::super::super::catalog::node_value(
                    &active,
                    &catalog.snapshot(),
                    &group_manager.read(),
                    alive_set,
                    id,
                    &secrets,
                )
                .ok_or_else(unavailable_resource)?;
                Ok(Completion::Created {
                    collection: "nodes",
                    id,
                    value,
                })
            }
            PreparedOutcome::CreateProvider(id) => {
                let active = self.active.read().await;
                let id = id.ok_or_else(unavailable_resource)?;
                let value = self.project_provider(&active, id, catalog)?;
                Ok(Completion::Created {
                    collection: "providers",
                    id,
                    value,
                })
            }
            PreparedOutcome::EditProvider {
                target,
                had_replaced_nodes,
            } => {
                let active = self.active.read().await;
                let id = active
                    .subscriptions
                    .iter()
                    .find(|row| {
                        row.name == target.name
                            && crate::subscription::same_subscription_fetch_identity(row, &target)
                    })
                    .map(|row| row.id)
                    .ok_or_else(unavailable_resource)?;
                let value = self.project_provider(&active, id, catalog)?;
                let nodes_cleared = had_replaced_nodes && value["node_count"] == 0;
                Ok(Completion::EditedProvider {
                    value,
                    nodes_cleared,
                })
            }
        }
    }
}
