use super::*;
use crate::native_api::groups::MemberExpectation;
use crate::native_api::management::{Completion, Mutation, NodeSource};
use honk_config::parser::source_edit::{
    GroupRemovalError, SubscriptionEdit, append_chain_node_source, append_node_source,
    append_subscription_source, edit_subscription_source, remove_chain_node_source,
    remove_group_source, remove_node_source, remove_subscription_source,
};
use honk_config::subscription::Subscription;

enum Plan {
    AlreadyDeleted,
    Apply(PlannedEdit),
}

struct PlannedEdit {
    /// The accepted source `content` replaces: the main source, or a group's declaring source.
    source: usize,
    content: String,
    outcome: PlannedOutcome,
}

enum PlannedOutcome {
    CreateGroup {
        name: String,
        members: MemberExpectation,
    },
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
    CreateGroup(String),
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
            Self::CreateNode { .. }
            | Self::CreateGroup { .. }
            | Self::EditProvider { .. }
            | Self::Delete => None,
        }
    }

    fn resolve(self, candidate: &Config) -> Result<PreparedOutcome, ApiError> {
        Ok(match self {
            Self::CreateGroup { name, members } => {
                members.check(candidate, &name)?;
                PreparedOutcome::CreateGroup(name)
            }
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
        })
    }
}

impl PreparedOutcome {
    fn deferred_provider(&self) -> Option<uuid::Uuid> {
        match *self {
            Self::CreateProvider(id) => id,
            Self::CreateNode(_)
            | Self::CreateGroup(_)
            | Self::EditProvider { .. }
            | Self::Delete => None,
        }
    }
}

fn plan_manage(
    active: &Config,
    accepted: &Accepted,
    service: &ConfigService,
    identity: &crate::observe::catalog::CatalogIdentity,
    mutation: Mutation,
) -> Result<Plan, ApiError> {
    let main = &accepted.update.sources[0];
    let edit = match mutation {
        Mutation::CreateGroup(group) => {
            let (content, name, members) = group.append(main, active, identity)?;
            PlannedEdit {
                source: 0,
                content,
                outcome: PlannedOutcome::CreateGroup { name, members },
            }
        }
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
                source: 0,
                content,
                outcome: PlannedOutcome::CreateNode { name },
            }
        }
        Mutation::CreateProvider(input) => {
            management::validate_provider_route(input.route.as_deref(), active)?;
            if active
                .subscriptions
                .iter()
                .any(|subscription| subscription.name == input.name)
            {
                return Err(management::conflict());
            }
            let content = append_subscription_source(
                main,
                &input.name,
                &input.url,
                &input.options(),
            )
            .map_err(|error| {
                management::unsupported_value(
                    error
                        .reason
                        .unwrap_or("The main source cannot hold this provider declaration"),
                    json!({"resource":"/providers","fields":["name","url","user_agent","route"]}),
                )
            })?;
            PlannedEdit {
                source: 0,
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
                source: 0,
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
                source: 0,
                content,
                outcome: PlannedOutcome::Delete,
            }
        }
        Mutation::EditProvider { id, patch } => {
            management::validate_provider_route(
                patch.route.as_ref().and_then(Option::as_deref),
                active,
            )?;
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
                route: patch.route.as_ref().map(Option::as_deref),
            };
            let (content, target) =
                edit_subscription_source(main, subscription, &active.assets, &options)
                    .map_err(|_| {
                        management::unsupported_value(
                            "Provider declaration cannot be updated with these values",
                            json!({"resource":"/providers","fields":["name","user_agent","update_interval","cache","route"]}),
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
                source: 0,
                content,
                outcome: PlannedOutcome::EditProvider {
                    target: Box::new(target),
                    had_replaced_nodes,
                },
            }
        }
        Mutation::DeleteGroup { id, geodata } => {
            let Some(name) = identity
                .groups
                .iter()
                .find(|(_, value)| **value == id)
                .map(|(name, _)| name.as_str())
                .filter(|name| active.groups.iter().any(|group| group.name == *name))
            else {
                return Ok(Plan::AlreadyDeleted);
            };
            let secrets = service.secrets_with(active);
            let (source, content) = match remove_group_source(&accepted.update.sources, name) {
                Ok(Some(found)) => found,
                Ok(None) => return Err(management::group_not_source_owned()),
                Err(GroupRemovalError::DeclaredMoreThanOnce(indices)) => {
                    let sources = indices
                        .into_iter()
                        .map(|index| {
                            let path = super::super::source_path(accepted, index);
                            secrets.mask(&path.to_string_lossy()).0
                        })
                        .collect();
                    return Err(management::group_declared_more_than_once(sources));
                }
                Err(GroupRemovalError::Source(_)) => return Err(management::unsupported()),
            };
            if let Some(reason) = service.source_refusal(accepted, source) {
                return Err(management::group_read_only().with_reason(reason));
            }
            let references =
                group_references(active, geodata.as_deref(), name, &identity.groups, &secrets);
            if !references.is_empty() {
                return Err(management::group_referenced(&references));
            }
            PlannedEdit {
                source,
                content,
                outcome: PlannedOutcome::Delete,
            }
        }
    };
    Ok(Plan::Apply(edit))
}

/// Every setting that names `name` as an outbound, nested group, final,
/// default or download route. `geodata` is the stored download route, in
/// force instead of the file's when present; upstream names are masked.
fn group_references(
    active: &Config,
    geodata: Option<&crate::native_api::geodata::Sources>,
    name: &str,
    ids: &HashMap<String, String>,
    secrets: &ListenerSecrets,
) -> management::GroupReferences {
    let settings = &active.experimental.native_api;
    let stored = geodata.is_some()
        && crate::native_api::geodata::route(settings, geodata)
            == crate::native_api::geodata::Route::Group(name.to_owned());
    management::GroupReferences {
        routing_fallback: active.routing.default_outbound == name,
        routing_rules: (1..)
            .zip(&active.routing.rules)
            .filter_map(|(ordinal, rule)| (rule.outbound.as_str() == name).then_some(ordinal))
            .collect(),
        dns_upstreams: active
            .dns
            .upstream
            .iter()
            .filter(|upstream| upstream.outbound.as_deref() == Some(name))
            .map(|upstream| secrets.mask(&upstream.name).0)
            .collect(),
        groups: active
            .groups
            .iter()
            .filter(|group| {
                group.name != name
                    && (group.groups.iter().any(|nested| nested == name)
                        || group.final_outbound.as_deref() == Some(name)
                        || group.default.as_deref() == Some(name))
            })
            .filter_map(|group| ids.get(&group.name).cloned())
            .collect(),
        download_routes: [
            ("assets.route", active.assets.route == name),
            (
                "assets.geodata.route",
                settings.geodata_download_detour == name,
            ),
            ("geodata.download", stored),
            (
                "assets.ui.route",
                active.experimental.clash_api.external_ui_download_detour == name,
            ),
        ]
        .into_iter()
        .filter_map(|(path, named)| named.then_some(path))
        .collect(),
        providers: active
            .subscriptions
            .iter()
            .filter(|subscription| subscription.download_detour == name)
            .map(|subscription| subscription.id.to_string())
            .collect(),
    }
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

        alive_set: &honk_outbound::alive::AliveDialerSet,
    ) -> Result<Completion, ApiError> {
        let active = self.active.load().config.clone();
        let accepted = self.service.manage_admission()?;
        let identity = catalog.snapshot();
        let edit = match plan_manage(&active, &accepted, &self.service, &identity, mutation)? {
            Plan::AlreadyDeleted => return Ok(Completion::Deleted(0)),
            Plan::Apply(edit) => edit,
        };
        drop(active);
        self.activate_managed(accepted, edit, catalog, alive_set)
            .await
    }

    async fn activate_managed(
        &mut self,
        accepted: Accepted,
        edit: PlannedEdit,
        catalog: &crate::observe::catalog::Catalog,

        alive_set: &honk_outbound::alive::AliveDialerSet,
    ) -> Result<Completion, ApiError> {
        let source = &accepted.update.sources[edit.source];
        let ((candidate, sources, diagnostics, committed), prepared) = self
            .prepare_replace(
                &accepted.ids[&source.path],
                edit.content,
                Precondition::Internal {
                    sha256: accepted.hashes[edit.source].clone(),
                    revision: accepted.revision.clone(),
                },
                edit.outcome.new_provider(),
                self.service.principal(),
                move |candidate| edit.outcome.resolve(candidate),
            )
            .await?;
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
        self.project_managed(prepared, catalog, alive_set).await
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

        alive_set: &honk_outbound::alive::AliveDialerSet,
    ) -> Result<Completion, ApiError> {
        match outcome {
            PreparedOutcome::Delete => Ok(Completion::Deleted(1)),
            PreparedOutcome::CreateGroup(name) => {
                let current = self.active.load();
                let identity = catalog.snapshot();
                let id = identity
                    .groups
                    .get(&name)
                    .and_then(|id| uuid::Uuid::parse_str(id).ok())
                    .ok_or_else(unavailable_resource)?;
                let group = current
                    .group_manager
                    .group(&name)
                    .ok_or_else(unavailable_resource)?;
                let (value, _) = crate::native_api::catalog::group_document_value(
                    &self.service,
                    &current.group_manager,
                    group,
                    &identity,
                    alive_set,
                    crate::native_api::catalog::GroupView::Detail,
                );
                Ok(Completion::Created {
                    collection: "groups",
                    id,
                    value,
                })
            }
            PreparedOutcome::CreateNode(id) => {
                // Capture under the publication barrier before the queue can delete this resource.
                let current = self.active.load();
                let active = &current.config;
                let id = id.ok_or_else(unavailable_resource)?;
                let secrets = self.service.secrets_with(active);
                let value = super::super::super::catalog::node_value(
                    active,
                    &catalog.snapshot(),
                    &current.group_manager,
                    alive_set,
                    id,
                    &secrets,
                    false,
                )
                .ok_or_else(unavailable_resource)?;
                Ok(Completion::Created {
                    collection: "nodes",
                    id,
                    value,
                })
            }
            PreparedOutcome::CreateProvider(id) => {
                let current = self.active.load();
                let active = &current.config;
                let id = id.ok_or_else(unavailable_resource)?;
                let value = self.project_provider(active, id, catalog)?;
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
                let active = self.active.load().config.clone();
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
