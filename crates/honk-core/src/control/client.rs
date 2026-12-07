//! Shared command client for state changes that must serialize with reload.

use honk_outbound::group::SelectorMember;
use honk_outbound::group::SelectorNetworks;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::sync::oneshot;

#[derive(Clone)]
pub struct ControlClient {
    pub(crate) sender: mpsc::Sender<super::ControlCommand>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub(crate) enum NativeModeTarget {
    Group { id: String },
    Node { id: String },
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeModeRequest {
    pub(crate) mode: String,
    pub(crate) target: Option<NativeModeTarget>,
}
impl From<NativeModeRequest> for ModeRequest {
    fn from(request: NativeModeRequest) -> Self {
        Self::Native(request)
    }
}

#[derive(Debug)]
pub(crate) enum ModeRequest<N = NativeModeRequest> {
    Native(N),
    ClashMode(String),
    ClashSelection(String),
}

#[derive(Debug)]
pub(crate) struct IdentitySelection {
    pub(crate) group_id: String,
    pub(crate) member_id: Option<String>,
    pub(crate) networks: SelectorNetworks,
}
impl From<IdentitySelection> for SelectionRequest {
    fn from(selection: IdentitySelection) -> Self {
        Self::Identity(selection)
    }
}

#[derive(Debug)]
pub(crate) enum SelectionRequest {
    #[cfg(feature = "clash-api")]
    Name {
        group: String,
        member: String,
    },
    Identity(IdentitySelection),
}

/// Published revision, confirmed interruption, selection authority, and (on a clear) the pinned selection.
pub(crate) type SelectionResult = (
    u64,
    bool,
    crate::observe::catalog::SelectionSource,
    Option<crate::observe::catalog::RuntimeSelection>,
);

#[derive(Clone, Copy, Debug, thiserror::Error)]
pub(crate) enum ControlError {
    #[error("resource not found")]
    NotFound,
    #[error("unsupported control value")]
    Unsupported,
    #[error("control request conflicts with the current state")]
    Conflict,
    #[error("control owner is unavailable")]
    Unavailable,
    #[error("transport interruption could not be confirmed")]
    InterruptionFailed,
}

impl
    From<(
        SelectionRequest,
        oneshot::Sender<Result<SelectionResult, ControlError>>,
    )> for super::ControlCommand
{
    fn from(
        (request, reply): (
            SelectionRequest,
            oneshot::Sender<Result<SelectionResult, ControlError>>,
        ),
    ) -> Self {
        Self::SetSelector { request, reply }
    }
}
impl
    From<(
        ModeRequest,
        oneshot::Sender<Result<crate::mode::ModeState, ControlError>>,
    )> for super::ControlCommand
{
    fn from(
        (request, reply): (
            ModeRequest,
            oneshot::Sender<Result<crate::mode::ModeState, ControlError>>,
        ),
    ) -> Self {
        Self::SetRuntimeMode { request, reply }
    }
}

impl ControlClient {
    pub async fn shutdown(&self) -> anyhow::Result<()> {
        self.sender
            .send(super::ControlCommand::Shutdown)
            .await
            .map_err(|_| anyhow::anyhow!("control command owner is unavailable"))
    }
    pub(crate) fn new(sender: mpsc::Sender<super::ControlCommand>) -> Self {
        Self { sender }
    }
}

impl super::ControlPlane {
    /// Drive mutations for an embedded engine whose caller owns ingress and shutdown.
    pub async fn serve_control_commands(&mut self) -> anyhow::Result<()> {
        let mut receiver = self
            .command_rx
            .take()
            .ok_or_else(|| anyhow::anyhow!("control command receiver is already owned"))?;
        let mut authorizations = crate::subscription::SubscriptionAuthorizations::new(
            &self.published.load().config.subscriptions,
        )?;
        let drain = Arc::clone(&self.drain_tracker);
        while let Some(command) = receiver.recv().await {
            if !self
                .dispatch_control_command(command, &drain, &mut authorizations)
                .await
            {
                break;
            }
        }
        Ok(())
    }
    pub(super) async fn apply_selector_request(
        &self,
        request: SelectionRequest,
    ) -> Result<SelectionResult, ControlError> {
        let _reload = self.reload_lock.lock().await;
        if self.native.is_some() {
            match self.phase.as_ref().map(|phase| *phase.borrow()) {
                Some(phase) if phase.serves_management() && self.is_datapath_healthy() => {}
                _ => return Err(ControlError::Unavailable),
            }
        }
        let current = self.published.load();
        let config = &current.config;
        let manager = &current.group_manager;
        let (name, member, networks) = match request {
            #[cfg(feature = "clash-api")]
            SelectionRequest::Name { group, member } => {
                let selected = manager
                    .selector_member_by_name(&group, &member)
                    .map_err(selection_error)?;
                (group, Some(selected), SelectorNetworks::Both)
            }
            SelectionRequest::Identity(IdentitySelection {
                group_id,
                member_id,
                networks,
            }) => {
                let catalog = self.native_catalog()?;
                let name = native_group_name(&catalog, &group_id)?;
                let selected = member_id
                    .map(|id| {
                        manager
                            .group_members(&name)
                            .find_map(|member| match member {
                                honk_outbound::group::GroupMember::Node(node)
                                    if node.id.to_string() == id =>
                                {
                                    Some(SelectorMember::Node(node.id))
                                }
                                honk_outbound::group::GroupMember::Group(group)
                                    if catalog.groups.get(&group.name) == Some(&id) =>
                                {
                                    Some(SelectorMember::Group(group.name.clone()))
                                }
                                _ => None,
                            })
                            .ok_or(ControlError::Unsupported)
                    })
                    .transpose()?;
                (name, selected, networks)
            }
        };
        let group = config
            .groups
            .iter()
            .rev()
            .find(|group| group.name == name)
            .ok_or(ControlError::NotFound)?;
        let group_id = if let Some(native) = &self.native {
            native
                .catalog
                .snapshot()
                .groups
                .get(&name)
                .cloned()
                .ok_or(ControlError::NotFound)?
        } else {
            group.id.to_string()
        };
        let mut selected = Vec::new();
        if group.interrupt_connections {
            for (network, label) in [
                (honk_outbound::group::SelectionNetwork::Tcp, "tcp"),
                (honk_outbound::group::SelectionNetwork::Udp, "udp"),
            ] {
                if networks.contains(network) {
                    selected.push((
                        network,
                        self.connection_tracker
                            .snapshot_group(&group_id, Some(label)),
                    ));
                }
            }
        }
        let overridden = group.policy != honk_config::group::GroupPolicy::Selector;
        let update = match &member {
            Some(member) if overridden => manager.publish_override(&name, member, networks),
            Some(member) => manager.publish_selector_choice(&name, member, networks),
            None => manager.clear_override(&name, networks),
        }
        .map_err(selection_error)?;
        let revision = update.revision;
        let selection = match (&member, &self.native) {
            (None, Some(native)) => Some(crate::observe::catalog::runtime_selection(
                manager,
                &native.catalog.snapshot(),
                &name,
            )),
            _ => None,
        };
        let changed = update.changed_networks.clone();
        update.run_callbacks_without_interrupt();
        use futures::StreamExt;
        let mut pending: futures::stream::FuturesUnordered<_> = selected
            .into_iter()
            .filter(|(network, _)| changed.contains(network))
            .flat_map(|(_, connections)| connections)
            .map(|connection| self.connection_tracker.start_close(connection).wait())
            .collect();
        // Exact close requests retain their owners; no publication lock belongs
        // to a downstream transport/CQ acknowledgement.
        drop(_reload);
        let mut interrupted = false;
        let mut uncertain = false;
        while let Some(outcome) = pending.next().await {
            match outcome {
                crate::connection_tracker::CloseOutcome::Closed => {
                    interrupted = true;
                }
                crate::connection_tracker::CloseOutcome::Gone => {}
                _ => uncertain = true,
            }
        }
        if uncertain {
            return Err(ControlError::InterruptionFailed);
        }
        use crate::observe::catalog::SelectionSource;
        Ok((
            revision,
            interrupted,
            if overridden {
                SelectionSource::Override
            } else {
                SelectionSource::Runtime
            },
            selection,
        ))
    }

    fn native_catalog(
        &self,
    ) -> Result<Arc<crate::observe::catalog::CatalogIdentity>, ControlError> {
        Ok(self
            .native
            .as_ref()
            .ok_or(ControlError::Unavailable)?
            .catalog
            .snapshot())
    }
}

fn native_group_name(
    catalog: &crate::observe::catalog::CatalogIdentity,
    group_id: &str,
) -> Result<String, ControlError> {
    catalog
        .group_name(group_id)
        .map(str::to_owned)
        .ok_or(ControlError::NotFound)
}

fn selection_error(error: honk_outbound::group::SelectorError) -> ControlError {
    match error {
        honk_outbound::group::SelectorError::GroupNotFound => ControlError::NotFound,
        honk_outbound::group::SelectorError::RevisionExhausted => ControlError::Unavailable,
        honk_outbound::group::SelectorError::IsSelector => ControlError::Conflict,
        _ => ControlError::Unsupported,
    }
}
