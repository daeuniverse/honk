//! Shared management transports and bounded encoding. Datapath ownership stays with each command's recipient.
use crate::{
    connection_tracker::{CloseOutcome, ConnectionTracker, SelectedConnection},
    control::{
        ControlCommand,
        client::{ControlClient, ControlError, SelectionRequest, SelectionResult},
    },
};
use tokio::sync::oneshot;

/// Compact JSON length without retaining the encoded bytes.
pub(crate) fn encoded_len(
    value: &(impl serde::Serialize + ?Sized),
    limit: usize,
) -> serde_json::Result<usize> {
    use std::io;
    struct CountingWriter(usize);
    impl io::Write for CountingWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(bytes.len())
                .ok_or(io::ErrorKind::InvalidData)?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut count = CountingWriter(limit);
    serde_json::to_writer(&mut count, value)?;
    Ok(limit - count.0)
}

impl ControlClient {
    pub(crate) async fn request<Q, T>(&self, request: Q) -> Result<T, ControlError>
    where
        ControlCommand: From<(Q, oneshot::Sender<Result<T, ControlError>>)>,
    {
        let (reply, response) = oneshot::channel();
        self.sender
            .try_send((request, reply).into())
            .map_err(|_| ControlError::Unavailable)?;
        response.await.map_err(|_| ControlError::Unavailable)?
    }
    pub(crate) async fn select(
        &self,
        request: SelectionRequest,
    ) -> Result<SelectionResult, ControlError> {
        self.request(request).await
    }
}

impl ConnectionTracker {
    pub(crate) async fn close_id(&self, id: &str) -> CloseOutcome {
        let Ok(key) = uuid::Uuid::parse_str(id) else {
            return CloseOutcome::Gone;
        };
        if key
            .as_hyphenated()
            .encode_lower(&mut uuid::Uuid::encode_buffer())
            != id
        {
            return CloseOutcome::Gone;
        }
        match SelectedConnection::try_from((self, key)) {
            Ok(selected) => self.close_selected(selected).await,
            Err(gone) => gone,
        }
    }

    pub(crate) async fn close_selected(&self, selected: SelectedConnection) -> CloseOutcome {
        self.start_close(selected).wait().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::client::IdentitySelection;
    use honk_outbound::group::SelectorNetworks;
    #[tokio::test]
    async fn saturated_and_cancelled_selector_requests_are_unavailable() {
        let (tx, mut commands) = tokio::sync::mpsc::channel(1);
        let client = ControlClient::new(tx.clone());
        let request = || {
            IdentitySelection {
                group_id: "group".into(),
                member_id: None,
                networks: SelectorNetworks::Both,
            }
            .into()
        };
        tx.send(ControlCommand::NetworkChanged).await.unwrap();
        assert!(matches!(
            client.select(request()).await,
            Err(ControlError::Unavailable)
        ));
        assert!(matches!(
            commands.recv().await,
            Some(ControlCommand::NetworkChanged)
        ));
        let mut response = std::pin::pin!(client.select(request()));
        assert!(futures::poll!(response.as_mut()).is_pending());
        let Some(ControlCommand::SetSelector { reply, .. }) = commands.recv().await else {
            panic!("selector command missing")
        };
        drop(reply);
        assert!(matches!(response.await, Err(ControlError::Unavailable)));
    }
}
