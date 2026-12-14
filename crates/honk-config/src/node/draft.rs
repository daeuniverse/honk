use super::{Node, OutboundConfig};
use crate::error::DetailedConfigError;

/// An imported physical node whose dial shape has not yet been admitted or assigned an ID.
pub struct NodeDraft(pub Node);

#[derive(Debug)]
pub enum DraftError {
    Field(&'static str, &'static str),
    Invalid(DetailedConfigError),
}

impl NodeDraft {
    pub fn finish(self) -> Result<Node, DraftError> {
        self.finish_with(|_| Ok(()), std::convert::identity)
    }

    /// Source-specific restrictions supplement intrinsic admission; neither can be skipped to assign an ID.
    pub fn finish_with<E>(
        self,
        restrict: impl FnOnce(&Node) -> Result<(), E>,
        project: impl Fn(DraftError) -> E,
    ) -> Result<Node, E> {
        let mut node = self.0;
        if matches!(
            node.outbound,
            OutboundConfig::Direct | OutboundConfig::Block | OutboundConfig::Chain(_)
        ) {
            return Err(project(DraftError::Field(
                "protocol",
                "physical node import does not accept builtins or chains",
            )));
        }
        node.normalize_wireguard();
        node.normalize_stream_transport()
            .map_err(|(field, reason)| project(DraftError::Field(field, reason)))?;
        if let Some(config) = node.vless_mut() {
            config.normalize();
        }
        restrict(&node)?;
        node.validate_detailed()
            .map_err(|error| project(DraftError::Invalid(error)))?;
        node.id = node.derive_id();
        Ok(node)
    }
}
