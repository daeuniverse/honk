//! VLESS outbound handler and reusable carrier backends.

pub(crate) trait ReadyMux: crate::proxy::MuxSession {
    fn check_ready(
        self: std::sync::Arc<Self>,
    ) -> impl Future<Output = Result<(), crate::session::OpenError>> + Send {
        std::future::ready(match self.state() {
            crate::session::SessionState::Active => Ok(()),
            crate::session::SessionState::Draining => Err(crate::session::OpenError::Draining(
                anyhow::anyhow!("mux carrier is draining"),
            )),
            crate::session::SessionState::Closed => Err(crate::session::OpenError::Session(
                anyhow::anyhow!("mux carrier is closed"),
            )),
        })
    }
}

impl ReadyMux for cool::VlessCoolSession {}
pub(crate) mod cool;
pub(crate) mod decoder;
mod encryption;
mod handler;
pub(crate) mod mux;

pub use cool::{VlessXudpTransport, is_vless_source_post_admission_cancel};
pub use handler::{VLessHandler, VisionSplice};
