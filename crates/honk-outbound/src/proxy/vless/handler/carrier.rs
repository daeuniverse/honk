use honk_config::node::{Node, VlessTcpPath};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpStream;

use super::stream::start;
use super::{CMD_TCP, VLessHandler};
use crate::proxy::{AsyncReadWrite, ProxyStream, TunnelDialOptions, TunnelUnsupported};

impl VLessHandler {
    /// Build the connected stream for a dial. Encrypted Vision keeps the
    /// concrete `EncryptedStream` through response and Vision wrapping so
    /// Direct bypasses only AEAD while its boxed outer transport stays intact.
    /// Unencrypted raw TCP/TLS keeps its concrete type for the existing raw switch.
    async fn dial_carrier(
        &self,
        node: &Node,
        uuid: [u8; 16],
        header: Vec<u8>,
        tcp: Option<TcpStream>,
        connect_timeout: std::time::Duration,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
        let vless = node.vless().unwrap();
        let vision = vless.is_vision().then_some(uuid);
        let encryption = self.encryption_config(node)?;
        if node.is_xhttp() {
            let stream =
                crate::proxy::transport::wrap_transport(node, tcp, connect_timeout).await?;
            return start_boxed(encryption, stream, &header, vision).await;
        }
        if encryption.is_none()
            && vision.is_some()
            && matches!(vless.transport.transport.as_str(), "" | "tcp")
        {
            let stream: Box<dyn AsyncReadWrite> =
                match crate::proxy::transport::maybe_tls_wrap_concrete(node, tcp, connect_timeout)
                    .await?
                {
                    crate::proxy::transport::MaybeTls::Tls(tls) => {
                        if tls.ssl().version2() != Some(boring::ssl::SslVersion::TLS1_3) {
                            anyhow::bail!("VLESS Vision requires negotiated TLS 1.3");
                        }
                        start(tls, &header, vision).await?
                    }
                    crate::proxy::transport::MaybeTls::Plain(_) => {
                        anyhow::bail!("unencrypted VLESS Vision requires TLS or REALITY");
                    }
                };
            return Ok(match permit {
                Some(permit) => Box::new(crate::proxy::RuntimeOwnedIo {
                    inner: stream,
                    _owner: permit,
                }),
                None => stream,
            });
        }

        let stream = crate::proxy::transport::maybe_tls_wrap(node, tcp, connect_timeout).await?;
        let stream: Box<dyn AsyncReadWrite> = match permit {
            Some(permit) => Box::new(crate::proxy::RuntimeOwnedIo {
                inner: stream,
                _owner: permit,
            }),
            None => stream,
        };
        let stream = crate::proxy::transport::wrap_after_tls(node, stream).await?;
        start_boxed(encryption, stream, &header, vision).await
    }

    pub(super) async fn dial_base(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        tcp: Option<TcpStream>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        let vless = node.vless().unwrap();
        let uuid = Self::parse_uuid(vless.uuid.as_deref().unwrap_or(""))?;
        let header = Self::build_request_header(
            &uuid,
            CMD_TCP,
            Some(target),
            target_domain,
            vless.wire_flow(),
        )?;
        let stream = self
            .dial_carrier(node, uuid, header, tcp, connect_timeout, None)
            .await?;
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TargetRequestSent,
        );
        Ok(ProxyStream {
            stream,
            target_addr: target,
            target_domain: target_domain.map(str::to_string),
        })
    }

    /// Vision needs this hop's own TLS socket. Tunnels refuse VLESS Encryption and TCP mux
    /// (H2 or Cool). UDP-only mux keeps the plain TCP request over `carrier`.
    pub(super) async fn dial_tunneled(
        &self,
        node: &Node,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<ProxyStream> {
        let vless = node.vless().unwrap();
        if vless.is_vision() {
            return Err(TunnelUnsupported("vless vision").into());
        }
        if vless.is_encrypted() {
            return Err(TunnelUnsupported("vless encryption").into());
        }
        if vless.tcp_path() != VlessTcpPath::Direct {
            return Err(TunnelUnsupported("vless mux").into());
        }
        let stream =
            Self::start_tunneled(node, carrier, CMD_TCP, target, target_domain, options).await?;
        Ok(ProxyStream {
            stream,
            target_addr: target,
            target_domain: target_domain.map(str::to_string),
        })
    }

    /// Sends a plain VLESS request with `command` over a tunneled `carrier`.
    pub(super) async fn start_tunneled(
        node: &Node,
        carrier: Box<dyn AsyncReadWrite>,
        command: u8,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
        let vless = node.vless().unwrap();
        let uuid = Self::parse_uuid(vless.uuid.as_deref().unwrap_or(""))?;
        let header = Self::build_request_header(
            &uuid,
            command,
            Some(target),
            target_domain,
            vless.wire_flow(),
        )?;
        let stream = crate::proxy::transport::wrap_tunnel(node, carrier, options).await?;
        let stream = start(stream, &header, None).await?;
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TargetRequestSent,
        );
        Ok(stream)
    }

    pub(super) async fn prepare_retained_carrier(
        &self,
        runtime: &Arc<crate::runtime::NodeRuntime>,
        uuid: [u8; 16],
        header: Vec<u8>,
        timeout: std::time::Duration,
    ) -> anyhow::Result<(
        Box<dyn AsyncReadWrite>,
        crate::proxy::transport::TransportPreparation,
    )> {
        if runtime.xhttp.is_none() {
            let permit = runtime.acquire_vless_carrier()?;
            let stream = runtime
                .scope_tasks(runtime.transport_quality().scope(self.dial_carrier(
                    &runtime.node,
                    uuid,
                    header,
                    None,
                    timeout,
                    Some(permit),
                )))
                .await?;
            return Ok((
                stream,
                crate::proxy::transport::TransportPreparation::none(),
            ));
        }
        runtime
            .scope_tasks(runtime.transport_quality().scope(async {
                let (stream, preparation) =
                    crate::proxy::transport::prepare_transport_runtime(runtime, None, timeout)
                        .await?;
                let vision = runtime.node.vless().unwrap().is_vision().then_some(uuid);
                let encryption = self.encryption_config(&runtime.node)?;
                Ok((
                    start_boxed(encryption, stream, &header, vision).await?,
                    preparation,
                ))
            }))
            .await
    }

    pub(super) async fn prepare_retained_base(
        &self,
        runtime: &Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<(ProxyStream, crate::proxy::transport::TransportPreparation)> {
        let vless = runtime.node.vless().unwrap();
        let uuid = Self::parse_uuid(vless.uuid.as_deref().unwrap_or(""))?;
        let header = Self::build_request_header(
            &uuid,
            CMD_TCP,
            Some(target),
            target_domain,
            vless.wire_flow(),
        )?;
        let (stream, preparation) = self
            .prepare_retained_carrier(runtime, uuid, header, connect_timeout)
            .await?;
        Ok((
            ProxyStream {
                stream,
                target_addr: target,
                target_domain: target_domain.map(str::to_string),
            },
            preparation,
        ))
    }

    pub(super) async fn prepare_retained_mux_carrier(
        &self,
        runtime: &Arc<crate::runtime::NodeRuntime>,
        timeout: std::time::Duration,
    ) -> anyhow::Result<(
        Box<dyn AsyncReadWrite>,
        crate::proxy::transport::TransportPreparation,
    )> {
        let vless = runtime.node.vless().unwrap();
        let uuid = Self::parse_uuid(vless.uuid.as_deref().unwrap_or(""))?;
        let header = Self::build_request_header(
            &uuid,
            crate::proxy::vless::cool::VLESS_MUX_COMMAND,
            None,
            None,
            vless.wire_flow(),
        )?;
        self.prepare_retained_carrier(runtime, uuid, header, timeout)
            .await
    }
}

/// Completes the VLESS request on a boxed carrier, layering the configured
/// encryption underneath so every outer transport shares one completion path.
async fn start_boxed(
    encryption: Option<Arc<crate::proxy::vless::encryption::ClientConfig>>,
    stream: Box<dyn AsyncReadWrite>,
    header: &[u8],
    vision: Option<[u8; 16]>,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    Ok(match encryption {
        Some(config) => start(config.connect(stream).await?, header, vision).await?,
        None => start(stream, header, vision).await?,
    })
}
