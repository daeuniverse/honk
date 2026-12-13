use super::{PnameSupportCell, PolicyBackend, mock::MockEbpfBackend, userspace::UserspaceBackend};
use honk_config::{Config, datapath::DatapathConfig};

use std::sync::{Arc, atomic::AtomicBool};
use tracing::info;

pub(crate) struct StartedBackend {
    pub(crate) policy: Box<dyn PolicyBackend>,
    #[cfg(feature = "legacy-tc")]
    pub(crate) interfaces: Option<(crate::daens::Dae0Guard, super::real::InterfaceHandoff)>,
}

#[cfg(feature = "legacy-tc")]
fn attach_daens_programs(policy: &mut impl super::EbpfBackend) -> anyhow::Result<()> {
    policy.attach_sk_lookup()?;
    info!("tproxy_sk_lookup attached in daens");
    policy.attach_dae0peer_ingress()
}

pub(crate) async fn start_backend(
    cli: &crate::Cli,
    config: &Config,
    _degradations: &crate::degradations::Degradations,
    admission: &Arc<AtomicBool>,
    pname: &PnameSupportCell,
) -> anyhow::Result<StartedBackend> {
    let packet = matches!(
        config.datapath,
        Some(DatapathConfig::Xdp(_) | DatapathConfig::Tun(_))
    );
    #[cfg(feature = "legacy-tc")]
    if !packet && !cli.mock_ebpf {
        // The object uses the real ifindex; attach host ingress before moving its peer.
        let (guard, dae0) = crate::daens::create_dae0_link()?;
        info!(
            "dae0 link created before eBPF load (ifindex={})",
            dae0.ifindex()
        );
        let object = match &cli.bpf_object {
            Some(path) => {
                info!("Loading real eBPF backend from {}", path.display());
                Some(std::fs::read(path).map_err(|e| {
                    anyhow::anyhow!("failed to read eBPF object file {}: {}", path.display(), e)
                })?)
            }
            None => {
                info!("Loading real eBPF backend from built-in object");
                None
            }
        };
        let (mut policy, handoff) = super::real::start_interfaces(
            object.as_deref().unwrap_or(crate::DEFAULT_BPF_OBJECT),
            &cli.bpf_pin_root,
            config.global.tproxy_port,
            &dae0,
            &config.global.lan_interface,
            &config.global.wan_interface,
            _degradations,
            super::interface::read_topology,
        )
        .await?;
        use super::EbpfBackend;
        policy.attach_dae0_programs()?;
        info!("dae0 programs attached");
        crate::daens::setup_daens_namespace(config.global.tproxy_mark, config.global.tproxy_port)?;
        info!("dae0peer moved to daens netns");
        attach_daens_programs(&mut policy)?;
        info!(
            "Using eBPF TC redirect datapath (tproxy_mark=0x{:x})",
            config.global.tproxy_mark
        );
        return Ok(StartedBackend {
            policy: Box::new(policy),
            interfaces: Some((guard, handoff)),
        });
    }
    let policy: Box<dyn PolicyBackend> = match packet {
        true => Box::new(UserspaceBackend::new(
            Arc::clone(admission),
            Arc::clone(pname),
        )),
        false if crate::PACKET_ONLY => anyhow::bail!(crate::TC_BUILD_ERROR),
        false => {
            if cli.mock_ebpf {
                info!("Using mock eBPF backend");
            } else {
                info!("eBPF feature not compiled in, using mock backend");
            }
            info!("Skipping real interface binding (mock mode)");
            info!("Skipping eBPF datapath setup (mock mode)");
            Box::new(MockEbpfBackend::new())
        }
    };
    Ok(StartedBackend {
        policy,
        #[cfg(feature = "legacy-tc")]
        interfaces: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ebpf::{DatapathKind, PnameSupport};
    use clap::Parser;

    #[cfg(feature = "legacy-tc")]
    #[test]
    fn tc_requires_both_daens_hooks() {
        let mut policy = MockEbpfBackend::new();
        attach_daens_programs(&mut policy).unwrap();
        assert_eq!(policy.daens_hooks, ["sk_lookup", "dae0peer_ingress"]);

        let mut policy = MockEbpfBackend::new();
        policy.fail_peer_ingress = true;
        assert!(attach_daens_programs(&mut policy).is_err());
    }

    #[tokio::test]
    async fn packet_backends_start_closed_without_tc_authority() -> anyhow::Result<()> {
        let degradations = Default::default();
        let cli = crate::Cli::parse_from(["honk-core"]);
        for body in [
            "xdp { wan: eth0 }",
            "tun { name: honk0\naddress4: 192.0.2.1/32\ntable: 202\nrule_priority: 10000\ncapture { 0.0.0.0/0 } }",
        ] {
            let config = honk_config::parser::parse_dae_config(&format!("datapath {{ {body} }}"))?;
            let admission = Arc::new(AtomicBool::new(true));
            let pname = Arc::new(parking_lot::RwLock::new(PnameSupport::HostFull));
            let started = start_backend(&cli, &config, &degradations, &admission, &pname).await?;
            let facts = started.policy.observe_datapath();
            assert_eq!(facts.kind, DatapathKind::PacketUserspace);
            assert_eq!(facts.admission, Some(false));
            assert!(started.policy.tc().is_err());
        }
        Ok(())
    }
}
