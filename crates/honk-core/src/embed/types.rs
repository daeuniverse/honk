use honk_config::{
    diagnostic::DetailedDiagnostic,
    error::{DetailedConfigError, ErrorCategory},
};
use serde::Serialize;
use std::{
    net::{IpAddr, SocketAddr},
    os::fd::OwnedFd,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

#[derive(Default, Clone)]
pub struct ThreadHooks {
    pub on_start: Option<Arc<dyn Fn() + Send + Sync>>,
    pub on_stop: Option<Arc<dyn Fn() + Send + Sync>>,
}
pub(crate) struct ThreadExit<'a>(&'a ThreadHooks);
impl ThreadHooks {
    pub(crate) fn enter(&self) -> ThreadExit<'_> {
        if let Some(f) = &self.on_start {
            f();
        }
        ThreadExit(self)
    }
}
impl Drop for ThreadExit<'_> {
    fn drop(&mut self) {
        if let Some(f) = &self.0.on_stop {
            f();
        }
    }
}

pub struct EmbedLogging {
    pub log_file: Option<PathBuf>,
    pub file_max_bytes: u64,
    pub initial_level: Option<String>,
    pub extra_layer:
        Option<Box<dyn tracing_subscriber::Layer<tracing_subscriber::Registry> + Send + Sync>>,
}
impl Default for EmbedLogging {
    fn default() -> Self {
        Self {
            log_file: None,
            file_max_bytes: 2 << 20,
            initial_level: None,
            extra_layer: None,
        }
    }
}
pub struct EmbedOptions {
    pub data_dir: PathBuf,
    pub initial_config: PathBuf,
    pub fallback_dns: Vec<SocketAddr>,
    /// Blocking underlying-network lookup, including startup and standby downloads.
    /// An error or empty answer is final: no system or fallback DNS retry.
    pub network_resolver: Option<super::NetworkResolver>,
    pub worker_threads: usize,
    pub max_blocking_threads: usize,
    pub thread_hooks: ThreadHooks,
    pub logging: EmbedLogging,
    pub tun_memory_budget_bytes: usize,
    /// Exact pool slots. Startup fails if the FD or tunnel budget cannot fund them.
    /// Live drivers and buffers still depend on available credit.
    pub max_udp_endpoints: usize,
    /// Nonzero wait for the first delivered reply (10s with `new`).
    pub udp_unreplied_timeout: Duration,
    /// Nonzero wait after each delivered reply (30s with `new`). Uploads do not renew it.
    pub udp_replied_timeout: Duration,
}
impl EmbedOptions {
    pub fn new(data_dir: impl Into<PathBuf>, initial_config: impl Into<PathBuf>) -> Self {
        let data_dir = data_dir.into();
        Self {
            logging: EmbedLogging {
                log_file: Some(data_dir.join("logs/honk.log")),
                ..Default::default()
            },
            data_dir,
            initial_config: initial_config.into(),
            fallback_dns: Vec::new(),
            network_resolver: None,
            worker_threads: 2,
            max_blocking_threads: 16,
            thread_hooks: ThreadHooks::default(),
            tun_memory_budget_bytes: 24 << 20,
            max_udp_endpoints: 256,
            udp_unreplied_timeout: Duration::from_secs(10),
            udp_replied_timeout: Duration::from_secs(30),
        }
    }

    pub(super) fn canonicalize_paths(&mut self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.data_dir)?;
        self.data_dir = self.data_dir.canonicalize()?;
        // Once imported, a database revision does not need the seed file to exist.
        self.initial_config = honk_config::paths::canonicalize_existing_prefix(
            &std::path::absolute(&self.initial_config)?,
        )?;
        Ok(())
    }
}

/// Source of an unexpected exit of an activated bare TUN worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelExitCode {
    ReadError,
    WriteError,
    Eof,
    EndpointClosed,
    OwnerDropped,
    WorkerPanic,
    /// An error outside the TUN read/write path, e.g. endpoint admission.
    WorkerError,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelState {
    Idle,
    Running {
        epoch: u64,
    },
    Failed {
        epoch: u64,
        reason: String,
        code: TunnelExitCode,
        /// Original OS error number, if the failing operation supplied one.
        os_errno: Option<i32>,
    },
}

/// The packet worker exited with an error, but the plane, capture budget and flushes are clean.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct WorkerExited(pub anyhow::Error);

pub struct TunnelConfig {
    pub tun_fd: OwnedFd,
    pub mtu: u16,
    pub protector: Arc<dyn honk_outbound::util::SocketProtector>,
    pub fallback_dns: Vec<SocketAddr>,
    /// Override the engine resolver for this capture. None inherits the engine default.
    pub network_resolver: Option<super::NetworkResolver>,
    /// Return NODATA for client AAAA, resolve outbound names as IPv4 only,
    /// and refuse physical IPv6 sockets until the tunnel retires.
    pub disable_ipv6: bool,
    /// Virtual TUN DNS server IPs (e.g., Android `172.19.0.2`). `AppDirect` queries
    /// to port 53 on these IPs forward raw wire DNS directly to active `fallback_dns`
    /// over `SocketPurpose::AppDirect`; non-53 ports to these IPs are refused locally.
    pub virtual_dns_ips: Vec<IpAddr>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EmbedDiagnostic {
    pub code: String,
    pub category: String,
    pub message: String,
    pub file: Option<PathBuf>,
    pub line: Option<usize>,
    pub column: Option<usize>,
    pub hint: Option<String>,
}
impl EmbedDiagnostic {
    pub(crate) fn new(d: &DetailedDiagnostic, category: &str) -> Self {
        Self {
            code: d.code.into(),
            category: category.into(),
            message: d.message.into(),
            file: d
                .source
                .sources()
                .metadata()
                .get(d.source.index())
                .and_then(|m| m.path.as_deref())
                .and_then(Path::file_name)
                .map(PathBuf::from),
            line: d.line,
            column: d.byte_column,
            hint: None,
        }
    }
}
#[derive(Debug, Clone, Serialize, thiserror::Error)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[error("{summary}")]
pub enum EmbedStartError {
    ConfigInvalid {
        revision: Option<i64>,
        summary: String,
        diagnostics: Vec<EmbedDiagnostic>,
    },
    UnsupportedFeature {
        summary: String,
        setting: Option<String>,
    },
    ResourceBudget {
        summary: String,
        requested_bytes: Option<usize>,
        limit_bytes: Option<usize>,
    },
    TunnelIo {
        summary: String,
        os_errno: Option<i32>,
    },
    Internal {
        summary: String,
    },
}
impl EmbedStartError {
    pub(crate) fn internal(summary: &str) -> Self {
        Self::Internal {
            summary: summary.into(),
        }
    }
    pub(crate) fn startup(
        e: &anyhow::Error,
        revision: Option<i64>,
        notices: &[DetailedDiagnostic],
    ) -> Self {
        let detail = e.downcast_ref::<DetailedConfigError>();
        if detail.is_none() && notices.iter().all(|d| !d.terminal) {
            return Self::internal("embedded configuration store or runtime is unavailable");
        }
        let mut diagnostics = Vec::new();
        for d in notices.iter().chain(detail.map(|e| e.diagnostic.as_ref())) {
            let category = match detail
                .filter(|e| e.diagnostic.as_ref() == d)
                .map(|e| &e.category)
            {
                Some(ErrorCategory::Parse) => "parse",
                Some(ErrorCategory::Io(_)) => "io",
                Some(ErrorCategory::Include) => "include",
                Some(ErrorCategory::Serialization) => "serialization",
                Some(ErrorCategory::UnsupportedPolicy) => "unsupported_policy",
                Some(ErrorCategory::UnknownProtocol) => "unknown_protocol",
                _ => "validation",
            };
            if !diagnostics.iter().any(|r: &EmbedDiagnostic| {
                r.code == d.code
                    && r.line == d.line
                    && r.column == d.byte_column
                    && r.message == d.message
            }) {
                diagnostics.push(EmbedDiagnostic::new(d, category));
            }
        }
        Self::ConfigInvalid {
            revision,
            summary: "configuration failed admission".into(),
            diagnostics,
        }
    }
    pub(crate) fn budget(limit: usize) -> Self {
        Self::ResourceBudget {
            summary: "insufficient tunnel capacity".into(),
            requested_bytes: None,
            limit_bytes: Some(limit),
        }
    }
    pub(crate) fn tunnel(e: &anyhow::Error, limit: usize) -> Self {
        let io = e.downcast_ref::<std::io::Error>();
        if io.is_some_and(|e| e.kind() == std::io::ErrorKind::OutOfMemory) {
            return Self::budget(limit);
        }
        Self::TunnelIo {
            summary: "bare TUN startup failed".into(),
            os_errno: io
                .and_then(std::io::Error::raw_os_error)
                .or_else(|| e.downcast_ref::<nix::errno::Errno>().map(|e| *e as i32)),
        }
    }
}
