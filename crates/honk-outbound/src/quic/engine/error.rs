use std::{io, sync::Arc};

use bytes::Bytes;
use thiserror::Error;

#[derive(Error, Clone, Debug)]
pub enum ConnectionError {
    #[error(transparent)]
    Quic(#[from] quiche::Error),
    #[error("TLS alert {0}")]
    TlsAlert(u8),
    #[error("QUIC application close {error_code:#x}: {reason:?}")]
    ApplicationClosed { error_code: u64, reason: Bytes },
    #[error("QUIC transport error {error_code:#x}: {reason:?}")]
    TransportError { error_code: u64, reason: Bytes },
    #[error("connection timed out")]
    TimedOut,
    #[error("connection closed locally")]
    LocallyClosed,
    #[error("QUIC carrier lost: {0}")]
    CarrierLost(#[source] Arc<io::Error>),
}

impl From<&quiche::ConnectionError> for ConnectionError {
    fn from(err: &quiche::ConnectionError) -> Self {
        let code = err.error_code;
        if !err.is_app && (0x100..=0x1ff).contains(&code) {
            return Self::TlsAlert((code - 0x100) as u8);
        }
        let reason = Bytes::copy_from_slice(&err.reason);
        if err.is_app {
            Self::ApplicationClosed {
                error_code: code,
                reason,
            }
        } else {
            Self::TransportError {
                error_code: code,
                reason,
            }
        }
    }
}

#[derive(Error, Clone, Debug)]
pub enum SendDatagramError {
    #[error("datagram exceeds peer or path limit")]
    TooLarge,
    #[error("peer did not negotiate DATAGRAM")]
    UnsupportedByPeer,
    #[error("DATAGRAM disabled locally")]
    Disabled,
    #[error("{0}")]
    ConnectionLost(#[from] ConnectionError),
}

#[derive(Error, Clone, Debug)]
pub enum StreamError {
    #[error("stream reset ({0:#x})")]
    Reset(u64),
    #[error("stream stopped ({0:#x})")]
    Stopped(u64),
    #[error("{0}")]
    ConnectionLost(#[from] ConnectionError),
    #[error("stream closed")]
    Closed,
}

impl StreamError {
    pub(super) fn from_quiche(err: quiche::Error) -> Self {
        match err {
            quiche::Error::StreamReset(code) => Self::Reset(code),
            quiche::Error::StreamStopped(code) => Self::Stopped(code),
            _ => Self::Closed,
        }
    }
}

#[derive(Error, Clone, Debug)]
pub enum H3Error {
    #[error("peer sent HTTP/3 GOAWAY")]
    GoAway,
    #[error("{0}")]
    Connection(#[from] ConnectionError),
    #[error("HTTP/3 stream reset ({0:#x})")]
    StreamReset(u64),
    #[error("HTTP/3 response body exceeds limit ({0} bytes)")]
    BodyLimit(usize),
    #[error("HTTP/3 protocol error: {0}")]
    Protocol(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicHandshakeData {
    pub cipher_suite: u16,
    pub session_reused: bool,
    pub early_data_accepted: bool,
}

impl From<StreamError> for io::Error {
    fn from(error: StreamError) -> Self {
        let kind = match &error {
            StreamError::Reset(_) | StreamError::Stopped(_) => io::ErrorKind::ConnectionReset,
            StreamError::Closed | StreamError::ConnectionLost(_) => io::ErrorKind::NotConnected,
        };
        Self::new(kind, error)
    }
}
