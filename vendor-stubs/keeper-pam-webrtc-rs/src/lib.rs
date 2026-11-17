//! Experimental override stub for `keeper-pam-webrtc-rs`.
//!
//! `keeper-manifest-rs` manages declarative configuration and never opens live
//! interactive WebRTC tunnels. Every live tube/session entry point in this
//! crate deterministically returns an explicit [`tube_registry::WebRtcStubError`]
//! (or `None` on fast registry lookups so `keeper-tunnel` surfaces
//! `TunnelError::TunnelNotFound` / `TunnelError::WebRtc`). Nothing panics or
//! silently pretends to open a connection.

use bytes::Bytes;

/// Messages delivered from a WebRTC data channel handler to `keeper-tunnel`.
#[derive(Debug, Clone)]
pub enum HandlerMessage {
    ConnectionOpened {
        conn_no: u32,
    },
    Data {
        conn_no: u32,
        payload: Bytes,
    },
    ConnectionClosed {
        conn_no: u32,
        reason: tube_protocol::CloseConnectionReason,
    },
}

pub mod tube_protocol {
    /// Gateway connection close reason codes referenced by `keeper-tunnel`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum CloseConnectionReason {
        Normal,
        GuacdError,
        Error,
        Unknown,
    }
}

pub mod tube_registry {
    use bytes::Bytes;
    use std::collections::HashMap;
    use std::sync::LazyLock;
    use tokio::sync::mpsc;

    pub const STUB_DISABLED_MSG: &str =
        "WebRTC runtime disabled in keeper-manifest-rs experimental keeper-pam-connections override";

    #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
    #[error("{0}")]
    pub struct WebRtcStubError(pub String);

    impl WebRtcStubError {
        pub fn disabled(op: &str) -> Self {
            Self(format!("{op}: {STUB_DISABLED_MSG}"))
        }
    }

    #[derive(Debug, Clone, Default)]
    pub struct TubeCapabilities;

    #[derive(Debug, Clone)]
    pub struct SignalMessage;

    #[derive(Debug)]
    pub struct CreateTubeRequest {
        pub conversation_id: String,
        pub settings: HashMap<String, serde_json::Value>,
        pub initial_offer_sdp: Option<String>,
        pub trickle_ice: bool,
        pub callback_token: String,
        pub krelay_server: String,
        pub ksm_config: Option<String>,
        pub client_version: String,
        pub signal_sender: mpsc::UnboundedSender<SignalMessage>,
        pub tube_id: Option<String>,
        pub capabilities: TubeCapabilities,
        pub python_handler_tx: Option<mpsc::Sender<crate::HandlerMessage>>,
    }

    #[derive(Debug, Clone, Default)]
    pub struct ConnectionStats {
        pub bytes_sent: u64,
        pub bytes_received: u64,
        pub rtt_ms: Option<f64>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TubeStatus {
        Disconnected,
    }

    #[derive(Debug, Clone)]
    pub struct TubeHandle {
        id: String,
    }

    impl TubeHandle {
        pub fn id(&self) -> String {
            self.id.clone()
        }

        pub async fn send_data_from_handler(
            &self,
            _conversation_id: &str,
            _conn_no: u32,
            _data: Bytes,
        ) -> Result<(), WebRtcStubError> {
            Err(WebRtcStubError::disabled("send_data_from_handler"))
        }

        pub async fn open_handler_connection(
            &self,
            _session_id: &str,
            _conn_no: u32,
            _extra: Option<&str>,
        ) -> Result<(), WebRtcStubError> {
            Err(WebRtcStubError::disabled("open_handler_connection"))
        }

        pub async fn status(&self) -> TubeStatus {
            TubeStatus::Disconnected
        }

        pub async fn get_connection_stats(&self) -> Result<ConnectionStats, WebRtcStubError> {
            Err(WebRtcStubError::disabled("get_connection_stats"))
        }

        pub async fn set_remote_description(
            &self,
            _sdp: String,
            _is_answer: bool,
        ) -> Result<(), WebRtcStubError> {
            Err(WebRtcStubError::disabled("set_remote_description"))
        }
    }

    #[derive(Debug, Default)]
    pub struct RegistryHandle;

    impl RegistryHandle {
        pub const fn new() -> Self {
            Self
        }

        pub async fn create_tube(
            &self,
            _request: CreateTubeRequest,
        ) -> Result<HashMap<String, String>, WebRtcStubError> {
            Err(WebRtcStubError::disabled("create_tube"))
        }

        pub fn get_by_conversation_fast(&self, _conversation_id: &str) -> Option<TubeHandle> {
            None
        }

        pub fn get_tube_fast(&self, _tube_id: &str) -> Option<TubeHandle> {
            None
        }

        pub async fn close_tube(
            &self,
            _tube_id: &str,
            _reason: Option<super::tube_protocol::CloseConnectionReason>,
        ) -> Result<(), WebRtcStubError> {
            Err(WebRtcStubError(format!(
                "Tube not found: {STUB_DISABLED_MSG}"
            )))
        }

        pub async fn get_connection_state(&self, _tube_id: &str) -> Result<String, WebRtcStubError> {
            Err(WebRtcStubError::disabled("get_connection_state"))
        }

        pub async fn add_external_ice_candidate(
            &self,
            _tube_id: &str,
            _candidate: &str,
        ) -> Result<(), WebRtcStubError> {
            Err(WebRtcStubError::disabled("add_external_ice_candidate"))
        }
    }

    pub static REGISTRY: LazyLock<RegistryHandle> = LazyLock::new(RegistryHandle::new);
}
