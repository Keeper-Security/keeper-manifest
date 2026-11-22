//! Stage 1 Acceptance Proof — Experimental WebRTC Override (`keeper-pam-webrtc-rs`).
//!
//! Verifies that overriding `Keeper-Security/keeper-pam-connections` with our
//! local stub crate causes every unsupported live tunnel/session operation on
//! [`WebRtcTunnelPort`] to fail explicitly with a typed [`TunnelError`] rather
//! than panicking, hanging, or silently succeeding.

use keeper_core::entities::TunnelProtocol;
use keeper_core::traits::tunnel::{TunnelConfig, TunnelError, TunnelPort, TunnelStartParams};
use keeper_core::{SecureBytes, SecureString};
use keeper_tunnel::guacamole::{GuacamoleConfig, RawGuacamoleOptions};
use km_provider::WebRtcTunnelPort;

fn sample_start_params(config: TunnelConfig) -> TunnelStartParams {
    TunnelStartParams {
        conversation_id: "conv-spike-test-01".to_string(),
        config,
        gateway_uid: "gw-spike-test-01".to_string(),
        encryption_key: SecureBytes::new(vec![0x11; 32]),
        nonce: SecureBytes::new(vec![0x22; 16]),
        krelay_server: "krelay.keepersecurity.com".to_string(),
        turn_username: "turn-user".to_string(),
        turn_password: SecureString::new("turn-pass"),
        trickle_ice: true,
    }
}

fn sample_guac_config() -> GuacamoleConfig {
    GuacamoleConfig {
        conversation_id: "conv-spike-test-01".to_string(),
        username: "admin".to_string(),
        password: SecureString::new("secret"),
        private_key: None,
        passphrase: None,
        hostname: "10.0.0.10".to_string(),
        port: "22".to_string(),
        protocol: "ssh".to_string(),
        cols: 80,
        rows: 24,
    }
}

#[tokio::test]
async fn start_port_forward_returns_explicit_webrtc_error() {
    let port = WebRtcTunnelPort::new();
    let params = sample_start_params(TunnelConfig::PortForward {
        record_uid: "rec-pf-01".to_string(),
        local_port: 0,
        target_host: Some("127.0.0.1".to_string()),
        target_port: Some(5432),
    });

    let err = port
        .start(&params)
        .await
        .expect_err("PortForward start must fail explicitly under WebRTC stub");
    match err {
        TunnelError::WebRtc(msg) => {
            assert!(
                msg.contains("WebRTC runtime disabled")
                    || msg.contains("WebRTC tunneling is disabled"),
                "expected explicit stub error message, got: {msg}"
            );
        }
        other => panic!("expected TunnelError::WebRtc, got: {other:?}"),
    }
    assert!(port.list().is_empty());
}

#[tokio::test]
async fn start_socks5_and_terminal_return_explicit_webrtc_errors() {
    let port = WebRtcTunnelPort::new();

    let socks_params = sample_start_params(TunnelConfig::Socks5 {
        record_uid: "rec-socks-01".to_string(),
        local_port: 0,
    });
    let socks_err = port
        .start(&socks_params)
        .await
        .expect_err("Socks5 start must fail explicitly");
    assert!(matches!(socks_err, TunnelError::WebRtc(_)), "{socks_err:?}");

    let term_params = sample_start_params(TunnelConfig::Terminal {
        record_uid: "rec-term-01".to_string(),
        protocol: TunnelProtocol::Ssh,
        cols: 120,
        rows: 40,
        connect_as: None,
    });
    let term_err = port
        .start(&term_params)
        .await
        .expect_err("Terminal start must fail explicitly");
    assert!(matches!(term_err, TunnelError::WebRtc(_)), "{term_err:?}");
    assert!(
        WebRtcTunnelPort::take_handler_rx("conv-spike-test-01")
            .await
            .is_none(),
        "failed Terminal start must not leak handler_rx into global map"
    );
}

#[tokio::test]
async fn launch_and_session_operations_return_explicit_errors() {
    let port = WebRtcTunnelPort::new();
    let sid = "conv-nonexistent-01";

    let term_err = WebRtcTunnelPort::launch_terminal(sid, sample_guac_config(), false)
        .await
        .expect_err("launch_terminal must fail explicitly");
    assert!(
        matches!(term_err, TunnelError::TunnelNotFound(_)),
        "{term_err:?}"
    );

    let raw_err = WebRtcTunnelPort::launch_raw_guacamole(
        sid,
        sample_guac_config(),
        RawGuacamoleOptions::default(),
    )
    .await
    .expect_err("launch_raw_guacamole must fail explicitly");
    assert!(
        matches!(raw_err, TunnelError::TunnelNotFound(_)),
        "{raw_err:?}"
    );

    let conn_err = WebRtcTunnelPort::is_connected(sid)
        .await
        .expect_err("is_connected must fail explicitly");
    assert!(
        matches!(conn_err, TunnelError::TunnelNotFound(_)),
        "{conn_err:?}"
    );

    let stdin_err = TunnelPort::send_stdin(&port, sid, b"ls\n")
        .await
        .expect_err("send_stdin must fail explicitly");
    assert!(matches!(stdin_err, TunnelError::WebRtc(_)), "{stdin_err:?}");

    let resize_err = TunnelPort::resize(&port, sid, 100, 30)
        .await
        .expect_err("resize must fail explicitly");
    assert!(
        matches!(resize_err, TunnelError::WebRtc(_)),
        "{resize_err:?}"
    );

    let stdout_err = port
        .recv_stdout(sid)
        .await
        .expect_err("recv_stdout must fail explicitly");
    assert!(
        matches!(stdout_err, TunnelError::Config(_)),
        "{stdout_err:?}"
    );

    let stats_err = port
        .stats(sid)
        .await
        .expect_err("stats must fail explicitly");
    assert!(
        matches!(stats_err, TunnelError::TunnelNotFound(_)),
        "{stats_err:?}"
    );

    let sdp_err = port
        .set_remote_description(sid, "v=0\r\n", true)
        .await
        .expect_err("set_remote_description must fail explicitly");
    assert!(
        matches!(sdp_err, TunnelError::TunnelNotFound(_)),
        "{sdp_err:?}"
    );

    let sdp_static_err = WebRtcTunnelPort::set_remote_description_by_session(sid, "v=0\r\n", true)
        .await
        .expect_err("set_remote_description_by_session must fail explicitly");
    assert!(
        matches!(sdp_static_err, TunnelError::TunnelNotFound(_)),
        "{sdp_static_err:?}"
    );

    let ice_err = port
        .add_ice_candidate(sid, "candidate:1 1 udp 2130706431 127.0.0.1 9999 typ host")
        .await
        .expect_err("add_ice_candidate must fail explicitly");
    assert!(
        matches!(ice_err, TunnelError::TunnelNotFound(_)),
        "{ice_err:?}"
    );

    // Per kpr adapter contract, stopping an already-absent session is idempotent Ok(()).
    port.stop(sid)
        .await
        .expect("stop on unknown session remains idempotent per kpr contract");
}
