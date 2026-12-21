//! Lockfile proof that `keeper-sdk` (`default-features = false`) excludes
//! `keeper-tunnel` and `keeper-pam-webrtc-rs` (resolved via `Keeper-Security/kpr#485`).

#[test]
fn kpr_default_features_false_excludes_webrtc_and_tunnel_crates() {
    let lockfile = include_str!("../../../Cargo.lock");
    assert!(
        !lockfile.contains("name = \"keeper-pam-webrtc-rs\""),
        "Cargo.lock must not depend on private keeper-pam-webrtc-rs when kpr tunnel feature is off"
    );
    assert!(
        !lockfile.contains("name = \"keeper-tunnel\""),
        "Cargo.lock must not depend on keeper-tunnel when kpr tunnel feature is off"
    );
}
