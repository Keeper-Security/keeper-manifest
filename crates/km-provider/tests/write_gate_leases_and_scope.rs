//! Integration tests for `km_provider::write_gate` scope pinning, shared-folder
//! revision/ownership prechecks, canonical intent digests, and `apply_any_family_scoped`.
//!
//! Note: `ProviderWriteEvidence` fields and constructors are intentionally private/`pub(crate)`
//! inside `km-provider` so external crates cannot forge write evidence; unit tests inside
//! `crates/km-provider/src/write_gate.rs` exercise evidence minting and linear lease refusal.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use keeper_sdk::{CacheMode, Keeper, KeeperOptions, SessionData};
use km_core::Plan;
use km_provider::write_gate::{
    canonical_intent_digest, execute_shared_folder_mutation_with_precheck,
    validate_apply_scope_before_mutation, CreateLease, SharedFolderRevisionPrecheck,
    StartupWriteScope,
};
use km_provider::KprProvider;
use serde_json::json;

async fn build_offline_provider(folder_uid: Option<&str>) -> KprProvider {
    let (dev_priv, _) = keeper_crypto::generate_ec_keypair().unwrap();
    let opts = KeeperOptions::new().with_cache_mode(CacheMode::Off);
    let session = SessionData {
        username: "write-gate-test@example.com".to_string(),
        server: "127.0.0.1:1".to_string(),
        session_token: BASE64.encode([0xAAu8; 32]),
        data_key: BASE64.encode([0xBBu8; 32]),
        device_token: BASE64.encode([0x11u8; 32]),
        private_key: BASE64.encode(dev_priv),
        clone_code: None,
        rsa_private_key: None,
        ec_private_key: None,
        account_uid: Some(BASE64.encode([0xCCu8; 16])),
        server_key_id: 7,
        server_public_key: None,
        router_url: None,
        tls: Default::default(),
        session_expires: Some(chrono::Utc::now() + chrono::Duration::hours(2)),
        message_session_uid: None,
    };
    let keeper = Keeper::from_session_with_options(session, &opts)
        .await
        .expect("offline in-memory Keeper session");
    KprProvider::from_authenticated(keeper, folder_uid.map(ToOwned::to_owned))
}

#[test]
fn canonical_intent_digest_is_deterministic_and_sensitive_to_tampering() {
    let uids_a: BTreeSet<String> = ["uid-b", "uid-a", "uid-c"]
        .into_iter()
        .map(String::from)
        .collect();
    let uids_b: BTreeSet<String> = ["uid-c", "uid-a", "uid-b"]
        .into_iter()
        .map(String::from)
        .collect();
    let d1 = canonical_intent_digest(
        "delete",
        "record",
        &uids_a,
        &json!({ "meta": { "b": 2, "a": 1 }, "reason": "cleanup" }),
    );
    let d2 = canonical_intent_digest(
        "delete",
        "record",
        &uids_b,
        &json!({ "reason": "cleanup", "meta": { "a": 1, "b": 2 } }),
    );
    assert_eq!(d1, d2);
    assert_eq!(d1.len(), 64);

    let d_action = canonical_intent_digest(
        "update",
        "record",
        &uids_a,
        &json!({ "meta": { "b": 2, "a": 1 }, "reason": "cleanup" }),
    );
    let d_payload = canonical_intent_digest(
        "delete",
        "record",
        &uids_a,
        &json!({ "meta": { "b": 999, "a": 1 }, "reason": "cleanup" }),
    );
    assert_ne!(d1, d_action);
    assert_ne!(d1, d_payload);
}

#[tokio::test]
async fn create_lease_refuses_tampered_digest_and_expiry_with_zero_calls() {
    let scope = StartupWriteScope::pinned(
        "tenant-1",
        "mc-1",
        Some("folder-A".to_string()),
        vec!["mc-1".to_string()],
    );
    let calls = Arc::new(AtomicUsize::new(0));

    let lease = CreateLease::issue(
        &scope,
        "record",
        "ref-1",
        1,
        Duration::from_secs(30),
        &json!({"title": "demo"}),
    )
    .expect("create lease");
    let c = Arc::clone(&calls);
    assert!(lease
        .consume("ref-1", "deadbeef-tampered", Instant::now(), || async move {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await
        .is_err());

    let lease2 = CreateLease::issue(
        &scope,
        "record",
        "ref-1",
        1,
        Duration::from_secs(5),
        &json!({"title": "demo"}),
    )
    .expect("create lease 2");
    let digest2 = lease2.intent_digest().to_string();
    let c = Arc::clone(&calls);
    assert!(lease2
        .consume(
            "ref-1",
            &digest2,
            Instant::now() + Duration::from_secs(60),
            || async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .is_err());

    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn startup_scope_pinning_and_unrestricted_operator_envelope() {
    let pinned = StartupWriteScope::pinned(
        "tenant-1",
        "mc-ctx-1",
        Some("folder-A".to_string()),
        vec!["329108".to_string(), "acme-corp".to_string()],
    );
    assert!(validate_apply_scope_before_mutation(
        &pinned,
        Some("folder-A"),
        Some(&json!("ACME-CORP")),
        "tenant-1",
        "mc-ctx-1",
    )
    .is_ok());
    assert!(validate_apply_scope_before_mutation(
        &pinned,
        Some("folder-B"),
        None,
        "tenant-1",
        "mc-ctx-1",
    )
    .is_err());
    assert!(validate_apply_scope_before_mutation(
        &pinned,
        Some("folder-A"),
        Some(&json!("evil-mc")),
        "tenant-1",
        "mc-ctx-1",
    )
    .is_err());
    assert!(validate_apply_scope_before_mutation(
        &pinned,
        Some("folder-A"),
        None,
        "tenant-2",
        "mc-ctx-1",
    )
    .is_err());
    assert!(validate_apply_scope_before_mutation(
        &pinned,
        Some("folder-A"),
        None,
        "tenant-1",
        "mc-ctx-2",
    )
    .is_err());

    let no_mcs = StartupWriteScope::pinned("tenant-1", "mc-ctx-1", Some("folder-A".into()), vec![]);
    assert!(validate_apply_scope_before_mutation(
        &no_mcs,
        Some("folder-A"),
        Some(&json!(329108)),
        "tenant-1",
        "mc-ctx-1",
    )
    .is_err());

    let operator_cli = StartupWriteScope::unrestricted("tenant-1", "mc-ctx-1");
    assert!(validate_apply_scope_before_mutation(
        &operator_cli,
        Some("folder-Z"),
        Some(&json!("other-mc")),
        "tenant-other",
        "mc-other",
    )
    .is_ok());
}

#[tokio::test]
async fn shared_folder_precheck_refuses_stale_revision_and_missing_ownership() {
    let scope = StartupWriteScope::pinned(
        "tenant-1",
        "mc-ctx-1",
        Some("folder-A".to_string()),
        vec![],
    );
    let calls = Arc::new(AtomicUsize::new(0));

    // Stale revision
    let c = Arc::clone(&calls);
    assert!(execute_shared_folder_mutation_with_precheck(
        &scope,
        "sf-uid-1",
        10,
        11,
        true,
        "tenant-1",
        "mc-ctx-1",
        |_precheck| async move {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )
    .await
    .is_err());

    // Missing ownership proof
    let c = Arc::clone(&calls);
    assert!(execute_shared_folder_mutation_with_precheck(
        &scope,
        "sf-uid-1",
        10,
        10,
        false,
        "tenant-1",
        "mc-ctx-1",
        |_precheck| async move {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )
    .await
    .is_err());

    // Empty UID
    assert!(SharedFolderRevisionPrecheck::verify_for_uid("   ", 10, 10, true).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Matching revision and ownership executes exactly once
    let c = Arc::clone(&calls);
    execute_shared_folder_mutation_with_precheck(
        &scope,
        "sf-uid-1",
        10,
        10,
        true,
        "tenant-1",
        "mc-ctx-1",
        |precheck| async move {
            assert_eq!(precheck.verified_revision, 10);
            assert!(precheck.owner_proof);
            c.fetch_add(1, Ordering::SeqCst);
            Ok(())
        },
    )
    .await
    .expect("valid shared-folder precheck succeeds");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn apply_any_family_scoped_refuses_cross_folder_and_cross_mc_before_dispatch() {
    let provider = build_offline_provider(Some("folder-A")).await;
    let (tenant_id, mc_context_id) = provider.active_scope_identity();
    let pinned = StartupWriteScope::pinned(
        tenant_id,
        mc_context_id,
        Some("folder-A".to_string()),
        vec!["allowed-mc".to_string()],
    );
    let empty_plan = Plan::new("test-manifest", Vec::new(), Vec::new());

    // Direct cross-folder override refused before dispatch
    let cross_folder_doc = json!({
        "schema": "keeper-vault.v1",
        "name": "test-manifest",
        "folder_uid": "folder-B",
        "records": []
    });
    let err = provider
        .apply_any_family_scoped(
            "keeper-vault.v1",
            &cross_folder_doc,
            &empty_plan,
            true,
            Path::new("."),
            None,
            &pinned,
        )
        .await
        .expect_err("cross-folder override must be rejected");
    assert!(
        err.to_string().contains("cross-folder"),
        "unexpected error: {err}"
    );

    // Direct cross-MC override refused before dispatch
    let cross_mc_doc = json!({
        "schema": "keeper-vault.v1",
        "name": "test-manifest",
        "folder_uid": "folder-A",
        "target_mc": "unauthorized-mc",
        "records": []
    });
    let err = provider
        .apply_any_family_scoped(
            "keeper-vault.v1",
            &cross_mc_doc,
            &empty_plan,
            true,
            Path::new("."),
            None,
            &pinned,
        )
        .await
        .expect_err("cross-MC override must be rejected");
    assert!(
        err.to_string().contains("cross-MC"),
        "unexpected error: {err}"
    );

    // Multi-context envelope cross-folder/cross-MC expansion refused before dispatch
    let envelope_doc = json!({
        "schema": "keeper-manifest-apply-envelope.v1",
        "name": "env-test",
        "contexts": [
            {
                "name": "child",
                "folder_uid": "folder-OTHER",
                "target_mc": "unauthorized-mc",
                "manifest": {
                    "schema": "keeper-vault.v1",
                    "name": "child-vault",
                    "records": []
                }
            }
        ]
    });
    let err = provider
        .apply_any_family_scoped(
            "keeper-manifest-apply-envelope.v1",
            &envelope_doc,
            &empty_plan,
            true,
            Path::new("."),
            None,
            &pinned,
        )
        .await
        .expect_err("envelope expansion must be rejected");
    assert!(
        err.to_string().contains("cross-folder") || err.to_string().contains("cross-MC"),
        "unexpected error: {err}"
    );
}
