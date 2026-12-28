//! Negative tests for B1 untrusted-input nesting-depth and size bounds.
#![allow(clippy::disallowed_methods)]

use km_core::decode_marker;
use km_core::governance::verify_audit_chain;
use km_core::migrate_and_gen::{
    migrate_from_1password, migrate_from_cloud_secrets, migrate_from_cyberark,
    migrate_from_hashicorp_vault,
};
use km_schema::DEFAULT_MAX_PARSE_DEPTH;

fn deeply_nested_json(depth: usize) -> String {
    let mut s = String::with_capacity(depth * 2 + 2);
    for _ in 0..depth {
        s.push('[');
    }
    s.push('0');
    for _ in 0..depth {
        s.push(']');
    }
    s
}

#[test]
fn migrate_converters_reject_excessive_json_nesting_depth() {
    let deep = deeply_nested_json(DEFAULT_MAX_PARSE_DEPTH + 4);
    for (name, res) in [
        ("1password", migrate_from_1password(&deep)),
        ("hashicorp", migrate_from_hashicorp_vault(&deep)),
        ("cloud_aws", migrate_from_cloud_secrets("aws", &deep)),
        ("cyberark", migrate_from_cyberark(&deep)),
    ] {
        let err = res.expect_err(&format!("{name} must reject deep JSON"));
        assert!(
            err.to_string().contains("nesting depth"),
            "{name} unexpected error: {err}"
        );
    }
}

#[test]
fn decode_marker_and_audit_log_reject_excessive_nesting_depth() {
    let deep_obj = format!(
        "{}0{}",
        "{\"a\":".repeat(DEFAULT_MAX_PARSE_DEPTH + 2),
        "}".repeat(DEFAULT_MAX_PARSE_DEPTH + 2)
    );
    assert!(decode_marker(&deep_obj).is_none());

    let dir = tempfile::tempdir().expect("tempdir");
    let log_path = dir.path().join("audit.jsonl");
    std::fs::write(&log_path, format!("{deep_obj}\n")).expect("write deep log");
    let err = verify_audit_chain(&log_path, b"test-hmac-key").unwrap_err();
    assert!(
        err.to_string().contains("nesting depth"),
        "audit log unexpected error: {err}"
    );
}
