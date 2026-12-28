//! Shared JSON conformance corpus verification + 4-control vertical proof for B3 `CanonicalRef`.
#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;
use std::path::Path;

use serde_json::Value;

use km_core::canonical_ref::{
    CanonicalRef, CanonicalRefError, CanonicalRefIndex, KNOWN_REF_PREFIXES, NativeRef,
    PendingCreateRef, RefSource, ResolvedNativeRef, parse_canonical_ref,
    require_resolved_native_ref,
};

fn load_corpus() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/conformance/canonical_ref_vectors.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read corpus at {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("valid JSON conformance corpus")
}

fn run_vector(vec: &Value) -> Result<Value, CanonicalRefError> {
    let op = vec["operation"].as_str().expect("operation");
    let input = &vec["input"];
    match op {
        "parse" => {
            let raw = input["raw"].as_str().expect("raw");
            let parsed = parse_canonical_ref(raw)?;
            Ok(serde_json::json!({
                "ok": true,
                "ns": parsed.ns,
                "block": parsed.block,
                "key": parsed.key,
                "formatted": parsed.formatted(),
            }))
        }
        "compare_distinct" => {
            let a = parse_canonical_ref(input["a"].as_str().expect("a"))?;
            let b = parse_canonical_ref(input["b"].as_str().expect("b"))?;
            Ok(serde_json::json!({
                "equal": a == b,
                "a_key": a.key,
                "b_key": b.key,
            }))
        }
        "index_register_and_lookup" => {
            let mut idx = CanonicalRefIndex::new();
            for entry in input["entries"].as_array().expect("entries") {
                let raw = entry["raw"].as_str().expect("entry raw");
                let native_uid = entry["native_uid"].as_str().expect("entry native_uid");
                let source = RefSource::parse(entry["source"].as_str().expect("entry source"))?;
                let aliases_owned: Vec<String> = entry["aliases"]
                    .as_array()
                    .expect("aliases")
                    .iter()
                    .map(|v| v.as_str().expect("alias str").to_string())
                    .collect();
                let aliases: Vec<&str> = aliases_owned.iter().map(String::as_str).collect();
                let canonical = parse_canonical_ref(raw)?;
                let resolved = ResolvedNativeRef::new(native_uid, canonical, source)?;
                idx.register(resolved, &aliases)?;
            }
            let lookup = input["lookup"].as_str().expect("lookup");
            let allow_bare = input["allow_bare_leaf"].as_bool().expect("allow_bare_leaf");
            let uid = idx.resolve_native_uid(lookup, allow_bare)?;
            Ok(serde_json::json!({
                "ok": true,
                "native_uid": uid,
            }))
        }
        "require_resolved" => {
            let ref_kind = input["ref_kind"].as_str().expect("ref_kind");
            let raw = input["raw"].as_str().expect("raw");
            let native_ref = match ref_kind {
                "pending" => NativeRef::Pending(PendingCreateRef::new(parse_canonical_ref(raw)?)),
                "raw_string" => NativeRef::RawString(raw.to_string()),
                "resolved" => {
                    let uid = input["native_uid"].as_str().expect("native_uid");
                    let src = RefSource::parse(input["source"].as_str().expect("source"))?;
                    let canonical = parse_canonical_ref(raw)?;
                    NativeRef::Resolved(ResolvedNativeRef::new(uid, canonical, src)?)
                }
                other => panic!("unexpected ref_kind: {other}"),
            };
            let uid = require_resolved_native_ref(&native_ref)?;
            Ok(serde_json::json!({
                "ok": true,
                "native_uid": uid,
            }))
        }
        other => panic!("unexpected operation: {other}"),
    }
}

/// Ablation A helper: naive index with last-write-wins / first-match alias/leaf bugs.
fn ablated_collision_index_lookup(vec: &Value) -> Result<String, &'static str> {
    let input = &vec["input"];
    let mut by_canonical: HashMap<String, String> = HashMap::new();
    let mut by_leaf: HashMap<String, String> = HashMap::new();
    let mut by_alias: HashMap<String, String> = HashMap::new();
    for entry in input["entries"].as_array().expect("entries") {
        let raw = entry["raw"].as_str().expect("raw");
        let uid = entry["native_uid"].as_str().expect("uid");
        let parsed = parse_canonical_ref(raw).map_err(|_| "parse_err")?;
        // Bug: silent overwrite (last-write-wins)
        by_canonical.insert(parsed.formatted(), uid.to_string());
        // Bug: first-match-wins on leaf and alias
        by_leaf
            .entry(parsed.key.clone())
            .or_insert_with(|| uid.to_string());
        for a in entry["aliases"].as_array().expect("aliases") {
            let alias = a.as_str().expect("alias");
            by_alias
                .entry(alias.to_string())
                .or_insert_with(|| uid.to_string());
        }
    }
    let lookup = input["lookup"].as_str().expect("lookup");
    by_canonical
        .get(lookup)
        .or_else(|| by_alias.get(lookup))
        .or_else(|| by_leaf.get(lookup))
        .cloned()
        .ok_or("unresolved")
}

/// Ablation B helper: unconditional `rsplit(':')` truncation bug.
fn ablated_rsplit_leaf(raw: &str) -> &str {
    raw.rsplit(':').next().unwrap_or(raw)
}

#[test]
fn canonical_ref_vertical_proof_all_16_vectors_and_4_controls() {
    let corpus = load_corpus();

    // Known prefixes must match shared corpus verbatim.
    let corpus_prefixes: Vec<&str> = corpus["known_prefixes"]
        .as_array()
        .expect("known_prefixes")
        .iter()
        .map(|v| v.as_str().expect("prefix str"))
        .collect();
    assert_eq!(corpus_prefixes, KNOWN_REF_PREFIXES);

    let vectors = corpus["vectors"].as_array().expect("vectors");
    assert_eq!(vectors.len(), 16, "expected all 16 shared conformance vectors");

    // Control 1 & 2 (Positive & Negative): every vector matches expected result & error_kind.
    for vec in vectors {
        let id = vec["id"].as_str().expect("id");
        let expected = &vec["expected"];
        let actual = run_vector(vec);

        if expected.get("equal").is_some() {
            let got = actual.unwrap_or_else(|e| panic!("{id} unexpectedly failed: {e}"));
            assert_eq!(&got, expected, "{id} mismatch");
        } else if expected["ok"].as_bool() == Some(true) {
            let got = actual.unwrap_or_else(|e| panic!("{id} unexpectedly failed: {e}"));
            assert_eq!(&got, expected, "{id} mismatch");
        } else {
            let err = actual.expect_err(&format!("{id} must fail closed"));
            assert_eq!(
                err.kind.as_str(),
                expected["error_kind"].as_str().expect("error_kind"),
                "{id} error_kind mismatch (got {err:?})"
            );
        }
    }

    // Extra defense-in-depth check: direct struct mutation bypassing constructor still fails closed.
    let forged = ResolvedNativeRef {
        native_uid: "   ".to_string(),
        canonical: parse_canonical_ref("keeper-vault:records:foo").unwrap(),
        source: RefSource::VerifiedCreate,
    };
    let err = require_resolved_native_ref(&NativeRef::Resolved(forged))
        .expect_err("blank native_uid must fail at sink");
    assert_eq!(err.kind.as_str(), "invalid_native_uid");

    // Control 3 (Ablation A): removing ambiguity refusal breaks CR-05, CR-06, and CR-07.
    for id in ["CR-05", "CR-06", "CR-07"] {
        let vec = vectors
            .iter()
            .find(|v| v["id"].as_str() == Some(id))
            .expect("vector present");
        let ablated = ablated_collision_index_lookup(vec);
        assert!(
            ablated.is_ok(),
            "Ablation A expected naive index to wrongly accept {id}, got {ablated:?}"
        );
    }

    // Control 4 (Ablation B): unconditional `rsplit(':')` breaks CR-01, CR-02, and CR-03.
    let cr01 = ablated_rsplit_leaf("keeper-drive:folders:alpha:shared");
    assert_ne!(cr01, "alpha:shared", "Ablation B drops embedded colon on CR-01");
    let cr02_a = ablated_rsplit_leaf("keeper-drive:folders:alpha:shared");
    let cr02_b = ablated_rsplit_leaf("keeper-drive:folders:beta:shared");
    assert_eq!(cr02_a, cr02_b, "Ablation B collides distinct embedded-colon keys on CR-02");
    let cr03 = ablated_rsplit_leaf("unknown:ns:x");
    assert_eq!(cr03, "x", "Ablation B truncates unknown prefix on CR-03");

    // Direct CanonicalRef equality / namespace isolation check.
    let a = CanonicalRef::new("keeper-vault", "records", "foo").unwrap();
    let b = CanonicalRef::new("keeper-pam", "resources", "foo").unwrap();
    assert_ne!(a, b);
}
