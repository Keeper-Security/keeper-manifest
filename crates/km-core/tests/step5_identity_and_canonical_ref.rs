//! Step 5 Rust Wave 1 negative holdouts for `identity` unique-key helpers
//! and `canonical_ref` non-truncating domain parsing.

use serde_json::json;

use km_core::canonical_ref::{
    CanonicalRef, CanonicalRefErrorKind, CanonicalRefIndex, NativeRef, PendingCreateRef,
    RefSource, ResolvedNativeRef, canonical_ref_key_if_known, parse_canonical_ref,
    parse_domain_canonical_ref, require_resolved_native_ref,
};
use km_core::governance::{audit_refs_report, blast_radius};
use km_core::identity::{
    IdentityError, index_unique_by_key, require_unique_by_key, select_unique_by_key,
    select_unique_matching,
};
use km_core::{ChangeKind, compute_vault_attachment_changes, LiveRecord};
use km_schema::VaultManifestV1;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Row {
    uid: &'static str,
    name: &'static str,
}

#[test]
fn select_and_index_unique_by_key_fail_closed_on_duplicates() {
    let rows = vec![
        Row { uid: "u1", name: "Alpha" },
        Row { uid: "u2", name: "alpha" },
        Row { uid: "u3", name: "Beta" },
        Row { uid: "", name: "BlankUid" },
    ];

    // Unique match succeeds (case-sensitive distinguishes Alpha vs alpha).
    assert_eq!(
        select_unique_by_key(&rows, |r| r.name, "Alpha", "row", "pin uid", false)
            .unwrap()
            .map(|r| r.uid),
        Some("u1")
    );
    assert_eq!(
        select_unique_by_key(&rows, |r| r.name, "Beta", "row", "pin uid", true)
            .unwrap()
            .map(|r| r.uid),
        Some("u3")
    );

    // Empty / whitespace target returns Ok(None); missing returns Ok(None) or MissingKey.
    assert_eq!(
        select_unique_by_key(&rows, |r| r.uid, "   ", "row", "pin uid", false).unwrap(),
        None
    );
    assert_eq!(
        select_unique_by_key(&rows, |r| r.uid, "missing", "row", "pin uid", false).unwrap(),
        None
    );
    let miss_err = require_unique_by_key(&rows, |r| r.uid, "missing", "row", "pin uid", false)
        .unwrap_err();
    assert!(matches!(miss_err, IdentityError::MissingKey { .. }));

    // Case-insensitive duplicate MUST return AmbiguousMatch (never picks first or last).
    let ambig = select_unique_by_key(&rows, |r| r.name, "ALPHA", "row", "pin uid", true)
        .unwrap_err();
    assert!(
        matches!(ambig, IdentityError::AmbiguousMatch { match_count: 2, .. }),
        "expected AmbiguousMatch(2), got {ambig:?}"
    );

    // Duplicate key in index_unique_by_key MUST return DuplicateKey (never overwrites).
    let dup_err = index_unique_by_key(&rows, |r| r.name, "row", "dedup names", true).unwrap_err();
    assert!(
        matches!(dup_err, IdentityError::DuplicateKey { .. }),
        "expected DuplicateKey, got {dup_err:?}"
    );

    // Exact index succeeds and skips empty keys.
    let idx = index_unique_by_key(&rows, |r| r.uid, "row", "dedup uids", false).unwrap();
    assert_eq!(idx.len(), 3);
    assert_eq!(idx["u2"].name, "alpha");

    // select_unique_matching rejects >1 match.
    let pred_err =
        select_unique_matching(&rows, |r| r.name.eq_ignore_ascii_case("alpha"), "row", "alpha", "pin")
            .unwrap_err();
    assert!(matches!(
        pred_err,
        IdentityError::AmbiguousMatch { match_count: 2, .. }
    ));
}

#[test]
fn domain_canonical_ref_preserves_embedded_colons_and_rejects_unknown_prefixes() {
    // Embedded colons preserved, never truncated via rsplit(':').
    let a = parse_domain_canonical_ref("keeper-drive:folders:a:b").unwrap();
    let b = parse_domain_canonical_ref("keeper-drive:folders:c:b").unwrap();
    assert_eq!(a.ns, "keeper-drive");
    assert_eq!(a.block, "folders");
    assert_eq!(a.key, "a:b");
    assert_ne!(a, b);
    assert_eq!(
        canonical_ref_key_if_known("keeper-drive:folders:a:b").unwrap(),
        "a:b"
    );

    // Extra domain prefixes outside core 16-vector corpus parse cleanly.
    assert_eq!(
        canonical_ref_key_if_known("keeper-workflow:approvers:app:1").unwrap(),
        "app:1"
    );
    assert_eq!(
        canonical_ref_key_if_known("keeper-privileged-access:users:alice").unwrap(),
        "alice"
    );
    assert_eq!(
        canonical_ref_key_if_known("keeper-privileged-access:groups:eng:ops").unwrap(),
        "eng:ops"
    );
    assert_eq!(
        canonical_ref_key_if_known("keeper-saas-rotation:rotations:rot1").unwrap(),
        "rot1"
    );

    // Unknown prefix MUST fail closed with UnknownPrefix (never truncates to "x").
    let unk = parse_domain_canonical_ref("unknown:ns:x").unwrap_err();
    assert_eq!(unk.kind, CanonicalRefErrorKind::UnknownPrefix);
    let unk_key = canonical_ref_key_if_known("unknown:ns:x").unwrap_err();
    assert_eq!(unk_key.kind, CanonicalRefErrorKind::UnknownPrefix);

    // Empty key MUST fail closed with InvalidRef.
    let empty_key = parse_domain_canonical_ref("keeper-drive:folders:").unwrap_err();
    assert_eq!(empty_key.kind, CanonicalRefErrorKind::InvalidRef);

    // Bare ref without colon passes through canonical_ref_key_if_known trimmed.
    assert_eq!(canonical_ref_key_if_known("  plain_ref  ").unwrap(), "plain_ref");
}

#[test]
fn pending_create_raw_string_and_duplicate_alias_or_leaf_fail_closed() {
    let canonical = parse_canonical_ref("keeper-drive:folders:a:b").unwrap();

    // PendingCreateRef rejected at mutation sink.
    let pending_err = require_resolved_native_ref(&NativeRef::Pending(PendingCreateRef::new(
        canonical.clone(),
    )))
    .unwrap_err();
    assert_eq!(pending_err.kind, CanonicalRefErrorKind::UnresolvedRef);

    // Raw string rejected at mutation sink.
    let raw_err = require_resolved_native_ref(&NativeRef::RawString(
        "keeper-drive:folders:a:b".to_string(),
    ))
    .unwrap_err();
    assert_eq!(raw_err.kind, CanonicalRefErrorKind::InvalidType);

    // Valid ResolvedNativeRef accepted.
    let resolved =
        ResolvedNativeRef::new("NATIVE_1", canonical.clone(), RefSource::VerifiedCreate).unwrap();
    assert_eq!(
        require_resolved_native_ref(&NativeRef::Resolved(resolved.clone())).unwrap(),
        "NATIVE_1"
    );

    // Duplicate alias across distinct canonical refs fails closed.
    let mut idx = CanonicalRefIndex::new();
    idx.register(resolved, &["shared-alias"]).unwrap();
    let other = ResolvedNativeRef::new(
        "NATIVE_2",
        CanonicalRef::new("keeper-drive", "files", "a:b").unwrap(),
        RefSource::Discovered,
    )
    .unwrap();
    idx.register(other, &["shared-alias"]).unwrap();
    let alias_err = idx.lookup("shared-alias", false).unwrap_err();
    assert_eq!(alias_err.kind, CanonicalRefErrorKind::AmbiguousRef);
    let leaf_err = idx.lookup("a:b", true).unwrap_err();
    assert_eq!(leaf_err.kind, CanonicalRefErrorKind::AmbiguousRef);

    // Duplicate canonical registration tombstones the entry so subsequent lookup fails closed.
    let dup = ResolvedNativeRef::new("NATIVE_3", canonical.clone(), RefSource::Discovered).unwrap();
    let reg_err = idx.register(dup, &[]).unwrap_err();
    assert_eq!(reg_err.kind, CanonicalRefErrorKind::AmbiguousRef);
    let post_tombstone = idx.lookup_canonical(&canonical).unwrap_err();
    assert_eq!(post_tombstone.kind, CanonicalRefErrorKind::AmbiguousRef);
}

#[test]
fn canonical_ref_index_register_is_atomic_on_late_invalid_alias() {
    let mut idx = CanonicalRefIndex::new();
    let canonical = parse_canonical_ref("keeper-vault:records:atomic-1").unwrap();
    let resolved =
        ResolvedNativeRef::new("UID_ATOM_1", canonical.clone(), RefSource::VerifiedCreate).unwrap();

    // Late invalid alias MUST fail closed without mutating by_canonical, by_leaf, or by_alias
    // and without tombstoning `canonical`.
    let err = idx
        .register(resolved.clone(), &["good-alias", "bad alias"])
        .unwrap_err();
    assert_eq!(err.kind, CanonicalRefErrorKind::InvalidRef);
    assert_eq!(
        idx.lookup_canonical(&canonical).unwrap_err().kind,
        CanonicalRefErrorKind::UnresolvedRef
    );
    assert_eq!(
        idx.lookup("good-alias", false).unwrap_err().kind,
        CanonicalRefErrorKind::UnresolvedRef
    );
    assert_eq!(
        idx.lookup("atomic-1", true).unwrap_err().kind,
        CanonicalRefErrorKind::UnresolvedRef
    );

    // Retrying after rejected invalid-alias registration MUST succeed; repeated valid aliases
    // in the same call are deduplicated without self-collision.
    idx.register(resolved, &["good-alias", "good-alias"]).unwrap();
    assert_eq!(idx.resolve_native_uid("good-alias", false).unwrap(), "UID_ATOM_1");
    assert_eq!(idx.resolve_native_uid("atomic-1", true).unwrap(), "UID_ATOM_1");

    // Alias collision across distinct canonical refs records ambiguity (never picks first/last).
    let second = ResolvedNativeRef::new(
        "UID_ATOM_2",
        parse_canonical_ref("keeper-pam:resources:atomic-2").unwrap(),
        RefSource::Discovered,
    )
    .unwrap();
    idx.register(second, &["good-alias"]).unwrap();
    assert_eq!(
        idx.lookup("good-alias", false).unwrap_err().kind,
        CanonicalRefErrorKind::AmbiguousRef
    );

    // A rejected duplicate canonical registration with an invalid alias must NOT tombstone
    // or mutate anything when the invalid alias fails validation first.
    let existing = parse_canonical_ref("keeper-vault:records:atomic-1").unwrap();
    let bad_dup =
        ResolvedNativeRef::new("UID_ATOM_3", existing.clone(), RefSource::Discovered).unwrap();
    assert_eq!(
        idx.register(bad_dup, &["   "]).unwrap_err().kind,
        CanonicalRefErrorKind::InvalidRef
    );
    assert_eq!(
        idx.lookup_canonical(&existing).unwrap().native_uid,
        "UID_ATOM_1"
    );
}

#[test]
fn canonical_ref_index_blocks_alias_leaf_and_canonical_shadowing() {
    // 1. Forward order: alias "B" for A, then canonical keeper-drive:files:B.
    let mut fwd = CanonicalRefIndex::new();
    let ref_a = parse_canonical_ref("keeper-drive:folders:A").unwrap();
    let ref_b = parse_canonical_ref("keeper-drive:files:B").unwrap();
    fwd.register(
        ResolvedNativeRef::new("UID_A", ref_a.clone(), RefSource::VerifiedCreate).unwrap(),
        &["B"],
    )
    .unwrap();
    fwd.register(
        ResolvedNativeRef::new("UID_B", ref_b.clone(), RefSource::VerifiedCreate).unwrap(),
        &[],
    )
    .unwrap();
    assert_eq!(
        fwd.lookup("B", true).unwrap_err().kind,
        CanonicalRefErrorKind::AmbiguousRef
    );
    assert_eq!(
        fwd.lookup("B", false).unwrap_err().kind,
        CanonicalRefErrorKind::AmbiguousRef
    );
    assert_eq!(
        fwd.resolve_native_uid("keeper-drive:files:B", false).unwrap(),
        "UID_B"
    );
    assert_eq!(
        fwd.resolve_native_uid("keeper-drive:files:B", true).unwrap(),
        "UID_B"
    );
    assert_eq!(
        fwd.resolve_native_uid("keeper-drive:folders:A", false).unwrap(),
        "UID_A"
    );
    assert_eq!(fwd.resolve_native_uid("A", true).unwrap(), "UID_A");

    // 2. Reverse order: canonical keeper-drive:files:B, then alias "B" for A.
    let mut rev = CanonicalRefIndex::new();
    rev.register(
        ResolvedNativeRef::new("UID_B", ref_b.clone(), RefSource::VerifiedCreate).unwrap(),
        &[],
    )
    .unwrap();
    rev.register(
        ResolvedNativeRef::new("UID_A", ref_a.clone(), RefSource::VerifiedCreate).unwrap(),
        &["B"],
    )
    .unwrap();
    assert_eq!(
        rev.lookup("B", true).unwrap_err().kind,
        CanonicalRefErrorKind::AmbiguousRef
    );
    assert_eq!(
        rev.lookup("B", false).unwrap_err().kind,
        CanonicalRefErrorKind::AmbiguousRef
    );
    assert_eq!(
        rev.resolve_native_uid("keeper-drive:files:B", false).unwrap(),
        "UID_B"
    );
    assert_eq!(
        rev.resolve_native_uid("keeper-drive:folders:A", false).unwrap(),
        "UID_A"
    );

    // 3. Same-canonical alias equal to its own bare leaf stays benign until a second ref collides.
    let ref_c = parse_canonical_ref("keeper-drive:files:C").unwrap();
    let ref_d = parse_canonical_ref("keeper-drive:folders:D").unwrap();
    let mut same = CanonicalRefIndex::new();
    same.register(
        ResolvedNativeRef::new("UID_C", ref_c.clone(), RefSource::Discovered).unwrap(),
        &["C"],
    )
    .unwrap();
    assert_eq!(same.resolve_native_uid("C", true).unwrap(), "UID_C");
    assert_eq!(same.resolve_native_uid("C", false).unwrap(), "UID_C");
    assert_eq!(
        same.resolve_native_uid("keeper-drive:files:C", false).unwrap(),
        "UID_C"
    );
    same.register(
        ResolvedNativeRef::new("UID_D", ref_d.clone(), RefSource::Discovered).unwrap(),
        &["C"],
    )
    .unwrap();
    assert_eq!(
        same.lookup("C", true).unwrap_err().kind,
        CanonicalRefErrorKind::AmbiguousRef
    );
    assert_eq!(
        same.lookup("C", false).unwrap_err().kind,
        CanonicalRefErrorKind::AmbiguousRef
    );
    assert_eq!(
        same.resolve_native_uid("keeper-drive:files:C", false).unwrap(),
        "UID_C"
    );
    assert_eq!(
        same.resolve_native_uid("keeper-drive:folders:D", false).unwrap(),
        "UID_D"
    );

    // 4. Colon-containing aliases (including known canonical ref shape) are rejected atomically.
    let mut colon = CanonicalRefIndex::new();
    let target_b =
        ResolvedNativeRef::new("UID_B", ref_b.clone(), RefSource::VerifiedCreate).unwrap();
    colon.register(target_b, &[]).unwrap();

    let attacker_a =
        ResolvedNativeRef::new("UID_A", ref_a.clone(), RefSource::Discovered).unwrap();
    for bad_alias in ["keeper-drive:files:B", "unknown:ns:B", "a:b"] {
        let err = colon
            .register(attacker_a.clone(), &["clean-alias", bad_alias])
            .unwrap_err();
        assert_eq!(
            err.kind,
            CanonicalRefErrorKind::InvalidRef,
            "expected InvalidRef for alias {bad_alias:?}"
        );
        assert_eq!(
            colon.lookup_canonical(&ref_a).unwrap_err().kind,
            CanonicalRefErrorKind::UnresolvedRef
        );
        assert_eq!(
            colon.lookup("clean-alias", false).unwrap_err().kind,
            CanonicalRefErrorKind::UnresolvedRef
        );
        assert_eq!(
            colon.lookup("A", true).unwrap_err().kind,
            CanonicalRefErrorKind::UnresolvedRef
        );
        assert_eq!(
            colon.resolve_native_uid("keeper-drive:files:B", false).unwrap(),
            "UID_B"
        );
        assert_eq!(colon.resolve_native_uid("B", true).unwrap(), "UID_B");
    }

    // Rejected duplicate canonical registration with a colon alias must not tombstone UID_B.
    let dup_b = ResolvedNativeRef::new("UID_B_DUP", ref_b.clone(), RefSource::Discovered).unwrap();
    assert_eq!(
        colon.register(dup_b, &["keeper-drive:files:B"]).unwrap_err().kind,
        CanonicalRefErrorKind::InvalidRef
    );
    assert_eq!(
        colon.resolve_native_uid("keeper-drive:files:B", false).unwrap(),
        "UID_B"
    );

    // Retry with valid aliases succeeds cleanly with no poisoned tombstone.
    colon.register(attacker_a, &["clean-alias"]).unwrap();
    assert_eq!(
        colon.resolve_native_uid("clean-alias", false).unwrap(),
        "UID_A"
    );
    assert_eq!(colon.resolve_native_uid("A", true).unwrap(), "UID_A");
    assert_eq!(
        colon.resolve_native_uid("keeper-drive:files:B", false).unwrap(),
        "UID_B"
    );
}

#[test]
fn governance_and_attachment_lookup_reject_ambiguity_and_unknown_prefix_truncation() {
    // 1. audit_refs_report must NOT falsely mark unknown prefix or embedded colon leaf VALID.
    let doc = json!({
        "records": [
            { "uid_ref": "shared", "folder_ref": "unknown:ns:shared" },
            { "uid_ref": "rec2", "folder_ref": "keeper-drive:folders:a:shared" },
            { "uid_ref": "a:b", "folder_ref": "keeper-drive:folders:a:b" }
        ]
    });
    let report = audit_refs_report(&doc);
    let refs = report["refs"].as_array().unwrap();
    let status_for = |target: &str| {
        refs.iter()
            .find(|r| r["target"] == target)
            .unwrap()["status"]
            .as_str()
            .unwrap()
    };
    assert_eq!(status_for("unknown:ns:shared"), "EXTERNAL");
    assert_eq!(status_for("keeper-drive:folders:a:shared"), "EXTERNAL");
    assert_eq!(status_for("keeper-drive:folders:a:b"), "VALID");

    // 2. blast_radius must report status=ambiguous instead of picking the first node.
    let ambig_doc = json!({
        "records": [
            { "uid_ref": "r1", "title": "DupTitle" },
            { "uid_ref": "r2", "title": "DupTitle" }
        ]
    });
    let br = blast_radius(&[], std::slice::from_ref(&ambig_doc), "DupTitle");
    assert_eq!(br["found"], false);
    assert_eq!(br["status"], "ambiguous");

    // 3. compute_vault_attachment_changes emits Conflict on duplicate live attachment names.
    let manifest: VaultManifestV1 = serde_json::from_value(json!({
        "schema": "keeper-vault.v1",
        "records": [{ "uid_ref": "r1", "title": "Rec", "type": "login" }],
        "attachments": [{ "uid_ref": "att1", "record_uid_ref": "r1", "name": "dup.txt", "content_text": "hi" }]
    }))
    .unwrap();
    let live = vec![LiveRecord {
        keeper_uid: "KREC1".to_string(),
        title: "Rec".to_string(),
        resource_type: "login".to_string(),
        folder_uid: None,
        marker: Some(serde_json::from_value(json!({ "uid_ref": "r1" })).unwrap()),
        payload: serde_json::from_value(json!({
            "attachments": [
                { "uid": "A1", "name": "dup.txt", "size": 2 },
                { "uid": "A2", "name": "dup.txt", "size": 2 }
            ]
        }))
        .unwrap(),
        owned: true,
    }];
    let changes = compute_vault_attachment_changes(&manifest, &live, "m", None, false);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].kind, ChangeKind::Conflict);
    assert!(changes[0].reason.as_deref().unwrap_or("").contains("ambiguous"));
}
