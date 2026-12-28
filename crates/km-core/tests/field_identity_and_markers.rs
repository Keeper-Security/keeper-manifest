use km_core::{
    LiveRecord, RESERVED_SYSTEM_MARKER_LABELS, canonical_collision_key, compute_vault_diff,
    field_label_eq, fold_alnum_unicode, has_disallowed_control_char, is_ownership_marker_label,
    is_primary_marker_label, is_reserved_marker_label, strip_typed_prefix, validate_field_label,
};
use km_schema::{
    UNICODE_POLICY_VERSION, UNICODE_VERSION, VaultManifestV1, is_alnum_label_char,
    is_disallowed_label_category, nfc_17,
};
use serde_json::{json, Value};

fn vault_doc_with_custom(custom: Value) -> Value {
    json!({
        "schema": "keeper-vault.v1",
        "name": "field-id-test",
        "records": [{
            "uid_ref": "rec.one",
            "type": "login",
            "title": "Test Record",
            "custom": custom
        }]
    })
}

fn vault_doc_with_fields(fields: Value) -> Value {
    json!({
        "schema": "keeper-vault.v1",
        "name": "field-id-test",
        "records": [{
            "uid_ref": "rec.one",
            "type": "login",
            "title": "Test Record",
            "fields": fields
        }]
    })
}

#[test]
fn non_latin_labels_preserved_and_casefold_collisions_rejected() {
    let ok = vault_doc_with_custom(json!([
        {"type": "text", "label": "秘密", "value": ["v1"]},
        {"type": "text", "label": "机密", "value": ["v2"]},
        {"type": "text", "label": "Пароль", "value": ["v3"]}
    ]));
    assert!(
        VaultManifestV1::from_document(&ok).is_ok(),
        "distinct non-Latin labels must remain valid"
    );

    let cyrillic_dup = vault_doc_with_custom(json!([
        {"type": "text", "label": "Пароль", "value": ["v1"]},
        {"type": "text", "label": "пароль", "value": ["v2"]}
    ]));
    assert!(VaultManifestV1::from_document(&cyrillic_dup).is_err());

    let umlaut_dup = vault_doc_with_custom(json!([
        {"type": "text", "label": "Ä", "value": ["v1"]},
        {"type": "text", "label": "ä", "value": ["v2"]}
    ]));
    assert!(VaultManifestV1::from_document(&umlaut_dup).is_err());

    let fields_cyrillic_dup = vault_doc_with_fields(json!([
        {"type": "text", "label": "Пароль", "value": ["v1"]},
        {"type": "secret", "label": "пароль", "value": ["v2"]}
    ]));
    assert!(VaultManifestV1::from_document(&fields_cyrillic_dup).is_err());
}

#[test]
fn normalized_and_exact_duplicate_labels_rejected() {
    for pair in [
        ("API Key", "API Key"),
        ("API-Key", "api key"),
        ("api_key", "API Key"),
    ] {
        let custom_doc = vault_doc_with_custom(json!([
            {"type": "text", "label": pair.0, "value": ["a"]},
            {"type": "text", "label": pair.1, "value": ["b"]}
        ]));
        assert!(
            VaultManifestV1::from_document(&custom_doc).is_err(),
            "custom collision pair {:?} must be rejected",
            pair
        );

        let fields_doc = vault_doc_with_fields(json!([
            {"type": "text", "label": pair.0, "value": ["a"]},
            {"type": "text", "label": pair.1, "value": ["b"]}
        ]));
        assert!(
            VaultManifestV1::from_document(&fields_doc).is_err(),
            "fields collision pair {:?} must be rejected",
            pair
        );
    }

    // Also reject collision across label vs key vs name aliases
    let alias_dup = vault_doc_with_custom(json!([
        {"type": "text", "label": "API-Key", "value": ["a"]},
        {"key": "api key", "value": ["b"]}
    ]));
    assert!(VaultManifestV1::from_document(&alias_dup).is_err());
}

#[test]
fn punctuation_only_empty_and_disallowed_unicode_chars_rejected() {
    let invalid_labels = [
        "",
        "   ",
        "---",
        "___:::",
        "API\u{00AD}Key",
        "API\u{061C}Key",
        "API\u{180E}Key",
        "API\u{200B}Key",
        "API\u{0378}Key",
        "API\u{E000}Key",
        "API\u{0007}Key",
        "api\u{200b}key",
        "api\u{feff}key",
        "api\u{202e}key",
        "api\u{0007}key",
        "api\u{e000}key",
    ];
    for lbl in invalid_labels {
        let doc = vault_doc_with_custom(json!([
            {"type": "text", "label": lbl, "value": ["x"]}
        ]));
        assert!(
            VaultManifestV1::from_document(&doc).is_err(),
            "label {:?} must be rejected",
            lbl
        );
        let fields_doc = vault_doc_with_fields(json!([
            {"type": "text", "label": lbl, "value": ["x"]}
        ]));
        assert!(
            VaultManifestV1::from_document(&fields_doc).is_err(),
            "field label {:?} must be rejected",
            lbl
        );
        assert!(
            validate_field_label(lbl, "custom[0].label").is_err(),
            "validate_field_label must reject {:?}",
            lbl
        );
        assert_eq!(
            canonical_collision_key(lbl),
            None,
            "canonical_collision_key must return None for {:?}",
            lbl
        );
    }
    assert_eq!(UNICODE_VERSION, "17.0.0");
    assert_eq!(UNICODE_POLICY_VERSION, "17.0.0");
    assert!(is_disallowed_label_category('\u{00AD}'));
    assert!(is_disallowed_label_category('\u{061C}'));
    assert!(is_disallowed_label_category('\u{180E}'));
    assert!(is_disallowed_label_category('\u{200B}'));
    assert!(is_disallowed_label_category('\u{0378}'));
    assert!(is_disallowed_label_category('\u{E000}'));
    assert!(is_disallowed_label_category('\u{0007}'));
    assert!(has_disallowed_control_char("API\u{00AD}Key"));
    assert!(has_disallowed_control_char("API\u{061C}Key"));
    assert!(has_disallowed_control_char("API\u{180E}Key"));
    assert!(has_disallowed_control_char("API\u{200B}Key"));
    assert!(has_disallowed_control_char("API\u{0378}Key"));
    assert!(has_disallowed_control_char("API\u{E000}Key"));
    assert!(has_disallowed_control_char("API\u{0007}Key"));
    assert!(has_disallowed_control_char("a\u{200b}b"));
    assert!(has_disallowed_control_char("a\u{2060}b"));
    assert!(has_disallowed_control_char("a\u{f0000}b"));
    assert!(!has_disallowed_control_char("秘密-API_Key 123"));
}

#[test]
fn all_reserved_system_markers_and_typed_prefixes_rejected() {
    assert_eq!(RESERVED_SYSTEM_MARKER_LABELS.len(), 12);
    for marker in RESERVED_SYSTEM_MARKER_LABELS {
        let variants = [
            (*marker).to_string(),
            marker.to_uppercase(),
            format!("$text:{marker}"),
            format!("  $secret: {marker}  "),
        ];
        for v in &variants {
            assert!(
                is_reserved_marker_label(v),
                "expected '{v}' to be recognized as reserved"
            );
            let doc_label = vault_doc_with_custom(json!([
                {"type": "text", "label": v, "value": ["spoof"]}
            ]));
            assert!(
                VaultManifestV1::from_document(&doc_label).is_err(),
                "custom label '{v}' must be rejected"
            );
            let doc_key = vault_doc_with_custom(json!([
                {"key": v, "value": ["spoof"]}
            ]));
            assert!(
                VaultManifestV1::from_document(&doc_key).is_err(),
                "custom key '{v}' must be rejected"
            );
            let doc_field = vault_doc_with_fields(json!([
                {"type": "text", "label": v, "value": ["spoof"]}
            ]));
            assert!(
                VaultManifestV1::from_document(&doc_field).is_err(),
                "field label '{v}' must be rejected"
            );
        }
        let doc_type = vault_doc_with_custom(json!([
            {"type": marker, "label": "ok_label", "value": ["spoof"]}
        ]));
        assert!(
            VaultManifestV1::from_document(&doc_type).is_err(),
            "custom type '{marker}' must be rejected"
        );
    }
    assert_eq!(
        strip_typed_prefix("$text:keeper_declarative_manager"),
        "keeper_declarative_manager"
    );
    assert_eq!(strip_typed_prefix("$oneTimeCode:"), "");
    assert_eq!(strip_typed_prefix("plain_label"), "plain_label");
}

#[test]
fn cross_language_parity_vectors() {
    let vectors: &[(&str, Option<&str>, bool)] = &[
        ("API-Key", Some("apikey"), false),
        ("api key", Some("apikey"), false),
        ("API_Key", Some("apikey"), false),
        ("秘密", Some("秘密"), false),
        ("机密", Some("机密"), false),
        ("Пароль", Some("пароль"), false),
        ("пароль", Some("пароль"), false),
        ("Ä", Some("ä"), false),
        ("ä", Some("ä"), false),
        ("---", None, false),
        ("   ", None, false),
        ("bad\u{200b}key", None, false),
        ("keeper_declarative_manager", Some("keeperdeclarativemanager"), true),
        ("$text:keeper_declarative_manager", Some("textkeeperdeclarativemanager"), true),
        ("_keeper_manifest", Some("keepermanifest"), true),
        ("__keeper_manifest", Some("keepermanifest"), true),
        ("keeper_manifest", Some("keepermanifest"), true),
        ("keeper_declarative_payload", Some("keeperdeclarativepayload"), true),
        ("keeper_manifest_policy", Some("keepermanifestpolicy"), true),
        ("keeper_manifest_email", Some("keepermanifestemail"), true),
        ("__email_config__", Some("emailconfig"), true),
        ("km_policy_payload", Some("kmpolicypayload"), true),
        ("__km_mcp_agent_uid", Some("kmmcpagentuid"), true),
        ("keeper_manifest_sha256", Some("keepermanifestsha256"), true),
        ("manifest_yaml", Some("manifestyaml"), false),
    ];

    for (raw, expected_key, expected_reserved) in vectors {
        assert_eq!(
            canonical_collision_key(raw).as_deref(),
            *expected_key,
            "collision key mismatch for {:?}",
            raw
        );
        assert_eq!(
            is_reserved_marker_label(raw),
            *expected_reserved,
            "reserved marker mismatch for {:?}",
            raw
        );
    }
}

#[test]
fn diff_filter_custom_ignores_all_reserved_markers_and_keeps_non_latin_distinct() {
    let manifest_doc = vault_doc_with_custom(json!([
        {"type": "text", "label": "秘密", "value": ["alpha"]},
        {"type": "text", "label": "机密", "value": ["beta"]}
    ]));
    let manifest = VaultManifestV1::from_document(&manifest_doc).expect("valid manifest");
    let mut live_custom = vec![
        json!({"type": "text", "label": "秘密", "value": ["alpha"]}),
        json!({"type": "text", "label": "机密", "value": ["beta"]}),
    ];
    for marker in RESERVED_SYSTEM_MARKER_LABELS {
        live_custom.push(json!({"type": "text", "label": marker, "value": ["internal"]}));
    }
    let marker = km_core::encode_marker("rec.one", "field-id-test", "login", None);
    let live = vec![LiveRecord {
        keeper_uid: "live_uid_1".to_string(),
        title: "Test Record".to_string(),
        resource_type: "login".to_string(),
        folder_uid: None,
        payload: json!({
            "type": "login",
            "title": "Test Record",
            "custom": live_custom,
        })
        .as_object()
        .cloned()
        .unwrap(),
        marker: Some(marker),
        owned: true,
    }];
    let changes =
        compute_vault_diff(&manifest, &live, "field-id-test", false, false).expect("diff ok");
    assert!(
        changes.iter().all(|c| c.kind == km_core::ChangeKind::Noop),
        "reserved markers must not cause phantom drift: {:?}",
        changes
    );
}

#[test]
fn unicode_nfc_full_casefold_parity_vectors() {
    let must_collide: &[(&str, &str)] = &[
        ("Maße", "Masse"),
        ("Straße", "STRASSE"),
        ("é", "e\u{0301}"),
        ("É", "E\u{0301}"),
        ("Café", "Cafe\u{0301}"),
        ("ﬁle", "file"),
        ("ﬂag", "flag"),
        ("µs", "μs"),
        ("Όσος", "όσοσ"),
        ("Пароль", "пароль"),
        ("API-Key", "api key"),
        ("ſtring", "string"),
        ("ẞ", "ss"),
        ("X\u{1C89}", "x\u{1c8a}"),
        ("X\u{A7CB}", "x\u{0264}"),
        ("X\u{10D50}", "x\u{10d70}"),
        ("e\u{1ADD}\u{0301}", "\u{00E9}\u{1ADD}"),
    ];
    for (a, b) in must_collide {
        let ka = canonical_collision_key(a);
        let kb = canonical_collision_key(b);
        assert!(ka.is_some(), "collision key must be non-empty for {:?}", a);
        assert_eq!(ka, kb, "expected collision for ({:?}, {:?})", a, b);

        let custom_doc = vault_doc_with_custom(json!([
            {"type": "text", "label": a, "value": ["v1"]},
            {"type": "text", "label": b, "value": ["v2"]}
        ]));
        assert!(
            VaultManifestV1::from_document(&custom_doc).is_err(),
            "custom duplicate pair ({:?}, {:?}) must be rejected",
            a,
            b
        );
    }

    let must_stay_distinct: &[(&str, &str)] = &[("秘密", "机密"), ("パスワード", "秘密")];
    for (a, b) in must_stay_distinct {
        assert_ne!(
            canonical_collision_key(a),
            canonical_collision_key(b),
            "expected distinct keys for ({:?}, {:?})",
            a,
            b
        );
        let custom_doc = vault_doc_with_custom(json!([
            {"type": "text", "label": a, "value": ["v1"]},
            {"type": "text", "label": b, "value": ["v2"]}
        ]));
        assert!(
            VaultManifestV1::from_document(&custom_doc).is_ok(),
            "distinct pair ({:?}, {:?}) must be accepted",
            a,
            b
        );
    }

    // field_label_eq checks NFC + trim + full Unicode casefold (punctuation preserved)
    assert!(field_label_eq("Maße", "MASSE"));
    assert!(field_label_eq("Straße", "STRASSE"));
    assert!(field_label_eq("  Café  ", "cafe\u{0301}"));
    assert!(field_label_eq("É", "e\u{0301}"));
    assert!(field_label_eq("ﬁle", "FILE"));
    assert!(field_label_eq("µs", "μs"));
    assert!(field_label_eq("Όσος", "όσοσ"));
    assert!(field_label_eq("Пароль", "пароль"));
    assert!(!field_label_eq("API-Key", "api key"));
    assert!(!field_label_eq("秘密", "机密"));
    assert!(field_label_eq("X\u{1C89}", "x\u{1c8a}"));
    assert!(field_label_eq("X\u{A7CB}", "x\u{0264}"));
    assert!(field_label_eq("X\u{10D50}", "x\u{10d70}"));
    assert!(field_label_eq("e\u{1ADD}\u{0301}", "\u{00E9}\u{1ADD}"));
    assert_eq!(
        canonical_collision_key("X\u{1C89}").as_deref(),
        Some("x\u{1c8a}")
    );
    assert_eq!(
        canonical_collision_key("X\u{A7CB}").as_deref(),
        Some("x\u{0264}")
    );
    assert_eq!(
        canonical_collision_key("X\u{10D50}").as_deref(),
        Some("x\u{10d70}")
    );
    assert_eq!(
        canonical_collision_key("e\u{1ADD}\u{0301}").as_deref(),
        Some("\u{00E9}")
    );
    // Other_Alphabetic Mn/Mc/So scalars are excluded by Unicode 17.0.0 L*|N* policy
    // so Rust matches Python str.isalnum() identically.
    for ch in ['\u{05B0}', '\u{0903}', '\u{1ADD}', '\u{24B6}'] {
        assert!(
            !is_alnum_label_char(ch),
            "expected non-alnum under L*|N* policy for U+{:04X}",
            ch as u32
        );
    }
    assert_eq!(canonical_collision_key("\u{24B6}"), None);
    assert_eq!(canonical_collision_key("\u{05B0}"), None);
    assert_eq!(canonical_collision_key("\u{0903}"), None);
    assert_eq!(canonical_collision_key("\u{1ADD}"), None);
    // Unicode 18.0.0-only combining mark U+05C8 is unassigned (ccc=0) in Unicode 17.0.0.
    assert_eq!(nfc_17("a\u{05C8}\u{0301}"), "a\u{05C8}\u{0301}");
    assert_eq!(fold_alnum_unicode("a\u{05C8}\u{0301}"), "a");
    assert_eq!(canonical_collision_key("a\u{05C8}\u{0301}"), None);
}

#[test]
fn reserved_marker_aliases_and_invisible_chars_rejected() {
    let aliases: &[(&str, bool, bool)] = &[
        ("keeper declarative manager", true, true),
        ("keeper-declarative-manager", true, true),
        ("keeper.declarative.manager", true, true),
        ("KEEPER:DECLARATIVE:MANAGER", true, true),
        ("$text:keeper-declarative-manager", true, true),
        ("$keeper-declarative-manager:foo", true, true),
        ("keeper\u{200b}_declarative_manager", true, true),
        ("keeper manifest", true, false),
        ("keeper-manifest", true, false),
        ("email config", false, false),
        ("email-config", false, false),
        ("km policy payload", false, false),
        ("km-mcp-agent-uid", false, false),
        ("keeper-manifest-sha256", false, false),
    ];

    for (alias, expect_ownership, expect_primary) in aliases {
        assert!(
            is_reserved_marker_label(alias),
            "expected reserved for {:?}",
            alias
        );
        assert_eq!(
            is_ownership_marker_label(alias),
            *expect_ownership,
            "ownership mismatch for {:?}",
            alias
        );
        assert_eq!(
            is_primary_marker_label(alias),
            *expect_primary,
            "primary mismatch for {:?}",
            alias
        );

        let custom_label_doc = vault_doc_with_custom(json!([
            {"type": "text", "label": alias, "value": ["spoof"]}
        ]));
        assert!(
            VaultManifestV1::from_document(&custom_label_doc).is_err(),
            "custom label alias {:?} must be rejected",
            alias
        );

        let custom_type_doc = vault_doc_with_custom(json!([
            {"type": alias, "label": "ok_field", "value": ["spoof"]}
        ]));
        assert!(
            VaultManifestV1::from_document(&custom_type_doc).is_err(),
            "custom type alias {:?} must be rejected",
            alias
        );

        let fields_label_doc = vault_doc_with_fields(json!([
            {"type": "text", "label": alias, "value": ["spoof"]}
        ]));
        assert!(
            VaultManifestV1::from_document(&fields_label_doc).is_err(),
            "field label alias {:?} must be rejected",
            alias
        );
    }

    // Invisible char stays caught by fold_alnum_unicode / is_reserved_marker_label
    // while canonical_collision_key still fails closed (None).
    assert_eq!(
        fold_alnum_unicode("keeper\u{200b}_declarative_manager"),
        "keeperdeclarativemanager"
    );
    assert_eq!(
        canonical_collision_key("keeper\u{200b}_declarative_manager"),
        None
    );

    // filter_custom ignores all reserved alias forms (including punctuation/prefix/invisible)
    let manifest_doc = vault_doc_with_custom(json!([
        {"type": "text", "label": "Café", "value": ["espresso"]}
    ]));
    let manifest = VaultManifestV1::from_document(&manifest_doc).expect("valid manifest");
    let mut live_custom = vec![json!({"type": "text", "label": "cafe\u{0301}", "value": ["espresso"]})];
    for (alias, _, _) in aliases {
        live_custom.push(json!({"type": "text", "label": alias, "value": ["internal"]}));
    }
    let marker = km_core::encode_marker("rec.one", "field-id-test", "login", None);
    let live = vec![LiveRecord {
        keeper_uid: "live_uid_2".to_string(),
        title: "Test Record".to_string(),
        resource_type: "login".to_string(),
        folder_uid: None,
        payload: json!({
            "type": "login",
            "title": "Test Record",
            "custom": live_custom,
        })
        .as_object()
        .cloned()
        .unwrap(),
        marker: Some(marker),
        owned: true,
    }];
    let changes =
        compute_vault_diff(&manifest, &live, "field-id-test", false, false).expect("diff ok");
    assert!(
        changes.iter().all(|c| c.kind == km_core::ChangeKind::Noop),
        "reserved marker aliases and NFC/casefold equivalents must not cause drift: {:?}",
        changes
    );
}
