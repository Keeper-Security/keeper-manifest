import re

import pytest

from keeper_manifest.core.redact import (
    _PATTERNS,
    REDACTED,
    Redacted,
    _redact_argv,
    redact,
    redact_lines,
)


def test_redacted_wrapper_masks_str_repr_and_requires_reveal() -> None:
    wrapped = Redacted("hunter2")

    assert str(wrapped) == REDACTED
    assert repr(wrapped) == "Redacted(***redacted***)"
    assert wrapped.reveal() == "hunter2"


@pytest.mark.parametrize(
    "argv,expected",
    [
        (
            ["curl", "--token", "hunter2", "https://api"],
            ["curl", "--token", "<redacted>", "https://api"],
        ),
        (["app", "--password=hunter2"], ["app", "--password=<redacted>"]),
        (["pg", "-p", "hunter2", "db"], ["pg", "-p", "<redacted>", "db"]),
        (["app", "--client-secret=s3cr3t"], ["app", "--client-secret=<redacted>"]),
        (["plain", "token=hunter2"], ["plain", "token=***"]),
    ],
)
def test_redact_argv_masks_sensitive_flag_values(argv: list[str], expected: list[str]) -> None:
    assert _redact_argv(argv) == expected


def test_audit_run_reuses_core_argv_redactor() -> None:
    from keeper_manifest.cli._run.audit import _redact_argv as audit_redact_argv

    assert audit_redact_argv is _redact_argv


def test_redact_top_level_password() -> None:
    out = redact({"title": "ok", "password": "secret"})
    assert out["password"] == REDACTED
    assert out["title"] == "ok"


def test_redact_nested() -> None:
    out = redact(
        {
            "resources": [
                {
                    "title": "r",
                    "pam_settings": {"connection": {"administrative_credentials_uid_ref": "x"}},
                },
            ],
            "aws_secret_access_key": "SUPER",
            "notes": "",
        }
    )
    assert out["aws_secret_access_key"] == REDACTED
    assert out["resources"][0]["title"] == "r"


def test_redact_sequence_types() -> None:
    assert redact(("Bearer abcd1234567890", ["KEEPER_PASSWORD=hunter2"], 3)) == (
        "Bearer abcd***",
        ["KEEPER_PASSWORD=***"],
        3,
    )


def test_redact_empty_secret_left_alone() -> None:
    # empty string / None count as "not a live secret" to avoid noise
    assert redact({"password": ""}) == {"password": ""}


def test_redact_camel_case_secret_keys() -> None:
    out = redact(
        {
            "apiKey": "sk-testSECRETSECRETSECRET",
            "privateKey": "-----BEGIN PRIVATE KEY-----abc-----END PRIVATE KEY-----",
            "safe": "visible",
        }
    )

    assert out["apiKey"] == REDACTED
    assert out["privateKey"] == REDACTED
    assert out["safe"] == "visible"


def test_redact_webhook_url_fields() -> None:
    out = redact(
        {
            "slack_webhook_url": "https://hooks.slack.com/services/T000/B000/SECRET",
            "webhook_url": "https://example.invalid/hook/token",
            "safe": "visible",
        }
    )

    assert out["slack_webhook_url"] == REDACTED
    assert out["webhook_url"] == REDACTED
    assert out["safe"] == "visible"


@pytest.mark.parametrize(
    "key",
    [
        "pincode",
        "pin_code",
        "pinCode",
        "securityQuestion",
        "security_question",
        "secretQuestion",
        "ksm_config",
    ],
)
def test_redact_structured_secret_field_names(key: str) -> None:
    assert redact({key: "1234567890123456"})[key] == REDACTED


def test_patterns_are_exported_for_introspection() -> None:
    assert _PATTERNS
    assert all(isinstance(pattern, re.Pattern) for pattern, _replacement in _PATTERNS)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Authorization: Bearer eyJ.X.Y", "Authorization: Bearer eyJ***"),
        ("bearer abcd1234567890", "bearer abcd***"),
        ("Token zyx987opaque", "Token zyx9***"),
        ("KEEPER_PASSWORD=hunter2", "KEEPER_PASSWORD=***"),
        ("KEEPER_TOTP_SECRET=JBSWY3DPEHPK3PXP", "KEEPER_TOTP_SECRET=***"),
        ("KEEPER_EMAIL=a@b.com", "KEEPER_EMAIL=***"),
        ("KSM_CONFIG=abcdefghijklmnopqrstuvwxyz0123456789", "KSM_CONFIG=***"),
        (
            "KEEPER_MANIFEST_KSM_CONFIG=abcdefghijklmnopqrstuvwxyz0123456789",
            "KEEPER_MANIFEST_KSM_CONFIG=***",
        ),
        ("KSM_CONFIG_BASE64=abcdefghijklmnopqrstuvwxyz0123456789", "KSM_CONFIG_BASE64=***"),
        ("KEEPER_CREDENTIAL=abcdefghijklmnopqrstuvwxyz0123456789", "KEEPER_CREDENTIAL=***"),
        ("otp=123456", "otp=***"),
        ("totp_code='654321'", "totp_code='***'"),
        ("oneTimeCode: 112233", "oneTimeCode: ***"),
        ("mfa_code=778899", "mfa_code=***"),
        (
            "Hello otpauth://totp/Account?secret=JBSWY3DPEHPK3PXP&issuer=Foo",
            "Hello otpauth://totp/Account?secret=***&issuer=Foo",
        ),
        (
            "Random base32-looking JBSWY3DPEHPK3PXP nope",
            "Random base32-looking JB***XP nope",
        ),
        (
            "load ksm://keeper.example/records/abc?field=password&title=x now",
            "load ksm://keeper.example/*** now",
        ),
        (
            "load keeper://keeper.example/records/abc?field=password&title=x now",
            "load keeper://keeper.example/*** now",
        ),
        (
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature done",
            "jwt eyJhbG*** done",
        ),
        (
            "token=abcd1234567890",
            "token=***",
        ),
        (
            "launch EU:AbCdEfGhIjKlMnOpQrStUvwxYZ_1234 now",
            f"launch {REDACTED} now",
        ),
    ],
)
def test_redact_string_patterns(value: str, expected: str) -> None:
    assert redact(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("access_key=sk_live_SECRET123456", "access_key=***"),
        ("app_key=sk_live_SECRET123456", "app_key=***"),
        ("application_key=sk_live_SECRET123456", "application_key=***"),
        ("aws_access_key_id=AKIAIOSFODNN7EXAMPLE", "aws_access_key_id=***"),
        ("service_account_key=sk_live_SECRET123456", "service_account_key=***"),
        ("admin_private_key=sk_live_SECRET123456", "admin_private_key=***"),
        ("config_json=abcdefghijklmnopqrstuvwxyz0123456789", "config_json=***"),
        ("ksm_config=abcdefghijklmnopqrstuvwxyz0123456789", "ksm_config=***"),
        ("ksm_config_base64=abcdefghijklmnopqrstuvwxyz0123456789", "ksm_config_base64=***"),
        ("license_key='XXXX-YYYY-ZZZZ'", "license_key='***'"),
        ("card_number=4111111111111111", "card_number=***"),
        ("cvv=123", "cvv=***"),
        ("Authorization: Basic abcdefghijklmnop", "Authorization: Basic abcd***"),
    ],
)
def test_redact_string_patterns_cover_secret_field_assignments(value: str, expected: str) -> None:
    assert redact(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "Record UID ABC123def456GHI789jkl0 is shareable",
        # "Authorization: Basic ..." moved to positive cases: HTTP Basic headers
        # carry base64-encoded credentials and must be redacted.
        "bearer",
        # "token=abcd1234567890" moved to positive cases: 14-char value >= MIN_SECRET_LENGTH=4
        # and is now correctly redacted as a potential credential.
        "KEEPER_USERNAME=admin",
        "Hello otpauth://totp/Account?issuer=Foo",
        "Random base32-looking JBSWY3DPEHPK3PX nope",
        "Random base32-looking JBSWY3DPEHPK3PX9 nope",
        "ksm-ish https://keeper.example/record?query=secret",
        "ksm://keeper.example",
    ],
)
def test_redact_string_negative_cases(value: str) -> None:
    assert redact(value) == value


def test_redact_mixed_patterns_preserves_structure() -> None:
    value = "Mixed: Bearer abc; otpauth://totp/Account?secret=DEF; KEEPER_EMAIL=a@b.com"
    assert redact(value) == (
        "Mixed: Bearer abc***; otpauth://totp/Account?secret=***; KEEPER_EMAIL=***"
    )


def test_redact_lines_streams_redacted_strings() -> None:
    assert list(redact_lines(["Bearer abcd1234567890\n", "safe\n"])) == [
        "Bearer abcd***\n",
        "safe\n",
    ]


# --- Polish item 1: TOTP false positives in the redactor ---------------------
#
# Background: prior to this fix, a key like `enrol_totp` (bool intent flag) or
# `totp_issuer` (non-secret label string shown in authenticator apps) was
# matched by the substring sweep over `_SECRET_TOKENS` ("otp" matches inside
# "totp"), and `_redact_secret_value` collapsed non-secret intent fields to
# `REDACTED`. The fixes below - bool/None preservation plus explicit
# `_NON_SECRET_KEYS` exemptions for labels/counters - are pinned by these tests.


def test_bool_value_with_secret_keyed_field_not_redacted() -> None:
    assert redact({"enrol_totp": True}) == {"enrol_totp": True}
    assert redact({"enrol_totp": False}) == {"enrol_totp": False}


def test_int_value_with_secret_keyed_field_not_redacted() -> None:
    assert redact({"max_otp_retries": 3}) == {"max_otp_retries": 3}


def test_float_value_with_secret_keyed_field_not_redacted() -> None:
    assert redact({"otp_skew_seconds": 1.5}) == {"otp_skew_seconds": 1.5}


def test_none_value_with_secret_keyed_field_not_redacted() -> None:
    assert redact({"otp_seed": None}) == {"otp_seed": None}


def test_known_non_secret_string_label_not_redacted() -> None:
    assert redact({"totp_issuer": "Acme Corp"}) == {"totp_issuer": "Acme Corp"}


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("enrol_totp", True),
        ("enable_totp", False),
        ("totp_issuer", "Keeper Manifest"),
        ("totp_label", "demoview@example.com"),
        ("password_policy_id", "policy-strong-v2"),
        ("secret_path", "vault://msp/admin"),
        ("secret_ref", "rec.uid.demoview-stash"),
        ("credential_ref", "rec.uid.bastion-creds"),
        ("ksm_config_path", "/tmp/ksm-config.json"),
    ],
)
def test_non_secret_key_allow_list_preserves_values(key: str, value: object) -> None:
    assert redact({key: value}) == {key: value}


@pytest.mark.parametrize("key", ["config_json", "ksm_config", "ksm_config_base64"])
def test_credential_config_blob_keys_redacted(key: str) -> None:
    assert redact({key: "abcdefghijklmnopqrstuvwxyz0123456789"})[key] == REDACTED


def test_real_otp_seed_still_redacted() -> None:
    # Negative control: don't over-correct. A real base32 seed under `otp_seed`
    # must still be redacted because the key matches the substring sweep AND
    # is not in the explicit non-secret allow-list.
    assert redact({"otp_seed": "JBSWY3DPEHPK3PXP"})["otp_seed"] == REDACTED


def test_one_time_code_string_still_redacted() -> None:
    assert (
        redact(
            {
                "oneTimeCode": ("otpauth://totp/Acme:demoview?secret=JBSWY3DPEHPK3PXP&issuer=Acme"),
            }
        )["oneTimeCode"]
        == REDACTED
    )


def test_password_string_still_redacted() -> None:
    assert redact({"password": "hunter2hunter2hunter2"})["password"] == REDACTED


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("otp", 123456),
        ("totp_code", 654321),
        ("oneTimeCode", 112233),
        ("mfa_code", 778899),
        ("pin_code", 1234),
        ("password", 123456),
        ("account_number", 123456789),
        ("card_number", 4111111111111111),
        ("cvv", 123),
    ],
)
def test_numeric_secret_values_still_redacted(key: str, value: int) -> None:
    assert redact({key: value})[key] == REDACTED


def test_nested_dict_preserves_non_secret_scalars() -> None:
    # Nested under a non-secret-keyed parent so `redact()` recurses per-key.
    # The plan-shape this mirrors is `details: {...}` rows from the
    # msp-target-admin-bootstrap.v1 apply outcome, where the outer key
    # ("details") is non-secret but inner keys mix intent flags, labels,
    # and real seed material.
    out = redact(
        {
            "totp_issuer": "Keeper Manifest",
            "details": {
                "enrol_totp": True,
                "totp_issuer": "Keeper Manifest",
                "otp_seed": "JBSWY3DPEHPK3PXP",
                "password": "hunter2hunter2hunter2",
                "max_otp_retries": 5,
            },
        }
    )
    # Bools and label strings preserved at every depth...
    assert out["totp_issuer"] == "Keeper Manifest"
    assert out["details"]["enrol_totp"] is True
    assert out["details"]["totp_issuer"] == "Keeper Manifest"
    assert out["details"]["max_otp_retries"] == 5
    # ...real secret material still redacted at every depth.
    assert out["details"]["otp_seed"] == REDACTED
    assert out["details"]["password"] == REDACTED


def test_b2_01_rej_08_structural_command_secret_redaction_without_entropy_guessing() -> None:
    import json

    from keeper_manifest.core.redact import _redact_argv, redact_command_output

    low_entropy_repeat = "a" * 32  # pragma: allowlist secret
    low_entropy_phrase = "correct-horse-battery-staple-battery-staple"  # pragma: allowlist secret
    low_entropy_word = "passwordpasswordpassword"  # pragma: allowlist secret
    high_entropy_uid = "AbCdEfGhIjKlMnOpQrStUv"
    leading_hyphen_uid = "-dLUua1seJKPQnUMOsvM1Q"

    record_json = json.dumps(
        {
            "type": "login",
            "title": "Prod App",
            "fields": [
                {"type": "login", "value": ["svc-user"]},
                {"type": "password", "value": [low_entropy_word]},
            ],
        }
    )
    argv = [
        "record-update",
        "--record",
        high_entropy_uid,
        "--folder",
        leading_hyphen_uid,
        "--passphrase",
        low_entropy_phrase,
        f"f.password={low_entropy_repeat}",
        f"c.secret.api={low_entropy_word}",
        "--data",
        record_json,
    ]

    redacted_argv = _redact_argv(argv)
    joined_argv = " ".join(redacted_argv)
    assert low_entropy_repeat not in joined_argv
    assert low_entropy_phrase not in joined_argv
    assert low_entropy_word not in joined_argv
    assert high_entropy_uid in joined_argv
    assert leading_hyphen_uid in joined_argv

    raw_error = (
        f"Record {high_entropy_uid} in folder {leading_hyphen_uid} rejected values: "
        f"{low_entropy_repeat} | {low_entropy_phrase} | {low_entropy_word}"
    )
    scrubbed = redact_command_output(argv, raw_error)
    assert low_entropy_repeat not in scrubbed
    assert low_entropy_phrase not in scrubbed
    assert low_entropy_word not in scrubbed
    # REJ-08: high-entropy non-secret UIDs must NOT be corrupted by entropy heuristics.
    assert high_entropy_uid in scrubbed
    assert leading_hyphen_uid in scrubbed


def test_redact_sibling_secret_key_and_mapping_proxy() -> None:
    from types import MappingProxyType

    from keeper_manifest_mcp_server.redact import redact as mcp_redact

    field = {
        "type": "password",
        "value": ["super-secret-pw"],
        "api_key": "sibling-api-key",  # pragma: allowlist secret
    }
    core_out = redact(MappingProxyType(field))
    assert core_out["value"] == ["***redacted***"]
    assert core_out["api_key"] == "***redacted***"

    mcp_out = mcp_redact(field)
    assert mcp_out["value"] == "[REDACTED]"
    assert mcp_out["api_key"] == "[REDACTED]"


def test_redact_extended_token_and_secret_patterns() -> None:
    samples = [
        ("ghp_" + "A" * 24, "ghp_" + "A" * 24),
        ("github_pat_" + "B" * 24, "github_pat_" + "B" * 24),
        ("xoxb-" + "1234567890-abcdef", "xoxb-" + "1234567890-abcdef"),
        ("sk-ant-" + "C" * 24, "sk-ant-" + "C" * 24),
        ("https://alice:s3cr3tpw@db.example.com/app", "s3cr3tpw"),  # pragma: allowlist secret
        ("https://hooks.slack.com/services/T00/B00/XXXX", "T00/B00/XXXX"),
        ('password="my multi word secret"', "my multi word secret"),  # pragma: allowlist secret
        (
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsecret-body\n-----END PGP PRIVATE KEY BLOCK-----",  # pragma: allowlist secret
            "secret-body",
        ),
        ("sk-proj-" + "D" * 24, "sk-proj-" + "D" * 24),
        ("https://:emptytoken@db.example.com/app", "emptytoken"),  # pragma: allowlist secret
    ]
    for raw, leaked in samples:
        out = redact(raw)
        assert leaked not in out, f"leaked {leaked!r} in {out!r}"


def test_plan_explainer_and_markdown_redact_mapping_before_scalar() -> None:
    from keeper_manifest.cli.plan_output import _markdown_change_details
    from keeper_manifest.core.diff import Change, ChangeKind
    from keeper_manifest.core.plan_explainer import explain

    change = Change(
        kind=ChangeKind.UPDATE,
        resource_type="vault_record",
        uid_ref="rec-1",
        title="App",
        before={"value": "old-secret-val", "type": "password"},
        after={"value": "new-secret-val", "type": "password"},
    )
    md = _markdown_change_details(change)
    why = explain(change)
    for leaked in ("old-secret-val", "new-secret-val"):
        assert leaked not in md
        assert leaked not in why


def test_redacted_wrapper_hardening() -> None:
    import copy
    import pickle

    wrapped = Redacted("top-secret-value")  # pragma: allowlist secret
    assert not hasattr(wrapped, "__dict__")
    assert f"{wrapped}" == REDACTED
    assert f"{wrapped:>20}" == REDACTED
    assert format(wrapped, "s") == REDACTED
    for proto in range(pickle.HIGHEST_PROTOCOL + 1):
        with pytest.raises(TypeError, match="cannot be pickled"):
            pickle.dumps(wrapped, protocol=proto)
    with pytest.raises(TypeError, match="cannot be pickled"):
        copy.copy(wrapped)
    with pytest.raises(TypeError, match="cannot be pickled"):
        copy.deepcopy(wrapped)


def test_traffic_encryption_seed_and_totp_seed_redacted_and_sealed() -> None:
    from keeper_manifest.core.sealed import (
        find_credential_values,
        is_scalar_credential,
        is_secret_label,
    )

    canary = "synthetic-seed-value-001"  # pragma: allowlist secret
    for key in ("traffic_encryption_seed", "trafficEncryptionSeed", "totp_seed"):
        assert redact({key: canary})[key] == REDACTED
        assert is_scalar_credential(key, canary) is True
        findings = find_credential_values({"type": "pamUser", key: canary})
        assert any(f.field_type == key for f in findings), f"missing finding for {key}"

    assert is_secret_label("trafficEncryptionSeed") is True
    assert is_secret_label("traffic_encryption_seed") is True
    # Exact token match: unrelated "traffic_*" fields must not be over-redacted.
    assert redact({"traffic_direction": "inbound"}) == {"traffic_direction": "inbound"}
    assert redact({"traffic_mode": "proxy"}) == {"traffic_mode": "proxy"}


def test_sealed_and_redact_handle_typeless_labels_and_homoglyphs() -> None:
    from keeper_manifest.core.sealed import find_credential_values, is_secret_label

    canary = "synthetic-homoglyph-val-42"  # pragma: allowlist secret
    homoglyph_token = "t\u043eken"  # Cyrillic 'о' (U+043E)

    # Redaction detects homoglyph keys.
    assert redact({homoglyph_token: canary})[homoglyph_token] == REDACTED
    assert redact({"type": "text", "label": homoglyph_token, "value": [canary]})["value"] == [
        REDACTED
    ]

    # Sealed label detection folds confusables before ASCII folding.
    assert is_secret_label(homoglyph_token) is True
    assert is_secret_label("p\u0430ssw\u043erd") is True

    # Typed fields using name or key (including homoglyph) are flagged.
    for attr in ("label", "name", "key"):
        findings = find_credential_values(
            {"records": [{"fields": [{"type": "text", attr: homoglyph_token, "value": [canary]}]}]}
        )
        assert findings, f"missing typed finding for {attr}"

    # Typeless {label, value}, {name, value}, and {key, value} are scanned.
    for attr in ("label", "name", "key"):
        findings = find_credential_values(
            {"records": [{"custom": [{attr: homoglyph_token, "value": canary}]}]}
        )
        assert findings, f"missing typeless finding for {attr}"

    # Non-secret typeless {name, value} with nested secret still recurses into value.
    nested = find_credential_values({"items": [{"name": "wrapper", "value": {"password": canary}}]})
    assert any(f.path.endswith(".value.password") for f in nested)


def test_sealed_checks_all_label_name_key_attributes_without_shadowing() -> None:
    from keeper_manifest.core.sealed import find_credential_values

    shadow_cases = [
        {"label": "display_note", "name": "api_token", "value": "SYNTHETIC_SHADOW_VAL"},
        {
            "type": "text",
            "label": "display_note",
            "name": "api_token",
            "value": ["SYNTHETIC_SHADOW_VAL"],
        },
        {"label": "display_note", "key": "password", "value": "SYNTHETIC_SHADOW_VAL"},
        {"label": "allow_mode", "name": "api_token", "value": 123456},
    ]
    for entry in shadow_cases:
        findings = find_credential_values({"records": [{"custom": [entry]}]})
        assert findings, f"benign label shadowed secret attribute in {entry!r}"


@pytest.mark.parametrize(
    "label",
    [
        "db_pw",
        "admin_pin",
        "card_cvv",
        "card_cvc",
        "user_ssn",
        "login_otp",
        "pw_prod",
        "db_\u0440w",  # Cyrillic 'р' (U+0440) -> 'p'
        "login_\u043etp",  # Cyrillic 'о' (U+043E) -> 'o'
    ],
)
def test_sealed_detects_underscore_separated_short_secret_tokens(label: str) -> None:
    from keeper_manifest.core.sealed import find_credential_values

    canary = "SYNTHETIC_SHORT_TOKEN_VAL"  # pragma: allowlist secret
    findings = find_credential_values(
        {"records": [{"fields": [{"type": "text", "label": label, "value": [canary]}]}]}
    )
    assert findings, f"missed underscore-separated short secret label {label!r}"
