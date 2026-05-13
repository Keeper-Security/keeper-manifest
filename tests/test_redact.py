import re

import pytest

from keeper_manifest.core.redact import _PATTERNS, REDACTED, redact, redact_lines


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
        (
            "Hello otpauth://totp/Account?secret=JBSWY3DPEHPK3PXP&issuer=Foo",
            "Hello otpauth://totp/Account?secret=JB***XP&issuer=Foo",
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
            "launch EU:AbCdEfGhIjKlMnOpQrStUvwxYZ_1234 now",
            f"launch {REDACTED} now",
        ),
    ],
)
def test_redact_string_patterns(value: str, expected: str) -> None:
    assert redact(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "Record UID ABC123def456GHI789jkl0 is shareable",
        "Authorization: Basic abcdefghijklmnop",
        "bearer",
        "token=abcd1234567890",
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
# "totp"), and `_redact_secret_value` collapsed *every* non-empty value to
# `REDACTED` regardless of type. The two fixes below — type-aware bypass for
# bool/int/float/None, plus an explicit `_NON_SECRET_KEYS` exemption — are
# pinned by these tests.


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
        ("totp_label", "demoview@augenblik.eu"),
        ("password_policy_id", "policy-strong-v2"),
        ("secret_path", "vault://msp/admin"),
        ("secret_ref", "rec.uid.demoview-stash"),
        ("credential_ref", "rec.uid.bastion-creds"),
    ],
)
def test_non_secret_key_allow_list_preserves_values(key: str, value: object) -> None:
    assert redact({key: value}) == {key: value}


def test_real_otp_seed_still_redacted() -> None:
    # Negative control: don't over-correct. A real base32 seed under `otp_seed`
    # must still be redacted because the key matches the substring sweep AND
    # is not in the explicit non-secret allow-list.
    assert redact({"otp_seed": "JBSWY3DPEHPK3PXP"})["otp_seed"] == REDACTED


def test_one_time_code_string_still_redacted() -> None:
    assert (
        redact(
            {
                "oneTimeCode": (
                    "otpauth://totp/Acme:demoview?secret=JBSWY3DPEHPK3PXP&issuer=Acme"
                ),
            }
        )["oneTimeCode"]
        == REDACTED
    )


def test_password_string_still_redacted() -> None:
    assert redact({"password": "hunter2hunter2hunter2"})["password"] == REDACTED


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
