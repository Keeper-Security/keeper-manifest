"""Holdout tests for Keeper share-link redaction and holds_secret()."""

from __future__ import annotations

import pytest

from keeper_manifest.core._diff_fields import _vault_keep_live_custom_secrets
from keeper_manifest.core.redact import holds_secret, redact

_SYNTH_KEY = "Zk3vQw8LpT5nXy2BdR7mHc4JsF6gUa9E"  # pragma: allowlist secret
_SYNTH_SECRET = "synthetic-test-val-99"  # pragma: allowlist secret


@pytest.mark.parametrize(
    "link",
    [
        f"https://keepersecurity.com/vault/share/#{_SYNTH_KEY}",
        f"https://keepersecurity.eu/vault/share/#{_SYNTH_KEY}",
        f"HTTPS://KeeperSecurity.COM/vault/share/#{_SYNTH_KEY}",
        f"https://eu.keepersecurity.eu/vault/share/#{_SYNTH_KEY}",
    ],
)
def test_share_link_fragments_are_redacted_and_detected(link: str) -> None:
    assert _SYNTH_KEY not in redact(f"see {link}")
    assert holds_secret(link)
    assert holds_secret([link])
    assert holds_secret({"url": link})


def test_holds_secret_detects_url_userinfo_and_otpauth_but_ignores_uids_and_anchors() -> None:
    assert holds_secret(f"https://svc:{_SYNTH_SECRET}@h.example.com")
    assert holds_secret("otpauth://totp/Example:svc?secret=JBSWY3DPEHPK3PXP&issuer=Example")
    assert not holds_secret("AAAAAAAAAAAAAAAAAAAAAA")
    assert not holds_secret(["AbCdEfGhIjKlMnOpQrStUv", "https://example.com/#/route/settings"])
    assert not holds_secret("https://keepersecurity.com/vault/share/#short")
    assert not holds_secret("https://example.com/page#anchor1234567890abcdef")


def test_vault_keep_live_custom_secrets_preserves_secret_values_and_clears_plain() -> None:
    share_link = f"https://keepersecurity.eu/vault/share/#{_SYNTH_KEY}"
    live = [{"type": "url", "label": "One-Time Share", "value": [share_link]}]
    named = [{"type": "url", "label": "One-Time Share", "value": []}]
    assert _vault_keep_live_custom_secrets(named, live) == live

    # Unicode NFC/NFD equivalence matches via _vault_norm_field_label.
    live_nfc = [{"type": "url", "label": "Cl\u00e9 Partage", "value": [share_link]}]
    named_nfd = [{"type": "url", "label": "Cle\u0301 Partage", "value": []}]
    assert _vault_keep_live_custom_secrets(named_nfd, live_nfc) == live_nfc

    # Ordinary URL named without a value still means clear it.
    plain = [{"type": "url", "label": "One-Time Share", "value": ["https://example.com/a#top"]}]
    assert _vault_keep_live_custom_secrets(named, plain) == named


def test_vault_keep_live_custom_secrets_handles_name_key_and_typeless_entries() -> None:
    secret_val = ["synthetic-live-token-123"]  # pragma: allowlist secret
    cases = [
        (
            [{"type": "text", "name": "api_token", "value": ""}],
            [{"type": "text", "name": "api_token", "value": secret_val}],
        ),
        (
            [{"type": "text", "key": "api_token", "value": ""}],
            [{"type": "text", "key": "api_token", "value": secret_val}],
        ),
        (
            [{"label": "api_token", "value": ""}],
            [{"label": "api_token", "value": "synthetic-live-token-123"}],
        ),
        (
            [{"name": "api_token", "value": ""}],
            [{"name": "api_token", "value": "synthetic-live-token-123"}],
        ),
        (
            [{"key": "api_token", "value": ""}],
            [{"key": "api_token", "value": "synthetic-live-token-123"}],
        ),
        (
            [{"label": "api_token", "value": []}],
            [{"label": "api_token", "value": secret_val}],
        ),
        (
            [{"name": "api_token", "value": None}],
            [{"name": "api_token", "value": "synthetic-live-token-123"}],
        ),
    ]
    for desired, live in cases:
        assert _vault_keep_live_custom_secrets(desired, live) == live

    # Plain typeless non-secret field with empty value is still cleared.
    plain_desired = [{"label": "display_note", "value": ""}]
    plain_live = [{"label": "display_note", "value": "old note"}]
    assert _vault_keep_live_custom_secrets(plain_desired, plain_live) == plain_desired


def test_vault_keep_live_custom_secrets_preserves_across_typed_and_typeless() -> None:
    secret_str = "synthetic-cross-shape-secret-99"  # pragma: allowlist secret

    # Live typeless -> patch typed empty (list and scalar shapes).
    live_typeless = [{"label": "api_token", "value": secret_str}]
    desired_typed_list = [{"type": "text", "label": "api_token", "value": []}]
    assert _vault_keep_live_custom_secrets(desired_typed_list, live_typeless) == [
        {"type": "text", "label": "api_token", "value": [secret_str]}
    ]
    desired_typed_scalar = [{"type": "text", "label": "api_token", "value": ""}]
    assert _vault_keep_live_custom_secrets(desired_typed_scalar, live_typeless) == [
        {"type": "text", "label": "api_token", "value": secret_str}
    ]

    # Live typed -> patch typeless empty preserves the full live typed custom-field entry.
    live_typed = [{"type": "text", "label": "api_token", "value": [secret_str]}]
    desired_typeless_scalar = [{"label": "api_token", "value": ""}]
    assert _vault_keep_live_custom_secrets(desired_typeless_scalar, live_typed) == live_typed
    desired_typeless_none = [{"label": "api_token", "value": None}]
    assert _vault_keep_live_custom_secrets(desired_typeless_none, live_typed) == live_typed
    desired_typeless_list = [{"label": "api_token", "value": []}]
    assert _vault_keep_live_custom_secrets(desired_typeless_list, live_typed) == live_typed

    # Live typed secret field with non-secret label -> patch typeless empty preserves full entry.
    live_typed_secret = [{"type": "password", "label": "custom_alpha", "value": [secret_str]}]
    desired_typeless_nonsecret = [{"label": "custom_alpha", "value": ""}]
    assert (
        _vault_keep_live_custom_secrets(desired_typeless_nonsecret, live_typed_secret)
        == live_typed_secret
    )

    # Ambiguous live entries sharing norm_label do not guess.
    ambiguous_live = [
        {"type": "text", "label": "api_token", "value": ["a"]},
        {"type": "password", "label": "api_token", "value": ["b"]},
    ]
    assert (
        _vault_keep_live_custom_secrets(desired_typeless_scalar, ambiguous_live)
        == desired_typeless_scalar
    )

    # Plain non-secret field across typed/typeless still clears.
    assert _vault_keep_live_custom_secrets(
        [{"type": "text", "label": "display_note", "value": []}],
        [{"label": "display_note", "value": "old note"}],
    ) == [{"type": "text", "label": "display_note", "value": []}]


def test_vault_keep_live_custom_secrets_does_not_let_benign_label_shadow_secret_name() -> None:
    secret_str = "synthetic-shadowed-live-secret-42"  # pragma: allowlist secret

    # Typeless shadowed secret: benign label alongside secret name.
    typeless_live = [{"label": "display_note", "name": "api_token", "value": secret_str}]
    typeless_desired = [{"label": "display_note", "name": "api_token", "value": ""}]
    assert _vault_keep_live_custom_secrets(typeless_desired, typeless_live) == typeless_live

    # Typed shadowed secret: benign label alongside secret name.
    typed_live = [
        {"type": "text", "label": "display_note", "name": "api_token", "value": [secret_str]}
    ]
    typed_desired = [{"type": "text", "label": "display_note", "name": "api_token", "value": []}]
    assert _vault_keep_live_custom_secrets(typed_desired, typed_live) == typed_live

    # Benign label in desired with secret name only on live entry still preserves.
    assert (
        _vault_keep_live_custom_secrets(
            [{"label": "display_note", "value": ""}],
            typeless_live,
        )
        == typeless_live
    )
