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
