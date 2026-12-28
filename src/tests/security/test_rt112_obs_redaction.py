"""Regression tests for _obs structured log redaction of quoted values, pass/passwd/pwd, and dict keys."""

from __future__ import annotations

import pytest

from keeper_manifest._obs import _json_safe, _redact_text


@pytest.mark.parametrize(
    ("raw", "secret_fragment"),
    [
        ('{"password": "alpha beta gamma"}', "beta gamma"),  # pragma: allowlist secret
        ("password='alpha beta gamma'", "beta gamma"),  # pragma: allowlist secret
        ("pass=SUPERSECRET123", "SUPERSECRET123"),
        ("passwd=SUPERSECRET456", "SUPERSECRET456"),
        ("pwd=SUPERSECRET789", "SUPERSECRET789"),
        ('pwd: "one two three"', "two three"),  # pragma: allowlist secret
    ],
)
def test_obs_redact_text_masks_complete_quoted_and_pass_aliases(
    raw: str, secret_fragment: str
) -> None:
    out = _redact_text(raw)
    assert secret_fragment not in out
    assert "<redacted>" in out


def test_obs_json_safe_redacts_secret_bearing_mapping_keys() -> None:
    out = _json_safe({"password=LEAKED_KEY_VAL": "ok", "pass=ALSO_LEAKED": "fine"})
    for key in out:
        assert "LEAKED_KEY_VAL" not in key
        assert "ALSO_LEAKED" not in key
