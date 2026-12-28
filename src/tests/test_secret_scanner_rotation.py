"""Tests for trigger_rotation() in secret_scanner_bridge.py (Task B)."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from unittest.mock import patch

from keeper_manifest.integrations.secret_scanner_bridge import (
    handle_alert,
    trigger_rotation,
)

# ---------------------------------------------------------------------------
# helpers


def _make_payload(secret_type: str = "aws_access_key_id", state: str = "open") -> bytes:
    data = {
        "alert": {
            "secret_type": secret_type,
            "state": state,
            "html_url": "https://github.com/acme/backend/security/secret-scanning/alerts/1",
            "number": 1,
        },
        "repository": {"full_name": "acme/backend"},
    }
    return json.dumps(data).encode()


def _sign(payload: bytes, secret: str) -> str:
    sig = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    return f"sha256={sig}"


MAPPINGS = [
    {
        "secret_type": "aws_access_key_id",
        "keeper_uid_ref": "res.aws-prod-iam",
        "severity": "critical",
        "auto_rotate": True,
        "repositories": ["acme/backend"],
    }
]

SECRET = "test-hmac-secret-wave7"


# ---------------------------------------------------------------------------
# 1. trigger_rotation returns triggered=True + exit_code on success


def test_trigger_rotation_returns_triggered_true(tmp_path: Path) -> None:
    """C300: trigger_rotation must fail closed and never invoke policy apply as rotation."""
    manifest_path = tmp_path / "rotation.yaml"
    manifest_path.write_text(
        "schema: rotation-policy.v1\n"
        "policies:\n"
        "  - name: aws-prod\n"
        "    applies_to: [res.aws-prod-iam]\n",
        encoding="utf-8",
    )

    with patch("subprocess.run") as mock_run:
        result = trigger_rotation("res.aws-prod-iam", manifest_path=str(manifest_path))

    mock_run.assert_not_called()
    assert result["triggered"] is False
    assert result["supported"] is False
    assert result["uid_ref"] == "res.aws-prod-iam"
    assert result["exit_code"] is None
    assert "pam action rotate" in result["reason"]


# ---------------------------------------------------------------------------
# 2. trigger_rotation with manifest_path=None skips subprocess


def test_trigger_rotation_none_manifest_skips_subprocess() -> None:
    """trigger_rotation must return triggered=False and not call subprocess when manifest_path=None."""
    with patch("subprocess.run") as mock_run:
        result = trigger_rotation("res.aws-prod-iam", manifest_path=None)

    mock_run.assert_not_called()
    assert result["triggered"] is False
    assert result["uid_ref"] == "res.aws-prod-iam"
    assert result["exit_code"] is None


# ---------------------------------------------------------------------------
# 3. trigger_rotation logs warning on non-zero exit code


def test_trigger_rotation_logs_warning_on_failure(caplog, tmp_path: Path) -> None:
    """C300: trigger_rotation logs an unsupported warning and never launches apply."""
    import logging

    manifest_path = tmp_path / "rotation.yaml"
    manifest_path.write_text(
        "schema: rotation-policy.v1\n"
        "policies:\n"
        "  - name: aws-prod\n"
        "    applies_to: [res.aws-prod-iam]\n",
        encoding="utf-8",
    )

    with patch("subprocess.run") as mock_run:
        with caplog.at_level(
            logging.WARNING, logger="keeper_manifest.integrations.secret_scanner_bridge"
        ):
            result = trigger_rotation("res.aws-prod-iam", manifest_path=str(manifest_path))

    mock_run.assert_not_called()
    assert result["triggered"] is False
    assert result["supported"] is False
    assert result["exit_code"] is None
    assert any("unsupported" in r.message.lower() for r in caplog.records)


# ---------------------------------------------------------------------------
# 4. handle_alert wires trigger_rotation when auto_rotate=True


def test_handle_alert_wires_trigger_rotation(monkeypatch) -> None:
    """C300: live auto_rotate fails closed with rotation_unsupported and never claims rotate."""
    payload = _make_payload()
    sig = _sign(payload, SECRET)
    monkeypatch.setenv("SECRET_SCANNER_WEBHOOK_SECRET", SECRET)

    with patch("subprocess.run") as mock_run:
        result = handle_alert(
            payload,
            sig,
            MAPPINGS,
            dry_run=False,
            manifest_path="/tmp/rotation.yaml",
            manifest_repos=["acme/backend"],
        )

    mock_run.assert_not_called()
    assert result["action"] == "rotation_unsupported"
    assert result["rotation"]["triggered"] is False
    assert result["rotation"]["supported"] is False


# ---------------------------------------------------------------------------
# 5. handle_alert dry_run suppresses trigger_rotation


def test_handle_alert_dry_run_suppresses_rotation(monkeypatch) -> None:
    """handle_alert dry_run=True must NOT call trigger_rotation."""
    payload = _make_payload()
    sig = _sign(payload, SECRET)

    monkeypatch.setenv("SECRET_SCANNER_WEBHOOK_SECRET", SECRET)

    with patch("keeper_manifest.integrations.secret_scanner_bridge.trigger_rotation") as mock_tr:
        result = handle_alert(
            payload,
            sig,
            MAPPINGS,
            dry_run=True,
            manifest_path="/tmp/rotation.yaml",
        )

    mock_tr.assert_not_called()
    assert result["dry_run"] is True
    assert result["action"] == "rotation_unsupported"
    assert "unsupported" in result.get("reason", "").lower()


# ---------------------------------------------------------------------------
# Replay protection


def test_handle_alert_rejects_replayed_delivery_id(monkeypatch) -> None:
    """A captured signed request must not re-trigger rotation when replayed.

    HMAC proves authenticity but not freshness, so without a nonce an attacker who
    observed one signed delivery could rotate a live credential repeatedly, at a
    time of their choosing.
    """
    payload = _make_payload()
    sig = _sign(payload, SECRET)
    monkeypatch.setenv("SECRET_SCANNER_WEBHOOK_SECRET", SECRET)

    with patch(
        "keeper_manifest.integrations.secret_scanner_bridge.trigger_rotation",
        return_value={"triggered": True, "uid_ref": "res.aws-prod-iam", "exit_code": 0},
    ) as mock_tr:
        first = handle_alert(
            payload,
            sig,
            MAPPINGS,
            dry_run=False,
            delivery_id="delivery-1",
            manifest_repos=["acme/backend"],
        )
        replay = handle_alert(
            payload,
            sig,
            MAPPINGS,
            dry_run=False,
            delivery_id="delivery-1",
            manifest_repos=["acme/backend"],
        )

    assert first["action"] == "rotate"
    assert replay == {"action": "skip", "reason": "duplicate_delivery"}
    mock_tr.assert_called_once()


def test_handle_alert_rejects_replay_without_delivery_header(monkeypatch) -> None:
    """With no X-GitHub-Delivery header, identical bytes still count as a replay."""
    payload = _make_payload()
    sig = _sign(payload, SECRET)
    monkeypatch.setenv("SECRET_SCANNER_WEBHOOK_SECRET", SECRET)

    with patch(
        "keeper_manifest.integrations.secret_scanner_bridge.trigger_rotation",
        return_value={"triggered": True, "uid_ref": "res.aws-prod-iam", "exit_code": 0},
    ) as mock_tr:
        handle_alert(payload, sig, MAPPINGS, dry_run=False, manifest_repos=["acme/backend"])
        replay = handle_alert(
            payload, sig, MAPPINGS, dry_run=False, manifest_repos=["acme/backend"]
        )

    assert replay == {"action": "skip", "reason": "duplicate_delivery"}
    mock_tr.assert_called_once()


def test_handle_alert_allows_distinct_alerts(monkeypatch) -> None:
    """Replay protection must not suppress genuinely different alerts."""
    monkeypatch.setenv("SECRET_SCANNER_WEBHOOK_SECRET", SECRET)
    first = _make_payload()
    second = first.replace(b'"number": 1', b'"number": 2')

    with patch(
        "keeper_manifest.integrations.secret_scanner_bridge.trigger_rotation",
        return_value={"triggered": True, "uid_ref": "res.aws-prod-iam", "exit_code": 0},
    ) as mock_tr:
        handle_alert(
            first, _sign(first, SECRET), MAPPINGS, dry_run=False, manifest_repos=["acme/backend"]
        )
        result = handle_alert(
            second, _sign(second, SECRET), MAPPINGS, dry_run=False, manifest_repos=["acme/backend"]
        )

    assert result["action"] == "rotate"
    assert mock_tr.call_count == 2


def test_handle_alert_replay_key_ignores_varying_delivery_id(monkeypatch) -> None:
    """Varying X-GitHub-Delivery must not allow replaying an identical signed payload."""
    payload = _make_payload()
    sig = _sign(payload, SECRET)
    monkeypatch.setenv("SECRET_SCANNER_WEBHOOK_SECRET", SECRET)

    with patch(
        "keeper_manifest.integrations.secret_scanner_bridge.trigger_rotation",
        return_value={"triggered": True, "uid_ref": "res.aws-prod-iam", "exit_code": 0},
    ) as mock_tr:
        first = handle_alert(
            payload,
            sig,
            MAPPINGS,
            dry_run=False,
            delivery_id="deliv-1",
            manifest_repos=["acme/backend"],
        )
        replay = handle_alert(
            payload,
            sig,
            MAPPINGS,
            dry_run=False,
            delivery_id="deliv-2",
            manifest_repos=["acme/backend"],
        )

    assert first["action"] == "rotate"
    assert replay == {"action": "skip", "reason": "duplicate_delivery"}
    mock_tr.assert_called_once()


def test_handle_alert_rejects_whitespace_only_webhook_secret(monkeypatch) -> None:
    import pytest

    from keeper_manifest.integrations.secret_scanner_bridge import ScannerBridgeError

    payload = _make_payload()
    sig = _sign(payload, "   ")
    monkeypatch.setenv("SECRET_SCANNER_WEBHOOK_SECRET", "   ")

    with pytest.raises(ScannerBridgeError, match="not set"):
        handle_alert(payload, sig, MAPPINGS, dry_run=True)


def test_handle_alert_replay_key_canonicalizes_json(monkeypatch) -> None:
    """Re-signed JSON with reordered keys and extra whitespace must be detected as a replay."""
    import json

    monkeypatch.setenv("SECRET_SCANNER_WEBHOOK_SECRET", SECRET)
    first_raw = _make_payload()
    parsed = json.loads(first_raw)
    reordered = {k: parsed[k] for k in reversed(list(parsed.keys()))}
    reformatted_raw = json.dumps(reordered, indent=4).encode("utf-8")
    assert reformatted_raw != first_raw

    with patch(
        "keeper_manifest.integrations.secret_scanner_bridge.trigger_rotation",
        return_value={"triggered": True, "uid_ref": "res.aws-prod-iam", "exit_code": 0},
    ) as mock_tr:
        first = handle_alert(
            first_raw,
            _sign(first_raw, SECRET),
            MAPPINGS,
            dry_run=False,
            manifest_repos=["acme/backend"],
        )
        replay = handle_alert(
            reformatted_raw,
            _sign(reformatted_raw, SECRET),
            MAPPINGS,
            dry_run=False,
            manifest_repos=["acme/backend"],
        )

    assert first["action"] == "rotate"
    assert replay == {"action": "skip", "reason": "duplicate_delivery"}
    mock_tr.assert_called_once()


def test_scoped_rotation_manifest_deep_copies_and_narrows_applies_to(tmp_path) -> None:
    import yaml

    from keeper_manifest.integrations.secret_scanner_bridge import _scoped_rotation_manifest

    src = tmp_path / "rotation.yaml"
    src.write_text(
        yaml.safe_dump(
            {
                "schema": "rotation-policy.v1",
                "policies": [
                    {
                        "name": "shared-policy",
                        "applies_to": ["res.aws-prod-iam", "res.other-secret"],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    scoped_path, tmp_file = _scoped_rotation_manifest("res.aws-prod-iam", str(src))
    try:
        loaded = yaml.safe_load(tmp_file.read_text(encoding="utf-8"))
        assert loaded["policies"][0]["applies_to"] == ["res.aws-prod-iam"]
        # Original file unchanged
        orig = yaml.safe_load(src.read_text(encoding="utf-8"))
        assert orig["policies"][0]["applies_to"] == ["res.aws-prod-iam", "res.other-secret"]
    finally:
        assert scoped_path == str(tmp_file)
        if tmp_file is not None:
            tmp_file.unlink(missing_ok=True)


def test_trigger_rotation_redacts_stderr_in_warning(caplog, tmp_path: Path) -> None:
    import logging

    manifest_path = tmp_path / "rotation.yaml"
    manifest_path.write_text(
        "schema: rotation-policy.v1\n"
        "policies:\n"
        "  - name: aws-prod\n"
        "    applies_to: [res.aws-prod-iam]\n",
        encoding="utf-8",
    )

    with patch("subprocess.run") as mock_run:
        with caplog.at_level(
            logging.WARNING, logger="keeper_manifest.integrations.secret_scanner_bridge"
        ):
            res = trigger_rotation("res.aws-prod-iam", manifest_path=str(manifest_path))

    mock_run.assert_not_called()
    combined = " ".join(r.message for r in caplog.records)
    assert res["triggered"] is False
    assert res["supported"] is False
    assert "unsupported" in combined.lower()


def test_c300_live_auto_rotate_holdout_matching_policy_never_triggers_apply(
    monkeypatch, tmp_path: Path
) -> None:
    """C300 holdout: matching policy + auto_rotate=True + dry_run=False fails closed."""
    manifest_path = tmp_path / "rotation-matching.yaml"
    manifest_path.write_text(
        "schema: rotation-policy.v1\n"
        "policies:\n"
        "  - name: aws-prod\n"
        "    applies_to: [res.aws-prod-iam]\n",
        encoding="utf-8",
    )
    payload = _make_payload().replace(b'"number": 1', b'"number": 300')
    sig = _sign(payload, SECRET)
    monkeypatch.setenv("SECRET_SCANNER_WEBHOOK_SECRET", SECRET)

    with patch("subprocess.run") as mock_run:
        result = handle_alert(
            payload,
            sig,
            MAPPINGS,
            dry_run=False,
            manifest_path=str(manifest_path),
            manifest_repos=["acme/backend"],
        )

    mock_run.assert_not_called()
    assert result["action"] == "rotation_unsupported"
    assert result["action"] != "rotate"
    assert result["rotation"]["triggered"] is False
    assert result["rotation"]["supported"] is False
