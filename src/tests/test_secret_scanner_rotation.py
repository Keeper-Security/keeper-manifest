"""Tests for trigger_rotation() in secret_scanner_bridge.py (Task B)."""

from __future__ import annotations

import hashlib
import hmac
import json
from unittest.mock import MagicMock, patch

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
    }
]

SECRET = "test-hmac-secret-wave7"


# ---------------------------------------------------------------------------
# 1. trigger_rotation returns triggered=True + exit_code on success


def test_trigger_rotation_returns_triggered_true() -> None:
    """trigger_rotation must return triggered=True and the subprocess exit_code."""
    fake_result = MagicMock()
    fake_result.returncode = 0
    fake_result.stderr = ""

    with patch("subprocess.run", return_value=fake_result) as mock_run:
        result = trigger_rotation("res.aws-prod-iam", manifest_path="/tmp/rotation.yaml")

    assert result["triggered"] is True
    assert result["uid_ref"] == "res.aws-prod-iam"
    assert result["exit_code"] == 0
    mock_run.assert_called_once()
    cmd = mock_run.call_args[0][0]
    assert "apply" in cmd
    assert "--provider" in cmd
    assert "commander" in cmd
    assert "/tmp/rotation.yaml" in cmd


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


def test_trigger_rotation_logs_warning_on_failure(caplog) -> None:
    """trigger_rotation must log a warning when apply exits non-zero."""
    import logging

    fake_result = MagicMock()
    fake_result.returncode = 1
    fake_result.stderr = "Commander error: connection refused"

    with patch("subprocess.run", return_value=fake_result):
        with caplog.at_level(
            logging.WARNING, logger="keeper_manifest.integrations.secret_scanner_bridge"
        ):
            result = trigger_rotation("res.aws-prod-iam", manifest_path="/tmp/rotation.yaml")

    assert result["triggered"] is True
    assert result["exit_code"] == 1
    assert any("1" in r.message or "apply" in r.message.lower() for r in caplog.records)


# ---------------------------------------------------------------------------
# 4. handle_alert wires trigger_rotation when auto_rotate=True


def test_handle_alert_wires_trigger_rotation(monkeypatch) -> None:
    """handle_alert must call trigger_rotation and embed result when auto_rotate=True."""
    payload = _make_payload()
    sig = _sign(payload, SECRET)

    fake_rotation = {"triggered": True, "uid_ref": "res.aws-prod-iam", "exit_code": 0}

    monkeypatch.setenv("SECRET_SCANNER_WEBHOOK_SECRET", SECRET)

    with patch(
        "keeper_manifest.integrations.secret_scanner_bridge.trigger_rotation",
        return_value=fake_rotation,
    ) as mock_tr:
        result = handle_alert(
            payload,
            sig,
            MAPPINGS,
            dry_run=False,
            manifest_path="/tmp/rotation.yaml",
        )

    mock_tr.assert_called_once_with("res.aws-prod-iam", "/tmp/rotation.yaml")
    assert result["action"] == "rotate"
    assert result["rotation"]["triggered"] is True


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
        first = handle_alert(payload, sig, MAPPINGS, dry_run=False, delivery_id="delivery-1")
        replay = handle_alert(payload, sig, MAPPINGS, dry_run=False, delivery_id="delivery-1")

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
        handle_alert(payload, sig, MAPPINGS, dry_run=False)
        replay = handle_alert(payload, sig, MAPPINGS, dry_run=False)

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
        handle_alert(first, _sign(first, SECRET), MAPPINGS, dry_run=False)
        result = handle_alert(second, _sign(second, SECRET), MAPPINGS, dry_run=False)

    assert result["action"] == "rotate"
    assert mock_tr.call_count == 2
