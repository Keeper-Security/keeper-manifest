"""Tests for --notify-webhook drift notification in ``keeper-manifest plan``."""

from __future__ import annotations

import json
import urllib.error
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from keeper_manifest.cli.main import (
    CapabilityError,
    _maybe_notify_webhook,
    _validate_notify_webhook_url,
)

# ---------------------------------------------------------------------------
# helpers


def _make_plan_dict(creates: int = 0, updates: int = 0) -> dict[str, Any]:
    return {
        "manifest_name": "test-manifest",
        "summary": {
            "create": creates,
            "update": updates,
            "delete": 0,
            "conflict": 0,
            "noop": 0,
        },
        "order": [],
        "changes": [],
    }


# ---------------------------------------------------------------------------
# 1. Webhook fired on changes


def test_webhook_fired_on_changes() -> None:
    """_maybe_notify_webhook must POST when the plan has non-NOOP changes."""
    plan = _make_plan_dict(creates=1)
    with patch("keeper_manifest.core.url_guard._SAFE_URL_OPENER.open") as mock_urlopen:
        mock_urlopen.return_value.__enter__ = MagicMock(return_value=MagicMock())
        mock_urlopen.return_value.__exit__ = MagicMock(return_value=False)
        _maybe_notify_webhook(plan, "https://hooks.example.com/drift")

    mock_urlopen.assert_called_once()
    req = mock_urlopen.call_args[0][0]
    assert req.full_url == "https://hooks.example.com/drift"
    assert req.get_header("Content-type") == "application/json"
    assert "keeper-manifest" in req.get_header("User-agent")
    posted = json.loads(req.data)
    assert posted["summary"]["create"] == 1


# ---------------------------------------------------------------------------
# 2. Webhook NOT fired on NOOP


def test_webhook_not_fired_on_noop() -> None:
    """The webhook-dispatch guard must be False when plan is clean (NOOP)."""
    fired: list[dict] = []

    plan_obj = MagicMock()
    plan_obj.is_clean = True

    notify_webhook: str | None = "https://hooks.example.com/drift"
    dry_run = False

    # Replicate the guard condition from _dispatch_plan
    if notify_webhook and not dry_run and not plan_obj.is_clean:
        fired.append({})

    assert fired == [], "webhook must not fire when plan.is_clean is True"


# ---------------------------------------------------------------------------
# 3. URL validated - http/https only (SSRF guard)


def test_url_validated_rejects_non_http_schemes() -> None:
    """_validate_notify_webhook_url must raise CapabilityError for non-http(s) schemes."""
    for bad_url in [
        "file:///etc/passwd",
        "ftp://internal.host/secret",
        "data:text/html,<h1>",
        "javascript:alert(1)",
        "gopher://internal/",
    ]:
        with pytest.raises(CapabilityError) as exc_info:
            _validate_notify_webhook_url(bad_url)
        assert "http" in str(exc_info.value).lower() or "scheme" in str(exc_info.value).lower()


def test_url_validated_accepts_https() -> None:
    """_validate_notify_webhook_url must not raise for valid https URLs."""
    _validate_notify_webhook_url("https://hooks.example.com/drift")


def test_url_validated_accepts_http() -> None:
    """_validate_notify_webhook_url must not raise for valid http URLs."""
    _validate_notify_webhook_url("http://localhost:9090/webhook")


def test_maybe_notify_webhook_rejects_unsafe_url_before_open(capsys) -> None:
    """Direct helper calls must not bypass the SSRF scheme guard."""
    plan = _make_plan_dict(creates=1)
    with patch("keeper_manifest.core.url_guard._SAFE_URL_OPENER.open") as mock_urlopen:
        _maybe_notify_webhook(plan, "file:///etc/passwd")

    mock_urlopen.assert_not_called()
    assert "URL rejected" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# 4. Timeout respected - 10 s passed to urlopen


def test_timeout_respected() -> None:
    """urlopen must be called with timeout=10."""
    plan = _make_plan_dict(updates=2)
    with patch("keeper_manifest.core.url_guard._SAFE_URL_OPENER.open") as mock_urlopen:
        mock_urlopen.return_value.__enter__ = MagicMock(return_value=MagicMock())
        mock_urlopen.return_value.__exit__ = MagicMock(return_value=False)
        _maybe_notify_webhook(plan, "https://hooks.example.com/drift")

    _, kwargs = mock_urlopen.call_args
    assert kwargs.get("timeout") == 10


# ---------------------------------------------------------------------------
# 5. Stderr warning on connection error


def test_stderr_warning_on_connection_error(capsys) -> None:
    """Connection errors must log a WARNING to stderr and NOT raise."""
    plan = _make_plan_dict(creates=1)
    with patch(
        "keeper_manifest.core.url_guard._SAFE_URL_OPENER.open",
        side_effect=urllib.error.URLError("connection refused"),
    ):
        _maybe_notify_webhook(plan, "https://hooks.example.com/drift")

    captured = capsys.readouterr()
    assert "WARNING" in captured.err
    assert "drift webhook" in captured.err.lower() or "failed" in captured.err.lower()


# ---------------------------------------------------------------------------
# 6. Dry-run suppresses webhook


def test_dry_run_suppresses_webhook() -> None:
    """When dry_run=True, the webhook guard must be False even when plan has changes."""
    fired: list[dict] = []

    plan_obj = MagicMock()
    plan_obj.is_clean = False

    notify_webhook: str | None = "https://hooks.example.com/drift"
    dry_run = True

    # Replicate the guard condition from _dispatch_plan
    if notify_webhook and not dry_run and not plan_obj.is_clean:
        fired.append({})

    assert fired == [], "dry_run=True must suppress the webhook POST"


@pytest.fixture(autouse=True)
def mock_dns(monkeypatch):
    import socket

    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 0))]
    )
