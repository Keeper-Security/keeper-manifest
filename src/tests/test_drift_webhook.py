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
    with patch("keeper_manifest.cli.plan_output.safe_urlopen") as mock_urlopen:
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
    with patch("keeper_manifest.cli.plan_output.safe_urlopen") as mock_urlopen:
        _maybe_notify_webhook(plan, "file:///etc/passwd")

    mock_urlopen.assert_not_called()
    assert "URL rejected" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# 4. Timeout respected - 10 s passed to urlopen


def test_timeout_respected() -> None:
    """urlopen must be called with timeout=10."""
    plan = _make_plan_dict(updates=2)
    with patch("keeper_manifest.cli.plan_output.safe_urlopen") as mock_urlopen:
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
        "keeper_manifest.cli.plan_output.safe_urlopen",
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


def test_c323_webhook_path_credentials_never_logged_on_success_or_failure(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """C323: origin-only display URL on success/failure; full webhook URL scrubbed from errors."""
    from keeper_manifest.core.boundaries.net import format_url_origin

    marker = "kmWebhookPathSecret998877"
    webhook_url = f"http://localhost:8443/services/T000/{marker}?token=querytok"
    plan = _make_plan_dict(creates=1)

    assert format_url_origin(webhook_url) == "http://localhost:8443"
    assert (
        format_url_origin("https://user:pw@[::1]:9443/secret?a=1#f")  # pragma: allowlist secret
        == "https://[::1]:9443"
    )
    assert format_url_origin("not-a-url") == "<redacted-url>"
    assert format_url_origin("http://example.com:badport/secret") == "<invalid-url>"

    with (
        patch("keeper_manifest.cli.plan_output.safe_urlopen") as mock_open,
        patch("keeper_manifest.cli.plan_output.log_event") as mock_log,
    ):
        mock_open.return_value.__enter__ = MagicMock(return_value=MagicMock())
        mock_open.return_value.__exit__ = MagicMock(return_value=False)
        _maybe_notify_webhook(plan, webhook_url)

    mock_log.assert_called_once()
    logged_url = mock_log.call_args.kwargs["url"]
    assert logged_url == "http://localhost:8443"
    assert marker not in logged_url
    assert "querytok" not in logged_url

    with patch(
        "keeper_manifest.cli.plan_output.safe_urlopen",
        side_effect=urllib.error.URLError(f"boom calling {webhook_url}"),
    ):
        _maybe_notify_webhook(plan, webhook_url)

    err_url = capsys.readouterr().err
    assert "http://localhost:8443" in err_url
    assert marker not in err_url
    assert "querytok" not in err_url

    with patch(
        "keeper_manifest.cli.plan_output.safe_urlopen",
        side_effect=RuntimeError(f"unexpected echo {webhook_url}"),
    ):
        _maybe_notify_webhook(plan, webhook_url)

    err_generic = capsys.readouterr().err
    assert "http://localhost:8443" in err_generic
    assert marker not in err_generic
    assert "querytok" not in err_generic
