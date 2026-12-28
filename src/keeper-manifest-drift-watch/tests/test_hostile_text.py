"""Hostile-text sanitization tests for drift-watch PR bodies and notifications."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

from keeper_manifest_drift_watch.drift_watch import (
    DriftResult,
    WatchConfig,
    _format_pr_body,
    _notify_servicenow,
    _notify_slack,
)

HOSTILE_PATH = "envs/`evil`\x1b[31m\u202e</details>[click](https://evil.example)\n<!channel>.yaml"


def test_format_pr_body_sanitizes_manifest_path() -> None:
    drift = DriftResult(
        manifest_path=HOSTILE_PATH,
        has_drift=True,
        plan_summary={"create": 1, "update": 0, "delete": 0, "conflict": 0, "noop": 0},
    )
    body = _format_pr_body(drift)
    assert "\x1b" not in body
    assert "\u202e" not in body
    assert "</details>" not in body
    assert "<!channel>" not in body
    assert "[click](" not in body
    assert "&#96;evil&#96;" in body
    assert "&lt;/details&gt;" in body


def test_notify_slack_sanitizes_manifest_path() -> None:
    drift = DriftResult(
        manifest_path=HOSTILE_PATH,
        has_drift=True,
        plan_summary={"create": 1},
    )
    cfg = WatchConfig(
        manifest_paths=[HOSTILE_PATH],
        slack_webhook_url="https://hooks.slack.com/fake",
    )
    captured: list[bytes] = []

    def fake_open(req, timeout=10, allow_localhost=False, allow_http=False):  # noqa: ANN001, ARG001
        captured.append(req.data)
        cm = MagicMock()
        cm.__enter__ = lambda s: s
        cm.__exit__ = MagicMock(return_value=False)
        return cm

    with (
        patch(
            "socket.getaddrinfo",
            return_value=[(2, 1, 6, "", ("93.184.216.34", 443))],
        ),
        patch("keeper_manifest.core.boundaries.net.safe_urlopen", side_effect=fake_open),
    ):
        assert _notify_slack(drift, cfg) is True

    assert captured
    text = json.loads(captured[0].decode())["text"]
    assert "\x1b" not in text
    assert "\u202e" not in text
    assert "<!channel>" not in text
    assert "&lt;!channel&gt;" in text
    assert "&#96;evil&#96;" in text


def test_notify_servicenow_sanitizes_manifest_path() -> None:
    drift = DriftResult(
        manifest_path=HOSTILE_PATH,
        has_drift=True,
        plan_summary={"create": 1},
    )
    cfg = WatchConfig(
        manifest_paths=[HOSTILE_PATH],
        servicenow_instance="dev.example.service-now.com",
        servicenow_api_key="user:pass",  # pragma: allowlist secret
    )
    captured: list[bytes] = []

    def fake_open(req, timeout=15, **_kw):  # noqa: ANN001, ARG001
        captured.append(req.data)
        resp = MagicMock()
        resp.read.return_value = b'{"result": {"number": "INC001"}}'
        resp.__enter__ = lambda s: s
        resp.__exit__ = MagicMock(return_value=False)
        return resp

    with patch("keeper_manifest.core.boundaries.net.safe_urlopen", side_effect=fake_open):
        assert _notify_servicenow(drift, cfg) == "INC001"

    payload = json.loads(captured[0].decode())
    assert "\x1b" not in payload["short_description"]
    assert "\u202e" not in payload["short_description"]
    assert "\n" not in payload["short_description"]
    assert "\x1b" not in payload["description"]
    assert "\u202e" not in payload["description"]
