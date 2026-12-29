"""Tests for ticket gate integration (offline/unit)."""

from __future__ import annotations

import json
import urllib.error
from io import BytesIO
from unittest.mock import MagicMock, patch

import pytest

pytest.importorskip("keeper_manifest.integrations")
from keeper_manifest.integrations import ticket_gate  # noqa: E402


def test_check_ticket_unknown_system():
    from keeper_manifest.integrations.ticket_gate import TicketGateError, check_ticket

    with pytest.raises(TicketGateError, match="Unknown ticket system"):
        check_ticket("INFRA-1", system="pagerduty")


def test_check_ticket_jira_missing_env():
    import os

    from keeper_manifest.integrations.ticket_gate import TicketGateError, check_ticket

    env_backup = {k: os.environ.pop(k, None) for k in ["JIRA_BASE_URL", "JIRA_TOKEN"]}
    try:
        with pytest.raises(TicketGateError, match="JIRA_BASE_URL"):
            check_ticket("INFRA-1", system="jira")
    finally:
        for k, v in env_backup.items():
            if v is not None:
                os.environ[k] = v


def test_check_ticket_servicenow_missing_env():
    import os

    from keeper_manifest.integrations.ticket_gate import TicketGateError, check_ticket

    env_backup = {k: os.environ.pop(k, None) for k in ["SNOW_INSTANCE", "SNOW_TOKEN"]}
    try:
        with pytest.raises(TicketGateError, match="SNOW_INSTANCE"):
            check_ticket("CHG0001", system="servicenow")
    finally:
        for k, v in env_backup.items():
            if v is not None:
                os.environ[k] = v


def test_jira_check_approved(monkeypatch):
    monkeypatch.setenv("JIRA_BASE_URL", "https://acme.atlassian.net")
    monkeypatch.setenv("JIRA_TOKEN", "test-token")

    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps({"fields": {"status": {"name": "Approved"}}}).encode()
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)

    with patch.object(ticket_gate, "safe_urlopen", return_value=mock_resp):
        result = ticket_gate._jira_check("INFRA-789", "Approved")
    assert result is True


def test_jira_check_not_approved(monkeypatch):
    monkeypatch.setenv("JIRA_BASE_URL", "https://acme.atlassian.net")
    monkeypatch.setenv("JIRA_TOKEN", "test-token")

    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps({"fields": {"status": {"name": "In Review"}}}).encode()
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)

    with patch.object(ticket_gate, "safe_urlopen", return_value=mock_resp):
        result = ticket_gate._jira_check("INFRA-789", "Approved")
    assert result is False


def test_check_ticket_jira_blocked_when_wrong_status(monkeypatch):
    monkeypatch.setenv("JIRA_BASE_URL", "https://acme.atlassian.net")
    monkeypatch.setenv("JIRA_TOKEN", "test-token")

    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps(
        {"fields": {"status": {"name": "In Progress"}}},
    ).encode()
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)

    with patch.object(ticket_gate, "safe_urlopen", return_value=mock_resp):
        with pytest.raises(ticket_gate.TicketGateError, match="blocked by ticket gate"):
            ticket_gate.check_ticket("INFRA-789", system="jira", required_status="Approved")


def test_jira_http_error_raises_ticket_gate_error(monkeypatch):
    monkeypatch.setenv("JIRA_BASE_URL", "https://acme.atlassian.net")
    monkeypatch.setenv("JIRA_TOKEN", "test-token")

    def fake_urlopen(_req: object, **_kwargs: object) -> None:
        raise urllib.error.HTTPError("http://test", 404, "nf", hdrs={}, fp=BytesIO(b""))

    monkeypatch.setattr(ticket_gate, "safe_urlopen", fake_urlopen)

    with pytest.raises(ticket_gate.TicketGateError, match="Jira API error.+404"):
        ticket_gate.check_ticket("INFRA-789", system="jira")


def _stub_public_dns(monkeypatch) -> None:
    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda host, port, *a, **kw: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )


def test_check_ticket_servicenow_success(monkeypatch):
    _stub_public_dns(monkeypatch)
    monkeypatch.setenv("SNOW_INSTANCE", "https://acct.service-now.com")
    monkeypatch.setenv("SNOW_TOKEN", "snow-token")

    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps(
        {"result": [{"number": "CHG0001234", "approval": "approved", "state": "3"}]},
    ).encode()
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)

    monkeypatch.setattr(ticket_gate, "safe_urlopen", MagicMock(return_value=mock_resp))

    ticket_gate.check_ticket("CHG0001234", system="servicenow", required_status="approved")


def test_servicenow_no_rows_raises_ticket_gate_error(monkeypatch):
    _stub_public_dns(monkeypatch)
    monkeypatch.setenv("SNOW_INSTANCE", "https://acct.service-now.com")
    monkeypatch.setenv("SNOW_TOKEN", "snow-token")

    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps({"result": []}).encode()
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)

    monkeypatch.setattr(ticket_gate, "safe_urlopen", MagicMock(return_value=mock_resp))

    with pytest.raises(ticket_gate.TicketGateError, match="not found"):
        ticket_gate._servicenow_check("CHG999", "approved")


def test_servicenow_http_error_raises_ticket_gate_error(monkeypatch):
    _stub_public_dns(monkeypatch)
    monkeypatch.setenv("SNOW_INSTANCE", "https://acct.service-now.com")
    monkeypatch.setenv("SNOW_TOKEN", "snow-token")

    def boom(_req: object, **_kwargs: object) -> None:
        raise urllib.error.HTTPError("http://snow", 500, "err", hdrs={}, fp=BytesIO(b""))

    monkeypatch.setattr(ticket_gate, "safe_urlopen", boom)

    with pytest.raises(ticket_gate.TicketGateError, match="ServiceNow API error.+500"):
        ticket_gate.check_ticket("CHG1", system="servicenow")


@pytest.mark.parametrize(
    "bad_id",
    ["CHG1^ORnumber=CHG2", "CHG1&sysparm_limit=100", "CHG 1", "../etc/passwd", ""],
)
def test_servicenow_rejects_invalid_ticket_id(monkeypatch, bad_id: str):
    monkeypatch.setenv("SNOW_INSTANCE", "https://acct.service-now.com")
    monkeypatch.setenv("SNOW_TOKEN", "snow-token")
    called = False

    def should_not_run(_req: object, **_kwargs: object) -> None:
        nonlocal called
        called = True
        raise AssertionError("safe_urlopen must not be called for invalid ticket_id")

    monkeypatch.setattr(ticket_gate, "safe_urlopen", should_not_run)
    with pytest.raises(ticket_gate.TicketGateError, match="invalid ticket_id"):
        ticket_gate._servicenow_check(bad_id, "approved")
    assert called is False


def test_servicenow_rejects_multiple_or_mismatched_records(monkeypatch):
    _stub_public_dns(monkeypatch)
    monkeypatch.setenv("SNOW_INSTANCE", "https://acct.service-now.com")
    monkeypatch.setenv("SNOW_TOKEN", "snow-token")

    def _resp(payload: dict) -> MagicMock:
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps(payload).encode()
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = MagicMock(return_value=False)
        return mock_resp

    # Multiple rows returned
    monkeypatch.setattr(
        ticket_gate,
        "safe_urlopen",
        MagicMock(
            return_value=_resp(
                {
                    "result": [
                        {"number": "CHG0001", "approval": "approved"},
                        {"number": "CHG0002", "approval": "approved"},
                    ]
                }
            )
        ),
    )
    with pytest.raises(ticket_gate.TicketGateError, match="single exact match"):
        ticket_gate._servicenow_check("CHG0001", "approved")

    # Mismatched ticket number
    monkeypatch.setattr(
        ticket_gate,
        "safe_urlopen",
        MagicMock(return_value=_resp({"result": [{"number": "CHG9999", "approval": "approved"}]})),
    )
    with pytest.raises(ticket_gate.TicketGateError, match="single exact match"):
        ticket_gate._servicenow_check("CHG0001", "approved")


@pytest.mark.parametrize(
    "bad_id",
    [
        "INFRA-1/../../admin",
        "INFRA-1?expand=names",
        "INFRA-1#frag",
        "INFRA-1\n",
        "INFRA-1\r\nX-Test: 1",
        "INFRA-1' OR project=ADMIN --",
        "123-456",
        "-123",
        "INFRA-",
        "INFRA",
        "INFRA_1",
        "INFRA-abc",
        "INFRA-1 ",
        " INFRA-1",
        "INFRA 1-2",
        "",
        "../etc/passwd",
        "CHG0012345",
    ],
)
def test_jira_rejects_invalid_ticket_id(monkeypatch, bad_id: str):
    monkeypatch.setenv("JIRA_BASE_URL", "https://acme.atlassian.net")
    monkeypatch.setenv("JIRA_TOKEN", "test-token")
    called = False

    def should_not_run(_req: object, **_kwargs: object) -> None:
        nonlocal called
        called = True
        raise AssertionError("safe_urlopen must not be called for invalid Jira ticket_id")

    monkeypatch.setattr(ticket_gate, "safe_urlopen", should_not_run)
    with pytest.raises(ticket_gate.TicketGateError, match="invalid ticket_id"):
        ticket_gate._jira_check(bad_id, "Approved")
    assert called is False


@pytest.mark.parametrize("good_id", ["INFRA-789", "AB_2-0", "PROJ1-42", "A-1"])
def test_jira_accepts_strict_ticket_id_format(monkeypatch, good_id: str):
    monkeypatch.setenv("JIRA_BASE_URL", "https://acme.atlassian.net")
    monkeypatch.setenv("JIRA_TOKEN", "test-token")

    seen_urls: list[str] = []

    def fake_urlopen(req: object, **_kwargs: object) -> MagicMock:
        seen_urls.append(getattr(req, "full_url", ""))
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps(
            {"fields": {"status": {"name": "Approved"}}}
        ).encode()
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = MagicMock(return_value=False)
        return mock_resp

    monkeypatch.setattr(ticket_gate, "safe_urlopen", fake_urlopen)
    assert ticket_gate._jira_check(good_id, "Approved") is True
    assert seen_urls == [f"https://acme.atlassian.net/rest/api/3/issue/{good_id}"]
