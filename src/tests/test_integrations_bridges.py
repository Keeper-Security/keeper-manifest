"""Offline tests for small integration bridge modules."""

from __future__ import annotations

import subprocess
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.integrations import cspm_bridge, langchain, slack_gate


def test_cspm_normalizers_hmac_and_remediation_stub() -> None:
    wiz = cspm_bridge.normalize_payload(
        {
            "issues": [
                {
                    "type": "PUBLIC_SECRET",
                    "severity": "HIGH",
                    "title": "Public secret",
                    "resource": {"id": "AWS/Secrets/Prod"},
                },
                "ignored",
            ]
        },
        source="wiz",
    )
    orca = cspm_bridge.normalize_payload(
        {
            "alerts": [
                {
                    "category": "OPEN_PORT",
                    "severity_level": None,
                    "asset_unique_id": "i-123",
                    "description": "SSH open",
                }
            ]
        },
        source="orca",
    )
    generic = cspm_bridge.normalize_payload(
        {
            "finding_type": "GENERIC",
            "severity": "Low",
            "resource_id": "/Root/Item/",
            "description": "Generic finding",
        }
    )

    assert [(f.finding_type, f.severity, f.resource_id) for f in wiz] == [
        ("PUBLIC_SECRET", "high", "AWS/Secrets/Prod")
    ]
    assert [(f.finding_type, f.severity, f.resource_id) for f in orca] == [
        ("OPEN_PORT", "medium", "i-123")
    ]
    assert generic[0].severity == "low"
    assert cspm_bridge.normalize_payload({"no": "finding"}) == []

    signature = "sha256=dc46983557fea127b43af721467eb9b3fde2338fe3e14f51952aa8478c13d355"
    assert cspm_bridge.verify_hmac(b"body", signature, "secret") is True
    assert cspm_bridge.verify_hmac(b"body", "bad", "secret") is False

    stub = cspm_bridge.generate_remediation_stub(generic[0], action="rotate")
    assert stub["name"] == "cspm-remediation-root-ite"
    assert stub["resources"][0]["uid_ref"] == "discovered.root-item"
    assert stub["# Suggested action"] == "rotate"


def test_cspm_webhook_handler_fails_closed_without_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CSPM_WEBHOOK_SECRET", raising=False)

    with pytest.raises(cspm_bridge.CspmBridgeError, match="CSPM_WEBHOOK_SECRET"):
        cspm_bridge.handle_webhook(
            b'{"finding_type":"PUBLIC_SECRET","resource_id":"secret/prod"}',
            "sha256=unused",
            remediation_rules=[{"finding_type": "PUBLIC_SECRET", "action": "rotate"}],
        )


def test_cspm_webhook_handler_verifies_and_maps_payload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = b'{"finding_type":"PUBLIC_SECRET","severity":"high","resource_id":"secret/prod","description":"Leaked key"}'
    monkeypatch.setenv("CSPM_WEBHOOK_SECRET", "secret")
    signature = "sha256=165118609a64a93796b43b630f8f33495986fc94cca218098f8fee9466c1386e"

    result = cspm_bridge.handle_webhook(
        body,
        signature,
        remediation_rules=[
            {"finding_type": "PUBLIC_SECRET", "min_severity": "medium", "action": "rotate"}
        ],
    )

    assert result["exit_code"] == 2
    assert result["remediations"][0]["action"] == "rotate"
    assert result["remediations"][0]["manifest"]["resources"][0]["uid_ref"] == (
        "discovered.secret-prod"
    )


def test_slack_post_and_poll_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    class Response:
        def __init__(self, payload: dict[str, Any]) -> None:
            self._payload = payload

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return self._payload

    def post(url: str, **kwargs: Any) -> Response:
        calls.append((url, kwargs))
        return Response({"ok": True, "ts": "123.456"})

    def get(url: str, **kwargs: Any) -> Response:
        calls.append((url, kwargs))
        return Response(
            {
                "ok": True,
                "message": {"reactions": [{"name": "white_check_mark", "count": 1}]},
            }
        )

    class _FakeSession:
        trust_env = True

        def post(self, url: str, **kwargs: Any) -> Response:
            assert kwargs.get("allow_redirects") is False
            return post(url, **kwargs)

        def get(self, url: str, **kwargs: Any) -> Response:
            assert kwargs.get("allow_redirects") is False
            return get(url, **kwargs)

    monkeypatch.setitem(sys.modules, "requests", SimpleNamespace(Session=_FakeSession))
    monkeypatch.setattr(slack_gate.time, "sleep", lambda seconds: None)

    ts = slack_gate._post_approval_request("C1", "manifest", "gate", "xoxb-token")
    approved = slack_gate._poll_reactions("C1", ts, "xoxb-token", 1, "block")

    assert ts == "123.456"
    assert approved is True
    assert calls[0][0] == "https://slack.com/api/chat.postMessage"
    assert calls[1][1]["params"] == {"channel": "C1", "timestamp": "123.456"}


def test_slack_failure_reject_and_timeout_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    class Response:
        def __init__(self, payload: dict[str, Any]) -> None:
            self._payload = payload

        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return self._payload

    class _FakeSession:
        trust_env = True

        def post(self, *a: Any, **kw: Any) -> Response:
            assert kw.get("allow_redirects") is False
            return Response({"ok": False, "error": "bad_auth"})

        def get(self, *a: Any, **kw: Any) -> Response:
            assert kw.get("allow_redirects") is False
            return Response({"ok": True, "message": {"reactions": [{"name": "x", "count": 1}]}})

    monkeypatch.setitem(
        sys.modules,
        "requests",
        SimpleNamespace(Session=_FakeSession),
    )

    with pytest.raises(slack_gate.SlackGateError, match="bad_auth"):
        slack_gate._post_approval_request("C1", "manifest", "gate", "xoxb-token")

    assert slack_gate._poll_reactions("C1", "1", "xoxb-token", 1, "block") is False
    assert slack_gate._poll_reactions("C1", "1", "xoxb-token", 0, "auto_approve") is True
    assert slack_gate._poll_reactions("C1", "1", "xoxb-token", 0, "auto_reject") is False

    with pytest.raises(slack_gate.SlackGateError, match="timed out"):
        slack_gate._poll_reactions("C1", "1", "xoxb-token", 0, "block")


def test_slack_check_gate_env_and_rejection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SLACK_BOT_TOKEN", raising=False)
    with pytest.raises(slack_gate.SlackGateError, match="SLACK_BOT_TOKEN"):
        slack_gate.check_slack_gate("gate", "manifest", "C1")

    monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-token")
    monkeypatch.setenv("SLACK_APPROVER_IDS", "U-approver")
    monkeypatch.setattr(slack_gate, "_post_approval_request", lambda *a, **kw: "123.456")
    monkeypatch.setattr(slack_gate, "_poll_reactions", lambda *a, **kw: False)

    with pytest.raises(slack_gate.SlackGateError, match="rejected"):
        slack_gate.check_slack_gate("gate", "manifest", "C1")


def test_langchain_tools_require_dependency(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(langchain, "_LANGCHAIN_AVAILABLE", False)

    with pytest.raises(ImportError, match="langchain is not installed"):
        langchain.get_keeper_manifest_tools()


def test_langchain_validate_plan_apply_subprocess_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    results = [
        SimpleNamespace(returncode=0, stdout="ok\n", stderr=""),
        SimpleNamespace(
            returncode=2,
            stdout='{"summary":{"create":1,"update":2,"delete":0,"conflict":0,"noop":3}}',
            stderr="",
        ),
        SimpleNamespace(returncode=0, stdout="applied\n", stderr=""),
    ]

    def run(cmd: list[str], **kwargs: Any) -> SimpleNamespace:
        calls.append(cmd)
        return results.pop(0)

    monkeypatch.setattr(langchain, "_require_langchain", lambda: None)
    monkeypatch.setattr(langchain.subprocess, "run", run)
    # Bypass filesystem check so the test focuses on subprocess arg construction.
    monkeypatch.setattr(langchain, "_validate_manifest_path", lambda p: p)

    assert langchain.KeeperManifestValidateTool()._run("manifest.yaml") == "VALID: ok"
    assert langchain.KeeperManifestPlanTool()._run("manifest.yaml") == (
        "PLAN OK (exit 2): create=1 update=2 delete=0 conflict=0 noop=3"
    )
    # dry_run=True → --dry-run only (no --auto-approve); return label includes "(DRY RUN)".
    assert langchain.KeeperManifestApplyTool()._run("manifest.yaml", dry_run=True) == (
        "APPLIED (DRY RUN) (exit 0): applied"
    )
    assert calls == [
        ["keeper-manifest", "validate", "manifest.yaml"],
        ["keeper-manifest", "plan", "manifest.yaml", "--json"],
        ["keeper-manifest", "apply", "manifest.yaml", "--dry-run"],
    ]


def test_langchain_timeout_and_error_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(langchain, "_require_langchain", lambda: None)
    # Bypass filesystem check so the test focuses on subprocess error handling.
    monkeypatch.setattr(langchain, "_validate_manifest_path", lambda p: p)

    def timeout(*args: Any, **kwargs: Any) -> None:
        raise subprocess.TimeoutExpired(cmd="keeper-manifest", timeout=120)

    monkeypatch.setattr(langchain.subprocess, "run", timeout)
    assert "timed out" in langchain.KeeperManifestValidateTool()._run("manifest.yaml")
    assert "timed out" in langchain.KeeperManifestPlanTool()._run("manifest.yaml")
    assert "timed out" in langchain.KeeperManifestApplyTool()._run("manifest.yaml")

    def failed(cmd: list[str], **kwargs: Any) -> SimpleNamespace:
        if "plan" in cmd:
            return SimpleNamespace(returncode=5, stdout="", stderr="provider down")
        if "apply" in cmd:
            return SimpleNamespace(returncode=5, stdout="", stderr="apply down")
        return SimpleNamespace(returncode=4, stdout="bad schema", stderr="")

    monkeypatch.setattr(langchain.subprocess, "run", failed)
    assert langchain.KeeperManifestValidateTool()._run("manifest.yaml") == (
        "INVALID (exit 4): bad schema"
    )
    assert langchain.KeeperManifestPlanTool()._run("manifest.yaml") == (
        "PLAN ERROR (exit 5): provider down"
    )
    assert langchain.KeeperManifestApplyTool()._run("manifest.yaml") == (
        "APPLY ERROR (exit 5): apply down"
    )
