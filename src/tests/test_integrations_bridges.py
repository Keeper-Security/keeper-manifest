"""Offline tests for small integration bridge modules."""

from __future__ import annotations

import os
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
    assert stub["resources"][0]["uid_ref"] == (
        f"discovered.{cspm_bridge._resource_uid_suffix('/Root/Item/')}"
    )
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
        f"discovered.{cspm_bridge._resource_uid_suffix('secret/prod')}"
    )


def test_slack_post_and_poll_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    import json

    calls: list[tuple[str, dict[str, Any]]] = []

    class _Resp:
        def __init__(self, payload: dict[str, Any]) -> None:
            self._raw = json.dumps(payload).encode("utf-8")
            self.headers: dict[str, str] = {}

        def read(self, _n: int = -1) -> bytes:
            return self._raw

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *args: object) -> bool:
            return False

    def fake_urlopen(req: Any, **kwargs: Any) -> _Resp:
        calls.append((req.full_url, kwargs))
        if req.full_url == "https://slack.com/api/chat.postMessage":
            return _Resp({"ok": True, "ts": "123.456"})
        return _Resp(
            {
                "ok": True,
                "message": {"reactions": [{"name": "white_check_mark", "count": 1}]},
            }
        )

    monkeypatch.setattr(slack_gate, "safe_urlopen", fake_urlopen)
    monkeypatch.setattr(slack_gate.time, "sleep", lambda seconds: None)

    ts = slack_gate._post_approval_request("C1", "manifest", "gate", "xoxb-token")
    approved = slack_gate._poll_reactions("C1", ts, "xoxb-token", 1, "block")

    assert ts == "123.456"
    assert approved is True
    assert calls[0][0] == "https://slack.com/api/chat.postMessage"
    assert calls[1][0] == "https://slack.com/api/reactions.get?channel=C1&timestamp=123.456"
    assert calls[0][1]["allow_http"] is False
    assert calls[0][1]["allow_localhost"] is False
    assert calls[0][1]["allow_private_targets"] is False


def test_slack_failure_reject_and_timeout_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    import json

    class _Resp:
        def __init__(self, payload: dict[str, Any]) -> None:
            self._raw = json.dumps(payload).encode("utf-8")
            self.headers: dict[str, str] = {}

        def read(self, _n: int = -1) -> bytes:
            return self._raw

        def __enter__(self) -> _Resp:
            return self

        def __exit__(self, *args: object) -> bool:
            return False

    def fake_urlopen(req: Any, **_kw: Any) -> _Resp:
        if req.full_url == "https://slack.com/api/chat.postMessage":
            return _Resp({"ok": False, "error": "bad_auth"})
        return _Resp({"ok": True, "message": {"reactions": [{"name": "x", "count": 1}]}})

    monkeypatch.setattr(slack_gate, "safe_urlopen", fake_urlopen)

    with pytest.raises(slack_gate.SlackGateError, match="bad_auth"):
        slack_gate._post_approval_request("C1", "manifest", "gate", "xoxb-token")

    assert slack_gate._poll_reactions("C1", "1", "xoxb-token", 1, "block") is False
    assert slack_gate._poll_reactions("C1", "1", "xoxb-token", 0, "auto_reject") is False

    with pytest.raises(slack_gate.SlackGateError, match="auto-approve disabled"):
        slack_gate._poll_reactions("C1", "1", "xoxb-token", 0, "auto_approve")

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
        (0, "ok\n", ""),
        (
            2,
            '{"summary":{"create":1,"update":2,"delete":0,"conflict":0,"noop":3}}',
            "",
        ),
        (0, "applied\n", ""),
    ]

    def run(command: Any, **kwargs: Any) -> SimpleNamespace:
        calls.append([command.executable, *command.args])
        rc, out, err = results.pop(0)
        if isinstance(kwargs.get("stdout"), int) and out:
            os.write(kwargs["stdout"], out.encode("utf-8"))
        if isinstance(kwargs.get("stderr"), int) and err:
            os.write(kwargs["stderr"], err.encode("utf-8"))
        return SimpleNamespace(returncode=rc, stdout=b"", stderr=b"")

    fake_km_bin = os.path.abspath(sys.executable)
    monkeypatch.setattr(langchain, "_require_langchain", lambda: None)
    monkeypatch.setattr(langchain, "_resolve_km_bin", lambda: fake_km_bin)
    monkeypatch.setattr(langchain.UserCommandExec, "run", run)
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
        [fake_km_bin, "validate", "manifest.yaml"],
        [fake_km_bin, "plan", "manifest.yaml", "--json"],
        [fake_km_bin, "apply", "manifest.yaml", "--dry-run"],
    ]


def test_langchain_timeout_and_error_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_km_bin = os.path.abspath(sys.executable)
    monkeypatch.setattr(langchain, "_require_langchain", lambda: None)
    monkeypatch.setattr(langchain, "_resolve_km_bin", lambda: fake_km_bin)
    # Bypass filesystem check so the test focuses on subprocess error handling.
    monkeypatch.setattr(langchain, "_validate_manifest_path", lambda p: p)

    def timeout(*args: Any, **kwargs: Any) -> None:
        raise subprocess.TimeoutExpired(cmd="keeper-manifest", timeout=120)

    monkeypatch.setattr(langchain.UserCommandExec, "run", timeout)
    assert "timed out" in langchain.KeeperManifestValidateTool()._run("manifest.yaml")
    assert "timed out" in langchain.KeeperManifestPlanTool()._run("manifest.yaml")
    assert "timed out" in langchain.KeeperManifestApplyTool()._run("manifest.yaml")

    def failed(command: Any, **kwargs: Any) -> SimpleNamespace:
        cmd = [command.executable, *command.args]
        if "plan" in cmd:
            rc, out, err = 5, "", "provider down"
        elif "apply" in cmd:
            rc, out, err = 5, "", "apply down"
        else:
            rc, out, err = 4, "bad schema", ""
        if isinstance(kwargs.get("stdout"), int) and out:
            os.write(kwargs["stdout"], out.encode("utf-8"))
        if isinstance(kwargs.get("stderr"), int) and err:
            os.write(kwargs["stderr"], err.encode("utf-8"))
        return SimpleNamespace(returncode=rc, stdout=b"", stderr=b"")

    monkeypatch.setattr(langchain.UserCommandExec, "run", failed)
    assert langchain.KeeperManifestValidateTool()._run("manifest.yaml") == (
        "INVALID (exit 4): bad schema"
    )
    assert langchain.KeeperManifestPlanTool()._run("manifest.yaml") == (
        "PLAN ERROR (exit 5): provider down"
    )
    assert langchain.KeeperManifestApplyTool()._run("manifest.yaml") == (
        "APPLY ERROR (exit 5): apply down"
    )
