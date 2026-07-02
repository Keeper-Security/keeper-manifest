from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

import keeper_manifest_webui.routers.assistant as assistant_routes
import keeper_manifest_webui.server as srv


@pytest.fixture()
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    examples = root / "examples"
    examples.mkdir()
    (examples / "demo.yaml").write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE", str(root))
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_TOKEN", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_WEBUI_LLM_KEY", raising=False)
    srv.reset_app_cache()
    assistant_routes._MCP_RUNTIME_CACHE = None
    return root


@pytest.fixture()
def client(workspace: Path) -> TestClient:
    return TestClient(srv.create_app(), base_url="http://localhost")


def _fake_runtime() -> dict[str, Any]:
    return {
        "available": True,
        "tool_metadata": [
            {
                "name": "keeper-manifest.propose_share",
                "description": "Should stay hidden from assistant status.",
                "inputSchema": {"type": "object"},
            }
        ],
        "assistant_tools": {
            "list_records": assistant_routes._ToolSpec(
                name="list_records",
                description="List manifest records.",
                parameters={"type": "object", "properties": {}, "additionalProperties": False},
                func=lambda **_: {"records": [{"uid": "rec-1"}]},
            )
        },
        "redact": lambda value: value,
        "error": None,
    }


def test_assistant_status_unconfigured_lists_bound_tools(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(assistant_routes, "_load_mcp_runtime", lambda: _fake_runtime())

    res = client.get("/api/assistant/status")

    assert res.status_code == 200
    body = res.json()
    assert body["configured"] is False
    assert body["mcp_available"] is True
    assert body["provider"] == "anthropic"
    assert body["model"] == "claude-3-5-sonnet-latest"
    assert body["tools"] == [{"name": "list_records", "description": "List manifest records."}]
    assert all("propose_" not in tool["name"] for tool in body["tools"])
    assert (
        body["mcp_client_config"]["mcpServers"]["keeper-manifest"]["command"]
        == "keeper-manifest-mcp-server"
    )


def test_assistant_chat_without_key_returns_friendly_message(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(assistant_routes, "_load_mcp_runtime", lambda: _fake_runtime())

    res = client.post(
        "/api/assistant/chat",
        json={
            "messages": [{"role": "user", "content": "plan this"}],
            "manifest": "examples/demo.yaml",
            "provider": "mock",
        },
    )

    assert res.status_code == 200
    body = res.json()
    assert body["configured"] is False
    assert "KEEPER_MANIFEST_WEBUI_LLM_KEY" in body["reply"]
    assert "sk-test" not in body["reply"]


def test_assistant_chat_tool_loop_uses_read_tool_only(
    client: TestClient,
    workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    provider_rounds = iter(
        [
            {"text": "", "tool_calls": [{"id": "call-1", "name": "list_records", "input": {}}]},
            {"text": "Found one record.", "tool_calls": []},
        ]
    )
    active_manifest = str(workspace / "examples" / "demo.yaml")

    def fake_list_records(**kwargs: Any) -> dict[str, Any]:
        calls.append(("list_records", kwargs))
        return {"records": [{"uid": "rec-1"}]}

    runtime = {
        "available": True,
        "tool_metadata": [],
        "assistant_tools": {
            "list_records": assistant_routes._ToolSpec(
                name="list_records",
                description="List manifest records.",
                parameters={"type": "object", "properties": {}, "additionalProperties": False},
                func=fake_list_records,
            ),
            "apply_manifest_dry": assistant_routes._ToolSpec(
                name="apply_manifest_dry",
                description="Dry-run apply only.",
                parameters={
                    "type": "object",
                    "properties": {"provider": {"type": "string"}},
                    "additionalProperties": False,
                },
                func=lambda **kwargs: {"changes": [], "provider": kwargs.get("provider")},
            ),
        },
        "redact": lambda value: value,
        "error": None,
    }

    monkeypatch.setenv("KEEPER_MANIFEST_WEBUI_LLM_KEY", "sk-test-secret")
    monkeypatch.setattr(assistant_routes, "_load_mcp_runtime", lambda: runtime)
    monkeypatch.setattr(assistant_routes, "_call_provider", lambda **_: next(provider_rounds))

    res = client.post(
        "/api/assistant/chat",
        json={
            "messages": [{"role": "user", "content": "What records exist?"}],
            "manifest": "examples/demo.yaml",
            "provider": "mock",
        },
    )

    assert res.status_code == 200
    body = res.json()
    assert body["configured"] is True
    assert body["reply"] == "Found one record."
    assert body["tool_calls"] == [
        {
            "tool": "list_records",
            "args": {},
            "result_summary": "keys: records",
        }
    ]
    assert calls == [("list_records", {"manifest_path": active_manifest})]
    assert "apply_manifest" not in assistant_routes._assistant_tool_specs()


def test_invoke_tool_ignores_model_manifest_path(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    active_manifest = str(workspace / "examples" / "demo.yaml")
    seen: dict[str, Any] = {}
    runtime = {
        "available": True,
        "tool_metadata": [],
        "assistant_tools": {
            "validate_manifest": assistant_routes._ToolSpec(
                name="validate_manifest",
                description="Validate manifest.",
                parameters={"type": "object", "properties": {}, "additionalProperties": False},
                func=lambda **kwargs: seen.setdefault("kwargs", kwargs) or {"ok": True},
            )
        },
        "redact": lambda value: value,
        "error": None,
    }
    monkeypatch.setattr(assistant_routes, "_load_mcp_runtime", lambda: runtime)

    assistant_routes._invoke_tool(
        "validate_manifest",
        {"manifest_path": "/etc/hosts"},
        manifest_path=active_manifest,
        provider="mock",
    )

    assert seen["kwargs"]["manifest_path"] == active_manifest


def test_invoke_tool_requires_active_manifest(monkeypatch: pytest.MonkeyPatch) -> None:
    runtime = {
        "available": True,
        "tool_metadata": [],
        "assistant_tools": {
            "validate_manifest": assistant_routes._ToolSpec(
                name="validate_manifest",
                description="Validate manifest.",
                parameters={"type": "object", "properties": {}, "additionalProperties": False},
                func=lambda **kwargs: kwargs,
            )
        },
        "redact": lambda value: value,
        "error": None,
    }
    monkeypatch.setattr(assistant_routes, "_load_mcp_runtime", lambda: runtime)

    with pytest.raises(ValueError, match="Pick a manifest"):
        assistant_routes._invoke_tool(
            "validate_manifest",
            {"manifest_path": "../../etc/hosts"},
            manifest_path=None,
            provider="mock",
        )


def test_chat_request_rejects_oversized_payloads_friendly(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(assistant_routes, "_load_mcp_runtime", lambda: _fake_runtime())

    res = client.post(
        "/api/assistant/chat",
        json={
            "messages": [{"role": "user", "content": "x"} for _ in range(51)],
            "manifest": "examples/demo.yaml",
            "provider": "mock",
        },
    )

    assert res.status_code == 200
    body = res.json()
    assert "request too large" in body["reply"]
    assert body["tool_calls"] == []


def test_assistant_inspect_tools_use_active_manifest(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}
    runtime = {
        "available": True,
        "tool_metadata": [],
        "assistant_tools": {
            "list_records": assistant_routes._ToolSpec(
                name="list_records",
                description="List manifest records.",
                parameters={"type": "object", "properties": {}, "additionalProperties": False},
                func=lambda **kwargs: seen.setdefault("kwargs", kwargs) or {"records": []},
            )
        },
        "redact": lambda value: value,
        "error": None,
    }
    monkeypatch.setattr(assistant_routes, "_load_mcp_runtime", lambda: runtime)

    active_manifest = str(workspace / "examples" / "demo.yaml")
    assistant_routes._invoke_tool(
        "list_records", {}, manifest_path=active_manifest, provider="mock"
    )

    assert seen["kwargs"]["manifest_path"] == active_manifest


def test_path_strip_removes_absolute_workspace_path(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_WORKSPACE", str(workspace))
    payload = {
        "manifest_path": str(workspace / "examples" / "demo.yaml"),
        "nested": [str(workspace / "examples" / "demo.yaml")],
    }

    redacted = assistant_routes._redact_value(payload)

    assert str(workspace) not in str(redacted)
    assert redacted["manifest_path"].startswith("./")
