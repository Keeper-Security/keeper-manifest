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
                "name": "keeper-manifest.list_records",
                "description": "List manifest records.",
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


def test_assistant_status_unconfigured_lists_tools(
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
    assert body["tools"][0]["name"] == "keeper-manifest.list_records"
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
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    provider_rounds = iter(
        [
            {"text": "", "tool_calls": [{"id": "call-1", "name": "list_records", "input": {}}]},
            {"text": "Found one record.", "tool_calls": []},
        ]
    )

    def fake_list_records(**kwargs: Any) -> dict[str, Any]:
        calls.append(("list_records", kwargs))
        return {"records": [{"uid": "rec-1"}]}

    runtime = {
        "available": True,
        "tool_metadata": [
            {
                "name": "keeper-manifest.list_records",
                "description": "List manifest records.",
                "inputSchema": {"type": "object"},
            }
        ],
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
                    "properties": {
                        "manifest_path": {"type": "string"},
                        "provider": {"type": "string"},
                    },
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
    assert calls == [("list_records", {})]
    assert "apply_manifest" not in assistant_routes._assistant_tool_specs()
