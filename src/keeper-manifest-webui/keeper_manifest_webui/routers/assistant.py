from __future__ import annotations

import asyncio
import importlib
import json
import logging
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from keeper_manifest.core.url_guard import require_safe_url, safe_urlopen
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

try:
    import httpx  # type: ignore
except Exception:  # pragma: no cover - stdlib fallback covers this path
    httpx = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)


ANTHROPIC_DEFAULT_MODEL = "claude-3-5-sonnet-latest"
OPENAI_DEFAULT_MODEL = "gpt-4o"
MAX_TOOL_ITERATIONS = 6
HTTP_TIMEOUT_SECONDS = 60
MCP_MANIFEST_PLACEHOLDER = "__ACTIVE_MANIFEST_PATH__"


class AssistantMessage(BaseModel):
    role: str
    content: str = Field(max_length=16000)


class AssistantChatRequest(BaseModel):
    messages: list[AssistantMessage] = Field(default_factory=list)
    manifest: str | None = Field(default=None, max_length=512)
    provider: str = "mock"

    @field_validator("messages")
    @classmethod
    def _validate_message_count(cls, value: list[AssistantMessage]) -> list[AssistantMessage]:
        if len(value) > 50:
            raise ValueError("request too large: send 50 or fewer messages")
        return value

    @model_validator(mode="after")
    def _validate_total_content(self) -> AssistantChatRequest:
        total_chars = sum(len(message.content) for message in self.messages)
        if total_chars > 64000:
            raise ValueError("request too large: combined message content exceeds 64000 characters")
        return self


@dataclass(frozen=True)
class _ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]
    func: Callable[..., Any]


_MCP_RUNTIME_CACHE: dict[str, Any] | None = None


def _env_provider() -> str:
    provider = (os.environ.get("KEEPER_MANIFEST_WEBUI_LLM_PROVIDER") or "anthropic").strip().lower()
    return provider if provider in {"anthropic", "openai"} else "anthropic"


def _env_model(provider: str) -> str:
    value = (os.environ.get("KEEPER_MANIFEST_WEBUI_LLM_MODEL") or "").strip()
    if value:
        return value
    return ANTHROPIC_DEFAULT_MODEL if provider == "anthropic" else OPENAI_DEFAULT_MODEL


def _env_base_url(provider: str) -> str | None:
    override = (os.environ.get("KEEPER_MANIFEST_WEBUI_LLM_BASE_URL") or "").strip()
    if override:
        return override.rstrip("/")
    if provider == "anthropic":
        return "https://api.anthropic.com"
    return "https://api.openai.com"


def _env_key() -> str:
    return (os.environ.get("KEEPER_MANIFEST_WEBUI_LLM_KEY") or "").strip()


def _friendly_unconfigured_reply() -> str:
    return (
        "Mode A in-app chat is off. Set KEEPER_MANIFEST_WEBUI_LLM_KEY on server to enable "
        "read-only validate/plan/dry-run help. Mode B still works: copy MCP client config "
        "below into Cursor or Claude Desktop."
    )


def _workspace_root() -> Path:
    from keeper_manifest_webui import server as webui_server

    return webui_server._resolve_workspace()


def _resolve_manifest_path(manifest: str | None) -> str | None:
    if not manifest:
        return None
    from keeper_manifest_webui import server as webui_server

    return str(webui_server._resolve_manifest(manifest))


def _assistant_provider_name(value: str | None) -> str:
    normalized = (value or "mock").strip().lower()
    return "commander" if normalized == "commander" else "mock"


def _json_params(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required or [],
        "additionalProperties": False,
    }


def _tool_specs_from_runtime(runtime: dict[str, Any]) -> dict[str, _ToolSpec]:
    return runtime.get("assistant_tools", {})


def _assistant_tool_specs() -> dict[str, _ToolSpec]:
    runtime = _load_mcp_runtime()
    if not runtime.get("available"):
        return {}
    return _tool_specs_from_runtime(runtime)


def _import_mcp_symbol(module_name: str, symbol: str) -> Any:
    module = importlib.import_module(module_name)
    return getattr(module, symbol)


def _build_mcp_runtime() -> dict[str, Any]:
    if os.environ.get("KEEPER_MANIFEST_DEV_MONOREPO") == "1":
        sibling = Path(__file__).resolve().parents[3] / "keeper-manifest-mcp-server"
        sibling_str = str(sibling)
        if sibling.exists() and sibling_str not in sys.path:
            sys.path.insert(0, sibling_str)

    try:
        mcp_redact = _import_mcp_symbol("keeper_manifest_mcp_server.redact", "redact")
        list_tool_metadata = _import_mcp_symbol(
            "keeper_manifest_mcp_server.server", "list_tool_metadata"
        )
        blast_radius = _import_mcp_symbol(
            "keeper_manifest_mcp_server.tools.blast_radius", "blast_radius"
        )
        km_apply_dry = _import_mcp_symbol(
            "keeper_manifest_mcp_server.tools.km_apply_dry", "km_apply_dry"
        )
        km_describe_family = _import_mcp_symbol(
            "keeper_manifest_mcp_server.tools.km_describe_family", "km_describe_family"
        )
        km_list_families = _import_mcp_symbol(
            "keeper_manifest_mcp_server.tools.km_list_families", "km_list_families"
        )
        km_plan = _import_mcp_symbol("keeper_manifest_mcp_server.tools.km_plan", "km_plan")
        km_validate = _import_mcp_symbol(
            "keeper_manifest_mcp_server.tools.km_validate", "km_validate"
        )
        inspect_record = _import_mcp_symbol(
            "keeper_manifest_mcp_server.tools.manifest_inspect", "inspect_record"
        )
        list_principals = _import_mcp_symbol(
            "keeper_manifest_mcp_server.tools.manifest_inspect", "list_principals"
        )
        list_records = _import_mcp_symbol(
            "keeper_manifest_mcp_server.tools.manifest_inspect", "list_records"
        )
        policy_check = _import_mcp_symbol(
            "keeper_manifest_mcp_server.tools.refusal_explain", "policy_check"
        )
        refusal_explain = _import_mcp_symbol(
            "keeper_manifest_mcp_server.tools.refusal_explain", "refusal_explain"
        )
    except Exception as exc:
        return {
            "available": False,
            "error": _sanitize_text(str(exc)),
            "tool_metadata": [],
            "assistant_tools": {},
            "redact": lambda value: value,
        }

    metadata = asyncio.run(list_tool_metadata())
    assistant_tools = {
        "list_records": _ToolSpec(
            name="list_records",
            description="List manifest records without exposing secret values.",
            parameters=_json_params(
                {
                    "scope": {"type": "string"},
                    "kind": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                    "offset": {"type": "integer", "minimum": 0},
                }
            ),
            func=list_records,
        ),
        "inspect_record": _ToolSpec(
            name="inspect_record",
            description="Inspect one manifest record with redacted fields.",
            parameters=_json_params({"record_uid": {"type": "string"}}, ["record_uid"]),
            func=inspect_record,
        ),
        "list_principals": _ToolSpec(
            name="list_principals",
            description="List principals and grant counts.",
            parameters=_json_params(
                {
                    "kind": {"type": "string"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                    "offset": {"type": "integer", "minimum": 0},
                }
            ),
            func=list_principals,
        ),
        "blast_radius": _ToolSpec(
            name="blast_radius",
            description="Show principals and records affected by one record.",
            parameters=_json_params({"record_uid": {"type": "string"}}, ["record_uid"]),
            func=blast_radius,
        ),
        "refusal_explain": _ToolSpec(
            name="refusal_explain",
            description="Explain refusal-pack failures for a manifest.",
            parameters=_json_params({}),
            func=refusal_explain,
        ),
        "policy_check": _ToolSpec(
            name="policy_check",
            description="Run aggregate offline policy checks for a manifest.",
            parameters=_json_params({}),
            func=policy_check,
        ),
        "validate_manifest": _ToolSpec(
            name="validate_manifest",
            description="Validate a keeper-manifest YAML file.",
            parameters=_json_params({}),
            func=km_validate,
        ),
        "plan_manifest": _ToolSpec(
            name="plan_manifest",
            description="Run keeper-manifest plan against a YAML file.",
            parameters=_json_params(
                {
                    "provider": {"type": "string", "enum": ["mock", "commander"]},
                }
            ),
            func=km_plan,
        ),
        "apply_manifest_dry": _ToolSpec(
            name="apply_manifest_dry",
            description="Dry-run apply only. Shows proposed changes and never mutates.",
            parameters=_json_params(
                {
                    "provider": {"type": "string", "enum": ["mock", "commander"]},
                }
            ),
            func=km_apply_dry,
        ),
        "list_families": _ToolSpec(
            name="list_families",
            description="List registered manifest family IDs.",
            parameters=_json_params({}),
            func=km_list_families,
        ),
        "describe_family": _ToolSpec(
            name="describe_family",
            description="Describe a manifest family: schema, example, description.",
            parameters=_json_params({"family_id": {"type": "string"}}, ["family_id"]),
            func=km_describe_family,
        ),
    }
    return {
        "available": True,
        "tool_metadata": metadata.get("tools", []),
        "assistant_tools": assistant_tools,
        "redact": mcp_redact,
        "error": None,
    }


def _load_mcp_runtime() -> dict[str, Any]:
    global _MCP_RUNTIME_CACHE
    if _MCP_RUNTIME_CACHE is None:
        _MCP_RUNTIME_CACHE = _build_mcp_runtime()
    return _MCP_RUNTIME_CACHE


def _sanitize_text(text: str) -> str:
    key = _env_key()
    sanitized = text
    if key:
        sanitized = sanitized.replace(key, "[redacted]")
    return sanitized


def _strip_workspace_paths(value: Any, root: Path | None) -> Any:
    if root is None:
        return value

    root_text = str(root.resolve())
    prefix = root_text + os.sep

    if isinstance(value, str):
        if value == root_text:
            return "."
        return value.replace(prefix, "./")
    if isinstance(value, list):
        return [_strip_workspace_paths(item, root) for item in value]
    if isinstance(value, dict):
        return {key: _strip_workspace_paths(item, root) for key, item in value.items()}
    return value


def _redact_value(value: Any) -> Any:
    runtime = _load_mcp_runtime()
    redactor = runtime.get("redact") or (lambda item: item)
    try:
        redacted = redactor(value)
    except Exception:
        redacted = value
    return _strip_workspace_paths(redacted, _workspace_root())


def _assistant_status_payload() -> dict[str, Any]:
    provider = _env_provider()
    runtime = _load_mcp_runtime()
    config = {
        "mcpServers": {
            "keeper-manifest": {
                "command": "keeper-manifest-mcp-server",
                "env": {
                    "KEEPER_MANIFEST_MCP_MANIFEST": MCP_MANIFEST_PLACEHOLDER,
                },
            }
        }
    }
    return {
        "configured": bool(_env_key()),
        "provider": provider,
        "model": _env_model(provider),
        "mcp_available": bool(runtime.get("available")),
        "tools": [
            {"name": spec.name, "description": spec.description}
            for spec in _assistant_tool_specs().values()
        ],
        "mcp_client_config": config,
    }


def _system_prompt(manifest_path: str | None, provider: str) -> str:
    manifest_line = manifest_path or "No active manifest selected."
    return (
        "You are Keeper Manifest AI Assistant inside WebUI. "
        "Hard boundary: read/inspect/validate/plan/dry-run only; never live-apply, never mutate. "
        "Use tools when facts matter. Prefer concise operator guidance. "
        f"Active provider: {provider}. Active manifest: {manifest_line}. "
        "If manifest-dependent tool is needed and no manifest exists, ask operator to pick one. "
        "Do not ask for or reveal secrets, tokens, passwords, or API keys."
    )


def _tool_schema_rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for spec in _assistant_tool_specs().values():
        rows.append(
            {
                "name": spec.name,
                "description": spec.description,
                "input_schema": spec.parameters,
                "parameters": spec.parameters,
            }
        )
    return rows


def _normalize_messages(messages: list[AssistantMessage]) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for msg in messages:
        role = (msg.role or "user").strip().lower()
        if role not in {"user", "assistant"}:
            role = "user"
        normalized.append({"role": role, "content": msg.content or ""})
    return normalized


def _anthropic_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for msg in messages:
        role = msg["role"]
        if role == "tool":
            rows.append(
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": msg["tool_call_id"],
                            "content": msg["content"],
                        }
                    ],
                }
            )
            continue
        tool_calls = msg.get("tool_calls") or []
        if tool_calls:
            content: list[dict[str, Any]] = []
            if msg.get("content"):
                content.append({"type": "text", "text": msg["content"]})
            for call in tool_calls:
                content.append(
                    {
                        "type": "tool_use",
                        "id": call["id"],
                        "name": call["name"],
                        "input": call.get("input", {}),
                    }
                )
            rows.append({"role": role, "content": content})
        else:
            rows.append({"role": role, "content": msg.get("content", "")})
    return rows


def _openai_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for msg in messages:
        role = msg["role"]
        if role == "tool":
            rows.append(
                {
                    "role": "tool",
                    "tool_call_id": msg["tool_call_id"],
                    "name": msg["name"],
                    "content": msg["content"],
                }
            )
            continue
        row: dict[str, Any] = {"role": role, "content": msg.get("content", "")}
        tool_calls = msg.get("tool_calls") or []
        if tool_calls:
            row["tool_calls"] = [
                {
                    "id": call["id"],
                    "type": "function",
                    "function": {
                        "name": call["name"],
                        "arguments": json.dumps(call.get("input", {}), sort_keys=True),
                    },
                }
                for call in tool_calls
            ]
        rows.append(row)
    return rows


def _http_post_json(url: str, headers: dict[str, str], payload: dict[str, Any]) -> dict[str, Any]:
    # `KEEPER_MANIFEST_WEBUI_LLM_BASE_URL` is operator-set rather than request-driven,
    # but this request carries the LLM API key in its headers, so enforce the scheme
    # allowlist (no file://, no gopher://) before sending it anywhere.
    require_safe_url(url, context="LLM base URL")
    if httpx is not None:
        with httpx.Client(timeout=HTTP_TIMEOUT_SECONDS) as client:
            response = client.post(url, headers=headers, json=payload)
            response.raise_for_status()
            return response.json()

    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        # safe_urlopen re-validates and refuses redirects, so a 30x from the
        # configured endpoint cannot forward the Authorization header elsewhere.
        with safe_urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="ignore")
        raise RuntimeError(detail or str(exc)) from exc


def _call_provider(
    *,
    provider: str,
    api_key: str,
    model: str,
    base_url: str | None,
    system_prompt: str,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
) -> dict[str, Any]:
    if provider == "openai":
        payload: dict[str, Any] = {
            "model": model,
            "messages": _openai_messages(messages),
            "tools": [
                {
                    "type": "function",
                    "function": {
                        "name": tool["name"],
                        "description": tool["description"],
                        "parameters": tool["parameters"],
                    },
                }
                for tool in tools
            ],
        }
        if system_prompt:
            payload["messages"] = [{"role": "system", "content": system_prompt}] + payload[
                "messages"
            ]
        body = _http_post_json(
            f"{(base_url or 'https://api.openai.com').rstrip('/')}/v1/chat/completions",
            {
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            payload,
        )
        choice = ((body.get("choices") or [{}])[0]).get("message", {})
        tool_calls = []
        for item in choice.get("tool_calls") or []:
            raw_args = item.get("function", {}).get("arguments") or "{}"
            try:
                parsed_args = json.loads(raw_args)
            except json.JSONDecodeError:
                parsed_args = {}
            tool_calls.append(
                {
                    "id": item.get("id") or item.get("function", {}).get("name") or "tool-call",
                    "name": item.get("function", {}).get("name") or "",
                    "input": parsed_args,
                }
            )
        return {
            "text": choice.get("content") or "",
            "tool_calls": tool_calls,
        }

    anthropic_payload: dict[str, Any] = {
        "model": model,
        "system": system_prompt,
        "max_tokens": 1024,
        "messages": _anthropic_messages(messages),
        "tools": [
            {
                "name": tool["name"],
                "description": tool["description"],
                "input_schema": tool["input_schema"],
            }
            for tool in tools
        ],
    }
    body = _http_post_json(
        f"{(base_url or 'https://api.anthropic.com').rstrip('/')}/v1/messages",
        {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        },
        anthropic_payload,
    )
    text_parts: list[str] = []
    tool_calls = []
    for item in body.get("content") or []:
        if item.get("type") == "text":
            text_parts.append(item.get("text") or "")
        elif item.get("type") == "tool_use":
            tool_calls.append(
                {
                    "id": item.get("id") or item.get("name") or "tool-call",
                    "name": item.get("name") or "",
                    "input": item.get("input") or {},
                }
            )
    return {"text": "".join(text_parts).strip(), "tool_calls": tool_calls}


def _manifest_required(tool_name: str) -> bool:
    return tool_name in {
        "refusal_explain",
        "policy_check",
        "validate_manifest",
        "plan_manifest",
        "apply_manifest_dry",
    }


def _assistant_manifest_scoped(tool_name: str) -> bool:
    return tool_name in {"list_records", "inspect_record", "list_principals", "blast_radius"}


def _tool_history_args(tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
    history_args = dict(args)
    if _manifest_required(tool_name) or _assistant_manifest_scoped(tool_name):
        history_args.pop("manifest_path", None)
    return _redact_value(history_args)


def _invoke_tool(
    name: str, args: dict[str, Any], *, manifest_path: str | None, provider: str
) -> tuple[Any, str]:
    specs = _assistant_tool_specs()
    spec = specs.get(name)
    if spec is None:
        raise ValueError(f"Unknown tool: {name}")

    call_args = dict(args)
    if _manifest_required(name):
        if not manifest_path:
            raise ValueError("Pick a manifest first for manifest-specific assistant actions.")
        call_args["manifest_path"] = manifest_path
    elif manifest_path and _assistant_manifest_scoped(name):
        call_args["manifest_path"] = manifest_path
    if name in {"plan_manifest", "apply_manifest_dry"} and not call_args.get("provider"):
        call_args["provider"] = provider

    allowed = set(spec.parameters.get("properties", {}).keys()) | {
        "manifest_path",
        "provider",
    }
    call_args = {k: v for k, v in call_args.items() if k in allowed}

    result = spec.func(**call_args)
    redacted = _redact_value(result)
    return redacted, _tool_result_summary(redacted)


def _tool_result_summary(result: Any) -> str:
    payload = _redact_value(result)
    if isinstance(payload, dict):
        if payload.get("error"):
            return f"error: {payload.get('error')}"
        if "summary" in payload and isinstance(payload["summary"], dict):
            return json.dumps(payload["summary"], sort_keys=True)
        keys = sorted(payload.keys())[:6]
        return f"keys: {', '.join(keys)}"
    if isinstance(payload, list):
        return f"list[{len(payload)}]"
    return _sanitize_text(str(payload))[:240]


def _chat_with_tools(req: AssistantChatRequest) -> dict[str, Any]:
    if not _env_key():
        return {
            "configured": False,
            "reply": _friendly_unconfigured_reply(),
            "tool_calls": [],
        }

    runtime = _load_mcp_runtime()
    if not runtime.get("available"):
        return {
            "configured": True,
            "reply": (
                "Assistant key is configured, but MCP tool runtime is unavailable in this checkout. "
                "Check server logs for details. Mode B MCP client export may still help."
            ),
            "tool_calls": [],
        }

    provider = _env_provider()
    model = _env_model(provider)
    base_url = _env_base_url(provider)
    manifest_path = _resolve_manifest_path(req.manifest)
    effective_provider = _assistant_provider_name(req.provider)
    tool_rows = _tool_schema_rows()
    convo = _normalize_messages(req.messages)
    tool_history: list[dict[str, Any]] = []

    for _ in range(MAX_TOOL_ITERATIONS):
        response = _call_provider(
            provider=provider,
            api_key=_env_key(),
            model=model,
            base_url=base_url,
            system_prompt=_system_prompt(manifest_path, effective_provider),
            messages=convo,
            tools=tool_rows,
        )
        text = response.get("text", "")
        calls = response.get("tool_calls") or []
        if not calls:
            return {
                "configured": True,
                "reply": _sanitize_text(text or "No reply returned."),
                "tool_calls": tool_history,
            }

        convo.append({"role": "assistant", "content": text, "tool_calls": calls})
        for call in calls:
            try:
                result, summary = _invoke_tool(
                    call.get("name") or "",
                    call.get("input") or {},
                    manifest_path=manifest_path,
                    provider=effective_provider,
                )
            except Exception:
                logger.exception("tool invocation failed for %s", call.get("name") or "unknown")
                result = {"error": "Tool invocation failed"}
                summary = "tool error"
            tool_history.append(
                {
                    "tool": call.get("name") or "",
                    "args": _tool_history_args(call.get("name") or "", call.get("input") or {}),
                    "result_summary": _sanitize_text(summary),
                }
            )
            convo.append(
                {
                    "role": "tool",
                    "tool_call_id": call.get("id") or (call.get("name") or "tool-call"),
                    "name": call.get("name") or "",
                    "content": json.dumps(_redact_value(result), sort_keys=True),
                }
            )

    return {
        "configured": True,
        "reply": "Stopped after tool iteration cap. Narrow question or pick a manifest, then retry.",
        "tool_calls": tool_history,
    }


def register_assistant_routes(app: FastAPI, auth: list[Any]) -> None:
    os.environ.setdefault("KEEPER_MANIFEST_WORKSPACE_ROOT", str(_workspace_root()))

    @app.get("/api/assistant/status", dependencies=auth)
    def assistant_status() -> dict[str, Any]:
        return _assistant_status_payload()

    @app.post("/api/assistant/chat", dependencies=auth)
    def assistant_chat(payload: dict[str, Any]) -> dict[str, Any]:
        try:
            req = AssistantChatRequest.model_validate(payload)
        except ValidationError as exc:
            message = (
                exc.errors()[0].get("msg", "request too large")
                if exc.errors()
                else "request too large"
            )
            return {
                "configured": bool(_env_key()),
                "reply": _sanitize_text(message),
                "tool_calls": [],
            }

        try:
            return _chat_with_tools(req)
        except Exception:
            logger.exception("assistant chat failed")
            return {
                "configured": bool(_env_key()),
                "reply": "Assistant request failed: internal error",
                "tool_calls": [],
            }
