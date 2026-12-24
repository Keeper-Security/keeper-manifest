"""Redact secrets before data leaves the MCP tool boundary.

The MCP package keeps its public ``[REDACTED]`` sentinel for compatibility,
but delegates key, field-type, and text detection to ``keeper_manifest.core.redact``
so redaction policy has one canonical implementation.
"""

from __future__ import annotations

from typing import Any

from keeper_manifest.core.redact import (
    _NON_SECRET_KEYS as CORE_NON_SECRET_KEYS,
)
from keeper_manifest.core.redact import (
    REDACTED as CORE_REDACTED,
)
from keeper_manifest.core.redact import (
    _is_secret_typed_field as _core_is_secret_typed_field,
)
from keeper_manifest.core.redact import (
    _redact_string as _core_redact_string,
)
from keeper_manifest.core.redact import (
    is_secret_field_type,
    is_secret_key,
)
from keeper_manifest.core.safe_text import safe_text

REDACTION = "[REDACTED]"

# Tests and downstream callers import this allow-list from the MCP package, so
# keep the symbol while sourcing the policy from core.
_NON_SECRET_KEYS = CORE_NON_SECRET_KEYS | frozenset(
    {
        "account_type",
        "account_id",
        "account_name",
        "password_policy",
        "pin_required",
        "recovery_email",
    }
)
_NON_SECRET_KEYS_COMPACT = frozenset("".join(ch for ch in key.casefold() if ch.isalnum()) for key in _NON_SECRET_KEYS)
_MCP_EXACT_SECRET_KEYS = frozenset({"pin"})
_MCP_SECRET_FIELD_TYPES = frozenset({"pin"})


def _key_token(value: str) -> str:
    return "".join(ch for ch in value.casefold() if ch.isalnum())


def _to_mcp_redaction(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _to_mcp_redaction(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_to_mcp_redaction(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_to_mcp_redaction(item) for item in value)
    if isinstance(value, str):
        return value.replace(CORE_REDACTED, REDACTION)
    return value


def _is_sensitive_key(key: str) -> bool:
    """Return True if this key name suggests the value is a secret."""
    key_lower = key.casefold()
    key_compact = _key_token(key)
    if key_lower in _NON_SECRET_KEYS or key_compact in _NON_SECRET_KEYS_COMPACT:
        return False
    return key_compact in _MCP_EXACT_SECRET_KEYS or is_secret_key(key)


def _is_keeper_record_field(obj: dict[str, Any]) -> bool:
    """Return True if this dict is a Keeper vault record field."""
    return "type" in obj and "value" in obj


def _should_redact_field_type(field_type: str) -> bool:
    """Return True if a Keeper record field of this type should have its value redacted."""
    normalized = _key_token(field_type)
    return normalized in _MCP_SECRET_FIELD_TYPES or is_secret_field_type(field_type)


def _sanitize_key(key: Any, existing: dict[Any, Any]) -> Any:
    if isinstance(key, str):
        base: Any = safe_text(
            _to_mcp_redaction(_core_redact_string(key)),
            mode="plain",
            allow_newlines=False,
        )
    elif key is None or isinstance(key, (int, float, bool)):
        base = key
    else:
        base = safe_text(
            _to_mcp_redaction(_core_redact_string(str(key))),
            mode="plain",
            allow_newlines=False,
        )
    if base not in existing:
        return base
    suffix = 2
    while f"{base} ({suffix})" in existing:
        suffix += 1
    return f"{base} ({suffix})"


def redact(value: Any, *, _path: str = "") -> Any:
    """Return a deep copy of *value* with every secret-like field replaced by REDACTION."""
    if isinstance(value, dict):
        is_secret_typed = "value" in value and (  # pragma: allowlist secret
            _core_is_secret_typed_field(value) or _should_redact_field_type(str(value.get("type") or ""))
        )
        result: dict[Any, Any] = {}
        for k, v in value.items():
            out_key = _sanitize_key(k, result)
            if is_secret_typed and k == "value":
                result[out_key] = REDACTION
            elif _is_sensitive_key(str(k)) or _is_sensitive_key(str(out_key)):
                result[out_key] = REDACTION
            else:
                result[out_key] = redact(v, _path=f"{_path}.{out_key}")
        return result

    if isinstance(value, list):
        return [redact(item, _path=f"{_path}[{i}]") for i, item in enumerate(value)]

    if isinstance(value, tuple):
        return tuple(redact(item, _path=f"{_path}[{i}]") for i, item in enumerate(value))

    if isinstance(value, str):
        return redact_text(value)

    return value


def redact_text(text: str) -> str:
    """Redact secret-looking patterns and strip terminal/bidi/control chars."""
    return safe_text(
        _to_mcp_redaction(_core_redact_string(text)),
        mode="plain",
        allow_newlines=True,
    )


def redacted_json(value: Any) -> str:
    """Dump a redacted JSON document."""
    import json

    return json.dumps(redact(value), indent=2, sort_keys=True)


def extract_manifest_secrets(path: Any) -> tuple[str, ...]:
    """Best-effort extraction of structured secret strings from a manifest file."""
    from pathlib import Path

    from keeper_manifest.core.redact import extract_structured_secrets
    from keeper_manifest.core.resource_limits import read_text_limited, yaml_loads_limited

    try:
        raw = read_text_limited(
            Path(path),
            max_bytes=4 * 1024 * 1024,
            label="MCP manifest",
            limit_name="MCP_MANIFEST_MAX_BYTES",
        )
        doc = yaml_loads_limited(
            raw,
            max_bytes=4 * 1024 * 1024,
            max_depth=64,
            label="MCP manifest",
            byte_limit_name="MCP_MANIFEST_MAX_BYTES",
            depth_limit_name="MCP_MANIFEST_MAX_DEPTH",
        )
    except Exception:
        return ()
    return tuple(sorted(extract_structured_secrets(doc)))


def scrub_text_with_secrets(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Scrub diagnostic text using both regex redaction and known manifest secrets."""
    from keeper_manifest.core.redact import scrub_diagnostic_context

    if not extra_secrets:
        return redact_text(text)
    scrubbed = scrub_diagnostic_context(text, extra_secrets=extra_secrets)
    return _to_mcp_redaction(str(scrubbed))


def _replace_core_sentinel(value: Any) -> Any:
    if isinstance(value, str):
        return _to_mcp_redaction(value)
    if isinstance(value, dict):
        return {k: _replace_core_sentinel(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_replace_core_sentinel(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_replace_core_sentinel(item) for item in value)
    return value


def scrub_value_with_secrets(value: Any, extra_secrets: tuple[str, ...] = ()) -> Any:
    """Scrub structured values using MCP redaction plus known manifest secrets."""
    from keeper_manifest.core.redact import scrub_diagnostic_context

    redacted = redact(value)
    if not extra_secrets:
        return redacted
    return _replace_core_sentinel(scrub_diagnostic_context(redacted, extra_secrets=extra_secrets))


def redacted_yaml(value: Any) -> str:
    """Dump a redacted YAML document."""
    import yaml

    return yaml.safe_dump(redact(value), sort_keys=False)
