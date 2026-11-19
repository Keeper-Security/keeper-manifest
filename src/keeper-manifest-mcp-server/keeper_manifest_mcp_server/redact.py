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


def redact(value: Any, *, _path: str = "") -> Any:
    """Return a deep copy of *value* with every secret-like field replaced by REDACTION."""
    if isinstance(value, dict):
        if "value" in value and (
            _core_is_secret_typed_field(value) or _should_redact_field_type(str(value.get("type") or ""))
        ):
            return {k: (REDACTION if k == "value" else redact(v, _path=f"{_path}.{k}")) for k, v in value.items()}
        result: dict[Any, Any] = {}
        for k, v in value.items():
            if _is_sensitive_key(str(k)):
                result[k] = REDACTION
            else:
                result[k] = redact(v, _path=f"{_path}.{k}")
        return result

    if isinstance(value, list):
        return [redact(item, _path=f"{_path}[{i}]") for i, item in enumerate(value)]

    if isinstance(value, tuple):
        return tuple(redact(item, _path=f"{_path}[{i}]") for i, item in enumerate(value))

    if isinstance(value, str):
        return redact_text(value)

    return value


def redact_text(text: str) -> str:
    """Redact secret-looking patterns in a string, preserving diagnostic context."""
    return _to_mcp_redaction(_core_redact_string(text))


def redacted_json(value: Any) -> str:
    """Dump a redacted JSON document."""
    import json

    return json.dumps(redact(value), indent=2, sort_keys=True)


def redacted_yaml(value: Any) -> str:
    """Dump a redacted YAML document."""
    import yaml

    return yaml.safe_dump(redact(value), sort_keys=False)
