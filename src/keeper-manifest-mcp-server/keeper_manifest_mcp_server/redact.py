"""Redact secrets before data leaves the MCP tool boundary.

The MCP package keeps its public ``[REDACTED]`` sentinel for compatibility,
but delegates key, field-type, and text detection to ``keeper_manifest.core.redact``
so redaction policy has one canonical implementation.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from keeper_manifest.core.redact import (
    _NON_SECRET_KEYS as CORE_NON_SECRET_KEYS,
)
from keeper_manifest.core.redact import (
    REDACTED as CORE_REDACTED,
)
from keeper_manifest.core.redact import (
    REDACTION_SENTINELS as CORE_REDACTION_SENTINELS,
)
from keeper_manifest.core.redact import (
    _is_secret_typed_field as _core_is_secret_typed_field,
)
from keeper_manifest.core.redact import (
    _redact_string as _core_redact_string,
)
from keeper_manifest.core.redact import (
    apply_provenance_scrub as _core_apply_provenance_scrub,
)
from keeper_manifest.core.redact import (
    build_provenance_pattern as _core_build_provenance_pattern,
)
from keeper_manifest.core.redact import (
    is_secret_field_type,
    is_secret_key,
)
from keeper_manifest.core.safe_text import safe_text

REDACTION = "[REDACTED]"
MALFORMED_MANIFEST_ERROR = "malformed manifest: unable to parse YAML/JSON document"
_REDACTION_SENTINELS = CORE_REDACTION_SENTINELS | frozenset({REDACTION})
_SENTINEL_LITERALS: tuple[str, ...] = tuple(_REDACTION_SENTINELS)
_MAX_RAW_SECRET_NODES = 100_000


@dataclass(frozen=True)
class SecretExtractionResult:
    """Explicit outcome of parsing a manifest to extract structured secrets."""

    parsed_ok: bool
    secrets: tuple[str, ...] = ()
    error_line: int | None = None
    error_column: int | None = None


# Tests and downstream callers import this allow-list from the MCP package;
# all policy keys are owned centrally in keeper_manifest.core.redact.
_NON_SECRET_KEYS = CORE_NON_SECRET_KEYS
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


def _should_redact_field_type(field_type: str) -> bool:
    """Return True if a Keeper record field of this type should have its value redacted."""
    normalized = _key_token(field_type)
    return normalized in _MCP_SECRET_FIELD_TYPES or is_secret_field_type(field_type)


def _dedup_key(base: Any, existing: dict[Any, Any]) -> Any:
    if base not in existing:
        return base
    suffix = 2
    while f"{base} ({suffix})" in existing:
        suffix += 1
    return f"{base} ({suffix})"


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
    return _dedup_key(base, existing)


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


def _safe_int(value: Any, *, minimum: int = 1) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        return None
    return value


def extract_parse_error_location(exc: BaseException) -> tuple[int | None, int | None]:
    """Return 1-indexed integer (line, column) from a parse error chain, if available.

    Only reads validated integer attributes; never calls str()/repr() on parser marks.
    """
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, json.JSONDecodeError):
            line = _safe_int(getattr(current, "lineno", None), minimum=1)
            col = _safe_int(getattr(current, "colno", None), minimum=1)
            if line is not None:
                return line, col
        for mark_attr in ("problem_mark", "context_mark"):
            mark = getattr(current, mark_attr, None)
            if mark is not None:
                raw_line = _safe_int(getattr(mark, "line", None), minimum=0)
                raw_col = _safe_int(getattr(mark, "column", None), minimum=0)
                if raw_line is not None:
                    return raw_line + 1, (raw_col + 1 if raw_col is not None else None)
        current = current.__cause__ or current.__context__
    return None, None


_FIXED_SAFE_PARSE_REASONS = frozenset(
    {
        "cyclic YAML aliases are not supported",
        "cyclic structured input is not supported",
    }
)


def is_untrusted_parse_error(exc: BaseException) -> bool:
    """Return True if *exc* or its cause/context is an untrusted YAML/JSON parse failure."""
    import yaml
    from keeper_manifest.core.errors import ManifestError
    from keeper_manifest.core.resource_limits import ResourceLimitError

    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, (yaml.YAMLError, json.JSONDecodeError, RecursionError)):
            return True
        if isinstance(current, (ManifestError, ResourceLimitError, ValueError)):
            cause = current.__cause__
            if isinstance(cause, ResourceLimitError) and str(cause) in _FIXED_SAFE_PARSE_REASONS:
                current = current.__cause__ or current.__context__
                continue
            text = str(current)
            reason = getattr(current, "reason", None)
            if isinstance(reason, str):
                text = f"{reason} {text}"
            if "YAML parse failed" in text or "JSON parse failed" in text or MALFORMED_MANIFEST_ERROR in text:
                return True
        current = current.__cause__ or current.__context__
    return False


def format_malformed_manifest_message(result: SecretExtractionResult) -> str:
    """Return a fixed generic malformed-manifest error with optional integer line/column."""
    line = _safe_int(result.error_line, minimum=1)
    col = _safe_int(result.error_column, minimum=1)
    if line is not None and col is not None:
        return f"{MALFORMED_MANIFEST_ERROR} (line {line}, column {col})"
    if line is not None:
        return f"{MALFORMED_MANIFEST_ERROR} (line {line})"
    return MALFORMED_MANIFEST_ERROR


def format_malformed_manifest_error(exc: BaseException) -> str:
    """Return a fixed generic malformed-manifest error derived safely from *exc*."""
    line, col = extract_parse_error_location(exc)
    return format_malformed_manifest_message(SecretExtractionResult(parsed_ok=False, error_line=line, error_column=col))


def _mcp_is_secret_typed_field(value: Mapping[Any, Any]) -> bool:
    if _core_is_secret_typed_field(value) or _should_redact_field_type(str(value.get("type") or "")):
        return True
    for label_key in ("label", "name", "key"):
        label = value.get(label_key)
        if isinstance(label, str) and _is_sensitive_key(label):
            return True
    return False


def _add_secret_str(value: str, out: set[str]) -> None:
    if value and value not in _REDACTION_SENTINELS:
        out.add(value)


def _collect_mcp_leaf_secrets(
    value: Any,
    out: set[str],
    *,
    include_bool_and_null: bool,
    _in_container: bool = False,
) -> None:
    if isinstance(value, str):
        _add_secret_str(value, out)
    elif isinstance(value, bool):
        if include_bool_and_null:
            out.add(str(value))
            out.add(str(value).lower())
    elif isinstance(value, int):
        out.add(str(value))
    elif isinstance(value, float):
        if math.isfinite(value):
            out.add(str(value))
        else:
            out.add(str(value))
            out.add(str(value).lower())
    elif value is None:
        if include_bool_and_null and _in_container:
            out.add("null")
            out.add("None")
    elif isinstance(value, Mapping):
        for nested in value.values():
            _collect_mcp_leaf_secrets(
                nested,
                out,
                include_bool_and_null=include_bool_and_null,
                _in_container=True,
            )
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            _collect_mcp_leaf_secrets(
                item,
                out,
                include_bool_and_null=include_bool_and_null,
                _in_container=True,
            )


def extract_mcp_structured_secrets(value: Any) -> set[str]:
    """Extract known secret values structurally, including non-string scalars."""
    from keeper_manifest.core.redact import extract_structured_secrets

    secrets = set(extract_structured_secrets(value))

    def _walk(node: Any) -> None:
        if isinstance(node, Mapping):
            is_secret_typed = "value" in node and _mcp_is_secret_typed_field(node)  # pragma: allowlist secret
            if is_secret_typed:
                _collect_mcp_leaf_secrets(node["value"], secrets, include_bool_and_null=True)
            for k, v in node.items():
                if isinstance(k, str) and _is_sensitive_key(k):
                    _collect_mcp_leaf_secrets(v, secrets, include_bool_and_null=False)
                else:
                    _walk(v)
        elif isinstance(node, (list, tuple, set, frozenset)):
            for item in node:
                _walk(item)

    _walk(value)
    return secrets


def _yaml_scalar_str(node: Any) -> str | None:
    import yaml

    if isinstance(node, yaml.ScalarNode) and node.tag == "tag:yaml.org,2002:str":
        return str(node.value)
    return None


def _yaml_mapping_entries(node: Any) -> list[tuple[Any, Any]]:
    """Return mapping entries including merged ``<<`` mappings."""
    import yaml

    entries: list[tuple[Any, Any]] = []
    seen_merges: set[int] = set()
    stack: list[Any] = [node]
    while stack:
        current = stack.pop()
        if not isinstance(current, yaml.MappingNode) or id(current) in seen_merges:
            continue
        seen_merges.add(id(current))
        for k_node, v_node in current.value:
            if isinstance(k_node, yaml.ScalarNode) and k_node.tag == "tag:yaml.org,2002:merge":
                if isinstance(v_node, yaml.MappingNode):
                    stack.append(v_node)
                elif isinstance(v_node, yaml.SequenceNode):
                    for item in v_node.value:
                        if isinstance(item, yaml.MappingNode):
                            stack.append(item)
            else:
                entries.append((k_node, v_node))
    return entries


def _yaml_mapping_is_secret_typed(entries: list[tuple[Any, Any]]) -> bool:
    has_value = False
    is_secret_typed = False
    for k_node, v_node in entries:
        key_str = _yaml_scalar_str(k_node)
        if key_str is None:
            continue
        if key_str == "value":
            has_value = True
        elif key_str == "type":
            type_str = _yaml_scalar_str(v_node)
            if type_str is not None and _should_redact_field_type(type_str):
                is_secret_typed = True
        elif key_str in ("label", "name", "key"):
            label_str = _yaml_scalar_str(v_node)
            if label_str is not None and _is_sensitive_key(label_str):
                is_secret_typed = True
    return has_value and is_secret_typed


def _collect_yaml_raw_secrets(raw: str) -> set[str]:
    """Extract raw lexical tokens and normalized forms of secret scalars from YAML."""
    import yaml

    secrets: set[str] = set()
    loader = yaml.SafeLoader(raw)
    try:
        root = loader.get_single_node()
        if root is None:
            return secrets
        # Mode: 0 = normal walk, 1 = secret-named key value, 2 = typed secret field value.
        visited: set[tuple[int, int]] = set()
        visit_count = 0
        stack: list[tuple[Any, int]] = [(root, 0)]
        while stack:
            node, mode = stack.pop()
            key = (id(node), mode)
            if key in visited:
                continue
            visited.add(key)
            visit_count += 1
            if visit_count > _MAX_RAW_SECRET_NODES:
                raise ValueError("YAML raw secret scan exceeded node limit")

            if isinstance(node, yaml.ScalarNode):
                if mode == 0:
                    continue
                if mode == 1 and node.tag in ("tag:yaml.org,2002:bool", "tag:yaml.org,2002:null"):
                    continue
                if mode == 2 and node.tag == "tag:yaml.org,2002:null":
                    if node.value == "" and node.style is None:
                        continue
                    _add_secret_str(str(node.value), secrets)
                    if node.value.lower() == "null":
                        secrets.add("null")
                        secrets.add("None")
                    continue
                _add_secret_str(str(node.value), secrets)
                if node.tag != "tag:yaml.org,2002:str":
                    try:
                        constructed = loader.construct_object(node)
                    except Exception:
                        constructed = None
                    else:
                        if isinstance(constructed, bool):
                            secrets.add(str(constructed))
                            secrets.add(str(constructed).lower())
                        elif isinstance(constructed, (int, float)):
                            secrets.add(str(constructed))
                        elif constructed is None and node.value:
                            secrets.add("null")
                            secrets.add("None")
            elif isinstance(node, yaml.SequenceNode):
                for item in node.value:
                    stack.append((item, mode))
            elif isinstance(node, yaml.MappingNode):
                if mode > 0:
                    for _k_node, v_node in _yaml_mapping_entries(node):
                        stack.append((v_node, mode))
                else:
                    entries = _yaml_mapping_entries(node)
                    secret_typed = _yaml_mapping_is_secret_typed(entries)
                    for k_node, v_node in entries:
                        key_str = _yaml_scalar_str(k_node)
                        if secret_typed and key_str == "value":
                            stack.append((v_node, 2))
                        elif key_str is not None and _is_sensitive_key(key_str):
                            stack.append((v_node, 1))
                        else:
                            stack.append((v_node, 0))
    finally:
        loader.dispose()
    return secrets


@dataclass(frozen=True)
class _JsonRawScalar:
    raw: str
    value: Any


def _collect_json_raw_secrets(raw: str) -> set[str]:
    """Extract raw lexical tokens and normalized forms of secret scalars from JSON."""
    parsed = json.loads(
        raw,
        parse_int=lambda s: _JsonRawScalar(s, int(s)),
        parse_float=lambda s: _JsonRawScalar(s, float(s)),
        parse_constant=lambda s: _JsonRawScalar(s, float(s)),
    )
    secrets: set[str] = set()

    def _collect(node: Any, *, include_bool_and_null: bool, in_container: bool = False) -> None:
        if isinstance(node, _JsonRawScalar):
            _add_secret_str(node.raw, secrets)
            _add_secret_str(str(node.value), secrets)
        elif isinstance(node, str):
            _add_secret_str(node, secrets)
        elif isinstance(node, bool):
            if include_bool_and_null:
                secrets.add(str(node))
                secrets.add(str(node).lower())
        elif node is None:
            if include_bool_and_null and in_container:
                secrets.add("null")
                secrets.add("None")
        elif isinstance(node, dict):
            for nested in node.values():
                _collect(nested, include_bool_and_null=include_bool_and_null, in_container=True)
        elif isinstance(node, list):
            for item in node:
                _collect(item, include_bool_and_null=include_bool_and_null, in_container=True)

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            is_secret_typed = "value" in node and _mcp_is_secret_typed_field(node)  # pragma: allowlist secret
            if is_secret_typed:
                _collect(node["value"], include_bool_and_null=True)
            for k, v in node.items():
                if isinstance(k, str) and _is_sensitive_key(k):
                    _collect(v, include_bool_and_null=False)
                else:
                    _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(parsed)
    return secrets


def extract_manifest_secrets_checked(raw: str, *, suffix: str = ".yaml") -> SecretExtractionResult:
    """Parse manifest text and extract structured secrets with explicit parse status."""
    from keeper_manifest.core.resource_limits import json_loads_limited, yaml_loads_limited

    normalized_suffix = suffix.lower()
    use_json = normalized_suffix == ".json" or (
        normalized_suffix not in (".yaml", ".yml") and raw.lstrip().startswith("{")
    )
    try:
        if use_json:
            doc = json_loads_limited(
                raw,
                max_bytes=4 * 1024 * 1024,
                max_depth=64,
                label="MCP manifest",
                byte_limit_name="MCP_MANIFEST_MAX_BYTES",
                depth_limit_name="MCP_MANIFEST_MAX_DEPTH",
            )
            extracted = extract_mcp_structured_secrets(doc)
            extracted.update(_collect_json_raw_secrets(raw))
        else:
            doc = yaml_loads_limited(
                raw,
                max_bytes=4 * 1024 * 1024,
                max_depth=64,
                label="MCP manifest",
                byte_limit_name="MCP_MANIFEST_MAX_BYTES",
                depth_limit_name="MCP_MANIFEST_MAX_DEPTH",
            )
            extracted = extract_mcp_structured_secrets(doc)
            extracted.update(_collect_yaml_raw_secrets(raw))
        secrets = tuple(sorted(s for s in extracted if s and s not in _REDACTION_SENTINELS))
    except Exception as exc:
        line, col = extract_parse_error_location(exc)
        return SecretExtractionResult(parsed_ok=False, secrets=(), error_line=line, error_column=col)
    return SecretExtractionResult(parsed_ok=True, secrets=secrets)


def extract_manifest_secrets_from_text(raw: str) -> tuple[str, ...]:
    """Best-effort extraction of structured secret strings from manifest text."""
    return extract_manifest_secrets_checked(raw).secrets


def extract_manifest_secrets(path: Any) -> tuple[str, ...]:
    """Best-effort extraction of structured secret strings from a manifest file."""
    from pathlib import Path

    from keeper_manifest.core.resource_limits import read_text_confined, read_text_limited

    from keeper_manifest_mcp_server.paths import workspace_root

    try:
        root = workspace_root()
        if root is not None:
            _canonical, raw = read_text_confined(
                root,
                Path(path),
                max_bytes=4 * 1024 * 1024,
                label="MCP manifest",
                limit_name="MCP_MANIFEST_MAX_BYTES",
            )
        else:
            raw = read_text_limited(
                Path(path),
                max_bytes=4 * 1024 * 1024,
                label="MCP manifest",
                limit_name="MCP_MANIFEST_MAX_BYTES",
            )
    except Exception:
        return ()
    return extract_manifest_secrets_from_text(raw)


def _expand_mcp_provenance_secrets(extra_secrets: tuple[str, ...]) -> tuple[str, ...]:
    """Deduplicate authoritative secrets and include MCP-normalized forms for core-sentinel prefixes."""
    seen: set[str] = set()
    expanded: list[str] = []
    for item in extra_secrets:
        if not isinstance(item, str) or not item or item in _REDACTION_SENTINELS:
            continue
        for candidate in (item, item.replace(CORE_REDACTED, REDACTION)) if CORE_REDACTED in item else (item,):
            if candidate and candidate not in _REDACTION_SENTINELS and candidate not in seen:
                seen.add(candidate)
                expanded.append(candidate)
    return tuple(expanded)


def _build_provenance_pattern(extra_secrets: tuple[str, ...]) -> re.Pattern[str] | None:
    """Delegate single-pass provenance regex compilation to ``core.redact`` (C307/C308)."""
    candidates = _expand_mcp_provenance_secrets(extra_secrets)
    if not candidates:
        return None
    return _core_build_provenance_pattern(candidates, sentinels=_SENTINEL_LITERALS)


def _apply_provenance_scrub(text: str, pattern: re.Pattern[str] | None) -> str:
    return _core_apply_provenance_scrub(text, pattern, replacement=REDACTION, sentinels=_REDACTION_SENTINELS)


def _apply_provenance_to_value(value: Any, pattern: re.Pattern[str] | None) -> Any:
    if pattern is None:
        return value
    if isinstance(value, str):
        return _apply_provenance_scrub(value, pattern)
    if isinstance(value, dict):
        return {k: _apply_provenance_to_value(v, pattern) for k, v in value.items()}
    if isinstance(value, list):
        return [_apply_provenance_to_value(item, pattern) for item in value]
    if isinstance(value, tuple):
        return tuple(_apply_provenance_to_value(item, pattern) for item in value)
    return value


def _scrub_text_prepared(
    text: str,
    pattern: re.Pattern[str] | None,
    long_secrets: tuple[str, ...],
) -> str:
    from keeper_manifest.core.redact import scrub_diagnostic_context

    # 1. Scrub authoritative secrets first (handles 1-2 char boundaries, literal
    #    words, and sentinel-prefixed secrets without core collapsing whole strings
    #    or replacing short values with '<redacted>').
    scrubbed = _apply_provenance_scrub(text, pattern)
    # 2. Run core regex/JSON/b64 diagnostic scrubbing using only len >= 3 secrets.
    if long_secrets:
        scrubbed = str(scrub_diagnostic_context(scrubbed, extra_secrets=long_secrets))
    else:
        scrubbed = _core_redact_string(scrubbed)
    # 3. Normalize core sentinel and strip terminal/bidi/control characters.
    normalized = safe_text(_to_mcp_redaction(scrubbed), mode="plain", allow_newlines=True)
    # 4. Re-apply provenance scrub in case safe_text collapsed control chars splitting a secret.
    return _apply_provenance_scrub(normalized, pattern)


def scrub_text_with_secrets(
    text: str,
    extra_secrets: tuple[str, ...] = (),
    *,
    _pattern: re.Pattern[str] | None = None,
) -> str:
    """Scrub diagnostic text using both regex redaction and known manifest secrets."""
    if not extra_secrets:
        return redact_text(text)
    expanded = _expand_mcp_provenance_secrets(extra_secrets)
    if not expanded:
        return redact_text(text)
    pattern = _pattern if _pattern is not None else _build_provenance_pattern(expanded)
    long_secrets = tuple(s for s in expanded if len(s) >= 3)
    return _scrub_text_prepared(text, pattern, long_secrets)


def _scrub_keys_with_secrets(
    value: Any,
    pattern: re.Pattern[str] | None,
    long_secrets: tuple[str, ...],
) -> Any:
    if isinstance(value, dict):
        result: dict[Any, Any] = {}
        for k, v in value.items():
            if isinstance(k, str):
                base: Any = safe_text(
                    _scrub_text_prepared(k, pattern, long_secrets),
                    mode="plain",
                    allow_newlines=False,
                )
            elif k is None or isinstance(k, (int, float, bool)):
                base = k
            else:
                base = safe_text(
                    _scrub_text_prepared(str(k), pattern, long_secrets),
                    mode="plain",
                    allow_newlines=False,
                )
            out_key = _dedup_key(base, result)
            result[out_key] = _scrub_keys_with_secrets(v, pattern, long_secrets)
        return result
    if isinstance(value, list):
        return [_scrub_keys_with_secrets(item, pattern, long_secrets) for item in value]
    if isinstance(value, tuple):
        return tuple(_scrub_keys_with_secrets(item, pattern, long_secrets) for item in value)
    return value


def scrub_value_with_secrets(value: Any, extra_secrets: tuple[str, ...] = ()) -> Any:
    """Scrub structured values using MCP redaction plus known manifest secrets."""
    from keeper_manifest.core.redact import scrub_diagnostic_context

    redacted = redact(value)
    if not extra_secrets:
        return redacted
    expanded = _expand_mcp_provenance_secrets(extra_secrets)
    if not expanded:
        return redacted
    pattern = _build_provenance_pattern(expanded)
    long_secrets = tuple(s for s in expanded if len(s) >= 3)
    scrubbed = _apply_provenance_to_value(redacted, pattern)
    if long_secrets:
        scrubbed = _to_mcp_redaction(scrub_diagnostic_context(scrubbed, extra_secrets=long_secrets))
    scrubbed = _apply_provenance_to_value(scrubbed, pattern)
    return _scrub_keys_with_secrets(scrubbed, pattern, long_secrets)
