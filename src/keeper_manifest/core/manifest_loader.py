"""Low-level manifest parse, merge, and read pipeline."""

from __future__ import annotations

import copy
import json
import os
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any

from keeper_manifest.core.errors import ManifestError, SchemaError
from keeper_manifest.core.manifest_alias import _YAML_ALIAS_RE, _check_alias_bomb, _max_yaml_aliases
from keeper_manifest.core.manifest_validate import (
    _max_parse_depth,
    _validate_parse_depth,
    _validation_document_for_load,
)
from keeper_manifest.core.normalize import canonicalize
from keeper_manifest.core.redact import redact
from keeper_manifest.core.resource_limits import (
    CheckedInput,
    InputBudget,
    ResourceLimitError,
    check_yaml_alias_budget,
    expanded_node_count,
    serialized_nesting_depth,
    yaml_safe_load_unique,
)
from keeper_manifest.core.schema import validate_manifest

DEFAULT_MAX_MANIFEST_BYTES = 20 * 1024 * 1024


class _ManifestInputs:
    def __init__(self) -> None:
        self.budget = InputBudget(_max_manifest_bytes(), _max_yaml_aliases())
        self.parsed: dict[Path, tuple[CheckedInput, dict[str, Any], int, int]] = {}
        self.merged: dict[tuple[Path, ...], dict[str, Any]] = {}
        self.in_memory: dict[Path, dict[str, Any]] = {}

    def merge(self, paths: Sequence[str | Path]) -> dict[str, Any]:
        keys = tuple(path.absolute() for path in _normalise_manifest_paths(paths))
        if keys in self.merged:
            return self.merged[keys]
        merged: dict[str, Any] = {}
        try:
            for path in keys:
                if path not in self.parsed:
                    if not path.is_file():
                        raise ManifestError(
                            reason=f"manifest not found: {path}", next_action="check the path"
                        )
                    checked = CheckedInput.read(
                        path,
                        max_bytes=self.budget.max_bytes,
                        label="manifest",
                        limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
                    )
                    raw = checked.text()
                    document = _parse(raw, path.suffix)
                    if not isinstance(document, dict):
                        raise SchemaError(reason="manifest must be a JSON object / YAML mapping")
                    yaml_input = path.suffix.lower() in (".yaml", ".yml") or (
                        path.suffix.lower() != ".json" and not raw.lstrip().startswith("{")
                    )
                    aliases = len(_YAML_ALIAS_RE.findall(raw)) if yaml_input else 0
                    self.parsed[path] = checked, document, expanded_node_count(document), aliases
                checked, document, nodes, aliases = self.parsed[path]
                self.budget.charge(checked, nodes=nodes, aliases=aliases)
                merged = dict_merge(merged, document)
        except ResourceLimitError as exc:
            raise ManifestError(
                reason=str(exc), next_action="reduce cumulative manifest inputs"
            ) from exc
        self.merged[keys] = merged
        return merged


_MANIFEST_INPUTS: ContextVar[_ManifestInputs | None] = ContextVar("manifest_inputs", default=None)


@contextmanager
def manifest_input_operation() -> Iterator[None]:
    token = _MANIFEST_INPUTS.set(_ManifestInputs())
    try:
        yield
    finally:
        _MANIFEST_INPUTS.reset(token)


def register_in_memory_manifest(path: str | Path, document: Mapping[str, Any]) -> None:
    """Bind a resolved manifest mapping to ``path`` for the active input operation."""
    operation = _MANIFEST_INPUTS.get()
    if operation is None:
        raise RuntimeError(
            "register_in_memory_manifest requires an active manifest_input_operation"
        )
    operation.in_memory[Path(path).resolve()] = copy.deepcopy(dict(document))


def get_in_memory_manifest(path: str | Path) -> dict[str, Any] | None:
    """Return a copy of an in-memory manifest override for ``path`` when active."""
    operation = _MANIFEST_INPUTS.get()
    if operation is None:
        return None
    document = operation.in_memory.get(Path(path).resolve())
    return copy.deepcopy(document) if document is not None else None


def _max_manifest_bytes() -> int:
    raw = os.environ.get("KEEPER_MANIFEST_MAX_MANIFEST_BYTES")
    if raw is None:
        return DEFAULT_MAX_MANIFEST_BYTES
    try:
        value = int(raw)
    except ValueError as exc:
        raise ManifestError(
            reason="KEEPER_MANIFEST_MAX_MANIFEST_BYTES must be an integer",
            next_action="set KEEPER_MANIFEST_MAX_MANIFEST_BYTES to a positive byte count",
        ) from exc
    if value <= 0:
        raise ManifestError(
            reason="KEEPER_MANIFEST_MAX_MANIFEST_BYTES must be greater than 0",
            next_action="set KEEPER_MANIFEST_MAX_MANIFEST_BYTES to a positive byte count",
        )
    return value


def _read_manifest_text(path: Path) -> str:
    max_bytes = _max_manifest_bytes()
    try:
        return CheckedInput.read(
            path,
            max_bytes=max_bytes,
            label="manifest",
            limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
        ).text()
    except ResourceLimitError as exc:
        raise ManifestError(
            reason=str(exc),
            next_action="check the path, permissions, or KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
        ) from exc


def _read_raw_manifest_document(source: str | Path) -> dict[str, Any]:
    path = Path(source)
    in_memory = get_in_memory_manifest(path)
    if in_memory is not None:
        return in_memory
    if not path.is_file():
        raise ManifestError(reason=f"manifest not found: {path}", next_action="check the path")
    data = _parse(_read_manifest_text(path), path.suffix)
    if not isinstance(data, dict):
        raise SchemaError(reason="manifest must be a JSON object / YAML mapping")
    return data


def _canonical_document_with_locks(
    document: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str | None, Any]]:
    from keeper_manifest.core.locks import extract_lock_intents
    from keeper_manifest.core.sealed import strip_sealed_key

    cleaned, intents = extract_lock_intents(dict(document))
    cleaned = strip_sealed_key(cleaned)
    return canonicalize(cleaned), intents


def dict_merge(base: Mapping[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    """Recursively merge two manifest mappings.

    Later scalar values replace earlier ones. Lists concatenate in order.
    Nested mappings merge recursively. Inputs are not mutated.
    """
    merged = dict(base)
    for key, value in override.items():
        prior = merged.get(key)
        if isinstance(prior, Mapping) and isinstance(value, Mapping):
            merged[key] = dict_merge(prior, value)
        elif isinstance(prior, list) and isinstance(value, list):
            merged[key] = list(prior) + list(value)
        else:
            merged[key] = value
    return merged


def _normalise_manifest_paths(paths: Sequence[str | Path]) -> list[Path]:
    resolved = [Path(path) for path in paths]
    if not resolved:
        raise ManifestError(
            reason="at least one manifest path is required",
            next_action="pass a manifest path or one or more --include paths",
        )
    return resolved


def merge_manifest_documents(paths: Sequence[str | Path]) -> dict[str, Any]:
    """Load raw manifest documents and deep-merge them in order."""
    operation = _MANIFEST_INPUTS.get()
    return (operation or _ManifestInputs()).merge(paths)


def read_and_merge_manifest_documents_with_locks(
    paths: Sequence[str | Path],
) -> tuple[dict[str, Any], dict[str | None, Any]]:
    """Deep-merge manifest files, canonicalise, extract locks, then validate."""
    document, lock_intents = _canonical_document_with_locks(merge_manifest_documents(paths))
    validate_manifest(_validation_document_for_load(document))
    return document, lock_intents


def load_and_merge_manifests(paths: Sequence[str | Path]) -> dict[str, Any]:
    """Deep-merge manifest files in order and validate the merged document."""
    document, _lock_intents = read_and_merge_manifest_documents_with_locks(paths)
    return document


def read_manifest_document(source: str | Path) -> dict[str, Any]:
    """Parse + canonicalise a manifest file without typed-model load.

    Used by ``keeper-manifest validate`` for non-PAM families and by tests.
    """
    path = Path(source)
    in_memory = get_in_memory_manifest(path)
    if in_memory is not None:
        document, _intents = _canonical_document_with_locks(in_memory)
        return document
    if not path.is_file():
        raise ManifestError(reason=f"manifest not found: {path}", next_action="check the path")
    return read_manifest_document_string(_read_manifest_text(path), suffix=path.suffix)


def read_manifest_document_string(raw: str, *, suffix: str = ".yaml") -> dict[str, Any]:
    data = _parse(raw, suffix)
    if not isinstance(data, dict):
        raise SchemaError(reason="manifest must be a JSON object / YAML mapping")
    document, _intents = _canonical_document_with_locks(data)
    return document


def read_manifest_document_with_locks(
    source: str | Path,
) -> tuple[dict[str, Any], dict[str | None, Any]]:
    """Parse + canonicalise + extract lock intents in a single pass.

    Returns ``(canonical_doc, lock_intents)`` where ``lock_intents`` is the
    per-uid_ref map produced by :func:`keeper_manifest.core.locks.extract_lock_intents`.
    Used by the CLI's ``_build_plan`` to thread lock intents through to the
    planner gate without modifying every typed-model loader signature.
    """
    return _canonical_document_with_locks(_read_raw_manifest_document(source))


def read_raw_manifest_from_root(
    root: Any,
    rel_path: str | os.PathLike[str],
    *,
    label: str = "manifest",
) -> Any:
    """Read and parse a manifest file strictly beneath a pinned ``TypedRoot`` in one read."""
    from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415

    max_bytes = _max_manifest_bytes()
    try:
        raw = km_fs.read_text(
            root,
            rel_path,
            max_bytes=max_bytes,
            label=label,
            limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
        )
    except ResourceLimitError as exc:
        raise ManifestError(
            reason=str(exc),
            next_action="check the path, permissions, or KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
        ) from exc
    return _parse(raw, Path(rel_path).suffix)


def read_manifest_document_with_locks_from_root(
    root: Any,
    rel_path: str | os.PathLike[str],
    *,
    label: str = "manifest",
) -> tuple[dict[str, Any], dict[str | None, Any]]:
    """Read, parse, canonicalise, and extract lock intents in a single dirfd-pinned pass."""
    data = read_raw_manifest_from_root(root, rel_path, label=label)
    if not isinstance(data, dict):
        raise SchemaError(reason="manifest must be a JSON object / YAML mapping")
    return _canonical_document_with_locks(data)


def _parse(raw: str, suffix: str) -> Any:
    data: Any
    if suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml
        except ImportError as exc:  # pragma: no cover
            raise ManifestError(
                reason="pyyaml is required to load YAML manifests",
                next_action="`uv pip install pyyaml`",
            ) from exc
        data = _parse_yaml_bounded(raw, yaml)
        _validate_parse_depth(data)
        return data
    if suffix.lower() == ".json":
        if serialized_nesting_depth(raw) > _max_parse_depth():
            limit = _max_parse_depth()
            raise ManifestError(
                reason=f"manifest JSON parse depth exceeds KEEPER_MANIFEST_MAX_PARSE_DEPTH={limit}",
                next_action="reduce nesting or raise KEEPER_MANIFEST_MAX_PARSE_DEPTH explicitly",
            )
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise SchemaError(reason=f"JSON parse failed: {redact(str(exc))}") from exc
        _validate_parse_depth(data)
        return data
    # autodetect
    stripped = raw.lstrip()
    if stripped.startswith("{"):
        if serialized_nesting_depth(raw) > _max_parse_depth():
            limit = _max_parse_depth()
            raise ManifestError(
                reason=f"manifest JSON parse depth exceeds KEEPER_MANIFEST_MAX_PARSE_DEPTH={limit}",
                next_action="reduce nesting or raise KEEPER_MANIFEST_MAX_PARSE_DEPTH explicitly",
            )
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise SchemaError(reason=f"JSON parse failed: {redact(str(exc))}") from exc
        _validate_parse_depth(data)
        return data
    import yaml

    data = _parse_yaml_bounded(raw, yaml)
    _validate_parse_depth(data)
    return data


_YAML11_ON_OFF_OPTION_KEYS: frozenset[str] = frozenset(
    {
        "connections",
        "tunneling",
        "rotation",
        "remote_browser_isolation",
        "graphical_session_recording",
        "text_session_recording",
        "ai_threat_detection",
        "ai_terminate_session_on_detection",
        "enable",
    }
)


def _format_yaml_datetime(value: Any) -> str:
    import datetime as _dt

    if isinstance(value, _dt.datetime):
        if value.tzinfo is not None:
            utc_val = value.astimezone(_dt.UTC)
            return utc_val.strftime("%Y-%m-%dT%H:%M:%SZ")
        return value.isoformat()
    if isinstance(value, _dt.date):
        return value.isoformat()
    return str(value)


def _normalize_yaml11_interop(node: Any) -> Any:
    """Normalize YAML 1.1 datetime/on-off scalars produced by cross-runtime tools (e.g. Rust seal)."""
    import datetime as _dt

    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for k, v in node.items():
            if k == "lock" and isinstance(v, dict):
                lock_copy = dict(v)
                if isinstance(lock_copy.get("sealed_at"), (_dt.date, _dt.datetime)):
                    lock_copy["sealed_at"] = _format_yaml_datetime(lock_copy["sealed_at"])
                out[k] = lock_copy
            elif k == "options" and isinstance(v, dict):
                opts_copy: dict[str, Any] = {}
                for ok, ov in v.items():
                    if ok in _YAML11_ON_OFF_OPTION_KEYS and isinstance(ov, bool):
                        opts_copy[ok] = "on" if ov else "off"
                    else:
                        opts_copy[ok] = _normalize_yaml11_interop(ov)
                out[k] = opts_copy
            else:
                out[k] = _normalize_yaml11_interop(v)
        return out
    if isinstance(node, list):
        return [_normalize_yaml11_interop(item) for item in node]
    return node


def _parse_yaml_bounded(raw: str, yaml: Any) -> Any:
    """Parse YAML with the same pre-parse depth guard the JSON branches use.

    The JSON branches check `serialized_nesting_depth` *before* parsing and catch
    `RecursionError`; the YAML branch previously did neither. PyYAML's composer
    recurses once per nesting level, so a ~40 KB document of the form
    `a: [[[[...]]]]` raised an unhandled `RecursionError` straight through the
    `except yaml.YAMLError` clause -- an unhandled traceback in the CLI and an
    unhandled operator-facing error.
    """
    limit = _max_parse_depth()
    if serialized_nesting_depth(raw) > limit:
        raise ManifestError(
            reason=f"manifest YAML parse depth exceeds KEEPER_MANIFEST_MAX_PARSE_DEPTH={limit}",
            next_action="reduce nesting or raise KEEPER_MANIFEST_MAX_PARSE_DEPTH explicitly",
        )
    try:
        _check_alias_bomb(raw)
        check_yaml_alias_budget(raw, max_depth=limit)
        return _normalize_yaml11_interop(yaml_safe_load_unique(raw))
    except ResourceLimitError as exc:
        msg = str(exc)
        if "cyclic" in msg.lower():
            raise SchemaError(reason=f"YAML parse failed: {redact(msg)}") from exc
        raise ManifestError(
            reason=f"manifest YAML parse depth exceeds KEEPER_MANIFEST_MAX_PARSE_DEPTH={limit}: {redact(msg)}",
            next_action="reduce YAML alias expansion or raise KEEPER_MANIFEST_MAX_PARSE_DEPTH explicitly",
        ) from exc
    except yaml.YAMLError as exc:
        raise SchemaError(reason=f"YAML parse failed: {redact(str(exc))}") from exc
    except RecursionError as exc:
        raise SchemaError(reason="YAML parse failed: document nesting is too deep") from exc
