"""Lock-intent extraction and gate evaluation for declarative immutability.

This module owns the family-agnostic side of locked manifests:

1. A pre-loader (:func:`extract_lock_intents`) walks a parsed manifest YAML,
   strips the ``lock:`` field from top-level and from every resource-item
   shape it finds, and returns a ``(cleaned_manifest, lock_intents_by_uid_ref)``
   tuple.
2. A gate (:func:`check_plan_against_locks`) inspects a Plan against the
   lock-intent map and raises :class:`LockedResourceError` on any blocking
   violation.

Family-agnostic means: the pre-loader doesn't know which families exist. It
just walks the dict tree and treats any list-of-dicts whose items carry
``uid_ref`` as a resource collection - strips ``lock`` from each item.
Top-level ``lock`` is the manifest-level default for any resource that doesn't
override.

See ``docs/reference/VALIDATION_STAGES.md`` and
``docs/security/credential-handling.md`` for operator-facing context.
"""

from __future__ import annotations

import copy
import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import TYPE_CHECKING, Any, Literal

from keeper_manifest.core.errors import LockedResourceError, SchemaError

if TYPE_CHECKING:
    from keeper_manifest.core.planner import Plan

_LOG = logging.getLogger(__name__)

LockMode = Literal["enforce", "warn", "off"]
LockUnlock = Literal["gitops", "env_flag", "workflow_approval"]
"""Sidecar key used to stash extracted lock intents on parsed documents."""
LOCK_INTENTS_KEY = "__lock_intents__"

#: Lock fragment additions to skip when round-tripping documents.
_LOCK_KEY = "lock"


@dataclass(frozen=True)
class LockIntent:
    """Resolved lock declaration for a manifest or resource.

    Attributes:
        mode: ``enforce`` | ``warn`` | ``off``.
        unlock: ``gitops`` | ``env_flag`` | ``workflow_approval``.
        reason: Free-text operator note (optional).
        sealed_at: ISO timestamp string; informational only.
        source: ``"manifest"`` (top-level default) or ``"resource"``
            (per-resource override).
    """

    mode: LockMode
    unlock: LockUnlock = "gitops"
    reason: str | None = None
    sealed_at: str | None = None
    source: Literal["manifest", "resource"] = "resource"

    @classmethod
    def from_dict(
        cls, raw: Mapping[str, Any], *, source: Literal["manifest", "resource"]
    ) -> LockIntent:
        """Build a :class:`LockIntent` from a parsed ``lock:`` block.

        Validates the block against the packaged JSON-schema fragment so an
        unknown ``mode`` / ``unlock`` value is rejected at load time rather than
        silently ignored at the planner gate. Validation errors are wrapped as
        :class:`SchemaError` to keep the public exception surface consistent
        with the rest of the loader (CLI converts ``SchemaError`` to
        ``EXIT_SCHEMA``).
        """
        if not isinstance(raw, Mapping):
            raise SchemaError(
                reason=f"lock block must be a mapping, got {type(raw).__name__}",
                next_action="set lock.mode to enforce, warn, or off",
            )
        normalized = _normalize_lock_dict(raw)
        _validate_lock_fragment(normalized)
        mode = normalized["mode"]
        unlock = normalized.get("unlock", "gitops")
        reason = normalized.get("reason")
        sealed_at = normalized.get("sealed_at")
        return cls(
            mode=mode,
            unlock=unlock,
            reason=reason,
            sealed_at=sealed_at,
            source=source,
        )


def _normalize_lock_dict(raw: Mapping[str, Any]) -> dict[str, Any]:
    import datetime as _dt

    out = dict(raw)
    sealed_at = out.get("sealed_at")
    if isinstance(sealed_at, _dt.datetime):
        if sealed_at.tzinfo is not None:
            out["sealed_at"] = sealed_at.astimezone(_dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        else:
            out["sealed_at"] = sealed_at.isoformat()
    elif isinstance(sealed_at, _dt.date):
        out["sealed_at"] = sealed_at.isoformat()
    return out


LockIntentMap = dict[str | None, LockIntent]
"""Type alias: keys are ``None`` (manifest-level default) or ``uid_ref`` (str)."""


@cache
def _lock_fragment_schema() -> dict[str, Any]:
    """Load and cache the packaged ``lock.v1`` JSON-schema fragment."""
    try:
        node = resources.files("keeper_manifest.core.schemas._common").joinpath(
            "lock.v1.schema.json"
        )
        from keeper_manifest.core.boundaries import fs as km_fs  # noqa: PLC0415
        from keeper_manifest.core.resource_limits import json_loads_limited  # noqa: PLC0415

        with resources.as_file(node) as schema_path:
            # Resolve only the parent so symlinked package ancestors (e.g. venv/lib64 -> lib)
            # load cleanly while symlinked leaf schema files remain refused by km_fs.read_text.
            schema_dir = schema_path.parent.resolve(strict=True)
            with km_fs.WorkspaceRoot(schema_dir, label="packaged lock schema") as root:
                raw_schema = km_fs.read_text(
                    root,
                    schema_path.name,
                    max_bytes=1 * 1024 * 1024,
                    label="lock.v1.schema.json",
                    limit_name="KEEPER_MANIFEST_MAX_SCHEMA_BYTES",
                )
        return json_loads_limited(
            raw_schema,
            max_bytes=1 * 1024 * 1024,
            max_depth=64,
            label="lock.v1.schema.json",
            byte_limit_name="KEEPER_MANIFEST_MAX_SCHEMA_BYTES",
            depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
        )
    except (FileNotFoundError, OSError, ModuleNotFoundError) as exc:  # pragma: no cover
        raise SchemaError(
            reason="packaged lock.v1.schema.json not available",
            next_action="reinstall keeper-manifest or report a packaging bug",
        ) from exc


def _validate_lock_fragment(block: dict[str, Any]) -> None:
    """Validate one ``lock:`` block against the packaged fragment schema.

    Falls back to a minimal hand-rolled check if ``jsonschema`` is unavailable
    (parity with :mod:`keeper_manifest.core.schema`).
    """
    try:
        import jsonschema
    except ImportError:  # pragma: no cover - jsonschema is a hard dep
        _validate_lock_fragment_fallback(block)
        return

    schema = _lock_fragment_schema()
    try:
        jsonschema.validate(block, schema)
    except jsonschema.ValidationError as exc:
        location = "/".join(str(part) for part in exc.absolute_path) or "lock"
        raise SchemaError(
            reason=f"lock.{location} invalid: {exc.message}",
            next_action="set lock.mode and lock.unlock to documented values",
        ) from exc


def _validate_lock_fragment_fallback(block: dict[str, Any]) -> None:
    if "mode" not in block:
        raise SchemaError(
            reason="lock block missing required field 'mode'",
            next_action="set lock.mode to one of: enforce | warn | off",
        )
    if block["mode"] not in {"enforce", "warn", "off"}:
        raise SchemaError(
            reason=f"lock.mode must be enforce|warn|off (got {block['mode']!r})",
            next_action="set lock.mode to one of: enforce | warn | off",
        )
    unlock = block.get("unlock", "gitops")
    if unlock not in {"gitops", "env_flag", "workflow_approval"}:
        raise SchemaError(
            reason=f"lock.unlock must be gitops|env_flag|workflow_approval (got {unlock!r})",
            next_action="set lock.unlock to one of the allowed values",
        )


def extract_lock_intents(manifest: Mapping[str, Any]) -> tuple[dict[str, Any], LockIntentMap]:
    """Strip ``lock:`` blocks from a parsed manifest, return ``(cleaned, intents)``.

    Walks any top-level list-of-dicts whose items carry ``uid_ref`` and treats
    them as resource collections. The strip is non-destructive: the function
    deep-copies the input before mutating.

    Returns:
        ``(cleaned_manifest_dict, intents_map)``.

        ``intents_map`` keys:

        * ``None`` - manifest-level default (top-level ``lock:`` block, if
          present).
        * ``<uid_ref>`` - per-resource override.
    """
    if not isinstance(manifest, Mapping):
        return dict(manifest) if hasattr(manifest, "__iter__") else {}, {}

    cleaned = copy.deepcopy(dict(manifest))
    intents: LockIntentMap = {}

    raw_manifest_lock = cleaned.pop(_LOCK_KEY, None)
    if raw_manifest_lock is not None:
        if not isinstance(raw_manifest_lock, Mapping):
            raise SchemaError(
                reason=f"manifest-level lock must be a mapping (got {type(raw_manifest_lock).__name__})",
                next_action="specify lock as a YAML mapping with optional mode/reason/unlock keys",
            )
        intents[None] = LockIntent.from_dict(raw_manifest_lock, source="manifest")

    for value in cleaned.values():
        if not isinstance(value, list) or not value:
            continue
        for item in value:
            if not isinstance(item, dict):
                continue
            raw_item_lock = item.pop(_LOCK_KEY, None)
            if raw_item_lock is None:
                continue
            if not isinstance(raw_item_lock, Mapping):
                raise SchemaError(
                    reason=f"resource lock must be a mapping (got {type(raw_item_lock).__name__})",
                    next_action="specify lock as a YAML mapping with optional mode/reason/unlock keys",
                )
            uid = item.get("uid_ref")
            if isinstance(uid, str) and uid:
                intents[uid] = LockIntent.from_dict(raw_item_lock, source="resource")

    return cleaned, intents


def _resolve_intent(uid_ref: str | None, intents: LockIntentMap) -> LockIntent | None:
    """Per-resource override beats manifest default; missing → ``None``."""
    if uid_ref is not None and uid_ref in intents:
        return intents[uid_ref]
    return intents.get(None)


def _env_flag_grants_bypass(manifest_path: str | None, env: Mapping[str, str]) -> bool:
    """``KEEPER_MANIFEST_UNLOCK`` is an ``os.pathsep``-separated allowlist of paths.

    Uses ``:`` on POSIX and ``;`` on Windows so drive-letter paths (e.g.
    ``C:\\path\\manifest.yaml``) are not split on ``:``. Bypass applies only
    when the *current* manifest path matches one of the listed paths. Empty /
    unset env var → never bypass. The intent is to keep break-glass tightly
    scoped: an operator declaring an emergency for one manifest does not
    implicitly disarm every other locked manifest.
    """
    raw = env.get("KEEPER_MANIFEST_UNLOCK", "")
    if not raw or not manifest_path:
        return False
    allowed = {entry.strip() for entry in raw.split(os.pathsep) if entry.strip()}
    if not allowed:
        return False
    if manifest_path in allowed:
        return True
    try:
        normalized = os.path.normcase(os.path.normpath(manifest_path))
    except (TypeError, ValueError):
        return False
    for entry in allowed:
        try:
            if normalized == os.path.normcase(os.path.normpath(entry)):
                return True
        except (TypeError, ValueError):
            continue
    return False


def check_plan_against_locks(
    plan: Plan,
    lock_intents: LockIntentMap,
    manifest_path: str | None,
    *,
    env: Mapping[str, str] | None = None,
    mode_override: LockMode | None = None,
) -> None:
    """Inspect *plan* for UPDATE / DELETE rows touching enforce-locked resources.

    Lookup order is per-resource override → manifest-level default → no lock.
    CREATE rows are always permitted; locks only block non-additive UPDATE and
    DELETE rows.

    Args:
        plan: Built :class:`Plan` to inspect.
        lock_intents: Output of :func:`extract_lock_intents`.
        manifest_path: Path of the manifest being applied (used to scope the
            ``KEEPER_MANIFEST_UNLOCK`` env-flag bypass). May be ``None`` when
            the caller has no path (e.g. in-memory test).
        env: Environment mapping (defaults to :data:`os.environ`). Injected
            for tests.
        mode_override: When set, force every intent's effective mode to this
            value. Used by ``plan`` with ``KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY=1``
            to downgrade enforcement to warn-only without altering ``apply``.

    Raises:
        LockedResourceError: when at least one violation cannot be unlocked
            via env-flag and the effective mode is ``enforce``.
        NotImplementedError: when an enforce-locked row declares
            ``unlock: workflow_approval``. The path is parsed but fails closed
            until a Commander/workflow approval receipt hook can issue, verify,
            consume, and audit approvals at plan/apply time.
    """
    if not lock_intents:
        return

    resolved_env = env if env is not None else os.environ
    violations: list[dict[str, Any]] = []

    for change in plan.changes:
        kind = getattr(change, "kind", None)
        kind_value = getattr(kind, "value", None) or kind
        if kind_value not in {"update", "delete"}:
            continue

        intent = _resolve_intent(change.uid_ref, lock_intents)
        if intent is None:
            continue

        effective_mode: LockMode = mode_override if mode_override is not None else intent.mode

        if effective_mode == "off":
            continue

        if intent.unlock == "workflow_approval" and effective_mode == "enforce":
            raise NotImplementedError(
                "lock.unlock: workflow_approval is not implemented - "
                "blocked on a Commander/workflow approval receipt hook that can issue, "
                "verify, consume, and audit approvals at plan/apply time. "
                "Use unlock: gitops or unlock: env_flag while waiting for the workflow "
                "approval runtime hook to land."
            )

        diag = {
            "uid_ref": change.uid_ref,
            "kind": kind_value,
            "title": getattr(change, "title", None),
            "resource_type": getattr(change, "resource_type", None),
            "manifest_path": manifest_path,
            "reason": intent.reason,
            "unlock": intent.unlock,
            "source": intent.source,
        }

        if effective_mode == "warn":
            _LOG.warning(
                "manifest.lock.warn: %s %s blocked-by-warn (%s); proceeding",
                kind_value,
                change.uid_ref,
                intent.reason or "no reason given",
                extra={"event": "manifest.lock.warn", **diag},
            )
            continue

        if intent.unlock == "env_flag" and _env_flag_grants_bypass(manifest_path, resolved_env):
            _LOG.warning(
                "manifest.lock.bypass: %s %s bypassed via KEEPER_MANIFEST_UNLOCK",
                kind_value,
                change.uid_ref,
                extra={"event": "manifest.lock.bypass", **diag},
            )
            continue

        violations.append(diag)

    if not violations:
        return

    formatted = "\n".join(
        (
            f"  - {v['kind'].upper()} {v['uid_ref']}"
            f" (manifest={v['manifest_path']}, unlock={v['unlock']},"
            f" reason={v['reason'] or 'unspecified'}, source={v['source']})"
        )
        for v in violations
    )
    next_action_lines = [
        "edit lock.mode to off in the manifest and commit (gitops path); OR",
        "set KEEPER_MANIFEST_UNLOCK=<manifest-path> for env_flag-unlocked rows; OR",
        "remove the offending UPDATE/DELETE from the manifest",
    ]
    raise LockedResourceError(
        reason=(f"{len(violations)} planned change(s) blocked by lock.mode=enforce:\n{formatted}"),
        next_action="; ".join(next_action_lines),
        context={"violations": violations},
    )


__all__ = [
    "LOCK_INTENTS_KEY",
    "LockIntent",
    "LockIntentMap",
    "LockMode",
    "LockUnlock",
    "LockedResourceError",
    "check_plan_against_locks",
    "extract_lock_intents",
]
